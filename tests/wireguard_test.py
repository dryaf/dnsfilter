"""Rehearse the manual recovery procedure with a real, isolated WireGuard peer."""

from contextlib import contextmanager, closing
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

from release_test import RootNS, get


GATEWAY = "10.99.0.1"
PEER = "10.99.0.2"
BASE = "v0.9.1"


def run(*args, **kwargs):
    return subprocess.check_output(args, timeout=30, **kwargs).decode().strip()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Upstream(RootNS):
    """Serve the readiness probes and deterministic A records without Internet access."""

    def handle(self):
        data, sock = self.request
        if data[12:13] == b"\0":
            return super().handle()
        # The test sends plain, single-question queries for names under .test.
        end = data.index(b"\0", 12) + 5
        question = data[12:end]
        if not question.endswith(b"\x04test\x00\x00\x01\x00\x01"):
            return
        header = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        record = struct.pack("!HHHIH4B", 0xC00C, 1, 1, 60, 4, 192, 0, 2, 10)
        sock.sendto(header + question + record, self.client_address)


def tunnel(child):
    for _ in range(100):
        if not os.path.samefile(f"/proc/{child.pid}/ns/net", "/proc/self/ns/net"):
            break
        time.sleep(0.02)
    else:
        raise RuntimeError("peer did not enter its own network namespace")
    peer = ["nsenter", "--target", str(child.pid), "--net"]
    run("ip", "link", "set", "lo", "up")
    # Both WireGuard sockets remain in the private gateway namespace. Only the
    # peer interface moves, so its only route to DNS is through the tunnel.
    keys = []
    for name, port in (("wg0", "51820"), ("wgpeer", "51821")):
        run("ip", "link", "add", name, "type", "wireguard")
        run("wg", "set", name, "listen-port", port, "private-key", "/dev/stdin",
            input=subprocess.check_output(["wg", "genkey"]))
        keys.append(run("wg", "show", name, "public-key"))
    run("wg", "set", "wg0", "peer", keys[1], "allowed-ips", PEER + "/32")
    run("wg", "set", "wgpeer", "peer", keys[0], "allowed-ips", GATEWAY + "/32",
        "endpoint", "127.0.0.1:51820")
    run("ip", "link", "set", "wgpeer", "netns", str(child.pid))
    for prefix, interface, addr in (([], "wg0", GATEWAY), (peer, "wgpeer", PEER)):
        run(*prefix, "ip", "addr", "add", addr + "/24", "dev", interface)
        run(*prefix, "ip", "link", "set", interface, "up")
    return peer


@contextmanager
def serving(binary, config):
    unit = "dnsfilter-rehearsal-" + os.urandom(8).hex() + ".service"
    run("systemd-run", "--user", "--collect", "--quiet", "--unit", unit,
        "--property=RuntimeMaxSec=120", "--property=TimeoutStopSec=10",
        "--property=UMask=0077", "nsenter", "--target", str(os.getpid()),
        "--user", "--net", "--preserve-credentials", binary, "-configFile", config)
    try:
        for _ in range(100):
            try:
                if get(8080, "/health") == b"OK":
                    break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise RuntimeError(f"{unit} failed readiness. Inspect journalctl --user -u {unit}")
        run("systemctl", "--user", "is-active", unit)
        run(binary, "-checkDNS", GATEWAY + ":53")
        yield
    finally:
        run("systemctl", "--user", "stop", unit)


def schema(path):
    # Inspect stopped, checkpointed files without creating journals beside them.
    for suffix in ("-wal", "-shm", "-journal"):
        require(not Path(str(path) + suffix).exists(), "journal remained after stop")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        require(db.execute("PRAGMA quick_check").fetchone() == ("ok",), "SQLite integrity failure")
        return db.execute("PRAGMA user_version").fetchone()[0]


def verify_peer(peer, label, version, candidate=False):
    before = traffic()
    for transport in ("+notcp", "+tcp"):
        for name, blocked in (("ok.test", False), ("blocked.test", True), ("new.test", candidate)):
            reply = run(*peer, "dig", "-r", "@" + GATEWAY, name + ".", "A", transport,
                        "+time=2", "+tries=2", "+noall", "+comments", "+answer")
            status = "NXDOMAIN" if blocked else "NOERROR"
            answered = "192.0.2.10" in reply
            require(f"status: {status}," in reply and answered == (not blocked),
                    f"{label} {transport} {name} unexpected reply: {reply}")
    after = traffic()
    require(after[0] > before[0] and after[1] > before[1], "missing bidirectional tunnel traffic")
    require(int(run("wg", "show", "wg0", "latest-handshakes").split()[1]) > 0, "missing handshake")
    metrics = json.loads(get(8080, "/metrics"))
    require(metrics["database"]["schema_version"] == version, "unexpected live schema")
    print(f"{label} passed · schema {version} · peer UDP and TCP · WireGuard RX/TX {after}", flush=True)


def traffic():
    _, received, sent = run("wg", "show", "wg0", "transfer").split()
    return int(received), int(sent)


def rehearse(peer, root):
    db, backup = root / "state.db", root / "backup.db"
    previous, candidate = root / BASE, root / "candidate"
    config = root / "dnsfilter.yml"
    config.write_text(f"""listen_addr: {GATEWAY}:53
metrics_addr: 127.0.0.1:8080
allowed_clients: [{PEER}/32]
database:
  enabled: true
  path: {db}
resolver_unfiltered:
  protocol: udp
  addr: 127.0.0.1:5353
""")
    old = [previous, "-configFile", config]
    new = [candidate, "-configFile", config]
    version = json.loads(run(candidate, "-version", "-json"))["version"]
    with serving(previous, config):
        run(*old, "-admin", "deny", "blocked.test", "exact")
        verify_peer(peer, BASE, 6)
        run(*new, "-checkGateway", "-wg", "-peer", PEER)
        run(*new, "-checkDatabase")
        run(*new, "-checkPolicy")
    require(schema(db) == 6, "preflight changed the source database")
    run(*old, "-backupDatabase", backup)
    require(schema(backup) == 6, "invalid baseline snapshot")
    with serving(candidate, config):
        run(*new, "-admin", "deny", "new.test", "exact")
        verify_peer(peer, version, 7, candidate=True)
    require(schema(db) == 7, "migration did not persist")
    snapshot, = root.glob("state.db.before-v7-*")
    require(schema(snapshot) == 6, "bad automatic snapshot")
    check = subprocess.run([*old, "-checkDatabase"], capture_output=True, timeout=10)
    require(check.returncode == 1 and b"unsupported database schema 7" in check.stderr,
            "old binary did not refuse schema 7")
    displaced = json.loads(run(*old, "-restoreDatabase", backup))["preserved_database"]
    require(schema(Path(displaced)) == 7 and schema(db) == 6, "invalid restore")
    run(*old, "-checkPolicy")
    with serving(previous, config):
        verify_peer(peer, BASE + " restored", 6)


def isolated(root, parent_net):
    require(os.readlink("/proc/self/ns/net") != parent_net,
            "refusing to configure the parent network")
    require(socket.if_nameindex() == [(1, "lo")], "expected an empty network")
    with subprocess.Popen(["unshare", "--net", "sleep", "180"]) as child:
        try:
            peer = tunnel(child)
            with socketserver.UDPServer(("127.0.0.1", 5353), Upstream) as upstream:
                upstream.queries = 0
                thread = threading.Thread(target=upstream.serve_forever)
                thread.start()
                try:
                    rehearse(peer, root)
                finally:
                    upstream.shutdown()
                    thread.join()
        finally:
            child.terminate()


def main(archive):
    for tool in ("git", "tar", "go", "ip", "wg", "unshare", "nsenter", "dig", "systemd-run", "systemctl"):
        if not shutil.which(tool):
            raise SystemExit(f"WireGuard rehearsal requires {tool}")
    with tempfile.TemporaryDirectory(prefix="dnsfilter-wg-") as work:
        root = Path(work)
        source = root / "baseline"
        source.mkdir()
        data = subprocess.check_output(["git", "archive", "refs/tags/" + BASE])
        subprocess.run(["tar", "-xf", "-", "-C", source], input=data, check=True)
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-o", root / BASE, "./service"],
                       env=dict(os.environ, CGO_ENABLED="0", GOWORK="off"), cwd=source, check=True)
        candidate = root / "candidate"
        with tarfile.open(archive, "r:gz") as package:
            with package.extractfile(archive.name.removesuffix(".tar.gz") + "/dns-filter") as src:
                with candidate.open("xb") as dest:
                    shutil.copyfileobj(src, dest)
        candidate.chmod(0o700)
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                        __file__, "--isolated", work, os.readlink("/proc/self/ns/net")], check=True)


if __name__ == "__main__":
    if sys.argv[1] == "--isolated":
        isolated(Path(sys.argv[2]), sys.argv[3])
    else:
        main(Path(sys.argv[1]))
