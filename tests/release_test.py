"""Black-box checks on the locally rebuilt native archive from make verify-dist."""

import http.client
import json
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
import unittest


class RootNS(socketserver.BaseRequestHandler):
    """Answer only the two loopback readiness probes. No external DNS needed."""

    def handle(self):
        data, sock = self.request
        question = b"\x00\x00\x02\x00\x01"  # . NS IN
        if data[12:17] != question:
            return
        name = b"\x02ns\x04test\x00"
        header = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        record = question + struct.pack("!IH", 60, len(name)) + name
        sock.sendto(header + question + record, self.client_address)
        self.server.queries += 1


def get(port, endpoint):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        client.request("GET", endpoint)
        response = client.getresponse()
        if response.status != 200:
            raise AssertionError(f"{endpoint} returned {response.status}")
        return response.read()
    finally:
        client.close()


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / "dns-filter"
        self.config = self.root / "config.example.yml"
        prefix = f"dnsfilter-{version}-linux-{arch}/"
        expected = {"LICENSE", "dns-filter", "BUILD.txt", "THIRD-PARTY.txt", "config.example.yml",
                    "Containerfile", ".dockerignore", "INSTALL.md"}
        with tarfile.open(archive, "r:gz") as package:
            self.assertCountEqual(package.getnames(), [prefix + name for name in expected])
            with package.extractfile(prefix + "LICENSE") as license_file:
                self.assertEqual(license_file.read(), Path("LICENSE").read_bytes())
            for member in package:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o755 if member.name == prefix + "dns-filter" else 0o644)
            for path in (self.binary, self.config):
                with package.extractfile(prefix + path.name) as src:
                    path.write_bytes(src.read())
                path.chmod(package.getmember(prefix + path.name).mode)

    def cli(self, *args, success=True):
        result = subprocess.run([self.binary, *args], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0 if success else 1, result)
        return result.stdout if success else result.stderr

    def test_build_and_config_compatibility(self):
        info = json.loads(self.cli("-version", "-json"))
        self.assertEqual((info["version"], info["os"], info["arch"]), (version, "linux", arch))
        self.assertEqual(info["schema_version"], 7)
        self.assertIn(version, self.cli("-version"))
        args = ("-configFile", self.config, "-checkConfig")
        self.assertEqual(json.loads(self.cli(*args)), {"listen_addr": "127.0.0.1:5300"})
        # Legacy encrypted resolvers omitted protocol and all optional sections.
        self.config.write_text("""listen_addr: 127.0.0.1:5301
filter_malware: true
whitelist: [example.org]
resolver_unfiltered:
  addr: 192.0.2.1:853
resolver_anti_malware:
  addr: 192.0.2.2:443
  url: https://resolver.example/dns-query
""")
        self.assertEqual(json.loads(self.cli(*args)), {"listen_addr": "127.0.0.1:5301"})
        db = self.root / "future.db"
        with sqlite3.connect(db) as conn:
            conn.execute("PRAGMA user_version=999")
        conn.close()
        db.chmod(0o600)
        before = db.read_bytes()
        with self.config.open("a") as out:
            out.write(f"database:\n  enabled: true\n  path: {db}\n")
        for flag in ("-checkDatabase", "-checkPolicy"):
            error = self.cli("-configFile", self.config, flag, success=False)
            self.assertIn("unsupported database schema", error)
            self.assertEqual(db.read_bytes(), before)

    def test_tagged_configurations(self):
        if not Path(".git").exists() or not shutil.which("git"):
            self.skipTest("source archive without Git history")
        tags = subprocess.check_output(["git", "tag", "--list", "v0.*"], text=True).splitlines()
        if not tags:
            self.skipTest("no historical release tags in this checkout")
        for tag in tags:
            with self.subTest(tag=tag):
                config = subprocess.check_output(["git", "show", f"refs/tags/{tag}:config.yml"])
                self.config.write_bytes(config)
                result = json.loads(self.cli("-configFile", self.config, "-checkConfig"))
                self.assertEqual(result["listen_addr"], "0.0.0.0:53")

    def test_start_probe_stop_restart(self):
        with socketserver.UDPServer(("127.0.0.1", 0), RootNS) as upstream:
            upstream.queries = 0
            thread = threading.Thread(target=upstream.serve_forever, args=(0.02,))
            thread.start()
            try:
                self.exercise_service(upstream.server_address[1])
            finally:
                upstream.shutdown()
                thread.join()
            self.assertEqual(upstream.queries, 4)

    def exercise_service(self, upstream):
        with socket.socket() as dns, socket.socket() as web, socket.socket(type=socket.SOCK_DGRAM) as udp:
            dns.bind(("127.0.0.1", 0))
            udp.bind(dns.getsockname())
            web.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{dns.getsockname()[1]}"
            port = web.getsockname()[1]
            self.config.write_text(f"""listen_addr: {address}
metrics_addr: 127.0.0.1:{port}
resolver_unfiltered:
  protocol: udp
  addr: 127.0.0.1:{upstream}
""")
            self.assertIn("tcp listener failed", self.cli("-configFile", self.config, success=False))
        for _ in range(2):
            process = subprocess.Popen([self.binary, "-configFile", self.config])
            try:
                deadline = time.monotonic() + 5
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        self.assertEqual(get(port, "/health"), b"OK")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    self.fail("service failed to start")
                self.cli("-checkDNS", address)
                metrics = json.loads(get(port, "/metrics"))
                self.assertEqual(metrics["requests_total"], 2)
                for key in ("blocked_total", "errors_total", "cache_hits"):
                    self.assertEqual(metrics[key], 0)
                report = json.loads(get(port, "/diagnostics"))
                self.assertEqual(report["version"], 1)
                self.assertTrue(report["findings"])
                process.terminate()
                self.assertEqual(process.wait(timeout=8), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    archive, version, arch = sys.argv[1:]
    unittest.main(argv=[sys.argv[0]], verbosity=2)
