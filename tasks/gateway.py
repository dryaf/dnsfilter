"""Gateway-side operations. Run via SSH stdin or from private Ansible staging."""
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

BIN = Path("/usr/local/bin/dns_filter")
CONFIG = Path("/etc/dnsfilter.yml")
UNIT = Path("/etc/systemd/system/dns-filter.service")
RESOLVER = Path("/etc/resolv.conf")
DATABASE = Path("/var/lib/dnsfilter/dnsfilter.db")
SETS = Path("/var/backups/dnsfilter")
SERVICE = "dns-filter"
USER = "dnsfilter"
SET_ID = re.compile(r"[0-9]{8}T[0-9]{12}Z")
FILES = {"binary": BIN, "config": CONFIG, "unit": UNIT}
LOCAL = "nameserver 127.0.0.1\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, check=True, timeout=60):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, text=True, env=dict(os.environ, LC_ALL="C"))
    if check and result.returncode:
        for option, step in {
            "-restoreDatabase": "Keep DNS stopped. Preserve the DB and any WAL, SHM or journal. Check the writer lock and disk space.",
            "-checkPolicy": "Check policy compatibility on the saved copy before starting.",
            "-checkGateway": "Check wg0, loopback, external admin credentials and the saved policy.",
            "-checkDNS": "Check DNS on UDP and TCP and inspect the service log.",
        }.items():
            if option in args:
                raise RuntimeError(f"{option} failed. {step}")
        raise RuntimeError(f"{Path(args[0]).name} failed. Check service logs and credentials.")
    return result.stdout.strip()


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def token(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def private(directory):
    st = directory.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077,
            f"Require a private operator-owned directory (0700) at {directory}")


def facts():
    require(Path("/run/systemd/system").is_dir(), "Use a Linux systemd gateway.")
    ip = command("ip", "-j", "address", "show", "dev", "wg0", check=False)
    addrs = [a["local"] for device in json.loads(ip or "[]") if "UP" in device["flags"]
             for a in device["addr_info"] if a["scope"] == "global"]
    rules = command("/usr/sbin/ufw", "status", check=False) if Path("/usr/sbin/ufw").exists() else ""
    files = {}
    for path in [BIN, CONFIG, UNIT, RESOLVER, Path("/etc/machine-id")]:
        if path == RESOLVER and path.is_symlink():
            files[str(path)] = [os.readlink(path), digest(path) if path.is_file() else None]
        elif os.path.lexists(path):
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o022,
                    f"Check file type, owner and write permissions of {path}")
            files[str(path)] = [digest(path), st.st_mode, st.st_gid]
    state = command("systemctl", "is-active", SERVICE, check=False)
    info = dict(arch=platform.machine(), service=state, addresses=addrs,
                binary=BIN.exists(), unit=UNIT.exists(), database=DATABASE.exists(),
                firewall=rules.startswith("Status: active"), config=CONFIG.exists())
    info["identity"] = token([info, files, rules])
    return info


def inventory(include_config=True):
    info = facts()
    # This field travels over SSH only. The controller never logs this object.
    if include_config and CONFIG.exists():
        require(CONFIG.stat().st_size <= 1024 * 1024, "Configuration exceeds 1 MiB.")
        info["yaml"] = CONFIG.read_text()
    info["unfinished"] = [str(x) for x in BIN.parent.glob(".dnsfilter-deploy-*")]
    if SETS.exists():
        private(SETS)
        info["unfinished"].extend(str(x) for x in SETS.iterdir() if x.name.startswith(("pending-", "displaced-")))
    return info


def config_info(binary, config):
    return json.loads(command(binary, "-configFile", config, "-checkConfig"))


def space(directory, required):
    while not directory.exists():
        directory = directory.parent
    require(shutil.disk_usage(directory).free >= required + (8 << 20),
            f"Free at least {required + (8 << 20)} bytes on {directory} before continuing.")


def review(stage, identity, candidate_hash, approved, upgrade):
    info = facts()
    require(info["identity"] == identity and digest(stage / "config.yml") == candidate_hash,
            "Gateway or configuration changed. Review setup again.")
    require(info["binary"] == info["config"] == info["unit"] == (upgrade == "yes"), "Incomplete installation. Use make recover.")
    settings = config_info(stage / "candidate", stage / "config.yml")
    old = config_info(BIN, CONFIG) if info["binary"] else {}
    db = old.get("database_path")
    new = settings.get("database_path")
    require(new in (None, str(DATABASE)) and (not db or db == new),
            "Guided upgrades preserve the standard SQLite path. Review storage manually.")
    require(bool(db) == info["database"], "Database and live YAML disagree. Preserve the state and use make recover.")
    if SETS.exists():
        private(SETS)
    inputs = [identity, candidate_hash, *(digest(stage / item) for item in
                ("candidate", "gateway.py", "web_firewall.py", "unit"))]
    if db:
        import yaml  # Required for verification with the previous release.
        require(not DATABASE.is_symlink() and DATABASE.is_file(), "Expected a private database file.")
        size = DATABASE.stat().st_size
        wal = Path(db + "-wal")
        if wal.exists():
            size += wal.stat().st_size
        space(DATABASE.parent, 3 * size)
        # Bind the review to policy changes, not hourly statistics writes.
        inputs.append(policy_revision())
    else:
        size = 0
    unchanged = (info["service"] == "active" and info["binary"] and
                 all(digest(stage / src) == digest(dest) for src, dest in
                     [("candidate", BIN), ("config.yml", CONFIG), ("unit", UNIT)]) and
                 not RESOLVER.is_symlink() and RESOLVER.read_text() == LOCAL)
    if info["binary"] and not unchanged:
        required = size + sum(p.stat().st_size for p in FILES.values())
        space(SETS, required)
        space(BIN.parent, required + (stage / "candidate").stat().st_size)
    current = token(inputs)
    require(approved == "review" or (approved == current and not unchanged),
            "Reviewed inputs changed. Run make setup again.")
    return dict(token=current, unchanged=unchanged, database=bool(db))


def policy_revision():
    # Keep SQLite parsing and any WAL access under the database owner's UID.
    code = """import sqlite3, sys
from pathlib import Path
p = Path(sys.argv[1])
uri = p.as_uri() + '?mode=ro' + ('' if Path(str(p)+'-wal').exists() else '&immutable=1')
with sqlite3.connect(uri, uri=True) as db:
 print(db.execute('PRAGMA user_version').fetchone()[0], db.execute('SELECT revision FROM settings').fetchone()[0])
"""
    return command("runuser", "-u", USER, "--", "/usr/bin/python3", "-c", code, DATABASE)


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def save(source, dest, mode=0o600):
    # The deployment snapshot comes from a service-owned directory.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src, dest.open("xb") as out:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "Expected a regular recovery file.")
        shutil.copyfileobj(src, out)
        os.fchmod(out.fileno(), mode)
        out.flush()
        os.fsync(out.fileno())


def release(binary):
    # Older builds have no version flag. Prefer their embedded Go VCS revision.
    match = re.search(rb"vcs.revision=([0-9a-f]{40})", binary.read_bytes())
    return match[1].decode() if match else "sha256-" + digest(binary)


def begin(stage):
    SETS.mkdir(mode=0o700, parents=True, exist_ok=True)
    private(SETS)
    target = SETS / ("pending-" + timestamp())
    target.mkdir(mode=0o700)
    for name in FILES:
        save(stage / ("previous-" + name), target / name, 0o700 if name == "binary" else 0o600)
    for name in ("web_firewall.py", "gateway.py"):
        save(stage / name, target / name)
    return target.name


def schema(path):
    with path.open("rb") as db:
        header = db.read(100)
    require(header.startswith(b"SQLite format 3\0") and len(header) == 100, "Invalid SQLite snapshot.")
    return int.from_bytes(header[60:64], "big")


def complete(name, backup, candidate):
    require(name.startswith("pending-") and SET_ID.fullmatch(name[8:]), "Invalid pending recovery location.")
    target = SETS / name
    private(target)
    meta = config_info(target / "binary", target / "config")
    require(bool(backup) == bool(meta.get("database_path")), "Missing or unexpected pre-upgrade snapshot.")
    if backup:
        save(backup, target / "database")
    manifest = dict(format=1, created=name.removeprefix("pending-"), previous=release(target / "binary"),
                    replacement=release(candidate), schema=schema(target / "database") if backup else None,
                    sha256={p.name: digest(p) for p in target.iterdir()})
    with (target / "manifest.json").open("x") as out:
        json.dump(manifest, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    verify_set(target)
    with checked_copy(target, meta, gateway=False):
        pass
    return manifest["created"]


def verify_set(target):
    private(SETS)
    private(target)
    manifest = json.loads((target / "manifest.json").read_text())
    require(manifest["format"] == 1 and target.name.removeprefix("pending-") == manifest["created"],
            "Recovery manifest does not match the selected set.")
    expected = set(FILES) | {"gateway.py", "web_firewall.py"}
    if manifest["schema"] is not None:
        expected.add("database")
    require(set(manifest["sha256"]) == expected and
            {p.name for p in target.iterdir()} == expected | {"manifest.json"}, "Incomplete recovery set.")
    for name in expected:
        p = target / name
        require(not p.is_symlink() and p.is_file() and digest(p) == manifest["sha256"][name],
                f"Recovery checksum mismatch for {name}. Preserve the set for inspection.")
    require(manifest["previous"] == release(target / "binary"), "Saved release identifier mismatch.")
    if "database" in expected:
        require(schema(target / "database") == manifest["schema"], "Saved schema mismatch.")
    return manifest


def publish(name):
    require(name.startswith("pending-") and SET_ID.fullmatch(name[8:]), "Invalid pending recovery location.")
    target = SETS / name
    manifest = verify_set(target)
    published = SETS / manifest["created"]
    require(not published.exists(), "Duplicate recovery timestamp. Keep both sets.")
    target.rename(published)
    # Retain this deployment even if the gateway clock moved backwards.
    for old in [p for p in completed() if p != published][1:]:
        verify_set(old)
        shutil.rmtree(old)


def completed():
    if not SETS.exists():
        return []
    private(SETS)
    return sorted((p for p in SETS.iterdir() if SET_ID.fullmatch(p.name)), reverse=True)


def as_service(binary, config, *args):
    return command("runuser", "-u", USER, "--", binary, "-configFile", config, *args, timeout=180)


def check_journals():
    for suffix in ("-wal", "-shm", "-journal"):
        require(not os.path.lexists(str(DATABASE) + suffix),
                f"Preserve the stopped database directory first. Found {DATABASE}{suffix}.")


def database_identity():
    """Bind the plan to the file, allowing ordinary writes and checkpoints."""
    try:
        info = DATABASE.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077
            and info.st_uid == pwd.getpwnam(USER).pw_uid,
            f"Expected a private regular database owned by {USER} at {DATABASE}.")
    return [info.st_dev, info.st_ino]


@contextlib.contextmanager
def preserve_database(expected):
    """Move a clean, stopped database aside after installing a storage-off config.

    Use the same nonblocking flock as storage.acquire. Leave the lock itself in
    place so future writers use the same inode. Never overwrite an older copy.
    """
    check_journals()
    require(database_identity() == expected, "Database changed. Review recovery again.")
    if expected is None:
        yield ""
        return
    account = pwd.getpwnam(USER)
    with contextlib.ExitStack() as stack:
        directory = os.open(DATABASE.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        require(info.st_uid == account.pw_uid and not info.st_mode & 0o022,
                "Check the database directory owner and permissions.")
        name = DATABASE.name
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            lock = os.open(name + ".lock", flags, dir_fd=directory)
        except FileNotFoundError:
            lock = os.open(name + ".lock", flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
            stack.callback(os.close, lock)
            os.fchown(lock, account.pw_uid, account.pw_gid)
        else:
            stack.callback(os.close, lock)
        info = os.fstat(lock)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == account.pw_uid and not info.st_mode & 0o077,
                "Check the SQLite ownership lock and its permissions.")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("SQLite is busy. Stop the other writer and review recovery again.") from None
        check_journals()
        require(database_identity() == expected, "Database changed. Review recovery again.")
        previous = name + ".previous-" + timestamp()
        # If publishing the files fails, the old YAML may still point at this
        # database. Never leave it pointing at a newly initialized empty file.
        yield str(DATABASE.with_name(previous))
        check_journals()
        require(database_identity() == expected, "Database changed. Review recovery again.")
        os.link(name, previous, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.fsync(directory)
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)
        print("Displaced database", DATABASE.with_name(previous), file=sys.stderr, flush=True)


@contextlib.contextmanager
def checked_copy(target, meta, gateway=True):
    """Run the saved release against a private copy before touching the writer."""
    account = pwd.getpwnam(USER)
    with tempfile.TemporaryDirectory(prefix=".dnsfilter-check-", dir=BIN.parent) as tmp:
        work = Path(tmp)
        os.chown(work, -1, account.pw_gid)
        work.chmod(0o710)
        binary, config = work / "binary", work / "config"
        save(target / "binary", binary, 0o755)
        db = work / "database"
        if meta.get("database_path"):
            import yaml
            require(meta["database_path"] == str(DATABASE), "Nonstandard database path. Review manually.")
            data = yaml.safe_load((target / "config").read_text())
            data["database"]["path"] = str(db)
            config.write_text(yaml.safe_dump(data))
            save(target / "database", db)
            os.chown(db, account.pw_uid, account.pw_gid)
        else:
            save(target / "config", config)
        config.chmod(0o640)
        os.chown(config, -1, account.pw_gid)
        as_service(binary, config, "-checkPolicy")
        if gateway:
            as_service(binary, config, "-checkGateway", "-wg", "-localDNS")
            save(target / "config", work / "original", 0o640)
            os.chown(work / "original", -1, account.pw_gid)
        yield work


def plan(name):
    require(SET_ID.fullmatch(name), "Select a timestamp printed by make recover.")
    target = SETS / name
    manifest = verify_set(target)
    meta = config_info(target / "binary", target / "config")
    require(bool(meta.get("database_path")) == bool(manifest["schema"]), "Snapshot and YAML disagree.")
    require("Requires=wg-quick@wg0.service" in (target / "unit").read_text().splitlines(),
            "Review the previous unit and WireGuard dependency manually.")
    require(not RESOLVER.is_symlink() and RESOLVER.read_text() == LOCAL,
            "Review /etc/resolv.conf before restoring the managed loopback resolver.")
    if manifest["schema"]:
        space(DATABASE.parent, 2 * (target / "database").stat().st_size)
    space(BIN.parent, sum(p.stat().st_size for p in target.iterdir()) + (target / "binary").stat().st_size)
    space(SETS, sum(p.stat().st_size for p in FILES.values() if p.exists()))
    command("python3", target / "web_firewall.py", "check", *web(meta))
    with checked_copy(target, meta):
        pass
    info = facts()
    require(info["service"] in ("active", "inactive", "failed"), "Wait for systemd to settle.")
    current_db = database_identity()
    if info["service"] != "active":
        check_journals()
    return dict(token=token([manifest, info["identity"], current_db]), schema=manifest["schema"],
                current_database=current_db,
                version=manifest["previous"], service=info["service"], web=web(meta))


def web(meta):
    return [meta[k] for k in ("dashboard_addr", "admin_addr") if k in meta]


@contextlib.contextmanager
def replacement(source, dest, mode, group=-1):
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        staged = Path(tmp) / "replacement"
        save(source, staged, mode)
        os.chown(staged, -1, group)
        if dest == BIN:
            command("setcap", "cap_net_bind_service=+ep", staged)
        yield staged


def verify_live():
    meta = config_info(BIN, CONFIG)
    for address in dict.fromkeys([meta["listen_addr"], "127.0.0.1:53"]):
        for attempt in range(3):
            try:
                command(BIN, "-checkDNS", address, timeout=7)
                break
            except RuntimeError:
                if attempt == 2:
                    raise
                time.sleep(1)
    for address in web(meta):
        host, port = address.rsplit(":", 1)
        with socket.create_connection((host.strip("[]"), int(port)), timeout=3):
            pass
    require(command("systemctl", "is-active", SERVICE) == "active", "DNS did not stay active.")


def restore(name, approved):
    review = plan(name)
    require(approved == review["token"], "Recovery inputs changed. Review again.")
    target = SETS / name
    meta = config_info(target / "binary", target / "config")
    displaced = SETS / ("displaced-" + timestamp())
    displaced.mkdir(mode=0o700)
    print(f"Preserving displaced files at {displaced}. Recovery source {target}", file=sys.stderr, flush=True)
    for key, path in FILES.items():
        if path.exists():
            save(path, displaced / key, 0o700 if key == "binary" else 0o600)
    firewall = displaced / "web_firewall.py"
    save(target / "web_firewall.py", firewall)
    # Stage and check all replacement files while the old service can still
    # run. A failed stop or a busy database never publishes a replacement.
    with contextlib.ExitStack() as stack:
        work = stack.enter_context(checked_copy(target, meta))
        gid = pwd.getpwnam(USER).pw_gid
        binary = stack.enter_context(replacement(target / "binary", BIN, 0o755))
        config = stack.enter_context(replacement(target / "config", CONFIG, 0o640, gid))
        unit = stack.enter_context(replacement(target / "unit", UNIT, 0o644))
        command("systemctl", "stop", SERVICE)
        require(database_identity() == review["current_database"], "Database changed. Review recovery again.")
        if review["schema"]:
            result = as_service(work / "binary", work / "original", "-restoreDatabase", work / "database")
            previous = json.loads(result)["preserved_database"]
            if previous:
                print("Displaced database", previous, file=sys.stderr, flush=True)
        else:
            previous = stack.enter_context(preserve_database(review["current_database"]))
        command("python3", firewall, "prepare", *review["web"])
        os.replace(binary, BIN)
        os.replace(config, CONFIG)
        os.replace(unit, UNIT)
    command("systemctl", "daemon-reload")
    as_service(BIN, CONFIG, "-checkGateway", "-wg", "-localDNS")
    as_service(BIN, CONFIG, "-checkPolicy")
    try:
        command("systemctl", "start", SERVICE)
        verify_live()
        command("python3", firewall, "finalize", *review["web"])
    except Exception:
        command("systemctl", "stop", SERVICE)
        raise
    return dict(displaced=str(displaced), restored=str(target), preserved_database=previous)


def main(args):
    action, *options = args
    if action in ("inventory", "status"):
        return inventory(action == "inventory")
    if action == "review":
        return review(Path(__file__).parent, *options)
    if action == "begin":
        return begin(Path(__file__).parent)
    if action == "complete":
        return complete(*options, Path(__file__).parent / "candidate")
    if action == "publish":
        return publish(*options)
    if action == "preserve-new-database":
        stage = Path(__file__).parent
        require(stage.parent == BIN.parent and stage.name.startswith(".dnsfilter-deploy-"),
                "Only a failed guided deployment can run this rollback step.")
        private(stage)
        with preserve_database(database_identity()) as previous:
            return previous
    if action == "sets":
        return [{"name": p.name, "size": sum(f.stat().st_size for f in p.iterdir())} for p in completed()]
    if action == "plan":
        return plan(*options)
    if action == "restore":
        return restore(*options)
    if action == "verify":
        verify_live()
        return True
    raise RuntimeError("Unknown operation.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(json.dumps(main(sys.argv[1:])))
    except RuntimeError as err:
        sys.exit(str(err))
    except ImportError:
        sys.exit("Install python3-yaml on the gateway before checking SQLite recovery.")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        sys.exit(f"Gateway operation failed ({type(err).__name__}). Check permissions and service logs. Preserve staging and recovery files.")
