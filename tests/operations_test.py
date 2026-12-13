"""Private controller fixtures and recovery with a real, local SQLite database."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tasks"))
import controller as ui
import gateway as host


class GuidedTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copy(ROOT / "config.yml", self.root)
        for override in (patch.object(ui, "ROOT", self.root), patch.object(ui, "TTY", False),
                         patch.dict(os.environ, {"WG_NETWORK": "10.99.0.0/24", "PEER": "10.99.0.2",
                                                 "CONFIG_SOURCE": "", "SETUP_CONFIG": ""})):
            override.start()
            self.addCleanup(override.stop)

    def test_setup_defaults_and_no_clobber(self):
        text, peer = ui.candidate((self.root / "config.yml").read_text(), "10.99.0.1", False)
        cfg = ui.parse(text)
        self.assertEqual(peer, "10.99.0.2")
        self.assertFalse({"database", "dashboard", "blocklists", "profiles"}.intersection(cfg))
        self.assertEqual(cfg["allowed_clients"], ["10.99.0.0/24"])
        first = ui.preserve(text, None)
        second = ui.preserve(text + "# updated", None)
        self.assertNotEqual(first, second)
        self.assertEqual(first.read_text(), text)
        self.assertEqual(first.stat().st_mode & 0o777, 0o600)
        self.assertEqual(ui.preserve(text, first), first)

    def test_review_only_and_cancel(self):
        class Fixture:
            target = "tester@gateway"
            calls = []

            def operation(self, action):
                assert action == "inventory"
                return dict(arch="aarch64", service="inactive", addresses=["10.99.0.1"], config=False,
                            binary=False, database=False, unit=False, unfinished=[], identity="isolated", firewall=False)

            def play(self, path, variables):
                self.calls.append(variables["deployment_preflight_only"])
                Path(variables["guided_review_file"]).write_text(json.dumps(dict(unchanged=False, token="abc123")))

        target = Fixture()
        with patch.object(ui, "prerequisites"), patch.object(ui, "local_check"), contextlib.redirect_stdout(io.StringIO()):
            ui.setup(target, "install")
            with patch.object(ui, "TTY", True), patch("builtins.input", return_value=""):
                ui.setup(target, "install")
        self.assertEqual(target.calls, [True, True])

    def test_noninteractive_recovery_explains_storage_off_without_restoring(self):
        selected = "20261212T120000000000Z"

        class Fixture:
            target = "tester@gateway"

            def doctor(self):
                return 0

            def operation(self, action, *args):
                return {
                    ("status",): dict(service="active", addresses=["10.99.0.1"], unfinished=[]),
                    ("sets",): [dict(name=selected, size=1)],
                    ("plan", selected): dict(version="previous", schema=0, current_database=[1, 2],
                                             web=[], token="0123456789abcdef"),
                }[(action, *args)]

        out = io.StringIO()
        with patch.dict(os.environ, {"RECOVERY_SET": selected}), contextlib.redirect_stdout(out):
            ui.recover(Fixture())
        self.assertIn("SQLite will be disabled", out.getvalue())
        self.assertIn(f"{ui.DB}.previous-<timestamp>", out.getvalue())
        self.assertIn("empty database", out.getvalue())

    def test_conflict_and_redaction(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(RuntimeError):
            ui.choose_source("whitelist: [secret.example]", "whitelist: [other.example]")
        self.assertNotIn("secret", out.getvalue())
        with self.assertRaises(RuntimeError):
            ui.parse("allowed_clients: []\nallowed_clients: [10.99.0.0/24]")
        with self.assertRaises(RuntimeError):
            ui.Gateway("user@host; bad", "22")

    def test_input_changes_and_noop(self):
        stage = self.root
        for name in ("unit", "candidate", "gateway.py", "web_firewall.py"):
            (stage / name).write_text(name)
        (stage / "resolver").write_text(host.LOCAL)
        facts = dict(identity="test", service="active", config=True, binary=True, unit=True, database=False)
        with patch.multiple(host, BIN=stage / "candidate", CONFIG=stage / "config.yml", UNIT=stage / "unit",
                            RESOLVER=stage / "resolver", SETS=stage / "sets"), patch.object(host, "facts", return_value=facts), patch.object(host, "config_info", return_value={}):
            checksum = host.digest(stage / "config.yml")
            self.assertTrue(host.review(stage, "test", checksum, "review", "yes")["unchanged"])
            for changed in [("other", checksum), ("test", "different")]:
                with self.assertRaises(RuntimeError):
                    host.review(stage, *changed, "review", "yes")


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.binary = Path(build.name) / "dns-filter"
        subprocess.run(["go", "build", "-o", cls.binary, "./service"], cwd=ROOT, check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        work = Path(temp.name)
        self.work = work
        binary = work / "live"
        shutil.copy(self.binary, binary)
        config = work / "live.yml"
        db = work / "state" / "dns.db"
        unit = work / "unit"
        unit.write_text("Requires=wg-quick@wg0.service\n")
        resolver = work / "resolver"
        resolver.write_text(host.LOCAL)
        paths = dict(binary=binary, config=config, unit=unit)
        overrides = patch.multiple(host, BIN=binary, CONFIG=config, DATABASE=db, UNIT=unit,
                                   RESOLVER=resolver, SETS=work / "sets", FILES=paths,
                                   USER=pwd.getpwuid(os.getuid()).pw_name)
        overrides.start()
        self.addCleanup(overrides.stop)
        config.write_text(f"""listen_addr: 0.0.0.0:53
allowed_clients: [10.99.0.0/24]
resolver_unfiltered: {{protocol: udp, addr: '127.0.0.1:55353'}}
database: {{enabled: true, path: {db}}}
profiles: {{enabled: true}}
blocklists: {{import_dir: {work}}}
""")
        (work / "feed").write_text("blocked.example\n")
        (work / "profiles").write_text(
            "profiles:\n  - id: work\n    primary: unfiltered\n"
            "    rules: [{domain: games.example, scope: suffix, action: deny, schedule: 'mon,wed@22:00-07:00'}]\n"
            "assignments: [{profile: work, cidr: 10.99.0.2/32}]\n"
        )
        for args in [("add", "fixture", "domains", "file:feed"), ("refresh", "fixture"), ("enable", "fixture")]:
            self.admin(*args)
        preview = self.admin("profile-preview", work / "profiles")
        self.admin("profile-apply", work / "profiles", str(preview["revision"]), preview["sha256"])
        self.profiles = self.admin("profiles")
        self.lists = self.admin("list")
        self.snapshot = work / "pre-migration"
        host.command(binary, "-configFile", config, "-backupDatabase", self.snapshot)
        for name, path in paths.items():
            shutil.copyfile(path, work / ("previous-" + name))
        shutil.copyfile(ROOT / "tasks/gateway.py", work / "gateway.py")
        (work / "web_firewall.py").write_text("# isolated fixture")
        self.actions = []
        original = host.command

        def command(*args, **kwargs):
            if args[0] in ("systemctl", "setcap"):
                self.actions.append(args[1])
                return "active"
            if args[0] == "runuser":
                args = args[4:]
                if "-checkGateway" in args:
                    args = (*args[:3], "-checkPolicy")
            return original(*args, **kwargs)

        for mock in [patch.object(host, "command", side_effect=command),
                     patch.object(host, "facts", side_effect=lambda: dict(
                         identity="isolated", service="inactive", binary=True, unit=True,
                         config=True, database=host.DATABASE.exists())),
                     patch.object(host, "verify_live")]:
            mock.start()
            self.addCleanup(mock.stop)

    def admin(self, *args):
        return json.loads(host.command(host.BIN, "-configFile", host.CONFIG, "-offline", "-admin", *args))

    def publish(self, storage=True):
        if not storage:
            config = host.CONFIG.read_text().split("database:", 1)[0]
            (self.work / "previous-config").write_text(config)
        pending = host.begin(self.work)
        name = host.complete(pending, self.snapshot if storage else "", host.BIN)
        host.publish(pending)
        return name

    def review_again(self):
        shutil.copy(host.BIN, self.work / "candidate")
        shutil.copyfile(host.CONFIG, self.work / "config.yml")
        return host.review(self.work, "isolated", host.digest(self.work / "config.yml"), "review", "yes")

    def test_restore_before_sqlite_then_review_and_reenable(self):
        name = self.publish(storage=False)
        before = host.DATABASE.read_bytes()
        plan = host.plan(name)
        self.assertIsNone(plan["schema"])
        self.assertTrue(plan["current_database"])
        self.assertEqual(host.DATABASE.read_bytes(), before)
        self.assertFalse(self.actions)
        result = host.restore(name, plan["token"])
        self.assertFalse(host.DATABASE.exists())
        saved = Path(result["preserved_database"])
        self.assertEqual(saved.parent, host.DATABASE.parent)
        self.assertTrue(saved.name.startswith(host.DATABASE.name + ".previous-"))
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(saved.read_bytes(), before)
        self.assertFalse(self.review_again()["database"])
        # A later opt-in starts empty. The displaced policy is still restorable.
        host.CONFIG.write_text((Path(result["displaced"]) / "config").read_text())
        self.assertEqual(self.admin("list"), [])
        host.command(host.BIN, "-configFile", host.CONFIG, "-restoreDatabase", saved)
        self.assertEqual(self.admin("profiles"), self.profiles)
        self.assertEqual(self.admin("list"), self.lists)

    def test_restore_without_sqlite_cannot_bypass_lock_or_journals(self):
        name = self.publish(storage=False)
        before = host.DATABASE.read_bytes()
        plan = host.plan(name)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(host.DATABASE) + suffix)
            sidecar.write_bytes(b"unfinished")
            with self.assertRaisesRegex(RuntimeError, "Preserve"):
                host.restore(name, plan["token"])
            self.assertEqual(sidecar.read_bytes(), b"unfinished")
            sidecar.unlink()
        self.assertFalse(self.actions)
        with Path(str(host.DATABASE) + ".lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, "busy"):
                host.restore(name, plan["token"])
        self.assertEqual(host.DATABASE.read_bytes(), before)
        self.assertNotIn("start", self.actions)
        self.assertFalse(list(host.DATABASE.parent.glob("*.previous-*")))

    def test_reject_changed_database_and_unsafe_paths(self):
        name = self.publish(storage=False)
        plan = host.plan(name)
        original = host.DATABASE.rename(host.DATABASE.with_name("original"))
        host.DATABASE.symlink_to(original)
        with self.assertRaisesRegex(RuntimeError, "regular database"):
            host.restore(name, plan["token"])
        host.DATABASE.unlink()
        shutil.copy(original, host.DATABASE)
        with self.assertRaisesRegex(RuntimeError, "inputs changed"):
            host.restore(name, plan["token"])
        self.assertFalse(self.actions)
        self.assertEqual(host.DATABASE.read_bytes(), original.read_bytes())

    def test_restore_with_storage_already_off(self):
        name = self.publish(storage=False)
        host.DATABASE.rename(host.DATABASE.with_name("original"))
        plan = host.plan(name)
        self.assertIsNone(plan["current_database"])
        result = host.restore(name, plan["token"])
        self.assertEqual(result["preserved_database"], "")
        self.assertFalse(host.DATABASE.exists())
        self.assertFalse(self.review_again()["database"])

    def test_interrupted_storage_off_restore_keeps_original_database(self):
        name = self.publish(storage=False)
        before = host.DATABASE.read_bytes()
        plan = host.plan(name)
        with patch.object(host.os, "replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            host.restore(name, plan["token"])
        self.assertEqual(host.DATABASE.read_bytes(), before)
        self.assertNotIn("start", self.actions)
        self.assertEqual(self.admin("profiles"), self.profiles)

    def test_unexplained_database_still_blocks_setup(self):
        host.CONFIG.write_text(host.CONFIG.read_text().split("database:", 1)[0])
        before = host.DATABASE.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "Database and live YAML disagree"):
            self.review_again()
        self.assertEqual(host.DATABASE.read_bytes(), before)

    def test_preservation_cannot_overwrite_an_earlier_copy(self):
        before = host.DATABASE.read_bytes()
        existing = host.DATABASE.with_name("dns.db.previous-fixed")
        existing.write_bytes(b"older copy")
        with patch.object(host, "timestamp", return_value="fixed"), self.assertRaises(FileExistsError):
            with host.preserve_database(host.database_identity()):
                pass
        self.assertEqual(existing.read_bytes(), b"older copy")
        self.assertEqual(host.DATABASE.read_bytes(), before)

    def test_recovery(self):
        name = self.publish()
        path = host.SETS / name
        self.assertNotIn("blocked.example", (path / "manifest.json").read_text())
        self.admin("disable", "fixture")
        (self.work / "profiles").write_text("profiles: [{id: alternate, primary: unfiltered}]\nassignments: []\n")
        preview = self.admin("profile-preview", self.work / "profiles")
        self.admin("profile-apply", self.work / "profiles", str(preview["revision"]), preview["sha256"])
        plan = host.plan(name)
        self.assertEqual(plan["schema"], 7)
        with self.assertRaises(RuntimeError):
            host.restore(name, "invalid")
        self.assertFalse(self.actions)
        host.restore(name, plan["token"])
        self.assertIn("start", self.actions)
        self.assertEqual(self.admin("profiles"), self.profiles)
        self.assertEqual(self.admin("list"), self.lists)
        self.assertTrue(list(host.DATABASE.parent.glob("*.previous-*")))
        with (path / "database").open("ab") as out:
            out.write(b"bad")
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            host.plan(name)

    def test_interrupted_restore_preserves_displaced_files(self):
        name = self.publish()
        review = host.plan(name)
        with patch.object(host.os, "replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            host.restore(name, review["token"])
        self.assertIn("stop", self.actions)
        self.assertNotIn("start", self.actions)
        displaced, = host.SETS.glob("displaced-*")
        self.assertEqual((displaced / "config").read_bytes(), host.CONFIG.read_bytes())
        self.assertTrue(list(host.DATABASE.parent.glob("*.previous-*")))
        host.verify_set(host.SETS / name)

    def test_rotation_and_failed_restore(self):
        pending = host.begin(self.work)
        names = [self.publish() for _ in range(3)]
        self.assertEqual([p.name for p in host.completed()], names[:0:-1])
        self.assertTrue((host.SETS / pending).is_dir())
        plan = host.plan(names[-1])
        journal = Path(str(host.DATABASE) + "-journal")
        journal.write_bytes(b"unfinished")
        journal.chmod(0o600)
        with self.assertRaises(RuntimeError):
            host.restore(names[-1], plan["token"])
        self.assertEqual(journal.read_bytes(), b"unfinished")
        self.assertNotIn("start", self.actions)
        self.assertFalse(any(host.SETS.glob("displaced-*")))
        self.assertNotIn("stop", self.actions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
