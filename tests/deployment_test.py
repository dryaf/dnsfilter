"""Exercise actual Ansible staging, activation and recovery against temporary files.

Service management and readiness outcomes are simulated. Configuration validation
uses the real Go binary. Host-only ownership/capability operations are adapted for
an unprivileged local run; no system files or real services are changed.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import re
import shutil
import sqlite3
import socket
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
VALID_CONFIG = """listen_addr: 0.0.0.0:53
resolver_unfiltered:
  protocol: udp
  addr: 127.0.0.1:15354
"""


WG_CONFIG = VALID_CONFIG + "allowed_clients: [10.99.0.0/24]\n"


class DeploymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ansible = shutil.which("ansible-playbook")
        if not cls.ansible:
            raise RuntimeError("ansible-playbook must be on PATH")
        cls.build = tempfile.TemporaryDirectory(prefix="dnsfilter-deploy-build-")
        cls.binary = Path(cls.build.name) / "dns-filter"
        # Simulate the interface only. All candidate checks run in the real Go implementation.
        interface = Path(cls.build.name) / "interfaces.go"
        interface.write_text('package main\nimport "net/netip"\nfunc gatewayAddresses(wg bool) ([]netip.Addr,error) {\n'
                             'return []netip.Addr{netip.MustParseAddr("10.99.0.1")},nil\n}\n')
        overlay = Path(cls.build.name) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(ROOT / "service/interfaces.go"): str(interface)}}))
        subprocess.run(["go", "build", "-overlay", str(overlay), "-o", str(cls.binary), "./service"], cwd=ROOT, check=True)
        cls.addClassCleanup(cls.build.cleanup)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dnsfilter-deploy-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.state_path = self.work / "state.json"
        self.config = self.work / "live.yml"
        self.database = self.work / "state" / "dnsfilter.db"
        self.binary_path = self.work / "live-binary"
        self.unit = self.work / "dns-filter.service"
        self.resolver = self.work / "resolv.conf"
        self.resolver_target = self.work / "original-resolver"
        self.resolver_target.write_text("nameserver 8.8.8.8\n")
        self.resolver.symlink_to(self.resolver_target)
        self.config.write_text(VALID_CONFIG)
        self.config.chmod(0o600)
        self.unit.write_text("previous systemd unit\n")
        self.candidate_config = self.work / "candidate.yml"
        self.candidate_config.write_text(VALID_CONFIG + "# new configuration\n")
        self.candidate_binary = self.work / "candidate-binary"
        self.write_binary(self.binary_path, False)
        self.write_binary(self.candidate_binary, False)
        self.state_path.write_text(json.dumps({
            "running": True, "healthy": True, "enabled": True, "starts": 0,
            "events": [], "config": str(self.config), "resolver": str(self.resolver),
        }))
        self.previous_binary = self.binary_path.read_bytes()
        self.previous_unit = self.unit.read_bytes()
        self.variables = {
            "ansible_python_interpreter": shutil.which("python3"),
            "service_name": "dnsfilter-isolated-test",
            "service_user": pwd.getpwuid(os.getuid()).pw_name,
            "service_group": grp.getgrgid(os.getgid()).gr_name,
            "target_bin": str(self.binary_path),
            "target_config": str(self.config),
            "target_state_dir": str(self.database.parent),
            "target_service_file": str(self.unit),
            "target_resolv_conf": str(self.resolver),
            "local_binary_path": str(self.candidate_binary),
            "local_config_path": str(self.candidate_config),
            "use_local_dns": False, "wg_enabled": False,
            "deployment_components": ["config", "dns"],
            "deployment_probe_retries": 1, "deployment_probe_delay": 0,
            "test_state_path": str(self.state_path),
        }
        (self.work / "templates").symlink_to(ROOT / "templates", target_is_directory=True)
        tasks = self.work / "tasks"
        tasks.mkdir()
        # The isolated playbook must never invoke host UFW.
        firewall = (ROOT / "tasks" / "web_firewall.py").read_text()
        self.ufw = self.work / "ufw"
        (tasks / "web_firewall.py").write_text(firewall.replace('"/usr/sbin/ufw"', repr(str(self.ufw))))
        for name in ["deploy.yml", "preflight.yml", "rollback.yml"]:
            text = (ROOT / "tasks" / name).read_text()
            text = re.sub(r"(?m)^(\s*)systemd:$", r"\1mock_systemd:", text)
            text = re.sub(r"(?m)^(\s*)service_facts:$", r"\1mock_service_facts:", text)
            text = text.replace("become: yes", "become: no")
            text = text.replace("owner: root", "owner: " + self.variables["service_user"])
            text = text.replace("group: root", "group: " + self.variables["service_group"])
            text = text.replace('argv: [setcap, "cap_net_bind_service=+ep", "{{ deployment_stage.path }}/install"]',
                                "argv: [/usr/bin/true]")
            # Probe only the isolated local socket simulating a web listener.
            text = re.sub(r"(?m)^(\s*)host: .*item.rsplit.*$", r"\1host: 127.0.0.1", text)
            (tasks / name).write_text(text)

    def write_binary(self, path, broken):
        script = f"""#!{shutil.which('python3')}
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
state_path = Path({str(self.state_path)!r})
state = json.loads(state_path.read_text())
if any(flag in sys.argv for flag in ['-checkConfig', '-checkPolicy', '-checkGateway', '-checkDatabase', '-backupDatabase', '-restoreDatabase']):
    os.execv({str(self.binary)!r}, [{str(self.binary)!r}] + sys.argv[1:])
elif sys.argv[1] == '-test-start':
    state['healthy'] = not {broken!r} and '# runtime-fail' not in Path(state['config']).read_text()
    if {broken!r} and state.get("first_database"):
        subprocess.run([{str(self.binary)!r}, "-configFile", state["config"], "-offline", "-admin", "list"], check=True)
    if {broken!r} and state.get('database'):
        with sqlite3.connect(state['database']) as db:
            db.execute("UPDATE fixture SET value = 'failed candidate'")
        db.close()
        if state.get('unclean'):
            Path(state['database'] + '-wal').write_bytes(b"unclean")
elif sys.argv[1] == '-checkDNS':
    state['events'].append({{'probe': sys.argv[2], 'resolver': Path(state['resolver']).read_text()}})
    state_path.write_text(json.dumps(state))
    healthy = state.get('foreign_dns') or (state['running'] and state['healthy'])
    sys.exit(0 if healthy and sys.argv[2] != state.get('fail_probe_address') else 1)
state_path.write_text(json.dumps(state))
"""
        path.write_text(script)
        path.chmod(0o755)

    def change_state(self, **values):
        state = json.loads(self.state_path.read_text())
        state.update(values)
        self.state_path.write_text(json.dumps(state))

    def deploy(self, controller=False):
        if controller:
            path = self.work / "build_and_deploy.yml"
            shutil.copyfile(ROOT / "build_and_deploy.yml", path)
            args = ["--extra-vars", json.dumps(self.variables)]
        else:
            playbook = [{"hosts": "localhost", "gather_facts": False,
                         "vars": self.variables,
                         "tasks": [{"import_tasks": "tasks/deploy.yml", "tags": ["always"]}]}]
            path = self.work / "playbook.json"
            path.write_text(json.dumps(playbook))
            args = ["--tags", ",".join(self.variables["deployment_components"])]
        env = dict(os.environ,
                   ANSIBLE_HOME=str(self.work / "ansible-home"),
                   ANSIBLE_LOCAL_TEMP=str(self.work / "controller-tmp"),
                   ANSIBLE_REMOTE_TEMP=str(self.work / "remote-tmp"),
                   ANSIBLE_ACTION_PLUGINS=str(ROOT / "tests" / "ansible_plugins"),
                   ANSIBLE_NOCOLOR="1")
        result = subprocess.run([self.ansible, "-i", "localhost,", "-c", "local", str(path), *args],
                                env=env, text=True, capture_output=True, timeout=90)
        self.output = result.stdout + result.stderr
        self.assertIn("PLAY RECAP", self.output, self.output)
        self.state = json.loads(self.state_path.read_text())
        return result.returncode

    def assert_restored(self):
        self.assertEqual(self.config.read_text(), VALID_CONFIG, self.output)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.binary_path.read_bytes(), self.previous_binary)
        self.assertEqual(self.unit.read_bytes(), self.previous_unit)
        self.assertTrue(self.resolver.is_symlink(), self.output)
        self.assertEqual(self.resolver.readlink(), self.resolver_target)
        self.assertEqual(self.resolver.read_text(), "nameserver 8.8.8.8\n")
        self.assertTrue(self.state["running"], self.output)
        self.assertTrue(self.state["healthy"], self.output)

    def guided_fixture(self):
        self.config.write_text(WG_CONFIG)
        self.candidate_config.write_text(WG_CONFIG + "# upgrade\n")
        self.review_path = self.work / "review.json"
        self.variables.update(deployment_components=["binary", "config", "dns"], wg_enabled=True,
                              use_local_dns=True, deployment_guided=True, guided_upgrade=True,
                              deployment_preflight_only=True, guided_identity="isolated",
                              guided_config_hash=hashlib.sha256(self.candidate_config.read_bytes()).hexdigest(),
                              guided_review_file=str(self.review_path))
        helper = (ROOT / "tasks/gateway.py").read_text()
        adapters = f"""
BIN, CONFIG, UNIT, RESOLVER, SETS = map(Path, {list(map(str, [self.binary_path, self.config, self.unit, self.resolver, self.work / 'sets']))!r})
DATABASE = Path({str(self.database)!r})
FILES = {{"binary": BIN, "config": CONFIG, "unit": UNIT}}
USER = {self.variables["service_user"]!r}
def facts():
    return dict(binary=BIN.exists(), unit=UNIT.exists(), config=CONFIG.exists(), service="active" if BIN.exists() else "inactive", identity="isolated", database=DATABASE.exists())
def as_service(binary, config, *args):
    return command(binary, "-configFile", config, *args)
"""
        (self.work / "tasks/gateway.py").write_text(helper.replace('if __name__ == "__main__":', adapters+'\nif __name__ == "__main__":'))

    def test_guided_fresh_installation(self):
        self.guided_fixture()
        for path in (self.config, self.binary_path, self.unit):
            path.unlink()
        self.change_state(running=False, enabled=False, absent=True)
        self.variables.update(guided_upgrade=False)
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertFalse(self.binary_path.exists())
        review = json.loads(self.review_path.read_text())
        self.variables.update(deployment_preflight_only=False, guided_approval=review["token"])
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(self.state["running"])
        self.assertFalse((self.work / "sets").exists())

    def test_guided_failed_activation_keeps_pending_set(self):
        self.guided_fixture()
        self.write_binary(self.candidate_binary, True)
        self.assertEqual(self.deploy(), 0, self.output)
        review = json.loads(self.review_path.read_text())
        self.variables.update(deployment_preflight_only=False, guided_approval=review["token"])
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Previous deployment restored", self.output)
        pending, = (self.work / "sets").iterdir()
        self.assertTrue(pending.name.startswith("pending-"))
        self.assertEqual(self.config.read_text(), WG_CONFIG)
        self.assertTrue(self.state["healthy"])

    def test_guided_failed_first_database_can_retry(self):
        self.guided_fixture()
        self.change_state(first_database=True)
        self.write_binary(self.candidate_binary, True)
        self.candidate_config.write_text(WG_CONFIG + f"database: {{enabled: true, path: {self.database}}}\n")
        self.variables["guided_config_hash"] = hashlib.sha256(self.candidate_config.read_bytes()).hexdigest()
        self.assertEqual(self.deploy(), 0, self.output)
        review = json.loads(self.review_path.read_text())
        self.variables.update(deployment_preflight_only=False, guided_approval=review["token"])
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Previous deployment restored", self.output)
        self.assertTrue(self.state["healthy"])
        self.assertEqual(self.config.read_text(), WG_CONFIG)
        self.assertFalse(self.database.exists())
        saved, = self.database.parent.glob("dnsfilter.db.previous-*")
        self.assertIn(str(saved), self.output)
        self.assertTrue(saved.read_bytes().startswith(b"SQLite format 3"))
        self.variables.pop("guided_approval")
        self.variables["deployment_preflight_only"] = True
        self.assertEqual(self.deploy(), 0, self.output)

    def test_guided_upgrade_and_unchanged_review(self):
        self.guided_fixture()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.state["starts"], 0)
        review = json.loads(self.review_path.read_text())
        self.variables.update(deployment_preflight_only=False, guided_approval=review["token"])
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.state["starts"], 1)
        saved, = (self.work / "sets").iterdir()
        self.assertEqual((saved / "config").read_text(), WG_CONFIG)
        self.assertEqual((saved / "binary").read_bytes(), self.previous_binary)
        self.assertTrue((saved / "manifest.json").is_file())
        self.variables.pop("guided_approval")
        self.variables["deployment_preflight_only"] = True
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertTrue(json.loads(self.review_path.read_text())["unchanged"])
        self.assertEqual(self.state["starts"], 1)

    def test_guided_change_after_review(self):
        self.guided_fixture()
        self.variables.update(deployment_preflight_only=False, guided_approval="0" * 64)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Reviewed inputs changed", self.output)
        self.assertEqual(self.state["starts"], 0)
        self.assertFalse((self.work / "sets").exists())

    def test_controller_preflight_preserves_local_build(self):
        for name in ["go.mod", "go.sum", "lib", "internal"]:
            (self.work / name).symlink_to(ROOT / name)
        service = self.work / "service"
        service.mkdir()
        for source in (ROOT / "service").glob("*.go"):
            (service / source.name).symlink_to(source)
        existing = service / "dns_filter_linux"
        existing.write_text("developer build")
        self.variables.pop("local_binary_path")
        self.variables["deployment_all_components"] = ["binary", "config", "dns"]
        self.variables.update(deployment_preflight_only="true", wg_required="no")
        self.assertEqual(self.deploy(controller=True), 0, self.output)
        self.assertIn("Gateway checks passed", self.output)
        self.assertIn("Remove the private controller build directory", self.output)
        self.assertEqual(existing.read_text(), "developer build")
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_preflight_fresh_database_without_account(self):
        self.variables.update(deployment_preflight_only=True, service_user="dnsfilter-absent-fixture",
                              deployment_components=["binary", "config", "dns"])
        self.candidate_config.write_text(VALID_CONFIG + f"database: {{enabled: true, path: {self.database}}}\n")
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertIn("Gateway checks passed", self.output)
        self.assertFalse(self.database.parent.exists())
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_reject_existing_database_without_account(self):
        self.enable_database()
        self.variables.update(service_user="dnsfilter-absent-fixture",
                              deployment_components=["binary", "config", "dns"])
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("Set up dnsfilter-absent-fixture", self.output)
        self.assertEqual(self.state["events"], [])

    def test_ufw_inactive_before_activation(self):
        self.variables.update(wg_enabled=True, deployment_components=["binary", "config"])
        self.mock_firewall()
        self.ufw.write_text(self.ufw.read_text().replace("Status: active", "Status: inactive"))
        self.candidate_config.write_text(WG_CONFIG + "dashboard: {enabled: true, listen_addr: '10.99.0.1:80'}\n")
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("Enable UFW with SSH access", self.output)
        self.assertIn("Rejected before live changes.", self.output)
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_preflight_leaves_gateway_untouched(self):
        self.enable_database()
        self.variables.update(deployment_preflight_only=True, wg_enabled=True,
                              deployment_components=["binary", "config", "dns"])
        before = self.database.read_bytes()
        self.mock_firewall()
        with self.candidate_config.open("a") as out:
            out.write("allowed_clients: [10.99.0.0/24]\ndashboard: {enabled: true, listen_addr: '10.99.0.1:80'}\n")
        original = self.config.read_bytes()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertIn("Gateway checks passed", self.output)
        self.assertIn("SQLite migration and stored policy checked", self.output)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(self.binary_path.read_bytes(), self.previous_binary)
        self.assertEqual(self.unit.read_bytes(), self.previous_unit)
        self.assertTrue(self.resolver.is_symlink())
        self.assertEqual(self.state["events"], [])
        self.assertEqual(list(self.work.glob(".dnsfilter-deploy-*")), [])
        self.assertEqual(self.ufw.with_suffix(".log").read_text().splitlines(), ["show added", "status"])

    def test_reject_loopback_only_wireguard(self):
        self.variables.update(wg_enabled=True)
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("allowed_clients", self.output)
        self.assertIn("Rejected before live changes.", self.output)
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_reject_missing_web_address(self):
        self.variables.update(wg_enabled=True, deployment_components=["binary", "config"])
        self.candidate_config.write_text(WG_CONFIG + "dashboard: {enabled: true, listen_addr: '10.88.0.1:80'}\n")
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("web listener 10.88.0.1:80 is unavailable", self.output)
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_invalid_policy_rejected_before_upgrade(self):
        self.enable_database()
        self.variables.update(deployment_components=["binary", "config", "dns"])
        before = self.database.read_bytes()
        with self.candidate_config.open("a") as out:
            out.write("filter_ads: true\nblocklists: {mode: local}\n")
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("Keep upstream mode", self.output)
        self.assertIn("Rejected before live changes.", self.output)
        self.assertEqual(self.state["events"], [])
        self.assertEqual(self.database.read_bytes(), before)

    def test_missing_wireguard_unit_rejected_before_activation(self):
        self.variables.update(wg_enabled=True)
        self.candidate_config.write_text(WG_CONFIG)
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("run make deploy WG=yes", self.output)
        self.assertEqual(self.state["events"], [])
        self.assert_restored()

    def test_web_requires_wireguard(self):
        self.candidate_config.write_text(WG_CONFIG + "dashboard: {enabled: true, listen_addr: '10.99.0.1:80'}\n")
        self.assertNotEqual(self.deploy(), 0)
        self.assertIn("WG=yes", self.output)
        self.assertEqual(self.state["starts"], 0)

    def test_web_firewall_rollback(self):
        self.variables.update(wg_enabled=True, deployment_components=["binary", "config"])
        self.candidate_config.write_text(WG_CONFIG + "dashboard: {enabled: true, listen_addr: '10.99.0.1:80'}\n# runtime-fail\n")
        self.mock_firewall()
        self.assertNotEqual(self.deploy(), 0)
        self.assert_restored()
        self.assertIn("allow in on wg0 to 10.99.0.1 port 80 proto tcp", self.ufw.with_suffix(".log").read_text())
        self.assertEqual(self.ufw.with_suffix(".rules").read_text(), "ufw allow 22/tcp")

    def test_web_enable_and_disable(self):
        self.mock_firewall()
        self.variables.update(wg_enabled=True, deployment_components=["binary", "config"])
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            self.candidate_config.write_text(WG_CONFIG + f"dashboard: {{enabled: true, listen_addr: '10.99.0.1:{port}'}}\n")
            self.assertEqual(self.deploy(), 0, self.output)
            rules = self.ufw.with_suffix(".rules").read_text().splitlines()
            self.assertIn(f"allow in on wg0 to 10.99.0.1 port {port}", rules[0])
            self.assertIn(f"deny to 10.99.0.1 port {port}", rules[1])
            self.assertIn("After=wg-quick@wg0.service", self.unit.read_text())
        self.variables["deployment_components"] = ["config"]
        self.candidate_config.write_text(WG_CONFIG)
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.ufw.with_suffix(".rules").read_text(), "ufw allow 22/tcp")

    def mock_firewall(self):
        self.ufw.write_text("""#!/usr/bin/env python3
from pathlib import Path
import sys
state = Path(__file__).with_suffix('.rules')
rules = state.read_text().splitlines() if state.exists() else ['ufw allow 22/tcp']
args = sys.argv[1:]
if args[0] == 'status':
    print('Status: active')
elif args[0] == 'show':
    print(*rules, sep=chr(10))
elif args[0] == 'insert':
    rules.insert(0, 'ufw ' + ' '.join(args[2:]))
elif args[0] == 'delete':
    rules.remove('ufw ' + ' '.join(args[1:]))
state.write_text(chr(10).join(rules))
with state.with_suffix('.log').open('a') as log:
    print(*args, file=log)
""")
        self.ufw.chmod(0o700)

    def test_invalid_config_never_changes_live_files_or_service(self):
        self.candidate_config.write_text("listen_addr: 127.0.0.1:53\n")
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assert_restored()
        self.assertEqual(self.state["events"], [])
        self.assertEqual(list(self.work.glob(".dnsfilter-deploy-*")), [])

    def test_config_update_switches_dns_only_after_readiness(self):
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.config.read_bytes(), self.candidate_config.read_bytes())
        self.assertEqual(self.binary_path.read_bytes(), self.previous_binary)
        self.assertEqual(self.unit.read_bytes(), self.previous_unit)
        probes = [e for e in self.state["events"] if "probe" in e]
        self.assertTrue(probes, self.output)
        self.assertTrue(all(e["resolver"] == "nameserver 8.8.8.8\n" for e in probes))
        self.assertEqual(self.resolver.read_text(), "nameserver 1.1.1.2\n")
        self.assertEqual(list(self.work.glob(".dnsfilter-deploy-*")), [])

    def test_failed_readiness_restores_config_and_service(self):
        self.candidate_config.write_text(VALID_CONFIG + "# runtime-fail\n")
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assert_restored()
        self.assertIn("Previous deployment restored.", self.output)

    def test_failed_full_upgrade_restores_binary_and_unit(self):
        self.variables["deployment_components"] = ["binary", "config", "dns"]
        self.write_binary(self.candidate_binary, True)
        os.setxattr(self.binary_path, b"user.dnsfilter_test", b"previous metadata")
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assert_restored()
        self.assertIn("Previous deployment restored.", self.output)
        self.assertEqual(os.getxattr(self.binary_path, b"user.dnsfilter_test"), b"previous metadata")

    def test_local_dns_switch_requires_loopback_port_53(self):
        self.variables["use_local_dns"] = True
        self.change_state(fail_probe_address="127.0.0.1:53")
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assert_restored()
        self.assertTrue(any(e.get("probe") == "127.0.0.1:53" for e in self.state["events"]))

    def test_foreign_dns_listener_cannot_hide_failed_service(self):
        self.candidate_config.write_text(VALID_CONFIG + "# runtime-fail\n")
        self.change_state(foreign_dns=True)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assert_restored()
        self.assertIn("Previous deployment restored.", self.output)

    def prepare_first_install(self):
        self.variables["deployment_components"] = ["binary", "config", "dns"]
        for path in [self.binary_path, self.config, self.unit]:
            path.unlink()
        self.change_state(running=False, enabled=False)

    def test_failed_first_install_removes_new_files(self):
        self.prepare_first_install()
        self.write_binary(self.candidate_binary, True)
        self.assertNotEqual(self.deploy(), 0, self.output)
        for path in [self.binary_path, self.config, self.unit]:
            self.assertFalse(path.exists(), self.output)
        self.assertTrue(self.resolver.is_symlink(), self.output)
        self.assertFalse(self.state["running"])
        self.assertFalse(self.state["enabled"])
        self.assertIn("Previous deployment restored.", self.output)

    def check_incomplete_first_install(self, **failure):
        self.prepare_first_install()
        self.variables["use_local_dns"] = True
        self.change_state(fail_probe_address="127.0.0.1:53", **failure)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Deployment failed and rollback was incomplete.", self.output)
        self.assertNotIn("Previous deployment restored.", self.output)
        self.assertTrue(self.unit.exists(), self.output)
        self.assertTrue(self.resolver.is_symlink())
        self.assertEqual(len(list(self.work.glob(".dnsfilter-deploy-*/previous-resolver"))), 1)

    def test_failed_first_install_stop_error_retains_recovery_files(self):
        self.check_incomplete_first_install(fail_stop=True)
        self.assertTrue(self.state["running"])

    def test_failed_first_install_checks_service_stopped(self):
        self.check_incomplete_first_install(stay_running=True)
        self.assertTrue(self.state["running"])

    def test_failed_first_install_checks_for_lingering_process(self):
        self.write_binary(self.candidate_binary, True)
        self.check_incomplete_first_install(stay_running=True)
        self.assertFalse(self.state["healthy"])
        self.assertTrue(self.state["running"])

    def test_failed_first_install_checks_service_disabled(self):
        self.check_incomplete_first_install(stay_enabled=True)
        self.assertTrue(self.state["enabled"])

    def test_rollback_restores_previously_stopped_service(self):
        self.change_state(running=False, enabled=False)
        self.candidate_config.write_text(VALID_CONFIG + "# runtime-fail\n")
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Previous deployment restored.", self.output)
        self.assertFalse(self.state["running"])
        self.assertFalse(self.state["enabled"])

    def test_incomplete_rollback_retains_recovery_files(self):
        self.candidate_config.write_text(VALID_CONFIG + "# runtime-fail\n")
        self.change_state(fail_rollback=True)
        self.assertNotEqual(self.deploy(), 0, self.output)
        backups = list(self.work.glob(".dnsfilter-deploy-*/previous-config"))
        self.assertEqual(len(backups), 1, self.output)
        self.assertEqual(backups[0].read_text(), VALID_CONFIG)
        self.assertIn("rollback was incomplete", self.output)

    def enable_database(self, version=1):
        self.database.parent.mkdir(mode=0o700)
        self.database.touch(mode=0o600)
        with sqlite3.connect(self.database) as db:
            db.executescript((ROOT / "internal/storage/migrations/001_schema.sql").read_text())
            db.execute("INSERT INTO schema_migrations VALUES (1, 123)")
            db.execute(f"PRAGMA user_version={version}")
            db.execute("CREATE TABLE fixture (value TEXT)")
            db.execute("INSERT INTO fixture VALUES ('original')")
        db.close()
        config = VALID_CONFIG + f"database:\n  enabled: true\n  path: {self.database}\n"
        self.config.write_text(config)
        self.candidate_config.write_text(config + "# updated\n")
        self.change_state(database=str(self.database))

    def test_incompatible_database_rejected_before_activation(self):
        self.enable_database(version=999)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Rejected before live changes.", self.output)
        self.assertEqual(self.state["events"], [])

    def test_config_only_preserves_state(self):
        self.enable_database()
        before = self.database.read_bytes()
        self.assertEqual(self.deploy(), 0, self.output)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(self.database.parent.stat().st_mode & 0o777, 0o700)

    def test_failed_database_recovery_retains_snapshot(self):
        self.enable_database()
        self.change_state(unclean=True)
        self.variables["deployment_components"] = ["binary", "config", "dns"]
        self.write_binary(self.candidate_binary, True)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("rollback was incomplete", self.output)
        backups = list(self.database.parent.glob("*.dnsfilter-deploy-*"))
        self.assertEqual(len(backups), 1, self.output)
        self.assertIn(str(backups[0]), self.output)
        with sqlite3.connect(backups[0]) as db:
            self.assertEqual(db.execute("SELECT value FROM fixture").fetchone()[0], "original")
        db.close()
        self.assertFalse(self.state["running"])

    def test_failed_upgrade_restores_database_and_preserves_candidate(self):
        self.enable_database()
        self.variables["deployment_components"] = ["binary", "config", "dns"]
        self.write_binary(self.candidate_binary, True)
        self.assertNotEqual(self.deploy(), 0, self.output)
        self.assertIn("Previous deployment restored.", self.output)
        preserved = list(self.database.parent.glob("dnsfilter.db.previous-*"))
        self.assertEqual(len(preserved), 1, self.output)
        for path, expected in [(self.database, "original"), (preserved[0], "failed candidate")]:
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT value FROM fixture").fetchone()[0], expected)
            db.close()
        self.assertEqual(list(self.database.parent.glob("*.dnsfilter-deploy-*")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
