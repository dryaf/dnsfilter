"""Interactive WireGuard setup, diagnosis and recovery over authenticated SSH."""
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tasks/gateway.py"
SERVICE = ["/usr/local/bin/dns_filter", "-configFile", "/etc/dnsfilter.yml"]
AS_USER = ["runuser", "-u", "dnsfilter", "--", *SERVICE]
DB = "/var/lib/dnsfilter/dnsfilter.db"
SETS = "/var/backups/dnsfilter"
TTY = sys.stdin.isatty() and sys.stdout.isatty()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ask(label, default=""):
    if not TTY:
        return default
    return input(label + (f" [{default}]" if default else "") + " > ").strip() or default


def yes(label):
    return ask(label + " (y/N)").lower() in ("yes", "y")


def prerequisite(name, step):
    require(shutil.which(name), f"Missing {name}. {step}")


def prerequisites():
    prerequisite("go", "Install Go 1.27.5 or later and add its bin directory to PATH.")
    prerequisite("ansible-playbook", "Run sudo apt install ansible python3-yaml on the controller.")
    prerequisite("ansible-doc", "Run sudo apt install ansible on the controller.")
    result = subprocess.run(["ansible-doc", "-t", "module", "community.general.ufw"], capture_output=True)
    require(result.returncode == 0 and result.stdout, "Run ansible-galaxy collection install community.general")
    try:
        import yaml
    except ImportError:
        raise RuntimeError("Run sudo apt install python3-yaml on the controller.") from None


class Gateway:
    def __init__(self, target, port):
        require(re.fullmatch(r"[a-zA-Z_][\w.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*", target),
                "Set SSH_HOST=user@gateway in .env or on the command line.")
        require(port.isdecimal() and 1 <= int(port) <= 65535, "Set SSH_PORT to the SSH port (usually 22).")
        self.target, self.port = target, port
        self.user, self.host = target.split("@")

    def ssh(self, args, data=None, check=True):
        prefix = [] if self.user == "root" else ["sudo", "-n", "--"]
        result = subprocess.run(["ssh", "-oBatchMode=yes", "-oConnectTimeout=10", "-oStrictHostKeyChecking=yes",
                                 "-p", self.port, self.target, shlex.join(prefix + args)],
                                input=data or "", text=True, capture_output=True)
        require(result.returncode != 255, f"Verify the host key and key login with ssh -p {self.port} {self.target}")
        if result.returncode and "sudo:" in result.stderr:
            raise RuntimeError("Use a deployment account with noninteractive sudo. Check sudo -n true over SSH.")
        if data and result.stderr:
            print(result.stderr.strip(), file=sys.stderr)
        require(not check or result.returncode == 0,
                "Check Python 3, iproute2, systemd and noninteractive sudo on the target.")
        return result

    def operation(self, *args):
        return json.loads(self.ssh(["python3", "-I", "-", *args], HELPER.read_text()).stdout)

    def doctor(self, json_output=False, probe=False):
        args = AS_USER + ["-doctor", "-wg"]
        if json_output:
            args.append("-json")
        if probe:
            args.append("-probe")
        result = self.ssh(args, check=False)
        if result.stdout:
            print(result.stdout, end="")
        else:
            print("Doctor unavailable. Check the service account and install v0.9.0 or later.", file=sys.stderr)
            return None
        return result.returncode

    def play(self, path, variables):
        cmd = ["ansible-playbook", "build_and_deploy.yml", "-i", self.host + ",", "-u", self.user,
               "-e", json.dumps(dict(variables, ansible_port=int(self.port), wg_required="yes",
                                    deployment_guided=True, use_local_dns=True))]
        env = dict(os.environ, DNSFILTER_CONFIG=str(path), ANSIBLE_HOST_KEY_CHECKING="True", ANSIBLE_NOCOLOR="1")
        result = subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=True)
        if result.returncode:
            # Never stream task arguments, YAML parser diagnostics or upstream errors.
            log = result.stdout + result.stderr
            for hint in ("Previous deployment restored.", "Rejected before live changes.",
                         "rollback was incomplete", "Gateway or configuration changed", "Reviewed inputs changed",
                         "Enable UFW with SSH access", "Install and enable UFW with SSH access",
                         "Check dashboard.admin credentials", "check dashboard.admin credentials",
                         "Database and live YAML disagree", "Nonstandard database path", "Missing or unexpected pre-upgrade snapshot"):
                if hint in log:
                    print(hint)
            for key, advice in {
                "Install python3-yaml": "Run sudo apt install python3-yaml on the gateway for SQLite recovery checks.",
                "Free at least": "Check df -h /var/backups /var/lib /usr/local/bin on the gateway.",
                "Keep upstream mode": "Stay in upstream mode until -admin list confirms every enabled default list has entries.",
                "requires database.enabled": "Enable SQLite for the requested features.",
                "before deploying the dashboard": "Verify SSH access before enabling UFW separately.",
                "Guided upgrades preserve": "Keep the current database enabled at the standard path.",
            }.items():
                if key in log:
                    print(advice)
            for item in sorted(set(re.findall(r"/(?:usr/local/bin/\.dnsfilter-deploy-|var/backups/dnsfilter/pending-|var/lib/dnsfilter/dnsfilter\.db\.(?:\.dnsfilter-deploy-|previous-))[\w-]+", log))):
                print("Preserve", item)
            if re.search(r"TASK \[Publish and rotate[^\n]*\n(?:[^\n]*\n){0,3}?(?:fatal|failed):", log):
                print("Check live DNS and the recovery set. Activation finished but publication failed.")
            tasks = re.findall(r"TASK \[([^\]]+)\]", log)
            for task in tasks:
                if task + "." in log:
                    print("Check", task)
                    break
            raise RuntimeError(f"Check make preflight WG=yes DNSFILTER_CONFIG={shlex.quote(str(path))} and make recover.")


def parse(text):
    import yaml
    class UniqueLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            mapping = super().construct_mapping(node, deep)
            require(len(mapping) == len(node.value), "Duplicate YAML keys. Fix the selected file before continuing.")
            return mapping

    require(len(text) <= 1024 * 1024, "Configuration exceeds 1 MiB.")
    try:
        value = yaml.load(text, Loader=UniqueLoader)
    except yaml.YAMLError:
        raise RuntimeError("Invalid YAML. Review the selected file privately with make check WG=yes.") from None
    require(isinstance(value, dict), "Expected a YAML configuration mapping.")
    return value


def changes(old, new):
    # Only show field names from a fixed allowlist, even for malformed inputs.
    known = ("listen_addr", "allowed_clients", "metrics_addr", "dashboard", "database", "statistics",
             "profiles", "blocklists", "filter_malware", "filter_porn", "filter_ads", "whitelist",
             "cache_size", "request_timeout")
    changed = {k for k in old.keys() | new.keys() if old.get(k) != new.get(k)}
    for field in known:
        if field in changed:
            print(" + " if field not in old else " - " if field not in new else " ~ ", field)
    if changed.difference(known):
        print(" ~  resolver or other private settings (values hidden)")
    if not changed:
        print("No settings changed.")


def choose_source(local, remote):
    if local and remote and parse(local) != parse(remote):
        print("Gateway → local differences (values hidden)")
        changes(parse(remote), parse(local))
        choice = os.getenv("CONFIG_SOURCE") or ask("Use local or gateway settings?")
        require(choice in ("gateway", "local"), "Choose CONFIG_SOURCE=local or CONFIG_SOURCE=gateway explicitly.")
        return local if choice == "local" else remote
    return local or remote or (ROOT / "config.yml").read_text()


def network(value):
    try:
        return str(ipaddress.ip_network(value))
    except ValueError:
        raise RuntimeError("Enter network CIDRs such as 10.99.0.0/24 or a single peer such as 10.99.0.2/32.") from None


def endpoint(addr, port):
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


def features(cfg, address, installed):
    dashboard = cfg.get("dashboard", {})
    admin = dashboard.get("admin", {})
    lists = cfg.get("blocklists", {})
    print("New installations start with upstream filtering. SQLite stores policy locally. Statistics are opt-in.")
    if not dashboard.get("enabled") and yes("Enable a private HTTP dashboard on wg0 port 80? Recent peer activity stays in memory"):
        dashboard.update(enabled=True, listen_addr=endpoint(address, 80))
        cfg["dashboard"] = dashboard
    if not lists.get("seed_presets") and lists.get("mode", "upstream") == "upstream":
        if yes("Preload HaGeZi Normal via HTTPS with SQLite and scheduled refresh? Keep upstream filtering for now"):
            cfg.setdefault("database", {})["enabled"] = True
            cfg.setdefault("blocklists", {}).update(mode="upstream", seed_presets=["hagezi-normal"])
    elif installed and lists.get("mode", "upstream") == "upstream" and lists.get("seed_presets"):
        print("Switch only after -admin list shows an active default list with entries. The gateway checks this again.")
        mode = ask("Ads mode · upstream, hybrid (both) or local (lists only)", "upstream")
        require(mode in ("upstream", "local", "hybrid"), "Choose upstream, local or hybrid.")
        lists["mode"] = mode
    if not cfg.get("profiles", {}).get("enabled") and yes("Enable profiles? SQLite saves policies and assigned peer networks"):
        cfg.setdefault("database", {})["enabled"] = True
        cfg.setdefault("profiles", {})["enabled"] = True
    if not admin.get("enabled"):
        if not installed or not dashboard.get("enabled"):
            print("Administration requires the dashboard and separately provisioned credentials. See docs/dashboard.md and rerun setup after installation.")
        elif yes("Enable HTTPS administration? Requires SQLite and existing hash, certificate and key in /etc/dnsfilter"):
            cfg.setdefault("database", {})["enabled"] = True
            peer = ipaddress.ip_address(ask("Single administrator VPN IP"))
            admin.update(enabled=True, allowed_clients=[f"{peer}/{peer.max_prefixlen}"],
                         listen_addr=endpoint(address, 8443), origin="https://" + ask("Admin DNS hostname") + ":8443")
            for key, name in (("password_hash_file", "admin.hash"), ("tls_cert_file", "admin.crt"), ("tls_key_file", "admin.key")):
                admin.setdefault(key, "/etc/dnsfilter/" + name)
            dashboard["admin"] = admin


def candidate(source, address, installed):
    import yaml
    original = parse(source)
    cfg = copy.deepcopy(original)
    print("The gateway address is the DNS destination. Allow only peer networks, for example 10.99.0.0/24.")
    previous = ",".join(cfg.get("allowed_clients") or [])
    raw = os.getenv("WG_NETWORK") or ask("Allowed peer CIDRs, comma separated", previous)
    require(raw, "Specify WG_NETWORK with your actual peer CIDRs.")
    cfg["allowed_clients"] = [network(item.strip()) for item in raw.split(",")]
    peer = os.getenv("PEER") or ask("Test peer IP (optional)")
    if peer:
        require(str(ipaddress.ip_address(peer)) != address, "Use a client address for PEER.")
    if not installed or yes("Review optional features? Existing features stay enabled"):
        features(cfg, address, installed)
    if not installed:
        require(cfg.get("blocklists", {}).get("mode", "upstream") == "upstream", "Preload in upstream mode first.")
    return (source if original == cfg else yaml.safe_dump(cfg, sort_keys=False)), peer


def preserve(text, selected):
    if selected and selected.read_bytes() == text.encode():
        return selected
    path = ROOT / "config.local.yml"
    with tempfile.NamedTemporaryFile(dir=ROOT, prefix=".setup-wg-", delete=False) as f:
        temp = Path(f.name)
        f.write(text.encode())
    try:
        try:
            os.link(temp, path)
        except FileExistsError:
            path = ROOT / ("config.local." + temp.name.split("-")[-1] + ".yml")
            os.link(temp, path)
    finally:
        temp.unlink()
    return path


def local_check(path, peer):
    result = subprocess.run(["go", "run", "./service", "-checkSetup", "-wg", "-localDNS",
                             "-configFile", str(path), "-peer", peer], cwd=ROOT, capture_output=True, text=True)
    require(result.returncode == 0, f"Review Go 1.27.5 and run make check WG=yes DNSFILTER_CONFIG={shlex.quote(str(path))} PEER={shlex.quote(peer)} privately.")
    print(result.stdout.strip())


def describe(info, cfg, address):
    db = cfg.get("database", {})
    dashboard = cfg.get("dashboard", {})
    admin = dashboard.get("admin", {})
    print("Storage", db.get("path", DB) if db.get("enabled") else "disabled")
    print("Metrics", cfg.get("metrics_addr") or "disabled")
    print("Dashboard access", dashboard.get("allowed_clients", "inherits DNS networks") if dashboard.get("enabled") else "off")
    print("Admin access", admin.get("allowed_clients") if admin.get("enabled") else "off")
    if admin.get("enabled"):
        print("Admin TLS listener", admin.get("listen_addr"))
    print("Filtering", cfg.get("blocklists", {}).get("mode", "upstream"), "· profiles", cfg.get("profiles", {}).get("enabled", False))
    print("Persistent statistics", bool(cfg.get("statistics", {}).get("hourly")), "· named observations", bool(cfg.get("statistics", {}).get("upstream_observations")))
    print("Install system packages, stop systemd-resolved, bootstrap via 1.1.1.1, then set /etc/resolv.conf to 127.0.0.1.")
    print("Allow wg0 UDP/TCP 53 and restrict managed web ports to wg0. UFW activation and SSH access stay unchanged.")
    if not info["firewall"]:
        print("WARNING · UFW is inactive. Check external firewall rules before exposing listeners. Web requires active UFW.")
    if info["binary"]:
        print("If activated, keep the previous release and its enabled SQLite snapshot under", SETS)
    else:
        print("First installation. No previous release to retain.")
    print("Peer DNS destination", address)


def handoff(address, cfg):
    print("Service and local DNS verified. Peer connectivity remains unverified.")
    print(f"Set DNS = {address} on a peer and run dig @{address} example.org and dig +tcp @{address} example.org")
    dash = cfg.get("dashboard", {})
    if dash.get("enabled"):
        print("Dashboard http://" + dash["listen_addr"] + "/")
        if dash.get("admin", {}).get("enabled"):
            print("Administration", dash["admin"]["origin"] + "/admin")
    if cfg.get("blocklists", {}).get("seed_presets") and cfg["blocklists"].get("mode", "upstream") == "upstream":
        print("Keep upstream mode until -admin list shows an enabled default revision with entries. See docs/local-filtering.md before switching modes.")


def setup(gateway, mode):
    prerequisites()
    info = gateway.operation("inventory")
    print("Gateway", gateway.target, info["arch"], "· service", info["service"], "· wg0", *info["addresses"])
    print("Existing unit", info["unit"], "· SQLite file", info["database"], "· UFW active", info["firewall"])
    require(info["arch"] in ("x86_64", "aarch64") and info["addresses"], "Use Linux amd64 or arm64 and start wg-quick@wg0.")
    require(not any("/.dnsfilter-deploy-" in s for s in info["unfinished"]),
            "Staging from another deployment exists. Inspect it with make recover before proceeding.")
    require(info["config"] == (mode == "upgrade"), "Use Review or upgrade for an existing configuration, New installation for an empty gateway.")
    address = info["addresses"][0] if len(info["addresses"]) == 1 else os.getenv("WG_ADDRESS") or ask("Choose the gateway wg0 address")
    require(address in info["addresses"], "Choose WG_ADDRESS from the displayed addresses.")
    selected = Path(os.getenv("SETUP_CONFIG") or ROOT / "config.local.yml").resolve()
    if not selected.is_file():
        require(not os.getenv("SETUP_CONFIG"), "Cannot read DNSFILTER_CONFIG.")
        selected = None
    print("Local file", selected or "none · creating a private candidate")
    remote = info.get("yaml")
    source = choose_source(selected.read_text() if selected else None, remote)
    text, peer = candidate(source, address, info["config"])
    cfg = parse(text)
    path = preserve(text, selected)
    print("Candidate", path)
    if path.name != "config.local.yml":
        print(f"To reuse it, run make setup DNSFILTER_CONFIG={shlex.quote(str(path))}")
    changes(parse(remote or (ROOT / "config.yml").read_text()), cfg)
    local_check(path, peer)
    tunnel = ipaddress.ip_address(address)
    if peer:
        require(ipaddress.ip_address(peer).version == tunnel.version and peer not in info["addresses"],
                "Choose a client IP in the selected gateway address family.")
    require(any(ipaddress.ip_network(cidr).version == tunnel.version for cidr in cfg["allowed_clients"]),
            "Choose a gateway address in the same address family as your allowed peers.")
    listener = cfg["listen_addr"].rsplit(":", 1)[0].strip("[]")
    require(not listener or ipaddress.ip_address(listener).version == tunnel.version,
            "Choose WG_ADDRESS in the DNS listener address family.")
    describe(info, cfg, address)
    with tempfile.TemporaryDirectory() as work:
        result = Path(work) / "review.json"
        options = dict(guided_identity=info["identity"], guided_upgrade=info["config"], guided_peer=peer,
                       guided_config_hash=hashlib.sha256(text.encode()).hexdigest(), guided_review_file=str(result))
        print("Checking the staged build on the gateway…", flush=True)
        gateway.play(path, dict(options, deployment_preflight_only=True))
        review = json.loads(result.read_text())
        if review["unchanged"]:
            print("Configuration, binary, unit and resolver match. No restart needed.")
            if yes("Verify existing DNS and web listeners with live probes?"):
                gateway.operation("verify")
                handoff(address, cfg)
            return
        print("Preflight passed. Activation starts or restarts DNS and verifies both transports, loopback and web listeners.")
        confirmation = gateway.target + " " + review["token"][:12]
        if not TTY or ask("Type " + confirmation + " to activate, or Enter to cancel") != confirmation:
            print("Review only. No live changes.")
            return
        gateway.play(path, dict(options, guided_approval=review["token"]))
    handoff(address, cfg)
    show_sets(gateway)


def show_sets(gateway):
    saved = gateway.operation("sets")
    for item in saved:
        print(f"{SETS}/{item['name']}  {item['size']:,} bytes")
    return [s["name"] for s in saved]


def recover(gateway):
    print("Read-only diagnosis for", gateway.target)
    gateway.doctor()
    info = gateway.operation("status")
    print("Service", info["service"], "· wg0", *info["addresses"])
    for item in info["unfinished"]:
        print("Preserve and inspect", item)
    print("""Prefer Undo for recent edits. Preview a profile export or roll back one list to keep unrelated data.
On the gateway, choose only the repair you need. Run as the service user.
  dnsadmin() { sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml "$@"; }
  dnsadmin -admin profile-preview /path/to/profiles.yml
  dnsadmin -admin rollback LIST_ID
Missing default while stopped? Use only until the list is healthy.
  dnsadmin -offline -recoverLists -admin list
  dnsadmin -offline -recoverLists -admin refresh LIST_ID
  dnsadmin -offline -recoverLists -admin enable LIST_ID
  dnsadmin -checkPolicy && dnsadmin -checkGateway -wg -localDNS
  sudo systemctl start dns-filter && dnsadmin -doctor -wg -probe
For incomplete rollback, inspect previous-binary, previous-config, previous-unit, previous-resolver and the SQLite snapshot before retrying.""")
    names = show_sets(gateway)
    if not names:
        print("No completed guided recovery sets.")
        return
    selected = os.getenv("RECOVERY_SET") or ask("Review a full recovery set by timestamp (Enter to stop)")
    if not selected:
        return
    require(selected in names, "Choose one of the displayed timestamps.")
    plan = gateway.operation("plan", selected)
    print("Verified", selected, "· previous build", plan["version"], "· compatible SQLite schema", plan["schema"] or "disabled")
    print("Stop DNS, replace binary, YAML and unit, then start DNS even if currently stopped. Expect a brief outage.")
    if plan["schema"]:
        print("Policy and observations after this snapshot will leave active use. The displaced database is preserved.")
    elif plan["current_database"]:
        print(f"SQLite will be disabled. The current policy and observations will be saved at {DB}.previous-<timestamp>.")
        print("Re-enabling storage later starts with an empty database unless you restore that copy.")
    print("External credentials stay in /etc/dnsfilter. Reprovision them separately if needed.")
    print("Verify -checkPolicy, -checkGateway -wg -localDNS, UDP/TCP, loopback and", plan["web"] or "service state")
    print(f"Offline via SSH · sudo python3 {SETS}/{selected}/gateway.py plan {selected}")
    print(f"After review only · sudo python3 {SETS}/{selected}/gateway.py restore {selected} {plan['token']}")
    confirmation = "restore " + gateway.target + " " + plan["token"][:12]
    if TTY and ask("Type " + confirmation + " to restore, or Enter to cancel") == confirmation:
        result = gateway.operation("restore", selected, plan["token"])
        print("Verified recovery from", result["restored"], "· displaced files", result["displaced"])
        status = gateway.doctor(probe=True)
        if status is None:
            print("For a pre-v0.9 release, use -checkGateway -wg -localDNS and -checkDNS 127.0.0.1:53.")
        elif status:
            raise RuntimeError("Review remaining findings before considering another restore.")


def main(action):
    mode = action
    if action == "setup":
        mode = os.getenv("SETUP_MODE") or ask("1. New installation   2. Review or upgrade   3. Diagnose   4. Recover")
        mode = {"1": "install", "2": "upgrade", "3": "diagnose", "4": "recover"}.get(mode, mode)
        require(mode in ("install", "upgrade", "diagnose", "recover"), "Choose SETUP_MODE=install, upgrade, diagnose or recover.")
    prerequisite("ssh", "Run sudo apt install openssh-client.")
    host = os.getenv("SSH_HOST") or ask("SSH target user@gateway")
    gateway = Gateway(host, os.getenv("SSH_PORT") or "22")
    if mode in ("doctor", "diagnose"):
        status = gateway.doctor(os.getenv("JSON") == "yes", os.getenv("PROBE") == "yes")
        return 1 if status is None else status
    if mode == "recover":
        recover(gateway)
    else:
        setup(gateway, mode)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1]))
    except (KeyboardInterrupt, EOFError):
        sys.exit("Cancelled. If activation had started, use make recover to inspect the gateway.")
    except RuntimeError as err:
        sys.exit(str(err))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
        sys.exit(f"Check the selected configuration and gateway response ({type(err).__name__}).")
