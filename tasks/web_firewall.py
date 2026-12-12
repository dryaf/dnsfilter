"""Reconcile only dnsfilter's tagged UFW rules. Invoked by deploy and rollback."""
import ipaddress
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

UFW = "/usr/sbin/ufw"
TAG = "dnsfilter-web-wg0"


def ufw(*args):
    return subprocess.check_output([UFW, *args], text=True, env=dict(os.environ, LC_ALL="C"))


def rules(address):
    ip, port = address.rsplit(":", 1)
    ip = str(ipaddress.ip_address(ip.strip("[]")))
    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid web port")
    suffix = ("to", ip, "port", port, "proto", "tcp")
    return ("allow", "in", "on", "wg0", *suffix), ("deny", *suffix)


def inspect():
    owned, other, order = [], set(), []
    for line in ufw("show", "added").splitlines():
        if not line.startswith("ufw "):
            continue
        command, _, comment = line[4:].partition(" comment ")
        rule = tuple(shlex.split(command))
        order.append(rule)
        if comment.strip("'") == TAG:
            owned.append(rule)
        else:
            other.add(rule)
    return owned, other, order


def reconcile(mode, addresses, snapshot):
    if mode == "restore" and not snapshot.exists():
        return False
    if not addresses and not Path(UFW).exists() and mode != "restore":
        return False
    if addresses and mode in ("prepare", "check") and not Path(UFW).exists():
        raise RuntimeError("Install and enable UFW with SSH access before deploying the dashboard")
    old, other, order = inspect()
    if mode in ("prepare", "check"):
        if addresses and "Status: active" not in ufw("status").splitlines():
            raise RuntimeError("Enable UFW with SSH access before deploying the dashboard")
        if mode == "prepare":
            snapshot.write_text(json.dumps(old))
    if mode == "restore":
        desired = [tuple(rule) for rule in json.loads(snapshot.read_text())]
    else:
        desired = [rule for addr in addresses for rule in rules(addr)]
        if mode == "prepare":
            # Keep the old service protected until its replacement passes readiness.
            desired.extend(rule for rule in old if rule not in desired)
    if other.intersection(old) or other.intersection(desired):
        raise RuntimeError("An unmanaged rule overlaps a dashboard rule")
    if mode == "check":
        for addr in addresses:
            allow, deny = rules(addr)
            if deny in old and allow in old and order.index(allow) > order.index(deny):
                raise RuntimeError("The WireGuard allow must precede the dashboard deny")
        return False
    for rule in reversed(desired):
        if rule not in old:
            ufw("insert", "1", *rule, "comment", TAG)
    for rule in old:
        if rule not in desired:
            ufw("delete", *rule, "comment", TAG)
    current, _, order = inspect()
    if set(current) != set(desired):
        raise RuntimeError("Unable to verify dashboard firewall rules")
    if mode != "restore":
        for addr in addresses:
            allow, deny = rules(addr)
            if order.index(allow) > order.index(deny):
                raise RuntimeError("The WireGuard allow must precede the dashboard deny")
    return old != current


if __name__ == "__main__":
    action, *listeners = sys.argv[1:]
    saved = Path(__file__).with_name("previous-web.json")
    if reconcile(action, listeners, saved):
        print("changed")
