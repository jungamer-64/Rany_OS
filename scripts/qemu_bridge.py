"""Manage an opt-in, dedicated Linux bridge. Never migrate host IP configuration."""

import argparse
import json
import os
import re
import secrets
import signal
import subprocess
import sys


def query(*args):
    output = subprocess.check_output(["ip", "-j", *args], text=True)
    rows = json.loads(output)
    if not isinstance(rows, list):
        raise ValueError("invalid iproute2 response")
    return rows


def links():
    return {link["ifname"]: link for link in query("-d", "link", "show")}


def change(*args):
    subprocess.run(["sudo", "ip", "link", *args], check=True)


def dedicated(nic, devices):
    link = devices.get(nic)
    if not link or "UP" not in link["flags"] or link.get("link_type") != "ether":
        raise ValueError(f"{nic}: specify a dedicated UP Ethernet interface")
    if link.get("master") or any(dev.get("link") == nic for dev in devices.values()):
        raise ValueError(f"{nic}: interface already in use")
    if link.get("linkinfo", {}).get("info_kind") in {"bridge", "bond", "team"}:
        raise ValueError(f"{nic}: refusing an aggregate interface")
    check_unconfigured(nic)
    return link["ifindex"]


def check_unconfigured(name):
    # An UP interface normally has IPv6 link-local state. Permit only that
    # address and the matching kernel-generated routes, across all tables.
    addresses = query("addr", "show", "dev", name)
    if len(addresses) != 1 or any(
        addr.get("family") != "inet6" or addr.get("scope") != "link"
        for addr in addresses[0]["addr_info"]
    ):
        raise ValueError(f"{name}: refusing a configured interface")
    if query("-4", "route", "show", "table", "all", "dev", name):
        raise ValueError(f"{name}: IPv4 routes present")
    for route in query("-6", "route", "show", "table", "all", "dev", name):
        dst = route.get("dst", "")
        if route.get("protocol") != "kernel" or not (
            dst.startswith("fe80:") or dst == "ff00::/8"
        ):
            raise ValueError(f"{name}: IPv6 routes present")


def check_ports(bridge, nic, devices):
    if any(dev.get("master") == bridge and name != nic for name, dev in devices.items()):
        raise ValueError(f"{bridge}: still in use; stop attached VMs first")


def setup(bridge, nic, uid):
    devices = links()
    if bridge in devices:
        raise ValueError(f"{bridge}: refusing to reconfigure an existing interface")
    index = dedicated(nic, devices)
    token = secrets.token_hex(6)
    temporary = "rq" + token
    owner = f"rany-qemu:{uid}:{nic}:{index}:{token}"
    # A fresh name prevents ownership collisions. Set the alias before
    # publication; it survives make clean and identifies this exact run.
    change("add", "name", temporary, "type", "bridge")
    try:
        change("set", "dev", temporary, "alias", owner)
        change("set", "dev", temporary, "name", bridge)
        current = links()
        if current.get(bridge, {}).get("ifalias") != owner:
            raise ValueError(f"{bridge}: ownership changed during setup")
        check_ports(bridge, nic, current)
        if dedicated(nic, current) != index:
            raise ValueError(f"{nic}: interface changed during setup")
        change("set", "dev", nic, "master", bridge)
        change("set", "dev", bridge, "up")
    except BaseException:
        # Deleting only this bridge releases its port without bringing
        # the NIC down or issuing any address, route, MAC or DNS command.
        current = links()
        if current.get(bridge, {}).get("ifalias") == owner:
            check_ports(bridge, nic, current)
            change("del", "dev", bridge, "type", "bridge")
        elif current.get(temporary, {}).get("linkinfo", {}).get("info_kind") == "bridge":
            change("del", "dev", temporary, "type", "bridge")
        raise


def teardown(bridge, nic, uid):
    devices = links()
    link = devices.get(bridge, {})
    index = devices.get(nic, {}).get("ifindex")
    marker = f"rany-qemu:{uid}:{nic}:{index}:"
    if (
        not index
        or link.get("linkinfo", {}).get("info_kind") != "bridge"
        or not re.fullmatch(re.escape(marker) + "[0-9a-f]{12}", link.get("ifalias", ""))
        or link.get("master")
        or devices[nic].get("master") not in (None, bridge)
        or any(dev.get("link") == bridge for dev in devices.values())
    ):
        raise ValueError(f"{bridge}: not an owned bridge for {nic}; refusing teardown")
    check_ports(bridge, nic, devices)
    check_unconfigured(bridge)
    change("del", "dev", bridge, "type", "bridge")


def interrupt(signum, _frame):
    raise InterruptedError(f"bridge operation interrupted ({signum})")


def main():
    import fcntl  # Linux host only; tests use a fake iproute2 model.

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["setup", "teardown"])
    action = parser.parse_args().action
    nic = os.environ.get("NIC", "")
    bridge = os.environ.get("BRIDGE", "br0")
    if bridge == nic or not all(
        re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name) for name in (nic, bridge)
    ):
        parser.error("provide distinct NIC and BRIDGE interface names")
    if action == "setup" and os.environ.get("BRIDGE_ACK") != "1":
        parser.error("BRIDGE_ACK=1 is required; use only a dedicated unmanaged NIC")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    # Serialize competing NIC/bridge pairs without mutable shared state files.
    fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (setup if action == "setup" else teardown)(bridge, nic, os.getuid())
    finally:
        os.close(fd)
    print(f"[NET] {action} complete: {bridge} ({nic})")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"[NET] {error}")
