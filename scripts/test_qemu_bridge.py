"""Run with python3 scripts/test_qemu_bridge.py. No real network calls."""

import copy
import unittest
from unittest.mock import patch

import qemu_bridge as bridge


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.devices = {"eth1": {"link_type": "ether", "ifindex": 3, "flags": ["UP"]}}
        self.original = copy.deepcopy(self.devices)
        self.addresses = [{"family": "inet6", "scope": "link"}]
        self.routes = {"-4": [], "-6": [{"protocol": "kernel", "dst": "fe80::/64"}]}
        self.calls = []
        self.fail_at = None
        for name, func in (("query", self.query), ("change", self.change)):
            mock = patch.object(bridge, name, func)
            mock.start()
            self.addCleanup(mock.stop)

    def query(self, *args):
        if args == ("-d", "link", "show"):
            return [dict(data, ifname=name) for name, data in self.devices.items()]
        if args[0] == "addr":
            return [{"addr_info": self.addresses}]
        self.assertEqual(args[1:-1], ("route", "show", "table", "all", "dev"))
        return self.routes[args[0]]

    def change(self, op, keyword, name, field, *values):
        self.calls.append((op, name, field))
        if len(self.calls) == self.fail_at:
            raise OSError("mock ip link error")
        if op == "add":
            self.assertNotIn(name, self.devices)
            self.assertEqual((keyword, field, values), ("name", "type", ("bridge",)))
            self.devices[name] = {"linkinfo": {"info_kind": "bridge"}}
        elif op == "del":
            self.assertEqual((keyword, field, values), ("dev", "type", ("bridge",)))
            del self.devices[name]
            for dev in self.devices.values():
                if dev.get("master") == name:
                    del dev["master"]
        elif op == "set":
            if field == "alias":
                self.devices[name]["ifalias"] = values[0]
            elif field == "name":
                self.assertNotIn(values[0], self.devices)
                self.devices[values[0]] = self.devices.pop(name)
            elif field == "master":
                self.devices[name]["master"] = values[0]
            else:
                self.assertEqual(field, "up")
                self.devices[name]["flags"] = ["UP"]
        else:
            self.fail(f"unexpected change {op}")

    def test_rollback_after_each_failed_link_update(self):
        for step in range(1, 6):
            with self.subTest(step=step):
                self.calls.clear()
                self.fail_at = step
                with self.assertRaises(OSError):
                    bridge.setup("br0", "eth1", 23)
                self.assertEqual(self.devices, self.original)

    def test_no_changes_to_numbered_routed_or_enslaved_nic(self):
        self.addresses.append({"family": "inet", "scope": "global"})
        with self.assertRaises(ValueError):
            bridge.setup("br0", "eth1", 23)
        self.addresses.pop()
        for routes in self.routes.values():
            routes.append({"dst": "default"})
            with self.assertRaises(ValueError):
                bridge.setup("br0", "eth1", 23)
            routes.pop()
        self.devices["eth1"]["master"] = "br9"
        with self.assertRaises(ValueError):
            bridge.setup("br0", "eth1", 23)
        self.assertEqual(self.calls, [])

    def test_teardown_checks_ownership_ports_and_routes(self):
        bridge.setup("br0", "eth1", 23)
        self.calls.clear()
        with self.assertRaises(ValueError):
            bridge.setup("br0", "eth1", 23)
        with self.assertRaises(ValueError):
            bridge.teardown("br0", "eth1", 24)
        self.devices["tap1"] = {"master": "br0"}
        with self.assertRaises(ValueError):
            bridge.teardown("br0", "eth1", 23)
        del self.devices["tap1"]
        self.routes["-4"].append({"dst": "default"})
        with self.assertRaises(ValueError):
            bridge.teardown("br0", "eth1", 23)
        self.routes["-4"].clear()
        self.assertEqual(self.calls, [])
        bridge.teardown("br0", "eth1", 23)
        self.assertEqual(self.devices, self.original)

    def test_bridge_name_collision_preserves_foreign_device(self):
        self.devices["br0"] = {"linkinfo": {"info_kind": "bridge"}}
        with self.assertRaises(ValueError):
            bridge.setup("br0", "eth1", 23)
        with self.assertRaises(ValueError):
            bridge.teardown("br0", "eth1", 23)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
