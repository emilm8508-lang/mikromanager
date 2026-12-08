"""3.94.15: a WAN interface switched off on the router is "disabled", not a failed link.

Seen at a client: the main link of a branch router is kept disabled on purpose (the provider's router is not bridged, so the link could not
be monitored) and was shown as "WAN down" for good.

Run from backend/:  python -m unittest discover -s tests -v
"""
import asyncio
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import edge_discovery as ed  # noqa: E402
from _isolate import swap  # noqa: E402


def link(running, disabled=False, iface="ether1", did=4):
    return {"device_id": did, "device_name": "R4", "iface": iface, "running": running, "disabled": disabled}


class WanDisabled(unittest.TestCase):
    def setUp(self):
        swap(self, ed, "_WAN_LINK_STATE_PATH", os.path.join(tempfile.mkdtemp(), "wan_link_state.json"))
        swap(self, ed, "_scan_cache", {"data": [], "wan_iface_data": [], "addresses": [], "ts": 0.0})
        swap(self, ed.activity, "record", lambda *a, **k: None)

    def poll(self, *entries):
        async def data():
            return list(entries)

        swap(self, ed, "_get_wan_iface_data", data)
        return [(e["type"], bool(e.get("switched_off"))) for e in asyncio.run(ed.collect_wan_link_events())]

    def test_switching_off_is_not_a_failure(self):
        self.assertEqual(self.poll(link(True)), [])
        self.assertEqual(self.poll(link(False, disabled=True)), [], "up -> switched off: no 'WAN down'")
        self.assertEqual(self.poll(link(True)), [], "switched on and up: no 'WAN up' either")

    def test_a_down_link_switched_off_closes_its_alert(self):
        self.poll(link(True))
        self.assertEqual(self.poll(link(False)), [("wan_down", False)])
        self.assertEqual(self.poll(link(False, disabled=True)), [("wan_up", True)])
        self.assertEqual(self.poll(link(False, disabled=True)), [])

    def test_switched_on_but_not_running_is_down(self):
        self.poll(link(False, disabled=True))
        self.assertEqual(self.poll(link(False)), [], "the first reading after switching on sets the state")
        self.assertEqual(self.poll(link(True)), [("wan_up", False)])

    def test_status_views(self):
        ed._scan_cache["wan_iface_data"] = [link(False, disabled=True), link(True, iface="ether2")]
        self.assertEqual(ed.get_wan_link_status()[4]["status"], "up", "a working link outranks a switched-off one")
        self.assertEqual([s["status"] for s in ed.public_summary()], ["disabled", "up"])
        ed._scan_cache["wan_iface_data"] = [link(False, disabled=True), link(False, iface="ether2")]
        self.assertEqual(ed.get_wan_link_status()[4], {"status": "down", "iface": "ether2"})
        ed._scan_cache["wan_iface_data"] = [link(False, disabled=True)]
        self.assertEqual(ed.get_wan_link_status()[4]["status"], "disabled")


if __name__ == "__main__":
    unittest.main()
