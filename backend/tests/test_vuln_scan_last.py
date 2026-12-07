"""3.94.14: the last vulnerability scan is kept on disk and says whether the weekly one was missed.

Before, the time of the last pass lived only in memory: after a restart of the agent nobody could tell from Central whether Sunday's scan
ran, and the coverage source "Vulnerability scan" had no reading until the next Sunday.

Run from backend/:  python -m unittest discover -s tests -v
"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import vuln_scan as vs  # noqa: E402
from services import refresher  # noqa: E402
from _isolate import swap  # noqa: E402


class LastScan(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.path = os.path.join(d, "vuln_scan_last.json")
        swap(self, vs, "_LAST_PATH", self.path)
        swap(self, vs, "_last", {})
        swap(self, vs, "_in_progress", False)
        for name in ("_last_run", "_last_duration_sec", "_hosts_scanned", "_findings_count"):
            swap(self, vs, name, getattr(vs, name))

        async def no_refresh():
            return None

        swap(self, refresher, "refresh_all_devices", no_refresh)

    def failing_pass(self, trigger):
        def broken():
            raise RuntimeError("database is locked")

        swap(self, vs, "SessionLocal", broken)
        with self.assertRaises(RuntimeError):
            asyncio.run(vs.run_scan(trigger=trigger))

    def test_a_failed_pass_is_kept_with_its_error(self):
        self.failing_pass("scheduled")
        with open(self.path, encoding="utf-8") as f:
            d = json.load(f)
        self.assertEqual((d["trigger"], d["outcome"], d["scheduled_outcome"]), ("scheduled", "error", "error"))
        self.assertIn("database is locked", d["error"])
        self.assertIsNone(d["hosts_scanned"], "no count from a pass that did not finish")
        self.assertNotIn("running_trigger", d)
        self.assertFalse(vs._in_progress)

    def test_kept_across_a_restart(self):
        self.failing_pass("manual")
        swap(self, vs, "_last", vs._load_last())
        self.assertEqual(vs._last["outcome"], "error")
        self.assertIsNotNone(vs._parse_dt(vs._last["finished_at"]))
        self.assertNotIn("scheduled_started_at", vs._last, "a manual pass is not the weekly one")

    def test_scheduled_missed(self):
        now = datetime(2026, 12, 7, 20, 0)                     # Monday; with the default (Sunday 02:00) due = 6 Dec 02:00
        swap(self, vs, "SCAN_DAY", 6)
        swap(self, vs, "SCAN_HOUR", 2)
        due = datetime(2026, 12, 6, 2, 0)
        self.assertEqual(vs.last_summary(now)["scheduled_due"], due.isoformat())
        self.assertTrue(vs.last_summary(now)["scheduled_missed"], "never ran")

        vs._last["scheduled_started_at"] = (due - timedelta(days=7)).isoformat()
        self.assertTrue(vs.last_summary(now)["scheduled_missed"], "last week's pass only")

        vs._last["scheduled_started_at"] = (due + timedelta(seconds=1)).isoformat()
        self.assertFalse(vs.last_summary(now)["scheduled_missed"])

        vs._last["scheduled_started_at"] = None
        self.assertIsNone(vs.last_summary(due + timedelta(minutes=5))["scheduled_missed"], "just after the time: not known yet")

        vs._in_progress = True
        vs._last["running_trigger"] = "scheduled"
        self.assertFalse(vs.last_summary(now)["scheduled_missed"])

    def test_summary_has_no_addresses(self):
        self.failing_pass("scheduled")
        s = vs.last_summary()
        self.assertEqual(set(s), {"started_at", "finished_at", "duration_sec", "trigger", "outcome", "error", "hosts_scanned",
                                  "findings_count", "scheduled_started_at", "scheduled_outcome", "in_progress", "scheduled_due",
                                  "scheduled_missed"})
        self.assertIn("last", vs.status())


if __name__ == "__main__":
    unittest.main()
