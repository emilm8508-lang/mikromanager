"""The version an agent reports is the one that runs, not the one on disk (services/updater.py)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _isolate import swap  # noqa: E402
from services import updater  # noqa: E402


class RunningVersion(unittest.TestCase):
    def test_files_moved_on_without_a_restart(self):
        swap(self, updater, "RUNNING", {"commit": "aaa", "started_at": "2026-12-18T10:00:00"})
        swap(self, updater, "_state", {**updater._state, "last_error": "npm build failed"})
        swap(self, updater, "read_git_info", lambda: {"commit": "bbb"})
        p = updater.process_info()
        self.assertEqual((p["running_commit"], p["files_commit"], p["restart_needed"], p["update_error"]), ("aaa", "bbb", True, "npm build failed"))
        swap(self, updater, "read_git_info", lambda: {"commit": "aaa"})
        self.assertFalse(updater.process_info()["restart_needed"])
        swap(self, updater, "read_git_info", lambda: {"commit": None})           # git not answering is not a pending restart
        self.assertFalse(updater.process_info()["restart_needed"])


if __name__ == "__main__":
    unittest.main()
