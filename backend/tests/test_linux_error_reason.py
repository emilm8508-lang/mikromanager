"""3.96.2: the reason of a failed apt / dnf run - only its own error lines, short - goes with the host's error to Central / MCP.

Run from backend/:  python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Reason(unittest.TestCase):
    def test_apt_lines(self):
        from services import linux_manage as m
        out = ("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
               "Err:5 https://repo.example/apt jammy InRelease\n"
               "  The following signatures were invalid: EXPKEYSIG 1234\n"
               "W: GPG error: https://repo.example/apt jammy InRelease: invalid\n"
               "E: The repository 'https://repo.example/apt jammy InRelease' is not signed.\n")
        r = m._reason(out)
        self.assertTrue(r.startswith(" - Err:5 https://repo.example/apt"))
        self.assertIn("W: GPG error", r)
        self.assertNotIn("Hit:1", r)
        self.assertNotIn("E: The repository", r)          # two lines at most

    def test_dnf_and_nothing(self):
        from services import linux_manage as m
        self.assertEqual(m._reason("Error: Failed to download metadata for repo 'ol9_appstream'"),
                         " - Error: Failed to download metadata for repo 'ol9_appstream'")
        self.assertEqual(m._reason("Reading package lists..."), "")
        self.assertEqual(m._reason(None), "")
        self.assertLessEqual(len(m._reason("E: " + "x" * 1000)), 303)


class UpgradeErrorKept(unittest.TestCase):
    """3.96.3: a failed update stays visible after the next successful check, until an update succeeds."""
    def setUp(self):
        import tempfile
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import models.database as mdb
        from services import linux_manage
        from _isolate import swap
        tmp = tempfile.mkdtemp()
        engine = create_engine(f"sqlite:///{os.path.join(tmp, 'a.db')}", connect_args={"check_same_thread": False})
        mdb.Base.metadata.create_all(engine)
        self.Session = sessionmaker(bind=engine, expire_on_commit=False)
        swap(self, linux_manage, "SessionLocal", self.Session)
        swap(self, linux_manage, "_jobs", {})
        self.m = linux_manage
        with self.Session() as db:
            h = mdb.LinuxHost(ip="10.0.0.5", hostname="checkmk", managed=True, package_manager="apt")
            db.add(h)
            db.commit()
            self.hid = h.id

    def host(self):
        from models.database import LinuxHost
        with self.Session() as db:
            return db.get(LinuxHost, self.hid)

    def test_check_does_not_hide_it(self):
        self.m._fail_job(self.hid, "10.0.0.5", "apt upgrade timed out", upgrade=True)
        self.m._persist_check_result(self.hid, True, count=65, packages=[])
        h = self.host()
        self.assertEqual((h.last_status, h.last_error), ("ok", None))
        self.assertEqual(h.last_upgrade_error, "apt upgrade timed out")
        self.assertIsNotNone(h.last_upgrade_error_at)
        row = [x for x in self.m.public_summary() if x["id"] == self.hid][0]
        self.assertEqual(row["last_upgrade_error"], "apt upgrade timed out")
        self.assertIsNone(row["last_error"])

    def test_other_failures_are_not_update_errors(self):
        self.m._fail_job(self.hid, "10.0.0.5", "restart failed: x")
        self.assertIsNone(self.host().last_upgrade_error)


if __name__ == "__main__":
    unittest.main()
