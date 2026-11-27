"""3.94.8: Central's list of open alerts keeps the freshly opened ones, whatever their rank.

Seen in production: a client with hundreds of open high alerts; a new medium alert (a failed login from the internet on an edge router)
was on the agent and in the router's risk, but never among the 80 worst sent to Central - so Central's alert list never showed it.

Run from backend/:  python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _isolate import swap  # noqa: E402


class PublicSummary(unittest.TestCase):
    def setUp(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import models.database as mdb
        from services import soc
        tmp = tempfile.mkdtemp()
        engine = create_engine(f"sqlite:///{os.path.join(tmp, 's.db')}", connect_args={"check_same_thread": False})
        mdb.Base.metadata.create_all(engine)
        swap(self, soc, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
        swap(self, soc, "_QUIET_PATH", os.path.join(tmp, "quiet.json"))
        self.addCleanup(soc._new_alert_events.clear)
        self.soc = soc
        self.now = datetime.utcnow()

    def raise_(self, rule, device, severity, age_hours):
        self.soc.raise_alert(rule=rule, device=device, title=f"{rule} on {device}", severity=severity, now=self.now - timedelta(hours=age_hours))

    def titles(self):
        return [a["title"] for a in self.soc.public_summary()["alerts"]]

    def test_a_fresh_medium_alert_is_sent_beside_the_80_worst(self):
        for i in range(self.soc.PUBLIC_MAX + 5):
            self.raise_("net.portscan", f"PC{i}", "high", 1)
        self.raise_("routerlog.login_failed_outside", "R2", "medium", 2)
        self.raise_("rule.old", "R9", "medium", self.soc.PUBLIC_RECENT_HOURS + 24)
        t = self.titles()
        self.assertIn("routerlog.login_failed_outside on R2", t)
        self.assertNotIn("rule.old on R9", t, "older than the recent window: only by rank")
        self.assertEqual(len([x for x in t if x.startswith("net.portscan")]), self.soc.PUBLIC_MAX + 5,
                         "the 5 high alerts past the cut are recent too, so they come with it")

    def test_the_recent_extra_is_capped(self):
        for i in range(self.soc.PUBLIC_MAX + self.soc.PUBLIC_RECENT_MAX + 10):
            self.raise_("net.beacon", f"PC{i}", "medium", 1)
        self.assertEqual(len(self.titles()), self.soc.PUBLIC_MAX + self.soc.PUBLIC_RECENT_MAX)

    def test_no_duplicates_when_everything_fits(self):
        self.raise_("a", "X", "high", 1)
        self.raise_("b", "Y", "low", 1)
        self.assertEqual(sorted(self.titles()), ["a on X", "b on Y"])


if __name__ == "__main__":
    unittest.main()
