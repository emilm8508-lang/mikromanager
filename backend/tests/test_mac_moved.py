"""3.94.16: a device whose MAC moved to another address is followed at once - the older entry takes the new address.

Seen at a client after the router's DHCP pool changed: phones, a PBX and workstations got new addresses and the old entries stayed as
"the same MAC" for the operator to merge by hand, since the old address was still seen within the 2 days of the usual rule.

Run from backend/:  python -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _isolate import swap  # noqa: E402

MAC = "aa:bb:cc:00:11:22"


class MacMoved(unittest.TestCase):
    def setUp(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import models.database as mdb
        from services import asset_merge, identity
        tmp = tempfile.mkdtemp()
        engine = create_engine(f"sqlite:///{os.path.join(tmp, 'a.db')}", connect_args={"check_same_thread": False})
        mdb.Base.metadata.create_all(engine)
        self.Session = sessionmaker(bind=engine, expire_on_commit=False)
        for m in (mdb, asset_merge, identity):
            if hasattr(m, "SessionLocal"):
                swap(self, m, "SessionLocal", self.Session)
        swap(self, asset_merge, "_DISTINCT_PATH", os.path.join(tmp, "distinct.json"))
        self.am = asset_merge
        self.now = datetime.utcnow()

    def add(self, ip, alive_min_ago, first_days_ago=1, mac=MAC, refs=None, name=None):
        from models.database import Asset
        with self.Session() as db:
            a = Asset(key=f"ip:{ip}", ip=ip, mac=mac, name=name or ip, notes=None,
                      first_seen_at=self.now - timedelta(days=first_days_ago), last_seen_at=self.now,
                      alive_at=None if alive_min_ago is None else self.now - timedelta(minutes=alive_min_ago),
                      refs=json.dumps(refs) if refs else None)
            db.add(a)
            db.commit()
            return a.id

    def assets(self):
        from models.database import Asset
        with self.Session() as db:
            return sorted((a.id, a.ip, a.key) for a in db.query(Asset).all())

    def test_the_old_entry_takes_the_new_address(self):
        old = self.add("192.168.1.113", alive_min_ago=90, first_days_ago=200, name="GABINET8")
        self.add("192.168.1.107", alive_min_ago=1, first_days_ago=0, name="Gabinet8")
        self.assertEqual(self.am.auto_merge(), 1)
        self.assertEqual(self.assets(), [(old, "192.168.1.107", "ip:192.168.1.107")], "the entry with the history keeps its id")
        from models.database import AssetHistory
        with self.Session() as db:
            moved = [(h.old, h.new) for h in db.query(AssetHistory).filter_by(asset_id=old, field="ip").all()]
        self.assertIn(("192.168.1.113", "192.168.1.107"), moved)

    def test_two_addresses_alive_at_once_are_not_a_move(self):
        self.add("192.168.1.105", alive_min_ago=2)
        self.add("192.168.1.116", alive_min_ago=1)
        self.assertEqual(self.am.auto_merge(), 0)
        self.assertEqual(len(self.assets()), 2)

    def test_not_across_networks(self):
        self.add("91.123.163.169", alive_min_ago=120)
        self.add("91.123.174.145", alive_min_ago=1)
        with self.Session() as db:
            from models.database import Asset
            rows = db.query(Asset).all()
        self.assertIsNone(self.am.moved_to(rows, self.now), "the same MAC behind two routers is the provider's equipment")

    def test_not_two_managed_objects(self):
        self.add("192.168.1.20", alive_min_ago=120, refs={"windows_host_id": 1})
        self.add("192.168.1.21", alive_min_ago=1, refs={"windows_host_id": 2})
        with self.Session() as db:
            from models.database import Asset
            rows = db.query(Asset).all()
        self.assertIsNone(self.am.moved_to(rows, self.now))

    def test_a_marked_distinct_pair_stays(self):
        a = self.add("192.168.1.113", alive_min_ago=90)
        b = self.add("192.168.1.107", alive_min_ago=1)
        self.am.mark_distinct([a, b])
        self.assertEqual(self.am.auto_merge(), 0)

    def test_offered_as_automatic_on_the_page(self):
        self.add("192.168.1.204", alive_min_ago=180)
        self.add("192.168.1.106", alive_min_ago=3)
        g = self.am.duplicates()
        self.assertEqual((len(g), g[0]["auto"]), (1, True))


if __name__ == "__main__":
    unittest.main()
