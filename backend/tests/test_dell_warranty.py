"""3.95: Dell warranty from TechDirect - the answer parsed, the Dell assets found by service tag, the dates written without overwriting
the operator's own, the whole pass with the API faked (no live TechDirect key in this environment).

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

from _isolate import swap  # noqa: E402

# The shape of Dell's v5 asset-entitlements answer (sample values).
ANSWER = [
    {"serviceTag": "ABC1234", "invalid": False, "shipDate": "2023-03-10T05:00:00Z", "productLineDescription": "LATITUDE 5440",
     "entitlements": [
         {"serviceLevelDescription": "Basic Hardware Service", "serviceLevelCode": "ND", "entitlementType": "INITIAL",
          "startDate": "2023-03-10T05:00:00Z", "endDate": "2024-03-11T04:59:59Z"},
         {"serviceLevelDescription": "ProSupport", "serviceLevelCode": "PJ", "entitlementType": "EXTENDED",
          "startDate": "2024-03-11T05:00:00Z", "endDate": "2026-03-11T04:59:59Z"},
         {"serviceLevelDescription": "Dell Digital Delivery", "serviceLevelCode": "D", "entitlementType": "INITIAL",
          "startDate": "2023-03-10T05:00:00Z", "endDate": "2099-12-31T04:59:59Z"},
     ]},
    {"serviceTag": "ZZZ9999", "invalid": True, "entitlements": []},
    {"serviceTag": "bad tag!", "entitlements": []},
    "not an object",
]


class Parse(unittest.TestCase):
    def test_answer(self):
        from services import dell_warranty as dw
        got = dw.parse(ANSWER)
        self.assertEqual(set(got), {"ABC1234", "ZZZ9999"})
        a = got["ABC1234"]
        self.assertEqual(a["ship_date"], "2023-03-10")
        self.assertEqual(a["warranty_end"], "2026-03-10")          # the latest hardware level, the US day; Digital Delivery left out
        self.assertEqual(a["level"], "ProSupport")
        self.assertEqual(a["product"], "LATITUDE 5440")
        self.assertTrue(got["ZZZ9999"]["invalid"])

    def test_malformed(self):
        from services import dell_warranty as dw
        self.assertEqual(dw.parse(None), {})
        self.assertEqual(dw.parse({"error": "x"}), {})
        self.assertEqual(dw.parse([{"serviceTag": "ABC1234", "entitlements": "x"}])["ABC1234"]["warranty_end"], None)


class Assets(unittest.TestCase):
    def setUp(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import models.database as mdb
        from services import dell_warranty, identity
        tmp = tempfile.mkdtemp()
        engine = create_engine(f"sqlite:///{os.path.join(tmp, 'a.db')}", connect_args={"check_same_thread": False})
        mdb.Base.metadata.create_all(engine)
        self.Session = sessionmaker(bind=engine, expire_on_commit=False)
        for m in (mdb, identity):
            if hasattr(m, "SessionLocal"):
                swap(self, m, "SessionLocal", self.Session)
        swap(self, dell_warranty, "_STATE_PATH", os.path.join(tmp, "state.json"))
        swap(self, dell_warranty, "_CONFIG_PATH", os.path.join(tmp, "cfg.json"))
        swap(self, dell_warranty, "_config", {"client_id": "id", "client_secret": "secret"})
        self.dw = dell_warranty

    def add(self, ip, serial, manufacturer="Dell Inc.", details=None, refs=None, state=None, **kw):
        from models.database import Asset
        with self.Session() as db:
            a = Asset(key=f"ip:{ip}", ip=ip, name=ip, serial=serial, manufacturer=manufacturer, state=state,
                      details=json.dumps(details) if details else None, refs=json.dumps(refs) if refs else None, **kw)
            db.add(a)
            db.commit()
            return a.id

    def get(self, aid):
        from models.database import Asset
        with self.Session() as db:
            return db.get(Asset, aid)

    def test_candidates(self):
        a = self.add("10.0.0.1", "abc1234")                                                   # lower case is fine
        b = self.add("10.0.0.2", "DEF5678", manufacturer=None, details={"bios": {"vendor": "Dell Inc."}})
        c = self.add("10.0.0.3", "GHI9012", manufacturer=None, refs={"dell_server_id": 3})
        self.add("10.0.0.4", "JKL3456", manufacturer="LENOVO")                                 # not Dell
        self.add("10.0.0.5", "To Be Filled By O.E.M.")                                         # not a service tag
        self.add("10.0.0.6", "MNO7890", state="decommissioned")
        self.assertEqual(self.dw.candidates(), {"ABC1234": [a], "DEF5678": [b], "GHI9012": [c]})

    def test_due(self):
        now = datetime(2026, 12, 13, 12, 0)
        state = {"tags": {
            "AAAAAAA": {"fetched_at": (now - timedelta(days=2)).isoformat()},                  # fresh
            "BBBBBBB": {"fetched_at": (now - timedelta(days=8)).isoformat()},                  # old
            "CCCCCCC": {"tried_at": (now - timedelta(hours=3)).isoformat()},                   # failed a moment ago
            "DDDDDDD": {"tried_at": (now - timedelta(hours=30)).isoformat()},                  # failed yesterday
        }}
        self.assertEqual(self.dw.due(["AAAAAAA", "BBBBBBB", "CCCCCCC", "DDDDDDD", "EEEEEEE"], state, now),
                         ["BBBBBBB", "DDDDDDD", "EEEEEEE"])

    def test_apply_fills_and_keeps_the_operators_dates(self):
        empty = self.add("10.0.0.1", "ABC1234")
        typed = self.add("10.0.0.2", "ABC1234", warranty_until=datetime(2027, 1, 31))           # typed in by the operator
        state = {"tags": {"ABC1234": {"fetched_at": "2026-12-13T10:00:00", "ship_date": "2023-03-10", "warranty_end": "2026-03-10"}}}
        self.assertEqual(self.dw.apply({"ABC1234": [empty, typed]}, state), 2)
        self.assertEqual(self.get(empty).warranty_until, datetime(2026, 3, 10))
        self.assertEqual(self.get(empty).purchased_at, datetime(2023, 3, 10))
        self.assertEqual(self.get(typed).warranty_until, datetime(2027, 1, 31))                # not overwritten
        self.assertEqual(self.get(typed).purchased_at, datetime(2023, 3, 10))                  # was empty: filled

        # Dell extends the warranty: the value written by this module follows it, the typed one still stays
        state["tags"]["ABC1234"]["warranty_end"] = "2028-03-10"
        self.dw.apply({"ABC1234": [empty, typed]}, state)
        self.assertEqual(self.get(empty).warranty_until, datetime(2028, 3, 10))
        self.assertEqual(self.get(typed).warranty_until, datetime(2027, 1, 31))

        # the operator changes the written date: from then on it is theirs
        from models.database import Asset
        with self.Session() as db:
            db.get(Asset, empty).warranty_until = datetime(2029, 1, 1)
            db.commit()
        state["tags"]["ABC1234"]["warranty_end"] = "2030-03-10"
        self.dw.apply({"ABC1234": [empty]}, state)
        self.assertEqual(self.get(empty).warranty_until, datetime(2029, 1, 1))

        from models.database import AssetHistory
        with self.Session() as db:
            rows = db.query(AssetHistory).filter(AssetHistory.asset_id == empty).all()
        self.assertTrue(rows and all(r.source == "dell_techdirect" for r in rows))

    def test_invalid_tag_writes_nothing(self):
        aid = self.add("10.0.0.1", "ZZZ9999")
        self.assertEqual(self.dw.apply({"ZZZ9999": [aid]}, {"tags": {"ZZZ9999": {"fetched_at": "x", "invalid": True}}}), 0)
        self.assertIsNone(self.get(aid).warranty_until)

    def test_run_with_the_api_faked(self):
        aid = self.add("10.0.0.1", "ABC1234")
        asked = []

        async def fake_fetch(session, tags):
            asked.append(list(tags))
            return ANSWER
        swap(self, self.dw, "_fetch", fake_fetch)
        r = asyncio.run(self.dw.run())
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["candidates"], r["asked"], r["assets_updated"]), (1, 1, 1))
        self.assertEqual(asked, [["ABC1234"]])
        self.assertEqual(self.get(aid).warranty_until, datetime(2026, 3, 10))
        st = self.dw.status()
        self.assertEqual(st["last_run"]["outcome"], "ok")
        self.assertIn("ABC1234", [i["tag"] for i in st["items"]])

        # the next scheduled pass asks nothing (fresh), a forced one asks again
        r2 = asyncio.run(self.dw.run())
        self.assertEqual(r2["asked"], 0)
        asyncio.run(self.dw.run(force=True, trigger="manual"))
        self.assertEqual(len(asked), 2)

    def test_run_error_is_kept(self):
        self.add("10.0.0.1", "ABC1234")

        async def failing(session, tags):
            raise RuntimeError("warranty: HTTP 403: forbidden")
        swap(self, self.dw, "_fetch", failing)
        r = asyncio.run(self.dw.run())
        self.assertFalse(r["ok"])
        self.assertIn("403", self.dw.status()["last_run"]["error"])
        # retried only after RETRY_HOURS
        self.assertEqual(self.dw.due(["ABC1234"], self.dw._load_state()), [])

    def test_secret_encrypted_and_kept_when_empty(self):
        self.dw.configure("my-id", "my-secret")
        with open(self.dw._CONFIG_PATH) as f:
            saved = json.load(f)
        self.assertEqual(saved["client_id"], "my-id")
        self.assertNotIn("my-secret", json.dumps(saved))
        self.dw.configure("my-id", "")
        self.assertTrue(self.dw.status()["has_secret"])
        self.assertNotIn("my-secret", json.dumps(self.dw.status()))
        self.dw.configure("", "")
        self.assertFalse(self.dw.is_configured())


if __name__ == "__main__":
    unittest.main()
