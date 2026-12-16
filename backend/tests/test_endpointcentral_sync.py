"""3.96: Endpoint Central -> the inventory, hourly and read-only - the answers read tolerantly, computers joined to assets by name /
address, only empty asset fields filled, a whole pass with the API faked (no live Endpoint Central in this environment).

Run from backend/:  python -m unittest discover -s tests -v
"""
import asyncio
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _isolate import swap  # noqa: E402

# Sample answers in the documented API 1.4 shape (sample values).
COMPUTERS = {"message_type": "computers", "status": "success", "message_version": "1.4",
             "message_response": {"total": 2, "limit": 500, "page": 1, "computers": [
                 {"resource_id": 301, "resource_name": "PC-KSIEG01", "domain_netbios_name": "FIRMA", "ip_address": "10.0.0.11",
                  "os_name": "Windows 11 Professional Edition", "agent_last_contact_time": 1765880000000, "computer_live_status": 1,
                  "agent_version": "11.3.2416.1"},
                 {"resource_id": 302, "resource_name": "PC-RECEPCJA", "ip_address": "10.0.0.12", "os_name": "--",
                  "agent_last_contact_time": "-1", "computer_live_status": 2},
             ]}}
PATCH = {"message_type": "allsystems", "status": "success",
         "message_response": {"total": 1, "allsystems": [
             {"resource_id": 301, "resource_name": "PC-KSIEG01", "resource_health_status": 3, "missing_patches": 7,
              "installed_patches": 120, "failed_patches": 1, "affected_critical_patch_count": 2}]}}
INVENTORY = {"message_type": "scancomputers", "status": "success",
             "message_response": {"scancomputers": [
                 {"resource_id": 301, "resource_name": "PC-KSIEG01", "os_version": "10.0.26100", "manufacturer": "Dell Inc.",
                  "device_model": "OptiPlex 7010", "serial_number": "ABC1234", "last_successful_scan": 1765870000000},
                 {"resource_id": 302, "resource_name": "PC-RECEPCJA", "serial_number": "To Be Filled By O.E.M."}]}}


class Reading(unittest.TestCase):
    def test_rows_and_total(self):
        from services import endpointcentral_sync as s
        rows, total = s.rows_of(COMPUTERS)
        self.assertEqual((len(rows), total), (2, 2))
        self.assertEqual(s.rows_of({"message_response": {"computers": []}}), ([], None))
        self.assertEqual(s.rows_of({"status": "success"})[0], [])

    def test_error_body(self):
        from services import endpointcentral_sync as s
        self.assertEqual(s.is_error({"status": "error", "error_description": "Invalid or expired token"}), "Invalid or expired token")
        self.assertIsNone(s.is_error(COMPUTERS))

    def test_normalize(self):
        from services import endpointcentral_sync as s
        c = s.normalize(COMPUTERS["message_response"]["computers"][0], "computers")
        self.assertEqual((c["id"], c["name"], c["domain"], c["ip"]), ("301", "PC-KSIEG01", "FIRMA", "10.0.0.11"))
        self.assertTrue(c["live"])
        self.assertTrue(c["last_contact"].startswith("2025-12-16"))
        r = s.normalize(COMPUTERS["message_response"]["computers"][1], "computers")
        self.assertNotIn("os", r)                       # "--" is no value
        self.assertNotIn("last_contact", r)             # -1 is no time
        p = s.normalize(PATCH["message_response"]["allsystems"][0], "patch")
        self.assertEqual((p["missing"], p["installed"], p["failed"], p["critical"], p["health"]), (7, 120, 1, 2, "highly_vulnerable"))
        self.assertNotIn("serial", s.normalize(INVENTORY["message_response"]["scancomputers"][1], "inventory"))

    def test_merge_by_resource_id(self):
        from services import endpointcentral_sync as s
        st = {}
        for kind, ans in (("computers", COMPUTERS), ("patch", PATCH), ("inventory", INVENTORY)):
            s.merge(st, kind, s.rows_of(ans)[0], "2026-12-16T10:00:00")
        c = st["computers"]["301"]
        self.assertEqual((c["missing"], c["model"], c["serial"], c["os"]), (7, "OptiPlex 7010", "ABC1234", "Windows 11 Professional Edition"))
        self.assertEqual(set(c["seen"]), {"computers", "patch", "inventory"})
        self.assertEqual(len(st["computers"]), 2)

    def test_match(self):
        from services import endpointcentral_sync as s
        comps = {"1": {"name": "PC-A", "ip": "10.0.0.1"}, "2": {"name": "pc-b", "ip": "10.0.0.2"},
                 "3": {"name": "PC-DUP", "ip": "10.0.0.9"}, "4": {"ip": "10.0.0.4"}, "5": {"name": "PC-NONE"},
                 "6": {"name": "PC-DUP2", "ip": "10.0.0.7"}}
        assets = [(10, "pc-a.firma.local", "10.0.0.50"),          # name joins, address need not
                  (11, "PC-B", None),
                  (12, "PC-DUP", "10.0.0.8"), (13, "PC-DUP", "10.0.0.9"),   # two with the name: the address decides
                  (14, None, "10.0.0.4"),                         # no name on the computer: by the address
                  (15, "PC-DUP2", "10.0.0.5"), (16, "pc-dup2", "10.0.0.6")]  # two, neither address: no join
        self.assertEqual(s.match(comps, assets), {"1": 10, "2": 11, "3": 13, "4": 14})


class Assets(unittest.TestCase):
    def setUp(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        import models.database as mdb
        from services import endpointcentral_sync, identity, endpointcentral_client
        tmp = tempfile.mkdtemp()
        engine = create_engine(f"sqlite:///{os.path.join(tmp, 'a.db')}", connect_args={"check_same_thread": False})
        mdb.Base.metadata.create_all(engine)
        self.Session = sessionmaker(bind=engine, expire_on_commit=False)
        for m in (mdb, identity):
            if hasattr(m, "SessionLocal"):
                swap(self, m, "SessionLocal", self.Session)
        swap(self, endpointcentral_sync, "_STATE_PATH", os.path.join(tmp, "state.json"))
        swap(self, endpointcentral_client, "_config", {"url": "https://ec.test:8383", "username": "u", "password": "p",
                                                       "auth_type": "local_authentication", "domain": "", "totp_secret": "",
                                                       "verify_ssl": True})
        self.s = endpointcentral_sync
        self.ec = endpointcentral_client

    def add(self, name, ip, **kw):
        from models.database import Asset
        with self.Session() as db:
            a = Asset(key=f"ip:{ip}", ip=ip, name=name, **kw)
            db.add(a)
            db.commit()
            return a.id

    def get(self, aid):
        from models.database import Asset
        with self.Session() as db:
            return db.get(Asset, aid)

    def fake_api(self, answers):
        async def fake_login():
            return {"ok": True, "token": "t", "api_version": "1.4"}

        async def fake_get_all(session, token, path):
            a = answers[path]
            if isinstance(a, Exception):
                raise a
            return self.s.rows_of(a)[0], ["x"]
        swap(self, self.ec, "login", fake_login)
        swap(self, self.s, "_get_all", fake_get_all)

    def test_pass_fills_only_empty_fields(self):
        empty = self.add("PC-KSIEG01", "10.0.0.11")
        scanned = self.add("PC-RECEPCJA", "10.0.0.12", os_name="Windows 10 Pro", serial="REAL123")
        self.fake_api({self.s.SOURCES["computers"]: COMPUTERS, self.s.SOURCES["patch"]: PATCH, self.s.SOURCES["inventory"]: INVENTORY})
        r = asyncio.run(self.s.run(trigger="manual"))
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["outcome"], r["computers"], r["matched"], r["assets_filled"]), ("ok", 2, 2, 1))
        a = self.get(empty)
        self.assertEqual((a.os_name, a.os_version, a.manufacturer, a.model, a.serial),
                         ("Windows 11 Professional Edition", "10.0.26100", "Dell Inc.", "OptiPlex 7010", "ABC1234"))
        card = json.loads(a.details)["endpoint_central"]
        self.assertEqual((card["missing"], card["critical"], card["health"]), (7, 2, "highly_vulnerable"))
        b = self.get(scanned)
        self.assertEqual((b.os_name, b.serial), ("Windows 10 Pro", "REAL123"))       # never overwritten
        self.assertIn("endpoint_central", json.loads(b.details))
        from models.database import AssetHistory
        with self.Session() as db:
            rows = db.query(AssetHistory).filter(AssetHistory.asset_id == empty).all()
        self.assertEqual({r.field for r in rows}, {"os_name", "os_version", "manufacturer", "model", "serial"})
        self.assertTrue(all(r.source == "endpoint_central" for r in rows))
        st = self.s.status()
        self.assertEqual(st["last_run"]["outcome"], "ok")
        self.assertEqual(len(st["items"]), 2)

    def test_one_source_failing_is_partial(self):
        self.add("PC-KSIEG01", "10.0.0.11")
        self.fake_api({self.s.SOURCES["computers"]: COMPUTERS, self.s.SOURCES["patch"]: RuntimeError("HTTP 403"),
                       self.s.SOURCES["inventory"]: INVENTORY})
        r = asyncio.run(self.s.run())
        self.assertEqual(r["outcome"], "partial")
        self.assertFalse(r["sources"]["patch"]["ok"])
        self.assertEqual(r["matched"], 1)

    def test_all_failing_and_login_failing(self):
        self.fake_api({p: RuntimeError("down") for p in self.s.SOURCES.values()})
        r = asyncio.run(self.s.run())
        self.assertEqual((r["ok"], r["outcome"]), (False, "error"))

        async def bad_login():
            return {"ok": False, "error": "Invalid credentials"}
        swap(self, self.ec, "login", bad_login)
        r = asyncio.run(self.s.run())
        self.assertIn("Invalid credentials", r["error"])

    def test_not_configured(self):
        swap(self, self.ec, "_config", {**self.ec._config, "password": ""})
        self.assertEqual(asyncio.run(self.s.run())["error"], "not configured")


if __name__ == "__main__":
    unittest.main()
