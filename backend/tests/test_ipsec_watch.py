"""Site-to-site IPsec: up / down and whether traffic passes (services/ipsec_watch.py)."""
import asyncio
import os
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _isolate import swap  # noqa: E402
from services import assets, ipsec_watch as iw, soc, tunnel_monitor as tm  # noqa: E402
from services.mikrotik_client import MikrotikClient  # noqa: E402

MON = datetime(2026, 12, 14, 9, 0).timestamp()          # a Monday, 9:00 of this computer's clock
CFG = {"watch": True, "idle_min": 120, "always": False}
US, PEER = "198.51.100.2", "203.0.113.9"


def policy(**kw):
    return {"peer": "lab", "tunnel": "true", "src-address": "10.1.0.0/30", "dst-address": "10.2.0.0/24", "sa-src-address": US,
            "sa-dst-address": PEER, "ph2-state": "established", "disabled": "false", **kw}


def sas(out=None, inn=None, gen="a"):
    """The pair of SAs; None = the router printed no counter."""
    r = [{"spi": "0x1" + gen, "src-address": US, "dst-address": PEER + ":4500", "state": "mature"},
         {"spi": "0x2" + gen, "src-address": PEER, "dst-address": US, "state": "mature"}]
    if out is not None:
        r[0]["current-bytes"] = out
    if inn is not None:
        r[1]["current-bytes"] = str(inn)
    return r


ACTIVE = [{"remote-address": PEER, "local-address": US, "state": "established"}]


class Base(unittest.TestCase):
    def setUp(self):
        self.state, self.now, self.cfg = None, MON, dict(CFG)

    def check(self, sa, peers=ACTIVE, pol=None, minutes=5):
        seen = iw.read(pol or [policy()], peers, sa)
        self.assertEqual(len(seen), 1)
        self.now += minutes * 60
        self.state, ev = iw.step(self.state, seen[0], self.cfg, self.now)
        return [(k, e.get("problem")) for k, e in ev]


class Reading(Base):
    def test_only_site_to_site_policies(self):
        pols = [policy(), policy(disabled=True), policy(dynamic="true"), policy(template="yes"), policy(tunnel="false"), policy(**{"sa-dst-address": "0.0.0.0"})]
        seen = iw.read(pols, ACTIVE, sas(1, 1))
        self.assertEqual([(x["name"], len(x["policies"])) for x in seen], [("lab", 1)])

    def test_one_policy_up_is_enough_and_the_reason_is_named(self):
        two = [policy(), policy(**{"ph2-state": "no-phase2"})]
        self.assertTrue(iw.read(two, ACTIVE, [])[0]["up"])
        self.assertEqual(iw.read(two[1:], ACTIVE, [])[0]["why"], "phase2")
        self.assertEqual(iw.read(two, [], [])[0]["why"], "phase1")


class Traffic(Base):
    def test_up_but_no_reply(self):
        self.assertEqual(self.check(sas(100, 100)), [])
        got = [self.check(sas(100 + i * 50, 100)) for i in range(1, 6)]
        self.assertEqual(got, [[], [], [("tunnel_stalled", "no_reply")], [], []])          # once
        self.assertEqual(self.check(sas(900, 400)), [("tunnel_flowing", None)])
        self.assertEqual(self.state["traffic"], "ok")

    def test_a_missing_counter_is_zero(self):
        self.check(sas())
        for i in (1, 2):
            self.assertEqual(self.check(sas(i * 10)), [])
        self.assertEqual(self.check(sas(30)), [("tunnel_stalled", "no_reply")])

    def test_comes_in_but_does_not_go_out(self):
        self.check(sas(5, 5))
        ev = [self.check(sas(5, 5 + i)) for i in (1, 2, 3)]
        self.assertEqual(ev[-1], [("tunnel_stalled", "no_outgoing")])

    def test_counters_stand_still(self):
        self.check(sas(100, 100))
        self.check(sas(200, 200))
        ev = [self.check(sas(200, 200)) for _ in range(25)]
        self.assertEqual([i for i, e in enumerate(ev, 1) if e], [24])                      # 24 x 5 min = 120
        self.assertEqual(ev[23], [("tunnel_stalled", "idle")])

    def test_night_and_weekend_do_not_count(self):
        self.now = datetime(2026, 12, 18, 16, 0).timestamp()                               # Friday 16:00
        self.check(sas(100, 100))
        self.check(sas(200, 200))
        self.assertEqual([e for _ in range(12 * 12) for e in self.check(sas(200, 200))], [])
        self.cfg["always"] = True
        self.assertIn(("tunnel_stalled", "idle"), [e for _ in range(25) for e in self.check(sas(200, 200))])

    def test_never_any_traffic_is_shown_not_alerted(self):
        ev = [e for _ in range(60) for e in self.check(sas())]
        self.assertEqual((ev, self.state["traffic"]), ([], "none"))

    def test_rekey_starts_the_counters_again(self):
        self.check(sas(1000, 1000))
        self.check(sas(1500, 1400))
        self.check(sas(70, 60, gen="b"))
        self.assertEqual((self.state["bytes_out"], self.state["bytes_in"], self.state["traffic"]), (570, 460, "ok"))

    def test_watch_off_is_silent(self):
        self.cfg["watch"] = False
        self.check(sas(1, 1))
        self.assertEqual([e for i in range(2, 9) for e in self.check(sas(i, 1))], [])
        self.assertEqual(self.state["traffic"], "no_reply")
        self.assertEqual([self.check([], peers=[]) for _ in range(3)], [[], [], []])


class UpDown(Base):
    def test_a_peer_that_left_the_list_is_down_after_two_checks(self):
        self.check(sas(1, 1))
        self.assertEqual(self.check([], peers=[]), [])
        self.assertEqual(self.check([], peers=[]), [("tunnel_down", "phase1")])
        self.assertEqual(self.check([], peers=[]), [])
        self.assertEqual(self.check(sas(1, 1, "c")), [("tunnel_up", None)])


class Fake:
    def __init__(self):
        self.calls, self.fail = 0, False

    async def get_ipsec_list(self, name):
        self.calls += 1
        if self.fail:
            raise OSError("unreachable")
        return [policy()] if name == "policy" else ACTIVE

    async def get_ipsec_sa_traffic(self):
        return sas(5, 5)


class Device(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        swap(self, iw, "_PATH", os.path.join(d.name, "w.json"))
        swap(self, iw, "_next", {})
        swap(self, iw, "_rows", {})
        swap(self, iw, "_reads", {})
        self.c = Fake()

    def run_at(self, minute):
        return asyncio.run(iw.check_device(7, "R1", self.c, MON + minute * 60))

    def test_interval_failure_and_row(self):
        self.run_at(0)
        n = self.c.calls
        self.run_at(2)
        self.assertEqual(self.c.calls, n)                                                  # not due
        self.c.fail = True
        with self.assertRaises(OSError):
            self.run_at(6)
        self.assertEqual(iw.load()["tunnels"]["R1|lab"]["status"], "up")                   # not read is not down
        r = iw.rows()[0]
        self.assertEqual((r["tunnel_name"], r["status"], r["ipsec"]["remote"]), ("lab", "up", PEER))

    def test_a_dead_device_is_not_asked_every_round(self):
        self.c.fail = True
        with self.assertRaises(OSError):
            self.run_at(0)
        self.assertEqual(self.run_at(6), [])                                               # 15 min, not 5
        with self.assertRaises(OSError):
            self.run_at(16)
        iw.note_read(7, "R1", "OSError: unreachable")
        self.assertEqual((iw.summary()["failed_count"], iw.summary()["failed"][0]["device"]), (1, "R1"))
        self.c.fail = False
        self.run_at(32)
        s = iw.summary()
        self.assertEqual((s["routers_read"], s["with_tunnels"], s["failed_count"]), (1, 1, 0))
        n = self.c.calls
        self.run_at(37)
        self.assertGreater(self.c.calls, n)                                                # known tunnels: every 5 min

    def test_real_policy_output_is_read(self):
        # the fields of /ip ipsec policy print detail on RouterOS 7.25, values as the API library casts them
        base = {"peer": "lab", "tunnel": True, "group": "default", "src-address": "10.1.0.5/32", "src-port": "any", "dst-address": "10.2.0.12/32",
                "dst-port": "any", "protocol": "all", "action": "encrypt", "level": "unique", "ipsec-protocols": "esp", "sa-src-address": US,
                "sa-dst-address": PEER, "proposal": "lab", "ph2-count": 0, "ph2-state": "no-phase2", "disabled": False}
        seen = iw.read([base, {**base, "invalid": True}, {**base, "disabled": True}], ACTIVE, [])
        self.assertEqual([(x["name"], x["up"], x["why"], len(x["policies"])) for x in seen], [("lab", False, "phase2", 1)])

    def test_settings_from_central(self):
        self.run_at(0)
        op = {"op": "tunnel_watch", "device": "R1", "tunnel": "lab", "watch": True, "idle_min": 30, "always": True}
        from services import activity
        swap(self, activity, "record", lambda *a, **k: None)
        self.assertTrue(assets.apply_central_op(op)["ok"])
        self.assertEqual(iw.rows()[0]["ipsec"]["settings"], {"watch": True, "idle_min": 30, "always": True})
        for bad in ({"tunnel": "other"}, {"watch": "yes"}, {"idle_min": 99999}, {"idle_min": "x"}):
            self.assertFalse(assets.apply_central_op({**op, **bad})["ok"], bad)

    def test_the_plain_row_of_the_same_peer_is_replaced(self):
        self.run_at(0)
        plain = [{"tunnel_type": "ipsec", "tunnel_name": n, "device_id": 7, "device_name": "R1", "status": "up"} for n in (PEER, "192.0.2.77")]
        self.assertEqual([r["tunnel_name"] for r in tm._with_ipsec_rows(plain)], ["192.0.2.77", "lab"])


class Client(unittest.TestCase):
    def test_keys_never_leave_the_client(self):
        c = MikrotikClient("192.0.2.1", "u", "p")

        async def answer(rest, api, single_object=False):
            return [{**sas(1, 1)[0], "auth-key": "SECRET", "enc-key": "SECRET"}]
        c._rest_or_api = answer
        self.assertNotIn("SECRET", str(asyncio.run(c.get_ipsec_sa_traffic())))


class Soc(unittest.TestCase):
    def test_recovery_closes_the_same_alert(self):
        e = {"tunnel_type": "ipsec", "tunnel_name": "lab"}
        a, b = soc.CATALOG["tunnel_stalled"], soc.CATALOG["tunnel_flowing"]
        self.assertEqual(soc.fingerprint(a[0], "R1", {**e, "problem": "idle"}), soc.fingerprint(b[0], "R1", e))


if __name__ == "__main__":
    unittest.main()
