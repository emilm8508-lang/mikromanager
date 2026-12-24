"""3.97.3: each router login of the agent is noted with why it was needed (first / idle / after an error / retry), what it was about to read
and which part of the agent asked - sanmed R1 showed "admin logged in / out via api" every 1-4 min although the API login is shared, and the
per-router counts alone could not say why.

Run from backend/:  python -m unittest discover -s tests -v
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import agent_self
from services import mikrotik_client as mc


class Api:
    def __init__(self):
        self.broken = False

    def __call__(self, cmd):
        if self.broken:
            raise TimeoutError("timed out")
        return [{"ok": cmd}]

    def close(self):
        pass


class Reasons(unittest.TestCase):
    def setUp(self):
        mc._pool.clear()
        agent_self._login_detail.clear()
        agent_self._logins.clear()
        self.addCleanup(mc._pool.clear)
        self.addCleanup(agent_self._login_detail.clear)
        self.addCleanup(agent_self._logins.clear)
        self.apis = []
        self.key = ("10.9.9.1", 8728, "u", "p")

    def connect(self):
        a = Api()
        self.apis.append(a)
        return a

    def call(self, cmd):
        return mc.pooled_call(self.key, self.connect, lambda api: list(api(cmd)), what=cmd, origin="ipsec_watch.check_device")

    def reasons(self):
        return [r[3] for r in agent_self._login_detail]

    def test_first_idle_and_broken(self):
        self.call("/ip/ipsec/policy/print")
        self.call("/log/print")                                        # shared: no new login
        self.assertEqual(self.reasons(), ["first"])
        mc._pool[self.key]["used"] -= mc.API_IDLE_SEC + 1
        self.call("/log/print")
        self.assertEqual(self.reasons()[-1], "idle")
        self.apis[-1].broken = True                                    # the shared connection stopped answering
        self.call("/ip/arp/print")
        self.assertEqual(self.reasons()[-1], "retry after TimeoutError on /ip/arp/print")
        self.assertEqual(len(self.apis), 3)

    def test_after_a_failed_fresh_login(self):
        def bad():
            a = Api()
            a.broken = True
            self.apis.append(a)
            return a
        with self.assertRaises(TimeoutError):
            mc.pooled_call(self.key, bad, lambda api: list(api("/x/print")), what="/x/print")
        self.call("/log/print")
        self.assertEqual(self.reasons(), ["first", "after TimeoutError on /x/print"])

    def test_summary_for_central(self):
        for _ in range(3):
            agent_self.note_login("10.9.9.2", kind="rest", reason="rest request", what="GET system/resource", origin="resource_monitor.run")
        self.call("/log/print")
        top = agent_self.logins()["top"]
        self.assertEqual([(t["ip"], t["n"]) for t in top], [("10.9.9.2", 3), ("10.9.9.1", 1)])
        self.assertEqual(top[0]["reasons"], [{"key": "rest request", "n": 3}])
        self.assertEqual(top[0]["what"][0]["key"], "GET system/resource")
        self.assertEqual(top[1]["origins"], [{"key": "ipsec_watch.check_device", "n": 1}])
        agent_self.note_login("10.9.9.3")                              # the old call still works, without detail
        self.assertEqual(agent_self.logins()["routers"], 3)


    def test_rest_first_with_the_api_error(self):
        """3.97.4: sanmed's top routers were read only over REST (a login per request); the summary says why - the API's last error."""
        import asyncio
        c = mc.MikrotikClient("10.9.9.4", "u", "p")

        async def run():
            def boom(*a, **k):
                raise ConnectionRefusedError("refused")
            old = mc._connect_and_login
            mc._connect_and_login = boom
            try:
                with self.assertRaises(ConnectionRefusedError):
                    await c.api_command("/log")
            finally:
                mc._connect_and_login = old
        asyncio.run(run())
        self.addCleanup(lambda: (mc._API_BAD.pop("10.9.9.4", None), mc._API_ERR.pop("10.9.9.4", None)))
        agent_self.note_login("10.9.9.4", kind="rest", reason="rest request", what="GET log")
        top = agent_self.logins()["top"][0]
        self.assertTrue(top["rest_first"])
        self.assertEqual(top["api_error"], "port 8728 /log/print: ConnectionRefusedError: refused")

    def test_big_table_gets_a_longer_timeout_then_the_old_one_back(self):
        """3.97.6: sanmed R1's bridge host table ran over the 8 s timeout every few minutes - a logout and a new login each time."""
        class Sock:
            def __init__(self):
                self.t, self.seen = 8.0, []

            def gettimeout(self):
                return self.t

            def settimeout(self, t):
                self.t = t
        sock = Sock()

        class Fake:
            def __init__(self):
                self.protocol = type("P", (), {"transport": type("T", (), {"sock": sock})()})()

            def __call__(self, cmd):
                sock.seen.append((cmd, sock.t))
                return [{}]
        api = Fake()
        mc._run_read(api, "/interface/bridge/host/print")
        mc._run_read(api, "/system/resource/print")
        self.assertEqual(sock.seen, [("/interface/bridge/host/print", mc.SLOW_READ_SEC), ("/system/resource/print", 8.0)])
        self.assertEqual(sock.t, 8.0)

if __name__ == "__main__":
    unittest.main()
