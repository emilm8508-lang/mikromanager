"""3.94.11: a router that refuses the agent's login is left alone for a while instead of being asked again on every read.

Seen at sanmed R1: the account's group had rest-api but neither api nor ssh. Every REST read became "logged in via rest-api" + "login failure
via api" in the router's log and the agent retried per read path - dozens of failed logins an hour, every 2-3 s while the live log was open.

Run from backend/:  python -m unittest discover -s tests -v
"""
import asyncio
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from librouteros.exceptions import TrapError  # noqa: E402
from services import mikrotik_client as mc  # noqa: E402
from _isolate import swap  # noqa: E402


class FakeTransport:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class ApiLogin(unittest.TestCase):
    def setUp(self):
        mc._auth_refused.clear()
        self.addCleanup(mc._auth_refused.clear)
        self.transports, self.logins = [], []

        def transport(**kw):
            t = FakeTransport()
            self.transports.append(t)
            return t

        def login(api, user, password):
            self.logins.append((user, password))
            if password != "good":
                raise TrapError(message="invalid user name or password (6)", category=None)

        swap(self, mc.librouteros, "create_transport", transport)
        swap(self, mc.librouteros_login, "plain", login)

    def connect(self, password="bad"):
        return mc._connect_and_login("192.168.1.1", "admin", password, port=8729, timeout=1)

    def test_a_refused_login_is_not_tried_again(self):
        with self.assertRaises(mc.AuthRefused):
            self.connect()
        self.assertTrue(self.transports[0].closed)
        for _ in range(5):
            with self.assertRaises(mc.AuthRefused):
                self.connect()
        self.assertEqual((len(self.logins), len(self.transports)), (1, 1), "one login on the router, then nothing")
        self.assertEqual([(a["via"], a["user"]) for a in mc.auth_refused("192.168.1.1")], [("api", "admin")])

    def test_another_password_or_saving_the_device_tries_at_once(self):
        with self.assertRaises(mc.AuthRefused):
            self.connect()
        self.connect("good")                                   # a corrected credential is another key
        self.assertEqual(len(self.logins), 2)
        mc.clear_auth_refused("192.168.1.1")
        with self.assertRaises(mc.AuthRefused):
            self.connect()
        self.assertEqual(len(self.logins), 3)

    def test_the_block_ends_after_its_time(self):
        with self.assertRaises(mc.AuthRefused):
            self.connect()
        for e in mc._auth_refused.values():
            e["at"] -= mc.AUTH_REFUSED_SEC + 1
        self.assertEqual(mc.auth_refused("192.168.1.1"), [])
        with self.assertRaises(mc.AuthRefused):
            self.connect()
        self.assertEqual(len(self.logins), 2)

    def test_a_refused_login_is_not_an_api_ssl_failure(self):
        mc._api_ssl_broken.pop("192.168.1.1", None)
        mc._API_BAD.pop("192.168.1.1", None)
        self.addCleanup(mc._API_BAD.pop, "192.168.1.1", None)
        self.addCleanup(mc._api_ssl_broken.pop, "192.168.1.1", None)
        self.addCleanup(mc._pool.clear)
        client = mc.MikrotikClient("192.168.1.1", "admin", "bad", api_port=8729)
        with self.assertRaises(mc.AuthRefused):
            asyncio.run(client.api_command("/system/resource"))
        self.assertNotIn("192.168.1.1", mc._api_ssl_broken, "the TLS handshake was fine")
        self.assertFalse(mc.api_preferred("192.168.1.1"), "REST first for a while - before, a refused login counted as 'the API answers'")


class RestLogin(unittest.TestCase):
    """A real HTTP server on 127.0.0.1 answering like RouterOS: 401 for a refused login, 403 for one refused request."""

    def setUp(self):
        mc._auth_refused.clear()
        self.addCleanup(mc._auth_refused.clear)

    def run_with_server(self, status, calls):
        from aiohttp import web
        hits = []

        async def handler(request):
            hits.append(request.path)
            return web.json_response({"error": status}, status=status)

        async def main():
            app = web.Application()
            app.router.add_get("/rest/{tail:.*}", handler)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            port = site._server.sockets[0].getsockname()[1]
            client = mc.MikrotikClient("127.0.0.1", "admin", "pw", web_port=port)
            errors = []
            try:
                for path in calls:
                    try:
                        await client.rest_get(path)
                    except Exception as e:
                        errors.append(type(e).__name__)
            finally:
                await runner.cleanup()
            return errors

        errors = asyncio.run(main())
        return hits, errors

    def test_401_stops_every_rest_path(self):
        hits, errors = self.run_with_server(401, ["log", "interface", "ip/arp", "system/resource"])
        self.assertEqual(hits, ["/rest/log"], "the other paths are not sent to the router")
        self.assertEqual(errors, ["ClientResponseError", "AuthRefused", "AuthRefused", "AuthRefused"])
        self.assertEqual([a["via"] for a in mc.auth_refused("127.0.0.1")], ["rest"])

    def test_403_is_about_one_request_only(self):
        hits, errors = self.run_with_server(403, ["log", "interface"])
        self.assertEqual(len(hits), 2)
        self.assertEqual(mc.auth_refused("127.0.0.1"), [])


if __name__ == "__main__":
    unittest.main()
