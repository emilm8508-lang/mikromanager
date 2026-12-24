"""
Mikrotik device client — tries multiple access methods in order:

  1. REST API (RouterOS v7+, requires www service)
  2. Binary API (port 8728/8729, requires api service — RouterOS v3+)
  3. SNMP v2c (port 161, read-only, requires snmp + community)

Each high-level method tries REST first, falls back to API, then SNMP.
If all three fail (or aren't configured), raises with the last error.
"""
import asyncio
import aiohttp
import hashlib
import os
import re
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional
import librouteros
from librouteros import login as librouteros_login
from services.snmp_client import SnmpClient
from collections import deque
from datetime import datetime

# Every login this agent makes to a router (each REST request is a new connection, so a new "logged in via rest-api" line in the
# router's log; each binary-API call a login + logout pair) is noted here with the part of the agent that asked for it, so an
# unexpected stream of logins can be traced: GET /api/system/device-access.
_ACCESS_LOG: "deque" = deque(maxlen=3000)
_CLIENT_MODULES = ("services.mikrotik_client", "services.device_client", "services.cisco_client")


def _caller(depth: int = 2) -> tuple:
    """(origin, via): the outermost and the innermost of the agent's own modules that led to this call."""
    chain = []                                        # innermost first: the agent's own modules that led to this call
    try:
        f = sys._getframe(depth)
    except ValueError:
        return "other", None
    while f is not None:
        mod = f.f_globals.get("__name__") or ""
        if mod.startswith(("services.", "api.")) and mod not in _CLIENT_MODULES:
            name = f"{mod.split('.', 1)[1]}.{f.f_code.co_name}"
            if not chain or chain[-1] != name:
                chain.append(name)
        f = f.f_back
    return (chain[-1] if chain else "other"), (chain[0] if len(chain) > 1 else None)


def _note_login(ip: str, kind: str, reason: str, what: Optional[str], origin: Optional[str]) -> None:
    """3.97.3: one real login on a router (the router logs it as "logged in ... via api / rest-api / ssh") with why it was needed."""
    try:
        from services import agent_self
        agent_self.note_login(ip, kind=kind, reason=reason, what=what, origin=origin)
    except Exception:
        pass


def _note_access(kind: str, ip: str, what: str) -> None:
    try:
        origin, via = _caller(2)                     # from the caller of _note_access, as before
        _ACCESS_LOG.append({"at": datetime.utcnow(), "kind": kind, "ip": ip, "what": what, "origin": origin, "via": via})
    except Exception:
        pass


def access_summary(minutes: int = 180) -> dict:
    """Router logins of the last `minutes`, grouped by the part of the agent that made them."""
    since = datetime.utcnow().timestamp() - minutes * 60
    groups: dict = {}
    for e in _ACCESS_LOG:
        if e["at"].timestamp() < since:
            continue
        g = groups.setdefault(e["origin"], {"origin": e["origin"], "count": 0, "devices": set(), "via": set(), "times": [], "kinds": set()})
        g["count"] += 1
        g["devices"].add(e["ip"])
        g["kinds"].add(e["kind"])
        if e["via"]:
            g["via"].add(e["via"])
        g["times"].append(e["at"])
    out = []
    for g in groups.values():
        ts = sorted(g["times"])
        gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
        out.append({"origin": g["origin"], "logins": g["count"], "devices": len(g["devices"]), "kinds": sorted(g["kinds"]), "called_from": sorted(g["via"])[:6],
                    "typical_gap_sec": round(sorted(gaps)[len(gaps) // 2]) if gaps else None, "first": ts[0].isoformat() + "Z", "last": ts[-1].isoformat() + "Z"})
    out.sort(key=lambda x: -x["logins"])
    return {"minutes": minutes, "total": sum(g["logins"] for g in out), "by_origin": out}

# Dedicated pool for the binary-API's blocking librouteros calls — NOT the
# asyncio default executor (loop.run_in_executor(None, ...)), which is
# shared process-wide with agent_backup.py/firmware.py/scanner.py/
# supply_chain.py/updater.py and Starlette/anyio's own internals, and
# defaults to only min(32, os.cpu_count() + 4) workers — on a small VPS
# with 1-2 CPUs that can be as few as 5-6. tunnel_monitor.py and (as of
# this session) resource_monitor.py both poll every Mikrotik device's
# get_resource()/get_interfaces() every 2 minutes, each call falling back
# to this blocking path for any device whose REST is broken; confirmed on
# a production agent that adding the second poller was enough to starve
# that small shared pool — calls queued longer than their own 8s timeout,
# the calling coroutine gave up and moved on, but the now-orphaned thread
# (asyncio.wait_for cannot actually stop an already-running executor
# thread — concurrent.futures.Future.cancel() is a no-op once RUNNING)
# kept running and eventually opened its socket anyway, arriving later
# than any caller was still waiting for it. Submission outpacing drain on
# a starved pool meant more of these orphaned-but-still-socket-holding
# threads existed at any given moment than the pool could clear, which is
# what actually grew the process's open-fd count over hours until it hit
# the OS limit — not a single unclosed socket, a backlog of them. Sized
# generously (I/O-bound blocking calls, not CPU-bound work, so more
# threads than cpu_count is fine and expected) and independent of
# os.cpu_count() specifically to not repeat the same mistake.
_API_EXECUTOR = ThreadPoolExecutor(
    max_workers=int(os.environ.get("MIKROTIK_API_EXECUTOR_WORKERS", "32")),
    thread_name_prefix="mikrotik-api",
)

# WireGuard peer considered "up" if it handshook within this many seconds —
# RouterOS/community convention: persistent-keepalive (when configured)
# re-handshakes on roughly this cadence, so a peer that's gone quiet this
# long is treated as dead rather than merely idle.
WG_HANDSHAKE_STALE_SEC = 180


def _parse_duration_to_sec(value) -> Optional[int]:
    """RouterOS's last-handshake sometimes comes back as a plain integer of
    seconds, sometimes as a human duration string like '2m30s' or '1h2m3s'
    (CLI-style) depending on API path/version — handle both rather than
    assuming one. Returns None for missing/never-handshaked/unparseable."""
    if value is None or value == "" or value == "never":
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        if value.isdigit():
            return int(value)
        m = re.match(r'^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?$', value.strip())
        if m and any(m.groups()):
            d, h, mi, s, _ms = (int(g) if g else 0 for g in m.groups())
            return d * 86400 + h * 3600 + mi * 60 + s
    return None


def _wireguard_peer_status(peer: dict) -> str:
    if str(peer.get("disabled", "false")).lower() in ("true", "yes"):
        return "down"
    age = _parse_duration_to_sec(peer.get("last-handshake"))
    if age is None:
        return "down"
    return "up" if age <= WG_HANDSHAKE_STALE_SEC else "down"


# Remembers, per (device IP, REST path), whether REST is known to fail on
# that device — so repeated polling doesn't keep paying for a doomed REST
# auth roundtrip (each one is a login+logout in the device's own system
# log) before falling back to the binary API every single time. Keyed by
# IP rather than held on the client instance since a fresh MikrotikClient
# is constructed for nearly every call site. Re-probed after
# _REST_BROKEN_TTL in case the underlying cause (cert, disabled www
# service, RouterOS upgrade) gets fixed.
_rest_broken: dict = {}
_REST_BROKEN_TTL = 3600


def _rest_is_broken(key: tuple) -> bool:
    ts = _rest_broken.get(key)
    return ts is not None and (time.time() - ts) < _REST_BROKEN_TTL


def _mark_rest_broken(key: tuple) -> None:
    _rest_broken[key] = time.time()


def _mark_rest_ok(key: tuple) -> None:
    _rest_broken.pop(key, None)


# Same reasoning as _rest_broken above, but for api-ssl's TLS handshake
# specifically — a persistent cipher/protocol mismatch would otherwise
# retry the SAME doomed handshake on every single poll, spamming the
# device's own log with RouterOS's "ssl: no common ciphers" error each
# time (confirmed on a real device). Keyed by IP only — the failure is
# connection-level, before any command is even sent.
_api_ssl_broken: dict = {}
_api_ssl_failures: dict = {}
_API_SSL_BROKEN_TTL = 3600
_API_SSL_MAX_TTL = 24 * 3600


def _api_ssl_ttl(ip: str) -> int:
    """1 h after the first failure, doubling with each further one, at most a day: every failed try is a "ssl: no common ciphers" line in
    the router's log - seen in production as ~500 lines per device in three weeks from the hourly retry."""
    n = max(1, _api_ssl_failures.get(ip, 1))
    return min(_API_SSL_MAX_TTL, _API_SSL_BROKEN_TTL * 2 ** (n - 1))


# ── one API login per router, kept for a while (3.73) ─────────────────────────────────────────────────────────────────────────────────
# Every read used to log in, run one command and log out: about a dozen modules poll each router (resources, logs, DHCP / ARP, WAN scan,
# tunnels, topology, logging check ...), so a router's log filled with the agent's own "user webshot logged in / out" - seen: seven of
# them within 4 seconds on sanmed R2's access point. Now a router's API login is kept open and shared for API_IDLE_SEC after its last
# use; the commands to one router run one after another on it; a connection that broke is closed and the command tried once on a fresh
# one. Sockets are closed when idle (checked at every use) - the leak of 2.x (open sockets piling up) cannot come back through here.
import threading
from librouteros.exceptions import TrapError, MultiTrapError

API_IDLE_SEC = 900.0                 # 3.80: 15 min - longer than the agent's polling cycles (~12.5 min seen), so one login serves many cycles
_pool_lock = threading.Lock()
_pool: dict = {}                     # (ip, port, user, password, ssl) -> {"api", "lock", "used", "logins"}


def _pool_close(e: dict) -> None:
    api, e["api"] = e.get("api"), None
    if api is not None:
        try:
            api.close()
        except Exception:
            pass


def _pool_reap(now: float) -> None:
    """Closes the connections not used for API_IDLE_SEC (only those nobody is using right now)."""
    with _pool_lock:
        entries = list(_pool.items())
    for key, e in entries:
        if e["api"] is not None and now - e["used"] > API_IDLE_SEC and e["lock"].acquire(blocking=False):
            try:
                if e["api"] is not None and now - e["used"] > API_IDLE_SEC:
                    _pool_close(e)
                    e["closed"] = "idle"
            finally:
                e["lock"].release()


def pooled_call(key: tuple, connect, run, what: Optional[str] = None, origin: Optional[str] = None):
    """run(api) on the shared connection of `key`, logging in with connect() only when there is none (or it went idle / broke)."""
    now = time.time()
    _pool_reap(now)
    with _pool_lock:
        e = _pool.setdefault(key, {"api": None, "lock": threading.Lock(), "used": 0.0, "logins": 0, "closed": None})
    with e["lock"]:
        for attempt in (0, 1):
            fresh = e["api"] is None or time.time() - e["used"] > API_IDLE_SEC
            if fresh:
                # 3.97.3: why a new login - the first one, the shared one went idle, or the last command broke the connection (and how)
                if attempt:
                    reason = f"retry after {e.get('closed') or 'error'}"
                elif e["api"] is not None or e.get("closed") == "idle":
                    reason = "idle"
                elif e.get("closed"):
                    reason = f"after {e['closed']}"
                else:
                    reason = "first" if not e["logins"] else "reopened"
                _pool_close(e)
                e["api"] = connect()
                e["logins"] += 1
                e["closed"] = None
                _note_login(key[0], "api", reason, what, origin)   # 3.77: logins per router and hour (to Central)
            try:
                out = run(e["api"])
                e["used"] = time.time()
                return out
            except (TrapError, MultiTrapError):
                e["used"] = time.time()                  # the router said no to the command; the connection itself is fine
                raise
            except Exception as x:
                _pool_close(e)                           # broken (closed by the router, a timeout ...): never reused
                e["closed"] = f"{type(x).__name__} on {what}" if what else type(x).__name__
                if fresh or attempt:
                    raise


# 3.79: a device whose API answered is read over that one shared API login first. RouterOS logs every REST request as a login of its own
# ("logged in from <agent> via rest-api" + "logged in via api" + the logouts), so REST-first reads kept filling the routers' logs with
# the agent's logins although the API login was shared since 3.73 (seen at sanmed: R2-AP1, a pair every minute). REST stays the fallback.
_API_GOOD: dict = {}                     # ip -> time of the last read that worked over the API
_API_BAD: dict = {}                      # ip -> when the API did not answer: REST first for API_BAD_SEC
API_BAD_SEC = 1800
# 3.97.6: reads of big tables get longer than the 8 s socket timeout of a login. Seen at sanmed R1: /interface/bridge/host/print ran over
# 8 s every few minutes, the shared connection was closed as broken and the agent logged in again at once - 23 "logged out / logged in
# via api" pairs an hour. They get SLOW_READ_SEC on the shared connection; the rest keep the 8 s.
SLOW_READ_SEC = 30.0
_SLOW_READS = ("/interface/bridge/host/", "/ip/arp/", "/ip/dhcp-server/lease/", "/log/", "/ip/firewall/address-list/", "/ip/route/",
               "/ip/firewall/connection/")


def _run_read(api, cmd: str) -> list:
    """list(api(cmd)) with the socket timeout raised for a big table and put back afterwards."""
    sock = getattr(getattr(getattr(api, "protocol", None), "transport", None), "sock", None)
    slow = sock is not None and cmd.startswith(_SLOW_READS)
    old = sock.gettimeout() if slow else None
    if slow:
        sock.settimeout(SLOW_READ_SEC)
    try:
        return list(api(cmd))
    finally:
        if slow:
            try:
                sock.settimeout(old)
            except Exception:
                pass


_API_ERR: dict = {}                      # 3.97.4: ip -> (when, the error) of the last API read that failed - why REST is used instead


def api_state(ip: str) -> dict:
    """Whether reads go to the shared API login or to REST (each REST request is a login of its own) and the last API error."""
    e = _API_ERR.get(ip)
    return {"rest_first": not api_preferred(ip), "api_error": e[1] if e else None,
            "api_error_at": datetime.utcfromtimestamp(e[0]).isoformat() + "Z" if e else None}


def api_preferred(ip: str) -> bool:
    """3.80: the API first by default - before, only after an API read had worked, and on a router where REST always worked that never
    happened (seen at mcprojekt: a REST login every ~12.5 min). REST first only for API_BAD_SEC after the API did not answer."""
    t = _API_BAD.get(ip)
    return t is None or time.time() - t > API_BAD_SEC


def pool_stats() -> dict:
    """{ip: logins} since the start - for checking that a router is not logged into over and over."""
    with _pool_lock:
        return {k[0]: e["logins"] for k, e in _pool.items()}


def _api_ssl_is_broken(ip: str) -> bool:
    ts = _api_ssl_broken.get(ip)
    return ts is not None and (time.time() - ts) < _api_ssl_ttl(ip)


def _mark_api_ssl_broken(ip: str) -> None:
    _api_ssl_broken[ip] = time.time()
    _api_ssl_failures[ip] = _api_ssl_failures.get(ip, 0) + 1


def _mark_api_ssl_ok(ip: str) -> None:
    _api_ssl_broken.pop(ip, None)
    _api_ssl_failures.pop(ip, None)


# ── a router that refuses the agent's login (3.94.11) ─────────────────────────────────────────────────────────────────────────────────
# Seen in production (sanmed R1): the account's group had rest-api but neither api nor ssh. RouterOS serves every REST request through an
# internal API login, so each REST read ended as "logged in via rest-api" + "login failure via api" - and the agent retried it per read
# path (REST is remembered as broken per path, a refused API login looked like "the router answered"), dozens of failed logins an hour,
# every 2-3 s while the live log was open. Now a refused login stops that way in for that account on that router: REST (HTTP 401), the
# API (a trap at /login) and SSH (authentication failed) each for AUTH_REFUSED_SEC, without touching the router. Another password or
# account is another key, so changing the credential lifts it at once; saving the device lifts it as well (after fixing the group).
AUTH_REFUSED_SEC = 3 * 3600
_auth_refused: dict = {}             # (ip, user, sha256(password)[:16], via) -> {"at", "detail"}


class AuthRefused(ConnectionError):
    """The router refused this account's login over this way in a short while ago: not tried again until AUTH_REFUSED_SEC passes."""


def _auth_key(ip: str, username: str, password: str, via: str) -> tuple:
    return (ip, username or "", hashlib.sha256((password or "").encode()).hexdigest()[:16], via)


def _check_auth(ip: str, username: str, password: str, via: str) -> None:
    e = _auth_refused.get(_auth_key(ip, username, password, via))
    if e and time.time() - e["at"] < AUTH_REFUSED_SEC:
        until = time.strftime("%H:%M", time.localtime(e["at"] + AUTH_REFUSED_SEC))
        raise AuthRefused(f"{ip} refused the login of {username} over {via} ({e['detail']}); not tried again until {until} - check the "
                          f"account's group on the router (api, rest-api, ssh), then save the device to try at once")


def _mark_auth_refused(ip: str, username: str, password: str, via: str, detail: str) -> None:
    _auth_refused[_auth_key(ip, username, password, via)] = {"at": time.time(), "detail": str(detail)[:200]}


def auth_refused(ip: str) -> list:
    """The ways in this router refuses now: [{"via", "user", "at", "until", "detail"}] (for the device page)."""
    now, out = time.time(), []
    for (kip, user, _h, via), e in list(_auth_refused.items()):
        if kip == ip and now - e["at"] < AUTH_REFUSED_SEC:
            out.append({"via": via, "user": user, "detail": e["detail"],
                        "at": datetime.utcfromtimestamp(e["at"]).isoformat() + "Z",
                        "until": datetime.utcfromtimestamp(e["at"] + AUTH_REFUSED_SEC).isoformat() + "Z"})
    return sorted(out, key=lambda x: x["via"])


def clear_auth_refused(ip: str) -> None:
    for k in [k for k in _auth_refused if k[0] == ip]:
        _auth_refused.pop(k, None)


def _connect_and_login(host: str, username: str, password: str, *, port: int,
                       timeout: float, ssl_wrapper=None) -> librouteros.Api:
    """Same as librouteros.connect(), except it closes the transport on ANY
    login failure — not just (ConnectionClosed, FatalError).

    librouteros==4.2.0's own connect() (the latest release on PyPI, checked)
    only closes the socket it just opened when login raises ConnectionClosed
    or FatalError:
        try:
            login_method(api, username, password)
            return api
        except (ConnectionClosed, FatalError):
            transport.close()
            raise
    RouterOS answers bad credentials with a `!trap`, which the library raises
    as TrapError — a plain ProtocolError, not a FatalError — so that except
    clause never fires and the raw TCP socket is leaked with nothing left to
    close it (connect() never returns the transport on failure). Confirmed
    on a production agent: repeated login attempts against a device with a
    stale/rotated password (e.g. from the periodic refresher, or worse, the
    live-logs SSE stream polling every 3s) exhausted the process's file
    descriptors within a working day, eventually crashing with 'Too many
    open files' on socket.accept(). This reimplements connect()'s few lines
    locally with a broad `except Exception` instead."""
    _check_auth(host, username, password, "api")
    transport = librouteros.create_transport(
        host=host, port=port, saddr=None, timeout=timeout, ssl_wrapper=ssl_wrapper,
    )
    protocol = librouteros.ApiProtocol(transport=transport, encoding="ASCII")
    api = librouteros.Api(protocol=protocol)
    try:
        librouteros_login.plain(api, username, password)
        return api
    except (TrapError, MultiTrapError) as e:
        transport.close()
        # /login refused (wrong password, or the group has no "api"): not a refused command, the API is closed to this account
        _mark_auth_refused(host, username, password, "api", f"login refused: {e}")
        raise AuthRefused(f"{host} refused the API login of {username}: {e}") from e
    except Exception:
        transport.close()
        raise


class MikrotikClient:
    def __init__(self, ip: str, username: str, password: str,
                 api_port: int = 8728, web_port: int = 80,
                 snmp_community: Optional[str] = None, snmp_port: int = 161):
        self.ip = ip
        self.username = username
        self.password = password
        self.api_port = api_port
        self.web_port = web_port
        self.snmp_community = snmp_community
        self.snmp_port = snmp_port
        self._rest_base = f"http://{ip}:{web_port}/rest"
        self._snmp = SnmpClient(ip, snmp_community, port=snmp_port) if snmp_community else None

    # ── REST API (RouterOS v7) ────────────────────────────────────────────────

    async def _rest_request(self, method: str, path: str, data: Optional[dict] = None) -> Any:
        url = f"{self._rest_base}/{path.lstrip('/')}"
        _check_auth(self.ip, self.username, self.password, "rest")
        _note_access("rest", self.ip, f"{method} {path}")
        _note_login(self.ip, "rest", "rest request", f"{method} {path}", _caller()[0])   # every REST request is a login on RouterOS (3.77)
        auth = aiohttp.BasicAuth(self.username, self.password)
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        timeout = aiohttp.ClientTimeout(total=8)
        async with aiohttp.ClientSession() as session:
            async with session.request(method, url, json=data, auth=auth,
                                       ssl=ssl_ctx, timeout=timeout) as resp:
                if resp.status == 401:
                    # the login itself was refused (RouterOS: a wrong password, or a group without rest-api or api); a 403 / 400 is about
                    # one request and does not stop the others
                    _mark_auth_refused(self.ip, self.username, self.password, "rest", "HTTP 401")
                resp.raise_for_status()
                if resp.content_length == 0:
                    return {}
                return await resp.json()

    async def rest_get(self, path: str) -> Any:
        return await self._rest_request("GET", path)

    async def rest_patch(self, path: str, data: dict) -> Any:
        return await self._rest_request("PATCH", path, data)

    async def rest_put(self, path: str, data: dict) -> Any:
        return await self._rest_request("PUT", path, data)

    async def rest_delete(self, path: str) -> Any:
        return await self._rest_request("DELETE", path)

    async def rest_post(self, path: str, data: Optional[dict] = None) -> Any:
        """RouterOS REST commands (e.g. system/reboot) are POSTs."""
        return await self._rest_request("POST", path, data if data is not None else {})

    # ── Binary API protocol (RouterOS v3+, port 8728) ─────────────────────────

    async def api_command(self, command: str) -> list:
        """Execute /command/print via binary API on port 8728 (plain) or
        8729 (api-ssl, TLS-wrapped). Runs in thread because librouteros is
        sync. Used as fallback when REST is not available.

        api-ssl support was missing entirely until now: librouteros.connect
        takes an ssl_wrapper callable for exactly this, but it was never
        passed — confirmed on a real router (IP Services list) where the
        plain "api" service was disabled (moved off its default port) and
        only api-ssl was enabled, making that router fully unreachable via
        the binary API path regardless of api_port's value.

        RouterOS's embedded TLS stack is often older/more restrictive than
        a modern OpenSSL 3.x client's default cipher list (which enforces
        SECLEVEL=2, rejecting plenty of ciphers a small embedded device
        might still offer) — confirmed on a real device logging "ssl: no
        common ciphers" against every connection attempt once api-ssl
        support was added here. Lowered the security level and allowed
        older TLS versions to widen compatibility; if it still fails, the
        circuit-breaker below stops retrying the same doomed handshake on
        every poll cycle."""
        loop = asyncio.get_event_loop()
        _note_access("api-ssl" if self.api_port == 8729 else "api", self.ip, command)

        def _connect():
            ssl_wrapper = None
            if self.api_port == 8729:
                if _api_ssl_is_broken(self.ip):
                    raise ConnectionError(f"api-ssl previously failed for {self.ip}, skipping retry")
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                # RouterOS api-ssl WITHOUT a certificate offers only anonymous Diffie-Hellman (ADH) ciphers - the cause of its log line
                # "ssl: no common ciphers" at every try (seen: mcprojekt's APs and switches). The usual ciphers first, then ADH; never
                # null encryption. The certificate is not verified anyway (CERT_NONE above), so ADH adds no new exposure.
                for spec in ("ALL:!eNULL:@SECLEVEL=0", "DEFAULT@SECLEVEL=1"):
                    try:
                        ctx.set_ciphers(spec)
                        break
                    except ssl.SSLError:
                        continue
                ssl_wrapper = ctx.wrap_socket
            try:
                api = _connect_and_login(
                    self.ip, self.username, self.password,
                    port=self.api_port, timeout=8, ssl_wrapper=ssl_wrapper,
                )
            except AuthRefused:
                raise                                          # the TLS handshake worked (or was not tried): not an api-ssl problem
            except Exception:
                if self.api_port == 8729:
                    _mark_api_ssl_broken(self.ip)
                raise
            if self.api_port == 8729:
                _mark_api_ssl_ok(self.ip)
            return api

        # librouteros expects paths like "/system/resource/print"
        cmd = command if command.startswith("/") else f"/{command}"
        if not cmd.endswith("/print"):
            cmd = f"{cmd}/print"
        key = (self.ip, self.api_port, self.username, self.password)

        origin = _caller()[0]

        def _run():
            return pooled_call(key, _connect, lambda api: _run_read(api, cmd), what=cmd, origin=origin)

        try:
            out = await loop.run_in_executor(_API_EXECUTOR, _run)
        except (TrapError, MultiTrapError):
            _API_GOOD[self.ip] = time.time()           # the router answered (it refused the command): the API itself works
            _API_BAD.pop(self.ip, None)
            raise
        except Exception as x:
            _API_GOOD.pop(self.ip, None)               # the API does not answer: REST first for a while
            _API_BAD[self.ip] = time.time()
            _API_ERR[self.ip] = (time.time(), f"port {self.api_port} {cmd}: {type(x).__name__}: {x}"[:200])
            raise
        _API_GOOD[self.ip] = time.time()
        _API_BAD.pop(self.ip, None)
        return out

    # ── Fallback orchestrator ─────────────────────────────────────────────────

    async def _rest_or_api(self, rest_path: str, api_path: str, single_object: bool = False):
        """Try REST, falling back to binary API — but skip the REST attempt
        entirely once it's known to be broken for this device+path (see
        _rest_broken above), instead of re-paying for a doomed auth
        roundtrip (and the login/logout log line it costs on the device)
        on every single poll."""
        key = (self.ip, rest_path)
        if api_preferred(self.ip):
            try:
                result = await self.api_command(api_path)
                if single_object and isinstance(result, list):
                    return result[0] if result else {}
                return result
            except (TrapError, MultiTrapError):
                raise
            except Exception:
                pass                                       # the API stopped answering: REST below
        if not _rest_is_broken(key):
            try:
                result = await self.rest_get(rest_path)
                _mark_rest_ok(key)
                return result
            except Exception:
                _mark_rest_broken(key)

        result = await self.api_command(api_path)
        if single_object and isinstance(result, list):
            return result[0] if result else {}
        return result

    async def _try_methods(self, rest_path: str, api_path: str,
                           snmp_fn=None, single_object: bool = False):
        """Try REST → API → SNMP in order. Returns first successful result."""
        errors = []
        key = (self.ip, rest_path)

        # 0. the shared API login first, once the API is known to answer (3.79)
        api_tried = api_preferred(self.ip)
        if api_tried:
            try:
                result = await self.api_command(api_path)
                if single_object and isinstance(result, list):
                    return result[0] if result else {}
                return result
            except Exception as e:
                errors.append(f"API: {type(e).__name__}: {e}")

        # 1. REST (skipped if known broken for this device+path)
        if not _rest_is_broken(key):
            try:
                result = await self.rest_get(rest_path)
                _mark_rest_ok(key)
                return result
            except Exception as e:
                _mark_rest_broken(key)
                errors.append(f"REST: {type(e).__name__}: {e}")

        # 2. Binary API (unless it was tried first above)
        if not api_tried:
            try:
                result = await self.api_command(api_path)
                if single_object and isinstance(result, list):
                    return result[0] if result else {}
                return result
            except Exception as e:
                errors.append(f"API: {type(e).__name__}: {e}")

        # 3. SNMP (only if community configured and helper given)
        if self._snmp and snmp_fn:
            try:
                return await snmp_fn()
            except Exception as e:
                errors.append(f"SNMP: {type(e).__name__}: {e}")

        # All failed — raise summarized error
        raise ConnectionError("Wszystkie metody dostępu zawiodły. " + " | ".join(errors))

    # ── High-level helpers (with fallback) ────────────────────────────────────

    async def get_identity(self) -> dict:
        snmp_fn = self._snmp.get_identity if self._snmp else None
        return await self._try_methods(
            "system/identity", "/system/identity",
            snmp_fn=snmp_fn, single_object=True,
        )

    async def get_resource(self) -> dict:
        snmp_fn = self._snmp.get_resource if self._snmp else None
        return await self._try_methods(
            "system/resource", "/system/resource",
            snmp_fn=snmp_fn, single_object=True,
        )

    async def get_routerboard(self) -> dict:
        try:
            return await self._rest_or_api("system/routerboard", "/system/routerboard", single_object=True)
        except Exception:
            return {}

    async def get_health(self) -> dict:
        """Board/CPU/PSU sensor readings from /system/health - shape
        genuinely differs by RouterOS version (confirmed via
        help.mikrotik.com/docs/spaces/ROS/pages/25690117/Health): v6
        returns a single flat object (e.g. {"temperature": "43", ...}
        directly); v7 restructured it into a list of {"name","value","type"}
        rows (name can be "temperature", "cpu-temperature",
        "board-temperature1"/"2", "pcb-temperature", "sfp-temperature",
        varies by hardware - entry-level boards often report none at all).
        Normalizes both shapes into one flat {name: value} dict so callers
        never need to know which RouterOS version they're talking to.
        Returns {} on any failure or if the hardware has no sensors."""
        try:
            raw = await self._rest_or_api("system/health", "/system/health", single_object=False)
        except Exception:
            return {}
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, list):
            if not raw:
                return {}
            # v7 shape (REST or binary API): multiple {"name","value","type"}
            # rows, one per sensor.
            if all(isinstance(r, dict) and "name" in r and "value" in r for r in raw):
                return {r["name"]: r["value"] for r in raw}
            # v6 binary-API shape: the whole flat object comes back as a
            # single-element list (the same "print always returns a list"
            # convention _rest_or_api's single_object=True unwraps
            # elsewhere) - not name/value pairs, just take it directly.
            if isinstance(raw[0], dict):
                return raw[0]
        return {}

    async def get_package_update_status(self) -> dict:
        """Trigger a live 'check for updates' and read the result — this
        asks the DEVICE ITSELF (aware of its own architecture and update
        channel), not a single global "latest" version guessed from a
        static file, so it's the only way to know accurately whether THIS
        specific model actually has a newer RouterOS available to it (some
        older/smaller boards stop receiving new major versions).

        RouterOS runs the check asynchronously — /system/package/update/
        check-for-updates returns immediately while the device contacts
        Mikrotik's servers in the background, so reading the result right
        away risks racing an unfinished check (community scripts commonly
        insert a ~3s delay for exactly this reason). Returns {} on any
        failure — caller treats that as "unknown", not "up to date"."""
        try:
            try:
                await self.rest_get("system/package/update/check-for-updates")
            except Exception:
                await self.api_command("/system/package/update/check-for-updates")
        except Exception:
            return {}

        await asyncio.sleep(3)

        try:
            info = await self._rest_or_api(
                "system/package/update", "/system/package/update", single_object=True)
        except Exception:
            return {}
        if not info:
            return {}
        return {
            "installed": info.get("installed-version"),
            "latest": info.get("latest-version"),
            "status": info.get("status"),
            "channel": info.get("channel", "stable"),
        }

    async def run_cli(self, commands: list, ssh_port: int = 22, timeout_sec: int = 30) -> str:
        """Runs RouterOS CLI lines over SSH - one exec per line on one
        connection - and returns a transcript ("> command" + its output per
        line). RouterOS prints failures into the output text (the exit code
        is always 0), so callers judge success from the text. Raises on SSH
        connect/auth failure."""
        origin = _caller()[0]

        def _sync() -> str:
            import paramiko
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(self.ip, port=ssh_port, username=self.username, password=self.password,
                                timeout=timeout_sec, banner_timeout=timeout_sec, auth_timeout=timeout_sec,
                                look_for_keys=False, allow_agent=False)
                _note_login(self.ip, "ssh", "ssh (cli)", (commands or [""])[0][:60], origin)
                parts = []
                for cmd in commands:
                    _, stdout, stderr = client.exec_command(cmd, timeout=timeout_sec)
                    text = stdout.read().decode("utf-8", errors="ignore") + stderr.read().decode("utf-8", errors="ignore")
                    parts.append(f"> {cmd}\n{text.rstrip()}".rstrip())
                return "\n".join(parts)
            finally:
                try:
                    client.close()
                except Exception:
                    pass

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_API_EXECUTOR, _sync)

    async def get_packages(self) -> list:
        """Installed packages (/system/package) — name, version, disabled flag."""
        try:
            return await self._rest_or_api("system/package", "/system/package")
        except Exception:
            return []

    async def get_update_channel(self) -> Optional[str]:
        """The configured update channel from /system/package/update — read
        only; unlike get_package_update_status() this does NOT trigger a
        check-for-updates against Mikrotik's servers. None when unreadable."""
        try:
            info = await self._rest_or_api("system/package/update", "/system/package/update", single_object=True)
        except Exception:
            return None
        return (info or {}).get("channel") or None

    async def get_wifi_overview(self) -> dict:
        """Raw wireless interfaces + registration (client) table, from
        whichever Wi-Fi stack the device runs: the RouterOS 7 "wifi" package
        first, then the legacy "wireless" one. {"flavor": None, ...} when the
        device has no Wi-Fi interfaces (or neither could be read) — parsed by
        services/fleet.py's parse_wifi(), kept raw here since the two stacks
        name their fields differently."""
        for flavor in ("wifi", "wireless"):
            try:
                ifaces = await self._rest_or_api(f"interface/{flavor}", f"/interface/{flavor}")
            except Exception:
                continue
            if not isinstance(ifaces, list) or not ifaces:
                continue
            try:
                regs = await self._rest_or_api(f"interface/{flavor}/registration-table",
                                                f"/interface/{flavor}/registration-table")
            except Exception:
                regs = []
            return {"flavor": flavor, "interfaces": ifaces, "registrations": regs if isinstance(regs, list) else []}
        return {"flavor": None, "interfaces": [], "registrations": []}

    async def get_interfaces(self) -> list:
        snmp_fn = self._snmp.get_interfaces if self._snmp else None
        return await self._try_methods("interface", "/interface", snmp_fn=snmp_fn)

    async def get_ip_addresses(self) -> list:
        snmp_fn = self._snmp.get_ip_addresses if self._snmp else None
        return await self._try_methods("ip/address", "/ip/address", snmp_fn=snmp_fn)

    async def get_routes(self) -> list:
        return await self._try_methods("ip/route", "/ip/route")

    async def get_interface_list_members(self) -> list:
        """/interface/list/member — RouterOS's own named interface-list
        membership (e.g. the "WAN"/"LAN" lists the default configuration
        template creates, and that Winbox's own Interfaces > Interface
        List view shows). When present, this is a more direct and
        authoritative signal for "which interfaces are WAN" than inferring
        it from routing tables — it's literally the operator's own stated
        intent, confirmed live on a real router (WAN list containing
        ether1 + ether8) — used as the preferred source in
        edge_discovery.py, with route-based inference only as a fallback
        for routers that don't define such a list at all."""
        try:
            return await self._rest_or_api("interface/list/member", "/interface/list/member")
        except Exception:
            return []

    async def get_neighbors(self) -> list:
        try:
            return await self._rest_or_api("ip/neighbor", "/ip/neighbor")
        except Exception:
            return []

    async def get_logs(self, limit: int = 100) -> list:
        """System log — REST or API only (not exposed via SNMP)."""
        return await self._rest_or_api("log", "/log")

    async def get_config_export(self, ssh_port: int = 22, timeout_sec: int = 20) -> str:
        """Plain-text /export of the device's full configuration, for
        services/drp_docs.py's disaster-recovery documentation — the one
        thing REST/API/SNMP can't give directly (they're resource-oriented,
        not a CLI console), so this is the one MikrotikClient method that
        goes over SSH instead, mirroring linux_manage.py's plain (no-sudo
        needed — RouterOS SSH already runs as the logged-in user's own
        privilege level) exec pattern.

        Deliberately plain `/export`, never `/export show-sensitive` — the
        default already redacts secrets (PPP/hotspot passwords, etc.), and
        this output can end up in a generated Word document; the point of
        that document is "type these commands back in", not "here are all
        the passwords too". Raises on any SSH/auth failure — the caller
        decides how to report a device it couldn't reach, same as every
        other best-effort per-device step in that module."""
        origin = _caller()[0]

        def _sync() -> str:
            import paramiko
            _check_auth(self.ip, self.username, self.password, "ssh")
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                try:
                    client.connect(self.ip, port=ssh_port, username=self.username, password=self.password,
                                    timeout=timeout_sec, banner_timeout=timeout_sec, auth_timeout=timeout_sec,
                                    look_for_keys=False, allow_agent=False)
                except paramiko.AuthenticationException as e:
                    _mark_auth_refused(self.ip, self.username, self.password, "ssh", f"{type(e).__name__}: {e}")
                    raise
                _note_login(self.ip, "ssh", "ssh (export)", "/export", origin)
                _, stdout, _ = client.exec_command("/export", timeout=timeout_sec)
                return stdout.read().decode("utf-8", errors="ignore")
            finally:
                try:
                    client.close()
                except Exception:
                    pass

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_API_EXECUTOR, _sync)

    # ── Response actions: the blocked-address list (services/soar.py) ─────────────

    BLOCK_LIST = "mm-blocked"
    BLOCK_RULE_COMMENT = "MikroManager: addresses blocked from the SOC"

    async def _write_api(self, command: str, **kwargs):
        """One write command over the binary API (the fallback when REST is not available: RouterOS before 7.1, or the REST service off)."""
        loop = asyncio.get_event_loop()
        origin = _caller()[0]

        def _run():
            ssl_wrapper = None
            if self.api_port == 8729:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                try:
                    ctx.set_ciphers("DEFAULT@SECLEVEL=1")
                except ssl.SSLError:
                    pass
                ssl_wrapper = ctx.wrap_socket
            api = _connect_and_login(self.ip, self.username, self.password, port=self.api_port, timeout=8, ssl_wrapper=ssl_wrapper)
            _note_login(self.ip, "api", "own connection (write)", command, origin)
            try:
                return tuple(api(command, **kwargs))
            finally:
                api.close()
        return await loop.run_in_executor(_API_EXECUTOR, _run)

    async def blocklist_entries(self) -> list:
        """The addresses on the "mm-blocked" list: [{".id", address, timeout, comment}]."""
        rows = await self._rest_or_api("ip/firewall/address-list", "/ip/firewall/address-list/print")
        return [r for r in (rows or []) if r.get("list") == self.BLOCK_LIST]

    async def blocklist_add(self, address: str, timeout: str, comment: str) -> None:
        """Adds an address to the list with a timeout (the router removes it itself when it runs out)."""
        data = {"list": self.BLOCK_LIST, "address": address, "timeout": timeout, "comment": comment[:120]}
        try:
            await self.rest_put("ip/firewall/address-list", data)
        except Exception:
            await self._write_api("/ip/firewall/address-list/add", **data)

    async def blocklist_remove(self, address: str) -> int:
        """Removes the address from the list; returns how many entries were removed."""
        n = 0
        for row in await self.blocklist_entries():
            if row.get("address") == address and row.get(".id"):
                try:
                    await self.rest_delete(f"ip/firewall/address-list/{row['.id']}")
                except Exception:
                    await self._write_api("/ip/firewall/address-list/remove", **{".id": row[".id"]})
                n += 1
        return n

    async def block_rule_present(self) -> bool:
        """Whether an enabled rule that drops what is on the list exists (raw or filter): without one the list does nothing."""
        for path, api_path in (("ip/firewall/raw", "/ip/firewall/raw/print"), ("ip/firewall/filter", "/ip/firewall/filter/print")):
            try:
                rows = await self._rest_or_api(path, api_path)
            except Exception:
                continue
            for r in rows or []:
                if r.get("src-address-list") == self.BLOCK_LIST and r.get("action") == "drop" and str(r.get("disabled", "false")).lower() != "true" and str(r.get("invalid", "false")).lower() != "true":
                    return True
        return False

    async def block_rule_install(self) -> str:
        """Adds the rule that drops the addresses on the list - in firewall raw, chain prerouting (before connection tracking, so it costs the router little) - and moves it
        to the top. Returns "top" when it is first, "end" when it could not be moved (it works, but a rule above it may accept the traffic first)."""
        data = {"chain": "prerouting", "src-address-list": self.BLOCK_LIST, "action": "drop", "comment": self.BLOCK_RULE_COMMENT}
        try:
            created = await self.rest_put("ip/firewall/raw", data)
            new_id = created.get(".id") if isinstance(created, dict) else None
        except Exception:
            await self._write_api("/ip/firewall/raw/add", **data)
            new_id = None
        try:
            rows = await self._rest_or_api("ip/firewall/raw", "/ip/firewall/raw/print")
            mine = [r for r in rows or [] if r.get("comment") == self.BLOCK_RULE_COMMENT and r.get("src-address-list") == self.BLOCK_LIST]
            new_id = new_id or (mine[-1].get(".id") if mine else None)
            first = rows[0].get(".id") if rows else None
            if not new_id or not first or first == new_id:
                return "top"
            try:
                await self.rest_post("ip/firewall/raw/move", {"numbers": new_id, "destination": first})
            except Exception:
                await self._write_api("/ip/firewall/raw/move", **{"numbers": new_id, "destination": first})
            return "top"
        except Exception:
            return "end"

    async def get_firewall_rules(self) -> dict:
        async def _get_one(rest_path, api_path):
            try:
                return await self._rest_or_api(rest_path, api_path)
            except Exception:
                return []
        return {
            "filter": await _get_one("ip/firewall/filter", "/ip/firewall/filter"),
            "nat": await _get_one("ip/firewall/nat", "/ip/firewall/nat"),
        }

    async def get_wireless(self) -> list:
        try:
            return await self._rest_or_api("interface/wireless", "/interface/wireless")
        except Exception:
            return []

    async def get_dhcp_leases(self) -> list:
        try:
            return await self._rest_or_api("ip/dhcp-server/lease", "/ip/dhcp-server/lease")
        except Exception:
            return []

    async def get_arp(self) -> list:
        try:
            return await self._rest_or_api("ip/arp", "/ip/arp")
        except Exception:
            return []

    async def get_bridge_hosts(self) -> list:
        """The bridge's learned MAC table — which physical port/interface a
        MAC was last seen on (services/host_monitor.py uses it to tie a host
        to its switch port)."""
        try:
            return await self._rest_or_api("interface/bridge/host", "/interface/bridge/host")
        except Exception:
            return []

    async def torch(self, interface: str, seconds: int = 3) -> list:
        """/tool/torch on `interface` for `seconds`: every IP flow seen there (src-address, dst-address, ip-protocol, ports, tx / rx in bits per
        second). REST first (RouterOS 7); the plain binary API when REST is not there. Read-only - Torch changes nothing on the router."""
        params = {"interface": interface, "duration": f"{max(1, int(seconds))}s", "src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0",
                  "ip-protocol": "any", "port": "any"}
        try:
            data = await self._rest_request("POST", "tool/torch", params)
            return data if isinstance(data, list) else []
        except Exception:
            if self.api_port == 8729:
                raise
        loop = asyncio.get_event_loop()
        _note_access("api", self.ip, "/tool/torch")
        origin = _caller()[0]

        def _run():
            api = _connect_and_login(self.ip, self.username, self.password, port=self.api_port, timeout=12, ssl_wrapper=None)
            _note_login(self.ip, "api", "own connection (torch)", "/tool/torch", origin)
            try:
                return list(api("/tool/torch", **params))
            finally:
                api.close()
        return await loop.run_in_executor(_API_EXECUTOR, _run)

    async def get_poe(self) -> dict:
        """PoE-out of the ports: {port: {"mode", "on", "status", "watts"}}. The mode (off / auto-on / forced-on) comes from
        /interface/ethernet/poe; whether a port really delivers power, and how much, from its monitor (REST only, best effort -
        without it only the mode is known). Routers without PoE ports answer nothing and give {}."""
        out: dict = {}
        try:
            cfg = await self._rest_or_api("interface/ethernet/poe", "/interface/ethernet/poe")
        except Exception:
            return {}
        for e in cfg or []:
            if e.get("name"):
                out[e["name"]] = {"mode": e.get("poe-out"), "on": None, "status": None, "watts": None}
        if not out:
            return {}
        names = ",".join(out)
        mon = None
        for body in ({"numbers": names, "once": ""}, {"numbers": names, "once": True}):
            try:
                mon = await self.rest_post("interface/ethernet/poe/monitor", body)
                break
            except Exception:
                continue
        for m in (mon if isinstance(mon, list) else [mon] if isinstance(mon, dict) else []):
            e = out.get(m.get("name"))
            if e is None:
                continue
            st = m.get("poe-out-status")
            e["status"], e["on"] = st, (st == "powered-on") if st else None
            try:
                e["watts"] = round(float(m["poe-out-power"]), 1) if m.get("poe-out-power") not in (None, "") else None
            except (TypeError, ValueError):
                pass
        return out

    async def get_ethernet(self) -> list:
        """/interface/ethernet - the physical ports' negotiated speed / duplex (REST or API only; the rack view shows it per port)."""
        try:
            return await self._rest_or_api("interface/ethernet", "/interface/ethernet")
        except Exception:
            return []

    async def get_wireguard_status(self) -> dict:
        """WireGuard interfaces + per-peer status. See _wireguard_peer_status
        for the up/down rule (last-handshake recency, disabled flag).
        Returns an "error" key (None if both queries succeeded) — a query
        failure (unsupported RouterOS version, REST/API path unreachable,
        etc.) must be visible, not indistinguishable from "genuinely no
        WireGuard configured" the way silently-returned empty lists were."""
        errors = []
        try:
            interfaces = await self._rest_or_api("interface/wireguard", "/interface/wireguard")
        except Exception as e:
            interfaces = []
            errors.append(f"interfaces: {type(e).__name__}: {e}")
        try:
            peers = await self._rest_or_api("interface/wireguard/peers", "/interface/wireguard/peers")
        except Exception as e:
            peers = []
            errors.append(f"peers: {type(e).__name__}: {e}")
        if isinstance(peers, list):
            for p in peers:
                if isinstance(p, dict):
                    p["status"] = _wireguard_peer_status(p)
        return {"interfaces": interfaces, "peers": peers, "error": "; ".join(errors) or None}

    async def get_ipsec_status(self) -> dict:
        """IPsec active peers (phase 1) with a computed "up"/"down" status
        — "up" only when RouterOS itself reports state=="established".
        Returns {"peers": [...], "error": str|None} — same reasoning as
        get_wireguard_status() above, a query failure must be visible."""
        try:
            peers = await self._rest_or_api("ip/ipsec/active-peers", "/ip/ipsec/active-peers")
        except Exception as e:
            return {"peers": [], "error": f"{type(e).__name__}: {e}"}
        if isinstance(peers, list):
            for p in peers:
                if isinstance(p, dict):
                    p["status"] = "up" if str(p.get("state", "")).lower() == "established" else "down"
        return {"peers": peers, "error": None}

    async def get_ipsec_list(self, name: str) -> list:
        """/ip ipsec policy | active-peers, raw (services/ipsec_watch.py). Raises when the router cannot be read."""
        rows = await self._rest_or_api(f"ip/ipsec/{name}", f"/ip/ipsec/{name}")
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    async def get_ipsec_sa_traffic(self) -> list:
        """/ip ipsec installed-sa with the counters only: the answer may carry the SA's keys, which must not leave this method."""
        keep = ("spi", "src-address", "dst-address", "state", "current-bytes", "current-packets")
        return [{k: r[k] for k in keep if k in r} for r in await self.get_ipsec_list("installed-sa")]

    async def get_simple_tunnel_interfaces(self) -> dict:
        """EoIP/VXLAN/GRE/IPIP — plain interface objects (unlike WireGuard/
        IPsec, which have their own peer-state semantics). RouterOS's own
        "R - running" flag (confirmed against help.mikrotik.com's EoIP docs:
        its absence means the tunnel isn't active) is the right up/down
        signal, same one shown by "/interface eoip print" and the
        interface-state log lines RouterOS emits itself (e.g. "eoip-R4 link
        up"). Meaningful even without an explicit keepalive configured,
        since "running" reflects RouterOS's own link-detection for the
        tunnel, not just whether the interface entry is administratively
        enabled. Each type's "error" key is None on success, same
        error-surfacing contract as get_wireguard_status()/get_ipsec_status
        — a query failure must be visible, not indistinguishable from
        "no such tunnels configured"."""
        result = {}
        snmp_interfaces = None  # lazy-loaded once, reused across all 4 types
        for rest_path, api_path, key in [
            ("interface/eoip", "/interface/eoip", "eoip"),
            ("interface/vxlan", "/interface/vxlan", "vxlan"),
            ("interface/gre", "/interface/gre", "gre"),
            ("interface/ipip", "/interface/ipip", "ipip"),
        ]:
            error = None
            try:
                entries = await self._rest_or_api(rest_path, api_path)
            except Exception as e:
                entries = []
                error = f"{type(e).__name__}: {e}"
            if isinstance(entries, list):
                for e in entries:
                    if isinstance(e, dict):
                        disabled = str(e.get("disabled", "false")).lower() in ("true", "yes")
                        running = str(e.get("running", "false")).lower() in ("true", "yes")
                        e["status"] = "up" if (running and not disabled) else "down"
            else:
                entries = []
            # REST and the binary API both failed outright (e.g. a router
            # hardened to Winbox+SNMP-only management, both disabled for
            # everything else) — fall back to SNMP's standard interface
            # table (IF-MIB), which still lists EoIP/GRE/VXLAN/IPIP tunnels
            # as ordinary interfaces with a real ifOperStatus, unlike the
            # type-specific config (remote-address, tunnel-id, ...) which
            # has no SNMP equivalent at all. Matched by the tunnel type
            # appearing in the interface name — not a guess, just Mikrotik's
            # own convention of naming tunnels after their type (confirmed
            # on a real device: "eoip-R4") — since without the type-specific
            # query there's no other way to tell an EoIP interface from a
            # GRE one over SNMP alone.
            if not entries and error and self._snmp:
                try:
                    if snmp_interfaces is None:
                        snmp_interfaces = await self._snmp.get_interfaces()
                    matched = [i for i in snmp_interfaces if key in i.get("name", "").lower()]
                    if matched:
                        entries = [{"name": i["name"], ".id": i["name"],
                                    "status": "up" if i.get("running") else "down"}
                                   for i in matched]
                        error = None
                except Exception:
                    pass
            result[key] = {"interfaces": entries, "error": error}
        return result

    async def get_vpn_tunnels(self) -> dict:
        result = await self.get_simple_tunnel_interfaces()
        try:
            result["wireguard"] = await self.get_wireguard_status()
        except Exception as e:
            result["wireguard"] = {"interfaces": [], "peers": [], "error": f"{type(e).__name__}: {e}"}
        try:
            result["ipsec"] = await self.get_ipsec_status()
        except Exception as e:
            result["ipsec"] = {"peers": [], "error": f"{type(e).__name__}: {e}"}
        return result

    async def set_update_channel(self, channel: str) -> None:
        """Write op (same REST-then-binary-API pattern as set_identity):
        /system/package/update channel — stable | long-term | testing | development."""
        try:
            await self.rest_patch("system/package/update", {"channel": channel})
        except Exception:
            loop = asyncio.get_event_loop()

            def _run():
                api = _connect_and_login(self.ip, self.username, self.password, port=self.api_port, timeout=8)
                try:
                    api("/system/package/update/set", **{"channel": channel})
                finally:
                    api.close()
            await loop.run_in_executor(_API_EXECUTOR, _run)

    async def set_identity(self, name: str) -> None:
        """Write op — only REST or API. SNMP would need RW community + sysName.0 SET."""
        try:
            await self.rest_patch("system/identity", {"name": name})
        except Exception:
            loop = asyncio.get_event_loop()
            def _run():
                api = _connect_and_login(self.ip, self.username, self.password,
                                         port=self.api_port, timeout=8)
                try:
                    api("/system/identity/set", **{"name": name})
                finally:
                    api.close()
            await loop.run_in_executor(_API_EXECUTOR, _run)
