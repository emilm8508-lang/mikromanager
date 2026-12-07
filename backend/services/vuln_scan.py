"""
Passive network vulnerability scanner.

Scope, deliberately: NO exploitation, NO login/brute-force attempts against
unknown hosts. For every live host found in the configured CIDR ranges
(services.scanner / ScanRange — same ranges the device scanner uses), this
just:

  1. Probes a broad set of common ports (connect only) — general services,
     web/admin ports, databases, Windows/SMB, legacy r-services, etc.
  2. For protocols that announce themselves on connect or reply to a
     harmless plaintext query (SSH, FTP, SMTP, POP3, IMAP, Telnet, HTTP/S,
     MySQL, Redis, Memcached), reads the banner/greeting/reply and parses a
     product+version out of it with a regex. Ports without a banner-grab
     implemented here (SMB/RDP/MSSQL/Oracle/Postgres/MongoDB/VNC/PPTP/NFS/
     etc.) are just recorded as "open" — no version, no CVE lookup for those
     in this MVP.
  3. Known Mikrotik/Cisco devices already have an accurate, authenticated
     version (services.refresher's daily enrichment) — that's fed into the
     same CVE pipeline directly, no need to re-probe.
  4. Optional, opt-in per host: if a host has a Credential assigned
     (VulnHost.credential_id — the SAME Credential model used for Mikrotik
     devices), log in over SSH (Linux) or WinRM (Windows, domain or local)
     and read OS/version info (`cat /etc/os-release`/`uname -a`, or
     `systeminfo`) instead of relying on the bare service banner. Still
     read-only. If MIKROTIK_VULNERS_API_KEY is configured, goes one step
     deeper (throttled to once every MIKROTIK_VULN_PACKAGE_AUDIT_DAYS per
     host, not every scan): pulls the FULL installed-package list
     (dpkg-query/rpm -qa) or Windows KB+software inventory (Get-HotFix +
     registry read) and submits it to vulners.com's audit endpoints — this
     catches vulnerabilities in specific outdated libraries on that host,
     not just "this is Ubuntu 22.04". Every command here is still
     read-only — no package installed/removed, no MSI side effects (Win32_
     Product is deliberately avoided for that reason).
  5. Every unique (product, version) found anywhere in the scan is looked up
     ONCE (deduped — a LAN with 20 identical Ubuntu boxes only costs one
     query per source, not 20) against the public NVD CVE API (keyword
     search, always on, no key required) and, if MIKROTIK_VULNERS_API_KEY is
     configured, also against vulners.com via the official `vulners` pip
     package — a proper CPE-based match, more accurate than NVD's keyword
     search alone. Both sources' CVEs land in the same VulnFinding table
     (deduped by cve_id) and are cached for NVD_CACHE_DAYS so a weekly
     re-scan doesn't re-query versions already known about. No external
     binary (e.g. nmap) is used anywhere in this file — everything here is
     plain Python sockets/aiohttp/paramiko/pywinrm/vulners.

Runs on a weekly schedule (default Sunday 02:00 local time) plus a manual
trigger, mirroring the start()/stop() pattern in services/refresher.py.
"""
import asyncio
import io
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Callable, List, Optional

import aiohttp
from sqlalchemy import select, delete

from models.database import (
    SessionLocal, Device, Credential, ScanRange, VulnHost, VulnService, VulnPackage,
    VulnFinding, VulnRemediation, LinuxHost, WindowsHost, Asset,
)
from services.crypto import decrypt
from services import scanner as scan_svc

# ── Config ────────────────────────────────────────────────────────────────
SCAN_DAY = int(os.environ.get("MIKROTIK_VULN_SCAN_DAY", "6"))     # 0=Mon .. 6=Sun
SCAN_HOUR = int(os.environ.get("MIKROTIK_VULN_SCAN_HOUR", "2"))   # local time, 24h
NVD_CACHE_DAYS = int(os.environ.get("MIKROTIK_NVD_CACHE_DAYS", "7"))
# The NVD API key (free) and the request interval it allows (~5 requests / 30s without a key, ~50 / 30s with one) come from services/vuln_settings.py:
# entered in the application (Vulnerabilities page), or the MIKROTIK_NVD_API_KEY environment variable as a fallback.
from services import vuln_settings

# Optional second CVE source — vulners.com via the official `vulners` pip
# package (no external binary). Does proper CPE-based matching (more
# accurate than NVD's keywordSearch) but needs a free API key from
# vulners.com, so it's opt-in: blank key = skip this source entirely, NVD
# alone still covers the baseline.
VULNERS_API_KEY = os.environ.get("MIKROTIK_VULNERS_API_KEY", "")
VULNERS_MIN_INTERVAL = float(os.environ.get("MIKROTIK_VULNERS_MIN_INTERVAL", "1.5"))

# Remediation SLA (days from first-seen to due), per severity — configurable
# per deployment. A finding still "open"/"in_progress" past its due date
# shows as overdue and (once per change in the overdue set) raises a
# vuln_overdue alert_event through the same pipeline as failed_logins/
# device_rebooted.
SLA_DAYS = {
    "CRITICAL": int(os.environ.get("MIKROTIK_VULN_SLA_CRITICAL_DAYS", "7")),
    "HIGH": int(os.environ.get("MIKROTIK_VULN_SLA_HIGH_DAYS", "30")),
    "MEDIUM": int(os.environ.get("MIKROTIK_VULN_SLA_MEDIUM_DAYS", "90")),
    "LOW": int(os.environ.get("MIKROTIK_VULN_SLA_LOW_DAYS", "180")),
}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
OVERDUE_SCAN_TTL_SEC = int(os.environ.get("MIKROTIK_VULN_OVERDUE_SCAN_TTL", "3600"))
_overdue_cache = {"data": [], "ts": 0.0}
_alerted_overdue_fingerprints: set = set()

CONNECT_TIMEOUT = 1.0
BANNER_TIMEOUT = 2.0
SCAN_CONCURRENCY = int(os.environ.get("MIKROTIK_VULN_SCAN_CONCURRENCY", "40"))

# Second-pass recheck of hosts that came back with zero open ports from
# the main burst — low concurrency, generous timeout, run once the main
# burst has gone quiet (see run_scan()). Mirrors scanner.py's identical
# fix for Mikrotik device discovery. _probe_host()'s own in-place retry
# (double the timeout, same burst) wasn't enough for a host under
# SUSTAINED congestion for the whole scan's duration — confirmed on a
# real host (the agent's own machine, which uniquely has to handle BOTH
# outbound scan traffic AND inbound connections hairpinned back to itself
# on the exact same network stack) that never got detected during a real
# scan despite this module's own probe finding it instantly in isolation.
RECHECK_CONCURRENCY = 5
RECHECK_TIMEOUT = 3.0

# Dedicated thread pool for this module's blocking SSH/WinRM/vulners calls —
# NOT the process's default executor (loop.run_in_executor(None, ...) uses
# a SHARED pool, same one Starlette/anyio reach for internally for things
# like FileResponse's file reads). With up to SCAN_CONCURRENCY hosts probed
# at once, each possibly trying several saved credentials, a full network
# scan can submit far more blocking tasks than the default pool's small
# worker count — starving out completely unrelated requests elsewhere in
# the app for however long the slowest SSH/SNMP timeout takes. Confirmed on
# a real agent: a simple static page load stalled ~5s and arrived truncated
# while a "Skanuj sieć teraz" scan was running. Sized generously above
# SCAN_CONCURRENCY since a single host can have multiple in-flight blocking
# calls (identity + package listing + per-credential attempts).
_EXECUTOR = ThreadPoolExecutor(max_workers=max(64, SCAN_CONCURRENCY * 2), thread_name_prefix="vulnscan")

# Ports we actively fingerprint (banner grab + version parse).
BANNER_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    465: "smtps", 587: "smtp", 990: "ftps", 993: "imaps", 995: "pop3s",
    3306: "mysql", 6379: "redis", 11211: "memcached",
    # Common alternate/dev HTTP ports and HTTP-based admin panels/APIs —
    # these all go through the same Server-header grab as 80/443.
    3000: "http", 5000: "http", 5601: "http", 5984: "http",
    8000: "http", 8006: "http", 8008: "http", 8080: "http", 8081: "http",
    8086: "http", 8443: "https", 8888: "http", 9000: "http", 9090: "http",
    9200: "http", 9443: "https", 10000: "http", 15672: "http",
}
# Ports we just record as open (no reliable pre-auth version available here).
FLAG_ONLY_PORTS = {
    135: "msrpc", 139: "netbios", 445: "smb",
    1433: "mssql", 1521: "oracle", 1723: "pptp",
    3389: "rdp", 5900: "vnc", 5901: "vnc",
    5432: "postgres", 27017: "mongodb", 2181: "zookeeper",
    111: "rpcbind", 2049: "nfs", 9100: "printer",
    6000: "x11", 512: "rexec", 513: "rlogin", 514: "rsh",
    2375: "docker", 2376: "docker-tls", 5672: "amqp", 61616: "activemq",
}
# WinRM — used for the optional, credentialed Windows identity check (like
# SSH for Linux, see _winrm_identity below). Not banner-grabbed pre-auth.
WINRM_PORTS = {5985: "winrm", 5986: "winrm-ssl"}
ALL_PORTS = sorted(set(BANNER_PORTS) | set(FLAG_ONLY_PORTS) | set(WINRM_PORTS) | {8291, 8728, 8729})

# Credential auth attempts are capped at one try per (host, credential) per
# scan — never retried in a loop — specifically to avoid ever contributing to
# an Active Directory account lockout policy. A credential that fails is
# simply not tried again until the NEXT scheduled scan (a week later by
# default), which is far outside any realistic lockout window.
_failed_combo_cache: dict = {}  # (ip, credential_id) -> last_failed_at
FAILED_COMBO_RETRY_DAYS = int(os.environ.get("MIKROTIK_VULN_CRED_RETRY_DAYS", "30"))


# ── State (read by /api/vuln endpoints) ──────────────────────────────────────
# 3.94.14: the last pass is also kept in data/vuln_scan_last.json and sent to Central. Before, it lived only in memory: after a restart of
# the agent nobody could tell whether Sunday's scan ran (asked from Central's AI connector, which saw no time of the scan at all), and
# the coverage source "Vulnerability scan" had no reading until the next Sunday.
_LAST_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "vuln_scan_last.json")


def _load_last() -> dict:
    try:
        with open(_LAST_PATH, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_last(d: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_LAST_PATH), exist_ok=True)
        tmp = _LAST_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, _LAST_PATH)
    except OSError as e:
        print(f"[vuln_scan] could not keep the last scan: {e}")


def _parse_dt(v) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(v) if isinstance(v, str) and v else None
    except ValueError:
        return None


_last: dict = _load_last()          # started_at, finished_at, duration_sec, trigger, outcome, error, hosts_scanned, findings_count
_in_progress = False
_last_run: Optional[datetime] = _parse_dt(_last.get("finished_at"))
_last_duration_sec: Optional[float] = _last.get("duration_sec")
_hosts_scanned = int(_last.get("hosts_scanned") or 0)
_findings_count = int(_last.get("findings_count") or 0)
_task: Optional[asyncio.Task] = None
_range_task: Optional[asyncio.Task] = None
_nvd_last_call = 0.0
_vulners_last_call = 0.0


def status() -> dict:
    now = datetime.utcnow()
    next_dt = _next_occurrence(now, SCAN_DAY, SCAN_HOUR)
    return {
        "in_progress": _in_progress,
        "last_run": _last_run.isoformat() if _last_run else None,
        "last_duration_sec": round(_last_duration_sec, 1) if _last_duration_sec else None,
        "hosts_scanned_last": _hosts_scanned,
        "findings_count_last": _findings_count,
        "scan_day": SCAN_DAY,
        "scan_hour": SCAN_HOUR,
        "next_run_estimated": next_dt.timestamp(),
        "reevaluation": _reeval_status(),
        "last": last_summary(now),
    }


def last_summary(now: Optional[datetime] = None) -> dict:
    """The last pass and whether the weekly one was missed - small and without addresses, so it also goes to Central in plaintext.

    scheduled_missed: the most recent weekly time (SCAN_DAY, SCAN_HOUR) has passed and no pass of the weekly schedule started at or after
    it, nor is one running (the agent was off at that time, or stopped during it - the scan is not repeated by itself, it waits a week).
    A manual pass does not count: it may cover other ranges. None for a short while after the time, while a slow start is still normal."""
    now = now or datetime.utcnow()
    due = _next_occurrence(now, SCAN_DAY, SCAN_HOUR) - timedelta(days=7)
    started = _parse_dt(_last.get("scheduled_started_at"))
    if _in_progress and _last.get("running_trigger") == "scheduled":
        missed = False
    elif now - due < timedelta(minutes=15):
        missed = None
    else:
        missed = started is None or started < due
    out = {k: _last.get(k) for k in ("started_at", "finished_at", "duration_sec", "trigger", "outcome", "error",
                                     "hosts_scanned", "findings_count", "scheduled_started_at", "scheduled_outcome")}
    out.update({"in_progress": _in_progress, "scheduled_due": due.isoformat(), "scheduled_missed": missed})
    return out


def _reeval_status() -> dict:
    try:
        from services import vuln_reeval
        return vuln_reeval.status()
    except Exception:
        return {}


# ── Scheduling ────────────────────────────────────────────────────────────

def _next_occurrence(now: datetime, day: int, hour: int) -> datetime:
    """Next occurrence of `day` (0=Mon..6=Sun) at `hour`:00, in UTC (server
    local time — same convention as the rest of this app). Parameterized
    version of what used to be _next_run_datetime(now) — SCAN_DAY/
    SCAN_HOUR is just the global default now passed in explicitly, so the
    same logic can compute a per-ScanRange schedule too."""
    days_ahead = (day - now.weekday()) % 7
    candidate = (now + timedelta(days=days_ahead)).replace(
        hour=hour, minute=0, second=0, microsecond=0)
    if candidate <= now:
        candidate += timedelta(days=7)
    return candidate


async def _loop():
    while True:
        try:
            now = datetime.utcnow()
            sleep_sec = max(1.0, (_next_occurrence(now, SCAN_DAY, SCAN_HOUR) - now).total_seconds())
            await asyncio.sleep(sleep_sec)
            # Ranges with their OWN scan_day/scan_hour are handled by
            # _range_loop() below instead — excluded here so a range with
            # a custom schedule isn't scanned twice (once by this global
            # sweep, once by its own timer). A range without an override
            # (scan_day IS NULL, true for every range that's never touched
            # this setting) is covered here exactly as before this existed.
            with SessionLocal() as db:
                default_range_ids = [r.id for r in db.execute(
                    select(ScanRange).where(ScanRange.active == True, ScanRange.scan_day.is_(None))
                ).scalars().all()]
            await run_scan(range_ids=default_range_ids, trigger="scheduled")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[vuln_scan] loop error: {e}")


async def _range_loop():
    """Handles ScanRange rows with their own scan_day/scan_hour — same
    "sleep until the next occurrence" style as _loop(), but computed
    across whichever custom-scheduled ranges exist and re-evaluated after
    each wake so a schedule edited while sleeping takes effect on the next
    cycle rather than waiting a full week."""
    while True:
        try:
            now = datetime.utcnow()
            with SessionLocal() as db:
                custom = db.execute(
                    select(ScanRange).where(ScanRange.active == True, ScanRange.scan_day.isnot(None))
                ).scalars().all()
            if not custom:
                await asyncio.sleep(3600)
                continue
            upcoming = sorted(
                (_next_occurrence(now, r.scan_day, r.scan_hour or 0), r.id) for r in custom
            )
            next_dt, due_range_id = upcoming[0]
            sleep_sec = max(1.0, (next_dt - now).total_seconds())
            await asyncio.sleep(sleep_sec)
            with SessionLocal() as db:
                r = db.get(ScanRange, due_range_id)
            if r and r.active and r.scan_day is not None:
                await run_scan(range_ids=[r.id], trigger="range")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[vuln_scan] range loop error: {e}")


def start():
    global _task, _range_task
    if _task is None or _task.done():
        loop = asyncio.get_event_loop()
        _task = loop.create_task(_loop())
    if _range_task is None or _range_task.done():
        loop = asyncio.get_event_loop()
        _range_task = loop.create_task(_range_loop())


def stop():
    global _task, _range_task
    if _task and not _task.done():
        _task.cancel()
        _task = None
    if _range_task and not _range_task.done():
        _range_task.cancel()
        _range_task = None


# ── Banner parsing (product, version) ────────────────────────────────────────

_SSH_RE = re.compile(r"SSH-\d\.\d-([A-Za-z][\w.]*?)[_-]?(\d+(?:\.\d+){0,3})")
_SLASH_VER_RE = re.compile(r"([A-Za-z][\w.\-]*)/(\d+(?:\.\d+){0,3})")
_GENERIC_VER_RE = re.compile(
    r"\b(vsftpd|proftpd|pure-ftpd|postfix|exim|sendmail|dovecot|courier|"
    r"openssh|mysql|mariadb|nginx|apache|microsoft-iis)\b[^\d]*(\d+(?:\.\d+){0,3})",
    re.IGNORECASE,
)


def _parse_banner(banner: str) -> tuple:
    """Best-effort (product, version) extraction from a raw service banner.
    Returns (None, None) if nothing recognisable was found — that's normal
    and expected for a lot of banners (custom builds, hardened services,
    version strings deliberately hidden, etc.)."""
    if not banner:
        return None, None
    m = _SSH_RE.search(banner)
    if m:
        return m.group(1), m.group(2)
    m = _GENERIC_VER_RE.search(banner)
    if m:
        return m.group(1), m.group(2)
    m = _SLASH_VER_RE.search(banner)
    if m:
        return m.group(1), m.group(2)
    return None, None


async def _read_greeting(ip: str, port: int, send: Optional[bytes] = None,
                         size: int = 512) -> Optional[str]:
    """Connect, optionally send a probe, read whatever the service sends
    back unprompted (or in response to `send`), then disconnect. Pure
    read — no protocol negotiation, no auth."""
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONNECT_TIMEOUT)
        if send:
            writer.write(send)
            await writer.drain()
        data = await asyncio.wait_for(reader.read(size), timeout=BANNER_TIMEOUT)
        return data.decode("utf-8", errors="ignore")
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def _grab_http(ip: str, port: int) -> tuple:
    """Return (banner_raw, product, version) from the Server header (falls
    back to X-Powered-By). No SSL cert validation needed — we're only
    reading a header, not trusting the connection for anything sensitive."""
    import ssl as ssl_mod
    scheme = "https" if port in (443, 8443) else "http"
    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = ssl_mod.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl_mod.CERT_NONE
    try:
        timeout = aiohttp.ClientTimeout(total=CONNECT_TIMEOUT + BANNER_TIMEOUT)
        connector = aiohttp.TCPConnector(ssl=ssl_ctx, force_close=True, limit=1)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async with session.get(f"{scheme}://{ip}:{port}/", allow_redirects=False) as resp:
                server = resp.headers.get("Server", "")
                powered = resp.headers.get("X-Powered-By", "")
                banner = " | ".join(x for x in (server, powered) if x)
                product, version = _parse_banner(server) if server else (None, None)
                if not product and powered:
                    product, version = _parse_banner(powered)
                return banner or None, product, version
    except Exception:
        return None, None, None


async def _grab_mysql(ip: str, port: int) -> tuple:
    """MySQL/MariaDB sends a plaintext version string in its initial
    handshake packet, before any authentication."""
    data = await _read_greeting(ip, port)
    if not data:
        return None, None, None
    # The handshake packet is binary ([3-byte length][seq][protocol version]
    # [version\x00...]); _read_greeting already decoded it permissively as
    # text, so rather than rely on exact byte offsets we just scan the
    # (lossy but digit/dot-preserving) decoded string for a plausible
    # "x.y.z" version pattern.
    m = re.search(r"(\d+\.\d+\.\d+)(-MariaDB)?", data)
    if not m:
        return data[:80], None, None
    version = m.group(1)
    product = "MariaDB" if m.group(2) or "mariadb" in data.lower() else "MySQL"
    return data[:80], product, version


async def _grab_redis(ip: str, port: int) -> tuple:
    """Redis accepts simple inline commands — `INFO` (pre-auth, works on any
    instance without `requirepass`/protected-mode auth) replies with a
    plaintext key:value dump including `redis_version`. If auth blocks it we
    just get an error reply and no version — still recorded as open."""
    data = await _read_greeting(ip, port, send=b"INFO\r\n", size=4096)
    if not data:
        return None, None, None
    m = re.search(r"redis_version:(\S+)", data)
    if not m:
        return data[:80], None, None
    return data[:80], "Redis", m.group(1)


async def _grab_memcached(ip: str, port: int) -> tuple:
    """Memcached's classic text protocol has no built-in auth — `version`
    replies with `VERSION x.y.z` pre-auth."""
    data = await _read_greeting(ip, port, send=b"version\r\n", size=256)
    if not data:
        return None, None, None
    m = re.search(r"VERSION\s+(\S+)", data)
    if not m:
        return data[:80], None, None
    return data[:80], "Memcached", m.group(1)


async def _grab_service(ip: str, port: int, kind: str) -> tuple:
    """Dispatch to the right passive grabber. Returns (banner_raw, product, version)."""
    if kind in ("http", "https"):
        return await _grab_http(ip, port)
    if kind == "mysql":
        return await _grab_mysql(ip, port)
    if kind == "redis":
        return await _grab_redis(ip, port)
    if kind == "memcached":
        return await _grab_memcached(ip, port)
    # SSH/FTP/SMTP/POP3/IMAP/Telnet all announce themselves unprompted on connect.
    banner = await _read_greeting(ip, port)
    if not banner:
        return None, None, None
    product, version = _parse_banner(banner)
    return banner.strip()[:200], product, version


# ── Optional authenticated SSH identity check (opt-in, credentialed hosts only) ──

_OS_RELEASE_RE = re.compile(r'^ID="?([\w.-]+)"?', re.MULTILINE)
_VERSION_ID_RE = re.compile(r'^VERSION_ID="?([\w.-]+)"?', re.MULTILINE)

_LINUX_DISTRO_NAMES = {
    "ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS", "rhel": "Red Hat Enterprise Linux",
    "fedora": "Fedora", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "opensuse": "openSUSE",
}


# SSH servers of network operating systems, by the identification string they send before any login (RFC 4253 4.2): RouterOS
# "SSH-2.0-ROSSSH", Cisco IOS "SSH-2.0-Cisco-1.25", RomSShell (many switches), Huawei, H3C Comware.
NETWORK_OS_SSH = ("ROSSSH", "Cisco", "RomSShell", "HUAWEI", "Comware")


def ssh_banner(ip: str, port: int = 22, timeout: float = 5.0) -> Optional[str]:
    """Blocking. The server's SSH identification line, read before authentication (nothing is logged on the device), or None."""
    import socket
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = b""
            while b"\n" not in data and len(data) < 512:
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    for line in data.decode("utf-8", errors="ignore").splitlines():
        if line.startswith("SSH-"):
            return line.strip()
    return None


def network_os_ssh(ip: str, port: int = 22) -> Optional[str]:
    """The SSH banner when it is a router's / switch's (RouterOS, Cisco ...), else None. The Linux probes check this first: logging in
    there with the shared credential and running `cat /etc/os-release` only puts a login and "bad command name cat" into the
    device's own log on every scan - confirmed live on a RouterOS router that was not in the device list."""
    banner = ssh_banner(ip, port)
    if banner and any(m.lower() in banner.lower() for m in NETWORK_OS_SSH):
        return banner
    return None


def _ssh_identity_sync(ip: str, port: int, username: str, password: str) -> Optional[dict]:
    """Blocking — run via loop.run_in_executor. Read-only: only ever runs
    `cat /etc/os-release` and `uname -a`, nothing that changes device state."""
    if network_os_ssh(ip, port):
        return None
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=port, username=username, password=password,
                        timeout=8, banner_timeout=8, auth_timeout=8,
                        look_for_keys=False, allow_agent=False)
        _, stdout, _ = client.exec_command(
            "cat /etc/os-release 2>/dev/null; echo ---UNAME---; uname -a", timeout=8)
        output = stdout.read().decode("utf-8", errors="ignore")
        return {"output": output}
    except Exception:
        return None
    finally:
        try:
            client.close()
        except Exception:
            pass


async def _ssh_identity(ip: str, port: int, username: str, password: str) -> tuple:
    """Returns (product, version, distro_id) parsed from /etc/os-release, or
    (None, None, None). distro_id is the raw /etc/os-release ID (e.g.
    "ubuntu"), kept alongside the human-readable product name so callers can
    pick a package manager (see _PACKAGE_MANAGER_BY_DISTRO below) without
    re-deriving it from the display name."""
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(_EXECUTOR, _ssh_identity_sync, ip, port, username, password)
    if not result:
        return None, None, None
    output = result["output"]
    id_m = _OS_RELEASE_RE.search(output)
    ver_m = _VERSION_ID_RE.search(output)
    if id_m and ver_m:
        distro_id = id_m.group(1).lower()
        product = _LINUX_DISTRO_NAMES.get(distro_id, distro_id)
        return product, ver_m.group(1), distro_id
    return None, None, None


# ── Optional authenticated Windows identity check (SSH's counterpart) ───────

def _ntlm_user(username: str, domain: Optional[str]) -> str:
    """WinRM/NTLM login identifier for a (username, domain) pair — shared
    by every WinRM connection in this file and in windows_manage.py.

    UPN format ("user@fqdn.example.com") when `domain` looks like a DNS
    name (contains a dot). NTLM's classic "DOMAIN\\user" format wants the
    short NetBIOS domain name specifically (e.g. "MCPROJEKT") — using an
    FQDN there (confirmed as the actual cause of a real report: every
    Windows host rejecting a credential with Credential.domain set to
    "mcprojekt.local" rather than the NetBIOS "MCPROJEKT") gets silently
    rejected by the target even with a correct password. Falls back to
    the classic "DOMAIN\\user" form for a NetBIOS-looking domain (the
    case this always worked for), and to a bare username for a local
    account (domain left blank)."""
    if not domain:
        return username
    if "." in domain:
        return f"{username}@{domain}"
    return f"{domain}\\{username}"


def _close_winrm(session) -> None:
    """pywinrm's Session has no public close() — its Protocol/Transport
    lazily builds a real requests.Session (its own HTTP connection pool,
    holding real sockets) on first use, which nothing ever released
    otherwise. Safe to call even if no request was ever made (Transport.
    close_session() no-ops when .session is still None) and even if this
    is the only reference (nothing else needs the session afterward)."""
    try:
        session.protocol.transport.close_session()
    except Exception:
        pass


_SUPPRESS_PROGRESS = "$ProgressPreference = 'SilentlyContinue'; "


def _run_ps_safe(session, script: str):
    """session.run_ps() wrapper used by every WinRM PowerShell call in this
    codebase (dell_local.py, windows_manage.py, and this module) — without
    the $ProgressPreference override, a cmdlet that emits a Write-Progress
    record (a common one-time "Preparing modules for first use" message
    the FIRST time a module like NetSecurity gets loaded in a session) gets
    serialized as raw CLIXML text by pywinrm and appended directly into
    stdout, corrupting whatever plain-text/JSON parsing the caller expects.

    Confirmed live: this silently broke a Windows compliance check
    (firewall-enabled) across multiple hosts — the actual result ("True")
    was there, immediately followed by "#< CLIXML <Objs ...>" garbage,
    which made a naive comma-split/boolean check read as a false FAIL.
    Suppressing the progress stream at the source is far more robust than
    trying to strip CLIXML markers out of output after the fact."""
    full = _SUPPRESS_PROGRESS + script
    if _encoded_len(full) <= MAX_ENCODED_PS:
        return session.run_ps(full)
    return _run_ps_staged(session, full)


# pywinrm's run_ps sends the script as "powershell -encodedcommand <base64 of UTF-16>" - one command line, which Windows cuts at 8191
# characters ("The command line is too long"). Seen after 3.66 made the Windows Update install script longer: every install failed with
# "couldn't write install script: The command line is too long". A longer script is written to a temporary file in pieces, each well
# under the limit, then run in the same PowerShell as a script block (no execution policy applies to a script block) and removed.
MAX_ENCODED_PS = 7000
_STAGE_CHUNK = 2000                     # bytes of the script per write: base64 of it, UTF-16 encoded again, stays far below the limit


def _encoded_len(script: str) -> int:
    import base64
    return len(base64.b64encode(script.encode("utf-16-le"))) + 40


def write_remote_file(session, path_expr: str, text: str):
    """Writes `text` (UTF-8 with BOM, so Windows PowerShell 5.1 reads non-ASCII right) to the file the PowerShell expression `path_expr`
    names, in pieces that each stay under the command line limit. Returns the last run_ps result (status_code != 0 = failed)."""
    import base64
    data = b"\xef\xbb\xbf" + text.encode("utf-8")
    r = None
    for i in range(0, len(data), _STAGE_CHUNK):
        b64 = base64.b64encode(data[i:i + _STAGE_CHUNK]).decode("ascii")
        mode = "Create" if i == 0 else "Append"
        r = session.run_ps(f"$p = {path_expr}; $b = [Convert]::FromBase64String('{b64}'); "
                           f"$f = [IO.File]::Open($p, [IO.FileMode]::{mode}); try {{ $f.Write($b, 0, $b.Length) }} finally {{ $f.Close() }}")
        if r.status_code != 0:
            return r
    return r


def _run_ps_staged(session, full: str):
    import secrets
    name = f"mm_ps_{secrets.token_hex(6)}.ps1"
    path_expr = f"(Join-Path $env:TEMP '{name}')"
    r = write_remote_file(session, path_expr, full)
    if r is not None and r.status_code != 0:
        return r
    try:
        return session.run_ps(f"$c = [IO.File]::ReadAllText({path_expr}); & ([ScriptBlock]::Create($c))")
    finally:
        try:
            session.run_ps(f"Remove-Item -Force -ErrorAction SilentlyContinue {path_expr}")
        except Exception:
            pass


def _winrm_identity_sync(ip: str, port: int, username: str, password: str,
                         domain: Optional[str]) -> Optional[dict]:
    """Blocking — run via loop.run_in_executor. Read-only: queries
    Win32_OperatingSystem via CIM, nothing that changes device state.
    `domain` set → domain account (DOMAIN\\user or user@fqdn via NTLM, see
    _ntlm_user); left blank → local Windows account.

    Deliberately NOT `systeminfo` (used here until this was fixed) —
    that command's field labels are localized ("OS Name:"/"OS Version:"
    only on English Windows; Polish Windows prints "Nazwa systemu
    operacyjnego:"/"Wersja systemu operacyjnego:"), so a label-matching
    parser silently fails on any non-English-locale host. Confirmed live
    as the actual cause of Windows hosts never producing vulnerability
    findings at all (not a CVE-matching gap — the host was never even
    identified, so it never entered the scan in the first place).
    Win32_OperatingSystem's "Version" property (e.g. "10.0.17763") is a
    plain numeric string, not localized text, regardless of system locale."""
    import winrm
    user = _ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = None
    try:
        session = winrm.Session(
            f"{scheme}://{ip}:{port}/wsman",
            auth=(user, password),
            transport="ntlm",
            server_cert_validation="ignore",
            read_timeout_sec=10, operation_timeout_sec=8,
        )
        result = _run_ps_safe(
            session, "$os = Get-CimInstance Win32_OperatingSystem; \"$($os.Caption)|$($os.Version)\""
        )
        if result.status_code != 0:
            return None
        return {"output": result.std_out.decode("utf-8", errors="ignore")}
    except Exception:
        return None
    finally:
        if session is not None:
            _close_winrm(session)


async def _winrm_identity(ip: str, port: int, username: str, password: str,
                          domain: Optional[str]) -> tuple:
    """Returns (product, version) from Win32_OperatingSystem's Caption/
    Version (see _winrm_identity_sync's docstring for why this replaced
    systeminfo text parsing), or (None, None)."""
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(
        _EXECUTOR, _winrm_identity_sync, ip, port, username, password, domain)
    if not result:
        return None, None
    output = result["output"].strip()
    parts = output.rsplit("|", 1)
    if len(parts) == 2 and parts[0].strip() and re.match(r"^[\d.]+$", parts[1].strip()):
        return parts[0].strip(), parts[1].strip()
    print(f"[vuln_scan] {ip}: WinRM login succeeded but Win32_OperatingSystem query "
          f"didn't return the expected Caption|Version shape (got: {output[:200]!r})")
    return None, None


# ── Full package/software inventory (credentialed hosts only) ───────────────
# Only ever called for a host where a Credential has ALREADY been confirmed
# working via _auth_augment — this is strictly deeper identification for
# hosts the user explicitly trusted, never a new attack surface. Every
# command here is read-only, same guarantee as the identity checks above.

_PACKAGE_MANAGER_BY_DISTRO = {
    "ubuntu": "dpkg", "debian": "dpkg",
    "centos": "rpm", "rhel": "rpm", "fedora": "rpm",
    "rocky": "rpm", "almalinux": "rpm", "opensuse": "rpm",
    "ol": "rpm",  # Oracle Linux — /etc/os-release ID is "ol", not "oracle"
}


_RPM_LINE_RE = re.compile(r'^(.+)-([^-]+)-([^-]+)\.(\w+)$')


def _ssh_list_packages_sync(ip: str, port: int, username: str, password: str,
                            distro_id: Optional[str]) -> Optional[list]:
    """Blocking — run via loop.run_in_executor. dpkg-query/rpm -qa only ever
    list already-installed packages, nothing changes on the host. Returns a
    list of (raw_line, name, version) — the raw line matches vulners'
    linux_audit() docstring examples exactly ("openssl 1.1.1d-0+deb10u3
    amd64" / "openssl-1.0.2k-19.el7.x86_64") and goes to vulners verbatim;
    name/version are parsed out separately for our own VulnPackage
    inventory (verified the rpm regex against vulners' own examples,
    including a package name that itself contains a dash like
    "bash-completion-2.1-6.el7.noarch")."""
    pkg_mgr = _PACKAGE_MANAGER_BY_DISTRO.get((distro_id or "").lower())
    if not pkg_mgr:
        return None
    cmd = ("dpkg-query -W -f='${Package} ${Version} ${Architecture}\\n'" if pkg_mgr == "dpkg"
           else "rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n'")
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=port, username=username, password=password,
                        timeout=8, banner_timeout=8, auth_timeout=8,
                        look_for_keys=False, allow_agent=False)
        _, stdout, _ = client.exec_command(cmd, timeout=20)
        output = stdout.read().decode("utf-8", errors="ignore")
        lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
        entries = []
        for line in lines:
            if pkg_mgr == "dpkg":
                parts = line.split()
                if len(parts) >= 2:
                    entries.append((line, parts[0], parts[1]))
            else:
                m = _RPM_LINE_RE.match(line)
                if m:
                    entries.append((line, m.group(1), m.group(2)))
        return entries or None
    except Exception:
        return None
    finally:
        try:
            client.close()
        except Exception:
            pass


async def _ssh_list_packages(ip: str, port: int, username: str, password: str,
                             distro_id: Optional[str]) -> Optional[list]:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _EXECUTOR, _ssh_list_packages_sync, ip, port, username, password, distro_id)


_WINRM_INVENTORY_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue'; "
    "(Get-HotFix | Select-Object -Expand HotFixID) -join '|'; "
    "Write-Output '---SOFTWARE---'; "
    "Get-ItemProperty "
    "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,"
    "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
    "| Where-Object { $_.DisplayName -and $_.DisplayVersion } "
    "| ForEach-Object { \"$($_.DisplayName)|$($_.DisplayVersion)\" }"
)


def _winrm_list_inventory_sync(ip: str, port: int, username: str, password: str,
                               domain: Optional[str]) -> Optional[dict]:
    """Blocking — run via loop.run_in_executor. Read-only: Get-HotFix (list
    installed KBs) plus a registry read of the standard Uninstall keys (list
    installed software) — the same technique Programs & Features itself
    uses. Deliberately NOT using WMI's Win32_Product (a common alternative)
    — it's documented to trigger MSI package reconfiguration as a side
    effect just from enumerating it, which would violate the read-only
    guarantee the rest of this scanner holds to."""
    import winrm
    user = _ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = None
    try:
        session = winrm.Session(
            f"{scheme}://{ip}:{port}/wsman",
            auth=(user, password), transport="ntlm",
            server_cert_validation="ignore",
            read_timeout_sec=30, operation_timeout_sec=25,
        )
        result = _run_ps_safe(session, _WINRM_INVENTORY_SCRIPT)
        if result.status_code != 0:
            return None
        output = result.std_out.decode("utf-8", errors="ignore")
    except Exception:
        return None
    finally:
        if session is not None:
            _close_winrm(session)

    if "---SOFTWARE---" not in output:
        return None
    kb_part, _, sw_part = output.partition("---SOFTWARE---")
    kbs = [k.strip() for k in kb_part.strip().split("|") if k.strip()]
    software = []
    for line in sw_part.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        name, _, ver = line.partition("|")
        if name.strip() and ver.strip():
            software.append({"software": name.strip(), "version": ver.strip()})
    return {"kbs": kbs, "software": software}


async def _winrm_list_inventory(ip: str, port: int, username: str, password: str,
                                domain: Optional[str]) -> Optional[dict]:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        _EXECUTOR, _winrm_list_inventory_sync, ip, port, username, password, domain)


# ── Credential auto-detection (SSH + WinRM) ──────────────────────────────────
# Same idea as MikrotikClient remembering which access method works: try
# every configured credential ONCE per host per scan (see FAILED_COMBO_RETRY_
# DAYS at the top of this file for why never more than once), remember
# whichever one succeeds so the next scan goes straight to it.

async def _auth_augment(ip: str, ports_found: dict, version_pairs: dict,
                        remembered_cred_id: Optional[int], all_creds: list,
                        known_device_ips: frozenset = frozenset()) -> Optional[dict]:
    """Returns details of the credential that worked, or None:
    {"cred_id", "product", "version", "distro_id" (SSH only, else None),
    "via_ssh", "winrm_port"} — used both to persist the winning credential
    (_apply_credentials) and, for hosts where it worked, to drive the
    deeper package/software audit afterward (_package_audit). Does not
    touch the DB itself — the caller applies results once the VulnHost row
    is guaranteed to exist (see _apply_credentials).

    Skips entirely for any ip already in `known_device_ips` (a Mikrotik/Cisco
    Device row, per services/scanner.py's vendor detection — network
    appliances, not general-purpose servers): those already have an accurate,
    authenticated version via refresher.py's daily enrichment
    (_device_version_pair below), so this generic Linux-flavored SSH probe
    (`cat /etc/os-release`) would only ever produce noise there — RouterOS's
    CLI doesn't understand it ("bad command name cat"), and cycling through
    every saved credential against it generates spurious failed-login
    entries in the device's own log for zero benefit."""
    if ip in known_device_ips:
        return None

    has_ssh = 22 in ports_found
    winrm_port = 5985 if 5985 in ports_found else (5986 if 5986 in ports_found else None)
    if not has_ssh and winrm_port is None:
        return None

    candidates = [c for c in all_creds if c.password_enc]
    if remembered_cred_id:
        candidates.sort(key=lambda c: 0 if c.id == remembered_cred_id else 1)

    now = datetime.utcnow()
    for cred in candidates:
        combo_key = (ip, cred.id)
        last_failed = _failed_combo_cache.get(combo_key)
        if last_failed and (now - last_failed).days < FAILED_COMBO_RETRY_DAYS:
            continue

        try:
            password = decrypt(cred.password_enc)
        except Exception:
            continue

        product = version = distro_id = None
        via_ssh = False
        if has_ssh:
            product, version, distro_id = await _ssh_identity(ip, 22, cred.username, password)
            via_ssh = bool(product and version)
        if not (product and version) and winrm_port:
            product, version = await _winrm_identity(ip, winrm_port, cred.username, password, cred.domain)
            distro_id = None
            via_ssh = False

        if product and version:
            version_pairs.setdefault((product, version), []).append(
                (ip, 22 if via_ssh else winrm_port, "auth"))
            _failed_combo_cache.pop(combo_key, None)
            return {
                "cred_id": cred.id, "product": product, "version": version,
                "distro_id": distro_id if via_ssh else None,
                "via_ssh": via_ssh, "winrm_port": None if via_ssh else winrm_port,
            }
        _failed_combo_cache[combo_key] = now

    return None


async def _apply_credentials(auth_results: dict) -> None:
    """Persist auto-detected credential_id onto each host — called after
    _persist_services so the VulnHost rows are guaranteed to already exist."""
    if not auth_results:
        return
    with SessionLocal() as db:
        for ip, cred_id in auth_results.items():
            host = db.execute(select(VulnHost).where(VulnHost.ip == ip)).scalar_one_or_none()
            if host and host.credential_id != cred_id:
                host.credential_id = cred_id
        db.commit()


# ── Full package/software audit (credentialed hosts only) ───────────────────
# Runs AFTER a credential is confirmed working (_auth_augment) and the
# lightweight OS-version identification already succeeded — this goes one
# level deeper: submits the ACTUAL installed package/software list, so we
# catch vulnerabilities in specific outdated libraries, not just "this is
# Ubuntu 22.04". The vulners.com audit below still requires
# MIKROTIK_VULNERS_API_KEY (skipped entirely without one) — but package
# COLLECTION itself doesn't (see _package_audit), and for apt-family Linux
# hosts OSV.dev (below) checks the collected list for free, no key needed.
# Gated per-host by PACKAGE_AUDIT_DAYS since a single call here can submit
# thousands of packages — much "heavier" than the weekly scan's usual
# per-(product, version) lookups, so it runs far less often.

PACKAGE_AUDIT_DAYS = int(os.environ.get("MIKROTIK_VULN_PACKAGE_AUDIT_DAYS", "7"))
_VULNERS_MAX_PACKAGES = 2500  # vulners' own documented limit per audit call


def _audit_entries_to_findings(entries: list) -> list:
    """Shared defensive parsing for one (package_name, raw_vuln_dict) entry
    list, used by both _vulners_linux_audit_sync and _vulners_win_audit_sync.
    Same philosophy as _vulners_query_sync above: the exact response shape
    of vulners' audit endpoints is "provider-shaped" (not a fixed schema
    per the package's own code) and wasn't verified against a live call
    from this dev sandbox — try several plausible field names, skip a
    malformed entry rather than fail the whole audit."""
    findings = []
    for pkg_name, v in entries:
        if not isinstance(v, dict) or not pkg_name:
            continue
        try:
            cve_id = v.get("id") or v.get("cve_id") or v.get("cveId")
            if not cve_id:
                continue
            pkg_version = v.get("packageVersion") or v.get("version") or v.get("installedVersion")
            cvss = v.get("cvss") or v.get("cvss3") or v.get("cvss2") or {}
            score = cvss.get("score") if isinstance(cvss, dict) else None
            if score is None:
                score = v.get("cvss_score") or v.get("score")
            severity = (cvss.get("severity") if isinstance(cvss, dict) else None) \
                or _cvss_to_severity(score)
            findings.append({
                "package": pkg_name, "package_version": pkg_version,
                "cve_id": cve_id, "cvss_score": score, "severity": severity,
                "summary": (v.get("description") or v.get("summary") or v.get("title") or "")[:1000],
                "published": v.get("published"),
                "ref_url": v.get("href") or v.get("url") or v.get("ref_url"),
            })
        except Exception:
            continue
    return findings


def _vulners_linux_audit_sync(os_name: str, os_version: str, package_lines: list) -> list:
    """Blocking — run via loop.run_in_executor (vulners' HTTP client is
    synchronous). `package_lines` are the raw dpkg-query/rpm -qa lines from
    _ssh_list_packages — vulners' own docstring gives those exact formats
    as expected input, no reformatting needed."""
    import vulners
    api = vulners.VulnersApi(api_key=VULNERS_API_KEY)
    try:
        result = api.audit.linux_audit(os_name, os_version, package_lines) or {}
    except Exception:
        return []

    entries = []
    if isinstance(result, dict):
        packages = result.get("packages")
        if isinstance(packages, dict):
            for pkg_name, pkg_data in packages.items():
                if isinstance(pkg_data, dict):
                    for v in (pkg_data.get("vulnerabilities") or []):
                        entries.append((pkg_name, v))
        for v in (result.get("vulnerabilities") or []):
            if isinstance(v, dict):
                entries.append((v.get("package") or v.get("pkg"), v))
    return _audit_entries_to_findings(entries)


async def _vulners_linux_audit(os_name: str, os_version: str, package_lines: list) -> list:
    if not VULNERS_API_KEY or not package_lines:
        return []
    global _vulners_last_call
    wait = VULNERS_MIN_INTERVAL - (time.time() - _vulners_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _vulners_last_call = time.time()
    loop = asyncio.get_event_loop()
    try:
        return await loop.run_in_executor(_EXECUTOR, _vulners_linux_audit_sync, os_name, os_version, package_lines)
    except Exception as e:
        print(f"[vuln_scan] vulners linux_audit failed for {os_name} {os_version}: {e}")
        return []


_OSV_ECOSYSTEM_BY_DISTRO = {"ubuntu": "Ubuntu", "debian": "Debian"}
OSV_MIN_INTERVAL = float(os.environ.get("MIKROTIK_OSV_MIN_INTERVAL", "0.5"))
_OSV_BATCH_SIZE = 500  # OSV.dev documents a 1000/batch limit; halved for margin
_osv_last_call = 0.0


async def _osv_throttle() -> None:
    global _osv_last_call
    wait = OSV_MIN_INTERVAL - (time.time() - _osv_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _osv_last_call = time.time()


_OSV_DATABASE_SEVERITY = {"LOW": "LOW", "MODERATE": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}


async def _osv_linux_audit(distro_id: str, packages: list) -> list:
    """Third, free (no API key) CVE source — reused specifically for the
    Linux package audit, where NVD's CPE-based searchCPE matches poorly
    against raw dpkg/rpm package names (different naming convention).
    OSV.dev is designed for exactly this: package name + ecosystem +
    version. Deliberately scoped to apt-family distros (Debian/Ubuntu) —
    OSV's RPM-family ecosystem coverage is much weaker, not worth the
    extra queries for CentOS/RHEL/Fedora/etc. Runs unconditionally
    (no API key gate) for every Linux package audit, unlike the vulners
    audit above.

    `packages` is the same list of (name, version) tuples _package_audit
    already built for _persist_packages — never fetched or parsed twice."""
    ecosystem = _OSV_ECOSYSTEM_BY_DISTRO.get((distro_id or "").lower())
    if not ecosystem or not packages:
        return []
    try:
        return await _osv_query_batch(ecosystem, packages)
    except Exception as e:
        print(f"[vuln_scan] OSV audit failed for {ecosystem}: {e}")
        return []


async def _osv_query_batch(ecosystem: str, packages: list) -> list:
    findings = []
    timeout = aiohttp.ClientTimeout(total=20)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for i in range(0, len(packages), _OSV_BATCH_SIZE):
            chunk = packages[i:i + _OSV_BATCH_SIZE]
            queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version}
                       for name, version in chunk]
            await _osv_throttle()
            try:
                async with session.post("https://api.osv.dev/v1/querybatch",
                                        json={"queries": queries}) as resp:
                    if resp.status != 200:
                        continue
                    batch_result = await resp.json()
            except Exception:
                continue

            results = batch_result.get("results") or []
            # Map each vuln id back to the (name, version) that triggered
            # it — a batch query only returns bare ids, never enough
            # detail (summary/severity/references) to build a finding.
            ids_for_pkg: dict = {}
            for (name, version), r in zip(chunk, results):
                for v in (r.get("vulns") or []) if isinstance(r, dict) else []:
                    vid = v.get("id") if isinstance(v, dict) else None
                    if vid:
                        ids_for_pkg.setdefault(vid, (name, version))

            for vid, (name, version) in ids_for_pkg.items():
                await _osv_throttle()
                try:
                    async with session.get(f"https://api.osv.dev/v1/vulns/{vid}") as resp:
                        if resp.status != 200:
                            continue
                        detail = await resp.json()
                except Exception:
                    continue
                if not isinstance(detail, dict):
                    continue
                try:
                    db_specific = detail.get("database_specific") or {}
                    severity = _OSV_DATABASE_SEVERITY.get((db_specific.get("severity") or "").upper())
                    refs = detail.get("references") or []
                    ref_url = next((r.get("url") for r in refs if isinstance(r, dict) and r.get("url")), None)
                    findings.append({
                        "package": name, "package_version": version,
                        "cve_id": vid,
                        # OSV stores CVSS as a raw vector string (e.g.
                        # "CVSS:3.1/AV:N/..."), not a computed numeric
                        # score — deliberately NOT hand-rolling the CVSS
                        # formula to derive one (real risk of a subtle bug
                        # in a security-relevant score). severity comes
                        # from database_specific.severity when present
                        # (common on GHSA-sourced entries) instead.
                        "cvss_score": None, "severity": severity,
                        "summary": (detail.get("summary") or detail.get("details") or "")[:1000],
                        "published": detail.get("published"),
                        "ref_url": ref_url,
                    })
                except Exception:
                    continue
    return findings


def _vulners_win_audit_sync(os_name: str, os_version: str, kbs: list, software: list) -> list:
    """Blocking — run via loop.run_in_executor. `software` is already the
    [{"software":..,"version":..}] shape vulners' WinAuditItem expects
    (built by _winrm_list_inventory), `kbs` a list of "KB..." strings."""
    import vulners
    api = vulners.VulnersApi(api_key=VULNERS_API_KEY)
    try:
        result = api.audit.win_audit(os_name, os_version, kbs, software) or {}
    except Exception:
        return []

    entries = []
    if isinstance(result, dict):
        for key in ("vulnerabilities", "software"):
            items = result.get(key)
            if isinstance(items, list):
                for v in items:
                    if isinstance(v, dict):
                        entries.append((v.get("software") or v.get("package") or v.get("name"), v))
    return _audit_entries_to_findings(entries)


async def _vulners_win_audit(os_name: str, os_version: str, kbs: list, software: list) -> list:
    if not VULNERS_API_KEY or (not kbs and not software):
        return []
    global _vulners_last_call
    wait = VULNERS_MIN_INTERVAL - (time.time() - _vulners_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _vulners_last_call = time.time()
    loop = asyncio.get_event_loop()
    try:
        return await loop.run_in_executor(_EXECUTOR, _vulners_win_audit_sync, os_name, os_version, kbs, software)
    except Exception as e:
        print(f"[vuln_scan] vulners win_audit failed for {os_name} {os_version}: {e}")
        return []


async def _persist_packages(host_id: int, packages: list) -> None:
    """Upsert VulnPackage rows for one host (`packages` a list of
    (name, version) tuples), then drop any package no longer in the current
    list (upgraded away or uninstalled) so a fixed vulnerability doesn't
    linger as a false positive — unlike VulnService, which only ever
    upserts and never prunes individual stale ports, this cleans up
    per-package since a full audit gives us the complete current set to
    diff against, not just a handful of newly-observed ports."""
    if not packages:
        return
    current_names = {name for name, _ in packages}
    with SessionLocal() as db:
        for name, version in packages:
            row = db.execute(
                select(VulnPackage).where(VulnPackage.host_id == host_id, VulnPackage.name == name)
            ).scalar_one_or_none()
            if row:
                row.version = version
                row.last_seen = datetime.utcnow()
            else:
                db.add(VulnPackage(host_id=host_id, name=name, version=version))
        db.commit()

        stale = db.execute(select(VulnPackage).where(VulnPackage.host_id == host_id)).scalars().all()
        removed = False
        for row in stale:
            if row.name not in current_names:
                db.delete(row)
                removed = True
        if removed:
            db.commit()


async def _package_audit(ip: str, cred, auth_info: dict, host_id: int,
                         last_audit_at: Optional[datetime]) -> None:
    """The deeper, opt-in step for a host where credentials already work:
    pulls the full installed-package/software inventory (dpkg-query/rpm -qa
    over SSH, or Get-HotFix + registry read over WinRM — all read-only,
    same guarantee as the rest of this scanner) and persists it to
    VulnPackage, feeding both the CVE-matching pipeline below AND the
    standalone Software inventory page (GET /api/vuln/packages), which has
    nothing to do with Vulners.

    Submitting that list to vulners.com for a deeper CVE audit is a
    SEPARATE, optional step gated on VULNERS_API_KEY — a site without a
    (paid) Vulners key still gets the full software inventory, just not
    the extra vulners-sourced findings on top of it."""
    if last_audit_at and (datetime.utcnow() - last_audit_at).days < PACKAGE_AUDIT_DAYS:
        return

    try:
        password = decrypt(cred.password_enc)
    except Exception:
        return

    findings_raw: list = []
    packages: list = []

    if auth_info["via_ssh"]:
        entries = await _ssh_list_packages(ip, 22, cred.username, password, auth_info["distro_id"])
        if not entries:
            return
        if len(entries) > _VULNERS_MAX_PACKAGES:
            print(f"[vuln_scan] {ip}: {len(entries)} packages exceeds the "
                  f"{_VULNERS_MAX_PACKAGES}-package cap, keeping the first {_VULNERS_MAX_PACKAGES}")
            entries = entries[:_VULNERS_MAX_PACKAGES]
        package_lines = [e[0] for e in entries]
        packages = [(e[1], e[2]) for e in entries]
        if VULNERS_API_KEY:
            findings_raw.extend(await _vulners_linux_audit(auth_info["distro_id"], auth_info["version"], package_lines))
        # OSV.dev — free, no key required, runs unconditionally for
        # apt-family distros (see _osv_linux_audit's docstring for scope).
        # Merges with whatever vulners found above; VulnFinding's unique
        # constraint on (product, version, cve_id) naturally dedupes a CVE
        # both sources happen to report.
        findings_raw.extend(await _osv_linux_audit(auth_info["distro_id"], packages))
    elif auth_info["winrm_port"]:
        inv = await _winrm_list_inventory(ip, auth_info["winrm_port"], cred.username, password, cred.domain)
        if not inv:
            return
        packages = [(s["software"], s["version"]) for s in inv["software"]]
        if VULNERS_API_KEY:
            findings_raw = await _vulners_win_audit(
                auth_info["product"], auth_info["version"], inv["kbs"], inv["software"])
    else:
        return

    if packages:
        await _persist_packages(host_id, packages)

    # Prefer the version WE submitted (we know it exactly) over whatever
    # vulners echoes back per finding — its audit response shape is
    # unverified from this sandbox, and if it simply doesn't include a
    # per-vulnerability version field at all, relying solely on that would
    # silently drop every finding. Package names are matched case-
    # sensitively as submitted; a mismatch just falls back to whatever
    # vulners itself provided (if anything).
    known_versions = {name: version for name, version in packages}

    now = datetime.utcnow()
    if findings_raw:
        with SessionLocal() as db:
            for f in findings_raw:
                pkg_name, cve_id = f.get("package"), f.get("cve_id")
                pkg_version = known_versions.get(pkg_name) or f.get("package_version")
                if not (pkg_name and pkg_version and cve_id):
                    continue
                existing = db.execute(
                    select(VulnFinding).where(
                        VulnFinding.product == pkg_name, VulnFinding.version == pkg_version,
                        VulnFinding.cve_id == cve_id)
                ).scalar_one_or_none()
                if existing:
                    continue
                db.add(VulnFinding(
                    product=pkg_name, version=pkg_version, queried_at=now, cve_id=cve_id,
                    cvss_score=f.get("cvss_score"), severity=f.get("severity"),
                    summary=f.get("summary"), published=f.get("published"), ref_url=f.get("ref_url"),
                    match_source="package", evaluation="affected",          # the distribution's advisory for the installed version
                ))
            db.commit()

    with SessionLocal() as db:
        host = db.get(VulnHost, host_id)
        if host:
            host.last_package_audit_at = now
            db.commit()


# ── NVD CVE lookup (deduped + cached) ────────────────────────────────────────

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def _cve_to_finding(cve) -> Optional[dict]:
    """Convert an nvdlib CVE object (already has getvars() applied by
    nvdlib itself) into our finding-dict shape. Wrapped defensively per-CVE
    by the caller — nvdlib's own getvars() call can itself raise (observed:
    IndexError on an empty `configurations` list, AttributeError if a CVSS
    entry is missing an expected sub-field) for individual malformed CVE
    entries in NVD's dataset, so treat every attribute access as fallible."""
    cve_id = getattr(cve, "id", None)
    if not cve_id:
        return None
    score = severity = None
    for score_attr, sev_attr in (("v31score", "v31severity"), ("v30score", "v30severity"), ("v2score", "v2severity")):
        if hasattr(cve, score_attr):
            score = getattr(cve, score_attr, None)
            severity = getattr(cve, sev_attr, None)
            break
    summary = ""
    try:
        summary = next((d.value for d in cve.descriptions if getattr(d, "lang", "") == "en"), "")
    except Exception:
        pass
    return {
        "cve_id": cve_id,
        "cvss_score": score,
        "severity": (severity or "").upper() or None,
        "summary": (summary or "")[:1000],
        "published": getattr(cve, "published", None),
        "ref_url": getattr(cve, "url", None),
    }


class NvdUnavailable(Exception):
    """NVD could not be asked (no network, a certificate problem, a refused key, a timeout ...): an empty answer then means "unknown", not "no
    vulnerabilities" - it must not be remembered as a clean result."""


_nvd_health = {"ok": 0, "errors": 0, "last_error": None, "last_error_at": None, "last_ok_at": None}


def nvd_health() -> dict:
    """How the questions to NVD have been going since the agent started - for the Vulnerabilities page (a scan that cannot reach NVD finds nothing)."""
    return dict(_nvd_health)


def _nvd_error(e: Exception) -> None:
    _nvd_health["errors"] += 1
    _nvd_health["last_error"] = f"{type(e).__name__}: {e}"[:300]
    _nvd_health["last_error_at"] = datetime.utcnow().isoformat() + "Z"


def _nvd_query_live_sync(product: str, version: str) -> list:
    """Blocking — run via loop.run_in_executor (nvdlib's HTTP client is
    synchronous, same convention as the SSH/WinRM identity checks in this
    file). Proper CPE-based matching: look up the official CPE for
    `product` via NVD's own CPE dictionary, then query CVEs against that
    CPE — much more accurate than a raw keyword search over CVE
    descriptions (misses CVEs whose description text doesn't happen to
    contain the product/version string verbatim). Falls back to a keyword
    search (the old behavior) only if no CPE could be found, so coverage
    never gets worse than before, only better.

    Raises NvdUnavailable when NVD could not be asked and nothing was found: before, every failure was swallowed and the empty result was cached
    for NVD_CACHE_DAYS as "clean" - a week without findings after one bad network moment (or for good behind a TLS-inspecting proxy)."""
    nvdlib = vuln_settings.nvd_backend()            # nvdlib with this agent's key, or Central (the organisation's key) with NVD directly as the fallback
    key = vuln_settings.nvd_key() or None
    errors: list = []

    def ask(fn, **kw):
        try:
            return fn(key=key, **kw) or []
        except Exception as e:
            errors.append(e)
            _nvd_error(e)
            return []

    from services import vuln_match
    clean = vuln_match.clean_version(version)

    # The product's CPE (vendor:product): known ones directly, else NVD's CPE dictionary by keyword. Seen in production: taking the CVEs of
    # whichever CPE came first when none carried this version attached RouterOS 6.x CVEs (CVE-2018-14847, -7445) to 7.25.1 - now the CPE
    # only names the product, and the version is compared with each CVE's ranges.
    base = vuln_match.PRODUCT_CPE.get(product.strip().lower())
    if not base:
        candidates = ask(nvdlib.searchCPE, keywordSearch=f"{product} {version}", limit=20)             or ask(nvdlib.searchCPE, keywordSearch=product, limit=20)
        names = [getattr(c, "cpeName", "") or "" for c in candidates]
        pick = next((n for n in names if clean and clean.lower() in n.lower()), None) or next(iter(names), None)
        parts = vuln_match.cpe_parts(pick) if pick else None
        if parts:
            base = f"cpe:2.3:{parts[0]}:{parts[1]}:{parts[2]}"

    findings = []
    if base and vuln_match.version_key(clean) is not None:
        # NVD's own range matching (virtualMatchString with the version), then the same check here on the configurations it sent
        _, vendor, prod = base.split(":")[2:5]
        for cve in ask(nvdlib.searchCVE, virtualMatchString=f"{base}:{clean}", limit=200):
            try:
                f = _cve_to_finding(cve)
            except Exception:
                continue
            if not f:
                continue
            evaluation, fixed = vuln_match.evaluate(vuln_match.extract_matches(cve), vendor, prod, clean)
            f.update(evaluation=evaluation, fixed_version=fixed, match_source="cpe-range" if evaluation == "affected" else "banner")
            findings.append(f)        # "not_affected" ones go back too: _get_findings_for closes what they had opened
    else:
        # no CPE for the product: a keyword search - never more than "suspected"
        for cve in ask(nvdlib.searchCVE, keywordSearch=f"{product} {version}", limit=20):
            try:
                f = _cve_to_finding(cve)
            except Exception:
                continue
            if f:
                f.update(evaluation="unknown", fixed_version=None, match_source="banner")
                findings.append(f)
    if errors and not findings:
        raise NvdUnavailable(f"{type(errors[-1]).__name__}: {errors[-1]}"[:300])
    if not errors:
        _nvd_health["ok"] += 1
        _nvd_health["last_ok_at"] = datetime.utcnow().isoformat() + "Z"
    return findings


def _nvd_cve_sync(cve_id: str) -> Optional[dict]:
    """Blocking: one CVE by its id (the score and severity NVD gives it). NvdUnavailable when NVD cannot be asked."""
    nvdlib = vuln_settings.nvd_backend()
    try:
        r = nvdlib.searchCVE(cveId=cve_id, key=vuln_settings.nvd_key() or None) or []
    except Exception as e:
        _nvd_error(e)
        raise NvdUnavailable(f"{type(e).__name__}: {e}"[:300])
    _nvd_health["ok"] += 1
    _nvd_health["last_ok_at"] = datetime.utcnow().isoformat() + "Z"
    return _cve_to_finding(r[0]) if r else None


async def nvd_cve(cve_id: str) -> Optional[dict]:
    """The finding-dict of one CVE from NVD, rate-limited like every other question to it; None when NVD does not know it; NvdUnavailable when it
    could not be asked."""
    global _nvd_last_call
    wait = vuln_settings.nvd_interval() - (time.time() - _nvd_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _nvd_last_call = time.time()
    return await asyncio.get_event_loop().run_in_executor(_EXECUTOR, _nvd_cve_sync, cve_id)


async def _nvd_query_live(product: str, version: str) -> list:
    """Live NVD lookup via nvdlib, rate-limited by NVD_MIN_INTERVAL. Never
    raises — any failure just yields no findings for this (product,
    version), the rest of the scan continues normally."""
    global _nvd_last_call
    wait = vuln_settings.nvd_interval() - (time.time() - _nvd_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _nvd_last_call = time.time()

    loop = asyncio.get_event_loop()
    try:
        return await loop.run_in_executor(_EXECUTOR, _nvd_query_live_sync, product, version)
    except NvdUnavailable:
        raise                                       # the caller must not remember "nothing found" - it is "could not ask"
    except Exception as e:
        print(f"[vuln_scan] NVD query failed for {product} {version}: {e}")
        return []


def _cvss_to_severity(score) -> Optional[str]:
    """vulners bulletins don't always carry a categorical severity label —
    derive one from the numeric CVSS score using the standard NVD bands."""
    if score is None:
        return None
    try:
        score = float(score)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return None


def _vulners_query_sync(product: str, version: str) -> list:
    """Blocking — run via loop.run_in_executor (the `vulners` package's HTTP
    client is synchronous, same convention as _ssh_identity_sync/
    _winrm_identity_sync above).

    Uses VulnersApi().audit.software(["product version"], match="partial") —
    confirmed (by reading the installed `vulners` 4.x package's own source,
    since this sandbox has no outbound network access to test a live call,
    see module docstring) to be the current, non-deprecated endpoint for
    exactly this "given a product+version, what CVEs affect it" lookup; the
    package's bundled MCP tool docstring documents it as accepting a plain
    "product version" string and returning one result per matched product
    with "a capped list of affecting vulnerabilities". That vulnerability
    list is described in the package's own code as "provider-shaped" (i.e.
    not a fixed, typed schema), so the field names below are best-effort
    guesses across the common ones seen elsewhere in this same package
    (id/cvss/description/href) — every item is parsed in its own try/except
    so one unexpected shape just drops that entry rather than breaking the
    whole source. MUST be confirmed against a real API key + live response
    on the user's actual agent before relying on it."""
    import vulners
    api = vulners.VulnersApi(api_key=VULNERS_API_KEY)
    try:
        results = api.audit.software([f"{product} {version}"], match="partial") or []
    except Exception:
        return []

    findings = []
    for result in results:
        if not isinstance(result, dict):
            continue
        vulns = (result.get("vulnerabilities") or result.get("cves")
                 or result.get("bulletins") or [])
        for v in vulns:
            if not isinstance(v, dict):
                continue
            try:
                cve_id = v.get("id") or v.get("cve_id") or v.get("cveId")
                if not cve_id:
                    continue
                cvss = v.get("cvss") or v.get("cvss3") or v.get("cvss2") or {}
                score = cvss.get("score") if isinstance(cvss, dict) else None
                if score is None:
                    score = v.get("cvss_score") or v.get("score")
                severity = (cvss.get("severity") if isinstance(cvss, dict) else None) \
                    or _cvss_to_severity(score)
                findings.append({
                    "cve_id": cve_id, "cvss_score": score, "severity": severity,
                    "summary": (v.get("description") or v.get("summary") or v.get("title") or "")[:1000],
                    "published": v.get("published"),
                    "ref_url": v.get("href") or v.get("url") or v.get("ref_url"),
                })
            except Exception:
                continue
    return findings


async def _vulners_query(product: str, version: str) -> list:
    """Live vulners.com lookup — proper CPE-based CVE matching, more accurate
    than NVD's keywordSearch alone. Opt-in (skipped entirely if no API key is
    configured) and never raises: a failure here just means this source
    contributes nothing, NVD's results (or an empty list) still apply."""
    if not VULNERS_API_KEY:
        return []
    global _vulners_last_call
    wait = VULNERS_MIN_INTERVAL - (time.time() - _vulners_last_call)
    if wait > 0:
        await asyncio.sleep(wait)
    _vulners_last_call = time.time()
    loop = asyncio.get_event_loop()
    try:
        return await loop.run_in_executor(_EXECUTOR, _vulners_query_sync, product, version)
    except Exception as e:
        print(f"[vuln_scan] vulners query failed for {product} {version}: {e}")
        return []


async def _get_findings_for(db, product: str, version: str) -> list:
    """DB-cached CVE lookup — re-queries only if the cache entry is missing
    or older than NVD_CACHE_DAYS. Merges NVD (always-on baseline) with
    vulners.com (optional, only when MIKROTIK_VULNERS_API_KEY is set) — the
    same CVE surfacing from both sources collapses into one row via the
    (product, version, cve_id) unique constraint."""
    cutoff = datetime.utcnow() - timedelta(days=NVD_CACHE_DAYS)
    cached = db.execute(
        select(VulnFinding)
        .where(VulnFinding.product == product, VulnFinding.version == version)
        .where(VulnFinding.queried_at >= cutoff)
    ).scalars().all()
    if cached:
        return cached

    try:
        live = await _nvd_query_live(product, version)
    except NvdUnavailable as e:
        # NVD cannot be reached: keep what is known (even if older than the cache time) and try again at the next scan, instead of caching "clean"
        print(f"[vuln_scan] NVD unavailable for {product} {version}: {e}")
        return db.execute(select(VulnFinding).where(VulnFinding.product == product, VulnFinding.version == version)).scalars().all()
    if VULNERS_API_KEY:
        try:
            live = live + await _vulners_query(product, version)
        except Exception as e:
            print(f"[vuln_scan] vulners lookup error for {product} {version}: {e}")

    # Clear stale rows for this pair, insert fresh ones (even if empty —
    # an empty result is itself worth caching so we don't re-query a clean
    # version every week).
    before = {cid for (cid,) in db.execute(select(VulnFinding.cve_id).where(
        VulnFinding.product == product, VulnFinding.version == version)).all()}
    db.execute(delete(VulnFinding).where(
        VulnFinding.product == product, VulnFinding.version == version))
    now = datetime.utcnow()
    rows = []
    seen_cve_ids = set()
    not_affected = set()
    for f in live:
        if f["cve_id"] in seen_cve_ids:
            continue
        seen_cve_ids.add(f["cve_id"])
        if f.get("evaluation") == "not_affected":
            not_affected.add(f["cve_id"])     # NVD's ranges leave this version out: not stored, and a finding it had opened is closed below
            continue
        row = VulnFinding(
            product=product, version=version, queried_at=now,
            cve_id=f["cve_id"], cvss_score=f["cvss_score"], severity=f["severity"],
            summary=f["summary"], published=f["published"], ref_url=f["ref_url"],
            match_source=f.get("match_source") or "banner", evaluation=f.get("evaluation") or "unknown",
            fixed_version=f.get("fixed_version"),
        )
        db.add(row)
        rows.append(row)
        _ensure_remediation_row(db, product, version, f["cve_id"], f["severity"])
    kept = {r.cve_id for r in rows}
    gone = before - kept
    if gone:
        # NVD's range matching no longer returns them for this version (or returned them as outside the ranges)
        _auto_close(db, product, version, gone, "version_not_affected")
    db.commit()
    return rows


def _auto_close(db, product: str, version: str, cve_ids, reason: str) -> int:
    """Closes the remediation rows of findings that turned out not to apply, saying why ("[auto_closed: version_not_affected]",
    "[auto_closed: product_not_confirmed]"). An accepted risk or a status someone set by hand is left alone except open / in progress."""
    n = 0
    now = datetime.utcnow()
    for r in db.execute(select(VulnRemediation).where(VulnRemediation.product == product, VulnRemediation.version == version,
                                                     VulnRemediation.cve_id.in_(list(cve_ids)))).scalars().all():
        if r.status not in ("open", "in_progress"):
            continue
        r.status, r.resolved_at, r.updated_by, r.updated_at = "resolved", now, "auto", now
        r.note = ((r.note + " ") if r.note else "") + f"[auto_closed: {reason}]"
        n += 1
    return n


def _ensure_remediation_row(db, product: str, version: str, cve_id: str, severity: Optional[str]) -> None:
    """Create the remediation-tracking row the first time a CVE is seen for
    this (product, version) — never touches status/note/updated_by on an
    existing row, only backfills severity if it was missing or changed
    (rare; CVSS/severity for a published CVE essentially never changes)."""
    existing = db.execute(
        select(VulnRemediation).where(
            VulnRemediation.product == product,
            VulnRemediation.version == version,
            VulnRemediation.cve_id == cve_id,
        )
    ).scalar_one_or_none()
    if existing:
        if severity and existing.severity != severity:
            existing.severity = severity
        return
    db.add(VulnRemediation(
        product=product, version=version, cve_id=cve_id, severity=severity,
        status="open", first_seen_at=datetime.utcnow(),
    ))


VALID_REMEDIATION_STATUSES = frozenset({"open", "in_progress", "accepted_risk", "resolved"})


def set_remediation_status(product: str, version: str, cve_id: str, status: str,
                            note: Optional[str], updated_by: str,
                            valid_until: Optional[datetime] = None, approved_by: Optional[str] = None) -> dict:
    """Explicit, user/command-driven remediation status change — distinct
    from _ensure_remediation_row() above (which only ever creates a fresh
    "open" row the first time a CVE is seen, never touches an existing
    one's status/note). Single source of truth for this write, called both
    by api/vuln_scan.py's PUT /remediation (local UI, updated_by=session
    username) and uplink.py's vuln_remediation command handler (set from
    Central, updated_by="Centrala") — get-or-create then overwrite, same
    shape as _ensure_remediation_row's create branch."""
    if status not in VALID_REMEDIATION_STATUSES:
        raise ValueError(f"invalid status: {status}")
    with SessionLocal() as db:
        row = db.execute(
            select(VulnRemediation).where(
                VulnRemediation.product == product,
                VulnRemediation.version == version,
                VulnRemediation.cve_id == cve_id,
            )
        ).scalar_one_or_none()
        if not row:
            row = VulnRemediation(product=product, version=version, cve_id=cve_id,
                                   first_seen_at=datetime.utcnow())
            db.add(row)
        now = datetime.utcnow()
        if status == "accepted_risk":
            # an accepted risk is an exception: it ends on a date (90 days when none is given) and records who approved it - see services/vuln_sla.py
            from services import vuln_sla
            row.valid_until = vuln_sla.exception_until(valid_until, now)
            row.approved_by = approved_by or updated_by
        else:
            row.valid_until = row.approved_by = None
        row.resolved_at = now if status == "resolved" else None
        row.status = status
        row.note = note
        row.updated_by = updated_by
        row.updated_at = now
        db.commit()
    return {"ok": True}


def sla_due_date(severity: Optional[str], first_seen_at: Optional[datetime]) -> Optional[datetime]:
    days = SLA_DAYS.get((severity or "").upper())
    if not days or not first_seen_at:
        return None
    return first_seen_at + timedelta(days=days)


async def collect_overdue_alert_events() -> List[dict]:
    """Remediation rows still open/in_progress past their SLA due date.
    Own TTL cache (mirrors alerts.py's pattern) so this doesn't re-query the
    DB on every 2-min uplink cycle, and a fingerprint-based dedup so it only
    re-fires when the overdue SET actually changes (a new item goes
    overdue, or one gets fixed) — not every cycle for the same standing list."""
    now_ts = time.time()
    if (now_ts - _overdue_cache["ts"]) < OVERDUE_SCAN_TTL_SEC:
        return _overdue_cache["data"]

    with SessionLocal() as db:
        rows = db.execute(
            select(VulnRemediation).where(VulnRemediation.status.in_(["open", "in_progress"]))
        ).scalars().all()

    now = datetime.utcnow()
    overdue = []
    for r in rows:
        due = sla_due_date(r.severity, r.first_seen_at)
        if due and now > due:
            overdue.append((r, due))

    events: List[dict] = []
    review = _review_due(now)
    if review:
        events.append(review)
    global _alerted_overdue_fingerprints
    if overdue:
        fingerprints = {(r.product, r.version, r.cve_id) for r, _due in overdue}
        if fingerprints - _alerted_overdue_fingerprints or _alerted_overdue_fingerprints - fingerprints:
            _alerted_overdue_fingerprints = fingerprints
            overdue.sort(key=lambda pair: _SEVERITY_ORDER.get(pair[0].severity, 4))
            events.append({
                "type": "vuln_overdue",
                "count": len(overdue),
                "items": [
                    {
                        "cve_id": r.cve_id, "product": r.product, "version": r.version,
                        "severity": r.severity, "days_overdue": (now - due).days,
                    }
                    for r, due in overdue[:10]
                ],
                "detected_at": now.isoformat(),
            })
    elif _alerted_overdue_fingerprints:
        # Everything got fixed/accepted — reset so a future regression fires fresh.
        _alerted_overdue_fingerprints = set()

    _overdue_cache["data"] = events
    _overdue_cache["ts"] = now_ts
    return events


REVIEW_AHEAD_DAYS = 7
_review_alerted: set = set()


def _review_due(now: datetime) -> Optional[dict]:
    """An accepted risk on an exploited (KEV), CVSS >= 9 CVE whose review date is a week away or past: one reminder per such set (a new
    item, or one whose date passed, fires it again). Seen in production: sanmed R1, RouterOS 7.15.2, CVE-2026-86060 accepted without a date."""
    from services import exploit_intel
    global _review_alerted
    with SessionLocal() as db:
        rows = db.execute(select(VulnRemediation).where(VulnRemediation.status == "accepted_risk")).scalars().all()
        cvss = {(f.product, f.version, f.cve_id): f.cvss_score for f in db.execute(select(VulnFinding)).scalars().all()}
    due = []
    for r in rows:
        score = cvss.get((r.product, r.version, r.cve_id))
        if not (exploit_intel.info(r.cve_id)["kev"] and score is not None and score >= 9):
            continue
        if r.valid_until is None or r.valid_until - now <= timedelta(days=REVIEW_AHEAD_DAYS):
            due.append((r, score))
    keys = {(r.product, r.version, r.cve_id, (r.valid_until or now) <= now) for r, _ in due}
    if not due:
        _review_alerted = set()
        return None
    if keys <= _review_alerted:
        return None
    _review_alerted = keys
    return {"type": "vuln_review_due", "count": len(due), "detected_at": now.isoformat(),
            "items": [{"cve_id": r.cve_id, "product": r.product, "version": r.version, "cvss": s, "kev": True,
                       "review_by": r.valid_until.isoformat() if r.valid_until else None,
                       "days_left": round((r.valid_until - now).total_seconds() / 86400, 1) if r.valid_until else None,
                       "approved_by": r.approved_by, "note": (r.note or "")[:200]} for r, s in due[:10]]}


def _finding_brief(f: VulnFinding, remediation: Optional[VulnRemediation] = None, confidence: Optional[str] = None,
                   product_source: Optional[str] = None) -> dict:
    from services import exploit_intel
    ex = exploit_intel.info(f.cve_id)
    return {"cve_id": f.cve_id, "severity": f.severity, "cvss_score": f.cvss_score,
            # how sure the match is (services/vuln_match.py): confirmed / likely / suspected - a suspected one is not counted as KEV in the
            # risk score and raises no critical alert; match_source: cpe-range / package / banner; fixed_version from NVD's range
            "confidence": confidence or "suspected", "match_source": f.match_source or "banner", "fixed_version": f.fixed_version,
            "product_source": product_source,
            # actively exploited (CISA KEV) and the probability of it (EPSS) - services/exploit_intel.py
            "kev": ex["kev"], "epss": ex["epss"],
            "summary": f.summary, "ref_url": f.ref_url,
            # product/version identify WHICH VulnRemediation row a status
            # change applies to (its actual key, alongside cve_id) - needed
            # so Central can reference this exact finding when setting a
            # remediation status remotely, not just display it.
            "product": f.product, "version": f.version,
            "status": remediation.status if remediation else "open",
            "note": remediation.note if remediation else None}


async def hosts_with_findings(severities: Optional[frozenset] = None, env: bool = True) -> list:
    """Compact, phone/central-viewer-friendly summary: only hosts or known
    devices that CURRENTLY have at least one matching CVE finding, grouped
    by ip with the finding list beneath — hosts with zero matches are
    omitted entirely (unlike /api/vuln/findings, which lists every finding
    regardless of grouping). Reuses the exact same (product, version)
    match-against-current-state logic as GET /api/vuln/findings in
    api/vuln_scan.py, just grouped by host instead of by finding.

    `severities`, if given, restricts findings (and therefore which hosts
    even show up at all) to that set — e.g. services/uplink.py passes
    {"CRITICAL","HIGH","MEDIUM"} so LOW-severity findings never leave the
    agent (still fully visible in the local UI, which doesn't call this
    function at all — see api/vuln_scan.py's own /findings endpoint)."""
    with SessionLocal() as db:
        findings = db.execute(select(VulnFinding)).scalars().all()
        services = db.execute(select(VulnService)).scalars().all()
        packages = db.execute(select(VulnPackage)).scalars().all()
        hosts = {h.id: h for h in db.execute(select(VulnHost)).scalars().all()}
        devices = db.execute(select(Device)).scalars().all()
        remediations = {
            (r.product, r.version, r.cve_id): r
            for r in db.execute(select(VulnRemediation)).scalars().all()
        }

        findings_by_pv: dict = {}
        for f in findings:
            findings_by_pv.setdefault((f.product, f.version), []).append(f)

        from services import vuln_match
        # the distribution behind each host (banners, the Linux host's OS): a banner version there says little, the fixes are backported
        distro_by_host: dict = {}
        for s in services:
            d = vuln_match.distro_from(s.banner_raw, s.version)
            if d:
                distro_by_host.setdefault(s.host_id, d)
        linux_os = {h.ip: (h.distro_pretty or h.distro_id or "") for h in db.execute(select(LinuxHost)).scalars().all()}
        for hid, h in hosts.items():
            if hid not in distro_by_host:
                d = vuln_match.distro_from(linux_os.get(h.ip))
                if d:
                    distro_by_host[hid] = d

        def conf(f: VulnFinding, product_confidence: Optional[str], distro: Optional[str] = None) -> str:
            return vuln_match.finding_confidence(match_source=f.match_source or "banner", evaluation=f.evaluation or "unknown",
                                                 product_confidence=product_confidence, distro=distro)

        # 3.66: the environment a CVE needs (services/vuln_env.py) against what is known of the host
        from services import vuln_env
        win_ips = {w.ip for w in db.execute(select(WindowsHost)).scalars().all()}
        asset_by_ip = {a.ip: a for a in db.execute(select(Asset).where(Asset.ip.is_not(None))).scalars().all()}
        pkg_hosts = {p.host_id for p in packages}
        # the devices whose RouterOS version was read over their API or SNMP (3.68): a banner's RouterOS version is not used for them
        api_identity = {}
        for d in devices:
            di = device_product(d)
            if di["product"] == "MikroTik RouterOS" and di["source"] in ("routeros_api", "snmp"):
                api_identity[d.ip] = di

        def env_of(ip: str, banner: Optional[str] = None) -> dict:
            a = asset_by_ip.get(ip)
            return vuln_env.host_env(banner=banner, os_name=a.os_name if a else None, linux_distro=linux_os.get(ip) or None,
                                     windows_host=ip in win_ips, asset_type=a.asset_type if a else None)

        def with_env(brief: dict, f: VulnFinding, host: dict) -> dict:
            if not env:
                return brief                                # the view before 3.66 (the re-check's "before" counts)
            verdict, why = vuln_env.check(vuln_env.conditions(f.summary), host)
            if verdict == "excluded":
                brief["environment"] = {"verdict": "not_affected", "why": why}
                if brief["status"] in ("open", "in_progress"):
                    brief["status"] = "resolved"
                    brief["note"] = f"[auto_closed: environment_not_affected] {why}"
            elif verdict == "unconfirmed":
                brief["environment"] = {"verdict": "unconfirmed", "why": why}
                brief["confidence"] = "suspected"           # a condition nothing confirms: never more than suspected
            return brief

        by_ip: dict = {}
        for s in services:
            if not (s.product and s.version):
                continue
            host = hosts.get(s.host_id)
            if not host:
                continue
            matches = findings_by_pv.get((s.product, s.version))
            if not matches:
                continue
            ident_api = api_identity.get(host.ip)
            if ident_api and re.search(r"routeros|mikrotik", s.product or "", re.I):
                continue                    # 3.68: the version read over the router's API / SNMP decides, never a banner's (sanmed R1-S3)
            packaged = vuln_env.distro_packaged(s.product)
            if env and packaged and s.host_id in pkg_hosts:
                continue                    # the installed package's version (the distribution's advisories) decides, not the banner
            entry = by_ip.setdefault(host.ip, {"ip": host.ip, "device_name": None, "findings": []})
            distro = distro_by_host.get(s.host_id)
            henv = env_of(host.ip, s.banner_raw)
            # a banner of a product the distribution packages is a hint only (fixes are backported): at most suspected (3.66)
            pc = "suspected" if packaged and env else "likely"
            entry["findings"].extend(
                with_env(_finding_brief(f, remediations.get((f.product, f.version, f.cve_id)), conf(f, pc, distro), "banner"), f, henv)
                for f in matches)

        for p in packages:
            host = hosts.get(p.host_id)
            if not host:
                continue
            matches = findings_by_pv.get((p.name, p.version))
            if not matches:
                continue
            entry = by_ip.setdefault(host.ip, {"ip": host.ip, "device_name": None, "findings": []})
            henv = env_of(host.ip)
            entry["findings"].extend(
                with_env(_finding_brief(f, remediations.get((f.product, f.version, f.cve_id)), "confirmed", "package"), f, henv) for f in matches)

        for d in devices:
            ident = device_product(d)
            if not ident["product"]:
                continue                       # not confirmed as the product the CVEs are about (a printer, a SwOS switch read as RouterOS ...)
            matches = findings_by_pv.get((ident["product"], d.ros_version))
            if not matches:
                continue
            entry = by_ip.setdefault(d.ip, {"ip": d.ip, "device_name": d.identity or d.name, "findings": []})
            # 3.75: "confirmed" only on a version read over the API in the last 24 h; up to 7 days likely; older suspected, stale_version
            from services import device_facts
            cap, stale = device_facts.freshness(getattr(d, "version_seen_at", None))
            seen = d.version_seen_at.isoformat() + "Z" if getattr(d, "version_seen_at", None) else None
            for f in matches:
                b = _finding_brief(f, remediations.get((f.product, f.version, f.cve_id)), conf(f, ident["confidence"]), ident["source"])
                order = {"suspected": 0, "likely": 1, "confirmed": 2}
                if cap and order.get(b["confidence"], 0) > order[cap]:
                    b["confidence"] = cap
                b["version_seen_at"] = seen
                if stale:
                    b["stale_version"] = True
                entry["findings"].append(b)

        # the CVEs of the security updates a Windows host has not installed (services/windows_updates.py)
        from services import windows_updates
        for kb, hosts_missing in windows_updates.affected(db).items():
            matches = findings_by_pv.get((windows_updates.PRODUCT, kb))
            if not matches:
                continue
            for h in hosts_missing:
                entry = by_ip.setdefault(h["ip"], {"ip": h["ip"], "device_name": h.get("device_name"), "findings": []})
                entry["findings"].extend(
                    _finding_brief(f, remediations.get((f.product, f.version, f.cve_id))) for f in matches)

        out = []
        for entry in by_ip.values():
            seen_cve_ids = set()
            deduped = []
            for fnd in entry["findings"]:
                if severities is not None and fnd["severity"] not in severities:
                    continue
                if fnd["cve_id"] in seen_cve_ids:
                    continue
                seen_cve_ids.add(fnd["cve_id"])
                deduped.append(fnd)
            if not deduped:
                continue  # everything for this host got filtered out — drop it, not just an empty list
            deduped.sort(key=lambda x: (_SEVERITY_ORDER.get(x["severity"], 4), -(x["cvss_score"] or 0)))
            entry["findings"] = deduped
            out.append(entry)
        out.sort(key=lambda e: [int(p) for p in e["ip"].split(".")])
        return out


# CRITICAL/HIGH-only, deliberately placed in the PLAINTEXT envelope (unlike
# hosts_with_findings()'s own CRITICAL/HIGH/MEDIUM cut, which stays inside
# the E2E-encrypted snapshot body only — see uplink.py's vuln_findings_summary
# and its own comment on why: full internal IP map + exact CVEs is this
# agent's single most sensitive payload). This narrower, plaintext version
# was an explicit, informed tradeoff (accepted knowingly, not a default) so
# Central can show it without requiring every viewer to hold the tenant's
# E2E key — MEDIUM/LOW findings still never leave the agent this way,
# only via the encrypted channel for someone who does have the key.
_PUBLIC_SEVERITIES = frozenset({"CRITICAL", "HIGH"})


async def public_summary() -> list:
    return await hosts_with_findings(severities=_PUBLIC_SEVERITIES)


# ── Orchestration ────────────────────────────────────────────────────────────

# Mail ports that a security product on the agent's own computer (Norton, Kaspersky, ESET, Avast ... "email protection") answers for EVERY
# address - the connection never leaves the machine - so every address of a range looked like a host with SMTP / POP3 / IMAP open.
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}
_INTERCEPT_BANNER = re.compile(r"norton|symantec|kaspersky|eset|avast|\bavg\b|bitdefender|mcafee|trend micro|concurrent connection limit", re.I)
EVERYWHERE_MIN_HOSTS = 20          # with fewer live hosts than this there is nothing to compare
EVERYWHERE_SHARE = 0.8             # a mail port open on this share of all live hosts is not a mail server, it is the local interceptor


def drop_interception(results: list) -> list:
    """`results` is one {port: (kind, banner, product, version)} per scanned address. Removes the mail ports that are the local antivirus's
    answer, not a host's: on a host that has such a banner on any mail port, and on every host when a mail port is open on >= 80 % of all
    the live hosts. A host left with no port is "not alive". Returns the cleaned list (same order)."""
    live = [r for r in results if r]
    everywhere = set()
    if len(live) >= EVERYWHERE_MIN_HOSTS:
        for p in MAIL_PORTS:
            if sum(1 for r in live if p in r) >= EVERYWHERE_SHARE * len(live):
                everywhere.add(p)
    out = []
    for r in results:
        if not r:
            out.append(r)
            continue
        fake = any(p in MAIL_PORTS and r[p][1] and _INTERCEPT_BANNER.search(str(r[p][1])) for p in r)
        out.append({p: v for p, v in r.items() if not ((fake and p in MAIL_PORTS) or p in everywhere)})
    return out


def _local_sources_ips(db) -> set:
    """Addresses that something other than a port scan vouches for: devices, Linux / Windows hosts, Dell servers."""
    from models.database import LinuxHost, WindowsHost, DellServer
    ips = {d.ip for d in db.execute(select(Device)).scalars().all()}
    ips |= {h.ip for h in db.execute(select(LinuxHost)).scalars().all()}
    ips |= {h.ip for h in db.execute(select(WindowsHost)).scalars().all()}
    ips |= {x.idrac_ip for x in db.execute(select(DellServer)).scalars().all() if getattr(x, "idrac_ip", None)}
    return ips


def cleanup_hosts(stale_days: int = 14) -> dict:
    """Removes what a scan range no longer justifies (database only, safe to run at any time):
      - hosts outside every active scan range that were not seen by a scan for `stale_days` (a range that was removed or narrowed used to
        leave all its hosts behind for ever: prune only looked at the addresses of the scan that was running);
      - phantom hosts: whose only open ports are mail ports with an antivirus banner, or - when 20+ hosts have exactly the same mail-only
        set - those hosts (the local interceptor, see drop_interception).
    Hosts that a device / Linux / Windows entry vouches for stay. Returns {"out_of_scope": n, "phantom": n, "ips": [...removed addresses]}."""
    import ipaddress
    cutoff = datetime.utcnow() - timedelta(days=stale_days)
    removed = {"out_of_scope": 0, "phantom": 0, "ips": []}
    with SessionLocal() as db:
        nets = []
        for r in db.execute(select(ScanRange).where(ScanRange.active == True)).scalars().all():  # noqa: E712
            try:
                nets.append(ipaddress.ip_network(r.cidr, strict=False))
            except ValueError:
                continue
        vouched = _local_sources_ips(db)
        hosts = db.execute(select(VulnHost)).scalars().all()
        ports_by_host: dict = {}
        banners_by_host: dict = {}
        for sv in db.execute(select(VulnService)).scalars().all():
            ports_by_host.setdefault(sv.host_id, set()).add(sv.port)
            if sv.banner_raw:
                banners_by_host.setdefault(sv.host_id, []).append(sv.banner_raw)
        mail_only = [h for h in hosts if ports_by_host.get(h.id) and ports_by_host[h.id] <= MAIL_PORTS]
        mail_wave = len(mail_only) >= EVERYWHERE_MIN_HOSTS
        doomed = []
        for h in hosts:
            if h.ip in vouched or h.device_id:
                continue
            try:
                addr = ipaddress.ip_address(h.ip)
            except ValueError:
                continue
            ports = ports_by_host.get(h.id, set())
            only_mail = bool(ports) and ports <= MAIL_PORTS
            fake_banner = any(_INTERCEPT_BANNER.search(b) for b in banners_by_host.get(h.id, []))
            if only_mail and (fake_banner or mail_wave):
                doomed.append((h, "phantom"))
            elif not any(addr in n for n in nets) and (h.last_scan_at is None or h.last_scan_at < cutoff):
                doomed.append((h, "out_of_scope"))
        for h, why in doomed:
            removed[why] += 1
            removed["ips"].append(h.ip)
        ids = [h.id for h, _ in doomed]
        for i in range(0, len(ids), 500):                 # in chunks: tens of thousands of stale hosts are possible
            chunk = ids[i:i + 500]
            db.execute(delete(VulnService).where(VulnService.host_id.in_(chunk)).execution_options(synchronize_session=False))
            db.execute(delete(VulnPackage).where(VulnPackage.host_id.in_(chunk)).execution_options(synchronize_session=False))
            db.execute(delete(VulnHost).where(VulnHost.id.in_(chunk)).execution_options(synchronize_session=False))
        db.commit()
    if removed["ips"]:
        print(f"[vuln_scan] cleanup: removed {removed['phantom']} phantom host(s) and {removed['out_of_scope']} host(s) outside the scan ranges")
    return removed


async def _prune_dead_hosts(candidate_ips: list, alive_ips: set) -> None:
    """Remove VulnHost (+ its VulnService rows) for any host that was part of
    this scan's target set but didn't answer this time. The report should
    only ever reflect devices currently active on the network — a host that
    went away shouldn't linger in the list from a previous scan."""
    dead_ips = [ip for ip in candidate_ips if ip not in alive_ips]
    if not dead_ips:
        return
    with SessionLocal() as db:
        dead_hosts = db.execute(select(VulnHost).where(VulnHost.ip.in_(dead_ips))).scalars().all()
        for h in dead_hosts:
            db.execute(delete(VulnService).where(VulnService.host_id == h.id))
            db.delete(h)
        db.commit()


async def _probe_host(ip: str, sem: asyncio.Semaphore, base_timeout: float = CONNECT_TIMEOUT) -> dict:
    """Returns {port: (service_name, banner, product, version)} for every
    open port found on this host.

    Retries the WHOLE port set once, at double the timeout, if NOTHING
    responded — same reasoning and same fix already applied to
    scanner.py's _is_alive() for Mikrotik device discovery: at
    SCAN_CONCURRENCY hosts probed at once, each checking every port in
    ALL_PORTS (dozens), a single 1s window with no second chance can miss
    a genuinely-reachable, definitely-SSH-enabled host to transient
    contention — confirmed on a real network where an expected Linux
    server with SSH open never appeared in VulnHost/VulnService (and so
    never became a linux_manage candidate) despite being verified
    reachable. This module has its own independent port-probing (not
    scanner.py's), so the earlier fix there never covered this path."""
    async with sem:
        open_ports = await asyncio.gather(*[
            scan_svc._tcp_open(ip, p, timeout=base_timeout) for p in ALL_PORTS
        ])
        if not any(open_ports):
            open_ports = await asyncio.gather(*[
                scan_svc._tcp_open(ip, p, timeout=base_timeout * 2) for p in ALL_PORTS
            ])
        found = {}
        for port, is_open in zip(ALL_PORTS, open_ports):
            if not is_open:
                continue
            if port in FLAG_ONLY_PORTS:
                found[port] = (FLAG_ONLY_PORTS[port], None, None, None)
                continue
            kind = BANNER_PORTS.get(port, "unknown")
            banner, product, version = await _grab_service(ip, port, kind)
            found[port] = (kind, banner, product, version)
        return found


def device_product(d) -> dict:
    """What a known device runs, for the CVE lookup: {"product", "confidence", "source", "reason"} - product None when it cannot be
    confirmed. A device marked mikrotik is RouterOS only when the evidence says so (services/vuln_match.routeros_identity): SwOS switches
    share MikroTik's SNMP enterprise number, and printers / embedded boxes have been seen with a "RouterOS" version that was theirs."""
    from services import vuln_match, oui
    if not d.ros_version:
        return {"product": None, "confidence": None, "source": None, "reason": "no version"}
    if d.vendor == "mikrotik":
        return vuln_match.routeros_identity(vendor=d.vendor, version=d.ros_version, model=d.model or d.board_name,
                                            name=d.identity or d.name, oui_vendor=oui.vendor(d.mac) if d.mac else None,
                                            has_api=bool(d.has_api) or getattr(d, "os_source", None) == "routeros_api", has_winbox=False)
    return {"product": f"{d.vendor} {d.model or ''}".strip(), "confidence": "likely", "source": "snmp", "reason": None}


def _device_version_pair(d) -> Optional[tuple]:
    """Known Mikrotik/Cisco devices already have an accurate, authenticated
    version (services/refresher.py's daily enrichment) — reuse it directly
    instead of re-probing. None when the product is not confirmed (device_product)."""
    ident = device_product(d)
    if not ident["product"]:
        return None
    return ident["product"], d.ros_version




async def _persist_services(alive_ips: list, results: list) -> dict:
    """Upsert VulnHost + VulnService rows for the given (ip, ports_found)
    pairs. Returns {ip: host_id}. A service no longer present on a re-scan
    (e.g. upgraded/replaced) overwrites the stale row in place, so a fixed
    vulnerability naturally stops matching in /api/vuln/findings without
    any separate "resolved" bookkeeping."""
    with SessionLocal() as db:
        device_by_ip = {d.ip: d.id for d in db.execute(select(Device)).scalars().all()}
        host_by_ip = {}
        for ip in alive_ips:
            host = db.execute(select(VulnHost).where(VulnHost.ip == ip)).scalar_one_or_none()
            if not host:
                host = VulnHost(ip=ip, device_id=device_by_ip.get(ip))
                db.add(host)
                db.flush()
            host.last_scan_at = datetime.utcnow()
            if not host.device_id and ip in device_by_ip:
                host.device_id = device_by_ip[ip]
            host_by_ip[ip] = host.id
        db.commit()

        for ip, ports_found in zip(alive_ips, results):
            host_id = host_by_ip.get(ip)
            if not host_id:
                continue
            for port, (kind, banner, product, version) in ports_found.items():
                svc_row = db.execute(
                    select(VulnService).where(VulnService.host_id == host_id, VulnService.port == port)
                ).scalar_one_or_none()
                if svc_row:
                    svc_row.service_name = kind
                    svc_row.banner_raw = banner
                    svc_row.product = product
                    svc_row.version = version
                    svc_row.last_seen = datetime.utcnow()
                else:
                    db.add(VulnService(
                        host_id=host_id, port=port, service_name=kind,
                        banner_raw=banner, product=product, version=version,
                    ))
        db.commit()
        return host_by_ip


async def _lookup_findings(version_pairs: dict) -> int:
    count = 0
    with SessionLocal() as db:
        for product, version in version_pairs:
            try:
                rows = await _get_findings_for(db, product, version)
                count += len(rows)
            except Exception as e:
                print(f"[vuln_scan] finding lookup error for {product} {version}: {e}")
    return count


def _emit(on_event: Optional[Callable], event: dict) -> None:
    if on_event is None:
        return
    try:
        on_event(event)
    except Exception as e:
        print(f"[vuln_scan] on_event callback error: {e}")


async def run_scan(on_event: Optional[Callable] = None, range_ids: Optional[list] = None, trigger: str = "manual") -> dict:
    """Full pass: known devices' tracked versions + live network banner-grab
    across all active ScanRange CIDRs, deduped CVE lookups, persisted results.

    on_event, if given, is called with progress dicts as the scan proceeds
    ({"type": "phase", "phase": ..., "total": ...} announcing a new stage,
    {"type": "progress", "phase": ..., "completed": ..., "total": ...,
    "ip": ...} per host within a stage) — added because this scan can take
    a long time with zero visible feedback otherwise (confirmed: clicking
    "Skanuj sieć teraz" and seeing nothing happen for minutes). Purely
    additive — every existing caller that doesn't pass on_event behaves
    exactly as before.

    range_ids, if given (even an empty list), restricts the scan to just
    the active ScanRange rows with those ids — used by _range_loop() below
    for a range with its own scan_day/scan_hour. None (the default) means
    every active range, exactly as before this parameter existed — no
    existing caller (the manual "Skanuj teraz" button, linux_manage/
    windows_manage's discovery hooks) changes behavior.

    trigger (3.94.14): "scheduled" (the weekly pass), "range" (a range's own schedule) or "manual" - kept with the last pass."""
    global _in_progress, _last_run, _last_duration_sec, _hosts_scanned, _findings_count

    if _in_progress:
        return {"skipped": "already in progress"}
    _in_progress = True
    start_time = datetime.utcnow()
    _last["running_trigger"] = trigger
    if trigger == "scheduled":
        _last["scheduled_started_at"] = start_time.isoformat()
        _last["scheduled_outcome"] = "running"
        _save_last(_last)
    outcome, error = "error", None

    try:
        # Refresh known Mikrotik/Cisco devices' identity/version BEFORE
        # reading them below — Device.ros_version is otherwise only ever
        # updated by services/refresher.py's own, independent daily cycle
        # (MIKROTIK_REFRESH_MIN, default once a day). A device added since
        # the last refresher run, or one whose refresh happened to fail
        # right before this scan, would silently contribute NOTHING to the
        # CVE check below — not "no known CVEs", just never checked at all.
        # This is the actual root cause behind "urządzenia sieciowe nie są
        # sprawdzane pod kątem podatności": the version data this whole
        # step depends on could be stale or missing at scan time. A full
        # refresh pass is the same authenticated cost refresher.py already
        # pays daily — doing it once more during the (weekly, or manually
        # triggered) vuln scan is negligible on top of that.
        _emit(on_event, {"type": "phase", "phase": "device_refresh"})
        try:
            from services import refresher
            await refresher.refresh_all_devices()
        except Exception as e:
            print(f"[vuln_scan] device refresh error: {e}")

        version_pairs: dict = {}  # (product, version) -> list of (ip, port, source)
        known_device_ips: frozenset = frozenset()
        with SessionLocal() as db:
            all_devices = db.execute(select(Device)).scalars().all()
            known_device_ips = frozenset(d.ip for d in all_devices)
            for d in all_devices:
                pair = _device_version_pair(d)
                if pair:
                    version_pairs.setdefault(pair, []).append((d.ip, None, "device"))

        with SessionLocal() as db:
            ranges_query = select(ScanRange).where(ScanRange.active == True)
            if range_ids is not None:
                ranges_query = ranges_query.where(ScanRange.id.in_(range_ids))
            ranges = db.execute(ranges_query).scalars().all()
            all_creds = db.execute(select(Credential)).scalars().all()
            existing_hosts = db.execute(select(VulnHost)).scalars().all()
            existing_cred_by_ip = {h.ip: h.credential_id for h in existing_hosts}
            existing_pkg_audit_by_ip = {h.ip: h.last_package_audit_at for h in existing_hosts}
        creds_by_id = {c.id: c for c in all_creds}

        import ipaddress
        all_ips_set: set = set()
        for r in ranges:
            try:
                net = ipaddress.ip_network(r.cidr, strict=False)
                all_ips_set.update(str(h) for h in net.hosts())
            except ValueError:
                continue
        all_ips = sorted(all_ips_set)

        _emit(on_event, {"type": "phase", "phase": "probing", "total": len(all_ips)})
        probe_completed = 0
        probe_lock = asyncio.Lock()

        async def _probe_one(ip):
            nonlocal probe_completed
            r = await _probe_host(ip, sem)
            async with probe_lock:
                probe_completed += 1
                _emit(on_event, {"type": "progress", "phase": "probing",
                                 "completed": probe_completed, "total": len(all_ips), "ip": ip})
            return r

        sem = asyncio.Semaphore(SCAN_CONCURRENCY)
        results = await asyncio.gather(*[_probe_one(ip) for ip in all_ips])

        # Second, low-concurrency recheck pass for hosts that came back with
        # zero open ports from the main burst — _probe_host()'s own in-place
        # retry (double the timeout, but still inside the SAME burst) isn't
        # enough for a host under sustained congestion for the whole scan's
        # duration, not just a brief blip. Confirmed on a real host (the
        # agent's own machine — uniquely burdened, since it has to handle
        # both outbound scan traffic AND inbound connections hairpinned
        # back to itself on the same network stack) that this module's own
        # probe found instantly in isolation but the real scan never did.
        dead_indices = [i for i, r in enumerate(results) if not r]
        if dead_indices:
            _emit(on_event, {"type": "phase", "phase": "rechecking", "total": len(dead_indices)})
            recheck_completed = 0
            recheck_lock = asyncio.Lock()

            async def _recheck_one(i):
                nonlocal recheck_completed
                r = await _probe_host(all_ips[i], recheck_sem, base_timeout=RECHECK_TIMEOUT)
                async with recheck_lock:
                    recheck_completed += 1
                    _emit(on_event, {"type": "progress", "phase": "rechecking",
                                     "completed": recheck_completed, "total": len(dead_indices),
                                     "ip": all_ips[i]})
                return r

            recheck_sem = asyncio.Semaphore(RECHECK_CONCURRENCY)
            recheck_results = await asyncio.gather(*[_recheck_one(i) for i in dead_indices])
            for i, r in zip(dead_indices, recheck_results):
                if r:
                    results[i] = r

        results = drop_interception(results)
        n_alive = sum(1 for r in results if r)
        _emit(on_event, {"type": "phase", "phase": "credentials", "total": n_alive})
        cred_completed = 0
        alive_ips, alive_results = [], []
        auth_by_ip: dict = {}  # ip -> auth_info dict from _auth_augment
        for ip, ports_found in zip(all_ips, results):
            if not ports_found:
                continue
            alive_ips.append(ip)
            alive_results.append(ports_found)
            for port, (kind, banner, product, version) in ports_found.items():
                if product and version:
                    version_pairs.setdefault((product, version), []).append((ip, port, "banner"))
            auth_info = await _auth_augment(ip, ports_found, version_pairs,
                                            existing_cred_by_ip.get(ip), all_creds, known_device_ips)
            if auth_info:
                auth_by_ip[ip] = auth_info
            cred_completed += 1
            _emit(on_event, {"type": "progress", "phase": "credentials",
                             "completed": cred_completed, "total": n_alive, "ip": ip})

        _emit(on_event, {"type": "phase", "phase": "persisting"})
        host_ids = await _persist_services(alive_ips, alive_results)
        await _apply_credentials({ip: info["cred_id"] for ip, info in auth_by_ip.items()})
        await _prune_dead_hosts(all_ips, set(alive_ips))
        try:
            cleanup_hosts()
        except Exception as e:
            print(f"[vuln_scan] cleanup error: {e}")

        # Deeper, opt-in full package/software audit — only for hosts where
        # a credential just worked, gated per-host by PACKAGE_AUDIT_DAYS
        # inside _package_audit itself (see that function's docstring).
        _emit(on_event, {"type": "phase", "phase": "package_audit", "total": len(auth_by_ip)})
        pkg_completed = 0
        for ip, auth_info in auth_by_ip.items():
            host_id = host_ids.get(ip)
            cred = creds_by_id.get(auth_info["cred_id"])
            pkg_completed += 1
            _emit(on_event, {"type": "progress", "phase": "package_audit",
                             "completed": pkg_completed, "total": len(auth_by_ip), "ip": ip})
            if not (host_id and cred):
                continue
            try:
                await _package_audit(ip, cred, auth_info, host_id, existing_pkg_audit_by_ip.get(ip))
            except Exception as e:
                print(f"[vuln_scan] package audit error for {ip}: {e}")

        _emit(on_event, {"type": "phase", "phase": "findings"})
        findings_count = await _lookup_findings(version_pairs)

        _emit(on_event, {"type": "phase", "phase": "linux_discovery"})
        try:
            from services import linux_manage
            await linux_manage.discover_linux_hosts(on_event=on_event)
        except Exception as e:
            print(f"[vuln_scan] linux host discovery error: {e}")

        _emit(on_event, {"type": "phase", "phase": "windows_discovery"})
        try:
            from services import windows_manage
            await windows_manage.discover_windows_hosts(on_event=on_event)
        except Exception as e:
            print(f"[vuln_scan] windows host discovery error: {e}")

        _emit(on_event, {"type": "phase", "phase": "dell_discovery"})
        try:
            from services import dell_monitor
            await dell_monitor.discover_servers(on_event=on_event)
        except Exception as e:
            print(f"[vuln_scan] dell server discovery error: {e}")

        _hosts_scanned = len(alive_ips)
        _findings_count = findings_count
        outcome = "ok"
        _emit(on_event, {"type": "done", "hosts_scanned": len(alive_ips),
                         "unique_versions": len(version_pairs), "findings_count": findings_count})
        return {"hosts_scanned": len(alive_ips), "unique_versions": len(version_pairs),
                "findings_count": findings_count}
    except asyncio.CancelledError:
        outcome = "cancelled"
        raise
    except Exception as e:
        error = f"{type(e).__name__}: {e}"[:200]
        raise
    finally:
        _last_run = datetime.utcnow()
        _last_duration_sec = (_last_run - start_time).total_seconds()
        _in_progress = False
        _last.pop("running_trigger", None)
        _last.update({"started_at": start_time.isoformat(), "finished_at": _last_run.isoformat(),
                      "duration_sec": round(_last_duration_sec, 1), "trigger": trigger, "outcome": outcome, "error": error,
                      "hosts_scanned": _hosts_scanned if outcome == "ok" else None,
                      "findings_count": _findings_count if outcome == "ok" else None})
        if trigger == "scheduled":
            _last["scheduled_outcome"] = outcome
        _save_last(_last)


async def scan_one_host(ip: str) -> dict:
    """Targeted re-check of a single host — e.g. to confirm a patch actually
    took effect, without waiting for (or re-running) the whole weekly network
    scan. Reuses the exact same probe/persist/lookup pipeline as run_scan()."""
    sem = asyncio.Semaphore(1)
    ports_found = await _probe_host(ip, sem)

    version_pairs: dict = {}
    with SessionLocal() as db:
        device = db.execute(select(Device).where(Device.ip == ip)).scalar_one_or_none()
        if device:
            pair = _device_version_pair(device)
            if pair:
                version_pairs.setdefault(pair, []).append((ip, None, "device"))
        all_creds = db.execute(select(Credential)).scalars().all()
        existing_host = db.execute(select(VulnHost).where(VulnHost.ip == ip)).scalar_one_or_none()
        remembered_cred_id = existing_host.credential_id if existing_host else None
        last_pkg_audit_at = existing_host.last_package_audit_at if existing_host else None

    for port, (kind, banner, product, version) in ports_found.items():
        if product and version:
            version_pairs.setdefault((product, version), []).append((ip, port, "banner"))

    known_device_ips = frozenset([ip]) if device else frozenset()
    if ports_found:
        auth_info = await _auth_augment(ip, ports_found, version_pairs, remembered_cred_id, all_creds, known_device_ips)
        host_ids = await _persist_services([ip], [ports_found])
        if auth_info:
            await _apply_credentials({ip: auth_info["cred_id"]})
            host_id = host_ids.get(ip)
            cred = next((c for c in all_creds if c.id == auth_info["cred_id"]), None)
            if host_id and cred:
                try:
                    await _package_audit(ip, cred, auth_info, host_id, last_pkg_audit_at)
                except Exception as e:
                    print(f"[vuln_scan] package audit error for {ip}: {e}")
    else:
        await _prune_dead_hosts([ip], set())

    findings_count = await _lookup_findings(version_pairs)
    return {"ip": ip, "alive": bool(ports_found), "unique_versions": len(version_pairs),
            "findings_count": findings_count}
