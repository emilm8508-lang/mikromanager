"""
Windows server patch management — WinRM into hosts discovered by services/
vuln_scan.py's network scan (open port 5985/5986) and check/install Windows
Update with ONE shared credential (Credential model, same one used
everywhere else), never per-host credential guessing. Direct analog of
services/linux_manage.py — same "one credential for all", same opt-in
managed=False-until-reviewed gate, same in-memory _jobs status pattern.

Discovery reuses vuln_scan.py's existing weekly network pass (any host
with an open WinRM port, read from VulnHost/VulnService) rather than
scanning the network a second time.

Checking for updates is a pure read (Windows Update Agent COM API's
Search()) — safe, no gate needed beyond the login this whole UI already
sits behind. INSTALLING updates is a different story: calling
UpdateInstaller.Install() directly inside a plain WinRM (NTLM) session
fails with "Access is denied" (0x80070005) — the well-documented
double-hop problem (a remote WinRM session doesn't carry the fully
impersonated token the installer requires). The same workaround
PSWindowsUpdate's remote mode uses (Invoke-WUJob): write a script to the
target, register + immediately run a Scheduled Task as SYSTEM (a LOCAL
execution context on that host, so double-hop doesn't apply), poll for
its result file, then clean the task and script up. This is the least
verified part of this module — see _manage_enabled() below.

MIKROTIK_WINDOWS_MANAGE_ENABLED defaults to "0" (OFF), unlike Linux's
default-on MIKROTIK_LINUX_MANAGE_ENABLED — the scheduled-task-as-SYSTEM
mechanism above is a materially bigger step than toggling apt behind
sudo, and hasn't been validated against a real Windows Server + WinRM
target yet. Checked here (blocks the local tab's check/upgrade/restart
actions too, not discovery/read-only Search) AND separately in
services/uplink.py's command handler. The per-host managed=True opt-in
is still the gate that matters day to day, exactly as documented in
linux_manage.py.

The toggle itself is no longer JUST that env var: WindowsManageSettings.
manage_enabled (DB) overrides it when set, so the operator can flip this
from the agent's own UI — or remotely from Central — instead of having
to SSH/RDP into each agent's OS to edit its environment and restart the
service. See _manage_enabled() below.
"""
import asyncio
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional
from sqlalchemy import select, func

from models.database import SessionLocal, Credential, VulnHost, VulnService, WindowsHost, WindowsHostService, WindowsHostDisk, WindowsManageSettings, HostGroup
from services.crypto import decrypt
from services import vuln_scan as vs
from services import activity

_MANAGE_ENABLED_ENV_DEFAULT = os.environ.get("MIKROTIK_WINDOWS_MANAGE_ENABLED", "0").strip().lower() not in ("0", "false", "no")


def _manage_enabled() -> bool:
    """Effective enabled/disabled state: WindowsManageSettings.manage_enabled
    (DB, settable from this agent's UI or via Central) if explicitly set,
    else the MIKROTIK_WINDOWS_MANAGE_ENABLED env var it replaces day to day
    (kept as the fallback so an untouched deployment behaves exactly as
    before this setting existed)."""
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if row is not None and row.manage_enabled is not None:
            return row.manage_enabled
    return _MANAGE_ENABLED_ENV_DEFAULT

CHECK_TIMEOUT_SEC = int(os.environ.get("MIKROTIK_WINDOWS_CHECK_TIMEOUT_SEC", "120"))
UPGRADE_TIMEOUT_SEC = int(os.environ.get("MIKROTIK_WINDOWS_UPGRADE_TIMEOUT_SEC", "3600"))
MAX_TITLES = 200
MAX_SCRIPT_BYTES = 64_000
MAX_STAGGER_SEC = 1800     # longest wait between two hosts of a group restart

_jobs: dict = {}   # host_id -> job status dict
_upgrade_semaphore = asyncio.Semaphore(int(os.environ.get("MIKROTIK_WINDOWS_UPGRADE_CONCURRENCY", "2")))

_ACTIVE_STATUSES = ("starting", "checking", "updating", "upgrading", "restarting", "running_script")

_HOSTNAME_RE = re.compile(r"^Host Name:\s*(.+)$", re.MULTILINE)
_OS_NAME_RE = re.compile(r"^OS Name:\s*(.+)$", re.MULTILINE)
_OS_VERSION_RE = re.compile(r"^OS Version:\s*(.+)$", re.MULTILINE)
_DOMAIN_RE = re.compile(r"^Domain:\s*(.+)$", re.MULTILINE)
# Free — already in the same `systeminfo` output _identify_host_sync
# already fetches for hostname/os_name, just never parsed before. On a
# Hyper-V guest this line reads "System Model:    Virtual Machine" —
# confirmed live (a real Windows host under Hyper-V, this project's only
# hypervisor per the user) — the signal services/dell_monitor.py's
# discover_local_servers() needs to stop wasting a WinRM+iSM/RACADM
# round trip (and a confusing "not found" note) on a VM that can never
# have its own physical iDRAC.
_SYSTEM_MODEL_RE = re.compile(r"^System Model:\s*(.+)$", re.MULTILINE)


def is_virtual_model(system_model: Optional[str]) -> bool:
    return bool(system_model) and "virtual" in system_model.lower()

# Default "normal" ports for a workstation — RPC endpoint mapper, NetBIOS,
# SMB, RDP, and our own WinRM management ports. Anything else found open
# (via the existing weekly vuln-scan port data) is flagged as unexpected.
DEFAULT_WORKSTATION_PORTS = [135, 139, 445, 3389, 5985, 5986]


def _detect_host_type(os_name: Optional[str]) -> str:
    """"server" if the systeminfo OS Name line mentions it (e.g. "Microsoft
    Windows Server 2019 Standard"), else "workstation" — a starting guess,
    always overridable via set_host_type()."""
    if os_name and "server" in os_name.lower():
        return "server"
    return "workstation"


def get_job_status(host_id: int) -> dict:
    return _jobs.get(host_id, {"status": "no_job"})


# ── Settings (the one shared credential) ────────────────────────────────

def get_settings() -> dict:
    enabled = _manage_enabled()
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if not row or not row.credential_id:
            return {"credential_id": None, "credential_name": None, "enabled": enabled}
        cred = db.get(Credential, row.credential_id)
        return {"credential_id": row.credential_id, "credential_name": cred.name if cred else None,
                "enabled": enabled}


def set_settings(credential_id: Optional[int], manage_enabled: Optional[bool] = None) -> dict:
    """manage_enabled: None means "leave the toggle as it is" (distinct
    from False, which explicitly turns it off) — the settings form only
    ever sends a credential change most of the time, and that shouldn't
    silently reset the enabled toggle back to the env var fallback."""
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if not row:
            row = WindowsManageSettings(id=1)
            db.add(row)
        row.credential_id = credential_id
        if manage_enabled is not None:
            row.manage_enabled = manage_enabled
        row.updated_at = datetime.utcnow()
        db.commit()
    return get_settings()


def _shared_credential() -> Optional[tuple]:
    """Returns (username, password, domain) for the configured shared credential, or None."""
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if not row or not row.credential_id:
            return None
        cred = db.get(Credential, row.credential_id)
        if not cred:
            return None
        try:
            password = decrypt(cred.password_enc)
        except Exception:
            return None
        return cred.username, password, cred.domain


def _credential_for_host(host: WindowsHost) -> Optional[tuple]:
    """(username, password, domain) for THIS specific host — its own
    assigned credential (WindowsHost.credential_id) if set, else the
    shared one. Confirmed necessary live: a real environment can have
    BOTH domain-joined and workgroup-only Windows hosts, which need
    genuinely different accounts (a domain credential doesn't apply to a
    workgroup machine and vice versa) — a single shared credential can
    only ever work for one of the two groups. Mirrors DellServer's own
    per-server credential_id exactly, same reasoning."""
    if host.credential_id:
        with SessionLocal() as db:
            cred = db.get(Credential, host.credential_id)
            if cred:
                try:
                    return cred.username, decrypt(cred.password_enc), cred.domain
                except Exception:
                    pass
    return _shared_credential()


# ── Discovery ────────────────────────────────────────────────────────────

def _identify_host_sync(ip: str, port: int, username: str, password: str, domain: Optional[str]) -> dict:
    """Blocking — run via loop.run_in_executor. Read-only WinRM probe:
    hostname + OS identity via `systeminfo`. Deliberately separate from
    vuln_scan.py's _winrm_identity_sync (which only parses OS Name/OS
    Version, discards Host Name) — same reasoning as linux_manage.py's
    own _identify_host_sync being separate from vuln_scan's SSH identity
    check. Always returns a dict with an "error" key (None on success)."""
    import winrm
    user = vs._ntlm_user(username, domain)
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
        result = session.run_cmd("systeminfo")
        if result.status_code != 0:
            return {"output": "", "error": f"systeminfo exited {result.status_code}"}
        return {"output": result.std_out.decode("utf-8", errors="ignore"), "error": None}
    except Exception as e:
        return {"output": "", "error": f"{type(e).__name__}: {e}"}
    finally:
        if session is not None:
            vs._close_winrm(session)


async def _identify_host(ip: str, port: int, username: str, password: str, domain: Optional[str]) -> dict:
    loop = asyncio.get_event_loop()
    result = await loop.run_in_executor(vs._EXECUTOR, _identify_host_sync, ip, port, username, password, domain)
    if result["error"]:
        return {"hostname": None, "os_name": None, "os_version": None, "domain": None,
                "system_model": None, "error": result["error"]}
    output = result["output"]
    host_m = _HOSTNAME_RE.search(output)
    name_m = _OS_NAME_RE.search(output)
    ver_m = _OS_VERSION_RE.search(output)
    dom_m = _DOMAIN_RE.search(output)
    model_m = _SYSTEM_MODEL_RE.search(output)
    if not name_m:
        return {"hostname": None, "os_name": None, "os_version": None, "domain": None,
                "system_model": None,
                "error": "WinRM login succeeded but systeminfo output didn't look like Windows "
                         "(unexpected locale/format, or not actually Windows)"}
    return {
        "hostname": host_m.group(1).strip() if host_m else None,
        "os_name": name_m.group(1).strip(),
        "os_version": ver_m.group(1).strip() if ver_m else None,
        "domain": dom_m.group(1).strip() if dom_m else None,
        "system_model": model_m.group(1).strip() if model_m else None,
        "error": None,
    }


async def discover_windows_hosts(on_event: Optional[Callable] = None) -> dict:
    """Read hosts with an open WinRM port from the vuln scanner's own
    tables (no independent port scan — reuses services/vuln_scan.py's
    weekly pass, vs.WINRM_PORTS = {5985, 5986}), identify any not yet
    known using ONLY the shared credential. New hosts are inserted with
    managed=False (pending) — never auto-enabled. Direct mirror of
    linux_manage.discover_linux_hosts().

    Deliberately NOT gated on _manage_enabled() — that flag exists to gate
    the install/restart/run-script *mutating* actions (see their own
    checks below), never plain visibility. Blocking discovery here too
    used to mean a default-off install capability silently hid Windows
    hosts, watched services and update counts from the UI entirely,
    contradicting this module's own docstring. Credentials are still
    required (nothing to identify hosts with otherwise)."""
    cred = _shared_credential()
    if not cred:
        return {"skipped": "no shared credential configured"}
    username, password, domain = cred

    with SessionLocal() as db:
        rows = list(db.execute(
            select(VulnHost.ip, VulnService.port)
            .join(VulnService, VulnService.host_id == VulnHost.id)
            .where(VulnService.port.in_((5985, 5986)))
        ).all())
        # Prefer 5986 (TLS) over 5985 when a host has both.
        port_by_ip: dict = {}
        for ip, port in rows:
            if ip not in port_by_ip or port == 5986:
                port_by_ip[ip] = port
        known_ips = {ip for ip in db.execute(select(WindowsHost.ip)).scalars().all()}

    now = datetime.utcnow()

    if port_by_ip:
        # a host that got another address is one entry, not two: fold the pairs that already exist
        from services import host_identity
        if host_identity.merge_duplicates("windows", set(port_by_ip)):
            with SessionLocal() as db:
                known_ips = {ip for ip in db.execute(select(WindowsHost.ip)).scalars().all()}
        with SessionLocal() as db:
            existing = db.execute(
                select(WindowsHost).where(WindowsHost.ip.in_(list(port_by_ip.keys())))
            ).scalars().all()
            for h in existing:
                h.last_seen_at = now
            db.commit()

    # One-time backfill for hosts discovered before system_model was
    # tracked — same shared credential + systeminfo call already used to
    # identify new hosts, just for the ones missing this one field. Once
    # populated it never needs to run again for that host.
    with SessionLocal() as db:
        missing_model = db.execute(
            select(WindowsHost.id, WindowsHost.ip, WindowsHost.winrm_port)
            .where(WindowsHost.system_model.is_(None))
        ).all()
    for host_id, ip, port in missing_model:
        info = await _identify_host(ip, port or 5985, username, password, domain)
        if info.get("system_model"):
            with SessionLocal() as db:
                host = db.get(WindowsHost, host_id)
                if host:
                    host.system_model = info["system_model"]
                    db.commit()

    new_ips = [ip for ip in port_by_ip if ip not in known_ips]
    vs._emit(on_event, {"type": "phase", "phase": "windows_identify", "total": len(new_ips)})
    discovered = 0
    for idx, ip in enumerate(new_ips, 1):
        port = port_by_ip[ip]
        info = await _identify_host(ip, port, username, password, domain)
        vs._emit(on_event, {"type": "progress", "phase": "windows_identify",
                            "completed": idx, "total": len(new_ips), "ip": ip,
                            "detail": info.get("error")})
        if info.get("error"):
            print(f"[windows_manage] identify skipped {ip}: {info['error']}")
            continue
        from services import host_identity
        if host_identity.adopt_moved(WindowsHost, info["hostname"], ip, set(port_by_ip), winrm_port=port, os_name=info["os_name"],
                                      os_version=info["os_version"], domain=info.get("domain"), system_model=info.get("system_model")):
            discovered += 1                                  # known by its name: the entry just got the new address
            continue
        with SessionLocal() as db:
            if db.execute(select(WindowsHost).where(WindowsHost.ip == ip)).scalar_one_or_none():
                continue  # discovered concurrently, skip
            db.add(WindowsHost(
                ip=ip, hostname=info["hostname"], os_name=info["os_name"],
                os_version=info["os_version"], winrm_port=port, managed=False, source="auto",
                domain=info.get("domain"), host_type=_detect_host_type(info["os_name"]),
                system_model=info.get("system_model"),
                first_seen_at=now, last_seen_at=now,
            ))
            db.commit()
        discovered += 1

    checked = await refresh_managed_hosts_updates(on_event, shared_cred=(username, password, domain))

    return {"candidates": len(port_by_ip), "discovered": discovered, "refreshed": checked}


async def refresh_managed_hosts_updates(on_event: Optional[Callable] = None,
                                         shared_cred: Optional[tuple] = None) -> int:
    """Refresh pending-update counts (+ compliance, + watched services) for
    already-managed hosts — best-effort per host, one host's WinRM failure
    never aborts the rest of the pass. Uses EACH host's own credential (its
    assigned override, if any, else the shared one).

    Extracted out of discover_windows_hosts() so it can ALSO run on
    resource_monitor.py's tighter MIKROTIK_RESOURCE_CHECK_MIN cadence
    (default 30 min) instead of only at vuln_scan's weekly pass — that
    weekly-only cadence is exactly why a host's Central badge could show a
    stale, too-low pending-update count days after new updates appeared on
    the real host."""
    if shared_cred is None:
        shared_cred = _shared_credential()
        if not shared_cred:
            return 0
    username, password, domain = shared_cred

    with SessionLocal() as db:
        managed_snapshot = db.execute(select(WindowsHost).where(WindowsHost.managed == True)).scalars().all()  # noqa: E712

    checked = 0
    vs._emit(on_event, {"type": "phase", "phase": "windows_refresh", "total": len(managed_snapshot)})
    for idx, host in enumerate(managed_snapshot, 1):
        host_id, ip, port, last_compliance_at = host.id, host.ip, host.winrm_port, host.last_compliance_check_at
        vs._emit(on_event, {"type": "progress", "phase": "windows_refresh",
                            "completed": idx, "total": len(managed_snapshot), "ip": ip})
        if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
            continue
        h_username, h_password, h_domain = _credential_for_host(host) or (username, password, domain)
        try:
            result = await _run_check(ip, port, h_username, h_password, h_domain)
            if result["ok"]:
                _persist_check_result(host_id, ok=True, count=result["count"], titles=result["titles"])
                checked += 1
            else:
                _persist_check_result(host_id, ok=False, error=result["error"])
        except Exception as e:
            print(f"[windows_manage] update refresh error for {ip}: {e}")

        # Compliance hardening checks — own TTL (see
        # linux_manage.refresh_managed_hosts_updates()'s identical block).
        from services import compliance
        if not last_compliance_at or (datetime.utcnow() - last_compliance_at).days >= compliance.COMPLIANCE_CHECK_DAYS:
            try:
                await compliance.run_windows_checks(host_id)
            except Exception as e:
                print(f"[windows_manage] compliance check error for {ip}: {e}")

        # Watched-services status — same per-pass cadence as the update
        # count above, only runs a query when the host actually has any
        # services configured (list_host_services/add_host_service).
        try:
            await check_host_services(host_id)
        except Exception as e:
            print(f"[windows_manage] services check error for {ip}: {e}")

    return checked


async def full_network_scan_and_discover(on_event: Optional[Callable] = None) -> dict:
    """Manual "Skanuj sieć teraz" entry point — mirrors
    linux_manage.full_network_scan_and_discover(): runs a real
    vuln_scan.run_scan() pass first (safe anytime, no-ops if a scan is
    already running) so a host that only just started listening on WinRM
    is found immediately, then discovers/refreshes from freshly updated
    port data."""
    try:
        await vs.run_scan(on_event=on_event)
    except Exception as e:
        print(f"[windows_manage] full network scan error: {e}")
    return await discover_windows_hosts(on_event=on_event)


# ── WinRM check / install / restart ─────────────────────────────────────

_CHECK_SCRIPT = r"""
$ErrorActionPreference = "Stop"
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$updates = @()
foreach ($u in $result.Updates) {
    # the CVEs an update fixes (IUpdate2) and Microsoft's severity of it: what turns "N updates pending" into "these CVEs are not fixed here"
    $cves = @(); try { $cves = @($u.CveIDs) } catch { }
    $sev = $null; try { $sev = $u.MsrcSeverity } catch { }
    $updates += [PSCustomObject]@{ Title = $u.Title; KB = ($u.KBArticleIDs -join ','); Cves = ($cves -join ','); Sev = $sev }
}
$updates | ConvertTo-Json -Compress
"""


def _check_updates_sync(ip: str, port: int, username: str, password: str, domain: Optional[str]) -> dict:
    """Blocking — run via loop.run_in_executor. Pure read: Search() only,
    never Download()/Install() — no double-hop issue, works over a plain
    WinRM session same as _identify_host_sync above."""
    import winrm
    user = vs._ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = winrm.Session(
        f"{scheme}://{ip}:{port}/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=CHECK_TIMEOUT_SEC + 5, operation_timeout_sec=CHECK_TIMEOUT_SEC,
    )
    try:
        result = vs._run_ps_safe(session, _CHECK_SCRIPT)
        if result.status_code != 0:
            return {"ok": False, "error": result.std_err.decode("utf-8", errors="ignore")[-2000:]}
        raw = result.std_out.decode("utf-8", errors="ignore").strip()
        if not raw:
            return {"ok": True, "count": 0, "titles": []}
        try:
            parsed = json.loads(raw)
        except Exception as e:
            return {"ok": False, "error": f"couldn't parse update list: {e}"}
        if isinstance(parsed, dict):
            parsed = [parsed]
        titles = [f"{u.get('Title', '?')}" + (f" (KB{u['KB']})" if u.get("KB") else "") for u in parsed]
        from services import windows_updates
        return {"ok": True, "count": len(titles), "titles": titles[:MAX_TITLES], "updates": windows_updates.parse(parsed)}
    finally:
        vs._close_winrm(session)


async def _run_check(ip: str, port: int, username: str, password: str, domain: Optional[str]) -> dict:
    loop = asyncio.get_event_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _check_updates_sync, ip, port, username, password, domain),
            timeout=CHECK_TIMEOUT_SEC + 15,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return {"ok": False, "error": "timeout"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _persist_check_result(host_id: int, ok: bool, count: Optional[int] = None,
                           titles: Optional[list] = None, error: Optional[str] = None, updates: Optional[list] = None) -> None:
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return
        host.last_check_at = datetime.utcnow()
        host.last_status = "ok" if ok else "error"
        host.last_error = error
        if ok:
            host.upgradable_count = count
            host.upgradable_titles = json.dumps(titles or [])
        db.commit()
    if ok and updates is not None:
        from services import windows_updates
        windows_updates.sync(host_id, updates)            # the CVEs of the missing security updates become findings
        windows_updates.start_enrich()                    # their real CVSS scores come from NVD in the background


# Scheduled-task-as-SYSTEM install script — see module docstring for why
# this indirection exists (double-hop). {job_id} is substituted per run so
# concurrent jobs on the same host (shouldn't normally happen, but the
# semaphore caps at 2 across ALL hosts, not per host) never collide.
# It reports what happened, not only the final code: seen live, "install ResultCode=None / 4 / 5" with nothing more said which update
# failed or why. Stage = where it stopped (reboot_pending, busy, search, nothing, download_failed, install, done); for every update that
# did not download or install its KB, title and HRESULT; an exception's message and HRESULT. Before installing it checks whether the host
# is waiting for a restart (the usual cause of 4 / 5) and whether Windows is installing something itself right now.
_INSTALL_TASK_SCRIPT = r"""
$out = [ordered]@{{ Stage = "start"; Failures = @() }}
function Kb($u) {{ ($u.KBArticleIDs | ForEach-Object {{ "KB$_" }}) -join "," }}
function Hex($n) {{ '0x{{0:X8}}' -f $n }}
try {{
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    try {{ $pending = $pending -or (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired }} catch {{ }}
    if ($pending) {{
        $out.Stage = "reboot_pending"
        # since when: the first update installed after the last boot (WindowsUpdateClient event 19) - 3.66
        try {{
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            $ev = Get-WinEvent -FilterHashtable @{{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19; StartTime = $boot }} -MaxEvents 200 -ErrorAction Stop | Sort-Object TimeCreated | Select-Object -First 1
            if ($ev) {{ $out.PendingSince = $ev.TimeCreated.ToUniversalTime().ToString('o') }}
        }} catch {{ }}
        return
    }}
    $session = New-Object -ComObject Microsoft.Update.Session
    $installer = $session.CreateUpdateInstaller()
    if ($installer.IsBusy) {{ $out.Stage = "busy"; return }}
    $out.Stage = "search"
    $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $out.Found = $result.Updates.Count
    if ($result.Updates.Count -eq 0) {{ $out.Stage = "nothing"; return }}
    $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $result.Updates) {{ if (!$u.EulaAccepted) {{ $u.AcceptEula() }}; $toDownload.Add($u) | Out-Null }}
    $out.Stage = "download"
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $toDownload
    $dl = $downloader.Download()
    $out.DownloadCode = $dl.ResultCode
    for ($i = 0; $i -lt $toDownload.Count; $i++) {{
        $r = $dl.GetUpdateResult($i)
        if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) {{ $out.Failures += [ordered]@{{ Step = "download"; Kb = (Kb $toDownload.Item($i)); Title = $toDownload.Item($i).Title; Code = $r.ResultCode; HResult = (Hex $r.HResult) }} }}
    }}
    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $result.Updates) {{ if ($u.IsDownloaded) {{ $toInstall.Add($u) | Out-Null }} }}
    $out.Count = $toInstall.Count
    if ($toInstall.Count -eq 0) {{ $out.Stage = "download_failed"; return }}
    if ($installer.IsBusy) {{ $out.Stage = "busy"; return }}
    $out.Stage = "install"
    $installer.Updates = $toInstall
    $ir = $installer.Install()
    $out.ResultCode = $ir.ResultCode
    $out.RebootRequired = $ir.RebootRequired
    for ($i = 0; $i -lt $toInstall.Count; $i++) {{
        $r = $ir.GetUpdateResult($i)
        if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) {{ $out.Failures += [ordered]@{{ Step = "install"; Kb = (Kb $toInstall.Item($i)); Title = $toInstall.Item($i).Title; Code = $r.ResultCode; HResult = (Hex $r.HResult) }} }}
    }}
    $out.Stage = "done"
}} catch {{
    $out.Error = $_.Exception.Message
    $out.HResult = Hex $_.Exception.HResult
}} finally {{
    [PSCustomObject]$out | ConvertTo-Json -Compress -Depth 4 | Set-Content -Path "C:\Windows\Temp\mm_winupdate_{job_id}_result.json"
}}
"""

# The Windows Update error codes seen most, in words (the rest are shown as the hex code).
WU_ERRORS = {
    "0x80070070": "not enough disk space", "0x80240024": "no updates to install", "0x80240016": "another installation is in progress",
    "0x8024001E": "the Windows Update service is shutting down (restart in progress)", "0x80240022": "every update in the batch failed",
    "0x8024402C": "cannot reach the update server (proxy / name resolution)", "0x80072EE2": "the update server did not answer in time",
    "0x80072EFD": "cannot connect to the update server", "0x80072F8F": "TLS / clock problem talking to the update server",
    "0x8024401C": "the WSUS server did not answer in time", "0x80244019": "the update was not found on the server (WSUS)",
    "0x800F0922": "a servicing / boot partition problem (often too little space on the system reserved partition)",
    "0x800F081F": "the component store is damaged (DISM /Online /Cleanup-Image /RestoreHealth)", "0x80073712": "the component store is damaged (DISM /RestoreHealth)",
    "0x8024200B": "the update handler failed (often a pending restart)", "0x80070005": "access denied", "0x8007000D": "the update file is damaged (clear SoftwareDistribution)",
    "0x80246007": "the update was not downloaded", "0x80240017": "the update is not applicable to this system",
}
_CODE_WORDS = {2: "succeeded", 3: "succeeded with errors", 4: "failed", 5: "aborted"}


def pending_since_utc(value) -> Optional[datetime]:
    """The install task's PendingSince (ISO, with its offset) as naive UTC; None when missing or not a time."""
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t


def describe_install_result(parsed: dict) -> dict:
    """The JSON the install task wrote -> {"ok", "result_code", "reboot_required", "count", "error"} with an error a person can act on."""
    stage = parsed.get("Stage")
    code = parsed.get("ResultCode")
    fails = parsed.get("Failures") or []
    if isinstance(fails, dict):                                     # ConvertTo-Json writes a one-item array as the object itself
        fails = [fails]

    def explain(f: dict) -> str:
        hx = str(f.get("HResult") or "")
        words = WU_ERRORS.get(hx.upper().replace("0X", "0x"))
        return f"{f.get('Kb') or (f.get('Title') or '?')[:60]}: {hx}" + (f" ({words})" if words else "")

    base = {"result_code": code, "reboot_required": bool(parsed.get("RebootRequired")), "count": parsed.get("Count"),
            "pending_since": parsed.get("PendingSince")}
    if parsed.get("Error"):
        hx = str(parsed.get("HResult") or "")
        words = WU_ERRORS.get(hx.upper().replace("0X", "0x"))
        return {**base, "ok": False, "error": f"Windows Update error {hx}{f' ({words})' if words else ''} at the {stage or '?'} step: {str(parsed['Error'])[:200]}"}
    if stage == "reboot_pending":
        return {**base, "ok": False, "reboot_required": True, "error": "the host is waiting for a restart after earlier updates - restart it, then install again"}
    if stage == "busy":
        return {**base, "ok": False, "error": "Windows is installing updates itself right now (automatic updates or another tool) - try again later"}
    if stage == "nothing":
        return {**base, "ok": True, "count": 0, "error": None}
    if stage == "download_failed":
        detail = "; ".join(explain(f) for f in fails[:5]) or f"download result code {parsed.get('DownloadCode')}"
        return {**base, "ok": False, "error": f"none of the {parsed.get('Found')} updates could be downloaded: {detail}"}
    if stage is None and "ResultCode" in parsed:                    # a result file of an agent before this change
        ok = code in (2, 3)
        return {**base, "ok": ok, "error": None if ok else f"install ResultCode={code}"}
    if code in (2, 3):
        return {**base, "ok": True, "error": None}
    detail = "; ".join(explain(f) for f in fails[:5])
    what = _CODE_WORDS.get(code, str(code))
    return {**base, "ok": False, "error": f"install {what} (ResultCode={code})" + (f": {detail}" if detail else f" at the {stage or '?'} step")}


def _install_updates_sync(ip: str, port: int, username: str, password: str, domain: Optional[str],
                          job_id: str, timeout_sec: int) -> dict:
    """Blocking — run via loop.run_in_executor. Writes the install script
    to the target, registers + runs it as a Scheduled Task running as
    SYSTEM (sidesteps the WinRM double-hop restriction on
    UpdateInstaller.Install() — see module docstring), polls until the
    task finishes, reads the JSON result file, then cleans up the task
    and both temp files regardless of outcome."""
    import winrm
    user = vs._ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = winrm.Session(
        f"{scheme}://{ip}:{port}/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=30, operation_timeout_sec=25,
    )
    task_name = f"MikroManagerUpdate_{job_id}"
    # Deliberately C:\Windows\Temp, NOT $env:TEMP — confirmed live (two
    # separate bugs, both hiding behind the schtasks quoting bug below
    # until that one was fixed) that $env:TEMP is the wrong tool here:
    # (1) the write step and the later Get-Content/Remove-Item cleanup run
    # as the WinRM-authenticated user (via _run_ps_safe, real PowerShell,
    # $env:TEMP correctly expands there), but the install SCRIPT itself
    # runs as SYSTEM (/RU SYSTEM below) — SYSTEM's $env:TEMP is a
    # different physical directory, so a result file the script writes to
    # "$env:TEMP\..." as SYSTEM is invisible to the later read as the
    # WinRM user, which is always looking in ITS OWN temp dir instead.
    # (2) even setting that aside, the path baked into the schtasks /TR
    # value is passed to a freshly-launched powershell.exe's -File
    # argument via CreateProcess, never through anything that interprets
    # PowerShell syntax — "$env:TEMP" there is inert literal text, not a
    # variable reference (confirmed: powershell.exe -File "$env:TEMP\x"
    # fails with "Specify a valid path for the -File parameter"). A fixed,
    # identity-independent path sidesteps both problems at once (and,
    # having no spaces, drops the need for the space-safety quoting the
    # old comment here was originally about).
    script_path = f"C:\\Windows\\Temp\\mm_winupdate_{job_id}.ps1"
    result_path = f"C:\\Windows\\Temp\\mm_winupdate_{job_id}_result.json"
    script_body = _INSTALL_TASK_SCRIPT.format(job_id=job_id)

    try:
        # written in pieces: the whole script in one command line passed Windows' 8191-character limit after 3.66 (vuln_scan.write_remote_file)
        r = vs.write_remote_file(session, f"'{script_path}'", script_body)
        if r.status_code != 0:
            return {"ok": False, "error": f"couldn't write install script: {r.std_err.decode('utf-8', errors='ignore')[-1000:]}"}

        # run_cmd(exe, args) passes each list item as its own argument, but
        # confirmed live (against real Windows argv parsing, CommandLineToArgvW)
        # that this does NOT protect an argument containing embedded spaces
        # from being split BY SCHTASKS ITSELF: /TR's value ends up rejoined
        # onto one WinRS-side command line before schtasks.exe ever parses
        # it, so an unquoted multi-word value silently splits into several
        # top-level schtasks arguments — this is exactly what produced the
        # observed "Invalid argument/option - '-NoProfile'" (schtasks saw
        # /TR's value as just "powershell.exe", then choked on -NoProfile
        # as its own next, unrecognized argument). Fix: wrap the ENTIRE
        # value in its own literal double quotes, with the inner -File
        # path's quotes backslash-escaped — the standard Windows
        # command-line idiom for "a quoted value inside a quoted value" —
        # so schtasks' own parser reassembles it as a single /TR token
        # regardless of how the text was rejoined upstream.
        tr_value = f'"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\"{script_path}\\""'
        r = session.run_cmd("schtasks", [
            "/Create", "/TN", task_name, "/TR", tr_value,
            "/SC", "ONCE", "/ST", "00:00", "/RL", "HIGHEST", "/RU", "SYSTEM", "/F",
        ])
        if r.status_code != 0:
            return {"ok": False, "error": f"schtasks /Create failed: {r.std_err.decode('utf-8', errors='ignore')[-1000:]}"}

        r = session.run_cmd("schtasks", ["/Run", "/TN", task_name])
        if r.status_code != 0:
            return {"ok": False, "error": f"schtasks /Run failed: {r.std_err.decode('utf-8', errors='ignore')[-1000:]}"}

        deadline = time.time() + timeout_sec
        state = "Running"
        while time.time() < deadline:
            time.sleep(5)
            q = session.run_cmd("schtasks", ["/Query", "/TN", task_name, "/FO", "LIST"])
            out = q.std_out.decode("utf-8", errors="ignore")
            m = re.search(r"Status:\s*(.+)", out)
            state = m.group(1).strip() if m else state
            if state.lower() != "running":
                break
        else:
            return {"ok": False, "error": f"install timed out after {timeout_sec}s (task still running)"}

        r = vs._run_ps_safe(session, f'Get-Content -Path "{result_path}" -Raw -ErrorAction SilentlyContinue')
        raw = r.std_out.decode("utf-8", errors="ignore").strip()
        if not raw:
            return {"ok": False, "error": "install task finished but produced no result file "
                                          "(scheduled task may have been blocked by policy/AV — check the target's Task Scheduler history)"}
        try:
            parsed = json.loads(raw)
        except Exception as e:
            return {"ok": False, "error": f"couldn't parse install result: {e}"}
        # ResultCode: 2 = succeeded, 3 = succeeded with errors, 4 = failed, 5 = aborted; the stage and the failing updates say why
        return describe_install_result(parsed)
    finally:
        try:
            session.run_cmd("schtasks", ["/Delete", "/TN", task_name, "/F"])
        except Exception:
            pass
        try:
            vs._run_ps_safe(session, f'Remove-Item -Path "{script_path}","{result_path}" -ErrorAction SilentlyContinue')
        except Exception:
            pass
        vs._close_winrm(session)


def _restart_sync(ip: str, port: int, username: str, password: str, domain: Optional[str], reason: str) -> dict:
    """Blocking — run via loop.run_in_executor. Plain `shutdown.exe` — no
    double-hop issue (unlike Windows Update's COM installer), works over a
    normal WinRM session. /t 60 gives WinRM time to get a response back
    before the host starts going down. /d p:4:1 is a standard Microsoft
    reason code ("Planned, Application: Installation") shown alongside our
    own /c comment in Event Viewer (EventID 1074)."""
    import winrm
    user = vs._ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = winrm.Session(
        f"{scheme}://{ip}:{port}/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=15, operation_timeout_sec=10,
    )
    try:
        # A multi-word reason (the whole point of asking for one) hits the
        # exact same bug just fixed in _install_updates_sync()'s /TR value:
        # run_cmd's argument list does not survive WinRS as separate argv
        # entries, so an unquoted reason with spaces would arrive at
        # shutdown.exe split across several of ITS OWN top-level arguments
        # instead of one /c value (confirmed live via CommandLineToArgvW,
        # same as the schtasks case). Quote it the same way; strip any
        # embedded '"' first since shutdown.exe has no escape syntax for
        # one inside an already-quoted /c value the way schtasks' /TR did.
        quoted_reason = '"' + reason.replace('"', "'") + '"'
        r = session.run_cmd("shutdown", ["/r", "/t", "60", "/c", quoted_reason, "/d", "p:4:1"])
        if r.status_code != 0:
            return {"ok": False, "error": r.std_err.decode("utf-8", errors="ignore")[-1000:]}
        return {"ok": True}
    finally:
        vs._close_winrm(session)


def _fail_job(host_id: int, ip: str, error: str) -> dict:
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if host:
            host.last_status = "error"
            host.last_error = error
            db.commit()
    activity.record("windows_update_failed", host_id=host_id, ip=ip, error=error)
    _jobs[host_id] = {"status": "error", "error": error, "ip": ip}
    return {"error": error}


# ── Actions ──────────────────────────────────────────────────────────────

async def check_updates(host_id: int) -> dict:
    """Read-only Search() — never gated on MANAGE_ENABLED (unlike
    upgrade_host/restart_host), same split as linux_manage.check_updates()
    vs upgrade_host()."""
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        ip, port = host.ip, host.winrm_port

    cred = _credential_for_host(host)
    if not cred:
        return {"error": "no credential configured (assign one to this host, or set a shared credential)"}
    username, password, domain = cred

    _jobs[host_id] = {"status": "checking", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "log": ["Checking for updates..."]}
    result = await _run_check(ip, port, username, password, domain)

    if not result["ok"]:
        err = result["error"]
        status = "timeout" if err == "timeout" else "error"
        _jobs[host_id] = {"status": status, "error": err, "ip": ip}
        _persist_check_result(host_id, ok=False, error=err)
        return {"error": err}

    _jobs[host_id] = {"status": "done", "finished_at": datetime.utcnow().isoformat(), "ip": ip,
                       "upgradable_count": result["count"], "log": result["titles"][:50]}
    _persist_check_result(host_id, ok=True, count=result["count"], titles=result["titles"], updates=result.get("updates") or [])
    return {"ok": True, "upgradable_count": result["count"]}


async def upgrade_host(host_id: int, reason: str) -> dict:
    """Scheduled-task-as-SYSTEM install (see module docstring). Gated on
    MANAGE_ENABLED — this is the mechanism whose real-world behavior is
    unverified against a live Windows Server, per the plan this shipped
    from. reason is required (non-empty) — recorded in activity + the job
    status, matching restart_host's audit trail."""
    if not _manage_enabled():
        return {"error": "Windows management is disabled (MIKROTIK_WINDOWS_MANAGE_ENABLED)"}
    if not reason or not reason.strip():
        return {"error": "reason required"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        if host.host_type == "workstation":
            return {"error": "workstations are check/visibility-only — update installation is limited to servers"}
        ip, port = host.ip, host.winrm_port
        identity = host.hostname or host.ip

    cred = _credential_for_host(host)
    if not cred:
        return {"error": "no credential configured (assign one to this host, or set a shared credential)"}
    username, password, domain = cred

    async with _upgrade_semaphore:
        job_id = uuid.uuid4().hex[:12]
        _jobs[host_id] = {"status": "upgrading", "started_at": datetime.utcnow().isoformat(),
                           "ip": ip, "identity": identity, "reason": reason,
                           "log": ["Registering install task as SYSTEM (this can take a while)..."]}
        loop = asyncio.get_event_loop()
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(vs._EXECUTOR, _install_updates_sync, ip, port, username, password,
                                     domain, job_id, UPGRADE_TIMEOUT_SEC),
                timeout=UPGRADE_TIMEOUT_SEC + 30,
            )
        except (asyncio.TimeoutError, TimeoutError):
            return _fail_job(host_id, ip, "install timed out")
        except Exception as e:
            return _fail_job(host_id, ip, f"install failed: {e}")

        if not result["ok"]:
            if result.get("reboot_required"):                    # it stopped because a restart is pending: show it on the host
                with SessionLocal() as db:
                    host = db.get(WindowsHost, host_id)
                    if host:
                        from services import server_health
                        server_health.note_reboot(host, True, pending_since_utc(result.get("pending_since")),
                                                  "update_log" if pending_since_utc(result.get("pending_since")) else "unknown")
                        db.commit()
            return _fail_job(host_id, ip, result["error"])

        now = datetime.utcnow()
        with SessionLocal() as db:
            host = db.get(WindowsHost, host_id)
            if host:
                host.last_upgrade_at = now
                host.last_status = "ok"
                host.last_error = None
                from services import server_health
                server_health.note_reboot(host, result["reboot_required"], now, "agent_install")   # the agent's own install finished now
                host.upgradable_count = 0
                host.upgradable_titles = json.dumps([])
                db.commit()
        from services import windows_updates
        windows_updates.clear(host_id)                    # whatever it was missing is installed: those CVEs are gone from the host

        activity.record("windows_update_installed", host_id=host_id, ip=ip, identity=identity,
                         reason=reason, reboot_required=result["reboot_required"])

        _jobs[host_id] = {
            "status": "done", "finished_at": now.isoformat(), "ip": ip, "identity": identity,
            "reboot_required": result["reboot_required"], "reason": reason,
            "log": [f"Installed {result.get('count', '?')} update(s), ResultCode={result['result_code']}"],
        }
        return {"ok": True, "reboot_required": result["reboot_required"]}


async def restart_host(host_id: int, reason: str) -> dict:
    if not _manage_enabled():
        return {"error": "Windows management is disabled (MIKROTIK_WINDOWS_MANAGE_ENABLED)"}
    if not reason or not reason.strip():
        return {"error": "reason required"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        if host.host_type == "workstation":
            return {"error": "workstations are check/visibility-only — remote restart is limited to servers"}
        ip, port = host.ip, host.winrm_port
        identity = host.hostname or host.ip

    cred = _credential_for_host(host)
    if not cred:
        return {"error": "no credential configured (assign one to this host, or set a shared credential)"}
    username, password, domain = cred

    _jobs[host_id] = {"status": "restarting", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "identity": identity, "reason": reason,
                       "log": ["Sending shutdown /r..."]}
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _restart_sync, ip, port, username, password, domain, reason),
            timeout=30,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return _fail_job(host_id, ip, "restart command timed out")
    except Exception as e:
        return _fail_job(host_id, ip, f"restart failed: {e}")

    if not result["ok"]:
        return _fail_job(host_id, ip, result["error"])

    now = datetime.utcnow()
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if host:
            host.last_restart_at = now
            host.last_restart_reason = reason
            host.last_status = "ok"
            host.last_error = None
            db.commit()

    activity.record("windows_restarted", host_id=host_id, ip=ip, identity=identity, reason=reason)
    _jobs[host_id] = {"status": "done", "finished_at": now.isoformat(), "ip": ip, "identity": identity,
                       "reason": reason, "log": ["Restart command sent (host going down in ~60s)"]}
    return {"ok": True}


async def restart_bulk(host_ids: list, reason: str, stagger_sec: int = 0) -> dict:
    """Restarts the given hosts ONE AFTER ANOTHER, optionally waiting `stagger_sec` between them so a
    group never goes down all at once. Every host still gets restart_host()'s own checks (switch on,
    reason, managed, not a workstation, no job running) and its own result; one failing host does not
    stop the rest."""
    if not reason or not reason.strip():
        return {"error": "reason required"}
    stagger_sec = max(0, min(int(stagger_sec or 0), MAX_STAGGER_SEC))
    results = {}
    for n, host_id in enumerate(host_ids):
        if n and stagger_sec:
            await asyncio.sleep(stagger_sec)
        results[host_id] = await restart_host(host_id, reason)
    return {"results": results}


async def upgrade_bulk(host_ids: list, reason: str) -> dict:
    """Sequential, never parallel — mirrors linux_manage.upgrade_bulk. The
    per-upgrade _upgrade_semaphore still applies on top for any
    individually-triggered upgrade happening at the same time."""
    if not reason or not reason.strip():
        return {"error": "reason required"}
    results = {}
    for host_id in host_ids:
        results[host_id] = await upgrade_host(host_id, reason)
    return {"results": results}


# ── Run an arbitrary script (opt-in feature, mirrors linux_manage.py's
# run_script() — see its docstring for why this is gated more heavily
# than everything else in this module)


def _run_script_sync(ip: str, port: int, username: str, password: str, domain: Optional[str],
                     script: str, timeout_sec: int) -> dict:
    """Blocking — run via loop.run_in_executor. Unlike Windows Update
    installation, an arbitrary PowerShell script has no double-hop problem
    (it isn't touching UpdateInstaller's impersonation-sensitive COM API) —
    a plain `vs._run_ps_safe(session, script)` over the normal WinRM
    session works directly, no scheduled-task workaround needed."""
    import winrm
    user = vs._ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = winrm.Session(
        f"{scheme}://{ip}:{port}/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=timeout_sec + 10, operation_timeout_sec=timeout_sec,
    )
    try:
        result = vs._run_ps_safe(session, script)
        output = (result.std_out.decode("utf-8", errors="ignore")
                  + result.std_err.decode("utf-8", errors="ignore"))
        if len(output) > 200_000:
            output = output[:200_000] + "\n... [truncated]"
        return {"exit_code": result.status_code, "output": output}
    finally:
        vs._close_winrm(session)


async def run_script(host_id: int, script: str, reason: str) -> dict:
    """Run an arbitrary PowerShell script on a managed host — the single
    most powerful action in this module, gated more heavily than the rest:
    a non-empty reason and a script under MAX_SCRIPT_BYTES are both
    required in addition to MANAGE_ENABLED. Never exposed through the
    Central command queue (see uplink.py) — only reachable from this
    agent's own, already login+MFA-gated UI."""
    if not _manage_enabled():
        return {"error": "Windows management is disabled (MIKROTIK_WINDOWS_MANAGE_ENABLED)"}
    if not reason or not reason.strip():
        return {"error": "reason required"}
    if not script or not script.strip():
        return {"error": "script required"}
    if len(script.encode("utf-8")) > MAX_SCRIPT_BYTES:
        return {"error": f"script exceeds {MAX_SCRIPT_BYTES} byte limit"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        ip, port = host.ip, host.winrm_port
        identity = host.hostname or host.ip

    cred = _credential_for_host(host)
    if not cred:
        return {"error": "no credential configured (assign one to this host, or set a shared credential)"}
    username, password, domain = cred

    _jobs[host_id] = {"status": "running_script", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "identity": identity, "reason": reason,
                       "log": ["Running script..."]}
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _run_script_sync, ip, port, username, password,
                                 domain, script, UPGRADE_TIMEOUT_SEC),
            timeout=UPGRADE_TIMEOUT_SEC + 15,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return _fail_job(host_id, ip, "script timed out")
    except Exception as e:
        return _fail_job(host_id, ip, f"script failed: {e}")

    # Full (truncated) script text in the audit trail, not just the fact a
    # script ran — mirrors linux_manage.run_script()'s reasoning.
    activity.record("windows_script_run", host_id=host_id, ip=ip, identity=identity,
                     reason=reason, script=script[:2000], exit_code=result["exit_code"])

    now = datetime.utcnow()
    job = {
        "status": "done" if result["exit_code"] == 0 else "error",
        "finished_at": now.isoformat(), "ip": ip, "identity": identity, "reason": reason,
        "log": [result["output"][-4000:]],
    }
    if result["exit_code"] != 0:
        job["error"] = f"script exited with code {result['exit_code']}"
    _jobs[host_id] = job
    return {"ok": result["exit_code"] == 0, "exit_code": result["exit_code"]}


async def run_script_bulk(host_ids: list, script: str, reason: str) -> dict:
    """Sequential, never parallel — same reasoning as upgrade_bulk."""
    results = {}
    for host_id in host_ids:
        results[host_id] = await run_script(host_id, script, reason)
    return {"results": results}


# ── Watched services (per-host list, UI-only status — no Telegram alert) ──

def _service_to_dict(s: WindowsHostService) -> dict:
    return {
        "id": s.id, "host_id": s.host_id, "service_name": s.service_name,
        "display_name": s.display_name, "status": s.status,
        "last_checked_at": s.last_checked_at.isoformat() if s.last_checked_at else None,
    }


def list_host_services(host_id: int) -> list:
    with SessionLocal() as db:
        rows = db.execute(
            select(WindowsHostService).where(WindowsHostService.host_id == host_id)
            .order_by(WindowsHostService.service_name)
        ).scalars().all()
        return [_service_to_dict(s) for s in rows]


def add_host_service(host_id: int, service_name: str) -> dict:
    service_name = (service_name or "").strip()
    if not service_name:
        return {"error": "service_name required"}
    with SessionLocal() as db:
        if not db.get(WindowsHost, host_id):
            return {"error": "host not found"}
        existing = db.execute(
            select(WindowsHostService).where(
                WindowsHostService.host_id == host_id,
                WindowsHostService.service_name == service_name,
            )
        ).scalar_one_or_none()
        if existing:
            return {"error": "already watched"}
        row = WindowsHostService(host_id=host_id, service_name=service_name)
        db.add(row)
        db.commit()
        db.refresh(row)
        return _service_to_dict(row)


def remove_host_service(service_id: int) -> dict:
    with SessionLocal() as db:
        row = db.get(WindowsHostService, service_id)
        if not row:
            return {"error": "not found"}
        db.delete(row)
        db.commit()
        return {"ok": True}


async def check_host_services(host_id: int) -> dict:
    """Entry point kept for its existing callers (the discovery pass and the
    /services/check route). The real work — per-service parameters, state
    machine, alert events — lives in services/host_services.py; this forces a
    check of every enabled service of the host right now."""
    from services import host_services
    return await host_services.check_host("windows", host_id, force=True)

# ── Workstation port policy ("unusual open ports") ────────────────────────

def get_workstation_port_policy() -> list:
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if row and row.workstation_allowed_ports:
            try:
                return sorted(json.loads(row.workstation_allowed_ports))
            except Exception:
                pass
    return list(DEFAULT_WORKSTATION_PORTS)


def set_workstation_port_policy(ports: list) -> list:
    try:
        clean = sorted({int(p) for p in ports})
    except (TypeError, ValueError):
        return get_workstation_port_policy()
    with SessionLocal() as db:
        row = db.get(WindowsManageSettings, 1)
        if not row:
            row = WindowsManageSettings(id=1)
            db.add(row)
        row.workstation_allowed_ports = json.dumps(clean)
        row.updated_at = datetime.utcnow()
        db.commit()
    return clean


def set_host_type(host_id: int, host_type: str) -> dict:
    if host_type not in ("server", "workstation"):
        return {"error": "invalid host_type"}
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return {"error": "not found"}
        host.host_type = host_type
        db.commit()
        return _host_to_dict(host)


# ── Disk + memory monitoring (own slow loop — see services/resource_monitor.py) ─
#
# Deliberately NOT part of discover_windows_hosts()'s per-host refresh loop
# above (weekly cadence) — resource_monitor.py calls
# refresh_managed_hosts_resources() on its own, much tighter schedule
# (MIKROTIK_RESOURCE_CHECK_MIN, default 30 min), same split as
# linux_manage.py's identical addition.

_RESOURCES_SCRIPT = r"""
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,Size,FreeSpace
$os = Get-CimInstance Win32_OperatingSystem | Select-Object TotalVisibleMemorySize,FreePhysicalMemory,Caption,Version
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$hwid = $null
try { $hwid = (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID } catch { }
$lic = $null
try {
    $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" -ErrorAction Stop |
        Select-Object Name,Description,LicenseStatus,GracePeriodRemaining
} catch { }
[PSCustomObject]@{ Disks = $disks; Mem = $os; Cpu = $cpu; Lic = $lic; Uuid = $hwid } | ConvertTo-Json -Compress -Depth 4
"""


def _check_resources_sync(ip: str, port: int, username: str, password: str, domain: Optional[str]) -> dict:
    """Blocking — run via loop.run_in_executor. Read-only WMI/CIM query,
    no admin rights beyond the shared credential's own WinRM access
    needed."""
    import winrm
    user = vs._ntlm_user(username, domain)
    scheme = "https" if port == 5986 else "http"
    session = winrm.Session(
        f"{scheme}://{ip}:{port}/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=CHECK_TIMEOUT_SEC + 5, operation_timeout_sec=CHECK_TIMEOUT_SEC,
    )
    try:
        result = vs._run_ps_safe(session, _RESOURCES_SCRIPT)
        if result.status_code != 0:
            return {"ok": False, "error": result.std_err.decode("utf-8", errors="ignore")[-2000:]}
        raw = result.std_out.decode("utf-8", errors="ignore").strip()
        if not raw:
            return {"ok": False, "error": "empty response"}
        try:
            parsed = json.loads(raw)
        except Exception as e:
            return {"ok": False, "error": f"couldn't parse resources JSON: {e}"}
        return {"ok": True, "parsed": parsed}
    finally:
        vs._close_winrm(session)


def _parse_resources(parsed: dict) -> dict:
    """Same defensive shape as _check_updates_sync's ConvertTo-Json
    single-result quirk handling: a lone disk comes back as a bare object,
    not a 1-element array."""
    disks_raw = parsed.get("Disks")
    if isinstance(disks_raw, dict):
        disks_raw = [disks_raw]
    disks = []
    for d in disks_raw or []:
        if not isinstance(d, dict):
            continue
        try:
            size = int(d.get("Size"))
            free = int(d.get("FreeSpace"))
        except (TypeError, ValueError):
            continue
        if size <= 0:
            continue
        used = size - free
        disks.append({
            "drive_letter": d.get("DeviceID") or "?", "total_bytes": size,
            "used_bytes": used, "pct": round(used / size * 100, 1),
        })

    mem = parsed.get("Mem") or {}
    mem_total_bytes = mem_used_pct = None
    try:
        total_kb = int(mem.get("TotalVisibleMemorySize"))
        free_kb = int(mem.get("FreePhysicalMemory"))
        if total_kb > 0:
            mem_total_bytes = total_kb * 1024
            mem_used_pct = round((total_kb - free_kb) / total_kb * 100, 1)
    except (TypeError, ValueError):
        pass

    cpu_used_pct = None
    try:
        cpu_raw = parsed.get("Cpu")
        if cpu_raw is not None:
            cpu_used_pct = round(float(cpu_raw), 1)
    except (TypeError, ValueError):
        pass

    from services import server_health
    lic = server_health.license(parsed.get("Lic"), datetime.utcnow())       # the edition, evaluation or not, when it ends
    # 3.66: the OS name as Windows says it now (Caption) - an edition changed from Evaluation to Standard (DISM /Set-Edition) was still
    # shown as "Evaluation" from the name read when the host was added (seen: mcprojekt DC2, FS1 with a full Standard licence)
    caption = str(mem.get("Caption") or "").strip()
    os_name = re.sub(r"\s+", " ", caption)[:120] if caption and len(caption) > 6 else None
    from services import identity
    return {"os_name": os_name, "hw_uuid": identity.clean_uuid(parsed.get("Uuid")), "disks": disks, "mem_total_bytes": mem_total_bytes, "mem_used_pct": mem_used_pct,
            "cpu_used_pct": cpu_used_pct, "license": lic}


async def check_host_resources(host_id: int) -> dict:
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return {"error": "host not found"}
        ip, port = host.ip, host.winrm_port

    cred = _credential_for_host(host)
    if not cred:
        return {"error": "no credential configured (assign one to this host, or set a shared credential)"}
    username, password, domain = cred

    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _check_resources_sync, ip, port, username, password, domain),
            timeout=CHECK_TIMEOUT_SEC + 15,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return {"error": "timeout"}
    except Exception as e:
        return {"error": str(e)}

    if not result["ok"]:
        return {"error": result["error"]}

    parsed = _parse_resources(result["parsed"])
    now = datetime.utcnow()
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return {"error": "host not found"}
        if parsed["mem_used_pct"] is not None:
            host.mem_used_pct = parsed["mem_used_pct"]
            host.mem_total_bytes = parsed["mem_total_bytes"]
        if parsed["cpu_used_pct"] is not None:
            host.cpu_used_pct = parsed["cpu_used_pct"]
        if parsed.get("os_name") and parsed["os_name"] != host.os_name:
            host.os_name = parsed["os_name"]
        if parsed.get("hw_uuid"):
            host.hw_uuid = parsed["hw_uuid"]                           # 3.74: the host's key across renames
        lic = parsed.get("license")
        if lic:
            host.license_name, host.license_status = lic["name"], lic["status"]
            host.license_eval, host.license_expires_at = lic["evaluation"], lic["expires_at"]
        host.last_resources_check_at = now

        for d in parsed["disks"]:
            row = db.execute(
                select(WindowsHostDisk).where(
                    WindowsHostDisk.host_id == host_id, WindowsHostDisk.drive_letter == d["drive_letter"],
                )
            ).scalar_one_or_none()
            if not row:
                row = WindowsHostDisk(host_id=host_id, drive_letter=d["drive_letter"])
                db.add(row)
            row.total_bytes, row.used_bytes, row.pct = d["total_bytes"], d["used_bytes"], d["pct"]
            row.last_seen_at = now
        db.commit()
    return {"ok": True, "disks": parsed["disks"], "mem_used_pct": parsed["mem_used_pct"]}


async def refresh_managed_hosts_resources() -> dict:
    """Called from resource_monitor.py's own slow loop — mirrors
    linux_manage.refresh_managed_hosts_resources(), one host at a time."""
    with SessionLocal() as db:
        ids = [h.id for h in db.execute(select(WindowsHost).where(WindowsHost.managed == True)).scalars().all()]  # noqa: E712
    checked = 0
    for host_id in ids:
        try:
            result = await check_host_resources(host_id)
            if result.get("ok"):
                checked += 1
        except Exception as e:
            print(f"[windows_manage] resource check error for host {host_id}: {e}")
    return {"checked": checked, "total": len(ids)}


def list_host_disks(host_id: int) -> list:
    with SessionLocal() as db:
        rows = db.execute(
            select(WindowsHostDisk).where(WindowsHostDisk.host_id == host_id).order_by(WindowsHostDisk.drive_letter)
        ).scalars().all()
        return [{
            "id": d.id, "drive_letter": d.drive_letter, "total_bytes": d.total_bytes,
            "used_bytes": d.used_bytes, "pct": d.pct,
            "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
        } for d in rows]


# ── Listing / admin ──────────────────────────────────────────────────────

def _host_to_dict(h: WindowsHost) -> dict:
    return {
        "id": h.id, "ip": h.ip, "hostname": h.hostname,
        "os_name": h.os_name, "os_version": h.os_version, "winrm_port": h.winrm_port,
        "managed": h.managed, "source": h.source, "credential_id": h.credential_id,
        "domain": h.domain, "host_type": h.host_type,
        "first_seen_at": h.first_seen_at.isoformat() if h.first_seen_at else None,
        "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
        "last_check_at": h.last_check_at.isoformat() if h.last_check_at else None,
        "last_upgrade_at": h.last_upgrade_at.isoformat() if h.last_upgrade_at else None,
        "upgradable_count": h.upgradable_count,
        "reboot_required": h.reboot_required,
        "last_status": h.last_status, "last_error": h.last_error,
        "last_restart_at": h.last_restart_at.isoformat() if h.last_restart_at else None,
        "last_restart_reason": h.last_restart_reason,
        "last_services_check_at": h.last_services_check_at.isoformat() if h.last_services_check_at else None,
        "mem_used_pct": h.mem_used_pct, "mem_total_bytes": h.mem_total_bytes,
        "last_resources_check_at": h.last_resources_check_at.isoformat() if h.last_resources_check_at else None,
        "group_id": h.group_id, "cpu_used_pct": h.cpu_used_pct,
    }


def list_hosts() -> list:
    """Adds one computed field beyond _host_to_dict's plain columns:
    unexpected_ports (workstation hosts only, None for servers) — open
    ports from the existing weekly vuln-scan port data (joined by IP) that
    aren't in the configured workstation allowlist. Computed here, not
    stored, and batched in one join instead of per-host queries."""
    with SessionLocal() as db:
        hosts = db.execute(select(WindowsHost).order_by(WindowsHost.ip)).scalars().all()
        allowed = set(get_workstation_port_policy())
        ws_ips = [h.ip for h in hosts if h.host_type == "workstation"]
        ports_by_ip: dict = {}
        if ws_ips:
            rows = db.execute(
                select(VulnHost.ip, VulnService.port)
                .join(VulnService, VulnService.host_id == VulnHost.id)
                .where(VulnHost.ip.in_(ws_ips))
            ).all()
            for ip, port in rows:
                ports_by_ip.setdefault(ip, set()).add(port)
        disk_max = dict(db.execute(select(WindowsHostDisk.host_id, func.max(WindowsHostDisk.pct)).group_by(WindowsHostDisk.host_id)).all())
        result = []
        for h in hosts:
            d = _host_to_dict(h)
            d["disk_max_pct"] = disk_max.get(h.id)       # the fullest drive, for the board's disk bar
            j = _jobs.get(h.id)
            d["job"] = {"status": j.get("status"), "reason": j.get("reason"), "error": j.get("error")} if j else None
            if h.host_type == "workstation":
                d["unexpected_ports"] = sorted(p for p in ports_by_ip.get(h.ip, set()) if p not in allowed)
            else:
                d["unexpected_ports"] = None
            result.append(d)
        return result


def set_managed(host_id: int, managed: bool) -> dict:
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return {"error": "not found"}
        host.managed = managed
        db.commit()
        return _host_to_dict(host)


def set_credential(host_id: int, credential_id: Optional[int]) -> dict:
    """Assigns (or clears, credential_id=None) this ONE host's own
    credential override — see _credential_for_host()'s docstring for why
    this exists (mixed domain-joined/workgroup environments where a
    single shared credential can't authenticate everywhere)."""
    with SessionLocal() as db:
        host = db.get(WindowsHost, host_id)
        if not host:
            return {"error": "not found"}
        host.credential_id = credential_id
        db.commit()
        return _host_to_dict(host)


def _days_to_full(key: str):
    """The disk's forecast (services/metrics.py: a line through the last week) - days until full, None when it is not filling."""
    try:
        from services import metrics
        t = metrics.trend(metrics.points(key, days=7), 100.0)
        return t.get("days_to_limit")
    except Exception:
        return None


def public_summary() -> list:
    """Redacted summary for the snapshot's plaintext envelope — ONLY
    managed=True hosts, never raw log/reason from past actions beyond the
    latest status. Mirrors linux_manage.public_summary(), including the
    same mem/cpu/disk utilization fields for Central's graphical tiles."""
    with SessionLocal() as db:
        hosts = db.execute(select(WindowsHost).where(WindowsHost.managed == True)).scalars().all()  # noqa: E712
        groups = {g.id: g.name for g in db.execute(select(HostGroup).where(HostGroup.platform == "windows")).scalars().all()}
        result = []
        for h in hosts:
            disks = db.execute(select(WindowsHostDisk).where(WindowsHostDisk.host_id == h.id)).scalars().all()
            result.append({
                "id": h.id, "ip": h.ip, "hostname": h.hostname, "os_name": h.os_name,
                "domain": h.domain, "host_type": h.host_type, "group": groups.get(h.group_id),
                "upgradable_count": h.upgradable_count, "reboot_required": h.reboot_required,
                "last_upgrade_at": h.last_upgrade_at.isoformat() if h.last_upgrade_at else None,
                "last_check_at": h.last_check_at.isoformat() if h.last_check_at else None,
                "last_status": h.last_status,
                "last_error": (h.last_error or "")[:400] or None if h.last_status != "ok" else None,   # 3.96.1, only while it fails
                "mem_used_pct": h.mem_used_pct, "mem_total_bytes": h.mem_total_bytes,
                "cpu_used_pct": h.cpu_used_pct,
                "disks": [{"drive_letter": d.drive_letter, "pct": d.pct, "total_bytes": d.total_bytes,
                           "used_bytes": d.used_bytes, "days_to_full": _days_to_full(f"win:{h.id}:disk:{d.drive_letter}")} for d in disks],
                # stage 6: the licence (an evaluation and when it ends) and since when a restart is pending
                "license": {"name": h.license_name, "status": h.license_status, "evaluation": h.license_eval,
                            "expires_at": h.license_expires_at.isoformat() if h.license_expires_at else None} if h.license_name else None,
                "reboot_required_since": h.reboot_required_since.isoformat() if h.reboot_required_since else None,
                "reboot_since_source": getattr(h, "reboot_since_source", None) if h.reboot_required else None,
            })
        return result
