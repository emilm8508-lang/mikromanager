"""
Linux host patch management — SSH into hosts discovered by services/
vuln_scan.py's network scan and run apt update/upgrade with ONE shared
credential (Credential model, same one used everywhere else), never
per-host credential guessing. vuln_scan.py's _auth_augment() deliberately
tries every saved credential against every host — the opposite of "one
credential for all of them" as requested — so it is NOT reused here; this
module only ever authenticates with the single credential chosen in
LinuxManageSettings.

Discovery reuses vuln_scan.py's existing weekly network pass (any host
with an open port 22, read from VulnHost/VulnService) rather than
scanning the network a second time. Discovered hosts start managed=False
(opt-in gate, mirrors ovh/schema.sql's edge_devices.enabled default) —
apt upgrade must never run on a host nobody reviewed. Existing managed
hosts are never auto-disabled or deleted just because one scan didn't see
them (unlike VulnHost's own pruning) — silently dropping a host from a
curated, opted-in list would be a bigger problem than a stale row.

Job state is held in _jobs (in-memory) so the UI can poll status — same
pattern as services/firmware.py's _jobs[device_id].

v1 scope: apt (Debian/Ubuntu) and dnf (RHEL family, incl. Oracle Linux).
A host on an unrecognized distro is discovered and labeled
(package_manager) but check/upgrade actions are rejected rather than
attempting an unsupported command path.

MIKROTIK_LINUX_MANAGE_ENABLED defaults to "1" (matches this codebase's
usual default-on convention, e.g. MIKROTIK_AUTO_UPDATE_ENABLED) — the
local agent UI already requires password+MFA to reach this tab at all,
and the sudo commands run here are fixed strings (apt/dnf update+upgrade
only, see _check_command/_upgrade_command) with no arbitrary-command
path anywhere in the API, so a separate env-var barrier on top of that
login would just be friction without a matching new risk. Can still be
set to "0" to opt back out (e.g. while still reviewing a fresh
deployment) — checked here (blocks the local tab too) AND separately in
services/uplink.py's command handler, so a correctly signed remote
command from Central also respects it. The per-host managed=True opt-in
(see discover_linux_hosts()'s docstring) is the gate that actually
matters day to day: it's what stops apt upgrade from ever running on a
host nobody specifically reviewed, regardless of this flag.
"""
import asyncio
import json
import os
import re
import time
import uuid
from datetime import datetime
from typing import Callable, Optional
from sqlalchemy import select, func

from models.database import SessionLocal, Credential, VulnHost, VulnService, LinuxHost, LinuxHostDisk, LinuxManageSettings, HostGroup
from services.crypto import decrypt
from services import vuln_scan as vs
from services import activity

MANAGE_ENABLED = os.environ.get("MIKROTIK_LINUX_MANAGE_ENABLED", "1").strip().lower() not in ("0", "false", "no")

CHECK_TIMEOUT_SEC = int(os.environ.get("MIKROTIK_LINUX_CHECK_TIMEOUT_SEC", "120"))
UPGRADE_TIMEOUT_SEC = int(os.environ.get("MIKROTIK_LINUX_UPGRADE_TIMEOUT_SEC", "1800"))
MAX_OUTPUT_BYTES = 200_000
MAX_STAGGER_SEC = 1800     # longest wait between two hosts of a group restart
MAX_SCRIPT_BYTES = 64_000

_jobs: dict = {}   # host_id -> job status dict
_upgrade_semaphore = asyncio.Semaphore(int(os.environ.get("MIKROTIK_LINUX_UPGRADE_CONCURRENCY", "2")))

_OS_RELEASE_ID_RE = re.compile(r'^ID=(?:"([^"]+)"|(\S+))', re.MULTILINE)
_OS_RELEASE_VERSION_RE = re.compile(r'^VERSION_ID=(?:"([^"]+)"|(\S+))', re.MULTILINE)
_OS_RELEASE_PRETTY_RE = re.compile(r'^PRETTY_NAME=(?:"([^"]+)"|(\S+))', re.MULTILINE)


def get_job_status(host_id: int) -> dict:
    return _jobs.get(host_id, {"status": "no_job"})


# ── Settings (the one shared credential) ────────────────────────────────

def get_settings() -> dict:
    with SessionLocal() as db:
        row = db.get(LinuxManageSettings, 1)
        if not row or not row.credential_id:
            return {"credential_id": None, "credential_name": None, "enabled": MANAGE_ENABLED}
        cred = db.get(Credential, row.credential_id)
        return {"credential_id": row.credential_id, "credential_name": cred.name if cred else None,
                "enabled": MANAGE_ENABLED}


def set_settings(credential_id: Optional[int]) -> dict:
    with SessionLocal() as db:
        row = db.get(LinuxManageSettings, 1)
        if not row:
            row = LinuxManageSettings(id=1)
            db.add(row)
        row.credential_id = credential_id
        row.updated_at = datetime.utcnow()
        db.commit()
    return get_settings()


def _shared_credential() -> Optional[tuple]:
    """Returns (username, password) for the configured shared credential, or None."""
    with SessionLocal() as db:
        row = db.get(LinuxManageSettings, 1)
        if not row or not row.credential_id:
            return None
        cred = db.get(Credential, row.credential_id)
        if not cred:
            return None
        try:
            password = decrypt(cred.password_enc)
        except Exception:
            return None
        return cred.username, password


# ── Discovery ────────────────────────────────────────────────────────────

def _identify_host_sync(ip: str, username: str, password: str) -> dict:
    """Blocking — run via loop.run_in_executor. Read-only SSH probe: distro
    identity + hostname. Deliberately separate from vuln_scan.py's
    _ssh_identity_sync (which only parses ID/VERSION_ID, discards
    hostname/PRETTY_NAME) so this feature never needs to touch that
    already-relied-upon shared function.

    Always returns a dict with an "error" key (None on success) — a failed
    SSH login with the ONE shared credential this module uses (as opposed
    to vuln_scan.py's _auth_augment, which tries every saved credential)
    used to be silently indistinguishable from "not a supported Linux
    host": confirmed on a real network where a host clearly visible in
    Vulnerabilities (a DIFFERENT credential worked there) never appeared
    in Hosty Linux at all, with zero indication why."""
    banner = vs.network_os_ssh(ip)
    if banner:
        return {"output": "", "error": f"network device, not Linux (SSH banner {banner}) - not logged in"}
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=22, username=username, password=password,
                        timeout=8, banner_timeout=8, auth_timeout=8,
                        look_for_keys=False, allow_agent=False)
        _, stdout, _ = client.exec_command(
            "cat /etc/os-release 2>/dev/null; echo ---HOST---; hostname 2>/dev/null", timeout=8)
        output = stdout.read().decode("utf-8", errors="ignore")
        return {"output": output, "error": None}
    except Exception as e:
        return {"output": "", "error": f"{type(e).__name__}: {e}"}
    finally:
        try:
            client.close()
        except Exception:
            pass


async def _identify_host(ip: str, username: str, password: str) -> dict:
    loop = asyncio.get_event_loop()
    # Shares vuln_scan.py's dedicated thread pool rather than the process's
    # default executor — same reasoning as there: a blocking SSH call here
    # must never compete with (and starve) unrelated work elsewhere in the
    # app (e.g. serving a static page) for a thread from a shared pool.
    result = await loop.run_in_executor(vs._EXECUTOR, _identify_host_sync, ip, username, password)
    if result["error"]:
        return {"distro_id": None, "error": result["error"]}
    os_part, _, host_part = result["output"].partition("---HOST---")
    id_m = _OS_RELEASE_ID_RE.search(os_part)
    if not id_m:
        return {"distro_id": None,
                "error": "SSH login succeeded but /etc/os-release didn't match any known distro "
                         "(not Linux, or a distro this module doesn't recognize)"}
    ver_m = _OS_RELEASE_VERSION_RE.search(os_part)
    pretty_m = _OS_RELEASE_PRETTY_RE.search(os_part)
    distro_id = (id_m.group(1) or id_m.group(2) or "").lower()
    distro_version = (ver_m.group(1) or ver_m.group(2)) if ver_m else None
    distro_pretty = (pretty_m.group(1) or pretty_m.group(2)) if pretty_m else None
    hostname = host_part.strip().splitlines()[0].strip() if host_part.strip() else None
    pkg_mgr_raw = vs._PACKAGE_MANAGER_BY_DISTRO.get(distro_id)
    # vuln_scan.py's dict labels the underlying package-LISTING tool it uses
    # for its own inventory audit (dpkg-query / rpm -qa) — this module wants
    # the actionable MANAGEMENT tool instead: apt for Debian-family, dnf for
    # every RPM-family distro it knows about (RHEL/Fedora/Rocky/Alma/Oracle
    # Linux all ship dnf today; yum is just an alias to it on modern releases).
    package_manager = {"dpkg": "apt", "rpm": "dnf"}.get(pkg_mgr_raw)
    return {
        "distro_id": distro_id, "distro_version": distro_version,
        "distro_pretty": distro_pretty, "hostname": hostname,
        "package_manager": package_manager, "error": None,
    }


async def discover_linux_hosts(on_event: Optional[Callable] = None) -> dict:
    """Read hosts with an open SSH port from the vuln scanner's own tables
    (no independent port scan — reuses services/vuln_scan.py's weekly
    pass), identify any not yet known using ONLY the shared credential.
    New hosts are inserted with managed=False (pending) — never
    auto-enabled.

    on_event, if given, reports progress the same way as vuln_scan.run_scan()
    (reuses its _emit helper) — this function's two sequential per-host
    loops (identifying new hosts, refreshing pending-update counts for
    already-managed ones) are exactly the kind of silent, potentially-slow
    work that button click had zero feedback for."""
    if not MANAGE_ENABLED:
        return {"skipped": "MIKROTIK_LINUX_MANAGE_ENABLED not set"}

    cred = _shared_credential()
    if not cred:
        return {"skipped": "no shared credential configured"}
    username, password = cred

    with SessionLocal() as db:
        candidate_ips = list(db.execute(
            select(VulnHost.ip)
            .join(VulnService, VulnService.host_id == VulnHost.id)
            .where(VulnService.port == 22)
        ).scalars().all())
        known_ips = {ip for ip in db.execute(select(LinuxHost.ip)).scalars().all()}

    now = datetime.utcnow()

    # Refresh last_seen_at for already-known hosts still present in this pass.
    if candidate_ips:
        # a host that got another address is one entry, not two: fold the pairs that already exist
        from services import host_identity
        if host_identity.merge_duplicates("linux", set(candidate_ips)):
            with SessionLocal() as db:
                known_ips = {ip for ip in db.execute(select(LinuxHost.ip)).scalars().all()}
        with SessionLocal() as db:
            existing = db.execute(
                select(LinuxHost).where(LinuxHost.ip.in_(candidate_ips))
            ).scalars().all()
            for h in existing:
                h.last_seen_at = now
            db.commit()

    new_ips = [ip for ip in candidate_ips if ip not in known_ips]
    vs._emit(on_event, {"type": "phase", "phase": "linux_identify", "total": len(new_ips)})
    discovered = 0
    for idx, ip in enumerate(new_ips, 1):
        info = await _identify_host(ip, username, password)
        vs._emit(on_event, {"type": "progress", "phase": "linux_identify",
                            "completed": idx, "total": len(new_ips), "ip": ip,
                            "detail": info.get("error")})
        if info.get("error"):
            print(f"[linux_manage] identify skipped {ip}: {info['error']}")
        if not info["distro_id"]:
            continue
        from services import host_identity
        if host_identity.adopt_moved(LinuxHost, info["hostname"], ip, set(candidate_ips), distro_id=info["distro_id"], distro_pretty=info["distro_pretty"],
                                      distro_version=info["distro_version"], package_manager=info["package_manager"]):
            discovered += 1                                  # known by its name: the entry just got the new address
            continue
        with SessionLocal() as db:
            if db.execute(select(LinuxHost).where(LinuxHost.ip == ip)).scalar_one_or_none():
                continue  # discovered concurrently, skip
            db.add(LinuxHost(
                ip=ip, hostname=info["hostname"], distro_id=info["distro_id"],
                distro_pretty=info["distro_pretty"], distro_version=info["distro_version"],
                package_manager=info["package_manager"], managed=False, source="auto",
                first_seen_at=now, last_seen_at=now,
            ))
            db.commit()
        discovered += 1

    checked = await refresh_managed_hosts_updates(on_event, cred=(username, password))

    return {"candidates": len(candidate_ips), "discovered": discovered, "refreshed": checked}


async def refresh_managed_hosts_updates(on_event: Optional[Callable] = None,
                                         cred: Optional[tuple] = None) -> int:
    """Refresh pending-update counts (+ compliance) for already-managed,
    actionable hosts — keeps "N updates pending" visible (locally and via
    the Central summary) without requiring a manual per-host "Check" click.
    Best-effort per host: one host's SSH failure (offline, credential
    rotated, network blip) never aborts the rest of the pass.

    Extracted out of discover_linux_hosts() so it can ALSO run on
    resource_monitor.py's tighter MIKROTIK_RESOURCE_CHECK_MIN cadence
    (default 30 min) instead of only at vuln_scan's weekly pass — that
    weekly-only cadence left Central's (and the local UI's) pending-update
    counts up to a week stale, which is exactly what made a host's real,
    current Windows-Update-style count look wrong at a glance."""
    if cred is None:
        cred = _shared_credential()
        if not cred:
            return 0
    username, password = cred

    with SessionLocal() as db:
        managed_hosts = db.execute(
            select(LinuxHost).where(LinuxHost.managed == True,  # noqa: E712
                                     LinuxHost.package_manager.in_(SUPPORTED_PACKAGE_MANAGERS))
        ).scalars().all()
        managed_snapshot = [(h.id, h.ip, h.package_manager, h.last_compliance_check_at) for h in managed_hosts]

    checked = 0
    vs._emit(on_event, {"type": "phase", "phase": "linux_refresh", "total": len(managed_snapshot)})
    for idx, (host_id, ip, pkg_mgr, last_compliance_at) in enumerate(managed_snapshot, 1):
        vs._emit(on_event, {"type": "progress", "phase": "linux_refresh",
                            "completed": idx, "total": len(managed_snapshot), "ip": ip})
        if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
            continue  # a user-triggered check/upgrade is already running for this host
        try:
            result = await _run_check(ip, username, password, pkg_mgr)
            if result["ok"]:
                _persist_check_result(host_id, ok=True, count=result["count"], packages=result["packages"])
                checked += 1
            else:
                _persist_check_result(host_id, ok=False, error=result["error"])
        except Exception as e:
            print(f"[linux_manage] update refresh error for {ip}: {e}")

        # Compliance hardening checks — own TTL (mirrors last_package_
        # audit_at's reasoning: no point re-running this every cycle).
        if not last_compliance_at or (datetime.utcnow() - last_compliance_at).days >= _COMPLIANCE_CHECK_DAYS():
            try:
                from services import compliance
                await compliance.run_linux_checks(host_id)
            except Exception as e:
                print(f"[linux_manage] compliance check error for {ip}: {e}")

    return checked


def _COMPLIANCE_CHECK_DAYS() -> int:
    # Lazy import to avoid a module-load-time circular import with
    # services.compliance (which itself imports linux_manage).
    from services import compliance
    return compliance.COMPLIANCE_CHECK_DAYS


async def full_network_scan_and_discover(on_event: Optional[Callable] = None) -> dict:
    """Manual "Skanuj sieć teraz" entry point (POST /api/linux/discover).
    discover_linux_hosts() alone only reads whatever the vulnerability
    scanner's own weekly pass already found (VulnHost/VulnService rows) —
    it never probes the network itself. That's the right call for the
    automatic hook at the end of vuln_scan.run_scan() (no point re-probing
    what that same run just did), but it means a host that only just
    started listening on port 22 wouldn't be found until the NEXT weekly
    scan, up to a week later — surprising for a button literally labeled
    "scan the network now". This triggers a real vuln_scan.run_scan() pass
    first (safe to call anytime — it no-ops via its own _in_progress guard
    if a scan is already running), then discovers/refreshes from the
    freshly updated port data.

    on_event, if given, is passed straight through to run_scan() (which
    itself already calls discover_linux_hosts(on_event=on_event) at its
    end) and to this function's own explicit discover_linux_hosts() call
    below, so a caller streaming progress sees phases from both stages."""
    try:
        await vs.run_scan(on_event=on_event)
    except Exception as e:
        print(f"[linux_manage] full network scan error: {e}")
    return await discover_linux_hosts(on_event=on_event)


# ── SSH command execution (first place in this codebase capturing real
# stdout+stderr+exit code — vuln_scan.py's exec_command calls are fixed,
# read-only, and discard both) ───────────────────────────────────────────

def _plain_exec_sync(ip: str, username: str, password: str, cmd: str, timeout_sec: int) -> dict:
    """Blocking, no sudo — for read-only checks that don't need root."""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=22, username=username, password=password,
                        timeout=timeout_sec, banner_timeout=timeout_sec, auth_timeout=timeout_sec,
                        look_for_keys=False, allow_agent=False)
        _, stdout, _ = client.exec_command(cmd, timeout=timeout_sec)
        return {"output": stdout.read().decode("utf-8", errors="ignore")}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _sudo_exec_sync(ip: str, username: str, password: str, cmd: str, timeout_sec: int) -> dict:
    """Blocking — run via loop.run_in_executor. Runs `cmd` under
    `sudo -S -p ''`, feeding the password over the SSH channel's stdin
    stream — NEVER interpolated into the command line (no `echo pw | sudo`)
    so it can't show up in `ps aux` on a multi-user box. Works whether or
    not NOPASSWD sudo is configured on the target: if it is, sudo skips
    the prompt and just ignores the piped stdin.

    Reads stdout+stderr incrementally rather than one blocking read-to-EOF
    (so a caller can show progress on a multi-minute upgrade), capped at
    MAX_OUTPUT_BYTES total. Returns {"exit_code", "output"} with the real
    exit status from the channel — never inferred from the text alone."""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, port=22, username=username, password=password,
                        timeout=10, banner_timeout=10, auth_timeout=10,
                        look_for_keys=False, allow_agent=False)
        stdin, stdout, stderr = client.exec_command(f"sudo -S -p '' {cmd}", timeout=timeout_sec)
        stdin.write(password + "\n")
        stdin.flush()

        channel = stdout.channel
        chunks: list = []
        total = 0
        start = time.time()
        while True:
            got_data = False
            if channel.recv_ready():
                chunk = channel.recv(4096)
                if chunk:
                    got_data = True
                    total += len(chunk)
                    if total <= MAX_OUTPUT_BYTES:
                        chunks.append(chunk)
            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(4096)
                if chunk:
                    got_data = True
                    total += len(chunk)
                    if total <= MAX_OUTPUT_BYTES:
                        chunks.append(chunk)
            if not got_data:
                if channel.exit_status_ready():
                    break
                if time.time() - start > timeout_sec:
                    raise TimeoutError(f"command timed out after {timeout_sec}s")
                time.sleep(0.2)

        exit_code = channel.recv_exit_status()
        output = b"".join(chunks).decode("utf-8", errors="ignore")
        if total > MAX_OUTPUT_BYTES:
            output += "\n... [truncated]"
        return {"exit_code": exit_code, "output": output}
    finally:
        try:
            client.close()
        except Exception:
            pass


SUPPORTED_PACKAGE_MANAGERS = ("apt", "dnf")


def _check_command(pkg_mgr: str) -> str:
    if pkg_mgr == "apt":
        # -s/--simulate predicts the SAME operation _upgrade_command()
        # actually runs later (an upgrade that may install new packages,
        # never one that removes any - not "dist-upgrade") — deliberately
        # NOT `apt list --upgradable`, which omits the NEW packages an
        # update brings along. A kernel update is the textbook case: the
        # linux-generic meta-packages are "upgradable", but the real, much
        # bigger download is the brand-new linux-image-X.Y.Z-N-generic +
        # linux-headers-... + linux-modules-... packages.
        # --with-new-pkgs is what makes those count: plain `apt-get upgrade`
        # never installs a new package and silently KEEPS BACK every package
        # whose new version needs one (apt-get(8)), so it listed none of
        # them - confirmed live: a host shown as up to date where `apt
        # upgrade` (which uses --with-new-pkgs by default, apt(8)) then
        # downloaded 300 MB. Runs unprivileged (simulate mode reads the
        # index `apt-get update` just refreshed, doesn't lock anything).
        return "apt-get update -qq && apt-get -s --with-new-pkgs upgrade 2>/dev/null"
    if pkg_mgr == "dnf":
        # Exit code 100 means "updates available" (NOT an error) — handled
        # specially by the caller, see check_updates()/_run_check().
        return "dnf check-update -q"
    raise ValueError(f"unsupported package manager: {pkg_mgr}")


def _upgrade_command(pkg_mgr: str) -> str:
    if pkg_mgr == "apt":
        return ('DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs '
                '-o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade')
    if pkg_mgr == "dnf":
        return "dnf -y upgrade"
    raise ValueError(f"unsupported package manager: {pkg_mgr}")


def _reboot_check_command(pkg_mgr: str) -> str:
    # 3.66: with the time of the cause and of the boot (services/server_health.parse_linux_reboot) - since when it is pending, from the host
    btime = "$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null)"
    if pkg_mgr == "apt":
        return ("if [ -f /var/run/reboot-required ]; then echo REBOOT_REQUIRED $(stat -c %Y /var/run/reboot-required 2>/dev/null) "
                + btime + " file; fi; true")
    # needs-restarting -r (yum-utils/dnf-utils) exits 1 if a reboot is
    # needed, 0 if not. If the tool isn't installed the command exits 127 —
    # treated as "unknown", never surfaced as a false positive.
    return ("needs-restarting -r >/dev/null 2>&1; if [ $? -eq 1 ]; then echo REBOOT_REQUIRED "
            "$(rpm -q --qf '%{INSTALLTIME}\n' kernel kernel-core kernel-uek 2>/dev/null | grep -E '^[0-9]+$' | sort -n | tail -1) " + btime + " kernel; fi; true")


_REASON = re.compile(r"^\s*(E:|Err:|W: GPG error|W: Failed to fetch|W: An error occurred|Error:|Curl error|dpkg: error)", re.I)


def _reason(output: Optional[str]) -> str:
    """3.96.1: why apt / dnf failed - the first two of its own error lines ("E: ...", "Err:...", "Error: ..."), cut to 300 characters,
    appended to the short error. Only these lines leave the command output (they name the repository / key / package that failed)."""
    lines = [l.strip() for l in (output or "").splitlines() if _REASON.match(l)]
    return (" - " + " | ".join(lines[:2]))[:303] if lines else ""


def _lock_message(output: str, pkg_mgr: str) -> Optional[str]:
    """Explicit recognition of the most common transient failure — another
    package-manager process (Ubuntu's unattended-upgrades timer, or a
    concurrent dnf run) holding the lock — so a job fails fast with a clear
    reason instead of running to the full timeout."""
    if pkg_mgr == "apt":
        if "Could not get lock" in output or "Unable to acquire the dpkg frontend lock" in output:
            return "apt/dpkg is locked by another process (e.g. unattended-upgrades) — try again later"
    elif pkg_mgr == "dnf":
        if "already locked" in output.lower():
            return "dnf is locked by another process — try again later"
    return None


def _parse_upgradable(output: str, pkg_mgr: str) -> list:
    """Parses the check command's output into a list of package names,
    capped at 200 entries for storage. Formats differ per tool:
      apt:  'Inst firefox [114.0] (115.0 jammy-updates [amd64])'  (upgrade)
            'Inst linux-image-5.15.0-194-generic (5.15.0-194.204 ... [amd64])'  (new dependency)
      dnf:  'firefox.x86_64          115.0-1.el9        updates'

    apt's simulate output also has 'Conf ...' lines (configuration step,
    one per 'Inst' line, same package) and, for a dist-upgrade-style
    removal, 'Remv ...' — neither relevant to plain "upgrade" (see
    _check_command's docstring for why this isn't dist-upgrade), so only
    'Inst ' lines are counted here; every actual install/upgrade action
    has exactly one.
    """
    packages = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if pkg_mgr == "apt":
            if not line.startswith("Inst "):
                continue
            parts = line.split()
            name = parts[1] if len(parts) >= 2 else None
        else:
            if line.startswith("Last metadata") or line.startswith("Obsoleting"):
                continue
            parts = line.split()
            name = parts[0] if len(parts) >= 2 else None
        if name:
            packages.append(name)
    return packages[:200]


async def _run_check(ip: str, username: str, password: str, pkg_mgr: str) -> dict:
    """Runs the check command for `pkg_mgr` and returns a normalized
    {"ok": bool, "count": int, "packages": list, "output": str, "error": str}
    — shared by check_updates() (job-tracked, user-triggered) and
    discover_linux_hosts()'s silent refresh of already-managed hosts, so
    the dnf exit-code-100-means-updates-available quirk (see
    _check_command's docstring) is handled in exactly one place."""
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _sudo_exec_sync, ip, username, password,
                                  _check_command(pkg_mgr), CHECK_TIMEOUT_SEC),
            timeout=CHECK_TIMEOUT_SEC + 15,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return {"ok": False, "error": "timeout", "output": ""}
    except Exception as e:
        return {"ok": False, "error": str(e), "output": ""}

    output = result["output"]
    lock_msg = _lock_message(output, pkg_mgr)
    if lock_msg:
        return {"ok": False, "error": lock_msg, "output": output}

    if pkg_mgr == "dnf":
        # 0 = no updates, 100 = updates available, anything else = real error.
        if result["exit_code"] not in (0, 100):
            return {"ok": False, "error": f"dnf check-update failed (exit {result['exit_code']})" + _reason(output), "output": output}
        packages = _parse_upgradable(output, pkg_mgr) if result["exit_code"] == 100 else []
    else:
        if result["exit_code"] != 0:
            return {"ok": False, "error": f"apt-get update failed (exit {result['exit_code']})" + _reason(output), "output": output}
        packages = _parse_upgradable(output, pkg_mgr)

    return {"ok": True, "count": len(packages), "packages": packages, "output": output}


def _persist_check_result(host_id: int, ok: bool, count: Optional[int] = None,
                           packages: Optional[list] = None, error: Optional[str] = None) -> None:
    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host:
            return
        host.last_check_at = datetime.utcnow()
        host.last_status = "ok" if ok else "error"
        host.last_error = error
        if ok:
            host.upgradable_count = count
            host.upgradable_packages = json.dumps(packages or [])
        db.commit()


def _fail_job(host_id: int, ip: str, error: str, output: Optional[str] = None, upgrade: bool = False) -> dict:
    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if host:
            host.last_status = "error"
            host.last_error = error
            if upgrade:                       # 3.96.3: stays until an update succeeds - the next check no longer hides it
                host.last_upgrade_error = error
                host.last_upgrade_error_at = datetime.utcnow()
            db.commit()
    activity.record("linux_apt_upgrade_failed", host_id=host_id, ip=ip, error=error)
    _jobs[host_id] = {"status": "error", "error": error, "ip": ip,
                       "log": [output[-2000:]] if output else []}
    return {"error": error}


# ── Actions ──────────────────────────────────────────────────────────────

_ACTIVE_STATUSES = ("starting", "checking", "updating", "upgrading", "running_script")


async def check_updates(host_id: int) -> dict:
    """Runs the check command for the host's package manager (apt: update
    index + simulate an upgrade to see the FULL package set it would touch,
    including new dependencies; dnf: check-update) — read-only aside from
    refreshing apt's package index, never installs anything. Separate from
    upgrade_host(), same UX split as services/firmware.py's
    check_updates() vs upgrade_device()."""
    if not MANAGE_ENABLED:
        return {"error": "Linux management is disabled (MIKROTIK_LINUX_MANAGE_ENABLED)"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        if host.package_manager not in SUPPORTED_PACKAGE_MANAGERS:
            return {"error": f"unsupported package manager: {host.package_manager}"}
        ip, pkg_mgr = host.ip, host.package_manager

    cred = _shared_credential()
    if not cred:
        return {"error": "no shared credential configured"}
    username, password = cred

    _jobs[host_id] = {"status": "checking", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "log": ["Checking for updates..."]}
    result = await _run_check(ip, username, password, pkg_mgr)

    if not result["ok"]:
        err = result["error"]
        status = "timeout" if err == "timeout" else "error"
        _jobs[host_id] = {"status": status, "error": err, "ip": ip,
                           "log": [result["output"][-2000:]] if result.get("output") else []}
        _persist_check_result(host_id, ok=False, error=err)
        return {"error": err}

    _jobs[host_id] = {"status": "done", "finished_at": datetime.utcnow().isoformat(), "ip": ip,
                       "upgradable_count": result["count"], "log": [result["output"][-4000:]]}
    _persist_check_result(host_id, ok=True, count=result["count"], packages=result["packages"])
    return {"ok": True, "upgradable_count": result["count"]}


async def upgrade_host(host_id: int) -> dict:
    """apt: `apt-get update` then `apt-get upgrade -y` (DEBIAN_FRONTEND=
    noninteractive + --force-confdef/--force-confold, the standard safe
    default for unattended upgrades — keeps the currently-installed config
    file rather than hanging on a conffile prompt). dnf: `dnf -y upgrade`
    (refreshes its own metadata as part of the same command). Then checks
    for a pending reboot. Never reboots automatically."""
    if not MANAGE_ENABLED:
        return {"error": "Linux management is disabled (MIKROTIK_LINUX_MANAGE_ENABLED)"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        if host.package_manager not in SUPPORTED_PACKAGE_MANAGERS:
            return {"error": f"unsupported package manager: {host.package_manager}"}
        ip, pkg_mgr = host.ip, host.package_manager
        identity = host.hostname or host.ip

    cred = _shared_credential()
    if not cred:
        return {"error": "no shared credential configured"}
    username, password = cred

    async with _upgrade_semaphore:
        _jobs[host_id] = {"status": "starting", "started_at": datetime.utcnow().isoformat(),
                           "log": [f"Starting {pkg_mgr} upgrade"], "ip": ip, "identity": identity}
        loop = asyncio.get_event_loop()

        if pkg_mgr == "apt":
            _jobs[host_id]["status"] = "updating"
            _jobs[host_id]["log"].append("Running apt-get update...")
            try:
                upd = await asyncio.wait_for(
                    loop.run_in_executor(vs._EXECUTOR, _sudo_exec_sync, ip, username, password,
                                          "DEBIAN_FRONTEND=noninteractive apt-get update -qq",
                                          UPGRADE_TIMEOUT_SEC),
                    timeout=UPGRADE_TIMEOUT_SEC + 15,
                )
            except (asyncio.TimeoutError, TimeoutError):
                return _fail_job(host_id, ip, "apt-get update timed out", upgrade=True)
            except Exception as e:
                return _fail_job(host_id, ip, f"apt-get update failed: {e}", upgrade=True)

            lock_msg = _lock_message(upd["output"], pkg_mgr)
            if lock_msg or upd["exit_code"] != 0:
                return _fail_job(host_id, ip, lock_msg or f"apt-get update failed (exit {upd['exit_code']})" + _reason(upd["output"]), upd["output"], upgrade=True)
            update_log = upd["output"]
        else:
            update_log = ""  # dnf upgrade refreshes metadata itself, no separate step

        _jobs[host_id]["status"] = "upgrading"
        _jobs[host_id]["log"].append(f"Running {_upgrade_command(pkg_mgr)}...")
        try:
            up = await asyncio.wait_for(
                loop.run_in_executor(vs._EXECUTOR, _sudo_exec_sync, ip, username, password,
                                      _upgrade_command(pkg_mgr), UPGRADE_TIMEOUT_SEC),
                timeout=UPGRADE_TIMEOUT_SEC + 15,
            )
        except (asyncio.TimeoutError, TimeoutError):
            return _fail_job(host_id, ip, f"{pkg_mgr} upgrade timed out (limit {UPGRADE_TIMEOUT_SEC} s, MIKROTIK_LINUX_UPGRADE_TIMEOUT_SEC)", upgrade=True)
        except Exception as e:
            return _fail_job(host_id, ip, f"{pkg_mgr} upgrade failed: {e}", upgrade=True)

        lock_msg = _lock_message(up["output"], pkg_mgr)
        if lock_msg or up["exit_code"] != 0:
            return _fail_job(host_id, ip, lock_msg or f"{pkg_mgr} upgrade failed (exit {up['exit_code']})" + _reason(up["output"]), up["output"], upgrade=True)

        reboot_required, reboot_since, reboot_src = False, None, ""
        try:
            rr = await loop.run_in_executor(
                vs._EXECUTOR, _plain_exec_sync, ip, username, password, _reboot_check_command(pkg_mgr), 15)
            from services import server_health
            reboot_required, reboot_since, reboot_src = server_health.parse_linux_reboot(rr.get("output", ""))
        except Exception:
            pass

        now = datetime.utcnow()
        with SessionLocal() as db:
            host = db.get(LinuxHost, host_id)
            if host:
                host.last_upgrade_at = now
                host.last_status = "ok"
                host.last_error = None
                host.last_upgrade_error = None
                host.last_upgrade_error_at = None
                from services import server_health
                server_health.note_reboot(host, reboot_required, reboot_since, reboot_src)
                host.upgradable_count = 0
                host.upgradable_packages = json.dumps([])
                db.commit()

        activity.record("linux_apt_upgraded", host_id=host_id, ip=ip, identity=identity,
                         reboot_required=reboot_required)

        _jobs[host_id] = {
            "status": "done", "finished_at": now.isoformat(), "ip": ip, "identity": identity,
            "reboot_required": reboot_required,
            "log": [update_log[-2000:], up["output"][-4000:]],
        }
        return {"ok": True, "reboot_required": reboot_required}


def _restart_sync(ip: str, username: str, password: str, reason: str) -> dict:
    """Blocking — run via loop.run_in_executor. `shutdown -r +1` (not
    `reboot`/`shutdown -r now`) schedules the restart 1 minute out and
    returns immediately — mirrors windows_manage._restart_sync's own
    `/t 60` reasoning exactly: without a delay, the SSH channel dies mid-
    command as the host goes down, and there'd be no way to tell a
    successful reboot apart from a connection failure. The wall message
    (`reason`) shows up for anyone logged in via `wall`, and next to
    "shutdown -r +1" in the system log — same audit trail Windows gets
    via Event Viewer's /c comment."""
    safe_reason = reason.replace('"', "'")
    result = _sudo_exec_sync(ip, username, password, f'shutdown -r +1 "{safe_reason}"', 15)
    if result["exit_code"] != 0:
        return {"ok": False, "error": result["output"][-1000:]}
    return {"ok": True}


async def restart_host(host_id: int, reason: str) -> dict:
    if not MANAGE_ENABLED:
        return {"error": "Linux management is disabled (MIKROTIK_LINUX_MANAGE_ENABLED)"}
    if not reason or not reason.strip():
        return {"error": "reason required"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        ip = host.ip
        identity = host.hostname or host.ip

    cred = _shared_credential()
    if not cred:
        return {"error": "no shared credential configured"}
    username, password = cred

    _jobs[host_id] = {"status": "restarting", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "identity": identity, "reason": reason,
                       "log": ["Sending shutdown -r +1..."]}
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _restart_sync, ip, username, password, reason),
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
        host = db.get(LinuxHost, host_id)
        if host:
            host.last_restart_at = now
            host.last_restart_reason = reason
            host.last_status = "ok"
            host.last_error = None
            db.commit()

    activity.record("linux_restarted", host_id=host_id, ip=ip, identity=identity, reason=reason)
    _jobs[host_id] = {"status": "done", "finished_at": now.isoformat(), "ip": ip, "identity": identity,
                       "reason": reason, "log": ["Restart command sent (host going down in ~1 min)"]}
    return {"ok": True}


async def restart_bulk(host_ids: list, reason: str, stagger_sec: int = 0) -> dict:
    """Restarts the given hosts ONE AFTER ANOTHER (each restart command is sent only after the previous
    one was accepted), optionally waiting `stagger_sec` between them so a group never goes down all at
    once. Every host still gets restart_host()'s own checks (switch on, reason, managed, no job running)
    and its own result; one failing host does not stop the rest."""
    if not reason or not reason.strip():
        return {"error": "reason required"}
    stagger_sec = max(0, min(int(stagger_sec or 0), MAX_STAGGER_SEC))
    results = {}
    for n, host_id in enumerate(host_ids):
        if n and stagger_sec:
            await asyncio.sleep(stagger_sec)
        results[host_id] = await restart_host(host_id, reason)
    return {"results": results}


async def upgrade_bulk(host_ids: list) -> dict:
    """Sequential, never parallel — one host's upgrade completes before the
    next starts, same as services/firmware.py's upgrade_bulk. The
    per-upgrade _upgrade_semaphore still applies on top of this for any
    individually-triggered upgrades happening at the same time."""
    results = {}
    for host_id in host_ids:
        results[host_id] = await upgrade_host(host_id)
    return {"results": results}


# ── Run an arbitrary script (opt-in feature — see run_script()'s docstring
# for why this is gated more heavily than everything else in this module)


def _run_script_sync(ip: str, username: str, password: str, script: str,
                     use_sudo: bool, timeout_sec: int) -> dict:
    """Blocking — run via loop.run_in_executor. Uploads `script` to a
    throwaway path over SFTP (paramiko has this built in, no new
    dependency), executes it with `bash`, then removes it — same
    stdin-password-to-sudo mechanism as _sudo_exec_sync above when
    use_sudo is set (never interpolated into the command line). Reads
    stdout/stderr incrementally, capped at MAX_OUTPUT_BYTES, and returns
    the real exit code from the channel — same {"exit_code","output"}
    shape as _sudo_exec_sync, deliberately not reusing that function
    directly (it always sudos; this needs both paths) to avoid touching
    the already-relied-upon apt/dnf upgrade code path."""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    remote_path = f"/tmp/mm_script_{uuid.uuid4().hex[:10]}.sh"
    try:
        client.connect(ip, port=22, username=username, password=password,
                        timeout=10, banner_timeout=10, auth_timeout=10,
                        look_for_keys=False, allow_agent=False)
        sftp = client.open_sftp()
        try:
            with sftp.file(remote_path, "w") as f:
                f.write(script)
            sftp.chmod(remote_path, 0o700)
        finally:
            sftp.close()

        cmd = f"bash {remote_path}"
        if use_sudo:
            stdin, stdout, stderr = client.exec_command(f"sudo -S -p '' {cmd}", timeout=timeout_sec)
            stdin.write(password + "\n")
            stdin.flush()
        else:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout_sec)

        channel = stdout.channel
        chunks: list = []
        total = 0
        start = time.time()
        while True:
            got_data = False
            if channel.recv_ready():
                chunk = channel.recv(4096)
                if chunk:
                    got_data = True
                    total += len(chunk)
                    if total <= MAX_OUTPUT_BYTES:
                        chunks.append(chunk)
            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(4096)
                if chunk:
                    got_data = True
                    total += len(chunk)
                    if total <= MAX_OUTPUT_BYTES:
                        chunks.append(chunk)
            if not got_data:
                if channel.exit_status_ready():
                    break
                if time.time() - start > timeout_sec:
                    raise TimeoutError(f"script timed out after {timeout_sec}s")
                time.sleep(0.2)

        exit_code = channel.recv_exit_status()
        output = b"".join(chunks).decode("utf-8", errors="ignore")
        if total > MAX_OUTPUT_BYTES:
            output += "\n... [truncated]"
        return {"exit_code": exit_code, "output": output}
    finally:
        try:
            client.exec_command(f"rm -f {remote_path}", timeout=10)
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass


async def run_script(host_id: int, script: str, use_sudo: bool, reason: str) -> dict:
    """Run an arbitrary shell script on a managed host — the single most
    powerful action in this module (root/sudo-capable code execution on a
    client's server, vs. the fixed apt/dnf commands everywhere else here),
    so it's gated more heavily: a non-empty reason and a script under
    MAX_SCRIPT_BYTES are both required in addition to the usual
    MANAGE_ENABLED check. Never exposed through the Central command queue
    (see uplink.py) — only reachable from this agent's own, already
    login+MFA-gated UI."""
    if not MANAGE_ENABLED:
        return {"error": "Linux management is disabled (MIKROTIK_LINUX_MANAGE_ENABLED)"}
    if not reason or not reason.strip():
        return {"error": "reason required"}
    if not script or not script.strip():
        return {"error": "script required"}
    if len(script.encode("utf-8")) > MAX_SCRIPT_BYTES:
        return {"error": f"script exceeds {MAX_SCRIPT_BYTES} byte limit"}
    if _jobs.get(host_id, {}).get("status") in _ACTIVE_STATUSES:
        return {"error": f"job already in state '{_jobs[host_id]['status']}'"}

    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host or not host.managed:
            return {"error": "host not found or not managed"}
        ip = host.ip
        identity = host.hostname or host.ip

    cred = _shared_credential()
    if not cred:
        return {"error": "no shared credential configured"}
    username, password = cred

    _jobs[host_id] = {"status": "running_script", "started_at": datetime.utcnow().isoformat(),
                       "ip": ip, "identity": identity, "reason": reason,
                       "log": ["Uploading and running script..."]}
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _run_script_sync, ip, username, password,
                                 script, use_sudo, UPGRADE_TIMEOUT_SEC),
            timeout=UPGRADE_TIMEOUT_SEC + 15,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return _fail_job(host_id, ip, "script timed out")
    except Exception as e:
        return _fail_job(host_id, ip, f"script failed: {e}")

    # Full (truncated) script text in the audit trail, not just the fact a
    # script ran — this is the one action in the app where "what exactly"
    # matters as much as "that it happened".
    activity.record("linux_script_run", host_id=host_id, ip=ip, identity=identity,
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


async def run_script_bulk(host_ids: list, script: str, use_sudo: bool, reason: str) -> dict:
    """Sequential, never parallel — same reasoning as upgrade_bulk."""
    results = {}
    for host_id in host_ids:
        results[host_id] = await run_script(host_id, script, use_sudo, reason)
    return {"results": results}


# ── Disk + memory monitoring (own slow loop — see services/resource_monitor.py) ─
#
# Deliberately NOT part of discover_linux_hosts()'s per-host refresh loop
# above (which runs at vuln_scan's weekly cadence) — resource_monitor.py
# calls refresh_managed_hosts_resources() on its own, much tighter
# schedule (MIKROTIK_RESOURCE_CHECK_MIN, default 30 min) without touching
# the apt-check/compliance cadence at all.

# Real block-device filesystems only — pseudo/virtual mounts would either
# report a meaningless 100% (tmpfs sized to RAM) or just be noise.
_DF_EXCLUDE_TYPES = ("tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs",
                     "cgroup", "cgroup2", "tracefs", "debugfs", "mqueue", "hugetlbfs")
_MEM_TOTAL_RE = re.compile(r'^MemTotal:\s*(\d+)\s*kB', re.MULTILINE)
_MEM_AVAILABLE_RE = re.compile(r'^MemAvailable:\s*(\d+)\s*kB', re.MULTILINE)
_MEM_FREE_RE = re.compile(r'^MemFree:\s*(\d+)\s*kB', re.MULTILINE)


def _resources_command() -> str:
    excludes = " ".join(f"-x {t}" for t in _DF_EXCLUDE_TYPES)
    return (f"df -B1 -P {excludes} 2>/dev/null; echo '@@MEM@@'; cat /proc/meminfo; "
            "echo '@@CPU@@'; cat /proc/loadavg; nproc; echo '@@MID@@'; cat /etc/machine-id 2>/dev/null")


def _parse_resources_output(output: str) -> dict:
    """Returns {"disks": [{"mount_point","total_bytes","used_bytes","pct"}],
    "mem_total_bytes", "mem_used_pct", "cpu_used_pct"} — any piece that fails
    to parse is just omitted (never raises), same defensive style as
    _identify_host's regex parsing.

    cpu_used_pct is an approximation (1-minute load average / core count,
    capped at 100) — /proc/loadavg + nproc need no extra tooling or sudo,
    unlike mpstat/top, at the cost of being a load-based estimate rather
    than a true instantaneous CPU busy percentage."""
    output, _, mid_part = output.partition("@@MID@@")         # 3.74: /etc/machine-id, the host's key
    df_part, _, rest = output.partition("@@MEM@@")
    mem_part, _, cpu_part = rest.partition("@@CPU@@")
    disks = []
    lines = df_part.strip().splitlines()
    for line in lines[1:]:  # skip header
        fields = line.split()
        if len(fields) < 6:
            continue
        try:
            total_bytes = int(fields[1])
            used_bytes = int(fields[2])
        except ValueError:
            continue
        if total_bytes <= 0:
            continue
        mount_point = " ".join(fields[5:])
        disks.append({
            "mount_point": mount_point, "total_bytes": total_bytes, "used_bytes": used_bytes,
            "pct": round(used_bytes / total_bytes * 100, 1),
        })

    mem_total_bytes = mem_used_pct = None
    total_m = _MEM_TOTAL_RE.search(mem_part)
    if total_m:
        total_kb = int(total_m.group(1))
        avail_m = _MEM_AVAILABLE_RE.search(mem_part) or _MEM_FREE_RE.search(mem_part)
        if avail_m and total_kb > 0:
            avail_kb = int(avail_m.group(1))
            mem_total_bytes = total_kb * 1024
            mem_used_pct = round((total_kb - avail_kb) / total_kb * 100, 1)

    cpu_used_pct = None
    cpu_lines = [l for l in cpu_part.strip().splitlines() if l.strip()]
    if len(cpu_lines) >= 2:
        try:
            load1 = float(cpu_lines[0].split()[0])
            nproc = int(cpu_lines[1].strip())
            if nproc > 0:
                cpu_used_pct = round(min(100.0, load1 / nproc * 100), 1)
        except (ValueError, IndexError):
            cpu_used_pct = None

    import re as _re
    mid = next((x.strip().lower() for x in mid_part.splitlines() if _re.fullmatch(r"[0-9a-fA-F]{32}", x.strip())), None)
    return {"machine_id": mid, "disks": disks, "mem_total_bytes": mem_total_bytes, "mem_used_pct": mem_used_pct,
            "cpu_used_pct": cpu_used_pct}


async def check_host_resources(host_id: int) -> dict:
    """Disk (per real mount) + memory usage for one host — read-only, no
    sudo needed (df/proc are world-readable)."""
    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host:
            return {"error": "host not found"}
        ip = host.ip

    cred = _shared_credential()
    if not cred:
        return {"error": "no shared credential configured"}
    username, password = cred

    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(vs._EXECUTOR, _plain_exec_sync, ip, username, password,
                                 _resources_command(), 20),
            timeout=30,
        )
    except (asyncio.TimeoutError, TimeoutError):
        return {"error": "timeout"}
    except Exception as e:
        return {"error": str(e)}

    parsed = _parse_resources_output(result.get("output", ""))
    now = datetime.utcnow()
    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host:
            return {"error": "host not found"}
        if parsed["mem_used_pct"] is not None:
            host.mem_used_pct = parsed["mem_used_pct"]
            host.mem_total_bytes = parsed["mem_total_bytes"]
        if parsed["cpu_used_pct"] is not None:
            host.cpu_used_pct = parsed["cpu_used_pct"]
        if parsed.get("machine_id"):
            host.machine_id = parsed["machine_id"]                     # 3.74: the host's key across renames
        host.last_resources_check_at = now

        seen_mounts = set()
        for d in parsed["disks"]:
            seen_mounts.add(d["mount_point"])
            row = db.execute(
                select(LinuxHostDisk).where(
                    LinuxHostDisk.host_id == host_id, LinuxHostDisk.mount_point == d["mount_point"],
                )
            ).scalar_one_or_none()
            if not row:
                row = LinuxHostDisk(host_id=host_id, mount_point=d["mount_point"])
                db.add(row)
            row.total_bytes, row.used_bytes, row.pct = d["total_bytes"], d["used_bytes"], d["pct"]
            row.last_seen_at = now
        db.commit()
    return {"ok": True, "disks": parsed["disks"], "mem_used_pct": parsed["mem_used_pct"]}


async def refresh_managed_hosts_resources() -> dict:
    """Called from resource_monitor.py's own slow loop — every managed
    host, one at a time (this isn't time-sensitive enough to need the
    concurrency of a discovery pass, and keeps SSH connection bursts low
    on a network with many managed hosts)."""
    with SessionLocal() as db:
        ids = [h.id for h in db.execute(select(LinuxHost).where(LinuxHost.managed == True)).scalars().all()]  # noqa: E712
    checked = 0
    for host_id in ids:
        try:
            result = await check_host_resources(host_id)
            if result.get("ok"):
                checked += 1
        except Exception as e:
            print(f"[linux_manage] resource check error for host {host_id}: {e}")
    return {"checked": checked, "total": len(ids)}


# ── Listing / admin ──────────────────────────────────────────────────────

def _host_to_dict(h: LinuxHost) -> dict:
    return {
        "id": h.id, "ip": h.ip, "hostname": h.hostname,
        "distro_id": h.distro_id, "distro_pretty": h.distro_pretty, "distro_version": h.distro_version,
        "package_manager": h.package_manager, "managed": h.managed, "source": h.source,
        "first_seen_at": h.first_seen_at.isoformat() if h.first_seen_at else None,
        "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
        "last_check_at": h.last_check_at.isoformat() if h.last_check_at else None,
        "last_upgrade_at": h.last_upgrade_at.isoformat() if h.last_upgrade_at else None,
        "upgradable_count": h.upgradable_count,
        "reboot_required": h.reboot_required,
        "last_status": h.last_status, "last_error": h.last_error,
        "last_upgrade_error": h.last_upgrade_error,
        "last_upgrade_error_at": h.last_upgrade_error_at.isoformat() if h.last_upgrade_error_at else None,
        "mem_used_pct": h.mem_used_pct, "mem_total_bytes": h.mem_total_bytes,
        "last_resources_check_at": h.last_resources_check_at.isoformat() if h.last_resources_check_at else None,
        "last_restart_at": h.last_restart_at.isoformat() if h.last_restart_at else None,
        "last_restart_reason": h.last_restart_reason,
        "group_id": h.group_id, "cpu_used_pct": h.cpu_used_pct,
    }


def list_host_disks(host_id: int) -> list:
    with SessionLocal() as db:
        rows = db.execute(
            select(LinuxHostDisk).where(LinuxHostDisk.host_id == host_id).order_by(LinuxHostDisk.mount_point)
        ).scalars().all()
        return [{
            "id": d.id, "mount_point": d.mount_point, "total_bytes": d.total_bytes,
            "used_bytes": d.used_bytes, "pct": d.pct,
            "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
        } for d in rows]


def _job_view(host_id: int):
    """What the board shows of a host's current/last job — status, reason and error only, never the log."""
    j = _jobs.get(host_id)
    return {"status": j.get("status"), "reason": j.get("reason"), "error": j.get("error")} if j else None


def list_hosts() -> list:
    """Besides the plain columns: disk_max_pct (the fullest filesystem, for the board's disk bar) and
    job (the live/last job's status)."""
    with SessionLocal() as db:
        hosts = db.execute(select(LinuxHost).order_by(LinuxHost.ip)).scalars().all()
        disk_max = dict(db.execute(select(LinuxHostDisk.host_id, func.max(LinuxHostDisk.pct)).group_by(LinuxHostDisk.host_id)).all())
        out = []
        for h in hosts:
            d = _host_to_dict(h)
            d["disk_max_pct"] = disk_max.get(h.id)
            d["job"] = _job_view(h.id)
            out.append(d)
        return out


def set_managed(host_id: int, managed: bool) -> dict:
    with SessionLocal() as db:
        host = db.get(LinuxHost, host_id)
        if not host:
            return {"error": "not found"}
        host.managed = managed
        db.commit()
        return _host_to_dict(host)


def _days_to_full(key: str):
    """The disk's forecast (services/metrics.py) - days until full, None when it is not filling."""
    try:
        from services import metrics
        return metrics.trend(metrics.points(key, days=7), 100.0).get("days_to_limit")
    except Exception:
        return None


def public_summary() -> list:
    """Redacted summary for the snapshot's plaintext envelope — ONLY
    managed=True hosts (an auto-discovered-but-not-opted-in host's
    existence must never leave the agent, even as metadata), and never
    raw command output/log (mirrors services/supply_chain.py's
    public_summary(): counts/status only, not full findings).

    Includes mem/cpu/disk utilization (all just percentages/byte counts,
    not sensitive) so Central can render the same graphical CPU/RAM/disk
    tiles it already has for Dell/iDRAC servers — see
    frontend PhysicalServersPanel / LinuxCentralPanel."""
    with SessionLocal() as db:
        hosts = db.execute(select(LinuxHost).where(LinuxHost.managed == True)).scalars().all()  # noqa: E712
        groups = {g.id: g.name for g in db.execute(select(HostGroup).where(HostGroup.platform == "linux")).scalars().all()}
        result = []
        for h in hosts:
            disks = db.execute(select(LinuxHostDisk).where(LinuxHostDisk.host_id == h.id)).scalars().all()
            result.append({
                "id": h.id, "ip": h.ip, "hostname": h.hostname, "distro_pretty": h.distro_pretty,
                "distro_id": h.distro_id, "package_manager": h.package_manager, "group": groups.get(h.group_id),
                "upgradable_count": h.upgradable_count, "reboot_required": h.reboot_required,
                "last_upgrade_at": h.last_upgrade_at.isoformat() if h.last_upgrade_at else None,
                "last_check_at": h.last_check_at.isoformat() if h.last_check_at else None,
                "last_status": h.last_status,
                # 3.96.1: the agent's own short error (apt/dnf's first error lines at most), only while the check / update fails
                "last_error": (h.last_error or "")[:400] or None if h.last_status != "ok" else None,
                "last_upgrade_error": (h.last_upgrade_error or "")[:400] or None,      # 3.96.3: until an update succeeds
                "last_upgrade_error_at": h.last_upgrade_error_at.isoformat() if h.last_upgrade_error_at else None,
                "mem_used_pct": h.mem_used_pct, "mem_total_bytes": h.mem_total_bytes,
                "cpu_used_pct": h.cpu_used_pct,
                "reboot_required_since": h.reboot_required_since.isoformat() if getattr(h, "reboot_required_since", None) else None,
                "reboot_since_source": getattr(h, "reboot_since_source", None) if h.reboot_required else None,
                "disks": [{"mount_point": d.mount_point, "pct": d.pct, "days_to_full": _days_to_full(f"lin:{h.id}:disk:{d.mount_point}"), "total_bytes": d.total_bytes,
                           "used_bytes": d.used_bytes} for d in disks],
            })
        return result
