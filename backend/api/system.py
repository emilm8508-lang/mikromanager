"""
System endpoints — refresher status, manual trigger, topology, version checks,
critical-logs aggregator.
"""
import asyncio
import json
import os
import time
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File, Form
from services import refresher
from services import topology as topo_svc
from services import versions as ver_svc
from services import uplink as uplink_svc
from services import updater as updater_svc
from services import crypto as crypto_svc
from services import changelog as changelog_svc
from services import prtg_client as prtg_svc
from services import checkmk_client as checkmk_svc
from services import wazuh_client as wazuh_svc
from services import servicedesk_client as servicedesk_svc
from services import endpointcentral_client as endpointcentral_svc
from services.crypto import decrypt
from services.mikrotik_client import MikrotikClient
from models.database import SessionLocal, Device, Credential
from sqlalchemy import select
from pydantic import BaseModel
from api.auth import require_login

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/device-access")
async def device_access(minutes: int = 180):
    """Who has been logging in to the routers, by part of the agent (the router log shows each as "logged in via rest-api / api")."""
    from services import mikrotik_client
    return mikrotik_client.access_summary(max(1, min(minutes, 1440)))


@router.get("/refresh/status")
async def get_refresh_status():
    return refresher.status()


@router.post("/refresh/run")
async def trigger_refresh():
    """Fire-and-forget — kick off a full refresh now. 409 if one is already running."""
    if refresher._in_progress:
        raise HTTPException(409, "Odświeżanie jest już w toku")
    asyncio.create_task(refresher.refresh_all_devices())
    return {"status": "started"}


@router.get("/topology")
async def get_topology():
    """Return graph data for the network map: {nodes:[...], links:[...]}."""
    return topo_svc.get_topology()


@router.post("/topology/discover")
async def trigger_topology_discover():
    """Re-discover topology now (independently of full refresh).
    409 if a discovery pass (this one, or the one the scheduled refresher
    runs automatically) is already in progress — prevents doubled-up REST
    call bursts against the same device."""
    if topo_svc._in_progress:
        raise HTTPException(409, "Wykrywanie topologii jest już w toku")
    result = await topo_svc.discover_all()
    return result


@router.get("/versions/latest")
async def get_latest_versions():
    """Latest available RouterOS versions per channel from upgrade.mikrotik.com."""
    data = await ver_svc.fetch_latest()
    return data


@router.get("/firmware-compliance")
async def get_firmware_compliance():
    """Fleet-wide RouterOS/RouterBOARD-firmware compliance report — % of
    devices on the approved version, plus the full per-device breakdown.
    Evidence-oriented (ISO 27001/NIS2 patch-management posture), distinct
    from services.uplink's alert-only summary."""
    from services import firmware_status
    return await firmware_status.collect_compliance_report()


@router.get("/crypto/status")
async def get_crypto_status():
    return crypto_svc.key_status()


@router.get("/backup/status")
async def get_backup_status():
    from services import agent_backup
    return agent_backup.status()


@router.post("/backup/run")
async def post_backup_run(session: dict = Depends(require_login)):
    """Admin-only, manual trigger — mirrors /vuln/run's shape (runs inline
    and returns the result, since a backup takes seconds not minutes)."""
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    from services import agent_backup
    return await agent_backup.create_and_upload_backup()


@router.post("/backup/restore")
async def post_backup_restore(
    session: dict = Depends(require_login),
    file: UploadFile = File(...),
    enc_key: str = Form(""),
    confirm: bool = Form(False),
):
    """Admin-only, in-app restore: upload a backup file downloaded from
    Centralny → Backupy, decrypt it, and — if it checks out — schedule this
    process to exit so the supervisor relaunches it; the actual data/ swap
    happens at the START of that next process (see main.py's lifespan),
    never while this one is still serving requests. confirm=true is required
    explicitly (separate from the multipart file itself) since this
    overwrites the agent's entire local database on restart."""
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    if not confirm:
        raise HTTPException(400, "confirm=true required — this will overwrite local data on restart")

    raw = await file.read()
    if len(raw) > 50 * 1024 * 1024:
        raise HTTPException(413, "backup file too large (max 50MB)")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise HTTPException(400, "not a valid backup file (invalid JSON)")
    envelope = data.get("envelope") if isinstance(data, dict) and "envelope" in data else data

    # Precedence: explicit form field > key embedded in the uploaded file
    # (Centralny's "Backupy" download can bundle it, see Central.tsx) > this
    # agent's own configured key (only relevant if restoring its own backup
    # onto itself, e.g. rolling back to an earlier point).
    embedded_key = data.get("enc_key") if isinstance(data, dict) else None
    key = enc_key.strip() or embedded_key or uplink_svc.get_enc_key()
    if not key:
        raise HTTPException(400, "no enc_key provided, none embedded in the file, and none configured on this agent")

    from services import agent_backup
    try:
        archive_bytes = agent_backup.decrypt_archive(envelope, key)
    except Exception as e:
        raise HTTPException(400, f"could not decrypt backup — wrong key, or corrupted/wrong file? ({type(e).__name__}: {e})")
    try:
        agent_backup.stage_restore(archive_bytes)
    except ValueError as e:
        raise HTTPException(400, str(e))

    # Give the HTTP response time to flush before the process exits — same
    # pattern as services/updater.py's self-update.
    asyncio.get_event_loop().call_later(3.0, lambda: os._exit(0))
    return {"ok": True, "staged": True, "restarting": True}


@router.post("/crypto/rotate-key")
async def post_rotate_key(session: dict = Depends(require_login)):
    """Admin-only, even though router-level RBAC already blocks viewer-role
    writes — this is sensitive enough to check explicitly rather than rely
    only on the generic method-based gate."""
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    result = crypto_svc.rotate_key()
    return {"ok": True, **result}


@router.get("/supply-chain/status")
async def get_supply_chain_status():
    from services import supply_chain
    return supply_chain.status()


@router.post("/supply-chain/run")
async def post_supply_chain_run(session: dict = Depends(require_login)):
    """Admin-only, manual trigger — mirrors /backup/run's shape."""
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    from services import supply_chain
    return await supply_chain.run_scan()


@router.get("/versions/status")
async def get_version_status():
    """For every device — returns its current version and upgrade recommendation."""
    latest = await ver_svc.fetch_latest()
    cache_info = ver_svc.cache_info()
    with SessionLocal() as db:
        devices = db.execute(select(Device)).scalars().all()
        result = []
        for d in devices:
            target = ver_svc.pick_target(d.ros_version or "", latest)
            result.append({
                "id": d.id,
                "ip": d.ip,
                "name": d.name,
                "identity": d.identity,
                "current": d.ros_version,
                "target": target,
            })
    return {
        "latest": latest,
        "devices": result,
        "fetch_status": cache_info,
    }


@router.post("/versions/refresh")
async def force_refresh_versions():
    """Force re-fetch of latest versions from upgrade.mikrotik.com (bypass cache)."""
    data = await ver_svc.fetch_latest(force=True)
    return {"latest": data, "fetch_status": ver_svc.cache_info()}


# ── Critical log aggregator ──────────────────────────────────────────────────
# Live view — never stored. Cached in-memory 60s to avoid flooding devices.
_crit_cache: dict = {"data": [], "fetched_at": 0}
# TTL long enough that uplink cycles (every 2 min) don't refetch — otherwise
# every heartbeat generates login/logout entries in every device's log.
# Manual refresh from viewer's Dashboard still bypasses via the refresh button
# (it invalidates the query but hits the same cache; devices only get polled
# when this window elapses).
_CRIT_TTL = int(os.environ.get("MIKROMANAGER_CRIT_LOGS_TTL", "3600"))


@router.get("/critical-logs")
async def get_critical_logs(limit: int = 20):
    """Aggregate latest critical log entries across all devices with credentials.
    Live read — nothing stored. Cached server-side for 60s."""
    now = time.time()
    if (now - _crit_cache["fetched_at"]) < _CRIT_TTL:
        return _crit_cache["data"][:limit]

    with SessionLocal() as db:
        rows = db.execute(
            select(Device, Credential)
            .join(Credential, Device.credential_id == Credential.id)
        ).all()
        devices_creds = [(d, c) for d, c in rows]

    results = []
    sem = asyncio.Semaphore(8)  # avoid hammering many devices at once

    async def fetch_one(device, cred):
        async with sem:
            try:
                client = MikrotikClient(
                    device.ip, cred.username, decrypt(cred.password_enc),
                    api_port=device.api_port, web_port=device.web_port,
                    snmp_community=decrypt(cred.snmp_community_enc) if cred.snmp_community_enc else None,
                    snmp_port=device.snmp_port or 161,
                )
                logs = await asyncio.wait_for(client.get_logs(limit=200), timeout=5)
            except Exception:
                return
            device_label = device.identity or device.name or device.ip
            for entry in logs:
                topics = (entry.get("topics") or "").lower()
                if "critical" in topics or "error" in topics:
                    results.append({
                        "device_id": device.id,
                        "device_ip": device.ip,
                        "device_label": device_label,
                        "time": entry.get("time"),
                        "topics": entry.get("topics"),
                        "message": entry.get("message"),
                    })

    await asyncio.gather(*[fetch_one(d, c) for d, c in devices_creds])

    # Sort newest first by time string. Mikrotik time may be "HH:MM:SS" (today)
    # or "MMM/DD HH:MM:SS" (older). Sorting lexicographically reverse gives
    # roughly correct ordering for entries in the same day; dated entries get
    # mixed but that's acceptable for a 20-entry summary.
    results.sort(key=lambda x: (x.get("time") or ""), reverse=True)

    _crit_cache["data"] = results
    _crit_cache["fetched_at"] = now
    return results[:limit]


# ── Uplink (central server integration) ──────────────────────────────────────

class UplinkConfig(BaseModel):
    url: str
    tenant: str
    api_key: str
    interval_sec: int = 120
    enc_key: str = ""  # base64 32 bytes; empty = no E2E (NOT recommended)


@router.get("/uplink/status")
async def uplink_status():
    return uplink_svc.status()


@router.post("/uplink/config")
async def uplink_configure(cfg: UplinkConfig):
    return uplink_svc.configure(
        url=cfg.url.rstrip("/"),
        tenant=cfg.tenant,
        api_key=cfg.api_key,
        interval_sec=cfg.interval_sec,
        enc_key=cfg.enc_key,
    )


@router.post("/uplink/generate-enc-key")
async def uplink_generate_enc_key():
    """Generate a fresh AES-256-GCM key (base64). Show ONCE to user — they
    must save it manually and configure the viewer with the same key."""
    return {"enc_key": uplink_svc.generate_enc_key()}


@router.get("/uplink/enc-key")
async def uplink_get_enc_key(session: dict = Depends(require_login)):
    """Recover the currently-configured enc_key — e.g. the user generated
    one, forgot to save it, and now needs it for a viewer/phone setup.
    Gated by the same require_login as the rest of this router; OVH never
    sees this value regardless. Administrators only: with this key anyone can read every end-to-end encrypted snapshot of this
    tenant, and a read-only (viewer) account may otherwise call any GET."""
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")
    return {"enc_key": uplink_svc.get_enc_key()}


# ── PRTG connector (monitoring aggregation — see doktorat plan §3.4/§4) ──────

class PrtgConfig(BaseModel):
    url: str
    api_token: str = ""  # empty = keep existing (see prtg_client.configure)
    verify_ssl: bool = True


@router.get("/prtg/status")
async def prtg_status():
    return prtg_svc.status()


@router.post("/prtg/config")
async def prtg_configure(cfg: PrtgConfig):
    return prtg_svc.configure(url=cfg.url, api_token=cfg.api_token, verify_ssl=cfg.verify_ssl)


@router.post("/prtg/test")
async def prtg_test():
    """Read-only ping (1 sensor row) — never mutates PRTG state."""
    return await prtg_svc.test_connection()


# ── Dell TechDirect warranty (3.95, services/dell_warranty.py) ──────────────

class DellWarrantyConfig(BaseModel):
    client_id: str = ""
    client_secret: str = ""  # empty = keep the stored one


def _admin(session: dict) -> None:
    if session.get("role") != "admin":
        raise HTTPException(403, "admin role required")


@router.get("/dell-warranty/status")
async def dell_warranty_status():
    from services import dell_warranty
    return dell_warranty.status()


@router.post("/dell-warranty/config")
async def dell_warranty_configure(cfg: DellWarrantyConfig, session: dict = Depends(require_login)):
    _admin(session)
    from services import dell_warranty
    return dell_warranty.configure(client_id=cfg.client_id, client_secret=cfg.client_secret)


@router.post("/dell-warranty/test")
async def dell_warranty_test(session: dict = Depends(require_login)):
    """Gets a token only - asks Dell about no device."""
    _admin(session)
    from services import dell_warranty
    return await dell_warranty.test_connection()


@router.post("/dell-warranty/run")
async def dell_warranty_run(session: dict = Depends(require_login)):
    """Asks about every Dell service tag now (not only the due ones)."""
    _admin(session)
    from services import dell_warranty
    return await dell_warranty.run(force=True, trigger="manual")


# ── Check_MK connector (monitoring aggregation — see doktorat plan §3.4/§4) ──

class CheckmkConfig(BaseModel):
    url: str
    site: str
    username: str
    secret: str = ""  # empty = keep existing (see checkmk_client.configure)
    verify_ssl: bool = True


@router.get("/checkmk/status")
async def checkmk_status():
    return checkmk_svc.status()


@router.post("/checkmk/config")
async def checkmk_configure(cfg: CheckmkConfig):
    return checkmk_svc.configure(url=cfg.url, site=cfg.site, username=cfg.username,
                                  secret=cfg.secret, verify_ssl=cfg.verify_ssl)


@router.post("/checkmk/test")
async def checkmk_test():
    """GET the API root only — never mutates Checkmk state."""
    return await checkmk_svc.test_connection()


# ── Wazuh connector (monitoring aggregation — alert stream only, see
# services/wazuh_client.py's docstring for why vulnerability/SCA/inventory
# are deliberately NOT pulled from here) ─────────────────────────────────

class WazuhConfig(BaseModel):
    indexer_url: str
    indexer_username: str
    indexer_password: str = ""  # empty = keep existing (see wazuh_client.configure)
    verify_ssl: bool = True


@router.get("/wazuh/status")
async def wazuh_status():
    return wazuh_svc.status()


@router.post("/wazuh/config")
async def wazuh_configure(cfg: WazuhConfig):
    return wazuh_svc.configure(indexer_url=cfg.indexer_url, indexer_username=cfg.indexer_username,
                                indexer_password=cfg.indexer_password, verify_ssl=cfg.verify_ssl)


@router.post("/wazuh/test")
async def wazuh_test():
    """GET the indexer root only — never mutates Wazuh state."""
    return await wazuh_svc.test_connection()


# ── ManageEngine ServiceDesk Plus connector (on-premise, NIS2/KSC incident
# and request register — see services/servicedesk_client.py's docstring)
# ─────────────────────────────────────────────────────────────────────────

class ServicedeskRule(BaseModel):
    enabled: bool = False
    delay_min: int = 5


class ServicedeskRules(BaseModel):
    wan: ServicedeskRule = ServicedeskRule()
    service: ServicedeskRule = ServicedeskRule()
    idrac: ServicedeskRule = ServicedeskRule()


class ServicedeskTicketFields(BaseModel):
    request_type: str = "Incident"
    priority: str = ""
    urgency: str = ""
    category: str = ""
    closure_code: str = "Success"
    requester: str = ""
    extra: str = ""


class ServicedeskConfig(BaseModel):
    url: str
    authtoken: str = ""  # empty = keep existing (see servicedesk_client.configure)
    verify_ssl: bool = True
    rules: Optional[ServicedeskRules] = None                   # which outages open a ticket (None = leave as is)
    ticket: Optional[ServicedeskTicketFields] = None
    close_on_recovery: Optional[bool] = None


@router.get("/servicedesk/status")
async def servicedesk_status():
    return servicedesk_svc.status()


@router.post("/servicedesk/config")
async def servicedesk_configure(cfg: ServicedeskConfig):
    try:
        return servicedesk_svc.configure(url=cfg.url, authtoken=cfg.authtoken, verify_ssl=cfg.verify_ssl,
                                         rules=cfg.rules.model_dump() if cfg.rules else None,
                                         ticket=cfg.ticket.model_dump() if cfg.ticket else None, close_on_recovery=cfg.close_on_recovery)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.get("/servicedesk/tickets")
async def servicedesk_tickets(limit: int = 50):
    """The outages that opened (or are about to open) tickets, and how each ended."""
    from services import servicedesk_tickets as sdt
    return {"tickets": sdt.list_tickets(limit)}


@router.post("/servicedesk/test-ticket")
async def servicedesk_test_ticket():
    """Creates a test ticket and closes it again, reporting every step - the way to check that creating and closing work in this help desk."""
    from services import servicedesk_tickets as sdt
    return await sdt.test_ticket()


@router.post("/servicedesk/test")
async def servicedesk_test():
    """GET 1 request row only — never mutates SDP state."""
    return await servicedesk_svc.test_connection()


# ── ManageEngine Endpoint Central connector (on-premise — client workstation
# patch/inventory state, see services/endpointcentral_client.py) ─────────────

class EndpointCentralConfig(BaseModel):
    url: str
    username: str
    password: str = ""  # empty = keep existing
    auth_type: str = "local_authentication"
    domain: str = ""
    verify_ssl: bool = True
    totp_secret: str = ""  # empty = keep existing; only for accounts with 2FA


class EndpointCentralSampleIn(BaseModel):
    path: str


@router.get("/endpointcentral/status")
async def endpointcentral_status():
    return endpointcentral_svc.status()


@router.post("/endpointcentral/config")
async def endpointcentral_configure(cfg: EndpointCentralConfig):
    return endpointcentral_svc.configure(
        url=cfg.url, username=cfg.username, password=cfg.password,
        auth_type=cfg.auth_type, domain=cfg.domain, verify_ssl=cfg.verify_ssl,
        totp_secret=cfg.totp_secret)


@router.post("/endpointcentral/test")
async def endpointcentral_test():
    """Login only — never mutates Endpoint Central state."""
    return await endpointcentral_svc.test_connection()


@router.post("/endpointcentral/sample")
async def endpointcentral_sample(body: EndpointCentralSampleIn):
    """Read-only GET of one /api/ path, raw (truncated) body returned — for
    confirming real response shapes before building pages on them."""
    return await endpointcentral_svc.fetch_sample(body.path)


@router.get("/endpointcentral/sync")
async def endpointcentral_sync_status():
    """The hourly read-only sync (services/endpointcentral_sync.py): last pass and the computers read."""
    from services import endpointcentral_sync
    return endpointcentral_sync.status()


@router.post("/endpointcentral/sync")
async def endpointcentral_sync_run(session: dict = Depends(require_login)):
    """One pass now. Only GET requests to Endpoint Central."""
    _admin(session)
    from services import endpointcentral_sync
    return await endpointcentral_sync.run(trigger="manual")


@router.get("/changelog")
async def get_changelog():
    """In-app "Historia zmian" view — every entry ever added to
    CHANGELOG.md, newest first. current_version is the same value this
    agent reports to Central in its snapshot (services/changelog.py is
    the single source both read from)."""
    entries = changelog_svc.get_entries()
    return {"current_version": changelog_svc.current_version(), "entries": entries}


# ── Self-version + self-updater ──────────────────────────────────────────────

@router.get("/self-version")
async def self_version():
    """Return local git info so the viewer can compare against tenant agents."""
    return updater_svc.read_git_info()


@router.get("/updater/status")
async def updater_status():
    return updater_svc.status()


@router.post("/updater/run")
async def updater_run(restart: bool = True):
    """Manually trigger update on THIS agent (dev/testing).
    In production, updates should be initiated from the central viewer."""
    import asyncio as _a
    _a.create_task(updater_svc.perform_update(restart_supervisor=restart))
    return {"started": True}


# ── Central proxy (viewer → localhost → OVH) ─────────────────────────────────
# Browsers may fail to fetch the OVH API directly when:
#   - Corporate antivirus (Norton, Kaspersky, ESET) does TLS interception and
#     breaks CORS preflight responses.
#   - Custom DNS / proxy injects errors into cross-origin requests.
# Proxying through our local backend sidesteps both — the browser only talks
# to localhost, and Python's aiohttp does clean TLS to OVH.

_CENTRAL_PROXY_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "data", "central_proxy.json"
)


def _load_allowed_host() -> str:
    import json
    if not os.path.exists(_CENTRAL_PROXY_CONFIG_PATH):
        return ""
    try:
        with open(_CENTRAL_PROXY_CONFIG_PATH) as f:
            return (json.load(f) or {}).get("allowed_host", "")
    except Exception:
        return ""


def _save_allowed_host(host: str) -> None:
    import json
    os.makedirs(os.path.dirname(_CENTRAL_PROXY_CONFIG_PATH), exist_ok=True)
    with open(_CENTRAL_PROXY_CONFIG_PATH, "w") as f:
        json.dump({"allowed_host": host}, f)


@router.get("/central-proxy/allowed-host")
async def central_proxy_get_allowed_host():
    return {"allowed_host": _load_allowed_host()}


class AllowedHostIn(BaseModel):
    host: str


@router.post("/central-proxy/allowed-host")
async def central_proxy_set_allowed_host(data: AllowedHostIn):
    """Explicitly (re)pin the central proxy to a hostname — used when
    switching to a different central server."""
    host = data.host.strip().lower()
    if not host or "/" in host or ":" in host:
        raise HTTPException(400, "host must be a bare hostname (no scheme/port/path)")
    _save_allowed_host(host)
    return {"allowed_host": host}


@router.delete("/central-proxy/allowed-host")
async def central_proxy_clear_allowed_host():
    """Clear the pin — next proxied request re-pins via trust-on-first-use."""
    _save_allowed_host("")
    return {"allowed_host": ""}


async def _central_proxy_forward(request: Request, upstream: str, method: str):
    if not upstream.startswith("https://"):
        raise HTTPException(400, "upstream must be HTTPS")

    from urllib.parse import urlparse
    hostname = (urlparse(upstream).hostname or "").lower()
    if not hostname:
        raise HTTPException(400, "upstream must include a hostname")

    allowed_host = _load_allowed_host()
    if not allowed_host:
        # trust-on-first-use pinning, but only an administrator may pin: otherwise any logged-in account could pin an arbitrary
        # HTTPS host and have the Central Authorization header (the Central password) forwarded to it
        if (getattr(request.state, "session", None) or {}).get("role") != "admin":
            raise HTTPException(403, "the central host is not pinned yet - an administrator has to open Central first")
        _save_allowed_host(hostname)
    elif hostname != allowed_host:
        raise HTTPException(
            403,
            f"upstream host '{hostname}' is not the pinned central host "
            f"('{allowed_host}') — clear it via DELETE /api/system/central-proxy/allowed-host "
            "if you intentionally switched central servers",
        )

    import aiohttp
    params = {k: v for k, v in request.query_params.items() if k != "upstream"}
    auth = request.headers.get("authorization", "")
    body = None
    headers = {"Authorization": auth}
    totp = request.headers.get("x-totp")
    if totp:
        headers["X-Totp"] = totp
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        body = await request.body()
        ct = request.headers.get("content-type")
        if ct:
            headers["Content-Type"] = ct

    try:
        timeout = aiohttp.ClientTimeout(total=20)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(
                method, upstream, params=params, headers=headers, data=body,
            ) as resp:
                data = await resp.read()
                from fastapi.responses import Response
                return Response(
                    content=data,
                    status_code=resp.status,
                    media_type=resp.content_type or "application/json",
                )
    except aiohttp.ClientError as e:
        raise HTTPException(502, f"Proxy upstream error: {type(e).__name__}: {e}")
    except asyncio.TimeoutError:
        raise HTTPException(504, "Upstream timeout")


@router.get("/central-proxy")
async def central_proxy_get(request: Request, upstream: str):
    return await _central_proxy_forward(request, upstream, "GET")


@router.post("/central-proxy")
async def central_proxy_post(request: Request, upstream: str):
    return await _central_proxy_forward(request, upstream, "POST")


@router.delete("/central-proxy")
async def central_proxy_delete(request: Request, upstream: str):
    return await _central_proxy_forward(request, upstream, "DELETE")


@router.post("/uplink/send-now")
async def uplink_send_now():
    """Force one snapshot send right now (for testing)."""
    return await uplink_svc.send_now()
