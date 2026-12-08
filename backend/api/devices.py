from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import select, delete
from pydantic import BaseModel
from typing import Optional, List, Callable, Awaitable
from datetime import datetime
import asyncio
import csv
import io
import aiohttp
from models.database import Device, Credential, get_db
from services.crypto import decrypt
from services import mikrotik_client

router = APIRouter(prefix="/api/devices", tags=["devices"])


class DeviceCreate(BaseModel):
    ip: str
    name: Optional[str] = None
    api_port: int = 8728
    ssh_port: int = 22
    web_port: int = 80
    credential_id: Optional[int] = None
    notes: Optional[str] = None


class DeviceUpdate(BaseModel):
    name: Optional[str] = None
    credential_id: Optional[int] = None
    notes: Optional[str] = None
    x_pos: Optional[float] = None
    y_pos: Optional[float] = None
    owner: Optional[str] = None
    criticality: Optional[str] = None
    iface_mbps_threshold: Optional[float] = None
    drp_exclude: Optional[bool] = None


class DeviceOut(BaseModel):
    id: int
    ip: str
    name: Optional[str]
    mac: Optional[str]
    model: Optional[str]
    ros_version: Optional[str]
    board_name: Optional[str]
    identity: Optional[str]
    api_port: int
    ssh_port: int
    web_port: int
    snmp_port: Optional[int] = 161
    has_api: bool
    has_ssh: bool
    has_web: bool
    has_snmp: Optional[bool] = False
    vendor: Optional[str] = "mikrotik"
    credential_id: Optional[int]
    last_seen: Optional[datetime]
    online: bool
    mgmt_ok: Optional[bool] = None   # False while online: answers ping / SNMP, but no management port answers from this agent
    notes: Optional[str]
    x_pos: float
    y_pos: float
    owner: Optional[str] = None
    criticality: Optional[str] = None
    mem_used_pct: Optional[float] = None
    disk_used_pct: Optional[float] = None
    cpu_load_pct: Optional[int] = None
    last_resources_check_at: Optional[datetime] = None
    iface_mbps_threshold: Optional[float] = None
    wan_status: Optional[str] = None  # "up" | "down" | "disabled" (3.94.15: switched off on the router) | None (no known WAN iface)
    wan_iface: Optional[str] = None
    drp_exclude: Optional[bool] = False
    auth_refused: Optional[list] = None   # 3.94.11: the ways in this router refuses the agent's login now (mikrotik_client.auth_refused)

    class Config:
        from_attributes = True


class IfaceThresholdIn(BaseModel):
    # Explicit null clears it (switches interface_overload checking back
    # off) — a plain DeviceUpdate can't do that: update_device() below
    # uses exclude_none=True so a null there is silently ignored, same as
    # every other field on that endpoint.
    mbps: Optional[float] = None


@router.get("", response_model=List[DeviceOut])
async def list_devices(db: Session = Depends(get_db)):
    from services import edge_discovery
    devices = db.execute(select(Device)).scalars().all()
    wan_status = edge_discovery.get_wan_link_status()
    out = []
    for d in devices:
        item = DeviceOut.model_validate(d)
        item.auth_refused = mikrotik_client.auth_refused(d.ip) or None
        info = wan_status.get(d.id)
        if info:
            item.wan_status = info["status"]
            item.wan_iface = info["iface"]
        out.append(item)
    return out


@router.post("", response_model=DeviceOut)
async def add_device(data: DeviceCreate, db: Session = Depends(get_db)):
    device = Device(**data.model_dump())
    db.add(device)
    db.commit()
    db.refresh(device)
    return device


def _csv_safe(value) -> str:
    """Same OWASP CSV/formula-injection mitigation as vuln_scan.py's
    _csv_safe — owner/notes are free-text user input, so a value starting
    with =, +, -, @, tab, or CR gets neutralized before it can be
    interpreted as a formula by Excel/Sheets."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@router.get("/export")
async def export_devices(db: Session = Depends(get_db)):
    """CSV asset inventory export (ISO 27001 A.5.9) — one row per device
    with owner/criticality plus compliance status, reusing the same
    per-device classification as the firmware compliance report so the two
    views never disagree about what "compliant" means.

    Registered ABOVE /{device_id} so "export" is never swallowed as a
    (non-integer) device_id path parameter."""
    from services import firmware_status, versions as ver_svc

    devices = db.execute(select(Device)).scalars().all()
    latest = await ver_svc.fetch_latest()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ip", "name", "identity", "model", "vendor", "owner", "criticality",
        "ros_version", "ros_compliance_status", "ros_source",
        "credential_assigned", "online", "last_seen",
    ])
    for d in devices:
        cls = firmware_status._classify_device(d, latest)
        writer.writerow([_csv_safe(v) for v in (
            d.ip, d.name or "", d.identity or "", d.model or "", d.vendor or "",
            d.owner or "", d.criticality or "",
            d.ros_version or "", cls["ros_status"], cls["ros_source"],
            bool(d.credential_id), d.online,
            d.last_seen.isoformat() if d.last_seen else "",
        )])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=asset_inventory.csv"},
    )


@router.get("/{device_id}", response_model=DeviceOut)
async def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Not found")
    item = DeviceOut.model_validate(device)
    item.auth_refused = mikrotik_client.auth_refused(device.ip) or None
    return item


@router.put("/{device_id}", response_model=DeviceOut)
async def update_device(device_id: int, data: DeviceUpdate, db: Session = Depends(get_db)):
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Not found")
    for field, value in data.model_dump(exclude_none=True).items():
        setattr(device, field, value)
    db.commit()
    db.refresh(device)
    mikrotik_client.clear_auth_refused(device.ip)          # 3.94.11: saving the device tries a refused login again at once
    return device


@router.put("/{device_id}/iface-threshold")
async def set_iface_threshold(device_id: int, data: IfaceThresholdIn, db: Session = Depends(get_db)):
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if not device:
        raise HTTPException(404, "Not found")
    device.iface_mbps_threshold = data.mbps
    db.commit()
    return {"iface_mbps_threshold": device.iface_mbps_threshold}


@router.get("/{device_id}/interface-stats")
async def interface_stats(device_id: int, db: Session = Depends(get_db)):
    from models.database import DeviceInterfaceStats
    rows = db.execute(
        select(DeviceInterfaceStats).where(DeviceInterfaceStats.device_id == device_id)
        .order_by(DeviceInterfaceStats.iface_name)
    ).scalars().all()
    return {"interfaces": [{
        "iface_name": r.iface_name, "rx_mbps": r.rx_mbps, "tx_mbps": r.tx_mbps,
        "rx_errors": r.rx_errors, "tx_errors": r.tx_errors,
        "rx_drops": r.rx_drops, "tx_drops": r.tx_drops,
        "last_sample_at": r.last_sample_at.isoformat() if r.last_sample_at else None,
    } for r in rows]}


@router.delete("/{device_id}")
async def delete_device(device_id: int, db: Session = Depends(get_db)):
    db.execute(delete(Device).where(Device.id == device_id))
    db.commit()
    return {"ok": True}


def _get_client(device_id: int, db: Session):
    from services.device_client import build_client
    row = db.execute(
        select(Device, Credential)
        .join(Credential, Device.credential_id == Credential.id)
        .where(Device.id == device_id)
    ).one_or_none()
    if not row:
        dev = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
        if dev and not dev.credential_id:
            raise HTTPException(412, "Urządzenie nie ma przypisanych poświadczeń")
        raise HTTPException(404, "Urządzenie lub poświadczenia nie znalezione")
    device, cred = row
    return build_client(device, cred), device


async def _safe_call(coro_fn: Callable[[], Awaitable]):
    """Execute a Mikrotik client call and translate errors to user-friendly messages."""
    try:
        return await coro_fn()
    except aiohttp.ClientResponseError as e:
        if e.status == 401:
            raise HTTPException(401, "Nieprawidłowe poświadczenia (401)")
        if e.status == 403:
            raise HTTPException(403, "Brak uprawnień użytkownika do tego zasobu (403)")
        if e.status == 404:
            raise HTTPException(404, "Endpoint REST API nie istnieje — RouterOS może być starszy niż v7 lub usługa www jest wyłączona")
        raise HTTPException(502, f"HTTP {e.status} z urządzenia: {e.message}")
    except aiohttp.ClientConnectorError as e:
        raise HTTPException(503, f"Nie można połączyć się z urządzeniem ({e.os_error if hasattr(e, 'os_error') else e})")
    except aiohttp.ServerDisconnectedError:
        raise HTTPException(503, "Urządzenie zamknęło połączenie")
    except asyncio.TimeoutError:
        raise HTTPException(504, "Timeout — urządzenie nie odpowiedziało w ciągu 8s")
    except aiohttp.ClientSSLError as e:
        raise HTTPException(502, f"Błąd SSL: {e}")
    except aiohttp.ClientError as e:
        raise HTTPException(502, f"Błąd HTTP: {type(e).__name__}: {e}")
    except OSError as e:
        raise HTTPException(503, f"Błąd sieciowy: {e}")
    except Exception as e:
        raise HTTPException(500, f"{type(e).__name__}: {e}")


@router.get("/{device_id}/interfaces")
async def get_interfaces(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_interfaces)


@router.get("/{device_id}/addresses")
async def get_addresses(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_ip_addresses)


@router.get("/{device_id}/routes")
async def get_routes(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_routes)


@router.get("/{device_id}/neighbors")
async def get_neighbors(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_neighbors)


@router.get("/{device_id}/firewall")
async def get_firewall(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_firewall_rules)


@router.get("/{device_id}/wireless")
async def get_wireless(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_wireless)


@router.get("/{device_id}/dhcp-leases")
async def get_dhcp_leases(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_dhcp_leases)


@router.get("/{device_id}/tunnels")
async def get_tunnels(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_vpn_tunnels)


@router.get("/{device_id}/resource")
async def get_resource(device_id: int, db: Session = Depends(get_db)):
    client, _ = _get_client(device_id, db)
    return await _safe_call(client.get_resource)


# ── Firmware upgrade ─────────────────────────────────────────────────────────

from pydantic import BaseModel as _PydModel

class BulkUpgradeIn(_PydModel):
    ids: list[int]
    backup: bool = False   # optional — user opts in per operation

@router.post("/{device_id}/firmware/check")
async def firmware_check(device_id: int):
    from services import firmware
    return await firmware.check_updates(device_id)

@router.post("/{device_id}/firmware/backup")
async def firmware_backup(device_id: int):
    from services import firmware
    return await firmware.backup_device(device_id, trigger="manual")

@router.post("/{device_id}/firmware/upgrade")
async def firmware_upgrade(device_id: int, background_tasks: BackgroundTasks, backup: bool = False):
    """Fire-and-forget: triggers optional backup + download-install + reboot polling.
    backup=false (default) skips creating a backup on the device.
    Poll /firmware/status for progress."""
    from services import firmware
    background_tasks.add_task(firmware.upgrade_device, device_id, backup)
    return {"queued": True, "device_id": device_id, "backup": backup}

@router.get("/{device_id}/firmware/status")
async def firmware_status(device_id: int):
    from services import firmware
    return firmware.get_job_status(device_id)

@router.get("/{device_id}/backups")
async def device_backups(device_id: int):
    from services import firmware
    return firmware.list_backups(device_id)

@router.post("/firmware/upgrade-bulk")
async def firmware_upgrade_bulk(payload: BulkUpgradeIn, background_tasks: BackgroundTasks):
    """Queue sequential upgrades of multiple devices in one background task."""
    from services import firmware
    background_tasks.add_task(firmware.upgrade_bulk, payload.ids, payload.backup)
    return {"queued": len(payload.ids), "ids": payload.ids, "backup": payload.backup}

@router.get("/firmware/statuses")
async def firmware_statuses(ids: str = ""):
    """Get status of multiple upgrade jobs at once. ids=1,5,7"""
    from services import firmware
    id_list = [int(x) for x in ids.split(",") if x.strip().isdigit()]
    return {str(did): firmware.get_job_status(did) for did in id_list}
