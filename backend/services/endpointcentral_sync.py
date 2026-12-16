"""
Endpoint Central (ManageEngine, on-premise) -> the inventory, once an hour (3.96). Read-only: only GET requests, nothing is changed in
Endpoint Central.

What it reads (REST API 1.4, the login of services/endpointcentral_client.py, a new token every pass):
  som/computers          the computers with an Endpoint Central agent: name, domain, address, system, when the agent last reported;
  patch/allsystems       per computer: the patch state (the counts of missing / installed / failed patches, the health);
  inventory/scancomputers  per computer: the inventory scan (system, version, when scanned);
every list page by page (PAGE_LIMIT rows a page, at most MAX_PAGES pages).

What it does with it:
  1. data/endpointcentral_state.json keeps every computer by its resource id: the fields read and when;
  2. a computer is joined to an asset by name (the NetBIOS name, case and domain suffix ignored; when two assets carry the name, by
     address too), or by address alone when it has no name;
  3. the asset gets the read state in details["endpoint_central"] (a section of the "Sprzęt" tab of its card), and its empty
     "system", "version", "maker", "model" and "serial" are filled - ONLY empty ones: a value from a scan of the agent or typed in by
     the operator is never overwritten, and a later credentialed scan replaces these. Every filled field is a row of the asset's
     history (source "endpoint_central").

NOT verified against a live Endpoint Central in this environment: the paths are the documented API 1.4 ones and the response is read
tolerantly - the rows are the first list found in "message_response", each field is looked up under the several names the
documentation and the versions use, and an answer with "status":"error" counts as an error. Each pass records which fields the
answers actually had (last_run.sources.<name>.fields), so the real shape can be checked on the panel after the first run.
"""
import asyncio
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from services import endpointcentral_client as ec

LOOP_SEC = int(os.environ.get("MIKROTIK_EC_SYNC_MIN", "60")) * 60
FIRST_DELAY_SEC = 300
PAGE_LIMIT = 500
MAX_PAGES = 40
SOURCE = "endpoint_central"
SOURCES = {
    "computers": "/api/1.4/som/computers",
    "patch": "/api/1.4/patch/allsystems",
    "inventory": "/api/1.4/inventory/scancomputers",
}

_STATE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "endpointcentral_state.json")
_running = False

# the names a field goes by (documentation, versions); the first one present wins
_F = {
    "id": ("resource_id", "resourceid", "computer_id"),
    "name": ("resource_name", "computer_name", "name", "full_name"),
    "domain": ("domain_netbios_name", "domain_name", "domain"),
    "ip": ("ip_address", "ipaddress", "ip"),
    "mac": ("mac_address", "macaddress"),
    "os": ("os_name", "os", "osname"),
    "os_version": ("os_version", "osversion", "version"),
    "service_pack": ("service_pack", "os_service_pack"),
    "manufacturer": ("manufacturer", "device_manufacturer", "computer_manufacturer"),
    "model": ("device_model", "model", "computer_model"),
    "serial": ("serial_number", "serialnumber", "service_tag"),
    "agent_version": ("agent_version",),
    "last_contact": ("agent_last_contact_time", "last_contact_time", "agent_last_bootup_time"),
    "live": ("computer_live_status", "live_status"),
    "last_scan": ("last_successful_scan", "last_scan_time", "computer_status_update_time", "last_sync_time"),
    "health": ("resource_health_status", "health_status", "patch_health"),
    "missing": ("missing_patches", "missing_patch_count", "missing_count"),
    "installed": ("installed_patches", "installed_patch_count", "installed_count"),
    "failed": ("failed_patches", "failed_patch_count", "failed_count"),
    "critical": ("critical_patch_count", "affected_critical_patch_count", "missing_critical_patches"),
    "important": ("important_patch_count", "affected_important_patch_count", "missing_important_patches"),
    "user": ("last_logged_on_user", "logged_on_users", "last_logon_user", "owner_name"),
}
_HEALTH = {"1": "healthy", "2": "vulnerable", "3": "highly_vulnerable", "0": "unknown"}
_FILL = (("os_name", "os"), ("os_version", "os_version"), ("manufacturer", "manufacturer"), ("model", "model"), ("serial", "serial"))
_NO_SERIAL = re.compile(r"^(to be filled.*|default( string)?|system serial number|none|n/?a|0+|-+|\s*)$", re.I)


# ── reading the answers ─────────────────────────────────────────────────────

def rows_of(answer: Any) -> Tuple[List[dict], Optional[int]]:
    """The rows (the first list of objects under message_response, at any depth) and the total the answer gives, if any."""
    resp = answer.get("message_response") if isinstance(answer, dict) else None
    if resp is None:
        resp = answer
    total = None
    if isinstance(resp, dict):
        for k in ("total", "total_count", "totalrecords"):
            if isinstance(resp.get(k), (int, str)) and str(resp.get(k)).isdigit():
                total = int(resp[k])
                break

    def find(o):
        if isinstance(o, list):
            return o if o and all(isinstance(x, dict) for x in o) else (o if o == [] else None)
        if isinstance(o, dict):
            for v in o.values():
                got = find(v)
                if got is not None:
                    return got
        return None
    return (find(resp) or []), total


def is_error(answer: Any) -> Optional[str]:
    if isinstance(answer, dict) and str(answer.get("status", "")).lower() == "error":
        return str(answer.get("error_description") or answer.get("error_code") or answer.get("message") or "error")[:200]
    return None


def _pick(row: dict, key: str):
    low = {str(k).lower(): v for k, v in row.items()}
    for k in _F[key]:
        v = low.get(k)
        if v not in (None, "", "--", "-", "N/A", "n/a"):
            return v
    return None


def _when(v) -> Optional[str]:
    """Endpoint Central gives times as epoch milliseconds (sometimes as text) or as a date string; ISO UTC out."""
    if v is None:
        return None
    try:
        n = float(v)
        if n > 1e11:
            n /= 1000.0
        if n <= 0:
            return None
        return datetime.fromtimestamp(n, tz=timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
    except (TypeError, ValueError):
        return str(v)[:40]


def _int(v) -> Optional[int]:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def normalize(row: dict, kind: str) -> dict:
    out: Dict[str, Any] = {}
    for key in ("id", "name", "domain", "ip", "mac", "os", "os_version", "service_pack", "manufacturer", "model", "serial",
                "agent_version", "user"):
        v = _pick(row, key)
        if v is not None:
            out[key] = str(v).strip()[:120]
    if out.get("serial") and _NO_SERIAL.match(out["serial"]):
        out.pop("serial")
    for key in ("last_contact", "last_scan"):
        v = _when(_pick(row, key))
        if v:
            out[key] = v
    if kind == "computers":
        live = _pick(row, "live")
        if live is not None:
            out["live"] = str(live) in ("1", "true", "True", "live", "online")
    if kind == "patch":
        for key in ("missing", "installed", "failed", "critical", "important"):
            n = _int(_pick(row, key))
            if n is not None:
                out[key] = n
        h = _pick(row, "health")
        if h is not None:
            out["health"] = _HEALTH.get(str(h), str(h)[:30])
    return out


def merge(state: dict, kind: str, rows: List[dict], now: str) -> int:
    """Folds one source's rows into state["computers"] (by resource id, else by name). Returns the rows taken."""
    comps = state.setdefault("computers", {})
    n = 0
    for row in rows:
        r = normalize(row, kind)
        key = r.get("id") or ("name:" + r["name"].lower() if r.get("name") else None)
        if not key:
            continue
        c = comps.setdefault(str(key), {})
        for k, v in r.items():
            if k == "id":
                continue
            c[k] = v
        c.setdefault("seen", {})[kind] = now
        n += 1
    return n


# ── joining to the assets ───────────────────────────────────────────────────

def _short(name: Optional[str]) -> str:
    return (name or "").strip().split(".")[0].lower()


def match(comps: Dict[str, dict], assets: List[Tuple[int, Optional[str], Optional[str]]]) -> Dict[str, int]:
    """{computer key: asset id} from (asset id, name, ip). A name carried by one asset joins; by two or more, only together with the
    address; no name - by an address carried by one asset only."""
    by_name: Dict[str, List[Tuple[int, Optional[str]]]] = {}
    by_ip: Dict[str, List[int]] = {}
    for aid, name, ip in assets:
        if _short(name):
            by_name.setdefault(_short(name), []).append((aid, ip))
        if ip:
            by_ip.setdefault(ip, []).append(aid)
    out: Dict[str, int] = {}
    used = set()
    for key, c in comps.items():
        hit = None
        cands = by_name.get(_short(c.get("name")), [])
        if len(cands) == 1:
            hit = cands[0][0]
        elif len(cands) > 1 and c.get("ip"):
            same = [aid for aid, ip in cands if ip == c["ip"]]
            hit = same[0] if len(same) == 1 else None
        elif not cands and not _short(c.get("name")) and c.get("ip") and len(by_ip.get(c["ip"], [])) == 1:
            hit = by_ip[c["ip"]][0]
        if hit is not None and hit not in used:
            out[key] = hit
            used.add(hit)
    return out


def card(c: dict, synced_at: str) -> dict:
    keep = ("name", "domain", "ip", "os", "os_version", "service_pack", "agent_version", "last_contact", "live", "last_scan", "health",
            "missing", "installed", "failed", "critical", "important", "user")
    d = {k: c[k] for k in keep if k in c}
    d["synced_at"] = synced_at
    return d


def apply(state: dict, now: str) -> Tuple[int, int, int]:
    """Writes into the assets. Returns (matched, assets with a filled field, fields filled)."""
    from sqlalchemy import select
    from models.database import SessionLocal, Asset
    from services import identity
    comps = state.get("computers") or {}
    matched = touched = filled = 0
    with SessionLocal() as db:
        rows = [a for a in db.execute(select(Asset)).scalars().all() if a.state not in ("decommissioned", "replaced_by", "ignore")]
        pairs = match(comps, [(a.id, a.name, a.ip) for a in rows])
        by_id = {a.id: a for a in rows}
        for key, aid in pairs.items():
            a, c = by_id[aid], comps[key]
            c["asset_id"] = aid
            matched += 1
            try:
                det = json.loads(a.details) if a.details else {}
                det = det if isinstance(det, dict) else {}
            except Exception:
                det = {}
            det[SOURCE] = card(c, now)
            a.details = json.dumps(det)
            n = 0
            for field, src in _FILL:
                v = c.get(src)
                if v and not getattr(a, field):
                    identity.history(db, a.id, field, None, v, SOURCE)
                    setattr(a, field, v[:200])
                    n += 1
            filled += n
            touched += bool(n)
        for key, c in comps.items():
            if key not in pairs:
                c.pop("asset_id", None)
        db.commit()
    return matched, touched, filled


# ── state ───────────────────────────────────────────────────────────────────

def _load_state() -> dict:
    try:
        with open(_STATE_PATH, encoding="utf-8") as f:
            s = json.load(f)
        if isinstance(s, dict):
            s.setdefault("computers", {})
            return s
    except Exception:
        pass
    return {"computers": {}}


def _save_state(s: dict) -> None:
    os.makedirs(os.path.dirname(_STATE_PATH), exist_ok=True)
    tmp = _STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(tmp, _STATE_PATH)


# ── one pass ────────────────────────────────────────────────────────────────

async def _get_all(session, token: str, path: str) -> Tuple[List[dict], List[str]]:
    import aiohttp
    rows: List[dict] = []
    fields: set = set()
    for page in range(1, MAX_PAGES + 1):
        async with session.get(f"{ec._config['url']}{path}", params={"page": page, "pagelimit": PAGE_LIMIT},
                               headers={"Authorization": token}, timeout=aiohttp.ClientTimeout(total=60)) as r:
            text = await r.text()
            if r.status != 200:
                raise RuntimeError(f"HTTP {r.status}: {text[:200]}")
        answer = json.loads(text)
        err = is_error(answer)
        if err:
            raise RuntimeError(err)
        got, total = rows_of(answer)
        for x in got[:3]:
            fields.update(str(k) for k in x.keys())
        rows.extend(got)
        if len(got) < PAGE_LIMIT or (total is not None and len(rows) >= total):
            break
    return rows, sorted(fields)[:80]


async def run(trigger: str = "scheduled") -> dict:
    global _running
    if not ec.is_configured():
        return {"ok": False, "error": "not configured"}
    if _running:
        return {"ok": False, "error": "already running"}
    _running = True
    state = _load_state()
    now = datetime.utcnow().isoformat(timespec="seconds")
    summary: Dict[str, Any] = {"started_at": now, "trigger": trigger, "outcome": "ok", "error": None, "sources": {},
                               "computers": 0, "matched": 0, "assets_filled": 0, "fields_filled": 0}
    try:
        login = await ec.login()
        if not login.get("ok"):
            raise RuntimeError(f"login: {login.get('error')}")
        import aiohttp
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ec._config["verify_ssl"])) as s:
            for kind, path in SOURCES.items():
                try:
                    rows, fields = await _get_all(s, login["token"], path)
                    summary["sources"][kind] = {"ok": True, "rows": merge(state, kind, rows, now), "fields": fields}
                except Exception as e:
                    summary["sources"][kind] = {"ok": False, "error": str(e)[:300]}
        if not any(v.get("ok") for v in summary["sources"].values()):
            raise RuntimeError("; ".join(f"{k}: {v.get('error')}" for k, v in summary["sources"].items()))
        if not all(v.get("ok") for v in summary["sources"].values()):
            summary["outcome"] = "partial"
        summary["computers"] = len(state["computers"])
        m, t, f = await asyncio.get_event_loop().run_in_executor(None, apply, state, now)
        summary.update(matched=m, assets_filled=t, fields_filled=f)
    except Exception as e:
        summary["outcome"], summary["error"] = "error", str(e)[:300]
    finally:
        summary["finished_at"] = datetime.utcnow().isoformat(timespec="seconds")
        state["last_run"] = summary
        try:
            _save_state(state)
        except Exception as e:
            print(f"[endpointcentral_sync] state save error: {e}")
        _running = False
    return {"ok": summary["outcome"] != "error", **summary}


def status() -> dict:
    state = _load_state()
    items = []
    for key, c in sorted(state.get("computers", {}).items(), key=lambda kv: (kv[1].get("name") or "").lower()):
        items.append({"key": key, "asset_id": c.get("asset_id"), **card(c, "")})
    for it in items:
        it.pop("synced_at", None)
    return {"enabled": ec.is_configured(), "interval_min": LOOP_SEC // 60, "running": _running,
            "last_run": state.get("last_run"), "items": items[:1000]}


# ── loop ────────────────────────────────────────────────────────────────────

_task: Optional[asyncio.Task] = None


async def _loop():
    await asyncio.sleep(FIRST_DELAY_SEC)
    while True:
        try:
            if ec.is_configured():
                await run()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[endpointcentral_sync] run error: {e}")
        await asyncio.sleep(LOOP_SEC)


def start():
    global _task
    if _task is None:
        _task = asyncio.get_event_loop().create_task(_loop())


def stop():
    global _task
    if _task:
        _task.cancel()
        _task = None
