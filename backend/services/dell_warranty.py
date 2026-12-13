"""
Dell warranty from Dell TechDirect (3.95): the end of the warranty and the ship date of every Dell asset, by its service tag.

What it needs: a TechDirect account with access to the Warranty API (Dell approves the request by hand and gives a client id and a client
secret - OAuth2 client credentials). The secret is kept encrypted with services/crypto, like the other connectors (prtg_client.py).

What it does, once a day (and on "Run now"):
  1. the candidates: assets with a service tag (Asset.serial, 5-7 letters / digits) made by Dell - the manufacturer or the BIOS vendor of the
     hardware scan says Dell, or the asset is a Dell server read over iDRAC. The serial of a workstation comes from the credentialed scan
     (WinRM): an asset scanned only passively has none and cannot be asked about.
  2. the tags not asked for REFRESH_DAYS (or never) go to the API, up to BATCH tags per request;
  3. the answer is kept per tag in data/dell_warranty_state.json (ship date, the end of the warranty, the service levels with their dates);
  4. the asset's "warranty until" and "purchased" (= the ship date) are filled - ONLY when the field is empty or still holds the value this
     module wrote there itself. A date the operator typed in is never overwritten. Every change is a row of the asset's history
     (source "dell_techdirect").

The end of the warranty is the latest end date of the service levels, leaving out "Dell Digital Delivery" (a software delivery entitlement,
not hardware support). Dell gives the dates in UTC around midnight US time: a start or ship date as 05:00Z of that day, an end as
04:59:59Z of the next (2022-05-04T04:59:59Z = the warranty runs through 3 May) - so an end date is taken 12 hours earlier, the others as given.

NOT verified against the live API in this environment (no TechDirect key yet): the URLs and the response fields follow Dell's published
v5 "asset-entitlements" API; the tests use sample answers of that shape. Both URLs can be changed with environment variables.
"""
import asyncio
import json
import os
import re
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from services.crypto import encrypt, decrypt

TOKEN_URL = os.environ.get("MIKROTIK_DELL_TOKEN_URL", "https://apigtwb2c.us.dell.com/auth/oauth/v2/token")
WARRANTY_URL = os.environ.get("MIKROTIK_DELL_WARRANTY_URL", "https://apigtwb2c.us.dell.com/PROD/sbil/eapi/v5/asset-entitlements")
BATCH = 100                 # service tags per request (the API's limit)
REFRESH_DAYS = 7            # a tag is asked again after this long
RETRY_HOURS = 24            # a tag the API did not answer for is asked again after this long
LOOP_SEC = 24 * 3600
SOURCE = "dell_techdirect"

_DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
_CONFIG_PATH = os.path.join(_DATA, "dell_warranty.json")
_STATE_PATH = os.path.join(_DATA, "dell_warranty_state.json")

_TAG = re.compile(r"^[A-Z0-9]{5,7}$")
_config = {"client_id": "", "client_secret": ""}
_token = {"value": None, "until": 0.0}
_running = False


# ── settings ────────────────────────────────────────────────────────────────

def _load_config() -> None:
    try:
        with open(_CONFIG_PATH) as f:
            saved = json.load(f)
    except Exception:
        return
    _config["client_id"] = saved.get("client_id") or ""
    sec = saved.get("client_secret")
    if sec:
        try:
            _config["client_secret"] = decrypt(sec)
        except Exception:
            print("[dell_warranty] could not decrypt the stored client secret - enter it again")


def _persist_config() -> None:
    os.makedirs(_DATA, exist_ok=True)
    out = {"client_id": _config["client_id"],
           "client_secret": encrypt(_config["client_secret"]) if _config["client_secret"] else ""}
    tmp = _CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f, indent=2)
    os.replace(tmp, _CONFIG_PATH)


def is_configured() -> bool:
    return bool(_config["client_id"] and _config["client_secret"])


def configure(client_id: str, client_secret: str = "") -> dict:
    """An empty secret keeps the stored one (the form never shows it); an empty client id switches the integration off."""
    client_id = (client_id or "").strip()
    _config["client_id"] = client_id
    if client_secret:
        _config["client_secret"] = client_secret.strip()
    if not client_id:
        _config["client_secret"] = ""
    _token["value"], _token["until"] = None, 0.0
    _persist_config()
    return status()


def has_secret() -> bool:
    return bool(_config["client_secret"])


def reencrypt_with_keys(old_fernet, new_fernet) -> int:
    """For services.crypto.rotate_key(): the stored secret under the new key (1 if there was one)."""
    try:
        with open(_CONFIG_PATH) as f:
            saved = json.load(f)
    except Exception:
        return 0
    sec = saved.get("client_secret")
    if not sec:
        return 0
    try:
        saved["client_secret"] = new_fernet.encrypt(old_fernet.decrypt(sec.encode())).decode()
    except Exception:
        return 0
    tmp = _CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(saved, f, indent=2)
    os.replace(tmp, _CONFIG_PATH)
    return 1


# ── state ───────────────────────────────────────────────────────────────────

def _load_state() -> dict:
    try:
        with open(_STATE_PATH) as f:
            s = json.load(f)
        if isinstance(s, dict):
            s.setdefault("tags", {})
            return s
    except Exception:
        pass
    return {"tags": {}, "last_run": None}


def _save_state(s: dict) -> None:
    os.makedirs(_DATA, exist_ok=True)
    tmp = _STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1, default=str)
    os.replace(tmp, _STATE_PATH)


# ── parsing the answer ──────────────────────────────────────────────────────

def _dt(v) -> Optional[datetime]:
    if not v or not isinstance(v, str):
        return None
    try:
        return datetime.fromisoformat(v.strip().replace("Z", "")[:19])
    except ValueError:
        return None


def _day(v, end: bool = False) -> Optional[str]:
    """Dell's UTC timestamp near US midnight -> the calendar day it means (an end: 12 hours earlier, see the module's docstring)."""
    d = _dt(v)
    if d is None:
        return None
    return ((d - timedelta(hours=12)) if end else d).date().isoformat()


def parse(answer) -> Dict[str, dict]:
    """The API's list of assets -> {TAG: {...}}. Anything malformed is skipped, never raised."""
    out: Dict[str, dict] = {}
    for it in answer if isinstance(answer, list) else []:
        if not isinstance(it, dict):
            continue
        tag = str(it.get("serviceTag") or "").strip().upper()
        if not _TAG.match(tag):
            continue
        if it.get("invalid"):
            out[tag] = {"invalid": True}
            continue
        ents = []
        for e in it.get("entitlements") or []:
            if not isinstance(e, dict):
                continue
            desc = str(e.get("serviceLevelDescription") or "")[:120]
            ents.append({"level": desc, "code": str(e.get("serviceLevelCode") or "")[:20],
                         "type": str(e.get("entitlementType") or "")[:20],
                         "start": _day(e.get("startDate")), "end": _day(e.get("endDate"), end=True)})
        hw = [e for e in ents if e["end"] and "digital delivery" not in e["level"].lower()]
        last = max(hw, key=lambda e: e["end"]) if hw else None
        out[tag] = {
            "invalid": False,
            "ship_date": _day(it.get("shipDate")),
            "warranty_end": last["end"] if last else None,
            "level": last["level"] if last else None,
            "product": str(it.get("productLineDescription") or it.get("systemDescription") or "")[:80] or None,
            "entitlements": sorted(ents, key=lambda e: e["end"] or "")[-12:],
        }
    return out


# ── which assets ────────────────────────────────────────────────────────────

def _is_dell(a) -> bool:
    if "dell" in (a.manufacturer or "").lower():
        return True
    try:
        refs = json.loads(a.refs) if a.refs else {}
        if isinstance(refs, dict) and refs.get("dell_server_id"):
            return True
        det = json.loads(a.details) if a.details else {}
        bios = det.get("bios") if isinstance(det, dict) else None
        return isinstance(bios, dict) and "dell" in str(bios.get("vendor") or "").lower()
    except Exception:
        return False


def service_tag(a) -> Optional[str]:
    tag = (a.serial or "").strip().upper()
    return tag if _TAG.match(tag) and _is_dell(a) else None


def candidates() -> Dict[str, List[int]]:
    """{TAG: [asset ids]} - assets in use (not decommissioned / replaced) only."""
    from sqlalchemy import select
    from models.database import SessionLocal, Asset
    out: Dict[str, List[int]] = {}
    with SessionLocal() as db:
        for a in db.execute(select(Asset).where(Asset.serial.is_not(None))).scalars().all():
            if a.state in ("decommissioned", "replaced_by", "ignore"):
                continue
            tag = service_tag(a)
            if tag:
                out.setdefault(tag, []).append(a.id)
    return out


def due(tags, state: dict, now: Optional[datetime] = None) -> List[str]:
    now = now or datetime.utcnow()
    out = []
    for tag in sorted(tags):
        k = state["tags"].get(tag) or {}
        ok_at, tried_at = _dt(k.get("fetched_at")), _dt(k.get("tried_at"))
        if ok_at and now - ok_at < timedelta(days=REFRESH_DAYS):
            continue
        if tried_at and (not ok_at or tried_at > ok_at) and now - tried_at < timedelta(hours=RETRY_HOURS):
            continue
        out.append(tag)
    return out


# ── writing into the assets ─────────────────────────────────────────────────

def _as_day(v) -> Optional[str]:
    return v.date().isoformat() if isinstance(v, datetime) else None


def apply(cands: Dict[str, List[int]], state: dict) -> int:
    """Fills warranty_until / purchased_at from the kept answers; the operator's own dates win. Returns the number of assets changed."""
    from models.database import SessionLocal, Asset
    from services import identity
    changed = 0
    with SessionLocal() as db:
        for tag, ids in cands.items():
            k = state["tags"].get(tag) or {}
            if not k.get("fetched_at") or k.get("invalid"):
                continue
            written = k.setdefault("written", {})
            for aid in ids:
                a = db.get(Asset, aid)
                if a is None:
                    continue
                mine = written.get(str(aid)) or {}
                touched = False
                for field, new in (("warranty_until", k.get("warranty_end")), ("purchased_at", k.get("ship_date"))):
                    cur = _as_day(getattr(a, field))
                    if not new or cur == new:
                        continue
                    if cur is not None and cur != mine.get(field):
                        continue                                  # typed in by the operator (or by another source): left alone
                    if field == "purchased_at":
                        wu = k.get("warranty_end") or _as_day(a.warranty_until)
                        if wu and new > wu:
                            continue                              # would break "the warranty cannot end before the purchase"
                    identity.history(db, a.id, field, cur, new, SOURCE)
                    setattr(a, field, datetime.fromisoformat(new))
                    mine[field] = new
                    touched = True
                if mine:
                    written[str(aid)] = mine
                changed += touched
        db.commit()
    return changed


# ── the API ─────────────────────────────────────────────────────────────────

async def _token_value(session) -> str:
    if _token["value"] and time.time() < _token["until"] - 60:
        return _token["value"]
    import aiohttp
    data = {"grant_type": "client_credentials", "client_id": _config["client_id"], "client_secret": _config["client_secret"]}
    async with session.post(TOKEN_URL, data=data, timeout=aiohttp.ClientTimeout(total=30)) as r:
        body = await r.text()
        if r.status != 200:
            raise RuntimeError(f"token: HTTP {r.status}: {body[:200]}")
        j = json.loads(body)
    tok = j.get("access_token")
    if not tok:
        raise RuntimeError("token: no access_token in the answer")
    _token["value"], _token["until"] = tok, time.time() + float(j.get("expires_in") or 3600)
    return tok


async def _fetch(session, tags: List[str]):
    import aiohttp
    tok = await _token_value(session)
    async with session.get(WARRANTY_URL, params={"servicetags": ",".join(tags)},
                           headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                           timeout=aiohttp.ClientTimeout(total=60)) as r:
        body = await r.text()
        if r.status == 401:
            _token["value"] = None
        if r.status != 200:
            raise RuntimeError(f"warranty: HTTP {r.status}: {body[:200]}")
        return json.loads(body)


async def test_connection() -> dict:
    """Only gets a token: proves the client id and secret, asks about no device."""
    if not is_configured():
        return {"ok": False, "error": "not configured"}
    import aiohttp
    _token["value"] = None
    try:
        async with aiohttp.ClientSession() as s:
            await _token_value(s)
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)[:300]}


async def run(force: bool = False, trigger: str = "scheduled") -> dict:
    """One pass. `force` asks about every candidate, not only the due ones."""
    global _running
    if not is_configured():
        return {"ok": False, "error": "not configured"}
    if _running:
        return {"ok": False, "error": "already running"}
    _running = True
    state = _load_state()
    started = datetime.utcnow()
    summary = {"started_at": started.isoformat(), "trigger": trigger, "outcome": "ok", "error": None,
               "candidates": 0, "asked": 0, "answered": 0, "invalid": 0, "assets_updated": 0}
    try:
        cands = await asyncio.get_event_loop().run_in_executor(None, candidates)
        summary["candidates"] = len(cands)
        todo = sorted(cands) if force else due(cands, state, started)
        if todo:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                for i in range(0, len(todo), BATCH):
                    part = todo[i:i + BATCH]
                    summary["asked"] += len(part)
                    now = datetime.utcnow().isoformat()
                    for tag in part:
                        state["tags"].setdefault(tag, {})["tried_at"] = now
                    try:
                        got = parse(await _fetch(s, part))
                    except Exception as e:
                        summary["outcome"], summary["error"] = "error", str(e)[:300]
                        break
                    for tag, v in got.items():
                        k = state["tags"].setdefault(tag, {})
                        written = k.get("written")
                        k.clear()
                        k.update(v, fetched_at=now, tried_at=now)
                        if written:
                            k["written"] = written
                        summary["answered"] += 1
                        summary["invalid"] += bool(v.get("invalid"))
        summary["assets_updated"] = await asyncio.get_event_loop().run_in_executor(None, apply, cands, state)
    except Exception as e:
        summary["outcome"], summary["error"] = "error", str(e)[:300]
    finally:
        summary["finished_at"] = datetime.utcnow().isoformat()
        state["last_run"] = summary
        try:
            _save_state(state)
        except Exception as e:
            print(f"[dell_warranty] state save error: {e}")
        _running = False
    return {"ok": summary["outcome"] == "ok", **summary}


def status() -> dict:
    state = _load_state()
    items = []
    for tag, k in sorted(state["tags"].items()):
        items.append({"tag": tag, "invalid": bool(k.get("invalid")), "warranty_end": k.get("warranty_end"),
                      "ship_date": k.get("ship_date"), "level": k.get("level"), "product": k.get("product"),
                      "fetched_at": k.get("fetched_at")})
    return {"enabled": is_configured(), "client_id": _config["client_id"], "has_secret": has_secret(),
            "running": _running, "last_run": state.get("last_run"), "items": items[:500]}


# ── loop ────────────────────────────────────────────────────────────────────

_task: Optional[asyncio.Task] = None


async def _loop():
    await asyncio.sleep(600)                       # after the inventory has been built at least once
    while True:
        try:
            if is_configured():
                await run()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[dell_warranty] run error: {e}")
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


_load_config()
