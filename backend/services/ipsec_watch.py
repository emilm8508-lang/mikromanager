"""
Site-to-site IPsec tunnels: is the tunnel up AND does traffic pass (3.97).

tunnel_monitor.py only knew phase 1 of the peers in /ip ipsec active-peers, once an hour. Seen in production: a tunnel that stayed
established for days while nothing passed through it (a NAT rule in the wrong order, no reply from the other side) - no alert, because
"established" was all that was looked at; and a peer that left the active list never became "down".

Every CHECK_MIN minutes, on routers that have site-to-site policies, three lists are read (read-only): policies, active peers and the
installed SAs. One row per peer:
  status   up   - phase 1 established and at least one policy with phase 2 established
           down - otherwise; reported after DOWN_CHECKS checks in a row (a rekey is not an outage)
  traffic  ok           - the counters moved in both directions (or nothing is wrong yet)
           no_reply     - we send, nothing comes back        (STALL_CHECKS checks with traffic one way only)
           no_outgoing  - we receive, nothing leaves         (the same, the other way)
           idle         - the tunnel used to carry traffic and the counters have not moved for `idle_min` minutes of watched time
           none         - no traffic seen since the watching began (or the router gives no counters): shown, never alerted
Byte counters belong to one SA and start again at every rekey, so they are followed per SPI and summed up.

Settings per tunnel (data/ipsec_watch.json, "settings"), from Central: {"watch": bool, "idle_min": 0 = never, "always": bool}. The quiet
time counts only Monday-Friday 8-16 of the agent's clock unless "always": a tunnel of a clinic is silent every night.

Keys: installed-sa also carries the encryption keys when the account may see them. MikrotikClient.get_ipsec_sa_traffic keeps the named
fields only, so a key is never stored, logged or sent.
"""
import json
import os
import re
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple

CHECK_MIN = max(2, int(os.environ.get("MIKROTIK_IPSEC_CHECK_MIN", "5")))
DISCOVER_MIN = 60                       # a router without site-to-site policies is asked again this often
RETRY_MIN = 15                          # a router that could not be read and has no known tunnel (a dead address, no login)
DOWN_CHECKS = 2
STALL_CHECKS = 3
IDLE_MIN_DEFAULT = 120
IDLE_MIN_MAX = 7 * 24 * 60
_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "ipsec_watch.json")
_ANY = ("", "0.0.0.0", "::", "::/0", "0.0.0.0/0")


def _yes(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "yes")


def _num(v) -> int:
    d = re.sub(r"[^\d]", "", str(v if v is not None else ""))
    return int(d) if d else 0


def _addr(v) -> str:
    """"80.0.0.1:4500" / "80.0.0.1/32" -> "80.0.0.1" (IPv6 is left as it is apart from the prefix)."""
    s = str(v or "").strip().split("/")[0]
    return s.split(":")[0] if s.count(":") == 1 else s


def load() -> dict:
    try:
        with open(_PATH, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            return {"tunnels": d.get("tunnels") or {}, "settings": d.get("settings") or {}}
    except (OSError, ValueError):
        pass
    return {"tunnels": {}, "settings": {}}


def save(data: dict) -> None:
    os.makedirs(os.path.dirname(_PATH), exist_ok=True)
    tmp = _PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, _PATH)


def read(policies: list, peers: list, sas: list) -> List[dict]:
    """One dict per site-to-site peer of a router, from the three lists: name, remote, up, why, policies, sas [{spi, dir, bytes}]."""
    groups: Dict[Tuple[str, str, str], List[dict]] = {}
    for p in policies or []:
        if not isinstance(p, dict) or any(_yes(p.get(k)) for k in ("disabled", "dynamic", "template", "invalid")) or not _yes(p.get("tunnel")):
            continue
        remote, local = _addr(p.get("sa-dst-address")), _addr(p.get("sa-src-address"))
        if remote in _ANY:
            continue
        groups.setdefault((str(p.get("peer") or remote), remote, "" if local in _ANY else local), []).append(p)
    out = []
    for (name, remote, local), pols in groups.items():
        active = [x for x in peers or [] if isinstance(x, dict) and _addr(x.get("remote-address")) == remote
                  and (not local or _addr(x.get("local-address")) in _ANY + (local,))]
        ph1 = any(str(x.get("state") or "").lower() == "established" for x in active)
        mine = []
        for s in sas or []:
            if not isinstance(s, dict):
                continue
            src, dst = _addr(s.get("src-address")), _addr(s.get("dst-address"))
            way = "out" if dst == remote and (not local or src == local) else "in" if src == remote and (not local or dst == local) else None
            if way and str(s.get("state") or "mature").lower() in ("mature", "dying"):
                mine.append({"spi": f"{way}:{s.get('spi')}", "dir": way, "bytes": _num(s.get("current-bytes")) or _num(s.get("current-packets"))})
        rows, ph2 = [], False
        for p in pols:
            st = p.get("ph2-state")
            ok = str(st).lower() == "established" if st else bool(mine)       # an old RouterOS without the field: an SA is there
            ph2 = ph2 or ok
            rows.append({"src": str(p.get("src-address") or ""), "dst": str(p.get("dst-address") or ""), "up": ok})
        out.append({"name": name, "remote": remote, "up": ph1 and ph2, "why": None if ph1 and ph2 else "phase2" if ph1 else "phase1",
                    "policies": rows[:12], "sas": mine})
    return out


def settings_of(data: dict, key: str) -> dict:
    s = data["settings"].get(key) or {}
    return {"watch": s.get("watch", True) is not False, "idle_min": int(s.get("idle_min", IDLE_MIN_DEFAULT)), "always": bool(s.get("always"))}


def _watched_hour(now: float) -> bool:
    t = datetime.fromtimestamp(now)
    return t.weekday() < 5 and 8 <= t.hour < 16


def step(prev: Optional[dict], seen: dict, cfg: dict, now: float) -> Tuple[dict, List[Tuple[str, dict]]]:
    """The next state of one tunnel and its events [(type, extra fields)] from one reading. Pure: no clock, no files."""
    first = prev is None
    s = dict(prev or {"since": now, "status": "up" if seen["up"] else "down", "traffic": "none", "spis": {}, "bytes_in": 0, "bytes_out": 0,
                      "last_in": None, "last_out": None, "quiet_min": 0.0, "run_in": 0, "run_out": 0, "down_n": 0, "at": now})
    events: List[Tuple[str, dict]] = []
    minutes = min(max(0.0, (now - s["at"]) / 60), CHECK_MIN * 3)               # the agent was off: that time is not silence of the tunnel

    # up / down
    s["down_n"] = 0 if seen["up"] else s["down_n"] + 1
    s["why"] = seen["why"]
    if seen["up"] and s["status"] == "down":
        s["status"] = "up"
        events.append(("tunnel_up", {}))
    elif not seen["up"] and s["status"] == "up" and s["down_n"] >= DOWN_CHECKS:
        s["status"] = "down"
        events.append(("tunnel_down", {"problem": seen["why"]}))

    # traffic since the last reading: per SA, a new SA counts from zero
    moved = {"in": 0, "out": 0}
    spis = {}
    for a in seen["sas"]:
        spis[a["spi"]] = a["bytes"]
        old = s["spis"].get(a["spi"], 0)
        if not first:
            moved[a["dir"]] += a["bytes"] - old if a["bytes"] >= old else a["bytes"]
        elif a["bytes"]:
            s["last_" + a["dir"]] = now                                         # it has carried traffic before we looked
    s["spis"] = spis
    for d in ("in", "out"):
        if moved[d]:
            s["bytes_" + d] += moved[d]
            s["last_" + d] = now
    if moved["in"] and moved["out"]:
        s["run_in"] = s["run_out"] = 0
    elif moved["out"]:
        s["run_out"] += 1
        s["run_in"] = 0
    elif moved["in"]:
        s["run_in"] += 1
        s["run_out"] = 0
    any_move = moved["in"] or moved["out"]
    if any_move:
        s["quiet_min"] = 0.0
    elif cfg["always"] or _watched_hour(now):
        s["quiet_min"] += minutes

    was = s["traffic"]
    ever = s["last_in"] or s["last_out"]
    if s["run_out"] >= STALL_CHECKS:
        now_t = "no_reply"
    elif s["run_in"] >= STALL_CHECKS:
        now_t = "no_outgoing"
    elif moved["in"] and moved["out"]:
        now_t = "ok"
    elif ever and cfg["idle_min"] and s["quiet_min"] >= cfg["idle_min"]:
        now_t = was if was in ("no_reply", "no_outgoing") else "idle"
    elif was in ("no_reply", "no_outgoing", "idle"):
        now_t = was                                                            # only traffic both ways ends it
    else:
        now_t = "ok" if ever else "none"
    if now_t != was:
        s["traffic_since"] = now
    s["traffic"] = now_t

    bad = now_t in ("no_reply", "no_outgoing", "idle")
    if not cfg["watch"]:
        s["alerted"] = False
        events = []
    elif s["status"] == "up":                                                  # a tunnel that is down has its own alert
        if bad and not s.get("alerted"):
            s["alerted"] = True
            events.append(("tunnel_stalled", {"problem": now_t}))
    if s.get("alerted") and now_t == "ok":
        s["alerted"] = False
        events.append(("tunnel_flowing", {}))
    s["at"] = now
    return s, events


def set_settings(device_name: str, peer: str, watch: bool, idle_min: int, always: bool) -> None:
    """From Central (services/assets.apply_central_op). Only a tunnel this agent already knows."""
    data = load()
    key = f"{device_name}|{peer}"
    if key not in data["tunnels"]:
        raise ValueError("no such tunnel")
    if not (0 <= idle_min <= IDLE_MIN_MAX):
        raise ValueError(f"idle_min is 0 to {IDLE_MIN_MAX}")
    data["settings"][key] = {"watch": bool(watch), "idle_min": idle_min, "always": bool(always)}
    save(data)


def _iso(ts: Optional[float]) -> Optional[str]:
    return datetime.utcfromtimestamp(ts).isoformat() + "Z" if ts else None


def row(data: dict, key: str, device_id: int, device_name: str, seen: dict) -> dict:
    """One line of the tunnel list (tunnel_monitor), for the agent and Central."""
    s = data["tunnels"][key]
    return {"tunnel_type": "ipsec", "tunnel_name": seen["name"], "device_id": device_id, "device_name": device_name, "status": s["status"],
            "detail": s.get("why") if s["status"] == "down" else None,
            "ipsec": {"remote": seen["remote"], "traffic": s["traffic"], "traffic_since": _iso(s.get("traffic_since")), "since": _iso(s["since"]),
                      "bytes_in": s["bytes_in"], "bytes_out": s["bytes_out"], "last_in": _iso(s["last_in"]), "last_out": _iso(s["last_out"]),
                      "checked_at": _iso(s["at"]), "policies": seen["policies"], "settings": settings_of(data, key)}}


_next: Dict[int, float] = {}            # device id -> when it is read next
_rows: Dict[int, List[dict]] = {}       # device id -> its rows of the last good reading
_reads: Dict[int, dict] = {}            # device id -> {"device", "at", "ok", "error", "tunnels"} of its last reading


def has_tunnels(device_name: str) -> bool:
    return any(k.startswith(f"{device_name}|") for k in load()["tunnels"])


def note_read(device_id: int, device_name: str, error: Optional[str], now: Optional[float] = None) -> None:
    _reads[device_id] = {"device": device_name, "at": now or time.time(), "ok": error is None, "error": (error or "")[:200] or None,
                         "tunnels": len(_rows.get(device_id) or [])}


def summary() -> dict:
    """What the last readings gave, for Central: without it a router that cannot be read looks like a router without tunnels."""
    failed = [r for r in _reads.values() if not r["ok"]]
    return {"interval_min": CHECK_MIN, "routers_read": len(_reads) - len(failed), "with_tunnels": sum(1 for r in _reads.values() if r["tunnels"]),
            "failed": [{"device": r["device"], "error": r["error"], "at": _iso(r["at"])} for r in failed[:20]], "failed_count": len(failed)}


async def check_device(device_id: int, device_name: str, client, now: Optional[float] = None) -> List[dict]:
    """Reads one router if it is due and returns its new events. A failed read changes nothing: not knowing is not "down"."""
    now = now or time.time()
    if now < _next.get(device_id, 0):
        return []
    soon = now + CHECK_MIN * 60 - 30                                            # the caller comes every ~2 min: do not slip a round
    _next[device_id] = soon if has_tunnels(device_name) else now + RETRY_MIN * 60
    policies = await client.get_ipsec_list("policy")
    if not read(policies, [], []):
        _rows.pop(device_id, None)
        _next[device_id] = now + DISCOVER_MIN * 60
        note_read(device_id, device_name, None, now)
        return []
    _next[device_id] = soon
    seen = read(policies, await client.get_ipsec_list("active-peers"), await client.get_ipsec_sa_traffic())
    data = load()
    events, rows = [], []
    for t in seen:
        key = f"{device_name}|{t['name']}"
        data["tunnels"][key], ev = step(data["tunnels"].get(key), t, settings_of(data, key), now)
        rows.append(row(data, key, device_id, device_name, t))
        for kind, extra in ev:
            events.append({"type": kind, "device_id": device_id, "device_name": device_name, "tunnel_type": "ipsec", "tunnel_name": t["name"],
                           "remote": t["remote"], "count": 1, "detected_at": datetime.utcfromtimestamp(now).isoformat(), **extra})
    save(data)
    _rows[device_id] = rows
    note_read(device_id, device_name, None, now)
    return events


def rows() -> List[dict]:
    """The rows of the last readings, with the settings as they are now (a change from Central shows at once)."""
    data = load()
    out = []
    for lst in _rows.values():
        for r in lst:
            out.append({**r, "ipsec": {**r["ipsec"], "settings": settings_of(data, f"{r['device_name']}|{r['tunnel_name']}")}})
    return out
