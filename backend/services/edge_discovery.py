"""
Edge IP discovery — walks devices with credentials, pulls their /ip/address list,
returns entries with a public (non-RFC1918/CGNAT/loopback/link-local) address.

Result feeds unencrypted envelope metadata so the OVH central can ping them
directly without needing E2E key.

Handles multi-WAN — one device can produce multiple entries.
"""
import asyncio
import ipaddress
import json
import os
import time
from datetime import datetime
from typing import List, Optional
from sqlalchemy import select

from models.database import SessionLocal, Device, Credential
from services.device_client import build_client
from services import activity


# Cache full scan for SCAN_TTL_SEC — same reason as alerts.py: uplink runs
# every 2 min but there's no reason to poll every device that often.
SCAN_TTL_SEC = int(os.environ.get("MIKROMANAGER_EDGE_SCAN_TTL", "3600"))
# "data" = flat public-IP list (collect_public_ips()'s own contract, used
# for OVH edge-device sync + wan_ip_changed — must stay public-only, OVH
# can't ping a private address). "wan_iface_data" = one entry per device
# for its WAN-facing interface's running-state, regardless of whether that
# interface's own address is public or private (see _find_wan_iface below)
# — used only by collect_wan_link_events()/get_wan_link_status().
_scan_cache = {"data": [], "wan_iface_data": [], "addresses": [], "ts": 0.0}
# Every address of every scanned router with its interface and the interface's role, kept on disk so the inventory and NetFlow know them
# between scans and after a restart (services/iface_roles.py reads it).
_ADDR_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "router_addresses.json")


import re

# Interface names that are tunnels / VPN — their addresses are not real WAN
# and should not be pinged from the central server.
TUNNEL_IFACE_RE = re.compile(
    r"^("
    r"eoip|eoipv6|gre|gretap|ipip|ipipv6|"
    r"pptp-|l2tp-|ovpn-|sstp-|"
    r"wireguard|wg\d|"
    r"vxlan|vlan\d+"  # vlans are usually LAN, though some ISPs use them for WAN
    r")",
    re.IGNORECASE,
)


def _is_tunnel_iface(iface: str) -> bool:
    return bool(iface and TUNNEL_IFACE_RE.match(iface))


def _is_public(ip_str: str) -> bool:
    """True only for globally routable IPv4/IPv6 addresses."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if ip.is_private:
        return False  # 10/8, 172.16/12, 192.168/16, fc00::/7
    # CGNAT
    if isinstance(ip, ipaddress.IPv4Address) and ipaddress.IPv4Address("100.64.0.0") <= ip <= ipaddress.IPv4Address("100.127.255.255"):
        return False
    if ip.is_reserved:
        return False
    return True


def _strip_prefix(addr: str) -> str:
    """Turn '203.0.113.5/24' or '203.0.113.5' into '203.0.113.5'."""
    return addr.split("/", 1)[0].strip()


async def _scan_device(device_id: int) -> dict:
    """Returns {"public_ips": [...], "wan_iface": {...}|None} for one
    device — public_ips is the existing contract (multi-WAN safe, one
    entry per public address, feeds collect_public_ips()); wan_ifaces is a
    list with one entry PER interface carrying an active default route
    (multi-WAN safe — a device can have more than one), each with its own
    running-state, regardless of whether its address is public or private
    (see _find_wan_ifaces_from_routes above)."""
    with SessionLocal() as db:
        row = db.execute(
            select(Device, Credential)
            .join(Credential, Device.credential_id == Credential.id)
            .where(Device.id == device_id)
        ).one_or_none()
        if not row:
            print(f"[edge_discovery] device_id={device_id}: no credential assigned (or device deleted), skipping WAN scan")
            return {"public_ips": [], "wan_ifaces": []}
        device, cred = row

    client = build_client(device, cred)
    try:
        addrs = await asyncio.wait_for(client.get_ip_addresses(), timeout=8)
    except Exception as e:
        print(f"[edge_discovery] {device.ip}: get_ip_addresses failed, aborting WAN scan for this device: {type(e).__name__}: {e}")
        return {"public_ips": [], "wan_ifaces": []}

    device_name = device.identity or device.name or device.ip

    # "running" state straight from the router's own /interface list — same
    # field/normalization the tunnel-status code already relies on
    # (get_simple_tunnel_interfaces()). Read locally over the LAN, so this
    # needs no inbound WAN firewall rule and isn't affected by whether the
    # router allows any external management access at all (unlike OVH/any
    # external prober trying to reach the WAN IP from outside).
    iface_running = {}
    iface_disabled = set()          # 3.94.15: switched off on the router on purpose - not a failure
    try:
        ifaces = await asyncio.wait_for(client.get_interfaces(), timeout=8)
        for i in ifaces or []:
            name = i.get("name") or i.get("actual-interface") or ""
            if not name:
                continue
            # Only trust an EXPLICIT "running" value — some API paths/
            # interface types may omit the field entirely rather than
            # returning an explicit false, and defaulting a missing field
            # to "not running" would silently misreport a healthy
            # interface as down. Reported live: WAN links showing "down"
            # that were confirmed actually up.
            if "running" not in i:
                continue
            disabled = str(i.get("disabled", "false")).lower() in ("true", "yes")
            running = str(i.get("running", "false")).lower() in ("true", "yes")
            iface_running[str(name)] = running and not disabled
            if disabled:
                iface_disabled.add(str(name))
    except Exception as e:
        print(f"[edge_discovery] {device.ip}: get_interfaces failed, running-state unknown for all interfaces: {type(e).__name__}: {e}")

    public_ips = []
    seen = set()
    for a in addrs or []:
        # Field names vary between REST/API-binary — try both
        raw = a.get("address") or a.get(".id") or ""
        iface = a.get("interface") or a.get("actual-interface") or ""
        ip = _strip_prefix(str(raw))
        if not ip or ip in seen:
            continue
        if not _is_public(ip):
            continue
        if _is_tunnel_iface(str(iface)):
            continue
        seen.add(ip)
        public_ips.append({
            "ip": ip,
            "iface": str(iface),
            "device_id": device.id,
            "device_name": device_name,
            "running": iface_running.get(str(iface)),  # None = couldn't be determined
            "disabled": str(iface) in iface_disabled,
        })

    # Prefer RouterOS's own named "WAN" interface-list membership when the
    # router defines one — confirmed live (a real router's Winbox
    # Interfaces > Interface List view showing ether1+ether8 under "WAN")
    # that this is a direct, authoritative signal (the operator's own
    # stated intent) rather than an inference — more reliable than
    # route-matching for complex setups (PCC/mangle-based routing, VRFs)
    # where the "active default route" heuristic can be ambiguous or
    # simply wrong.
    #
    # Deliberately NOT falling back to route-based inference anymore (it
    # was tried and reverted): ANY device — a switch, an access point, not
    # just a real internet-facing router — typically has SOME active
    # default route, just pointing back to the real router for its own
    # management traffic. Confirmed live: CRS326 switches and wAP access
    # points (genuine RouterOS devices, correctly not filtered out by the
    # vendor check above) got a false "WAN down" badge from exactly this,
    # because their management default route was indistinguishable from a
    # real WAN uplink using route data alone. The interface-list is the
    # only reliable signal — it's the operator's own explicit statement
    # of intent, and nobody tags a switch's interface as "WAN". A router
    # without an explicit "WAN" interface-list defined in RouterOS simply
    # gets no badge here, which is the honest state, not a guess.
    wan_iface_names = []
    try:
        members = await asyncio.wait_for(client.get_interface_list_members(), timeout=8)
        wan_iface_names = [
            str(m.get("interface"))
            for m in (members or [])
            if isinstance(m, dict) and str(m.get("list", "")).strip().lower() == "wan" and m.get("interface")
        ]
    except Exception as e:
        print(f"[edge_discovery] {device.ip}: get_interface_list_members failed: {type(e).__name__}: {e}")

    if not wan_iface_names:
        print(f"[edge_discovery] {device.ip} ({device_name}): no 'WAN' interface-list defined on this device")

    wan_ifaces = []
    seen_wan = set()
    for wan_iface_name in wan_iface_names:
        if wan_iface_name in seen_wan or _is_tunnel_iface(wan_iface_name):
            continue
        seen_wan.add(wan_iface_name)
        running = iface_running.get(wan_iface_name)
        if running is None:
            print(f"[edge_discovery] {device.ip} ({device_name}): WAN interface '{wan_iface_name}' "
                  f"found via interface-list, but its running-state is unknown (missing from /interface output)")
            continue
        wan_ifaces.append({
            "device_id": device.id,
            "device_name": device_name,
            "iface": wan_iface_name,
            "running": running,
            "disabled": wan_iface_name in iface_disabled,
        })

    # Every address of the device with its interface's role (services/iface_roles.py): "wan" - in the WAN interface list or a public
    # address; "uplink" - the interface its default route leaves through on a device without a WAN list (a switch's / AP's way to the
    # router - not a WAN: seen as ether1 on CRS switches); "access" - the rest.
    default_iface = None
    default_gw = None
    routes_read = False
    try:
        routes = await asyncio.wait_for(client.get_routes(), timeout=8)
        from services import iface_roles
        routes_read = True
        default_gw = iface_roles.default_route_gateway(routes or [])          # 3.67: whether the device is at the edge (iface_roles.refine)
        if not wan_iface_names:
            default_iface = iface_roles.default_route_iface(routes or [])
    except Exception as e:
        print(f"[edge_discovery] {device.ip}: get_routes failed: {type(e).__name__}: {e}")
    from services import iface_roles
    addresses = []
    for a in addrs or []:
        ip = _strip_prefix(str(a.get("address") or ""))
        iface = str(a.get("interface") or a.get("actual-interface") or "")
        if not ip or ip.startswith("127.") or str(a.get("disabled", "false")).lower() in ("true", "yes"):
            continue
        addresses.append({"device_id": device.id, "device_name": device_name, "device_ip": device.ip, "ip": ip, "iface": iface,
                          "network": str(a.get("network") or ""), "prefix": str(a.get("address") or ""),
                          "role": iface_roles.role_of(iface, ip, wan_iface_names, default_iface)})

    return {"public_ips": public_ips, "wan_ifaces": wan_ifaces, "addresses": addresses, "device_id": device.id,
            "wan_list": wan_iface_names, "gateway": default_gw, "routes_read": routes_read}


async def _run_full_scan() -> None:
    """Shared by collect_public_ips()/get_wan_link_status() — one pass over
    every device populates BOTH cache entries, so a device is never queried
    twice within the same SCAN_TTL_SEC window just because two different
    features each want a different slice of the same scan."""
    with SessionLocal() as db:
        devices = db.execute(
            select(Device).where(Device.credential_id.is_not(None))
        ).scalars().all()
        # WAN/routing concepts only make sense on an actual Mikrotik router.
        # build_client() in device_client.py defaults ANY vendor other than
        # "cisco-sb" to MikrotikClient — including "generic-snmp" (scanner.py's
        # label for printers/iDRACs/switches identified only via SNMP
        # sysDescr) and "dell"/iDRAC entries — so without this filter every
        # credentialed non-router device got queried for /ip/route and
        # /interface/list/member too. Confirmed live: an iDRAC
        # ("idrac-G4HY0Q2") and another non-Mikrotik host showed up in the
        # WAN scan's own error log, both correctly failing every RouterOS-
        # specific query since they were never routers to begin with. Same
        # fix already applied in tunnel_monitor.py for the identical reason.
        ids = [d.id for d in devices if (d.vendor or "mikrotik").lower() == "mikrotik"]

    sem = asyncio.Semaphore(5)

    async def _bounded(did):
        async with sem:
            try:
                return await _scan_device(did)
            except Exception:
                return {"public_ips": [], "wan_ifaces": []}

    results = await asyncio.gather(*[_bounded(i) for i in ids])
    public_flat = []
    wan_iface_flat = []
    addresses = []
    gateways, wan_lists = {}, {}
    for r in results:
        public_flat.extend(r.get("public_ips") or [])
        wan_iface_flat.extend(r.get("wan_ifaces") or [])
        addresses.extend(r.get("addresses") or [])
        if r.get("device_id") is not None:
            wan_lists[r["device_id"]] = r.get("wan_list") or []
            if r.get("routes_read"):
                gateways[r["device_id"]] = r.get("gateway")
    # 3.67: only a device at the edge has WAN links - a switch or AP behind the router keeps its defconf "WAN" ether1 as an uplink
    from services import iface_roles
    edge = iface_roles.refine(addresses, gateways, wan_lists)
    wan_iface_flat = [w for w in wan_iface_flat if w["device_id"] in edge]
    # an edge router without a WAN interface list: its interfaces with a public address are its WAN links
    have = {w["device_id"] for w in wan_iface_flat}
    for p in public_flat:
        if p["device_id"] in edge and p["device_id"] not in have and p.get("running") is not None:
            wan_iface_flat.append({"device_id": p["device_id"], "device_name": p["device_name"], "iface": p["iface"], "running": p["running"],
                                   "disabled": bool(p.get("disabled"))})
    _scan_cache["edge_devices"] = sorted(edge)
    _scan_cache["data"] = public_flat
    _scan_cache["wan_iface_data"] = wan_iface_flat
    _scan_cache["addresses"] = addresses
    _scan_cache["ts"] = time.time()
    if addresses:
        try:
            os.makedirs(os.path.dirname(_ADDR_PATH), exist_ok=True)
            tmp = _ADDR_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"at": datetime.utcnow().isoformat() + "Z", "addresses": addresses}, f)
            os.replace(tmp, _ADDR_PATH)
        except OSError as e:
            print(f"[edge_discovery] router addresses not saved: {e}")


async def collect_public_ips() -> List[dict]:
    """Walk all devices with credentials, return flat list of public IPs.
    Cached for SCAN_TTL_SEC to prevent flooding device logs."""
    now = time.time()
    if (now - _scan_cache["ts"]) < SCAN_TTL_SEC:
        return _scan_cache["data"]
    await _run_full_scan()
    return _scan_cache["data"]


# ── WAN IP change detection ──────────────────────────────────────────────
# Last-known public IP per (device, interface), persisted to disk (not just
# in memory) so a routine agent restart never looks like a WAN change — an
# in-memory-only "last known" would reset to empty on every restart and
# falsely report every device's current IP as "changed" right after.
_WAN_STATE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "wan_state.json")


def _load_wan_state() -> dict:
    if not os.path.exists(_WAN_STATE_PATH):
        return {}
    try:
        with open(_WAN_STATE_PATH) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_wan_state(state: dict) -> None:
    os.makedirs(os.path.dirname(_WAN_STATE_PATH), exist_ok=True)
    try:
        with open(_WAN_STATE_PATH, "w") as f:
            json.dump(state, f)
    except Exception as e:
        print(f"[edge_discovery] wan state persist error: {e}")


async def collect_wan_change_events() -> List[dict]:
    """Compare each device's current public IP(s) — per (device, interface),
    multi-WAN safe — against the last value persisted to disk. Reuses
    collect_public_ips()'s own TTL cache/scan, so this adds no extra device
    polling. Self-dedupes: the new value is saved immediately after each
    comparison, so a change is only reported once (the run where it's first
    observed), not on every subsequent uplink cycle."""
    current = await collect_public_ips()
    state = _load_wan_state()
    events: List[dict] = []
    for entry in current:
        key = f"{entry['device_id']}:{entry['iface']}"
        prev_ip = state.get(key)
        if prev_ip is not None and prev_ip != entry["ip"]:
            events.append({
                "type": "wan_ip_changed",
                "device_id": entry["device_id"],
                "device_name": entry["device_name"],
                "iface": entry["iface"],
                "old_ip": prev_ip,
                "new_ip": entry["ip"],
                "count": 1,
                "detected_at": datetime.utcnow().isoformat(),
            })
            try:
                activity.record(
                    "wan_ip_changed", device_name=entry["device_name"],
                    old_ip=prev_ip, new_ip=entry["ip"], iface=entry["iface"],
                )
            except Exception as e:
                print(f"[edge_discovery] activity record error: {e}")
        state[key] = entry["ip"]
    # Deliberately not pruning keys whose device disappeared this run (e.g.
    # a transient scan failure) — keep the last known value so a later,
    # successful scan is compared against it, not treated as "first seen".
    _save_wan_state(state)
    return events


# ── WAN link up/down detection (local, no external probing needed) ──────
# Separate state/concern from the IP-change tracking above: this reads the
# WAN interface's own "running" flag straight from the router over the LAN
# (see _scan_device()) — the same signal RouterOS itself uses, and the same
# approach already used for tunnel status (get_simple_tunnel_interfaces()).
# Deliberately NOT inferring "down" just because an entry is momentarily
# absent from a scan (that's equally explained by a transient per-device
# scan failure, e.g. a timeout) — only an EXPLICIT running=false from a
# device that answered at all counts, to avoid false positives.
#
# This is the actual fix for sites whose router firewall correctly blocks
# all inbound WAN traffic by default (confirmed live: several WAN IPs kept
# timing out on every TCP port tried from OVH) — checking locally, over the
# LAN the agent is already on, needs no firewall hole punched on any router
# and isn't affected by NAT/CGNAT/ISP filtering at all.
_WAN_LINK_STATE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "wan_link_state.json")


def _load_wan_link_state() -> dict:
    if not os.path.exists(_WAN_LINK_STATE_PATH):
        return {}
    try:
        with open(_WAN_LINK_STATE_PATH) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_wan_link_state(state: dict) -> None:
    os.makedirs(os.path.dirname(_WAN_LINK_STATE_PATH), exist_ok=True)
    try:
        with open(_WAN_LINK_STATE_PATH, "w") as f:
            json.dump(state, f)
    except Exception as e:
        print(f"[edge_discovery] wan link state persist error: {e}")


async def _get_wan_iface_data() -> List[dict]:
    """Ensures the shared scan is fresh (same TTL/cache as
    collect_public_ips(), see _run_full_scan()) then returns the
    WAN-interface slice — one entry per device's WAN-facing interface,
    public or private address alike (see _find_wan_iface_from_routes)."""
    now = time.time()
    if (now - _scan_cache["ts"]) >= SCAN_TTL_SEC:
        await _run_full_scan()
    return _scan_cache["wan_iface_data"]


async def collect_wan_link_events() -> List[dict]:
    """Compare each WAN interface's current running-state against the last
    persisted value, emitting wan_down/wan_up on an actual transition.
    Reuses the same shared scan as collect_public_ips() (_run_full_scan()),
    so this adds no extra device polling beyond what
    collect_wan_change_events() already does."""
    current = await _get_wan_iface_data()
    state = _load_wan_link_state()
    events: List[dict] = []
    now_iso = datetime.utcnow().isoformat()

    for entry in current:
        running = entry.get("running")
        if running is None:
            continue  # couldn't be determined this poll — leave prior state untouched
        key = f"{entry['device_id']}:{entry['iface']}"
        current_status = _link_status(entry)
        prev_status = state.get(key)
        # 3.94.15: switching a link off on the router (or on again) is the operator's decision, not a failure or a recovery - no event.
        # Seen at a client: a main link kept disabled on purpose (the provider's router is not bridged) was a "WAN down" for good.
        if "disabled" in (prev_status, current_status):
            if prev_status == "down" and current_status == "disabled":
                # the open "WAN down" alert (and its ticket) is closed: the link is not failing, it was switched off
                events.append({"type": "wan_up", "device_id": entry["device_id"], "device_name": entry["device_name"],
                               "iface": entry["iface"], "count": 1, "detected_at": now_iso, "switched_off": True})
            state[key] = current_status
            continue
        if prev_status is not None and prev_status != current_status:
            event_type = "wan_down" if current_status == "down" else "wan_up"
            events.append({
                "type": event_type,
                "device_id": entry["device_id"],
                "device_name": entry["device_name"],
                "iface": entry["iface"],
                "count": 1,
                "detected_at": now_iso,
            })
            try:
                activity.record(event_type, device_name=entry["device_name"], iface=entry["iface"])
            except Exception as e:
                print(f"[edge_discovery] activity record error: {e}")
        state[key] = current_status

    _save_wan_link_state(state)
    return events


def _link_status(entry: dict) -> str:
    """up / down / disabled (3.94.15: an interface switched off on the router is not a failed link)."""
    if entry.get("disabled"):
        return "disabled"
    return "up" if entry.get("running") else "down"


_STATUS_RANK = {"down": 0, "up": 1, "disabled": 2}      # the device badge shows the worst of its WAN links


def get_wan_link_status() -> dict:
    """Per-device latest known WAN link status, straight from the shared
    scan's WAN-interface slice (see the "WAN" interface-list lookup in
    _scan_device() — works whether that interface's own address is public
    or private, e.g. behind an ISP's double-NAT) — used by devices.py to
    show a live up/down badge on the Devices page, separate from
    collect_wan_link_events()'s own transition-only alert_events. Reads
    whatever the background scan last found — does not itself trigger a
    fresh scan (this is called from a plain, synchronous API request
    handler).

    A device absent from the returned dict simply has no known WAN
    interface yet (never scanned, no "WAN" interface-list defined, or
    running-state couldn't be determined) — distinct from "down", so
    callers must not treat a missing key as "down" and must know to render
    nothing rather than a false badge."""
    result: dict = {}
    for entry in _scan_cache["wan_iface_data"]:
        running = entry.get("running")
        if running is None:
            continue
        status = _link_status(entry)
        did = entry["device_id"]
        prev = result.get(did)
        if prev is None or _STATUS_RANK[status] < _STATUS_RANK[prev["status"]]:
            result[did] = {"status": status, "iface": entry["iface"]}
    return result


def public_summary() -> List[dict]:
    """Redacted view for the snapshot's plaintext envelope — same pattern
    as tunnel_monitor.public_summary()/dell_monitor.public_summary(): one
    row per WAN interface (device_name + iface + up/down), feeding
    Central's cross-tenant WAN status panel. Reads whatever the background
    scan last found; does not trigger one. No IPs included — the interface
    running-state is all Central needs to show, and public_ips already
    travels separately (edge_ips) for the devices where one exists."""
    return [{
        "device_name": e["device_name"],
        "iface": e["iface"],
        "status": _link_status(e),
    } for e in _scan_cache["wan_iface_data"]]


def wan_capable_device_ids() -> set:
    """Device IDs that have at least one interface in their own RouterOS
    'WAN' interface-list — the exact signal already proven (see CHANGELOG
    1.96) to correctly separate real routers from switches/APs on this
    fleet: a CRS326 switch or a wAP access point has no such list, a real
    gateway router does. Used by services/resource_monitor.py's
    routers_public_summary() to decide what counts as a "router" for
    Central's resource-tile view, instead of a hand-maintained board-name
    list — reuses this module's already-running WAN scan rather than
    re-deriving the same classification a second, different way."""
    return {e["device_id"] for e in _scan_cache["wan_iface_data"]}
