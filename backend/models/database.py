from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, Text, ForeignKey, Float,
    UniqueConstraint, Index, create_engine, inspect, text,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from datetime import datetime
import os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "mikrotik.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

engine = create_engine(
    f"sqlite:///{DB_PATH}",
    echo=False,
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base = declarative_base()


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)
    ip = Column(String, unique=True, nullable=False, index=True)
    mac = Column(String, nullable=True)
    model = Column(String, nullable=True)
    ros_version = Column(String, nullable=True)
    board_name = Column(String, nullable=True)
    identity = Column(String, nullable=True)
    # RouterBOARD firmware (RouterBOOT bootloader) — a SEPARATE thing from
    # ros_version above. Only actionable if upgrade_firmware differs from
    # current_firmware; applying it requires an explicit /system/routerboard
    # upgrade + reboot, RouterOS never does this automatically.
    current_firmware = Column(String, nullable=True)
    upgrade_firmware = Column(String, nullable=True)
    # Per-device, model/architecture/channel-aware update check (from the
    # device's own /system/package/update, not a single global "latest"
    # guessed from a static file) — the authoritative answer to "does THIS
    # specific model actually have a newer RouterOS available to it".
    latest_ros_version = Column(String, nullable=True)
    ros_update_status = Column(String, nullable=True)
    api_port = Column(Integer, default=8728)
    ssh_port = Column(Integer, default=22)
    web_port = Column(Integer, default=80)
    snmp_port = Column(Integer, default=161)
    has_api = Column(Boolean, default=False)
    has_ssh = Column(Boolean, default=False)
    has_web = Column(Boolean, default=False)
    has_snmp = Column(Boolean, default=False)
    # Vendor / device type. 'mikrotik' (default) | 'cisco-sb' | 'generic-snmp' | 'unknown'
    vendor = Column(String, default="mikrotik")
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)
    online = Column(Boolean, default=False)
    mgmt_ok = Column(Boolean, nullable=True)            # a management port (Winbox, API, SSH, web) answered from the agent; False with online = it answers ping / SNMP but the ports are blocked
    notes = Column(Text, nullable=True)
    # topology
    x_pos = Column(Float, default=0.0)
    y_pos = Column(Float, default=0.0)
    # Asset inventory (ISO 27001 A.5.9 — inventory of assets): free-text
    # owner/responsible person, and a business-impact rating independent of
    # any technical severity computed elsewhere in the app.
    owner = Column(String, nullable=True)
    criticality = Column(String, nullable=True)  # 'low' | 'medium' | 'high' | 'critical', free-text (no DB-level enum)

    # Resource monitoring (services/resource_monitor.py) — from RouterOS's
    # own /system/resource, already fetched elsewhere in the app but never
    # persisted until now.
    mem_used_pct = Column(Float, nullable=True)
    disk_used_pct = Column(Float, nullable=True)
    cpu_load_pct = Column(Integer, nullable=True)
    # Raw totals (bytes) alongside the percentages above — already fetched
    # every poll (/system/resource's total-memory/total-hdd-space) but
    # discarded until now; needed so Central's router tiles can show
    # "3.6 / 4.0 GB" the same way Linux/Windows host tiles already do.
    mem_total_bytes = Column(Integer, nullable=True)
    disk_total_bytes = Column(Integer, nullable=True)
    # Board/CPU temperature in °C, from /system/health - not every
    # RouterBOARD has a sensor (entry-level hardware often has none), so
    # this stays NULL rather than 0 when the device reports nothing.
    temperature_c = Column(Float, nullable=True)
    last_resources_check_at = Column(DateTime, nullable=True)
    # Per-device, manually-set bandwidth ceiling (Mbps) for the
    # interface_overload alert — NULL (default) means "don't check
    # bandwidth on this device", only error/drop counters are watched.
    # Deliberately per-device rather than a single global default: link
    # capacity varies wildly between a WAN uplink and a switch trunk.
    iface_mbps_threshold = Column(Float, nullable=True)
    # Manual router/switch override for Central's resource-tile view
    # (services/resource_monitor.py's routers_public_summary()) - NULL
    # (default) means "trust the automatic WAN-interface-list detection",
    # True/False force-includes/excludes regardless of that detection.
    # Needed because the automatic signal isn't always right (a real
    # router without a WAN interface-list configured, or - the opposite,
    # already-fixed bug - a device that happens to have one but isn't
    # actually a router) - set from Central, see uplink.py's
    # device_router_override command.
    is_router_override = Column(Boolean, nullable=True)

    # Manual opt-out from DRP/disaster-recovery documentation (services/
    # drp_docs.py) — NULL/False (default) means "include this device";
    # True is for devices with genuinely stock configuration (the user's
    # own example: a switch where only the admin password was ever
    # changed) where a full config export adds nothing worth reading in a
    # rebuild-from-scratch document. Per-device and manual on purpose —
    # there's no reliable way to detect "unmodified from factory" from the
    # config alone (defaults differ by model/RouterOS version), so this is
    # a judgment call only the operator can make.
    drp_exclude = Column(Boolean, nullable=True, default=False)

    # Fleet inventory (services/fleet.py) — the per-device facts a MikroTik
    # fleet-management view lists. Refreshed hourly, never wiped on a failed read.
    architecture = Column(String, nullable=True)        # /system/resource architecture-name (arm, mipsbe, ...)
    serial = Column(String, nullable=True)              # /system/routerboard serial-number (the device's identity across address changes)
    software_id = Column(String, nullable=True)         # /system/license software-id: the key of a CHR (no serial number) - 3.74
    mac_physical = Column(String, nullable=True)        # ether1's orig-mac-address: the fallback key - 3.74
    model_source = Column(String, nullable=True)        # routerboard / resource / mndp - where the model was read (3.74)
    version_seen_at = Column(DateTime, nullable=True)   # when ros_version was last read (3.75: services/device_facts.py)
    version_source = Column(String, nullable=True)      # routeros_api / snmp / mndp
    facts_seen_at = Column(DateTime, nullable=True)     # when identity / serial / firmware were last read
    os_source = Column(String, nullable=True)           # where ros_version came from: routeros_api (REST / API answered) | snmp
    ros_channel = Column(String, nullable=True)         # /system/package/update channel (stable, long-term, ...)
    uptime_sec = Column(Integer, nullable=True)
    packages_json = Column(Text, nullable=True)         # JSON [{"name","version","disabled"}]
    wifi_json = Column(Text, nullable=True)             # JSON {"aps": [...], "stations": [...]} - see fleet.parse_wifi
    fleet_checked_at = Column(DateTime, nullable=True)

    credential = relationship("Credential", back_populates="devices")


class Credential(Base):
    __tablename__ = "credentials"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    username = Column(String, nullable=False)
    password_enc = Column(Text, nullable=False)
    snmp_community_enc = Column(Text, nullable=True)  # encrypted; v2c community string
    description = Column(String, nullable=True)
    # Windows domain (NetBIOS name, e.g. "CORP") for domain accounts used by
    # the vuln scanner's WinRM identity check. Leave blank for a local
    # Windows account or for Linux/Mikrotik credentials — unused there.
    domain = Column(String, nullable=True)
    # Where the asset-inventory scans may use this credential: comma list of windows | linux | snmp. When any credential is
    # marked for a kind, only the marked ones are used for it; when none is, the scans fall back to the shared / per-host choice.
    asset_scan = Column(String, nullable=True)

    devices = relationship("Device", back_populates="credential")


class DeviceInterfaceStats(Base):
    """Latest per-interface sample from services/resource_monitor.py's
    Mikrotik polling — both the "previous sample" used to compute the next
    delta (rate/error-count changes), and what the UI reads to show current
    throughput/error counts per port. One row per (device, interface),
    overwritten on every poll (no history kept, same as LinuxHostDisk)."""
    __tablename__ = "device_interface_stats"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False)
    iface_name = Column(String, nullable=False)
    rx_bytes = Column(Integer, nullable=True)
    tx_bytes = Column(Integer, nullable=True)
    rx_errors = Column(Integer, nullable=True)
    tx_errors = Column(Integer, nullable=True)
    rx_drops = Column(Integer, nullable=True)
    tx_drops = Column(Integer, nullable=True)
    rx_mbps = Column(Float, nullable=True)
    tx_mbps = Column(Float, nullable=True)
    last_sample_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("device_id", "iface_name", name="uq_device_iface_stats"),)


class DeviceFirewallAnalysis(Base):
    """Per-Mikrotik-device firewall rule-usage + firewall-log activity
    summary (services/firewall_analysis.py) — feeds Central's two
    dedicated firewall pages (rule usage, log activity), since Central
    never has a live connection to any device and needs SOMETHING
    persisted to show. Separate table from Device (not extra columns
    there) since this is a periodically-overwritten summary, not core
    device identity/config — mirrors HypervHost's own separation from
    WindowsHost for the same reason. One row per device, overwritten on
    every hourly poll (no history kept, same as DeviceInterfaceStats)."""
    __tablename__ = "device_firewall_analysis"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False, unique=True)
    checked_at = Column(DateTime, nullable=True)
    rules_active = Column(Integer, nullable=True)
    rules_unused = Column(Integer, nullable=True)
    unused_rule_labels = Column(Text, nullable=True)   # JSON list, capped
    log_count = Column(Integer, nullable=True)
    log_top_sources = Column(Text, nullable=True)      # JSON list of {ip, count}, capped
    log_recent = Column(Text, nullable=True)           # JSON list of parsed entries, capped
    last_status = Column(String, nullable=True)        # "ok" | "error"
    last_error = Column(Text, nullable=True)


class ScanRange(Base):
    __tablename__ = "scan_ranges"

    id = Column(Integer, primary_key=True, index=True)
    cidr = Column(String, nullable=False, unique=True)
    label = Column(String, nullable=True)
    active = Column(Boolean, default=True)
    # Optional per-range schedule override for services/vuln_scan.py's
    # weekly scan — NULL (both) = use the global MIKROTIK_VULN_SCAN_DAY/
    # MIKROTIK_VULN_SCAN_HOUR default, same as every range today.
    scan_day = Column(Integer, nullable=True)    # 0=Mon..6=Sun
    scan_hour = Column(Integer, nullable=True)   # 0-23


class DeviceBackup(Base):
    """Record of a backup taken on a Mikrotik device.
    Content is empty initially — v1 only records that backup exists on device.
    Later can be filled by downloading via FTP/SFTP."""
    __tablename__ = "device_backups"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    filename = Column(String, nullable=False)
    trigger = Column(String, default="manual")   # 'manual' | 'pre-upgrade'
    size_bytes = Column(Integer, default=0)
    content_b64 = Column(Text, nullable=True)    # base64 of file (filled by future FTP downloader)


class DeviceLink(Base):
    """An edge between two devices in the topology — discovered via
    /ip/neighbor (LLDP/CDP/MNDP) or via L2 tunnels (EOIP/GRE/VXLAN).

    Pair is stored canonically: device_a_id < device_b_id, so each link
    appears exactly once regardless of which side reported it.
    """
    __tablename__ = "device_links"

    id = Column(Integer, primary_key=True, index=True)
    device_a_id = Column(Integer, ForeignKey("devices.id"), nullable=False, index=True)
    device_b_id = Column(Integer, ForeignKey("devices.id"), nullable=False, index=True)
    interface_a = Column(String, nullable=True)   # port on device A
    interface_b = Column(String, nullable=True)   # port on device B
    link_type = Column(String, nullable=True)     # 'lldp' | 'cdp' | 'mndp' | 'eoip' | 'gre' | 'vxlan' | 'ipip'
    last_seen = Column(DateTime, default=datetime.utcnow)


class AppAccount(Base):
    """The single local admin account for this MikroManager instance.
    Password + mandatory TOTP MFA, both verified entirely locally — login
    keeps working even if the OVH central server/DB is unreachable, since
    it never depends on them."""
    __tablename__ = "app_account"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, nullable=False, unique=True)
    password_hash = Column(String, nullable=False)
    totp_secret_enc = Column(Text, nullable=True)  # encrypted; set at setup time
    mfa_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class ReportDef(Base):
    """3.93: a saved report - a ready-made one or one of your own - with an optional e-mail schedule (services/reports.py)."""
    __tablename__ = "report_def"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    builtin = Column(String, nullable=True)                        # a ready-made report id, or empty for one of your own
    params = Column(Text, nullable=True)                           # JSON {scope, columns, filters, sort, desc} of one of your own
    schedule = Column(String, nullable=False, default="none")      # none | daily | weekly | monthly
    format = Column(String, nullable=False, default="xlsx")        # csv | xlsx | docx
    hour = Column(Integer, nullable=True)
    weekday = Column(Integer, nullable=True)                       # 0 = Monday
    day = Column(Integer, nullable=True)                           # day of the month, 1-28
    recipients = Column(Text, nullable=True)                       # JSON list of e-mail addresses
    last_sent_at = Column(DateTime, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class ReportRun(Base):
    """3.93: one sending of a saved report (when, to whom, how many rows, ok / the error)."""
    __tablename__ = "report_run"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, nullable=False, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow)
    status = Column(String, nullable=False)
    error = Column(Text, nullable=True)
    rows = Column(Integer, nullable=True)
    recipients = Column(Text, nullable=True)


class Vendor(Base):
    """3.92: a vendor / supplier (services/procurement.py)."""
    __tablename__ = "vendor"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False, unique=True)
    contact = Column(String, nullable=True)
    email = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    website = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class Contract(Base):
    """3.92: a support / maintenance / warranty / lease / license / SLA contract (services/procurement.py)."""
    __tablename__ = "contract"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    kind = Column(String, nullable=False, default="support")
    number = Column(String, nullable=True)
    vendor_id = Column(Integer, nullable=True, index=True)
    start_at = Column(DateTime, nullable=True)
    end_at = Column(DateTime, nullable=True, index=True)
    notice_days = Column(Integer, nullable=True)                   # how many days before the end to be told
    value = Column(Float, nullable=True)
    currency = Column(String, nullable=True)
    auto_renew = Column(Boolean, nullable=False, default=False)
    owner = Column(String, nullable=True)                          # the person responsible (personal data: not sent to Central)
    notes = Column(Text, nullable=True)
    asset_ids = Column(Text, nullable=True)                        # JSON list of the assets it covers
    license_ids = Column(Text, nullable=True)                      # JSON list of the licenses it covers
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=True)


class PurchaseOrder(Base):
    """3.92: a purchase order with its items and a simple flow draft -> approved -> ordered -> received | cancelled (services/procurement.py)."""
    __tablename__ = "purchase_order"

    id = Column(Integer, primary_key=True, index=True)
    number = Column(String, nullable=False, unique=True)
    vendor_id = Column(Integer, nullable=True, index=True)
    status = Column(String, nullable=False, default="draft")
    items = Column(Text, nullable=False)                           # JSON [{description, kind, qty, unit_price, asset_type?, model?, license_id?}]
    total = Column(Float, nullable=True)
    currency = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    history = Column(Text, nullable=True)                          # JSON [{at, who, from, to}]
    ordered_at = Column(DateTime, nullable=True)
    received_at = Column(DateTime, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=True)


class Attachment(Base):
    """3.92: a file on a contract, an order or an asset, stored in data/attachments/ under a random name (services/procurement.py)."""
    __tablename__ = "attachment"

    id = Column(Integer, primary_key=True, index=True)
    owner_kind = Column(String, nullable=False)                    # contract | po | asset
    owner_id = Column(Integer, nullable=False, index=True)
    filename = Column(String, nullable=False)
    stored = Column(String, nullable=False)
    content_type = Column(String, nullable=True)
    size = Column(Integer, nullable=False, default=0)
    uploaded_by = Column(String, nullable=True)
    uploaded_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class SoftwareLicense(Base):
    """3.91: a software license entered by a person (services/licenses.py); compliance is computed from the software inventory."""
    __tablename__ = "software_license"

    id = Column(Integer, primary_key=True, index=True)
    product = Column(String, nullable=False)
    vendor = Column(String, nullable=True)
    kind = Column(String, nullable=False, default="per_device")    # per_device | per_user | per_server | per_core | site | subscription
    seats = Column(Integer, nullable=True)                         # empty for a site license
    match = Column(Text, nullable=False)                           # JSON list of parts of program names it covers
    exclude = Column(Text, nullable=True)                          # JSON list of parts to leave out
    valid_from = Column(DateTime, nullable=True)
    valid_until = Column(DateTime, nullable=True)
    cost = Column(Float, nullable=True)
    currency = Column(String, nullable=True)
    supplier = Column(String, nullable=True)
    reference = Column(String, nullable=True)                      # invoice / order / agreement number (stage D links contracts)
    key_enc = Column(Text, nullable=True)                          # the license key, encrypted; shown to an admin only
    notes = Column(Text, nullable=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=True)


class CiRelation(Base):
    """3.90: a relation between two configuration items entered by a person (services/cmdb.py), or an automatic one the operator hid
    (hidden=True; a business service membership is keyed by the negative service id in dst_id)."""
    __tablename__ = "ci_relation"

    id = Column(Integer, primary_key=True, index=True)
    src_id = Column(Integer, nullable=False, index=True)
    dst_id = Column(Integer, nullable=False, index=True)
    kind = Column(String, nullable=False)                   # runs_on | depends_on | connected_to | backs_up | member_of | uses_license | covered_by_contract
    note = Column(String, nullable=True)
    hidden = Column(Boolean, nullable=False, default=False)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AssetHistory(Base):
    """What an asset was before (3.74): a field's old and new value, when, and what said so - its other names and addresses ("R2-AP1,
    earlier: wAP / R2-ĄP1, 192.168.2.94"), its RouterOS updates, the entries joined into it. Kept as long as the asset."""
    __tablename__ = "asset_history"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, nullable=False, index=True)
    field = Column(String, nullable=False)                 # name / ip / model / os_version / serial / manufacturer / merged / ...
    old = Column(String, nullable=True)
    new = Column(String, nullable=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    source = Column(String, nullable=True)                 # inventory / identity: serial HM20B0T2CND / merge / routeros_api ...


class RemoteAccessTool(Base):
    """A remote access tool on a host (3.78: services/remote_access.py) - AnyDesk now; another tool is another `tool` value, no migration.
    present yes / no / unknown; tool_id is the tool's own ID (AnyDesk ID); unattended yes / no / unknown - never a password or its hash."""
    __tablename__ = "remote_access_tools"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, nullable=True, index=True)
    host_ip = Column(String, nullable=False, index=True)
    tool = Column(String, nullable=False)
    present = Column(String, nullable=False, default="unknown")
    install_type = Column(String, nullable=True)                   # service / portable / unknown
    version = Column(String, nullable=True)
    running = Column(Boolean, nullable=True)
    service_start = Column(String, nullable=True)                  # auto / manual / disabled
    tool_id = Column(String, nullable=True)
    unattended = Column(String, nullable=True)
    outdated = Column(Boolean, nullable=True)
    portable_paths = Column(Text, nullable=True)                   # JSON list
    last_incoming = Column(Text, nullable=True)                    # JSON {at, remote_id, result}
    source = Column(String, nullable=True)                         # registry / service / process / file / package / netflow
    seen_at = Column(DateTime, nullable=True)
    first_seen_at = Column(DateTime, nullable=True)
    __table_args__ = (UniqueConstraint("host_ip", "tool", name="uq_remote_access_host_tool"),)


class AssetLogon(Base):
    """One logon on an asset, read from its own source (services/logons.py, 3.70): who, when, how, from where, whether it worked.
    Technical accounts (machine accounts, SYSTEM, the agent's own account ...) are never stored; network logons (type 3) only counted
    (AssetLogonDaily). Personal data under the GDPR: only the fields needed for security, kept LOGON_RETENTION_DAYS (90 by default)."""
    __tablename__ = "asset_logons"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, nullable=True, index=True)          # the inventory asset (by address) when known
    host_ip = Column(String, nullable=True, index=True)
    host_name = Column(String, nullable=True)
    user = Column(String, nullable=False, index=True)
    domain = Column(String, nullable=True)
    logon_type = Column(String, nullable=True)                     # interactive / rdp / cached / unlock / ssh / winbox / api / web / redfish / domain ...
    source_ip = Column(String, nullable=True)
    source_host = Column(String, nullable=True)
    at = Column(DateTime, nullable=False, index=True)
    ended_at = Column(DateTime, nullable=True)
    result = Column(String, nullable=False, default="success")     # success / failure
    source = Column(String, nullable=False)                        # event_log / wazuh / wtmp / auth_log / routeros_api / routeros_log / idrac / ad
    is_privileged = Column(Boolean, nullable=False, default=False)
    dedup = Column(String, nullable=False, unique=True)            # source|host|user|time|result - the same logon read twice is one row


class AssetLogonDaily(Base):
    """Network logons (Windows type 3: file shares, RPC ...) only counted - thousands a day, not stored one by one (3.70)."""
    __tablename__ = "asset_logon_daily"

    id = Column(Integer, primary_key=True, index=True)
    host_ip = Column(String, nullable=False, index=True)
    day = Column(String, nullable=False)                           # YYYY-MM-DD
    network_success = Column(Integer, nullable=False, default=0)
    network_failure = Column(Integer, nullable=False, default=0)
    __table_args__ = (UniqueConstraint("host_ip", "day", name="uq_logon_daily"),)


class AuditLog(Base):
    """Who did what — one row per mutating (non-GET) API request that
    reached a handler, written by services/audit.py. Insert-only: no code
    path anywhere updates or deletes a row here. Each entry is also queued
    via services/activity.py, which the next uplink cycle forwards into
    OVH's existing activity_log table — a copy that has already left this
    machine before anyone here could tamper with it."""
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    username = Column(String, nullable=False)
    role = Column(String, nullable=False)      # admin | viewer
    source = Column(String, nullable=False)    # local | ovh
    method = Column(String, nullable=False)
    path = Column(String, nullable=False)
    status_code = Column(Integer, nullable=False)
    ip = Column(String, nullable=True)


class VulnHost(Base):
    """A host discovered by the passive vulnerability scanner (services/vuln_scan.py).
    May or may not correspond to a known Device — the vuln scanner covers the
    whole network (Windows/Linux servers included), not just Mikrotik/Cisco gear."""
    __tablename__ = "vuln_hosts"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=True)
    # Optional: attach existing credentials (same Credential model used for
    # Mikrotik devices) to enable a deeper, authenticated SSH identity check
    # (os-release/uname) for this specific host on top of the passive banner
    # grab. Opt-in per host — most hosts have none and stay purely passive.
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    last_scan_at = Column(DateTime, default=datetime.utcnow)
    # Separate, longer-cadence TTL from last_scan_at — a full installed-
    # package audit (services/vuln_scan.py's _package_audit) can submit
    # thousands of packages in one vulners.com call, so it only runs once
    # per MIKROTIK_VULN_PACKAGE_AUDIT_DAYS, not on every weekly scan.
    last_package_audit_at = Column(DateTime, nullable=True)


class VulnService(Base):
    """One open, fingerprinted service on a VulnHost (e.g. port 22 -> OpenSSH 8.2)."""
    __tablename__ = "vuln_services"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("vuln_hosts.id"), nullable=False, index=True)
    port = Column(Integer, nullable=False)
    proto = Column(String, default="tcp")
    service_name = Column(String, nullable=True)   # "ssh", "http", "smb", ...
    product = Column(String, nullable=True)         # parsed product, e.g. "OpenSSH"
    version = Column(String, nullable=True)         # parsed version, e.g. "8.2"
    banner_raw = Column(Text, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("host_id", "port", name="uq_vuln_service_host_port"),)


class VulnPackage(Base):
    """One installed package/software entry on a VulnHost, from a full
    credentialed audit (dpkg/rpm listing over SSH, or KB+installed-software
    over WinRM) — as opposed to VulnService, which is network-exposed ports,
    this is the host's local software inventory. Only populated for hosts
    where credentials already work (see _package_audit in vuln_scan.py)."""
    __tablename__ = "vuln_packages"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("vuln_hosts.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    version = Column(String, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("host_id", "name", name="uq_vuln_package_host_name"),)


class VulnFinding(Base):
    """A CVE match for a (product, version) pair, cached from NVD so a weekly
    re-scan doesn't re-query the same version repeatedly (see queried_at TTL
    check in services/vuln_scan.py)."""
    __tablename__ = "vuln_findings"

    id = Column(Integer, primary_key=True, index=True)
    product = Column(String, nullable=False, index=True)
    version = Column(String, nullable=False)
    cve_id = Column(String, nullable=False)
    cvss_score = Column(Float, nullable=True)
    severity = Column(String, nullable=True)  # CRITICAL | HIGH | MEDIUM | LOW
    summary = Column(Text, nullable=True)
    published = Column(String, nullable=True)
    ref_url = Column(String, nullable=True)
    queried_at = Column(DateTime, default=datetime.utcnow)
    # how the CVE was tied to this version (services/vuln_match.py): "cpe-range" (NVD's affected ranges include it), "package" (the
    # distribution's advisory for the installed package), "banner" (a keyword search / no ranges to compare with); NULL = from before 3.58
    match_source = Column(String, nullable=True)
    evaluation = Column(String, nullable=True)       # affected | unknown (not_affected ones are not stored)
    fixed_version = Column(String, nullable=True)    # the first version without the flaw, when NVD's range says it

    __table_args__ = (UniqueConstraint("product", "version", "cve_id", name="uq_vuln_finding"),)


class VulnRemediation(Base):
    """Remediation status for a specific finding — deliberately a SEPARATE
    table from VulnFinding, not new columns on it: VulnFinding rows are a
    re-fetched CVE cache that services/vuln_scan.py's _get_findings_for
    DELETEs and recreates every NVD_CACHE_DAYS, which would silently wipe
    any status stored directly on that table. Keyed by the same (product,
    version, cve_id) identity, so status survives the cache refresh and
    re-attaches automatically when the same CVE reappears.

    severity is snapshotted here at first-seen time (not read live from
    VulnFinding) so SLA due-date computation still works even between
    cache refreshes — CVSS/severity for a published CVE essentially never
    changes anyway."""
    __tablename__ = "vuln_remediation"

    id = Column(Integer, primary_key=True, index=True)
    product = Column(String, nullable=False, index=True)
    version = Column(String, nullable=False)
    cve_id = Column(String, nullable=False)
    severity = Column(String, nullable=True)
    status = Column(String, nullable=False, default="open")  # open | in_progress | accepted_risk | resolved
    note = Column(Text, nullable=True)
    updated_by = Column(String, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow)
    first_seen_at = Column(DateTime, default=datetime.utcnow)
    # an accepted risk is an exception: who approved it and until when (after that it is an open finding again); resolved_at is when it was fixed (set when the scan no longer finds it)
    approved_by = Column(String, nullable=True)
    valid_until = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("product", "version", "cve_id", name="uq_vuln_remediation"),)


class SecurityEvent(Base):
    """One alert event as the agent produced it (failed logins, a host going down, a Wazuh alert, a VM
    without heartbeat ...) — kept locally for 30 days so the Security Summary dashboard can chart events
    over time and by type. Only a type, a device name and a count: no log text. See
    services/security_summary.py."""
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    ts = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    type = Column(String, nullable=False, index=True)
    device_name = Column(String, nullable=True)
    count = Column(Integer, nullable=False, default=1)


class Asset(Base):
    """One piece of equipment on the network — the unified inventory (services/assets.py). Built from everything the
    agent already knows (Mikrotik/Cisco/SNMP devices, Linux/Windows hosts, Dell servers, Hyper-V VMs, the port scan, the
    DHCP/ARP tables of the routers) and, where credentials allow, from a hardware scan. `key` is the stable identity
    ("ip:10.0.0.5", or "vm:<guid>" for a VM without an address); an address change is followed by MAC."""
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String, nullable=False, unique=True, index=True)
    ip = Column(String, nullable=True, index=True)
    mac = Column(String, nullable=True, index=True)
    name = Column(String, nullable=True)
    asset_type = Column(String, nullable=False, default="other")   # windows | linux | network | printer | virtual | server | other
    role = Column(String, nullable=True)                           # server | workstation (computers only)
    manufacturer = Column(String, nullable=True)
    model = Column(String, nullable=True)
    serial = Column(String, nullable=True)
    os_name = Column(String, nullable=True)
    os_version = Column(String, nullable=True)
    location_override = Column(String, nullable=True)
    place = Column(String, nullable=True)                          # where it physically is, as written by the operator: room, desk, wall socket / patch panel port
    owner = Column(String, nullable=True)                          # who is responsible for it (a person or a team)
    criticality = Column(String, nullable=True)                    # low | medium | high | critical - what its loss means for the business
    monitor = Column(Integer, nullable=True)                       # availability monitoring (services/availability.py): 1 on, 0 off, NULL = automatic (network gear, servers, anything others hang on)
    # 3.76 (services/asset_state.py): when something last proved the device is there (an ARP entry, a bound lease, a ping / port answer,
    # a managed host's successful check) - last_seen_at is not that: a router's liveness loop wrote it at every try, answered or not
    alive_at = Column(DateTime, nullable=True)
    state = Column(String, nullable=True)                          # None (in use) / probably_removed / decommissioned / replaced_by / ignore
    state_since = Column(DateTime, nullable=True)
    replaced_by = Column(Integer, nullable=True)                   # the asset that replaced it (state replaced_by)
    # 3.89: the hardware life and what it cost (services/asset_itam.py) - entered by people, never read from devices
    lifecycle_stage = Column(String, nullable=True)                # ordered | in_stock | deployed | in_repair | retired | disposed (empty = deployed)
    purchased_at = Column(DateTime, nullable=True)
    warranty_until = Column(DateTime, nullable=True)
    replace_at = Column(DateTime, nullable=True)                   # planned replacement
    disposed_at = Column(DateTime, nullable=True)
    disposal_method = Column(String, nullable=True)                # recycled | sold | donated | returned | destroyed | lost | other
    cost = Column(Float, nullable=True)
    currency = Column(String, nullable=True)
    supplier = Column(String, nullable=True)
    invoice_no = Column(String, nullable=True)                     # invoice / purchase order number
    cost_center = Column(String, nullable=True)
    asset_tag = Column(String, nullable=True, index=True)          # the inventory number on the label
    ci_class = Column(String, nullable=True)                       # 3.90: the CMDB class set by the operator (services/cmdb.py); empty = suggested
    manual_groups = Column(Text, nullable=True)                    # JSON list of tags added by the operator
    notes = Column(Text, nullable=True)
    scan_level = Column(String, nullable=False, default="passive")  # credentialed | snmp | passive
    refs = Column(Text, nullable=True)                             # JSON {device_id, linux_host_id, windows_host_id, vuln_host_id, dell_server_id, hyperv_vm_id}
    details = Column(Text, nullable=True)                          # JSON hardware details from a scan (stage 2+)
    first_seen_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    last_seen_at = Column(DateTime, nullable=True)
    last_scan_at = Column(DateTime, nullable=True)
    last_scan_status = Column(String, nullable=True)               # ok | error
    last_scan_error = Column(Text, nullable=True)


class AssetScanSettings(Base):
    """How often the inventory scans repeat (services/asset_scan.py): computers (WinRM / SSH) and the other devices (SNMP)."""
    __tablename__ = "asset_scan_settings"

    id = Column(Integer, primary_key=True)
    computers_hours = Column(Float, nullable=True)
    devices_hours = Column(Float, nullable=True)
    sweep_baseline_at = Column(DateTime, nullable=True)   # set once the first LAN discovery has been folded into the inventory as "already known"


class ServiceDeskTicket(Base):
    """A ticket MikroManager opened (or is about to open) in ManageEngine ServiceDesk Plus for an outage, and its life cycle
    (services/servicedesk_tickets.py): pending (the outage has to last `delay` minutes first) -> open (ticket created) -> recovering
    (the thing came back; the ticket is being resolved and closed) -> closed. An outage that ends before the delay is "cancelled": no
    ticket was ever made. One active row per (rule, key)."""
    __tablename__ = "servicedesk_tickets"

    id = Column(Integer, primary_key=True, index=True)
    rule = Column(String, nullable=False)                    # wan | service | idrac
    key = Column(String, nullable=False)                     # what is down: "device:iface", "platform:host:service", "server id"
    state = Column(String, nullable=False, default="pending", index=True)    # pending | open | recovering | closed | cancelled
    subject = Column(String, nullable=True)
    description = Column(Text, nullable=True)
    what = Column(String, nullable=True)                     # short phrase for the closing text ("Łącze WAN R1 (ether1)")
    down_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    up_at = Column(DateTime, nullable=True)
    open_after = Column(DateTime, nullable=True)             # not before this (the delay), then retried with a back-off on errors
    sdp_id = Column(String, nullable=True)
    sdp_display_id = Column(String, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, nullable=False, default=0)
    last_error = Column(Text, nullable=True)
    note = Column(Text, nullable=True)                       # what happened at closing (resolution text, or why only "resolved")


class SocAlert(Base):
    """One alert of the SOC layer (services/soc.py): what the detectors and the connected systems (Wazuh, Checkmk, PRTG, the agent's own
    monitors and rules) reported, merged into one row per thing and kept through its life - new -> ack -> in_progress -> closed /
    false_positive. A repeat of the same thing (same `fingerprint`) while the alert is open adds to `count` instead of making a new row;
    a recovery event closes it by itself. `log` is the trail of who did what and when (JSON list)."""
    __tablename__ = "soc_alerts"

    id = Column(Integer, primary_key=True, index=True)
    fingerprint = Column(String, nullable=False, index=True)        # family|device|detail - what makes two events the same alert
    rule = Column(String, nullable=False, index=True)               # the event type or rule id ("failed_logins", "wazuh_alert", "rule.new_device")
    source = Column(String, nullable=False, default="agent")        # agent | wazuh | checkmk | prtg | rules
    category = Column(String, nullable=False, default="other", index=True)   # auth | availability | detection | network | hardware | resource | vulnerability | system | other
    severity = Column(String, nullable=False, default="low")        # info | low | medium | high | critical
    rank = Column(Integer, nullable=False, default=1, index=True)   # numeric severity, for sorting
    title = Column(String, nullable=True)                           # English fallback; the page translates by `rule`
    device_name = Column(String, nullable=True, index=True)
    ip = Column(String, nullable=True)
    asset_id = Column(Integer, nullable=True, index=True)           # the inventory asset it is about, when it could be matched
    detail = Column(Text, nullable=True)                            # JSON evidence (sources, users, rule description, plugin output ...)
    status = Column(String, nullable=False, default="new", index=True)       # new | ack | in_progress | false_positive | closed
    owner = Column(String, nullable=True)
    note = Column(Text, nullable=True)
    count = Column(Integer, nullable=False, default=1)
    mitre = Column(String, nullable=True)                           # ATT&CK technique ids, comma-separated
    first_seen = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    last_seen = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    closed_at = Column(DateTime, nullable=True)
    closed_by = Column(String, nullable=True)                       # a user name, or "auto: recovered" / "auto: stale"
    log = Column(Text, nullable=True)                               # JSON [{t, who, a, v}]
    esc_level = Column(Integer, nullable=False, default=0)          # how many times it was escalated for staying unacknowledged (services/escalation.py)
    root_asset_id = Column(Integer, nullable=True, index=True)      # an availability alert of something behind a device that is down itself: that device (services/availability.py)
    root_name = Column(String, nullable=True)


class UpsTarget(Base):
    """A UPS read over SNMP (services/ups_monitor.py)."""
    __tablename__ = "ups_targets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    ip = Column(String, nullable=False)
    port = Column(Integer, nullable=False, default=161)
    community_enc = Column(String, nullable=True)                # Fernet-encrypted; none = the communities the agent already knows for the address
    enabled = Column(Boolean, nullable=False, default=True)
    state = Column(Text, nullable=True)                          # JSON of the last reading
    last_check = Column(DateTime, nullable=True)
    last_ok = Column(DateTime, nullable=True)
    last_error = Column(String, nullable=True)


class SnmpSensor(Base):
    """Any numeric SNMP value the operator names (a temperature probe, a PDU current ...), recorded as a metric series (services/ups_monitor.py)."""
    __tablename__ = "snmp_sensors"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    ip = Column(String, nullable=False)
    port = Column(Integer, nullable=False, default=161)
    community_enc = Column(String, nullable=True)
    oid = Column(String, nullable=False)
    scale = Column(Float, nullable=False, default=1.0)           # the value is multiplied by this (0.1: tenths of a degree)
    unit = Column(String, nullable=True)
    kind = Column(String, nullable=False, default="other")       # the metric kind: temp | other | cpu | mem | disk
    enabled = Column(Boolean, nullable=False, default=True)
    last_value = Column(Float, nullable=True)
    last_check = Column(DateTime, nullable=True)
    last_ok = Column(DateTime, nullable=True)
    last_error = Column(String, nullable=True)


class MetricSeries(Base):
    """One measured thing with a history (services/metrics.py): the CPU of a router, the C: drive of a server, the charge of a UPS ..."""
    __tablename__ = "metric_series"

    key = Column(String, primary_key=True)                       # "win:3:disk:C:", "dev:12:cpu", "ups:7:charge"
    name = Column(String, nullable=False)                        # "DC1 · C:" - the part before " · " is the device
    kind = Column(String, nullable=False, default="other", index=True)     # cpu | mem | disk | temp | ups_charge ...
    asset_id = Column(Integer, nullable=True)
    unit = Column(String, nullable=False, default="%")
    last_value = Column(Float, nullable=True)
    last_at = Column(DateTime, nullable=True)


class MetricSample(Base):
    """A reading of a series: every 10 minutes for 14 days, then one per hour up to 90 days."""
    __tablename__ = "metric_samples"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String, nullable=False, index=True)
    at = Column(DateTime, nullable=False, index=True)
    value = Column(Float, nullable=False)


class AnomalyEvent(Base):
    """One stretch of unusual behaviour of a host found by services/anomaly.py: its metric series left their own learned range (per hour
    of the week) and stayed out of it. `series` is what was unusual at the peak; `verdict` is the operator's label (true = a real
    problem, false = a false alarm) - the ground truth the detector is measured against."""
    __tablename__ = "anomaly_events"

    id = Column(Integer, primary_key=True, index=True)
    host_key = Column(String, nullable=False, index=True)          # "win:3", "bmc:2", "dev:12" - the prefix of the metric keys
    host_name = Column(String, nullable=True)
    category = Column(String, nullable=False, default="resource")  # resource | hardware | network (NetFlow) | security (Wazuh)
    severity = Column(String, nullable=False, default="medium")
    started_at = Column(DateTime, nullable=False, index=True)
    last_seen = Column(DateTime, nullable=False)
    ended_at = Column(DateTime, nullable=True, index=True)          # None while it is still open
    peak_score = Column(Float, nullable=False, default=0.0)
    series = Column(Text, nullable=True)                            # JSON [{key, name, unit, value, expected, low, high, score}]
    if_score = Column(Float, nullable=True)                         # the host's multivariate (Isolation Forest) score at its highest, 0..1
    verdict = Column(String, nullable=True)                         # None | "true" | "false"
    verdict_by = Column(String, nullable=True)
    verdict_at = Column(DateTime, nullable=True)


class HostLogCursor(Base):
    """Where the reading of a host's security events (services/host_logs.py) got to: the time of the last successful read, the last error, how many events were seen."""
    __tablename__ = "host_log_cursors"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String, nullable=False, index=True)           # windows | linux
    host_id = Column(Integer, nullable=False, index=True)
    last_at = Column(DateTime, nullable=True)                    # events up to here have been read
    last_run_at = Column(DateTime, nullable=True)
    last_ok_at = Column(DateTime, nullable=True)
    last_error = Column(String, nullable=True)
    events_total = Column(Integer, nullable=False, default=0)


class MaintenanceWindow(Base):
    """A planned period in which the alerts of some devices (or of the whole network) are muted towards Central (services/maintenance.py)."""
    __tablename__ = "maintenance_windows"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False, default="once")        # once | weekly
    starts_at = Column(DateTime, nullable=True)                  # once: UTC
    ends_at = Column(DateTime, nullable=True)
    days = Column(String, nullable=True)                         # weekly: "0,6" (Monday = 0), in the agent's local time
    start_time = Column(String, nullable=True)                   # weekly: "02:00"
    duration_min = Column(Integer, nullable=True)
    scope_all = Column(Boolean, nullable=False, default=False)
    asset_ids = Column(Text, nullable=False, default="[]")       # JSON list of asset ids
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class TlsCheck(Base):
    """One TLS endpoint (ip:port) the agent reads the certificate and protocols of (services/tls_scan.py)."""
    __tablename__ = "tls_checks"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, index=True)
    port = Column(Integer, nullable=False)
    manual = Column(Boolean, nullable=False, default=False)      # added by hand (kept even when the vulnerability scan no longer sees the service)
    subject = Column(String, nullable=True)
    issuer = Column(String, nullable=True)
    names = Column(Text, nullable=True)                          # JSON list of the names in the certificate
    not_before = Column(DateTime, nullable=True)
    not_after = Column(DateTime, nullable=True, index=True)
    key_desc = Column(String, nullable=True)
    sig_alg = Column(String, nullable=True)
    self_signed = Column(Boolean, nullable=False, default=False)
    protocol = Column(String, nullable=True)                     # the one negotiated
    cipher = Column(String, nullable=True)
    legacy = Column(Text, nullable=True)                         # JSON list of the legacy protocols still accepted
    findings = Column(Text, nullable=True)                       # JSON list of {code, severity, message}
    last_check_at = Column(DateTime, nullable=True)
    last_ok_at = Column(DateTime, nullable=True)
    error = Column(String, nullable=True)


class SoarAction(Base):
    """A response action (services/soar.py): proposed by a person or from an alert, executed only after approval. For block_ip the address goes on the router's block list with a timeout."""
    __tablename__ = "soar_actions"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String, nullable=False)                        # block_ip | install_rule
    target = Column(String, nullable=True, index=True)           # the address (block_ip)
    device_ids = Column(Text, nullable=False, default="[]")      # JSON list of router ids
    ttl_min = Column(Integer, nullable=False, default=0)
    reason = Column(String, nullable=False, default="")
    alert_id = Column(Integer, nullable=True, index=True)
    internal = Column(Boolean, nullable=False, default=False)    # the target is an internal address (confirmed explicitly)
    status = Column(String, nullable=False, default="pending", index=True)   # pending | approved | rejected | executed | failed | expired | lifted
    proposed_by = Column(String, nullable=True)
    proposed_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    decided_by = Column(String, nullable=True)
    decided_at = Column(DateTime, nullable=True)
    executed_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)                 # pending: the proposal lapses; executed block: the block ends
    result = Column(Text, nullable=True)                         # JSON: one entry per router


class AvailState(Base):
    """The current reachability of one monitored asset (services/availability.py): up | down (it does not answer and what it hangs on does)
    | unreachable (it does not answer because the device it hangs on - switch, access point, router, Hyper-V host - is down)."""
    __tablename__ = "avail_state"

    asset_id = Column(Integer, primary_key=True)
    state = Column(String, nullable=False, default="up")
    since = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_check = Column(DateTime, nullable=True)
    first_check = Column(DateTime, nullable=False, default=datetime.utcnow)     # the start of the observation: uptime is counted from here
    alerted = Column(Boolean, nullable=False, default=False)                  # a down alert was raised and its recovery is still to be reported
    root_asset_id = Column(Integer, nullable=True)                              # unreachable: the device that is down
    detail = Column(String, nullable=True)                                      # how it was last checked ("ping OK", "TCP 443 open", why it failed)


class AssetSource(Base):
    """One source of data about one asset and when it last delivered (services/comm_watch.py): icmp, routeros_api, syslog, netflow, winrm,
    ssh, host_logs, redfish. A source that delivered on EXPECT_DAYS different days becomes expected; `expected_override` (1 / 0) is the
    operator's word and wins. gap_avg is the learned cadence (seconds between deliveries) so a quiet but healthy source is not alarmed."""
    __tablename__ = "asset_sources"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, nullable=False, index=True)
    source = Column(String, nullable=False)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    last_day = Column(String, nullable=True)              # the last UTC day it delivered (YYYY-MM-DD)
    days_seen = Column(Integer, nullable=False, default=0)
    gap_avg = Column(Float, nullable=True)
    error = Column(String, nullable=True)                 # the last delivery failed with this (the data are stale)
    error_at = Column(DateTime, nullable=True)
    expected_override = Column(Integer, nullable=True)    # 1 expected / 0 not expected / NULL automatic

    __table_args__ = (UniqueConstraint("asset_id", "source", name="uq_asset_source"),)


class AssetComm(Base):
    """The communication state of one asset over its expected sources (services/comm_watch.py): ok | down | silent | degraded | stale,
    since when, whether a SOC alert is open for it, and what is missing."""
    __tablename__ = "asset_comm"

    asset_id = Column(Integer, primary_key=True)
    state = Column(String, nullable=False, default="ok")
    since = Column(DateTime, nullable=False, default=datetime.utcnow)
    bad_since = Column(DateTime, nullable=True)           # when the current problem began (kept through the recovery wait)
    ok_since = Column(DateTime, nullable=True)            # the recovery wait: ok since then, closed after RECOVER_SEC
    alerted = Column(Boolean, nullable=False, default=False)
    missing = Column(Text, nullable=True)                 # JSON [{source, last_seen, error}]
    cause = Column(String, nullable=True)                 # grouped under: the device above that is down / silent


class AvailEvent(Base):
    """One change of state of a monitored asset: the history the uptime and the outage list are computed from (kept 400 days)."""
    __tablename__ = "avail_events"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, nullable=False, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    state = Column(String, nullable=False)                      # the state it changed TO
    root_asset_id = Column(Integer, nullable=True)
    root_name = Column(String, nullable=True)
    detail = Column(String, nullable=True)


class AiQuery(Base):
    """A question put to the AI assistant (services/ai_assistant.py): who asked, what, which tools ran and how many tokens it took. Kept 90 days - what was
    sent out of the organisation can always be looked up."""
    __tablename__ = "ai_queries"

    id = Column(Integer, primary_key=True, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    username = Column(String, nullable=True)
    question = Column(Text, nullable=False)
    tools = Column(String, nullable=True)                # comma-separated names of the tools that ran
    input_tokens = Column(Integer, nullable=False, default=0)
    output_tokens = Column(Integer, nullable=False, default=0)
    model = Column(String, nullable=True)
    error = Column(String, nullable=True)


class ConfigSnapshot(Base):
    """One version of the configuration of a MikroTik device (services/config_history.py): the normalised plain-text /export, stored when it changed."""
    __tablename__ = "config_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, nullable=False, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    sha = Column(String, nullable=False)
    text = Column(Text, nullable=False)
    size = Column(Integer, nullable=False, default=0)
    lines = Column(Integer, nullable=False, default=0)
    added = Column(Integer, nullable=True)               # lines added / removed against the previous version (none for the first one)
    removed = Column(Integer, nullable=True)
    sections = Column(Text, nullable=True)               # JSON list of the sections of the export that changed


class ConfigCheck(Base):
    """When the configuration of a device was last read, whether that failed, and when it last changed."""
    __tablename__ = "config_checks"

    device_id = Column(Integer, primary_key=True)
    last_check_at = Column(DateTime, nullable=True)
    last_error = Column(String, nullable=True)
    last_change_at = Column(DateTime, nullable=True)


class SyslogEvent(Base):
    """A message of a device that was kept (services/syslog_receiver.py): syslog of severity notice or worse, every SNMP trap, and whatever raised an alert
    (info too when asked for). 14 days, at most 30 000 rows."""
    __tablename__ = "syslog_events"

    id = Column(Integer, primary_key=True, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    source_ip = Column(String, nullable=False, index=True)
    asset_id = Column(Integer, nullable=True)
    host = Column(String, nullable=True)                 # the host name the message says (traps: the agent address)
    app = Column(String, nullable=True)                  # tag / RouterOS topics / the trap's name
    facility = Column(Integer, nullable=True)
    severity = Column(Integer, nullable=False, default=6)  # syslog 0 (emergency) .. 7 (debug)
    kind = Column(String, nullable=False, default="syslog")   # syslog | trap
    message = Column(Text, nullable=False)
    raised = Column(String, nullable=True)               # the detections it raised an alert for, comma-separated
    # the RouterOS line read into fields (services/routeros_log.py): login_failed, config_change, ipsec_fail ...; from where, who, how, which port
    log_kind = Column(String, nullable=True)
    src_ip = Column(String, nullable=True)
    user_name = Column(String, nullable=True)
    service = Column(String, nullable=True)
    iface = Column(String, nullable=True)


class BizService(Base):
    """A business service (services/business_services.py): what people use - "e-mail", "accounting", "the shop" - defined as the equipment it needs.
    Its state follows from the availability of the members (all of them needed / any one is enough / at least N), its history gives the SLA."""
    __tablename__ = "biz_services"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False, unique=True)
    description = Column(String, nullable=True)
    mode = Column(String, nullable=False, default="all")        # all | any | min
    min_up = Column(Integer, nullable=True)                      # mode "min": how many members have to be up
    target = Column(Float, nullable=True)                        # the SLA target, % of the month the service is not down
    members = Column(Text, nullable=False, default="[]")         # JSON list of asset ids
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class BizState(Base):
    """The current state of a business service: ok | degraded (it works, something it relies on is missing) | down | unknown (no member checked yet)."""
    __tablename__ = "biz_state"

    service_id = Column(Integer, primary_key=True)
    state = Column(String, nullable=False, default="unknown")
    since = Column(DateTime, nullable=False, default=datetime.utcnow)
    first_check = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_check = Column(DateTime, nullable=True)
    detail = Column(Text, nullable=True)                         # JSON {up, total, missing: [names]}
    alerted = Column(Boolean, nullable=False, default=False)
    problem_since = Column(DateTime, nullable=True)              # when the current outage (degraded or down) began


class BizEvent(Base):
    """One change of state of a business service: the history the SLA and the outage list are computed from (kept 400 days)."""
    __tablename__ = "biz_events"

    id = Column(Integer, primary_key=True, index=True)
    service_id = Column(Integer, nullable=False, index=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    state = Column(String, nullable=False)
    root_name = Column(String, nullable=True)                    # what was missing, as text ("sw1, nas")


class VulnDaily(Base):
    """One row per day: how many open vulnerabilities (per severity) and vulnerable assets there were - the history behind the
    "vulnerable assets over time" chart (services/assets.py record_vuln_day). The vulnerability data itself keeps no history."""
    __tablename__ = "vuln_daily"

    day = Column(String, primary_key=True)          # YYYY-MM-DD (UTC)
    assets = Column(Integer, nullable=False, default=0)
    critical = Column(Integer, nullable=False, default=0)
    high = Column(Integer, nullable=False, default=0)
    medium = Column(Integer, nullable=False, default=0)
    low = Column(Integer, nullable=False, default=0)


class AssetPeripheral(Base):
    """A monitor, printer or other device attached to a computer asset, found by a credentialed scan of that
    computer (stage 2)."""
    __tablename__ = "asset_peripherals"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False, index=True)
    kind = Column(String, nullable=False)                          # monitor | printer | usb | other
    name = Column(String, nullable=True)
    manufacturer = Column(String, nullable=True)
    model = Column(String, nullable=True)
    serial = Column(String, nullable=True)
    details = Column(Text, nullable=True)                          # JSON
    last_seen_at = Column(DateTime, nullable=True)


class Rack(Base):
    """A server rack / cabinet (services/racks.py): a named stack of `units` rack units that devices are placed in."""
    __tablename__ = "racks"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    location = Column(String, nullable=True)       # matches the asset "location" - what the suggestion of devices for this rack goes by
    units = Column(Integer, nullable=False, default=42)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class RackItem(Base):
    """One thing mounted in a rack: an inventory asset (asset_id) or a manual item (patch panel, UPS, shelf ...).
    `u` is the lowest unit it occupies (1 = bottom), `height` how many units it spans."""
    __tablename__ = "rack_items"

    id = Column(Integer, primary_key=True, index=True)
    rack_id = Column(Integer, ForeignKey("racks.id"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    kind = Column(String, nullable=False, default="asset")      # asset | patch_panel | switch | ups | pdu | cable_manager | shelf | blank | other
    label = Column(String, nullable=True)
    u = Column(Integer, nullable=False)
    height = Column(Integer, nullable=False, default=1)
    port_count = Column(Integer, nullable=True)                 # manual items: how many ports to draw (patch panel 24, ...)
    notes = Column(Text, nullable=True)


class RackLink(Base):
    """A cable the operator drew by hand (patch panels and unmanaged devices report nothing themselves)."""
    __tablename__ = "rack_links"

    id = Column(Integer, primary_key=True, index=True)
    rack_id = Column(Integer, ForeignKey("racks.id"), nullable=False, index=True)
    item_a_id = Column(Integer, ForeignKey("rack_items.id"), nullable=False, index=True)
    port_a = Column(String, nullable=True)
    item_b_id = Column(Integer, ForeignKey("rack_items.id"), nullable=True, index=True)
    port_b = Column(String, nullable=True)
    remote_text = Column(String, nullable=True)                 # the other end when it is not in this rack ("wall socket B12")
    label = Column(String, nullable=True)
    cable = Column(String, nullable=True)                       # cat6 | fibre | dac | power | other


class HostGroup(Base):
    """An operator-defined group of Linux or Windows servers (services/host_groups.py) — what the
    "update / restart the whole group" buttons act on. Per platform: a group holds only hosts of
    its own platform. Deleting a group just un-assigns its hosts."""
    __tablename__ = "host_groups"

    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String, nullable=False)        # "linux" | "windows"
    name = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("platform", "name", name="uq_host_group_name"),)


class LinuxHost(Base):
    """A Linux server the operator has opted into centralized apt-based patch
    management (services/linux_manage.py). Discovered from services/
    vuln_scan.py's own weekly scan (any host with an open port 22) — but
    deliberately a SEPARATE table from VulnHost, not new columns on it:
    VulnHost rows get deleted the moment one weekly CVE scan doesn't see
    them (_prune_dead_hosts in vuln_scan.py), which would silently drop a
    host from a curated, opted-in management list just because it was
    briefly offline. VulnHost also has no persisted distro/package-manager
    identity — this table is the first to need that.

    managed=False until an operator explicitly opts in (mirrors
    edge_devices.enabled in ovh/schema.sql — auto-discovered rows start
    disabled) — apt upgrade must never run on a host nobody reviewed."""
    __tablename__ = "linux_hosts"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    hostname = Column(String, nullable=True)
    distro_id = Column(String, nullable=True)          # /etc/os-release ID, e.g. "ubuntu"
    distro_pretty = Column(String, nullable=True)       # PRETTY_NAME, e.g. "Ubuntu 22.04.3 LTS"
    distro_version = Column(String, nullable=True)      # VERSION_ID
    package_manager = Column(String, nullable=True)     # "apt" — only actionable value in v1
    managed = Column(Boolean, nullable=False, default=False)
    source = Column(String, nullable=False, default="auto")   # "auto" | "manual"
    first_seen_at = Column(DateTime, default=datetime.utcnow)
    last_seen_at = Column(DateTime, default=datetime.utcnow)
    last_check_at = Column(DateTime, nullable=True)
    last_upgrade_at = Column(DateTime, nullable=True)
    upgradable_count = Column(Integer, nullable=True)
    reboot_required_since = Column(DateTime, nullable=True)   # since when a restart is pending, from the host (services/server_health.note_reboot)
    reboot_since_source = Column(String, nullable=True)       # file (/var/run/reboot-required) / kernel_install / agent_upgrade / unknown
    machine_id = Column(String, nullable=True)            # /etc/machine-id: the host's key across renames - 3.74
    upgradable_packages = Column(Text, nullable=True)   # JSON list, capped
    reboot_required = Column(Boolean, nullable=False, default=False)
    last_status = Column(String, nullable=True)          # "ok" | "error" | "timeout"
    last_error = Column(Text, nullable=True)
    last_compliance_check_at = Column(DateTime, nullable=True)
    mem_used_pct = Column(Float, nullable=True)
    mem_total_bytes = Column(Integer, nullable=True)
    cpu_used_pct = Column(Float, nullable=True)  # % of (load1 / nproc), see services/linux_manage.py
    last_resources_check_at = Column(DateTime, nullable=True)
    last_restart_at = Column(DateTime, nullable=True)
    last_restart_reason = Column(Text, nullable=True)
    # 3.96.3: the last failed update, kept apart from last_status / last_error, which the next successful check overwrites
    last_upgrade_error = Column(Text, nullable=True)
    last_upgrade_error_at = Column(DateTime, nullable=True)
    group_id = Column(Integer, ForeignKey("host_groups.id"), nullable=True)   # operator-defined group (services/host_groups.py)


class LinuxHostDisk(Base):
    """One mounted filesystem's usage on a managed Linux host — a host can
    have several real mounts, hence a separate table rather than columns on
    LinuxHost (mirrors WindowsHostService's "per-host list" shape). One row
    per (host, mount), overwritten on every resource check."""
    __tablename__ = "linux_host_disks"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("linux_hosts.id"), nullable=False)
    mount_point = Column(String, nullable=False)
    total_bytes = Column(Integer, nullable=True)
    used_bytes = Column(Integer, nullable=True)
    pct = Column(Float, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("host_id", "mount_point", name="uq_linux_host_disk"),)


class LinuxManageSettings(Base):
    """Single-row (id always 1) global config: the ONE shared Credential used
    for every managed Linux host. No per-host credential picker here (unlike
    VulnHost.credential_id) — the feature was explicitly requested as "same
    credential for all of them", so _auth_augment-style per-host credential
    guessing (services/vuln_scan.py) is deliberately NOT used for discovery
    or SSH exec here."""
    __tablename__ = "linux_manage_settings"

    id = Column(Integer, primary_key=True, default=1)
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow)


class WindowsHost(Base):
    """A Windows server the operator has opted into centralized Windows
    Update management (services/windows_manage.py) — direct analog of
    LinuxHost above, same reasoning for being a separate table from
    VulnHost (pruning safety, persisted identity). Discovered from
    services/vuln_scan.py's own weekly pass (any host with an open WinRM
    port 5985/5986 — see vuln_scan.py's WINRM_PORTS)."""
    __tablename__ = "windows_hosts"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, nullable=False, unique=True, index=True)
    hostname = Column(String, nullable=True)            # "Host Name:" from systeminfo
    os_name = Column(String, nullable=True)              # e.g. "Microsoft Windows Server 2019 Standard"
    os_version = Column(String, nullable=True)
    winrm_port = Column(Integer, nullable=True)          # 5985 or 5986
    managed = Column(Boolean, nullable=False, default=False)
    source = Column(String, nullable=False, default="auto")   # "auto" | "manual"
    first_seen_at = Column(DateTime, default=datetime.utcnow)
    last_seen_at = Column(DateTime, default=datetime.utcnow)
    last_check_at = Column(DateTime, nullable=True)
    last_upgrade_at = Column(DateTime, nullable=True)
    upgradable_count = Column(Integer, nullable=True)
    upgradable_titles = Column(Text, nullable=True)      # JSON list of update titles, capped
    upgradable_updates = Column(Text, nullable=True)     # JSON [{kb, title, sev, n}] of the security updates (with CVEs) it is missing - services/windows_updates.py
    reboot_required = Column(Boolean, nullable=False, default=False)
    last_status = Column(String, nullable=True)           # "ok" | "error" | "timeout"
    last_error = Column(Text, nullable=True)
    last_restart_at = Column(DateTime, nullable=True)
    last_restart_reason = Column(Text, nullable=True)
    last_compliance_check_at = Column(DateTime, nullable=True)
    domain = Column(String, nullable=True)               # "WORKGROUP" or AD domain, from systeminfo
    host_type = Column(String, nullable=False, default="server")  # "server" | "workstation" — auto-detected, overridable
    last_services_check_at = Column(DateTime, nullable=True)
    mem_used_pct = Column(Float, nullable=True)
    mem_total_bytes = Column(Integer, nullable=True)
    cpu_used_pct = Column(Float, nullable=True)  # Win32_Processor LoadPercentage average
    last_resources_check_at = Column(DateTime, nullable=True)
    # the Windows licence (SoftwareLicensingProduct, services/server_health.py): an evaluation ends, then the server shuts down every hour
    license_name = Column(String, nullable=True)
    license_status = Column(String, nullable=True)            # licensed | oob_grace | notification | ...
    license_eval = Column(Boolean, nullable=True)
    license_expires_at = Column(DateTime, nullable=True)
    reboot_required_since = Column(DateTime, nullable=True)   # since when a restart is pending, from the host (services/server_health.note_reboot)
    reboot_since_source = Column(String, nullable=True)       # update_log (WindowsUpdateClient event 19 after the boot) / agent_install / unknown
    hw_uuid = Column(String, nullable=True)               # Win32_ComputerSystemProduct.UUID (SMBIOS): the host's key across renames - 3.74
    # "System Model:" from systeminfo — e.g. "Virtual Machine" for a
    # Hyper-V guest, "PowerEdge R640" for real Dell hardware. Lets
    # services/dell_monitor.py's discover_local_servers() skip VMs
    # entirely instead of wasting a WinRM+iSM/RACADM round trip (and a
    # confusing "not found" note) on a host that can never have its own
    # physical iDRAC — confirmed live: several Windows hosts at one site
    # turned out to be Hyper-V guests, not the physical hypervisor itself.
    system_model = Column(String, nullable=True)
    # Per-host credential override — falls back to WindowsManageSettings'
    # shared credential when unset. Confirmed necessary live: a real
    # environment can have BOTH domain-joined and workgroup-only Windows
    # hosts needing genuinely different accounts, which a single shared
    # credential can never cover for both at once. Mirrors DellServer's
    # own credential_id exactly (services/dell_monitor.py).
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    group_id = Column(Integer, ForeignKey("host_groups.id"), nullable=True)   # operator-defined group (services/host_groups.py)


class WindowsHostDisk(Base):
    """One local fixed drive's usage on a managed Windows host — mirrors
    LinuxHostDisk. One row per (host, drive letter), overwritten on every
    resource check."""
    __tablename__ = "windows_host_disks"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("windows_hosts.id"), nullable=False)
    drive_letter = Column(String, nullable=False)
    total_bytes = Column(Integer, nullable=True)
    used_bytes = Column(Integer, nullable=True)
    pct = Column(Float, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("host_id", "drive_letter", name="uq_windows_host_disk"),)


class _ServiceMonitorMixin:
    """Monitoring parameters + state shared by WindowsHostService and
    LinuxHostService (services/host_services.py drives both the same way).
    Plain Columns only (no ForeignKey), so declarative copies them per table."""
    expected_state = Column(String, nullable=False, default="running", server_default="running")  # "running" | "stopped"
    interval_min = Column(Integer, nullable=False, default=5, server_default="5")
    alert_after_fails = Column(Integer, nullable=False, default=2, server_default="2")   # consecutive failed checks before it counts
    alert_enabled = Column(Boolean, nullable=False, default=True, server_default="1")
    enabled = Column(Boolean, nullable=False, default=True, server_default="1")          # False = paused, not checked
    state = Column(String, nullable=True)      # normalized: running | stopped | failed | other | not_found
    startup = Column(String, nullable=True)    # autostart mode as the platform reports it (enabled/disabled, Auto/Manual/...)
    fail_streak = Column(Integer, nullable=False, default=0, server_default="0")
    alerted = Column(Boolean, nullable=False, default=False, server_default="0")         # an incident is open (down recorded, not recovered)
    alert_sent = Column(Boolean, nullable=False, default=False, server_default="0")      # that down event was flagged for alerting
    alerted_at = Column(DateTime, nullable=True)
    status_since = Column(DateTime, nullable=True)  # when `state` last changed


class WindowsHostService(_ServiceMonitorMixin, Base):
    """One Windows service the operator wants watched on a specific host —
    per-host list (not global), per the user's explicit choice. Checked by
    services/host_services.py on its own per-service interval, with the
    monitoring parameters from _ServiceMonitorMixin."""
    __tablename__ = "windows_host_services"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("windows_hosts.id"), nullable=False)
    service_name = Column(String, nullable=False)    # Win32_Service/Get-Service "Name" (short key, not display name)
    display_name = Column(String, nullable=True)
    status = Column(String, nullable=True)             # "Running" | "Stopped" | ... | None = not yet checked
    last_checked_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("host_id", "service_name", name="uq_windows_host_service"),)


class LinuxHostService(_ServiceMonitorMixin, Base):
    """systemd unit watched on a specific managed Linux host — the Linux
    twin of WindowsHostService, same parameters and state machine."""
    __tablename__ = "linux_host_services"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("linux_hosts.id"), nullable=False)
    service_name = Column(String, nullable=False)    # unit name, e.g. "nginx.service"
    display_name = Column(String, nullable=True)     # the unit's Description
    status = Column(String, nullable=True)           # raw "active (running)" / "inactive (dead)" / ...
    last_checked_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("host_id", "service_name", name="uq_linux_host_service"),)


class HostServiceEvent(Base):
    """State-change history of watched services (both platforms) — also the
    queue the alert pipeline reads (watermark on id, services/host_services.py).
    Names are denormalized on purpose so history survives removing a service
    or host from the watch list."""
    __tablename__ = "host_service_events"

    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String, nullable=False)        # "windows" | "linux"
    host_id = Column(Integer, nullable=False, index=True)
    service_id = Column(Integer, nullable=True)
    host_name = Column(String, nullable=True)
    service_name = Column(String, nullable=False)
    display_name = Column(String, nullable=True)
    ts = Column(DateTime, nullable=False, index=True)
    kind = Column(String, nullable=False)            # "down" | "up"
    state = Column(String, nullable=True)
    expected = Column(String, nullable=True)
    duration_sec = Column(Integer, nullable=True)    # "up" only: how long the incident lasted
    alert = Column(Boolean, nullable=False, default=False)   # whether it should raise a Central/Telegram alert event


class FleetActionRun(Base):
    """One bulk action over several Mikrotik devices (services/fleet_actions.py):
    a script, a reboot or a RouterOS upgrade. The full script and the
    per-device results stay here, local to the agent - only action, device
    count and reason are ever reported to Central, since a script can contain
    secrets (e.g. one that sets a password)."""
    __tablename__ = "fleet_action_runs"

    id = Column(Integer, primary_key=True, index=True)
    action = Column(String, nullable=False)           # "script" | "reboot" | "upgrade"
    reason = Column(Text, nullable=False)
    script = Column(Text, nullable=True)
    options = Column(Text, nullable=True)             # JSON, e.g. {"backup": true}
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.now)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String, nullable=False, default="running")   # running | done | interrupted
    results = Column(Text, nullable=True)             # JSON {device_id: {name, ip, status, output, error, ...}}


class FleetUpgradeGroup(Base):
    """A named group of Mikrotik devices upgraded together (services/
    fleet_schedule.py): which devices and in what ORDER, which update channel
    to pin them to, when (manual / weekly / once), what to do when one fails,
    and whether to back each up first. Runs are ordinary FleetActionRun rows
    (action "upgrade") tagged with this group's id."""
    __tablename__ = "fleet_upgrade_groups"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False, unique=True)
    device_ids = Column(Text, nullable=False, default="[]")      # JSON list; the order IS the upgrade order
    channel = Column(String, nullable=True)                      # None = leave each device on its own channel
    schedule_kind = Column(String, nullable=False, default="manual")   # "manual" | "weekly" | "once"
    weekday = Column(Integer, nullable=True)                     # 0=Monday .. 6=Sunday (weekly)
    hour = Column(Integer, nullable=True)
    minute = Column(Integer, nullable=True, default=0)
    once_at = Column(DateTime, nullable=True)                    # local time (once)
    enabled = Column(Boolean, nullable=False, default=True)
    stop_on_failure = Column(Boolean, nullable=False, default=True)
    backup = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, default=datetime.now)
    next_run_at = Column(DateTime, nullable=True)
    last_run_at = Column(DateTime, nullable=True)
    last_run_id = Column(Integer, nullable=True)
    last_note = Column(String, nullable=True)                    # e.g. "missed" when the agent was down at the scheduled time
    # Groups defined in Central (ovh fleet_groups) are pushed here by the
    # "fleet_groups_sync" command: source="central", central_id = the OVH row id,
    # central_rev = its revision. They are read-only locally; local state (the
    # run history, a one-off that already ran) survives a re-sync of the same rev.
    source = Column(String, nullable=False, default="local", server_default="local")   # "local" | "central"
    central_id = Column(Integer, nullable=True, index=True)
    central_rev = Column(Integer, nullable=True)


class WindowsManageSettings(Base):
    """Single-row (id always 1) global config: the ONE shared Credential used
    for every managed Windows host — same "one credential for all" model as
    LinuxManageSettings, per the user's explicit request to mirror Linux.

    manage_enabled: NULL = fall back to the MIKROTIK_WINDOWS_MANAGE_ENABLED
    env var (the original, OS-level-only toggle) — nullable rather than a
    plain default so an operator who never touches this setting keeps
    exactly today's behavior. A non-NULL value here overrides the env var,
    letting the toggle be flipped from this agent's own UI (or remotely
    from Central) without editing the OS process environment and
    restarting the service on every single agent."""
    __tablename__ = "windows_manage_settings"

    id = Column(Integer, primary_key=True, default=1)
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    manage_enabled = Column(Boolean, nullable=True)
    # JSON list of ints — the "normal" ports a workstation is allowed to have
    # open; anything else found open (via the existing weekly vuln-scan port
    # data) is flagged as unexpected. NULL = use the built-in default list.
    workstation_allowed_ports = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow)


class HypervHost(Base):
    """One managed WindowsHost confirmed to actually run the Hyper-V role
    (services/hyperv_manage.py) — a separate table rather than extra columns
    on WindowsHost, since not every managed Windows host is a hypervisor and
    this carries its own refresh cadence/status independent of the plain
    OS-level resource check. host-level CPU/memory utilization is NOT
    duplicated here — WindowsHost.cpu_used_pct/mem_used_pct (already
    collected every cycle) already reflect it; this table only adds what's
    genuinely new: the VM inventory (HypervVM below) and host capacity."""
    __tablename__ = "hyperv_hosts"

    id = Column(Integer, primary_key=True, index=True)
    windows_host_id = Column(Integer, ForeignKey("windows_hosts.id"), nullable=False, unique=True)
    logical_processor_count = Column(Integer, nullable=True)
    memory_capacity_bytes = Column(Integer, nullable=True)
    vm_count_total = Column(Integer, nullable=True)
    vm_count_running = Column(Integer, nullable=True)
    last_check_at = Column(DateTime, nullable=True)
    last_status = Column(String, nullable=True)    # "ok" | "error" | "not_hyperv"
    last_error = Column(Text, nullable=True)
    # Added with the Hyper-V dashboard: host figures read in the same poll as the VMs
    # (the generic Windows resource check only runs every ~30 min, too slow for a status board).
    last_ok_at = Column(DateTime, nullable=True)        # last poll that succeeded
    fail_streak = Column(Integer, nullable=False, default=0, server_default="0")
    cpu_used_pct = Column(Float, nullable=True)
    mem_used_pct = Column(Float, nullable=True)
    storage_path = Column(String, nullable=True)        # where new VM disks go (Get-VMHost VirtualHardDiskPath)
    storage_free_bytes = Column(Integer, nullable=True)
    storage_total_bytes = Column(Integer, nullable=True)
    switch_count = Column(Integer, nullable=True)
    cluster_name = Column(String, nullable=True)        # failover cluster this node belongs to, if any


class HypervVM(Base):
    """One virtual machine on a HypervHost, as reported by `Get-VM` —
    overwritten in place on every refresh cycle (live inventory mirror, not
    an operator-curated list, so unlike LinuxHost/WindowsHost there's no
    managed=False-until-reviewed gate here; nothing is ever acted upon,
    only displayed/alerted on)."""
    __tablename__ = "hyperv_vms"

    id = Column(Integer, primary_key=True, index=True)
    hyperv_host_id = Column(Integer, ForeignKey("hyperv_hosts.id"), nullable=False)
    name = Column(String, nullable=False)
    state = Column(String, nullable=True)            # "Running" | "Off" | "Saved" | "Paused" | ...
    status = Column(String, nullable=True)           # Get-VM's own human-readable Status text
    cpu_usage_pct = Column(Integer, nullable=True)
    memory_assigned_bytes = Column(Integer, nullable=True)
    memory_demand_bytes = Column(Integer, nullable=True)
    memory_startup_bytes = Column(Integer, nullable=True)
    uptime_sec = Column(Integer, nullable=True)
    heartbeat = Column(String, nullable=True)        # Integration Services heartbeat state, if enabled in the guest
    last_seen_at = Column(DateTime, nullable=True)
    # Added with the Hyper-V dashboard.
    vm_guid = Column(String, nullable=True)          # stable id; actions address the VM by it, never by name
    vcpu_count = Column(Integer, nullable=True)
    generation = Column(Integer, nullable=True)
    dynamic_memory = Column(Boolean, nullable=True)
    memory_min_bytes = Column(Integer, nullable=True)
    memory_max_bytes = Column(Integer, nullable=True)
    checkpoint_type = Column(String, nullable=True)
    replication_state = Column(String, nullable=True)    # "Disabled" when not replicated
    replication_health = Column(String, nullable=True)   # "NotApplicable" | "Normal" | "Warning" | "Critical"
    snapshot_count = Column(Integer, nullable=True)
    oldest_snapshot_at = Column(DateTime, nullable=True)
    disk_count = Column(Integer, nullable=True)
    disk_file_bytes = Column(Integer, nullable=True)     # space the VHDs really use on the host
    disk_max_bytes = Column(Integer, nullable=True)      # size the guest sees
    disks = Column(Text, nullable=True)                  # JSON [{file, type, file_bytes, max_bytes}]
    snapshots = Column(Text, nullable=True)              # JSON [{name, created}] (capped)
    ips = Column(Text, nullable=True)                    # JSON [ip, ...]
    switches = Column(Text, nullable=True)               # JSON [switch name, ...]
    state_since = Column(DateTime, nullable=True)        # when the state last changed (an "off for 40 days" VM = sprawl)
    first_seen_at = Column(DateTime, nullable=True)

    __table_args__ = (UniqueConstraint("hyperv_host_id", "name", name="uq_hyperv_vm"),)


class HypervSample(Base):
    """One point of history for a Hyper-V host or VM (trend charts, idle-VM
    detection). kind = "host" (ref_id = hyperv_hosts.id) or "vm" (hyperv_vms.id).
    Pruned to MIKROTIK_HYPERV_HISTORY_DAYS (services/hyperv_manage.py)."""
    __tablename__ = "hyperv_samples"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String, nullable=False)
    ref_id = Column(Integer, nullable=False)
    ts = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    cpu_pct = Column(Float, nullable=True)
    mem_pct = Column(Float, nullable=True)      # host: memory used %; VM: memory demand as % of assigned
    mem_bytes = Column(Integer, nullable=True)  # VM: demand bytes

    __table_args__ = (Index("ix_hyperv_samples_ref", "kind", "ref_id", "ts"),)


class HypervActionLog(Base):
    """Audit + history of the write actions run on VMs (start / shutdown /
    power off / restart / checkpoint). Local only; Central's activity log
    gets just the action, the VM name and the reason."""
    __tablename__ = "hyperv_action_log"

    id = Column(Integer, primary_key=True, index=True)
    windows_host_id = Column(Integer, nullable=False, index=True)
    host_name = Column(String, nullable=True)
    vm_name = Column(String, nullable=False)
    vm_guid = Column(String, nullable=True)
    action = Column(String, nullable=False)
    reason = Column(Text, nullable=False)
    created_by = Column(String, nullable=True)
    status = Column(String, nullable=False, default="running")   # running | ok | error
    output = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)


class HostActionLog(Base):
    """3.84: the write actions on a managed host's services and processes (services/host_processes.py): who, what, why, the outcome.
    Local only; Central's activity feed gets the action, the host, the target and the reason."""
    __tablename__ = "host_action_log"

    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String, nullable=False)                       # windows | linux
    host_id = Column(Integer, nullable=False, index=True)
    host_name = Column(String, nullable=True)
    kind = Column(String, nullable=False)                           # service_start | service_stop | service_restart | process_kill[_force]
    target = Column(String, nullable=False)                         # the service / unit name, or "name (PID n)"
    reason = Column(Text, nullable=False)
    created_by = Column(String, nullable=True)
    status = Column(String, nullable=False, default="running")      # running | ok | error
    result_state = Column(String, nullable=True)                    # what the host reported after it: running / stopped / active / ended ...
    output = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)


class NetPathTrace(Base):
    """3.85: one trace of the path to a link-quality target (services/net_path.py): the hops with their latency and loss, and whether
    the path differs from the usual one. Kept 14 days."""
    __tablename__ = "net_path_trace"

    id = Column(Integer, primary_key=True, index=True)
    target_ip = Column(String, nullable=False, index=True)
    target_name = Column(String, nullable=True)
    at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    hops = Column(Text, nullable=False)                             # JSON: [{"n", "ip", "rtt", "jitter", "loss"}]
    signature = Column(String, nullable=False)                      # the answering hops in order, "-" for a silent one
    reached = Column(Boolean, nullable=False, default=False)
    changed = Column(Boolean, nullable=False, default=False)        # differs from the usual path of the last day
    culprit = Column(Integer, nullable=True)                        # the hop where loss / delay starts and lasts to the target
    culprit_kind = Column(String, nullable=True)                    # loss | latency


class WatchedHost(Base):
    """A host the operator asked to monitor more closely (services/
    host_monitor.py) — typically a device that intermittently loses
    connectivity. Identified by IP and/or MAC; whichever one is missing is
    resolved from the network devices' DHCP/ARP tables (resolved_*), so a
    host whose DHCP address changes is still followed by its MAC."""
    __tablename__ = "watched_hosts"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    ip = Column(String, nullable=True, index=True)
    mac = Column(String, nullable=True, index=True)       # normalized AA:BB:CC:DD:EE:FF
    note = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    probe_port = Column(Integer, nullable=True)            # None = ICMP ping, set = TCP connect
    created_at = Column(DateTime, default=datetime.now)
    resolved_ip = Column(String, nullable=True)
    resolved_mac = Column(String, nullable=True)
    presence = Column(Text, nullable=True)                 # JSON: where the host currently shows up (lease/ARP/switch port)
    probe_state = Column(String, nullable=True)            # "up" | "down"
    probe_state_since = Column(DateTime, nullable=True)
    last_probe_at = Column(DateTime, nullable=True)
    last_collect_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)


class HostEvent(Base):
    """One timeline entry for a WatchedHost, from any source (device log
    line, reachability probe, presence change, Wazuh alert). Persisted
    because RouterOS keeps its log only in a small in-memory ring buffer —
    the line explaining a short outage is usually gone before anyone looks.
    Event times are the agent's local naive time (device log lines carry
    the device's own local clock)."""
    __tablename__ = "host_events"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("watched_hosts.id"), nullable=False, index=True)
    ts = Column(DateTime, nullable=False, index=True)
    source = Column(String, nullable=False)                # "device-log" | "probe" | "presence" | "wazuh"
    kind = Column(String, nullable=True)                   # structured events: probe_down/probe_up/ip_changed/mac_changed/port_changed
    device_name = Column(String, nullable=True)
    topics = Column(String, nullable=True)
    message = Column(Text, nullable=True)
    matched_on = Column(String, nullable=True)             # "ip" | "mac" | "port" | "device"
    severity = Column(String, nullable=False, default="info")
    data = Column(Text, nullable=True)                     # JSON params for structured events
    dedup_key = Column(String, nullable=False)

    __table_args__ = (UniqueConstraint("host_id", "dedup_key", name="uq_host_event"),)


class ComplianceCheckResult(Base):
    """Result of one configuration-hardening check (services/compliance.py)
    against one managed target — read-only pass/fail, not a vulnerability
    (no CVE involved). One row per (target_type, target_id, check_id),
    overwritten on every run — history isn't needed yet, checked_at says
    "as of when"."""
    __tablename__ = "compliance_check_results"

    id = Column(Integer, primary_key=True, index=True)
    target_type = Column(String, nullable=False)   # "linux" | "windows" | "mikrotik"
    target_id = Column(Integer, nullable=False)     # LinuxHost.id / WindowsHost.id / Device.id
    check_id = Column(String, nullable=False)        # e.g. "linux.ssh_root_login_disabled"
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)         # "high" | "medium" | "low"
    passed = Column(Boolean, nullable=True)             # None = couldn't be determined
    detail = Column(Text, nullable=True)                 # what was actually found
    checked_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("target_type", "target_id", "check_id",
                                        name="uq_compliance_check"),)


class AnydeskSession(Base):
    """One AnyDesk outgoing connection, reconstructed from LOCAL trace files
    on the control machine — not the AnyDesk REST API (that requires a
    Standard-or-above license; this user's account is Solo/Lite, confirmed
    with them directly, so the API is not an option). Two different local
    log files feed this table, merged by (cid, minute-truncated start):

    - connection_trace.txt: one line per connection attempt, minute
      precision, no end time, but retains MONTHS of history (confirmed on
      this user's machine: ~8 months in a 135 KB file) — the durable
      long-term record, source of `auth_method`/`rejected`.
    - ad.trace/ad_svc.trace: verbose service log with exact (ms-precision)
      "Received outgoing connection request"/"Stop monitoring" pairs, but
      rotates out after only a few days on this machine — the source of
      `ended_at`/`duration_sec` when it's still available at sync time.

    A session synced from connection_trace.txt alone (the common case for
    anything older than a few days) has ended_at/duration_sec = NULL —
    there is no way to know how long it lasted once the trace log has
    rotated past it. started_at is upgraded from minute- to ms-precision
    the moment a matching ad_svc.trace pair is found for it.

    cid is the numeric AnyDesk Client-ID of the OTHER party (the machine
    connected to) — a human label is looked up separately via
    AnydeskCidLabel, not stored redundantly here."""
    __tablename__ = "anydesk_sessions"

    id = Column(Integer, primary_key=True, index=True)
    cid = Column(String, nullable=False, index=True)
    started_at = Column(DateTime, nullable=False, index=True)
    ended_at = Column(DateTime, nullable=True)
    duration_sec = Column(Integer, nullable=True)
    auth_method = Column(String, nullable=True)    # "User" | "Passwd" | "Token" | None (ad_svc-only row)
    rejected = Column(Boolean, nullable=False, default=False)
    source = Column(String, nullable=False, default="connection_trace")  # "connection_trace" | "ad_svc_trace" | "merged"
    # Billing/time-tracking classification — added so this ONE local table
    # covers both "which sessions happened" and "which of them are billable
    # work", instead of a separate OVH panel (removed) that needed its own
    # login on top of the local agent's. NULL = not yet classified.
    category = Column(String, nullable=True)        # "billable" | "training" | "internal" | None
    note = Column(Text, nullable=True)
    synced_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("cid", "started_at", name="uq_anydesk_session"),)


class AnydeskCidLabel(Base):
    """Operator-entered label for an AnyDesk numeric Client-ID, e.g.
    "1268917895" -> "sanmed - R3". Purely local, purely cosmetic — never
    sent anywhere, just makes AnydeskSession.cid readable in the UI."""
    __tablename__ = "anydesk_cid_labels"

    cid = Column(String, primary_key=True)
    label = Column(String, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow)


class DellServer(Base):
    """One physical server's out-of-band BMC (Redfish — health monitoring:
    CPU, memory, power, fans, storage/RAID, hardware event log). Despite
    the table/model name (kept for backward compatibility — this table
    predates multi-vendor support), NOT Dell-only: the `vendor` column
    tells which one (Dell iDRAC / HP iLO / Fujitsu iRMC — confirmed by
    the user to exist in their infrastructure alongside Dell), since
    services/idrac_client.py's Redfish client was always vendor-generic
    (standard DMTF Systems/Chassis/Managers discovery, no Dell-specific
    resource paths) — only the DEFAULT credential and the local-fallback
    tools (see below) are vendor-specific. NULL vendor = legacy rows from
    before this column existed, always Dell in practice (migration
    backfills them to "dell").

    Reachable one of two ways depending on how the site's network is
    set up (confirmed with the user: not every server has its BMC on its
    own routable IP):

      - idrac_ip set: talked to directly over the network via Redfish
        (services/idrac_client.py) — clean, no dependency on what's
        installed on the server's own OS.
      - idrac_ip NULL, windows_host_id set: iDRAC has no routable address
        (the common case when only "Shared LOM"/the internal USB NIC is
        configured) — reached instead by WinRM-ing into the companion
        Windows Server host itself and running a LOCAL query there
        (services/dell_local.py tries iDRAC Service Module's WMI provider,
        then RACADM CLI — "different servers have different things
        installed" per the user, so both are tried rather than requiring
        one specific tool).

    Both fields may be set (some sites might want the local path to also
    confirm what the network path reports) but at least one must be for
    this row to be checkable at all — enforced in the service layer, not
    the schema, so a row can be added before either is configured yet."""
    __tablename__ = "dell_servers"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)
    # "dell" | "hp" | "fujitsu" | None (legacy row, treated as Dell).
    vendor = Column(String, nullable=True)
    idrac_ip = Column(String, nullable=True, unique=True)
    idrac_port = Column(Integer, nullable=False, default=443)
    # Host header sent with Redfish requests instead of idrac_ip:idrac_port.
    # Needed when iDRAC is reached through iSM's "iDRAC access via Host OS"
    # (host IP, port 1266) and its HostHeaderCheck is on: iDRAC then only
    # accepts its own USB NIC address (e.g. 169.254.1.1). Confirmed live.
    redfish_host_header = Column(String, nullable=True)
    windows_host_id = Column(Integer, ForeignKey("windows_hosts.id"), nullable=True)
    # iDRAC has its own local account, separate from the Windows/domain
    # credential used for the WinRM local-fallback path — reuses the same
    # Credential model/encryption as everything else, just a different row.
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    # Which path last actually worked — "redfish" | "local_ism" |
    # "local_racadm" — shown in the UI so an operator can tell which of
    # the two-or-three methods this server is actually using, not just
    # that a health check ran.
    access_method = Column(String, nullable=True)
    last_check_at = Column(DateTime, nullable=True)
    last_status = Column(String, nullable=True)          # "ok" | "error"
    last_error = Column(Text, nullable=True)
    health_rollup = Column(String, nullable=True)          # "OK" | "Warning" | "Critical"
    parse_error = Column(String, nullable=True)            # a health value no table maps (services/server_health.normalize_health) - never shown raw
    service_tag = Column(String, nullable=True)
    model = Column(String, nullable=True)
    bios_version = Column(String, nullable=True)
    power_state = Column(String, nullable=True)             # "On" | "Off"
    # {"cpu": "OK", "memory": "OK", "storage": "Warning", "power": "OK",
    #  "fans": "OK", "temperature": "OK"} — one JSON blob rather than a
    # column per component: Redfish/racadm/iSM don't all expose exactly
    # the same component set, and this avoids a schema change every time
    # coverage grows.
    components_json = Column(Text, nullable=True)
    # Detailed readings (CPUs, DIMMs, drives, sensors, power supplies, ...)
    # in the shape of services/bmc_details.py, with a "summary" key.
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    credential = relationship("Credential")


class DellServerSelEntry(Base):
    """One System Event Log (hardware event log) entry — the server's own
    record of things like a failed PSU, a DIMM ECC error, a degraded RAID
    disk. Deduped by (server, message + logged_at) so re-checking the same
    server doesn't re-insert entries the device already reported before;
    kept (not pruned) so the log view has real history, unlike the
    live-only health fields above."""
    __tablename__ = "dell_server_sel_entries"

    id = Column(Integer, primary_key=True, index=True)
    server_id = Column(Integer, ForeignKey("dell_servers.id"), nullable=False)
    severity = Column(String, nullable=True)         # "OK" | "Warning" | "Critical"
    message = Column(Text, nullable=False)
    logged_at = Column(DateTime, nullable=True)
    seen_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("server_id", "message", "logged_at", name="uq_dell_sel_entry"),)


def _migrate_add_columns():
    """Add new columns to existing tables without dropping data.
    SQLite ALTER TABLE ADD COLUMN is safe and idempotent (we check first)."""
    inspector = inspect(engine)

    if "credentials" in inspector.get_table_names():
        cred_cols = {c["name"] for c in inspector.get_columns("credentials")}
        with engine.begin() as conn:
            if "snmp_community_enc" not in cred_cols:
                conn.execute(text("ALTER TABLE credentials ADD COLUMN snmp_community_enc TEXT"))
            if "domain" not in cred_cols:
                conn.execute(text("ALTER TABLE credentials ADD COLUMN domain TEXT"))
            if "asset_scan" not in cred_cols:
                conn.execute(text("ALTER TABLE credentials ADD COLUMN asset_scan TEXT"))

    if "asset_scan_settings" in inspector.get_table_names():
        ass_cols = {c["name"] for c in inspector.get_columns("asset_scan_settings")}
        if "sweep_baseline_at" not in ass_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE asset_scan_settings ADD COLUMN sweep_baseline_at DATETIME"))

    if "devices" in inspector.get_table_names():
        dev_cols = {c["name"] for c in inspector.get_columns("devices")}
        with engine.begin() as conn:
            if "has_snmp" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN has_snmp BOOLEAN DEFAULT 0"))
            if "snmp_port" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN snmp_port INTEGER DEFAULT 161"))
            if "vendor" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN vendor VARCHAR(32) DEFAULT 'mikrotik'"))
            if "current_firmware" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN current_firmware TEXT"))
            if "upgrade_firmware" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN upgrade_firmware TEXT"))
            if "latest_ros_version" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN latest_ros_version TEXT"))
            if "ros_update_status" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN ros_update_status TEXT"))
            if "owner" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN owner TEXT"))
            if "criticality" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN criticality VARCHAR(32)"))
            if "mem_used_pct" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN mem_used_pct FLOAT"))
            if "disk_used_pct" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN disk_used_pct FLOAT"))
            if "cpu_load_pct" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN cpu_load_pct INTEGER"))
            if "mem_total_bytes" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN mem_total_bytes INTEGER"))
            if "disk_total_bytes" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN disk_total_bytes INTEGER"))
            if "last_resources_check_at" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN last_resources_check_at DATETIME"))
            if "iface_mbps_threshold" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN iface_mbps_threshold FLOAT"))
            if "temperature_c" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN temperature_c FLOAT"))
            if "mgmt_ok" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN mgmt_ok BOOLEAN"))
            if "is_router_override" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN is_router_override BOOLEAN"))
            if "drp_exclude" not in dev_cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN drp_exclude BOOLEAN DEFAULT 0"))
            for name, ddl in (("serial", "VARCHAR"), ("os_source", "VARCHAR"), ("architecture", "VARCHAR"), ("ros_channel", "VARCHAR"), ("uptime_sec", "INTEGER"),
                              ("packages_json", "TEXT"), ("wifi_json", "TEXT"), ("fleet_checked_at", "DATETIME")):
                if name not in dev_cols:
                    conn.execute(text(f"ALTER TABLE devices ADD COLUMN {name} {ddl}"))

    if "assets" in inspector.get_table_names():
        as_cols = {c["name"] for c in inspector.get_columns("assets")}
        if "place" not in as_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE assets ADD COLUMN place VARCHAR"))
        if "monitor" not in as_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE assets ADD COLUMN monitor INTEGER"))
        for name, ddl in (("owner", "VARCHAR"), ("criticality", "VARCHAR")):
            if name not in as_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE assets ADD COLUMN {name} {ddl}"))
        for name, ddl in (("lifecycle_stage", "VARCHAR"), ("purchased_at", "DATETIME"), ("warranty_until", "DATETIME"), ("replace_at", "DATETIME"),
                          ("disposed_at", "DATETIME"), ("disposal_method", "VARCHAR"), ("cost", "FLOAT"), ("currency", "VARCHAR"), ("supplier", "VARCHAR"),
                          ("invoice_no", "VARCHAR"), ("cost_center", "VARCHAR"), ("asset_tag", "VARCHAR"),          # 3.89 (services/asset_itam.py)
                          ("ci_class", "VARCHAR")):                                                                # 3.90 (services/cmdb.py)
            if name not in as_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE assets ADD COLUMN {name} {ddl}"))
        for name, ddl in (("alive_at", "DATETIME"), ("state", "VARCHAR"), ("state_since", "DATETIME"), ("replaced_by", "INTEGER")):
            if name not in as_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE assets ADD COLUMN {name} {ddl}"))
                    if name == "alive_at":                 # 3.76: the count of days without a sign of life starts from what is known
                        conn.execute(text("UPDATE assets SET alive_at = COALESCE(last_seen_at, first_seen_at)"))

    for table, cols in (("windows_hosts", (("license_name", "VARCHAR"), ("license_status", "VARCHAR"), ("license_eval", "BOOLEAN"),
                                            ("license_expires_at", "DATETIME"), ("reboot_required_since", "DATETIME"))),
                        ("linux_hosts", (("reboot_required_since", "DATETIME"),)),
                        ("dell_servers", (("parse_error", "VARCHAR"),))):
        if table in inspector.get_table_names():
            have = {c["name"] for c in inspector.get_columns(table)}
            for name, ddl in cols:
                if name not in have:
                    with engine.begin() as conn:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))

    # 3.74: the stable keys of a device / host (the address and the name are attributes, not keys)
    for table, cols in (("devices", (("software_id", "VARCHAR"), ("mac_physical", "VARCHAR"), ("model_source", "VARCHAR"),
                                     ("version_seen_at", "DATETIME"), ("version_source", "VARCHAR"), ("facts_seen_at", "DATETIME"))),
                        ("windows_hosts", (("hw_uuid", "VARCHAR"),)),
                        ("linux_hosts", (("machine_id", "VARCHAR"),))):
        if table in inspector.get_table_names():
            have = {c["name"] for c in inspector.get_columns(table)}
            for name, ddl in cols:
                if name not in have:
                    with engine.begin() as conn:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))

    for table in ("windows_hosts", "linux_hosts"):
        if table in inspector.get_table_names() and "reboot_since_source" not in {c["name"] for c in inspector.get_columns(table)}:
            with engine.begin() as conn:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN reboot_since_source VARCHAR"))
                # 3.63-3.65 wrote the time a pending restart was first SEEN (after the deploy: every host 2026-11-14 ~17:53), not when it
                # became pending: forgotten (unknown) until the host says it (3.66)
                conn.execute(text(f"UPDATE {table} SET reboot_required_since = NULL, reboot_since_source = 'unknown' WHERE reboot_required = 1"))
                conn.execute(text(f"UPDATE {table} SET reboot_required_since = NULL WHERE reboot_required = 0 OR reboot_required IS NULL"))

    if "syslog_events" in inspector.get_table_names():
        se_cols = {c["name"] for c in inspector.get_columns("syslog_events")}
        for name in ("log_kind", "src_ip", "user_name", "service", "iface"):
            if name not in se_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE syslog_events ADD COLUMN {name} VARCHAR"))

    if "vuln_findings" in inspector.get_table_names():
        vf_cols = {c["name"] for c in inspector.get_columns("vuln_findings")}
        for name in ("match_source", "evaluation", "fixed_version"):
            if name not in vf_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE vuln_findings ADD COLUMN {name} VARCHAR"))

    if "vuln_remediation" in inspector.get_table_names():
        vr_cols = {c["name"] for c in inspector.get_columns("vuln_remediation")}
        for name, ddl in (("approved_by", "VARCHAR"), ("valid_until", "DATETIME"), ("resolved_at", "DATETIME")):
            if name not in vr_cols:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE vuln_remediation ADD COLUMN {name} {ddl}"))
        # an accepted risk from before the exceptions had an end date never came up for review again: it gets one (90 days after it
        # was accepted; already past = it is reopened by the next maintenance - services/vuln_sla.py)
        with engine.begin() as conn:
            conn.execute(text("UPDATE vuln_remediation SET valid_until = datetime(COALESCE(updated_at, first_seen_at, CURRENT_TIMESTAMP), '+90 days') "
                              "WHERE status = 'accepted_risk' AND valid_until IS NULL"))

    if "soc_alerts" in inspector.get_table_names():
        sa_cols = {c["name"] for c in inspector.get_columns("soc_alerts")}
        with engine.begin() as conn:
            if "root_asset_id" not in sa_cols:
                conn.execute(text("ALTER TABLE soc_alerts ADD COLUMN root_asset_id INTEGER"))
            if "root_name" not in sa_cols:
                conn.execute(text("ALTER TABLE soc_alerts ADD COLUMN root_name VARCHAR"))
            if "esc_level" not in sa_cols:
                conn.execute(text("ALTER TABLE soc_alerts ADD COLUMN esc_level INTEGER DEFAULT 0"))

    if "vuln_hosts" in inspector.get_table_names():
        vh_cols = {c["name"] for c in inspector.get_columns("vuln_hosts")}
        with engine.begin() as conn:
            if "last_package_audit_at" not in vh_cols:
                conn.execute(text("ALTER TABLE vuln_hosts ADD COLUMN last_package_audit_at DATETIME"))

    if "scan_ranges" in inspector.get_table_names():
        sr_cols = {c["name"] for c in inspector.get_columns("scan_ranges")}
        with engine.begin() as conn:
            if "scan_day" not in sr_cols:
                conn.execute(text("ALTER TABLE scan_ranges ADD COLUMN scan_day INTEGER"))
            if "scan_hour" not in sr_cols:
                conn.execute(text("ALTER TABLE scan_ranges ADD COLUMN scan_hour INTEGER"))

    if "linux_hosts" in inspector.get_table_names():
        lh_cols = {c["name"] for c in inspector.get_columns("linux_hosts")}
        with engine.begin() as conn:
            if "last_compliance_check_at" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_compliance_check_at DATETIME"))
            if "mem_used_pct" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN mem_used_pct FLOAT"))
            if "mem_total_bytes" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN mem_total_bytes INTEGER"))
            if "cpu_used_pct" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN cpu_used_pct FLOAT"))
            if "last_resources_check_at" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_resources_check_at DATETIME"))
            if "last_restart_at" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_restart_at DATETIME"))
            if "last_restart_reason" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_restart_reason TEXT"))
            if "last_upgrade_error" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_upgrade_error TEXT"))
            if "last_upgrade_error_at" not in lh_cols:
                conn.execute(text("ALTER TABLE linux_hosts ADD COLUMN last_upgrade_error_at DATETIME"))

    if "anomaly_events" in inspector.get_table_names():
        ae_cols = {c["name"] for c in inspector.get_columns("anomaly_events")}
        if "if_score" not in ae_cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE anomaly_events ADD COLUMN if_score FLOAT"))

    if "dell_servers" in inspector.get_table_names():
        ds_cols = {c["name"] for c in inspector.get_columns("dell_servers")}
        with engine.begin() as conn:
            if "vendor" not in ds_cols:
                conn.execute(text("ALTER TABLE dell_servers ADD COLUMN vendor VARCHAR(32)"))
                # Every row that existed before this column did so ONLY
                # through Dell-specific discovery/add flows — safe to
                # backfill them all as "dell" rather than leave NULL.
                conn.execute(text("UPDATE dell_servers SET vendor = 'dell' WHERE vendor IS NULL"))
            if "redfish_host_header" not in ds_cols:
                conn.execute(text("ALTER TABLE dell_servers ADD COLUMN redfish_host_header VARCHAR(255)"))
            if "details_json" not in ds_cols:
                conn.execute(text("ALTER TABLE dell_servers ADD COLUMN details_json TEXT"))

    if "windows_hosts" in inspector.get_table_names():
        wh_cols = {c["name"] for c in inspector.get_columns("windows_hosts")}
        with engine.begin() as conn:
            if "last_compliance_check_at" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN last_compliance_check_at DATETIME"))
            if "upgradable_updates" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN upgradable_updates TEXT"))
            if "domain" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN domain TEXT"))
            if "host_type" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN host_type VARCHAR DEFAULT 'server'"))
            if "last_services_check_at" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN last_services_check_at DATETIME"))
            if "mem_used_pct" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN mem_used_pct FLOAT"))
            if "mem_total_bytes" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN mem_total_bytes INTEGER"))
            if "cpu_used_pct" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN cpu_used_pct FLOAT"))
            if "last_resources_check_at" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN last_resources_check_at DATETIME"))
            if "system_model" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN system_model TEXT"))
            if "credential_id" not in wh_cols:
                conn.execute(text("ALTER TABLE windows_hosts ADD COLUMN credential_id INTEGER"))

    for _tbl in ("linux_hosts", "windows_hosts"):
        if _tbl in inspector.get_table_names():
            if "group_id" not in {c["name"] for c in inspector.get_columns(_tbl)}:
                with engine.begin() as conn:
                    conn.execute(text(f"ALTER TABLE {_tbl} ADD COLUMN group_id INTEGER"))

    if "hyperv_hosts" in inspector.get_table_names():
        hh_cols = {c["name"] for c in inspector.get_columns("hyperv_hosts")}
        with engine.begin() as conn:
            for name, ddl in (
                ("last_ok_at", "DATETIME"), ("fail_streak", "INTEGER NOT NULL DEFAULT 0"), ("cpu_used_pct", "FLOAT"),
                ("mem_used_pct", "FLOAT"), ("storage_path", "VARCHAR"), ("storage_free_bytes", "INTEGER"),
                ("storage_total_bytes", "INTEGER"), ("switch_count", "INTEGER"), ("cluster_name", "VARCHAR"),
            ):
                if name not in hh_cols:
                    conn.execute(text(f"ALTER TABLE hyperv_hosts ADD COLUMN {name} {ddl}"))

    if "hyperv_vms" in inspector.get_table_names():
        hv_cols = {c["name"] for c in inspector.get_columns("hyperv_vms")}
        with engine.begin() as conn:
            for name, ddl in (
                ("vm_guid", "VARCHAR"), ("vcpu_count", "INTEGER"), ("generation", "INTEGER"), ("dynamic_memory", "BOOLEAN"),
                ("memory_min_bytes", "INTEGER"), ("memory_max_bytes", "INTEGER"), ("checkpoint_type", "VARCHAR"),
                ("replication_state", "VARCHAR"), ("replication_health", "VARCHAR"), ("snapshot_count", "INTEGER"),
                ("oldest_snapshot_at", "DATETIME"), ("disk_count", "INTEGER"), ("disk_file_bytes", "INTEGER"),
                ("disk_max_bytes", "INTEGER"), ("disks", "TEXT"), ("snapshots", "TEXT"), ("ips", "TEXT"),
                ("switches", "TEXT"), ("state_since", "DATETIME"), ("first_seen_at", "DATETIME"),
            ):
                if name not in hv_cols:
                    conn.execute(text(f"ALTER TABLE hyperv_vms ADD COLUMN {name} {ddl}"))

    if "fleet_upgrade_groups" in inspector.get_table_names():
        fug_cols ={c["name"] for c in inspector.get_columns("fleet_upgrade_groups")}
        with engine.begin() as conn:
            for name, ddl in (("source", "VARCHAR NOT NULL DEFAULT 'local'"), ("central_id", "INTEGER"), ("central_rev", "INTEGER")):
                if name not in fug_cols:
                    conn.execute(text(f"ALTER TABLE fleet_upgrade_groups ADD COLUMN {name} {ddl}"))

    if "windows_host_services" in inspector.get_table_names():
        whs_cols = {c["name"] for c in inspector.get_columns("windows_host_services")}
        with engine.begin() as conn:
            for name, ddl in (
                ("expected_state", "VARCHAR NOT NULL DEFAULT 'running'"),
                ("interval_min", "INTEGER NOT NULL DEFAULT 5"),
                ("alert_after_fails", "INTEGER NOT NULL DEFAULT 2"),
                ("alert_enabled", "BOOLEAN NOT NULL DEFAULT 1"),
                ("enabled", "BOOLEAN NOT NULL DEFAULT 1"),
                ("state", "VARCHAR"),
                ("startup", "VARCHAR"),
                ("fail_streak", "INTEGER NOT NULL DEFAULT 0"),
                ("alerted", "BOOLEAN NOT NULL DEFAULT 0"),
                ("alert_sent", "BOOLEAN NOT NULL DEFAULT 0"),
                ("alerted_at", "DATETIME"),
                ("status_since", "DATETIME"),
            ):
                if name not in whs_cols:
                    conn.execute(text(f"ALTER TABLE windows_host_services ADD COLUMN {name} {ddl}"))

    if "windows_manage_settings" in inspector.get_table_names():
        wms_cols = {c["name"] for c in inspector.get_columns("windows_manage_settings")}
        with engine.begin() as conn:
            if "manage_enabled" not in wms_cols:
                conn.execute(text("ALTER TABLE windows_manage_settings ADD COLUMN manage_enabled BOOLEAN"))
            if "workstation_allowed_ports" not in wms_cols:
                conn.execute(text("ALTER TABLE windows_manage_settings ADD COLUMN workstation_allowed_ports TEXT"))

    if "anydesk_sessions" in inspector.get_table_names():
        as_cols = {c["name"] for c in inspector.get_columns("anydesk_sessions")}
        with engine.begin() as conn:
            if "category" not in as_cols:
                conn.execute(text("ALTER TABLE anydesk_sessions ADD COLUMN category VARCHAR"))
            if "note" not in as_cols:
                conn.execute(text("ALTER TABLE anydesk_sessions ADD COLUMN note TEXT"))

    # One-time data cleanup, not a schema change: a since-fixed bug used a
    # wrong SNMP OID (CPU frequency in MHz, not load) for devices monitored
    # via SNMP only - stored values like "1700" or "2000" (a plausible
    # clock speed, an impossible load) can get stuck there forever once
    # written, since the regular poll only OVERWRITES on a fresh good
    # reading and some SNMP-only hardware may never produce one for the
    # corrected OID either (no fallback exists - see services/
    # snmp_client.py's get_resource()). Runs every startup but is a no-op
    # once the bad values are gone; a real load can never exceed 100.
    if "devices" in inspector.get_table_names():
        with engine.begin() as conn:
            conn.execute(text("UPDATE devices SET cpu_load_pct = NULL WHERE cpu_load_pct > 100 OR cpu_load_pct < 0"))


def init_db():
    Base.metadata.create_all(bind=engine)
    _migrate_add_columns()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
