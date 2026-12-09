"""
Local Network Device Discovery Service for CyberKavach AI.

Discovers IPv4 devices on the explicitly selected local private (RFC1918) subnet
connected to the CyberKavach host using:
- Active physical interface & OS routing/subnet resolution
- Bounded Scapy ARP broadcast discovery (subnets <= 256 IPv4 addresses)
- OS ARP/neighbor table as a supplementary or fallback source
- Offline OUI manufacturer lookup and local reverse-DNS resolution

Strict Security & Safety Controls:
- RFC1918 private IPv4 subnets only (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
- Never accepts arbitrary target IPs, CIDRs, or Npcap device paths from callers.
- ARP only: no port scanning, vulnerability scanning, OS fingerprinting, or brute forcing.
- Bounded timeout, zero retries, concurrency lock, and scan cooldown enforcement.
- Zero external API calls; sanitizes OS/Npcap paths and GUIDs from API responses.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, List, Optional, Tuple

from .capture.packet_capture import PacketCaptureEngine, SCAPY_AVAILABLE

logger = logging.getLogger(__name__)

# RFC1918 private IPv4 networks
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# Virtual, loopback, or non-LAN interface keywords to exclude on Windows/Linux
_EXCLUDED_IFACE_KEYWORDS = (
    "loopback",
    "virtualbox",
    "vbox",
    "vmware",
    "hyper-v",
    "vethernet",
    "wi-fi direct",
    "bluetooth",
    "teredo",
    "isatap",
    "wan miniport",
    "kernel debug",
    "6to4",
    "tap-windows",
    "wintun",
)

# Compact offline OUI prefix -> Manufacturer mapping (uppercase colon-separated XX:XX:XX)
OFFLINE_OUI_MAP: Dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:15:5D": "Microsoft",
    "00:1A:11": "Google",
    "00:1B:63": "Apple",
    "00:1C:B3": "Apple",
    "00:25:00": "Apple",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:1E:C2": "Apple",
    "00:23:12": "Apple",
    "00:E0:4C": "Realtek",
    "52:54:00": "QEMU / KVM",
    "B8:1E:A4": "Realtek",
    "40:C2:BA": "Realtek",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel",
    "8C:8D:28": "Intel",
    "A4:34:D9": "Intel",
    "D4:3D:7E": "Intel",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "24:0A:C4": "Espressif",
    "30:AE:A4": "Espressif",
    "7C:9E:BD": "Espressif",
    "18:FE:34": "Espressif",
    "50:C7:BF": "TP-Link",
    "98:DA:C4": "TP-Link",
    "C0:25:E9": "TP-Link",
    "EC:08:6B": "TP-Link",
    "B0:BE:76": "TP-Link",
    "00:14:6C": "Netgear",
    "28:C6:8E": "Netgear",
    "A0:40:A0": "Netgear",
    "00:0F:B5": "Netgear",
    "00:1A:2B": "Ayecom / Router",
    "04:D9:F5": "ASUSTek",
    "1C:87:2C": "ASUSTek",
    "2C:FD:A1": "ASUSTek",
    "AC:22:0B": "ASUSTek",
    "00:0E:C6": "ASIX Electronics",
    "00:14:22": "Dell",
    "14:FE:B5": "Dell",
    "F8:BC:12": "Dell",
    "3C:D9:2B": "HP",
    "94:57:A5": "HP",
    "00:21:CC": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "00:12:FB": "Samsung",
    "34:23:BA": "Samsung",
    "50:01:BB": "Samsung",
    "84:25:DB": "Samsung",
    "CC:07:AB": "Samsung",
    "18:E8:29": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "00:18:0A": "Cisco Meraki",
    "00:1B:D5": "Cisco",
    "64:16:66": "Nest / Google",
    "44:65:0D": "Amazon",
    "68:54:FD": "Amazon",
    "74:C2:46": "Amazon",
    "28:6C:07": "Xiaomi",
    "64:CC:2E": "Xiaomi",
    "78:11:DC": "Xiaomi",
}

MAX_ACTIVE_ARP_HOSTS = 256
ARP_TIMEOUT_SECONDS = 2.0
DEFAULT_COOLDOWN_SECONDS = 10.0

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_GUID_RE = re.compile(r"\\Device\\NPF_\{[^}]+\}", re.IGNORECASE)


class DiscoveryError(RuntimeError):
    """Base error for local network device discovery."""


class DiscoveryValidationError(DiscoveryError):
    """Raised when interface or subnet validation fails."""


class DiscoveryConcurrencyError(DiscoveryError):
    """Raised when a discovery scan is already in progress."""


class DiscoveryCooldownError(DiscoveryError):
    """Raised when discovery is requested before the cooldown expires."""

    def __init__(self, message: str, retry_after_seconds: float):
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


def is_rfc1918_ipv4(ip_str: str) -> bool:
    """Return True if *ip_str* is a valid RFC1918 private IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except Exception:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def is_rfc1918_network(network: ipaddress.IPv4Network) -> bool:
    """Return True if *network* is strictly contained within RFC1918 ranges."""
    return any(network.subnet_of(net) for net in _RFC1918_NETWORKS)


def normalize_mac(mac: Optional[str]) -> str:
    """Normalize MAC address to lowercase colon-separated format, or 'Unknown'."""
    if not mac:
        return "Unknown"
    cleaned = str(mac).strip().replace("-", ":").lower()
    if not _MAC_RE.match(cleaned):
        return "Unknown"
    if cleaned in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return "Unknown"
    return cleaned


def lookup_oui_manufacturer(mac: str) -> str:
    """Offline OUI prefix lookup. Never contacts any external network service."""
    norm = normalize_mac(mac)
    if norm == "Unknown":
        return "Unknown"
    prefix = norm[:8].upper()
    return OFFLINE_OUI_MAP.get(prefix, "Unknown")


def resolve_local_hostname(ip_str: str) -> str:
    """Attempt local/OS reverse-DNS hostname lookup; return 'Unknown' on failure."""
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        host = (host or "").strip()
        if host and host != ip_str:
            return host[:128]
    except Exception:
        pass
    return "Unknown"


def _is_excluded_interface(name: str, description: str) -> bool:
    combined = f"{name} {description}".lower()
    return any(kw in combined for kw in _EXCLUDED_IFACE_KEYWORDS)


def _get_windows_ip_and_route_info() -> Tuple[Dict[str, Dict[str, Any]], Optional[str]]:
    """
    Query Windows OS IPv4 prefix lengths and default gateway via PowerShell CIM/NetTCPIP.
    Returns (by_iface_alias, default_iface_alias). Never leaks paths to callers.
    """
    by_alias: Dict[str, Dict[str, Any]] = {}
    default_alias: Optional[str] = None
    if not sys.platform.startswith("win"):
        return by_alias, default_alias

    ps_script = (
        "$addrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceAlias, IPAddress, PrefixLength; "
        "$routes = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "Sort-Object RouteMetric | Select-Object InterfaceAlias, NextHop, RouteMetric; "
        "@{ addrs = @($addrs); routes = @($routes) } | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            addrs = data.get("addrs") or []
            if isinstance(addrs, dict):
                addrs = [addrs]
            for row in addrs:
                alias = str(row.get("InterfaceAlias") or "").strip()
                ip_val = str(row.get("IPAddress") or "").strip()
                prefix = int(row.get("PrefixLength") or 24)
                if alias and is_rfc1918_ipv4(ip_val):
                    by_alias.setdefault(alias.lower(), {})["ip"] = ip_val
                    by_alias[alias.lower()]["prefix_len"] = prefix

            routes = data.get("routes") or []
            if isinstance(routes, dict):
                routes = [routes]
            for rt in routes:
                alias = str(rt.get("InterfaceAlias") or "").strip()
                gw = str(rt.get("NextHop") or "").strip()
                if alias:
                    entry = by_alias.setdefault(alias.lower(), {})
                    if gw and gw != "0.0.0.0":
                        entry.setdefault("gateway", gw)
                    if default_alias is None:
                        default_alias = alias
    except Exception as exc:
        logger.debug("Windows NetIP/NetRoute lookup fallback: %s", exc)

    return by_alias, default_alias


def _get_scapy_default_route() -> Tuple[Optional[str], Optional[str]]:
    """Return (local_ip, gateway_ip) from Scapy's routing table if available."""
    if not SCAPY_AVAILABLE:
        return None, None
    try:
        from scapy.all import conf
        _, local_ip, gw_ip = conf.route.route("0.0.0.0")
        local_ip = local_ip if local_ip and local_ip != "0.0.0.0" else None
        gw_ip = gw_ip if gw_ip and gw_ip != "0.0.0.0" else None
        return local_ip, gw_ip
    except Exception:
        return None, None


class LocalNetworkDiscoveryService:
    """
    Thread-safe service for enumerating eligible local private interfaces and
    discovering local IPv4 devices via bounded ARP + OS neighbor table.
    """

    def __init__(self, cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS) -> None:
        self._cooldown_seconds = float(cooldown_seconds)
        self._scan_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._scanning = False
        self._last_scan_monotonic: Optional[float] = None
        self._last_result: Dict[str, Any] = {
            "status": "idle",
            "scanning": False,
            "last_scan_at": None,
            "selected_interface": None,
            "local_ipv4": None,
            "subnet": None,
            "default_gateway": None,
            "total_devices": 0,
            "devices": [],
            "warnings": [],
            "discovery_summary": None,
        }

    def list_eligible_interfaces(self) -> List[Dict[str, Any]]:
        """
        Return active, non-virtual, RFC1918 IPv4 interfaces eligible for local discovery.
        Internal Npcap device strings are kept in '_device' (never exposed by views).
        """
        raw_ifaces = PacketCaptureEngine.list_interfaces() if SCAPY_AVAILABLE else []
        win_info, default_alias = _get_windows_ip_and_route_info()
        scapy_ip, scapy_gw = _get_scapy_default_route()

        eligible: List[Dict[str, Any]] = []
        seen_names = set()

        for item in raw_ifaces:
            name = str(item.get("name") or "").strip()
            desc = str(item.get("description") or "").strip()
            if not name or item.get("is_loopback") or _is_excluded_interface(name, desc):
                continue

            ips = [str(ip).strip() for ip in (item.get("ips") or []) if is_rfc1918_ipv4(str(ip).strip())]
            os_entry = win_info.get(name.lower(), {})
            local_ip = os_entry.get("ip") or (ips[0] if ips else None)
            if not local_ip or not is_rfc1918_ipv4(local_ip):
                continue

            prefix_len = int(os_entry.get("prefix_len") or 24)
            try:
                network = ipaddress.IPv4Network(f"{local_ip}/{prefix_len}", strict=False)
            except Exception:
                continue
            if not is_rfc1918_network(network):
                continue

            gateway = os_entry.get("gateway") or (scapy_gw if scapy_ip == local_ip else None)
            if gateway and not is_rfc1918_ipv4(gateway):
                gateway = None

            is_default = bool(
                (default_alias and name.lower() == default_alias.lower())
                or (scapy_ip and local_ip == scapy_ip)
            )
            key = name.lower()
            if key in seen_names:
                continue
            seen_names.add(key)

            eligible.append({
                "name": name,
                "description": desc or name,
                "local_ipv4": local_ip,
                "local_mac": normalize_mac(item.get("mac")),
                "subnet": str(network),
                "prefix_len": prefix_len,
                "subnet_size": network.num_addresses,
                "default_gateway": gateway,
                "is_default": is_default,
                "active_arp_eligible": network.num_addresses <= MAX_ACTIVE_ARP_HOSTS,
                "_device": str(item.get("device") or name),
            })

        # Ensure at most one default, preferring route-matched, then Wi-Fi
        if eligible and not any(i["is_default"] for i in eligible):
            wifi_first = next(
                (i for i in eligible if "wi-fi" in i["name"].lower() or "wireless" in i["description"].lower()),
                eligible[0],
            )
            wifi_first["is_default"] = True

        eligible.sort(key=lambda i: (not i["is_default"], i["name"].lower()))
        return eligible

    @staticmethod
    def sanitize_interface_for_api(iface: Dict[str, Any]) -> Dict[str, Any]:
        """Strip internal Npcap device paths/GUIDs before returning to API clients."""
        return {
            "name": iface["name"],
            "description": iface["description"],
            "local_ipv4": iface["local_ipv4"],
            "subnet": iface["subnet"],
            "prefix_len": iface["prefix_len"],
            "subnet_size": iface["subnet_size"],
            "default_gateway": iface["default_gateway"],
            "is_default": iface["is_default"],
            "active_arp_eligible": iface["active_arp_eligible"],
        }

    def _run_active_arp(
        self,
        network: ipaddress.IPv4Network,
        resolved_device: str,
    ) -> Tuple[List[Dict[str, str]], Optional[str]]:
        """
        Execute bounded ARP broadcast on *network* via Scapy.
        Returns ([(ip, mac), ...], warning_or_none).
        """
        if not SCAPY_AVAILABLE:
            return [], "Scapy is unavailable; using OS neighbor table only."

        try:
            from scapy.all import ARP, Ether, srp
        except Exception:
            return [], "Scapy ARP modules unavailable; using OS neighbor table only."

        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
            answered, _ = srp(
                packet,
                iface=resolved_device,
                timeout=ARP_TIMEOUT_SECONDS,
                retry=0,
                verbose=False,
            )
            results: List[Dict[str, str]] = []
            for _, received in answered:
                ip_str = str(getattr(received, "psrc", "") or "").strip()
                mac_str = normalize_mac(getattr(received, "hwsrc", ""))
                if is_rfc1918_ipv4(ip_str) and ipaddress.IPv4Address(ip_str) in network:
                    results.append({"ip": ip_str, "mac": mac_str})
            return results, None
        except PermissionError:
            return [], (
                "Administrator / Npcap elevated privileges are required for active ARP discovery. "
                "Showing OS neighbor-table entries where available."
            )
        except OSError as exc:
            msg = str(exc).lower()
            if "permission" in msg or "admin" in msg or "access" in msg or "npcap" in msg:
                return [], (
                    "Npcap active ARP capture permission unavailable. "
                    "Showing OS neighbor-table entries where available."
                )
            return [], "Active ARP scan timed out or encountered an adapter error; showing OS neighbor-table entries."
        except Exception as exc:
            logger.warning("Active ARP scan failed cleanly: %s", exc)
            return [], "Active ARP scan could not complete; showing OS neighbor-table entries."

    def _read_os_neighbor_table(
        self,
        iface_name: str,
        network: ipaddress.IPv4Network,
    ) -> List[Dict[str, str]]:
        """Read IPv4 neighbor/ARP cache entries restricted to *network*."""
        entries: List[Dict[str, str]] = []
        if sys.platform.startswith("win"):
            ps_script = (
                "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                "Where-Object { $_.State -ne 'Unreachable' } | "
                "Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State | "
                "ConvertTo-Json -Depth 3 -Compress"
            )
            try:
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    rows = json.loads(proc.stdout.strip())
                    if isinstance(rows, dict):
                        rows = [rows]
                    for row in rows:
                        alias = str(row.get("InterfaceAlias") or "").strip()
                        if alias and alias.lower() != iface_name.lower():
                            continue
                        ip_str = str(row.get("IPAddress") or "").strip()
                        mac_str = normalize_mac(row.get("LinkLayerAddress"))
                        if not is_rfc1918_ipv4(ip_str):
                            continue
                        addr = ipaddress.IPv4Address(ip_str)
                        if addr in network and addr != network.broadcast_address and addr != network.network_address:
                            if mac_str != "Unknown":
                                entries.append({"ip": ip_str, "mac": mac_str})
                    return entries
            except Exception as exc:
                logger.debug("Get-NetNeighbor fallback to arp -a: %s", exc)

        try:
            proc = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and is_rfc1918_ipv4(parts[0]):
                        ip_str = parts[0]
                        mac_str = normalize_mac(parts[1])
                        addr = ipaddress.IPv4Address(ip_str)
                        if addr in network and addr != network.broadcast_address and mac_str != "Unknown":
                            entries.append({"ip": ip_str, "mac": mac_str})
        except Exception as exc:
            logger.debug("arp -a lookup failed: %s", exc)

        return entries

    def discover(self, interface_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Run bounded local IPv4 discovery on an eligible private interface.
        Enforces concurrency lock, cooldown, RFC1918 validation, and <=256 host active ARP cap.
        """
        with self._scan_lock:
            if self._scanning:
                raise DiscoveryConcurrencyError("A local network discovery scan is already in progress.")
            now_mono = time.monotonic()
            if self._last_scan_monotonic is not None and self._cooldown_seconds > 0:
                elapsed = now_mono - self._last_scan_monotonic
                if elapsed < self._cooldown_seconds:
                    remaining = round(self._cooldown_seconds - elapsed, 1)
                    raise DiscoveryCooldownError(
                        f"Discovery cooldown active. Please wait {remaining}s before scanning again.",
                        retry_after_seconds=remaining,
                    )
            self._scanning = True

        try:
            eligible = self.list_eligible_interfaces()
            if not eligible:
                raise DiscoveryValidationError(
                    "No active eligible private IPv4 network interfaces were found."
                )

            selected: Optional[Dict[str, Any]] = None
            if interface_name:
                query = str(interface_name).strip().lower()
                if _GUID_RE.search(query):
                    raise DiscoveryValidationError("Direct Npcap device paths are not permitted.")
                selected = next(
                    (i for i in eligible if i["name"].lower() == query),
                    None,
                )
                if selected is None:
                    raise DiscoveryValidationError(
                        f"Interface '{interface_name}' is not an eligible active private IPv4 interface."
                    )
            else:
                selected = next((i for i in eligible if i["is_default"]), eligible[0])

            network = ipaddress.IPv4Network(selected["subnet"], strict=False)
            if not is_rfc1918_network(network):
                raise DiscoveryValidationError("Only RFC1918 private IPv4 subnets are permitted.")

            warnings: List[str] = []
            arp_entries: List[Dict[str, str]] = []
            if network.num_addresses > MAX_ACTIVE_ARP_HOSTS:
                warnings.append(
                    f"Subnet {selected['subnet']} has {network.num_addresses} addresses "
                    f"(limit {MAX_ACTIVE_ARP_HOSTS}); active ARP scan skipped, using OS neighbor table only."
                )
            else:
                arp_entries, arp_warning = self._run_active_arp(network, selected["_device"])
                if arp_warning:
                    warnings.append(arp_warning)

            neighbor_entries = self._read_os_neighbor_table(selected["name"], network)

            scan_ts = datetime.now(dt_timezone.utc).isoformat()
            by_ip: Dict[str, Dict[str, Any]] = {}

            # 1. Seed local CyberKavach host
            local_ip = selected["local_ipv4"]
            by_ip[local_ip] = {
                "ip_address": local_ip,
                "mac_address": selected["local_mac"],
                "hostname": resolve_local_hostname(local_ip),
                "manufacturer": lookup_oui_manufacturer(selected["local_mac"]),
                "interface": selected["name"],
                "discovery_method": "local_host",
                "last_seen": scan_ts,
                "device_role": "Local CyberKavach Host",
                "device_type": "Local Host",
                "is_local_host": True,
                "is_gateway": False,
            }

            # 2. Merge ARP responses (highest precedence for remote hosts)
            for item in arp_entries:
                ip_str = item["ip"]
                mac_str = item["mac"]
                if ip_str == local_ip:
                    if mac_str != "Unknown" and by_ip[local_ip]["mac_address"] == "Unknown":
                        by_ip[local_ip]["mac_address"] = mac_str
                        by_ip[local_ip]["manufacturer"] = lookup_oui_manufacturer(mac_str)
                    continue
                is_gw = bool(selected["default_gateway"] and ip_str == selected["default_gateway"])
                by_ip[ip_str] = {
                    "ip_address": ip_str,
                    "mac_address": mac_str,
                    "hostname": resolve_local_hostname(ip_str),
                    "manufacturer": lookup_oui_manufacturer(mac_str),
                    "interface": selected["name"],
                    "discovery_method": "arp_response",
                    "last_seen": scan_ts,
                    "device_role": "Gateway / Router" if is_gw else "Discovered Device",
                    "device_type": "Network Gateway" if is_gw else "Unknown",
                    "is_local_host": False,
                    "is_gateway": is_gw,
                }

            # 3. Supplement with OS neighbor table (never overwrite active ARP response)
            for item in neighbor_entries:
                ip_str = item["ip"]
                mac_str = item["mac"]
                if ip_str in by_ip:
                    if by_ip[ip_str]["mac_address"] == "Unknown" and mac_str != "Unknown":
                        by_ip[ip_str]["mac_address"] = mac_str
                        by_ip[ip_str]["manufacturer"] = lookup_oui_manufacturer(mac_str)
                    continue
                is_gw = bool(selected["default_gateway"] and ip_str == selected["default_gateway"])
                by_ip[ip_str] = {
                    "ip_address": ip_str,
                    "mac_address": mac_str,
                    "hostname": resolve_local_hostname(ip_str),
                    "manufacturer": lookup_oui_manufacturer(mac_str),
                    "interface": selected["name"],
                    "discovery_method": "neighbor_table",
                    "last_seen": scan_ts,
                    "device_role": "Gateway / Router" if is_gw else "Discovered Device",
                    "device_type": "Network Gateway" if is_gw else "Unknown",
                    "is_local_host": False,
                    "is_gateway": is_gw,
                }

            devices = sorted(
                by_ip.values(),
                key=lambda d: (
                    not d["is_local_host"],
                    not d["is_gateway"],
                    ipaddress.IPv4Address(d["ip_address"]),
                ),
            )

            result = {
                "status": "completed_with_warnings" if warnings else "completed",
                "scanning": False,
                "last_scan_at": scan_ts,
                "selected_interface": selected["name"],
                "local_ipv4": local_ip,
                "subnet": selected["subnet"],
                "default_gateway": selected["default_gateway"],
                "total_devices": len(devices),
                "devices": devices,
                "warnings": warnings,
                "discovery_summary": {
                    "arp_responses": len(arp_entries),
                    "neighbor_entries": len(neighbor_entries),
                    "active_arp_used": network.num_addresses <= MAX_ACTIVE_ARP_HOSTS and not any(
                        "permission" in w.lower() or "unavailable" in w.lower() for w in warnings
                    ),
                },
            }

            with self._state_lock:
                self._last_result = result
                self._last_scan_monotonic = time.monotonic()

            return result
        finally:
            with self._scan_lock:
                self._scanning = False

    def get_status(self) -> Dict[str, Any]:
        """Return latest sanitized discovery status and cached device list."""
        with self._state_lock:
            payload = dict(self._last_result)
            last_mono = self._last_scan_monotonic

        cooldown_remaining = 0.0
        if last_mono is not None and self._cooldown_seconds > 0:
            elapsed = time.monotonic() - last_mono
            if elapsed < self._cooldown_seconds:
                cooldown_remaining = round(self._cooldown_seconds - elapsed, 1)

        with self._scan_lock:
            payload["scanning"] = self._scanning
        payload["cooldown_remaining_seconds"] = cooldown_remaining
        return payload


_default_discovery_service = LocalNetworkDiscoveryService()


def get_discovery_service() -> LocalNetworkDiscoveryService:
    """Return the process-wide LocalNetworkDiscoveryService singleton."""
    return _default_discovery_service
