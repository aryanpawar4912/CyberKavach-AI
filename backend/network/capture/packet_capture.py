"""
Packet Capture Engine for CyberKavach AI (Stage 4.2).

Wraps Scapy's AsyncSniffer with robust Windows Npcap support, interface enumeration,
thread-safe start/stop controls, zero-payload enforcement, and comprehensive
permission and device diagnostics.

Strict Security & Privacy Controls:
-----------------------------------
- Zero-payload retention: Packet 'Raw' payload layers are stripped immediately
  in memory inside the packet handler before any flow analysis.
- No packet payloads or sensitive user payload bytes are ever stored, cached,
  or written to logs or disk.
- BPF filtering defaults to IP/IPv6 network traffic ('ip or ip6').
"""

import logging
import os
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Import Scapy components defensively
try:
    from scapy.all import AsyncSniffer, conf
    SCAPY_AVAILABLE = True
except ImportError:
    AsyncSniffer = None
    conf = None
    SCAPY_AVAILABLE = False


class PacketCaptureError(Exception):
    """Base exception for packet capture engine errors."""
    pass


class NpcapNotAvailableError(PacketCaptureError):
    """Raised when Npcap is missing or uninstalled on Windows."""
    pass


class CapturePermissionError(PacketCaptureError):
    """Raised when capture fails due to insufficient OS permissions (e.g. Npcap Admin-only mode)."""
    pass


class InterfaceNotFoundError(PacketCaptureError):
    """Raised when the specified capture interface cannot be found."""
    pass


class PacketCaptureEngine:
    """
    Manages asynchronous packet capture using Scapy AsyncSniffer.
    Aggregates packets into a FlowTable with strict zero-payload guarantees.
    """

    def __init__(
        self,
        flow_table=None,
    ):
        from .flow_table import FlowTable
        self.flow_table = flow_table if flow_table is not None else FlowTable()
        self._sniffer: Optional[Any] = None
        self._is_running = False
        self._lock = threading.Lock()

        # Engine statistics
        self.packets_captured = 0
        self.bytes_captured = 0
        self.packets_dropped = 0
        self.start_time: Optional[float] = None
        self.stop_time: Optional[float] = None
        self.interface_used: Optional[str] = None
        self.bpf_filter_used: Optional[str] = None
        self._custom_prn: Optional[Callable[[Any], None]] = None

    @classmethod
    def check_npcap_status(cls) -> Dict[str, Any]:
        """
        Check whether Npcap or WinPcap is installed and accessible on Windows.
        """
        status = {
            'scapy_available': SCAPY_AVAILABLE,
            'is_windows': sys.platform.startswith('win'),
            'npcap_installed': False,
            'npcap_path': None,
            'pcap_provider': None,
            'details': '',
        }

        if not SCAPY_AVAILABLE:
            status['details'] = 'Scapy library is not installed.'
            return status

        if status['is_windows']:
            npcap_dirs = [
                r'C:\Windows\System32\Npcap',
                os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'Npcap'),
            ]
            for d in npcap_dirs:
                if os.path.exists(d):
                    status['npcap_installed'] = True
                    status['npcap_path'] = d
                    break

            if getattr(conf, 'use_pcap', False):
                status['pcap_provider'] = 'Npcap/WinPcap'
            else:
                status['pcap_provider'] = 'None'

            if status['npcap_installed']:
                status['details'] = f"Npcap detected at {status['npcap_path']}."
            else:
                status['details'] = "Npcap driver directory not found in System32."
        else:
            status['npcap_installed'] = True
            status['pcap_provider'] = 'libpcap'
            status['details'] = 'Non-Windows platform using standard libpcap.'

        return status

    @classmethod
    def list_interfaces(cls) -> List[Dict[str, Any]]:
        """
        Enumerate network interfaces available on the host system.
        Returns a list of interface metadata dictionaries.
        """
        if not SCAPY_AVAILABLE:
            raise PacketCaptureError("Scapy is not available. Cannot enumerate interfaces.")

        interfaces: List[Dict[str, Any]] = []

        if sys.platform.startswith('win'):
            try:
                from scapy.arch.windows import get_windows_if_list
                raw_list = get_windows_if_list()
                for item in raw_list:
                    name = item.get('name', '')
                    desc = item.get('description', '')
                    win_name = item.get('win_name', '')
                    ips = item.get('ips', [])
                    mac = item.get('mac', '')
                    guid = item.get('guid', '')

                    # Determine if interface is loopback
                    is_loopback = (
                        'loopback' in desc.lower() or
                        'loopback' in name.lower() or
                        '127.0.0.1' in ips or
                        '::1' in ips
                    )

                    interfaces.append({
                        'name': name,
                        'description': desc,
                        'win_name': win_name,
                        'ips': ips,
                        'mac': mac,
                        'guid': guid,
                        'is_loopback': is_loopback,
                        'device': win_name or name,
                    })
                return interfaces
            except Exception as e:
                logger.warning("Windows interface enumeration failed: %s. Falling back to conf.ifaces.", e)

        # Fallback to conf.ifaces
        if conf and hasattr(conf, 'ifaces'):
            for key, iface in conf.ifaces.items():
                name = getattr(iface, 'name', str(key))
                desc = getattr(iface, 'description', '')
                mac = getattr(iface, 'mac', '')
                ip = getattr(iface, 'ip', '')
                ips = [ip] if ip else []
                is_loopback = 'loopback' in name.lower() or 'loopback' in desc.lower()

                interfaces.append({
                    'name': name,
                    'description': desc,
                    'win_name': str(key),
                    'ips': ips,
                    'mac': mac,
                    'guid': '',
                    'is_loopback': is_loopback,
                    'device': str(key),
                })

        return interfaces

    @classmethod
    def resolve_interface(cls, iface_query: Optional[str]) -> Optional[str]:
        """
        Resolves a user-friendly interface name, description, or GUID to the
        actual device identifier recognized by Scapy.
        """
        if not iface_query:
            return None

        # Check if iface_query directly matches a conf.ifaces device or name
        if conf and hasattr(conf, 'ifaces'):
            if iface_query in conf.ifaces:
                return iface_query
            for key, dev in conf.ifaces.items():
                if getattr(dev, 'name', None) == iface_query:
                    return str(key)

        # Check against Windows interface list
        try:
            available = cls.list_interfaces()
            query_lower = iface_query.lower()
            for iface in available:
                if (
                    iface['name'].lower() == query_lower or
                    iface['description'].lower() == query_lower or
                    iface['win_name'].lower() == query_lower or
                    iface['device'].lower() == query_lower or
                    (iface['guid'] and iface['guid'].lower() == query_lower)
                ):
                    return iface['device']
        except Exception:
            pass

        return iface_query

    def _packet_callback(self, packet: Any):
        """
        Internal packet callback executed on every captured packet.
        Enforces zero-payload stripping before passing to the FlowTable.
        """
        try:
            # 1. Zero-payload enforcement: strip any raw payload layer immediately
            if packet.haslayer('Raw'):
                try:
                    del packet['Raw']
                except Exception:
                    pass

            # 2. Update packet and byte counts
            self.packets_captured += 1
            if packet.haslayer('IP'):
                self.bytes_captured += len(packet['IP'])
            elif packet.haslayer('IPv6'):
                self.bytes_captured += len(packet['IPv6'])

            # 3. Aggregate into flow table
            self.flow_table.add_packet(packet)

            # 4. Invoke optional caller callback
            if self._custom_prn is not None:
                self._custom_prn(packet)

        except Exception as e:
            self.packets_dropped += 1
            logger.debug("Packet callback encountered error: %s", e)

    def start(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = 'ip or ip6',
        prn: Optional[Callable[[Any], None]] = None,
    ):
        """
        Start the asynchronous packet capture sniffer.
        Thread-safe; raises RuntimeError if sniffer is already running.
        """
        if not SCAPY_AVAILABLE:
            raise PacketCaptureError("Cannot start capture: Scapy is not available in the environment.")

        with self._lock:
            if self._is_running:
                raise RuntimeError("Packet capture engine is already running.")

            resolved_iface = self.resolve_interface(interface)
            self._custom_prn = prn
            self.interface_used = resolved_iface
            self.bpf_filter_used = bpf_filter
            self.packets_captured = 0
            self.bytes_captured = 0
            self.packets_dropped = 0
            self.start_time = time.time()
            self.stop_time = None

            try:
                # store=False ensures Scapy does not retain packet objects in memory
                sniffer_kwargs: Dict[str, Any] = {
                    'filter': bpf_filter,
                    'prn': self._packet_callback,
                    'store': False,
                }
                if resolved_iface:
                    sniffer_kwargs['iface'] = resolved_iface

                self._sniffer = AsyncSniffer(**sniffer_kwargs)
                self._sniffer.start()

                # Brief verification to catch early startup exceptions (e.g. permission / driver errors)
                time.sleep(0.05)
                exc = getattr(self._sniffer, 'exception', None)
                if exc and isinstance(exc, BaseException):
                    self._sniffer = None
                    self._is_running = False
                    err_msg = str(exc)
                    if 'permission' in err_msg.lower() or 'admin-only' in err_msg.lower():
                        raise CapturePermissionError(
                            f"Permission denied starting capture on '{resolved_iface}': {err_msg}. "
                            "Npcap may require Administrator privileges or non-admin access reconfiguration."
                        ) from exc
                    raise PacketCaptureError(f"Failed to start sniffer on '{resolved_iface}': {err_msg}") from exc

                self._is_running = True
                logger.info(
                    "PacketCaptureEngine started on interface '%s' with filter '%s'.",
                    resolved_iface, bpf_filter
                )

            except (CapturePermissionError, PacketCaptureError, InterfaceNotFoundError):
                self._is_running = False
                self._sniffer = None
                raise
            except OSError as e:
                self._is_running = False
                self._sniffer = None
                err_msg = str(e)
                if 'permission' in err_msg.lower() or 'admin' in err_msg.lower():
                    raise CapturePermissionError(
                        f"OS permission error on '{resolved_iface}': {err_msg}."
                    ) from e
                raise PacketCaptureError(f"OS error starting capture: {err_msg}") from e
            except Exception as e:
                self._is_running = False
                self._sniffer = None
                raise PacketCaptureError(f"Unexpected error starting capture: {e}") from e

    def stop(self):
        """
        Stop the asynchronous packet capture sniffer.
        Thread-safe; no-op if capture is not running.
        """
        with self._lock:
            if not self._is_running or self._sniffer is None:
                return

            try:
                self._sniffer.stop()
            except Exception as e:
                logger.warning("Error stopping AsyncSniffer: %s", e)
            finally:
                self._is_running = False
                self._sniffer = None
                self.stop_time = time.time()
                logger.info("PacketCaptureEngine stopped.")

    def get_status(self) -> Dict[str, Any]:
        """Return operational status and metrics of the capture engine."""
        with self._lock:
            is_running = self._is_running
            start_t = self.start_time
            stop_t = self.stop_time
            if is_running and start_t:
                uptime = time.time() - start_t
            elif start_t and stop_t:
                uptime = stop_t - start_t
            else:
                uptime = 0.0

            return {
                'is_running': is_running,
                'interface': self.interface_used,
                'bpf_filter': self.bpf_filter_used,
                'packets_captured': self.packets_captured,
                'bytes_captured': self.bytes_captured,
                'packets_dropped': self.packets_dropped,
                'active_flows': self.flow_table.active_count(),
                'uptime_seconds': round(uptime, 2),
                'start_time': start_t,
                'stop_time': stop_t,
            }

    def reap_flows(self, current_time: Optional[float] = None):
        """Reap expired flows from the underlying flow table."""
        return self.flow_table.reap_expired_flows(current_time=current_time)
