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
        inference_queue=None,
        shadow_worker=None,
    ):
        from .flow_table import FlowTable
        self.inference_queue = inference_queue
        self.shadow_worker = shadow_worker
        if flow_table is not None:
            self.flow_table = flow_table
            if inference_queue is not None and getattr(self.flow_table, 'inference_queue', None) is None:
                self.flow_table.inference_queue = inference_queue
        else:
            self.flow_table = FlowTable(inference_queue=inference_queue)
        self._sniffer: Optional[Any] = None
        self._is_running = False
        self._capture_stop_confirmed = True
        self._lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self.portscan_detector: Optional[Any] = None

        # Engine statistics
        self.packets_captured = 0
        self.bytes_captured = 0
        self.packets_dropped = 0
        self.last_packet_at: Optional[float] = None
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
            # 1. Zero-payload enforcement: extract payload length BEFORE stripping Raw
            payload_len = 0
            if packet.haslayer('IP') or packet.haslayer('IPv6'):
                from .flow_table import FlowTable
                payload_len = FlowTable._calculate_packet_payload_len(packet)

            if packet.haslayer('Raw'):
                try:
                    del packet['Raw']
                except Exception:
                    pass

            packet._payload_len = payload_len

            # 2. Update packet and byte counts + last packet timestamp thread-safely
            now_ts = time.time()
            ip_len = 0
            if packet.haslayer('IP'):
                ip_len = len(packet['IP'])
            elif packet.haslayer('IPv6'):
                ip_len = len(packet['IPv6'])
            with self._stats_lock:
                self.packets_captured += 1
                self.bytes_captured += ip_len
                self.last_packet_at = now_ts

            # 3. Aggregate into flow table
            self.flow_table.add_packet(packet)

            # 3b. Optional non-blocking behavioral TCP SYN PortScan observation
            detector = getattr(self, "portscan_detector", None)
            if detector is not None:
                detector.observe_packet(packet)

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
            self.last_packet_at = None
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
                self._capture_stop_confirmed = False
                # Start FlowTable housekeeping thread
                self.flow_table.start_housekeeping()
                if self.shadow_worker is not None and hasattr(self.shadow_worker, 'start_if_enabled'):
                    try:
                        self.shadow_worker.start_if_enabled()
                    except Exception as sw_exc:
                        logger.warning("Could not start shadow worker on engine start: %s", sw_exc)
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

    def stop(self, shutdown_timeout: float = 5.0):
        """
        Stop the asynchronous packet capture sniffer.
        Thread‑safe; no‑op only when both capture and housekeeping are
        confirmed stopped.

        Parameters
        ----------
        shutdown_timeout : float
            Maximum seconds to wait for the Scapy capture thread and FlowTable
            housekeeping thread to terminate (default 5.0).
        """
        # Determine what work remains under lock, then release lock.
        with self._lock:
            capture_needs_stop = (
                self._sniffer is not None and not self._capture_stop_confirmed
            )
            # Determine housekeeping state safely
            hk_needs_stop = True
            if self.flow_table is not None:
                try:
                    hk_needs_stop = bool(getattr(self.flow_table, "housekeeping_running", True))
                except Exception:
                    hk_needs_stop = True
            else:
                hk_needs_stop = False

            if not capture_needs_stop and not hk_needs_stop:
                return

            sniffer = self._sniffer if capture_needs_stop else None

        sniffer_exc = None
        hk_exc = None

        # 1. Request capture stop without blocking join (only if needed)
        if sniffer is not None:
            try:
                sniffer.stop(join=False)
            except Exception as e:
                logger.warning("Error requesting AsyncSniffer stop: %s", e)
                sniffer_exc = e

            # 2. Join underlying capture thread with timeout (never holding engine lock)
            try:
                sniffer.join(timeout=shutdown_timeout)
            except Exception as e:
                logger.warning("Error or timeout joining AsyncSniffer capture thread: %s", e)
                if sniffer_exc is None:
                    sniffer_exc = e

        # 3. Stop FlowTable housekeeping passing the same timeout.
        #    Always attempt when capture was just stopped (they're part of the same
        #    lifecycle), or when housekeeping was detected as still running.
        hk_stop_confirmed = (self.flow_table is None)
        if self.flow_table is not None:
            try:
                hk_result = self.flow_table.stop_housekeeping(timeout=shutdown_timeout)
                if hk_result is True:
                    hk_stop_confirmed = True
                else:
                    logger.warning(
                        "FlowTable.stop_housekeeping did not confirm termination (result=%r).",
                        hk_result,
                    )
                    hk_stop_confirmed = False
            except Exception as e:
                logger.error("Error stopping FlowTable housekeeping: %s", e)
                hk_exc = e
                hk_stop_confirmed = False

        # 4. Stop optional shadow worker
        if self.shadow_worker is not None and getattr(self.shadow_worker, "is_running", False):
            try:
                self.shadow_worker.stop(timeout=shutdown_timeout)
            except Exception as sw_exc:
                logger.warning("Error stopping shadow worker: %s", sw_exc)

        # 5. Inspect capture thread state and update engine state under lock
        with self._lock:
            if sniffer is not None:
                capture_alive = False
                try:
                    thread = getattr(sniffer, "thread", None)
                    if thread is not None:
                        capture_alive = bool(thread.is_alive())
                    else:
                        running_attr = getattr(sniffer, "running", None)
                        if running_attr is not None:
                            capture_alive = bool(running_attr)
                        else:
                            # Neither thread nor running attribute available:
                            # treat as potentially running (fail-safe).
                            capture_alive = True
                except Exception:
                    # Inspection exception: treat as potentially running.
                    capture_alive = True

                if not capture_alive:
                    self._sniffer = None
                    self._capture_stop_confirmed = True
                else:
                    # Capture thread is still alive or state uncertain: retain sniffer
                    self._capture_stop_confirmed = False
            else:
                capture_alive = not self._capture_stop_confirmed

            # Check housekeeping state for final outcome, combining stop confirmation
            # with the lifecycle property so inconsistent or unknown state is fail-safe.
            hk_alive = False
            if self.flow_table is not None:
                try:
                    hk_prop_running = bool(getattr(self.flow_table, "housekeeping_running", True))
                except Exception:
                    hk_prop_running = True
                hk_alive = hk_prop_running or (not hk_stop_confirmed)

            # Engine is fully stopped only when both producers are confirmed down
            if not capture_alive and not hk_alive:
                self._is_running = False
            else:
                self._is_running = True

            self.stop_time = time.time()
            if (
                not capture_alive
                and not hk_alive
                and sniffer_exc is None
                and hk_exc is None
            ):
                logger.info("PacketCaptureEngine stopped.")
            else:
                logger.warning(
                    "PacketCaptureEngine stop incomplete "
                    "(capture_alive=%s, hk_alive=%s, sniffer_err=%s, hk_err=%s).",
                    capture_alive, hk_alive, bool(sniffer_exc), bool(hk_exc),
                )

        # Propagate first exception (sniffer first, then housekeeping)
        if sniffer_exc is not None:
            raise sniffer_exc
        if hk_exc is not None:
            raise hk_exc

    @property
    def capture_running(self) -> bool:
        """Return whether the packet capture thread is currently running.

        Returns True if the underlying capture thread is alive, or if its state cannot
        be positively determined (fail-safe for shutdown decisions).
        Returns False only when capture is positively confirmed terminated or was never started.
        """
        sniffer = self._sniffer
        if sniffer is None:
            return not self._capture_stop_confirmed

        try:
            thread = getattr(sniffer, "thread", None)
            if thread is not None:
                return bool(thread.is_alive())
            running_attr = getattr(sniffer, "running", None)
            if running_attr is not None:
                return bool(running_attr)
            return True
        except Exception as exc:
            logger.error("Could not determine PacketCaptureEngine capture state: %s", exc)
            return True

    @property
    def capture_stop_confirmed(self) -> bool:
        """Return whether capture termination has been positively confirmed.

        Returns True only if capture never started, or if the underlying capture thread
        is positively confirmed terminated.
        Returns False when alive or unknown.
        """
        sniffer = self._sniffer
        if sniffer is None:
            return bool(self._capture_stop_confirmed)

        try:
            thread = getattr(sniffer, "thread", None)
            if thread is not None:
                return not bool(thread.is_alive())
            running_attr = getattr(sniffer, "running", None)
            if running_attr is not None:
                return not bool(running_attr)
            return False
        except Exception:
            return False

    @property
    def housekeeping_running(self) -> bool:
        """Return whether FlowTable housekeeping is currently running.

        Delegates to FlowTable.housekeeping_running. Unknown state is treated as running.
        """
        ft = self.flow_table
        if ft is None:
            return False
        try:
            return bool(getattr(ft, "housekeeping_running", True))
        except Exception as exc:
            logger.error("Could not determine housekeeping state from FlowTable: %s", exc)
            return True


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

            status = {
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
            if hasattr(self.flow_table, 'total_snapshots_dispatched'):
                status['snapshots_dispatched'] = self.flow_table.total_snapshots_dispatched
                status['snapshots_dropped'] = self.flow_table.total_snapshots_dropped
                status['snapshots_failed'] = self.flow_table.total_snapshots_failed
            if self.inference_queue is not None and hasattr(self.inference_queue, 'get_metrics'):
                q_metrics = self.inference_queue.get_metrics()
                status['queue_depth'] = q_metrics.current_depth
                status['queue_max_depth'] = q_metrics.max_depth
            if self.shadow_worker is not None and hasattr(self.shadow_worker, 'as_dict'):
                status['shadow_worker'] = self.shadow_worker.as_dict()
            return status

    def attach_shadow_worker(self, worker=None) -> Any:
        """Attach a ShadowInferenceWorker to this engine, using the engine's inference_queue."""
        if worker is not None:
            self.shadow_worker = worker
        else:
            from ...machine_learning.shadow_worker import ShadowInferenceWorker
            self.shadow_worker = ShadowInferenceWorker(queue=self.inference_queue)
        return self.shadow_worker

    def start_shadow_worker(self, force: bool = False) -> bool:
        """Start the attached shadow worker if enabled by settings or forced."""
        if self.shadow_worker is None:
            self.attach_shadow_worker()
        if force:
            self.shadow_worker.start()
            return True
        return self.shadow_worker.start_if_enabled()

    def stop_shadow_worker(self, timeout: float = 5.0) -> None:
        """Stop the shadow worker if running."""
        if self.shadow_worker is not None and self.shadow_worker.is_running:
            self.shadow_worker.stop(timeout=timeout)

    def reap_flows(self, current_time: Optional[float] = None):
        """Reap expired flows from the underlying flow table."""
        return self.flow_table.reap_expired_flows(current_time=current_time)
