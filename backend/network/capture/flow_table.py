"""
Bidirectional Network Flow Table for CyberKavach AI.

Aggregates individual packets into bidirectional network flows identified by a
canonical 5-tuple: (min(endpoint1, endpoint2), max(endpoint1, endpoint2), protocol).

Tracks packet counts, byte totals, inter‑arrival times, TCP window sizes,
and TCP control flags needed for extracting benchmark CICIDS2017 features.
Zero packet payload is retained; all raw payload layers are dropped.
"""

import copy
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
import uuid

logger = logging.getLogger(__name__)

class FlowNotFoundError(KeyError):
    """Raised when a requested flow (by canonical key) does not exist in the FlowTable.
    The exception carries the missing key for debugging.
    """
    def __init__(self, key: Any):
        self.key = key
        super().__init__(f"Flow with key {key} not found.")


@dataclass(frozen=True, slots=True)
class _DetachedFlowSource:
    """Detached scalar snapshot of flow fields required for feature extraction.
    Ensures thread safety: feature extraction runs outside the FlowTable lock
    without retaining any reference to the mutable FlowRecord.
    """
    fwd_packets: int
    bwd_packets: int
    responder_port: int
    first_seen: float
    last_seen: float
    fwd_payload_bytes: int
    fwd_bytes: int
    protocol: int
    init_win_bytes_fwd: int
    syn_flags: int
    flow_uuid: uuid.UUID

    @classmethod
    def from_flow(cls, flow: "FlowRecord") -> "_DetachedFlowSource":
        return cls(
            fwd_packets=int(flow.fwd_packets),
            bwd_packets=int(flow.bwd_packets),
            responder_port=int(flow.responder_port),
            first_seen=float(flow.first_seen),
            last_seen=float(flow.last_seen),
            fwd_payload_bytes=int(getattr(flow, "fwd_payload_bytes", 0)),
            fwd_bytes=int(getattr(flow, "fwd_bytes", 0)),
            protocol=int(flow.protocol),
            init_win_bytes_fwd=int(flow.init_win_bytes_fwd),
            syn_flags=int(flow.syn_flags),
            flow_uuid=flow.flow_uuid,
        )




@dataclass
class FlowRecord:
    canonical_key: Tuple[Tuple[str, int], Tuple[str, int], int]
    flow_id: str
    initiator_ip: str
    initiator_port: int
    responder_ip: str
    responder_port: int
    protocol: int
    protocol_name: str
    first_seen: float
    last_seen: float
    packet_timestamps: List[float] = field(default_factory=list)
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_payload_bytes: int = 0
    bwd_payload_bytes: int = 0
    init_win_bytes_fwd: int = 0
    has_init_win_fwd: bool = False
    syn_flags: int = 0
    fin_flags: int = 0
    rst_flags: int = 0
    is_terminated: bool = False
    direction_status: str = "unknown"
    flow_uuid: uuid.UUID = field(default_factory=uuid.uuid4)
    @property
    def destination_port(self) -> int:
        return self.responder_port

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def total_payload_bytes(self) -> int:
        return self.fwd_payload_bytes + self.bwd_payload_bytes

    @property
    def duration_seconds(self) -> float:
        if self.total_packets <= 1 or self.last_seen <= self.first_seen:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)


class FlowTable:
    """Thread‑safe bidirectional flow table with timeout‑based expiration
    and bounded memory management.
    """

    DEFAULT_IDLE_TIMEOUT = 5.0       # Flow considered inactive after 5s idle
    DEFAULT_ACTIVE_TIMEOUT = 120.0   # Flow expired after 120s total duration
    DEFAULT_FIN_TIMEOUT = 1.0        # Grace period after TCP FIN/RST before reaping
    DEFAULT_MAX_FLOWS = 10000        # Maximum concurrent flows in memory
    DEFAULT_HOUSEKEEPING_INTERVAL = 1.0  # seconds

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        active_timeout: float = DEFAULT_ACTIVE_TIMEOUT,
        fin_timeout: float = DEFAULT_FIN_TIMEOUT,
        max_flows: int = DEFAULT_MAX_FLOWS,
        inference_queue: Optional[Any] = None,
        live_queue: Optional[Any] = None,
    ):
        self.idle_timeout = float(idle_timeout)
        self.active_timeout = float(active_timeout)
        self.fin_timeout = float(fin_timeout)
        self.max_flows = int(max_flows)
        self.inference_queue = inference_queue
        self.live_queue = live_queue

        self._flows: Dict[Tuple[Tuple[str, int], Tuple[str, int], int], FlowRecord] = {}
        self._lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self.total_flows_created = 0
        self.total_flows_reaped = 0
        self.total_flows_evicted = 0
        self.total_snapshots_dispatched = 0
        self.total_snapshots_dropped = 0
        self.total_snapshots_failed = 0
        self.total_live_snapshots_dispatched = 0
        self.total_live_snapshots_dropped = 0
        self.total_live_snapshots_failed = 0


        # Housekeeping control
        self._housekeeping_thread: Optional[threading.Thread] = None
        self._hk_stop_event = threading.Event()
        self._hk_interval = self.DEFAULT_HOUSEKEEPING_INTERVAL

    # ---------------------------------------------------------------------
    # Core functionality (extracted for brevity)
    # ---------------------------------------------------------------------
    @staticmethod
    def _calculate_packet_payload_len(packet: Any) -> int:
        """Calculate transport-layer payload bytes excluding network and transport headers.
        Supports IPv4 and IPv6 for TCP, UDP, and ICMP.
        """
        # Pre‑extracted payload length (e.g. before Raw layer stripped in capture callback)
        if hasattr(packet, '_payload_len'):
            return int(packet._payload_len)

        if packet.haslayer('IP'):
            ip = packet['IP']
            ip_len = getattr(ip, 'len', None)
            ip_hl = (getattr(ip, 'ihl', 5) or 5) * 4
            if packet.haslayer('TCP'):
                tcp = packet['TCP']
                if ip_len is not None and ip_len > 0:
                    tcp_hl = (getattr(tcp, 'dataofs', 5) or 5) * 4
                    return max(0, ip_len - ip_hl - tcp_hl)
                else:
                    return len(tcp.payload) if hasattr(tcp, 'payload') else 0
            elif packet.haslayer('UDP'):
                udp = packet['UDP']
                udp_len = getattr(udp, 'len', None)
                if udp_len is not None and udp_len >= 8:
                    return udp_len - 8
                elif ip_len is not None and ip_len > 0:
                    return max(0, ip_len - ip_hl - 8)
                else:
                    return len(udp.payload) if hasattr(udp, 'payload') else 0
            elif packet.haslayer('ICMP'):
                if ip_len is not None and ip_len > 0:
                    return max(0, ip_len - ip_hl - 8)
                else:
                    icmp = packet['ICMP']
                    return len(icmp.payload) if hasattr(icmp, 'payload') else 0
        elif packet.haslayer('IPv6'):
            ip = packet['IPv6']
            plen = getattr(ip, 'plen', None)
            if packet.haslayer('TCP'):
                tcp = packet['TCP']
                if plen is not None and plen > 0:
                    tcp_hl = (getattr(tcp, 'dataofs', 5) or 5) * 4
                    return max(0, plen - tcp_hl)
                else:
                    return len(tcp.payload) if hasattr(tcp, 'payload') else 0
            elif packet.haslayer('UDP'):
                udp = packet['UDP']
                udp_len = getattr(udp, 'len', None)
                if udp_len is not None and udp_len >= 8:
                    return udp_len - 8
                elif plen is not None and plen > 0:
                    return max(0, plen - 8)
                else:
                    return len(udp.payload) if hasattr(udp, 'payload') else 0
            elif (
                packet.haslayer('ICMPv6EchoRequest')
                or packet.haslayer('ICMPv6EchoReply')
                or packet.haslayer('ICMPv6')
            ):
                if plen is not None and plen >= 8:
                    return plen - 8
                else:
                    return 0
        return 0

    @staticmethod
    def _extract_packet_metadata(packet: Any) -> Optional[Dict[str, Any]]:
        """Extract IP/IPv6, transport layer (TCP/UDP/ICMP), ports, lengths, and flags.
        Drops any raw payload layer from memory.
        """
        # Determine network layer
        if packet.haslayer('IP'):
            ip_layer = packet['IP']
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            pkt_len = getattr(ip_layer, 'len', None)
            if pkt_len is None or pkt_len <= 0:
                pkt_len = len(ip_layer)
        elif packet.haslayer('IPv6'):
            ip_layer = packet['IPv6']
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            pkt_len = len(ip_layer)
        else:
            return None

        payload_len = FlowTable._calculate_packet_payload_len(packet)

        # Determine transport layer
        if packet.haslayer('TCP'):
            tcp_layer = packet['TCP']
            protocol = 6
            protocol_name = 'TCP'
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            window = int(getattr(tcp_layer, 'window', 0))
            flags_str = str(tcp_layer.flags)
            is_syn = 'S' in flags_str
            is_ack = 'A' in flags_str
            is_fin = 'F' in flags_str
            is_rst = 'R' in flags_str
        elif packet.haslayer('UDP'):
            udp_layer = packet['UDP']
            protocol = 17
            protocol_name = 'UDP'
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            window = 0
            is_syn = is_ack = is_fin = is_rst = False
        elif packet.haslayer('ICMP') or packet.haslayer('ICMPv6EchoRequest') or packet.haslayer('ICMPv6EchoReply'):
            protocol = 1 if packet.haslayer('ICMP') else 58
            protocol_name = 'ICMP'
            src_port = dst_port = 0
            window = 0
            is_syn = is_ack = is_fin = is_rst = False
        else:
            # Non‑initial fragment or unsupported transport.
            protocol = getattr(ip_layer, 'proto', getattr(ip_layer, 'nh', 0))
            protocol_name = f'PROTO_{protocol}'
            if packet.haslayer('IPv6ExtHdrFragment'):
                frag = packet['IPv6ExtHdrFragment']
                frag_id = getattr(frag, 'id', 0)
            else:
                frag_id = getattr(ip_layer, 'id', 0)
            src_port = int(frag_id)
            dst_port = 0
            window = 0
            is_syn = is_ack = is_fin = is_rst = False

        meta = {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'protocol_name': protocol_name,
            'pkt_len': int(pkt_len),
            'payload_len': int(payload_len),
            'pkt_time': float(packet.time),
            'window': window,
            'is_syn': is_syn,
            'is_fin': is_fin,
            'is_rst': is_rst,
        }
        return meta

    @staticmethod
    def _build_canonical_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int):
        endpoint1 = (src_ip, src_port)
        endpoint2 = (dst_ip, dst_port)
        return (min(endpoint1, endpoint2), max(endpoint1, endpoint2), protocol)

    def add_packet(self, packet: Any) -> Optional[FlowRecord]:
        """Process a captured packet, aggregate into bidirectional flow, and update flow metrics.
        Returns the updated FlowRecord, or None if packet is not an IP packet.
        """
        meta = self._extract_packet_metadata(packet)
        if meta is None:
            return None

        canonical_key = self._build_canonical_key(
            meta['src_ip'], meta['src_port'],
            meta['dst_ip'], meta['dst_port'],
            meta['protocol']
        )

        detached_evicted: Optional[_DetachedFlowSource] = None
        with self._lock:
            flow = self._flows.get(canonical_key)
            if flow is None:
                if len(self._flows) >= self.max_flows:
                    evicted_flow = self._evict_oldest_flow_unlocked()
                    if evicted_flow is not None:
                        detached_evicted = _DetachedFlowSource.from_flow(evicted_flow)

                flow_id = f"{meta['protocol_name']}_{meta['src_ip']}:{meta['src_port']}_{meta['dst_ip']}:{meta['dst_port']}"
                direction_known = meta.get('is_syn', False) and not meta.get('is_ack', False)
                direction_status = 'known' if direction_known else 'unknown'

                flow = FlowRecord(
                    canonical_key=canonical_key,
                    flow_id=flow_id,
                    initiator_ip=meta['src_ip'],
                    initiator_port=meta['src_port'],
                    responder_ip=meta['dst_ip'],
                    responder_port=meta['dst_port'],
                    protocol=meta['protocol'],
                    protocol_name=meta['protocol_name'],
                    first_seen=meta['pkt_time'],
                    last_seen=meta['pkt_time'],
                    packet_timestamps=[meta['pkt_time']],
                    fwd_packets=1,
                    bwd_packets=0,
                    fwd_bytes=meta['pkt_len'],
                    bwd_bytes=0,
                    fwd_payload_bytes=meta['payload_len'],
                    bwd_payload_bytes=0,
                    init_win_bytes_fwd=meta['window'] if meta['protocol'] == 6 else 0,
                    has_init_win_fwd=(meta['protocol'] == 6),
                    syn_flags=1 if meta.get('is_syn') else 0,
                    fin_flags=1 if meta.get('is_fin') else 0,
                    rst_flags=1 if meta.get('is_rst') else 0,
                    is_terminated=(meta.get('is_fin') or meta.get('is_rst')),
                    direction_status=direction_status,
                )
                self._flows[canonical_key] = flow
                self.total_flows_created += 1
                result_flow = flow
            else:
                is_forward = (
                    meta['src_ip'] == flow.initiator_ip and
                    meta['src_port'] == flow.initiator_port
                )
                if is_forward:
                    flow.fwd_packets += 1
                    flow.fwd_bytes += meta['pkt_len']
                    flow.fwd_payload_bytes += meta['payload_len']
                    if not flow.has_init_win_fwd and meta['protocol'] == 6:
                        flow.init_win_bytes_fwd = meta['window']
                        flow.has_init_win_fwd = True
                else:
                    flow.bwd_packets += 1
                    flow.bwd_bytes += meta['pkt_len']
                    flow.bwd_payload_bytes += meta['payload_len']

                flow.last_seen = max(flow.last_seen, meta['pkt_time'])
                flow.packet_timestamps.append(meta['pkt_time'])

                if meta['is_syn']:
                    flow.syn_flags += 1
                if meta['is_fin']:
                    flow.fin_flags += 1
                    flow.is_terminated = True
                if meta['is_rst']:
                    flow.rst_flags += 1
                    flow.is_terminated = True
                result_flow = flow

        # Deliver any evicted flow snapshot after releasing the lock
        if detached_evicted is not None:
            self._dispatch_detached_flow(detached_evicted)

        return result_flow

    def _evict_oldest_flow_unlocked(self) -> Optional[FlowRecord]:
        """Evicts the least recently seen flow when memory capacity is reached.
        Returns the evicted FlowRecord for snapshot delivery.
        Must be called while holding self._lock.
        """
        if not self._flows:
            return None
        oldest_key = min(self._flows.keys(), key=lambda k: self._flows[k].last_seen)
        evicted = self._flows.pop(oldest_key)
        self.total_flows_evicted += 1
        logger.warning(
            "FlowTable capacity limit (%d) reached. Evicted oldest flow: %s",
            self.max_flows,
            oldest_key,
        )
        return evicted

    def reap_expired_flows(self, current_time: Optional[float] = None) -> List[FlowRecord]:
        """Thread‑safely scans and removes expired or terminated flows.
        Returns a list of reaped FlowRecords after snapshot delivery.
        """
        now = float(current_time if current_time is not None else time.time())
        expired: List[FlowRecord] = []
        detached_list: List[_DetachedFlowSource] = []
        with self._lock:
            keys_to_remove = []
            for key, flow in self._flows.items():
                is_idle_expired = (now - flow.last_seen) >= self.idle_timeout
                is_active_expired = (now - flow.first_seen) >= self.active_timeout
                is_term_expired = flow.is_terminated and ((now - flow.last_seen) >= self.fin_timeout)
                if is_idle_expired or is_active_expired or is_term_expired:
                    keys_to_remove.append(key)
                    expired.append(flow)
                    detached_list.append(_DetachedFlowSource.from_flow(flow))
            for key in keys_to_remove:
                del self._flows[key]
            self.total_flows_reaped += len(expired)

        # Deliver snapshots after lock release
        for detached in detached_list:
            self._dispatch_detached_flow(detached)

        return expired

    def get_flow(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int) -> Optional[FlowRecord]:
        """Look up a flow by endpoints and protocol."""
        canonical_key = self._build_canonical_key(src_ip, src_port, dst_ip, dst_port, protocol)
        with self._lock:
            return self._flows.get(canonical_key)

    def get_all_active_flows(self) -> List[FlowRecord]:
        """Return a snapshot of all active flows."""
        with self._lock:
            return list(self._flows.values())

    def active_count(self) -> int:
        """Return current number of active flows in the table."""
        with self._lock:
            return len(self._flows)

    def clear(self) -> None:
        """Clear all active flows."""
        with self._lock:
            self._flows.clear()

    # ---------------------------------------------------------------------
    # Housekeeping thread implementation
    # ---------------------------------------------------------------------
    def start_housekeeping(self, interval: Optional[float] = None) -> None:
        """Start a background thread that periodically calls :meth:`reap_expired_flows`.

        * ``interval`` – seconds between housekeeping runs (default class constant).
        """
        # Refuse to start a second housekeeping thread while one is alive
        if self._housekeeping_thread is not None and self._housekeeping_thread.is_alive():
            logger.debug("FlowTable housekeeping already running; refusing duplicate start.")
            raise RuntimeError("Housekeeping thread already running")
        self._hk_interval = interval if interval is not None else self.DEFAULT_HOUSEKEEPING_INTERVAL
        # Ensure stop event is cleared before starting new thread
        self._hk_stop_event.clear()
        self._housekeeping_thread = threading.Thread(
            target=self._housekeeping_loop, daemon=True, name="FlowTableHousekeeper"
        )
        self._housekeeping_thread.start()
        logger.info("FlowTable housekeeping thread started with interval %.2f seconds", self._hk_interval)

    def _housekeeping_loop(self) -> None:
        while not self._hk_stop_event.wait(self._hk_interval):
            try:
                self.reap_expired_flows()
            except Exception as e:
                logger.exception("Error during FlowTable housekeeping: %s", e)

    @property
    def housekeeping_running(self) -> bool:
        """Return whether the FlowTable background housekeeping thread is running.

        Returns False if the thread was never started or has positively terminated.
        Returns True if the thread is currently alive, or if its state cannot be determined.
        """
        thread = self._housekeeping_thread
        if thread is None:
            return False
        try:
            return bool(thread.is_alive())
        except Exception as exc:
            logger.error("Could not determine FlowTable housekeeping thread state: %s", exc)
            return True

    def stop_housekeeping(self, timeout: float = 5.0) -> bool:
        """Signal the housekeeping thread to stop and join it.

        ``timeout`` – maximum seconds to wait for the thread to terminate.
        If the thread does not finish within the timeout a warning is logged.

        Returns True if the thread terminated cleanly, False if still alive
        after the timeout. Returns True when no thread was running.
        """
        if self._housekeeping_thread is None:
            return True
        self._hk_stop_event.set()
        self._housekeeping_thread.join(timeout)
        if self._housekeeping_thread.is_alive():
            logger.warning(
                "FlowTable housekeeping thread did not exit within %.1f seconds", timeout
            )
            return False
        else:
            logger.info("FlowTable housekeeping thread stopped")
            self._housekeeping_thread = None
            return True

    def shutdown(self, timeout: float = 5.0) -> None:
        """Convenient method to stop housekeeping and clear resources.

        Intended to be invoked during packet-capture engine shutdown.
        """
        self.stop_housekeeping(timeout)
        if self._housekeeping_thread is not None and self._housekeeping_thread.is_alive():
            logger.error("Cannot shutdown: housekeeping thread still running")
            raise RuntimeError("Cannot shutdown: housekeeping thread still running")
        self.clear()


    def finalize_flow(self, *args) -> Any:
        """Atomically detach and finalize a flow by its canonical key or 5-tuple, then dispatch its snapshot.

        Accepts either a single canonical_key tuple: ((src_ip, sport), (dst_ip, dport), proto)
        or 5 arguments: (src_ip, src_port, dst_ip, dst_port, protocol).

        Raises FlowNotFoundError if the flow is not found in the table.
        Features are extracted and enqueued after releasing the table lock.
        """
        if len(args) == 1:
            canonical_key = args[0]
        elif len(args) == 5:
            canonical_key = self._build_canonical_key(args[0], args[1], args[2], args[3], args[4])
        else:
            raise TypeError(f"finalize_flow() takes either 1 canonical_key or 5 endpoint arguments, got {len(args)}")

        with self._lock:
            flow = self._flows.pop(canonical_key, None)
            if flow is None:
                with self._metrics_lock:
                    self.total_snapshots_failed += 1
                raise FlowNotFoundError(canonical_key)
            detached = _DetachedFlowSource.from_flow(flow)
            self.total_flows_reaped += 1

        # Deliver snapshot after lock release
        snapshot = self._build_snapshot(detached)
        self._enqueue_snapshot(snapshot)
        return snapshot

    def _build_snapshot(self, detached: _DetachedFlowSource) -> Any:
        """Extract features and construct validated FlowSnapshot. Called outside lock."""
        from .feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor
        from .flow_snapshot import FlowSnapshot

        raw_features = FeatureExtractor.extract_flow_features(detached)
        feature_dict = {name: raw_features[name] for name in BENCHMARK_8_FEATURES}
        return FlowSnapshot.from_copy(feature_dict, flow_uuid=detached.flow_uuid)

    def _enqueue_snapshot(self, snapshot: Any) -> bool:
        """Enqueue a FlowSnapshot to configured queues (shadow and optional live) non-blockingly and record metrics.
        Returns the shadow queue enqueue result for backward compatibility.
        """
        # Shadow queue handling
        enqueued_shadow = False
        if self.inference_queue is not None:
            try:
                from .inference_queue import QueueClosedError
                enqueued_shadow = self.inference_queue.enqueue(snapshot)
                with self._metrics_lock:
                    if enqueued_shadow:
                        self.total_snapshots_dispatched += 1
                    else:
                        self.total_snapshots_dropped += 1
            except QueueClosedError:
                with self._metrics_lock:
                    self.total_snapshots_dropped += 1
                logger.warning("InferenceQueue is closed; snapshot dropped.")
                enqueued_shadow = False
            except Exception as e:
                with self._metrics_lock:
                    self.total_snapshots_failed += 1
                logger.error("Failed to enqueue snapshot to shadow queue: %s", e)
                enqueued_shadow = False

        # Live queue handling (optional)
        if self.live_queue is not None:
            try:
                from .inference_queue import QueueClosedError
                enqueued_live = self.live_queue.enqueue(snapshot)
                with self._metrics_lock:
                    if enqueued_live:
                        self.total_live_snapshots_dispatched += 1
                    else:
                        self.total_live_snapshots_dropped += 1
            except QueueClosedError:
                with self._metrics_lock:
                    self.total_live_snapshots_dropped += 1
                logger.warning("Live InferenceQueue is closed; snapshot dropped.")
            except Exception as e:
                with self._metrics_lock:
                    self.total_live_snapshots_failed += 1
                logger.error("Failed to enqueue snapshot to live queue: %s", e)

        return enqueued_shadow

    def _dispatch_detached_flow(self, detached: _DetachedFlowSource) -> bool:
        """Extract features, build FlowSnapshot, and enqueue to inference_queue. Called outside lock."""
        try:
            snapshot = self._build_snapshot(detached)
            return self._enqueue_snapshot(snapshot)
        except Exception as e:
            with self._metrics_lock:
                self.total_snapshots_failed += 1
            logger.error("Failed to build or dispatch snapshot: %s", e)
            return False

    def get_metrics(self) -> Dict[str, int]:
        """Return operational metrics for flow table and snapshot dispatch."""
        with self._lock:
            active_count = len(self._flows)
            created = self.total_flows_created
            reaped = self.total_flows_reaped
            evicted = self.total_flows_evicted
        with self._metrics_lock:
            dispatched = self.total_snapshots_dispatched
            dropped = self.total_snapshots_dropped
            failed = self.total_snapshots_failed
            live_dispatched = getattr(self, "total_live_snapshots_dispatched", 0)
            live_dropped = getattr(self, "total_live_snapshots_dropped", 0)
            live_failed = getattr(self, "total_live_snapshots_failed", 0)
        return {
            "active_flows": active_count,
            "total_flows_created": created,
            "total_flows_reaped": reaped,
            "total_flows_evicted": evicted,
            "snapshots_dispatched": dispatched,
            "snapshots_dropped": dropped,
            "snapshots_failed": failed,
            "live_snapshots_dispatched": live_dispatched,
            "live_snapshots_dropped": live_dropped,
            "live_snapshots_failed": live_failed,
        }

    def copy_for_snapshot(self, *args) -> Dict[str, Any]:
        """Return a detached dictionary containing the 8 benchmark features for inference snapshot.

        Accepts either a single canonical_key tuple: ((src_ip, sport), (dst_ip, dport), proto)
        or 5 arguments: (src_ip, src_port, dst_ip, dst_port, protocol).

        The method looks up the corresponding ``FlowRecord`` under the table lock to guarantee ownership.
        If the flow is missing (evicted, expired, or never existed) a ``FlowNotFoundError``
        is raised. Scalar source attributes are copied under lock, then the lock is released
        before invoking feature extraction.
        """
        if len(args) == 1:
            canonical_key = args[0]
        elif len(args) == 5:
            canonical_key = self._build_canonical_key(args[0], args[1], args[2], args[3], args[4])
        else:
            raise TypeError(f"copy_for_snapshot() takes either 1 canonical_key or 5 endpoint arguments, got {len(args)}")

        with self._lock:
            flow = self._flows.get(canonical_key)
            if flow is None:
                raise FlowNotFoundError(canonical_key)
            detached = _DetachedFlowSource.from_flow(flow)

        from .feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor

        raw_features = FeatureExtractor.extract_flow_features(detached)
        return {name: raw_features[name] for name in BENCHMARK_8_FEATURES}

    def finalize_all_flows(self) -> Dict[str, Any]:
        """Detach, snapshot, and dispatch all remaining flows.

        Returns a detailed report with counters for each phase of the operation.
        The method follows the strict design contract verified against the
        current source implementation.
        """
        # 1. Validate metric schema
        required_keys = {
            "active_flows",
            "total_flows_created",
            "total_flows_reaped",
            "total_flows_evicted",
            "snapshots_dispatched",
            "snapshots_dropped",
            "snapshots_failed",
            "live_snapshots_dispatched",
            "live_snapshots_dropped",
            "live_snapshots_failed",
        }
        metrics = self.get_metrics()
        if set(metrics.keys()) != required_keys:
            raise RuntimeError(
                f"Metric schema mismatch. Expected keys: {sorted(required_keys)}; got: {sorted(metrics.keys())}"
            )

        # Initialize report
        report: Dict[str, Any] = {
            "flows_detached": 0,
            "detachment_failures": 0,
            "snapshots_built": 0,
            "snapshot_construction_failures": 0,
            "restoration_failures": 0,
            "dispatch_method_exception": 0,
            "dispatch_accounting_error": 0,
            "dispatch": {
                "shadow": {"success": 0, "drop": 0, "failure": 0},
                "live": {"success": 0, "drop": 0, "failure": 0},
                "unconfigured": {"shadow": 0, "live": 0},
            },
        }

        # 2. Detach flows safely under lock
        detached_entries: List[Tuple[Any, Any, Any]] = []
        with self._lock:
            for canonical_key, flow in list(self._flows.items()):
                try:
                    detached = _DetachedFlowSource.from_flow(flow)
                    # Handle patched side‑effect returning a callable (e.g., original method)
                    if callable(detached):
                        detached = detached(flow)
                except Exception:
                    report["detachment_failures"] += 1
                    continue
                # Remove flow after successful detachment
                del self._flows[canonical_key]
                report["flows_detached"] += 1
                detached_entries.append((canonical_key, detached, flow))

        # 3. Process each detached flow
        for canonical_key, detached, original_flow in detached_entries:
            # Build snapshot
            try:
                snapshot = self._build_snapshot(detached)
                report["snapshots_built"] += 1
                # Unconfigured queue accounting
                if self.inference_queue is None:
                    report["dispatch"]["unconfigured"]["shadow"] += 1
                if self.live_queue is None:
                    report["dispatch"]["unconfigured"]["live"] += 1
            except Exception:
                report["snapshot_construction_failures"] += 1
                # Attempt to restore original flow (best effort)
                restored = False
                try:
                    with self._lock:
                        if canonical_key not in self._flows:
                            self._flows[canonical_key] = original_flow
                            restored = True
                except Exception:
                    pass
                if not restored:
                    report["restoration_failures"] += 1
                continue

            # Dispatch snapshot and capture metric deltas
            try:
                pre = self.get_metrics()
                self._enqueue_snapshot(snapshot)
                post = self.get_metrics()

                # Compute deltas for shadow and live queues
                def delta(dispatched_key, dropped_key, failed_key):
                    return (
                        post[dispatched_key] - pre[dispatched_key],
                        post[dropped_key] - pre[dropped_key],
                        post[failed_key] - pre[failed_key],
                    )

                sh_success, sh_drop, sh_fail = delta(
                    "snapshots_dispatched",
                    "snapshots_dropped",
                    "snapshots_failed",
                )
                lv_success, lv_drop, lv_fail = delta(
                    "live_snapshots_dispatched",
                    "live_snapshots_dropped",
                    "live_snapshots_failed",
                )

                report["dispatch"]["shadow"]["success"] += sh_success
                report["dispatch"]["shadow"]["drop"] += sh_drop
                report["dispatch"]["shadow"]["failure"] += sh_fail
                report["dispatch"]["live"]["success"] += lv_success
                report["dispatch"]["live"]["drop"] += lv_drop
                report["dispatch"]["live"]["failure"] += lv_fail

                # Enforce per‑queue one‑hot invariant when the queue is configured
                def one_hot(a, b, c):
                    return (a + b + c == 1) and a >= 0 and b >= 0 and c >= 0

                if self.inference_queue is not None and not one_hot(sh_success, sh_drop, sh_fail):
                    report["dispatch_accounting_error"] += 1
                if self.live_queue is not None and not one_hot(lv_success, lv_drop, lv_fail):
                    report["dispatch_accounting_error"] += 1
            except Exception:
                # Wrapper or unexpected exception after successful enqueue
                report["dispatch_method_exception"] += 1
                # Attempt best‑effort metric capture
                try:
                    post = self.get_metrics()
                    sh_success = post["snapshots_dispatched"] - pre["snapshots_dispatched"]
                    sh_drop = post["snapshots_dropped"] - pre["snapshots_dropped"]
                    sh_fail = post["snapshots_failed"] - pre["snapshots_failed"]
                    lv_success = post["live_snapshots_dispatched"] - pre["live_snapshots_dispatched"]
                    lv_drop = post["live_snapshots_dropped"] - pre["live_snapshots_dropped"]
                    lv_fail = post["live_snapshots_failed"] - pre["live_snapshots_failed"]
                    report["dispatch"]["shadow"]["success"] += sh_success
                    report["dispatch"]["shadow"]["drop"] += sh_drop
                    report["dispatch"]["shadow"]["failure"] += sh_fail
                    report["dispatch"]["live"]["success"] += lv_success
                    report["dispatch"]["live"]["drop"] += lv_drop
                    report["dispatch"]["live"]["failure"] += lv_fail
                except Exception:
                    pass

        return report
