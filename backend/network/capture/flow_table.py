"""
Bidirectional Network Flow Table for CyberKavach AI.

Aggregates individual packets into bidirectional network flows identified by a
canonical 5-tuple: (min(endpoint1, endpoint2), max(endpoint1, endpoint2), protocol).

Tracks packet counts, byte totals, inter-arrival times, TCP window sizes,
and TCP control flags needed for extracting benchmark CICIDS2017 features.
Zero packet payload is retained; all raw payload layers are dropped.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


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
    init_win_bytes_fwd: int = 0
    has_init_win_fwd: bool = False
    syn_flags: int = 0
    fin_flags: int = 0
    rst_flags: int = 0
    is_terminated: bool = False
    direction_status: str = "unknown"

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def duration_seconds(self) -> float:
        if self.total_packets <= 1 or self.last_seen <= self.first_seen:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)




    # New field to express confidence in flow direction
    direction_status: str = "unknown"  # "known" or "unknown"

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def duration_seconds(self) -> float:
        if self.total_packets <= 1 or self.last_seen <= self.first_seen:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)






    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def duration_seconds(self) -> float:
        if self.total_packets <= 1 or self.last_seen <= self.first_seen:
            return 0.0
        return max(0.0, self.last_seen - self.first_seen)


class FlowTable:
    """
    Thread-safe bidirectional flow table with timeout-based expiration
    and bounded memory management.
    """

    DEFAULT_IDLE_TIMEOUT = 5.0       # Flow considered inactive after 5s idle
    DEFAULT_ACTIVE_TIMEOUT = 120.0   # Flow expired after 120s total duration
    DEFAULT_FIN_TIMEOUT = 1.0        # Grace period after TCP FIN/RST before reaping
    DEFAULT_MAX_FLOWS = 10000        # Maximum concurrent flows in memory

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        active_timeout: float = DEFAULT_ACTIVE_TIMEOUT,
        fin_timeout: float = DEFAULT_FIN_TIMEOUT,
        max_flows: int = DEFAULT_MAX_FLOWS,
    ):
        self.idle_timeout = float(idle_timeout)
        self.active_timeout = float(active_timeout)
        self.fin_timeout = float(fin_timeout)
        self.max_flows = int(max_flows)

        self._flows: Dict[Tuple[Tuple[str, int], Tuple[str, int], int], FlowRecord] = {}
        self._lock = threading.Lock()
        self.total_flows_created = 0
        self.total_flows_reaped = 0
        self.total_flows_evicted = 0

    @staticmethod
    def _extract_packet_metadata(packet: Any) -> Optional[Dict[str, Any]]:
        """
        Extract IP/IPv6, transport layer (TCP/UDP/ICMP), ports, lengths, and flags.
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

        # Determine transport layer
        # Handle full transport headers when available; otherwise fall back to IP protocol info.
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
            # Use IP protocol number and include fragment identifier to keep distinct flows.
            protocol = getattr(ip_layer, 'proto', getattr(ip_layer, 'nh', 0))
            protocol_name = f'PROTO_{protocol}'
            # IPv4 fragments have an 'id' field; IPv6 fragments use the Fragment header's 'id'.
            if packet.haslayer('IPv6ExtHdrFragment'):
                frag = packet['IPv6ExtHdrFragment']
                frag_id = getattr(frag, 'id', 0)
            else:
                frag_id = getattr(ip_layer, 'id', 0)
            # Encode fragment identifier in the source‑port slot (ports are otherwise unknown).
            src_port = int(frag_id)
            dst_port = 0
            window = 0
            is_syn = is_ack = is_fin = is_rst = False

        meta = {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'pkt_len': pkt_len,
            'protocol': protocol,
            'protocol_name': protocol_name,
            'pkt_time': float(packet.time),
            'window': window,
            'is_syn': is_syn,
            'is_ack': is_ack,
            'is_fin': is_fin,
            'is_rst': is_rst,
        }
        return meta
        """
        Extract IP/IPv6, transport layer (TCP/UDP/ICMP), ports, lengths, and flags.
        Drops any raw payload layer from memory.
        """
        # Determine network layer
        if packet.haslayer('IP'):
            ip_layer = packet['IP']
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            # Use ip_layer.len if available, fallback to wire length
            pkt_len = getattr(ip_layer, 'len', None)
            if pkt_len is None or pkt_len <= 0:
                pkt_len = len(ip_layer)
        elif packet.haslayer('IPv6'):
            ip_layer = packet['IPv6']
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            pkt_len = len(ip_layer)
        else:
            # Non-IP packets (ARP, etc.) are excluded from flow monitoring
            return None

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
            is_fin = 'F' in flags_str
            is_rst = 'R' in flags_str
        elif packet.haslayer('UDP'):
            udp_layer = packet['UDP']
            protocol = 17
            protocol_name = 'UDP'
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            window = 0
            is_syn = False
            is_fin = False
            is_rst = False
        elif packet.haslayer('ICMP') or packet.haslayer('ICMPv6EchoRequest') or packet.haslayer('ICMPv6EchoReply'):
            protocol = 1 if packet.haslayer('ICMP') else 58
            protocol_name = 'ICMP'
            src_port = 0
            dst_port = 0
            window = 0
            is_syn = False
            is_fin = False
            is_rst = False
        else:
            # Unsupported transport layer (e.g. IGMP, OSPF, etc.)
            protocol = getattr(ip_layer, 'proto', 0)
            protocol_name = f'PROTO_{protocol}'
            src_port = 0
            dst_port = 0
            window = 0
            is_syn = False
            is_fin = False
            is_rst = False

        pkt_time = float(getattr(packet, 'time', time.time()))

        return {
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'protocol_name': protocol_name,
            'pkt_len': int(pkt_len),
            'pkt_time': pkt_time,
            'window': window,
            'is_syn': is_syn,
            'is_fin': is_fin,
            'is_rst': is_rst,
        }
        # NOTE: ip_layer, tcp_layer etc. are local variables only.
        # No reference to any Scapy layer object is returned or stored.

    @staticmethod
    def _build_canonical_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int):
        endpoint1 = (src_ip, src_port)
        endpoint2 = (dst_ip, dst_port)
        return (min(endpoint1, endpoint2), max(endpoint1, endpoint2), protocol)

    def add_packet(self, packet: Any) -> Optional[FlowRecord]:
        """
        Process a captured packet, aggregate into bidirectional flow, and update flow metrics.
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

        with self._lock:
            flow = self._flows.get(canonical_key)
            if flow is None:
                # Enforce bounded memory: evict oldest if at capacity
                if len(self._flows) >= self.max_flows:
                    self._evict_oldest_flow_unlocked()

                # First packet establishes the forward direction (initiator -> responder)
                flow_id = (
                    f"{meta['protocol_name']}_{meta['src_ip']}:{meta['src_port']}_"
                    f"{meta['dst_ip']}:{meta['dst_port']}"
                )
                # Determine direction status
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
                return flow

            # Existing flow: determine direction
            is_forward = (
                meta['src_ip'] == flow.initiator_ip and
                meta['src_port'] == flow.initiator_port
            )

            if is_forward:
                flow.fwd_packets += 1
                flow.fwd_bytes += meta['pkt_len']
                if not flow.has_init_win_fwd and meta['protocol'] == 6:
                    flow.init_win_bytes_fwd = meta['window']
                    flow.has_init_win_fwd = True
            else:
                flow.bwd_packets += 1
                flow.bwd_bytes += meta['pkt_len']

            # Update common flow attributes
            # Use max(last_seen, pkt_time) to guard against retrograde Scapy timestamps.
            # Retrograde timestamps can occur on high-load interfaces where Scapy's
            # timestamping clock has lower precision than packet arrival rate.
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

            return flow

    def _evict_oldest_flow_unlocked(self):
        """Evicts the least recently seen flow when memory capacity is reached."""
        if not self._flows:
            return
        oldest_key = min(self._flows.keys(), key=lambda k: self._flows[k].last_seen)
        del self._flows[oldest_key]
        self.total_flows_evicted += 1
        logger.warning(
            "FlowTable capacity limit (%d) reached. Evicted oldest flow: %s",
            self.max_flows, oldest_key
        )

    def reap_expired_flows(self, current_time: Optional[float] = None) -> List[FlowRecord]:
        """
        Thread-safely scans and removes expired or terminated flows.
        Returns a list of reaped FlowRecords.
        """
        now = float(current_time if current_time is not None else time.time())
        expired: List[FlowRecord] = []

        with self._lock:
            keys_to_remove = []
            for key, flow in self._flows.items():
                is_idle_expired = (now - flow.last_seen) >= self.idle_timeout
                is_active_expired = (now - flow.first_seen) >= self.active_timeout
                is_term_expired = flow.is_terminated and ((now - flow.last_seen) >= self.fin_timeout)

                if is_idle_expired or is_active_expired or is_term_expired:
                    keys_to_remove.append(key)
                    expired.append(flow)

            for key in keys_to_remove:
                del self._flows[key]

            self.total_flows_reaped += len(expired)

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

    def clear(self):
        """Clear all active flows."""
        with self._lock:
            self._flows.clear()
