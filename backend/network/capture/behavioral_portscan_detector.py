"""
Behavioral TCP SYN PortScan Detector for CyberKavach AI.

Detects Nmap-style TCP SYN port scans by correlating multiple initial SYN
packets (SYN set, ACK unset, RST unset) from one source IP to one destination IP
across distinct destination TCP ports within a sliding monotonic time window.

Design Guarantees:
- Operates independently of the pinned Random Forest v2 single-flow classifier.
- Never retains Scapy packet objects or packet payloads.
- Thread-safe sliding window with monotonic clock (injectable for tests).
- Bounded memory for tracked (source_ip, destination_ip) pairs and ports.
- Per-pair alert deduplication during a continuing scan, with automatic
  recovery once the window expires below threshold.
- Non-blocking: emits immutable BehavioralPortScanEvent objects into an
  in-memory deque for asynchronous persistence off the capture thread.
"""

from __future__ import annotations

import collections
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_PORTSCAN_WINDOW_SECONDS = 10.0
DEFAULT_PORTSCAN_PORT_THRESHOLD = 8
DEFAULT_PORTSCAN_MAX_TRACKED_PAIRS = 4096
DEFAULT_PORTSCAN_MAX_PORTS_PER_PAIR = 64
PORTSCAN_PROVENANCE = "behavioral_portscan_heuristic"
PORTSCAN_CATEGORY = "PortScan"


@dataclass(frozen=True, slots=True)
class BehavioralPortScanEvent:
    """Immutable behavioral PortScan detection event (non-ML heuristic)."""

    event_uuid: uuid.UUID
    source_ip: str
    destination_ip: str
    distinct_port_count: int
    destination_ports: Tuple[int, ...]
    window_seconds: float
    threshold: int
    detected_at: datetime
    provenance: str = PORTSCAN_PROVENANCE
    category: str = PORTSCAN_CATEGORY


@dataclass
class _PairState:
    ports: Dict[int, float]
    last_seen: float
    alert_active: bool = False


class BehavioralPortScanDetector:
    """Thread-safe sliding-window detector for TCP SYN multi-port scans."""

    def __init__(
        self,
        window_seconds: float = DEFAULT_PORTSCAN_WINDOW_SECONDS,
        threshold: int = DEFAULT_PORTSCAN_PORT_THRESHOLD,
        max_tracked_pairs: int = DEFAULT_PORTSCAN_MAX_TRACKED_PAIRS,
        max_ports_per_pair: int = DEFAULT_PORTSCAN_MAX_PORTS_PER_PAIR,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if threshold <= 0:
            raise ValueError("threshold must be positive.")
        if max_tracked_pairs <= 0 or max_ports_per_pair <= 0:
            raise ValueError("max_tracked_pairs and max_ports_per_pair must be positive.")

        self.window_seconds = float(window_seconds)
        self.threshold = int(threshold)
        self.max_tracked_pairs = int(max_tracked_pairs)
        self.max_ports_per_pair = int(max_ports_per_pair)
        self._clock = clock

        self._lock = threading.Lock()
        self._pairs: "collections.OrderedDict[Tuple[str, str], _PairState]" = collections.OrderedDict()
        self._pending_events: collections.deque[BehavioralPortScanEvent] = collections.deque(maxlen=256)

        # Operational counters
        self._packets_inspected = 0
        self._syn_probes_observed = 0
        self._alerts_emitted = 0

    @staticmethod
    def _extract_syn_probe(packet: Any) -> Optional[Tuple[str, str, int, int]]:
        """
        Extract (src_ip, dst_ip, sport, dport) ONLY if packet is an initial TCP SYN
        probe (SYN set, ACK unset, RST unset). Never retains the packet object.
        """
        try:
            if not packet.haslayer("TCP"):
                return None
            if packet.haslayer("IP"):
                ip_layer = packet["IP"]
            elif packet.haslayer("IPv6"):
                ip_layer = packet["IPv6"]
            else:
                return None

            src_ip = str(getattr(ip_layer, "src", "") or "").strip()
            dst_ip = str(getattr(ip_layer, "dst", "") or "").strip()
            if not src_ip or not dst_ip:
                return None

            tcp = packet["TCP"]
            raw_flags = getattr(tcp, "flags", 0)
            try:
                flags_int = int(raw_flags)
                syn_set = (flags_int & 0x02) != 0
                ack_set = (flags_int & 0x10) != 0
                rst_set = (flags_int & 0x04) != 0
            except (TypeError, ValueError):
                flags_str = str(raw_flags)
                syn_set = "S" in flags_str
                ack_set = "A" in flags_str
                rst_set = "R" in flags_str

            if not syn_set or ack_set or rst_set:
                return None

            sport = int(getattr(tcp, "sport", -1))
            dport = int(getattr(tcp, "dport", -1))
            if not (0 <= sport <= 65535 and 1 <= dport <= 65535):
                return None

            return (src_ip, dst_ip, sport, dport)
        except Exception:
            return None

    def _prune_inactive_pairs_unlocked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = [
            key for key, st in self._pairs.items()
            if st.last_seen < cutoff
        ]
        for key in stale_keys:
            del self._pairs[key]

    def observe_packet(self, packet: Any) -> Optional[BehavioralPortScanEvent]:
        """Inspect a Scapy packet; if it is an initial TCP SYN probe, track it."""
        with self._lock:
            self._packets_inspected += 1
        extracted = self._extract_syn_probe(packet)
        if extracted is None:
            return None
        src_ip, dst_ip, sport, dport = extracted
        return self.observe_syn_probe(src_ip, dst_ip, sport, dport)

    def observe_syn_probe(
        self,
        source_ip: str,
        destination_ip: str,
        source_port: int,
        destination_port: int,
    ) -> Optional[BehavioralPortScanEvent]:
        """Record an initial TCP SYN probe and emit an event when threshold is reached."""
        if not source_ip or not destination_ip:
            return None
        if not (0 <= int(source_port) <= 65535 and 1 <= int(destination_port) <= 65535):
            return None

        now = float(self._clock())
        cutoff = now - self.window_seconds
        key = (str(source_ip), str(destination_ip))
        dport = int(destination_port)

        with self._lock:
            self._syn_probes_observed += 1

            # Periodic cleanup when approaching capacity
            if len(self._pairs) >= self.max_tracked_pairs:
                self._prune_inactive_pairs_unlocked(now)
                while len(self._pairs) >= self.max_tracked_pairs:
                    self._pairs.popitem(last=False)

            state = self._pairs.get(key)
            if state is None:
                state = _PairState(ports={}, last_seen=now, alert_active=False)
                self._pairs[key] = state
            else:
                self._pairs.move_to_end(key)

            # Evict expired ports for this (source_ip, destination_ip) pair
            expired_ports = [p for p, ts in state.ports.items() if ts < cutoff]
            for p in expired_ports:
                del state.ports[p]

            # If window expired below threshold, allow future independent scans to alert
            if state.alert_active and len(state.ports) < self.threshold:
                state.alert_active = False

            # Bound per-pair ports stored
            if dport not in state.ports and len(state.ports) >= self.max_ports_per_pair:
                oldest_port = min(state.ports.items(), key=lambda kv: kv[1])[0]
                del state.ports[oldest_port]

            state.ports[dport] = now
            state.last_seen = now

            if len(state.ports) >= self.threshold and not state.alert_active:
                state.alert_active = True
                self._alerts_emitted += 1
                sorted_ports = tuple(sorted(state.ports.keys())[:self.max_ports_per_pair])
                event = BehavioralPortScanEvent(
                    event_uuid=uuid.uuid4(),
                    source_ip=key[0],
                    destination_ip=key[1],
                    distinct_port_count=len(state.ports),
                    destination_ports=sorted_ports,
                    window_seconds=self.window_seconds,
                    threshold=self.threshold,
                    detected_at=datetime.now(dt_timezone.utc),
                )
                self._pending_events.append(event)
                return event

            return None

    def drain_pending_events(self) -> List[BehavioralPortScanEvent]:
        """Drain and return all pending behavioral PortScan events for persistence."""
        with self._lock:
            events = list(self._pending_events)
            self._pending_events.clear()
            return events

    def get_metrics(self) -> Dict[str, int]:
        with self._lock:
            return {
                "packets_inspected": self._packets_inspected,
                "syn_probes_observed": self._syn_probes_observed,
                "alerts_emitted": self._alerts_emitted,
                "active_pairs": len(self._pairs),
                "pending_events": len(self._pending_events),
            }

    def reset(self) -> None:
        """Release all tracked pairs and pending events on session shutdown."""
        with self._lock:
            self._pairs.clear()
            self._pending_events.clear()
