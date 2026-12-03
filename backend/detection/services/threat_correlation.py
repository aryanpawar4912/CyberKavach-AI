"""
Threat Correlation Service for CyberKavach AI.

Provides evidence-backed temporal correlation for high-false-positive attack
classes (specifically BruteForce) to distinguish dense multi-connection attack
campaigns from isolated single-flow protocol probes.

Architecture:
- Operates on validated, persisted DetectionRecord / flow events.
- Uses strict chronological evaluation with sliding time windows.
- Prevents look-ahead, future-event leakage, and duplicate flow counting.
- Maintains correlation evidence and determinism for auditability.
- Features configurable operational modes: DISABLED, SIMULATION (default), ACTIVE.
- Preserves all original ML classifications and probability scores.
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)

# Rule Configuration Constants
DEFAULT_RULE_VERSION = "v1.0-5in60s"
DEFAULT_WINDOW_SECONDS = 60.0
DEFAULT_MIN_FLOW_COUNT = 5
DEFAULT_CORRELATED_CLASSES = {"BruteForce"}
DEFAULT_KEY_FIELDS = ("source_ip", "destination_ip", "destination_port")


@dataclass(frozen=True)
class CorrelationEvidence:
    """Immutable evidence artifact capturing a correlation policy evaluation."""
    decision: str                      # 'ESCALATED', 'SUPPRESSED', 'ISOLATED', 'SKIPPED'
    rule_version: str                  # e.g., 'v1.0-5in60s'
    flow_count: int                    # Distinct suspicious flows observed in window
    window_seconds: float              # Rolling window duration (seconds)
    correlation_key: str               # e.g., '10.0.1.20:10.0.3.12:443' or 'UNKNOWN_SOURCE'
    related_detection_ids: List[int]   # Persisted IDs of correlated events in window
    source_ip: Optional[str]           # Source IP (when available)
    destination_ip: Optional[str]      # Destination IP (when available)
    destination_port: Optional[int]    # Destination port
    reason: str                        # Human-readable justification
    mode: str                          # 'simulation', 'active', 'disabled'
    evaluated_at: datetime             # Wall-clock timestamp of evaluation
    original_prediction: str           # Raw ML prediction (e.g. 'BruteForce')
    confidence: Optional[float]        # Model probability/confidence
    evidence_source: str = "unverified_telemetry"  # 'verified_observation', 'provisional_simulation', 'unverified_telemetry'
    provenance_status: str = "unverified"          # 'verified', 'provisional', 'unverified'
    protocol: Optional[str] = None                 # 'TCP', 'UDP', or None
    sensor_id: Optional[str] = None                # Identifier of reporting network sensor/probe
    tenant_id: Optional[str] = None                # Multi-tenant network domain identifier
    persistence_status: str = "in_memory"          # 'in_memory', 'persisted_in_database'

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "rule_version": self.rule_version,
            "flow_count": self.flow_count,
            "window_seconds": self.window_seconds,
            "correlation_key": self.correlation_key,
            "related_detection_ids": list(self.related_detection_ids),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "reason": self.reason,
            "mode": self.mode,
            "evaluated_at": self.evaluated_at.isoformat(),
            "original_prediction": self.original_prediction,
            "confidence": self.confidence,
            "evidence_source": self.evidence_source,
            "provenance_status": self.provenance_status,
            "sensor_id": self.sensor_id,
            "tenant_id": self.tenant_id,
            "persistence_status": self.persistence_status,
        }


@dataclass
class _BufferedEvent:
    detection_id: Optional[int]
    timestamp: datetime
    flow_identifier: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    destination_port: Optional[int]
    prediction: str
    confidence: Optional[float]


class ThreatCorrelationEngine:
    """Thread-safe stateful temporal correlation engine."""

    def __init__(
        self,
        mode: Optional[str] = None,
        rule_version: str = DEFAULT_RULE_VERSION,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        min_flow_count: int = DEFAULT_MIN_FLOW_COUNT,
        target_classes: Optional[Set[str]] = None,
        key_fields: Tuple[str, ...] = DEFAULT_KEY_FIELDS,
    ):
        configured_mode = getattr(settings, "TEMPORAL_CORRELATION_MODE", "simulation")
        self.mode = mode.lower() if mode else configured_mode.lower()
        self.rule_version = str(rule_version)
        self.window_seconds = float(window_seconds)
        self.min_flow_count = int(min_flow_count)
        self.target_classes = set(target_classes or DEFAULT_CORRELATED_CLASSES)
        self.key_fields = tuple(key_fields)

        self._lock = threading.Lock()
        # Storage: correlation_key -> list of _BufferedEvent
        self._buffers: Dict[str, List[_BufferedEvent]] = {}
        # Seen flow identifiers to avoid duplicate counting: key -> set of flow_identifiers
        self._seen_flows: Dict[str, Set[str]] = {}

    def _normalize_timestamp(self, ts: Any) -> datetime:
        if ts is None:
            return timezone.now()
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, tz=dt_timezone.utc)
        if isinstance(ts, datetime):
            if timezone.is_naive(ts):
                return timezone.make_aware(ts, dt_timezone.utc)
            return ts
        if isinstance(ts, str):
            from django.utils.dateparse import parse_datetime
            parsed = parse_datetime(ts)
            if parsed:
                return parsed if timezone.is_aware(parsed) else timezone.make_aware(parsed, dt_timezone.utc)
        return timezone.now()

    MAX_BUFFER_PER_KEY = 500
    MAX_TRACKED_KEYS = 5000

    def build_correlation_key(
        self,
        source_ip: Optional[str],
        destination_ip: Optional[str],
        destination_port: Optional[int],
        protocol: Optional[str] = None,
        sensor_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        allow_cross_sensor: bool = False,
    ) -> str:
        """Derive a canonical correlation key binding source, target and service, scoped optionally by tenant, sensor, and protocol."""
        multi_tenant = getattr(settings, "MULTI_TENANT_MODE", False)
        if multi_tenant and not tenant_id:
            return "ISOLATED_MISSING_TENANT"

        src = str(source_ip).strip() if source_ip else "UNKNOWN_SRC"
        dst = str(destination_ip).strip() if destination_ip else "ANY_DST"
        port = str(destination_port) if destination_port is not None else "ANY_PORT"
        proto = str(protocol).upper().strip() if protocol else "ANY_PROTO"

        prefix = ""
        if tenant_id or sensor_id or protocol:
            t_part = str(tenant_id).strip() if tenant_id else getattr(settings, "DEFAULT_TENANT_ID", "tenant-default")
            s_part = "all-sensors" if allow_cross_sensor else (str(sensor_id).strip() if sensor_id else getattr(settings, "DEFAULT_SENSOR_ID", "sensor-primary-lan"))
            prefix = f"{t_part}:{s_part}:{proto}:"
        return f"{prefix}{src}:{dst}:{port}"

    def reset(self) -> None:
        """Reset internal buffers (used for deterministic testing and simulation)."""
        with self._lock:
            self._buffers.clear()
            self._seen_flows.clear()

    def evaluate_event(
        self,
        detection_id: Optional[int],
        prediction: str,
        confidence: Optional[float] = None,
        timestamp: Optional[Any] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        destination_port: Optional[int] = None,
        flow_uuid: Optional[str] = None,
        protocol: Optional[str] = None,
        evidence_source: Optional[str] = None,
        provenance_status: Optional[str] = None,
        sensor_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        allow_cross_sensor: bool = False,
        persist: bool = True,
    ) -> CorrelationEvidence:
        """Evaluate a single flow detection event in strict chronological sequence.
        
        Guarantees:
        - No future event leakage: only past events in buffer are evaluated.
        - Deduplication: identical flow_uuid / detection_id is not double-counted.
        - Missing identity safety: events lacking source IP cannot form IP cluster alerts.
        - Multi-tenant isolation: missing tenant identity fails closed when multi-tenancy is active.
        """
        eval_time = self._normalize_timestamp(timestamp)
        pred_norm = str(prediction or "").strip()

        if evidence_source:
            eff_source = str(evidence_source)
        elif not source_ip or str(source_ip).strip() in ("", "None", "unknown"):
            eff_source = "unverified_telemetry"
        else:
            eff_source = "verified_observation"

        eff_provenance = str(provenance_status) if provenance_status else ("verified" if eff_source == "verified_observation" else "unverified")

        # Multi-tenant fail-closed check
        multi_tenant = getattr(settings, "MULTI_TENANT_MODE", False)
        if multi_tenant and not tenant_id:
            return CorrelationEvidence(
                decision="ISOLATED",
                rule_version=self.rule_version,
                flow_count=1,
                window_seconds=self.window_seconds,
                correlation_key="ISOLATED_MISSING_TENANT",
                related_detection_ids=[detection_id] if detection_id else [],
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                reason="Multi-tenant isolation policy: missing tenant identity fails closed to prevent accidental cross-tenant correlation.",
                mode=self.mode,
                evaluated_at=eval_time,
                original_prediction=pred_norm,
                confidence=confidence,
                evidence_source=eff_source,
                provenance_status=eff_provenance,
                sensor_id=sensor_id,
                tenant_id=tenant_id,
                persistence_status="in_memory",
            )

        # Check if correlation is disabled
        if self.mode == "disabled":
            return CorrelationEvidence(
                decision="SKIPPED",
                rule_version=self.rule_version,
                flow_count=1,
                window_seconds=self.window_seconds,
                correlation_key="DISABLED",
                related_detection_ids=[detection_id] if detection_id else [],
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                reason="Temporal correlation engine is globally disabled in configuration.",
                mode=self.mode,
                evaluated_at=eval_time,
                original_prediction=pred_norm,
                confidence=confidence,
                evidence_source=eff_source,
                provenance_status=eff_provenance,
                sensor_id=sensor_id,
                tenant_id=tenant_id,
                persistence_status="in_memory",
            )

        # Check if prediction is within correlation target classes
        if pred_norm not in self.target_classes:
            return CorrelationEvidence(
                decision="SKIPPED",
                rule_version=self.rule_version,
                flow_count=1,
                window_seconds=self.window_seconds,
                correlation_key="NON_TARGET_CLASS",
                related_detection_ids=[detection_id] if detection_id else [],
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                reason=f"Class '{pred_norm}' is not governed by temporal correlation policies.",
                mode=self.mode,
                evaluated_at=eval_time,
                original_prediction=pred_norm,
                confidence=confidence,
                evidence_source=eff_source,
                provenance_status=eff_provenance,
                sensor_id=sensor_id,
                tenant_id=tenant_id,
                persistence_status="in_memory",
            )

        # Safe handling of missing source IP
        if not source_ip or str(source_ip).strip() in ("", "None", "unknown"):
            return CorrelationEvidence(
                decision="ISOLATED",
                rule_version=self.rule_version,
                flow_count=1,
                window_seconds=self.window_seconds,
                correlation_key="MISSING_SOURCE_IP",
                related_detection_ids=[detection_id] if detection_id else [],
                source_ip=None,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                reason="Event lacks verifiable source IP; temporal multi-connection correlation cannot be established.",
                mode=self.mode,
                evaluated_at=eval_time,
                original_prediction=pred_norm,
                confidence=confidence,
                evidence_source="unverified_telemetry",
                provenance_status="unverified",
                sensor_id=sensor_id,
                tenant_id=tenant_id,
                persistence_status="in_memory",
            )

        key = self.build_correlation_key(
            source_ip=source_ip,
            destination_ip=destination_ip,
            destination_port=destination_port,
            protocol=protocol,
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            allow_cross_sensor=allow_cross_sensor,
        )
        flow_id = str(flow_uuid or detection_id or f"{key}_{eval_time.timestamp()}")

        with self._lock:
            # Memory bounded keys check
            if key not in self._buffers:
                if len(self._buffers) >= self.MAX_TRACKED_KEYS:
                    # Evict an empty or oldest key
                    oldest_k = next(iter(self._buffers))
                    del self._buffers[oldest_k]
                    self._seen_flows.pop(oldest_k, None)
                self._buffers[key] = []
                self._seen_flows[key] = set()

            buffer = self._buffers[key]
            seen_set = self._seen_flows[key]

            # 1. Deduplication check: ignore already recorded flow ID
            is_duplicate = flow_id in seen_set
            if not is_duplicate:
                buffered_evt = _BufferedEvent(
                    detection_id=detection_id,
                    timestamp=eval_time,
                    flow_identifier=flow_id,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                    prediction=pred_norm,
                    confidence=confidence,
                )
                buffer.append(buffered_evt)
                buffer.sort(key=lambda e: e.timestamp)
                seen_set.add(flow_id)

            # 2. Evict events outside rolling window relative to maximum observed watermark
            watermark = max(e.timestamp.timestamp() for e in buffer)
            cutoff_time = watermark - self.window_seconds
            valid_events = [e for e in buffer if e.timestamp.timestamp() >= cutoff_time and e.timestamp.timestamp() <= watermark]

            # Enforce max buffer size per key
            if len(valid_events) > self.MAX_BUFFER_PER_KEY:
                valid_events = valid_events[-self.MAX_BUFFER_PER_KEY:]
            
            # Update buffer and seen set to purged window
            self._buffers[key] = valid_events
            self._seen_flows[key] = {e.flow_identifier for e in valid_events}

            distinct_count = len(valid_events)
            related_ids = [e.detection_id for e in valid_events if e.detection_id is not None]

            # 3. Decision Logic
            if distinct_count >= self.min_flow_count:
                decision = "ESCALATED"
                reason = (
                    f"Correlated {distinct_count} distinct suspicious flows targeting "
                    f"{destination_ip or 'target'}:{destination_port or 'any'} within "
                    f"{self.window_seconds:.1f}s window (threshold: {self.min_flow_count})."
                )
            else:
                decision = "SUPPRESSED"
                reason = (
                    f"Single or low-volume event: {distinct_count}/{self.min_flow_count} "
                    f"flows observed within {self.window_seconds:.1f}s window."
                )

            # 4. Optional Persistence to CorrelationEvidenceRecord
            persisted_status = "in_memory"
            if persist and detection_id:
                try:
                    from detection.models import CorrelationEvidenceRecord, DetectionRecord
                    rec_obj = DetectionRecord.objects.filter(id=detection_id).first()
                    if rec_obj:
                        CorrelationEvidenceRecord.objects.update_or_create(
                            detection_record=rec_obj,
                            defaults={
                                'decision': decision,
                                'rule_version': self.rule_version,
                                'rule_window_seconds': self.window_seconds,
                                'rule_min_flow_count': self.min_flow_count,
                                'flow_count': distinct_count,
                                'correlation_key': key,
                                'source_ip': source_ip,
                                'destination_ip': destination_ip,
                                'destination_port': destination_port,
                                'protocol': protocol,
                                'sensor_id': sensor_id,
                                'tenant_id': tenant_id,
                                'original_prediction': pred_norm,
                                'confidence': confidence,
                                'evidence_source': eff_source,
                                'provenance_status': eff_provenance,
                                'reason': reason,
                                'mode': self.mode,
                                'related_detection_ids': related_ids,
                                'evaluated_at': eval_time,
                            }
                        )
                        persisted_status = "persisted_in_database"
                except Exception as persist_err:
                    logger.debug("Correlation evidence persistence skipped: %s", persist_err)

            return CorrelationEvidence(
                decision=decision,
                rule_version=self.rule_version,
                flow_count=distinct_count,
                window_seconds=self.window_seconds,
                correlation_key=key,
                related_detection_ids=related_ids,
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                reason=reason,
                mode=self.mode,
                evaluated_at=eval_time,
                original_prediction=pred_norm,
                confidence=confidence,
                evidence_source=eff_source,
                provenance_status=eff_provenance,
                sensor_id=sensor_id,
                tenant_id=tenant_id,
                persistence_status=persisted_status,
            )

    def replay_stream(self, events: List[Dict[str, Any]]) -> List[CorrelationEvidence]:
        """Chronologically replay a stream of detection events deterministically."""
        # Ensure input events are ordered strictly by timestamp
        sorted_events = sorted(events, key=lambda e: self._normalize_timestamp(e.get("timestamp")))
        self.reset()
        results = []
        for evt in sorted_events:
            ev = self.evaluate_event(
                detection_id=evt.get("id"),
                prediction=evt.get("prediction", ""),
                confidence=evt.get("confidence"),
                timestamp=evt.get("timestamp"),
                source_ip=evt.get("source_ip"),
                destination_ip=evt.get("destination_ip"),
                destination_port=evt.get("destination_port"),
                flow_uuid=evt.get("flow_uuid"),
            )
            results.append(ev)
        return results


# Module-level default singleton for easy injection
correlation_engine = ThreatCorrelationEngine()
