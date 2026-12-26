"""Authenticated HTTPS ingestion API for remote local-LAN Npcap sensors.

Allows a separate sensor process running `manage.py run_live_detection` on a
local host to push CaptureSession telemetry, validated non-benign LiveDetection
records, and BehavioralPortScanAlert records to the cloud-hosted Django API
without exposing database credentials or transmitting raw packet payloads.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import math
import re
import uuid
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Optional, Tuple

from django.conf import settings
from django.db import DatabaseError, transaction
from django.db.models import F
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import status, views
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from detection.models import LiveDetection, PredictedClass
from machine_learning.inference_service import PINNED_MODEL_SHA256
from network.models import (
    BehavioralPortScanAlert,
    CaptureInferenceMode,
    CaptureLifecycleState,
    CaptureSession,
    CaptureSource,
    SensorRateLimitBucket,
)

logger = logging.getLogger(__name__)

MAX_BATCH_EVENTS = 100
MAX_PORTS_PER_ALERT = 50
FORBIDDEN_PAYLOAD_KEYS = frozenset({"raw_payload", "payload", "packet_bytes", "raw_bytes", "pcap_bytes"})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_RATE_LIMIT_WINDOW_SECONDS = 60
_RATE_LIMIT_RETENTION_MINUTES = 5


def _load_configured_sensor_tokens() -> Tuple[Dict[str, str], str]:
    """Return ({sensor_id: token}, single_fallback_token) from Django settings."""
    mapping: Dict[str, str] = {}
    raw_map = str(getattr(settings, "SENSOR_INGEST_TOKENS", "") or "").strip()
    if raw_map:
        for entry in raw_map.split(","):
            entry = entry.strip()
            if not entry or ":" not in entry:
                continue
            sid, tok = entry.split(":", 1)
            sid, tok = sid.strip(), tok.strip()
            if sid and tok:
                mapping[sid] = tok
    single = str(getattr(settings, "SENSOR_INGEST_TOKEN", "") or "").strip()
    return mapping, single


def _authenticate_sensor(request, sensor_id: str) -> Tuple[bool, int, str]:
    """Constant-time validation of per-sensor Bearer credentials."""
    mapping, single = _load_configured_sensor_tokens()
    if not mapping and not single:
        return False, status.HTTP_503_SERVICE_UNAVAILABLE, "Sensor ingestion is not configured on this server."

    auth_header = request.META.get("HTTP_AUTHORIZATION", "")
    if not auth_header.startswith("Bearer "):
        return False, status.HTTP_401_UNAUTHORIZED, "Missing Bearer sensor token."
    provided = auth_header[7:].strip()
    if not provided:
        return False, status.HTTP_401_UNAUTHORIZED, "Empty Bearer sensor token."

    if mapping:
        expected = mapping.get(sensor_id)
        if not expected or not hmac.compare_digest(provided, expected):
            return False, status.HTTP_401_UNAUTHORIZED, "Invalid sensor credentials."
        return True, status.HTTP_200_OK, ""

    if not hmac.compare_digest(provided, single):
        return False, status.HTTP_401_UNAUTHORIZED, "Invalid sensor credentials."
    return True, status.HTTP_200_OK, ""


def _cleanup_expired_rate_limit_buckets(current_window_minute: int) -> None:
    """Delete expired rate-limit buckets older than the retention horizon.

    Never deletes active or immediately adjacent minute windows.
    """
    cutoff = current_window_minute - _RATE_LIMIT_RETENTION_MINUTES
    SensorRateLimitBucket.objects.filter(window_minute__lt=cutoff).delete()


def _check_rate_limit(sensor_id: str, now: datetime) -> Tuple[bool, int, str]:
    """Enforce per-sensor per-minute rate limit via atomic DB F()-expression updates.

    Uses get_or_create with a DB uniqueness constraint + atomic F('request_count') + 1
    and conservative read-back. Fails closed (HTTP 503) on database errors.
    """
    limit = max(1, int(getattr(settings, "SENSOR_INGEST_RATE_LIMIT_PER_MIN", 120)))
    sensor_hash = hashlib.sha256(sensor_id.encode("utf-8")).hexdigest()
    window_minute = int(now.timestamp() // _RATE_LIMIT_WINDOW_SECONDS)

    try:
        with transaction.atomic():
            _, created = SensorRateLimitBucket.objects.get_or_create(
                sensor_hash=sensor_hash,
                window_minute=window_minute,
                defaults={"request_count": 0},
            )
            SensorRateLimitBucket.objects.filter(
                sensor_hash=sensor_hash,
                window_minute=window_minute,
            ).update(request_count=F("request_count") + 1, updated_at=now)
            current_count = (
                SensorRateLimitBucket.objects.filter(
                    sensor_hash=sensor_hash,
                    window_minute=window_minute,
                )
                .values_list("request_count", flat=True)
                .get()
            )
            if created:
                _cleanup_expired_rate_limit_buckets(window_minute)
    except (DatabaseError, Exception) as exc:
        logger.error("Sensor rate-limit store error (failing closed): %s", exc)
        return False, status.HTTP_503_SERVICE_UNAVAILABLE, "Sensor rate-limiting store unavailable."

    if current_count > limit:
        return False, status.HTTP_429_TOO_MANY_REQUESTS, "Sensor ingestion rate limit exceeded."
    return True, status.HTTP_200_OK, ""


def _parse_utc_dt(raw: Any, fallback: Optional[datetime] = None) -> Optional[datetime]:
    if raw is None or raw == "":
        return fallback
    if not isinstance(raw, str):
        return None
    dt = parse_datetime(raw)
    if dt is None:
        return None
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, dt_timezone.utc)
    return dt


def _contains_forbidden_payload(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_PAYLOAD_KEYS:
                return True
            if _contains_forbidden_payload(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_forbidden_payload(item):
                return True
    return False


def _parse_int(value: Any, field_name: str, *, min_value: Optional[int] = None, max_value: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer.")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}.")
    if max_value is not None and value > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}.")
    return value


def _parse_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
    gt_zero: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number.")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite.")
    if gt_zero and num <= 0.0:
        raise ValueError(f"{field_name} must be > 0.")
    if min_value is not None and num < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}.")
    if max_value is not None and num > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}.")
    return num


def _parse_uuid(value: Any, field_name: str) -> uuid.UUID:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a valid UUID string.")
    try:
        return uuid.UUID(value.strip())
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"{field_name} must be a valid UUID.") from exc


def _parse_ip(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a valid IP address.")
    raw = value.strip()
    try:
        ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid IPv4 or IPv6 address.") from exc
    return raw[:64]


def _validate_session_payload(session_payload: Any, sensor_id: str, now: datetime) -> Tuple[str, Dict[str, Any]]:
    if not isinstance(session_payload, dict):
        raise ValueError("session must be a JSON object.")
    raw_sid = session_payload.get("session_id")
    if not isinstance(raw_sid, str) or not raw_sid.strip():
        raise ValueError("session.session_id is required when session is provided.")
    sid = raw_sid.strip()
    if len(sid) > 64:
        raise ValueError("session.session_id exceeds 64 characters.")

    cap_source = session_payload.get("capture_source", CaptureSource.NATIVE_NPCAP)
    if not isinstance(cap_source, str) or cap_source not in CaptureSource.values:
        raise ValueError(f"Unsupported session.capture_source: {cap_source!r}")

    cap_status = session_payload.get("status", CaptureLifecycleState.RUNNING)
    if not isinstance(cap_status, str) or cap_status not in CaptureLifecycleState.values:
        raise ValueError(f"Unsupported session.status: {cap_status!r}")

    inf_mode = session_payload.get("inference_mode", CaptureInferenceMode.LIVE)
    if not isinstance(inf_mode, str) or inf_mode not in CaptureInferenceMode.values:
        raise ValueError(f"Unsupported session.inference_mode: {inf_mode!r}")

    iface_name = session_payload.get("interface_name", "")
    if iface_name is None:
        iface_name = ""
    if not isinstance(iface_name, str):
        raise ValueError("session.interface_name must be a string.")

    bpf_filter = session_payload.get("bpf_filter", "ip or ip6")
    if bpf_filter is None:
        bpf_filter = "ip or ip6"
    if not isinstance(bpf_filter, str):
        raise ValueError("session.bpf_filter must be a string.")

    for ts_field in ("started_at", "stopped_at", "last_packet_at"):
        raw_ts = session_payload.get(ts_field)
        if raw_ts is not None and raw_ts != "" and _parse_utc_dt(raw_ts) is None:
            raise ValueError(f"Invalid ISO-8601 session.{ts_field} timestamp.")

    queue_configured = session_payload.get("queue_configured", True)
    if not isinstance(queue_configured, bool):
        raise ValueError("session.queue_configured must be a boolean.")

    worker_running = session_payload.get("worker_running", cap_status == CaptureLifecycleState.RUNNING)
    if not isinstance(worker_running, bool):
        raise ValueError("session.worker_running must be a boolean.")

    int_fields = (
        "packets_received",
        "packets_accepted",
        "packets_rejected",
        "flows_generated",
        "flows_expired",
        "queue_depth",
        "queue_high_water_mark",
        "batches_processed",
        "items_dequeued",
        "inference_success",
        "inference_failures",
        "persistence_failures",
        "benign_skipped",
        "detections_persisted",
        "failures_count",
        "dropped_count",
    )
    validated_counts = {
        fname: _parse_int(session_payload.get(fname, 0), f"session.{fname}", min_value=0)
        for fname in int_fields
    }

    defaults = {
        "capture_source": cap_source,
        "status": cap_status,
        "is_active": cap_status == CaptureLifecycleState.RUNNING,
        "owner_host": sensor_id,
        "interface_name": iface_name[:255],
        "bpf_filter": bpf_filter[:255],
        "started_at": _parse_utc_dt(session_payload.get("started_at")),
        "stopped_at": _parse_utc_dt(session_payload.get("stopped_at")),
        "last_packet_at": _parse_utc_dt(session_payload.get("last_packet_at")),
        "last_health_check_at": now,
        "queue_configured": queue_configured,
        "inference_mode": inf_mode,
        "worker_running": worker_running,
        "worker_last_heartbeat_at": now,
        **validated_counts,
    }
    return sid, defaults


def _validate_detection_item(item: Any, idx: int, now: datetime) -> Tuple[uuid.UUID, Dict[str, Any]]:
    if not isinstance(item, dict):
        raise ValueError(f"detections[{idx}] must be an object.")
    flow_uuid = _parse_uuid(item.get("flow_uuid"), f"detections[{idx}].flow_uuid")

    pred_cls = item.get("predicted_class")
    if not isinstance(pred_cls, str) or pred_cls not in PredictedClass.values:
        raise ValueError(f"Unsupported detections[{idx}].predicted_class: {pred_cls!r}")

    if "predicted_class_probability" not in item:
        raise ValueError(f"detections[{idx}].predicted_class_probability is required.")
    prob = _parse_finite_float(
        item["predicted_class_probability"],
        f"detections[{idx}].predicted_class_probability",
        min_value=0.0,
        max_value=1.0,
    )

    raw_sha = item.get("model_sha256")
    if not isinstance(raw_sha, str) or not _SHA256_RE.match(raw_sha.strip()):
        raise ValueError(f"detections[{idx}].model_sha256 must be a 64-character hex SHA-256 digest.")
    model_sha = raw_sha.strip().lower()
    if model_sha != PINNED_MODEL_SHA256.lower():
        raise ValueError(
            f"detections[{idx}].model_sha256 does not match the pinned Random Forest v2 artifact."
        )

    lat = _parse_finite_float(
        item.get("latency_ms", 0.0),
        f"detections[{idx}].latency_ms",
        min_value=0.0,
    )
    det_at = _parse_utc_dt(item.get("detected_at"), fallback=now)
    if det_at is None:
        raise ValueError(f"Invalid detections[{idx}].detected_at timestamp.")

    return flow_uuid, {
        "predicted_class": pred_cls,
        "predicted_class_probability": prob,
        "model_sha256": model_sha,
        "latency_ms": lat,
        "detected_at": det_at,
    }


def _validate_behavioral_alert_item(alert: Any, idx: int, now: datetime) -> Tuple[uuid.UUID, Dict[str, Any]]:
    if not isinstance(alert, dict):
        raise ValueError(f"behavioral_alerts[{idx}] must be an object.")
    ev_uuid = _parse_uuid(alert.get("event_uuid"), f"behavioral_alerts[{idx}].event_uuid")

    provenance = alert.get("provenance", "behavioral_portscan_heuristic")
    if provenance != "behavioral_portscan_heuristic":
        raise ValueError(f"Unsupported behavioral_alerts[{idx}].provenance: {provenance!r}")

    source_ip = _parse_ip(alert.get("source_ip"), f"behavioral_alerts[{idx}].source_ip")
    destination_ip = _parse_ip(alert.get("destination_ip"), f"behavioral_alerts[{idx}].destination_ip")

    if "distinct_port_count" not in alert:
        raise ValueError(f"behavioral_alerts[{idx}].distinct_port_count is required.")
    distinct_port_count = _parse_int(
        alert["distinct_port_count"],
        f"behavioral_alerts[{idx}].distinct_port_count",
        min_value=1,
        max_value=65535,
    )
    threshold = _parse_int(
        alert.get("threshold", 8),
        f"behavioral_alerts[{idx}].threshold",
        min_value=1,
        max_value=65535,
    )
    window_seconds = _parse_finite_float(
        alert.get("window_seconds", 10.0),
        f"behavioral_alerts[{idx}].window_seconds",
        gt_zero=True,
    )

    raw_ports = alert.get("ports", [])
    if raw_ports is None:
        raw_ports = []
    if not isinstance(raw_ports, list):
        raise ValueError(f"behavioral_alerts[{idx}].ports must be a list.")
    if len(raw_ports) > MAX_PORTS_PER_ALERT:
        raise ValueError(f"behavioral_alerts[{idx}].ports cannot exceed {MAX_PORTS_PER_ALERT} entries.")
    ports = [
        _parse_int(p, f"behavioral_alerts[{idx}].ports[{p_idx}]", min_value=1, max_value=65535)
        for p_idx, p in enumerate(raw_ports)
    ]

    det_at = _parse_utc_dt(alert.get("detected_at"), fallback=now)
    if det_at is None:
        raise ValueError(f"Invalid behavioral_alerts[{idx}].detected_at timestamp.")

    return ev_uuid, {
        "provenance": "behavioral_portscan_heuristic",
        "category": "PortScan",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "distinct_port_count": distinct_port_count,
        "threshold": threshold,
        "window_seconds": window_seconds,
        "destination_ports": ports,
        "detected_at": det_at,
    }


class SensorIngestView(views.APIView):
    """Receive metadata, ML detections, and behavioral alerts from an authorized local sensor."""

    # Auth is enforced manually via per-sensor Bearer token in _authenticate_sensor (not user JWT).
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        data = request.data
        if not isinstance(data, dict):
            return Response({"error": "JSON object body required."}, status=status.HTTP_400_BAD_REQUEST)

        sensor_id = str(
            request.META.get("HTTP_X_CYBERKAVACH_SENSOR_ID")
            or data.get("sensor_id")
            or getattr(settings, "DEFAULT_SENSOR_ID", "sensor-primary-lan")
        ).strip()[:128]
        if not sensor_id:
            return Response({"error": "sensor_id is required."}, status=status.HTTP_400_BAD_REQUEST)

        ok, code, err_msg = _authenticate_sensor(request, sensor_id)
        if not ok:
            return Response({"error": err_msg}, status=code)

        now = timezone.now()
        rl_ok, rl_code, rl_msg = _check_rate_limit(sensor_id, now)
        if not rl_ok:
            return Response({"error": rl_msg}, status=rl_code)

        sent_at = _parse_utc_dt(data.get("sent_at"))
        if sent_at is None:
            return Response({"error": "Valid ISO-8601 sent_at timestamp is required."}, status=status.HTTP_400_BAD_REQUEST)

        max_skew = float(getattr(settings, "SENSOR_INGEST_MAX_SKEW_SECONDS", 300.0))
        if abs((now - sent_at).total_seconds()) > max_skew:
            return Response({"error": "sent_at timestamp outside allowed clock-skew window."}, status=status.HTTP_400_BAD_REQUEST)

        if _contains_forbidden_payload(data):
            return Response({"error": "Raw packet payloads are prohibited in sensor ingestion."}, status=status.HTTP_400_BAD_REQUEST)

        detections_in = data.get("detections") if data.get("detections") is not None else []
        behavioral_in = data.get("behavioral_alerts") if data.get("behavioral_alerts") is not None else []
        if not isinstance(detections_in, list) or not isinstance(behavioral_in, list):
            return Response({"error": "detections and behavioral_alerts must be lists."}, status=status.HTTP_400_BAD_REQUEST)
        if len(detections_in) > MAX_BATCH_EVENTS or len(behavioral_in) > MAX_BATCH_EVENTS:
            return Response({"error": f"Batch size cannot exceed {MAX_BATCH_EVENTS} events."}, status=status.HTTP_400_BAD_REQUEST)

        # Validate the entire batch BEFORE starting any database transaction.
        try:
            validated_session: Optional[Tuple[str, Dict[str, Any]]] = None
            if data.get("session") is not None:
                validated_session = _validate_session_payload(data["session"], sensor_id, now)
            validated_detections = [
                _validate_detection_item(item, idx, now)
                for idx, item in enumerate(detections_in)
            ]
            validated_behavioral = [
                _validate_behavioral_alert_item(alert, idx, now)
                for idx, alert in enumerate(behavioral_in)
            ]
        except ValueError as exc:
            return Response({"error": f"Invalid ingestion payload: {exc}"}, status=status.HTTP_400_BAD_REQUEST)

        detections_created = 0
        behavioral_created = 0
        persisted_session_id: Optional[str] = None

        with transaction.atomic():
            session_obj: Optional[CaptureSession] = None
            if validated_session is not None:
                sid, session_defaults = validated_session
                session_obj, _ = CaptureSession.objects.update_or_create(
                    session_id=sid,
                    defaults=session_defaults,
                )
                persisted_session_id = session_obj.session_id

            for flow_uuid, det_defaults in validated_detections:
                _, created = LiveDetection.objects.get_or_create(
                    flow_uuid=flow_uuid,
                    defaults=det_defaults,
                )
                if created:
                    detections_created += 1

            for ev_uuid, alert_defaults in validated_behavioral:
                _, created = BehavioralPortScanAlert.objects.get_or_create(
                    event_uuid=ev_uuid,
                    defaults={
                        "capture_session": session_obj,
                        **alert_defaults,
                    },
                )
                if created:
                    behavioral_created += 1

        return Response(
            {
                "accepted": True,
                "sensor_id": sensor_id,
                "session_id": persisted_session_id,
                "detections_created": detections_created,
                "behavioral_alerts_created": behavioral_created,
            },
            status=status.HTTP_202_ACCEPTED,
        )
