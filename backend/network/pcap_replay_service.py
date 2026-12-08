"""
Offline PCAP / PCAPNG Replay Service for CyberKavach AI (Phase 5).

Strict Isolation Guarantees:
- Never starts Npcap, never opens a physical adapter, never transmits packets.
- Never writes to CaptureSession, LiveDetection, or BehavioralPortScanAlert.
- Reuses FlowTable, FeatureExtractor, InferenceService (pinned RF v2, read-only),
  and BehavioralPortScanDetector.
- Strips packet payloads immediately; deletes temporary capture files after replay.
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.utils import timezone

from machine_learning.inference_service import InferenceService
from network.capture.behavioral_portscan_detector import BehavioralPortScanDetector
from network.capture.feature_extractor import FeatureExtractor
from network.capture.flow_table import FlowTable
from network.models import PcapReplaySession, PcapReplayStatus

logger = logging.getLogger(__name__)

PCAP_MAGIC_HEADERS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}
PCAPNG_MAGIC_HEADER = b"\x0a\x0d\x0d\x0a"
REPLAY_PROVENANCE = "OFFLINE PCAP REPLAY — NOT NATIVE LIVE TRAFFIC"


def get_replay_limits() -> Dict[str, Any]:
    return {
        "max_upload_bytes": int(getattr(settings, "PCAP_REPLAY_MAX_BYTES", 10 * 1024 * 1024)),
        "max_packets": int(getattr(settings, "PCAP_REPLAY_MAX_PACKETS", 5000)),
        "max_duration_seconds": float(getattr(settings, "PCAP_REPLAY_MAX_DURATION_SEC", 60.0)),
        "max_speed": float(getattr(settings, "PCAP_REPLAY_MAX_SPEED", 10.0)),
    }


def _get_replay_temp_root() -> Path:
    configured = getattr(settings, "PCAP_REPLAY_TEMP_DIR", None)
    root = Path(configured) if configured else (Path(tempfile.gettempdir()) / "cyberkavach_pcap_replay")
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


class ReplayValidationError(ValueError):
    """Raised when an uploaded capture fails format, size, or packet-limit validation."""


class _ReplayController:
    def __init__(self) -> None:
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()
        self.pause_event.set()  # set == running, cleared == paused
        self.thread: Optional[threading.Thread] = None


_CONTROLLERS_LOCK = threading.Lock()
_CONTROLLERS: Dict[str, _ReplayController] = {}


def _open_reader(file_path: Path, file_format: str):
    from scapy.utils import PcapNgReader, PcapReader

    if file_format == "pcapng":
        return PcapNgReader(str(file_path))
    return PcapReader(str(file_path))


def validate_and_stage_capture(uploaded_file, user) -> PcapReplaySession:
    """Validate extension, magic bytes, size, and readability; stage into isolated temp storage."""
    limits = get_replay_limits()
    orig_name = Path(getattr(uploaded_file, "name", "capture.pcap")).name
    lower_name = orig_name.lower()
    if lower_name.endswith(".pcapng"):
        file_format = "pcapng"
    elif lower_name.endswith(".pcap"):
        file_format = "pcap"
    else:
        raise ReplayValidationError("Unsupported file extension. Only .pcap and .pcapng captures are permitted.")

    size_bytes = int(getattr(uploaded_file, "size", 0) or 0)
    if size_bytes <= 0:
        raise ReplayValidationError("Uploaded capture file is empty.")
    if size_bytes > limits["max_upload_bytes"]:
        raise ReplayValidationError(
            f"Capture exceeds maximum allowed size ({limits['max_upload_bytes'] // (1024 * 1024)} MB)."
        )

    raw_bytes = uploaded_file.read()
    if len(raw_bytes) > limits["max_upload_bytes"]:
        raise ReplayValidationError("Capture exceeds maximum allowed upload size.")
    if len(raw_bytes) < 24:
        raise ReplayValidationError("Capture file is truncated or malformed.")

    magic = raw_bytes[:4]
    if file_format == "pcap" and magic not in PCAP_MAGIC_HEADERS:
        raise ReplayValidationError("Invalid PCAP magic header; file is not a valid libpcap capture.")
    if file_format == "pcapng" and magic != PCAPNG_MAGIC_HEADER:
        raise ReplayValidationError("Invalid PCAPNG Section Header Block magic bytes.")

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest().lower()
    temp_root = _get_replay_temp_root()
    session_uuid = uuid.uuid4()
    staged_path = (temp_root / f"{session_uuid}.{file_format}").resolve()
    if staged_path.parent != temp_root:
        raise ReplayValidationError("Unsafe staging path rejected.")

    staged_path.write_bytes(raw_bytes)

    # Pre-inspect packet count & timestamps (bounded)
    pkt_count = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    try:
        with _open_reader(staged_path, file_format) as reader:
            for pkt in reader:
                pkt_count += 1
                ts = float(getattr(pkt, "time", 0.0) or 0.0)
                if ts > 0:
                    if first_ts is None or ts < first_ts:
                        first_ts = ts
                    if last_ts is None or ts > last_ts:
                        last_ts = ts
                if pkt_count > limits["max_packets"]:
                    raise ReplayValidationError(
                        f"Capture contains more than the maximum allowed {limits['max_packets']} packets."
                    )
    except ReplayValidationError:
        staged_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        staged_path.unlink(missing_ok=True)
        raise ReplayValidationError(f"Malformed or unreadable {file_format.upper()} capture: {exc}") from exc

    if pkt_count == 0:
        staged_path.unlink(missing_ok=True)
        raise ReplayValidationError("Capture contains zero readable packets.")

    cap_start = datetime.fromtimestamp(first_ts, tz=dt_timezone.utc) if first_ts else None
    cap_end = datetime.fromtimestamp(last_ts, tz=dt_timezone.utc) if last_ts else None

    return PcapReplaySession.objects.create(
        session_id=session_uuid,
        created_by=user,
        original_filename=orig_name[:255],
        file_format=file_format,
        file_size_bytes=len(raw_bytes),
        file_sha256=sha256_hex,
        temp_file_path=str(staged_path),
        provenance_label=REPLAY_PROVENANCE,
        status=PcapReplayStatus.UPLOADED,
        total_packets_in_file=pkt_count,
        capture_start_at=cap_start,
        capture_end_at=cap_end,
    )


def cleanup_temp_file(session: PcapReplaySession) -> None:
    if session.temp_file_path:
        try:
            p = Path(session.temp_file_path).resolve()
            if p.parent == _get_replay_temp_root() and p.is_file():
                p.unlink(missing_ok=True)
        except Exception:
            pass


def _run_replay_worker(session_pk: int, ctrl: _ReplayController, speed: float) -> None:
    limits = get_replay_limits()
    session = PcapReplaySession.objects.get(pk=session_pk)
    staged_path = Path(session.temp_file_path)

    sim_clock_val = 0.0

    def sim_clock() -> float:
        return sim_clock_val

    flow_table = FlowTable(idle_timeout=15.0, active_timeout=60.0, max_flows=4096)
    detector = BehavioralPortScanDetector(clock=sim_clock)
    behavioral_alerts: List[Dict[str, Any]] = []
    class_distribution: Dict[str, int] = {}
    ml_detections: List[Dict[str, Any]] = []
    packets_processed = 0
    prev_pkt_ts: Optional[float] = None
    wall_start = time.monotonic()

    try:
        if not staged_path.is_file():
            raise FileNotFoundError("Staged capture file is no longer available.")

        with _open_reader(staged_path, session.file_format) as reader:
            for pkt in reader:
                if ctrl.stop_event.is_set():
                    break
                while not ctrl.pause_event.is_set():
                    if ctrl.stop_event.is_set():
                        break
                    time.sleep(0.05)
                if ctrl.stop_event.is_set():
                    break
                if (time.monotonic() - wall_start) > limits["max_duration_seconds"]:
                    break
                if packets_processed >= limits["max_packets"]:
                    break

                # Strip payload immediately before FlowTable / Behavioral inspection
                payload_len = 0
                if pkt.haslayer("IP") or pkt.haslayer("IPv6"):
                    payload_len = FlowTable._calculate_packet_payload_len(pkt)
                if pkt.haslayer("Raw"):
                    try:
                        del pkt["Raw"]
                    except Exception:
                        pass
                pkt._payload_len = payload_len

                pkt_ts = float(getattr(pkt, "time", 0.0) or 0.0)
                if pkt_ts <= 0:
                    pkt_ts = time.time()
                sim_clock_val = pkt_ts

                # Bounded pacing if speed > 0 and <= max_speed
                if speed > 0 and prev_pkt_ts is not None and pkt_ts > prev_pkt_ts:
                    delta = min((pkt_ts - prev_pkt_ts) / speed, 0.05)
                    if delta > 0.001:
                        time.sleep(delta)
                prev_pkt_ts = pkt_ts

                flow_table.add_packet(pkt)
                beh_event = detector.observe_packet(pkt)
                if beh_event is not None:
                    behavioral_alerts.append({
                        "event_uuid": str(beh_event.event_uuid),
                        "source_ip": beh_event.source_ip,
                        "destination_ip": beh_event.destination_ip,
                        "distinct_port_count": beh_event.distinct_port_count,
                        "destination_ports": list(beh_event.destination_ports),
                        "window_seconds": beh_event.window_seconds,
                        "threshold": beh_event.threshold,
                        "detected_at": beh_event.detected_at.isoformat(),
                        "provenance": REPLAY_PROVENANCE,
                        "detector": beh_event.provenance,
                    })

                packets_processed += 1
                if packets_processed % 50 == 0:
                    PcapReplaySession.objects.filter(pk=session_pk).update(
                        packets_processed=packets_processed
                    )

        # Flush all flows and run read-only pinned RF v2 inference
        flushed_flows = flow_table.get_all_active_flows()
        flow_table.clear()
        inference_success = 0
        inference_failures = 0
        benign_skipped = 0

        if flushed_flows:
            svc = InferenceService.get_instance()
            for flow in flushed_flows:
                try:
                    features = FeatureExtractor.extract_flow_features(flow)
                    result = svc.predict(features)
                    pred = str(result.predicted_class)
                    prob = result.raw_probabilities.get(pred) if result.raw_probabilities else None
                    latency_ms = round(float(result.latency_ms), 2)
                    inference_success += 1
                    class_distribution[pred] = class_distribution.get(pred, 0) + 1
                    if pred.upper() == "BENIGN":
                        benign_skipped += 1
                    else:
                        ml_detections.append({
                            "flow_uuid": str(getattr(flow, "flow_uuid", uuid.uuid4())),
                            "source_ip": getattr(flow, "initiator_ip", ""),
                            "destination_ip": getattr(flow, "responder_ip", ""),
                            "destination_port": int(getattr(flow, "responder_port", 0)),
                            "prediction": pred,
                            "probability": float(prob) if prob is not None else None,
                            "inference_latency_ms": latency_ms,
                            "model_version": result.model_version,
                            "provenance": REPLAY_PROVENANCE,
                        })
                except Exception as inf_exc:
                    logger.warning("Replay flow inference error: %s", inf_exc)
                    inference_failures += 1

        final_status = PcapReplayStatus.STOPPED if ctrl.stop_event.is_set() else PcapReplayStatus.COMPLETED
        PcapReplaySession.objects.filter(pk=session_pk).update(
            status=final_status,
            packets_processed=packets_processed,
            flows_generated=len(flushed_flows),
            inference_success=inference_success,
            inference_failures=inference_failures,
            benign_skipped=benign_skipped,
            class_distribution=class_distribution,
            ml_detections=ml_detections[:200],
            behavioral_alerts=behavioral_alerts[:100],
            completed_at=timezone.now(),
        )
    except Exception as exc:
        logger.exception("PCAP replay failed for session %s", session.session_id)
        PcapReplaySession.objects.filter(pk=session_pk).update(
            status=PcapReplayStatus.FAILED,
            packets_processed=packets_processed,
            error_message=str(exc)[:500],
            completed_at=timezone.now(),
        )
    finally:
        cleanup_temp_file(session)
        with _CONTROLLERS_LOCK:
            _CONTROLLERS.pop(str(session.session_id), None)


def start_replay(session: PcapReplaySession, *, speed: float = 1.0, synchronous: bool = False) -> PcapReplaySession:
    limits = get_replay_limits()
    clamped_speed = max(0.0, min(float(speed), limits["max_speed"]))
    if session.status == PcapReplayStatus.RUNNING:
        return session

    session.status = PcapReplayStatus.RUNNING
    session.speed_multiplier = clamped_speed
    session.started_at = timezone.now()
    session.error_message = ""
    session.save(update_fields=["status", "speed_multiplier", "started_at", "error_message"])

    ctrl = _ReplayController()
    with _CONTROLLERS_LOCK:
        _CONTROLLERS[str(session.session_id)] = ctrl

    if synchronous:
        _run_replay_worker(session.pk, ctrl, clamped_speed)
    else:
        t = threading.Thread(
            target=_run_replay_worker,
            args=(session.pk, ctrl, clamped_speed),
            daemon=True,
            name=f"pcap-replay-{str(session.session_id)[:8]}",
        )
        ctrl.thread = t
        t.start()

    session.refresh_from_db()
    return session


def pause_replay(session: PcapReplaySession) -> PcapReplaySession:
    with _CONTROLLERS_LOCK:
        ctrl = _CONTROLLERS.get(str(session.session_id))
    if ctrl and session.status == PcapReplayStatus.RUNNING:
        ctrl.pause_event.clear()
        session.status = PcapReplayStatus.PAUSED
        session.save(update_fields=["status"])
    return session


def resume_replay(session: PcapReplaySession) -> PcapReplaySession:
    with _CONTROLLERS_LOCK:
        ctrl = _CONTROLLERS.get(str(session.session_id))
    if ctrl and session.status == PcapReplayStatus.PAUSED:
        ctrl.pause_event.set()
        session.status = PcapReplayStatus.RUNNING
        session.save(update_fields=["status"])
    return session


def stop_replay(session: PcapReplaySession) -> PcapReplaySession:
    with _CONTROLLERS_LOCK:
        ctrl = _CONTROLLERS.get(str(session.session_id))
    if ctrl:
        ctrl.stop_event.set()
        ctrl.pause_event.set()
        if ctrl.thread and ctrl.thread.is_alive():
            ctrl.thread.join(timeout=3.0)
    elif session.status in (PcapReplayStatus.UPLOADED, PcapReplayStatus.PAUSED):
        session.status = PcapReplayStatus.STOPPED
        session.completed_at = timezone.now()
        session.save(update_fields=["status", "completed_at"])
        cleanup_temp_file(session)
    session.refresh_from_db()
    return session
