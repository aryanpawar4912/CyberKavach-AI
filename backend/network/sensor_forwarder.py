"""HTTPS forwarder used by `manage.py run_live_detection --cloud-url ...`.

Pushes local CaptureSession counters, non-benign LiveDetection records, and
BehavioralPortScanAlert records to the deployed cloud API over HTTPS without
sending raw packet payloads or requiring direct PostgreSQL credentials on the
edge sensor host.
"""

from __future__ import annotations

import logging
import os
import threading
from datetime import datetime, timezone as dt_timezone
from typing import Optional

import requests
from django.utils import timezone

from detection.models import LiveDetection
from network.models import BehavioralPortScanAlert, CaptureSession

logger = logging.getLogger(__name__)


class CloudSensorForwarder:
    """Background daemon that periodically pushes local sensor telemetry over HTTPS."""

    def __init__(
        self,
        cloud_url: str,
        sensor_id: str,
        token: str,
        session_id: str,
        push_interval: float = 3.0,
    ) -> None:
        base = cloud_url.rstrip("/")
        if not base.startswith("https://") and not base.startswith(("http://localhost", "http://127.0.0.1")):
            raise ValueError("cloud_url must use https:// in non-local environments.")
        if not token:
            raise ValueError("CYBERKAVACH_SENSOR_TOKEN is required when --cloud-url is enabled.")
        self._endpoint = f"{base}/api/v1/network/sensor/ingest/"
        self._sensor_id = sensor_id
        self._token = token
        self._session_id = session_id
        self._push_interval = max(1.0, float(push_interval))
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_det_id = LiveDetection.objects.order_by("-id").values_list("id", flat=True).first() or 0
        self._last_beh_id = BehavioralPortScanAlert.objects.order_by("-id").values_list("id", flat=True).first() or 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="CloudSensorForwarder", daemon=True)
        self._thread.start()
        logger.info("CloudSensorForwarder started targeting %s (sensor_id=%s)", self._endpoint, self._sensor_id)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        # Final flush of final STOPPED session state and any remaining detections
        self.flush_once()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._push_interval):
            self.flush_once()

    def flush_once(self) -> bool:
        try:
            session = CaptureSession.objects.filter(session_id=self._session_id).first()
            new_dets = list(LiveDetection.objects.filter(id__gt=self._last_det_id).order_by("id")[:100])
            new_beh = list(BehavioralPortScanAlert.objects.filter(id__gt=self._last_beh_id).order_by("id")[:100])

            if session is None and not new_dets and not new_beh:
                return True

            payload = {
                "sensor_id": self._sensor_id,
                "sent_at": datetime.now(dt_timezone.utc).isoformat(),
                "detections": [
                    {
                        "flow_uuid": str(d.flow_uuid),
                        "predicted_class": d.predicted_class,
                        "predicted_class_probability": d.predicted_class_probability,
                        "model_sha256": d.model_sha256,
                        "latency_ms": d.latency_ms,
                        "detected_at": d.detected_at.isoformat(),
                    }
                    for d in new_dets
                ],
                "behavioral_alerts": [
                    {
                        "event_uuid": str(b.event_uuid),
                        "source_ip": b.source_ip,
                        "destination_ip": b.destination_ip,
                        "distinct_port_count": b.distinct_port_count,
                        "threshold": b.threshold,
                        "window_seconds": b.window_seconds,
                        "ports": b.destination_ports,
                        "detected_at": b.detected_at.isoformat(),
                    }
                    for b in new_beh
                ],
            }
            if session is not None:
                payload["session"] = {
                    "session_id": session.session_id,
                    "capture_source": session.capture_source,
                    "status": session.status,
                    "interface_name": session.interface_name,
                    "bpf_filter": session.bpf_filter,
                    "started_at": session.started_at.isoformat() if session.started_at else None,
                    "stopped_at": session.stopped_at.isoformat() if session.stopped_at else None,
                    "last_packet_at": session.last_packet_at.isoformat() if session.last_packet_at else None,
                    "packets_received": session.packets_received,
                    "packets_accepted": session.packets_accepted,
                    "packets_rejected": session.packets_rejected,
                    "flows_generated": session.flows_generated,
                    "flows_expired": session.flows_expired,
                    "queue_depth": session.queue_depth,
                    "queue_high_water_mark": session.queue_high_water_mark,
                    "queue_configured": session.queue_configured,
                    "inference_mode": session.inference_mode,
                    "batches_processed": session.batches_processed,
                    "items_dequeued": session.items_dequeued,
                    "inference_success": session.inference_success,
                    "inference_failures": session.inference_failures,
                    "persistence_failures": session.persistence_failures,
                    "benign_skipped": session.benign_skipped,
                    "detections_persisted": session.detections_persisted,
                    "failures_count": session.failures_count,
                    "dropped_count": session.dropped_count,
                    "worker_running": session.worker_running,
                }

            resp = requests.post(
                self._endpoint,
                json=payload,
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "X-CyberKavach-Sensor-Id": self._sensor_id,
                    "Content-Type": "application/json",
                },
                timeout=10,
            )
            if resp.status_code in (200, 202):
                if new_dets:
                    self._last_det_id = new_dets[-1].id
                if new_beh:
                    self._last_beh_id = new_beh[-1].id
                return True

            logger.warning("CloudSensorForwarder rejected (%s): %s", resp.status_code, resp.text[:200])
            return False
        except Exception as exc:
            logger.warning("CloudSensorForwarder push failed (will retry): %s", exc)
            return False
