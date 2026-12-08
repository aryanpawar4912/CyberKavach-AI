"""
Unified Live Capture Coordinator for CyberKavach AI (P4).

Owns and coordinates the full live-detection pipeline:
  Packet Source -> PacketCaptureEngine -> FlowTable -> FeatureExtractor
  -> InferenceQueue -> LiveInferenceWorker / ShadowInferenceWorker -> LiveDetection

Design Guarantees:
- Single designated coordinator per process (with DB-backed CaptureSession visibility
  and duplicate-process refusal).
- Explicit lifecycle states: STOPPED, STARTING, RUNNING, STOPPING, ERROR,
  PERMISSION_REQUIRED, DEVICE_UNAVAILABLE.
- Strict provenance separation: native_npcap vs synthetic_lab vs flow_replay.
- Never falls back silently from native_npcap to synthetic_lab on permission failure.
- Graceful shutdown: stops ingestion, finalizes flows, closes queue without discarding
  remaining items, joins workers with bounded timeout, and persists final session state.
"""

from __future__ import annotations

import logging
import os
import re
import socket
import threading
import uuid
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, List, Optional, Sequence

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from machine_learning.inference_service import InferenceService
from machine_learning.live_worker import (
    LiveInferenceWorker,
    register_active_worker,
    unregister_active_worker,
)
from machine_learning.shadow_worker import ShadowInferenceWorker
from .capture.behavioral_portscan_detector import (
    BehavioralPortScanDetector,
    DEFAULT_PORTSCAN_PORT_THRESHOLD,
    DEFAULT_PORTSCAN_WINDOW_SECONDS,
)
from .capture.feature_extractor import FeatureExtractor
from .capture.flow_table import FlowTable
from .capture.inference_queue import (
    DEFAULT_QUEUE_CAPACITY,
    InferenceQueue,
    register_active_queue,
    unregister_active_queue,
)
from .capture.packet_capture import (
    CapturePermissionError,
    InterfaceNotFoundError,
    NpcapNotAvailableError,
    PacketCaptureEngine,
    PacketCaptureError,
)
from network.models import (
    BehavioralPortScanAlert,
    CaptureInferenceMode,
    CaptureLifecycleState,
    CaptureSession,
    CaptureSource,
)

logger = logging.getLogger(__name__)

_PATH_SANITIZE_RE = re.compile(r"(?:[A-Za-z]:\\[^\s'\"]+|/(?:[\w.-]+/)+[\w.-]+)")


def sanitize_client_error(msg: str) -> str:
    """Strip filesystem paths from error messages before exposing to API clients."""
    if not msg:
        return ""
    cleaned = _PATH_SANITIZE_RE.sub("[path-redacted]", str(msg))
    return cleaned[:500]


def _is_pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class CoordinatorError(RuntimeError):
    """Base error for LiveCaptureCoordinator."""


class DuplicateCoordinatorError(CoordinatorError):
    """Raised when another active capture coordinator already owns the session."""


class CoordinatorPermissionError(CoordinatorError):
    """Raised when native capture fails due to OS/Npcap permissions."""


class CoordinatorDeviceError(CoordinatorError):
    """Raised when the requested capture interface or Npcap driver is unavailable."""


class LiveCaptureCoordinator:
    """
    Unified coordinator for packet capture, flow aggregation, inference queuing,
    worker execution, and persistent CaptureSession observability.
    """

    _active_instance: Optional["LiveCaptureCoordinator"] = None
    _instance_lock = threading.Lock()

    def __init__(
        self,
        capture_source: str = CaptureSource.NATIVE_NPCAP,
        interface: Optional[str] = None,
        bpf_filter: str = "ip or ip6",
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
        max_batch_size: int = LiveInferenceWorker.DEFAULT_MAX_BATCH_SIZE,
        max_wait_seconds: float = LiveInferenceWorker.DEFAULT_MAX_WAIT_SECONDS,
        adaptive_batching: bool = True,
        enable_live_worker: Optional[bool] = None,
        enable_shadow_worker: Optional[bool] = None,
        engine_cls=PacketCaptureEngine,
        flow_table_cls=FlowTable,
        queue_cls=InferenceQueue,
        live_worker_cls=LiveInferenceWorker,
        shadow_worker_cls=ShadowInferenceWorker,
        inference_service_cls=InferenceService,
    ) -> None:
        if capture_source not in (
            CaptureSource.NATIVE_NPCAP,
            CaptureSource.SYNTHETIC_LAB,
            CaptureSource.FLOW_REPLAY,
        ):
            raise ValueError(f"Unsupported capture_source: '{capture_source}'.")

        self.capture_source = capture_source
        self.interface = interface
        self.bpf_filter = bpf_filter or "ip or ip6"
        self.queue_capacity = int(queue_capacity)
        self.max_batch_size = int(max_batch_size)
        self.max_wait_seconds = float(max_wait_seconds)
        self.adaptive_batching = bool(adaptive_batching)

        ml_enabled = getattr(settings, "ML_INFERENCE_ENABLED", False)
        self.enable_shadow = (
            bool(enable_shadow_worker)
            if enable_shadow_worker is not None
            else bool(ml_enabled and getattr(settings, "ML_SHADOW_MODE_ENABLED", False))
        )
        self.enable_live = (
            bool(enable_live_worker)
            if enable_live_worker is not None
            else bool(ml_enabled and getattr(settings, "ML_LIVE_MODE_ENABLED", False))
        )

        self._engine_cls = engine_cls
        self._flow_table_cls = flow_table_cls
        self._queue_cls = queue_cls
        self._live_worker_cls = live_worker_cls
        self._shadow_worker_cls = shadow_worker_cls
        self._inference_service_cls = inference_service_cls

        self._lock = threading.Lock()
        self._event_logger = logger
        self._status: str = CaptureLifecycleState.STOPPED
        self._last_error: str = ""
        self._session_id: str = str(uuid.uuid4())
        self._session_pk: Optional[int] = None

        self.flow_table: Optional[FlowTable] = None
        self.engine: Optional[PacketCaptureEngine] = None
        self.live_queue: Optional[InferenceQueue] = None
        self.shadow_queue: Optional[InferenceQueue] = None
        self.live_worker: Optional[LiveInferenceWorker] = None
        self.shadow_worker: Optional[ShadowInferenceWorker] = None
        self.portscan_detector: Optional[BehavioralPortScanDetector] = None
        self._behavioral_alerts_persisted: int = 0

        self._started_at = None
        self._stopped_at = None
        self._last_packet_at = None
        self._packets_rejected = 0
        self._synthetic_packets_received = 0
        self._last_unprocessed_remaining = 0
        self._telemetry_stop_event = threading.Event()
        self._telemetry_thread: Optional[threading.Thread] = None

    @property
    def inference_mode(self) -> str:
        if self.enable_live and self.enable_shadow:
            return CaptureInferenceMode.SHADOW_AND_LIVE
        if self.enable_live:
            return CaptureInferenceMode.LIVE
        if self.enable_shadow:
            return CaptureInferenceMode.SHADOW
        return CaptureInferenceMode.CAPTURE_ONLY

    @classmethod
    def get_active_coordinator(cls) -> Optional["LiveCaptureCoordinator"]:
        with cls._instance_lock:
            return cls._active_instance

    @classmethod
    def clear_active_coordinator(cls, coordinator: Optional["LiveCaptureCoordinator"] = None) -> None:
        with cls._instance_lock:
            if coordinator is None or cls._active_instance is coordinator:
                cls._active_instance = None

    @staticmethod
    def preflight_native_capture(interface: Optional[str] = None) -> Dict[str, Any]:
        """Inspect Npcap availability and interface resolution without bypassing OS security."""
        npcap = PacketCaptureEngine.check_npcap_status()
        interfaces = PacketCaptureEngine.list_interfaces() if npcap.get("scapy_available") else []
        resolved = PacketCaptureEngine.resolve_interface(interface) if interface else None
        return {
            "npcap_status": {
                "scapy_available": bool(npcap.get("scapy_available")),
                "is_windows": bool(npcap.get("is_windows")),
                "npcap_installed": bool(npcap.get("npcap_installed")),
                "pcap_provider": npcap.get("pcap_provider"),
                "details": sanitize_client_error(npcap.get("details", "")),
            },
            "interface_count": len(interfaces),
            "requested_interface": interface,
            "resolved_interface": resolved,
            "interfaces": [
                {
                    "name": item.get("name", ""),
                    "description": item.get("description", ""),
                    "device": item.get("device", ""),
                    "ips": item.get("ips", []),
                    "is_loopback": bool(item.get("is_loopback", False)),
                }
                for item in interfaces
            ],
        }

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    def _claim_db_session(self) -> CaptureSession:
        """Enforce single active capture session across processes."""
        now = timezone.now()
        with transaction.atomic():
            active_qs = CaptureSession.objects.select_for_update().filter(is_active=True)
            for existing in active_qs:
                if existing.session_id == self._session_id:
                    continue
                if existing.owner_pid and existing.owner_pid != os.getpid() and _is_pid_alive(existing.owner_pid):
                    raise DuplicateCoordinatorError(
                        f"Capture session '{existing.session_id}' is already active under PID {existing.owner_pid}."
                    )
                if existing.owner_pid == os.getpid():
                    active_in_proc = LiveCaptureCoordinator.get_active_coordinator()
                    if active_in_proc is not None and active_in_proc is not self and active_in_proc.status in (
                        CaptureLifecycleState.STARTING,
                        CaptureLifecycleState.RUNNING,
                        CaptureLifecycleState.STOPPING,
                    ):
                        raise DuplicateCoordinatorError(
                            f"Capture session '{existing.session_id}' is already running in this process."
                        )
                # Stale crashed session from dead PID -> close cleanly
                existing.is_active = False
                existing.status = CaptureLifecycleState.ERROR
                existing.stopped_at = now
                existing.last_error = "Previous owner process terminated unexpectedly."
                existing.save()

            preflight = self.preflight_native_capture(self.interface)
            session, _ = CaptureSession.objects.update_or_create(
                session_id=self._session_id,
                defaults={
                    "capture_source": self.capture_source,
                    "status": CaptureLifecycleState.STARTING,
                    "is_active": True,
                    "stop_requested": False,
                    "owner_pid": os.getpid(),
                    "owner_host": socket.gethostname()[:128],
                    "interface_name": str(self.interface or ""),
                    "bpf_filter": self.bpf_filter,
                    "started_at": now,
                    "stopped_at": None,
                    "last_health_check_at": now,
                    "last_error": "",
                    "npcap_status": preflight["npcap_status"],
                    "inference_mode": self.inference_mode,
                    "queue_configured": self.enable_live,
                    "queue_capacity": self.queue_capacity if self.enable_live else None,
                    "worker_running": False,
                },
            )
            self._session_pk = session.pk
            return session

    def _flush_behavioral_alerts(self) -> int:
        """Drain emitted behavioral PortScan events and persist safely off the capture thread."""
        if self.portscan_detector is None:
            return 0
        events = self.portscan_detector.drain_pending_events()
        if not events:
            return 0
        rows = [
            BehavioralPortScanAlert(
                event_uuid=ev.event_uuid,
                capture_session_id=self._session_pk,
                provenance=ev.provenance,
                category=ev.category,
                source_ip=ev.source_ip,
                destination_ip=ev.destination_ip,
                distinct_port_count=ev.distinct_port_count,
                destination_ports=list(ev.destination_ports),
                window_seconds=ev.window_seconds,
                threshold=ev.threshold,
                detected_at=ev.detected_at,
            )
            for ev in events
        ]
        try:
            BehavioralPortScanAlert.objects.bulk_create(rows, ignore_conflicts=True)
            self._behavioral_alerts_persisted += len(rows)
            return len(rows)
        except Exception as exc:
            logger.debug("Non-fatal error persisting BehavioralPortScanAlert rows: %s", exc)
            return 0

    def _persist_session_state(self, *, is_active: Optional[bool] = None) -> None:
        self._flush_behavioral_alerts()
        if self._session_pk is None:
            return
        snap = self.get_status_snapshot()
        last_pkt_dt = self._last_packet_at
        if snap.get("last_packet_at"):
            try:
                last_pkt_dt = datetime.fromisoformat(snap["last_packet_at"])
            except Exception:
                pass
        hb_dt = None
        if snap.get("worker_last_heartbeat_at"):
            try:
                hb_dt = datetime.fromisoformat(snap["worker_last_heartbeat_at"])
            except Exception:
                hb_dt = None
        try:
            updates = {
                "status": snap["status"],
                "interface_name": str(snap["interface"] or ""),
                "last_packet_at": last_pkt_dt,
                "last_health_check_at": timezone.now(),
                "stopped_at": self._stopped_at,
                "packets_received": snap["packets_received"],
                "packets_accepted": snap["packets_accepted"],
                "packets_rejected": snap["packets_rejected"],
                "flows_generated": snap["flows_generated"],
                "flows_expired": snap["flows_expired"],
                "queue_depth": snap["queue_depth"],
                "queue_high_water_mark": snap["queue_high_water_mark"],
                "queue_configured": snap["queue_configured"],
                "queue_capacity": snap["queue_capacity"],
                "inference_mode": snap["inference_mode"],
                "batches_processed": snap["batches_processed"],
                "items_dequeued": snap["items_dequeued"],
                "inference_success": snap["inference_success"],
                "inference_failures": snap["inference_failures"],
                "persistence_failures": snap["persistence_failures"],
                "benign_skipped": snap["benign_skipped"],
                "detections_persisted": snap["detections_persisted"],
                "failures_count": snap["failures_count"],
                "dropped_count": snap["dropped_count"],
                "retried_count": snap["retried_count"],
                "worker_running": snap["worker_running"],
                "worker_last_heartbeat_at": hb_dt,
                "last_error": sanitize_client_error(snap["last_error"]),
            }
            if is_active is not None:
                updates["is_active"] = is_active
            CaptureSession.objects.filter(pk=self._session_pk).update(**updates)
        except Exception as exc:
            logger.debug("Non-fatal error persisting CaptureSession state: %s", exc)

    def start(self, event_logger=None) -> Dict[str, Any]:
        """Start the unified capture-to-inference pipeline."""
        if event_logger is not None:
            self._event_logger = event_logger
        with self._lock:
            if self._status == CaptureLifecycleState.RUNNING:
                return self.get_status_snapshot()
            if self._status == CaptureLifecycleState.STARTING:
                raise DuplicateCoordinatorError("Coordinator startup already in progress.")

            with LiveCaptureCoordinator._instance_lock:
                other = LiveCaptureCoordinator._active_instance
                if other is not None and other is not self and other.status in (
                    CaptureLifecycleState.STARTING,
                    CaptureLifecycleState.RUNNING,
                ):
                    raise DuplicateCoordinatorError("Another LiveCaptureCoordinator instance is already active.")
                LiveCaptureCoordinator._active_instance = self

            self._status = CaptureLifecycleState.STARTING
            self._last_error = ""
            self._started_at = timezone.now()
            self._stopped_at = None

        try:
            self._claim_db_session()

            session_inference_service = None
            if self.enable_live or self.enable_shadow:
                self._inference_service_cls.get_instance()
                if self.enable_live and hasattr(self._inference_service_cls, "create_session_snapshot"):
                    session_inference_service = self._inference_service_cls.create_session_snapshot()

            self.shadow_queue = self._queue_cls(maxsize=self.queue_capacity) if self.enable_shadow else None
            self.live_queue = self._queue_cls(maxsize=self.queue_capacity) if self.enable_live else None

            self.flow_table = self._flow_table_cls(
                inference_queue=self.shadow_queue,
                live_queue=self.live_queue,
            )

            if self.shadow_queue is not None:
                self.shadow_worker = self._shadow_worker_cls(self.shadow_queue)
                self.shadow_worker.start()

            if self.live_queue is not None:
                worker_kwargs: Dict[str, Any] = {
                    "max_batch_size": self.max_batch_size,
                    "max_wait_seconds": self.max_wait_seconds,
                    "adaptive_batching": self.adaptive_batching,
                }
                if session_inference_service is not None:
                    worker_kwargs["inference_service"] = session_inference_service
                self.live_worker = self._live_worker_cls(
                    self.live_queue,
                    **worker_kwargs,
                )
                self.live_worker.start()
                register_active_queue("default", self.live_queue)
                register_active_worker("default", self.live_worker)

            self.portscan_detector = BehavioralPortScanDetector(
                window_seconds=float(
                    getattr(settings, "PORTSCAN_WINDOW_SECONDS", DEFAULT_PORTSCAN_WINDOW_SECONDS)
                ),
                threshold=int(
                    getattr(settings, "PORTSCAN_PORT_THRESHOLD", DEFAULT_PORTSCAN_PORT_THRESHOLD)
                ),
            )
            self._behavioral_alerts_persisted = 0

            if self.capture_source == CaptureSource.NATIVE_NPCAP:
                self.engine = self._engine_cls(
                    flow_table=self.flow_table,
                    inference_queue=None,
                    shadow_worker=None,
                )
                self.engine.portscan_detector = self.portscan_detector
                self.engine.start(
                    interface=self.interface,
                    bpf_filter=self.bpf_filter,
                    prn=None,
                )
            else:
                # Synthetic lab / replay mode: start FlowTable housekeeping without Npcap sniffer
                self.engine = None
                self.flow_table.start_housekeeping()

            with self._lock:
                self._status = CaptureLifecycleState.RUNNING
            self._persist_session_state(is_active=True)
            self._start_telemetry_persistence()
            return self.get_status_snapshot()

        except CapturePermissionError as exc:
            self._handle_startup_failure(CaptureLifecycleState.PERMISSION_REQUIRED, exc)
            raise CoordinatorPermissionError(sanitize_client_error(str(exc))) from exc
        except (NpcapNotAvailableError, InterfaceNotFoundError) as exc:
            self._handle_startup_failure(CaptureLifecycleState.DEVICE_UNAVAILABLE, exc)
            raise CoordinatorDeviceError(sanitize_client_error(str(exc))) from exc
        except DuplicateCoordinatorError:
            with self._lock:
                self._status = CaptureLifecycleState.STOPPED
            LiveCaptureCoordinator.clear_active_coordinator(self)
            raise
        except Exception as exc:
            self._handle_startup_failure(CaptureLifecycleState.ERROR, exc)
            raise

    def _handle_startup_failure(self, failure_state: str, exc: Exception) -> None:
        with self._lock:
            self._status = failure_state
            self._last_error = sanitize_client_error(str(exc))
            self._stopped_at = timezone.now()
        # Clean up any workers/queues started prior to failure
        self._shutdown_components(shutdown_timeout=2.0)
        self._persist_session_state(is_active=False)
        LiveCaptureCoordinator.clear_active_coordinator(self)

    def inject_synthetic_packets(self, packets: Sequence[Any]) -> Dict[str, int]:
        """
        Inject deterministic synthetic packets into FlowTable ONLY when capture_source == 'synthetic_lab'.
        Strictly forbidden in 'native_npcap' mode.
        """
        if self.capture_source != CaptureSource.SYNTHETIC_LAB:
            raise CoordinatorError(
                f"Synthetic packet injection is forbidden when capture_source='{self.capture_source}'."
            )
        if self.status != CaptureLifecycleState.RUNNING or self.flow_table is None:
            raise CoordinatorError("Coordinator must be RUNNING in synthetic_lab mode to inject packets.")

        accepted = 0
        rejected = 0
        for pkt in packets:
            self._synthetic_packets_received += 1
            try:
                if pkt.haslayer("Raw"):
                    del pkt["Raw"]
                self.flow_table.add_packet(pkt)
                if self.portscan_detector is not None:
                    self.portscan_detector.observe_packet(pkt)
                accepted += 1
                self._last_packet_at = timezone.now()
            except Exception:
                rejected += 1
                self._packets_rejected += 1
        self._persist_session_state()
        return {"accepted": accepted, "rejected": rejected}

    def _start_telemetry_persistence(self) -> None:
        self._telemetry_stop_event.clear()
        if self._telemetry_thread is not None and self._telemetry_thread.is_alive():
            return

        def _loop():
            while not self._telemetry_stop_event.wait(timeout=1.0):
                self._persist_session_state()

        self._telemetry_thread = threading.Thread(
            target=_loop,
            name="CaptureTelemetryPersister",
            daemon=True,
        )
        self._telemetry_thread.start()

    def _stop_telemetry_persistence(self) -> None:
        self._telemetry_stop_event.set()
        t = self._telemetry_thread
        if t is not None and t.is_alive():
            t.join(timeout=1.5)
        self._telemetry_thread = None

    def _shutdown_components(self, shutdown_timeout: float = 5.0) -> bool:
        log = self._event_logger or logger
        shutdown_ok = True
        producers_stopped = True
        self._stop_telemetry_persistence()

        if self.engine is not None:
            try:
                self.engine.stop(shutdown_timeout=shutdown_timeout)
            except Exception as exc:
                log.error("Error stopping PacketCaptureEngine: %s", exc)
                shutdown_ok = False

            try:
                cap_run = getattr(self.engine, "capture_running", None)
                hk_run = getattr(self.engine, "housekeeping_running", None)
                cap_conf = getattr(self.engine, "capture_stop_confirmed", None)
                producers_stopped = (cap_run is False and hk_run is False and cap_conf is True)
            except Exception as exc:
                log.error("Error inspecting engine lifecycle properties: %s", exc)
                producers_stopped = False
                shutdown_ok = False
        elif self.flow_table is not None:
            try:
                hk_stopped = self.flow_table.stop_housekeeping(timeout=shutdown_timeout)
                if hk_stopped is False:
                    producers_stopped = False
                    shutdown_ok = False
            except Exception as exc:
                log.error("Error stopping FlowTable housekeeping: %s", exc)
                producers_stopped = False
                shutdown_ok = False

        if producers_stopped and self.flow_table is not None:
            try:
                self.flow_table.finalize_all_flows()
            except Exception as exc:
                log.error("Error finalizing FlowTable: %s", exc)
                shutdown_ok = False
        elif not producers_stopped and self.engine is not None:
            shutdown_ok = False

        for q_label, q in (("shadow queue", self.shadow_queue), ("live queue", self.live_queue)):
            if q is not None and producers_stopped:
                try:
                    q.close(discard_remaining=False)
                except Exception as exc:
                    log.error(f"Error closing {q_label}: %s", exc)
                    shutdown_ok = False

        for worker in (self.shadow_worker, self.live_worker):
            if worker is not None:
                try:
                    worker.join(timeout=shutdown_timeout)
                    if worker.is_alive():
                        log.warning(
                            "%s is still alive after join; possible incomplete shutdown.",
                            worker.__class__.__name__,
                        )
                        shutdown_ok = False
                    else:
                        log.info("%s shutdown complete.", worker.__class__.__name__)
                except Exception as exc:
                    log.error("Error joining %s: %s", worker.__class__.__name__, exc)
                    shutdown_ok = False
                try:
                    worker.get_metrics()
                except Exception as exc:
                    log.error("Failed to retrieve worker metrics: %s", exc)

        if self.live_queue is not None:
            try:
                self._last_unprocessed_remaining = int(self.live_queue.qsize())
            except Exception:
                self._last_unprocessed_remaining = 0
        self._flush_behavioral_alerts()
        if self.portscan_detector is not None:
            self.portscan_detector.reset()
        unregister_active_queue("default")
        unregister_active_worker("default")
        return shutdown_ok and producers_stopped

    def stop(self, shutdown_timeout: float = 5.0) -> Dict[str, Any]:
        """Gracefully stop capture, flush flows, drain queues, and persist final state."""
        with self._lock:
            if self._status in (CaptureLifecycleState.STOPPED, CaptureLifecycleState.STOPPING):
                return self.get_status_snapshot()
            self._status = CaptureLifecycleState.STOPPING

        clean_stop = self._shutdown_components(shutdown_timeout=shutdown_timeout)
        with self._lock:
            self._stopped_at = timezone.now()
            if clean_stop:
                self._status = CaptureLifecycleState.STOPPED
            else:
                self._status = CaptureLifecycleState.ERROR
                if not self._last_error:
                    self._last_error = "Graceful shutdown completed with warnings or remaining queued items."

        self._persist_session_state(is_active=False)
        LiveCaptureCoordinator.clear_active_coordinator(self)
        return self.get_status_snapshot()

    def is_stop_requested_in_db(self) -> bool:
        if self._session_pk is None:
            return False
        try:
            return bool(
                CaptureSession.objects.filter(pk=self._session_pk)
                .values_list("stop_requested", flat=True)
                .first()
            )
        except Exception:
            return False

    def get_active_flows_metadata(self) -> List[Dict[str, Any]]:
        if self.flow_table is None:
            return []
        with self.flow_table._lock:
            flows = list(self.flow_table._flows.values())
        return [FeatureExtractor.extract_flow_metadata(f) for f in flows]

    def get_status_snapshot(self) -> Dict[str, Any]:
        """Return safe, complete operational telemetry for REST API and logging."""
        if self.capture_source == CaptureSource.NATIVE_NPCAP and self.engine is not None:
            pkts_rx = int(getattr(self.engine, "packets_captured", 0))
            pkts_drop = int(getattr(self.engine, "packets_dropped", 0))
            pkts_acc = max(0, pkts_rx - pkts_drop)
            pkts_rej = pkts_drop
            iface = getattr(self.engine, "interface_used", None) or self.interface
            engine_last_pkt = getattr(self.engine, "last_packet_at", None)
            if isinstance(engine_last_pkt, (int, float)):
                last_pkt_dt = datetime.fromtimestamp(float(engine_last_pkt), tz=dt_timezone.utc)
            else:
                last_pkt_dt = None
        else:
            pkts_rx = int(self._synthetic_packets_received)
            pkts_rej = int(self._packets_rejected)
            pkts_acc = max(0, pkts_rx - pkts_rej)
            iface = self.interface
            last_pkt_dt = self._last_packet_at

        flows_created = 0
        flows_reaped = 0
        active_flows_count = 0
        if self.flow_table is not None:
            flows_created = int(getattr(self.flow_table, "total_flows_created", 0) or 0)
            flows_reaped = int(getattr(self.flow_table, "total_flows_reaped", 0) or 0)
            try:
                active_flows_count = len(getattr(self.flow_table, "_flows", {}))
            except Exception:
                active_flows_count = 0

        def _m(obj, key, default=0):
            if obj is None:
                return default
            val = obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)
            return default if val is None else val

        q_m = self.live_queue.get_metrics() if isinstance(self.live_queue, InferenceQueue) else None
        w_m = self.live_worker.get_metrics() if isinstance(self.live_worker, LiveInferenceWorker) else None

        hb_ts = _m(w_m, "last_heartbeat_timestamp", None)
        hb_iso = (
            datetime.fromtimestamp(float(hb_ts), tz=dt_timezone.utc).isoformat()
            if isinstance(hb_ts, (int, float))
            else None
        )
        worker_running = bool(
            isinstance(self.live_worker, LiveInferenceWorker) and self.live_worker.is_alive()
        )
        inf_success = int(_m(w_m, "inference_success", 0))
        benign_skipped = int(_m(w_m, "benign_skipped", 0))
        inf_failures = int(_m(w_m, "inference_failures", 0))
        pers_failures = int(_m(w_m, "persistence_failures", 0))

        npcap_info = self.preflight_native_capture(self.interface)["npcap_status"]

        return {
            "session_id": self._session_id,
            "capture_source": self.capture_source,
            "inference_mode": self.inference_mode,
            "status": self._status,
            "running": self._status == CaptureLifecycleState.RUNNING,
            "interface": iface,
            "started_at": self._started_at.isoformat() if self._started_at else None,
            "stopped_at": self._stopped_at.isoformat() if self._stopped_at else None,
            "last_packet_at": last_pkt_dt.isoformat() if last_pkt_dt else None,
            "last_health_check_at": timezone.now().isoformat(),
            "captured_packets": pkts_rx,
            "packets_received": pkts_rx,
            "packets_accepted": pkts_acc,
            "packets_rejected": pkts_rej,
            "captured_bytes": int(getattr(self.engine, "bytes_captured", 0) or 0) if self.engine else 0,
            "flows_generated": flows_created,
            "flows_expired": flows_reaped,
            "active_flows": active_flows_count,
            "queue_configured": isinstance(self.live_queue, InferenceQueue),
            "queue_capacity": self.live_queue.maxsize if isinstance(self.live_queue, InferenceQueue) else None,
            "queue_depth": int(_m(q_m, "current_depth", 0)),
            "queue_high_water_mark": int(_m(q_m, "max_depth", 0)),
            "dropped_count": int(_m(q_m, "dropped_count", 0)),
            "batches_processed": int(_m(w_m, "batches_processed", 0)),
            "items_dequeued": int(_m(w_m, "items_dequeued", 0)),
            "inference_success": inf_success + benign_skipped,
            "inference_failures": inf_failures,
            "persistence_failures": pers_failures,
            "benign_skipped": benign_skipped,
            "detections_persisted": int(_m(w_m, "detections_persisted", 0)),
            "behavioral_portscan_alerts": self._behavioral_alerts_persisted,
            "failures_count": inf_failures + pers_failures,
            "retried_count": int(_m(w_m, "total_retried", 0)),
            "worker_running": worker_running,
            "worker_last_heartbeat_at": hb_iso,
            "unprocessed_remaining": self._last_unprocessed_remaining,
            "last_error": sanitize_client_error(self._last_error),
            "npcap_status": npcap_info,
            "metrics_available": True,
        }
