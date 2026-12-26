"""
Django management command to supervise the unified LiveCaptureCoordinator.

Supports:
- Explicit interface selection (--interface)
- Explicit capture source (--source: native_npcap | synthetic_lab)
- Bounded duration (--duration)
- Non-capturing preflight check (--preflight)
- Graceful Ctrl+C and REST stop_requested shutdown
"""

import json
import logging
import os
import time
from typing import Optional

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connections
from django.db.migrations.executor import MigrationExecutor

from machine_learning.inference_service import InferenceService
from machine_learning.live_worker import LiveInferenceWorker
from machine_learning.shadow_worker import ShadowInferenceWorker
from network.capture.flow_table import FlowTable
from network.capture.inference_queue import InferenceQueue
from network.capture.packet_capture import PacketCaptureEngine
from network.live_capture_coordinator import (
    CoordinatorDeviceError,
    CoordinatorError,
    CoordinatorPermissionError,
    DuplicateCoordinatorError,
    LiveCaptureCoordinator,
)
from network.models import CaptureSource

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run the unified live-detection capture coordinator."

    def add_arguments(self, parser):
        parser.add_argument(
            "--interface",
            type=str,
            help="Network interface name or description to capture on (required for live native capture unless preflight).",
        )
        parser.add_argument(
            "--source",
            type=str,
            default=CaptureSource.NATIVE_NPCAP,
            choices=[CaptureSource.NATIVE_NPCAP, CaptureSource.SYNTHETIC_LAB],
            help="Capture source: native_npcap (default) or synthetic_lab.",
        )
        parser.add_argument(
            "--bpf-filter",
            type=str,
            default="ip or ip6",
            help="BPF filter string for packet capture (default: 'ip or ip6').",
        )
        parser.add_argument(
            "--duration",
            type=int,
            default=0,
            help="Run for a fixed number of seconds (0 = run until interrupted).",
        )
        parser.add_argument(
            "--shutdown-timeout",
            type=int,
            default=5,
            help="Seconds to wait for workers to join during shutdown.",
        )
        parser.add_argument(
            "--preflight",
            action="store_true",
            help="Perform native Npcap & interface preflight without starting packet capture.",
        )
        parser.add_argument(
            "--cloud-url",
            type=str,
            default=os.getenv("CYBERKAVACH_CLOUD_URL", ""),
            help="Optional HTTPS base URL of deployed CyberKavach backend to forward events (reads CYBERKAVACH_SENSOR_TOKEN from env).",
        )
        parser.add_argument(
            "--sensor-id",
            type=str,
            default=os.getenv("CYBERKAVACH_SENSOR_ID", getattr(settings, "DEFAULT_SENSOR_ID", "sensor-primary-lan")),
            help="Sensor identifier sent when forwarding telemetry to --cloud-url.",
        )
        parser.add_argument(
            "--push-interval",
            type=float,
            default=3.0,
            help="Seconds between HTTPS pushes when --cloud-url is set (default: 3.0).",
        )

    def handle(self, *args, **options):
        if options.get("preflight"):
            preflight = LiveCaptureCoordinator.preflight_native_capture(options.get("interface"))
            self.stdout.write(json.dumps(preflight, indent=2))
            return

        shadow_enabled = bool(
            settings.ML_INFERENCE_ENABLED and getattr(settings, "ML_SHADOW_MODE_ENABLED", False)
        )
        live_enabled = bool(
            settings.ML_INFERENCE_ENABLED and getattr(settings, "ML_LIVE_MODE_ENABLED", False)
        )
        logger.info("Inference mode: shadow=%s, live=%s", shadow_enabled, live_enabled)

        if live_enabled:
            executor = MigrationExecutor(connections["default"], progress_callback=None)
            targets = executor.loader.graph.leaf_nodes("detection")
            plan = executor.migration_plan(targets)
            if plan:
                pending = ", ".join(f"{m.app_label}.{m.name}" for m, _ in plan)
                raise CommandError(
                    f"Live mode requires pending detection migrations or dependencies: {pending}. "
                    "Apply them before running live detection."
                )

        capture_source = options.get("source") or CaptureSource.NATIVE_NPCAP
        raw_interface = options.get("interface")
        bpf_filter = options.get("bpf_filter") or "ip or ip6"
        shutdown_timeout = int(options.get("shutdown_timeout", 5))
        duration = int(options.get("duration", 0))

        if capture_source == CaptureSource.NATIVE_NPCAP:
            iface_query = (raw_interface or "").strip()
            if not iface_query:
                raise CommandError(
                    "Native capture (--source native_npcap) requires a non-empty --interface. "
                    "Run with --preflight to list and verify available interfaces."
                )
            available = PacketCaptureEngine.list_interfaces()
            if isinstance(available, list):
                query_lower = iface_query.lower()
                matched = next(
                    (
                        item for item in available
                        if (
                            (item.get("name") or "").lower() == query_lower
                            or (item.get("description") or "").lower() == query_lower
                            or (item.get("win_name") or "").lower() == query_lower
                            or (item.get("device") or "").lower() == query_lower
                            or (item.get("guid") and str(item.get("guid")).lower() == query_lower)
                        )
                    ),
                    None,
                )
                if matched is None:
                    raise CommandError(
                        f"Requested native capture interface '{iface_query}' could not be resolved "
                        "among available interfaces. Run with --preflight to inspect valid interfaces."
                    )
                resolved = PacketCaptureEngine.resolve_interface(iface_query)
                interface = resolved if isinstance(resolved, str) and resolved else matched.get("device")
            else:
                resolved = PacketCaptureEngine.resolve_interface(iface_query)
                if not resolved:
                    raise CommandError(
                        f"Requested native capture interface '{iface_query}' could not be resolved."
                    )
                interface = resolved
            if not interface:
                raise CommandError(
                    f"Requested native capture interface '{iface_query}' resolved to an empty device."
                )
        else:
            interface = raw_interface

        coordinator: Optional[LiveCaptureCoordinator] = None
        forwarder = None
        cloud_url = (options.get("cloud_url") or "").strip()
        sensor_id = (options.get("sensor_id") or getattr(settings, "DEFAULT_SENSOR_ID", "sensor-primary-lan")).strip()
        push_interval = float(options.get("push_interval") or 3.0)
        try:
            coordinator = LiveCaptureCoordinator(
                capture_source=capture_source,
                interface=interface,
                bpf_filter=bpf_filter,
                enable_live_worker=live_enabled,
                enable_shadow_worker=shadow_enabled,
                engine_cls=PacketCaptureEngine,
                flow_table_cls=FlowTable,
                queue_cls=InferenceQueue,
                live_worker_cls=LiveInferenceWorker,
                shadow_worker_cls=ShadowInferenceWorker,
                inference_service_cls=InferenceService,
            )
            snapshot = coordinator.start(event_logger=logger)
            if cloud_url:
                from network.sensor_forwarder import CloudSensorForwarder

                sensor_token = os.getenv("CYBERKAVACH_SENSOR_TOKEN", "").strip()
                forwarder = CloudSensorForwarder(
                    cloud_url=cloud_url,
                    sensor_id=sensor_id,
                    token=sensor_token,
                    session_id=snapshot["session_id"],
                    push_interval=push_interval,
                )
                forwarder.start()
            logger.info(
                "LiveCaptureCoordinator started: session=%s source=%s interface=%s",
                snapshot["session_id"],
                snapshot["capture_source"],
                snapshot["interface"],
            )

            if duration > 0:
                logger.info("Running for %d seconds...", duration)
                time.sleep(duration)
            else:
                logger.info("Running until interrupted (Ctrl-C) or REST stop request.")
                while True:
                    time.sleep(1)
                    coordinator._persist_session_state()
                    if coordinator.is_stop_requested_in_db():
                        logger.info("Stop requested via CaptureSession – initiating graceful shutdown.")
                        break

        except KeyboardInterrupt:
            logger.info("KeyboardInterrupt received – initiating graceful shutdown.")
        except (CoordinatorPermissionError, CoordinatorDeviceError, DuplicateCoordinatorError, CoordinatorError, ValueError) as exc:
            raise CommandError(str(exc)) from exc
        finally:
            if coordinator is not None:
                final_snap = coordinator.stop(shutdown_timeout=shutdown_timeout)
                if forwarder is not None:
                    forwarder.stop()
                if final_snap["status"] == "STOPPED":
                    logger.info("Live detection command shutdown complete.")
                else:
                    logger.error("Live detection command shutdown incomplete.")
