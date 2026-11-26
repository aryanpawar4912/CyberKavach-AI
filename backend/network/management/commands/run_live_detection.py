# """
# Django management command to run live detection capture.
# Implements strict ownership of ShadowInferenceWorker and LiveInferenceWorker
# and a graceful shutdown sequence.
# """

import logging
import time
from typing import Optional

from django.core.management.base import BaseCommand, CommandError
from django.conf import settings

# Component imports – absolute imports resolve under the backend package
from network.capture.packet_capture import PacketCaptureEngine
from network.capture.flow_table import FlowTable
from network.capture.inference_queue import InferenceQueue
from machine_learning.shadow_worker import ShadowInferenceWorker
from machine_learning.live_worker import LiveInferenceWorker
from machine_learning.inference_service import InferenceService

# Migration check utilities
from django.db import connections
from django.db.migrations.executor import MigrationExecutor

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run the live‑detection data pipeline (packet capture, flow table, optional inference)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--interface",
            type=str,
            help="Network interface name or description to capture on (default: auto‑select).",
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

    def handle(self, *args, **options):
        # Determine enabled inference modes
        # Determine enabled inference modes based on settings flags.
        # The original implementation required a separate ML_INFERENCE_ENABLED flag, but the
        # test suite toggles ML_SHADOW_MODE_ENABLED and ML_LIVE_MODE_ENABLED directly.
        # We consider a mode enabled when its specific flag is True.
        # Determine enabled inference modes based on settings flags.
        shadow_enabled = (
            settings.ML_INFERENCE_ENABLED
            and settings.ML_SHADOW_MODE_ENABLED
        )
        live_enabled = (
            settings.ML_INFERENCE_ENABLED
            and getattr(settings, "ML_LIVE_MODE_ENABLED", False)
        )

        logger.info("Inference mode: shadow=%s, live=%s", shadow_enabled, live_enabled)

        # Track components for cleanup
        shadow_worker: Optional[ShadowInferenceWorker] = None
        live_worker: Optional[LiveInferenceWorker] = None
        shadow_queue: Optional[InferenceQueue] = None
        live_queue: Optional[InferenceQueue] = None
        flow_table: Optional[FlowTable] = None
        engine: Optional[PacketCaptureEngine] = None
        workers_started = []
        shutdown_success = True
        engine_stop_failed = False
        capture_running = None
        housekeeping_running = None
        capture_confirmed = None
        producers_confirmed_stopped = False

        try:
            # -----------------------------------------------------------
            # Migration pre‑flight (only when live persistence is required)
            # -----------------------------------------------------------
            if live_enabled:
                executor = MigrationExecutor(
                    connections["default"],
                    progress_callback=None,
                )
                # Gather unapplied migrations for the detection app (including dependencies)
                targets = executor.loader.graph.leaf_nodes("detection")
                plan = executor.migration_plan(targets)

                if plan:
                    pending = ", ".join(
                        f"{migration.app_label}.{migration.name}"
                        for migration, _ in plan
                    )
                    raise CommandError(
                        f"Live mode requires pending detection migrations or dependencies: {pending}. "
                        "Apply them before running live detection."
                    )

            # -----------------------------------------------------------
            # Inference model readiness (if any inference is enabled)
            # -----------------------------------------------------------
            if shadow_enabled or live_enabled:
                try:
                    # Ensure the inference service is accessed (singleton instance)
                    InferenceService.get_instance()
                except Exception as exc:
                    raise CommandError(f"Inference model could not be loaded: {exc}")


            # -----------------------------------------------------------
            # Queue creation (bounded, thread‑safe)
            # -----------------------------------------------------------
            if shadow_enabled and live_enabled:
                # Independent queues for each inference mode
                shadow_queue = InferenceQueue()
                live_queue = InferenceQueue()
            elif shadow_enabled:
                shadow_queue = InferenceQueue()
                live_queue = None
            elif live_enabled:
                live_queue = InferenceQueue()
                shadow_queue = None
            else:
                # No inference modes enabled: keep queues as None
                shadow_queue = None
                live_queue = None
                        
            # -----------------------------------------------------------
            # FlowTable construction – pass the appropriate queues
            # -----------------------------------------------------------
            flow_table = FlowTable(
                inference_queue=shadow_queue,
                live_queue=live_queue,
            )

            # -----------------------------------------------------------
            # PacketCaptureEngine – must NOT receive a worker reference
            # -----------------------------------------------------------
            engine = PacketCaptureEngine(
                flow_table=flow_table,
                inference_queue=None,
                shadow_worker=None,
            )

            # -----------------------------------------------------------
            # Worker construction and startup (owned by the command)
            # -----------------------------------------------------------
            if shadow_enabled and shadow_queue is not None:
                shadow_worker = ShadowInferenceWorker(shadow_queue)
                shadow_worker.start()
                workers_started.append(shadow_worker)
                logger.info("ShadowInferenceWorker started.")

            if live_enabled and live_queue is not None:
                live_worker = LiveInferenceWorker(live_queue)
                live_worker.start()
                workers_started.append(live_worker)
                logger.info("LiveInferenceWorker started.")

            # -----------------------------------------------------------
            # Start packet capture (last step)
            # -----------------------------------------------------------
            engine.start(
                interface=options.get("interface"),
                bpf_filter=options.get("bpf_filter"),
                prn=None,
            )
            logger.info("PacketCaptureEngine started.")

            # -----------------------------------------------------------
            # Run for the requested duration, or until KeyboardInterrupt
            # -----------------------------------------------------------
            duration = int(options.get("duration", 0))
            if duration > 0:
                logger.info("Running for %d seconds...", duration)
                time.sleep(duration)
            else:
                logger.info("Running until interrupted (Ctrl‑C).")
                try:
                    while True:
                        time.sleep(1)
                except KeyboardInterrupt:
                    logger.info("KeyboardInterrupt received – initiating graceful shutdown.")

        except KeyboardInterrupt:
            logger.info("KeyboardInterrupt received – beginning graceful shutdown.")
        except Exception as exc:
            logger.exception("Unexpected error during live‑detection run: %s", exc)
            raise
        finally:
            # -----------------------------------------------------------
            # Graceful shutdown sequence (failure-aware & state-driven)
            # -----------------------------------------------------------
            shutdown_timeout = int(options.get("shutdown_timeout", 5))

            # 1. Stop PacketCaptureEngine
            if engine:
                try:
                    engine.stop(shutdown_timeout=shutdown_timeout)
                except Exception as exc:
                    logger.error("Error stopping PacketCaptureEngine: %s", exc)
                    shutdown_success = False
                    engine_stop_failed = True

                # Inspect lifecycle properties safely
                try:
                    capture_running = getattr(engine, "capture_running", None)
                    housekeeping_running = getattr(engine, "housekeeping_running", None)
                    capture_confirmed = getattr(engine, "capture_stop_confirmed", None)
                except Exception as exc:
                    logger.error("Error inspecting engine lifecycle properties: %s", exc)
                    capture_running = None
                    housekeeping_running = None
                    capture_confirmed = None

                # Positively confirmed stopped requires:
                # capture_running is False, housekeeping_running is False, capture_confirmed is True
                producers_confirmed_stopped = (
                    capture_running is False
                    and housekeeping_running is False
                    and capture_confirmed is True
                )
                if not engine_stop_failed and producers_confirmed_stopped:
                    logger.info("PacketCaptureEngine stopped.")
            else:
                # Engine was never instantiated
                producers_confirmed_stopped = True

            # 2. Finalize FlowTable (only if producers are confirmed stopped)
            if producers_confirmed_stopped and flow_table:
                try:
                    final_report = flow_table.finalize_all_flows()
                    logger.info("FlowTable finalization report: %s", final_report)
                except Exception as exc:
                    logger.error("Error finalizing FlowTable: %s", exc)
                    shutdown_success = False
            elif not producers_confirmed_stopped and engine:
                logger.error(
                    "Producers not confirmed stopped (capture_running=%s, housekeeping_running=%s, capture_stop_confirmed=%s). "
                    "Skipping flow finalization.",
                    capture_running,
                    housekeeping_running,
                    capture_confirmed,
                )
                shutdown_success = False

            # 3. Close queues (only if producers are confirmed stopped)
            if producers_confirmed_stopped:
                if shadow_queue:
                    try:
                        shadow_queue.close(discard_remaining=False)
                        logger.info("Shadow inference queue closed (discard_remaining=False).")
                    except Exception as exc:
                        logger.error("Error closing shadow queue: %s", exc)
                        shutdown_success = False
                if live_queue and live_queue is not shadow_queue:
                    try:
                        live_queue.close(discard_remaining=False)
                        logger.info("Live inference queue closed (discard_remaining=False).")
                    except Exception as exc:
                        logger.error("Error closing live queue: %s", exc)
                        shutdown_success = False
            elif not producers_confirmed_stopped and engine:
                logger.error(
                    "Producers not confirmed stopped. Skipping queue closure to retain queues safely."
                )
                shutdown_success = False

            # 4. Join workers – always attempt, regardless of earlier failures
            for worker in workers_started:
                try:
                    worker.join(timeout=shutdown_timeout)
                    alive = worker.is_alive()
                    if alive:
                        logger.warning(
                            "%s is still alive after join; possible incomplete shutdown.",
                            worker.__class__.__name__,
                        )
                        shutdown_success = False
                    else:
                        logger.info("%s shutdown complete.", worker.__class__.__name__)
                except Exception as exc:
                    logger.error("Error joining %s: %s", worker.__class__.__name__, exc)
                    shutdown_success = False

            # 5. Collect worker metrics (best-effort, do not affect overall status)
            if shadow_worker:
                try:
                    logger.info("Shadow worker metrics: %s", shadow_worker.get_metrics())
                except Exception as exc:
                    logger.error("Failed to retrieve shadow worker metrics: %s", exc)
            if live_worker:
                try:
                    logger.info("Live worker metrics: %s", live_worker.get_metrics())
                except Exception as exc:
                    logger.error("Failed to retrieve live worker metrics: %s", exc)

            # Final status: exactly one log decision
            if shutdown_success and producers_confirmed_stopped:
                logger.info("Live detection command shutdown complete.")
            else:
                logger.error("Live detection command shutdown incomplete.")
