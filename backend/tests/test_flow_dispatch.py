"""
Unit and integration tests for CyberKavach AI Phase 5.3.3.3:
Flow Finalization and Snapshot Dispatch.

Verifies:
1. Idle-expired flow detached and dispatched exactly once.
2. Active-timeout flow detached and dispatched exactly once.
3. TCP FIN/RST flow finalization and dispatch.
4. Capacity eviction dispatch.
5. Missing flow handling and failure accounting.
6. Queue-full overflow backpressure without blocking packet processing.
7. Snapshot feature values matching the existing FeatureExtractor contract.
8. FlowTable lock released before feature extraction and queue insertion.
9. Concurrent packet updates and flow finalization.
10. Repeated engine start/stop without orphan threads.
11. No duplicate dispatch during overlapping housekeeping and packet-triggered finalization.
"""

import os
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from scapy.all import IP, TCP, UDP, ICMP

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

try:
    from backend.machine_learning.inference_service import InferenceService
    from backend.network.capture.feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor
    from backend.network.capture.flow_snapshot import FlowSnapshot
    from backend.network.capture.flow_table import FlowNotFoundError, FlowRecord, FlowTable, _DetachedFlowSource
    from backend.network.capture.inference_queue import InferenceQueue, QueueClosedError
    from backend.network.capture.packet_capture import PacketCaptureEngine
    SNIFFER_PATCH_TARGET = "backend.network.capture.packet_capture.AsyncSniffer"
except ModuleNotFoundError:
    from machine_learning.inference_service import InferenceService
    from network.capture.feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor
    from network.capture.flow_snapshot import FlowSnapshot
    from network.capture.flow_table import FlowNotFoundError, FlowRecord, FlowTable, _DetachedFlowSource
    from network.capture.inference_queue import InferenceQueue, QueueClosedError
    from network.capture.packet_capture import PacketCaptureEngine
    SNIFFER_PATCH_TARGET = "network.capture.packet_capture.AsyncSniffer"


class TestFlowFinalizationAndDispatch(unittest.TestCase):
    """Test suite for FlowTable detachment and InferenceQueue dispatch."""

    def setUp(self):
        self.queue = InferenceQueue(maxsize=1000)
        self.flow_table = FlowTable(
            idle_timeout=2.0,
            active_timeout=10.0,
            fin_timeout=0.5,
            max_flows=10,
            inference_queue=self.queue,
        )

    def tearDown(self):
        if self.flow_table._housekeeping_thread and self.flow_table._housekeeping_thread.is_alive():
            self.flow_table.stop_housekeeping(timeout=1.0)
        if not self.queue.is_closed:
            self.queue.close(discard_remaining=True)

    def _create_tcp_packet(
        self,
        src_ip: str = "192.168.1.10",
        src_port: int = 54321,
        dst_ip: str = "10.0.0.1",
        dst_port: int = 80,
        flags: str = "S",
        window: int = 64240,
        pkt_time: float = 100.0,
        pkt_len: int = 60,
        payload_len: int = 0,
    ):
        pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags=flags, window=window)
        pkt.time = float(pkt_time)
        pkt._payload_len = int(payload_len)
        return pkt

    def test_idle_expiration_dispatch_once(self):
        """Idle-expired flow must be detached and dispatched to InferenceQueue exactly once."""
        t0 = 100.0
        pkt = self._create_tcp_packet(pkt_time=t0)
        self.flow_table.add_packet(pkt)
        self.assertEqual(self.flow_table.active_count(), 1)
        self.assertEqual(self.queue.qsize(), 0)

        # Before idle timeout (idle_timeout = 2.0s): must not reap or dispatch
        reaped_early = self.flow_table.reap_expired_flows(current_time=t0 + 1.0)
        self.assertEqual(len(reaped_early), 0)
        self.assertEqual(self.flow_table.active_count(), 1)
        self.assertEqual(self.queue.qsize(), 0)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 0)

        # After idle timeout: must reap and dispatch exactly once
        reaped = self.flow_table.reap_expired_flows(current_time=t0 + 2.5)
        self.assertEqual(len(reaped), 1)
        self.assertEqual(self.flow_table.active_count(), 0)
        self.assertEqual(self.queue.qsize(), 1)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)

        snapshot = self.queue.dequeue(timeout=0)
        self.assertIsNotNone(snapshot)
        self.assertIsInstance(snapshot, FlowSnapshot)
        self.assertEqual(snapshot.destination_port, 80)
        self.assertEqual(snapshot.total_fwd_packets, 1)

        # Subsequent reap must find nothing and never dispatch again
        reaped_again = self.flow_table.reap_expired_flows(current_time=t0 + 5.0)
        self.assertEqual(len(reaped_again), 0)
        self.assertEqual(self.queue.qsize(), 0)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)

    def test_active_timeout_dispatch_once(self):
        """Active-timeout flow must be reaped and dispatched once even if continuously active."""
        t0 = 100.0
        # Send packets over 12 seconds with inter-packet gap < idle_timeout (2.0s)
        for sec in range(12):
            pkt = self._create_tcp_packet(pkt_time=t0 + sec, flags="A")
            self.flow_table.add_packet(pkt)

        self.assertEqual(self.flow_table.active_count(), 1)
        self.assertEqual(self.queue.qsize(), 0)

        # At t0 + 11.5s, duration is 11.5s > active_timeout (10.0s)
        reaped = self.flow_table.reap_expired_flows(current_time=t0 + 11.5)
        self.assertEqual(len(reaped), 1)
        self.assertEqual(self.flow_table.active_count(), 0)
        self.assertEqual(self.queue.qsize(), 1)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)

        snapshot = self.queue.dequeue(timeout=0)
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.total_fwd_packets, 12)

        # Subsequent reap finds nothing
        reaped_next = self.flow_table.reap_expired_flows(current_time=t0 + 15.0)
        self.assertEqual(len(reaped_next), 0)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)

    def test_fin_rst_flow_finalization_and_dispatch(self):
        """Flow with TCP FIN/RST must terminate and dispatch after fin_timeout."""
        t0 = 100.0
        pkt_syn = self._create_tcp_packet(pkt_time=t0, flags="S")
        flow = self.flow_table.add_packet(pkt_syn)
        self.assertFalse(flow.is_terminated)

        # FIN packet arrives
        pkt_fin = self._create_tcp_packet(pkt_time=t0 + 0.1, flags="FA")
        flow = self.flow_table.add_packet(pkt_fin)
        self.assertTrue(flow.is_terminated)

        # Before fin_timeout (fin_timeout = 0.5s): not reaped
        reaped_early = self.flow_table.reap_expired_flows(current_time=t0 + 0.3)
        self.assertEqual(len(reaped_early), 0)
        self.assertEqual(self.queue.qsize(), 0)

        # After fin_timeout: reaped and dispatched
        reaped = self.flow_table.reap_expired_flows(current_time=t0 + 0.7)
        self.assertEqual(len(reaped), 1)
        self.assertEqual(self.flow_table.active_count(), 0)
        self.assertEqual(self.queue.qsize(), 1)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)

        snapshot = self.queue.dequeue(timeout=0)
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.destination_port, 80)
        self.assertEqual(snapshot.total_fwd_packets, 2)

    def test_capacity_eviction_dispatch(self):
        """Oldest flow evicted by memory capacity limit must be dispatched to InferenceQueue."""
        bounded_queue = InferenceQueue(maxsize=100)
        bounded_table = FlowTable(max_flows=2, inference_queue=bounded_queue)

        # Flow 1 at t=100.0
        pkt1 = self._create_tcp_packet(src_port=1001, pkt_time=100.0)
        bounded_table.add_packet(pkt1)

        # Flow 2 at t=101.0
        pkt2 = self._create_tcp_packet(src_port=1002, pkt_time=101.0)
        bounded_table.add_packet(pkt2)

        self.assertEqual(bounded_table.active_count(), 2)
        self.assertEqual(bounded_queue.qsize(), 0)
        self.assertEqual(bounded_table.total_flows_evicted, 0)

        # Flow 3 at t=102.0: triggers eviction of oldest Flow 1 (src_port=1001)
        pkt3 = self._create_tcp_packet(src_port=1003, pkt_time=102.0)
        bounded_table.add_packet(pkt3)

        self.assertEqual(bounded_table.active_count(), 2)
        self.assertEqual(bounded_table.total_flows_evicted, 1)
        self.assertEqual(bounded_table.total_snapshots_dispatched, 1)
        self.assertEqual(bounded_queue.qsize(), 1)

        snapshot = bounded_queue.dequeue(timeout=0)
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.destination_port, 80)

        # Flow 1 must no longer exist in table
        self.assertIsNone(bounded_table.get_flow("192.168.1.10", 1001, "10.0.0.1", 80, 6))
        # Flow 2 and Flow 3 exist
        self.assertIsNotNone(bounded_table.get_flow("192.168.1.10", 1002, "10.0.0.1", 80, 6))
        self.assertIsNotNone(bounded_table.get_flow("192.168.1.10", 1003, "10.0.0.1", 80, 6))

    def test_missing_flow_handling(self):
        """Finalizing or copying a non-existent flow raises FlowNotFoundError and updates failure counters."""
        missing_key = (("10.99.99.1", 9999), ("10.99.99.2", 80), 6)

        # 1. finalize_flow raises FlowNotFoundError and records failure
        with self.assertRaises(FlowNotFoundError) as ctx:
            self.flow_table.finalize_flow(missing_key)
        self.assertEqual(ctx.exception.key, missing_key)
        self.assertEqual(self.flow_table.total_snapshots_failed, 1)
        self.assertEqual(self.queue.qsize(), 0)

        # 2. copy_for_snapshot raises FlowNotFoundError
        with self.assertRaises(FlowNotFoundError) as ctx2:
            self.flow_table.copy_for_snapshot(missing_key)
        self.assertEqual(ctx2.exception.key, missing_key)

    def test_queue_overflow_nonblocking(self):
        """Full queue drops incoming snapshot without blocking or failing packet processing."""
        tiny_queue = InferenceQueue(maxsize=1)
        tiny_table = FlowTable(max_flows=2, inference_queue=tiny_queue)

        # Fill the queue to maximum capacity
        pkt_init = self._create_tcp_packet(src_port=1001, pkt_time=100.0)
        tiny_table.add_packet(pkt_init)
        tiny_table.finalize_flow(pkt_init[IP].src, pkt_init[TCP].sport, pkt_init[IP].dst, pkt_init[TCP].dport, 6)
        self.assertEqual(tiny_queue.qsize(), 1)
        self.assertEqual(tiny_table.total_snapshots_dispatched, 1)
        self.assertEqual(tiny_table.total_snapshots_dropped, 0)

        # Add two more flows to fill table
        pkt2 = self._create_tcp_packet(src_port=2001, pkt_time=200.0)
        tiny_table.add_packet(pkt2)
        pkt3 = self._create_tcp_packet(src_port=3001, pkt_time=201.0)
        tiny_table.add_packet(pkt3)

        # Add 4th flow: forces capacity eviction of flow 2, but tiny_queue is FULL (maxsize=1)
        pkt4 = self._create_tcp_packet(src_port=4001, pkt_time=202.0)
        t_start = time.monotonic()
        result_flow = tiny_table.add_packet(pkt4)
        t_elapsed = time.monotonic() - t_start

        # Execution must be non-blocking (< 0.1s)
        self.assertLess(t_elapsed, 0.1)
        self.assertIsNotNone(result_flow)

        # Drop counter incremented, dispatched remains 1
        self.assertEqual(tiny_table.total_snapshots_dropped, 1)
        self.assertEqual(tiny_table.total_snapshots_dispatched, 1)
        self.assertEqual(tiny_table.total_flows_evicted, 1)

    def test_snapshot_features_contract(self):
        """Dispatched FlowSnapshot matches FeatureExtractor contract and passes InferenceService validation."""
        t0 = 100.0
        # Fwd packet
        pkt_fwd = self._create_tcp_packet(
            src_ip="192.168.1.50",
            src_port=50000,
            dst_ip="10.0.0.1",
            dst_port=443,
            flags="S",
            window=65535,
            pkt_time=t0,
            pkt_len=100,
            payload_len=60,
        )
        self.flow_table.add_packet(pkt_fwd)

        # Bwd packet
        pkt_bwd = self._create_tcp_packet(
            src_ip="10.0.0.1",
            src_port=443,
            dst_ip="192.168.1.50",
            dst_port=50000,
            flags="SA",
            window=32768,
            pkt_time=t0 + 0.5,
            pkt_len=80,
            payload_len=40,
        )
        self.flow_table.add_packet(pkt_bwd)

        canonical_key = self.flow_table._build_canonical_key(
            "192.168.1.50", 50000, "10.0.0.1", 443, 6
        )
        # Detach and dispatch via finalize_flow
        snapshot = self.flow_table.finalize_flow(canonical_key)

        self.assertEqual(snapshot.destination_port, 443)
        self.assertAlmostEqual(snapshot.flow_duration, 500000.0)
        self.assertEqual(snapshot.total_fwd_packets, 1)
        self.assertEqual(snapshot.total_bwd_packets, 1)
        self.assertAlmostEqual(snapshot.total_len_fwd_packets, 60.0)
        self.assertAlmostEqual(snapshot.flow_iat_mean, 500000.0)
        self.assertEqual(snapshot.init_win_bytes_fwd, 65535)
        self.assertEqual(snapshot.syn_flag_count, 2)

        # Verify DataFrame conversion and validation
        df = snapshot.to_dataframe()
        self.assertListEqual(list(df.columns), BENCHMARK_8_FEATURES)
        svc = InferenceService()
        svc.validate_features(df)

    def test_lock_released_before_feature_extraction_and_enqueue(self):
        """FlowTable lock must NOT be held during feature extraction or queue insertion."""
        lock_status_at_feature_extraction = []
        lock_status_at_enqueue = []

        orig_extract = FeatureExtractor.extract_flow_features
        orig_enqueue = self.queue.enqueue

        def wrapped_extract(flow_source):
            lock_status_at_feature_extraction.append(self.flow_table._lock.locked())
            # Verify another thread can acquire lock without deadlock
            acquired = self.flow_table._lock.acquire(blocking=False)
            if acquired:
                self.flow_table._lock.release()
            lock_status_at_feature_extraction.append(acquired)
            return orig_extract(flow_source)

        def wrapped_enqueue(snapshot):
            lock_status_at_enqueue.append(self.flow_table._lock.locked())
            acquired = self.flow_table._lock.acquire(blocking=False)
            if acquired:
                self.flow_table._lock.release()
            lock_status_at_enqueue.append(acquired)
            return orig_enqueue(snapshot)

        pkt = self._create_tcp_packet(pkt_time=100.0)
        self.flow_table.add_packet(pkt)

        with patch.object(FeatureExtractor, "extract_flow_features", side_effect=wrapped_extract), \
             patch.object(self.queue, "enqueue", side_effect=wrapped_enqueue):
            self.flow_table.reap_expired_flows(current_time=110.0)

        # Assert lock was NOT held during feature extraction
        self.assertEqual(len(lock_status_at_feature_extraction), 2)
        self.assertFalse(lock_status_at_feature_extraction[0])  # ft._lock.locked() was False
        self.assertTrue(lock_status_at_feature_extraction[1])   # ft._lock could be acquired

        # Assert lock was NOT held during enqueue
        self.assertEqual(len(lock_status_at_enqueue), 2)
        self.assertFalse(lock_status_at_enqueue[0])  # ft._lock.locked() was False
        self.assertTrue(lock_status_at_enqueue[1])   # ft._lock could be acquired

    def test_concurrent_packet_updates_and_finalization(self):
        """Concurrent packet ingestion and expiration reaping must maintain data integrity without duplicates."""
        n_producers = 4
        packets_per_producer = 50
        errors = []

        def producer(thread_id: int):
            try:
                for i in range(packets_per_producer):
                    port = 10000 + (i % 10)  # 10 flows per thread
                    pkt = self._create_tcp_packet(
                        src_ip=f"10.0.{thread_id}.1",
                        src_port=port,
                        pkt_time=time.time(),
                    )
                    self.flow_table.add_packet(pkt)
                    time.sleep(0.001)
            except Exception as e:
                errors.append(e)

        def reaper():
            try:
                for _ in range(20):
                    self.flow_table.reap_expired_flows(current_time=time.time() + 10.0)
                    time.sleep(0.005)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=producer, args=(i,)) for i in range(n_producers)]
        threads.append(threading.Thread(target=reaper))

        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(errors, [])
        # Final sweep
        self.flow_table.reap_expired_flows(current_time=time.time() + 100.0)
        self.assertEqual(self.flow_table.active_count(), 0)

        metrics = self.flow_table.get_metrics()
        self.assertEqual(metrics["active_flows"], 0)
        self.assertEqual(
            metrics["total_flows_reaped"] + metrics["total_flows_evicted"],
            metrics["snapshots_dispatched"] + metrics["snapshots_dropped"] + metrics["snapshots_failed"],
        )

    def test_repeated_engine_start_stop_no_thread_leak(self):
        """Repeated PacketCaptureEngine start/stop cycles must not leak threads or leave orphan workers."""
        engine = PacketCaptureEngine(flow_table=self.flow_table, inference_queue=self.queue)
        mock_sniffer = MagicMock()
        mock_sniffer.exception = None
        mock_sniffer.thread.is_alive.return_value = False
        mock_sniffer.running = False

        for cycle in range(5):
            with patch(SNIFFER_PATCH_TARGET, return_value=mock_sniffer), \
                 patch.object(engine, "resolve_interface", return_value="dummy_iface"):
                engine.start()
                self.assertTrue(engine._is_running)
                self.assertIsNotNone(engine.flow_table._housekeeping_thread)
                self.assertTrue(engine.flow_table._housekeeping_thread.is_alive())

                status = engine.get_status()
                self.assertTrue(status["is_running"])
                self.assertIn("snapshots_dispatched", status)
                self.assertIn("queue_depth", status)

                engine.stop()
                self.assertFalse(engine._is_running)
                self.assertIsNone(engine.flow_table._housekeeping_thread)

        # Check no FlowTableHousekeeper thread remains alive
        alive_hk_threads = [
            t for t in threading.enumerate()
            if t.name == "FlowTableHousekeeper" and t.is_alive()
        ]
        self.assertEqual(alive_hk_threads, [])

    def test_no_duplicate_dispatch_overlapping_housekeeping(self):
        """Overlapping reap and finalize calls for the same flow must dispatch at most once."""
        pkt = self._create_tcp_packet(pkt_time=100.0)
        self.flow_table.add_packet(pkt)
        canonical_key = self.flow_table._build_canonical_key(
            "192.168.1.10", 54321, "10.0.0.1", 80, 6
        )

        results = []
        barrier = threading.Barrier(2)

        def call_reap():
            barrier.wait()
            reaped = self.flow_table.reap_expired_flows(current_time=200.0)
            results.append(("reap", len(reaped)))

        def call_finalize():
            barrier.wait()
            try:
                self.flow_table.finalize_flow(canonical_key)
                results.append(("finalize", 1))
            except FlowNotFoundError:
                results.append(("finalize", 0))

        t1 = threading.Thread(target=call_reap)
        t2 = threading.Thread(target=call_finalize)
        t1.start()
        t2.start()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)

        # Exactly one succeeded in popping and dispatching the flow
        total_success = sum(count for op, count in results)
        self.assertEqual(total_success, 1)
        self.assertEqual(self.flow_table.total_snapshots_dispatched, 1)
        self.assertEqual(self.queue.qsize(), 1)


if __name__ == "__main__":
    unittest.main()
