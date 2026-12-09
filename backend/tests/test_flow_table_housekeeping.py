"""
Deterministic unit tests for FlowTable housekeeping lifecycle.
"""

import threading
import time
import unittest
from typing import List

try:
    from backend.network.capture.flow_table import FlowRecord, FlowTable
except ModuleNotFoundError:
    from network.capture.flow_table import FlowRecord, FlowTable


class TestFlowTableHousekeeping(unittest.TestCase):
    def setUp(self):
        self.tables_to_cleanup: List[FlowTable] = []
        self.events_to_release: List[threading.Event] = []

    def tearDown(self):
        for ev in self.events_to_release:
            ev.set()
        for ft in self.tables_to_cleanup:
            try:
                if ft._housekeeping_thread and ft._housekeeping_thread.is_alive():
                    ft.stop_housekeeping(timeout=1.0)
            except Exception:
                pass

    def _create_flow_table(self, **kwargs) -> FlowTable:
        ft = FlowTable(**kwargs)
        ft._hk_interval = 0.05
        self.tables_to_cleanup.append(ft)
        return ft

    def _add_sample_flow(self, ft: FlowTable):
        key = (("192.168.1.1", 1234), ("192.168.1.2", 80), 6)
        record = FlowRecord(
            canonical_key=key,
            flow_id="TCP_192.168.1.1:1234_192.168.1.2:80",
            initiator_ip="192.168.1.1",
            initiator_port=1234,
            responder_ip="192.168.1.2",
            responder_port=80,
            protocol=6,
            protocol_name="TCP",
            first_seen=time.time(),
            last_seen=time.time(),
        )
        with ft._lock:
            ft._flows[key] = record

    def test_normal_start_and_stop(self):
        ft = self._create_flow_table()
        ft.start_housekeeping()
        self.assertIsNotNone(ft._housekeeping_thread)
        self.assertTrue(ft._housekeeping_thread.is_alive())

        result = ft.stop_housekeeping(timeout=2.0)
        self.assertTrue(result)
        self.assertIsNone(ft._housekeeping_thread)

    def test_duplicate_start_refusal(self):
        ft = self._create_flow_table()
        ft.start_housekeeping()
        self.assertTrue(ft._housekeeping_thread.is_alive())

        with self.assertRaises(RuntimeError) as ctx:
            ft.start_housekeeping()
        self.assertIn("already running", str(ctx.exception))

        ft.stop_housekeeping(timeout=2.0)
        self.assertIsNone(ft._housekeeping_thread)

    def test_restart_after_successful_stop(self):
        ft = self._create_flow_table()
        ft.start_housekeeping()
        self.assertTrue(ft._housekeeping_thread.is_alive())

        ft.stop_housekeeping(timeout=2.0)
        self.assertIsNone(ft._housekeeping_thread)

        # Restart should succeed
        ft.start_housekeeping()
        self.assertIsNotNone(ft._housekeeping_thread)
        self.assertTrue(ft._housekeeping_thread.is_alive())

        ft.stop_housekeeping(timeout=2.0)
        self.assertIsNone(ft._housekeeping_thread)

    def test_stop_timeout_retains_thread_reference(self):
        ft = self._create_flow_table()
        block_event = threading.Event()
        self.events_to_release.append(block_event)

        def blocked_loop():
            block_event.wait()

        ft._housekeeping_loop = blocked_loop
        ft.start_housekeeping()

        # Stop with very short timeout should time out
        result = ft.stop_housekeeping(timeout=0.05)
        self.assertFalse(result)
        self.assertIsNotNone(ft._housekeeping_thread)
        self.assertTrue(ft._housekeeping_thread.is_alive())

        # Cleanup: release block and stop
        block_event.set()
        result2 = ft.stop_housekeeping(timeout=2.0)
        self.assertTrue(result2)
        self.assertIsNone(ft._housekeeping_thread)

    def test_second_start_refused_while_old_thread_remains_alive(self):
        ft = self._create_flow_table()
        block_event = threading.Event()
        self.events_to_release.append(block_event)

        def blocked_loop():
            block_event.wait()

        ft._housekeeping_loop = blocked_loop
        ft.start_housekeeping()

        # Stop times out, thread still alive
        ft.stop_housekeeping(timeout=0.05)
        self.assertTrue(ft._housekeeping_thread.is_alive())

        # Attempting second start while previous thread is alive must be refused
        with self.assertRaises(RuntimeError) as ctx:
            ft.start_housekeeping()
        self.assertIn("already running", str(ctx.exception))

        # Cleanup
        block_event.set()
        ft.stop_housekeeping(timeout=2.0)
        self.assertIsNone(ft._housekeeping_thread)

    def test_shutdown_refuses_to_clear_flows_while_thread_alive(self):
        ft = self._create_flow_table()
        self._add_sample_flow(ft)
        self.assertEqual(ft.active_count(), 1)

        block_event = threading.Event()
        self.events_to_release.append(block_event)

        def blocked_loop():
            block_event.wait()

        ft._housekeeping_loop = blocked_loop
        ft.start_housekeeping()

        # Shutdown with short timeout should fail because thread is still alive
        with self.assertRaises(RuntimeError) as ctx:
            ft.shutdown(timeout=0.05)
        self.assertIn("still running", str(ctx.exception))

        # Flows must NOT have been cleared
        self.assertEqual(ft.active_count(), 1)

        # Cleanup
        block_event.set()
        ft.stop_housekeeping(timeout=2.0)
        self.assertIsNone(ft._housekeeping_thread)

    def test_successful_shutdown_after_thread_termination(self):
        ft = self._create_flow_table()
        self._add_sample_flow(ft)
        self.assertEqual(ft.active_count(), 1)

        ft.start_housekeeping()
        ft.shutdown(timeout=2.0)

        self.assertIsNone(ft._housekeeping_thread)
        self.assertEqual(ft.active_count(), 0)

    def test_housekeeping_running_property_lifecycle(self):
        ft = self._create_flow_table()
        # 1. Before startup: False
        self.assertFalse(ft.housekeeping_running)

        # 2. While alive: True
        ft.start_housekeeping()
        self.assertTrue(ft.housekeeping_running)

        # 3. After clean stop: False
        ft.stop_housekeeping(timeout=2.0)
        self.assertFalse(ft.housekeeping_running)

    def test_housekeeping_running_property_timeout_retains_true(self):
        ft = self._create_flow_table()
        block_event = threading.Event()
        self.events_to_release.append(block_event)

        def blocked_loop():
            block_event.wait()

        ft._housekeeping_loop = blocked_loop
        ft.start_housekeeping()

        # Stop times out, thread still alive -> housekeeping_running must be True
        ft.stop_housekeeping(timeout=0.05)
        self.assertTrue(ft.housekeeping_running)

        # Release block and stop cleanly -> False
        block_event.set()
        ft.stop_housekeeping(timeout=2.0)
        self.assertFalse(ft.housekeeping_running)

    def test_housekeeping_running_property_exception_returns_true(self):
        ft = self._create_flow_table()
        # Simulate thread whose is_alive raises an unexpected exception
        mock_thread = unittest.mock.MagicMock()
        mock_thread.is_alive.side_effect = RuntimeError("thread inspection error")
        ft._housekeeping_thread = mock_thread

        # Unknown state must be treated as potentially active (fail-safe True)
        self.assertTrue(ft.housekeeping_running)
        ft._housekeeping_thread = None

    def test_stop_returns_true_when_no_thread(self):
        """stop_housekeeping returns True when there's no thread to stop."""
        ft = self._create_flow_table()
        result = ft.stop_housekeeping(timeout=1.0)
        self.assertTrue(result)


if __name__ == "__main__":
    unittest.main()
