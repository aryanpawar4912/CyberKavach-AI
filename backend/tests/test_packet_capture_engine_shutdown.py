"""
Deterministic unit tests for PacketCaptureEngine shutdown and exception handling.
"""

import time
import unittest
from unittest.mock import MagicMock

from backend.network.capture.packet_capture import PacketCaptureEngine


class TestPacketCaptureEngineShutdown(unittest.TestCase):
    def setUp(self):
        self.engine = PacketCaptureEngine()
        self.mock_flow_table = MagicMock()
        self.mock_flow_table.housekeeping_running = False
        self.mock_flow_table.stop_housekeeping.return_value = True
        self.engine.flow_table = self.mock_flow_table
        self.mock_sniffer = MagicMock()
        self.mock_sniffer.thread = None
        self.mock_sniffer.running = False
        self.engine._sniffer = self.mock_sniffer
        self.engine._is_running = True
        self.engine._capture_stop_confirmed = False
        self.engine.start_time = time.time() - 10.0

    def tearDown(self):
        # Ensure engine is stopped and any thread references cleaned
        self.engine._is_running = False
        self.engine._sniffer = None
        self.engine._capture_stop_confirmed = True

    def test_normal_stop(self):
        self.engine.stop()

        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_sniffer.join.assert_called_once_with(timeout=5.0)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=5.0)
        self.assertFalse(self.engine._is_running)
        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine.capture_stop_confirmed)
        self.assertFalse(self.engine.capture_running)
        self.assertIsNotNone(self.engine.stop_time)

    def test_bounded_stop_passes_custom_timeout(self):
        self.engine.stop(shutdown_timeout=12.0)

        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_sniffer.join.assert_called_once_with(timeout=12.0)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=12.0)
        self.assertFalse(self.engine._is_running)
        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine.capture_stop_confirmed)
        self.assertFalse(self.engine.capture_running)

    def test_capture_thread_alive_after_timeout_retains_reference_and_reports_running(self):
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = True
        self.mock_sniffer.thread = mock_thread

        self.engine.stop(shutdown_timeout=2.0)

        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_sniffer.join.assert_called_once_with(timeout=2.0)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=2.0)
        # Reference retained because thread is still alive
        self.assertIsNotNone(self.engine._sniffer)
        self.assertTrue(self.engine.capture_running)
        self.assertFalse(self.engine.capture_stop_confirmed)
        self.assertTrue(self.engine._is_running)

    def test_capture_thread_terminated_confirms_stop_and_clears_reference(self):
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = False
        self.mock_sniffer.thread = mock_thread

        self.engine.stop(shutdown_timeout=3.0)

        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_sniffer.join.assert_called_once_with(timeout=3.0)
        self.assertIsNone(self.engine._sniffer)
        self.assertFalse(self.engine.capture_running)
        self.assertTrue(self.engine.capture_stop_confirmed)
        self.assertFalse(self.engine._is_running)

    def test_sniffer_join_exception_handled_and_propagated(self):
        join_err = RuntimeError("Join timeout or thread crash")
        self.mock_sniffer.join.side_effect = join_err

        with self.assertRaises(RuntimeError) as ctx:
            self.engine.stop(shutdown_timeout=4.0)

        self.assertIs(ctx.exception, join_err)
        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_sniffer.join.assert_called_once_with(timeout=4.0)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=4.0)

    def test_sniffer_stop_failure_triggers_housekeeping_shutdown(self):
        sniffer_err = RuntimeError("Sniffer hardware fault during stop")
        self.mock_sniffer.stop.side_effect = sniffer_err

        with self.assertRaises(RuntimeError) as ctx:
            self.engine.stop(shutdown_timeout=6.0)

        self.assertIs(ctx.exception, sniffer_err)
        # Bounded join must still have been attempted
        self.mock_sniffer.join.assert_called_once_with(timeout=6.0)
        # Housekeeping shutdown must have been attempted with same timeout
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=6.0)
        # Engine state reset in failure path (thread is None/not alive)
        self.assertFalse(self.engine._is_running)
        self.assertIsNone(self.engine._sniffer)
        self.assertIsNotNone(self.engine.stop_time)

    def test_original_sniffer_exception_preserved_when_both_fail(self):
        sniffer_err = RuntimeError("Primary sniffer stop error")
        hk_err = RuntimeError("Secondary housekeeping stop error")

        self.mock_sniffer.stop.side_effect = sniffer_err
        self.mock_flow_table.stop_housekeeping.side_effect = hk_err

        with self.assertRaises(RuntimeError) as ctx:
            self.engine.stop()

        # Must preserve and re-raise the original sniffer exception
        self.assertIs(ctx.exception, sniffer_err)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=5.0)
        # Engine state reset in failure path
        self.assertIsNotNone(self.engine.stop_time)

    def test_housekeeping_exception_propagated_when_sniffer_succeeds(self):
        hk_err = RuntimeError("Housekeeping stop failed")
        self.mock_flow_table.stop_housekeeping.side_effect = hk_err

        with self.assertRaises(RuntimeError) as ctx:
            self.engine.stop()

        self.assertIs(ctx.exception, hk_err)
        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=5.0)
        self.assertIsNotNone(self.engine.stop_time)

    def test_stop_noop_when_not_running(self):
        self.engine._is_running = False
        self.engine._sniffer = None
        self.engine._capture_stop_confirmed = True
        self.mock_flow_table.housekeeping_running = False
        self.engine.stop()

        self.mock_sniffer.stop.assert_not_called()
        self.mock_flow_table.stop_housekeeping.assert_not_called()

    def test_lifecycle_properties_before_start(self):
        eng = PacketCaptureEngine()
        # Thread never started
        self.assertFalse(eng.capture_running)
        self.assertTrue(eng.capture_stop_confirmed)
        self.assertFalse(eng.housekeeping_running)

    def test_capture_state_while_thread_alive(self):
        # Capture thread alive
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = True
        self.mock_sniffer.thread = mock_thread

        self.assertTrue(self.engine.capture_running)
        self.assertFalse(self.engine.capture_stop_confirmed)

    def test_capture_state_after_thread_termination(self):
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = False
        self.mock_sniffer.thread = mock_thread

        self.assertFalse(self.engine.capture_running)
        self.assertTrue(self.engine.capture_stop_confirmed)

    def test_unknown_capture_state_treated_as_potentially_active(self):
        # Property access exception treated as alive / unconfirmed
        mock_thread = MagicMock()
        mock_thread.is_alive.side_effect = RuntimeError("thread inspection error")
        self.mock_sniffer.thread = mock_thread

        self.assertTrue(self.engine.capture_running)
        self.assertFalse(self.engine.capture_stop_confirmed)

    def test_missing_sniffer_reference_stop_confirmation(self):
        # Missing sniffer with confirmed stop -> False
        self.engine._sniffer = None
        self.engine._capture_stop_confirmed = True
        self.assertFalse(self.engine.capture_running)
        self.assertTrue(self.engine.capture_stop_confirmed)

        # Missing sniffer with unconfirmed stop -> True (potentially active)
        self.engine._capture_stop_confirmed = False
        self.assertTrue(self.engine.capture_running)
        self.assertFalse(self.engine.capture_stop_confirmed)

    def test_housekeeping_running_delegates_to_flow_table(self):
        self.mock_flow_table.housekeeping_running = True
        self.assertTrue(self.engine.housekeeping_running)

        self.mock_flow_table.housekeeping_running = False
        self.assertFalse(self.engine.housekeeping_running)

    def test_housekeeping_running_flow_table_exception_treated_as_running(self):
        # If flow table raises on housekeeping_running, fail-safe True
        type(self.mock_flow_table).housekeeping_running = unittest.mock.PropertyMock(
            side_effect=RuntimeError("inspection fail")
        )
        self.assertTrue(self.engine.housekeeping_running)

    # -------------------------------------------------------------------
    # New tests for edge cases
    # -------------------------------------------------------------------

    def test_missing_thread_and_running_attribute_treated_as_active(self):
        """When sniffer has no thread and no running attribute, capture must be
        treated as potentially running (fail-safe)."""
        # Remove thread and running attributes from sniffer
        sniffer = MagicMock(spec=[])  # empty spec: no attributes
        # Give it stop and join so the engine can call them
        sniffer.stop = MagicMock()
        sniffer.join = MagicMock()
        self.engine._sniffer = sniffer

        self.engine.stop(shutdown_timeout=1.0)

        # Sniffer reference retained because state is unknown
        self.assertIsNotNone(self.engine._sniffer)
        self.assertFalse(self.engine._capture_stop_confirmed)
        self.assertTrue(self.engine._is_running)
        self.assertTrue(self.engine.capture_running)
        self.assertFalse(self.engine.capture_stop_confirmed)

    def test_thread_inspection_exception_during_stop_treated_as_active(self):
        """When thread state inspection raises during stop(), capture must be
        treated as potentially running."""
        mock_thread = MagicMock()
        mock_thread.is_alive.side_effect = RuntimeError("inspection crash")
        self.mock_sniffer.thread = mock_thread

        self.engine.stop(shutdown_timeout=1.0)

        # Reference retained, state unconfirmed
        self.assertIsNotNone(self.engine._sniffer)
        self.assertFalse(self.engine._capture_stop_confirmed)
        self.assertTrue(self.engine._is_running)

    def test_capture_stop_ok_but_unverifiable_retains_reference(self):
        """Capture stop request succeeds but termination cannot be verified
        (no thread, no running attr) → sniffer retained, unconfirmed."""
        sniffer = MagicMock(spec=[])
        sniffer.stop = MagicMock()
        sniffer.join = MagicMock()
        self.engine._sniffer = sniffer

        self.engine.stop(shutdown_timeout=1.0)

        # stop() didn't raise, but no verification possible
        sniffer.stop.assert_called_once_with(join=False)
        sniffer.join.assert_called_once_with(timeout=1.0)
        self.assertIsNotNone(self.engine._sniffer)
        self.assertFalse(self.engine._capture_stop_confirmed)

    def test_housekeeping_alive_after_timeout_reports_incomplete(self):
        """When housekeeping remains alive after stop, engine must remain
        running and not log 'PacketCaptureEngine stopped.'."""
        self.mock_flow_table.stop_housekeeping.return_value = False
        self.mock_flow_table.housekeeping_running = True

        with self.assertLogs("backend.network.capture.packet_capture", level="INFO") as cm:
            self.engine.stop(shutdown_timeout=1.0)

        # Capture itself stopped (sniffer.thread=None, running=False → not alive)
        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine._capture_stop_confirmed)
        # But engine remains "running" because housekeeping is alive
        self.assertTrue(self.engine._is_running)
        self.assertFalse(any("PacketCaptureEngine stopped." in msg for msg in cm.output))
        self.assertTrue(any("PacketCaptureEngine stop incomplete" in msg for msg in cm.output))

    def test_retryable_stop_capture_done_housekeeping_alive_then_retry(self):
        """First stop: capture terminates, housekeeping remains alive.
        Second stop: should NOT re-request sniffer stop, should retry housekeeping.
        """
        # First call: capture terminates, housekeeping stays alive
        self.mock_flow_table.stop_housekeeping.return_value = False
        self.mock_flow_table.housekeeping_running = True

        self.engine.stop(shutdown_timeout=1.0)

        self.mock_sniffer.stop.assert_called_once_with(join=False)
        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine._capture_stop_confirmed)
        self.assertTrue(self.engine._is_running)  # hk still alive

        # Reset mock call counts for second call
        self.mock_sniffer.stop.reset_mock()
        self.mock_sniffer.join.reset_mock()
        self.mock_flow_table.stop_housekeeping.reset_mock()

        # Second call: housekeeping is still running at start of stop(),
        # then terminates when stop_housekeeping() is called.
        def _stop_hk_and_clear(timeout=5.0):
            self.mock_flow_table.housekeeping_running = False
            return True

        self.mock_flow_table.stop_housekeeping.side_effect = _stop_hk_and_clear

        self.engine.stop(shutdown_timeout=2.0)

        # Sniffer stop should NOT be called again (capture already confirmed)
        self.mock_sniffer.stop.assert_not_called()
        self.mock_sniffer.join.assert_not_called()
        # Housekeeping shutdown retried
        self.mock_flow_table.stop_housekeeping.assert_called_once_with(timeout=2.0)
        # Now fully stopped
        self.assertFalse(self.engine._is_running)

    def test_both_producers_stop_successfully_clean_shutdown(self):
        """When both capture and housekeeping terminate cleanly, engine is
        fully stopped with confirmed state."""
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = False
        self.mock_sniffer.thread = mock_thread
        self.mock_flow_table.stop_housekeeping.return_value = True
        self.mock_flow_table.housekeeping_running = False

        self.engine.stop(shutdown_timeout=3.0)

        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine._capture_stop_confirmed)
        self.assertFalse(self.engine._is_running)
        self.assertFalse(self.engine.capture_running)
        self.assertFalse(self.engine.housekeeping_running)

    def test_stop_exception_preserves_fail_safe_state(self):
        """Exceptions during sniffer stop preserve fail-safe behavior:
        capture remains unconfirmed, state inspection still runs."""
        sniffer_err = RuntimeError("hardware fault")
        self.mock_sniffer.stop.side_effect = sniffer_err
        # Thread is alive after the failed stop
        mock_thread = MagicMock()
        mock_thread.is_alive.return_value = True
        self.mock_sniffer.thread = mock_thread

        with self.assertRaises(RuntimeError):
            self.engine.stop(shutdown_timeout=1.0)

        # State must be fail-safe: sniffer retained, unconfirmed
        self.assertIsNotNone(self.engine._sniffer)
        self.assertFalse(self.engine._capture_stop_confirmed)
        self.assertTrue(self.engine._is_running)

    def test_inconsistent_housekeeping_stop_false_while_property_false_incomplete(self):
        """If stop_housekeeping() returns False while housekeeping_running is False,
        the engine must treat housekeeping shutdown as unconfirmed, log a warning,
        keep _is_running=True, and never log 'PacketCaptureEngine stopped.'."""
        self.mock_flow_table.stop_housekeeping.return_value = False
        self.mock_flow_table.housekeeping_running = False

        with self.assertLogs("backend.network.capture.packet_capture", level="INFO") as cm:
            self.engine.stop(shutdown_timeout=1.0)

        # Capture stopped cleanly
        self.assertIsNone(self.engine._sniffer)
        self.assertTrue(self.engine._capture_stop_confirmed)
        # Engine must NOT report complete shutdown
        self.assertTrue(self.engine._is_running)
        self.assertFalse(any("PacketCaptureEngine stopped." in msg for msg in cm.output))
        self.assertTrue(any("did not confirm termination" in msg for msg in cm.output))
        self.assertTrue(any("PacketCaptureEngine stop incomplete" in msg for msg in cm.output))


if __name__ == "__main__":
    unittest.main()
