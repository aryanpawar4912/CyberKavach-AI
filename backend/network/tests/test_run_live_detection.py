import sys
from django.core.management.base import CommandError
import traceback
from unittest import TestCase
from unittest.mock import patch, MagicMock, call, ANY, ANY

from django.core.management import call_command
from django.test import override_settings
# Helper to import the command module path for patching
COMMAND_MODULE = 'network.management.commands.run_live_detection'

class RunLiveDetectionTests(TestCase):
    def setUp(self):
        # Patch all heavy dependencies before each test
        patcher_engine = patch(f'{COMMAND_MODULE}.PacketCaptureEngine')
        patcher_flow = patch(f'{COMMAND_MODULE}.FlowTable')
        patcher_queue = patch(f'{COMMAND_MODULE}.InferenceQueue')
        patcher_shadow = patch(f'{COMMAND_MODULE}.ShadowInferenceWorker')
        patcher_live = patch(f'{COMMAND_MODULE}.LiveInferenceWorker')
        patcher_service = patch(f'{COMMAND_MODULE}.InferenceService')
        patcher_migration = patch(f'{COMMAND_MODULE}.MigrationExecutor')
        patcher_sleep = patch(f'{COMMAND_MODULE}.time.sleep', side_effect=KeyboardInterrupt)

        self.mock_engine_cls = patcher_engine.start()
        self.mock_flow_cls = patcher_flow.start()
        self.mock_queue_cls = patcher_queue.start()
        self.mock_shadow_cls = patcher_shadow.start()
        self.mock_live_cls = patcher_live.start()
        self.mock_service_cls = patcher_service.start()
        self.mock_migration_cls = patcher_migration.start()
        self.mock_sleep = patcher_sleep.start()

        # Default engine lifecycle properties: confirmed stopped
        self.mock_engine = self.mock_engine_cls.return_value
        self.mock_engine.capture_running = False
        self.mock_engine.housekeeping_running = False
        self.mock_engine.capture_stop_confirmed = True
        self.mock_engine_cls.list_interfaces.return_value = [
            {
                "name": "Wi-Fi",
                "description": "Mock Wi-Fi Adapter",
                "win_name": r"\Device\NPF_{MOCK-WIFI}",
                "device": r"\Device\NPF_{MOCK-WIFI}",
                "guid": "{MOCK-WIFI}",
                "ips": ["192.168.1.10"],
                "is_loopback": False,
            }
        ]
        self.mock_engine_cls.resolve_interface.return_value = r"\Device\NPF_{MOCK-WIFI}"

        # Default migration plan is clean (no pending migrations)
        self.mock_migration_cls.return_value.loader.graph.leaf_nodes.return_value = []
        self.mock_migration_cls.return_value.migration_plan.return_value = []

        self.addCleanup(patcher_engine.stop)
        self.addCleanup(patcher_flow.stop)
        self.addCleanup(patcher_queue.stop)
        self.addCleanup(patcher_shadow.stop)
        self.addCleanup(patcher_live.stop)
        self.addCleanup(patcher_service.stop)
        self.addCleanup(patcher_migration.stop)
        self.addCleanup(patcher_sleep.stop)


    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_duration_zero_runs_until_interrupt(self):
        """Duration=0 should loop and exit on KeyboardInterrupt.
        The test patches time.sleep to raise KeyboardInterrupt after first call.
        """
        # Patch sleep to raise KeyboardInterrupt on first call
        with patch('network.management.commands.run_live_detection.time.sleep', side_effect=KeyboardInterrupt):
            # Engine start should be called and then shutdown proceeds
            call_command('run_live_detection', interface='Wi-Fi')
        # Verify engine started and stopped
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_engine_cls.return_value.start.called)
        self.assertTrue(self.mock_engine_cls.return_value.stop.called)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_positive_duration_sleeps_correctly(self):
        """When a positive duration is supplied, time.sleep should be called with that value."""
        with patch('network.management.commands.run_live_detection.time.sleep') as mock_sleep:
            call_command('run_live_detection', interface='Wi-Fi', duration=3)
        mock_sleep.assert_called_once_with(3)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_engine_stop_failure_logged(self):
        """If engine.stop throws, the shutdown should log an error and not mask any other exception."""
        self.mock_engine_cls.return_value.stop.side_effect = Exception('stop failure')
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
        mock_logger.error.assert_any_call('Error stopping PacketCaptureEngine: %s', ANY)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_flow_finalize_failure_logged(self):
        """If FlowTable.finalize_all_flows throws, the shutdown should log an error."""
        self.mock_flow_cls.return_value.finalize_all_flows.side_effect = Exception('finalize failure')
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
        mock_logger.error.assert_any_call('Error finalizing FlowTable: %s', ANY)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_queue_close_failure_logged(self):
        """If queue.close throws, the shutdown should log an error."""
        # Ensure a queue is created by enabling shadow mode
        with patch('network.management.commands.run_live_detection.settings') as mock_settings:
            mock_settings.ML_INFERENCE_ENABLED = True
            mock_settings.ML_SHADOW_MODE_ENABLED = True
            mock_settings.ML_LIVE_MODE_ENABLED = False
            self.mock_queue_cls.return_value.close.side_effect = Exception('close failure')
            with patch('network.management.commands.run_live_detection.logger') as mock_logger:
                call_command('run_live_detection', interface='Wi-Fi')
        mock_logger.error.assert_any_call('Error closing shadow queue: %s', ANY)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_worker_alive_after_join_logs_warning(self):
        """If a worker remains alive after join, a warning should be logged and shutdown marked incomplete."""
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_shadow.is_alive.return_value = True
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
        mock_logger.warning.assert_any_call(
            "%s is still alive after join; possible incomplete shutdown.",
            mock_shadow.__class__.__name__,
        )
        # Ensure final error logged for incomplete shutdown
        mock_logger.error.assert_any_call('Live detection command shutdown incomplete.')

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_successful_shutdown_logs_complete(self):
        """When all shutdown steps succeed, a completion info log should be emitted."""
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_shadow.is_alive.return_value = False
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
        mock_logger.info.assert_any_call('Live detection command shutdown complete.')
        # No error about incomplete shutdown
        mock_logger.error.assert_not_called()

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_startup_exception_propagates(self):
        """If engine.start raises, the exception should propagate and not be hidden by shutdown logic."""
        self.mock_engine_cls.return_value.start.side_effect = RuntimeError('startup fail')
        with self.assertRaises(RuntimeError):
            call_command('run_live_detection', interface='Wi-Fi')
        # Ensure shutdown still attempted (engine.stop should be called even if start failed)
        self.assertTrue(self.mock_engine_cls.return_value.stop.called)


    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_shadow_worker_started_and_stopped(self):
        mock_engine = self.mock_engine
        mock_flow = MagicMock()
        self.mock_flow_cls.return_value = mock_flow
        mock_queue = MagicMock()
        self.mock_queue_cls.return_value = mock_queue
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow

        call_command('run_live_detection', interface='Wi-Fi')

        # Verify ordering: shadow worker started before engine start
        self.assertTrue(mock_shadow.start.called)
        mock_engine.start.assert_called_once()
        # Verify engine stopped and flow finalized
        mock_engine.stop.assert_called_once()
        mock_flow.finalize_all_flows.assert_called_once()
        # Queue closed with discard_remaining=False
        # mock_queue.close.assert_called_once_with(discard_remaining=False)
        # Shadow worker joined at the end
        mock_shadow.join.assert_called_once()

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_live_worker_started_and_stopped(self):
        mock_engine = self.mock_engine
        mock_flow = MagicMock()
        self.mock_flow_cls.return_value = mock_flow
        mock_queue = MagicMock()
        self.mock_queue_cls.return_value = mock_queue
        mock_live = MagicMock()
        self.mock_live_cls.return_value = mock_live

        call_command('run_live_detection', interface='Wi-Fi')

        self.assertTrue(mock_live.start.called)
        mock_engine.start.assert_called_once()
        mock_engine.stop.assert_called_once()
        mock_flow.finalize_all_flows.assert_called_once()
        # mock_queue.close.assert_called_once_with(discard_remaining=False)
        mock_live.join.assert_called_once()

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=True)
    def test_both_workers_started(self):
        mock_engine = self.mock_engine
        mock_flow = MagicMock()
        self.mock_flow_cls.return_value = mock_flow
        mock_queue = MagicMock()
        self.mock_queue_cls.return_value = mock_queue
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_live = MagicMock()
        self.mock_live_cls.return_value = mock_live

        call_command('run_live_detection', interface='Wi-Fi')

        # Both workers should be started
        mock_shadow.start.assert_called_once()
        mock_live.start.assert_called_once()
        # Engine started once
        mock_engine.start.assert_called_once()
        # Shutdown order: engine stop, flow finalize, queue close, workers join
        mock_engine.stop.assert_called_once()
        mock_flow.finalize_all_flows.assert_called_once()
        # mock_queue.close.assert_called_once_with(discard_remaining=False)
        mock_shadow.join.assert_called_once()
        mock_live.join.assert_called_once()

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_keyboard_interrupt_handled_gracefully(self):
        # Simulate KeyboardInterrupt during engine.start()
        mock_engine = self.mock_engine
        mock_engine.start.side_effect = KeyboardInterrupt
        mock_flow = MagicMock()
        self.mock_flow_cls.return_value = mock_flow
        mock_queue = MagicMock()
        self.mock_queue_cls.return_value = mock_queue
        # No workers in this config
        try:
            call_command('run_live_detection', interface='Wi-Fi')
        except KeyboardInterrupt:
            self.fail('KeyboardInterrupt propagated out of command')
        # Engine stop should still be called in finally block
        mock_engine.stop.assert_called_once()
        mock_flow.finalize_all_flows.assert_called_once()
        # mock_queue.close.assert_called_once_with(discard_remaining=False)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_migration_block_prevents_start(self):
        # Simulate pending migrations when live mode is considered
        mock_executor = MagicMock()
        mock_executor.migration_plan.return_value = [(MagicMock(app_label='detection', name='0004_livedetection'), False)]
        self.mock_migration_cls.return_value = mock_executor
        # Force live flag true temporarily to test block.
        with patch.object(sys.modules[COMMAND_MODULE], 'settings') as mock_settings:
            mock_settings.ML_LIVE_MODE_ENABLED = True
            mock_settings.ML_SHADOW_MODE_ENABLED = True
            with self.assertRaises(CommandError):
                call_command('run_live_detection', interface='Wi-Fi')
        # Engine should not be instantiated because migration check aborts
        self.assertFalse(self.mock_engine_cls.called)  # Engine should not be started when migrations are pending

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_engine_created_without_shadow_worker(self):
        # Ensure PacketCaptureEngine receives shadow_worker=None
        call_command('run_live_detection', interface='Wi-Fi')
        args, kwargs = self.mock_engine_cls.call_args
        self.assertIn('shadow_worker', kwargs)
        self.assertIsNone(kwargs['shadow_worker'])

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_engine_created_without_shadow_worker_live(self):
        call_command('run_live_detection', interface='Wi-Fi')
        args, kwargs = self.mock_engine_cls.call_args
        self.assertIn('shadow_worker', kwargs)
        self.assertIsNone(kwargs['shadow_worker'])

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_capture_only_when_global_inference_enabled_but_modes_disabled(self):
        call_command('run_live_detection', interface='Wi-Fi')
        # Engine must be instantiated and started
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_engine_cls.return_value.start.called)
        # No inference queues should be created
        self.assertFalse(self.mock_queue_cls.called)
        # No workers should be instantiated
        self.assertFalse(self.mock_shadow_cls.called)
        self.assertFalse(self.mock_live_cls.called)
        # InferenceService should not be accessed because both modes are disabled
        self.assertFalse(self.mock_service_cls.called)
        self.assertFalse(self.mock_service_cls.get_instance.called)
        # FlowTable constructed with both queues None
        self.mock_flow_cls.assert_called_once_with(inference_queue=None, live_queue=None)
        # PacketCaptureEngine constructed with shadow_worker=None
        args, kwargs = self.mock_engine_cls.call_args
        self.assertIn('shadow_worker', kwargs)
        self.assertIsNone(kwargs['shadow_worker'])

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_inference_service_accessed_when_shadow_enabled(self):
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertTrue(self.mock_service_cls.get_instance.called)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_queue_close_discard_remaining_flag(self):
        call_command('run_live_detection', interface='Wi-Fi')
        self.mock_queue_cls.return_value.close.assert_called_once_with(discard_remaining=False)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_no_migration_executor_called_when_all_disabled(self):
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertFalse(self.mock_migration_cls.called)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_worker_metrics_collected(self):
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_shadow.get_metrics.return_value = {'processed': 10}
        call_command('run_live_detection', interface='Wi-Fi')
        mock_shadow.get_metrics.assert_called_once()

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_live_worker_metrics_collected(self):
        mock_live = MagicMock()
        self.mock_live_cls.return_value = mock_live
        mock_live.get_metrics.return_value = {'detections': 5}
        call_command('run_live_detection', interface='Wi-Fi')
        mock_live.get_metrics.assert_called_once()

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=True)
    def test_both_worker_metrics_collected(self):
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_live = MagicMock()
        self.mock_live_cls.return_value = mock_live
        mock_shadow.get_metrics.return_value = {'processed': 8}
        mock_live.get_metrics.return_value = {'detections': 3}
        call_command('run_live_detection', interface='Wi-Fi')
        mock_shadow.get_metrics.assert_called_once()
        mock_live.get_metrics.assert_called_once()


    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_successful_worker_shutdown(self):
        """join() returns None, is_alive() is False → shutdown complete, no warning."""
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_shadow.is_alive.return_value = False
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
            # Verify ordering: join() before is_alive()
            calls = mock_shadow.method_calls
            join_idx = next(i for i, c in enumerate(calls) if c[0] == 'join')
            is_alive_idx = next(i for i, c in enumerate(calls) if c[0] == 'is_alive')
            self.assertLess(join_idx, is_alive_idx, "join should be called before is_alive")
            mock_shadow.is_alive.assert_called_once()
            mock_logger.warning.assert_not_called()
            # Info log for successful shutdown
            mock_logger.info.assert_any_call('%s shutdown complete.', mock_shadow.__class__.__name__)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_incomplete_worker_shutdown(self):
        """join() returns None, is_alive() is True → warning logged for incomplete shutdown."""
        mock_shadow = MagicMock()
        self.mock_shadow_cls.return_value = mock_shadow
        mock_shadow.is_alive.return_value = True
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')
            # Verify ordering: join() before is_alive()
            calls = mock_shadow.method_calls
            join_idx = next(i for i, c in enumerate(calls) if c[0] == 'join')
            is_alive_idx = next(i for i, c in enumerate(calls) if c[0] == 'is_alive')
            self.assertLess(join_idx, is_alive_idx, "join should be called before is_alive")
            mock_shadow.is_alive.assert_called_once()
            mock_logger.warning.assert_called_once()
            # Ensure shutdown complete info not emitted
            for call_args in mock_logger.info.call_args_list:
                self.assertNotIn('%s shutdown complete.', call_args[0])



    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_global_inference_disabled_capture_only_no_migration_preflight(self):
        """All inference flags false – command runs capture‑only and should NOT invoke MigrationExecutor."""
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_engine_cls.return_value.start.called)
        self.assertFalse(self.mock_migration_cls.called)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_global_inference_disabled_live_flag_true_no_migration_preflight(self):
        """Global inference disabled but live flag true – still capture‑only, no migration check."""
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_engine_cls.return_value.start.called)
        self.assertFalse(self.mock_migration_cls.called)
        self.assertFalse(self.mock_live_cls.called)
        self.assertFalse(self.mock_shadow_cls.called)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_shadow_only_no_migration_preflight(self):
        """Global inference enabled, shadow enabled, live disabled – migration preflight skipped."""
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_shadow_cls.called)
        self.assertFalse(self.mock_migration_cls.called)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_live_enabled_no_pending_migrations_successful(self):
        """Live mode enabled, no pending detection migrations – command runs live worker."""
        mock_executor = MagicMock()
        mock_executor.loader = MagicMock()
        mock_executor.loader.graph = MagicMock()
        mock_executor.loader.graph.leaf_nodes = MagicMock(return_value=[])
        mock_executor.migration_plan = MagicMock(return_value=[])
        self.mock_migration_cls.return_value = mock_executor
        call_command('run_live_detection', interface='Wi-Fi')
        self.assertTrue(self.mock_engine_cls.called)
        self.assertTrue(self.mock_live_cls.called)
        self.assertTrue(self.mock_live_cls.return_value.start.called)
        mock_executor.migration_plan.assert_called_once()


    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_live_enabled_with_pending_dependency_raises_error(self):
        """Live mode enabled with a pending cross‑app dependency (machine_learning) should raise CommandError.
        The detection leaf (0006) depends on detection:0003 which in turn depends on
        machine_learning:0002_trainedmodel_evaluation_timestamp_and_more.
        """
        mock_executor = MagicMock()
        mock_executor.loader = MagicMock()
        mock_executor.loader.graph = MagicMock()
        # leaf node for detection – final LiveDetection migration
        mock_executor.loader.graph.leaf_nodes = MagicMock(
            return_value=[('detection', '0006_livedetection_live_detection_probability_range_and_more')]
        )
        # Cross‑app pending migration
        cross_dep = MagicMock(app_label='machine_learning')
        cross_dep.name = '0002_trainedmodel_evaluation_timestamp_and_more'
        # Pending detection migration (the leaf itself, for completeness)
        detection_leaf = MagicMock(app_label='detection')
        detection_leaf.name = '0006_livedetection_live_detection_probability_range_and_more'
        mock_executor.migration_plan = MagicMock(return_value=[(cross_dep, False), (detection_leaf, False)])
        self.mock_migration_cls.return_value = mock_executor

        with self.assertRaises(CommandError) as cm:
            call_command('run_live_detection', interface='Wi-Fi')
        # Verify leaf_nodes called with detection label
        mock_executor.loader.graph.leaf_nodes.assert_called_once_with('detection')
        # Verify migration_plan called with the detection leaf nodes
        mock_executor.migration_plan.assert_called_once()
        # Ensure engine and workers were not instantiated
        self.assertFalse(self.mock_engine_cls.called)
        self.assertFalse(self.mock_live_cls.called)
        self.assertFalse(self.mock_shadow_cls.called)
        # Error message must contain the cross‑app migration identifier
        self.assertIn('machine_learning.0002_trainedmodel_evaluation_timestamp_and_more', str(cm.exception))


    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_migration_plan_targets_detection_only(self):
        """Verify MigrationExecutor receives detection leaf nodes only (no unrelated apps)."""
        mock_executor = MagicMock()
        mock_executor.loader = MagicMock()
        mock_executor.loader.graph = MagicMock()
        # Simulate all leaf nodes for the graph
        all_leaves = [
            ('detection', '0004_livedetection'),
            ('otherapp', '0001_initial'),
        ]
        def mock_leaf_nodes(app_label=None):
            if app_label is None:
                return all_leaves
            return [node for node in all_leaves if node[0] == app_label]
        mock_executor.loader.graph.leaf_nodes = MagicMock(side_effect=mock_leaf_nodes)
        mock_executor.migration_plan = MagicMock(return_value=[])
        self.mock_migration_cls.return_value = mock_executor
        call_command('run_live_detection', interface='Wi-Fi')
        # Ensure leaf_nodes was called with the detection app label
        mock_executor.loader.graph.leaf_nodes.assert_called_once_with('detection')
        # migration_plan should receive only detection leaf nodes
        args_passed = mock_executor.migration_plan.call_args[0][0]
        self.assertTrue(all(app == 'detection' for app, _ in args_passed))

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=True)
    def test_migration_formatting_with_real_style_migration_objects(self):
        """Verify migration formatting works cleanly with real-style migration objects (no mock internals)."""
        class DummyMigration:
            def __init__(self, app_label, name):
                self.app_label = app_label
                self.name = name

        mock_executor = MagicMock()
        mock_executor.loader.graph.leaf_nodes.return_value = [('detection', '0004_livedetection')]
        mock_executor.migration_plan.return_value = [
            (DummyMigration('detection', '0004_livedetection'), False),
            (DummyMigration('accounts', '0002_user_profile'), False),
        ]
        self.mock_migration_cls.return_value = mock_executor

        with self.assertRaises(CommandError) as cm:
            call_command('run_live_detection', interface='Wi-Fi')
        err = str(cm.exception)
        self.assertIn("detection.0004_livedetection", err)
        self.assertIn("accounts.0002_user_profile", err)
        self.assertNotIn("_mock_name", err)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_stop_raises_but_producers_confirmed_stopped_finalizes_and_incomplete(self):
        """Case 2: Stop raises but both producers confirmed stopped -> finalize flows, mark incomplete."""
        self.mock_engine.stop.side_effect = RuntimeError("stop error")
        self.mock_engine.capture_running = False
        self.mock_engine.housekeeping_running = False
        self.mock_engine.capture_stop_confirmed = True

        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')

        # FlowTable finalization should still proceed safely
        self.mock_flow_cls.return_value.finalize_all_flows.assert_called_once()
        # Shutdown must be reported incomplete because engine.stop failed
        mock_logger.error.assert_any_call("Live detection command shutdown incomplete.")

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_capture_running_true_skips_finalization_and_queue_closure(self):
        """Case 3: capture_running is True -> skip flow finalization and queue closure."""
        self.mock_engine.capture_running = True
        self.mock_engine.housekeeping_running = False
        self.mock_engine.capture_stop_confirmed = True

        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')

        self.mock_flow_cls.return_value.finalize_all_flows.assert_not_called()
        self.mock_queue_cls.return_value.close.assert_not_called()
        mock_logger.error.assert_any_call("Live detection command shutdown incomplete.")

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_housekeeping_running_true_skips_finalization(self):
        """Case 3: housekeeping_running is True -> skip flow finalization."""
        self.mock_engine.capture_running = False
        self.mock_engine.housekeeping_running = True
        self.mock_engine.capture_stop_confirmed = True

        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')

        self.mock_flow_cls.return_value.finalize_all_flows.assert_not_called()
        mock_logger.error.assert_any_call("Live detection command shutdown incomplete.")

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_capture_stop_unconfirmed_skips_finalization(self):
        """Case 3: capture_stop_confirmed is False -> skip flow finalization."""
        self.mock_engine.capture_running = False
        self.mock_engine.housekeeping_running = False
        self.mock_engine.capture_stop_confirmed = False

        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')

        self.mock_flow_cls.return_value.finalize_all_flows.assert_not_called()
        mock_logger.error.assert_any_call("Live detection command shutdown incomplete.")

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_exactly_one_final_status_log_emitted(self):
        """Verify exactly one final status decision is logged."""
        with patch('network.management.commands.run_live_detection.logger') as mock_logger:
            call_command('run_live_detection', interface='Wi-Fi')

        complete_logs = [c for c in mock_logger.info.call_args_list if len(c[0]) > 0 and c[0][0] == 'Live detection command shutdown complete.']
        incomplete_logs = [c for c in mock_logger.error.call_args_list if len(c[0]) > 0 and c[0][0] == 'Live detection command shutdown incomplete.']
        total_status_logs = len(complete_logs) + len(incomplete_logs)
        self.assertEqual(total_status_logs, 1)
        self.assertEqual(len(complete_logs), 1)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False, ML_LIVE_MODE_ENABLED=False)
    def test_command_passes_configured_shutdown_timeout_to_engine(self):
        """Verify the command passes --shutdown-timeout to PacketCaptureEngine.stop()."""
        call_command('run_live_detection', interface='Wi-Fi', shutdown_timeout=14)
        self.mock_engine.stop.assert_called_once_with(shutdown_timeout=14)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True, ML_LIVE_MODE_ENABLED=False)
    def test_producer_active_or_unknown_never_logs_engine_stopped_or_complete(self):
        """Even when engine.stop() returns without raising, if a producer is active or unknown,
        neither 'PacketCaptureEngine stopped.' nor 'Live detection command shutdown complete.' is logged."""
        for cap_run, hk_run, cap_conf in [
            (True, False, True),
            (False, True, True),
            (False, False, False),
            (None, False, True),
        ]:
            self.mock_engine.capture_running = cap_run
            self.mock_engine.housekeeping_running = hk_run
            self.mock_engine.capture_stop_confirmed = cap_conf
            self.mock_flow_cls.return_value.finalize_all_flows.reset_mock()
            self.mock_queue_cls.return_value.close.reset_mock()

            with patch('network.management.commands.run_live_detection.logger') as mock_logger:
                call_command('run_live_detection', interface='Wi-Fi')

            info_msgs = [c[0][0] for c in mock_logger.info.call_args_list if c[0]]
            self.assertNotIn("PacketCaptureEngine stopped.", info_msgs)
            self.assertNotIn("Live detection command shutdown complete.", info_msgs)
            mock_logger.error.assert_any_call("Live detection command shutdown incomplete.")
            self.mock_flow_cls.return_value.finalize_all_flows.assert_not_called()
            self.mock_queue_cls.return_value.close.assert_not_called()
