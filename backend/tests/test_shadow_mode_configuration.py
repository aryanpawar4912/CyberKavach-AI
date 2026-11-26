"""
Tests for Phase 5.3.2.1: Shadow Mode Configuration Foundation.
Verifies setting presence, default values, independence, and side-effect-free import.
"""

import os
import sys
import threading
import unittest
from pathlib import Path

backend_dir = str(Path(__file__).resolve().parent.parent)
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.config.settings")
import django
django.setup()

from django.conf import settings
from django.test import SimpleTestCase


class ShadowModeConfigurationTests(SimpleTestCase):
    """Verify shadow mode configuration flags and isolation."""

    def test_shadow_mode_setting_exists(self):
        """ML_SHADOW_MODE_ENABLED must be defined in Django settings."""
        self.assertTrue(hasattr(settings, 'ML_SHADOW_MODE_ENABLED'))

    def test_shadow_mode_defaults_to_false(self):
        """ML_SHADOW_MODE_ENABLED must default to False."""
        self.assertIs(settings.ML_SHADOW_MODE_ENABLED, False)

    def test_ml_inference_enabled_remains_false(self):
        """ML_INFERENCE_ENABLED must remain False."""
        self.assertIs(settings.ML_INFERENCE_ENABLED, False)

    def test_import_and_access_has_no_active_capture_side_effects(self):
        """Accessing settings must not launch packet capture or background threads."""
        from backend.network.views_monitor import engine
        self.assertFalse(engine._is_running)
        self.assertIsNone(engine._sniffer)

    def test_import_and_access_does_not_start_flow_housekeeping(self):
        """Housekeeping worker must not be running automatically upon settings access."""
        from backend.network.views_monitor import engine
        self.assertIsNone(engine.flow_table._housekeeping_thread)

    def test_configuration_matrix_independence(self):
        """Verify that ML_INFERENCE_ENABLED and ML_SHADOW_MODE_ENABLED are independent booleans."""
        # Both settings must be boolean types
        self.assertIsInstance(settings.ML_INFERENCE_ENABLED, bool)
        self.assertIsInstance(settings.ML_SHADOW_MODE_ENABLED, bool)

        # Neither setting should automatically alter the other
        with self.settings(ML_SHADOW_MODE_ENABLED=True):
            self.assertTrue(settings.ML_SHADOW_MODE_ENABLED)
            self.assertFalse(settings.ML_INFERENCE_ENABLED)

        with self.settings(ML_INFERENCE_ENABLED=True):
            self.assertTrue(settings.ML_INFERENCE_ENABLED)
            self.assertFalse(settings.ML_SHADOW_MODE_ENABLED)


if __name__ == '__main__':
    unittest.main()
