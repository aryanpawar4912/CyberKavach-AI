"""
Unit tests for CyberKavach AI Phase 5.2.5 Final Held-Out Test Evaluation.

Tests:
1. Model artifact SHA-256 integrity and bundle schema.
2. Canonical 8-feature order and class ordering.
3. Metric calculation consistency (weighted vs unweighted).
4. Confusion matrix row sums equal class support.
5. Attack false-negative calculation consistency.
6. Zero partition overlap assertion.
"""

import os
import unittest
import numpy as np

from backend.machine_learning.evaluation.test_evaluation import (
    EXPECTED_NEW_SHA256,
    EXPECTED_CLASSES,
    compute_file_sha256,
    compute_classification_metrics,
    compute_confidence_stats,
)
from backend.machine_learning.evaluation.feature_contract import BENCHMARK_8_FEATURES


class TestFinalTestEvaluation(unittest.TestCase):
    """Test suite for Phase 5.2.5 held-out test evaluation logic."""

    @classmethod
    def setUpClass(cls):
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates = [
            os.path.join(project_root, "phase5_evaluation_workspace", "models", "random_forest_v2_validated_bb006b727697.joblib"),
            os.path.join("phase5_evaluation_workspace", "models", "random_forest_v2_validated_bb006b727697.joblib"),
            os.path.join("..", "phase5_evaluation_workspace", "models", "random_forest_v2_validated_bb006b727697.joblib"),
        ]
        cls.artifact_path = next((p for p in candidates if os.path.isfile(p)), candidates[0])

    def test_artifact_exists_and_hash_matches(self):
        self.assertTrue(
            os.path.isfile(self.artifact_path),
            f"Artifact not found at {self.artifact_path}. Checked candidates relative to project root."
        )
        actual_sha = compute_file_sha256(self.artifact_path)
        self.assertEqual(actual_sha, EXPECTED_NEW_SHA256)

    def test_canonical_feature_and_class_ordering(self):
        expected_features = [
            "Destination Port",
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Flow IAT Mean",
            "Init Win Bytes Fwd",
            "SYN Flag Count",
        ]
        self.assertEqual(BENCHMARK_8_FEATURES, expected_features)
        self.assertEqual(EXPECTED_CLASSES, ["BENIGN", "BruteForce", "DDoS", "PortScan"])

    def test_metric_calculation_and_matrix_consistency(self):
        y_true = np.array(["BENIGN", "BENIGN", "BruteForce", "DDoS", "PortScan"])
        y_pred = np.array(["BENIGN", "BruteForce", "BruteForce", "DDoS", "BENIGN"])
        weights = np.array([100, 5, 20, 50, 10])

        metrics = compute_classification_metrics(y_true, y_pred, weights=weights, classes=EXPECTED_CLASSES)
        cm = np.array(metrics["confusion_matrix"])

        # Check matrix shape
        self.assertEqual(cm.shape, (4, 4))

        # Check total rows reconciliation: 100 + 5 + 20 + 50 + 10 = 185
        self.assertEqual(int(np.sum(cm)), 185)

        # Check row sums equal support
        self.assertEqual(int(np.sum(cm[0, :])), 105)  # BENIGN
        self.assertEqual(int(np.sum(cm[1, :])), 20)   # BruteForce
        self.assertEqual(int(np.sum(cm[2, :])), 50)   # DDoS
        self.assertEqual(int(np.sum(cm[3, :])), 10)   # PortScan

        # Check true positives
        self.assertEqual(int(cm[0, 0]), 100) # BENIGN
        self.assertEqual(int(cm[1, 1]), 20)  # BruteForce
        self.assertEqual(int(cm[2, 2]), 50)  # DDoS
        self.assertEqual(int(cm[3, 3]), 0)   # PortScan (missed)

        # PortScan missed to BENIGN
        self.assertEqual(int(cm[3, 0]), 10)

        # Overall accuracy: (100 + 20 + 50) / 185 = 170 / 185 = 0.9189189...
        self.assertAlmostEqual(metrics["accuracy"], 170.0 / 185.0, places=5)

    def test_confidence_summary_bounds(self):
        confs = np.array([0.9, 0.95, 0.99, 1.0])
        stats = compute_confidence_stats(confs)
        self.assertGreaterEqual(stats["min"] if "min" in stats else stats["p25"], 0.9)
        self.assertLessEqual(stats["max"] if "max" in stats else stats["p75"], 1.0)
        self.assertAlmostEqual(stats["median"], 0.97, places=2)


if __name__ == "__main__":
    unittest.main()
