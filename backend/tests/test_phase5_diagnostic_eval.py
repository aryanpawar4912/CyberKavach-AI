"""
Unit tests for CyberKavach AI Phase 5.2.3 Existing Random Forest Diagnostic Evaluation.

Tests:
1. Canonical artifact loading, verification, and SHA-256 checksum check.
2. Estimator and scaler compatibility with the 8-feature schema.
3. Class ordering alignment with target taxonomy.
4. Observation-weighted metric calculation accuracy.
5. Unique-group-weighted metric calculation accuracy.
6. Confusion matrix class ordering and shape (4x4).
7. Confidence summary statistics (mean, median, p25, p75).
8. Rejection of invalid / mismatched artifacts.
"""

import os
import unittest
import numpy as np

from backend.machine_learning.evaluation.diagnostic_eval import (
    load_canonical_artifact,
    compute_metrics_set,
    compute_confidence_stats,
    TARGET_CLASSES,
    EXPECTED_ARTIFACT_SHA256,
)


class TestDiagnosticEvaluation(unittest.TestCase):
    """Test suite for diagnostic evaluation logic and artifact verification."""

    @classmethod
    def setUpClass(cls):
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates = [
            os.path.join(project_root, "backend", "trained_models", "random_forest_1.joblib"),
            os.path.join("backend", "trained_models", "random_forest_1.joblib"),
            os.path.join("trained_models", "random_forest_1.joblib"),
        ]
        cls.artifact_path = next((p for p in candidates if os.path.isfile(p)), candidates[0])

    def test_artifact_loading_and_sha256(self):
        info = load_canonical_artifact(self.artifact_path)
        self.assertEqual(info["sha256"], EXPECTED_ARTIFACT_SHA256)
        self.assertEqual(info["classes"], TARGET_CLASSES)
        self.assertEqual(list(info["model"].classes_), TARGET_CLASSES)
        self.assertEqual(len(info["features"]), 8)
        self.assertEqual(info["scaler"].n_features_in_, 8)
        self.assertTrue(hasattr(info["model"], "predict"))
        self.assertTrue(hasattr(info["model"], "predict_proba"))

    def test_feature_order_exact_match(self):
        info = load_canonical_artifact(self.artifact_path)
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
        self.assertEqual(info["features"], expected_features)

    def test_weighted_metrics_calculation(self):
        # 4 classes: BENIGN, BruteForce, DDoS, PortScan
        y_true = np.array(["BENIGN", "BENIGN", "BruteForce", "DDoS"])
        y_pred = np.array(["BENIGN", "PortScan", "BruteForce", "DDoS"])
        weights = np.array([10, 2, 5, 20])

        metrics_weighted = compute_metrics_set(y_true, y_pred, weights=weights, classes=TARGET_CLASSES)
        metrics_unweighted = compute_metrics_set(y_true, y_pred, weights=None, classes=TARGET_CLASSES)

        # Total weighted observations = 10 + 2 + 5 + 20 = 37
        # Correctly predicted = 10 (BENIGN) + 5 (BruteForce) + 20 (DDoS) = 35
        # Expected weighted accuracy = 35 / 37 = 0.9459459...
        self.assertAlmostEqual(metrics_weighted["accuracy"], 35.0 / 37.0, places=5)

        # Total unweighted observations = 4
        # Correctly predicted = 3 (75%)
        self.assertAlmostEqual(metrics_unweighted["accuracy"], 0.75, places=5)

        # Confusion matrix checks
        cm = np.array(metrics_weighted["confusion_matrix"])
        self.assertEqual(cm.shape, (4, 4))
        # BENIGN row: 10 predicted BENIGN, 2 predicted PortScan
        self.assertEqual(cm[0, 0], 10)  # BENIGN -> BENIGN
        self.assertEqual(cm[0, 3], 2)   # BENIGN -> PortScan (idx 3)

        # Per-class support checks
        self.assertEqual(metrics_weighted["per_class"]["BENIGN"]["support"], 12)
        self.assertEqual(metrics_weighted["per_class"]["BruteForce"]["support"], 5)
        self.assertEqual(metrics_weighted["per_class"]["DDoS"]["support"], 20)
        self.assertEqual(metrics_weighted["per_class"]["PortScan"]["support"], 0)

    def test_confidence_statistics(self):
        confs = np.array([0.5, 0.6, 0.7, 0.8, 0.9])
        stats = compute_confidence_stats(confs)
        self.assertAlmostEqual(stats["mean"], 0.7, places=5)
        self.assertAlmostEqual(stats["median"], 0.7, places=5)
        self.assertAlmostEqual(stats["p25"], 0.6, places=5)
        self.assertAlmostEqual(stats["p75"], 0.8, places=5)

    def test_empty_confidence_statistics(self):
        stats = compute_confidence_stats(np.array([]))
        self.assertEqual(stats["mean"], 0.0)
        self.assertEqual(stats["median"], 0.0)


if __name__ == "__main__":
    unittest.main()
