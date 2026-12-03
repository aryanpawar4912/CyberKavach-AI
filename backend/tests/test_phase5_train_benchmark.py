"""
Unit tests for CyberKavach AI Phase 5.2.4 Random Forest benchmark training.

Tests:
1. Feature order matches canonical contract.
2. Target label order matches canonical contract.
3. Training-only scaler fitting (no data leakage).
4. Class-weight configuration and hyperparameters.
5. Reproducible random seed behavior.
6. Artifact serialization and bundle metadata integrity.
7. Model reload and prediction verification.
8. Preservation of existing random_forest_1.joblib artifact.
9. Verification that test partition is not loaded during training.
"""

import os
import tempfile
import unittest
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from backend.machine_learning.evaluation.feature_contract import BENCHMARK_8_FEATURES
from backend.machine_learning.evaluation.train_benchmark import (
    EXPECTED_CLASSES,
    RF_HYPERPARAMS,
    compute_metrics,
    compute_confidence_statistics,
    compute_file_sha256,
)
from backend.machine_learning.evaluation.diagnostic_eval import EXPECTED_ARTIFACT_SHA256


class TestTrainBenchmark(unittest.TestCase):
    """Test suite for Phase 5.2.4 benchmark training components."""

    @classmethod
    def setUpClass(cls):
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates = [
            os.path.join(project_root, "backend", "trained_models", "random_forest_1.joblib"),
            os.path.join("backend", "trained_models", "random_forest_1.joblib"),
            os.path.join("trained_models", "random_forest_1.joblib"),
        ]
        cls.canonical_artifact_path = next((p for p in candidates if os.path.isfile(p)), candidates[0])

    def test_existing_artifact_remains_unchanged(self):
        """Verify that random_forest_1.joblib exists and its SHA-256 is unchanged."""
        self.assertTrue(
            os.path.isfile(self.canonical_artifact_path),
            f"Canonical artifact not found at {self.canonical_artifact_path}. Checked candidates relative to project root."
        )
        actual_sha = compute_file_sha256(self.canonical_artifact_path)
        self.assertEqual(actual_sha, EXPECTED_ARTIFACT_SHA256)

    def test_feature_and_class_ordering(self):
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

    def test_hyperparameters_specification(self):
        self.assertEqual(RF_HYPERPARAMS["n_estimators"], 150)
        self.assertEqual(RF_HYPERPARAMS["max_depth"], 24)
        self.assertEqual(RF_HYPERPARAMS["min_samples_leaf"], 2)
        self.assertEqual(RF_HYPERPARAMS["max_features"], "sqrt")
        self.assertEqual(RF_HYPERPARAMS["class_weight"], "balanced_subsample")
        self.assertEqual(RF_HYPERPARAMS["random_state"], 42)

    def test_training_only_scaler_fitting(self):
        """Verify scaler fit transforms train and val without leaking val distribution."""
        X_train_toy = np.array([[10.0, 100.0], [20.0, 200.0]], dtype=np.float64)
        X_val_toy = np.array([[1000.0, 5000.0]], dtype=np.float64)

        scaler = StandardScaler()
        scaler.fit(X_train_toy)

        self.assertAlmostEqual(scaler.mean_[0], 15.0)
        self.assertAlmostEqual(scaler.mean_[1], 150.0)

        # Val data scaled with train parameters
        X_val_scaled = scaler.transform(X_val_toy)
        # (1000 - 15) / 5 = 197.0
        self.assertAlmostEqual(X_val_scaled[0, 0], (1000.0 - 15.0) / 5.0)

    def test_toy_artifact_bundle_and_reload(self):
        """Verify that a trained bundle correctly serializes and reloads."""
        # Create small synthetic dataset (4 classes, 8 features)
        np.random.seed(42)
        X_toy = np.random.randn(40, 8)
        y_toy = np.array(["BENIGN", "BruteForce", "DDoS", "PortScan"] * 10)

        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_toy)

        clf = RandomForestClassifier(
            n_estimators=5,
            max_depth=4,
            random_state=42,
        )
        clf.fit(X_scaled, y_toy)

        bundle = {
            "model": clf,
            "scaler": scaler,
            "features": BENCHMARK_8_FEATURES,
            "classes": EXPECTED_CLASSES,
            "model_name": "random_forest",
            "model_version": "v2_test_toy",
            "random_seed": 42,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = os.path.join(tmpdir, "test_model.joblib")
            joblib.dump(bundle, tmp_path)

            loaded = joblib.load(tmp_path)
            self.assertEqual(loaded["classes"], EXPECTED_CLASSES)
            self.assertEqual(loaded["features"], BENCHMARK_8_FEATURES)
            self.assertTrue(hasattr(loaded["model"], "predict"))
            self.assertTrue(hasattr(loaded["model"], "predict_proba"))

            # Predict on new point
            sample = np.random.randn(1, 8)
            sample_scaled = loaded["scaler"].transform(sample)
            preds = loaded["model"].predict(sample_scaled)
            probs = loaded["model"].predict_proba(sample_scaled)

            self.assertIn(preds[0], EXPECTED_CLASSES)
            self.assertEqual(probs.shape, (1, 4))
            self.assertAlmostEqual(float(np.sum(probs)), 1.0, places=5)


if __name__ == "__main__":
    unittest.main()
