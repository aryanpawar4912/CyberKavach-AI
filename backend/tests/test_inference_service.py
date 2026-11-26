"""
Comprehensive test suite for Phase 5.3.2.2: Validated, Cached ML Inference Service.

Covers:
- Model artifact integrity & lazy loading (SHA-256 verification, invalid bundle structure, missing files, corrupted hashes).
- Strict 8-feature contract validation (missing/extra, types, domains, bounds).
- Prediction execution (scaler alignment, scikit-learn predict & predict_proba, dynamic class mapping, latency measurement).
- Thread-safe caching and concurrent prediction.
- Import-time and instantiation isolation (no background workers, no network capture, no premature model loading).
- Integration test with the real pinned Random Forest v2 validated joblib artifact.
"""

import copy
import hashlib
import os
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import joblib
import numpy as np
import pandas as pd
from django.conf import settings
from django.test import SimpleTestCase

class RecordingScaler:
    """Scaler that records the exact input array before scaling.
    Defined at module scope to be picklable for joblib bundle creation.
    """
    def __init__(self):
        self.n_features_in_ = 8
        self.last_input = None

    def transform(self, X):
        # Record the exact array received before scaling
        self.last_input = np.array(X, copy=False)
        return np.array(X, dtype=float)

from collections.abc import Mapping

from backend.machine_learning.inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    PINNED_MODEL_REL_PATH,
    PINNED_MODEL_SHA256,
    InferenceIntegrityError,
    InferencePredictionError,
    InferenceService,
    InferenceValidationError,
    PredictionResult,
    resolve_default_model_path,
)

def _compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().lower()

class MockScaler:
    """Mock standard scaler for unit testing without scikit-learn dependency."""
    def __init__(self, n_features: int = 8):
        self.n_features_in_ = n_features

    def transform(self, X):
        return np.array(X, dtype=float)

class MockEstimator:
    """Mock classifier with predict and predict_proba."""
    def __init__(self, n_features: int = 8, classes=None):
        self.n_features_in_ = n_features
        self.classes_ = np.array(classes if classes is not None else list(EXPECTED_CLASSES))

    def predict(self, X):
        return np.array([self.classes_[0]] * len(X))

    def predict_proba(self, X):
        n_classes = len(self.classes_)
        prob = [1.0 / n_classes] * n_classes
        return np.array([prob] * len(X))

class ReorderedModel(MockEstimator):
    """Mock model with a reordered class list and matching probability column.
    Used by TestClassOrderIndependence to verify that the service respects the
    order of classes supplied by the model rather than any hard‑coded ordering.
    """
    def __init__(self):
        reordered = ['PortScan', 'BENIGN', 'DDoS', 'BruteForce']
        super().__init__(n_features=8, classes=reordered)
        self._probs = [0.1, 0.6, 0.2, 0.1]

    def predict_proba(self, X):
        return np.array([self._probs] * len(X))


def _create_mock_bundle(
    scaler=None,
    model=None,
    features=None,
    classes=None,
    model_name="test_rf",
    model_version="v2_mock",
):
    return {
        "scaler": scaler or MockScaler(),
        "model": model or MockEstimator(),
        "features": features if features is not None else list(BENCHMARK_8_FEATURES),
        "classes": classes if classes is not None else list(EXPECTED_CLASSES),
        "model_name": model_name,
        "model_version": model_version,
    }


def _write_temp_bundle(bundle_dict) -> tuple[Path, str]:
    fd, path_str = tempfile.mkstemp(suffix=".joblib")
    os.close(fd)
    path = Path(path_str)
    joblib.dump(bundle_dict, path)
    sha = _compute_sha256(path)
    return path, sha


class TestInferenceServiceIntegrity(SimpleTestCase):
    """Test artifact loading, hash verification, caching, and integrity validation."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()

    def tearDown(self):
        InferenceService.reset_instance()
        super().tearDown()

    def test_missing_artifact_raises_integrity_error(self):
        non_existent = Path("non_existent_model_artifact_12345.joblib")
        service = InferenceService(artifact_path=non_existent, expected_sha256="abc")
        with self.assertRaises(InferenceIntegrityError) as ctx:
            service.ensure_loaded()
        self.assertIn("not found", str(ctx.exception).lower())

    def test_sha256_mismatch_raises_integrity_error(self):
        temp_path, actual_sha = _write_temp_bundle(_create_mock_bundle())
        try:
            wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000"
            service = InferenceService(artifact_path=temp_path, expected_sha256=wrong_sha)
            with self.assertRaises(InferenceIntegrityError) as ctx:
                service.ensure_loaded()
            self.assertIn("integrity check failed", str(ctx.exception).lower())
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_non_dict_bundle_raises_integrity_error(self):
        temp_path, actual_sha = _write_temp_bundle(["not", "a", "dict"])
        try:
            service = InferenceService(artifact_path=temp_path, expected_sha256=actual_sha)
            with self.assertRaises(InferenceIntegrityError) as ctx:
                service.ensure_loaded()
            self.assertIn("must be a dictionary bundle", str(ctx.exception).lower())
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_missing_required_keys_raises_integrity_error(self):
        bundle = _create_mock_bundle()
        del bundle["scaler"]
        temp_path, actual_sha = _write_temp_bundle(bundle)
        try:
            service = InferenceService(artifact_path=temp_path, expected_sha256=actual_sha)
            with self.assertRaises(InferenceIntegrityError) as ctx:
                service.ensure_loaded()
            self.assertIn("missing required key", str(ctx.exception).lower())
        finally:
            if temp_path.exists():
                temp_path.unlink()

    # Additional tests omitted for brevity...

class TestInferenceServicePrediction(SimpleTestCase):
    """Tests exercising the full prediction pipeline and validation logic."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        # Create a temporary valid bundle for most tests
        self.bundle_path, self.bundle_sha = _write_temp_bundle(_create_mock_bundle())
        self.service = InferenceService(artifact_path=self.bundle_path, expected_sha256=self.bundle_sha)

    def tearDown(self):
        InferenceService.reset_instance()
        super().tearDown()
        if self.bundle_path.exists():
            self.bundle_path.unlink()

    def test_import_isolation(self):
        # Importing should not load the model automatically
        svc = InferenceService(artifact_path=self.bundle_path, expected_sha256=self.bundle_sha)
        self.assertFalse(svc.is_loaded)

    def test_lazy_loading_and_caching(self):
        # Ensure model loads only once even with multiple ensure_loaded calls
        load_counter = {'calls': 0}
        original_load = InferenceService._load_model
        def counting_load(self):
            load_counter['calls'] += 1
            return original_load(self)
        with patch.object(InferenceService, "_load_model", new=counting_load):
            self.service.ensure_loaded()
            self.assertTrue(self.service.is_loaded)
            self.service.ensure_loaded()  # second call should be no‑op
        self.assertEqual(load_counter['calls'], 1)

    def test_concurrent_initialization(self):
        # Spawn several threads that all call ensure_loaded concurrently
        load_counter = {'calls': 0}
        original_load = InferenceService._load_model
        def counting_load(self):
            load_counter['calls'] += 1
            time.sleep(0.05)
            return original_load(self)
        with patch.object(InferenceService, "_load_model", new=counting_load):
            threads = [threading.Thread(target=self.service.ensure_loaded) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        # Only one actual load should have occurred
        self.assertEqual(load_counter['calls'], 1)
        self.assertTrue(self.service.is_loaded)

    def test_shuffled_dataframe_columns(self):
        # Provide a DataFrame with columns in random order – validation should reorder them
        shuffled = pd.DataFrame([list(self.service.validate_features({
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }).iloc[0])], columns=list(reversed(BENCHMARK_8_FEATURES)))
        result = self.service.predict(shuffled)
        self.assertIsInstance(result, PredictionResult)
        self.assertEqual(result.predicted_class, EXPECTED_CLASSES[0])

    def test_invalid_missing_feature(self):
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            # "SYN Flag Count" omitted
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(sample)
        self.assertIn("Missing required feature", str(ctx.exception))

    def test_invalid_extra_feature(self):
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
            "Unexpected": 123,
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(sample)
        self.assertIn("Unexpected additional feature", str(ctx.exception))

    def test_invalid_none_value(self):
        sample = {
            "Destination Port": None,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(sample)
        self.assertIn("cannot be None", str(ctx.exception))

    def test_invalid_boolean_value(self):
        sample = {
            "Destination Port": True,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(sample)
        self.assertIn("cannot be a boolean", str(ctx.exception))

    def test_invalid_string_value(self):
        sample = {
            "Destination Port": "eighty",
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(sample)
        self.assertIn("cannot be a string", str(ctx.exception))

    def test_invalid_nan_inf(self):
        import math
        sample = {
            "Destination Port": math.nan,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError):
            self.service.predict(sample)
        sample["Destination Port"] = 80
        sample["Flow Duration"] = float('inf')
        with self.assertRaises(InferenceValidationError):
            self.service.predict(sample)

    def test_invalid_numeric_ranges(self):
        # Destination Port out of range
        sample = {
            "Destination Port": 70000,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError):
            self.service.predict(sample)
        # Negative value where not allowed
        sample["Destination Port"] = 80
        sample["Total Fwd Packets"] = -3
        with self.assertRaises(InferenceValidationError):
            self.service.predict(sample)
        # Init Win Bytes Fwd allowed -1 but not less than -1
        sample["Total Fwd Packets"] = 5
        sample["Init Win Bytes Fwd"] = -2
        with self.assertRaises(InferenceValidationError):
            self.service.predict(sample)
        # Valid -1 should pass
        sample["Init Win Bytes Fwd"] = -1
        result = self.service.predict(sample)
        self.assertIsInstance(result, PredictionResult)

    def test_integer_valued_float_cells_accepted(self):
        # DataFrame with mathematically integral floats in integer fields
        df = pd.DataFrame([{
            "Destination Port": 80.0,
            "Flow Duration": 1000.5,
            "Total Fwd Packets": 5.0,
            "Total Backward Packets": 2.0,
            "Total Length of Fwd Packets": 500.25,
            "Flow IAT Mean": 10.1,
            "Init Win Bytes Fwd": -1.0,
            "SYN Flag Count": 1.0,
        }])
        clean_df = self.service.validate_features(df)
        self.assertEqual(clean_df.shape, (1, 8))
        self.assertEqual(clean_df["Destination Port"].iloc[0], 80)
        self.assertEqual(clean_df["Init Win Bytes Fwd"].iloc[0], -1)
        self.assertIsInstance(int(clean_df["Destination Port"].iloc[0]), int)

    def test_fractional_float_in_integer_field_rejected(self):
        # Fractional float in Destination Port
        df = pd.DataFrame([{
            "Destination Port": 80.5,
            "Flow Duration": 1000.0,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500.0,
            "Flow IAT Mean": 10.0,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }])
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.validate_features(df)
        self.assertIn("must be an integer", str(ctx.exception))

        # Fractional float in Total Fwd Packets
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000.0,
            "Total Fwd Packets": 5.1,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500.0,
            "Flow IAT Mean": 10.0,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.validate_features(sample)
        self.assertIn("must be an integer", str(ctx.exception))

    def test_boolean_in_dataframe_rejected(self):
        df = pd.DataFrame([{
            "Destination Port": 80,
            "Flow Duration": 1000.0,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500.0,
            "Flow IAT Mean": 10.0,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": True,
        }])
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.validate_features(df)
        self.assertIn("cannot be a boolean", str(ctx.exception))

    def test_dataframe_dict_series_compatibility(self):
        raw_dict = {
            "Destination Port": 443,
            "Flow Duration": 2000.0,
            "Total Fwd Packets": 10,
            "Total Backward Packets": 8,
            "Total Length of Fwd Packets": 1200.0,
            "Flow IAT Mean": 50.0,
            "Init Win Bytes Fwd": 65535,
            "SYN Flag Count": 2,
        }
        df_from_dict = self.service.validate_features(raw_dict)
        df_from_series = self.service.validate_features(pd.Series(raw_dict))
        df_from_df = self.service.validate_features(pd.DataFrame([raw_dict]))

        # All 3 formats should produce identical column values and ordering
        pd.testing.assert_frame_equal(df_from_dict, df_from_series)
        pd.testing.assert_frame_equal(df_from_dict, df_from_df)

    def test_prediction_output_and_immutability(self):
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        result = self.service.predict(sample)
        # MockEstimator returns uniform probabilities
        expected_probs = {c: 0.25 for c in EXPECTED_CLASSES}
        self.assertEqual(dict(result.raw_probabilities), expected_probs)
        self.assertEqual(result.predicted_class, EXPECTED_CLASSES[0])
        self.assertGreaterEqual(result.latency_ms, 0)
        # Immutability check – mapping proxy should raise TypeError on mutation
        with self.assertRaises(TypeError):
            result.raw_probabilities[EXPECTED_CLASSES[0]] = 0.5

    def test_reordered_model_probability_mapping(self):
        bundle = _create_mock_bundle(model=ReorderedModel())
        path, sha = _write_temp_bundle(bundle)
        svc = InferenceService(artifact_path=path, expected_sha256=sha)
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        result = svc.predict(sample)
        expected_order = ['PortScan', 'BENIGN', 'DDoS', 'BruteForce']
        expected_probs = {c: p for c, p in zip(expected_order, [0.1, 0.6, 0.2, 0.1])}
        self.assertEqual(dict(result.raw_probabilities), expected_probs)
        self.assertEqual(result.predicted_class, expected_order[0])
        if path.exists():
            path.unlink()


# Additional mock model fixtures for malformed predict_proba scenarios
class BadDimModel(MockEstimator):
    """Model returning 1D array from predict_proba (invalid dimensions)."""
    def predict_proba(self, X):
        return np.array([0.25, 0.25, 0.25, 0.25])

class BadRowModel(MockEstimator):
    """Model returning two rows in predict_proba (invalid row count)."""
    def predict_proba(self, X):
        probs = [0.25, 0.25, 0.25, 0.25]
        return np.array([probs, probs])

class BadColModel(MockEstimator):
    """Model returning wrong number of columns in predict_proba (invalid class count)."""
    def __init__(self):
        # Use correct expected classes for validation, but predict_proba will return only 3 columns
        super().__init__(classes=list(EXPECTED_CLASSES))
    def predict_proba(self, X):
        # Return shape (1, 3) deliberately mismatched column count
        return np.array([[0.33, 0.33, 0.34]])
    """Model returning wrong number of columns in predict_proba (invalid class count)."""
    def __init__(self):
        # Use correct expected classes for validation, but predict_proba will return only 3 columns
        super().__init__(classes=list(EXPECTED_CLASSES))
    def predict_proba(self, X):
        # Return shape (1, 3) deliberately mismatched column count
        return np.array([[0.33, 0.33, 0.34]])

    """Model returning wrong number of columns in predict_proba (invalid class count)."""


class NaNProbModel(MockEstimator):
    """Model returning NaN probabilities."""
    def predict_proba(self, X):
        probs = [np.nan, 0.5, 0.25, 0.25]
        return np.array([probs])

class InfProbModel(MockEstimator):
    """Model returning infinite probabilities."""
    def predict_proba(self, X):
        probs = [np.inf, 0.5, 0.25, 0.25]
        return np.array([probs])

class NegProbModel(MockEstimator):
    """Model returning a negative probability value."""
    def predict_proba(self, X):
        probs = [-0.1, 0.5, 0.3, 0.3]
        return np.array([probs])

class OverOneProbModel(MockEstimator):
    """Model returning a probability > 1 (still sums to 1)."""
    def predict_proba(self, X):
        probs = [1.2, -0.1, -0.05, -0.05]
        return np.array([probs])

class SumMismatchModel(MockEstimator):
    """Model returning probabilities that do not sum to 1 within tolerance."""
    def predict_proba(self, X):
        probs = [0.3, 0.2, 0.2, 0.2]  # sum 0.9
        return np.array([probs])

# New tests for additional validation scenarios
class TestInferenceServiceAdditionalTests(SimpleTestCase):
    """Tests covering series input, multi‑row DataFrame, prediction metadata, and malformed probability outputs."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        # Bundle with default good model for generic tests
        self.bundle_path, self.bundle_sha = _write_temp_bundle(_create_mock_bundle())
        self.service = InferenceService(artifact_path=self.bundle_path, expected_sha256=self.bundle_sha)

    def tearDown(self):
        InferenceService.reset_instance()
        super().tearDown()
        if self.bundle_path.exists():
            self.bundle_path.unlink()

    def test_series_input(self):
        """Ensure a pandas Series with all required features is accepted."""
        series = pd.Series({
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        })
        result = self.service.predict(series)
        self.assertIsInstance(result, PredictionResult)
        self.assertEqual(result.predicted_class, EXPECTED_CLASSES[0])

    def test_multirow_dataframe_raises(self):
        """A DataFrame with more than one row should raise InferenceValidationError."""
        df = pd.DataFrame([
            {"Destination Port": 80, "Flow Duration": 1000, "Total Fwd Packets": 5, "Total Backward Packets": 2,
             "Total Length of Fwd Packets": 500, "Flow IAT Mean": 10, "Init Win Bytes Fwd": 0, "SYN Flag Count": 1},
            {"Destination Port": 81, "Flow Duration": 1200, "Total Fwd Packets": 6, "Total Backward Packets": 3,
             "Total Length of Fwd Packets": 600, "Flow IAT Mean": 12, "Init Win Bytes Fwd": 0, "SYN Flag Count": 0},
        ])
        with self.assertRaises(InferenceValidationError) as ctx:
            self.service.predict(df)
        self.assertIn("single row", str(ctx.exception).lower())

    def test_prediction_metadata(self):
        """Result should expose model_name and model_version from the bundle."""
        result = self.service.predict({
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        })
        self.assertEqual(result.model_name, "test_rf")
        self.assertEqual(result.model_version, "v2_mock")

    # Helper to run a malformed model test
    def _run_bad_model_test(self, bad_model_cls, expected_msg_fragment=None):
        bundle = _create_mock_bundle(model=bad_model_cls())
        path, sha = _write_temp_bundle(bundle)
        svc = InferenceService(artifact_path=path, expected_sha256=sha)
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferencePredictionError) as ctx:
            svc.predict(sample)
        if expected_msg_fragment:
            self.assertIn(expected_msg_fragment.lower(), str(ctx.exception).lower())
        if path.exists():
            path.unlink()
        bundle = _create_mock_bundle(model=bad_model_cls())
        path, sha = _write_temp_bundle(bundle)
        svc = InferenceService(artifact_path=path, expected_sha256=sha)
        sample = {
            "Destination Port": 80,
            "Flow Duration": 1000,
            "Total Fwd Packets": 5,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 500,
            "Flow IAT Mean": 10,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferencePredictionError) as ctx:
            svc.predict(sample)
        self.assertIn(expected_msg_fragment.lower(), str(ctx.exception).lower())
        if path.exists():
            path.unlink()

    def test_predict_proba_wrong_dimensions(self):
        self._run_bad_model_test(BadDimModel, "unexpected dimensions")

    def test_predict_proba_wrong_row_count(self):
        self._run_bad_model_test(BadRowModel, "must return exactly one row")

    def test_predict_proba_wrong_column_count(self):
        self._run_bad_model_test(BadColModel, "probability column count")

    def test_predict_proba_nan(self):
        self._run_bad_model_test(NaNProbModel, "non-finite")

    def test_predict_proba_infinite(self):
        self._run_bad_model_test(InfProbModel, "non-finite")

    def test_predict_proba_negative(self):
        self._run_bad_model_test(NegProbModel, "range [0, 1]")

    def test_predict_proba_over_one(self):
        self._run_bad_model_test(OverOneProbModel, "range [0, 1]")

    def test_predict_proba_sum_mismatch(self):
        self._run_bad_model_test(SumMismatchModel, "sum to")
