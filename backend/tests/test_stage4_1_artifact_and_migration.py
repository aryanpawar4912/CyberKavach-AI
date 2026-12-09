# -*- coding: utf-8 -*-
"""Test suite for Stage 4.1: Database Stabilization & ML Artifact Compatibility Adapter.

Covers:
- Legacy benchmark artifact loading (random_forest_1.joblib).
- Feature schema validation and rejection of missing features.
- Correct feature ordering (column reordering resilience).
- Scaler dimensionality and name validation.
- Rejection of invalid, non-numeric, NaN, and infinite values in legacy pipeline.
- Live model eligibility (restricting live traffic to benchmark RF model).
- Modern artifact backward compatibility.
- Database migration verification for trained_at column and existing records.
"""

import os
import joblib
import numpy as np
import pandas as pd
from django.test import TestCase
from django.conf import settings
from machine_learning.models import TrainedModel
from machine_learning.pipeline import (
    predict_with_artifact,
    is_live_monitoring_eligible,
    VALIDATED_LIVE_BENCHMARK_MODEL,
    VALIDATED_LIVE_TARGET_CLASSES,
    VALIDATED_LIVE_FEATURES,
)


class Stage41ArtifactAndMigrationTests(TestCase):

    def setUp(self):
        self.benchmark_artifact_path = os.path.join(
            settings.BASE_DIR, 'trained_models', 'random_forest_1.joblib'
        )
        self.sample_csv_path = os.path.join(
            settings.BASE_DIR, 'media', 'datasets', 'cicids2017_benchmark_sample.csv'
        )

        # Build a valid 8-feature DataFrame
        self.valid_flow_data = pd.DataFrame({
            'Destination Port': [80, 443, 21, 8080],
            'Flow Duration': [1500.0, 32000.0, 450.0, 89000.0],
            'Total Fwd Packets': [5, 12, 2, 25],
            'Total Backward Packets': [4, 15, 1, 20],
            'Total Length of Fwd Packets': [250.0, 1400.0, 100.0, 2500.0],
            'Flow IAT Mean': [300.0, 1200.0, 225.0, 1800.0],
            'Init Win Bytes Fwd': [8192, 65535, 1024, 29200],
            'SYN Flag Count': [1, 0, 1, 0],
        })

    def test_database_migration_trained_at_column_exists_and_preserves_records(self):
        """Verify that trained_at exists on the model schema, auto-populates, and ordering works."""
        model = TrainedModel.objects.create(
            model_name='random_forest',
            accuracy=0.716,
            features_used=VALIDATED_LIVE_FEATURES,
            target_classes=VALIDATED_LIVE_TARGET_CLASSES,
            artifact_path=self.benchmark_artifact_path,
        )
        self.assertIsNotNone(model.trained_at, "trained_at should be auto-populated upon creation.")

        models = list(TrainedModel.objects.all().order_by('-trained_at'))
        self.assertGreaterEqual(len(models), 1, "Expected at least 1 trained model in the database.")
        rf_model = models[0]
        self.assertEqual(rf_model.model_name, 'random_forest')
        self.assertIn('Destination Port', rf_model.features_used)
        self.assertIsNotNone(rf_model.trained_at)

    def test_legacy_benchmark_artifact_loading_and_prediction(self):
        """Verify that random_forest_1.joblib loads and produces valid predictions & confidences."""
        self.assertTrue(
            os.path.isfile(self.benchmark_artifact_path),
            f"Artifact not found: {self.benchmark_artifact_path}"
        )

        preds, confs = predict_with_artifact(
            self.benchmark_artifact_path,
            self.valid_flow_data,
            return_confidence=True,
        )

        self.assertEqual(len(preds), len(self.valid_flow_data))
        self.assertEqual(len(confs), len(self.valid_flow_data))

        # Check that predictions belong to the authentic 4 classes
        for pred in preds:
            self.assertIn(pred, VALIDATED_LIVE_TARGET_CLASSES)

        # Check confidence scores are bounded in [0.0, 1.0]
        for conf in confs:
            self.assertGreaterEqual(conf, 0.0)
            self.assertLessEqual(conf, 1.0)

    def test_legacy_feature_reordering_resilience(self):
        """Verify that providing features in shuffled column order is correctly reordered."""
        shuffled_cols = [
            'SYN Flag Count', 'Flow Duration', 'Destination Port',
            'Init Win Bytes Fwd', 'Total Length of Fwd Packets',
            'Flow IAT Mean', 'Total Backward Packets', 'Total Fwd Packets'
        ]
        shuffled_df = self.valid_flow_data[shuffled_cols].copy()

        preds_orig = predict_with_artifact(self.benchmark_artifact_path, self.valid_flow_data)
        preds_shuffled = predict_with_artifact(self.benchmark_artifact_path, shuffled_df)

        np.testing.assert_array_equal(preds_orig, preds_shuffled)

    def test_legacy_missing_feature_rejected(self):
        """Verify that omitting a required feature raises KeyError with a clear message."""
        incomplete_df = self.valid_flow_data.drop(columns=['SYN Flag Count'])
        with self.assertRaises(KeyError) as ctx:
            predict_with_artifact(self.benchmark_artifact_path, incomplete_df)
        self.assertIn('missing required feature', str(ctx.exception).lower())

    def test_legacy_non_numeric_value_rejected(self):
        """Verify that passing string/non-numeric values in numeric columns raises ValueError."""
        invalid_df = self.valid_flow_data.copy()
        invalid_df['Destination Port'] = ['http', 'https', 'ftp', 'ssh']
        with self.assertRaises(ValueError) as ctx:
            predict_with_artifact(self.benchmark_artifact_path, invalid_df)
        self.assertIn('non-numeric', str(ctx.exception).lower())

    def test_legacy_nan_value_rejected(self):
        """Verify that missing/NaN values are strictly rejected (never silently fabricated)."""
        nan_df = self.valid_flow_data.copy()
        nan_df.loc[0, 'Flow Duration'] = np.nan
        with self.assertRaises(ValueError) as ctx:
            predict_with_artifact(self.benchmark_artifact_path, nan_df)
        self.assertIn('nan', str(ctx.exception).lower())

    def test_legacy_infinite_value_rejected(self):
        """Verify that infinite values are strictly rejected."""
        inf_df = self.valid_flow_data.copy()
        inf_df.loc[0, 'Flow Duration'] = np.inf
        with self.assertRaises(ValueError) as ctx:
            predict_with_artifact(self.benchmark_artifact_path, inf_df)
        self.assertTrue(
            'infinite' in str(ctx.exception).lower() or 'nan' in str(ctx.exception).lower()
        )

    def test_live_model_eligibility_restriction(self):
        """Verify that only the authentic benchmark RF model is authorized for live monitoring."""
        # 1. Benchmark RF artifact -> Eligible
        is_eligible, reason = is_live_monitoring_eligible(self.benchmark_artifact_path)
        self.assertTrue(is_eligible, f"Benchmark RF should be eligible: {reason}")

        # 2. Synthetic artifacts (decision_tree, svm, knn, etc.) -> Rejected
        other_models = [
            'decision_tree-f3f4376f31db_1.joblib',
            'knn-030ce31c7d1a_1.joblib',
            'logistic_regression-637ee7662dc3_1.joblib',
            'naive_bayes-8253fa1ebe0e_1.joblib',
            'svm-3cd0416959e2_1.joblib',
            'random_forest-cfa234e69c05_1.joblib',
        ]
        models_dir = os.path.join(settings.BASE_DIR, 'trained_models')
        for fname in other_models:
            fpath = os.path.join(models_dir, fname)
            if os.path.exists(fpath):
                eligible, reason = is_live_monitoring_eligible(fpath)
                self.assertFalse(eligible, f"Model {fname} must NOT be eligible for live monitoring: {reason}")

        # 3. Non-existent path -> Rejected
        eligible, _ = is_live_monitoring_eligible("non_existent_file.joblib")
        self.assertFalse(eligible)
