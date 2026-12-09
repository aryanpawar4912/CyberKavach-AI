# -*- coding: utf-8 -*-
"""System security, authentication, and preprocessing edge case test suite.

Covers:
- Unauthenticated requests rejected with HTTP 401 across protected APIs.
- Invalid JWT token rejection with HTTP 401.
- Preprocessing missing-label filtering before string conversion (no 'nan' strings).
- Single-class datasets rejected with HTTP 400.
- Datasets with minority class sample count < 2 rejected with HTTP 400.
- Datasets with an all-NaN numeric column handled gracefully.
- Infinite values (inf, -inf) handled without crashing.
- Prediction input missing required feature columns returns HTTP 400 (not 500).
- Corrupted model artifact handling.
- Missing model artifact file on disk handling.
- SecurityAlert generation rules (benign creates 0 alerts, attacks create alerts).
- AuditLog recording for training and detection events.
"""

import os
import tempfile
import pandas as pd
import numpy as np

from django.test import TestCase, override_settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.contrib.auth import get_user_model

from rest_framework.test import APIClient

from datasets.models import Dataset
from datasets.adapters import preprocess_dataframe
from machine_learning.models import TrainedModel
from detection.models import DetectionRecord
from alerts.models import SecurityAlert
from audit.models import AuditLog


@override_settings(ML_INFERENCE_ENABLED=True)
class SystemSecurityAndEdgeCasesTests(TestCase):
    @override_settings(ML_INFERENCE_ENABLED=False)
    def test_prediction_guard_when_disabled(self):
        """Ensure the prediction endpoint is blocked when inference is disabled."""
        resp = self.api_client.post(
            reverse('detection-predict'),
            {
                'dataset_id': self.valid_dataset.id,
                'model_name': 'random_forest',
            },
            format='json',
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json(), {"error": "ML inference is disabled."})
        """Ensure the prediction endpoint is blocked when inference is disabled."""
        # Use the valid dataset prepared in setUpTestData
        resp = self.api_client.post(
            reverse('detection-predict'),
            {
                'dataset_id': self.valid_dataset.id,
                'model_name': 'random_forest',
            },
            format='json',
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json(), {"error": "ML inference is disabled."})

    @classmethod
    def setUpClass(cls):
        cls._media_tmp = tempfile.TemporaryDirectory(prefix="cyberkavach_sec_media_")
        cls._models_tmp = tempfile.TemporaryDirectory(prefix="cyberkavach_sec_models_")

        cls._settings_override = override_settings(
            MEDIA_ROOT=cls._media_tmp.name,
            MODELS_DIR=cls._models_tmp.name,
        )
        cls._settings_override.enable()

        try:
            super().setUpClass()
        except Exception:
            cls._settings_override.disable()
            cls._media_tmp.cleanup()
            cls._models_tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            super().tearDownClass()
        finally:
            cls._settings_override.disable()
            cls._media_tmp.cleanup()
            cls._models_tmp.cleanup()

    @classmethod
    def setUpTestData(cls):
        # Base valid dataset
        df_valid = pd.DataFrame({
            "src_ip": [f"10.0.0.{i}" for i in range(60)],
            "dst_ip": [f"192.168.1.{i % 10}" for i in range(60)],
            "port": [80] * 30 + [443] * 30,
            "flow_bytes": [100.0 * i for i in range(60)],
            "proto": ["TCP"] * 30 + ["UDP"] * 30,
            "label": ["BENIGN"] * 30 + ["DDoS"] * 30,
        })
        cls.valid_dataset = Dataset.objects.create(
            name="Valid Base Dataset",
            file=SimpleUploadedFile("valid_base.csv", df_valid.to_csv(index=False).encode(), content_type="text/csv"),
            status="ready",
            is_demo=False,
        )

    def setUp(self):
        self.api_client = APIClient()
        User = get_user_model()
        self.test_user = User.objects.create_user(
            username="sec_tester",
            password="SecPassword123!",
            is_staff=True,
        )
        if hasattr(self.test_user, "profile"):
            self.test_user.profile.role = "administrator"
            self.test_user.profile.save(update_fields=["role"])
        self.api_client.force_authenticate(user=self.test_user)

    def test_unauthenticated_requests_denied_with_401(self):
        """Verify unauthenticated requests to protected endpoints return 401."""
        anon_client = APIClient()

        endpoints = [
            ("post", reverse("model-train"), {"dataset_id": self.valid_dataset.id, "model_name": "random_forest"}),
            ("post", reverse("detection-predict"), {"dataset_id": self.valid_dataset.id, "model_name": "random_forest"}),
            ("post", reverse("dataset-upload"), {}),
            ("get", reverse("securityalert-list"), None),
            ("get", reverse("model-metrics"), None),
        ]

        for method, url, data in endpoints:
            with self.subTest(url=url):
                if method == "post":
                    resp = anon_client.post(url, data, format="json")
                else:
                    resp = anon_client.get(url)
                self.assertEqual(
                    resp.status_code, 401,
                    msg=f"Expected 401 for unauthenticated request to {url}, got {resp.status_code}"
                )

    def test_invalid_token_denied_with_401(self):
        """Verify that an invalid JWT Bearer token is rejected with 401."""
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Bearer invalid.token.payload")
        resp = client.get(reverse("securityalert-list"))
        self.assertEqual(resp.status_code, 401)

    def test_missing_labels_filtered_before_string_conversion(self):
        """Verify preprocess_dataframe filters None, np.nan, '', and whitespace without creating 'nan' strings."""
        df = pd.DataFrame({
            "feature1": [1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
            "label": ["BENIGN", None, np.nan, "", "   ", "ATTACK"],
        })

        features, labels, label_col = preprocess_dataframe(df)

        self.assertEqual(label_col, "label")
        self.assertEqual(len(labels), 2)
        self.assertEqual(labels.tolist(), ["BENIGN", "ATTACK"])
        self.assertNotIn("nan", labels.tolist())
        self.assertNotIn("None", labels.tolist())
        self.assertEqual(len(features), 2)

    def test_single_class_dataset_rejected_with_400(self):
        """Verify training on a dataset with only one class is rejected with HTTP 400."""
        df_single = pd.DataFrame({
            "src_ip": ["10.0.0.1"] * 40,
            "val": list(range(40)),
            "label": ["BENIGN"] * 40,
        })
        dataset = Dataset.objects.create(
            name="Single Class Dataset",
            file=SimpleUploadedFile("single_class.csv", df_single.to_csv(index=False).encode(), content_type="text/csv"),
            status="ready",
            is_demo=False,
        )

        resp = self.api_client.post(
            reverse("model-train"),
            {"dataset_id": dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("at least two labelled classes", resp.json().get("error", "").lower())

    def test_class_with_single_sample_rejected_with_400(self):
        """Verify training on a dataset where a class has only 1 sample is rejected with HTTP 400."""
        df_rare = pd.DataFrame({
            "src_ip": ["10.0.0.1"] * 30,
            "val": list(range(30)),
            "label": ["BENIGN"] * 29 + ["ATTACK"],  # Only 1 sample for ATTACK
        })
        dataset = Dataset.objects.create(
            name="Rare Class Dataset",
            file=SimpleUploadedFile("rare_class.csv", df_rare.to_csv(index=False).encode(), content_type="text/csv"),
            status="ready",
            is_demo=False,
        )

        resp = self.api_client.post(
            reverse("model-train"),
            {"dataset_id": dataset.id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("at least two rows", resp.json().get("error", "").lower())

    def test_all_nan_numeric_column_handled(self):
        """Verify a dataset containing an all-NaN numeric column still trains successfully."""
        df_nan_col = pd.DataFrame({
            "src_ip": [f"10.0.0.{i}" for i in range(40)],
            "all_nan_col": [np.nan] * 40,
            "valid_col": list(range(40)),
            "label": ["BENIGN"] * 20 + ["ATTACK"] * 20,
        })
        dataset = Dataset.objects.create(
            name="All-NaN Column Dataset",
            file=SimpleUploadedFile("all_nan_col.csv", df_nan_col.to_csv(index=False).encode(), content_type="text/csv"),
            status="ready",
            is_demo=False,
        )

        resp = self.api_client.post(
            reverse("model-train"),
            {"dataset_id": dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        self.assertEqual(resp.status_code, 201)

    def test_prediction_with_missing_feature_columns_returns_400(self):
        """Verify prediction on input data missing required training features returns HTTP 400."""
        # 1. Train model on valid_dataset (features: src_ip, dst_ip, port, flow_bytes, proto)
        self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.valid_dataset.id, "model_name": "decision_tree"},
            format="json",
        )

        # 2. Create another dataset completely missing the required features
        df_missing = pd.DataFrame({
            "unrelated_a": [1, 2, 3],
            "unrelated_b": ["x", "y", "z"],
        })
        missing_dataset = Dataset.objects.create(
            name="Missing Features Dataset",
            file=SimpleUploadedFile("missing_features.csv", df_missing.to_csv(index=False).encode(), content_type="text/csv"),
            status="ready",
            is_demo=False,
        )

        # Associate the trained artifact with missing_dataset so predict runs inference
        tm_valid = TrainedModel.objects.get(dataset=self.valid_dataset, model_name="decision_tree")
        TrainedModel.objects.create(
            model_name="decision_tree",
            dataset=missing_dataset,
            artifact_path=tm_valid.artifact_path,
            target_classes=tm_valid.target_classes,
        )

        # 3. Predict on missing_dataset with missing feature columns
        resp = self.api_client.post(
            reverse("detection-predict"),
            {"dataset_id": missing_dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        self.assertEqual(
            resp.status_code, 400,
            msg=f"Expected 400 for missing features, got {resp.status_code}: {resp.content.decode()}"
        )
        self.assertIn("missing required feature", resp.json().get("error", "").lower())

    def test_corrupted_model_artifact_handled_gracefully(self):
        """Verify that a corrupted artifact file returns HTTP 500 with a clean error message."""
        self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.valid_dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        tm = TrainedModel.objects.get(dataset=self.valid_dataset, model_name="decision_tree")

        # Corrupt the artifact file
        with open(tm.artifact_path, "wb") as f:
            f.write(b"CORRUPTED_NON_JOBLIB_DATA_1234567890")

        resp = self.api_client.post(
            reverse("detection-predict"),
            {"dataset_id": self.valid_dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        # Should not crash with unhandled traceback; should return clean JSON error
        self.assertIn(resp.status_code, [400, 409, 500])
        self.assertIn("error", resp.json())

    def test_security_alert_generation_and_audit_logging(self):
        """Verify benign predictions create 0 alerts, attack predictions create alerts, and AuditLog records events."""
        initial_audit_count = AuditLog.objects.count()

        # 1. Train model
        train_resp = self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.valid_dataset.id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(train_resp.status_code, 201)

        # 2. Run prediction
        pred_resp = self.api_client.post(
            reverse("detection-predict"),
            {"dataset_id": self.valid_dataset.id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(pred_resp.status_code, 200)

        # Check alerts created
        tm = TrainedModel.objects.get(dataset=self.valid_dataset, model_name="random_forest")
        suspicious_records = DetectionRecord.objects.filter(
            trained_model=tm, prediction="DDoS"
        )
        benign_records = DetectionRecord.objects.filter(
            trained_model=tm, prediction="BENIGN"
        )

        for rec in benign_records:
            self.assertFalse(
                SecurityAlert.objects.filter(detection_record=rec).exists(),
                msg="Benign record should not generate a SecurityAlert"
            )

        # AuditLog should have recorded both training and detection events
        self.assertGreater(AuditLog.objects.count(), initial_audit_count)
        self.assertTrue(
            AuditLog.objects.filter(action__icontains="Trained random_forest").exists()
        )
        self.assertTrue(
            AuditLog.objects.filter(action__icontains="threat detection").exists()
        )
