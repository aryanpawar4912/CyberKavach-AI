# -*- coding: utf-8 -*-
"""Validation test suite for all six machine learning algorithms and artifacts.

Covers:
- Prediction and inference consistency across all six supported algorithms:
  Random Forest, Decision Tree, Linear SVM, KNN, Logistic Regression, Gaussian Naive Bayes.
- LinearSVC confidence handling (None, never disguised as probability).
- GaussianNB sparse-to-dense matrix conversion during inference.
- Numerical bounds verification for evaluation metrics (0.0 to 1.0).
- Confusion matrix dimensions and target class alignment.
- Feature importance handling (populated for tree/linear, empty for KNN/GaussianNB).
- Model artifact structure, serialization, and persistence.
- Custom hyperparameters pass-through.
- Alert severity assignment according to documented taxonomy.
"""

import os
import tempfile
import joblib
import pandas as pd
import numpy as np

from django.test import TestCase, override_settings


from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.contrib.auth import get_user_model

from rest_framework.test import APIClient

from datasets.models import Dataset
from machine_learning.models import TrainedModel
from detection.models import DetectionRecord
from alerts.models import SecurityAlert
from detection.views import determine_alert_severity


def generate_multiclass_dataset(rows=150):
    """Generate a synthetic network flow dataset with 3 classes and edge conditions."""
    rng = np.random.default_rng(123)

    data = {
        "src_ip": [f"192.168.1.{i % 254 + 1}" for i in range(rows)],
        "dst_ip": [f"10.0.0.{i % 100 + 1}" for i in range(rows)],
        "destination_port": rng.integers(1, 65535, size=rows),
        "flow_duration": rng.uniform(10.0, 50000.0, size=rows),
        "total_fwd_packets": rng.integers(1, 500, size=rows),
        "protocol": rng.choice(["TCP", "UDP", "ICMP"], size=rows),
        "label": rng.choice(["BENIGN", "DDoS", "PortScan"], size=rows),
    }

    df = pd.DataFrame(data)
    # Inject some edge conditions: infinities, missing values
    for i in range(0, rows, 25):
        df.loc[i, "flow_duration"] = np.inf
        df.loc[i, "protocol"] = None

    return df.to_csv(index=False).encode("utf-8")



@override_settings(ML_INFERENCE_ENABLED=True)
class MLAlgorithmsValidationTests(TestCase):

    @classmethod
    def setUpClass(cls):
        cls._media_tmp = tempfile.TemporaryDirectory(prefix="cyberkavach_val_media_")
        cls._models_tmp = tempfile.TemporaryDirectory(prefix="cyberkavach_val_models_")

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
        csv_bytes = generate_multiclass_dataset()
        uploaded = SimpleUploadedFile(
            "validation_multiclass.csv",
            csv_bytes,
            content_type="text/csv",
        )
        cls.dataset = Dataset.objects.create(
            name="Validation Multi-Class Dataset",
            file=uploaded,
            status="ready",
            is_demo=False,
        )

    def setUp(self):
        self.api_client = APIClient()
        User = get_user_model()
        self.admin_user = User.objects.create_user(
            username="val_admin",
            password="ValPassword123!",
            is_staff=True,
        )
        if hasattr(self.admin_user, "profile"):
            self.admin_user.profile.role = "administrator"
            self.admin_user.profile.save(update_fields=["role"])

        self.standard_user = User.objects.create_user(
            username="val_standard",
            password="ValPassword123!",
        )
        if hasattr(self.standard_user, "profile"):
            self.standard_user.profile.role = "standard_user"
            self.standard_user.profile.save(update_fields=["role"])

        self.investigator_user = User.objects.create_user(
            username="val_investigator",
            password="ValPassword123!",
        )
        if hasattr(self.investigator_user, "profile"):
            self.investigator_user.profile.role = "investigator"
            self.investigator_user.profile.save(update_fields=["role"])

        # Authenticate test client as Administrator for training operations
        self.api_client.force_authenticate(user=self.admin_user)

    def test_rbac_denies_unauthorized_training(self):
        """Verify model-train endpoint strictly enforces RBAC (401 for anon, 403 for standard/investigator)."""
        train_url = reverse("model-train")
        payload = {"dataset_id": self.dataset.id, "model_name": "decision_tree"}

        # 1. Unauthenticated -> 401
        anon_client = APIClient()
        resp_anon = anon_client.post(train_url, payload, format="json")
        self.assertEqual(resp_anon.status_code, 401)

        # 2. Standard User -> 403 Forbidden
        std_client = APIClient()
        std_client.force_authenticate(user=self.standard_user)
        resp_std = std_client.post(train_url, payload, format="json")
        self.assertEqual(resp_std.status_code, 403)

        # 3. Investigator -> 403 Forbidden
        inv_client = APIClient()
        inv_client.force_authenticate(user=self.investigator_user)
        resp_inv = inv_client.post(train_url, payload, format="json")
        self.assertEqual(resp_inv.status_code, 403)

    def test_prediction_all_six_algorithms(self):
        """Verify that training and subsequent prediction succeed for all 6 algorithms."""
        algorithms = [
            "random_forest",
            "decision_tree",
            "svm",
            "knn",
            "logistic_regression",
            "naive_bayes",
        ]

        for model_name in algorithms:
            with self.subTest(algorithm=model_name):
                # 1. Train model
                train_resp = self.api_client.post(
                    reverse("model-train"),
                    {"dataset_id": self.dataset.id, "model_name": model_name},
                    format="json",
                )
                self.assertEqual(
                    train_resp.status_code, 201,
                    msg=f"Training failed for {model_name}: {train_resp.content.decode()}"
                )

                # 2. Run prediction
                pred_resp = self.api_client.post(
                    reverse("detection-predict"),
                    {"dataset_id": self.dataset.id, "model_name": model_name},
                    format="json",
                )
                self.assertEqual(
                    pred_resp.status_code, 200,
                    msg=f"Prediction failed for {model_name}: {pred_resp.content.decode()}"
                )

                data = pred_resp.json()
                self.assertEqual(data["status"], "success")
                self.assertGreater(data["total_analyzed"], 0)
                self.assertIn("predictions", data)
                self.assertTrue(len(data["predictions"]) > 0)

    def test_svm_confidence_is_none_and_not_mispresents_probabilities(self):
        """Verify LinearSVC does not fabricate pseudo-probabilities and outputs confidence=None."""
        self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.dataset.id, "model_name": "svm"},
            format="json",
        )

        pred_resp = self.api_client.post(
            reverse("detection-predict"),
            {"dataset_id": self.dataset.id, "model_name": "svm"},
            format="json",
        )
        self.assertEqual(pred_resp.status_code, 200)

        # Retrieve detection records created for this model
        trained_model = TrainedModel.objects.get(
            dataset=self.dataset, model_name="svm"
        )
        records = DetectionRecord.objects.filter(trained_model=trained_model)
        self.assertTrue(records.exists())

        # For LinearSVC, confidence must be None (never a raw decision score disguised as probability)
        for rec in records[:20]:
            self.assertIsNone(
                rec.confidence,
                msg=f"LinearSVC record {rec.id} has non-None confidence: {rec.confidence}"
            )

    def test_naive_bayes_sparse_dense_prediction(self):
        """Verify GaussianNB successfully handles sparse inputs by safe densification."""
        self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.dataset.id, "model_name": "naive_bayes"},
            format="json",
        )

        pred_resp = self.api_client.post(
            reverse("detection-predict"),
            {"dataset_id": self.dataset.id, "model_name": "naive_bayes"},
            format="json",
        )
        self.assertEqual(pred_resp.status_code, 200)

        data = pred_resp.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["model_name"], "Gaussian Naive Bayes")
        # GaussianNB has predict_proba, so confidences should be valid probabilities in [0.0, 1.0]
        for pred in data["predictions"][:10]:
            if pred["confidence"] is not None:
                self.assertGreaterEqual(pred["confidence"], 0.0)
                self.assertLessEqual(pred["confidence"], 1.0)

    def test_metric_numerical_bounds(self):
        """Verify that accuracy, precision, recall, F1, and FPR fall strictly within [0.0, 1.0]."""
        for model_name in ["random_forest", "decision_tree", "logistic_regression"]:
            with self.subTest(model=model_name):
                resp = self.api_client.post(
                    reverse("model-train"),
                    {"dataset_id": self.dataset.id, "model_name": model_name},
                    format="json",
                )
                self.assertEqual(resp.status_code, 201)
                metrics = resp.json()

                for metric_key in ["accuracy", "precision", "recall", "f1_score", "false_positive_rate"]:
                    val = metrics[metric_key]
                    self.assertGreaterEqual(
                        val, 0.0,
                        msg=f"{model_name} {metric_key} below 0.0: {val}"
                    )
                    self.assertLessEqual(
                        val, 1.0,
                        msg=f"{model_name} {metric_key} above 1.0: {val}"
                    )

    def test_confusion_matrix_dimensions_and_classes(self):
        """Verify confusion matrix is K x K where K matches the number of target classes."""
        resp = self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.dataset.id, "model_name": "decision_tree"},
            format="json",
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.json()

        cm = data["confusion_matrix"]
        classes = data["target_classes"]
        k = len(classes)

        self.assertGreaterEqual(k, 2)
        self.assertEqual(len(cm), k, "Confusion matrix row count mismatch")
        for row in cm:
            self.assertEqual(len(row), k, "Confusion matrix column count mismatch")
            for cell in row:
                self.assertGreaterEqual(cell, 0)

    def test_feature_importance_behavior(self):
        """Verify feature importance is populated for tree/linear models and empty for KNN/GaussianNB."""
        # 1. Models with feature importance
        for m_name in ["random_forest", "decision_tree", "svm", "logistic_regression"]:
            with self.subTest(has_importance=m_name):
                self.api_client.post(
                    reverse("model-train"),
                    {"dataset_id": self.dataset.id, "model_name": m_name},
                    format="json",
                )
                tm = TrainedModel.objects.get(dataset=self.dataset, model_name=m_name)
                self.assertTrue(len(tm.feature_importance) > 0)
                # Verify structure
                for item in tm.feature_importance:
                    self.assertIn("feature", item)
                    self.assertIn("importance", item)
                    self.assertIsInstance(item["feature"], str)
                    self.assertGreaterEqual(item["importance"], 0.0)

        # 2. Models without feature importance (KNN, GaussianNB)
        for m_name in ["knn", "naive_bayes"]:
            with self.subTest(no_importance=m_name):
                self.api_client.post(
                    reverse("model-train"),
                    {"dataset_id": self.dataset.id, "model_name": m_name},
                    format="json",
                )
                tm = TrainedModel.objects.get(dataset=self.dataset, model_name=m_name)
                self.assertEqual(
                    tm.feature_importance, [],
                    msg=f"{m_name} should have empty feature_importance list"
                )

    def test_artifact_structure_and_persistence(self):
        """Verify joblib artifact contains all required bundle components."""
        self.api_client.post(
            reverse("model-train"),
            {"dataset_id": self.dataset.id, "model_name": "knn"},
            format="json",
        )
        tm = TrainedModel.objects.get(dataset=self.dataset, model_name="knn")
        self.assertTrue(os.path.isfile(tm.artifact_path))

        bundle = joblib.load(tm.artifact_path)
        required_keys = ["model", "scaler", "preprocessor", "features", "classes", "model_name"]
        for key in required_keys:
            self.assertIn(key, bundle)

        self.assertEqual(bundle["model_name"], "knn")
        self.assertIsInstance(bundle["features"], list)
        self.assertIsInstance(bundle["classes"], list)

    def test_custom_hyperparameters_passed_to_model(self):
        """Verify custom hyperparameters passed via API are applied and validated."""
        resp = self.api_client.post(
            reverse("model-train"),
            {
                "dataset_id": self.dataset.id,
                "model_name": "decision_tree",
                "hyperparams": {"max_depth": 7},
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 201)

        tm = TrainedModel.objects.get(dataset=self.dataset, model_name="decision_tree")
        bundle = joblib.load(tm.artifact_path)
        self.assertEqual(bundle["model"].max_depth, 7)
        self.assertEqual(bundle["hyperparameters"], {"max_depth": 7})

    def test_alert_severity_rules_defensible(self):
        """Verify determine_alert_severity rules for critical, high, medium, and low conditions."""
        # 1. Calibrated confidence conditions
        self.assertEqual(determine_alert_severity("DDoS", confidence=0.95), "critical")
        self.assertEqual(determine_alert_severity("DDoS", confidence=0.75), "high")
        self.assertEqual(determine_alert_severity("DDoS", confidence=0.60), "medium")
        self.assertEqual(determine_alert_severity("DDoS", confidence=0.40), "low")

        # 2. Uncalibrated / confidence=None taxonomy conditions (e.g. LinearSVC)
        self.assertEqual(determine_alert_severity("Infiltration", confidence=None), "critical")
        self.assertEqual(determine_alert_severity("DDoS", confidence=None), "critical")
        self.assertEqual(determine_alert_severity("Web Attack - XSS", confidence=None), "high")
        self.assertEqual(determine_alert_severity("Brute Force", confidence=None), "high")
        self.assertEqual(determine_alert_severity("PortScan", confidence=None), "medium")
        self.assertEqual(determine_alert_severity("CustomProbe", confidence=None), "medium")
        self.assertEqual(determine_alert_severity("UnknownAnomaly", confidence=None), "low")
