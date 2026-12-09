
# -*- coding: utf-8 -*-
"""Integration tests for the ML training and detection APIs.

These tests run against a temporary MEDIA_ROOT and MODELS_DIR to avoid
modifying real data or model artifacts. They cover training of all six
supported algorithms, prediction using the saved artifact, and basic error
handling.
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


def generate_synthetic_csv(rows=120):
    rng = np.random.default_rng(42)

    data = {
        "src_ip": [f"10.0.0.{i}" for i in range(rows)],
        "dst_ip": [f"192.168.1.{i % 255}" for i in range(rows)],
        "destination_port": rng.integers(1, 65535, size=rows),
        "numeric_feature": rng.normal(size=rows),
        "categorical_feature": rng.choice(["A", "B", "C"], size=rows),
        "label": rng.choice(["BENIGN", "ATTACK"], size=rows),
    }

    for i in range(0, rows, 20):
        data["numeric_feature"][i] = np.inf
        data["categorical_feature"][i] = None
        data["label"][i] = ""

    return pd.DataFrame(data).to_csv(index=False).encode()


@override_settings(ML_INFERENCE_ENABLED=True)
class MLApiIntegrationTests(TestCase):

    @classmethod
    def setUpClass(cls):
        cls._media_tmp = tempfile.TemporaryDirectory(
            prefix="cyberkavach_test_media_"
        )
        cls._models_tmp = tempfile.TemporaryDirectory(
            prefix="cyberkavach_test_models_"
        )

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
        uploaded = SimpleUploadedFile(
            "synthetic.csv",
            generate_synthetic_csv(),
            content_type="text/csv",
        )

        cls.dataset = Dataset.objects.create(
            name="Synthetic ML Integration Dataset",
            file=uploaded,
            status="ready",
            is_demo=False,
        )

    def setUp(self):
        # Initialize API test client
        self.api_client = APIClient()

        # Create a dedicated authenticated test user
        User = get_user_model()

        self.test_user = User.objects.create_user(
            username="ml_integration_test",
            password="TestPassword123!",
            is_staff=True,
        )
        if hasattr(self.test_user, "profile"):
            self.test_user.profile.role = "administrator"
            self.test_user.profile.save(update_fields=["role"])

        # Authenticate API requests
        self.api_client.force_authenticate(user=self.test_user)

    def test_training_all_algorithms(self):
        algorithms = [
            "random_forest",
            "decision_tree",
            "svm",
            "knn",
            "logistic_regression",
            "naive_bayes",
        ]

        url = reverse("model-train")

        for model_name in algorithms:
            with self.subTest(model=model_name):
                response = self.api_client.post(
                    url,
                    {
                        "dataset_id": self.dataset.id,
                        "model_name": model_name,
                    },
                    format="json",
                )

                self.assertEqual(
                    response.status_code,
                    201,
                    msg=f"{model_name}: {response.content.decode()}",
                )

                trained_model = TrainedModel.objects.get(
                    dataset=self.dataset,
                    model_name=model_name,
                )

                self.assertTrue(
                    os.path.isfile(trained_model.artifact_path),
                    msg=f"Artifact missing for {model_name}",
                )

                bundle = joblib.load(trained_model.artifact_path)

                for key in [
                    "model",
                    "preprocessor",
                    "scaler",
                    "features",
                    "classes",
                ]:
                    self.assertIn(key, bundle)

                self.assertIsInstance(bundle["features"], list)

    def test_detection_prediction(self):
        train_response = self.api_client.post(
            reverse("model-train"),
            {
                "dataset_id": self.dataset.id,
                "model_name": "random_forest",
            },
            format="json",
        )

        self.assertEqual(
            train_response.status_code,
            201,
            msg=train_response.content.decode(),
        )

        trained_model = TrainedModel.objects.get(
            dataset=self.dataset,
            model_name="random_forest",
        )

        response = self.api_client.post(
            reverse("detection-predict"),
            {
                "dataset_id": self.dataset.id,
                "model_name": "random_forest",
            },
            format="json",
        )

        self.assertEqual(
            response.status_code,
            200,
            msg=response.content.decode(),
        )

        payload = response.json()

        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["total_analyzed"], 120)
        self.assertIn("predictions", payload)

        # API intentionally returns at most 50 prediction records.
        self.assertEqual(len(payload["predictions"]), 50)

        record_count = DetectionRecord.objects.filter(
            trained_model=trained_model,
            dataset=self.dataset,
        ).count()

        self.assertEqual(record_count, 120)

    def test_detection_invalid_dataset(self):
        response = self.api_client.post(
            reverse("detection-predict"),
            {
                "dataset_id": 999999,
                "model_name": "random_forest",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 404)

    def test_training_unsupported_model(self):
        response = self.api_client.post(
            reverse("model-train"),
            {
                "dataset_id": self.dataset.id,
                "model_name": "unsupported_algorithm",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)

    def test_training_dataset_without_label(self):
        df = pd.DataFrame({
            "src_ip": ["10.0.0.1", "10.0.0.2"],
            "numeric_feature": [10, 20],
        })

        uploaded = SimpleUploadedFile(
            "dataset_without_label.csv",
            df.to_csv(index=False).encode(),
            content_type="text/csv",
        )

        dataset = Dataset.objects.create(
            name="Dataset Without Label",
            file=uploaded,
            status="ready",
            is_demo=False,
        )

        response = self.api_client.post(
            reverse("model-train"),
            {
                "dataset_id": dataset.id,
                "model_name": "random_forest",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)

        error_message = response.json().get("error", "").lower()

        self.assertIn(
            "no supported ground-truth label column",
            error_message,
        )
