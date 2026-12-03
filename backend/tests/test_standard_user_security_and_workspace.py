"""
Regression & security tests for the Standard User workspace.

Covers:
1. Standard User non-training enforcement (/api/v1/models/train/ and /api/v1/detection/predict/).
2. Standard User validated Random Forest v2 benchmark inference without creating TrainedModel rows.
3. Real SHAP explainability resolution for benchmark-predicted DetectionRecords via pinned SHA-256.
4. Benchmark status API (/api/v1/models/benchmark-status/).
5. CSV formula injection neutralization on /api/v1/reports/export/.
6. Dataset upload path traversal & null-byte sanitization.
7. Cross-user IDOR isolation across datasets, detections, explainability, and reports.
"""

import io
import os
import tempfile
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils.crypto import get_random_string
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserProfile, UserRole
from datasets.models import Dataset
from detection.models import DetectionRecord
from machine_learning.inference_service import PINNED_MODEL_SHA256
from machine_learning.models import TrainedModel
from reports.views import csv_safe_cell

User = get_user_model()


BENCHMARK_CSV = (
    "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
    "Total Length of Fwd Packets,Flow IAT Mean,Init Win Bytes Fwd,SYN Flag Count,Label\n"
    "80,12000,10,8,1200,1500.0,8192,1,BENIGN\n"
    "22,5000,6,4,420,833.3,4096,1,BruteForce\n"
    "443,25000,20,15,2400,1250.0,16384,0,BENIGN\n"
).encode("utf-8")


@override_settings(ML_INFERENCE_ENABLED=True)
class StandardUserWorkspaceAndSecurityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user_a = User.objects.create_user(username="std_user_a", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.user_a, defaults={"role": UserRole.STANDARD_USER})

        cls.user_b = User.objects.create_user(username="std_user_b", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.user_b, defaults={"role": UserRole.STANDARD_USER})

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(user=self.user_a)

    def _upload_benchmark_csv(self, client=None, filename="sample_flows.csv"):
        c = client or self.client
        upload = SimpleUploadedFile(filename, BENCHMARK_CSV, content_type="text/csv")
        return c.post("/api/v1/datasets/upload/", {"file": upload}, format="multipart")

    def test_standard_user_blocked_from_training_endpoint(self):
        resp = self.client.post("/api/v1/models/train/", {"model_name": "random_forest"}, format="json")
        self.assertEqual(resp.status_code, status.HTTP_403_FORBIDDEN)

    def test_standard_user_blocked_from_on_the_fly_training_for_untrained_models(self):
        up = self._upload_benchmark_csv()
        self.assertEqual(up.status_code, status.HTTP_201_CREATED)
        dataset_id = up.data["id"]

        for algo in ("decision_tree", "svm", "knn", "logistic_regression", "naive_bayes"):
            resp = self.client.post(
                "/api/v1/detection/predict/",
                {"dataset_id": dataset_id, "model_name": algo},
                format="json",
            )
            self.assertEqual(resp.status_code, status.HTTP_403_FORBIDDEN, msg=f"Expected 403 for {algo}")
            self.assertEqual(TrainedModel.objects.count(), 0)

    def test_standard_user_benchmark_inference_and_shap_explainability(self):
        up = self._upload_benchmark_csv()
        self.assertEqual(up.status_code, status.HTTP_201_CREATED)
        dataset_id = up.data["id"]

        pred = self.client.post(
            "/api/v1/detection/predict/",
            {"dataset_id": dataset_id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(pred.status_code, status.HTTP_200_OK)
        self.assertEqual(pred.data["total_analyzed"], 3)
        self.assertEqual(pred.data["model_name"], "Random Forest")
        self.assertEqual(TrainedModel.objects.count(), 0)

        record = DetectionRecord.objects.filter(dataset_id=dataset_id).first()
        self.assertIsNotNone(record)
        self.assertIsNone(record.trained_model)
        self.assertEqual(record.artifact_fingerprint, PINNED_MODEL_SHA256)

        shap_resp = self.client.get(f"/api/v1/explainability/detections/{record.id}/")
        self.assertEqual(shap_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(len(shap_resp.data["feature_contributions"]), 8)
        self.assertTrue(shap_resp.data["additive_efficiency_verified"])
        self.assertIn("base_value", shap_resp.data)
        self.assertEqual(shap_resp.data["model_name"], "Random Forest")

    def test_benchmark_status_endpoint_returns_verified_metadata(self):
        resp = self.client.get("/api/v1/models/benchmark-status/")
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertTrue(resp.data["artifact_available"])
        self.assertEqual(resp.data["sha256"], PINNED_MODEL_SHA256)
        self.assertTrue(resp.data["evaluation_available"])
        self.assertEqual(len(resp.data["feature_importance"]), 8)

    def test_csv_formula_injection_neutralized_in_report_export(self):
        ds = Dataset.objects.create(
            name="formula_test.csv",
            file_size_bytes=100,
            status="ready",
            uploaded_by=self.user_a,
        )
        DetectionRecord.objects.create(
            dataset=ds,
            model_name="=CMD('calc')",
            prediction="+DDoS",
            confidence=0.95,
            source_ip="-1.2.3.4",
            destination_ip="@evil",
        )
        resp = self.client.get("/api/v1/reports/export/")
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        body = resp.content.decode("utf-8")
        self.assertIn("'+DDoS", body)
        self.assertIn("'=CMD('calc')", body)
        self.assertIn("'-1.2.3.4", body)
        self.assertIn("'@evil", body)

    def test_upload_rejects_null_bytes_and_sanitizes_traversal_filename(self):
        bad_file = SimpleUploadedFile("null_byte.csv", b"a,b\n1,\x002\n", content_type="text/csv")
        resp_null = self.client.post("/api/v1/datasets/upload/", {"file": bad_file}, format="multipart")
        self.assertEqual(resp_null.status_code, status.HTTP_400_BAD_REQUEST)

        traversal_file = SimpleUploadedFile("../../nested/clean.csv", BENCHMARK_CSV, content_type="text/csv")
        resp_trav = self.client.post("/api/v1/datasets/upload/", {"file": traversal_file}, format="multipart")
        self.assertEqual(resp_trav.status_code, status.HTTP_201_CREATED)
        self.assertEqual(resp_trav.data["name"], "clean.csv")

    def test_cross_user_idor_isolation(self):
        up = self._upload_benchmark_csv()
        dataset_id = up.data["id"]
        pred = self.client.post(
            "/api/v1/detection/predict/",
            {"dataset_id": dataset_id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(pred.status_code, status.HTTP_200_OK)
        record_id = DetectionRecord.objects.filter(dataset_id=dataset_id).first().id

        client_b = APIClient()
        client_b.force_authenticate(user=self.user_b)

        self.assertEqual(client_b.get(f"/api/v1/datasets/{dataset_id}/").status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(client_b.get(f"/api/v1/datasets/{dataset_id}/statistics/").status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(
            client_b.post("/api/v1/detection/predict/", {"dataset_id": dataset_id}, format="json").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertEqual(client_b.get(f"/api/v1/detection/history/{record_id}/").status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(
            client_b.get(f"/api/v1/explainability/detections/{record_id}/").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        export_b = client_b.get("/api/v1/reports/export/")
        self.assertEqual(export_b.status_code, status.HTTP_200_OK)
        lines = [ln for ln in export_b.content.decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)  # Header only

    def test_csv_safe_cell_preserves_negative_numbers(self):
        self.assertEqual(csv_safe_cell(-42), -42)
        self.assertEqual(csv_safe_cell(-0.125), -0.125)
        self.assertEqual(csv_safe_cell("-12.5"), "-12.5")
        self.assertEqual(csv_safe_cell("-1+1"), "'-1+1")
        self.assertEqual(csv_safe_cell("=CMD('calc')"), "'=CMD('calc')")

    def test_cors_allowed_and_disallowed_origins(self):
        anon = APIClient()
        allowed_origins = (
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:5174",
            "http://127.0.0.1:5174",
        )
        for origin in allowed_origins:
            get_resp = anon.get("/api/v1/health/", HTTP_ORIGIN=origin)
            self.assertEqual(get_resp.status_code, status.HTTP_200_OK)
            self.assertEqual(get_resp.headers.get("Access-Control-Allow-Origin"), origin)

            opt_resp = anon.options(
                "/api/v1/auth/login/",
                HTTP_ORIGIN=origin,
                HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST",
                HTTP_ACCESS_CONTROL_REQUEST_HEADERS="authorization,content-type",
            )
            self.assertIn(opt_resp.status_code, (status.HTTP_200_OK, status.HTTP_204_NO_CONTENT))
            self.assertEqual(opt_resp.headers.get("Access-Control-Allow-Origin"), origin)
            allow_headers = (opt_resp.headers.get("Access-Control-Allow-Headers") or "").lower()
            self.assertIn("authorization", allow_headers)
            self.assertIn("content-type", allow_headers)

        evil_origin = "http://evil.example.com"
        evil_get = anon.get("/api/v1/health/", HTTP_ORIGIN=evil_origin)
        self.assertNotIn("Access-Control-Allow-Origin", evil_get.headers)
        evil_opt = anon.options(
            "/api/v1/auth/login/",
            HTTP_ORIGIN=evil_origin,
            HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST",
            HTTP_ACCESS_CONTROL_REQUEST_HEADERS="content-type",
        )
        self.assertNotIn("Access-Control-Allow-Origin", evil_opt.headers)
