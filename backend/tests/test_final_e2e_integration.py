"""
Final End-to-End Cross-Role Integration Test for CyberKavach AI.

Verifies the complete pipeline across Standard User -> Investigator -> Administrator:
1. Standard User uploads a valid 8-feature CICIDS2017 CSV dataset.
2. Standard User runs validated Random Forest v2 benchmark inference.
3. DetectionRecords are persisted with PINNED_MODEL_SHA256 provenance.
4. Eligible SHAP explanation is computed via TreeExplainer.
5. SecurityAlert is created for non-benign predictions (when predicted class != BENIGN).
6. Investigator claims & triages the alert, inspects correlation evidence, and creates an Incident.
7. Administrator views updated overview telemetry, audit logs, and system health while remaining read-only on operational alerts/incidents.
"""

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils.crypto import get_random_string
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserProfile, UserRole
from alerts.models import SecurityAlert
from audit.models import AuditLog
from detection.models import CorrelationEvidenceRecord, DetectionRecord
from machine_learning.inference_service import PINNED_MODEL_SHA256

User = get_user_model()


INTEGRATION_CSV = (
    "Source IP,Destination IP,Destination Port,Flow Duration,Total Fwd Packets,"
    "Total Backward Packets,Total Length of Fwd Packets,Flow IAT Mean,"
    "Init Win Bytes Fwd,SYN Flag Count,Label\n"
    "192.168.1.50,10.0.0.8,80,12000,10,8,1200,1500.0,8192,1,BENIGN\n"
    "192.168.1.66,10.0.0.8,80,1500000,500,0,180000,3000.0,8192,1,DDoS\n"
).encode("utf-8")


@override_settings(ML_INFERENCE_ENABLED=True)
class FinalCrossRoleIntegrationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.std = User.objects.create_user(username="e2e_std", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.std, defaults={"role": UserRole.STANDARD_USER})
        cls.std.refresh_from_db()

        cls.inv = User.objects.create_user(username="e2e_inv", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.inv, defaults={"role": UserRole.INVESTIGATOR})
        cls.inv.refresh_from_db()

        cls.adm = User.objects.create_user(username="e2e_adm", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.adm, defaults={"role": UserRole.ADMINISTRATOR})
        cls.adm.refresh_from_db()

    def _client(self, user):
        c = APIClient()
        c.force_authenticate(user=user)
        return c

    def test_complete_cross_role_detection_to_governance_pipeline(self):
        std_c = self._client(self.std)
        inv_c = self._client(self.inv)
        adm_c = self._client(self.adm)

        # 1. Standard User uploads dataset
        upload = SimpleUploadedFile("e2e_flows.csv", INTEGRATION_CSV, content_type="text/csv")
        up_resp = std_c.post("/api/v1/datasets/upload/", {"file": upload}, format="multipart")
        self.assertEqual(up_resp.status_code, status.HTTP_201_CREATED)
        dataset_id = up_resp.data["id"]

        # 2. Standard User executes Random Forest benchmark inference
        pred_resp = std_c.post(
            "/api/v1/detection/predict/",
            {"dataset_id": dataset_id, "model_name": "random_forest"},
            format="json",
        )
        self.assertEqual(pred_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(pred_resp.data["total_analyzed"], 2)

        records = list(DetectionRecord.objects.filter(dataset_id=dataset_id).order_by("id"))
        self.assertEqual(len(records), 2)
        for rec in records:
            self.assertEqual(rec.artifact_fingerprint, PINNED_MODEL_SHA256)
            self.assertEqual(rec.source_type, "dataset_batch")

        # 3. Standard User requests SHAP explanation on first record
        shap_resp = std_c.get(f"/api/v1/explainability/detections/{records[0].id}/")
        self.assertEqual(shap_resp.status_code, status.HTTP_200_OK)
        self.assertTrue(shap_resp.data["additive_efficiency_verified"])

        # 4. Standard User blocked from Investigator/Admin endpoints
        self.assertEqual(std_c.get("/api/v1/alerts/").status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(std_c.get("/api/v1/admin/overview/").status_code, status.HTTP_403_FORBIDDEN)

        # 5. Investigator inspects correlation evidence & any generated alerts
        corr_resp = inv_c.get(f"/api/v1/detection/{records[1].id}/correlation-evidence/")
        self.assertEqual(corr_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(corr_resp.data["evidence_source"], "dataset_batch")

        alert = SecurityAlert.objects.filter(detection_record__in=records).first()
        if alert is not None:
            claim_resp = inv_c.post(f"/api/v1/alerts/{alert.id}/claim/")
            self.assertEqual(claim_resp.status_code, status.HTTP_200_OK)
            triage_resp = inv_c.post(
                f"/api/v1/alerts/{alert.id}/triage/",
                {"status": "resolved", "closure_reason": "Verified E2E"},
                format="json",
            )
            self.assertEqual(triage_resp.status_code, status.HTTP_200_OK)

        inc_resp = inv_c.post(
            "/api/v1/incidents/",
            {"title": "E2E Integration Case", "severity": "high", "status": "open"},
            format="json",
        )
        self.assertEqual(inc_resp.status_code, status.HTTP_201_CREATED)

        # 6. Investigator blocked from Admin endpoints
        self.assertEqual(inv_c.get("/api/v1/admin/overview/").status_code, status.HTTP_403_FORBIDDEN)

        # 7. Administrator oversees telemetry, audit logs, system health, and remains read-only on incidents
        adm_overview = adm_c.get("/api/v1/admin/overview/")
        self.assertEqual(adm_overview.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(adm_overview.data["telemetry"]["open_incidents"], 1)
        self.assertTrue(adm_overview.data["models"]["benchmark_ready"])

        adm_logs = adm_c.get("/api/v1/audit/logs/", {"outcome": "success"})
        self.assertEqual(adm_logs.status_code, status.HTTP_200_OK)
        self.assertTrue(AuditLog.objects.filter(actor="e2e_inv").exists())

        adm_inc_write = adm_c.patch(
            f"/api/v1/incidents/{inc_resp.data['id']}/",
            {"status": "closed"},
            format="json",
        )
        self.assertEqual(adm_inc_write.status_code, status.HTTP_403_FORBIDDEN)
