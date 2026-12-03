"""
Comprehensive automated tests for the Investigator Workspace.

Covers:
1. Role-based access boundaries (Investigator vs Standard User vs Read-Only Administrator).
2. Queue filtering & search (prediction, source_ip, model_name, #id).
3. Alert claiming, idempotency, and cross-investigator 409 conflict guard.
4. Alert triage state transitions, audit history, and Incident status/note validation.
5. Temporal Threat Correlation provenance preservation & DB persistence.
6. Investigator SHAP access, reports access, and profile immutability.
"""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.crypto import get_random_string
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserProfile, UserRole
from alerts.models import AlertAuditHistory, SecurityAlert
from audit.models import AuditLog
from datasets.models import Dataset
from detection.models import CorrelationEvidenceRecord, DetectionRecord
from incidents.models import Incident
from machine_learning.inference_service import PINNED_MODEL_SHA256

User = get_user_model()


class InvestigatorWorkspaceAndSecurityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.inv1 = User.objects.create_user(username="inv_one", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.inv1, defaults={"role": UserRole.INVESTIGATOR})
        cls.inv1.refresh_from_db()

        cls.inv2 = User.objects.create_user(username="inv_two", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.inv2, defaults={"role": UserRole.INVESTIGATOR})
        cls.inv2.refresh_from_db()

        cls.std = User.objects.create_user(username="std_only", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.std, defaults={"role": UserRole.STANDARD_USER})
        cls.std.refresh_from_db()

        cls.admin = User.objects.create_user(username="admin_ro", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.admin, defaults={"role": UserRole.ADMINISTRATOR})
        cls.admin.refresh_from_db()

        cls.dataset = Dataset.objects.create(
            name="inv_test.csv",
            file_size_bytes=512,
            status="ready",
            uploaded_by=cls.std,
        )
        cls.detection = DetectionRecord.objects.create(
            dataset=cls.dataset,
            model_name="Random Forest",
            prediction="BruteForce",
            confidence=0.96,
            source_ip="192.168.10.55",
            destination_ip="10.0.0.12",
            destination_port=80,
            source_type="dataset_batch",
            provenance_status="provisional",
            artifact_fingerprint=PINNED_MODEL_SHA256,
            features_json={
                "Destination Port": 80,
                "Flow Duration": 12000,
                "Total Fwd Packets": 10,
                "Total Backward Packets": 8,
                "Total Length of Fwd Packets": 1200,
                "Flow IAT Mean": 1500.0,
                "Init Win Bytes Fwd": 8192,
                "SYN Flag Count": 1,
            },
        )
        cls.alert_unassigned = SecurityAlert.objects.create(
            detection_record=cls.detection,
            severity="critical",
            prediction="DDoS",
            status="new",
            source_ip="192.168.10.55",
            model_name="Random Forest",
        )
        cls.incident = Incident.objects.create(
            title="Test DDoS Investigation",
            severity="critical",
            status="open",
        )

    def _client_for(self, user):
        c = APIClient()
        c.force_authenticate(user=user)
        return c

    def test_cross_role_access_boundaries(self):
        std_c = self._client_for(self.std)
        self.assertEqual(std_c.get("/api/v1/alerts/").status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(std_c.get("/api/v1/incidents/").status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(std_c.get("/api/v1/network/topology/").status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(std_c.get("/api/v1/network/monitor/status/").status_code, status.HTTP_403_FORBIDDEN)

        adm_c = self._client_for(self.admin)
        self.assertEqual(adm_c.get("/api/v1/alerts/").status_code, status.HTTP_200_OK)
        self.assertEqual(adm_c.get("/api/v1/incidents/").status_code, status.HTTP_200_OK)
        self.assertEqual(
            adm_c.post(f"/api/v1/alerts/{self.alert_unassigned.id}/claim/").status_code,
            status.HTTP_403_FORBIDDEN,
        )
        self.assertEqual(
            adm_c.patch(f"/api/v1/incidents/{self.incident.id}/", {"status": "closed"}, format="json").status_code,
            status.HTTP_403_FORBIDDEN,
        )

    def test_queue_search_supports_prediction_ip_and_id(self):
        c1 = self._client_for(self.inv1)
        for term in ("DDoS", "192.168.10.55", f"#{self.alert_unassigned.id}", str(self.alert_unassigned.id)):
            resp = c1.get("/api/v1/alerts/", {"search": term})
            self.assertEqual(resp.status_code, status.HTTP_200_OK)
            ids = [a["id"] for a in resp.data["results"]]
            self.assertIn(self.alert_unassigned.id, ids, msg=f"Missing alert for search={term}")

    def test_alert_claiming_idempotency_and_conflict_guard(self):
        c1 = self._client_for(self.inv1)
        c2 = self._client_for(self.inv2)

        # Inv1 claims unassigned alert
        r1 = c1.post(f"/api/v1/alerts/{self.alert_unassigned.id}/claim/")
        self.assertEqual(r1.status_code, status.HTTP_200_OK)
        self.alert_unassigned.refresh_from_db()
        self.assertEqual(self.alert_unassigned.assigned_to, self.inv1)
        self.assertEqual(self.alert_unassigned.status, "investigating")

        # Removed from unassigned, present in me
        unassigned_ids = [a["id"] for a in c1.get("/api/v1/alerts/", {"assigned_to": "unassigned"}).data["results"]]
        me_ids = [a["id"] for a in c1.get("/api/v1/alerts/", {"assigned_to": "me"}).data["results"]]
        self.assertNotIn(self.alert_unassigned.id, unassigned_ids)
        self.assertIn(self.alert_unassigned.id, me_ids)

        # Duplicate claim by Inv1 is idempotent 200
        r1_dup = c1.post(f"/api/v1/alerts/{self.alert_unassigned.id}/claim/")
        self.assertEqual(r1_dup.status_code, status.HTTP_200_OK)

        # Inv2 attempt returns 409 Conflict and preserves Inv1 ownership
        r2 = c2.post(f"/api/v1/alerts/{self.alert_unassigned.id}/claim/")
        self.assertEqual(r2.status_code, status.HTTP_409_CONFLICT)
        self.alert_unassigned.refresh_from_db()
        self.assertEqual(self.alert_unassigned.assigned_to, self.inv1)

        # Invalid alert ID returns 404
        self.assertEqual(c1.post("/api/v1/alerts/999999/claim/").status_code, status.HTTP_404_NOT_FOUND)

    def test_triage_transitions_and_incident_validation(self):
        c1 = self._client_for(self.inv1)

        # Transition new -> investigating -> resolved
        t1 = c1.post(
            f"/api/v1/alerts/{self.alert_unassigned.id}/triage/",
            {"status": "investigating", "comment": "Investigating flow"},
            format="json",
        )
        self.assertEqual(t1.status_code, status.HTTP_200_OK)
        t2 = c1.post(
            f"/api/v1/alerts/{self.alert_unassigned.id}/triage/",
            {"status": "resolved", "closure_reason": "Mitigated"},
            format="json",
        )
        self.assertEqual(t2.status_code, status.HTTP_200_OK)
        # Invalid transition resolved -> dismissed must fail 400
        t_bad = c1.post(
            f"/api/v1/alerts/{self.alert_unassigned.id}/triage/",
            {"status": "dismissed"},
            format="json",
        )
        self.assertEqual(t_bad.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertTrue(AlertAuditHistory.objects.filter(alert=self.alert_unassigned, action="resolved").exists())

        # Incident status/note validation
        inc_bad_status = c1.patch(
            f"/api/v1/incidents/{self.incident.id}/",
            {"status": "invalid_state"},
            format="json",
        )
        self.assertEqual(inc_bad_status.status_code, status.HTTP_400_BAD_REQUEST)

        inc_bad_note = c1.patch(
            f"/api/v1/incidents/{self.incident.id}/",
            {"note": "   "},
            format="json",
        )
        self.assertEqual(inc_bad_note.status_code, status.HTTP_400_BAD_REQUEST)

        inc_ok = c1.patch(
            f"/api/v1/incidents/{self.incident.id}/",
            {"status": "investigating", "note": "Confirmed multi-flow spike."},
            format="json",
        )
        self.assertEqual(inc_ok.status_code, status.HTTP_200_OK)
        self.assertEqual(inc_ok.data["status"], "investigating")
        self.assertTrue(AuditLog.objects.filter(object_id=f"INC-{self.incident.id}").exists())

    def test_correlation_provenance_persistence_and_shap_access(self):
        c1 = self._client_for(self.inv1)

        corr = c1.get(f"/api/v1/detection/{self.detection.id}/correlation-evidence/")
        self.assertEqual(corr.status_code, status.HTTP_200_OK)
        self.assertEqual(corr.data["evidence_source"], "dataset_batch")
        self.assertEqual(corr.data["provenance_status"], "provisional")
        self.assertTrue(CorrelationEvidenceRecord.objects.filter(detection_record=self.detection).exists())

        corr_persisted = c1.get(f"/api/v1/detection/{self.detection.id}/correlation-evidence/")
        self.assertEqual(corr_persisted.status_code, status.HTTP_200_OK)
        self.assertEqual(corr_persisted.data["persistence_status"], "persisted_in_database")

        shap_resp = c1.get(f"/api/v1/explainability/detections/{self.detection.id}/")
        self.assertEqual(shap_resp.status_code, status.HTTP_200_OK)
        self.assertTrue(shap_resp.data["additive_efficiency_verified"])

        # Investigator cannot self-escalate role via /auth/me/
        me_patch = c1.patch("/api/v1/auth/me/", {"role": UserRole.ADMINISTRATOR}, format="json")
        self.assertEqual(me_patch.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.inv1.profile.refresh_from_db()
        self.assertEqual(self.inv1.profile.role, UserRole.INVESTIGATOR)
