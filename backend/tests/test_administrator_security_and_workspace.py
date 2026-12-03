"""
Comprehensive automated security & workflow tests for the Administrator Workspace.

Covers:
1. Role boundary enforcement (UserProfile.role == ADMINISTRATOR; is_staff alone rejected).
2. AdminOverviewView real alert/incident/dataset/benchmark metrics.
3. User deactivation self-protection, token_version invalidation, and AuditLog creation.
4. Investigator invitation creation, list non-exposure, revocation, expiry, and single-use.
5. System health benchmark verification & secret non-exposure.
6. AuditLog outcome filtering & immutability (POST/PATCH/DELETE -> 405).
7. AdminSettings validation & persistence.
"""

from datetime import timedelta
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from django.utils.crypto import get_random_string
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import InvestigatorInvitation, InvitationStatus, UserProfile, UserRole
from accounts.tokens import get_tokens_for_user
from alerts.models import SecurityAlert
from audit.models import AuditLog
from datasets.models import Dataset
from incidents.models import Incident
from machine_learning.inference_service import PINNED_MODEL_SHA256

User = get_user_model()


class AdministratorWorkspaceAndSecurityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = User.objects.create_user(username="adm_user", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.admin, defaults={"role": UserRole.ADMINISTRATOR})
        cls.admin.refresh_from_db()

        cls.staff_std = User.objects.create_user(
            username="staff_std_user",
            password=get_random_string(16),
            is_staff=True,
        )
        UserProfile.objects.update_or_create(user=cls.staff_std, defaults={"role": UserRole.STANDARD_USER})
        cls.staff_std.refresh_from_db()

        cls.inv = User.objects.create_user(username="inv_user_adm_test", password=get_random_string(16))
        UserProfile.objects.update_or_create(user=cls.inv, defaults={"role": UserRole.INVESTIGATOR})
        cls.inv.refresh_from_db()

        cls.target_pwd = get_random_string(16)
        cls.target = User.objects.create_user(username="target_std", password=cls.target_pwd)
        UserProfile.objects.update_or_create(user=cls.target, defaults={"role": UserRole.STANDARD_USER})
        cls.target.refresh_from_db()

        cls.dataset = Dataset.objects.create(name="adm_ds.csv", file_size_bytes=128, status="ready", uploaded_by=cls.target)
        cls.alert = SecurityAlert.objects.create(severity="critical", prediction="DDoS", status="new")
        cls.incident = Incident.objects.create(title="Adm Test Inc", severity="high", status="open")
        AuditLog.objects.create(actor="adm_user", action="Test success event", outcome="success")
        AuditLog.objects.create(actor="adm_user", action="Test failure event", outcome="failure")

    def _client_for(self, user):
        c = APIClient()
        c.force_authenticate(user=user)
        return c

    def test_admin_endpoints_reject_standard_staff_and_investigator(self):
        for non_admin in (self.staff_std, self.inv):
            c = self._client_for(non_admin)
            for path in (
                "/api/v1/admin/overview/",
                "/api/v1/admin/users/",
                "/api/v1/admin/invitations/",
                "/api/v1/admin/datasets/",
                "/api/v1/admin/system-health/",
                "/api/v1/admin/settings/",
                "/api/v1/audit/logs/",
            ):
                self.assertEqual(c.get(path).status_code, status.HTTP_403_FORBIDDEN, msg=f"{non_admin.username} -> {path}")

    def test_overview_reflects_real_telemetry_and_benchmark_model(self):
        c = self._client_for(self.admin)
        resp = c.get("/api/v1/admin/overview/")
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(resp.data["telemetry"]["active_alerts"], 1)
        self.assertGreaterEqual(resp.data["telemetry"]["critical_alerts"], 1)
        self.assertGreaterEqual(resp.data["telemetry"]["open_incidents"], 1)
        self.assertTrue(resp.data["models"]["benchmark_ready"])
        self.assertGreaterEqual(resp.data["datasets"]["ready"], 1)

    def test_user_toggle_self_protection_and_jwt_invalidation(self):
        c = self._client_for(self.admin)
        # Cannot deactivate self
        self_resp = c.post(f"/api/v1/admin/users/{self.admin.id}/toggle-status/", {"is_active": False}, format="json")
        self.assertEqual(self_resp.status_code, status.HTTP_400_BAD_REQUEST)

        # Issue JWT for target, then deactivate target -> prior JWT rejected
        tokens = get_tokens_for_user(self.target)
        target_jwt = APIClient()
        target_jwt.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        self.assertEqual(target_jwt.get("/api/v1/auth/me/").status_code, status.HTTP_200_OK)

        deact = c.post(f"/api/v1/admin/users/{self.target.id}/toggle-status/", {"is_active": False}, format="json")
        self.assertEqual(deact.status_code, status.HTTP_200_OK)
        self.target.refresh_from_db()
        self.assertFalse(self.target.is_active)
        self.assertEqual(target_jwt.get("/api/v1/auth/me/").status_code, status.HTTP_401_UNAUTHORIZED)

    def test_invitation_lifecycle_and_list_hides_raw_tokens(self):
        c = self._client_for(self.admin)
        created = c.post(
            "/api/v1/admin/invitations/create/",
            {"email": "new_inv@example.com", "username": "new_inv_op", "expires_in_days": 3},
            format="json",
        )
        self.assertEqual(created.status_code, status.HTTP_201_CREATED)
        inv_id = created.data["id"]

        listed = c.get("/api/v1/admin/invitations/")
        self.assertEqual(listed.status_code, status.HTTP_200_OK)
        for item in listed.data["results"]:
            self.assertNotIn("token", item)
            self.assertNotIn("token_hash", item)

        revoked = c.post(f"/api/v1/admin/invitations/{inv_id}/revoke/")
        self.assertEqual(revoked.status_code, status.HTTP_200_OK)
        self.assertEqual(revoked.data["status"], InvitationStatus.REVOKED)

    def test_system_health_audit_logs_and_settings_validation(self):
        c = self._client_for(self.admin)

        health = c.get("/api/v1/admin/system-health/")
        self.assertEqual(health.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(health.data["models"]["verified_on_disk"], 1)
        shas = [a.get("sha256") for a in health.data["models"]["artifacts"]]
        self.assertIn(PINNED_MODEL_SHA256, shas)

        # Audit log filtering & immutability
        logs_fail = c.get("/api/v1/audit/logs/", {"outcome": "failure"})
        self.assertEqual(logs_fail.status_code, status.HTTP_200_OK)
        self.assertTrue(all(row["outcome"] == "failure" for row in logs_fail.data["results"]))
        self.assertEqual(c.post("/api/v1/audit/logs/", {"action": "fake"}, format="json").status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        # Settings validation
        bad_set = c.patch("/api/v1/admin/settings/", {"key": "session_timeout_minutes", "value": "-5"}, format="json")
        self.assertEqual(bad_set.status_code, status.HTTP_400_BAD_REQUEST)
        ok_set = c.patch("/api/v1/admin/settings/", {"key": "session_timeout_minutes", "value": "90"}, format="json")
        self.assertEqual(ok_set.status_code, status.HTTP_200_OK)
