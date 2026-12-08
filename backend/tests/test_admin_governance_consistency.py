import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import InvestigatorInvitation, InvitationStatus, UserProfile, UserRole

User = get_user_model()


class AdminGovernanceConsistencyTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(username="gov_admin", email="gov_admin@ck.ai", password="Password123!")
        UserProfile.objects.update_or_create(user=self.admin, defaults={"role": UserRole.ADMINISTRATOR})
        self.admin.refresh_from_db()

        self.investigator = User.objects.create_user(username="gov_inv", email="gov_inv@ck.ai", password="Password123!")
        UserProfile.objects.update_or_create(user=self.investigator, defaults={"role": UserRole.INVESTIGATOR})
        self.investigator.refresh_from_db()

        self.std_user = User.objects.create_user(username="gov_std", email="gov_std@ck.ai", password="Password123!")
        UserProfile.objects.update_or_create(user=self.std_user, defaults={"role": UserRole.STANDARD_USER})
        self.std_user.refresh_from_db()

        now = timezone.now()
        # 1. Truly pending (not expired)
        self.inv_pending = InvestigatorInvitation.objects.create(
            email="pending@ck.ai",
            username="pending_inv",
            token_hash="hash_pending_1",
            invited_by=self.admin,
            status=InvitationStatus.PENDING,
            expires_at=now + timedelta(days=5),
        )
        # 2. Stale pending (already expired in wall clock time)
        self.inv_stale_expired = InvestigatorInvitation.objects.create(
            email="expired@ck.ai",
            username="expired_inv",
            token_hash="hash_expired_1",
            invited_by=self.admin,
            status=InvitationStatus.PENDING,
            expires_at=now - timedelta(days=2),
        )
        # 3. Revoked
        self.inv_revoked = InvestigatorInvitation.objects.create(
            email="revoked@ck.ai",
            username="revoked_inv",
            token_hash="hash_revoked_1",
            invited_by=self.admin,
            status=InvitationStatus.REVOKED,
            expires_at=now + timedelta(days=5),
        )
        # 4. Accepted
        self.inv_accepted = InvestigatorInvitation.objects.create(
            email="accepted@ck.ai",
            username="accepted_inv",
            token_hash="hash_accepted_1",
            invited_by=self.admin,
            status=InvitationStatus.ACCEPTED,
            accepted_user=self.investigator,
            accepted_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=5),
        )

        self.client = APIClient()
        self.client.force_authenticate(user=self.admin)

    def test_counts_consistent_across_overview_user_stats_and_invitations(self):
        overview = self.client.get("/api/v1/admin/overview/").json()
        user_stats = self.client.get("/api/v1/admin/users/stats/").json()
        invitations_resp = self.client.get("/api/v1/admin/invitations/").json()
        invitations = invitations_resp.get("results", invitations_resp)

        self.assertEqual(overview["users"]["investigators"], 1)
        self.assertEqual(user_stats["investigators"], 1)

        # Only truly non-expired pending invitation should be counted as pending
        self.assertEqual(overview["users"]["pending_invitations"], 1)
        self.assertEqual(user_stats["pending_invitations"], 1)
        self.assertEqual(user_stats["accepted_invitations"], 1)
        self.assertEqual(user_stats["expired_invitations"], 1)
        self.assertEqual(user_stats["revoked_invitations"], 1)

        by_email = {row["email"]: row for row in invitations}
        self.assertEqual(by_email["pending@ck.ai"]["effective_status"], "pending")
        self.assertEqual(by_email["expired@ck.ai"]["effective_status"], "expired")
        self.assertTrue(by_email["expired@ck.ai"]["is_expired"])
        self.assertEqual(by_email["revoked@ck.ai"]["effective_status"], "revoked")
        self.assertEqual(by_email["accepted@ck.ai"]["effective_status"], "accepted")

        # Every investigator invitation must carry role='investigator' (never default to standard_user)
        for row in invitations:
            self.assertEqual(row["role"], "investigator")

    def test_invitation_status_filter_excludes_expired_from_pending(self):
        pending_resp = self.client.get("/api/v1/admin/invitations/?status=pending").json()
        pending_rows = pending_resp.get("results", pending_resp)
        self.assertEqual([r["email"] for r in pending_rows], ["pending@ck.ai"])

        expired_resp = self.client.get("/api/v1/admin/invitations/?status=expired").json()
        expired_rows = expired_resp.get("results", expired_resp)
        self.assertEqual([r["email"] for r in expired_rows], ["expired@ck.ai"])


class AdminBackupRestoreApiTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(username="bk_admin", email="bk_admin@ck.ai", password="Password123!")
        UserProfile.objects.update_or_create(user=self.admin, defaults={"role": UserRole.ADMINISTRATOR})
        self.admin.refresh_from_db()

        self.investigator = User.objects.create_user(username="bk_inv", email="bk_inv@ck.ai", password="Password123!")
        UserProfile.objects.update_or_create(user=self.investigator, defaults={"role": UserRole.INVESTIGATOR})
        self.investigator.refresh_from_db()

        self.client = APIClient()

    def test_non_admin_denied_backup_endpoints(self):
        self.client.force_authenticate(user=self.investigator)
        self.assertEqual(self.client.get("/api/v1/admin/backups/").status_code, 403)
        self.assertEqual(self.client.post("/api/v1/admin/backups/create/").status_code, 403)

    def test_path_traversal_backup_id_rejected(self):
        self.client.force_authenticate(user=self.admin)
        with tempfile.TemporaryDirectory() as tmp:
            with patch("audit.backup_views.get_default_backup_root", return_value=Path(tmp).resolve()):
                resp = self.client.post("/api/v1/admin/backups/..%5Csecret/verify/")
                self.assertEqual(resp.status_code, 404)

    def test_create_verify_download_and_isolated_restore_validate(self):
        import sqlite3
        self.client.force_authenticate(user=self.admin)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "backups"
            src_db = Path(tmp).resolve() / "test_src.sqlite3"
            conn = sqlite3.connect(str(src_db))
            conn.execute("CREATE TABLE auth_user (id INTEGER PRIMARY KEY, username TEXT)")
            conn.execute("CREATE TABLE machine_learning_trainedmodel (id INTEGER PRIMARY KEY, model_name TEXT)")
            conn.execute("CREATE TABLE audit_auditlog (id INTEGER PRIMARY KEY, action TEXT)")
            conn.execute("INSERT INTO auth_user (username) VALUES ('ok')")
            conn.commit()
            conn.close()

            with self.settings(DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": str(src_db)}}), \
                 patch("audit.backup_views.get_default_backup_root", return_value=root), \
                 patch("audit.backup_service.get_default_backup_root", return_value=root):
                create_resp = self.client.post("/api/v1/admin/backups/create/", {"include_artifacts": False}, format="json")
                self.assertEqual(create_resp.status_code, 201)
                backup_id = create_resp.json()["backup"]["backup_id"]
                self.assertEqual(create_resp.json()["backup"]["integrity_status"], "verified")

                list_resp = self.client.get("/api/v1/admin/backups/")
                self.assertEqual(list_resp.status_code, 200)
                self.assertEqual(len(list_resp.json()["backups"]), 1)

                verify_resp = self.client.post(f"/api/v1/admin/backups/{backup_id}/verify/")
                self.assertEqual(verify_resp.status_code, 200)

                dl_resp = self.client.get(f"/api/v1/admin/backups/{backup_id}/download/")
                self.assertEqual(dl_resp.status_code, 200)
                self.assertEqual(dl_resp["Content-Type"], "application/zip")

                # Missing confirmation must fail
                no_conf = self.client.post(f"/api/v1/admin/backups/{backup_id}/restore-validate/", {}, format="json")
                self.assertEqual(no_conf.status_code, 400)

                # Explicit isolated validation succeeds without touching live DB
                val_resp = self.client.post(
                    f"/api/v1/admin/backups/{backup_id}/restore-validate/",
                    {"confirm_isolated_validation": True},
                    format="json",
                )
                self.assertEqual(val_resp.status_code, 200)
                self.assertTrue(val_resp.json()["isolated_restore_tested"])
                self.assertEqual(val_resp.json()["integrity_check"], "ok")

                from audit.models import AuditLog
                audit_actions = list(AuditLog.objects.filter(object_id=backup_id).values_list("action", flat=True))
                self.assertGreaterEqual(len(audit_actions), 4)
                self.assertIn("Created verified platform backup", audit_actions)
                self.assertIn("Verified backup manifest integrity", audit_actions)
                self.assertIn("Downloaded verified backup archive", audit_actions)
                self.assertIn("Validated isolated backup recovery", audit_actions)
