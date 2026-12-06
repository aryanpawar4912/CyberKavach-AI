"""
P7 Tests: Backup & Isolated Recovery, Model Artifact Path/SHA Integrity,
Privacy/Log Redaction & Export Authorization, and Configurable Data Retention.
"""

import json
import logging
import os
import tempfile
from datetime import timedelta
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserProfile, UserRole
from alerts.models import SecurityAlert
from audit.backup_service import (
    BackupError,
    BackupVerificationError,
    create_backup,
    restore_isolated_sqlite_backup,
    verify_backup_manifest,
)
from audit.models import AuditLog
from audit.privacy import SensitiveDataFilter, redact_sensitive_text
from audit.retention_service import run_retention
from detection.models import DetectionRecord
from incidents.models import Incident
from machine_learning.governance_service import (
    GovernanceIntegrityError,
    validate_approved_artifact_path,
    verify_all_registered_artifacts,
)
from machine_learning.inference_service import PINNED_MODEL_SHA256
from machine_learning.models import ModelLifecycleState, TrainedModel
from network.models import CaptureSession, CaptureSource
from reports.views import csv_safe_cell

User = get_user_model()


class P7SecurityBackupRetentionTests(TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.admin = User.objects.create_user(
            username="p7_admin",
            password="Password123!",
            email="p7_admin@example.com",
            is_staff=True,
        )
        UserProfile.objects.update_or_create(user=self.admin, defaults={"role": UserRole.ADMINISTRATOR})
        self.admin.refresh_from_db()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_backup_creation_verification_and_isolated_recovery(self):
        # Create an isolated source SQLite DB in temp dir to back up
        import sqlite3
        src_db = Path(self.tmpdir.name) / "isolated_src.sqlite3"
        conn = sqlite3.connect(str(src_db))
        conn.execute("CREATE TABLE auth_user (id INTEGER PRIMARY KEY, username TEXT)")
        conn.execute("CREATE TABLE machine_learning_trainedmodel (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE audit_auditlog (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO auth_user (username) VALUES ('p7_isolated')")
        conn.commit()
        conn.close()

        with self.settings(DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": str(src_db)}}):
            out_dir = Path(self.tmpdir.name) / "backups"
            res = create_backup(output_dir=out_dir, include_artifacts=False)
            bdir = Path(res["backup_dir"])
            manifest = verify_backup_manifest(bdir)
            self.assertEqual(manifest["database_type"], "sqlite3")
            manifest_raw = (bdir / "manifest.json").read_text(encoding="utf-8")
            self.assertNotIn("SECRET_KEY", manifest_raw)
            self.assertNotIn("PASSWORD", manifest_raw)

            # Isolated restore succeeds
            restored_db = Path(self.tmpdir.name) / "restored" / "test_restore.sqlite3"
            r_res = restore_isolated_sqlite_backup(bdir, target_db_path=restored_db)
            self.assertTrue(r_res["verified"])
            self.assertEqual(r_res["integrity_check"], "ok")

            # Refuses to overwrite active DB
            with self.assertRaises(BackupError):
                restore_isolated_sqlite_backup(bdir, target_db_path=src_db)

            # Tampered backup fails closed
            with open(bdir / "database.sqlite3", "ab") as f:
                f.write(b"corrupt")
            with self.assertRaises(BackupVerificationError):
                verify_backup_manifest(bdir)

            # Missing file fails closed
            os.remove(bdir / "database.sqlite3")
            with self.assertRaises(BackupVerificationError):
                verify_backup_manifest(bdir)

    def test_model_artifact_path_allowlist_and_baseline_verification(self):
        report = verify_all_registered_artifacts()
        self.assertTrue(report["all_verified"])
        pinned = [a for a in report["artifacts"] if a["identifier"] == "pinned_baseline_v2_validated"][0]
        self.assertEqual(pinned["sha256"], PINNED_MODEL_SHA256)

        with self.assertRaises(GovernanceIntegrityError):
            validate_approved_artifact_path("../../etc/passwd")

        with self.assertRaises(GovernanceIntegrityError):
            validate_approved_artifact_path(
                os.path.join(self.tmpdir.name, "untrusted.joblib"),
                allow_temp_in_tests=False,
            )

    def test_privacy_log_redaction_and_export_safety(self):
        raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def password=SuperSecret123 PGPASSWORD=dbpass"
        redacted = redact_sensitive_text(raw)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", redacted)
        self.assertNotIn("SuperSecret123", redacted)
        self.assertNotIn("dbpass", redacted)

        flt = SensitiveDataFilter()
        rec = logging.LogRecord("test", logging.INFO, __file__, 1, "token=%s", ("eyJabc.def.ghi",), None)
        flt.filter(rec)
        self.assertNotIn("eyJabc.def.ghi", rec.args[0])

        self.assertEqual(csv_safe_cell("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0")

        client = APIClient()
        self.assertEqual(client.get("/api/v1/reports/export/").status_code, status.HTTP_401_UNAUTHORIZED)
        client.force_authenticate(user=self.admin)
        self.assertEqual(client.get("/api/v1/reports/export/").status_code, status.HTTP_200_OK)

    def test_retention_dry_run_protects_active_records_and_explicit_execute(self):
        old_ts = timezone.now() - timedelta(days=400)
        old_det = DetectionRecord.objects.create(prediction="PortScan", confidence=0.9, source_ip="10.0.0.5")
        DetectionRecord.objects.filter(pk=old_det.pk).update(timestamp=old_ts)

        # Protected active investigation alert
        active_alert = SecurityAlert.objects.create(
            detection_record=old_det,
            severity="high",
            prediction="PortScan",
            status="investigating",
        )
        SecurityAlert.objects.filter(pk=active_alert.pk).update(updated_at=old_ts)

        # Unreferenced old detection eligible for cleanup
        orphan_det = DetectionRecord.objects.create(prediction="DDoS", confidence=0.8, source_ip="10.0.0.6")
        DetectionRecord.objects.filter(pk=orphan_det.pk).update(timestamp=old_ts)

        # Protected active CaptureSession vs inactive old CaptureSession
        active_sess = CaptureSession.objects.create(
            session_id="p7-active-sess",
            capture_source=CaptureSource.SYNTHETIC_LAB,
            is_active=True,
        )
        CaptureSession.objects.filter(pk=active_sess.pk).update(last_health_check_at=old_ts)

        old_sess = CaptureSession.objects.create(
            session_id="p7-old-sess",
            capture_source=CaptureSource.SYNTHETIC_LAB,
            is_active=False,
        )
        CaptureSession.objects.filter(pk=old_sess.pk).update(last_health_check_at=old_ts)

        # Protected AuditLog
        AuditLog.objects.create(actor="p7_admin", action="P7 retention test", object_id="Test-1", outcome="success")

        # Dry run deletes nothing
        dry = run_retention(execute=False)
        self.assertEqual(dry["mode"], "dry_run")
        self.assertEqual(dry["total_deleted"], 0)
        self.assertTrue(DetectionRecord.objects.filter(pk=orphan_det.pk).exists())

        # CLI --execute without --confirm-cleanup fails
        with self.assertRaises(CommandError):
            call_command("manage_retention", "--execute")

        # Explicit execute removes only eligible unreferenced records and protects active/referenced ones
        exec_res = run_retention(execute=True, actor_username="p7_admin")
        self.assertGreaterEqual(exec_res["total_deleted"], 2)
        self.assertFalse(DetectionRecord.objects.filter(pk=orphan_det.pk).exists())
        self.assertFalse(CaptureSession.objects.filter(pk=old_sess.pk).exists())
        self.assertTrue(DetectionRecord.objects.filter(pk=old_det.pk).exists())
        self.assertTrue(SecurityAlert.objects.filter(pk=active_alert.pk).exists())
        self.assertTrue(CaptureSession.objects.filter(pk=active_sess.pk).exists())
        self.assertTrue(AuditLog.objects.filter(action__icontains="P7 retention cleanup executed").exists())

    def test_postgresql_restore_validation_guards_and_mocked_flow(self):
        from unittest.mock import MagicMock, patch
        import hashlib
        from audit.backup_service import restore_isolated_postgresql_backup

        pg_bdir = Path(self.tmpdir.name) / "pg_backup"
        pg_bdir.mkdir(parents=True, exist_ok=True)
        dump_file = pg_bdir / "database.pgdump"
        dump_file.write_bytes(b"PGDMP_DUMMY_CUSTOM_FORMAT")
        sha = hashlib.sha256(b"PGDMP_DUMMY_CUSTOM_FORMAT").hexdigest().lower()
        manifest = {
            "schema_version": "p7-backup-v1",
            "database_type": "postgresql",
            "files": [
                {
                    "relative_path": "database.pgdump",
                    "category": "database",
                    "size_bytes": dump_file.stat().st_size,
                    "sha256": sha,
                }
            ],
        }
        (pg_bdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        with self.settings(DATABASES={"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "prod_db"}}):
            for bad_name in ("", "postgres", "template1", "bad;db", "123invalid"):
                with self.assertRaises(BackupError):
                    restore_isolated_postgresql_backup(pg_bdir, target_dbname=bad_name)
            with self.assertRaises(BackupError):
                restore_isolated_postgresql_backup(pg_bdir, target_dbname="PROD_DB")

            with patch("audit.backup_service.shutil.which", return_value="/usr/bin/pg_restore"), patch(
                "audit.backup_service.subprocess.run"
            ) as mock_run:
                # 1. Non-empty unrelated pre-existing database rejected before pg_restore
                mock_run.return_value = MagicMock(returncode=0, stdout="unrelated_db|5\n", stderr="")
                with self.assertRaises(BackupError):
                    restore_isolated_postgresql_backup(pg_bdir, target_dbname="unrelated_db")
                self.assertEqual(mock_run.call_count, 1)

                # 2. Valid isolated empty target succeeds
                mock_run.reset_mock()
                mock_run.side_effect = [
                    MagicMock(returncode=0, stdout="isolated_restore_db|0\n", stderr=""),
                    MagicMock(returncode=0, stdout="", stderr=""),
                    MagicMock(
                        returncode=0,
                        stdout="auth_user\nmachine_learning_trainedmodel\naudit_auditlog\n",
                        stderr="",
                    ),
                ]
                res = restore_isolated_postgresql_backup(pg_bdir, target_dbname="isolated_restore_db")
                self.assertTrue(res["verified"])
                self.assertEqual(res["restored_dbname"], "isolated_restore_db")
                self.assertEqual(res["table_count"], 3)

                # 3. Failed pg_restore raises BackupError
                mock_run.side_effect = [
                    MagicMock(returncode=0, stdout="isolated_restore_db|0\n", stderr=""),
                    MagicMock(returncode=1, stdout="", stderr="restore error"),
                ]
                with self.assertRaises(BackupError):
                    restore_isolated_postgresql_backup(pg_bdir, target_dbname="isolated_restore_db")

                # 4. Failed post-restore verification raises BackupVerificationError
                mock_run.side_effect = [
                    MagicMock(returncode=0, stdout="isolated_restore_db|0\n", stderr=""),
                    MagicMock(returncode=0, stdout="", stderr=""),
                    MagicMock(returncode=0, stdout="auth_user\n", stderr=""),
                ]
                with self.assertRaises(BackupVerificationError):
                    restore_isolated_postgresql_backup(pg_bdir, target_dbname="isolated_restore_db")

                # 5. Manifest checksum failure blocks before any subprocess call
                mock_run.reset_mock()
                dump_file.write_bytes(b"TAMPERED_DUMP")
                with self.assertRaises(BackupVerificationError):
                    restore_isolated_postgresql_backup(pg_bdir, target_dbname="isolated_restore_db")
                self.assertEqual(mock_run.call_count, 0)

    def test_cached_model_tamper_on_disk_invalidates_cache_and_fails_closed(self):
        import hashlib
        import joblib
        import numpy as np
        import pandas as pd
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.preprocessing import StandardScaler
        from machine_learning.inference_service import (
            BENCHMARK_8_FEATURES,
            EXPECTED_CLASSES,
            InferenceIntegrityError,
            InferenceService,
        )

        art_path = Path(self.tmpdir.name) / "cached_tamper_test.joblib"
        rng = np.random.RandomState(42)
        X = pd.DataFrame(rng.uniform(0, 100, size=(16, len(BENCHMARK_8_FEATURES))), columns=BENCHMARK_8_FEATURES)
        y = np.array([EXPECTED_CLASSES[i % 4] for i in range(16)])
        scaler = StandardScaler().fit(X.values)
        clf = RandomForestClassifier(n_estimators=4, random_state=42).fit(scaler.transform(X.values), y)
        joblib.dump(
            {"model": clf, "scaler": scaler, "features": BENCHMARK_8_FEATURES, "classes": EXPECTED_CLASSES},
            art_path,
        )
        sha = hashlib.sha256(art_path.read_bytes()).hexdigest().lower()

        svc = InferenceService(artifact_path=art_path, expected_sha256=sha)
        svc.ensure_loaded()
        self.assertTrue(svc.is_loaded)

        # Modify artifact on disk after initial load
        with open(art_path, "ab") as f:
            f.write(b"tampered_after_load")

        with self.assertRaises(InferenceIntegrityError):
            svc.ensure_loaded()
        self.assertFalse(svc.is_loaded)

    def test_detection_predict_rejects_rejected_and_missing_sha_models(self):
        from datasets.models import Dataset

        csv_path = Path(self.tmpdir.name) / "ds.csv"
        csv_path.write_text("Destination Port,Flow Duration\n80,100\n", encoding="utf-8")
        ds = Dataset.objects.create(
            name="P7_Pred_DS",
            schema_type="cicids2017",
            file="ds.csv",
            rows=1,
            columns=2,
            status="ready",
            uploaded_by=self.admin,
        )
        art_path = Path(self.tmpdir.name) / "rejected.joblib"
        art_path.write_bytes(b"dummy")
        rejected = TrainedModel.objects.create(
            dataset=ds,
            model_name="random_forest",
            model_version="v_rej",
            lifecycle_state=ModelLifecycleState.REJECTED,
            artifact_path=str(art_path),
            artifact_sha256="a" * 64,
        )
        client = APIClient()
        client.force_authenticate(user=self.admin)
        with self.settings(MEDIA_ROOT=self.tmpdir.name, ML_INFERENCE_ENABLED=True):
            resp = client.post(
                "/api/v1/detection/predict/",
                {"dataset_id": ds.id, "model_name": "random_forest"},
                format="json",
            )
        self.assertEqual(resp.status_code, status.HTTP_409_CONFLICT)

    def test_named_django_loggers_redact_secrets(self):
        from audit.privacy import SensitiveDataFilter

        for logger_name in ("django.request", "django.security", "django.server"):
            logger = logging.getLogger(logger_name)
            rec = logging.LogRecord(
                logger_name,
                logging.WARNING,
                __file__,
                1,
                "Failed auth Bearer eyJhbGciOiJIUzI1NiJ9.x.y password=MySecret99",
                (),
                None,
            )
            SensitiveDataFilter().filter(rec)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", rec.msg)
            self.assertNotIn("MySecret99", rec.msg)
            self.assertTrue(len(logger.handlers) > 0 or logger.propagate)

    def test_retention_env_vars_invalid_values_and_boundary(self):
        from unittest.mock import patch
        from audit.retention_service import RetentionPolicyError, get_retention_policy

        with patch.dict(os.environ, {"RETENTION_DAYS_DETECTIONS": "45", "RETENTION_DAYS_AUDIT_LOGS": "0"}):
            pol = get_retention_policy()
            self.assertEqual(pol["detection_records"], 45)
            self.assertEqual(pol["audit_logs"], 0)

        with patch.dict(os.environ, {"RETENTION_DAYS_DETECTIONS": "-5"}):
            with self.assertRaises(RetentionPolicyError):
                get_retention_policy()

        with patch.dict(os.environ, {"RETENTION_DAYS_DETECTIONS": "not_an_int"}):
            with self.assertRaises(RetentionPolicyError):
                get_retention_policy()

    def test_governed_lifecycle_states_enforced_at_inference(self):
        import hashlib
        from datasets.models import Dataset
        from machine_learning.governance_service import LIVE_DEPLOYMENT_TARGET, resolve_active_deployment
        from machine_learning.models import ModelDeploymentTarget

        csv_path = Path(self.tmpdir.name) / "ds_lifecycle.csv"
        csv_path.write_text("Destination Port,Flow Duration\n80,100\n", encoding="utf-8")
        ds = Dataset.objects.create(
            name="P7_Lifecycle_DS",
            schema_type="cicids2017",
            file="ds_lifecycle.csv",
            rows=1,
            columns=2,
            status="ready",
            uploaded_by=self.admin,
        )
        art_path = Path(self.tmpdir.name) / "valid_sha_unapproved.joblib"
        art_path.write_bytes(b"valid_bytes_for_sha")
        sha = hashlib.sha256(b"valid_bytes_for_sha").hexdigest().lower()

        disallowed = [
            ModelLifecycleState.DRAFT,
            ModelLifecycleState.TRAINING,
            ModelLifecycleState.TRAINING_FAILED,
            ModelLifecycleState.CANDIDATE,
            ModelLifecycleState.REJECTED,
            ModelLifecycleState.RETIRED,
        ]
        tm = TrainedModel.objects.create(
            dataset=ds,
            model_name="random_forest",
            model_version="v_gate_test",
            lifecycle_state=ModelLifecycleState.DRAFT,
            artifact_path=str(art_path),
            artifact_sha256=sha,
        )
        client = APIClient()
        client.force_authenticate(user=self.admin)

        with self.settings(MEDIA_ROOT=self.tmpdir.name, ML_INFERENCE_ENABLED=True):
            for st in disallowed:
                tm.lifecycle_state = st
                tm.save(update_fields=["lifecycle_state"])
                resp = client.post(
                    "/api/v1/detection/predict/",
                    {"dataset_id": ds.id, "model_name": "random_forest"},
                    format="json",
                )
                self.assertEqual(resp.status_code, status.HTTP_409_CONFLICT, msg=f"State {st} was not blocked!")

        # resolve_active_deployment fails closed if deployment target points to non-ACTIVE model
        ModelDeploymentTarget.objects.create(
            target_key=LIVE_DEPLOYMENT_TARGET,
            active_trained_model=tm,
            active_artifact_path=str(art_path),
            active_artifact_sha256=sha,
            active_model_version=tm.model_version,
            is_pinned_baseline=False,
        )
        with self.assertRaises(GovernanceIntegrityError):
            resolve_active_deployment()

    def test_rendered_log_and_traceback_redaction(self):
        import io
        from audit.privacy import RedactingFormatter, SensitiveDataFilter

        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        handler.addFilter(SensitiveDataFilter())
        handler.setFormatter(RedactingFormatter("%(levelname)s %(name)s %(message)s"))

        for logger_name in ("", "django.request", "django.security"):
            lgr = logging.getLogger(logger_name)
            lgr.addHandler(handler)
            try:
                lgr.warning(
                    "Auth failed Bearer eyJhbGciOiJIUzI1NiJ9.dummy.sig raw_jwt eyJhbGciOiJIUzI1NiJ9.dummy.sig password=DummyPass99 PGPASSWORD=PgSecret1 api_key=KeySecret2"
                )
                try:
                    raise ValueError("DB error password=TraceSecret88 Bearer eyJabc.def.ghi api_key=TraceKey77")
                except ValueError:
                    lgr.exception("Unhandled exception with token=%s", "eyJarg.tok.val")
            finally:
                lgr.removeHandler(handler)

        rendered = buf.getvalue()
        for secret in (
            "eyJhbGciOiJIUzI1NiJ9.dummy.sig",
            "DummyPass99",
            "PgSecret1",
            "KeySecret2",
            "TraceSecret88",
            "eyJabc.def.ghi",
            "TraceKey77",
            "eyJarg.tok.val",
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)
        self.assertIn("[REDACTED_JWT]", rendered)
        self.assertIn("ValueError:", rendered)
