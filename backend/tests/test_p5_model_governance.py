"""
P5 Tests: Governed Model Lifecycle, Approval, Activation, Rollback, RBAC, and Runtime Snapshot.
"""

import hashlib
import os
import tempfile

import joblib
import numpy as np
import pandas as pd
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from accounts.models import UserProfile, UserRole
from audit.models import AuditLog
from datasets.models import Dataset
from machine_learning.governance_service import (
    APPROVAL_POLICY_VERSION,
    GovernanceCompatibilityError,
    GovernanceError,
    GovernanceIntegrityError,
    GovernancePolicyError,
    LIVE_DEPLOYMENT_TARGET,
    activate_model,
    approve_model,
    check_deployment_compatibility,
    evaluate_approval_policy,
    get_or_init_deployment_target,
    reject_model,
    resolve_active_deployment,
    rollback_deployment,
    submit_for_approval,
    verify_artifact_file,
)
from machine_learning.inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    InferenceService,
    PINNED_MODEL_SHA256,
    resolve_default_model_path,
)
from machine_learning.models import (
    ExperimentalAnomalyModel,
    ModelDeploymentHistory,
    ModelDeploymentTarget,
    ModelLifecycleState,
    TrainedModel,
)

User = get_user_model()


def _create_dummy_cicids_bundle(path: str, with_preprocessor: bool = True, features=None, classes=None) -> str:
    """Create a valid scikit-learn joblib bundle and return its SHA-256."""
    feats = list(features or BENCHMARK_8_FEATURES)
    cls_list = list(classes or EXPECTED_CLASSES)
    rng = np.random.RandomState(42)
    X = pd.DataFrame(rng.uniform(0.0, 100.0, size=(24, len(feats))), columns=feats)
    y = np.array([cls_list[i % len(cls_list)] for i in range(24)])

    preprocessor = None
    X_fit = X.values
    if with_preprocessor:
        preprocessor = ColumnTransformer(
            transformers=[("num", StandardScaler(), feats)],
            remainder="drop",
        )
        X_fit = preprocessor.fit_transform(X)

    clf = RandomForestClassifier(n_estimators=5, random_state=42)
    clf.fit(X_fit, y)

    bundle = {
        "model": clf,
        "preprocessor": preprocessor,
        "scaler": None,
        "features": feats,
        "classes": cls_list,
        "dataset_type": "cicids2017",
        "model_name": "Random Forest",
    }
    joblib.dump(bundle, path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


class P5ModelGovernanceTests(TestCase):
    def _create_user(self, username: str, role: str):
        user = User.objects.create_user(
            username=username,
            password="Password123!",
            email=f"{username}@example.com",
            is_staff=(role == UserRole.ADMINISTRATOR),
        )
        UserProfile.objects.update_or_create(user=user, defaults={"role": role})
        user.refresh_from_db()
        return user

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.admin = self._create_user("p5_admin", UserRole.ADMINISTRATOR)
        self.investigator = self._create_user("p5_investigator", UserRole.INVESTIGATOR)
        self.standard_user = self._create_user("p5_user", UserRole.STANDARD_USER)

        self.cicids_dataset = Dataset.objects.create(
            name="CICIDS2017_P5_Test",
            schema_type="cicids2017",
            rows=1000,
            columns=9,
            status="ready",
            is_demo=False,
        )
        self.nsl_dataset = Dataset.objects.create(
            name="NSL_KDD_P5_Test",
            schema_type="nsl_kdd",
            rows=1000,
            columns=42,
            status="ready",
            is_demo=False,
        )
        self.demo_dataset = Dataset.objects.create(
            name="Demo_Dataset_P5",
            schema_type="cicids2017",
            rows=100,
            columns=9,
            status="ready",
            is_demo=True,
        )
        InferenceService.reset_instance()

    def tearDown(self):
        InferenceService.reset_instance()
        self.tmpdir.cleanup()

    def _make_model(
        self,
        *,
        version="v_test_1",
        dataset=None,
        model_name="random_forest",
        lifecycle_state=ModelLifecycleState.EVALUATED,
        balanced_accuracy=0.92,
        false_positive_rate=0.02,
        with_preprocessor=True,
        features=None,
        classes=None,
        create_artifact=True,
    ) -> TrainedModel:
        dataset = dataset or self.cicids_dataset
        artifact_path = os.path.join(self.tmpdir.name, f"{version}.joblib")
        sha = ""
        if create_artifact:
            sha = _create_dummy_cicids_bundle(
                artifact_path,
                with_preprocessor=with_preprocessor,
                features=features,
                classes=classes,
            )
        return TrainedModel.objects.create(
            dataset=dataset,
            model_name=model_name,
            model_version=version,
            lifecycle_state=lifecycle_state,
            deployment_target=LIVE_DEPLOYMENT_TARGET if dataset.schema_type == "cicids2017" else "",
            accuracy=0.93,
            precision=0.91,
            recall=0.92,
            f1_score=0.915,
            false_positive_rate=false_positive_rate,
            evaluation_type="held_out_test",
            evaluation_timestamp=timezone.now(),
            confusion_matrix=[[10, 0, 0, 0], [0, 5, 0, 0], [0, 0, 5, 0], [0, 0, 0, 4]],
            per_class_metrics={"BENIGN": {"precision": 0.95, "recall": 0.95, "f1": 0.95}},
            training_metadata={
                "balanced_accuracy": balanced_accuracy,
                "benign_false_positive_rate": false_positive_rate,
            },
            features_used=list(features or BENCHMARK_8_FEATURES),
            target_classes=list(classes or EXPECTED_CLASSES),
            artifact_path=artifact_path if create_artifact else "",
            artifact_sha256=sha,
        )

    def test_pinned_baseline_default_and_no_auto_activation(self):
        target = get_or_init_deployment_target()
        self.assertTrue(target.is_pinned_baseline)
        self.assertEqual(target.active_artifact_sha256, PINNED_MODEL_SHA256)
        self.assertIsNone(target.active_trained_model)

        # Creating/evaluating/submitting/approving a model never auto-activates
        m = self._make_model(version="v_no_auto_1")
        submit_for_approval(m, self.admin)
        approve_model(m, self.admin, justification="Verified offline metrics")
        m.refresh_from_db()
        target.refresh_from_db()
        self.assertEqual(m.lifecycle_state, ModelLifecycleState.APPROVED)
        self.assertTrue(target.is_pinned_baseline)
        self.assertIsNone(target.active_trained_model)

    def test_invalid_lifecycle_transitions_blocked(self):
        for bad_state in (
            ModelLifecycleState.DRAFT,
            ModelLifecycleState.TRAINING,
            ModelLifecycleState.TRAINING_FAILED,
            ModelLifecycleState.EVALUATED,
            ModelLifecycleState.CANDIDATE,
            ModelLifecycleState.REJECTED,
        ):
            m = self._make_model(version=f"v_bad_{bad_state}", lifecycle_state=bad_state)
            with self.assertRaises(GovernanceError):
                activate_model(m, self.admin, reason="Should fail")

        rejected = self._make_model(version="v_rej_1", lifecycle_state=ModelLifecycleState.REJECTED)
        with self.assertRaises(GovernanceError):
            approve_model(rejected, self.admin, justification="Cannot approve rejected")

        m2 = self._make_model(version="v_rej_blank")
        with self.assertRaises(GovernanceError):
            reject_model(m2, self.admin, reason="   ")

    def test_compatibility_checks_block_nsl_kdd_and_wrong_schema(self):
        nsl_model = self._make_model(
            version="v_nsl_1",
            dataset=self.nsl_dataset,
            features=["duration", "protocol_type"],
            classes=["normal", "neptune"],
        )
        compat = check_deployment_compatibility(nsl_model)
        self.assertFalse(compat["compatible"])
        with self.assertRaises(GovernancePolicyError):
            submit_for_approval(nsl_model, self.admin)

        wrong_feats = self._make_model(
            version="v_wrong_feats",
            features=list(reversed(BENCHMARK_8_FEATURES)),
        )
        compat2 = check_deployment_compatibility(wrong_feats)
        self.assertFalse(compat2["compatible"])

        wrong_classes = self._make_model(
            version="v_wrong_cls",
            classes=["BENIGN", "DDoS"],
        )
        compat3 = check_deployment_compatibility(wrong_classes)
        self.assertFalse(compat3["compatible"])

    def test_policy_warnings_require_override_justification(self):
        weak_model = self._make_model(
            version="v_weak_perf",
            balanced_accuracy=0.62,
            false_positive_rate=0.14,
        )
        policy = evaluate_approval_policy(weak_model)
        self.assertTrue(policy["passed_critical"])
        self.assertFalse(policy["passed_all"])
        self.assertEqual(policy["policy_version"], APPROVAL_POLICY_VERSION)
        self.assertGreaterEqual(len(policy["performance_warnings"]), 2)

        submit_for_approval(weak_model, self.admin)
        with self.assertRaises(GovernancePolicyError):
            approve_model(weak_model, self.admin, justification="Looks ok")

        approved = approve_model(
            weak_model,
            self.admin,
            justification="Academic test",
            override_justification="Approved for bounded lab replay only",
        )
        self.assertEqual(approved.lifecycle_state, ModelLifecycleState.APPROVED)
        self.assertTrue(
            ModelDeploymentHistory.objects.filter(
                trained_model=weak_model, event_type="POLICY_OVERRIDE"
            ).exists()
        )

    def test_artifact_sha256_integrity_verification_and_tamper_detection(self):
        m = self._make_model(version="v_tamper_1")
        ver = verify_artifact_file(m.artifact_path, m.artifact_sha256)
        self.assertTrue(ver["verified"])

        submit_for_approval(m, self.admin)
        approve_model(m, self.admin, justification="Ready")

        # Tamper artifact on disk before activation
        with open(m.artifact_path, "ab") as f:
            f.write(b"tampered_bytes")

        with self.assertRaises((GovernanceIntegrityError, GovernancePolicyError)):
            activate_model(m, self.admin, reason="Tampered should fail")

        self.assertTrue(
            ModelDeploymentHistory.objects.filter(
                trained_model=m, event_type="INTEGRITY_FAILED"
            ).exists()
        )
        self.assertTrue(
            AuditLog.objects.filter(
                action__icontains="INTEGRITY_FAILED"
            ).exists()
        )

    def test_missing_and_corrupt_artifact_fail_closed(self):
        m = self._make_model(version="v_missing_1")
        os.remove(m.artifact_path)
        with self.assertRaises(GovernanceIntegrityError):
            verify_artifact_file(m.artifact_path, m.artifact_sha256)

        corrupt_path = os.path.join(self.tmpdir.name, "corrupt.joblib")
        with open(corrupt_path, "wb") as f:
            f.write(b"not_a_joblib_file")
        h = hashlib.sha256(b"not_a_joblib_file").hexdigest().lower()
        with self.assertRaises(GovernanceIntegrityError):
            verify_artifact_file(corrupt_path, h)

    def test_transactional_single_active_activation_and_retirement(self):
        m1 = self._make_model(version="v_act_1")
        m2 = self._make_model(version="v_act_2")
        for m in (m1, m2):
            submit_for_approval(m, self.admin)
            approve_model(m, self.admin, justification="Approved")

        t1 = activate_model(m1, self.admin, reason="Promote v1")
        m1.refresh_from_db()
        self.assertEqual(m1.lifecycle_state, ModelLifecycleState.ACTIVE)
        self.assertEqual(t1.active_trained_model_id, m1.pk)
        self.assertFalse(t1.is_pinned_baseline)

        t2 = activate_model(m2, self.admin, reason="Promote v2")
        m1.refresh_from_db()
        m2.refresh_from_db()
        self.assertEqual(m1.lifecycle_state, ModelLifecycleState.RETIRED)
        self.assertEqual(m2.lifecycle_state, ModelLifecycleState.ACTIVE)
        self.assertEqual(t2.active_trained_model_id, m2.pk)
        self.assertEqual(
            TrainedModel.objects.filter(lifecycle_state=ModelLifecycleState.ACTIVE).count(),
            1,
        )
        self.assertEqual(
            ModelDeploymentHistory.objects.filter(is_active_deployment=True).count(),
            1,
        )

    def test_verified_rollback_and_rollback_to_pinned_baseline(self):
        m1 = self._make_model(version="v_rb_1")
        m2 = self._make_model(version="v_rb_2")
        for m in (m1, m2):
            submit_for_approval(m, self.admin)
            approve_model(m, self.admin, justification="Approved")

        activate_model(m1, self.admin, reason="Promote v1")
        activate_model(m2, self.admin, reason="Promote v2")

        with self.assertRaises(GovernanceError):
            rollback_deployment(actor=self.admin, reason="")

        # Rollback to m1
        target = rollback_deployment(actor=self.admin, reason="Latency regression on v2")
        m1.refresh_from_db()
        m2.refresh_from_db()
        self.assertEqual(target.active_trained_model_id, m1.pk)
        self.assertEqual(m1.lifecycle_state, ModelLifecycleState.ACTIVE)
        self.assertEqual(m2.lifecycle_state, ModelLifecycleState.RETIRED)
        self.assertTrue(
            ModelDeploymentHistory.objects.filter(
                event_type="ROLLBACK", trained_model=m1, is_active_deployment=True
            ).exists()
        )

        # Rollback to pinned baseline
        target_base = rollback_deployment(
            actor=self.admin,
            reason="Revert to pinned v2 baseline",
            to_pinned_baseline=True,
        )
        m1.refresh_from_db()
        self.assertTrue(target_base.is_pinned_baseline)
        self.assertIsNone(target_base.active_trained_model)
        self.assertEqual(target_base.active_artifact_sha256, PINNED_MODEL_SHA256)
        self.assertEqual(m1.lifecycle_state, ModelLifecycleState.RETIRED)

    def test_rollback_fails_closed_when_target_artifact_tampered(self):
        m1 = self._make_model(version="v_rb_tamper_1")
        m2 = self._make_model(version="v_rb_tamper_2")
        for m in (m1, m2):
            submit_for_approval(m, self.admin)
            approve_model(m, self.admin, justification="Approved")

        activate_model(m1, self.admin, reason="Promote v1")
        activate_model(m2, self.admin, reason="Promote v2")

        # Tamper m1 artifact before rollback
        with open(m1.artifact_path, "ab") as f:
            f.write(b"corrupted")

        with self.assertRaises(GovernanceIntegrityError):
            rollback_deployment(actor=self.admin, reason="Try rollback to tampered v1")

        target = ModelDeploymentTarget.objects.get(target_key=LIVE_DEPLOYMENT_TARGET)
        self.assertEqual(target.active_trained_model_id, m2.pk)

    def test_inference_service_session_snapshot_and_refresh(self):
        m1 = self._make_model(version="v_inf_1", with_preprocessor=True)
        m2 = self._make_model(version="v_inf_2", with_preprocessor=True)
        for m in (m1, m2):
            submit_for_approval(m, self.admin)
            approve_model(m, self.admin, justification="Approved")

        activate_model(m1, self.admin, reason="Promote v1")
        singleton = InferenceService.get_instance()
        self.assertEqual(singleton._expected_sha256, m1.artifact_sha256)

        # Session snapshot captures m1
        snapshot = InferenceService.create_session_snapshot()
        self.assertEqual(snapshot._expected_sha256, m1.artifact_sha256)

        # Activate m2 -> singleton updates, but in-flight session snapshot keeps m1
        activate_model(m2, self.admin, reason="Promote v2")
        refreshed = InferenceService.get_instance()
        self.assertEqual(refreshed._expected_sha256, m2.artifact_sha256)
        self.assertEqual(snapshot._expected_sha256, m1.artifact_sha256)

        # Prediction works seamlessly with ColumnTransformer bundle
        sample = {feat: 10.0 for feat in BENCHMARK_8_FEATURES}
        res = snapshot.predict(sample)
        self.assertIn(res.predicted_class, EXPECTED_CLASSES)
        self.assertAlmostEqual(sum(res.raw_probabilities.values()), 1.0, places=4)

        resolved = resolve_active_deployment()
        self.assertEqual(resolved["artifact_sha256"], m2.artifact_sha256)

    def test_experimental_anomaly_and_demo_models_excluded(self):
        ExperimentalAnomalyModel.objects.create(
            dataset=self.cicids_dataset,
            algorithm="isolation_forest",
            model_version="anom_v1",
            artifact_path=os.path.join(self.tmpdir.name, "anom.joblib"),
        )
        demo_model = self._make_model(version="v_demo_1", dataset=self.demo_dataset)
        real_model = self._make_model(version="v_real_1")

        client = APIClient()
        client.force_authenticate(user=self.investigator)
        resp = client.get("/api/v1/model-governance/models/")
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        ids = [item["id"] for item in resp.data["models"]]
        self.assertIn(real_model.id, ids)
        self.assertNotIn(demo_model.id, ids)

    def test_rbac_and_governance_api_endpoints(self):
        m = self._make_model(version="v_api_1")
        client = APIClient()

        # Unauthenticated -> 401
        self.assertEqual(
            client.get("/api/v1/model-governance/models/").status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

        # Standard user -> 403
        client.force_authenticate(user=self.standard_user)
        self.assertEqual(
            client.get("/api/v1/model-governance/models/").status_code,
            status.HTTP_403_FORBIDDEN,
        )

        # Investigator -> read-only allowed, write blocked
        client.force_authenticate(user=self.investigator)
        self.assertEqual(
            client.get("/api/v1/model-governance/models/").status_code,
            status.HTTP_200_OK,
        )
        self.assertEqual(
            client.get("/api/v1/model-governance/deployment/").status_code,
            status.HTTP_200_OK,
        )
        self.assertEqual(
            client.get("/api/v1/model-governance/history/").status_code,
            status.HTTP_200_OK,
        )
        self.assertEqual(
            client.post(f"/api/v1/model-governance/models/{m.id}/approve/", {}).status_code,
            status.HTTP_403_FORBIDDEN,
        )

        # Admin -> full workflow
        client.force_authenticate(user=self.admin)
        v_resp = client.post(f"/api/v1/model-governance/models/{m.id}/verify/", {})
        self.assertEqual(v_resp.status_code, status.HTTP_200_OK)
        self.assertTrue(v_resp.data["verified"])

        s_resp = client.post(f"/api/v1/model-governance/models/{m.id}/submit/", {})
        self.assertEqual(s_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(s_resp.data["lifecycle_state"], ModelLifecycleState.EVALUATED)

        a_resp = client.post(
            f"/api/v1/model-governance/models/{m.id}/approve/",
            {"justification": "Meets policy gates"},
            format="json",
        )
        self.assertEqual(a_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(a_resp.data["lifecycle_state"], ModelLifecycleState.APPROVED)

        act_resp = client.post(
            f"/api/v1/model-governance/models/{m.id}/activate/",
            {"reason": "Promote via API"},
            format="json",
        )
        self.assertEqual(act_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(act_resp.data["active_trained_model_id"], m.id)

        # Ensure raw filesystem path is not leaked in deployment endpoint
        dep_resp = client.get("/api/v1/model-governance/deployment/")
        self.assertEqual(dep_resp.status_code, status.HTTP_200_OK)
        self.assertNotIn("active_artifact_path", dep_resp.data)
        self.assertNotIn("artifact_path", dep_resp.data)

        # Rollback to baseline via API
        rb_resp = client.post(
            "/api/v1/model-governance/rollback/",
            {"reason": "Restore baseline", "to_pinned_baseline": True},
            format="json",
        )
        self.assertEqual(rb_resp.status_code, status.HTTP_200_OK)
        self.assertTrue(rb_resp.data["is_pinned_baseline"])

        # Reject workflow via API
        m2 = self._make_model(version="v_api_reject")
        client.post(f"/api/v1/model-governance/models/{m2.id}/submit/", {})
        rej_resp = client.post(
            f"/api/v1/model-governance/models/{m2.id}/reject/",
            {"reason": "Superseded"},
            format="json",
        )
        self.assertEqual(rej_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(rej_resp.data["lifecycle_state"], ModelLifecycleState.REJECTED)

        # Verify default pinned baseline file still resolves
        self.assertTrue(os.path.isfile(resolve_default_model_path()))

    def test_baseline_resolution_without_db_pointer_uses_pinned_rf_v2(self):
        self.assertEqual(ModelDeploymentTarget.objects.count(), 0)
        # Even with an EVALUATED TrainedModel present, resolver must not pick it
        self._make_model(version="v_unpromoted_candidate")
        resolved = resolve_active_deployment()
        self.assertTrue(resolved["is_pinned_baseline"])
        self.assertIsNone(resolved["trained_model_id"])
        self.assertEqual(resolved["artifact_sha256"], PINNED_MODEL_SHA256)

        svc = InferenceService.get_instance()
        svc.ensure_loaded()
        self.assertEqual(svc._expected_sha256, PINNED_MODEL_SHA256)

    def test_repeated_approval_and_activation_handled_safely(self):
        m = self._make_model(version="v_repeat_1")
        submit_for_approval(m, self.admin)
        approve_model(m, self.admin, justification="Initial approval")
        with self.assertRaises(GovernanceError):
            approve_model(m, self.admin, justification="Duplicate approval")

        activate_model(m, self.admin, reason="Initial activation")
        with self.assertRaises(GovernanceError):
            activate_model(m, self.admin, reason="Duplicate activation")

    def test_failed_activation_preserves_previous_active_deployment(self):
        m1 = self._make_model(version="v_prev_active")
        m2 = self._make_model(version="v_bad_next")
        for m in (m1, m2):
            submit_for_approval(m, self.admin)
            approve_model(m, self.admin, justification="Approved")

        activate_model(m1, self.admin, reason="Activate m1")
        # Tamper m2 after approval
        with open(m2.artifact_path, "ab") as f:
            f.write(b"tampered")

        with self.assertRaises(GovernancePolicyError):
            activate_model(m2, self.admin, reason="Should fail")

        target = ModelDeploymentTarget.objects.get(target_key=LIVE_DEPLOYMENT_TARGET)
        m1.refresh_from_db()
        self.assertEqual(target.active_trained_model_id, m1.pk)
        self.assertEqual(m1.lifecycle_state, ModelLifecycleState.ACTIVE)

    def test_live_capture_coordinator_session_snapshot_isolation(self):
        from network.live_capture_coordinator import CaptureSource, LiveCaptureCoordinator

        LiveCaptureCoordinator.clear_active_coordinator()
        coord_a = LiveCaptureCoordinator(
            capture_source=CaptureSource.SYNTHETIC_LAB,
            enable_live_worker=True,
            enable_shadow_worker=False,
        )
        coord_a.start()
        try:
            worker_a = coord_a.live_worker
            self.assertIsNotNone(worker_a)
            self.assertIsNotNone(worker_a._inference_service)
            self.assertEqual(worker_a._inference_service._expected_sha256, PINNED_MODEL_SHA256)

            # Activate a new approved model while Session A is running
            m1 = self._make_model(version="v_session_b")
            submit_for_approval(m1, self.admin)
            approve_model(m1, self.admin, justification="Approved for session B")
            activate_model(m1, self.admin, reason="Activate for session B")

            # Session A keeps its original baseline snapshot
            self.assertEqual(worker_a._inference_service._expected_sha256, PINNED_MODEL_SHA256)
        finally:
            coord_a.stop()
            LiveCaptureCoordinator.clear_active_coordinator()

        coord_b = LiveCaptureCoordinator(
            capture_source=CaptureSource.SYNTHETIC_LAB,
            enable_live_worker=True,
            enable_shadow_worker=False,
        )
        coord_b.start()
        try:
            worker_b = coord_b.live_worker
            self.assertIsNotNone(worker_b)
            self.assertEqual(worker_b._inference_service._expected_sha256, m1.artifact_sha256)
        finally:
            coord_b.stop()
            LiveCaptureCoordinator.clear_active_coordinator()

    def test_governance_history_and_audit_immutability_via_api(self):
        m = self._make_model(version="v_hist_immut")
        submit_for_approval(m, self.admin)
        approve_model(m, self.admin, justification="Audit check")
        activate_model(m, self.admin, reason="Activate for audit check")

        client = APIClient()
        client.force_authenticate(user=self.admin)
        hist_resp = client.get("/api/v1/model-governance/history/")
        self.assertEqual(hist_resp.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(hist_resp.data["history"]), 3)
        latest = hist_resp.data["history"][0]
        self.assertEqual(latest["actor_username"], self.admin.username)
        self.assertEqual(latest["target_key"], LIVE_DEPLOYMENT_TARGET)
        self.assertTrue(latest["created_at"])

        # Historical records cannot be modified or deleted via API
        self.assertEqual(
            client.delete("/api/v1/model-governance/history/").status_code,
            status.HTTP_405_METHOD_NOT_ALLOWED,
        )
        self.assertEqual(
            client.patch("/api/v1/model-governance/history/", {}).status_code,
            status.HTTP_405_METHOD_NOT_ALLOWED,
        )
        self.assertEqual(
            client.delete("/api/v1/audit/").status_code,
            status.HTTP_405_METHOD_NOT_ALLOWED,
        )
