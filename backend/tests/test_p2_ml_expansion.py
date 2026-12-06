"""
Deterministic P2 Tests: MLPClassifier, Calibrated SVM, P1-Adapter Training Integration,
Comparative Evaluation, Artifact SHA-256 Verification, Permissions, and SHAP States.
"""

import os
import uuid

import joblib
import numpy as np
import pandas as pd
from django.contrib.auth import get_user_model
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from datasets.models import Dataset
from detection.models import DetectionRecord
from machine_learning.evaluation.comparative_eval import run_comparative_evaluation
from machine_learning.inference_service import InferenceService, PINNED_MODEL_SHA256
from machine_learning.models import TrainedModel
from machine_learning.pipeline import (
    build_model_instance,
    compute_file_sha256,
    predict_with_artifact,
    train_threat_model,
)

User = get_user_model()


def _make_cicids_fixture(n_per_class=6):
    rows = []
    specs = [
        ("BENIGN", 443, 1200.0, 5, 4, 320.0, 150.0, 8192, 1),
        ("BruteForce", 21, 500.0, 10, 8, 200.0, 25.0, 29200, 1),
        ("DDoS", 80, 9000.0, 50, 0, 2000.0, 180.0, 256, 1),
        ("PortScan", 22, 100.0, 2, 0, 0.0, 100.0, 1024, 1),
    ]
    for idx in range(n_per_class):
        for lbl, port, dur, fwd, bwd, flen, iat, win, syn in specs:
            rows.append({
                "Destination Port": port,
                "Flow Duration": dur + idx * 10.0,
                "Total Fwd Packets": fwd + idx,
                "Total Backward Packets": bwd,
                "Total Length of Fwd Packets": flen + idx * 5.0,
                "Flow IAT Mean": iat + idx * 2.0,
                "Init Win Bytes Fwd": win,
                "SYN Flag Count": syn,
                "Label": lbl,
            })
    return pd.DataFrame(rows)


def _make_nsl_kdd_fixture(n_per_class=6):
    rows = []
    specs = [
        ("normal", "tcp", "http", "SF", 200, 5000),
        ("neptune", "tcp", "private", "S0", 0, 0),
        ("ipsweep", "icmp", "eco_i", "SF", 18, 0),
    ]
    for idx in range(n_per_class):
        for lbl, proto, svc, flag, sb, db in specs:
            vals = [idx, proto, svc, flag, sb + idx, db] + [0] * 35 + [lbl, 21 - (idx % 5)]
            rows.append(vals)
    return rows


def _make_unsw_fixture(n_per_class=6):
    rows = []
    specs = [
        ("Normal", 0, "tcp", "http", "FIN", 10, 8, 500, 1200),
        ("Exploits", 1, "tcp", "ssh", "CON", 12, 10, 800, 900),
        ("Generic", 1, "udp", "dns", "INT", 2, 0, 114, 0),
    ]
    row_id = 1
    for idx in range(n_per_class):
        for cat, lbl, proto, svc, state, sp, dp, sb, db in specs:
            rows.append({
                "id": row_id,
                "dur": 0.05 + idx * 0.01,
                "proto": proto,
                "service": svc,
                "state": state,
                "spkts": sp + idx,
                "dpkts": dp,
                "sbytes": sb + idx * 10,
                "dbytes": db,
                "attack_cat": cat,
                "label": lbl,
            })
            row_id += 1
    return pd.DataFrame(rows)


class P2ModelAndPipelineTests(TestCase):
    def setUp(self):
        self.created_files = []
        self.admin = User.objects.create_user(username=f"adm_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.admin.profile.role = "administrator"
        self.admin.profile.save()

        self.std_user = User.objects.create_user(username=f"std_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.std_user.profile.role = "standard_user"
        self.std_user.profile.save()

        self.admin_client = APIClient()
        self.admin_client.force_authenticate(user=self.admin)

        self.std_client = APIClient()
        self.std_client.force_authenticate(user=self.std_user)

    def tearDown(self):
        for path in self.created_files:
            if path and os.path.isfile(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    def _create_dataset_from_df(self, df, name, schema_type="generic", header=True):
        csv_bytes = df.to_csv(index=False, header=header).encode("utf-8")
        upload = SimpleUploadedFile(name, csv_bytes, content_type="text/csv")
        ds = Dataset.objects.create(
            name=name,
            file=upload,
            file_size_bytes=len(csv_bytes),
            rows=len(df),
            columns=len(df.columns),
            schema_type=schema_type,
            status="ready",
            uploaded_by=self.admin,
        )
        self.created_files.append(ds.file.path)
        return ds

    def test_mlp_training_multiclass_probabilities_and_sha256(self):
        df = _make_cicids_fixture(n_per_class=8)
        ds = self._create_dataset_from_df(df, f"cicids_{uuid.uuid4().hex[:6]}.csv", schema_type="cicids2017")
        metrics = train_threat_model(ds, model_name="mlp", hyperparams={"max_iter": 100})
        self.created_files.append(metrics["artifact_path"])

        self.assertEqual(metrics["dataset_schema_version"], "cicids2017-v1")
        self.assertEqual(metrics["artifact_sha256"], compute_file_sha256(metrics["artifact_path"]))
        self.assertEqual(metrics["target_classes"], ["BENIGN", "BruteForce", "DDoS", "PortScan"])
        self.assertIn("balanced_accuracy", metrics["training_metadata"])
        self.assertIn("macro_f1", metrics["training_metadata"])

        preds, confs = predict_with_artifact(
            metrics["artifact_path"],
            df.iloc[:4],
            return_confidence=True,
            expected_sha256=metrics["artifact_sha256"],
        )
        self.assertEqual(len(preds), 4)
        self.assertEqual(len(confs), 4)
        self.assertTrue(all(0.0 <= c <= 1.0 for c in confs))

        # SHA-256 mismatch must raise ValueError (never silently substitute)
        with self.assertRaisesMessage(ValueError, "SHA-256 integrity mismatch"):
            predict_with_artifact(metrics["artifact_path"], df.iloc[:2], expected_sha256="0" * 64)

    def test_mlp_honest_convergence_warning_when_max_iter_exhausted(self):
        df = _make_cicids_fixture(n_per_class=8)
        ds = self._create_dataset_from_df(df, f"cicids_conv_{uuid.uuid4().hex[:6]}.csv", schema_type="cicids2017")
        metrics = train_threat_model(
            ds,
            model_name="mlp",
            hyperparams={"max_iter": 1, "early_stopping": False},
        )
        self.created_files.append(metrics["artifact_path"])
        self.assertFalse(metrics["training_metadata"]["converged"])
        self.assertTrue(len(metrics["training_metadata"]["warnings"]) >= 1)

    def test_calibrated_svm_predict_proba_and_small_cv_handling(self):
        # Small class count (3 per train split) clamps cv safely
        with self.assertRaisesMessage(ValueError, "at least 2 training samples"):
            build_model_instance("svm", min_class_count=1)

        df = _make_cicids_fixture(n_per_class=6)
        ds = self._create_dataset_from_df(df, f"cicids_svm_{uuid.uuid4().hex[:6]}.csv", schema_type="cicids2017")
        metrics = train_threat_model(ds, model_name="svm")
        self.created_files.append(metrics["artifact_path"])

        preds, confs = predict_with_artifact(
            metrics["artifact_path"],
            df.iloc[:4],
            return_confidence=True,
            expected_sha256=metrics["artifact_sha256"],
        )
        self.assertEqual(len(preds), 4)
        self.assertIsNotNone(confs)
        self.assertTrue(all(0.0 <= c <= 1.0 for c in confs))

    def test_nsl_kdd_and_unsw_adapter_training_and_leakage_prevention(self):
        # NSL-KDD headerless training
        nsl_rows = _make_nsl_kdd_fixture(n_per_class=8)
        nsl_df = pd.DataFrame(nsl_rows)
        nsl_ds = self._create_dataset_from_df(
            nsl_df, f"kdd_{uuid.uuid4().hex[:6]}.csv", schema_type="nsl_kdd", header=False
        )
        nsl_metrics = train_threat_model(nsl_ds, model_name="mlp", hyperparams={"max_iter": 50})
        self.created_files.append(nsl_metrics["artifact_path"])
        self.assertEqual(nsl_metrics["dataset_schema_version"], "nsl-kdd-41-v1")
        self.assertEqual(len(nsl_metrics["features_used"]), 41)
        self.assertNotIn("difficulty_level", nsl_metrics["features_used"])
        self.assertEqual(nsl_metrics["target_classes"], ["DoS", "Normal", "Probe"])

        # UNSW-NB15 multiclass training (must exclude id and label)
        unsw_df = _make_unsw_fixture(n_per_class=8)
        unsw_ds = self._create_dataset_from_df(
            unsw_df, f"unsw_{uuid.uuid4().hex[:6]}.csv", schema_type="unsw_nb15"
        )
        unsw_metrics = train_threat_model(
            unsw_ds, model_name="svm", target_mode="attack_cat"
        )
        self.created_files.append(unsw_metrics["artifact_path"])
        self.assertEqual(unsw_metrics["target_mode"], "attack_cat")
        self.assertNotIn("id", unsw_metrics["features_used"])
        self.assertNotIn("label", unsw_metrics["features_used"])
        self.assertEqual(unsw_metrics["target_classes"], ["Exploits", "Generic", "Normal"])

    def test_comparative_evaluation_suite_across_all_3_schemas(self):
        cicids_res = run_comparative_evaluation(
            df_train=_make_cicids_fixture(n_per_class=8),
            dataset_type="cicids2017",
        )
        self.assertEqual(set(cicids_res["models"].keys()), {"decision_tree", "random_forest", "svm", "mlp"})
        self.assertTrue(cicids_res["models"]["svm"]["supports_predict_proba"])
        self.assertTrue(cicids_res["models"]["mlp"]["supports_predict_proba"])

        nsl_train = pd.DataFrame(_make_nsl_kdd_fixture(n_per_class=8))
        nsl_test = pd.DataFrame(_make_nsl_kdd_fixture(n_per_class=4))
        nsl_res = run_comparative_evaluation(
            df_train=nsl_train,
            df_test=nsl_test,
            dataset_type="nsl_kdd",
        )
        self.assertEqual(nsl_res["split_strategy"], "official_explicit_train_test")
        self.assertEqual(set(nsl_res["models"].keys()), {"decision_tree", "random_forest", "svm", "mlp"})

        unsw_res = run_comparative_evaluation(
            df_train=_make_unsw_fixture(n_per_class=8),
            dataset_type="unsw_nb15",
            target_mode="attack_cat",
        )
        self.assertEqual(set(unsw_res["models"].keys()), {"decision_tree", "random_forest", "svm", "mlp"})

    @override_settings(ML_INFERENCE_ENABLED=True)
    def test_admin_permissions_and_honest_shap_unsupported_state_for_mlp_and_svm(self):
        df = _make_cicids_fixture(n_per_class=8)
        ds = self._create_dataset_from_df(df, f"perm_{uuid.uuid4().hex[:6]}.csv", schema_type="cicids2017")

        # Standard User cannot train
        deny_resp = self.std_client.post("/api/v1/models/train/", {"dataset_id": ds.id, "model_name": "mlp"}, format="json")
        self.assertEqual(deny_resp.status_code, 403)

        # Admin can train MLP and Calibrated SVM
        for algo in ("mlp", "svm"):
            train_resp = self.admin_client.post("/api/v1/models/train/", {"dataset_id": ds.id, "model_name": algo}, format="json")
            self.assertEqual(train_resp.status_code, 201)
            tm = TrainedModel.objects.get(pk=train_resp.json()["id"])
            self.created_files.append(tm.artifact_path)

            rec = DetectionRecord.objects.create(
                dataset=ds,
                trained_model=tm,
                model_name=algo,
                prediction="DDoS",
                confidence=0.9,
                features_json=df.iloc[0].drop("Label").to_dict(),
                artifact_fingerprint=tm.artifact_sha256,
            )
            shap_resp = self.admin_client.get(f"/api/v1/explainability/detections/{rec.id}/")
            self.assertEqual(shap_resp.status_code, 422)
            self.assertEqual(shap_resp.json()["status"], "unsupported")
            self.assertFalse(shap_resp.json()["explanation_available"])

    def test_pinned_random_forest_v2_remains_intact(self):
        service = InferenceService.get_instance()
        service.ensure_loaded()
        self.assertEqual(compute_file_sha256(str(service.artifact_path)), PINNED_MODEL_SHA256)
