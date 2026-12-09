"""
Deterministic P3 Tests: Experimental Unknown-Attack Anomaly Detection
(Isolation Forest & One-Class SVM, Benign-Only Training, 1%/5% Calibration,
Held-Out Attack-Family Evaluation, Provenance/SHA-256, and RBAC).
"""

import os
import uuid

import numpy as np
import pandas as pd
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.test import APIClient

from datasets.models import Dataset
from machine_learning.anomaly_pipeline import (
    AnomalyArtifactIntegrityError,
    AnomalyPipelineError,
    EXPERIMENTAL_STATUS_LABEL,
    calibrate_benign_thresholds,
    compute_anomaly_sha256,
    load_anomaly_artifact,
    predict_anomaly_with_artifact,
    train_and_evaluate_anomaly_model,
)
from machine_learning.models import ExperimentalAnomalyModel

User = get_user_model()


def _make_cicids_anomaly_df(n_benign=100, n_ddos=15, n_bot=15):
    rng = np.random.RandomState(42)
    rows = []
    for _ in range(n_benign):
        rows.append({
            "Destination Port": 443,
            "Flow Duration": float(1000.0 + rng.normal(0, 50)),
            "Total Fwd Packets": int(max(1, 5 + rng.randint(-1, 2))),
            "Total Backward Packets": int(max(1, 4 + rng.randint(-1, 2))),
            "Total Length of Fwd Packets": float(300.0 + rng.normal(0, 15)),
            "Flow IAT Mean": float(150.0 + rng.normal(0, 10)),
            "Init Win Bytes Fwd": 8192,
            "SYN Flag Count": 1,
            "Label": "BENIGN",
        })
    for _ in range(n_ddos):
        rows.append({
            "Destination Port": 80,
            "Flow Duration": float(900000.0 + rng.normal(0, 1000)),
            "Total Fwd Packets": 500,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 25000.0,
            "Flow IAT Mean": 1800.0,
            "Init Win Bytes Fwd": 256,
            "SYN Flag Count": 10,
            "Label": "DDoS",
        })
    for _ in range(n_bot):
        rows.append({
            "Destination Port": 8080,
            "Flow Duration": float(450000.0 + rng.normal(0, 500)),
            "Total Fwd Packets": 120,
            "Total Backward Packets": 90,
            "Total Length of Fwd Packets": 12000.0,
            "Flow IAT Mean": 3500.0,
            "Init Win Bytes Fwd": 4096,
            "SYN Flag Count": 4,
            "Label": "Bot",
        })
    return pd.DataFrame(rows)


def _make_nsl_kdd_anomaly_df(n_normal=100, n_dos=15):
    rows = []
    for idx in range(n_normal):
        rows.append([idx % 5, "tcp", "http", "SF", 200 + (idx % 20), 5000 + (idx % 50)] + [0] * 35 + ["normal", 21])
    for idx in range(n_dos):
        rows.append([500 + idx, "tcp", "private", "S0", 0, 0] + [1] * 35 + ["neptune", 19])
    return pd.DataFrame(rows)


def _make_unsw_anomaly_df(n_normal=100, n_exploits=15):
    rows = []
    rid = 1
    for idx in range(n_normal):
        rows.append({
            "id": rid,
            "dur": 0.05 + (idx % 10) * 0.002,
            "proto": "tcp",
            "service": "http",
            "state": "FIN",
            "spkts": 10 + (idx % 3),
            "dpkts": 8,
            "sbytes": 500 + (idx % 25),
            "dbytes": 1200,
            "attack_cat": "Normal",
            "label": 0,
        })
        rid += 1
    for idx in range(n_exploits):
        rows.append({
            "id": rid,
            "dur": 5.5 + idx * 0.1,
            "proto": "udp",
            "service": "dns",
            "state": "INT",
            "spkts": 250,
            "dpkts": 0,
            "sbytes": 40000,
            "dbytes": 0,
            "attack_cat": "Exploits",
            "label": 1,
        })
        rid += 1
    return pd.DataFrame(rows)


class P3AnomalyPipelineTests(TestCase):
    def setUp(self):
        self.created_files = []

    def tearDown(self):
        for p in self.created_files:
            if p and os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_benign_only_fit_and_thresholds_unaffected_by_attack_rows(self):
        df_full = _make_cicids_anomaly_df(n_benign=110, n_ddos=15, n_bot=15)
        df_benign_only = df_full[df_full["Label"] == "BENIGN"].reset_index(drop=True)

        for algo in ("isolation_forest", "one_class_svm"):
            res_full = train_and_evaluate_anomaly_model(
                df=df_full,
                dataset_type="cicids2017",
                algorithm=algo,
                random_state=42,
                persist_artifact=False,
            )
            res_only = train_and_evaluate_anomaly_model(
                df=df_benign_only,
                dataset_type="cicids2017",
                algorithm=algo,
                random_state=42,
                persist_artifact=False,
            )
            # Thresholds and benign counts must be identical whether attack rows exist or not
            self.assertEqual(res_full["provenance"]["train_benign_count"], res_only["provenance"]["train_benign_count"])
            self.assertEqual(res_full["provenance"]["val_benign_count"], res_only["provenance"]["val_benign_count"])
            self.assertAlmostEqual(
                res_full["thresholds"]["1pct"]["threshold"],
                res_only["thresholds"]["1pct"]["threshold"],
                places=8,
            )
            self.assertAlmostEqual(
                res_full["thresholds"]["5pct"]["threshold"],
                res_only["thresholds"]["5pct"]["threshold"],
                places=8,
            )
            # Held-out attack families evaluated separately
            eval_5 = res_full["evaluation_results"]["5pct"]
            self.assertIn("DDoS", eval_5["attack_families"])
            self.assertIn("Bot", eval_5["attack_families"])
            self.assertGreater(eval_5["attack_families"]["DDoS"]["attack_detection_rate"], 0.8)
            self.assertEqual(len(eval_5["attack_families"]["DDoS"]["confusion_matrix"]), 2)

    def test_calibration_conservative_tied_scores_and_small_val_rejection(self):
        # Small validation set must be rejected
        with self.assertRaises(AnomalyPipelineError):
            calibrate_benign_thresholds(np.array([0.1, 0.2, 0.3]), min_calibration_samples=20)

        # Tied scores: 25 identical scores -> strict '>' guarantees measured_val_fpr == 0.0 <= target
        tied = np.full(25, 0.5)
        cal = calibrate_benign_thresholds(tied, min_calibration_samples=20)
        self.assertEqual(cal["1pct"]["measured_val_fpr"], 0.0)
        self.assertEqual(cal["5pct"]["measured_val_fpr"], 0.0)
        self.assertLessEqual(cal["1pct"]["measured_val_fpr"], 0.01)
        self.assertLessEqual(cal["5pct"]["measured_val_fpr"], 0.05)
        # n=25 resolves 5% (1/25=0.04 <= 0.05) but cannot resolve 1% (requires n>=100)
        self.assertTrue(cal["5pct"]["calibration_supported"])
        self.assertFalse(cal["1pct"]["calibration_supported"])
        self.assertEqual(cal["1pct"]["min_samples_required"], 100)

        # n=100 distinct scores: 1% and 5% both supported, nonzero FP at 5%, exact equality treated normal
        distinct_100 = np.arange(1.0, 101.0)
        cal_100 = calibrate_benign_thresholds(distinct_100, min_calibration_samples=20)
        self.assertTrue(cal_100["1pct"]["calibration_supported"])
        self.assertTrue(cal_100["5pct"]["calibration_supported"])
        self.assertAlmostEqual(cal_100["1pct"]["fpr_resolution"], 0.01)
        self.assertLessEqual(cal_100["1pct"]["measured_val_fpr"], 0.01)
        self.assertGreater(cal_100["5pct"]["measured_val_fpr"], 0.0)
        self.assertLessEqual(cal_100["5pct"]["measured_val_fpr"], 0.05)

        # Exact threshold equality must NOT trigger anomalous (strict >)
        thr_5 = cal_100["5pct"]["threshold"]
        self.assertFalse(thr_5 > thr_5)

        # Clopper-Pearson 95% one-sided upper bound for k=0, n=100 is ~0.0295 (2.95%)
        self.assertTrue(cal_100["1pct"]["statistical_confidence_estimated"])
        self.assertAlmostEqual(cal_100["1pct"]["one_sided_95_upper_bound_iid"], 0.029513, places=4)
        cal_corr = calibrate_benign_thresholds(distinct_100, min_calibration_samples=20, assume_independent=False)
        self.assertFalse(cal_corr["1pct"]["statistical_confidence_estimated"])
        self.assertIsNone(cal_corr["1pct"]["one_sided_95_upper_bound_iid"])

    def test_nsl_kdd_and_unsw_schema_isolation_and_leakage_exclusion(self):
        nsl_df = _make_nsl_kdd_anomaly_df()
        nsl_res = train_and_evaluate_anomaly_model(
            df=nsl_df,
            dataset_type="nsl_kdd",
            algorithm="isolation_forest",
            persist_artifact=False,
        )
        self.assertEqual(nsl_res["dataset_id"], "nsl_kdd")
        self.assertEqual(len(nsl_res["features_used"]), 41)
        self.assertNotIn("difficulty_level", nsl_res["features_used"])
        self.assertIn("DoS", nsl_res["evaluation_results"]["5pct"]["attack_families"])

        unsw_df = _make_unsw_anomaly_df()
        unsw_res = train_and_evaluate_anomaly_model(
            df=unsw_df,
            dataset_type="unsw_nb15",
            algorithm="one_class_svm",
            target_mode="attack_cat",
            persist_artifact=False,
        )
        self.assertEqual(unsw_res["dataset_id"], "unsw_nb15")
        self.assertNotIn("id", unsw_res["features_used"])
        self.assertNotIn("label", unsw_res["features_used"])
        self.assertIn("Exploits", unsw_res["evaluation_results"]["5pct"]["attack_families"])

    def test_artifact_save_load_sha256_and_tamper_rejection(self):
        df = _make_cicids_anomaly_df(n_benign=110, n_ddos=10, n_bot=10)
        res = train_and_evaluate_anomaly_model(
            df=df,
            dataset_type="cicids2017",
            algorithm="isolation_forest",
            persist_artifact=True,
        )
        self.created_files.append(res["artifact_path"])
        self.assertEqual(res["artifact_sha256"], compute_anomaly_sha256(res["artifact_path"]))

        bundle = load_anomaly_artifact(res["artifact_path"], expected_sha256=res["artifact_sha256"])
        self.assertEqual(bundle["experimental_status"], EXPERIMENTAL_STATUS_LABEL)

        pred = predict_anomaly_with_artifact(
            res["artifact_path"],
            df.iloc[:10],
            expected_sha256=res["artifact_sha256"],
            threshold_level="5pct",
        )
        self.assertEqual(pred["total_rows"], 10)
        self.assertEqual(pred["experimental_status"], EXPERIMENTAL_STATUS_LABEL)

        # SHA-256 mismatch rejected
        with self.assertRaises(AnomalyArtifactIntegrityError):
            load_anomaly_artifact(res["artifact_path"], expected_sha256="f" * 64)

        # Missing artifact rejected
        with self.assertRaises(AnomalyArtifactIntegrityError):
            load_anomaly_artifact(res["artifact_path"] + ".missing", expected_sha256=res["artifact_sha256"])


class P3AnomalyAPIPermissionTests(TestCase):
    def setUp(self):
        self.created_files = []
        self.admin = User.objects.create_user(username=f"adm_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.admin.profile.role = "administrator"
        self.admin.profile.save()

        self.inv = User.objects.create_user(username=f"inv_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.inv.profile.role = "investigator"
        self.inv.profile.save()

        self.std = User.objects.create_user(username=f"std_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.std.profile.role = "standard_user"
        self.std.profile.save()

        self.admin_client = APIClient()
        self.admin_client.force_authenticate(user=self.admin)
        self.inv_client = APIClient()
        self.inv_client.force_authenticate(user=self.inv)
        self.std_client = APIClient()
        self.std_client.force_authenticate(user=self.std)

        df = _make_cicids_anomaly_df(n_benign=110, n_ddos=12, n_bot=12)
        csv_bytes = df.to_csv(index=False).encode("utf-8")
        upload = SimpleUploadedFile(f"anom_{uuid.uuid4().hex[:6]}.csv", csv_bytes, content_type="text/csv")
        self.dataset = Dataset.objects.create(
            name=upload.name,
            file=upload,
            file_size_bytes=len(csv_bytes),
            rows=len(df),
            columns=len(df.columns),
            schema_type="cicids2017",
            status="ready",
            uploaded_by=self.admin,
        )
        self.created_files.append(self.dataset.file.path)

    def tearDown(self):
        for p in self.created_files:
            if p and os.path.isfile(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def test_anomaly_api_rbac_and_lifecycle(self):
        # Standard User and Investigator cannot train
        self.assertEqual(
            self.std_client.post("/api/v1/anomaly-detection/train/", {"dataset_id": self.dataset.id, "algorithm": "isolation_forest"}, format="json").status_code,
            403,
        )
        self.assertEqual(
            self.inv_client.post("/api/v1/anomaly-detection/train/", {"dataset_id": self.dataset.id, "algorithm": "isolation_forest"}, format="json").status_code,
            403,
        )
        # Standard User cannot list
        self.assertEqual(self.std_client.get("/api/v1/anomaly-detection/models/").status_code, 403)

        # Admin trains Isolation Forest
        train_resp = self.admin_client.post(
            "/api/v1/anomaly-detection/train/",
            {"dataset_id": self.dataset.id, "algorithm": "isolation_forest"},
            format="json",
        )
        self.assertEqual(train_resp.status_code, 201)
        data = train_resp.json()
        model_obj = ExperimentalAnomalyModel.objects.get(pk=data["id"])
        self.created_files.append(model_obj.artifact_path)
        self.assertTrue(data["is_experimental"])
        self.assertTrue(data["artifact_verified"])
        self.assertNotIn("artifact_path", data)

        # Investigator can list and run scoring
        list_resp = self.inv_client.get("/api/v1/anomaly-detection/models/")
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(list_resp.json()["experimental_status"], EXPERIMENTAL_STATUS_LABEL)

        pred_resp = self.inv_client.post(
            "/api/v1/anomaly-detection/predict/",
            {"model_id": model_obj.id, "dataset_id": self.dataset.id, "threshold_level": "5pct"},
            format="json",
        )
        self.assertEqual(pred_resp.status_code, 200)
        self.assertGreater(pred_resp.json()["anomalous_count"], 0)
