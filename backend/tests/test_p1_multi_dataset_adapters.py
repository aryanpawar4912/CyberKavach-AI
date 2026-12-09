"""
Focused P1 Multi-Dataset Adapter Tests (CICIDS2017, NSL-KDD, UNSW-NB15).
"""

import io
import uuid

import pandas as pd
from django.contrib.auth import get_user_model
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from datasets.adapters import validate_and_adapt_dataset
from datasets.adapters_registry import (
    CICIDS2017Adapter,
    NSLKDDAdapter,
    NSL_KDD_41_FEATURES,
    NSL_KDD_CATEGORICAL_FEATURES,
    UNSWNB15Adapter,
    get_adapter,
    identify_dataset_adapter,
)
from datasets.models import Dataset
from machine_learning.evaluation.feature_contract import BENCHMARK_8_FEATURES
from machine_learning.inference_service import InferenceService

User = get_user_model()


def _make_nsl_kdd_row(protocol="tcp", service="http", flag="SF", label="normal", difficulty=21):
    vals = [0, protocol, service, flag, 181, 5450] + [0] * 35 + [label]
    if difficulty is not None:
        vals.append(difficulty)
    return vals


class CICIDS2017AdapterTests(TestCase):
    def test_benchmark_8_extraction_and_label_mapping(self):
        df = pd.DataFrame([
            {
                "Destination Port": 443,
                "Flow Duration": 1200.0,
                "Total Fwd Packets": 5,
                "Total Backward Packets": 4,
                "Total Length of Fwd Packets": 320.0,
                "Flow IAT Mean": 150.0,
                "Init Win Bytes Fwd": 8192,
                "SYN Flag Count": 1,
                "Label": "BENIGN",
                "Extra Unused Col": 99,
            },
            {
                "Destination Port": 21,
                "Flow Duration": 500.0,
                "Total Fwd Packets": 10,
                "Total Backward Packets": 8,
                "Total Length of Fwd Packets": 200.0,
                "Flow IAT Mean": 25.0,
                "Init Win Bytes Fwd": 29200,
                "SYN Flag Count": 1,
                "Label": "FTP-Patator",
                "Extra Unused Col": 100,
            },
            {
                "Destination Port": 80,
                "Flow Duration": 9000.0,
                "Total Fwd Packets": 50,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": 2000.0,
                "Flow IAT Mean": 180.0,
                "Init Win Bytes Fwd": 256,
                "SYN Flag Count": 1,
                "Label": "DDoS",
                "Extra Unused Col": 101,
            },
            {
                "Destination Port": 22,
                "Flow Duration": 100.0,
                "Total Fwd Packets": 2,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": 0.0,
                "Flow IAT Mean": 100.0,
                "Init Win Bytes Fwd": 1024,
                "SYN Flag Count": 1,
                "Label": "PortScan",
                "Extra Unused Col": 102,
            },
        ])
        adapter = CICIDS2017Adapter()
        matched, conf, _ = adapter.can_handle(df)
        self.assertTrue(matched)
        self.assertGreaterEqual(conf, 0.75)

        res = adapter.extract(df, mode="benchmark_8")
        self.assertEqual(res.dataset_id, "cicids2017")
        self.assertEqual(res.feature_columns, BENCHMARK_8_FEATURES)
        self.assertEqual(list(res.normalized_labels), ["BENIGN", "BruteForce", "DDoS", "PortScan"])
        self.assertIn("Extra Unused Col", res.excluded_columns)
        self.assertTrue(res.provenance["benchmark_8_compatible"])
        self.assertEqual(res.provenance["provenance_status"], "provisional")

        # Verify compatibility with pinned Random Forest v2 InferenceService
        service = InferenceService.get_instance()
        first_row = {col: res.features.iloc[0][col].item() for col in BENCHMARK_8_FEATURES}
        pred = service.predict(first_row)
        self.assertIn(pred.predicted_class, ("BENIGN", "BruteForce", "DDoS", "PortScan"))

    def test_full_benchmark_mode_preserves_extra_features(self):
        df = pd.DataFrame([
            {
                "Destination Port": 80,
                "Flow Duration": 1000.0,
                "Total Fwd Packets": 3,
                "Total Backward Packets": 2,
                "Total Length of Fwd Packets": 120.0,
                "Flow IAT Mean": 250.0,
                "Init Win Bytes Fwd": 8192,
                "SYN Flag Count": 1,
                "Flow Bytes/s": 120000.0,
                "Label": "BENIGN",
            }
        ])
        res = CICIDS2017Adapter().extract(df, mode="full_benchmark")
        self.assertIn("Flow Bytes/s", res.feature_columns)
        self.assertFalse(res.provenance["benchmark_8_compatible"])


class NSLKDDAdapterTests(TestCase):
    def test_headerless_kdd_train_with_difficulty_column(self):
        rows = [
            _make_nsl_kdd_row("tcp", "http", "SF", "normal", difficulty=21),
            _make_nsl_kdd_row("tcp", "private", "S0", "neptune", difficulty=19),
            _make_nsl_kdd_row("icmp", "eco_i", "SF", "ipsweep", difficulty=18),
            _make_nsl_kdd_row("tcp", "ftp", "SF", "guess_passwd", difficulty=15),
            _make_nsl_kdd_row("tcp", "telnet", "SF", "buffer_overflow", difficulty=10),
        ]
        raw_csv = "\n".join(",".join(str(x) for x in r) for r in rows)
        df = pd.read_csv(io.StringIO(raw_csv))  # Simulates default pd.read_csv treating row 0 as header

        adapter = NSLKDDAdapter()
        detected_id, conf, _ = identify_dataset_adapter(df)
        self.assertEqual(detected_id, "nsl_kdd")
        self.assertGreaterEqual(conf, 0.9)

        res = adapter.extract(df)
        self.assertEqual(res.row_counts["output_rows"], 5)  # Row 0 preserved!
        self.assertEqual(len(res.feature_columns), 41)
        self.assertEqual(res.feature_columns, NSL_KDD_41_FEATURES)
        self.assertNotIn("difficulty_level", res.feature_columns)
        self.assertIn("difficulty_level", res.excluded_columns)
        self.assertEqual(res.categorical_columns, NSL_KDD_CATEGORICAL_FEATURES)
        self.assertEqual(list(res.normalized_labels), ["Normal", "DoS", "Probe", "R2L", "U2R"])
        self.assertFalse(res.provenance["benchmark_8_compatible"])

    def test_headerless_kdd_test_42_columns(self):
        rows = [
            _make_nsl_kdd_row("udp", "domain_u", "SF", "normal", difficulty=None),
            _make_nsl_kdd_row("tcp", "http", "REJ", "mscan", difficulty=None),
        ]
        raw_csv = "\n".join(",".join(str(x) for x in r) for r in rows)
        df = pd.read_csv(io.StringIO(raw_csv))
        res = NSLKDDAdapter().extract(df)
        self.assertEqual(res.row_counts["output_rows"], 2)
        self.assertEqual(len(res.feature_columns), 41)
        self.assertEqual(list(res.normalized_labels), ["Normal", "Probe"])


class UNSWNB15AdapterTests(TestCase):
    def _sample_unsw_df(self):
        return pd.DataFrame([
            {"id": 1, "dur": 0.12, "proto": "tcp", "service": "http", "state": "FIN", "spkts": 10, "dpkts": 8, "sbytes": 500, "dbytes": 1200, "attack_cat": "Normal", "label": 0},
            {"id": 2, "dur": 0.05, "proto": "udp", "service": "-", "state": "INT", "spkts": 2, "dpkts": 0, "sbytes": 100, "dbytes": 0, "attack_cat": " fuzzers ", "label": 1},
            {"id": 3, "dur": 0.80, "proto": "tcp", "service": "ssh", "state": "CON", "spkts": 12, "dpkts": 10, "sbytes": 800, "dbytes": 900, "attack_cat": "Backdoors", "label": 1},
            {"id": 4, "dur": 0.01, "proto": "tcp", "service": "-", "state": "REQ", "spkts": 4, "dpkts": 2, "sbytes": 240, "dbytes": 120, "attack_cat": "Exploits", "label": 1},
            {"id": 5, "dur": 0.02, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "Reconnaissance", "label": 1},
            {"id": 6, "dur": 0.03, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "Analysis", "label": 1},
            {"id": 7, "dur": 0.04, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "DoS", "label": 1},
            {"id": 8, "dur": 0.05, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "Generic", "label": 1},
            {"id": 9, "dur": 0.06, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "Shellcode", "label": 1},
            {"id": 10, "dur": 0.07, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 3, "dpkts": 2, "sbytes": 180, "dbytes": 90, "attack_cat": "Worms", "label": 1},
        ])

    def test_multiclass_leakage_prevention_and_10_class_normalization(self):
        df = self._sample_unsw_df()
        detected_id, _, _ = identify_dataset_adapter(df)
        self.assertEqual(detected_id, "unsw_nb15")

        res = UNSWNB15Adapter().extract(df, target_mode="attack_cat")
        self.assertEqual(res.target_column, "attack_cat")
        self.assertNotIn("id", res.feature_columns)
        self.assertNotIn("label", res.feature_columns)
        self.assertIn("id", res.excluded_columns)
        self.assertIn("label", res.excluded_columns)
        self.assertEqual(res.categorical_columns, ["proto", "service", "state"])
        self.assertEqual(
            list(res.normalized_labels),
            ["Normal", "Fuzzers", "Backdoor", "Exploits", "Reconnaissance", "Analysis", "DoS", "Generic", "Shellcode", "Worms"],
        )

    def test_binary_target_leakage_prevention(self):
        df = self._sample_unsw_df()
        res = UNSWNB15Adapter().extract(df, target_mode="label")
        self.assertEqual(res.target_column, "label")
        self.assertNotIn("attack_cat", res.feature_columns)
        self.assertNotIn("id", res.feature_columns)
        self.assertIn("attack_cat", res.excluded_columns)
        self.assertEqual(list(res.normalized_labels), ["Normal"] + ["Attack"] * 9)


class InvalidAndUploadIntegrationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username=f"std_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.user.profile.role = "standard_user"
        self.user.profile.save()
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.uploaded_files = []

    def tearDown(self):
        for fname in self.uploaded_files:
            if fname:
                default_storage.delete(fname)

    def test_invalid_empty_and_strict_schema_rejection(self):
        with self.assertRaises(ValueError):
            get_adapter("unknown_schema")
        with self.assertRaises(ValueError):
            CICIDS2017Adapter().extract(pd.DataFrame())
        with self.assertRaises(ValueError):
            validate_and_adapt_dataset(pd.DataFrame({"foo": [1, 2], "bar": [3, 4]}), strict_schema=True)

    @override_settings(ML_INFERENCE_ENABLED=True)
    def test_nsl_kdd_upload_and_benchmark_rf_incompatibility_guard(self):
        rows = [
            _make_nsl_kdd_row("tcp", "http", "SF", "normal", difficulty=21),
            _make_nsl_kdd_row("tcp", "private", "S0", "neptune", difficulty=19),
        ]
        content = "\n".join(",".join(str(x) for x in r) for r in rows).encode("utf-8")
        upload = SimpleUploadedFile("KDDTrain_sample.txt", content, content_type="text/plain")
        resp = self.client.post("/api/v1/datasets/upload/", {"file": upload, "dataset_type": "nsl_kdd"}, format="multipart")
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.uploaded_files.append(Dataset.objects.get(pk=data["id"]).file.name)
        self.assertEqual(data["schema_type"], "nsl_kdd")
        self.assertEqual(data["rows"], 2)
        self.assertEqual(data["validation_result"]["dataset_id"], "nsl_kdd")

        # Standard user requesting pinned 8-feature RF on NSL-KDD must be rejected cleanly (400)
        pred = self.client.post("/api/v1/detection/predict/", {"dataset_id": data["id"], "model_name": "random_forest"}, format="json")
        self.assertEqual(pred.status_code, 400)
        self.assertIn("incompatible", pred.json()["error"].lower())
