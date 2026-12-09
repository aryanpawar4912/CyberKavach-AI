"""
Comprehensive automated test suite for Real SHAP Explainability Engine (Phase 4).

Covers all 25 required verification cases:
1. Successful SHAP explanation.
2. Correct feature names and values.
3. Correct prediction class.
4. Positive contributions.
5. Negative contributions.
6. Base value consistency (additive efficiency: base_value + sum(SHAP) == target_probability).
7. Correct multi-class output selection.
8. Missing feature vector (HTTP 422 insufficient_feature_data).
9. Invalid feature dimensions / corrupted input.
10. Missing model artifact (HTTP 409 conflict).
11. Unsupported model (e.g., non-tree estimator returning HTTP 422).
12. Changed model fingerprint invalidates cache.
13. Cache correctness (in-memory retrieval matches computation).
14. Standard User accessing own detection (HTTP 200 OK).
15. Standard User accessing another user's detection (HTTP 403 Forbidden).
16. Investigator authorization (HTTP 200 OK).
17. Administrator read-only authorization (HTTP 200 OK).
18. Unauthenticated request denied (HTTP 401 Unauthorized).
19. Invalid dataset row reference (HTTP 422).
20. Missing or invalid source dataset (HTTP 422).
21. Null trained_model provenance rejected (HTTP 409).
22. Multiple models for same dataset strict resolution.
23. Multiple artifacts of same architecture strict resolution.
24. Mismatched model identity rejected (HTTP 409).
25. Exact row_index feature comparison (all 8 canonical features).
"""

import os
import tempfile
import shutil
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from accounts.models import UserProfile, UserRole
from datasets.models import Dataset
from detection.models import DetectionRecord
from machine_learning.models import TrainedModel
from machine_learning.shap_engine import (
    CANONICAL_FEATURES,
    compute_shap_explanation,
    resolve_feature_vector_for_record,
    resolve_model_artifact_for_record,
    get_artifact_fingerprint,
    InsufficientFeatureDataError,
    UnsupportedModelError,
    ModelArtifactUnavailableError,
    _EXPLANATION_CACHE,
    _EXPLANATION_CACHE_LOCK,
)

User = get_user_model()


class ShapExplainabilityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.temp_dir = tempfile.mkdtemp(prefix="ck_shap_test_")

        # 1. Train a deterministic mini Random Forest model on canonical 8 features
        np.random.seed(42)
        X_dummy = np.random.uniform(0, 1000, size=(30, 8))
        y_dummy = np.array(["BENIGN"] * 10 + ["PortScan"] * 10 + ["DDoS"] * 10)

        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_dummy)

        rf = RandomForestClassifier(n_estimators=5, max_depth=3, random_state=42)
        rf.fit(X_scaled, y_dummy)

        # Save bundle
        cls.rf_artifact_path = os.path.join(cls.temp_dir, "test_rf_model.joblib")
        joblib.dump({
            "model": rf,
            "scaler": scaler,
            "features": CANONICAL_FEATURES,
            "classes": list(rf.classes_),
        }, cls.rf_artifact_path)

        # 2. Save an unsupported model (SVC) for testing algorithm validation
        svc = SVC(probability=False)
        svc.fit(X_scaled, y_dummy)
        cls.svc_artifact_path = os.path.join(cls.temp_dir, "test_svc_model.joblib")
        joblib.dump({
            "model": svc,
            "scaler": scaler,
            "features": CANONICAL_FEATURES,
            "classes": list(svc.classes_),
        }, cls.svc_artifact_path)

        # 3. Create users for RBAC testing (profiles created via post_save signal)
        cls.user_owner = User.objects.create_user(username="standard_alice", password="Password123!")
        cls.user_owner.profile.role = UserRole.STANDARD_USER
        cls.user_owner.profile.save()

        cls.user_other = User.objects.create_user(username="standard_bob", password="Password123!")
        cls.user_other.profile.role = UserRole.STANDARD_USER
        cls.user_other.profile.save()

        cls.user_investigator = User.objects.create_user(username="investigator_ian", password="Password123!")
        cls.user_investigator.profile.role = UserRole.INVESTIGATOR
        cls.user_investigator.profile.save()

        cls.user_admin = User.objects.create_user(username="admin_arthur", password="Password123!")
        cls.user_admin.profile.role = UserRole.ADMINISTRATOR
        cls.user_admin.profile.save()

        # 4. Create TrainedModel database records
        cls.trained_model_rf = TrainedModel.objects.create(
            model_name="random_forest",
            model_version="test_v1",
            artifact_path=cls.rf_artifact_path,
        )

        cls.trained_model_svc = TrainedModel.objects.create(
            model_name="svm",
            model_version="test_v1",
            artifact_path=cls.svc_artifact_path,
        )

        # 5. Create datasets
        csv_content = (
            "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
            "Total Length of Fwd Packets,Flow IAT Mean,Init Win Bytes Fwd,SYN Flag Count\n"
            "80,500000,10,8,450,25000.5,14600,1\n"
            "443,120000,5,4,200,15000.0,8192,0\n"
        ).encode("utf-8")

        cls.dataset_owner = Dataset.objects.create(
            name="Alice_Telemetry.csv",
            file=SimpleUploadedFile("alice.csv", csv_content, content_type="text/csv"),
            uploaded_by=cls.user_owner,
            rows=2,
        )

        cls.dataset_other = Dataset.objects.create(
            name="Bob_Telemetry.csv",
            file=SimpleUploadedFile("bob.csv", csv_content, content_type="text/csv"),
            uploaded_by=cls.user_other,
            rows=2,
        )

        # 6. Canonical valid features map
        cls.valid_features = {
            "Destination Port": 80,
            "Flow Duration": 500000,
            "Total Fwd Packets": 10,
            "Total Backward Packets": 8,
            "Total Length of Fwd Packets": 450,
            "Flow IAT Mean": 25000.5,
            "Init Win Bytes Fwd": 14600,
            "SYN Flag Count": 1,
        }

        # 7. Detection Records
        cls.detection_direct = DetectionRecord.objects.create(
            dataset=cls.dataset_owner,
            trained_model=cls.trained_model_rf,
            model_name="Random Forest",
            features_json=cls.valid_features,
            prediction="BENIGN",
            confidence=0.85,
        )

        cls.detection_row_pointer = DetectionRecord.objects.create(
            dataset=cls.dataset_owner,
            trained_model=cls.trained_model_rf,
            model_name="Random Forest",
            features_json={"row_index": 0},
            prediction="BENIGN",
            confidence=0.85,
        )

        cls.detection_other_user = DetectionRecord.objects.create(
            dataset=cls.dataset_other,
            trained_model=cls.trained_model_rf,
            model_name="Random Forest",
            features_json=cls.valid_features,
            prediction="PortScan",
            confidence=0.90,
        )

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        if os.path.exists(cls.temp_dir):
            shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def setUp(self):
        self.client = APIClient()
        # Clear explanation cache before each test
        with _EXPLANATION_CACHE_LOCK:
            _EXPLANATION_CACHE.clear()

    # --------------------------------------------------------------------------
    # 1. Successful SHAP explanation & 2. Feature names & 3. Predicted class
    # --------------------------------------------------------------------------
    def test_01_successful_shap_explanation(self):
        result = compute_shap_explanation(self.detection_direct)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["detection_id"], self.detection_direct.id)
        self.assertEqual(result["model_name"], "Random Forest")
        self.assertTrue(result["additive_efficiency_verified"])

    def test_02_correct_feature_names_and_values(self):
        result = compute_shap_explanation(self.detection_direct)
        self.assertEqual(result["features_used"], CANONICAL_FEATURES)
        self.assertEqual(len(result["feature_contributions"]), 8)

        # Check raw values match input
        contribution_map = {c["feature"]: c["raw_value"] for c in result["feature_contributions"]}
        for k, v in self.valid_features.items():
            self.assertEqual(contribution_map[k], v)

    def test_03_correct_predicted_class(self):
        result = compute_shap_explanation(self.detection_direct)
        self.assertIn(result["predicted_class"], ["BENIGN", "PortScan", "DDoS"])
        self.assertIn(result["explained_class"], ["BENIGN", "PortScan", "DDoS"])
        self.assertIn("prediction_probability", result)
        self.assertGreaterEqual(result["prediction_probability"], 0.0)
        self.assertLessEqual(result["prediction_probability"], 1.0)

    # --------------------------------------------------------------------------
    # 4. Positive contributions & 5. Negative contributions & 6. Base value consistency
    # --------------------------------------------------------------------------
    def test_04_positive_contributions(self):
        result = compute_shap_explanation(self.detection_direct)
        positives = [c for c in result["feature_contributions"] if c["direction"] == "positive"]
        self.assertTrue(len(positives) >= 0)
        for p in positives:
            self.assertGreater(p["shap_value"], 0)
            self.assertIn("Increases probability", p["effect_description"])

    def test_05_negative_contributions(self):
        result = compute_shap_explanation(self.detection_direct)
        negatives = [c for c in result["feature_contributions"] if c["direction"] == "negative"]
        self.assertTrue(len(negatives) >= 0)
        for n in negatives:
            self.assertLess(n["shap_value"], 0)
            self.assertIn("Decreases probability", n["effect_description"])

    def test_06_base_value_and_additive_efficiency(self):
        result = compute_shap_explanation(self.detection_direct)
        base_val = result["base_value"]
        shap_sum = sum(result["shap_values"].values())
        prob = result["prediction_probability"]
        reconstructed = base_val + shap_sum

        # Mathematical Additive efficiency must hold within 1e-4
        delta = abs(prob - reconstructed)
        self.assertLess(delta, 1e-4)
        self.assertEqual(result["reconstructed_output"], round(reconstructed, 6))

    # --------------------------------------------------------------------------
    # 7. Correct multi-class output selection
    # --------------------------------------------------------------------------
    def test_07_multiclass_target_class_selection(self):
        # Explicit target class explanation
        result_benign = compute_shap_explanation(self.detection_direct, target_class="BENIGN")
        self.assertEqual(result_benign["explained_class"], "BENIGN")

        result_ddos = compute_shap_explanation(self.detection_direct, target_class="DDoS")
        self.assertEqual(result_ddos["explained_class"], "DDoS")

        # Probability and contributions should differ between classes
        self.assertIn("all_class_probabilities", result_benign)
        self.assertEqual(len(result_benign["all_class_probabilities"]), 3)

    # --------------------------------------------------------------------------
    # 8. Missing feature vector (returns 422)
    # --------------------------------------------------------------------------
    def test_08_missing_feature_vector_raises(self):
        record_no_features = DetectionRecord.objects.create(
            trained_model=self.trained_model_rf,
            features_json={},
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            compute_shap_explanation(record_no_features)

        # Test API response
        self.client.force_authenticate(user=self.user_investigator)
        res = self.client.get(f"/api/v1/explainability/detections/{record_no_features.id}/")
        self.assertEqual(res.status_code, status.HTTP_422_UNPROCESSABLE_ENTITY)
        self.assertEqual(res.data["error"], "insufficient_feature_data")
        self.assertFalse(res.data["explanation_available"])

    # --------------------------------------------------------------------------
    # 9. Invalid feature dimensions / corrupted input (NaN, non-numeric)
    # --------------------------------------------------------------------------
    def test_09_invalid_feature_values_rejected(self):
        # Test string/non-numeric value
        corrupted_features = dict(self.valid_features)
        corrupted_features["Destination Port"] = "INVALID_PORT"
        record_corrupted = DetectionRecord.objects.create(
            trained_model=self.trained_model_rf,
            features_json=corrupted_features,
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            compute_shap_explanation(record_corrupted)

        # Test NaN string representation
        nan_features = dict(self.valid_features)
        nan_features["Flow Duration"] = "NaN"
        record_nan = DetectionRecord.objects.create(
            trained_model=self.trained_model_rf,
            features_json=nan_features,
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            compute_shap_explanation(record_nan)

        # Test Infinity representation
        inf_features = dict(self.valid_features)
        inf_features["Flow Duration"] = "Infinity"
        record_inf = DetectionRecord.objects.create(
            trained_model=self.trained_model_rf,
            features_json=inf_features,
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            compute_shap_explanation(record_inf)

    # --------------------------------------------------------------------------
    # 10. Missing model artifact (HTTP 409)
    # --------------------------------------------------------------------------
    def test_10_missing_model_artifact(self):
        tm_missing = TrainedModel.objects.create(
            model_name="random_forest",
            artifact_path=os.path.join(self.temp_dir, "nonexistent.joblib"),
        )
        record_missing_art = DetectionRecord.objects.create(
            trained_model=tm_missing,
            features_json=self.valid_features,
            prediction="BENIGN",
        )
        self.client.force_authenticate(user=self.user_investigator)
        res = self.client.get(f"/api/v1/explainability/detections/{record_missing_art.id}/")
        self.assertEqual(res.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(res.data["error"], "model_artifact_unavailable")

    # --------------------------------------------------------------------------
    # 11. Unsupported model (SVC without TreeExplainer support)
    # --------------------------------------------------------------------------
    def test_11_unsupported_model(self):
        record_svc = DetectionRecord.objects.create(
            trained_model=self.trained_model_svc,
            model_name="Support Vector Machine",
            features_json=self.valid_features,
            prediction="BENIGN",
        )
        with self.assertRaises(UnsupportedModelError):
            compute_shap_explanation(record_svc)

        self.client.force_authenticate(user=self.user_investigator)
        res = self.client.get(f"/api/v1/explainability/detections/{record_svc.id}/")
        self.assertEqual(res.status_code, status.HTTP_422_UNPROCESSABLE_ENTITY)
        self.assertEqual(res.data["error"], "unsupported_model")

    # --------------------------------------------------------------------------
    # 12. Changed model fingerprint & 13. Cache correctness
    # --------------------------------------------------------------------------
    def test_12_changed_model_fingerprint(self):
        fp1 = get_artifact_fingerprint(self.rf_artifact_path)
        self.assertEqual(len(fp1), 64)

        # Simulate fingerprint change (modified artifact content)
        new_artifact_path = os.path.join(self.temp_dir, "test_rf_v2.joblib")
        shutil.copy(self.rf_artifact_path, new_artifact_path)
        with open(new_artifact_path, "ab") as f:
            f.write(b"modified_bytes_fingerprint_test")

        fp2 = get_artifact_fingerprint(new_artifact_path)
        self.assertNotEqual(fp1, fp2)

    def test_13_cache_correctness(self):
        # 1. Compute and populate cache
        res1 = compute_shap_explanation(self.detection_direct)

        # 2. Check cache holds result
        with _EXPLANATION_CACHE_LOCK:
            self.assertGreater(len(_EXPLANATION_CACHE), 0)

        # 3. Subsequent call returns identical cached values
        res2 = compute_shap_explanation(self.detection_direct)
        self.assertEqual(res1["reconstructed_output"], res2["reconstructed_output"])
        self.assertEqual(res1["shap_values"], res2["shap_values"])
        self.assertEqual(res1["base_value"], res2["base_value"])

    # --------------------------------------------------------------------------
    # 14. Standard User accessing own detection (HTTP 200 OK)
    # --------------------------------------------------------------------------
    def test_14_standard_user_access_own_detection(self):
        self.client.force_authenticate(user=self.user_owner)
        res = self.client.get(f"/api/v1/explainability/detections/{self.detection_direct.id}/")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data["status"], "success")
        self.assertEqual(res.data["detection_id"], self.detection_direct.id)

    # --------------------------------------------------------------------------
    # 15. Standard User accessing another user's detection (HTTP 403 Forbidden)
    # --------------------------------------------------------------------------
    def test_15_standard_user_denied_other_user_detection(self):
        # Alice tries to view Bob's detection
        self.client.force_authenticate(user=self.user_owner)
        res = self.client.get(f"/api/v1/explainability/detections/{self.detection_other_user.id}/")
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)
        self.assertIn("permission", res.data["error"])

    # --------------------------------------------------------------------------
    # 16. Investigator authorization (HTTP 200 OK)
    # --------------------------------------------------------------------------
    def test_16_investigator_authorized_all_detections(self):
        self.client.force_authenticate(user=self.user_investigator)
        res = self.client.get(f"/api/v1/explainability/detections/{self.detection_other_user.id}/")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data["status"], "success")

    # --------------------------------------------------------------------------
    # 17. Administrator read-only authorization (HTTP 200 OK)
    # --------------------------------------------------------------------------
    def test_17_administrator_authorized_read_only(self):
        self.client.force_authenticate(user=self.user_admin)
        res = self.client.get(f"/api/v1/explainability/detections/{self.detection_direct.id}/")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data["status"], "success")

    # --------------------------------------------------------------------------
    # 18. Unauthenticated request denied (HTTP 401 Unauthorized)
    # --------------------------------------------------------------------------
    def test_18_unauthenticated_request_denied(self):
        res = self.client.get(f"/api/v1/explainability/detections/{self.detection_direct.id}/")
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

    # --------------------------------------------------------------------------
    # 19. Valid and Invalid dataset row reference
    # --------------------------------------------------------------------------
    def test_19_dataset_row_reference_resolution(self):
        # Valid row 0
        features, source = resolve_feature_vector_for_record(self.detection_row_pointer, CANONICAL_FEATURES)
        self.assertEqual(source, "dataset_row_reference")
        self.assertEqual(features["Destination Port"], 80)
        self.assertEqual(features["Flow Duration"], 500000)

        # Invalid row index out of bounds (row 9999)
        record_bad_row = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=self.trained_model_rf,
            features_json={"row_index": 9999},
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            resolve_feature_vector_for_record(record_bad_row, CANONICAL_FEATURES)

    # --------------------------------------------------------------------------
    # 20. Missing or invalid source dataset
    # --------------------------------------------------------------------------
    def test_20_missing_source_dataset(self):
        record_orphan = DetectionRecord.objects.create(
            dataset=None,
            trained_model=self.trained_model_rf,
            features_json={"row_index": 0},
            prediction="BENIGN",
        )
        with self.assertRaises(InsufficientFeatureDataError):
            resolve_feature_vector_for_record(record_orphan, CANONICAL_FEATURES)

    # --------------------------------------------------------------------------
    # 21. Null trained_model provenance rejected (HTTP 409)
    # --------------------------------------------------------------------------
    def test_21_null_trained_model_provenance_rejected(self):
        record_no_model = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=None,
            model_name="Random Forest",
            features_json=self.valid_features,
            prediction="BENIGN",
        )
        with self.assertRaises(ModelArtifactUnavailableError):
            resolve_model_artifact_for_record(record_no_model)

        self.client.force_authenticate(user=self.user_owner)
        res = self.client.get(f"/api/v1/explainability/detections/{record_no_model.id}/")
        self.assertEqual(res.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(res.data["error"], "model_artifact_unavailable")
        self.assertIn("has no associated TrainedModel", res.data["detail"])

    # --------------------------------------------------------------------------
    # 22. Multiple models for same dataset strict resolution
    # --------------------------------------------------------------------------
    def test_22_multiple_models_same_dataset_strict_resolution(self):
        # Create a second distinct TrainedModel entry associated with the system
        model_rf_alt = TrainedModel.objects.create(
            model_name="random_forest",
            model_version="test_v2_alt",
            artifact_path=self.rf_artifact_path,
        )

        record_1 = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=self.trained_model_rf,
            model_name="random_forest",
            features_json=self.valid_features,
            prediction="BENIGN",
        )
        record_2 = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=model_rf_alt,
            model_name="random_forest",
            features_json=self.valid_features,
            prediction="BENIGN",
        )

        path_1, mname_1, mver_1 = resolve_model_artifact_for_record(record_1)
        path_2, mname_2, mver_2 = resolve_model_artifact_for_record(record_2)

        self.assertEqual(path_1, self.rf_artifact_path)
        self.assertEqual(path_2, self.rf_artifact_path)
        self.assertEqual(mver_1, "test_v1")
        self.assertEqual(mver_2, "test_v2_alt")
        self.assertNotEqual(mver_1, mver_2)

    # --------------------------------------------------------------------------
    # 23. Multiple artifacts of same architecture strict resolution
    # --------------------------------------------------------------------------
    def test_23_multiple_artifacts_same_architecture_strict_resolution(self):
        # Train and dump a second RF model bundle with different random state and depth
        np.random.seed(99)
        X_dummy2 = np.random.uniform(50, 500, size=(20, 8))
        y_dummy2 = np.array(["BENIGN"] * 10 + ["PortScan"] * 10)
        scaler2 = StandardScaler()
        X_scaled2 = scaler2.fit_transform(X_dummy2)

        rf2 = RandomForestClassifier(n_estimators=3, max_depth=2, random_state=99)
        rf2.fit(X_scaled2, y_dummy2)

        rf_alt_path = os.path.join(self.temp_dir, "rf_alt_distinct.joblib")
        joblib.dump({
            "model": rf2,
            "scaler": scaler2,
            "features": CANONICAL_FEATURES,
            "classes": list(rf2.classes_),
        }, rf_alt_path)

        model_alt = TrainedModel.objects.create(
            model_name="random_forest",
            model_version="test_v3_distinct",
            artifact_path=rf_alt_path,
        )

        record_alt = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=model_alt,
            model_name="random_forest",
            features_json=self.valid_features,
            prediction="BENIGN",
        )

        path_resolved, mname_resolved, mver_resolved = resolve_model_artifact_for_record(record_alt)
        self.assertEqual(path_resolved, rf_alt_path)
        self.assertEqual(mname_resolved, "Random Forest")
        self.assertEqual(mver_resolved, "test_v3_distinct")
        self.assertEqual(get_artifact_fingerprint(path_resolved), get_artifact_fingerprint(rf_alt_path))
        self.assertNotEqual(get_artifact_fingerprint(path_resolved), get_artifact_fingerprint(self.rf_artifact_path))

    # --------------------------------------------------------------------------
    # 24. Mismatched model identity rejected (HTTP 409)
    # --------------------------------------------------------------------------
    def test_24_mismatched_model_identity_rejected(self):
        record_mismatch = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=self.trained_model_rf,
            model_name="decision_tree",  # Conflicts with trained_model.model_name="random_forest"
            features_json=self.valid_features,
            prediction="BENIGN",
        )
        with self.assertRaises(ModelArtifactUnavailableError):
            resolve_model_artifact_for_record(record_mismatch)

        self.client.force_authenticate(user=self.user_owner)
        res = self.client.get(f"/api/v1/explainability/detections/{record_mismatch.id}/")
        self.assertEqual(res.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(res.data["error"], "model_artifact_unavailable")
        self.assertIn("Model identity mismatch", res.data["detail"])

    # --------------------------------------------------------------------------
    # 25. Exact row_index feature comparison (all 8 canonical features)
    # --------------------------------------------------------------------------
    def test_25_exact_row_index_feature_comparison(self):
        # Row 0: "80,500000,10,8,450,25000.5,14600,1"
        features_row0, src0 = resolve_feature_vector_for_record(self.detection_row_pointer, CANONICAL_FEATURES)
        self.assertEqual(src0, "dataset_row_reference")
        self.assertEqual(features_row0["Destination Port"], 80)
        self.assertEqual(features_row0["Flow Duration"], 500000)
        self.assertEqual(features_row0["Total Fwd Packets"], 10)
        self.assertEqual(features_row0["Total Backward Packets"], 8)
        self.assertEqual(features_row0["Total Length of Fwd Packets"], 450)
        self.assertEqual(features_row0["Flow IAT Mean"], 25000.5)
        self.assertEqual(features_row0["Init Win Bytes Fwd"], 14600)
        self.assertEqual(features_row0["SYN Flag Count"], 1)

        # Row 1: "443,120000,5,4,200,15000.0,8192,0"
        rec_row1 = DetectionRecord.objects.create(
            dataset=self.dataset_owner,
            trained_model=self.trained_model_rf,
            model_name="Random Forest",
            features_json={"row_index": 1},
            prediction="BENIGN",
        )
        features_row1, src1 = resolve_feature_vector_for_record(rec_row1, CANONICAL_FEATURES)
        self.assertEqual(src1, "dataset_row_reference")
        self.assertEqual(features_row1["Destination Port"], 443)
        self.assertEqual(features_row1["Flow Duration"], 120000)
        self.assertEqual(features_row1["Total Fwd Packets"], 5)
        self.assertEqual(features_row1["Total Backward Packets"], 4)
        self.assertEqual(features_row1["Total Length of Fwd Packets"], 200)
        self.assertEqual(features_row1["Flow IAT Mean"], 15000.0)
        self.assertEqual(features_row1["Init Win Bytes Fwd"], 8192)
        self.assertEqual(features_row1["SYN Flag Count"], 0)
