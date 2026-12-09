"""
Final held-out test evaluation module for CyberKavach AI (Phase 5.2.5).

Evaluates the new Random Forest benchmark artifact (random_forest_v2_validated)
exclusively on the held-out TEST partition.
- Computes observation-weighted and unique-group-weighted metrics.
- Generates 4x4 confusion matrices.
- Performs security-focused error analysis (detection rates, evasion to BENIGN, cross-attack confusion).
- Analyzes prediction confidence distributions (overall, correct, incorrect, class-specific).
- Compares test performance against validation baseline.
- Generates all evaluation artifacts in phase5_evaluation_workspace/final_test_evaluation/.
"""

import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from .feature_contract import BENCHMARK_8_FEATURES

EXPECTED_CLASSES: List[str] = ["BENIGN", "BruteForce", "DDoS", "PortScan"]
EXPECTED_NEW_SHA256 = "bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7"


def compute_file_sha256(path: str) -> str:
    """Compute streaming SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_test_partition(workspace_dir: str) -> Tuple[List[str], np.ndarray, np.ndarray, np.ndarray]:
    """
    Load feature vector groups assigned to the TEST partition.
    Returns: (fingerprints, X_test, y_test, counts_test)
    """
    manifest_path = os.path.join(workspace_dir, "group_split_manifest.csv")
    groups_path = os.path.join(workspace_dir, "feature_vector_groups.csv")

    test_fps = set()
    with open(manifest_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)
        for row in reader:
            if row[1] == "test":
                test_fps.add(row[0])

    fps_list: List[str] = []
    X_list: List[List[float]] = []
    y_list: List[str] = []
    counts_list: List[int] = []

    with open(groups_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        fp_idx = header.index("fingerprint")
        count_idx = header.index("total_count")
        lbl_idx = header.index("primary_label")
        feat_indices = [header.index(feat) for feat in BENCHMARK_8_FEATURES]

        for row in reader:
            fp = row[fp_idx]
            if fp not in test_fps:
                continue

            cnt = int(row[count_idx])
            lbl = row[lbl_idx]
            x_vec = [float(row[idx]) for idx in feat_indices]

            fps_list.append(fp)
            X_list.append(x_vec)
            y_list.append(lbl)
            counts_list.append(cnt)

    X_test = np.array(X_list, dtype=np.float64)
    y_test = np.array(y_list)
    counts_test = np.array(counts_list, dtype=np.int64)

    return fps_list, X_test, y_test, counts_test


def compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    weights: Optional[np.ndarray],
    classes: Sequence[str] = EXPECTED_CLASSES,
) -> Dict[str, Any]:
    """Compute accuracy, balanced accuracy, macro/weighted F1, and per-class metrics."""
    acc = float(accuracy_score(y_true, y_pred, sample_weight=weights))
    bal_acc = float(balanced_accuracy_score(y_true, y_pred, sample_weight=weights))
    macro_p = float(precision_score(y_true, y_pred, average="macro", sample_weight=weights, zero_division=0))
    macro_r = float(recall_score(y_true, y_pred, average="macro", sample_weight=weights, zero_division=0))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", sample_weight=weights, zero_division=0))
    weighted_p = float(precision_score(y_true, y_pred, average="weighted", sample_weight=weights, zero_division=0))
    weighted_r = float(recall_score(y_true, y_pred, average="weighted", sample_weight=weights, zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", sample_weight=weights, zero_division=0))

    cm = confusion_matrix(y_true, y_pred, labels=classes, sample_weight=weights)

    per_class = {}
    for i, c in enumerate(classes):
        tp = float(cm[i, i])
        fn = float(np.sum(cm[i, :]) - tp)
        fp = float(np.sum(cm[:, i]) - tp)
        tn = float(np.sum(cm) - (tp + fn + fp))
        support = float(np.sum(cm[i, :]))

        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f = (2.0 * p * r / (p + r)) if (p + r) > 0 else 0.0

        per_class[c] = {
            "precision": float(p),
            "recall": float(r),
            "f1_score": float(f),
            "support": support,
            "false_positives": fp,
            "false_negatives": fn,
            "true_positives": tp,
            "true_negatives": tn,
        }

    return {
        "accuracy": acc,
        "balanced_accuracy": bal_acc,
        "macro_precision": macro_p,
        "macro_recall": macro_r,
        "macro_f1": macro_f1,
        "weighted_precision": weighted_p,
        "weighted_recall": weighted_r,
        "weighted_f1": weighted_f1,
        "confusion_matrix": cm.tolist(),
        "per_class": per_class,
    }


def compute_confidence_stats(confidences: np.ndarray) -> Dict[str, float]:
    """Compute summary statistics for confidence scores."""
    if len(confidences) == 0:
        return {"mean": 0.0, "median": 0.0, "p25": 0.0, "p75": 0.0, "std": 0.0}
    return {
        "mean": float(np.mean(confidences)),
        "median": float(np.median(confidences)),
        "p25": float(np.percentile(confidences, 25)),
        "p75": float(np.percentile(confidences, 75)),
        "std": float(np.std(confidences, ddof=1)) if len(confidences) > 1 else 0.0,
    }


def execute_final_test_evaluation(
    model_artifact_path: str = r"phase5_evaluation_workspace\models\random_forest_v2_validated_bb006b727697.joblib",
    workspace_dir: str = r"phase5_evaluation_workspace",
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Perform the final held-out test evaluation on the new Random Forest benchmark."""
    if output_dir is None:
        output_dir = os.path.join(workspace_dir, "final_test_evaluation")
    os.makedirs(output_dir, exist_ok=True)

    print("=== Phase 5.2.5: Final Held-Out Test Evaluation of Random Forest v2 ===")
    print(f"Model Artifact: {model_artifact_path}")
    print(f"Workspace: {workspace_dir}")
    print(f"Output Directory: {output_dir}")

    # 1. Verify model artifact SHA-256
    actual_sha = compute_file_sha256(model_artifact_path)
    if actual_sha != EXPECTED_NEW_SHA256:
        raise ValueError(f"Model SHA-256 mismatch. Expected {EXPECTED_NEW_SHA256}, got {actual_sha}")
    print(f"Verified Model SHA-256: {actual_sha} (MATCH)")

    # 2. Load model bundle
    bundle = joblib.load(model_artifact_path)
    model = bundle["model"]
    scaler = bundle["scaler"]
    features = bundle["features"]
    classes = bundle["classes"]

    assert features == BENCHMARK_8_FEATURES, f"Feature order mismatch: {features}"
    assert classes == EXPECTED_CLASSES, f"Class order mismatch: {classes}"
    assert list(model.classes_) == EXPECTED_CLASSES, f"Estimator class mismatch: {list(model.classes_)}"

    # 3. Load TEST partition
    print("Loading held-out TEST partition...")
    fps_test, X_test, y_test, counts_test = load_test_partition(workspace_dir)
    n_groups = len(fps_test)
    n_rows = int(sum(counts_test))
    print(f"Test Partition Loaded: {n_groups:,} unique groups, {n_rows:,} total observations")

    assert n_groups == 291376, f"Expected 291,376 test groups, got {n_groups}"
    assert n_rows == 392630, f"Expected 392,630 test rows, got {n_rows}"

    # 4. Scale features using the model's fitted scaler
    print("Scaling test features with training-fitted StandardScaler...")
    X_test_scaled = scaler.transform(X_test)

    # 5. Predict probabilities and classes
    print("Executing batch inference across test partition...")
    probs = model.predict_proba(X_test_scaled)
    pred_indices = np.argmax(probs, axis=1)
    y_pred = np.array([classes[idx] for idx in pred_indices])
    max_confs = np.max(probs, axis=1)

    # 6. Compute Observation-Weighted Metrics
    print("Computing observation-weighted metrics...")
    obs_metrics = compute_classification_metrics(y_test, y_pred, weights=counts_test, classes=classes)

    # 7. Compute Unique-Group-Weighted Metrics
    print("Computing unique-group-weighted metrics...")
    group_metrics = compute_classification_metrics(y_test, y_pred, weights=None, classes=classes)

    # 8. Confidence Analysis
    is_correct = (y_test == y_pred)
    conf_overall = compute_confidence_stats(max_confs)
    conf_correct = compute_confidence_stats(max_confs[is_correct])
    conf_incorrect = compute_confidence_stats(max_confs[~is_correct])

    class_conf_stats = {}
    for c in classes:
        mask = (y_test == c)
        class_conf_stats[c] = compute_confidence_stats(max_confs[mask])

    pred_dist = dict(Counter(y_pred))

    # 9. Security-Focused Error Analysis
    print("Performing security-focused error analysis...")
    cm_obs = np.array(obs_metrics["confusion_matrix"])

    # Threat class indices: 1=BruteForce, 2=DDoS, 3=PortScan
    threat_classes = ["BruteForce", "DDoS", "PortScan"]
    security_analysis = {}

    for c in threat_classes:
        idx = classes.index(c)
        support = float(np.sum(cm_obs[idx, :]))
        tp = float(cm_obs[idx, idx])
        missed_total = support - tp
        as_benign = float(cm_obs[idx, 0])  # col 0 is BENIGN
        as_other_attack = missed_total - as_benign

        security_analysis[c] = {
            "actual_support": support,
            "correctly_detected": tp,
            "missed_attacks": missed_total,
            "classified_as_benign": as_benign,
            "misclassified_as_other_attack": as_other_attack,
            "recall": tp / support if support > 0 else 0.0,
            "precision": obs_metrics["per_class"][c]["precision"],
        }

    # Benign Analysis
    benign_support = float(np.sum(cm_obs[0, :]))
    benign_tp = float(cm_obs[0, 0])
    benign_fp = benign_support - benign_tp
    benign_fpr = benign_fp / benign_support if benign_support > 0 else 0.0

    security_analysis["BENIGN"] = {
        "actual_support": benign_support,
        "correctly_detected": benign_tp,
        "false_positives": benign_fp,
        "false_positive_rate": benign_fpr,
        "precision": obs_metrics["per_class"]["BENIGN"]["precision"],
        "recall": obs_metrics["per_class"]["BENIGN"]["recall"],
        "fp_breakdown": {
            "benign_as_BruteForce": float(cm_obs[0, 1]),
            "benign_as_DDoS": float(cm_obs[0, 2]),
            "benign_as_PortScan": float(cm_obs[0, 3]),
        },
    }

    # 10. Validation vs. Test Comparison
    val_json_path = os.path.join(workspace_dir, "models", "validation_metrics.json")
    val_vs_test = {}
    if os.path.isfile(val_json_path):
        with open(val_json_path, "r", encoding="utf-8") as f:
            val_data = json.load(f)
        val_obs = val_data["observation_weighted"]

        val_vs_test = {
            "accuracy": {
                "validation": val_obs["accuracy"],
                "test": obs_metrics["accuracy"],
                "diff": obs_metrics["accuracy"] - val_obs["accuracy"],
            },
            "balanced_accuracy": {
                "validation": val_obs["balanced_accuracy"],
                "test": obs_metrics["balanced_accuracy"],
                "diff": obs_metrics["balanced_accuracy"] - val_obs["balanced_accuracy"],
            },
            "macro_f1": {
                "validation": val_obs["macro_f1"],
                "test": obs_metrics["macro_f1"],
                "diff": obs_metrics["macro_f1"] - val_obs["macro_f1"],
            },
            "weighted_f1": {
                "validation": val_obs["weighted_f1"],
                "test": obs_metrics["weighted_f1"],
                "diff": obs_metrics["weighted_f1"] - val_obs["weighted_f1"],
            },
            "per_class": {},
        }
        for c in classes:
            v_m = val_obs["per_class"][c]
            t_m = obs_metrics["per_class"][c]
            val_vs_test["per_class"][c] = {
                "precision_diff": t_m["precision"] - v_m["precision"],
                "recall_diff": t_m["recall"] - v_m["recall"],
                "f1_diff": t_m["f1_score"] - v_m["f1_score"],
            }

    # 11. Write Output Artifacts
    # 1. test_metrics.json
    metrics_path = os.path.join(output_dir, "test_metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump({
            "partition": "test",
            "model_artifact": os.path.basename(model_artifact_path),
            "model_sha256": actual_sha,
            "total_unique_groups": n_groups,
            "total_observations": n_rows,
            "observation_weighted": obs_metrics,
            "unique_group_weighted": group_metrics,
            "confidence_overall": conf_overall,
            "confidence_correct": conf_correct,
            "confidence_incorrect": conf_incorrect,
            "predicted_class_distribution": pred_dist,
        }, f, indent=2)

    # 2. test_confusion_matrix.csv
    cm_path = os.path.join(output_dir, "test_confusion_matrix.csv")
    with open(cm_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["evaluation_weighting", "true_label"] + [f"pred_{c}" for c in classes])
        for w_type, m_obj in [("observation_weighted", obs_metrics), ("unique_group_weighted", group_metrics)]:
            for i, true_cls in enumerate(classes):
                writer.writerow([w_type, true_cls] + m_obj["confusion_matrix"][i])

    # 3. test_per_class_metrics.csv
    per_class_path = os.path.join(output_dir, "test_per_class_metrics.csv")
    with open(per_class_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "evaluation_weighting", "target_class", "precision", "recall",
            "f1_score", "support", "false_positives", "false_negatives", "true_positives", "true_negatives"
        ])
        for w_type, m_obj in [("observation_weighted", obs_metrics), ("unique_group_weighted", group_metrics)]:
            for c in classes:
                m = m_obj["per_class"][c]
                writer.writerow([
                    w_type, c, f"{m['precision']:.6f}", f"{m['recall']:.6f}", f"{m['f1_score']:.6f}",
                    int(m["support"]), int(m["false_positives"]), int(m["false_negatives"]),
                    int(m["true_positives"]), int(m["true_negatives"])
                ])

    # 4. test_confidence_summary.json
    conf_path = os.path.join(output_dir, "test_confidence_summary.json")
    with open(conf_path, "w", encoding="utf-8") as f:
        json.dump({
            "overall": conf_overall,
            "correct_predictions": conf_correct,
            "incorrect_predictions": conf_incorrect,
            "per_class": class_conf_stats,
        }, f, indent=2)

    # 5. test_prediction_distribution.json
    pred_dist_path = os.path.join(output_dir, "test_prediction_distribution.json")
    with open(pred_dist_path, "w", encoding="utf-8") as f:
        json.dump({
            "predicted_class_counts_groups": pred_dist,
            "ground_truth_class_counts_groups": dict(Counter(y_test)),
            "ground_truth_class_counts_rows": {c: int(obs_metrics["per_class"][c]["support"]) for c in classes},
        }, f, indent=2)

    # 6. test_error_analysis.csv
    error_path = os.path.join(output_dir, "test_error_analysis.csv")
    with open(error_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "category", "actual_support", "correctly_detected", "missed_or_false_alarms",
            "classified_as_benign", "misclassified_as_other_attack", "recall", "precision"
        ])
        for c in threat_classes:
            s = security_analysis[c]
            writer.writerow([
                c, int(s["actual_support"]), int(s["correctly_detected"]), int(s["missed_attacks"]),
                int(s["classified_as_benign"]), int(s["misclassified_as_other_attack"]),
                f"{s['recall']:.6f}", f"{s['precision']:.6f}"
            ])
        b = security_analysis["BENIGN"]
        writer.writerow([
            "BENIGN", int(b["actual_support"]), int(b["correctly_detected"]), int(b["false_positives"]),
            "N/A", "N/A", f"{b['recall']:.6f}", f"{b['precision']:.6f}"
        ])

    # 7. validation_vs_test_comparison.json
    comp_path = os.path.join(output_dir, "validation_vs_test_comparison.json")
    with open(comp_path, "w", encoding="utf-8") as f:
        json.dump(val_vs_test, f, indent=2)

    print(f"\nAll 7 test evaluation deliverables saved in {output_dir}")
    return {
        "observation_metrics": obs_metrics,
        "group_metrics": group_metrics,
        "security_analysis": security_analysis,
        "confidence_overall": conf_overall,
        "validation_vs_test": val_vs_test,
    }


if __name__ == "__main__":
    execute_final_test_evaluation()
