"""
Existing Random Forest diagnostic evaluation module for CyberKavach AI (Phase 5.2.3).

Executes an offline diagnostic evaluation of `random_forest_1.joblib` across
the train, validation, and test partitions generated in Phase 5.2.2.

Computes:
1. Observation-weighted metrics (weighted by occurrence count).
2. Unique-group-weighted metrics (equal weight per unique 8-feature vector).
3. Labelled 4x4 confusion matrices.
4. Per-class Precision, Recall, F1, Support, FP, and FN.
5. Max prediction confidence distribution (overall, correct, and incorrect).

All results are classified as DIAGNOSTIC ONLY – NOT AN INDEPENDENT GENERALIZATION ESTIMATE.
"""

import csv
import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

TARGET_CLASSES: List[str] = ["BENIGN", "BruteForce", "DDoS", "PortScan"]
EXPECTED_ARTIFACT_SHA256 = "7ef6b8edd1f7c293c0020e497c620c320adcdbcdf670748e896cce60e4bf1459"


def compute_file_sha256(path: str) -> str:
    """Compute streaming SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_canonical_artifact(artifact_path: str) -> Dict[str, Any]:
    """
    Load and verify the canonical Random Forest benchmark artifact.
    Validates structure, feature order, scaler, classes, and SHA-256 checksum.
    """
    if not os.path.isfile(artifact_path):
        raise FileNotFoundError(f"Artifact not found at {artifact_path}")

    actual_sha = compute_file_sha256(artifact_path)
    if actual_sha != EXPECTED_ARTIFACT_SHA256:
        raise ValueError(
            f"Artifact SHA-256 mismatch. Expected {EXPECTED_ARTIFACT_SHA256}, got {actual_sha}"
        )

    bundle = joblib.load(artifact_path)
    if not isinstance(bundle, dict):
        raise TypeError("Artifact must be a dictionary bundle.")

    required_keys = {"model", "scaler", "features", "classes"}
    missing_keys = required_keys - set(bundle.keys())
    if missing_keys:
        raise KeyError(f"Artifact bundle is missing required keys: {missing_keys}")

    model = bundle["model"]
    scaler = bundle["scaler"]
    features = bundle["features"]
    classes = bundle["classes"]

    # Verify classes match target taxonomy
    if sorted(classes) != sorted(TARGET_CLASSES):
        raise ValueError(f"Artifact classes {classes} do not match target taxonomy {TARGET_CLASSES}")

    if list(model.classes_) != classes:
        raise ValueError(
            f"Model classes {list(model.classes_)} do not match bundle classes {classes}"
        )

    # Verify 8-feature contract
    if len(features) != 8:
        raise ValueError(f"Artifact specifies {len(features)} features; expected 8.")

    if scaler.n_features_in_ != 8:
        raise ValueError(f"Scaler expects {scaler.n_features_in_} features; expected 8.")

    if not hasattr(model, "predict") or not hasattr(model, "predict_proba"):
        raise AttributeError("Estimator is missing predict() or predict_proba() method.")

    return {
        "bundle": bundle,
        "model": model,
        "scaler": scaler,
        "features": features,
        "classes": classes,
        "sha256": actual_sha,
        "file_size": os.path.getsize(artifact_path),
    }


def compute_metrics_set(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    weights: Optional[np.ndarray],
    classes: Sequence[str] = TARGET_CLASSES,
) -> Dict[str, Any]:
    """
    Compute comprehensive classification metrics for given true and predicted labels,
    optionally weighted by occurrence counts.
    """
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
    """Compute summary statistics for a confidence array."""
    if len(confidences) == 0:
        return {"mean": 0.0, "median": 0.0, "p25": 0.0, "p75": 0.0, "std": 0.0}
    return {
        "mean": float(np.mean(confidences)),
        "median": float(np.median(confidences)),
        "p25": float(np.percentile(confidences, 25)),
        "p75": float(np.percentile(confidences, 75)),
        "std": float(np.std(confidences, ddof=1)) if len(confidences) > 1 else 0.0,
    }


def run_diagnostic_evaluation(
    artifact_path: str = r"backend\trained_models\random_forest_1.joblib",
    workspace_dir: str = r"phase5_evaluation_workspace",
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute the full diagnostic evaluation pipeline on the prepared evaluation dataset."""
    if output_dir is None:
        output_dir = os.path.join(workspace_dir, "diagnostic_existing_model")
    os.makedirs(output_dir, exist_ok=True)

    print("=== Phase 5.2.3: Existing Random Forest Diagnostic Evaluation ===")
    print(f"Artifact: {artifact_path}")
    print(f"Workspace: {workspace_dir}")
    print(f"Output: {output_dir}")

    # 1. Load canonical artifact
    artifact_info = load_canonical_artifact(artifact_path)
    model = artifact_info["model"]
    scaler = artifact_info["scaler"]
    features = artifact_info["features"]
    classes = artifact_info["classes"]

    # 2. Save artifact metadata
    meta_path = os.path.join(output_dir, "artifact_metadata.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump({
            "artifact_path": artifact_path,
            "file_size": artifact_info["file_size"],
            "sha256": artifact_info["sha256"],
            "model_class": type(model).__name__,
            "classes": classes,
            "feature_order": features,
            "n_estimators": getattr(model, "n_estimators", None),
            "max_depth": getattr(model, "max_depth", None),
            "scaler_type": type(scaler).__name__,
            "scaler_mean": scaler.mean_.tolist(),
            "scaler_scale": scaler.scale_.tolist(),
            "status": "DIAGNOSTIC ONLY - NOT AN INDEPENDENT GENERALIZATION ESTIMATE",
        }, f, indent=2)

    # 3. Load partition split manifest
    manifest_path = os.path.join(workspace_dir, "group_split_manifest.csv")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Manifest not found at {manifest_path}")

    print("Loading partition manifest...")
    split_lookup: Dict[str, str] = {}
    with open(manifest_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)  # header: fingerprint,split,primary_label,total_count
        for row in reader:
            split_lookup[row[0]] = row[1]

    # 4. Read feature vector groups and partition data
    groups_path = os.path.join(workspace_dir, "feature_vector_groups.csv")
    if not os.path.isfile(groups_path):
        raise FileNotFoundError(f"Groups file not found at {groups_path}")

    print("Reading feature groups and preparing data partitions...")
    partitions: Dict[str, Dict[str, list]] = {
        "train": {"fps": [], "X": [], "y": [], "counts": []},
        "validation": {"fps": [], "X": [], "y": [], "counts": []},
        "test": {"fps": [], "X": [], "y": [], "counts": []},
    }

    with open(groups_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        fp_idx = header.index("fingerprint")
        count_idx = header.index("total_count")
        lbl_idx = header.index("primary_label")
        feat_indices = [header.index(feat) for feat in features]

        for row in reader:
            fp = row[fp_idx]
            split_name = split_lookup.get(fp)
            if split_name not in partitions:
                continue  # e.g. quarantined groups

            cnt = int(row[count_idx])
            lbl = row[lbl_idx]
            x_vec = [float(row[idx]) for idx in feat_indices]

            part = partitions[split_name]
            part["fps"].append(fp)
            part["X"].append(x_vec)
            part["y"].append(lbl)
            part["counts"].append(cnt)

    # 5. Evaluate each partition
    results: Dict[str, Any] = {}
    diagnostic_predictions_rows = []
    confidence_data: Dict[str, Any] = {}

    for split_name in ["train", "validation", "test"]:
        part = partitions[split_name]
        n_groups = len(part["fps"])
        n_rows = sum(part["counts"])
        print(f"\nEvaluating partition: '{split_name}' ({n_groups:,} groups, {n_rows:,} rows)...")

        X = np.array(part["X"], dtype=np.float64)
        y_true = np.array(part["y"])
        counts = np.array(part["counts"], dtype=np.int64)

        # Scale features using artifact scaler (without fitting)
        # Suppress feature name warnings from scikit-learn
        X_scaled = scaler.transform(X)

        # Predict probabilities and classes
        probs = model.predict_proba(X_scaled)
        class_indices = np.argmax(probs, axis=1)
        y_pred = np.array([classes[idx] for idx in class_indices])
        max_confs = np.max(probs, axis=1)

        # Observation-weighted metrics
        obs_metrics = compute_metrics_set(y_true, y_pred, weights=counts, classes=classes)

        # Group-weighted metrics (unweighted)
        group_metrics = compute_metrics_set(y_true, y_pred, weights=None, classes=classes)

        # Confidence analysis
        is_correct = (y_true == y_pred)
        overall_conf = compute_confidence_stats(max_confs)
        correct_conf = compute_confidence_stats(max_confs[is_correct])
        incorrect_conf = compute_confidence_stats(max_confs[~is_correct])
        pred_dist = dict(Counter(y_pred))

        partition_summary = {
            "partition": split_name,
            "status": "DIAGNOSTIC ONLY - NOT AN INDEPENDENT GENERALIZATION ESTIMATE",
            "total_unique_groups": n_groups,
            "total_observations": n_rows,
            "observation_weighted": obs_metrics,
            "unique_group_weighted": group_metrics,
            "predicted_class_distribution": pred_dist,
            "confidence_overall": overall_conf,
            "confidence_correct": correct_conf,
            "confidence_incorrect": incorrect_conf,
        }
        results[split_name] = partition_summary
        confidence_data[split_name] = {
            "predicted_class_distribution": pred_dist,
            "overall": overall_conf,
            "correct": correct_conf,
            "incorrect": incorrect_conf,
        }

        # Save partition JSON
        part_json_path = os.path.join(output_dir, f"{split_name}_metrics.json")
        with open(part_json_path, "w", encoding="utf-8") as f:
            json.dump(partition_summary, f, indent=2)

        # Accumulate predictions
        for fp, yt, yp, conf, cnt in zip(part["fps"], y_true, y_pred, max_confs, counts):
            diagnostic_predictions_rows.append([fp, split_name, yt, yp, f"{conf:.6f}", cnt])

    # 6. Save diagnostic_predictions.csv
    pred_path = os.path.join(output_dir, "diagnostic_predictions.csv")
    print("\nSaving diagnostic predictions to CSV...")
    with open(pred_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["fingerprint", "partition", "true_label", "predicted_label", "confidence", "total_count"])
        writer.writerows(diagnostic_predictions_rows)

    # 7. Save confidence_summary.json
    conf_path = os.path.join(output_dir, "confidence_summary.json")
    with open(conf_path, "w", encoding="utf-8") as f:
        json.dump(confidence_data, f, indent=2)

    # 8. Save confusion_matrix.csv
    cm_path = os.path.join(output_dir, "confusion_matrix.csv")
    with open(cm_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["partition", "evaluation_weighting", "true_label"] + [f"pred_{c}" for c in classes])
        for split_name in ["train", "validation", "test"]:
            for weight_type in ["observation_weighted", "unique_group_weighted"]:
                cm = results[split_name][weight_type]["confusion_matrix"]
                for i, true_cls in enumerate(classes):
                    writer.writerow([split_name, weight_type, true_cls] + cm[i])

    # 9. Save per_class_metrics.csv
    per_class_path = os.path.join(output_dir, "per_class_metrics.csv")
    with open(per_class_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "partition", "evaluation_weighting", "target_class",
            "precision", "recall", "f1_score", "support",
            "false_positives", "false_negatives", "true_positives", "true_negatives"
        ])
        for split_name in ["train", "validation", "test"]:
            for weight_type in ["observation_weighted", "unique_group_weighted"]:
                pc = results[split_name][weight_type]["per_class"]
                for c in classes:
                    m = pc[c]
                    writer.writerow([
                        split_name, weight_type, c,
                        f"{m['precision']:.6f}", f"{m['recall']:.6f}", f"{m['f1_score']:.6f}",
                        int(m['support']), int(m['false_positives']), int(m['false_negatives']),
                        int(m['true_positives']), int(m['true_negatives'])
                    ])

    # 10. Save diagnostic_report.md
    test_obs = results["test"]["observation_weighted"]
    test_grp = results["test"]["unique_group_weighted"]
    rep_path = os.path.join(output_dir, "diagnostic_report.md")
    with open(rep_path, "w", encoding="utf-8") as f:
        f.write(f"""# CyberKavach AI – Random Forest Diagnostic Evaluation Summary

> **CRITICAL NOTICE**: DIAGNOSTIC ONLY – NOT AN INDEPENDENT GENERALIZATION ESTIMATE.
> The original training split for `random_forest_1.joblib` is unrecorded; some evaluation records may have been seen during original Phase 4 training.

## Summary Table (Test Partition Primary Diagnostic)

| Metric | Observation-Weighted (Rows: {results['test']['total_observations']:,}) | Unique-Group-Weighted (Groups: {results['test']['total_unique_groups']:,}) |
| :--- | :---: | :---: |
| **Accuracy** | {test_obs['accuracy']*100:.2f}% | {test_grp['accuracy']*100:.2f}% |
| **Balanced Accuracy** | {test_obs['balanced_accuracy']*100:.2f}% | {test_grp['balanced_accuracy']*100:.2f}% |
| **Macro Precision** | {test_obs['macro_precision']*100:.2f}% | {test_grp['macro_precision']*100:.2f}% |
| **Macro Recall** | {test_obs['macro_recall']*100:.2f}% | {test_grp['macro_recall']*100:.2f}% |
| **Macro F1-Score** | {test_obs['macro_f1']*100:.2f}% | {test_grp['macro_f1']*100:.2f}% |
| **Weighted F1-Score** | {test_obs['weighted_f1']*100:.2f}% | {test_grp['weighted_f1']*100:.2f}% |

## Per-Class Performance on Test Partition (Observation-Weighted)

| Target Class | Support | Precision | Recall | F1-Score | False Positives | False Negatives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **BENIGN** | {int(test_obs['per_class']['BENIGN']['support']):,} | {test_obs['per_class']['BENIGN']['precision']*100:.2f}% | {test_obs['per_class']['BENIGN']['recall']*100:.2f}% | {test_obs['per_class']['BENIGN']['f1_score']*100:.2f}% | {int(test_obs['per_class']['BENIGN']['false_positives']):,} | {int(test_obs['per_class']['BENIGN']['false_negatives']):,} |
| **BruteForce** | {int(test_obs['per_class']['BruteForce']['support']):,} | {test_obs['per_class']['BruteForce']['precision']*100:.2f}% | {test_obs['per_class']['BruteForce']['recall']*100:.2f}% | {test_obs['per_class']['BruteForce']['f1_score']*100:.2f}% | {int(test_obs['per_class']['BruteForce']['false_positives']):,} | {int(test_obs['per_class']['BruteForce']['false_negatives']):,} |
| **DDoS** | {int(test_obs['per_class']['DDoS']['support']):,} | {test_obs['per_class']['DDoS']['precision']*100:.2f}% | {test_obs['per_class']['DDoS']['recall']*100:.2f}% | {test_obs['per_class']['DDoS']['f1_score']*100:.2f}% | {int(test_obs['per_class']['DDoS']['false_positives']):,} | {int(test_obs['per_class']['DDoS']['false_negatives']):,} |
| **PortScan** | {int(test_obs['per_class']['PortScan']['support']):,} | {test_obs['per_class']['PortScan']['precision']*100:.2f}% | {test_obs['per_class']['PortScan']['recall']*100:.2f}% | {test_obs['per_class']['PortScan']['f1_score']*100:.2f}% | {int(test_obs['per_class']['PortScan']['false_positives']):,} | {int(test_obs['per_class']['PortScan']['false_negatives']):,} |

## Confidence Diagnostics (Test Partition)
- Overall Mean Confidence: {confidence_data['test']['overall']['mean']:.4f} (Median: {confidence_data['test']['overall']['median']:.4f})
- Correct Predictions Mean Confidence: {confidence_data['test']['correct']['mean']:.4f} (Median: {confidence_data['test']['correct']['median']:.4f})
- Incorrect Predictions Mean Confidence: {confidence_data['test']['incorrect']['mean']:.4f} (Median: {confidence_data['test']['incorrect']['median']:.4f})
""")

    print(f"\nDiagnostic evaluation completed. All 9 artifacts saved in {output_dir}")
    return results


if __name__ == "__main__":
    run_diagnostic_evaluation()
