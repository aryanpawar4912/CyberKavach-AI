"""
Reproducible Random Forest benchmark training module for CyberKavach AI (Phase 5.2.4).

Trains a new, reproducible Random Forest model using the leak-free training partition
established in Phase 5.2.2.
- Training is conducted on unique feature groups (1 observation per distinct 8-feature vector).
- Scaler is fitted exclusively on the training partition.
- Model hyperparameters: n_estimators=150, max_depth=24, min_samples_leaf=2,
  max_features='sqrt', class_weight='balanced_subsample', random_state=42, n_jobs=-1.
- Evaluates exclusively on the VALIDATION partition (does NOT touch the test partition).
- Saves versioned artifact and metadata in phase5_evaluation_workspace/models/.
"""

import csv
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler

from .feature_contract import BENCHMARK_8_FEATURES
from .label_mapping import TARGET_CLASSES

EXPECTED_CLASSES: List[str] = ["BENIGN", "BruteForce", "DDoS", "PortScan"]

RF_HYPERPARAMS = {
    "n_estimators": 150,
    "max_depth": 24,
    "min_samples_leaf": 2,
    "max_features": "sqrt",
    "class_weight": "balanced_subsample",
    "random_state": 42,
    "n_jobs": -1,
}


def compute_file_sha256(path: str) -> str:
    """Compute streaming SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_train_and_val_data(
    workspace_dir: str,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Load training and validation feature vectors from feature_vector_groups.csv
    using group_split_manifest.csv.
    Does NOT load or touch the test partition.

    Returns:
    (X_train, y_train, X_val, y_val, counts_val)
    """
    manifest_path = os.path.join(workspace_dir, "group_split_manifest.csv")
    groups_path = os.path.join(workspace_dir, "feature_vector_groups.csv")

    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")
    if not os.path.isfile(groups_path):
        raise FileNotFoundError(f"Groups file not found: {groups_path}")

    # Load split lookup for train and validation only
    split_lookup = {}
    with open(manifest_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader)
        for row in reader:
            # fingerprint, split, primary_label, total_count
            if row[1] in ("train", "validation"):
                split_lookup[row[0]] = row[1]

    X_train_list: List[List[float]] = []
    y_train_list: List[str] = []

    X_val_list: List[List[float]] = []
    y_val_list: List[str] = []
    counts_val_list: List[int] = []

    with open(groups_path, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        header = next(reader)
        fp_idx = header.index("fingerprint")
        count_idx = header.index("total_count")
        lbl_idx = header.index("primary_label")
        feat_indices = [header.index(feat) for feat in BENCHMARK_8_FEATURES]

        for row in reader:
            fp = row[fp_idx]
            split_name = split_lookup.get(fp)
            if not split_name:
                continue

            lbl = row[lbl_idx]
            x_vec = [float(row[idx]) for idx in feat_indices]

            if split_name == "train":
                # Train on unique feature groups (1 observation per group)
                X_train_list.append(x_vec)
                y_train_list.append(lbl)
            elif split_name == "validation":
                X_val_list.append(x_vec)
                y_val_list.append(lbl)
                counts_val_list.append(int(row[count_idx]))

    X_train = np.array(X_train_list, dtype=np.float64)
    y_train = np.array(y_train_list)

    X_val = np.array(X_val_list, dtype=np.float64)
    y_val = np.array(y_val_list)
    counts_val = np.array(counts_val_list, dtype=np.int64)

    return X_train, y_train, X_val, y_val, counts_val


def compute_metrics(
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


def compute_confidence_statistics(confidences: np.ndarray) -> Dict[str, float]:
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


def train_and_validate_benchmark(
    workspace_dir: str = r"phase5_evaluation_workspace",
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute training of the new Random Forest benchmark and evaluate on validation data."""
    if output_dir is None:
        output_dir = os.path.join(workspace_dir, "models")
    os.makedirs(output_dir, exist_ok=True)

    training_log = []
    def log(msg: str):
        ts = datetime.now(timezone.utc).isoformat()
        entry = {"timestamp": ts, "message": msg}
        training_log.append(entry)
        print(f"[{ts}] {msg}")

    log("Starting Phase 5.2.4: New Reproducible Random Forest Benchmark Training")
    t_start = time.time()

    # 1. Load train and validation data
    log("Loading train and validation feature vector groups...")
    X_train, y_train, X_val, y_val, counts_val = load_train_and_val_data(workspace_dir)

    log(f"Training dataset loaded: {X_train.shape[0]:,} groups, {X_train.shape[1]} features")
    log(f"Validation dataset loaded: {X_val.shape[0]:,} groups, {sum(counts_val):,} total observations")

    # Class distribution in train
    from collections import Counter
    train_dist = dict(Counter(y_train))
    log(f"Train class distribution (unique groups): {train_dist}")

    # 2. Fit StandardScaler exclusively on training data
    log("Fitting StandardScaler exclusively on the training partition...")
    scaler = StandardScaler()
    scaler.fit(X_train)
    log(f"Fitted scaler mean: {scaler.mean_.tolist()}")
    log(f"Fitted scaler scale: {scaler.scale_.tolist()}")

    X_train_scaled = scaler.transform(X_train)
    X_val_scaled = scaler.transform(X_val)

    # 3. Instantiate and train RandomForestClassifier
    log(f"Instantiating RandomForestClassifier with parameters: {RF_HYPERPARAMS}")
    clf = RandomForestClassifier(**RF_HYPERPARAMS)

    t_fit_start = time.time()
    log("Fitting RandomForestClassifier on scaled training groups...")
    clf.fit(X_train_scaled, y_train)
    fit_duration = time.time() - t_fit_start
    log(f"Model fitting completed in {fit_duration:.2f} seconds ({fit_duration/60:.2f} minutes)")

    # Verify model classes match target taxonomy
    assert list(clf.classes_) == EXPECTED_CLASSES, f"Class order mismatch: {list(clf.classes_)}"

    # 4. Evaluate exclusively on Validation partition
    log("Evaluating model on VALIDATION partition...")
    t_val_start = time.time()
    probs_val = clf.predict_proba(X_val_scaled)
    preds_val = clf.classes_[np.argmax(probs_val, axis=1)]
    max_confs_val = np.max(probs_val, axis=1)
    val_duration = time.time() - t_val_start
    log(f"Validation prediction completed in {val_duration:.2f} seconds")

    # Observation-weighted metrics (representing natural traffic distribution)
    val_obs_metrics = compute_metrics(y_val, preds_val, weights=counts_val, classes=EXPECTED_CLASSES)

    # Unique-group-weighted metrics (representing equal group weight)
    val_group_metrics = compute_metrics(y_val, preds_val, weights=None, classes=EXPECTED_CLASSES)

    # Confidence diagnostics on validation set
    is_correct_val = (y_val == preds_val)
    conf_overall = compute_confidence_statistics(max_confs_val)
    conf_correct = compute_confidence_statistics(max_confs_val[is_correct_val])
    conf_incorrect = compute_confidence_statistics(max_confs_val[~is_correct_val])
    val_pred_dist = dict(Counter(preds_val))

    log(f"Validation Results (Observation-Weighted): Accuracy={val_obs_metrics['accuracy']*100:.2f}%, "
        f"Balanced Accuracy={val_obs_metrics['balanced_accuracy']*100:.2f}%, "
        f"Macro F1={val_obs_metrics['macro_f1']*100:.2f}%")
    log(f"Validation Results (Group-Weighted): Accuracy={val_group_metrics['accuracy']*100:.2f}%, "
        f"Balanced Accuracy={val_group_metrics['balanced_accuracy']*100:.2f}%, "
        f"Macro F1={val_group_metrics['macro_f1']*100:.2f}%")

    for c in EXPECTED_CLASSES:
        pc = val_obs_metrics["per_class"][c]
        log(f"  Class '{c}' (Obs-Weighted): Precision={pc['precision']*100:.2f}%, "
            f"Recall={pc['recall']*100:.2f}%, F1={pc['f1_score']*100:.2f}%, Support={int(pc['support']):,}")

    # 5. Build artifact bundle
    model_name = "random_forest"
    model_version = "v2_validated"
    created_at = datetime.now(timezone.utc).isoformat()

    artifact_bundle = {
        "model": clf,
        "scaler": scaler,
        "features": BENCHMARK_8_FEATURES,
        "classes": EXPECTED_CLASSES,
        "model_name": model_name,
        "model_version": model_version,
        "random_seed": 42,
        "hyperparameters": RF_HYPERPARAMS,
        "training_metadata": {
            "created_at": created_at,
            "fit_duration_seconds": fit_duration,
            "train_groups_count": len(X_train),
            "val_groups_count": len(X_val),
            "val_observations_count": int(sum(counts_val)),
            "python_version": sys.version,
            "sklearn_version": joblib.__name__,
            "objective": "group_weighted_balanced_subsample",
            "features": BENCHMARK_8_FEATURES,
            "classes": EXPECTED_CLASSES,
        },
    }

    # Save initial bundle to compute hash
    temp_artifact_name = "random_forest_v2_validated_temp.joblib"
    temp_path = os.path.join(output_dir, temp_artifact_name)
    log(f"Serializing model bundle to {temp_path}...")
    joblib.dump(artifact_bundle, temp_path, compress=3)

    artifact_sha = compute_file_sha256(temp_path)
    sha_prefix = artifact_sha[:12]
    canonical_artifact_name = f"random_forest_v2_validated_{sha_prefix}.joblib"
    canonical_path = os.path.join(output_dir, canonical_artifact_name)

    if os.path.isfile(canonical_path):
        os.remove(canonical_path)
    os.rename(temp_path, canonical_path)
    log(f"Canonical model saved at: {canonical_path}")
    log(f"Model SHA-256: {artifact_sha} (Size: {os.path.getsize(canonical_path):,} bytes)")

    # 6. Save model_metadata.json
    metadata_path = os.path.join(output_dir, "model_metadata.json")
    model_metadata = {
        "artifact_filename": canonical_artifact_name,
        "artifact_path": canonical_path,
        "file_size": os.path.getsize(canonical_path),
        "sha256": artifact_sha,
        "model_name": model_name,
        "model_version": model_version,
        "random_seed": 42,
        "hyperparameters": RF_HYPERPARAMS,
        "classes": EXPECTED_CLASSES,
        "features": BENCHMARK_8_FEATURES,
        "fit_duration_seconds": fit_duration,
        "scaler": {
            "type": "StandardScaler",
            "mean": scaler.mean_.tolist(),
            "scale": scaler.scale_.tolist(),
            "var": scaler.var_.tolist(),
            "n_features_in": scaler.n_features_in_,
        },
        "created_at": created_at,
        "evaluation_status": "VALIDATION_PARTITION_EVALUATED_TEST_UNTOUCHED",
    }
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(model_metadata, f, indent=2)

    # 7. Save training_summary.json
    summary_path = os.path.join(output_dir, "training_summary.json")
    training_summary = {
        "status": "COMPLETED",
        "model_artifact": canonical_artifact_name,
        "sha256": artifact_sha,
        "fit_duration_seconds": fit_duration,
        "total_elapsed_seconds": time.time() - t_start,
        "train_groups": len(X_train),
        "validation_groups": len(X_val),
        "validation_observations": int(sum(counts_val)),
        "train_class_distribution": train_dist,
        "validation_predicted_class_distribution": val_pred_dist,
        "validation_observation_weighted_accuracy": val_obs_metrics["accuracy"],
        "validation_observation_weighted_balanced_accuracy": val_obs_metrics["balanced_accuracy"],
        "validation_observation_weighted_macro_f1": val_obs_metrics["macro_f1"],
        "validation_group_weighted_accuracy": val_group_metrics["accuracy"],
        "validation_group_weighted_balanced_accuracy": val_group_metrics["balanced_accuracy"],
        "validation_group_weighted_macro_f1": val_group_metrics["macro_f1"],
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(training_summary, f, indent=2)

    # 8. Save validation_metrics.json
    val_metrics_path = os.path.join(output_dir, "validation_metrics.json")
    validation_full_metrics = {
        "partition": "validation",
        "status": "VALIDATION_ONLY_TEST_RESERVED_FOR_STAGE_5_2_5",
        "total_unique_groups": len(X_val),
        "total_observations": int(sum(counts_val)),
        "observation_weighted": val_obs_metrics,
        "unique_group_weighted": val_group_metrics,
        "confidence_overall": conf_overall,
        "confidence_correct": conf_correct,
        "confidence_incorrect": conf_incorrect,
        "predicted_class_distribution": val_pred_dist,
    }
    with open(val_metrics_path, "w", encoding="utf-8") as f:
        json.dump(validation_full_metrics, f, indent=2)

    # 9. Save validation_confusion_matrix.csv
    val_cm_path = os.path.join(output_dir, "validation_confusion_matrix.csv")
    with open(val_cm_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["evaluation_weighting", "true_label"] + [f"pred_{c}" for c in EXPECTED_CLASSES])
        for w_type, metrics_obj in [("observation_weighted", val_obs_metrics), ("unique_group_weighted", val_group_metrics)]:
            for i, true_cls in enumerate(EXPECTED_CLASSES):
                writer.writerow([w_type, true_cls] + metrics_obj["confusion_matrix"][i])

    # 10. Save validation_per_class_metrics.csv
    val_per_class_path = os.path.join(output_dir, "validation_per_class_metrics.csv")
    with open(val_per_class_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "evaluation_weighting", "target_class", "precision", "recall",
            "f1_score", "support", "false_positives", "false_negatives", "true_positives", "true_negatives"
        ])
        for w_type, metrics_obj in [("observation_weighted", val_obs_metrics), ("unique_group_weighted", val_group_metrics)]:
            for c in EXPECTED_CLASSES:
                m = metrics_obj["per_class"][c]
                writer.writerow([
                    w_type, c, f"{m['precision']:.6f}", f"{m['recall']:.6f}", f"{m['f1_score']:.6f}",
                    int(m["support"]), int(m["false_positives"]), int(m["false_negatives"]),
                    int(m["true_positives"]), int(m["true_negatives"])
                ])

    # 11. Save training_log.json
    log_path = os.path.join(output_dir, "training_log.json")
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump(training_log, f, indent=2)

    log(f"All 7 deliverables successfully generated in {output_dir}")
    return {
        "artifact_path": canonical_path,
        "artifact_sha256": artifact_sha,
        "validation_metrics": validation_full_metrics,
        "metadata_path": metadata_path,
        "summary_path": summary_path,
    }


if __name__ == "__main__":
    train_and_validate_benchmark()
