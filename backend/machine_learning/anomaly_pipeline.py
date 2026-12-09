"""
Experimental Unknown-Attack Anomaly Detection Pipeline for CyberKavach AI (P3).

Implements benign-only training, empirical validation-based FPR threshold calibration
(1% and 5%), and held-out unknown-attack-family evaluation using:
- IsolationForest
- OneClassSVM

Strict Scientific & Safety Guarantees:
- Marked EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION.
- Fits preprocessing and anomaly estimators EXCLUSIVELY on benign/normal traffic.
- Calibrates 1% and 5% thresholds EXCLUSIVELY on a separate benign validation split.
- Evaluates held-out attack families separately against held-out benign test traffic.
- Standardizes score direction: anomaly_score = -estimator.decision_function(X),
  so higher values consistently indicate more anomalous flows.
- Never merges anomaly scores with supervised class probabilities or triggers blocking.
"""

from __future__ import annotations

import hashlib
import math
import os
import time
import tracemalloc
import uuid
import warnings
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
import sklearn
from django.conf import settings
from django.utils import timezone
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import OneClassSVM
from scipy.stats import beta as scipy_beta

from datasets.adapters import validate_and_adapt_dataset
from datasets.adapters_registry import NSLKDDAdapter

EXPERIMENTAL_STATUS_LABEL = "EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION"
ANOMALY_ALGORITHMS = ("isolation_forest", "one_class_svm")
TARGET_FPRS: Dict[str, float] = {"1pct": 0.01, "5pct": 0.05}
DEFAULT_MIN_CALIBRATION_SAMPLES = 20

BENIGN_LABEL_BY_DATASET: Dict[str, str] = {
    "cicids2017": "BENIGN",
    "nsl_kdd": "Normal",
    "unsw_nb15": "Normal",
}


class AnomalyPipelineError(ValueError):
    """Base error for experimental anomaly detection pipeline."""


class AnomalyArtifactIntegrityError(ValueError):
    """Raised when an anomaly artifact is missing, corrupt, or fails SHA-256 verification."""


def compute_anomaly_sha256(path: str) -> str:
    """Compute SHA-256 hex digest of an anomaly artifact file."""
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def build_anomaly_estimator(algorithm: str, hyperparams: Optional[Dict[str, Any]] = None, random_state: int = 42):
    """Instantiate and validate an IsolationForest or OneClassSVM estimator."""
    params = dict(hyperparams or {})
    if algorithm == "isolation_forest":
        defaults = {
            "n_estimators": 100,
            "max_samples": "auto",
            "max_features": 1.0,
            "contamination": "auto",
            "random_state": random_state,
            "n_jobs": -1,
        }
        allowed = set(IsolationForest().get_params().keys())
        for k in params:
            if k not in allowed:
                raise AnomalyPipelineError(f"Invalid IsolationForest hyperparameter: '{k}'.")
        merged = {**defaults, **params}
        merged["random_state"] = params.get("random_state", random_state)
        return IsolationForest(**merged), merged

    if algorithm == "one_class_svm":
        defaults = {
            "kernel": "rbf",
            "gamma": "scale",
            "nu": 0.05,
            "max_iter": 1000,
        }
        allowed = set(OneClassSVM().get_params().keys())
        for k in params:
            if k not in allowed:
                raise AnomalyPipelineError(f"Invalid OneClassSVM hyperparameter: '{k}'.")
        merged = {**defaults, **params}
        return OneClassSVM(**merged), merged

    raise AnomalyPipelineError(
        f"Unsupported anomaly algorithm '{algorithm}'. Supported: {ANOMALY_ALGORITHMS}."
    )


def _split_benign_three_way(
    X_benign: pd.DataFrame,
    random_state: int = 42,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    """
    Deterministically split benign traffic into (train_benign, val_benign, test_benign).
    Uses group-aware splitting on exact feature-vector hashes when enough unique groups exist.
    """
    n_total = len(X_benign)
    if n_total < 10:
        raise AnomalyPipelineError(
            f"At least 10 benign samples are required for 3-way split, got {n_total}."
        )

    holdout_ratio = 1.0 - train_ratio
    group_hashes = pd.util.hash_pandas_object(X_benign.fillna(-999999), index=False).to_numpy()
    unique_groups = len(np.unique(group_hashes))

    if unique_groups >= 10:
        gss1 = GroupShuffleSplit(n_splits=1, test_size=holdout_ratio, random_state=random_state)
        tr_idx, rest_idx = next(gss1.split(X_benign, groups=group_hashes))
        X_train = X_benign.iloc[tr_idx].reset_index(drop=True)
        X_rest = X_benign.iloc[rest_idx].reset_index(drop=True)
        rest_groups = group_hashes[rest_idx]
        if len(np.unique(rest_groups)) >= 4 and len(X_rest) >= 4:
            val_frac_of_rest = val_ratio / holdout_ratio
            gss2 = GroupShuffleSplit(n_splits=1, test_size=(1.0 - val_frac_of_rest), random_state=random_state)
            v_idx, te_idx = next(gss2.split(X_rest, groups=rest_groups))
            X_val = X_rest.iloc[v_idx].reset_index(drop=True)
            X_test = X_rest.iloc[te_idx].reset_index(drop=True)
            if len(X_train) > 0 and len(X_val) > 0 and len(X_test) > 0:
                return X_train, X_val, X_test, "group_shuffle_split"

    X_train, X_rest = train_test_split(
        X_benign, test_size=holdout_ratio, random_state=random_state, shuffle=True
    )
    val_frac_of_rest = val_ratio / holdout_ratio
    X_val, X_test = train_test_split(
        X_rest, test_size=(1.0 - val_frac_of_rest), random_state=random_state, shuffle=True
    )
    return (
        X_train.reset_index(drop=True),
        X_val.reset_index(drop=True),
        X_test.reset_index(drop=True),
        "deterministic_random_split",
    )


def _clopper_pearson_upper_bound(k_fp: int, n_total: int, confidence: float = 0.95) -> float:
    """
    Exact one-sided Clopper-Pearson upper confidence bound for k false positives
    in n independent Bernoulli trials. For k=0, n=100, confidence=0.95 -> ~0.0295 (2.95%).
    """
    if n_total <= 0:
        return 1.0
    if k_fp >= n_total:
        return 1.0
    return float(scipy_beta.ppf(confidence, k_fp + 1, n_total - k_fp))


def calibrate_benign_thresholds(
    val_scores: np.ndarray,
    target_fprs: Dict[str, float] = TARGET_FPRS,
    min_calibration_samples: int = DEFAULT_MIN_CALIBRATION_SAMPLES,
    assume_independent: bool = True,
) -> Dict[str, Dict[str, Any]]:
    """
    Calibrate conservative empirical anomaly thresholds on benign validation scores.

    Score direction: higher = more anomalous.
    Inference rule: anomaly_score > threshold => anomalous.
    Uses upper order-statistic (`method='higher'`) with strict `>` comparison so
    tied scores do not inflate validation FPR above the target.
    """
    scores = np.asarray(val_scores, dtype=float)
    if scores.ndim != 1 or len(scores) == 0:
        raise AnomalyPipelineError("Validation scores must be a non-empty 1D array.")
    if not np.isfinite(scores).all():
        raise AnomalyPipelineError("Validation anomaly scores contain NaN or infinite values.")
    if len(scores) < int(min_calibration_samples):
        raise AnomalyPipelineError(
            f"Insufficient benign validation samples for calibration: got {len(scores)}, "
            f"require at least {min_calibration_samples}."
        )

    calibrated: Dict[str, Dict[str, Any]] = {}
    n_val = int(len(scores))
    fpr_resolution = float(1.0 / n_val)
    for key, target_fpr in target_fprs.items():
        if not (0.0 < target_fpr < 0.5):
            raise AnomalyPipelineError(f"Invalid target FPR {target_fpr} for '{key}'.")
        min_required = int(math.ceil(1.0 / float(target_fpr)))
        calibration_supported = n_val >= min_required
        q = 1.0 - float(target_fpr)
        threshold = float(np.quantile(scores, q, method="higher"))
        fp_count = int(np.sum(scores > threshold))
        measured_fpr = float(fp_count / n_val)
        upper_95_iid = _clopper_pearson_upper_bound(fp_count, n_val, confidence=0.95) if assume_independent else None
        support_note = (
            f"Empirically resolves {target_fpr * 100:.1f}% target (n={n_val} >= {min_required}, 1/n={fpr_resolution:.4f}). "
            f"Not a guarantee of future FPR."
            if calibration_supported
            else (
                f"Insufficient validation samples (n={n_val} < {min_required}) to resolve "
                f"{target_fpr * 100:.1f}% FPR (1/n={fpr_resolution:.4f} > {target_fpr:.4f})."
            )
        )
        ci_note = (
            "One-sided 95% Clopper-Pearson upper bound assumes independent benign observations; "
            "correlated network flows may have wider true uncertainty."
            if assume_independent
            else "Statistical confidence interval omitted because observations are not treated as independent."
        )
        calibrated[key] = {
            "target_fpr": float(target_fpr),
            "threshold": threshold,
            "measured_val_fpr": measured_fpr,
            "measured_val_fp_count": fp_count,
            "calibration_sample_count": n_val,
            "fpr_resolution": fpr_resolution,
            "min_samples_required": min_required,
            "calibration_supported": calibration_supported,
            "validated": calibration_supported,
            "support_status": "validated" if calibration_supported else "insufficient_samples",
            "support_note": support_note,
            "statistical_confidence_estimated": bool(assume_independent),
            "one_sided_95_upper_bound_iid": upper_95_iid,
            "confidence_interval_assumption": ci_note,
            "val_score_min": float(np.min(scores)),
            "val_score_max": float(np.max(scores)),
        }
    return calibrated


def _build_benign_preprocessor(numeric_cols: List[str], categorical_cols: List[str]) -> ColumnTransformer:
    """Build preprocessing pipeline with numeric scaling (required for OneClassSVM)."""
    num_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    cat_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="__missing__")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", dtype=float, sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", num_pipe, numeric_cols),
            ("cat", cat_pipe, categorical_cols),
        ]
    )


def evaluate_attack_families(
    estimator: Any,
    preprocessor: ColumnTransformer,
    X_test_benign: pd.DataFrame,
    X_attacks_by_family: Dict[str, pd.DataFrame],
    thresholds: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Evaluate each held-out attack family separately against held-out benign test traffic.
    """
    t_benign_start = time.perf_counter()
    X_b_proc = preprocessor.transform(X_test_benign)
    benign_scores = -estimator.decision_function(X_b_proc)
    benign_inf_s = float(time.perf_counter() - t_benign_start)

    test_benign_count = int(len(X_test_benign))
    per_threshold_summary: Dict[str, Any] = {}

    for thr_key, thr_info in thresholds.items():
        thr = float(thr_info["threshold"])
        benign_pred_anom = (benign_scores > thr).astype(int)
        test_benign_fpr = float(np.mean(benign_pred_anom))

        family_results: Dict[str, Any] = {}
        for family_name, X_fam in sorted(X_attacks_by_family.items()):
            if len(X_fam) == 0:
                continue
            t_fam_start = time.perf_counter()
            X_fam_proc = preprocessor.transform(X_fam)
            fam_scores = -estimator.decision_function(X_fam_proc)
            fam_inf_s = float(time.perf_counter() - t_fam_start)

            y_true = np.concatenate([np.zeros(test_benign_count, dtype=int), np.ones(len(X_fam), dtype=int)])
            all_scores = np.concatenate([benign_scores, fam_scores])
            y_pred = (all_scores > thr).astype(int)

            cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()
            det_rate = float(recall_score(y_true, y_pred, pos_label=1, zero_division=0))
            prec = float(precision_score(y_true, y_pred, pos_label=1, zero_division=0))
            f1 = float(f1_score(y_true, y_pred, pos_label=1, zero_division=0))

            roc_auc: Optional[float] = None
            pr_auc: Optional[float] = None
            if len(np.unique(y_true)) == 2 and np.isfinite(all_scores).all():
                try:
                    roc_auc = float(roc_auc_score(y_true, all_scores))
                    pr_auc = float(average_precision_score(y_true, all_scores))
                except Exception:
                    roc_auc = None
                    pr_auc = None

            family_results[family_name] = {
                "attack_family": family_name,
                "test_benign_count": test_benign_count,
                "attack_test_count": int(len(X_fam)),
                "measured_test_benign_fpr": test_benign_fpr,
                "attack_detection_rate": det_rate,
                "precision": prec,
                "f1_score": f1,
                "confusion_matrix": cm,
                "roc_auc": roc_auc,
                "pr_auc": pr_auc,
                "inference_duration_s": benign_inf_s + fam_inf_s,
                "attack_score_min": float(np.min(fam_scores)),
                "attack_score_max": float(np.max(fam_scores)),
                "attack_score_mean": float(np.mean(fam_scores)),
            }

        per_threshold_summary[thr_key] = {
            "target_val_fpr": thr_info["target_fpr"],
            "measured_val_fpr": thr_info["measured_val_fpr"],
            "threshold": thr,
            "measured_test_benign_fpr": test_benign_fpr,
            "test_benign_count": test_benign_count,
            "benign_score_min": float(np.min(benign_scores)),
            "benign_score_max": float(np.max(benign_scores)),
            "attack_families": family_results,
        }

    return per_threshold_summary


def train_and_evaluate_anomaly_model(
    df: pd.DataFrame,
    dataset_type: str,
    algorithm: str = "isolation_forest",
    hyperparams: Optional[Dict[str, Any]] = None,
    target_mode: Optional[str] = None,
    cicids_mode: str = "benchmark_8",
    random_state: int = 42,
    max_train_samples: Optional[int] = None,
    min_calibration_samples: int = DEFAULT_MIN_CALIBRATION_SAMPLES,
    dataset_id_ref: Optional[int] = None,
    input_sha256: Optional[str] = None,
    persist_artifact: bool = True,
) -> Dict[str, Any]:
    """
    Execute the complete benign-only anomaly training, 1%/5% threshold calibration,
    and held-out unknown-attack evaluation workflow.
    """
    ds_type = str(dataset_type or "").strip().lower()
    if ds_type not in BENIGN_LABEL_BY_DATASET:
        raise AnomalyPipelineError(
            f"Unsupported dataset_type '{dataset_type}' for anomaly detection. "
            f"Supported: {sorted(BENIGN_LABEL_BY_DATASET.keys())}."
        )
    expected_benign_label = BENIGN_LABEL_BY_DATASET[ds_type]

    adapt_kwargs: Dict[str, Any] = {
        "strict_schema": True,
        "drop_unmapped_labels": False,
    }
    if ds_type == "cicids2017":
        adapt_kwargs["mode"] = cicids_mode
        adapt_kwargs["include_extended_labels"] = True
        effective_target_mode = f"cicids2017_{cicids_mode}"
    elif ds_type == "unsw_nb15":
        t_mode = target_mode or ("attack_cat" if "attack_cat" in {str(c).strip().lower() for c in df.columns} else "label")
        adapt_kwargs["target_mode"] = t_mode
        effective_target_mode = t_mode
    else:
        effective_target_mode = "5_class_superclass"

    _, extraction, _ = validate_and_adapt_dataset(df, dataset_type=ds_type, **adapt_kwargs)
    if extraction is None or extraction.normalized_labels is None:
        raise AnomalyPipelineError("Dataset has no normalized target labels to identify benign traffic.")

    valid_mask = extraction.normalized_labels.notna()
    X_all = extraction.features.loc[valid_mask].reset_index(drop=True)
    y_all = extraction.normalized_labels.loc[valid_mask].astype(str).reset_index(drop=True)

    benign_mask = y_all == expected_benign_label
    if int(benign_mask.sum()) == 0:
        raise AnomalyPipelineError(
            f"No benign samples matching '{expected_benign_label}' found in dataset."
        )

    X_benign = X_all.loc[benign_mask].reset_index(drop=True)
    X_train_benign, X_val_benign, X_test_benign, split_strategy = _split_benign_three_way(
        X_benign, random_state=random_state
    )

    train_samples_before_cap = int(len(X_train_benign))
    if max_train_samples is not None and len(X_train_benign) > int(max_train_samples):
        X_train_benign = X_train_benign.sample(
            n=int(max_train_samples), random_state=random_state
        ).reset_index(drop=True)

    # Fit preprocessing EXCLUSIVELY on benign training data
    preprocessor = _build_benign_preprocessor(
        list(extraction.numeric_columns), list(extraction.categorical_columns)
    )
    X_train_proc = preprocessor.fit_transform(X_train_benign)
    X_val_proc = preprocessor.transform(X_val_benign)

    estimator, resolved_hyperparams = build_anomaly_estimator(
        algorithm, hyperparams=hyperparams, random_state=random_state
    )

    fit_warnings: List[str] = list(extraction.validation_warnings)
    tracemalloc.start()
    t_fit_start = time.perf_counter()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ConvergenceWarning)
        estimator.fit(X_train_proc)
        for w in caught:
            if issubclass(w.category, ConvergenceWarning):
                fit_warnings.append(str(w.message))
    training_duration_s = float(time.perf_counter() - t_fit_start)
    _, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Calibrate 1% and 5% thresholds EXCLUSIVELY on benign validation data
    val_scores = -estimator.decision_function(X_val_proc)
    thresholds = calibrate_benign_thresholds(
        val_scores,
        target_fprs=TARGET_FPRS,
        min_calibration_samples=min_calibration_samples,
    )

    # Separate held-out attack families
    attack_mask = ~benign_mask
    X_attacks_by_family: Dict[str, pd.DataFrame] = {}
    if int(attack_mask.sum()) > 0:
        attack_labels = y_all.loc[attack_mask]
        X_attack_all = X_all.loc[attack_mask]
        for fam in sorted(attack_labels.unique()):
            X_attacks_by_family[str(fam)] = X_attack_all.loc[attack_labels == fam].reset_index(drop=True)

    evaluation_results = evaluate_attack_families(
        estimator=estimator,
        preprocessor=preprocessor,
        X_test_benign=X_test_benign,
        X_attacks_by_family=X_attacks_by_family,
        thresholds=thresholds,
    )

    fit_warnings.append(
        "Calibration assumes validation and future benign traffic share the same distribution. "
        "Precision depends on the benign-to-attack class ratio in the evaluation set."
    )

    trained_ts = timezone.now()
    model_version = f"anomaly-{algorithm}-{uuid.uuid4().hex[:12]}"
    artifact_path = None
    artifact_sha256 = ""

    provenance = {
        "experimental_status": EXPERIMENTAL_STATUS_LABEL,
        "dataset_id": extraction.dataset_id,
        "schema_version": extraction.schema_version,
        "target_mode": effective_target_mode,
        "benign_label": expected_benign_label,
        "split_strategy": split_strategy,
        "random_state": int(random_state),
        "train_sample_cap": int(max_train_samples) if max_train_samples is not None else None,
        "train_samples_before_cap": train_samples_before_cap,
        "train_benign_count": int(len(X_train_benign)),
        "val_benign_count": int(len(X_val_benign)),
        "test_benign_count": int(len(X_test_benign)),
        "attack_family_counts": {k: int(len(v)) for k, v in X_attacks_by_family.items()},
        "score_definition": "anomaly_score = -estimator.decision_function(X); anomalous iff anomaly_score > threshold",
        "training_duration_s": training_duration_s,
        "peak_memory_kb": round(peak_mem_bytes / 1024.0, 2),
        "sklearn_version": sklearn.__version__,
        "input_dataset_sha256": input_sha256,
        "warnings": fit_warnings,
    }

    if persist_artifact:
        anomaly_dir = os.path.join(settings.MODELS_DIR, "anomaly_experimental")
        os.makedirs(anomaly_dir, exist_ok=True)
        suffix = f"_{dataset_id_ref}" if dataset_id_ref is not None else ""
        artifact_path = os.path.join(anomaly_dir, f"{model_version}{suffix}.joblib")
        bundle = {
            "experimental_status": EXPERIMENTAL_STATUS_LABEL,
            "algorithm": algorithm,
            "model_version": model_version,
            "estimator": estimator,
            "preprocessor": preprocessor,
            "dataset_id": extraction.dataset_id,
            "schema_version": extraction.schema_version,
            "target_mode": effective_target_mode,
            "benign_label": expected_benign_label,
            "features": list(extraction.feature_columns),
            "numeric_columns": list(extraction.numeric_columns),
            "categorical_columns": list(extraction.categorical_columns),
            "excluded_columns": list(extraction.excluded_columns),
            "target_column": extraction.target_column,
            "hyperparameters": resolved_hyperparams,
            "thresholds": thresholds,
            "provenance": provenance,
            "trained_at": trained_ts.isoformat(),
            "sklearn_version": sklearn.__version__,
        }
        joblib.dump(bundle, artifact_path)
        artifact_sha256 = compute_anomaly_sha256(artifact_path)

    return {
        "algorithm": algorithm,
        "model_version": model_version,
        "dataset_id": extraction.dataset_id,
        "dataset_schema_version": extraction.schema_version,
        "target_mode": effective_target_mode,
        "benign_label": expected_benign_label,
        "features_used": list(extraction.feature_columns),
        "thresholds": thresholds,
        "evaluation_results": evaluation_results,
        "provenance": provenance,
        "artifact_path": artifact_path,
        "artifact_sha256": artifact_sha256,
        "trained_at": trained_ts,
    }


def load_anomaly_artifact(artifact_path: str, expected_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Load an experimental anomaly artifact after mandatory SHA-256 verification."""
    if not artifact_path or not os.path.isfile(artifact_path):
        raise AnomalyArtifactIntegrityError("Anomaly model artifact file does not exist on disk.")
    if not expected_sha256:
        raise AnomalyArtifactIntegrityError("Expected SHA-256 fingerprint is required to load anomaly artifact.")

    actual_sha = compute_anomaly_sha256(artifact_path)
    if actual_sha != str(expected_sha256).strip().lower():
        raise AnomalyArtifactIntegrityError(
            f"Anomaly artifact SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}."
        )
    try:
        bundle = joblib.load(artifact_path)
    except Exception as exc:
        raise AnomalyArtifactIntegrityError(f"Failed to deserialize anomaly artifact: {exc}") from exc

    if not isinstance(bundle, dict) or "estimator" not in bundle or "preprocessor" not in bundle:
        raise AnomalyArtifactIntegrityError("Corrupt or invalid anomaly artifact bundle.")
    return bundle


def predict_anomaly_with_artifact(
    artifact_path: str,
    raw_df: pd.DataFrame,
    expected_sha256: str,
    threshold_level: str = "5pct",
) -> Dict[str, Any]:
    """
    Score raw flows using a SHA-256-verified experimental anomaly artifact.
    Returns 'normal' or 'anomalous' decisions (never attack probabilities).
    """
    if threshold_level not in TARGET_FPRS:
        raise AnomalyPipelineError(
            f"Invalid threshold_level '{threshold_level}'. Choose from {sorted(TARGET_FPRS.keys())}."
        )
    bundle = load_anomaly_artifact(artifact_path, expected_sha256=expected_sha256)
    thresholds = bundle.get("thresholds") or {}
    if threshold_level not in thresholds:
        raise AnomalyPipelineError(f"Calibrated threshold '{threshold_level}' missing from artifact.")
    threshold_value = float(thresholds[threshold_level]["threshold"])

    work_df = raw_df.copy()
    if bundle.get("dataset_id") == "nsl_kdd" and NSLKDDAdapter._is_headerless_nsl_kdd(work_df):
        work_df = NSLKDDAdapter.assign_headerless_columns(work_df, has_header=False)
    else:
        work_df.columns = [str(c).strip() for c in work_df.columns]

    expected_features = list(bundle["features"])
    missing = [f for f in expected_features if f not in work_df.columns]
    if missing:
        raise AnomalyPipelineError(f"Input data missing required feature(s): {missing[:5]}")

    X_input = work_df[expected_features].copy()
    for col in bundle.get("numeric_columns", []):
        if col in X_input.columns:
            X_input[col] = pd.to_numeric(X_input[col], errors="coerce")
    for col in bundle.get("categorical_columns", []):
        if col in X_input.columns:
            X_input[col] = X_input[col].fillna("__missing__").astype(str).str.strip()

    t_start = time.perf_counter()
    X_proc = bundle["preprocessor"].transform(X_input)
    scores = -bundle["estimator"].decision_function(X_proc)
    inf_duration_s = float(time.perf_counter() - t_start)

    decisions = ["anomalous" if float(s) > threshold_value else "normal" for s in scores]
    anomalous_count = sum(1 for d in decisions if d == "anomalous")

    return {
        "experimental_status": EXPERIMENTAL_STATUS_LABEL,
        "algorithm": bundle["algorithm"],
        "model_version": bundle["model_version"],
        "dataset_id": bundle["dataset_id"],
        "schema_version": bundle["schema_version"],
        "threshold_level": threshold_level,
        "threshold_value": threshold_value,
        "total_rows": int(len(decisions)),
        "anomalous_count": anomalous_count,
        "normal_count": int(len(decisions) - anomalous_count),
        "inference_duration_s": inf_duration_s,
        "predictions": [
            {"row_index": idx, "decision": dec, "anomaly_score": float(sc)}
            for idx, (dec, sc) in enumerate(zip(decisions, scores))
        ],
    }
