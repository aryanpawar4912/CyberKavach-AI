"""
Dataset-Specific Comparative Evaluation Suite for CyberKavach AI (P2).

Benchmarks Decision Tree, Random Forest, Calibrated SVM, and Neural Network (MLP)
independently on each supported dataset schema:
- CICIDS2017 (using group-aware or stratified splits; never mixing schemas)
- NSL-KDD (supporting explicit official KDDTrain+ / KDDTest+ splits)
- UNSW-NB15 (supporting explicit official train/test splits and target modes)

Never mixes schemas into a single feature matrix and never tunes on the test partition.
"""

from __future__ import annotations

import time
import warnings
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.exceptions import ConvergenceWarning
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
import scipy.sparse

from datasets.adapters_registry import get_adapter
from machine_learning.pipeline import (
    _compute_benign_fpr,
    _compute_roc_auc,
    build_model_instance,
)

DEFAULT_BENCHMARK_ALGORITHMS: Tuple[str, ...] = (
    "decision_tree",
    "random_forest",
    "svm",
    "mlp",
)


def _prepare_split_from_adapter(
    df_train: pd.DataFrame,
    df_test: Optional[pd.DataFrame],
    dataset_type: str,
    target_mode: Optional[str] = None,
    cicids_mode: str = "benchmark_8",
    test_size: float = 0.2,
    random_state: int = 42,
    use_group_split_for_cicids: bool = True,
) -> Dict[str, Any]:
    """Adapt and split dataset(s) without train/test leakage."""
    adapter = get_adapter(dataset_type)
    extract_kwargs: Dict[str, Any] = {"drop_unmapped_labels": True}
    if dataset_type == "unsw_nb15" and target_mode:
        extract_kwargs["target_mode"] = target_mode
    elif dataset_type == "cicids2017":
        extract_kwargs["mode"] = cicids_mode

    train_res = adapter.extract(df_train, **extract_kwargs)
    if train_res.normalized_labels is None:
        raise ValueError(f"Training dataset for '{dataset_type}' has no target labels.")

    if df_test is not None:
        test_res = adapter.extract(df_test, **extract_kwargs)
        if test_res.normalized_labels is None:
            raise ValueError(f"Test dataset for '{dataset_type}' has no target labels.")
        return {
            "X_train_raw": train_res.features,
            "y_train": train_res.normalized_labels.astype(str),
            "X_test_raw": test_res.features,
            "y_test": test_res.normalized_labels.astype(str),
            "numeric_cols": list(train_res.numeric_columns),
            "categorical_cols": list(train_res.categorical_columns),
            "schema_version": train_res.schema_version,
            "split_strategy": "official_explicit_train_test",
        }

    X_all = train_res.features
    y_all = train_res.normalized_labels.astype(str)

    if dataset_type == "cicids2017" and use_group_split_for_cicids and len(X_all) >= 10:
        # Group by exact feature vector to prevent duplicate-group leakage
        group_keys = pd.util.hash_pandas_object(X_all.fillna(-999999), index=False).to_numpy()
        unique_groups = len(np.unique(group_keys))
        if unique_groups >= 5:
            gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
            train_idx, test_idx = next(gss.split(X_all, y_all, groups=group_keys))
            y_tr = y_all.iloc[train_idx].reset_index(drop=True)
            y_te = y_all.iloc[test_idx].reset_index(drop=True)
            if y_tr.nunique() >= 2 and y_te.nunique() >= 2 and y_tr.value_counts().min() >= 2:
                return {
                    "X_train_raw": X_all.iloc[train_idx].reset_index(drop=True),
                    "y_train": y_tr,
                    "X_test_raw": X_all.iloc[test_idx].reset_index(drop=True),
                    "y_test": y_te,
                    "numeric_cols": list(train_res.numeric_columns),
                    "categorical_cols": list(train_res.categorical_columns),
                    "schema_version": train_res.schema_version,
                    "split_strategy": "group_shuffle_split",
                }

    X_tr, X_te, y_tr, y_te = train_test_split(
        X_all,
        y_all,
        test_size=test_size,
        random_state=random_state,
        stratify=y_all if y_all.nunique() > 1 else None,
    )
    return {
        "X_train_raw": X_tr.reset_index(drop=True),
        "y_train": y_tr.reset_index(drop=True),
        "X_test_raw": X_te.reset_index(drop=True),
        "y_test": y_te.reset_index(drop=True),
        "numeric_cols": list(train_res.numeric_columns),
        "categorical_cols": list(train_res.categorical_columns),
        "schema_version": train_res.schema_version,
        "split_strategy": "stratified_holdout",
    }


def run_comparative_evaluation(
    df_train: pd.DataFrame,
    dataset_type: str,
    df_test: Optional[pd.DataFrame] = None,
    target_mode: Optional[str] = None,
    cicids_mode: str = "benchmark_8",
    algorithms: Sequence[str] = DEFAULT_BENCHMARK_ALGORITHMS,
    hyperparams_by_algo: Optional[Dict[str, Dict[str, Any]]] = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Run comparable held-out evaluation for multiple algorithms on a single dataset schema.
    Returns structured comparison metrics without persisting artifacts or modifying production state.
    """
    split_data = _prepare_split_from_adapter(
        df_train=df_train,
        df_test=df_test,
        dataset_type=dataset_type,
        target_mode=target_mode,
        cicids_mode=cicids_mode,
        test_size=test_size,
        random_state=random_state,
    )

    X_train_raw = split_data["X_train_raw"]
    y_train = split_data["y_train"]
    X_test_raw = split_data["X_test_raw"]
    y_test = split_data["y_test"]
    numeric_cols = split_data["numeric_cols"]
    categorical_cols = split_data["categorical_cols"]

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", SimpleImputer(strategy="median"), numeric_cols),
            (
                "cat",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="constant", fill_value="__missing__")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore", dtype=float)),
                    ]
                ),
                categorical_cols,
            ),
        ]
    )
    X_train_proc = preprocessor.fit_transform(X_train_raw)
    X_test_proc = preprocessor.transform(X_test_raw)

    scaler = StandardScaler(with_mean=False)
    X_train_scaled = scaler.fit_transform(X_train_proc)
    X_test_scaled = scaler.transform(X_test_proc)

    labels_sorted = sorted(set(y_train.unique()) | set(y_test.unique()))
    min_train_count = int(y_train.value_counts().min())
    results: Dict[str, Dict[str, Any]] = {}

    for algo in algorithms:
        algo_params = (hyperparams_by_algo or {}).get(algo)
        clf = build_model_instance(algo, hyperparams=algo_params, min_class_count=min_train_count)

        t_train_start = time.perf_counter()
        conv_warnings: List[str] = []
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConvergenceWarning)
            clf.fit(X_train_scaled, y_train)
            for w in caught:
                if issubclass(w.category, ConvergenceWarning):
                    conv_warnings.append(str(w.message))
        train_dur = float(time.perf_counter() - t_train_start)

        t_inf_start = time.perf_counter()
        y_pred = clf.predict(X_test_scaled)
        inf_dur = float(time.perf_counter() - t_inf_start)

        converged = len(conv_warnings) == 0
        if algo == "mlp" and hasattr(clf, "n_iter_") and hasattr(clf, "max_iter"):
            if clf.n_iter_ >= clf.max_iter and not getattr(clf, "early_stopping", False):
                converged = False

        results[algo] = {
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "balanced_accuracy": float(balanced_accuracy_score(y_test, y_pred)),
            "macro_precision": float(precision_score(y_test, y_pred, average="macro", zero_division=0)),
            "macro_recall": float(recall_score(y_test, y_pred, average="macro", zero_division=0)),
            "macro_f1": float(f1_score(y_test, y_pred, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(y_test, y_pred, average="weighted", zero_division=0)),
            "benign_fpr": _compute_benign_fpr(y_test, y_pred),
            "roc_auc": _compute_roc_auc(clf, X_test_scaled, y_test, labels_sorted),
            "confusion_matrix": confusion_matrix(y_test, y_pred, labels=labels_sorted).tolist(),
            "per_class": classification_report(
                y_test, y_pred, labels=labels_sorted, output_dict=True, zero_division=0
            ),
            "training_duration_s": train_dur,
            "inference_duration_s": inf_dur,
            "converged": converged,
            "convergence_warnings": conv_warnings,
            "supports_predict_proba": hasattr(clf, "predict_proba"),
        }

    return {
        "dataset_type": dataset_type,
        "schema_version": split_data["schema_version"],
        "split_strategy": split_data["split_strategy"],
        "train_rows": int(len(X_train_raw)),
        "test_rows": int(len(X_test_raw)),
        "train_class_distribution": {str(k): int(v) for k, v in y_train.value_counts().to_dict().items()},
        "test_class_distribution": {str(k): int(v) for k, v in y_test.value_counts().to_dict().items()},
        "labels": labels_sorted,
        "models": results,
    }
