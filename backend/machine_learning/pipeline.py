import hashlib
import math
import os
import time
import uuid
import warnings
import joblib
import numpy as np
import pandas as pd
from django.conf import settings
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.neural_network import MLPClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import GaussianNB
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)
from django.utils import timezone
# Updated imports for preprocessing
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder
import scipy.sparse

# Import helper to locate label column and P1 dataset adapters
from datasets.adapters import find_label_column, validate_and_adapt_dataset
from datasets.adapters_registry import NSLKDDAdapter


def compute_file_sha256(path):
    """Compute SHA-256 hex digest of an artifact file on disk."""
    hasher = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest().lower()



def build_model_instance(model_name, hyperparams=None, min_class_count=None):
    """Return a scikit‑learn estimator for the requested ``model_name``.

    ``hyperparams`` must be a dict (or ``None``). Unknown ``model_name`` raises ``ValueError``.
    Each provided hyper‑parameter is validated against the estimator's accepted params.
    """
    if hyperparams is None:
        hyperparams = {}
    if not isinstance(hyperparams, dict):
        raise ValueError('hyperparams must be a dict if provided')
    # Helper to validate hyperparams against estimator class
    def _validate(cls, defaults, extra_params=None):
        params = dict(extra_params if extra_params is not None else hyperparams)
        all_params = {**defaults, **params}
        temp = cls(**defaults)
        valid = set(temp.get_params().keys())
        for key in params:
            if key not in valid:
                raise ValueError(f'Invalid hyperparameter "{key}" for model "{model_name}"')
        return cls(**all_params)
    if model_name == 'decision_tree':
        defaults = {'max_depth': 12, 'random_state': 42}
        return _validate(DecisionTreeClassifier, defaults)
    elif model_name == 'svm':
        cal_method = hyperparams.get('calibration_method', 'sigmoid')
        if cal_method not in ('sigmoid', 'isotonic'):
            raise ValueError('calibration_method must be "sigmoid" or "isotonic".')
        requested_cv = hyperparams.get('cv', 3)
        if min_class_count is not None:
            if min_class_count < 2:
                raise ValueError('Calibrated SVM requires at least 2 training samples per class.')
            cv_folds = max(2, min(int(requested_cv), int(min_class_count)))
        else:
            cv_folds = max(2, int(requested_cv))
        svc_params = {k: v for k, v in hyperparams.items() if k not in ('calibration_method', 'cv')}
        defaults = {'max_iter': 2000, 'random_state': 42, 'dual': 'auto'}
        base_svc = _validate(LinearSVC, defaults, extra_params=svc_params)
        return CalibratedClassifierCV(estimator=base_svc, method=cal_method, cv=cv_folds)
    elif model_name == 'mlp':
        defaults = {
            'hidden_layer_sizes': (128, 64),
            'activation': 'relu',
            'solver': 'adam',
            'early_stopping': True,
            'max_iter': 100,
            'random_state': 42,
        }
        return _validate(MLPClassifier, defaults)
    elif model_name == 'knn':
        defaults = {'n_neighbors': 5, 'weights': 'uniform', 'n_jobs': -1}
        return _validate(KNeighborsClassifier, defaults)
    elif model_name == 'logistic_regression':
        defaults = {'max_iter': 1000, 'random_state': 42}
        return _validate(LogisticRegression, defaults)
    elif model_name == 'naive_bayes':
        if hyperparams:
            raise ValueError('GaussianNB does not accept hyperparameters')
        return GaussianNB()
    elif model_name == 'random_forest':
        defaults = {'n_estimators': 50, 'max_depth': 12, 'random_state': 42, 'n_jobs': -1}
        return _validate(RandomForestClassifier, defaults)
    else:
        raise ValueError(f'Unsupported model_name: {model_name}')


# Supported live benchmark specifications
VALIDATED_LIVE_BENCHMARK_MODEL = 'random_forest'
VALIDATED_LIVE_TARGET_CLASSES = ['BENIGN', 'BruteForce', 'DDoS', 'PortScan']
VALIDATED_LIVE_FEATURES = [
    'Destination Port',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Flow IAT Mean',
    'Init Win Bytes Fwd',
    'SYN Flag Count',
]


def is_live_monitoring_eligible(artifact_path):
    """Verify whether a model artifact is authorized and eligible for live network monitoring.

    Only the authentic CICIDS2017 8-feature Random Forest benchmark model is authorized.
    Synthetic unit-test models (e.g. 2-feature toys) and unsupported architectures are rejected.

    Returns
    -------
    tuple(bool, str) – (is_eligible, reason)
    """
    if not artifact_path or not os.path.isfile(artifact_path):
        return False, 'Artifact path does not exist on disk.'

    try:
        bundle = joblib.load(artifact_path)
    except Exception as exc:
        return False, f'Failed to load artifact: {exc}'

    if not isinstance(bundle, dict):
        return False, 'Artifact must be a valid dictionary bundle.'

    model_name = bundle.get('model_name')
    if model_name != VALIDATED_LIVE_BENCHMARK_MODEL:
        return False, f"Model architecture '{model_name}' is not authorized for live monitoring. Only '{VALIDATED_LIVE_BENCHMARK_MODEL}' is supported."

    features = bundle.get('features')
    if not features:
        return False, 'Artifact is missing feature schema definitions.'
    features_stripped = [str(f).strip() for f in features]
    expected_stripped = [str(f).strip() for f in VALIDATED_LIVE_FEATURES]
    if features_stripped != expected_stripped:
        return False, 'Feature schema does not match the validated 8-feature CICIDS2017 live benchmark.'

    classes = bundle.get('classes')
    if not classes:
        return False, 'Artifact is missing target classes.'
    classes_sorted = sorted([str(c).strip() for c in classes])
    expected_classes_sorted = sorted([str(c).strip() for c in VALIDATED_LIVE_TARGET_CLASSES])
    if classes_sorted != expected_classes_sorted:
        return False, 'Class labels do not match validated CICIDS2017 attack taxonomy.'

    # Check scaler compatibility
    scaler = bundle.get('scaler')
    if scaler is None:
        return False, 'Artifact is missing scaler.'
    if hasattr(scaler, 'n_features_in_') and scaler.n_features_in_ != len(VALIDATED_LIVE_FEATURES):
        return False, f'Scaler dimensionality ({scaler.n_features_in_}) does not match expected {len(VALIDATED_LIVE_FEATURES)} features.'

    return True, 'Model artifact is verified and eligible for live network monitoring.'


def predict_with_artifact(artifact_path, raw_df, return_confidence=False, expected_sha256=None):
    """Load a saved artifact and predict on a raw input DataFrame.

    Supports both modern artifacts (equipped with a ``ColumnTransformer`` preprocessor)
    and the legacy 8-feature benchmark Random Forest artifact via an exact-schema compatibility adapter.

    Parameters
    ----------
    artifact_path: str – path to a joblib bundle.
    raw_df: pandas.DataFrame – raw data rows.
    return_confidence: bool – if True, also return a list of confidence scores
        (maximum class probability) when the model supports ``predict_proba``.
        If the estimator lacks probability support, ``None`` is returned for the
        confidence list.
    expected_sha256: str or None – when provided, verify artifact SHA-256 before loading.

    Returns
    -------
    np.ndarray – predicted class labels, or ``(predictions, confidences)`` when
    ``return_confidence`` is True.
    """
    from .path_guard import ArtifactPathError, validate_approved_artifact_path

    try:
        validate_approved_artifact_path(artifact_path)
    except ArtifactPathError as exc:
        raise ValueError(str(exc)) from exc

    if expected_sha256:
        actual_sha256 = compute_file_sha256(artifact_path)
        if actual_sha256 != str(expected_sha256).strip().lower():
            raise ValueError(
                f'Artifact SHA-256 integrity mismatch: expected {expected_sha256}, got {actual_sha256}.'
            )

    # Load artifact components
    bundle = joblib.load(artifact_path)
    model = bundle['model']
    scaler = bundle['scaler']
    preprocessor = bundle.get('preprocessor')

    # Work on a copy of raw_df to avoid mutating caller's data
    raw_df = raw_df.copy()
    if bundle.get('dataset_id') == 'nsl_kdd' and NSLKDDAdapter._is_headerless_nsl_kdd(raw_df):
        raw_df = NSLKDDAdapter.assign_headerless_columns(raw_df, has_header=False)
    else:
        raw_df.columns = [c.strip() for c in raw_df.columns]

    # Remove ground-truth label column and any excluded/leakage columns if present
    for col in list(bundle.get('excluded_columns') or []):
        if col in raw_df.columns:
            raw_df = raw_df.drop(columns=[col])
    target_col = bundle.get('target_column')
    if target_col and target_col in raw_df.columns:
        raw_df = raw_df.drop(columns=[target_col])
    label_col = find_label_column(raw_df)
    if label_col:
        raw_df = raw_df.drop(columns=[label_col])

    expected_features = bundle.get('features')
    if expected_features:
        expected_stripped = [str(f).strip() for f in expected_features]
        missing = [f for f in expected_stripped if f not in raw_df.columns]
        if missing:
            raise KeyError(f'Input data missing required feature(s): {", ".join(missing[:5])}')
        if preprocessor is not None:
            raw_df = raw_df[expected_stripped].copy()

    # -------------------------------------------------------------------------
    # Backward-compatible adapter for legacy artifacts without ColumnTransformer
    # -------------------------------------------------------------------------
    if preprocessor is None:
        # Validate that scaler and feature semantics can be strictly verified
        if scaler is None:
            raise KeyError('Artifact missing both preprocessor and scaler. It cannot be used for inference.')
        if not expected_features:
            raise KeyError('Legacy artifact missing feature schema. Feature semantics cannot be validated.')

        expected_stripped = [str(f).strip() for f in expected_features]

        # Verify scaler feature dimensionality
        if hasattr(scaler, 'n_features_in_') and scaler.n_features_in_ != len(expected_stripped):
            raise ValueError(
                f'Scaler dimensionality mismatch: scaler expected {scaler.n_features_in_} features, '
                f'but artifact specifies {len(expected_stripped)}.'
            )

        # Verify scaler feature names if recorded
        if hasattr(scaler, 'feature_names_in_') and scaler.feature_names_in_ is not None:
            scaler_names = [str(f).strip() for f in scaler.feature_names_in_]
            if scaler_names != expected_stripped:
                raise ValueError(
                    f'Scaler feature names do not match expected artifact features: '
                    f'expected {expected_stripped}, got {scaler_names}.'
                )

        # Verify model feature dimensionality
        if hasattr(model, 'n_features_in_') and model.n_features_in_ != len(expected_stripped):
            raise ValueError(
                f'Model dimensionality mismatch: estimator expected {model.n_features_in_} features, '
                f'but artifact specifies {len(expected_stripped)}.'
            )

        # Select exact features in exact expected order
        X_selected = raw_df[expected_stripped].copy()

        # Reject missing, NaN, or infinite values (never silently fabricate values)
        for col in expected_stripped:
            series = X_selected[col]
            # Check for non-numeric types
            try:
                numeric_series = pd.to_numeric(series, errors='raise')
            except (ValueError, TypeError):
                raise ValueError(f"Input feature '{col}' contains non-numeric values.")

            if numeric_series.isna().any():
                raise ValueError(f"Input feature '{col}' contains missing or NaN values.")

            if np.isinf(numeric_series).any():
                raise ValueError(f"Input feature '{col}' contains infinite values.")

            X_selected[col] = numeric_series

        # Scale using the verified scaler
        X_scaled = scaler.transform(X_selected)

        # Validate that scaled matrix contains only finite values
        if not np.isfinite(X_scaled).all():
            raise ValueError('Non-finite values detected in X_scaled after scaling (legacy prediction).')

        # Generate predictions
        predictions = model.predict(X_scaled)

        if return_confidence:
            if hasattr(model, 'predict_proba'):
                probs = model.predict_proba(X_scaled)
                confidences = [float(np.max(p)) for p in probs]
            else:
                confidences = None
            return predictions, confidences
        else:
            return predictions

    # -------------------------------------------------------------------------
    # Modern preprocessing path for artifacts with ColumnTransformer
    # -------------------------------------------------------------------------
    # Replace infinities with NaN (handled by modern imputer)
    raw_df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Apply the same preprocessing used during training (without re‑fitting)
    X_processed = preprocessor.transform(raw_df)

    # Convert to dense for GaussianNB if needed (memory‑safe)
    if isinstance(model, GaussianNB) and scipy.sparse.issparse(X_processed):
        rows, cols = X_processed.shape
        itemsize = X_processed.dtype.itemsize
        bytes_needed = rows * cols * itemsize
        if bytes_needed > 200_000_000:
            raise MemoryError(f'GaussianNB requires dense data; conversion would need ~{bytes_needed/1e6:.1f} MB which exceeds the safety limit.')
        X_processed = X_processed.toarray()

    # Scale using the saved scaler (compatible with sparse matrices)
    X_scaled = scaler.transform(X_processed)

    # Validate that scaled matrix contains only finite values
    if scipy.sparse.issparse(X_scaled):
        if not np.isfinite(X_scaled.data).all():
            raise ValueError('Non-finite values detected in X_scaled after scaling (prediction).')
    else:
        if not np.isfinite(X_scaled).all():
            raise ValueError('Non-finite values detected in X_scaled after scaling (prediction).')

    # Generate predictions
    predictions = model.predict(X_scaled)

    if return_confidence:
        if hasattr(model, 'predict_proba'):
            probs = model.predict_proba(X_scaled)
            confidences = [float(np.max(p)) for p in probs]
        else:
            confidences = None
        return predictions, confidences
    else:
        return predictions



def _compute_benign_fpr(y_true, y_pred):
    """Compute false-positive rate on Normal/BENIGN traffic when such a class exists."""
    labels_lower = {str(lbl).strip().lower(): str(lbl) for lbl in set(y_true) | set(y_pred)}
    benign_label = labels_lower.get('benign') or labels_lower.get('normal') or labels_lower.get('0')
    if not benign_label:
        return None
    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)
    is_benign = (y_true_arr == benign_label)
    total_benign = int(np.sum(is_benign))
    if total_benign == 0:
        return None
    false_alarms = int(np.sum(is_benign & (y_pred_arr != benign_label)))
    return float(false_alarms / total_benign)


def _compute_roc_auc(clf, X_test, y_test, classes_sorted):
    """Compute ROC-AUC safely when predict_proba is available and all classes appear in y_test."""
    if not hasattr(clf, 'predict_proba'):
        return None
    unique_test = set(np.unique(y_test))
    if len(unique_test) < 2:
        return None
    try:
        probs = clf.predict_proba(X_test)
        clf_classes = [str(c) for c in clf.classes_]
        if set(clf_classes) != set(str(c) for c in unique_test):
            return None
        if len(clf_classes) == 2:
            pos_idx = 1 if clf_classes[1] in ('Attack', '1') or clf_classes[0].lower() in ('benign', 'normal', '0') else 1
            y_bin = (np.asarray(y_test).astype(str) == clf_classes[pos_idx]).astype(int)
            return float(roc_auc_score(y_bin, probs[:, pos_idx]))
        return float(roc_auc_score(y_test, probs, labels=clf_classes, multi_class='ovr', average='macro'))
    except Exception:
        return None


def train_threat_model(
    dataset,
    model_name='random_forest',
    test_size=0.2,
    random_state=42,
    hyperparams=None,
    dataset_type=None,
    target_mode=None,
    cicids_mode='benchmark_8',
):
    """Train a model on a given ``Dataset``.

    Integrates P1 dataset adapters for CICIDS2017, NSL-KDD, and UNSW-NB15 while
    preserving backward compatibility for generic labeled CSVs.
    """
    # Load a controlled sample of rows; limited to 25k for memory safety
    df = pd.read_csv(dataset.file.path, nrows=25000)

    effective_dataset_type = (dataset_type or getattr(dataset, 'schema_type', None) or 'generic').strip().lower()
    dataset_schema_version = 'generic-v1'
    effective_target_mode = target_mode or ''
    adapter_warnings = []
    excluded_columns = []
    target_column_name = None
    explicit_numeric_cols = None
    explicit_categorical_cols = None
    adapter_provenance = {'source_type': 'dataset_batch', 'provenance_status': 'provisional'}

    use_p1_adapter = effective_dataset_type in ('nsl_kdd', 'unsw_nb15', 'cicids2017')
    if use_p1_adapter:
        adapter_kwargs = {'strict_schema': False, 'drop_unmapped_labels': False}
        if effective_dataset_type == 'unsw_nb15':
            if not effective_target_mode:
                cols_lower = {str(c).strip().lower() for c in df.columns}
                effective_target_mode = 'attack_cat' if 'attack_cat' in cols_lower else 'label'
            adapter_kwargs['target_mode'] = effective_target_mode
        elif effective_dataset_type == 'cicids2017':
            adapter_kwargs['mode'] = cicids_mode
            effective_target_mode = 'multiclass_4'

        try:
            resolved_type, extraction, _ = validate_and_adapt_dataset(
                df,
                dataset_type=effective_dataset_type,
                **adapter_kwargs,
            )
        except ValueError:
            if effective_dataset_type == 'cicids2017' and not dataset_type:
                # Backward-compatible fallback for minimal test CSVs auto-tagged as cicids2017
                extraction = None
                resolved_type = 'generic'
            else:
                raise

        if extraction is not None:
            effective_dataset_type = resolved_type
            dataset_schema_version = extraction.schema_version
            adapter_warnings.extend(extraction.validation_warnings)
            excluded_columns = list(extraction.excluded_columns)
            target_column_name = extraction.target_column
            adapter_provenance = dict(extraction.provenance)

            if extraction.normalized_labels is None:
                raise ValueError('This dataset has no supported ground-truth label column.')

            valid_rows = extraction.normalized_labels.notna()
            X_raw = extraction.features.loc[valid_rows].reset_index(drop=True)
            y = extraction.normalized_labels.loc[valid_rows].astype(str).reset_index(drop=True)
            explicit_numeric_cols = list(extraction.numeric_columns)
            explicit_categorical_cols = list(extraction.categorical_columns)
        else:
            use_p1_adapter = False

    if not use_p1_adapter:
        df.columns = [c.strip() for c in df.columns]
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        label_col = find_label_column(df)
        if label_col:
            raw_labels = df[label_col]
            label_text = raw_labels.astype("string").str.strip()
            X_raw = df.drop(columns=[label_col])
            target_column_name = label_col
        else:
            raw_labels = None
            label_text = None
            X_raw = df

        if label_text is None:
            raise ValueError(
                "This dataset has no supported ground-truth label column."
            )

        valid_rows = (
            raw_labels.notna()
            & label_text.notna()
            & label_text.ne("")
        )
        X_raw = X_raw.loc[valid_rows].reset_index(drop=True)
        y = label_text.loc[valid_rows].astype(str).reset_index(drop=True)

    # Basic class‑count sanity checks.
    class_counts = y.value_counts()
    if len(class_counts) < 2:
        raise ValueError('At least two labelled classes are required for supervised training.')
    if class_counts.min() < 2:
        raise ValueError('Each labelled class must contain at least two rows for a held‑out evaluation.')

    # Ensure enough rows for the requested test split.
    test_rows = math.ceil(len(X_raw) * test_size)
    if test_rows < len(class_counts) or len(X_raw) - test_rows < len(class_counts):
        raise ValueError('The labeled dataset is too small to hold out examples for every class.')

    # Split before any preprocessing to avoid leakage
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X_raw,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y if len(np.unique(y)) > 1 else None,
    )

    # Determine column types based on adapter metadata or training data
    if explicit_numeric_cols is not None and explicit_categorical_cols is not None:
        numeric_cols = [c for c in explicit_numeric_cols if c in X_train_raw.columns]
        categorical_cols = [c for c in explicit_categorical_cols if c in X_train_raw.columns]
    else:
        numeric_cols = X_train_raw.select_dtypes(include=[np.number]).columns.tolist()
        categorical_cols = [c for c in X_train_raw.columns if c not in numeric_cols]

    # Build preprocessing pipeline (fit on training data only)
    numeric_transformer = SimpleImputer(strategy='median')
    categorical_transformer = Pipeline(
        steps=[
            ('imputer', SimpleImputer(strategy='constant', fill_value='__missing__')),
            ('onehot', OneHotEncoder(handle_unknown='ignore', dtype=float)),
        ]
    )
    preprocessor = ColumnTransformer(
        transformers=[
            ('num', numeric_transformer, numeric_cols),
            ('cat', categorical_transformer, categorical_cols),
        ]
    )
    # Fit preprocessing on training data
    X_train_processed = preprocessor.fit_transform(X_train_raw)
    X_test_processed = preprocessor.transform(X_test_raw)

    # Scaling – fit only on training data (compatible with sparse matrices)
    scaler = StandardScaler(with_mean=False)
    X_train_scaled = scaler.fit_transform(X_train_processed)
    X_test_scaled = scaler.transform(X_test_processed)
    # Validate that scaled matrices contain only finite values
    def _ensure_finite(matrix, name):
        if scipy.sparse.issparse(matrix):
            if not np.isfinite(matrix.data).all():
                raise ValueError(f'Non-finite values detected in {name} after scaling.')
        else:
            if not np.isfinite(matrix).all():
                raise ValueError(f'Non-finite values detected in {name} after scaling.')
    _ensure_finite(X_train_scaled, 'X_train_scaled')
    _ensure_finite(X_test_scaled, 'X_test_scaled')

    # Build and train the requested model.
    min_train_count = int(y_train.value_counts().min())
    clf = build_model_instance(model_name, hyperparams=hyperparams, min_class_count=min_train_count)
    # Convert to dense for GaussianNB if needed (memory‑safe)
    if model_name == 'naive_bayes':
        for name, mat in [('X_train_scaled', X_train_scaled), ('X_test_scaled', X_test_scaled)]:
            if scipy.sparse.issparse(mat):
                rows, cols = mat.shape
                itemsize = mat.dtype.itemsize
                bytes_needed = rows * cols * itemsize
                if bytes_needed > 200_000_000:
                    raise MemoryError(f'GaussianNB requires dense data; conversion of {name} would need ~{bytes_needed/1e6:.1f} MB exceeding safety limit.')
                if name == 'X_train_scaled':
                    X_train_scaled = mat.toarray()
                else:
                    X_test_scaled = mat.toarray()

    # Train the model while capturing convergence warnings honestly
    t_train_start = time.perf_counter()
    convergence_warnings = []
    with warnings.catch_warnings(record=True) as caught_warnings:
        warnings.simplefilter('always', ConvergenceWarning)
        clf.fit(X_train_scaled, y_train)
        for w in caught_warnings:
            if issubclass(w.category, ConvergenceWarning):
                convergence_warnings.append(str(w.message))
    training_duration_s = float(time.perf_counter() - t_train_start)

    converged = len(convergence_warnings) == 0
    if model_name == 'mlp' and hasattr(clf, 'n_iter_') and hasattr(clf, 'max_iter'):
        if clf.n_iter_ >= clf.max_iter and not getattr(clf, 'early_stopping', False):
            converged = False
        if not converged and not convergence_warnings:
            convergence_warnings.append(
                f'MLPClassifier reached max_iter={clf.max_iter} without full convergence.'
            )

    # Predictions on held-out test set.
    t_inf_start = time.perf_counter()
    y_pred = clf.predict(X_test_scaled)
    inference_duration_s = float(time.perf_counter() - t_inf_start)

    # ---- Evaluation -------------------------------------------------------
    labels_sorted = sorted(np.unique(y))
    acc = float(accuracy_score(y_test, y_pred))
    bal_acc = float(balanced_accuracy_score(y_test, y_pred))
    macro_prec = float(precision_score(y_test, y_pred, average='macro', zero_division=0))
    macro_rec = float(recall_score(y_test, y_pred, average='macro', zero_division=0))
    macro_f1 = float(f1_score(y_test, y_pred, average='macro', zero_division=0))
    prec = float(precision_score(y_test, y_pred, average='weighted', zero_division=0))
    rec = float(recall_score(y_test, y_pred, average='weighted', zero_division=0))
    f1 = float(f1_score(y_test, y_pred, average='weighted', zero_division=0))
    cm_array = confusion_matrix(y_test, y_pred, labels=labels_sorted)
    cm = cm_array.tolist()

    # Macro one-vs-rest false-positive rate.
    false_positive_rates = []
    for index in range(len(cm_array)):
        false_positives = cm_array[:, index].sum() - cm_array[index, index]
        true_negatives = cm_array.sum() - (
            cm_array[index, :].sum()
            + cm_array[:, index].sum()
            - cm_array[index, index]
        )
        denominator = false_positives + true_negatives
        if denominator:
            false_positive_rates.append(false_positives / denominator)
    fpr = float(np.mean(false_positive_rates)) if false_positive_rates else 0.0
    benign_fpr = _compute_benign_fpr(y_test, y_pred)
    roc_auc = _compute_roc_auc(clf, X_test_scaled, y_test, labels_sorted)
    per_class_metrics = classification_report(
        y_test,
        y_pred,
        labels=labels_sorted,
        output_dict=True,
        zero_division=0,
    )

    # Feature importance (if available).
    feature_importances = []
    if hasattr(clf, 'feature_importances_'):
        try:
            feature_names = preprocessor.get_feature_names_out()
        except AttributeError:
            feature_names = []
            if numeric_cols:
                feature_names.extend(numeric_cols)
            if categorical_cols:
                ohe = preprocessor.named_transformers_['cat'].named_steps['onehot']
                cat_features = ohe.get_feature_names_out(categorical_cols)
                feature_names.extend(cat_features)
        indices = np.argsort(clf.feature_importances_)[::-1][:15]
        for idx in indices:
            feature_importances.append({
                'feature': feature_names[idx] if idx < len(feature_names) else f'feature_{idx}',
                'importance': float(clf.feature_importances_[idx]),
            })
    elif hasattr(clf, 'coef_') or hasattr(clf, 'calibrated_classifiers_'):
        if hasattr(clf, 'coef_'):
            coef_mean = np.mean(np.abs(clf.coef_), axis=0)
        else:
            coefs = [
                np.mean(np.abs(cc.estimator.coef_), axis=0)
                for cc in clf.calibrated_classifiers_
                if hasattr(getattr(cc, 'estimator', None), 'coef_')
            ]
            coef_mean = np.mean(coefs, axis=0) if coefs else None
        if coef_mean is not None:
            indices = np.argsort(coef_mean)[::-1][:15]
            try:
                feature_names = preprocessor.get_feature_names_out()
            except AttributeError:
                feature_names = []
                if numeric_cols:
                    feature_names.extend(numeric_cols)
                if categorical_cols:
                    ohe = preprocessor.named_transformers_['cat'].named_steps['onehot']
                    cat_features = ohe.get_feature_names_out(categorical_cols)
                    feature_names.extend(cat_features)
            for idx in indices:
                feature_importances.append({
                    'feature': feature_names[idx] if idx < len(feature_names) else f'feature_{idx}',
                    'importance': float(coef_mean[idx]),
                })

    # Define features used (original raw columns before preprocessing)
    features_used = [str(column) for column in X_raw.columns]

    # ---- Artifact persistence -------------------------------------------
    os.makedirs(settings.MODELS_DIR, exist_ok=True)
    model_version = f'{model_name}-{uuid.uuid4().hex[:12]}'
    artifact_filename = f'{model_version}_{dataset.id}.joblib'
    artifact_path = os.path.join(settings.MODELS_DIR, artifact_filename)
    trained_ts = timezone.now()

    model_bundle = {
        'model': clf,
        'scaler': scaler,
        'preprocessor': preprocessor,
        'features': features_used,
        'numeric_columns': numeric_cols,
        'categorical_columns': categorical_cols,
        'excluded_columns': excluded_columns,
        'target_column': target_column_name,
        'classes': sorted([str(c) for c in np.unique(y)]),
        'model_name': model_name,
        'model_version': model_version,
        'dataset_id': effective_dataset_type,
        'schema_version': dataset_schema_version,
        'target_mode': effective_target_mode,
        'hyperparameters': hyperparams or {},
        'trained_at': trained_ts.isoformat(),
    }
    joblib.dump(model_bundle, artifact_path)
    artifact_sha256 = compute_file_sha256(artifact_path)

    raw_n_iter = getattr(clf, 'n_iter_', None)
    if raw_n_iter is None:
        n_iter_scalar = None
    elif isinstance(raw_n_iter, np.ndarray):
        n_iter_scalar = int(np.max(raw_n_iter)) if raw_n_iter.size > 0 else None
    else:
        n_iter_scalar = int(raw_n_iter)

    training_metadata = {
        'dataset_id': effective_dataset_type,
        'dataset_schema_version': dataset_schema_version,
        'target_mode': effective_target_mode,
        'train_rows': int(len(X_train_raw)),
        'test_rows': int(len(X_test_raw)),
        'class_distribution': {str(k): int(v) for k, v in class_counts.to_dict().items()},
        'balanced_accuracy': bal_acc,
        'macro_precision': macro_prec,
        'macro_recall': macro_rec,
        'macro_f1': macro_f1,
        'benign_false_positive_rate': benign_fpr,
        'roc_auc': roc_auc,
        'training_duration_s': training_duration_s,
        'inference_duration_s': inference_duration_s,
        'converged': converged,
        'n_iter': n_iter_scalar,
        'warnings': adapter_warnings + convergence_warnings,
        'provenance': adapter_provenance,
    }

    return {
        'accuracy': acc,
        'precision': prec,
        'recall': rec,
        'f1_score': f1,
        'false_positive_rate': fpr,
        'confusion_matrix': cm,
        'per_class_metrics': per_class_metrics,
        'feature_importance': feature_importances,
        'features_used': features_used,
        'target_classes': sorted([str(c) for c in np.unique(y)]),
        'artifact_path': artifact_path,
        'artifact_sha256': artifact_sha256,
        'dataset_schema_version': dataset_schema_version,
        'target_mode': effective_target_mode,
        'training_metadata': training_metadata,
        'model_version': model_version,
        'evaluation_type': 'held_out_test',
        'evaluation_timestamp': trained_ts,
    }
