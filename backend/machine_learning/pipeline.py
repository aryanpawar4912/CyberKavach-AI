import math
import os
import uuid
import joblib
import numpy as np
import pandas as pd
from django.conf import settings
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import LinearSVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import GaussianNB
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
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

# Import helper to locate label column
from datasets.adapters import find_label_column



def build_model_instance(model_name, hyperparams=None):
    """Return a scikit‑learn estimator for the requested ``model_name``.

    ``hyperparams`` must be a dict (or ``None``). Unknown ``model_name`` raises ``ValueError``.
    Each provided hyper‑parameter is validated against the estimator's accepted params.
    """
    if hyperparams is None:
        hyperparams = {}
    if not isinstance(hyperparams, dict):
        raise ValueError('hyperparams must be a dict if provided')
    # Helper to validate hyperparams against estimator class
    def _validate(cls, defaults):
        # Merge defaults with provided hyperparams for validation
        all_params = {**defaults, **hyperparams}
        # Instantiate with defaults only to retrieve allowed param names
        temp = cls(**defaults)
        valid = set(temp.get_params().keys())
        for key in hyperparams:
            if key not in valid:
                raise ValueError(f'Invalid hyperparameter "{key}" for model "{model_name}"')
        return cls(**all_params)
    if model_name == 'decision_tree':
        defaults = {'max_depth': 12, 'random_state': 42}
        return _validate(DecisionTreeClassifier, defaults)
    elif model_name == 'svm':
        defaults = {'max_iter': 2000, 'random_state': 42, 'dual': 'auto'}
        return _validate(LinearSVC, defaults)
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


def predict_with_artifact(artifact_path, raw_df, return_confidence=False):
    """Load a saved artifact and predict on a raw input DataFrame.

    Parameters
    ----------
    artifact_path: str – path to a joblib bundle created by ``train_threat_model``.
    raw_df: pandas.DataFrame – raw (unprocessed) data rows.
    return_confidence: bool – if True, also return a list of confidence scores
        (maximum class probability) when the model supports ``predict_proba``.
        If the estimator lacks probability support, ``None`` is returned for the
        confidence list.

    Returns
    -------
    np.ndarray – predicted class labels, or ``(predictions, confidences)`` when
    ``return_confidence`` is True.
    """
    # Load artifact components
    bundle = joblib.load(artifact_path)
    model = bundle['model']
    scaler = bundle['scaler']
    preprocessor = bundle.get('preprocessor')
    if preprocessor is None:
        raise KeyError('Artifact missing required preprocessor. It may have been created with an older version of the pipeline.')

    # Work on a copy of raw_df to avoid mutating caller's data
    raw_df = raw_df.copy()
    raw_df.columns = [c.strip() for c in raw_df.columns]
    # Replace infinities with NaN (handles positive/negative infinity)
    raw_df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Remove ground‑truth label column if present – training excluded it
    label_col = find_label_column(raw_df)
    if label_col:
        raw_df = raw_df.drop(columns=[label_col])

    expected_features = bundle.get('features')
    if expected_features:
        expected_stripped = [str(f).strip() for f in expected_features]
        missing = [f for f in expected_stripped if f not in raw_df.columns]
        if missing:
            raise KeyError(f'Input data missing required feature(s): {", ".join(missing[:5])}')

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



def train_threat_model(dataset, model_name='random_forest', test_size=0.2, random_state=42, hyperparams=None):
    """Train a model on a given ``Dataset``.

    Parameters
    ----------
    dataset: Dataset model instance – must have a ``file`` field pointing to a CSV.
    model_name: str – one of the supported model identifiers.
    test_size: float – proportion of data reserved for validation (default 0.2).
    random_state: int – RNG seed for reproducible splits.
    hyperparams: dict or None – optional hyper‑parameters passed to the model factory.

    Returns
    -------
    dict – contains all evaluation metrics, artifact metadata and model version.
    """
    # Load a controlled sample of rows; limited to 25k for memory safety
    df = pd.read_csv(dataset.file.path, nrows=25000)
    df.columns = [c.strip() for c in df.columns]

    # Replace infinite values with NaN (does not affect source CSV)
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Identify label column and separate features/labels
    label_col = find_label_column(df)

    if label_col:
        raw_labels = df[label_col]
        label_text = raw_labels.astype("string").str.strip()

        X_raw = df.drop(columns=[label_col])
    else:
        raw_labels = None
        label_text = None
        X_raw = df

    if label_text is None:
        raise ValueError(
            "This dataset has no supported ground-truth label column."
        )

    # Remove original missing, empty, and whitespace-only labels.
    valid_rows = (
        raw_labels.notna()
        & label_text.notna()
        & label_text.ne("")
    )

    # Keep feature and label rows aligned.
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

    # Determine column types based on training data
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
    clf = build_model_instance(model_name, hyperparams=hyperparams)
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

    # Train the model
    clf.fit(X_train_scaled, y_train)
    # Predictions on held‑out test set.
    y_pred = clf.predict(X_test_scaled)

    # ---- Evaluation -------------------------------------------------------
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, average='weighted', zero_division=0))
    rec = float(recall_score(y_test, y_pred, average='weighted', zero_division=0))
    f1 = float(f1_score(y_test, y_pred, average='weighted', zero_division=0))
    cm_array = confusion_matrix(y_test, y_pred, labels=sorted(np.unique(y)))
    cm = cm_array.tolist()

    # Macro one‑vs‑rest false‑positive rate.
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
    per_class_metrics = classification_report(
        y_test,
        y_pred,
        labels=sorted(np.unique(y)),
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
    elif hasattr(clf, 'coef_'):
        coef_mean = np.mean(np.abs(clf.coef_), axis=0)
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

    model_bundle = {
        'model': clf,
        'scaler': scaler,
        'preprocessor': preprocessor,
        'features': features_used,
        'classes': sorted([str(c) for c in np.unique(y)]),
        'model_name': model_name,
        'hyperparameters': hyperparams or {},
    }
    joblib.dump(model_bundle, artifact_path)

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
        'model_version': model_version,
        'evaluation_type': 'held_out_test',
        'evaluation_timestamp': timezone.now(),
    }
