import pandas as pd
import numpy as np

CICIDS_KEY_COLS = {'destination port', 'flow duration', 'total fwd packets', 'total backward packets', 'label'}
NSL_KDD_KEY_COLS = {'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'class', 'label'}
UNSW_KEY_COLS = {'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'attack_cat', 'label'}

def detect_schema(columns):
    lowered = {c.strip().lower() for c in columns}
    if len(lowered.intersection(CICIDS_KEY_COLS)) >= 3:
        return 'cicids2017'
    if len(lowered.intersection(NSL_KDD_KEY_COLS)) >= 3:
        return 'nsl_kdd'
    if len(lowered.intersection(UNSW_KEY_COLS)) >= 3:
        return 'unsw_nb15'
    return 'generic'


def validate_and_adapt_dataset(df, dataset_type=None, **kwargs):
    """
    Validate and adapt a DataFrame using the P1 Multi-Dataset Adapter Registry.

    Returns (schema_type, extraction_result_or_none, validation_summary_dict).
    Raises ValueError if an explicit `dataset_type` fails validation or if
    `strict_schema=True` and the dataset cannot be reliably identified.
    """
    from .adapters_registry import (
        ADAPTER_REGISTRY,
        get_adapter,
        identify_dataset_adapter,
    )

    strict_schema = bool(kwargs.pop('strict_schema', False))
    explicit_type = str(dataset_type).strip().lower() if dataset_type else None

    if explicit_type:
        if explicit_type == 'generic':
            return 'generic', None, {
                'dataset_id': 'generic',
                'schema_version': 'generic-v1',
                'identified_by': 'explicit_selection',
                'is_valid': True,
                'warnings': ['Explicitly registered as generic network flow CSV; official benchmark adapter not applied.'],
                'errors': [],
            }
        adapter = get_adapter(explicit_type)
        extraction = adapter.extract(df, **kwargs)
        return adapter.dataset_id, extraction, {
            'dataset_id': extraction.dataset_id,
            'schema_version': extraction.schema_version,
            'identified_by': 'explicit_selection',
            'is_valid': True,
            'warnings': list(extraction.validation_warnings),
            'errors': [],
            'row_counts': dict(extraction.row_counts),
            'excluded_columns': list(extraction.excluded_columns),
            'provenance': dict(extraction.provenance),
        }

    detected_id, confidence, reasons = identify_dataset_adapter(df)
    if detected_id and detected_id in ADAPTER_REGISTRY:
        adapter = ADAPTER_REGISTRY[detected_id]
        validation = adapter.validate(df, **kwargs)
        if validation.is_valid:
            extraction = adapter.extract(df, **kwargs)
            return adapter.dataset_id, extraction, {
                'dataset_id': extraction.dataset_id,
                'schema_version': extraction.schema_version,
                'identified_by': 'auto_detection',
                'confidence': confidence,
                'reasons': reasons,
                'is_valid': True,
                'warnings': list(extraction.validation_warnings),
                'errors': [],
                'row_counts': dict(extraction.row_counts),
                'excluded_columns': list(extraction.excluded_columns),
                'provenance': dict(extraction.provenance),
            }

    if strict_schema:
        raise ValueError(
            'Dataset schema could not be reliably identified. '
            'Please specify dataset_type explicitly (cicids2017, nsl_kdd, unsw_nb15, or generic).'
        )

    return 'generic', None, {
        'dataset_id': 'generic',
        'schema_version': 'generic-v1',
        'identified_by': 'fallback',
        'confidence': 0.0,
        'is_valid': True,
        'warnings': [
            'Dataset did not match CICIDS2017, NSL-KDD, or UNSW-NB15 official schemas; stored as generic.'
        ],
        'errors': [],
    }

def find_label_column(df):
    candidates = ['label', 'class', 'attack_cat', 'target', 'category', 'status']
    for c in df.columns:
        if c.strip().lower() in candidates:
            return c
    return None

def preprocess_dataframe(df, max_rows=50000):
    """
    Safely preprocess network dataset:
    - Limit rows to prevent memory pressure
    - Strip column whitespace
    - Fill/drop infinities and NaNs
    - Separate features and target
    """
    if len(df) > max_rows:
        df = df.sample(n=max_rows, random_state=42)

    df = df.copy()
    df.columns = [c.strip() for c in df.columns]

    # Replace inf with nan
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    label_col = find_label_column(df)
    labels = None
    if label_col:
        raw_labels = df[label_col]
        label_text = raw_labels.astype("string").str.strip()
        valid_mask = raw_labels.notna() & label_text.notna() & label_text.ne("")
        df = df.loc[valid_mask].reset_index(drop=True)
        labels = label_text.loc[valid_mask].astype(str).reset_index(drop=True)
        features = df.drop(columns=[label_col])
    else:
        features = df

    numeric_cols = features.select_dtypes(include=[np.number]).columns.tolist()
    categorical_cols = [
        column for column in features.columns if column not in numeric_cols
    ]
    numeric_features = features[numeric_cols].fillna(0)
    if categorical_cols:
        categorical_features = pd.get_dummies(
            features[categorical_cols].fillna('__missing__').astype(str),
            prefix=categorical_cols,
            dtype=float,
        )
        features = pd.concat([numeric_features, categorical_features], axis=1)
    else:
        features = numeric_features

    return features, labels, label_col
