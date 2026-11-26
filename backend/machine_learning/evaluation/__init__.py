"""
CyberKavach AI Offline Evaluation Preparation Package (Phase 5.2).

Provides reproducible data pipeline utilities for evaluation dataset preparation,
feature vector fingerprinting, conflict detection, and group-based splitting.
"""

from .label_mapping import (
    map_evaluation_label,
    is_excluded_label,
    TARGET_CLASSES,
    normalize_raw_label,
)
from .feature_contract import (
    BENCHMARK_8_FEATURES,
    resolve_feature_column_index,
    parse_and_validate_row,
    parse_canonical_feature,
)
from .fingerprinting import (
    compute_feature_fingerprint,
    compute_canonical_string,
    canonicalize_feature_token,
)
from .grouping import (
    FeatureGroup,
    FeatureGroupAccumulator,
)
from .splitter import (
    SplitPartition,
    SplitResult,
    split_feature_groups,
)

__all__ = [
    "map_evaluation_label",
    "is_excluded_label",
    "TARGET_CLASSES",
    "normalize_raw_label",
    "BENCHMARK_8_FEATURES",
    "resolve_feature_column_index",
    "parse_and_validate_row",
    "parse_canonical_feature",
    "compute_feature_fingerprint",
    "compute_canonical_string",
    "canonicalize_feature_token",
    "FeatureGroup",
    "FeatureGroupAccumulator",
    "SplitPartition",
    "SplitResult",
    "split_feature_groups",
]
