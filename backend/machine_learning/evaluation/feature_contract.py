"""
Feature contract specification and parsing for CyberKavach AI (Phase 5.2).

Enforces the exact 8-feature schema required by the Random Forest benchmark model:
1. Destination Port: int64 [0, 65535]
2. Flow Duration: float64
3. Total Fwd Packets: int64 [>= 0]
4. Total Backward Packets: int64 [>= 0]
5. Total Length of Fwd Packets: float64 [>= 0.0]
6. Flow IAT Mean: float64
7. Init Win Bytes Fwd: int64 [-1, 65535] (Legitimate -1 sentinel preserved)
8. SYN Flag Count: int64 [>= 0]
"""

import math
from typing import Dict, List, Sequence, Tuple, Union

BENCHMARK_8_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Flow IAT Mean",
    "Init Win Bytes Fwd",
    "SYN Flag Count",
]

# Alternate CSV header variants mapped to canonical feature name
HEADER_SYNONYMS: Dict[str, str] = {
    "destination port": "Destination Port",
    "flow duration": "Flow Duration",
    "total fwd packets": "Total Fwd Packets",
    "total backward packets": "Total Backward Packets",
    "total length of fwd packets": "Total Length of Fwd Packets",
    "flow iat mean": "Flow IAT Mean",
    "init win bytes fwd": "Init Win Bytes Fwd",
    "init_win_bytes_forward": "Init Win Bytes Fwd",
    "syn flag count": "SYN Flag Count",
}

# Features that represent discrete integer counts or ports
INTEGER_FEATURES: Sequence[str] = [
    "Destination Port",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Init Win Bytes Fwd",
    "SYN Flag Count",
]


def resolve_feature_column_index(header: Sequence[str]) -> Dict[str, int]:
    """Map canonical benchmark feature names to their 0-based column indices in a CSV header."""
    clean_header = [str(col).strip().lower() for col in header]
    idx_map: Dict[str, int] = {}

    for idx, col_name in enumerate(clean_header):
        if col_name in HEADER_SYNONYMS:
            canonical = HEADER_SYNONYMS[col_name]
            idx_map[canonical] = idx

    missing = [f for f in BENCHMARK_8_FEATURES if f not in idx_map]
    if missing:
        raise KeyError(f"CSV header is missing required benchmark feature(s): {missing}")

    return idx_map


def parse_canonical_feature(name: str, raw_val: Union[str, int, float]) -> float:
    """
    Parse a single raw feature value into its canonical numeric representation.
    Validates range and rejects NaN / infinite values. Preserves -1 sentinel.
    """
    if raw_val is None:
        raise ValueError(f"Feature '{name}' is None.")

    val_str = str(raw_val).strip()
    if val_str == "" or val_str.lower() == "nan":
        raise ValueError(f"Feature '{name}' contains empty or NaN value.")

    try:
        val = float(val_str)
    except ValueError as exc:
        raise ValueError(f"Feature '{name}' has non-numeric value '{val_str}': {exc}") from exc

    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"Feature '{name}' contains NaN or infinite value: {val}")

    if name in INTEGER_FEATURES:
        int_val = int(round(val))
        if name == "Destination Port":
            if not (0 <= int_val <= 65535):
                raise ValueError(f"Destination Port {int_val} outside valid port range [0, 65535].")
        elif name == "Init Win Bytes Fwd":
            if not (-1 <= int_val <= 65535):
                raise ValueError(f"Init Win Bytes Fwd {int_val} outside valid range [-1, 65535].")
        elif int_val < 0:
            raise ValueError(f"Feature '{name}' has invalid negative count {int_val}.")
        return float(int_val)

    return val


def parse_and_validate_row(
    row: Sequence[str], col_indices: Dict[str, int]
) -> Tuple[float, ...]:
    """Extract and validate all 8 benchmark features in strict canonical order."""
    parsed: List[float] = []
    for feat_name in BENCHMARK_8_FEATURES:
        idx = col_indices[feat_name]
        if idx >= len(row):
            raise IndexError(f"Column index {idx} for '{feat_name}' exceeds row length {len(row)}.")
        parsed.append(parse_canonical_feature(feat_name, row[idx]))

    return tuple(parsed)
