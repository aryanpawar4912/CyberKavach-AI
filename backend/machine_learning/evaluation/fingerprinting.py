"""
Deterministic feature-vector fingerprinting for CyberKavach AI (Phase 5.2).

Produces a collision-resistant SHA-256 digest of the 8 benchmark features:
- Equivalence: 1, 1.0, 1.000 produce identical canonical representations.
- Distinction: Different numbers produce distinct hashes.
- Sentinel preservation: -1 is preserved and distinguished from 0.
- Labels are strictly excluded from the fingerprint.
"""

import hashlib
from typing import Sequence
from .feature_contract import INTEGER_FEATURES, BENCHMARK_8_FEATURES


def canonicalize_feature_token(feat_name: str, val: float) -> str:
    """
    Convert a numeric feature into a canonical string token.
    Integer features: formatted as exact decimal integer string (e.g. '80', '-1').
    Float features: formatted using exact IEEE 754 float hex representation
    (e.g. float(1.0).hex() == float(1.000).hex() == '0x1.0000000000000p+0').
    """
    if feat_name in INTEGER_FEATURES:
        return str(int(round(val)))
    return float(val).hex()


def compute_canonical_string(features: Sequence[float]) -> str:
    """Construct the canonical piped token representation for the 8 features."""
    if len(features) != len(BENCHMARK_8_FEATURES):
        raise ValueError(
            f"Expected {len(BENCHMARK_8_FEATURES)} features, got {len(features)}."
        )

    tokens = [
        canonicalize_feature_token(name, val)
        for name, val in zip(BENCHMARK_8_FEATURES, features)
    ]
    return "|".join(tokens)


def compute_feature_fingerprint(features: Sequence[float]) -> str:
    """
    Compute a deterministic SHA-256 hex digest for an 8-feature vector.
    Labels are not included, enabling detection of identical inputs with conflicting labels.
    """
    canonical_str = compute_canonical_string(features)
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
