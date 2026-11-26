"""Immutable FlowSnapshot representation for inference.

Contains only the eight numeric features required by the validated Random Forest model.
No mutable references to FlowRecord or any metadata are retained.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional
import uuid

import pandas as pd

from .feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor
from machine_learning.inference_service import InferenceService, InferenceValidationError


@dataclass(frozen=True, slots=True)
class FlowSnapshot:
    """Immutable container of the eight inference features.

    The field names are deliberately snake_case; they map one‑to‑one to the
    canonical benchmark feature names defined in ``FeatureExtractor``.
    """

    destination_port: int
    flow_duration: float
    total_fwd_packets: int
    total_bwd_packets: int
    total_len_fwd_packets: float
    flow_iat_mean: float
    init_win_bytes_fwd: int
    syn_flag_count: int
    flow_uuid: Optional[uuid.UUID] = None

    @classmethod
    def from_copy(cls, raw_features: Dict[str, Any], flow_uuid: Optional[uuid.UUID] = None) -> "FlowSnapshot":
        """Create a snapshot from a detached feature dict.

        ``raw_features`` must already contain the eight benchmark features.
        Validation is performed via :class:`InferenceService` to ensure the
        same contract as live inference.  This method is safe to call without
        holding the :class:`FlowTable` lock because it operates on a plain
        dictionary that contains only scalar values.
        """
        # Validate using the same logic as InferenceService (instance method)
        svc = InferenceService()
        svc.validate_features(raw_features)

        # Map to dataclass fields preserving order
        return cls(
            destination_port=int(raw_features["Destination Port"]),
            flow_duration=float(raw_features["Flow Duration"]),
            total_fwd_packets=int(raw_features["Total Fwd Packets"]),
            total_bwd_packets=int(raw_features["Total Backward Packets"]),
            total_len_fwd_packets=float(raw_features["Total Length of Fwd Packets"]),
            flow_iat_mean=float(raw_features["Flow IAT Mean"]),
            init_win_bytes_fwd=int(raw_features["Init Win Bytes Fwd"]),
            syn_flag_count=int(raw_features["SYN Flag Count"]),
            flow_uuid=flow_uuid,
        )


    def to_dataframe(self) -> pd.DataFrame:
        """Return a one‑row DataFrame compatible with InferenceService.

        Column order follows ``BENCHMARK_8_FEATURES`` exactly, preserving
        independent column dtypes (integers and floats).
        """
        data = {
            "Destination Port": pd.Series([int(self.destination_port)], dtype=object),
            "Flow Duration": pd.Series([float(self.flow_duration)], dtype=float),
            "Total Fwd Packets": pd.Series([int(self.total_fwd_packets)], dtype=object),
            "Total Backward Packets": pd.Series([int(self.total_bwd_packets)], dtype=object),
            "Total Length of Fwd Packets": pd.Series([float(self.total_len_fwd_packets)], dtype=float),
            "Flow IAT Mean": pd.Series([float(self.flow_iat_mean)], dtype=float),
            "Init Win Bytes Fwd": pd.Series([int(self.init_win_bytes_fwd)], dtype=object),
            "SYN Flag Count": pd.Series([int(self.syn_flag_count)], dtype=object),
        }
        return pd.DataFrame(data, columns=BENCHMARK_8_FEATURES)
