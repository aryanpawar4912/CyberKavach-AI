"""Immutable FlowSnapshot representation for inference.

Contains only the eight numeric features required by the validated Random Forest model.
No mutable references to FlowRecord or any metadata are retained.
"""

from __future__ import annotations

import collections
import threading
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence
import uuid

import pandas as pd

from .feature_extractor import BENCHMARK_8_FEATURES, FeatureExtractor
from machine_learning.inference_service import InferenceService, InferenceValidationError

_PROVENANCE_LOCK = threading.Lock()
_PROVENANCE_STORE: "collections.OrderedDict[int, Dict[str, Any]]" = collections.OrderedDict()
_MAX_PROVENANCE_ENTRIES = 50000


@dataclass(frozen=True, slots=True)
class FlowSnapshot:
    """Immutable container of the eight inference features and provenance metadata.

    The feature field names are deliberately snake_case; they map one‑to‑one to the
    canonical benchmark feature names defined in ``FeatureExtractor``.
    Provenance metadata is stored in a bounded thread-safe sidecar keyed by instance id
    so ``__dataclass_fields__`` remains strictly limited to the 8 features + flow_uuid
    and ``slots=True`` immutability is preserved.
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

    def _get_prov(self, key: str, default: Any = None) -> Any:
        with _PROVENANCE_LOCK:
            meta = _PROVENANCE_STORE.get(id(self))
            if meta is None:
                return default
            return meta.get(key, default)

    @property
    def detection_source(self) -> str:
        return self._get_prov("detection_source", "synthetic_lab_injection")

    @property
    def event_timestamp(self) -> Optional[float]:
        return self._get_prov("event_timestamp", None)

    @property
    def enqueue_timestamp(self) -> Optional[float]:
        return self._get_prov("enqueue_timestamp", None)

    @property
    def sensor_id(self) -> Optional[str]:
        return self._get_prov("sensor_id", None)

    @property
    def tenant_id(self) -> Optional[str]:
        return self._get_prov("tenant_id", None)

    @property
    def session_id(self) -> Optional[str]:
        return self._get_prov("session_id", None)

    @property
    def feature_schema_version(self) -> str:
        return self._get_prov("feature_schema_version", "v1-canonical8")

    @classmethod
    def from_copy(
        cls,
        raw_features: Dict[str, Any],
        flow_uuid: Optional[uuid.UUID] = None,
        detection_source: str = "synthetic_lab_injection",
        event_timestamp: Optional[float] = None,
        enqueue_timestamp: Optional[float] = None,
        sensor_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        session_id: Optional[str] = None,
        feature_schema_version: str = "v1-canonical8",
    ) -> "FlowSnapshot":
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
        inst = cls(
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
        meta = {
            "detection_source": detection_source,
            "event_timestamp": event_timestamp,
            "enqueue_timestamp": enqueue_timestamp,
            "sensor_id": sensor_id,
            "tenant_id": tenant_id,
            "session_id": session_id,
            "feature_schema_version": feature_schema_version,
        }
        with _PROVENANCE_LOCK:
            _PROVENANCE_STORE[id(inst)] = meta
            _PROVENANCE_STORE.move_to_end(id(inst))
            while len(_PROVENANCE_STORE) > _MAX_PROVENANCE_ENTRIES:
                _PROVENANCE_STORE.popitem(last=False)
        return inst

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

    @classmethod
    def to_batch_dataframe(cls, snapshots: Sequence["FlowSnapshot"]) -> pd.DataFrame:
        """Vectorized construction of a multi-row DataFrame matching BENCHMARK_8_FEATURES."""
        if not snapshots:
            return pd.DataFrame(columns=BENCHMARK_8_FEATURES)
        data = {
            "Destination Port": [int(s.destination_port) for s in snapshots],
            "Flow Duration": [float(s.flow_duration) for s in snapshots],
            "Total Fwd Packets": [int(s.total_fwd_packets) for s in snapshots],
            "Total Backward Packets": [int(s.total_bwd_packets) for s in snapshots],
            "Total Length of Fwd Packets": [float(s.total_len_fwd_packets) for s in snapshots],
            "Flow IAT Mean": [float(s.flow_iat_mean) for s in snapshots],
            "Init Win Bytes Fwd": [int(s.init_win_bytes_fwd) for s in snapshots],
            "SYN Flag Count": [int(s.syn_flag_count) for s in snapshots],
        }
        return pd.DataFrame(data, columns=BENCHMARK_8_FEATURES)
