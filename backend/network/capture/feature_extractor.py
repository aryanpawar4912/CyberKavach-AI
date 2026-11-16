"""
Feature Extractor for CyberKavach AI Live Network Monitoring (Stage 4.2).

Extracts the eight benchmark CICIDS2017 feature fields from aggregated FlowRecord
objects in the exact order, types, and units required by the authentic CICIDS2017
Random Forest benchmark model (backend/trained_models/random_forest_1.joblib).

Feature Specification:
----------------------
1. Destination Port: int64 (Responder transport port; 0 for ICMP)
2. Flow Duration: float64 (Total flow elapsed time in microseconds, 0.0 for N <= 1)
3. Total Fwd Packets: int64 (Packet count in forward/initiator direction)
4. Total Backward Packets: int64 (Packet count in backward/responder direction)
5. Total Length of Fwd Packets: float64 (Sum of forward IP packet lengths in bytes)
6. Flow IAT Mean: float64 (Mean packet inter-arrival time in microseconds, 0.0 for N <= 1)
7. Init Win Bytes Fwd: int64 (Initial forward TCP window advertisement in bytes, 0 for UDP/ICMP)
8. SYN Flag Count: int64 (Count of packets carrying the TCP SYN control flag, 0 for UDP/ICMP)

Strict Isolation:
-----------------
This module strictly computes feature representations. It does NOT invoke ML models,
does NOT write detection records to the database, and does NOT initiate REST or UI events.
"""

from typing import Any, Dict, List, Sequence, Union
import numpy as np
import pandas as pd

from .flow_table import FlowRecord

BENCHMARK_8_FEATURES: List[str] = [
    'Destination Port',
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Flow IAT Mean',
    'Init Win Bytes Fwd',
    'SYN Flag Count',
]


class FeatureExtractor:
    """Extracts benchmark features from FlowRecord instances."""

    @staticmethod
    def extract_flow_features(flow: FlowRecord) -> Dict[str, Union[int, float]]:
        """
        Extract the 8 benchmark features from a single FlowRecord.
        Returns a dict mapping feature names to their numeric values.
        """
        n_packets = flow.fwd_packets + flow.bwd_packets

        # 1. Destination Port
        dst_port = int(flow.responder_port)

        # 2. Flow Duration
        if n_packets <= 1 or flow.last_seen <= flow.first_seen:
            flow_duration_us = 0.0
        else:
            flow_duration_us = float(max(0.0, (flow.last_seen - flow.first_seen) * 1_000_000.0))

        # 3. Total Fwd Packets
        total_fwd_pkts = int(flow.fwd_packets)

        # 4. Total Backward Packets
        total_bwd_pkts = int(flow.bwd_packets)

        # 5. Total Length of Fwd Packets (bytes)
        total_len_fwd_pkts = float(max(0, flow.fwd_bytes))

                # 6. Flow IAT Mean
        # CICFlowMeter definition: mean inter‑arrival time across the entire flow (both directions).
        # Use sorted timestamps to handle out‑of‑order arrivals.
        if n_packets > 1:
            sorted_ts = sorted(flow.packet_timestamps)
            diffs = [sorted_ts[i] - sorted_ts[i-1] for i in range(1, len(sorted_ts))]
            # Guard against negative diffs (should not happen after sorting)
            diffs = [d for d in diffs if d >= 0]
            if diffs:
                iat_mean_us = float(sum(diffs) / len(diffs) * 1_000_000.0)
            else:
                iat_mean_us = 0.0
        else:
            iat_mean_us = 0.0

        # CICFlowMeter definition: mean of all consecutive inter-arrival times across the
        # combined packet sequence, in microseconds.
        # Mathematically equivalent to: (t_last - t_first) / (N - 1)   [telescoping sum]
        # This holds for in-order and out-of-order arrivals as long as first/last timestamps
        # are the true minimum/maximum observed packet times.
        # The FlowTable guards last_seen via max() so retrograde Scapy timestamps cannot
        # cause last_seen < first_seen. The result is clamped to 0.0 defensively.
        if n_packets > 1 and flow.last_seen > flow.first_seen:
            iat_mean_us = float(max(0.0, (flow.last_seen - flow.first_seen) / (n_packets - 1) * 1_000_000.0))
        else:
            iat_mean_us = 0.0

        # 7. Init Win Bytes Fwd
        # Initial TCP window size from first forward packet (0 for UDP/ICMP)
        if flow.protocol == 6:
            init_win_bytes_fwd = int(flow.init_win_bytes_fwd)
        else:
            init_win_bytes_fwd = 0

        # 8. SYN Flag Count
        # Count of packets with TCP SYN flag set (0 for UDP/ICMP)
        if flow.protocol == 6:
            syn_flag_count = int(flow.syn_flags)
        else:
            syn_flag_count = 0

        return {
            'Destination Port': dst_port,
            'Flow Duration': flow_duration_us,
            'Total Fwd Packets': total_fwd_pkts,
            'Total Backward Packets': total_bwd_pkts,
            'Total Length of Fwd Packets': total_len_fwd_pkts,
            'Flow IAT Mean': iat_mean_us,
            'Init Win Bytes Fwd': init_win_bytes_fwd,
            'SYN Flag Count': syn_flag_count,
        }

    @classmethod
    def extract_flow_metadata(cls, flow: FlowRecord) -> Dict[str, Any]:
        """
        Extract flow identification metadata alongside the 8 benchmark features.
        Useful for logging, debugging, and future flow inspection.
        """
        features = cls.extract_flow_features(flow)
        meta = {
            'flow_id': flow.flow_id,
            'initiator_ip': flow.initiator_ip,
            'initiator_port': flow.initiator_port,
            'responder_ip': flow.responder_ip,
            'responder_port': flow.responder_port,
            'protocol': flow.protocol,
            'protocol_name': flow.protocol_name,
            'first_seen': flow.first_seen,
            'last_seen': flow.last_seen,
            'total_packets': flow.total_packets,
            'total_bytes': flow.total_bytes,
            'is_terminated': flow.is_terminated,
            'features': features,
        }
        return meta

    @classmethod
    def to_dataframe(cls, flows: Sequence[FlowRecord]) -> pd.DataFrame:
        """
        Convert a sequence of FlowRecords into a pandas DataFrame strictly containing
        the 8 benchmark features in the exact required order and types.
        """
        if not flows:
            return pd.DataFrame(columns=BENCHMARK_8_FEATURES)

        rows = [cls.extract_flow_features(f) for f in flows]
        df = pd.DataFrame(rows, columns=BENCHMARK_8_FEATURES)

        # Enforce exact numeric types
        df['Destination Port'] = df['Destination Port'].astype(np.int64)
        df['Flow Duration'] = df['Flow Duration'].astype(np.float64)
        df['Total Fwd Packets'] = df['Total Fwd Packets'].astype(np.int64)
        df['Total Backward Packets'] = df['Total Backward Packets'].astype(np.int64)
        df['Total Length of Fwd Packets'] = df['Total Length of Fwd Packets'].astype(np.float64)
        df['Flow IAT Mean'] = df['Flow IAT Mean'].astype(np.float64)
        df['Init Win Bytes Fwd'] = df['Init Win Bytes Fwd'].astype(np.int64)
        df['SYN Flag Count'] = df['SYN Flag Count'].astype(np.int64)

        return df
