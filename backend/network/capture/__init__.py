"""
CyberKavach AI Network Capture Package (Stage 4.2).

Provides foundational real-time network capture, bidirectional flow aggregation,
and benchmark 8-feature extraction.
"""

from .flow_table import FlowRecord, FlowTable
from .feature_extractor import FeatureExtractor, BENCHMARK_8_FEATURES
from .packet_capture import (
    PacketCaptureEngine,
    PacketCaptureError,
    CapturePermissionError,
    InterfaceNotFoundError,
    NpcapNotAvailableError,
)

__all__ = [
    'FlowRecord',
    'FlowTable',
    'FeatureExtractor',
    'BENCHMARK_8_FEATURES',
    'PacketCaptureEngine',
    'PacketCaptureError',
    'CapturePermissionError',
    'InterfaceNotFoundError',
    'NpcapNotAvailableError',
]
