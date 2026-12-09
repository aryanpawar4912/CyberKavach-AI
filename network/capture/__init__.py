"""Compatibility package exposing backend network capture module as top-level 'network.capture'.
This allows legacy test imports like `from network.capture.flow_table import FlowRecord, FlowTable`.
"""
from backend.network.capture.flow_table import FlowRecord, FlowTable  # noqa: F401
