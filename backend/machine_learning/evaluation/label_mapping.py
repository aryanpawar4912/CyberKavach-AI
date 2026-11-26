"""
Evaluation-only label mapping module for CyberKavach AI (Phase 5.2).

Strictly isolates evaluation taxonomy from production inference pipeline.
Target classes:
- BENIGN
- BruteForce (FTP-Patator, SSH-Patator, Web Attack Brute Force)
- DDoS
- PortScan

Excluded classes:
- Bot, DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest,
  Heartbleed, Web Attack XSS, Web Attack SQL Injection, Infiltration,
  and any unrecognized labels.
"""

from typing import Dict, Optional, Set

TARGET_CLASSES: Set[str] = {"BENIGN", "BruteForce", "DDoS", "PortScan"}

# Exact raw string mappings
# Note: Web Attack Brute Force in the raw CSV contains byte sequence \xef\xbf\xbd
# which decodes to Unicode U+FFFD (replacement character \ufffd).
# We support exact matches for both raw decoded variants and standard spacing.
EXACT_RAW_MAPPING: Dict[str, str] = {
    "BENIGN": "BENIGN",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Web Attack \ufffd Brute Force": "BruteForce",
    "Web Attack  Brute Force": "BruteForce",
    "Web Attack - Brute Force": "BruteForce",
    "Web Attack Brute Force": "BruteForce",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
}

EXPLICIT_EXCLUDED_LABELS: Set[str] = {
    "Bot",
    "DoS Hulk",
    "DoS GoldenEye",
    "DoS slowloris",
    "DoS Slowhttptest",
    "Heartbleed",
    "Infiltration",
    "Web Attack \ufffd XSS",
    "Web Attack  XSS",
    "Web Attack - XSS",
    "Web Attack XSS",
    "Web Attack \ufffd Sql Injection",
    "Web Attack  Sql Injection",
    "Web Attack - Sql Injection",
    "Web Attack Sql Injection",
    "Web Attack SQL Injection",
}


def normalize_raw_label(raw_label: str) -> str:
    """Strip leading/trailing whitespace without silent character deletion."""
    if raw_label is None:
        return ""
    return str(raw_label).strip()


def map_evaluation_label(raw_label: str) -> Optional[str]:
    """
    Map raw dataset label to one of the 4 benchmark evaluation target classes:
    ['BENIGN', 'BruteForce', 'DDoS', 'PortScan'].

    Returns the target class string if mapped, or None if the label is excluded
    or unrecognized.
    """
    clean = normalize_raw_label(raw_label)
    if not clean:
        return None

    # Check exact mapping dictionary
    if clean in EXACT_RAW_MAPPING:
        return EXACT_RAW_MAPPING[clean]

    # Explicitly excluded or unrecognized
    return None


def is_excluded_label(raw_label: str) -> bool:
    """Return True if label is explicitly in the exclusion list or unmapped."""
    return map_evaluation_label(raw_label) is None
