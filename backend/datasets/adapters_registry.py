"""
Multi-Dataset Adapter Registry for CyberKavach AI (P1 — Synopsis Alignment).

Provides schema-preserving, leakage-safe adapters for the three official
cybersecurity datasets specified in the VIT synopsis:
- CICIDS2017 (8-feature live/benchmark contract + explicit full-feature offline mode)
- NSL-KDD (headered CSV and official headerless KDDTrain+/KDDTest+ 41-feature files)
- UNSW-NB15 (official multiclass `attack_cat` and binary `label` schemas)

Design Guarantees:
- Incompatible datasets are NEVER forced into a single shared feature schema.
- NSL-KDD and UNSW-NB15 rows are NEVER routed into the pinned 8-feature CICIDS2017 Random Forest.
- Target leakage is prevented (e.g., NSL-KDD `difficulty_level` excluded; UNSW-NB15 `id`,
  and opposite target column excluded).
- Every adapter returns structured provenance, schema version, normalized labels, and warnings.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
import math
import numpy as np
import pandas as pd

from machine_learning.evaluation.feature_contract import (
    BENCHMARK_8_FEATURES,
    HEADER_SYNONYMS as CICIDS_HEADER_SYNONYMS,
)
from machine_learning.evaluation.label_mapping import (
    EXACT_RAW_MAPPING as CICIDS_CORE_LABEL_MAP,
)


# ---------------------------------------------------------------------------
# Structured Result Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AdapterValidationResult:
    """Validation outcome for a dataset against a specific adapter."""
    is_valid: bool
    dataset_id: str
    schema_version: str
    errors: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    detected_columns: Tuple[str, ...] = ()
    headerless_detected: bool = False


@dataclass
class AdapterExtractionResult:
    """Structured output returned by every dataset adapter."""
    dataset_id: str
    schema_version: str
    feature_columns: List[str]
    target_column: Optional[str]
    features: pd.DataFrame
    normalized_labels: Optional[pd.Series]
    raw_labels: Optional[pd.Series]
    row_counts: Dict[str, int]
    categorical_columns: List[str] = field(default_factory=list)
    numeric_columns: List[str] = field(default_factory=list)
    excluded_columns: List[str] = field(default_factory=list)
    validation_warnings: List[str] = field(default_factory=list)
    provenance: Dict[str, Any] = field(default_factory=dict)

    def to_metadata_dict(self) -> Dict[str, Any]:
        """Return JSON-serializable metadata summary without raw row payloads."""
        label_dist: Dict[str, int] = {}
        if self.normalized_labels is not None:
            counts = self.normalized_labels.value_counts(dropna=True).to_dict()
            label_dist = {str(k): int(v) for k, v in counts.items()}
        return {
            "dataset_id": self.dataset_id,
            "schema_version": self.schema_version,
            "feature_columns": list(self.feature_columns),
            "target_column": self.target_column,
            "row_counts": dict(self.row_counts),
            "categorical_columns": list(self.categorical_columns),
            "numeric_columns": list(self.numeric_columns),
            "excluded_columns": list(self.excluded_columns),
            "normalized_label_distribution": label_dist,
            "validation_warnings": list(self.validation_warnings),
            "provenance": dict(self.provenance),
        }


# ---------------------------------------------------------------------------
# Base Adapter Interface
# ---------------------------------------------------------------------------

class BaseDatasetAdapter(ABC):
    """Abstract base class for schema-preserving dataset adapters."""

    dataset_id: str = "base"
    schema_version: str = "1.0"
    supported_targets: Tuple[str, ...] = ()

    @abstractmethod
    def can_handle(self, df: pd.DataFrame) -> Tuple[bool, float, List[str]]:
        """Return (can_handle, confidence_score_0_to_1, reasons)."""

    @abstractmethod
    def validate(self, df: pd.DataFrame, **kwargs: Any) -> AdapterValidationResult:
        """Validate headers, column types, and structural integrity."""

    @abstractmethod
    def extract(self, df: pd.DataFrame, **kwargs: Any) -> AdapterExtractionResult:
        """Extract validated features, normalized target labels, and provenance."""

    @staticmethod
    def _clean_numeric_and_inf(df: pd.DataFrame) -> Tuple[pd.DataFrame, int]:
        """Replace +/-inf with NaN and return (cleaned_df, inf_count)."""
        cleaned = df.copy()
        num_cols = cleaned.select_dtypes(include=[np.number]).columns
        inf_count = 0
        if len(num_cols) > 0:
            inf_mask = np.isinf(cleaned[num_cols].to_numpy(dtype=float, copy=False))
            inf_count = int(np.sum(inf_mask))
            if inf_count > 0:
                cleaned[num_cols] = cleaned[num_cols].replace([np.inf, -np.inf], np.nan)
        return cleaned, inf_count


# ---------------------------------------------------------------------------
# 1. CICIDS2017 Adapter
# ---------------------------------------------------------------------------

CICIDS_EXTENDED_LABEL_MAP: Dict[str, str] = {
    **CICIDS_CORE_LABEL_MAP,
    "bot": "Bot",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "heartbleed": "Heartbleed",
    "infiltration": "Infiltration",
    "web attack \ufffd xss": "WebAttack",
    "web attack  xss": "WebAttack",
    "web attack - xss": "WebAttack",
    "web attack xss": "WebAttack",
    "web attack \ufffd sql injection": "WebAttack",
    "web attack  sql injection": "WebAttack",
    "web attack - sql injection": "WebAttack",
    "web attack sql injection": "WebAttack",
}

CICIDS_BENCHMARK_LOWER = {c.strip().lower() for c in BENCHMARK_8_FEATURES}
CICIDS_SIGNATURE_LOWER = {
    "destination port",
    "flow duration",
    "total fwd packets",
    "total backward packets",
    "total length of fwd packets",
    "flow iat mean",
    "init_win_bytes_forward",
    "init win bytes fwd",
    "syn flag count",
    "label",
}


class CICIDS2017Adapter(BaseDatasetAdapter):
    """
    Adapter for CICIDS2017 network flow CSVs.

    Modes:
    - 'benchmark_8' (default): Enforces the exact 8-feature live/benchmark contract
      compatible with the pinned Random Forest v2 artifact and maps the 4 core classes
      (BENIGN, BruteForce, DDoS, PortScan).
    - 'full_benchmark': Explicitly selected offline mode preserving all numeric flow
      features in the CICIDS2017 CSV (excluding metadata/identifier columns if present)
      and optionally mapping extended attack classes.
    """

    dataset_id = "cicids2017"
    schema_version = "cicids2017-v1"
    supported_targets = ("BENIGN", "BruteForce", "DDoS", "PortScan")

    METADATA_EXCLUDE_LOWER = {"flow id", "source ip", "src ip", "destination ip", "dst ip", "timestamp", "source port", "src port"}

    def can_handle(self, df: pd.DataFrame) -> Tuple[bool, float, List[str]]:
        cols_lower = {str(c).strip().lower() for c in df.columns}
        matches = cols_lower.intersection(CICIDS_SIGNATURE_LOWER)
        if len(matches) >= 5:
            return True, min(1.0, len(matches) / 8.0), [f"Matched {len(matches)} CICIDS2017 columns."]
        if {"destination port", "flow duration", "total fwd packets", "label"}.issubset(cols_lower):
            return True, 0.75, ["Matched core CICIDS2017 flow header subset."]
        return False, 0.0, []

    def _resolve_columns(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, str]]:
        renamed: Dict[str, str] = {}
        for col in df.columns:
            stripped = str(col).strip()
            lowered = stripped.lower()
            if lowered in CICIDS_HEADER_SYNONYMS:
                renamed[col] = CICIDS_HEADER_SYNONYMS[lowered]
            else:
                renamed[col] = stripped
        return df.rename(columns=renamed), renamed

    def validate(self, df: pd.DataFrame, mode: str = "benchmark_8", **kwargs: Any) -> AdapterValidationResult:
        if df is None or df.empty:
            return AdapterValidationResult(
                is_valid=False,
                dataset_id=self.dataset_id,
                schema_version=self.schema_version,
                errors=("Dataset is empty.",),
            )
        if mode not in ("benchmark_8", "full_benchmark"):
            return AdapterValidationResult(
                is_valid=False,
                dataset_id=self.dataset_id,
                schema_version=self.schema_version,
                errors=(f"Unsupported CICIDS2017 mode '{mode}'. Use 'benchmark_8' or 'full_benchmark'.",),
            )

        norm_df, _ = self._resolve_columns(df)
        cols = list(norm_df.columns)
        errors: List[str] = []
        warnings: List[str] = []

        if mode == "benchmark_8":
            missing = [f for f in BENCHMARK_8_FEATURES if f not in cols]
            if missing:
                errors.append(f"Missing required CICIDS2017 8-feature columns: {missing}")

        if "Label" not in cols and not any(c.lower() == "label" for c in cols):
            warnings.append("No 'Label' column present; dataset can only be used for unlabeled inference.")

        return AdapterValidationResult(
            is_valid=len(errors) == 0,
            dataset_id=self.dataset_id,
            schema_version=self.schema_version if mode == "benchmark_8" else "cicids2017-full-v1",
            errors=tuple(errors),
            warnings=tuple(warnings),
            detected_columns=tuple(cols),
        )

    def normalize_label(self, raw_label: Any, include_extended: bool = False) -> Optional[str]:
        if raw_label is None or (isinstance(raw_label, float) and math.isnan(raw_label)):
            return None
        text = str(raw_label).strip()
        if not text:
            return None
        if text in CICIDS_CORE_LABEL_MAP:
            return CICIDS_CORE_LABEL_MAP[text]
        lowered = text.lower()
        if lowered == "benign":
            return "BENIGN"
        if lowered == "bruteforce":
            return "BruteForce"
        if include_extended and lowered in CICIDS_EXTENDED_LABEL_MAP:
            return CICIDS_EXTENDED_LABEL_MAP[lowered]
        return None

    def extract(
        self,
        df: pd.DataFrame,
        mode: str = "benchmark_8",
        include_extended_labels: bool = False,
        drop_unmapped_labels: bool = False,
        **kwargs: Any,
    ) -> AdapterExtractionResult:
        validation = self.validate(df, mode=mode)
        if not validation.is_valid:
            raise ValueError("; ".join(validation.errors))

        work_df, _ = self._resolve_columns(df)
        work_df, inf_count = self._clean_numeric_and_inf(work_df)
        warnings = list(validation.warnings)
        if inf_count > 0:
            warnings.append(f"Replaced {inf_count} infinite numeric values with NaN.")

        label_col = next((c for c in work_df.columns if c.lower() == "label"), None)
        raw_labels = None
        norm_labels = None
        unmapped_count = 0

        if label_col is not None:
            raw_labels = work_df[label_col].astype("string").str.strip()
            norm_labels = raw_labels.apply(
                lambda val: self.normalize_label(val, include_extended=include_extended_labels)
            )
            unmapped_count = int((raw_labels.notna() & norm_labels.isna()).sum())
            if unmapped_count > 0:
                warnings.append(
                    f"{unmapped_count} rows had labels outside the active CICIDS2017 taxonomy."
                )
            if drop_unmapped_labels:
                keep_mask = norm_labels.notna()
                work_df = work_df.loc[keep_mask].reset_index(drop=True)
                raw_labels = raw_labels.loc[keep_mask].reset_index(drop=True)
                norm_labels = norm_labels.loc[keep_mask].reset_index(drop=True)

        if mode == "benchmark_8":
            feature_cols = list(BENCHMARK_8_FEATURES)
            excluded = [c for c in work_df.columns if c not in feature_cols and c != label_col]
        else:
            excluded = [
                c for c in work_df.columns
                if c == label_col or c.lower() in self.METADATA_EXCLUDE_LOWER
            ]
            feature_cols = [c for c in work_df.columns if c not in excluded]
            excluded = [c for c in excluded if c != label_col]

        features = work_df[feature_cols].copy()
        for col in feature_cols:
            features[col] = pd.to_numeric(features[col], errors="coerce")

        return AdapterExtractionResult(
            dataset_id=self.dataset_id,
            schema_version=validation.schema_version,
            feature_columns=feature_cols,
            target_column=label_col,
            features=features,
            normalized_labels=norm_labels,
            raw_labels=raw_labels,
            row_counts={
                "input_rows": int(len(df)),
                "output_rows": int(len(features)),
                "unmapped_label_rows": unmapped_count,
            },
            categorical_columns=[],
            numeric_columns=list(feature_cols),
            excluded_columns=excluded,
            validation_warnings=warnings,
            provenance={
                "source_type": "dataset_batch",
                "provenance_status": "provisional",
                "mode": mode,
                "benchmark_8_compatible": mode == "benchmark_8",
            },
        )


# ---------------------------------------------------------------------------
# 2. NSL-KDD Adapter
# ---------------------------------------------------------------------------

NSL_KDD_41_FEATURES: List[str] = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

NSL_KDD_CATEGORICAL_FEATURES: List[str] = ["protocol_type", "service", "flag"]
NSL_KDD_VALID_PROTOCOLS = {"tcp", "udp", "icmp"}
NSL_KDD_SUPERCLASSES = ("Normal", "DoS", "Probe", "R2L", "U2R")

NSL_KDD_LABEL_MAP: Dict[str, str] = {
    "normal": "Normal",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS",
    "processtable": "DoS", "mailbomb": "DoS", "worm": "DoS",
    # Probe
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",
    # R2L
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L", "warezclient": "R2L",
    "warezmaster": "R2L", "sendmail": "R2L", "named": "R2L",
    "snmpgetattack": "R2L", "snmpguess": "R2L", "xlock": "R2L",
    "xsnoop": "R2L", "httptunnel": "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "ps": "U2R", "sqlattack": "U2R", "xterm": "U2R",
    # Already-normalized superclasses
    "dos": "DoS", "probe": "Probe", "r2l": "R2L", "u2r": "U2R",
}


class NSLKDDAdapter(BaseDatasetAdapter):
    """
    Adapter for NSL-KDD datasets (headered CSV and official headerless KDDTrain+/KDDTest+).

    - Preserves all 41 canonical features including categoricals (protocol_type, service, flag).
    - Explicitly excludes optional `difficulty_level` (43rd column) from ML features.
    - Maps fine-grained attack names to the 5-class taxonomy: Normal, DoS, Probe, R2L, U2R.
    """

    dataset_id = "nsl_kdd"
    schema_version = "nsl-kdd-41-v1"
    supported_targets = NSL_KDD_SUPERCLASSES

    @staticmethod
    def _is_headerless_nsl_kdd(df: pd.DataFrame) -> bool:
        if df is None or df.empty:
            return False
        if len(df.columns) not in (42, 43):
            return False
        cols_lower = {str(c).strip().lower() for c in df.columns}
        if {"duration", "protocol_type", "service", "flag"}.issubset(cols_lower):
            return False
        # In headerless NSL-KDD, column 1 is protocol_type (tcp/udp/icmp)
        col1_first = str(df.columns[1]).strip().lower()
        row0_col1 = str(df.iloc[0, 1]).strip().lower() if len(df) > 0 else ""
        return col1_first in NSL_KDD_VALID_PROTOCOLS or row0_col1 in NSL_KDD_VALID_PROTOCOLS

    @classmethod
    def assign_headerless_columns(cls, df: pd.DataFrame, has_header: bool = False) -> pd.DataFrame:
        """Normalize a headerless 42- or 43-column NSL-KDD DataFrame without losing the first row."""
        if not has_header:
            # Reconstruct first row from current column names if pandas treated row 0 as header
            first_row_vals = [str(c) for c in df.columns]
            # Strip pandas '.1' disambiguation suffix if duplicate values appeared in row 0
            clean_first = []
            for idx, val in enumerate(first_row_vals):
                if "." in val and val.rsplit(".", 1)[-1].isdigit():
                    base = val.rsplit(".", 1)[0]
                    if idx not in (24, 25, 26, 27, 28, 29, 30, 33, 34, 35, 36, 37, 38, 39, 40):
                        clean_first.append(base)
                        continue
                clean_first.append(val)
            body = df.copy()
            if len(df.columns) == 42:
                col_names = NSL_KDD_41_FEATURES + ["label"]
            elif len(df.columns) == 43:
                col_names = NSL_KDD_41_FEATURES + ["label", "difficulty_level"]
            else:
                raise ValueError(f"Headerless NSL-KDD requires 42 or 43 columns, got {len(df.columns)}.")
            body.columns = col_names
            first_df = pd.DataFrame([clean_first], columns=col_names)
            combined = pd.concat([first_df, body], ignore_index=True)
            return combined
        work = df.copy()
        work.columns = [str(c).strip() for c in work.columns]
        return work

    def can_handle(self, df: pd.DataFrame) -> Tuple[bool, float, List[str]]:
        if df is None or df.empty:
            return False, 0.0, []
        cols_lower = {str(c).strip().lower() for c in df.columns}
        if {"duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes"}.issubset(cols_lower):
            return True, 1.0, ["Matched NSL-KDD named feature headers."]
        if self._is_headerless_nsl_kdd(df):
            return True, 0.95, [f"Matched headerless NSL-KDD {len(df.columns)}-column format."]
        return False, 0.0, []

    def validate(self, df: pd.DataFrame, **kwargs: Any) -> AdapterValidationResult:
        if df is None or df.empty:
            return AdapterValidationResult(
                is_valid=False,
                dataset_id=self.dataset_id,
                schema_version=self.schema_version,
                errors=("Dataset is empty.",),
            )
        headerless = self._is_headerless_nsl_kdd(df)
        errors: List[str] = []
        warnings: List[str] = []

        if headerless:
            work_df = self.assign_headerless_columns(df, has_header=False)
            warnings.append("Detected headerless NSL-KDD format; assigned canonical 41-feature schema.")
        else:
            work_df = df.copy()
            work_df.columns = [str(c).strip().lower() for c in work_df.columns]

        cols = list(work_df.columns)
        missing = [f for f in NSL_KDD_41_FEATURES if f not in cols]
        if missing:
            errors.append(f"Missing required NSL-KDD features: {missing[:10]}")
        if "label" not in cols and "class" not in cols:
            errors.append("NSL-KDD dataset must include a 'label' or 'class' column.")
        if "difficulty_level" in cols or "difficulty" in cols:
            warnings.append("Optional difficulty_level column detected and excluded from ML features.")

        return AdapterValidationResult(
            is_valid=len(errors) == 0,
            dataset_id=self.dataset_id,
            schema_version=self.schema_version,
            errors=tuple(errors),
            warnings=tuple(warnings),
            detected_columns=tuple(cols),
            headerless_detected=headerless,
        )

    def normalize_label(self, raw_label: Any) -> Optional[str]:
        if raw_label is None or (isinstance(raw_label, float) and math.isnan(raw_label)):
            return None
        cleaned = str(raw_label).strip().rstrip(".").lower()
        if not cleaned:
            return None
        return NSL_KDD_LABEL_MAP.get(cleaned)

    def extract(
        self,
        df: pd.DataFrame,
        drop_unmapped_labels: bool = False,
        **kwargs: Any,
    ) -> AdapterExtractionResult:
        validation = self.validate(df)
        if not validation.is_valid:
            raise ValueError("; ".join(validation.errors))

        if validation.headerless_detected:
            work_df = self.assign_headerless_columns(df, has_header=False)
        else:
            work_df = df.copy()
            work_df.columns = [str(c).strip().lower() for c in work_df.columns]

        label_col = "label" if "label" in work_df.columns else "class"
        excluded = [c for c in ("difficulty_level", "difficulty") if c in work_df.columns]

        raw_labels = work_df[label_col].astype("string").str.strip()
        norm_labels = raw_labels.apply(self.normalize_label)
        warnings = list(validation.warnings)
        unmapped_count = int((raw_labels.notna() & norm_labels.isna()).sum())
        if unmapped_count > 0:
            warnings.append(f"{unmapped_count} rows had unrecognized NSL-KDD attack labels.")

        if drop_unmapped_labels:
            keep_mask = norm_labels.notna()
            work_df = work_df.loc[keep_mask].reset_index(drop=True)
            raw_labels = raw_labels.loc[keep_mask].reset_index(drop=True)
            norm_labels = norm_labels.loc[keep_mask].reset_index(drop=True)

        features = work_df[NSL_KDD_41_FEATURES].copy()
        numeric_cols = [c for c in NSL_KDD_41_FEATURES if c not in NSL_KDD_CATEGORICAL_FEATURES]
        for col in numeric_cols:
            features[col] = pd.to_numeric(features[col], errors="coerce")
        for col in NSL_KDD_CATEGORICAL_FEATURES:
            features[col] = features[col].fillna("__missing__").astype(str).str.strip()

        features, inf_count = self._clean_numeric_and_inf(features)
        if inf_count > 0:
            warnings.append(f"Replaced {inf_count} infinite numeric values with NaN.")

        return AdapterExtractionResult(
            dataset_id=self.dataset_id,
            schema_version=self.schema_version,
            feature_columns=list(NSL_KDD_41_FEATURES),
            target_column=label_col,
            features=features,
            normalized_labels=norm_labels,
            raw_labels=raw_labels,
            row_counts={
                "input_rows": int(len(df)),
                "output_rows": int(len(features)),
                "unmapped_label_rows": unmapped_count,
            },
            categorical_columns=list(NSL_KDD_CATEGORICAL_FEATURES),
            numeric_columns=numeric_cols,
            excluded_columns=excluded,
            validation_warnings=warnings,
            provenance={
                "source_type": "dataset_batch",
                "provenance_status": "provisional",
                "headerless_detected": validation.headerless_detected,
                "benchmark_8_compatible": False,
            },
        )


# ---------------------------------------------------------------------------
# 3. UNSW-NB15 Adapter
# ---------------------------------------------------------------------------

UNSW_CATEGORICAL_FEATURES: Tuple[str, ...] = ("proto", "service", "state")
UNSW_SIGNATURE_COLS = {"dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes"}
UNSW_ATTACK_CATEGORIES: Dict[str, str] = {
    "normal": "Normal",
    "fuzzers": "Fuzzers",
    "fuzzer": "Fuzzers",
    "analysis": "Analysis",
    "backdoor": "Backdoor",
    "backdoors": "Backdoor",
    "dos": "DoS",
    "exploits": "Exploits",
    "generic": "Generic",
    "reconnaissance": "Reconnaissance",
    "shellcode": "Shellcode",
    "worms": "Worms",
}


class UNSWNB15Adapter(BaseDatasetAdapter):
    """
    Adapter for UNSW-NB15 network intrusion datasets.

    - Supports multiclass (`attack_cat`) and binary (`label`) targets.
    - Prevents target leakage by excluding `label` when `attack_cat` is selected,
      and excluding `attack_cat` when `label` is selected.
    - Always excludes `id` identifier column from ML features.
    - Preserves categorical columns (`proto`, `service`, `state`).
    """

    dataset_id = "unsw_nb15"
    schema_version = "unsw-nb15-v1"
    supported_targets = tuple(dict.fromkeys(UNSW_ATTACK_CATEGORIES.values()))

    def can_handle(self, df: pd.DataFrame) -> Tuple[bool, float, List[str]]:
        if df is None or df.empty:
            return False, 0.0, []
        cols_lower = {str(c).strip().lower() for c in df.columns}
        matches = cols_lower.intersection(UNSW_SIGNATURE_COLS)
        has_target = "attack_cat" in cols_lower or "label" in cols_lower
        if len(matches) >= 5 and has_target:
            return True, min(1.0, len(matches) / 8.0), [f"Matched {len(matches)} UNSW-NB15 flow columns."]
        return False, 0.0, []

    def validate(self, df: pd.DataFrame, target_mode: str = "attack_cat", **kwargs: Any) -> AdapterValidationResult:
        if df is None or df.empty:
            return AdapterValidationResult(
                is_valid=False,
                dataset_id=self.dataset_id,
                schema_version=self.schema_version,
                errors=("Dataset is empty.",),
            )
        if target_mode not in ("attack_cat", "label"):
            return AdapterValidationResult(
                is_valid=False,
                dataset_id=self.dataset_id,
                schema_version=self.schema_version,
                errors=(f"Unsupported UNSW-NB15 target_mode '{target_mode}'. Use 'attack_cat' or 'label'.",),
            )

        cols_lower = [str(c).strip().lower() for c in df.columns]
        errors: List[str] = []
        warnings: List[str] = []

        missing_sig = sorted(UNSW_SIGNATURE_COLS - set(cols_lower))
        if len(missing_sig) > 3:
            errors.append(f"Dataset is missing core UNSW-NB15 signature columns: {missing_sig}")
        if target_mode not in cols_lower:
            errors.append(f"Requested target_mode '{target_mode}' column is missing from UNSW-NB15 dataset.")
        if "id" in cols_lower:
            warnings.append("Identifier column 'id' detected and excluded from ML features.")

        return AdapterValidationResult(
            is_valid=len(errors) == 0,
            dataset_id=self.dataset_id,
            schema_version=self.schema_version,
            errors=tuple(errors),
            warnings=tuple(warnings),
            detected_columns=tuple(cols_lower),
        )

    def normalize_label(self, raw_label: Any, target_mode: str = "attack_cat") -> Optional[str]:
        if raw_label is None or (isinstance(raw_label, float) and math.isnan(raw_label)):
            return None
        text = str(raw_label).strip()
        if not text:
            return None
        if target_mode == "label":
            if text in ("0", "0.0"):
                return "Normal"
            if text in ("1", "1.0"):
                return "Attack"
            return None
        return UNSW_ATTACK_CATEGORIES.get(text.lower())

    def extract(
        self,
        df: pd.DataFrame,
        target_mode: str = "attack_cat",
        drop_unmapped_labels: bool = False,
        **kwargs: Any,
    ) -> AdapterExtractionResult:
        validation = self.validate(df, target_mode=target_mode)
        if not validation.is_valid:
            raise ValueError("; ".join(validation.errors))

        work_df = df.copy()
        work_df.columns = [str(c).strip().lower() for c in work_df.columns]
        warnings = list(validation.warnings)

        # Target-leakage prevention: exclude id AND the non-selected target column
        leakage_cols = {"id", "attack_cat", "label"} - {target_mode}
        excluded = [c for c in work_df.columns if c in leakage_cols]
        if ("attack_cat" in excluded) or ("label" in excluded):
            warnings.append(
                f"Target leakage prevention: excluded {sorted(c for c in excluded if c in ('attack_cat', 'label'))} from input features."
            )

        raw_labels = work_df[target_mode].astype("string").str.strip()
        norm_labels = raw_labels.apply(lambda v: self.normalize_label(v, target_mode=target_mode))
        unmapped_count = int((raw_labels.notna() & norm_labels.isna()).sum())
        if unmapped_count > 0:
            warnings.append(f"{unmapped_count} rows had unrecognized UNSW-NB15 '{target_mode}' labels.")

        if drop_unmapped_labels:
            keep_mask = norm_labels.notna()
            work_df = work_df.loc[keep_mask].reset_index(drop=True)
            raw_labels = raw_labels.loc[keep_mask].reset_index(drop=True)
            norm_labels = norm_labels.loc[keep_mask].reset_index(drop=True)

        feature_cols = [c for c in work_df.columns if c != target_mode and c not in leakage_cols]
        features = work_df[feature_cols].copy()

        cat_cols = [c for c in feature_cols if c in UNSW_CATEGORICAL_FEATURES]
        num_cols = [c for c in feature_cols if c not in cat_cols]

        for col in num_cols:
            features[col] = pd.to_numeric(features[col], errors="coerce")
        for col in cat_cols:
            features[col] = features[col].fillna("__missing__").astype(str).str.strip()

        features, inf_count = self._clean_numeric_and_inf(features)
        if inf_count > 0:
            warnings.append(f"Replaced {inf_count} infinite numeric values with NaN.")

        return AdapterExtractionResult(
            dataset_id=self.dataset_id,
            schema_version=self.schema_version,
            feature_columns=feature_cols,
            target_column=target_mode,
            features=features,
            normalized_labels=norm_labels,
            raw_labels=raw_labels,
            row_counts={
                "input_rows": int(len(df)),
                "output_rows": int(len(features)),
                "unmapped_label_rows": unmapped_count,
            },
            categorical_columns=cat_cols,
            numeric_columns=num_cols,
            excluded_columns=excluded,
            validation_warnings=warnings,
            provenance={
                "source_type": "dataset_batch",
                "provenance_status": "provisional",
                "target_mode": target_mode,
                "benchmark_8_compatible": False,
            },
        )


# ---------------------------------------------------------------------------
# Registry & Auto-Identification
# ---------------------------------------------------------------------------

ADAPTER_REGISTRY: Dict[str, BaseDatasetAdapter] = {
    "cicids2017": CICIDS2017Adapter(),
    "nsl_kdd": NSLKDDAdapter(),
    "unsw_nb15": UNSWNB15Adapter(),
}


def get_adapter(dataset_id: str) -> BaseDatasetAdapter:
    """Return the registered adapter for `dataset_id` or raise ValueError."""
    key = str(dataset_id or "").strip().lower()
    if key not in ADAPTER_REGISTRY:
        raise ValueError(
            f"Unsupported dataset_type '{dataset_id}'. Supported types: {sorted(ADAPTER_REGISTRY.keys())}."
        )
    return ADAPTER_REGISTRY[key]


def identify_dataset_adapter(df: pd.DataFrame) -> Tuple[Optional[str], float, List[str]]:
    """
    Attempt reliable auto-identification across registered official adapters.
    Returns (dataset_id or None, confidence, reasons).
    """
    best_id: Optional[str] = None
    best_conf = 0.0
    best_reasons: List[str] = []

    for adapter_id, adapter in ADAPTER_REGISTRY.items():
        matched, conf, reasons = adapter.can_handle(df)
        if matched and conf > best_conf:
            best_id = adapter_id
            best_conf = conf
            best_reasons = reasons

    return best_id, best_conf, best_reasons
