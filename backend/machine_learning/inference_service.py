"""
Validated, cached machine learning inference service for CyberKavach AI (Phase 5.3.2.2).

Provides thread-safe, lazy-loaded, in-memory cached model inference using the pinned,
cryptographically verified Random Forest v2 benchmark model artifact.

Guarantees:
- Model artifact loaded once and cached in memory; duplicate concurrent loads prevented.
- Cryptographic SHA-256 verification before deserialization; rejects untrusted/corrupted files.
- Strict 8-feature contract validation (rejects missing, extra, string, boolean, NaN, and inf).
- Exact feature ordering and scaler alignment matching CICIDS2017 training contract.
- Scikit-learn estimator predict and predict_proba execution with dynamic class mapping.
- High-resolution monotonic inference latency tracking.
- Zero network capture side effects; zero auto-enforcement.
"""

import hashlib
import math
import os
import threading
import time
from collections.abc import Mapping
from types import MappingProxyType
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

import joblib
import numpy as np
import pandas as pd

# Pinned trusted model artifact constants
PINNED_MODEL_REL_PATH = os.path.join(
    "phase5_evaluation_workspace", "models", "random_forest_v2_validated_bb006b727697.joblib"
)
PINNED_MODEL_SHA256 = "bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7"

EXPECTED_CLASSES: Sequence[str] = ("BENIGN", "BruteForce", "DDoS", "PortScan")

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


class InferenceServiceError(Exception):
    """Base exception for all InferenceService errors."""
    pass


class InferenceIntegrityError(InferenceServiceError):
    """Raised when artifact file is missing, corrupted, or fails SHA-256 verification."""
    pass


class InferenceValidationError(InferenceServiceError):
    """Raised when incoming feature data fails contract validation."""
    pass


class InferencePredictionError(InferenceServiceError):
    """Raised when prediction execution or probability computation fails."""
    pass


@dataclass(frozen=True)
class PredictionResult:
    """Structured result returned by InferenceService.predict()."""
    predicted_class: str
    raw_probabilities: Mapping[str, float]
    latency_ms: float
    model_name: str
    model_version: str

    @property
    def raw_vote_proportions(self) -> Mapping[str, float]:
        """Alias clarifying that probabilities are raw Random Forest tree vote proportions."""
        return self.raw_probabilities


def resolve_default_model_path() -> Path:
    """Resolve the absolute path to the pinned model artifact deterministically from repository root."""
    override = os.getenv("CYBERKAVACH_PINNED_MODEL_PATH", "").strip()
    if override:
        return Path(override)
    # backend/machine_learning/inference_service.py -> backend -> repository root
    repo_root = Path(__file__).resolve().parent.parent.parent
    return repo_root / PINNED_MODEL_REL_PATH


class InferenceService:
    """Thread-safe, cached inference service for CyberKavach AI.

    Loads the validated Random Forest v2 model lazily on first prediction request,
    caches it in memory, validates feature inputs, and executes predictions safely.
    """

    _instance: Optional["InferenceService"] = None
    _singleton_lock = threading.Lock()

    def __init__(
        self,
        artifact_path: Optional[Union[str, Path]] = None,
        expected_sha256: Optional[str] = None,
    ):
        """Initialize InferenceService with designated artifact parameters.

        The artifact is NOT loaded during __init__; loading is deferred until
        explicitly requested via ensure_loaded() or predict().
        """
        self._artifact_path = Path(artifact_path) if artifact_path else resolve_default_model_path()
        self._expected_sha256 = str(expected_sha256).strip().lower() if expected_sha256 else PINNED_MODEL_SHA256

        self._model: Optional[Any] = None
        self._scaler: Optional[Any] = None
        self._preprocessor: Optional[Any] = None
        self._model_name: str = "unknown"
        self._model_version: str = "unknown"
        self._is_loaded: bool = False
        self._loaded_mtime_ns: Optional[int] = None
        self._loaded_size: Optional[int] = None

        self._init_lock = threading.Lock()
        self._prediction_lock = threading.Lock()

    @classmethod
    def get_instance(
        cls,
        artifact_path: Optional[Union[str, Path]] = None,
        expected_sha256: Optional[str] = None,
    ) -> "InferenceService":
        """Thread-safe singleton accessor."""
        if cls._instance is None:
            with cls._singleton_lock:
                if cls._instance is None:
                    cls._instance = cls(artifact_path=artifact_path, expected_sha256=expected_sha256)
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Reset the singleton instance (primarily for testing isolation)."""
        with cls._singleton_lock:
            cls._instance = None

    @classmethod
    def refresh_from_active_deployment(
        cls,
        artifact_path: Optional[Union[str, Path]] = None,
        expected_sha256: Optional[str] = None,
    ) -> "InferenceService":
        """Explicitly refresh the singleton InferenceService after an activation or rollback."""
        with cls._singleton_lock:
            if artifact_path is None or expected_sha256 is None:
                from .governance_service import resolve_active_deployment
                dep = resolve_active_deployment()
                artifact_path = dep["artifact_path"]
                expected_sha256 = dep["artifact_sha256"]
            inst = cls(artifact_path=artifact_path, expected_sha256=expected_sha256)
            inst.ensure_loaded()
            cls._instance = inst
            return inst

    @classmethod
    def create_session_snapshot(cls) -> "InferenceService":
        """Create an immutable, verified InferenceService snapshot for a capture session."""
        try:
            from .governance_service import resolve_active_deployment
            dep = resolve_active_deployment()
            inst = cls(
                artifact_path=dep["artifact_path"],
                expected_sha256=dep["artifact_sha256"],
            )
            inst.ensure_loaded()
            return inst
        except InferenceIntegrityError:
            raise
        except Exception:
            inst = cls.get_instance()
            inst.ensure_loaded()
            return inst

    @property
    def is_loaded(self) -> bool:
        """Return True if model and scaler are currently loaded and cached in memory."""
        return self._is_loaded

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def model_version(self) -> str:
        return self._model_version

    @property
    def artifact_path(self) -> Path:
        return self._artifact_path

    def ensure_loaded(self) -> None:
        """Ensure the model artifact is loaded, verified, and unmodified on disk."""
        if not self._is_loaded:
            with self._init_lock:
                if not self._is_loaded:
                    self._load_model()
            return

        # Verify cached artifact has not been deleted or modified on disk since load
        if self._loaded_mtime_ns is None:
            return
        try:
            st = self._artifact_path.stat()
        except FileNotFoundError as exc:
            self.unload()
            raise InferenceIntegrityError(
                f"Cached model artifact disappeared from disk: {self._artifact_path}"
            ) from exc

        if st.st_mtime_ns != self._loaded_mtime_ns or st.st_size != self._loaded_size:
            h = hashlib.sha256()
            with open(self._artifact_path, "rb") as f:
                while chunk := f.read(1024 * 1024):
                    h.update(chunk)
            actual_hash = h.hexdigest().lower()
            if actual_hash != self._expected_sha256:
                self.unload()
                raise InferenceIntegrityError(
                    "Cached model artifact was modified on disk and failed SHA-256 re-verification."
                )
            self._loaded_mtime_ns = st.st_mtime_ns
            self._loaded_size = st.st_size

    def unload(self) -> None:
        """Unload cached model and scaler from memory."""
        with self._init_lock:
            self._model = None
            self._scaler = None
            self._preprocessor = None
            self._model_name = "unknown"
            self._model_version = "unknown"
            self._is_loaded = False
            self._loaded_mtime_ns = None
            self._loaded_size = None

    def _load_model(self) -> None:
        """Verify approved path, SHA-256, and deserialize model artifact bundle. Must be called under _init_lock."""
        from .path_guard import ArtifactPathError, validate_approved_artifact_path

        raw_str = str(self._artifact_path)
        if "\x00" in raw_str or ".." in self._artifact_path.parts:
            raise InferenceIntegrityError("Model artifact path failed traversal validation.")

        if not self._artifact_path.is_file():
            raise InferenceIntegrityError(f"Model artifact file not found: {self._artifact_path}")

        try:
            validate_approved_artifact_path(raw_str)
        except ArtifactPathError as exc:
            raise InferenceIntegrityError(str(exc)) from exc

        # 1. Verify SHA-256 before calling joblib.load
        h = hashlib.sha256()
        with open(self._artifact_path, "rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
        actual_hash = h.hexdigest().lower()

        if actual_hash != self._expected_sha256:
            raise InferenceIntegrityError(
                f"Model artifact integrity check failed. Expected SHA-256 {self._expected_sha256}, got {actual_hash}."
            )

        # 2. Deserialization
        try:
            bundle = joblib.load(self._artifact_path)
        except Exception as exc:
            raise InferenceIntegrityError(f"Failed to deserialize model artifact: {exc}") from exc

        if not isinstance(bundle, dict):
            raise InferenceIntegrityError("Model artifact root must be a dictionary bundle.")

        # 3. Component verification
        for key in ("model", "features", "classes"):
            if key not in bundle:
                raise InferenceIntegrityError(f"Model artifact bundle missing required key: '{key}'.")

        model = bundle["model"]
        scaler = bundle.get("scaler")
        preprocessor = bundle.get("preprocessor")
        features = bundle["features"]
        classes = bundle["classes"]

        # Validate feature list
        if [str(f).strip() for f in features] != BENCHMARK_8_FEATURES:
            raise InferenceIntegrityError(
                f"Artifact feature schema mismatch. Expected {BENCHMARK_8_FEATURES}, got {features}."
            )

        # Validate preprocessor / scaler
        if preprocessor is None and scaler is None:
            raise InferenceIntegrityError("Model artifact bundle missing required key: 'scaler' or 'preprocessor'.")
        if preprocessor is not None and not hasattr(preprocessor, "transform"):
            raise InferenceIntegrityError("Preprocessor object lacks 'transform' method.")
        if scaler is not None:
            if not hasattr(scaler, "transform"):
                raise InferenceIntegrityError("Scaler object lacks 'transform' method.")
            if hasattr(scaler, "n_features_in_") and scaler.n_features_in_ != len(BENCHMARK_8_FEATURES):
                raise InferenceIntegrityError(
                    f"Scaler dimensionality mismatch: expected {len(BENCHMARK_8_FEATURES)}, got {scaler.n_features_in_}."
                )

        # Validate estimator
        if not hasattr(model, "predict") or not hasattr(model, "predict_proba"):
            raise InferenceIntegrityError("Estimator object lacks 'predict' or 'predict_proba' method.")
        if hasattr(model, "n_features_in_") and model.n_features_in_ != len(BENCHMARK_8_FEATURES):
            raise InferenceIntegrityError(
                f"Estimator dimensionality mismatch: expected {len(BENCHMARK_8_FEATURES)}, got {model.n_features_in_}."
            )

        # Validate class set
        estimator_classes = getattr(model, "classes_", None)
        if estimator_classes is None or set(estimator_classes) != set(EXPECTED_CLASSES):
            raise InferenceIntegrityError(
                f"Estimator classes mismatch. Expected {EXPECTED_CLASSES}, got {estimator_classes}."
            )

        self._model = model
        self._scaler = scaler
        self._preprocessor = bundle.get("preprocessor")
        self._model_name = str(bundle.get("model_name", "random_forest"))
        self._model_version = str(bundle.get("model_version", "v2_validated"))
        st = self._artifact_path.stat()
        self._loaded_mtime_ns = st.st_mtime_ns
        self._loaded_size = st.st_size
        self._is_loaded = True

    def _transform_dataframe(self, df: pd.DataFrame) -> np.ndarray:
        if self._preprocessor is not None:
            X_proc = self._preprocessor.transform(df)
            return self._scaler.transform(X_proc) if self._scaler is not None else X_proc
        return self._scaler.transform(df.values)

    def validate_features(self, input_data: Union[Dict[str, Any], pd.DataFrame, pd.Series]) -> pd.DataFrame:
        """Validate input features against strict 8-feature contract and return aligned DataFrame."""
        if isinstance(input_data, pd.DataFrame):
            if len(input_data) != 1:
                raise InferenceValidationError(f"InferenceService expects a single row, got {len(input_data)} rows.")
            missing = [f for f in BENCHMARK_8_FEATURES if f not in input_data.columns]
            if missing:
                raise InferenceValidationError(f"Missing required feature(s): {missing}.")
            extra = [k for k in input_data.columns if k not in BENCHMARK_8_FEATURES]
            if extra:
                raise InferenceValidationError(f"Unexpected additional feature(s): {extra}.")
            # Extract each feature independently from its column to preserve column-level dtypes
            features = {col: input_data[col].iloc[0] for col in BENCHMARK_8_FEATURES}
        elif isinstance(input_data, pd.Series):
            missing = [f for f in BENCHMARK_8_FEATURES if f not in input_data.index]
            if missing:
                raise InferenceValidationError(f"Missing required feature(s): {missing}.")
            extra = [k for k in input_data.index if k not in BENCHMARK_8_FEATURES]
            if extra:
                raise InferenceValidationError(f"Unexpected additional feature(s): {extra}.")
            features = {col: input_data[col] for col in BENCHMARK_8_FEATURES}
        elif isinstance(input_data, (dict, Mapping)):
            features = dict(input_data)
            missing = [f for f in BENCHMARK_8_FEATURES if f not in features]
            if missing:
                raise InferenceValidationError(f"Missing required feature(s): {missing}.")
            extra = [k for k in features.keys() if k not in BENCHMARK_8_FEATURES]
            if extra:
                raise InferenceValidationError(f"Unexpected additional feature(s): {extra}.")
        else:
            raise InferenceValidationError(f"Unsupported input type: {type(input_data).__name__}.")

        # Validate types and values for each feature in strict canonical order
        clean_values: List[Union[int, float]] = []
        integer_features = {
            "Destination Port",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Init Win Bytes Fwd",
            "SYN Flag Count",
        }

        for feat in BENCHMARK_8_FEATURES:
            val = features[feat]

            if val is None:
                raise InferenceValidationError(f"Feature '{feat}' cannot be None.")
            if isinstance(val, (bool, np.bool_)):
                raise InferenceValidationError(f"Feature '{feat}' cannot be a boolean (got {val}).")
            if isinstance(val, str):
                raise InferenceValidationError(f"Feature '{feat}' cannot be a string (got '{val}').")
            if not isinstance(val, (int, float, np.integer, np.floating)):
                raise InferenceValidationError(f"Feature '{feat}' must be numeric (got {type(val).__name__}).")

            num_val = float(val)
            if math.isnan(num_val) or math.isinf(num_val):
                raise InferenceValidationError(f"Feature '{feat}' contains NaN or infinite value: {val}.")

            # Enforce integer semantics for specific fields
            if feat in integer_features:
                if isinstance(val, (int, np.integer)):
                    int_val = int(val)
                elif isinstance(val, (float, np.floating)):
                    if not num_val.is_integer():
                        raise InferenceValidationError(
                            f"Feature '{feat}' must be an integer (got fractional float {val})."
                        )
                    # Convert accepted integer-valued float to int only after validation
                    int_val = int(num_val)
                else:
                    raise InferenceValidationError(f"Feature '{feat}' must be an integer (got {type(val).__name__}).")

                # Domain validation matching training and live contract
                if feat == "Destination Port":
                    if not (0 <= int_val <= 65535):
                        raise InferenceValidationError(f"Destination Port {val} outside valid range [0, 65535].")
                elif feat == "Init Win Bytes Fwd":
                    if not (-1 <= int_val <= 65535):
                        raise InferenceValidationError(f"Init Win Bytes Fwd {val} outside valid range [-1, 65535].")
                elif feat in ("Total Fwd Packets", "Total Backward Packets", "SYN Flag Count"):
                    if int_val < 0:
                        raise InferenceValidationError(f"Feature '{feat}' cannot be negative (got {val}).")

                clean_values.append(int_val)
            else:
                # Float-semantic fields: Flow Duration, Total Length of Fwd Packets, Flow IAT Mean
                if feat in (
                    "Total Length of Fwd Packets",
                    "Flow Duration",
                    "Flow IAT Mean",
                ):
                    if num_val < 0:
                        raise InferenceValidationError(f"Feature '{feat}' cannot be negative (got {val}).")

                clean_values.append(num_val)

        return pd.DataFrame(
            {feat: [val] for feat, val in zip(BENCHMARK_8_FEATURES, clean_values)},
            columns=BENCHMARK_8_FEATURES,
        )

    def predict(self, input_data: Union[Dict[str, Any], pd.DataFrame, pd.Series]) -> PredictionResult:
        """Validate input features, scale, and execute prediction using the cached model.

        Parameters
        ----------
        input_data : dict, pd.DataFrame, or pd.Series containing the 8 canonical features.

        Returns
        -------
        PredictionResult
            Structured result containing predicted_class, raw_probabilities, latency_ms,
            model_name, and model_version.
        """
        # Ensure model is cached
        self.ensure_loaded()

        # Validate input features
        df_clean = self.validate_features(input_data)

        # Thread-safe scaling and prediction execution
        with self._prediction_lock:
            try:
                X_scaled = self._transform_dataframe(df_clean)
            except Exception as exc:
                raise InferencePredictionError(f"Scaler transformation failed: {exc}") from exc

            if not np.isfinite(X_scaled).all():
                raise InferencePredictionError("Scaler produced non-finite values.")

            t0 = time.perf_counter()
            try:
                probs = self._model.predict_proba(X_scaled)
                # For real scikit-learn tree ensembles (e.g., RandomForestClassifier),
                # predict() is strictly equivalent to classes_[argmax(predict_proba())].
                # Skip redundant predict() traversal on ensembles; fall back to predict()
                # only for custom/mock estimators that may override predict() independently.
                use_argmax = hasattr(self._model, "estimators_")
                preds = None if use_argmax else self._model.predict(X_scaled)
            except Exception as exc:
                raise InferencePredictionError(f"Model prediction failed: {exc}") from exc
            latency_ms = (time.perf_counter() - t0) * 1000.0

        # ---- Probability validation ----
        if probs.ndim != 2:
            raise InferencePredictionError("Model predict_proba returned unexpected dimensions.")
        if probs.shape[0] != 1:
            raise InferencePredictionError("Model predict_proba must return exactly one row for a single input.")
        if probs.shape[1] != len(self._model.classes_):
            raise InferencePredictionError(
                f"Probability column count ({probs.shape[1]}) does not match model classes ({len(self._model.classes_)})."
            )
        prob_row = probs[0]
        if not np.isfinite(prob_row).all():
            raise InferencePredictionError("Model produced non-finite probability values.")
        if (prob_row < 0).any() or (prob_row > 1).any():
            raise InferencePredictionError("Probabilities must be in the range [0, 1].")
        total = prob_row.sum()
        if not math.isclose(total, 1.0, rel_tol=1e-6, abs_tol=1e-8):
            raise InferencePredictionError(f"Probabilities sum to {total}, which deviates from 1.0.")

        # Map probabilities to class labels using the model's class order
        classes = list(self._model.classes_)
        raw_probabilities = {str(c): float(p) for c, p in zip(classes, prob_row)}
        # Freeze the mapping to enforce immutability
        raw_probabilities = MappingProxyType(raw_probabilities)

        if preds is not None:
            predicted_class = str(preds[0])
        else:
            pred_idx = int(np.argmax(prob_row))
            predicted_class = str(classes[pred_idx])

        return PredictionResult(
            predicted_class=predicted_class,
            raw_probabilities=raw_probabilities,
            latency_ms=round(latency_ms, 4),
            model_name=self._model_name,
            model_version=self._model_version,
        )

    def predict_batch(
        self,
        batch: Sequence[Union[Dict[str, Any], pd.DataFrame, pd.Series, Any]],
    ) -> List[PredictionResult]:
        """Validate input features, scale, and execute vectorized batch prediction.

        Parameters
        ----------
        batch : Sequence of dict, pd.DataFrame, pd.Series, or FlowSnapshot objects.

        Returns
        -------
        List[PredictionResult]
            Structured results for each input item, maintaining exact input order.
        """
        self.ensure_loaded()
        if not batch:
            return []

        # Vectorized DataFrame construction
        # Fast path if all items are FlowSnapshot instances with to_batch_dataframe
        first_item = batch[0]
        if hasattr(first_item, "to_batch_dataframe") or (
            hasattr(first_item, "__class__") and hasattr(first_item.__class__, "to_batch_dataframe")
        ):
            try:
                df_batch = first_item.__class__.to_batch_dataframe(batch)
            except Exception:
                row_dfs = [self.validate_features(item) for item in batch]
                df_batch = pd.concat(row_dfs, ignore_index=True)
        else:
            row_dfs = [self.validate_features(item) for item in batch]
            df_batch = pd.concat(row_dfs, ignore_index=True)

        with self._prediction_lock:
            try:
                X_scaled = self._transform_dataframe(df_batch)
            except Exception as exc:
                raise InferencePredictionError(f"Scaler transformation failed: {exc}") from exc

            if not np.isfinite(X_scaled).all():
                raise InferencePredictionError("Scaler produced non-finite values.")

            t0 = time.perf_counter()
            try:
                probs = self._model.predict_proba(X_scaled)
                use_argmax = hasattr(self._model, "estimators_")
                preds = None if use_argmax else self._model.predict(X_scaled)
            except Exception as exc:
                raise InferencePredictionError(f"Batch prediction failed: {exc}") from exc
            total_latency_ms = (time.perf_counter() - t0) * 1000.0
            per_item_latency_ms = total_latency_ms / len(batch)

        if probs.ndim != 2:
            raise InferencePredictionError("Model predict_proba returned unexpected dimensions.")
        if probs.shape[0] != len(batch):
            raise InferencePredictionError(f"Expected {len(batch)} probability rows, got {probs.shape[0]}.")
        if probs.shape[1] != len(self._model.classes_):
            raise InferencePredictionError(
                f"Probability column count ({probs.shape[1]}) does not match model classes ({len(self._model.classes_)})."
            )
        if not np.isfinite(probs).all():
            raise InferencePredictionError("Model produced non-finite probability values.")
        if (probs < 0).any() or (probs > 1).any():
            raise InferencePredictionError("Probabilities must be in the range [0, 1].")
        row_sums = probs.sum(axis=1)
        if not np.allclose(row_sums, 1.0, rtol=1e-6, atol=1e-8):
            raise InferencePredictionError("Batch probabilities deviate from 1.0 sum.")

        classes = list(self._model.classes_)
        pred_indices = np.argmax(probs, axis=1)

        results: List[PredictionResult] = []
        for i in range(len(batch)):
            prob_row = probs[i]
            predicted_class = str(preds[i]) if preds is not None else str(classes[pred_indices[i]])
            raw_probabilities = MappingProxyType({str(c): float(p) for c, p in zip(classes, prob_row)})
            results.append(
                PredictionResult(
                    predicted_class=predicted_class,
                    raw_probabilities=raw_probabilities,
                    latency_ms=round(per_item_latency_ms, 4),
                    model_name=self._model_name,
                    model_version=self._model_version,
                )
            )

        return results
