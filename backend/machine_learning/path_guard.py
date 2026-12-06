"""
Approved storage path guard for model artifacts (no Django ORM/model imports).
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from django.conf import settings


class ArtifactPathError(ValueError):
    """Raised when an artifact path fails traversal or allowlist validation."""


def get_approved_artifact_roots(allow_temp_in_tests: bool = True) -> List[Path]:
    """Return approved storage directories for model artifacts."""
    base_dir = Path(settings.BASE_DIR).resolve()
    roots = [
        (base_dir.parent / "phase5_evaluation_workspace" / "models").resolve(),
        (base_dir / "trained_models").resolve(),
        (base_dir / "ml_models").resolve(),
        Path(settings.MEDIA_ROOT).resolve(),
    ]
    if allow_temp_in_tests and ("test" in sys.argv or getattr(settings, "TESTING", False)):
        roots.append(Path(tempfile.gettempdir()).resolve())
    return roots


def validate_approved_artifact_path(
    artifact_path: Optional[str],
    *,
    allow_temp_in_tests: bool = True,
) -> Path:
    """Reject path traversal, null bytes, and artifacts outside approved storage locations."""
    if not artifact_path:
        raise ArtifactPathError("Model artifact path is missing.")
    raw = str(artifact_path)
    if "\x00" in raw or ".." in Path(raw).parts:
        raise ArtifactPathError("Model artifact path failed traversal validation.")
    resolved = Path(raw).resolve()
    roots = get_approved_artifact_roots(allow_temp_in_tests=allow_temp_in_tests)
    if not any(root == resolved or root in resolved.parents for root in roots):
        raise ArtifactPathError("Model artifact path is outside approved storage directories.")
    return resolved
