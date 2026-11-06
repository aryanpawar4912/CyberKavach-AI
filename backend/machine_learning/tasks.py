"""Celery tasks for the machine_learning app.

A minimal placeholder implementation is provided to satisfy the existing
tests. The real production task would invoke :func:`pipeline.train_threat_model`
and update the corresponding ``TrainingTask`` and ``TrainedModel`` records.
"""

from __future__ import annotations

from typing import Any, Dict

# Import the real Celery shared_task decorator.
from celery import shared_task


@shared_task
def train_model_task(
    dataset_id: int,
    model_name: str,
    classification_mode: str,
    test_size: float = 0.2,
    random_state: int = 42,
    training_config: Dict[str, Any] | None = None,
    task_id: str | None = None,
) -> Dict[str, Any]:
    """Placeholder Celery task.

    The actual training logic is out‑of‑scope for Phase 1. This stub raises
    ``NotImplementedError`` to make clear that no real work is performed. The
    view passes ``task_id`` so it is part of the signature for compatibility.
    """
    raise NotImplementedError(
        "Training task execution is not implemented in Phase 1."
    )
