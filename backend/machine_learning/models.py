from django.db import models
from datasets.models import Dataset

class TrainedModel(models.Model):
    MODEL_CHOICES = [
        ('random_forest', 'Random Forest'),
        ('decision_tree', 'Decision Tree'),
        ('svm', 'Support Vector Machine'),
    ]

    CLASSIFICATION_MODE_CHOICES = [("binary", "Binary"), ("multiclass", "Multiclass")]
    model_name = models.CharField(
        max_length=50,
        choices=MODEL_CHOICES,
    )
    trained_at = models.DateTimeField(auto_now_add=True)


    model_version = models.CharField(max_length=100, blank=True, default='')
    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE, related_name='models', null=True, blank=True)
    evaluation_type = models.CharField(max_length=30, blank=True, default='unavailable')
    evaluation_timestamp = models.DateTimeField(null=True, blank=True)
    accuracy = models.FloatField(default=0.0)
    precision = models.FloatField(default=0.0)
    recall = models.FloatField(default=0.0)
    f1_score = models.FloatField(default=0.0)
    false_positive_rate = models.FloatField(default=0.0)
    confusion_matrix = models.JSONField(default=list, blank=True)
    per_class_metrics = models.JSONField(default=dict, blank=True)
    feature_importance = models.JSONField(default=list, blank=True)
    artifact_path = models.CharField(max_length=500, blank=True, null=True)
    features_used = models.JSONField(default=list, blank=True)
    target_classes = models.JSONField(default=list, blank=True)
    macro_f1 = models.FloatField(default=0.0)
    weighted_f1 = models.FloatField(default=0.0)
    # Mapping of class -> recall for binary or multiclass
    attack_class_recall = models.JSONField(default=dict, blank=True)
    # Store the exact training configuration used
    training_config = models.JSONField(default=dict, blank=True)
    # Durations in seconds
    training_duration = models.FloatField(default=0.0)
    prediction_duration = models.FloatField(default=0.0)


    def __str__(self):
        return f"{self.get_model_name_display()} ({self.accuracy * 100:.1f}%)"


# ---------------------------------------------------------------------------
# TrainingTask model – tracks background ML training jobs
# ---------------------------------------------------------------------------

from django.db import models, transaction
from django.db.models import Q, UniqueConstraint
from django.utils import timezone

class TrainingTask(models.Model):
    """Persistent record for a Celery training job.

    Concurrency protection is enforced via a conditional unique constraint that
    allows only a single *active* (pending or running) job per combination of
    dataset, algorithm and classification mode.
    """

    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("running", "Running"),
        ("success", "Success"),
        ("failure", "Failure"),
    ]

    # Celery task identifier – unique across all jobs
    # Stable public identifier for the training job (UUID)
    task_id = models.CharField(max_length=36, unique=True, help_text="Stable UUID identifier for the training job")
    # Optional Celery async result identifier (may be null)
    celery_task_id = models.CharField(max_length=255, blank=True, null=True, help_text="Celery async result identifier")

    # Dataset on which the model is trained – protect to keep historical records
    dataset = models.ForeignKey(
        "datasets.Dataset",
        on_delete=models.PROTECT,
        related_name="training_tasks",
        help_text="Dataset used for training",
    )

    # Algorithm name – reuse the same choices as TrainedModel
    model_name = models.CharField(
        max_length=50,
        choices=TrainedModel.MODEL_CHOICES,
        help_text="Algorithm to train",
    )

    # Binary vs. multiclass classification mode
    classification_mode = models.CharField(
        max_length=20,
        choices=[("binary", "Binary"), ("multiclass", "Multiclass")],
        help_text="Classification mode",
    )

    status = models.CharField(
        max_length=10,
        choices=STATUS_CHOICES,
        default="pending",
        help_text="Current job status",
    )

    # Stores the hyper‑parameter configuration used for the run
    training_config = models.JSONField(default=dict, blank=True)

    error_message = models.TextField(blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Link to the produced TrainedModel – may be null if the job fails
    trained_model = models.ForeignKey(
        "machine_learning.TrainedModel",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="training_tasks",
    )

    class Meta:
        constraints = [
            UniqueConstraint(
                fields=["dataset", "model_name", "classification_mode"],
                condition=Q(status__in=["pending", "running"]),
                name="unique_active_training_job",
            )
        ]
        indexes = [models.Index(fields=["task_id"]), models.Index(fields=["status"])]

    def __str__(self):
        return (
            f"{self.get_model_name_display()} – {self.dataset.name} "
            f"[{self.get_status_display()}]"
        )
