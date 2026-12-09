from django.conf import settings
from django.db import models
from datasets.models import Dataset


class ModelLifecycleState(models.TextChoices):
    DRAFT = 'DRAFT', 'Draft'
    TRAINING = 'TRAINING', 'Training'
    TRAINING_FAILED = 'TRAINING_FAILED', 'Training Failed'
    CANDIDATE = 'CANDIDATE', 'Candidate'
    EVALUATED = 'EVALUATED', 'Evaluated'
    APPROVED = 'APPROVED', 'Approved'
    ACTIVE = 'ACTIVE', 'Active'
    REJECTED = 'REJECTED', 'Rejected'
    RETIRED = 'RETIRED', 'Retired'


class TrainedModel(models.Model):
    MODEL_CHOICES = [
        ('random_forest', 'Random Forest'),
        ('decision_tree', 'Decision Tree'),
        ('svm', 'Support Vector Machine'),
        ('mlp', 'Neural Network (MLP)'),
        ('knn', 'K-Nearest Neighbors'),
        ('logistic_regression', 'Logistic Regression'),
        ('naive_bayes', 'Gaussian Naive Bayes'),
    ]

    model_name = models.CharField(max_length=50, choices=MODEL_CHOICES)
    model_version = models.CharField(max_length=100, blank=True, default='')
    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE, related_name='models', null=True, blank=True)
    dataset_schema_version = models.CharField(max_length=50, blank=True, default='')
    target_mode = models.CharField(max_length=50, blank=True, default='')
    artifact_sha256 = models.CharField(max_length=64, blank=True, default='')
    training_metadata = models.JSONField(default=dict, blank=True)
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
    lifecycle_state = models.CharField(
        max_length=24,
        choices=ModelLifecycleState.choices,
        default=ModelLifecycleState.EVALUATED,
        db_index=True,
    )
    deployment_target = models.CharField(max_length=64, blank=True, default='')
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='approved_models',
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    approval_notes = models.TextField(blank=True, default='')
    rejection_reason = models.TextField(blank=True, default='')
    policy_version = models.CharField(max_length=32, blank=True, default='')
    trained_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.get_model_name_display()} ({self.accuracy * 100:.1f}%)"


class ExperimentalAnomalyModel(models.Model):
    """Isolated persistence record for P3 experimental benign-only anomaly detectors."""

    ALGORITHM_CHOICES = [
        ('isolation_forest', 'Isolation Forest'),
        ('one_class_svm', 'One-Class SVM'),
    ]

    algorithm = models.CharField(max_length=50, choices=ALGORITHM_CHOICES)
    model_version = models.CharField(max_length=100, unique=True)
    dataset = models.ForeignKey(
        Dataset,
        on_delete=models.CASCADE,
        related_name='anomaly_models',
        null=True,
        blank=True,
    )
    dataset_schema_version = models.CharField(max_length=50, blank=True, default='')
    target_mode = models.CharField(max_length=50, blank=True, default='')
    benign_label = models.CharField(max_length=50, blank=True, default='BENIGN')
    artifact_path = models.CharField(max_length=500, blank=True, null=True)
    artifact_sha256 = models.CharField(max_length=64, blank=True, default='')
    features_used = models.JSONField(default=list, blank=True)
    thresholds = models.JSONField(default=dict, blank=True)
    evaluation_results = models.JSONField(default=dict, blank=True)
    provenance = models.JSONField(default=dict, blank=True)
    is_experimental = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"[EXPERIMENTAL] {self.get_algorithm_display()} ({self.model_version})"


class ModelDeploymentTarget(models.Model):
    """Authoritative active deployment pointer per deployment target."""

    target_key = models.CharField(max_length=64, unique=True)
    description = models.CharField(max_length=255, blank=True, default='')
    active_trained_model = models.ForeignKey(
        TrainedModel,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='active_deployments',
    )
    active_artifact_path = models.CharField(max_length=500, blank=True, default='')
    active_artifact_sha256 = models.CharField(max_length=64, blank=True, default='')
    active_model_version = models.CharField(max_length=100, blank=True, default='')
    is_pinned_baseline = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='updated_deployment_targets',
    )

    class Meta:
        ordering = ['target_key']

    def __str__(self):
        return f"{self.target_key} -> {self.active_model_version or 'pinned_baseline'}"


class ModelDeploymentHistory(models.Model):
    """Immutable audit log of supervised model governance and deployment transitions."""

    EVENT_CHOICES = [
        ('SUBMITTED', 'Submitted for Approval'),
        ('APPROVED', 'Approved'),
        ('REJECTED', 'Rejected'),
        ('ACTIVATED', 'Activated'),
        ('ROLLBACK', 'Rolled Back'),
        ('RETIRED', 'Retired'),
        ('INTEGRITY_FAILED', 'Integrity Verification Failed'),
        ('COMPATIBILITY_FAILED', 'Compatibility Check Failed'),
        ('POLICY_OVERRIDE', 'Policy Warning Override'),
    ]

    target_key = models.CharField(max_length=64, db_index=True)
    event_type = models.CharField(max_length=32, choices=EVENT_CHOICES, db_index=True)
    trained_model = models.ForeignKey(
        TrainedModel,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='deployment_history',
    )
    model_version = models.CharField(max_length=100, blank=True, default='')
    artifact_sha256 = models.CharField(max_length=64, blank=True, default='')
    previous_model_version = models.CharField(max_length=100, blank=True, default='')
    previous_artifact_sha256 = models.CharField(max_length=64, blank=True, default='')
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='model_governance_events',
    )
    actor_username = models.CharField(max_length=150, default='system')
    policy_version = models.CharField(max_length=32, blank=True, default='')
    reason = models.TextField(blank=True, default='')
    is_active_deployment = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-id']

    def __str__(self):
        return f"[{self.event_type}] {self.target_key}: {self.model_version} by {self.actor_username}"
