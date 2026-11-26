from django.db import models
from django.core.validators import MinValueValidator, MaxValueValidator, RegexValidator
from django.utils import timezone
from django.db.models import CheckConstraint, Q


# Optional import of Dataset – may be unavailable in test environment
try:
    from datasets.models import Dataset
except ImportError:  # pragma: no cover
    # Define a minimal abstract placeholder to satisfy type references
    class Dataset(models.Model):
        class Meta:
            abstract = True


class PredictedClass(models.TextChoices):
    BRUTE_FORCE = 'BruteForce', 'Brute Force'
    DDOS = 'DDoS', 'DDoS'
    PORT_SCAN = 'PortScan', 'Port Scan'


class LiveDetection(models.Model):
    flow_uuid = models.UUIDField(unique=True, editable=False)
    predicted_class = models.CharField(max_length=20, choices=PredictedClass.choices)
    predicted_class_probability = models.FloatField(validators=[MinValueValidator(0.0), MaxValueValidator(1.0)])
    model_sha256 = models.CharField(max_length=64, validators=[RegexValidator(regex=r'^[0-9a-fA-F]{64}$')])
    detected_at = models.DateTimeField(default=timezone.now)
    latency_ms = models.FloatField(validators=[MinValueValidator(0.0)])

    class Meta:
        ordering = ['-detected_at']
        verbose_name = 'Live Detection'
        verbose_name_plural = 'Live Detections'
        constraints = [
            CheckConstraint(condition=Q(predicted_class_probability__gte=0.0) & Q(predicted_class_probability__lte=1.0), name='live_detection_probability_range'),
            CheckConstraint(condition=Q(latency_ms__gte=0.0), name='live_detection_latency_non_negative'),
            CheckConstraint(condition=Q(predicted_class__in=[PredictedClass.BRUTE_FORCE, PredictedClass.DDOS, PredictedClass.PORT_SCAN]), name='live_detection_predicted_class_allowed'),
        ]

    def __str__(self):
        return f"{self.flow_uuid} - {self.predicted_class}"


class DetectionRecord(models.Model):
    dataset = models.ForeignKey(Dataset, on_delete=models.SET_NULL, null=True, blank=True, related_name='detections')
    trained_model = models.ForeignKey(
        'machine_learning.TrainedModel',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='detection_records',
    )
    model_name = models.CharField(max_length=50, default='random_forest')
    prediction = models.CharField(max_length=100)
    confidence = models.FloatField(null=True, blank=True)
    source_ip = models.CharField(max_length=50, blank=True, null=True)
    destination_ip = models.CharField(max_length=50, blank=True, null=True)
    destination_port = models.IntegerField(null=True, blank=True)
    features_json = models.JSONField(default=dict, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"[{self.prediction}] {self.source_ip} -> {self.destination_ip}"