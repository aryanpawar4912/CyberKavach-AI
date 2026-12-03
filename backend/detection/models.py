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


class DetectionSourceType(models.TextChoices):
    DATASET_BATCH = 'dataset_batch', 'Dataset Batch'
    FLOW_REPLAY = 'flow_replay', 'Flow Replay'
    LIVE_PACKET_CAPTURE = 'live_packet_capture', 'Live Packet Capture'
    EXTERNAL_FLOW_TELEMETRY = 'external_flow_telemetry', 'External Flow Telemetry'
    SYNTHETIC_LAB_INJECTION = 'synthetic_lab_injection', 'Synthetic Lab Injection'
    TEST_FIXTURE = 'test_fixture', 'Test Fixture'
    UNVERIFIED = 'unverified', 'Unverified / Unknown'


class ProvenanceStatus(models.TextChoices):
    VERIFIED = 'verified', 'Verified'
    PROVISIONAL = 'provisional', 'Provisional'
    UNVERIFIED = 'unverified', 'Unverified'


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

    # Phase 0.9 Detection Provenance & Traceability Fields
    source_type = models.CharField(
        max_length=30,
        choices=DetectionSourceType.choices,
        default=DetectionSourceType.UNVERIFIED,
        help_text="Origin of the detection telemetry: batch dataset, replay, live capture, or fixture."
    )
    provenance_status = models.CharField(
        max_length=20,
        choices=ProvenanceStatus.choices,
        default=ProvenanceStatus.UNVERIFIED,
        help_text="Verification tier of the detection: verified observation, provisional simulation, or unverified."
    )
    artifact_fingerprint = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        help_text="SHA-256 hex digest of the exact model artifact producing this prediction."
    )
    feature_schema_version = models.CharField(
        max_length=20,
        default='v1-canonical8',
        blank=True,
        help_text="Version of the canonical feature contract used during inference."
    )
    flow_uuid = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        db_index=True,
        help_text="Unique flow identifier from network flow table or live sniffer."
    )
    sensor_id = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        db_index=True,
        help_text="Identifier of the reporting network sensor or probe."
    )
    tenant_id = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        db_index=True,
        help_text="Multi-tenant account or organization domain identifier."
    )
    protocol = models.CharField(
        max_length=20,
        blank=True,
        null=True,
        help_text="Transport protocol (e.g. TCP, UDP)."
    )

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"[{self.prediction}] {self.source_ip} -> {self.destination_ip}"


class CorrelationEvidenceRecord(models.Model):
    """
    Immutable persistence layer for temporal threat correlation decisions.
    Preserves authentic correlation audit trail across worker restarts, process recycles,
    and distributed multi-worker environments.
    """
    class Decision(models.TextChoices):
        ESCALATED = 'ESCALATED', 'Escalated'
        SUPPRESSED = 'SUPPRESSED', 'Suppressed'
        ISOLATED = 'ISOLATED', 'Isolated'
        SKIPPED = 'SKIPPED', 'Skipped'

    class EvidenceSource(models.TextChoices):
        VERIFIED_OBSERVATION = 'verified_observation', 'Verified Observation'
        PROVISIONAL_SIMULATION = 'provisional_simulation', 'Provisional Simulation'
        UNVERIFIED_TELEMETRY = 'unverified_telemetry', 'Unverified Telemetry'
        DATASET_BATCH = 'dataset_batch', 'Dataset Batch'
        FLOW_REPLAY = 'flow_replay', 'Flow Replay'
        LIVE_PACKET_CAPTURE = 'live_packet_capture', 'Live Packet Capture'
        SYNTHETIC_LAB_INJECTION = 'synthetic_lab_injection', 'Synthetic Lab Injection'
        TEST_FIXTURE = 'test_fixture', 'Test Fixture'

    detection_record = models.ForeignKey(
        DetectionRecord,
        on_delete=models.CASCADE,
        related_name='correlation_evidence_records',
        null=True,
        blank=True
    )
    decision = models.CharField(max_length=20, choices=Decision.choices)
    rule_version = models.CharField(max_length=50, default='v1.0-5in60s')
    rule_window_seconds = models.FloatField(default=60.0)
    rule_min_flow_count = models.IntegerField(default=5)
    flow_count = models.IntegerField(default=1)
    correlation_key = models.CharField(max_length=255, db_index=True)

    source_ip = models.CharField(max_length=50, blank=True, null=True, db_index=True)
    destination_ip = models.CharField(max_length=50, blank=True, null=True)
    destination_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=20, blank=True, null=True)
    sensor_id = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    tenant_id = models.CharField(max_length=64, blank=True, null=True, db_index=True)

    original_prediction = models.CharField(max_length=100)
    confidence = models.FloatField(null=True, blank=True)

    evidence_source = models.CharField(max_length=50, choices=EvidenceSource.choices, default=EvidenceSource.UNVERIFIED_TELEMETRY)
    provenance_status = models.CharField(max_length=20, choices=ProvenanceStatus.choices, default=ProvenanceStatus.UNVERIFIED)
    reason = models.TextField()
    mode = models.CharField(max_length=20, default='simulation')
    related_detection_ids = models.JSONField(default=list, blank=True)
    evaluated_at = models.DateTimeField(default=timezone.now, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-evaluated_at']
        verbose_name = 'Correlation Evidence Record'
        verbose_name_plural = 'Correlation Evidence Records'
        indexes = [
            models.Index(fields=['correlation_key', 'evaluated_at']),
            models.Index(fields=['tenant_id', 'sensor_id']),
        ]

    def save(self, *args, **kwargs):
        if self.provenance_status == ProvenanceStatus.UNVERIFIED:
            if self.evidence_source in (self.EvidenceSource.SYNTHETIC_LAB_INJECTION, self.EvidenceSource.FLOW_REPLAY):
                self.provenance_status = ProvenanceStatus.PROVISIONAL
            elif self.evidence_source in (self.EvidenceSource.LIVE_PACKET_CAPTURE, self.EvidenceSource.DATASET_BATCH):
                self.provenance_status = ProvenanceStatus.VERIFIED
            elif self.detection_record and self.detection_record.provenance_status:
                self.provenance_status = self.detection_record.provenance_status
        super().save(*args, **kwargs)

    def __str__(self):
        return f"[{self.decision}] key={self.correlation_key} count={self.flow_count} ({self.evaluated_at})"

    def to_dict(self):
        return {
            'id': self.id,
            'detection_id': self.detection_record_id,
            'decision': self.decision,
            'rule_version': self.rule_version,
            'window_seconds': self.rule_window_seconds,
            'min_flow_count': self.rule_min_flow_count,
            'flow_count': self.flow_count,
            'correlation_key': self.correlation_key,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'destination_port': self.destination_port,
            'protocol': self.protocol,
            'sensor_id': self.sensor_id,
            'tenant_id': self.tenant_id,
            'original_prediction': self.original_prediction,
            'confidence': self.confidence,
            'evidence_source': self.evidence_source,
            'provenance_status': self.provenance_status,
            'reason': self.reason,
            'mode': self.mode,
            'related_detection_ids': list(self.related_detection_ids or []),
            'evaluated_at': self.evaluated_at.isoformat() if self.evaluated_at else None,
            'persistence_status': 'persisted_in_database',
        }