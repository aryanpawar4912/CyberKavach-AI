import uuid
from django.db import models
from django.utils import timezone


class CaptureLifecycleState(models.TextChoices):
    STOPPED = 'STOPPED', 'Stopped'
    STARTING = 'STARTING', 'Starting'
    RUNNING = 'RUNNING', 'Running'
    STOPPING = 'STOPPING', 'Stopping'
    ERROR = 'ERROR', 'Error'
    PERMISSION_REQUIRED = 'PERMISSION_REQUIRED', 'Permission Required'
    DEVICE_UNAVAILABLE = 'DEVICE_UNAVAILABLE', 'Device Unavailable'


class CaptureSource(models.TextChoices):
    NATIVE_NPCAP = 'native_npcap', 'Native Npcap'
    SYNTHETIC_LAB = 'synthetic_lab', 'Synthetic Lab'
    FLOW_REPLAY = 'flow_replay', 'Flow Replay'


class CaptureInferenceMode(models.TextChoices):
    CAPTURE_ONLY = 'capture_only', 'Capture Only'
    SHADOW = 'shadow', 'Shadow'
    LIVE = 'live', 'Live'
    SHADOW_AND_LIVE = 'shadow_and_live', 'Shadow and Live'


class CaptureSession(models.Model):
    """
    Persisted operational state for the designated LiveCaptureCoordinator session.
    Provides cross-process observability between the capture service (management command)
    and the REST monitoring API, and enforces single-owner session locking.
    """

    session_id = models.CharField(max_length=64, unique=True, default=uuid.uuid4)
    capture_source = models.CharField(
        max_length=32,
        choices=CaptureSource.choices,
        default=CaptureSource.NATIVE_NPCAP,
    )
    status = models.CharField(
        max_length=32,
        choices=CaptureLifecycleState.choices,
        default=CaptureLifecycleState.STOPPED,
        db_index=True,
    )
    is_active = models.BooleanField(default=False, db_index=True)
    stop_requested = models.BooleanField(default=False)
    owner_pid = models.IntegerField(null=True, blank=True)
    owner_host = models.CharField(max_length=128, blank=True, default='')
    interface_name = models.CharField(max_length=255, blank=True, default='')
    bpf_filter = models.CharField(max_length=255, blank=True, default='ip or ip6')

    started_at = models.DateTimeField(null=True, blank=True)
    stopped_at = models.DateTimeField(null=True, blank=True)
    last_packet_at = models.DateTimeField(null=True, blank=True)
    last_health_check_at = models.DateTimeField(default=timezone.now)

    packets_received = models.BigIntegerField(default=0)
    packets_accepted = models.BigIntegerField(default=0)
    packets_rejected = models.BigIntegerField(default=0)
    flows_generated = models.BigIntegerField(default=0)
    flows_expired = models.BigIntegerField(default=0)
    queue_depth = models.IntegerField(default=0)
    queue_high_water_mark = models.IntegerField(default=0)
    queue_configured = models.BooleanField(default=False)
    queue_capacity = models.IntegerField(null=True, blank=True, default=None)
    inference_mode = models.CharField(
        max_length=24,
        choices=CaptureInferenceMode.choices,
        default=CaptureInferenceMode.CAPTURE_ONLY,
    )
    batches_processed = models.BigIntegerField(default=0)
    items_dequeued = models.BigIntegerField(default=0)
    inference_success = models.BigIntegerField(default=0)
    inference_failures = models.BigIntegerField(default=0)
    persistence_failures = models.BigIntegerField(default=0)
    benign_skipped = models.BigIntegerField(default=0)
    detections_persisted = models.BigIntegerField(default=0)
    failures_count = models.BigIntegerField(default=0)
    dropped_count = models.BigIntegerField(default=0)
    retried_count = models.BigIntegerField(default=0)
    worker_running = models.BooleanField(default=False)
    worker_last_heartbeat_at = models.DateTimeField(null=True, blank=True)

    last_error = models.TextField(blank=True, default='')
    npcap_status = models.JSONField(default=dict, blank=True)

    class Meta:
        app_label = 'network'
        ordering = ['-last_health_check_at']

    def __str__(self):
        return f"CaptureSession({self.session_id}, {self.capture_source}, {self.status})"


class BehavioralPortScanAlert(models.Model):
    """
    Persisted behavioral TCP SYN PortScan heuristic alert.

    Strictly separated from ML LiveDetection records: carries explicit
    provenance ('behavioral_portscan_heuristic') and zero fabricated ML metrics.
    """

    event_uuid = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    capture_session = models.ForeignKey(
        CaptureSession,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='behavioral_portscan_alerts',
    )
    provenance = models.CharField(
        max_length=64,
        default='behavioral_portscan_heuristic',
        db_index=True,
    )
    category = models.CharField(max_length=32, default='PortScan')
    source_ip = models.CharField(max_length=64, db_index=True)
    destination_ip = models.CharField(max_length=64, db_index=True)
    distinct_port_count = models.IntegerField()
    destination_ports = models.JSONField(default=list, blank=True)
    window_seconds = models.FloatField(default=10.0)
    threshold = models.IntegerField(default=8)
    detected_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        app_label = 'network'
        ordering = ['-detected_at']

    def __str__(self):
        return (
            f"BehavioralPortScanAlert({self.source_ip} -> {self.destination_ip}, "
            f"ports={self.distinct_port_count}, provenance={self.provenance})"
        )


class PcapReplayStatus(models.TextChoices):
    UPLOADED = 'UPLOADED', 'Uploaded'
    RUNNING = 'RUNNING', 'Running'
    PAUSED = 'PAUSED', 'Paused'
    COMPLETED = 'COMPLETED', 'Completed'
    STOPPED = 'STOPPED', 'Stopped'
    FAILED = 'FAILED', 'Failed'


class PcapReplaySession(models.Model):
    """
    Isolated offline PCAP/PCAPNG replay session for Investigator triage & academic demos.
    Strictly separated from CaptureSession, LiveDetection, and BehavioralPortScanAlert.
    """

    session_id = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    created_by = models.ForeignKey(
        'auth.User',
        on_delete=models.CASCADE,
        related_name='pcap_replay_sessions',
    )
    original_filename = models.CharField(max_length=255)
    file_format = models.CharField(max_length=16)  # 'pcap' | 'pcapng'
    file_size_bytes = models.BigIntegerField(default=0)
    file_sha256 = models.CharField(max_length=64, blank=True, default='')
    temp_file_path = models.CharField(max_length=512, blank=True, default='')
    provenance_label = models.CharField(
        max_length=128,
        default='OFFLINE PCAP REPLAY — NOT NATIVE LIVE TRAFFIC',
    )

    status = models.CharField(
        max_length=24,
        choices=PcapReplayStatus.choices,
        default=PcapReplayStatus.UPLOADED,
        db_index=True,
    )
    speed_multiplier = models.FloatField(default=1.0)
    total_packets_in_file = models.IntegerField(default=0)
    packets_processed = models.IntegerField(default=0)
    flows_generated = models.IntegerField(default=0)
    inference_success = models.IntegerField(default=0)
    inference_failures = models.IntegerField(default=0)
    benign_skipped = models.IntegerField(default=0)

    capture_start_at = models.DateTimeField(null=True, blank=True)
    capture_end_at = models.DateTimeField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class_distribution = models.JSONField(default=dict, blank=True)
    ml_detections = models.JSONField(default=list, blank=True)
    behavioral_alerts = models.JSONField(default=list, blank=True)
    error_message = models.TextField(blank=True, default='')

    class Meta:
        app_label = 'network'
        ordering = ['-created_at']

    def __str__(self):
        return f"PcapReplaySession({self.session_id}, {self.original_filename}, {self.status})"


class SensorRateLimitBucket(models.Model):
    """
    Atomic database-backed per-sensor per-minute rate-limit bucket.
    Shared across Gunicorn workers via PostgreSQL/SQLite with a unique constraint
    on (sensor_hash, window_minute) and atomic F('request_count') + 1 updates.
    """

    sensor_hash = models.CharField(max_length=64, db_index=True)
    window_minute = models.BigIntegerField(db_index=True)
    request_count = models.PositiveIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = 'network'
        constraints = [
            models.UniqueConstraint(
                fields=['sensor_hash', 'window_minute'],
                name='unique_sensor_rate_limit_window',
            ),
        ]

    def __str__(self):
        return f"SensorRateLimitBucket({self.sensor_hash[:12]}, min={self.window_minute}, count={self.request_count})"
