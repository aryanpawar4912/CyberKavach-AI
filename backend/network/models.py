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
