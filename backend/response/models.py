from django.conf import settings
from django.db import models


class ResponseLifecycleState(models.TextChoices):
    RECOMMENDED = 'RECOMMENDED', 'Recommended'
    DRY_RUN = 'DRY_RUN', 'Dry Run'
    PENDING_APPROVAL = 'PENDING_APPROVAL', 'Pending Approval'
    APPROVED = 'APPROVED', 'Approved'
    SIMULATED = 'SIMULATED', 'Simulated'
    REJECTED = 'REJECTED', 'Rejected'
    EXPIRED = 'EXPIRED', 'Expired'
    ROLLED_BACK = 'ROLLED_BACK', 'Rolled Back'
    FAILED = 'FAILED', 'Failed'


class SupportedResponseAction(models.TextChoices):
    SIMULATE_BLOCK_SOURCE = 'SIMULATE_BLOCK_SOURCE', 'Simulate Block Source'
    SIMULATE_QUARANTINE_FLOW = 'SIMULATE_QUARANTINE_FLOW', 'Simulate Quarantine Flow'
    SIMULATE_RATE_LIMIT_SOURCE = 'SIMULATE_RATE_LIMIT_SOURCE', 'Simulate Rate Limit Source'
    SIMULATE_MONITOR_ONLY = 'SIMULATE_MONITOR_ONLY', 'Simulate Monitor Only'


class SimulationOutcome(models.TextChoices):
    ALLOWED = 'ALLOWED', 'Allowed'
    SIMULATED_BLOCKED = 'SIMULATED_BLOCKED', 'Simulated Blocked'
    SIMULATED_QUARANTINED = 'SIMULATED_QUARANTINED', 'Simulated Quarantined'
    SIMULATED_RATE_LIMITED = 'SIMULATED_RATE_LIMITED', 'Simulated Rate Limited'
    MONITORED = 'MONITORED', 'Monitored'
    RULE_EXPIRED = 'RULE_EXPIRED', 'Rule Expired'


class ThreatResponseRecommendation(models.Model):
    """Deterministic, policy-versioned response recommendation linked to detection/alert/session."""

    detection_record = models.ForeignKey(
        'detection.DetectionRecord',
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='response_recommendations',
    )
    alert = models.ForeignKey(
        'alerts.SecurityAlert',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='response_recommendations',
    )
    capture_session = models.ForeignKey(
        'network.CaptureSession',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='response_recommendations',
    )
    recommended_action = models.CharField(
        max_length=40,
        choices=SupportedResponseAction.choices,
    )
    target_type = models.CharField(max_length=32, default='source_ip')
    target_value = models.CharField(max_length=128, db_index=True)
    rationale = models.TextField()
    policy_version = models.CharField(max_length=32, default='p6-v1.0')
    status = models.CharField(
        max_length=24,
        choices=ResponseLifecycleState.choices,
        default=ResponseLifecycleState.RECOMMENDED,
        db_index=True,
    )
    capture_source_snapshot = models.CharField(max_length=32, blank=True, default='')
    model_version_snapshot = models.CharField(max_length=100, blank=True, default='')
    artifact_fingerprint_snapshot = models.CharField(max_length=64, blank=True, default='')
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='created_response_recommendations',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-id']

    def __str__(self):
        return f"[{self.status}] {self.recommended_action} -> {self.target_value}"


class ThreatResponseAction(models.Model):
    """Governed, bounded, synthetic-lab-only virtual response action."""

    recommendation = models.ForeignKey(
        ThreatResponseRecommendation,
        on_delete=models.PROTECT,
        related_name='actions',
    )
    action_type = models.CharField(max_length=40, choices=SupportedResponseAction.choices)
    target_type = models.CharField(max_length=32, default='source_ip')
    target_value = models.CharField(max_length=128, db_index=True)
    capture_session = models.ForeignKey(
        'network.CaptureSession',
        on_delete=models.PROTECT,
        related_name='response_actions',
    )
    capture_source_snapshot = models.CharField(max_length=32)
    state = models.CharField(
        max_length=24,
        choices=ResponseLifecycleState.choices,
        default=ResponseLifecycleState.PENDING_APPROVAL,
        db_index=True,
    )
    policy_version = models.CharField(max_length=32, default='p6-v1.0')
    dry_run_summary = models.JSONField(default=dict, blank=True)
    dry_run_passed = models.BooleanField(default=False)
    ttl_seconds = models.PositiveIntegerField(default=300)
    idempotency_key = models.CharField(max_length=128, unique=True)
    rate_limit_max_events = models.PositiveIntegerField(default=10)
    rate_limit_window_seconds = models.PositiveIntegerField(default=60)
    reason = models.TextField(blank=True, default='')
    rejection_reason = models.TextField(blank=True, default='')
    rollback_reason = models.TextField(blank=True, default='')

    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='approved_response_actions',
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    executed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='executed_response_actions',
    )
    executed_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    rolled_back_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='rolled_back_response_actions',
    )
    rolled_back_at = models.DateTimeField(null=True, blank=True)
    expired_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='created_response_actions',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-id']
        indexes = [
            models.Index(fields=['capture_session', 'state']),
            models.Index(fields=['capture_session', 'target_value', 'state']),
        ]

    def __str__(self):
        return f"[{self.state}] {self.action_type} ({self.target_value})"


class LabSimulationEvent(models.Model):
    """Immutable audit record of virtual policy evaluation inside LabPolicySimulator."""

    response_action = models.ForeignKey(
        ThreatResponseAction,
        on_delete=models.PROTECT,
        related_name='simulation_events',
    )
    session_id = models.CharField(max_length=64, db_index=True)
    event_ref = models.CharField(max_length=128, blank=True, default='')
    source_ip = models.CharField(max_length=64, blank=True, default='')
    flow_uuid = models.CharField(max_length=64, blank=True, default='')
    simulated_outcome = models.CharField(
        max_length=32,
        choices=SimulationOutcome.choices,
        db_index=True,
    )
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-id']

    def __str__(self):
        return f"[{self.simulated_outcome}] session={self.session_id} target={self.source_ip or self.flow_uuid}"
