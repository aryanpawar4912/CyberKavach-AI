from django.db import models
from django.conf import settings
from detection.models import DetectionRecord


class SecurityAlert(models.Model):
    SEVERITY_CHOICES = [
        ('critical', 'Critical'),
        ('high', 'High'),
        ('medium', 'Medium'),
        ('warning', 'Warning'),
        ('low', 'Low'),
    ]

    STATUS_CHOICES = [
        ('new', 'New'),
        ('investigating', 'Investigating'),
        ('resolved', 'Resolved'),
        ('dismissed', 'Dismissed'),
        ('false_positive', 'False Positive'),
    ]

    detection_record = models.ForeignKey(DetectionRecord, on_delete=models.CASCADE, related_name='alerts', null=True, blank=True)
    live_detection = models.OneToOneField(
        'detection.LiveDetection',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='alert',
    )
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default='warning')
    prediction = models.CharField(max_length=100)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='new')
    source_ip = models.CharField(max_length=50, blank=True, null=True)
    model_name = models.CharField(max_length=50, default='Random Forest')
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='assigned_alerts',
    )
    investigation_notes = models.TextField(blank=True, default='')
    closure_reason = models.TextField(blank=True, default='')
    closed_at = models.DateTimeField(null=True, blank=True)
    closed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='closed_alerts',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"[{self.severity.upper()}] {self.prediction} - {self.status}"


class AlertAuditHistory(models.Model):
    ACTION_CHOICES = [
        ('created', 'Created'),
        ('status_changed', 'Status Changed'),
        ('assigned', 'Assigned'),
        ('reassigned', 'Reassigned'),
        ('unassigned', 'Unassigned'),
        ('note_added', 'Note Added'),
        ('resolved', 'Resolved'),
        ('false_positive', 'False Positive'),
        ('reopened', 'Reopened'),
    ]

    alert = models.ForeignKey(
        SecurityAlert,
        on_delete=models.PROTECT,
        related_name='audit_history',
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    action = models.CharField(max_length=30, choices=ACTION_CHOICES)
    previous_status = models.CharField(max_length=20, blank=True, default='')
    new_status = models.CharField(max_length=20, blank=True, default='')
    previous_assignee_id = models.CharField(max_length=64, blank=True, default='')
    new_assignee_id = models.CharField(max_length=64, blank=True, default='')
    previous_assignee_username = models.CharField(max_length=150, blank=True, default='')
    new_assignee_username = models.CharField(max_length=150, blank=True, default='')
    comment = models.TextField(blank=True, default='')
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(
                fields=['alert', '-timestamp'],
                name='alerts_audit_alert_ts_idx',
            ),
        ]

    def __str__(self):
        actor_name = self.actor.username if self.actor else 'system'
        return f"[{self.timestamp}] Alert #{self.alert_id} {self.action} by {actor_name}"
