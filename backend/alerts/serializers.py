from rest_framework import serializers
from django.contrib.auth import get_user_model
from django.db.models import Q
from .models import SecurityAlert, AlertAuditHistory
from detection.models import LiveDetection

User = get_user_model()


def get_analyst_eligibility_filter():
    return (
        Q(first_name__icontains='Analyst') |
        Q(first_name__icontains='Hunter') |
        Q(first_name__icontains='Engineer') |
        Q(first_name__icontains='SOC') |
        Q(first_name__icontains='Admin') |
        Q(is_staff=True) |
        Q(is_superuser=True)
    )


class AlertUserSummarySerializer(serializers.ModelSerializer):
    role = serializers.CharField(source='first_name', read_only=True)

    class Meta:
        model = User
        fields = ('id', 'username', 'role')
        read_only_fields = fields


class AlertAuditHistorySerializer(serializers.ModelSerializer):
    actor_username = serializers.CharField(source='actor.username', read_only=True, default='system')

    class Meta:
        model = AlertAuditHistory
        fields = (
            'id',
            'alert',
            'actor',
            'actor_username',
            'action',
            'previous_status',
            'new_status',
            'previous_assignee_id',
            'new_assignee_id',
            'previous_assignee_username',
            'new_assignee_username',
            'comment',
            'timestamp',
        )
        read_only_fields = fields


class SecurityAlertSerializer(serializers.ModelSerializer):
    assigned_to_user = AlertUserSummarySerializer(source='assigned_to', read_only=True)
    closed_by_user = AlertUserSummarySerializer(source='closed_by', read_only=True)
    live_detection_uuid = serializers.SerializerMethodField()

    class Meta:
        model = SecurityAlert
        fields = '__all__'
        read_only_fields = (
            'id',
            'created_at',
            'updated_at',
            'live_detection',
            'detection_record',
            'prediction',
            'model_name',
            'status',
            'assigned_to',
            'investigation_notes',
            'closure_reason',
            'closed_at',
            'closed_by',
        )

    def get_live_detection_uuid(self, obj):
        if obj.live_detection_id and obj.live_detection:
            return str(obj.live_detection.flow_uuid)
        return None


class SecurityAlertUpdateSerializer(serializers.ModelSerializer):
    """Serializer for PATCH /api/v1/alerts/{id}/ allowing only safe, non-triage fields."""
    class Meta:
        model = SecurityAlert
        fields = ('severity', 'source_ip')

    def validate(self, attrs):
        # Explicitly reject protected fields if present in initial request data
        protected_fields = {
            'status', 'assigned_to', 'assigned_to_id', 'investigation_notes',
            'closure_reason', 'closed_at', 'closed_by', 'live_detection',
            'live_detection_id', 'detection_record', 'detection_record_id',
            'prediction', 'model_name'
        }
        sent_keys = set(self.initial_data.keys())
        intercepted = sent_keys.intersection(protected_fields)
        if intercepted:
            raise serializers.ValidationError({
                field: f"Field '{field}' cannot be modified directly via PATCH. Use dedicated triage/assignment actions."
                for field in intercepted
            })
        return attrs


class AlertAssignRequestSerializer(serializers.Serializer):
    assigned_to_id = serializers.IntegerField(required=False, allow_null=True)
    comment = serializers.CharField(required=False, allow_blank=True, default='')

    def validate_assigned_to_id(self, value):
        if value is not None:
            if not User.objects.filter(pk=value, is_active=True).filter(get_analyst_eligibility_filter()).exists():
                raise serializers.ValidationError(f"User with id {value} is not an eligible active security analyst.")
        return value


class AlertTriageRequestSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=SecurityAlert.STATUS_CHOICES)
    closure_reason = serializers.CharField(required=False, allow_blank=True, default='')
    comment = serializers.CharField(required=False, allow_blank=True, default='')

    def validate(self, attrs):
        target_status = attrs.get('status')
        closure_reason = attrs.get('closure_reason', '').strip()

        # If marking false_positive or resolved, closure reason is strongly recommended or validated
        if target_status in ('resolved', 'false_positive') and not closure_reason:
            attrs['closure_reason'] = f"Alert marked as {target_status} by analyst."

        return attrs


class AlertNotesRequestSerializer(serializers.Serializer):
    note = serializers.CharField(required=True, allow_blank=False, min_length=1)

    def validate_note(self, value):
        cleaned = value.strip()
        if not cleaned:
            raise serializers.ValidationError("Investigation note cannot be empty.")
        return cleaned


class AlertFromDetectionRequestSerializer(serializers.Serializer):
    flow_uuid = serializers.UUIDField(required=True)
    severity = serializers.ChoiceField(choices=SecurityAlert.SEVERITY_CHOICES, required=False, default='high')
    comment = serializers.CharField(required=False, allow_blank=True, default='')
