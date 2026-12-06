from rest_framework import serializers

from .models import LabSimulationEvent, ThreatResponseAction, ThreatResponseRecommendation
from .services import SIMULATION_DISCLAIMER


class ThreatResponseRecommendationSerializer(serializers.ModelSerializer):
    capture_session_uuid = serializers.CharField(source="capture_session.session_id", read_only=True)
    created_by_username = serializers.CharField(source="created_by.username", read_only=True, default="system")
    detection_prediction = serializers.CharField(source="detection_record.prediction", read_only=True, default="")
    alert_severity = serializers.CharField(source="alert.severity", read_only=True, default="")
    disclaimer = serializers.SerializerMethodField()

    class Meta:
        model = ThreatResponseRecommendation
        fields = [
            "id",
            "detection_record",
            "alert",
            "capture_session",
            "capture_session_uuid",
            "recommended_action",
            "target_type",
            "target_value",
            "rationale",
            "policy_version",
            "status",
            "capture_source_snapshot",
            "model_version_snapshot",
            "artifact_fingerprint_snapshot",
            "detection_prediction",
            "alert_severity",
            "created_by_username",
            "created_at",
            "disclaimer",
        ]

    def get_disclaimer(self, _obj):
        return SIMULATION_DISCLAIMER


class ThreatResponseActionSerializer(serializers.ModelSerializer):
    capture_session_uuid = serializers.CharField(source="capture_session.session_id", read_only=True)
    approved_by_username = serializers.CharField(source="approved_by.username", read_only=True, default="")
    executed_by_username = serializers.CharField(source="executed_by.username", read_only=True, default="")
    rolled_back_by_username = serializers.CharField(source="rolled_back_by.username", read_only=True, default="")
    created_by_username = serializers.CharField(source="created_by.username", read_only=True, default="")
    disclaimer = serializers.SerializerMethodField()

    class Meta:
        model = ThreatResponseAction
        fields = [
            "id",
            "recommendation",
            "action_type",
            "target_type",
            "target_value",
            "capture_session",
            "capture_session_uuid",
            "capture_source_snapshot",
            "state",
            "policy_version",
            "dry_run_summary",
            "dry_run_passed",
            "ttl_seconds",
            "idempotency_key",
            "rate_limit_max_events",
            "rate_limit_window_seconds",
            "reason",
            "rejection_reason",
            "rollback_reason",
            "approved_by_username",
            "approved_at",
            "executed_by_username",
            "executed_at",
            "expires_at",
            "rolled_back_by_username",
            "rolled_back_at",
            "expired_at",
            "created_by_username",
            "created_at",
            "disclaimer",
        ]

    def get_disclaimer(self, _obj):
        return SIMULATION_DISCLAIMER


class LabSimulationEventSerializer(serializers.ModelSerializer):
    action_type = serializers.CharField(source="response_action.action_type", read_only=True)
    disclaimer = serializers.SerializerMethodField()

    class Meta:
        model = LabSimulationEvent
        fields = [
            "id",
            "response_action",
            "action_type",
            "session_id",
            "event_ref",
            "source_ip",
            "flow_uuid",
            "simulated_outcome",
            "metadata",
            "created_at",
            "disclaimer",
        ]

    def get_disclaimer(self, _obj):
        return SIMULATION_DISCLAIMER
