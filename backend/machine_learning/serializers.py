import os

from rest_framework import serializers
from .models import (
    ExperimentalAnomalyModel,
    ModelDeploymentHistory,
    ModelDeploymentTarget,
    ModelLifecycleState,
    TrainedModel,
)


class TrainedModelSerializer(serializers.ModelSerializer):
    model_name_display = serializers.CharField(source='get_model_name_display', read_only=True)
    dataset_name = serializers.CharField(source='dataset.name', read_only=True)
    dataset_schema_type = serializers.CharField(source='dataset.schema_type', read_only=True, default=None)
    approved_by_username = serializers.CharField(source='approved_by.username', read_only=True, default=None)
    artifact_available = serializers.SerializerMethodField()
    artifact_verified = serializers.SerializerMethodField()
    evaluation_available = serializers.SerializerMethodField()
    is_active_deployment = serializers.SerializerMethodField()

    class Meta:
        model = TrainedModel
        fields = (
            'id', 'model_name', 'model_name_display', 'model_version',
            'dataset', 'dataset_name', 'dataset_schema_type',
            'dataset_schema_version', 'target_mode', 'artifact_sha256',
            'training_metadata', 'evaluation_type',
            'evaluation_timestamp', 'evaluation_available', 'accuracy',
            'precision', 'recall', 'f1_score', 'false_positive_rate',
            'confusion_matrix', 'per_class_metrics', 'feature_importance',
            'features_used', 'target_classes', 'trained_at',
            'lifecycle_state', 'deployment_target', 'approved_by_username',
            'approved_at', 'approval_notes', 'rejection_reason', 'policy_version',
            'artifact_available', 'artifact_verified', 'is_active_deployment',
        )

    def get_artifact_available(self, obj):
        return bool(obj.artifact_path and os.path.isfile(obj.artifact_path))

    def get_artifact_verified(self, obj):
        if not (obj.artifact_path and os.path.isfile(obj.artifact_path) and obj.artifact_sha256):
            return False
        from .pipeline import compute_file_sha256
        try:
            return compute_file_sha256(obj.artifact_path) == obj.artifact_sha256.lower()
        except OSError:
            return False

    def get_evaluation_available(self, obj):
        return obj.evaluation_type == 'held_out_test' and obj.evaluation_timestamp is not None

    def get_is_active_deployment(self, obj):
        return obj.lifecycle_state == ModelLifecycleState.ACTIVE and ModelDeploymentTarget.objects.filter(
            active_trained_model=obj
        ).exists()


class ExperimentalAnomalyModelSerializer(serializers.ModelSerializer):
    algorithm_display = serializers.CharField(source='get_algorithm_display', read_only=True)
    dataset_name = serializers.CharField(source='dataset.name', read_only=True, default=None)
    dataset_schema_type = serializers.CharField(source='dataset.schema_type', read_only=True, default=None)
    artifact_available = serializers.SerializerMethodField()
    artifact_verified = serializers.SerializerMethodField()

    class Meta:
        model = ExperimentalAnomalyModel
        fields = (
            'id', 'algorithm', 'algorithm_display', 'model_version',
            'dataset', 'dataset_name', 'dataset_schema_type',
            'dataset_schema_version', 'target_mode', 'benign_label',
            'artifact_sha256', 'features_used', 'thresholds',
            'evaluation_results', 'provenance', 'is_experimental',
            'created_at', 'artifact_available', 'artifact_verified',
        )

    def get_artifact_available(self, obj):
        return bool(obj.artifact_path and os.path.isfile(obj.artifact_path))

    def get_artifact_verified(self, obj):
        if not (obj.artifact_path and os.path.isfile(obj.artifact_path) and obj.artifact_sha256):
            return False
        from .anomaly_pipeline import compute_anomaly_sha256
        try:
            return compute_anomaly_sha256(obj.artifact_path) == obj.artifact_sha256.lower()
        except OSError:
            return False
