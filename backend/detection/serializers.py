from rest_framework import serializers
from .models import DetectionRecord, LiveDetection, CorrelationEvidenceRecord


class DetectionRecordSerializer(serializers.ModelSerializer):
    dataset_name = serializers.CharField(source='dataset.name', read_only=True)

    class Meta:
        model = DetectionRecord
        fields = '__all__'


class CorrelationEvidenceRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = CorrelationEvidenceRecord
        fields = '__all__'


class LiveDetectionSerializer(serializers.ModelSerializer):
    class Meta:
        model = LiveDetection
        fields = [
            'id',
            'flow_uuid',
            'predicted_class',
            'predicted_class_probability',
            'model_sha256',
            'detected_at',
            'latency_ms',
        ]
        read_only_fields = fields

