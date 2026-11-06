from rest_framework import serializers
from .models import Dataset, DatasetFile, DatasetImportJob


class DatasetFileSerializer(serializers.ModelSerializer):
    duplicate_of = serializers.PrimaryKeyRelatedField(read_only=True)
    dataset = serializers.PrimaryKeyRelatedField(read_only=True)

    class Meta:
        model = DatasetFile
        fields = (
            'id', 'filename', 'file_size_bytes', 'sha256', 'source',
            'status', 'discovered_at', 'quality_report', 'error_message',
            'duplicate_of', 'dataset',
        )
        read_only_fields = fields


class DatasetImportJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = DatasetImportJob
        fields = (
            'id', 'status', 'total_files', 'completed_files', 'imported_files',
            'failed_files', 'duplicate_files', 'created_at', 'completed_at',
        )
        read_only_fields = fields

class DatasetSerializer(serializers.ModelSerializer):
    class Meta:
        model = Dataset
        fields = '__all__'
        read_only_fields = ('rows', 'columns', 'schema_type', 'status', 'is_demo', 'missing_values', 'label_distribution', 'features_list', 'feature_summary', 'uploaded_at', 'file_size_bytes')
