import numpy as np
import pandas as pd
import logging
from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.parsers import MultiPartParser, FormParser
from django.utils import timezone
from .models import Dataset, DatasetFile, DatasetImportJob
from .serializers import (
    DatasetFileSerializer,
    DatasetImportJobSerializer,
    DatasetSerializer,
)
from .adapters import detect_schema, find_label_column
from .local_import import discover_local_files, start_import_job


logger = logging.getLogger(__name__)

class DatasetViewSet(viewsets.ModelViewSet):
    queryset = Dataset.objects.all().order_by('-uploaded_at')
    serializer_class = DatasetSerializer

    def get_queryset(self):
        return super().get_queryset().filter(is_demo=False)


class DatasetStatisticsView(APIView):
    def get(self, request, pk):
        try:
            dataset = Dataset.objects.get(pk=pk, is_demo=False)
        except Dataset.DoesNotExist:
            return Response({'error': 'Dataset not found.'}, status=status.HTTP_404_NOT_FOUND)

        return Response({
            'id': dataset.id,
            'name': dataset.name,
            'status': dataset.status,
            'schema_type': dataset.schema_type,
            'rows': dataset.rows,
            'columns': dataset.columns,
            'missing_values': dataset.missing_values,
            'label_distribution': dataset.label_distribution,
            'features': dataset.features_list,
            'feature_summary': dataset.feature_summary,
            'file_size_bytes': dataset.file_size_bytes,
            'uploaded_at': dataset.uploaded_at,
            'error_message': dataset.error_message,
        })


class DatasetDiscoveryView(APIView):
    def post(self, request):
        try:
            discovered = discover_local_files()
        except FileNotFoundError as exc:
            return Response({'error': str(exc)}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        except OSError:
            logger.exception('Unable to scan the configured CICIDS2017 dataset directory')
            return Response(
                {'error': 'The configured local dataset directory could not be scanned.'},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response({
            'count': len(discovered),
            'results': DatasetFileSerializer(discovered, many=True).data,
        })


class DiscoveredDatasetListView(APIView):
    def get(self, request):
        files = DatasetFile.objects.filter(source='local_cicids2017')
        requested_status = request.query_params.get('status')
        if requested_status:
            if requested_status not in dict(DatasetFile.STATUS_CHOICES):
                return Response(
                    {'error': 'Invalid dataset discovery status.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            files = files.filter(status=requested_status)
        return Response({
            'count': files.count(),
            'results': DatasetFileSerializer(files, many=True).data,
        })


class DatasetImportView(APIView):
    def post(self, request):
        file_ids = request.data.get('file_ids')
        if (
            not isinstance(file_ids, list)
            or not file_ids
            or any(not str(file_id).isdigit() or int(file_id) < 1 for file_id in file_ids)
        ):
            return Response(
                {'error': 'file_ids must be a non-empty list of positive integers.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        file_ids = list(dict.fromkeys(int(file_id) for file_id in file_ids))
        files = list(
            DatasetFile.objects.filter(
                pk__in=file_ids,
                source='local_cicids2017',
            )
        )
        if len(files) != len(file_ids):
            return Response(
                {'error': 'One or more discovered files were not found.'},
                status=status.HTTP_404_NOT_FOUND,
            )
        importable = [
            item for item in files
            if item.status not in {'imported', 'duplicate'}
        ]
        if not importable:
            return Response(
                {'error': 'The selected files are already imported or are duplicates.'},
                status=status.HTTP_409_CONFLICT,
            )

        job = DatasetImportJob.objects.create(
            file_ids=[item.pk for item in importable],
            total_files=len(importable),
            created_by=request.user if request.user.is_authenticated else None,
        )
        try:
            start_import_job(job)
        except RuntimeError:
            job.status = 'failed'
            job.completed_at = timezone.now()
            job.save(update_fields=['status', 'completed_at'])
            logger.exception('Unable to start dataset import job %s', job.pk)
            return Response(
                {'error': 'The dataset import could not be started. Please retry.'},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(
            DatasetImportJobSerializer(job).data,
            status=status.HTTP_202_ACCEPTED,
        )


class DatasetImportProgressView(APIView):
    def get(self, request, pk):
        try:
            job = DatasetImportJob.objects.get(pk=pk, created_by=request.user)
        except DatasetImportJob.DoesNotExist:
            return Response({'error': 'Import job not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(DatasetImportJobSerializer(job).data)


class DatasetQualityView(APIView):
    def get(self, request, pk):
        try:
            dataset = Dataset.objects.get(pk=pk, is_demo=False)
        except Dataset.DoesNotExist:
            return Response({'error': 'Dataset not found.'}, status=status.HTTP_404_NOT_FOUND)
        source_file = dataset.source_files.filter(status='imported').first()
        if source_file is None:
            return Response({
                'id': dataset.pk,
                'missing_values': dataset.missing_values,
                'label_distribution': dataset.label_distribution,
                'quality_report': {},
            })
        return Response({
            'id': dataset.pk,
            'filename': source_file.filename,
            'file_size_bytes': source_file.file_size_bytes,
            'sha256': source_file.sha256,
            'missing_values': dataset.missing_values,
            'label_distribution': dataset.label_distribution,
            'quality_report': source_file.quality_report,
        })


class DatasetLabelsView(APIView):
    def get(self, request, pk):
        try:
            dataset = Dataset.objects.get(pk=pk, is_demo=False)
        except Dataset.DoesNotExist:
            return Response({'error': 'Dataset not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response({
            'id': dataset.pk,
            'label_distribution': dataset.label_distribution,
            'target_labels': sorted(dataset.label_distribution),
        })


class DatasetUploadView(APIView):
    parser_classes = (MultiPartParser, FormParser)

    def post(self, request):
        file_obj = request.FILES.get('file')
        if not file_obj:
            return Response({'error': 'No file uploaded.'}, status=status.HTTP_400_BAD_REQUEST)

        if not file_obj.name.lower().endswith('.csv'):
            return Response({'error': 'Only CSV files are permitted.'}, status=status.HTTP_400_BAD_REQUEST)

        # File size validation (50 MB limit)
        if file_obj.size > 52428800:
            return Response({'error': 'File exceeds maximum size of 50 MB.'}, status=status.HTTP_400_BAD_REQUEST)

        existing = Dataset.objects.filter(
            name=file_obj.name,
            file_size_bytes=file_obj.size,
        ).order_by('-uploaded_at').first()
        if existing:
            return Response({'error': 'This dataset has already been uploaded.'}, status=status.HTTP_409_CONFLICT)

        dataset = Dataset.objects.create(
            name=file_obj.name,
            file=file_obj,
            file_size_bytes=file_obj.size,
            status='processing'
        )

        try:
            df = pd.read_csv(dataset.file.path)
            if df.empty or not len(df.columns):
                raise ValueError('The CSV must include a header and at least one data row.')
            dataset.rows = len(df)
            dataset.columns = len(df.columns)
            dataset.schema_type = detect_schema(df.columns)
            dataset.features_list = [str(c).strip() for c in df.columns.tolist()]

            df = df.copy()
            df.columns = [str(c).strip() for c in df.columns]
            df.replace([np.inf, -np.inf], np.nan, inplace=True)

            missing_dict = df.isnull().sum().to_dict()
            dataset.missing_values = {str(k): int(v) for k, v in missing_dict.items() if v > 0}

            label_col = find_label_column(df)
            if label_col:
                counts = df[label_col].map(lambda value: None if pd.isna(value) or str(value).strip().casefold() in {'', 'nan', 'none', 'null', 'n/a', 'na'} else str(value).strip())
                counts = counts[counts.notna()].value_counts().to_dict()
                dataset.label_distribution = {str(k): int(v) for k, v in counts.items()}

            summaries = {}
            for column in df.select_dtypes(include=['number']).columns:
                values = df[column].replace([np.inf, -np.inf], np.nan).dropna()
                if values.empty:
                    continue
                summaries[column] = {
                    'count': int(values.count()),
                    'mean': float(values.mean()),
                    'min': float(values.min()),
                    'max': float(values.max()),
                }
            dataset.feature_summary = summaries

            dataset.status = 'ready'
            dataset.save()

            return Response(DatasetSerializer(dataset).data, status=status.HTTP_201_CREATED)
        except (
            pd.errors.EmptyDataError,
            pd.errors.ParserError,
            UnicodeDecodeError,
            ValueError,
            OSError,
        ) as e:
            dataset.status = 'error'
            dataset.error_message = str(e)
            dataset.save()
            return Response({'error': f"Failed to parse CSV: {str(e)}"}, status=status.HTTP_400_BAD_REQUEST)
