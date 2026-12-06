import os
import uuid
import hashlib
from datetime import timedelta
from django.conf import settings
import pandas as pd
import numpy as np
from rest_framework import viewsets, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated
from django.utils.dateparse import parse_date, parse_datetime
from django.utils import timezone
from django.db.models import Avg, Count
from .models import DetectionRecord, LiveDetection, PredictedClass
from .serializers import DetectionRecordSerializer, LiveDetectionSerializer
from config.pagination import BoundedPageNumberPagination
from datasets.models import Dataset
from datasets.adapters import find_label_column
from machine_learning.models import TrainedModel
from machine_learning.pipeline import train_threat_model, predict_with_artifact
from machine_learning.inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    PINNED_MODEL_SHA256,
    InferenceIntegrityError,
    InferenceService,
    InferenceValidationError,
)
from alerts.models import SecurityAlert
from audit.models import AuditLog
from dashboard.services import BENIGN_LABELS, UNKNOWN_LABELS
from accounts.models import UserRole
from accounts.permissions import IsInvestigatorOrReadOnlyAdministrator

CRITICAL_ATTACKS = {'infiltration', 'heartbleed', 'ddos', 'bot', 'rootkit', 'backdoor'}
HIGH_ATTACKS = {
    'web attack', 'brute force', 'sql injection', 'dos', 'dos slowloris',
    'dos slowhttptest', 'dos hulk', 'dos goldeneye'
}
MEDIUM_ATTACKS = {'portscan', 'reconnaissance', 'probe', 'ftp-patator', 'ssh-patator'}


def determine_alert_severity(prediction, confidence=None):
    """
    Determine alert severity using defensible, documented rules:
    - If calibrated probability confidence is available:
        >= 0.85: critical
        >= 0.70: high
        >= 0.55: medium
        < 0.55: low
    - If confidence is unavailable (e.g. LinearSVC uncalibrated decision boundary):
        Assign severity using threat impact taxonomy:
        - Critical threats (Infiltration, Heartbleed, DDoS, Bot, Rootkit): critical
        - High-impact threats (Web Attack, Brute Force, SQL Injection, DoS): high
        - Reconnaissance / Probing (PortScan, Reconnaissance, Probe): medium
        - Other classifications: low
    """
    if confidence is not None:
        if confidence >= 0.85:
            return 'critical'
        elif confidence >= 0.70:
            return 'high'
        elif confidence >= 0.55:
            return 'medium'
        else:
            return 'low'

    norm = str(prediction or '').strip().casefold()
    for cat in CRITICAL_ATTACKS:
        if cat in norm:
            return 'critical'
    for cat in HIGH_ATTACKS:
        if cat in norm:
            return 'high'
    for cat in MEDIUM_ATTACKS:
        if cat in norm:
            return 'medium'
    return 'low'


class DetectionPredictView(APIView):
    def post(self, request):
        from django.conf import settings
        if not getattr(settings, 'ML_INFERENCE_ENABLED', False):
            return Response({'error': 'ML inference is disabled.'}, status=403)
        dataset_id = request.data.get('dataset_id')
        model_name = request.data.get('model_name', 'random_forest')

        if not dataset_id:
            dataset = Dataset.objects.filter(
                status='ready', is_demo=False
            ).order_by('-uploaded_at').first()
            if not dataset:
                return Response({'error': 'No dataset available. Upload a dataset first.'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            if not str(dataset_id).isdigit():
                return Response(
                    {'error': 'dataset_id must be a positive integer.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            try:
                dataset = Dataset.objects.get(id=dataset_id, is_demo=False)
            except Dataset.DoesNotExist:
                return Response({'error': 'Dataset not found.'}, status=status.HTTP_404_NOT_FOUND)
            if dataset.status != 'ready':
                return Response(
                    {'error': 'Dataset processing has not completed successfully.'},
                    status=status.HTTP_409_CONFLICT,
                )

        # Check ownership for standard users
        profile = getattr(request.user, 'profile', None)
        if profile and profile.role == UserRole.STANDARD_USER:
            if dataset.uploaded_by != request.user:
                return Response(
                    {'error': 'You do not have permission to run predictions on this dataset.'},
                    status=status.HTTP_403_FORBIDDEN,
                )

        is_standard_user = bool(profile and profile.role == UserRole.STANDARD_USER)

        # Look up or train model
        if model_name not in dict(TrainedModel.MODEL_CHOICES):
            return Response(
                {'error': 'Unsupported model_name.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        trained_model = TrainedModel.objects.exclude(
            dataset__is_demo=True
        ).filter(model_name=model_name, dataset=dataset).first()
        use_benchmark_inference = False
        if not trained_model or not trained_model.artifact_path or not os.path.exists(trained_model.artifact_path):
            if is_standard_user:
                if model_name != 'random_forest':
                    return Response(
                        {
                            'error': (
                                'Standard Users cannot train models. Only the validated Random Forest '
                                'benchmark model is available for inference without Administrator training.'
                            )
                        },
                        status=status.HTTP_403_FORBIDDEN,
                    )
                trained_model = None
                use_benchmark_inference = True
            else:
                try:
                    metrics = train_threat_model(dataset, model_name=model_name)
                    trained_model, _ = TrainedModel.objects.update_or_create(
                        model_name=model_name,
                        dataset=dataset,
                        defaults=metrics
                    )
                except ValueError as exc:
                    return Response(
                        {'error': f'Cannot train on this dataset: {exc}'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )

        # Read the original sample for prediction and metadata extraction.
        try:
            df_raw = pd.read_csv(dataset.file.path, nrows=200)
        except (OSError, ValueError, UnicodeDecodeError, pd.errors.ParserError):
            return Response(
                {'error': 'Unable to read the dataset sample.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if use_benchmark_inference:
            if dataset.schema_type in ('nsl_kdd', 'unsw_nb15'):
                return Response(
                    {
                        'error': (
                            f"Dataset schema '{dataset.schema_type}' is incompatible with the pinned "
                            "8-feature CICIDS2017 Random Forest benchmark model. "
                            "Train or select a model matching this dataset schema."
                        )
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            df_norm = df_raw.rename(columns=lambda col: str(col).strip())
            missing_features = [f for f in BENCHMARK_8_FEATURES if f not in df_norm.columns]
            if missing_features:
                return Response(
                    {'error': f'Invalid input data format: Missing required benchmark feature(s): {missing_features}.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            if len(df_norm) == 0:
                return Response(
                    {'error': 'Dataset contains no rows to analyze.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            service = InferenceService.get_instance()
            preds = []
            confs = []
            try:
                for i in range(len(df_norm)):
                    row_dict = {}
                    for feat in BENCHMARK_8_FEATURES:
                        val = df_norm.iloc[i][feat]
                        row_dict[feat] = val.item() if hasattr(val, 'item') else val
                    result = service.predict(row_dict)
                    preds.append(result.predicted_class)
                    confs.append(
                        max(result.raw_probabilities.values()) if result.raw_probabilities else None
                    )
            except InferenceValidationError as exc:
                return Response(
                    {'error': f'Invalid input data format: {exc}'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            except InferenceIntegrityError:
                return Response(
                    {'error': 'The validated benchmark model artifact is missing or failed integrity verification.'},
                    status=status.HTTP_409_CONFLICT,
                )
            except Exception:
                return Response(
                    {'error': 'Threat prediction failed. Check the dataset and benchmark model.'},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            model_display_name = 'Random Forest'
            artifact_fingerprint = PINNED_MODEL_SHA256
            supported_classes = {str(label).strip().casefold() for label in EXPECTED_CLASSES}
        else:
            # Verify the trained model lifecycle state and artifact file.
            from machine_learning.models import ModelLifecycleState
            disallowed_states = {
                ModelLifecycleState.DRAFT,
                ModelLifecycleState.TRAINING,
                ModelLifecycleState.TRAINING_FAILED,
                ModelLifecycleState.CANDIDATE,
                ModelLifecycleState.REJECTED,
                ModelLifecycleState.RETIRED,
            }
            if getattr(trained_model, 'lifecycle_state', '') in disallowed_states:
                return Response(
                    {'error': f"Model in lifecycle state '{trained_model.lifecycle_state}' cannot be used for inference."},
                    status=status.HTTP_409_CONFLICT,
                )
            if not os.path.isfile(trained_model.artifact_path or ''):
                return Response(
                    {'error': 'The trained model artifact is unavailable.'},
                    status=status.HTTP_409_CONFLICT,
                )

            # Use the same saved preprocessing pipeline used during training.
            try:
                preds, confs = predict_with_artifact(
                    trained_model.artifact_path,
                    df_raw,
                    return_confidence=True,
                    expected_sha256=trained_model.artifact_sha256 or None,
                )
            except (ValueError, KeyError) as exc:
                return Response(
                    {'error': f'Invalid input data format: {exc}'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            except FileNotFoundError:
                return Response(
                    {'error': 'The trained model artifact is missing or unavailable.'},
                    status=status.HTTP_409_CONFLICT,
                )
            except Exception:
                return Response(
                    {'error': 'Threat prediction failed. Check the dataset and trained model.'},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            model_display_name = trained_model.get_model_name_display()
            artifact_fingerprint = None
            if trained_model.artifact_path and os.path.isfile(trained_model.artifact_path):
                try:
                    hasher = hashlib.sha256()
                    with open(trained_model.artifact_path, "rb") as f:
                        while chunk := f.read(1024 * 1024):
                            hasher.update(chunk)
                    artifact_fingerprint = hasher.hexdigest().lower()
                except Exception:
                    pass
            supported_classes = {
                str(label).strip().casefold()
                for label in trained_model.target_classes or []
            }

        # Ensure predictions, confidence scores, and source rows remain aligned.
        if len(preds) != len(df_raw):
            return Response(
                {'error': 'Prediction output does not match the dataset sample.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        if confs is not None and len(confs) != len(preds):
            return Response(
                {'error': 'Prediction confidence output is inconsistent.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        # Exclude the groundtruth label from the displayed feature values.
        label_col = find_label_column(df_raw)
        feature_df = (
            df_raw.drop(columns=[label_col])
            if label_col
            else df_raw.copy()
        )

        trusted_tenant = f"user-{dataset.uploaded_by_id}" if dataset.uploaded_by_id else getattr(settings, 'DEFAULT_TENANT_ID', 'tenant-default')
        trusted_sensor = getattr(settings, 'DEFAULT_SENSOR_ID', 'sensor-primary-lan')

        records_to_create = []
        alerts_to_create = []
        source_column = next(
            (column for column in df_raw.columns
             if column.strip().casefold() in {'src ip', 'source ip', 'src_ip', 'source_ip'}),
            None,
        )
        destination_column = next(
            (column for column in df_raw.columns
             if column.strip().casefold() in {'dst ip', 'destination ip', 'dst_ip', 'destination_ip'}),
            None,
        )
        port_column = next(
            (column for column in df_raw.columns
             if column.strip().casefold() in {'destination port', 'dst port', 'destination_port', 'dst_port'}),
            None,
        )

        for i, pred in enumerate(preds):
            pred_str = str(pred)
            normalized_prediction = pred_str.strip().casefold()
            conf = confs[i] if confs is not None else None
            row = df_raw.iloc[i]
            source_ip = str(row[source_column]).strip() if source_column and pd.notna(row[source_column]) else None
            destination_ip = str(row[destination_column]).strip() if destination_column and pd.notna(row[destination_column]) else None
            destination_port = None
            if port_column and pd.notna(row[port_column]):
                try:
                    destination_port = int(row[port_column])
                except (TypeError, ValueError, OverflowError):
                    destination_port = None
            feature_values = {}
            for key, value in feature_df.iloc[i].items():
                if pd.isna(value):
                    feature_values[str(key)] = None
                    continue

                native_value = value.item() if hasattr(value, 'item') else value

                if isinstance(native_value, float) and not np.isfinite(native_value):
                    feature_values[str(key)] = None
                elif isinstance(native_value, (str, int, float, bool)):
                    feature_values[str(key)] = native_value
                else:
                    feature_values[str(key)] = str(native_value)

            is_verified = bool(source_ip and destination_ip and str(source_ip).strip() not in ('', 'None', 'unknown'))

            rec = DetectionRecord(
                dataset=dataset,
                trained_model=trained_model,
                model_name=model_display_name,
                prediction=pred_str,
                confidence=conf,
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                features_json=feature_values,
                source_type='dataset_batch',
                provenance_status='verified' if is_verified else 'provisional',
                artifact_fingerprint=artifact_fingerprint,
                feature_schema_version='v1-canonical8',
                sensor_id=trusted_sensor,
                tenant_id=trusted_tenant,
                protocol='TCP' if destination_port in (80, 443, 22, 21, 25, 8080) else None,
            )
            records_to_create.append(rec)

        created_records = DetectionRecord.objects.bulk_create(records_to_create)

        for rec in created_records:
            normalized_prediction = rec.prediction.strip().casefold()
            if (
                normalized_prediction in supported_classes
                and normalized_prediction not in BENIGN_LABELS | UNKNOWN_LABELS
            ):
                severity = determine_alert_severity(rec.prediction, rec.confidence)
                alerts_to_create.append(SecurityAlert(
                    detection_record=rec,
                    severity=severity,
                    prediction=rec.prediction,
                    status='new',
                    source_ip=rec.source_ip,
                    model_name=model_display_name,
                ))

        if alerts_to_create:
            SecurityAlert.objects.bulk_create(alerts_to_create)

        # Audit log
        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Executed threat detection using {model_display_name}",
            object_id=f"Dataset-{dataset.id}",
            outcome='success'
        )

        return Response({
            'status': 'success',
            'dataset_id': dataset.id,
            'model_name': model_display_name,
            'total_analyzed': len(created_records),
            'benign_count': sum(
                record.prediction.strip().casefold() in BENIGN_LABELS
                for record in created_records
            ),
            'suspicious_count': len(alerts_to_create),
            'predictions': DetectionRecordSerializer(created_records[:50], many=True).data
        })

class DetectionHistoryViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = DetectionRecord.objects.exclude(dataset__is_demo=True).order_by('-timestamp')
    serializer_class = DetectionRecordSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        user = self.request.user
        if not user.is_authenticated:
            return qs.none()
        profile = getattr(user, 'profile', None)
        if profile and profile.role == UserRole.STANDARD_USER:
            qs = qs.filter(dataset__uploaded_by=user)

        model_filter = self.request.query_params.get('model')
        if model_filter:
            qs = qs.filter(model_name__icontains=model_filter)
        dataset_id = self.request.query_params.get('dataset_id')
        if dataset_id:
            if not dataset_id.isdigit():
                raise ValidationError({'dataset_id': 'Must be a positive integer.'})
            qs = qs.filter(dataset_id=int(dataset_id))
        category = self.request.query_params.get('category')
        if category:
            qs = qs.filter(prediction__iexact=category.strip())
        search = self.request.query_params.get('search')
        if search:
            qs = qs.filter(prediction__icontains=search) | qs.filter(source_ip__icontains=search) | qs.filter(destination_ip__icontains=search)
        start_date = self.request.query_params.get('start_date')
        end_date = self.request.query_params.get('end_date')
        parsed_start = parse_date(start_date) if start_date else None
        parsed_end = parse_date(end_date) if end_date else None
        if (start_date and not parsed_start) or (end_date and not parsed_end):
            raise ValidationError({'date': 'Dates must use YYYY-MM-DD format.'})
        if parsed_start and parsed_end and parsed_start > parsed_end:
            raise ValidationError({'date': 'start_date must be on or before end_date.'})
        if parsed_start:
            qs = qs.filter(timestamp__date__gte=parsed_start)
        if parsed_end:
            qs = qs.filter(timestamp__date__lte=parsed_end)
        return qs


class DetectionDetailView(APIView):
    def get(self, request, pk):
        try:
            record = DetectionRecord.objects.exclude(
                dataset__is_demo=True
            ).select_related('dataset').get(pk=pk)
        except DetectionRecord.DoesNotExist:
            return Response({'error': 'Detection record not found.'}, status=status.HTTP_404_NOT_FOUND)

        profile = getattr(request.user, 'profile', None)
        if profile and profile.role == UserRole.STANDARD_USER:
            if not (record.dataset and record.dataset.uploaded_by == request.user):
                return Response({'error': 'Detection record not found.'}, status=status.HTTP_404_NOT_FOUND)

        return Response(DetectionRecordSerializer(record).data)


class LiveDetectionListView(APIView):
    """
    GET /api/v1/detection/live/
    Read-only paginated listing of Phase 5 LiveDetection records.
    Supports filtering by predicted_class, flow_uuid, min_probability, start, end.
    """
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]
    pagination_class = BoundedPageNumberPagination

    def get(self, request):
        queryset = LiveDetection.objects.all().order_by('-detected_at')

        # Filter by predicted_class
        predicted_class = request.query_params.get('predicted_class')
        if predicted_class:
            valid_classes = set(choice[0] for choice in PredictedClass.choices)
            if predicted_class not in valid_classes:
                raise ValidationError({
                    'predicted_class': f"Invalid predicted_class '{predicted_class}'. Must be one of: {sorted(list(valid_classes))}."
                })
            queryset = queryset.filter(predicted_class=predicted_class)

        # Filter by flow_uuid
        flow_uuid = request.query_params.get('flow_uuid')
        if flow_uuid:
            try:
                parsed_uuid = uuid.UUID(flow_uuid)
            except (ValueError, AttributeError, TypeError):
                raise ValidationError({'flow_uuid': 'Invalid UUID format.'})
            queryset = queryset.filter(flow_uuid=parsed_uuid)

        # Filter by min_probability
        min_probability = request.query_params.get('min_probability')
        if min_probability is not None:
            try:
                prob_val = float(min_probability)
            except (ValueError, TypeError):
                raise ValidationError({'min_probability': 'min_probability must be a valid float between 0.0 and 1.0.'})
            if not (0.0 <= prob_val <= 1.0):
                raise ValidationError({'min_probability': 'min_probability must be between 0.0 and 1.0.'})
            queryset = queryset.filter(predicted_class_probability__gte=prob_val)

        # Filter by start & end datetime or date
        start_param = request.query_params.get('start')
        end_param = request.query_params.get('end')
        parsed_start = None
        parsed_end = None

        if start_param:
            parsed_start = parse_datetime(start_param)
            if parsed_start is None:
                d = parse_date(start_param)
                if d is not None:
                    parsed_start = timezone.make_aware(timezone.datetime.combine(d, timezone.datetime.min.time()))
            if parsed_start is None:
                raise ValidationError({'start': 'Invalid datetime format for start. Use ISO 8601 (e.g. YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DD).'})
            if timezone.is_naive(parsed_start):
                parsed_start = timezone.make_aware(parsed_start)

        if end_param:
            parsed_end = parse_datetime(end_param)
            if parsed_end is None:
                d = parse_date(end_param)
                if d is not None:
                    parsed_end = timezone.make_aware(timezone.datetime.combine(d, timezone.datetime.max.time()))
            if parsed_end is None:
                raise ValidationError({'end': 'Invalid datetime format for end. Use ISO 8601 (e.g. YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DD).'})
            if timezone.is_naive(parsed_end):
                parsed_end = timezone.make_aware(parsed_end)

        if parsed_start and parsed_end and parsed_start > parsed_end:
            raise ValidationError({'date': 'start must be on or before end.'})

        if parsed_start:
            queryset = queryset.filter(detected_at__gte=parsed_start)
        if parsed_end:
            queryset = queryset.filter(detected_at__lte=parsed_end)

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(queryset, request, view=self)
        if page is not None:
            serializer = LiveDetectionSerializer(page, many=True)
            return paginator.get_paginated_response(serializer.data)

        serializer = LiveDetectionSerializer(queryset, many=True)
        return Response(serializer.data)


class LiveDetectionDetailView(APIView):
    """
    GET /api/v1/detection/live/<uuid>/
    Read-only retrieval of a single LiveDetection by flow_uuid.
    """
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request, flow_uuid):
        try:
            parsed_uuid = uuid.UUID(str(flow_uuid))
        except (ValueError, AttributeError, TypeError):
            return Response({'error': 'Invalid UUID format.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            instance = LiveDetection.objects.get(flow_uuid=parsed_uuid)
        except LiveDetection.DoesNotExist:
            return Response({'error': 'Live detection not found.'}, status=status.HTTP_404_NOT_FOUND)

        serializer = LiveDetectionSerializer(instance)
        return Response(serializer.data)


class LiveDetectionStatsView(APIView):
    """
    GET /api/v1/detection/live/stats/
    Aggregates statistics for LiveDetection records within a window_minutes timeframe.
    """
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    DEFAULT_WINDOW_MINUTES = 60
    MAX_WINDOW_MINUTES = 10080  # 7 days

    def get(self, request):
        raw_window = request.query_params.get('window_minutes')
        if raw_window is not None:
            try:
                window_minutes = int(raw_window)
            except (ValueError, TypeError):
                raise ValidationError({'window_minutes': 'window_minutes must be a positive integer.'})
            if window_minutes <= 0:
                raise ValidationError({'window_minutes': 'window_minutes must be greater than 0.'})
            if window_minutes > self.MAX_WINDOW_MINUTES:
                raise ValidationError({'window_minutes': f'window_minutes cannot exceed {self.MAX_WINDOW_MINUTES} (7 days).'})
        else:
            window_minutes = self.DEFAULT_WINDOW_MINUTES

        now = timezone.now()
        start_time = now - timedelta(minutes=window_minutes)

        queryset = LiveDetection.objects.filter(detected_at__gte=start_time, detected_at__lte=now)

        # Aggregations
        aggregates = queryset.aggregate(
            total_detections=Count('id'),
            avg_probability=Avg('predicted_class_probability'),
            avg_latency_ms=Avg('latency_ms'),
        )

        total_detections = aggregates['total_detections'] or 0
        avg_prob = aggregates['avg_probability']
        avg_probability = round(avg_prob, 4) if avg_prob is not None else 0.0
        avg_lat = aggregates['avg_latency_ms']
        avg_latency_ms = round(avg_lat, 2) if avg_lat is not None else 0.0

        # Group by predicted_class
        class_counts = queryset.values('predicted_class').annotate(count=Count('id'))
        counts_dict = {choice[0]: 0 for choice in PredictedClass.choices}
        for item in class_counts:
            c = item['predicted_class']
            counts_dict[c] = item['count']

        return Response({
            'window_minutes': window_minutes,
            'total_detections': total_detections,
            'class_distribution': counts_dict,
            'average_probability': avg_probability,
            'average_latency_ms': avg_latency_ms,
            'generated_at': now.isoformat(),
        })


class ThreatCorrelationEvidenceView(APIView):
    """
    GET /api/v1/detection/<int:pk>/correlation-evidence/
    Returns temporal threat correlation evidence for a specific DetectionRecord.
    Shows whether multi-connection correlation escalates or suppresses the alert.
    Preserves original ML classification and scores.
    Retrieves authentic database-persisted evidence across worker restarts.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        try:
            record = DetectionRecord.objects.exclude(
                dataset__is_demo=True
            ).select_related('dataset', 'trained_model').get(pk=pk)
        except DetectionRecord.DoesNotExist:
            return Response({'error': 'Detection record not found.'}, status=status.HTTP_404_NOT_FOUND)

        profile = getattr(request.user, 'profile', None)
        if profile and profile.role == UserRole.STANDARD_USER:
            if not (record.dataset and record.dataset.uploaded_by == request.user):
                return Response({'error': 'Detection record not found.'}, status=status.HTTP_404_NOT_FOUND)

        from .models import CorrelationEvidenceRecord
        from .services.threat_correlation import correlation_engine

        # 1. Retrieve persistent correlation evidence if already stored in database
        persisted = CorrelationEvidenceRecord.objects.filter(detection_record=record).first()
        if persisted:
            # Multi-tenant boundary check
            if getattr(settings, 'MULTI_TENANT_MODE', False) and profile and profile.role == UserRole.STANDARD_USER:
                user_tenant = f"user-{request.user.id}"
                if persisted.tenant_id and persisted.tenant_id != user_tenant:
                    return Response({'error': 'Access denied across tenant boundary.'}, status=status.HTTP_403_FORBIDDEN)
            return Response(persisted.to_dict())

        # 2. Evaluate on-demand and persist to database
        window_s = correlation_engine.window_seconds
        start_time = record.timestamp - timedelta(seconds=window_s)

        related_qs = DetectionRecord.objects.filter(
            timestamp__gte=start_time,
            timestamp__lte=record.timestamp,
            prediction=record.prediction,
        )
        if record.source_ip:
            related_qs = related_qs.filter(source_ip=record.source_ip)
        if record.destination_port:
            related_qs = related_qs.filter(destination_port=record.destination_port)

        trusted_tenant = record.tenant_id or (
            f"user-{request.user.id}" if (profile and profile.role == UserRole.STANDARD_USER)
            else getattr(settings, 'DEFAULT_TENANT_ID', 'tenant-default')
        )
        trusted_sensor = record.sensor_id or getattr(settings, 'DEFAULT_SENSOR_ID', 'sensor-primary-lan')

        # Determine evidence source & provenance from authentic record origin
        if record.source_type == 'live_packet_capture':
            ev_source = 'live_packet_capture'
            prov_status = 'verified'
        elif record.source_type == 'dataset_batch':
            ev_source = 'dataset_batch'
            prov_status = record.provenance_status or 'provisional'
        elif record.source_type == 'flow_replay':
            ev_source = 'flow_replay'
            prov_status = 'provisional'
        elif record.source_type in ('synthetic_lab_injection', 'test_fixture'):
            ev_source = record.source_type
            prov_status = 'provisional'
        else:
            ev_source = 'unverified_telemetry'
            prov_status = 'unverified'

        evidence = correlation_engine.evaluate_event(
            detection_id=record.id,
            prediction=record.prediction,
            confidence=record.confidence,
            timestamp=record.timestamp,
            source_ip=record.source_ip,
            destination_ip=record.destination_ip,
            destination_port=record.destination_port,
            flow_uuid=record.flow_uuid,
            protocol=record.protocol,
            evidence_source=ev_source,
            provenance_status=prov_status,
            sensor_id=trusted_sensor,
            tenant_id=trusted_tenant,
            persist=True,
        )

        evidence_dict = evidence.to_dict()
        db_related_ids = list(related_qs.values_list('id', flat=True)[:20])
        if db_related_ids and not evidence_dict['related_detection_ids']:
            evidence_dict['related_detection_ids'] = db_related_ids
            evidence_dict['flow_count'] = len(db_related_ids)
            if len(db_related_ids) >= correlation_engine.min_flow_count:
                evidence_dict['decision'] = 'ESCALATED'
                evidence_dict['reason'] = (
                    f"Correlated {len(db_related_ids)} distinct suspicious flows targeting "
                    f"{record.destination_ip or 'target'}:{record.destination_port} within {window_s:.1f}s window."
                )

        return Response(evidence_dict)


class ThreatCorrelationStatusView(APIView):
    """
    GET /api/v1/detection/correlation-status/
    Returns current engine state and configuration for the SOC workspace.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from .services.threat_correlation import correlation_engine
        return Response({
            'mode': correlation_engine.mode,
            'rule_version': correlation_engine.rule_version,
            'window_seconds': correlation_engine.window_seconds,
            'min_flow_count': correlation_engine.min_flow_count,
            'target_classes': list(correlation_engine.target_classes),
            'key_fields': list(correlation_engine.key_fields),
            'evidence_source_default': 'verified_observation',
            'state_storage': 'database_persisted_with_memory_cache',
            'multi_tenant_mode': getattr(settings, 'MULTI_TENANT_MODE', False),
            'default_sensor_id': getattr(settings, 'DEFAULT_SENSOR_ID', 'sensor-primary-lan'),
            'default_tenant_id': getattr(settings, 'DEFAULT_TENANT_ID', 'tenant-default'),
        })


