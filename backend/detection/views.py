import os
import pandas as pd
import numpy as np
from rest_framework import viewsets, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError
from django.utils.dateparse import parse_date
from .models import DetectionRecord
from .serializers import DetectionRecordSerializer
from datasets.models import Dataset
from datasets.adapters import find_label_column
from machine_learning.models import TrainedModel
from machine_learning.pipeline import train_threat_model, predict_with_artifact
from alerts.models import SecurityAlert
from audit.models import AuditLog
from dashboard.services import BENIGN_LABELS, UNKNOWN_LABELS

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

        # Look up or train model
        if model_name not in dict(TrainedModel.MODEL_CHOICES):
            return Response(
                {'error': 'Unsupported model_name.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        trained_model = TrainedModel.objects.exclude(
            dataset__is_demo=True
        ).filter(model_name=model_name, dataset=dataset).first()
        if not trained_model or not trained_model.artifact_path or not os.path.exists(trained_model.artifact_path):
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

        # Verify the trained model artifact.
        if not os.path.isfile(trained_model.artifact_path):
            return Response(
                {'error': 'The trained model artifact is unavailable.'},
                status=status.HTTP_409_CONFLICT,
            )

        # Read the original sample for prediction and metadata extraction.
        try:
            df_raw = pd.read_csv(dataset.file.path, nrows=200)
        except (OSError, ValueError, UnicodeDecodeError, pd.errors.ParserError):
            return Response(
                {'error': 'Unable to read the dataset sample.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Use the same saved preprocessing pipeline used during training.
        try:
            preds, confs = predict_with_artifact(
                trained_model.artifact_path,
                df_raw,
                return_confidence=True,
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
        supported_classes = {
            str(label).strip().casefold()
            for label in trained_model.target_classes or []
        }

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

            rec = DetectionRecord(
                dataset=dataset,
                trained_model=trained_model,
                model_name=trained_model.get_model_name_display(),
                prediction=pred_str,
                confidence=conf,
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                features_json=feature_values,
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
                    model_name=trained_model.get_model_name_display(),
                ))

        if alerts_to_create:
            SecurityAlert.objects.bulk_create(alerts_to_create)

        # Audit log
        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Executed threat detection using {trained_model.get_model_name_display()}",
            object_id=f"Dataset-{dataset.id}",
            outcome='success'
        )

        return Response({
            'status': 'success',
            'dataset_id': dataset.id,
            'model_name': trained_model.get_model_name_display(),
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
        return Response(DetectionRecordSerializer(record).data)
