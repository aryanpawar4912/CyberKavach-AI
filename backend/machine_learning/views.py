import json
from pathlib import Path
from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import ModelLifecycleState, TrainedModel
from .serializers import TrainedModelSerializer
from .pipeline import train_threat_model
from .inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    PINNED_MODEL_SHA256,
    InferenceIntegrityError,
    InferenceService,
    resolve_default_model_path,
)
from datasets.models import Dataset
from audit.models import AuditLog
from rest_framework.exceptions import ValidationError
from accounts.permissions import IsApplicationAdministrator


def models_for_request(request):
    models = TrainedModel.objects.exclude(
        dataset__is_demo=True
    ).select_related('dataset').order_by('-trained_at')
    dataset_id = request.query_params.get('dataset_id')
    if dataset_id:
        if not dataset_id.isdigit():
            raise ValidationError({'dataset_id': 'Must be a positive integer.'})
        models = models.filter(dataset_id=int(dataset_id))
    return models


class ModelViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = TrainedModel.objects.all().order_by('-trained_at')
    serializer_class = TrainedModelSerializer

    def get_queryset(self):
        return models_for_request(self.request)


class ModelMetricsView(APIView):
    def get(self, request):
        models = models_for_request(request)
        serializer = TrainedModelSerializer(models, many=True)
        return Response(serializer.data)


class ModelComparisonView(APIView):
    def get(self, request):
        models = models_for_request(request)
        return Response(TrainedModelSerializer(models, many=True).data)


class ModelEvaluationMetricsView(APIView):
    def get(self, request, pk):
        try:
            model = TrainedModel.objects.exclude(
                dataset__is_demo=True
            ).select_related('dataset').get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({'error': 'Model not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(TrainedModelSerializer(model).data)


class BenchmarkModelStatusView(APIView):
    """Read-only status and verified validation metrics for the pinned Random Forest v2 benchmark artifact."""

    def get(self, request):
        artifact_path = Path(resolve_default_model_path())
        payload = {
            'model_name': 'random_forest',
            'display_name': 'Random Forest',
            'model_version': 'v2_validated',
            'artifact_available': False,
            'sha256': PINNED_MODEL_SHA256,
            'features': list(BENCHMARK_8_FEATURES),
            'target_classes': list(EXPECTED_CLASSES),
            'evaluation_available': False,
            'evaluation_type': None,
            'dataset_name': 'CICIDS2017 Benchmark (Validation)',
            'accuracy': None,
            'precision': None,
            'recall': None,
            'f1_score': None,
            'false_positive_rate': None,
            'feature_importance': [],
            'per_class_metrics': {},
            'confusion_matrix': [],
        }

        if not artifact_path.is_file():
            return Response(payload)

        service = InferenceService.get_instance()
        try:
            service.ensure_loaded()
        except InferenceIntegrityError:
            return Response(payload)

        payload['artifact_available'] = True
        payload['model_version'] = service._model_version or 'v2_validated'

        importances = getattr(service._model, 'feature_importances_', None)
        if importances is not None and len(importances) == len(BENCHMARK_8_FEATURES):
            items = [
                {'feature': feat, 'importance': float(imp)}
                for feat, imp in zip(BENCHMARK_8_FEATURES, importances)
            ]
            items.sort(key=lambda x: x['importance'], reverse=True)
            payload['feature_importance'] = items

        metrics_path = artifact_path.parent / 'validation_metrics.json'
        if metrics_path.is_file():
            try:
                raw = json.loads(metrics_path.read_text(encoding='utf-8'))
                obs = raw.get('observation_weighted') or {}
                per_class_raw = obs.get('per_class') or {}
                per_class_formatted = {}
                fpr_values = []
                for label in EXPECTED_CLASSES:
                    stats = per_class_raw.get(label)
                    if isinstance(stats, dict):
                        per_class_formatted[label] = {
                            'precision': stats.get('precision'),
                            'recall': stats.get('recall'),
                            'f1-score': stats.get('f1_score'),
                            'support': int(stats['support']) if stats.get('support') is not None else None,
                        }
                        fp = stats.get('false_positives')
                        tn = stats.get('true_negatives')
                        if fp is not None and tn is not None and (fp + tn) > 0:
                            fpr_values.append(float(fp) / float(fp + tn))

                payload.update({
                    'evaluation_available': True,
                    'evaluation_type': 'benchmark_validation',
                    'accuracy': obs.get('accuracy'),
                    'precision': obs.get('weighted_precision'),
                    'recall': obs.get('weighted_recall'),
                    'f1_score': obs.get('weighted_f1'),
                    'false_positive_rate': (sum(fpr_values) / len(fpr_values)) if fpr_values else None,
                    'per_class_metrics': per_class_formatted,
                    'confusion_matrix': obs.get('confusion_matrix') or [],
                })
            except (OSError, ValueError, TypeError):
                pass

        return Response(payload)


class ModelTrainView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        dataset_id = request.data.get('dataset_id')
        model_name = request.data.get('model_name', 'random_forest')
        hyperparams = request.data.get('hyperparams')
        target_mode = request.data.get('target_mode')
        cicids_mode = request.data.get('cicids_mode', 'benchmark_8')

        if hyperparams is not None and not isinstance(hyperparams, dict):
            return Response({'error': 'hyperparams must be a dictionary if provided.'}, status=status.HTTP_400_BAD_REQUEST)

        if model_name not in dict(TrainedModel.MODEL_CHOICES):
            return Response({'error': 'Unsupported model_name.'}, status=status.HTTP_400_BAD_REQUEST)

        if not dataset_id:
            # Pick latest available dataset if not specified
            dataset = Dataset.objects.filter(status='ready', is_demo=False).first()
            if not dataset:
                return Response({'error': 'No dataset available. Please upload a dataset first.'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            if not str(dataset_id).isdigit():
                return Response({'error': 'dataset_id must be a positive integer.'}, status=status.HTTP_400_BAD_REQUEST)
            try:
                dataset = Dataset.objects.get(id=dataset_id, status='ready', is_demo=False)
            except Dataset.DoesNotExist:
                return Response({'error': 'Specified dataset does not exist.'}, status=status.HTTP_404_NOT_FOUND)

        try:
            metrics = train_threat_model(
                dataset,
                model_name=model_name,
                hyperparams=hyperparams,
                target_mode=target_mode,
                cicids_mode=cicids_mode,
            )
        except (ValueError, KeyError) as exc:
            return Response(
                {'error': f'Model training cannot proceed: {exc}'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except MemoryError as exc:
            return Response(
                {'error': f'Dataset too large for selected model: {exc}'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        except Exception:
            return Response(
                {'error': 'An unexpected error occurred during model training.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        trained_model = TrainedModel.objects.create(
            model_name=model_name,
            dataset=dataset,
            lifecycle_state=ModelLifecycleState.EVALUATED,
            **metrics,
        )

        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Trained {model_name} model",
            object_id=f"Model-{trained_model.id}",
            outcome='success'
        )

        return Response(TrainedModelSerializer(trained_model).data, status=status.HTTP_201_CREATED)
