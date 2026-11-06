from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import TrainedModel
from .serializers import TrainedModelSerializer
from .pipeline import train_threat_model
from datasets.models import Dataset
from audit.models import AuditLog
from rest_framework.exceptions import ValidationError
import uuid
from django.db import transaction
from .models import TrainingTask

# Import the Celery task lazily to avoid circular imports at module load.
from .tasks import train_model_task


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
    queryset = TrainedModel.objects.all().order_by('-id')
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


class ModelTrainView(APIView):
    def post(self, request):
        # ------------------------------------------------------------------
        #   Validate input parameters
        # ------------------------------------------------------------------
        data = request.data
        dataset_id = data.get('dataset_id')
        model_name = data.get('model_name', 'random_forest')
        classification_mode = data.get('classification_mode', 'multiclass')
        test_size = data.get('test_size', 0.20)
        random_state = data.get('random_state', 42)
        # Optional extra training configuration (dict)
        training_config = data.get('training_config', {})

        # ---- model name validation ----
        if model_name not in dict(TrainedModel.MODEL_CHOICES):
            return Response({
                'error': f'Unsupported model_name "{model_name}".'
            }, status=status.HTTP_400_BAD_REQUEST)

        # ---- classification mode validation ----
        if classification_mode not in dict(TrainedModel.CLASSIFICATION_MODE_CHOICES):
            return Response({
                'error': f'classification_mode must be one of "binary" or "multiclass".'
            }, status=status.HTTP_400_BAD_REQUEST)

        # ---- test_size validation ----
        try:
            test_size = float(test_size)
            if not (0.0 < test_size < 1.0):
                raise ValueError()
        except (ValueError, TypeError):
            return Response({
                'error': 'test_size must be a float between 0 and 1 (exclusive).'
            }, status=status.HTTP_400_BAD_REQUEST)

        # ---- random_state validation ----
        try:
            random_state = int(random_state)
        except (ValueError, TypeError):
            return Response({
                'error': 'random_state must be an integer.'
            }, status=status.HTTP_400_BAD_REQUEST)

        # ---- dataset resolution (reject demo datasets) ----
        if dataset_id:
            try:
                dataset = Dataset.objects.get(
                    id=int(dataset_id),
                    status='ready',
                    is_demo=False,
                )
            except (ValueError, Dataset.DoesNotExist):
                return Response({
                    'error': 'Specified dataset does not exist or is a demo dataset.'
                }, status=status.HTTP_404_NOT_FOUND)
        else:
            # pick latest non‑demo ready dataset
            dataset = (
                Dataset.objects.filter(status='ready', is_demo=False)
                .order_by('-uploaded_at')
                .first()
            )
            if not dataset:
                return Response({
                    'error': 'No non‑demo ready dataset available.'
                }, status=status.HTTP_400_BAD_REQUEST)

        # ------------------------------------------------------------------
        #   Enqueue Celery training task (Phase 2 will ensure reliability)
        # ------------------------------------------------------------------


        # Generate a public UUID for the task.
        public_task_id = str(uuid.uuid4())

        # Create the TrainingTask record inside an atomic transaction.
        with transaction.atomic():
            training_task = TrainingTask.objects.create(
                task_id=public_task_id,
                dataset=dataset,
                model_name=model_name,
                classification_mode=classification_mode,
                status='pending',
                training_config=training_config or {},
            )

            # Defer Celery dispatch until the transaction commits.
            def _dispatch_task():
                celery_result = train_model_task.delay(
                    dataset_id=dataset.id,
                    model_name=model_name,
                    classification_mode=classification_mode,
                    test_size=test_size,
                    random_state=random_state,
                    training_config=training_config,
                    task_id=public_task_id,
                )
                # Save Celery ID for reference.
                training_task.celery_task_id = celery_result.id
                training_task.save(update_fields=['celery_task_id'])

            transaction.on_commit(_dispatch_task)

        return Response({
            'task_id': public_task_id,
            'detail': (
                'Training job accepted. Poll /ml/training/status/{task_id}/ '
                'for progress.'
            ),
        }, status=status.HTTP_202_ACCEPTED)

        dataset_id = request.data.get('dataset_id')
        model_name = request.data.get('model_name', 'random_forest')

        if model_name not in dict(TrainedModel.MODEL_CHOICES):
            return Response({'error': 'Unsupported model_name.'}, status=status.HTTP_400_BAD_REQUEST)

        if not dataset_id:
            # Pick latest available dataset if not specified
            dataset = Dataset.objects.filter(status='ready', is_demo=False).first()
            if not dataset:
                return Response({'error': 'No dataset available. Please upload a dataset first.'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            dataset_id = str(dataset_id).strip()
            if not dataset_id.isdigit():
                return Response({'error': 'dataset_id must be a positive integer.'}, status=status.HTTP_400_BAD_REQUEST)
            try:
                dataset = Dataset.objects.get(id=int(dataset_id), status='ready', is_demo=False)
            except Dataset.DoesNotExist:
                return Response({'error': 'Specified dataset does not exist.'}, status=status.HTTP_404_NOT_FOUND)

        try:
            metrics = train_threat_model(dataset, model_name=model_name)
        except ValueError as exc:
            return Response(
                {'error': f'Model training cannot proceed: {exc}'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        trained_model, _ = TrainedModel.objects.update_or_create(
            model_name=model_name,
            dataset=dataset,
            defaults=metrics
        )

        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Trained {model_name} model",
            object_id=f"Model-{trained_model.id}",
            outcome='success'
        )

        return Response(TrainedModelSerializer(trained_model).data, status=status.HTTP_201_CREATED)
