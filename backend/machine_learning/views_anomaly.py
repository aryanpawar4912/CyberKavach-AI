"""
REST API Views for P3 Experimental Unknown-Attack Anomaly Detection.

Endpoints (mounted at /api/v1/anomaly-detection/):
- GET  models/           (IsInvestigator)            List experimental anomaly models
- GET  models/<id>/      (IsInvestigator)            Inspect artifact metadata, thresholds, eval results
- POST train/            (IsApplicationAdministrator) Benign-only training + 1%/5% calibration + evaluation
- POST evaluate/         (IsApplicationAdministrator) Re-evaluate an anomaly artifact on a dataset
- POST predict/          (IsInvestigator)            Run experimental anomaly scoring (normal/anomalous)
"""

import os
import pandas as pd
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsApplicationAdministrator, IsInvestigator
from audit.models import AuditLog
from datasets.models import Dataset
from .anomaly_pipeline import (
    ANOMALY_ALGORITHMS,
    AnomalyArtifactIntegrityError,
    AnomalyPipelineError,
    EXPERIMENTAL_STATUS_LABEL,
    compute_anomaly_sha256,
    evaluate_attack_families,
    load_anomaly_artifact,
    predict_anomaly_with_artifact,
    train_and_evaluate_anomaly_model,
)
from .models import ExperimentalAnomalyModel
from .serializers import ExperimentalAnomalyModelSerializer


class AnomalyModelListView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        qs = ExperimentalAnomalyModel.objects.exclude(
            dataset__is_demo=True
        ).select_related('dataset').order_by('-created_at')
        dataset_id = request.query_params.get('dataset_id')
        if dataset_id:
            if not str(dataset_id).isdigit():
                return Response({'error': 'dataset_id must be a positive integer.'}, status=status.HTTP_400_BAD_REQUEST)
            qs = qs.filter(dataset_id=int(dataset_id))
        return Response({
            'experimental_status': EXPERIMENTAL_STATUS_LABEL,
            'supported_algorithms': list(ANOMALY_ALGORITHMS),
            'models': ExperimentalAnomalyModelSerializer(qs, many=True).data,
        })


class AnomalyModelDetailView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, pk):
        try:
            obj = ExperimentalAnomalyModel.objects.exclude(
                dataset__is_demo=True
            ).select_related('dataset').get(pk=pk)
        except ExperimentalAnomalyModel.DoesNotExist:
            return Response({'error': 'Experimental anomaly model not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(ExperimentalAnomalyModelSerializer(obj).data)


class AnomalyModelTrainView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        dataset_id = request.data.get('dataset_id')
        algorithm = (request.data.get('algorithm') or 'isolation_forest').strip().lower()
        hyperparams = request.data.get('hyperparams')
        target_mode = request.data.get('target_mode')
        cicids_mode = (request.data.get('cicids_mode') or 'benchmark_8').strip().lower()
        random_state = request.data.get('random_state', 42)
        max_train_samples = request.data.get('max_train_samples')
        min_calibration_samples = request.data.get('min_calibration_samples', 20)

        if algorithm not in ANOMALY_ALGORITHMS:
            return Response(
                {'error': f"Unsupported anomaly algorithm '{algorithm}'. Supported: {list(ANOMALY_ALGORITHMS)}."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if hyperparams is not None and not isinstance(hyperparams, dict):
            return Response({'error': 'hyperparams must be a dictionary.'}, status=status.HTTP_400_BAD_REQUEST)
        if not dataset_id or not str(dataset_id).isdigit():
            return Response({'error': 'A valid integer dataset_id is required.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            dataset = Dataset.objects.get(pk=int(dataset_id), status='ready', is_demo=False)
        except Dataset.DoesNotExist:
            return Response({'error': 'Specified ready dataset does not exist.'}, status=status.HTTP_404_NOT_FOUND)

        if not dataset.file or not os.path.isfile(dataset.file.path):
            return Response({'error': 'Dataset file is unavailable on disk.'}, status=status.HTTP_409_CONFLICT)

        try:
            df = pd.read_csv(dataset.file.path, nrows=50000)
            input_sha = compute_anomaly_sha256(dataset.file.path)
            result = train_and_evaluate_anomaly_model(
                df=df,
                dataset_type=dataset.schema_type,
                algorithm=algorithm,
                hyperparams=hyperparams,
                target_mode=target_mode,
                cicids_mode=cicids_mode,
                random_state=int(random_state),
                max_train_samples=int(max_train_samples) if max_train_samples is not None else None,
                min_calibration_samples=int(min_calibration_samples),
                dataset_id_ref=dataset.id,
                input_sha256=input_sha,
                persist_artifact=True,
            )
        except (AnomalyPipelineError, ValueError, KeyError) as exc:
            return Response({'error': f'Anomaly training failed: {exc}'}, status=status.HTTP_400_BAD_REQUEST)
        except Exception:
            return Response(
                {'error': 'Unexpected error during experimental anomaly model training.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        record = ExperimentalAnomalyModel.objects.create(
            algorithm=result['algorithm'],
            model_version=result['model_version'],
            dataset=dataset,
            dataset_schema_version=result['dataset_schema_version'],
            target_mode=result['target_mode'],
            benign_label=result['benign_label'],
            artifact_path=result['artifact_path'],
            artifact_sha256=result['artifact_sha256'],
            features_used=result['features_used'],
            thresholds=result['thresholds'],
            evaluation_results=result['evaluation_results'],
            provenance=result['provenance'],
            is_experimental=True,
        )

        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Trained experimental {algorithm} anomaly model",
            object_id=f"AnomalyModel-{record.id}",
            outcome='success',
        )

        return Response(ExperimentalAnomalyModelSerializer(record).data, status=status.HTTP_201_CREATED)


class AnomalyModelEvaluateView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        model_id = request.data.get('model_id')
        dataset_id = request.data.get('dataset_id')
        if not model_id or not str(model_id).isdigit() or not dataset_id or not str(dataset_id).isdigit():
            return Response({'error': 'Valid integer model_id and dataset_id are required.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            model_obj = ExperimentalAnomalyModel.objects.get(pk=int(model_id))
            dataset = Dataset.objects.get(pk=int(dataset_id), status='ready', is_demo=False)
        except (ExperimentalAnomalyModel.DoesNotExist, Dataset.DoesNotExist):
            return Response({'error': 'Anomaly model or dataset not found.'}, status=status.HTTP_404_NOT_FOUND)

        if dataset.schema_type != (model_obj.dataset.schema_type if model_obj.dataset else dataset.schema_type):
            return Response(
                {'error': 'Dataset schema does not match the anomaly model schema.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            bundle = load_anomaly_artifact(model_obj.artifact_path, expected_sha256=model_obj.artifact_sha256)
            df = pd.read_csv(dataset.file.path, nrows=25000)
            from datasets.adapters import validate_and_adapt_dataset
            _, extraction, _ = validate_and_adapt_dataset(
                df,
                dataset_type=bundle['dataset_id'],
                strict_schema=True,
                drop_unmapped_labels=False,
            )
            if extraction is None or extraction.normalized_labels is None:
                raise AnomalyPipelineError('Evaluation dataset must contain normalized labels.')

            valid_mask = extraction.normalized_labels.notna()
            X_all = extraction.features.loc[valid_mask].reset_index(drop=True)
            y_all = extraction.normalized_labels.loc[valid_mask].astype(str).reset_index(drop=True)
            benign_lbl = bundle['benign_label']
            X_benign = X_all.loc[y_all == benign_lbl].reset_index(drop=True)
            if X_benign.empty:
                raise AnomalyPipelineError(f"No benign samples ('{benign_lbl}') present in evaluation dataset.")

            attacks_by_fam = {}
            for fam in sorted(y_all[y_all != benign_lbl].unique()):
                attacks_by_fam[str(fam)] = X_all.loc[y_all == fam].reset_index(drop=True)

            eval_out = evaluate_attack_families(
                estimator=bundle['estimator'],
                preprocessor=bundle['preprocessor'],
                X_test_benign=X_benign,
                X_attacks_by_family=attacks_by_fam,
                thresholds=bundle['thresholds'],
            )
        except AnomalyArtifactIntegrityError as exc:
            return Response({'error': str(exc)}, status=status.HTTP_409_CONFLICT)
        except (AnomalyPipelineError, ValueError, KeyError) as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response({
            'experimental_status': EXPERIMENTAL_STATUS_LABEL,
            'model_id': model_obj.id,
            'dataset_id': dataset.id,
            'evaluation_results': eval_out,
        })


class AnomalyModelPredictView(APIView):
    permission_classes = [IsInvestigator]

    def post(self, request):
        model_id = request.data.get('model_id')
        dataset_id = request.data.get('dataset_id')
        threshold_level = (request.data.get('threshold_level') or '5pct').strip().lower()

        if not model_id or not str(model_id).isdigit() or not dataset_id or not str(dataset_id).isdigit():
            return Response({'error': 'Valid integer model_id and dataset_id are required.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            model_obj = ExperimentalAnomalyModel.objects.get(pk=int(model_id))
            dataset = Dataset.objects.get(pk=int(dataset_id), status='ready', is_demo=False)
        except (ExperimentalAnomalyModel.DoesNotExist, Dataset.DoesNotExist):
            return Response({'error': 'Anomaly model or dataset not found.'}, status=status.HTTP_404_NOT_FOUND)

        if not dataset.file or not os.path.isfile(dataset.file.path):
            return Response({'error': 'Dataset file unavailable.'}, status=status.HTTP_409_CONFLICT)

        try:
            df = pd.read_csv(dataset.file.path, nrows=500)
            result = predict_anomaly_with_artifact(
                artifact_path=model_obj.artifact_path,
                raw_df=df,
                expected_sha256=model_obj.artifact_sha256,
                threshold_level=threshold_level,
            )
        except AnomalyArtifactIntegrityError as exc:
            return Response({'error': str(exc)}, status=status.HTTP_409_CONFLICT)
        except (AnomalyPipelineError, ValueError, KeyError) as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(result, status=status.HTTP_200_OK)
