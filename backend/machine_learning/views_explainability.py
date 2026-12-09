from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated

from detection.models import DetectionRecord
from accounts.models import UserRole
from .shap_engine import (
    compute_shap_explanation,
    InsufficientFeatureDataError,
    UnsupportedModelError,
    ModelArtifactUnavailableError,
    AdditiveConsistencyError,
)


class DetectionExplainabilityView(APIView):
    """
    GET /api/v1/explainability/detections/{id}/
    Authenticated endpoint returning mathematical SHAP explanation for an individual DetectionRecord.
    Enforces RBAC:
      - Standard User: authorized only for detections belonging to datasets they own.
      - Investigator: authorized to inspect operational detections.
      - Administrator: read-only access for platform oversight.
    """
    permission_classes = [IsAuthenticated]

    def get(self, request, detection_id=None, pk=None):
        target_id = detection_id or pk

        try:
            record = DetectionRecord.objects.select_related('dataset', 'trained_model').get(pk=target_id)
        except DetectionRecord.DoesNotExist:
            return Response(
                {'error': f"Detection record #{target_id} not found.", 'status': 'not_found'},
                status=status.HTTP_404_NOT_FOUND
            )

        # RBAC Check: Standard User data isolation
        profile = getattr(request.user, 'profile', None)
        if profile and profile.role == UserRole.STANDARD_USER:
            if not (record.dataset and record.dataset.uploaded_by == request.user):
                return Response(
                    {'error': 'You do not have permission to access explanations for this detection record.'},
                    status=status.HTTP_403_FORBIDDEN
                )

        target_class = request.query_params.get('target_class')

        try:
            explanation = compute_shap_explanation(record, target_class=target_class)
            return Response(explanation, status=status.HTTP_200_OK)

        except InsufficientFeatureDataError as exc:
            return Response(
                {
                    'status': 'unavailable',
                    'error': 'insufficient_feature_data',
                    'detail': str(exc),
                    'detection_id': record.id,
                    'model_name': record.model_name,
                    'explanation_available': False,
                    'message': 'Original feature vector cannot be reconstructed for this detection.',
                },
                status=status.HTTP_422_UNPROCESSABLE_ENTITY
            )

        except UnsupportedModelError as exc:
            return Response(
                {
                    'status': 'unsupported',
                    'error': 'unsupported_model',
                    'detail': str(exc),
                    'detection_id': record.id,
                    'model_name': record.model_name,
                    'explanation_available': False,
                    'message': 'The machine learning model for this detection does not support exact TreeExplainer computation.',
                },
                status=status.HTTP_422_UNPROCESSABLE_ENTITY
            )

        except ModelArtifactUnavailableError as exc:
            return Response(
                {
                    'status': 'unavailable',
                    'error': 'model_artifact_unavailable',
                    'detail': str(exc),
                    'detection_id': record.id,
                    'explanation_available': False,
                    'message': 'The model artifact required for SHAP computation is unavailable on disk.',
                },
                status=status.HTTP_409_CONFLICT
            )

        except AdditiveConsistencyError as exc:
            return Response(
                {
                    'status': 'error',
                    'error': 'additive_consistency_error',
                    'detail': str(exc),
                    'detection_id': record.id,
                    'explanation_available': False,
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

        except Exception as exc:
            return Response(
                {
                    'status': 'error',
                    'error': 'explanation_computation_failed',
                    'detail': str(exc),
                    'detection_id': record.id,
                    'explanation_available': False,
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
