from django.urls import path
from .views_explainability import DetectionExplainabilityView

urlpatterns = [
    path('detections/<int:detection_id>/', DetectionExplainabilityView.as_view(), name='detection-explainability'),
    path('detections/<int:pk>/', DetectionExplainabilityView.as_view(), name='detection-explainability-pk'),
]
