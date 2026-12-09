from django.urls import path
from .views_anomaly import (
    AnomalyModelDetailView,
    AnomalyModelEvaluateView,
    AnomalyModelListView,
    AnomalyModelPredictView,
    AnomalyModelTrainView,
)

urlpatterns = [
    path('models/', AnomalyModelListView.as_view(), name='anomaly-model-list'),
    path('models/<int:pk>/', AnomalyModelDetailView.as_view(), name='anomaly-model-detail'),
    path('train/', AnomalyModelTrainView.as_view(), name='anomaly-model-train'),
    path('evaluate/', AnomalyModelEvaluateView.as_view(), name='anomaly-model-evaluate'),
    path('predict/', AnomalyModelPredictView.as_view(), name='anomaly-model-predict'),
]
