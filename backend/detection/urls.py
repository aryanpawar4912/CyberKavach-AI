from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    DetectionDetailView,
    DetectionHistoryViewSet,
    DetectionPredictView,
    LiveDetectionListView,
    LiveDetectionDetailView,
    LiveDetectionStatsView,
)

router = DefaultRouter()
router.register(r'history', DetectionHistoryViewSet)

urlpatterns = [
    path('predict/', DetectionPredictView.as_view(), name='detection-predict'),
    path('live/', LiveDetectionListView.as_view(), name='live-detection-list'),
    path('live/stats/', LiveDetectionStatsView.as_view(), name='live-detection-stats'),
    path('live/<uuid:flow_uuid>/', LiveDetectionDetailView.as_view(), name='live-detection-detail'),
    path('<int:pk>/', DetectionDetailView.as_view(), name='detection-detail'),
    path('', include(router.urls)),
]

