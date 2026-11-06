from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    DatasetDiscoveryView,
    DatasetImportProgressView,
    DatasetImportView,
    DatasetLabelsView,
    DatasetQualityView,
    DatasetStatisticsView,
    DatasetViewSet,
    DatasetUploadView,
    DiscoveredDatasetListView,
)

router = DefaultRouter()
router.register(r'', DatasetViewSet)

urlpatterns = [
    path('discover/', DatasetDiscoveryView.as_view(), name='dataset-discover'),
    path('discovered/', DiscoveredDatasetListView.as_view(), name='dataset-discovered'),
    path('import/', DatasetImportView.as_view(), name='dataset-import'),
    path('import-progress/<int:pk>/', DatasetImportProgressView.as_view(), name='dataset-import-progress'),
    path('upload/', DatasetUploadView.as_view(), name='dataset-upload'),
    path('<int:pk>/quality/', DatasetQualityView.as_view(), name='dataset-quality'),
    path('<int:pk>/labels/', DatasetLabelsView.as_view(), name='dataset-labels'),
    path('<int:pk>/statistics/', DatasetStatisticsView.as_view(), name='dataset-statistics'),
    path('', include(router.urls)),
]
