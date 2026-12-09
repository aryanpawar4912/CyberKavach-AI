from django.urls import path
from .views_governance import (
    GovernanceActiveDeploymentView,
    GovernanceDeploymentHistoryView,
    GovernanceModelActivateView,
    GovernanceModelApproveView,
    GovernanceModelDetailView,
    GovernanceModelListView,
    GovernanceModelRejectView,
    GovernanceModelSubmitView,
    GovernanceModelVerifyView,
    GovernanceRollbackView,
)

urlpatterns = [
    path('models/', GovernanceModelListView.as_view(), name='governance-model-list'),
    path('models/<int:pk>/', GovernanceModelDetailView.as_view(), name='governance-model-detail'),
    path('models/<int:pk>/verify/', GovernanceModelVerifyView.as_view(), name='governance-model-verify'),
    path('models/<int:pk>/submit/', GovernanceModelSubmitView.as_view(), name='governance-model-submit'),
    path('models/<int:pk>/approve/', GovernanceModelApproveView.as_view(), name='governance-model-approve'),
    path('models/<int:pk>/reject/', GovernanceModelRejectView.as_view(), name='governance-model-reject'),
    path('models/<int:pk>/activate/', GovernanceModelActivateView.as_view(), name='governance-model-activate'),
    path('deployment/', GovernanceActiveDeploymentView.as_view(), name='governance-active-deployment'),
    path('history/', GovernanceDeploymentHistoryView.as_view(), name='governance-deployment-history'),
    path('rollback/', GovernanceRollbackView.as_view(), name='governance-rollback'),
]
