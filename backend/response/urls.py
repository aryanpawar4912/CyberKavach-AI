from django.urls import path

from .views import (
    ResponseActionApproveView,
    ResponseActionDetailView,
    ResponseActionExecuteView,
    ResponseActionListView,
    ResponseActionRejectView,
    ResponseActionRollbackView,
    ResponseDryRunView,
    ResponseRecommendationDetailView,
    ResponseRecommendationListCreateView,
    SessionSimulateEventView,
    SessionSimulationResultsView,
)

urlpatterns = [
    path("recommendations/", ResponseRecommendationListCreateView.as_view(), name="response-recommendation-list"),
    path("recommendations/<int:pk>/", ResponseRecommendationDetailView.as_view(), name="response-recommendation-detail"),
    path("dry-run/", ResponseDryRunView.as_view(), name="response-dry-run"),
    path("actions/", ResponseActionListView.as_view(), name="response-action-list"),
    path("actions/<int:pk>/", ResponseActionDetailView.as_view(), name="response-action-detail"),
    path("actions/<int:pk>/approve/", ResponseActionApproveView.as_view(), name="response-action-approve"),
    path("actions/<int:pk>/reject/", ResponseActionRejectView.as_view(), name="response-action-reject"),
    path("actions/<int:pk>/execute/", ResponseActionExecuteView.as_view(), name="response-action-execute"),
    path("actions/<int:pk>/rollback/", ResponseActionRollbackView.as_view(), name="response-action-rollback"),
    path("sessions/<str:session_id>/simulation-results/", SessionSimulationResultsView.as_view(), name="response-session-results"),
    path("sessions/<str:session_id>/simulate-event/", SessionSimulateEventView.as_view(), name="response-session-simulate"),
]
