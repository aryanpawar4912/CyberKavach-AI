from django.urls import path
from .views_admin import (
    AdminUserListView,
    AdminUserStatsView,
    AdminUserToggleStatusView,
    AdminInvitationListView,
    AdminInvitationCreateView,
    AdminInvitationRevokeView,
    AdminOverviewView,
    AdminDatasetListView,
    AdminSystemHealthView,
    AdminSettingsView,
)

urlpatterns = [
    path('overview/', AdminOverviewView.as_view(), name='admin-overview'),
    path('users/', AdminUserListView.as_view(), name='admin-user-list'),
    path('users/stats/', AdminUserStatsView.as_view(), name='admin-user-stats'),
    path('users/<int:pk>/toggle-status/', AdminUserToggleStatusView.as_view(), name='admin-user-toggle-status'),
    path('invitations/', AdminInvitationListView.as_view(), name='admin-invitation-list'),
    path('invitations/create/', AdminInvitationCreateView.as_view(), name='admin-invitation-create'),
    path('invitations/<int:pk>/revoke/', AdminInvitationRevokeView.as_view(), name='admin-invitation-revoke'),
    path('datasets/', AdminDatasetListView.as_view(), name='admin-datasets'),
    path('system-health/', AdminSystemHealthView.as_view(), name='admin-system-health'),
    path('settings/', AdminSettingsView.as_view(), name='admin-settings'),
]
