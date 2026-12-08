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
from audit.backup_views import (
    AdminBackupListView,
    AdminBackupCreateView,
    AdminBackupVerifyView,
    AdminBackupDownloadView,
    AdminBackupRestoreValidateView,
    AdminBackupRetentionView,
    AdminBackupPruneView,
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
    path('backups/', AdminBackupListView.as_view(), name='admin-backup-list'),
    path('backups/create/', AdminBackupCreateView.as_view(), name='admin-backup-create'),
    path('backups/retention/', AdminBackupRetentionView.as_view(), name='admin-backup-retention'),
    path('backups/retention/prune/', AdminBackupPruneView.as_view(), name='admin-backup-prune'),
    path('backups/<str:backup_id>/verify/', AdminBackupVerifyView.as_view(), name='admin-backup-verify'),
    path('backups/<str:backup_id>/download/', AdminBackupDownloadView.as_view(), name='admin-backup-download'),
    path('backups/<str:backup_id>/restore-validate/', AdminBackupRestoreValidateView.as_view(), name='admin-backup-restore-validate'),
]
