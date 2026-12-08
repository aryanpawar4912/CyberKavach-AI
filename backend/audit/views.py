from rest_framework import viewsets
from django.db.models import Q
from .models import AuditLog
from .serializers import AuditLogSerializer
from accounts.permissions import IsApplicationAdministrator

class AuditLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = AuditLog.objects.filter(is_demo=False).order_by('-timestamp')
    serializer_class = AuditLogSerializer
    permission_classes = [IsApplicationAdministrator]

    def get_queryset(self):
        qs = super().get_queryset()
        search = self.request.query_params.get('search')
        if search:
            term = search.strip()
            if term:
                qs = qs.filter(
                    Q(actor__icontains=term)
                    | Q(action__icontains=term)
                    | Q(object_id__icontains=term)
                )
        outcome = self.request.query_params.get('outcome')
        if outcome:
            outcome_clean = outcome.strip().lower()
            if outcome_clean in ('success', 'failure'):
                qs = qs.filter(outcome=outcome_clean)
        category = self.request.query_params.get('category')
        if category:
            cat = category.strip().lower()
            if cat == 'auth':
                qs = qs.filter(
                    Q(action__icontains='logged in')
                    | Q(action__icontains='logged out')
                    | Q(action__icontains='login')
                    | Q(action__icontains='password')
                    | Q(action__icontains='registered')
                    | Q(action__icontains='token')
                )
            elif cat == 'backups':
                qs = qs.filter(
                    Q(action__icontains='backup')
                    | Q(action__icontains='restore')
                    | Q(action__icontains='manifest')
                    | Q(object_id__startswith='cyberkavach_backup_')
                )
            elif cat == 'governance':
                qs = qs.filter(
                    Q(action__icontains='invitation')
                    | Q(action__icontains='deactivated')
                    | Q(action__icontains='activated')
                    | Q(action__icontains='setting')
                    | Q(action__icontains='role')
                    | Q(action__icontains='model')
                )
        return qs
