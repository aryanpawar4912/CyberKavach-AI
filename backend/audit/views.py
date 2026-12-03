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
        return qs
