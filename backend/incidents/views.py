from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.exceptions import MethodNotAllowed
from .models import Incident
from .serializers import IncidentSerializer
from audit.models import AuditLog
from accounts.permissions import IsInvestigatorOrReadOnlyAdministrator
from django.utils import timezone

class IncidentViewSet(viewsets.ModelViewSet):
    queryset = Incident.objects.filter(is_demo=False).order_by('-created_at')
    serializer_class = IncidentSerializer
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def destroy(self, request, *args, **kwargs):
        raise MethodNotAllowed('DELETE', detail="Direct deletion of Incident records is prohibited.")

    def perform_create(self, serializer):
        incident = serializer.save()
        AuditLog.objects.create(
            actor=self.request.user.username if self.request.user.is_authenticated else 'system',
            action=f"Created Incident #{incident.id}: {incident.title}",
            object_id=f"INC-{incident.id}",
            outcome='success'
        )

    def update(self, request, *args, **kwargs):
        incident = self.get_object()
        new_note = request.data.get('note')
        if new_note is not None:
            if not isinstance(new_note, str) or not new_note.strip():
                return Response(
                    {'error': 'Note must be a non-empty string.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            notes = list(incident.notes or [])
            notes.append({
                'text': new_note.strip(),
                'author': request.user.username if request.user.is_authenticated else 'system',
                'at': timezone.now().isoformat()
            })
            incident.notes = notes

        new_status = request.data.get('status')
        if new_status is not None:
            valid_statuses = dict(Incident.STATUS_CHOICES)
            if new_status not in valid_statuses:
                return Response(
                    {'error': f"Invalid status '{new_status}'. Allowed: {sorted(valid_statuses.keys())}."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            incident.status = new_status

        incident.save()

        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else 'system',
            action=f"Updated Incident #{incident.id} ({incident.status})",
            object_id=f"INC-{incident.id}",
            outcome='success'
        )

        return Response(IncidentSerializer(incident).data)
