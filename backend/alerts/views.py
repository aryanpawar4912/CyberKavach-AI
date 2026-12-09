from django.db import transaction, IntegrityError
from django.db.models import Q
from django.utils import timezone
from django.contrib.auth import get_user_model
from rest_framework import viewsets, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.exceptions import ValidationError, MethodNotAllowed
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from accounts.permissions import IsInvestigatorOrReadOnlyAdministrator

from .models import SecurityAlert, AlertAuditHistory
from .serializers import (
    SecurityAlertSerializer,
    SecurityAlertUpdateSerializer,
    AlertAuditHistorySerializer,
    AlertAssignRequestSerializer,
    AlertTriageRequestSerializer,
    AlertNotesRequestSerializer,
    AlertFromDetectionRequestSerializer,
    AlertUserSummarySerializer,
    get_analyst_eligibility_filter,
)
from detection.models import LiveDetection
from detection.views import determine_alert_severity
from audit.models import AuditLog
from dashboard.services import alert_statistics

User = get_user_model()

VALID_STATUS_TRANSITIONS = {
    'new': {'investigating', 'resolved', 'false_positive', 'dismissed'},
    'investigating': {'resolved', 'false_positive', 'dismissed'},
    'resolved': {'investigating'},
    'false_positive': {'investigating'},
    'dismissed': {'investigating'},
}


class SecurityAlertViewSet(viewsets.ModelViewSet):
    """
    ViewSet for managing SecurityAlert entities.
    Provides list, retrieve, safe PATCH, and dedicated actions for
    assignment, triage, investigation notes, audit history, and live detection escalation.
    """
    queryset = SecurityAlert.objects.all().order_by('-created_at')
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get_serializer_class(self):
        if self.action in ('partial_update', 'update'):
            return SecurityAlertUpdateSerializer
        return SecurityAlertSerializer

    def get_queryset(self):
        qs = super().get_queryset().exclude(detection_record__dataset__is_demo=True)

        # Severity filter
        sev = self.request.query_params.get('severity')
        if sev:
            if sev not in dict(SecurityAlert.SEVERITY_CHOICES):
                raise ValidationError({'severity': 'Invalid severity.'})
            qs = qs.filter(severity=sev)

        # Status filter
        st = self.request.query_params.get('status')
        if st:
            if st not in dict(SecurityAlert.STATUS_CHOICES):
                raise ValidationError({'status': 'Invalid status.'})
            qs = qs.filter(status=st)

        # Search filter (prediction, source_ip, model_name, or numeric alert ID)
        search = self.request.query_params.get('search')
        if search:
            term = search.strip()
            if term:
                q_filter = (
                    Q(prediction__icontains=term)
                    | Q(source_ip__icontains=term)
                    | Q(model_name__icontains=term)
                )
                clean_id = term.lstrip('#')
                if clean_id.isdigit():
                    q_filter |= Q(id=int(clean_id))
                qs = qs.filter(q_filter)

        # Assignment filter: 'unassigned', 'me', or integer ID
        assigned = self.request.query_params.get('assigned_to')
        if assigned:
            assigned_clean = assigned.strip().lower()
            if assigned_clean == 'unassigned':
                qs = qs.filter(assigned_to__isnull=True)
            elif assigned_clean == 'me':
                if self.request.user.is_authenticated:
                    qs = qs.filter(assigned_to=self.request.user)
                else:
                    qs = qs.none()
            else:
                try:
                    uid = int(assigned)
                    qs = qs.filter(assigned_to_id=uid)
                except (ValueError, TypeError):
                    raise ValidationError({'assigned_to': "Filter must be 'unassigned', 'me', or a valid integer user ID."})

        return qs.select_related('assigned_to', 'closed_by', 'live_detection', 'detection_record')

    def destroy(self, request, *args, **kwargs):
        """Hard deletion of alerts via API is strictly disallowed to preserve SOC audit trails."""
        raise MethodNotAllowed('DELETE', detail="Direct deletion of SecurityAlert records is prohibited for compliance and audit preservation.")

    def update(self, request, *args, **kwargs):
        """Full PUT update is disallowed in favor of partial updates and dedicated triage actions."""
        if not kwargs.get('partial', False):
            raise MethodNotAllowed('PUT', detail="Full alert replacement is disabled. Use PATCH for safe metadata or dedicated triage actions.")
        return super().update(request, *args, **kwargs)

    def perform_update(self, serializer):
        with transaction.atomic():
            instance = serializer.save()
            # Log general metadata update in system audit
            AuditLog.objects.create(
                actor=self.request.user.username if self.request.user.is_authenticated else 'system',
                action=f"Updated alert metadata #{instance.id}",
                object_id=f"Alert-{instance.id}",
                outcome='success'
            )

    @action(detail=True, methods=['post'], url_path='assign', url_name='assign')
    def assign_alert(self, request, pk=None):
        """
        POST /api/v1/alerts/{id}/assign/
        Assigns, reassigns, or unassigns an alert, writing an immutable AlertAuditHistory entry.
        Locks the alert row to prevent concurrent assignment conflicts.
        """
        alert_pk = self.get_object().pk
        serializer = AlertAssignRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        target_user_id = serializer.validated_data.get('assigned_to_id')
        comment = serializer.validated_data.get('comment', '')

        with transaction.atomic():
            alert = SecurityAlert.objects.select_for_update().select_related('assigned_to').get(pk=alert_pk)
            prev_user = alert.assigned_to
            prev_assignee_id = str(prev_user.id) if prev_user else ''
            prev_assignee_username = prev_user.username if prev_user else ''

            if target_user_id is None:
                alert.assigned_to = None
                new_user = None
                new_assignee_id = ''
                new_assignee_username = ''
                action_name = 'unassigned'
                audit_comment = comment or f"Alert unassigned by {request.user.username}."
            else:
                new_user = User.objects.get(pk=target_user_id)
                alert.assigned_to = new_user
                new_assignee_id = str(new_user.id)
                new_assignee_username = new_user.username
                action_name = 'reassigned' if prev_user else 'assigned'
                audit_comment = comment or f"Alert assigned to {new_user.username} by {request.user.username}."

            alert.save(update_fields=['assigned_to', 'updated_at'])

            AlertAuditHistory.objects.create(
                alert=alert,
                actor=request.user if request.user.is_authenticated else None,
                action=action_name,
                previous_status=alert.status,
                new_status=alert.status,
                previous_assignee_id=prev_assignee_id,
                new_assignee_id=new_assignee_id,
                previous_assignee_username=prev_assignee_username,
                new_assignee_username=new_assignee_username,
                comment=audit_comment,
            )

            AuditLog.objects.create(
                actor=request.user.username if request.user.is_authenticated else 'system',
                action=f"{action_name.capitalize()} Alert #{alert.id} to '{new_assignee_username or 'None'}'",
                object_id=f"Alert-{alert.id}",
                outcome='success'
            )

        return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_200_OK)

    @action(detail=True, methods=['post'], url_path='claim', url_name='claim')
    def claim_alert(self, request, pk=None):
        """
        POST /api/v1/alerts/{id}/claim/
        Atomically claims an unassigned alert for the requesting investigator.
        Locks the alert row to prevent concurrent assignment race conditions.
        Returns HTTP 409 Conflict if already claimed by a different investigator.
        """
        alert_pk = self.get_object().pk
        comment = request.data.get('comment', '')

        with transaction.atomic():
            alert = SecurityAlert.objects.select_for_update().select_related('assigned_to').get(pk=alert_pk)

            # Check if alert is already assigned
            if alert.assigned_to is not None:
                if alert.assigned_to == request.user:
                    return Response({
                        'message': 'Alert is already assigned to you.',
                        'alert': SecurityAlertSerializer(alert).data
                    }, status=status.HTTP_200_OK)
                return Response({
                    'error': f"Alert has already been claimed by {alert.assigned_to.username}.",
                    'assigned_to': alert.assigned_to.username,
                    'alert': SecurityAlertSerializer(alert).data
                }, status=status.HTTP_409_CONFLICT)

            # Assign to requesting user
            alert.assigned_to = request.user
            prev_status = alert.status
            new_status = alert.status
            if alert.status == 'new':
                alert.status = 'investigating'
                new_status = 'investigating'

            alert.save(update_fields=['assigned_to', 'status', 'updated_at'])

            AlertAuditHistory.objects.create(
                alert=alert,
                actor=request.user if request.user.is_authenticated else None,
                action='claimed',
                previous_status=prev_status,
                new_status=new_status,
                previous_assignee_id='',
                new_assignee_id=str(request.user.id),
                previous_assignee_username='',
                new_assignee_username=request.user.username,
                comment=comment or f"Alert claimed by {request.user.username}.",
            )

            AuditLog.objects.create(
                actor=request.user.username if request.user.is_authenticated else 'system',
                action=f"Claimed Alert #{alert.id}",
                object_id=f"Alert-{alert.id}",
                outcome='success'
            )

        return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_200_OK)

    @action(detail=True, methods=['post'], url_path='triage', url_name='triage')
    def triage_alert(self, request, pk=None):
        """
        POST /api/v1/alerts/{id}/triage/
        Handles triage status transitions (new, investigating, resolved, false_positive, dismissed).
        Maintains closure timestamps, closing user, closure reason, and audit records.
        Locks the alert row to validate state against the latest database record.
        """
        alert_pk = self.get_object().pk
        serializer = AlertTriageRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        target_status = serializer.validated_data['status']
        closure_reason = serializer.validated_data.get('closure_reason', '')
        comment = serializer.validated_data.get('comment', '')

        with transaction.atomic():
            alert = SecurityAlert.objects.select_for_update().select_related('assigned_to').get(pk=alert_pk)
            prev_status = alert.status

            # If status is identical, return existing state without duplicate audit entry
            if target_status == prev_status:
                return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_200_OK)

            # Validate allowed transitions against latest locked alert state
            allowed = VALID_STATUS_TRANSITIONS.get(prev_status, set())
            if target_status not in allowed:
                raise ValidationError({
                    'status': f"Invalid status transition from '{prev_status}' to '{target_status}'. Allowed transitions: {sorted(list(allowed))}."
                })

            # Closure states: resolved, false_positive, dismissed
            if target_status in ('resolved', 'false_positive', 'dismissed'):
                alert.status = target_status
                alert.closure_reason = closure_reason
                alert.closed_at = timezone.now()
                alert.closed_by = request.user if request.user.is_authenticated else None

                if target_status == 'resolved':
                    action_name = 'resolved'
                elif target_status == 'false_positive':
                    action_name = 'false_positive'
                else:
                    action_name = 'status_changed'
            else:
                # Reopening (from closed states) or moving new -> investigating
                alert.status = target_status
                is_reopening = prev_status in ('resolved', 'false_positive', 'dismissed')
                if is_reopening:
                    alert.closure_reason = ''
                    alert.closed_at = None
                    alert.closed_by = None
                    action_name = 'reopened'
                else:
                    action_name = 'status_changed'

            alert.save(update_fields=['status', 'closure_reason', 'closed_at', 'closed_by', 'updated_at'])

            AlertAuditHistory.objects.create(
                alert=alert,
                actor=request.user if request.user.is_authenticated else None,
                action=action_name,
                previous_status=prev_status,
                new_status=target_status,
                previous_assignee_id=str(alert.assigned_to_id or ''),
                new_assignee_id=str(alert.assigned_to_id or ''),
                previous_assignee_username=alert.assigned_to.username if alert.assigned_to else '',
                new_assignee_username=alert.assigned_to.username if alert.assigned_to else '',
                comment=comment or f"Status transitioned from {prev_status} to {target_status} by {request.user.username}.",
            )

            AuditLog.objects.create(
                actor=request.user.username if request.user.is_authenticated else 'system',
                action=f"Alert #{alert.id} triage status: {prev_status} -> {target_status}",
                object_id=f"Alert-{alert.id}",
                outcome='success'
            )

        return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_200_OK)

    @action(detail=True, methods=['post'], url_path='notes', url_name='notes')
    def add_notes(self, request, pk=None):
        """
        POST /api/v1/alerts/{id}/notes/
        Appends an analyst note to investigation_notes with timestamp and author,
        creating an AlertAuditHistory record.
        Locks the alert row to safely append without race conditions or overwriting.
        """
        alert_pk = self.get_object().pk
        serializer = AlertNotesRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        note_content = serializer.validated_data['note']
        timestamp_str = timezone.now().strftime('%Y-%m-%d %H:%M:%S UTC')
        author_name = request.user.username if request.user.is_authenticated else 'system'
        formatted_entry = f"[{timestamp_str}] ({author_name}): {note_content}"

        with transaction.atomic():
            alert = SecurityAlert.objects.select_for_update().select_related('assigned_to').get(pk=alert_pk)
            if alert.investigation_notes:
                alert.investigation_notes = f"{alert.investigation_notes}\n\n{formatted_entry}"
            else:
                alert.investigation_notes = formatted_entry

            alert.save(update_fields=['investigation_notes', 'updated_at'])

            AlertAuditHistory.objects.create(
                alert=alert,
                actor=request.user if request.user.is_authenticated else None,
                action='note_added',
                previous_status=alert.status,
                new_status=alert.status,
                previous_assignee_id=str(alert.assigned_to_id or ''),
                new_assignee_id=str(alert.assigned_to_id or ''),
                previous_assignee_username=alert.assigned_to.username if alert.assigned_to else '',
                new_assignee_username=alert.assigned_to.username if alert.assigned_to else '',
                comment=f"Note appended: {note_content[:100]}{'...' if len(note_content) > 100 else ''}",
            )

        return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_200_OK)

    @action(detail=True, methods=['get'], url_path='history', url_name='history')
    def get_history(self, request, pk=None):
        """
        GET /api/v1/alerts/{id}/history/
        Read-only listing of all AlertAuditHistory records for this alert.
        """
        alert = self.get_object()
        history = alert.audit_history.all().select_related('actor')
        serializer = AlertAuditHistorySerializer(history, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=['get'], url_path='analysts', url_name='analysts')
    def list_analysts(self, request):
        """
        GET /api/v1/alerts/analysts/
        Returns active users eligible for assignment according to project authentication conventions.
        Filters active users whose role in first_name designates SOC/analyst/hunter/admin functions
        or who possess staff/superuser permissions, avoiding exposing non-analyst accounts.
        """
        analysts = User.objects.filter(is_active=True).filter(get_analyst_eligibility_filter()).order_by('username')
        serializer = AlertUserSummarySerializer(analysts, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=['post'], url_path='from-detection', url_name='from-detection')
    def from_detection(self, request):
        """
        POST /api/v1/alerts/from-detection/
        Escalates a LiveDetection into a SecurityAlert.
        Handles one-to-one uniqueness and duplicate escalations gracefully,
        including concurrent creation race conditions.
        """
        serializer = AlertFromDetectionRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        flow_uuid = serializer.validated_data['flow_uuid']
        requested_severity = serializer.validated_data.get('severity')
        comment = serializer.validated_data.get('comment', '')

        try:
            live_detection = LiveDetection.objects.get(flow_uuid=flow_uuid)
        except LiveDetection.DoesNotExist:
            return Response({'error': f"LiveDetection with flow UUID {flow_uuid} not found."}, status=status.HTTP_404_NOT_FOUND)

        # Check for existing alert linked to this LiveDetection
        if hasattr(live_detection, 'alert') and live_detection.alert:
            existing_alert = live_detection.alert
            return Response({
                'message': 'Alert already exists for this live detection flow.',
                'alert': SecurityAlertSerializer(existing_alert).data
            }, status=status.HTTP_200_OK)

        # Determine severity if not explicitly provided or derive from confidence
        derived_severity = determine_alert_severity(
            live_detection.predicted_class,
            confidence=live_detection.predicted_class_probability
        ) if requested_severity is None else requested_severity

        try:
            with transaction.atomic():
                alert = SecurityAlert.objects.create(
                    live_detection=live_detection,
                    prediction=live_detection.predicted_class,
                    severity=derived_severity,
                    status='new',
                    model_name=f"Random Forest v2 ({live_detection.model_sha256[:8]})",
                    assigned_to=request.user if request.user.is_authenticated else None,
                )

                AlertAuditHistory.objects.create(
                    alert=alert,
                    actor=request.user if request.user.is_authenticated else None,
                    action='created',
                    previous_status='',
                    new_status='new',
                    previous_assignee_id='',
                    new_assignee_id=str(request.user.id) if request.user.is_authenticated else '',
                    previous_assignee_username='',
                    new_assignee_username=request.user.username if request.user.is_authenticated else '',
                    comment=comment or f"Alert escalated from LiveDetection flow {flow_uuid}.",
                )

                AuditLog.objects.create(
                    actor=request.user.username if request.user.is_authenticated else 'system',
                    action=f"Created Alert #{alert.id} from LiveDetection {flow_uuid}",
                    object_id=f"Alert-{alert.id}",
                    outcome='success'
                )

            return Response(SecurityAlertSerializer(alert).data, status=status.HTTP_201_CREATED)
        except IntegrityError:
            # Race condition handling: alert created by concurrent request
            live_detection.refresh_from_db()
            existing_alert = SecurityAlert.objects.filter(live_detection=live_detection).first()
            if existing_alert:
                return Response({
                    'message': 'Alert already exists for this live detection flow.',
                    'alert': SecurityAlertSerializer(existing_alert).data
                }, status=status.HTTP_200_OK)
            raise


class AlertStatisticsView(APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        alerts = SecurityAlert.objects.exclude(detection_record__dataset__is_demo=True)
        severity = request.query_params.get('severity')
        alert_status = request.query_params.get('status')
        if severity:
            if severity not in dict(SecurityAlert.SEVERITY_CHOICES):
                raise ValidationError({'severity': 'Invalid severity.'})
            alerts = alerts.filter(severity=severity)
        if alert_status:
            if alert_status not in dict(SecurityAlert.STATUS_CHOICES):
                raise ValidationError({'status': 'Invalid status.'})
            alerts = alerts.filter(status=alert_status)
        return Response(alert_statistics(alerts))
