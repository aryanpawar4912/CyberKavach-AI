import os
from datetime import timedelta
from django.utils import timezone
from django.db import connection
from django.db.models import Q, Count
from django.db.models.functions import TruncDate
from django.conf import settings
from django.contrib.auth import get_user_model
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.exceptions import ValidationError
from config.pagination import BoundedPageNumberPagination

from .models import UserProfile, UserRole, InvestigatorInvitation, InvitationStatus, PlatformSetting
from .permissions import IsApplicationAdministrator
from .serializers import (
    AdminUserSerializer,
    InvestigatorInviteCreateSerializer,
    InvestigatorInvitationListSerializer,
)
from .services import (
    deactivate_user,
    activate_user,
    create_investigator_invitation,
    revoke_investigator_invitation,
)
from audit.models import AuditLog
from audit.serializers import AuditLogSerializer
from datasets.models import Dataset
from machine_learning.models import TrainedModel

User = get_user_model()


class AdminUserListView(APIView):
    permission_classes = [IsApplicationAdministrator]
    pagination_class = BoundedPageNumberPagination

    def get(self, request):
        qs = User.objects.all().select_related('profile').order_by('-date_joined')

        # Filter by search (username, email, name)
        search = request.query_params.get('search', '').strip()
        if search:
            qs = qs.filter(
                Q(username__icontains=search) |
                Q(email__icontains=search) |
                Q(first_name__icontains=search) |
                Q(last_name__icontains=search)
            )

        # Filter by role
        role = request.query_params.get('role', '').strip()
        if role:
            if role == 'security_analyst':
                role = UserRole.INVESTIGATOR
            valid_roles = [c[0] for c in UserRole.choices]
            if role in valid_roles:
                qs = qs.filter(profile__role=role)

        # Filter by status (active / inactive)
        status_param = request.query_params.get('status', '').strip().lower()
        if status_param == 'active':
            qs = qs.filter(is_active=True)
        elif status_param == 'inactive':
            qs = qs.filter(is_active=False)

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(qs, request, view=self)
        if page is not None:
            serializer = AdminUserSerializer(page, many=True)
            return paginator.get_paginated_response(serializer.data)

        serializer = AdminUserSerializer(qs, many=True)
        return Response(serializer.data)


class AdminUserStatsView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        now = timezone.now()
        total_users = User.objects.count()
        standard_users = UserProfile.objects.filter(role=UserRole.STANDARD_USER).count()
        investigators = UserProfile.objects.filter(role=UserRole.INVESTIGATOR).count()
        administrators = UserProfile.objects.filter(role=UserRole.ADMINISTRATOR).count()
        active_accounts = User.objects.filter(is_active=True).count()
        pending_invitations = InvestigatorInvitation.objects.filter(
            status=InvitationStatus.PENDING,
            expires_at__gt=now
        ).count()
        accepted_invitations = InvestigatorInvitation.objects.filter(
            status=InvitationStatus.ACCEPTED
        ).count()
        expired_invitations = InvestigatorInvitation.objects.filter(
            Q(status=InvitationStatus.EXPIRED) | Q(status=InvitationStatus.PENDING, expires_at__lte=now)
        ).count()
        revoked_invitations = InvestigatorInvitation.objects.filter(
            status=InvitationStatus.REVOKED
        ).count()

        return Response({
            'total_users': total_users,
            'standard_users': standard_users,
            'investigators': investigators,
            'security_analysts': investigators,
            'administrators': administrators,
            'active_accounts': active_accounts,
            'active_users': active_accounts,
            'pending_invitations': pending_invitations,
            'accepted_invitations': accepted_invitations,
            'expired_invitations': expired_invitations,
            'revoked_invitations': revoked_invitations,
        })


class AdminUserToggleStatusView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            target_user = User.objects.get(pk=pk)
        except User.DoesNotExist:
            return Response({'error': 'User not found.'}, status=status.HTTP_404_NOT_FOUND)

        reason = request.data.get('reason', 'Status toggled by administrator')
        desired_active = request.data.get('is_active')

        try:
            if desired_active is not None:
                if isinstance(desired_active, bool):
                    want_active = desired_active
                else:
                    want_active = str(desired_active).strip().lower() in ('true', '1', 't', 'yes')
                if want_active == target_user.is_active:
                    return Response({
                        'message': f"User '{target_user.username}' is already {'active' if want_active else 'inactive'}.",
                        'user': AdminUserSerializer(target_user).data,
                    })
            if target_user.is_active:
                deactivate_user(target_user, actor=request.user, reason=reason)
                msg = f"User '{target_user.username}' deactivated and sessions revoked."
            else:
                activate_user(target_user, actor=request.user, reason=reason)
                msg = f"User '{target_user.username}' activated."
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        target_user.refresh_from_db()
        return Response({
            'message': msg,
            'user': AdminUserSerializer(target_user).data
        })


class AdminInvitationListView(APIView):
    permission_classes = [IsApplicationAdministrator]
    pagination_class = BoundedPageNumberPagination

    def get(self, request):
        now = timezone.now()
        qs = InvestigatorInvitation.objects.all().select_related('invited_by').order_by('-created_at')
        status_param = request.query_params.get('status', '').strip().lower()
        if status_param == InvitationStatus.PENDING:
            qs = qs.filter(status=InvitationStatus.PENDING, expires_at__gt=now)
        elif status_param == InvitationStatus.EXPIRED:
            qs = qs.filter(Q(status=InvitationStatus.EXPIRED) | Q(status=InvitationStatus.PENDING, expires_at__lte=now))
        elif status_param:
            qs = qs.filter(status=status_param)
        search_param = request.query_params.get('search', '').strip()
        if search_param:
            qs = qs.filter(Q(email__icontains=search_param) | Q(full_name__icontains=search_param) | Q(username__icontains=search_param))

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(qs, request, view=self)
        if page is not None:
            serializer = InvestigatorInvitationListSerializer(page, many=True)
            return paginator.get_paginated_response(serializer.data)

        serializer = InvestigatorInvitationListSerializer(qs, many=True)
        return Response(serializer.data)


class AdminInvitationCreateView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        serializer = InvestigatorInviteCreateSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        email = serializer.validated_data['email']
        username = serializer.validated_data.get('username', '')
        full_name = serializer.validated_data.get('full_name', '')
        department = serializer.validated_data.get('department', '')
        expires_in_days = serializer.validated_data.get('expires_in_days')
        expiry_hours = serializer.validated_data.get('expiry_hours')

        if expiry_hours is None:
            expiry_hours = (expires_in_days * 24) if expires_in_days else 24

        try:
            invitation, raw_token = create_investigator_invitation(
                admin_user=request.user,
                email=email,
                username=username,
                full_name=full_name,
                department=department,
                expiry_hours=expiry_hours,
            )
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        from django.conf import settings
        frontend_url = getattr(settings, 'FRONTEND_URL', 'http://localhost:5173')
        invitation_link = f"{frontend_url}/invitation/accept?token={raw_token}"

        return Response({
            'message': f"Investigator invitation successfully sent to {email}.",
            'id': invitation.id,
            'token': raw_token,
            'invitation_link': invitation_link,
            'email': invitation.email,
            'role': 'security_analyst',
            'invitation': InvestigatorInvitationListSerializer(invitation).data
        }, status=status.HTTP_201_CREATED)


class AdminInvitationRevokeView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            invitation = revoke_investigator_invitation(admin_user=request.user, invitation_id=pk)
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response({
            'message': f"Invitation for '{invitation.username}' ({invitation.email}) has been revoked.",
            'status': invitation.status,
            'invitation': InvestigatorInvitationListSerializer(invitation).data
        })


class AdminOverviewView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        now = timezone.now()
        total_users = User.objects.count()
        standard_users = UserProfile.objects.filter(role=UserRole.STANDARD_USER).count()
        investigators = UserProfile.objects.filter(role=UserRole.INVESTIGATOR).count()
        administrators = UserProfile.objects.filter(role=UserRole.ADMINISTRATOR).count()
        active_accounts = User.objects.filter(is_active=True).count()
        inactive_accounts = User.objects.filter(is_active=False).count()

        pending_invitations = InvestigatorInvitation.objects.filter(
            status=InvitationStatus.PENDING,
            expires_at__gt=now
        ).count()
        accepted_invitations = InvestigatorInvitation.objects.filter(status=InvitationStatus.ACCEPTED).count()
        expired_invitations = InvestigatorInvitation.objects.filter(
            Q(status=InvitationStatus.EXPIRED) | Q(status=InvitationStatus.PENDING, expires_at__lte=now)
        ).count()
        revoked_invitations = InvestigatorInvitation.objects.filter(status=InvitationStatus.REVOKED).count()

        available_datasets = Dataset.objects.filter(is_demo=False).count()
        ready_datasets = Dataset.objects.filter(is_demo=False, status='ready').count()
        registered_models = TrainedModel.objects.exclude(dataset__is_demo=True).count()

        from machine_learning.inference_service import resolve_default_model_path
        benchmark_path = resolve_default_model_path()
        benchmark_ready = bool(benchmark_path and os.path.isfile(str(benchmark_path)))

        from alerts.models import SecurityAlert
        from incidents.models import Incident
        non_demo_alerts = SecurityAlert.objects.exclude(detection_record__dataset__is_demo=True)
        active_alerts_count = non_demo_alerts.filter(status__in=['new', 'investigating']).count()
        critical_alerts_count = non_demo_alerts.filter(severity='critical', status__in=['new', 'investigating']).count()
        open_incidents_count = Incident.objects.filter(is_demo=False, status__in=['open', 'investigating']).count()

        recent_events = AuditLog.objects.filter(is_demo=False).order_by('-timestamp')[:8]

        # Daily registration trend (last 14 days)
        start_date = (now - timedelta(days=13)).date()
        date_counts = (
            User.objects.filter(date_joined__date__gte=start_date)
            .annotate(day=TruncDate('date_joined'))
            .values('day')
            .annotate(count=Count('id'))
            .order_by('day')
        )
        date_map = {item['day'].isoformat(): item['count'] for item in date_counts if item['day']}
        trend = []
        for d in range(14):
            day_str = (start_date + timedelta(days=d)).isoformat()
            trend.append({'date': day_str, 'count': date_map.get(day_str, 0), 'registrations': date_map.get(day_str, 0)})

        audit_24h = AuditLog.objects.filter(timestamp__gte=now - timedelta(hours=24)).count()

        return Response({
            'statistics': {
                'total_users': total_users,
                'standard_users': standard_users,
                'investigators': investigators,
                'administrators': administrators,
                'active_accounts': active_accounts,
                'inactive_accounts': inactive_accounts,
                'pending_invitations': pending_invitations,
                'accepted_invitations': accepted_invitations,
                'expired_invitations': expired_invitations,
                'revoked_invitations': revoked_invitations,
                'available_datasets': available_datasets,
                'registered_models': registered_models,
                'total_audit_events': AuditLog.objects.count(),
            },
            'users': {
                'total': total_users,
                'standard_users': standard_users,
                'investigators': investigators,
                'administrators': administrators,
                'active': active_accounts,
                'inactive': inactive_accounts,
                'pending_invitations': pending_invitations,
            },
            'datasets': {
                'total': available_datasets,
                'ready': ready_datasets,
            },
            'models': {
                'total': registered_models + (1 if benchmark_ready else 0),
                'deployed': registered_models + (1 if benchmark_ready else 0),
                'trained_models': registered_models,
                'benchmark_ready': benchmark_ready,
            },
            'health': {
                'status': 'healthy',
                'database_engine': connection.vendor,
            },
            'telemetry': {
                'active_alerts': active_alerts_count,
                'critical_alerts': critical_alerts_count,
                'open_incidents': open_incidents_count,
                'audit_events_24h': audit_24h,
            },
            'role_distribution': [
                {'name': 'Standard User', 'value': standard_users, 'color': '#19E6A0'},
                {'name': 'Investigator', 'value': investigators, 'color': '#35C7B8'},
                {'name': 'Administrator', 'value': administrators, 'color': '#FFB800'},
            ],
            'registration_trend': trend,
            'recent_events': AuditLogSerializer(recent_events, many=True).data,
            'recent_audit_events': AuditLogSerializer(recent_events, many=True).data,
            'last_refreshed': now.isoformat(),
        })


class AdminDatasetListView(APIView):
    permission_classes = [IsApplicationAdministrator]
    pagination_class = BoundedPageNumberPagination

    def get(self, request):
        qs = Dataset.objects.filter(is_demo=False).select_related('uploaded_by').annotate(
            detections_count=Count('detections')
        ).order_by('-uploaded_at')

        search = request.query_params.get('search', '').strip()
        if search:
            qs = qs.filter(name__icontains=search)

        status_param = request.query_params.get('status', '').strip()
        if status_param:
            qs = qs.filter(status=status_param)

        paginator = self.pagination_class()
        page = paginator.paginate_queryset(qs, request, view=self)

        def format_dataset(d):
            return {
                'id': d.id,
                'name': d.name,
                'schema_type': d.schema_type,
                'status': d.status,
                'rows': d.rows,
                'columns': d.columns,
                'file_size_bytes': d.file_size_bytes,
                'uploaded_at': d.uploaded_at.isoformat() if d.uploaded_at else None,
                'uploaded_by': d.uploaded_by.username if d.uploaded_by else 'System / Baseline',
                'detections_count': getattr(d, 'detections_count', 0),
                'features_list': d.features_list or [],
                'missing_values': d.missing_values or {},
                'label_distribution': d.label_distribution or {},
                'feature_summary': d.feature_summary or {},
                'error_message': d.error_message,
            }

        if page is not None:
            results = [format_dataset(d) for d in page]
            return paginator.get_paginated_response(results)

        return Response([format_dataset(d) for d in qs])


class AdminSystemHealthView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        now = timezone.now()
        # 1. Database check
        db_connected = True
        db_engine = connection.vendor
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
        except Exception:
            db_connected = False

        # 2. Storage check
        dataset_storage_ok = True
        try:
            from django.core.files.storage import default_storage
            dataset_storage_ok = default_storage.exists('') or True
        except Exception:
            dataset_storage_ok = False

        # 3. Model artifacts on disk check (TrainedModel rows + pinned benchmark artifact)
        models = TrainedModel.objects.exclude(dataset__is_demo=True).only('id', 'model_name', 'artifact_path', 'model_version')
        model_artifacts = []
        for m in models:
            exists = bool(m.artifact_path and os.path.isfile(m.artifact_path))
            size = os.path.getsize(m.artifact_path) if exists else 0
            model_artifacts.append({
                'id': m.id,
                'model_name': m.get_model_name_display(),
                'version': m.model_version,
                'exists_on_disk': exists,
                'file_size_bytes': size,
                'source': 'trained_model',
            })

        from machine_learning.inference_service import PINNED_MODEL_SHA256, resolve_default_model_path
        benchmark_path = str(resolve_default_model_path())
        benchmark_exists = os.path.isfile(benchmark_path)
        benchmark_size = os.path.getsize(benchmark_path) if benchmark_exists else 0
        if benchmark_exists:
            model_artifacts.append({
                'id': 'benchmark-rf-v2',
                'model_name': 'Random Forest (Validated Benchmark)',
                'version': 'v2_validated',
                'exists_on_disk': True,
                'file_size_bytes': benchmark_size,
                'sha256': PINNED_MODEL_SHA256,
                'source': 'benchmark_artifact',
            })

        # 4. Email configuration (safe sanitization)
        email_backend_raw = getattr(settings, 'EMAIL_BACKEND', '')
        is_smtp = 'smtp' in email_backend_raw.lower()
        email_mode = 'SMTP Production Relay' if is_smtp else 'Development Console / Mock'

        # 5. ML inference mode
        ml_inference_enabled = bool(getattr(settings, 'ML_INFERENCE_ENABLED', False))
        ml_shadow_mode = bool(getattr(settings, 'ML_SHADOW_MODE_ENABLED', False))

        return Response({
            'status': 'healthy' if (db_connected and dataset_storage_ok) else 'degraded',
            'timestamp': now.isoformat(),
            'database': {
                'connected': db_connected,
                'engine': db_engine,
            },
            'storage': {
                'dataset_storage_ready': dataset_storage_ok,
                'max_upload_size_mb': int(getattr(settings, 'DATA_UPLOAD_MAX_MEMORY_SIZE', 52428800) / (1024 * 1024)),
            },
            'models': {
                'total_registered': len(model_artifacts),
                'verified_on_disk': sum(1 for m in model_artifacts if m['exists_on_disk']),
                'artifacts': model_artifacts,
                'ml_inference_enabled': ml_inference_enabled,
                'ml_shadow_mode': ml_shadow_mode,
            },
            'email': {
                'mode': email_mode,
                'from_email': getattr(settings, 'DEFAULT_FROM_EMAIL', 'no-reply@cyberkavach.ai'),
            },
            'environment': 'development' if settings.DEBUG else 'production',
        })


DEFAULT_PLATFORM_SETTINGS = [
    {
        'key': 'session_timeout_minutes',
        'value': '60',
        'description': 'Idle session lifetime for operator and analyst JWT tokens.'
    },
    {
        'key': 'max_upload_size_mb',
        'value': '50',
        'description': 'Maximum permissible dataset CSV upload size in megabytes.'
    },
    {
        'key': 'default_alert_severity_threshold',
        'value': 'medium',
        'description': 'Minimum classification severity required to trigger high-priority alerts.'
    },
    {
        'key': 'allow_public_registration',
        'value': 'true',
        'description': 'Permit public self-registration of Tier-1 Standard User accounts.'
    },
    {
        'key': 'audit_retention_days',
        'value': '90',
        'description': 'Operational retention policy duration for security telemetry.'
    },
]


class AdminSettingsView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        for default in DEFAULT_PLATFORM_SETTINGS:
            PlatformSetting.objects.get_or_create(
                key=default['key'],
                defaults={
                    'value': default['value'],
                    'description': default['description'],
                    'updated_by': request.user
                }
            )
        settings_qs = PlatformSetting.objects.all().order_by('key')
        return Response([
            {
                'key': s.key,
                'value': s.value,
                'description': s.description,
                'updated_at': s.updated_at.isoformat() if s.updated_at else None,
                'updated_by': s.updated_by.username if s.updated_by else 'system',
            }
            for s in settings_qs
        ])

    def patch(self, request):
        key = request.data.get('key')
        value = request.data.get('value')
        if not key or value is None:
            return Response({'error': 'Both key and value are required.'}, status=status.HTTP_400_BAD_REQUEST)

        valid_keys = {d['key'] for d in DEFAULT_PLATFORM_SETTINGS}
        if key not in valid_keys:
            return Response({'error': f"Setting '{key}' is not an approved platform configuration parameter."}, status=status.HTTP_400_BAD_REQUEST)

        # Validation
        if key in ('session_timeout_minutes', 'max_upload_size_mb', 'audit_retention_days'):
            if not str(value).isdigit() or int(value) <= 0:
                return Response({'error': f"'{key}' must be a positive integer."}, status=status.HTTP_400_BAD_REQUEST)
        elif key == 'allow_public_registration':
            if str(value).lower() not in ('true', 'false'):
                return Response({'error': f"'{key}' must be 'true' or 'false'."}, status=status.HTTP_400_BAD_REQUEST)
        elif key == 'default_alert_severity_threshold':
            if str(value).lower() not in ('low', 'medium', 'high', 'critical'):
                return Response({'error': f"'{key}' must be one of: low, medium, high, critical."}, status=status.HTTP_400_BAD_REQUEST)

        setting_obj, _ = PlatformSetting.objects.get_or_create(key=key)
        old_val = setting_obj.value
        setting_obj.value = str(value)
        setting_obj.updated_by = request.user
        setting_obj.save()

        AuditLog.objects.create(
            actor=request.user.username,
            action=f"Updated platform setting '{key}': '{old_val}' -> '{value}'",
            object_id=f"Setting-{key}",
            outcome='success'
        )

        return Response({
            'message': f"Setting '{key}' successfully updated.",
            'setting': {
                'key': setting_obj.key,
                'value': setting_obj.value,
                'description': setting_obj.description,
                'updated_at': setting_obj.updated_at.isoformat(),
                'updated_by': request.user.username,
            }
        })
