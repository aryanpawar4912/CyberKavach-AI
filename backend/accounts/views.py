from django.conf import settings
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from django.contrib.auth import authenticate
from rest_framework.permissions import IsAuthenticated, AllowAny
from .serializers import (
    UserSerializer,
    RegisterSerializer,
    InvestigatorAcceptSerializer,
    PasswordResetRequestSerializer,
    PasswordResetConfirmSerializer,
)
from .tokens import get_tokens_for_user
from .services import (
    verify_investigator_token,
    accept_investigator_invitation,
    request_password_reset,
    confirm_password_reset,
)
from audit.models import AuditLog


class RegisterView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        if not settings.ALLOW_PUBLIC_REGISTRATION:
            return Response(
                {'detail': 'Public registration is disabled. Contact an administrator.'},
                status=status.HTTP_403_FORBIDDEN,
            )

        serializer = RegisterSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        user = serializer.save()
        tokens = get_tokens_for_user(user)

        user_role = getattr(getattr(user, 'profile', None), 'role', 'standard_user')
        AuditLog.objects.create(
            actor=user.username,
            action=f"User registered with role {user_role}",
            object_id=f"User-{user.id}",
            outcome='success'
        )

        return Response({
            'message': 'Account created successfully.',
            'access': tokens['access'],
            'refresh': tokens['refresh'],
            'user': UserSerializer(user).data
        }, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        username = request.data.get('username', '').strip()
        password = request.data.get('password', '')

        if not username or not password:
            return Response({'detail': 'Both username and password are required.'}, status=status.HTTP_400_BAD_REQUEST)

        user = authenticate(request=request, username=username, password=password)
        if not user:
            AuditLog.objects.create(
                actor=username or 'unknown',
                action='Failed login attempt',
                outcome='failure'
            )
            return Response({'detail': 'Invalid username or password.'}, status=status.HTTP_401_UNAUTHORIZED)

        if not user.is_active:
            return Response({'detail': 'This account has been deactivated.'}, status=status.HTTP_403_FORBIDDEN)

        tokens = get_tokens_for_user(user)

        AuditLog.objects.create(
            actor=user.username,
            action='User logged in',
            object_id=f"User-{user.id}",
            outcome='success'
        )

        return Response({
            'access': tokens['access'],
            'refresh': tokens['refresh'],
            'user': UserSerializer(user).data
        })


class LogoutView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_str = request.data.get('refresh')
        if refresh_str:
            try:
                from rest_framework_simplejwt.tokens import RefreshToken
                from django.contrib.auth import get_user_model
                refresh_token = RefreshToken(refresh_str)
                user_id = refresh_token.get('user_id')
                if user_id:
                    User = get_user_model()
                    user = User.objects.filter(pk=user_id).first()
                    if user and hasattr(user, 'profile'):
                        user.profile.token_version += 1
                        user.profile.save(update_fields=['token_version'])
            except Exception:
                pass
        return Response({'message': 'Logged out successfully.'})


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)


class InvitationVerifyView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        raw_token = request.query_params.get('token', '').strip()
        try:
            invitation = verify_investigator_token(raw_token)
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response({
            'valid': True,
            'email': invitation.email,
            'username': invitation.username,
            'full_name': invitation.full_name,
            'department': invitation.department,
            'expires_at': invitation.expires_at,
        })


class InvitationAcceptView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = InvestigatorAcceptSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        token = serializer.validated_data['token']
        username = serializer.validated_data.get('username')
        password = serializer.validated_data['password']
        password_confirm = serializer.validated_data['password_confirm']

        try:
            user, tokens = accept_investigator_invitation(
                raw_token=token,
                password=password,
                password_confirm=password_confirm,
                username=username,
            )
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response({
            'message': 'Security Analyst account activated successfully.',
            'access': tokens['access'],
            'refresh': tokens['refresh'],
            'user': UserSerializer(user).data
        }, status=status.HTTP_201_CREATED)


class PasswordResetRequestView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        email = serializer.validated_data['email']
        result = request_password_reset(email)
        return Response(result, status=status.HTTP_200_OK)


class PasswordResetConfirmView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        token = serializer.validated_data['token']
        new_password = serializer.validated_data['new_password']
        new_password_confirm = serializer.validated_data['new_password_confirm']

        try:
            result = confirm_password_reset(
                raw_token=token,
                new_password=new_password,
                new_password_confirm=new_password_confirm,
            )
        except Exception as exc:
            return Response({'error': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(result, status=status.HTTP_200_OK)
