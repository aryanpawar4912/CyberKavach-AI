import re
from django.utils import timezone
from rest_framework import serializers
from django.contrib.auth.models import User

class UserSerializer(serializers.ModelSerializer):
    role = serializers.CharField(source='profile.role', read_only=True, default='standard_user')
    role_display = serializers.CharField(source='profile.get_role_display', read_only=True, default='Standard User')

    class Meta:
        model = User
        fields = ('id', 'username', 'email', 'first_name', 'last_name', 'role', 'role_display', 'is_staff')

class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)
    password_confirm = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ('id', 'username', 'email', 'password', 'password_confirm', 'first_name', 'last_name')

    def validate_username(self, value):
        if len(value) < 3:
            raise serializers.ValidationError("Username must be at least 3 characters long.")
        if not re.match(r'^[a-zA-Z0-9_.-]+$', value):
            raise serializers.ValidationError("Username can only contain alphanumeric characters, underscores, dots, or dashes.")
        if User.objects.filter(username__iexact=value).exists():
            raise serializers.ValidationError("This username is already registered.")
        return value

    def validate_email(self, value):
        if not value:
            raise serializers.ValidationError("Email address is required.")
        if User.objects.filter(email__iexact=value).exists():
            raise serializers.ValidationError("An account with this email address already exists.")
        return value.lower()

    def validate(self, attrs):
        if attrs.get('password') != attrs.get('password_confirm'):
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        
        password = attrs.get('password')
        if not any(char.isdigit() for char in password):
            raise serializers.ValidationError({"password": "Password must contain at least one digit."})
        if not any(char.isalpha() for char in password):
            raise serializers.ValidationError({"password": "Password must contain at least one letter."})
        return attrs

    def create(self, validated_data):
        validated_data.pop('password_confirm', None)
        validated_data.pop('role', None)  # Client cannot specify role
        user = User.objects.create_user(
            username=validated_data['username'],
            email=validated_data['email'],
            password=validated_data['password'],
            first_name=validated_data.get('first_name', ''),
            last_name=validated_data.get('last_name', '')
        )
        return user


class AdminUserSerializer(serializers.ModelSerializer):
    role = serializers.CharField(source='profile.role', read_only=True, default='standard_user')
    role_display = serializers.CharField(source='profile.get_role_display', read_only=True, default='Standard User')
    role_assigned_at = serializers.DateTimeField(source='profile.role_assigned_at', read_only=True, default=None)
    role_assignment_reason = serializers.CharField(source='profile.role_assignment_reason', read_only=True, default='')

    class Meta:
        model = User
        fields = (
            'id', 'username', 'email', 'first_name', 'last_name',
            'role', 'role_display', 'is_active', 'is_staff',
            'date_joined', 'last_login', 'role_assigned_at', 'role_assignment_reason'
        )
        read_only_fields = fields


class InvestigatorInviteCreateSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    username = serializers.CharField(required=False, allow_blank=True, default='', max_length=150)
    full_name = serializers.CharField(required=False, allow_blank=True, default='')
    department = serializers.CharField(required=False, allow_blank=True, default='')
    expires_in_days = serializers.IntegerField(required=False, default=7, min_value=1, max_value=30)
    expiry_hours = serializers.IntegerField(required=False, default=None, allow_null=True)

    def validate_username(self, value):
        val = value.strip()
        if not val:
            return ''
        if not re.match(r'^[a-zA-Z0-9_.-]+$', val):
            raise serializers.ValidationError("Username can only contain alphanumeric characters, underscores, dots, or dashes.")
        if User.objects.filter(username__iexact=val).exists():
            raise serializers.ValidationError("An account with this username already exists.")
        return val

    def validate_email(self, value):
        val = value.strip().lower()
        if User.objects.filter(email__iexact=val).exists():
            raise serializers.ValidationError("An account with this email address already exists.")
        return val


class InvestigatorInvitationListSerializer(serializers.ModelSerializer):
    from .models import InvestigatorInvitation
    invited_by_username = serializers.CharField(source='invited_by.username', read_only=True)
    role = serializers.SerializerMethodField()
    effective_status = serializers.SerializerMethodField()
    is_expired = serializers.SerializerMethodField()

    class Meta:
        from .models import InvestigatorInvitation
        model = InvestigatorInvitation
        fields = (
            'id', 'email', 'username', 'full_name', 'department',
            'invited_by_username', 'role', 'status', 'effective_status', 'is_expired',
            'created_at', 'expires_at', 'accepted_at'
        )
        read_only_fields = fields

    def get_role(self, obj):
        return 'investigator'

    def get_is_expired(self, obj):
        from .models import InvitationStatus
        return bool(
            obj.status == InvitationStatus.PENDING
            and obj.expires_at is not None
            and obj.expires_at <= timezone.now()
        )

    def get_effective_status(self, obj):
        from .models import InvitationStatus
        if self.get_is_expired(obj):
            return InvitationStatus.EXPIRED
        return obj.status


class InvestigatorAcceptSerializer(serializers.Serializer):
    token = serializers.CharField(required=True)
    username = serializers.CharField(required=False, allow_blank=True, default='')
    password = serializers.CharField(write_only=True, min_length=8)
    password_confirm = serializers.CharField(write_only=True)

    def validate(self, attrs):
        if attrs.get('password') != attrs.get('password_confirm'):
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        pwd = attrs.get('password')
        if not any(c.isdigit() for c in pwd):
            raise serializers.ValidationError({"password": "Password must contain at least one digit."})
        if not any(c.isalpha() for c in pwd):
            raise serializers.ValidationError({"password": "Password must contain at least one letter."})
        return attrs


class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)


class PasswordResetConfirmSerializer(serializers.Serializer):
    token = serializers.CharField(required=True)
    new_password = serializers.CharField(write_only=True, required=False)
    new_password_confirm = serializers.CharField(write_only=True, required=False)
    password = serializers.CharField(write_only=True, required=False)
    password_confirm = serializers.CharField(write_only=True, required=False)

    def validate(self, attrs):
        pwd = attrs.get('new_password') or attrs.get('password')
        pwd_confirm = attrs.get('new_password_confirm') or attrs.get('password_confirm')

        if not pwd:
            raise serializers.ValidationError({"password": "Password is required."})
        if len(pwd) < 8:
            raise serializers.ValidationError({"password": "Password must be at least 8 characters."})
        if pwd != pwd_confirm:
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        if not any(c.isdigit() for c in pwd):
            raise serializers.ValidationError({"password": "Password must contain at least one digit."})
        if not any(c.isalpha() for c in pwd):
            raise serializers.ValidationError({"password": "Password must contain at least one letter."})

        attrs['new_password'] = pwd
        attrs['new_password_confirm'] = pwd_confirm
        return attrs
