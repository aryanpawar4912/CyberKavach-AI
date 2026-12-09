from django.db import models
from django.conf import settings


class UserRole(models.TextChoices):
    STANDARD_USER = 'standard_user', 'Standard User'
    INVESTIGATOR = 'investigator', 'Security Analyst / Investigator'
    ADMINISTRATOR = 'administrator', 'Administrator'


class UserProfile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='profile',
    )
    role = models.CharField(
        max_length=20,
        choices=UserRole.choices,
        default=UserRole.STANDARD_USER,
        db_index=True,
    )
    token_version = models.PositiveIntegerField(default=1)
    role_assigned_at = models.DateTimeField(auto_now_add=True)
    role_assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='assigned_roles',
    )
    role_assignment_reason = models.CharField(max_length=255, blank=True, default='')

    class Meta:
        verbose_name = 'User Profile'
        verbose_name_plural = 'User Profiles'

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


class InvitationStatus(models.TextChoices):
    PENDING = 'pending', 'Pending'
    ACCEPTED = 'accepted', 'Accepted'
    REVOKED = 'revoked', 'Revoked'
    EXPIRED = 'expired', 'Expired'


class InvestigatorInvitation(models.Model):
    email = models.EmailField(db_index=True)
    username = models.CharField(max_length=150, db_index=True)
    full_name = models.CharField(max_length=255, blank=True, default='')
    department = models.CharField(max_length=100, blank=True, default='')
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='sent_investigator_invitations',
    )
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    status = models.CharField(
        max_length=20,
        choices=InvitationStatus.choices,
        default=InvitationStatus.PENDING,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    accepted_at = models.DateTimeField(null=True, blank=True)
    accepted_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='accepted_invitation',
    )

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Investigator Invitation'
        verbose_name_plural = 'Investigator Invitations'

    def __str__(self):
        return f"Invitation for {self.username} ({self.email}) - {self.status}"


class PasswordResetToken(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='password_reset_tokens',
    )
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Password Reset Token'
        verbose_name_plural = 'Password Reset Tokens'

    def __str__(self):
        return f"Reset token for {self.user.username} (used: {self.used_at is not None})"


class PlatformSetting(models.Model):
    key = models.CharField(max_length=64, unique=True, db_index=True)
    value = models.TextField(default='')
    description = models.CharField(max_length=255, blank=True, default='')
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='updated_settings'
    )

    class Meta:
        ordering = ['key']
        verbose_name = 'Platform Setting'
        verbose_name_plural = 'Platform Settings'

    def __str__(self):
        return f"{self.key}: {self.value}"
