import re
import secrets
import hashlib
from datetime import timedelta
from django.db import transaction
from django.utils import timezone
from django.conf import settings
from django.core.mail import send_mail
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from audit.models import AuditLog
from .models import UserProfile, UserRole, InvestigatorInvitation, InvitationStatus, PasswordResetToken

User = get_user_model()

GROUP_STANDARD_USERS = 'Standard Users'
GROUP_INVESTIGATORS = 'Security Investigators'
GROUP_ADMINISTRATORS = 'CyberKavach Administrators'

ROLE_GROUP_MAPPING = {
    UserRole.STANDARD_USER: GROUP_STANDARD_USERS,
    UserRole.INVESTIGATOR: GROUP_INVESTIGATORS,
    UserRole.ADMINISTRATOR: GROUP_ADMINISTRATORS,
}

ALL_ROLE_GROUPS = [
    GROUP_STANDARD_USERS,
    GROUP_INVESTIGATORS,
    GROUP_ADMINISTRATORS,
]


def ensure_role_groups_exist():
    """
    Idempotently creates the three application role groups in Django.
    """
    for group_name in ALL_ROLE_GROUPS:
        Group.objects.get_or_create(name=group_name)


def sync_user_group(user, role):
    """
    Synchronizes the user's Django Group membership to match their UserProfile.role.
    Removes the user from other role groups while preserving unrelated groups.
    """
    ensure_role_groups_exist()
    target_group_name = ROLE_GROUP_MAPPING.get(role)

    # Remove user from other application role groups
    groups_to_remove = [g for g in ALL_ROLE_GROUPS if g != target_group_name]
    for g_name in groups_to_remove:
        try:
            group = Group.objects.get(name=g_name)
            user.groups.remove(group)
        except Group.DoesNotExist:
            pass

    # Add user to target application role group
    if target_group_name:
        target_group = Group.objects.get(name=target_group_name)
        user.groups.add(target_group)


def assign_user_role(user, role, actor=None, reason=''):
    """
    Centrally and transactionally assigns an application role to a user.
    - Validates role choices.
    - Enforces Superuser-only control for Administrator assignments.
    - Enforces last-active-administrator protection via database locking.
    - Increments token_version to invalidate stale JWT sessions.
    - Synchronizes the corresponding Django Group.
    - Writes an immutable AuditLog entry.
    """
    valid_roles = [choice[0] for choice in UserRole.choices]
    if role not in valid_roles:
        raise ValidationError(f"Invalid role '{role}'. Allowed roles: {valid_roles}")

    # Enforce policy: An application administrator cannot create or promote someone to Administrator.
    # Administrator promotion requires an authorized Django Superuser or deliberate bootstrap CLI.
    if role == UserRole.ADMINISTRATOR:
        if actor is not None and not getattr(actor, 'is_superuser', False):
            raise ValidationError("Only a Django Superuser can grant the Application Administrator role.")

    with transaction.atomic():
        profile, created = UserProfile.objects.select_for_update().get_or_create(
            user=user,
            defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
        )

        previous_role = profile.role

        # Protect against removing the last active administrator
        if previous_role == UserRole.ADMINISTRATOR and role != UserRole.ADMINISTRATOR:
            active_admin_count = (
                UserProfile.objects.select_for_update()
                .filter(role=UserRole.ADMINISTRATOR, user__is_active=True)
                .exclude(pk=profile.pk)
                .count()
            )
            if active_admin_count == 0:
                raise ValidationError("Cannot demote the last remaining active Administrator.")

        # Update profile
        profile.role = role
        profile.role_assigned_by = actor
        profile.role_assignment_reason = reason
        profile.token_version += 1  # Invalidate previous tokens
        profile.save()

        # Synchronize group membership
        sync_user_group(user, role)

        # Audit log entry
        actor_name = actor.username if actor and hasattr(actor, 'username') else 'system'
        AuditLog.objects.create(
            actor=actor_name,
            action=f"Role changed for user '{user.username}' from '{previous_role}' to '{role}' (Reason: {reason})",
            object_id=f"User-{user.id}",
            outcome='success',
        )

    return profile


def deactivate_user(user, actor=None, reason=''):
    """
    Transactionally deactivates a user account.
    - Prevents deactivating the last active administrator or self-deactivation.
    - Increments token_version to immediately revoke all existing JWTs.
    - Records an audit log event.
    """
    with transaction.atomic():
        profile, _ = UserProfile.objects.select_for_update().get_or_create(
            user=user,
            defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
        )

        if actor and actor.id == user.id:
            raise ValidationError("You cannot deactivate your own administrative account.")

        if profile.role == UserRole.ADMINISTRATOR and user.is_active:
            active_admin_count = (
                UserProfile.objects.select_for_update()
                .filter(role=UserRole.ADMINISTRATOR, user__is_active=True)
                .exclude(pk=profile.pk)
                .count()
            )
            if active_admin_count == 0:
                raise ValidationError("Cannot deactivate the last remaining active Administrator.")

        user.is_active = False
        user.save(update_fields=['is_active'])

        profile.token_version += 1
        profile.save(update_fields=['token_version'])

        actor_name = actor.username if actor and hasattr(actor, 'username') else 'system'
        AuditLog.objects.create(
            actor=actor_name,
            action=f"Deactivated user account '{user.username}' (Reason: {reason or 'Administrative action'})",
            object_id=f"User-{user.id}",
            outcome='success',
        )


def activate_user(user, actor=None, reason=''):
    """
    Transactionally activates a user account.
    """
    with transaction.atomic():
        profile, _ = UserProfile.objects.select_for_update().get_or_create(
            user=user,
            defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
        )
        user.is_active = True
        user.save(update_fields=['is_active'])

        profile.token_version += 1
        profile.save(update_fields=['token_version'])

        actor_name = actor.username if actor and hasattr(actor, 'username') else 'system'
        AuditLog.objects.create(
            actor=actor_name,
            action=f"Activated user account '{user.username}' (Reason: {reason or 'Administrative action'})",
            object_id=f"User-{user.id}",
            outcome='success',
        )


def revoke_user_sessions(user, actor=None, reason=''):
    """
    Increments token_version to immediately revoke all active JWT sessions for a user.
    """
    with transaction.atomic():
        profile, _ = UserProfile.objects.select_for_update().get_or_create(
            user=user,
            defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
        )
        profile.token_version += 1
        profile.save(update_fields=['token_version'])

        actor_name = actor.username if actor and hasattr(actor, 'username') else 'system'
        AuditLog.objects.create(
            actor=actor_name,
            action=f"Revoked all active sessions for '{user.username}' (Reason: {reason or 'Security session reset'})",
            object_id=f"User-{user.id}",
            outcome='success',
        )


# =====================================================================
# INVESTIGATOR INVITATION LIFECYCLE
# =====================================================================

def hash_token(raw_token: str) -> str:
    """Computes SHA-256 hash of a raw token."""
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


def create_investigator_invitation(admin_user, email, username, full_name='', department='', expiry_hours=24):
    """
    Creates a pending single-use invitation for an Investigator account.
    Only active Application Administrators can execute this.
    Stores the token as a SHA-256 hash.
    Sends an invitation email using the configured email backend.
    """
    if not (admin_user and admin_user.is_authenticated and admin_user.is_active):
        raise ValidationError("Authentication required.")

    admin_profile = getattr(admin_user, 'profile', None)
    if not admin_profile or admin_profile.role != UserRole.ADMINISTRATOR:
        raise ValidationError("Only active CyberKavach AI Administrators can invite Investigators.")

    email_clean = email.strip().lower()
    username_clean = username.strip() if username else ''

    if not email_clean:
        raise ValidationError("Email is required.")

    if not username_clean:
        base = email_clean.split('@')[0]
        base = re.sub(r'[^a-zA-Z0-9_.-]', '_', base)
        candidate = base
        counter = 1
        while User.objects.filter(username__iexact=candidate).exists():
            candidate = f"{base}_{counter}"
            counter += 1
        username_clean = candidate
    else:
        if User.objects.filter(username__iexact=username_clean).exists():
            raise ValidationError(f"An account with username '{username_clean}' already exists.")

    if User.objects.filter(email__iexact=email_clean).exists():
        raise ValidationError(f"An account with email '{email_clean}' already exists.")

    # Check for existing pending invitation for same email or username
    existing_inv = InvestigatorInvitation.objects.filter(
        status=InvitationStatus.PENDING,
        expires_at__gt=timezone.now()
    ).filter(email__iexact=email_clean).first()

    if existing_inv:
        # Revoke previous pending invitation to issue fresh one
        existing_inv.status = InvitationStatus.REVOKED
        existing_inv.save()

    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_token(raw_token)
    expires_at = timezone.now() + timedelta(hours=expiry_hours)

    invitation = InvestigatorInvitation.objects.create(
        email=email_clean,
        username=username_clean,
        full_name=full_name.strip(),
        department=department.strip(),
        invited_by=admin_user,
        token_hash=token_hash,
        expires_at=expires_at,
        status=InvitationStatus.PENDING,
    )

    # Deliver invitation email
    invite_url = f"http://localhost:5173/invitation/accept?token={raw_token}"
    subject = "CyberKavach AI — Security Analyst / Investigator Invitation"
    message = (
        f"Hello {full_name or username_clean},\n\n"
        f"You have been invited by Administrator {admin_user.username} to join the "
        f"CyberKavach AI Security Operations Center as a Security Analyst / Investigator.\n\n"
        f"Your username: {username_clean}\n\n"
        f"Please click the link below to set your password and activate your analyst account:\n"
        f"{invite_url}\n\n"
        f"This invitation will expire in {expiry_hours} hours. If you did not expect this invitation, "
        f"please disregard this message.\n\n"
        f"— CyberKavach AI Security Governance"
    )

    try:
        send_mail(
            subject=subject,
            message=message,
            from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'no-reply@cyberkavach.ai'),
            recipient_list=[email_clean],
            fail_silently=False,
        )
    except Exception as exc:
        invitation.delete()
        raise ValidationError(f"Failed to send invitation email: {exc}")

    AuditLog.objects.create(
        actor=admin_user.username,
        action=f"Issued Investigator invitation for '{username_clean}' ({email_clean})",
        object_id=f"Invitation-{invitation.id}",
        outcome='success',
    )

    return invitation, raw_token


def revoke_investigator_invitation(admin_user, invitation_id):
    """
    Revokes a pending invitation.
    """
    if not (admin_user and admin_user.is_authenticated and admin_user.is_active):
        raise ValidationError("Authentication required.")

    admin_profile = getattr(admin_user, 'profile', None)
    if not admin_profile or admin_profile.role != UserRole.ADMINISTRATOR:
        raise ValidationError("Only Administrators can revoke invitations.")

    with transaction.atomic():
        try:
            invitation = InvestigatorInvitation.objects.select_for_update().get(pk=invitation_id)
        except InvestigatorInvitation.DoesNotExist:
            raise ValidationError("Invitation not found.")

        if invitation.status != InvitationStatus.PENDING:
            raise ValidationError(f"Cannot revoke invitation with status '{invitation.status}'.")

        invitation.status = InvitationStatus.REVOKED
        invitation.save(update_fields=['status'])

        AuditLog.objects.create(
            actor=admin_user.username,
            action=f"Revoked Investigator invitation for '{invitation.username}' ({invitation.email})",
            object_id=f"Invitation-{invitation.id}",
            outcome='success',
        )

    return invitation


def verify_investigator_token(raw_token: str):
    """
    Validates an invitation token without consuming it.
    Returns invitation metadata if valid.
    """
    if not raw_token or not raw_token.strip():
        raise ValidationError("Invitation token is required.")

    token_hash = hash_token(raw_token.strip())
    invitation = InvestigatorInvitation.objects.filter(token_hash=token_hash).first()

    if not invitation:
        raise ValidationError("Invalid or nonexistent invitation token.")

    if invitation.status == InvitationStatus.REVOKED:
        raise ValidationError("This invitation has been revoked by an administrator.")

    if invitation.status == InvitationStatus.ACCEPTED:
        raise ValidationError("This invitation has already been accepted and consumed.")

    if invitation.expires_at <= timezone.now() or invitation.status == InvitationStatus.EXPIRED:
        invitation.status = InvitationStatus.EXPIRED
        invitation.save(update_fields=['status'])
        raise ValidationError("This invitation link has expired. Please contact an administrator.")

    return invitation


def accept_investigator_invitation(raw_token, password, password_confirm, username=None):
    """
    Validates token, sets account password, activates the account with 'investigator' role,
    and consumes the invitation single-use token atomically.
    """
    from .tokens import get_tokens_for_user

    if password != password_confirm:
        raise ValidationError({"password_confirm": "Passwords do not match."})

    if len(password) < 8:
        raise ValidationError({"password": "Password must be at least 8 characters long."})

    if not any(c.isdigit() for c in password):
        raise ValidationError({"password": "Password must contain at least one digit."})

    if not any(c.isalpha() for c in password):
        raise ValidationError({"password": "Password must contain at least one letter."})

    token_hash = hash_token(raw_token.strip())

    with transaction.atomic():
        try:
            invitation = InvestigatorInvitation.objects.select_for_update().get(token_hash=token_hash)
        except InvestigatorInvitation.DoesNotExist:
            raise ValidationError("Invalid invitation token.")

        if invitation.status != InvitationStatus.PENDING:
            raise ValidationError(f"Invitation is no longer valid (status: {invitation.status}).")

        if invitation.expires_at <= timezone.now():
            invitation.status = InvitationStatus.EXPIRED
            invitation.save(update_fields=['status'])
            raise ValidationError("This invitation has expired.")

        # Determine target username
        target_username = username.strip() if username else invitation.username
        if not target_username:
            target_username = invitation.email.split('@')[0]

        # Check if user already exists
        if User.objects.filter(username__iexact=target_username).exists():
            raise ValidationError(f"User '{target_username}' already exists.")

        # Split full_name into first_name and last_name
        parts = invitation.full_name.strip().split(' ', 1)
        first_name = parts[0] if parts else ''
        last_name = parts[1] if len(parts) > 1 else ''

        # Create user
        user = User.objects.create_user(
            username=target_username,
            email=invitation.email,
            password=password,
            first_name=first_name,
            last_name=last_name,
            is_active=True,
        )

        # Enforce investigator role
        assign_user_role(
            user=user,
            role=UserRole.INVESTIGATOR,
            actor=invitation.invited_by,
            reason="Investigator invitation accepted",
        )
        user.refresh_from_db()
        if hasattr(user, '_profile_cache'):
            delattr(user, '_profile_cache')

        # Mark invitation consumed
        invitation.status = InvitationStatus.ACCEPTED
        invitation.accepted_at = timezone.now()
        invitation.accepted_user = user
        invitation.save()

        AuditLog.objects.create(
            actor=user.username,
            action=f"Accepted invitation and activated Security Analyst account",
            object_id=f"User-{user.id}",
            outcome='success',
        )

        tokens = get_tokens_for_user(user)

    return user, tokens


# =====================================================================
# PASSWORD RESET WORKFLOW
# =====================================================================

def request_password_reset(email: str):
    """
    Generates a secure, expiring password reset token for an active user.
    Always returns a generic success response to prevent user enumeration.
    """
    email_clean = email.strip().lower()
    user = User.objects.filter(email__iexact=email_clean, is_active=True).first()

    if user:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_token(raw_token)
        expires_at = timezone.now() + timedelta(hours=1)

        PasswordResetToken.objects.create(
            user=user,
            token_hash=token_hash,
            expires_at=expires_at,
        )

        reset_url = f"http://localhost:5173/reset-password?token={raw_token}"
        subject = "CyberKavach AI — Password Reset Request"
        message = (
            f"Hello {user.username},\n\n"
            f"A password reset request was submitted for your CyberKavach AI account.\n\n"
            f"To set a new password, click the link below:\n"
            f"{reset_url}\n\n"
            f"This link is valid for 1 hour. If you did not request a password reset, "
            f"please secure your account immediately.\n\n"
            f"— CyberKavach AI Security Team"
        )

        try:
            send_mail(
                subject=subject,
                message=message,
                from_email=getattr(settings, 'DEFAULT_FROM_EMAIL', 'no-reply@cyberkavach.ai'),
                recipient_list=[user.email],
                fail_silently=False,
            )
        except Exception:
            pass  # Fail gracefully without leaking status

        AuditLog.objects.create(
            actor=user.username,
            action="Password reset token issued",
            object_id=f"User-{user.id}",
            outcome='success',
        )

    return {"detail": "If an active account with that email exists, password reset instructions have been sent."}


def confirm_password_reset(raw_token: str, new_password: str, new_password_confirm: str):
    """
    Validates reset token, updates password, increments token_version to invalidate all active sessions.
    """
    if new_password != new_password_confirm:
        raise ValidationError({"password_confirm": "Passwords do not match."})

    if len(new_password) < 8:
        raise ValidationError({"password": "Password must be at least 8 characters long."})

    if not any(c.isdigit() for c in new_password):
        raise ValidationError({"password": "Password must contain at least one digit."})

    if not any(c.isalpha() for c in new_password):
        raise ValidationError({"password": "Password must contain at least one letter."})

    token_hash = hash_token(raw_token.strip())

    with transaction.atomic():
        try:
            reset_record = PasswordResetToken.objects.select_for_update().get(token_hash=token_hash)
        except PasswordResetToken.DoesNotExist:
            raise ValidationError("Invalid or expired password reset token.")

        if reset_record.used_at is not None:
            raise ValidationError("This password reset link has already been used.")

        if reset_record.expires_at <= timezone.now():
            raise ValidationError("This password reset link has expired.")

        user = reset_record.user
        user.set_password(new_password)
        user.save()

        # Invalidate all existing sessions
        profile, _ = UserProfile.objects.get_or_create(user=user)
        profile.token_version += 1
        profile.save(update_fields=['token_version'])

        reset_record.used_at = timezone.now()
        reset_record.save(update_fields=['used_at'])

        AuditLog.objects.create(
            actor=user.username,
            action="Password successfully reset and active sessions revoked",
            object_id=f"User-{user.id}",
            outcome='success',
        )

    return {"detail": "Your password has been successfully reset. Please log in with your new credentials."}
