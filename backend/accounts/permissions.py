from rest_framework.permissions import BasePermission, SAFE_METHODS
from .models import UserRole


class IsApplicationAdministrator(BasePermission):
    """
    Allows access only to authenticated, active users with the 'administrator' role in UserProfile.
    Django superuser or is_staff status alone does NOT bypass this check.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated and request.user.is_active):
            return False
        profile = getattr(request.user, 'profile', None)
        if not profile:
            return False
        return profile.role == UserRole.ADMINISTRATOR


class IsInvestigator(BasePermission):
    """
    Allows access to Security Analysts / Investigators and Application Administrators.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated and request.user.is_active):
            return False
        profile = getattr(request.user, 'profile', None)
        if not profile:
            return False
        return profile.role in (UserRole.INVESTIGATOR, UserRole.ADMINISTRATOR)


class IsInvestigatorOnly(BasePermission):
    """
    Allows access strictly to Security Analysts / Investigators.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated and request.user.is_active):
            return False
        profile = getattr(request.user, 'profile', None)
        if not profile:
            return False
        return profile.role == UserRole.INVESTIGATOR


class IsInvestigatorOrReadOnlyAdministrator(BasePermission):
    """
    Allows full access to Investigators, but read-only (SAFE_METHODS) access to Administrators.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated and request.user.is_active):
            return False
        profile = getattr(request.user, 'profile', None)
        if not profile:
            return False
        if profile.role == UserRole.INVESTIGATOR:
            return True
        if profile.role == UserRole.ADMINISTRATOR:
            return request.method in SAFE_METHODS
        return False


class IsStandardUser(BasePermission):
    """
    Allows access only to active Standard Users.
    """
    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated and request.user.is_active):
            return False
        profile = getattr(request.user, 'profile', None)
        if not profile:
            return False
        return profile.role == UserRole.STANDARD_USER


class IsOwner(BasePermission):
    """
    Object-level permission ensuring an object is owned by request.user.
    Checks 'uploaded_by' or 'user' attributes explicitly.
    """
    def has_object_permission(self, request, view, obj):
        if not (request.user and request.user.is_authenticated):
            return False
        owner = getattr(obj, 'uploaded_by', None)
        if owner is not None:
            return owner == request.user
        owner = getattr(obj, 'user', None)
        if owner is not None:
            return owner == request.user
        return False


class IsOwnerOrReadOnly(BasePermission):
    """
    Allows SAFE_METHODS to all authenticated users, but write operations only to the owner.
    """
    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        if not (request.user and request.user.is_authenticated):
            return False
        owner = getattr(obj, 'uploaded_by', None) or getattr(obj, 'user', None)
        return owner == request.user
