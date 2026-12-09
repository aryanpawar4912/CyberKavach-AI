from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import InvalidToken, AuthenticationFailed
from .models import UserProfile


class CyberKavachJWTAuthentication(JWTAuthentication):
    """
    Extends SimpleJWT's JWTAuthentication to enforce:
    1. Active user status.
    2. Presence of a valid UserProfile.
    3. Session invalidation via token_version matching:
       If a user's role changed, account was deactivated, or sessions were revoked,
       the token's embedded token_version will no longer match the database,
       and the request is immediately rejected.
    """
    def get_user(self, validated_token):
        user = super().get_user(validated_token)
        if not user or not user.is_active:
            raise AuthenticationFailed('User account is inactive or disabled.', code='user_inactive')

        token_ver = validated_token.get('token_version')
        if token_ver is None:
            raise InvalidToken('Token missing token_version claim. Please re-authenticate.')

        try:
            profile = user.profile
        except (UserProfile.DoesNotExist, AttributeError):
            raise AuthenticationFailed('User profile not found. Access denied.', code='profile_missing')

        if token_ver != profile.token_version:
            raise InvalidToken('Session has expired or role credentials have been updated. Please re-authenticate.')

        return user
