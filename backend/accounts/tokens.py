from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.views import TokenRefreshView
from rest_framework_simplejwt.exceptions import InvalidToken
from django.contrib.auth import get_user_model
from .models import UserProfile, UserRole
from .services import hash_token

User = get_user_model()


def get_tokens_for_user(user):
    """
    Issues a RefreshToken (and associated AccessToken) with embedded
    token_version and role claims from UserProfile.
    """
    profile, _ = UserProfile.objects.get_or_create(
        user=user,
        defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
    )

    refresh = RefreshToken.for_user(user)
    refresh['token_version'] = profile.token_version
    refresh['role'] = profile.role

    # Access token inherits claims from refresh
    access = refresh.access_token
    access['token_version'] = profile.token_version
    access['role'] = profile.role

    return {
        'refresh': str(refresh),
        'access': str(access),
    }


class CyberKavachTokenRefreshSerializer(TokenRefreshSerializer):
    """
    Validates that the refresh token's token_version matches the user's current
    database token_version before issuing a new access token.
    """
    def validate(self, attrs):
        data = super().validate(attrs)

        # Inspect the refresh token
        refresh_token = RefreshToken(attrs['refresh'])
        user_id = refresh_token.get('user_id')
        token_ver = refresh_token.get('token_version')

        if not user_id:
            raise InvalidToken('Token has no user identification.')

        try:
            user = User.objects.get(pk=user_id)
        except User.DoesNotExist:
            raise InvalidToken('User no longer exists.')

        if not user.is_active:
            raise InvalidToken('User account is inactive or disabled.')

        try:
            profile = user.profile
        except (UserProfile.DoesNotExist, AttributeError):
            raise InvalidToken('User profile not found.')

        if token_ver is None or token_ver != profile.token_version:
            raise InvalidToken('Session has been revoked or credentials changed. Please log in again.')

        # Embed updated token_version into the newly minted access token
        access_token = refresh_token.access_token
        access_token['token_version'] = profile.token_version
        access_token['role'] = profile.role
        data['access'] = str(access_token)

        return data


class CyberKavachTokenRefreshView(TokenRefreshView):
    serializer_class = CyberKavachTokenRefreshSerializer
