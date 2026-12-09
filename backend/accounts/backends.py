from django.contrib.auth.backends import ModelBackend
from django.contrib.auth import get_user_model

UserModel = get_user_model()


class EmailOrUsernameModelBackend(ModelBackend):
    """
    Authenticates against settings.AUTH_USER_MODEL using either canonical username,
    case-insensitive username, or registered email address (case-insensitive).

    Security invariants:
    - Case-insensitive email resolution.
    - Case-insensitive username resolution.
    - Ambiguous email matches (>1 user sharing case-insensitive email) are rejected.
    - Ambiguous case-insensitive username matches (>1 user matching username__iexact) are rejected.
    - Inactive accounts are denied via user_can_authenticate.
    - Incorrect passwords return None.
    """
    def authenticate(self, request, username=None, password=None, **kwargs):
        if username is None:
            username = kwargs.get(UserModel.USERNAME_FIELD)
        if username is None or password is None:
            return None

        username_clean = str(username).strip()
        if not username_clean:
            return None

        user = None

        if '@' in username_clean:
            # 1. Primary email match (case-insensitive)
            email_matches = UserModel.objects.filter(email__iexact=username_clean)
            email_count = email_matches.count()
            if email_count > 1:
                # Ambiguous email: multiple accounts share this email; reject authentication
                return None
            elif email_count == 1:
                user = email_matches.first()
            else:
                # Fallback: check if username itself contains '@'
                user_matches = UserModel.objects.filter(username__iexact=username_clean)
                user_count = user_matches.count()
                if user_count > 1:
                    return None
                elif user_count == 1:
                    user = user_matches.first()
        else:
            # 2. Primary username match (case-insensitive)
            user_matches = UserModel.objects.filter(username__iexact=username_clean)
            user_count = user_matches.count()
            if user_count > 1:
                # Ambiguous case-insensitive username: collision between distinct accounts; reject
                return None
            elif user_count == 1:
                user = user_matches.first()
            else:
                # Fallback: check email in case an email without '@' exists
                email_matches = UserModel.objects.filter(email__iexact=username_clean)
                email_count = email_matches.count()
                if email_count > 1:
                    return None
                elif email_count == 1:
                    user = email_matches.first()

        if user and user.check_password(password) and self.user_can_authenticate(user):
            return user

        return None

