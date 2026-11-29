from django.urls import path
from .views import (
    LoginView,
    LogoutView,
    MeView,
    RegisterView,
    InvitationVerifyView,
    InvitationAcceptView,
    PasswordResetRequestView,
    PasswordResetConfirmView,
)
from .tokens import CyberKavachTokenRefreshView

urlpatterns = [
    path('register/', RegisterView.as_view(), name='auth-register'),
    path('login/', LoginView.as_view(), name='auth-login'),
    path('logout/', LogoutView.as_view(), name='auth-logout'),
    path('me/', MeView.as_view(), name='auth-me'),
    path('token/refresh/', CyberKavachTokenRefreshView.as_view(), name='token-refresh'),
    path('invitation/verify/', InvitationVerifyView.as_view(), name='auth-invitation-verify'),
    path('invitation/accept/', InvitationAcceptView.as_view(), name='auth-invitation-accept'),
    path('invitations/verify/', InvitationVerifyView.as_view(), name='auth-invitations-verify'),
    path('invitations/accept/', InvitationAcceptView.as_view(), name='auth-invitations-accept'),
    path('password-reset/', PasswordResetRequestView.as_view(), name='auth-password-reset'),
    path('password-reset/confirm/', PasswordResetConfirmView.as_view(), name='auth-password-reset-confirm'),
]
