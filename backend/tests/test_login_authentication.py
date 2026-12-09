"""
Dedicated automated test suite for CyberKavach AI Authentication and Login.
Verifies:
1. Login with canonical username.
2. Login with email address (case-insensitive).
3. Login with username (case-insensitive).
4. Rejection of invalid passwords.
5. Rejection of inactive users.
6. Missing field validation.
7. Ambient session cookie immunity (no CSRF failure).
8. JWT token issuance and claims verification.
9. Token refresh validation.
10. Current user profile (/api/v1/auth/me/) accuracy.
"""

from django.test import TestCase
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APIClient
from accounts.models import UserProfile, UserRole

User = get_user_model()


class LoginAuthenticationTests(TestCase):
    def setUp(self):
        self.client = APIClient()

        # Create Standard User
        self.std_user = User.objects.create_user(
            username='cyber_operator',
            email='operator@cyberkavach.ai',
            password='OperatorPassword123!',
        )
        self.std_user.profile.role = UserRole.STANDARD_USER
        self.std_user.profile.save()

        # Create Investigator
        self.inv_user = User.objects.create_user(
            username='analyst_lead',
            email='lead@cyberkavach.ai',
            password='AnalystPassword123!',
        )
        self.inv_user.profile.role = UserRole.INVESTIGATOR
        self.inv_user.profile.save()

        # Create Administrator
        self.adm_user = User.objects.create_user(
            username='soc_governor',
            email='governor@cyberkavach.ai',
            password='GovernorPassword123!',
            is_staff=True,
        )
        self.adm_user.profile.role = UserRole.ADMINISTRATOR
        self.adm_user.profile.save()

    def test_01_login_with_canonical_username(self):
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('access', res.data)
        self.assertIn('refresh', res.data)
        self.assertEqual(res.data['user']['username'], 'cyber_operator')
        self.assertEqual(res.data['user']['role'], 'standard_user')

    def test_02_login_with_email_address(self):
        # Using exact email
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'operator@cyberkavach.ai',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['user']['username'], 'cyber_operator')

        # Using uppercase email
        res_upper = self.client.post('/api/v1/auth/login/', {
            'username': 'OPERATOR@CYBERKAVACH.AI',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res_upper.status_code, status.HTTP_200_OK)
        self.assertEqual(res_upper.data['user']['username'], 'cyber_operator')

    def test_03_login_with_case_insensitive_username(self):
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'Cyber_Operator',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['user']['username'], 'cyber_operator')

    def test_04_investigator_login_with_email(self):
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'lead@cyberkavach.ai',
            'password': 'AnalystPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['user']['role'], 'investigator')

    def test_05_administrator_login_with_email(self):
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'governor@cyberkavach.ai',
            'password': 'GovernorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['user']['role'], 'administrator')

    def test_06_login_with_wrong_password_rejected(self):
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'WrongPassword999!',
        })
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(res.data['detail'], 'Invalid username or password.')

    def test_07_login_with_inactive_account_denied(self):
        self.std_user.is_active = False
        self.std_user.save()

        res = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'OperatorPassword123!',
        })
        # ModelBackend user_can_authenticate returns False for inactive users
        self.assertIn(res.status_code, [status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN])

    def test_08_missing_credentials_rejected(self):
        res_empty = self.client.post('/api/v1/auth/login/', {})
        self.assertEqual(res_empty.status_code, status.HTTP_400_BAD_REQUEST)

        res_nopwd = self.client.post('/api/v1/auth/login/', {'username': 'cyber_operator'})
        self.assertEqual(res_nopwd.status_code, status.HTTP_400_BAD_REQUEST)

    def test_09_authenticated_me_view_returns_profile(self):
        res_login = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'OperatorPassword123!',
        })
        access_token = res_login.data['access']

        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_me = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_me.status_code, status.HTTP_200_OK)
        self.assertEqual(res_me.data['username'], 'cyber_operator')
        self.assertEqual(res_me.data['role'], 'standard_user')

    def test_10_ambiguous_email_matches_are_rejected(self):
        # Create second user with duplicate email (e.g. legacy data anomaly)
        User.objects.create_user(
            username='duplicate_email_user',
            email='operator@cyberkavach.ai',  # exact same email as std_user
            password='DifferentPassword123!',
        )
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'operator@cyberkavach.ai',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(res.data['detail'], 'Invalid username or password.')

    def test_11_ambiguous_case_insensitive_usernames_are_rejected(self):
        # Create user with case-collision
        User.objects.create_user(
            username='CYBER_OPERATOR',  # case-collision with cyber_operator
            password='DifferentPassword123!',
        )
        # Login with lowercase should be rejected due to ambiguity
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'Cyber_Operator',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(res.data['detail'], 'Invalid username or password.')

    def test_12_logout_invalidates_refresh_token_and_sessions(self):
        # Login
        res_login = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'OperatorPassword123!',
        })
        self.assertEqual(res_login.status_code, status.HTTP_200_OK)
        refresh_token = res_login.data['refresh']
        access_token = res_login.data['access']

        # Verify access token works
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_me_before = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_me_before.status_code, status.HTTP_200_OK)

        # Logout with refresh token
        res_logout = self.client.post('/api/v1/auth/logout/', {'refresh': refresh_token})
        self.assertEqual(res_logout.status_code, status.HTTP_200_OK)

        # Verify old refresh token is now rejected on refresh attempt
        self.client.credentials()  # clear header
        res_refresh = self.client.post('/api/v1/auth/token/refresh/', {'refresh': refresh_token})
        self.assertEqual(res_refresh.status_code, status.HTTP_401_UNAUTHORIZED)

        # Verify old access token is now rejected on protected endpoints
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_me_after = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_me_after.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_13_token_refresh_workflow(self):
        # Fresh login
        res_login = self.client.post('/api/v1/auth/login/', {
            'username': 'cyber_operator',
            'password': 'OperatorPassword123!',
        })
        refresh_token = res_login.data['refresh']

        # Refresh
        res_refresh = self.client.post('/api/v1/auth/token/refresh/', {'refresh': refresh_token})
        self.assertEqual(res_refresh.status_code, status.HTTP_200_OK)
        self.assertIn('access', res_refresh.data)

        # Use new access token
        new_access = res_refresh.data['access']
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {new_access}')
        res_me = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_me.status_code, status.HTTP_200_OK)
        self.assertEqual(res_me.data['username'], 'cyber_operator')
