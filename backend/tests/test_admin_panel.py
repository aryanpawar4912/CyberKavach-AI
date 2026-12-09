from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework import status
from rest_framework.test import APIClient
from accounts.models import UserProfile, UserRole, PlatformSetting
from audit.models import AuditLog

User = get_user_model()


class AdminPanelApiTests(TestCase):
    def setUp(self):
        # 1. Administrator
        self.admin_user = User.objects.create_user(
            username='admin_governor',
            email='admin@cyberkavach.ai',
            password='AdminPassword123!',
            is_staff=True,
        )
        self.admin_user.profile.role = UserRole.ADMINISTRATOR
        self.admin_user.profile.role_assigned_by = self.admin_user
        self.admin_user.profile.save()
        self.admin_user.refresh_from_db()
        self.admin_client = APIClient()
        self.admin_client.force_authenticate(user=self.admin_user)

        # 2. Investigator
        self.investigator_user = User.objects.create_user(
            username='investigator_sec',
            email='analyst@cyberkavach.ai',
            password='AnalystPassword123!',
        )
        self.investigator_user.profile.role = UserRole.INVESTIGATOR
        self.investigator_user.profile.role_assigned_by = self.admin_user
        self.investigator_user.profile.save()
        self.investigator_user.refresh_from_db()
        self.investigator_client = APIClient()
        self.investigator_client.force_authenticate(user=self.investigator_user)

        # 3. Standard User
        self.standard_user = User.objects.create_user(
            username='standard_client',
            email='standard@cyberkavach.ai',
            password='StandardPassword123!',
        )
        self.standard_user.profile.role = UserRole.STANDARD_USER
        self.standard_user.profile.role_assigned_by = self.admin_user
        self.standard_user.profile.save()
        self.standard_user.refresh_from_db()
        self.standard_client = APIClient()
        self.standard_client.force_authenticate(user=self.standard_user)

        self.anon_client = APIClient()

    def test_admin_overview_access(self):
        # Admin gets 200
        res = self.admin_client.get('/api/v1/admin/overview/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('users', res.data)
        self.assertIn('datasets', res.data)
        self.assertIn('models', res.data)
        self.assertIn('health', res.data)
        self.assertIn('registration_trend', res.data)

        # Investigator denied
        res_inv = self.investigator_client.get('/api/v1/admin/overview/')
        self.assertEqual(res_inv.status_code, status.HTTP_403_FORBIDDEN)

        # Standard user denied
        res_std = self.standard_client.get('/api/v1/admin/overview/')
        self.assertEqual(res_std.status_code, status.HTTP_403_FORBIDDEN)

        # Anonymous denied
        res_anon = self.anon_client.get('/api/v1/admin/overview/')
        self.assertEqual(res_anon.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_admin_datasets_access(self):
        # Admin gets 200
        res = self.admin_client.get('/api/v1/admin/datasets/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)

        # Non-admins denied
        self.assertEqual(
            self.investigator_client.get('/api/v1/admin/datasets/').status_code,
            status.HTTP_403_FORBIDDEN
        )
        self.assertEqual(
            self.standard_client.get('/api/v1/admin/datasets/').status_code,
            status.HTTP_403_FORBIDDEN
        )

    def test_admin_system_health_access(self):
        # Admin gets 200
        res = self.admin_client.get('/api/v1/admin/system-health/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('status', res.data)
        self.assertIn('database', res.data)
        self.assertIn('models', res.data)
        self.assertIn('storage', res.data)
        self.assertIn('email', res.data)
        # Ensure no sensitive credentials leaked
        self.assertNotIn('password', str(res.data).lower())
        self.assertNotIn('secret', str(res.data).lower())

        # Non-admins denied
        self.assertEqual(
            self.investigator_client.get('/api/v1/admin/system-health/').status_code,
            status.HTTP_403_FORBIDDEN
        )

    def test_admin_settings_lifecycle(self):
        # 1. Admin GET settings
        res = self.admin_client.get('/api/v1/admin/settings/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        keys = [s['key'] for s in res.data]
        self.assertIn('session_timeout_minutes', keys)
        self.assertIn('max_upload_size_mb', keys)
        self.assertIn('allow_public_registration', keys)

        # 2. Admin PATCH setting (valid)
        patch_res = self.admin_client.patch('/api/v1/admin/settings/', {
            'key': 'session_timeout_minutes',
            'value': '120'
        })
        self.assertEqual(patch_res.status_code, status.HTTP_200_OK)
        setting = PlatformSetting.objects.get(key='session_timeout_minutes')
        self.assertEqual(setting.value, '120')

        # Verify audit log was created
        audit_entry = AuditLog.objects.filter(object_id='Setting-session_timeout_minutes').first()
        self.assertIsNotNone(audit_entry)
        self.assertEqual(audit_entry.actor, self.admin_user.username)

        # 3. Admin PATCH invalid key
        bad_key_res = self.admin_client.patch('/api/v1/admin/settings/', {
            'key': 'unauthorized_arbitrary_key',
            'value': 'bad'
        })
        self.assertEqual(bad_key_res.status_code, status.HTTP_400_BAD_REQUEST)

        # 4. Admin PATCH invalid value (non-digit for timeout)
        bad_val_res = self.admin_client.patch('/api/v1/admin/settings/', {
            'key': 'session_timeout_minutes',
            'value': 'not_a_number'
        })
        self.assertEqual(bad_val_res.status_code, status.HTTP_400_BAD_REQUEST)

        # 5. Non-admins denied
        self.assertEqual(
            self.investigator_client.patch('/api/v1/admin/settings/', {
                'key': 'session_timeout_minutes',
                'value': '60'
            }).status_code,
            status.HTTP_403_FORBIDDEN
        )
        self.assertEqual(
            self.standard_client.patch('/api/v1/admin/settings/', {
                'key': 'session_timeout_minutes',
                'value': '60'
            }).status_code,
            status.HTTP_403_FORBIDDEN
        )
