import io
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient
from rest_framework import status

from accounts.models import UserProfile, UserRole
from accounts.services import assign_user_role, deactivate_user, revoke_user_sessions
from accounts.tokens import get_tokens_for_user
from datasets.models import Dataset
from detection.models import DetectionRecord
from alerts.models import SecurityAlert, AlertAuditHistory
from incidents.models import Incident
from audit.models import AuditLog

User = get_user_model()


class RBACSecurityTestSuite(TestCase):
    def setUp(self):
        self.client = APIClient()

        # Create Standard User A
        self.user_a = User.objects.create_user(
            username='user_a',
            email='user_a@cyberkavach.ai',
            password='Password123!'
        )
        self.user_a.profile.role = UserRole.STANDARD_USER
        self.user_a.profile.save()

        # Create Standard User B
        self.user_b = User.objects.create_user(
            username='user_b',
            email='user_b@cyberkavach.ai',
            password='Password123!'
        )
        self.user_b.profile.role = UserRole.STANDARD_USER
        self.user_b.profile.save()

        # Create Investigator
        self.investigator = User.objects.create_user(
            username='investigator_dan',
            email='dan@cyberkavach.ai',
            password='Password123!'
        )
        self.investigator.profile.role = UserRole.INVESTIGATOR
        self.investigator.profile.save()

        # Create Administrator
        self.admin_user = User.objects.create_user(
            username='admin_boss',
            email='boss@cyberkavach.ai',
            password='Password123!'
        )
        self.admin_user.profile.role = UserRole.ADMINISTRATOR
        self.admin_user.profile.save()

        # Create Superuser without Administrator role (to verify separation)
        self.superuser_only = User.objects.create_user(
            username='super_raw',
            email='super@cyberkavach.ai',
            password='Password123!',
            is_superuser=True
        )
        self.superuser_only.profile.role = UserRole.STANDARD_USER
        self.superuser_only.profile.save()

        # Datasets
        self.dataset_a = Dataset.objects.create(
            name='dataset_a.csv',
            uploaded_by=self.user_a,
            status='ready'
        )
        self.dataset_b = Dataset.objects.create(
            name='dataset_b.csv',
            uploaded_by=self.user_b,
            status='ready'
        )
        self.legacy_dataset = Dataset.objects.create(
            name='legacy_dataset.csv',
            uploaded_by=None,
            status='ready'
        )

        # Detection records
        self.det_a = DetectionRecord.objects.create(
            dataset=self.dataset_a,
            prediction='PortScan',
            confidence=0.92,
            source_ip='192.168.1.50',
            destination_ip='10.0.0.1'
        )
        self.det_b = DetectionRecord.objects.create(
            dataset=self.dataset_b,
            prediction='DDoS',
            confidence=0.98,
            source_ip='192.168.1.99',
            destination_ip='10.0.0.1'
        )

        # Security alert
        self.alert = SecurityAlert.objects.create(
            detection_record=self.det_a,
            severity='high',
            prediction='PortScan',
            status='new',
            source_ip='192.168.1.50'
        )

        # Incident
        self.incident = Incident.objects.create(
            title='Test Incident',
            severity='high',
            status='open'
        )

    # 1-3. Registration Tests
    def test_01_public_registration_creates_standard_user(self):
        res = self.client.post('/api/v1/auth/register/', {
            'username': 'newbie_reg',
            'email': 'newbie@cyberkavach.ai',
            'password': 'Password123!',
            'password_confirm': 'Password123!',
        })
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        user = User.objects.get(username='newbie_reg')
        self.assertEqual(user.profile.role, UserRole.STANDARD_USER)

    def test_02_registration_cannot_create_investigator(self):
        res = self.client.post('/api/v1/auth/register/', {
            'username': 'fake_analyst',
            'email': 'fake@cyberkavach.ai',
            'role': 'investigator',
            'first_name': 'SOC Analyst',
            'password': 'Password123!',
            'password_confirm': 'Password123!',
        })
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        user = User.objects.get(username='fake_analyst')
        self.assertEqual(user.profile.role, UserRole.STANDARD_USER)

    def test_03_registration_cannot_create_administrator(self):
        res = self.client.post('/api/v1/auth/register/', {
            'username': 'fake_admin',
            'email': 'fakeadmin@cyberkavach.ai',
            'role': 'administrator',
            'password': 'Password123!',
            'password_confirm': 'Password123!',
        })
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        user = User.objects.get(username='fake_admin')
        self.assertEqual(user.profile.role, UserRole.STANDARD_USER)

    # 4-7. User Profile & Inactive Accounts
    def test_04_user_serializer_exposes_actual_role(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['role'], 'investigator')
        self.assertEqual(res.data['role_display'], 'Security Analyst / Investigator')

    def test_05_user_cannot_edit_own_role(self):
        self.client.force_authenticate(user=self.user_a)
        # Attempting to PUT or PATCH to /auth/me/ should not alter role
        res = self.client.patch('/api/v1/auth/me/', {'role': 'administrator'})
        # MeView does not define PATCH/PUT
        self.assertIn(res.status_code, [status.HTTP_405_METHOD_NOT_ALLOWED, status.HTTP_200_OK])
        self.user_a.refresh_from_db()
        self.assertEqual(self.user_a.profile.role, UserRole.STANDARD_USER)

    def test_06_inactive_accounts_cannot_authenticate(self):
        self.user_a.is_active = False
        self.user_a.save()
        res = self.client.post('/api/v1/auth/login/', {
            'username': 'user_a',
            'password': 'Password123!'
        })
        self.assertIn(res.status_code, [status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN])

    def test_07_missing_profile_fails_closed(self):
        # Delete profile to simulate corrupted user
        UserProfile.objects.filter(user=self.user_a).delete()
        self.client.force_authenticate(user=self.user_a)
        # Alerts requires IsInvestigator which checks hasattr(user, 'profile')
        res = self.client.get('/api/v1/alerts/')
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    # 8-15. Permission & Separation Tests
    def test_08_standard_user_cannot_access_alert_triage(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(f'/api/v1/alerts/{self.alert.id}/triage/', {'status': 'investigating'})
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_09_standard_user_cannot_access_administrator_endpoints(self):
        self.client.force_authenticate(user=self.user_a)
        res_audit = self.client.get('/api/v1/audit/logs/')
        self.assertEqual(res_audit.status_code, status.HTTP_403_FORBIDDEN)
        res_train = self.client.post('/api/v1/models/train/', {'model_name': 'random_forest'})
        self.assertEqual(res_train.status_code, status.HTTP_403_FORBIDDEN)

    def test_10_investigator_can_access_authorized_alert_investigation(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/alerts/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        res_triage = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/triage/',
            {'status': 'investigating', 'comment': 'Investigating portscan.'}
        )
        self.assertEqual(res_triage.status_code, status.HTTP_200_OK)

    def test_11_investigator_cannot_manage_model_retraining(self):
        self.client.force_authenticate(user=self.investigator)
        res_train = self.client.post('/api/v1/models/train/', {'model_name': 'random_forest'})
        self.assertEqual(res_train.status_code, status.HTTP_403_FORBIDDEN)
        res_audit = self.client.get('/api/v1/audit/logs/')
        self.assertEqual(res_audit.status_code, status.HTTP_403_FORBIDDEN)

    def test_12_administrator_can_access_authorized_endpoints(self):
        self.client.force_authenticate(user=self.admin_user)
        res_audit = self.client.get('/api/v1/audit/logs/')
        self.assertEqual(res_audit.status_code, status.HTTP_200_OK)

    def test_13_administrator_cannot_modify_immutable_audit_history(self):
        self.client.force_authenticate(user=self.admin_user)
        audit_entry = AuditLog.objects.create(actor='system', action='Boot test')
        res = self.client.delete(f'/api/v1/audit/logs/{audit_entry.id}/')
        self.assertIn(res.status_code, [status.HTTP_405_METHOD_NOT_ALLOWED, status.HTTP_404_NOT_FOUND])

    def test_14_superuser_alone_does_not_bypass_application_permissions(self):
        # superuser_only has is_superuser=True but role=standard_user
        self.client.force_authenticate(user=self.superuser_only)
        res = self.client.get('/api/v1/alerts/')
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_15_unknown_roles_are_denied(self):
        self.user_a.profile.role = 'unknown_alien_role'
        self.user_a.profile.save()
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get('/api/v1/alerts/')
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    # 16-22. Dataset & Detection Ownership Tests
    def test_16_standard_user_can_access_own_dataset(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f'/api/v1/datasets/{self.dataset_a.id}/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)

    def test_17_standard_user_cannot_access_another_users_dataset(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f'/api/v1/datasets/{self.dataset_b.id}/')
        self.assertEqual(res.status_code, status.HTTP_404_NOT_FOUND)

    def test_18_standard_user_cannot_delete_another_users_dataset(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.delete(f'/api/v1/datasets/{self.dataset_b.id}/')
        self.assertIn(res.status_code, [status.HTTP_404_NOT_FOUND, status.HTTP_403_FORBIDDEN])
        self.assertTrue(Dataset.objects.filter(id=self.dataset_b.id).exists())

    def test_19_detection_history_respects_dataset_ownership(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get('/api/v1/detection/history/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        # Results should only contain detections for dataset_a
        results = res.data.get('results', res.data)
        returned_ids = [d['id'] for d in results]
        self.assertIn(self.det_a.id, returned_ids)
        self.assertNotIn(self.det_b.id, returned_ids)

    def test_20_dataset_export_respects_ownership(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get('/api/v1/reports/export/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        csv_content = res.content.decode()
        self.assertIn('192.168.1.50', csv_content)
        self.assertNotIn('192.168.1.99', csv_content)

    def test_21_historical_datasets_with_null_uploader_hidden_from_standard_user(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get('/api/v1/datasets/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        results = res.data.get('results', res.data)
        ids = [d['id'] for d in results]
        self.assertIn(self.dataset_a.id, ids)
        self.assertNotIn(self.legacy_dataset.id, ids)

    def test_22_investigators_can_view_all_organizational_datasets(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/datasets/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        results = res.data.get('results', res.data)
        ids = [d['id'] for d in results]
        self.assertIn(self.dataset_a.id, ids)
        self.assertIn(self.dataset_b.id, ids)
        self.assertIn(self.legacy_dataset.id, ids)

    # 23-28. Alert & Incident Workflow Tests
    def test_23_only_active_investigators_appear_in_analyst_assignment(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/alerts/analysts/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        analyst_ids = [a['id'] for a in res.data]
        self.assertIn(self.investigator.id, analyst_ids)
        self.assertNotIn(self.user_a.id, analyst_ids)

    def test_24_standard_user_cannot_assign_alert(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/assign/',
            {'assigned_to_id': self.investigator.id}
        )
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_25_standard_user_cannot_triage_alert(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/triage/',
            {'status': 'resolved', 'closure_reason': 'Unauthorized triage attempt'}
        )
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_26_valid_alert_transitions_work(self):
        self.client.force_authenticate(user=self.investigator)
        # new -> investigating
        res1 = self.client.post(f'/api/v1/alerts/{self.alert.id}/triage/', {'status': 'investigating'})
        self.assertEqual(res1.status_code, status.HTTP_200_OK)
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.status, 'investigating')

        # investigating -> resolved
        res2 = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/triage/',
            {'status': 'resolved', 'closure_reason': 'Threat contained.'}
        )
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.status, 'resolved')

    def test_27_incident_workflow_preserved(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.put(
            f'/api/v1/incidents/{self.incident.id}/',
            {'status': 'investigating', 'note': 'Incident triage note by Dan.'},
            format='json'
        )
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, 'investigating')
        self.assertTrue(any('Incident triage note by Dan.' in n.get('text', '') for n in self.incident.notes))

    # 29-32. JWT & Session Invalidation Tests
    def test_28_old_access_tokens_rejected_after_token_version_change(self):
        tokens = get_tokens_for_user(self.user_a)
        access_token = tokens['access']

        # Access with valid token
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_before = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_before.status_code, status.HTTP_200_OK)

        # Invalidate sessions via role service / revoke
        revoke_user_sessions(self.user_a)

        # Access with previous access token -> MUST BE REJECTED
        res_after = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_after.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_29_old_refresh_tokens_rejected_after_token_version_change(self):
        tokens = get_tokens_for_user(self.user_a)
        refresh_token = tokens['refresh']

        # Invalidate session
        revoke_user_sessions(self.user_a)

        # Attempt to refresh access token using stale refresh token
        res_refresh = self.client.post('/api/v1/auth/token/refresh/', {'refresh': refresh_token})
        self.assertEqual(res_refresh.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_30_role_changes_take_effect_immediately(self):
        tokens = get_tokens_for_user(self.user_a)
        access_token = tokens['access']

        # Change role using service
        assign_user_role(self.user_a, UserRole.INVESTIGATOR, actor=self.admin_user, reason='Promoted to Analyst')

        # Old token is invalidated
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_stale = self.client.get('/api/v1/alerts/')
        self.assertEqual(res_stale.status_code, status.HTTP_401_UNAUTHORIZED)

        # Re-authenticating with new credentials yields immediate investigator access
        new_tokens = get_tokens_for_user(self.user_a)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {new_tokens['access']}")
        res_fresh = self.client.get('/api/v1/alerts/')
        self.assertEqual(res_fresh.status_code, status.HTTP_200_OK)

    def test_31_account_deactivation_invalidates_access_immediately(self):
        tokens = get_tokens_for_user(self.user_a)
        access_token = tokens['access']

        # Deactivate user
        deactivate_user(self.user_a, actor=self.admin_user, reason='Security quarantine')

        # Stale token fails
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_32_last_active_administrator_cannot_be_demoted(self):
        # admin_user is the sole active administrator
        with self.assertRaises(Exception):
            assign_user_role(self.admin_user, UserRole.STANDARD_USER, actor=self.admin_user, reason='Self demotion')
        self.admin_user.refresh_from_db()
        self.assertEqual(self.admin_user.profile.role, UserRole.ADMINISTRATOR)

    # 33-37. Admin User Management Endpoints
    def test_33_admin_user_list_accessible_only_by_admin(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.get('/api/v1/admin/users/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        usernames = [u['username'] for u in res.data['results']]
        self.assertIn('admin_boss', usernames)
        self.assertIn('user_a', usernames)

        # Investigator blocked
        self.client.force_authenticate(user=self.investigator)
        res_inv = self.client.get('/api/v1/admin/users/')
        self.assertEqual(res_inv.status_code, status.HTTP_403_FORBIDDEN)

        # Standard user blocked
        self.client.force_authenticate(user=self.user_a)
        res_std = self.client.get('/api/v1/admin/users/')
        self.assertEqual(res_std.status_code, status.HTTP_403_FORBIDDEN)

    def test_34_admin_user_stats_accessible_only_by_admin(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.get('/api/v1/admin/users/stats/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('total_users', res.data)
        self.assertIn('administrators', res.data)
        self.assertIn('security_analysts', res.data)
        self.assertIn('standard_users', res.data)

        # Standard user blocked
        self.client.force_authenticate(user=self.user_a)
        res_std = self.client.get('/api/v1/admin/users/stats/')
        self.assertEqual(res_std.status_code, status.HTTP_403_FORBIDDEN)

    def test_35_admin_toggle_user_status(self):
        self.client.force_authenticate(user=self.admin_user)
        # Deactivate user_a
        res = self.client.post(f'/api/v1/admin/users/{self.user_a.id}/toggle-status/', {'is_active': False})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.user_a.refresh_from_db()
        self.assertFalse(self.user_a.is_active)

        # Reactivate user_a
        res2 = self.client.post(f'/api/v1/admin/users/{self.user_a.id}/toggle-status/', {'is_active': True})
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.user_a.refresh_from_db()
        self.assertTrue(self.user_a.is_active)

    def test_36_admin_cannot_deactivate_self(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post(f'/api/v1/admin/users/{self.admin_user.id}/toggle-status/', {'is_active': False})
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('error', res.data)
        self.admin_user.refresh_from_db()
        self.assertTrue(self.admin_user.is_active)

    def test_37_cannot_deactivate_last_active_administrator(self):
        # Create second admin, then try deactivating the sole admin
        self.client.force_authenticate(user=self.admin_user)
        # If admin_user is sole admin, deactivation attempts must fail
        res = self.client.post(f'/api/v1/admin/users/{self.admin_user.id}/toggle-status/', {'is_active': False})
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)

    # 38-42. Investigator Invitation Flow
    def test_38_admin_creates_investigator_invitation(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post('/api/v1/admin/invitations/create/', {
            'email': 'new_analyst@cyberkavach.ai',
            'expires_in_days': 7
        })
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.assertIn('token', res.data)
        self.assertIn('invitation_link', res.data)
        self.assertEqual(res.data['email'], 'new_analyst@cyberkavach.ai')
        self.assertEqual(res.data['role'], 'security_analyst')

    def test_39_non_admin_cannot_create_invitation(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.post('/api/v1/admin/invitations/create/', {
            'email': 'hacker@cyberkavach.ai'
        })
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

        self.client.force_authenticate(user=self.user_a)
        res_std = self.client.post('/api/v1/admin/invitations/create/', {
            'email': 'hacker2@cyberkavach.ai'
        })
        self.assertEqual(res_std.status_code, status.HTTP_403_FORBIDDEN)

    def test_40_verify_and_accept_investigator_invitation(self):
        self.client.force_authenticate(user=self.admin_user)
        res_create = self.client.post('/api/v1/admin/invitations/create/', {
            'email': 'specialist_eve@cyberkavach.ai',
            'expires_in_days': 3
        })
        token = res_create.data['token']

        # Public verification
        self.client.force_authenticate(user=None)
        res_verify = self.client.get(f'/api/v1/auth/invitations/verify/?token={token}')
        self.assertEqual(res_verify.status_code, status.HTTP_200_OK)
        self.assertTrue(res_verify.data['valid'])
        self.assertEqual(res_verify.data['email'], 'specialist_eve@cyberkavach.ai')

        # Public accept
        res_accept = self.client.post('/api/v1/auth/invitations/accept/', {
            'token': token,
            'username': 'eve_specialist',
            'password': 'ComplexPassword123!',
            'password_confirm': 'ComplexPassword123!'
        })
        self.assertEqual(res_accept.status_code, status.HTTP_201_CREATED)
        self.assertEqual(res_accept.data['user']['role'], UserRole.INVESTIGATOR)

        # Created user has investigator permissions
        eve = User.objects.get(username='eve_specialist')
        self.assertEqual(eve.profile.role, UserRole.INVESTIGATOR)

        # Token cannot be re-used
        res_reuse = self.client.post('/api/v1/auth/invitations/accept/', {
            'token': token,
            'username': 'eve_imposter',
            'password': 'ComplexPassword123!',
            'password_confirm': 'ComplexPassword123!'
        })
        self.assertEqual(res_reuse.status_code, status.HTTP_400_BAD_REQUEST)

    def test_41_admin_can_revoke_invitation(self):
        self.client.force_authenticate(user=self.admin_user)
        res_create = self.client.post('/api/v1/admin/invitations/create/', {
            'email': 'to_revoke@cyberkavach.ai'
        })
        inv_id = res_create.data['id']
        token = res_create.data['token']

        # Revoke invitation
        res_rev = self.client.post(f'/api/v1/admin/invitations/{inv_id}/revoke/')
        self.assertEqual(res_rev.status_code, status.HTTP_200_OK)
        self.assertEqual(res_rev.data['status'], 'revoked')

        # Verify fails for revoked token
        self.client.force_authenticate(user=None)
        res_verify = self.client.get(f'/api/v1/auth/invitations/verify/?token={token}')
        self.assertEqual(res_verify.status_code, status.HTTP_400_BAD_REQUEST)

    # 43-47. Password Reset & Session Invalidation
    def test_42_password_reset_request_generic_response(self):
        self.client.force_authenticate(user=None)
        # Existent user
        res_ex = self.client.post('/api/v1/auth/password-reset/', {'email': 'user_a@cyberkavach.ai'})
        self.assertEqual(res_ex.status_code, status.HTTP_200_OK)
        self.assertIn('detail', res_ex.data)

        # Non-existent user (must return identical generic 200 OK without user enumeration)
        res_non = self.client.post('/api/v1/auth/password-reset/', {'email': 'nobody@cyberkavach.ai'})
        self.assertEqual(res_non.status_code, status.HTTP_200_OK)
        self.assertEqual(res_ex.data['detail'], res_non.data['detail'])

    def test_43_password_reset_confirm_and_session_invalidation(self):
        from accounts.models import PasswordResetToken
        from accounts.tokens import hash_token
        import secrets

        # Create reset token directly for user_a
        from django.utils import timezone
        from datetime import timedelta
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_token(raw_token)
        PasswordResetToken.objects.create(
            user=self.user_a,
            token_hash=token_hash,
            expires_at=timezone.now() + timedelta(hours=1)
        )

        # User A has active token
        tokens = get_tokens_for_user(self.user_a)
        access_token = tokens['access']

        # Confirm password reset
        self.client.force_authenticate(user=None)
        res_confirm = self.client.post('/api/v1/auth/password-reset/confirm/', {
            'token': raw_token,
            'password': 'BrandNewPassword999!',
            'password_confirm': 'BrandNewPassword999!'
        })
        self.assertEqual(res_confirm.status_code, status.HTTP_200_OK)

        # Old access token must now be invalid due to token_version bump
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access_token}')
        res_stale = self.client.get('/api/v1/auth/me/')
        self.assertEqual(res_stale.status_code, status.HTTP_401_UNAUTHORIZED)

        # Login with new password works
        self.client.credentials()
        res_login = self.client.post('/api/v1/auth/login/', {
            'username': 'user_a',
            'password': 'BrandNewPassword999!'
        })
        self.assertEqual(res_login.status_code, status.HTTP_200_OK)

        # Used reset token cannot be reused
        res_reconfirm = self.client.post('/api/v1/auth/password-reset/confirm/', {
            'token': raw_token,
            'password': 'AnotherPassword123!',
            'password_confirm': 'AnotherPassword123!'
        })
        self.assertEqual(res_reconfirm.status_code, status.HTTP_400_BAD_REQUEST)

    # 44-50. Administrator & Investigator Strict Separation Tests
    def test_44_administrator_can_view_alerts_read_only(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.get('/api/v1/alerts/')
        self.assertEqual(res.status_code, status.HTTP_200_OK)

    def test_45_administrator_cannot_perform_investigator_triage(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/triage/',
            {'status': 'investigating', 'comment': 'Admin unauthorized triage attempt'}
        )
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_46_administrator_cannot_assign_alert(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post(
            f'/api/v1/alerts/{self.alert.id}/assign/',
            {'assigned_to_id': self.investigator.id}
        )
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_47_administrator_cannot_create_incident(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post(
            '/api/v1/incidents/',
            {'title': 'Admin Created Incident', 'severity': 'high', 'status': 'open'}
        )
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_48_administrator_cannot_start_live_capture(self):
        self.client.force_authenticate(user=self.admin_user)
        res = self.client.post('/api/v1/network/monitor/start/', {'interface': 'eth0'})
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_49_investigator_cannot_access_audit_logs(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/audit/logs/')
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_50_investigator_cannot_access_admin_user_management(self):
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get('/api/v1/admin/users/')
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)
