from django.test import TestCase
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from rest_framework import status

from accounts.models import UserRole
from alerts.models import SecurityAlert, AlertAuditHistory
from incidents.models import Incident
from audit.models import AuditLog

User = get_user_model()


class InvestigatorWorkspaceTestSuite(TestCase):
    """
    Phase 3 Test Suite: Dedicated Security Analyst / Investigator Workspace
    Verifies investigator permissions, alert workflows, claim concurrency, incident lifecycle,
    and strict separation between Investigator, Administrator, and Standard User roles.
    """

    def setUp(self):
        self.client = APIClient()

        # 1. Primary Investigator (Sarah)
        self.investigator_1 = User.objects.create_user(
            username='analyst_sarah',
            email='sarah@cyberkavach.ai',
            password='Password123!'
        )
        self.investigator_1.profile.role = UserRole.INVESTIGATOR
        self.investigator_1.profile.save()

        # 2. Secondary Investigator (Dan)
        self.investigator_2 = User.objects.create_user(
            username='analyst_dan',
            email='dan@cyberkavach.ai',
            password='Password123!'
        )
        self.investigator_2.profile.role = UserRole.INVESTIGATOR
        self.investigator_2.profile.save()

        # 3. Standard User (Test)
        self.standard_user = User.objects.create_user(
            username='standard_operator',
            email='operator@cyberkavach.ai',
            password='Password123!'
        )
        self.standard_user.profile.role = UserRole.STANDARD_USER
        self.standard_user.profile.save()

        # 4. Administrator (Admin)
        self.admin_user = User.objects.create_user(
            username='platform_admin',
            email='admin@cyberkavach.ai',
            password='Password123!'
        )
        self.admin_user.profile.role = UserRole.ADMINISTRATOR
        self.admin_user.profile.save()

        # Seed unassigned test alert
        self.unassigned_alert = SecurityAlert.objects.create(
            prediction='DDoS Amplification Attack',
            severity='critical',
            status='new',
            model_name='Random Forest v2',
            source_ip='192.168.1.105',
            assigned_to=None,
        )

        # Seed alert assigned to investigator 1
        self.assigned_alert = SecurityAlert.objects.create(
            prediction='PortScan SYN Stealth',
            severity='high',
            status='investigating',
            model_name='Random Forest v2',
            source_ip='10.0.0.50',
            assigned_to=self.investigator_1,
        )

        # Seed test incident
        self.incident = Incident.objects.create(
            title='Potential Data Exfiltration Sequence',
            description='Multiple high-confidence flow anomalies detected.',
            severity='high',
            status='open',
            assigned_to=self.investigator_1.username,
        )

    # =========================================================================
    # PART 1: INVESTIGATOR ACCESS & WORKFLOWS
    # =========================================================================

    def test_investigator_access_overview_and_stats(self):
        """Investigator can access alert statistics endpoint."""
        self.client.force_authenticate(user=self.investigator_1)
        response = self.client.get('/api/v1/alerts/statistics/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn('total', response.data)
        self.assertIn('by_severity', response.data)
        self.assertIn('by_status', response.data)

    def test_investigator_access_alerts_list(self):
        """Investigator can list and filter security alerts."""
        self.client.force_authenticate(user=self.investigator_1)
        response = self.client.get('/api/v1/alerts/')
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = response.data.get('results', response.data)
        self.assertGreaterEqual(len(results), 2)

    def test_investigator_claim_unassigned_alert(self):
        """Investigator atomically claims an eligible unassigned alert."""
        self.client.force_authenticate(user=self.investigator_1)
        url = f'/api/v1/alerts/{self.unassigned_alert.id}/claim/'
        response = self.client.post(url, {'comment': 'Claiming alert for priority triage'}, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.unassigned_alert.refresh_from_db()
        self.assertEqual(self.unassigned_alert.assigned_to, self.investigator_1)
        self.assertEqual(self.unassigned_alert.status, 'investigating')

        # Verify audit history
        audit = AlertAuditHistory.objects.filter(alert=self.unassigned_alert, action='claimed').first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.actor, self.investigator_1)
        self.assertEqual(audit.new_assignee_username, self.investigator_1.username)

    def test_duplicate_claim_conflict_handled(self):
        """
        When Investigator 2 attempts to claim an alert already claimed by Investigator 1,
        the system returns HTTP 409 Conflict with the claiming user's identity.
        """
        # Investigator 1 claims alert first
        self.client.force_authenticate(user=self.investigator_1)
        res1 = self.client.post(f'/api/v1/alerts/{self.unassigned_alert.id}/claim/', format='json')
        self.assertEqual(res1.status_code, status.HTTP_200_OK)

        # Investigator 2 attempts to claim the same alert
        self.client.force_authenticate(user=self.investigator_2)
        res2 = self.client.post(f'/api/v1/alerts/{self.unassigned_alert.id}/claim/', format='json')
        self.assertEqual(res2.status_code, status.HTTP_409_CONFLICT)
        self.assertIn('already been claimed', res2.data.get('error', ''))
        self.assertEqual(res2.data.get('assigned_to'), self.investigator_1.username)

    def test_same_investigator_reclaim_idempotent(self):
        """An investigator re-claiming an alert already assigned to them receives 200 OK without conflict."""
        self.client.force_authenticate(user=self.investigator_1)
        res = self.client.post(f'/api/v1/alerts/{self.assigned_alert.id}/claim/', format='json')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('already assigned to you', res.data.get('message', ''))

    def test_investigator_add_authorized_notes(self):
        """Investigator can append investigation notes to an alert."""
        self.client.force_authenticate(user=self.investigator_1)
        url = f'/api/v1/alerts/{self.assigned_alert.id}/notes/'
        response = self.client.post(url, {'note': 'Verified packet headers match known botnet pattern.'}, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.assigned_alert.refresh_from_db()
        self.assertIn('Verified packet headers', self.assigned_alert.investigation_notes)

        # Verify audit history entry
        audit = AlertAuditHistory.objects.filter(alert=self.assigned_alert, action='note_added').first()
        self.assertIsNotNone(audit)

    def test_investigator_valid_alert_transitions(self):
        """Investigator can transition status from investigating to resolved."""
        self.client.force_authenticate(user=self.investigator_1)
        url = f'/api/v1/alerts/{self.assigned_alert.id}/triage/'
        payload = {
            'status': 'resolved',
            'closure_reason': 'Firewall drop rule applied to offending IP subnet.',
            'comment': 'Threat mitigated successfully.',
        }
        response = self.client.post(url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.assigned_alert.refresh_from_db()
        self.assertEqual(self.assigned_alert.status, 'resolved')
        self.assertEqual(self.assigned_alert.closed_by, self.investigator_1)
        self.assertIsNotNone(self.assigned_alert.closed_at)

    def test_investigator_create_incident(self):
        """Investigator can create an incident from alert triage."""
        self.client.force_authenticate(user=self.investigator_1)
        payload = {
            'title': 'Active C2 Beaconing Observed',
            'description': 'Repeated beaconing to malicious external IP.',
            'severity': 'critical',
            'status': 'open',
            'assigned_to': self.investigator_1.username,
        }
        response = self.client.post('/api/v1/incidents/', payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertIn('id', response.data)

        # Verify AuditLog recorded
        audit = AuditLog.objects.filter(action__icontains='Created Incident').first()
        self.assertIsNotNone(audit)

    def test_investigator_update_incident(self):
        """Investigator can update incident status and add notes."""
        self.client.force_authenticate(user=self.investigator_1)
        url = f'/api/v1/incidents/{self.incident.id}/'
        payload = {
            'status': 'investigating',
            'note': 'Host isolated from primary VLAN.',
        }
        response = self.client.patch(url, payload, format='json')
        self.assertEqual(response.status_code, status.HTTP_200_OK)

        self.incident.refresh_from_db()
        self.assertEqual(self.incident.status, 'investigating')
        self.assertEqual(len(self.incident.notes), 1)

    def test_investigator_access_network_and_reports(self):
        """Investigator has read access to network topology and reports."""
        self.client.force_authenticate(user=self.investigator_1)
        res_net = self.client.get('/api/v1/network/topology/')
        self.assertEqual(res_net.status_code, status.HTTP_200_OK)

        res_rep = self.client.get('/api/v1/reports/summary/')
        self.assertEqual(res_rep.status_code, status.HTTP_200_OK)

    # =========================================================================
    # PART 2: UNAUTHORIZED ACCESS REJECTIONS
    # =========================================================================

    def test_standard_user_denied_from_alerts(self):
        """Standard user cannot list alerts or access investigation queue."""
        self.client.force_authenticate(user=self.standard_user)
        response = self.client.get('/api/v1/alerts/')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_standard_user_denied_from_alert_claim(self):
        """Standard user cannot claim an alert."""
        self.client.force_authenticate(user=self.standard_user)
        url = f'/api/v1/alerts/{self.unassigned_alert.id}/claim/'
        response = self.client.post(url, format='json')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_standard_user_denied_from_incidents(self):
        """Standard user cannot create or inspect incidents."""
        self.client.force_authenticate(user=self.standard_user)
        res_list = self.client.get('/api/v1/incidents/')
        self.assertEqual(res_list.status_code, status.HTTP_403_FORBIDDEN)

        res_create = self.client.post('/api/v1/incidents/', {'title': 'Hack attempt'}, format='json')
        self.assertEqual(res_create.status_code, status.HTTP_403_FORBIDDEN)

    def test_investigator_cannot_access_admin_user_management(self):
        """Investigator cannot access platform user administration."""
        self.client.force_authenticate(user=self.investigator_1)
        response = self.client.get('/api/v1/admin/users/')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_investigator_cannot_assign_roles(self):
        """Investigator cannot invite other investigators or assign roles."""
        self.client.force_authenticate(user=self.investigator_1)
        url = '/api/v1/admin/invitations/create/'
        response = self.client.post(url, {'email': 'new_analyst@cyberkavach.ai'}, format='json')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_investigator_cannot_modify_global_settings(self):
        """Investigator cannot modify platform settings."""
        self.client.force_authenticate(user=self.investigator_1)
        response = self.client.post('/api/v1/admin/settings/', {'key': 'test', 'value': '123'}, format='json')
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    # =========================================================================
    # PART 3: ADMINISTRATOR SEPARATION (READ-ONLY INVESTIGATION ACCESS)
    # =========================================================================

    def test_administrator_has_read_only_investigation_access(self):
        """Administrator can read alerts and incidents for governance oversight."""
        self.client.force_authenticate(user=self.admin_user)
        res_alerts = self.client.get('/api/v1/alerts/')
        self.assertEqual(res_alerts.status_code, status.HTTP_200_OK)

        res_incidents = self.client.get('/api/v1/incidents/')
        self.assertEqual(res_incidents.status_code, status.HTTP_200_OK)

    def test_administrator_cannot_perform_investigator_mutations(self):
        """
        Administrator is strictly denied from performing investigator write operations:
        cannot claim alerts, cannot triage alerts, cannot add notes, and cannot create incidents.
        """
        self.client.force_authenticate(user=self.admin_user)

        # 1. Claim attempt denied
        res_claim = self.client.post(f'/api/v1/alerts/{self.unassigned_alert.id}/claim/', format='json')
        self.assertEqual(res_claim.status_code, status.HTTP_403_FORBIDDEN)

        # 2. Triage attempt denied
        res_triage = self.client.post(f'/api/v1/alerts/{self.assigned_alert.id}/triage/', {'status': 'resolved'}, format='json')
        self.assertEqual(res_triage.status_code, status.HTTP_403_FORBIDDEN)

        # 3. Add notes denied
        res_notes = self.client.post(f'/api/v1/alerts/{self.assigned_alert.id}/notes/', {'note': 'Admin note'}, format='json')
        self.assertEqual(res_notes.status_code, status.HTTP_403_FORBIDDEN)

        # 4. Incident creation denied
        res_inc = self.client.post('/api/v1/incidents/', {'title': 'Admin incident'}, format='json')
        self.assertEqual(res_inc.status_code, status.HTTP_403_FORBIDDEN)

    # =========================================================================
    # PART 4: COMPLIANCE & AUDIT PRESERVATION
    # =========================================================================

    def test_direct_deletion_of_alerts_and_incidents_prohibited(self):
        """Direct deletion of SecurityAlert and Incident records is prohibited via API."""
        self.client.force_authenticate(user=self.investigator_1)
        res_del_alert = self.client.delete(f'/api/v1/alerts/{self.assigned_alert.id}/')
        self.assertEqual(res_del_alert.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        res_del_inc = self.client.delete(f'/api/v1/incidents/{self.incident.id}/')
        self.assertEqual(res_del_inc.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
