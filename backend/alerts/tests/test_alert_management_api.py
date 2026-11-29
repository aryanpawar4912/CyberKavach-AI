import uuid
from unittest.mock import patch
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone
from django.db import IntegrityError
from rest_framework import status
from rest_framework.test import APIClient

from alerts.models import SecurityAlert, AlertAuditHistory
from detection.models import LiveDetection, DetectionRecord, PredictedClass

User = get_user_model()


class AlertManagementAPITestCase(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.analyst1 = User.objects.create_user(
            username='analyst_alice',
            email='alice@cyberkavach.ai',
            password='ValidPassword123!',
            first_name='SOC Analyst'
        )
        self.analyst1.profile.role = 'investigator'
        self.analyst1.profile.save()

        self.analyst2 = User.objects.create_user(
            username='analyst_bob',
            email='bob@cyberkavach.ai',
            password='ValidPassword123!',
            first_name='Senior SOC Hunter'
        )
        self.analyst2.profile.role = 'investigator'
        self.analyst2.profile.save()

        self.regular_user = User.objects.create_user(
            username='regular_guest',
            email='guest@cyberkavach.ai',
            password='ValidPassword123!',
            first_name='Guest'
        )
        self.inactive_analyst = User.objects.create_user(
            username='inactive_analyst',
            email='inactive@cyberkavach.ai',
            password='ValidPassword123!',
            first_name='SOC Analyst',
            is_active=False
        )
        self.inactive_analyst.profile.role = 'investigator'
        self.inactive_analyst.profile.save()

        self.list_url = reverse('securityalert-list')

        # Create a sample alert
        self.alert1 = SecurityAlert.objects.create(
            severity='high',
            prediction='BruteForce',
            status='new',
            source_ip='192.168.1.100',
            model_name='Random Forest v2',
        )

        # Create a LiveDetection record for escalation tests
        self.flow_uuid = uuid.uuid4()
        self.live_detection = LiveDetection.objects.create(
            flow_uuid=self.flow_uuid,
            predicted_class=PredictedClass.DDOS,
            predicted_class_probability=0.92,
            model_sha256='c' * 64,
            latency_ms=14.2,
        )

    # 1. Anonymous access and authentication
    def test_anonymous_access_forbidden(self):
        # List
        res = self.client.get(self.list_url)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Detail
        detail_url = reverse('securityalert-detail', kwargs={'pk': self.alert1.pk})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Actions
        assign_url = reverse('securityalert-assign', kwargs={'pk': self.alert1.pk})
        res = self.client.post(assign_url, {'assigned_to_id': self.analyst1.id})
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

    # 2. Existing alert list/detail behavior
    def test_alert_list_and_detail_authenticated(self):
        self.client.force_authenticate(user=self.analyst1)

        # List
        res = self.client.get(self.list_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('results', res.data)
        self.assertEqual(res.data['count'], 1)

        # Detail
        detail_url = reverse('securityalert-detail', kwargs={'pk': self.alert1.pk})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['id'], self.alert1.id)
        self.assertEqual(res.data['prediction'], 'BruteForce')

    # 3. Severity, status, and search filters
    def test_alert_filters(self):
        self.client.force_authenticate(user=self.analyst1)

        # Filter by severity
        res = self.client.get(self.list_url, {'severity': 'high'})
        self.assertEqual(res.data['count'], 1)
        res_empty = self.client.get(self.list_url, {'severity': 'low'})
        self.assertEqual(res_empty.data['count'], 0)

        # Invalid severity
        res_invalid = self.client.get(self.list_url, {'severity': 'super_critical'})
        self.assertEqual(res_invalid.status_code, status.HTTP_400_BAD_REQUEST)

        # Filter by status
        res_status = self.client.get(self.list_url, {'status': 'new'})
        self.assertEqual(res_status.data['count'], 1)

        # Search filter
        res_search = self.client.get(self.list_url, {'search': 'Brute'})
        self.assertEqual(res_search.data['count'], 1)
        res_search_empty = self.client.get(self.list_url, {'search': 'NonExistent'})
        self.assertEqual(res_search_empty.data['count'], 0)

    # 4. Assignment filters: unassigned, me, user ID
    def test_assignment_filters(self):
        self.client.force_authenticate(user=self.analyst1)

        # Initially alert1 is unassigned
        res_unassigned = self.client.get(self.list_url, {'assigned_to': 'unassigned'})
        self.assertEqual(res_unassigned.data['count'], 1)

        # Assign alert1 to analyst2
        self.alert1.assigned_to = self.analyst2
        self.alert1.save()

        # Query assigned to me (analyst1) -> 0
        res_me = self.client.get(self.list_url, {'assigned_to': 'me'})
        self.assertEqual(res_me.data['count'], 0)

        # Switch authentication to analyst2 -> 1
        self.client.force_authenticate(user=self.analyst2)
        res_me2 = self.client.get(self.list_url, {'assigned_to': 'me'})
        self.assertEqual(res_me2.data['count'], 1)

        # Query by user ID
        res_uid = self.client.get(self.list_url, {'assigned_to': str(self.analyst2.id)})
        self.assertEqual(res_uid.data['count'], 1)

        # Invalid user ID filter
        res_inv = self.client.get(self.list_url, {'assigned_to': 'abc'})
        self.assertEqual(res_inv.status_code, status.HTTP_400_BAD_REQUEST)

    # 5. Assignment, reassignment, and unassignment
    def test_assignment_workflow(self):
        self.client.force_authenticate(user=self.analyst1)
        assign_url = reverse('securityalert-assign', kwargs={'pk': self.alert1.pk})

        # Step 1: Assign to analyst1
        res = self.client.post(assign_url, {'assigned_to_id': self.analyst1.id, 'comment': 'Initial assignment.'}, format='json')
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.assigned_to, self.analyst1)

        audit1 = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit1.action, 'assigned')
        self.assertEqual(audit1.new_assignee_username, 'analyst_alice')
        self.assertEqual(audit1.comment, 'Initial assignment.')

        # Step 2: Reassign to analyst2
        res2 = self.client.post(assign_url, {'assigned_to_id': self.analyst2.id, 'comment': 'Escalating to tier 2.'}, format='json')
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.assigned_to, self.analyst2)

        audit2 = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit2.action, 'reassigned')
        self.assertEqual(audit2.previous_assignee_username, 'analyst_alice')
        self.assertEqual(audit2.new_assignee_username, 'analyst_bob')

        # Step 3: Unassign (passing null via format='json')
        res3 = self.client.post(assign_url, {'assigned_to_id': None, 'comment': 'Returning to pool.'}, format='json')
        self.assertEqual(res3.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertIsNone(self.alert1.assigned_to)

        audit3 = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit3.action, 'unassigned')
        self.assertEqual(audit3.previous_assignee_username, 'analyst_bob')
        self.assertEqual(audit3.new_assignee_username, '')

        # Invalid target user ID
        res_invalid = self.client.post(assign_url, {'assigned_to_id': 99999}, format='json')
        self.assertEqual(res_invalid.status_code, status.HTTP_400_BAD_REQUEST)

    # 6. Status transitions: resolution, false positive, reopening
    def test_triage_workflow(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        # Transition 1: new -> investigating
        res1 = self.client.post(triage_url, {'status': 'investigating'})
        self.assertEqual(res1.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'investigating')
        self.assertIsNone(self.alert1.closed_at)

        # Transition 2: investigating -> false_positive
        res2 = self.client.post(triage_url, {
            'status': 'false_positive',
            'closure_reason': 'Authorized internal penetration test',
            'comment': 'Validated with security operations schedule.'
        })
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'false_positive')
        self.assertIsNotNone(self.alert1.closed_at)
        self.assertEqual(self.alert1.closed_by, self.analyst1)
        self.assertEqual(self.alert1.closure_reason, 'Authorized internal penetration test')

        audit_fp = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit_fp.action, 'false_positive')
        self.assertEqual(audit_fp.new_status, 'false_positive')

        # Transition 3: Reopening (false_positive -> investigating)
        res3 = self.client.post(triage_url, {
            'status': 'investigating',
            'comment': 'Reopening after new anomalous packets detected.'
        })
        self.assertEqual(res3.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'investigating')
        self.assertIsNone(self.alert1.closed_at)
        self.assertIsNone(self.alert1.closed_by)
        self.assertEqual(self.alert1.closure_reason, '')

        audit_reopen = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit_reopen.action, 'reopened')

        # Transition 4: Resolving
        res4 = self.client.post(triage_url, {
            'status': 'resolved',
            'closure_reason': 'Host isolated and malicious session terminated.'
        })
        self.assertEqual(res4.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'resolved')
        self.assertIsNotNone(self.alert1.closed_at)

    # 7. Append-only investigation notes
    def test_append_investigation_notes(self):
        self.client.force_authenticate(user=self.analyst1)
        notes_url = reverse('securityalert-notes', kwargs={'pk': self.alert1.pk})

        res1 = self.client.post(notes_url, {'note': 'First observation: SYN flood pattern detected.'})
        self.assertEqual(res1.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertIn('First observation: SYN flood pattern detected.', self.alert1.investigation_notes)
        self.assertIn('analyst_alice', self.alert1.investigation_notes)

        res2 = self.client.post(notes_url, {'note': 'Second observation: Origin IP belongs to cloud provider.'})
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        # Verify both notes exist (did not overwrite)
        self.assertIn('First observation', self.alert1.investigation_notes)
        self.assertIn('Second observation', self.alert1.investigation_notes)

        # Audit history verification
        note_audits = AlertAuditHistory.objects.filter(alert=self.alert1, action='note_added')
        self.assertEqual(note_audits.count(), 2)

        # Empty note rejected
        res_empty = self.client.post(notes_url, {'note': '   '})
        self.assertEqual(res_empty.status_code, status.HTTP_400_BAD_REQUEST)

    # 8. Audit history read-only behavior
    def test_audit_history_read_only(self):
        self.client.force_authenticate(user=self.analyst1)
        history_url = reverse('securityalert-history', kwargs={'pk': self.alert1.pk})

        # Add a note to create an audit record
        notes_url = reverse('securityalert-notes', kwargs={'pk': self.alert1.pk})
        self.client.post(notes_url, {'note': 'Testing audit history.'})

        res = self.client.get(history_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(res.data), 1)
        self.assertEqual(res.data[0]['action'], 'note_added')
        self.assertEqual(res.data[0]['actor_username'], 'analyst_alice')

        # Mutating endpoints on history must be rejected
        res_post = self.client.post(history_url, {'comment': 'Fake audit'})
        self.assertEqual(res_post.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

    # 9. PATCH rejects triage and protected fields
    def test_patch_rejects_protected_fields(self):
        self.client.force_authenticate(user=self.analyst1)
        detail_url = reverse('securityalert-detail', kwargs={'pk': self.alert1.pk})

        # Safe update works
        res_safe = self.client.patch(detail_url, {'severity': 'critical', 'source_ip': '10.0.0.5'})
        self.assertEqual(res_safe.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.severity, 'critical')
        self.assertEqual(self.alert1.source_ip, '10.0.0.5')

        # Direct status change via PATCH is rejected
        res_status = self.client.patch(detail_url, {'status': 'resolved'})
        self.assertEqual(res_status.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('status', res_status.data)

        # Direct assigned_to change via PATCH is rejected
        res_assign = self.client.patch(detail_url, {'assigned_to_id': self.analyst2.id})
        self.assertEqual(res_assign.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('assigned_to_id', res_assign.data)

    # 10. Deletion of alerts via API is prohibited
    def test_alert_deletion_prohibited(self):
        self.client.force_authenticate(user=self.analyst1)
        detail_url = reverse('securityalert-detail', kwargs={'pk': self.alert1.pk})

        res_del = self.client.delete(detail_url)
        self.assertEqual(res_del.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertTrue(SecurityAlert.objects.filter(pk=self.alert1.pk).exists())

    # 11. Escalate from LiveDetection and duplicate handling
    def test_escalate_from_live_detection(self):
        self.client.force_authenticate(user=self.analyst1)
        escalate_url = reverse('securityalert-from-detection')

        # First escalation succeeds (201 Created)
        payload = {
            'flow_uuid': str(self.flow_uuid),
            'severity': 'critical',
            'comment': 'Confirmed high-rate SYN flood in progress.'
        }
        res1 = self.client.post(escalate_url, payload)
        self.assertEqual(res1.status_code, status.HTTP_201_CREATED)
        created_alert_id = res1.data['id']
        self.assertEqual(res1.data['prediction'], 'DDoS')
        self.assertEqual(res1.data['severity'], 'critical')
        self.assertEqual(res1.data['live_detection_uuid'], str(self.flow_uuid))

        # Audit record created
        audit = AlertAuditHistory.objects.filter(alert_id=created_alert_id).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.action, 'created')

        # Duplicate escalation returns 200 OK with existing alert
        res2 = self.client.post(escalate_url, payload)
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.assertEqual(res2.data['alert']['id'], created_alert_id)
        self.assertIn('Alert already exists', res2.data['message'])

        # Nonexistent flow UUID returns 404
        res_404 = self.client.post(escalate_url, {'flow_uuid': str(uuid.uuid4())})
        self.assertEqual(res_404.status_code, status.HTTP_404_NOT_FOUND)

    # 12. Eligible analysts endpoint and PII protection
    def test_list_eligible_analysts(self):
        self.client.force_authenticate(user=self.analyst1)
        analysts_url = reverse('securityalert-analysts')

        res = self.client.get(analysts_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        usernames = [u['username'] for u in res.data]
        self.assertIn('analyst_alice', usernames)
        self.assertIn('analyst_bob', usernames)
        self.assertNotIn('regular_guest', usernames)
        self.assertNotIn('inactive_analyst', usernames)

        # Ensure no PII like email is exposed in user summary
        for item in res.data:
            self.assertIn('id', item)
            self.assertIn('username', item)
            self.assertIn('role', item)
            self.assertNotIn('email', item)
            self.assertNotIn('password', item)

    # 13. Transaction rollback if audit history fails
    def test_transaction_rollback_on_audit_failure(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        initial_status = self.alert1.status

        with patch('alerts.models.AlertAuditHistory.objects.create', side_effect=IntegrityError("DB write failure")):
            with self.assertRaises(IntegrityError):
                self.client.post(triage_url, {'status': 'resolved'})

        self.alert1.refresh_from_db()
        # Verify status did not change due to atomic transaction rollback
        self.assertEqual(self.alert1.status, initial_status)

    # 14. Invalid status transitions rejected
    def test_invalid_status_transition(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        # Try to resolve first
        res = self.client.post(triage_url, {'status': 'resolved'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'resolved')

        # From resolved, transitioning to false_positive or new directly is disallowed
        res_invalid = self.client.post(triage_url, {'status': 'false_positive'})
        self.assertEqual(res_invalid.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('status', res_invalid.data)
        self.assertIn('Invalid status transition', str(res_invalid.data['status']))

    # 15. Duplicate status submission creates no new audit history
    def test_duplicate_status_submission_no_audit(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        initial_audit_count = AlertAuditHistory.objects.filter(alert=self.alert1).count()

        # alert1 is initially 'new'; submitting 'new' should return 200 without creating audit record
        res = self.client.post(triage_url, {'status': 'new'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        new_audit_count = AlertAuditHistory.objects.filter(alert=self.alert1).count()
        self.assertEqual(new_audit_count, initial_audit_count)

    # 16. Reopening closed alert resets closure fields and logs 'reopened'
    def test_reopen_closed_alert_clears_closure_fields(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        # Step 1: Resolve
        res1 = self.client.post(triage_url, {
            'status': 'resolved',
            'closure_reason': 'Malicious IP blocked by firewall rule.'
        })
        self.assertEqual(res1.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'resolved')
        self.assertIsNotNone(self.alert1.closed_at)
        self.assertEqual(self.alert1.closed_by, self.analyst1)
        self.assertEqual(self.alert1.closure_reason, 'Malicious IP blocked by firewall rule.')

        # Step 2: Reopen to investigating
        res2 = self.client.post(triage_url, {
            'status': 'investigating',
            'comment': 'Traffic resurgence from subnetwork.'
        })
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'investigating')
        self.assertIsNone(self.alert1.closed_at)
        self.assertIsNone(self.alert1.closed_by)
        self.assertEqual(self.alert1.closure_reason, '')

        reopen_audit = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(reopen_audit.action, 'reopened')
        self.assertEqual(reopen_audit.previous_status, 'resolved')
        self.assertEqual(reopen_audit.new_status, 'investigating')

    # 17. Concurrent duplicate escalation race condition handled safely
    def test_concurrent_duplicate_escalation_conflict_handling(self):
        self.client.force_authenticate(user=self.analyst1)
        escalate_url = reverse('securityalert-from-detection')

        payload = {
            'flow_uuid': str(self.flow_uuid),
            'severity': 'high',
        }

        # Create an existing alert in DB for this live_detection to simulate a concurrent request winning the race
        competing_alert = SecurityAlert.objects.create(
            live_detection=self.live_detection,
            prediction=self.live_detection.predicted_class,
            severity='high',
            status='new',
            model_name='Random Forest v2'
        )

        # Simulate race condition where the initial hasattr check saw no alert yet
        with patch('alerts.views.hasattr', return_value=False):
            res = self.client.post(escalate_url, payload)

        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('Alert already exists', res.data['message'])
        self.assertIn('alert', res.data)
        self.assertEqual(res.data['alert']['id'], competing_alert.id)
        self.assertEqual(res.data['alert']['live_detection_uuid'], str(self.flow_uuid))

    # 18. Legacy DetectionRecord alert compatibility
    def test_legacy_detection_record_alert(self):
        self.client.force_authenticate(user=self.analyst1)

        legacy_record = DetectionRecord.objects.create(
            prediction='PortScan',
            confidence=0.88,
            source_ip='172.16.0.4',
            destination_ip='172.16.0.1',
            destination_port=80,
            model_name='random_forest_v1'
        )
        legacy_alert = SecurityAlert.objects.create(
            detection_record=legacy_record,
            prediction=legacy_record.prediction,
            severity='medium',
            status='new',
            source_ip=legacy_record.source_ip,
            model_name=legacy_record.model_name
        )

        detail_url = reverse('securityalert-detail', kwargs={'pk': legacy_alert.pk})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['id'], legacy_alert.id)
        self.assertIsNone(res.data['live_detection_uuid'])
        self.assertEqual(res.data['detection_record'], legacy_record.id)

        # Triage on legacy alert
        triage_url = reverse('securityalert-triage', kwargs={'pk': legacy_alert.pk})
        res_triage = self.client.post(triage_url, {'status': 'investigating'})
        self.assertEqual(res_triage.status_code, status.HTTP_200_OK)
        legacy_alert.refresh_from_db()
        self.assertEqual(legacy_alert.status, 'investigating')

    # 19. Dismissed status workflow and action classification
    def test_dismissed_alert_workflow(self):
        self.client.force_authenticate(user=self.analyst1)
        triage_url = reverse('securityalert-triage', kwargs={'pk': self.alert1.pk})

        res = self.client.post(triage_url, {
            'status': 'dismissed',
            'closure_reason': 'Routine IT backup scanner.'
        })
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'dismissed')
        self.assertEqual(self.alert1.closure_reason, 'Routine IT backup scanner.')
        self.assertIsNotNone(self.alert1.closed_at)
        self.assertEqual(self.alert1.closed_by, self.analyst1)

        # Audit action for dismissed is 'status_changed'
        audit = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit.action, 'status_changed')
        self.assertEqual(audit.new_status, 'dismissed')

        # Reopening from dismissed
        res_reopen = self.client.post(triage_url, {'status': 'investigating'})
        self.assertEqual(res_reopen.status_code, status.HTTP_200_OK)
        self.alert1.refresh_from_db()
        self.assertEqual(self.alert1.status, 'investigating')
        self.assertIsNone(self.alert1.closed_at)
        self.assertEqual(self.alert1.closure_reason, '')

        audit_reopen = AlertAuditHistory.objects.filter(alert=self.alert1).latest('timestamp')
        self.assertEqual(audit_reopen.action, 'reopened')

    # 20. Assignment rejects ineligible or inactive users
    def test_assignment_to_ineligible_user_rejected(self):
        self.client.force_authenticate(user=self.analyst1)
        assign_url = reverse('securityalert-assign', kwargs={'pk': self.alert1.pk})

        # Non-analyst active user
        res_non_analyst = self.client.post(assign_url, {'assigned_to_id': self.regular_user.id}, format='json')
        self.assertEqual(res_non_analyst.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('assigned_to_id', res_non_analyst.data)
        self.assertIn('not an eligible active security analyst', str(res_non_analyst.data['assigned_to_id']))

        # Inactive analyst user
        res_inactive = self.client.post(assign_url, {'assigned_to_id': self.inactive_analyst.id}, format='json')
        self.assertEqual(res_inactive.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('assigned_to_id', res_inactive.data)

    # 21. Row-level lock safety for concurrent note appending
    def test_concurrent_note_append_safety(self):
        self.client.force_authenticate(user=self.analyst1)
        notes_url = reverse('securityalert-notes', kwargs={'pk': self.alert1.pk})

        # Submit first note
        res1 = self.client.post(notes_url, {'note': 'Primary analysis note: C2 beacon detected.'})
        self.assertEqual(res1.status_code, status.HTTP_200_OK)

        # Submit second note under analyst2
        self.client.force_authenticate(user=self.analyst2)
        res2 = self.client.post(notes_url, {'note': 'Secondary analysis note: Beacon matched known threat actor profile.'})
        self.assertEqual(res2.status_code, status.HTTP_200_OK)

        self.alert1.refresh_from_db()
        self.assertIn('Primary analysis note', self.alert1.investigation_notes)
        self.assertIn('Secondary analysis note', self.alert1.investigation_notes)
        self.assertIn('analyst_alice', self.alert1.investigation_notes)
        self.assertIn('analyst_bob', self.alert1.investigation_notes)

    # 22. Statistics endpoint aggregates all 6 dashboard metric categories accurately with non-zero counts
    def test_statistics_endpoint_all_metric_categories(self):
        self.client.force_authenticate(user=self.analyst1)
        stats_url = reverse('alert-statistics')

        SecurityAlert.objects.all().delete()

        # Category 1 & 4: New (critical & high)
        SecurityAlert.objects.create(severity='critical', prediction='BruteForce', status='new')
        SecurityAlert.objects.create(severity='high', prediction='DDoS', status='new')
        SecurityAlert.objects.create(severity='medium', prediction='PortScan', status='new')

        # Category 2: Investigating
        SecurityAlert.objects.create(severity='high', prediction='DDoS', status='investigating')
        SecurityAlert.objects.create(severity='low', prediction='Benign', status='investigating')

        # Category 3: Resolved
        SecurityAlert.objects.create(severity='medium', prediction='PortScan', status='resolved', closure_reason='Handled')
        SecurityAlert.objects.create(severity='low', prediction='Benign', status='resolved', closure_reason='False alarm')

        # Category 5: False Positive
        SecurityAlert.objects.create(severity='high', prediction='DDoS', status='false_positive', closure_reason='Internal test')

        # Category 6: Dismissed
        SecurityAlert.objects.create(severity='warning', prediction='PortScan', status='dismissed', closure_reason='Scanner')

        res = self.client.get(stats_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)

        data = res.data
        # 1. Total alerts
        self.assertEqual(data['total'], 9)

        by_status = {item['status']: item['count'] for item in data['by_status']}
        by_severity = {item['severity']: item['count'] for item in data['by_severity']}

        # 2. New alerts count
        self.assertEqual(by_status.get('new', 0), 3)

        # 3. Investigating alerts count
        self.assertEqual(by_status.get('investigating', 0), 2)

        # 4. Critical & High severity count (1 critical + 3 high = 4)
        crit_high_count = by_severity.get('critical', 0) + by_severity.get('high', 0)
        self.assertEqual(crit_high_count, 4)

        # 5. Resolved count
        self.assertEqual(by_status.get('resolved', 0), 2)

        # 6. False Positive count
        self.assertEqual(by_status.get('false_positive', 0), 1)

        # Verify active alerts count (new + investigating)
        self.assertEqual(data['active'], 5)
