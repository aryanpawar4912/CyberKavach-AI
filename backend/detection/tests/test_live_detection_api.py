import uuid
from datetime import timedelta
from django.test import TestCase
from django.contrib.auth.models import User
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from detection.models import LiveDetection, PredictedClass


class LiveDetectionAPITestCase(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username='analyst', password='ValidPassword123!')
        self.user.profile.role = 'investigator'
        self.user.profile.save()
        
        # Helper timestamp base
        self.now = timezone.now()
        
        # Test LiveDetection rows
        self.sha256_mock = 'a' * 64
        self.uuid1 = uuid.uuid4()
        self.uuid2 = uuid.uuid4()
        self.uuid3 = uuid.uuid4()

        self.det1 = LiveDetection.objects.create(
            flow_uuid=self.uuid1,
            predicted_class=PredictedClass.BRUTE_FORCE,
            predicted_class_probability=0.85,
            model_sha256=self.sha256_mock,
            detected_at=self.now - timedelta(minutes=10),
            latency_ms=12.5,
        )
        self.det2 = LiveDetection.objects.create(
            flow_uuid=self.uuid2,
            predicted_class=PredictedClass.DDOS,
            predicted_class_probability=0.95,
            model_sha256=self.sha256_mock,
            detected_at=self.now - timedelta(minutes=30),
            latency_ms=15.0,
        )
        self.det3 = LiveDetection.objects.create(
            flow_uuid=self.uuid3,
            predicted_class=PredictedClass.PORT_SCAN,
            predicted_class_probability=0.60,
            model_sha256=self.sha256_mock,
            detected_at=self.now - timedelta(hours=2),
            latency_ms=10.0,
        )

        self.list_url = reverse('live-detection-list')
        self.stats_url = reverse('live-detection-stats')

    # 1. Anonymous users cannot access the endpoints
    def test_anonymous_access_forbidden(self):
        # List
        res = self.client.get(self.list_url)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Detail
        detail_url = reverse('live-detection-detail', kwargs={'flow_uuid': self.uuid1})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Stats
        res = self.client.get(self.stats_url)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

    # 2. Authenticated users can list detections
    def test_authenticated_user_can_list_detections(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(self.list_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn('results', res.data)
        self.assertEqual(res.data['count'], 3)
        # Verify ordering: newest first (det1, det2, det3)
        results = res.data['results']
        self.assertEqual(results[0]['flow_uuid'], str(self.uuid1))
        self.assertEqual(results[1]['flow_uuid'], str(self.uuid2))
        self.assertEqual(results[2]['flow_uuid'], str(self.uuid3))

    # 3. Empty results return correctly
    def test_empty_results_return_correctly(self):
        LiveDetection.objects.all().delete()
        self.client.force_authenticate(user=self.user)
        res = self.client.get(self.list_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['count'], 0)
        self.assertEqual(res.data['results'], [])

    # 4. Detail retrieval by flow UUID works
    def test_detail_retrieval_by_flow_uuid(self):
        self.client.force_authenticate(user=self.user)
        detail_url = reverse('live-detection-detail', kwargs={'flow_uuid': self.uuid1})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['flow_uuid'], str(self.uuid1))
        self.assertEqual(res.data['predicted_class'], PredictedClass.BRUTE_FORCE)
        self.assertEqual(res.data['predicted_class_probability'], 0.85)
        self.assertEqual(res.data['model_sha256'], self.sha256_mock)
        self.assertEqual(res.data['latency_ms'], 12.5)

    # 5. Nonexistent UUID returns 404
    def test_nonexistent_uuid_returns_404(self):
        self.client.force_authenticate(user=self.user)
        random_uuid = uuid.uuid4()
        detail_url = reverse('live-detection-detail', kwargs={'flow_uuid': random_uuid})
        res = self.client.get(detail_url)
        self.assertEqual(res.status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(res.data['error'], 'Live detection not found.')

    # 6. Invalid UUID is rejected appropriately
    def test_invalid_uuid_rejected(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get('/api/v1/detection/live/invalid-uuid-format/')
        # Django URL pattern <uuid:flow_uuid> returns 404 when url path doesn't match uuid regex
        self.assertEqual(res.status_code, status.HTTP_404_NOT_FOUND)

        # In filter parameter:
        res_filter = self.client.get(self.list_url, {'flow_uuid': 'not-a-uuid'})
        self.assertEqual(res_filter.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('flow_uuid', res_filter.data)

    # 7. Predicted-class filtering works
    def test_predicted_class_filtering(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(self.list_url, {'predicted_class': 'DDoS'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['count'], 1)
        self.assertEqual(res.data['results'][0]['flow_uuid'], str(self.uuid2))

        # Invalid predicted_class returns 400
        res_inv = self.client.get(self.list_url, {'predicted_class': 'UNKNOWN_MALWARE'})
        self.assertEqual(res_inv.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn('predicted_class', res_inv.data)

    # 8. Minimum probability filtering works
    def test_min_probability_filtering(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(self.list_url, {'min_probability': '0.80'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['count'], 2)  # 0.85 and 0.95

    # 9. Date-range filtering works
    def test_date_range_filtering(self):
        self.client.force_authenticate(user=self.user)
        # Only within last 45 minutes (should include det1: 10m and det2: 30m, but exclude det3: 2h)
        start_ts = (self.now - timedelta(minutes=45)).isoformat()
        res = self.client.get(self.list_url, {'start': start_ts})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['count'], 2)

        # start after end validation error
        res_inv = self.client.get(self.list_url, {
            'start': self.now.isoformat(),
            'end': (self.now - timedelta(hours=1)).isoformat()
        })
        self.assertEqual(res_inv.status_code, status.HTTP_400_BAD_REQUEST)

    # 10. Invalid probability parameters return HTTP 400
    def test_invalid_probability_parameters(self):
        self.client.force_authenticate(user=self.user)
        res_neg = self.client.get(self.list_url, {'min_probability': '-0.1'})
        self.assertEqual(res_neg.status_code, status.HTTP_400_BAD_REQUEST)

        res_over = self.client.get(self.list_url, {'min_probability': '1.5'})
        self.assertEqual(res_over.status_code, status.HTTP_400_BAD_REQUEST)

        res_text = self.client.get(self.list_url, {'min_probability': 'high'})
        self.assertEqual(res_text.status_code, status.HTTP_400_BAD_REQUEST)

    # 11. Invalid time-window parameters return HTTP 400
    def test_invalid_time_window_parameters(self):
        self.client.force_authenticate(user=self.user)
        res_neg = self.client.get(self.stats_url, {'window_minutes': '-5'})
        self.assertEqual(res_neg.status_code, status.HTTP_400_BAD_REQUEST)

        res_zero = self.client.get(self.stats_url, {'window_minutes': '0'})
        self.assertEqual(res_zero.status_code, status.HTTP_400_BAD_REQUEST)

        res_text = self.client.get(self.stats_url, {'window_minutes': 'hour'})
        self.assertEqual(res_text.status_code, status.HTTP_400_BAD_REQUEST)

        res_huge = self.client.get(self.stats_url, {'window_minutes': '999999'})
        self.assertEqual(res_huge.status_code, status.HTTP_400_BAD_REQUEST)

    # 12. Statistics aggregation is correct
    def test_statistics_aggregation_correct(self):
        self.client.force_authenticate(user=self.user)
        # Default window: 60 minutes -> should include det1 (10m ago) and det2 (30m ago)
        res = self.client.get(self.stats_url, {'window_minutes': '60'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['window_minutes'], 60)
        self.assertEqual(res.data['total_detections'], 2)
        self.assertEqual(res.data['class_distribution']['BruteForce'], 1)
        self.assertEqual(res.data['class_distribution']['DDoS'], 1)
        self.assertEqual(res.data['class_distribution']['PortScan'], 0)
        # avg prob = (0.85 + 0.95) / 2 = 0.90
        self.assertAlmostEqual(res.data['average_probability'], 0.90, places=2)
        # avg latency = (12.5 + 15.0) / 2 = 13.75
        self.assertAlmostEqual(res.data['average_latency_ms'], 13.75, places=2)
        self.assertIn('generated_at', res.data)

    # 13. Statistics work with no records
    def test_statistics_work_with_no_records(self):
        LiveDetection.objects.all().delete()
        self.client.force_authenticate(user=self.user)
        res = self.client.get(self.stats_url, {'window_minutes': '60'})
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data['total_detections'], 0)
        self.assertEqual(res.data['class_distribution'], {'BruteForce': 0, 'DDoS': 0, 'PortScan': 0})
        self.assertEqual(res.data['average_probability'], 0.0)
        self.assertEqual(res.data['average_latency_ms'], 0.0)
        self.assertIn('generated_at', res.data)

    # 14. API methods that modify detections are rejected
    def test_mutation_methods_rejected(self):
        self.client.force_authenticate(user=self.user)
        # POST to list
        res_post = self.client.post(self.list_url, {'predicted_class': 'DDoS'})
        self.assertEqual(res_post.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        # PUT to detail
        detail_url = reverse('live-detection-detail', kwargs={'flow_uuid': self.uuid1})
        res_put = self.client.put(detail_url, {'predicted_class': 'DDoS'})
        self.assertEqual(res_put.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        # PATCH to detail
        res_patch = self.client.patch(detail_url, {'predicted_class': 'DDoS'})
        self.assertEqual(res_patch.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        # DELETE to detail
        res_del = self.client.delete(detail_url)
        self.assertEqual(res_del.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

        # POST to stats
        res_stats_post = self.client.post(self.stats_url, {})
        self.assertEqual(res_stats_post.status_code, status.HTTP_405_METHOD_NOT_ALLOWED)

    # 15. Existing detection APIs remain functional
    def test_existing_detection_apis_functional(self):
        self.client.force_authenticate(user=self.user)
        # History
        history_url = reverse('detectionrecord-list')
        res_hist = self.client.get(history_url)
        self.assertEqual(res_hist.status_code, status.HTTP_200_OK)
