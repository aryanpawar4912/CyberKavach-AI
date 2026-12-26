import hashlib
import uuid
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.test import override_settings
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient, APITestCase

from accounts.models import UserProfile, UserRole
from detection.models import LiveDetection
from machine_learning.inference_service import PINNED_MODEL_SHA256
from network.models import BehavioralPortScanAlert, CaptureSession, SensorRateLimitBucket

User = get_user_model()


@override_settings(
    SENSOR_INGEST_TOKENS="sensor-lan-01:super-secret-sensor-token-12345,sensor-lan-02:second-sensor-secret-token-67890",
    SENSOR_INGEST_TOKEN="",
    SENSOR_INGEST_MAX_SKEW_SECONDS=300.0,
    SENSOR_INGEST_RATE_LIMIT_PER_MIN=120,
)
class SensorIngestAPITests(APITestCase):
    URL = "/api/v1/network/sensor/ingest/"
    AUTH_HEADERS = {
        "HTTP_AUTHORIZATION": "Bearer super-secret-sensor-token-12345",
        "HTTP_X_CYBERKAVACH_SENSOR_ID": "sensor-lan-01",
    }
    AUTH_HEADERS_2 = {
        "HTTP_AUTHORIZATION": "Bearer second-sensor-secret-token-67890",
        "HTTP_X_CYBERKAVACH_SENSOR_ID": "sensor-lan-02",
    }

    def _valid_payload(self, sensor_id="sensor-lan-01", session_id=None, flow_uuid=None, event_uuid=None):
        now_iso = timezone.now().isoformat()
        return {
            "sensor_id": sensor_id,
            "sent_at": now_iso,
            "session": {
                "session_id": session_id or str(uuid.uuid4()),
                "capture_source": "native_npcap",
                "status": "RUNNING",
                "interface_name": "Wi-Fi",
                "packets_received": 120,
                "packets_accepted": 120,
                "packets_rejected": 0,
                "flows_generated": 15,
                "flows_expired": 12,
                "items_dequeued": 12,
                "inference_success": 12,
                "inference_failures": 0,
                "benign_skipped": 11,
                "detections_persisted": 1,
                "dropped_count": 0,
                "worker_running": True,
                "inference_mode": "live",
            },
            "detections": [
                {
                    "flow_uuid": flow_uuid or str(uuid.uuid4()),
                    "predicted_class": "PortScan",
                    "predicted_class_probability": 0.94,
                    "model_sha256": PINNED_MODEL_SHA256,
                    "latency_ms": 12.5,
                    "detected_at": now_iso,
                }
            ],
            "behavioral_alerts": [
                {
                    "event_uuid": event_uuid or str(uuid.uuid4()),
                    "source_ip": "192.0.2.50",
                    "destination_ip": "192.0.2.10",
                    "distinct_port_count": 10,
                    "threshold": 8,
                    "window_seconds": 10.0,
                    "ports": [22, 80, 135, 139, 443, 445, 3389, 5985, 8000, 8080],
                    "detected_at": now_iso,
                }
            ],
        }

    def test_unauthenticated_request_rejected(self):
        resp = self.client.post(self.URL, self._valid_payload(), format="json")
        self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(LiveDetection.objects.count(), 0)

    def test_invalid_token_rejected(self):
        resp = self.client.post(
            self.URL,
            self._valid_payload(),
            format="json",
            HTTP_AUTHORIZATION="Bearer wrong-token",
            HTTP_X_CYBERKAVACH_SENSOR_ID="sensor-lan-01",
        )
        self.assertEqual(resp.status_code, status.HTTP_401_UNAUTHORIZED)

    @override_settings(SENSOR_INGEST_TOKENS="", SENSOR_INGEST_TOKEN="")
    def test_unconfigured_server_returns_503(self):
        resp = self.client.post(
            self.URL,
            self._valid_payload(),
            format="json",
            HTTP_AUTHORIZATION="Bearer any-token",
        )
        self.assertEqual(resp.status_code, status.HTTP_503_SERVICE_UNAVAILABLE)

    def test_stale_timestamp_rejected(self):
        payload = self._valid_payload()
        payload["sent_at"] = (timezone.now() - timedelta(minutes=15)).isoformat()
        resp = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_400_BAD_REQUEST)

    def test_raw_payload_rejected(self):
        payload = self._valid_payload()
        payload["detections"][0]["raw_payload"] = "GET /secret HTTP/1.1"
        resp = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(LiveDetection.objects.count(), 0)

    def test_valid_first_and_invalid_second_detection_persists_nothing(self):
        payload = self._valid_payload()
        payload["detections"].append({
            "flow_uuid": str(uuid.uuid4()),
            "predicted_class": "PortScan",
            "predicted_class_probability": 1.5,
            "model_sha256": PINNED_MODEL_SHA256,
            "latency_ms": 5.0,
        })
        resp = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(CaptureSession.objects.count(), 0)
        self.assertEqual(LiveDetection.objects.count(), 0)
        self.assertEqual(BehavioralPortScanAlert.objects.count(), 0)

    def test_valid_detection_and_invalid_behavioral_alert_persists_nothing(self):
        payload = self._valid_payload()
        payload["behavioral_alerts"][0]["ports"] = [22, 70000]
        resp = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(CaptureSession.objects.count(), 0)
        self.assertEqual(LiveDetection.objects.count(), 0)
        self.assertEqual(BehavioralPortScanAlert.objects.count(), 0)

    def test_invalid_session_or_provenance_persists_nothing(self):
        bad_session_payload = self._valid_payload()
        bad_session_payload["session"]["capture_source"] = "unknown_source"
        resp1 = self.client.post(self.URL, bad_session_payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp1.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(CaptureSession.objects.count(), 0)
        self.assertEqual(LiveDetection.objects.count(), 0)

        bad_sha_payload = self._valid_payload()
        bad_sha_payload["detections"][0]["model_sha256"] = "a" * 64
        resp2 = self.client.post(self.URL, bad_sha_payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp2.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(CaptureSession.objects.count(), 0)
        self.assertEqual(LiveDetection.objects.count(), 0)

        bool_counter_payload = self._valid_payload()
        bool_counter_payload["session"]["packets_received"] = True
        resp3 = self.client.post(self.URL, bool_counter_payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp3.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(CaptureSession.objects.count(), 0)

        zero_port_payload = self._valid_payload()
        zero_port_payload["behavioral_alerts"][0]["ports"] = [0, 80]
        resp4 = self.client.post(self.URL, zero_port_payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp4.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(BehavioralPortScanAlert.objects.count(), 0)

    @override_settings(SENSOR_INGEST_RATE_LIMIT_PER_MIN=3)
    def test_atomic_bucket_creation_increment_isolation_and_limit_exceeded(self):
        client_a = APIClient()
        client_b = APIClient()
        sensor1_hash = hashlib.sha256(b"sensor-lan-01").hexdigest()
        sensor2_hash = hashlib.sha256(b"sensor-lan-02").hexdigest()

        # 3 requests below/at limit succeed and increment the same atomic DB bucket
        for expected_count in (1, 2, 3):
            r = client_a.post(self.URL, self._valid_payload("sensor-lan-01"), format="json", **self.AUTH_HEADERS)
            self.assertEqual(r.status_code, status.HTTP_202_ACCEPTED)
            bucket = SensorRateLimitBucket.objects.get(sensor_hash=sensor1_hash)
            self.assertEqual(bucket.request_count, expected_count)

        # 4th request from a separate client instance exceeds limit -> HTTP 429
        r_exceeded = client_b.post(self.URL, self._valid_payload("sensor-lan-01"), format="json", **self.AUTH_HEADERS)
        self.assertEqual(r_exceeded.status_code, status.HTTP_429_TOO_MANY_REQUESTS)
        self.assertEqual(SensorRateLimitBucket.objects.get(sensor_hash=sensor1_hash).request_count, 4)

        # Separate sensor (sensor-lan-02) has its own independent bucket and succeeds
        r_other = client_b.post(self.URL, self._valid_payload("sensor-lan-02"), format="json", **self.AUTH_HEADERS_2)
        self.assertEqual(r_other.status_code, status.HTTP_202_ACCEPTED)
        self.assertEqual(SensorRateLimitBucket.objects.get(sensor_hash=sensor2_hash).request_count, 1)

    def test_expired_bucket_cleanup_preserves_active_windows(self):
        current_min = int(timezone.now().timestamp() // 60)
        sensor1_hash = hashlib.sha256(b"sensor-lan-01").hexdigest()
        # Seed one expired bucket (10 mins old) and one active/recent bucket (1 min old)
        SensorRateLimitBucket.objects.create(sensor_hash=sensor1_hash, window_minute=current_min - 10, request_count=5)
        SensorRateLimitBucket.objects.create(sensor_hash=sensor1_hash, window_minute=current_min - 1, request_count=2)

        resp = self.client.post(self.URL, self._valid_payload("sensor-lan-01"), format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_202_ACCEPTED)

        self.assertFalse(SensorRateLimitBucket.objects.filter(window_minute=current_min - 10).exists())
        self.assertTrue(SensorRateLimitBucket.objects.filter(window_minute=current_min - 1).exists())
        self.assertTrue(SensorRateLimitBucket.objects.filter(window_minute=current_min).exists())

    def test_rate_limit_database_failure_fails_closed(self):
        with patch.object(SensorRateLimitBucket.objects, "get_or_create", side_effect=DatabaseError("simulated DB outage")):
            resp = self.client.post(self.URL, self._valid_payload(), format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp.status_code, status.HTTP_503_SERVICE_UNAVAILABLE)
        self.assertEqual(CaptureSession.objects.count(), 0)
        self.assertEqual(LiveDetection.objects.count(), 0)
        self.assertEqual(BehavioralPortScanAlert.objects.count(), 0)

    def test_valid_ingestion_persists_idempotently_and_surfaces_in_apis(self):
        sid = str(uuid.uuid4())
        fid = str(uuid.uuid4())
        eid = str(uuid.uuid4())
        payload = self._valid_payload(session_id=sid, flow_uuid=fid, event_uuid=eid)

        resp1 = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp1.status_code, status.HTTP_202_ACCEPTED)
        self.assertEqual(resp1.data["detections_created"], 1)
        self.assertEqual(resp1.data["behavioral_alerts_created"], 1)

        resp2 = self.client.post(self.URL, payload, format="json", **self.AUTH_HEADERS)
        self.assertEqual(resp2.status_code, status.HTTP_202_ACCEPTED)
        self.assertEqual(resp2.data["detections_created"], 0)
        self.assertEqual(resp2.data["behavioral_alerts_created"], 0)

        self.assertEqual(CaptureSession.objects.filter(session_id=sid).count(), 1)
        self.assertEqual(LiveDetection.objects.filter(flow_uuid=fid).count(), 1)
        self.assertEqual(BehavioralPortScanAlert.objects.filter(event_uuid=eid).count(), 1)

        inv = User.objects.create_user(username="inv_sensor_test", password="TestPassword!123")
        UserProfile.objects.update_or_create(user=inv, defaults={"role": UserRole.INVESTIGATOR})
        inv.refresh_from_db()
        self.client.force_authenticate(user=inv)

        mon_resp = self.client.get("/api/v1/network/monitor/status/")
        self.assertEqual(mon_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(mon_resp.data["session_id"], sid)
        self.assertEqual(mon_resp.data["packets_received"], 120)

        beh_resp = self.client.get("/api/v1/network/behavioral-alerts/")
        self.assertEqual(beh_resp.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(beh_resp.data.get("results", beh_resp.data)), 1)
