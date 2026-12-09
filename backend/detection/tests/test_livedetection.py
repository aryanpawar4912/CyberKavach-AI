from django.test import TestCase
from django.core.exceptions import ValidationError, ObjectDoesNotExist
from django.utils import timezone
from django.db import IntegrityError, transaction

from ..models import LiveDetection, PredictedClass
import uuid

class LiveDetectionModelTest(TestCase):
    def create_valid_instance(self, **overrides):
        data = {
            'flow_uuid': uuid.uuid4(),
            'predicted_class': PredictedClass.BRUTE_FORCE,
            'predicted_class_probability': 0.85,
            'model_sha256': 'a'*64,
            'latency_ms': 123.4,
        }
        data.update(overrides)
        obj = LiveDetection(**data)
        obj.full_clean()
        obj.save()
        return obj

    def test_successful_creation(self):
        obj = self.create_valid_instance()
        self.assertIsNotNone(obj.id)
        self.assertTrue(obj.detected_at is not None)

    def test_unique_flow_uuid(self):
        flow = uuid.uuid4()
        self.create_valid_instance(flow_uuid=flow)
        with self.assertRaises(ValidationError):
            self.create_valid_instance(flow_uuid=flow)

    def test_predicted_class_choices(self):
        for choice in PredictedClass:
            obj = self.create_valid_instance(predicted_class=choice)
            self.assertEqual(obj.predicted_class, choice)
        # BENIGN is not a valid choice; attempt should raise ValidationError
        with self.assertRaises(ValidationError):
            self.create_valid_instance(predicted_class='BENIGN')

    def test_probability_bounds(self):
        self.create_valid_instance(predicted_class_probability=0.0)
        self.create_valid_instance(predicted_class_probability=1.0)
        with self.assertRaises(ValidationError):
            self.create_valid_instance(predicted_class_probability=-0.1)
        with self.assertRaises(ValidationError):
            self.create_valid_instance(predicted_class_probability=1.1)

    def test_sha256_validation(self):
        self.create_valid_instance(model_sha256='0'*64)
        with self.assertRaises(ValidationError):
            self.create_valid_instance(model_sha256='g'*64)  # invalid hex
        with self.assertRaises(ValidationError):
            self.create_valid_instance(model_sha256='123')

    def test_latency_non_negative(self):
        self.create_valid_instance(latency_ms=0.0)
        with self.assertRaises(ValidationError):
            self.create_valid_instance(latency_ms=-5)

    def test_db_uuid_uniqueness(self):
        flow = uuid.uuid4()
        obj1 = LiveDetection(flow_uuid=flow, predicted_class=PredictedClass.BRUTE_FORCE,
                              predicted_class_probability=0.5, model_sha256='b'*64,
                              latency_ms=10.0)
        obj1.save()
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj2 = LiveDetection(flow_uuid=flow, predicted_class=PredictedClass.DDOS,
                                      predicted_class_probability=0.5, model_sha256='c'*64,
                                      latency_ms=10.0)
                obj2.save()

    def test_db_probability_constraints(self):
        # negative probability
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj = LiveDetection(flow_uuid=uuid.uuid4(), predicted_class=PredictedClass.BRUTE_FORCE,
                                    predicted_class_probability=-0.1, model_sha256='d'*64,
                                    latency_ms=5.0)
                obj.save()
        # probability > 1
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj = LiveDetection(flow_uuid=uuid.uuid4(), predicted_class=PredictedClass.DDOS,
                                    predicted_class_probability=1.1, model_sha256='e'*64,
                                    latency_ms=5.0)
                obj.save()

    def test_db_latency_constraint(self):
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj = LiveDetection(flow_uuid=uuid.uuid4(), predicted_class=PredictedClass.PORT_SCAN,
                                    predicted_class_probability=0.5, model_sha256='f'*64,
                                    latency_ms=-10.0)
                obj.save()

    def test_db_predicted_class_constraint(self):
        # BENIGN should be rejected by DB constraint
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj = LiveDetection(flow_uuid=uuid.uuid4(), predicted_class='BENIGN',
                                    predicted_class_probability=0.5, model_sha256='g'*64,
                                    latency_ms=5.0)
                obj.save()

    def test_detected_at_timezone_aware(self):
        obj = self.create_valid_instance()
        self.assertTrue(timezone.is_aware(obj.detected_at))

    def test_missing_flow_uuid(self):
        # No UUID provided; should raise IntegrityError due to NOT NULL constraint
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                obj = LiveDetection(predicted_class=PredictedClass.BRUTE_FORCE,
                                    predicted_class_probability=0.5, model_sha256='h'*64,
                                    latency_ms=5.0)
                obj.save()

