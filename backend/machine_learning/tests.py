import json
from unittest.mock import patch

from django.test import TransactionTestCase, Client, override_settings
from django.urls import reverse
from django.db import transaction

from datasets.models import Dataset
from machine_learning.models import TrainingTask

class ModelTrainViewTests(TransactionTestCase):
    """Tests for the training endpoint focusing on transaction behaviour.

    The view creates a ``TrainingTask`` with a public ``task_id`` (UUID) and
    defers the Celery dispatch until the surrounding ``transaction.atomic``
    block commits.  The tests mock ``train_model_task.delay`` and use a side
    effect to assert that the ``TrainingTask`` record exists and contains the
    expected ``task_id`` and ``dataset_id`` at dispatch time.
    """

    def setUp(self):
        self.client = Client()
        # Create a user and force login – the project uses the default auth model.
        from django.contrib.auth.models import User
        self.user = User.objects.create_user(username="tester", password="secret")
        self.client.force_login(self.user)
        # Minimal dataset required for training.
        self.dataset = Dataset.objects.create(
            name="test.csv",
            file="datasets/test.csv",
            rows=10,
            columns=5,
            status="ready",
        )

    def test_unauthenticated_request(self):
        anon = Client()
        url = reverse("model-train")
        response = anon.post(url, data={"dataset_id": self.dataset.id}, content_type="application/json")
        self.assertEqual(response.status_code, 401)
        # DRF's JWT auth returns a WWW-Authenticate header.
        self.assertIn("WWW-Authenticate", response.headers)

    @patch("machine_learning.tasks.train_model_task.delay")
    def test_celery_dispatch_deferred_until_commit(self, mock_delay):
        """Verify the Celery task is only called after the DB commit.

        The mock's ``side_effect`` checks that the ``TrainingTask`` is present in
        the database with the correct ``task_id`` and ``dataset_id``.
        """

        def side_effect(*args, **kwargs):
            # ``task_id`` is passed as a keyword argument by the view.
            task_id = kwargs.get("task_id")
            dataset_id = kwargs.get("dataset_id")
            # The record must already exist.
            task = TrainingTask.objects.get(task_id=task_id)
            assert task.dataset_id == dataset_id
            # Return a simple mock result containing a Celery ID.
            return type("Result", (), {"id": "celery-12345"})

        mock_delay.side_effect = side_effect

        url = reverse("model-train")
        payload = {"dataset_id": self.dataset.id, "model_name": "random_forest", "classification_mode": "binary"}
        response = self.client.post(url, data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 202)
        self.assertEqual(mock_delay.call_count, 1)
        # The response returns the public UUID.
        resp_json = response.json()
        self.assertIn("task_id", resp_json)
        task = TrainingTask.objects.get(task_id=resp_json["task_id"])
        self.assertEqual(task.celery_task_id, "celery-12345")
        self.assertEqual(task.status, "pending")
