import json
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.files.storage import default_storage
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from alerts.models import SecurityAlert
from audit.models import AuditLog
from datasets.models import Dataset, DatasetFile, DatasetImportJob
from datasets.adapters import preprocess_dataframe
from datasets.local_import import (
    _import_one,
    _run_import_job,
    _validate_csv,
    discover_local_files,
)
from detection.models import DetectionRecord
from incidents.models import Incident
from machine_learning.models import TrainedModel
from machine_learning.pipeline import train_threat_model


class CyberKavachAPITests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username='testanalyst', password='password123')
        self.client.force_login(self.user)
        self.uploaded_files = []

    def tearDown(self):
        for filename in self.uploaded_files:
            default_storage.delete(filename)

    def create_dataset(self):
        return Dataset.objects.create(
            name='flows.csv',
            file='datasets/flows.csv',
            rows=4,
            columns=3,
            status='ready',
        )

    def test_preprocessing_keeps_categorical_features_with_numeric_features(self):
        import pandas as pd

        frame = pd.DataFrame({
            'duration': [1.0, 2.0, 3.0],
            'protocol_type': ['tcp', 'udp', None],
            'class': ['normal', 'attack', 'normal'],
        })

        features, labels, label_column = preprocess_dataframe(frame)

        self.assertEqual(label_column, 'class')
        self.assertEqual(labels.tolist(), ['normal', 'attack', 'normal'])
        self.assertIn('duration', features.columns)
        self.assertIn('protocol_type_tcp', features.columns)
        self.assertIn('protocol_type_udp', features.columns)
        self.assertIn('protocol_type___missing__', features.columns)
        self.assertNotIn('class', features.columns)

    def test_health_check_reports_database_and_artifact_availability(self):
        response = self.client.get('/api/v1/health/')
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['status'], 'healthy')
        self.assertTrue(data['database_connected'])
        self.assertIn('available_model_artifacts', data)
        self.assertNotIn('models_loaded', data)

    def test_data_apis_require_authentication(self):
        anonymous_client = Client()
        response = anonymous_client.get('/api/v1/dashboard/summary/')
        self.assertEqual(response.status_code, 401)
        self.assertEqual(anonymous_client.get('/api/v1/health/').status_code, 200)

    def test_registration_and_validation(self):
        payload = {
            'username': 'cyber_hunter',
            'email': 'hunter@cyberkavach.ai',
            'password': 'SecurePassword123',
            'password_confirm': 'SecurePassword123',
            'role': 'Threat Hunter',
        }
        response = self.client.post(
            '/api/v1/auth/register/',
            data=json.dumps(payload),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 201)
        self.assertIn('access', response.json())
        self.assertEqual(response.json()['user']['username'], 'cyber_hunter')

        duplicate = self.client.post(
            '/api/v1/auth/register/',
            data=json.dumps(payload),
            content_type='application/json',
        )
        self.assertEqual(duplicate.status_code, 400)

        invalid = {**payload, 'username': 'another_user', 'password_confirm': 'bad'}
        mismatch = self.client.post(
            '/api/v1/auth/register/',
            data=json.dumps(invalid),
            content_type='application/json',
        )
        self.assertEqual(mismatch.status_code, 400)

    @override_settings(ALLOW_PUBLIC_REGISTRATION=False)
    def test_public_registration_can_be_disabled(self):
        response = Client().post(
            '/api/v1/auth/register/',
            data=json.dumps({
                'username': 'blocked_signup',
                'password': 'SecurePassword123',
                'password_confirm': 'SecurePassword123',
            }),
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertFalse(User.objects.filter(username='blocked_signup').exists())

    def test_dashboard_analytics_are_calculated_from_saved_records(self):
        dataset = self.create_dataset()
        trained_model = TrainedModel.objects.create(
            model_name='random_forest',
            dataset=dataset,
            target_classes=['BENIGN', 'DDoS', 'PortScan'],
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            prediction='BENIGN',
            model_name='Random Forest',
            source_ip='192.0.2.10',
            destination_ip='192.0.2.20',
        )
        suspicious = DetectionRecord.objects.create(
            dataset=dataset,
            trained_model=trained_model,
            prediction='DDoS',
            model_name='Random Forest',
            source_ip='192.0.2.10',
            destination_ip='192.0.2.20',
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            prediction='unexpected-label',
            model_name='Random Forest',
        )
        SecurityAlert.objects.create(
            detection_record=suspicious,
            severity='high',
            prediction='DDoS',
            status='investigating',
        )

        summary = self.client.get('/api/v1/dashboard/summary/').json()
        self.assertEqual(summary['total_records'], 3)
        self.assertEqual(summary['benign'], 1)
        self.assertEqual(summary['suspicious'], 1)
        self.assertEqual(summary['unclassified'], 1)
        self.assertEqual(summary['active_alerts'], 1)
        self.assertEqual(summary['datasets_processed'], 1)

        distribution = self.client.get(
            '/api/v1/dashboard/prediction-distribution/'
        ).json()
        self.assertEqual(
            {item['name']: item['value'] for item in distribution},
            {'Benign': 1, 'Suspicious': 1, 'Unclassified': 1},
        )
        categories = self.client.get('/api/v1/dashboard/threat-categories/').json()
        self.assertEqual(categories, [{'name': 'DDoS', 'value': 1}])
        alerts = self.client.get('/api/v1/dashboard/alert-statistics/').json()
        self.assertEqual(alerts['active'], 1)
        self.assertEqual(alerts['by_severity'], [{'severity': 'high', 'count': 1}])
        self.assertEqual(alerts['by_status'], [{'status': 'investigating', 'count': 1}])

        recent = self.client.get('/api/v1/dashboard/recent-detections/?limit=2').json()
        self.assertEqual(recent['count'], 3)
        self.assertEqual(len(recent['results']), 2)

        other_dataset = self.create_dataset()
        other_model = TrainedModel.objects.create(
            model_name='decision_tree',
            dataset=other_dataset,
            target_classes=['BENIGN', 'PortScan'],
        )
        other_detection = DetectionRecord.objects.create(
            dataset=other_dataset,
            trained_model=other_model,
            prediction='PortScan',
            model_name='Decision Tree',
        )
        SecurityAlert.objects.create(
            detection_record=other_detection,
            severity='critical',
            prediction='PortScan',
            status='new',
        )

        dataset_summary = self.client.get(
            f'/api/v1/dashboard/summary/?dataset_id={dataset.id}'
        ).json()
        self.assertEqual(dataset_summary['total_records'], 3)
        self.assertEqual(dataset_summary['datasets_processed'], 1)
        self.assertEqual(dataset_summary['active_alerts'], 1)
        dataset_distribution = self.client.get(
            f'/api/v1/dashboard/prediction-distribution/?dataset_id={dataset.id}'
        ).json()
        self.assertEqual(
            {item['name']: item['value'] for item in dataset_distribution},
            {'Benign': 1, 'Suspicious': 1, 'Unclassified': 1},
        )
        dataset_activity = self.client.get(
            f'/api/v1/dashboard/activity/?days=14&dataset_id={dataset.id}'
        ).json()
        self.assertEqual(
            sum(row['benign'] + row['suspicious'] + row['unclassified'] for row in dataset_activity),
            3,
        )
        filtered_alerts = self.client.get(
            f'/api/v1/dashboard/alert-statistics/?dataset_id={dataset.id}'
        ).json()
        self.assertEqual(filtered_alerts['total'], 1)
        self.assertEqual(
            self.client.get('/api/v1/dashboard/summary/?dataset_id=invalid').status_code,
            400,
        )

    def test_prediction_classification_uses_the_model_recorded_on_each_detection(self):
        dataset = self.create_dataset()
        random_forest = TrainedModel.objects.create(
            model_name='random_forest',
            dataset=dataset,
            target_classes=['BENIGN', 'DDoS'],
        )
        decision_tree = TrainedModel.objects.create(
            model_name='decision_tree',
            dataset=dataset,
            target_classes=['normal', 'PortScan'],
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            trained_model=random_forest,
            model_name='Random Forest',
            prediction='DDoS',
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            trained_model=decision_tree,
            model_name='Decision Tree',
            prediction='PortScan',
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            trained_model=decision_tree,
            model_name='Decision Tree',
            prediction='DDoS',
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            trained_model=random_forest,
            model_name='Random Forest',
            prediction='PortScan',
        )
        DetectionRecord.objects.create(
            dataset=dataset,
            model_name='Random Forest',
            prediction='DDoS',
        )

        summary = self.client.get('/api/v1/dashboard/summary/').json()
        self.assertEqual(summary['total_records'], 5)
        self.assertEqual(summary['suspicious'], 2)
        self.assertEqual(summary['unclassified'], 3)
        self.assertEqual(
            self.client.get('/api/v1/dashboard/threat-categories/').json(),
            [{'name': 'DDoS', 'value': 1}, {'name': 'PortScan', 'value': 1}],
        )

    def test_known_demo_records_are_preserved_but_excluded_from_live_apis(self):
        dataset = Dataset.objects.create(
            name='Generated sample',
            file='datasets/generated.csv',
            status='ready',
            is_demo=True,
        )
        TrainedModel.objects.create(
            model_name='random_forest',
            dataset=dataset,
            artifact_path='missing-demo-model.joblib',
            target_classes=['BENIGN', 'DDoS'],
        )
        detection = DetectionRecord.objects.create(
            dataset=dataset,
            prediction='DDoS',
            model_name='Random Forest',
            source_ip='192.0.2.10',
            destination_ip='192.0.2.20',
        )
        SecurityAlert.objects.create(
            detection_record=detection,
            severity='high',
            prediction='DDoS',
        )
        Incident.objects.create(title='Generated incident', is_demo=True)
        AuditLog.objects.create(action='Generated seed event', is_demo=True)

        self.assertEqual(self.client.get('/api/v1/dashboard/summary/').json()['total_records'], 0)
        self.assertEqual(self.client.get('/api/v1/dashboard/recent-detections/').json()['count'], 0)
        self.assertEqual(self.client.get('/api/v1/network/topology/').json()['nodes'], [])
        self.assertEqual(self.client.get('/api/v1/alerts/').json()['count'], 0)
        self.assertEqual(self.client.get('/api/v1/incidents/').json()['count'], 0)
        self.assertEqual(self.client.get('/api/v1/audit/logs/').json()['count'], 0)
        self.assertTrue(Dataset.objects.filter(pk=dataset.pk).exists())
        self.assertTrue(DetectionRecord.objects.filter(pk=detection.pk).exists())

    def test_audit_search_matches_actor_and_action(self):
        AuditLog.objects.create(actor='analyst_one', action='Reviewed flow')

        actor_result = self.client.get('/api/v1/audit/logs/?search=analyst_one').json()
        action_result = self.client.get('/api/v1/audit/logs/?search=Reviewed').json()

        self.assertEqual(actor_result['count'], 1)
        self.assertEqual(action_result['count'], 1)

    def test_activity_uses_saved_timestamps_and_validates_range(self):
        DetectionRecord.objects.create(prediction='BENIGN', model_name='test')
        response = self.client.get('/api/v1/dashboard/activity/?days=14')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sum(row['benign'] for row in response.json()), 1)
        invalid = self.client.get('/api/v1/dashboard/activity/?days=900')
        self.assertEqual(invalid.status_code, 400)

    def test_api_pagination_honors_bounded_page_size(self):
        for index in range(3):
            DetectionRecord.objects.create(
                prediction=f'category-{index}',
                model_name='test',
            )

        response = self.client.get('/api/v1/detection/history/?page_size=2')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['count'], 3)
        self.assertEqual(len(response.json()['results']), 2)
        self.assertIsNotNone(response.json()['next'])

    def test_network_topology_uses_only_saved_flow_endpoints(self):
        dataset = self.create_dataset()
        DetectionRecord.objects.create(
            dataset=dataset,
            prediction='BENIGN',
            model_name='test',
            source_ip='192.0.2.10',
            destination_ip='192.0.2.20',
        )
        response = self.client.get('/api/v1/network/topology/')
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(len(data['nodes']), 2)
        self.assertEqual(len(data['edges']), 1)
        self.assertEqual(data['scope']['records_with_endpoints'], 1)
        self.assertFalse(any('10.0.' in node['data']['ip'] for node in data['nodes']))

    def test_dataset_upload_persists_actual_statistics(self):
        filename = f'test_flows_{uuid.uuid4().hex}.csv'
        upload = SimpleUploadedFile(
            filename,
            b'Label,Bytes,Port\nBENIGN,12,443\nDDoS,,80\n,7,53\n',
            content_type='text/csv',
        )
        response = self.client.post('/api/v1/datasets/upload/', {'file': upload})
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.uploaded_files.append(Dataset.objects.get(pk=data['id']).file.name)
        self.assertEqual(data['rows'], 3)
        self.assertEqual(data['columns'], 3)
        self.assertEqual(data['missing_values'], {'Label': 1, 'Bytes': 1})
        self.assertEqual(data['label_distribution'], {'BENIGN': 1, 'DDoS': 1})
        self.assertEqual(data['feature_summary']['Bytes']['mean'], 9.5)

        statistics = self.client.get(
            f"/api/v1/datasets/{data['id']}/statistics/"
        )
        self.assertEqual(statistics.status_code, 200)
        self.assertEqual(statistics.json()['rows'], 3)

    def test_invalid_csv_upload_is_reported_and_saved_as_error(self):
        filename = f'invalid_flows_{uuid.uuid4().hex}.csv'
        upload = SimpleUploadedFile(
            filename,
            b'Label,Feature\n"unterminated,1\n',
            content_type='text/csv',
        )
        response = self.client.post('/api/v1/datasets/upload/', {'file': upload})
        self.assertEqual(response.status_code, 400)
        self.assertIn('Failed to parse CSV', response.json()['error'])
        dataset = Dataset.objects.get(name=filename)
        self.uploaded_files.append(dataset.file.name)
        self.assertEqual(dataset.status, 'error')
        self.assertTrue(dataset.error_message)

    def test_training_rejects_unlabelled_data_instead_of_fabricating_targets(self):
        filename = f'test_unlabelled_{uuid.uuid4().hex}.csv'
        dataset = Dataset.objects.create(
            name=filename,
            file=SimpleUploadedFile(
                filename,
                b'feature_a,feature_b\n1,2\n3,4\n',
            ),
            status='ready',
        )
        self.uploaded_files.append(dataset.file.name)
        with self.assertRaisesMessage(ValueError, 'no supported ground-truth label'):
            train_threat_model(dataset)


class LocalDatasetImportTests(TestCase):
    CICIDS_FILENAMES = (
        'Monday-WorkingHours.pcap_ISCX.csv',
        'Tuesday-WorkingHours.pcap_ISCX.csv',
        'Wednesday-workingHours.pcap_ISCX.csv',
        'Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv',
        'Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv',
        'Friday-WorkingHours-Morning.pcap_ISCX.csv',
        'Friday-WorkingHours-Afternoon-DDoS.pcap_ISCX.csv',
        'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
    )

    def setUp(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.dataset_root = Path(temporary_directory.name)
        self.settings_override = override_settings(
            CICIDS2017_DATASET_DIR=self.dataset_root,
        )
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        self.user = User.objects.create_user(username='importanalyst')
        self.client = Client()
        self.client.force_login(self.user)
        self.uploaded_files = []

    def tearDown(self):
        for filename in self.uploaded_files:
            default_storage.delete(filename)

    def create_dataset(self):
        return Dataset.objects.create(
            name='flows.csv',
            file='datasets/flows.csv',
            rows=4,
            columns=3,
            status='ready',
        )

    def write_csv(self, filename, content=None):
        if content is None:
            content = (
                'Destination Port,Flow Duration,Label\n'
                '80,10,BENIGN\n'
                '443,20,DDoS\n'
            )
        path = self.dataset_root / filename
        path.write_text(content, encoding='utf-8')
        return path

    def test_discovers_all_eight_local_cicids_files_without_copying_them(self):
        for filename in self.CICIDS_FILENAMES:
            self.write_csv(filename)

        discovered = discover_local_files()

        self.assertEqual(len(discovered), 8)
        self.assertEqual(
            {item.filename for item in discovered},
            set(self.CICIDS_FILENAMES),
        )
        self.assertTrue(all(item.status == 'pending' for item in discovered))
        self.assertTrue(all(len(item.sha256) == 64 for item in discovered))
        self.assertEqual(Dataset.objects.count(), 0)

    def test_repeated_discovery_reuses_the_same_file_records(self):
        self.write_csv('stable.csv')

        first = discover_local_files()
        second = discover_local_files()

        self.assertEqual([item.pk for item in first], [item.pk for item in second])
        self.assertEqual(DatasetFile.objects.count(), 1)

    def test_chunked_validation_records_counts_labels_infinities_and_duplicates(self):
        path = self.write_csv(
            'quality.csv',
            'Destination Port,Flow Duration,Label\n'
            '80,10,BENIGN\n'
            '80,10,BENIGN\n'
            '443,inf, DDoS\n'
            ',20,\n'
            '8080,30,PortScan\n',
        )

        with patch('datasets.local_import.CHUNK_SIZE', 2):
            report = _validate_csv(path)

        self.assertEqual(report['rows'], 5)
        self.assertEqual(report['columns'], 3)
        self.assertEqual(report['duplicate_rows'], 1)
        self.assertEqual(report['positive_infinity']['Flow Duration'], 1)
        self.assertEqual(report['label_distribution'], {
            ' DDoS': 1,
            'BENIGN': 2,
            'PortScan': 1,
        })
        self.assertEqual(report['invalid_records'], 1)

    def test_missing_label_column_and_malformed_csv_are_rejected(self):
        missing_label = self.write_csv('missing-label.csv', 'Feature\n1\n2\n')
        with self.assertRaisesMessage(ValueError, 'No supported target label column'):
            _validate_csv(missing_label)

        malformed = self.write_csv(
            'malformed.csv',
            'Feature,Label\n1,BENIGN\n2,"unterminated\n',
        )
        with self.assertRaisesMessage(ValueError, 'could not be parsed'):
            _validate_csv(malformed)

    def test_sha256_duplicate_is_tracked_without_duplicate_dataset_registration(self):
        content = 'Destination Port,Flow Duration,Label\n80,10,BENIGN\n443,20,DDoS\n'
        first_path = self.write_csv('first.csv', content)
        self.write_csv('second.csv', content)
        first, second = discover_local_files()

        self.assertEqual(first.sha256, second.sha256)
        self.assertEqual(_import_one(first), 'imported')
        self.assertEqual(_import_one(second), 'duplicate')
        self.assertEqual(Dataset.objects.filter(is_demo=False).count(), 1)
        second.refresh_from_db()
        self.assertEqual(second.status, 'duplicate')
        self.assertEqual(second.duplicate_of_id, first.pk)
        self.assertTrue(first_path.exists())

    def test_import_api_is_authenticated_and_registers_existing_file_for_ml(self):
        self.write_csv(
            'cicids.csv',
            'Destination Port,Flow Duration,Label\n'
            '80,10,BENIGN\n443,20,DDoS\n22,30,BENIGN\n'
            '8080,40,DDoS\n53,50,BENIGN\n25,60,DDoS\n'
            '110,70,BENIGN\n445,80,DDoS\n21,90,BENIGN\n'
            '139,100,DDoS\n',
        )
        anonymous = Client()
        self.assertEqual(anonymous.post('/api/v1/datasets/discover/').status_code, 401)
        self.assertEqual(anonymous.get('/api/v1/datasets/discovered/').status_code, 401)

        discovered = self.client.post('/api/v1/datasets/discover/')
        self.assertEqual(discovered.status_code, 200)
        file_id = discovered.json()['results'][0]['id']

        with patch('datasets.views.start_import_job', side_effect=lambda job: _run_import_job(job.pk)):
            started = self.client.post(
                '/api/v1/datasets/import/',
                data=json.dumps({'file_ids': [file_id]}),
                content_type='application/json',
            )
        self.assertEqual(started.status_code, 202)
        progress = self.client.get(
            f"/api/v1/datasets/import-progress/{started.json()['id']}/"
        )
        self.assertEqual(progress.status_code, 200)
        self.assertEqual(progress.json()['status'], 'imported')
        self.assertEqual(progress.json()['imported_files'], 1)
        other_client = Client()
        other_user = User.objects.create_user(username='other_importanalyst')
        other_client.force_login(other_user)
        self.assertEqual(
            other_client.get(
                f"/api/v1/datasets/import-progress/{started.json()['id']}/"
            ).status_code,
            404,
        )

        listing = self.client.get('/api/v1/datasets/')
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()['count'], 1)
        dataset = Dataset.objects.get()
        self.assertFalse(dataset.is_demo)
        self.assertEqual(dataset.status, 'ready')
        self.assertEqual(dataset.label_distribution, {'BENIGN': 5, 'DDoS': 5})
        self.assertEqual(dataset.file.name, '')
        self.assertEqual(TrainedModel.objects.count(), 0)
        self.assertNotIn('relative_path', discovered.json()['results'][0])
        self.assertEqual(self.client.get(
            f'/api/v1/datasets/{dataset.pk}/quality/'
        ).status_code, 200)
        self.assertEqual(self.client.get(
            f'/api/v1/datasets/{dataset.pk}/labels/'
        ).json()['target_labels'], ['BENIGN', 'DDoS'])
        self.assertEqual(DatasetImportJob.objects.count(), 1)
        models_directory = self.dataset_root / 'models'
        models_directory.mkdir()
        with override_settings(MODELS_DIR=models_directory):
            trained = train_threat_model(dataset, model_name='decision_tree')
        self.assertEqual(set(trained['target_classes']), {'BENIGN', 'DDoS'})

    def test_failed_interrupted_import_can_be_retried(self):
        self.write_csv('retry.csv')
        discovered = discover_local_files()[0]
        job = DatasetImportJob.objects.create(
            file_ids=[discovered.pk],
            total_files=1,
            created_by=self.user,
        )
        with patch('datasets.local_import._validate_csv', side_effect=RuntimeError('interrupted')):
            _run_import_job(job.pk)
        discovered.refresh_from_db()
        job.refresh_from_db()
        self.assertEqual(discovered.status, 'failed')
        self.assertEqual(job.status, 'failed')

        retry = DatasetImportJob.objects.create(
            file_ids=[discovered.pk],
            total_files=1,
            created_by=self.user,
        )
        _run_import_job(retry.pk)
        discovered.refresh_from_db()
        retry.refresh_from_db()
        self.assertEqual(discovered.status, 'imported')
        self.assertEqual(retry.status, 'imported')
        self.assertEqual(Dataset.objects.count(), 1)

    def test_import_rejects_a_database_path_that_escapes_the_configured_root(self):
        self.write_csv('safe.csv')
        discovered = discover_local_files()[0]
        discovered.relative_path = '../outside.csv'
        discovered.save(update_fields=['relative_path'])

        with self.assertRaisesMessage(ValueError, 'outside the configured dataset directory'):
            _import_one(discovered)

    def test_prediction_rejects_a_dataset_that_is_not_fully_processed(self):
        dataset = Dataset.objects.create(
            name='pending.csv',
            file='datasets/pending.csv',
            status='processing',
        )
        response = self.client.post(
            '/api/v1/detection/predict/',
            data=json.dumps({
                'dataset_id': dataset.id,
                'model_name': 'random_forest',
            }),
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 409)
        self.assertIn('processing', response.json()['error'])

    def test_model_endpoints_and_evaluation_provenance(self):
        dataset = self.create_dataset()
        model = TrainedModel.objects.create(
            model_name='random_forest',
            dataset=dataset,
            evaluation_type='held_out_test',
            evaluation_timestamp=timezone.now(),
            model_version='random_forest-test-version',
            target_classes=['BENIGN', 'DDoS'],
            per_class_metrics={'DDoS': {'precision': 1.0}},
        )
        self.assertEqual(self.client.get('/api/v1/models/metrics/').status_code, 200)
        detail = self.client.get(f'/api/v1/models/{model.id}/metrics/')
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()['evaluation_type'], 'held_out_test')
        self.assertTrue(detail.json()['evaluation_available'])
        self.assertNotIn('artifact_path', detail.json())
        comparison = self.client.get('/api/v1/models/comparison/?dataset_id=1')
        self.assertEqual(comparison.status_code, 200)

    def test_report_contains_no_generated_rows_when_database_is_empty(self):
        summary = self.client.get('/api/v1/reports/summary/').json()
        self.assertEqual(summary['total_records'], 0)
        self.assertEqual(summary['categories'], [])
        self.assertEqual(summary['activity'], [])
        export = self.client.get('/api/v1/reports/export/')
        self.assertEqual(export.status_code, 200)
        self.assertEqual(len(export.content.decode().strip().splitlines()), 1)

    def test_alert_list_statistics_and_report_export(self):
        alert = SecurityAlert.objects.create(
            severity='critical',
            prediction='DDoS',
            status='new',
            source_ip='192.0.2.1',
        )
        response = self.client.get('/api/v1/alerts/statistics/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['total'], 1)
        self.assertEqual(self.client.get('/api/v1/alerts/').status_code, 200)
        self.assertEqual(alert.id, SecurityAlert.objects.first().id)

    def test_incident_lifecycle(self):
        incident = Incident.objects.create(title='Test Port Scan', severity='medium')
        response = self.client.patch(
            f'/api/v1/incidents/{incident.id}/',
            data=json.dumps({
                'status': 'investigating',
                'note': 'Investigating abnormal connection.',
            }),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 200)
        incident.refresh_from_db()
        self.assertEqual(incident.status, 'investigating')
        self.assertEqual(len(incident.notes), 1)
