import hashlib
import logging
import sqlite3
import threading
from collections import Counter
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd
from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from .adapters import detect_schema, find_label_column
from .models import Dataset, DatasetFile, DatasetImportJob


logger = logging.getLogger(__name__)
CHUNK_SIZE = 25000
_import_threads = {}
_import_threads_lock = threading.Lock()
_import_worker_lock = threading.Lock()


def _dataset_root():
    return Path(settings.CICIDS2017_DATASET_DIR).resolve()


def _resolve_discovered_path(discovered_file):
    root = _dataset_root()
    path = (root / discovered_file.relative_path).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError('The discovered file is outside the configured dataset directory.') from exc
    if not path.is_file() or path.suffix.casefold() != '.csv':
        raise ValueError('The discovered file is no longer a CSV file.')
    return path


def _sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def discover_local_files():
    root = _dataset_root()
    if not root.is_dir():
        raise FileNotFoundError('The configured CICIDS2017 dataset directory is unavailable.')

    discovered = []
    for candidate in sorted(root.iterdir(), key=lambda item: item.name.casefold()):
        if candidate.suffix.casefold() != '.csv':
            continue
        try:
            path = candidate.resolve(strict=True)
            path.relative_to(root)
            if not path.is_file():
                continue
            stat_before = path.stat()
            digest = _sha256(path)
            stat_after = path.stat()
            if (
                stat_before.st_size != stat_after.st_size
                or stat_before.st_mtime_ns != stat_after.st_mtime_ns
            ):
                raise OSError('File changed while it was being discovered.')
            relative_path = path.relative_to(root).as_posix()
            discovered_file, created = DatasetFile.objects.get_or_create(
                relative_path=relative_path,
                sha256=digest,
                defaults={
                    'filename': candidate.name,
                    'file_size_bytes': stat_after.st_size,
                    'source': 'local_cicids2017',
                    'status': 'pending',
                },
            )
            if not created:
                discovered_file.filename = candidate.name
                discovered_file.file_size_bytes = stat_after.st_size
                discovered_file.source = 'local_cicids2017'
                discovered_file.discovered_at = timezone.now()
                discovered_file.error_message = ''
                if discovered_file.status not in {'imported', 'duplicate'}:
                    discovered_file.status = 'pending'
                discovered_file.save(update_fields=[
                    'filename', 'file_size_bytes', 'source', 'discovered_at',
                    'error_message', 'status',
                ])
            discovered.append(discovered_file)
        except (OSError, ValueError) as exc:
            logger.warning('Unable to discover CICIDS CSV %s: %s', candidate.name, exc)
            try:
                file_size = candidate.stat().st_size
            except OSError:
                file_size = 0
            discovered_file, _ = DatasetFile.objects.get_or_create(
                relative_path=candidate.name,
                sha256='',
                defaults={
                    'filename': candidate.name,
                    'file_size_bytes': file_size,
                    'source': 'local_cicids2017',
                    'status': 'failed',
                    'error_message': 'The CSV could not be read safely. Check the file and configured dataset directory.',
                },
            )
            discovered.append(discovered_file)

    return discovered


def _validate_csv(path):
    header = pd.read_csv(path, nrows=0, encoding='utf-8-sig')
    original_headers = list(header.columns)
    normalized_headers = [str(column).strip() for column in original_headers]
    normalized_keys = [column.casefold() for column in normalized_headers]
    if not normalized_headers or any(not column for column in normalized_headers):
        raise ValueError('The CSV must have non-empty column names.')
    if len(set(normalized_keys)) != len(normalized_keys):
        raise ValueError('The CSV has duplicate column names after whitespace normalization.')

    label_column = find_label_column(pd.DataFrame(columns=normalized_headers))
    if label_column is None:
        raise ValueError('No supported target label column was found.')

    schema_type = detect_schema(normalized_headers)
    labels = Counter()
    missing_values = Counter()
    positive_infinity = Counter()
    negative_infinity = Counter()
    numeric_invalid_columns = Counter()
    duplicate_rows = 0
    empty_rows = 0
    invalid_rows = 0
    row_count = 0
    feature_columns = [
        column for column in normalized_headers if column != label_column
    ]

    try:
        chunks = pd.read_csv(
            path,
            chunksize=CHUNK_SIZE,
            encoding='utf-8-sig',
            low_memory=False,
        )
        with closing(sqlite3.connect('')) as duplicate_db:
            duplicate_db.execute('CREATE TABLE row_hashes (value INTEGER PRIMARY KEY)')
            for chunk in chunks:
                chunk.columns = normalized_headers
                row_count += len(chunk)
                missing_values.update({
                    str(column): int(count)
                    for column, count in chunk.isna().sum().items()
                    if count
                })
                empty_mask = chunk.isna().all(axis=1)
                empty_rows += int(empty_mask.sum())

                for value, count in chunk[label_column].value_counts(dropna=True).items():
                    original_label = str(value)
                    if original_label.strip().casefold() not in {
                        '', 'nan', 'none', 'null', 'n/a', 'na',
                    }:
                        labels[original_label] += int(count)

                invalid_mask = empty_mask.copy()
                invalid_mask |= (
                    chunk[label_column].isna()
                    | chunk[label_column].astype(str).str.strip().eq('')
                )
                if schema_type == 'cicids2017':
                    for column in feature_columns:
                        raw = chunk[column]
                        numeric = pd.to_numeric(raw, errors='coerce')
                        present = raw.notna() & raw.astype(str).str.strip().ne('')
                        invalid = present & numeric.isna()
                        if invalid.any():
                            numeric_invalid_columns[column] += int(invalid.sum())
                            invalid_mask |= invalid
                        positive_infinity[column] += int(np.isposinf(numeric).sum())
                        negative_infinity[column] += int(np.isneginf(numeric).sum())
                invalid_rows += int(invalid_mask.sum())

                hashes = pd.util.hash_pandas_object(chunk, index=False).to_numpy()
                before = duplicate_db.total_changes
                duplicate_db.executemany(
                    'INSERT OR IGNORE INTO row_hashes(value) VALUES (?)',
                    (
                        (
                            int(row_hash) - (1 << 64)
                            if int(row_hash) >= (1 << 63)
                            else int(row_hash)
                        ,)
                        for row_hash in hashes
                    ),
                )
                duplicate_rows += len(hashes) - (
                    duplicate_db.total_changes - before
                )
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError) as exc:
        raise ValueError(f'The CSV could not be parsed: {exc}') from exc

    if row_count == 0:
        raise ValueError('The CSV contains no data rows.')
    if not labels:
        raise ValueError('The target label column contains no usable labels.')

    return {
        'rows': row_count,
        'columns': len(normalized_headers),
        'schema_type': schema_type,
        'features_list': normalized_headers,
        'label_column': label_column,
        'label_distribution': dict(sorted(labels.items())),
        'target_labels': sorted(labels),
        'missing_values': dict(sorted(missing_values.items())),
        'positive_infinity': dict(sorted(positive_infinity.items())),
        'negative_infinity': dict(sorted(negative_infinity.items())),
        'duplicate_rows': duplicate_rows,
        'empty_rows': empty_rows,
        'invalid_records': invalid_rows,
        'numeric_invalid_values': dict(sorted(numeric_invalid_columns.items())),
        'validation_status': 'passed',
        'duplicate_detection': '64-bit pandas row hashes across all chunks',
    }


def _import_one(discovered_file):
    discovered_file.status = 'scanning'
    discovered_file.error_message = ''
    discovered_file.save(update_fields=['status', 'error_message'])

    path = _resolve_discovered_path(discovered_file)
    if path.stat().st_size != discovered_file.file_size_bytes:
        raise ValueError('The file changed after discovery. Discover the local datasets again.')
    digest = _sha256(path)
    if digest != discovered_file.sha256:
        raise ValueError('The file changed after discovery. Discover the local datasets again.')

    duplicate = DatasetFile.objects.filter(
        sha256=digest,
        status='imported',
        dataset__isnull=False,
    ).exclude(pk=discovered_file.pk).select_related('dataset').first()
    if duplicate:
        discovered_file.status = 'duplicate'
        discovered_file.duplicate_of = duplicate
        discovered_file.quality_report = duplicate.quality_report
        discovered_file.save(update_fields=['status', 'duplicate_of', 'quality_report'])
        return 'duplicate'

    discovered_file.status = 'validating'
    discovered_file.save(update_fields=['status'])
    report = _validate_csv(path)
    report['source_filename'] = discovered_file.filename
    report['file_size_bytes'] = discovered_file.file_size_bytes
    report['sha256'] = discovered_file.sha256

    with transaction.atomic():
        discovered_file.refresh_from_db()
        if discovered_file.status == 'imported' and discovered_file.dataset_id:
            return 'already_imported'
        dataset = Dataset.objects.create(
            name=discovered_file.filename,
            file='',
            file_size_bytes=discovered_file.file_size_bytes,
            rows=report['rows'],
            columns=report['columns'],
            schema_type=report['schema_type'],
            status='ready',
            is_demo=False,
            missing_values=report['missing_values'],
            label_distribution=report['label_distribution'],
            features_list=report['features_list'],
        )
        discovered_file.dataset = dataset
        discovered_file.quality_report = report
        discovered_file.status = 'imported'
        discovered_file.error_message = ''
        discovered_file.save(update_fields=[
            'dataset', 'quality_report', 'status', 'error_message',
        ])
    return 'imported'


def _run_import_job(job_id):
    close_old_connections()
    try:
        with _import_worker_lock:
            job = DatasetImportJob.objects.get(pk=job_id)
            job.status = 'processing'
            job.save(update_fields=['status'])
            results = Counter()
            for file_id in job.file_ids:
                try:
                    discovered_file = DatasetFile.objects.get(pk=file_id)
                    results[_import_one(discovered_file)] += 1
                except DatasetFile.DoesNotExist:
                    logger.warning('Dataset import job %s references missing file id %s', job_id, file_id)
                    results['failed'] += 1
                except Exception as exc:
                    logger.exception('Dataset import failed for file id %s', file_id)
                    failed_file = DatasetFile.objects.filter(pk=file_id).first()
                    duplicate = DatasetFile.objects.filter(
                        sha256=failed_file.sha256 if failed_file else '',
                        status='imported',
                        dataset__isnull=False,
                    ).exclude(pk=file_id).first()
                    if duplicate:
                        DatasetFile.objects.filter(pk=file_id).update(
                            status='duplicate',
                            duplicate_of=duplicate,
                            error_message='An identical dataset file has already been imported.',
                        )
                        results['duplicate'] += 1
                    else:
                        root_text = str(_dataset_root())
                        safe_error = str(exc).replace(root_text, 'configured dataset directory')
                        DatasetFile.objects.filter(pk=file_id).exclude(
                            status__in=('imported', 'duplicate')
                        ).update(
                            status='failed',
                            error_message=safe_error[:1000],
                        )
                        results['failed'] += 1
                job.completed_files = sum(results.values())
                job.imported_files = results['imported'] + results['already_imported']
                job.failed_files = results['failed']
                job.duplicate_files = results['duplicate']
                job.save(update_fields=[
                    'completed_files', 'imported_files', 'failed_files',
                    'duplicate_files',
                ])

            job.status = 'failed' if job.failed_files == job.total_files else 'imported'
            job.completed_at = timezone.now()
            job.save(update_fields=['status', 'completed_at'])
    except Exception:
        logger.exception('Unable to complete dataset import job %s', job_id)
        DatasetImportJob.objects.filter(pk=job_id).update(
            status='failed',
            completed_at=timezone.now(),
        )
    finally:
        close_old_connections()
        with _import_threads_lock:
            _import_threads.pop(job_id, None)


def start_import_job(job):
    thread = threading.Thread(
        target=_run_import_job,
        args=(job.pk,),
        name=f'dataset-import-{job.pk}',
        daemon=True,
    )
    with _import_threads_lock:
        _import_threads[job.pk] = thread
    thread.start()


def dataset_source_path(dataset):
    source_file = dataset.source_files.filter(
        source='local_cicids2017',
        status='imported',
    ).order_by('-discovered_at').first()
    if source_file:
        return _resolve_discovered_path(source_file)
    if dataset.file and dataset.file.name:
        return Path(dataset.file.path)
    raise FileNotFoundError('The source file for this dataset is unavailable.')
