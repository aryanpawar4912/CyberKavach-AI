from django.db import models
from django.db.models import Q


class DatasetFile(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('scanning', 'Scanning'),
        ('validating', 'Validating'),
        ('imported', 'Imported'),
        ('failed', 'Failed'),
        ('duplicate', 'Duplicate'),
    ]

    source = models.CharField(max_length=32, default='local_cicids2017')
    filename = models.CharField(max_length=255)
    relative_path = models.CharField(max_length=500)
    file_size_bytes = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64, blank=True, default='')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    discovered_at = models.DateTimeField(auto_now=True)
    quality_report = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, default='')
    duplicate_of = models.ForeignKey(
        'self',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='duplicates',
    )
    dataset = models.ForeignKey(
        'datasets.Dataset',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='source_files',
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=('relative_path', 'sha256'),
                name='unique_dataset_file_version',
            ),
            models.UniqueConstraint(
                fields=('sha256',),
                condition=Q(status='imported'),
                name='unique_imported_dataset_sha256',
            ),
        ]
        ordering = ('filename',)

    def __str__(self):
        return f'{self.filename} ({self.status})'


class DatasetImportJob(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('processing', 'Processing'),
        ('imported', 'Imported'),
        ('failed', 'Failed'),
    ]

    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    file_ids = models.JSONField(default=list)
    total_files = models.PositiveIntegerField(default=0)
    completed_files = models.PositiveIntegerField(default=0)
    imported_files = models.PositiveIntegerField(default=0)
    failed_files = models.PositiveIntegerField(default=0)
    duplicate_files = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(
        'auth.User',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='dataset_import_jobs',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('-created_at',)

    def __str__(self):
        return f'Import {self.pk} ({self.status})'


class Dataset(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('processing', 'Processing'),
        ('ready', 'Ready'),
        ('error', 'Error'),
    ]

    SCHEMA_CHOICES = [
        ('cicids2017', 'CICIDS2017'),
        ('nsl_kdd', 'NSL-KDD'),
        ('unsw_nb15', 'UNSW-NB15'),
        ('generic', 'Generic Network Flow'),
    ]

    name = models.CharField(max_length=255)
    file = models.FileField(upload_to='datasets/', blank=True)
    file_size_bytes = models.BigIntegerField(default=0)
    rows = models.IntegerField(default=0)
    columns = models.IntegerField(default=0)
    schema_type = models.CharField(max_length=50, choices=SCHEMA_CHOICES, default='generic')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    is_demo = models.BooleanField(default=False)
    missing_values = models.JSONField(default=dict, blank=True)
    label_distribution = models.JSONField(default=dict, blank=True)
    features_list = models.JSONField(default=list, blank=True)
    feature_summary = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True, null=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} ({self.rows} rows)"
