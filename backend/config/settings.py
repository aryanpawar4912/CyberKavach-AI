import os
import sys
from pathlib import Path
from datetime import timedelta
import dj_database_url
from dotenv import load_dotenv
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / '.env')

DEBUG = os.getenv('DEBUG', 'True').strip().lower() in ('true', '1', 't')
ALLOW_PUBLIC_REGISTRATION = os.getenv(
    'ALLOW_PUBLIC_REGISTRATION', 'true' if DEBUG else 'false'
).strip().lower() in ('true', '1', 't')

SECRET_KEY = os.getenv('DJANGO_SECRET_KEY')
if SECRET_KEY:
    SECRET_KEY = SECRET_KEY.strip()
if not SECRET_KEY:
    if not DEBUG:
        raise ImproperlyConfigured(
            'DJANGO_SECRET_KEY must be configured when DEBUG is disabled.'
        )
    SECRET_KEY = 'insecure-development-only-key-do-not-use'

ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv(
        'ALLOWED_HOSTS',
        'localhost,127.0.0.1,0.0.0.0,testserver,.onrender.com,.vercel.app',
    ).split(',')
    if host.strip()
]

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',

    # Third-party
    'corsheaders',
    'rest_framework',
    'rest_framework_simplejwt',

    # CyberKavach Apps
    'accounts',
    'datasets',
    'machine_learning',
    'detection',
    'alerts',
    'incidents',
    'dashboard',
    'network',
    'reports',
    'audit',
    'response',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Database configuration
# Defaults to SQLite for local development; connects to PostgreSQL via DATABASE_URL in production
DATABASES = {
    'default': dj_database_url.config(
        default=f"sqlite:///{BASE_DIR / 'db.sqlite3'}",
        conn_max_age=300,
        conn_health_checks=True,
        disable_server_side_cursors=True,
        ssl_require=not DEBUG and bool(os.getenv('DATABASE_URL')),
    )
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_STORAGE = 'whitenoise.storage.CompressedManifestStaticFilesStorage'

MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'

MODELS_DIR = BASE_DIR / 'trained_models'
os.makedirs(MEDIA_ROOT, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Authentication Backends: supports username, case-insensitive username, and email login
AUTHENTICATION_BACKENDS = [
    'accounts.backends.EmailOrUsernameModelBackend',
]

# REST Framework
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'accounts.authentication.CyberKavachJWTAuthentication',
        'rest_framework.authentication.SessionAuthentication',
    ),
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
    'DEFAULT_PAGINATION_CLASS': 'config.pagination.BoundedPageNumberPagination',
    'PAGE_SIZE': 25,
}

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(days=1),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': False,
    'AUTH_HEADER_TYPES': ('Bearer',),
}

# CORS Configuration
_DEFAULT_DEV_ORIGINS = (
    'http://localhost:5173,http://127.0.0.1:5173,'
    'http://localhost:5174,http://127.0.0.1:5174,'
    'http://localhost:3000'
)
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        'CORS_ALLOWED_ORIGINS',
        _DEFAULT_DEV_ORIGINS if DEBUG else '',
    ).split(',')
    if origin.strip()
]
CORS_ALLOW_ALL_ORIGINS = (
    DEBUG and os.getenv('CORS_ALLOW_ALL_ORIGINS', 'false').lower() in ('true', '1', 't')
)
CSRF_TRUSTED_ORIGINS = [
    origin.strip()
    for origin in os.getenv('CSRF_TRUSTED_ORIGINS', _DEFAULT_DEV_ORIGINS if DEBUG else '').split(',')
    if origin.strip()
]
CORS_ALLOW_CREDENTIALS = True

SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SECURE_SSL_REDIRECT = os.getenv(
    'SECURE_SSL_REDIRECT', 'true' if not DEBUG else 'false'
).strip().lower() in ('true', '1', 't', 'yes')
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'
SECURE_HSTS_SECONDS = int(os.getenv(
    'SECURE_HSTS_SECONDS', '31536000' if not DEBUG else '0'
))
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_HSTS_PRELOAD = not DEBUG

# Max upload limit: 50MB
DATA_UPLOAD_MAX_MEMORY_SIZE = 52428800
FILE_UPLOAD_MAX_MEMORY_SIZE = 52428800

def _parse_bool_env(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable strictly, rejecting invalid values."""
    raw = os.getenv(name)
    if raw is None or raw.strip() == '':
        return default
    val = raw.strip().lower()
    if val in ('1', 'true', 'yes', 'on', 't'):
        return True
    if val in ('0', 'false', 'no', 'off', 'f'):
        return False
    raise ImproperlyConfigured(
        f"Invalid boolean value {raw!r} for environment variable {name}. "
        "Expected one of: true/false, 1/0, yes/no, on/off."
    )


_RUNNING_TESTS = 'test' in sys.argv or 'unittest' in sys.modules or 'pytest' in sys.modules
ML_INFERENCE_ENABLED = os.getenv(
    'ML_INFERENCE_ENABLED',
    'False' if (_RUNNING_TESTS or not DEBUG) else 'True',
).strip().lower() in ('true', '1', 't')
ML_SHADOW_MODE_ENABLED = False
ML_LIVE_MODE_ENABLED = _parse_bool_env('ML_LIVE_MODE_ENABLED', default=False)


# Email Configuration
EMAIL_BACKEND = os.getenv('EMAIL_BACKEND', 'django.core.mail.backends.console.EmailBackend')
DEFAULT_FROM_EMAIL = os.getenv('DEFAULT_FROM_EMAIL', 'no-reply@cyberkavach.ai')
FRONTEND_URL = os.getenv('FRONTEND_URL', 'http://localhost:5173')

# Temporal Threat Correlation Engine (defaults to 'simulation' mode)
TEMPORAL_CORRELATION_MODE = os.getenv('TEMPORAL_CORRELATION_MODE', 'simulation')
TEMPORAL_CORRELATION_RULE_VERSION = os.getenv('TEMPORAL_CORRELATION_RULE_VERSION', 'v1.0-5in60s')
TEMPORAL_CORRELATION_WINDOW_SECONDS = float(os.getenv('TEMPORAL_CORRELATION_WINDOW_SECONDS', '60.0'))
TEMPORAL_CORRELATION_MIN_COUNT = int(os.getenv('TEMPORAL_CORRELATION_MIN_COUNT', '5'))

# Detection Provenance and Scoping Defaults (Phase 0.9)
DEFAULT_SENSOR_ID = os.getenv('DEFAULT_SENSOR_ID', 'sensor-primary-lan')
DEFAULT_TENANT_ID = os.getenv('DEFAULT_TENANT_ID', 'tenant-default')
MULTI_TENANT_MODE = os.getenv('MULTI_TENANT_MODE', 'false').lower() in ('true', '1', 't')

# Remote Sensor Cloud Ingestion (HTTPS token-authenticated push from local Npcap sensor)
# Format: comma-separated 'sensor_id:secret_token' pairs, or single token via SENSOR_INGEST_TOKEN
SENSOR_INGEST_TOKENS = os.getenv('SENSOR_INGEST_TOKENS', '')
SENSOR_INGEST_TOKEN = os.getenv('SENSOR_INGEST_TOKEN', '')
SENSOR_INGEST_MAX_SKEW_SECONDS = float(os.getenv('SENSOR_INGEST_MAX_SKEW_SECONDS', '300'))
SENSOR_INGEST_RATE_LIMIT_PER_MIN = int(os.getenv('SENSOR_INGEST_RATE_LIMIT_PER_MIN', '120'))

# P7-C: Sensitive-Data Log Redaction
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'filters': {
        'sensitive_data_redaction': {
            '()': 'audit.privacy.SensitiveDataFilter',
        },
    },
    'formatters': {
        'redacting': {
            '()': 'audit.privacy.RedactingFormatter',
            'format': '%(levelname)s %(name)s %(message)s',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'filters': ['sensitive_data_redaction'],
            'formatter': 'redacting',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'django.request': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django.security': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django.server': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}

# P7-D: Configurable Data Retention Policy (days; 0 or None = retain indefinitely / no auto-delete)
CYBERKAVACH_RETENTION_DAYS = {
    'detection_records': int(os.getenv('RETENTION_DAYS_DETECTIONS', '90')),
    'live_detections': int(os.getenv('RETENTION_DAYS_LIVE_DETECTIONS', '30')),
    'resolved_alerts': int(os.getenv('RETENTION_DAYS_RESOLVED_ALERTS', '180')),
    'closed_incidents': int(os.getenv('RETENTION_DAYS_CLOSED_INCIDENTS', '365')),
    'capture_sessions': int(os.getenv('RETENTION_DAYS_CAPTURE_SESSIONS', '90')),
    'response_actions': int(os.getenv('RETENTION_DAYS_RESPONSE_ACTIONS', '180')),
    'audit_logs': int(os.getenv('RETENTION_DAYS_AUDIT_LOGS', '0')),  # 0 = immutable / never auto-deleted
    'unpromoted_models': int(os.getenv('RETENTION_DAYS_UNPROMOTED_MODELS', '0')),
}
