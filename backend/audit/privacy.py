"""
P7-C: Application Log Redaction and Sensitive-Data Minimization Utilities.
"""

from __future__ import annotations

import logging
import re

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-_\.=]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b")
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|secret|token|api_key|apikey|pgpassword|authorization)\s*[:=]\s*)(['\"]?)(?!%[sdif]|%\([^)]+\)[sdif]|\{)([^\s,'\";\}]+)\2",
    re.IGNORECASE,
)


def redact_sensitive_text(text: str) -> str:
    """Redact JWTs, Bearer tokens, passwords, and secret key-value pairs from log text."""
    if not text:
        return text
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", str(text))
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


class SensitiveDataFilter(logging.Filter):
    """Logging filter that redacts credentials, JWTs, and secrets from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if isinstance(record.exc_text, str):
            record.exc_text = redact_sensitive_text(record.exc_text)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (redact_sensitive_text(v) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }
        return True


class RedactingFormatter(logging.Formatter):
    """Formatter that redacts sensitive values from the complete rendered log & traceback output."""

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_sensitive_text(rendered)
