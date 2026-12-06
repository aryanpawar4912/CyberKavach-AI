"""
P7-A: Safe Database and Artifact Backup & Isolated Recovery Verification Service.

Supports:
- Consistent online SQLite backups via sqlite3.Connection.backup()
- PostgreSQL backups via pg_dump (without storing credentials in manifests)
- Artifact and dataset backups outside the source-controlled repository by default
- Manifest SHA-256 checksum generation and pre-restore verification
- Isolated recovery validation without touching the active development database
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from django.conf import settings
from django.db import connection
from django.db.migrations.recorder import MigrationRecorder
from django.utils import timezone


class BackupError(RuntimeError):
    """Base error for backup and recovery operations."""


class BackupVerificationError(BackupError):
    """Raised when a backup is incomplete, corrupt, or fails SHA-256 verification."""


EXCLUDED_DIR_NAMES = {
    ".git",
    "venv",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
}
EXCLUDED_FILE_NAMES = {".env", ".env.local", ".env.production", "db.sqlite3"}


def get_default_backup_root() -> Path:
    configured = os.getenv("CYBERKAVACH_BACKUP_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path.home() / ".cyberkavach_backups").resolve()


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().lower()


def _collect_migration_state() -> Dict[str, Any]:
    try:
        applied = list(
            MigrationRecorder.Migration.objects.order_by("app", "name").values_list("app", "name")
        )
        return {
            "applied_count": len(applied),
            "latest_per_app": {app: name for app, name in applied},
        }
    except Exception:
        return {"applied_count": 0, "latest_per_app": {}}


def _backup_sqlite(db_path: Path, dest_file: Path) -> None:
    if not db_path.is_file():
        raise BackupError(f"SQLite database file not found: {db_path}")
    src = sqlite3.connect(str(db_path))
    try:
        dst = sqlite3.connect(str(dest_file))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()

    check_conn = sqlite3.connect(str(dest_file))
    try:
        res = check_conn.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise BackupVerificationError(f"SQLite backup integrity_check failed: {res}")
    finally:
        check_conn.close()


def _backup_postgresql(db_conf: Dict[str, Any], dest_file: Path) -> None:
    pg_dump = shutil.which("pg_dump")
    if not pg_dump:
        raise BackupError("pg_dump binary is not available on PATH for PostgreSQL backup.")
    env = os.environ.copy()
    if db_conf.get("PASSWORD"):
        env["PGPASSWORD"] = str(db_conf["PASSWORD"])
    cmd = [
        pg_dump,
        "--format=custom",
        "--file",
        str(dest_file),
        "--dbname",
        str(db_conf.get("NAME", "")),
    ]
    if db_conf.get("HOST"):
        cmd.extend(["--host", str(db_conf["HOST"])])
    if db_conf.get("PORT"):
        cmd.extend(["--port", str(db_conf["PORT"])])
    if db_conf.get("USER"):
        cmd.extend(["--username", str(db_conf["USER"])])
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise BackupError(f"pg_dump failed with exit code {proc.returncode}.")


def _copy_safe_directory(src_dir: Path, dst_dir: Path, base_dir: Path, manifest_files: List[Dict[str, Any]]) -> None:
    if not src_dir.is_dir():
        return
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIR_NAMES]
        rel_root = Path(root).relative_to(src_dir)
        target_root = dst_dir / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for fname in files:
            if fname in EXCLUDED_FILE_NAMES or fname.endswith((".pyc", ".pyo", ".tmp", ".log")):
                continue
            src_file = Path(root) / fname
            dst_file = target_root / fname
            shutil.copy2(src_file, dst_file)
            manifest_files.append({
                "relative_path": dst_file.relative_to(base_dir).as_posix(),
                "category": "artifact_or_media",
                "size_bytes": dst_file.stat().st_size,
                "sha256": compute_sha256(dst_file),
            })


def create_backup(
    *,
    output_dir: Optional[Path] = None,
    include_artifacts: bool = True,
) -> Dict[str, Any]:
    """Create a consistent database + artifact backup with a SHA-256 verified manifest."""
    root_dir = Path(output_dir).expanduser().resolve() if output_dir else get_default_backup_root()
    timestamp_slug = timezone.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = root_dir / f"cyberkavach_backup_{timestamp_slug}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    db_conf = settings.DATABASES["default"]
    engine = str(db_conf.get("ENGINE", ""))
    manifest_files: List[Dict[str, Any]] = []

    if "sqlite3" in engine:
        db_type = "sqlite3"
        db_path = Path(str(db_conf["NAME"]))
        db_backup_file = backup_dir / "database.sqlite3"
        _backup_sqlite(db_path, db_backup_file)
    elif "postgresql" in engine:
        db_type = "postgresql"
        db_backup_file = backup_dir / "database.pgdump"
        _backup_postgresql(db_conf, db_backup_file)
    else:
        raise BackupError(f"Unsupported database engine for backup: {engine}")

    if not db_backup_file.is_file() or db_backup_file.stat().st_size == 0:
        raise BackupVerificationError("Database backup file is missing or empty.")

    manifest_files.append({
        "relative_path": db_backup_file.name,
        "category": "database",
        "size_bytes": db_backup_file.stat().st_size,
        "sha256": compute_sha256(db_backup_file),
    })

    if include_artifacts:
        repo_root = Path(settings.BASE_DIR).parent
        artifact_sources = [
            ("models_v2", repo_root / "phase5_evaluation_workspace" / "models"),
            ("media", Path(settings.MEDIA_ROOT)),
        ]
        for label, src_path in artifact_sources:
            if src_path.is_dir():
                _copy_safe_directory(
                    src_path,
                    backup_dir / "artifacts" / label,
                    backup_dir,
                    manifest_files,
                )

    manifest = {
        "schema_version": "p7-backup-v1",
        "created_at": timezone.now().isoformat(),
        "database_type": db_type,
        "migration_state": _collect_migration_state(),
        "files": manifest_files,
    }
    manifest_path = backup_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Verify immediately before returning
    verify_backup_manifest(backup_dir)
    return {
        "backup_dir": str(backup_dir),
        "manifest_path": str(manifest_path),
        "database_type": db_type,
        "file_count": len(manifest_files),
        "database_sha256": manifest_files[0]["sha256"],
        "database_size_bytes": manifest_files[0]["size_bytes"],
    }


def verify_backup_manifest(backup_dir: Path) -> Dict[str, Any]:
    """Verify every file listed in manifest.json exists, matches size, and matches SHA-256."""
    bdir = Path(backup_dir).resolve()
    manifest_path = bdir / "manifest.json"
    if not manifest_path.is_file():
        raise BackupVerificationError("Backup manifest.json is missing.")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BackupVerificationError(f"Corrupt backup manifest.json: {exc}") from exc

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise BackupVerificationError("Backup manifest contains no files.")

    has_db = False
    for entry in files:
        rel = entry.get("relative_path", "")
        target = (bdir / rel).resolve()
        if bdir not in target.parents and target != bdir:
            raise BackupVerificationError(f"Unsafe path in backup manifest: {rel}")
        if not target.is_file():
            raise BackupVerificationError(f"Missing backup file: {rel}")
        actual_size = target.stat().st_size
        if actual_size != entry.get("size_bytes"):
            raise BackupVerificationError(f"Size mismatch for {rel}: expected {entry.get('size_bytes')}, got {actual_size}")
        actual_sha = compute_sha256(target)
        if actual_sha != str(entry.get("sha256", "")).lower():
            raise BackupVerificationError(f"SHA-256 mismatch for {rel}")
        if entry.get("category") == "database":
            has_db = True

    if not has_db:
        raise BackupVerificationError("Backup manifest is missing a database entry.")

    return manifest


def restore_isolated_sqlite_backup(
    backup_dir: Path,
    *,
    target_db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Verify backup manifest and restore SQLite backup into an isolated destination.
    Never overwrites the active development database.
    """
    manifest = verify_backup_manifest(backup_dir)
    if manifest.get("database_type") != "sqlite3":
        raise BackupError(
            f"Isolated SQLite restore supports only sqlite3 backups (got '{manifest.get('database_type')}')."
        )

    active_db = Path(str(settings.DATABASES["default"].get("NAME", ""))).resolve()
    if target_db_path is not None:
        dest_db = Path(target_db_path).resolve()
    else:
        tmp_dir = Path(tempfile.mkdtemp(prefix="ck_restore_verify_"))
        dest_db = (tmp_dir / "restored.sqlite3").resolve()

    if dest_db == active_db:
        raise BackupError("Refusing to overwrite the active development database during recovery validation.")

    dest_db.parent.mkdir(parents=True, exist_ok=True)
    src_db = Path(backup_dir).resolve() / "database.sqlite3"
    try:
        _backup_sqlite(src_db, dest_db)
        conn = sqlite3.connect(str(dest_db))
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise BackupVerificationError(f"Restored database integrity_check failed: {integrity}")
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            required = {"auth_user", "machine_learning_trainedmodel", "audit_auditlog"}
            missing = required - tables
            if missing:
                raise BackupVerificationError(f"Restored database is missing required tables: {sorted(missing)}")
        finally:
            conn.close()
    except Exception:
        if dest_db.exists():
            dest_db.unlink(missing_ok=True)
        raise

    return {
        "verified": True,
        "database_type": "sqlite3",
        "restored_db_path": str(dest_db),
        "integrity_check": "ok",
        "table_count": len(tables),
        "database_sha256": compute_sha256(dest_db),
    }


def restore_isolated_postgresql_backup(
    backup_dir: Path,
    *,
    target_dbname: str,
) -> Dict[str, Any]:
    """
    Verify backup manifest and restore a PostgreSQL custom-format backup into an
    explicitly isolated, empty target database. Never overwrites the active database
    or any non-empty pre-existing database.
    """
    import re

    manifest = verify_backup_manifest(backup_dir)
    if manifest.get("database_type") != "postgresql":
        raise BackupError(
            f"Isolated PostgreSQL restore supports only postgresql backups (got '{manifest.get('database_type')}')."
        )

    clean_target = str(target_dbname or "").strip()
    if not clean_target:
        raise BackupError("An explicit isolated --pg-target-db name is required for PostgreSQL recovery.")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", clean_target):
        raise BackupError("Unsafe or ambiguous PostgreSQL target database identifier.")
    if clean_target.lower() in {"postgres", "template0", "template1"}:
        raise BackupError(f"Refusing to restore into system PostgreSQL database '{clean_target}'.")

    db_conf = settings.DATABASES["default"]
    active_name = str(db_conf.get("NAME", "")).strip()
    if clean_target.casefold() == active_name.casefold():
        raise BackupError("Refusing to overwrite the active PostgreSQL database during recovery validation.")

    pg_restore = shutil.which("pg_restore")
    psql = shutil.which("psql")
    if not pg_restore or not psql:
        raise BackupError("pg_restore and psql binaries are required on PATH for PostgreSQL recovery.")

    dump_file = Path(backup_dir).resolve() / "database.pgdump"
    env = os.environ.copy()
    if db_conf.get("PASSWORD"):
        env["PGPASSWORD"] = str(db_conf["PASSWORD"])

    conn_args: List[str] = []
    if db_conf.get("HOST"):
        conn_args.extend(["--host", str(db_conf["HOST"])])
    if db_conf.get("PORT"):
        conn_args.extend(["--port", str(db_conf["PORT"])])
    if db_conf.get("USER"):
        conn_args.extend(["--username", str(db_conf["USER"])])

    # Pre-flight isolation check against the actual database connection
    preflight_cmd = [
        psql,
        *conn_args,
        "--dbname",
        clean_target,
        "-tAc",
        "SELECT current_database() || '|' || COUNT(*) FROM information_schema.tables WHERE table_schema='public';",
    ]
    pre_proc = subprocess.run(preflight_cmd, env=env, capture_output=True, text=True, check=False)
    if pre_proc.returncode != 0:
        raise BackupError("Pre-restore PostgreSQL target isolation check failed.")
    pre_line = pre_proc.stdout.strip().splitlines()[-1] if pre_proc.stdout.strip() else ""
    if "|" not in pre_line:
        raise BackupError("Unexpected pre-restore isolation check output from PostgreSQL.")
    actual_db, raw_count = pre_line.split("|", 1)
    if actual_db.strip().casefold() == active_name.casefold():
        raise BackupError("Target connection resolved to the active PostgreSQL database; aborting restore.")
    if int(raw_count.strip()) > 0:
        raise BackupError(
            f"Refusing to restore into non-empty pre-existing PostgreSQL database '{actual_db.strip()}'."
        )

    restore_cmd = [
        pg_restore,
        "--no-owner",
        "--exit-on-error",
        *conn_args,
        "--dbname",
        clean_target,
        str(dump_file),
    ]
    proc = subprocess.run(restore_cmd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise BackupError(f"pg_restore failed with exit code {proc.returncode}.")

    verify_cmd = [
        psql,
        *conn_args,
        "--dbname",
        clean_target,
        "-tAc",
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public';",
    ]
    v_proc = subprocess.run(verify_cmd, env=env, capture_output=True, text=True, check=False)
    if v_proc.returncode != 0:
        raise BackupVerificationError("Post-restore PostgreSQL schema verification query failed.")

    tables = {line.strip() for line in v_proc.stdout.splitlines() if line.strip()}
    required = {"auth_user", "machine_learning_trainedmodel", "audit_auditlog"}
    missing = required - tables
    if missing:
        raise BackupVerificationError(f"Restored PostgreSQL database missing required tables: {sorted(missing)}")

    return {
        "verified": True,
        "database_type": "postgresql",
        "restored_dbname": clean_target,
        "table_count": len(tables),
    }
