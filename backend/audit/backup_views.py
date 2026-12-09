import io
import re
import shutil
import tempfile
import threading
import zipfile
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.http import HttpResponse
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import PlatformSetting
from accounts.permissions import IsApplicationAdministrator
from audit.backup_service import (
    BackupError,
    BackupVerificationError,
    create_backup,
    get_default_backup_root,
    restore_isolated_sqlite_backup,
    verify_backup_manifest,
)
from audit.models import AuditLog

SAFE_BACKUP_ID_RE = re.compile(r"^cyberkavach_backup_[0-9]{8}_[0-9]{6}(?:_[A-Za-z0-9_-]{1,24})?$")
_PRUNE_LOCK = threading.Lock()


def _resolve_safe_backup_dir(backup_id: str) -> Path:
    if not backup_id or not SAFE_BACKUP_ID_RE.match(backup_id):
        raise BackupVerificationError("Invalid backup identifier.")
    root = get_default_backup_root()
    candidate = (root / backup_id).resolve()
    if candidate.parent != root or not candidate.is_dir():
        raise BackupVerificationError("Backup not found in configured backup directory.")
    return candidate


def _current_db_type() -> str:
    engine = str(settings.DATABASES["default"].get("ENGINE", ""))
    if "sqlite3" in engine:
        return "sqlite3"
    if "postgresql" in engine:
        return "postgresql"
    return engine


def _serialize_backup_dir(bdir: Path) -> dict:
    cur_db = _current_db_type()
    item = {
        "backup_id": bdir.name,
        "created_at": None,
        "database_type": "unknown",
        "file_count": 0,
        "database_size_bytes": 0,
        "database_sha256": None,
        "integrity_status": "failed",
        "integrity_error": "",
        "restore_eligible": False,
        "restore_mode": "isolated_verification",
    }
    try:
        manifest = verify_backup_manifest(bdir)
        files = manifest.get("files", [])
        db_entry = next((f for f in files if f.get("category") == "database"), {})
        db_type = manifest.get("database_type", "unknown")
        item.update({
            "created_at": manifest.get("created_at"),
            "database_type": db_type,
            "file_count": len(files),
            "database_size_bytes": db_entry.get("size_bytes", 0),
            "database_sha256": db_entry.get("sha256"),
            "integrity_status": "verified",
            "integrity_error": "",
            "restore_eligible": db_type == cur_db,
        })
    except BackupError as exc:
        item["integrity_error"] = str(exc)
    return item


def _log_backup_audit(request, action: str, object_id: str, outcome: str, details: dict) -> None:
    try:
        ip_addr = request.META.get("REMOTE_ADDR")
        summary = f"{action}"
        if details and details.get("error"):
            summary = f"{action}: {str(details['error'])[:140]}"
        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else "system",
            action=summary[:255],
            object_id=str(object_id)[:100],
            outcome=outcome,
            is_demo=False,
            ip_address=ip_addr,
        )
    except Exception:
        pass


class AdminBackupListView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        root = get_default_backup_root()
        backups = []
        if root.is_dir():
            dirs = sorted(
                (p for p in root.iterdir() if p.is_dir() and SAFE_BACKUP_ID_RE.match(p.name)),
                key=lambda p: p.name,
                reverse=True,
            )
            for bdir in dirs[:25]:
                backups.append(_serialize_backup_dir(bdir))

        return Response({
            "backup_directory_configured": True,
            "current_database_type": _current_db_type(),
            "live_overwrite_allowed": False,
            "backups": backups,
        })


class AdminBackupCreateView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        include_artifacts = bool(request.data.get("include_artifacts", False))
        try:
            result = create_backup(include_artifacts=include_artifacts)
            bdir = Path(result["backup_dir"])
            serialized = _serialize_backup_dir(bdir)
            _log_backup_audit(
                request,
                action="Created verified platform backup",
                object_id=bdir.name,
                outcome="success",
                details={
                    "include_artifacts": include_artifacts,
                    "database_type": result.get("database_type"),
                    "file_count": result.get("file_count"),
                    "database_sha256": result.get("database_sha256"),
                },
            )
            return Response({"message": "Backup created and SHA-256 verified.", "backup": serialized}, status=status.HTTP_201_CREATED)
        except BackupError as exc:
            _log_backup_audit(
                request,
                action="Backup creation failed",
                object_id="new_backup",
                outcome="failure",
                details={"error": str(exc)},
            )
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class AdminBackupVerifyView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, backup_id):
        try:
            bdir = _resolve_safe_backup_dir(backup_id)
            serialized = _serialize_backup_dir(bdir)
            ok = serialized["integrity_status"] == "verified"
            _log_backup_audit(
                request,
                action="Verified backup manifest integrity",
                object_id=backup_id,
                outcome="success" if ok else "failure",
                details={"integrity_status": serialized["integrity_status"], "error": serialized["integrity_error"]},
            )
            return Response({"backup": serialized}, status=status.HTTP_200_OK if ok else status.HTTP_422_UNPROCESSABLE_ENTITY)
        except BackupError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_404_NOT_FOUND)


class AdminBackupDownloadView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request, backup_id):
        try:
            bdir = _resolve_safe_backup_dir(backup_id)
            manifest = verify_backup_manifest(bdir)
        except BackupError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            manifest_path = bdir / "manifest.json"
            zf.write(manifest_path, arcname=f"{backup_id}/manifest.json")
            for entry in manifest.get("files", []):
                rel = entry["relative_path"]
                target = (bdir / rel).resolve()
                zf.write(target, arcname=f"{backup_id}/{rel}")

        _log_backup_audit(
            request,
            action="Downloaded verified backup archive",
            object_id=backup_id,
            outcome="success",
            details={"file_count": len(manifest.get("files", []))},
        )
        resp = HttpResponse(buf.getvalue(), content_type="application/zip")
        resp["Content-Disposition"] = f'attachment; filename="{backup_id}.zip"'
        return resp


class AdminBackupRestoreValidateView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, backup_id):
        confirm = bool(request.data.get("confirm_isolated_validation"))
        if not confirm:
            return Response(
                {"error": "Explicit isolated validation confirmation is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            bdir = _resolve_safe_backup_dir(backup_id)
            manifest = verify_backup_manifest(bdir)
            db_type = manifest.get("database_type")
            if db_type != _current_db_type():
                raise BackupVerificationError(f"Backup engine '{db_type}' does not match active engine '{_current_db_type()}'.")
            if db_type != "sqlite3":
                return Response({
                    "verified": True,
                    "isolated_restore_tested": False,
                    "message": "Manifest verified. PostgreSQL isolated restore must be executed via CLI verify_backup_restore.",
                })

            with tempfile.TemporaryDirectory(prefix="ck_restore_val_") as tmp:
                res = restore_isolated_sqlite_backup(bdir, target_db_path=Path(tmp) / "isolated_verify.sqlite3")
            _log_backup_audit(
                request,
                action="Validated isolated backup recovery",
                object_id=backup_id,
                outcome="success",
                details={"integrity_check": res.get("integrity_check"), "table_count": res.get("table_count")},
            )
            return Response({
                "verified": True,
                "isolated_restore_tested": True,
                "integrity_check": res.get("integrity_check"),
                "table_count": res.get("table_count"),
                "message": "Isolated SQLite recovery succeeded (PRAGMA integrity_check = ok). Active database was not modified.",
            })
        except BackupError as exc:
            _log_backup_audit(
                request,
                action="Backup restore validation failed",
                object_id=backup_id,
                outcome="failure",
                details={"error": str(exc)},
            )
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


def _get_retention_policy() -> dict:
    def _val(key: str, default: str) -> str:
        obj = PlatformSetting.objects.filter(key=key).first()
        return obj.value if obj else default

    enabled = _val("backup_retention_enabled", "false").strip().lower() == "true"
    try:
        keep_count = max(1, min(100, int(_val("backup_retention_keep_count", "5"))))
    except ValueError:
        keep_count = 5
    try:
        min_age_hours = max(0, min(8760, int(_val("backup_retention_min_age_hours", "24"))))
    except ValueError:
        min_age_hours = 24
    return {
        "enabled": enabled,
        "keep_count": keep_count,
        "min_age_hours": min_age_hours,
        "last_pruned_at": _val("backup_retention_last_pruned_at", "") or None,
        "last_result": _val("backup_retention_last_result", "") or None,
    }


def _compute_retention_plan(keep_count: int, min_age_hours: int) -> dict:
    root = get_default_backup_root()
    verified_entries = []
    unverified_ids = []
    now = timezone.now()
    cutoff = now - timedelta(hours=min_age_hours)

    if root.is_dir():
        candidates = sorted(
            (
                p for p in root.iterdir()
                if not p.is_symlink() and p.is_dir() and SAFE_BACKUP_ID_RE.match(p.name)
            ),
            key=lambda p: p.name,
            reverse=True,
        )
        for p in candidates:
            if p.resolve().parent != root:
                continue
            if (p / ".in_progress").exists():
                unverified_ids.append(p.name)
                continue
            info = _serialize_backup_dir(p)
            if info["integrity_status"] == "verified":
                created_dt = None
                if info.get("created_at"):
                    created_dt = parse_datetime(info["created_at"])
                if created_dt is None:
                    created_dt = timezone.datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
                verified_entries.append((p, info, created_dt))
            else:
                unverified_ids.append(p.name)

    preserved = verified_entries[:keep_count]
    excess = verified_entries[keep_count:]
    predicted_deletions = []
    protected_by_age = []
    for p, info, created_dt in excess:
        if min_age_hours > 0 and created_dt > cutoff:
            protected_by_age.append(info["backup_id"])
        else:
            predicted_deletions.append({
                "backup_id": info["backup_id"],
                "created_at": info["created_at"],
                "database_size_bytes": info["database_size_bytes"],
                "path": p,
            })

    return {
        "verified_count": len(verified_entries),
        "unverified_count": len(unverified_ids),
        "preserved_ids": [info["backup_id"] for _, info, _ in preserved],
        "protected_by_min_age_ids": protected_by_age,
        "predicted_deletions": predicted_deletions,
    }


class AdminBackupRetentionView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def get(self, request):
        policy = _get_retention_policy()
        plan = _compute_retention_plan(policy["keep_count"], policy["min_age_hours"])
        return Response({
            "policy": policy,
            "verified_count": plan["verified_count"],
            "unverified_count": plan["unverified_count"],
            "preserved_ids": plan["preserved_ids"],
            "protected_by_min_age_ids": plan["protected_by_min_age_ids"],
            "predicted_deletions": [
                {k: v for k, v in d.items() if k != "path"} for d in plan["predicted_deletions"]
            ],
        })

    def patch(self, request):
        enabled = request.data.get("enabled")
        keep_count = request.data.get("keep_count")
        min_age_hours = request.data.get("min_age_hours")

        if enabled is not None:
            PlatformSetting.objects.update_or_create(
                key="backup_retention_enabled",
                defaults={"value": "true" if bool(enabled) else "false", "updated_by": request.user},
            )
        if keep_count is not None:
            try:
                kc = int(keep_count)
                if kc < 1 or kc > 100:
                    raise ValueError()
            except (TypeError, ValueError):
                return Response({"error": "keep_count must be an integer between 1 and 100."}, status=status.HTTP_400_BAD_REQUEST)
            PlatformSetting.objects.update_or_create(
                key="backup_retention_keep_count",
                defaults={"value": str(kc), "updated_by": request.user},
            )
        if min_age_hours is not None:
            try:
                mah = int(min_age_hours)
                if mah < 0 or mah > 8760:
                    raise ValueError()
            except (TypeError, ValueError):
                return Response({"error": "min_age_hours must be an integer between 0 and 8760."}, status=status.HTTP_400_BAD_REQUEST)
            PlatformSetting.objects.update_or_create(
                key="backup_retention_min_age_hours",
                defaults={"value": str(mah), "updated_by": request.user},
            )

        policy = _get_retention_policy()
        _log_backup_audit(
            request,
            action=f"Updated backup retention policy (enabled={policy['enabled']}, keep={policy['keep_count']}, min_age_h={policy['min_age_hours']})",
            object_id="backup_retention_policy",
            outcome="success",
            details=policy,
        )
        return self.get(request)


class AdminBackupPruneView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        dry_run = bool(request.data.get("dry_run", True))
        confirm_prune = bool(request.data.get("confirm_prune", False))

        if not _PRUNE_LOCK.acquire(blocking=False):
            return Response(
                {"error": "Another backup pruning operation is currently in progress."},
                status=status.HTTP_409_CONFLICT,
            )
        try:
            policy = _get_retention_policy()
            plan = _compute_retention_plan(policy["keep_count"], policy["min_age_hours"])
            eligible = plan["predicted_deletions"]

            if dry_run:
                _log_backup_audit(
                    request,
                    action=f"Backup retention dry-run preview ({len(eligible)} eligible for pruning)",
                    object_id="backup_retention_dry_run",
                    outcome="success",
                    details={"predicted": [d["backup_id"] for d in eligible]},
                )
                return Response({
                    "dry_run": True,
                    "deleted_count": 0,
                    "predicted_deletions": [{k: v for k, v in d.items() if k != "path"} for d in eligible],
                    "verified_count": plan["verified_count"],
                    "unverified_count": plan["unverified_count"],
                    "message": f"Dry-run preview: {len(eligible)} verified backup(s) eligible for pruning.",
                })

            if not confirm_prune:
                return Response(
                    {"error": "Explicit confirm_prune=true is required to delete backups."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            root = get_default_backup_root()
            deleted_ids = []
            for item in eligible:
                bdir = item["path"]
                if bdir.is_symlink() or bdir.resolve().parent != root or not SAFE_BACKUP_ID_RE.match(bdir.name):
                    continue
                shutil.rmtree(bdir)
                deleted_ids.append(bdir.name)
                _log_backup_audit(
                    request,
                    action="Pruned expired verified backup per retention policy",
                    object_id=bdir.name,
                    outcome="success",
                    details={"keep_count": policy["keep_count"]},
                )

            now_iso = timezone.now().isoformat()
            result_summary = f"Pruned {len(deleted_ids)} verified backup(s); kept {min(plan['verified_count'], policy['keep_count'])}."
            PlatformSetting.objects.update_or_create(
                key="backup_retention_last_pruned_at",
                defaults={"value": now_iso, "updated_by": request.user},
            )
            PlatformSetting.objects.update_or_create(
                key="backup_retention_last_result",
                defaults={"value": result_summary, "updated_by": request.user},
            )
            return Response({
                "dry_run": False,
                "deleted_count": len(deleted_ids),
                "deleted_ids": deleted_ids,
                "message": result_summary,
            })
        finally:
            _PRUNE_LOCK.release()
