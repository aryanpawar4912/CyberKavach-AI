from pathlib import Path
from django.core.management.base import BaseCommand, CommandError

from audit.backup_service import (
    BackupError,
    restore_isolated_postgresql_backup,
    restore_isolated_sqlite_backup,
    verify_backup_manifest,
)


class Command(BaseCommand):
    help = "Verify a CyberKavach backup manifest and perform an isolated SQLite or PostgreSQL recovery test."

    def add_arguments(self, parser):
        parser.add_argument("backup_dir", type=str, help="Path to the backup directory containing manifest.json.")
        parser.add_argument(
            "--target-db-path",
            type=str,
            default=None,
            help="Optional isolated destination SQLite file path (never the active DB).",
        )
        parser.add_argument(
            "--pg-target-db",
            type=str,
            default=None,
            help="Explicit isolated destination PostgreSQL database name for PostgreSQL backups.",
        )

    def handle(self, *args, **options):
        bdir = Path(options["backup_dir"])
        try:
            manifest = verify_backup_manifest(bdir)
            db_type = manifest.get("database_type")
            if db_type == "postgresql":
                res = restore_isolated_postgresql_backup(
                    bdir,
                    target_dbname=options["pg_target_db"] or "",
                )
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Isolated PostgreSQL recovery verified: {res['restored_dbname']} "
                        f"(tables={res['table_count']})"
                    )
                )
            else:
                target = Path(options["target_db_path"]) if options["target_db_path"] else None
                res = restore_isolated_sqlite_backup(bdir, target_db_path=target)
                self.stdout.write(
                    self.style.SUCCESS(
                        f"Isolated recovery verified: {res['restored_db_path']} "
                        f"(integrity={res['integrity_check']}, tables={res['table_count']})"
                    )
                )
        except BackupError as exc:
            raise CommandError(str(exc)) from exc
