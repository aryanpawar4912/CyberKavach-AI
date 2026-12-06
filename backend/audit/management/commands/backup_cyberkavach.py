from pathlib import Path
from django.core.management.base import BaseCommand, CommandError

from audit.backup_service import BackupError, create_backup


class Command(BaseCommand):
    help = "Create a consistent database and artifact backup with SHA-256 manifest verification."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output-dir",
            type=str,
            default=None,
            help="Destination directory outside source control (defaults to CYBERKAVACH_BACKUP_DIR or ~/.cyberkavach_backups).",
        )
        parser.add_argument(
            "--db-only",
            action="store_true",
            help="Back up only the database without model/media artifacts.",
        )

    def handle(self, *args, **options):
        out = Path(options["output_dir"]) if options["output_dir"] else None
        try:
            result = create_backup(output_dir=out, include_artifacts=not options["db_only"])
        except BackupError as exc:
            raise CommandError(str(exc)) from exc

        self.stdout.write(
            self.style.SUCCESS(
                f"Backup created and verified: {result['backup_dir']} "
                f"(db_type={result['database_type']}, files={result['file_count']}, "
                f"db_sha256={result['database_sha256']})"
            )
        )
