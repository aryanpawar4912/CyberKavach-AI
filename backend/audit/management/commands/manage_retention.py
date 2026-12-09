import json
from django.core.management.base import BaseCommand, CommandError

from audit.retention_service import run_retention


class Command(BaseCommand):
    help = "Evaluate (dry-run) or execute configurable data retention cleanup safely."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            default=False,
            help="Report eligible and protected records without deleting anything (default).",
        )
        parser.add_argument(
            "--execute",
            action="store_true",
            default=False,
            help="Explicitly execute eligible deletions (requires --confirm-cleanup).",
        )
        parser.add_argument(
            "--confirm-cleanup",
            action="store_true",
            default=False,
            help="Required safety flag when --execute is specified.",
        )

    def handle(self, *args, **options):
        execute = bool(options["execute"])
        if execute and not options["confirm_cleanup"]:
            raise CommandError("Refusing to execute retention cleanup without --confirm-cleanup.")

        summary = run_retention(execute=execute, actor_username="manage_retention_cli")
        self.stdout.write(json.dumps(summary, indent=2))
