from django.core.management.base import BaseCommand, CommandError
from django.contrib.auth import get_user_model
from accounts.models import UserRole
from accounts.services import assign_user_role

User = get_user_model()


class Command(BaseCommand):
    help = 'Assign an authoritative application role to a CyberKavach AI user account.'

    def add_arguments(self, parser):
        parser.add_argument('username', type=str, help='Target username to assign role to.')
        parser.add_argument(
            'role',
            type=str,
            choices=[choice[0] for choice in UserRole.choices],
            help='Application role to assign (standard_user, investigator, administrator).'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='Administrative command line assignment',
            help='Documented reason for the role change (recorded in audit logs).'
        )
        parser.add_argument(
            '--actor-username',
            type=str,
            default=None,
            help='Username of the administrator authorizing the action (optional).'
        )
        parser.add_argument(
            '--confirm',
            action='store_true',
            help='Confirmation flag required to execute the role change.'
        )

    def handle(self, *args, **options):
        username = options['username'].strip()
        role = options['role'].strip()
        reason = options['reason'].strip()
        actor_username = options['actor_username']
        confirmed = options['confirm']

        if not confirmed:
            raise CommandError(
                "Execution refused: You must pass the --confirm flag to execute role assignment.\n"
                f"Example: python manage.py assign_cyberkavach_role {username} {role} --reason \"{reason}\" --confirm"
            )

        try:
            target_user = User.objects.get(username=username)
        except User.DoesNotExist:
            raise CommandError(f"User with username '{username}' does not exist.")

        actor = None
        if actor_username:
            try:
                actor = User.objects.get(username=actor_username)
            except User.DoesNotExist:
                raise CommandError(f"Actor user with username '{actor_username}' does not exist.")

        if role == UserRole.ADMINISTRATOR and actor and not actor.is_superuser:
            raise CommandError(
                f"Actor user '{actor_username}' is not a Django Superuser. "
                "Only an authorized Django Superuser can grant the Application Administrator role."
            )

        try:
            profile = assign_user_role(
                user=target_user,
                role=role,
                actor=actor,
                reason=reason,
            )
        except Exception as exc:
            raise CommandError(f"Failed to assign role: {exc}")

        self.stdout.write(
            self.style.SUCCESS(
                f"Successfully assigned role '{profile.role}' ({profile.get_role_display()}) "
                f"to user '{target_user.username}' (ID: {target_user.id}).\n"
                f"Token version incremented to: {profile.token_version}. Group synchronized."
            )
        )
