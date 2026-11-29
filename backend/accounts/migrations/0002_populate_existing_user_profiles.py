from django.db import migrations


def populate_user_profiles_and_groups(apps, schema_editor):
    User = apps.get_model('auth', 'User')
    UserProfile = apps.get_model('accounts', 'UserProfile')
    Group = apps.get_model('auth', 'Group')

    # Ensure application role groups exist
    group_standard, _ = Group.objects.get_or_create(name='Standard Users')
    Group.objects.get_or_create(name='Security Investigators')
    Group.objects.get_or_create(name='CyberKavach Administrators')

    # Populate profiles for existing users
    for user in User.objects.all():
        profile, created = UserProfile.objects.get_or_create(
            user=user,
            defaults={
                'role': 'standard_user',
                'token_version': 1,
                'role_assignment_reason': 'Initial RBAC migration baseline default',
            }
        )
        if created:
            user.groups.add(group_standard)


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):

    dependencies = [
        ('accounts', '0001_initial'),
        ('auth', '0012_alter_user_first_name_max_length'),
    ]

    operations = [
        migrations.RunPython(populate_user_profiles_and_groups, reverse_code=noop_reverse),
    ]
