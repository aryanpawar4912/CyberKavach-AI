from django.db.models.signals import post_save
from django.dispatch import receiver
from django.contrib.auth import get_user_model
from .models import UserProfile, UserRole
from .services import sync_user_group

User = get_user_model()


@receiver(post_save, sender=User)
def create_user_profile(sender, instance, created, **kwargs):
    """
    Ensures every User has a valid UserProfile and default group upon creation.
    Avoids signal loops and preserves existing profiles.
    """
    if created:
        profile, p_created = UserProfile.objects.get_or_create(
            user=instance,
            defaults={'role': UserRole.STANDARD_USER, 'token_version': 1}
        )
        sync_user_group(instance, profile.role)
