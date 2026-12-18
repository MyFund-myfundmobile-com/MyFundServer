# permissions.py
from rest_framework.permissions import BasePermission
from django.utils import timezone


class IsNotBannedUser(BasePermission):
    message = "Your account has been restricted."

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user and user.is_authenticated and user.is_active and not user.is_banned
        )


class CanLookupUsers(BasePermission):
    """Read-only customer lookup access, separate from broad staff admin."""

    message = "You do not have active access to the Users lookup."

    def has_permission(self, request, view):
        user = request.user
        if not user or not user.is_authenticated or not user.is_active:
            return False
        if user.is_staff:
            return True

        from .models import TemporaryAdminAccess
        return TemporaryAdminAccess.objects.filter(
            user=user,
            access_type=TemporaryAdminAccess.USERS_LOOKUP,
            expires_at__gt=timezone.now(),
        ).exists()
