from django.conf import settings
from django.db import models


class HalalModeChange(models.Model):
    """Every time a user switches halal mode on or off (audit trail)."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="halal_changes")
    enabled = models.BooleanField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.email} {'on' if self.enabled else 'off'} {self.created_at:%Y-%m-%d}"
