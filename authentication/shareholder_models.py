"""Shareholder access (board resolution, Dec 2026): a read-only role that
sees company-level figures and published reports - never individual
customers, wallets or operational tools. See shareholder_views.py."""
from django.conf import settings
from django.db import models
from django.utils import timezone


class Shareholder(models.Model):
    """Grants the shareholder dashboard to one account. Switch off
    (is_active) to remove access; the row is kept for the audit trail."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="shareholder")
    is_active = models.BooleanField(default=True)
    note = models.CharField(max_length=200, blank=True, help_text="e.g. board resolution reference.")
    granted_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.email} ({'active' if self.is_active else 'off'})"


class ShareholderReport(models.Model):
    """A report or update management publishes to shareholders. Drafts are
    never visible to them; publishing (admin action) notifies them."""

    class Category(models.TextChoices):
        PERFORMANCE = "performance", "Business performance"
        FINANCIAL = "financial", "Financial report"
        STRATEGIC = "strategic", "Strategic update"
        RESOLUTION = "resolution", "Board resolution"
        ANNOUNCEMENT = "announcement", "Announcement"

    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        PUBLISHED = "published", "Published"

    class ResolutionStatus(models.TextChoices):
        NA = "", "-"
        PENDING = "pending", "Pending"
        IN_PROGRESS = "in_progress", "In progress"
        DONE = "done", "Done"

    title = models.CharField(max_length=200)
    category = models.CharField(max_length=20, choices=Category.choices, default=Category.PERFORMANCE)
    period_label = models.CharField(max_length=40, blank=True, help_text='e.g. "December 2026", "Q4 2026", "FY 2026".')
    body = models.TextField(blank=True)
    document_url = models.URLField(blank=True, help_text="Optional link to the PDF (e.g. a Google Drive share link).")
    resolution_status = models.CharField(max_length=12, choices=ResolutionStatus.choices, blank=True, default="",
                                         help_text="For board resolutions only.")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.DRAFT)
    published_at = models.DateTimeField(null=True, blank=True)
    notified_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-published_at", "-created_at"]

    def publish(self):
        self.status = self.Status.PUBLISHED
        self.published_at = self.published_at or timezone.now()
        self.save(update_fields=["status", "published_at", "updated_at"])

    def __str__(self):
        return f"{self.title} [{self.get_status_display()}]"


class ShareholderAccessLog(models.Model):
    """One row per dashboard/report view by a shareholder (audit trail)."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    path = models.CharField(max_length=200)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
