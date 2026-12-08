from django.conf import settings
from django.db import models


class OtherIncome(models.Model):
    """Money in that isn't revenue from the product: grants, prizes, etc.

    The finance report (finance_report.py) shows it below operating profit as
    "Other income", so grants never inflate revenue.
    """

    CATEGORY_CHOICES = [
        ("grant", "Grant"),
        ("prize", "Prize / award"),
        ("other", "Other income"),
    ]

    description = models.CharField(max_length=200, help_text="e.g. MTN grant, OCN tranche 2")
    source = models.CharField(max_length=120, blank=True, help_text="Who paid it, e.g. MTN Foundation")
    category = models.CharField(max_length=20, choices=CATEGORY_CHOICES, default="grant")
    amount = models.DecimalField(max_digits=14, decimal_places=2)
    date_received = models.DateField(help_text="Which day/month this income counts toward in the P&L.")
    notes = models.TextField(blank=True, default="")
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="added_other_income",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-date_received", "-id"]
        verbose_name_plural = "other income"

    def __str__(self):
        return f"{self.description} ({self.amount:,.2f}, {self.date_received})"
