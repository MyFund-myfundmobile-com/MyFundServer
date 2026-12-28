from decimal import Decimal

from django.conf import settings
from django.db import models


class MerchOrder(models.Model):
    """One MyFund T-shirt delivered by courier from the Fairview office.

    Paid shirts: white/black ₦6,000, purple ₦5,000. Ambassadors (active and
    graduated) and first-time Top Savers get one shirt free and pay only the
    delivery fee. See authentication.merch for the flow.
    """

    class Status(models.TextChoices):
        AWAITING_PAYMENT = "awaiting_payment", "Awaiting payment"
        PREPARING = "preparing", "Paid - to pack"
        BOOKED = "booked", "Rider booked"
        PICKED_UP = "picked_up", "Picked up"
        IN_TRANSIT = "in_transit", "On its way"
        DELIVERED = "delivered", "Delivered"
        CANCELLED = "cancelled", "Cancelled"

    FLOW = ["preparing", "booked", "picked_up", "in_transit", "delivered"]
    OPEN = {"preparing", "booked", "picked_up", "in_transit"}

    VARIANTS = [("white", "White"), ("black", "Black"), ("purple", "Purple")]
    PRICES = {"white": Decimal("6000"), "black": Decimal("6000"), "purple": Decimal("5000")}
    SIZES = [(s, s) for s in ("XS", "S", "M", "L", "XL", "2XL", "3XL")]
    FREE_REASONS = [("", "Paid"), ("ambassador", "Ambassador"), ("influencer", "Influencer"), ("top_saver", "First-time Top Saver")]
    PAYMENT_METHODS = [("wallet", "MyFund wallet"), ("card", "Card / transfer (Paystack)")]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="merch_orders")
    variant = models.CharField(max_length=10, choices=VARIANTS)
    size = models.CharField(max_length=4, choices=SIZES)
    quantity = models.PositiveSmallIntegerField(default=1)
    unit_price = models.DecimalField(max_digits=10, decimal_places=2)
    shirt_total = models.DecimalField(max_digits=10, decimal_places=2)
    free_reason = models.CharField(max_length=12, choices=FREE_REASONS, blank=True, default="")
    delivery_fee = models.DecimalField(max_digits=10, decimal_places=2)
    total = models.DecimalField(max_digits=10, decimal_places=2)

    payment_method = models.CharField(max_length=8, choices=PAYMENT_METHODS, blank=True, default="")
    paystack_reference = models.CharField(max_length=80, blank=True, default="", db_index=True)
    paid_at = models.DateTimeField(null=True, blank=True)

    recipient_name = models.CharField(max_length=120)
    recipient_phone = models.CharField(max_length=32)
    address = models.TextField()
    receiver_code = models.BigIntegerField(null=True, blank=True)
    request_token = models.CharField(max_length=200, blank=True, default="")
    courier_id = models.CharField(max_length=40, blank=True, default="")
    service_code = models.CharField(max_length=60, blank=True, default="")
    courier_name = models.CharField(max_length=120, blank=True, default="")
    courier_cost = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    delivery_eta = models.CharField(max_length=80, blank=True, default="")
    quote_expires_at = models.DateTimeField(null=True, blank=True)

    status = models.CharField(max_length=20, choices=Status.choices, default=Status.AWAITING_PAYMENT, db_index=True)
    shipment_id = models.CharField(max_length=60, blank=True, default="", db_index=True)
    tracking_url = models.CharField(max_length=500, blank=True, default="")
    rider_name = models.CharField(max_length=120, blank=True, default="")
    rider_phone = models.CharField(max_length=32, blank=True, default="")
    courier_status = models.CharField(max_length=32, blank=True, default="")
    synced_at = models.DateTimeField(null=True, blank=True)
    staff_note = models.TextField(blank=True, default="")

    top_saver_recognition = models.ForeignKey(
        "authentication.TopSaverRecognition", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="merch_orders")

    created_at = models.DateTimeField(auto_now_add=True)
    booked_at = models.DateTimeField(null=True, blank=True)
    picked_up_at = models.DateTimeField(null=True, blank=True)
    in_transit_at = models.DateTimeField(null=True, blank=True)
    delivered_at = models.DateTimeField(null=True, blank=True)
    cancelled_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Merch order"

    def __str__(self):
        return f"#{self.pk} {self.get_variant_display()} {self.size} - {self.user} ({self.get_status_display()})"

    @property
    def is_open(self):
        return self.status in self.OPEN
