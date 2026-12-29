"""
MyFund merch: T-shirts delivered by courier (Shipbubble) from the Fairview office.

1. Quote: the user picks colour + size and enters an address; we check the
   address with Shipbubble and price delivery from Fairview. This creates a
   MerchOrder in "awaiting_payment".
2. Pay: from the MyFund wallet (instant) or by Paystack (card/transfer).
   Paystack references start with "MFMERCH-" so the main webhook hands them
   here instead of treating them as savings (see views.paystack_webhook_processing).
3. Paid -> "preparing": the team packs it and runs the admin action
   "Packed - book courier", which re-prices for today and books the rider.
4. Courier updates (webhook, or polling when the app opens the screen)
   move it along: booked -> picked up -> on its way -> delivered, with a
   MyFund push at each step. Home shows a tracker while one is open.

Free shirts: ambassadors (any cohort, active or graduated) and first-time
Top Savers get ONE free shirt; they still pay the delivery fee.

Until SHIPBUBBLE_API_KEY (MyFund's own account) is set, `enabled` is false
and the app hides the entry points.

GET  /api/merch/                          -> catalogue, free eligibility, orders
POST /api/merch/quote/                    -> {variant, size, name, phone, address} -> order to pay
POST /api/merch/orders/<id>/pay/          -> {method: wallet|card}
POST /api/merch/orders/<id>/verify/       -> confirm a Paystack payment
POST /api/merch/shipbubble-webhook/       -> courier status (signed)
"""
import datetime
import json
import logging
import secrets
from decimal import Decimal

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from . import places, shipbubble
from .merch_models import MerchOrder

logger = logging.getLogger(__name__)

REFERENCE_PREFIX = "MFMERCH-"
QUOTE_TTL = datetime.timedelta(days=6)  # Shipbubble's request_token lasts 7
SYNC_EVERY = datetime.timedelta(minutes=2)

PICKUP_NAME = "MyFund"
PICKUP_ADDRESS = "Suite A2, Fairview Estate, Odo Eran, Lasu-Isheri Road, Igando, Lagos"
PICKUP_LABEL = "MyFund, Fairview Estate, Isheri/LASU Road, Lagos"

VARIANT_COLOURS = {"white": "#FFFFFF", "black": "#111111", "purple": "#4C28BC"}

COURIER_STATUS = {
    "pending": "booked",
    "confirmed": "booked",
    "picked_up": "picked_up",
    "in_transit": "in_transit",
    "completed": "delivered",
    "delivered": "delivered",
}
STAMP_FIELD = {"booked": "booked_at", "picked_up": "picked_up_at",
               "in_transit": "in_transit_at", "delivered": "delivered_at"}
PUSH_COPY = {
    "preparing": ("Order received 👕", "Thanks! We're packing your MyFund T-shirt. We'll let you know when a rider picks it up."),
    "booked": ("Rider booked 🛵", "A rider has been booked to pick up your MyFund T-shirt from our office."),
    "picked_up": ("Your T-shirt is on its way 🛵", "The rider has picked up your MyFund T-shirt."),
    "in_transit": ("Almost there 📦", "Your MyFund T-shirt is on its way to you."),
    "delivered": ("Delivered ✅", "Your MyFund T-shirt has been delivered. Enjoy it, and tag us when you wear it! 💜"),
}


class MerchError(Exception):
    """User-facing message."""


# --- Eligibility -----------------------------------------------------------

def courier_ready() -> bool:
    if not shipbubble.is_configured():
        return False
    if shipbubble.is_sandbox() and not getattr(settings, "SHIPBUBBLE_ALLOW_SANDBOX", False):
        logger.warning("Shipbubble sandbox key on a live server - merch delivery is off until the live key is set.")
        return False
    return True


def _first_time_recognition(user):
    from .models import TopSaverRecognition
    return TopSaverRecognition.objects.filter(user=user, first_time_winner=True).order_by("-year", "-month").first()


def free_reason_for(user) -> str:
    """'ambassador', 'influencer', 'top_saver' or '' - one free shirt per person, ever."""
    if getattr(user, "free_shirt_given", False):
        return ""
    if MerchOrder.objects.filter(user=user).exclude(free_reason="").exclude(
            status__in=["awaiting_payment", "cancelled"]).exists():
        return ""
    if getattr(user, "ambassador_cohort_id", None):
        return "ambassador"
    if getattr(user, "is_influencer", False):
        return "influencer"
    if _first_time_recognition(user):
        return "top_saver"
    return ""


FREE_LABELS = {"ambassador": "Free for MyFund Ambassadors", "influencer": "Free for MyFund Influencers", "top_saver": "Free for first-time Top Savers"}


# --- Pickup address code (cached) ------------------------------------------

_pickup_code_cache = {}


def pickup_code() -> int:
    configured = getattr(settings, "MERCH_PICKUP_ADDRESS_CODE", "")
    if configured:
        return int(configured)
    key = settings.SHIPBUBBLE_API_KEY
    if key not in _pickup_code_cache:
        _pickup_code_cache[key] = shipbubble.validate_address(
            name=PICKUP_NAME, email=settings.SHIPBUBBLE_CONTACT_EMAIL,
            phone=settings.MERCH_PICKUP_PHONE, address=PICKUP_ADDRESS)
    return _pickup_code_cache[key]


def lagos_now():
    return timezone.localtime(timezone.now(), shipbubble.LAGOS)


def booking_pickup_date() -> str:
    """Same-day pickup if booked before 2pm Lagos time, else tomorrow."""
    now = lagos_now()
    day = now.date() if now.hour < 14 else now.date() + datetime.timedelta(days=1)
    return day.isoformat()


# --- Quote -----------------------------------------------------------------

def quote(user, *, variant, size, name, phone, address, lat=None, lng=None) -> MerchOrder:
    if variant not in MerchOrder.PRICES:
        raise MerchError("Choose a T-shirt colour.")
    if size not in dict(MerchOrder.SIZES):
        raise MerchError("Choose a T-shirt size.")
    name, phone, address = (name or "").strip(), (phone or "").strip(), (address or "").strip()
    if not (name and phone and address):
        raise MerchError("Add your name, phone number and delivery address.")
    if not courier_ready():
        raise MerchError("T-shirt delivery isn't available yet. Please check back soon.")
    try:
        receiver = shipbubble.validate_address(name=name, email=user.email, phone=phone,
                                               address=address, lat=lat, lng=lng)
    except shipbubble.ShipbubbleError as exc:
        text = str(exc).lower()
        if "phone" in text:
            raise MerchError("Check your phone number - the rider will call it.") from exc
        if "name" in text:
            raise MerchError("Enter your full name (first and last) for the delivery.") from exc
        raise MerchError("We couldn't find that address. Add the house number, street, area and state.") from exc

    unit_price = MerchOrder.PRICES[variant]
    reason = free_reason_for(user)
    shirt_total = Decimal("0.00") if reason else unit_price
    items, dims = shipbubble.package_for_shirts(f"{variant} {size}", 1, unit_price)
    pickup_date = (lagos_now().date() + datetime.timedelta(days=1)).isoformat()
    try:
        token, rates = shipbubble.fetch_rates(sender_code=pickup_code(), receiver_code=receiver,
                                              pickup_date=pickup_date, package_items=items,
                                              package_dimension=dims)
    except shipbubble.ShipbubbleError as exc:
        raise MerchError(f"We couldn't price delivery to that address. ({exc})") from exc
    rate = shipbubble.choose_rate(rates)
    if not rate or not token:
        raise MerchError("Delivery isn't available to that address yet.")
    fee = shipbubble.customer_fee(rate)
    # Drop this user's earlier unpaid quotes so only one is ever payable.
    MerchOrder.objects.filter(user=user, status="awaiting_payment").update(
        status="cancelled", cancelled_at=timezone.now())
    return MerchOrder.objects.create(
        user=user, variant=variant, size=size, quantity=1, unit_price=unit_price,
        shirt_total=shirt_total, free_reason=reason, delivery_fee=fee, total=shirt_total + fee,
        recipient_name=name[:120], recipient_phone=phone[:32], address=address,
        receiver_code=receiver, request_token=token, courier_id=rate.courier_id,
        service_code=rate.service_code, courier_name=rate.courier_name, courier_cost=rate.cost,
        delivery_eta=rate.delivery_eta[:80], quote_expires_at=timezone.now() + QUOTE_TTL,
        top_saver_recognition=_first_time_recognition(user) if reason == "top_saver" else None,
    )


# --- Payment ---------------------------------------------------------------

def _payable(order: MerchOrder):
    if order.status != "awaiting_payment":
        raise MerchError("This order has already been paid or cancelled.")
    if order.quote_expires_at and order.quote_expires_at < timezone.now():
        raise MerchError("This delivery price has expired. Please get a new quote.")
    # Free shirt was claimed elsewhere since the quote.
    if order.free_reason and free_reason_for(order.user) != order.free_reason:
        raise MerchError("Your free T-shirt has already been claimed. Please get a new quote.")


def pay_with_wallet(order: MerchOrder) -> MerchOrder:
    from .models import CustomUser, Transaction
    with transaction.atomic():
        order = MerchOrder.objects.select_for_update().get(pk=order.pk)
        _payable(order)
        user = CustomUser.objects.select_for_update().get(pk=order.user_id)
        if user.wallet < order.total:
            raise MerchError(f"Your wallet balance (₦{user.wallet:,.2f}) is less than ₦{order.total:,.2f}. "
                             "Top up your wallet or pay by card.")
        user.wallet -= order.total
        user.save(update_fields=["wallet"])
        Transaction.objects.create(
            user=user, transaction_type="debit", amount=order.total, service_charge=Decimal("0"),
            status="confirmed", source="WALLET", description=_description(order),
        )
        order.payment_method = "wallet"
        _mark_paid(order)
    return order


def _description(order: MerchOrder) -> str:
    what = f"MyFund T-shirt ({order.get_variant_display()}, {order.size})"
    return f"{what} - delivery" if order.free_reason else what


def start_card_payment(order: MerchOrder) -> dict:
    with transaction.atomic():
        order = MerchOrder.objects.select_for_update().get(pk=order.pk)
        _payable(order)
        reference = f"{REFERENCE_PREFIX}{order.pk}-{secrets.token_hex(4)}"
        order.paystack_reference = reference
        order.payment_method = "card"
        order.save(update_fields=["paystack_reference", "payment_method"])
    try:
        resp = requests.post(
            "https://api.paystack.co/transaction/initialize",
            json={
                "email": order.user.email,
                "amount": int(order.total * 100),
                "reference": reference,
                "channels": ["card", "bank_transfer", "ussd"],
                "metadata": {"user_id": order.user_id, "transaction_type": "merch", "merch_order_id": order.pk},
            },
            headers={"Authorization": f"Bearer {settings.PAYSTACK_SECRET_KEY}", "Content-Type": "application/json"},
            timeout=30,
        )
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.warning("Merch %s: Paystack initialize failed: %s", order.pk, exc)
        raise MerchError("We couldn't start the payment. Please try again.") from exc
    if not data.get("status"):
        raise MerchError(data.get("message") or "We couldn't start the payment. Please try again.")
    return {"authorization_url": data["data"]["authorization_url"], "reference": reference}


def confirm_paystack(reference: str, amount_kobo: int | None = None, verify: bool = False) -> MerchOrder | None:
    """Mark the order paid once Paystack confirms it (webhook or app verify).
    Idempotent. With verify=True the charge is looked up on Paystack first."""
    if not str(reference or "").startswith(REFERENCE_PREFIX):
        return None
    if verify:
        try:
            data = requests.get(f"https://api.paystack.co/transaction/verify/{reference}",
                                headers={"Authorization": f"Bearer {settings.PAYSTACK_SECRET_KEY}"},
                                timeout=30).json()
        except (requests.RequestException, ValueError):
            return None
        tx = data.get("data") or {}
        if not data.get("status") or tx.get("status") != "success":
            return None
        amount_kobo = tx.get("amount")
    from .models import Transaction
    with transaction.atomic():
        order = MerchOrder.objects.select_for_update().filter(paystack_reference=reference).first()
        if not order:
            logger.warning("Merch payment %s has no order", reference)
            return None
        if order.status != "awaiting_payment":
            return order
        if amount_kobo is not None and int(amount_kobo) < int(order.total * 100):
            logger.warning("Merch %s: paid %s kobo, expected %s", order.pk, amount_kobo, order.total)
            _admin_alert(order, "Underpaid merch order", f"Paystack {reference} paid {int(amount_kobo) / 100}, order total {order.total}.")
            return order
        Transaction.objects.create(
            user=order.user, transaction_type="debit", amount=order.total, service_charge=Decimal("0"),
            status="confirmed", source="CARD", description=_description(order) + " (Card)",
            transaction_id=reference,
        )
        _mark_paid(order)
    return order


def _mark_paid(order: MerchOrder):
    order.paid_at = timezone.now()
    order.status = "preparing"
    order.save()
    if order.free_reason == "top_saver" and order.top_saver_recognition_id:
        from .models import TopSaverRecognition
        TopSaverRecognition.objects.filter(pk=order.top_saver_recognition_id).update(
            shirt_size=order.size, delivery_address=order.address[:1000],
            delivery_phone=order.recipient_phone[:30], delivery_cost_acknowledged=True)
    pk = order.pk
    transaction.on_commit(lambda: _notify(pk))
    transaction.on_commit(lambda: _admin_new_order(pk))


# --- Courier ---------------------------------------------------------------

def book_courier(order: MerchOrder) -> MerchOrder:
    """Team has packed it: re-price for today and book the rider."""
    if order.status != "preparing":
        raise MerchError(f"Order #{order.pk} isn't waiting to be packed (it's {order.get_status_display()}).")
    if not courier_ready():
        raise MerchError("Courier booking isn't available yet (MyFund's Shipbubble key isn't set).")
    try:
        items, dims = shipbubble.package_for_shirts(f"{order.variant} {order.size}", order.quantity, order.unit_price)
        token, rates = shipbubble.fetch_rates(sender_code=pickup_code(), receiver_code=order.receiver_code,
                                              pickup_date=booking_pickup_date(), package_items=items,
                                              package_dimension=dims)
        rate = shipbubble.choose_rate(rates, prefer_courier_id=order.courier_id)
        if not rate or not token:
            raise shipbubble.ShipbubbleError("no courier available for this route")
        label = shipbubble.create_shipment(request_token=token, rate=rate)
    except shipbubble.ShipbubbleError as exc:
        logger.warning("Merch %s: booking failed: %s", order.pk, exc)
        raise MerchError(f"Couldn't book a rider for order #{order.pk}: {exc}") from exc
    courier = label.get("courier") or {}
    order.shipment_id = str(label.get("order_id") or "")
    order.courier_name = courier.get("name") or rate.courier_name
    order.tracking_url = (label.get("tracking_url") or "")[:500]
    order.courier_cost = Decimal(str((label.get("payment") or {}).get("shipping_fee") or rate.cost))
    order.delivery_eta = (rate.delivery_eta or order.delivery_eta)[:80]
    order.courier_status = str(label.get("status") or "pending")[:32]
    order.synced_at = timezone.now()
    _move(order, "booked")
    return order


def mark_delivered_by_hand(order: MerchOrder) -> MerchOrder:
    if order.status not in MerchOrder.OPEN:
        raise MerchError(f"Order #{order.pk} is {order.get_status_display()}.")
    _move(order, "delivered")
    return order


def cancel_and_refund(order: MerchOrder, reason: str = "") -> MerchOrder:
    """Cancel before a rider is booked; any payment goes back to the wallet."""
    from .models import CustomUser, Transaction
    with transaction.atomic():
        order = MerchOrder.objects.select_for_update().get(pk=order.pk)
        if order.status not in {"awaiting_payment", "preparing"}:
            raise MerchError(f"Order #{order.pk} can't be cancelled once a rider is booked.")
        if order.status == "preparing":
            user = CustomUser.objects.select_for_update().get(pk=order.user_id)
            user.wallet += order.total
            user.save(update_fields=["wallet"])
            Transaction.objects.create(
                user=user, transaction_type="credit", amount=order.total, service_charge=Decimal("0"),
                status="confirmed", source="WALLET", description="Refund: " + _description(order),
            )
        order.status = "cancelled"
        order.cancelled_at = timezone.now()
        if reason:
            order.staff_note = (order.staff_note + "\n" + reason).strip()
        order.save()
    return order


def apply_courier_update(order: MerchOrder, payload: dict) -> bool:
    raw = str(payload.get("status") or "").lower()
    if payload.get("tracking_url"):
        order.tracking_url = str(payload["tracking_url"])[:500]
    rider = (payload.get("courier") or {}).get("rider_info") or {}
    if isinstance(rider, dict):
        order.rider_name = (rider.get("name") or order.rider_name or "")[:120]
        order.rider_phone = (rider.get("phone") or rider.get("phone_number") or order.rider_phone or "")[:32]
    order.courier_status = raw[:32]
    order.synced_at = timezone.now()
    if payload.get("delivery_eta"):
        order.delivery_eta = str(payload["delivery_eta"])[:80]
    if raw == "cancelled" and order.is_open:
        # Courier dropped it: back to "to pack" so the team can book again.
        old = order.shipment_id
        order.status = "preparing"
        order.shipment_id = order.tracking_url = order.rider_name = order.rider_phone = ""
        order.booked_at = None
        order.save()
        _admin_alert(order, "Courier cancelled a merch pickup", f"Shipment {old} was cancelled - book again in admin.")
        return True
    target = COURIER_STATUS.get(raw)
    if not target or not order.is_open or MerchOrder.FLOW.index(target) <= MerchOrder.FLOW.index(order.status):
        order.save()
        return False
    _move(order, target)
    return True


def sync_open(orders) -> None:
    if not courier_ready():
        return
    stale = timezone.now() - SYNC_EVERY
    due = [o for o in orders if o.shipment_id and o.is_open and (not o.synced_at or o.synced_at < stale)]
    if not due:
        return
    try:
        rows = shipbubble.get_shipments([o.shipment_id for o in due])
    except shipbubble.ShipbubbleError:
        return
    by_id = {str(r.get("order_id")): r for r in rows}
    for order in due:
        row = by_id.get(order.shipment_id)
        with transaction.atomic():
            if row:
                apply_courier_update(order, row)
            else:
                MerchOrder.objects.filter(pk=order.pk).update(synced_at=timezone.now())


def _move(order: MerchOrder, status: str):
    order.status = status
    field = STAMP_FIELD.get(status)
    if field and not getattr(order, field):
        setattr(order, field, timezone.now())
    order.save()
    pk = order.pk
    transaction.on_commit(lambda: _notify(pk))


# --- Notifications ---------------------------------------------------------

def _notify(order_id):
    from .utils import send_push_notification
    order = MerchOrder.objects.select_related("user").filter(pk=order_id).first()
    if not order or order.status not in PUSH_COPY:
        return
    title, body = PUSH_COPY[order.status]
    try:
        send_push_notification(user=order.user, title=title, message=body,
                               data={"deep_link": {"screen": "Merch"}, "merch_order_id": order.pk, "status": order.status},
                               notif_type="SYSTEM")
    except Exception:  # never block an order on a push
        logger.exception("Merch %s: push failed", order_id)


def _admin_new_order(order_id):
    order = MerchOrder.objects.select_related("user").filter(pk=order_id).first()
    if order:
        _admin_alert(order, "New MyFund T-shirt order 👕",
                     f"{order.user.first_name} {order.user.last_name} ({order.user.email}) - "
                     f"{order.get_variant_display()} {order.size}"
                     f"{' (FREE: ' + order.get_free_reason_display() + ')' if order.free_reason else ''}.<br>"
                     f"Deliver to: {order.recipient_name}, {order.recipient_phone}, {order.address}<br><br>"
                     "Pack it, then tap <b>Book rider</b> on it in the app's Admin → Requests → T-shirts "
                     "(or Django admin → Merch orders → <b>Packed - book courier</b>).")
        _admin_push(order)


def _admin_push(order):
    """Tell the people who approve Requests (Tolulope, Janet) to pack it."""
    try:
        from .utils import get_request_notify_users, send_push_notification
        free = f" (free: {order.get_free_reason_display()})" if order.free_reason else ""
        msg = (f"{order.user.first_name} {order.user.last_name} ordered a {order.get_variant_display()} "
               f"T-shirt, size {order.size}{free}. Pack it, then tap Book rider in Requests.")
        data = {
            "type": "admin_merch_order", "order_id": str(order.pk), "category": "ADMIN_MERCH",
            "deep_link": {"screen": "Admin", "screen_params": {
                "screen": "AdminRequestsTab", "params": {"kind": "merch", "request_id": str(order.pk)}}},
        }
        for admin_user in get_request_notify_users():
            if getattr(admin_user, "expo_push_tokens", None):
                send_push_notification(user=admin_user, title="👕 New T-shirt order to pack",
                                       message=msg, data=data, notif_type="ADMIN_ALERT")
    except Exception:
        logger.exception("Merch %s: admin push failed", order.pk)


def _admin_alert(order, title, body):
    try:
        from .utils import send_transactional_email
        send_transactional_email(subject=f"[Merch] {title} (#{order.pk})", message=body,
                                 from_email="MyFund <info@myfundmobile.com>",
                                 recipient_list=["info@myfundmobile.com"])
    except Exception:
        logger.exception("Merch %s: admin alert failed", order.pk)


# --- Serialisers -----------------------------------------------------------

def serialize(order: MerchOrder) -> dict:
    return {
        "id": order.pk, "variant": order.variant, "variant_label": order.get_variant_display(),
        "size": order.size, "unit_price": order.unit_price, "shirt_total": order.shirt_total,
        "free_reason": order.free_reason, "free_label": FREE_LABELS.get(order.free_reason, ""),
        "delivery_fee": order.delivery_fee, "total": order.total,
        "status": order.status, "status_label": order.get_status_display(),
        "recipient_name": order.recipient_name, "recipient_phone": order.recipient_phone,
        "address": order.address, "delivery_eta": order.delivery_eta,
        "tracking_url": order.tracking_url, "rider_name": order.rider_name, "rider_phone": order.rider_phone,
        "payment_method": order.payment_method, "created_at": order.created_at, "paid_at": order.paid_at,
        "booked_at": order.booked_at, "picked_up_at": order.picked_up_at,
        "can_cancel": order.status == "preparing",
        "in_transit_at": order.in_transit_at, "delivered_at": order.delivered_at,
    }


# --- Views -----------------------------------------------------------------

@api_view(["GET"])
@permission_classes([IsAuthenticated])
def merch_home(request):
    user = request.user
    orders = list(MerchOrder.objects.filter(user=user).exclude(status__in=["awaiting_payment", "cancelled"])[:10])
    sync_open(orders)
    reason = free_reason_for(user)
    active = next((o for o in orders if o.is_open), None)
    return Response({
        "enabled": courier_ready(),
        "variants": [{"key": k, "label": label, "price": MerchOrder.PRICES[k], "colour": VARIANT_COLOURS[k]}
                     for k, label in MerchOrder.VARIANTS],
        "sizes": [s for s, _ in MerchOrder.SIZES],
        "free": {"eligible": bool(reason), "reason": reason, "label": FREE_LABELS.get(reason, "")},
        "wallet": user.wallet,
        "pickup": PICKUP_LABEL,
        "saved_address": saved_address_for(user),
        "address_search": places.is_configured(),
        "active": serialize(active) if active else None,
        "orders": [serialize(o) for o in orders],
    })


def saved_address_for(user) -> str:
    """Prefill for the delivery box: the address of their last shirt order,
    else the home address from their KYC. They can change it."""
    last = (MerchOrder.objects.filter(user=user).exclude(address="")
            .order_by("-id").values_list("address", flat=True).first())
    if last:
        return last
    kyc = (getattr(user, "address", "") or "").strip()
    return "" if kyc.lower() in ("", "enter address") else kyc


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def merch_address_suggest(request):
    try:
        results = places.suggest(request.query_params.get("q", ""), request.query_params.get("session", ""))
    except places.PlacesError as exc:
        return Response({"error": str(exc), "results": []}, status=503)
    return Response({"results": results})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def merch_address_place(request, place_id):
    try:
        return Response(places.place(place_id, request.query_params.get("session", "")))
    except places.PlacesError as exc:
        return Response({"error": str(exc)}, status=503)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def merch_quote(request):
    d = request.data
    try:
        order = quote(request.user, variant=d.get("variant"), size=d.get("size"), name=d.get("name"),
                      phone=d.get("phone"), address=d.get("address"), lat=d.get("lat"), lng=d.get("lng"))
    except MerchError as exc:
        return Response({"error": str(exc)}, status=400)
    return Response({"order": serialize(order), "wallet": request.user.wallet})


def _own_order(request, pk):
    return MerchOrder.objects.filter(pk=pk, user=request.user).first()


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def merch_pay(request, pk):
    order = _own_order(request, pk)
    if not order:
        return Response({"error": "Order not found."}, status=404)
    method = request.data.get("method")
    try:
        if method == "wallet":
            order = pay_with_wallet(order)
            return Response({"order": serialize(order)})
        if method == "card":
            return Response(start_card_payment(order))
    except MerchError as exc:
        return Response({"error": str(exc)}, status=400)
    return Response({"error": "Choose wallet or card."}, status=400)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def merch_verify(request, pk):
    order = _own_order(request, pk)
    if not order:
        return Response({"error": "Order not found."}, status=404)
    if order.status == "awaiting_payment" and order.paystack_reference:
        order = confirm_paystack(order.paystack_reference, verify=True) or order
    order.refresh_from_db()
    return Response({"order": serialize(order), "paid": order.status != "awaiting_payment"})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def merch_cancel(request, pk):
    """The buyer cancels while it's still being packed; the money goes back to their wallet."""
    order = _own_order(request, pk)
    if not order:
        return Response({"error": "Order not found."}, status=404)
    if order.status != "preparing":
        return Response({"error": "This order can't be cancelled now - a rider has already been booked."}, status=400)
    try:
        order = cancel_and_refund(order, "Cancelled by the customer in the app.")
    except MerchError as exc:
        return Response({"error": str(exc)}, status=400)
    transaction.on_commit(lambda: _admin_cancelled(order.pk))
    return Response({"order": serialize(order)})


def _admin_cancelled(order_id):
    order = MerchOrder.objects.select_related("user").filter(pk=order_id).first()
    if not order:
        return
    try:
        from .utils import get_request_notify_users, send_push_notification
        msg = (f"{order.user.first_name} {order.user.last_name} cancelled their {order.get_variant_display()} "
               f"T-shirt order (size {order.size}). It's been refunded to their wallet - no need to pack it.")
        for admin_user in get_request_notify_users():
            if getattr(admin_user, "expo_push_tokens", None):
                send_push_notification(user=admin_user, title="👕 T-shirt order cancelled", message=msg,
                                       data={"type": "admin_merch_cancelled", "order_id": str(order.pk)},
                                       notif_type="ADMIN_ALERT")
    except Exception:
        logger.exception("Merch %s: cancel push failed", order.pk)


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def merch_shipbubble_webhook(request):
    raw = request.body
    if not shipbubble.signature_is_valid(raw, request.headers.get("x-ship-signature", "")):
        return Response({"error": "bad signature"}, status=401)
    try:
        payload = json.loads(raw or b"{}")
    except ValueError:
        return Response({"error": "bad body"}, status=400)
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    order_id = str(data.get("order_id") or "")
    with transaction.atomic():
        order = MerchOrder.objects.select_for_update().filter(shipment_id=order_id).first() if order_id else None
        if order:
            apply_courier_update(order, data)
    return Response({"ok": True})
