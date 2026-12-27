"""
Thin client for Shipbubble (https://docs.shipbubble.com), the courier
aggregator MyFund uses to deliver merch (T-shirts) from the Fairview office.

Uses MyFund's own Shipbubble account (SHIPBUBBLE_API_KEY) - not ValuePlus's.
Customers never see Shipbubble or the courier's brand: we quote the fee in
the app, book the pickup when the team has packed the order, and relay
status changes as MyFund pushes (see authentication.merch).

Notes carried over from the ValuePlus integration:
- Cloudflare in front of the API rejects requests without a User-Agent
  (error 1010), so one is always sent.
- Webhooks are signed: x-ship-signature = HMAC-SHA512(raw body, API key).
- A one-word name is rejected with the same error as a bad address.
"""
import datetime
import hashlib
import hmac
import logging
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal

import requests
from django.conf import settings

logger = logging.getLogger(__name__)

TIMEOUT = 30
# A folded T-shirt in a mailer bag: ~0.3kg each.
SHIRT_DIMENSIONS_CM = {"length": 30, "width": 25, "height": 3}
SHIRT_WEIGHT_KG = Decimal("0.3")
# Shipbubble's "Light weight items" package category.
LIGHT_ITEMS_CATEGORY_ID = 20754594


class ShipbubbleError(Exception):
    """Shipbubble refused or failed. `message` is safe to show the user."""


@dataclass
class CourierRate:
    courier_id: str
    service_code: str
    courier_name: str
    service_type: str  # "pickup" (rider collects) or "dropoff"
    fee: Decimal  # rate_card_amount - what the customer is charged
    cost: Decimal  # total - what our wallet pays
    pickup_eta: str
    delivery_eta: str
    pickup_by: datetime.datetime | None = field(default=None)
    deliver_by: datetime.datetime | None = field(default=None)


LAGOS = datetime.timezone(datetime.timedelta(hours=1))


def parse_time(value) -> datetime.datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=LAGOS)


def is_configured() -> bool:
    return bool(getattr(settings, "SHIPBUBBLE_API_KEY", ""))


def is_sandbox() -> bool:
    return getattr(settings, "SHIPBUBBLE_API_KEY", "").startswith("sb_sandbox")


def _request(method: str, path: str, body: dict | None = None) -> dict:
    if not is_configured():
        raise ShipbubbleError("Delivery isn't set up yet.")
    try:
        response = requests.request(
            method,
            f"{settings.SHIPBUBBLE_BASE_URL.rstrip('/')}{path}",
            json=body,
            headers={
                "Authorization": f"Bearer {settings.SHIPBUBBLE_API_KEY}",
                "Accept": "application/json",
                "User-Agent": "MyFund/1.0",
            },
            timeout=TIMEOUT,
        )
    except requests.RequestException as exc:
        logger.warning("Shipbubble %s %s failed: %s", method, path, exc)
        raise ShipbubbleError("We couldn't reach our delivery partner. Please try again.") from exc
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    if response.status_code >= 400 or payload.get("status") not in (None, "success"):
        message = payload.get("message") or f"HTTP {response.status_code}"
        logger.warning("Shipbubble %s %s -> %s: %s", method, path, response.status_code, message)
        raise ShipbubbleError(str(message))
    return payload.get("data") or {}


def courier_name(name: str) -> str:
    name = " ".join((name or "").split())[:90]
    if not name:
        return "MyFund Customer"
    return name if " " in name else f"{name} MyFund"


def validate_address(*, name: str, email: str, phone: str, address: str,
                     lat: float | None = None, lng: float | None = None) -> int:
    """Shipbubble's address_code for a street address (Nigeria added when missing)."""
    address = ", ".join(p.strip() for p in address.replace("\n", ",").split(",") if p.strip())
    if "nigeria" not in address.lower():
        address = f"{address}, Nigeria"
    # Couriers get MyFund's email, never the customer's.
    body = {"name": courier_name(name), "email": settings.SHIPBUBBLE_CONTACT_EMAIL or email,
            "phone": phone, "address": address}
    if lat is not None and lng is not None:
        body.update(latitude=float(lat), longitude=float(lng))
    data = _request("POST", "/shipping/address/validate", body)
    code = data.get("address_code")
    if not code:
        raise ShipbubbleError("We couldn't find that address. Add the street, area and state.")
    return int(code)


def package_for_shirts(label: str, quantity: int, unit_value: Decimal) -> tuple[list[dict], dict]:
    items = [{
        "name": "MyFund T-shirt",
        "description": label[:200],
        "unit_weight": str(SHIRT_WEIGHT_KG),
        # Declared value for the courier; a free shirt still has a value.
        "unit_amount": str(unit_value if unit_value > 0 else Decimal("5000")),
        "quantity": str(quantity),
    }]
    dims = dict(SHIRT_DIMENSIONS_CM, height=SHIRT_DIMENSIONS_CM["height"] * max(quantity, 1))
    return items, dims


def fetch_rates(*, sender_code: int, receiver_code: int, pickup_date: str,
                package_items: list[dict], package_dimension: dict) -> tuple[str, list[CourierRate]]:
    data = _request("POST", "/shipping/fetch_rates", {
        "sender_address_code": sender_code,
        "reciever_address_code": receiver_code,  # sic - Shipbubble's spelling
        "pickup_date": pickup_date,
        "category_id": LIGHT_ITEMS_CATEGORY_ID,
        "package_items": package_items,
        "package_dimension": package_dimension,
    })
    rates = []
    for courier in data.get("couriers") or []:
        try:
            rates.append(CourierRate(
                courier_id=str(courier["courier_id"]),
                service_code=str(courier["service_code"]),
                courier_name=courier.get("courier_name") or "",
                service_type=courier.get("service_type") or "",
                fee=Decimal(str(courier.get("rate_card_amount") or courier["total"])),
                cost=Decimal(str(courier["total"])),
                pickup_eta=courier.get("pickup_eta") or "",
                delivery_eta=courier.get("delivery_eta") or "",
                pickup_by=parse_time(courier.get("pickup_eta_time")),
                deliver_by=parse_time(courier.get("delivery_eta_time")),
            ))
        except (KeyError, TypeError, ArithmeticError):
            logger.warning("Shipbubble rate skipped (unexpected shape): %s", courier)
    return data.get("request_token") or "", rates


def choose_rate(rates: list[CourierRate], prefer_courier_id: str = "") -> CourierRate | None:
    """Keep the quoted courier if still offered, else the cheapest that
    collects from us, else the cheapest at all."""
    if prefer_courier_id:
        for rate in rates:
            if rate.courier_id == prefer_courier_id:
                return rate
    pickup = [r for r in rates if r.service_type == "pickup"]
    pool = pickup or rates
    return min(pool, key=lambda r: r.cost) if pool else None


def customer_fee(rate: CourierRate) -> Decimal:
    """The courier's price rounded UP to the next ₦50."""
    return ((rate.fee / 50).to_integral_value(rounding=ROUND_CEILING) * 50).quantize(Decimal("0.01"))


def create_shipment(*, request_token: str, rate: CourierRate) -> dict:
    """Books the pickup (charged to MyFund's Shipbubble wallet)."""
    return _request("POST", "/shipping/labels", {
        "request_token": request_token,
        "service_code": rate.service_code,
        "courier_id": rate.courier_id,
    })


def get_shipments(order_ids: list[str]) -> list[dict]:
    if not order_ids:
        return []
    data = _request("GET", f"/shipping/labels/list/{','.join(order_ids[:50])}")
    if isinstance(data, dict):
        data = data.get("results") or data.get("shipments") or [data]
    return [row for row in data if isinstance(row, dict)]


def signature_is_valid(raw_body: bytes, signature: str) -> bool:
    if not (is_configured() and signature):
        return False
    expected = hmac.new(settings.SHIPBUBBLE_API_KEY.encode(), raw_body, hashlib.sha512).hexdigest()
    return hmac.compare_digest(expected, signature.strip())
