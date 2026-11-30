"""AutoSave from a bank account, with no card (Paystack Direct Debit).

Flow:
  1. The app asks GET /api/direct-debit/ whether it's on, which banks are
     supported, and which of the user's saved accounts qualify.
  2. POST /api/direct-debit/autosave/ with a saved account + amount +
     frequency. If that account already has an active mandate, the AutoSave
     starts straight away. Otherwise - as Paystack advised - we initialize a
     N100 transaction with channels ["bank"] and metadata.custom_filters
     .recurring, and return its Checkout link: the customer pays the N100
     (credited to savings) and approves the debit mandate with their bank.
     (Older mandates were made with Initialize Authorization and a one-off
     transfer; those still show their transfer details.)
  3. Paystack's webhooks (direct_debit.authorization.created / .active) - or
     the app polling GET /api/direct-debit/mandates/<id>/ - mark it active,
     and the requested AutoSave starts on its own: the mandate's
     authorization_code is subscribed to a plan exactly like a card's, so
     every debit arrives as the usual subscription charge.success.

DIRECT_DEBIT_MODE (env): "off" (default - hidden), "staff" (team only, for
testing), "on" (everyone). Paystack must have Direct Debit enabled on the
integration first.
"""
import logging
import os
import uuid

import requests
from django.conf import settings
from django.core.cache import cache
from django.db import transaction as db_transaction
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .address_utils import guess_city
from .models import AutoSave, BankAccount, BankMandate
from .utils import send_push_notification, send_transactional_email

logger = logging.getLogger(__name__)

PAYSTACK = "https://api.paystack.co"
BANK_FREQUENCIES = ["daily", "weekly", "monthly"]  # no hourly bank debits
MIN_AMOUNT = 500
PENDING_REUSE_DAYS = 7
BANKS_CACHE_KEY = "paystack_direct_debit_banks"
# References of mandates set up through Paystack Checkout (bank channel).
CHECKOUT_PREFIX = "MFDDC-"
# One-tap QuickSaves debited from a linked bank.
QUICKSAVE_PREFIX = "MFDDQ-"
QUICKSAVE_COOLDOWN_SECONDS = 60  # a double tap mustn't debit twice


def _headers():
    key = os.environ.get("PAYSTACK_KEY_LIVE", "")
    return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}


def is_enabled_for(user):
    mode = os.environ.get("DIRECT_DEBIT_MODE", "off").strip().lower()
    return mode == "on" or (mode == "staff" and user.is_staff)


def supported_banks():
    """[{code, name}] Paystack can debit, cached for 6 hours (the list grows
    over time, so it's never hardcoded)."""
    banks = cache.get(BANKS_CACHE_KEY)
    if banks is not None:
        return banks
    try:
        res = requests.get(
            f"{PAYSTACK}/bank", params={"country": "nigeria", "perPage": 500},
            headers=_headers(), timeout=20,
        )
        res.raise_for_status()
        banks = [
            {"code": b["code"], "name": b["name"]}
            for b in res.json().get("data") or []
            if b.get("available_for_direct_debit") and b.get("active", True)
            and not b.get("is_deleted")
        ]
    except (requests.RequestException, ValueError, KeyError) as exc:
        logger.warning("Direct Debit bank list unavailable: %s", exc)
        return []
    cache.set(BANKS_CACHE_KEY, banks, 6 * 60 * 60)
    return banks


def _norm(name):
    return "".join(ch for ch in (name or "").lower() if ch.isalnum())


def supported_code_for(account, banks):
    """The Paystack bank code if this saved account's bank supports Direct
    Debit, else None. Older saved accounts may lack bank_code, so the name
    is a fallback."""
    by_code = {b["code"]: b for b in banks}
    if account.bank_code and account.bank_code in by_code:
        return account.bank_code
    wanted = _norm(account.bank_name)
    for b in banks:
        if wanted and (_norm(b["name"]) == wanted or _norm(b["name"]).startswith(wanted)):
            return b["code"]
    return None


def _setup_paid(m):
    """Was the Checkout set-up's N100 paid (credited to savings)?"""
    if not m.reference.startswith(CHECKOUT_PREFIX):
        return False
    from .models import Transaction
    return Transaction.objects.filter(transaction_id=m.reference, status="confirmed").exists()


def _mandate_json(m):
    return {
        "id": m.id,
        "status": m.status,
        "bank_name": m.bank_name,
        "account_last4": m.account_number[-4:],
        "account_name": m.account_name,
        "label": m.label,
        "bank_account_id": m.bank_account_id,
        "pending_amount": m.pending_amount,
        "pending_frequency": m.pending_frequency,
        "transfer": {
            "amount": m.transfer_amount,
            "account_number": m.transfer_account_number,
            "account_name": m.transfer_account_name,
            "bank_name": m.transfer_bank_name,
        } if m.status == "pending" and m.transfer_account_number else None,
        # Checkout still to finish (not paid or approved yet): the app can reopen it.
        "checkout_url": (m.checkout_url if m.status == "pending" and not m.authorization_code
                         and not _setup_paid(m) else ""),
        "approved": bool(m.authorization_code),
        # The N100 went through but Paystack set up no mandate (e.g. it was
        # paid by bank transfer): the app offers to try again.
        "paid_without_mandate": (m.status == "pending" and not m.authorization_code
                                 and _setup_paid(m)),
        "created_at": m.created_at,
        "activated_at": m.activated_at,
    }


# --------------------------------------------------------------------------
# Starting the AutoSave once a mandate is active
# --------------------------------------------------------------------------
def start_autosave_on_mandate(mandate, amount, frequency):
    """Plan + subscription on the mandate's authorization - the same Paystack
    calls as the card AutoSave (views.autosave). Returns the AutoSave or
    raises ValueError with a message safe to show the user."""
    user = mandate.user
    if mandate.status != "active" or not mandate.authorization_code:
        raise ValueError("Your bank account isn't active for AutoSave yet.")
    if AutoSave.objects.filter(user=user, frequency=frequency, active=True).exists():
        raise ValueError(f"You already have an active {frequency} AutoSave.")

    try:
        plan = requests.post(f"{PAYSTACK}/plan", json={
            "name": f"{frequency.capitalize()} AutoSave Plan for {user.email} (bank)",
            "interval": frequency,
            "amount": int(amount) * 100,
        }, headers=_headers(), timeout=30)
        plan.raise_for_status()
        plan_code = (plan.json().get("data") or {}).get("plan_code")
        if not plan_code:
            raise ValueError("Couldn't create the AutoSave plan. Please try again.")

        sub = requests.post(f"{PAYSTACK}/subscription", json={
            "customer": user.email,
            "plan": plan_code,
            "authorization": mandate.authorization_code,
        }, headers=_headers(), timeout=30)
        body = sub.json() if sub.content else {}
        if not sub.ok or not body.get("status"):
            raise ValueError(body.get("message") or "Couldn't start AutoSave. Please try again.")
    except requests.RequestException as exc:
        logger.error("Direct Debit AutoSave for %s failed at Paystack: %s", user.email, exc)
        raise ValueError("Our payment provider didn't respond. Please try again shortly.")

    data = body.get("data") or {}
    autosave = AutoSave.objects.create(
        user=user, frequency=frequency, amount=amount, active=True, mandate=mandate,
        paystack_sub_id=data.get("id"),
        paystack_sub_code=data.get("subscription_code"),
        paystack_sub_token=data.get("email_token"),
        paystack_plan_code=plan_code,
        paystack_trans_ref=data.get("reference"),
    )
    user.autosave_enabled = True
    user.save(update_fields=["autosave_enabled"])

    if mandate.pending_amount:
        mandate.pending_amount = None
        mandate.pending_frequency = ""
        mandate.save(update_fields=["pending_amount", "pending_frequency", "updated_at"])

    send_transactional_email(
        subject="AutoSave Activated!",
        message=(
            f"Hi {user.first_name},<br><br>"
            f"Your AutoSave has been activated. You are now saving ₦{int(amount):,} {frequency} "
            f"straight from your {mandate.label} - no card needed.<br><br>"
            f"Keep growing your funds.🥂"
        ),
        from_email="MyFund <info@myfundmobile.com>",
        recipient_list=[user.email],
    )
    send_push_notification(
        user=user,
        title="AutoSave Activated! ✅",
        message=(f"Well done {user.first_name}! You're now saving ₦{int(amount):,} {frequency} "
                 f"from your {mandate.label}. Keep growing your funds."),
        data={"type": "AutoSave", "status": "activated", "frequency": frequency,
              "amount": str(amount), "channel": "direct_debit"},
        notif_type="SYSTEM",
    )
    return autosave


VERIFICATION_AMOUNT = 100


def start_bank_verification(mandate):
    """Debits N100 through the new mandate and puts it in savings - the bank
    version of the card AutoSave's N100 check: proves debits from this
    account really work, and the user sees their first saving at once.
    The pending QuickSave is credited by the charge.success webhook (it
    isn't instant for bank debits). Failure doesn't block AutoSave."""
    from .models import Transaction

    user = mandate.user
    reference = f"MFDDV-{uuid.uuid4().hex[:16]}"
    tx = Transaction.objects.create(
        user=user, amount=VERIFICATION_AMOUNT, transaction_type="credit", status="pending",
        credited_to="SAVINGS", description="QuickSave (Bank verification)",
        transaction_id=reference, source_channel="direct_debit",
    )
    try:
        res = requests.post(f"{PAYSTACK}/transaction/charge_authorization", json={
            "authorization_code": mandate.authorization_code,
            "email": user.email,
            "amount": VERIFICATION_AMOUNT * 100,
            "currency": "NGN",
            "reference": reference,
            "metadata": {"purpose": "direct_debit_verification", "mandate_id": mandate.id},
        }, headers=_headers(), timeout=30)
        body = res.json() if res.content else {}
        if not res.ok or not body.get("status"):
            raise ValueError(body.get("message") or res.status_code)
    except (requests.RequestException, ValueError) as exc:
        logger.warning("Bank verification debit for mandate %s failed: %s", mandate.pk, exc)
        tx.status = "failed"
        tx.save(update_fields=["status"])
        return None
    return tx


def mark_mandate_active(mandate, authorization_code=""):
    """Idempotent. Activates the mandate and starts the AutoSave the user
    asked for when they set it up."""
    with db_transaction.atomic():
        mandate = BankMandate.objects.select_for_update().get(pk=mandate.pk)
        if mandate.status == "active":
            return mandate
        if authorization_code:
            mandate.authorization_code = authorization_code
        mandate.status = "active"
        mandate.activated_at = timezone.now()
        mandate.save(update_fields=["authorization_code", "status", "activated_at", "updated_at"])

    user = mandate.user
    if not mandate.reference.startswith(CHECKOUT_PREFIX):
        # Checkout set-ups already took the first N100 at approval.
        start_bank_verification(mandate)
    if mandate.pending_amount and mandate.pending_frequency:
        try:
            start_autosave_on_mandate(mandate, mandate.pending_amount, mandate.pending_frequency)
            return mandate
        except ValueError as exc:
            logger.warning("Mandate %s active but AutoSave didn't start: %s", mandate.pk, exc)
            send_push_notification(
                user=user,
                title="Bank account linked ✅",
                message=(f"Your {mandate.label} is ready for AutoSave, but we couldn't start it: "
                         f"{exc} Open AutoSave to try again."),
                data={"type": "AutoSave", "status": "mandate_active"},
                notif_type="SYSTEM",
            )
            return mandate

    send_push_notification(
        user=user,
        title="Bank account linked ✅",
        message=(f"Your {mandate.label} is linked. Next time, QuickSave from it with one tap "
                 f"- or set up AutoSave. No card needed."),
        data={"type": "AutoSave", "status": "mandate_active"},
        notif_type="SYSTEM",
    )
    return mandate


def refresh_pending_mandate(mandate):
    """Asks Paystack about a pending mandate, for when a webhook was missed."""
    if mandate.status != "pending":
        return mandate
    if mandate.reference.startswith(CHECKOUT_PREFIX):
        return _refresh_checkout_mandate(mandate)
    try:
        res = requests.get(f"{PAYSTACK}/customer/authorization/verify/{mandate.reference}",
                           headers=_headers(), timeout=20)
    except requests.RequestException:
        return mandate
    if res.status_code != 200:
        return mandate  # 404 until the customer approves it
    data = (res.json() or {}).get("data") or {}
    code = data.get("authorization_code") or ""
    if code and not mandate.authorization_code:
        mandate.authorization_code = code
        mandate.save(update_fields=["authorization_code", "updated_at"])
    if data.get("active") is True or data.get("status") == "active":
        return mark_mandate_active(mandate, code)
    return mandate


def _refresh_checkout_mandate(mandate):
    """A Checkout set-up: the transaction carries the mandate's authorization
    once the customer approves. Paystack's direct_debit.authorization.active
    webhook says when it can be charged."""
    if mandate.authorization_code:
        return mandate
    try:
        res = requests.get(f"{PAYSTACK}/transaction/verify/{mandate.reference}",
                           headers=_headers(), timeout=20)
        data = (res.json() or {}).get("data") or {} if res.status_code == 200 else {}
    except (requests.RequestException, ValueError):
        return mandate
    auth = data.get("authorization") or {}
    if data.get("status") == "success" and auth.get("channel") == "direct_debit" \
            and auth.get("authorization_code"):
        _take_account_details(mandate, auth)
        mandate.authorization_code = auth["authorization_code"]
        mandate.save()
    return mandate


def _take_account_details(mandate, data):
    """The customer chooses the bank and account on Checkout - record what
    Paystack reports, and tie it to the matching saved bank account if the
    user has one (same last 4 digits and bank)."""
    last4 = str(data.get("last4") or "")[-4:]
    if not last4.isdigit():
        return
    if data.get("bank"):
        mandate.bank_name = data["bank"][:100]
    if data.get("account_name"):
        mandate.account_name = data["account_name"][:100]
    if not mandate.account_number.endswith(last4):
        mandate.account_number = f"******{last4}"
        mandate.bank_account = None
    if not mandate.bank_account_id:
        wanted = _norm(mandate.bank_name)
        for acc in BankAccount.objects.filter(user=mandate.user, account_number__endswith=last4):
            name = _norm(acc.bank_name)
            if not wanted or name.startswith(wanted[:5]) or wanted.startswith(name[:5]):
                mandate.bank_account = acc
                mandate.account_number = acc.account_number
                break


def note_setup_charge(reference, authorization):
    """charge.success for a Checkout set-up's N100: keep the mandate's
    authorization if Paystack put it on the charge."""
    auth = authorization or {}
    if auth.get("channel") != "direct_debit" or not auth.get("authorization_code"):
        return
    mandate = BankMandate.objects.filter(reference=reference, status="pending",
                                         authorization_code="").first()
    if mandate:
        _take_account_details(mandate, auth)
        mandate.authorization_code = auth["authorization_code"]
        mandate.save()


def _retire_unpaid_setup_charges(user):
    """The N100 on Checkout is optional to Paystack - the mandate is made at
    the account + OTP step, and the customer may leave before paying. Mark
    those pending set-up QuickSaves failed once Paystack says they were
    abandoned, so they don't sit as 'pending' in the history."""
    from .models import Transaction

    stale = Transaction.objects.filter(
        user=user, status="pending", transaction_id__startswith=CHECKOUT_PREFIX,
        date__lt=timezone.now() - timezone.timedelta(minutes=30),
    )[:5]
    for tx in stale:
        try:
            res = requests.get(f"{PAYSTACK}/transaction/verify/{tx.transaction_id}",
                               headers=_headers(), timeout=15)
            state = ((res.json() or {}).get("data") or {}).get("status") if res.ok else None
        except (requests.RequestException, ValueError):
            return
        if state in ("abandoned", "failed", "reversed"):
            tx.status = "failed"
            tx.save(update_fields=["status"])


# --------------------------------------------------------------------------
# Webhooks (called from views.paystack_webhook_processing)
# --------------------------------------------------------------------------
def _mandate_for_event(data):
    code = data.get("authorization_code") or ""
    if code:
        m = BankMandate.objects.filter(authorization_code=code).first()
        if m:
            return m
    email = ((data.get("customer") or {}).get("email") or "").strip()
    if not email:
        return None
    pending = BankMandate.objects.filter(user__email__iexact=email, status="pending")
    last4 = str(data.get("last4") or "")
    if last4:
        match = [m for m in pending if m.account_number.endswith(last4)]
        if match:
            return match[0]
    return pending.first()


def handle_mandate_webhook(event):
    name = event.get("event")
    data = event.get("data") or {}
    mandate = _mandate_for_event(data)
    if not mandate:
        logger.warning("Direct Debit webhook %s matched no mandate: %s", name,
                       data.get("authorization_code"))
        return
    code = data.get("authorization_code") or ""
    if mandate.status == "pending":
        _take_account_details(mandate, data)
        mandate.save()
    if name == "direct_debit.authorization.active" or data.get("active") is True:
        mark_mandate_active(mandate, code)
    elif code and not mandate.authorization_code:
        mandate.authorization_code = code
        mandate.save(update_fields=["authorization_code", "updated_at"])


# --------------------------------------------------------------------------
# API
# --------------------------------------------------------------------------
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def direct_debit_overview(request):
    user = request.user
    if not is_enabled_for(user):
        return Response({"enabled": False})
    banks = supported_banks()
    accounts = []
    for acc in BankAccount.objects.filter(user=user).order_by("-is_default", "id"):
        accounts.append({
            "id": acc.id,
            "bank_name": acc.bank_name,
            "account_name": acc.account_name,
            "account_last4": acc.account_number[-4:],
            "is_default": acc.is_default,
            "supported": bool(supported_code_for(acc, banks)),
        })
    mandates = BankMandate.objects.filter(user=user).exclude(status="inactive")
    for m in mandates.filter(status="pending"):
        refresh_pending_mandate(m)
    _retire_unpaid_setup_charges(user)
    address = (user.address or "").strip()
    return Response({
        "enabled": True,
        "frequencies": BANK_FREQUENCIES,
        "min_amount": max(MIN_AMOUNT, getattr(settings, "MIN_DEPOSIT_AMOUNT", 0)),
        "supported_bank_names": sorted({b["name"] for b in banks}),
        "accounts": accounts,
        "mandates": [_mandate_json(m) for m in
                     BankMandate.objects.filter(user=user).exclude(status="inactive")],
        "address": {
            "street": "" if address in ("", "Enter Address") else address,
            "city": (user.city or "").strip() or guess_city(address, user.state),
            "state": "" if user.state in ("", "Choose") else user.state,
        },
    })


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def direct_debit_autosave(request):
    user = request.user
    if not is_enabled_for(user):
        return Response({"error": "AutoSave from a bank account isn't available yet."},
                        status=status.HTTP_403_FORBIDDEN)
    d = request.data
    frequency = (d.get("frequency") or "").lower()
    if frequency not in BANK_FREQUENCIES:
        return Response({"error": "Choose daily, weekly or monthly for bank AutoSave."},
                        status=status.HTTP_400_BAD_REQUEST)
    try:
        amount = int(str(d.get("amount", "")).replace(",", ""))
    except ValueError:
        return Response({"error": "Enter a valid amount."}, status=status.HTTP_400_BAD_REQUEST)
    minimum = max(MIN_AMOUNT, getattr(settings, "MIN_DEPOSIT_AMOUNT", 0))
    if amount < minimum:
        return Response({"error": f"Minimum AutoSave amount is ₦{minimum:,}."},
                        status=status.HTTP_400_BAD_REQUEST)
    if AutoSave.objects.filter(user=user, frequency=frequency, active=True).exists():
        return Response({"error": f"You already have an active {frequency} AutoSave."},
                        status=status.HTTP_400_BAD_REQUEST)

    # A bank already linked for AutoSave (chosen by mandate_id, or by the
    # saved account it belongs to - older app builds): start right away.
    active = None
    if d.get("mandate_id"):
        active = BankMandate.objects.filter(user=user, id=d.get("mandate_id"), status="active").first()
        if not active:
            return Response({"error": "That bank link isn't active any more. Link your bank again."},
                            status=status.HTTP_404_NOT_FOUND)
    # Older app builds send a saved account; the customer now picks the bank
    # on Paystack, so it's optional.
    account = None
    if d.get("bank_account_id"):
        account = BankAccount.objects.filter(user=user, id=d.get("bank_account_id")).first()
        if not active and account:
            active = BankMandate.objects.filter(user=user, bank_account=account, status="active").first()
            if not active and not supported_code_for(account, supported_banks()):
                return Response({"error": f"{account.bank_name} doesn't support AutoSave without a card "
                                          "yet. Use another bank account or a card."},
                                status=status.HTTP_400_BAD_REQUEST)
    if active:
        try:
            start_autosave_on_mandate(active, amount, frequency)
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"status": "active", "mandate": _mandate_json(active)})

    # Already approved at checkout and waiting on the bank: keep it, just
    # update what to start once it's active.
    cutoff = timezone.now() - timezone.timedelta(days=PENDING_REUSE_DAYS)
    waiting = BankMandate.objects.filter(user=user, status="pending", created_at__gte=cutoff) \
        .exclude(authorization_code="").first()
    if waiting:
        waiting.pending_amount, waiting.pending_frequency = amount, frequency
        waiting.save(update_fields=["pending_amount", "pending_frequency", "updated_at"])
        return Response({"status": "pending", "mandate": _mandate_json(waiting)})
    # Never approved (checkout abandoned): a Paystack reference is single-use,
    # so retire it and start a fresh checkout.
    BankMandate.objects.filter(user=user, status="pending", authorization_code="") \
        .update(status="inactive", updated_at=timezone.now())

    # Paystack's advice: set the mandate up through Checkout with the bank
    # channel and the recurring filter. The customer pays a first N100
    # (credited to savings, like the card check) and approves the debit
    # mandate with their bank in the same step.
    try:
        mandate, url = _start_bank_checkout(
            user, VERIFICATION_AMOUNT, "direct_debit_setup",
            {"autosave_amount": amount, "autosave_frequency": frequency})
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    # The customer picks the bank and account on Checkout; Paystack's
    # webhooks fill them in (see _take_account_details).
    if account:
        mandate.bank_account = account
        mandate.bank_name, mandate.bank_code = account.bank_name, account.bank_code or ""
        mandate.account_number, mandate.account_name = account.account_number, account.account_name
    mandate.pending_amount, mandate.pending_frequency = amount, frequency
    mandate.save()
    return Response({"status": "pending", "mandate": _mandate_json(mandate),
                     "authorization_url": url,
                     # Older app builds open redirect_url.
                     "redirect_url": url},
                    status=status.HTTP_201_CREATED)


# --------------------------------------------------------------------------
# One-tap QuickSave from a linked bank
# --------------------------------------------------------------------------
def _quicksave_json(tx):
    return {"reference": tx.transaction_id, "amount": int(tx.amount), "status": tx.status}


def _start_bank_checkout(user, amount, purpose, extra_metadata=None, description="QuickSave (Bank setup)"):
    """Paystack Checkout with the bank channel and the recurring filter: the
    customer pays `amount` (credited to savings) and approves a debit mandate
    in the same step. Returns (mandate, authorization_url) or raises
    ValueError with a message safe to show."""
    from .models import Transaction

    reference = f"{CHECKOUT_PREFIX}{uuid.uuid4().hex[:16]}"
    payload = {
        "email": user.email, "amount": int(amount) * 100, "currency": "NGN",
        "reference": reference, "channels": ["bank"],
        "metadata": {"custom_filters": {"recurring": True}, "purpose": purpose,
                     **(extra_metadata or {})},
    }
    try:
        res = requests.post(f"{PAYSTACK}/transaction/initialize", json=payload,
                            headers=_headers(), timeout=30)
        body = res.json() if res.content else {}
    except (requests.RequestException, ValueError) as exc:
        logger.error("Bank checkout init failed for %s: %s", user.email, exc)
        raise ValueError("Our payment provider didn't respond. Please try again shortly.")
    data = body.get("data") or {}
    if not res.ok or not body.get("status") or not data.get("authorization_url"):
        logger.warning("Bank checkout init refused for %s: %s", user.email, body)
        raise ValueError(body.get("message") or "Couldn't link your bank account.")
    Transaction.objects.create(
        user=user, amount=amount, transaction_type="credit", status="pending",
        credited_to="SAVINGS", description=description,
        transaction_id=reference, source_channel="direct_debit",
    )
    mandate = BankMandate.objects.create(user=user, reference=reference,
                                         checkout_url=data["authorization_url"])
    return mandate, data["authorization_url"]


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def direct_debit_quicksave(request):
    """QuickSave from the user's own bank.

    Linked bank (active mandate): debits it now - one tap, no transfer, no
    card. The money arrives with Paystack's charge.success (usually within
    minutes); the app follows it with GET .../quicksave/<reference>/.
    No linked bank yet: opens Paystack Checkout (bank) for this amount - the
    first save and the bank link happen together, and every QuickSave after
    that is one tap."""
    from .models import Transaction

    user = request.user
    if not is_enabled_for(user):
        return Response({"error": "Saving straight from your bank isn't available yet."},
                        status=status.HTTP_403_FORBIDDEN)
    try:
        amount = int(float(str(request.data.get("amount", "")).replace(",", "")))
    except (ValueError, OverflowError):
        return Response({"error": "Enter a valid amount."}, status=status.HTTP_400_BAD_REQUEST)
    minimum = max(MIN_AMOUNT, getattr(settings, "MIN_DEPOSIT_AMOUNT", 0))
    if amount < minimum:
        return Response({"error": f"Minimum QuickSave amount is ₦{minimum:,}."},
                        status=status.HTTP_400_BAD_REQUEST)

    active = BankMandate.objects.filter(user=user, status="active").exclude(authorization_code="")
    if request.data.get("mandate_id"):
        active = active.filter(id=request.data.get("mandate_id"))
    mandate = active.order_by("-activated_at").first()

    if not mandate:
        if request.data.get("mandate_id"):
            return Response({"error": "That bank link isn't active any more. Link your bank again."},
                            status=status.HTTP_404_NOT_FOUND)
        # Abandoned checkouts can't be reused (single-use references).
        BankMandate.objects.filter(user=user, status="pending", authorization_code="") \
            .update(status="inactive", updated_at=timezone.now())
        try:
            m, url = _start_bank_checkout(user, amount, "direct_debit_quicksave_setup")
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response({"status": "link_bank", "authorization_url": url,
                         "mandate": _mandate_json(m)}, status=status.HTTP_201_CREATED)

    from django.db import transaction as db_transaction

    from .models import CustomUser

    # Lock the user row so two taps at once can't both pass the cooldown.
    with db_transaction.atomic():
        CustomUser.objects.select_for_update().filter(pk=user.pk).first()
        recent = timezone.now() - timezone.timedelta(seconds=QUICKSAVE_COOLDOWN_SECONDS)
        if Transaction.objects.filter(user=user, status="pending", date__gte=recent,
                                      transaction_id__startswith=QUICKSAVE_PREFIX).exists():
            return Response({"error": "Your last QuickSave from your bank is still processing. "
                                      "Give it a minute."}, status=status.HTTP_429_TOO_MANY_REQUESTS)
        reference = f"{QUICKSAVE_PREFIX}{uuid.uuid4().hex[:16]}"
        tx = Transaction.objects.create(
            user=user, amount=amount, transaction_type="credit", status="pending",
            credited_to="SAVINGS", description="QuickSave (Bank)",
            transaction_id=reference, source_channel="direct_debit",
        )
    try:
        res = requests.post(f"{PAYSTACK}/transaction/charge_authorization", json={
            "authorization_code": mandate.authorization_code, "email": user.email,
            "amount": amount * 100, "currency": "NGN", "reference": reference,
            "metadata": {"purpose": "direct_debit_quicksave", "mandate_id": mandate.id},
        }, headers=_headers(), timeout=30)
        body = res.json() if res.content else {}
    except (requests.RequestException, ValueError) as exc:
        logger.error("Bank QuickSave %s didn't reach Paystack: %s", reference, exc)
        tx.status = "failed"
        tx.save(update_fields=["status"])
        return Response({"error": "Our payment provider didn't respond. Please try again shortly."},
                        status=status.HTTP_502_BAD_GATEWAY)
    data = body.get("data") or {}
    if not res.ok or not body.get("status") or data.get("status") in ("failed", "reversed"):
        tx.status = "failed"
        tx.save(update_fields=["status"])
        reason = data.get("gateway_response") or body.get("message") or ""
        logger.warning("Bank QuickSave %s refused: %s", reference, body)
        return Response({"error": f"Your bank declined this debit{': ' + reason if reason else ''}. "
                                  "Check your balance and try again."},
                        status=status.HTTP_400_BAD_REQUEST)
    # Credited by the charge.success webhook (views.paystack_webhook_processing).
    tx.refresh_from_db()
    return Response({"status": "processing" if tx.status == "pending" else tx.status,
                     "quicksave": _quicksave_json(tx), "bank": mandate.label})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def direct_debit_quicksave_status(request, reference):
    """For the app to follow a bank QuickSave until it lands; asks Paystack
    in case a webhook is late or the debit failed."""
    from .models import Transaction

    tx = Transaction.objects.filter(user=request.user, transaction_id=reference,
                                    source_channel="direct_debit").first()
    if not tx:
        return Response({"error": "Not found."}, status=status.HTTP_404_NOT_FOUND)
    if tx.status == "pending":
        try:
            res = requests.get(f"{PAYSTACK}/transaction/verify/{reference}",
                               headers=_headers(), timeout=15)
            state = ((res.json() or {}).get("data") or {}).get("status") if res.ok else None
        except (requests.RequestException, ValueError):
            state = None
        if state in ("failed", "reversed", "abandoned"):
            Transaction.objects.filter(pk=tx.pk, status="pending").update(status="failed")
            tx.refresh_from_db()
    return Response(_quicksave_json(tx))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def direct_debit_mandate_status(request, mandate_id):
    mandate = BankMandate.objects.filter(user=request.user, id=mandate_id).first()
    if not mandate:
        return Response({"error": "Not found."}, status=status.HTTP_404_NOT_FOUND)
    mandate = refresh_pending_mandate(mandate)
    mandate.refresh_from_db()
    has_autosave = AutoSave.objects.filter(mandate=mandate, active=True).exists()
    return Response({**_mandate_json(mandate), "autosave_active": has_autosave})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def direct_debit_cancel_mandate(request, mandate_id):
    """Unlinks the bank account: stops any AutoSave on it, then deactivates
    the mandate at Paystack so nothing more can be debited."""
    from .views import deactivate_autosave_for_user

    user = request.user
    mandate = BankMandate.objects.filter(user=user, id=mandate_id).exclude(status="inactive").first()
    if not mandate:
        return Response({"error": "Not found."}, status=status.HTTP_404_NOT_FOUND)
    try:
        for freq in set(AutoSave.objects.filter(mandate=mandate, active=True)
                        .values_list("frequency", flat=True)):
            deactivate_autosave_for_user(user, freq)
        if mandate.authorization_code:
            res = requests.post(f"{PAYSTACK}/customer/authorization/deactivate",
                                json={"authorization_code": mandate.authorization_code},
                                headers=_headers(), timeout=30)
            if not res.ok:
                logger.warning("Mandate %s deactivate at Paystack: %s %s",
                               mandate.pk, res.status_code, res.text[:200])
    except requests.RequestException:
        return Response({"error": "Couldn't reach our payment provider. Please try again."},
                        status=status.HTTP_502_BAD_GATEWAY)
    mandate.status = "inactive"
    mandate.save(update_fields=["status", "updated_at"])
    return Response({"message": f"{mandate.label} unlinked."})
