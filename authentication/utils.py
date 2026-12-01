import requests
from decimal import Decimal, ROUND_HALF_UP
from datetime import timedelta
from .models import PushNotifications, TopSaverHistory, Transaction
from .models import PushNotifications
from django.utils import timezone
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string
from django.utils.html import strip_tags
import threading
import logging
import smtplib
import random
import string
import requests
import time
import logging
import requests
from django.contrib.auth import get_user_model
from .models import PushNotifications  # Ensure this is the correct import

import logging
import requests

from django.contrib.auth import get_user_model

logger = logging.getLogger(__name__)

EXPO_PUSH_URL = "https://exp.host/--/api/v2/push/send"


class SafeDict(dict):
    """
    Returns the placeholder itself if key is missing,
    so message formatting won't crash.
    Example:
    "Hi {first_name} {unknown}".format_map(SafeDict({"first_name": "Tee"}))
    => "Hi Tee {unknown}"
    """

    def __missing__(self, key):
        return "{" + key + "}"


def build_push_context(user, extra_context=None):
    """
    Build personalization context for push notifications.
    """
    extra_context = extra_context or {}

    first_name = getattr(user, "first_name", "") or ""
    last_name = getattr(user, "last_name", "") or ""
    email = getattr(user, "email", "") or ""
    phone_number = getattr(user, "phone_number", "") or ""

    full_name = f"{first_name} {last_name}".strip()

    context = {
        "first_name": first_name,
        "last_name": last_name,
        "full_name": full_name,
        "email": email,
        "phone_number": phone_number,
        "user_id": str(user.id) if getattr(user, "id", None) else "",
        # Same definition as personalize_email_payload's {referral_count}
        # and sync_contact_to_brevo's REFERRAL_COUNT attribute.
        "referral_count": str(
            CustomUser.objects.filter(referral=user).count()
            if getattr(user, "id", None)
            else 0
        ),
        # Same definition as personalize_email_payload's
        # {ambassador_cohort} and sync_contact_to_brevo's
        # AMBASSADOR_COHORT attribute.
        "ambassador_cohort": (
            str(user.ambassador_cohort.cohort_number)
            if getattr(user, "ambassador_cohort_id", None)
            else ""
        ),
    }

    # allow extra values like amount, savings_balance, etc.
    context.update(extra_context)

    return context


def render_push_text(template, context):
    """
    Safely render push title/message with placeholders.
    Example:
    template = "Hi {first_name}, your wallet was credited with ₦{amount}"
    """
    if not template:
        return ""

    try:
        return str(template).format_map(SafeDict(context))
    except Exception as e:
        logger.error(f"Push template rendering failed: {e}")
        return str(template)


def send_push_notification(
    user=None,
    title="",
    message="",
    data=None,
    notif_type="SYSTEM",
    user_id=None,
    extra_context=None,
):
    """
    Send a push notification to a user via Expo and store in DB.

    Supports personalization placeholders like:
    {first_name}, {last_name}, {full_name}, {email}, {phone_number}, {user_id}

    You can also pass extra_context for custom placeholders like:
    {amount}, {plan_name}, {wallet_balance}, etc.
    """

    data = data or {}
    extra_context = extra_context or {}

    if user is None and user_id is not None:
        User = get_user_model()
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            logger.warning(
                f"Push notification failed: user with id {user_id} does not exist"
            )
            return {"sent": 0, "total": 0, "success": False}

    if user is None:
        logger.warning("Push notification failed: no user or user_id provided")
        return {"sent": 0, "total": 0, "success": False}

    if data.get("category") in {
        "ADMIN_BANK_TRANSFER",
        "ADMIN_INVEST_TRANSFER",
        "ADMIN_WITHDRAWAL",
        "ADMIN_KYC",
    }:
        from .request_views import REQUEST_APPROVERS

        if user.email.lower() not in REQUEST_APPROVERS or not user.is_staff:
            return {"sent": 0, "total": 0, "success": False}

    # Build personalization context
    context = build_push_context(user, extra_context=extra_context)

    # Render title and message before saving and sending
    rendered_title = render_push_text(title, context)
    rendered_message = render_push_text(message, context)

    tokens = getattr(user, "expo_push_tokens", []) or []

    notification = PushNotifications.objects.create(
        user=user,
        title=rendered_title,
        message=rendered_message,
        notification_type=notif_type,
        data={**data, "personalization_context": context},
    )
    logger.info(f"Created notification ID {notification.id} for {user.email}")

    if not tokens:
        logger.warning(f"No push tokens for {user.email}")
        return {"sent": 0, "total": 0, "success": False}

    sent_count = 0
    valid_tokens_count = 0

    for token_entry in tokens:
        # Older rows stored the Expo token as a bare string; newer rows use
        # a metadata dictionary. Supporting both prevents one legacy entry
        # from aborting the entire push loop.
        token = (
            token_entry.get("token") if isinstance(token_entry, dict) else token_entry
        )
        if not token:
            continue

        valid_tokens_count += 1

        payload = {
            "to": token,
            "sound": "default",
            "title": rendered_title,
            "body": rendered_message,
            "data": {**data, "notification_id": str(notification.id)},
            "channelId": "default",
            "priority": "high",
        }

        # Expo only renders a notification's action buttons (registered via
        # setNotificationCategoryAsync on-device) when the push carries a
        # top-level categoryId - a "category" key buried inside `data` (as
        # set by push_deep_links.py) is not the same thing and gets
        # silently ignored by Expo, so the buttons never appear no matter
        # how correctly they're registered client-side.
        category = data.get("category")
        if category:
            payload["categoryId"] = category

        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

        try:
            resp = requests.post(
                EXPO_PUSH_URL,
                json=payload,
                headers=headers,
                timeout=10,
            )
            res_data = resp.json()

            expo_data = res_data.get("data")
            if isinstance(expo_data, dict):
                if expo_data.get("status") == "ok":
                    sent_count += 1
                else:
                    logger.warning(f"Failed sending push to {token}: {res_data}")
            elif isinstance(expo_data, list):
                item = expo_data[0] if expo_data else {}
                if item.get("status") == "ok":
                    sent_count += 1
                else:
                    logger.warning(f"Failed sending push to {token}: {res_data}")
            else:
                logger.warning(f"Unexpected Expo response for {token}: {res_data}")

        except Exception as e:
            logger.error(f"Error sending push to {token}: {e}")

    return {
        "sent": sent_count,
        "total": valid_tokens_count,
        "success": sent_count > 0,
    }


ALWAYS_ADMIN_NOTIFY_EMAIL = "tolulopeahmed@gmail.com"


def get_admin_notify_users(category=None):
    """
    Single source of truth for "who gets admin/system push notifications" -
    deliberately separate from is_staff (which gates real Django
    admin/API authorization and must never be inferred from notification
    preference, or vice versa - see the EmployeeAdmin.save_model incident
    where syncing is_staff to payroll-employee-active status silently gave
    admin push alerts, exposing other users' transaction details, to
    ordinary staff).

    ALWAYS_ADMIN_NOTIFY_EMAIL is a hard floor included no matter what's in
    AdminNotifyRecipient, so the founder can never be accidentally dropped
    from alerts. Everyone else is opt-in via that table, with a per-category
    toggle so a recipient can be excluded from just one notification type
    (e.g. transactions) without losing others (e.g. groupbuy).

    category: None (no extra filter - any active recipient) or one of
    "transactions" / "groupbuy" / "signups" / "system".
    """
    from .models import AdminNotifyRecipient

    User = get_user_model()

    emails = {ALWAYS_ADMIN_NOTIFY_EMAIL}

    qs = AdminNotifyRecipient.objects.filter(is_active=True)
    category_field = {
        "transactions": "notify_transactions",
        "groupbuy": "notify_groupbuy",
        "signups": "notify_signups",
        "system": "notify_system",
    }.get(category)
    if category_field:
        qs = qs.filter(**{category_field: True})

    emails |= set(qs.values_list("email", flat=True))

    return User.objects.filter(email__in=emails)


def get_request_notify_users():
    """Approval requests are private to the two authorized reviewers."""
    from .request_views import REQUEST_APPROVERS

    return get_user_model().objects.filter(
        email__in=REQUEST_APPROVERS,
        is_active=True,
        is_staff=True,
    )


def send_admin_push_notification(
    title,
    message,
    data=None,
    notif_type="ADMIN_ALERT",
    extra_context=None,
    category="system",
):
    """
    Send push notifications to the central admin notification list (see
    get_admin_notify_users). Supports personalization too.
    """
    admins = get_admin_notify_users(category=category)

    if not admins.exists():
        logger.warning("No admin users found for push notification")
        return {"sent": 0, "total": 0}

    sent_count = 0

    for admin in admins:
        if getattr(admin, "expo_push_tokens", []):
            result = send_push_notification(
                user=admin,
                title=title,
                message=message,
                data=data,
                notif_type=notif_type,
                extra_context=extra_context,
            )
            if result and result.get("sent", 0) > 0:
                sent_count += 1
                logger.info(f"Admin push sent to {admin.email}")
        else:
            logger.warning(f"No push tokens for admin {admin.email}")

    return {"sent": sent_count, "total": admins.count()}


import logging
import re
import time
import os
from datetime import date, datetime
from django.conf import settings
from django.utils import timezone
from django.utils.html import strip_tags
from django.template.loader import render_to_string

from .models import CustomUser, ROITransaction

logger = logging.getLogger(__name__)


def validate_email(email):
    """Validate email format"""
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return re.match(pattern, email) is not None


def format_date_joined(user_date_joined):
    """
    Format user's date_joined as human-readable month/year.

    Returns:
    - "May this year" (if same year as current)
    - "May last year" (if year is exactly one year before current)
    - "May 2024" (if more than one year ago or different year)
    - Empty string if date is None
    """
    if not user_date_joined:
        return ""

    # Ensure it's a datetime object
    if isinstance(user_date_joined, str):
        try:
            user_date = datetime.fromisoformat(user_date_joined.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return ""
    else:
        user_date = user_date_joined

    # Get current date (handle timezone-aware datetimes)
    now = timezone.now()

    month_name = user_date.strftime("%B")  # e.g., "May"
    joined_year = user_date.year
    current_year = now.year

    # Logic for year suffix
    if joined_year == current_year:
        return f"{month_name} this year"
    elif joined_year == current_year - 1:
        return f"{month_name} last year"
    else:
        return f"{month_name} {joined_year}"


# send_email_campaign_batch_task (tasks.py) can reuse the exact same
# placeholder-substitution logic per-recipient, instead of duplicating it -
# the two need to match exactly or a campaign's personalized email would
# look subtly different from a small inline send of the same content.
_BLOCK_HTML = re.compile(r"<(br|p|div|table|tr|ul|ol|li|h[1-6])\b", re.IGNORECASE)


def plain_breaks_to_html(message):
    """Templates render the message as HTML, which collapses plain "\\n"
    breaks into one run-on paragraph. Keep them for messages written as
    plain text; messages that already lay themselves out in HTML are left
    alone."""
    if "\n" not in message or _BLOCK_HTML.search(message):
        return message
    return message.strip().replace("\n", "<br>")


def personalize_email_payload(
    email_addr, subject, message, extra_context=None, template="email/email.html"
):
    extra_context = extra_context or {}
    try:
        user = CustomUser.objects.filter(email=email_addr).first()

        today = timezone.now().date()
        year, month = today.year, today.month
        if month <= 3:
            qs, qe, ql = (
                date(year - 1, 10, 1),
                date(year - 1, 12, 31),
                f"Q4 {year-1}",
            )
        elif month <= 6:
            qs, qe, ql = date(year, 1, 1), date(year, 3, 31), f"Q1 {year}"
        elif month <= 9:
            qs, qe, ql = date(year, 4, 1), date(year, 6, 30), f"Q2 {year}"
        else:
            qs, qe, ql = date(year, 7, 1), date(year, 9, 30), f"Q3 {year}"

        roi_qs = (
            ROITransaction.objects.filter(
                user=user, accrued_date__range=[qs, qe], is_paid_out=True
            )
            if user
            else []
        )

        total_roi = sum(r.amount for r in roi_qs)
        savings_roi = sum(r.amount for r in roi_qs if r.roi_type == "SAVINGS")
        investment_roi = sum(r.amount for r in roi_qs if r.roi_type == "INVESTMENT")

        placeholders = {
            "{first_name}": user.first_name if user else "User",
            "{last_name}": user.last_name if user else "",
            "{full_name}": getattr(user, "full_name", email_addr),
            "{email}": email_addr,
            "{date_joined}": format_date_joined(user.date_joined) if user else "",
            "{wallet}": f"{getattr(user, 'wallet', 0):,.2f}",
            "{savings}": f"{getattr(user, 'savings', 0):,.2f}",
            "{investment}": f"{getattr(user, 'investment', 0):,.2f}",
            "{total_payout}": f"{total_roi:,.2f}",
            "{savings_roi}": f"{savings_roi:,.2f}",
            "{investment_roi}": f"{investment_roi:,.2f}",
            "{quarter_label}": ql,
            # Same definition as sync_contact_to_brevo's REFERRAL_COUNT
            # attribute (brevo_service.py) - how many users signed up with
            # this user as their referrer, regardless of reward status.
            "{referral_count}": str(
                CustomUser.objects.filter(referral=user).count() if user else 0
            ),
            # Same definition as sync_contact_to_brevo's AMBASSADOR_COHORT
            # attribute - which intake (Cohort 1, 3, ...) this user joined,
            # independent of current is_ambassador status. Blank (not
            # "None") when unassigned, so the rendered message just omits
            # it cleanly.
            "{ambassador_cohort}": (
                str(user.ambassador_cohort.cohort_number)
                if user and user.ambassador_cohort_id
                else ""
            ),
        }

        # Add custom dynamic values
        for key, value in extra_context.items():
            placeholders[f"{{{key}}}"] = value

        p_subject = subject
        p_message = message

        for k, v in placeholders.items():
            p_subject = p_subject.replace(k, v)
            p_message = p_message.replace(k, v)

        p_message = plain_breaks_to_html(p_message)

        context = {
            "subject": p_subject,
            "message": p_message,
            "user": user,
            "email": email_addr,
        }

        try:
            html_message = render_to_string(template, context)
        except Exception as e:
            logger.warning(f"Template rendering failed for {email_addr}: {e}")
            html_message = f"<html><body>{p_message}</body></html>"

        plain_message = strip_tags(html_message) or p_message

        return {
            "to": email_addr,
            "subject": p_subject,
            "html_message": html_message,
            "plain_message": plain_message,
        }

    except Exception as e:
        logger.error(f"Personalization error for {email_addr}: {e}")
        return {
            "to": email_addr,
            "subject": subject,
            "html_message": f"<html><body>{message}</body></html>",
            "plain_message": str(message),
        }


def send_generic_email(
    subject,
    message,
    recipient_list,
    from_email=None,
    use_celery_threshold=30,
    template="email/email.html",
    extra_context=None,
    tags=None,
    force_queue=False,
):
    """
    Smart, universal email sender - sends via Brevo (see
    authentication/services/brevo_service.py). Single/small sends go out
    inline; sends larger than Brevo's daily cap are queued via Celery and
    spread across multiple days.

    tags: optional list of strings, passed straight through to
    send_email_via_brevo on both inline and queued paths.
    Lets a caller (e.g. send_email below, tagging "template-<id>") pull a
    delivery report back out later the same way campaign sends do.
    Queued payloads carry the tags through every daily batch.

    force_queue: skip the inline path entirely regardless of recipient
    count, even below use_celery_threshold. The inline loop below does
    one Brevo call + time.sleep(1) per recipient, so ~24 recipients alone
    is ~24+ seconds inside a single HTTP request - long enough to hit a
    platform request timeout (seen in production on Koyeb for a 24-
    recipient admin broadcast: client saw a generic 500, but the pending
    EmailTemplate row was left with was_sent=False/recipient_count=None,
    meaning the worker was killed mid-loop rather than the send failing
    cleanly - see authentication.views.send_email). A caller that can't
    tolerate that class of failure (e.g. any admin-composed broadcast,
    where "did this actually go out, and to whom" needs to be a clean
    yes/no) should set this. Tag-based delivery reports remain available.
    """

    logger.info(
        f"📧 START send_generic_email - Subject: '{subject}', Recipients: {len(recipient_list) if isinstance(recipient_list, list) else 'single'}"
    )

    if isinstance(recipient_list, str):
        recipient_list = [recipient_list]

    if not recipient_list:
        logger.warning("No recipients provided")
        return {"status": "skipped", "reason": "No recipients"}

    valid_recipients = []
    invalid_recipients = []

    for email in recipient_list:
        email = str(email).strip().lower()
        if validate_email(email):
            valid_recipients.append(email)
        else:
            invalid_recipients.append(email)
            logger.warning(f"Invalid email skipped: {email}")

    if not valid_recipients:
        logger.error("No valid email addresses")
        return {
            "status": "error",
            "reason": "No valid emails",
            "invalid": invalid_recipients,
        }

    from_email = from_email or settings.DEFAULT_FROM_EMAIL
    total_valid = len(valid_recipients)

    extra_context = extra_context or {}

    logger.info(
        f"📧 Valid recipients: {total_valid}, Invalid skipped: {len(invalid_recipients)}"
    )

    payloads = [
        personalize_email_payload(e, subject, message, extra_context, template)
        for e in valid_recipients
    ]

    logger.info(f"📧 Personalization complete. Payloads: {len(payloads)}")

    from .services.brevo_service import send_email_via_brevo, DAILY_EMAIL_LIMIT

    # A send larger than Brevo's daily cap can never safely go out inline
    # in one shot regardless of use_celery_threshold - it has to be spread
    # across days. use_celery_threshold only gets to pick inline-vs-queued
    # for sends that already fit in a single day. force_queue overrides
    # both - see its own docstring above.
    send_inline = (not force_queue) and total_valid <= DAILY_EMAIL_LIMIT and (
        use_celery_threshold == 0 or total_valid <= use_celery_threshold
    )

    # ---------- INLINE SEND (BREVO) ----------
    if send_inline:
        logger.info(f"📧 Using INLINE Brevo send for {total_valid} recipients")

        sent_count = 0
        accepted_messages = []
        failed_emails = []
        failure_reasons = []

        for p in payloads:
            try:
                brevo_response = send_email_via_brevo(
                    to_email=p["to"],
                    subject=p["subject"],
                    html_content=p["html_message"],
                    from_email=from_email,
                    tags=tags,
                )

                sent_count += 1
                message_id = getattr(brevo_response, "message_id", None)
                accepted_messages.append(
                    {
                        "email": p["to"],
                        "message_id": (
                            message_id if isinstance(message_id, str) else None
                        ),
                    }
                )
                logger.info(f"✅ Email sent via Brevo to {p['to']}")

            except Exception as e:
                logger.error(f"❌ Brevo failed for {p['to']}: {e}")
                failed_emails.append(p["to"])
                # Temporary - surfaced in the response, not just logs, to
                # diagnose why Koyeb's Brevo sends were failing while
                # working fine locally.
                failure_reasons.append(f"{p['to']}: {type(e).__name__}: {e}")

            time.sleep(1)

        return {
            "status": "completed",
            "sent": sent_count,
            "accepted_messages": accepted_messages,
            "failed": len(failed_emails),
            "failed_emails": failed_emails,
            "failure_reasons": failure_reasons,
            "total": total_valid,
            "invalid_skipped": len(invalid_recipients),
            "invalid_emails": invalid_recipients,
        }

    # ---------- CELERY BATCH SEND (daily-capped, via Brevo) ----------
    logger.info(f"📧 Using CELERY batch send for {total_valid} recipients")

    try:
        from .tasks import send_bulk_email_task

        num_days = (total_valid + DAILY_EMAIL_LIMIT - 1) // DAILY_EMAIL_LIMIT

        # Keep tracking metadata in each payload so deferred daily batches
        # retain it too, without changing the task signature for queued jobs.
        if tags:
            for payload in payloads:
                payload["tags"] = list(tags)

        # One task call - it chunks into DAILY_EMAIL_LIMIT-sized batches and
        # reschedules itself a day later for any remainder. See tasks.py.
        send_bulk_email_task.apply_async(
            args=[payloads, from_email],
            queue="email_queue",
        )

        return {
            "status": "queued",
            "total": total_valid,
            "invalid_skipped": len(invalid_recipients),
            "method": "brevo_batched",
            "note": f"Emails queued in daily batches of up to {DAILY_EMAIL_LIMIT} to stay within Brevo's daily sending limit.",
            "estimated_days": num_days,
        }

    except Exception as e:
        logger.error(f"❌ Failed to queue Celery task: {e}")
        return {"status": "error", "reason": str(e), "total": total_valid}


def send_transactional_email(
    subject,
    message,
    recipient_list,
    from_email=None,
    use_celery_threshold=None,
    template="email/email.html",
    extra_context=None,
    cc=None,
):
    """
    Sends single-user, auth/account-critical transactional email (signup
    and password-reset OTP, security alerts, KYC/withdrawal/transaction
    updates, top-saver notifications, etc.) via Resend, falling back to
    Brevo if Resend errors - e.g. before myfundmobile.com is verified on
    Resend's side (see resend_service.py). Once that verification is done,
    Resend sends stop raising and the fallback goes quiet on its own with
    no further deploy needed.

    Deliberately separate from send_generic_email/Brevo, which stays the
    sender for bulk/campaign email (admin broadcasts, segments) - see
    settings.py's EMAIL CONFIGURATION note. Same call signature as
    send_generic_email (recipient_list, use_celery_threshold accepted for
    drop-in compatibility at call sites migrated from it) since a
    transactional send is always inline/single-recipient in practice -
    use_celery_threshold is accepted but ignored, there's no batching case
    here.

    Optional `cc` (list of email strings) - applied to every recipient in
    recipient_list, for the rare case a reply needs to stay visible to more
    than just the primary recipient.
    """
    if isinstance(recipient_list, str):
        recipient_list = [recipient_list]

    if not recipient_list:
        logger.warning("No recipients provided for transactional email")
        return {"status": "skipped", "reason": "No recipients"}

    from_email = from_email or settings.DEFAULT_FROM_EMAIL
    extra_context = extra_context or {}

    from .services.resend_service import send_email_via_resend
    from .services.brevo_service import send_email_via_brevo

    sent_count = 0
    failed_emails = []
    failure_reasons = []

    for raw_email in recipient_list:
        recipient_email = str(raw_email).strip().lower()

        if not validate_email(recipient_email):
            logger.warning(f"Invalid email skipped: {recipient_email}")
            failed_emails.append(recipient_email)
            failure_reasons.append(f"{recipient_email}: invalid email")
            continue

        payload = personalize_email_payload(
            recipient_email, subject, message, extra_context, template
        )

        try:
            send_email_via_resend(
                to_email=payload["to"],
                subject=payload["subject"],
                html_content=payload["html_message"],
                from_email=from_email,
                cc=cc,
            )
            logger.info(f"✅ Transactional email sent via Resend to {recipient_email}")
            sent_count += 1
            continue

        except Exception as resend_exc:
            logger.warning(
                f"⚠️ Resend failed for {recipient_email}, falling back to Brevo: {resend_exc}"
            )

        try:
            send_email_via_brevo(
                to_email=payload["to"],
                subject=payload["subject"],
                html_content=payload["html_message"],
                from_email=from_email,
                cc=cc,
            )
            logger.info(
                f"✅ Transactional email sent via Brevo fallback to {recipient_email}"
            )
            sent_count += 1

        except Exception as brevo_exc:
            logger.error(
                f"❌ Transactional email failed on both Resend and Brevo for {recipient_email}: {brevo_exc}"
            )
            failed_emails.append(recipient_email)
            failure_reasons.append(f"{recipient_email}: {brevo_exc}")

    return {
        "status": "completed" if sent_count else "error",
        "sent": sent_count,
        "failed": len(failed_emails),
        "failed_emails": failed_emails,
        "failure_reasons": failure_reasons,
        "total": len(recipient_list),
    }


def get_user_balance(user, source):
    if source == "Savings":
        return user.savings
    elif source == "Investment":
        return user.investment
    elif source == "Wallet":
        return user.wallet
    else:
        return 0


def set_user_balance(user, source, amount):
    if source == "Savings":
        user.savings = amount
    elif source == "Investment":
        user.investment = amount
    elif source == "Wallet":
        user.wallet = amount


def split_amount_by_percentage(total_amount, user_percentage_pairs):
    """Split total_amount across users proportionally to their percentage share.

    user_percentage_pairs: iterable of (user_id, percentage) tuples, where
    percentage is out of 100 (does not need to sum to exactly 100).

    Uses the largest-remainder method so the returned shares always sum to
    exactly total_amount (to the cent) - straight proportional rounding can
    otherwise lose or invent pennies.

    Returns: dict of {user_id: Decimal share}, rounded to 2 decimal places.
    """
    from decimal import Decimal, ROUND_DOWN

    total_amount = Decimal(str(total_amount))
    pairs = [(user_id, Decimal(str(pct))) for user_id, pct in user_percentage_pairs]
    total_percentage = sum(pct for _, pct in pairs)

    if total_percentage <= 0 or not pairs:
        return {user_id: Decimal("0.00") for user_id, _ in pairs}

    shares = {}
    remainders = []
    cents_allocated = Decimal("0.00")

    for user_id, pct in pairs:
        exact_share = (total_amount * pct) / total_percentage
        floored_share = exact_share.quantize(Decimal("0.01"), rounding=ROUND_DOWN)
        shares[user_id] = floored_share
        cents_allocated += floored_share
        remainders.append((exact_share - floored_share, user_id))

    leftover_cents = int(((total_amount - cents_allocated) * 100).to_integral_value())

    # Distribute leftover pennies to the largest fractional remainders first,
    # tie-broken deterministically by user_id.
    remainders.sort(key=lambda item: (-item[0], item[1]))
    for i in range(leftover_cents):
        _, user_id = remainders[i % len(remainders)]
        shares[user_id] += Decimal("0.01")

    return shares


def generate_reference(length=20):
    """Generate a unique reference string with allowed characters."""
    allowed_chars = string.ascii_lowercase + string.digits + "-_"
    return "".join(random.choice(allowed_chars) for _ in range(length))


from decimal import Decimal

SAVINGS_DAILY_RATE = Decimal("0.00033")  # ~1% per month
INVESTMENT_DAILY_RATE = Decimal("0.0005")  # ~1.5% per month


# utils.py - Replace the entire calculate_daily_roi function
from django.utils import timezone
from decimal import Decimal
from .models import DailyROIAccrual, ROITransaction


def calculate_daily_roi(user, date=None):
    """Calculate and store daily ROI for user"""
    if date is None:
        date = timezone.now().date()

    # Check if ROI already calculated for today
    if DailyROIAccrual.objects.filter(user=user, date=date).exists():
        accrual = DailyROIAccrual.objects.get(user=user, date=date)
        return accrual.total_roi, accrual.savings_roi, accrual.investment_roi

    # Calculate ROI
    roi_data = user.calculate_daily_roi(date)

    # Create daily accrual record
    accrual = DailyROIAccrual.objects.create(
        user=user,
        date=date,
        savings_balance=user.savings,
        investment_balance=user.investment,
        target_savings_balance=user.target_savings.filter(is_cancelled=False)
        .aggregate(total=Sum("current_amount"))["total"] or 0,
        savings_roi=roi_data["savings_roi"],
        investment_roi=roi_data["investment_roi"],
        total_roi=roi_data["total_roi"],
    )

    # Create ROI transaction records
    if roi_data["savings_roi"] > 0:
        ROITransaction.objects.create(
            user=user,
            amount=roi_data["savings_roi"],
            roi_type="SAVINGS",
            accrued_date=date,
        )

    if roi_data["investment_roi"] > 0:
        ROITransaction.objects.create(
            user=user,
            amount=roi_data["investment_roi"],
            roi_type="INVESTMENT",
            accrued_date=date,
        )

    return roi_data["total_roi"], roi_data["savings_roi"], roi_data["investment_roi"]


def get_user_roi_summary(user, start_date, end_date):
    """Get ROI summary for a date range"""
    accruals = DailyROIAccrual.objects.filter(
        user=user, date__range=[start_date, end_date]
    )

    total_savings_roi = sum(accrual.savings_roi for accrual in accruals)
    total_investment_roi = sum(accrual.investment_roi for accrual in accruals)
    total_roi = sum(accrual.total_roi for accrual in accruals)

    return {
        "savings_roi": total_savings_roi,
        "investment_roi": total_investment_roi,
        "total_roi": total_roi,
        "days_count": accruals.count(),
    }


import requests
import logging
import phonenumbers
from django.conf import settings
from phonenumbers import number_type, PhoneNumberType
import urllib.parse

logger = logging.getLogger(__name__)


# --------------------------------------------------
# PHONE NORMALIZATION (STRICT SINGLE SOURCE OF TRUTH)
# --------------------------------------------------
def normalize_phone(phone_number, region="NG"):
    try:
        phone_number = phone_number.strip().replace(" ", "").replace("-", "")

        if phone_number.startswith("0") and region.upper() == "NG":
            phone_number = "+234" + phone_number[1:]

        parsed = phonenumbers.parse(phone_number, region)

        if not phonenumbers.is_valid_number(parsed):
            return None

        formatted = phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.E164
        )

        # FORCE 234 FORMAT ONLY (NO +)
        return formatted.replace("+", "")

    except Exception:
        return None


# --------------------------------------------------
# SMS SENDER - Payless Bulk SMS HTTP API (JSON body + api_token), per
# https://app.paylessbulksms.com.ng/developers/http-docs "SMS API" - this
# replaces the old SPC query-string GET API (username/password in the URL),
# which the account's dashboard no longer documents as the supported path.
# --------------------------------------------------
def send_sms_via_payless(phone_number, message):
    clean_number = normalize_phone(phone_number)

    if not clean_number:
        logger.error(f"❌ Invalid phone number: {phone_number}")
        return False

    payload = {
        "api_token": settings.PAYLESS_SMS_API_TOKEN,
        "recipient": clean_number,
        "sender_id": settings.PAYLESS_SMS_SENDER_ID,
        "type": "plain",
        "message": message,
    }

    logger.info(f"📲 Sending SMS to {clean_number}")

    try:
        response = requests.post(
            settings.PAYLESS_SMS_SEND_URL,
            json=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=20,
        )
        data = response.json()

        logger.info("Payless HTTP %s, status %s", response.status_code, data.get("status"))

        # Per the docs: {"status": "success", ...} on success,
        # {"status": "error", "message": "..."} on failure.
        return response.status_code == 200 and data.get("status") == "success"

    except Exception as e:
        logger.error(f"❌ SMS Error: {e}")
        return False


# --------------------------------------------------
# VALIDATION WRAPPER (USED BY API)
# --------------------------------------------------
def validate_phone_number(phone_number, region="NG"):
    cleaned = normalize_phone(phone_number, region)

    if not cleaned:
        return {"valid": False, "error": "Invalid phone number format."}

    return {"valid": True, "formatted": cleaned, "error": None}


def send_sms(phone_number, message):
    return send_sms_via_payless(phone_number, message)


import logging
from django.db.models import Q
from rest_framework.exceptions import AuthenticationFailed
from authentication.models import CustomUser

logger = logging.getLogger(__name__)


def authenticate_user_by_email_or_phone(username: str, password: str) -> CustomUser:
    """
    Authenticate a user by email OR phone number.

    Raises AuthenticationFailed if credentials are invalid or user not found.
    """
    username = (username or "").strip()
    password = password or ""

    # Normalize Nigerian phone numbers
    if username.isdigit() and username.startswith("0") and len(username) == 11:
        username = "+234" + username[1:]
    elif username.startswith("+234") and len(username) == 14:
        username = username  # already normalized
    # else, treat it as email or other number formats

    try:
        user = CustomUser.objects.get(
            Q(email__iexact=username) | Q(phone_number__iexact=username)
        )
    except CustomUser.DoesNotExist:
        logger.warning(f"Authentication failed: user not found for '{username}'")
        raise AuthenticationFailed("User not found")

    if not user.check_password(password):
        logger.warning(f"Authentication failed: invalid password for '{username}'")
        raise AuthenticationFailed("Invalid credentials")

    logger.info(f"User authenticated successfully: {user.email}")
    return user


from django.db.models import Sum, F, DecimalField, Q, Window, Case, When
from django.db.models.functions import Coalesce, RowNumber
from django.db import transaction
from django.db import connection
from django.core.cache import cache


def monthly_net_savings(month, year):
    """Per-user net saving for a calendar month - deposits (QuickSave,
    QuickInvest, AutoSave, AutoInvest) minus withdrawals - as a queryset of
    {"user_id", "total"} rows with total > 0. A month counts towards a
    saving streak, and onto the Top Savers board, exactly when a user has a
    row here.

    Same net-of-withdrawals logic as
    CustomUser.update_total_savings_and_investment_this_month() - see that
    method's docstring for why deposits are matched by description prefix
    rather than credited_to (unreliable/unset on the main card-charge
    webhook path) and withdrawals are matched by source + " > " in the
    description (excludes TargetSavings funding debits, which share the same
    source but not that description shape). Previously this only ever
    summed credits, so a user's rank never went down after a withdrawal."""
    deposit_prefixes = Q()
    for prefix in ("QuickSave", "QuickInvest", "AutoSave", "AutoInvest"):
        deposit_prefixes |= Q(description__istartswith=prefix)
    is_withdrawal = Q(
        transaction_type="debit",
        source__in=["SAVINGS", "INVESTMENT"],
        description__icontains=" > ",
    )
    return (
        Transaction.objects.filter(
            date__month=month,
            date__year=year,
            status="confirmed",
        )
        .filter((Q(transaction_type="credit") & deposit_prefixes) | is_withdrawal)
        .values("user_id")
        .annotate(
            total=Coalesce(
                Sum(
                    Case(
                        When(transaction_type="credit", then=F("amount")),
                        When(transaction_type="debit", then=-F("amount")),
                        output_field=DecimalField(max_digits=14, decimal_places=2),
                    )
                ),
                Decimal("0.00"),
                output_field=DecimalField(max_digits=14, decimal_places=2),
            )
        )
        .filter(total__gt=0)
    )


def _update_top_savers_worker():
    connection.close()

    now = timezone.now()
    current_month = now.month
    current_year = now.year
    lock_key = f"top_savers_lock_{current_year}_{current_month}"

    try:
        logger.info(f"Starting top savers update for {current_month}/{current_year}")

        user_amounts = (
            monthly_net_savings(current_month, current_year)
            .annotate(
                rank=Window(
                    expression=RowNumber(),
                    order_by=[F("total").desc(), F("user_id").asc()],
                )
            )
            .order_by("rank")
        )

        ranked = list(user_amounts)

        if not ranked:
            logger.info("No users to rank for this month")
            return

        user_ids = [r["user_id"] for r in ranked]
        users = {
            u.id: u
            for u in CustomUser.objects.filter(id__in=user_ids).only(
                "id", "first_name", "last_name", "email"
            )
        }

        logger.info("Top savers ranking inputs for %s/%s:", current_month, current_year)
        for r in ranked:
            user = users.get(r["user_id"])
            if not user:
                logger.warning(
                    "Top saver ranking skipped unknown user_id=%s total=%s rank=%s",
                    r["user_id"],
                    r["total"],
                    r["rank"],
                )
                continue

            logger.info(
                "TopSaver candidate -> rank=%s user_id=%s name=%s email=%s total_saved=%s",
                r["rank"],
                user.id,
                f"{user.first_name} {user.last_name}".strip(),
                user.email,
                r["total"],
            )

        updated_count = 0
        with transaction.atomic():
            TopSaverHistory.objects.filter(
                month=current_month,
                year=current_year,
            ).delete()

            history_objects = []

            for r in ranked:
                user = users.get(r["user_id"])
                if not user:
                    continue

                history_objects.append(
                    TopSaverHistory(
                        user=user,
                        month=current_month,
                        year=current_year,
                        rank=r["rank"],
                        total_savings=r["total"],
                    )
                )
                updated_count += 1

            if history_objects:
                TopSaverHistory.objects.bulk_create(history_objects)

        logger.info(f"Successfully updated {updated_count} top savers")

    except Exception as exc:
        logger.error(f"Error updating top savers: {str(exc)}", exc_info=True)
    finally:
        cache.delete(lock_key)
        logger.info("Cleared top savers lock for %s/%s", current_month, current_year)
        connection.close()


def update_top_savers():
    """
    Initiates the top savers update in a background thread.
    Returns immediately without blocking.

    Usage:
        update_top_savers()  # Returns immediately, task runs in background
    """
    thread = threading.Thread(
        target=_update_top_savers_worker, daemon=True, name="UpdateTopSaversThread"
    )
    thread.start()
    logger.info("Top savers update thread started")
    # return thread  # Optional: return thread if you need to join() later


from decimal import Decimal
from decimal import Decimal

WITHDRAWAL_CHARGES = {
    "savings": Decimal("0.10"),  # 10%
    "investment": Decimal("0.15"),  # 15%
    "wallet": Decimal("0.00"),  # 0%
}


def calculate_withdrawal_charges(amount: Decimal, source_account: str):
    """
    Business rule (FINAL):
    - Charge is a percentage of the requested amount
    - Net amount = requested amount - charge
    - Scheduled withdrawals are handled BEFORE calling this function
    """
    rate = WITHDRAWAL_CHARGES.get(source_account, Decimal("0.00"))

    charge_amount = (amount * rate).quantize(Decimal("0.01"))
    net_amount = (amount - charge_amount).quantize(Decimal("0.01"))

    return rate, charge_amount, net_amount


import logging
from datetime import date
from decimal import Decimal

from django.db import transaction
from django.utils import timezone

from .models import WithdrawalsRequestToAdmin, CustomUser, Transaction

logger = logging.getLogger(__name__)

ADMIN_ALERT_EMAILS = [
    "tolulopeahmed@gmail.com",
    "janet.adegbenro@gmail.com",
]


def process_scheduled_withdrawal(withdrawal, triggered_by="celery"):
    """
    Safely processes a scheduled withdrawal.

    - Credits user.wallet, not user.savings
    - Creates a separate wallet credit transaction record
    - Marks withdrawal as processed
    - Prevents double-crediting
    - Sends push notification and email after DB commit
    """

    amount = Decimal(withdrawal.total_amount or withdrawal.amount or 0)

    if amount <= 0:
        raise ValueError("Scheduled withdrawal amount must be greater than zero.")

    with transaction.atomic():
        withdrawal = WithdrawalsRequestToAdmin.objects.select_for_update().get(
            pk=withdrawal.pk
        )

        def complete_debit():
            Transaction.objects.filter(
                user_id=withdrawal.user_id, transaction_id=withdrawal.transaction_id,
                transaction_type="debit",
            ).update(status="confirmed", is_processed=True)

        if withdrawal.is_processed:
            if withdrawal.status == "completed":
                complete_debit()
            return "already_processed"

        user = CustomUser.objects.select_for_update().get(pk=withdrawal.user_id)

        credit_transaction_id = f"SWC-{withdrawal.transaction_id}"

        existing_credit = Transaction.objects.filter(
            user=user,
            transaction_id=credit_transaction_id,
            transaction_type="credit",
            status="confirmed",
        ).first()

        if existing_credit:
            withdrawal.is_processed = True
            withdrawal.status = "completed"
            withdrawal.save(update_fields=["is_processed", "status"])
            complete_debit()
            return "already_credited"

        previous_wallet = user.wallet or Decimal("0.00")

        user.wallet = previous_wallet + amount
        user.save(update_fields=["wallet"])

        Transaction.objects.create(
            user=user,
            transaction_type="credit",
            status="confirmed",
            amount=amount,
            total_amount=amount,
            source="SCHEDULED_WITHDRAWAL",
            credited_to="WALLET",
            description="Scheduled Withdrawal Credited to Wallet",
            balance_before=previous_wallet,
            balance_after=user.wallet,
            transaction_id=credit_transaction_id,
        )

        withdrawal.is_processed = True
        # `status` never got flipped to "completed" here even though the
        # credit above is exactly what "completes" the withdrawal - it
        # stayed "pending" forever, which made a fully-processed row look
        # stuck to anyone (support/admin) checking the list view for it.
        withdrawal.status = "completed"
        withdrawal.save(update_fields=["is_processed", "status"])

        # The original debit Transaction (created when the withdrawal was
        # first scheduled) was otherwise never touched by this function -
        # it stayed "pending" forever even after the wallet credit above
        # completed the withdrawal. That ledger gap is exactly what
        # management/commands/fix_scheduled_withdrawals.py had to be
        # written to hand-patch after the fact; closing it here means new
        # withdrawals won't need that patch going forward.
        complete_debit()

    # Same refresh every deposit-completion path already does - without
    # this, a withdrawal debits savings/investment but the ambassador
    # report's cached "Savings + Investment (this month)" figure never
    # goes back down until the user's next deposit happens to trigger it.
    user.update_total_savings_and_investment_this_month()

    try:
        send_push_notification(
            user=user,
            title="Withdrawal Completed ✅",
            message=(
                f"Your scheduled withdrawal of ₦{amount:,.2f} "
                f"has been credited to your MyFund wallet."
            ),
            data={
                "amount": str(amount),
                "type": "scheduled_withdrawal_completed",
                "transaction_id": credit_transaction_id,
            },
            notif_type="SUCCESS",
        )
    except Exception:
        logger.exception(
            "Push notification failed for scheduled withdrawal %s", withdrawal.pk
        )

    try:
        send_generic_email(
            subject="Scheduled Withdrawal Completed ✅",
            message=(
                f"Hi {user.first_name},<br><br>"
                f"Your scheduled withdrawal of ₦{amount:,.2f} has been successfully "
                f"credited to your MyFund wallet.<br><br>"
                "You can now use or withdraw the funds anytime.<br><br>"
                "Thank you for using MyFund."
            ),
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=[user.email],
            template="email/email_light.html",
        )
    except Exception:
        logger.exception("User email failed for scheduled withdrawal %s", withdrawal.pk)

    try:
        send_generic_email(
            subject="[AUTO] Scheduled Withdrawal Processed ✅",
            message=(
                f"Scheduled withdrawal processed successfully.<br><br>"
                f"User: {user.first_name} {user.last_name} ({user.email})<br>"
                f"Amount credited: ₦{amount:,.2f}<br>"
                f"Original Transaction ID: {withdrawal.transaction_id}<br>"
                f"Credit Transaction ID: {credit_transaction_id}<br>"
                f"Triggered by: {triggered_by}<br>"
            ),
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=ADMIN_ALERT_EMAILS,
        )
    except Exception:
        logger.exception(
            "Admin email failed for scheduled withdrawal %s", withdrawal.pk
        )

    if triggered_by == "celery":
        admin_users = get_admin_notify_users(category="transactions")

        for admin_user in admin_users:
            try:
                send_push_notification(
                    user=admin_user,
                    title="Scheduled Withdrawal Completed",
                    message=(
                        f"{user.first_name} {user.last_name}'s scheduled withdrawal "
                        f"of ₦{amount:,.2f} has been credited to wallet by Celery."
                    ),
                    data={
                        "type": "scheduled_withdrawal_completed_admin",
                        "customer_user_id": str(user.pk),
                        "customer_email": user.email,
                        "amount": str(amount),
                        "transaction_id": credit_transaction_id,
                    },
                    notif_type="SUCCESS",
                )
            except Exception:
                logger.exception(
                    "Admin push failed for scheduled withdrawal %s to %s",
                    withdrawal.pk,
                    admin_user.email,
                )

    return "processed"


def get_next_payout_date(today: date) -> date:
    year = today.year
    payout_dates = [
        date(year, 1, 1),
        date(year, 4, 1),
        date(year, 7, 1),
        date(year, 10, 1),
    ]

    for payout in payout_dates:
        if today < payout:
            return payout

    return date(year + 1, 1, 1)


import requests
from django.conf import settings

PAYSTACK_BASE_URL = "https://api.paystack.co"


def get_paystack_headers():
    return {
        "Authorization": f"Bearer {settings.PAYSTACK_SECRET_KEY}",
        "Content-Type": "application/json",
    }


def create_paystack_recipient(account_name, account_number, bank_code):
    """
    Create a Paystack transfer recipient for withdrawals.
    Returns the recipient_code on success, else None.
    """
    payload = {
        "type": "nuban",
        "name": account_name,
        "account_number": account_number,
        "bank_code": bank_code,
        "currency": "NGN",
    }

    try:
        response = requests.post(
            f"{PAYSTACK_BASE_URL}/transferrecipient",
            json=payload,
            headers=get_paystack_headers(),
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        print(f"Paystack recipient request failed: {e}")
        return None
    except ValueError:
        print("Invalid JSON response from Paystack recipient endpoint")
        return None

    if not response.ok or not data.get("status"):
        print("PAYSTACK RECIPIENT RESPONSE:", response.status_code, data)
        return None

    recipient_data = data.get("data", {}) or {}
    return recipient_data.get("recipient_code")


def create_paystack_customer(user):
    """
    Create a Paystack customer if the user does not already have one.
    Returns: (success: bool, result: customer_code or error dict)
    """

    existing_code = getattr(user, "paystack_customer_code", None)

    if existing_code:
        existing_code = str(existing_code).strip()

        # Guard against corrupted tuple-like values accidentally stored
        if existing_code.startswith("CUS_"):
            return True, existing_code

        # If corrupted, clear it and recreate
        user.paystack_customer_code = None
        user.save(update_fields=["paystack_customer_code"])

    payload = {
        "email": user.email,
        "first_name": getattr(user, "first_name", "") or "",
        "last_name": getattr(user, "last_name", "") or "",
        "phone": (
            getattr(user, "phone_number", None) or getattr(user, "phone", None) or ""
        ),
    }

    try:
        response = requests.post(
            f"{PAYSTACK_BASE_URL}/customer",
            json=payload,
            headers=get_paystack_headers(),
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"Paystack customer request failed: {str(e)}"}
    except ValueError:
        return False, {
            "message": "Invalid JSON response from Paystack customer endpoint"
        }

    if not response.ok or not data.get("status"):
        return False, data

    customer_data = data.get("data", {}) or {}
    customer_code = customer_data.get("customer_code")

    if not customer_code or not str(customer_code).startswith("CUS_"):
        return False, {
            "message": "Customer code missing or invalid from Paystack response",
            "raw": data,
        }

    user.paystack_customer_code = str(customer_code).strip()
    user.save(update_fields=["paystack_customer_code"])

    return True, user.paystack_customer_code


def identify_paystack_customer(user, bvn, bank_code, account_number):
    """
    Trigger Paystack customer identification for DVA creation.
    Returns: (success: bool, result: response dict)
    Only returns success when identification is completed, not merely accepted.
    """

    customer_code = getattr(user, "paystack_customer_code", None)

    if not customer_code or not str(customer_code).startswith("CUS_"):
        ok, result = create_paystack_customer(user)
        if not ok:
            return False, result
        customer_code = result
    else:
        customer_code = str(customer_code).strip()

    payload = {
        "country": "NG",
        "type": "bank_account",
        "account_number": account_number,
        "bvn": bvn,
        "bank_code": bank_code,
        "first_name": getattr(user, "first_name", "") or "",
        "last_name": getattr(user, "last_name", "") or "",
    }

    print("PAYSTACK IDENTIFICATION PAYLOAD:", payload)
    print("PAYSTACK IDENTIFICATION CUSTOMER CODE:", customer_code)

    try:
        response = requests.post(
            f"{PAYSTACK_BASE_URL}/customer/{customer_code}/identification",
            json=payload,
            headers=get_paystack_headers(),
            timeout=30,
        )

        print("PAYSTACK IDENTIFICATION STATUS CODE:", response.status_code)
        print("PAYSTACK IDENTIFICATION HEADERS:", dict(response.headers))
        print("PAYSTACK IDENTIFICATION RAW TEXT:", response.text)

        try:
            data = response.json()
        except ValueError:
            return False, {
                "message": "Paystack identification endpoint returned a non-JSON response.",
                "status_code": response.status_code,
                "raw_text": response.text,
            }

    except requests.RequestException as e:
        print("PAYSTACK IDENTIFICATION REQUEST FAILED:", str(e))
        return False, {"message": f"Paystack identification request failed: {str(e)}"}

    print("PAYSTACK IDENTIFICATION RESPONSE JSON:", data)

    if response.status_code == 200 and data.get("status") is True:
        return True, data

    return False, {
        "message": data.get("message", "Customer identification not yet completed."),
        "status_code": response.status_code,
        "raw": data,
        "raw_text": response.text,
    }


def create_dedicated_account(user, preferred_bank="wema-bank", force_create=False):
    """
    Create a Paystack dedicated virtual account after customer identification.
    Returns: (success: bool, result: account dict or error dict)

    If force_create=True, do not trust locally saved DVA fields; attempt fresh creation from Paystack.
    """
    existing_account_number = getattr(user, "dva_account_number", None)

    if existing_account_number and not force_create:
        return True, {
            "account_number": existing_account_number,
            "bank_name": getattr(user, "dva_bank_name", ""),
            "account_name": getattr(user, "dva_account_name", ""),
            "account_id": getattr(user, "dva_account_id", ""),
        }

    if not getattr(user, "paystack_customer_code", None):
        return False, {"message": "User has no Paystack customer code"}

    payload = {
        "customer": user.paystack_customer_code,
        "preferred_bank": preferred_bank,
    }

    try:
        response = requests.post(
            f"{PAYSTACK_BASE_URL}/dedicated_account",
            json=payload,
            headers=get_paystack_headers(),
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"Paystack DVA request failed: {str(e)}"}
    except ValueError:
        return False, {
            "message": "Invalid JSON response from Paystack dedicated account endpoint"
        }

    print("CREATE DVA STATUS CODE:", response.status_code)
    print("CREATE DVA RESPONSE:", data)

    if not response.ok or not data.get("status"):
        return False, data

    dedicated = data.get("data", {}) or {}
    bank = dedicated.get("bank", {}) or {}

    account_number = dedicated.get("account_number")
    account_name = dedicated.get("account_name")
    account_id = dedicated.get("id")

    if not account_number:
        return False, {
            "message": "Account number missing from Paystack DVA response",
            "raw": data,
        }

    user.dva_account_number = account_number
    user.dva_account_name = account_name
    user.dva_bank_name = bank.get("name")
    user.dva_account_id = str(account_id) if account_id is not None else None

    update_fields = [
        "dva_account_number",
        "dva_account_name",
        "dva_bank_name",
        "dva_account_id",
    ]

    if hasattr(user, "dva_assigned_at"):
        user.dva_assigned_at = timezone.now()
        update_fields.append("dva_assigned_at")

    user.save(update_fields=update_fields)

    return True, {
        "account_number": user.dva_account_number,
        "bank_name": user.dva_bank_name,
        "account_name": user.dva_account_name,
        "account_id": user.dva_account_id,
    }


# DVA MANAGEMENT - Utility to normalize bank names to Paystack provider slugs
def normalize_provider_slug(bank_name):
    """
    Convert common bank names to Paystack provider slugs.
    Defaults to wema-bank if unknown.
    """
    if not bank_name:
        return "wema-bank"

    value = str(bank_name).strip().lower()

    mapping = {
        "wema bank": "wema-bank",
        "wema": "wema-bank",
        "titan paystack": "titan-paystack",
        "titan": "titan-paystack",
    }

    return mapping.get(value, value.replace(" ", "-"))


def clear_local_dva_fields(user, save=True):
    """
    Clear locally stored DVA fields on the user.
    Does NOT reset paystack_identified by default.
    """
    user.dva_account_number = None
    user.dva_account_name = None
    user.dva_bank_name = None
    user.dva_account_id = None

    update_fields = [
        "dva_account_number",
        "dva_account_name",
        "dva_bank_name",
        "dva_account_id",
    ]

    if hasattr(user, "dva_assigned_at"):
        user.dva_assigned_at = None
        update_fields.append("dva_assigned_at")

    if save:
        user.save(update_fields=update_fields)

    return True, {
        "message": "Local DVA fields cleared successfully.",
        "cleared_fields": update_fields,
    }


def fetch_dedicated_account_by_id(dedicated_account_id):
    """
    Fetch a dedicated account directly from Paystack by DVA id.
    Returns: (success: bool, result: dict)
    """
    if not dedicated_account_id:
        return False, {"message": "No dedicated account id provided."}

    try:
        response = requests.get(
            f"{PAYSTACK_BASE_URL}/dedicated_account/{dedicated_account_id}",
            headers=get_paystack_headers(),
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"Fetch DVA request failed: {str(e)}"}
    except ValueError:
        return False, {"message": "Invalid JSON response from fetch DVA endpoint"}

    if not response.ok or not data.get("status"):
        return False, {
            "message": data.get("message", "Failed to fetch dedicated account"),
            "raw": data,
            "status_code": response.status_code,
        }

    return True, data.get("data", {}) or {}


def list_dedicated_accounts_for_customer(user):
    """
    List dedicated accounts for a user's Paystack customer code.
    Returns: (success: bool, result: list|dict)
    """
    customer_code = getattr(user, "paystack_customer_code", None)
    if not customer_code:
        return False, {"message": "User has no Paystack customer code."}

    try:
        response = requests.get(
            f"{PAYSTACK_BASE_URL}/dedicated_account",
            headers=get_paystack_headers(),
            params={"customer": customer_code},
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"List DVA request failed: {str(e)}"}
    except ValueError:
        return False, {"message": "Invalid JSON response from list DVA endpoint"}

    if not response.ok or not data.get("status"):
        return False, {
            "message": data.get("message", "Failed to list dedicated accounts"),
            "raw": data,
            "status_code": response.status_code,
        }

    return True, data.get("data", []) or []


def requery_dedicated_account(user, query_date=None):
    """
    Trigger Paystack requery for a user's DVA.
    Uses account number and provider slug.
    Returns: (success: bool, result: dict)
    """
    account_number = getattr(user, "dva_account_number", None)
    if not account_number:
        return False, {"message": "User has no local DVA account number to requery."}

    provider_slug = normalize_provider_slug(getattr(user, "dva_bank_name", None))
    query_date = query_date or date.today().isoformat()

    try:
        response = requests.get(
            f"{PAYSTACK_BASE_URL}/dedicated_account/requery",
            headers=get_paystack_headers(),
            params={
                "account_number": account_number,
                "provider_slug": provider_slug,
                "date": query_date,
            },
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"Requery DVA request failed: {str(e)}"}
    except ValueError:
        return False, {"message": "Invalid JSON response from requery DVA endpoint"}

    if not response.ok or not data.get("status"):
        return False, {
            "message": data.get("message", "Failed to requery dedicated account"),
            "raw": data,
            "status_code": response.status_code,
        }

    return True, data


def sync_user_dva_from_paystack(user):
    """
    Sync the user's local DVA fields from Paystack.
    Priority:
    1. Fetch by local dva_account_id if available
    2. Otherwise list by paystack_customer_code and select an assigned account
    3. If no assigned DVA exists, clear local DVA fields

    Returns: (success: bool, result: dict)
    """
    dedicated = None

    local_dva_id = getattr(user, "dva_account_id", None)
    if local_dva_id:
        ok, result = fetch_dedicated_account_by_id(local_dva_id)
        if ok:
            dedicated = result
        else:
            print(f"Fetch by local DVA id failed for {user.email}: {result}")

    if dedicated is None:
        ok, result = list_dedicated_accounts_for_customer(user)
        if not ok:
            return False, result

        accounts = result or []

        assigned_accounts = [item for item in accounts if item.get("assigned") is True]

        if assigned_accounts:
            # Pick the latest by created_at/update order returned by Paystack
            dedicated = assigned_accounts[0]
        else:
            clear_local_dva_fields(user, save=True)
            return True, {
                "message": "No assigned DVA found on Paystack. Local DVA fields cleared.",
                "action": "cleared_local_dva",
            }

    bank = dedicated.get("bank", {}) or {}
    account_id = dedicated.get("id")
    account_number = dedicated.get("account_number")
    account_name = dedicated.get("account_name")
    assigned = dedicated.get("assigned", False)

    if not assigned or not account_number:
        clear_local_dva_fields(user, save=True)
        return True, {
            "message": "Dedicated account is not assigned on Paystack. Local fields cleared.",
            "action": "cleared_local_dva",
            "raw": dedicated,
        }

    user.dva_account_number = account_number
    user.dva_account_name = account_name
    user.dva_bank_name = bank.get("name")
    user.dva_account_id = str(account_id) if account_id is not None else None

    update_fields = [
        "dva_account_number",
        "dva_account_name",
        "dva_bank_name",
        "dva_account_id",
    ]

    if hasattr(user, "dva_assigned_at") and not getattr(user, "dva_assigned_at", None):
        user.dva_assigned_at = timezone.now()
        update_fields.append("dva_assigned_at")

    user.save(update_fields=update_fields)

    return True, {
        "message": "Local DVA synced successfully from Paystack.",
        "account_number": user.dva_account_number,
        "bank_name": user.dva_bank_name,
        "account_name": user.dva_account_name,
        "account_id": user.dva_account_id,
        "raw": dedicated,
    }


def deactivate_user_dva(user, clear_local=True):
    """
    Deactivate (unassign) a user's dedicated account on Paystack.
    Optionally clears local DVA fields after Paystack success.

    Returns: (success: bool, result: dict)
    """
    dedicated_account_id = getattr(user, "dva_account_id", None)

    if not dedicated_account_id:
        return False, {"message": "User has no local DVA account id."}

    try:
        response = requests.delete(
            f"{PAYSTACK_BASE_URL}/dedicated_account/{dedicated_account_id}",
            headers=get_paystack_headers(),
            timeout=30,
        )
        data = response.json()
    except requests.RequestException as e:
        return False, {"message": f"Deactivate DVA request failed: {str(e)}"}
    except ValueError:
        return False, {"message": "Invalid JSON response from deactivate DVA endpoint"}

    if not response.ok or not data.get("status"):
        return False, {
            "message": data.get("message", "Failed to deactivate dedicated account"),
            "raw": data,
            "status_code": response.status_code,
        }

    result = {
        "message": data.get("message", "Dedicated account deactivated successfully."),
        "raw": data,
    }

    if clear_local:
        clear_local_dva_fields(user, save=True)
        result["local_clear"] = True

    return True, result


def recreate_user_dva(user, preferred_bank="wema-bank"):
    """
    Recreate a user's DVA from admin.
    Requires a Paystack customer code and successful identification.
    """
    if not getattr(user, "paystack_customer_code", None):
        return False, {"message": "User has no Paystack customer code."}

    if not getattr(user, "paystack_identified", False):
        return False, {
            "message": "User is not currently marked as Paystack identified."
        }

    return create_dedicated_account(
        user,
        preferred_bank=preferred_bank,
        force_create=True,
    )


from decimal import Decimal
from django.utils import timezone

from .models import Transaction
from .utils import send_generic_email, send_push_notification


from decimal import Decimal
from django.db import transaction as db_transaction
from django.utils import timezone


def approve_quicksave_credit(
    *,
    user,
    amount,
    transaction_id,
    description="QuickSave (Transfer)",
    source="BANK_TRANSFER",
    paystack_reference=None,
    paystack_auth_code=None,
):
    amount = Decimal(str(amount))

    with db_transaction.atomic():
        locked_user = type(user).objects.select_for_update().get(pk=user.pk)

        tx = (
            Transaction.objects.select_for_update()
            .filter(
                user=locked_user,
                transaction_id=transaction_id,
                status="pending",
            )
            .first()
        )

        if not tx:
            return False, f"Pending transaction {transaction_id} not found."

        previous_balance = locked_user.savings or Decimal("0.00")
        new_balance = previous_balance + amount

        locked_user.savings = new_balance
        locked_user.save(update_fields=["savings"])

        tx.status = "confirmed"
        tx.description = description
        tx.source = source
        tx.credited_to = "SAVINGS"
        tx.amount = amount
        tx.service_charge = Decimal("0.00")
        tx.total_amount = amount
        tx.balance_before = previous_balance
        tx.balance_after = new_balance
        tx.paystack_reference = paystack_reference
        tx.paystack_auth_code = paystack_auth_code
        tx.save(
            update_fields=[
                "status",
                "description",
                "source",
                "credited_to",
                "amount",
                "service_charge",
                "total_amount",
                "balance_before",
                "balance_after",
                "paystack_reference",
                "paystack_auth_code",
            ]
        )

    if locked_user.referral:
        locked_user.confirm_referral_rewards(is_referrer=False)

    locked_user.update_total_savings_and_investment_this_month()
    locked_user.save(
        update_fields=[
            "total_savings_and_investments_this_month",
            "updated_at",
        ]
    )

    send_generic_email(
        subject="QuickSave Updated! ✅",
        message=(
            f"Hi {locked_user.first_name},<br><br>"
            f"Your QuickSave deposit of ₦{amount:,.2f} "
            f"has been confirmed and added to your Savings account."
        ),
        from_email="MyFund <info@myfundmobile.com>",
        recipient_list=[locked_user.email],
    )

    send_push_notification(
        user=locked_user,
        title="QuickSave Approved ✅",
        message=(
            f"Hi {locked_user.first_name}, your transfer of "
            f"₦{amount:,.2f} has been added to your Savings account."
        ),
        data={
            "amount": str(amount),
            "transaction_id": tx.transaction_id,
            "type": "QuickSave",
            "source": source,
            "status": "confirmed",
            "paystack_reference": paystack_reference,
        },
        notif_type="CREDIT",
    )

    return True, "QuickSave approved successfully."


from decimal import Decimal
from django.db import transaction as db_transaction
from django.utils import timezone


def approve_quickinvest_credit(
    *,
    user,
    amount,
    transaction_id,
    description="QuickInvest (Transfer)",
    source="BANK_TRANSFER",
):
    amount = Decimal(str(amount))

    with db_transaction.atomic():
        locked_user = type(user).objects.select_for_update().get(pk=user.pk)

        tx = (
            Transaction.objects.select_for_update()
            .filter(
                user=locked_user,
                transaction_id=transaction_id,
                status="pending",
            )
            .first()
        )

        if not tx:
            return False, f"Pending transaction {transaction_id} not found."

        previous_balance = locked_user.investment or Decimal("0.00")
        new_balance = previous_balance + amount

        locked_user.investment = new_balance
        locked_user.save(update_fields=["investment"])

        tx.status = "confirmed"
        tx.description = description
        tx.source = source
        tx.credited_to = "INVESTMENT"
        tx.amount = amount
        tx.service_charge = Decimal("0.00")
        tx.total_amount = amount
        tx.balance_before = previous_balance
        tx.balance_after = new_balance
        tx.save(
            update_fields=[
                "status",
                "description",
                "source",
                "credited_to",
                "amount",
                "service_charge",
                "total_amount",
                "balance_before",
                "balance_after",
            ]
        )

    if locked_user.referral:
        locked_user.confirm_referral_rewards(is_referrer=False)

    locked_user.update_total_savings_and_investment_this_month()

    send_generic_email(
        subject="QuickInvest Updated! ✅",
        message=(
            f"Hi {locked_user.first_name},<br><br>"
            f"Your QuickInvest deposit of ₦{amount:,.2f} "
            f"has been confirmed and added to your Investment account."
        ),
        from_email="MyFund <info@myfundmobile.com>",
        recipient_list=[locked_user.email],
    )

    send_push_notification(
        user=locked_user,
        title="QuickInvest Approved ✅",
        message=(
            f"Hi {locked_user.first_name}, your transfer of "
            f"₦{amount:,.2f} has been added to your Investment account."
        ),
        data={
            "amount": str(amount),
            "transaction_id": tx.transaction_id,
            "type": "QuickInvest",
            "source": source,
            "status": "confirmed",
        },
        notif_type="CREDIT",
    )

    return True, "QuickInvest approved successfully."


import requests
from django.conf import settings


def requery_paystack_dva(account_number):
    url = f"https://api.paystack.co/dedicated_account/requery?account_number={account_number}"

    headers = {
        "Authorization": f"Bearer {settings.PAYSTACK_SECRET_KEY}",
        "Content-Type": "application/json",
    }

    response = requests.get(url, headers=headers, timeout=60)

    try:
        data = response.json()
    except Exception:
        data = {"status": False, "message": response.text}

    return response.status_code, data


def send_ambassador_status_notification(user, became_ambassador=True):
    """
    Send push notification + email when ambassador status changes.

    Mentions the user's ambassador_cohort (see AmbassadorCohort's
    docstring) when one is assigned - reads it fresh off `user` at call
    time, so callers that set the cohort before granting (e.g. the mobile
    "which cohort?" picker - see AdminUserDetailScreen.handleGrantAmbassador,
    which assigns the cohort THEN grants, in that order, specifically so
    it's already on `user` by the time this fires) get it named in the
    message. Silently omitted if no cohort is set yet - "No cohort yet" is
    a valid state (see set_user_ambassador_cohort), not an error.
    """
    try:
        cohort_number = (
            user.ambassador_cohort.cohort_number if user.ambassador_cohort_id else None
        )
        cohort_note = f" You've been placed in Cohort {cohort_number}." if cohort_number else ""

        if became_ambassador:
            push_title = "🎉 You are now a MyFund Ambassador!"
            push_message = (
                f"Hi {user.first_name}, congratulations! "
                "Your account has been updated to Ambassador status."
                f"{cohort_note}"
                " You now have access to the MyFund Ambassador portal and benefits. Enjoy!"
            )

            email_subject = "You are now a MyFund Ambassador 🎉"
            email_message = (
                f"Hi {user.first_name},<br><br>"
                "Congratulations! Your MyFund account has been updated to "
                "<b>Ambassador status</b>."
                + (f" You've been placed in <b>Cohort {cohort_number}</b>." if cohort_number else "")
                + "<br><br>"
                "You can now enjoy ambassador-related benefits and opportunities on MyFund.<br><br>"
                "Keep winning with MyFund. 🚀"
            )

            data = {
                "type": "AMBASSADOR_GRANTED",
                "is_ambassador": True,
                "ambassador_cohort": cohort_number,
            }
        else:
            push_title = "Ambassador Status Updated"
            push_message = (
                f"Hi {user.first_name}, your MyFund Ambassador status has been removed."
                f"{f' (You were previously in Cohort {cohort_number}.)' if cohort_number else ''}"
            )

            email_subject = "Your MyFund Ambassador Status Was Updated"
            email_message = (
                f"Hi {user.first_name},<br><br>"
                "Your MyFund Ambassador status has been removed from your account."
                + (f" You were previously in Cohort {cohort_number}." if cohort_number else "")
                + "<br><br>"
                "If you believe this was done in error, please contact support.<br><br>"
                "MyFund Team"
            )

            data = {
                "type": "AMBASSADOR_REVOKED",
                "is_ambassador": False,
                "ambassador_cohort": cohort_number,
            }

        # Push
        try:
            send_push_notification(
                user=user,
                title=push_title,
                message=push_message,
                data=data,
                notif_type="SYSTEM",
            )
        except Exception as push_error:
            logger.error(
                f"Failed to send ambassador push to {user.email}: {push_error}"
            )

        # Email
        try:
            send_generic_email(
                subject=email_subject,
                message=email_message,
                from_email="MyFund <info@myfundmobile.com>",
                recipient_list=[user.email],
            )
        except Exception as email_error:
            logger.error(
                f"Failed to send ambassador email to {user.email}: {email_error}"
            )

    except Exception as e:
        logger.error(f"Ambassador notification error for {user.email}: {e}")


def send_account_activated_email(user):
    """
    Email (no push - they've never logged in, so there's no push token)
    when an admin switches an inactive account on, e.g. someone who never
    managed to enter their signup OTP. Worded for that and for plain
    reactivations alike, since nothing on the account tells them apart
    (last_login isn't maintained). Google/Apple-only accounts are told to
    use that button; everyone else gets the Forgot Password route.
    """
    from .views import social_login_provider
    from .models import UserPassword

    has_password = bool(user.password_record_id) or UserPassword.objects.filter(user=user).exists()
    button = (
        '<a href="{url}" style="display:inline-block;padding:12px 22px;border-radius:10px;'
        'background:#4C28BC;color:#ffffff;text-decoration:none;font-weight:bold">{label}</a>'
    )
    if has_password:
        how = (
            "Log in with your email or phone number and your password.<br><br>"
            "<b>Forgot your password?</b> Tap <b>Forgot Password?</b> on the login screen "
            "and we'll send you a code to set a new one."
        )
    else:
        name = {"google": "Google", "apple": "Apple"}.get(social_login_provider(user), "Google or Apple")
        how = (
            f"You signed up with {name}, so just open the MyFund app and tap "
            f"<b>Continue with {name}</b> - no password needed."
        )

    message = (
        f"Hi {user.first_name},<br><br>"
        f"Good news - your MyFund account (<b>{user.email}</b>) is now active. "
        "You don't need a verification code any more.<br><br>"
        f"{how}<br><br>"
        + button.format(url="https://www.myfundmobile.com/login", label="Log in to MyFund")
        + "<br><br>"
        "Don't have the app? Get it on "
        '<a href="https://play.google.com/store/apps/details?id=com.tolulopeahmed.MyFundMobile">Google Play</a> or the '
        '<a href="https://apps.apple.com/ng/app/myfund-save-co-own-properties/id6747445574">App Store</a>.<br><br>'
        "If you need any help, just reply to this email.<br><br>"
        "MyFund Team"
    )
    try:
        send_transactional_email(
            subject="Your MyFund account is now active ✅",
            message=message,
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=[user.email],
        )
    except Exception as e:
        logger.error(f"Account activated email failed for {user.email}: {e}")


def send_influencer_status_notification(user, became_influencer=True):
    """
    Send push notification + email when influencer status changes - same
    treatment as send_ambassador_status_notification above, just worded
    for the influencer track.
    """
    try:
        if became_influencer:
            push_title = "🎉 You are now a MyFund Influencer!"
            push_message = (
                f"Hi {user.first_name}, congratulations! "
                "Your account has been updated to Influencer status. Enjoy!"
            )

            email_subject = "You are now a MyFund Influencer 🎉"
            email_message = (
                f"Hi {user.first_name},<br><br>"
                "Congratulations! Your MyFund account has been updated to "
                "<b>Influencer status</b>.<br><br>"
                "You can now enjoy influencer-related benefits and opportunities on MyFund.<br><br>"
                "Keep winning with MyFund. 🚀"
            )

            data = {
                "type": "INFLUENCER_GRANTED",
                "is_influencer": True,
            }
        else:
            push_title = "Influencer Status Updated"
            push_message = (
                f"Hi {user.first_name}, your MyFund Influencer status has been removed."
            )

            email_subject = "Your MyFund Influencer Status Was Updated"
            email_message = (
                f"Hi {user.first_name},<br><br>"
                "Your MyFund Influencer status has been removed from your account.<br><br>"
                "If you believe this was done in error, please contact support.<br><br>"
                "MyFund Team"
            )

            data = {
                "type": "INFLUENCER_REVOKED",
                "is_influencer": False,
            }

        # Push
        try:
            send_push_notification(
                user=user,
                title=push_title,
                message=push_message,
                data=data,
                notif_type="SYSTEM",
            )
        except Exception as push_error:
            logger.error(
                f"Failed to send influencer push to {user.email}: {push_error}"
            )

        # Email
        try:
            send_generic_email(
                subject=email_subject,
                message=email_message,
                from_email="MyFund <info@myfundmobile.com>",
                recipient_list=[user.email],
            )
        except Exception as email_error:
            logger.error(
                f"Failed to send influencer email to {user.email}: {email_error}"
            )

    except Exception as e:
        logger.error(f"Influencer notification error for {user.email}: {e}")


def grant_user_influencer_status(user):
    """
    Grant influencer status and notify the user.
    Returns True if the status changed.
    """
    if user.is_influencer:
        return False

    user.is_influencer = True
    user.save(update_fields=["is_influencer"])

    send_influencer_status_notification(user=user, became_influencer=True)

    return True


def revoke_user_influencer_status(user):
    """
    Revoke influencer status and notify the user.
    Returns True if the status changed.
    """
    if not user.is_influencer:
        return False

    user.is_influencer = False
    user.save(update_fields=["is_influencer"])

    send_influencer_status_notification(user=user, became_influencer=False)

    return True


def grant_user_ambassador_status(user):
    """
    Grant ambassador status and notify the user.
    Returns True if the status changed.
    """
    if user.is_ambassador:
        return False

    user.is_ambassador = True
    user.save(update_fields=["is_ambassador"])

    send_ambassador_status_notification(
        user=user,
        became_ambassador=True,
    )

    return True


def revoke_user_ambassador_status(user):
    """
    Revoke ambassador status and notify the user.
    Returns True if the status changed.
    """
    if not user.is_ambassador:
        return False

    user.is_ambassador = False
    user.save(update_fields=["is_ambassador"])

    send_ambassador_status_notification(
        user=user,
        became_ambassador=False,
    )

    return True


from django.utils import timezone
from .models import AmbassadorAttendanceSubmission


def get_user_monthly_attendance_count(user):
    now = timezone.now()
    current_month = now.strftime("%Y-%m")
    return AmbassadorAttendanceSubmission.objects.filter(
        user=user,
        month=current_month,
    ).count()


from datetime import timedelta
from decimal import Decimal
from django.db import transaction
from django.db.models import Sum
from django.utils import timezone

from .models import (
    CustomUser,
    AmbassadorMonthlyReport,
    AmbassadorAttendanceSubmission,
    Transaction,
)


def check_ambassador_referral_holds(now=None):
    """Marks confirmed referrals who dropped below ₦10,000 during the hold
    (their ambassador loses the confirmed points) and tells each ambassador
    why. Runs after the daily 12 noon snapshot."""
    from .models import AmbassadorPointConfig, mark_broken_referral_holds

    config = AmbassadorPointConfig.get_active()
    broken = mark_broken_referral_holds(config.confirmed_hold_days, now=now)
    for referral in broken:
        ambassador = referral.referral
        month_label = referral.referral_reward_confirmed_at.strftime("%B %Y")
        points = config.confirmed_points
        try:
            send_transactional_email(
                subject=f"{points:,.0f} Points Removed: {referral.first_name}'s Savings Dropped",
                message=(
                    f"Hi {ambassador.first_name},<br><br>"
                    f"Your referral <b>{referral.first_name}</b> was confirmed in {month_label}, but their "
                    f"savings dropped below ₦10,000 within {config.confirmed_hold_days} days, so the "
                    f"confirmed-referral points come off:<br><br>"
                    f'<span style="font-size:20px"><b>−{points:,.0f} points ({month_label})</b></span><br><br>'
                    f"Confirmed points count when a referral keeps ₦10,000 or more saved for "
                    f"{config.confirmed_hold_days} days. Encourage {referral.first_name} to keep saving - "
                    f"your sign-up and first-deposit points for them stay.<br><br>"
                    f"Keep up the great work! 💜"
                ),
                from_email="MyFund <info@myfundmobile.com>",
                recipient_list=[ambassador.email],
            )
        except Exception as e:
            logger.warning(f"Hold-broken email failed for {ambassador.email}: {e}")
        try:
            send_push_notification(
                user=ambassador,
                title=f"−{points:,.0f} points: {referral.first_name}'s savings dropped",
                message=(
                    f"{referral.first_name} dropped below ₦10,000 within {config.confirmed_hold_days} days "
                    f"of being confirmed, so the {points:,.0f} confirmed points were removed from {month_label}."
                ),
                data={"type": "AMBASSADOR_REFERRAL_HOLD_BROKEN", "referral_id": referral.id},
                notif_type="SYSTEM",
            )
        except Exception as e:
            logger.warning(f"Hold-broken push failed for {ambassador.email}: {e}")
    return len(broken)


def check_stuck_referrals():
    """Daily safety net for referrals that have saved enough but were never
    confirmed (confirmation only runs on a deposit, and gives up silently on
    duplicate or missing reward records). Confirms the ones that can be,
    and emails the founder the ones that need a human. Returns
    (confirmed, stuck)."""
    from django.db.models import Q
    from .models import AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD, CustomUser

    candidates = CustomUser.objects.filter(
        referral__isnull=False, referral_reward_granted=False, is_deleted=False,
    ).filter(
        Q(investment__gte=100000) | Q(savings__gte=20000)
        | Q(savings__gte=AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD)
        & (Q(referral__is_ambassador=True) | Q(referral__is_influencer=True))
    ).select_related("referral")

    confirmed, stuck = [], []
    for user in candidates:
        try:
            user.confirm_referral_rewards(is_referrer=True)
            user.refresh_from_db(fields=["referral_reward_granted"])
        except Exception as e:
            logger.error(f"Stuck-referral confirmation failed for user {user.pk}: {e}")
        (confirmed if user.referral_reward_granted else stuck).append(user)

    if stuck:
        rows = "".join(
            f"<li><b>{u.first_name} {u.last_name}</b> ({u.email}), referred by "
            f"{u.referral.first_name} {u.referral.last_name} ({u.referral.email}): "
            f"savings ₦{u.savings:,.0f}, investment ₦{u.investment:,.0f}</li>"
            for u in stuck
        )
        try:
            send_transactional_email(
                subject=f"{len(stuck)} referral(s) need a manual check",
                message=(
                    "These referrals have saved enough to be confirmed, but their reward "
                    "records are duplicated or missing, so the system didn't pay them out "
                    f"automatically:<br><ul>{rows}</ul>"
                    "Please check their Referral Reward transactions in admin and confirm them "
                    "by hand. This email repeats daily until they're resolved."
                ),
                from_email="MyFund <info@myfundmobile.com>",
                recipient_list=[ALWAYS_ADMIN_NOTIFY_EMAIL],
            )
        except Exception as e:
            logger.warning(f"Stuck-referral email failed: {e}")
    if confirmed or stuck:
        logger.info(f"Stuck referrals: {len(confirmed)} confirmed, {len(stuck)} need a manual check")
    return confirmed, stuck


def notify_ambassador_report_autosubmitted(report):
    """Email + push so an ambassador knows the system filed their report
    (manual submissions get the same via send_ambassador_report_notifications_task)."""
    from datetime import datetime

    user = report.user
    month_label = datetime.strptime(report.month, "%Y-%m").strftime("%B %Y")
    points = report.total_points_awarded
    try:
        send_transactional_email(
            subject=f"Your {month_label} Ambassador Report Was Submitted for You 📋",
            message=(
                f"Hi {user.first_name},<br><br>"
                f"You didn't submit your ambassador report for {month_label}, so we've submitted it "
                f"for you using the figures MyFund already tracks:<br><br>"
                f'<span style="font-size:20px"><b>{points:,.2f} points</b></span><br>'
                f"(about <b>₦{report.stipend_amount:,.2f}</b> stipend, once approved)<br><br>"
                f"Sign-ups: <b>{report.signups_approved}</b><br>"
                f"Referrals' first deposits: <b>{report.first_deposits_approved}</b><br>"
                f"Confirmed referrals: <b>{report.confirmed_approved}</b><br>"
                f"Sessions attended: <b>{report.attendance_approved}</b><br><br>"
                f"Coursera, social media, events and other activities need evidence, so they're "
                f"counted as 0. If you did any of these in {month_label}, reply to this email with "
                f"your evidence before the report is approved.<br><br>"
                f"Thank you for representing MyFund! 💜"
            ),
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=[user.email],
        )
    except Exception as e:
        logger.warning(f"Auto-submitted report email failed for {user.email}: {e}")
    try:
        send_push_notification(
            user=user,
            title=f"{month_label} Ambassador Report Submitted 📋",
            message=(
                f"We submitted your {month_label} report for you: {points:,.2f} points so far. "
                f"Did Coursera, social media or events? Reply to our email with evidence before it's approved."
            ),
            data={"report_id": report.id, "month": report.month, "status": report.status,
                  "type": "AMBASSADOR_REPORT_AUTOSUBMITTED"},
            notif_type="SYSTEM",
        )
    except Exception as e:
        logger.warning(f"Auto-submitted report push failed for {user.email}: {e}")


def autosubmit_missing_ambassador_reports_for_previous_month():
    """
    Auto-submit ambassador monthly reports for the PREVIOUS month
    using PREFILLED METRICS ONLY.

    Manual / evidence-based fields are forced to 0.
    Safe to run multiple times because it skips users who already have a report.
    """
    now = timezone.localtime(timezone.now())

    current_month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    previous_month_end = current_month_start - timedelta(seconds=1)
    previous_month_start = previous_month_end.replace(
        day=1, hour=0, minute=0, second=0, microsecond=0
    )

    target_month_key = previous_month_start.strftime("%Y-%m")
    year = previous_month_start.year
    month = previous_month_start.month

    # Only the active cohort reports - graduated cohorts are skipped.
    ambassadors = CustomUser.objects.filter(
        is_ambassador=True,
        is_active=True,
        ambassador_cohort__status="active",
    )

    created_count = 0
    skipped_count = 0
    errors = []

    for user in ambassadors:
        try:
            if AmbassadorMonthlyReport.objects.filter(
                user=user,
                month=target_month_key,
            ).exists():
                skipped_count += 1
                continue

            # 1. Signups for previous month
            signups_submitted = CustomUser.objects.filter(
                referral=user,
                date_joined__gte=previous_month_start,
                date_joined__lte=previous_month_end,
            ).count()

            # 2. Confirmed referrals for previous month
            from .models import signup_window_q
            confirmed_submitted = CustomUser.objects.filter(
                referral=user,
                referral_reward_confirmed_at__gte=previous_month_start,
                referral_reward_confirmed_at__lte=previous_month_end,
                referral_reward_granted=True,
            ).filter(signup_window_q("referral_reward_confirmed_at")).count()

            # 3. Attendance count for previous month
            attendance_submitted = AmbassadorAttendanceSubmission.objects.filter(
                user=user,
                month=target_month_key,
            ).count()

            # 4. Savings + Investment credited this month
            savings_submitted = Transaction.objects.filter(
                user=user,
                date__year=year,
                date__month=month,
                status="confirmed",
                transaction_type="credit",
                credited_to__in=["SAVINGS", "INVESTMENT"],
            ).aggregate(total=Sum("amount")).get("total") or Decimal("0.00")

            # 5. Others
            # Keep zero unless you later connect this to a real backend source
            others_submitted = 0

            with transaction.atomic():
                report = AmbassadorMonthlyReport.objects.create(
                    user=user,
                    month=target_month_key,
                    signups_submitted=signups_submitted,
                    confirmed_submitted=confirmed_submitted,
                    savings_submitted=savings_submitted,
                    attendance_submitted=attendance_submitted,
                    others_submitted=others_submitted,
                    # manual / optional fields forced to zero on system autosubmit
                    coursera_submitted=0,
                    social_media_submitted=0,
                    abroad_confirmed_submitted=0,
                    events_submitted=0,
                    notes="Auto-submitted by system using prefilled metrics only.",
                )

                report.copy_submitted_to_approved_defaults()
                report.recalculate_points()
                report.save()
                transaction.on_commit(
                    lambda report=report: notify_ambassador_report_autosubmitted(report)
                )

            created_count += 1

        except Exception as e:
            errors.append(f"{user.email}: {str(e)}")

    return {
        "month": target_month_key,
        "created": created_count,
        "skipped": skipped_count,
        "errors": errors,
    }


from decimal import Decimal
from django.db import transaction as db_transaction
from .models import Transaction


def create_transaction(
    *,
    user,
    amount,
    transaction_type,
    status="confirmed",
    source=None,
    credited_to=None,
    description="",
    service_charge=0,
    reference=None,
):
    from decimal import Decimal
    from django.db import transaction as db_transaction

    amount = Decimal(str(amount))
    service_charge = Decimal(str(service_charge or 0))

    # 🔍 Determine which balance we are touching
    if credited_to == "SAVINGS" or source == "SAVINGS":
        balance_field = "savings"
    elif credited_to == "INVESTMENT" or source == "INVESTMENT":
        balance_field = "investment"
    elif credited_to == "WALLET" or source == "WALLET":
        balance_field = "wallet"
    else:
        raise ValueError("Cannot determine balance source")

    previous_balance = getattr(user, balance_field)

    # 💰 Compute new balance
    if transaction_type == "credit":
        new_balance = previous_balance + amount
    else:
        total_deduction = amount + service_charge
        new_balance = previous_balance - total_deduction

    # ✅ NOW log correctly
    print("\n=== CREATE TRANSACTION DEBUG ===")
    print("User:", user.id)
    print("Type:", transaction_type)
    print("Account:", balance_field)
    print("Amount:", amount)
    print("Before:", previous_balance)
    print("After:", new_balance)
    print("================================\n")

    with db_transaction.atomic():
        setattr(user, balance_field, new_balance)
        user.save(update_fields=[balance_field])

        transaction_data = {
            "user": user,
            "amount": amount,
            "transaction_type": transaction_type,
            "status": status,
            "source": source,
            "credited_to": credited_to,
            "description": description,
            "service_charge": service_charge,
            "balance_before": previous_balance,
            "balance_after": new_balance,
        }

        # Only set transaction_id when a reference was actually supplied.
        if reference:
            transaction_data["transaction_id"] = reference

        tx = Transaction.objects.create(**transaction_data)

        print("✅ TX SAVED:", tx.balance_before, tx.balance_after)

    return tx


# GroupBuy minimum duration is 3 months (enforced in create_groupbuy). A
# GroupBuy that reaches its deadline without hitting 100% funding is expired
# here: every confirmed contributor is refunded (minus a 1% service charge),
# the group is marked failed, and the property's unit is released so a new
# GroupBuy can be started against it. Shared by both the management command
# (authentication/management/commands/expire_groupbuys.py) and the Celery
# task (authentication.tasks.expire_groupbuys_task) so there's one source of
# truth for the sweep logic regardless of how it's triggered.
def expire_overdue_groupbuys(dry_run=False):
    from decimal import Decimal, ROUND_HALF_UP

    from django.utils import timezone

    from .models import Group, Contribution, GroupOwnership

    SERVICE_CHARGE_RATE = Decimal("0.01")  # 1%

    now = timezone.now()
    overdue_groups = Group.objects.filter(
        status__in=["Active", "active"],
        deadline__lt=now,
    ).select_related("property")

    expired_groups = []
    total_refunded = Decimal("0")
    total_service_charge = Decimal("0")

    for group in overdue_groups:
        # Fully (or over-)funded by the deadline is a success, not an
        # expiry - leave it for the normal completion flow to handle.
        if group.total_raised >= group.goal_amount:
            continue

        contributions = Contribution.objects.filter(
            group=group, payment_status="Confirmed"
        ).select_related("user")

        contributor_details = []

        for contribution in contributions:
            amount = contribution.amount
            service_charge = (amount * SERVICE_CHARGE_RATE).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            refund_amount = amount - service_charge

            contributor_details.append(
                {
                    "email": contribution.user.email,
                    "amount": amount,
                    "service_charge": service_charge,
                    "refund_amount": refund_amount,
                    "source": contribution.source,
                }
            )

            if not dry_run:
                create_transaction(
                    user=contribution.user,
                    amount=refund_amount,
                    transaction_type="credit",
                    credited_to=contribution.source.upper(),
                    status="confirmed",
                    service_charge=service_charge,
                    description=(
                        f"GroupBuy expired - refund for {group.property.name} "
                        f"(1% service charge of ₦{service_charge} applied)"
                    ),
                )
                contribution.payment_status = "Refunded"
                contribution.save()

                try:
                    send_push_notification(
                        user=contribution.user,
                        title="GroupBuy Expired - Refunded",
                        message=(
                            f"The GroupBuy for {group.property.name} didn't reach its "
                            f"goal before the deadline. ₦{refund_amount:,.2f} has been "
                            f"refunded to your {contribution.source} account (1% "
                            f"service charge applied)."
                        ),
                        notif_type="CREDIT",
                        data={"group_id": str(group.id), "type": "GROUPBUY_EXPIRED"},
                    )
                except Exception:
                    pass

            total_refunded += refund_amount
            total_service_charge += service_charge

        if not dry_run:
            group.status = "failed"
            group.save()

            GroupOwnership.objects.filter(group=group).delete()

            # Release the unit so the property is available to start again.
            property_obj = group.property
            property_obj.units_available += 1
            property_obj.save()

        expired_groups.append(
            {
                "group_id": str(group.id),
                "property": group.property.name,
                "contributors": contributor_details,
            }
        )

    return {
        "expired_count": len(expired_groups),
        "total_refunded": total_refunded,
        "total_service_charge": total_service_charge,
        "groups": expired_groups,
    }


def credit_groupbuy_ownership_properties(group):
    """
    Awards +1 to user.properties for every GroupOwnership stake on `group`
    that hasn't been credited yet (same idea as a direct Property purchase
    already does via num_units - see the purchase view). Idempotent: a
    stake is only ever counted once, tracked via
    GroupOwnership.properties_credited, so this is safe to call from
    multiple places without double-crediting the same completion:
      - contribute_to_groupbuy, the moment a group naturally tips over
        into "completed"
      - GroupAdmin.save_model, if a group's status is instead flipped to
        "completed" manually in Django admin (which never goes through
        contribute_to_groupbuy)
      - a one-time backfill for groups that completed before this counting
        existed at all

    Returns how many users were credited.
    """
    from django.db.models import F
    from .models import GroupOwnership, CustomUser

    to_credit = GroupOwnership.objects.filter(
        group=group, properties_credited=False, ownership_percentage__gt=0
    )
    user_ids = list(to_credit.values_list("user_id", flat=True))
    if not user_ids:
        return 0

    CustomUser.objects.filter(id__in=user_ids).update(properties=F("properties") + 1)
    to_credit.update(properties_credited=True)
    return len(user_ids)


RENT_ESCALATION_RATE = Decimal("0.05")  # 5% compounding per completed year


def get_monthly_rent_for_group(group, as_of=None):
    """Escalated monthly rent for a completed GroupBuy.

    Property.rent_reward is treated as the year-1 annual rent. It is never
    mutated in place (a Property can back multiple concurrent Groups with
    their own completion dates via units_available, so escalation must be
    tracked per-Group, not on the shared Property row). Each full year since
    group.completed_at compounds the annual rent by RENT_ESCALATION_RATE
    before it's divided into a monthly figure.
    """
    from django.utils import timezone

    if not group.completed_at:
        return Decimal("0.00")

    as_of = as_of or timezone.now()
    years_elapsed = (as_of.date() - group.completed_at.date()).days // 365
    annual_rent = group.property.rent_reward * (
        (1 + RENT_ESCALATION_RATE) ** years_elapsed
    )
    return (annual_rent / 12).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


PEER_RESALE_APPRECIATION_RATE = Decimal("0.07")  # 7% compounding per completed year


def get_myfund_buyback_value_for_ownership(ownership):
    """What MyFund pays to instantly absorb a GroupOwnership stake
    (sell_groupbuy_to_myfund) - flat, exactly what the seller originally
    put in, no appreciation. The trade-off for the seller is speed
    (instant, guaranteed credit with no buyer to find) rather than the
    higher, appreciating price a peer resale can fetch - see
    get_peer_resale_value_for_ownership.
    """
    return ownership.total_contributed


def get_peer_resale_value_for_ownership(ownership, as_of=None):
    """What a GroupOwnership stake is listed/sold for on the peer resale
    marketplace (list_groupbuy_share_for_sale / buy_groupbuy_share) -
    priced higher than MyFund's flat instant buyback (see
    get_myfund_buyback_value_for_ownership) since a peer sale isn't
    instant/guaranteed and needs to be worth waiting for.

    ownership.total_contributed is treated as the year-1 value, escalated
    at PEER_RESALE_APPRECIATION_RATE (7%/year) compounding per full year
    since group.completed_at - deliberately a different, higher rate than
    RENT_ESCALATION_RATE (5%/year), which only governs the rent itself.
    Unescalated (equal to total_contributed) for a group that hasn't
    completed yet, though selling isn't offered before completion.
    """
    from django.utils import timezone

    group = ownership.group
    if not group.completed_at:
        return ownership.total_contributed

    as_of = as_of or timezone.now()
    years_elapsed = (as_of.date() - group.completed_at.date()).days // 365
    value = ownership.total_contributed * (
        (1 + PEER_RESALE_APPRECIATION_RATE) ** years_elapsed
    )
    return value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


# Monthly GroupBuy income distribution, automated. For every completed Group,
# works out whether a new monthly period is due (anchored to completed_at,
# or to the end of its last recorded GroupIncomeEvent), and if so credits
# each member's wallet per GroupOwnership.ownership_percentage using the
# escalated rent from get_monthly_rent_for_group. Mirrors the shape of the
# staff-only distribute_groupbuy_income endpoint (admin_views.py) so both the
# automatic and manual paths write identical GroupIncomeEvent/
# GroupIncomeDistribution records - a manual correction never conflicts
# with what this sweep would have created for the same period.
# Shared by the daily Celery task and the staff-only manual-trigger endpoint.
def auto_distribute_groupbuy_income(dry_run=False, group_ids=None, force=False):
    """
    group_ids: optional iterable to restrict the sweep to specific groups
    (used by the "Trigger test rent payment" Django admin action - see
    GroupAdmin.trigger_test_rent_payment). Omitted (None), this covers every
    completed group, as the daily Celery task does.

    force: skip the "has a full monthly period actually elapsed" check and
    distribute for whatever period is next right now instead - also only
    for the admin action, so a demo doesn't have to wait out a real month.
    If the natural period_end (period_start + 1 month) hasn't arrived yet,
    the period is shortened to end today instead (or to period_start + 1
    day, if that's today too, e.g. triggered twice same day) rather than
    faking a full month's rent for a period that hasn't happened.
    """
    from dateutil.relativedelta import relativedelta
    from datetime import timedelta
    from django.db import transaction as db_transaction, IntegrityError
    from django.utils import timezone

    from .models import (
        Group,
        GroupOwnership,
        GroupIncomeEvent,
        GroupIncomeDistribution,
        CustomUser,
    )

    now = timezone.now()
    today = now.date()

    completed_groups = Group.objects.filter(
        status="completed", completed_at__isnull=False
    ).select_related("property")
    if group_ids is not None:
        completed_groups = completed_groups.filter(id__in=group_ids)

    events_created = []
    skipped = []
    total_distributed = Decimal("0.00")

    for group in completed_groups:
        last_event = (
            GroupIncomeEvent.objects.filter(group=group).order_by("-period_end").first()
        )
        period_start = (
            last_event.period_end if last_event else group.completed_at.date()
        )
        period_end = period_start + relativedelta(months=1)

        if period_end > today:
            if not force:
                continue  # this monthly period isn't over yet
            period_end = (
                today if today > period_start else period_start + timedelta(days=1)
            )

        amount = get_monthly_rent_for_group(group, as_of=now)
        if amount <= 0:
            skipped.append(
                {
                    "group_id": str(group.id),
                    "reason": "Property has no rent_reward set.",
                }
            )
            continue

        ownership_rows = list(GroupOwnership.objects.filter(group=group))
        pct_by_user = {}
        for row in ownership_rows:
            pct_by_user[row.user_id] = (
                pct_by_user.get(row.user_id, Decimal("0")) + row.ownership_percentage
            )
        ownership_pairs = [(uid, pct) for uid, pct in pct_by_user.items() if pct > 0]
        if not ownership_pairs:
            skipped.append(
                {
                    "group_id": str(group.id),
                    "reason": "No members with a positive ownership share.",
                }
            )
            continue

        if dry_run:
            events_created.append(
                {
                    "group_id": str(group.id),
                    "property": group.property.name,
                    "period_start": str(period_start),
                    "period_end": str(period_end),
                    "amount": amount,
                }
            )
            total_distributed += amount
            continue

        try:
            with db_transaction.atomic():
                event = GroupIncomeEvent.objects.create(
                    group=group,
                    recorded_by=None,
                    amount=amount,
                    period_start=period_start,
                    period_end=period_end,
                    description=(
                        "Admin-triggered test rent payment"
                        if force
                        else "Automatic monthly GroupBuy rent payout"
                    ),
                )

                shares = split_amount_by_percentage(amount, ownership_pairs)
                pct_lookup = dict(ownership_pairs)
                user_lookup = {
                    u.id: u for u in CustomUser.objects.filter(id__in=shares.keys())
                }
                event_total = Decimal("0.00")

                for user_id, share in shares.items():
                    if share <= 0:
                        continue
                    member = user_lookup[user_id]
                    tx = create_transaction(
                        user=member,
                        amount=share,
                        transaction_type="credit",
                        source="WALLET",
                        credited_to="WALLET",
                        status="confirmed",
                        description=(
                            f"GroupBuy monthly rent: {group.property.name} "
                            f"({period_start} - {period_end})"
                        ),
                    )
                    GroupIncomeDistribution.objects.create(
                        income_event=event,
                        user=member,
                        ownership_percentage=pct_lookup[user_id],
                        amount=share,
                        transaction=tx,
                        status="paid",
                    )
                    event_total += share

                event.status = "completed"
                event.total_distributed = event_total
                event.completed_at = now
                event.save()
        except IntegrityError:
            # Same period already recorded (e.g. a manual distribution beat
            # the sweep to it this month) - skip, not an error.
            skipped.append(
                {
                    "group_id": str(group.id),
                    "reason": f"Income for {period_start}–{period_end} was already recorded.",
                }
            )
            continue

        events_created.append(
            {
                "group_id": str(group.id),
                "property": group.property.name,
                "period_start": str(period_start),
                "period_end": str(period_end),
                "amount": amount,
                "event_id": str(event.id),
            }
        )
        total_distributed += amount

    return {
        "distributed_count": len(events_created),
        "total_distributed": total_distributed,
        "events": events_created,
        "skipped": skipped,
    }


GROUPBUY_REMINDER_WINDOW_DAYS = 3


# Single reminder push, 3 days before an active GroupBuy's deadline, to
# everyone who has contributed so far - so they can top up (or top up other
# members) before the deadline sweep (expire_overdue_groupbuys) auto-refunds
# everyone at a 1% charge. Guarded by Group.reminder_sent so the daily sweep
# only ever sends it once per group. Shared by the daily Celery task and the
# staff-only manual-trigger endpoint, same pattern as the expiry sweep.
def send_groupbuy_deadline_reminders(dry_run=False):
    from django.utils import timezone

    from .models import Group, GroupOwnership

    now = timezone.now()
    window_end = now + timedelta(days=GROUPBUY_REMINDER_WINDOW_DAYS)

    due_groups = Group.objects.filter(
        status="active",
        reminder_sent=False,
        deadline__gt=now,
        deadline__lte=window_end,
    ).select_related("property")

    notified_groups = []
    total_notified = 0

    for group in due_groups:
        remaining = max(group.goal_amount - group.total_raised, Decimal("0.00"))
        percentage_complete = (
            (group.total_raised / group.goal_amount * 100) if group.goal_amount else 0
        )
        hours_left = max(int((group.deadline - now).total_seconds() // 3600), 0)

        contributor_users = list(
            {
                row.user
                for row in GroupOwnership.objects.filter(group=group).select_related(
                    "user"
                )
            }
        )

        for member in contributor_users:
            if not dry_run:
                try:
                    send_push_notification(
                        user=member,
                        title="⏳ GroupBuy Deadline Approaching",
                        message=(
                            f"The GroupBuy for {group.property.name} is "
                            f"{percentage_complete:.1f}% funded with about "
                            f"{hours_left}h left. ₦{remaining:,.2f} still needed - "
                            f"contribute more now or it will auto-refund "
                            f"(1% service charge) when the deadline passes."
                        ),
                        notif_type="GROUP",
                        data={
                            "group_id": str(group.id),
                            "type": "GROUPBUY_DEADLINE_SOON",
                        },
                    )
                except Exception:
                    pass
            total_notified += 1

        if not dry_run:
            group.reminder_sent = True
            group.save(update_fields=["reminder_sent"])

        notified_groups.append(
            {
                "group_id": str(group.id),
                "property": group.property.name,
                "contributors_notified": len(contributor_users),
                "percentage_complete": float(percentage_complete),
                "hours_left": hours_left,
            }
        )

    return {
        "groups_notified": len(notified_groups),
        "total_notified": total_notified,
        "groups": notified_groups,
    }


# --------------------------------------------------
# ABANDONED SIGNUPS
# --------------------------------------------------
# Phone numbers and emails are unique, so a signup that was started but
# never finished (no OTP confirmed, never logged in) used to lock that
# number/email forever - the next attempt, often the same person, was
# refused. Free them from accounts that are clearly abandoned.
ABANDONED_SIGNUP_AGE = timedelta(hours=24)


def release_abandoned_signup(phone_variants=(), email=None):
    """Free a phone number/email held by an abandoned signup. Returns how many accounts were released."""
    from django.db.models import Q
    from .models import CustomUser, Transaction

    match = Q()
    phones = [p for p in phone_variants if p]
    if phones:
        match |= Q(phone_number__in=phones)
    if email:
        match |= Q(email__iexact=email.strip())
    if not match:
        return 0
    released = 0
    cutoff = timezone.now() - ABANDONED_SIGNUP_AGE
    for user in CustomUser.objects.filter(match, is_active=False, last_login__isnull=True, is_staff=False, date_joined__lt=cutoff):
        if any([user.savings, user.investment, user.wallet]) or Transaction.objects.filter(user=user).exists():
            continue
        old_phone, old_email = user.phone_number, user.email
        user.phone_number = f"x{user.pk}"[:15]
        user.email = f"released-{user.pk}@abandoned.invalid"
        user.is_deleted = True
        user.save(update_fields=["phone_number", "email", "is_deleted"])
        logger.info(f"Released abandoned signup {user.pk} (phone {old_phone}, email {old_email}) for a new signup")
        released += 1
    return released


# --------------------------------------------------
# FOREIGN (NON-NIGERIAN) NUMBERS
# --------------------------------------------------
# A number saved with a non-234 country code (447..., 1202...). Older
# 10-digit numbers saved without any code can't be told apart, so they
# aren't counted.
from django.db.models import Q as _Q

ABROAD_PHONE_Q = _Q(phone_number__regex=r"^\+?[1-9][0-9]{10,14}$") & ~_Q(phone_number__regex=r"^\+?234")


def is_abroad_number(phone):
    digits = str(phone or "").strip().lstrip("+")
    return digits.isdigit() and 11 <= len(digits) <= 15 and not digits.startswith(("234", "0"))


# --------------------------------------------------
# SIGNUP CONVERSION (signups who made a first deposit)
# --------------------------------------------------
def signup_conversion(users_qs, saved_by=None):
    """(signups, savers, rate %) for a set of signups. `saved_by` counts only
    deposits made before that moment - so a past period can be compared "at
    the same point" instead of after it has had extra weeks to convert.
    Same "started saving" definition as the admin dashboard: a confirmed
    credit into savings or investment."""
    from .models import Transaction

    deposits = Transaction.objects.filter(
        user__in=users_qs,
        credited_to__in=["SAVINGS", "INVESTMENT"],
        transaction_type="credit",
        status="confirmed",
    )
    if saved_by is not None:
        deposits = deposits.filter(date__lt=saved_by)
    total = users_qs.count()
    saved = deposits.values("user").distinct().count()
    return total, saved, (round(saved / total * 100, 1) if total else None)


def points_change(current, previous):
    """'+3.2 pts' / '-1.5 pts' between two percentages, or None."""
    if current is None or previous is None:
        return None
    change = round(current - previous, 1)
    return f"{'+' if change >= 0 else ''}{change} pts"
