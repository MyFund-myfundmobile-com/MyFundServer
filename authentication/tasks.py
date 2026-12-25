# tasks.py
from celery import shared_task
from django.utils import timezone
from .models import TargetSavings
import logging
from django.db import models
from .utils import send_generic_email, send_transactional_email, send_push_notification, create_transaction
from datetime import timedelta
from django.conf import settings
from .utils import create_transaction

logger = logging.getLogger(__name__)


@shared_task
def refund_contributions_if_goal_not_reached():
    """
    Refund users whose target savings goals were not reached by the end date.
    Optimized: Uses bulk_update and bulk_create for performance.
    """
    from django.utils import timezone
    from decimal import Decimal

    now = timezone.now()
    overdue_targets = TargetSavings.objects.filter(
        is_active=False,
        is_cancelled=False,
        current_amount__lt=models.F("target_amount"),
        end_date__lt=now,
    ).select_related("user")

    if not overdue_targets.exists():
        return "No overdue targets to refund."

    # Collect data for bulk operations
    users_to_update = []
    targets_to_update = []
    transactions_to_create = []
    notifications_to_send = []
    refunded_count = 0

    for target in overdue_targets:
        try:
            if target.current_amount <= 0:
                continue

            user = target.user

            create_transaction(
                user=user,
                amount=target.current_amount,
                transaction_type="credit",
                status="confirmed",
                source="WALLET",
                credited_to="WALLET",
                description=f"Refund for incomplete target '{target.name}'",
            )

            target.is_cancelled = True
            targets_to_update.append(target)

            # Collect notification data
            notifications_to_send.append(
                {
                    "user": user,
                    "title": "Refund Processed 💸",
                    "message": f"₦{target.current_amount:,.2f} refunded for incomplete target '{target.name}'.",
                    "data": {"target_id": target.id, "type": "TARGET_REFUND"},
                }
            )

            refunded_count += 1

        except Exception as e:
            logger.error(f"Error processing target {target.id}: {e}")

    # Bulk operations
    if targets_to_update:
        TargetSavings.objects.bulk_update(
            targets_to_update, ["is_cancelled"], batch_size=500
        )
        logger.info(f"✅ Marked {len(targets_to_update)} targets as cancelled")

    # Send notifications asynchronously
    for notification in notifications_to_send:
        try:
            send_push_notification(
                notification["user"],
                title=notification["title"],
                message=notification["message"],
                data=notification["data"],
            )
        except Exception as e:
            logger.error(
                f"Error sending notification for user {notification['user'].id}: {e}"
            )

    logger.info(f"✅ Processed refunds for {refunded_count} targets (OPTIMIZED)")
    return f"{refunded_count} refunds processed."


@shared_task
def expire_groupbuys_task():
    """
    Celery counterpart to `python manage.py expire_groupbuys`. Scheduled
    daily via app.conf.beat_schedule in myfundproject/celery.py
    ("expire-overdue-groupbuys-daily") - runs on the existing Beat/worker,
    no extra infrastructure. Can also be triggered manually via the
    management command or the staff-only admin endpoint for testing.
    """
    from .utils import expire_overdue_groupbuys

    result = expire_overdue_groupbuys(dry_run=False)
    logger.info(
        f"✅ Expired {result['expired_count']} GroupBuy(s), "
        f"refunded ₦{result['total_refunded']:,.2f}, "
        f"₦{result['total_service_charge']:,.2f} service charge collected."
    )
    return result["expired_count"]


@shared_task
def auto_distribute_groupbuy_income_task():
    """
    Scheduled daily via app.conf.beat_schedule ("auto-distribute-groupbuy-
    income-daily"). Cheap to run daily even though payouts are monthly: the
    sweep itself checks each completed Group's last GroupIncomeEvent and
    only actually creates a new event (and moves money) once that group's
    monthly period has elapsed, so most days it's a fast no-op query.
    """
    from .utils import auto_distribute_groupbuy_income

    result = auto_distribute_groupbuy_income(dry_run=False)
    for event in result["events"]:
        if event.get("event_id"):
            distribute_groupbuy_income_notifications.delay(event["event_id"])

    logger.info(
        f"✅ Auto-distributed GroupBuy income for {result['distributed_count']} "
        f"group(s), ₦{result['total_distributed']:,.2f} total."
    )
    return result["distributed_count"]


@shared_task
def send_groupbuy_deadline_reminders_task():
    """
    Scheduled daily via app.conf.beat_schedule ("groupbuy-deadline-reminders-
    daily"). Group.reminder_sent guards against re-notifying the same group
    on subsequent daily runs within its 3-day pre-deadline window.
    """
    from .utils import send_groupbuy_deadline_reminders

    result = send_groupbuy_deadline_reminders(dry_run=False)
    logger.info(
        f"✅ Sent GroupBuy deadline reminders for {result['groups_notified']} "
        f"group(s), {result['total_notified']} push(es) sent."
    )
    return result["groups_notified"]


@shared_task(queue="default")
def notify_all_users_share_listed_for_resale(
    group_id, ownership_percentage, price, exclude_user_id=None
):
    """
    Broadcasts a push notification to every active user when a GroupBuy
    stake is newly listed on the peer resale marketplace (see
    views.list_groupbuy_share_for_sale) - so a completed property's open
    share is discoverable beyond whoever happens to open that exact
    property's detail page. Runs in the background (dispatched via
    .delay()) rather than inline in that request, since looping over every
    active user to send a push is too slow for a request/response cycle -
    queue="default" set explicitly for the same reason documented on
    process_target_savings_deductions above (CELERY_TASK_ROUTES routing
    confusion silently stranding a task in a queue nobody consumes).
    """
    from .models import CustomUser, Group

    try:
        group = Group.objects.select_related("property").get(id=group_id)
    except Group.DoesNotExist:
        logger.warning(
            f"notify_all_users_share_listed_for_resale: group {group_id} not found"
        )
        return 0

    users = CustomUser.objects.filter(is_active=True, is_banned=False)
    if exclude_user_id:
        users = users.exclude(id=exclude_user_id)

    sent_count = 0
    for user in users:
        try:
            send_push_notification(
                user=user,
                title="🏠 New GroupBuy Share Available",
                message=(
                    f"A {ownership_percentage:.2f}% share of {group.property.name} "
                    f"just became available for ₦{price:,.2f}. Buy it to join the "
                    f"other owners and start earning rent right away."
                ),
                notif_type="GROUP",
                data={"group_id": str(group.id), "type": "GROUPBUY_SHARE_LISTED"},
            )
            sent_count += 1
        except Exception as e:
            logger.warning(
                f"GroupBuy share-listed push failed for user {user.id}: {e}"
            )

    logger.info(
        f"✅ Notified {sent_count} user(s) about new resale listing for group {group_id}"
    )
    return sent_count


@shared_task(queue="default")
def process_target_savings_deductions():
    """Celery task to process all due target savings deductions

    queue="default" is set explicitly here (rather than relying on
    CELERY_TASK_ROUTES/task_routes resolution) because settings.py's
    CELERY_TASK_ROUTES used to route this task to a "critical" queue that
    was never declared in celery.py's task_queues and that no worker
    consumes - Celery Beat kept "dispatching" it right on schedule
    (PeriodicTask.total_run_count/last_run_at kept climbing, which is what
    made it LOOK like it was working), but the messages just piled up in a
    queue nobody was listening to, so process_deduction() was never
    actually invoked. A decorator-level queue kwarg is the one thing that
    reliably wins regardless of that routing confusion - same fix already
    used for send_bulk_email_task/send_email_campaign_batch_task.
    """
    now = timezone.now()
    logger.info(f"🕒 Processing target savings at {now}")

    # Add debug logging to see what's happening
    logger.info(f"🔍 Checking for due targets with next_deduction <= {now}")

    # A failed deduction leaves next_deduction in the past and sets
    # next_retry (4 days out for MONTHLY, see schedule_retry). Without the
    # next_retry check this hourly sweep retried such a plan every hour,
    # burning all max_attempts in ~4 hours and cancelling it with the 1%
    # refund charge (e.g. target 612 on Sep 30 2026) instead of giving the
    # user the intended ~15 days of reminders to top up.
    due_targets = TargetSavings.objects.filter(
        Q(next_retry__isnull=True) | Q(next_retry__lte=now),
        is_active=True,
        is_cancelled=False,
        next_deduction__lte=now,
        current_amount__lt=models.F("target_amount"),
    ).select_related("user")

    logger.info(f"📊 Found {due_targets.count()} target savings due for processing")

    # Log details about each due target
    for target in due_targets:
        logger.info(
            f"   - Target: {target.name}, Next deduction: {target.next_deduction}, Current: {target.current_amount}/{target.target_amount}"
        )

    success_count = 0
    failure_count = 0

    for target in due_targets:
        user = target.user
        try:
            success = target.process_deduction()
            if success:
                success_count += 1
                logger.info(
                    f"✅ Successfully processed deduction for target {target.id}"
                )

                # Notifications are now handled inside the process_deduction method.
                # No need to duplicate them here.

            else:
                failure_count += 1
                logger.warning(f"⚠️ Failed to process deduction for target {target.id}")
                # Failure notifications are also handled inside process_deduction.

        except Exception as e:
            failure_count += 1
            logger.error(f"🔥 Error processing target {target.id}: {str(e)}")

    logger.info(
        f"Target savings processing completed: {success_count} successes, {failure_count} failures"
    )
    return {
        "total_processed": due_targets.count(),
        "success_count": success_count,
        "failure_count": failure_count,
    }


@shared_task
def check_completed_targets():
    """Safety-net sweep for targets that reached their goal amount without
    going through process_target_savings_deductions - e.g. a target fully
    funded by a single upfront payment at creation, which that task's query
    skips (current_amount is not < target_amount, so there's nothing to
    "deduct"). Delegates to target.process_deduction(), which now detects
    the already-funded state and completes it via the shared
    _complete_target() method - this must never independently flip
    is_active without awarding the 15% completion bonus the way it
    previously did here.
    """
    completed_targets = TargetSavings.objects.filter(
        is_active=True,
        is_cancelled=False,
        current_amount__gte=models.F("target_amount"),
    ).select_related("user")

    processed_count = 0
    for target in completed_targets:
        try:
            if target.process_deduction():
                processed_count += 1
        except Exception as e:
            logger.error(
                f"Error completing target {target.id} via safety-net sweep: {e}"
            )

    return {"completed_count": processed_count}


@shared_task
def retry_failed_deductions():
    """Retry targets that failed deductions but are still active"""
    now = timezone.now()
    retry_targets = TargetSavings.objects.filter(
        is_active=True,
        is_cancelled=False,
        deduction_attempts__gt=0,
        deduction_attempts__lt=models.F("max_attempts"),
        next_retry__lte=now,
    ).select_related("user")

    logger.info(f"Found {retry_targets.count()} targets due for retry processing")

    for target in retry_targets:
        user = target.user
        success = target.process_deduction()
        if success:
            subject = f"Autosave Retry for {target.name} Target Successful ✅"
            message = (
                f"Hi {user.first_name},<br><br>"
                f"We retried your AutoSave for <b>{target.name}</b> and it went through:<br><br>"
                f'<span style="font-size:20px"><b>₦{target.monthly_payment:,.2f} saved</b></span><br><br>'
                f"New balance in this plan: <b>₦{target.current_amount:,.2f}</b><br><br>"
                "Keep going! You're doing great. 🚀"
            )
            send_generic_email(
                subject=subject,
                message=message,
                recipient_list=[user.email],
                from_email=settings.DEFAULT_FROM_EMAIL,
            )

            send_push_notification(
                user,
                title="Retry Successful ✅",
                message=f"Hi {user.first_name}, ₦{target.monthly_payment:,.2f} was successfully Autosaved for your '{target.name}' plan. Keep growing your funds to achieve your goals! 🚀",
                data={"target_id": target.id, "type": "RETRY_SUCCESS"},
            )

    return {"retry_count": retry_targets.count()}


from celery import shared_task
from django.utils import timezone
from django.db import transaction as db_transaction
from django.db import IntegrityError
import logging
from django.db.models import Sum

logger = logging.getLogger(__name__)

from .models import CustomUser, ROITransaction, Transaction, DailyROIAccrual
from .utils import get_next_payout_date, calculate_daily_roi, send_push_notification
from django.db.models import Q


@shared_task(queue="default")
def calculate_daily_roi_task():
    """
    Calculate and accrue daily ROI only for active users with savings or investment balance above zero.

    queue="default" set explicitly for the same reason as
    process_target_savings_deductions - this task was previously only kept
    alive by a manually-set queue="default" override baked directly into
    its django_celery_beat PeriodicTask row (a fragile, easy-to-lose
    workaround); the decorator kwarg makes that robust regardless of what
    the PeriodicTask row's own queue field says.
    """
    today = timezone.now().date()

    users_data = (
        CustomUser.objects.filter(
            is_active=True,
            is_banned=False,
        )
        .filter(Q(savings__gt=0) | Q(investment__gt=0)
                # Snapshot-only for them (no ROI on Target Savings) - the
                # ambassador savings hold reads these rows.
                | Q(id__in=TargetSavings.objects.filter(current_amount__gt=0, is_cancelled=False)
                    .values("user_id")))
        .values_list("id", "first_name", "expo_push_tokens")
    )

    processed_count = 0
    skipped_count = 0
    error_count = 0
    batch_size = 100
    notifications_batch = []

    logger.info(f"Starting calculate_daily_roi_task for {today}")

    for user_id, first_name, expo_tokens in users_data:
        try:
            if DailyROIAccrual.objects.filter(user_id=user_id, date=today).exists():
                skipped_count += 1
                logger.info(f"Skipping user {user_id}: ROI already exists for {today}")
                continue

            user = CustomUser.objects.get(id=user_id)

            total_roi, savings_roi, investment_roi = calculate_daily_roi(user, today)

            if total_roi > 0:
                next_payout = get_next_payout_date(today)

                start_of_month = today.replace(day=1)
                month_name = today.strftime("%B")

                month_earnings = (
                    DailyROIAccrual.objects.filter(
                        user_id=user_id, date__range=[start_of_month, today]
                    ).aggregate(total=Sum("total_roi"))["total"]
                    or 0
                )

                notifications_batch.append(
                    {
                        "user_id": user_id,
                        "title": "💹 Your Funds Have Grown!",
                        "message": (
                            f"Hi {first_name or 'there'}, your funds have earned returns. "
                            f"Savings: ₦{savings_roi:,.2f}, "
                            f"Investment: ₦{investment_roi:,.2f}. "
                            f"{month_name} earnings: ₦{month_earnings:,.2f}. "
                            f"Next payout: {next_payout.strftime('%d %B %Y')} 🎉"
                        ),
                        "data": {
                            "type": "DAILY_ROI",
                            "total_roi": float(total_roi),
                            "savings_roi": float(savings_roi),
                            "investment_roi": float(investment_roi),
                            "month_earnings": float(month_earnings),
                            "date": today.isoformat(),
                            "next_payout": next_payout.isoformat(),
                        },
                    }
                )

                processed_count += 1
                logger.info(f"Processed ROI for user {user_id}")

                if len(notifications_batch) >= batch_size:
                    batch_result = send_batch_roi_notifications(notifications_batch)
                    logger.info(
                        f"Batch ROI notifications sent. "
                        f"Sent: {batch_result['sent']}, Failed: {batch_result['failed']}"
                    )
                    notifications_batch = []

            else:
                logger.info(f"No ROI accrued for user {user_id}")

        except IntegrityError as e:
            skipped_count += 1
            logger.warning(f"Duplicate ROI prevented for user {user_id}: {e}")

        except Exception as e:
            error_count += 1
            logger.error(f"ROI error for user {user_id}: {e}")

    if notifications_batch:
        batch_result = send_batch_roi_notifications(notifications_batch)
        logger.info(
            f"Final ROI notification batch sent. "
            f"Sent: {batch_result['sent']}, Failed: {batch_result['failed']}"
        )

    # Today's snapshots are in - take back confirmed-referral points from
    # referrals who pulled their savings out during the hold.
    try:
        from .utils import check_ambassador_referral_holds
        check_ambassador_referral_holds()
    except Exception as e:
        logger.error(f"Ambassador referral hold check failed: {e}")

    # Referrals that have saved enough but never got confirmed.
    try:
        from .utils import check_stuck_referrals
        check_stuck_referrals()
    except Exception as e:
        logger.error(f"Stuck referral check failed: {e}")

    logger.info(
        f"✅ Daily ROI task complete. Processed: {processed_count}, "
        f"Skipped: {skipped_count}, Errors: {error_count}"
    )

    return (
        f"✅ Daily ROI task complete. Processed: {processed_count}, "
        f"Skipped: {skipped_count}, Errors: {error_count}"
    )


def send_batch_roi_notifications(notifications):
    """Send ROI notifications one by one with safe logging."""
    sent_count = 0
    failed_count = 0

    for notification in notifications:
        try:
            result = send_push_notification(
                user_id=notification["user_id"],
                title=notification["title"],
                message=notification["message"],
                data=notification["data"],
                notif_type="DAILY_ROI",
            )

            if result.get("success"):
                sent_count += 1
                logger.info(f"ROI push sent to user {notification['user_id']}")
            else:
                failed_count += 1
                logger.warning(
                    f"ROI push not sent to user {notification['user_id']} "
                    f"(no tokens or Expo rejected it)"
                )

        except Exception as e:
            failed_count += 1
            logger.error(
                f"Error sending ROI notification to user {notification['user_id']}: {e}"
            )

    logger.info(
        f"ROI notification batch complete. Sent: {sent_count}, Failed: {failed_count}"
    )

    return {"sent": sent_count, "failed": failed_count}


# HELPER FOR RELEASE_QUARTERLY_ROI
from datetime import date


def get_previous_quarter():
    """
    Returns:
        (quarter_start, quarter_end, quarter_label)

    Examples:
        Jul 1 2026 -> (Apr 1 2026, Jun 30 2026, "Q2 2026")
        Oct 1 2026 -> (Jul 1 2026, Sep 30 2026, "Q3 2026")
        Jan 1 2027 -> (Oct 1 2026, Dec 31 2026, "Q4 2026")
        Apr 1 2026 -> (Jan 1 2026, Mar 31 2026, "Q1 2026")
    """

    today = date.today()

    if today.month in (1, 2, 3):
        year = today.year - 1
        quarter = 4
    elif today.month in (4, 5, 6):
        year = today.year
        quarter = 1
    elif today.month in (7, 8, 9):
        year = today.year
        quarter = 2
    else:
        year = today.year
        quarter = 3

    if quarter == 1:
        return (
            date(year, 1, 1),
            date(year, 3, 31),
            f"Q1 {year}",
        )

    if quarter == 2:
        return (
            date(year, 4, 1),
            date(year, 6, 30),
            f"Q2 {year}",
        )

    if quarter == 3:
        return (
            date(year, 7, 1),
            date(year, 9, 30),
            f"Q3 {year}",
        )

    return (
        date(year, 10, 1),
        date(year, 12, 31),
        f"Q4 {year}",
    )


@shared_task
def release_quarterly_roi(test_mode=True):
    """
    Release accrued quarterly ROI to users' wallets.
    Only credits ROITransaction records that have been calculated but not yet paid out.
    Emails are staggered via Celery to avoid Namecheap rate limits.
    """
    from decimal import Decimal
    from datetime import date
    from django.db import transaction as db_transaction
    from django.db.models import Sum
    from .models import CustomUser, ROITransaction, Transaction
    from .utils import send_push_notification
    from .tasks import send_single_email_task

    # Was hardcoded to Q2 2026 (date(2026, 4, 1) - date(2026, 6, 30)), which
    # would have silently no-opped on the Oct 1 2026 run (Q2 already paid)
    # instead of paying Q3. get_previous_quarter() derives the quarter that
    # just closed relative to today, so this task pays the right quarter on
    # every scheduled run without needing a manual date update each time.
    QUARTER_START, QUARTER_END, QUARTER_LABEL = get_previous_quarter()

    NEXT_PAYOUT_LABEL = {
        1: f"July {QUARTER_START.year}",
        4: f"October {QUARTER_START.year}",
        7: f"January {QUARTER_START.year + 1}",
        10: f"April {QUARTER_START.year + 1}",
    }[QUARTER_START.month]

    TEST_EMAILS = [
        # "valuepluspublishing@gmail.com",
        # "valueplusrecords@gmail.com",
        "tolulopeahmed@gmail.com",
    ]

    logger.info(f"🚀 release_quarterly_roi started. test_mode={test_mode}")

    qs = (
        ROITransaction.objects.filter(
            accrued_date__range=[QUARTER_START, QUARTER_END],
            is_paid_out=False,
        )
        .values("user_id")
        .annotate(
            total_payout=Sum("amount"),
            savings_roi=Sum("amount", filter=models.Q(roi_type="SAVINGS")),
            investment_roi=Sum("amount", filter=models.Q(roi_type="INVESTMENT")),
        )
        .filter(total_payout__gt=0)
    )

    if test_mode:
        test_user_ids = CustomUser.objects.filter(email__in=TEST_EMAILS).values_list(
            "id", flat=True
        )
        qs = qs.filter(user_id__in=test_user_ids)
        logger.info(f"🧪 TEST MODE — restricted to {TEST_EMAILS}")

    if not qs.exists():
        msg = "No unpaid ROI found for the quarter."
        logger.info(msg)
        return msg

    processed = 0
    skipped = 0
    errors = 0

    for row in qs:
        user_id = row["user_id"]
        total_payout = Decimal(str(row["total_payout"] or 0))
        savings_roi = Decimal(str(row["savings_roi"] or 0))
        investment_roi = Decimal(str(row["investment_roi"] or 0))

        if total_payout <= 0:
            skipped += 1
            continue

        try:
            user = CustomUser.objects.get(id=user_id)

            with db_transaction.atomic():
                # 1. Credit wallet
                create_transaction(
                    user=user,
                    amount=total_payout,
                    transaction_type="credit",
                    source="WALLET",
                    credited_to="WALLET",
                    status="confirmed",
                    service_charge=Decimal("0.00"),
                    description=f"Dividends: {QUARTER_LABEL} ROI",
                )

                # 2. Deduct 10% WHT in the same transaction, so there's no
                # window to withdraw the gross dividend before tax is taken
                # (Q3 2026 and earlier needed a separate catch-up run - see
                # apply_withholding_tax).
                # No push/email for WHT - it shows as its own wallet
                # transaction in the user's history.
                wht_charged, _, _ = charge_wht_for_user(
                    user_id, total_payout, QUARTER_LABEL
                )
                net_payout = total_payout - wht_charged

                # 3. Mark ROI records as paid
                ROITransaction.objects.filter(
                    user=user,
                    accrued_date__range=[QUARTER_START, QUARTER_END],
                    is_paid_out=False,
                ).update(is_paid_out=True, payout_date=date.today())

            # 4. Push notification (immediate)
            send_push_notification(
                user=user,
                title=f"🎉 {QUARTER_LABEL} Dividends Paid!",
                message=(
                    f"Congratulations {user.first_name}, your {QUARTER_LABEL} dividends of "
                    f"₦{total_payout:,.2f} have been paid. After 10% WHT "
                    f"(₦{wht_charged:,.2f}), ₦{net_payout:,.2f} is now in your wallet. "
                    f"Keep growing your funds for a bigger payout in {NEXT_PAYOUT_LABEL}."
                ),
                data={
                    "type": "QUARTERLY_PAYOUT",
                    "amount": float(net_payout),
                    "gross_amount": float(total_payout),
                    "wht": float(wht_charged),
                    "period": QUARTER_LABEL,
                },
            )

            # 5. Email (staggered via Celery — 72s apart = ~50/hour, safe for Namecheap)
            email_body = (
                f"Hi {user.first_name},<br><br>"
                f"Your quarterly ROI has been added to your MyFund Wallet as dividends for <b>{QUARTER_LABEL}</b>.<br><br>"
                f"<b>Savings ROI:</b> ₦{savings_roi:,.2f}<br>"
                f"<b>Investment ROI:</b> ₦{investment_roi:,.2f}<br>"
                f"<b>Total dividends:</b> ₦{total_payout:,.2f}<br>"
                f"<b>Less 10% Withholding Tax (WHT):</b> -₦{wht_charged:,.2f}<br>"
                f"<b>Amount credited to your wallet:</b> ₦{net_payout:,.2f}<br><br>"
                f"WHT is deducted as required by Nigerian tax law. "
                f"It appears as a separate entry in your transaction history.<br><br>"
                f"This payout covers your earnings for {QUARTER_LABEL}.<br><br>"
                f"The next payout will be in {NEXT_PAYOUT_LABEL}. Keep growing your funds.<br><br>"
                f"Thank you for using MyFund.<br><br>"
                f"The MyFund Team"
            )

            # Brevo, not Resend: one email per paid user in a single run
            # used up the whole Resend quota on Oct 1 2026, leaving
            # signup/password OTPs (which need Resend) with nothing left.
            send_generic_email(
                subject=f"Quarterly ROI Paid! ({QUARTER_LABEL})",
                message=email_body,
                recipient_list=[user.email],
                from_email="MyFund <noreply@myfundmobile.com>",
            )

            processed += 1
            logger.info(
                f"✅ Credited & email queued for {user.email} (countdown: {processed * 72}s)"
            )

        except Exception as e:
            errors += 1
            logger.exception(f"❌ FULL ERROR for user {user_id}: {e}")
            print(f"❌ FULL ERROR for user {user_id}: {repr(e)}")

    result = (
        f"✅ release_quarterly_roi complete. "
        f"Processed: {processed}, Skipped: {skipped}, Errors: {errors}"
    )
    logger.info(result)
    return result


@shared_task
def distribute_groupbuy_income_notifications(event_id, send_email=False):
    """
    Sends a push notification for a GroupBuy income distribution that has
    already been credited to members' wallets. Dispatched after the
    money-moving transaction commits (see admin_views.distribute_groupbuy_income
    and utils.auto_distribute_groupbuy_income) so a slow/failed notification
    can never block or roll back a payout.

    Push-only by default: this fires for every member on every monthly
    payout once auto-distribution is live, so it's a routine, expected,
    non-urgent event. Members can always see the full breakdown via
    GET /user/groupbuy/income-history/ - an email per member per month here
    would just be recurring cost/latency for something push already covers.

    send_email=True is the one exception - used only by GroupAdmin's
    "Trigger test rent payment" action (admin.py), where the whole point is
    a visible, hard-to-miss confirmation (e.g. for a live demo), and it's a
    one-off admin action rather than a recurring monthly cost.
    """
    from .models import GroupIncomeDistribution
    from .utils import send_push_notification, send_generic_email, send_transactional_email

    distributions = GroupIncomeDistribution.objects.filter(
        income_event_id=event_id
    ).select_related("user", "income_event", "income_event__group__property")

    processed = 0
    errors = 0

    for dist in distributions:
        try:
            user = dist.user
            event = dist.income_event
            property_name = event.group.property.name

            send_push_notification(
                user=user,
                title="💰 GroupBuy Income Received!",
                message=(
                    f"₦{dist.amount:,.2f} has been added to your wallet from "
                    f"{property_name} ({dist.ownership_percentage}% ownership)."
                ),
                data={
                    "type": "GROUPBUY_INCOME",
                    "amount": float(dist.amount),
                    "group_id": str(event.group_id),
                },
            )

            if send_email:
                send_transactional_email(
                    subject=f"💰 Rent Payment Received - {property_name}",
                    message=(
                        f"Hi {user.first_name or 'there'},<br><br>"
                        f"₦{dist.amount:,.2f} has just been credited to your MyFund "
                        f"wallet as your share of rental income from "
                        f"<strong>{property_name}</strong> "
                        f"({dist.ownership_percentage}% ownership).<br><br>"
                        f"Period: {event.period_start} – {event.period_end}<br><br>"
                        f"Keep growing your funds 🥂<br><br>"
                        f"— The MyFund Team"
                    ),
                    from_email="MyFund <info@myfundmobile.com>",
                    recipient_list=[user.email],
                )

            processed += 1
        except Exception as e:
            errors += 1
            logger.exception(
                f"❌ Failed to notify user {dist.user_id} for GroupIncomeDistribution {dist.id}: {e}"
            )

    result = f"✅ distribute_groupbuy_income_notifications complete for event {event_id}. Processed: {processed}, Errors: {errors}"
    logger.info(result)
    return result


# ✅ tasks.py
from celery import shared_task
from django.utils import timezone
from .models import CustomUser, TopSaverHistory, TopSaverRecognition
from .utils import send_push_notification, send_generic_email, send_transactional_email
import datetime
import logging

logger = logging.getLogger(__name__)

@shared_task
def reward_top_savers_of_month():
    """1st of the month: Top 3 get the Top Saver recognition (free T-shirt +
    interview the first time, interview after), ranks 4-10 a well-done.

    The leaderboard (TopSaverHistory) keeps updating for its month in UTC,
    so beat runs this at 00:10 UTC on the 1st, once that month is final.
    """
    from datetime import date

    from .top_saver_views import is_first_time_winner, send_recognition, send_top_ten_encouragement

    now = timezone.now()
    prev_month = 12 if now.month == 1 else now.month - 1
    year = now.year - 1 if now.month == 1 else now.year
    # (This module rebinds `datetime` to the class further up, so `datetime.date` breaks here.)
    prev_month_name = date(year, prev_month, 1).strftime("%B")

    entries = TopSaverHistory.objects.select_related("user").filter(month=prev_month, year=year, rank__lte=10).order_by("rank")
    if not entries.exists():
        logger.warning("[TOP_SAVER_TASK] No top savers found for %s %s", prev_month_name, year)
        return f"No top savers for {prev_month_name} {year}"

    for entry in entries:
        user = entry.user
        if not user:
            continue
        try:
            if entry.rank > 3:
                send_top_ten_encouragement(user, entry.rank, prev_month_name)
                continue
            recognition, created = TopSaverRecognition.objects.get_or_create(
                user=user, month=prev_month, year=year,
                defaults={"rank": entry.rank, "first_time_winner": is_first_time_winner(user, prev_month, year)},
            )
            if not created:
                continue  # Idempotent: a retry never sends twice.
            send_recognition(recognition)
            logger.info("[TOP_SAVER_TASK] Recognition sent to %s (#%s)", user.email, entry.rank)
        except Exception as e:
            logger.error(f"[TOP_SAVER_TASK][ERROR] Failed for {user.email}: {e}")

    return f"Top Saver recognitions for {prev_month_name} {year} sent."


@shared_task
def invite_active_savers_of_month():
    """1st of the month, after the Top Savers: invite consistent savers
    outside the Top 3 to share their story (active_saver_views.candidates
    says who). Idempotent - nobody is invited twice for a month."""
    from .active_saver_views import invite_month, previous_month

    month, year = previous_month()
    sent = invite_month(month, year)
    logger.info("[ACTIVE_SAVER_TASK] %s invites sent for %s/%s", sent, month, year)
    return f"{sent} Active Saver invites sent for {month}/{year}"


@shared_task
def send_birthday_greetings(only_email=None, channel=None):
    """Hourly. Personal birthday push, email and SMS for KYC-completed users
    celebrating today (authentication/birthday.py), each channel at its own
    time of day and recorded on BirthdayGreeting so none is ever repeated.
    ``only_email``/``channel`` are for manual sends: one user, and/or force
    one channel now regardless of the time-of-day schedule."""
    from django.db import IntegrityError
    from django.utils import timezone
    from .birthday import birthday_email_html, birthday_message, birthday_users, next_channel
    from .models import BirthdayGreeting
    from .utils import send_generic_email, send_push_notification, send_sms

    now = timezone.now()
    today = timezone.localdate()
    users = birthday_users(today)
    if only_email:
        users = users.filter(email__iexact=only_email)

    counts = {"users": 0, "push": 0, "email": 0, "sms": 0, "failed": 0}
    for user in users:
        counts["users"] += 1
        try:
            greeting, _ = BirthdayGreeting.objects.get_or_create(user=user, year=today.year)
        except IntegrityError:
            greeting = BirthdayGreeting.objects.get(user=user, year=today.year)
        todo = channel if channel and not getattr(greeting, f"{channel}_sent_at") else None
        todo = todo or (None if channel else next_channel(greeting, now))
        if not todo:
            continue
        # Claim the channel first (conditional update), so overlapping runs
        # can't both send it.
        claimed = BirthdayGreeting.objects.filter(pk=greeting.pk, **{f"{todo}_sent_at__isnull": True}) \
            .update(**{f"{todo}_sent_at": now})
        if not claimed:
            continue

        msg = birthday_message(user)
        try:
            if todo == "push":
                send_push_notification(user, title=msg["push_title"], message=msg["push_body"],
                                       data={"type": "BIRTHDAY"})
            elif todo == "email":
                send_generic_email(
                    subject=msg["subject"],
                    message=birthday_email_html(msg),
                    recipient_list=[user.email],
                    from_email="MyFund <info@myfundmobile.com>",
                )
            elif todo == "sms" and user.phone_number:
                if not send_sms(str(user.phone_number), msg["sms"]):
                    raise RuntimeError("Payless rejected the SMS")
            counts[todo] += 1
        except Exception:
            # Best effort, like every other greeting channel: a failed send
            # stays recorded so it isn't retried every hour all day.
            counts["failed"] += 1
            logger.exception("Birthday %s to %s failed", todo, user.email)

    if not counts["users"]:
        return "No birthdays today 🎈"
    return f"🎂 Birthdays: {counts}"


# tasks.py
from celery import shared_task
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils.html import strip_tags
import logging
import time

logger = logging.getLogger(__name__)


@shared_task(rate_limit="20/m")
def send_single_email_task(email, subject, message, from_email):
    try:
        html_message = render_to_string(
            "email/email.html", {"subject": subject, "message": message}
        )
        plain_message = strip_tags(html_message)
        send_mail(
            subject,
            plain_message,
            from_email,
            [email],
            html_message=html_message,
            fail_silently=False,
        )
        logger.info(f"📧 Sent (Celery) email to {email}")
    except Exception as e:
        logger.error(f"❌ Failed to send Celery email to {email}: {e}")


@shared_task
def send_email_batch_task(batches, from_email):
    """
    Batches = [{"email": ..., "subject": ..., "message": ...}, ...]
    Send in groups of 50, sleep 5 minutes between batches.
    """
    BATCH_SIZE = 50
    DELAY_SECONDS = 300

    for i in range(0, len(batches), BATCH_SIZE):
        batch = batches[i : i + BATCH_SIZE]
        for entry in batch:
            try:
                html_message = render_to_string(
                    "email/email.html",
                    {"subject": entry["subject"], "message": entry["message"]},
                )
                plain_message = strip_tags(html_message)
                send_mail(
                    entry["subject"],
                    plain_message,
                    from_email,
                    [entry["email"]],
                    html_message=html_message,
                    fail_silently=False,
                )
                logger.info(f"📧 Sent batch email to {entry['email']}")
            except Exception as e:
                logger.error(f"❌ Failed batch email to {entry['email']}: {e}")

        if i + BATCH_SIZE < len(batches):
            logger.info(f"⏳ Sleeping {DELAY_SECONDS}s before next batch...")
            time.sleep(DELAY_SECONDS)


@shared_task
def send_large_email_batch_task(batches, from_email, batch_size=50, delay_seconds=300):
    """
    Send large email lists (>500) safely using Celery + Redis,
    batching and delaying between groups to avoid Namecheap limits.
    """
    import time
    from django.core.mail import send_mail
    from django.template.loader import render_to_string
    from django.utils.html import strip_tags
    import logging

    logger = logging.getLogger(__name__)

    for i in range(0, len(batches), batch_size):
        batch = batches[i : i + batch_size]
        for entry in batch:
            try:
                html_message = render_to_string(
                    "email/email.html",
                    {"subject": entry["subject"], "message": entry["message"]},
                )
                plain_message = strip_tags(html_message)
                send_mail(
                    entry["subject"],
                    plain_message,
                    from_email,
                    [entry["email"]],
                    html_message=html_message,
                    fail_silently=False,
                )
                logger.info(f"📧 Sent large batch email to {entry['email']}")
            except Exception as e:
                logger.error(f"❌ Failed large batch email to {entry['email']}: {e}")

        if i + batch_size < len(batches):
            logger.info(f"⏳ Sleeping {delay_seconds}s before next batch...")
            time.sleep(delay_seconds)


import logging

from celery import shared_task
from django.utils import timezone

from authentication.models import WithdrawalsRequestToAdmin, CustomUser
from .utils import (
    process_scheduled_withdrawal,
    send_generic_email,
    send_transactional_email,
    send_push_notification,
)

logger = logging.getLogger(__name__)

ADMIN_ALERT_EMAILS = [
    "tolulopeahmed@gmail.com",
    "janet.adegbenro@gmail.com",
]


def alert_admins_of_failed_scheduled_withdrawals(failed_withdrawals):
    if not failed_withdrawals:
        return

    failed_count = len(failed_withdrawals)

    rows = []
    for item in failed_withdrawals:
        rows.append(
            f"Transaction ID: {item['transaction_id']}<br>"
            f"User: {item['user_email']}<br>"
            f"Amount: ₦{item['amount']}<br>"
            f"Error: {item['error']}<br>"
            f"<br>"
        )

    message = (
        f"Hello Admin,<br><br>"
        f"{failed_count} scheduled withdrawal(s) failed during Celery processing.<br><br>"
        f"Please check Django Admin, filter by overdue scheduled withdrawals, "
        f"and force credit where necessary.<br><br>"
        f"{''.join(rows)}"
        f"MyFund System"
    )

    try:
        send_transactional_email(
            subject="[ACTION REQUIRED] Scheduled Withdrawal Failed",
            message=message,
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=ADMIN_ALERT_EMAILS,
        )
    except Exception:
        logger.exception("Failed to send scheduled withdrawal failure email to admins")

    admin_users = CustomUser.objects.filter(email__in=ADMIN_ALERT_EMAILS)

    for admin_user in admin_users:
        try:
            send_push_notification(
                user=admin_user,
                title="Scheduled Withdrawal Failed",
                message=(
                    f"{failed_count} scheduled withdrawal(s) failed in Celery. "
                    f"Check overdue withdrawals in admin."
                ),
                data={
                    "type": "scheduled_withdrawal_failed",
                    "failed_count": str(failed_count),
                },
                notif_type="SUCCESS",
            )
        except Exception:
            logger.exception(
                "Failed to send scheduled withdrawal failure push to admin %s",
                admin_user.email,
            )


@shared_task(bind=True, max_retries=3, queue="default")
def process_due_scheduled_withdrawals(self):
    # queue="default" set explicitly for the same reason as
    # process_target_savings_deductions above - CELERY_TASK_ROUTES also
    # routed this one to the dead "critical" queue.
    today = timezone.localdate()

    withdrawals = WithdrawalsRequestToAdmin.objects.select_related("user").filter(
        withdrawal_type="scheduled",
        scheduled_processing_date__lte=today,
        is_processed=False,
    )

    failed_withdrawals = []
    processed_count = 0

    for withdrawal in withdrawals:
        try:
            result = process_scheduled_withdrawal(
                withdrawal,
                triggered_by="celery",
            )

            if result in ["processed", "already_credited", "already_processed"]:
                processed_count += 1

        except Exception as e:
            failed_withdrawals.append(
                {
                    "pk": withdrawal.pk,
                    "transaction_id": withdrawal.transaction_id,
                    "user_email": withdrawal.user.email,
                    "amount": withdrawal.total_amount or withdrawal.amount,
                    "error": str(e),
                }
            )

            logger.exception(
                "Failed scheduled withdrawal %s: %s",
                withdrawal.transaction_id,
                str(e),
            )

    if failed_withdrawals:
        # Alert admins only on the first failed attempt to avoid repeated emails/push alerts.
        if self.request.retries == 0:
            alert_admins_of_failed_scheduled_withdrawals(failed_withdrawals)

        failed_ids = [str(item["pk"]) for item in failed_withdrawals]

        raise self.retry(
            exc=Exception(f"Failed scheduled withdrawals: {', '.join(failed_ids)}"),
            countdown=60,
        )

    return f"Processed {processed_count} due scheduled withdrawal(s)"


from celery import shared_task
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils.html import strip_tags
import logging
import time

logger = logging.getLogger(__name__)


@shared_task
def send_single_email_task(email, subject, message, from_email):
    """
    Single email task - used by send_generic_email when >30 recipients
    """
    try:
        # Create HTML content
        try:
            html_content = render_to_string(
                "email/email.html",
                {"subject": subject, "message": message, "user_email": email},
            )
        except Exception as e:
            logger.warning(f"Template error for {email}: {e}")
            html_content = f"<html><body>{message}</body></html>"

        # Send email
        send_mail(
            subject=subject,
            message=strip_tags(message),
            from_email=from_email,
            recipient_list=[email],
            html_message=html_content,
            fail_silently=False,
        )

        logger.info(f"✅ Celery single email sent to {email}")
        return {"status": "sent", "email": email}

    except Exception as e:
        logger.error(f"❌ Celery single email failed for {email}: {e}")
        return {"status": "failed", "email": email, "error": str(e)}


# from celery import shared_task
# import time
# import logging
# from django.core.mail import send_mail
# from django.template.loader import render_to_string
# from django.utils.html import strip_tags

# logger = logging.getLogger(__name__)
# from celery import shared_task
# from django.core.mail import send_mail, get_connection
# from django.conf import settings
# import time
# import logging

# logger = logging.getLogger(__name__)


# @shared_task(bind=True, max_retries=3)
# def send_namecheap_safe_email_task(
#     self, emails, from_email, reuse_connection=False, batch_size=15, delay_seconds=2
# ):
#     """
#     Namecheap-safe email sending with single SMTP connection per batch.
#     """
#     total_emails = len(emails)
#     sent_count = 0
#     failed_emails = []

#     logger.info(
#         f"🛡️ Namecheap-safe: Processing {total_emails} emails in ultra-safe mode"
#     )

#     # Open SMTP connection if reuse_connection is True
#     connection = None
#     if reuse_connection:
#         connection = get_connection(
#             username=from_email,
#             password=settings.EMAIL_HOST_PASSWORD,
#             fail_silently=False,
#         )
#         connection.open()

#     try:
#         for i, email_data in enumerate(emails):
#             try:
#                 to_email = email_data.get("to", "")
#                 subject = email_data.get("subject", "")
#                 plain_message = email_data.get("plain_message", "")
#                 html_message = email_data.get("html_message", "")

#                 if not to_email:
#                     logger.warning("Skipping email with no recipient")
#                     continue

#                 send_mail(
#                     subject=subject,
#                     message=plain_message,
#                     from_email=from_email,
#                     recipient_list=[to_email],
#                     html_message=html_message,
#                     fail_silently=False,
#                     connection=connection,  # <-- USE the connection here
#                     timeout=30,  # optional, prevents hanging
#                 )

#                 sent_count += 1

#                 if (i + 1) % 5 == 0:
#                     logger.info(f"✅ Sent {i+1}/{total_emails} emails in this batch")

#                 time.sleep(delay_seconds)

#             except Exception as e:
#                 error_info = {"email": to_email, "error": str(e)}
#                 failed_emails.append(error_info)
#                 logger.error(f"❌ Email failed for {to_email}: {e}")

#                 # Retry if rate limit
#                 if "rate limit" in str(e).lower() or "quota" in str(e).lower():
#                     logger.warning(f"⚠️ Rate limit detected, waiting 5 minutes...")
#                     time.sleep(300)
#                     try:
#                         self.retry(countdown=300, max_retries=2)
#                     except self.MaxRetriesExceededError:
#                         logger.error(f"Max retries exceeded for {to_email}")
#                         continue

#     finally:
#         if connection:
#             connection.close()  # <-- close connection at the end

#     logger.info(f"📊 Namecheap-safe batch complete: {sent_count}/{total_emails} sent")

#     return {
#         "sent": sent_count,
#         "failed": len(failed_emails),
#         "total": total_emails,
#         "batch_size": batch_size,
#         "delay_seconds": delay_seconds,
#         "failed_emails": failed_emails if failed_emails else None,
#     }


from celery import shared_task
import time
import logging
from django.core.mail import send_mail

logger = logging.getLogger(__name__)

from celery import shared_task
import logging
import time

logger = logging.getLogger(__name__)

# Seconds to wait between individual sends within a single day's batch -
# gentle pacing against Brevo's per-request rate limits (distinct from the
# separate daily-total cap, see DAILY_EMAIL_LIMIT below).
SECONDS_BETWEEN_SENDS = 2


@shared_task(bind=True, max_retries=3, queue="email_queue")
def send_bulk_email_task(self, emails, from_email, batch_size=None, delay_seconds=None):
    """
    Sends `emails` via Brevo, capped at DAILY_EMAIL_LIMIT (300) for today.
    Any remainder beyond that is rescheduled as a follow-up call to this
    same task exactly 1 day later, so a large recipient list spreads across
    as many days as it needs without ever crossing Brevo's daily sending
    limit. batch_size/delay_seconds are accepted for backwards
    compatibility with any existing scheduled calls, but are no longer used
    - the daily cap is fixed and pacing is handled internally.
    """
    from .services.brevo_service import send_email_via_brevo, DAILY_EMAIL_LIMIT

    total = len(emails)
    todays_batch = emails[:DAILY_EMAIL_LIMIT]
    remaining = emails[DAILY_EMAIL_LIMIT:]

    logger.info(
        f"📦 Sending {len(todays_batch)} of {total} emails today "
        f"({len(remaining)} deferred to later days)"
    )

    sent = 0
    failed = []

    for e in todays_batch:
        try:
            send_email_via_brevo(
                to_email=e["to"],
                subject=e["subject"],
                html_content=e["html_message"],
                from_email=from_email,
                tags=e.get("tags"),
            )

            sent += 1
            logger.info(f"✅ Sent via Brevo: {e['to']}")

        except Exception as ex:
            failed.append({"email": e["to"], "error": str(ex)})
            logger.error(f"❌ Failed {e['to']}: {ex}")

        time.sleep(SECONDS_BETWEEN_SENDS)

    if remaining:
        logger.info(
            f"⏭ Scheduling remaining {len(remaining)} emails for 1 day from now"
        )
        send_bulk_email_task.apply_async(
            args=[remaining, from_email],
            countdown=86400,  # 1 day
            queue="email_queue",
        )

    logger.info(f"📊 Done today: {sent}/{len(todays_batch)} sent")

    return {
        "sent": sent,
        "failed": len(failed),
        "failed_emails": failed,
        "total_today": len(todays_batch),
        "total_overall": total,
        "remaining_scheduled": len(remaining),
    }



def _with_db_reconnect(fn, attempts=4):
    """
    Runs a small database call, reconnecting if the managed Postgres has
    dropped the connection (SSL EOF / "connection already closed"), which
    it does during a long, slow campaign batch. A drop almost always means
    the statement never reached the server, so it is simply run again.
    """
    from django.db import connection, InterfaceError, OperationalError

    for attempt in range(attempts):
        try:
            return fn()
        except (InterfaceError, OperationalError):
            if attempt == attempts - 1:
                raise
            logger.warning("Campaign batch: database connection dropped, reconnecting")
            connection.close()
            time.sleep(2 * (attempt + 1))

@shared_task(bind=True, queue="email_queue")
def send_email_campaign_batch_task(
    self, campaign_id, recipient_emails, from_email=None, is_first_batch=False, is_extra_batch=False
):
    """
    Sends one EmailCampaign batch (admin_views.py's create_email_campaign /
    send_next_email_campaign_batch / send_extra_email_campaign_batch) in
    the background, off the request/response cycle entirely.

    Why this exists: those three views used to call send_generic_email
    inline (use_celery_threshold=0) so a batch of up to 280 recipients -
    each needing a DB-backed personalization lookup plus a Brevo API call -
    was sent synchronously within a single HTTP request. That reliably
    exceeded the platform's request timeout partway through a large batch,
    which killed the request (surfacing as a 500 to the admin) *after*
    Brevo had already delivered to however many recipients the loop had
    reached - but *before* the view's final campaign.save() could persist
    that progress. Net effect: real people got emailed, but the campaign
    record still showed 0 sent, so retrying would have re-sent to
    everyone including the ones already reached (this happened for real
    on 2026-08-26 - see EmailCampaign id=1's fixed-up sent_count).

    sent_count/failed_count are persisted via an atomic F()-expression
    update after EVERY single recipient (not batched at the end), so even
    if this task itself crashes or its worker is killed mid-batch, the
    campaign record always accurately reflects what actually went out via
    Brevo - "already_attempted" (used to compute the next batch's slice)
    can never drift ahead of reality again.
    """
    from email.utils import parseaddr
    from django.db.models import F
    from .models import EmailCampaign, CustomUser
    from .services.brevo_service import send_email_via_brevo
    from .utils import personalize_email_payload

    try:
        campaign = EmailCampaign.objects.get(pk=campaign_id)
    except EmailCampaign.DoesNotExist:
        logger.error(f"send_email_campaign_batch_task: campaign {campaign_id} not found")
        return

    # campaign.sender_name (if set at creation) wins over the from_email
    # param and settings default - read from the campaign row itself
    # (not just whatever this particular call was passed) so every batch
    # of a multi-day campaign keeps using the same sender, not just the
    # first one. Only the display name changes - the address is always
    # whatever DEFAULT_FROM_EMAIL's address portion already is, so MyFund
    # branding/deliverability reputation stays on the one verified sender.
    sender_address = "noreply@myfundmobile.com" if campaign.sender_mode == "no_reply" else "hello@myfundmobile.com"
    if campaign.sender_name:
        from_email = f"{campaign.sender_name} from MyFund <{sender_address}>"
    else:
        from_email = f"MyFund <{sender_address}>"
    subject = campaign.subject
    body = campaign.body_html
    # "Personal style" toggle (see EmailCampaign.template_mode /
    # admin_views.create_email_campaign) - the only place that decides
    # which of email.html (branded)/email_plain.html (plain) actually
    # wraps this campaign's body, for every batch of a multi-day send.
    email_template = (
        "email/email_plain.html" if campaign.template_mode == "plain" else "email/email.html"
    )
    # Tags every send so get_email_campaign_report can pull this
    # campaign's delivered/opened/bounced/blocked counts straight from
    # Brevo's own event log later, filtered by tag - no webhook needed.
    campaign_tags = [f"campaign-{campaign_id}"]

    # Campaigns go out from DEFAULT_FROM_EMAIL (noreply@) so replies don't
    # vanish - Brevo only supports one reply-to address (not several), so
    # Janet/company seeing replies too needs a forwarding rule set up on
    # this mailbox itself, not something settable per-send.
    CAMPAIGN_REPLY_TO = settings.EMAIL_REPLY_TO

    sent_this_call = 0
    failed_this_call = 0
    failed_emails_this_call = []

    for email in recipient_emails:
        try:
            payload = _with_db_reconnect(
                lambda: personalize_email_payload(email, subject, body, template=email_template)
            )
            send_email_via_brevo(
                to_email=payload["to"],
                subject=payload["subject"],
                html_content=payload["html_message"],
                from_email=from_email,
                reply_to=CAMPAIGN_REPLY_TO,
                tags=campaign_tags,
            )
        except Exception as e:
            failed_this_call += 1
            failed_emails_this_call.append(email)
            _with_db_reconnect(
                lambda: EmailCampaign.objects.filter(pk=campaign_id).update(failed_count=F("failed_count") + 1)
            )
            logger.error(f"❌ Campaign {campaign_id}: failed for {email}: {e}")
        else:
            # Brevo has accepted it, so it must be counted as sent even if
            # the database drops right now - kept outside the try above so
            # a lost connection can't turn a delivered email into a
            # "failure" (or crash the batch) and leave the count one short,
            # as happened on 2026-12-09 and 2026-12-10.
            sent_this_call += 1
            _with_db_reconnect(
                lambda: EmailCampaign.objects.filter(pk=campaign_id).update(sent_count=F("sent_count") + 1)
            )
            # Drives the cooling-off suppression in segments.py's
            # classify_recruitment_segments - a single "last sent"
            # timestamp per user rather than a full per-campaign log,
            # since cooling-off only ever needs to know how recently, not
            # a full history.
            _with_db_reconnect(
                lambda: CustomUser.objects.filter(email__iexact=email).update(
                    last_campaign_email_sent_at=timezone.now()
                )
            )
            logger.info(f"✅ Campaign {campaign_id}: sent to {email}")

        time.sleep(SECONDS_BETWEEN_SENDS)

    # Everything above updated counts atomically per-recipient; this final
    # read-then-write only touches fields that genuinely need it
    # (failed_emails is a JSON list, status/extra_sent_today need the
    # now-current totals to decide).
    _with_db_reconnect(campaign.refresh_from_db)
    if failed_emails_this_call:
        campaign.failed_emails = list(campaign.failed_emails) + failed_emails_this_call
    if is_extra_batch:
        campaign.extra_sent_today = campaign.extra_sent_today + sent_this_call + failed_this_call
    if campaign.sent_count + campaign.failed_count >= campaign.total_recipients:
        campaign.status = "completed"
    # This batch is done either way - clears the guard that keeps
    # send_next_email_campaign_batch/send_extra_email_campaign_batch from
    # dispatching an overlapping batch while this one was still running.
    campaign.is_sending = False
    _with_db_reconnect(campaign.save)

    if is_first_batch and campaign.sent_count > 0:
        # Just a reusable copy for "resend as new" from the templates
        # list - this campaign already has its own "campaign-<id>" tag/
        # report (get_email_campaign_report), so no pending/finalize
        # split or tagging needed for this auto-saved copy.
        from .views import create_pending_email_template, finalize_email_template
        template_obj = create_pending_email_template(subject, body)
        finalize_email_template(template_obj, campaign.total_recipients)

    logger.info(
        f"📊 Campaign {campaign_id} batch done: {sent_this_call} sent, "
        f"{failed_this_call} failed this call. Totals: "
        f"{campaign.sent_count}/{campaign.total_recipients}"
    )


from celery import shared_task
from django.conf import settings
from .models import CustomUser
from .utils import send_generic_email
import logging

logger = logging.getLogger(__name__)


@shared_task
def send_namecheap_safe_email_task_v2(test_mode=False, from_email=None):
    """
    Send MyFund email safely via Namecheap.
    Usage:
      - test_mode=True to send only to exec emails
      - test_mode=False (or omitted) to send to all active users
    """

    from_email = from_email or settings.DEFAULT_FROM_EMAIL

    SUBJECT = (
        "NEW TAX GUIDELINES for Savings/Investment Earnings (Starting Feb 1st, 2026)"
    )

    MESSAGE = """
<p>Dear {first_name},</p>

<p>We would like to inform you of an important update regarding your savings and investment payouts on MyFund.</p>

<p>In line with current Nigerian Tax Laws, all financial platforms are required to apply statutory taxes on earnings and service charges.
To comply with these regulations, MyFund will be updating its transaction system to reflect these taxes.</p>

<p>Although the regulatory deadline for this update was January 19, 2026, implementation on MyFund will now take effect from:</p>

<p><strong>📅 February 1st, 2026</strong></p>

<hr>

<p><strong>What This Means for You</strong></p>

<ul>
  <li>VAT on Service Charges – <strong>7.5%</strong></li>
  <li>Withholding Tax on Interest (Dividends) – <strong>10%</strong></li>
</ul>

<p>These charges are mandated by Nigerian tax authorities and are not MyFund charges.</p>

<p><strong>Simple Illustration</strong></p>

<p>If your dividend or interest payout is ₦10,000:</p>

<ul>
  <li>10% Withholding Tax = ₦1,000</li>
  <li>7.5% VAT on applicable service charges</li>
</ul>

<p>Your final payout will be after these statutory charges.</p>

<p><strong>Important to Note</strong></p>

<ul>
  <li>These charges apply to transactions from February 1st, 2026</li>
  <li>Your next dividends payout in April will reflect this updates</li>
  <li>This ensures MyFund remains compliant with Nigerian regulations</li>
</ul>

<p>If you need clarification, our support team is available via email at care@myfundmobile.com.</p>



<p>
Warm regards,<br>
<strong>Chubi</strong><br>
DME, MyFund
</p>
"""

    # Recipient selection
    TEST_EXEC_EMAILS = [
        "dme@myfundmobile.com",
        "janet.adegbenro@gmail.com",
        "patrickmundi1@myfundmobile.com",
        "valueplusrecords@gmail.com",
    ]

    if test_mode:
        recipients = TEST_EXEC_EMAILS
        logger.warning(
            "🧪 TEST MODE ENABLED — sending tax update email ONLY to exec team"
        )
    else:
        recipients = list(
            CustomUser.objects.filter(is_active=True)
            .exclude(email__isnull=True)
            .exclude(email__exact="")
            .values_list("email", flat=True)
        )
        logger.warning(
            f"🚀 LIVE MODE ENABLED — sending tax update email to {len(recipients)} users"
        )

    # Send via Namecheap-safe utility
    result = send_generic_email(
        subject=SUBJECT,
        message=MESSAGE,
        recipient_list=recipients,
        from_email=from_email,
    )

    logger.info(f"📊 Tax update email task result: {result}")
    return result


from decimal import Decimal

WHT_RATE = Decimal("0.10")


def compute_wht(total_payout):
    from decimal import ROUND_HALF_UP

    return (Decimal(str(total_payout)) * WHT_RATE).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )


def charge_wht_for_user(user_id, total_payout, quarter_label, dry_run=False):
    """
    Debit 10% WHT on one user's quarterly dividend from their wallet.

    Never takes the wallet below ₦0: if the user already withdrew/spent part
    of the dividend, only what's left is debited and the rest is returned as
    `shortfall` for finance to follow up. Idempotent per user per quarter
    (keyed on the "WHT|<quarter>" description), and locks the user row so a
    concurrent withdrawal can't race the balance check.

    Must be called inside a db transaction (select_for_update needs one).
    Returns (charged, shortfall, already_charged).
    """
    from .models import CustomUser, Transaction

    wht_amount = compute_wht(total_payout)
    if wht_amount <= 0:
        return Decimal("0.00"), Decimal("0.00"), False

    if Transaction.objects.filter(
        user_id=user_id,
        transaction_type="debit",
        source="WALLET",
        description__startswith=f"WHT|{quarter_label}|",
    ).exists():
        return Decimal("0.00"), Decimal("0.00"), True

    user = CustomUser.objects.select_for_update().get(id=user_id)
    available = max(Decimal(str(user.wallet or 0)), Decimal("0.00"))
    charged = min(wht_amount, available)
    shortfall = wht_amount - charged

    if charged > 0 and not dry_run:
        create_transaction(
            user=user,
            amount=charged,
            transaction_type="debit",
            source="WALLET",
            status="confirmed",
            description=f"WHT|{quarter_label}|10%",
        )
    return charged, shortfall, False


@shared_task
def apply_withholding_tax(test_mode=True, dry_run=False):
    """
    Catch-up WHT for a quarter whose dividends were paid out gross (Q3 2026
    and earlier). From the Jan 2027 payout onward release_quarterly_roi
    deducts WHT itself, so this only ever needs running by hand, and is a
    safe no-op for users already charged.

    Charges the quarter that just closed (get_previous_quarter()), so run it
    during the month after quarter end. dry_run=True computes everything and
    writes nothing - run that first and check the totals.
    """
    from django.db import transaction as db_transaction
    from django.db.models import Sum
    from .models import CustomUser, ROITransaction

    QUARTER_START, QUARTER_END, QUARTER_LABEL = get_previous_quarter()

    TEST_EMAILS = [
        # "company@myfundmobile.com",
        # "valuepluspublishing@gmail.com",
        "tolulopeahmed@gmail.com",
    ]

    logger.info(
        f"🚀 apply_withholding_tax started for {QUARTER_LABEL}. "
        f"test_mode={test_mode} dry_run={dry_run}"
    )

    qs = (
        ROITransaction.objects.filter(
            accrued_date__range=[QUARTER_START, QUARTER_END],
            is_paid_out=True,
        )
        .values("user_id")
        .annotate(total_payout=Sum("amount"))
        .filter(total_payout__gt=0)
    )

    if test_mode:
        test_user_ids = CustomUser.objects.filter(email__in=TEST_EMAILS).values_list(
            "id", flat=True
        )
        qs = qs.filter(user_id__in=test_user_ids)
        logger.info(f"🧪 TEST MODE — restricted to {TEST_EMAILS}")

    processed = skipped = errors = 0
    total_charged = total_shortfall = Decimal("0.00")
    shortfalls = []

    for row in qs:
        user_id = row["user_id"]
        try:
            with db_transaction.atomic():
                charged, shortfall, already = charge_wht_for_user(
                    user_id, row["total_payout"], QUARTER_LABEL, dry_run=dry_run
                )
        except Exception as e:
            errors += 1
            logger.error(f"❌ Error applying WHT for user {user_id}: {e}")
            continue

        if already or (charged == 0 and shortfall == 0):
            skipped += 1
            continue

        processed += 1
        total_charged += charged
        if shortfall > 0:
            total_shortfall += shortfall
            shortfalls.append(
                {"user_id": user_id, "charged": str(charged), "shortfall": str(shortfall)}
            )
            logger.warning(
                f"⚠️ WHT shortfall for user {user_id}: charged ₦{charged:,.2f}, "
                f"₦{shortfall:,.2f} not covered by wallet"
            )

    result = {
        "quarter": QUARTER_LABEL,
        "dry_run": dry_run,
        "test_mode": test_mode,
        "processed": processed,
        "skipped": skipped,
        "errors": errors,
        "total_charged": str(total_charged),
        "total_shortfall": str(total_shortfall),
        "shortfalls": shortfalls,
    }
    logger.info(f"✅ apply_withholding_tax complete: {result}")
    return result


from celery import shared_task
from .models import AmbassadorMonthlyReport, CustomUser
from .utils import send_push_notification, send_generic_email, send_transactional_email
from datetime import datetime


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def send_ambassador_report_notifications_task(self, report_id, user_id):
    try:
        report = AmbassadorMonthlyReport.objects.select_related("user").get(
            id=report_id
        )
        user = CustomUser.objects.get(id=user_id)

        formatted_month = report.month
        try:
            formatted_month = datetime.strptime(report.month, "%Y-%m").strftime("%B %Y")
        except Exception:
            pass
        # USER EMAIL
        send_transactional_email(
            subject="Ambassador Report Received... 🕒",
            message=(
                f"Hi {user.first_name},<br><br>"
                f"We’ve received your ambassador report for {report.month}. "
                "It is now under review. We’ll notify you once it has been approved.<br><br>"
                "Thank you for using MyFund.<br><br>"
            ),
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=[user.email],
        )

        # USER PUSH
        send_push_notification(
            user=user,
            title="Ambassador Report Submitted 🕒",
            message=f"Your report for {report.month} is under review.",
            data={
                "report_id": report.id,
                "month": report.month,
                "status": report.status,
            },
            notif_type="SYSTEM",
        )

        # ADMIN EMAIL
        send_transactional_email(
            subject=f"Ambassador Report - {user.first_name} {user.last_name}",
            message=(
                f"Hello Admin,<br><br>"
                f"{user.first_name} {user.last_name} ({user.email}) submitted an ambassador report for {report.month}. "
                "Please review it in Django admin.<br><br>"
            ),
            from_email="MyFund <info@myfundmobile.com>",
            recipient_list=["info@myfundmobile.com", "company@myfundmobile.com"],
        )

        # ADMIN PUSH
        admin_users = CustomUser.objects.filter(
            email__in=[
                "tolulopeahmed@gmail.com",
                "ceo@myfundmobile.com",
                "janet.adegbenro@gmail.com",
            ]
        )

        for admin_user in admin_users:
            if getattr(admin_user, "expo_push_tokens", []):
                send_push_notification(
                    user=admin_user,
                    title="📋 Ambassador Report Submitted",
                    message=f"{user.first_name} {user.last_name} submitted a report for {report.month}.",
                    data={
                        "report_id": report.id,
                        "user_email": user.email,
                        "month": report.month,
                        "type": "admin_ambassador_report_alert",
                    },
                    notif_type="ADMIN_ALERT",
                )

        return f"Notifications sent successfully for report {report.id}"

    except Exception as exc:
        raise self.retry(exc=exc)


import logging
import re

from django.conf import settings

from authentication.models import CustomUser
from authentication.utils import send_generic_email, send_transactional_email

logger = logging.getLogger(__name__)


AMBASSADOR_GROUP_LINK = "https://chat.whatsapp.com/K6ydqeE0zKuGX0Sek87tkW"

TEST_AMBASSADOR_EMAILS = [
    "dme@myfundmobile.com",
    "janet.adegbenro@gmail.com",
    "janet.adegbenro@gmail.com",
    "patrickmundi1@myfundmobile.com",
    "valueplusrecords@gmail.com",
]

SHORTLISTED_EMAILS = [
    "sopiribi.fenibo76@gmail.com",
    "developermykel@gmail.com",
    "eyibiootu001@gmail.com",
    "chiomahappiness2006@gmail.com",
    "treasurepre06@gmail.com",
    "akoredeboluwatife09@gmail.com",
    "amosanyebe700@gmail.com",
    "treasuryboxnosa@gmail.com",
    "zainabishola@gmail.com",
    "osobukolasemilore@gmail.com",
    "mahmoudteslim5@gmail.com",
    "opesunday21@gmail.com",
]

SECOND_CATEGORY_EMAILS = [
    "jamestobiloba6@gmail.com",
    "faithyemisi58@gmail.com",
    "afsatadeyemi@gmail.com",
    "olorodeayomide320@gmail.com",
    "pleasantdinehin@gmail.com",
    "uyannajeremiah@gmail.com",
    "idowuayomideemmanuel@gmail.com",
    "okoigunehino829@gmail.com",
    "petrusbabalola08@gmail.com",
    "adebayogafar43@gmail.com",
    "ogunniyiezekiel79@gmail.com",
    "adeoyetemiloluwa33@gmail.com",
    "eoluwatoyin128@gmail.com",
    "olawunmikofoworola2019@gmail.com",
    "lydiaekeabor@gmail.com",
    "justinafolabi2006@gmail.com",
    "adeolasamuel2017@gmail.com",
    "idunnuarowolo@gmail.com",
    "adeoyeoyinkansola57@gmail.com",
    "obadimuesther22@gmail.com",
    "bamigboyeesther2022@gmail.com",
    "tomisax04@gmail.com",
    "adewumie61@gmail.com",
    "thomasesther545@gmail.com",
    "deborahakomolafe260@gmail.com",
    "joodajuliana4@gmail.com",
    "johnadefolu992@gmail.com",
    "banjoboluwatife182@gmail.com",
    "favoureffiong2008@gmail.com",
]


def _is_valid_email(email):
    if not email:
        return False
    email = str(email).strip()
    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    return bool(re.match(pattern, email))


def _clean_recipient_list(email_list):
    cleaned = []
    seen = set()

    for email in email_list:
        if not email:
            continue

        email = str(email).strip().lower()

        if not _is_valid_email(email):
            logger.warning(f"Skipping invalid email: {email}")
            continue

        if email in seen:
            continue

        seen.add(email)
        cleaned.append(email)

    return cleaned


def _guess_first_name_from_email(email):
    try:
        local_part = email.split("@")[0]
        local_part = local_part.replace(".", " ").replace("_", " ").replace("-", " ")
        first_name = local_part.split()[0].strip()
        return first_name.capitalize() if first_name else "Applicant"
    except Exception:
        return "Applicant"


def _get_first_name(email):
    user = (
        CustomUser.objects.filter(email__iexact=email)
        .only("first_name", "email")
        .first()
    )

    if user and user.first_name and user.first_name.strip():
        return user.first_name.strip()

    return _guess_first_name_from_email(email)


def _shortlist_email_html(first_name):
    return f"""
<p>Hi {first_name},</p>

<p><strong>Congratulations!</strong></p>

<p>We’re excited to inform you that you have been shortlisted for the <strong>MyFund Ambassador Program (Cohort 3)</strong>.</p>

<p>After carefully reviewing all applications, your profile stood out based on your potential, clarity, and alignment with what we are building at MyFund; a community of individuals committed to smarter financial habits and long-term wealth creation.</p>

<p>Being shortlisted means you are one step closer to joining a group of ambassadors who will:</p>

<ul>
  <li>Drive meaningful impact through financial education</li>
  <li>Build and influence communities</li>
  <li>Grow personally while earning and gaining real-world experience</li>
</ul>

<p><strong>Next Steps:</strong></p>

<ul>
  <li>Join the official shortlisted candidates group</li>
  <li>Ensure you are signed up on MyFund</li>
  <li>Ensure your KYC is updated/completed</li>
</ul>

<p>Use the button below to join the group:</p>

<p style="margin: 24px 0;">
  <a href="{AMBASSADOR_GROUP_LINK}"
     style="
        background-color: #4c28BC;
        color: #ffffff !important;
        text-decoration: none;
        padding: 14px 18px;
        border-radius: 8px;
        display: block;
        width: 100%;
        max-width: 100%;
        box-sizing: border-box;
        text-align: center;
        font-weight: 700;
        white-space: nowrap;
     ">
     Join Group
  </a>
</p>

<p>Further details about the next stage of the selection process will be shared in the group.</p>

<p>We’re excited about the possibility of having you on this journey with us.</p>

<p>Welcome to the next stage.</p>

<p>
Best regards,<br>
<strong>Chubi</strong><br>
DME MyFund
</p>
"""


def _second_category_email_html():
    return """
<p>Hello,</p>

<p>Thank you for taking the time to apply for the <strong>MyFund Ambassador Program (Cohort 3)</strong>.</p>

<p>We received a strong number of applications, and while you were not included in the first batch of shortlisted candidates, we’re pleased to let you know that you are being considered for the <strong>second batch</strong> of the selection process.</p>

<p>This means your application is still very much active, and we see potential in your profile.</p>

<p>You will receive a follow-up email with details on how to proceed to the next stage in 
April. We encourage you to stay prepared and keep an eye on your inbox.</p>

<p>We appreciate your interest in building with MyFund and look forward to what’s ahead.</p>

<p>
Best regards,<br>
<strong>Chubi</strong><br>
DME MyFund
</p>
"""


def send_shortlisted_ambassador_emails(test_mode=True, only_email=None):
    """
    Sends shortlisted emails directly without Celery.

    Usage:
        send_shortlisted_ambassador_emails(test_mode=True)
        send_shortlisted_ambassador_emails(test_mode=False)
        send_shortlisted_ambassador_emails(only_email="someone@gmail.com")
    """

    subject = (
        "Congratulations! You’ve Been Shortlisted as a MyFund Ambassador (Cohort 3)"
    )
    from_email = getattr(
        settings,
        "DEFAULT_FROM_EMAIL",
        "MyFund <info@myfundmobile.com>",
    )

    if only_email:
        recipients = [only_email]
        logger.warning(f"Single email mode for shortlisted send: {only_email}")
    elif test_mode:
        recipients = TEST_AMBASSADOR_EMAILS
        logger.warning(
            "TEST MODE ENABLED — sending shortlisted email to test emails only"
        )
    else:
        recipients = SHORTLISTED_EMAILS
        logger.warning(
            "LIVE MODE ENABLED — sending shortlisted email to all shortlisted candidates"
        )

    recipients = _clean_recipient_list(recipients)

    if not recipients:
        logger.warning("No valid recipients found for shortlisted email send.")
        return {"success": False, "sent": 0, "failed": 0, "details": []}

    sent_count = 0
    failed_count = 0
    details = []

    for email in recipients:
        try:
            first_name = _get_first_name(email)
            message = _shortlist_email_html(first_name=first_name)

            result = send_generic_email(
                subject=subject,
                message=message,
                recipient_list=[email],
                from_email=from_email,
                use_celery_threshold=999999,
            )

            sent_count += 1
            details.append(
                {
                    "email": email,
                    "status": "sent",
                    "first_name": first_name,
                    "result": result,
                }
            )
            logger.info(f"Shortlisted email sent to {email}")

        except Exception as e:
            failed_count += 1
            details.append(
                {
                    "email": email,
                    "status": "failed",
                    "error": str(e),
                }
            )
            logger.exception(f"Failed to send shortlisted email to {email}: {str(e)}")

    summary = {
        "success": failed_count == 0,
        "sent": sent_count,
        "failed": failed_count,
        "details": details,
    }

    logger.info(f"Shortlisted ambassador email summary: {summary}")
    return summary


def send_second_batch_ambassador_emails(test_mode=True, only_email=None):
    """
    Sends second category emails directly without Celery.

    Usage:
        send_second_batch_ambassador_emails(test_mode=True)
        send_second_batch_ambassador_emails(test_mode=False)
        send_second_batch_ambassador_emails(only_email="someone@gmail.com")
    """

    subject = "Update on Your MyFund Ambassador Application (Cohort 3)"
    from_email = getattr(
        settings,
        "DEFAULT_FROM_EMAIL",
        "MyFund <info@myfundmobile.com>",
    )

    if only_email:
        recipients = [only_email]
        logger.warning(f"Single email mode for second batch send: {only_email}")
    elif test_mode:
        recipients = TEST_AMBASSADOR_EMAILS
        logger.warning(
            "TEST MODE ENABLED — sending second batch email to test emails only"
        )
    else:
        recipients = SECOND_CATEGORY_EMAILS
        logger.warning(
            "LIVE MODE ENABLED — sending second batch email to second category candidates"
        )

    recipients = _clean_recipient_list(recipients)

    if not recipients:
        logger.warning("No valid recipients found for second batch email send.")
        return {"success": False, "sent": 0, "failed": 0, "details": []}

    sent_count = 0
    failed_count = 0
    details = []

    for email in recipients:
        try:
            message = _second_category_email_html()

            result = send_generic_email(
                subject=subject,
                message=message,
                recipient_list=[email],
                from_email=from_email,
                use_celery_threshold=999999,
            )

            sent_count += 1
            details.append(
                {
                    "email": email,
                    "status": "sent",
                    "result": result,
                }
            )
            logger.info(f"Second batch email sent to {email}")

        except Exception as e:
            failed_count += 1
            details.append(
                {
                    "email": email,
                    "status": "failed",
                    "error": str(e),
                }
            )
            logger.exception(f"Failed to send second batch email to {email}: {str(e)}")

    summary = {
        "success": failed_count == 0,
        "sent": sent_count,
        "failed": failed_count,
        "details": details,
    }

    logger.info(f"Second batch ambassador email summary: {summary}")
    return summary


import logging
from celery import shared_task

from .utils import autosubmit_missing_ambassador_reports_for_previous_month

logger = logging.getLogger(__name__)


@shared_task
def autosubmit_missing_ambassador_reports_task():
    """
    Runs after month rollover and auto-submits missing ambassador reports
    using prefilled metrics only.

    Beat fires this at 00:05 Lagos time on the 29th-31st and the 1st (the
    day_of_month range has to cover every month length), but only the 1st
    is the real rollover. The earlier runs used to back-fill the month
    before last, so anyone who became an ambassador after that month's
    rollover got a 0-point report and email for a month they weren't in
    (Taiwo Ayomide, Nov 29 2026). Skip unless it's the 1st in Lagos.
    """
    from django.utils import timezone

    if timezone.localtime(timezone.now()).day != 1:
        return {"skipped": "not the 1st (Africa/Lagos)"}
    result = autosubmit_missing_ambassador_reports_for_previous_month()
    logger.info(f"Ambassador autosubmit result: {result}")
    return result


def send_batch_b_ambassador_email(test=True):
    from authentication.utils import send_generic_email

    subject = "🎉Congratulations! You’ve Been Selected for MyFund Ambassador Program"

    message = """
    <p>Hi {first_name},</p>

    <p><strong>Congratulations!</strong></p>

    <p>We’re excited to inform you that you have been selected for <strong>Batch B of the MyFund Ambassador Program (Cohort 3)</strong>.</p>

    <p>After reviewing applications, your profile stood out, and we’re confident in your potential to grow, contribute, and make meaningful impact within the MyFund community.</p>

    <p>As part of the next step, you are required to join the official ambassadors group where all updates, onboarding details, and activities will be shared.</p>

    <p>
    <a href="https://chat.whatsapp.com/K6ydqeE0zKuGX0Sek87tkW"
        style="background:#4c28bc;color:#ffffff;text-decoration:none;padding:10px 16px;border-radius:8px;display:inline-block;font-weight:600;">
        Join Ambassadors Group
    </a>
    </p>

    <p><strong>Onboarding Video:</strong></p>

    <p>
    <a href="https://youtu.be/bTb3I6GAmFA?feature=shared" target="_blank">
        <img src="https://img.youtube.com/vi/bTb3I6GAmFA/maxresdefault.jpg"
            alt="Watch onboarding video"
            style="width:100%;max-width:500px;border-radius:12px;display:block;margin:auto;" />
    </a>
    </p>

    <p style="text-align:center;">
    <a href="https://youtu.be/bTb3I6GAmFA?feature=shared"
        style="background:#4c28bc;color:#ffffff;text-decoration:none;padding:10px 16px;border-radius:8px;display:inline-block;font-weight:600;">
        ▶ Watch Onboarding Video
    </a>
    </p>

    <p>Further details and the meeting link will be shared in the group.</p>

    <p>We look forward to having you actively participate as we begin this journey together.</p>

    <p>Welcome on board.</p>

    <p>Best regards,<br>
    Chubi<br>
    DME, MyFund</p>
    """

    test_emails = [
        "josephgideon95@gmail.com",
        "valueplusrecords@gmail.com",
        "janet.adegbenro@gmail.com",
    ]

    batch_b_emails = [
        "ijiwandepaul2020@gmail.com",
        "ozegesilverdiamond@gmail.com",
        "annaliu352@gmail.com",
        "owolabitt@yahoo.com",
    ]

    recipients = test_emails if test else batch_b_emails

    return send_generic_email(
        subject=subject,
        message=message,
        recipient_list=recipients,
        use_celery_threshold=0,
    )


from datetime import timedelta
from django.utils import timezone
from .models import BankTransferRequest, Transaction


def cleanup_abandoned_manual_quicksaves():
    cutoff = timezone.now() - timedelta(hours=24)

    old_requests = BankTransferRequest.objects.filter(
        is_approved=False,
        created_at__lt=cutoff,
    )

    cleaned_count = 0

    for req in old_requests:
        transaction = Transaction.objects.filter(
            user=req.user,
            transaction_id=req.transaction_id,
            status__iexact="pending",
            description__icontains="QuickSave",
        ).first()

        if transaction:
            transaction.status = "abandoned"
            transaction.description = "QuickSave (Abandoned)"
            transaction.save(update_fields=["status", "description"])
            cleaned_count += 1

    return cleaned_count


from celery import shared_task

from authentication.metrics.services import (
    generate_metric_snapshot,
)

from authentication.metrics.push import (
    send_metrics_push,
)


@shared_task
def daily_metrics_task():

    snapshot = generate_metric_snapshot(period_type="daily")

    send_metrics_push(snapshot)


@shared_task
def weekly_metrics_task():

    snapshot = generate_metric_snapshot(period_type="weekly")

    send_metrics_push(snapshot)


@shared_task
def monthly_metrics_task():

    snapshot = generate_metric_snapshot(period_type="monthly")

    send_metrics_push(snapshot)


@shared_task(bind=True, max_retries=3, default_retry_delay=300)
def sync_user_to_brevo(self, user_id):

    from authentication.models import CustomUser
    from authentication.services.brevo_service import sync_contact_to_brevo

    try:
        user = CustomUser.objects.get(id=user_id)

        response = sync_contact_to_brevo(user)

        if response:
            return {"status": "success", "email": user.email}

        raise Exception("Brevo sync failed")

    except Exception as exc:
        raise self.retry(exc=exc)


@shared_task
def send_due_foya_pushes_task():
    """Hourly: sends any due FOYA campaign push (at most 3, each once)."""
    from .foya import send_due_foya_pushes
    return send_due_foya_pushes()

# Register scheduled ambassador performance notifications with Celery discovery.
from .ambassador_performance_notifications import send_ambassador_performance_updates

@shared_task(queue="default")
def send_saving_streak_reminders_task():
    """Month-end streak reminders, 7/3/0 days before month end (see saving_streak_reminders.py)."""
    from .saving_streak_reminders import send_streak_reminders

    return send_streak_reminders()


@shared_task(queue="default")
def send_first_savings_reminders_task():
    """Day-2 and day-7 first-QuickSave reminders for new users who haven't saved (see first_savings.py)."""
    from .first_savings import send_first_savings_reminders

    sent = send_first_savings_reminders()
    logger.info(f"First-savings reminders sent: {sent}")
    return sent


@shared_task(queue="default")
def broadcast_push_task(title, message, data_type, exclude_user_ids=None):
    """
    One-off push to every active, non-banned, non-deleted user (e.g. the
    New Year 2027 greeting, scheduled as a one-off clocked beat entry).
    Each user is isolated in its own try so one bad row or a dropped DB
    connection can't stop the run; it is independent of the quarterly
    dividend payout and touches no wallets.
    """
    from django.db import close_old_connections
    from .models import CustomUser
    from .utils import send_push_notification

    exclude_user_ids = set(exclude_user_ids or [])
    ids = list(
        CustomUser.objects.filter(is_active=True, is_banned=False, is_deleted=False)
        .order_by("id")
        .values_list("id", flat=True)
    )
    users_done = devices = errors = 0
    for uid in ids:
        if uid in exclude_user_ids:
            continue
        try:
            user = CustomUser.objects.get(id=uid)
            r = send_push_notification(
                user=user, title=title, message=message, data={"type": data_type}
            )
            devices += (r or {}).get("sent", 0)
            users_done += 1
        except Exception as e:
            errors += 1
            logger.warning(f"broadcast_push_task: user {uid} failed: {e}")
            close_old_connections()
    result = f"broadcast_push_task {data_type}: users={users_done} devices={devices} errors={errors}"
    logger.info(result)
    return result
