from decimal import Decimal
from datetime import date, timedelta

from django.db.models import Sum, Q, Count, F
from django.db.models.functions import Coalesce
from django.utils import timezone

from .models import (
    CustomUser,
    Transaction,
    FinanceMetricSnapshot,
    PayrollEntry,
    OperatingExpense,
    DailyROIAccrual,
)

# Pooled yield MyFund earns on savers' money (18%/yr), applied to the
# real daily balances recorded in DailyROIAccrual.
MYFUND_DAILY_RATE = Decimal("0.18") / Decimal("365")


def money(value):
    return (value or Decimal("0.00")).quantize(Decimal("0.01"))


def get_period_range(period_type="monthly", target_date=None):
    target_date = target_date or timezone.now().date()

    if period_type == "daily":
        return target_date, target_date

    if period_type == "yearly":
        return date(target_date.year, 1, 1), date(target_date.year, 12, 31)

    start = target_date.replace(day=1)

    if start.month == 12:
        next_month = date(start.year + 1, 1, 1)
    else:
        next_month = date(start.year, start.month + 1, 1)

    end = next_month - timedelta(days=1)
    return start, end


def sum_service_charge(queryset):
    return money(
        queryset.aggregate(total=Coalesce(Sum("service_charge"), Decimal("0.00")))[
            "total"
        ]
    )


def calculate_finance_metrics(period_type="monthly", target_date=None, save=True):
    period_start, period_end = get_period_range(period_type, target_date)

    # Transaction.date is a DateTimeField: compare on its date part, or
    # date__lte=<last day> silently drops everything on the last day.
    in_period = dict(date__date__gte=period_start, date__date__lte=period_end)

    confirmed_charged_transactions = Transaction.objects.filter(
        status="confirmed",
        service_charge__gt=0,
        **in_period,
    )

    # 1. Abrupt / immediate withdrawal charges
    abrupt_withdrawal_revenue = sum_service_charge(
        confirmed_charged_transactions.filter(
            Q(description__icontains="Bank") | Q(description__icontains="Withdrawal")
        ).exclude(description__icontains="Cancelled")
    )

    # 2. Target savings cancellation charges
    target_savings_cancellation_revenue = sum_service_charge(
        confirmed_charged_transactions.filter(
            Q(description__icontains="Cancelled"),
            target_savings__isnull=False,
        )
    )

    # 3. Scheduled withdrawal cancellation charges
    scheduled_withdrawal_cancellation_revenue = sum_service_charge(
        confirmed_charged_transactions.filter(
            Q(description__icontains="Cancelled Withdrawal")
            | Q(description__icontains="Scheduled Withdrawal Cancelled")
        )
    )

    # 4. Any other confirmed service charges
    known_charge_ids = confirmed_charged_transactions.filter(
        Q(description__icontains="Bank")
        | Q(description__icontains="Withdrawal")
        | Q(description__icontains="Cancelled")
        | Q(target_savings__isnull=False)
    ).values_list("id", flat=True)

    other_service_charge_revenue = sum_service_charge(
        confirmed_charged_transactions.exclude(id__in=known_charge_ids)
    )

    total_service_charge_revenue = money(
        abrupt_withdrawal_revenue
        + target_savings_cancellation_revenue
        + scheduled_withdrawal_cancellation_revenue
        + other_service_charge_revenue
    )

    balances = CustomUser.objects.filter(
        is_deleted=False,
        is_active=True,
    ).aggregate(
        total_savings=Coalesce(Sum("savings"), Decimal("0.00")),
        total_investment=Coalesce(Sum("investment"), Decimal("0.00")),
    )

    total_savings = money(balances["total_savings"])
    total_investment = money(balances["total_investment"])

    # Only days that have actually happened count - a year or month in
    # progress isn't charged/credited for its future days.
    today = timezone.localdate()
    elapsed_end = min(period_end, today)
    elapsed_days = max((elapsed_end - period_start).days + 1, 0)

    # Float income and savers' ROI from the real daily balances recorded
    # by the nightly accrual (DailyROIAccrual), not today's balance
    # stretched across the whole period. Days with no accrual row yet
    # (e.g. today, or a missed run) are filled with the period's average
    # recorded day; with no rows at all, fall back to today's balances.
    acc = DailyROIAccrual.objects.filter(date__gte=period_start, date__lte=elapsed_end).aggregate(
        days=Count("date", distinct=True),
        balance=Coalesce(Sum(F("savings_balance") + F("investment_balance") + F("target_savings_balance")), Decimal("0.00")),
        roi=Coalesce(Sum("total_roi"), Decimal("0.00")),
    )
    if acc["days"]:
        scale = Decimal(elapsed_days) / Decimal(acc["days"])
        float_gross_revenue = money(acc["balance"] * MYFUND_DAILY_RATE * scale)
        roi_payable_to_users = money(acc["roi"] * scale)
    else:
        savings_user_daily_rate = Decimal("0.13") / Decimal("365")
        investment_user_daily_rate = Decimal("0.20") / Decimal("365")
        float_gross_revenue = money((total_savings + total_investment) * MYFUND_DAILY_RATE * elapsed_days)
        roi_payable_to_users = money(
            (total_savings * savings_user_daily_rate * elapsed_days)
            + (total_investment * investment_user_daily_rate * elapsed_days)
        )

    float_net_profit = money(float_gross_revenue - roi_payable_to_users)

    property_sales_revenue = Decimal("0.00")
    rent_commission_revenue = Decimal("0.00")

    total_revenue = money(
        total_service_charge_revenue
        + float_gross_revenue
        + property_sales_revenue
        + rent_commission_revenue
    )

    # Real payroll actually disbursed in the period - PayrollEntry.created_at
    # is a DateTimeField, so filter via __date to compare against the
    # (naive) period_start/period_end dates without a tz mismatch.
    payroll_expense = money(
        PayrollEntry.objects.filter(
            status="credited",
            created_at__date__gte=period_start,
            created_at__date__lte=period_end,
        ).aggregate(total=Coalesce(Sum("amount"), Decimal("0.00")))["total"]
    )

    # Ambassador stipends actually paid out in the period - always a
    # confirmed credit Transaction whose description ends in "Stipend"
    # (CustomUserAdmin.credit_stipend_and_notify in admin.py; the one-off
    # december_ambassador_stipends.py script uses the same pattern).
    ambassador_stipend_expense = money(
        Transaction.objects.filter(
            status="confirmed",
            transaction_type="credit",
            description__icontains="Stipend",
            **in_period,
        ).aggregate(total=Coalesce(Sum("amount"), Decimal("0.00")))["total"]
    )

    # Referral rewards MyFund paid into referrers' wallets.
    referral_reward_expense = money(
        Transaction.objects.filter(
            status="confirmed",
            transaction_type="credit",
            description__startswith="Referral Reward",
            **in_period,
        ).aggregate(total=Coalesce(Sum("amount"), Decimal("0.00")))["total"]
    )

    # T-shirt deliveries: what MyFund paid the courier, less the delivery
    # fee the buyer paid (never below zero per order).
    from .merch_models import MerchOrder
    merch_delivery_expense = Decimal("0.00")
    for cost, fee in MerchOrder.objects.filter(
        courier_cost__isnull=False,
        booked_at__date__gte=period_start,
        booked_at__date__lte=period_end,
    ).exclude(status="cancelled").values_list("courier_cost", "delivery_fee"):
        merch_delivery_expense += max((cost or 0) - (fee or 0), Decimal("0.00"))
    merch_delivery_expense = money(merch_delivery_expense)

    # Software/hosting/marketing/etc. logged month-to-month via the
    # OperatingExpense ledger (admin app) rather than a hardcoded average.
    operating_expenses = money(
        OperatingExpense.objects.filter(
            date_incurred__gte=period_start,
            date_incurred__lte=period_end,
        ).aggregate(total=Coalesce(Sum("amount"), Decimal("0.00")))["total"]
    )

    total_expenses = money(
        roi_payable_to_users
        + payroll_expense
        + ambassador_stipend_expense
        + operating_expenses
        + referral_reward_expense
        + merch_delivery_expense
    )

    net_profit = money(total_revenue - total_expenses)

    profit_margin = Decimal("0.00")
    if total_revenue > 0:
        profit_margin = money((net_profit / total_revenue) * Decimal("100"))

    notes = (
        f"Service charge breakdown: "
        f"Abrupt withdrawals ₦{abrupt_withdrawal_revenue:,.2f}; "
        f"Target savings cancellations ₦{target_savings_cancellation_revenue:,.2f}; "
        f"Scheduled withdrawal cancellations ₦{scheduled_withdrawal_cancellation_revenue:,.2f}; "
        f"Other service charges ₦{other_service_charge_revenue:,.2f}. "
        f"Expenses: payroll ₦{payroll_expense:,.2f}; "
        f"ambassador stipends ₦{ambassador_stipend_expense:,.2f}; "
        f"operating expenses ₦{operating_expenses:,.2f}; "
        f"referral rewards ₦{referral_reward_expense:,.2f}; "
        f"T-shirt delivery ₦{merch_delivery_expense:,.2f}; "
        f"ROI payable to users ₦{roi_payable_to_users:,.2f}."
    )

    data = {
        "period_type": period_type,
        "period_start": period_start,
        "period_end": period_end,
        # Keeping this field name for now so no migration is needed.
        # It now means TOTAL confirmed service-charge revenue.
        "abrupt_withdrawal_revenue": total_service_charge_revenue,
        "float_gross_revenue": float_gross_revenue,
        "roi_payable_to_users": roi_payable_to_users,
        "float_net_profit": float_net_profit,
        "property_sales_revenue": property_sales_revenue,
        "rent_commission_revenue": rent_commission_revenue,
        "payroll_expense": payroll_expense,
        "ambassador_stipend_expense": ambassador_stipend_expense,
        "operating_expenses": operating_expenses,
        "referral_reward_expense": referral_reward_expense,
        "merch_delivery_expense": merch_delivery_expense,
        "total_revenue": total_revenue,
        "total_expenses": total_expenses,
        "net_profit": net_profit,
        "profit_margin": profit_margin,
        "total_savings_balance": total_savings,
        "total_investment_balance": total_investment,
        "notes": notes,
    }

    if save:
        # The snapshot table has no columns for the newer breakdown lines
        # (they're already inside total_expenses and the notes).
        fields = {f.name for f in FinanceMetricSnapshot._meta.get_fields()}
        snapshot, created = FinanceMetricSnapshot.objects.update_or_create(
            period_type=period_type,
            period_start=period_start,
            period_end=period_end,
            defaults={k: v for k, v in data.items() if k in fields},
        )
        return snapshot

    return data
