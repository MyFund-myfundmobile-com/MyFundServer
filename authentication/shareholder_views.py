"""Shareholder dashboard API - read-only, company-level figures only.

Access: an active Shareholder row (the reusable role), or a founder who can
already see the Finance tab (so management can preview what shareholders
see). Nothing here returns an individual customer, wallet or transaction.
"""
from datetime import date
from decimal import Decimal

from dateutil.relativedelta import relativedelta
from django.db.models import Count, Max, Q, Sum, Value, DecimalField
from django.db.models.functions import Coalesce
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .finance_metrics import calculate_finance_metrics
from .models import CustomUser, Transaction
from .shareholder_models import Shareholder, ShareholderAccessLog, ShareholderReport

ADDITIVE = ("abrupt_withdrawal_revenue", "float_gross_revenue", "roi_payable_to_users", "float_net_profit",
            "property_sales_revenue", "rent_commission_revenue", "payroll_expense", "ambassador_stipend_expense",
            "operating_expenses", "referral_reward_expense", "merch_delivery_expense", "total_revenue", "total_expenses", "net_profit")


def is_shareholder(user):
    return bool(user and user.is_authenticated and Shareholder.objects.filter(user=user, is_active=True).exists())


def can_view(user):
    from .views import FINANCE_METRICS_ALLOWED_EMAILS

    if is_shareholder(user):
        return True
    return bool(user.is_staff) and (user.email or "").strip().lower() in FINANCE_METRICS_ALLOWED_EMAILS


def _log(request):
    if is_shareholder(request.user):
        ShareholderAccessLog.objects.create(user=request.user, path=request.path[:200])


def _quarter_start(d):
    return date(d.year, 3 * ((d.month - 1) // 3) + 1, 1)


def _pnl(period_type, anchor):
    """P&L for the period containing `anchor` (monthly / quarterly / yearly)."""
    if period_type != "quarterly":
        data = calculate_finance_metrics(period_type=period_type, target_date=anchor, save=False)
    else:
        start = _quarter_start(anchor)
        months = [calculate_finance_metrics("monthly", start + relativedelta(months=i), save=False) for i in range(3)]
        data = {k: sum((m[k] for m in months), Decimal("0.00")) for k in ADDITIVE}
        data.update(period_start=months[0]["period_start"], period_end=months[-1]["period_end"],
                    total_savings_balance=months[-1]["total_savings_balance"],
                    total_investment_balance=months[-1]["total_investment_balance"])
        rev = data["total_revenue"]
        data["profit_margin"] = (data["net_profit"] / rev * 100).quantize(Decimal("0.01")) if rev > 0 else Decimal("0.00")
    return {
        "period_start": data["period_start"], "period_end": data["period_end"],
        "revenue": {
            "service_charges": data["abrupt_withdrawal_revenue"],
            "float_income": data["float_gross_revenue"],
            "property_sales": data["property_sales_revenue"],
            "rent_commission": data["rent_commission_revenue"],
            "total": data["total_revenue"],
        },
        "expenses": {
            "dividends_payable_to_savers": data["roi_payable_to_users"],
            "payroll": data["payroll_expense"],
            "ambassador_stipends": data["ambassador_stipend_expense"],
            "operating": data["operating_expenses"],
            "referral_rewards": data["referral_reward_expense"],
            "tshirt_delivery": data["merch_delivery_expense"],
            "total": data["total_expenses"],
        },
        "net_profit": data["net_profit"],
        "profit_margin": data["profit_margin"],
    }


def _growth(now):
    users = CustomUser.objects.filter(is_deleted=False)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    series = []
    for i in range(5, -1, -1):
        start = month_start - relativedelta(months=i)
        end = start + relativedelta(months=1)
        deposits = Transaction.objects.filter(status="confirmed", transaction_type="credit",
                                              credited_to__in=["SAVINGS", "INVESTMENT"], date__gte=start, date__lt=end)
        agg = deposits.aggregate(savers=Count("user_id", distinct=True),
                                 amount=Coalesce(Sum("amount"), Value(0), output_field=DecimalField()))
        series.append({"month": start.strftime("%b %Y"), "signups": users.filter(date_joined__gte=start, date_joined__lt=end).count(),
                       "active_savers": agg["savers"], "deposits": agg["amount"]})
    totals = users.aggregate(sum_savings=Coalesce(Sum("savings"), Value(0), output_field=DecimalField()),
                             sum_investment=Coalesce(Sum("investment"), Value(0), output_field=DecimalField()),
                             with_balance=Count("id", filter=Q(savings__gt=0) | Q(investment__gt=0)))
    return {
        "total_users": users.count(),
        "users_with_balance": totals["with_balance"],
        "total_savings": totals["sum_savings"],
        "total_investment": totals["sum_investment"],
        "funds_under_management": totals["sum_savings"] + totals["sum_investment"],
        "monthly": series,
    }


def _dividends():
    """Quarterly dividend totals paid to savers (aggregate only)."""
    rows = (Transaction.objects.filter(status="confirmed", transaction_type="credit", description__startswith="Dividends:")
            .values("description").annotate(total=Sum("amount"), savers=Count("user_id", distinct=True),
                                            paid_on=Max("date")).order_by())
    by_label = {}
    for r in rows:
        label = r["description"].replace("Dividends:", "").replace("ROI", "").strip()
        cur = by_label.setdefault(label, {"period": label, "total": Decimal("0"), "savers": 0, "paid_on": r["paid_on"]})
        cur["total"] += r["total"]
        cur["savers"] += r["savers"]
        cur["paid_on"] = max(cur["paid_on"], r["paid_on"])
    out = sorted(by_label.values(), key=lambda x: x["paid_on"], reverse=True)[:8]
    for o in out:
        o["paid_on"] = o["paid_on"].date()
    return out


def _report_json(r, full=False):
    data = {"id": r.id, "title": r.title, "category": r.category, "category_label": r.get_category_display(),
            "period_label": r.period_label, "published_at": r.published_at,
            "resolution_status": r.resolution_status, "document_url": r.document_url,
            "excerpt": (r.body or "")[:160]}
    if full:
        data["body"] = r.body
    return data


@api_view(["GET"])
@permission_classes([permissions.IsAuthenticated])
def shareholder_dashboard(request):
    if not can_view(request.user):
        return Response({"detail": "Permission denied"}, status=403)
    period_type = request.query_params.get("period", "monthly")
    if period_type not in ("monthly", "quarterly", "yearly"):
        period_type = "monthly"
    now = timezone.now()
    today = now.date()
    step = {"monthly": relativedelta(months=1), "quarterly": relativedelta(months=3), "yearly": relativedelta(years=1)}[period_type]
    _log(request)
    reports = ShareholderReport.objects.filter(status=ShareholderReport.Status.PUBLISHED)
    return Response({
        "period": period_type,
        "as_of": now,
        "current": _pnl(period_type, today),
        "previous": _pnl(period_type, today - step),
        "growth": _growth(now),
        "dividends": _dividends(),
        "latest_reports": [_report_json(r) for r in reports[:3]],
        "open_resolutions": [_report_json(r) for r in reports.filter(
            category=ShareholderReport.Category.RESOLUTION).exclude(resolution_status="done")[:10]],
    })


@api_view(["GET"])
@permission_classes([permissions.IsAuthenticated])
def shareholder_reports(request):
    if not can_view(request.user):
        return Response({"detail": "Permission denied"}, status=403)
    qs = ShareholderReport.objects.filter(status=ShareholderReport.Status.PUBLISHED)
    category = request.query_params.get("category")
    if category:
        qs = qs.filter(category=category)
    _log(request)
    return Response({"results": [_report_json(r) for r in qs[:100]]})


@api_view(["GET"])
@permission_classes([permissions.IsAuthenticated])
def shareholder_report_detail(request, pk):
    if not can_view(request.user):
        return Response({"detail": "Permission denied"}, status=403)
    report = get_object_or_404(ShareholderReport, pk=pk, status=ShareholderReport.Status.PUBLISHED)
    _log(request)
    return Response(_report_json(report, full=True))
