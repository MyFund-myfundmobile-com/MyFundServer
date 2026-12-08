"""Founders-only Payouts tab (admin app Finance -> Payouts).

Salaries reuse the payroll draft endpoints in admin_views.py as they are.
This module adds the two things the tab needs on top:

- bulk stipend payment: approve-and-pay many ambassador reports in one tap,
  each through the same AmbassadorMonthlyReportAdmin.credit_stipend_and_notify
  routine the single-report flow uses (wallet credit, Transaction, email and
  push). Approved values are taken as they stand, exactly as if each report
  were opened and "Approve and pay" tapped without edits.
- payout history: what was paid per month, salaries and stipends.
"""
from collections import OrderedDict
from datetime import datetime
from decimal import Decimal

from django.db import transaction as db_transaction
from django.db.models import Count, Sum
from django.utils import timezone
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .finance_metrics import money
from .finance_report import can_view
from .models import AmbassadorMonthlyReport, PayrollEntry

MAX_BULK = 100


def _month_name(ym):
    try:
        return datetime.strptime(ym, "%Y-%m").strftime("%B %Y")
    except (TypeError, ValueError):
        return ym


class AdminStipendBulkPayView(APIView):
    """POST admin/payouts/stipends/pay {"report_ids": [..]}"""
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not can_view(request.user):
            return Response({"detail": "Permission denied"}, status=403)
        ids = request.data.get("report_ids")
        if not isinstance(ids, list) or not ids or len(ids) > MAX_BULK:
            return Response({"error": f"Select between 1 and {MAX_BULK} reports."}, status=400)
        try:
            ids = list(dict.fromkeys(int(i) for i in ids))
        except (TypeError, ValueError):
            return Response({"error": "Report ids must be numbers."}, status=400)

        from django.contrib import admin as django_admin
        from .admin import AmbassadorMonthlyReportAdmin

        workflow = AmbassadorMonthlyReportAdmin(AmbassadorMonthlyReport, django_admin.site)
        outbox, results = [], []
        for report_id in ids:
            # One report per transaction: a failure on one never undoes or
            # blocks the others, and the row lock stops a double tap (or a
            # second founder) from paying the same report twice.
            try:
                with db_transaction.atomic():
                    report = (AmbassadorMonthlyReport.objects.select_for_update()
                              .select_related("user").filter(pk=report_id).first())
                    if report is None:
                        results.append({"id": report_id, "status": "not_found"})
                        continue
                    if report.stipend_paid or report.status != "pending":
                        results.append({"id": report_id, "name": report.user.full_name or report.user.email,
                                        "status": "already_processed"})
                        continue
                    report.status = "approved"
                    report.approved_by = request.user
                    report.approved_at = timezone.now()
                    report.recalculate_points()
                    report.save()
                    credited, message = workflow.credit_stipend_and_notify(report, outbox=outbox)
                    results.append({"id": report_id, "name": report.user.full_name or report.user.email,
                                    "status": "paid" if credited else "not_paid", "amount": str(report.stipend_amount),
                                    "message": message})
            except Exception as exc:  # report it, keep going with the rest
                results.append({"id": report_id, "status": "error", "message": str(exc)[:200]})

        # Emails and pushes only after every credit has committed.
        for send in outbox:
            try:
                send()
            except Exception:
                pass
        paid = [r for r in results if r["status"] == "paid"]
        return Response({
            "paid": len(paid),
            "total": str(money(sum((Decimal(r["amount"]) for r in paid), Decimal("0")))),
            "results": results,
        })


class AdminPayoutHistoryView(APIView):
    """GET admin/payouts/history: paid totals per month, newest first."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not can_view(request.user):
            return Response({"detail": "Permission denied"}, status=403)
        salaries = (PayrollEntry.objects.filter(status="credited").exclude(run__is_test=True)
                    .values("run__month_label").annotate(total=Sum("amount"), people=Count("id")))
        stipends = (AmbassadorMonthlyReport.objects.filter(stipend_paid=True, stipend_amount__gt=0)
                    .values("month").annotate(total=Sum("stipend_amount"), people=Count("id")))
        months = OrderedDict()

        def key_for_label(label):
            try:
                return datetime.strptime(label, "%B %Y").strftime("%Y-%m")
            except (TypeError, ValueError):
                return None

        for s in salaries:
            k = key_for_label(s["run__month_label"])
            if k:
                months.setdefault(k, {})["salaries"] = {"total": str(money(s["total"])), "people": s["people"]}
        for s in stipends:
            months.setdefault(s["month"], {})["stipends"] = {"total": str(money(s["total"])), "people": s["people"]}
        history = [{"month": k, "label": _month_name(k), **v} for k, v in sorted(months.items(), reverse=True)]
        return Response({"data": history[:12]})
