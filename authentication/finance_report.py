"""Founders-only yearly finance report for the admin app (Wave-style).

One year at a time: a Profit & Loss with a column per month, plus the actual
ledger behind it (service charges in; payroll, stipends and logged operating
expenses out). Exports the same data as JSON (app), CSV (P&L or transactions)
and PDF.

Actual vs modelled: service charges, payroll, stipends and operating expenses
are real records. Float income and ROI owed to users are MODELLED from today's
pooled balances (finance_metrics.py), so they are labelled as such everywhere,
and months that haven't happened yet are left out instead of projected.
"""
import csv
import io
from datetime import date, timedelta
from decimal import Decimal

from django.db.models import Min, Q, Sum
from django.db.models.functions import Coalesce, TruncMonth
from django.http import HttpResponse
from django.utils import timezone
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .finance_metrics import money
from .models import CustomUser, OperatingExpense, PayrollEntry, Transaction

ALLOWED_EMAILS = {
    "tolulopeahmed@gmail.com",
    "janet.adegbenro@gmail.com",
    "company@myfundmobile.com",
}
FIRST_YEAR = 2023  # MyFund launched in 2023; older years have no data.
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
LEDGER_PREVIEW = 300  # rows sent to the app; CSV/PDF carry every row

MYFUND_RATE = Decimal("0.18")  # assumed yield on pooled balances (finance_metrics.py)
SAVINGS_USER_RATE = Decimal("0.13")
INVESTMENT_USER_RATE = Decimal("0.20")
EXPENSE_CATEGORIES = dict(OperatingExpense.CATEGORY_CHOICES)
MODELLED_NOTE = (
    "Float income and ROI owed to users are modelled on current pooled balances "
    "(18%/yr earned, 13% savings and 20% investment owed). Everything else is "
    "recorded. Not an audited statement."
)


def can_view(user):
    return bool(user and user.is_staff and (user.email or "").strip().lower() in ALLOWED_EMAILS)


def available_years(today=None):
    today = today or timezone.localdate()
    first = Transaction.objects.aggregate(first=Min("date"))["first"]
    start = max(FIRST_YEAR, first.year) if first else today.year
    return list(range(today.year, start - 1, -1))  # newest first


def _month_range(year, month):
    start = date(year, month, 1)
    end = (date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)) - timedelta(days=1)
    return start, end


def _sum(qs, field):
    return money(qs.aggregate(t=Coalesce(Sum(field), Decimal("0.00")))["t"])


def _service_charges(start, end):
    return Transaction.objects.filter(
        status="confirmed", service_charge__gt=0, date__date__gte=start, date__date__lte=end
    )


def _stipends(start, end):
    return Transaction.objects.filter(
        status="confirmed", transaction_type="credit", description__icontains="Stipend",
        date__date__gte=start, date__date__lte=end,
    )


def _payroll(start, end):
    return PayrollEntry.objects.filter(
        status="credited", created_at__date__gte=start, created_at__date__lte=end
    ).exclude(run__is_test=True)


def _expenses(start, end):
    return OperatingExpense.objects.filter(date_incurred__gte=start, date_incurred__lte=end)


def build_report(year, today=None):
    """P&L rows (12 monthly values + total) and totals for one calendar year."""
    today = today or timezone.localdate()
    balances = CustomUser.objects.filter(is_deleted=False, is_active=True).aggregate(
        s=Coalesce(Sum("savings"), Decimal("0.00")), i=Coalesce(Sum("investment"), Decimal("0.00"))
    )
    savings, investment = money(balances["s"]), money(balances["i"])

    # One grouped query per source (not per month) keeps this fast on the
    # remote DB: {month_number: total}.
    y_start, y_end = date(year, 1, 1), date(year, 12, 31)

    def by_month(qs, date_field, amount_field, extra=()):
        grouped = (qs.annotate(m=TruncMonth(date_field)).values("m", *extra)
                   .annotate(t=Sum(amount_field)).values_list("m", *extra, "t"))
        out = {}
        for m, *rest in grouped:
            key = (m.month, *rest[:-1]) if extra else m.month
            out[key] = out.get(key, Decimal("0")) + (rest[-1] or Decimal("0"))
        return out

    service = by_month(_service_charges(y_start, y_end), "date", "service_charge")
    payroll = by_month(_payroll(y_start, y_end), "created_at", "amount")
    stipends = by_month(_stipends(y_start, y_end), "date", "amount")
    opex = by_month(_expenses(y_start, y_end), "date_incurred", "amount", extra=("category",))

    lines = {k: [] for k in ["service", "float", "roi", "payroll", "stipends"]}
    lines.update({f"opex_{c}": [] for c in EXPENSE_CATEGORIES})
    months_included = []
    for m in range(1, 13):
        start, end = _month_range(year, m)
        if start > today:  # future month: nothing to report yet
            for v in lines.values():
                v.append(None)
            continue
        months_included.append(MONTHS[m - 1])
        days = Decimal((min(end, today) - start).days + 1)
        lines["service"].append(money(service.get(m)))
        lines["float"].append(money((savings + investment) * MYFUND_RATE / 365 * days))
        lines["roi"].append(money((savings * SAVINGS_USER_RATE + investment * INVESTMENT_USER_RATE) / 365 * days))
        lines["payroll"].append(money(payroll.get(m)))
        lines["stipends"].append(money(stipends.get(m)))
        for c in EXPENSE_CATEGORIES:
            lines[f"opex_{c}"].append(money(opex.get((m, c))))

    def row(key, label, section, modelled=False):
        values = lines[key]
        return {
            "key": key, "label": label, "section": section, "modelled": modelled,
            "values": [None if v is None else str(v) for v in values],
            "total": str(money(sum((v for v in values if v is not None), Decimal("0")))),
        }

    income = [
        row("service", "Service charges", "income"),
        row("float", "Float income (modelled)", "income", modelled=True),
    ]
    expenses = [
        row("roi", "ROI owed to users (modelled)", "expense", modelled=True),
        row("payroll", "Payroll", "expense"),
        row("stipends", "Ambassador stipends", "expense"),
    ] + [row(f"opex_{c}", label, "expense") for c, label in EXPENSE_CATEGORIES.items()]
    # Hide empty operating-expense categories so the statement stays short.
    expenses = [r for r in expenses if not r["key"].startswith("opex_") or Decimal(r["total"]) != 0]

    def column_sum(rows, i):
        vals = [r["values"][i] for r in rows]
        return None if vals and vals[0] is None else money(sum((Decimal(v) for v in vals if v), Decimal("0")))

    monthly = []
    for i in range(12):
        inc, exp = column_sum(income, i), column_sum(expenses, i)
        actual_inc = column_sum([r for r in income if not r["modelled"]], i)
        actual_exp = column_sum([r for r in expenses if not r["modelled"]], i)
        monthly.append(None if inc is None else {
            "month": MONTHS[i], "income": str(inc), "expenses": str(exp), "net": str(money(inc - exp)),
            "actual_net": str(money(actual_inc - actual_exp)),
        })

    total_income = money(sum((Decimal(r["total"]) for r in income), Decimal("0")))
    total_expenses = money(sum((Decimal(r["total"]) for r in expenses), Decimal("0")))
    actual_income = money(sum((Decimal(r["total"]) for r in income if not r["modelled"]), Decimal("0")))
    actual_expenses = money(sum((Decimal(r["total"]) for r in expenses if not r["modelled"]), Decimal("0")))
    net = money(total_income - total_expenses)
    return {
        "year": year,
        "months": MONTHS,
        "months_included": months_included,
        "income": income,
        "expenses": expenses,
        "monthly": monthly,
        "totals": {
            "income": str(total_income),
            "expenses": str(total_expenses),
            "net": str(net),
            "margin": str(money(net / total_income * 100) if total_income else Decimal("0.00")),
            "actual_income": str(actual_income),
            "actual_expenses": str(actual_expenses),
            "actual_net": str(money(actual_income - actual_expenses)),
        },
        "balances": {"savings": str(savings), "investment": str(investment)},
        "note": MODELLED_NOTE,
    }


def build_ledger(year):
    """Every recorded money movement behind the P&L (the app's Ledger tab), newest first."""
    start, end = date(year, 1, 1), date(year, 12, 31)
    rows = []
    for t in _service_charges(start, end).select_related("user"):
        rows.append({"id": f"sc-{t.id}", "date": t.date.date(), "type": "income", "category": "Service charge",
                     "description": t.description or "Service charge", "amount": money(t.service_charge),
                     "_tx": t})
    for p in _payroll(start, end):
        rows.append({"id": f"pay-{p.id}", "date": timezone.localtime(p.created_at).date(), "type": "expense",
                     "category": "Payroll", "description": p.description or f"Salary: {p.name or p.email}",
                     "amount": money(p.amount)})
    for s in _stipends(start, end).select_related("user"):
        who = f"{s.user.first_name} {s.user.last_name}".strip() if s.user else ""
        rows.append({"id": f"st-{s.id}", "date": s.date.date(), "type": "expense", "category": "Ambassador stipend",
                     "description": f"{s.description}{' - ' + who if who else ''}", "amount": money(s.amount),
                     "_tx": s})
    for e in _expenses(start, end):
        rows.append({"id": f"ox-{e.id}", "expense_id": e.id, "date": e.date_incurred, "type": "expense",
                     "category": EXPENSE_CATEGORIES.get(e.category, e.category), "description": e.description,
                     "amount": money(e.amount)})
    rows.sort(key=lambda r: (r["date"], r["id"]), reverse=True)
    return rows


# ---------- exports ----------

def _naira(value):
    if value is None:
        return ""
    v = Decimal(value)
    return f"-NGN {abs(v):,.2f}" if v < 0 else f"NGN {v:,.2f}"  # PDF fonts lack the naira glyph


def pnl_csv(report):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([f"MyFund Profit & Loss {report['year']}"])
    w.writerow(["Line"] + report["months"] + ["Total"])
    for title, rows in (("INCOME", report["income"]), ("EXPENSES", report["expenses"])):
        w.writerow([title])
        for r in rows:
            w.writerow([r["label"]] + [v if v is not None else "" for v in r["values"]] + [r["total"]])
    w.writerow(["Total income", *[m["income"] if m else "" for m in report["monthly"]], report["totals"]["income"]])
    w.writerow(["Total expenses", *[m["expenses"] if m else "" for m in report["monthly"]], report["totals"]["expenses"]])
    w.writerow(["Net profit", *[m["net"] if m else "" for m in report["monthly"]], report["totals"]["net"]])
    w.writerow(["Net profit (recorded only)", *[m["actual_net"] if m else "" for m in report["monthly"]],
                report["totals"]["actual_net"]])
    w.writerow([])
    w.writerow([report["note"]])
    return out.getvalue()


def ledger_csv(rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Date", "Type", "Category", "Description", "Amount (NGN)"])
    for r in rows:
        amount = r["amount"] if r["type"] == "income" else -r["amount"]
        w.writerow([r["date"].isoformat(), r["type"].title(), r["category"], r["description"], f"{amount:.2f}"])
    return out.getvalue()


def report_pdf(report, ledger):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    purple, light = colors.HexColor("#4C28BC"), colors.HexColor("#F1ECFF")
    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=7.5, leading=9.5, textColor=colors.HexColor("#555555"))
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=12 * mm,
                            title=f"MyFund Profit & Loss {report['year']}", author="MyFund")

    def n(v):  # whole naira keeps 14 columns readable
        return "" if v is None else (f"({abs(Decimal(v)):,.0f})" if Decimal(v) < 0 else f"{Decimal(v):,.0f}")

    t = report["totals"]
    story = [
        Paragraph(f"<font color='#4C28BC'><b>MyFund</b></font> · Profit &amp; Loss · {report['year']}", styles["Title"]),
        Paragraph(f"Vcorp Systems Limited · generated {timezone.localdate():%d %b %Y} · amounts in naira", small),
        Spacer(1, 4 * mm),
    ]
    summary = Table([
        ["Income", "Expenses", "Net profit", "Margin", "Net (recorded only)"],
        [_naira(t["income"]), _naira(t["expenses"]), _naira(t["net"]), f"{t['margin']}%", _naira(t["actual_net"])],
    ], hAlign="LEFT")
    summary.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, 0), 8), ("TEXTCOLOR", (0, 0), (-1, 0), colors.grey),
        ("FONTSIZE", (0, 1), (-1, 1), 12), ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("RIGHTPADDING", (0, 0), (-1, -1), 18),
    ]))
    story += [summary, Spacer(1, 5 * mm)]

    data = [["", *report["months"], "Total"]]
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 7), ("ALIGN", (1, 0), (-1, -1), "RIGHT"),
        ("BACKGROUND", (0, 0), (-1, 0), purple), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTNAME", (-1, 1), (-1, -1), "Helvetica-Bold"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDDDDD")),
    ]
    for title, rows, total_key in (("INCOME", report["income"], "income"),
                                   ("EXPENSES", report["expenses"], "expenses")):
        style += [("BACKGROUND", (0, len(data)), (-1, len(data)), light),
                  ("FONTNAME", (0, len(data)), (0, len(data)), "Helvetica-Bold")]
        data.append([title] + [""] * 13)
        for r in rows:
            data.append([r["label"], *[n(v) for v in r["values"]], n(r["total"])])
        style.append(("FONTNAME", (0, len(data)), (-1, len(data)), "Helvetica-Bold"))
        data.append([f"Total {total_key}", *[n(m[total_key]) if m else "" for m in report["monthly"]], n(t[total_key])])
    style += [("FONTNAME", (0, len(data)), (-1, len(data)), "Helvetica-Bold"),
              ("LINEABOVE", (0, len(data)), (-1, len(data)), 1, purple)]
    data.append(["Net profit", *[n(m["net"]) if m else "" for m in report["monthly"]], n(t["net"])])
    data.append(["Net (recorded only)", *[n(m["actual_net"]) if m else "" for m in report["monthly"]], n(t["actual_net"])])
    table = Table(data, colWidths=[46 * mm] + [16 * mm] * 12 + [20 * mm], repeatRows=1)
    table.setStyle(TableStyle(style))
    story += [table, Spacer(1, 3 * mm), Paragraph(report["note"] + " Brackets are negative.", small)]

    if ledger:
        story += [PageBreak(), Paragraph(f"Ledger · {report['year']} ({len(ledger)})", styles["Heading2"])]
        rows = [["Date", "Type", "Category", "Description", "Amount"]]
        for r in ledger:
            amount = r["amount"] if r["type"] == "income" else -r["amount"]
            rows.append([r["date"].strftime("%d %b %Y"), r["type"].title(), r["category"],
                         Paragraph(r["description"][:140], small), n(amount)])
        lt = Table(rows, colWidths=[24 * mm, 18 * mm, 40 * mm, 160 * mm, 28 * mm], repeatRows=1)
        lt.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, 0), purple), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (-1, 0), (-1, -1), "RIGHT"),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDDDDD")),
        ]))
        story.append(lt)
    doc.build(story)
    return buf.getvalue()


class AdminFinanceReportView(APIView):
    """GET admin/finance-report/?year=2026[&export=pdf|pnl_csv|transactions_csv]"""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not can_view(request.user):
            return Response({"detail": "Permission denied"}, status=403)
        years = available_years()
        try:
            year = int(request.query_params.get("year") or years[0])
        except ValueError:
            return Response({"detail": "year must be a number"}, status=400)
        if year not in years:
            return Response({"detail": f"No data for {year}", "years": years}, status=400)

        export = request.query_params.get("export")
        if export == "transactions_csv":
            return _download(ledger_csv(build_ledger(year)), f"MyFund_Ledger_{year}.csv", "text/csv")
        report = build_report(year)
        if export == "pnl_csv":
            return _download(pnl_csv(report), f"MyFund_Profit_and_Loss_{year}.csv", "text/csv")
        if export == "pdf":
            return _download(report_pdf(report, build_ledger(year)), f"MyFund_Finance_Report_{year}.pdf",
                             "application/pdf")
        if export:
            return Response({"detail": "export must be pdf, pnl_csv or transactions_csv"}, status=400)

        ledger = build_ledger(year)
        report["years"] = years
        report["ledger_count"] = len(ledger)
        report["ledger"] = [_ledger_json(r) for r in ledger[:LEDGER_PREVIEW]]
        return Response(report)


def _ledger_json(row):
    """App row. Service charges and stipends are real user transactions, so
    they carry the same payload the TXNS tab's detail modal reads."""
    from .serializers import AdminTransactionListSerializer

    out = {k: v for k, v in row.items() if k != "_tx"}
    out.update(date=row["date"].isoformat(), amount=str(row["amount"]))
    if row.get("_tx") is not None:
        out["transaction"] = AdminTransactionListSerializer(row["_tx"]).data
    return out


def _download(content, filename, content_type):
    if isinstance(content, str):
        content = "﻿" + content  # BOM so Excel reads ₦ and accents correctly
    resp = HttpResponse(content, content_type=content_type)
    resp["Content-Disposition"] = f'attachment; filename="{filename}"'
    return resp
