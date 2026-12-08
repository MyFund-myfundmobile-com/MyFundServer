"""Founders-only finance report for the admin app (Wave-style).

Any period (year, quarter, month or a custom range): a Profit & Loss with a
column per month (or per year for ranges over 12 months), plus the actual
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
FULL_MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
               "September", "October", "November", "December"]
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


def period_label(start, end):
    """'2026', '2024 - 2026', 'Q1 2026', 'May 2026', else the exact dates."""
    full_years = start.month == 1 and start.day == 1 and end.month == 12 and end.day == 31
    if full_years:
        return str(start.year) if start.year == end.year else f"{start.year} - {end.year}"
    if start.day == 1 and start.year == end.year and end == _month_range(end.year, end.month)[1]:
        if start.month == end.month:
            return f"{FULL_MONTHS[start.month - 1]} {start.year}"
        if (start.month - 1) % 3 == 0 and end.month == start.month + 2:
            return f"Q{(start.month - 1) // 3 + 1} {start.year}"
    return f"{start:%-d %b %Y} - {end:%-d %b %Y}"


def _months(start, end):
    """Every calendar month touching start..end as (year, month, first, last),
    clipped to the range."""
    out, y, m = [], start.year, start.month
    while (y, m) <= (end.year, end.month):
        ms, me = _month_range(y, m)
        out.append((y, m, max(ms, start), min(me, end)))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def build_report(start, end, today=None):
    """P&L for start..end. Worked out per month, then rolled up into columns
    (months for up to 12 months, else years) and into quarters."""
    today = today or timezone.localdate()
    balances = CustomUser.objects.filter(is_deleted=False, is_active=True).aggregate(
        s=Coalesce(Sum("savings"), Decimal("0.00")), i=Coalesce(Sum("investment"), Decimal("0.00"))
    )
    savings, investment = money(balances["s"]), money(balances["i"])
    months = _months(start, end)
    index = {(y, m): i for i, (y, m, _, _) in enumerate(months)}

    # One grouped query per source keeps this fast on the remote DB:
    # {month_index: total} (or {(month_index, category): total}).
    def by_month(qs, date_field, amount_field, extra=()):
        grouped = (qs.annotate(m=TruncMonth(date_field)).values("m", *extra)
                   .annotate(t=Sum(amount_field)).values_list("m", *extra, "t"))
        out = {}
        for m, *rest in grouped:
            i = index.get((m.year, m.month))
            if i is None:
                continue
            key = (i, *rest[:-1]) if extra else i
            out[key] = out.get(key, Decimal("0")) + (rest[-1] or Decimal("0"))
        return out

    service = by_month(_service_charges(start, end), "date", "service_charge")
    payroll = by_month(_payroll(start, end), "created_at", "amount")
    stipends = by_month(_stipends(start, end), "date", "amount")
    opex = by_month(_expenses(start, end), "date_incurred", "amount", extra=("category",))

    # Per-month values; None for months that haven't started yet.
    lines = {k: [] for k in ["service", "float", "roi", "payroll", "stipends"]}
    lines.update({f"opex_{c}": [] for c in EXPENSE_CATEGORIES})
    for i, (_, _, ms, me) in enumerate(months):
        if ms > today:
            for v in lines.values():
                v.append(None)
            continue
        days = Decimal((min(me, today) - ms).days + 1)
        lines["service"].append(money(service.get(i)))
        lines["float"].append(money((savings + investment) * MYFUND_RATE / 365 * days))
        lines["roi"].append(money((savings * SAVINGS_USER_RATE + investment * INVESTMENT_USER_RATE) / 365 * days))
        lines["payroll"].append(money(payroll.get(i)))
        lines["stipends"].append(money(stipends.get(i)))
        for c in EXPENSE_CATEGORIES:
            lines[f"opex_{c}"].append(money(opex.get((i, c))))

    # Groups of month indexes: the statement's columns, and quarters.
    if len(months) <= 12:
        same_year = start.year == end.year
        col_groups = [(MONTHS[m - 1] if same_year else f"{MONTHS[m - 1]} {str(y)[2:]}", [i])
                      for i, (y, m, _, _) in enumerate(months)]
    else:
        col_groups = [(str(y), [i for i, mo in enumerate(months) if mo[0] == y])
                      for y in range(start.year, end.year + 1)]
    q_groups = {}
    for i, (y, m, _, _) in enumerate(months):
        q_groups.setdefault(f"Q{(m - 1) // 3 + 1} {y}", []).append(i)

    def fold(values, idxs):
        vals = [values[i] for i in idxs if values[i] is not None]
        return money(sum(vals, Decimal("0"))) if vals else None

    labels = {
        "service": ("Service charges", "income", False), "float": ("Float income (modelled)", "income", True),
        "roi": ("ROI owed to users (modelled)", "expense", True), "payroll": ("Payroll", "expense", False),
        "stipends": ("Ambassador stipends", "expense", False),
        **{f"opex_{c}": (label, "expense", False) for c, label in EXPENSE_CATEGORIES.items()},
    }

    def row(key):
        label, section, modelled = labels[key]
        values = [fold(lines[key], idxs) for _, idxs in col_groups]
        return {"key": key, "label": label, "section": section, "modelled": modelled,
                "values": [None if v is None else str(v) for v in values],
                "total": str(fold(lines[key], range(len(months))) or money(None))}

    income = [row("service"), row("float")]
    expenses = [row(k) for k in ["roi", "payroll", "stipends"] + [f"opex_{c}" for c in EXPENSE_CATEGORIES]]
    # Hide empty operating-expense categories so the statement stays short.
    expenses = [r for r in expenses if not r["key"].startswith("opex_") or Decimal(r["total"]) != 0]
    inc_keys = [r["key"] for r in income]
    exp_keys = [r["key"] for r in expenses]

    def summary(label, idxs):
        def tot(keys, recorded_only=False):
            vals = [fold(lines[k], idxs) for k in keys if not (recorded_only and labels[k][2])]
            vals = [v for v in vals if v is not None]
            return money(sum(vals, Decimal("0"))) if vals else None
        inc, exp = tot(inc_keys), tot(exp_keys)
        if inc is None:
            return None  # hasn't happened yet
        return {"label": label, "income": str(inc), "expenses": str(exp), "net": str(money(inc - exp)),
                "actual_net": str(money((tot(inc_keys, True) or 0) - (tot(exp_keys, True) or 0)))}

    everything = range(len(months))
    total = summary("Total", everything) or {"income": "0.00", "expenses": "0.00", "net": "0.00",
                                              "actual_net": "0.00"}
    total_income, net = Decimal(total["income"]), Decimal(total["net"])
    actual_income = sum((Decimal(r["total"]) for r in income if not r["modelled"]), Decimal("0"))
    actual_expenses = sum((Decimal(r["total"]) for r in expenses if not r["modelled"]), Decimal("0"))
    return {
        "label": period_label(start, end),
        "start": start.isoformat(),
        "end": end.isoformat(),
        "to_date": end >= today,
        "columns": [label for label, _ in col_groups],
        "column_unit": "month" if len(months) <= 12 else "year",
        "by_column": [summary(label, idxs) for label, idxs in col_groups],
        "by_quarter": [summary(label, idxs) for label, idxs in q_groups.items()],
        "income": income,
        "expenses": expenses,
        "totals": {
            "income": total["income"],
            "expenses": total["expenses"],
            "net": total["net"],
            "margin": str(money(net / total_income * 100) if total_income else Decimal("0.00")),
            "actual_income": str(money(actual_income)),
            "actual_expenses": str(money(actual_expenses)),
            "actual_net": total["actual_net"],
        },
        "balances": {"savings": str(savings), "investment": str(investment)},
        "note": MODELLED_NOTE,
    }


def build_ledger(start, end):
    """Every recorded money movement behind the P&L (the app's Ledger tab), newest first."""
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
    w.writerow([f"MyFund Profit & Loss {report['label']}"])
    w.writerow(["Line"] + report["columns"] + ["Total"])
    for title, rows in (("INCOME", report["income"]), ("EXPENSES", report["expenses"])):
        w.writerow([title])
        for r in rows:
            w.writerow([r["label"]] + [v if v is not None else "" for v in r["values"]] + [r["total"]])
    w.writerow(["Total income", *[m["income"] if m else "" for m in report["by_column"]], report["totals"]["income"]])
    w.writerow(["Total expenses", *[m["expenses"] if m else "" for m in report["by_column"]], report["totals"]["expenses"]])
    w.writerow(["Net profit", *[m["net"] if m else "" for m in report["by_column"]], report["totals"]["net"]])
    w.writerow(["Net profit (recorded only)", *[m["actual_net"] if m else "" for m in report["by_column"]],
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
                            title=f"MyFund Profit & Loss {report['label']}", author="MyFund")

    def n(v):  # whole naira keeps 14 columns readable
        return "" if v is None else (f"({abs(Decimal(v)):,.0f})" if Decimal(v) < 0 else f"{Decimal(v):,.0f}")

    t = report["totals"]
    story = [
        Paragraph(f"<font color='#4C28BC'><b>MyFund</b></font> · Profit &amp; Loss · {report['label']}", styles["Title"]),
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

    data = [["", *report["columns"], "Total"]]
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
        data.append([title] + [""] * (len(report["columns"]) + 1))
        for r in rows:
            data.append([r["label"], *[n(v) for v in r["values"]], n(r["total"])])
        style.append(("FONTNAME", (0, len(data)), (-1, len(data)), "Helvetica-Bold"))
        data.append([f"Total {total_key}", *[n(m[total_key]) if m else "" for m in report["by_column"]], n(t[total_key])])
    style += [("FONTNAME", (0, len(data)), (-1, len(data)), "Helvetica-Bold"),
              ("LINEABOVE", (0, len(data)), (-1, len(data)), 1, purple)]
    data.append(["Net profit", *[n(m["net"]) if m else "" for m in report["by_column"]], n(t["net"])])
    data.append(["Net (recorded only)", *[n(m["actual_net"]) if m else "" for m in report["by_column"]], n(t["actual_net"])])
    ncol = len(report["columns"])
    table = Table(data, colWidths=[46 * mm] + [min(30, 207 / ncol) * mm] * ncol + [22 * mm], repeatRows=1)
    table.setStyle(TableStyle(style))
    story += [table, Spacer(1, 3 * mm), Paragraph(report["note"] + " Brackets are negative.", small)]

    if ledger:
        story += [PageBreak(), Paragraph(f"Ledger · {report['label']} ({len(ledger)})", styles["Heading2"])]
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
    """GET admin/finance-report/?start=2024-01-01&end=2026-12-31 (or ?year=2026)
    [&export=pdf|pnl_csv|transactions_csv]. No params = the current year."""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if not can_view(request.user):
            return Response({"detail": "Permission denied"}, status=403)
        today = timezone.localdate()
        years = available_years(today)
        q = request.query_params
        try:
            if q.get("start") or q.get("end"):
                start, end = date.fromisoformat(q["start"]), date.fromisoformat(q["end"])
            else:
                year = int(q.get("year") or years[0])
                start, end = date(year, 1, 1), date(year, 12, 31)
        except (KeyError, ValueError):
            return Response({"detail": "Use start and end as YYYY-MM-DD, or year=YYYY"}, status=400)
        if start > end or start.year < years[-1] or end.year > years[0]:
            return Response({"detail": f"Pick a period between {years[-1]} and {years[0]}", "years": years},
                            status=400)

        export = q.get("export")
        slug = period_label(start, end).replace(" - ", "_to_").replace(" ", "_")
        if export == "transactions_csv":
            return _download(ledger_csv(build_ledger(start, end)), f"MyFund_Ledger_{slug}.csv", "text/csv")
        report = build_report(start, end, today)
        if export == "pnl_csv":
            return _download(pnl_csv(report), f"MyFund_Profit_and_Loss_{slug}.csv", "text/csv")
        if export == "pdf":
            return _download(report_pdf(report, build_ledger(start, end)), f"MyFund_Finance_Report_{slug}.pdf",
                             "application/pdf")
        if export:
            return Response({"detail": "export must be pdf, pnl_csv or transactions_csv"}, status=400)

        ledger = build_ledger(start, end)
        report["years"] = years
        report["today"] = today.isoformat()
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
