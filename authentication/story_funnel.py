"""Story funnel for the admin Requests screen (Top Saver and Active Saver chips).

Each monthly cohort of invites moves invited -> started -> submitted (or is
closed by the team). This gives CX, per cohort month:

- the funnel: how many were invited, how many ever started, how many
  submitted ("harvested"), with percentages and last cohort's figures to
  compare against;
- the stage tabs: how many sit in each status right now;
- a per-person progress figure (share of required answers filled in), so
  the people closest to finishing can be nudged first.

Answers autosave as people type, so progress needs no extra tracking.
"""
import datetime

from django.db.models import Count, Q

from .models import ActiveSaverInterview, TopSaverRecognition

STORY_KINDS = {"top_saver": TopSaverRecognition, "active_saver": ActiveSaverInterview}
STAGES = ("invited", "started", "submitted", "closed")
# Top 3 first-time winners also give these before they can submit.
DELIVERY_STEPS = ("shirt_size", "delivery_address", "delivery_phone", "delivery_cost_acknowledged")


def _questions(kind):
    if kind == "top_saver":
        from .top_saver_views import QUESTIONS
    else:
        from .active_saver_views import QUESTIONS
    return QUESTIONS


def progress(obj, kind):
    """{"percent", "done", "total"} for one invite."""
    answers = obj.answers or {}
    required = [q["key"] for q in _questions(kind) if q.get("required")]
    done = sum(1 for key in required if answers.get(key) not in (None, "", []))
    total = len(required)
    if kind == "top_saver" and obj.first_time_winner:
        total += len(DELIVERY_STEPS)
        done += sum(1 for field in DELIVERY_STEPS if getattr(obj, field))
    if obj.status == "submitted" or obj.submitted_at:
        done = total
    percent = round(100 * done / total) if total else 0
    return {"percent": percent, "done": done, "total": total}


def month_key(year, month):
    return f"{year}-{month:02d}"


def month_label(year, month):
    return datetime.date(year, month, 1).strftime("%b %Y")


def parse_month(value):
    try:
        year, month = (int(part) for part in str(value).split("-"))
        datetime.date(year, month, 1)
        return year, month
    except (TypeError, ValueError):
        return None


def cohort_months(kind, limit=12):
    """Cohort months that have invites, newest first."""
    rows = (STORY_KINDS[kind].objects.values_list("year", "month").distinct().order_by("-year", "-month"))[:limit]
    return list(rows)


def _pct(part, whole):
    return round(100 * part / whole) if whole else 0


def _cohort(kind, year, month):
    started = Q(started_at__isnull=False) | Q(status__in=["started", "submitted"])
    submitted = Q(submitted_at__isnull=False) | Q(status="submitted")
    agg = STORY_KINDS[kind].objects.filter(year=year, month=month).aggregate(
        invited=Count("id"), started=Count("id", filter=started), submitted=Count("id", filter=submitted),
        **{f"now_{stage}": Count("id", filter=Q(status=stage)) for stage in STAGES})
    return {
        "month": month_key(year, month), "label": month_label(year, month),
        "invited": agg["invited"], "started": agg["started"], "submitted": agg["submitted"],
        "started_pct": _pct(agg["started"], agg["invited"]),
        "submitted_pct": _pct(agg["submitted"], agg["invited"]),
        "stages": {stage: agg[f"now_{stage}"] for stage in STAGES},
    }


def funnel(kind, selected=None):
    """The selected cohort (default: newest) with the one before it."""
    months = cohort_months(kind)
    if not months:
        return {"months": [], "current": None, "previous": None}
    if selected not in months:
        selected = months[0]
    index = months.index(selected)
    previous = months[index + 1] if index + 1 < len(months) else None
    return {
        "months": [{"key": month_key(y, m), "label": month_label(y, m)} for y, m in months],
        "current": _cohort(kind, *selected),
        "previous": _cohort(kind, *previous) if previous else None,
    }
