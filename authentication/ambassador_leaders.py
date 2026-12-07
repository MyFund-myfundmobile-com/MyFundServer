"""Cohort ambassador leaders (Lead, Co-Lead, Secretary, ...) and their
Leader Hub in the app.

  GET  /api/ambassador/leader/          - the signed-in leader's role brief,
       the leadership team, and their cohort's live numbers (sign-ups,
       confirmed referrals, first deposits, meeting attendance, points)
       per ambassador. 403 for anyone who isn't a leader.
  POST /api/ambassador/leader/message/  {channel: email|push, user_ids,
       subject?, message} - message ambassadors in their own cohort.

Leaders are NOT staff and get no access to /api/admin/*. They see only
their own cohort. Every exec role sees members' email and phone (WhatsApp,
call) and can email them; only the Lead can push (PERMISSIONS). Never balances or savings. Appointments live in LEADERS below (one entry per cohort,
changed once a cohort); get-user-profile returns `ambassador_leader` so
the app shows the Leader Hub entry without a release.
"""
from datetime import datetime, timedelta
from decimal import Decimal

from django.db.models import Count, Max
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .models import AmbassadorCohort, CustomUser
from .serializers import _resolve_profile_picture_url

ROLE_ORDER = ["lead", "co_lead", "secretary", "social_director", "me_lead", "growth_lead"]

# What each role can do beyond viewing the hub.
PERMISSIONS = {
    "lead": {"contacts": True, "email": True, "push": True},
    "co_lead": {"contacts": True, "email": True, "push": False},
    "secretary": {"contacts": True, "email": True, "push": False},
    "social_director": {"contacts": True, "email": True, "push": False},
    # M&E Lead follows up on quiet members: WhatsApp, call and email.
    "me_lead": {"contacts": True, "email": True, "push": False},
    "growth_lead": {"contacts": True, "email": True, "push": False},
}
NO_PERMISSIONS = {"contacts": False, "email": False, "push": False}
DAILY_MESSAGE_LIMIT = 15  # sends (not recipients) per leader per day
MAX_SUBJECT = 150
MAX_MESSAGE = 2000


def permissions_for(role):
    return PERMISSIONS.get(role, NO_PERMISSIONS)

ROLES = {
    "lead": {
        "label": "Team Lead",
        "summary": (
            "You make the cohort's goals clear, learn the personal goal of every ambassador "
            "(more sign-ups, saving a set amount, or growing a quality network) and help each "
            "person reach it. You remind everyone what the cohort is aiming at."
        ),
        "doing_well": (
            "Every ambassador has a clear goal written down, gets your support for it, "
            "and the cohort is hitting its targets."
        ),
        "track": [
            "Check the cohort totals at the top of this page each week: sign-ups, confirmed referrals and first deposits.",
            "Use the ambassador table to see who is moving and who needs a call this week.",
            "Open your own Performance Report to lead by example on points and attendance.",
        ],
    },
    "co_lead": {
        "label": "Co-Lead",
        "summary": (
            "You are the Lead's right hand. You help plan, share out tasks and check that what "
            "we agreed to do actually gets done. When the Lead isn't available, you step in so "
            "nothing stops."
        ),
        "doing_well": "No task is forgotten, and the team keeps moving even when the Lead is away.",
        "track": [
            "After each meeting, compare the ambassador table with what people promised to do.",
            "Follow up on anyone with no sign-ups or attendance this month.",
            "Keep an eye on the cohort totals so you can run the meeting if the Lead is away.",
        ],
    },
    "secretary": {
        "label": "Secretary",
        "summary": (
            "You are the team's memory. In every meeting you write down who came, what we decided "
            "and who is doing what by when. You share Saturday's meeting summary, leaderboard and "
            "attendance in the group within a day, then remind people about the tasks they promised."
        ),
        "doing_well": (
            "Anyone can scroll through the records and quickly find what was decided "
            "and who is responsible."
        ),
        "track": [
            "Use Last meeting on this page for who submitted attendance; it updates as forms come in.",
            "Copy the ambassador table (points and sign-ups) for the weekly leaderboard post.",
            "Post the summary within a day of each Saturday meeting.",
        ],
    },
    "social_director": {
        "label": "Social Director",
        "summary": (
            "You make being an ambassador fun. You plan games, hangouts, shout-outs and challenges "
            "that help us get to know each other and feel like one family. You pay special attention "
            "to quiet members and make sure everyone feels welcome to join in."
        ),
        "doing_well": (
            "The group chat is lively, more people show up to activities, and nobody feels left out."
        ),
        "track": [
            "Check Quiet members on this page: people who missed recent meetings with no sign-ups this month.",
            "Reach out to them personally before the next activity.",
            "Use the top of the ambassador table for weekly shout-outs.",
        ],
    },
    "me_lead": {
        "label": "Monitoring & Evaluation",
        "summary": (
            "You are the team's scorekeeper and follow-up. You keep track of who is active, how many "
            "sign-ups each person brings, and whether we're reaching our goals. You ask ambassadors "
            "what's working and what isn't, and share a simple progress report with ideas to do better."
        ),
        "doing_well": "We always know where we stand, and your suggestions help us improve.",
        "track": [
            "The ambassador table is your scoreboard: sign-ups, confirmed, first deposits, attendance and points.",
            "Compare this month with last month in the cohort totals for your progress report.",
            "Flag inactive members (no sign-ups or attendance this month) to the Lead and Co-Lead.",
        ],
    },
    "growth_lead": {
        "label": "Growth & Conversion",
        "summary": (
            "You help the whole team bring more people onto MyFund and get them saving. You share tips "
            "that work, help ambassadors who are struggling, and find new places and events to share "
            "MyFund success stories. You also track reach, sign-ups and how many actually started saving."
        ),
        "doing_well": (
            "Sign-ups and active savers go up every month, and every ambassador knows at least "
            "one way to bring people in."
        ),
        "track": [
            "Watch Conversion on this page: how many sign-ups made a first deposit.",
            "Ask the top ambassadors in the table what is working and share it with the group.",
            "Help anyone with sign-ups but no first deposits get their people saving.",
        ],
    },
}

# cohort_number -> {user id: role}. Account IDs, not emails, so no
# personal details live in the code.
LEADERS = {
    4: {
        389: "lead",              # Sunday Ukanah
        3605: "co_lead",          # Anuoluwapo Afolabi
        3972: "secretary",        # Angela Ibhawoh
        3844: "social_director",  # Adewale Aladesuru
        2072: "me_lead",          # Eniola Ajadi
        655: "growth_lead",       # Praise
    },
}

# Staff who see a cohort's Leader Hub with the Lead's view (contacts,
# email, push) without being on its leadership team: the founders' test
# account (Christine), Chubi (Engagement) and Lioness (ambassador meetings
# host). Their messages are signed as the programme, not as a cohort role.
TEST_LEADERS = {
    1443: (4, "lead"),
    732: (4, "lead"),
    3191: (4, "lead"),
}


# Get a copy of every message a leader sends from the hub: Tolulope (CEO address),
# Chubi and Lioness.
COPY_TO_IDS = (2410, 732, 3191)


def is_staff_viewer(user):
    return getattr(user, "pk", None) in TEST_LEADERS


def leader_role(user):
    """(cohort_number, role) for a leader, else None."""
    pk = getattr(user, "pk", None)
    if pk is None:
        return None
    if pk in TEST_LEADERS:
        return TEST_LEADERS[pk]
    cohort = getattr(user, "ambassador_cohort", None)
    if not (user.is_ambassador and cohort):
        return None
    role = LEADERS.get(cohort.cohort_number, {}).get(pk)
    return (cohort.cohort_number, role) if role else None


def profile_payload(user):
    """For get-user-profile: what the app needs to show the Leader Hub."""
    found = leader_role(user)
    if not found:
        return None
    number, role = found
    return {"cohort": number, "role": role, "role_label": ROLES[role]["label"]}


def _name(user):
    # Fix ALL-CAPS/lowercase names, keep mixed case like "OmotayoAjadi".
    words = f"{user.first_name} {user.last_name}".split()
    return " ".join(w if w[1:] != w[1:].lower() and w != w.upper() else w.capitalize() for w in words) or "Ambassador"


def _month_bounds(key):
    start = timezone.make_aware(datetime.strptime(key, "%Y-%m"))
    end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    return start, end


def _month_counts(ids, key, config):
    from .models import (
        AmbassadorAttendanceSubmission, confirmed_referral_counts, first_deposit_referral_counts,
    )
    start, end = _month_bounds(key)
    signups = dict(CustomUser.objects.filter(referral_id__in=ids, date_joined__gte=start, date_joined__lt=end)
                   .values("referral_id").annotate(n=Count("id")).values_list("referral_id", "n"))
    attendance = dict(AmbassadorAttendanceSubmission.objects.filter(user_id__in=ids, month=key)
                      .values("user_id").annotate(n=Count("id")).values_list("user_id", "n"))
    return {
        "signups": signups,
        "confirmed": confirmed_referral_counts(ids, key),
        "first_deposits": first_deposit_referral_counts(ids, key, config.first_deposit_min_amount),
        "attendance": attendance,
    }


# Leader Hub row colours. Action score = sign-ups + 2 x (confirmed +
# first deposits) this month: savers count double. "Recent meeting" = one
# of the last two meetings anyone in the cohort submitted attendance for.
STATUS_LABELS = {"active": "Doing well", "nudge": "Needs a nudge", "dormant": "Dormant"}


def activity_status(row, recent_meeting):
    score = row["signups"] + 2 * (row["confirmed"] + row["first_deposits"])
    if score >= 4 or (score >= 2 and recent_meeting):
        return "active"
    if score == 0 and not recent_meeting:
        return "dormant"
    return "nudge"


HALL_OF_FAME_MIN_SIGNUPS_FOR_CONVERSION = 5
HALL_OF_FAME_MAX_WINNERS = 3  # joint winners shown when tied


def _award(key, title, icon, description, scored, unit, note=None):
    """scored: [(row, sort_key, value)]. The best sort_key wins; anyone tied
    on it shares the award. Nobody wins on a value of 0."""
    scored = [s for s in scored if s[2]]
    winners = []
    if scored:
        best = max(s[1] for s in scored)
        winners = [{"id": r["id"], "name": r["name"], "photo": r["photo"],
                    "value": unit(v)} for r, k, v in sorted(scored, key=lambda s: s[0]["name"]) if k == best]
    return {"key": key, "title": title, "icon": icon, "description": description,
            "winners": winners[:HALL_OF_FAME_MAX_WINNERS], "note": note}


def hall_of_fame(members, rows, per_month, scores, month_keys):
    """End-of-cohort awards, cohort-to-date so leaders can watch the race.
    Staff/test accounts in the cohort can't win."""
    from .models import AmbassadorAttendanceSubmission

    staff = {m.id for m in members if is_staff_viewer(m) or m.is_staff or m.is_superuser}
    eligible = [r for r in rows if r["id"] not in staff]

    def cohort_total(field, uid):
        return sum(per_month[k][field].get(uid, 0) for k in month_keys)

    def plural(word):
        return lambda v: f"{v} {word}{'' if v == 1 else 's'}"

    # Punctuality: meetings attended, then how soon after the meeting the
    # form came in (the app doesn't record join times).
    lag_hours = {}
    for uid, day, created in (AmbassadorAttendanceSubmission.objects
                              .filter(user_id__in=[r["id"] for r in eligible], month__in=month_keys,
                                      attendance_date__isnull=False)
                              .values_list("user_id", "attendance_date", "created_at")):
        meeting = timezone.make_aware(datetime.combine(day, datetime.min.time()))
        lag_hours.setdefault(uid, []).append(max((created - meeting).total_seconds() / 3600, 0))
    avg_lag = {uid: sum(v) / len(v) for uid, v in lag_hours.items()}

    first_key, last_key = month_keys[0], month_keys[-1]

    def jump(r):
        s = scores.get(r["id"], {})
        return s.get(last_key, Decimal("0")) - s.get(first_key, Decimal("0"))

    def conversion(r):
        signups = cohort_total("signups", r["id"])
        if signups < HALL_OF_FAME_MIN_SIGNUPS_FOR_CONVERSION:
            return 0
        return round(cohort_total("first_deposits", r["id"]) * 100 / signups)

    def consistent_months(r):
        return sum(1 for k in month_keys
                   if per_month[k]["signups"].get(r["id"], 0) and per_month[k]["attendance"].get(r["id"], 0))

    points = lambda v: f"{v:,.0f} pts"  # noqa: E731
    awards = [
        _award("overall", "Overall Best Performance", "trophy",
               "Most cohort points (sign-ups, referrals, deposits, attendance and more).",
               [(r, Decimal(r["points_total"]), Decimal(r["points_total"])) for r in eligible], points),
        _award("punctual", "Most Punctual", "time",
               "Most meetings attended. Ties go to whoever submits their attendance form soonest after the meeting.",
               [(r, (cohort_total("attendance", r["id"]), -avg_lag.get(r["id"], 1e9)),
                 cohort_total("attendance", r["id"])) for r in eligible], plural("meeting")),
        _award("improved", "Most Improved", "trending-up",
               f"Biggest rise in monthly points from {datetime.strptime(first_key, '%Y-%m'):%B} to this month.",
               [(r, jump(r), max(jump(r), 0)) for r in eligible] if len(month_keys) > 1 else [],
               lambda v: f"+{v:,.0f} pts",
               None if len(month_keys) > 1 else "Opens in the cohort's second month."),
        _award("recruiter", "Top Recruiter", "people",
               "Most sign-ups through their referral link.",
               [(r, cohort_total("signups", r["id"]), cohort_total("signups", r["id"])) for r in eligible],
               plural("sign-up")),
        _award("confirmed", "Referral Champion", "checkmark-circle",
               "Most confirmed referrals, the cohort's key focus.",
               [(r, cohort_total("confirmed", r["id"]), cohort_total("confirmed", r["id"])) for r in eligible],
               plural("confirmed referral")),
        _award("converter", "Best Converter", "swap-horizontal",
               f"Highest share of sign-ups who made a first deposit "
               f"(at least {HALL_OF_FAME_MIN_SIGNUPS_FOR_CONVERSION} sign-ups).",
               [(r, (conversion(r), cohort_total("first_deposits", r["id"])), conversion(r)) for r in eligible],
               lambda v: f"{v}% converted"),
        _award("consistent", "Most Consistent", "calendar",
               "Most months with at least one sign-up and one meeting attended.",
               [(r, (consistent_months(r), Decimal(r["points_total"])), consistent_months(r)) for r in eligible],
               plural("month")),
        _award("saver", "Leading by Example", "wallet",
               "Longest savings streak: months in a row saving more than they withdrew.",
               [(r, r["streak_months"], r["streak_months"]) for r in eligible], plural("month")),
    ]
    return awards


def _total(counts, field):
    return sum(counts[field].values())


def build_hub(user, number, role):
    from .models import AmbassadorAttendanceSubmission, AmbassadorPointConfig
    from .performance_periods import performance_months
    from .views import _cohort_points_batch

    cohort = AmbassadorCohort.objects.filter(cohort_number=number).first()
    if not cohort:
        return None
    members = list(CustomUser.objects.filter(ambassador_cohort=cohort, is_ambassador=True, is_deleted=False)
                   .order_by("first_name", "last_name"))
    ids = [m.id for m in members]
    config = AmbassadorPointConfig.get_active()
    today = timezone.localdate()
    this_key = today.strftime("%Y-%m")
    last_key = (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    start_key = cohort.start_date.strftime("%Y-%m") if cohort.start_date else this_key
    cohort_keys = [k for k in performance_months("all_time", cohort.start_date or today) if k >= start_key]
    scores = _cohort_points_batch(members, sorted(set(cohort_keys + [this_key])), config)

    # Every cohort month, oldest first: the month chips and trend charts,
    # and the Hall of Fame's cohort-to-date totals.
    month_keys = sorted(set(k for k in cohort_keys if k <= this_key) | {this_key})
    per_month = {k: _month_counts(ids, k, config) for k in month_keys}
    now = per_month[this_key]
    before = per_month.get(last_key) if last_key >= start_key else None

    # Last two meetings anyone in the cohort submitted attendance for.
    # Ordered by submission time: older rows use "2026-W42" keys, which
    # sort after date keys as text.
    weeks = list(AmbassadorAttendanceSubmission.objects.filter(user_id__in=ids)
                 .values("week_key").annotate(last=Max("created_at")).order_by("-last")
                 .values_list("week_key", flat=True)[:2])
    attended = {}
    for week in weeks:
        attended[week] = set(AmbassadorAttendanceSubmission.objects.filter(user_id__in=ids, week_key=week)
                             .values_list("user_id", flat=True))
    last_week = weeks[0] if weeks else None

    from .active_saver_views import live_savers_this_month, saving_summaries
    savings = saving_summaries(ids)
    saved_now = set(live_savers_this_month(ids, timezone.now()))
    can = permissions_for(role)
    rows = []
    for m in members:
        contact = {"email": m.email, "phone": m.phone_number or "",
                   "joined": m.date_joined.date()} if can["contacts"] else {}
        rows.append({
            **contact,
            "photo": _resolve_profile_picture_url(m.profile_picture),
            "id": m.id,
            "name": _name(m),
            "is_you": m.id == user.id,
            "signups": now["signups"].get(m.id, 0),
            "confirmed": now["confirmed"].get(m.id, 0),
            "first_deposits": now["first_deposits"].get(m.id, 0),
            "attendance": now["attendance"].get(m.id, 0),
            "points_month": str(scores[m.id].get(this_key, Decimal("0.00"))),
            "points_total": str(sum((scores[m.id][k] for k in cohort_keys), Decimal("0.00"))),
            "attended_last_meeting": bool(last_week and m.id in attended[last_week]),
            # Savings streak, as on their Home chip: months in a row they
            # saved more than they withdrew. Never amounts.
            "streak_months": savings[m.id]["streak_months"],
            "months_without_saving": savings[m.id]["months_without_saving"],
            "saved_this_month": m.id in saved_now,
            "batch": m.ambassador_batch or "A",
            "birthday": (next_birthday(m.date_of_birth, today).strftime("%-d %b")
                         if next_birthday(m.date_of_birth, today) else None),
        })
    rows.sort(key=lambda r: Decimal(r["points_total"]), reverse=True)
    for i, r in enumerate(rows, 1):
        r["rank"] = i
        r["status"] = activity_status(r, any(r["id"] in attended[w] for w in weeks))

    quiet_rows = [r for r in rows if r["signups"] == 0 and not any(r["id"] in attended[w] for w in weeks)]
    inactive_rows = [r for r in rows if r["signups"] == 0 and r["attendance"] == 0]
    quiet = [r["name"] for r in quiet_rows]
    inactive = [r["name"] for r in inactive_rows]

    def totals(counts):
        if counts is None:
            return None
        return {f: _total(counts, f) for f in ("signups", "confirmed", "first_deposits", "attendance")}

    this_totals = totals(now)
    signups = this_totals["signups"]
    team = []
    for uid, r in sorted(LEADERS.get(number, {}).items(), key=lambda kv: ROLE_ORDER.index(kv[1])):
        leader = next((m for m in members if m.id == uid), None)
        team.append({"role": r, "role_label": ROLES[r]["label"],
                     "name": _name(leader) if leader else "", "is_you": bool(leader and leader.id == user.id)})

    return {
        "role": role,
        "role_label": ROLES[role]["label"],
        "brief": ROLES[role],
        "can": can,
        "daily_message_limit": DAILY_MESSAGE_LIMIT,
        "cohort": {
            "number": cohort.cohort_number,
            "start_date": cohort.start_date,
            "end_date": cohort.end_date,
            "members": len(members),
        },
        "month_label": today.strftime("%B %Y"),
        "this_month": this_totals,
        "last_month": totals(before),
        # Oldest first; the last entry is the current (unfinished) month.
        "monthly": [
            {"key": k, "label": datetime.strptime(k, "%Y-%m").strftime("%B %Y"),
             "short": datetime.strptime(k, "%Y-%m").strftime("%b"),
             "in_progress": k == this_key, **totals(per_month[k])}
            for k in month_keys
        ],
        "hall_of_fame": hall_of_fame(members, rows, per_month, scores, month_keys),
        "conversion": {
            "signups": signups,
            "first_deposits": this_totals["first_deposits"],
            "rate": round(this_totals["first_deposits"] * 100 / signups) if signups else 0,
        },
        "last_meeting": {
            "week_key": last_week,
            "attended": len(attended[last_week]) if last_week else 0,
            "names": sorted(r["name"] for r in rows if r["attended_last_meeting"]),
        },
        "quiet_members": quiet,
        "inactive_members": inactive,
        "quiet_ids": [r["id"] for r in quiet_rows],
        "status_counts": {k: sum(1 for r in rows if r["status"] == k) for k in STATUS_LABELS},
        "status_rule": ("Action score this month = sign-ups + 2 x (confirmed + first deposits). "
                        "Doing well: 4+, or 2+ and at a recent meeting. Dormant: 0 and missed the "
                        "last two meetings. Everyone else needs a nudge."),
        "inactive_ids": [r["id"] for r in inactive_rows],
        "team": team,
        "ambassadors": rows,
        "batch_counts": {b: sum(1 for r in rows if r["batch"] == b) for b in ("A", "B")},
        "upcoming_birthdays": upcoming_birthdays(members, today),
        "birthdays_known": sum(1 for m in members if next_birthday(m.date_of_birth, today)
                               and not (is_staff_viewer(m) or m.is_staff or m.is_superuser)),
        "birthday_members": sum(1 for m in members if not (is_staff_viewer(m) or m.is_staff or m.is_superuser)),
    }


UNSET_BIRTHDAY = (1900, 1, 1)
BIRTHDAY_WINDOW_DAYS = 366  # the app shows the next 3, with "see more" for the rest


def next_birthday(dob, today):
    """This year's or next year's birthday for a date of birth, or None when
    unset (the 1 Jan 1900 default). 29 Feb falls on 28 Feb in other years."""
    if not dob or (dob.year, dob.month, dob.day) == UNSET_BIRTHDAY:
        return None
    for year in (today.year, today.year + 1):
        try:
            day = dob.replace(year=year)
        except ValueError:
            day = dob.replace(year=year, day=28)
        if day >= today:
            return day
    return None


def upcoming_birthdays(members, today, window=BIRTHDAY_WINDOW_DAYS):
    """Members whose birthday is today or in the next `window` days, soonest
    first. Day and month only, never the year or age. Staff/admin accounts
    sitting in the cohort (e.g. the Christine test account) are left out."""
    out = []
    for m in members:
        if is_staff_viewer(m) or m.is_staff or m.is_superuser:
            continue
        day = next_birthday(m.date_of_birth, today)
        if day is None:
            continue
        days = (day - today).days
        if days <= window:
            out.append({"id": m.id, "name": _name(m), "photo": _resolve_profile_picture_url(m.profile_picture),
                        "date": day.strftime("%-d %b"),
                        "weekday": day.strftime("%A"), "days_until": days, "is_today": days == 0})
    out.sort(key=lambda b: (b["days_until"], b["name"]))
    return out


@api_view(["GET"])
@permission_classes([permissions.IsAuthenticated])
def leader_hub(request):
    found = leader_role(request.user)
    if not found:
        return Response({"detail": "The Leader Hub is for cohort leaders."}, status=status.HTTP_403_FORBIDDEN)
    data = build_hub(request.user, *found)
    if data is None:
        return Response({"detail": "Your cohort isn't set up yet."}, status=status.HTTP_404_NOT_FOUND)
    return Response(data)


def _cohort_members(number):
    return CustomUser.objects.filter(ambassador_cohort__cohort_number=number, is_ambassador=True,
                                     is_deleted=False, is_active=True)


@api_view(["POST"])
@permission_classes([permissions.IsAuthenticated])
def leader_message(request):
    """Email or push ambassadors in the leader's own cohort. Recipients are
    re-checked here (ids outside the cohort are refused, not dropped); the
    leader gets an email copy as their record of what was sent."""
    import html
    import logging

    from django.core.cache import cache

    from .ambassador_application_views import _run_in_background
    from .utils import send_generic_email, send_push_notification

    logger = logging.getLogger(__name__)
    found = leader_role(request.user)
    if not found:
        return Response({"detail": "Only cohort leaders can send messages."}, status=status.HTTP_403_FORBIDDEN)
    number, role = found
    can = permissions_for(role)
    data = request.data
    channel = data.get("channel")
    if channel not in ("email", "push") or not can.get(channel):
        return Response({"detail": f"Your role can't send {channel or 'that'} messages."},
                        status=status.HTTP_403_FORBIDDEN)

    message = (data.get("message") or "").strip()
    subject = (data.get("subject") or "").strip()
    if not message:
        return Response({"detail": "Write a message first."}, status=status.HTTP_400_BAD_REQUEST)
    if len(message) > MAX_MESSAGE or len(subject) > MAX_SUBJECT:
        return Response({"detail": "That message is too long."}, status=status.HTTP_400_BAD_REQUEST)
    if channel == "email" and not subject:
        return Response({"detail": "Add a subject for the email."}, status=status.HTTP_400_BAD_REQUEST)
    if channel == "push" and len(message) > 240:
        return Response({"detail": "Keep push messages under 240 characters."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        ids = {int(i) for i in (data.get("user_ids") or [])}
    except (TypeError, ValueError):
        return Response({"detail": "Invalid recipients."}, status=status.HTTP_400_BAD_REQUEST)
    ids.discard(request.user.id)
    if not ids:
        return Response({"detail": "Choose at least one ambassador."}, status=status.HTTP_400_BAD_REQUEST)
    recipients = list(_cohort_members(number).filter(id__in=ids))
    if len(recipients) != len(ids):
        return Response({"detail": "You can only message ambassadors in your own cohort."},
                        status=status.HTTP_403_FORBIDDEN)

    key = f"leader-msg:{request.user.id}:{timezone.localdate().isoformat()}"
    sent_today = cache.get(key, 0)
    if sent_today >= DAILY_MESSAGE_LIMIT:
        return Response({"detail": f"You've sent {DAILY_MESSAGE_LIMIT} messages today. Try again tomorrow."},
                        status=status.HTTP_429_TOO_MANY_REQUESTS)
    cache.set(key, sent_today + 1, 60 * 60 * 26)

    copy_to = [request.user.email] + [
        e for e in CustomUser.objects.filter(id__in=COPY_TO_IDS, is_active=True).values_list("email", flat=True)
        if e.lower() != request.user.email.lower()]
    leader = _name(request.user)
    label = ROLES[role]["label"]
    team_line = ("MyFund Ambassador Programme" if is_staff_viewer(request.user)
                 else f"Cohort {number} {label}, MyFund Ambassadors")
    logger.info("Leader message: %s (%s) -> %d via %s", request.user.email, role, len(recipients), channel)

    if channel == "email":
        body = ("Hi {first_name},<br><br>"
                + html.escape(message).replace("\n", "<br>")
                + f"<br><br>{html.escape(leader)}<br>{html.escape(team_line)}")
        emails = [u.email for u in recipients]
        copy = (f"{html.escape(leader)} ({html.escape(team_line)}) emailed {len(recipients)} ambassador(s): "
                + html.escape(", ".join(_name(u) for u in recipients))
                + f"<br><br><b>Subject:</b> {html.escape(subject)}<br><br>"
                + html.escape(message).replace("\n", "<br>"))

        def send():
            try:
                send_generic_email(subject=subject, message=body, recipient_list=emails,
                                   from_email="MyFund Ambassadors <info@myfundmobile.com>",
                                   force_queue=len(emails) > 5)
                send_generic_email(subject=f"Sent: {subject}", message=copy, recipient_list=copy_to,
                                   from_email="MyFund Ambassadors <info@myfundmobile.com>")
            except Exception:
                logger.exception("Leader email failed")
    else:
        title = f"{leader}, {team_line.replace(', MyFund Ambassadors', '')}"

        def send():
            for u in recipients:
                try:
                    send_push_notification(user=u, title=title, message=message, notif_type="SYSTEM",
                                           data={"type": "AMBASSADOR_LEADER_MESSAGE",
                                                 "deep_link": {"screen": "TopReferrals"}})
                except Exception:
                    logger.exception("Leader push failed for %s", u.email)
            try:
                send_generic_email(
                    subject=f"Sent: push to {len(recipients)} ambassador(s)",
                    message=(f"{html.escape(leader)} ({html.escape(team_line)}) sent a push to: "
                             f"{html.escape(', '.join(_name(u) for u in recipients))}"
                             f"<br><br>{html.escape(message)}"),
                    recipient_list=copy_to, from_email="MyFund Ambassadors <info@myfundmobile.com>")
            except Exception:
                logger.exception("Leader push copy email failed")

    _run_in_background(send)
    return Response({"sent": len(recipients), "channel": channel,
                     "remaining_today": DAILY_MESSAGE_LIMIT - sent_today - 1})
