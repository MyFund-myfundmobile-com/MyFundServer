"""
MyFund Wrapped - each member's year on MyFund, shown as swipeable story
cards in the app (Home > "Your 2026 Wrapped") and shareable as images.

Everything is read-only. One pass (_bulk_features) builds the per-member
numbers for everyone with any activity this year; the member's own Wrapped
and the community facts both come from it, so "you share this personality
with 18% of MyFunders" and the member's card always agree.

Community facts are percentages only, never member counts or platform
naira totals (the base is still small - see the 2026 review). Facts that
rest on too few people are dropped (MIN_BASE).

Share images are drawn by the web app (MyFundWebApp app/wrapped/card),
which calls the public share endpoint below with a signed token. The token
says whether the member chose to show naira amounts; by default shared
cards show percentages and counts, never balances.
"""
import logging
from collections import Counter, defaultdict
from datetime import date, datetime, time
from decimal import Decimal
from zoneinfo import ZoneInfo

from django.core import signing
from django.core.cache import cache
from django.db.models import Count, Q, Sum
from django.utils import timezone
from rest_framework import status as http_status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from .models import (
    CustomUser,
    DailyROIAccrual,
    GroupBuyInterest,
    TargetSavings,
    TargetSavingsCompletion,
    TopSaverHistory,
    Transaction,
)

logger = logging.getLogger(__name__)

WAT = ZoneInfo("Africa/Lagos")
YEAR = 2026
# The Home card shows from 1 Dec 2026 until 31 Dec 2026, 11:59pm Lagos time
# (staff can open it any time).
OPENS = date(2026, 12, 1)
CLOSES = date(2026, 12, 31)
CACHE_SECONDS = 60 * 60 * 3
COMMUNITY_CACHE_SECONDS = 60 * 60 * 12
SIGN_SALT = "myfund-wrapped"
# The year-end get-together, invited from the end of Wrapped. Lives here (not
# in the app) so details can change without an app update; the card stops
# showing after the day.
EVENT = {
    "title": "MyFund Year-End Get-Together",
    "date": "2026-12-19",
    "time": "10:00",
    "date_label": "Saturday, 19 December 2026",
    "time_label": "10am",
    "venue": "Multipurpose Hall, Anchor University",
    "area": "Ayobo, Lagos",
    "map_query": "Anchor University Multipurpose Hall, Ayobo, Lagos",
    "register_url": "https://luma.com/h21c2gey",
    # Group photos behind the invite, one after another each time it shows.
    # Add more by dropping them in MyFundWebApp public/og/gettogether/ and
    # listing them here - no app update needed.
    "photos": [
        "https://www.myfundmobile.com/og/gettogether/1.jpg",
    ],
}
# A community percentage is only shown when it rests on at least this many members.
MIN_BASE = 40
JOLLOF_PLATE = 1500  # naira, for the "that's X plates of jollof" line

# Fresh money in: what members paid in from outside, not moves between
# their own wallets (e.g. "QuickInvest" alone is a savings > investment move).
FRESH_DESCRIPTIONS = ("QuickSave", "AutoSave", "QuickInvest (Transfer)", "AutoInvest")
FRESH_SOURCES = ("BANK_TRANSFER", "DVA", "CARD")
INVEST_MOVE_DESCRIPTIONS = ("QuickInvest", "Savings > Investment")

MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
# The app's names for the 9 Steps to Financial Freedom (useWealthStage.js);
# the rules are savings_statement.WEALTH_STAGES.
STEP_SHORT = ["Debt", "No Debt", "Surplus", "Savings", "Millions", "Assets", "Passive", "Free", "Legacy"]
STEP_NAMES = ["Debt", "No Debt", "Surplus", "Savings", "Millions", "Assets", "Passive Income", "Financially Free", "Legacy Wealth"]
DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

GOALS = {
    "RENT_ACCOMMODATION": ("Rent & accommodation", "home"),
    "EDUCATION": ("Education", "school"),
    "PHONE": ("A new phone", "phone-portrait"),
    "CAR": ("A car", "car-sport"),
    "BUSINESS": ("Business", "briefcase"),
    "JAPA": ("Japa", "airplane"),
    "EMERGENCY": ("Emergency fund", "medkit"),
    "TRAVEL": ("Travel", "earth"),
    "FEES_DEBT": ("Fees & debt", "receipt"),
    "INVESTMENT": ("Investment", "trending-up"),
    "GADGETS": ("Gadgets", "laptop"),
    "BIRTHDAY": ("Birthday", "gift"),
    "ANNIVERSARY": ("Anniversary", "heart"),
    "WEDDING": ("Wedding", "diamond"),
    "FESTIVE": ("Festive season", "sparkles"),
    "OTHERS": ("Something special", "star"),
}

# key: (title, Ionicons icon, one-line description, gradient colours)
PERSONAS = {
    "champion": ("The Wealth Champion", "trophy", "You showed up on the Top Savers list again and again. Consistency is your superpower.", ["#F7931E", "#FF4F8B"]),
    "multiplier": ("The Wealth Multiplier", "trending-up", "You don't just save, you put money to work. Your naira had a job this year.", ["#00B894", "#2B1667"]),
    "landlord": ("The Landlord-in-Training", "business", "Your eyes are on property. Rent, co-ownership, real assets: you're building towards it.", ["#6A2BC2", "#F7931E"]),
    "connector": ("The Connector", "people", "You brought your people along. Wealth is better built together.", ["#FF4F8B", "#6A2BC2"]),
    "goal_getter": ("The Goal Getter", "flag", "You name it, you plan it, you save for it. Targets don't scare you.", ["#4C28BC", "#00C2FF"]),
    "stacker": ("The Steady Stacker", "layers", "Month after month, brick by brick. You kept showing up for your future.", ["#2B1667", "#7B3FE4"]),
    "night_owl": ("The Night Owl Saver", "moon", "While Lagos slept, you saved. Most of your money moves happened after 9pm.", ["#0B0B3B", "#6A2BC2"]),
    "early_bird": ("The Early Bird Saver", "sunny", "You pay yourself first, before the day even starts. Most of your saves came before 9am.", ["#F7931E", "#FFC94D"]),
    "comeback": ("The Comeback Kid", "rocket", "You finished the year far stronger than you started it. Momentum looks good on you.", ["#FF6B35", "#6A2BC2"]),
    "grower": ("The Quiet Grower", "leaf", "Your money kept growing all year, even when you didn't top up. Patience pays.", ["#00B894", "#2B1667"]),
    "weekend": ("The Weekend Warrior", "musical-notes", "Saturdays and Sundays are for owambe... and for your savings. Most of your saves landed on weekends.", ["#FF4F8B", "#F7931E"]),
    "big_mover": ("The Big Mover", "flash", "When you move, you move big. One bold deposit set the tone for your whole year.", ["#2B1667", "#FF4F8B"]),
    "rising": ("The Rising Saver", "sparkles", "You started building this year. Every big portfolio started with a first save.", ["#7B3FE4", "#00B894"]),
    "fresh": ("The Fresh Starter", "leaf", "Your MyFund story is just getting started, and 2027 is a clean page.", ["#00B894", "#4C28BC"]),
}


def _year_bounds():
    start = datetime.combine(date(YEAR, 1, 1), time.min, tzinfo=WAT)
    end = datetime.combine(date(YEAR + 1, 1, 1), time.min, tzinfo=WAT)
    return start, end


def _fresh_deposit_q():
    q = Q(source__in=FRESH_SOURCES, credited_to__in=("SAVINGS", "INVESTMENT"))
    for d in FRESH_DESCRIPTIONS:
        q |= Q(description__istartswith=d)
    return q


def _year_credits(user_ids=None):
    start, end = _year_bounds()
    qs = Transaction.objects.filter(
        date__gte=start, date__lt=end, status="confirmed", transaction_type="credit"
    )
    if user_ids is not None:
        qs = qs.filter(user_id__in=user_ids)
    return qs


def _longest_run(months):
    best = run = 0
    for m in range(1, 13):
        run = run + 1 if m in months else 0
        best = max(best, run)
    return best


def _bulk_features(user_ids=None):
    """Per-member numbers for the year, keyed by user id. With user_ids=None,
    covers everyone with any activity this year."""
    feats = defaultdict(lambda: {
        "deposited": Decimal(0), "deposit_count": 0, "invested": Decimal(0),
        "months": set(), "month_totals": Counter(), "weekdays": Counter(), "hours": Counter(),
        "biggest": Decimal(0), "h1": Decimal(0), "h2": Decimal(0), "roi": Decimal(0), "roi_days": 0,
        "top_saver_months": 0, "best_rank": None, "targets_created": 0,
        "targets_completed": 0, "goal_categories": Counter(), "referrals": 0,
        "referral_rewards": Decimal(0), "groupbuy_interest": False,
    })
    start, end = _year_bounds()
    credits = _year_credits(user_ids)

    for uid, amount, when, credited_to in credits.filter(_fresh_deposit_q()).values_list(
        "user_id", "amount", "date", "credited_to"
    ):
        f = feats[uid]
        local = when.astimezone(WAT)
        f["deposited"] += amount
        f["deposit_count"] += 1
        f["biggest"] = max(f["biggest"], amount)
        f["months"].add(local.month)
        f["month_totals"][local.month] += amount
        f["weekdays"][local.weekday()] += 1
        f["hours"][local.hour] += 1
        f["h1" if local.month <= 6 else "h2"] += amount
        if credited_to == "INVESTMENT":
            f["invested"] += amount

    moves = credits.filter(credited_to="INVESTMENT").filter(
        Q(description__in=INVEST_MOVE_DESCRIPTIONS)
    )
    for row in moves.values("user_id").annotate(s=Sum("amount")):
        feats[row["user_id"]]["invested"] += row["s"]

    for row in credits.filter(description__icontains="Referral Reward").values("user_id").annotate(s=Sum("amount")):
        feats[row["user_id"]]["referral_rewards"] += row["s"]

    roi = DailyROIAccrual.objects.filter(date__year=YEAR, total_roi__gt=0)
    if user_ids is not None:
        roi = roi.filter(user_id__in=user_ids)
    for row in roi.values("user_id").annotate(s=Sum("total_roi"), n=Count("id")):
        feats[row["user_id"]]["roi"] = row["s"]
        feats[row["user_id"]]["roi_days"] = row["n"]

    ts = TopSaverHistory.objects.filter(year=YEAR, user__isnull=False)
    if user_ids is not None:
        ts = ts.filter(user_id__in=user_ids)
    for uid, month, rank in ts.values_list("user_id", "month", "rank"):
        f = feats[uid]
        f["top_saver_months"] += 1
        f["best_rank"] = rank if f["best_rank"] is None else min(f["best_rank"], rank)

    targets = TargetSavings.objects.filter(start_date__year=YEAR)
    if user_ids is not None:
        targets = targets.filter(user_id__in=user_ids)
    for uid, cat in targets.values_list("user_id", "category"):
        feats[uid]["targets_created"] += 1
        feats[uid]["goal_categories"][cat] += 1

    # Only goals actually reached: a completion record is also written when a
    # target is cancelled or fails (status CANCELLED / FAILED).
    done = TargetSavingsCompletion.objects.filter(status="SUCCESS", target_savings__start_date__year=YEAR)
    if user_ids is not None:
        done = done.filter(user_id__in=user_ids)
    for row in done.values("user_id").annotate(n=Count("id")):
        feats[row["user_id"]]["targets_completed"] = row["n"]

    refs = CustomUser.objects.filter(
        referral__isnull=False, is_deleted=False, date_joined__gte=start, date_joined__lt=end
    )
    if user_ids is not None:
        refs = refs.filter(referral_id__in=user_ids)
    for row in refs.values("referral_id").annotate(n=Count("id")):
        feats[row["referral_id"]]["referrals"] = row["n"]

    gbi = GroupBuyInterest.objects.all()
    if user_ids is not None:
        gbi = gbi.filter(user_id__in=user_ids)
    for uid in gbi.values_list("user_id", flat=True):
        feats[uid]["groupbuy_interest"] = True

    return feats


def _start_balances(user_ids=None):
    """Savings + investment on the first daily-returns day of the year (2 Jan),
    per member. Members with no row then had nothing saved (or joined later)."""
    rows = DailyROIAccrual.objects.filter(date__year=YEAR, date__month=1).order_by("date")
    if user_ids is not None:
        rows = rows.filter(user_id__in=user_ids)
    first = {}
    for uid, s_bal, i_bal in rows.values_list("user_id", "savings_balance", "investment_balance"):
        first.setdefault(uid, (s_bal, i_bal))
    return first


def _steps(user, start):
    """(step at the start of the year, step now, moved up?). The January
    snapshot has no returns-wallet balance, which steps 7-9 need, so when
    a member started with NGN 1M+ and is now on step 7+, the climb isn't
    claimed (we can't be sure they weren't already there)."""
    from .savings_statement import wealth_stage

    now = wealth_stage(user.savings, user.investment, user.wallet)["stage"]
    s_bal, i_bal = start if start else (0, 0)
    begin = wealth_stage(s_bal, i_bal, 0)["stage"]
    certain = not (float(s_bal or 0) + float(i_bal or 0) >= 1_000_000 and now >= 7)
    return begin, now, certain and now > begin


def _persona_key(f, preferred_asset=""):
    if not f["deposited"] and not f["roi"]:
        return "fresh"
    if not f["deposited"]:
        return "grower"
    if f["top_saver_months"] >= 8 or (f["best_rank"] or 99) <= 3:
        return "champion"
    if f["deposited"] and (f["invested"] >= Decimal(500_000) or f["invested"] / max(f["deposited"], 1) >= Decimal("0.4")):
        return "multiplier"
    if f["groupbuy_interest"] or ("hostel" in preferred_asset.lower() and f["deposit_count"] >= 3):
        return "landlord"
    if f["referrals"] >= 3:
        return "connector"
    if f["targets_completed"] >= 1 or f["targets_created"] >= 2:
        return "goal_getter"
    if len(f["months"]) >= 4:
        return "stacker"
    total = sum(f["hours"].values())
    if total >= 3:
        night = sum(n for h, n in f["hours"].items() if h >= 21 or h < 4)
        morning = sum(n for h, n in f["hours"].items() if 4 <= h < 9)
        if night / total >= 0.5:
            return "night_owl"
        if morning / total >= 0.5:
            return "early_bird"
    if f["h2"] > 2 * f["h1"] and f["h2"] >= 20_000 and f["h1"] > 0:
        return "comeback"
    if f["deposit_count"] >= 2 and sum(n for d, n in f["weekdays"].items() if d >= 5) / f["deposit_count"] >= 0.5:
        return "weekend"
    if f["deposited"] >= 50_000 and f["biggest"] >= Decimal("0.7") * f["deposited"]:
        return "big_mover"
    return "rising"


def _pct(part, whole):
    return round(100 * part / whole) if whole else 0


def community_facts():
    """Platform-wide facts as percentages (cached). Anything resting on fewer
    than MIN_BASE members is left out."""
    key = f"wrapped:{YEAR}:community:v4"
    cached = cache.get(key)
    if cached is not None:
        return cached

    feats = _bulk_features()
    prefs = dict(CustomUser.objects.filter(id__in=list(feats)).values_list("id", "preferred_asset"))
    active = {uid: f for uid, f in feats.items() if f["deposited"] or f["roi"]}
    personas = Counter(_persona_key(f, prefs.get(uid) or "") for uid, f in active.items())
    depositors = sorted(f["deposited"] for f in active.values() if f["deposited"])

    facts = {"persona_pct": {}, "goals": [], "depositor_amounts": [float(d) for d in depositors]}
    if len(active) >= MIN_BASE:
        facts["persona_pct"] = {k: _pct(n, len(active)) for k, n in personas.items()}

    goal_counts = Counter(
        TargetSavings.objects.filter(start_date__year=YEAR).values_list("category", flat=True)
    )
    goals_total = sum(goal_counts.values())
    if goals_total >= MIN_BASE:
        top = [
            {"key": k, "label": GOALS.get(k, (k.title(), "star"))[0], "icon": GOALS.get(k, ("", "star"))[1], "pct": _pct(n, goals_total)}
            for k, n in goal_counts.most_common(4)
        ]
        rest = 100 - sum(g["pct"] for g in top)  # so the bars add up to 100%
        if rest > 0:
            top.append({"key": "OTHER_GOALS", "label": "Everything else", "icon": "ellipsis-horizontal", "pct": rest})
        facts["goals"] = top

    members = CustomUser.objects.filter(is_deleted=False)
    asset_rows = members.exclude(preferred_asset__isnull=True).exclude(preferred_asset__in=("", "nan"))
    asset_total = asset_rows.count()
    if asset_total >= MIN_BASE:
        property_n = asset_rows.filter(
            Q(preferred_asset__icontains="real estate") | Q(preferred_asset__icontains="hostel")
            | Q(preferred_asset__icontains="hotel") | Q(preferred_asset__icontains="land")
        ).count()
        facts["property_pct"] = _pct(property_n, asset_total)

    heard = members.exclude(how_did_you_hear__isnull=True).exclude(how_did_you_hear__in=("", "OTHER"))
    heard_total = heard.count()
    if heard_total >= MIN_BASE:
        facts["friends_pct"] = _pct(heard.filter(how_did_you_hear__in=("FF", "REC")).count(), heard_total)

    savers = members.filter(savings__gt=0)
    if savers.count() >= MIN_BASE:
        both = savers.filter(investment__gt=0).count()
        facts["savers_also_invest_one_in"] = round(savers.count() / both) if both else None

    ts_months = Counter(
        TopSaverHistory.objects.filter(year=YEAR, user__isnull=False).values_list("user_id", flat=True)
    )
    member_count = members.count()
    if len(ts_months) >= MIN_BASE and member_count:
        facts["top_saver_pct"] = max(1, _pct(len(ts_months), member_count))
        facts["top_saver_months_all"] = sorted(ts_months.values())
        facts["number_one_holders"] = TopSaverHistory.objects.filter(year=YEAR, rank=1).values("user").distinct().count()

    starts = _start_balances()
    climbed = base = 0
    for u in members.filter(Q(id__in=list(starts)) | Q(date_joined__gte=_year_bounds()[0])):
        begin, now, up = _steps(u, starts.get(u.id))
        if begin == now == 1:
            continue  # never saved: not part of the climb either way
        base += 1
        climbed += up
    if base >= MIN_BASE:
        facts["moved_up_pct"] = _pct(climbed, base)

    weekdays = Counter()
    for f in active.values():
        weekdays.update(f["weekdays"])
    if sum(weekdays.values()) >= MIN_BASE:
        facts["busiest_day"] = DAY_NAMES[weekdays.most_common(1)[0][0]]

    cache.set(key, facts, COMMUNITY_CACHE_SECONDS)
    return facts


def _top_percent(amount, depositor_amounts):
    """'Top X%' among this year's depositors, or None when it isn't flattering
    enough to say (outside the top half) or the base is too small."""
    n = len(depositor_amounts)
    if not amount or n < MIN_BASE:
        return None
    below = sum(1 for a in depositor_amounts if a < float(amount))
    top = max(1, round(100 * (n - below) / n))
    return top if top <= 50 else None


def _tenure_pct(months, all_months):
    """Share of this year's Top Savers who stayed on the list at least as many
    months as this member (only worth saying from 2 months up)."""
    if months < 2 or len(all_months) < MIN_BASE:
        return None
    return max(1, round(100 * sum(1 for m in all_months if m >= months) / len(all_months)))


def _time_of_day(hours):
    if not hours:
        return None
    buckets = Counter()
    for h, n in hours.items():
        label = "morning" if 4 <= h < 12 else "afternoon" if h < 17 and h >= 12 else "evening" if 17 <= h < 21 else "late night"
        buckets[label] += n
    return buckets.most_common(1)[0][0]


PHOTO_HOSTS = ("https://ik.imagekit.io/", "https://lh3.googleusercontent.com/")


def _photo(pic):
    # Uploaded photos live on ImageKit; Google sign-ups keep their Google photo.
    pic = (pic or "").strip()
    return pic if pic.startswith(PHOTO_HOSTS) else None


def _friends(user, limit=5):
    """Friends this member brought in this year, for the in-app card only
    (never on share images): first name + photo, photos first."""
    start, end = _year_bounds()
    rows = CustomUser.objects.filter(
        referral=user, is_deleted=False, date_joined__gte=start, date_joined__lt=end
    ).order_by("date_joined").values("first_name", "profile_picture")
    out = []
    for r in rows:
        pic = (r["profile_picture"] or "").strip()
        out.append({
            "name": (r["first_name"] or "").strip().split(" ")[0].title(),
            "photo": _photo(pic),
        })
    out.sort(key=lambda f: f["photo"] is None)
    return out[:limit]


def build_wrapped(user):
    key = f"wrapped:{YEAR}:user:{user.id}:v8"
    cached = cache.get(key)
    if cached is not None:
        return cached

    f = _bulk_features([user.id])[user.id]
    community = community_facts()
    persona = _persona_key(f, user.preferred_asset or "")
    title, icon, blurb, colors = PERSONAS[persona]
    goal_key = f["goal_categories"].most_common(1)[0][0] if f["goal_categories"] else None
    step_start, step_now, moved_up = _steps(user, _start_balances([user.id]).get(user.id))
    months = sorted(f["months"])
    pref = (user.preferred_asset or "").strip()

    data = {
        "year": YEAR,
        "first_name": (user.first_name or "").strip().split(" ")[0].title() or "MyFunder",
        "photo": _photo(user.profile_picture),
        "joined_this_year": user.date_joined.astimezone(WAT).year == YEAR,
        "member_since": user.date_joined.astimezone(WAT).year,
        "stats": {
            "deposited": float(f["deposited"]),
            "deposit_count": f["deposit_count"],
            "invested": float(f["invested"]),
            "roi": float(f["roi"]),
            "roi_days": f["roi_days"],
            "jollof_plates": int(f["roi"] // JOLLOF_PLATE),
            "months_saved": months,
            "longest_streak": _longest_run(f["months"]),
            "best_month": f["month_totals"].most_common(1)[0][0] if f["month_totals"] else None,
            "best_month_amount": float(f["month_totals"].most_common(1)[0][1]) if f["month_totals"] else 0,
            "favourite_day": DAY_NAMES[f["weekdays"].most_common(1)[0][0]] if f["weekdays"] else None,
            "time_of_day": _time_of_day(f["hours"]),
            "top_percent": _top_percent(f["deposited"], community.get("depositor_amounts", [])),
            "top_saver_months": f["top_saver_months"],
            "top_saver_tenure_pct": _tenure_pct(f["top_saver_months"], community.get("top_saver_months_all", [])),
            "best_rank": f["best_rank"],
            "targets_created": f["targets_created"],
            "targets_completed": f["targets_completed"],
            "top_goal": {"key": goal_key, "label": GOALS.get(goal_key, ("", "star"))[0], "icon": GOALS.get(goal_key, ("", "star"))[1]} if goal_key else None,
            "referrals": f["referrals"],
            "friends": _friends(user) if f["referrals"] else [],
            "referral_rewards": float(f["referral_rewards"]),
            "groupbuy_interest": f["groupbuy_interest"],
            "preferred_asset": pref if pref.lower() not in ("", "nan", "none") else None,
            "is_ambassador": bool(user.is_ambassador or user.ambassador_cohort_id),
            "steps": {
                "start": step_start, "now": step_now, "moved_up": moved_up,
                "names": STEP_NAMES,
                "short": STEP_SHORT,
            },
        },
        "persona": {
            "key": persona, "title": title, "icon": icon, "blurb": blurb, "colors": colors,
            "share_pct": community.get("persona_pct", {}).get(persona),
        },
        "community": {k: v for k, v in community.items() if k not in ("depositor_amounts", "persona_pct", "top_saver_months_all")},
    }
    cache.set(key, data, CACHE_SECONDS)
    return data


def upcoming_event():
    """The get-together while it's still ahead (through the day itself)."""
    today = timezone.now().astimezone(WAT).date()
    day = date.fromisoformat(EVENT["date"])
    if today > day:
        return None
    return {**EVENT, "days_to_go": (day - today).days}


def is_open(user):
    today = timezone.now().astimezone(WAT).date()
    return user.is_staff or OPENS <= today <= CLOSES


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def my_wrapped(request):
    if not is_open(request.user):
        return Response({"available": False})
    try:
        data = build_wrapped(request.user)
    except Exception:
        logger.exception("Wrapped failed for user %s", request.user.id)
        return Response({"available": False})
    return Response({"available": True, **data, "event": upcoming_event()})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def wrapped_share_token(request):
    show_amounts = bool(request.data.get("show_amounts"))
    token = signing.dumps({"u": request.user.id, "y": YEAR, "a": int(show_amounts)}, salt=SIGN_SALT, compress=True)
    return Response({"token": token})


def goals_line(s):
    done, made = s["targets_completed"], s["targets_created"]
    if done and done >= made:
        return f"All {made} goals completed 🎯" if made > 1 else "Goal completed 🎯"
    if done:
        return f"{done} goal{'s' if done != 1 else ''} smashed 🎯"
    return f"{made} target{'s' if made != 1 else ''} set"


def _naira(n):
    return f"₦{n:,.0f}"


def share_story(data, card, show_amounts):
    """The text for one shareable story card (drawn by MyFundWebApp). Naira
    amounts appear only when the member chose to show them."""
    s, p, c = data["stats"], data["persona"], data["community"]
    name = data["first_name"]
    if card == "deposited" and s["deposit_count"]:
        if show_amounts:
            return {"kicker": "In 2026 I put to work", "big": _naira(s["deposited"]), "sub": f"across {s['deposit_count']} deposits on MyFund"}
        if s["top_percent"]:
            return {"kicker": "In 2026 I was in the", "big": f"Top {s['top_percent']}%", "sub": "of MyFund savers"}
        return {"kicker": "In 2026 I made", "big": f"{s['deposit_count']} deposits", "sub": "into my future on MyFund"}
    if card == "roi" and s["roi"]:
        if show_amounts:
            return {"kicker": "My money earned me", "big": _naira(s["roi"]), "sub": f"while I slept. That's {s['jollof_plates']:,} plates of jollof!" if s["jollof_plates"] else "while I slept"}
        return {"kicker": "My money worked for me", "big": f"{s['roi_days']} days", "sub": "earning returns on MyFund this year"}
    if card == "rhythm" and s["months_saved"]:
        day = f"{s['favourite_day']} {s['time_of_day']}" if s["favourite_day"] and s["time_of_day"] else ""
        best = MONTH_NAMES[s["best_month"] - 1] if s.get("best_month") else None
        if best and show_amounts:
            sub = f"Biggest month: {best} ({_naira(s['best_month_amount'])})"
        elif best:
            sub = f"Biggest month: {best} 👑"
        else:
            sub = f"My saving hour: {day}" if day else f"Longest streak: {s['longest_streak']} months"
        return {"kicker": "I saved in", "big": f"{len(s['months_saved'])} of 12 months", "sub": sub, "months": s["months_saved"], "best_month": s.get("best_month")}
    if card == "goals" and s["top_goal"]:
        return {"kicker": "This year I was saving for", "big": s["top_goal"]["label"], "sub": goals_line(s), "icon": s["top_goal"]["icon"]}
    if card == "steps" and s["steps"]["moved_up"]:
        st = s["steps"]
        climbed = st["now"] - st["start"]
        return {"kicker": "My climb on the 9 Steps to Financial Freedom", "big": f"Step {st['start']} → {st['now']}",
                "sub": f"{climbed} step{'s' if climbed != 1 else ''} up in 2026. Now at Step {st['now']}: {STEP_NAMES[st['now'] - 1]}", "steps": st}
    if card == "topsaver" and s["top_saver_months"]:
        sub = "I hit #1 👑" if s["best_rank"] == 1 else f"Best rank: #{s['best_rank']}"
        if c.get("top_saver_pct"):
            sub += f". Only {c['top_saver_pct']}% of MyFunders made the list this year"
        return {"kicker": "I made the MyFund Top Savers list", "big": f"{s['top_saver_months']} month{'s' if s['top_saver_months'] != 1 else ''}",
                "sub": sub, "photo": data.get("photo"), "crown": True}
    if card == "connector" and s["referrals"]:
        return {"kicker": "I brought", "big": f"{s['referrals']} friend{'s' if s['referrals'] != 1 else ''}", "sub": "to start their wealth journey on MyFund"}
    if card == "event":
        ev = upcoming_event()
        if not ev:
            return None
        import random

        return {"kicker": "Join me at the", "big": ev["title"],
                "sub": f"{ev['date_label']}, {ev['time_label']} · {ev['venue']}, {ev['area']}",
                "register": ev["register_url"].replace("https://", ""),
                "bg": random.choice(ev["photos"]) if ev.get("photos") else None}
    if card == "persona" or card == "summary":
        out = {"kicker": f"{name}'s MyFund personality", "big": p["title"], "sub": p["blurb"], "icon": p["icon"], "colors": p["colors"]}
        if card == "summary":
            # Proudest first, as on the app's summary poster.
            done, made = s["targets_completed"], s["targets_created"]
            bits = [
                f"Climbed to Step {s['steps']['now']} of 9" if s["steps"]["moved_up"] else None,
                f"Top {s['top_percent']}% saver" if s["top_percent"] else None,
                ("#1 on MyFund Top Savers 👑" if s["best_rank"] == 1 else f"{s['top_saver_months']} months on Top Savers") if s["top_saver_months"] else None,
                (f"All {made} goals completed" if done >= made and made > 1 else f"{done} goal{'s' if done != 1 else ''} smashed") if done
                else (f"Saving for: {s['top_goal']['label']}" if s["top_goal"] else None),
                f"{s['referrals']} friend{'s' if s['referrals'] != 1 else ''} brought" if s["referrals"] else None,
                f"{len(s['months_saved'])} month{'s' if len(s['months_saved']) != 1 else ''} saved" if s["months_saved"] else None,
                f"{_naira(s['deposited'])} put to work" if show_amounts and s["deposited"] else None,
                f"{s['roi_days']} days of returns" if s["roi_days"] else None,
            ]
            out["lines"] = [b for b in bits if b][:6]
        return out
    return None


@api_view(["GET"])
@permission_classes([AllowAny])
def wrapped_share_story(request, token):
    try:
        payload = signing.loads(token, salt=SIGN_SALT)
        user = CustomUser.objects.get(id=payload["u"], is_deleted=False)
    except (signing.BadSignature, CustomUser.DoesNotExist, KeyError, TypeError):
        return Response({"detail": "Not found."}, status=http_status.HTTP_404_NOT_FOUND)
    card = request.query_params.get("card", "summary")
    story = share_story(build_wrapped(user), card, bool(payload.get("a")))
    if not story:
        return Response({"detail": "Not found."}, status=http_status.HTTP_404_NOT_FOUND)
    return Response({"year": YEAR, "first_name": build_wrapped(user)["first_name"], "card": card, **story})
