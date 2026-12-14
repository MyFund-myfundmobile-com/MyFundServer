"""Hosted, signed-link Top Saver interview (www.myfundmobile.com/topsaver/interview).

Replaces the Google Form. The link is tied to one recognition record rather
than a login, so winners can open it from the email on any device, while
nobody can reach another winner's delivery or interview details.
"""
import base64
import datetime
import logging
import secrets

from django.core import signing
from django.utils.html import escape
from django.db import transaction
from django.utils import timezone
from rest_framework.decorators import api_view, authentication_classes, parser_classes, permission_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .models import CustomUser, Employee, TopSaverRecognition
from .leaderboard_privacy import public_alias
from .utils import send_push_notification

logger = logging.getLogger(__name__)
TOKEN_SALT = "myfund.top-saver.interview.v1"
TOKEN_MAX_AGE = 60 * 60 * 24 * 120

# The questions from the Top Saver Google Form, in its order. Name and email
# come from their MyFund account, so they aren't asked again.
CALENDLY_INTERVIEW_URL = "https://calendly.com/myfundmobile/myfund-top-saver-live-interview"
# Whoever's free from the interview team takes the call at the booked time
# (bookings land in the Google Calendar connected to that Calendly account).

QUESTIONS = [
    {"key": "motivation", "type": "textarea", "required": True, "maxLength": 1500,
     "label": "What or who motivated you to start saving/investing with MyFund?",
     "help": "Be as brief but as detailed as possible."},
    {"key": "challenges", "type": "textarea", "required": True, "maxLength": 3000,
     "label": "Any challenges so far that you want us to fix? (and we'll fix it within a month)",
     "help": "Be as brief but as detailed as possible."},
    {"key": "word_for_others", "type": "textarea", "required": True, "maxLength": 1500,
     "label": "A word for someone out there on how MyFund has helped you.",
     "help": "Be as brief but as detailed as possible."},
    {"key": "live_interview", "type": "choice", "required": True, "options": ["Yes", "No", "Maybe later"],
     "label": "Would you be interested in a further live interview about your financial progress to help others?"},
    # Only asked when they say Yes. The form shows MyFund's Calendly to book
    # the interview (it collects their phone number); on booking it stores
    # "Booked on Calendly: <event link>". Free text - WhatsApp number and a
    # good time - is the fallback if the calendar won't load.
    {"key": "live_interview_contact", "type": "schedule", "required": False, "maxLength": 300,
     "when": ["live_interview", "Yes"], "url": CALENDLY_INTERVIEW_URL,
     "label": "Great! Pick a time for your 30-minute live interview.",
     "help": "Weekdays 9am-7pm or Saturdays 9am-4pm. Someone from the MyFund team will call you on the number you enter."},
    {"key": "rating", "type": "rating", "required": True, "max": 5,
     "label": "On a scale of 1 to 5, how would you rate your MyFund experience?",
     "help": "Based on your general experience (mobile app, customer service, etc.)"},
    # Permission to show their story on www.myfundmobile.com/topsaver and
    # social media. Nothing is featured without it.
    {"key": "feature_consent", "type": "boolean", "required": False,
     "label": "MyFund can feature my story, first name and photo on its website and social media."},
]
QUESTION_KEYS = {q["key"]: q for q in QUESTIONS}


def recognition_token(recognition):
    return signing.dumps({"recognition": recognition.pk, "user": recognition.user_id}, salt=TOKEN_SALT)


def interview_link(recognition):
    return f"https://www.myfundmobile.com/topsaver/interview?token={recognition_token(recognition)}"


def _recognition(token):
    try:
        value = signing.loads(token, salt=TOKEN_SALT, max_age=TOKEN_MAX_AGE)
        return TopSaverRecognition.objects.select_related("user").get(pk=value["recognition"], user_id=value["user"])
    except (signing.BadSignature, signing.SignatureExpired, TopSaverRecognition.DoesNotExist, KeyError, TypeError):
        return None


def private_url(path):
    """Signed one-hour link to a private ImageKit upload (admin review)."""
    if not path:
        return None
    from utils.imageKit import imagekit
    return imagekit.url({"path": path, "signed": True, "expire_seconds": 3600})


def month_name(recognition):
    return datetime.date(recognition.year, recognition.month, 1).strftime("%B")


def _serialize(recognition):
    user = recognition.user
    return {
        "id": recognition.pk, "name": user.full_name or user.first_name or "Top Saver",
        "first_name": user.first_name or "", "email": user.email,
        # Chose a nickname on Top Savers: ask before naming them anywhere public.
        "leaderboard_private": user.leaderboard_private,
        "month": recognition.month, "year": recognition.year,
        "rank": recognition.rank, "status": recognition.status, "first_time_winner": recognition.first_time_winner,
        "shirt_size": recognition.shirt_size, "delivery_address": recognition.delivery_address,
        "delivery_phone": recognition.delivery_phone or user.phone_number or "",
        "delivery_cost_acknowledged": recognition.delivery_cost_acknowledged,
        "answers": recognition.answers or {}, "started_at": recognition.started_at,
        "submitted_at": recognition.submitted_at,
        "video": {"name": recognition.video_name} if recognition.video_path else None,
        "photo": bool(recognition.photo_path),
        "has_profile_picture": bool(str(user.profile_picture or "").strip() not in ("", "nan")),
    }


def _clean_answers(answers):
    """Only the form's questions, with the right types; None if invalid."""
    if not isinstance(answers, dict):
        return None
    clean = {}
    for key, value in answers.items():
        question = QUESTION_KEYS.get(key)
        if not question:
            return None
        if value in (None, ""):
            continue
        if question["type"] == "boolean":
            if not isinstance(value, bool):
                return None
        elif question["type"] == "rating":
            try:
                value = int(value)
            except (TypeError, ValueError):
                return None
            if not 1 <= value <= question["max"]:
                return None
        elif question["type"] == "choice":
            if value not in question["options"]:
                return None
        else:
            if not isinstance(value, str) or len(value) > question["maxLength"]:
                return None
            value = value.strip()
        clean[key] = value
    if clean.get("live_interview") != "Yes":
        clean.pop("live_interview_contact", None)  # Only asked after a Yes.
    return clean


def _is_booked(answers):
    return str((answers or {}).get("live_interview_contact") or "").startswith("Booked on Calendly")


def _interview_team():
    """Who hears about Top Saver interviews: Tolulope, Janet, and everyone
    active in Engagement and CX - any of them can take the call."""
    emails = set(Employee.objects.filter(is_active=True, department__in=["Engagement", "CX"])
                 .values_list("email", flat=True))
    emails.update({"tolulopeahmed@gmail.com", "janet.adegbenro@gmail.com"})
    return CustomUser.objects.filter(is_active=True, email__in={e.lower() for e in emails if e} | emails)


def _alert_interview_team(recognition, kind, title, line, details=""):
    """Push + email to the interview team about one winner's form."""
    from .request_views import REQUEST_APPROVERS
    from .utils import send_transactional_email
    user = recognition.user
    who = user.full_name or user.email
    summary = f"{who} (#{recognition.rank} Top Saver, {month_name(recognition)}) {line}"
    html = (f"Hi team,<br><br><b>{escape(who)}</b> (#{recognition.rank} Top Saver, {month_name(recognition)}) "
            f"{escape(line)}<br><br>{details}"
            f"Phone on their MyFund account: {escape(user.phone_number or 'not set')}<br>"
            f"Email: {escape(user.email)}<br><br>"
            "Their answers are in the MyFund app: Admin → Requests → Top Saver.")
    for admin in _interview_team():
        # Approvers and CX / Engagement staff open the Top Saver chip;
        # anyone else lands on Admin.
        screen_params = ({"screen": "AdminRequestsTab", "params": {"kind": "top_saver"}}
                         if admin.email.lower() in REQUEST_APPROVERS or admin.is_staff else None)
        try:
            send_push_notification(
                admin, title=title, message=summary, notif_type="ADMIN_ALERT",
                data={"type": kind, "recognition_id": recognition.pk,
                      "deep_link": {"screen": "Admin", "screen_params": screen_params}},
            )
        except Exception:
            logger.exception("Top Saver %s push failed for %s", kind, admin.email)
        try:
            send_transactional_email(subject=f"{title}: {who}", message=html, recipient_list=[admin.email], from_email=FROM)
        except Exception:
            logger.exception("Top Saver %s email failed for %s", kind, admin.email)


def notify_started(recognition):
    _alert_interview_team(recognition, "TOP_SAVER_INTERVIEW_STARTED", "🏆 Top Saver interview started",
                          "has started their Top Saver interview form.")


def notify_submitted(recognition):
    _alert_interview_team(recognition, "TOP_SAVER_INTERVIEW_SUBMITTED", "✅ Top Saver interview submitted",
                          "has submitted their Top Saver interview.")


def notify_interview_booked(recognition):
    """They picked a slot on Calendly - told straight away, not on submit."""
    _alert_interview_team(
        recognition, "TOP_SAVER_INTERVIEW_BOOKED", "📅 Top Saver live interview booked",
        "has booked a 30-minute live interview on Calendly.",
        "The time and the number to call are in the MyFund Google Calendar and on "
        '<a href="https://calendly.com/app/scheduled_events/user/me">Calendly → Meetings</a>. '
        "Whoever's free takes the call; reschedule from Calendly if no one can make it.<br><br>")


def notify_live_interview(recognition):
    """Submitted with Yes but didn't book on Calendly (typed a number/time
    instead, or nothing) - someone needs to reach out to set it up."""
    contact = (recognition.answers or {}).get("live_interview_contact") or ""
    _alert_interview_team(
        recognition, "TOP_SAVER_LIVE_INTERVIEW", "📞 Top Saver wants a live interview",
        "said yes to a live interview but didn't book a slot.",
        (f"They asked to be reached on: <b>{escape(contact)}</b><br><br>" if contact else ""))


@api_view(["GET", "PATCH", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def top_saver_interview(request):
    recognition = _recognition(request.query_params.get("token", ""))
    if not recognition:
        return Response({"error": "This Top Saver link is invalid or has expired. Please use the link in your email."}, status=404)
    if request.method == "GET":
        return Response({"recognition": _serialize(recognition), "questions": QUESTIONS})
    if recognition.status in {"submitted", "closed"}:
        return Response({"error": "This interview has already been submitted."}, status=409)

    data = request.data
    answers = _clean_answers(data.get("answers", recognition.answers or {}))
    if answers is None:
        return Response({"error": "One of the answers is invalid or too long."}, status=400)
    size = str(data.get("shirt_size", recognition.shirt_size) or "").strip()
    if size and size not in dict(TopSaverRecognition.SHIRT_SIZES):
        return Response({"error": "Choose a valid T-shirt size."}, status=400)

    with transaction.atomic():
        recognition = TopSaverRecognition.objects.select_for_update().select_related("user").get(pk=recognition.pk)
        was_invited = recognition.status == "invited"
        was_booked = _is_booked(recognition.answers)
        if recognition.first_time_winner:
            recognition.shirt_size = size
            recognition.delivery_address = str(data.get("delivery_address", recognition.delivery_address) or "").strip()[:1000]
            recognition.delivery_phone = str(data.get("delivery_phone", recognition.delivery_phone) or "").strip()[:30]
            recognition.delivery_cost_acknowledged = bool(data.get("delivery_cost_acknowledged", recognition.delivery_cost_acknowledged))
        recognition.answers = answers
        recognition.status = "started"
        if not recognition.started_at:
            recognition.started_at = timezone.now()
        if request.method == "POST":
            missing = [q["label"] for q in QUESTIONS if q["required"] and q["key"] not in answers]
            if recognition.first_time_winner:
                if not recognition.shirt_size:
                    missing.append("T-shirt size")
                if not recognition.delivery_address:
                    missing.append("delivery address")
                if not recognition.delivery_phone:
                    missing.append("delivery phone number")
                if not recognition.delivery_cost_acknowledged:
                    missing.append("delivery cost confirmation")
            if missing:
                return Response({"error": "Please complete: " + "; ".join(missing)}, status=400)
            recognition.status = "submitted"
            recognition.submitted_at = timezone.now()
            # One alert per submission: a live-interview request or an
            # earlier Calendly booking already tells the team.
            from .ambassador_application_views import _run_in_background
            if answers.get("live_interview") == "Yes" and not _is_booked(answers):
                transaction.on_commit(lambda: _run_in_background(lambda: notify_live_interview(recognition)))
            elif not _is_booked(answers):
                transaction.on_commit(lambda: _run_in_background(lambda: notify_submitted(recognition)))
        recognition.save()
        if _is_booked(answers) and not was_booked:
            from .ambassador_application_views import _run_in_background
            transaction.on_commit(lambda: _run_in_background(lambda: notify_interview_booked(recognition)))
        if was_invited:
            # First save (the page autosaves as they type): tell the team.
            from .ambassador_application_views import _run_in_background
            transaction.on_commit(lambda: _run_in_background(lambda: notify_started(recognition)))
    return Response({"recognition": _serialize(recognition), "questions": QUESTIONS})


UPLOAD_KINDS = {
    # kind: (max bytes, allowed content types, folder)
    "video": (25 * 1024 * 1024, ("video/mp4", "video/quicktime", "video/webm"), "/top-saver-interviews"),
    "photo": (8 * 1024 * 1024, ("image/jpeg", "image/png", "image/webp"), "/top-saver-photos"),
}


def _sniff(kind, head):
    if kind == "video":
        return "webm" if head.startswith(b"\x1a\xdf\xa3") else "mp4" if head[4:8] == b"ftyp" else None
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head.startswith(b"\x89PNG"):
        return "png"
    return "webp" if head[:4] == b"RIFF" and head[8:12] == b"WEBP" else None


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@parser_classes([MultiPartParser])
def top_saver_video(request):
    """Optional video or photo upload (?kind=video|photo, field "file" or "video")."""
    recognition = _recognition(request.query_params.get("token", ""))
    kind = request.query_params.get("kind", "video")
    upload = request.FILES.get("file") or request.FILES.get("video")
    if not recognition or kind not in UPLOAD_KINDS or not upload:
        return Response({"error": "Choose a valid interview link and file."}, status=400)
    if recognition.status in {"submitted", "closed"}:
        return Response({"error": "This interview has already been submitted."}, status=409)
    max_size, types, folder = UPLOAD_KINDS[kind]
    if upload.size > max_size or upload.size < 12:
        return Response({"error": f"Choose a {kind} up to {max_size // (1024 * 1024)} MB."}, status=400)
    head = upload.read(32)
    upload.seek(0)
    ext = _sniff(kind, head)
    if not ext or upload.content_type.split(";")[0].strip() not in types:
        return Response({"error": "Use an MP4, MOV or WebM video." if kind == "video" else "Use a JPG, PNG or WebP photo."}, status=400)
    try:
        from utils.imageKit import imagekit
        from imagekitio.models.UploadFileRequestOptions import UploadFileRequestOptions
        result = imagekit.upload(
            file=base64.b64encode(upload.read()).decode(),
            file_name=f"top-saver-{kind}-{recognition.pk}-{secrets.token_hex(6)}.{ext}",
            options=UploadFileRequestOptions(is_private_file=True, folder=folder, use_unique_file_name=True),
        )
        if not result.file_id or not result.file_path:
            raise RuntimeError("upload failed")
        if kind == "video":
            recognition.video_file_id, recognition.video_path = result.file_id, result.file_path
            recognition.video_name = f"Top Saver interview.{ext}"
            fields = ["video_file_id", "video_path", "video_name", "updated_at"]
        else:
            recognition.photo_file_id, recognition.photo_path = result.file_id, result.file_path
            fields = ["photo_file_id", "photo_path", "updated_at"]
        recognition.save(update_fields=fields)
    except Exception:
        logger.exception("Top Saver %s upload failed for %s", kind, recognition.pk)
        return Response({"error": "Upload failed. Please try again."}, status=503)
    return Response({"recognition": _serialize(recognition)})


# ---- Monthly recognition messages ------------------------------------------
# Photo of the T-shirt for the first-time winner email. Leave blank until a
# real photo is uploaded (www.myfundmobile.com/images/...), then set it here.
MERCH_IMAGE_URL = ""
FROM = "MyFund <hello@myfundmobile.com>"


def _button(url, label):
    return (f'<a href="{url}" style="display:inline-block;padding:13px 24px;border-radius:10px;'
            f'background:#4C28BC;color:#ffffff;text-decoration:none;font-weight:bold">{label}</a>')


def send_recognition(recognition):
    """Push + email a Top 3 winner: free T-shirt + interview the first time,
    just the interview after that. Tapping the push opens the form."""
    from .utils import send_transactional_email

    user = recognition.user
    first = user.first_name or "there"
    month = month_name(recognition)
    link = interview_link(recognition)
    if recognition.first_time_winner:
        merch = (f'<br><img src="{MERCH_IMAGE_URL}" alt="MyFund T-shirt" width="280" '
                 'style="max-width:100%;border-radius:14px"><br>' if MERCH_IMAGE_URL else "")
        subject = f"🏆 {first}, you're one of MyFund's Top Savers for {month}!"
        html = (
            f"Hi {first},<br><br>"
            f"Congratulations! 🎉 You finished <b>#{recognition.rank}</b> among MyFund's Top Savers for <b>{month}</b>. "
            "Your consistency is paying off.<br><br>"
            "As a first-time Top Saver, you've earned a <b>free MyFund T-shirt</b> 👕" + merch + "<br><br>"
            "We'd also love to feature your saving story. It takes about 3 minutes:<br>"
            "&bull; choose your T-shirt size and delivery address (delivery cost is covered by you)<br>"
            "&bull; answer a few quick questions about your MyFund journey<br><br>"
            + _button(link, "Claim My T-shirt &amp; Share My Story") +
            "<br><br>Keep growing your funds. 💜<br><br>— <b>MyFund</b>"
        )
        push_title = f"🏆 You're a Top Saver for {month}!"
        push_body = f"Congrats {first}! You finished #{recognition.rank} and earned a free MyFund T-shirt. Tap to view the details."
    else:
        subject = f"🏆 You're a Top Saver again, {first}!"
        html = (
            f"Hi {first},<br><br>"
            f"Congratulations! 🎉 You finished <b>#{recognition.rank}</b> among MyFund's Top Savers for <b>{month}</b> again. "
            "Your consistency is inspiring.<br><br>"
            "We'd love to hear how you keep it up. It takes about 3 minutes:<br><br>"
            + _button(link, "Share My Story") +
            "<br><br>Keep growing your funds. 💜<br><br>— <b>MyFund</b>"
        )
        push_title = f"🏆 Top Saver again for {month}!"
        push_body = f"Congrats {first}! You finished #{recognition.rank} again. Tap to view the details."

    send_push_notification(user, title=push_title, message=push_body, notif_type="SYSTEM",
                           data={"type": "TOP_SAVER_RECOGNITION", "recognition_id": recognition.pk,
                                 "deep_link": {"url": link}})
    return send_transactional_email(subject=subject, message=html, recipient_list=[user.email], from_email=FROM)


def send_top_ten_encouragement(user, rank, month):
    """Ranks 4-10: a well-done nudge (no interview), as before."""
    from .utils import send_transactional_email

    first = user.first_name or "there"
    send_push_notification(user, title=f"You're the #{rank} Top Saver for {month}! 🚀", notif_type="SYSTEM",
                           message=f"Well done {first}! Keep growing your funds to make the Top 3 next month.",
                           data={"type": "TOP_SAVER_ENCOURAGE", "rank": rank})
    send_transactional_email(
        subject=f"You're the #{rank} Top Saver for {month}! 🚀", from_email=FROM, recipient_list=[user.email],
        message=(f"Hi {first},<br><br>You finished <b>#{rank}</b> among MyFund's Top Savers for <b>{month}</b>. Well done!"
                 "<br><br>Keep growing your funds. The Top 3 each month are featured, and first-timers get a free "
                 "MyFund T-shirt.<br><br>— <b>MyFund</b>"),
    )


def is_first_time_winner(user, month, year):
    """Never in the Top 3 before this month (recognitions started with this
    rollout, so the older leaderboard history counts too)."""
    from .models import TopSaverHistory
    return not (
        TopSaverRecognition.objects.filter(user=user).exclude(month=month, year=year).exists()
        or TopSaverHistory.objects.filter(user=user, rank__lte=3).exclude(month=month, year=year).exists()
    )


def top_saver_follow_up(recognition, action):
    """Admin Requests actions: remind (unfinished, 48h apart), invite to a
    video interview (preset email), or close the request."""
    from datetime import timedelta

    from rest_framework.exceptions import ValidationError

    from .utils import send_transactional_email

    if action == "close":
        if recognition.status == "closed":
            raise ValidationError("Already closed.")
        recognition.status = "closed"
        recognition.save(update_fields=["status", "updated_at"])
        return
    if action not in ("remind", "invite_video"):
        raise ValidationError("Choose remind, invite to video interview or close.")
    first = recognition.user.first_name or "there"
    link = interview_link(recognition)
    if action == "remind":
        if recognition.status not in ("invited", "started"):
            raise ValidationError("They've already submitted their interview.")
        if recognition.last_reminded_at and recognition.last_reminded_at > timezone.now() - timedelta(hours=48):
            raise ValidationError("A reminder went out in the last 48 hours.")
        subject = f"{first}, your Top Saver T-shirt and story are waiting 👕" if recognition.first_time_winner \
            else f"{first}, we'd still love your Top Saver story"
        html = (f"Hi {first},<br><br>You're one of MyFund's Top Savers for <b>{month_name(recognition)}</b>, "
                "and we'd still love to hear your story"
                + (" and send your free MyFund T-shirt" if recognition.first_time_winner else "") + ".<br><br>"
                "It takes about 3 minutes, and you'll continue where you stopped.<br><br>"
                + _button(link, "Finish My Top Saver Form") + "<br><br>— <b>MyFund</b>")
        recognition.reminder_count += 1
        recognition.last_reminded_at = timezone.now()
        recognition.save(update_fields=["reminder_count", "last_reminded_at", "updated_at"])
    else:
        if recognition.status == "closed":
            raise ValidationError("This request is closed.")
        subject = f"{first}, let's feature your Top Saver story on video 🎥"
        html = (f"Hi {first},<br><br>Thank you for being one of MyFund's Top Savers for <b>{month_name(recognition)}</b>. "
                "Your story can inspire many people to start saving, and we'd love to feature you in a short "
                "<b>video interview</b> (about 10 minutes, on a video call).<br><br>"
                "Just reply to this email with a day and time that works for you this week, and our team will "
                "send the call link. Prefer to record yourself? Add a short video in your Top Saver form instead."
                "<br><br>" + _button(link, "Open My Top Saver Form") + "<br><br>— <b>MyFund</b>")
    send_transactional_email(subject=subject, message=html, recipient_list=[recognition.user.email], from_email=FROM)


# ---- Past Top Savers claiming their interview (from the landing page) -------
# Anyone who was ever Top 3 can share their story later: they enter their
# email, we email a private link (proves it's their inbox), they pick the
# month. Interview only - the free T-shirt stays with the monthly email for
# new first-time winners.
CLAIM_SALT = "myfund.top-saver.claim.v1"
CLAIM_MAX_AGE = 60 * 60 * 48


def _eligible_months(user):
    """Top 3 months this person can still tell their story for, newest first."""
    from .models import TopSaverHistory
    done = {(r.month, r.year) for r in TopSaverRecognition.objects.filter(user=user, status__in=["submitted", "closed"])}
    rows = TopSaverHistory.objects.filter(user=user, rank__lte=3).order_by("-year", "-month")
    now = timezone.now()
    months = []
    for row in rows:
        if (row.month, row.year) in done or (row.month, row.year) == (now.month, now.year):
            continue  # Already told, or the month isn't over yet.
        months.append({"month": row.month, "year": row.year, "rank": row.rank,
                       "label": datetime.date(row.year, row.month, 1).strftime("%B %Y")})
    return months


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def top_saver_claim(request):
    """POST {email}: email a private link if they were ever a Top Saver.
    Same reply either way, so this can't be used to look people up."""
    from .ambassador_application_views import _over_limit, _run_in_background
    from .utils import send_transactional_email

    email = str(request.data.get("email") or "").strip().lower()
    reply = Response({"message": "If that email belongs to a past MyFund Top Saver, we've sent you a link to share your story."})
    if "@" not in email or len(email) > 254:
        return Response({"error": "Enter the email on your MyFund account."}, status=400)
    ip = request.META.get("REMOTE_ADDR", "")
    if _over_limit(f"topsaver_claim_ip:{ip}", 10) or _over_limit(f"topsaver_claim_email:{email}", 3):
        return reply
    user = CustomUser.objects.filter(email__iexact=email, is_deleted=False, is_active=True).first()
    if not user or not _eligible_months(user):
        return reply
    link = ("https://www.myfundmobile.com/topsaver/start?token="
            + signing.dumps({"user": user.pk}, salt=CLAIM_SALT))
    first = user.first_name or "there"
    html = (f"Hi {first},<br><br>Thank you for being one of MyFund's Top Savers. 🏆<br><br>"
            "Here's your private link to share your Top Saver story. Choose the month you were a Top Saver "
            "and answer a few quick questions. It takes about 3 minutes.<br><br>"
            + _button(link, "Share My Top Saver Story")
            + "<br><br>This link works for 48 hours. If you didn't ask for it, you can ignore this email."
              "<br><br>— <b>MyFund</b>")

    def send():
        try:
            send_transactional_email(subject="Your MyFund Top Saver story link 🏆", message=html,
                                     recipient_list=[user.email], from_email=FROM)
        except Exception:
            logger.exception("Top Saver claim email failed for %s", user.email)
    _run_in_background(send)
    return reply


def _claim_user(token):
    try:
        value = signing.loads(token, salt=CLAIM_SALT, max_age=CLAIM_MAX_AGE)
        return CustomUser.objects.get(pk=value["user"], is_deleted=False)
    except (signing.BadSignature, signing.SignatureExpired, CustomUser.DoesNotExist, KeyError, TypeError):
        return None


@api_view(["GET", "POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def top_saver_claim_start(request):
    """GET ?token: their eligible months. POST {month, year}: open (or
    reuse) that month's interview and return its form token."""
    user = _claim_user(request.query_params.get("token", ""))
    if not user:
        return Response({"error": "This link is invalid or has expired. Request a new one on the Top Saver page."}, status=404)
    months = _eligible_months(user)
    if request.method == "GET":
        return Response({"first_name": user.first_name or "", "months": months})
    try:
        month, year = int(request.data.get("month")), int(request.data.get("year"))
    except (TypeError, ValueError):
        return Response({"error": "Choose a month."}, status=400)
    match = next((m for m in months if (m["month"], m["year"]) == (month, year)), None)
    if not match:
        return Response({"error": "Choose one of the months you were a Top Saver."}, status=400)
    recognition, _ = TopSaverRecognition.objects.get_or_create(
        user=user, month=month, year=year,
        # Claimed later from the landing page: interview only, no T-shirt.
        defaults={"rank": match["rank"], "first_time_winner": False},
    )
    return Response({"token": recognition_token(recognition)})


# ---- Public stories for the landing page ------------------------------------
def _public_photo(raw):
    """A profile_picture as a usable URL - same rules as the app's
    utils/imageUtils.js: stored paths live on ImageKit, old Koyeb-hosted
    files are gone."""
    raw = str(raw or "").strip()
    if raw.lower() in ("", "nan", "none", "null", "undefined") or "koyeb.app" in raw:
        return None
    if raw.startswith(("http://", "https://")):
        return raw
    if raw.startswith("/"):
        return f"https://ik.imagekit.io/myfundmobile{raw}"
    if "/" not in raw:
        return f"https://ik.imagekit.io/myfundmobile/profile_pictures/{raw}"
    if raw.startswith("profile_pictures/"):
        return f"https://ik.imagekit.io/myfundmobile/{raw}"
    return None


STORIES_CACHE_KEY = "topsaver:stories:v4"


def _public_name(user):
    last = (user.last_name or "").strip()
    return f"{(user.first_name or '').strip()} {last[:1] + '.' if last else ''}".strip() or "A MyFund saver"


@api_view(["GET"])
@authentication_classes([])
@permission_classes([AllowAny])
def top_saver_stories(request):
    """Featured stories (only with feature_consent) and recent Top 3 winners
    as first name + initial. Cached briefly; no contact details."""
    from django.core.cache import cache
    from .models import TopSaverHistory

    cached = cache.get(STORIES_CACHE_KEY)
    if cached:
        return Response(cached)
    stories = []
    rows = (TopSaverRecognition.objects.select_related("user").filter(status__in=["submitted", "closed"])
            .order_by("-year", "-month", "rank"))
    for rec in rows:
        answers = rec.answers or {}
        quote = str(answers.get("word_for_others") or "").strip()
        if answers.get("feature_consent") is not True or not quote:
            continue
        if rec.user.leaderboard_private:
            continue  # Private on the leaderboard: never named in public.
        photo = _public_photo(rec.user.profile_picture) or ""
        if rec.photo_path:
            photo = private_url(rec.photo_path) or photo
        stories.append({
            "name": _public_name(rec.user), "rank": rec.rank, "month": month_name(rec), "year": rec.year,
            "quote": quote[:400], "motivation": str(answers.get("motivation") or "")[:300],
            "photo": photo if photo.startswith("http") else None,
        })
        if len(stories) >= 12:
            break
    winners = []
    seen = set()
    now = timezone.now()
    for row in TopSaverHistory.objects.select_related("user").filter(rank__lte=3, user__isnull=False).order_by(
            "-year", "-month", "rank"):
        if (row.month, row.year) == (now.month, now.year):
            continue  # This month's board is still live.
        key = (row.month, row.year)
        if len(seen) >= 3 and key not in seen:
            break
        seen.add(key)
        # Same name and photo the in-app Top Savers board shows: a private
        # saver's nickname and animal avatar, never their name.
        month_label = datetime.date(row.year, row.month, 1).strftime("%B %Y")
        if row.user.leaderboard_private and row.user.leaderboard_alias_token:
            nickname, avatar = public_alias(row.user)
            winners.append({"name": nickname, "rank": row.rank, "month": month_label,
                            "photo": None, "anonymous": True, "avatar": avatar})
        else:
            winners.append({"name": _public_name(row.user), "rank": row.rank, "month": month_label,
                            "photo": _public_photo(row.user.profile_picture)})
    data = {"stories": stories, "recent_winners": winners,
            "total_top_savers": TopSaverHistory.objects.filter(rank__lte=3).values("user").distinct().count()}
    cache.set(STORIES_CACHE_KEY, data, 600)
    return Response(data)
