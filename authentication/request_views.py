"""Founder-only approval queue; reuse the same operations as Django admin."""
import logging
from django.contrib import admin
from decimal import Decimal
from django.contrib.admin.models import LogEntry, CHANGE
from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Exists, OuterRef, Subquery, Q
from django.utils import timezone
from django.shortcuts import get_object_or_404
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, BasePermission
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, ValidationError
from .models import CustomUser, BankTransferRequest, InvestTransferRequest, WithdrawalsRequestToAdmin, Transaction, PhoneChangeRequest
from .models import ActiveSaverInterview, InfluencerApplication, TopSaverRecognition
from .merch_models import MerchOrder
from .utils import approve_quicksave_credit, approve_quickinvest_credit, process_scheduled_withdrawal

logger = logging.getLogger(__name__)

REQUEST_APPROVERS = {"tolulopeahmed@gmail.com", "janet.adegbenro@gmail.com", "company@myfundmobile.com"}


class CanApproveRequests(BasePermission):
    def has_permission(self, request, view):
        user = request.user
        return bool(user.is_authenticated and user.is_active and user.is_staff and user.email.lower() in REQUEST_APPROVERS)


# CX and Engagement staff work the "people" requests - Top Saver and Active
# Saver stories (they take the interviews, see top_saver_views._interview_team)
# and nudge unfinished ambassador / influencer applications. Money, KYC and
# phone-change requests, application decisions and the applicant CSV stay
# with REQUEST_APPROVERS.
STORY_TEAM_DEPARTMENTS = ("CX", "Engagement")
STORY_TEAM_KINDS = ("top_saver", "active_saver", "ambassador", "influencer_portal")


def is_story_team(user):
    from .models import Employee
    return bool(user.is_authenticated and user.is_active and user.is_staff and Employee.objects.filter(
        email__iexact=user.email, is_active=True, department__in=STORY_TEAM_DEPARTMENTS).exists())


class CanViewRequests(BasePermission):
    """Approvers see everything; the story team only STORY_TEAM_KINDS (each
    view narrows further with team_only())."""
    def has_permission(self, request, view):
        return CanApproveRequests().has_permission(request, view) or is_story_team(request.user)


def team_only(request):
    """True when this caller is story team rather than an approver."""
    return not CanApproveRequests().has_permission(request, None)


def team_view(results, counts):
    """What the story team sees: their kinds' counts, and no application
    decisions (an approver labels, sends, approves or rejects)."""
    for item in results:
        if item.get("kind") in APPLICATION_KINDS:
            item["actions"] = []
    return results, {kind: counts.get(kind, 0) for kind in STORY_TEAM_KINDS}


MODELS = {"influencer": InfluencerApplication,"top_saver": TopSaverRecognition, "active_saver": ActiveSaverInterview, "phone_change": PhoneChangeRequest, "quicksave": BankTransferRequest, "quickinvest": InvestTransferRequest, "kyc": CustomUser, "withdrawal": WithdrawalsRequestToAdmin, "merch": MerchOrder}


def queue(kind):
    if kind == "merch":
        return MerchOrder.objects.select_related("user").filter(status="preparing").order_by("-paid_at", "-pk")
    if kind in ("top_saver", "active_saver"):
        return MODELS[kind].objects.select_related("user").filter(status__in=["started", "invited"]).order_by("-updated_at")
    if kind == "influencer":
        return InfluencerApplication.objects.select_related("user").filter(status="pending").order_by("-created_at")
    if kind == "phone_change":
        return PhoneChangeRequest.objects.select_related("user").filter(status="verified").order_by("-created_at", "-pk")
    if kind == "kyc":
        return CustomUser.objects.filter(kyc_status="submitted").order_by("-updated_at", "-pk")
    qs = MODELS[kind].objects.select_related("user").filter(is_approved=False)
    if kind == "withdrawal":
        return qs.filter(is_processed=False, status="pending").order_by("-created_at", "-pk")
    # Abandoned/failed transfers must not remain actionable.
    pending = Transaction.objects.filter(status="pending", user_id=OuterRef("user_id"), transaction_id=OuterRef("transaction_id"))
    return qs.annotate(has_pending=Exists(pending)).filter(has_pending=True).order_by("-created_at", "-pk")


def resolved_queue(kind):
    if kind == "merch":
        return MerchOrder.objects.select_related("user").filter(
            status__in=["booked", "picked_up", "in_transit", "delivered", "cancelled"]).order_by("-paid_at", "-pk")
    if kind in ("top_saver", "active_saver"):
        return MODELS[kind].objects.select_related("user").filter(status__in=["submitted", "closed"]).order_by("-updated_at")
    if kind == "influencer":
        return InfluencerApplication.objects.select_related("user").exclude(status="pending").order_by("-created_at")
    if kind == "phone_change":
        return PhoneChangeRequest.objects.select_related("user").filter(status__in=["approved", "rejected"]).order_by("-created_at", "-pk")
    if kind == "kyc":
        return CustomUser.objects.filter(kyc_status__in=["approved", "rejected"]).order_by("-date_joined")
    qs = MODELS[kind].objects.select_related("user")
    if kind == "withdrawal":
        return qs.filter(Q(is_approved=True) | Q(is_processed=True) | ~Q(status="pending")).order_by("-created_at")
    linked = Transaction.objects.filter(user_id=OuterRef("user_id"), transaction_id=OuterRef("transaction_id")).order_by("-pk")
    return qs.annotate(linked_status=Subquery(linked.values("status")[:1])).filter(Q(is_approved=True) | Q(linked_status__in=["confirmed", "abandoned", "failed", "cancelled"])).order_by("-created_at")


def serialize(obj, kind, request):
    user = obj if kind == "kyc" else obj.user
    def image(field):
        value = getattr(user, field, None)
        if not value:
            return None
        # Some historical uploads store an absolute ImageKit URL inside
        # an ImageField; storage.url otherwise prefixes it with /media/.
        name = str(value)
        if name.startswith(("https://", "http://")):
            return name
        return request.build_absolute_uri(value.url if hasattr(value, "url") else name)
    data = {"id": obj.pk, "kind": kind, "name": f"{user.first_name} {user.last_name}".strip(), "email": user.email, "phone": user.phone_number, "avatar": image("profile_picture"), "created_at": user.updated_at if kind == "kyc" else obj.created_at}
    if kind == "merch":
        data.update(
            created_at=obj.paid_at or obj.created_at, amount=str(obj.total),
            variant=obj.get_variant_display(), size=obj.size, quantity=obj.quantity,
            free_label=obj.get_free_reason_display() if obj.free_reason else "",
            shirt_total=str(obj.shirt_total), delivery_fee=str(obj.delivery_fee),
            recipient_name=obj.recipient_name, recipient_phone=obj.recipient_phone, address=obj.address,
            courier_name=obj.courier_name, tracking_url=obj.tracking_url,
            status=obj.status, status_label=obj.get_status_display(),
            actions=["book_courier", "cancel_refund"] if obj.status == "preparing" else [],
        )
        return data
    if kind in ("top_saver", "active_saver"):
        from .story_funnel import progress
        data["story_progress"] = progress(obj, kind)
    if kind == "active_saver":
        from .active_saver_views import serialize_request
        return serialize_request(obj, data)
    if kind == "top_saver":
        from .top_saver_views import QUESTIONS, private_url
        answers = obj.answers or {}
        responses = [{"label": q["label"], "value": f"{answers[q['key']]} / 5" if q["type"] == "rating" else str(answers[q["key"]])}
                     for q in QUESTIONS if q["key"] in answers]
        data.update(rank=obj.rank, month=obj.month, year=obj.year, first_time_winner=obj.first_time_winner,
                    leaderboard_private=obj.user.leaderboard_private,
                    shirt_size=obj.shirt_size, delivery_address=obj.delivery_address, delivery_phone=obj.delivery_phone,
                    delivery_cost_acknowledged=obj.delivery_cost_acknowledged, responses=responses,
                    video=bool(obj.video_path), video_url=private_url(obj.video_path), photo_url=private_url(obj.photo_path),
                    reminder_count=obj.reminder_count, last_reminded_at=obj.last_reminded_at,
                    wants_live_interview=answers.get("live_interview") == "Yes",
                    live_interview_contact=answers.get("live_interview_contact", ""),
                    status=obj.status, status_label=dict(TopSaverRecognition.STATUS).get(obj.status, obj.status.title()),
                    actions=(["remind", "invite_video", "close"] if obj.status in {"invited", "started"}
                             else ["invite_video", "close"] if obj.status == "submitted" else []))
        return data
    if kind == "influencer":
        data.update(monthly_content=obj.monthly_content, monthly_signups=obj.monthly_signups, monthly_savers=obj.monthly_savers, social_links=obj.social_links, plan=obj.plan, status=obj.status, status_label=obj.status.title(), actions=["approve", "reject"] if obj.status == "pending" else [])
        return data
    if kind == "kyc":
        data.update(identification_type=user.identification_type, id_document=image("id_upload"), address=user.address, date_of_birth=user.date_of_birth, actions=["approve", "reject"])
    elif kind == "phone_change":
        data.update(old_phone=obj.old_phone, new_phone=obj.new_phone, verified_at=obj.verified_at, actions=["approve", "reject"])
    else:
        data.update(amount=str(obj.amount), transaction_id=obj.transaction_id, actions=["approve", "abandon"])
    if kind == "withdrawal":
        data.update(total_amount=str(obj.total_amount), charge_amount=str(obj.charge_amount), charge_percentage=str(obj.charge_percentage), source_account=obj.source_account, bank=obj.target_bank, account_number=obj.target_account_number, account_name=obj.target_account_name, withdrawal_type=obj.withdrawal_type, scheduled_date=obj.scheduled_processing_date, actions=(["force_credit_wallet"] if obj.scheduled_processing_date and obj.scheduled_processing_date > timezone.localdate() else ["credit_wallet"]) if obj.withdrawal_type == "scheduled" else ["confirm_paid"])
    if kind == "kyc":
        status = "pending" if user.kyc_status == "submitted" else user.kyc_status
    elif kind == "phone_change":
        status = "pending" if obj.status == "verified" else obj.status
    elif kind == "withdrawal":
        status = "completed" if obj.is_approved or obj.is_processed else obj.status
    elif obj.is_approved:
        status = "approved"
    else:
        linked = Transaction.objects.filter(user=user, transaction_id=obj.transaction_id).order_by("-pk").values_list("status", flat=True).first()
        status = "approved" if linked == "confirmed" else linked or "pending"
    data.update(status=status, status_label=status.replace("_", " ").title())
    if status != "pending":
        data["actions"] = []
    return data


# ---- MyFund Ambassador applications (read-only review + CSV export) ------
# Not part of MODELS: there's no approve/reject here (selection happens
# separately), and applicants may not have a MyFund account at all.
AMBASSADOR_RESOLVED = ["shortlisted", "accepted", "rejected"]
# Request kinds backed by the web application engine, by programme.
APPLICATION_KINDS = {"ambassador": "ambassador", "influencer_portal": "influencer"}


def ambassador_queue(scope, programme="ambassador"):
    from .models import AmbassadorApplication
    qs = AmbassadorApplication.objects.select_related("user", "intake").filter(intake__programme=programme)
    if scope == "pending":
        return qs.filter(status="submitted")
    if scope == "resolved":
        return qs.filter(status__in=AMBASSADOR_RESOLVED)
    return qs  # "all" includes drafts (applications still in progress)


def ambassador_responses(app):
    """[(label, text)] for every answered question, in form order."""
    from .ambassador_application_schema import steps_for, visible
    rows = []
    for step in steps_for(app.intake.programme):
        for field in step["fields"]:
            value = app.answers.get(field["key"])
            if not visible(field, app.answers) or value in (None, "", []):
                continue
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            elif isinstance(value, bool):
                value = "Yes" if value else "No"
            rows.append((field["label"], str(value)))
    return rows


def serialize_ambassador(app):
    name = str(app.answers.get("full_name") or "").strip() or (app.user.full_name if app.user_id else "") or app.email
    if app.status == "draft":
        status, label = "draft", f"In progress · {app.progress}%"
    elif app.status == "submitted":
        status, label = "pending", "Submitted"
    else:
        status, label = app.status, dict(app.STATUS).get(app.status, app.status.title())
    return {
        "id": str(app.pk), "kind": "influencer_portal" if app.intake.programme == "influencer" else "ambassador", "name": name, "email": app.email,
        "phone": app.answers.get("phone") or (app.user.phone_number if app.user_id else ""),
        "avatar": None, "created_at": app.submitted_at or app.created_at,
        "started_at": app.created_at, "submitted_at": app.submitted_at, "progress": app.progress,
        "location": app.answers.get("location") or "", "is_member": bool(app.user_id),
        "intake": app.intake.title, "video": app.answers.get("video_link") or ("Uploaded video" if app.video_path else ""),
        "responses": [{"label": label_, "value": value} for label_, value in ambassador_responses(app)],
        "status": status, "status_label": label,
        # Influencer Portal applications are approved/rejected; ambassador
        # ones are sorted Qualified / Maybe / Unqualified, then sent
        # (ambassador_decisions.py).
        "actions": (["approve", "reject"] if app.status == "submitted" else []) if app.intake.programme == "influencer"
        else (["label", "send"] if app.status in ("submitted", "shortlisted") else []),
        **(ambassador_review(app) if app.intake.programme == "ambassador" else {}),
        **(draft_reminder(app) if app.status == "draft" else {}),
    }


def draft_reminder(app):
    from .ambassador_decisions import reminder_block
    return {"reminder": {
        "blocked": reminder_block(app), "count": app.reminder_count,
        "last_at": app.last_reminded_at, "consented": app.reminder_consent,
    }}


def ambassador_review(app):
    from .ambassador_decisions import suggestion_for
    if app.status == "draft":
        return {}
    return {
        "review_label": app.review_label, "decision_sent_label": app.decision_sent_label,
        "decision_sent_at": app.decision_sent_at, "suggestion": suggestion_for(app),
    }


def decide_influencer_application(app, action, reason):
    """Approve (switch on influencer access) or reject a submitted Influencer
    Portal application, then tell the applicant by push and email."""
    from .utils import send_push_notification, send_transactional_email

    if app.status != "submitted" or action not in ("approve", "reject"):
        raise ValidationError("This application is not awaiting that action.")
    if action == "reject" and not reason:
        raise ValidationError("Enter a rejection reason.")
    user = app.user or CustomUser.objects.filter(email__iexact=app.email, is_deleted=False).first()
    if action == "approve" and not user:
        raise ValidationError(
            f"No MyFund account uses {app.email}. Ask them to sign up with that email first, then approve.")

    app.status = "accepted" if action == "approve" else "rejected"
    app.save(update_fields=["status"])
    if action == "approve":
        user.is_influencer = True
        user.save(update_fields=["is_influencer"])
        if not app.user_id:
            app.user = user
            app.save(update_fields=["user"])

    name = (user.first_name if user else "") or str(app.answers.get("full_name") or "").split(" ")[0] or "there"
    if action == "approve":
        subject = "Welcome to the MyFund Influencer Programme! 🎉"
        message = (
            f"Hi {name},<br><br>"
            "Congratulations! Your application to the <b>MyFund Influencer Programme</b> has been <b>approved</b>.<br><br>"
            "Your <b>Influencer Portal</b> is now active. Log in to the MyFund app to see your referral link, "
            "track your sign-ups and savers, and submit your monthly report.<br><br>"
            "We can't wait to see what you create. Welcome aboard! 💜"
        )
        push_title, push_message = (
            "You're a MyFund Influencer! 🎉",
            f"Congratulations {name}, your application was approved. Open the app to access your Influencer Portal.",
        )
    else:
        subject = "Your MyFund Influencer Programme application"
        message = (
            f"Hi {name},<br><br>"
            "Thank you for applying to the MyFund Influencer Programme. After reviewing your application, "
            "we're not able to offer you a place at this time.<br><br>"
            f"<b>Feedback:</b> {reason}<br><br>"
            "You're welcome to apply again in future. Thank you for being part of MyFund! 💜"
        )
        push_title, push_message = (
            "Update on your Influencer application",
            "We've reviewed your MyFund Influencer Programme application. Check your email for details.",
        )

    def notify():
        try:
            send_transactional_email(subject=subject, message=message, recipient_list=[app.email],
                                     from_email="MyFund <info@myfundmobile.com>")
        except Exception:
            logger.exception("Influencer decision email failed for %s", app.email)
        if user:
            try:
                send_push_notification(user=user, title=push_title, message=push_message, notif_type="SYSTEM",
                                       data={"type": "INFLUENCER_APPLICATION", "status": app.status})
            except Exception:
                logger.exception("Influencer decision push failed for %s", app.email)
    transaction.on_commit(notify)


def request_counts():
    counts = {key: queue(key).count() for key in MODELS}
    for kind, programme in APPLICATION_KINDS.items():
        counts[kind] = ambassador_queue("pending", programme).count()
    return counts


def search_requests(qs, request_kind, term):
    """Admin Requests search: name, email, phone, or transaction reference."""
    term = (term or "").strip()
    if not term:
        return qs
    words = term.split()
    if request_kind == "kyc":
        prefix = ""
    elif request_kind in APPLICATION_KINDS:
        match = Q(email__icontains=term) | Q(user__email__icontains=term)
        for word in words:
            match |= Q(user__first_name__icontains=word) | Q(user__last_name__icontains=word)
        return qs.filter(match)
    else:
        prefix = "user__"
    match = Q(**{f"{prefix}email__icontains": term}) | Q(**{f"{prefix}phone_number__icontains": term})
    name = Q()
    for word in words:  # "ada obi" matches first + last name
        name &= Q(**{f"{prefix}first_name__icontains": word}) | Q(**{f"{prefix}last_name__icontains": word})
    match |= name
    if request_kind in {"quicksave", "quickinvest", "withdrawal"}:
        match |= Q(transaction_id__icontains=term)
    if request_kind == "phone_change":
        match |= Q(new_phone__icontains=term) | Q(old_phone__icontains=term)
    return qs.filter(match)


def ambassador_list(request, scope, sort, offset, programme="ambassador"):
    qs = ambassador_queue(scope, programme).order_by("created_at" if sort == "oldest" else "-created_at")
    qs = search_requests(qs, "ambassador", request.query_params.get("q"))
    everything = ambassador_queue("all", programme)
    if sort == "score" and programme == "ambassador":
        # Best match first (the persona score); a cohort's applications fit
        # comfortably in memory.
        from .ambassador_decisions import suggestion_for
        page = sorted(qs, key=lambda app: -suggestion_for(app)["score"])[offset:offset + 20]
    else:
        page = qs[offset:offset + 20]
    return Response({
        "results": [serialize_ambassador(app) for app in page],
        "count": qs.count(),
        "counts": request_counts(),
        "summary": {"started": everything.count(), "completed": everything.filter(submitted_at__isnull=False).count(),
                    "members": everything.filter(user__isnull=False).count()},
    })


@api_view(["GET"])
@permission_classes([CanViewRequests])
def requests_list(request):
    kind = request.query_params.get("kind", "quicksave")
    if kind not in MODELS and kind != "all" and kind not in APPLICATION_KINDS:
        raise ValidationError("Invalid request type.")
    team = team_only(request)
    if team and kind not in STORY_TEAM_KINDS:
        raise PermissionDenied("Your team can open Top Saver, Active Saver, Ambassador and Influencer requests.")
    response = _requests_list(request, kind)
    if team:
        response.data["results"], response.data["counts"] = team_view(response.data["results"], response.data["counts"])
    return response


def _requests_list(request, kind):
    try:
        offset = max(0, int(request.query_params.get("offset", 0)))
    except ValueError:
        raise ValidationError("Invalid offset.")
    scope = request.query_params.get("scope", "pending")
    if scope not in ["all", "pending", "resolved"]:
        raise ValidationError("Invalid request scope.")
    sort = request.query_params.get("sort", "newest")
    if sort not in ["newest", "oldest", "amount_high", "amount_low", "score"]:
        raise ValidationError("Invalid request sort.")
    # Withdrawal filter (mobile admin Requests "Filter" menu): scheduled,
    # immediate, or scheduled withdrawals due today/overdue. Any other
    # request type has no withdrawal type, so it's excluded while set.
    withdrawal_filter = request.query_params.get("withdrawal_filter", "")
    if withdrawal_filter not in ["", "scheduled", "immediate", "due"]:
        raise ValidationError("Invalid withdrawal filter.")
    if kind in APPLICATION_KINDS:
        return ambassador_list(request, scope, sort, offset, APPLICATION_KINDS[kind])

    def filtered(qs, request_kind):
        qs = search_requests(qs, request_kind, request.query_params.get("q"))
        if not withdrawal_filter:
            return qs
        if request_kind != "withdrawal":
            return qs.none()
        if withdrawal_filter == "due":
            return qs.filter(withdrawal_type="scheduled", scheduled_processing_date__lte=timezone.localdate())
        return qs.filter(withdrawal_type=withdrawal_filter)
    stage = request.query_params.get("stage", "")
    if stage and kind in ("top_saver", "active_saver"):
        # Story chips: one cohort month, one stage tab, plus the funnel.
        from .story_funnel import STAGES, STORY_KINDS, funnel, parse_month, progress
        if stage not in STAGES:
            raise ValidationError("Invalid story stage.")
        info = funnel(kind, parse_month(request.query_params.get("month")))
        if not info["current"]:
            return Response({"results": [], "count": 0, "counts": request_counts(), "funnel": info})
        year, month = parse_month(info["current"]["month"])
        qs = filtered(STORY_KINDS[kind].objects.select_related("user").filter(year=year, month=month, status=stage), kind)
        if stage == "started":
            # Closest to finishing first, so they get nudged first.
            rows = sorted(qs[:500], key=lambda obj: (-progress(obj, kind)["percent"], -obj.updated_at.timestamp()))
            page = rows[offset:offset + 20]
            total = len(rows)
        else:
            qs = qs.order_by("-submitted_at" if stage == "submitted" else "-updated_at", "-pk")
            page, total = qs[offset:offset + 20], qs.count()
        return Response({"results": [serialize(obj, kind, request) for obj in page], "count": total,
                         "counts": request_counts(), "funnel": info})
    def ordered(qs, request_kind):
        date_field = "updated_at" if request_kind == "kyc" else "created_at"
        if sort.startswith("amount") and request_kind not in {"kyc", "phone_change", "influencer", "top_saver", "active_saver", "merch"}:
            return qs.order_by("-amount" if sort == "amount_high" else "amount", "-" + date_field, "-pk")
        return qs.order_by(date_field if sort == "oldest" else "-" + date_field, "pk" if sort == "oldest" else "-pk")
    if kind == "all":
        results = []
        total = 0
        for request_kind, model in MODELS.items():
            if scope == "all":
                qs = model.objects.filter(Q(pk__in=queue(request_kind).values("pk")) | Q(pk__in=resolved_queue(request_kind).values("pk")))
            else:
                qs = resolved_queue(request_kind) if scope == "resolved" else queue(request_kind)
            qs = filtered(qs, request_kind)
            total += qs.count()
            qs = ordered(qs, request_kind)
            if request_kind != "kyc":
                qs = qs.select_related("user")
            results.extend(serialize(obj, request_kind, request) for obj in qs[:offset + 20])
        results.sort(key=lambda item: (item["created_at"], item["kind"], item["id"]), reverse=sort != "oldest")
        if sort.startswith("amount"):
            # Stable sorting keeps newest first for equal amounts; KYC has no amount.
            results.sort(key=lambda item: (item["kind"] in {"kyc", "phone_change", "influencer"}, -Decimal(item.get("amount", "0")) if sort == "amount_high" else Decimal(item.get("amount", "0"))))
        return Response({"results": results[offset:offset + 20], "count": total, "counts": request_counts()})
    qs = resolved_queue(kind) if scope == "resolved" else queue(kind)
    if scope == "all":
        # Include only actual submitted requests, not users without KYC submissions.
        pending_ids = queue(kind).values("pk")
        resolved_ids = resolved_queue(kind).values("pk")
        qs = MODELS[kind].objects.filter(Q(pk__in=pending_ids) | Q(pk__in=resolved_ids))
        qs = qs.order_by("-updated_at", "-pk") if kind == "kyc" else qs.select_related("user").order_by("-created_at", "-pk")
    qs = filtered(qs, kind)
    if request.query_params.get("request_id"):
        qs = qs.filter(pk=request.query_params["request_id"])
    if request.query_params.get("transaction_id") and kind not in {"kyc", "phone_change", "influencer"}:
        qs = qs.filter(transaction_id=request.query_params["transaction_id"])
    qs = ordered(qs, kind)
    return Response({"results": [serialize(obj, kind, request) for obj in qs[offset:offset + 20]], "count": qs.count(), "counts": request_counts()})


@api_view(["POST"])
@permission_classes([CanViewRequests])
def remind_application_drafts(request, programme):
    """Send one controlled reminder to every eligible unfinished intake draft.

    Eligibility remains in ambassador_decisions.reminder_block so the bulk and
    one-person actions can never drift apart.  The response explicitly says
    how many were skipped rather than pretending every draft was emailed.
    """
    if programme not in ("ambassador", "influencer"):
        raise ValidationError("Invalid application programme.")
    from .models import AmbassadorApplication
    from .ambassador_decisions import reminder_block, send_draft_reminder

    drafts = list(AmbassadorApplication.objects.select_related("intake", "user").filter(
        intake__programme=programme, status="draft"
    ).order_by("created_at"))
    sent = failed = 0
    skipped = []
    for app in drafts:
        block = reminder_block(app)
        if block:
            skipped.append({"email": app.email, "reason": block})
            continue
        try:
            send_draft_reminder(app)
            sent += 1
        except Exception:
            logger.exception("Bulk %s application reminder failed for %s", programme, app.email)
            failed += 1
    return Response({
        "programme": programme, "drafts": len(drafts), "sent": sent,
        "skipped": len(skipped), "failed": failed,
    })


class ActionMessages:
    """Collect ModelAdmin messages without requiring browser sessions."""
    def add(self, *args, **kwargs):
        pass

    def update(self, response):
        return []


@api_view(["POST"])
@permission_classes([CanViewRequests])
def request_action(request, kind, pk):
    if team_only(request) and not (kind in ("top_saver", "active_saver")
                                   or (kind in APPLICATION_KINDS and request.data.get("action") == "remind")):
        raise PermissionDenied("Only Tolulope and Janet can do that.")
    if kind == "top_saver":
        from .top_saver_views import top_saver_follow_up
        with transaction.atomic():
            obj = get_object_or_404(TopSaverRecognition.objects.select_for_update(of=("self",)).select_related("user"), pk=pk)
            top_saver_follow_up(obj, request.data.get("action"))
        return Response(serialize(obj, kind, request))
    if kind == "active_saver":
        from .active_saver_views import follow_up
        with transaction.atomic():
            obj = get_object_or_404(ActiveSaverInterview.objects.select_for_update(of=("self",)).select_related("user"), pk=pk)
            follow_up(obj, request.data.get("action"))
        return Response(serialize(obj, kind, request))
    if kind in APPLICATION_KINDS and request.data.get("action") == "remind":
        from .ambassador_decisions import send_draft_reminder
        from .models import AmbassadorApplication
        app = get_object_or_404(AmbassadorApplication.objects.select_related("user", "intake"),
                                pk=pk, intake__programme=APPLICATION_KINDS[kind])
        send_draft_reminder(app)
        return Response(serialize_ambassador(app))
    if kind == "influencer_portal":
        from .models import AmbassadorApplication
        with transaction.atomic():
            app = get_object_or_404(AmbassadorApplication.objects.select_for_update(of=("self",)).select_related("user", "intake"),
                                    pk=pk, intake__programme="influencer")
            decide_influencer_application(app, request.data.get("action"), str(request.data.get("reason", "")).strip())
        return Response(serialize_ambassador(app))
    if kind == "ambassador":
        from .ambassador_decisions import send_decision, set_label
        from .models import AmbassadorApplication
        with transaction.atomic():
            app = get_object_or_404(AmbassadorApplication.objects.select_for_update(of=("self",)).select_related("user", "intake"),
                                    pk=pk, intake__programme="ambassador")
            action = request.data.get("action")
            if action not in ("label", "send"):
                raise ValidationError("Choose label or send.")
            if request.data.get("label") or action == "label":
                set_label(app, request.data.get("label"))
            if action == "send":
                send_decision(app)
        return Response(serialize_ambassador(app))
    if kind not in MODELS:
        raise ValidationError("Invalid request type.")
    action = request.data.get("action")
    if kind == "merch":
        from .merch import MerchError, book_courier, cancel_and_refund
        order = get_object_or_404(MerchOrder.objects.select_related("user"), pk=pk)
        reason = str(request.data.get("reason", "")).strip()
        try:
            if action == "book_courier":
                with transaction.atomic():
                    order = MerchOrder.objects.select_for_update().select_related("user").get(pk=pk)
                    book_courier(order)
            elif action == "cancel_refund":
                if not reason:
                    raise ValidationError("Enter a reason for cancelling.")
                order = cancel_and_refund(order, reason)
            else:
                raise ValidationError("Choose Book rider or Cancel and refund.")
        except MerchError as exc:
            raise ValidationError(str(exc))
        LogEntry.objects.log_action(user_id=request.user.pk, content_type_id=ContentType.objects.get_for_model(order).pk,
                                    object_id=str(order.pk), object_repr=str(order)[:200], action_flag=CHANGE,
                                    change_message=f"Mobile requests: {action}" + (f" — {reason}" if reason else ""))
        return Response({"message": "Request addressed successfully."})
    with transaction.atomic():
        obj = get_object_or_404(MODELS[kind].objects.select_for_update(), pk=pk)
        user = obj if kind == "kyc" else obj.user
        if kind == "influencer":
            if obj.status != 'pending' or action not in ('approve', 'reject'):
                raise ValidationError('This application is not awaiting that action.')
            reason = str(request.data.get('reason', '')).strip()
            if action == 'reject' and not reason:
                raise ValidationError('Enter a rejection reason.')
            obj.status = 'approved' if action == 'approve' else 'rejected'
            obj.review_reason = reason
            obj.reviewed_at = timezone.now()
            obj.save()
            if action == 'approve':
                user.is_influencer = True
                user.save(update_fields=['is_influencer'])
        elif kind == "kyc":
            if obj.kyc_status != "submitted":
                raise ValidationError("This KYC request has already been reviewed.")
            if action not in {"approve", "reject"}:
                raise ValidationError("Choose approve or reject.")
            reason = str(request.data.get("reason", "")).strip()
            if action == "reject" and not reason:
                raise ValidationError("Enter a rejection reason.")
            obj.kyc_rejection_reason = reason
            # Registered admin handler is the source of truth for status,
            # timestamps and user email/push notifications.
            admin.site._registry[CustomUser].process_kyc_transition(obj, "approved" if action == "approve" else "rejected")
        elif kind == "phone_change":
            if obj.status != "verified":
                raise ValidationError("This phone change is not awaiting approval.")
            if action == "approve":
                from .services.phone_change import approve_phone_change
                try:
                    approve_phone_change(obj.pk, request.user)
                except ValueError as exc:
                    raise ValidationError(str(exc))
            elif action == "reject":
                reason = str(request.data.get("reason", "")).strip()
                if not reason:
                    raise ValidationError("Enter a rejection reason.")
                obj.status = "rejected"
                obj.save(update_fields=["status"])
                from .services.phone_change import _notify
                transaction.on_commit(lambda: _notify(user, "Phone change rejected", reason))
            else:
                raise ValidationError("Choose approve or reject.")
        elif kind in {"quicksave", "quickinvest"}:
            if obj.is_approved:
                raise ValidationError("This transfer has already been approved.")
            if action == "approve":
                helper = approve_quicksave_credit if kind == "quicksave" else approve_quickinvest_credit
                ok, message = helper(user=user, amount=obj.amount, transaction_id=obj.transaction_id, source="BANK_TRANSFER")
                if not ok:
                    raise ValidationError(message)
                obj.is_approved = True
                obj.save(update_fields=["is_approved"])
            elif action == "abandon":
                tx = Transaction.objects.select_for_update().filter(user=user, transaction_id=obj.transaction_id, status="pending").first()
                if not tx:
                    raise ValidationError("No pending transaction remains.")
                tx.status = "abandoned"
                tx.save(update_fields=["status"])
            else:
                raise ValidationError("Invalid transfer action.")
        else:
            if obj.is_approved or obj.is_processed or obj.status != "pending":
                raise ValidationError("This withdrawal is no longer pending.")
            if action in {"credit_wallet", "force_credit_wallet"} and obj.withdrawal_type == "scheduled":
                reason = request.data.get("reason", "")
                if action == "force_credit_wallet":
                    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 1000:
                        raise ValidationError("Enter a reason for early wallet credit (up to 1000 characters).")
                    reason = reason.strip()
                    if not obj.scheduled_processing_date:
                        raise ValidationError("Scheduled withdrawal has no processing date. Review it first.")
                if action == "credit_wallet" and (not obj.scheduled_processing_date or obj.scheduled_processing_date > timezone.localdate()):
                    raise ValidationError("Scheduled withdrawal is not due yet.")
                result = process_scheduled_withdrawal(obj, triggered_by="mobile_admin_early" if action == "force_credit_wallet" else "mobile_admin")
                obj.refresh_from_db()
                if not obj.is_processed or obj.status != "completed":
                    raise ValidationError("Withdrawal could not be credited.")
            elif action == "confirm_paid" and obj.withdrawal_type == "immediate":
                if request.data.get("bank_payment_confirmed") is not True:
                    raise ValidationError("Confirm that the bank payout has already been made.")
                raw_request = request._request
                raw_request._messages = ActionMessages()
                admin.site._registry[WithdrawalsRequestToAdmin].approve_withdrawal(raw_request, WithdrawalsRequestToAdmin.objects.filter(pk=obj.pk))
                obj.refresh_from_db()
                if not obj.is_approved or obj.status != "completed":
                    raise ValidationError("Could not confirm this withdrawal. Review its transaction record.")
            else:
                raise ValidationError("Invalid withdrawal action.")
        LogEntry.objects.log_action(user_id=request.user.pk, content_type_id=ContentType.objects.get_for_model(obj).pk, object_id=str(obj.pk), object_repr=str(obj)[:200], action_flag=CHANGE, change_message=f"Mobile requests: {action}" + (f" — {reason}" if (kind == "phone_change" and action == "reject") or action == "force_credit_wallet" else ""))
    return Response({"message": "Request addressed successfully."})


AMBASSADOR_EXPORT_SALT = "ambassador-applications-export"


@api_view(["POST"])
@permission_classes([CanApproveRequests])
def ambassador_export_link(request):
    """Short-lived (10 min) link the phone opens in its browser to download
    the CSV - the browser can't send the app's auth header itself."""
    from django.core import signing
    from django.urls import reverse
    programme = request.data.get("programme", "ambassador")
    if programme not in APPLICATION_KINDS.values():
        raise ValidationError("Invalid programme.")
    token = signing.dumps({"u": request.user.pk, "p": programme}, salt=AMBASSADOR_EXPORT_SALT)
    return Response({"url": request.build_absolute_uri(reverse("admin_ambassador_export")) + "?token=" + token})


@api_view(["GET"])
@authentication_classes([])
@permission_classes([AllowAny])
def ambassador_export(request):
    import csv
    from django.core import signing
    from django.http import HttpResponse
    from .ambassador_application_schema import steps_for
    try:
        payload = signing.loads(request.query_params.get("token", ""), salt=AMBASSADOR_EXPORT_SALT, max_age=600)
        user = CustomUser.objects.get(pk=payload["u"], is_active=True, is_staff=True)
        programme = payload.get("p", "ambassador")
    except Exception:
        return HttpResponse("This download link has expired. Request a new one from the app.", status=403, content_type="text/plain")
    if user.email.lower() not in REQUEST_APPROVERS:
        return HttpResponse("Not allowed.", status=403, content_type="text/plain")
    fields = [f for step in steps_for(programme) for f in step["fields"]]
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="myfund-{programme}-applications-{timezone.now():%Y-%m-%d}.csv"'
    response.write("\ufeff")  # BOM so Excel opens Naira signs/accents correctly
    writer = csv.writer(response)
    writer.writerow(["Status", "Progress %", "Started", "Submitted", "Intake", "Application email", "MyFund user", "Uploaded video"]
                    + [f["label"] for f in fields])
    for app in ambassador_queue("all", programme).order_by("created_at"):
        def cell(field):
            value = app.answers.get(field["key"])
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            elif isinstance(value, bool):
                value = "Yes" if value else "No"
            value = "" if value is None else str(value)
            # Applicant-typed text: stop spreadsheets running it as a formula.
            return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
        writer.writerow([
            dict(app.STATUS).get(app.status, app.status), app.progress,
            f"{app.created_at:%Y-%m-%d %H:%M}", f"{app.submitted_at:%Y-%m-%d %H:%M}" if app.submitted_at else "",
            app.intake.title, app.email, "Yes" if app.user_id else "No", "Yes" if app.video_path else "No",
        ] + [cell(f) for f in fields])
    return response
