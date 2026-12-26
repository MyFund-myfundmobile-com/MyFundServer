"""Halal mode (v1, PiggyVest-style): an interest-off switch.

While on, no daily dividend accrues on savings or investment (see
CustomUser.calculate_daily_roi). Dividends already accrued before the
switch are kept and paid at the next quarterly payout as usual. Switching
takes effect from the next daily accrual.

GET  /api/halal-mode/            -> {halal_mode, halal_mode_since}
POST /api/halal-mode/ {enabled}  -> same, after switching
"""
from django.db import transaction
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .halal_models import HalalModeChange
from .models import CustomUser


def _state(user):
    return {"halal_mode": user.halal_mode, "halal_mode_since": user.halal_mode_since}


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def halal_mode(request):
    if request.method == "GET":
        return Response(_state(request.user))

    enabled = request.data.get("enabled")
    if not isinstance(enabled, bool):
        return Response({"detail": "enabled must be true or false."}, status=400)

    with transaction.atomic():
        user = CustomUser.objects.select_for_update().get(pk=request.user.pk)
        if user.halal_mode == enabled:
            return Response(_state(user))
        user.halal_mode = enabled
        user.halal_mode_since = timezone.now() if enabled else None
        user.save(update_fields=["halal_mode", "halal_mode_since"])
        HalalModeChange.objects.create(user=user, enabled=enabled)

    from .utils import send_push_notification

    if enabled:
        title, message = ("Halal mode is on ☪️",
                          "Hi {first_name}, from today your savings and investments won't earn interest. "
                          "Dividends you earned before today will still be paid at the next payout.")
    else:
        title, message = ("Halal mode is off",
                          "Hi {first_name}, your savings and investments will earn dividends again from today.")
    try:
        send_push_notification(user=user, title=title, message=message, data={"type": "halal_mode"})
    except Exception:
        pass
    return Response({**_state(user), "message": title})
