"""Pseudonymous identity for the savings leaderboard, not the user's account.

A private saver keeps their rank and amount; other savers see a one-word
champion name ("Lion", "Champion") or a username they chose, with an emoji
avatar, instead of their name and photo. The generated name comes from a
random token, never from anything about the person, and stays the same
across months until they shuffle it.
"""
import hashlib
import re
import uuid

from django.db import transaction
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import CustomUser

# (name, emoji): strong, winning names; the avatar matches the name.
CHAMPIONS = (
    ("Lion", "🦁"), ("Eagle", "🦅"), ("Tiger", "🐯"), ("Champion", "🏆"),
    ("Leader", "👑"), ("Panther", "🐆"), ("Wolf", "🐺"), ("Bear", "🐻"),
    ("Rhino", "🦏"), ("Shark", "🦈"), ("Stallion", "🐎"), ("Gorilla", "🦍"),
    ("Elephant", "🐘"), ("Dragon", "🐉"), ("Phoenix", "🔥"), ("Titan", "⚡"),
    ("Warrior", "🛡️"), ("Legend", "🌟"), ("Victor", "🏅"), ("Ace", "⭐"),
    ("Chief", "👑"), ("Hawk", "🦅"), ("Bull", "🐂"), ("Buffalo", "🦬"),
    ("Cheetah", "🐆"), ("Orca", "🐋"), ("Rocket", "🚀"), ("Mammoth", "🦣"),
    ("Falcon", "🦅"), ("Hero", "🦸"), ("Captain", "🎖️"), ("Giant", "🗿"),
)
AVATAR_COLORS = (
    "#4C28BC", "#7B61FF", "#E8590C", "#0CA678", "#1C7ED6", "#D6336C",
    "#F59F00", "#2B8A3E", "#AE3EC9", "#1098AD", "#C2255C", "#5F3DC4",
)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
# Would pass for MyFund staff or an official account.
RESERVED = ("myfund", "admin", "support", "official", "staff", "moderator", "customercare", "helpdesk")


def alias_for(token):
    """(generated name, avatar) for a leaderboard token."""
    digest = hashlib.sha256(str(token).encode()).digest()
    name, emoji = CHAMPIONS[digest[0] % len(CHAMPIONS)]
    return name, {"emoji": emoji, "color": AVATAR_COLORS[digest[1] % len(AVATAR_COLORS)]}


def public_alias(user):
    """(name, avatar) other savers see for a private saver: their chosen
    username if they set one, otherwise the generated name."""
    if not user.leaderboard_alias_token:
        return "Private Saver", {"emoji": "🙂", "color": AVATAR_COLORS[0]}
    name, avatar = alias_for(user.leaderboard_alias_token)
    return (user.leaderboard_username or name), avatar


def leaderboard_identity(user, viewer):
    """The identity fields of one leaderboard row, as `viewer` may see them."""
    own = viewer.pk == user.pk
    if not user.leaderboard_private:
        return {"id": user.pk, "first_name": user.first_name or "", "email": user.email or "",
                "profile_picture": user.profile_picture or "", "kyc_status": user.kyc_status,
                "anonymous": False}
    name, avatar = public_alias(user)
    other_id = str(user.leaderboard_alias_token) if user.leaderboard_alias_token else None
    return {"id": user.pk if own else other_id, "first_name": name,
            "email": user.email if own else "", "profile_picture": "",
            # Only the verified tick: whether KYC is approved, nothing more.
            "kyc_status": "approved" if user.kyc_status == "approved" else None,
            "anonymous": True, "avatar": avatar, "is_current_user": own}


def username_error(user, username):
    """Why `username` can't be used, or None."""
    if not USERNAME_RE.match(username):
        return "Use 3 to 20 letters, numbers or underscores, with no spaces."
    lowered = username.lower()
    if any(word in lowered for word in RESERVED):
        return "That username is reserved. Please pick another."
    own_names = {(user.first_name or "").strip().lower(), (user.last_name or "").strip().lower()}
    if lowered in own_names - {""}:
        return "That's your real name. Pick something that doesn't identify you."
    if CustomUser.objects.filter(leaderboard_username__iexact=username).exclude(pk=user.pk).exists():
        return "That username is taken. Try another."
    return None


def _state(user):
    suggested, avatar = alias_for(user.leaderboard_alias_token)
    nickname = user.leaderboard_username or suggested
    return {"private": user.leaderboard_private, "nickname": nickname, "avatar": avatar,
            "suggested": suggested, "username": user.leaderboard_username or "",
            # kept for the first build of the client
            "display_name": nickname if user.leaderboard_private else (user.first_name or "")}


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def leaderboard_privacy(request):
    """GET: the saver's setting plus the name they would get, for the preview.
    PATCH any of: {"private": bool} saves the choice; {"shuffle": true} draws a
    new generated name and avatar; {"username": "..."} sets their own
    username ("" goes back to the generated name)."""
    with transaction.atomic():
        user = CustomUser.objects.select_for_update().get(pk=request.user.pk)
        fields = []
        if request.method == "PATCH":
            private = request.data.get("private")
            shuffle = request.data.get("shuffle", False)
            username = request.data.get("username")
            if private is not None and not isinstance(private, bool):
                return Response({"detail": "private must be true or false."}, status=status.HTTP_400_BAD_REQUEST)
            if username is not None and not isinstance(username, str):
                return Response({"detail": "username must be text."}, status=status.HTTP_400_BAD_REQUEST)
            if not isinstance(shuffle, bool) or (private is None and not shuffle and username is None):
                return Response({"detail": "Send private, shuffle or username."}, status=status.HTTP_400_BAD_REQUEST)
            if username is not None:
                username = username.strip().lstrip("@")
                if username:
                    error = username_error(user, username)
                    if error:
                        return Response({"detail": error, "field": "username"}, status=status.HTTP_400_BAD_REQUEST)
                user.leaderboard_username = username or None
                fields.append("leaderboard_username")
            if shuffle:
                user.leaderboard_alias_token = uuid.uuid4()
                fields.append("leaderboard_alias_token")
            if private is not None:
                user.leaderboard_private = private
                fields.append("leaderboard_private")
        if not user.leaderboard_alias_token:
            user.leaderboard_alias_token = uuid.uuid4()
            fields.append("leaderboard_alias_token")
        if fields:
            user.save(update_fields=fields)
    if request.method == "PATCH":
        # The public stories feed names recent winners: rebuild it now.
        from django.core.cache import cache
        from .top_saver_views import STORIES_CACHE_KEY
        cache.delete(STORIES_CACHE_KEY)
    return Response(_state(user))
