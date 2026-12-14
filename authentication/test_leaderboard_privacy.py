import datetime
from decimal import Decimal
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from .leaderboard_privacy import alias_for
from .models import CustomUser, TopSaverHistory


class LeaderboardPrivacyTests(TestCase):
    def setUp(self):
        cache.clear()
        self.owner = CustomUser.objects.create_user(email="private@example.com", password="x", first_name="Ada", last_name="Saver", phone_number="08039993331", profile_picture="https://example.com/ada.jpg")
        self.viewer = CustomUser.objects.create_user(email="viewer@example.com", password="x", first_name="Other", last_name="User", phone_number="08039993332")
        now = timezone.now()
        self.month, self.year = now.month, now.year
        TopSaverHistory.objects.create(user=self.owner, month=self.month, year=self.year, rank=1, total_savings=Decimal("1000"))
        self.client = APIClient()

    def _board(self):
        with patch("authentication.views.update_top_savers"):
            return self.client.get("/api/top-savers/").data["top_savers"][0]

    def test_private_identity_on_current_and_past_boards_and_reversible(self):
        self.client.force_authenticate(self.owner)
        response = self.client.patch("/api/top-savers/privacy/", {"private": True}, format="json")
        self.assertEqual(response.status_code, 200)
        alias = response.data["nickname"]
        self.assertTrue(response.data["private"])
        self.assertTrue(response.data["avatar"]["emoji"])
        own = self._board()
        self.assertEqual(own["email"], self.owner.email)
        self.assertEqual(own["first_name"], alias)
        self.assertTrue(own["is_current_user"])
        self.client.force_authenticate(self.viewer)
        current = self._board()
        past = self.client.get(f"/api/top-savers/{self.month}/{self.year}/").data["past_top_savers"][0]
        for row in (current, past):
            self.assertEqual(row["first_name"], alias)
            self.assertTrue(row["anonymous"])
            self.assertEqual(row["avatar"], response.data["avatar"])
            self.assertNotEqual(row["id"], self.owner.pk)
            self.assertFalse(row.get("email"))
            self.assertFalse(row["profile_picture"])
            self.assertIsNone(row.get("kyc_status"))  # not approved: no tick
            self.assertNotIn(self.owner.email, str(row))
            self.assertNotIn("Ada", str(row))
        # Amounts stay: without a name they identify nobody.
        self.assertEqual(current["amount"], 1000.0)
        self.assertEqual(past["total_savings"], 1000.0)
        self.client.force_authenticate(self.owner)
        self.client.patch("/api/top-savers/privacy/", {"private": False}, format="json")
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.get(f"/api/top-savers/{self.month}/{self.year}/").data["past_top_savers"][0]["first_name"], "Ada")
        self.client.force_authenticate(self.owner)
        self.assertEqual(self.client.patch("/api/top-savers/privacy/", {"private": True}, format="json").data["nickname"], alias)

    def test_private_row_keeps_verified_tick(self):
        CustomUser.objects.filter(pk=self.owner.pk).update(kyc_status="approved")
        self.client.force_authenticate(self.owner)
        self.client.patch("/api/top-savers/privacy/", {"private": True}, format="json")
        self.client.force_authenticate(self.viewer)
        row = self._board()
        self.assertTrue(row["anonymous"])
        self.assertEqual(row["kyc_status"], "approved")

    def test_preview_and_shuffle_before_going_private(self):
        self.client.force_authenticate(self.owner)
        preview = self.client.get("/api/top-savers/privacy/").data
        self.assertFalse(preview["private"])
        self.assertEqual(self.client.get("/api/top-savers/privacy/").data["nickname"], preview["nickname"])
        token_before = CustomUser.objects.get(pk=self.owner.pk).leaderboard_alias_token
        shuffled = self.client.patch("/api/top-savers/privacy/", {"shuffle": True}, format="json").data
        self.assertFalse(shuffled["private"])  # shuffling alone never goes private
        self.assertNotEqual(CustomUser.objects.get(pk=self.owner.pk).leaderboard_alias_token, token_before)
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self._board()["first_name"], "Ada")
        self.client.force_authenticate(self.owner)
        saved = self.client.patch("/api/top-savers/privacy/", {"private": True}, format="json").data
        self.assertEqual(saved["nickname"], shuffled["nickname"])

    def test_generated_name_is_one_champion_word(self):
        name, avatar = alias_for("abc")
        self.assertEqual(len(name.split()), 1)
        self.assertFalse(any(ch.isdigit() for ch in name))
        self.assertTrue(avatar["emoji"])
        self.assertEqual(alias_for("abc"), (name, avatar))

    def test_own_username_shown_to_others_and_validated(self):
        self.client.force_authenticate(self.owner)
        url = "/api/top-savers/privacy/"
        for bad in ("ab", "has space", "MyFundAdmin", "ada", "x" * 21):
            response = self.client.patch(url, {"username": bad}, format="json")
            self.assertEqual(response.status_code, 400, bad)
            self.assertEqual(response.data["field"], "username")
        data = self.client.patch(url, {"username": "@SavingKing", "private": True}, format="json").data
        self.assertEqual(data["nickname"], "SavingKing")
        self.assertEqual(data["username"], "SavingKing")
        self.client.force_authenticate(self.viewer)
        self.assertEqual(self.client.patch(url, {"username": "savingking"}, format="json").status_code, 400)  # taken
        row = self._board()
        self.assertEqual(row["first_name"], "SavingKing")
        self.assertNotIn("Ada", str(row))
        # Clearing it goes back to the generated name.
        self.client.force_authenticate(self.owner)
        data = self.client.patch(url, {"username": ""}, format="json").data
        self.assertEqual(data["nickname"], data["suggested"])
        self.assertEqual(data["username"], "")

    def test_public_winners_feed_uses_nickname(self):
        last = (timezone.now().replace(day=1) - datetime.timedelta(days=1))
        TopSaverHistory.objects.create(user=self.owner, month=last.month, year=last.year, rank=1, total_savings=Decimal("500"))
        self.client.force_authenticate(self.owner)
        alias = self.client.patch("/api/top-savers/privacy/", {"private": True}, format="json").data["nickname"]
        self.client.force_authenticate(None)
        data = self.client.get("/api/top-saver/stories/").data
        winner = data["recent_winners"][0]
        self.assertEqual(winner["name"], alias)
        self.assertIsNone(winner["photo"])
        self.assertNotIn("Ada", str(data))

    def test_requires_authentication_and_valid_body(self):
        self.assertEqual(self.client.get("/api/top-savers/privacy/").status_code, 401)
        self.client.force_authenticate(self.owner)
        self.assertEqual(self.client.patch("/api/top-savers/privacy/", {"private": "false"}, format="json").status_code, 400)
        self.assertEqual(self.client.patch("/api/top-savers/privacy/", {}, format="json").status_code, 400)
