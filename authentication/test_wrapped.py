from datetime import date, datetime, time
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from authentication import wrapped
from authentication.models import CustomUser, DailyROIAccrual, TargetSavings, Transaction


def at(month, day, hour=12):
    return datetime.combine(date(2026, month, day), time(hour), tzinfo=wrapped.WAT)


class WrappedTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = CustomUser.objects.create(email="w1@example.test", phone_number="09011110001", first_name="ada lovelace")
        self.n = 0

    def credit(self, user, amount, when, description="QuickSave (Transfer)", credited_to="SAVINGS", **extra):
        self.n += 1
        tx = Transaction.objects.create(user=user, transaction_type="credit", status="confirmed", amount=amount,
                                        description=description, credited_to=credited_to, transaction_id=f"w-{self.n}", **extra)
        Transaction.objects.filter(pk=tx.pk).update(date=when)

    def test_counts_fresh_money_only(self):
        self.credit(self.user, 10_000, at(1, 8, 22))
        self.credit(self.user, 20_000, at(3, 12, 23), description="AutoSave (Daily)")
        self.credit(self.user, 5_000, at(3, 14), description="QuickInvest", credited_to="INVESTMENT")  # internal move
        self.credit(self.user, 7_000, at(4, 1), description="Wallet > Savings")  # internal move
        self.credit(self.user, 9_000, datetime(2025, 12, 31, 12, tzinfo=wrapped.WAT))  # last year
        DailyROIAccrual.objects.create(user=self.user, date=date(2026, 5, 1), total_roi=3000)
        DailyROIAccrual.objects.create(user=self.user, date=date(2026, 5, 2), total_roi=1600)

        s = wrapped.build_wrapped(self.user)["stats"]
        self.assertEqual(s["deposited"], 30_000)
        self.assertEqual(s["deposit_count"], 2)
        self.assertEqual(s["invested"], 5_000)
        self.assertEqual(s["months_saved"], [1, 3])
        self.assertEqual(s["roi"], 4600)
        self.assertEqual(s["roi_days"], 2)
        self.assertEqual(s["jollof_plates"], 3)
        self.assertEqual(s["time_of_day"], "late night")

    def test_personas(self):
        self.assertEqual(wrapped.build_wrapped(self.user)["persona"]["key"], "fresh")
        cache.clear()
        DailyROIAccrual.objects.create(user=self.user, date=date(2026, 2, 1), total_roi=50)
        self.assertEqual(wrapped.build_wrapped(self.user)["persona"]["key"], "grower")
        cache.clear()
        for m in (1, 2):
            TargetSavings.objects.create(user=self.user, name=f"t{m}", target_amount=1000, end_date=date(2027, 1, 1), category="JAPA")
        self.credit(self.user, 1000, at(2, 3))
        data = wrapped.build_wrapped(self.user)
        self.assertEqual(data["persona"]["key"], "goal_getter")
        self.assertEqual(data["stats"]["top_goal"]["label"], "Japa")
        self.assertEqual(data["first_name"], "Ada")

    def test_community_facts_hidden_when_base_is_small(self):
        facts = wrapped.community_facts()
        self.assertEqual(facts["goals"], [])
        self.assertNotIn("property_pct", facts)
        self.assertNotIn("busiest_day", facts)

    def test_share_story_hides_amounts_unless_chosen(self):
        self.credit(self.user, 250_000, at(6, 6))
        data = wrapped.build_wrapped(self.user)
        hidden = wrapped.share_story(data, "deposited", False)
        self.assertNotIn("₦", str(hidden))
        self.assertIn("₦250,000", wrapped.share_story(data, "deposited", True)["big"])
        self.assertIsNone(wrapped.share_story(data, "topsaver", True))

    def test_endpoints(self):
        api = APIClient()
        api.force_authenticate(self.user)
        with patch.object(wrapped, "OPENS", date(2000, 1, 1)), patch.object(wrapped, "CLOSES", date(2100, 1, 1)):
            self.assertTrue(api.get("/api/wrapped/").data["available"])
        with patch.object(wrapped, "OPENS", date(2100, 1, 1)):
            self.assertFalse(api.get("/api/wrapped/").data["available"])

        token = api.post("/api/wrapped/share-token/", {"show_amounts": False}, format="json").data["token"]
        public = APIClient()
        res = public.get(f"/api/wrapped/share/{token}/?card=persona")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["big"], "The Fresh Starter")
        self.assertEqual(public.get(f"/api/wrapped/share/{token}x/").status_code, 404)

    def test_only_successful_goals_count_as_completed(self):
        from authentication.models import TargetSavingsCompletion
        goals = [TargetSavings.objects.create(user=self.user, name=f"g{i}", target_amount=1000, end_date=date(2026, 6, 1), category="PHONE") for i in range(3)]
        for g, status in zip(goals, ("SUCCESS", "CANCELLED", "FAILED")):
            TargetSavingsCompletion.objects.create(user=self.user, target_savings=g, completed_amount=1000, total_amount=1000,
                                                   completed_date=date(2026, 6, 1), status=status)
        s = wrapped.build_wrapped(self.user)["stats"]
        self.assertEqual((s["targets_created"], s["targets_completed"]), (3, 1))
        self.assertEqual(wrapped.goals_line(s), "1 goal smashed 🎯")
        self.assertEqual(wrapped.goals_line({**s, "targets_completed": 3}), "All 3 goals completed 🎯")

    def test_steps_climb(self):
        CustomUser.objects.filter(pk=self.user.pk).update(savings=150_000)
        self.user.refresh_from_db()
        st = wrapped.build_wrapped(self.user)["stats"]["steps"]
        self.assertEqual((st["start"], st["now"], st["moved_up"]), (1, 3, True))
        self.assertEqual(wrapped.share_story(wrapped.build_wrapped(self.user), "steps", False)["big"], "Step 1 → 3")

    def test_steps_climb_not_claimed_when_start_is_uncertain(self):
        # Started the year with NGN 1M+ (step 5+); the January snapshot has no
        # wallet balance, so a step 7+ today might not be a climb.
        CustomUser.objects.filter(pk=self.user.pk).update(savings=1_200_000, wallet=200_000)
        self.user.refresh_from_db()
        DailyROIAccrual.objects.create(user=self.user, date=date(2026, 1, 2), savings_balance=1_100_000)
        st = wrapped.build_wrapped(self.user)["stats"]["steps"]
        self.assertEqual((st["start"], st["now"], st["moved_up"]), (5, 7, False))

    def test_closes_after_dec_31_lagos_time(self):
        from datetime import timezone as dt_tz
        last_minute = datetime(2026, 12, 31, 22, 59, tzinfo=dt_tz.utc)   # 11:59pm in Lagos
        new_year = datetime(2026, 12, 31, 23, 0, tzinfo=dt_tz.utc)       # midnight in Lagos
        with patch.object(wrapped.timezone, "now", return_value=last_minute):
            self.assertTrue(wrapped.is_open(self.user))
        with patch.object(wrapped.timezone, "now", return_value=new_year):
            self.assertFalse(wrapped.is_open(self.user))

    def test_event_invite_until_the_day(self):
        from datetime import timezone as dt_tz
        with patch.object(wrapped.timezone, "now", return_value=datetime(2026, 12, 3, 9, tzinfo=dt_tz.utc)):
            ev = wrapped.upcoming_event()
            self.assertEqual(ev["days_to_go"], 16)
            self.assertIn("Anchor University", wrapped.share_story(wrapped.build_wrapped(self.user), "event", False)["sub"])
        with patch.object(wrapped.timezone, "now", return_value=datetime(2026, 12, 19, 20, tzinfo=dt_tz.utc)):
            self.assertIsNotNone(wrapped.upcoming_event())  # still the 19th in Lagos
        with patch.object(wrapped.timezone, "now", return_value=datetime(2026, 12, 19, 23, 30, tzinfo=dt_tz.utc)):
            self.assertIsNone(wrapped.upcoming_event())  # 20th in Lagos
