from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from .models import ActiveSaverInterview, CustomUser, TopSaverRecognition


class StoryFunnelTests(TestCase):
    def setUp(self):
        self.admin = CustomUser.objects.create_user(
            email="company@myfundmobile.com", password="x", phone_number="08032000000", is_staff=True)
        self.client = APIClient()
        self.client.force_authenticate(self.admin)
        self.n = 0

    def saver(self):
        self.n += 1
        return CustomUser.objects.create_user(email=f"s{self.n}@x.com", password="x",
                                              phone_number=f"0803200{self.n:04d}", first_name=f"S{self.n}")

    def story(self, month, status, answers=None):
        now = timezone.now()
        return ActiveSaverInterview.objects.create(
            user=self.saver(), month=month, year=2026, streak_months=3, status=status, answers=answers or {},
            started_at=now if status in ("started", "submitted") else None,
            submitted_at=now if status == "submitted" else None)

    def get(self, **params):
        return self.client.get("/api/admin/requests/", {"kind": "active_saver", **params})

    def test_funnel_stages_and_progress_order(self):
        # November: 4 invited, 2 started (one half-done, one nearly done), 1 submitted.
        self.story(11, "invited")
        half = self.story(11, "started", {"saving_for": "a", "impact": "b"})
        near = self.story(11, "started", {"saving_for": "a", "impact": "b", "live_interview": "No"})
        self.story(11, "submitted", {"saving_for": "a"})
        # October: 2 invited, 1 submitted.
        self.story(10, "invited")
        self.story(10, "submitted")

        res = self.get(stage="started", month="2026-11")
        self.assertEqual(res.status_code, 200)
        f = res.data["funnel"]
        self.assertEqual([m["key"] for m in f["months"]], ["2026-11", "2026-10"])
        cur = f["current"]
        self.assertEqual((cur["invited"], cur["started"], cur["submitted"]), (4, 3, 1))
        self.assertEqual((cur["started_pct"], cur["submitted_pct"]), (75, 25))
        self.assertEqual(cur["stages"], {"invited": 1, "started": 2, "submitted": 1, "closed": 0})
        self.assertEqual((f["previous"]["label"], f["previous"]["submitted_pct"]), ("Oct 2026", 50))
        ids = [r["id"] for r in res.data["results"]]
        self.assertEqual(ids, [near.id, half.id])  # closest to finishing first
        self.assertEqual(res.data["results"][0]["story_progress"], {"percent": 75, "done": 3, "total": 4})

        sub = self.get(stage="submitted", month="2026-11").data["results"]
        self.assertEqual(sub[0]["story_progress"]["percent"], 100)

    def test_defaults_to_newest_month_and_rejects_bad_stage(self):
        self.story(9, "invited")
        self.story(11, "invited")
        res = self.get(stage="invited")
        self.assertEqual(res.data["funnel"]["current"]["month"], "2026-11")
        self.assertEqual(res.data["count"], 1)
        self.assertEqual(self.get(stage="nope").status_code, 400)

    def test_top_saver_counts_delivery_steps(self):
        rec = TopSaverRecognition.objects.create(user=self.saver(), month=11, year=2026, rank=1, status="started",
                                                 first_time_winner=True, started_at=timezone.now(),
                                                 answers={"motivation": "x"}, shirt_size="M")
        res = self.client.get("/api/admin/requests/", {"kind": "top_saver", "stage": "started"})
        p = res.data["results"][0]["story_progress"]
        self.assertEqual((p["done"], p["total"]), (2, 9))
        self.assertEqual(res.data["funnel"]["current"]["started"], 1)

    def test_old_scopes_still_work(self):
        self.story(11, "started")
        self.assertEqual(self.get(scope="pending").data["count"], 1)
