from unittest import mock

from django.test import TestCase
from rest_framework.test import APIClient

from .models import ActiveSaverInterview, BankTransferRequest, CustomUser, Employee


class StoryTeamRequestsTests(TestCase):
    """CX / Engagement staff get the story chips, not money or decisions."""

    def setUp(self):
        self.cx = CustomUser.objects.create_user(email="cx@x.com", password="x", phone_number="08031000001", is_staff=True)
        Employee.objects.create(name="CX", email="CX@x.com", monthly_amount=1, department="CX")
        self.saver = CustomUser.objects.create_user(email="s@x.com", password="x", phone_number="08031000002")
        self.story = ActiveSaverInterview.objects.create(user=self.saver, month=11, year=2026, streak_months=3, status="started")
        self.client = APIClient()
        self.client.force_authenticate(self.cx)

    def test_cx_sees_story_chips_only(self):
        res = self.client.get("/api/admin/requests/", {"kind": "active_saver", "stage": "started"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual([r["id"] for r in res.data["results"]], [self.story.id])
        self.assertEqual(set(res.data["counts"]), {"top_saver", "active_saver", "ambassador", "influencer_portal"})
        for kind in ("quicksave", "withdrawal", "kyc", "phone_change", "all"):
            self.assertEqual(self.client.get("/api/admin/requests/", {"kind": kind}).status_code, 403, kind)

    def test_cx_can_follow_up_story_but_not_approve_money(self):
        with mock.patch("authentication.active_saver_views.follow_up") as follow_up:
            res = self.client.post(f"/api/admin/requests/active_saver/{self.story.id}/action/", {"action": "remind"}, format="json")
        self.assertEqual(res.status_code, 200)
        follow_up.assert_called_once()
        transfer = BankTransferRequest.objects.create(user=self.saver, amount=1000, transaction_id="T1")
        res = self.client.post(f"/api/admin/requests/quicksave/{transfer.id}/action/", {"action": "approve"}, format="json")
        self.assertEqual(res.status_code, 403)
        transfer.refresh_from_db()
        self.assertFalse(transfer.is_approved)

    def test_cx_cannot_decide_applications_or_export(self):
        res = self.client.post("/api/admin/requests/influencer_portal/00000000-0000-0000-0000-000000000000/action/",
                               {"action": "approve"}, format="json")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(self.client.post("/api/admin/requests/ambassador/export-link/", {}, format="json").status_code, 403)

    def test_staff_outside_cx_and_engagement_and_former_cx_are_refused(self):
        Employee.objects.filter(email__iexact="cx@x.com").update(department="Property")
        self.assertEqual(self.client.get("/api/admin/requests/", {"kind": "active_saver"}).status_code, 403)
        Employee.objects.filter(email__iexact="cx@x.com").update(department="CX", is_active=False)
        self.assertEqual(self.client.get("/api/admin/requests/", {"kind": "active_saver"}).status_code, 403)

    def test_engagement_has_the_same_access(self):
        Employee.objects.filter(email__iexact="cx@x.com").update(department="Engagement")
        self.assertEqual(self.client.get("/api/admin/requests/", {"kind": "top_saver"}).status_code, 200)
