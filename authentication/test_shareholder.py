import json
from decimal import Decimal
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from .models import CustomUser
from .shareholder_models import Shareholder, ShareholderAccessLog, ShareholderReport


class ShareholderAccessTests(TestCase):
    def setUp(self):
        n = iter(range(100))
        self.mk = lambda email, **extra: CustomUser.objects.create_user(
            email=email, password="x", first_name=email.split("@")[0].title(), last_name="B",
            phone_number=f"0805500{next(n):04d}", **extra)
        self.holder = self.mk("holder@example.com")
        Shareholder.objects.create(user=self.holder)
        self.saver = self.mk("saver@example.com", savings=Decimal("5000"), wallet=Decimal("123.45"))
        self.client = APIClient()

    def get(self, user, url):
        self.client.force_authenticate(user)
        return self.client.get(url)

    def test_shareholder_sees_dashboard_without_customer_data(self):
        res = self.get(self.holder, "/api/shareholder/dashboard/?period=quarterly")
        self.assertEqual(res.status_code, 200)
        body = json.dumps(res.json(), default=str)
        self.assertNotIn("saver@example.com", body)
        self.assertNotIn("123.45", body)  # no individual wallet
        self.assertEqual(res.json()["growth"]["total_users"], 2)
        self.assertIn("net_profit", res.json()["current"])
        self.assertEqual(ShareholderAccessLog.objects.filter(user=self.holder).count(), 1)

    def test_others_are_refused(self):
        staff = self.mk("ops@example.com", is_staff=True)
        for user in (self.saver, staff):
            for url in ("/api/shareholder/dashboard/", "/api/shareholder/reports/"):
                self.assertEqual(self.get(user, url).status_code, 403, (user.email, url))

    def test_switched_off_shareholder_loses_access(self):
        Shareholder.objects.filter(user=self.holder).update(is_active=False)
        self.assertEqual(self.get(self.holder, "/api/shareholder/dashboard/").status_code, 403)

    def test_shareholder_cannot_reach_admin_api(self):
        self.assertIn(self.get(self.holder, "/api/admin/finance-metrics/").status_code, (401, 403))

    def test_drafts_are_hidden(self):
        draft = ShareholderReport.objects.create(title="Draft Q4", category="financial")
        pub = ShareholderReport.objects.create(title="Dec update", category="performance", body="Hello")
        pub.publish()
        ids = [r["id"] for r in self.get(self.holder, "/api/shareholder/reports/").json()["results"]]
        self.assertEqual(ids, [pub.id])
        self.assertEqual(self.get(self.holder, f"/api/shareholder/reports/{draft.id}/").status_code, 404)
        self.assertEqual(self.get(self.holder, f"/api/shareholder/reports/{pub.id}/").json()["body"], "Hello")

    def test_profile_flag(self):
        with patch("authentication.ambassador_leaders.profile_payload", return_value=None):
            self.assertTrue(self.get(self.holder, "/api/get-user-profile/").json()["shareholder_access"])
            self.assertFalse(self.get(self.saver, "/api/get-user-profile/").json()["shareholder_access"])
