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


class FinanceMetricsTests(TestCase):
    def test_uses_recorded_daily_balances_and_counts_new_costs(self):
        from datetime import date, datetime, time
        from django.utils import timezone
        from .finance_metrics import calculate_finance_metrics
        from .models import DailyROIAccrual, Transaction

        u = CustomUser.objects.create_user(email="s@example.com", password="x", first_name="S", last_name="B",
                                           phone_number="08055009999", savings=Decimal("1000000"))
        # Two recorded days of ₦365,000 each in a finished month.
        for d in (date(2026, 3, 1), date(2026, 3, 2)):
            DailyROIAccrual.objects.create(user=u, date=d, savings_balance=Decimal("365000"), total_roi=Decimal("100"))
        tx = Transaction.objects.create(user=u, transaction_type="credit", status="confirmed",
                                        amount=Decimal("500"), description="Referral Reward")
        # Last day of the month must count (DateTimeField vs date bug).
        Transaction.objects.filter(pk=tx.pk).update(
            date=timezone.make_aware(datetime.combine(date(2026, 3, 31), time(18, 0))))
        r = calculate_finance_metrics("monthly", date(2026, 3, 15), save=False)
        # 31 days at the recorded average (₦365,000) x 18%/365 = ₦5,580, not today's ₦1m balance.
        self.assertEqual(r["float_gross_revenue"], Decimal("5580.00"))
        self.assertEqual(r["roi_payable_to_users"], Decimal("3100.00"))
        self.assertEqual(r["referral_reward_expense"], Decimal("500.00"))
        self.assertEqual(r["total_expenses"], Decimal("3600.00"))
        # Saving a snapshot ignores the breakdown-only keys.
        calculate_finance_metrics("monthly", date(2026, 3, 15), save=True)
