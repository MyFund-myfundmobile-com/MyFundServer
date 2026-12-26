from datetime import date
from decimal import Decimal
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from .models import CustomUser, DailyROIAccrual, ROITransaction
from .halal_models import HalalModeChange
from .utils import calculate_daily_roi


class HalalModeTests(TestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            email="h@example.com", password="x", first_name="Hal", last_name="B",
            phone_number="08055009999", savings=Decimal("365000"), investment=Decimal("365000"))
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def test_normal_user_accrues(self):
        total, s, i = calculate_daily_roi(self.user, date(2027, 1, 2))
        self.assertEqual((s, i), (Decimal("130.00"), Decimal("200.00")))

    @patch("authentication.utils.send_push_notification")
    def test_switch_on_stops_accrual_but_keeps_snapshot(self, push):
        res = self.client.post("/api/halal-mode/", {"enabled": True}, format="json")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["halal_mode"])
        self.user.refresh_from_db()
        total, s, i = calculate_daily_roi(self.user, date(2027, 1, 2))
        self.assertEqual(total, 0)
        row = DailyROIAccrual.objects.get(user=self.user, date=date(2027, 1, 2))
        self.assertEqual(row.savings_balance, Decimal("365000"))
        self.assertFalse(ROITransaction.objects.filter(user=self.user).exists())
        self.assertEqual(HalalModeChange.objects.filter(user=self.user, enabled=True).count(), 1)
        push.assert_called_once()

    @patch("authentication.utils.send_push_notification")
    def test_switch_off_and_validation(self, push):
        self.client.post("/api/halal-mode/", {"enabled": True}, format="json")
        self.client.post("/api/halal-mode/", {"enabled": True}, format="json")  # no-op
        self.assertEqual(HalalModeChange.objects.count(), 1)
        res = self.client.post("/api/halal-mode/", {"enabled": False}, format="json")
        self.assertFalse(res.json()["halal_mode"])
        self.assertIsNone(res.json()["halal_mode_since"])
        self.assertEqual(self.client.post("/api/halal-mode/", {"enabled": "yes"}, format="json").status_code, 400)
        self.user.refresh_from_db()
        self.assertGreater(calculate_daily_roi(self.user, date(2027, 1, 3))[0], 0)
