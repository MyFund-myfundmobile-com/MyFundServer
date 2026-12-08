from decimal import Decimal
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from .models import AmbassadorMonthlyReport, CustomUser, PayrollEntry, PayrollRun


@patch("authentication.admin.send_push_notification")
@patch("authentication.admin.send_transactional_email")
class PayoutsTests(TestCase):
    def setUp(self):
        self.founder = CustomUser.objects.create_user(
            email="company@myfundmobile.com", password="x", phone_number="08031000001", is_staff=True)
        self.staff = CustomUser.objects.create_user(
            email="staff@x.com", password="x", phone_number="08031000002", is_staff=True)
        self.amb = CustomUser.objects.create_user(
            email="amb@x.com", password="x", phone_number="08031000003", first_name="Ada", last_name="B")
        self.amb2 = CustomUser.objects.create_user(
            email="amb2@x.com", password="x", phone_number="08031000004", first_name="Bo", last_name="C")
        self.active = AmbassadorMonthlyReport.objects.create(user=self.amb, month="2026-11", confirmed_approved=40)
        self.active.recalculate_points()
        self.active.save()
        self.done = AmbassadorMonthlyReport.objects.create(user=self.amb2, month="2026-11", status="approved",
                                                           stipend_paid=True)
        self.client = APIClient()

    def pay(self, user, ids):
        self.client.force_authenticate(user)
        return self.client.post("/api/admin/payouts/stipends/pay", {"report_ids": ids}, format="json")

    def test_founders_only(self, *_):
        self.assertEqual(self.pay(self.staff, [self.active.id]).status_code, 403)
        self.client.force_authenticate(self.staff)
        self.assertEqual(self.client.get("/api/admin/payouts/history").status_code, 403)

    def test_bulk_pay_once_and_skips_processed(self, email, push):
        amount = self.active.stipend_amount
        self.assertGreater(amount, 0)
        r = self.pay(self.founder, [self.active.id, self.done.id, 999999]).data
        by_id = {x["id"]: x for x in r["results"]}
        self.assertEqual(by_id[self.active.id]["status"], "paid")
        self.assertEqual(by_id[self.done.id]["status"], "already_processed")
        self.assertEqual(by_id[999999]["status"], "not_found")
        self.assertEqual(r["paid"], 1)
        self.active.refresh_from_db()
        self.assertTrue(self.active.stipend_paid)
        self.assertEqual(self.active.status, "approved")
        self.assertTrue(email.called or push.called)  # notifications sent after commit
        # A second tap pays nobody.
        again = self.pay(self.founder, [self.active.id]).data
        self.assertEqual((again["paid"], again["results"][0]["status"]), (0, "already_processed"))

    def test_bad_input(self, *_):
        self.assertEqual(self.pay(self.founder, []).status_code, 400)
        self.assertEqual(self.pay(self.founder, ["x"]).status_code, 400)

    def test_history(self, *_):
        run = PayrollRun.objects.create(month_label="November 2026")
        test_run = PayrollRun.objects.create(month_label="November 2026", is_test=True)
        PayrollEntry.objects.create(run=run, email="e@x.com", amount=Decimal("50000"), status="credited")
        PayrollEntry.objects.create(run=test_run, email="e@x.com", amount=Decimal("1"), status="credited")
        self.pay(self.founder, [self.active.id])
        self.client.force_authenticate(self.founder)
        h = self.client.get("/api/admin/payouts/history").data["data"]
        nov = h[0]
        self.assertEqual((nov["month"], nov["label"]), ("2026-11", "November 2026"))
        self.assertEqual(nov["salaries"], {"total": "50000.00", "people": 1})
        self.assertEqual(nov["stipends"]["people"], 1)
