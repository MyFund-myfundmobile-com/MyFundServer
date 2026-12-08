from datetime import date
from decimal import Decimal
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from .models import CustomUser, OperatingExpense, OtherIncome, PayrollEntry, PayrollRun, Transaction

URL = "/api/admin/finance-report/"
TODAY = date(2026, 3, 15)


@patch("authentication.finance_report.timezone.localdate", return_value=TODAY)
class FinanceReportTests(TestCase):
    def setUp(self):
        self.founder = CustomUser.objects.create_user(
            email="company@myfundmobile.com", password="x", phone_number="08030000001", first_name="F", last_name="O", is_staff=True)
        self.staff = CustomUser.objects.create_user(
            email="staff@x.com", password="x", phone_number="08030000002", first_name="S", last_name="T", is_staff=True)
        saver = CustomUser.objects.create_user(email="s@x.com", password="x", phone_number="08030000003", first_name="Ada", last_name="B")
        CustomUser.objects.filter(pk=saver.pk).update(savings=Decimal("365000"), investment=Decimal("0"))

        def tx(day, **kw):
            t = Transaction.objects.create(user=saver, status="confirmed", **kw)
            Transaction.objects.filter(pk=t.pk).update(date=f"{day}T10:00:00Z")

        tx("2026-01-10", transaction_type="debit", amount=Decimal("10000"), service_charge=Decimal("500"),
           description="Withdrawal to Bank")
        tx("2026-02-05", transaction_type="credit", amount=Decimal("20000"), description="February Stipend")
        tx("2025-06-01", transaction_type="debit", amount=Decimal("1000"), service_charge=Decimal("50"),
           description="Withdrawal to Bank")
        OperatingExpense.objects.create(description="Koyeb", category="infrastructure",
                                        amount=Decimal("3000"), date_incurred=date(2026, 2, 1))
        run = PayrollRun.objects.create(month_label="Jan 2026")
        test_run = PayrollRun.objects.create(month_label="Test", is_test=True)
        p = PayrollEntry.objects.create(run=run, email="e@x.com", name="Emp", amount=Decimal("50000"), status="credited")
        t = PayrollEntry.objects.create(run=test_run, email="e@x.com", amount=Decimal("999"), status="credited")
        PayrollEntry.objects.filter(pk__in=[p.pk, t.pk]).update(created_at="2026-01-28T10:00:00Z")
        self.client = APIClient()

    def get(self, user, **params):
        self.client.force_authenticate(user)
        return self.client.get(URL, params)

    def test_only_founders(self, _):
        self.assertEqual(self.get(self.staff).status_code, 403)
        self.assertEqual(self.get(self.founder).status_code, 200)

    def test_year_report(self, _):
        r = self.get(self.founder, year=2026).data
        self.assertEqual(r["years"], [2026, 2025])
        income = {row["key"]: row for row in r["income"]}
        self.assertEqual(income["service"]["values"][0], "500.00")
        self.assertEqual(income["service"]["total"], "500.00")
        self.assertIsNone(income["service"]["values"][3])  # April is in the future
        expenses = {row["key"]: row for row in r["expenses"]}
        self.assertEqual(expenses["stipends"]["values"][1], "20000.00")
        self.assertEqual(expenses["payroll"]["total"], "50000.00")  # test run excluded
        self.assertEqual(expenses["opex_infrastructure"]["total"], "3000.00")
        self.assertNotIn("opex_marketing", expenses)  # empty categories hidden
        # March counts only 15 days of modelled float: 365000 * 18% / 365 * 15
        self.assertEqual(income["float"]["values"][2], "2700.00")
        self.assertEqual(r["label"], "2026")
        self.assertEqual(r["columns"][:2], ["Jan", "Feb"])
        self.assertEqual([c["label"] for c in r["by_column"] if c], ["Jan", "Feb", "Mar"])
        self.assertEqual([q["label"] for q in r["by_quarter"] if q], ["Q1 2026"])  # Q2-Q4 still ahead
        self.assertTrue(r["to_date"])
        self.assertEqual(r["ledger_count"], len(r["ledger"]))
        by_cat = {row["category"]: row for row in r["ledger"]}
        self.assertEqual(by_cat["Service charge"]["transaction"]["user_email"], "s@x.com")
        self.assertEqual(by_cat["Ambassador stipend"]["transaction"]["transaction_type"], "credit")
        self.assertNotIn("transaction", by_cat["Payroll"])
        self.assertNotIn("_tx", by_cat["Payroll"])
        self.assertEqual(r["ledger"][0]["date"] >= r["ledger"][-1]["date"], True)
        self.assertEqual(self.get(self.founder, year=2025).data["income"][0]["total"], "50.00")

    def test_unknown_year(self, _):
        self.assertEqual(self.get(self.founder, year=2019).status_code, 400)

    def test_exports(self, _):
        csv = self.get(self.founder, year=2026, export="pnl_csv")
        self.assertEqual(csv["Content-Type"], "text/csv")
        body = csv.content.decode("utf-8-sig")
        self.assertIn("Service charges", body)
        self.assertIn("Net profit", body)
        tx = self.get(self.founder, year=2026, export="transactions_csv").content.decode("utf-8-sig")
        self.assertIn("Withdrawal to Bank", tx)
        self.assertIn("-20000.00", tx)
        pdf = self.get(self.founder, year=2026, export="pdf")
        self.assertEqual(pdf["Content-Type"], "application/pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        self.assertEqual(self.get(self.founder, year=2026, export="xls").status_code, 400)

    def test_custom_ranges(self, _):
        r = self.get(self.founder, start="2025-01-01", end="2026-12-31").data
        self.assertEqual(r["label"], "2025 - 2026")
        self.assertEqual(r["column_unit"], "year")
        self.assertEqual(r["columns"], ["2025", "2026"])
        service = r["income"][0]
        self.assertEqual(service["values"], ["50.00", "500.00"])
        self.assertEqual(service["total"], "550.00")
        self.assertEqual(r["by_quarter"][1]["label"], "Q2 2025")

        q = self.get(self.founder, start="2026-01-01", end="2026-03-31").data
        self.assertEqual((q["label"], q["columns"]), ("Q1 2026", ["Jan", "Feb", "Mar"]))
        m = self.get(self.founder, start="2026-02-01", end="2026-02-28").data
        self.assertEqual(m["label"], "February 2026")
        self.assertEqual(m["expenses"][2]["total"], "20000.00")  # the February stipend
        self.assertEqual(self.get(self.founder, start="2026-03-01", end="2026-01-01").status_code, 400)
        self.assertEqual(self.get(self.founder, start="2021-01-01", end="2026-01-01").status_code, 400)
        pdf = self.get(self.founder, start="2025-01-01", end="2026-12-31", export="pdf")
        self.assertIn("2025_to_2026", pdf["Content-Disposition"])

    def test_grants_are_other_income_not_revenue(self, _):
        self.client.force_authenticate(self.founder)
        r = self.client.post(URL + "other-income/", {"description": "MTN grant", "source": "MTN", "amount": "3000000",
                                                    "date_received": "2026-02-10"}, format="json")
        self.assertEqual(r.status_code, 201)
        bad = self.client.post(URL + "other-income/", {"description": "x", "amount": "5", "date_received": "2027-01-01"},
                               format="json")
        self.assertEqual(bad.status_code, 400)  # future date
        self.client.force_authenticate(self.staff)
        self.assertEqual(self.client.post(URL + "other-income/", {}, format="json").status_code, 403)

        d = self.get(self.founder, year=2026).data
        self.assertEqual([x["key"] for x in d["income"]], ["service", "float"])  # revenue untouched
        self.assertEqual(d["other_income"][0]["label"], "Grants")
        self.assertEqual(d["other_income"][0]["values"][1], "3000000.00")
        t = d["totals"]
        self.assertEqual(t["other"], "3000000.00")
        self.assertEqual(Decimal(t["net"]), Decimal(t["operating"]) + Decimal("3000000"))
        feb = d["by_column"][1]
        self.assertEqual(Decimal(feb["net"]), Decimal(feb["operating"]) + Decimal("3000000"))
        grant = next(x for x in d["ledger"] if x.get("income_id"))
        self.assertEqual((grant["category"], grant["description"]), ("Grant", "MTN grant - MTN"))
        csv = self.get(self.founder, year=2026, export="pnl_csv").content.decode("utf-8-sig")
        self.assertIn("OTHER INCOME", csv)
        self.assertIn("Operating profit", csv)
        self.assertEqual(self.get(self.founder, year=2026, export="pdf").status_code, 200)

        # A 2022 grant extends the years you can pick.
        OtherIncome.objects.create(description="TEF", amount=Decimal("3000000"), date_received=date(2022, 6, 1))
        self.assertEqual(self.get(self.founder).data["years"][-1], 2022)

        self.client.force_authenticate(self.founder)
        self.assertEqual(self.client.delete(f"{URL}other-income/{grant['income_id']}/").status_code, 200)
        self.assertEqual(self.get(self.founder, year=2026).data["totals"]["other"], "0.00")
