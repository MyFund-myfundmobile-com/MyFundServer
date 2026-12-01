from datetime import date, datetime
from decimal import Decimal

from django.test import TestCase
from django.utils import timezone

from .models import AmbassadorCohort, CustomUser, Transaction


def at(y, m, d, h=12):
    return timezone.make_aware(datetime(y, m, d, h))


class SignupWindowTest(TestCase):
    """From Dec 2026 a referral earns an ambassador points only when they
    confirm / first-deposit in their sign-up month or by the 7th of the next
    month. November 2026 and earlier stay as paid."""

    def setUp(self):
        cohort = AmbassadorCohort.objects.create(cohort_number=4, start_date=date(2026, 10, 1), status="active")
        self.n = iter(range(100))
        self.me = self.mk("me@example.com", is_ambassador=True)
        self.me.ambassador_cohort = cohort
        self.me.save()

    def mk(self, email, **extra):
        return CustomUser.objects.create_user(email=email, password="x", first_name="A", last_name="B",
                                              phone_number=f"0804200{next(self.n):04d}", **extra)

    def referral(self, email, joined, confirmed=None, deposit=None):
        u = self.mk(email, referral=self.me)
        fields = {"date_joined": joined}
        if confirmed:
            fields.update(referral_reward_granted=True, referral_reward_confirmed_at=confirmed)
        CustomUser.objects.filter(pk=u.pk).update(**fields)
        if deposit:
            t = Transaction.objects.create(user=u, transaction_type="credit", amount=Decimal("5000"),
                                           description="QuickSave", status="confirmed")
            Transaction.objects.filter(pk=t.pk).update(date=deposit)
        return u

    def test_rule(self):
        from .models import within_signup_window as ok
        self.assertTrue(ok(at(2026, 12, 2), at(2026, 12, 20)))  # same month
        self.assertTrue(ok(at(2026, 11, 30), at(2026, 12, 7, 23)))  # grace: up to the 7th
        self.assertFalse(ok(at(2026, 11, 30), at(2026, 12, 8, 1)))  # after the grace
        self.assertFalse(ok(at(2026, 10, 20), at(2026, 12, 3)))  # two months later
        self.assertTrue(ok(at(2026, 10, 12), at(2026, 11, 28)))  # November: left as paid

    def test_confirmed_counts(self):
        from .models import confirmed_referral_counts
        self.referral("grace@example.com", at(2026, 11, 16), confirmed=at(2026, 12, 1))
        self.referral("same@example.com", at(2026, 12, 2), confirmed=at(2026, 12, 20))
        self.referral("late@example.com", at(2026, 11, 10), confirmed=at(2026, 12, 10))
        self.referral("old@example.com", at(2026, 10, 20), confirmed=at(2026, 12, 3))
        self.referral("nov@example.com", at(2026, 10, 12), confirmed=at(2026, 11, 28))
        self.assertEqual(confirmed_referral_counts([self.me.id], "2026-12"), {self.me.id: 2})
        self.assertEqual(confirmed_referral_counts([self.me.id], "2026-11"), {self.me.id: 1})

    def test_first_deposit_counts(self):
        from .models import first_deposit_referral_counts
        self.referral("grace@example.com", at(2026, 11, 28), deposit=at(2026, 12, 5))
        self.referral("late@example.com", at(2026, 11, 5), deposit=at(2026, 12, 9))
        self.referral("nov@example.com", at(2026, 10, 26), deposit=at(2026, 11, 12))
        self.assertEqual(first_deposit_referral_counts([self.me.id], "2026-12", Decimal("1000")), {self.me.id: 1})
        self.assertEqual(first_deposit_referral_counts([self.me.id], "2026-11", Decimal("1000")), {self.me.id: 1})

    def test_leaderboard_query_matches(self):
        from .models import signup_window_q
        self.referral("grace@example.com", at(2026, 11, 16), confirmed=at(2026, 12, 1))
        self.referral("late@example.com", at(2026, 11, 10), confirmed=at(2026, 12, 10))
        emails = set(CustomUser.objects.filter(referral=self.me).filter(
            signup_window_q("referral_reward_confirmed_at")).values_list("email", flat=True))
        self.assertEqual(emails, {"grace@example.com"})
