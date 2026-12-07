from datetime import date
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from . import ambassador_leaders
from .models import AmbassadorAttendanceSubmission, AmbassadorCohort, CustomUser


@patch("authentication.views.send_transactional_email")
@patch("authentication.utils.send_push_notification")
class AmbassadorLeaderHubTest(TestCase):
    """Cohort leaders get a Leader Hub scoped to their own cohort."""

    def setUp(self):
        self.c3 = AmbassadorCohort.objects.create(cohort_number=3, start_date=date(2026, 4, 1), status="ended")
        self.c4 = AmbassadorCohort.objects.create(cohort_number=4, start_date=date(2026, 10, 1), status="active")
        n = iter(range(100))

        def user(email, cohort=None, referral=None):
            u = CustomUser.objects.create_user(
                email=email, password="x", first_name=email.split("@")[0].upper(), last_name="test",
                phone_number=f"0803900{next(n):04d}", is_ambassador=bool(cohort), referral=referral)
            u.ambassador_cohort = cohort
            u.save()
            return u

        self.lead = user("lead@example.com", self.c4)
        self.member = user("member@example.com", self.c4)
        self.other = user("other@example.com", self.c3)
        self.plain = user("plain@example.com")
        user("friend@example.com", referral=self.member)
        AmbassadorAttendanceSubmission.objects.create(
            user=self.lead, email=self.lead.email, takeaway="t", recommendation="r",
            month=date.today().strftime("%Y-%m"), week_key="2026-11-21")
        patcher = patch.dict(ambassador_leaders.LEADERS, {4: {self.lead.id: "secretary"}})
        patcher.start()
        self.addCleanup(patcher.stop)

    def get(self, user, url="/api/ambassador/leader/"):
        client = APIClient()
        client.force_authenticate(user)
        return client.get(url)

    def test_leader_sees_own_cohort_only(self, *_):
        res = self.get(self.lead)
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data["role"], "secretary")
        self.assertEqual(res.data["cohort"]["members"], 2)
        names = {a["name"] for a in res.data["ambassadors"]}
        self.assertEqual(names, {"Lead Test", "Member Test"})
        self.assertEqual(res.data["this_month"]["signups"], 1)
        self.assertEqual(res.data["last_meeting"]["names"], ["Lead Test"])
        self.assertEqual(res.data["team"][0]["is_you"], True)
        # Contacts yes (Secretary), money never.
        self.assertIn("email", res.data["ambassadors"][0])
        self.assertFalse({"balance", "savings", "wallet"} & set(res.data["ambassadors"][0]))

    def test_monthly_history_for_chips_and_trend(self, *_):
        data = self.get(self.lead).data
        keys = [m["key"] for m in data["monthly"]]
        self.assertEqual(keys[0], "2026-10")  # from the cohort's start
        self.assertEqual(keys, sorted(keys))
        current = data["monthly"][-1]
        self.assertTrue(current["in_progress"])
        self.assertEqual(current["key"], date.today().strftime("%Y-%m"))
        self.assertEqual({k: current[k] for k in data["this_month"]}, data["this_month"])
        self.assertFalse(any(m["in_progress"] for m in data["monthly"][:-1]))

    def test_hall_of_fame(self, *_):
        awards = {a["key"]: a for a in self.get(self.lead).data["hall_of_fame"]}
        self.assertEqual(list(awards)[:3], ["overall", "punctual", "improved"])
        self.assertEqual([w["name"] for w in awards["recruiter"]["winners"]], ["Member Test"])
        self.assertEqual(awards["recruiter"]["winners"][0]["value"], "1 sign-up")
        self.assertEqual([w["name"] for w in awards["punctual"]["winners"]], ["Lead Test"])
        self.assertEqual(awards["converter"]["winners"], [])  # nobody has 5 sign-ups
        self.assertEqual(awards["confirmed"]["winners"], [])  # nobody wins on 0

    def test_staff_accounts_cannot_win(self, *_):
        CustomUser.objects.filter(pk=self.member.pk).update(is_staff=True)
        awards = {a["key"]: a for a in self.get(self.lead).data["hall_of_fame"]}
        self.assertEqual(awards["recruiter"]["winners"], [])

    def test_non_leaders_are_refused(self, *_):
        for u in (self.member, self.other, self.plain):
            self.assertEqual(self.get(u).status_code, 403)

    def test_profile_flags_leaders_only(self, *_):
        self.assertEqual(self.get(self.lead, "/api/get-user-profile/").data["ambassador_leader"]["role"], "secretary")
        self.assertIsNone(self.get(self.member, "/api/get-user-profile/").data["ambassador_leader"])

    def test_leader_who_leaves_the_programme_loses_access(self, *_):
        self.lead.is_ambassador = False
        self.lead.save()
        self.assertEqual(self.get(self.lead).status_code, 403)

    def test_batch_label_and_upcoming_birthdays(self, *_):
        from datetime import timedelta
        from django.utils import timezone
        today = timezone.localdate()
        soon = today + timedelta(days=5)
        self.member.ambassador_batch = "B"
        self.member.date_of_birth = soon.replace(year=1998)
        self.member.save()
        res = self.get(self.lead)
        rows = {a["name"]: a for a in res.data["ambassadors"]}
        self.assertEqual(rows["Member Test"]["batch"], "B")
        self.assertEqual(rows["Lead Test"]["batch"], "A")
        self.assertEqual(res.data["batch_counts"], {"A": 1, "B": 1})
        # Lead has the unset 1900 default: no birthday shown.
        self.assertIsNone(rows["Lead Test"]["birthday"])
        self.assertEqual(res.data["birthdays_known"], 1)
        [b] = res.data["upcoming_birthdays"]
        self.assertEqual((b["name"], b["days_until"]), ("Member Test", 5))
        self.assertNotIn("1998", str(b))
        self.assertIn("photo", b)
        # Staff/admin accounts in the cohort are left out of birthdays.
        self.member.is_staff = True
        self.member.save()
        res = self.get(self.lead)
        self.assertEqual(res.data["upcoming_birthdays"], [])
        self.assertEqual(res.data["birthday_members"], 1)

    def test_next_birthday_handles_leap_day_and_wraparound(self, *_):
        nb = ambassador_leaders.next_birthday
        self.assertEqual(nb(date(2000, 2, 29), date(2026, 3, 1)), date(2027, 2, 28))
        self.assertEqual(nb(date(1990, 1, 2), date(2026, 12, 30)), date(2027, 1, 2))
        self.assertIsNone(nb(date(1900, 1, 1), date(2026, 12, 30)))


@patch("authentication.ambassador_application_views._run_in_background", lambda fn: fn())
@patch("authentication.utils.send_generic_email")
@patch("authentication.utils.send_push_notification")
class AmbassadorLeaderMessageTest(TestCase):
    """Lead/Co-Lead/Secretary email their own cohort; only the Lead pushes."""

    def setUp(self):
        from django.core.cache import cache
        cache.clear()
        c3 = AmbassadorCohort.objects.create(cohort_number=3, start_date=date(2026, 4, 1), status="ended")
        c4 = AmbassadorCohort.objects.create(cohort_number=4, start_date=date(2026, 10, 1), status="active")
        n = iter(range(100))

        def amb(email, cohort):
            u = CustomUser.objects.create_user(email=email, password="x", first_name=email[:4], last_name="T",
                                               phone_number=f"0803900{next(n):04d}", is_ambassador=True)
            u.ambassador_cohort = cohort
            u.save()
            return u

        self.lead, self.sec, self.growth = amb("lead@x.com", c4), amb("sec@x.com", c4), amb("grow@x.com", c4)
        self.member, self.outsider = amb("mem@x.com", c4), amb("out@x.com", c3)
        patcher = patch.dict(ambassador_leaders.LEADERS, {4: {self.lead.id: "lead", self.sec.id: "secretary",
                                                              self.growth.id: "growth_lead"}})
        patcher.start()
        self.addCleanup(patcher.stop)

    def send(self, user, **body):
        client = APIClient()
        client.force_authenticate(user)
        return client.post("/api/ambassador/leader/message/", body, format="json")

    def test_lead_can_push_and_email_own_cohort(self, push, email):
        r = self.send(self.lead, channel="push", user_ids=[self.member.id], message="Meeting at 7")
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(push.call_args.kwargs["user"], self.member)
        r = self.send(self.lead, channel="email", user_ids=[self.member.id], subject="Hi", message="Line1\nLine2")
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(email.call_args_list[-2].kwargs["recipient_list"], ["mem@x.com"])
        self.assertIn("Line1<br>Line2", email.call_args_list[-2].kwargs["message"])
        self.assertEqual(email.call_args_list[-1].kwargs["recipient_list"][0], "lead@x.com")  # sender's copy

    def test_secretary_emails_but_cannot_push(self, push, email):
        self.assertEqual(self.send(self.sec, channel="push", user_ids=[self.member.id], message="x").status_code, 403)
        self.assertEqual(self.send(self.sec, channel="email", user_ids=[self.member.id], subject="s",
                                   message="x").status_code, 200)

    def test_members_cannot_message_and_execs_cannot_push(self, push, email):
        self.assertEqual(self.send(self.member, channel="email", user_ids=[self.lead.id], subject="s",
                                   message="x").status_code, 403)
        self.assertEqual(self.send(self.growth, channel="push", user_ids=[self.member.id],
                                   message="x").status_code, 403)
        push.assert_not_called()
        email.assert_not_called()

    def test_cannot_message_outside_own_cohort(self, push, email):
        r = self.send(self.lead, channel="email", user_ids=[self.member.id, self.outsider.id], subject="s", message="x")
        self.assertEqual(r.status_code, 403)
        email.assert_not_called()

    def test_every_exec_role_sees_contacts(self, push, email):
        for role in ambassador_leaders.ROLE_ORDER:
            self.assertTrue(ambassador_leaders.permissions_for(role)["contacts"], role)
        client = APIClient()
        for u in (self.sec, self.growth):
            client.force_authenticate(u)
            row = client.get("/api/ambassador/leader/").data["ambassadors"][0]
            self.assertIn("email", row)
            self.assertIn("phone", row)
        client.force_authenticate(self.member)
        self.assertEqual(client.get("/api/ambassador/leader/").status_code, 403)

    def test_me_lead_can_follow_up(self, push, email):
        patcher = patch.dict(ambassador_leaders.LEADERS[4], {self.growth.id: "me_lead"})
        patcher.start()
        self.addCleanup(patcher.stop)
        client = APIClient()
        client.force_authenticate(self.growth)
        data = client.get("/api/ambassador/leader/").data
        self.assertEqual(data["can"], {"contacts": True, "email": True, "push": False})
        self.assertIn("phone", data["ambassadors"][0])
        self.assertEqual(len(data["hall_of_fame"]), 8)  # every leader sees the Hall of Fame
        self.assertEqual(self.send(self.growth, channel="email", user_ids=[self.member.id], subject="s",
                                   message="x").status_code, 200)
        self.assertEqual(self.send(self.growth, channel="push", user_ids=[self.member.id],
                                   message="x").status_code, 403)

    def test_daily_limit(self, push, email):
        for _ in range(ambassador_leaders.DAILY_MESSAGE_LIMIT):
            self.send(self.lead, channel="push", user_ids=[self.member.id], message="x")
        self.assertEqual(self.send(self.lead, channel="push", user_ids=[self.member.id], message="x").status_code, 429)


class ActivityStatusTest(TestCase):
    def test_rule(self):
        from .ambassador_leaders import activity_status as st
        row = lambda s, c=0, d=0: {"signups": s, "confirmed": c, "first_deposits": d}
        self.assertEqual(st(row(4), False), "active")
        self.assertEqual(st(row(0, 1, 1), False), "active")
        self.assertEqual(st(row(2), True), "active")
        self.assertEqual(st(row(2), False), "nudge")
        self.assertEqual(st(row(0), True), "nudge")
        self.assertEqual(st(row(0), False), "dormant")
