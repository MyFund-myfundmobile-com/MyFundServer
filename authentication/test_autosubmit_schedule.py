from datetime import datetime
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.test import TestCase

from authentication.models import AmbassadorCohort, AmbassadorMonthlyReport, CustomUser
from authentication.tasks import autosubmit_missing_ambassador_reports_task

LAGOS = ZoneInfo("Africa/Lagos")


class AutosubmitScheduleTests(TestCase):
    """The beat range also fires on the 29th-31st; only the 1st (Lagos)
    may file reports, so late joiners don't get one for a month they
    weren't an ambassador in."""

    def setUp(self):
        cohort = AmbassadorCohort.objects.create(cohort_number=4, status="active")
        self.user = CustomUser.objects.create_user(
            email="amb@example.com", password="x", first_name="Ada", last_name="B",
            phone_number="08037009999", is_ambassador=True, ambassador_cohort=cohort)

    def run_at(self, dt):
        with patch("django.utils.timezone.now", return_value=dt), \
             patch("authentication.utils.notify_ambassador_report_autosubmitted"):
            with self.captureOnCommitCallbacks(execute=True):
                return autosubmit_missing_ambassador_reports_task()

    def test_late_month_run_files_nothing(self):
        # 00:05 WAT Nov 29 = the run that filed Taiwo's stray October report
        result = self.run_at(datetime(2026, 11, 29, 0, 5, tzinfo=LAGOS))
        self.assertIn("skipped", result)
        self.assertFalse(AmbassadorMonthlyReport.objects.exists())

    def test_first_of_month_files_previous_month(self):
        # 23:05 UTC Nov 30 = 00:05 WAT Dec 1
        result = self.run_at(datetime(2026, 11, 30, 23, 5, tzinfo=ZoneInfo("UTC")))
        self.assertEqual(result["month"], "2026-11")
        self.assertTrue(AmbassadorMonthlyReport.objects.filter(user=self.user, month="2026-11").exists())
