from unittest.mock import patch

from django.test import TestCase

from .models import CustomUser
from .tasks import broadcast_push_task


class BroadcastPushTaskTest(TestCase):
    def _user(self, email, **kw):
        return CustomUser.objects.create_user(
            email=email, password="x", first_name="T", last_name="U",
            phone_number=email[:11], **kw
        )

    @patch("authentication.utils.send_push_notification", create=True)
    def test_sends_to_active_users_and_skips_excluded_banned(self, push):
        push.return_value = {"sent": 1}
        a = self._user("a1@example.com")
        b = self._user("b2@example.com")
        banned = self._user("c3@example.com")
        banned.is_banned = True
        banned.save(update_fields=["is_banned"])
        out = broadcast_push_task("T", "M", "NEW_YEAR_2027", exclude_user_ids=[b.id])
        sent_to = {c.kwargs["user"].id for c in push.call_args_list}
        self.assertEqual(sent_to, {a.id})
        self.assertIn("users=1", out)

    @patch("authentication.utils.send_push_notification", create=True)
    def test_one_failure_does_not_stop_the_run(self, push):
        push.side_effect = [Exception("boom"), {"sent": 2}]
        self._user("d4@example.com")
        self._user("e5@example.com")
        out = broadcast_push_task("T", "M", "NEW_YEAR_2027")
        self.assertIn("users=1", out)
        self.assertIn("errors=1", out)
