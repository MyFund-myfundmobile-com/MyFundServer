from datetime import datetime, timezone

from django.db import migrations


EMAIL = "atokoosetaiwo@gmail.com"
# 23:59:59 WAT on 19 December 2026 = 22:59:59 UTC.
EXPIRES_AT = datetime(2026, 12, 19, 22, 59, 59, tzinfo=timezone.utc)


def grant_users_lookup_access(apps, schema_editor):
    User = apps.get_model("authentication", "CustomUser")
    TemporaryAdminAccess = apps.get_model("authentication", "TemporaryAdminAccess")
    user = User.objects.filter(email__iexact=EMAIL).first()
    if user is None:
        return
    TemporaryAdminAccess.objects.update_or_create(
        user=user,
        access_type="users_lookup",
        defaults={
            "expires_at": EXPIRES_AT,
            "granted_by": "tolulopeahmed@gmail.com",
        },
    )


class Migration(migrations.Migration):

    dependencies = [("authentication", "0151_temporary_admin_access")]

    operations = [migrations.RunPython(grant_users_lookup_access, migrations.RunPython.noop)]
