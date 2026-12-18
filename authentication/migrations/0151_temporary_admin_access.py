from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("authentication", "0150_merge_leaderboard_bank_alerts"),
    ]

    operations = [
        migrations.CreateModel(
            name="TemporaryAdminAccess",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("access_type", models.CharField(choices=[("users_lookup", "Users lookup (read-only)")], max_length=40)),
                ("expires_at", models.DateTimeField(db_index=True)),
                ("granted_at", models.DateTimeField(auto_now_add=True)),
                ("granted_by", models.EmailField(blank=True, max_length=254)),
                ("user", models.ForeignKey(on_delete=models.deletion.CASCADE, related_name="temporary_admin_accesses", to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.AddConstraint(
            model_name="temporaryadminaccess",
            constraint=models.UniqueConstraint(fields=("user", "access_type"), name="one_temporary_admin_access_per_scope"),
        ),
    ]
