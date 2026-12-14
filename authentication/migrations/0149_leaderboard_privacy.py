from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("authentication", "0148_other_income"),
    ]
    operations = [
        migrations.AddField(model_name="customuser", name="leaderboard_private", field=models.BooleanField(db_default=False, default=False)),
        migrations.AddField(model_name="customuser", name="leaderboard_alias_token", field=models.UUIDField(blank=True, editable=False, null=True, unique=True)),
        migrations.AddField(model_name="customuser", name="leaderboard_username", field=models.CharField(blank=True, max_length=20, null=True, unique=True)),
    ]
