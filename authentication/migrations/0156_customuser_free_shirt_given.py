from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("authentication", "0155_merch_orders"),
    ]

    operations = [
        migrations.AddField(
            model_name="customuser",
            name="free_shirt_given",
            field=models.BooleanField(db_default=False, default=False),
        ),
    ]
