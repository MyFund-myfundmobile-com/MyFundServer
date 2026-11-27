from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('authentication', '0146_birthday_greeting'),
    ]

    operations = [
        migrations.AddField(
            model_name='customuser',
            name='ambassador_batch',
            field=models.CharField(blank=True, choices=[('A', 'Batch A'), ('B', 'Batch B')], default='', max_length=1),
        ),
    ]
