import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('authentication', '0147_user_ambassador_batch'),
    ]

    operations = [
        migrations.CreateModel(
            name='OtherIncome',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('description', models.CharField(help_text='e.g. MTN grant, OCN tranche 2', max_length=200)),
                ('source', models.CharField(blank=True, help_text='Who paid it, e.g. MTN Foundation', max_length=120)),
                ('category', models.CharField(choices=[('grant', 'Grant'), ('prize', 'Prize / award'), ('other', 'Other income')], default='grant', max_length=20)),
                ('amount', models.DecimalField(decimal_places=2, max_digits=14)),
                ('date_received', models.DateField(help_text='Which day/month this income counts toward in the P&L.')),
                ('notes', models.TextField(blank=True, default='')),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('added_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='added_other_income', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'verbose_name_plural': 'other income',
                'ordering': ['-date_received', '-id'],
            },
        ),
    ]
