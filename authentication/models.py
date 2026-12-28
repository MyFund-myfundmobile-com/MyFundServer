from django.db import models
from django.contrib.auth.models import (
    AbstractBaseUser,
    BaseUserManager,
    PermissionsMixin,
)
from django.utils import timezone
import random
import string
from django.conf import settings
from django.core.mail import send_mail
from django.urls import reverse
from django.template.loader import render_to_string
from django.core.mail import EmailMultiAlternatives
from django.utils.html import strip_tags
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from django.db.models import Sum
from django.contrib.auth.hashers import make_password, check_password
from django.db import transaction
import logging
from django.db.models import F, Q, Exists, OuterRef

logger = logging.getLogger(__name__)


def default_notification_preferences():
    return {
        "transaction_credits": True,
        "transaction_debits": True,
        "system_messages": True,
        "admin_messages": True,
        "pending_transactions": True,
    }


class CustomUserQuerySet(models.QuerySet):
    """
    Reusable ambassador-referral segments (Ambassador Cohort 4 outreach,
    2026-09, and any future campaign that needs the same split) - kept as
    queryset methods rather than inline filters in a one-off script so
    they can't drift out of sync between campaigns. Both are read-only:
    they don't touch is_ambassador or ambassador_cohort, only read them.

    "Ever been an ambassador" deliberately checks ambassador_cohort, not
    just is_ambassador - a former ambassador whose status was later
    revoked keeps their AmbassadorCohort record (see AmbassadorCohort's
    docstring: cohort is additive, independent metadata that isn't
    cleared on revoke), so ambassador_cohort__isnull is the field that
    actually distinguishes "never was one" from "was one, not anymore".
    """

    def _with_has_referred(self):
        referred_exists = self.model.objects.filter(
            is_deleted=False, referral=OuterRef("pk"),
        )
        return self.annotate(has_referred_anyone=Exists(referred_exists))

    def ever_ambassador(self):
        """Anyone currently an ambassador or assigned a historical cohort."""
        return self.filter(Q(is_ambassador=True) | Q(ambassador_cohort__isnull=False))

    def users_referred_never_ambassador(self):
        """Segment A: referred >=1 person, never an ambassador (current or historical)."""
        return self._with_has_referred().filter(has_referred_anyone=True).exclude(
            pk__in=self.model.objects.ever_ambassador().values("pk")
        )

    def users_referred_and_ambassador(self):
        """Segment B: referred >=1 person AND is/was ever an ambassador."""
        return self.ever_ambassador()._with_has_referred().filter(has_referred_anyone=True)


class CustomUserManager(BaseUserManager.from_queryset(CustomUserQuerySet)):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError("The Email field must be set")
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        user.date_joined = timezone.now()

        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        return self.create_user(email, password, **extra_fields)


import uuid
from datetime import date
from decimal import Decimal
from django.core.exceptions import ValidationError


# Titles a referral reward row has had over time. 2025 signups were created
# as "Referral Reward . . ." - without it here those rows weren't found, so
# their referrals could never be confirmed however much the referred user
# saved. A row found by any of these is renamed "Referral Reward" when it's
# confirmed (see _confirm_referral_rewards_locked).
REFERRAL_REWARD_DESCRIPTIONS = ["Referral Reward", "Referral Reward (Pending)", "Referral Reward . . ."]


class CustomUser(AbstractBaseUser, PermissionsMixin):
    first_name = models.CharField(max_length=30)
    last_name = models.CharField(max_length=30)
    email = models.EmailField(unique=True)
    phone_number = models.CharField(max_length=15, unique=True)
    referral_reward_granted = models.BooleanField(default=False)
    otp = models.CharField(max_length=6, blank=True, null=True)
    otp_created_at = models.DateTimeField(null=True, blank=True)
    reset_token = models.CharField(max_length=64, null=True, blank=True)
    reset_token_expires = models.DateTimeField(null=True, blank=True)
    profile_picture = models.CharField(max_length=1000, null=True, blank=True)
    # db_default: the live server keeps creating users while it runs older code.
    leaderboard_private = models.BooleanField(default=False, db_default=False)
    # Halal mode (PiggyVest-style "interest off"): no daily dividend accrues
    # on savings or investment while on. Profit-share for halal users comes later.
    halal_mode = models.BooleanField(default=False, db_default=False)
    halal_mode_since = models.DateTimeField(null=True, blank=True)
    # Got their one free MyFund T-shirt outside the app (e.g. handed out to
    # ambassadors before the shop opened), so the shop charges them as usual.
    free_shirt_given = models.BooleanField(default=False, db_default=False)
    leaderboard_alias_token = models.UUIDField(null=True, blank=True, unique=True, editable=False)
    # Username a private saver picked for Top Savers (else a generated name).
    leaderboard_username = models.CharField(max_length=20, null=True, blank=True, unique=True)
    is_confirmed = models.BooleanField(default=False)
    referral_reward_confirmed_at = models.DateTimeField(null=True, blank=True)
    # Set when this referral's savings dropped below the ambassador
    # threshold during the confirmation hold - their ambassador loses the
    # confirmed points (see mark_broken_referral_holds).
    referral_hold_broken_at = models.DateTimeField(null=True, blank=True)
    is_subscribed = models.BooleanField(default=True)
    # Set the first time a campaign's Brevo delivery report (see
    # get_email_campaign_report) shows a hard bounce for this address -
    # not a soft bounce, which can be transient (mailbox full, etc.).
    # Excluded from every future admin campaign/segment send by default
    # (_build_admin_user_queryset), same as is_subscribed=False, so a
    # dead address doesn't keep eating a daily send slot once it's known
    # to be undeliverable.
    email_undeliverable = models.BooleanField(default=False, db_index=True)
    # Best-effort "was this person actually here" signal - set whenever a
    # user either logs in (CustomObtainAuthToken) or the app re-registers
    # its push token on a cold start (save_expo_push_token, which fires
    # on every app open for a logged-in user, not just first install -
    # see App.js's initializeApp). Null for anyone who hasn't done either
    # since this field shipped, which reads as "not recently active" even
    # if they're actually a quiet-but-real user who just hasn't reopened
    # the app yet - that's expected to self-correct within days/weeks as
    # real users open the app again, not a backfill problem. Feeds
    # user_activity_segments' "engaged" split (non-zero balance OR ever
    # transacted OR active in the last 6 months, by this field).
    last_active_at = models.DateTimeField(null=True, blank=True, db_index=True)
    # Stamped on every successful admin campaign send to this address (see
    # tasks.send_email_campaign_batch_task) - a single "most recent send"
    # timestamp rather than a full per-campaign log, since the only thing
    # that reads this is segments.classify_recruitment_segments' cooling-
    # off suppression (skip anyone emailed within the last N days), which
    # only ever needs recency, not history.
    last_campaign_email_sent_at = models.DateTimeField(null=True, blank=True, db_index=True)
    date_joined = models.DateTimeField(auto_now_add=True, db_index=True)
    is_deleted = models.BooleanField(default=False)
    last_otp_sent_at = models.DateTimeField(null=True, blank=True)
    pin_reset_otp = models.CharField(max_length=6, blank=True, null=True)
    pin_reset_otp_expiry = models.DateTimeField(null=True, blank=True)

    @property
    def full_name(self):
        return f"{self.first_name} {self.last_name}".strip()

    referral = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True
    )
    pending_referral_reward = models.DecimalField(
        max_digits=10, decimal_places=2, default=0
    )
    last_referral_rank = models.IntegerField(null=True, blank=True)
    last_top_saver_rank = models.PositiveIntegerField(
        null=True, blank=True, help_text="Previous Top Savers ranking position"
    )
    updated_at = models.DateTimeField(auto_now=True)  # 👈 Add this here

    how_did_you_hear = models.CharField(
        max_length=50,
        choices=[
            ("SM", "Social Media - Facebook, Instagram, etc."),
            ("IMs", "Instant Messaging - WhatsApp, Telegram, etc."),
            ("FF", "Family and Friend"),
            ("GS", "Google Search"),
            ("REC", "Recommended"),
            ("CFG", "Cashflow Game"),
            ("OTHER", "Other"),
        ],
        default="OTHER",
    )

    myfund_pin = models.BinaryField(null=True, blank=True)

    preferred_asset = models.CharField(max_length=50, blank=True, null=True)
    savings_goal_amount = models.DecimalField(
        max_digits=11, decimal_places=2, blank=True, null=True
    )
    time_period = models.PositiveIntegerField(blank=True, null=True)

    bank_accounts = models.ManyToManyField(
        "BankAccount", related_name="owners", blank=True
    )

    savings = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    investment = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    properties = models.PositiveIntegerField(default=0)
    wallet = models.DecimalField(max_digits=11, decimal_places=2, default=0)

    # PAYSTACK DVA
    paystack_customer_code = models.CharField(max_length=255, null=True, blank=True)
    dva_account_number = models.CharField(max_length=20, null=True, blank=True)
    dva_account_name = models.CharField(max_length=255, null=True, blank=True)
    dva_bank_name = models.CharField(max_length=100, null=True, blank=True)
    dva_assigned_at = models.DateTimeField(null=True, blank=True)
    dva_account_id = models.CharField(max_length=50, null=True, blank=True)
    paystack_identified = models.BooleanField(default=False)
    paystack_identification_status = models.CharField(
        max_length=30, null=True, blank=True
    )
    paystack_identification_reason = models.TextField(null=True, blank=True)

    # DIVIDENDS
    pending_roi = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    savings_and_investments = models.DecimalField(
        max_digits=11, decimal_places=2, default=0
    )
    total_savings_and_investments_this_month = models.DecimalField(
        max_digits=11, decimal_places=2, default=0
    )

    top_saver_percentage = models.DecimalField(
        max_digits=5, decimal_places=2, default=0
    )

    autosave_enabled = models.BooleanField(default=False)  # Add this field
    autoinvest_enabled = models.BooleanField(default=False)  # Add this field

    is_first_time_signup = models.BooleanField(default=True)

    is_active = models.BooleanField(default=True, db_index=True)
    is_banned = models.BooleanField(default=False, db_index=True)
    is_staff = models.BooleanField(default=False)
    is_superuser = models.BooleanField(default=False)

    is_influencer = models.BooleanField(default=False)
    is_ambassador = models.BooleanField(default=False)

    # Which ambassador intake this user joined in - purely additive
    # metadata layered on top of is_ambassador above, for cohort-specific
    # segmentation/messaging (see AdminSendEmailScreen's Ambassadors ->
    # Cohort N picker and sync_contact_to_brevo's AMBASSADOR_COHORT
    # attribute). Deliberately independent of is_ambassador: a user can
    # be in a cohort (e.g. a past one) without currently being an active
    # ambassador, and is_ambassador's own meaning/behavior - which drives
    # the referral-threshold and stipend/payment logic elsewhere in this
    # file and in admin.py - is untouched by this field. See
    # AmbassadorCohort's docstring further down for the model itself.
    ambassador_cohort = models.ForeignKey(
        "AmbassadorCohort",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="members",
    )
    # Intake within a cohort ("A" or "B"); blank = not set (treated as A).
    # Shown as a small "B" label on the Leader Hub.
    ambassador_batch = models.CharField(
        max_length=1, blank=True, default="", choices=[("A", "Batch A"), ("B", "Batch B")]
    )

    objects = CustomUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["first_name", "last_name", "phone_number"]

    # Push notifications-related fields
    expo_push_tokens = models.JSONField(default=list)
    notification_preferences = models.JSONField(
        default=default_notification_preferences
    )

    # KYC-related fields
    gender = models.CharField(
        max_length=10,
        choices=[("Male", "Male"), ("Female", "Female"), ("Non-binary", "Non-binary")],
        default="Choose",
    )
    relationship_status = models.CharField(
        max_length=20,
        choices=[
            ("Single", "Single"),
            ("Married", "Married"),
            ("Divorced", "Divorced"),
            ("Separated", "Separated"),
            ("Remarried", "Remarried"),
            ("Widowed", "Widowed"),
            ("Others", "Others"),
        ],
        default="Choose",
    )
    employment_status = models.CharField(
        max_length=20,
        choices=[
            ("Unemployed", "Unemployed"),
            ("Employed", "Employed"),
            ("Self-employed", "Self-employed"),
            ("Business", "Business"),
            ("Retired", "Retired"),
            ("Student", "Student"),
            ("Others", "Others"),
        ],
        default="Choose",
    )
    yearly_income = models.CharField(
        max_length=30,
        choices=[
            ("Less than N200000", "Less than N200000"),
            ("N200001 - N500000", "N200001 - N500000"),
            ("N500001 - N1 million", "N500001 - N1 million"),
            ("N1 million - N5 million", "N1 million - N5 million"),
            ("N5 million - N10 million", "N5 million - N10 million"),
            ("N10 million - N20 million", "N10 million - N20 million"),
            ("Above N20 million", "Above N20 million"),
        ],
        default="Choose",
    )
    date_of_birth = models.DateField(default=date(1900, 1, 1))
    address = models.TextField(default="Enter Address")
    # Town/city of residence (KYC). Banks need it for Direct Debit mandates;
    # older users only have it inside `address` - see address_utils.guess_city.
    city = models.CharField(max_length=100, blank=True, default="")
    mothers_maiden_name = models.CharField(max_length=100, default="Enter Name")
    identification_type = models.CharField(
        max_length=50,
        choices=[
            ("International Passport", "International Passport"),
            ("Driver's License", "Driver's License"),
            ("National ID Card (NIN)", "National ID Card (NIN)"),
            ("Permanent Voter's Card", "Permanent Voter's Card"),
            ("Bank Verification Number (BVN)", "Bank Verification Number (BVN)"),
            ("Others", "Others"),
        ],
        default="Choose",
    )
    # Was an ImageField saving to local disk (upload_to="kyc_documents/") -
    # on Koyeb that disk is ephemeral, so every redeploy/restart silently
    # wiped previously-uploaded KYC images while the DB kept pointing at
    # the now-missing file ("not found" in Django/mobile admin even
    # though the user genuinely uploaded one). Same class of bug
    # profile_picture already hit and fixed by moving to a permanent
    # ImageKit URL (see CustomUser.save() above) - id_upload now follows
    # the same pattern: a plain CharField holding the ImageKit URL,
    # populated by KYCUpdateView instead of Django's file storage.
    id_upload = models.CharField(max_length=1000, null=True, blank=True)
    next_of_kin_name = models.CharField(max_length=100, default="Enter Name")
    relationship_with_next_of_kin = models.CharField(
        max_length=20,
        choices=[
            ("Brother", "Brother"),
            ("Sister", "Sister"),
            ("Spouse", "Spouse"),
            ("Father", "Father"),
            ("Mother", "Mother"),
            ("Daughter", "Daughter"),
            ("Son", "Son"),
            ("Friend", "Friend"),
            ("Relative", "Relative"),
            ("Others", "Others"),
        ],
        default="Choose",
    )
    next_of_kin_phone_number = models.CharField(max_length=15, default="Enter Number")
    state = models.CharField(
        max_length=100,
        choices=[
            (state, state)
            for state in [
                "Abia",
                "Adamawa",
                "Akwa Ibom",
                "Anambra",
                "Bauchi",
                "Bayelsa",
                "Benue",
                "Borno",
                "Cross River",
                "Delta",
                "Ebonyi",
                "Edo",
                "Ekiti",
                "Enugu",
                "Gombe",
                "Imo",
                "Jigawa",
                "Kaduna",
                "Kano",
                "Katsina",
                "Kebbi",
                "Kogi",
                "Kwara",
                "Lagos",
                "Nasarawa",
                "Niger",
                "Ogun",
                "Ondo",
                "Osun",
                "Oyo",
                "Plateau",
                "Rivers",
                "Sokoto",
                "Taraba",
                "Yobe",
                "Zamfara",
            ]
        ],
        default="Choose",
    )
    country = models.CharField(
        max_length=100,
        choices=[
            (country, country)
            for country in [
                "Afghanistan",
                "Albania",
                "Algeria",
                "Andorra",
                "Angola",
                "Antigua and Barbuda",
                "Argentina",
                "Armenia",
                "Australia",
                "Austria",
                "Azerbaijan",
                "Bahamas",
                "Bahrain",
                "Bangladesh",
                "Barbados",
                "Belarus",
                "Belgium",
                "Belize",
                "Benin",
                "Bhutan",
                "Bolivia",
                "Bosnia and Herzegovina",
                "Botswana",
                "Brazil",
                "Brunei",
                "Bulgaria",
                "Burkina Faso",
                "Burundi",
                "Cabo Verde",
                "Cambodia",
                "Cameroon",
                "Canada",
                "Central African Republic",
                "Chad",
                "Chile",
                "China",
                "Colombia",
                "Comoros",
                "Congo",
                "Costa Rica",
                "Croatia",
                "Cuba",
                "Cyprus",
                "Czech Republic",
                "Democratic Republic of the Congo",
                "Denmark",
                "Djibouti",
                "Dominica",
                "Dominican Republic",
                "Ecuador",
                "Egypt",
                "El Salvador",
                "Equatorial Guinea",
                "Eritrea",
                "Estonia",
                "Eswatini",
                "Ethiopia",
                "Fiji",
                "Finland",
                "France",
                "Gabon",
                "Gambia",
                "Georgia",
                "Germany",
                "Ghana",
                "Greece",
                "Grenada",
                "Guatemala",
                "Guinea",
                "Guinea-Bissau",
                "Guyana",
                "Haiti",
                "Honduras",
                "Hungary",
                "Iceland",
                "India",
                "Indonesia",
                "Iran",
                "Iraq",
                "Ireland",
                "Israel",
                "Italy",
                "Ivory Coast",
                "Jamaica",
                "Japan",
                "Jordan",
                "Kazakhstan",
                "Kenya",
                "Kiribati",
                "Korea, North",
                "Korea, South",
                "Kuwait",
                "Kyrgyzstan",
                "Laos",
                "Latvia",
                "Lebanon",
                "Lesotho",
                "Liberia",
                "Libya",
                "Liechtenstein",
                "Lithuania",
                "Luxembourg",
                "Madagascar",
                "Malawi",
                "Malaysia",
                "Maldives",
                "Mali",
                "Malta",
                "Marshall Islands",
                "Mauritania",
                "Mauritius",
                "Mexico",
                "Micronesia",
                "Moldova",
                "Monaco",
                "Mongolia",
                "Montenegro",
                "Morocco",
                "Mozambique",
                "Myanmar",
                "Namibia",
                "Nauru",
                "Nepal",
                "Netherlands",
                "New Zealand",
                "Nicaragua",
                "Niger",
                "Nigeria",
                "North Macedonia",
                "Norway",
                "Oman",
                "Pakistan",
                "Palau",
                "Panama",
                "Papua New Guinea",
                "Paraguay",
                "Peru",
                "Philippines",
                "Poland",
                "Portugal",
                "Qatar",
                "Romania",
                "Russia",
                "Rwanda",
                "Saint Kitts and Nevis",
                "Saint Lucia",
                "Saint Vincent and the Grenadines",
                "Samoa",
                "San Marino",
                "Sao Tome and Principe",
                "Saudi Arabia",
                "Senegal",
                "Serbia",
                "Seychelles",
                "Sierra Leone",
                "Singapore",
                "Slovakia",
                "Slovenia",
                "Solomon Islands",
                "Somalia",
                "South Africa",
                "South Sudan",
                "Spain",
                "Sri Lanka",
                "Sudan",
                "Suriname",
                "Sweden",
                "Switzerland",
                "Syria",
                "Taiwan",
                "Tajikistan",
                "Tanzania",
                "Thailand",
                "Timor-Leste",
                "Togo",
                "Tonga",
                "Trinidad and Tobago",
                "Tunisia",
                "Turkey",
                "Turkmenistan",
                "Tuvalu",
                "Uganda",
                "Ukraine",
                "United Arab Emirates",
                "United Kingdom",
                "United States",
                "Uruguay",
                "Uzbekistan",
                "Vanuatu",
                "Vatican City",
                "Venezuela",
                "Vietnam",
                "Yemen",
                "Zambia",
                "Zimbabwe",
            ]
        ],
        default="Nigeria",
    )

    # KYC status
    KYC_STATUS_CHOICES = (
        ("not_started", "Not Started"),
        ("submitted", "Submitted (Pending Review)"),
        ("approved", "Approved"),
        ("rejected", "Rejected"),
    )

    kyc_status = models.CharField(
        max_length=20,
        choices=KYC_STATUS_CHOICES,
        default="not_started",
    )

    kyc_updated = models.BooleanField(default=False)  # keep for backward compatibility
    kyc_rejection_reason = models.TextField(blank=True, null=True)
    kyc_reviewed_at = models.DateTimeField(null=True, blank=True)

    notification_preferences = models.JSONField(default=dict, null=True, blank=True)

    password_record = models.OneToOneField(
        "UserPassword",
        on_delete=models.CASCADE,
        related_name="custom_user",
        null=True,
        blank=True,
    )
    password = None

    def __str__(self):
        return self.email

    def save(self, *args, **kwargs):
        # Update the savings_and_investments field
        self.savings_and_investments = Decimal(str(self.savings)) + Decimal(
            str(self.investment)
        )

        if self.profile_picture and "myfund.onrender.com" in self.profile_picture:
            # Legacy URL cleanup: strip old Render domain to get the path,
            # then repoint to ImageKit
            path = self.profile_picture.replace("https://myfund.onrender.com", "")
            self.profile_picture = f"https://ik.imagekit.io/myfundmobile{path}"

        super().save(*args, **kwargs)

    def clean(self):
        super().clean()
        if self.date_of_birth:
            today = date.today()

            # Prevent future dates
            if self.date_of_birth > today:
                raise ValidationError(
                    {"date_of_birth": "Birth date cannot be in the future."}
                )

            # Check minimum age (13+)
            age = (
                today.year
                - self.date_of_birth.year
                - (
                    (today.month, today.day)
                    < (self.date_of_birth.month, self.date_of_birth.day)
                )
            )
            if age < 13:
                raise ValidationError(
                    {"date_of_birth": "Users must be at least 13 years old."}
                )

    def get_daily_savings_roi_rate(self):
        """Calculate daily savings ROI rate (13% per annum)"""
        from decimal import Decimal

        return Decimal("0.13") / Decimal("365")

    def get_daily_investment_roi_rate(self):
        """Calculate daily investment ROI rate (20% per annum)"""
        from decimal import Decimal

        return Decimal("0.20") / Decimal("365")

    def calculate_daily_roi(self, date=None):
        """Calculate ROI for a specific date based on current balances"""
        from django.utils import timezone
        from decimal import Decimal

        if date is None:
            date = timezone.now().date()

        if self.halal_mode:
            # Interest-free: the day's balances are still snapshotted by the
            # caller (ambassador holds, streaks), but nothing accrues.
            zero = Decimal("0.00")
            return {"savings_roi": zero, "investment_roi": zero, "total_roi": zero}

        daily_savings_rate = self.get_daily_savings_roi_rate()
        daily_investment_rate = self.get_daily_investment_roi_rate()

        savings_roi = self.savings * daily_savings_rate
        investment_roi = self.investment * daily_investment_rate
        total_roi = savings_roi + investment_roi

        return {
            "savings_roi": round(savings_roi, 2),
            "investment_roi": round(investment_roi, 2),
            "total_roi": round(total_roi, 2),
        }

    @property
    def myfund_pin_encrypted(self):
        return self.myfund_pin

    def delete(self, *args, **kwargs):
        self.is_deleted = True
        self.save()

    def generate_reset_token(self):
        token = "".join(random.choices(string.ascii_letters + string.digits, k=64))
        self.reset_token = token
        self.reset_token_expires = timezone.now() + timezone.timedelta(hours=1)
        self.save()

    def send_password_reset_email(self):
        subject = "Password Reset for MyFund"
        reset_url = (
            "https://tolulopeahmed.github.io/password-reset-confirmation/?token="
            + self.reset_token
        )
        context = {
            "first_name": self.first_name,
            "reset_url": reset_url,
        }

        text_message = strip_tags(render_to_string("password_reset_email.txt", context))
        html_message = render_to_string("password_reset_email.html", context)

        from_email = settings.EMAIL_HOST_USER
        recipient_list = [self.email]

        msg = EmailMultiAlternatives(subject, text_message, from_email, recipient_list)
        msg.attach_alternative(html_message, "text/html")
        msg.send()

    def send_welcome_email(self):
        from authentication.utils import send_generic_email, send_transactional_email

        """
        Sends the Welcome email to this user.
        Safe to call from confirm_otp background thread.
        """
        subject = f"{self.first_name}, WELCOME TO MyFund! 🥂🎊🔥"
        savings_image_url = "https://drive.google.com/uc?export=view&id=1bOVTTicGZJgUKX2aTm2SAqyX-8qfH41Q"
        logo_url = "https://drive.google.com/uc?export=view&id=1K7sBCm3mgW5jQ1Cfh73LQDZuvGuNFTKw"

        message_html = f"""
        <p>Hi {self.first_name},</p>
        <p>I'm personally welcoming you to the MyFund family.</p>
        <p>By signing up, you've entered the 4th step toward financial freedom,
        <strong>SAVINGS</strong> (click WealthMap on the app for details).</p>
        <p><img src="{savings_image_url}" alt="Savings Step Image" style="display: block; margin: 10px auto; max-width: 100%; height: auto;"></p>
        <p>The app tracks your progress as you save towards buying properties for a lifetime rental (passive) income.</p>
        <p>Once again, you're welcome!</p>
        <br>
    <p style="display: inline-flex; align-items: center; margin: 0;">
        <img src="{logo_url}" alt="Dr Tee"
            style="width: 50px; height: 50px; border-radius: 50%; margin-right: 10px;">
        <span>
            <strong style="font-size: 16px;">Tolulope Ahmed (Dr Tee)</strong><br>
            <span style="font-size: 12px; font-style: italic; color: #555;">
            CEO/Co-founder, MyFund
            </span>
        </span>
        </p>
        """

        try:
            send_transactional_email(
                subject=subject,
                message=message_html,
                recipient_list=[self.email],
                from_email="MyFund <info@myfundmobile.com>",
                template="email/email.html",  # <-- add this
            )
            logger.info(f"✅ Welcome email sent to {self.email}")
        except Exception as e:
            logger.warning(f"❌ Welcome email failed for {self.email}: {e}")

    def create_pending_referral_reward(self):
        if not self.referral_id:
            return
        with transaction.atomic():
            locked = {
                user.pk: user
                for user in CustomUser.objects.select_for_update().filter(
                    pk__in=[self.pk, self.referral_id]
                ).order_by("pk")
            }
            current = locked[self.pk]
            current.referral = locked[current.referral_id]
            current._create_pending_referral_reward_locked()
            self.refresh_from_db()

    def _create_pending_referral_reward_locked(self):
        """
        Creates pending referral reward transactions for new signup,
        sends referral emails and pushes.
        """
        from .utils import send_push_notification, send_generic_email, send_transactional_email

        # Prevent duplicates
        if Transaction.objects.filter(
            user=self, referral_email__iexact=self.referral.email,
            description__in=REFERRAL_REWARD_DESCRIPTIONS
        ).exists():
            logger.info(f"Pending referral reward already exists for {self.email}")
            return

        transaction_id = str(uuid.uuid4())[:10]

        # Referred user reward (pending)
        Transaction.objects.create(
            user=self,
            referral_email=self.referral.email if self.referral else None,
            transaction_type="credit",
            status="pending",
            amount=500,
            description="Referral Reward",
            transaction_id=transaction_id,
            total_amount=500,
        )

        self.pending_referral_reward = 500
        self.save(update_fields=["pending_referral_reward"])

        # Referrer reward (pending)
        if self.referral:
            referrer_reward = 1000 if self.referral.is_influencer else 500
            transaction_id = str(uuid.uuid4())[:10]
            Transaction.objects.create(
                user=self.referral,
                referral_email=self.email,
                transaction_type="credit",
                status="pending",
                amount=referrer_reward,
                description="Referral Reward",
                transaction_id=transaction_id,
                total_amount=referrer_reward,
            )

            self.referral.pending_referral_reward = F("pending_referral_reward") + referrer_reward
            self.referral.save(update_fields=["pending_referral_reward"])

            # Send email to referrer
            subject = f"{self.referral.first_name}, Your Referral Reward is Pending..."
            message = f"""
            Hi {self.referral.first_name},<br><br>
            Your referral reward of ₦{referrer_reward:,.0f} is pending. When your friend ({self.email}) makes their first savings/investment, it will be confirmed in your wallet.<br><br>
            Thank you for using MyFund!<br><br>
            Keep growing your funds.🥂<br><br>
            """
            try:
                send_transactional_email(
                    subject=subject,
                    message=message,
                    recipient_list=[self.referral.email],
                    from_email="MyFund <info@myfundmobile.com>",
                    # Light-branded template (see email_light.html) - a
                    # pending reward is actionable enough (nudges the
                    # referrer to check their wallet / the referred
                    # friend to make their first savings) that it
                    # shouldn't get buried in Promotions.
                    template="email/email_light.html",
                )
            except Exception as e:
                logger.warning(
                    f"⚠️ Referral email to referrer failed for {self.referral.email}: {e}"
                )

        # Send email to referred user
        subject = f"{self.first_name}, Your ₦500 Referral Reward is Pending"
        message = f"""
        Hi {self.first_name},<br><br>
        You have received a welcome referral reward bonus of ₦500 for signing up with a referral email.
        It will be confirmed in your Wallet when you make your first savings.<br><br>
        Thank you for using MyFund!<br><br>
        Keep growing your funds.🥂<br><br>
        """
        try:
            send_transactional_email(
                subject=subject,
                message=message,
                recipient_list=[self.email],
                from_email="MyFund <info@myfundmobile.com>",
                template="email/email_light.html",
            )
        except Exception as e:
            logger.warning(
                f"⚠️ Referral email to referred user failed for {self.email}: {e}"
            )

        # Send push notifications
        try:
            send_push_notification(
                user=self,
                title="₦500 Referral Reward Pending 💰",
                message=f"{self.first_name}, you’ve earned ₦500 referral reward. Complete your first savings to confirm it in your Wallet.",
                data={"type": "referral_pending"},
            )
            send_push_notification(
                user=self.referral,
                title=f"₦{referrer_reward:,.0f} Referral Reward Pending 💰",
                message=f"{self.referral.first_name}, your friend, {self.first_name} signed up. ₦{referrer_reward:,.0f} referral reward pending for you. It'll be confirmed when they make their first savings.",
                data={"type": "referral_pending"},
            )
        except Exception as e:
            logger.warning(f"Referral push failed: {e}")

    def confirm_referral_rewards(self, is_referrer):
        # Serialize repeated confirmations and wallet updates for both recipients.
        with transaction.atomic():
            locked = {
                user.pk: user
                for user in CustomUser.objects.select_for_update().filter(
                    pk__in=[pk for pk in (self.pk, self.referral_id) if pk]
                ).order_by("pk")
            }
            current = locked[self.pk]
            if current.referral_id:
                current.referral = locked[current.referral_id]
            # Some deposit handlers call this before saving their new balances.
            current.savings = self.savings
            current.investment = self.investment
            current._confirm_referral_rewards_locked(is_referrer)
            for field in ("wallet", "pending_referral_reward", "referral_reward_granted",
                          "referral_reward_confirmed_at"):
                setattr(self, field, getattr(current, field))

    def _confirm_referral_rewards_locked(self, is_referrer):
        if self.referral:
            current_time = timezone.now()
            is_december_promo = current_time.month == 12 and current_time.year == 2025

            if is_december_promo:
                savings_threshold = 5000
            else:
                if self.referral.is_ambassador or self.referral.is_influencer:
                    savings_threshold = AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD
                else:
                    savings_threshold = 20000

            investment_threshold = 100000

            qualifies_by_savings = self.savings >= savings_threshold
            qualifies_by_investment = self.investment >= investment_threshold

            if qualifies_by_savings or qualifies_by_investment:
                # Reconcile both ledger sides before touching balances. Older
                # signups used a pending description and even a pending type.
                # Refuse ambiguous pairs rather than risk a duplicate credit.
                reward_rows = []
                for recipient, counterpart in ((self, self.referral), (self.referral, self)):
                    rows = list(Transaction.objects.select_for_update().filter(
                        user=recipient, referral_email__iexact=counterpart.email,
                        description__in=REFERRAL_REWARD_DESCRIPTIONS,
                    ))
                    if len(rows) > 1 or any(
                        row.status not in ("pending", "confirmed") or row.amount <= 0
                        or row.transaction_type not in ("credit", "pending")
                        or (row.status == "confirmed" and
                            (row.transaction_type != "credit" or row.credited_to != "WALLET"))
                        for row in rows
                    ):
                        logger.warning("Ambiguous referral reward ledger for user %s", self.pk)
                        return
                    reward_rows.append(rows[0] if rows else None)
                if not reward_rows[0] or (not reward_rows[1] and
                        (not self.referral.is_influencer or self.referral_reward_granted)):
                    logger.warning("Missing referral reward ledger for user %s", self.pk)
                    return
                if all(row and row.status == "confirmed" for row in reward_rows):
                    return
                for row in reward_rows:
                    if row and row.status == "pending":
                        row.transaction_type = "credit"
                        row.description = "Referral Reward"
                        row.save(update_fields=["transaction_type", "description"])

                # Older influencer signups had no referrer reward row. Repair
                # only unconfirmed referrals when they qualify, never paid history.
                if self.referral.is_influencer and not self.referral_reward_granted:
                    reward, created = Transaction.objects.get_or_create(
                        user=self.referral,
                        referral_email__iexact=self.email,
                        transaction_type="credit",
                        description="Referral Reward",
                        defaults={
                            "referral_email": self.email,
                            "status": "pending", "amount": 1000,
                            "total_amount": 1000,
                            "transaction_id": str(uuid.uuid4())[:10],
                        },
                    )
                    adjustment = Decimal("0")
                    if created:
                        adjustment = Decimal("1000")
                    elif reward.status == "pending":
                        adjustment = Decimal("1000") - reward.amount
                        reward.amount = reward.total_amount = Decimal("1000")
                        reward.save(update_fields=["amount", "total_amount"])
                    if adjustment:
                        self.referral.pending_referral_reward += adjustment
                        self.referral.save(update_fields=["pending_referral_reward"])

                # Confirm referred user's pending transaction
                referred_transaction = Transaction.objects.filter(
                    user=self,
                    referral_email__iexact=self.referral.email,
                    transaction_type="credit",
                    status="pending",
                    description="Referral Reward",
                ).first()

                if referred_transaction:
                    previous_balance = self.wallet
                    new_balance = previous_balance + referred_transaction.amount

                    referred_transaction.status = "confirmed"
                    referred_transaction.description = "Referral Reward"
                    referred_transaction.credited_to = "WALLET"
                    referred_transaction.balance_before = previous_balance
                    referred_transaction.balance_after = new_balance
                    referred_transaction.total_amount = referred_transaction.amount
                    referred_transaction.save(
                        update_fields=[
                            "status",
                            "description",
                            "credited_to",
                            "balance_before",
                            "balance_after",
                            "total_amount",
                        ]
                    )

                    self.wallet = new_balance
                    self.pending_referral_reward -= referred_transaction.amount
                    self.save(update_fields=["wallet", "pending_referral_reward"])

                # Confirm referrer's pending transaction
                referrer_transaction = Transaction.objects.filter(
                    user=self.referral,
                    referral_email__iexact=self.email,
                    transaction_type="credit",
                    status="pending",
                    description="Referral Reward",
                ).first()

                if referrer_transaction:
                    previous_balance = self.referral.wallet
                    new_balance = previous_balance + referrer_transaction.amount

                    referrer_transaction.status = "confirmed"
                    referrer_transaction.description = "Referral Reward"
                    referrer_transaction.credited_to = "WALLET"
                    referrer_transaction.balance_before = previous_balance
                    referrer_transaction.balance_after = new_balance
                    referrer_transaction.total_amount = referrer_transaction.amount
                    referrer_transaction.save(
                        update_fields=[
                            "status",
                            "description",
                            "credited_to",
                            "balance_before",
                            "balance_after",
                            "total_amount",
                        ]
                    )

                    self.referral.wallet = new_balance
                    self.referral.pending_referral_reward -= referrer_transaction.amount
                    self.referral.save(
                        update_fields=["wallet", "pending_referral_reward"]
                    )

                self.referral_reward_granted = True
                self.referral_reward_confirmed_at = self.referral_reward_confirmed_at or current_time
                self.save(
                    update_fields=[
                        "referral_reward_granted",
                        "referral_reward_confirmed_at",
                    ]
                )

                def notify_confirmation():
                    from .utils import send_push_notification

                    if referred_transaction:
                        send_push_notification(
                            user=self,
                            title="Referral Reward Received! 🎉",
                            message=f"You've got ₦{referred_transaction.amount:,.2f} for signing up on MyFund. Thank you for using MyFund!",
                            data={
                                "amount": str(referred_transaction.amount),
                                "transaction_id": referred_transaction.transaction_id,
                                "type": "Referral",
                                "role": "referred",
                                "status": "confirmed",
                            },
                            notif_type="CREDIT",
                        )

                    if referrer_transaction:
                        send_push_notification(
                            user=self.referral,
                            title="Referral Reward Confirmed! 🎊",
                            message=f"You've earned ₦{referrer_transaction.amount:,.2f} for referring {self.first_name} and improved your chances for more rewards. Check the Referral List for your ranking. Keep it up!",
                            data={
                                "amount": str(referrer_transaction.amount),
                                "transaction_id": referrer_transaction.transaction_id,
                                "type": "Referral",
                                "role": "referrer",
                                "status": "confirmed",
                            },
                            notif_type="CREDIT",
                        )

                    if referred_transaction:
                        self.send_confirmation_email(self, is_referrer=False)
                    if referrer_transaction:
                        self.send_confirmation_email(self.referral, is_referrer=True)

                    logger.info(
                        f"Referral rewards confirmed for {self.email} and {self.referral.email}"
                    )

                transaction.on_commit(notify_confirmation, robust=True)

    def send_confirmation_email(self, user, is_referrer):
        current_time = timezone.now()
        is_december_promo = current_time.month == 12 and current_time.year == 2025

        if is_referrer:
            ambassador_note = (
                "<br><br><b>P.S.</b> As our valued Ambassador, you qualified for early referral rewards. Keep up the great work!"
                if user.is_ambassador
                else ""
            )

            december_note = (
                "<br><br><b>P.S.</b> Thanks to the December Savings Challenge, you qualified for early referral rewards. Keep up the great work!"
                if is_december_promo
                else ""
            )

            amount = 1000 if user.is_influencer else 500
            subject = f"Congrats!🎊🥂 Referral Reward for {self.first_name} Confirmed!"
            message = (
                f"Congratulations {user.first_name}! 🎉<br><br>"
                f"Your referral reward is confirmed:<br><br>"
                f'<span style="font-size:20px"><b>₦{amount:,.2f} added to your wallet</b></span><br>'
                f"for referring <b>{self.first_name}</b>."
                f"{ambassador_note}"
                f"{december_note}"
                f"<br><br>Thank you for using MyFund and referring others. Keep growing your funds. 🥂"
            )
        else:
            december_note = (
                "<br><br><b>P.S.</b> Thanks to the December Savings Challenge, you qualified for early referral rewards. Keep up the great work!"
                if is_december_promo
                else ""
            )

            subject = f"Congrats!🎊🥂 Referral Reward Confirmed!"
            message = (
                f"Congratulations {self.first_name}! 🎉<br><br>"
                f"Your referral reward is confirmed:<br><br>"
                f'<span style="font-size:20px"><b>₦500.00 added to your wallet</b></span><br>'
                f"thanks to signing up with a referral."
                f"{december_note}"
                f"<br><br>Thank you for using MyFund. Keep growing your funds. 🥂"
            )

        from authentication.utils import send_generic_email, send_transactional_email

        try:
            send_transactional_email(
                subject=subject,
                message=message,
                recipient_list=[user.email],
                from_email="MyFund <info@myfundmobile.com>",
                template="email/email_light.html",
            )
            logger.info(f"✅ Confirmation email sent to {user.email}")
        except Exception as e:
            logger.warning(f"❌ Confirmation email failed for {user.email}: {e}")

    def calculate_user_percentage_to_top_saver(self):
        top_saver = (
            CustomUser.objects.filter(
                total_savings_and_investments_this_month__gt=0  # Only consider users with savings this month
            )
            .order_by("-total_savings_and_investments_this_month")
            .first()
        )

        if top_saver and top_saver.total_savings_and_investments_this_month > 0:
            user_percentage = (
                self.total_savings_and_investments_this_month
                / top_saver.total_savings_and_investments_this_month
            ) * 100
        else:
            user_percentage = 0
        return user_percentage

    def update_total_savings_and_investment_this_month(self):
        """Net new money the user brought into Savings/Investment this
        calendar month: genuine deposits minus genuine withdrawals.

        Deposits are identified by description prefix ("QuickSave",
        "QuickInvest", "AutoSave", "AutoInvest") rather than the
        source/credited_to fields, because those fields are inconsistently
        populated across deposit code paths - notably the main card-charge
        webhook completion branch (views.py, the "quicksave"/"quickinvest"
        description-prefix branches) never sets credited_to at all, so
        filtering on it silently drops every card-funded deposit.

        Withdrawals are identified as confirmed debits sourced from
        SAVINGS/INVESTMENT whose description contains " > " (e.g. "Savings
        > Bank", "Investment > Wallet") - this deliberately excludes
        TargetSavings funding debits, which also set source="SAVINGS"/
        "INVESTMENT" but describe themselves by the plan's name, not a
        "X > Y" transfer description. Without this, withdrawals were never
        subtracted at all, so the figure only ever went up.
        """
        now = timezone.now()
        current_month = now.month
        current_year = now.year

        try:
            base_filter = dict(
                user=self,
                status="confirmed",
                date__month=current_month,
                date__year=current_year,
            )

            deposit_prefixes = models.Q()
            for prefix in ("QuickSave", "QuickInvest", "AutoSave", "AutoInvest"):
                deposit_prefixes |= models.Q(description__istartswith=prefix)

            total_deposits = (
                Transaction.objects.filter(
                    transaction_type="credit", **base_filter
                )
                .filter(deposit_prefixes)
                .aggregate(total=Sum("amount"))["total"]
                or Decimal("0.00")
            )

            total_withdrawals = (
                Transaction.objects.filter(
                    transaction_type="debit",
                    source__in=["SAVINGS", "INVESTMENT"],
                    description__icontains=" > ",
                    **base_filter,
                ).aggregate(total=Sum("amount"))["total"]
                or Decimal("0.00")
            )

            net = total_deposits - total_withdrawals
            self.total_savings_and_investments_this_month = max(net, Decimal("0.00"))
            self.save(update_fields=["total_savings_and_investments_this_month"])
        except Exception as e:
            logger.error(
                f"Error calculating monthly savings+investment for user {self.id}: {e}"
            )

    def set_password(self, raw_password):
        with transaction.atomic():
            # Save the user first if it's new (no primary key yet)
            if not self.pk:
                super().save()

            if self.password_record:
                self.password_record.password = make_password(raw_password)
                self.password_record.save()
            else:
                self.password_record, created = UserPassword.objects.get_or_create(
                    user=self, defaults={"password": make_password(raw_password)}
                )
                # If it already existed, update the password
                if not created:
                    self.password_record.password = make_password(raw_password)
                    self.password_record.save()

    def check_password(self, raw_password):
        """Check the provided password with stored password."""
        if self.password_record:
            return self.password_record.check_password(raw_password)
        return False

    class Meta:
        indexes = [
            models.Index(
                fields=["is_deleted", "date_joined"]
            ),  # ✅ Critical for user queries
            models.Index(
                fields=["is_deleted", "savings", "investment"]
            ),  # ✅ For FUM calculations
            models.Index(fields=["referral_id"]),  # ✅ For referral stats
            models.Index(fields=["is_ambassador"]),  # ✅ For influencer stats
            models.Index(
                fields=["is_active", "is_banned"]
            ),  # ✅ ADDED: Critical for ROI & admin filters
            models.Index(
                fields=["date_joined", "is_deleted"]
            ),  # ✅ ADDED: For admin list queries
            models.Index(
                fields=["referral_id", "date_joined"]
            ),  # ✅ ADDED: For referral queries
        ]


class OTPDeliveryLog(models.Model):
    DELIVERY_STATUS_CHOICES = [
        ("pending", "Pending"),
        ("delivered", "Delivered"),
        ("bounced", "Bounced"),
        ("dropped", "Dropped"),
        ("failed", "Failed"),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="otp_logs",
    )

    otp = models.CharField(max_length=6)

    email_status = models.CharField(
        max_length=20,
        choices=DELIVERY_STATUS_CHOICES,
        default="pending",
    )

    sms_sent = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.email} - {self.otp}"


class MonthlySavings(models.Model):
    user = models.ForeignKey(
        CustomUser, on_delete=models.CASCADE, related_name="monthly_savings"
    )
    month = models.PositiveIntegerField()
    year = models.PositiveIntegerField()
    savings = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    investment = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        unique_together = ["user", "month", "year"]


# models.py - Add these models
class ROITransaction(models.Model):
    user = models.ForeignKey(
        CustomUser, on_delete=models.CASCADE, related_name="roi_transactions"
    )
    amount = models.DecimalField(max_digits=11, decimal_places=2)
    roi_type = models.CharField(
        max_length=10, choices=[("SAVINGS", "Savings"), ("INVESTMENT", "Investment")]
    )
    accrued_date = models.DateField()
    payout_date = models.DateField(null=True, blank=True)
    is_paid_out = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)


class DailyROIAccrual(models.Model):
    user = models.ForeignKey(
        CustomUser, on_delete=models.CASCADE, related_name="daily_roi_accruals"
    )
    date = models.DateField()
    savings_balance = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    investment_balance = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    # Not earning here, but still saved - the ambassador savings hold
    # (mark_broken_referral_holds) counts it.
    target_savings_balance = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    savings_roi = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    investment_roi = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    total_roi = models.DecimalField(max_digits=11, decimal_places=2, default=0)

    class Meta:
        unique_together = ["user", "date"]


from django.db import models
from django.utils import timezone


class TopSaverHistory(models.Model):
    month = models.PositiveIntegerField()
    year = models.PositiveIntegerField()
    user = models.ForeignKey(
        CustomUser,
        on_delete=models.SET_NULL,  # previously models.CASCADE
        related_name="top_saver_history",
        null=True,  # important to allow nulls if we're setting null
        blank=True,
    )

    total_savings = models.DecimalField(max_digits=10, decimal_places=2)
    rank = models.PositiveIntegerField()

    def __str__(self):
        return (
            f"Top Saver {self.rank} - {self.user.first_name} ({self.month}/{self.year})"
        )

    class Meta:
        unique_together = ("month", "year", "rank")


class TopSaverRecognition(models.Model):
    """A private, month-specific record for a Top 3 winner's recognition.

    ``TopSaverHistory`` is the live/final leaderboard snapshot.  This model
    deliberately keeps fulfilment and interview data separate from it, so a
    winner is congratulated only once for their first Top 3 finish while each
    month's result remains auditable.
    """

    STATUS = [
        ("invited", "Invited"),
        ("started", "Interview started"),
        ("submitted", "Interview submitted"),
        ("closed", "Closed"),
    ]
    SHIRT_SIZES = [(size, size) for size in ("XS", "S", "M", "L", "XL", "2XL", "3XL")]

    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name="top_saver_recognitions")
    month = models.PositiveSmallIntegerField()
    year = models.PositiveSmallIntegerField()
    rank = models.PositiveSmallIntegerField()
    first_time_winner = models.BooleanField(default=True)
    status = models.CharField(max_length=12, choices=STATUS, default="invited", db_index=True)
    shirt_size = models.CharField(max_length=4, choices=SHIRT_SIZES, blank=True)
    delivery_address = models.TextField(blank=True)
    delivery_phone = models.CharField(max_length=30, blank=True)
    delivery_cost_acknowledged = models.BooleanField(default=False)
    answers = models.JSONField(default=dict, blank=True)
    video_file_id = models.CharField(max_length=255, blank=True)
    video_path = models.CharField(max_length=500, blank=True)
    video_name = models.CharField(max_length=255, blank=True)
    # Optional photo for publishing their story (their MyFund profile
    # picture is used when they don't upload one).
    photo_file_id = models.CharField(max_length=255, blank=True)
    photo_path = models.CharField(max_length=500, blank=True)
    invited_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    submitted_at = models.DateTimeField(null=True, blank=True)
    last_reminded_at = models.DateTimeField(null=True, blank=True)
    reminder_count = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "month", "year"], name="unique_top_saver_recognition_month")]
        ordering = ["-year", "-month", "rank"]

    def __str__(self):
        return f"Top Saver #{self.rank}: {self.user.full_name} ({self.month}/{self.year})"


class BirthdayGreeting(models.Model):
    """One birthday per user per year, with each channel's send time, so the
    hourly birthday task sends push, email and SMS at different times of
    the day (see authentication/birthday.py) and never repeats a channel."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="birthday_greetings")
    year = models.PositiveSmallIntegerField()
    push_sent_at = models.DateTimeField(null=True, blank=True)
    email_sent_at = models.DateTimeField(null=True, blank=True)
    sms_sent_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "year"], name="one_birthday_greeting_per_user_year")]

    def __str__(self):
        return f"{self.user_id} birthday {self.year}"


class ActiveSaverInterview(models.Model):
    """A consistent saver (outside that month's Top 3) invited to share a
    testimonial at www.myfundmobile.com/activesaver/interview.

    Kept apart from ``TopSaverRecognition`` so the two flows never collide
    (a Top 3 winner's record, T-shirt and admin queue stay their own), while
    sharing its signed-link, question and alert plumbing
    (authentication/active_saver_views.py).
    """

    STATUS = TopSaverRecognition.STATUS

    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name="active_saver_interviews")
    # The month that just ended when they were invited.
    month = models.PositiveSmallIntegerField()
    year = models.PositiveSmallIntegerField()
    # Consecutive months of positive net saving ending that month, and their
    # leaderboard rank for it, as at the invite.
    streak_months = models.PositiveSmallIntegerField()
    rank = models.PositiveIntegerField(null=True, blank=True)
    status = models.CharField(max_length=12, choices=STATUS, default="invited", db_index=True)
    answers = models.JSONField(default=dict, blank=True)
    video_file_id = models.CharField(max_length=255, blank=True)
    video_path = models.CharField(max_length=500, blank=True)
    video_name = models.CharField(max_length=255, blank=True)
    photo_file_id = models.CharField(max_length=255, blank=True)
    photo_path = models.CharField(max_length=500, blank=True)
    invited_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    submitted_at = models.DateTimeField(null=True, blank=True)
    last_reminded_at = models.DateTimeField(null=True, blank=True)
    reminder_count = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "month", "year"], name="unique_active_saver_interview_month")]
        ordering = ["-year", "-month", "-streak_months"]

    def __str__(self):
        return f"Active Saver ({self.streak_months} months): {self.user.full_name} ({self.month}/{self.year})"


class SaverStoryPromptState(models.Model):
    """When the app last invited this saver to share their story (the
    in-app sheet at milestone moments - active_saver_views.prompt), which
    milestones it already asked about, and any "Not now" pause."""

    user = models.OneToOneField(CustomUser, on_delete=models.CASCADE, related_name="saver_story_prompt")
    last_shown_at = models.DateTimeField(null=True, blank=True)
    snoozed_until = models.DateTimeField(null=True, blank=True)
    # e.g. ["goal100:12", "streak:3", "dividend:Dividends: Q4 2026 ROI"]
    asked_keys = models.JSONField(default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Saver story prompts for {self.user.email}"


class PasswordReset(models.Model):
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE)
    otp = models.CharField(max_length=6)
    created_at = models.DateTimeField(default=timezone.now)


class CustomUserMetrics(models.Model):
    user = models.OneToOneField(CustomUser, on_delete=models.CASCADE)
    total_savings_and_investments = models.DecimalField(max_digits=10, decimal_places=2)
    total_wallet = models.DecimalField(max_digits=10, decimal_places=2)
    total_active_users = models.IntegerField()
    total_dormant_users = models.IntegerField()
    pending_kyc_approvals = models.IntegerField()
    total_savings_and_investments_this_month = models.DecimalField(
        max_digits=10, decimal_places=2
    )


from django.db import models
from django.contrib.auth import get_user_model


class GPTMessage(models.Model):
    sender = models.ForeignKey(get_user_model(), on_delete=models.CASCADE)
    content = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["timestamp"]

    def __str__(self):
        return f"From {self.sender}: {self.content}"


class Message(models.Model):
    sender = models.ForeignKey(
        get_user_model(), on_delete=models.CASCADE, related_name="sent_messages"
    )
    recipient = models.ForeignKey(
        get_user_model(), on_delete=models.CASCADE, related_name="received_messages"
    )
    content = models.TextField()
    image = models.ImageField(
        upload_to="chat_images/", null=True, blank=True
    )  # Add this line for the image field
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["timestamp"]

    def __str__(self):
        return f"From {self.sender} to {self.recipient}: {self.content}"


from django.contrib.auth import get_user_model
from django.contrib.auth.models import User


class BankAccount(models.Model):
    user = models.ForeignKey(
        get_user_model(), on_delete=models.CASCADE, related_name="owned_bank_accounts"
    )  # Change related_name here
    bank_name = models.CharField(max_length=100)
    # NOT globally unique - a NUBAN account number is only guaranteed unique
    # WITHIN a single Nigerian bank, not across all banks. The same 10-digit
    # number can legitimately belong to different accounts at two different
    # banks (e.g. the same person's Moniepoint and GTBank accounts sharing a
    # number is a real, observed case) - see the Meta.constraints below for
    # the actual uniqueness rule (per user, per bank).
    account_number = models.CharField(max_length=20)
    account_name = models.CharField(max_length=100, default="Default Account Name")
    is_default = models.BooleanField(default=False)

    bank_code = models.CharField(max_length=10, default="")  # Add a default value
    paystack_recipient_code = models.CharField(max_length=255, blank=True, null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "account_number", "bank_code"],
                name="unique_bank_account_per_user_and_bank",
            )
        ]

    def save(self, *args, **kwargs):
        # Same single-default enforcement as Card.save() - setting one
        # account default always unsets any other for the same user,
        # rather than requiring every caller to remember to do it.
        if self.is_default and self.user_id:
            BankAccount.objects.filter(user=self.user, is_default=True).exclude(
                id=self.id
            ).update(is_default=False)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user} - {self.user.email} - {self.bank_name} ({self.account_number})"


class CardManager(models.Manager):
    """Custom manager to exclude cards without valid authorization codes"""

    def get_queryset(self):
        return (
            super()
            .get_queryset()
            .exclude(
                models.Q(authorization_code="")
                | models.Q(authorization_code__isnull=True)
            )
        )

    def all_including_invalid(self):
        return super().get_queryset()


class Card(models.Model):
    user = models.ForeignKey(
        get_user_model(),
        on_delete=models.CASCADE,
        related_name="owned_cards",
    )

    authorization_code = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        db_index=True,
    )

    card_owner_name = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        default="",
    )
    signature = models.CharField(max_length=255, null=True, blank=True, db_index=True)

    card_type = models.CharField(max_length=50, null=True, blank=True)
    card_brand = models.CharField(max_length=50, null=True, blank=True)
    card_first6_digits = models.CharField(max_length=6, null=True, blank=True)
    card_last4_digits = models.CharField(max_length=4, null=True, blank=True)
    expiry_month = models.CharField(max_length=2, null=True, blank=True)
    expiry_year = models.CharField(max_length=4, null=True, blank=True)

    bank_name = models.CharField(max_length=100, null=True, blank=True)
    country_code = models.CharField(max_length=10, null=True, blank=True, default="NG")

    reusable = models.BooleanField(default=False)
    is_default = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = CardManager()
    all_objects = models.Manager()

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "is_active", "is_default"]),
            models.Index(fields=["user", "is_active", "reusable"]),
            models.Index(fields=["authorization_code"]),
            models.Index(fields=["signature"]),
        ]

    def save(self, *args, **kwargs):
        if self.is_default and self.user_id:
            Card.all_objects.filter(user=self.user, is_default=True).exclude(
                id=self.id
            ).update(is_default=False)

        if not self.is_active:
            self.is_default = False

        super().save(*args, **kwargs)

    def __str__(self):
        brand = (self.card_brand or self.card_type or "Card").upper()
        last4 = self.card_last4_digits or "****"
        bank = self.bank_name or "Unknown Bank"
        return f"{self.user.email} - {brand} •••• {last4} ({bank})"


# Update the models to use settings.AUTH_USER_MODEL
class AccountBalance(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    savings = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    investment = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    properties = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    wallet = models.DecimalField(max_digits=10, decimal_places=2, default=0)


class PhoneChangeRequest(models.Model):
    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("verified", "Verified"),
        ("approved", "Approved"),
        ("rejected", "Rejected"),
    )

    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE)

    old_phone = models.CharField(max_length=20)
    new_phone = models.CharField(max_length=20)

    old_phone_otp_verified = models.BooleanField(default=False)
    new_phone_otp_verified = models.BooleanField(default=False)

    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")

    old_phone_otp = models.CharField(max_length=6, null=True, blank=True)
    new_phone_otp = models.CharField(max_length=6, null=True, blank=True)
    otp_attempts = models.PositiveSmallIntegerField(default=0)

    created_at = models.DateTimeField(auto_now_add=True)
    verified_at = models.DateTimeField(null=True, blank=True)
    approved_at = models.DateTimeField(null=True, blank=True)


from django.db import models
from django.conf import settings


class DvaDepositIntent(models.Model):
    PURPOSE_CHOICES = (
        ("SAVINGS", "Savings"),
        ("INVESTMENT", "Investment"),
    )

    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("confirmed", "Confirmed"),
        ("expired", "Expired"),
        ("failed", "Failed"),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="dva_deposit_intents",
    )
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    purpose = models.CharField(max_length=20, choices=PURPOSE_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    transaction_id = models.CharField(max_length=50, unique=True)
    paystack_reference = models.CharField(
        max_length=100,
        null=True,
        blank=True,
        unique=True,
    )
    matched_account_number = models.CharField(max_length=20, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.email} - {self.purpose} - {self.amount} - {self.status}"


from django.db import models
from django.conf import settings
from django.core.validators import RegexValidator
from decimal import Decimal, InvalidOperation
import uuid
import logging
from dateutil.relativedelta import relativedelta
from django.utils import timezone
from datetime import timedelta
from decimal import Decimal

logger = logging.getLogger(__name__)


class TargetSavings(models.Model):
    CATEGORY_CHOICES = [
        ("RENT_ACCOMMODATION", "Rent & Accommodation"),
        ("EDUCATION", "Education"),
        ("PHONE", "Phone/Gadget"),
        ("CAR", "Car"),
        ("BUSINESS", "Business"),
        ("JAPA", "Japa"),
        ("EMERGENCY", "Emergency"),
        ("TRAVEL", "Travel"),
        ("FEES_DEBT", "Fees/Debt"),
        ("INVESTMENT", "Investment"),
        ("GADGETS", "Gadgets"),
        ("BIRTHDAY", "Birthday"),
        ("ANNIVERSARY", "Anniversary"),
        ("WEDDING", "Wedding"),
        ("FESTIVE", "Festive Season (Sallah/Christmas/Eid)"),
        ("OTHERS", "Others"),
    ]

    FREQUENCY_CHOICES = [
        ("HOURLY", "Hourly"),
        ("DAILY", "Daily"),
        ("WEEKLY", "Weekly"),
        ("MONTHLY", "Monthly"),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="target_savings",
    )
    name = models.CharField(max_length=100)
    target_amount = models.DecimalField(max_digits=12, decimal_places=2)
    current_amount = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    start_date = models.DateField(auto_now_add=True)
    end_date = models.DateField()
    category = models.CharField(
        max_length=20,
        choices=CATEGORY_CHOICES,
        validators=[
            RegexValidator(
                regex="^[A-Z_]+$", message="Category must be uppercase with underscores"
            )
        ],
    )
    is_active = models.BooleanField(default=True)
    monthly_payment = models.DecimalField(
        max_digits=12, decimal_places=2, blank=True, null=True
    )
    FUNDING_SOURCE_CHOICES = [
        ("SAVINGS", "Savings"),
        ("INVESTMENT", "Investment"),
    ]

    funding_source = models.CharField(
        max_length=20,
        choices=FUNDING_SOURCE_CHOICES,
        default="SAVINGS",
    )

    payment_method = models.CharField(max_length=50, blank=True, null=True)
    frequency = models.CharField(
        max_length=10, choices=FREQUENCY_CHOICES, default="MONTHLY"
    )
    next_deduction = models.DateTimeField(null=True, blank=True)
    # Fixed reference point for this schedule, set once (at creation, or
    # backfilled for pre-existing records) and never moved afterward.
    # next_deduction always advances from here in whole intervals - see
    # update_next_deduction_date() - instead of from last_processed
    # (whenever a deduction actually happened to run), which used to let a
    # single late/manual deduction permanently drag a user's entire future
    # schedule later. E.g. a user who started on the 1st of the month keeps
    # landing on the 1st every cycle, even if one particular month's
    # deduction actually posted on the 9th.
    schedule_anchor = models.DateTimeField(null=True, blank=True)
    next_retry = models.DateTimeField(null=True, blank=True)
    cancellation_charge = models.DecimalField(
        max_digits=12, decimal_places=2, default=0
    )
    is_cancelled = models.BooleanField(default=False)
    last_processed = models.DateTimeField(null=True, blank=True)
    deduction_attempts = models.IntegerField(default=0)
    max_attempts = models.IntegerField(default=4)

    class Meta:
        indexes = [
            models.Index(fields=["is_active", "next_deduction"]),
            models.Index(fields=["user", "is_active"]),
            models.Index(fields=["is_active", "next_retry"]),
        ]

    @property
    def progress_percentage(self):
        if self.target_amount == 0:
            return 0
        return (self.current_amount / self.target_amount) * 100

    @property
    def is_completed(self):
        return self.current_amount >= self.target_amount

    def __str__(self):
        return f"{self.user.email}'s {self.name} Target"

    def calculate_next_deduction_time(self):
        """Calculate next deduction time based on frequency"""
        now = timezone.now()
        if self.frequency == "HOURLY":
            return now + relativedelta(hours=1)
        elif self.frequency == "DAILY":
            return now + relativedelta(days=1)
        elif self.frequency == "WEEKLY":
            return now + relativedelta(weeks=1)
        else:  # MONTHLY
            return now + relativedelta(months=1)

    def update_next_deduction_date(self):
        """
        Advance next_deduction to the next slot on the FIXED schedule grid
        anchored at schedule_anchor (backfilling it from last_processed/now
        if somehow still unset on an old record) - never from
        last_processed itself, which is what let one late/manual deduction
        permanently drag a user's whole future schedule later (e.g. someone
        who started on the 1st of the month drifting to landing on the 9th
        after a single delayed cycle). Steps forward from the anchor by
        whole intervals until landing after "now", so it also correctly
        catches up if multiple cycles were somehow missed, rather than just
        adding a single interval that might still land in the past.
        """
        if not self.schedule_anchor:
            self.schedule_anchor = self.last_processed or timezone.now()

        now = timezone.now()
        candidate = self.schedule_anchor

        if self.frequency == "HOURLY":
            step = lambda d: d + relativedelta(hours=1)
        elif self.frequency == "DAILY":
            step = lambda d: d + relativedelta(days=1)
        elif self.frequency == "WEEKLY":
            step = lambda d: d + relativedelta(weeks=1)
        else:  # MONTHLY
            step = lambda d: d + relativedelta(months=1)

        # Safety cap so a corrupted/far-off anchor can never loop excessively.
        for _ in range(1000):
            if candidate > now:
                break
            candidate = step(candidate)

        self.next_deduction = candidate

    def schedule_retry(self):
        """Schedule retry based on frequency.

        Spacing is sized as a meaningful fraction of the plan's own cycle
        length, not a fixed short gap - with max_attempts=4 (1 initial
        failure + 3 retries), a MONTHLY plan used to get only 3 * 2 = 6
        days total grace before being cancelled and refunded (20% of its
        ~30-day cycle) - not much room for a user's income timing to catch
        up. WEEKLY gets 3 * 2 = 6 days (just inside a week), MONTHLY
        3 * 4 = 12 days (enough for a salary that lands late) and DAILY
        3 * 4h = 12 hours (settled well before the next day's deduction).
        Exhausting retries cancels the plan with a 1% charge, so these err
        on the generous side. Keep AutoSaveRetryPolicyModal.js (mobile) in
        sync with these numbers.
        """
        now = timezone.now()

        if self.frequency == "HOURLY":
            self.next_retry = now + timedelta(minutes=30)  # Retry in 30 minutes
        elif self.frequency == "DAILY":
            self.next_retry = now + timedelta(hours=4)  # Retry in 4 hours
        elif self.frequency == "WEEKLY":
            self.next_retry = now + timedelta(days=2)  # Retry in 2 days
        elif self.frequency == "MONTHLY":
            self.next_retry = now + timedelta(days=4)  # Retry in 4 days

    def get_retry_interval_display(self):
        """Get human-readable retry interval"""
        if self.frequency == "HOURLY":
            return "30 minutes"
        elif self.frequency == "DAILY":
            return "4 hours"
        elif self.frequency == "WEEKLY":
            return "2 days"
        elif self.frequency == "MONTHLY":
            return "4 days"
        return "soon"

    def process_deduction(self):
        """Process the periodic deduction for this target savings with robust handling for max attempts.

        Important changes:
        1. Persist deduction_attempts and other DB changes before sending external notifications.
        2. Use transaction.on_commit to run email/push after DB commit so failures in notification code do not rollback DB state.
        3. Use update_fields on saves to minimize accidental overwrites.
        """
        from django.db import transaction
        from .utils import send_generic_email, send_transactional_email, send_push_notification

        try:
            with transaction.atomic():
                # Re-fetch inside the transaction to avoid stale data/race conditions
                target = TargetSavings.objects.select_for_update().get(id=self.id)
                user = target.user.__class__.objects.select_for_update().get(
                    id=target.user.id
                )

                # Skip only if this target has already been closed out. Note:
                # deliberately NOT checking target.is_completed here - that
                # property just reflects current_amount >= target_amount,
                # which can already be true for a target that hasn't been
                # paid out yet (e.g. fully funded by a single upfront
                # payment at creation). Treating "amount reached" as
                # equivalent to "already processed" made such targets
                # permanently unprocessable - is_active is the only
                # reliable "already handled" signal, since completion
                # always flips it to False in the same atomic step that
                # pays out the bonus.
                if target.is_cancelled or not target.is_active:
                    logger.info(
                        f"Target {target.id} is cancelled/inactive, skipping deduction"
                    )
                    return False

                # 🔴 ADDED: Check if user is banned or inactive
                if user.is_banned or not user.is_active:
                    logger.warning(
                        f"User {user.email} (ID: {user.id}) is banned/inactive but target {target.id} still exists. Pausing target."
                    )
                    target.is_active = False
                    target.save(update_fields=["is_active"])
                    return False

                # Already fully funded (e.g. a single upfront payment covered
                # the whole target at creation, or a balance was adjusted
                # directly) - nothing left to deduct, so route straight to
                # completion instead of falling into the debit math below,
                # which would compute amount <= 0 and get wrongly recorded
                # as a failed deduction attempt.
                if target.current_amount >= target.target_amount:
                    return target._complete_target(user)

                # Base amount (guard against None)
                amount = target.monthly_payment or Decimal("0")

                # Adjust amount if it would overshoot the target
                if target.current_amount + amount > target.target_amount:
                    amount = target.target_amount - target.current_amount

                deduction_success = False
                source = None

                # Check and debit funding source
                if (
                    target.funding_source == "SAVINGS"
                    and user.savings >= amount
                    and amount > 0
                ):
                    user.savings -= amount
                    source = "SAVINGS"
                    deduction_success = True
                elif (
                    target.funding_source == "INVESTMENT"
                    and user.investment >= amount
                    and amount > 0
                ):
                    user.investment -= amount
                    source = "INVESTMENT"
                    deduction_success = True

                # always update last_processed timestamp
                target.last_processed = timezone.now()

                # FAILURE PATH (insufficient funds or invalid amount)
                if not deduction_success or amount <= 0:
                    return target._register_deduction_failure(
                        user, amount, reason="insufficient_funds"
                    )

                # SUCCESS PATH
                # persist the user balance change
                if source:
                    user.save(update_fields=[source.lower()])

                # Update the target balance and reset attempts
                target.current_amount += amount
                target.deduction_attempts = 0
                target.last_processed = timezone.now()
                target.next_retry = None

                # If target completed, handle completion flow
                if target.current_amount >= target.target_amount:
                    return target._complete_target(user)

                # Otherwise persist next deduction and create auto transaction, then notify
                target.update_next_deduction_date()
                target.save()

                Transaction.objects.create(
                    user=user,
                    transaction_type="credit",
                    status="confirmed",
                    amount=amount,
                    description=f"{target.name}",
                    service_charge=0,
                    total_amount=amount,
                    target_savings=target,
                    source=source,
                    transaction_id=f"[{target.id}]-{uuid.uuid4().hex[:12]}_AUTO",
                )

                progress = round(
                    (target.current_amount / target.target_amount) * 100, 2
                )

                def _notify_success():
                    try:
                        subject = f"AutoSave for {target.name} Successful! 🎉"
                        message = (
                            f"Hi {user.first_name},<br><br>"
                            f"Your AutoSave for <b>{target.name}</b> was successful:<br><br>"
                            f'<span style="font-size:20px"><b>₦{amount:,.2f} saved</b></span><br><br>'
                            f"New balance in this plan: <b>₦{target.current_amount:,.2f}</b><br>"
                            f"Progress: <b>{progress}%</b> of your goal 🚀<br>"
                            f"Next AutoSave: <b>{target.next_deduction.strftime('%d %b %Y, %I:%M %p') if target.next_deduction else 'scheduled soon'}</b>"
                        )
                        send_transactional_email(
                            subject=subject,
                            message=message,
                            recipient_list=[user.email],
                            from_email=settings.DEFAULT_FROM_EMAIL,
                            template="email/email_light.html",
                        )
                    except Exception as e:
                        logger.exception(
                            f"Error sending success email for target {target.id}: {e}"
                        )
                    try:
                        send_push_notification(
                            user,
                            title=f"AutoSave for {target.name} Successful! 🎉",
                            message=(
                                f"{self.user.first_name}, ₦{amount:,.2f} has just been autosaved for your {target.name} goal. "
                                f"New balance: ₦{target.current_amount:,.2f}. You're now {progress}% closer to your goal! Well done! 🚀"
                            ),
                            data={"target_id": target.id, "type": "DEDUCTION_SUCCESS"},
                        )
                    except Exception as e:
                        logger.exception(
                            f"Error sending success push for target {target.id}: {e}"
                        )

                transaction.on_commit(_notify_success)
                return True

        except Exception as e:
            # Full traceback (not just str(e)) so an unexpected failure -
            # e.g. a transient DB/network blip - is actually diagnosable
            # from the logs instead of a bare one-line message.
            logger.error(
                f"Error processing autosave for target savings {self.id}: {e}",
                exc_info=True,
            )
            # This used to just call self.schedule_retry()/save() here and
            # stop - which silently set next_retry WITHOUT ever incrementing
            # deduction_attempts. Since retry_failed_deductions only picks
            # up targets with deduction_attempts__gt=0, that next_retry was
            # never actually acted on: a target that hit this path (e.g. a
            # one-off DB connection timeout during the scheduled run) just
            # stalled silently until the next full day's run tried it again
            # from scratch, with no notification to the user at all - they
            # had no way to know autosave wasn't happening except by
            # noticing their balance wasn't moving. Route through the same
            # attempts-counting/notify path insufficient-funds failures use
            # instead, in a fresh transaction (the one above already rolled
            # back), so a persistently-failing target still eventually
            # pauses/refunds/notifies, and a one-off blip still tells the
            # user "we'll retry" rather than saying nothing.
            try:
                with transaction.atomic():
                    target = TargetSavings.objects.select_for_update().get(id=self.id)

                    if target.is_cancelled or not target.is_active:
                        return False

                    user = target.user.__class__.objects.select_for_update().get(
                        id=target.user.id
                    )
                    return target._register_deduction_failure(
                        user, target.monthly_payment or Decimal("0"), reason="system_error"
                    )
            except Exception:
                logger.exception(
                    f"Failed to record system-error failure for target {self.id}"
                )
            return False

    def _register_deduction_failure(self, user, amount, reason="insufficient_funds"):
        """Shared failure handling for both known causes (insufficient
        funds) and unexpected errors (e.g. a transient DB/network blip)
        caught by process_deduction's outer except - see the comment there
        for why both must go through the same attempts-counting/notify
        logic rather than the unexpected-error path silently rescheduling
        next_retry without ever incrementing deduction_attempts.

        Must be called from inside an active transaction.atomic() block
        with `self` (the target) and `user` already select_for_update()'d.
        """
        from django.db import transaction
        from .utils import send_generic_email, send_transactional_email, send_push_notification

        target = self
        target.deduction_attempts += 1
        target.save(update_fields=["deduction_attempts", "last_processed"])

        # Final failure: pause + refund + completion record
        if target.deduction_attempts >= target.max_attempts:
            # Pause target
            target.is_active = False
            target.is_cancelled = True  # mark clearly as cancelled/paused
            target.next_retry = None
            target.last_processed = timezone.now()
            target.save(
                update_fields=[
                    "is_active",
                    "is_cancelled",
                    "next_retry",
                    "last_processed",
                    "deduction_attempts",
                ]
            )

            # Refund 99% - banned users forfeit their refund entirely.
            if user.is_banned:
                logger.warning(
                    f"Banned user {user.email} attempted refund on target {target.id}. Blocking refund."
                )
                refund_amount = Decimal("0")
                charge = target.current_amount
            else:
                refund_amount = (
                    target.current_amount * Decimal("0.99")
                ).quantize(Decimal("0.01"))
                charge = target.current_amount - refund_amount

            if refund_amount > 0:
                if target.funding_source == "SAVINGS":
                    user.savings += refund_amount
                    user.save(update_fields=["savings"])
                else:
                    user.investment += refund_amount
                    user.save(update_fields=["investment"])

                Transaction.objects.create(
                    user=user,
                    transaction_type="debit",
                    status="confirmed",
                    amount=refund_amount,
                    description=f"{target.name} - Failed",
                    service_charge=charge,
                    total_amount=refund_amount,
                    target_savings=target,
                    source="TARGET_REFUND",
                    transaction_id=f"[{target.id}]-{uuid.uuid4().hex[:12]}_MAX_ATTEMPTS_REFUND",
                )

            # Create FAILED completion record
            TargetSavingsCompletion.objects.update_or_create(
                user=user,
                target_savings=target,
                defaults={
                    "completed_amount": target.current_amount,
                    "bonus_amount": 0,
                    "total_amount": refund_amount,
                    "completed_date": timezone.now().date(),
                    "was_on_time": False,
                    "status": "FAILED",
                },
            )

            # Reset current_amount so plan is visibly closed out
            target.current_amount = 0
            target.save(update_fields=["current_amount"])

            # Notify after commit
            def _notify_final():
                try:
                    target.send_failed_deduction_email(max_attempts=True, reason=reason)
                except Exception as e:
                    logger.exception(
                        f"Error sending final failed-deduction email: {e}"
                    )
                try:
                    send_push_notification(
                        user,
                        title=f"{target.name} Plan Paused 🛑",
                        message=(
                            f"{user.first_name}, your {target.name} plan was paused after {target.max_attempts} failed attempts. "
                            f"₦{refund_amount:,.2f} has been refunded to your {target.funding_source.lower()} account. Kindly reactivate to get back on track."
                        ),
                        data={
                            "target_id": target.id,
                            "type": "DEDUCTION_FAILED_FINAL",
                            "refund_amount": float(refund_amount or 0),
                        },
                    )
                except Exception as e:
                    logger.exception(
                        f"Error sending final failed-deduction push: {e}"
                    )

            transaction.on_commit(_notify_final)
            return False

        # Non-final failure: schedule a retry and notify (after commit)
        else:
            target.schedule_retry()
            target.save(update_fields=["next_retry"])

            def _notify_retry():
                try:
                    target.send_failed_deduction_email(max_attempts=False, reason=reason)
                except Exception as e:
                    logger.exception(
                        f"Error sending retry failed-deduction email for target {target.id}: {e}"
                    )
                try:
                    if reason == "system_error":
                        push_message = (
                            f"{user.first_name}, autosave for your {target.name} goal failed due to a temporary system issue on our end (not your balance). "
                            f"We'll retry in {target.get_retry_interval_display()}. Attempt {target.deduction_attempts} of {target.max_attempts}."
                        )
                    else:
                        push_message = (
                            f"{user.first_name}, autosave of ₦{amount:,.2f} failed for your {target.name} goal due to insufficient funds. "
                            f"We'll retry in {target.get_retry_interval_display()}. Attempt {target.deduction_attempts} of {target.max_attempts}."
                        )
                    send_push_notification(
                        user,
                        title=f"{target.name} AutoSave Failed ❌",
                        message=push_message,
                        data={
                            "target_id": target.id,
                            "type": "DEDUCTION_FAILED_RETRY",
                            "attempt": target.deduction_attempts,
                            "max_attempts": target.max_attempts,
                        },
                    )
                except Exception as e:
                    logger.exception(
                        f"Error sending retry failed-deduction push for target {target.id}: {e}"
                    )

            transaction.on_commit(_notify_retry)
            return False

    def _complete_target(self, user):
        """Credit the completion bonus and close out a fully-funded target.

        Single source of truth for target-savings completion - every caller
        that closes out a target (process_deduction's own success path, the
        check_completed_targets safety-net sweep, and the admin
        "mark as completed" action) must go through here so the 15%
        prorated bonus is always awarded consistently. Must be called with
        `self` (the target) and `user` already select_for_update-locked
        inside an enclosing transaction.atomic() block - it does not open
        its own transaction.
        """
        from django.db import transaction
        from .utils import send_push_notification

        target = self
        if target.is_cancelled or not target.is_active:
            return False
        today = timezone.now().date()
        completed_amount = target.current_amount
        if completed_amount < target.target_amount:
            return False
        # Successful late completions earn the same planned-duration
        # reward; extra time taken does not increase that reward.
        bonus = target.completion_bonus(completed_amount)

        user.wallet += completed_amount + bonus
        user.save(update_fields=["wallet"])

        # zero out and deactivate target
        target.current_amount = Decimal("0")
        target.is_active = False
        target.save()

        TargetSavingsCompletion.objects.create(
            user=user,
            target_savings=target,
            completed_amount=completed_amount,
            bonus_amount=bonus,
            total_amount=completed_amount + bonus,
            completed_date=today,
            was_on_time=today <= target.end_date,
        )

        Transaction.objects.create(
            user=user,
            transaction_type="credit",
            status="confirmed",
            amount=completed_amount + bonus,
            description=f"{target.name} Completed! ✅",
            service_charge=0,
            total_amount=completed_amount + bonus,
            target_savings=target,
            source="TARGET_COMPLETION",
            transaction_id=f"[{target.id}]-{uuid.uuid4().hex[:12]}_COMPLETION",
        )

        # ✅ Record wallet credit transaction (separate, so user sees wallet inflow)
        Transaction.objects.create(
            user=user,
            transaction_type="credit",
            status="confirmed",
            amount=completed_amount + bonus,
            description=f"{target.name} Completed! ✅",
            service_charge=0,
            total_amount=completed_amount + bonus,
            source="WALLET",
            transaction_id=f"[{target.id}]-{uuid.uuid4().hex[:12]}_WALLET",
        )

        def _notify_completion():
            try:
                target.send_completion_email()
            except Exception as e:
                logger.exception(
                    f"Error sending completion email for target {target.id}: {e}"
                )
            try:
                send_push_notification(
                    user,
                    title=f"🎉 {target.name} Target Completed!✅",
                    message=(
                        f"Congratulations, your {target.name} Target Savings is completed! "
                        f"₦{completed_amount + bonus:,.2f} credited to your wallet."
                    ),
                    data={
                        "target_id": target.id,
                        "type": "TARGET_COMPLETED",
                        "amount": float(completed_amount + bonus),
                    },
                )
            except Exception as e:
                logger.exception(
                    f"Error sending completion push for target {target.id}: {e}"
                )

        transaction.on_commit(_notify_completion)
        return True

    def completion_bonus(self, amount=None):
        """15% p.a. on the planned calendar-month term, rounded to kobo."""
        from decimal import ROUND_HALF_UP
        months = max(
            1,
            (self.end_date.year - self.start_date.year) * 12
            + self.end_date.month - self.start_date.month,
        )
        principal = self.target_amount if amount is None else amount
        return (principal * Decimal("0.15") * Decimal(months) / Decimal(12)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    def send_failed_deduction_email(self, max_attempts=False, reason="insufficient_funds"):
        """Send formatted email notification about failed deduction using generic email helper"""
        from .utils import send_generic_email, send_transactional_email
        from django.conf import settings

        try:
            subject = f"{self.name} AutoSave Failed ❌"
            cause = (
                "due to insufficient funds"
                if reason == "insufficient_funds"
                else "due to a temporary system issue on our end (not your balance)"
            )

            if max_attempts:
                message = (
                    f"Hi {self.user.first_name},<br><br>"
                    f"We've attempted to autosave ₦{self.monthly_payment:,.2f} for your {self.name} target savings multiple times but failed {cause}.<br><br>"
                    "Your target savings plan has been <strong>temporarily paused</strong> and your funds have been returned to the funding source.<br><br>"
                    "Please ensure you have sufficient funds and reactivate your plan to continue working towards your goal.<br><br>"
                    "<em>MyFund Team</em>"
                )
            else:
                retry_time = (
                    self.next_retry.strftime("%Y-%m-%d %H:%M")
                    if self.next_retry
                    else "soon"
                )

                fund_hint = (
                    f"To ensure you meet your target, add the required amount to your {self.funding_source} account.<br><br>"
                    if reason == "insufficient_funds"
                    else ""
                )

                message = (
                    f"Hi {self.user.first_name},<br><br>"
                    f"The autosave of ₦{self.monthly_payment:,.2f} for your {self.name} target savings failed {cause}.<br><br>"
                    "Your completion reward is paid once you fully fund the target, even if you finish after the target date. Cancelled or failed plans do not earn a reward.<br><br>"
                    f"{fund_hint}"
                    f"We'll retry again at <strong>{retry_time}</strong>.<br><br>"
                    f"(PS: Your Target Savings plan will pause after 3 unsuccessful retries and the funds will be returned to your {self.funding_source} (1% charge). Kindly fund your {self.funding_source} to stay on track.)<br><br>"
                    "<em>MyFund Team</em>"
                )

            send_transactional_email(
                subject=subject,
                message=message,
                recipient_list=[self.user.email],
                from_email=settings.DEFAULT_FROM_EMAIL,
                template="email/email_light.html",
            )

        except Exception as e:
            import logging

            logger = logging.getLogger(__name__)
            logger.exception(
                f"Error sending failed deduction email for target {self.id}: {e}"
            )

    def send_completion_email(self):
        """Send formatted email notification about target completion using generic email helper"""
        from .utils import send_generic_email, send_transactional_email
        from .models import TargetSavingsCompletion

        try:
            completion = TargetSavingsCompletion.objects.filter(
                target_savings=self, user=self.user
            ).last()

            if not completion:
                logger.warning(
                    f"No completion record found for target {self.id} when sending email"
                )
                return

            subject = f"🎉 Congrats! {self.name} Plan Completed! ✅"
            message = (
                f"Hi {self.user.first_name},<br><br>"
                f"Congratulations! You've successfully completed your {self.name} Target Savings plan.<br><br>"
                f"<strong>Completed Amount:</strong> ₦{completion.completed_amount:,.2f}<br>"
                f"<strong>Bonus:</strong> ₦{completion.bonus_amount:,.2f}<br>"
                f"<strong>Total Credited:</strong> ₦{completion.total_amount:,.2f}<br><br>"
                "You can now use these funds for your intended goal or set up a new target savings plan.<br><br>"
                "Well done and keep up the great savings habit! 🚀<br><br>"
                "<em>MyFund Team</em>"
            )

            send_transactional_email(
                subject=subject,
                message=message,
                recipient_list=[self.user.email],
                from_email=settings.DEFAULT_FROM_EMAIL,
            )

        except Exception as e:
            logger.exception(
                f"Error sending completion email for target {self.id}: {e}"
            )

    def save(self, *args, **kwargs):
        """Ensure initial next_deduction is set when creating an active plan."""
        if not self.next_deduction and self.is_active and not self.is_cancelled:
            self.next_deduction = self.calculate_next_deduction_time()
        super().save(*args, **kwargs)


class TargetSavingsCompletion(models.Model):
    STATUS_CHOICES = [
        ("SUCCESS", "Success"),
        ("FAILED", "Failed"),
        ("CANCELLED", "Cancelled"),  # 🔴 Added new status option
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="completed_target_savings",
    )
    target_savings = models.OneToOneField(
        TargetSavings, on_delete=models.CASCADE, related_name="completion_record"
    )
    completed_amount = models.DecimalField(max_digits=12, decimal_places=2)
    bonus_amount = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    total_amount = models.DecimalField(max_digits=12, decimal_places=2)
    completed_date = models.DateField()
    was_on_time = models.BooleanField(default=False)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="SUCCESS")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-completed_date"]

    def __str__(self):
        return (
            f"{self.user.email}'s {self.target_savings.name} Completion ({self.status})"
        )


# TRANSACTIONS MODEL # TRANSACTION MODEL
from decimal import Decimal, InvalidOperation, DecimalException
from django.utils import timezone
import uuid


class Transaction(models.Model):
    TRANSACTION_TYPES = (
        ("credit", "Credit"),
        ("debit", "Debit"),
    )

    STATUS_TYPES = (
        ("pending", "Pending"),
        ("confirmed", "Confirmed"),
        ("failed", "Failed"),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        db_index=True,
        related_name="user_transactions",
    )

    referral = models.ForeignKey(
        CustomUser,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="referral_transactions",
    )

    source = models.CharField(
        max_length=20,
        choices=[
            ("SAVINGS", "Savings"),
            ("INVESTMENT", "Investment"),
            ("CARD", "Card"),
            ("WALLET", "Wallet"),
        ],
        blank=True,
        null=True,
        help_text="Where the transaction funds came from",
    )

    source_channel = models.CharField(max_length=20, null=True, blank=True)

    credited_to = models.CharField(
        max_length=20,
        choices=[
            ("SAVINGS", "Savings"),
            ("INVESTMENT", "Investment"),
            ("WALLET", "Wallet"),
        ],
        blank=True,
        null=True,
        db_index=True,
        help_text="Where the transaction amount was credited to",
    )
    scheduled_date = models.DateField(
        null=True,
        blank=True,
        help_text="For scheduled withdrawals, the processing date.",
    )

    transaction_type = models.CharField(max_length=20, choices=TRANSACTION_TYPES)
    is_processed = models.BooleanField(
        default=False,
        help_text="For scheduled withdrawals - whether the scheduled withdrawal has been processed",
    )
    status = models.CharField(
        max_length=20, choices=STATUS_TYPES, default="pending", db_index=True
    )
    amount = models.DecimalField(max_digits=14, decimal_places=2)
    date = models.DateTimeField(auto_now_add=True)
    time = models.TimeField(auto_now_add=True)
    description = models.CharField(
        max_length=255, default="No description available", db_index=True
    )
    transaction_id = models.CharField(
        max_length=255,
        unique=True,
        default=uuid.uuid4,
        editable=False,
        db_index=True,
    )

    balance_before = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        null=True,
        blank=True,
        help_text="User balance before this transaction",
    )

    balance_after = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        null=True,
        blank=True,
        help_text="User balance after this transaction",
    )

    # ✅ FIXED: Remove duplicate paystack_auth_code and keep only one
    paystack_auth_code = models.CharField(
        max_length=255, null=True, blank=True, default="", editable=False
    )
    paystack_access_code = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        editable=False,
        db_index=True,
    )
    paystack_reference = models.CharField(
        max_length=255,
        null=True,
        blank=True,
        db_index=True,
    )
    idempotency_key = models.CharField(
        max_length=64, unique=True, null=True, blank=True, db_index=True
    )

    service_charge = models.DecimalField(max_digits=14, decimal_places=2, default=0.0)
    total_amount = models.DecimalField(max_digits=14, decimal_places=2, default=0.0)
    referral_email = models.EmailField(
        max_length=255, blank=True, null=True, db_index=True
    )
    target_savings = models.ForeignKey(
        TargetSavings, on_delete=models.SET_NULL, null=True, blank=True
    )

    def save(self, *args, **kwargs):
        from decimal import Decimal

        if isinstance(self.amount, (int, float)):
            self.amount = Decimal(str(self.amount))

        if isinstance(self.service_charge, (int, float)):
            self.service_charge = Decimal(str(self.service_charge))

        if self.transaction_type == "debit":
            self.total_amount = self.amount + self.service_charge
        else:
            self.total_amount = self.amount

        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.transaction_type} - {self.amount} - {self.status} - {self.date}"

    class Meta:
        indexes = [
            models.Index(fields=["date", "status", "transaction_type"]),
            models.Index(fields=["user", "date", "status"]),
            models.Index(fields=["source", "transaction_type", "status", "date"]),
            models.Index(fields=["credited_to", "transaction_type", "status", "date"]),
        ]


# Push Notifications Model
class PushNotifications(models.Model):
    NOTIFICATION_TYPES = (
        ("CREDIT", "Credit Transaction"),
        ("DEBIT", "Debit Transaction"),
        ("SYSTEM", "System Notification"),
        ("ADMIN", "Admin Message"),
        ("GROUP", "Group Contribution"),
        ("PENDING", "Pending Transaction"),
    )

    user = models.ForeignKey(
        CustomUser, on_delete=models.CASCADE, related_name="push_notifications"
    )
    title = models.CharField(max_length=255)
    message = models.TextField()
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    notification_type = models.CharField(max_length=20, choices=NOTIFICATION_TYPES)
    data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.title} - {self.user.email}"


# Metrics MODEL #Metric MODEL


class MetricSnapshot(models.Model):
    PERIOD_TYPES = (
        ("daily", "Daily"),
        ("weekly", "Weekly"),
        ("monthly", "Monthly"),
    )

    period_type = models.CharField(max_length=20, choices=PERIOD_TYPES)

    snapshot_date = models.DateField(db_index=True)

    total_users = models.PositiveIntegerField(default=0)

    new_users = models.PositiveIntegerField(default=0)

    active_users = models.PositiveIntegerField(default=0)

    retention_rate = models.DecimalField(
        max_digits=6,
        decimal_places=2,
        default=0,
    )

    ltv = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=0,
    )

    cac_proxy = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=0,
    )

    float_balance = models.DecimalField(
        max_digits=18,
        decimal_places=2,
        default=0,
    )

    estimated_float_revenue = models.DecimalField(
        max_digits=18,
        decimal_places=2,
        default=0,
    )

    total_deposits = models.DecimalField(
        max_digits=18,
        decimal_places=2,
        default=0,
    )

    total_withdrawals = models.DecimalField(
        max_digits=18,
        decimal_places=2,
        default=0,
    )

    metadata = models.JSONField(default=dict, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-snapshot_date"]
        indexes = [
            models.Index(fields=["period_type", "snapshot_date"]),
        ]

    def __str__(self):
        return f"{self.period_type} metrics - {self.snapshot_date}"


class AutoSave(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    card = models.ForeignKey(Card, on_delete=models.CASCADE, null=True, blank=True)
    # Set instead of card when saving from a bank account (Direct Debit).
    mandate = models.ForeignKey(
        "authentication.BankMandate", on_delete=models.SET_NULL, null=True, blank=True
    )
    amount = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    frequency = models.CharField(
        max_length=10,
        choices=[
            ("hourly", "Hourly"),
            ("daily", "Daily"),
            ("weekly", "Weekly"),
            ("monthly", "Monthly"),
        ],
    )
    active = models.BooleanField(default=True)

    # Paystack subscription details
    paystack_sub_id = models.CharField(max_length=255, null=True, blank=True)
    paystack_sub_code = models.CharField(max_length=255, null=True, blank=True)
    paystack_sub_token = models.CharField(max_length=255, null=True, blank=True)
    paystack_plan_code = models.CharField(max_length=255, null=True, blank=True)
    paystack_trans_ref = models.CharField(max_length=255, null=True, blank=True)

    def __str__(self):
        user_name = f"{self.user.first_name} ({self.user.email})"
        amount_saved = (
            f"₦{self.amount}" if self.amount is not None else "Amount not available"
        )
        paystack_details = self.get_paystack_details()

        return f"AutoSave for {user_name} - {amount_saved} ({self.frequency}) - {paystack_details}"

    def get_paystack_details(self):
        """Return Paystack subscription details as a dictionary."""
        return (
            {
                "paystack_sub_id": self.paystack_sub_id,
                "paystack_sub_code": self.paystack_sub_code,
                "paystack_sub_token": self.paystack_sub_token,
                "paystack_plan_code": self.paystack_plan_code,
                "paystack_trans_ref": self.paystack_trans_ref,
            }
            if self.paystack_sub_id
            or self.paystack_sub_code
            or self.paystack_sub_token
            or self.paystack_plan_code
            or self.paystack_trans_ref
            else {"message": "No Paystack details"}
        )


class AutoInvest(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    card = models.ForeignKey(Card, on_delete=models.CASCADE, null=True, blank=True)
    amount = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    frequency = models.CharField(
        max_length=10,
        choices=[
            ("hourly", "Hourly"),
            ("daily", "Daily"),
            ("weekly", "Weekly"),
            ("monthly", "Monthly"),
        ],
    )
    active = models.BooleanField(default=True)

    # Paystack subscription details
    paystack_sub_id = models.CharField(max_length=255, null=True, blank=True)
    paystack_sub_code = models.CharField(max_length=255, null=True, blank=True)
    paystack_sub_token = models.CharField(max_length=255, null=True, blank=True)
    paystack_plan_code = models.CharField(max_length=255, null=True, blank=True)
    paystack_trans_ref = models.CharField(max_length=255, null=True, blank=True)

    def __str__(self):
        user_name = f"{self.user.first_name} ({self.user.email})"
        amount_invested = (
            f"₦{self.amount}" if self.amount is not None else "Amount not available"
        )
        paystack_details = self.get_paystack_details()

        return f"AutoInvest for {user_name} - {amount_invested} ({self.frequency}) - {paystack_details}"

    def get_paystack_details(self):
        """Return Paystack subscription details as a dictionary."""
        return (
            {
                "paystack_sub_id": self.paystack_sub_id,
                "paystack_sub_code": self.paystack_sub_code,
                "paystack_sub_token": self.paystack_sub_token,
                "paystack_plan_code": self.paystack_plan_code,
                "paystack_trans_ref": self.paystack_trans_ref,
            }
            if self.paystack_sub_id
            or self.paystack_sub_code
            or self.paystack_sub_token
            or self.paystack_plan_code
            or self.paystack_trans_ref
            else {"message": "No Paystack details"}
        )


class Property(models.Model):
    name = models.CharField(max_length=255)
    description = models.TextField()
    price = models.DecimalField(max_digits=11, decimal_places=2)
    rent_reward = models.DecimalField(max_digits=11, decimal_places=2)
    units_available = models.PositiveIntegerField()
    owner = models.ForeignKey(
        get_user_model(),
        on_delete=models.SET_NULL,
        null=True,
        related_name="owned_properties",
    )

    def __str__(self):
        return self.name


class FirstSaveGuide(models.Model):
    """The Home spotlight that points never-saved users at QuickSave
    (first_savings.py). Shown at most once a day; stops for good after
    MAX_GUIDE_DISMISSALS closes or once they save."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="first_save_guide")
    dismissals = models.PositiveSmallIntegerField(default=0)
    times_shown = models.PositiveSmallIntegerField(default=0)
    last_shown_at = models.DateTimeField(null=True, blank=True)
    # When they tapped through to QuickSave from the guide.
    tapped_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.email}: shown {self.times_shown}, dismissed {self.dismissals}"


class GroupBuyInterest(models.Model):
    """A user registering interest in a property that can't be bought yet
    (units_available == 0), so the team can gauge demand before reopening
    it. One row per user per property; re-registering updates it."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="groupbuy_interests")
    property = models.ForeignKey(Property, on_delete=models.CASCADE, related_name="interests")
    # Keys from groupbuy_interest.INTEREST_CHOICES / BUDGET_CHOICES.
    interests = models.JSONField(default=list, blank=True)
    budget = models.CharField(max_length=30, blank=True)
    note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "property")
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.email} → {self.property.name}"


class AlertMessage(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    text = models.TextField()
    date = models.DateTimeField()
    # Add any other fields you need for your alert message

    def __str__(self):
        return self.text


class BankTransferRequest(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    is_approved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    transaction_id = models.CharField(max_length=50, unique=False, default="")


class InvestTransferRequest(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    is_approved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    transaction_id = models.CharField(max_length=10, unique=False, default="")


class WithdrawalsRequestToAdmin(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    # ✅ IMPORTANT: This 'amount' field now stores NET AMOUNT (what to send)
    amount = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        help_text="Net amount to send to user (after charges)",
    )

    total_amount = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=0,
        help_text="Original amount requested by user (including charges)",
    )

    charge_percentage = models.DecimalField(
        max_digits=5,
        decimal_places=2,
        default=0,
        help_text="Percentage charge applied (e.g., 10.00 for 10%)",
    )

    charge_amount = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=0,
        help_text="Actual charge amount deducted",
    )

    transaction_id = models.CharField(max_length=50, unique=False, default="")
    is_approved = models.BooleanField(default=False)
    is_processed = models.BooleanField(
        default=False,
        help_text="Has scheduled withdrawal been credited to wallet?",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    source_account = models.CharField(max_length=255, default="savings")
    target_bank = models.CharField(max_length=100, default="")
    target_account_number = models.CharField(max_length=50, default="")
    target_account_name = models.CharField(max_length=255, blank=True, null=True)

    # Withdrawal type fields
    withdrawal_type = models.CharField(
        max_length=50,
        default="immediate",
        choices=[("immediate", "Immediate"), ("scheduled", "Scheduled")],
    )

    scheduled_processing_date = models.DateField(
        null=True,
        blank=True,
        help_text="Date when scheduled withdrawal should be processed",
    )

    # ✅ ADDED STATUS FIELD
    WITHDRAWAL_STATUS = (
        ("pending", "Pending"),
        ("processing", "Processing"),
        ("completed", "Completed"),
        ("failed", "Failed"),
        ("cancelled", "Cancelled"),
    )

    status = models.CharField(
        max_length=20,
        choices=WITHDRAWAL_STATUS,
        default="pending",
        blank=True,
        null=True,
        help_text="Current status of the withdrawal request",
    )

    # Add a method to calculate net amount if needed
    @property
    def net_amount(self):
        """Property to get net amount (same as amount field)"""
        return self.amount

    @property
    def display_total_amount(self):
        """Property to display total amount with currency"""
        return f"₦{self.total_amount:,.2f}"

    @property
    def display_charge_amount(self):
        """Property to display charge amount with currency"""
        return f"₦{self.charge_amount:,.2f}"

    @property
    def display_net_amount(self):
        """Property to display net amount with currency"""
        return f"₦{self.amount:,.2f}"

    def save(self, *args, **kwargs):
        """Ensure amounts are Decimal and calculate if needed"""
        try:
            # Convert to Decimal if needed
            if isinstance(self.amount, (int, float)):
                self.amount = Decimal(str(self.amount))
            if isinstance(self.total_amount, (int, float)):
                self.total_amount = Decimal(str(self.total_amount))
            if isinstance(self.charge_amount, (int, float)):
                self.charge_amount = Decimal(str(self.charge_amount))
            if isinstance(self.charge_percentage, (int, float)):
                self.charge_percentage = Decimal(str(self.charge_percentage))

        except (TypeError, InvalidOperation, DecimalException) as e:
            raise ValueError(f"Invalid amount format: {e}")

        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user.email} - ₦{self.total_amount:,.2f} -> ₦{self.amount:,.2f} ({self.get_withdrawal_type_display()})"

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Withdrawal Request"
        verbose_name_plural = "Withdrawal Requests"


class EmailTemplate(models.Model):
    title = models.CharField(max_length=255, unique=True)  # Ensure title is unique
    # The actual email subject line, kept separate from `title` so `title`
    # can stay a short, unique, human-authored template name (webapp
    # library, mobile "Save as Template") without being polluted by
    # create_pending_email_template's timestamp-uniqueness hack. Null for
    # rows created before this field existed - callers should fall back to
    # stripping that timestamp suffix off `title` for those (see mobile's
    # utils/emailTemplate.deriveTemplateSubject).
    subject = models.CharField(max_length=255, null=True, blank=True)
    design_body = models.TextField()
    design_html = models.TextField()
    last_update = models.DateTimeField()
    # True only for templates auto-saved right after a real send (see
    # auto_save_email_as_template) - False for anything saved as a draft
    # via save_template, whether from the webapp editor or the mobile
    # composer's manual "Save as Template" button.
    was_sent = models.BooleanField(default=False)
    # How many recipients that send targeted - null for drafts (was_sent
    # False), always set alongside was_sent=True.
    recipient_count = models.IntegerField(null=True, blank=True)
    # Frozen, de-duplicated recipient snapshot for an individual/admin send.
    # This makes a sent message reusable from Mobile Admin without relying on
    # a provider event log that may eventually expire. Empty for old sends and
    # manually saved drafts created before this field was introduced.
    recipient_emails = models.JSONField(default=list, blank=True)

    def __str__(self):
        return self.title


class PushCampaign(models.Model):
    subject = models.CharField(max_length=255)
    body = models.TextField()
    # From the composer's "Button (Link)" insert - the email side already
    # rendered it as a clickable button; this is what the push notification
    # itself opens when tapped, since a push can't render a button.
    link_url = models.URLField(max_length=500, blank=True, default="")
    delivery_mode = models.CharField(max_length=10, choices=(("push", "Push"), ("both", "Email + Push")), default="push")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    filters_applied = models.JSONField(default=dict, blank=True)
    recipient_count = models.PositiveIntegerField(default=0)
    device_count = models.PositiveIntegerField(default=0)
    accepted_count = models.PositiveIntegerField(default=0)
    failed_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.subject} ({self.accepted_count}/{self.device_count})"


class EmailCampaign(models.Model):
    """
    Tracks a segment-based admin email send that's too big to go out in one
    Brevo-day (300 recipients/day) - recipient_emails is a frozen snapshot
    taken at creation time (not re-resolved from filters_applied later), so
    later batches stay stable even if the segment's membership changes day
    to day. The daily base batch is 280 (not the full 300) to leave a
    buffer for other transactional email sent that same day (OTPs,
    notifications, etc. share the same Brevo daily cap) - up to 20 more can
    optionally be sent the same day via send_extra_email_campaign_batch.
    Both are admin-triggered, not an automatic background job - see
    admin_views.py.
    """

    STATUS_CHOICES = (
        ("in_progress", "In Progress"),
        ("completed", "Completed"),
        ("cancelled", "Cancelled"),
    )

    subject = models.CharField(max_length=255)
    body_html = models.TextField()
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="email_campaigns",
    )
    # Optional display-name override, e.g. "Ibukunoluwa" -> sent as
    # "Ibukunoluwa from MyFund <noreply@myfundmobile.com>" (see
    # send_email_campaign_batch_task) - the address itself never changes,
    # only the name, so MyFund branding always stays visible. Persisted
    # here (not just passed at creation) so every later batch of a
    # multi-day campaign (send_next_email_campaign_batch/
    # send_extra_email_campaign_batch) keeps using the same sender
    # instead of silently reverting to the default on day 2.
    sender_name = models.CharField(max_length=100, blank=True, default="")
    sender_mode = models.CharField(max_length=20, default="hello")
    filters_applied = models.JSONField(default=dict, blank=True)
    recipient_emails = models.JSONField(default=list)
    total_recipients = models.IntegerField(default=0)
    sent_count = models.IntegerField(default=0)
    failed_count = models.IntegerField(default=0)
    failed_emails = models.JSONField(default=list, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="in_progress")
    created_at = models.DateTimeField(auto_now_add=True)
    last_batch_sent_at = models.DateTimeField(null=True, blank=True)
    # How much of today's optional 20-extra allowance has been used -
    # reset to 0 whenever a new day's base batch runs.
    extra_sent_today = models.IntegerField(default=0)
    # True from the moment a batch is dispatched to
    # send_email_campaign_batch_task until that task finishes - guards
    # against send_next_email_campaign_batch and
    # send_extra_email_campaign_batch both being triggered for the same
    # campaign while a batch is still actively sending in the background,
    # which would race on "how many have been attempted so far" and could
    # double-email whoever falls in the overlap.
    is_sending = models.BooleanField(default=False)
    # Purely descriptive logging of how this campaign's audience was
    # picked - never read back to determine who gets emailed (that's
    # always filters_applied/recipient_emails, already frozen at create
    # time). audience is e.g. "recruitment"; segment_key is one
    # RECRUITMENT_SEGMENTS-style key for a Personalised send, or a
    # "+"-joined list of keys for a Broadcast send with multiple chips.
    audience = models.CharField(max_length=40, blank=True, default="")
    segment_key = models.CharField(max_length=255, blank=True, default="")
    send_mode = models.CharField(
        max_length=20,
        choices=(("broadcast", "Broadcast"), ("personalised", "Personalised")),
        blank=True,
        default="",
    )
    # "branded" (default, unchanged behaviour) wraps body_html in the full
    # email/email.html layout - purple header/logo, full footer with
    # tagline/social icons/address/trademark. "plain" wraps it in
    # email/email_plain.html instead - no header at all, a minimal
    # unsubscribe-only footer - for one-to-one-style outreach that should
    # read like a person wrote it, not a broadcast. See
    # tasks.send_email_campaign_batch_task, which is the only place this
    # actually changes which template personalize_email_payload renders.
    template_mode = models.CharField(
        max_length=20,
        choices=(("branded", "Branded"), ("plain", "Plain")),
        default="branded",
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.subject} ({self.sent_count}/{self.total_recipients})"


class UserPassword(models.Model):
    user = models.OneToOneField(
        CustomUser,
        on_delete=models.CASCADE,
        related_name="user_password",
    )
    password = models.CharField(max_length=255)

    def set_password(self, raw_password):
        self.password = make_password(raw_password)
        self.save()

    def check_password(self, raw_password):
        return check_password(raw_password, self.password)

    def __str__(self):
        return f"Password record for {self.user.email}"


from django.db import models
from django.utils import timezone
from django.contrib.auth import get_user_model

User = get_user_model()


class Notification(models.Model):
    NOTIFICATION_TYPES = [
        ("TRANSACTION", "Transaction"),
        ("MESSAGE", "Message"),
        ("SYSTEM", "System"),
        ("ADMIN", "Admin"),
        ("UPDATE", "App Update"),
    ]

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="notifications"
    )
    notification_type = models.CharField(max_length=20, choices=NOTIFICATION_TYPES)
    title = models.CharField(max_length=100)
    message = models.TextField()
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    data = models.JSONField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.notification_type} notification for {self.user.email}"


class DeviceToken(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="device_tokens"
    )
    token = models.CharField(max_length=255, unique=True)
    device_type = models.CharField(
        max_length=10, choices=[("IOS", "iOS"), ("ANDROID", "Android")]
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.email}'s {self.device_type} device"


class Group(models.Model):
    GROUP_STATUS = [
        ("active", "Active"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    ]

    GROUP_TYPE = [
        ("public", "Public"),
        ("private", "Private"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    property = models.ForeignKey("Property", on_delete=models.CASCADE)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        related_name="created_groups",
    )
    total_raised = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    goal_amount = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    minimum_contribution = models.DecimalField(
        max_digits=11, decimal_places=2, default=0
    )
    status = models.CharField(max_length=10, choices=GROUP_STATUS)
    group_type = models.CharField(max_length=7, choices=GROUP_TYPE)
    invited_users = models.ManyToManyField(
        settings.AUTH_USER_MODEL, related_name="invited_groups", blank=True
    )
    contributors = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        related_name="contributed_groups",
        through="Contribution",
    )
    deadline = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    # Set the moment total_raised first hits goal_amount (contribute_to_groupbuy).
    # Anchors both the monthly income-payout cadence and the rent escalation
    # schedule (5%/year compounding on each anniversary of this date).
    completed_at = models.DateTimeField(null=True, blank=True)
    # Guards the single deadline-approaching reminder push so the daily sweep
    # doesn't re-send it every day of the 3-day window before expiry.
    reminder_sent = models.BooleanField(default=False)

    def __str__(self):
        return (
            f"Group {self.id} for Property {self.property.name} (Status: {self.status})"
        )


class GroupChatMessage(models.Model):
    """
    Simple group chat, one thread per GroupBuy, open to its contributors
    only (see get_groupbuy_chat_messages/send_groupbuy_chat_message).
    sender is null for the auto-posted welcome message when someone new
    joins (contribute_to_groupbuy) - is_system distinguishes that from a
    real contributor's message so the UI can render it differently (e.g.
    attributed to "MyFund" instead of a person).
    """

    group = models.ForeignKey(
        Group, on_delete=models.CASCADE, related_name="chat_messages"
    )
    sender = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="groupbuy_chat_messages",
    )
    is_system = models.BooleanField(default=False)
    content = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        who = self.sender.email if self.sender else "MyFund"
        return f"[{self.group_id}] {who}: {self.content[:50]}"


class GroupOwnership(models.Model):
    group = models.ForeignKey(Group, on_delete=models.CASCADE)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    total_contributed = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    ownership_percentage = models.DecimalField(
        max_digits=5, decimal_places=2, default=0
    )
    # Has this specific ownership stake already been counted toward the
    # user's properties total? Guards utils.credit_groupbuy_ownership_
    # properties against ever double-crediting the same stake - it's called
    # from more than one place (contribute_to_groupbuy on natural
    # completion, GroupAdmin.save_model on a manually-flipped status, and a
    # one-time backfill for groups completed before this counting existed),
    # any of which could otherwise fire for the same group twice.
    properties_credited = models.BooleanField(default=False)
    # Resale marketplace (post-completion only): the owner has put this
    # stake up for another user to buy - see utils.get_resale_value_for_
    # ownership for pricing and views.buy_groupbuy_share for the transfer.
    listed_for_sale = models.BooleanField(default=False)
    listed_at = models.DateTimeField(null=True, blank=True)


class GroupDeparture(models.Model):
    REASON_CHOICES = [
        ("financial", "Financial constraints"),
        ("timeline", "Timeline doesn't work for me"),
        ("property", "Changed mind about the property"),
        ("group", "Issues with group members"),
        ("better_opportunity", "Found a better investment opportunity"),
        ("personal", "Personal reasons"),
        ("other", "Other"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        "Group", on_delete=models.CASCADE, related_name="departures"
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    reason = models.CharField(max_length=50, choices=REASON_CHOICES)
    additional_details = models.TextField(blank=True, null=True)  # Optional free text
    refunded_amount = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    left_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-left_at"]

    def __str__(self):
        return f"{self.user.email} left {self.group.id} - {self.reason}"


class Contribution(models.Model):
    PAYMENT_STATUS = [
        ("Pending", "Pending"),
        ("Confirmed", "Confirmed"),
        ("Failed", "Failed"),
        ("Refunded", "Refunded"),
    ]

    SOURCE_CHOICES = [
        ("Savings", "Savings"),
        ("Investment", "Investment"),
        ("Wallet", "Wallet"),
    ]

    id = models.AutoField(primary_key=True)
    group = models.ForeignKey(
        Group, on_delete=models.CASCADE, related_name="contributions"
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="contributions"
    )
    amount = models.DecimalField(max_digits=11, decimal_places=2, default=0)
    payment_status = models.CharField(max_length=10, choices=PAYMENT_STATUS)
    source = models.CharField(max_length=10, choices=SOURCE_CHOICES)
    ownership_percentage = models.DecimalField(
        max_digits=5, decimal_places=2, default=0
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Contribution by {self.user.email} to Group {self.group.id} (Amount: {self.amount}, Source: {self.source}, Ownership: {self.ownership_percentage}%)"


class GroupIncomeEvent(models.Model):
    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        Group, on_delete=models.CASCADE, related_name="income_events"
    )
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True
    )
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    period_start = models.DateField()
    period_end = models.DateField()
    description = models.CharField(max_length=255, blank=True)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="pending")
    total_distributed = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = ("group", "period_start", "period_end")

    def __str__(self):
        return f"Income {self.amount} for Group {self.group.id} ({self.period_start} - {self.period_end})"


class GroupIncomeDistribution(models.Model):
    STATUS_CHOICES = [
        ("paid", "Paid"),
        ("failed", "Failed"),
    ]

    income_event = models.ForeignKey(
        GroupIncomeEvent, on_delete=models.CASCADE, related_name="distributions"
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    ownership_percentage = models.DecimalField(max_digits=5, decimal_places=2)
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    transaction = models.ForeignKey(
        "Transaction", on_delete=models.SET_NULL, null=True, blank=True
    )
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default="paid")
    error_message = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("income_event", "user")

    def __str__(self):
        return f"Distribution of {self.amount} to {self.user.email} from event {self.income_event_id}"


class AdminNotifyRecipient(models.Model):
    """
    Single source of truth for "who gets admin/system push notifications" -
    replaces the old pattern of filtering CustomUser.objects.filter(is_staff=True)
    (which wrongly conflated Django admin/API authorization with notification
    preference - see EmployeeAdmin.save_model's former is_staff sync) and the
    various hardcoded email lists scattered across views.py/utils.py.

    tolulopeahmed@gmail.com is a hardcoded floor in
    utils.get_admin_notify_users() regardless of what's in this table, so the
    founder can never be accidentally locked out of admin alerts - everyone
    else is opt-in here, with a toggle per notification category so a
    recipient can be excluded from just one type of alert instead of all.
    """

    email = models.EmailField(unique=True)
    label = models.CharField(max_length=100, blank=True)
    notify_transactions = models.BooleanField(
        default=True, help_text="QuickSave/QuickInvest initiation alerts"
    )
    notify_groupbuy = models.BooleanField(
        default=True, help_text="New GroupBuy live alerts"
    )
    notify_signups = models.BooleanField(
        default=True, help_text="New user signup alerts"
    )
    notify_system = models.BooleanField(
        default=True, help_text="General admin/system broadcasts"
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.label or self.email} ({self.email})"


class RecommendationReviewMixin(models.Model):
    """When an admin marks a submitted recommendation as resolved (see
    admin_views.resolve_recommendation) - shared by every report that
    carries one: CX/Engagement/Media weekly reports and ambassadors'
    attendance feedback. Resolved == recommendation_resolved_at is set."""

    recommendation_resolved_at = models.DateTimeField(null=True, blank=True)
    recommendation_resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+",
    )

    class Meta:
        abstract = True


class CxWeeklyReport(RecommendationReviewMixin):
    """
    A CX team member's weekly report + improvement recommendation,
    submitted from their restricted admin dashboard (see the mobile app's
    isCxOnly gating - CX gets Signups/User Activity + this submission
    form, not Transactions/Financial). Founders (see
    FINANCE_METRICS_ALLOWED_EMAILS/_is_finance_allowed) can list every
    submission via list_cx_weekly_reports and get a push notification the
    moment one comes in (see submit_cx_weekly_report /
    send_admin_push_notification with category="system"). CX can also
    read back only their own past submissions (my_cx_weekly_reports,
    always self-filtered regardless of caller) - not a one-way channel
    any more now that week_start lets them submit for any recent week,
    since they'd otherwise have no way to check what they've already
    covered.
    """

    department = models.CharField(
        max_length=20,
        choices=[("CX", "CX"), ("Engagement", "Engagement"), ("Media", "Media and Communications"),
                 ("Property", "Property and Projects")],
        default="CX", db_index=True,
    )

    submitted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="cx_weekly_reports",
    )
    report = models.TextField(help_text="What happened this week")
    recommendation = models.TextField(
        blank=True,
        default="",
        help_text="Suggested improvement to the report/UX/process",
    )
    # The Monday of the week this report actually covers - not necessarily
    # the same as created_at's date, since CX can pick any week in the
    # current or previous month when submitting (catch-up/backdated
    # reports, or several reports for different weeks in one sitting).
    # Nullable only for rows created before this field existed.
    week_start = models.DateField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        who = self.submitted_by.email if self.submitted_by else "unknown"
        return f"CX report from {who} ({self.created_at:%Y-%m-%d})"


class AppVersionConfig(models.Model):
    """
    Drives the mobile app's force-update / soft-update prompt (App.js's
    checkAppVersion, fetching GET /api/app-version/). Used to live as a
    version.json file manually edited and deployed to Firebase Hosting -
    that meant an edit here did nothing until someone remembered to also run
    `firebase deploy`, which is exactly what went stale and silently broke
    the whole feature. A Django-admin-edited row takes effect on save, no
    separate deploy step to forget.

    Singleton: save()/get_solo() pin this to a single row (pk=1) since
    there's only ever one "current" config, not a list.
    """

    minimum_required_version = models.CharField(
        max_length=20,
        default="1.0.0",
        help_text="Users on a version below this are force-blocked until they update.",
    )
    latest_version = models.CharField(
        max_length=20,
        default="1.0.0",
        help_text="Users on a version below this (but >= minimum) see a dismissible 'update available' prompt.",
    )
    play_store_url = models.URLField(
        default="https://play.google.com/store/apps/details?id=com.tolulopeahmed.MyFundMobile"
    )
    app_store_url = models.URLField(
        default="https://apps.apple.com/ng/app/myfund-save-co-own-properties/id6747445574"
    )
    updated_at = models.DateTimeField(auto_now=True)

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        pass  # singleton - never actually delete the row

    @classmethod
    def get_solo(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def __str__(self):
        return f"App Version Config (min={self.minimum_required_version}, latest={self.latest_version})"


class SavingsGoal(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=255)
    target_amount = models.DecimalField(max_digits=10, decimal_places=2)
    saved_amount = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    deadline = models.DateField()
    auto_debit_enabled = models.BooleanField(
        default=False
    )  # Changed to auto_debit_enabled
    contribution_type = models.CharField(
        max_length=50,
        choices=[
            ("daily", "Daily"),
            ("weekly", "Weekly"),
            ("monthly", "Monthly"),
        ],
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


from django.db import models
from django.contrib.auth import get_user_model

User = get_user_model()


class MonthlyFinancialRecord(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    month = models.DateField()  # Stores first day of each month
    total_savings = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    total_investments = models.DecimalField(max_digits=12, decimal_places=2, default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("user", "month")
        ordering = ["-month"]

    def __str__(self):
        return f"{self.user.email} - {self.month.strftime('%B %Y')}"


from decimal import Decimal
from django.conf import settings
from django.db import models
from django.utils import timezone


class AmbassadorCohort(models.Model):
    """
    Which ambassador intake a user joined (Cohort 1, 2, 3, ...) - purely
    additive metadata for segmentation/messaging, layered on top of
    CustomUser.is_ambassador (see that field's comment). Does NOT drive
    payments/rewards: the stipend system (AmbassadorMonthlyReport below)
    and the referral-threshold logic (CustomUser.confirm_referral_rewards)
    both key off is_ambassador exactly as before this model was added.

    One cohort per user (FK, not M2M) - cohort membership is modeled as
    "which intake you joined", a one-time fact, not something a user
    accumulates multiple of. If re-joining in a later cohort ever becomes
    a real product decision, this can be widened to M2M then.
    """

    STATUS_CHOICES = [
        ("upcoming", "Upcoming"),
        ("active", "Active"),
        ("ended", "Ended"),
    ]

    cohort_number = models.PositiveIntegerField(unique=True)
    # Optional human label, mainly for a cohort that doesn't map cleanly
    # to a single number - e.g. the pre-tracking backfill bucket covering
    # historical Cohorts 1 & 2, which couldn't be told apart from existing
    # data (see the 2026-09 migration that created it). Falls back to
    # "Cohort {cohort_number}" in __str__ when blank.
    name = models.CharField(max_length=100, blank=True)
    start_date = models.DateField(null=True, blank=True)
    end_date = models.DateField(null=True, blank=True)
    # The cohort's Award & Send-Forth Programme date - separate from
    # end_date since the celebration event doesn't necessarily land on
    # the cohort's own last day (Cohort 3 ends Sept 30, sends forth
    # Sept 26). Drives the countdown on the mobile Ambassador Performance
    # Report screen - nullable so creating a cohort doesn't require
    # knowing this date yet.
    send_forth_date = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="upcoming")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["cohort_number"]
        verbose_name = "Ambassador Cohort"
        verbose_name_plural = "Ambassador Cohorts"

    def __str__(self):
        return self.name or f"Cohort {self.cohort_number}"


class AmbassadorCertificate(models.Model):
    """
    An ambassador's own Award & Send-Forth certificate (PDF or PNG),
    issued once per cohort. Shown on AmbassadorPerformanceReportScreen
    once the owning cohort's send_forth_date has passed (see
    AmbassadorPerformanceReportView) - before that date it stays hidden
    even if uploaded early, since the screen still has a countdown to show.

    `dismissed_at` lets the ambassador remove it from their own view
    without deleting the file - it's a one-time issued document, not
    something they'd re-upload if they changed their mind, and support
    may still need to point them back to it.
    """

    user = models.OneToOneField(
        CustomUser, on_delete=models.CASCADE, related_name="ambassador_certificate"
    )
    early_access = models.BooleanField(default=False, help_text="Allow this certificate holder access before their cohort release date.")
    file = models.FileField(upload_to="ambassador_certificates/")
    uploaded_at = models.DateTimeField(auto_now_add=True)
    dismissed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "Ambassador Certificate"
        verbose_name_plural = "Ambassador Certificates"

    def __str__(self):
        return f"{self.user.email} certificate"


class AmbassadorPointConfig(models.Model):
    """
    Central place to adjust ambassador points without touching code.
    Keep one active record.
    """

    name = models.CharField(max_length=100, default="Default Ambassador Config")
    is_active = models.BooleanField(default=True)

    signup_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("0.50")
    )
    signup_points_cap = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("10.00")
    )

    confirmed_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("10.00")
    )
    # A confirmed referral's points are taken back if their savings drop
    # below the threshold within this many days (see mark_broken_referral_holds).
    confirmed_hold_days = models.PositiveIntegerField(default=30)

    # Bridges the gap between a bare sign-up and a confirmed referral: once
    # per referral, in the month of their first deposit of at least
    # first_deposit_min_amount.
    first_deposit_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("10.00")
    )
    first_deposit_min_amount = models.DecimalField(
        max_digits=12, decimal_places=2, default=Decimal("2000.00")
    )

    savings_points_per_10000 = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("0.40")
    )
    savings_points_cap = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("20.00")
    )

    attendance_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("0.50")
    )

    coursera_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("2.00")
    )
    social_media_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("2.00")
    )
    abroad_confirmed_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("10.00")
    )
    myfund_event_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("5.00")
    )
    reshares_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("0.05")
    )
    other_points = models.DecimalField(
        max_digits=6, decimal_places=2, default=Decimal("5.00")
    )

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Ambassador Point Config"
        verbose_name_plural = "Ambassador Point Config"

    def __str__(self):
        return f"{self.name} ({'Active' if self.is_active else 'Inactive'})"

    @classmethod
    def get_active(cls):
        config = cls.objects.filter(is_active=True).order_by("-updated_at").first()
        if config:
            return config
        return cls.objects.create()


def _referred_since_ambassador(prefix=""):
    """Referrals who signed up on or after their ambassador's cohort start -
    people referred before someone became an ambassador don't earn
    ambassador points. No cohort start date on record means no cut-off."""
    start = f"{prefix}referral__ambassador_cohort__start_date"
    return Q(**{f"{start}__isnull": True}) | Q(
        **{f"{prefix}date_joined__date__gte": F(start)})


# From December 2026 a referral only earns an ambassador points if they
# confirm / make their first deposit in the month they signed up, or in the
# first 7 days of the next month. Earlier months are left as they were paid.
SIGNUP_WINDOW_RULE_START = (2026, 12, 1)
SIGNUP_WINDOW_GRACE_DAYS = 7


def _signup_window_rule_start():
    from datetime import datetime
    return timezone.make_aware(datetime(*SIGNUP_WINDOW_RULE_START))


def within_signup_window(joined_at, event_at):
    """True if event_at (a confirmation or first deposit) still counts for
    the ambassador: in the referral's sign-up month or the first
    SIGNUP_WINDOW_GRACE_DAYS days of the next month (Lagos time)."""
    from datetime import timedelta
    if event_at < _signup_window_rule_start():
        return True
    tz = timezone.get_current_timezone()
    joined_month = timezone.localtime(joined_at, tz).strftime("%Y-%m")
    return joined_month in (
        timezone.localtime(event_at, tz).strftime("%Y-%m"),
        timezone.localtime(event_at - timedelta(days=SIGNUP_WINDOW_GRACE_DAYS), tz).strftime("%Y-%m"),
    )


def signup_window_q(event_field, prefix=""):
    """within_signup_window as a filter, for querysets of referrals."""
    from datetime import timedelta
    from django.db.models import DateTimeField, ExpressionWrapper
    from django.db.models.functions import TruncMonth
    from django.db.models.lookups import Exact
    tz = timezone.get_current_timezone()
    joined = TruncMonth(f"{prefix}date_joined", tzinfo=tz)
    event = F(f"{prefix}{event_field}")
    grace_back = ExpressionWrapper(event - timedelta(days=SIGNUP_WINDOW_GRACE_DAYS), output_field=DateTimeField())
    return (
        Q(**{f"{prefix}{event_field}__lt": _signup_window_rule_start()})
        | Q(Exact(TruncMonth(event, tzinfo=tz), joined))
        | Q(Exact(TruncMonth(grace_back, tzinfo=tz), joined))
    )


def first_deposit_referral_counts(ambassador_ids, month_key, min_amount):
    """{ambassador_id: number of their referrals whose first confirmed deposit
    of at least min_amount was made in month_key (YYYY-MM)}. Each referral
    counts once ever - in the month that deposit happened - and only if
    they were referred since the ambassador joined and (from Dec 2026) the
    deposit fell within their sign-up window (within_signup_window)."""
    from datetime import datetime, timedelta
    from django.db.models import Min
    from .first_savings import DEPOSIT_PREFIXES

    start = timezone.make_aware(datetime.strptime(month_key, "%Y-%m"))
    end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    by_description = Q()
    for prefix in DEPOSIT_PREFIXES:
        by_description |= Q(description__startswith=prefix)
    first_deposits = (
        Transaction.objects.filter(
            user__referral_id__in=ambassador_ids,
            transaction_type="credit",
            status="confirmed",
            amount__gte=min_amount,
        )
        .filter(_referred_since_ambassador("user__"))
        .filter(by_description | Q(credited_to__in=["SAVINGS", "INVESTMENT"]))
        .values("user_id", "user__referral_id", "user__date_joined")
        .annotate(first=Min("date"))
        .filter(first__gte=start, first__lt=end)
    )
    first_deposits = [row for row in first_deposits
                      if within_signup_window(row["user__date_joined"], row["first"])]
    counts = {}
    for row in first_deposits:
        counts[row["user__referral_id"]] = counts.get(row["user__referral_id"], 0) + 1
    return counts


# What an ambassador's referral must save to be confirmed (see
# _confirm_referral_rewards_locked), and so keep saved through the hold.
AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD = Decimal("10000")


def confirmed_referral_counts(ambassador_ids, month_key):
    """{ambassador_id: referrals confirmed in month_key that are still
    standing}. Points show as soon as a referral is confirmed;
    mark_broken_referral_holds takes them back if the referral then pulls
    their savings below AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD within the hold.
    Referrals from before the ambassador joined don't count, nor (from Dec
    2026) ones confirmed outside their sign-up window - see
    within_signup_window."""
    from datetime import datetime, timedelta
    from django.db.models import Count

    start = timezone.make_aware(datetime.strptime(month_key, "%Y-%m"))
    end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    return dict(CustomUser.objects.filter(
        referral_id__in=ambassador_ids,
        referral_reward_granted=True,
        referral_reward_confirmed_at__gte=start,
        referral_reward_confirmed_at__lt=end,
        referral_hold_broken_at__isnull=True,
    ).filter(_referred_since_ambassador()).filter(signup_window_q("referral_reward_confirmed_at")).values("referral_id").annotate(n=Count("id")).values_list("referral_id", "n"))


def mark_broken_referral_holds(hold_days, now=None):
    """Run daily after the 12 noon balance snapshot (DailyROIAccrual): marks
    ambassadors' confirmed referrals whose savings + investment + Target
    Savings fell below AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD within
    hold_days of confirmation - so money deposited to get confirmed and then
    withdrawn doesn't earn the points. A day the snapshot job ran with no
    row for the referral means their balance was zero. Returns the newly
    marked referrals."""
    from datetime import timedelta

    now = now or timezone.now()
    referrals = list(CustomUser.objects.filter(
        referral__is_ambassador=True,
        referral_reward_granted=True,
        referral_reward_confirmed_at__gt=now - timedelta(days=hold_days),
        referral_hold_broken_at__isnull=True,
    ).values_list("id", "referral_reward_confirmed_at"))
    if not referrals:
        return []

    first_day = min(c for _, c in referrals).date() + timedelta(days=1)
    snapshot_days = set(DailyROIAccrual.objects.filter(date__range=[first_day, now.date()])
                        .values_list("date", flat=True).distinct())
    balances = {}
    for user_id, day, savings, investment, target in DailyROIAccrual.objects.filter(
        user_id__in=[r[0] for r in referrals], date__range=[first_day, now.date()],
    ).values_list("user_id", "date", "savings_balance", "investment_balance", "target_savings_balance"):
        balances[(user_id, day)] = savings + investment + target

    broken = [
        user_id for user_id, confirmed_at in referrals
        if any(balances.get((user_id, d), 0) < AMBASSADOR_REFERRAL_SAVINGS_THRESHOLD
               for d in snapshot_days if d > confirmed_at.date())
    ]
    CustomUser.objects.filter(id__in=broken).update(referral_hold_broken_at=now)
    return list(CustomUser.objects.filter(id__in=broken).select_related("referral"))


class AmbassadorMonthlyReport(models.Model):
    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("approved", "Approved"),
        ("rejected", "Rejected"),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ambassador_reports",
    )

    month = models.CharField(max_length=7, db_index=True)  # YYYY-MM

    # system / prefilled submitted values
    signups_submitted = models.PositiveIntegerField(default=0)
    confirmed_submitted = models.PositiveIntegerField(default=0)
    savings_submitted = models.DecimalField(
        max_digits=12, decimal_places=2, default=Decimal("0.00")
    )
    attendance_submitted = models.PositiveIntegerField(default=0)
    others_submitted = models.PositiveIntegerField(default=0)

    # user-editable submitted values
    coursera_submitted = models.PositiveIntegerField(default=0)
    social_media_submitted = models.PositiveIntegerField(default=0)
    abroad_confirmed_submitted = models.PositiveIntegerField(default=0)
    events_submitted = models.PositiveIntegerField(default=0)
    reshares_submitted = models.PositiveIntegerField(default=0)
    notes = models.TextField(blank=True, null=True)

    # evidence
    coursera_certificate = models.ImageField(
        upload_to="ambassador_reports/", blank=True, null=True
    )
    social_media_evidence = models.ImageField(
        upload_to="ambassador_reports/", blank=True, null=True
    )
    abroad_signups_evidence = models.ImageField(
        upload_to="ambassador_reports/", blank=True, null=True
    )
    events_evidence = models.ImageField(
        upload_to="ambassador_reports/", blank=True, null=True
    )
    reshares_evidence = models.ImageField(
        upload_to="ambassador_reports/", blank=True, null=True
    )

    # admin-reviewed values
    signups_approved = models.PositiveIntegerField(default=0)
    confirmed_approved = models.PositiveIntegerField(default=0)
    savings_approved = models.DecimalField(
        max_digits=12, decimal_places=2, default=Decimal("0.00")
    )
    attendance_approved = models.PositiveIntegerField(default=0)
    others_approved = models.PositiveIntegerField(default=0)

    coursera_approved = models.PositiveIntegerField(default=0)
    social_media_approved = models.PositiveIntegerField(default=0)
    abroad_confirmed_approved = models.PositiveIntegerField(default=0)
    events_approved = models.PositiveIntegerField(default=0)
    reshares_approved = models.PositiveIntegerField(default=0)
    # Measured by the system (see first_deposit_referral_counts), not
    # submitted by the ambassador.
    first_deposits_approved = models.PositiveIntegerField(default=0)

    # points breakdown
    signup_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    confirmed_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    savings_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    attendance_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    coursera_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    social_media_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    abroad_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    events_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    reshares_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    others_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    first_deposit_points_awarded = models.DecimalField(
        max_digits=8, decimal_places=2, default=Decimal("0.00")
    )
    total_points_awarded = models.DecimalField(
        max_digits=10, decimal_places=2, default=Decimal("0.00")
    )

    # stipend
    stipend_amount = models.DecimalField(
        max_digits=12, decimal_places=2, default=Decimal("0.00")
    )
    stipend_paid = models.BooleanField(default=False)

    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    admin_note = models.TextField(blank=True, null=True)
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="approved_ambassador_reports",
    )
    approved_at = models.DateTimeField(blank=True, null=True)

    submitted_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ["user", "month"]
        ordering = ["-submitted_at"]

    def __str__(self):
        return f"{self.user.email} - {self.month} - {self.status}"

    def set_stipend_from_points(self):
        self.stipend_amount = (self.total_points_awarded or Decimal("0.00")) * Decimal(
            "100"
        )

    def recalculate_points(self):
        config = AmbassadorPointConfig.get_active()

        signup_points = Decimal(str(self.signups_approved or 0)) * Decimal(
            str(config.signup_points or 0)
        )
        if signup_points > Decimal(str(config.signup_points_cap or 0)):
            signup_points = Decimal(str(config.signup_points_cap or 0))

        confirmed_points = Decimal(str(self.confirmed_approved or 0)) * Decimal(
            str(config.confirmed_points or 0)
        )

        savings_units = Decimal(str(self.savings_approved or 0)) / Decimal("10000")
        savings_points = savings_units * Decimal(
            str(config.savings_points_per_10000 or 0)
        )
        if savings_points > Decimal(str(config.savings_points_cap or 0)):
            savings_points = Decimal(str(config.savings_points_cap or 0))

        attendance_points = Decimal(str(self.attendance_approved or 0)) * Decimal(
            str(config.attendance_points or 0)
        )
        coursera_points = Decimal(str(self.coursera_approved or 0)) * Decimal(
            str(config.coursera_points or 0)
        )
        social_media_points = Decimal(str(self.social_media_approved or 0)) * Decimal(
            str(config.social_media_points or 0)
        )
        abroad_points = Decimal(str(self.abroad_confirmed_approved or 0)) * Decimal(
            str(config.abroad_confirmed_points or 0)
        )
        events_points = Decimal(str(self.events_approved or 0)) * Decimal(
            str(config.myfund_event_points or 0)
        )
        reshares_points = Decimal(str(self.reshares_approved or 0)) * Decimal(
            str(config.reshares_points or 0)
        )
        others_points = Decimal(str(self.others_approved or 0)) * Decimal(
            str(config.other_points or 0)
        )

        self.signup_points_awarded = signup_points
        self.confirmed_points_awarded = confirmed_points
        self.savings_points_awarded = savings_points
        self.attendance_points_awarded = attendance_points
        self.coursera_points_awarded = coursera_points
        self.social_media_points_awarded = social_media_points
        self.abroad_points_awarded = abroad_points
        self.events_points_awarded = events_points
        self.reshares_points_awarded = reshares_points
        self.others_points_awarded = others_points
        first_deposit_points = Decimal(str(self.first_deposits_approved or 0)) * Decimal(
            str(config.first_deposit_points or 0)
        )
        self.first_deposit_points_awarded = first_deposit_points

        self.total_points_awarded = (
            signup_points
            + confirmed_points
            + first_deposit_points
            + savings_points
            + attendance_points
            + coursera_points
            + social_media_points
            + abroad_points
            + events_points
            + reshares_points
            + others_points
        )

        # 1 point = ₦100
        self.stipend_amount = (self.total_points_awarded or Decimal("0.00")) * Decimal(
            "100"
        )

    def copy_submitted_to_approved_defaults(self):
        self.signups_approved = self.signups_submitted
        self.confirmed_approved = self.confirmed_submitted
        self.savings_approved = self.savings_submitted
        self.attendance_approved = self.attendance_submitted
        self.others_approved = self.others_submitted
        self.coursera_approved = self.coursera_submitted
        self.social_media_approved = self.social_media_submitted
        self.abroad_confirmed_approved = self.abroad_confirmed_submitted
        self.events_approved = self.events_submitted
        self.reshares_approved = self.reshares_submitted
        config = AmbassadorPointConfig.get_active()
        # Measured, not taken from the submission: a confirmed referral who
        # pulled their savings out during the hold doesn't count (anti-gaming).
        self.confirmed_approved = confirmed_referral_counts(
            [self.user_id], self.month
        ).get(self.user_id, 0)
        self.first_deposits_approved = first_deposit_referral_counts(
            [self.user_id], self.month, config.first_deposit_min_amount
        ).get(self.user_id, 0)


class AmbassadorReportEvidence(models.Model):
    """Extra proof images for one evidence type on a monthly report (e.g.
    several Coursera certificates). The first image stays in the report's
    own field (coursera_certificate, ...) so older app versions and the
    admin keep working; these are the second image onwards."""

    FIELDS = ("coursera_certificate", "social_media_evidence", "abroad_signups_evidence",
              "events_evidence", "reshares_evidence")

    report = models.ForeignKey(AmbassadorMonthlyReport, on_delete=models.CASCADE, related_name="extra_evidence")
    field = models.CharField(max_length=40, choices=[(f, f.replace("_", " ").title()) for f in FIELDS])
    image = models.ImageField(upload_to="ambassador_reports/")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["field", "id"]

    def __str__(self):
        return f"{self.get_field_display()} for report {self.report_id}"


class AmbassadorAttendanceSubmission(RecommendationReviewMixin):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ambassador_attendance_submissions",
    )
    email = models.EmailField()
    attendance_date = models.DateField(null=True, blank=True)
    takeaway = models.TextField()
    recommendation = models.TextField()

    month = models.CharField(max_length=7, db_index=True)  # YYYY-MM
    # Saturday date that starts the ambassador meeting week, e.g. 2026-10-24.
    week_key = models.CharField(max_length=20, db_index=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ["user", "week_key"]
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.email} - {self.week_key} - {self.attendance_date}"


class FinanceMetricSnapshot(models.Model):
    PERIOD_CHOICES = (
        ("daily", "Daily"),
        ("monthly", "Monthly"),
        ("yearly", "Yearly"),
    )

    period_type = models.CharField(
        max_length=20, choices=PERIOD_CHOICES, default="monthly"
    )
    period_start = models.DateField(db_index=True)
    period_end = models.DateField(db_index=True)

    abrupt_withdrawal_revenue = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    float_gross_revenue = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    roi_payable_to_users = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    float_net_profit = models.DecimalField(max_digits=14, decimal_places=2, default=0)

    property_sales_revenue = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    rent_commission_revenue = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )

    # Real operating expenses, added 2026-09 - previously total_expenses
    # was only roi_payable_to_users. payroll_expense sums actual credited
    # PayrollEntry amounts in the period; ambassador_stipend_expense sums
    # confirmed "... Stipend" credit Transactions (see
    # CustomUserAdmin.credit_stipend_and_notify in admin.py) paid out to
    # ambassadors in the period; operating_expenses sums OperatingExpense
    # ledger entries (software/hosting/marketing/etc.) logged for the
    # period.
    payroll_expense = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    ambassador_stipend_expense = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    operating_expenses = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )

    total_revenue = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    total_expenses = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    net_profit = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    profit_margin = models.DecimalField(max_digits=7, decimal_places=2, default=0)

    total_savings_balance = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )
    total_investment_balance = models.DecimalField(
        max_digits=14, decimal_places=2, default=0
    )

    notes = models.TextField(blank=True, null=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("period_type", "period_start", "period_end")
        ordering = ["-period_start"]

    def __str__(self):
        return f"{self.period_type.title()} Finance Snapshot: {self.period_start} - {self.period_end}"


# Recurring/one-off operating costs (software subscriptions, hosting,
# marketing, legal, etc.) - logged month-to-month by a founder rather than
# hardcoded as a single average, since costs like annual subscription
# renewals spike in specific months and a flat average would smear that
# out. Summed by date_incurred within calculate_finance_metrics's period
# range (finance_metrics.py) into the P&L's operating_expenses line.
class OperatingExpense(models.Model):
    CATEGORY_CHOICES = [
        ("software", "Software & Tools"),
        ("infrastructure", "Infrastructure & Hosting"),
        ("marketing", "Marketing"),
        ("legal", "Legal & Compliance"),
        ("office", "Office & Admin"),
        ("other", "Other"),
    ]

    description = models.CharField(max_length=200)
    category = models.CharField(
        max_length=30, choices=CATEGORY_CHOICES, default="other"
    )
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    date_incurred = models.DateField(
        help_text="Which day/month this expense counts toward in the P&L.",
    )
    notes = models.TextField(blank=True, null=True)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="added_operating_expenses",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-date_incurred", "-created_at"]

    def __str__(self):
        return f"{self.description} - ₦{self.amount} ({self.date_incurred})"


class Employee(models.Model):

    DEPARTMENT_CHOICES = [
        ("Tech", "Tech"),
        ("Engagement", "Engagement"),
        ("Media and Communications", "Media and Communications"),
        ("CX", "CX"),
        ("Operations", "Operations"),
        ("Property", "Property"),
        ("Other", "Other"),
    ]

    name = models.CharField(max_length=100)
    email = models.EmailField(unique=True)
    monthly_amount = models.DecimalField(max_digits=10, decimal_places=2)

    department = models.CharField(
        max_length=50, choices=DEPARTMENT_CHOICES, default="Other"
    )

    is_active = models.BooleanField(default=True)

    date_added = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} ({self.email})"


class TemporaryAdminAccess(models.Model):
    """A time-bound, least-privilege admin grant.

    This deliberately does not use ``CustomUser.is_staff``: that flag grants
    access to the whole admin API.  New scopes should be added explicitly,
    rather than treating this as a generic staff-role substitute.
    """

    USERS_LOOKUP = "users_lookup"
    ACCESS_CHOICES = [(USERS_LOOKUP, "Users lookup (read-only)")]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="temporary_admin_accesses",
    )
    access_type = models.CharField(max_length=40, choices=ACCESS_CHOICES)
    expires_at = models.DateTimeField(db_index=True)
    granted_at = models.DateTimeField(auto_now_add=True)
    granted_by = models.EmailField(blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "access_type"],
                name="one_temporary_admin_access_per_scope",
            )
        ]

    @property
    def is_active(self):
        return self.expires_at > timezone.now()

    def __str__(self):
        return f"{self.user.email} — {self.access_type} until {self.expires_at:%Y-%m-%d %H:%M %Z}"


class PayrollRun(models.Model):
    month_label = models.CharField(max_length=50)
    reason = models.CharField(max_length=100, default="MyFund Allowance")
    is_test = models.BooleanField(default=False)
    test_email = models.EmailField(null=True, blank=True)
    executed_at = models.DateTimeField(auto_now_add=True)
    executed_by = models.CharField(max_length=150, blank=True)

    def __str__(self):
        return f"{self.month_label} {'(TEST)' if self.is_test else ''}"


class PayrollEntry(models.Model):
    STATUS_CHOICES = [
        ("pending", "Pending (Draft)"),
        ("credited", "Credited"),
        ("test_run", "Test Run"),
        ("user_not_found", "User Not Found"),
        ("failed", "Failed"),
    ]
    run = models.ForeignKey(
        PayrollRun, on_delete=models.CASCADE, related_name="entries"
    )
    employee = models.ForeignKey(Employee, on_delete=models.SET_NULL, null=True)
    email = models.EmailField()
    name = models.CharField(max_length=100, blank=True)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    description = models.CharField(max_length=150, blank=True)
    balance_before = models.DecimalField(
        max_digits=11, decimal_places=2, null=True, blank=True
    )
    balance_after = models.DecimalField(
        max_digits=11, decimal_places=2, null=True, blank=True
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="pending")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} - ₦{self.amount} - {self.status}"


class InfluencerApplication(models.Model):
    TSHIRT_SIZES = [('S','S'), ('M','M'), ('L','L'), ('XL','XL'), ('XXL','XXL')]
    CONTACT_METHODS = [('whatsapp','WhatsApp'), ('email','Email')]

    user = models.OneToOneField(CustomUser, on_delete=models.CASCADE, related_name='influencer_application')
    # Blank defaults exist only to backfill the one pre-existing test row
    # from before this field existed - the serializer always requires a
    # real value on every future submission.
    why_influencer = models.TextField(default='')
    niche = models.CharField(max_length=150, default='')
    monthly_content = models.PositiveIntegerField()
    monthly_signups = models.PositiveIntegerField()
    monthly_savers = models.PositiveIntegerField()
    # Self-reported total across every platform, not per-platform - asked
    # once up front rather than once per link, since what matters for
    # screening is overall reach, not how it's split.
    total_followers = models.PositiveIntegerField(default=0)
    social_links = models.TextField()
    engagement_rate = models.CharField(max_length=100, blank=True)
    portfolio_link = models.TextField(blank=True)
    plan = models.TextField()
    contact_method = models.CharField(max_length=10, choices=CONTACT_METHODS, default='email')
    tshirt_size = models.CharField(max_length=4, choices=TSHIRT_SIZES, default='M')
    # Sets the open-ended-vs-6-month-cohort expectation up front rather
    # than as a surprise later, same self-attested pattern as
    # follow_confirmed below.
    commitment_confirmed = models.BooleanField(default=False)
    # Self-attested only ("I confirm I follow MyFund on social media") -
    # not independently verified, since that would need a separate OAuth
    # integration per platform.
    follow_confirmed = models.BooleanField(default=False)
    status = models.CharField(max_length=12, default='pending', choices=[('pending','Pending'),('approved','Approved'),('rejected','Rejected')])
    review_reason = models.TextField(blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

# Separate recruitment records; submitting an application never grants a role.
from .ambassador_application_models import AmbassadorIntake, AmbassadorApplication, AmbassadorEmailChallenge
# FOYA Global Honors 2026 voting campaign (Home banner + max 3 pushes).
from .foya_models import FoyaCampaign, FoyaPush, FoyaEvent
# In-app ambassador book reader progress.
from .book_models import BookReadingProgress
# Shareholder dashboard role and published reports (board resolution, Dec 2026).
from .shareholder_models import Shareholder, ShareholderReport, ShareholderAccessLog
# Halal mode on/off history (see halal_mode.py).
from .halal_models import HalalModeChange
from .merch_models import MerchOrder


class AmbassadorPerformanceNotificationState(models.Model):
    """Separate delivery baselines for each ambassador's cohort-wide points rank."""
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE)
    cohort = models.ForeignKey(AmbassadorCohort, on_delete=models.CASCADE)
    channels = models.JSONField(default=dict)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "cohort"], name="unique_ambassador_notification_scope")]
from .statement_models import SavingsStatement  # noqa: E402,F401
from .direct_debit_models import BankMandate  # noqa: E402,F401
from .exec_interest_models import ExecutiveInterest  # noqa: E402,F401
from .other_income_models import OtherIncome  # noqa: E402,F401
