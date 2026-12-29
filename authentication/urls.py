from . import ambassador_application_views as applications
from .graduation_views import graduation
from .book_views import book_access, book_progress, book_read
from .first_savings import first_save_guide_event, first_savings_status_view
from .groupbuy_interest import admin_groupbuy_interests, my_groupbuy_interests, register_groupbuy_interest
from .wrapped import my_wrapped, wrapped_share_story, wrapped_share_token
from django.urls import path, include
from .finance_report import AdminFinanceReportView, AdminOtherIncomeDeleteView, AdminOtherIncomeView
from .payouts import AdminPayoutHistoryView, AdminStipendBulkPayView
from .request_views import requests_list, request_action, ambassador_export_link, ambassador_export, remind_application_drafts
from .active_saver_views import active_saver_interview, active_saver_mine, active_saver_request, active_saver_upload, my_saving_streak, saver_story_link, saver_story_prompt
from .top_saver_views import top_saver_interview, top_saver_video, top_saver_claim, top_saver_claim_start, top_saver_stories
from .statement_views import download_savings_statement, preview_savings_statement, verify_savings_statement
from .exec_interest import admin_exec_interests, start_exec_interest, submit_exec_interest
from .ambassador_leaders import leader_hub, leader_message
from .halal_mode import halal_mode
from .merch import merch_address_place, merch_address_suggest, merch_cancel, merch_home, merch_pay, merch_quote, merch_shipbubble_webhook, merch_verify
from .shareholder_views import shareholder_dashboard, shareholder_report_detail, shareholder_reports
from .direct_debit import direct_debit_overview, direct_debit_autosave, direct_debit_mandate_status, direct_debit_cancel_mandate, direct_debit_quicksave, direct_debit_quicksave_status
from .foya import foya_today, foya_event, foya_admin, foya_admin_positions
from . import views
from .leaderboard_privacy import leaderboard_privacy
from django.conf import settings
from django.conf.urls.static import static
from django.urls import re_path
from django.contrib import admin
from rest_framework.routers import DefaultRouter
from .views import (
    KYCUpdateView,
    get_user_by_email,
    KYCApprovalViewSet,
    BuyPropertyView,
    UserTransactionListView,
    AccountBalancesAPIView,
    TopReferralsAPIView,
    delete_my_account,
    send_email,
    save_template,
    delete_template,
    get_template,
    update_template,
    get_all_users,
    unsubscribe_user,
    resubscribe_user,
    set_default_card,
    target_savings_total,
    CurrentMonthFinancialView,
    FinancialHistoryView,
    AllUsersMonthlyTotalsView,
    NotificationListCreateView,
    mark_notification_as_read,
    mark_all_notifications_as_read,
    send_admin_notification,
    get_my_push_notifications,
    send_admin_push_notification,
    save_expo_push_token,
    remove_expo_push_token,
    earnings_summary,
    get_or_create_dva_account,
    initiate_dva_quicksave,
    initiate_dva_quickinvest,
    requery_my_dva_payments,
    remove_dva_account,
    profile_picture_update_base64,
    AmbassadorMonthlyReportCreateView,
    AmbassadorMonthlyReportStatusView,
    AmbassadorPerformanceReportView,
    AmbassadorCertificateDismissView,
    submit_ambassador_attendance,
    AdminFinanceMetricsView,
    request_phone_change,
    verify_phone_change,
    approve_phone_change_view,
)
from django.views.decorators.csrf import csrf_exempt
from authentication.views import CustomGraphQLView
from authentication.schema import schema  # Adjust the import path
from graphql_jwt.decorators import jwt_cookie
from .ai_views import admin_ai_chat
from .action_views import (
    approve_bank_transfer_action,
    approve_invest_transfer_action,
    approve_withdrawal_action,
    mark_bank_transfer_abandoned_action,
    mark_invest_transfer_abandoned_action,
)

router = DefaultRouter()
router.register(r"bank-accounts", views.BankAccountViewSet, basename="bank-account")


urlpatterns = [
    # FOYA voting campaign (Home banner + push tap)
    path("foya-campaign/today/", foya_today, name="foya_today"),
    path("foya-campaign/event/", foya_event, name="foya_event"),
    path("admin/foya/", foya_admin, name="foya_admin"),
    path("admin/foya/positions/", foya_admin_positions, name="foya_admin_positions"),
    path("ambassador/applications/config/", applications.application_config),
    path("ambassador/applications/lookup/", applications.lookup_email),
    path("ambassador/applications/password/", applications.password_login),
    path("ambassador/applications/code/", applications.request_code),
    path("ambassador/applications/verify/", applications.verify_code),
    path("ambassador/applications/draft/", applications.application_draft),
    path("ambassador/applications/submit/", applications.application_submit),
    path("ambassador/applications/video/", applications.application_video),
    # Influencer portal (www.myfundmobile.com/influencer) - same engine, own questions.
    path("influencer/applications/config/", applications.application_config, {"programme": "influencer"}),
    path("influencer/applications/lookup/", applications.lookup_email, {"programme": "influencer"}),
    path("influencer/applications/password/", applications.password_login, {"programme": "influencer"}),
    path("influencer/applications/code/", applications.request_code, {"programme": "influencer"}),
    path("influencer/applications/verify/", applications.verify_code, {"programme": "influencer"}),
    path("influencer/applications/draft/", applications.application_draft, {"programme": "influencer"}),
    path("influencer/applications/submit/", applications.application_submit, {"programme": "influencer"}),
    path("influencer/applications/video/", applications.application_video, {"programme": "influencer"}),

    path("ambassador/graduation/", graduation),
    path("books/<slug:slug>/access/", book_access),
    path("books/<slug:slug>/progress/", book_progress),
    path("books/<slug:slug>/read/<str:token>/", book_read),
    path("first-savings/status/", first_savings_status_view),
    path("first-savings/guide/", first_save_guide_event),
    path("wrapped/", my_wrapped),
    path("wrapped/share-token/", wrapped_share_token),
    path("wrapped/share/<str:token>/", wrapped_share_story),
    path("groupbuy-interest/", my_groupbuy_interests),
    path("groupbuy-interest/<int:property_id>/", register_groupbuy_interest),
    path("admin/groupbuy-interests/", admin_groupbuy_interests),
    path("top-saver/interview/", top_saver_interview, name="top_saver_interview"),
    path("top-saver/interview/video/", top_saver_video, name="top_saver_interview_video"),
    path("top-saver/claim/", top_saver_claim, name="top_saver_claim"),
    path("top-saver/claim/start/", top_saver_claim_start, name="top_saver_claim_start"),
    path("top-saver/stories/", top_saver_stories, name="top_saver_stories"),
    path("active-saver/interview/", active_saver_interview, name="active_saver_interview"),
    path("active-saver/interview/upload/", active_saver_upload, name="active_saver_upload"),
    path("active-saver/request/", active_saver_request, name="active_saver_request"),
    path("active-saver/mine/", active_saver_mine, name="active_saver_mine"),
    path("saver-story/prompt/", saver_story_prompt, name="saver_story_prompt"),
    path("saver-story/link/", saver_story_link, name="saver_story_link"),
    path("saving-streak/", my_saving_streak, name="my_saving_streak"),
    path("savings-statement/", download_savings_statement, name="download_savings_statement"),
    path("savings-statement/preview/", preview_savings_statement, name="preview_savings_statement"),
    path("savings-statement/verify/<str:code>/", verify_savings_statement, name="verify_savings_statement"),
    path("admin/requests/", requests_list, name="admin_requests"),
    path("admin/requests/ambassador/export-link/", ambassador_export_link, name="admin_ambassador_export_link"),
    path("admin/requests/ambassador/export/", ambassador_export, name="admin_ambassador_export"),
    path("admin/requests/applications/<str:programme>/remind/", remind_application_drafts, name="admin_application_drafts_remind"),
    path("admin/requests/<str:kind>/<int:pk>/action/", request_action, name="admin_request_action"),
    # Website applications (Influencer Portal) have UUID ids.
    path("admin/requests/<str:kind>/<uuid:pk>/action/", request_action, name="admin_request_action_uuid"),
    # Authentication APIs
    path("signup/", views.signup, name="signup"),
    path("confirm-otp/", views.confirm_otp, name="confirm-otp"),
    path("resend-otp/", views.resend_otp, name="resend-otp"),
    path("auth/google/", views.google_auth_signin, name="google-auth-signin"),
    path(
        "auth/google/complete-signup/",
        views.google_complete_signup,
        name="google-complete-signup",
    ),
    path("auth/apple/", views.apple_auth_signin, name="apple-auth-signin"),
    path(
        "auth/apple/complete-signup/",
        views.apple_complete_signup,
        name="apple-complete-signup",
    ),
    path("login/", views.CustomObtainAuthToken.as_view(), name="login"),
    path("admin/login/", views.CustomObtainAuthToken.as_view(), name="admin-login"),
    path(
        "ambassador/login/",
        views.CustomObtainAuthToken.as_view(),
        name="ambassador-login",
    ),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path(
        "test-email/", views.test_email, name="test-email"
    ),  # Use this to test if your email sending functionality is working.
    path(
        "test-sms/", views.test_sms, name="test-sms"
    ),  # Use this to test if your SMS sending functionality is working.
    path(
        "request-password-reset/",
        views.request_password_reset,
        name="request-password-reset",
    ),
    path("reset-password/", views.reset_password, name="reset-password"),
    #
    # Profile-related APIs
    path("get-user-profile/", views.get_user_profile, name="get-user-profile"),
    path("update-user-profile/", views.update_user_profile, name="update-user-profile"),
    path(
        "profile-picture-update-base64/",
        profile_picture_update_base64,
        name="profile_picture_update_base64",
    ),
    path(
        "profile-picture-update/",
        views.profile_picture_update,
        name="profile-picture-update",
    ),
    path("request-phone-change/", request_phone_change),
    path("verify-phone-change/", verify_phone_change),
    path("approve-phone-change/", approve_phone_change_view),
    #
    # # Savings goal-related APIs
    path("update-savings-goal/", views.update_savings_goal, name="update-savings-goal"),
    # Admin-related APIs
    path("send-message/<int:recipient_id>/", views.send_message, name="send-message"),
    path("get-messages/<int:recipient_id>/", views.get_messages, name="get-messages"),
    path(
        "send-admin-reply/<int:message_id>/",
        views.send_admin_reply,
        name="send-admin-reply",
    ),
    path(
        "admin/authentication/message/<int:message_id>/reply/",
        views.reply_to_message,
        name="admin-reply-to-message",
    ),
    # Bank-related APIs
    # NOT "api/" here - myfundproject/urls.py already includes this whole
    # module under "api/" (`path("api/", include("authentication.urls"))`),
    # so an extra "api/" prefix here doubled it to /api/api/bank-accounts/...
    # for every router-based endpoint (bank-accounts/resolve/ included) -
    # a genuine 404 for any client correctly calling /api/bank-accounts/...
    #
    # router.urls itself moved to the very end of this list (see bottom of
    # file) - DRF's default router pk pattern (bank-accounts/<pk>/) uses a
    # permissive [^/.]+ regex that matches ANY string, so "get-bank-accounts"
    # and "set-default" were matching THAT pattern first whenever this
    # include was placed above them, 404ing as if pk="get-bank-accounts"
    # were being looked up. Explicit literal paths must be listed (and
    # resolved) before this catch-all-ish router include, never after.
    path("add-bank-account/", views.add_bank_account, name="add-bank-account"),
    path(
        "delete-bank-account/<int:bank_account_id>/",
        views.delete_bank_account,
        name="delete-bank-account",
    ),
    path(
        "bank-accounts/get-bank-accounts/", views.get_user_banks, name="get_user_banks"
    ),
    path(
        "bank-accounts/set-default/",
        views.set_default_bank_account,
        name="set_default_bank_account",
    ),
    # Card-related APIs
    path("cards/", views.UserCardListView.as_view(), name="user_cards"),
    path("cards/remove/", views.remove_card, name="remove_card"),
    path("cards/set-default/", views.set_default_card, name="set_default_card"),
    # Accounts-related APIs
    path(
        "get-account-balances/",
        AccountBalancesAPIView.as_view(),
        name="get-account-balances",
    ),
    path(
        "user-transactions/",
        UserTransactionListView.as_view(),
        name="user-transactions",
    ),
    path(
        "graphql/",
        csrf_exempt(
            jwt_cookie(CustomGraphQLView.as_view(graphiql=True, schema=schema))
        ),
    ),
    # Savings-related APIs
    path("quicksave/", views.quicksave, name="quicksave"),
    path(
        "activate-autosave/", views.autosave, name="autosave"
    ),  # Make sure to use the correct view function
    path("deactivate-autosave/", views.deactivate_autosave, name="deactivate_autosave"),
    # AutoSave from a bank account, no card (Paystack Direct Debit)
    path("direct-debit/", direct_debit_overview, name="direct_debit_overview"),
    path("direct-debit/autosave/", direct_debit_autosave, name="direct_debit_autosave"),
    path("direct-debit/quicksave/", direct_debit_quicksave, name="direct_debit_quicksave"),
    path("direct-debit/quicksave/<str:reference>/", direct_debit_quicksave_status, name="direct_debit_quicksave_status"),
    path("direct-debit/mandates/<int:mandate_id>/", direct_debit_mandate_status, name="direct_debit_mandate_status"),
    path("direct-debit/mandates/<int:mandate_id>/cancel/", direct_debit_cancel_mandate, name="direct_debit_cancel_mandate"),
    path(
        "get-autosave-settings/", views.get_autosave_status, name="get_autosave_status"
    ),
    # Investment-related APIs
    path("quickinvest/", views.quickinvest, name="quickinvest"),
    path("activate-autoinvest/", views.autoinvest, name="autoinvest"),
    path(
        "deactivate-autoinvest/",
        views.deactivate_autoinvest,
        name="deactivate_autoinvest",
    ),
    path(
        "get-autoinvest-settings/",
        views.get_autoinvest_status,
        name="get_autoinvest_status",
    ),
    # Withdrawals-related APIs
    path(
        "savings-to-investment/",
        views.savings_to_investment,
        name="savings-to-investment",
    ),
    path("wallet-to-savings/", views.wallet_to_savings, name="wallet_to_savings"),
    path(
        "wallet-to-investment/", views.wallet_to_investment, name="wallet_to_investment"
    ),
    path(
        "withdraw-to-bank/", views.withdraw_to_local_bank, name="withdraw_to_local_bank"
    ),
    path(
        "process-withdrawal-to-bank/",
        views.process_withdrawal_to_local_bank,
        name="process_withdrawal_to_local_bank",
    ),
    path(
        "cancel-scheduled-withdrawal/",
        views.cancel_scheduled_withdrawal,
        name="cancel_scheduled_withdrawal",
    ),
    path(
        "wallet-transfer/",
        views.wallet_transfer_view,  # ✅ updated view name
        name="wallet_transfer",  # same name, no issue
    ),
    path("delete-my-account/", delete_my_account, name="delete-my-account"),
    path("get-user-by-email/", get_user_by_email, name="get-user-by-email"),
    path(
        "app-version/",
        views.get_app_version_config,
        name="get_app_version_config",
    ),
    # Property-related APIs
    path("buy-property/", BuyPropertyView.as_view(), name="buy-property"),
    path(
        "get-all-property-details/",
        views.get_all_property_details,
        name="get-all-property-details",
    ),
    # Top savers
    path("top-savers/", views.get_top_savers, name="top_savers"),
    path("top-savers/privacy/", leaderboard_privacy, name="top_savers_privacy"),
    path(
        "top-savers/<int:month>/<int:year>/",
        views.get_past_top_savers,
        name="get_past_top_savers",
    ),
    # KYC Update API
    path("update-kyc/", KYCUpdateView.as_view(), name="kyc-update"),
    # Endpoint for KYC update
    path("get-kyc-status/", views.GetKYCStatusView.as_view(), name="get-kyc-status"),
    path(
        "kyc-approval/approve/<int:pk>/",
        KYCApprovalViewSet.as_view({"post": "approve_kyc"}),
        name="approve-kyc",
    ),
    path(
        "kyc-approval/reject/<int:pk>/",
        KYCApprovalViewSet.as_view({"post": "reject_kyc"}),
        name="reject-kyc",
    ),
    # Alert Messages API
    path(
        "create-alert-message/", views.create_alert_message, name="create_alert_message"
    ),
    path("get-alert-messages/", views.get_alert_messages, name="get_alert_messages"),
    # Bank Transfer API
    path(
        "initiate-save-transfer/",
        views.initiate_bank_transfer,
        name="initiate_bank_transfer",
    ),
    path(
        "initiate-invest-transfer/",
        views.initiate_invest_transfer,
        name="initiate_invest_transfer",
    ),
    path("message-admin/", views.message_admin, name="message-admin"),
    # DVAs
    path("dva/account/", get_or_create_dva_account, name="get_or_create_dva_account"),
    path("dva/quicksave/", initiate_dva_quicksave, name="initiate_dva_quicksave"),
    path("dva/quickinvest/", initiate_dva_quickinvest, name="initiate_dva_quickinvest"),
    path(
        "initiate-dva-quicksave/", initiate_dva_quicksave, name="initiate_dva_quicksave"
    ),
    path(
        "requery-my-dva-payments/",
        requery_my_dva_payments,
        name="requery_my_dva_payments",
    ),
    path("dva/remove/", remove_dva_account, name="remove_dva_account"),
    # PIN Management APIs
    path("update-myfundpin/", views.update_myfund_pin, name="update-myfundpin"),
    path("has-myfundpin/", views.has_myfund_pin, name="has-myfundpin"),
    path("validate-myfundpin/", views.validate_myfund_pin, name="validate_myfundpin"),
    path("submit_otp/", views.paystack_submit_otp, name="submit_otp"),
    path("paystack-webhook/", views.paystack_webhook, name="paystack-webhook"),
    path("send-pin-reset-otp/", views.send_pin_reset_otp, name="send_pin_reset_otp"),
    path(
        "verify-otp-reset-pin/",
        views.verify_otp_and_reset_pin,
        name="verify_otp_reset_pin",
    ),
    # Admin Related APIs
    path("get-all-users/", views.get_all_users, name="get_all_users"),
    path("send-email/", send_email, name="send_email"),
    path("save-template/", save_template, name="save_template"),
    path("get-templates/", views.get_templates, name="get_templates"),
    path("delete-template/<str:template_id>/", delete_template, name="delete_template"),
    path("edit-template/<int:template_id>/", get_template, name="get_template"),
    path("update-template/<int:template_id>/", update_template, name="update_template"),
    path("users/", get_all_users, name="get_all_users"),
    path("unsubscribe/", unsubscribe_user, name="unsubscribe_user"),
    path("resubscribe/", resubscribe_user, name="resubscribe_user"),
    path(
        "first_time_savers/",
        views.first_ever_transaction_in_month,
        name="first_time_savers",
    ),
    # Group Contribution Related APIs
    path(
        "groupbuy/",
        views.get_active_public_groupbuys,
        name="get_active_public_groupbuys",
    ),
    path(
        "groupbuy/slideshow/",
        views.get_groupbuy_slideshow,
        name="get_groupbuy_slideshow",
    ),
    path("groupbuy/create/", views.create_groupbuy, name="create_groupbuy"),
    path(
        "groupbuy/<int:property_id>/",
        views.get_groupbuy_by_property,
        name="get_groupbuy_by_property",
    ),
    path(
        "groupbuy/detail/<str:group_id>/",
        views.get_groupbuy_by_id,
        name="get_groupbuy_by_id",
    ),
    path("groupbuy/join/<str:group_id>/", views.join_groupbuy, name="join_groupbuy"),
    path(
        "groupbuy/invite/<str:group_id>/",
        views.invite_to_groupbuy,
        name="invite_to_groupbuy",
    ),
    path(
        "groupbuy/share/<str:group_id>/",
        views.share_groupbuy,
        name="share_groupbuy",
    ),
    path(
        "groupbuy/contribute/<str:group_id>/",
        views.contribute_to_groupbuy,
        name="contribute_to_groupbuy",
    ),
    path(
        "groupbuy/contributions/<str:group_id>/",
        views.get_groupbuy_contributions,
        name="get_groupbuy_contributions",
    ),
    path("groupbuy/leave/<str:group_id>/", views.leave_groupbuy, name="leave_group"),
    path(
        "groupbuy/<str:group_id>/sell-to-myfund/",
        views.sell_groupbuy_to_myfund,
        name="sell_groupbuy_to_myfund",
    ),
    path(
        "groupbuy/<str:group_id>/list-for-sale/",
        views.list_groupbuy_share_for_sale,
        name="list_groupbuy_share_for_sale",
    ),
    path(
        "groupbuy/<str:group_id>/unlist/",
        views.unlist_groupbuy_share,
        name="unlist_groupbuy_share",
    ),
    path(
        "groupbuy/<str:group_id>/resale-listings/",
        views.get_groupbuy_resale_listings,
        name="get_groupbuy_resale_listings",
    ),
    path(
        "groupbuy/<str:group_id>/buy-share/",
        views.buy_groupbuy_share,
        name="buy_groupbuy_share",
    ),
    path(
        "groupbuy/<str:group_id>/chat/",
        views.get_groupbuy_chat_messages,
        name="get_groupbuy_chat_messages",
    ),
    path(
        "groupbuy/<str:group_id>/chat/send/",
        views.send_groupbuy_chat_message,
        name="send_groupbuy_chat_message",
    ),
    path("user/groupbuy/", views.get_user_groupbuys, name="get_user_groupbuys"),
    path(
        "user/groupbuy/invited/",
        views.get_invited_groupbuys,
        name="get_invited_groupbuys",
    ),
    path(
        "admin/groupbuy/expire-sweep/",
        views.trigger_groupbuy_expiry_sweep,
        name="trigger_groupbuy_expiry_sweep",
    ),
    path(
        "admin/groupbuy/income-sweep/",
        views.trigger_groupbuy_income_sweep,
        name="trigger_groupbuy_income_sweep",
    ),
    path(
        "admin/groupbuy/reminder-sweep/",
        views.trigger_groupbuy_reminder_sweep,
        name="trigger_groupbuy_reminder_sweep",
    ),
    path(
        "user/groupbuy/contributions/",
        views.get_user_groupbuy_contributions,
        name="get_user_groupbuy_contributions",
    ),
    path(
        "user/groupbuy/income-history/",
        views.get_user_groupbuy_income_history,
        name="get_user_groupbuy_income_history",
    ),
    # Target Savings URLs
    path(
        "target-savings/",
        views.TargetSavingsListCreate.as_view(),
        name="target-savings-list",
    ),
    path(
        "target-savings/<int:pk>/",
        views.TargetSavingsRetrieveUpdateDestroy.as_view(),
        name="target-savings-detail",
    ),
    path(
        "target-savings/<int:pk>/cancel/",
        views.cancel_target_saving,
        name="cancel-target-saving",
    ),
    path(
        "target-savings/total/", views.target_savings_total, name="target-savings-total"
    ),
    path(
        "target-savings/category-stats/",
        views.target_savings_category_stats,
        name="target-savings-category-stats",
    ),
    path(
        "target-savings/<int:pk>/retry/",
        views.retry_target_deduction,
        name="retry-target-deduction",
    ),
    path(
        "target-savings/<int:target_id>/force/",
        views.force_target_deduction,
        name="force-target-deduction",
    ),
    path(
        "target-savings/completed/",
        views.completed_target_savings,
        name="completed-target-savings",
    ),
    # MonthlyFinancial APIs
    path(
        "financials/current-month/",
        CurrentMonthFinancialView.as_view(),
        name="current-month-financial",
    ),
    path(
        "financials/history/", FinancialHistoryView.as_view(), name="financial-history"
    ),
    path("admin-totals/", AllUsersMonthlyTotalsView.as_view(), name="all-users-totals"),
    # Notification URLs
    path(
        "notifications/",
        NotificationListCreateView.as_view(),
        name="notifications-list",
    ),
    path(
        "notifications/<int:pk>/read/",
        mark_notification_as_read,
        name="mark-notification-read",
    ),
    path(
        "notifications/mark-all-read/",
        mark_all_notifications_as_read,
        name="mark-all-notifications-read",
    ),
    path(
        "admin/send-notification/",
        send_admin_notification,
        name="send-admin-notification",
    ),
    # ROI & Earnings URLs
    path("roi-summary/", views.get_roi_summary, name="roi-summary"),
    path("earnings/", earnings_summary, name="earnings-summary"),
    # PushNotification URLs
    path(
        "push-notifications/", get_my_push_notifications, name="get_push_notifications"
    ),
    path("admin/send-push/", send_admin_push_notification, name="send_admin_push"),
    path("push/save-token/", save_expo_push_token, name="save_push_token"),
    path("push/remove-token/", remove_expo_push_token, name="remove_push_token"),
    path("top-referrals/", TopReferralsAPIView.as_view(), name="top-referrals"),
    # Ambassadors
    path(
        "ambassador-report/",
        AmbassadorMonthlyReportCreateView.as_view(),
        name="ambassador-report",
    ),
    path(
        "ambassador-report/status/",
        AmbassadorMonthlyReportStatusView.as_view(),
        name="ambassador-report-status",
    ),
    path(
        "ambassador/performance-report/",
        AmbassadorPerformanceReportView.as_view(),
        name="ambassador-performance-report",
    ),
    path(
        "ambassador/certificate/dismiss/",
        AmbassadorCertificateDismissView.as_view(),
        name="ambassador-certificate-dismiss",
    ),
    path("ambassador-exec/interest/", submit_exec_interest, name="submit_exec_interest"),
    path("ambassador-exec/start/", start_exec_interest, name="start_exec_interest"),
    path("admin/exec-interests/", admin_exec_interests, name="admin_exec_interests"),
    path("ambassador/leader/", leader_hub, name="ambassador_leader_hub"),
    path("halal-mode/", halal_mode, name="halal_mode"),
    path("merch/", merch_home, name="merch_home"),
    path("merch/quote/", merch_quote, name="merch_quote"),
    path("merch/address/suggest/", merch_address_suggest, name="merch_address_suggest"),
    path("merch/address/place/<str:place_id>/", merch_address_place, name="merch_address_place"),
    path("merch/orders/<int:pk>/pay/", merch_pay, name="merch_pay"),
    path("merch/orders/<int:pk>/verify/", merch_verify, name="merch_verify"),
    path("merch/orders/<int:pk>/cancel/", merch_cancel, name="merch_cancel"),
    path("merch/shipbubble-webhook/", merch_shipbubble_webhook, name="merch_shipbubble_webhook"),
    path("merch/shipbubble-webhook", merch_shipbubble_webhook, name="merch_shipbubble_webhook_noslash"),
    path("shareholder/dashboard/", shareholder_dashboard, name="shareholder_dashboard"),
    path("shareholder/reports/", shareholder_reports, name="shareholder_reports"),
    path("shareholder/reports/<int:pk>/", shareholder_report_detail, name="shareholder_report_detail"),
    path("ambassador/leader/message/", leader_message, name="ambassador_leader_message"),
    path(
        "attendance/submit/",
        submit_ambassador_attendance,
        name="submit_ambassador_attendance",
    ),
    # AI
    path("admin-ai-chat/", admin_ai_chat, name="admin_ai_chat"),
    # DEEP LINKS FOR PUSH NOTIFICATIONS
    path(
        "admin-action/approve-bank-transfer/",
        approve_bank_transfer_action,
        name="action_approve_bank_transfer",
    ),
    path(
        "admin-action/approve-invest-transfer/",
        approve_invest_transfer_action,
        name="action_approve_invest_transfer",
    ),
    path(
        "admin-action/approve-withdrawal/",
        approve_withdrawal_action,
        name="action_approve_withdrawal",
    ),
    path(
        "admin-action/mark-bank-transfer-abandoned/",
        mark_bank_transfer_abandoned_action,
        name="action_abandon_bank_transfer",
    ),
    path(
        "admin-action/mark-invest-transfer-abandoned/",
        mark_invest_transfer_abandoned_action,
        name="action_abandon_invest_transfer",
    ),
    # AdminFinanceMetrics
    path(
        "admin/finance-metrics/",
        AdminFinanceMetricsView.as_view(),
        name="admin-finance-metrics",
    ),
    # Yearly P&L + ledger with PDF/CSV export (finance_report.py)
    path(
        "admin/finance-report/",
        AdminFinanceReportView.as_view(),
        name="admin-finance-report",
    ),
    path("admin/finance-report/other-income/", AdminOtherIncomeView.as_view(), name="admin-other-income"),
    path("admin/finance-report/other-income/<int:income_id>/", AdminOtherIncomeDeleteView.as_view(),
         name="admin-other-income-delete"),
    path("admin/payouts/stipends/pay", AdminStipendBulkPayView.as_view(), name="admin-payouts-stipends-pay"),
    path("admin/payouts/history", AdminPayoutHistoryView.as_view(), name="admin-payouts-history"),
    # Router include kept last on purpose - see the long comment near the
    # top "Bank-related APIs" section for why.
    path("", include(router.urls)),
]
