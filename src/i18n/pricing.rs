//! 6-locale compile-time copy and formatting helpers for `/pricing`, `#topup`, `#manage-account`,
//! `#account-status`, `#manage-billing`, `#rotate-keys`, Checkout Ticket, and Zero-JS `POST` flows.

use super::SiteLocale;

#[derive(Clone, Copy, Debug)]
pub struct PricingCopy {
    pub meta_title: &'static str,
    pub meta_description: &'static str,
    pub h1: &'static str,
    pub eea_note_strong: &'static str,
    pub eea_note_body: &'static str,
    pub checkout_failed_msg: &'static str,
    pub quote_ref_prefix: &'static str,
    pub quote_ref_mid: &'static str,
    pub quote_ref_suffix: &'static str,
    pub annual_h2: &'static str,
    pub per_year: &'static str,
    pub annual_ticks_before_app: [&'static str; 7],
    pub annual_app_link_label: &'static str,
    pub annual_app_after_link: &'static str,
    pub annual_ticks_after_app: [&'static str; 2],
    pub annual_fine_print: &'static str,
    pub waiver_required_alert: &'static str,
    pub provisional_fine_print: &'static str,
    pub waiver_checkbox_label: &'static str,
    pub waiver_required_hint: &'static str,
    pub tos_scrollwrap_title: &'static str,
    pub tos_scrollwrap_aria: &'static str,
    pub tos_scrollwrap_locked_hint: &'static str,
    pub tos_scrollwrap_unlocked_hint: &'static str,
    pub tos_scrollwrap_terms_link: &'static str,
    pub tos_scrollwrap_privacy_link: &'static str,
    pub tos_scrollwrap_agree_continue_btn: &'static str,
    pub idle_submit_label: &'static str,
    pub submitting_label: &'static str,
    pub fine_before_terms: &'static str,
    pub terms_label: &'static str,
    pub fine_and: &'static str,
    pub privacy_label: &'static str,
    pub fine_after_privacy: &'static str,
    pub checkout_error_waiver: &'static str,
    pub checkout_error_rate_limited: &'static str,
    pub checkout_error_csrf: &'static str,
    pub checkout_error_network: &'static str,
    pub ticket_region_aria: &'static str,
    pub ticket_h2: &'static str,
    pub ticket_h1: &'static str,
    pub ticket_page_title: &'static str,
    pub ticket_lead_standard: &'static str,
    pub ticket_url_label: &'static str,
    pub ticket_download_txt_btn: &'static str,
    pub ticket_copy_url_btn: &'static str,
    pub ticket_continue_stripe_btn: &'static str,
    pub ticket_fine_note: &'static str,
    pub topup_h2: &'static str,
    pub topup_per_pack: &'static str,
    pub topup_ticks: [&'static str; 3],
    pub ak_label: &'static str,
    pub ak_hint: &'static str,
    pub sk_optional_label: &'static str,
    pub sk_optional_hint: &'static str,
    pub secret_show_btn: &'static str,
    pub secret_hide_btn: &'static str,
    pub secret_show_aria: &'static str,
    pub secret_hide_aria: &'static str,
    pub qty_label: &'static str,
    pub topup_submitting_label: &'static str,
    pub topup_err_waiver_required: &'static str,
    pub topup_err_invalid_key: &'static str,
    pub topup_err_secret_mismatch_prefix: &'static str,
    pub topup_err_secret_mismatch_fallback_target: &'static str,
    pub topup_err_secret_mismatch_suffix: &'static str,
    pub topup_err_expired_before_link: &'static str,
    pub topup_err_expired_link: &'static str,
    pub topup_err_expired_after_link: &'static str,
    pub topup_err_deactivated: &'static str,
    pub topup_err_inactive_before_link: &'static str,
    pub topup_err_inactive_link: &'static str,
    pub topup_err_inactive_after_link: &'static str,
    pub topup_err_invalid_quantity: &'static str,
    pub topup_err_unavailable: &'static str,
    pub renew_err_waiver_required: &'static str,
    pub renew_err_invalid_credentials: &'static str,
    pub renew_err_rate_limited: &'static str,
    pub renew_err_unavailable: &'static str,
    pub guard_renew_auth_h1: &'static str,
    pub guard_topup_cap_h1: &'static str,
    pub manage_h2: &'static str,
    pub manage_lead: &'static str,
    pub billing_h3: &'static str,
    pub billing_body: &'static str,
    pub ak_required_label: &'static str,
    pub sk_required_label: &'static str,
    pub open_billing_btn: &'static str,
    pub opening_billing_btn: &'static str,
    pub billing_zero_email_notice: &'static str,
    pub billing_err_invalid_creds: &'static str,
    pub billing_err_inactive: &'static str,
    pub billing_err_no_customer: &'static str,
    pub billing_err_no_customer_status_link: &'static str,
    pub billing_err_no_customer_renew_link: &'static str,
    pub billing_err_no_customer_topup_link: &'static str,
    pub billing_err_rate_limited: &'static str,
    pub billing_err_unavailable: &'static str,
    pub status_h3: &'static str,
    pub status_body: &'static str,
    pub status_sk_label: &'static str,
    pub status_sk_placeholder: &'static str,
    pub check_status_btn: &'static str,
    pub checking_status_btn: &'static str,
    pub status_err_invalid_creds: &'static str,
    pub status_err_rate_limited: &'static str,
    pub status_err_invalid_request: &'static str,
    pub status_err_unavailable: &'static str,
    pub status_err_network: &'static str,
    pub status_err_csrf: &'static str,
    pub status_page_title: &'static str,
    pub status_page_h1: &'static str,
    pub status_summary_h3: &'static str,
    pub status_field_status: &'static str,
    pub status_field_ak: &'static str,
    pub status_field_tid: &'static str,
    pub status_field_bucket: &'static str,
    pub status_field_expires: &'static str,
    pub status_field_reset: &'static str,
    pub status_not_reported: &'static str,
    pub status_meters_h3: &'static str,
    pub meter_label_monthly: &'static str,
    pub meter_label_annual: &'static str,
    pub meter_label_ingress: &'static str,
    pub meter_label_egress: &'static str,
    pub meter_label_rescue: &'static str,
    pub rescue_region_aria: &'static str,
    pub rescue_h3: &'static str,
    pub rescue_body: &'static str,
    pub rescue_cmd_aria: &'static str,
    pub rescue_fine_before: &'static str,
    pub rescue_fine_app_link: &'static str,
    pub rescue_fine_mid: &'static str,
    pub rescue_fine_docs_link: &'static str,
    pub rescue_fine_after: &'static str,
    pub inactive_payment_revoked_before_email: &'static str,
    pub inactive_payment_revoked_after_email: &'static str,
    pub inactive_suspended_abuse: &'static str,
    pub inactive_generic: &'static str,
    pub notices_empty: &'static str,
    pub notice_ack: &'static str,
    pub notice_unread: &'static str,
    pub notice_id_label: &'static str,
    pub notice_issued_label: &'static str,
    pub notice_bucket_label: &'static str,
    pub notice_reason_label: &'static str,
    pub notice_restore_label: &'static str,
    pub dmca_opsec_before_link: &'static str,
    pub dmca_opsec_link: &'static str,
    pub dmca_opsec_after_link: &'static str,
    pub status_hide_btn: &'static str,
    pub status_return_btn: &'static str,
    pub rotate_h3: &'static str,
    pub rotate_body: &'static str,
    pub rotate_current_ak_label: &'static str,
    pub rotate_current_sk_label: &'static str,
    pub rotate_current_sk_placeholder: &'static str,
    pub rotate_warning: &'static str,
    pub confirm_rotate_checkbox: &'static str,
    pub rotate_btn: &'static str,
    pub rotating_btn: &'static str,
    pub rotate_download_btn: &'static str,
    pub rotate_zero_email_fine: &'static str,
    pub rotate_err_confirm_required: &'static str,
    pub rotate_err_invalid_creds: &'static str,
    pub rotate_err_inactive_account: &'static str,
    pub rotate_err_rate_limited: &'static str,
    pub rotate_err_csrf: &'static str,
    pub rotate_err_network: &'static str,
    pub rotate_err_unavailable: &'static str,
    pub rotate_err_unavailable_before_email: &'static str,
    pub rotate_err_unavailable_quote_ref: &'static str,
    pub rotate_err_unavailable_after_email: &'static str,
    pub rotated_page_title: &'static str,
    pub rotated_h1: &'static str,
    pub rotated_card_h2: &'static str,
    pub rotated_new_ak_label: &'static str,
    pub rotated_new_sk_label: &'static str,
    pub rotated_old_ak_label: &'static str,
    pub rotated_bucket_label: &'static str,
    pub rotated_endpoint_label: &'static str,
    pub rotated_region_label: &'static str,
    pub rotated_tid_label: &'static str,
    pub rotated_unchanged_note: &'static str,
    pub rotated_cli_h3: &'static str,
    pub rotated_cli_aria: &'static str,
    pub rotated_download_env_btn: &'static str,
    pub rotated_copy_env_btn: &'static str,
    pub rotated_copy_cli_btn: &'static str,
    pub rotated_dl_ok: &'static str,
    pub rotated_dl_blocked: &'static str,
    pub rotated_confirm_saved_label: &'static str,
    pub rotated_leave_summary: &'static str,
    pub rotated_leave_fine: &'static str,
    pub rotated_return_pricing_btn: &'static str,
    pub rotated_app_h2: &'static str,
    pub rotated_app_download_btn: &'static str,
    pub rotated_app_webvault_btn: &'static str,
    pub rotate_download_kit_btn: &'static str,
    pub rotated_kit_h3: &'static str,
    pub rotated_kit_body: &'static str,
    pub rotated_download_kit_btn: &'static str,
    pub rotated_copy_token_btn: &'static str,
    pub rotated_copy_token_aria: &'static str,
    pub rotated_show_qr_btn: &'static str,
    pub rotated_hide_qr_btn: &'static str,
    pub rotated_qr_title: &'static str,
    pub rotated_qr_caption: &'static str,
    pub rotated_kit_dl_ok: &'static str,
    pub rotated_kit_dl_blocked: &'static str,
    pub rotated_kit_pre_aria: &'static str,
    pub guard_page_title: &'static str,
    pub guard_return_btn: &'static str,
    pub guard_csrf_checkout_h1: &'static str,
    pub guard_csrf_checkout_msg: &'static str,
    pub guard_rate_checkout_h1: &'static str,
    pub guard_invalid_checkout_h1: &'static str,
    pub guard_invalid_utf8_msg: &'static str,
    pub guard_waiver_h1: &'static str,
    pub guard_csrf_ticket_h1: &'static str,
    pub guard_csrf_ticket_msg: &'static str,
    pub guard_rate_ticket_h1: &'static str,
    pub guard_invalid_ticket_h1: &'static str,
    pub guard_missing_sid_ticket_h1: &'static str,
    pub guard_missing_sid_ticket_msg: &'static str,
    pub guard_dup_sid_ticket_msg: &'static str,
    pub guard_not_found_ticket_h1: &'static str,
    pub guard_not_found_ticket_msg: &'static str,
    pub guard_csrf_topup_h1: &'static str,
    pub guard_csrf_topup_msg: &'static str,
    pub guard_rate_topup_h1: &'static str,
    pub guard_csrf_billing_h1: &'static str,
    pub guard_csrf_billing_msg: &'static str,
    pub guard_rate_billing_h1: &'static str,
    pub guard_csrf_rotate_h1: &'static str,
    pub guard_csrf_rotate_msg: &'static str,
    pub guard_rate_rotate_h1: &'static str,
    pub guard_csrf_status_h1: &'static str,
    pub guard_csrf_status_msg: &'static str,
    pub guard_rate_status_h1: &'static str,
    pub guard_invalid_status_h1: &'static str,
    pub guard_dup_status_msg: &'static str,
    pub guard_invalid_topup_h1: &'static str,
    pub guard_invalid_billing_h1: &'static str,
    pub guard_invalid_rotate_h1: &'static str,
    pub guard_dup_form_msg: &'static str,
    pub beta_paused_banner_strong: &'static str,
    pub beta_paused_banner_body: &'static str,
    pub beta_paused_submit_label: &'static str,
    pub beta_invite_label: &'static str,
    pub beta_invite_placeholder: &'static str,
    pub beta_invite_hint: &'static str,
    pub checkout_error_invalid_invite: &'static str,
    pub checkout_error_paused: &'static str,
    pub guard_paused_checkout_h1: &'static str,
    pub guard_invalid_invite_h1: &'static str,
    pub clickwrap_summary: &'static str,
    pub pass_h2: &'static str,
    pub pass_lead: &'static str,
    pub pass_submit_label: &'static str,
    pub starter_h2: &'static str,
    pub starter_lead: &'static str,
    pub starter_per_6mo: &'static str,
    pub starter_submit_label: &'static str,
    pub renew_h2: &'static str,
    pub renew_lead: &'static str,
    pub renew_plan_label: &'static str,
    pub renew_plan_annual_opt: &'static str,
    pub renew_plan_starter_opt: &'static str,
    pub renew_submit_label: &'static str,
    pub prepaid_topup_cap_note: &'static str,
    pub toc_nav_aria: &'static str,
    pub toc_plans: &'static str,
    pub toc_topup: &'static str,
    pub toc_renew: &'static str,
    pub toc_manage: &'static str,
    pub shared_features_h3: &'static str,
    pub toc_payment_privacy: &'static str,
    pub stripe_privacy_heading: &'static str,
    pub stripe_privacy_lead: &'static str,
    pub stripe_privacy_vpns: [&'static str; 4],
    pub stripe_privacy_cross_border: &'static str,
}

static PRICING_EN: PricingCopy = PricingCopy {
    meta_title: "Pricing — S3nomi",
    meta_description: "Simple S3nomi storage pricing: $100/year for 8.4 GiB/month (100 GiB/year) on the Autonomi network, plus optional $10 / 10 GiB top-ups with zero surprise overages.",
    h1: "Simple pricing. Top up only when you need to.",
    eea_note_strong: "Global non-EEA availability: ",
    eea_note_body: "US, UK (`GB`), Swiss (`CH`), Ukrainian (`UA`), Canadian (`CA`), and other non-EEA global cards are accepted across multi-currency Stripe Checkout. Purchases using a billing address or payment method issued in the 30 European Economic Area (EEA) countries (EU-27, Iceland, Liechtenstein, and Norway) are excluded at launch and automatically refunded.",
    checkout_failed_msg: "We couldn't start checkout just now. Nothing was charged. Please try again in a moment.",
    quote_ref_prefix: " If it keeps happening, quote reference ",
    quote_ref_mid: " to ",
    quote_ref_suffix: ".",
    annual_h2: "Annual plan",
    per_year: " per year",
    annual_ticks_before_app: [
        "8.4 GiB per month (100 GiB per year) storage quota",
        "All S3nomi storage quotas are measured in binary GiB (1 GiB = 1,073,741,824 bytes ≈ 1.074 GB, so 100 GiB ≈ 107.4 GB)",
        "Monthly counter resets automatically every 30 days",
        "S3-compatible API (path-style https://s3.s3nomi.net/{bucket}/{key}) with Bucket Versioning & Multipart Uploads",
        "Zero-cost server-side `CopyObject` & convergent chunk deduplication credits",
        "Uncommitted volatile RAM tmpfs (`/run/s3nomi-fastspool`) spool deletes and rapid overwrites refund quota in full",
        "SigV4, presigned URL, API key, or Bearer token auth (with 100% zero-email `email`-omitted / `pr1:` billing)",
    ],
    annual_app_link_label: "S3nomi app",
    annual_app_after_link: " + shared-core `s3nomi-cli` (`MIT OR Apache-2.0`): 3-way keyless onboarding, 3 local vault postures (zero OS Keychain writes) & 2-of-2 `Ed25519 + ML-DSA-65` release attestation",
    annual_ticks_after_app: [
        "Default Out-of-Band `QUIC` / `WebRTC Direct` P2P reads (`< 1.2 MiB` RAM), `.s3nomi-manifest.v3` & `S3G\\x01` 2-of-3 Family Guardian recovery (Grandparent Preset)",
        "Per-account isolation, 151-node full-stream `64 KiB` Q32.32 inspection & decentralized DR chain",
    ],
    annual_fine_print: "~$8.33/month, billed annually — zero automatic overage fees.",
    waiver_required_alert: "Please check the required non-EEA and immediate-provisioning confirmation box below before continuing to Stripe Checkout. Nothing was charged.",
    provisional_fine_print: "Pricing is provisional while we are in early access. Existing subscribers keep their rate for the term they paid for.",
    waiver_checkbox_label: "I confirm I have read and agree to the Terms of Service and Privacy Policy, am purchasing outside the European Economic Area (EEA), request immediate digital storage provisioning, agree that all sales are final and non-refundable—waiving any statutory cooling-off, withdrawal, or refund right upon checkout—and understand that S3nomi holds zero copy of my encryption keys.",
    waiver_required_hint: "Required before continuing to Stripe Checkout.",
    tos_scrollwrap_title: "Terms of Service & Privacy Policy",
    tos_scrollwrap_aria: "Scrollable Terms of Service and Privacy Policy",
    tos_scrollwrap_locked_hint: "Scroll to the bottom of the Terms of Service and Privacy Policy to unlock the agreement checkbox.",
    tos_scrollwrap_unlocked_hint: "Terms of Service and Privacy Policy scrolled — check the agreement box below to continue.",
    tos_scrollwrap_terms_link: "Full Terms",
    tos_scrollwrap_privacy_link: "Privacy Policy",
    tos_scrollwrap_agree_continue_btn: "Agree & Continue",
    idle_submit_label: "Get 100 GiB/yr (8.4 GiB/mo) — $100/year",
    submitting_label: "Preparing Claim Ticket…",
    fine_before_terms: "Secure checkout by Stripe. Renews yearly; cancel any time. Need extra room? Add 10 GiB top-ups for $10. By subscribing you agree to the ",
    terms_label: "Terms",
    fine_and: " and ",
    privacy_label: "Privacy Policy",
    fine_after_privacy: ".",
    checkout_error_waiver: "Please check the required non-EEA and immediate-provisioning confirmation box above before continuing to Stripe Checkout.",
    checkout_error_rate_limited: "Too many checkout requests from your network. Please wait a moment and try again.",
    checkout_error_csrf: "Cross-origin checkout request blocked. Please reload this page and try again.",
    checkout_error_network: "Network error starting Stripe Checkout. Please try again in a moment.",
    ticket_region_aria: "One-Time Claim Ticket",
    ticket_h2: "Save Your One-Time Claim Ticket",
    ticket_h1: "Save Your One-Time Claim Ticket",
    ticket_page_title: "Save Your One-Time Claim Ticket — S3nomi",
    ticket_lead_standard: "Checkout collects no email address, so no recovery email can be sent — save your one-time Welcome URL before paying on Stripe so closing your browser tab or losing cookies never orphans your credentials.",
    ticket_url_label: "One-Time Welcome URL (bookmark, copy, or download before paying):",
    ticket_download_txt_btn: "Download Claim Ticket (.txt)",
    ticket_copy_url_btn: "Copy Claim URL",
    ticket_continue_stripe_btn: "I Saved My Claim Ticket — Continue to Stripe Checkout →",
    ticket_fine_note: "Keep this Claim URL private until you reveal and save your one-time `AWS_SECRET_ACCESS_KEY` after payment.",
    topup_h2: "Need extra room? $10 / 10 GiB top-ups",
    topup_per_pack: " per 10 GiB top-up (1–10 packs)",
    topup_ticks: [
        "Applies 10–100 GiB directly to your current month's allowance (and annual total) in one checkout (accounts in their first 90 days are capped at 4 cumulative top-up packs / +40 GiB; prepaid/gift cards are capped at 2 packs / $20 per checkout)",
        "Unused top-up capacity carries over month to month until exhausted or the end of your annual term",
        "No surprise overages: writes simply pause at your cap until your 30-day reset or top-up",
    ],
    ak_label: "Your S3 Access Key ID (`AWS_ACCESS_KEY_ID`)",
    ak_hint: "Enter your active `AKIA...` access key ID.",
    sk_optional_label: "Optional S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`, to verify key ownership)",
    sk_optional_hint: "Optional 40-character secret key",
    secret_show_btn: "Show",
    secret_hide_btn: "Hide",
    secret_show_aria: "Show secret key",
    secret_hide_aria: "Hide secret key",
    qty_label: "Top-up size (10 GiB packs)",
    topup_submitting_label: "Redirecting to Stripe…",
    topup_err_waiver_required: "Please check the required non-EEA and immediate-provisioning confirmation box below before purchasing a top-up. Nothing was charged.",
    topup_err_invalid_key: "Please enter a valid, active S3 Access Key ID (`AKIA...`) before purchasing a top-up. Check for typos below (or subscribe to the annual plan above if you don't have an account yet). Nothing was charged.",
    topup_err_secret_mismatch_prefix: "The optional `AWS_SECRET_ACCESS_KEY` you entered did not match ",
    topup_err_secret_mismatch_fallback_target: "your `AWS_ACCESS_KEY_ID`",
    topup_err_secret_mismatch_suffix: ". Re-enter your secret key carefully, or leave the optional secret field blank to top up by `AWS_ACCESS_KEY_ID` alone. Nothing was charged.",
    topup_err_expired_before_link: "This account's annual subscription has expired—storage top-ups require an active annual term. Renew or update your payment card in ",
    topup_err_expired_link: "Manage Subscription & Billing",
    topup_err_expired_after_link: " below first. Nothing was charged.",
    topup_err_deactivated: "That S3 Access Key ID (`AKIA...`) has been revoked or rotated. Please enter your active replacement `AWS_ACCESS_KEY_ID` below. Nothing was charged.",
    topup_err_inactive_before_link: "This S3 key or subscription is currently inactive. If your annual subscription expired or is past due, renew or update your card in ",
    topup_err_inactive_link: "Manage Subscription & Billing",
    topup_err_inactive_after_link: " below; if you recently rotated your S3 keys, enter your newly issued `AKIA...` key instead. Nothing was charged.",
    topup_err_invalid_quantity: "Please select between 1 (+10 GiB) and 10 (+100 GiB) top-up packs. Nothing was charged.",
    topup_err_unavailable: "We couldn't start top-up checkout just now. Nothing was charged—your Access Key ID is kept below so you can try again in a moment.",
    renew_err_waiver_required: "Please check the required non-EEA and immediate-provisioning confirmation box below before renewing a pass. Nothing was charged.",
    renew_err_invalid_credentials: "We could not verify that S3 Access Key ID (`AKIA...`) and Secret Access Key (`AWS_SECRET_ACCESS_KEY`) pair for pass renewal. Check both values carefully and ensure the key and account are eligible to renew. Nothing was charged.",
    renew_err_rate_limited: "Too many renewal attempts from this address or key. Please wait a moment and try again. Nothing was charged.",
    renew_err_unavailable: "We couldn't start pass renewal checkout just now. Nothing was charged—your Access Key ID is kept below so you can try again in a moment.",
    guard_renew_auth_h1: "Unable to Verify Renewal Credentials",
    guard_topup_cap_h1: "Top-Up Limit Reached",
    manage_h2: "Manage your S3nomi account",
    manage_lead: "Check live quota meters and notices, open the Stripe Billing Portal, or rotate your S3 credentials.",
    billing_h3: "Existing subscriber? Manage billing or cancel",
    billing_body: "Open a single-use Stripe Billing Portal session to cancel auto-renewal (keeping full storage access through the end of your paid 365-day term), update an expiring payment card before Year-2 renewal, or download invoices and VAT/tax receipts.",
    ak_required_label: "Your S3 Access Key ID (`AWS_ACCESS_KEY_ID`)",
    sk_required_label: "Your S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`, required to verify account ownership)",
    open_billing_btn: "Open Stripe Billing Portal",
    opening_billing_btn: "Opening Billing Portal…",
    billing_zero_email_notice: "Because S3nomi stores zero customer email addresses, both your active `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are required to open the Stripe Billing Portal—accounts cannot be looked up, verified, or canceled by email. Keep your `.s3nomi-kit` Recovery Kit or `s3nomi-credentials.env` backed up safely.",
    billing_err_invalid_creds: "Could not verify those S3 credentials. Both your active `AWS_ACCESS_KEY_ID` (`AKIA...`) and matching `AWS_SECRET_ACCESS_KEY` are required to open your Stripe Billing Portal.",
    billing_err_inactive: "This S3 account's subscription is currently inactive or expired, so the Stripe Billing Portal is closed for this key. Use Check Account Status & Notices above with your `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` to inspect your status or export your 64 MiB `LapsedNaturalExpiry` recovery manifest.",
    billing_err_no_customer: "No hosted Stripe customer record is linked to this access key. One-time guest Prepaid Passes have no recurring subscription to cancel or manage in the Stripe Billing Portal—use self-service instead:",
    billing_err_no_customer_status_link: "Check Account Status",
    billing_err_no_customer_renew_link: "Renew a Pass",
    billing_err_no_customer_topup_link: "Add a Top-Up",
    billing_err_rate_limited: "Too many Billing Portal attempts from this address or key. Please wait a moment and try again.",
    billing_err_unavailable: "We couldn't open the Stripe Billing Portal right now. Please try again in a moment.",
    status_h3: "Check account status, usage & statutory notices",
    status_body: "Authenticate read-only with your `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` to inspect live storage, ingress, egress, and 64 MiB manifest-rescue quotas, UTC expiration and reset dates, and unread statutory or DMCA notices—even on lapsed accounts without an email address.",
    status_sk_label: "Your S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`, read-only authentication)",
    status_sk_placeholder: "40-character secret key",
    check_status_btn: "Check Account Status & Notices",
    checking_status_btn: "Checking Account Status…",
    status_err_invalid_creds: "Could not verify those S3 credentials. Both your `AWS_ACCESS_KEY_ID` (`AKIA...`) and matching `AWS_SECRET_ACCESS_KEY` are required to check account status.",
    status_err_rate_limited: "Too many account status attempts from this address or key. Please wait a moment and try again.",
    status_err_invalid_request: "Duplicate or malformed parameters were rejected. Please submit this form directly.",
    status_err_unavailable: "Account status lookup is temporarily unavailable. Please try again in a moment.",
    status_err_network: "Network connection interrupted while checking account status. Please try again.",
    status_err_csrf: "Same-origin security check failed. Please reload this page directly on S3nomi and try again.",
    status_page_title: "Your S3nomi Account Status — S3nomi",
    status_page_h1: "Your S3nomi Account Status",
    status_summary_h3: "Account Summary",
    status_field_status: "Account Status",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID (v3 Vault Salt)",
    status_field_bucket: "Default Bucket",
    status_field_expires: "Subscription Expires (UTC)",
    status_field_reset: "Next Monthly Quota Reset (UTC)",
    status_not_reported: "Not reported",
    status_meters_h3: "Storage, Bandwidth & Manifest Rescue Quotas",
    meter_label_monthly: "Monthly Storage",
    meter_label_annual: "Annual Storage",
    meter_label_ingress: "Annual Ingress (3×)",
    meter_label_egress: "Annual Egress (10×)",
    meter_label_rescue: "Manifest Rescue Reserve",
    rescue_region_aria: "64 MiB Sovereign Manifest Rescue Instructions",
    rescue_h3: "64 MiB Read-Only Manifest Rescue Available (`LapsedNaturalExpiry`)",
    rescue_body: "Your subscription expired naturally (`LapsedNaturalExpiry`). New uploads and general `GetObject` downloads are paused, but unlike `PaymentRevoked` (chargebacks/refunds) or `SuspendedAbuse`, your account retains a protected 64 MiB/month read-only `GET /_s3nomi/manifest/{bucket}` reserve for Out-of-Band Autonomi P2P recovery:",
    rescue_cmd_aria: "Read-only manifest rescue export command",
    rescue_fine_before: "Pipe credentials via stdin (`-H @-`) so your secret never appears in process lists, then open `s3nomi-manifest.json` in ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " or follow the ",
    rescue_fine_docs_link: "Out-of-Band P2P guide",
    rescue_fine_after: ".",
    inactive_payment_revoked_before_email: "Account disabled under `PaymentRevoked` (chargeback or refund). Unlike `LapsedNaturalExpiry`, all gateway endpoints—including the 64 MiB `/_s3nomi/manifest` rescue endpoint—are blocked. Previously exported local `.s3nomi-manifest.v3` snapshots still work directly against Autonomi; email ",
    inactive_payment_revoked_after_email: " for billing resolution.",
    inactive_suspended_abuse: "Account terminated under `SuspendedAbuse` (Acceptable Use or 3-strike DMCA repeat-infringer enforcement). Unlike `LapsedNaturalExpiry`, all gateway endpoints—including the 64 MiB `/_s3nomi/manifest` rescue endpoint—are blocked.",
    inactive_generic: "This account is currently inactive. Sovereign 64 MiB read-only `/_s3nomi/manifest` gateway rescue is preserved exclusively for `LapsedNaturalExpiry` expirations (not `PaymentRevoked` or `SuspendedAbuse`).",
    notices_empty: "No pending statutory or account notices.",
    notice_ack: "Acknowledged",
    notice_unread: "Unread",
    notice_id_label: "Notice ID",
    notice_issued_label: "Issued (UTC)",
    notice_bucket_label: "Bucket",
    notice_reason_label: "Reason Code",
    notice_restore_label: "Restore Eligible After (UTC)",
    dmca_opsec_before_link: "OpSec Warning (`17 U.S.C. § 512(g)(3)`): Submitting a DMCA counter-notification requires disclosing your full legal name, physical address, telephone number, and consent to federal judicial district court jurisdiction to the complaining party—even if this account has no email address on file. See ",
    dmca_opsec_link: "Terms §9.3",
    dmca_opsec_after_link: ".",
    status_hide_btn: "Check another key / Hide status",
    status_return_btn: "Return to Account Management",
    rotate_h3: "Suspect key exposure? Rotate S3 credentials",
    rotate_body: "Atomically revoke your current `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` and mint a replacement S3 key pair on your existing `Tenant ID` and bucket—without re-encrypting or affecting your stored vault objects.",
    rotate_current_ak_label: "Current S3 Access Key ID (`AWS_ACCESS_KEY_ID`)",
    rotate_current_sk_label: "Current S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`)",
    rotate_current_sk_placeholder: "Current 40-character secret key",
    rotate_warning: "I understand my current `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` will be immediately and permanently revoked.",
    confirm_rotate_checkbox: "I understand my current `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` will be immediately and permanently revoked.",
    rotate_btn: "Rotate & Reveal New Secret Key",
    rotating_btn: "Rotating credentials…",
    rotate_download_btn: "Rotate & Download s3nomi-credentials.env",
    rotate_zero_email_fine: "Missed your one-time Welcome key before claiming it? Reopen your saved `/welcome?session_id=cs_...` Claim Ticket URL within 30 days. Once claimed, S3nomi permanently erases your `AWS_SECRET_ACCESS_KEY` and stores zero customer email addresses, so lost secret keys—along with your zero-knowledge Vault Key or passphrase—cannot be recovered or reset by email.",
    rotate_err_confirm_required: "Please check the revocation confirmation box before rotating your S3 credentials. Your existing key was not changed.",
    rotate_err_invalid_creds: "Could not verify your current `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Your existing key was NOT revoked.",
    rotate_err_inactive_account: "This S3 account's subscription is currently inactive or expired. Renew or update your payment method in the Billing Portal above first.",
    rotate_err_rate_limited: "Key rotation is temporarily rate-limited (300-second per-account cooldown after a recent rotation). Please wait a few minutes and try again—your existing key was NOT revoked.",
    rotate_err_csrf: "Same-origin security check failed. Please reload this page directly on S3nomi and try again.",
    rotate_err_network: "Network connection interrupted while contacting S3nomi. Check whether your current key still authenticates before retrying.",
    rotate_err_unavailable: "Self-service key rotation is temporarily unavailable—your existing key was NOT revoked. Please try again shortly or contact support.",
    rotate_err_unavailable_before_email: "Self-service key rotation is temporarily unavailable—your existing key was NOT revoked. Please email ",
    rotate_err_unavailable_quote_ref: " quoting reference ",
    rotate_err_unavailable_after_email: " to report this temporary outage.",
    rotated_page_title: "Your Rotated S3nomi Credentials — S3nomi",
    rotated_h1: "Your Rotated S3nomi Credentials",
    rotated_card_h2: "Replacement S3 Access Keys",
    rotated_new_ak_label: "New AWS_ACCESS_KEY_ID",
    rotated_new_sk_label: "New AWS_SECRET_ACCESS_KEY",
    rotated_old_ak_label: "Revoked Previous Key",
    rotated_bucket_label: "Default Bucket",
    rotated_endpoint_label: "S3 Endpoint URL",
    rotated_region_label: "S3 Region",
    rotated_tid_label: "Tenant ID (unchanged)",
    rotated_unchanged_note: "Your `Tenant ID`, Master Passphrase, buckets, quotas, and stored encrypted objects are unchanged—simply update `AWS Access Key ID` and `AWS Secret Access Key` in `s3nomi_app` (Connection & Vault) or your CLI environment. Both `s3nomi_app` and shared-core `s3nomi-cli` (`audit-web`, `self-verify`) use path-style natively by default and share prefix-preserving SIV path encryption with zero GUI/CLI path collisions alongside your opaque `sn-<16-char-base32>` bucket; for external S3 tools against `https://s3.s3nomi.net`, configure explicit path-style (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`) and pair `rclone crypt` (`filename_encryption = standard` EME) with opt-in `--require-opaque-keys`.",
    rotated_cli_h3: "Updated AWS CLI Environment",
    rotated_cli_aria: "Updated AWS CLI environment variables",
    rotated_download_env_btn: "Download s3nomi-credentials.env",
    rotated_copy_env_btn: "Copy .env exports",
    rotated_copy_cli_btn: "Copy CLI commands",
    rotated_dl_ok: "Downloaded s3nomi-credentials.env (keep permissions 0600).",
    rotated_dl_blocked: "Browser blocked automatic download—use \"Copy .env exports\" instead.",
    rotated_confirm_saved_label: "I have saved my new one-time `AWS_SECRET_ACCESS_KEY` in my password manager or `.env` file.",
    rotated_leave_summary: "I have saved my new AWS_SECRET_ACCESS_KEY…",
    rotated_leave_fine: "Leaving this page permanently closes your one-time secret view.",
    rotated_return_pricing_btn: "Return to Pricing",
    rotated_app_h2: "Updating the S3nomi App (Desktop, Mobile & Web)",
    rotated_app_download_btn: "Download S3nomi App (new tab)",
    rotated_app_webvault_btn: "Launch Web Vault (new tab)",
    rotate_download_kit_btn: "Rotate & Download s3nomi-rotation-kit.s3nomi-kit",
    rotated_kit_h3: "1-Click App Rotation Kit (`.s3nomi-kit` / Token / QR)",
    rotated_kit_body: "Updates only your `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (`m: rotate`, omitting `vk`) in `s3nomi_app` while preserving your existing Vault Key / Master Passphrase and buckets.",
    rotated_download_kit_btn: "Download s3nomi-rotation-kit.s3nomi-kit",
    rotated_copy_token_btn: "Copy Rotation Setup Token",
    rotated_copy_token_aria: "Copy s3nomi-kit-v1 rotation setup token",
    rotated_show_qr_btn: "Show Pairing QR Code",
    rotated_hide_qr_btn: "Hide Pairing QR Code",
    rotated_qr_title: "S3nomi Key Rotation Pairing QR Code",
    rotated_qr_caption: "Scan this `s3nomi://claim/v1#...` QR code in `s3nomi_app` to apply your rotated S3 credentials without changing your encryption keys.",
    rotated_kit_dl_ok: "Downloaded s3nomi-rotation-kit.s3nomi-kit (keep permissions 0600).",
    rotated_kit_dl_blocked: "Browser blocked automatic download—use \"Copy Rotation Setup Token\" instead.",
    rotated_kit_pre_aria: "s3nomi-kit-v1 rotation setup token",
    guard_page_title: "Checkout Security Check — S3nomi",
    guard_return_btn: "Return to Pricing",
    guard_csrf_checkout_h1: "Cross-Origin Checkout Blocked",
    guard_csrf_checkout_msg: "For security, checkout sessions must be started directly from the S3nomi website.",
    guard_rate_checkout_h1: "Too Many Checkout Attempts",
    guard_invalid_checkout_h1: "Invalid Checkout Request",
    guard_invalid_utf8_msg: "Checkout form payload must be valid UTF-8.",
    guard_waiver_h1: "Non-EEA & Immediate-Provisioning Confirmation Required",
    guard_csrf_ticket_h1: "Cross-Origin Claim Ticket Request Blocked",
    guard_csrf_ticket_msg: "For security, checkout claim tickets must be downloaded directly from S3nomi.",
    guard_rate_ticket_h1: "Too Many Requests",
    guard_invalid_ticket_h1: "Invalid Claim Ticket Request",
    guard_missing_sid_ticket_h1: "Missing Checkout Session ID",
    guard_missing_sid_ticket_msg: "Checkout session ID is required to download a claim ticket.",
    guard_dup_sid_ticket_msg: "Duplicate or malformed `session_id` parameter.",
    guard_not_found_ticket_h1: "Claim Ticket Not Found",
    guard_not_found_ticket_msg: "This checkout session was not minted by this server or has expired from active checkout tracking.",
    guard_csrf_topup_h1: "Cross-Origin Top-Up Blocked",
    guard_csrf_topup_msg: "For security, storage top-up checkouts must be submitted directly from the S3nomi Pricing page.",
    guard_rate_topup_h1: "Too Many Top-Up Attempts",
    guard_csrf_billing_h1: "Cross-Origin Billing Request Blocked",
    guard_csrf_billing_msg: "For security, Stripe Billing Portal sessions must be started directly from the S3nomi website.",
    guard_rate_billing_h1: "Too Many Billing Portal Attempts",
    guard_csrf_rotate_h1: "Cross-Origin Credential Rotation Blocked",
    guard_csrf_rotate_msg: "For security, S3 credential rotation must be submitted directly from the S3nomi website.",
    guard_rate_rotate_h1: "Too Many Credential Rotation Attempts",
    guard_csrf_status_h1: "Cross-Origin Account Status Request Blocked",
    guard_csrf_status_msg: "For security, S3 account status lookups must be submitted directly from the S3nomi website.",
    guard_rate_status_h1: "Too Many Account Status Attempts",
    guard_invalid_status_h1: "Invalid Account Status Request",
    guard_dup_status_msg: "Duplicate or malformed form parameters were submitted.",
    guard_invalid_topup_h1: "Invalid Top-Up Request",
    guard_invalid_billing_h1: "Invalid Billing Portal Request",
    guard_invalid_rotate_h1: "Invalid Key Rotation Request",
    guard_dup_form_msg: "Duplicate or malformed form parameters were submitted.",
    beta_paused_banner_strong: "Closed-beta signup pause: ",
    beta_paused_banner_body: "New annual account checkouts are temporarily paused at current beta capacity. Existing beta subscribers can still add 10 GiB top-ups, open the Stripe Billing Portal, check account status, rotate S3 keys, and claim `/welcome` credentials below.",
    beta_paused_submit_label: "New Beta Signups Temporarily Paused",
    beta_invite_label: "Beta Invite Code",
    beta_invite_placeholder: "Enter beta invite code",
    beta_invite_hint: "Closed beta is currently invite-only. Enter your beta invite code to continue to Stripe Checkout.",
    checkout_error_invalid_invite: "Invalid or missing beta invite code. Please check your invite code and try again. Nothing was charged.",
    checkout_error_paused: "New account checkouts are temporarily paused at current beta capacity. Existing subscribers can still purchase 10 GiB top-ups and manage billing below.",
    guard_paused_checkout_h1: "New Beta Signups Temporarily Paused",
    guard_invalid_invite_h1: "Beta Invite Code Required",
    clickwrap_summary: "Plaintext uploads are rejected (HTTP 403 — client-side encryption required). Lost client Vault Keys / 24-word phrases cannot be recovered by s3nomi LLC. All purchases are final and non-refundable upon checkout (except automatic EEA exclusion refunds or where required by law).",
    pass_h2: "1-Year Prepaid Pass (100 GiB)",
    pass_lead: "One-time payment (`mode: \"payment\"`), no auto-renew, and compatible with non-reloadable retail Visa/Mastercard gift cards.",
    pass_submit_label: "Buy 1-Year Prepaid Pass (100 GiB) — $100",
    starter_h2: "6-Month Starter Pass (40 GiB)",
    starter_lead: "One-time payment (`mode: \"payment\"`), 40 GiB over 180 days (6.7 GiB/30-day cycle), no auto-renew—sized for $50 retail gift cards.",
    starter_per_6mo: "/ 6 months",
    starter_submit_label: "Buy 6-Month Starter Pass (40 GiB) — $40",
    renew_h2: "Renew Prepaid Pass",
    renew_lead: "Extend your existing Tenant ID and bucket for another 365 days ($100 / 100 GiB) or 180 days ($40 / 40 GiB) with a fresh card or gift card—zero key rotation or data migration.",
    renew_plan_label: "Renewal pass duration",
    renew_plan_annual_opt: "1-Year Pass — 100 GiB / 365 days ($100)",
    renew_plan_starter_opt: "6-Month Starter Pass — 40 GiB / 180 days ($40)",
    renew_submit_label: "Renew Existing Pass",
    prepaid_topup_cap_note: "Prepaid/gift cards are capped at 2 top-up packs ($20 / 20 GiB) per transaction.",
    toc_nav_aria: "Jump to section",
    toc_plans: "Storage plans",
    toc_topup: "Top-ups ($10 / 10 GiB)",
    toc_renew: "Renew pass",
    toc_manage: "Account status & keys",
    shared_features_h3: "Included with every plan",
    toc_payment_privacy: "Stripe IP & VPN guide",
    stripe_privacy_heading: "Stripe IP logging, Radar telemetry & VPN privacy guide",
    stripe_privacy_lead: "While S3nomi keeps zero emails, zero permanent IP logs, and lazy-loads Stripe under route-scoped CSP strictly after you accept the Terms, Stripe, Inc. is NOT zero-IP. Loading `js.stripe.com`, `api.stripe.com`, `hooks.stripe.com`, `m.stripe.network`, or `checkout.stripe.com` causes Stripe to collect, log, and retain your connecting IPv4/IPv6 address, TLS/browser/device anti-fraud fingerprint telemetry (`m.stripe.network` / Stripe Radar), card BIN/last-4, and timestamps—correlating them across Stripe's global network and exposing them to US legal process (`18 U.S.C. § 2703`, FinCEN, US subpoenas). Do NOT drop down to your raw home Wi-Fi or cellular IP if keeping your real IP out of Stripe's logs matters. Public Tor exits frequently trigger Stripe Radar declines on non-3DS (`request_three_d_secure=\"automatic\"`) prepaid cards; connect first via a reputable zero-knowledge or independently audited no-log VPN:",
    stripe_privacy_vpns: [
        "Obscura VPN — two-hop cryptographic blind-routing zero-knowledge VPN (Obscura entry + Mullvad WireGuard exit; neither operator can link your real IP to your Stripe session).",
        "Mullvad VPN — zero-email 16-digit numbered accounts (cash, Monero, or retail vouchers), diskless RAM-only WireGuard servers, independently audited no-logs.",
        "IVPN — zero-email `i-...` anonymous account IDs (cash or Monero accepted), independently audited no-logs, Multi-Hop WireGuard exits.",
        "Proton VPN — independently audited no-logs under Swiss privacy law, Secure Core two-hop routing, and a large pool of high-reputation commercial exit IPs.",
    ],
    stripe_privacy_cross_border: "US-merchant (`s3nomi LLC`, `Bremerton, WA, USA`) cross-border BIN rule: US retail prepaid debit gift cards (e.g., Vanilla/Pathward/InComm/Blackhawk 'Valid Only in the US') almost always block non-US IPs and cross-border charges—select a clean United States VPN exit matching the US BIN (enable 'Skip ZIP / postal code' on Prepaid Passes if unregistered). Non-US domestic-only retail gift cards (e.g., Canada/UK/Australia only) often decline due to US acquirer/MCC cross-border issuer blocks—use a prepaid card explicitly enabled for international US online purchases (or standard debit/credit card) paired with a clean non-EEA VPN exit matching the card's issuing country. Never pick an EEA VPN exit, which triggers the 30-country `EEA_EXCLUDED_COUNTRIES` exclusion.",
};

static PRICING_ES: PricingCopy = PricingCopy {
    meta_title: "Precios — S3nomi",
    meta_description: "Precios simples de almacenamiento S3nomi: $100 USD/año por 8.4 GiB/mes (100 GiB/año) en la red Autonomi, más recargas opcionales de $10 USD / 10 GiB sin cargos sorpresa por exceso.",
    h1: "Precios simples. Recarga solo cuando lo necesites.",
    eea_note_strong: "Disponibilidad global fuera del EEE: ",
    eea_note_body: "Se aceptan tarjetas de EE. UU., Reino Unido (`GB`), Suiza (`CH`), Ucrania (`UA`), Canadá (`CA`), América Latina y el resto del mundo fuera del EEE en Stripe Checkout multidivisa. Las compras con dirección de facturación o método de pago emitido en los 30 países del Espacio Económico Europeo (UE-27, Islandia, Liechtenstein y Noruega) están excluidas en el lanzamiento y se reembolsan automáticamente.",
    checkout_failed_msg: "No pudimos iniciar el pago en este momento. No se realizó ningún cargo. Intenta de nuevo en un momento.",
    quote_ref_prefix: " Si el problema persiste, indica la referencia ",
    quote_ref_mid: " a ",
    quote_ref_suffix: ".",
    annual_h2: "Plan anual",
    per_year: " por año",
    annual_ticks_before_app: [
        "Cuota de almacenamiento de 8.4 GiB por mes (100 GiB por año)",
        "Todas las cuotas de almacenamiento de S3nomi se miden en GiB binarios (1 GiB = 1,073,741,824 bytes ≈ 1.074 GB, por lo que 100 GiB ≈ 107.4 GB)",
        "El contador mensual se reinicia automáticamente cada 30 días",
        "API compatible con S3 (estilo ruta https://s3.s3nomi.net/{bucket}/{key}) con versionado de buckets y cargas multiparte",
        "Copia en servidor (`CopyObject`) sin costo y créditos por deduplicación convergente de fragmentos",
        "Las eliminaciones en búfer volátil RAM tmpfs (`/run/s3nomi-fastspool`) no confirmadas y sobrescrituras rápidas reembolsan la cuota por completo",
        "Autenticación SigV4, URL prefirmada, clave API o token Bearer (con facturación 100% sin correo, sin campo `email` / `pr1:`)",
    ],
    annual_app_link_label: "App S3nomi",
    annual_app_after_link: " + `s3nomi-cli` con núcleo compartido (`MIT OR Apache-2.0`): incorporación sin clave de 3 vías, 3 posturas locales de bóveda (cero escrituras al llavero del SO) y certificación de lanzamiento 2-de-2 `Ed25519 + ML-DSA-65`",
    annual_ticks_after_app: [
        "Lecturas P2P fuera de banda predeterminadas por `QUIC` / `WebRTC Direct` (`< 1.2 MiB` RAM), `.s3nomi-manifest.v3` y recuperación de Guardián Familiar 2-de-3 `S3G\\x01` (Preajuste Abuelos)",
        "Aislamiento por cuenta, inspección completa de flujo de `64 KiB` Q32.32 con 151 nodos y cadena de recuperación ante desastres descentralizada",
    ],
    annual_fine_print: "~$8.33 USD/mes, facturado anualmente — cero cargos automáticos por exceso.",
    waiver_required_alert: "Marca la casilla obligatoria de confirmación fuera del EEE y aprovisionamiento inmediato abajo antes de continuar a Stripe Checkout. No se realizó ningún cargo.",
    provisional_fine_print: "Los precios son provisionales durante el acceso anticipado. Los suscriptores actuales mantienen su tarifa durante el período pagado.",
    waiver_checkbox_label: "Confirmo que he leído y acepto los Términos del Servicio y la Política de Privacidad, que estoy comprando fuera del Espacio Económico Europeo (EEE), solicito el aprovisionamiento digital inmediato del almacenamiento, acepto que todas las ventas son definitivas y no reembolsables —renunciando a cualquier derecho legal de desistimiento, reflexión o reembolso al finalizar el pago— y comprendo que S3nomi no conserva copia alguna de mis claves de cifrado.",
    waiver_required_hint: "Obligatorio antes de continuar a Stripe Checkout.",
    tos_scrollwrap_title: "Términos del Servicio y Política de Privacidad",
    tos_scrollwrap_aria: "Términos del Servicio y Política de Privacidad desplazables",
    tos_scrollwrap_locked_hint: "Desplácese hasta el final de los Términos del Servicio y la Política de Privacidad para desbloquear la casilla de aceptación.",
    tos_scrollwrap_unlocked_hint: "Términos del Servicio y Política de Privacidad revisados — marque la casilla de aceptación abajo para continuar.",
    tos_scrollwrap_terms_link: "Términos completos",
    tos_scrollwrap_privacy_link: "Política de privacidad",
    tos_scrollwrap_agree_continue_btn: "Aceptar y continuar",
    idle_submit_label: "Obtener 100 GiB/año (8.4 GiB/mes) — $100/año",
    submitting_label: "Preparando Ticket de Reclamo…",
    fine_before_terms: "Pago seguro mediante Stripe. Se renueva anualmente; cancela cuando quieras. ¿Necesitas más espacio? Agrega recargas de 10 GiB por $10. Al suscribirte aceptas los ",
    terms_label: "Términos",
    fine_and: " y la ",
    privacy_label: "Política de Privacidad",
    fine_after_privacy: ".",
    checkout_error_waiver: "Marca la casilla obligatoria de confirmación fuera del EEE y aprovisionamiento inmediato arriba antes de continuar a Stripe Checkout.",
    checkout_error_rate_limited: "Demasiadas solicitudes de pago desde tu red. Espera un momento e intenta de nuevo.",
    checkout_error_csrf: "Se bloqueó la solicitud de pago de origen cruzado. Recarga esta página e intenta de nuevo.",
    checkout_error_network: "Error de red al iniciar Stripe Checkout. Intenta de nuevo en un momento.",
    ticket_region_aria: "Ticket de Reclamo de un solo uso",
    ticket_h2: "Guarda tu Ticket de Reclamo de un solo uso",
    ticket_h1: "Guarda tu Ticket de Reclamo de un solo uso",
    ticket_page_title: "Guarda tu Ticket de Reclamo de un solo uso — S3nomi",
    ticket_lead_standard: "El pago no recopila ninguna dirección de correo electrónico, por lo que no se puede enviar correo de recuperación: guarda tu URL de Bienvenida de un solo uso antes de pagar en Stripe para que cerrar la pestaña del navegador o perder cookies nunca deje huérfanas tus credenciales.",
    ticket_url_label: "URL de Bienvenida de un solo uso (guárdala en marcadores, cópiala o descárgala antes de pagar):",
    ticket_download_txt_btn: "Descargar Ticket de Reclamo (.txt)",
    ticket_copy_url_btn: "Copiar URL de Reclamo",
    ticket_continue_stripe_btn: "Guardé mi Ticket de Reclamo — Continuar a Stripe Checkout →",
    ticket_fine_note: "Mantén privada esta URL de Reclamo hasta revelar y guardar tu `AWS_SECRET_ACCESS_KEY` de un solo uso después del pago.",
    topup_h2: "¿Necesitas más espacio? Recargas de $10 / 10 GiB",
    topup_per_pack: " por recarga de 10 GiB (1–10 paquetes)",
    topup_ticks: [
        "Aplica 10–100 GiB directamente a tu asignación del mes actual (y al total anual) en un solo pago (las cuentas en sus primeros 90 días tienen un límite acumulado de 4 paquetes / +40 GiB; las tarjetas prepagadas/de regalo tienen un límite de 2 paquetes / $20 por pago)",
        "La capacidad de recarga no usada se acumula mes a mes hasta agotarse o finalizar tu plazo anual",
        "Sin cargos sorpresa por exceso: las escrituras simplemente se pausan al llegar a tu límite hasta el reinicio de 30 días o una recarga",
    ],
    ak_label: "Tu ID de clave de acceso S3 (`AWS_ACCESS_KEY_ID`)",
    ak_hint: "Ingresa tu ID de clave de acceso activo `AKIA...`.",
    sk_optional_label: "Clave secreta de acceso S3 opcional (`AWS_SECRET_ACCESS_KEY`, para verificar titularidad)",
    sk_optional_hint: "Clave secreta opcional de 40 caracteres",
    secret_show_btn: "Mostrar",
    secret_hide_btn: "Ocultar",
    secret_show_aria: "Mostrar clave secreta",
    secret_hide_aria: "Ocultar clave secreta",
    qty_label: "Tamaño de recarga (paquetes de 10 GiB)",
    topup_submitting_label: "Redirigiendo a Stripe…",
    topup_err_waiver_required: "Marca la casilla obligatoria de confirmación fuera del EEE y aprovisionamiento inmediato abajo antes de comprar una recarga. No se realizó ningún cargo.",
    topup_err_invalid_key: "Ingresa un ID de clave de acceso S3 válido y activo (`AKIA...`) antes de comprar una recarga. Verifica posibles errores abajo (o suscríbete al plan anual arriba si aún no tienes cuenta). No se realizó ningún cargo.",
    topup_err_secret_mismatch_prefix: "La clave opcional `AWS_SECRET_ACCESS_KEY` que ingresaste no coincidió con ",
    topup_err_secret_mismatch_fallback_target: "tu `AWS_ACCESS_KEY_ID`",
    topup_err_secret_mismatch_suffix: ". Vuelve a ingresar tu clave secreta con cuidado o deja el campo secreto opcional en blanco para recargar solo con `AWS_ACCESS_KEY_ID`. No se realizó ningún cargo.",
    topup_err_expired_before_link: "La suscripción anual de esta cuenta venció; las recargas de almacenamiento requieren un período anual activo. Renueva o actualiza tu tarjeta en ",
    topup_err_expired_link: "Administrar suscripción y facturación",
    topup_err_expired_after_link: " abajo primero. No se realizó ningún cargo.",
    topup_err_deactivated: "Ese ID de clave de acceso S3 (`AKIA...`) fue revocado o rotado. Ingresa tu `AWS_ACCESS_KEY_ID` de reemplazo activo abajo. No se realizó ningún cargo.",
    topup_err_inactive_before_link: "Esta clave S3 o suscripción está inactiva actualmente. Si tu suscripción anual venció o tiene un pago pendiente, renueva o actualiza tu tarjeta en ",
    topup_err_inactive_link: "Administrar suscripción y facturación",
    topup_err_inactive_after_link: " abajo; si rotaste tus claves S3 recientemente, ingresa tu nueva clave `AKIA...`. No se realizó ningún cargo.",
    topup_err_invalid_quantity: "Selecciona entre 1 (+10 GiB) y 10 (+100 GiB) paquetes de recarga. No se realizó ningún cargo.",
    topup_err_unavailable: "No pudimos iniciar el pago de la recarga en este momento. No se realizó ningún cargo; conservamos tu ID de clave de acceso abajo para que puedas reintentar en un momento.",
    renew_err_waiver_required: "Marca la casilla obligatoria de confirmación fuera del EEE y aprovisionamiento inmediato abajo antes de renovar un pase. No se realizó ningún cargo.",
    renew_err_invalid_credentials: "No pudimos verificar ese par de ID de clave de acceso S3 (`AKIA...`) y clave secreta (`AWS_SECRET_ACCESS_KEY`) para renovar el pase. Revisa ambos valores y asegúrate de que la clave y la cuenta puedan renovarse. No se realizó ningún cargo.",
    renew_err_rate_limited: "Demasiados intentos de renovación desde esta dirección o clave. Espera un momento e intenta de nuevo. No se realizó ningún cargo.",
    renew_err_unavailable: "No pudimos iniciar el pago de renovación del pase en este momento. No se realizó ningún cargo; conservamos tu ID de clave de acceso abajo para reintentar en un momento.",
    guard_renew_auth_h1: "No se pudieron verificar las credenciales de renovación",
    guard_topup_cap_h1: "Límite de recarga alcanzado",
    manage_h2: "Administra tu cuenta de S3nomi",
    manage_lead: "Consulta medidores de cuota y avisos en vivo, abre el Portal de Facturación de Stripe o rota tus credenciales S3.",
    billing_h3: "¿Ya tienes suscripción? Administra facturación o cancela",
    billing_body: "Abre una sesión de un solo uso del Portal de Facturación de Stripe para cancelar la renovación automática (manteniendo acceso completo al almacenamiento hasta finalizar tu período pagado de 365 días), actualizar una tarjeta próxima a vencer antes de la renovación del Año 2 o descargar facturas y recibos fiscales.",
    ak_required_label: "Tu ID de clave de acceso S3 (`AWS_ACCESS_KEY_ID`)",
    sk_required_label: "Tu clave secreta de acceso S3 (`AWS_SECRET_ACCESS_KEY`, obligatoria para verificar titularidad)",
    open_billing_btn: "Abrir Portal de Facturación de Stripe",
    opening_billing_btn: "Abriendo Portal de Facturación…",
    billing_zero_email_notice: "Como S3nomi almacena cero direcciones de correo electrónico de clientes, se requieren tanto tu `AWS_ACCESS_KEY_ID` activo como tu `AWS_SECRET_ACCESS_KEY` para abrir el Portal de Facturación de Stripe: las cuentas no se pueden buscar, verificar ni cancelar por correo electrónico. Guarda de forma segura una copia de respaldo de tu Kit de Recuperación `.s3nomi-kit` o `s3nomi-credentials.env`.",
    billing_err_invalid_creds: "No pudimos verificar esas credenciales S3. Se requieren tanto tu `AWS_ACCESS_KEY_ID` (`AKIA...`) activo como su `AWS_SECRET_ACCESS_KEY` correspondiente para abrir tu Portal de Facturación de Stripe.",
    billing_err_inactive: "La suscripción de esta cuenta S3 está actualmente inactiva o vencida, por lo que el Portal de Facturación de Stripe está cerrado para esta clave. Usa Consultar estado de cuenta y avisos arriba con tu `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` para revisar tu estado o exportar tu manifiesto de rescate `LapsedNaturalExpiry` de 64 MiB.",
    billing_err_no_customer: "No hay un registro de cliente de Stripe vinculado a esta clave de acceso. Los pases prepago de un solo uso no tienen una suscripción recurrente que cancelar o administrar en el Portal de Facturación de Stripe; usa el autoservicio:",
    billing_err_no_customer_status_link: "Consultar estado de cuenta",
    billing_err_no_customer_renew_link: "Renovar un pase",
    billing_err_no_customer_topup_link: "Agregar recarga",
    billing_err_rate_limited: "Demasiados intentos al Portal de Facturación desde esta dirección o clave. Espera un momento e intenta de nuevo.",
    billing_err_unavailable: "No pudimos abrir el Portal de Facturación de Stripe en este momento. Intenta de nuevo en un momento.",
    status_h3: "Consultar estado de cuenta, uso y avisos legales",
    status_body: "Autentícate en modo de solo lectura con tu `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` para consultar cuotas en vivo de almacenamiento, entrada, salida y rescate de manifiesto de 64 MiB, fechas UTC de vencimiento y reinicio, y avisos legales o DMCA sin leer—incluso en cuentas vencidas sin correo electrónico.",
    status_sk_label: "Tu clave secreta de acceso S3 (`AWS_SECRET_ACCESS_KEY`, autenticación de solo lectura)",
    status_sk_placeholder: "Clave secreta de 40 caracteres",
    check_status_btn: "Consultar estado de cuenta y avisos",
    checking_status_btn: "Consultando estado de cuenta…",
    status_err_invalid_creds: "No pudimos verificar esas credenciales S3. Se requieren tanto tu `AWS_ACCESS_KEY_ID` (`AKIA...`) como su `AWS_SECRET_ACCESS_KEY` correspondiente para consultar el estado de la cuenta.",
    status_err_rate_limited: "Demasiados intentos de consulta de estado desde esta dirección o clave. Espera un momento e intenta de nuevo.",
    status_err_invalid_request: "Se rechazaron parámetros duplicados o con formato incorrecto. Envía este formulario directamente.",
    status_err_unavailable: "La consulta de estado de cuenta no está disponible temporalmente. Intenta de nuevo en un momento.",
    status_err_network: "Se interrumpió la conexión de red al consultar el estado de la cuenta. Intenta de nuevo.",
    status_err_csrf: "Falló la verificación de seguridad de mismo origen. Recarga esta página directamente en S3nomi e intenta de nuevo.",
    status_page_title: "Estado de tu cuenta S3nomi — S3nomi",
    status_page_h1: "Estado de tu cuenta S3nomi",
    status_summary_h3: "Resumen de la cuenta",
    status_field_status: "Estado de la cuenta",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID (sal de bóveda v3)",
    status_field_bucket: "Bucket predeterminado",
    status_field_expires: "Vencimiento de suscripción (UTC)",
    status_field_reset: "Próximo reinicio mensual de cuota (UTC)",
    status_not_reported: "No reportado",
    status_meters_h3: "Cuotas de almacenamiento, ancho de banda y rescate de manifiesto",
    meter_label_monthly: "Almacenamiento mensual",
    meter_label_annual: "Almacenamiento anual",
    meter_label_ingress: "Ingreso anual (3×)",
    meter_label_egress: "Egreso anual (10×)",
    meter_label_rescue: "Reserva de rescate de manifiesto",
    rescue_region_aria: "Instrucciones de rescate soberano de manifiesto de 64 MiB",
    rescue_h3: "Rescate de manifiesto de solo lectura de 64 MiB disponible (`LapsedNaturalExpiry`)",
    rescue_body: "Tu suscripción venció de forma natural (`LapsedNaturalExpiry`). Las cargas nuevas y descargas generales `GetObject` están pausadas, pero a diferencia de `PaymentRevoked` (contracargos/reembolsos) o `SuspendedAbuse`, tu cuenta conserva una reserva protegida de solo lectura de 64 MiB/mes en `GET /_s3nomi/manifest/{bucket}` para recuperación P2P fuera de banda en Autonomi:",
    rescue_cmd_aria: "Comando de exportación de rescate de manifiesto de solo lectura",
    rescue_fine_before: "Envía las credenciales por entrada estándar (`-H @-`) para que tu clave secreta nunca aparezca en listas de procesos, luego abre `s3nomi-manifest.json` en ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " o sigue la ",
    rescue_fine_docs_link: "guía P2P fuera de banda",
    rescue_fine_after: ".",
    inactive_payment_revoked_before_email: "Cuenta deshabilitada bajo `PaymentRevoked` (contracargo o reembolso). A diferencia de `LapsedNaturalExpiry`, todos los endpoints de la pasarela—incluido el endpoint de rescate de 64 MiB `/_s3nomi/manifest`—están bloqueados. Las instantáneas locales `.s3nomi-manifest.v3` exportadas previamente siguen funcionando directamente contra Autonomi; escribe a ",
    inactive_payment_revoked_after_email: " para resolver la facturación.",
    inactive_suspended_abuse: "Cuenta terminada bajo `SuspendedAbuse` (Uso Aceptable o política de 3 infracciones reiteradas DMCA). A diferencia de `LapsedNaturalExpiry`, todos los endpoints de la pasarela—incluido el endpoint de rescate de 64 MiB `/_s3nomi/manifest`—están bloqueados.",
    inactive_generic: "Esta cuenta está actualmente inactiva. El rescate soberano de solo lectura de 64 MiB en `/_s3nomi/manifest` se conserva exclusivamente para vencimientos `LapsedNaturalExpiry` (no para `PaymentRevoked` ni `SuspendedAbuse`).",
    notices_empty: "No hay avisos legales ni de cuenta pendientes.",
    notice_ack: "Confirmado",
    notice_unread: "Sin leer",
    notice_id_label: "ID del aviso",
    notice_issued_label: "Emitido (UTC)",
    notice_bucket_label: "Bucket",
    notice_reason_label: "Código de motivo",
    notice_restore_label: "Restauración elegible después de (UTC)",
    dmca_opsec_before_link: "Advertencia OpSec (`17 U.S.C. § 512(g)(3)`): Enviar una contranotificación DMCA requiere revelar tu nombre legal completo, dirección física, número de teléfono y consentimiento a la jurisdicción de un tribunal federal de EE. UU. a la parte reclamante—incluso si esta cuenta no tiene correo registrado. Consulta ",
    dmca_opsec_link: "Términos §9.3",
    dmca_opsec_after_link: ".",
    status_hide_btn: "Consultar otra clave / Ocultar estado",
    status_return_btn: "Volver a Administración de cuenta",
    rotate_h3: "¿Sospechas exposición de clave? Rota las credenciales S3",
    rotate_body: "Revoca de forma atómica tu `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` actuales y emite un par de claves S3 de reemplazo sobre tu `Tenant ID` y bucket existentes—sin volver a cifrar ni afectar los objetos almacenados en tu bóveda.",
    rotate_current_ak_label: "ID de clave de acceso S3 actual (`AWS_ACCESS_KEY_ID`)",
    rotate_current_sk_label: "Clave secreta de acceso S3 actual (`AWS_SECRET_ACCESS_KEY`)",
    rotate_current_sk_placeholder: "Clave secreta actual de 40 caracteres",
    rotate_warning: "Entiendo que mi `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` actuales serán revocados de inmediato y de forma permanente.",
    confirm_rotate_checkbox: "Entiendo que mi `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` actuales serán revocados de inmediato y de forma permanente.",
    rotate_btn: "Rotar y revelar nueva clave secreta",
    rotating_btn: "Rotando credenciales…",
    rotate_download_btn: "Rotar y descargar s3nomi-credentials.env",
    rotate_zero_email_fine: "¿No reclamaste tu clave única de Bienvenida a tiempo? Vuelve a abrir tu URL guardada del Ticket de Reclamo `/welcome?session_id=cs_...` dentro de 30 días. Una vez reclamada, S3nomi borra permanentemente tu `AWS_SECRET_ACCESS_KEY` y almacena cero direcciones de correo electrónico de clientes, por lo que las claves secretas perdidas —al igual que tu Clave de Bóveda o frase de contraseña de conocimiento cero— no pueden recuperarse ni restablecerse por correo electrónico.",
    rotate_err_confirm_required: "Marca la casilla de confirmación de revocación antes de rotar tus credenciales S3. Tu clave actual no fue modificada.",
    rotate_err_invalid_creds: "No pudimos verificar tus `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` actuales. Tu clave existente NO fue revocada.",
    rotate_err_inactive_account: "La suscripción de esta cuenta S3 está inactiva o vencida. Renueva o actualiza tu método de pago arriba en el Portal de Facturación primero.",
    rotate_err_rate_limited: "La rotación de claves está limitada temporalmente (enfriamiento de 300 segundos por cuenta tras una rotación reciente). Espera unos minutos e intenta de nuevo—tu clave existente NO fue revocada.",
    rotate_err_csrf: "Falló la verificación de seguridad de mismo origen. Recarga esta página directamente en S3nomi e intenta de nuevo.",
    rotate_err_network: "Se interrumpió la conexión de red al contactar a S3nomi. Verifica si tu clave actual sigue autenticando antes de reintentar.",
    rotate_err_unavailable: "La rotación de claves de autoservicio no está disponible temporalmente—tu clave existente NO fue revocada. Intenta de nuevo en breve o contacta a soporte.",
    rotate_err_unavailable_before_email: "La rotación de claves de autoservicio no está disponible temporalmente—tu clave existente NO fue revocada. Escribe a ",
    rotate_err_unavailable_quote_ref: " indicando la referencia ",
    rotate_err_unavailable_after_email: " para reportar esta interrupción temporal.",
    rotated_page_title: "Tus credenciales S3nomi rotadas — S3nomi",
    rotated_h1: "Tus credenciales S3nomi rotadas",
    rotated_card_h2: "Claves de acceso S3 de reemplazo",
    rotated_new_ak_label: "Nuevo AWS_ACCESS_KEY_ID",
    rotated_new_sk_label: "Nueva AWS_SECRET_ACCESS_KEY",
    rotated_old_ak_label: "Clave anterior revocada",
    rotated_bucket_label: "Bucket predeterminado",
    rotated_endpoint_label: "URL del endpoint S3",
    rotated_region_label: "Región S3",
    rotated_tid_label: "Tenant ID (sin cambios)",
    rotated_unchanged_note: "Tu `Tenant ID`, Frase de Contraseña Maestra, buckets, cuotas y objetos cifrados almacenados permanecen sin cambios—simplemente actualiza `AWS Access Key ID` y `AWS Secret Access Key` en `s3nomi_app` (Conexión y Bóveda) o en tu entorno CLI. Tanto `s3nomi_app` como `s3nomi-cli` (`audit-web`, `self-verify`) usan estilo ruta de forma nativa por defecto y comparten cifrado de rutas SIV que preserva prefijos sin colisiones entre GUI y CLI junto a tu bucket opaco `sn-<16-char-base32>`; para herramientas S3 externas contra `https://s3.s3nomi.net`, configura estilo ruta explícito (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`) y combina `rclone crypt` (`filename_encryption = standard` EME) con `--require-opaque-keys`.",
    rotated_cli_h3: "Entorno AWS CLI actualizado",
    rotated_cli_aria: "Variables de entorno AWS CLI actualizadas",
    rotated_download_env_btn: "Descargar s3nomi-credentials.env",
    rotated_copy_env_btn: "Copiar exportaciones .env",
    rotated_copy_cli_btn: "Copiar comandos CLI",
    rotated_dl_ok: "Se descargó s3nomi-credentials.env (mantén permisos 0600).",
    rotated_dl_blocked: "El navegador bloqueó la descarga automática—usa \"Copiar exportaciones .env\" en su lugar.",
    rotated_confirm_saved_label: "Guardé mi nueva `AWS_SECRET_ACCESS_KEY` de un solo uso en mi gestor de contraseñas o archivo `.env`.",
    rotated_leave_summary: "Guardé mi nueva AWS_SECRET_ACCESS_KEY…",
    rotated_leave_fine: "Salir de esta página cierra permanentemente tu vista de clave secreta de un solo uso.",
    rotated_return_pricing_btn: "Volver a Precios",
    rotated_app_h2: "Actualizar la App S3nomi (Escritorio, Móvil y Web)",
    rotated_app_download_btn: "Descargar App S3nomi (nueva pestaña)",
    rotated_app_webvault_btn: "Abrir Bóveda Web (nueva pestaña)",
    rotate_download_kit_btn: "Rotar y descargar s3nomi-rotation-kit.s3nomi-kit",
    rotated_kit_h3: "Kit de Rotación de 1 clic para la App (`.s3nomi-kit` / Token / QR)",
    rotated_kit_body: "Actualiza únicamente tu `AWS_ACCESS_KEY_ID` y `AWS_SECRET_ACCESS_KEY` (`m: rotate`, omitiendo `vk`) en `s3nomi_app` conservando tu `Vault Key` / Frase de Contraseña Maestra y buckets existentes.",
    rotated_download_kit_btn: "Descargar s3nomi-rotation-kit.s3nomi-kit",
    rotated_copy_token_btn: "Copiar token de rotación",
    rotated_copy_token_aria: "Copiar token de rotación s3nomi-kit-v1",
    rotated_show_qr_btn: "Mostrar código QR de emparejamiento",
    rotated_hide_qr_btn: "Ocultar código QR de emparejamiento",
    rotated_qr_title: "Código QR de rotación de claves S3nomi",
    rotated_qr_caption: "Escanea este código QR `s3nomi://claim/v1#...` en `s3nomi_app` para aplicar tus credenciales S3 rotadas sin cambiar tus claves de cifrado.",
    rotated_kit_dl_ok: "Se descargó s3nomi-rotation-kit.s3nomi-kit (mantén permisos 0600).",
    rotated_kit_dl_blocked: "El navegador bloqueó la descarga automática—usa \"Copiar token de rotación\" en su lugar.",
    rotated_kit_pre_aria: "Token de rotación s3nomi-kit-v1",
    guard_page_title: "Verificación de seguridad de pago — S3nomi",
    guard_return_btn: "Volver a Precios",
    guard_csrf_checkout_h1: "Pago de origen cruzado bloqueado",
    guard_csrf_checkout_msg: "Por seguridad, las sesiones de pago deben iniciarse directamente desde el sitio web de S3nomi.",
    guard_rate_checkout_h1: "Demasiados intentos de pago",
    guard_invalid_checkout_h1: "Solicitud de pago no válida",
    guard_invalid_utf8_msg: "La carga del formulario de pago debe ser UTF-8 válido.",
    guard_waiver_h1: "Confirmación obligatoria fuera del EEE y aprovisionamiento inmediato",
    guard_csrf_ticket_h1: "Solicitud de Ticket de Reclamo de origen cruzado bloqueada",
    guard_csrf_ticket_msg: "Por seguridad, los tickets de reclamo deben descargarse directamente desde S3nomi.",
    guard_rate_ticket_h1: "Demasiadas solicitudes",
    guard_invalid_ticket_h1: "Solicitud de Ticket de Reclamo no válida",
    guard_missing_sid_ticket_h1: "Falta el ID de sesión de pago",
    guard_missing_sid_ticket_msg: "Se requiere el ID de sesión de pago para descargar un ticket de reclamo.",
    guard_dup_sid_ticket_msg: "Parámetro `session_id` duplicado o con formato incorrecto.",
    guard_not_found_ticket_h1: "Ticket de Reclamo no encontrado",
    guard_not_found_ticket_msg: "Esta sesión de pago no fue emitida por este servidor o expiró del seguimiento activo.",
    guard_csrf_topup_h1: "Recarga de origen cruzado bloqueada",
    guard_csrf_topup_msg: "Por seguridad, las recargas de almacenamiento deben enviarse directamente desde la página de Precios de S3nomi.",
    guard_rate_topup_h1: "Demasiados intentos de recarga",
    guard_csrf_billing_h1: "Solicitud de facturación de origen cruzado bloqueada",
    guard_csrf_billing_msg: "Por seguridad, las sesiones del Portal de Facturación de Stripe deben iniciarse directamente desde el sitio web de S3nomi.",
    guard_rate_billing_h1: "Demasiados intentos al Portal de Facturación",
    guard_csrf_rotate_h1: "Rotación de credenciales de origen cruzado bloqueada",
    guard_csrf_rotate_msg: "Por seguridad, la rotación de credenciales S3 debe enviarse directamente desde el sitio web de S3nomi.",
    guard_rate_rotate_h1: "Demasiados intentos de rotación de credenciales",
    guard_csrf_status_h1: "Consulta de estado de cuenta de origen cruzado bloqueada",
    guard_csrf_status_msg: "Por seguridad, las consultas de estado de cuenta S3 deben enviarse directamente desde el sitio web de S3nomi.",
    guard_rate_status_h1: "Demasiados intentos de consulta de estado",
    guard_invalid_status_h1: "Solicitud de estado de cuenta no válida",
    guard_dup_status_msg: "Se enviaron parámetros de formulario duplicados o con formato incorrecto.",
    guard_invalid_topup_h1: "Solicitud de recarga no válida",
    guard_invalid_billing_h1: "Solicitud de Portal de Facturación no válida",
    guard_invalid_rotate_h1: "Solicitud de rotación de credenciales no válida",
    guard_dup_form_msg: "Se enviaron parámetros de formulario duplicados o con formato incorrecto.",
    beta_paused_banner_strong: "Pausa de registros de beta cerrada: ",
    beta_paused_banner_body: "Los nuevos pagos de cuentas anuales están pausados temporalmente al alcanzarse la capacidad actual de la beta. Los suscriptores beta existentes aún pueden añadir recargas de 10 GiB, abrir el Portal de Facturación de Stripe, consultar el estado de su cuenta, rotar claves S3 y reclamar credenciales `/welcome` abajo.",
    beta_paused_submit_label: "Nuevos registros beta pausados temporalmente",
    beta_invite_label: "Código de invitación beta",
    beta_invite_placeholder: "Ingresa el código de invitación beta",
    beta_invite_hint: "La beta cerrada es actualmente solo por invitación. Ingresa tu código de invitación beta para continuar a Stripe Checkout.",
    checkout_error_invalid_invite: "Código de invitación beta no válido o faltante. Verifica tu código de invitación e inténtalo de nuevo. No se realizó ningún cargo.",
    checkout_error_paused: "Los nuevos pagos de cuentas están pausados temporalmente al alcanzarse la capacidad actual de la beta. Los suscriptores existentes aún pueden comprar recargas de 10 GiB y gestionar su facturación abajo.",
    guard_paused_checkout_h1: "Nuevos registros beta pausados temporalmente",
    guard_invalid_invite_h1: "Se requiere código de invitación beta",
    clickwrap_summary: "Las subidas en texto plano se rechazan (HTTP 403 — cifrado en el cliente obligatorio). s3nomi LLC no puede recuperar claves de bóveda ni frases de 24 palabras perdidas. Todas las compras son definitivas y no reembolsables al finalizar el pago (salvo reembolsos automáticos por exclusión del EEE o cuando lo exija la ley).",
    pass_h2: "Pase Prepagado de 1 Año (100 GiB)",
    pass_lead: "Pago único (`mode: \"payment\"`), sin renovación automática y compatible con tarjetas de regalo Visa/Mastercard no recargables.",
    pass_submit_label: "Comprar Pase de 1 Año (100 GiB) — $100",
    starter_h2: "Pase Inicial de 6 Meses (40 GiB)",
    starter_lead: "Pago único (`mode: \"payment\"`), 40 GiB en 180 días (6.7 GiB/ciclo de 30 días), sin renovación automática—ideal para tarjetas de regalo de $50.",
    starter_per_6mo: "/ 6 meses",
    starter_submit_label: "Comprar Pase de 6 Meses (40 GiB) — $40",
    renew_h2: "Renovar Pase Prepagado",
    renew_lead: "Extiende tu Tenant ID y bucket existentes por 365 días ($100 / 100 GiB) o 180 días ($40 / 40 GiB) con una nueva tarjeta o tarjeta de regalo—sin rotar claves ni migrar datos.",
    renew_plan_label: "Duración del pase de renovación",
    renew_plan_annual_opt: "Pase de 1 Año — 100 GiB / 365 días ($100)",
    renew_plan_starter_opt: "Pase Inicial de 6 Meses — 40 GiB / 180 días ($40)",
    renew_submit_label: "Renovar Pase Existente",
    prepaid_topup_cap_note: "Las tarjetas prepagadas/de regalo tienen un límite de 2 paquetes ($20 / 20 GiB) por transacción.",
    toc_nav_aria: "Ir a la sección",
    toc_plans: "Planes de almacenamiento",
    toc_topup: "Recargas ($10 / 10 GiB)",
    toc_renew: "Renovar pase",
    toc_manage: "Estado de cuenta y claves",
    shared_features_h3: "Incluido en cada plan",
    toc_payment_privacy: "Privacidad IP y VPN (Stripe)",
    stripe_privacy_heading: "Registro de IP en Stripe, telemetría Radar y guía VPN",
    stripe_privacy_lead: "Aunque S3nomi no guarda correos ni registros permanentes de IP y carga Stripe solo bajo CSP por ruta tras aceptar los Términos, Stripe, Inc. NO es de IP cero. Cargar `js.stripe.com`, `api.stripe.com`, `hooks.stripe.com`, `m.stripe.network` o `checkout.stripe.com` hace que Stripe registre y retenga tu IPv4/IPv6, huella antifraude TLS/navegador/dispositivo (`m.stripe.network` / Stripe Radar), BIN/últimos 4 dígitos y marcas de tiempo, sujetos a requerimientos legales de EE. UU. (`18 U.S.C. § 2703`, FinCEN, citaciones). NO uses tu Wi-Fi doméstico o red celular real si ocultar tu IP ante Stripe te importa. Tor suele activar rechazos de Stripe Radar en tarjetas prepagadas sin 3DS; usa antes una VPN sin registros de confianza:",
    stripe_privacy_vpns: [
        "Obscura VPN — enrutamiento ciego de dos saltos de conocimiento cero (entrada Obscura + salida Mullvad WireGuard).",
        "Mullvad VPN — cuentas de 16 dígitos sin correo (efectivo, Monero o vales), servidores WireGuard solo en RAM y auditoría sin registros.",
        "IVPN — cuentas `i-...` sin correo (efectivo o Monero), auditoría sin registros y salidas Multi-Hop WireGuard.",
        "Proton VPN — auditoría suiza sin registros, Secure Core de dos saltos y amplio pool de IP limpias.",
    ],
    stripe_privacy_cross_border: "Regla transfronteriza de comercio de EE. UU. (`s3nomi LLC`, `Bremerton, WA, USA`): las tarjetas de regalo de EE. UU. ('Valid Only in the US' / solo válida en EE. UU.) bloquean IP fuera de EE. UU.; elige una salida VPN de Estados Unidos (activa omitir código postal si no está registrada). Las tarjetas prepagadas solo nacionales fuera de EE. UU. suelen rechazarse como cobros internacionales en EE. UU.; usa una tarjeta habilitada para compras internacionales en EE. UU. con una salida VPN fuera del EEE coincidente con su país. Nunca elijas una salida del EEE (`EEA_EXCLUDED_COUNTRIES`).",
};

static PRICING_AR: PricingCopy = PricingCopy {
    meta_title: "الأسعار — S3nomi",
    meta_description: "تسعير واضح لتخزين S3nomi: 100 دولار/سنة مقابل 8.4 GiB/شهر (100 GiB/سنة) على شبكة Autonomi، بالإضافة إلى شحنات اختيارية بقيمة 10 دولارات مقابل 10 GiB دون رسوم تجاوز مفاجئة.",
    h1: "تسعير بسيط. اشحن سعتك فقط عند الحاجة.",
    eea_note_strong: "التوافر العالمي خارج المنطقة الاقتصادية الأوروبية (EEA): ",
    eea_note_body: "تُقبل البطاقات من الولايات المتحدة والمملكة المتحدة (`GB`) وسويسرا (`CH`) وأوكرانيا (`UA`) وكندا (`CA`) وسائر الدول خارج المنطقة الاقتصادية الأوروبية عبر Stripe Checkout متعدد العملات. تُستثنى المشتريات التي تستخدم عنوان فوترة أو وسيلة دفع صادرة من دول المنطقة الاقتصادية الأوروبية الثلاثين (الاتحاد الأوروبي-27 وأيسلندا وليختنشتاين والنرويج) عند الإطلاق وتُسترد تلقائياً.",
    checkout_failed_msg: "تعذر بدء عملية الدفع الآن. لم يُخصم أي مبلغ. يرجى المحاولة مرة أخرى بعد قليل.",
    quote_ref_prefix: " إذا استمرت المشكلة، أرسل المرجع ",
    quote_ref_mid: " إلى ",
    quote_ref_suffix: ".",
    annual_h2: "الخطة السنوية",
    per_year: " سنوياً",
    annual_ticks_before_app: [
        "حصة تخزين 8.4 GiB شهرياً (100 GiB سنوياً)",
        "تُقاس جميع حصص تخزين S3nomi بوحدة GiB الثنائية (1 GiB = 1,073,741,824 بايت ≈ 1.074 GB، أي أن 100 GiB ≈ 107.4 GB)",
        "يُعاد تعيين العداد الشهري تلقائياً كل 30 يوماً",
        "واجهة برمجة متوافقة مع S3 (نمط المسار https://s3.s3nomi.net/{bucket}/{key}) مع إدارة إصدارات الحاويات والرفع متعدد الأجزاء",
        "نسخ على الخادم (`CopyObject`) بلا تكلفة وأرصدة إزالة تكرار الأجزاء المتقاربة",
        "عمليات الحذف في ذاكرة RAM المؤقتة المتقلبة (`/run/s3nomi-fastspool`) غير المثبتة والكتابات المتتالية السريعة تعيد الحصة بالكامل",
        "مصادقة SigV4 أو روابط موقعة مسبقاً أو مفتاح API أو رمز Bearer (مع فوترة خالية من البريد الإلكتروني بنسبة 100%، دون حقل `email` / `pr1:`)",
    ],
    annual_app_link_label: "تطبيق S3nomi",
    annual_app_after_link: " + أداة `s3nomi-cli` ذات النواة المشتركة (`MIT OR Apache-2.0`): إعداد من 3 طرق بلا مفاتيح، و3 أوضاع خزنة محلية (صفر كتابات إلى سلسلة مفاتيح النظام) وتوثيق إصدار 2-من-2 `Ed25519 + ML-DSA-65`",
    annual_ticks_after_app: [
        "قراءات P2P خارج النطاق الافتراضية عبر `QUIC` / `WebRTC Direct` (`< 1.2 MiB` RAM)، وملف `.s3nomi-manifest.v3` واسترداد وصيّ العائلة 2-من-3 `S3G\\x01` (وضع الأجداد)",
        "عزل لكل حساب، وفحص تدفق كامل بحجم `64 KiB` Q32.32 عبر 151 عقدة وسلسلة تعافٍ من الكوارث لامركزية",
    ],
    annual_fine_print: "نحو 8.33 دولارات/شهر، تُدفع سنوياً — بلا رسوم تجاوز تلقائية.",
    waiver_required_alert: "يرجى تحديد مربع التأكيد الإلزامي أدناه للشراء خارج المنطقة الاقتصادية الأوروبية والتهيئة الفورية قبل المتابعة إلى Stripe Checkout. لم يُخصم أي مبلغ.",
    provisional_fine_print: "التسعير مبدئي خلال فترة الوصول المبكر. يحتفظ المشتركون الحاليون بسعرهم طوال المدة التي دفعوا مقابلها.",
    waiver_checkbox_label: "أؤكد أنني قرأت وأوافق على شروط الخدمة وسياسة الخصوصية، وأنني أشتري من خارج المنطقة الاقتصادية الأوروبية (EEA)، وأطلب التهيئة الرقمية الفورية للتخزين، وأوافق على أن جميع المبيعات نهائية وغير قابلة للاسترداد — متنازلاً عن أي حق قانوني في العدول أو الانسحاب أو الاسترداد عند إتمام الدفع — وأتفهم أن S3nomi لا تحتفظ بأي نسخة من مفاتيح التشفير الخاصة بي.",
    waiver_required_hint: "مطلوب قبل المتابعة إلى Stripe Checkout.",
    tos_scrollwrap_title: "شروط الخدمة وسياسة الخصوصية",
    tos_scrollwrap_aria: "شروط الخدمة وسياسة الخصوصية القابلة للتمرير",
    tos_scrollwrap_locked_hint: "مرّر إلى أسفل شروط الخدمة وسياسة الخصوصية لفتح مربع الموافقة.",
    tos_scrollwrap_unlocked_hint: "تم التمرير خلال شروط الخدمة وسياسة الخصوصية — حدّد مربع الموافقة أدناه للمتابعة.",
    tos_scrollwrap_terms_link: "الشروط الكاملة",
    tos_scrollwrap_privacy_link: "سياسة الخصوصية",
    tos_scrollwrap_agree_continue_btn: "الموافقة والمتابعة",
    idle_submit_label: "احصل على 100 GiB/سنة (8.4 GiB/شهر) — 100 دولار/سنة",
    submitting_label: "جارٍ تجهيز تذكرة المطالبة…",
    fine_before_terms: "دفع آمن عبر Stripe. يتجدد سنوياً؛ يمكنك الإلغاء في أي وقت. هل تحتاج مساحة إضافية؟ أضف شحنات 10 GiB مقابل 10 دولارات. بالاشتراك فإنك توافق على ",
    terms_label: "الشروط",
    fine_and: " و",
    privacy_label: "سياسة الخصوصية",
    fine_after_privacy: ".",
    checkout_error_waiver: "يرجى تحديد مربع التأكيد الإلزامي أعلاه للشراء خارج المنطقة الاقتصادية الأوروبية والتهيئة الفورية قبل المتابعة إلى Stripe Checkout.",
    checkout_error_rate_limited: "طلبات دفع كثيرة جداً من شبكتك. يرجى الانتظار قليلاً ثم المحاولة مرة أخرى.",
    checkout_error_csrf: "تم حظر طلب دفع عابر للأصول. يرجى إعادة تحميل هذه الصفحة والمحاولة مرة أخرى.",
    checkout_error_network: "حدث خطأ في الشبكة أثناء بدء Stripe Checkout. يرجى المحاولة مرة أخرى بعد قليل.",
    ticket_region_aria: "تذكرة مطالبة لمرة واحدة",
    ticket_h2: "احفظ تذكرة المطالبة ذات المرة الواحدة",
    ticket_h1: "احفظ تذكرة المطالبة ذات المرة الواحدة",
    ticket_page_title: "احفظ تذكرة المطالبة ذات المرة الواحدة — S3nomi",
    ticket_lead_standard: "عملية الدفع لا تجمع أي عنوان بريد إلكتروني ولا يمكن إرسال بريد استرداد — احفظ رابط الترحيب ذو المرة الواحدة قبل الدفع في Stripe حتى لا يؤدي إغلاق تبويب المتصفح أو فقدان ملفات تعريف الارتباط إلى ضياع بيانات اعتمادك.",
    ticket_url_label: "رابط الترحيب ذو المرة الواحدة (احفظه في المفضلة أو انسخه أو نزّله قبل الدفع):",
    ticket_download_txt_btn: "تنزيل تذكرة المطالبة (.txt)",
    ticket_copy_url_btn: "نسخ رابط المطالبة",
    ticket_continue_stripe_btn: "حفظت تذكرة المطالبة — المتابعة إلى Stripe Checkout ←",
    ticket_fine_note: "حافظ على سرية رابط المطالبة هذا حتى تكشف عن `AWS_SECRET_ACCESS_KEY` ذو المرة الواحدة وتحفظه بعد الدفع.",
    topup_h2: "هل تحتاج مساحة إضافية؟ شحنات 10 دولارات / 10 GiB",
    topup_per_pack: " لكل شحنة 10 GiB (1–10 حزم)",
    topup_ticks: [
        "يضيف 10–100 GiB مباشرة إلى رصيد شهرك الحالي (وإجمالي السعة السنوية) في عملية دفع واحدة (الحسابات في أول 90 يوماً محدودة بـ 4 حزم شحن تراكمية / +40 GiB؛ والبطاقات مسبقة الدفع وبطاقات الهدايا محدودة بحزمتين / $20 لكل عملية دفع)",
        "تنتقل سعة الشحن غير المستخدمة من شهر إلى آخر حتى تنفد أو تنتهي مدتك السنوية",
        "بلا رسوم تجاوز مفاجئة: تتوقف الكتابة مؤقتاً عند الحد الأقصى حتى إعادة التعيين كل 30 يوماً أو الشحن",
    ],
    ak_label: "معرّف مفتاح الوصول S3 الخاص بك (`AWS_ACCESS_KEY_ID`)",
    ak_hint: "أدخل معرّف مفتاح الوصول النشط `AKIA...`.",
    sk_optional_label: "مفتاح الوصول السري S3 الاختياري (`AWS_SECRET_ACCESS_KEY`، للتحقق من ملكية المفتاح)",
    sk_optional_hint: "مفتاح سري اختياري من 40 حرفاً",
    secret_show_btn: "إظهار",
    secret_hide_btn: "إخفاء",
    secret_show_aria: "إظهار المفتاح السري",
    secret_hide_aria: "إخفاء المفتاح السري",
    qty_label: "حجم الشحن (حزم 10 GiB)",
    topup_submitting_label: "جارٍ التحويل إلى Stripe…",
    topup_err_waiver_required: "يرجى تحديد مربع التأكيد الإلزامي أدناه للشراء خارج المنطقة الاقتصادية الأوروبية والتهيئة الفورية قبل شراء الشحن. لم يُخصم أي مبلغ.",
    topup_err_invalid_key: "يرجى إدخال معرّف مفتاح وصول S3 صالح ونشط (`AKIA...`) قبل شراء الشحن. تحقق من الأخطاء الإملائية أدناه (أو اشترك في الخطة السنوية أعلاه إذا لم يكن لديك حساب بعد). لم يُخصم أي مبلغ.",
    topup_err_secret_mismatch_prefix: "مفتاح `AWS_SECRET_ACCESS_KEY` الاختياري الذي أدخلته لا يطابق ",
    topup_err_secret_mismatch_fallback_target: "`AWS_ACCESS_KEY_ID` الخاص بك",
    topup_err_secret_mismatch_suffix: ". أعد إدخال المفتاح السري بعناية، أو اترك الحقل السري الاختياري فارغاً للشحن باستخدام `AWS_ACCESS_KEY_ID` وحده. لم يُخصم أي مبلغ.",
    topup_err_expired_before_link: "انتهت صلاحية الاشتراك السنوي لهذا الحساب — تتطلب شحنات التخزين فترة سنوية نشطة. جدد أو حدّث بطاقة الدفع في ",
    topup_err_expired_link: "إدارة الاشتراك والفوترة",
    topup_err_expired_after_link: " أدناه أولاً. لم يُخصم أي مبلغ.",
    topup_err_deactivated: "تم إبطال معرّف مفتاح الوصول S3 (`AKIA...`) هذا أو تدويره. يرجى إدخال `AWS_ACCESS_KEY_ID` البديل النشط أدناه. لم يُخصم أي مبلغ.",
    topup_err_inactive_before_link: "مفتاح S3 هذا أو الاشتراك غير نشط حالياً. إذا انتهى اشتراكك السنوي أو تأخر سداده، جدد أو حدّث بطاقتك في ",
    topup_err_inactive_link: "إدارة الاشتراك والفوترة",
    topup_err_inactive_after_link: " أدناه؛ وإذا قمت بتدوير مفاتيح S3 مؤخراً، فأدخل مفتاح `AKIA...` الجديد بدلاً منه. لم يُخصم أي مبلغ.",
    topup_err_invalid_quantity: "يرجى اختيار ما بين 1 (+10 GiB) و10 (+100 GiB) حزم شحن. لم يُخصم أي مبلغ.",
    topup_err_unavailable: "تعذر بدء دفع الشحن الآن. لم يُخصم أي مبلغ — احتفظنا بمعرّف مفتاح الوصول أدناه لتتمكن من المحاولة مجدداً بعد قليل.",
    renew_err_waiver_required: "يرجى تحديد مربع التأكيد الإلزامي أدناه للشراء خارج المنطقة الاقتصادية الأوروبية والتهيئة الفورية قبل تجديد البطاقة. لم يُخصم أي مبلغ.",
    renew_err_invalid_credentials: "تعذّر التحقق من زوج معرّف مفتاح الوصول S3 (`AKIA...`) والمفتاح السري (`AWS_SECRET_ACCESS_KEY`) لتجديد البطاقة. تحقق من كلتا القيمتين بعناية وتأكد من أهلية المفتاح والحساب للتجديد. لم يُخصم أي مبلغ.",
    renew_err_rate_limited: "محاولات تجديد كثيرة جداً من هذا العنوان أو المفتاح. يرجى الانتظار قليلاً والمحاولة مرة أخرى. لم يُخصم أي مبلغ.",
    renew_err_unavailable: "تعذر بدء دفع تجديد البطاقة الآن. لم يُخصم أي مبلغ — احتفظنا بمعرّف مفتاح الوصول أدناه لتتمكن من المحاولة مجدداً بعد قليل.",
    guard_renew_auth_h1: "تعذّر التحقق من بيانات اعتماد التجديد",
    guard_topup_cap_h1: "تم الوصول إلى حد الشحن",
    manage_h2: "إدارة حساب S3nomi الخاص بك",
    manage_lead: "تحقق من عدادات الحصة والإشعارات المباشرة، أو افتح بوابة فوترة Stripe، أو قم بتدوير بيانات اعتماد S3.",
    billing_h3: "مشترك حالي؟ أدر الفوترة أو ألغِ الاشتراك",
    billing_body: "افتح جلسة بوابة فوترة Stripe ذات المرة الواحدة لإلغاء التجديد التلقائي (مع الاحتفاظ بالوصول الكامل للتخزين حتى نهاية فترتك المدفوعة البالغة 365 يوماً)، أو لتحديث بطاقة دفع شارفت على الانتهاء قبل تجديد السنة الثانية، أو لتنزيل الفواتير وإيصالات الضرائب.",
    ak_required_label: "معرّف مفتاح الوصول S3 الخاص بك (`AWS_ACCESS_KEY_ID`)",
    sk_required_label: "مفتاح الوصول السري S3 الخاص بك (`AWS_SECRET_ACCESS_KEY`، مطلوب للتحقق من ملكية الحساب)",
    open_billing_btn: "فتح بوابة فوترة Stripe",
    opening_billing_btn: "جارٍ فتح بوابة الفوترة…",
    billing_zero_email_notice: "نظراً لأن S3nomi لا تخزن أي عناوين بريد إلكتروني للعملاء، يلزم إدخال كل من `AWS_ACCESS_KEY_ID` النشط و`AWS_SECRET_ACCESS_KEY` لفتح بوابة فوترة Stripe — ولا يمكن البحث عن الحسابات أو التحقق منها أو إلغاؤها عبر البريد الإلكتروني. احتفظ بنسخة احتياطية آمنة من طقم الاسترداد `.s3nomi-kit` أو ملف `s3nomi-credentials.env`.",
    billing_err_invalid_creds: "تعذر التحقق من بيانات اعتماد S3 هذه. يلزم إدخال كل من `AWS_ACCESS_KEY_ID` (`AKIA...`) النشط و`AWS_SECRET_ACCESS_KEY` المطابق لفتح بوابة فوترة Stripe.",
    billing_err_inactive: "اشتراك حساب S3 هذا غير نشط حالياً أو منتهي الصلاحية، لذا فإن بوابة فوترة Stripe مغلقة لهذا المفتاح. استخدم فحص حالة الحساب والإشعارات أعلاه مع `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` لمراجعة حالة حسابك أو تصدير بيان الإنقاذ `LapsedNaturalExpiry` بحجم 64 MiB.",
    billing_err_no_customer: "لا يوجد سجل عميل Stripe مرتبط بمفتاح الوصول هذا. البطاقات المدفوعة مسبقاً لمرة واحدة ليس لها اشتراك متكرر لإلغائه أو إدارته عبر بوابة فوترة Stripe — استخدم الخدمة الذاتية بدلاً من ذلك:",
    billing_err_no_customer_status_link: "فحص حالة الحساب",
    billing_err_no_customer_renew_link: "تجديد البطاقة",
    billing_err_no_customer_topup_link: "إضافة شحن",
    billing_err_rate_limited: "محاولات كثيرة جداً لفتح بوابة الفوترة من هذا العنوان أو المفتاح. يرجى الانتظار قليلاً والمحاولة مرة أخرى.",
    billing_err_unavailable: "تعذر فتح بوابة فوترة Stripe الآن. يرجى المحاولة مرة أخرى بعد قليل.",
    status_h3: "فحص حالة الحساب والاستخدام والإشعارات القانونية",
    status_body: "صادق للقراءة فقط باستخدام `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` لفحص حصص التخزين والرفع والتنزيل واحتياطي إنقاذ البيان البالغ 64 MiB، وتواريخ الانتهاء وإعادة التعيين بتوقيت UTC، والإشعارات القانونية أو DMCA غير المقروءة—حتى على الحسابات المنتهية التي لا تملك بريداً إلكترونياً.",
    status_sk_label: "مفتاح الوصول السري S3 الخاص بك (`AWS_SECRET_ACCESS_KEY`، مصادقة للقراءة فقط)",
    status_sk_placeholder: "المفتاح السري المكون من 40 حرفاً",
    check_status_btn: "فحص حالة الحساب والإشعارات",
    checking_status_btn: "جارٍ فحص حالة الحساب…",
    status_err_invalid_creds: "تعذر التحقق من بيانات اعتماد S3 هذه. يلزم إدخال كل من `AWS_ACCESS_KEY_ID` (`AKIA...`) و`AWS_SECRET_ACCESS_KEY` المطابق لفحص حالة الحساب.",
    status_err_rate_limited: "محاولات فحص حالة كثيرة جداً من هذا العنوان أو المفتاح. يرجى الانتظار قليلاً والمحاولة مرة أخرى.",
    status_err_invalid_request: "تم رفض معاملات مكررة أو مشوهة. يرجى إرسال هذا النموذج مباشرة.",
    status_err_unavailable: "خدمة فحص حالة الحساب غير متاحة مؤقتاً. يرجى المحاولة مرة أخرى بعد قليل.",
    status_err_network: "انقطع اتصال الشبكة أثناء فحص حالة الحساب. يرجى المحاولة مرة أخرى.",
    status_err_csrf: "فشل التحقق الأمني لنفس الأصل. يرجى إعادة تحميل هذه الصفحة مباشرة على S3nomi والمحاولة مرة أخرى.",
    status_page_title: "حالة حساب S3nomi الخاص بك — S3nomi",
    status_page_h1: "حالة حساب S3nomi الخاص بك",
    status_summary_h3: "ملخص الحساب",
    status_field_status: "حالة الحساب",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID (ملح خزنة v3)",
    status_field_bucket: "الحاوية الافتراضية",
    status_field_expires: "انتهاء الاشتراك (UTC)",
    status_field_reset: "إعادة تعيين الحصة الشهرية التالية (UTC)",
    status_not_reported: "غير مُبلّغ عنه",
    status_meters_h3: "حصص التخزين والنطاق الترددي وإنقاذ البيان",
    meter_label_monthly: "التخزين الشهري",
    meter_label_annual: "التخزين السنوي",
    meter_label_ingress: "الرفع السنوي (3×)",
    meter_label_egress: "التنزيل السنوي (10×)",
    meter_label_rescue: "احتياطي إنقاذ البيان",
    rescue_region_aria: "تعليمات الإنقاذ السيادي للبيان بحجم 64 MiB",
    rescue_h3: "إنقاذ البيان للقراءة فقط بحجم 64 MiB متاح (`LapsedNaturalExpiry`)",
    rescue_body: "انتهت صلاحية اشتراكك بشكل طبيعي (`LapsedNaturalExpiry`). تم إيقاف عمليات الرفع الجديدة وتنزيلات `GetObject` العامة، ولكن على عكس `PaymentRevoked` (رد المبالغ/الاسترداد) أو `SuspendedAbuse`، يحتفظ حسابك باحتياطي محمي للقراءة فقط قدره 64 MiB/شهر عبر `GET /_s3nomi/manifest/{bucket}` للتعافي عبر شبكة Autonomi P2P خارج النطاق:",
    rescue_cmd_aria: "أمر تصدير إنقاذ البيان للقراءة فقط",
    rescue_fine_before: "مرّر بيانات الاعتماد عبر الإدخال القياسي (`-H @-`) حتى لا يظهر سرك أبداً في قوائم العمليات، ثم افتح `s3nomi-manifest.json` في ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " أو اتبع ",
    rescue_fine_docs_link: "دليل P2P خارج النطاق",
    rescue_fine_after: ".",
    inactive_payment_revoked_before_email: "تم تعطيل الحساب بموجب `PaymentRevoked` (طلب استرداد أو رد مدفوعات). على عكس `LapsedNaturalExpiry`، جميع نقاط نهاية البوابة—بما فيها نقطة إنقاذ البيان `/_s3nomi/manifest` بحجم 64 MiB—محظورة. لا تزال لقطات `.s3nomi-manifest.v3` المحلية المصدرة مسبقاً تعمل مباشرة مع Autonomi؛ راسل ",
    inactive_payment_revoked_after_email: " لتسوية الفوترة.",
    inactive_suspended_abuse: "تم إنهاء الحساب بموجب `SuspendedAbuse` (الاستخدام المقبول أو إنفاذ 3 مخالفات متكررة لـ DMCA). على عكس `LapsedNaturalExpiry`، جميع نقاط نهاية البوابة—بما فيها نقطة إنقاذ البيان `/_s3nomi/manifest` بحجم 64 MiB—محظورة.",
    inactive_generic: "هذا الحساب غير نشط حالياً. إنقاذ البوابة السيادي للقراءة فقط بحجم 64 MiB عبر `/_s3nomi/manifest` محفوظ حصرياً لحالات الانتهاء `LapsedNaturalExpiry` (وليس `PaymentRevoked` أو `SuspendedAbuse`).",
    notices_empty: "لا توجد إشعارات قانونية أو إشعارات حساب معلقة.",
    notice_ack: "تم الاطلاع",
    notice_unread: "غير مقروء",
    notice_id_label: "معرّف الإشعار",
    notice_issued_label: "تاريخ الإصدار (UTC)",
    notice_bucket_label: "الحاوية",
    notice_reason_label: "رمز السبب",
    notice_restore_label: "مؤهل للاستعادة بعد (UTC)",
    dmca_opsec_before_link: "تحذير أمني OpSec (`17 U.S.C. § 512(g)(3)`): يتطلب تقديم إشعار مضاد لـ DMCA الإفصاح عن اسمك القانوني الكامل وعنوانك الفعلي ورقم هاتفك وموافقتك على اختصاص محكمة المقاطعة الفيدرالية الأمريكية للطرف المشتكي—حتى لو لم يكن لهذا الحساب بريد إلكتروني مسجل. راجع ",
    dmca_opsec_link: "الشروط §9.3",
    dmca_opsec_after_link: ".",
    status_hide_btn: "فحص مفتاح آخر / إخفاء الحالة",
    status_return_btn: "العودة إلى إدارة الحساب",
    rotate_h3: "تشتبه في تسرب المفتاح؟ قم بتدوير بيانات اعتماد S3",
    rotate_body: "أبطل فوراً وذرياً `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` الحاليين وأصدر زوج مفاتيح S3 بديلاً على `Tenant ID` والحاوية الحالية—دون إعادة تشفير أو التأثير على كائنات خزنتك المخزنة.",
    rotate_current_ak_label: "معرّف مفتاح الوصول S3 الحالي (`AWS_ACCESS_KEY_ID`)",
    rotate_current_sk_label: "مفتاح الوصول السري S3 الحالي (`AWS_SECRET_ACCESS_KEY`)",
    rotate_current_sk_placeholder: "المفتاح السري الحالي المكون من 40 حرفاً",
    rotate_warning: "أفهم أن `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` الحاليين سيتم إبطالهما فوراً وبشكل دائم.",
    confirm_rotate_checkbox: "أفهم أن `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` الحاليين سيتم إبطالهما فوراً وبشكل دائم.",
    rotate_btn: "تدوير وكشف المفتاح السري الجديد",
    rotating_btn: "جارٍ تدوير بيانات الاعتماد…",
    rotate_download_btn: "تدوير وتنزيل s3nomi-credentials.env",
    rotate_zero_email_fine: "هل فاتك استلام مفتاح الترحيب ذي المرة الواحدة قبل المطالبة به؟ أعد فتح رابط تذكرة المطالبة المحفوظ `/welcome?session_id=cs_...` خلال 30 يوماً. وبمجرد المطالبة به، تمحو S3nomi مفتاح `AWS_SECRET_ACCESS_KEY` نهائياً ولا تخزن أي عناوين بريد إلكتروني للعملاء، لذلك لا يمكن استرداد المفاتيح السرية المفقودة — شأنها شأن مفتاح الخزنة أو عبارة المرور عديمة المعرفة — أو إعادة تعيينها عبر البريد الإلكتروني.",
    rotate_err_confirm_required: "يرجى تحديد مربع تأكيد الإبطال قبل تدوير بيانات اعتماد S3. لم يتغير مفتاحك الحالي.",
    rotate_err_invalid_creds: "تعذر التحقق من `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` الحاليين. لم يتم إبطال مفتاحك الحالي.",
    rotate_err_inactive_account: "اشتراك حساب S3 هذا غير نشط حالياً أو منتهي الصلاحية. جدد أو حدّث وسيلة الدفع في بوابة الفوترة أعلاه أولاً.",
    rotate_err_rate_limited: "تدوير المفاتيح مقيد مؤقتاً بمعدل الطلبات (فترة تهدئة 300 ثانية لكل حساب بعد تدوير حديث). يرجى الانتظار بضع دقائق والمحاولة مرة أخرى — لم يتم إبطال مفتاحك الحالي.",
    rotate_err_csrf: "فشل التحقق الأمني لنفس الأصل. يرجى إعادة تحميل هذه الصفحة مباشرة على S3nomi والمحاولة مرة أخرى.",
    rotate_err_network: "انقطع اتصال الشبكة أثناء التواصل مع S3nomi. تحقق مما إذا كان مفتاحك الحالي لا يزال يصادق قبل إعادة المحاولة.",
    rotate_err_unavailable: "تدوير المفاتيح بالخدمة الذاتية غير متاح مؤقتاً — لم يتم إبطال مفتاحك الحالي. يرجى المحاولة مرة أخرى بعد قليل أو التواصل مع الدعم.",
    rotate_err_unavailable_before_email: "تدوير المفاتيح بالخدمة الذاتية غير متاح مؤقتاً — لم يتم إبطال مفتاحك الحالي. يرجى مراسلة ",
    rotate_err_unavailable_quote_ref: " مع ذكر المرجع ",
    rotate_err_unavailable_after_email: " للإبلاغ عن هذا العطل المؤقت.",
    rotated_page_title: "بيانات اعتماد S3nomi المُدوَّرة — S3nomi",
    rotated_h1: "بيانات اعتماد S3nomi المُدوَّرة",
    rotated_card_h2: "مفاتيح وصول S3 البديلة",
    rotated_new_ak_label: "AWS_ACCESS_KEY_ID الجديد",
    rotated_new_sk_label: "AWS_SECRET_ACCESS_KEY الجديد",
    rotated_old_ak_label: "المفتاح السابق المُبطل",
    rotated_bucket_label: "الحاوية الافتراضية",
    rotated_endpoint_label: "عنوان URL لنقطة نهاية S3",
    rotated_region_label: "منطقة S3",
    rotated_tid_label: "Tenant ID (دون تغيير)",
    rotated_unchanged_note: "إن `Tenant ID` وعبارة المرور الرئيسية والحاويات والحصص والكائنات المشفرة المخزنة لم تتغير — ما عليك سوى تحديث `AWS Access Key ID` و`AWS Secret Access Key` في `s3nomi_app` (الاتصال والخزنة) أو بيئة CLI. يستخدم كل من `s3nomi_app` و`s3nomi-cli` (`audit-web`، `self-verify`) نمط المسار أصلياً بشكل افتراضي ويشتركان في تشفير مسارات SIV الحافظ للبادئة دون تعارضات بين الواجهة الرسومية وسطر الأوامر مع حاويتك المعتمة `sn-<16-char-base32>`؛ وبالنسبة لأدوات S3 الخارجية أمام `https://s3.s3nomi.net`، اضبط نمط المسار صراحةً (`aws configure set default.s3.addressing_style path`، و`rclone` `force_path_style = true`، و`restic` `-o s3.bucket-lookup=path`) واقرنها بـ `rclone crypt` (`filename_encryption = standard` EME) و`--require-opaque-keys` الاختياري.",
    rotated_cli_h3: "بيئة AWS CLI المحدّثة",
    rotated_cli_aria: "متغيرات بيئة AWS CLI المحدّثة",
    rotated_download_env_btn: "تنزيل s3nomi-credentials.env",
    rotated_copy_env_btn: "نسخ متغيرات .env",
    rotated_copy_cli_btn: "نسخ أوامر CLI",
    rotated_dl_ok: "تم تنزيل s3nomi-credentials.env (حافظ على الأذونات 0600).",
    rotated_dl_blocked: "منع المتصفح التنزيل التلقائي — استخدم \"نسخ متغيرات .env\" بدلاً من ذلك.",
    rotated_confirm_saved_label: "لقد حفظت `AWS_SECRET_ACCESS_KEY` الجديد ذا المرة الواحدة في مدير كلمات المرور أو ملف `.env`.",
    rotated_leave_summary: "لقد حفظت AWS_SECRET_ACCESS_KEY الجديد…",
    rotated_leave_fine: "مغادرة هذه الصفحة تغلق عرض السر ذي المرة الواحدة نهائياً.",
    rotated_return_pricing_btn: "العودة إلى الأسعار",
    rotated_app_h2: "تحديث تطبيق S3nomi (سطح المكتب والجوال والويب)",
    rotated_app_download_btn: "تنزيل تطبيق S3nomi (تبويب جديد)",
    rotated_app_webvault_btn: "تشغيل خزنة الويب (تبويب جديد)",
    rotate_download_kit_btn: "تدوير وتنزيل s3nomi-rotation-kit.s3nomi-kit",
    rotated_kit_h3: "حزمة تدوير بنقرة واحدة للتطبيق (`.s3nomi-kit` / الرمز / QR)",
    rotated_kit_body: "يحدّث فقط `AWS_ACCESS_KEY_ID` و`AWS_SECRET_ACCESS_KEY` (`m: rotate` دون `vk`) داخل `s3nomi_app` مع الحفاظ على `Vault Key` / عبارة المرور الرئيسية والحاويات الحالية كما هي.",
    rotated_download_kit_btn: "تنزيل s3nomi-rotation-kit.s3nomi-kit",
    rotated_copy_token_btn: "نسخ رمز إعداد التدوير",
    rotated_copy_token_aria: "نسخ رمز إعداد التدوير s3nomi-kit-v1",
    rotated_show_qr_btn: "إظهار رمز QR للإقران",
    rotated_hide_qr_btn: "إخفاء رمز QR للإقران",
    rotated_qr_title: "رمز QR لإقران تدوير مفاتيح S3nomi",
    rotated_qr_caption: "امسح رمز QR هذا `s3nomi://claim/v1#...` داخل `s3nomi_app` لتحديث بيانات اعتماد S3 المُدوَّرة دون تغيير مفاتيح التشفير.",
    rotated_kit_dl_ok: "تم تنزيل s3nomi-rotation-kit.s3nomi-kit (حافظ على الأذونات 0600).",
    rotated_kit_dl_blocked: "منع المتصفح التنزيل التلقائي — استخدم \"نسخ رمز إعداد التدوير\" بدلاً من ذلك.",
    rotated_kit_pre_aria: "رمز إعداد التدوير s3nomi-kit-v1",
    guard_page_title: "فحص أمان الدفع — S3nomi",
    guard_return_btn: "العودة إلى الأسعار",
    guard_csrf_checkout_h1: "تم حظر دفع عابر للأصول",
    guard_csrf_checkout_msg: "لأسباب أمنية، يجب بدء جلسات الدفع مباشرة من موقع S3nomi.",
    guard_rate_checkout_h1: "محاولات دفع كثيرة جداً",
    guard_invalid_checkout_h1: "طلب دفع غير صالح",
    guard_invalid_utf8_msg: "يجب أن تكون بيانات نموذج الدفع بترميز UTF-8 صالح.",
    guard_waiver_h1: "تأكيد الشراء خارج المنطقة الاقتصادية الأوروبية والتهيئة الفورية مطلوب",
    guard_csrf_ticket_h1: "تم حظر طلب تذكرة مطالبة عابر للأصول",
    guard_csrf_ticket_msg: "لأسباب أمنية، يجب تنزيل تذاكر مطالبة الدفع مباشرة من S3nomi.",
    guard_rate_ticket_h1: "طلبات كثيرة جداً",
    guard_invalid_ticket_h1: "طلب تذكرة مطالبة غير صالح",
    guard_missing_sid_ticket_h1: "معرّف جلسة الدفع مفقود",
    guard_missing_sid_ticket_msg: "معرّف جلسة الدفع مطلوب لتنزيل تذكرة المطالبة.",
    guard_dup_sid_ticket_msg: "معامل `session_id` مكرر أو مشوه.",
    guard_not_found_ticket_h1: "لم يتم العثور على تذكرة المطالبة",
    guard_not_found_ticket_msg: "لم يتم إنشاء جلسة الدفع هذه بواسطة هذا الخادم أو انتهت صلاحيتها من التتبع النشط.",
    guard_csrf_topup_h1: "تم حظر طلب شحن عابر للأصول",
    guard_csrf_topup_msg: "لأسباب أمنية، يجب إرسال طلبات شحن التخزين مباشرة من صفحة الأسعار في S3nomi.",
    guard_rate_topup_h1: "محاولات شحن كثيرة جداً",
    guard_csrf_billing_h1: "تم حظر طلب فوترة عابر للأصول",
    guard_csrf_billing_msg: "لأسباب أمنية، يجب بدء جلسات بوابة فوترة Stripe مباشرة من موقع S3nomi.",
    guard_rate_billing_h1: "محاولات كثيرة جداً لبوابة الفوترة",
    guard_csrf_rotate_h1: "تم حظر تدوير بيانات اعتماد عابر للأصول",
    guard_csrf_rotate_msg: "لأسباب أمنية، يجب إرسال طلب تدوير بيانات اعتماد S3 مباشرة من موقع S3nomi.",
    guard_rate_rotate_h1: "محاولات تدوير بيانات اعتماد كثيرة جداً",
    guard_csrf_status_h1: "تم حظر طلب حالة حساب عابر للأصول",
    guard_csrf_status_msg: "لأسباب أمنية، يجب إرسال استعلامات حالة حساب S3 مباشرة من موقع S3nomi.",
    guard_rate_status_h1: "محاولات فحص حالة حساب كثيرة جداً",
    guard_invalid_status_h1: "طلب حالة حساب غير صالح",
    guard_dup_status_msg: "تم إرسال معاملات نموذج مكررة أو مشوهة.",
    guard_invalid_topup_h1: "طلب شحن غير صالح",
    guard_invalid_billing_h1: "طلب بوابة الفوترة غير صالح",
    guard_invalid_rotate_h1: "طلب تدوير بيانات الاعتماد غير صالح",
    guard_dup_form_msg: "تم إرسال معاملات نموذج مكررة أو مشوهة.",
    beta_paused_banner_strong: "إيقاف مؤقت للتسجيل في النسخة التجريبية المغلقة: ",
    beta_paused_banner_body: "تم إيقاف عمليات الدفع للحسابات السنوية الجديدة مؤقتاً عند بلوغ السعة الحالية للنسخة التجريبية. لا يزال بإمكان المشتركين الحاليين في النسخة التجريبية إضافة شحنات 10 GiB، وفتح بوابة فوترة Stripe، وفحص حالة الحساب، وتدوير مفاتيح S3، والمطالبة ببيانات اعتماد `/welcome` أدناه.",
    beta_paused_submit_label: "تسجيلات النسخة التجريبية الجديدة متوقفة مؤقتاً",
    beta_invite_label: "رمز الدعوة للنسخة التجريبية",
    beta_invite_placeholder: "أدخل رمز الدعوة للنسخة التجريبية",
    beta_invite_hint: "النسخة التجريبية المغلقة متاحة حالياً بدعوة فقط. أدخل رمز الدعوة للمتابعة إلى Stripe Checkout.",
    checkout_error_invalid_invite: "رمز الدعوة للنسخة التجريبية غير صالح أو مفقود. يرجى التحقق من رمز الدعوة والمحاولة مرة أخرى. لم يُخصم أي مبلغ.",
    checkout_error_paused: "تم إيقاف عمليات الدفع للحسابات الجديدة مؤقتاً عند بلوغ السعة الحالية للنسخة التجريبية. لا يزال بإمكان المشتركين الحاليين شراء شحنات 10 GiB وإدارة الفوترة أدناه.",
    guard_paused_checkout_h1: "تسجيلات النسخة التجريبية الجديدة متوقفة مؤقتاً",
    guard_invalid_invite_h1: "مطلوب رمز دعوة للنسخة التجريبية",
    clickwrap_summary: "يتم رفض عمليات الرفع غير المشفرة (HTTP 403 — التشفير من طرف العميل إلزامي). لا تستطيع s3nomi LLC استرداد مفاتيح الخزنة أو عبارات الـ 24 كلمة المفقودة. جميع المشتريات نهائية وغير قابلة للاسترداد عند إتمام الدفع (باستثناء الاسترداد التلقائي لاستبعاد المنطقة الاقتصادية الأوروبية أو حيثما يقتضي القانون).",
    pass_h2: "بطاقة دفع مسبق لمدة سنة (100 GiB)",
    pass_lead: "دفع لمرة واحدة (`mode: \"payment\"`) بدون تجديد تلقائي، ومتوافق مع بطاقات هدايا Visa/Mastercard غير القابلة لإعادة الشحن.",
    pass_submit_label: "شراء بطاقة سنة واحدة (100 GiB) — $100",
    starter_h2: "بطاقة بداية لمدة 6 أشهر (40 GiB)",
    starter_lead: "دفع لمرة واحدة (`mode: \"payment\"`)، 40 GiB لمدة 180 يوماً (6.7 GiB لكل دورة 30 يوماً) بدون تجديد تلقائي — مناسبة لبطاقات الهدايا بقيمة $50.",
    starter_per_6mo: "/ 6 أشهر",
    starter_submit_label: "شراء بطاقة 6 أشهر (40 GiB) — $40",
    renew_h2: "تجديد بطاقة الدفع المسبق",
    renew_lead: "مدد معرف المستأجر والحاوية الحالية لمدة 365 يوماً ($100 / 100 GiB) أو 180 يوماً ($40 / 40 GiB) ببطاقة جديدة أو بطاقة هدايا — دون تدوير المفاتيح أو ترحيل البيانات.",
    renew_plan_label: "مدة بطاقة التجديد",
    renew_plan_annual_opt: "بطاقة سنة واحدة — 100 GiB / 365 يوماً ($100)",
    renew_plan_starter_opt: "بطاقة بداية 6 أشهر — 40 GiB / 180 يوماً ($40)",
    renew_submit_label: "تجديد البطاقة الحالية",
    prepaid_topup_cap_note: "البطاقات مسبقة الدفع وبطاقات الهدايا محدودة بحد أقصى باقتين ($20 / 20 GiB) لكل معاملة.",
    toc_nav_aria: "الانتقال إلى القسم",
    toc_plans: "خطط التخزين",
    toc_topup: "الزيادات ($10 / 10 GiB)",
    toc_renew: "تجديد البطاقة",
    toc_manage: "حالة الحساب والمفاتيح",
    shared_features_h3: "مشمول مع كل خطة",
    toc_payment_privacy: "خصوصية IP وVPN (Stripe)",
    stripe_privacy_heading: "تسجيل IP في Stripe وقياسات Radar ودليل VPN",
    stripe_privacy_lead: "بينما لا تحفظ S3nomi أي بريد إلكتروني أو سجلات IP دائمة ولا تحمّل Stripe إلا تحت CSP محصور بالمسار بعد قبول الشروط، فإن Stripe, Inc. ليست خالية من IP. يؤدي تحميل `js.stripe.com` أو `api.stripe.com` أو `hooks.stripe.com` أو `m.stripe.network` أو `checkout.stripe.com` إلى تسجيل واحتفاظ Stripe بعنوان IPv4/IPv6 وبصمة المتصفح/الجهاز (`m.stripe.network` / Stripe Radar) وBIN وآخر 4 أرقام والطوابع الزمنية وتخضعها للعمليات القانونية الأمريكية (`18 U.S.C. § 2703` وFinCEN وأوامر الاستدعاء). لا تنتقل إلى شبكة Wi-Fi المنزلية أو بيانات الهاتف الحقيقية إذا كان إخفاء IP عن Stripe مهماً لك. كثيراً ما تحظر عقد Tor بطاقات الهدايا بدون 3DS؛ اتصل أولاً بـ VPN موثوقة بدون سجلات:",
    stripe_privacy_vpns: [
        "Obscura VPN — توجيه أعمى من قفزتين بمعرفة صفرية (دخول Obscura + خروج Mullvad WireGuard).",
        "Mullvad VPN — حسابات من 16 رقماً بدون بريد (نقداً/Monero/قسائم)، خوادم RAM فقط مدققة بدون سجلات.",
        "IVPN — حسابات `i-...` بدون بريد (نقداً/Monero)، تدقيق بدون سجلات، ومخارج Multi-Hop.",
        "Proton VPN — تدقيق سويسري بدون سجلات، وتوجيه Secure Core، ومجموعة واسعة من عناوين IP النظيفة.",
    ],
    stripe_privacy_cross_border: "قاعدة التاجر الأمريكي (`s3nomi LLC`, `Bremerton, WA, USA`): تتطلب بطاقات الهدايا الأمريكية مخرج VPN أمريكياً (فعّل تخطّي الرمز البريدي إن لم تكن مسجلة). أما البطاقات المحلية فقط خارج أمريكا فغالباً ما تُرفض كمعاملات دولية؛ استخدم بطاقة تدعم الشراء الدولي الأمريكي مع مخرج VPN خارج EEA يطابق بلد البطاقة. لا تختر مخرج EEA أبداً (`EEA_EXCLUDED_COUNTRIES`).",
};

static PRICING_ZH: PricingCopy = PricingCopy {
    meta_title: "定价 — S3nomi",
    meta_description: "简单透明的 S3nomi 存储定价：$100/年即可在 Autonomi 网络上获得每月 8.4 GiB（每年 100 GiB）容量，外加可选 $10 / 10 GiB 扩容包，绝无意外超额费用。",
    h1: "简单定价，按需扩容。",
    eea_note_strong: "欧洲经济区（EEA）以外全球可用：",
    eea_note_body: "支持美国、英国（`GB`）、瑞士（`CH`）、乌克兰（`UA`）、加拿大（`CA`）及其他非 EEA 全球银行卡的多币种 Stripe Checkout 付款。使用欧洲经济区 30 国（欧盟 27 国、冰岛、列支敦士登和挪威）账单地址或签发支付方式的订单在上线阶段暂不支持，并将自动全额退款。",
    checkout_failed_msg: "暂时无法发起结账，尚未产生任何扣款。请稍后再试。",
    quote_ref_prefix: " 如果问题持续出现，请向 ",
    quote_ref_mid: " 提供参考编号 ",
    quote_ref_suffix: "。",
    annual_h2: "年度方案",
    per_year: " / 年",
    annual_ticks_before_app: [
        "每月 8.4 GiB（每年 100 GiB）存储配额",
        "所有 S3nomi 存储配额均以二进制 GiB 计量（1 GiB = 1,073,741,824 字节 ≈ 1.074 GB，即 100 GiB ≈ 107.4 GB）",
        "月度计数器每 30 天自动重置",
        "S3 兼容 API（路径风格 https://s3.s3nomi.net/{bucket}/{key}），支持存储桶版本控制与分段上传",
        "零成本服务端 `CopyObject` 及收敛分块去重配额返还",
        "易失性 RAM tmpfs（`/run/s3nomi-fastspool`）未提交缓冲删除与快速覆写全额退还配额",
        "支持 SigV4、预签名 URL、API Key 或 Bearer 令牌认证（采用 100% 零邮箱、省略 `email` / `pr1:` 计费）",
    ],
    annual_app_link_label: "S3nomi 应用",
    annual_app_after_link: " + 共享核心 `s3nomi-cli`（`MIT OR Apache-2.0`）：3 种无密钥引导方式、3 种本地保险库安全姿态（零系统钥匙串写入）及 2-of-2 `Ed25519 + ML-DSA-65` 发布认证",
    annual_ticks_after_app: [
        "默认带外 `QUIC` / `WebRTC Direct` P2P 读取（`< 1.2 MiB` 内存）、`.s3nomi-manifest.v3` 与 `S3G\\x01` 2-of-3 家庭守护者恢复（长辈预设）",
        "单账户隔离、151 节点全流 `64 KiB` Q32.32 检测与去中心化容灾恢复链",
    ],
    annual_fine_print: "约 $8.33/月，按年计费 — 绝无自动超额收费。",
    waiver_required_alert: "继续前往 Stripe Checkout 前，请勾选下方必需的非 EEA 及立即开通确认框。尚未产生任何扣款。",
    provisional_fine_print: "当前为抢先体验暂定价格。现有订阅者在已付费周期内保留原费率。",
    waiver_checkbox_label: "我确认本人已阅读并同意《服务条款》和《隐私政策》，位于欧洲经济区（EEA）以外购买，请求立即开通数字存储服务，同意所有销售在结账时均为最终成交且不可退款——放弃任何法定冷静期、撤回权或退款权——并理解 S3nomi 不保存任何加密密钥副本。",
    waiver_required_hint: "继续前往 Stripe Checkout 前必须勾选。",
    tos_scrollwrap_title: "《服务条款》与《隐私政策》",
    tos_scrollwrap_aria: "可滚动的《服务条款》与《隐私政策》",
    tos_scrollwrap_locked_hint: "请将《服务条款》与《隐私政策》滚动至底部以解锁同意复选框。",
    tos_scrollwrap_unlocked_hint: "已滚动完《服务条款》与《隐私政策》——请勾选下方同意框以继续。",
    tos_scrollwrap_terms_link: "完整条款",
    tos_scrollwrap_privacy_link: "隐私政策",
    tos_scrollwrap_agree_continue_btn: "同意并继续",
    idle_submit_label: "获取 100 GiB/年（8.4 GiB/月）— $100/年",
    submitting_label: "正在准备认领票据…",
    fine_before_terms: "由 Stripe 提供安全结账。按年自动续费，可随时取消。需要更多空间？可按 $10 购买 10 GiB 扩容包。订阅即表示您同意",
    terms_label: "服务条款",
    fine_and: "和",
    privacy_label: "隐私政策",
    fine_after_privacy: "。",
    checkout_error_waiver: "继续前往 Stripe Checkout 前，请勾选上方必需的非 EEA 及立即开通确认框。",
    checkout_error_rate_limited: "来自您当前网络的结账请求过多，请稍候再试。",
    checkout_error_csrf: "跨源结账请求已被拦截。请刷新本页面后重试。",
    checkout_error_network: "启动 Stripe Checkout 时发生网络错误，请稍后再试。",
    ticket_region_aria: "一次性认领票据",
    ticket_h2: "保存您的一次性认领票据",
    ticket_h1: "保存您的一次性认领票据",
    ticket_page_title: "保存您的一次性认领票据 — S3nomi",
    ticket_lead_standard: "结账过程不收集任何电子邮箱，无法发送找回邮件 — 请在前往 Stripe 付款前保存好您的一次性 Welcome URL，以免关闭浏览器标签页或丢失 Cookie 导致无法找回凭据。",
    ticket_url_label: "一次性 Welcome URL（付款前请加书签、复制或下载）：",
    ticket_download_txt_btn: "下载认领票据 (.txt)",
    ticket_copy_url_btn: "复制认领 URL",
    ticket_continue_stripe_btn: "我已保存认领票据 — 继续前往 Stripe Checkout →",
    ticket_fine_note: "在您付款后显示并保存一次性 `AWS_SECRET_ACCESS_KEY` 之前，请妥善保密此认领 URL。",
    topup_h2: "需要更多空间？$10 / 10 GiB 扩容包",
    topup_per_pack: " / 每份 10 GiB 扩容包（1–10 份）",
    topup_ticks: [
        "单次结账即可将 10–100 GiB 直接叠加至本月可用额度（以及年度总额度）（开通首 90 天内的账户累计限购 4 份扩容包 / +40 GiB；预付卡/礼品卡每笔结账限购 2 份 / $20）",
        "未用完的扩容容量可跨月结转，直至用尽或当前年度周期结束",
        "无意外超额费用：达到上限后写入将自动暂停，直至 30 天重置或购买扩容包",
    ],
    ak_label: "您的 S3 访问密钥 ID（`AWS_ACCESS_KEY_ID`）",
    ak_hint: "请输入您当前有效的 `AKIA...` 访问密钥 ID。",
    sk_optional_label: "可选 S3 秘密访问密钥（`AWS_SECRET_ACCESS_KEY`，用于验证密钥所有权）",
    sk_optional_hint: "可选 40 位秘密密钥",
    secret_show_btn: "显示",
    secret_hide_btn: "隐藏",
    secret_show_aria: "显示秘密密钥",
    secret_hide_aria: "隐藏秘密密钥",
    qty_label: "扩容大小（10 GiB 份数）",
    topup_submitting_label: "正在跳转至 Stripe…",
    topup_err_waiver_required: "购买扩容包前请勾选下方必需的非 EEA 及立即开通确认框。尚未产生任何扣款。",
    topup_err_invalid_key: "购买扩容包前请输入有效的启用状态 S3 访问密钥 ID（`AKIA...`）。请检查下方输入是否有误（若尚无账户，请先在上方订阅年度方案）。尚未产生任何扣款。",
    topup_err_secret_mismatch_prefix: "您输入的可选 `AWS_SECRET_ACCESS_KEY` 与 ",
    topup_err_secret_mismatch_fallback_target: "您的 `AWS_ACCESS_KEY_ID`",
    topup_err_secret_mismatch_suffix: " 不匹配。请仔细重新输入秘密密钥，或将可选秘密密钥留空以仅凭 `AWS_ACCESS_KEY_ID` 购买扩容。尚未产生任何扣款。",
    topup_err_expired_before_link: "该账户的年度订阅已到期 — 存储扩容需要有效的年度订阅周期。请先在下方 ",
    topup_err_expired_link: "管理订阅与账单",
    topup_err_expired_after_link: " 续订或更新付款银行卡。尚未产生任何扣款。",
    topup_err_deactivated: "该 S3 访问密钥 ID（`AKIA...`）已被吊销或轮换。请在下方输入当前有效的替换 `AWS_ACCESS_KEY_ID`。尚未产生任何扣款。",
    topup_err_inactive_before_link: "该 S3 密钥或订阅当前处于停用状态。如果您的年度订阅已到期或逾期，请在下方 ",
    topup_err_inactive_link: "管理订阅与账单",
    topup_err_inactive_after_link: " 续订或更新银行卡；如果您最近轮换过 S3 密钥，请改用新签发的 `AKIA...` 密钥。尚未产生任何扣款。",
    topup_err_invalid_quantity: "请选择 1（+10 GiB）至 10（+100 GiB）份扩容包。尚未产生任何扣款。",
    topup_err_unavailable: "暂时无法发起扩容结账。尚未产生任何扣款 — 我们已在下方保留您的访问密钥 ID，请稍后重试。",
    renew_err_waiver_required: "续费通行证前，请勾选下方必需的非 EEA 地区与立即开通确认框。尚未产生任何扣款。",
    renew_err_invalid_credentials: "无法验证该 S3 访问密钥 ID（`AKIA...`）与秘密访问密钥（`AWS_SECRET_ACCESS_KEY`）组合以续费通行证。请仔细核对两项信息，并确认密钥与账户符合续费条件。尚未产生任何扣款。",
    renew_err_rate_limited: "来自该地址或密钥的续费尝试过于频繁，请稍候再试。尚未产生任何扣款。",
    renew_err_unavailable: "暂时无法发起通行证续费结账。尚未产生任何扣款 — 下方已保留您的访问密钥 ID，请稍后重试。",
    guard_renew_auth_h1: "无法验证续费凭证",
    guard_topup_cap_h1: "已达到扩容上限",
    manage_h2: "管理您的 S3nomi 账户",
    manage_lead: "查看实时配额仪表与通知、打开 Stripe 账单门户或轮换您的 S3 凭据。",
    billing_h3: "已是订阅用户？管理账单或取消订阅",
    billing_body: "打开一次性 Stripe 账单门户会话以取消自动续费（在已付费的 365 天周期结束前保留完整存储访问权限）、在第二年续费前更新即将过期的付款卡，或下载发票与税务收据。",
    ak_required_label: "您的 S3 访问密钥 ID（`AWS_ACCESS_KEY_ID`）",
    sk_required_label: "您的 S3 秘密访问密钥（`AWS_SECRET_ACCESS_KEY`，验证账户所有权必填）",
    open_billing_btn: "打开 Stripe 账单门户",
    opening_billing_btn: "正在打开账单门户…",
    billing_zero_email_notice: "由于 S3nomi 存储零个客户电子邮箱地址，打开 Stripe 账单门户必须同时提供当前有效的 `AWS_ACCESS_KEY_ID` 与 `AWS_SECRET_ACCESS_KEY` — 无法通过电子邮件查询、验证或取消账户。请妥善备份您的 `.s3nomi-kit` 恢复套件或 `s3nomi-credentials.env`。",
    billing_err_invalid_creds: "无法验证这些 S3 凭据。打开 Stripe 账单门户必须同时提供当前有效的 `AWS_ACCESS_KEY_ID`（`AKIA...`）及匹配的 `AWS_SECRET_ACCESS_KEY`。",
    billing_err_inactive: "该 S3 账户的订阅当前处于停用或已到期状态，因此此密钥无法打开 Stripe 账单门户。请在上方使用 `AWS_ACCESS_KEY_ID` 与 `AWS_SECRET_ACCESS_KEY` 查询账户状态与法定通知，以检查状态或导出 64 MiB `LapsedNaturalExpiry` 救援清单。",
    billing_err_no_customer: "此访问密钥未关联托管 Stripe 客户记录。一次性访客预付通行证没有需要在 Stripe 账单门户中取消或管理的定期订阅 — 请直接使用自助功能：",
    billing_err_no_customer_status_link: "查询账户状态",
    billing_err_no_customer_renew_link: "续费通行证",
    billing_err_no_customer_topup_link: "增加扩容",
    billing_err_rate_limited: "来自该地址或密钥的账单门户尝试次数过多，请稍候再试。",
    billing_err_unavailable: "暂时无法打开 Stripe 账单门户，请稍后再试。",
    status_h3: "查询账户状态、用量与法定通知",
    status_body: "使用 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY` 进行只读认证，查看实时存储、入站、出站及 64 MiB 清单救援配额、UTC 到期与重置时间，以及未读的法定或 DMCA 通知 — 即使是没有邮箱的已到期账户亦可查询。",
    status_sk_label: "您的 S3 秘密访问密钥（`AWS_SECRET_ACCESS_KEY`，只读认证）",
    status_sk_placeholder: "40 位秘密密钥",
    check_status_btn: "查询账户状态与通知",
    checking_status_btn: "正在查询账户状态…",
    status_err_invalid_creds: "无法验证这些 S3 凭据。查询账户状态必须同时提供 `AWS_ACCESS_KEY_ID`（`AKIA...`）和匹配的 `AWS_SECRET_ACCESS_KEY`。",
    status_err_rate_limited: "来自该地址或密钥的状态查询过于频繁，请稍候再试。",
    status_err_invalid_request: "检测到重复或格式错误的参数并已拦截，请直接提交此表单。",
    status_err_unavailable: "账户状态查询服务暂时不可用，请稍后再试。",
    status_err_network: "查询账户状态时网络连接中断，请重试。",
    status_err_csrf: "同源安全校验失败，请在 S3nomi 直接刷新本页后重试。",
    status_page_title: "您的 S3nomi 账户状态 — S3nomi",
    status_page_h1: "您的 S3nomi 账户状态",
    status_summary_h3: "账户摘要",
    status_field_status: "账户状态",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID（v3 保险库盐值）",
    status_field_bucket: "默认存储桶",
    status_field_expires: "订阅到期时间（UTC）",
    status_field_reset: "下次月度配额重置（UTC）",
    status_not_reported: "未报告",
    status_meters_h3: "存储、带宽与清单救援配额",
    meter_label_monthly: "月度存储",
    meter_label_annual: "年度存储",
    meter_label_ingress: "年度入站流量（3×）",
    meter_label_egress: "年度出站流量（10×）",
    meter_label_rescue: "清单救援保留额度",
    rescue_region_aria: "64 MiB 主权清单救援说明",
    rescue_h3: "64 MiB 只读清单救援可用（`LapsedNaturalExpiry`）",
    rescue_body: "您的订阅已自然到期（`LapsedNaturalExpiry`）。新上传与常规 `GetObject` 下载已暂停，但与 `PaymentRevoked`（拒付/退款）或 `SuspendedAbuse` 不同，您的账户仍保留每月 64 MiB 的受保护只读 `GET /_s3nomi/manifest/{bucket}` 额度，用于带外 Autonomi P2P 恢复：",
    rescue_cmd_aria: "只读清单救援导出命令",
    rescue_fine_before: "请通过标准输入管道传递凭据（`-H @-`），确保秘密密钥绝不会出现在进程列表中，然后在 ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " 中打开 `s3nomi-manifest.json`，或参阅",
    rescue_fine_docs_link: "带外 P2P 指南",
    rescue_fine_after: "。",
    inactive_payment_revoked_before_email: "账户因 `PaymentRevoked`（拒付或退款）已被停用。与 `LapsedNaturalExpiry` 不同，所有网关端点（包括 64 MiB `/_s3nomi/manifest` 救援端点）均已被封锁。此前已导出的本地 `.s3nomi-manifest.v3` 快照仍可直接用于 Autonomi；如需解决账单问题，请发送邮件至 ",
    inactive_payment_revoked_after_email: "。",
    inactive_suspended_abuse: "账户因 `SuspendedAbuse`（违反可接受使用政策或三次 DMCA 重复侵权处置）已被终止。与 `LapsedNaturalExpiry` 不同，所有网关端点（包括 64 MiB `/_s3nomi/manifest` 救援端点）均已被封锁。",
    inactive_generic: "此账户当前处于停用状态。64 MiB 只读 `/_s3nomi/manifest` 网关主权救援仅面向 `LapsedNaturalExpiry` 自然到期保留（不适用于 `PaymentRevoked` 或 `SuspendedAbuse`）。",
    notices_empty: "暂无待处理的法定通知或账户通知。",
    notice_ack: "已确认",
    notice_unread: "未读",
    notice_id_label: "通知 ID",
    notice_issued_label: "签发时间（UTC）",
    notice_bucket_label: "存储桶",
    notice_reason_label: "原因代码",
    notice_restore_label: "可申请恢复时间（UTC）",
    dmca_opsec_before_link: "操作安全警告（`17 U.S.C. § 512(g)(3)`）：提交 DMCA 反通知时，必须向申诉方披露您的法定全名、实际地址、电话号码以及同意美国联邦地区法院管辖的声明——即使该账户未登记任何电子邮箱。详见",
    dmca_opsec_link: "服务条款 §9.3",
    dmca_opsec_after_link: "。",
    status_hide_btn: "查询其他密钥 / 隐藏状态",
    status_return_btn: "返回账户管理",
    rotate_h3: "怀疑密钥泄露？轮换 S3 凭据",
    rotate_body: "原子化吊销您当前的 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY`，并在现有的 `Tenant ID` 与存储桶上签发一组新的 S3 密钥对 — 无需重新加密，也不会影响保险库中已存储的对象。",
    rotate_current_ak_label: "当前 S3 访问密钥 ID（`AWS_ACCESS_KEY_ID`）",
    rotate_current_sk_label: "当前 S3 秘密访问密钥（`AWS_SECRET_ACCESS_KEY`）",
    rotate_current_sk_placeholder: "当前 40 位秘密密钥",
    rotate_warning: "我理解我当前的 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY` 将立即被永久吊销。",
    confirm_rotate_checkbox: "我理解我当前的 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY` 将立即被永久吊销。",
    rotate_btn: "轮换并显示新秘密密钥",
    rotating_btn: "正在轮换凭据…",
    rotate_download_btn: "轮换并下载 s3nomi-credentials.env",
    rotate_zero_email_fine: "未及时认领一次性 Welcome 密钥？请在 30 天内重新打开已保存的 `/welcome?session_id=cs_...` 认领票据 URL。密钥一旦认领，S3nomi 即从服务器永久擦除 `AWS_SECRET_ACCESS_KEY`，且不存储任何客户电子邮箱地址，因此丢失的秘密密钥（与您的零知识保险库密钥或密码短语一样）无法通过电子邮件找回或重置。",
    rotate_err_confirm_required: "轮换 S3 凭据前请先勾选吊销确认框。您的现有密钥未作更改。",
    rotate_err_invalid_creds: "无法验证您当前的 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY`。您的现有密钥未被吊销。",
    rotate_err_inactive_account: "此 S3 账户的订阅当前处于停用或到期状态。请先在上方账单门户续订或更新付款方式。",
    rotate_err_rate_limited: "密钥轮换暂时触发速率限制（最近轮换后每账户冷却 300 秒）。请等待几分钟再试 — 您的现有密钥未被吊销。",
    rotate_err_csrf: "同源安全校验失败，请在 S3nomi 直接刷新本页后重试。",
    rotate_err_network: "联系 S3nomi 时网络连接中断。重试前请先确认您当前的密钥是否仍可认证。",
    rotate_err_unavailable: "自助密钥轮换暂时不可用 — 您的现有密钥未被吊销。请稍后重试或联系支持。",
    rotate_err_unavailable_before_email: "自助密钥轮换暂时不可用 — 您的现有密钥未被吊销。请发送邮件至 ",
    rotate_err_unavailable_quote_ref: " 并附上参考编号 ",
    rotate_err_unavailable_after_email: " 以报告此临时故障。",
    rotated_page_title: "您的已轮换 S3nomi 凭据 — S3nomi",
    rotated_h1: "您的已轮换 S3nomi 凭据",
    rotated_card_h2: "替换的 S3 访问密钥",
    rotated_new_ak_label: "新的 AWS_ACCESS_KEY_ID",
    rotated_new_sk_label: "新的 AWS_SECRET_ACCESS_KEY",
    rotated_old_ak_label: "已吊销的原密钥",
    rotated_bucket_label: "默认存储桶",
    rotated_endpoint_label: "S3 端点 URL",
    rotated_region_label: "S3 区域",
    rotated_tid_label: "Tenant ID（保持不变）",
    rotated_unchanged_note: "您的 `Tenant ID`、主口令、存储桶、配额以及已存储的加密对象均保持不变 — 只需在 `s3nomi_app`（连接与保险库）或 CLI 环境中更新 `AWS Access Key ID` 和 `AWS Secret Access Key` 即可。`s3nomi_app` 与共享核心 `s3nomi-cli`（`audit-web`、`self-verify`）默认原生使用路径风格，并共同使用保前缀 SIV 路径加密，配合您的不透明 `sn-<16-char-base32>` 存储桶实现零 GUI/CLI 路径冲突；对于连接 `https://s3.s3nomi.net` 的外部 S3 工具，请显式配置路径风格（`aws configure set default.s3.addressing_style path`、`rclone` `force_path_style = true`、`restic` `-o s3.bucket-lookup=path`），并可搭配 `rclone crypt`（`filename_encryption = standard` EME）与可选 `--require-opaque-keys`。",
    rotated_cli_h3: "已更新的 AWS CLI 环境变量",
    rotated_cli_aria: "已更新的 AWS CLI 环境变量",
    rotated_download_env_btn: "下载 s3nomi-credentials.env",
    rotated_copy_env_btn: "复制 .env 导出",
    rotated_copy_cli_btn: "复制 CLI 命令",
    rotated_dl_ok: "已下载 s3nomi-credentials.env（请保持文件权限为 0600）。",
    rotated_dl_blocked: "浏览器阻止了自动下载 — 请改用“复制 .env 导出”。",
    rotated_confirm_saved_label: "我已将新的一次性 `AWS_SECRET_ACCESS_KEY` 保存在密码管理器或 `.env` 文件中。",
    rotated_leave_summary: "我已保存新的 AWS_SECRET_ACCESS_KEY…",
    rotated_leave_fine: "离开此页面将永久关闭一次性密钥视图。",
    rotated_return_pricing_btn: "返回定价页面",
    rotated_app_h2: "更新 S3nomi 应用（桌面端、移动端与网页版）",
    rotated_app_download_btn: "下载 S3nomi 应用（新标签页）",
    rotated_app_webvault_btn: "启动 Web 保险库（新标签页）",
    rotate_download_kit_btn: "轮换并下载 s3nomi-rotation-kit.s3nomi-kit",
    rotated_kit_h3: "一键应用轮换套件（`.s3nomi-kit` / 令牌 / 二维码）",
    rotated_kit_body: "仅在 `s3nomi_app` 中更新您的 `AWS_ACCESS_KEY_ID` 和 `AWS_SECRET_ACCESS_KEY`（`m: rotate`，不包含 `vk`），完整保留您现有的保险库密钥 `Vault Key` / 主口令与存储桶。",
    rotated_download_kit_btn: "下载 s3nomi-rotation-kit.s3nomi-kit",
    rotated_copy_token_btn: "复制轮换设置令牌",
    rotated_copy_token_aria: "复制 s3nomi-kit-v1 轮换设置令牌",
    rotated_show_qr_btn: "显示配对二维码",
    rotated_hide_qr_btn: "隐藏配对二维码",
    rotated_qr_title: "S3nomi 密钥轮换配对二维码",
    rotated_qr_caption: "在 `s3nomi_app` 中扫描此 `s3nomi://claim/v1#...` 二维码即可更新轮换后的 S3 凭据，且不会改变您的加密密钥。",
    rotated_kit_dl_ok: "已下载 s3nomi-rotation-kit.s3nomi-kit（请保持文件权限为 0600）。",
    rotated_kit_dl_blocked: "浏览器阻止了自动下载 — 请改用“复制轮换设置令牌”。",
    rotated_kit_pre_aria: "s3nomi-kit-v1 轮换设置令牌",
    guard_page_title: "结账安全检查 — S3nomi",
    guard_return_btn: "返回定价页面",
    guard_csrf_checkout_h1: "跨源结账请求已被拦截",
    guard_csrf_checkout_msg: "出于安全原因，结账会话必须直接从 S3nomi 网站发起。",
    guard_rate_checkout_h1: "结账尝试过于频繁",
    guard_invalid_checkout_h1: "无效的结账请求",
    guard_invalid_utf8_msg: "结账表单负载必须为有效的 UTF-8 编码。",
    guard_waiver_h1: "必须确认非 EEA 购买与立即开通声明",
    guard_csrf_ticket_h1: "跨源认领票据请求已被拦截",
    guard_csrf_ticket_msg: "出于安全原因，结账认领票据必须直接从 S3nomi 下载。",
    guard_rate_ticket_h1: "请求过于频繁",
    guard_invalid_ticket_h1: "无效的认领票据请求",
    guard_missing_sid_ticket_h1: "缺少结账会话 ID",
    guard_missing_sid_ticket_msg: "下载认领票据必须提供结账会话 ID。",
    guard_dup_sid_ticket_msg: "`session_id` 参数重复或格式无效。",
    guard_not_found_ticket_h1: "未找到认领票据",
    guard_not_found_ticket_msg: "此结账会话并非由本服务器签发，或已从活跃结账跟踪中过期。",
    guard_csrf_topup_h1: "跨源扩容请求已被拦截",
    guard_csrf_topup_msg: "出于安全原因，存储扩容结账必须直接从 S3nomi 定价页面提交。",
    guard_rate_topup_h1: "扩容尝试过于频繁",
    guard_csrf_billing_h1: "跨源账单请求已被拦截",
    guard_csrf_billing_msg: "出于安全原因，Stripe 账单门户会话必须直接从 S3nomi 网站发起。",
    guard_rate_billing_h1: "账单门户尝试过于频繁",
    guard_csrf_rotate_h1: "跨源凭据轮换请求已被拦截",
    guard_csrf_rotate_msg: "出于安全原因，S3 凭据轮换必须直接从 S3nomi 网站提交。",
    guard_rate_rotate_h1: "凭据轮换尝试过于频繁",
    guard_csrf_status_h1: "跨源账户状态请求已被拦截",
    guard_csrf_status_msg: "出于安全原因，S3 账户状态查询必须直接从 S3nomi 网站提交。",
    guard_rate_status_h1: "账户状态查询过于频繁",
    guard_invalid_status_h1: "无效的账户状态请求",
    guard_dup_status_msg: "提交了重复或格式错误的表单参数。",
    guard_invalid_topup_h1: "无效的扩容请求",
    guard_invalid_billing_h1: "无效的账单门户请求",
    guard_invalid_rotate_h1: "无效的凭据轮换请求",
    guard_dup_form_msg: "提交了重复或格式错误的表单参数。",
    beta_paused_banner_strong: "封闭测试注册暂停：",
    beta_paused_banner_body: "由于当前测试容量已满，新的年度账户结账已暂停。现有测试订阅者仍可在下方购买 10 GiB 扩容包、打开 Stripe 账单门户、查询账户状态、轮换 S3 密钥以及领取 `/welcome` 凭据。",
    beta_paused_submit_label: "新测试注册已暂停",
    beta_invite_label: "测试邀请码",
    beta_invite_placeholder: "输入测试邀请码",
    beta_invite_hint: "封闭测试目前仅限受邀用户参与。请输入您的测试邀请码以继续前往 Stripe Checkout。",
    checkout_error_invalid_invite: "测试邀请码无效或缺失。请检查您的邀请码后重试。尚未产生任何扣款。",
    checkout_error_paused: "由于当前测试容量已满，新账户结账已暂停。现有订阅者仍可在下方购买 10 GiB 扩容包并管理账单。",
    guard_paused_checkout_h1: "新测试注册已暂停",
    guard_invalid_invite_h1: "需要测试邀请码",
    clickwrap_summary: "明文上传将被拒绝（HTTP 403 — 必须客户端加密）。s3nomi LLC 无法找回丢失的 Vault Key 或 24 词助记词。所有购买在结账时均为最终成交且不可退款（EEA 排除自动退款或法律要求的情况除外）。",
    pass_h2: "1 年预付通行证 (100 GiB)",
    pass_lead: "一次性付款（`mode: \"payment\"`），不自动续费，兼容不可充值的零售 Visa/Mastercard 礼品卡。",
    pass_submit_label: "购买 1 年预付通行证 (100 GiB) — $100",
    starter_h2: "6 个月入门通行证 (40 GiB)",
    starter_lead: "一次性付款（`mode: \"payment\"`），180 天内 40 GiB（每 30 天周期 6.7 GiB），不自动续费 — 适配 $50 礼品卡。",
    starter_per_6mo: "/ 6 个月",
    starter_submit_label: "购买 6 个月入门通行证 (40 GiB) — $40",
    renew_h2: "续期预付通行证",
    renew_lead: "使用新卡或礼品卡将现有 Tenant ID 与存储桶延长 365 天（$100 / 100 GiB）或 180 天（$40 / 40 GiB）— 无需轮换密钥或迁移数据。",
    renew_plan_label: "续期通行证时长",
    renew_plan_annual_opt: "1 年通行证 — 100 GiB / 365 天 ($100)",
    renew_plan_starter_opt: "6 个月入门通行证 — 40 GiB / 180 天 ($40)",
    renew_submit_label: "续期现有通行证",
    prepaid_topup_cap_note: "预付卡/礼品卡每笔交易限购 2 个扩容包（$20 / 20 GiB）。",
    toc_nav_aria: "跳转到章节",
    toc_plans: "存储方案",
    toc_topup: "扩容包 ($10 / 10 GiB)",
    toc_renew: "续期通行证",
    toc_manage: "账户状态与密钥",
    shared_features_h3: "所有方案均包含",
    toc_payment_privacy: "Stripe IP 与 VPN 指南",
    stripe_privacy_heading: "Stripe IP 日志、Radar 遥测与 VPN 隐私指南",
    stripe_privacy_lead: "虽然 S3nomi 零邮箱、零永久 IP 日志，且仅在您同意条款后按路由 CSP 加载 Stripe，但 Stripe, Inc. 并非零 IP。加载 `js.stripe.com`、`api.stripe.com`、`hooks.stripe.com`、`m.stripe.network` 或 `checkout.stripe.com` 会使 Stripe 收集并保留您的 IPv4/IPv6、TLS/浏览器/设备反欺诈指纹遥测（`m.stripe.network` / Stripe Radar）、卡 BIN/末四位及时间戳，并在其全球网络关联且受美国法律程序管辖（`18 U.S.C. § 2703` / FinCEN / 传票）。若不愿真实 IP 留存 Stripe 日志，请勿退回家庭 Wi-Fi 或真实蜂窝网络。公共 Tor 出口常在无 3DS 预付卡上触发 Radar 拒付，请先连接信誉良好的零知识或独立审计无日志 VPN：",
    stripe_privacy_vpns: [
        "Obscura VPN —— 双跳盲路由零知识 VPN（Obscura 入口 + Mullvad WireGuard 出口，双方均无法关联您的真实 IP）。",
        "Mullvad VPN —— 免邮箱 16 位账号（现金/门罗币/兑换券），经审计的无日志纯内存 WireGuard 服务器。",
        "IVPN —— 免邮箱 `i-...` 账号（现金/门罗币），经审计无日志，支持 Multi-Hop WireGuard 多跳。",
        "Proton VPN —— 瑞士独立审计无日志，Secure Core 双跳路由，提供大量高信誉度商业纯净 IP。",
    ],
    stripe_privacy_cross_border: "美国商户跨境 BIN 规则（`s3nomi LLC`，`Bremerton, WA, USA`）：美国零售礼品卡（印有 'Valid Only in the US' / 仅限美国）几乎都会拦截非美国 IP——请选择美国 VPN 出口（未注册卡请勾选跳过邮编）。非美国仅限本土使用的礼品卡常因美国商户跨境风控被拒，请使用支持国际美国线上消费的卡片并搭配发卡国对应的非 EEA 出口。切勿使用 EEA 出口（会触发 30 国 `EEA_EXCLUDED_COUNTRIES` 排除）。",
};

static PRICING_RU: PricingCopy = PricingCopy {
    meta_title: "Тарифы — S3nomi",
    meta_description: "Простой тариф хранилища S3nomi: $100/год за 8.4 GiB/мес (100 GiB/год) в сети Autonomi, плюс дополнительные пакеты $10 / 10 GiB без неожиданных доплат за превышение.",
    h1: "Простой тариф. Докупайте место только когда нужно.",
    eea_note_strong: "Доступность по миру вне ЕЭЗ (EEA): ",
    eea_note_body: "К оплате принимаются карты США, Великобритании (`GB`), Швейцарии (`CH`), Украины (`UA`), Канады (`CA`) и других стран вне ЕЭЗ через мультивалютный Stripe Checkout. Покупки с платёжным адресом или картой, выпущенной в 30 странах Европейской экономической зоны (ЕС-27, Исландия, Лихтенштейн и Норвегия), на запуске исключены и автоматически возвращаются.",
    checkout_failed_msg: "Сейчас не удалось начать оформление заказа. Списания не было. Попробуйте снова через мгновение.",
    quote_ref_prefix: " Если проблема повторится, сообщите код обращения ",
    quote_ref_mid: " на ",
    quote_ref_suffix: ".",
    annual_h2: "Годовой план",
    per_year: " в год",
    annual_ticks_before_app: [
        "Квота хранения 8.4 GiB в месяц (100 GiB в год)",
        "Все квоты S3nomi измеряются в двоичных GiB (1 GiB = 1,073,741,824 байт ≈ 1.074 GB, то есть 100 GiB ≈ 107.4 GB)",
        "Месячный счётчик автоматически сбрасывается каждые 30 дней",
        "S3-совместимый API (path-style https://s3.s3nomi.net/{bucket}/{key}) с версионированием бакетов и составной загрузкой",
        "Бесплатное серверное копирование `CopyObject` и зачёт конвергентной дедупликации чанков",
        "Удаление незафиксированных буферов в энергозависимой RAM tmpfs (`/run/s3nomi-fastspool`) и быстрые перезаписи полностью возвращают квоту",
        "Аутентификация SigV4, presigned URL, API-ключ или Bearer-токен (со 100% безпочтовым биллингом без поля `email` / `pr1:`)",
    ],
    annual_app_link_label: "Приложение S3nomi",
    annual_app_after_link: " + `s3nomi-cli` с общим ядром (`MIT OR Apache-2.0`): 3 способа подключения без ключа, 3 локальных режима хранилища (ноль записей в связку ключей ОС) и аттестация релиза 2-из-2 `Ed25519 + ML-DSA-65`",
    annual_ticks_after_app: [
        "Внеполосное P2P-чтение по умолчанию через `QUIC` / `WebRTC Direct` (`< 1.2 MiB` RAM), `.s3nomi-manifest.v3` и восстановление «Семейная страховка» 2-из-3 `S3G\\x01` (пресет для старших)",
        "Изоляция каждого аккаунта, потоковая 151-узловая проверка по `64 KiB` Q32.32 и децентрализованная цепочка аварийного восстановления DR",
    ],
    annual_fine_print: "~$8.33/мес при оплате за год — без автоматических комиссий за превышение.",
    waiver_required_alert: "Пожалуйста, отметьте обязательный флажок подтверждения покупки вне ЕЭЗ и немедленного предоставления доступа ниже перед переходом к Stripe Checkout. Списания не было.",
    provisional_fine_print: "Тариф предварительный на этапе раннего доступа. Действующие подписчики сохраняют свою цену на оплаченный срок.",
    waiver_checkbox_label: "Я подтверждаю, что прочитал(а) и принимаю Условия использования и Политику конфиденциальности, совершаю покупку за пределами Европейской экономической зоны (ЕЭЗ/EEA), запрашиваю немедленное цифровое предоставление хранилища, соглашаюсь, что все продажи являются окончательными и невозвратными — с отказом от любого законного периода охлаждения, права на отзыв или возврат при оформлении заказа — и понимаю, что S3nomi не хранит никаких копий моих ключей шифрования.",
    waiver_required_hint: "Обязательно перед переходом к Stripe Checkout.",
    tos_scrollwrap_title: "Условия использования и Политика конфиденциальности",
    tos_scrollwrap_aria: "Прокручиваемые Условия использования и Политика конфиденциальности",
    tos_scrollwrap_locked_hint: "Прокрутите Условия использования и Политику конфиденциальности до конца, чтобы разблокировать флажок согласия.",
    tos_scrollwrap_unlocked_hint: "Условия использования и Политика конфиденциальности просмотрены — отметьте флажок согласия ниже, чтобы продолжить.",
    tos_scrollwrap_terms_link: "Полные условия",
    tos_scrollwrap_privacy_link: "Политика конфиденциальности",
    tos_scrollwrap_agree_continue_btn: "Принять и продолжить",
    idle_submit_label: "Получить 100 GiB/год (8.4 GiB/мес) — $100/год",
    submitting_label: "Подготовка тикета получения…",
    fine_before_terms: "Безопасная оплата через Stripe. Ежегодное продление; отмена в любой момент. Нужно больше места? Докупайте пакеты 10 GiB за $10. Подписываясь, вы принимаете ",
    terms_label: "Условия использования",
    fine_and: " и ",
    privacy_label: "Политику конфиденциальности",
    fine_after_privacy: ".",
    checkout_error_waiver: "Отметьте обязательный флажок подтверждения покупки вне ЕЭЗ и немедленного предоставления доступа выше перед переходом к Stripe Checkout.",
    checkout_error_rate_limited: "Слишком много запросов на оплату из вашей сети. Подождите немного и попробуйте снова.",
    checkout_error_csrf: "Межсайтовый запрос на оплату заблокирован. Перезагрузите страницу и попробуйте снова.",
    checkout_error_network: "Сетевая ошибка при запуске Stripe Checkout. Попробуйте ещё раз через мгновение.",
    ticket_region_aria: "Одноразовый тикет получения",
    ticket_h2: "Сохраните одноразовый тикет получения",
    ticket_h1: "Сохраните одноразовый тикет получения",
    ticket_page_title: "Сохраните одноразовый тикет получения — S3nomi",
    ticket_lead_standard: "При оформлении оплаты email не запрашивается, поэтому письмо для восстановления отправить невозможно — сохраните одноразовый URL страницы Welcome до оплаты в Stripe, чтобы закрытие вкладки или потеря cookies не оставили вас без доступа к учётным данным.",
    ticket_url_label: "Одноразовый URL страницы Welcome (добавьте в закладки, скопируйте или скачайте до оплаты):",
    ticket_download_txt_btn: "Скачать тикет получения (.txt)",
    ticket_copy_url_btn: "Копировать URL получения",
    ticket_continue_stripe_btn: "Я сохранил тикет получения — Перейти к Stripe Checkout →",
    ticket_fine_note: "Держите этот URL получения в секрете, пока не откроете и не сохраните одноразовый `AWS_SECRET_ACCESS_KEY` после оплаты.",
    topup_h2: "Нужно больше места? Доп. пакеты $10 / 10 GiB",
    topup_per_pack: " за пакет 10 GiB (1–10 пакетов)",
    topup_ticks: [
        "Добавляет 10–100 GiB напрямую к квоте текущего месяца (и к годовому лимиту) за один платёж (в первые 90 дней аккаунта действует суммарный лимит 4 пакета / +40 GiB; предоплаченные и подарочные карты ограничены 2 пакетами / $20 за транзакцию)",
        "Неиспользованный объём переносится из месяца в месяц до исчерпания или окончания годового срока",
        "Без скрытых доплат за превышение: запись просто ставится на паузу на пороге квоты до 30-дневного сброса или пополнения",
    ],
    ak_label: "Ваш идентификатор ключа доступа S3 (`AWS_ACCESS_KEY_ID`)",
    ak_hint: "Введите ваш действующий идентификатор ключа доступа `AKIA...`.",
    sk_optional_label: "Необязательный секретный ключ S3 (`AWS_SECRET_ACCESS_KEY`, для подтверждения владения ключом)",
    sk_optional_hint: "Необязательный 40-символьный секретный ключ",
    secret_show_btn: "Показать",
    secret_hide_btn: "Скрыть",
    secret_show_aria: "Показать секретный ключ",
    secret_hide_aria: "Скрыть секретный ключ",
    qty_label: "Размер пополнения (пакеты по 10 GiB)",
    topup_submitting_label: "Перенаправление в Stripe…",
    topup_err_waiver_required: "Отметьте обязательный флажок подтверждения покупки вне ЕЭЗ и немедленного предоставления доступа ниже перед покупкой пакета. Списания не было.",
    topup_err_invalid_key: "Введите действительный активный S3 Access Key ID (`AKIA...`) перед покупкой пополнения. Проверьте опечатки ниже (или оформите годовой план выше, если у вас ещё нет аккаунта). Списания не было.",
    topup_err_secret_mismatch_prefix: "Введённый необязательный `AWS_SECRET_ACCESS_KEY` не совпал с ",
    topup_err_secret_mismatch_fallback_target: "вашим `AWS_ACCESS_KEY_ID`",
    topup_err_secret_mismatch_suffix: ". Введите секретный ключ внимательно заново или оставьте необязательное поле пустым для пополнения только по `AWS_ACCESS_KEY_ID`. Списания не было.",
    topup_err_expired_before_link: "Годовая подписка этого аккаунта истекла — для пополнения хранилища требуется активный годовой период. Продлите подписку или обновите карту в разделе ",
    topup_err_expired_link: "Управление подпиской и оплатой",
    topup_err_expired_after_link: " ниже. Списания не было.",
    topup_err_deactivated: "Этот S3 Access Key ID (`AKIA...`) был отозван или ротирован. Введите действующий новый `AWS_ACCESS_KEY_ID` ниже. Списания не было.",
    topup_err_inactive_before_link: "Этот ключ S3 или подписка сейчас неактивны. Если годовая подписка истекла или просрочена, продлите её или обновите карту в разделе ",
    topup_err_inactive_link: "Управление подпиской и оплатой",
    topup_err_inactive_after_link: " ниже; если вы недавно ротировали ключи S3, введите новый ключ `AKIA...`. Списания не было.",
    topup_err_invalid_quantity: "Выберите от 1 (+10 GiB) до 10 (+100 GiB) пакетов пополнения. Списания не было.",
    topup_err_unavailable: "Сейчас не удалось запустить оплату пополнения. Списания не было — ваш Access Key ID сохранён ниже, попробуйте снова через мгновение.",
    renew_err_waiver_required: "Отметьте обязательный флажок подтверждения покупки вне ЕЭЗ и немедленного предоставления услуги ниже перед продлением пропуска. Списания не было.",
    renew_err_invalid_credentials: "Не удалось проверить эту пару S3 Access Key ID (`AKIA...`) и секретного ключа (`AWS_SECRET_ACCESS_KEY`) для продления пропуска. Тщательно проверьте оба значения и убедитесь, что ключ и аккаунт допускают продление. Списания не было.",
    renew_err_rate_limited: "Слишком много попыток продления с этого адреса или ключа. Подождите немного и повторите. Списания не было.",
    renew_err_unavailable: "Сейчас не удалось запустить оплату продления пропуска. Списания не было — ваш Access Key ID сохранён ниже, попробуйте снова через мгновение.",
    guard_renew_auth_h1: "Не удалось проверить учётные данные для продления",
    guard_topup_cap_h1: "Достигнут лимит пополнений",
    manage_h2: "Управление аккаунтом S3nomi",
    manage_lead: "Проверяйте счётчики квот и уведомления в реальном времени, открывайте биллинг-портал Stripe или ротируйте ключи S3.",
    billing_h3: "Уже подписаны? Управление оплатой или отмена",
    billing_body: "Откройте одноразовую сессию Stripe Billing Portal, чтобы отменить автопродление (сохранив полный доступ к хранилищу до конца оплаченных 365 дней), обновить истекающую карту до продления на второй год или скачать счета и налоговые квитанции.",
    ak_required_label: "Ваш S3 Access Key ID (`AWS_ACCESS_KEY_ID`)",
    sk_required_label: "Ваш S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`, требуется для подтверждения владения аккаунтом)",
    open_billing_btn: "Открыть Stripe Billing Portal",
    opening_billing_btn: "Открытие биллинг-портала…",
    billing_zero_email_notice: "Поскольку S3nomi хранит ноль адресов электронной почты клиентов, для входа в Stripe Billing Portal требуются как активный `AWS_ACCESS_KEY_ID`, так и `AWS_SECRET_ACCESS_KEY` — аккаунты невозможно найти, подтвердить или отменить по email. Надёжно храните резервную копию набора восстановления `.s3nomi-kit` или файла `s3nomi-credentials.env`.",
    billing_err_invalid_creds: "Не удалось проверить эти учётные данные S3. Для входа в Stripe Billing Portal требуются как активный `AWS_ACCESS_KEY_ID` (`AKIA...`), так и соответствующий `AWS_SECRET_ACCESS_KEY`.",
    billing_err_inactive: "Подписка этого S3-аккаунта сейчас неактивна или истекла, поэтому Stripe Billing Portal для этого ключа закрыт. Используйте проверку статуса аккаунта и уведомлений выше с вашими `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY`, чтобы посмотреть статус или экспортировать манифест спасения `LapsedNaturalExpiry` (резерв 64 MiB).",
    billing_err_no_customer: "С этим ключом доступа не связана запись клиента Stripe. Разовые гостевые предоплаченные пропуски не имеют регулярной подписки для отмены или управления в Stripe Billing Portal — используйте самообслуживание:",
    billing_err_no_customer_status_link: "Проверить статус аккаунта",
    billing_err_no_customer_renew_link: "Продлить пропуск",
    billing_err_no_customer_topup_link: "Добавить пополнение",
    billing_err_rate_limited: "Слишком много попыток входа в биллинг-портал с этого адреса или ключа. Подождите немного и попробуйте снова.",
    billing_err_unavailable: "Сейчас не удалось открыть Stripe Billing Portal. Попробуйте снова через мгновение.",
    status_h3: "Проверка статуса аккаунта, расхода квот и юридических уведомлений",
    status_body: "Выполните аутентификацию только для чтения с помощью `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY`, чтобы проверить квоты хранения, входящего/исходящего трафика и резерва 64 MiB для спасения манифеста, даты истечения и сброса по UTC, а также непрочитанные юридические или DMCA-уведомления — даже для истёкших аккаунтов без email.",
    status_sk_label: "Ваш S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`, аутентификация только для чтения)",
    status_sk_placeholder: "40-символьный секретный ключ",
    check_status_btn: "Проверить статус и уведомления",
    checking_status_btn: "Проверка статуса аккаунта…",
    status_err_invalid_creds: "Не удалось проверить эти учётные данные S3. Для проверки статуса требуются как `AWS_ACCESS_KEY_ID` (`AKIA...`), так и соответствующий `AWS_SECRET_ACCESS_KEY`.",
    status_err_rate_limited: "Слишком много попыток проверки статуса с этого адреса или ключа. Подождите немного и попробуйте снова.",
    status_err_invalid_request: "Дублирующиеся или некорректные параметры отклонены. Отправьте форму напрямую.",
    status_err_unavailable: "Проверка статуса аккаунта временно недоступна. Попробуйте снова через мгновение.",
    status_err_network: "Сетевое соединение прервалось при проверке статуса аккаунта. Попробуйте ещё раз.",
    status_err_csrf: "Проверка безопасности того же источника не пройдена. Перезагрузите эту страницу непосредственно на S3nomi и попробуйте снова.",
    status_page_title: "Статус вашего аккаунта S3nomi — S3nomi",
    status_page_h1: "Статус вашего аккаунта S3nomi",
    status_summary_h3: "Сводка по аккаунту",
    status_field_status: "Статус аккаунта",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID (соль хранилища v3)",
    status_field_bucket: "Бакет по умолчанию",
    status_field_expires: "Истечение подписки (UTC)",
    status_field_reset: "Следующий месячный сброс квоты (UTC)",
    status_not_reported: "Не передано",
    status_meters_h3: "Квоты хранения, трафика и спасения манифеста",
    meter_label_monthly: "Хранение за месяц",
    meter_label_annual: "Хранение за год",
    meter_label_ingress: "Годовой входящий трафик (3×)",
    meter_label_egress: "Годовой исходящий трафик (10×)",
    meter_label_rescue: "Резерв спасения манифеста",
    rescue_region_aria: "Инструкции по суверенному спасению манифеста 64 MiB",
    rescue_h3: "Доступно чтение манифеста для спасения 64 MiB (`LapsedNaturalExpiry`)",
    rescue_body: "Ваша подписка истекла естественным образом (`LapsedNaturalExpiry`). Новые загрузки и обычные скачивания `GetObject` приостановлены, но в отличие от `PaymentRevoked` (возврат/чарджбэк) или `SuspendedAbuse`, для аккаунта сохраняется защищённый резерв 64 MiB/мес только для чтения `GET /_s3nomi/manifest/{bucket}` для внеполосного P2P-восстановления в Autonomi:",
    rescue_cmd_aria: "Команда экспорта манифеста только для чтения",
    rescue_fine_before: "Передавайте ключи через stdin (`-H @-`), чтобы секрет никогда не попал в список процессов, затем откройте `s3nomi-manifest.json` в ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " или следуйте ",
    rescue_fine_docs_link: "руководству по внеполосному P2P",
    rescue_fine_after: ".",
    inactive_payment_revoked_before_email: "Аккаунт отключён по причине `PaymentRevoked` (чарджбэк или возврат). В отличие от `LapsedNaturalExpiry`, все конечные точки шлюза — включая точку спасения 64 MiB `/_s3nomi/manifest` — заблокированы. Ранее экспортированные локальные снимки `.s3nomi-manifest.v3` по-прежнему работают напрямую с Autonomi; напишите на ",
    inactive_payment_revoked_after_email: " для урегулирования оплаты.",
    inactive_suspended_abuse: "Аккаунт прекращён по причине `SuspendedAbuse` (нарушение правил использования или политика 3 нарушений DMCA). В отличие от `LapsedNaturalExpiry`, все конечные точки шлюза — включая точку спасения 64 MiB `/_s3nomi/manifest` — заблокированы.",
    inactive_generic: "Этот аккаунт сейчас неактивен. Суверенный резерв шлюза 64 MiB `/_s3nomi/manifest` только для чтения сохраняется исключительно для истечения срока `LapsedNaturalExpiry` (не для `PaymentRevoked` или `SuspendedAbuse`).",
    notices_empty: "Нет активных юридических или сервисных уведомлений.",
    notice_ack: "Прочитано",
    notice_unread: "Непрочитано",
    notice_id_label: "ID уведомления",
    notice_issued_label: "Выпущено (UTC)",
    notice_bucket_label: "Бакет",
    notice_reason_label: "Код причины",
    notice_restore_label: "Восстановление возможно после (UTC)",
    dmca_opsec_before_link: "Предупреждение OpSec (`17 U.S.C. § 512(g)(3)`): подача встречного уведомления DMCA требует раскрытия заявителю вашего полного юридического имени, физического адреса, номера телефона и согласия на юрисдикцию федерального окружного суда США — даже если у этого аккаунта нет email. См. ",
    dmca_opsec_link: "Условия §9.3",
    dmca_opsec_after_link: ".",
    status_hide_btn: "Проверить другой ключ / Скрыть статус",
    status_return_btn: "Вернуться к управлению аккаунтом",
    rotate_h3: "Подозреваете компрометацию ключа? Ротируйте ключи S3",
    rotate_body: "Атомарно отзовите текущие `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY` и выпустите новую пару ключей S3 для существующих `Tenant ID` и бакета — без перешифрования и влияния на сохранённые объекты в хранилище.",
    rotate_current_ak_label: "Текущий S3 Access Key ID (`AWS_ACCESS_KEY_ID`)",
    rotate_current_sk_label: "Текущий S3 Secret Access Key (`AWS_SECRET_ACCESS_KEY`)",
    rotate_current_sk_placeholder: "Текущий 40-символьный секретный ключ",
    rotate_warning: "Я понимаю, что мои текущие `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY` будут немедленно и безвозвратно отозваны.",
    confirm_rotate_checkbox: "Я понимаю, что мои текущие `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY` будут немедленно и безвозвратно отозваны.",
    rotate_btn: "Ротировать и показать новый секретный ключ",
    rotating_btn: "Ротация учётных данных…",
    rotate_download_btn: "Ротировать и скачать s3nomi-credentials.env",
    rotate_zero_email_fine: "Не успели забрать одноразовый ключ на странице Welcome? Откройте сохранённый URL тикета `/welcome?session_id=cs_...` в течение 30 дней. После получения ключа S3nomi безвозвратно стирает `AWS_SECRET_ACCESS_KEY` и не хранит email-адреса клиентов, поэтому утерянные секретные ключи — как и ваш ключ хранилища или парольную фразу нулевого разглашения — невозможно восстановить или сбросить по email.",
    rotate_err_confirm_required: "Отметьте флажок подтверждения отзыва перед ротацией ключей S3. Ваш текущий ключ не изменён.",
    rotate_err_invalid_creds: "Не удалось проверить ваши текущие `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY`. Существующий ключ НЕ был отозван.",
    rotate_err_inactive_account: "Подписка этого S3-аккаунта сейчас неактивна или истекла. Сначала продлите её или обновите способ оплаты на биллинг-портале выше.",
    rotate_err_rate_limited: "Ротация ключей временно ограничена по частоте (пауза 300 секунд на аккаунт после недавней ротации). Подождите несколько минут и попробуйте снова — ваш текущий ключ НЕ был отозван.",
    rotate_err_csrf: "Проверка безопасности того же источника не пройдена. Перезагрузите эту страницу непосредственно на S3nomi и попробуйте снова.",
    rotate_err_network: "Сетевое соединение прервалось при обращении к S3nomi. Проверьте, работает ли ещё текущий ключ, перед повторной попыткой.",
    rotate_err_unavailable: "Самостоятельная ротация ключей временно недоступна — ваш текущий ключ НЕ был отозван. Попробуйте чуть позже или обратитесь в поддержку.",
    rotate_err_unavailable_before_email: "Самостоятельная ротация ключей временно недоступна — ваш текущий ключ НЕ был отозван. Напишите на ",
    rotate_err_unavailable_quote_ref: " с кодом обращения ",
    rotate_err_unavailable_after_email: ", чтобы сообщить об этом временном сбое.",
    rotated_page_title: "Ваши ротированные учётные данные S3nomi — S3nomi",
    rotated_h1: "Ваши ротированные учётные данные S3nomi",
    rotated_card_h2: "Новые ключи доступа S3",
    rotated_new_ak_label: "Новый AWS_ACCESS_KEY_ID",
    rotated_new_sk_label: "Новый AWS_SECRET_ACCESS_KEY",
    rotated_old_ak_label: "Отозванный прежний ключ",
    rotated_bucket_label: "Бакет по умолчанию",
    rotated_endpoint_label: "URL-адрес конечной точки S3",
    rotated_region_label: "Регион S3",
    rotated_tid_label: "Tenant ID (без изменений)",
    rotated_unchanged_note: "Ваш `Tenant ID`, мастер-парольная фраза, бакеты, квоты и сохранённые зашифрованные объекты не изменились — просто обновите `AWS Access Key ID` и `AWS Secret Access Key` в `s3nomi_app` (Подключение и хранилище) или в среде CLI. Как `s3nomi_app`, так и `s3nomi-cli` (`audit-web`, `self-verify`) нативно по умолчанию используют path-style и единое SIV-шифрование путей с сохранением префиксов без конфликтов GUI/CLI и непрозрачный бакет `sn-<16-char-base32>`; для внешних S3-утилит к `https://s3.s3nomi.net` явно включите path-style (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`) и при необходимости добавьте `rclone crypt` (`filename_encryption = standard` EME) и флаг `--require-opaque-keys`.",
    rotated_cli_h3: "Обновлённое окружение AWS CLI",
    rotated_cli_aria: "Обновлённые переменные окружения AWS CLI",
    rotated_download_env_btn: "Скачать s3nomi-credentials.env",
    rotated_copy_env_btn: "Копировать экспорт .env",
    rotated_copy_cli_btn: "Копировать команды CLI",
    rotated_dl_ok: "Файл s3nomi-credentials.env скачан (сохраните права доступа 0600).",
    rotated_dl_blocked: "Браузер заблокировал автозагрузку — используйте «Копировать экспорт .env».",
    rotated_confirm_saved_label: "Я сохранил новый одноразовый `AWS_SECRET_ACCESS_KEY` в менеджере паролей или файле `.env`.",
    rotated_leave_summary: "Я сохранил новый AWS_SECRET_ACCESS_KEY…",
    rotated_leave_fine: "Закрытие или уход с этой страницы навсегда закроет одноразовый просмотр секрета.",
    rotated_return_pricing_btn: "Вернуться к тарифам",
    rotated_app_h2: "Обновление приложения S3nomi (ПК, смартфоны и Web)",
    rotated_app_download_btn: "Скачать приложение S3nomi (новая вкладка)",
    rotated_app_webvault_btn: "Открыть Web-хранилище (новая вкладка)",
    rotate_download_kit_btn: "Ротировать и скачать s3nomi-rotation-kit.s3nomi-kit",
    rotated_kit_h3: "Набор ротации для приложения в 1 клик (`.s3nomi-kit` / Токен / QR)",
    rotated_kit_body: "Обновляет только `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY` (`m: rotate`, без `vk`) в `s3nomi_app`, полностью сохраняя ваш `Vault Key` / мастер-парольную фразу и бакеты.",
    rotated_download_kit_btn: "Скачать s3nomi-rotation-kit.s3nomi-kit",
    rotated_copy_token_btn: "Копировать токен ротации",
    rotated_copy_token_aria: "Копировать токен ротации s3nomi-kit-v1",
    rotated_show_qr_btn: "Показать QR-код привязки",
    rotated_hide_qr_btn: "Скрыть QR-код привязки",
    rotated_qr_title: "QR-код ротации ключей S3nomi",
    rotated_qr_caption: "Отсканируйте этот QR-код `s3nomi://claim/v1#...` в `s3nomi_app`, чтобы обновить ротированные ключи S3 без изменения ключей шифрования.",
    rotated_kit_dl_ok: "Файл s3nomi-rotation-kit.s3nomi-kit скачан (сохраните права доступа 0600).",
    rotated_kit_dl_blocked: "Браузер заблокировал автозагрузку — используйте «Копировать токен ротации».",
    rotated_kit_pre_aria: "Токен ротации s3nomi-kit-v1",
    guard_page_title: "Проверка безопасности оплаты — S3nomi",
    guard_return_btn: "Вернуться к тарифам",
    guard_csrf_checkout_h1: "Межсайтовое оформление заказа заблокировано",
    guard_csrf_checkout_msg: "В целях безопасности сессия оплаты должна запускаться непосредственно с сайта S3nomi.",
    guard_rate_checkout_h1: "Слишком много попыток оплаты",
    guard_invalid_checkout_h1: "Некорректный запрос на оплату",
    guard_invalid_utf8_msg: "Данные формы оплаты должны быть в корректной кодировке UTF-8.",
    guard_waiver_h1: "Требуется подтверждение покупки вне ЕЭЗ и немедленного предоставления доступа",
    guard_csrf_ticket_h1: "Межсайтовый запрос тикета получения заблокирован",
    guard_csrf_ticket_msg: "В целях безопасности тикеты получения должны скачиваться непосредственно с S3nomi.",
    guard_rate_ticket_h1: "Слишком много запросов",
    guard_invalid_ticket_h1: "Некорректный запрос тикета получения",
    guard_missing_sid_ticket_h1: "Отсутствует ID сессии оплаты",
    guard_missing_sid_ticket_msg: "Для скачивания тикета получения требуется ID сессии оплаты.",
    guard_dup_sid_ticket_msg: "Дублирующийся или некорректный параметр `session_id`.",
    guard_not_found_ticket_h1: "Тикет получения не найден",
    guard_not_found_ticket_msg: "Эта сессия оплаты не была создана этим сервером или срок её активного отслеживания истёк.",
    guard_csrf_topup_h1: "Межсайтовое пополнение заблокировано",
    guard_csrf_topup_msg: "В целях безопасности оплата пополнения квоты должна отправляться непосредственно со страницы тарифов S3nomi.",
    guard_rate_topup_h1: "Слишком много попыток пополнения",
    guard_csrf_billing_h1: "Межсайтовый запрос биллинга заблокирован",
    guard_csrf_billing_msg: "В целях безопасности сессии Stripe Billing Portal должны запускаться непосредственно с сайта S3nomi.",
    guard_rate_billing_h1: "Слишком много попыток входа в биллинг-портал",
    guard_csrf_rotate_h1: "Межсайтовая ротация учётных данных заблокирована",
    guard_csrf_rotate_msg: "В целях безопасности ротация ключей S3 должна отправляться непосредственно с сайта S3nomi.",
    guard_rate_rotate_h1: "Слишком много попыток ротации учётных данных",
    guard_csrf_status_h1: "Межсайтовый запрос статуса аккаунта заблокирован",
    guard_csrf_status_msg: "В целях безопасности запросы статуса S3-аккаунта должны отправляться непосредственно с сайта S3nomi.",
    guard_rate_status_h1: "Слишком много попыток проверки статуса",
    guard_invalid_status_h1: "Некорректный запрос статуса аккаунта",
    guard_dup_status_msg: "Отправлены дублирующиеся или некорректные параметры формы.",
    guard_invalid_topup_h1: "Некорректный запрос на пополнение",
    guard_invalid_billing_h1: "Некорректный запрос биллинг-портала",
    guard_invalid_rotate_h1: "Некорректный запрос ротации ключей",
    guard_dup_form_msg: "Отправлены дублирующиеся или некорректные параметры формы.",
    beta_paused_banner_strong: "Пауза регистрации закрытой беты: ",
    beta_paused_banner_body: "Оформление новых годовых аккаунтов временно приостановлено из-за заполнения текущей ёмкости бета-версии. Действующие бета-подписчики по-прежнему могут докупать пакеты по 10 GiB, открывать Stripe Billing Portal, проверять статус аккаунта, ротировать ключи S3 и получать учётные данные `/welcome` ниже.",
    beta_paused_submit_label: "Новые бета-регистрации временно приостановлены",
    beta_invite_label: "Код приглашения в бету",
    beta_invite_placeholder: "Введите код приглашения в бету",
    beta_invite_hint: "Закрытая бета сейчас доступна только по приглашениям. Введите код приглашения, чтобы перейти к Stripe Checkout.",
    checkout_error_invalid_invite: "Недействительный или отсутствующий код приглашения в бету. Проверьте код приглашения и повторите попытку. Списание не производилось.",
    checkout_error_paused: "Оформление новых аккаунтов временно приостановлено из-за заполнения текущей ёмкости беты. Действующие подписчики по-прежнему могут покупать пакеты по 10 GiB и управлять биллингом ниже.",
    guard_paused_checkout_h1: "Новые бета-регистрации временно приостановлены",
    guard_invalid_invite_h1: "Требуется код приглашения в бету",
    clickwrap_summary: "Загрузка открытых данных отклоняется (HTTP 403 — требуется клиентское шифрование). s3nomi LLC не может восстановить утерянные ключи Vault Key или фразы из 24 слов. Все покупки окончательны и не подлежат возврату при оформлении заказа (кроме автоматического возврата для ЕЭЗ или случаев, предусмотренных законом).",
    pass_h2: "Годовой предоплаченный пропуск (100 GiB)",
    pass_lead: "Разовый платёж (`mode: \"payment\"`), без автопродления, совместим с непополняемыми подарочными картами Visa/Mastercard.",
    pass_submit_label: "Купить годовой пропуск (100 GiB) — $100",
    starter_h2: "6-месячный стартовый пропуск (40 GiB)",
    starter_lead: "Разовый платёж (`mode: \"payment\"`), 40 GiB на 180 дней (6.7 GiB/30 дней), без автопродления — подходит для подарочных карт $50.",
    starter_per_6mo: "/ 6 мес.",
    starter_submit_label: "Купить пропуск на 6 мес. (40 GiB) — $40",
    renew_h2: "Продлить предоплаченный пропуск",
    renew_lead: "Продлите существующий Tenant ID и бакет ещё на 365 дней ($100 / 100 GiB) или 180 дней ($40 / 40 GiB) новой или подарочной картой — без ротации ключей и миграции данных.",
    renew_plan_label: "Срок продления",
    renew_plan_annual_opt: "Годовой пропуск — 100 GiB / 365 дней ($100)",
    renew_plan_starter_opt: "Стартовый пропуск 6 мес. — 40 GiB / 180 дней ($40)",
    renew_submit_label: "Продлить текущий пропуск",
    prepaid_topup_cap_note: "Для предоплаченных/подарочных карт лимит — не более 2 пакетов ($20 / 20 GiB) за транзакцию.",
    toc_nav_aria: "Перейти к разделу",
    toc_plans: "Тарифные планы",
    toc_topup: "Пакеты расширения ($10 / 10 GiB)",
    toc_renew: "Продлить пропуск",
    toc_manage: "Статус аккаунта и ключи",
    shared_features_h3: "Включено в каждый план",
    toc_payment_privacy: "Приватность IP и VPN (Stripe)",
    stripe_privacy_heading: "Логи IP Stripe, телеметрия Radar и гид по VPN",
    stripe_privacy_lead: "Хотя S3nomi не хранит email и постоянные IP-логи и загружает Stripe строго по запросу после принятия Условий (CSP по маршрутам), Stripe, Inc. НЕ является сервисом без IP. Загрузка `js.stripe.com`, `api.stripe.com`, `hooks.stripe.com`, `m.stripe.network` или `checkout.stripe.com` приводит к записи и хранению вашего IPv4/IPv6, антифрод-отпечатка TLS/браузера/устройства (`m.stripe.network` / Stripe Radar), BIN/последних 4 цифр карты и меток времени, доступных по запросам властей США (`18 U.S.C. § 2703`, FinCEN, повестки). НЕ переходите на домашний Wi-Fi или мобильную сеть, если важно скрыть реальный IP от Stripe. Выходные узлы Tor часто блокируются Radar на картах без 3DS — подключитесь заранее к проверенному VPN без логов:",
    stripe_privacy_vpns: [
        "Obscura VPN — двухэтапная слепая маршрутизация с нулевым разглашением (вход Obscura + выход Mullvad WireGuard).",
        "Mullvad VPN — 16-значные аккаунты без email (наличные, Monero, ваучеры), аудит no-logs и RAM-серверы WireGuard.",
        "IVPN — аккаунты `i-...` без email (наличные, Monero), аудит no-logs и выходы Multi-Hop WireGuard.",
        "Proton VPN — швейцарский аудит no-logs, Secure Core и большой пул чистых IP с высокой репутацией.",
    ],
    stripe_privacy_cross_border: "Трансграничное правило мерчанта в США (`s3nomi LLC`, `Bremerton, WA, USA`): американские подарочные карты ('Valid Only in the US' / только для США) блокируют не-американские IP — выберите чистый выход VPN в США (включите пропуск индекса, если карта не зарегистрирована). Локальные подарочные карты вне США часто отклоняются как трансграничные платежи в США — используйте карту с поддержкой международных покупок и выход VPN вне ЕЭЗ из страны карты. Не выбирайте выход ЕЭЗ (`EEA_EXCLUDED_COUNTRIES`).",
};

static PRICING_HI: PricingCopy = PricingCopy {
    meta_title: "मूल्य निर्धारण — S3nomi",
    meta_description: "सरल S3nomi स्टोरेज मूल्य निर्धारण: Autonomi नेटवर्क पर 8.4 GiB/माह (100 GiB/वर्ष) के लिए $100/वर्ष, और बिना किसी अप्रत्याशित अतिरिक्त शुल्क के वैकल्पिक $10 / 10 GiB टॉप-अप।",
    h1: "सरल मूल्य निर्धारण। केवल आवश्यकता पड़ने पर टॉप-अप करें।",
    eea_note_strong: "गैर-EEA वैश्विक उपलब्धता: ",
    eea_note_body: "मल्टी-करेंसी Stripe Checkout में US, UK (`GB`), स्विट्ज़रलैंड (`CH`), यूक्रेन (`UA`), कनाडा (`CA`), भारत और अन्य गैर-EEA वैश्विक कार्ड स्वीकार किए जाते हैं। लॉन्च के समय 30 यूरोपीय आर्थिक क्षेत्र (EEA) देशों (EU-27, आइसलैंड, लिकटेंस्टीन और नॉर्वे) के बिलिंग पते या भुगतान माध्यम से की गई खरीदारी बाहर रखी गई है और स्वतः रिफंड कर दी जाती है।",
    checkout_failed_msg: "हम अभी चेकआउट शुरू नहीं कर सके। कोई शुल्क नहीं काटा गया है। कृपया कुछ क्षण बाद पुनः प्रयास करें।",
    quote_ref_prefix: " यदि यह समस्या बनी रहे, तो कृपया ",
    quote_ref_mid: " को संदर्भ संख्या ",
    quote_ref_suffix: " बताएं।",
    annual_h2: "वार्षिक प्लान",
    per_year: " प्रति वर्ष",
    annual_ticks_before_app: [
        "8.4 GiB प्रति माह (100 GiB प्रति वर्ष) स्टोरेज कोटा",
        "सभी S3nomi स्टोरेज कोटा बाइनरी GiB में मापे जाते हैं (1 GiB = 1,073,741,824 बाइट्स ≈ 1.074 GB, अर्थात 100 GiB ≈ 107.4 GB)",
        "मासिक काउंटर हर 30 दिन में स्वतः रीसेट होता है",
        "बकेट वर्ज़निंग और मल्टीपार्ट अपलोड के साथ S3-संगत API (पाथ-स्टाइल https://s3.s3nomi.net/{bucket}/{key})",
        "शून्य-लागत सर्वर-साइड `CopyObject` और कन्वर्जेंट चंक डिडुप्लीकेशन क्रेडिट",
        "अस्थायी RAM tmpfs (`/run/s3nomi-fastspool`) में बिना कमिट किए डिलीट और त्वरित ओवरराइट पर कोटा पूरा वापस मिलता है",
        "SigV4, प्रीसाइन्ड URL, API कुंजी, या Bearer टोकन प्रमाणीकरण (100% शून्य-ईमेल, `email` फ़ील्ड के बिना / `pr1:` बिलिंग के साथ)",
    ],
    annual_app_link_label: "S3nomi ऐप",
    annual_app_after_link: " + साझा-कोर `s3nomi-cli` (`MIT OR Apache-2.0`): 3-तरफ़ा कीलेस ऑनबोर्डिंग, 3 स्थानीय वॉल्ट मोड (OS Keychain में शून्य लेखन) और 2-ऑफ़-2 `Ed25519 + ML-DSA-65` रिलीज़ सत्यापन",
    annual_ticks_after_app: [
        "डिफ़ॉल्ट आउट-ऑफ़-बैंड `QUIC` / `WebRTC Direct` P2P रीड (`< 1.2 MiB` RAM), `.s3nomi-manifest.v3` और `S3G\\x01` 2-ऑफ़-3 फ़ैमिली गार्जियन रिकवरी (ग्रैंडपेरेंट प्रीसेट)",
        "प्रति-खाता अलगाव, 151-नोड फुल-स्ट्रीम `64 KiB` Q32.32 निरीक्षण और विकेंद्रीकृत DR श्रृंखला",
    ],
    annual_fine_print: "~$8.33/माह, वार्षिक बिलिंग — कोई स्वतः ओवरएज शुल्क नहीं।",
    waiver_required_alert: "Stripe Checkout पर आगे बढ़ने से पहले कृपया नीचे दिया गया अनिवार्य गैर-EEA और तत्काल प्रोविज़निंग पुष्टिकरण बॉक्स चुनें। कोई शुल्क नहीं काटा गया है।",
    provisional_fine_print: "प्रारंभिक एक्सेस के दौरान मूल्य निर्धारण अस्थायी है। मौजूदा ग्राहकों के लिए उनकी भुगतान की गई अवधि तक वर्तमान दर सुरक्षित रहती है।",
    waiver_checkbox_label: "मैं पुष्टि करता/करती हूँ कि मैंने सेवा की शर्तें और गोपनीयता नीति पढ़ ली हैं और उनसे सहमत हूँ, यूरोपीय आर्थिक क्षेत्र (EEA) के बाहर से खरीदारी कर रहा/रही हूँ, तत्काल डिजिटल स्टोरेज प्रोविज़निंग का अनुरोध करता/करती हूँ, सहमत हूँ कि चेकआउट पर सभी बिक्री अंतिम और गैर-रिफंडेबल हैं—किसी भी वैधानिक कूलिंग-ऑफ, निकासी या रिफंड अधिकार का त्याग करते हुए—और समझता/समझती हूँ कि S3nomi के पास मेरी एन्क्रिप्शन कुंजियों की कोई प्रति नहीं है।",
    waiver_required_hint: "Stripe Checkout पर आगे बढ़ने से पहले आवश्यक।",
    tos_scrollwrap_title: "सेवा की शर्तें और गोपनीयता नीति",
    tos_scrollwrap_aria: "स्क्रॉल करने योग्य सेवा की शर्तें और गोपनीयता नीति",
    tos_scrollwrap_locked_hint: "सहमति चेकबॉक्स अनलॉक करने के लिए सेवा की शर्तों और गोपनीयता नीति के अंत तक स्क्रॉल करें।",
    tos_scrollwrap_unlocked_hint: "सेवा की शर्तें और गोपनीयता नीति स्क्रॉल हो गईं — आगे बढ़ने के लिए नीचे सहमति बॉक्स चुनें।",
    tos_scrollwrap_terms_link: "पूर्ण शर्तें",
    tos_scrollwrap_privacy_link: "गोपनीयता नीति",
    tos_scrollwrap_agree_continue_btn: "सहमत हों और आगे बढ़ें",
    idle_submit_label: "100 GiB/वर्ष (8.4 GiB/माह) प्राप्त करें — $100/वर्ष",
    submitting_label: "क्लेम टिकट तैयार किया जा रहा है…",
    fine_before_terms: "Stripe द्वारा सुरक्षित चेकआउट। वार्षिक नवीनीकरण; कभी भी रद्द करें। अधिक स्थान चाहिए? $10 में 10 GiB टॉप-अप जोड़ें। सदस्यता लेकर आप हमारी ",
    terms_label: "शर्तों",
    fine_and: " और ",
    privacy_label: "गोपनीयता नीति",
    fine_after_privacy: " से सहमत होते हैं।",
    checkout_error_waiver: "Stripe Checkout पर आगे बढ़ने से पहले कृपया ऊपर दिया गया अनिवार्य गैर-EEA और तत्काल प्रोविज़निंग पुष्टिकरण बॉक्स चुनें।",
    checkout_error_rate_limited: "आपके नेटवर्क से बहुत अधिक चेकआउट अनुरोध भेजे गए हैं। कृपया कुछ क्षण प्रतीक्षा करें और पुनः प्रयास करें।",
    checkout_error_csrf: "क्रॉस-ओरिजिन चेकआउट अनुरोध अवरुद्ध किया गया। कृपया इस पृष्ठ को पुनः लोड करें और फिर प्रयास करें।",
    checkout_error_network: "Stripe Checkout शुरू करते समय नेटवर्क त्रुटि हुई। कृपया कुछ क्षण बाद पुनः प्रयास करें।",
    ticket_region_aria: "एक-बार का क्लेम टिकट",
    ticket_h2: "अपना एक-बार का क्लेम टिकट सहेजें",
    ticket_h1: "अपना एक-बार का क्लेम टिकट सहेजें",
    ticket_page_title: "अपना एक-बार का क्लेम टिकट सहेजें — S3nomi",
    ticket_lead_standard: "चेकआउट कोई ईमेल पता एकत्र नहीं करता, इसलिए कोई रिकवरी ईमेल नहीं भेजा जा सकता — Stripe पर भुगतान करने से पहले अपना एक-बार का Welcome URL सहेजें ताकि ब्राउज़र टैब बंद होने या कुकीज़ खोने पर भी आपके क्रेडेंशियल न छूटें।",
    ticket_url_label: "एक-बार का Welcome URL (भुगतान से पहले बुकमार्क करें, कॉपी करें या डाउनलोड करें):",
    ticket_download_txt_btn: "क्लेम टिकट डाउनलोड करें (.txt)",
    ticket_copy_url_btn: "क्लेम URL कॉपी करें",
    ticket_continue_stripe_btn: "मैंने क्लेम टिकट सहेज लिया है — Stripe Checkout पर जाएं →",
    ticket_fine_note: "भुगतान के बाद अपनी एक-बार की `AWS_SECRET_ACCESS_KEY` प्रकट करने और सहेजने तक इस क्लेम URL को गोपनीय रखें।",
    topup_h2: "अधिक स्थान चाहिए? $10 / 10 GiB टॉप-अप",
    topup_per_pack: " प्रति 10 GiB टॉप-अप (1–10 पैक)",
    topup_ticks: [
        "एक ही चेकआउट में आपके वर्तमान माह के कोटे (और वार्षिक कुल) में सीधे 10–100 GiB जोड़ता है (पहले 90 दिनों में खातों पर कुल 4 टॉप-अप पैक / +40 GiB की सीमा लागू होती है; प्रीपेड/गिफ्ट कार्ड प्रति चेकआउट 2 पैक / $20 तक सीमित हैं)",
        "अप्रयुक्त टॉप-अप क्षमता समाप्त होने या वार्षिक अवधि पूरी होने तक महीने-दर-महीने आगे बढ़ती है",
        "कोई अप्रत्याशित अतिरिक्त शुल्क नहीं: आपकी सीमा पर पहुँचने पर 30-दिन के रीसेट या टॉप-अप तक अपलोड रुक जाते हैं",
    ],
    ak_label: "आपका S3 एक्सेस कुंजी ID (`AWS_ACCESS_KEY_ID`)",
    ak_hint: "अपना सक्रिय `AKIA...` एक्सेस कुंजी ID दर्ज करें।",
    sk_optional_label: "वैकल्पिक S3 सीक्रेट एक्सेस कुंजी (`AWS_SECRET_ACCESS_KEY`, कुंजी स्वामित्व सत्यापित करने हेतु)",
    sk_optional_hint: "वैकल्पिक 40-अक्षर की सीक्रेट कुंजी",
    secret_show_btn: "दिखाएँ",
    secret_hide_btn: "छिपाएँ",
    secret_show_aria: "सीक्रेट कुंजी दिखाएँ",
    secret_hide_aria: "सीक्रेट कुंजी छिपाएँ",
    qty_label: "टॉप-अप आकार (10 GiB पैक)",
    topup_submitting_label: "Stripe पर रीडायरेक्ट किया जा रहा है…",
    topup_err_waiver_required: "टॉप-अप खरीदने से पहले कृपया नीचे दिया गया अनिवार्य गैर-EEA और तत्काल प्रोविज़निंग पुष्टिकरण बॉक्स चुनें। कोई शुल्क नहीं काटा गया है।",
    topup_err_invalid_key: "टॉप-अप खरीदने से पहले कृपया एक मान्य और सक्रिय S3 एक्सेस कुंजी ID (`AKIA...`) दर्ज करें। नीचे वर्तनी जांचें (या यदि अभी खाता नहीं है तो ऊपर वार्षिक प्लान की सदस्यता लें)। कोई शुल्क नहीं काटा गया है।",
    topup_err_secret_mismatch_prefix: "आपके द्वारा दर्ज की गई वैकल्पिक `AWS_SECRET_ACCESS_KEY` ",
    topup_err_secret_mismatch_fallback_target: "आपके `AWS_ACCESS_KEY_ID`",
    topup_err_secret_mismatch_suffix: " से मेल नहीं खाती। अपनी सीक्रेट कुंजी सावधानी से फिर दर्ज करें, या केवल `AWS_ACCESS_KEY_ID` से टॉप-अप करने के लिए वैकल्पिक सीक्रेट फ़ील्ड खाली छोड़ दें। कोई शुल्क नहीं काटा गया है।",
    topup_err_expired_before_link: "इस खाते की वार्षिक सदस्यता समाप्त हो चुकी है — स्टोरेज टॉप-अप के लिए सक्रिय वार्षिक अवधि आवश्यक है। पहले नीचे ",
    topup_err_expired_link: "सदस्यता और बिलिंग प्रबंधित करें",
    topup_err_expired_after_link: " में अपना कार्ड नवीनीकृत या अपडेट करें। कोई शुल्क नहीं काटा गया है।",
    topup_err_deactivated: "यह S3 एक्सेस कुंजी ID (`AKIA...`) रद्द या रोटेट कर दी गई है। कृपया नीचे अपनी सक्रिय नई `AWS_ACCESS_KEY_ID` दर्ज करें। कोई शुल्क नहीं काटा गया है।",
    topup_err_inactive_before_link: "यह S3 कुंजी या सदस्यता वर्तमान में निष्क्रिय है। यदि आपकी वार्षिक सदस्यता समाप्त हो गई है या भुगतान बकाया है, तो नीचे ",
    topup_err_inactive_link: "सदस्यता और बिलिंग प्रबंधित करें",
    topup_err_inactive_after_link: " में अपना कार्ड नवीनीकृत या अपडेट करें; यदि आपने हाल ही में अपनी S3 कुंजियाँ रोटेट की हैं, तो इसके बजाय अपनी नई `AKIA...` कुंजी दर्ज करें। कोई शुल्क नहीं काटा गया है।",
    topup_err_invalid_quantity: "कृपया 1 (+10 GiB) से 10 (+100 GiB) के बीच टॉप-अप पैक चुनें। कोई शुल्क नहीं काटा गया है।",
    topup_err_unavailable: "हम अभी टॉप-अप चेकआउट शुरू नहीं कर सके। कोई शुल्क नहीं काटा गया है — आपका एक्सेस कुंजी ID नीचे सुरक्षित है ताकि आप कुछ क्षण बाद पुनः प्रयास कर सकें।",
    renew_err_waiver_required: "पास नवीनीकृत करने से पहले कृपया नीचे दिया गया अनिवार्य गैर-EEA और तत्काल प्रावधान पुष्टि बॉक्स चुनें। कोई शुल्क नहीं काटा गया है।",
    renew_err_invalid_credentials: "पास नवीनीकरण के लिए हम उस S3 एक्सेस कुंजी ID (`AKIA...`) और सीक्रेट कुंजी (`AWS_SECRET_ACCESS_KEY`) जोड़ी को सत्यापित नहीं कर सके। दोनों मान सावधानी से जांचें और सुनिश्चित करें कि कुंजी व खाता नवीनीकरण के योग्य हैं। कोई शुल्क नहीं काटा गया है।",
    renew_err_rate_limited: "इस पते या कुंजी से बहुत अधिक नवीनीकरण प्रयास किए गए हैं। कृपया कुछ क्षण प्रतीक्षा करें और पुनः प्रयास करें। कोई शुल्क नहीं काटा गया है।",
    renew_err_unavailable: "हम अभी पास नवीनीकरण चेकआउट शुरू नहीं कर सके। कोई शुल्क नहीं काटा गया है — आपका एक्सेस कुंजी ID नीचे सुरक्षित है ताकि आप कुछ क्षण बाद पुनः प्रयास कर सकें।",
    guard_renew_auth_h1: "नवीनीकरण क्रेडेंशियल सत्यापित नहीं हो सके",
    guard_topup_cap_h1: "टॉप-अप सीमा पूरी हुई",
    manage_h2: "अपना S3nomi खाता प्रबंधित करें",
    manage_lead: "लाइव कोटा मीटर और सूचनाएँ देखें, Stripe बिलिंग पोर्टल खोलें, या अपनी S3 कुंजियाँ रोटेट करें।",
    billing_h3: "मौजूदा ग्राहक हैं? बिलिंग प्रबंधित करें या रद्द करें",
    billing_body: "ऑटो-नवीनीकरण रद्द करने (आपकी भुगतान की गई 365-दिन की अवधि के अंत तक पूर्ण स्टोरेज एक्सेस रखते हुए), दूसरे वर्ष के नवीनीकरण से पहले समाप्त होने वाला कार्ड अपडेट करने, या चालान और टैक्स रसीदें डाउनलोड करने के लिए एकल-उपयोग Stripe बिलिंग पोर्टल सत्र खोलें।",
    ak_required_label: "आपका S3 एक्सेस कुंजी ID (`AWS_ACCESS_KEY_ID`)",
    sk_required_label: "आपकी S3 सीक्रेट एक्सेस कुंजी (`AWS_SECRET_ACCESS_KEY`, खाता स्वामित्व सत्यापन हेतु आवश्यक)",
    open_billing_btn: "Stripe बिलिंग पोर्टल खोलें",
    opening_billing_btn: "बिलिंग पोर्टल खोला जा रहा है…",
    billing_zero_email_notice: "चूँकि S3nomi ग्राहकों का कोई ईमेल पता संग्रहीत नहीं करता, Stripe बिलिंग पोर्टल खोलने के लिए सक्रिय `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` दोनों आवश्यक हैं — ईमेल द्वारा खातों को खोजा, सत्यापित या रद्द नहीं किया जा सकता। अपनी `.s3nomi-kit` रिकवरी किट या `s3nomi-credentials.env` का सुरक्षित बैकअप रखें।",
    billing_err_invalid_creds: "उन S3 क्रेडेंशियल्स को सत्यापित नहीं किया जा सका। आपका Stripe बिलिंग पोर्टल खोलने के लिए सक्रिय `AWS_ACCESS_KEY_ID` (`AKIA...`) और उससे मेल खाती `AWS_SECRET_ACCESS_KEY` दोनों आवश्यक हैं।",
    billing_err_inactive: "इस S3 खाते की सदस्यता वर्तमान में निष्क्रिय या समाप्त हो चुकी है, इसलिए इस कुंजी के लिए Stripe बिलिंग पोर्टल बंद है। अपनी स्थिति देखने या अपना 64 MiB `LapsedNaturalExpiry` रिकवरी मैनिफ़ेस्ट निर्यात करने के लिए ऊपर अपने `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` के साथ खाता स्थिति और नोटिस जांचें का उपयोग करें।",
    billing_err_no_customer: "इस एक्सेस कुंजी से कोई होस्टेड Stripe ग्राहक रिकॉर्ड जुड़ा नहीं है। एक-बार के अतिथि प्रीपेड पास में रद्द या प्रबंधित करने के लिए कोई आवर्ती सदस्यता नहीं होती — इसके बजाय स्वयं-सेवा का उपयोग करें:",
    billing_err_no_customer_status_link: "खाता स्थिति जांचें",
    billing_err_no_customer_renew_link: "पास नवीनीकृत करें",
    billing_err_no_customer_topup_link: "टॉप-अप जोड़ें",
    billing_err_rate_limited: "इस पते या कुंजी से बिलिंग पोर्टल के बहुत अधिक प्रयास किए गए हैं। कृपया कुछ क्षण प्रतीक्षा करें और पुनः प्रयास करें।",
    billing_err_unavailable: "हम अभी Stripe बिलिंग पोर्टल नहीं खोल सके। कृपया कुछ क्षण बाद पुनः प्रयास करें।",
    status_h3: "खाता स्थिति, उपयोग और वैधानिक सूचनाएँ जांचें",
    status_body: "लाइव स्टोरेज, इनग्रेस, इग्रेस और 64 MiB मैनिफ़ेस्ट-बचाव कोटा, UTC समाप्ति व रीसेट तिथियाँ, और अपठित वैधानिक या DMCA सूचनाएँ देखने के लिए अपने `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` से रीड-ओनली प्रमाणीकरण करें — बिना ईमेल वाले समाप्त खातों पर भी।",
    status_sk_label: "आपकी S3 सीक्रेट एक्सेस कुंजी (`AWS_SECRET_ACCESS_KEY`, रीड-ओनली प्रमाणीकरण)",
    status_sk_placeholder: "40-अक्षर की सीक्रेट कुंजी",
    check_status_btn: "खाता स्थिति और सूचनाएँ जांचें",
    checking_status_btn: "खाता स्थिति जांची जा रही है…",
    status_err_invalid_creds: "उन S3 क्रेडेंशियल्स को सत्यापित नहीं किया जा सका। खाता स्थिति जांचने के लिए `AWS_ACCESS_KEY_ID` (`AKIA...`) और मेल खाती `AWS_SECRET_ACCESS_KEY` दोनों आवश्यक हैं।",
    status_err_rate_limited: "इस पते या कुंजी से खाता स्थिति जांच के बहुत अधिक प्रयास किए गए हैं। कृपया कुछ क्षण प्रतीक्षा करें और पुनः प्रयास करें।",
    status_err_invalid_request: "दोहरे या अमान्य पैरामीटर अस्वीकार कर दिए गए। कृपया यह फ़ॉर्म सीधे सबमिट करें।",
    status_err_unavailable: "खाता स्थिति जांच अस्थायी रूप से अनुपलब्ध है। कृपया कुछ क्षण बाद पुनः प्रयास करें।",
    status_err_network: "खाता स्थिति जांचते समय नेटवर्क कनेक्शन टूट गया। कृपया पुनः प्रयास करें।",
    status_err_csrf: "समान-मूल सुरक्षा जांच विफल रही। कृपया सीधे S3nomi पर इस पृष्ठ को पुनः लोड करें और पुनः प्रयास करें।",
    status_page_title: "आपके S3nomi खाते की स्थिति — S3nomi",
    status_page_h1: "आपके S3nomi खाते की स्थिति",
    status_summary_h3: "खाता सारांश",
    status_field_status: "खाता स्थिति",
    status_field_ak: "AWS_ACCESS_KEY_ID",
    status_field_tid: "Tenant ID (v3 वॉल्ट सॉल्ट)",
    status_field_bucket: "डिफ़ॉल्ट बकेट",
    status_field_expires: "सदस्यता समाप्ति (UTC)",
    status_field_reset: "अगला मासिक कोटा रीसेट (UTC)",
    status_not_reported: "रिपोर्ट नहीं किया गया",
    status_meters_h3: "स्टोरेज, बैंडविड्थ और मैनिफ़ेस्ट बचाव कोटा",
    meter_label_monthly: "मासिक स्टोरेज",
    meter_label_annual: "वार्षिक स्टोरेज",
    meter_label_ingress: "वार्षिक इनग्रेस (3×)",
    meter_label_egress: "वार्षिक इग्रेस (10×)",
    meter_label_rescue: "मैनिफ़ेस्ट बचाव रिज़र्व",
    rescue_region_aria: "64 MiB सॉवरेन मैनिफ़ेस्ट बचाव निर्देश",
    rescue_h3: "64 MiB रीड-ओनली मैनिफ़ेस्ट बचाव उपलब्ध (`LapsedNaturalExpiry`)",
    rescue_body: "आपकी सदस्यता स्वाभाविक रूप से समाप्त हो गई है (`LapsedNaturalExpiry`)। नए अपलोड और सामान्य `GetObject` डाउनलोड रुके हुए हैं, लेकिन `PaymentRevoked` (चार्जबैक/रिफंड) या `SuspendedAbuse` के विपरीत, आउट-ऑफ़-बैंड Autonomi P2P रिकवरी के लिए आपके खाते में प्रति माह 64 MiB का सुरक्षित रीड-ओनली `GET /_s3nomi/manifest/{bucket}` रिज़र्व बना रहता है:",
    rescue_cmd_aria: "रीड-ओनली मैनिफ़ेस्ट बचाव निर्यात कमांड",
    rescue_fine_before: "stdin (`-H @-`) के माध्यम से क्रेडेंशियल पास करें ताकि आपका सीक्रेट कभी प्रोसेस सूची में न दिखे, फिर `s3nomi-manifest.json` को ",
    rescue_fine_app_link: "s3nomi_app / s3nomi-cli",
    rescue_fine_mid: " में खोलें या ",
    rescue_fine_docs_link: "आउट-ऑफ़-बैंड P2P गाइड",
    rescue_fine_after: " का पालन करें।",
    inactive_payment_revoked_before_email: "`PaymentRevoked` (चार्जबैक या रिफंड) के तहत खाता अक्षम किया गया है। `LapsedNaturalExpiry` के विपरीत, 64 MiB `/_s3nomi/manifest` बचाव एंडपॉइंट सहित सभी गेटवे एंडपॉइंट अवरुद्ध हैं। पहले से निर्यात किए गए स्थानीय `.s3nomi-manifest.v3` स्नैपशॉट अभी भी सीधे Autonomi पर काम करते हैं; बिलिंग समाधान के लिए ",
    inactive_payment_revoked_after_email: " पर ईमेल करें।",
    inactive_suspended_abuse: "`SuspendedAbuse` (स्वीकार्य उपयोग या 3-स्ट्राइक DMCA पुनरावृत्ति उल्लंघन प्रवर्तन) के तहत खाता समाप्त किया गया है। `LapsedNaturalExpiry` के विपरीत, 64 MiB `/_s3nomi/manifest` बचाव एंडपॉइंट सहित सभी गेटवे एंडपॉइंट अवरुद्ध हैं।",
    inactive_generic: "यह खाता वर्तमान में निष्क्रिय है। सॉवरेन 64 MiB रीड-ओनली `/_s3nomi/manifest` गेटवे बचाव केवल `LapsedNaturalExpiry` समाप्ति के लिए सुरक्षित है (`PaymentRevoked` या `SuspendedAbuse` के लिए नहीं)।",
    notices_empty: "कोई लंबित वैधानिक या खाता सूचना नहीं है।",
    notice_ack: "स्वीकृत",
    notice_unread: "अपठित",
    notice_id_label: "सूचना ID",
    notice_issued_label: "जारी तिथि (UTC)",
    notice_bucket_label: "बकेट",
    notice_reason_label: "कारण कोड",
    notice_restore_label: "पुनर्स्थापना के लिए पात्र (UTC के बाद)",
    dmca_opsec_before_link: "OpSec चेतावनी (`17 U.S.C. § 512(g)(3)`): DMCA प्रति-सूचना (counter-notification) सबमिट करने के लिए शिकायतकर्ता पक्ष को आपका पूरा कानूनी नाम, भौतिक पता, फ़ोन नंबर और संघीय जिला न्यायालय क्षेत्राधिकार की सहमति प्रकट करना आवश्यक है — भले ही इस खाते में कोई ईमेल पता दर्ज न हो। देखें ",
    dmca_opsec_link: "शर्तें §9.3",
    dmca_opsec_after_link: "।",
    status_hide_btn: "अन्य कुंजी जांचें / स्थिति छिपाएं",
    status_return_btn: "खाता प्रबंधन पर लौटें",
    rotate_h3: "कुंजी उजागर होने का संदेह है? S3 क्रेडेंशियल रोटेट करें",
    rotate_body: "अपनी वर्तमान `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` को तुरंत रद्द करें और अपने मौजूदा `Tenant ID` और बकेट पर नई S3 कुंजी जोड़ी बनाएं — बिना पुनः एन्क्रिप्ट किए या संग्रहीत वॉल्ट ऑब्जेक्ट्स को प्रभावित किए।",
    rotate_current_ak_label: "वर्तमान S3 एक्सेस कुंजी ID (`AWS_ACCESS_KEY_ID`)",
    rotate_current_sk_label: "वर्तमान S3 सीक्रेट एक्सेस कुंजी (`AWS_SECRET_ACCESS_KEY`)",
    rotate_current_sk_placeholder: "वर्तमान 40-अक्षर की सीक्रेट कुंजी",
    rotate_warning: "मैं समझता/समझती हूँ कि मेरी वर्तमान `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` तुरंत और स्थायी रूप से रद्द कर दी जाएंगी।",
    confirm_rotate_checkbox: "मैं समझता/समझती हूँ कि मेरी वर्तमान `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` तुरंत और स्थायी रूप से रद्द कर दी जाएंगी।",
    rotate_btn: "रोटेट करें और नई सीक्रेट कुंजी दिखाएं",
    rotating_btn: "क्रेडेंशियल रोटेट किए जा रहे हैं…",
    rotate_download_btn: "रोटेट करें और s3nomi-credentials.env डाउनलोड करें",
    rotate_zero_email_fine: "क्या आपने क्लेम करने से पहले अपनी एक-बार की Welcome कुंजी छोड़ दी? 30 दिनों के भीतर अपना सहेजा गया `/welcome?session_id=cs_...` क्लेम टिकट URL फिर से खोलें। एक बार क्लेम होने के बाद, S3nomi आपकी `AWS_SECRET_ACCESS_KEY` को स्थायी रूप से मिटा देता है और शून्य ग्राहक ईमेल पते संग्रहीत करता है, इसलिए खोई हुई सीक्रेट कुंजियाँ — आपकी ज़ीरो-नॉलेज वॉल्ट कुंजी या पासफ़्रेज़ की तरह — ईमेल द्वारा पुनर्प्राप्त या रीसेट नहीं की जा सकतीं।",
    rotate_err_confirm_required: "अपनी S3 क्रेडेंशियल्स रोटेट करने से पहले कृपया रद्दीकरण पुष्टिकरण बॉक्स चुनें। आपकी मौजूदा कुंजी नहीं बदली गई।",
    rotate_err_invalid_creds: "आपकी वर्तमान `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` सत्यापित नहीं हो सकीं। आपकी मौजूदा कुंजी रद्द नहीं की गई है।",
    rotate_err_inactive_account: "इस S3 खाते की सदस्यता वर्तमान में निष्क्रिय या समाप्त है। पहले ऊपर बिलिंग पोर्टल में भुगतान विधि नवीनीकृत या अपडेट करें।",
    rotate_err_rate_limited: "कुंजी रोटेशन अस्थायी रूप से दर-सीमित है (हालिया रोटेशन के बाद प्रति-खाता 300-सेकंड कूलडाउन)। कृपया कुछ मिनट प्रतीक्षा करें और पुनः प्रयास करें — आपकी मौजूदा कुंजी रद्द नहीं की गई है।",
    rotate_err_csrf: "समान-मूल सुरक्षा जांच विफल रही। कृपया सीधे S3nomi पर इस पृष्ठ को पुनः लोड करें और पुनः प्रयास करें।",
    rotate_err_network: "S3nomi से संपर्क करते समय नेटवर्क कनेक्शन टूट गया। पुनः प्रयास करने से पहले जांचें कि क्या आपकी वर्तमान कुंजी अभी भी प्रमाणित होती है।",
    rotate_err_unavailable: "स्व-सेवा कुंजी रोटेशन अस्थायी रूप से अनुपलब्ध है — आपकी मौजूदा कुंजी रद्द नहीं की गई है। कृपया कुछ देर बाद पुनः प्रयास करें या सहायता से संपर्क करें।",
    rotate_err_unavailable_before_email: "स्व-सेवा कुंजी रोटेशन अस्थायी रूप से अनुपलब्ध है — आपकी मौजूदा कुंजी रद्द नहीं की गई है। इस अस्थायी व्यवधान की सूचना देने के लिए कृपया ",
    rotate_err_unavailable_quote_ref: " पर संदर्भ संख्या ",
    rotate_err_unavailable_after_email: " लिखकर ईमेल करें।",
    rotated_page_title: "आपके रोटेट किए गए S3nomi क्रेडेंशियल — S3nomi",
    rotated_h1: "आपके रोटेट किए गए S3nomi क्रेडेंशियल",
    rotated_card_h2: "प्रतिस्थापन S3 एक्सेस कुंजियाँ",
    rotated_new_ak_label: "नया AWS_ACCESS_KEY_ID",
    rotated_new_sk_label: "नई AWS_SECRET_ACCESS_KEY",
    rotated_old_ak_label: "रद्द की गई पिछली कुंजी",
    rotated_bucket_label: "डिफ़ॉल्ट बकेट",
    rotated_endpoint_label: "S3 एंडपॉइंट URL",
    rotated_region_label: "S3 क्षेत्र",
    rotated_tid_label: "Tenant ID (अपरिवर्तित)",
    rotated_unchanged_note: "आपका `Tenant ID`, मास्टर पासफ़्रेज़, बकेट, कोटा और संग्रहीत एन्क्रिप्टेड ऑब्जेक्ट्स अपरिवर्तित हैं — बस `s3nomi_app` (कनेक्शन और वॉल्ट) या अपने CLI वातावरण में `AWS Access Key ID` और `AWS Secret Access Key` अपडेट करें। `s3nomi_app` और साझा-कोर `s3nomi-cli` (`audit-web`, `self-verify`) दोनों डिफ़ॉल्ट रूप से मूल रूप में पाथ-स्टाइल का उपयोग करते हैं और आपके अपारदर्शी `sn-<16-char-base32>` बकेट के साथ शून्य GUI/CLI पाथ टकराव वाली प्रीफ़िक्स-संरक्षित SIV पाथ एन्क्रिप्शन साझा करते हैं; `https://s3.s3nomi.net` के साथ बाहरी S3 टूल के लिए स्पष्ट पाथ-स्टाइल सेट करें (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`) और `rclone crypt` (`filename_encryption = standard` EME) व वैकल्पिक `--require-opaque-keys` जोड़ें।",
    rotated_cli_h3: "अद्यतन AWS CLI वातावरण",
    rotated_cli_aria: "अद्यतन AWS CLI वातावरण चर",
    rotated_download_env_btn: "s3nomi-credentials.env डाउनलोड करें",
    rotated_copy_env_btn: ".env एक्सपोर्ट कॉपी करें",
    rotated_copy_cli_btn: "CLI कमांड कॉपी करें",
    rotated_dl_ok: "s3nomi-credentials.env डाउनलोड हो गई (अनुमतियाँ 0600 रखें)।",
    rotated_dl_blocked: "ब्राउज़र ने स्वचालित डाउनलोड अवरुद्ध किया — इसके बजाय \".env एक्सपोर्ट कॉपी करें\" का उपयोग करें।",
    rotated_confirm_saved_label: "मैंने अपनी नई एक-बार की `AWS_SECRET_ACCESS_KEY` को अपने पासवर्ड मैनेजर या `.env` फ़ाइल में सहेज लिया है।",
    rotated_leave_summary: "मैंने अपनी नई AWS_SECRET_ACCESS_KEY सहेज ली है…",
    rotated_leave_fine: "इस पृष्ठ को छोड़ने से आपका एक-बार का सीक्रेट दृश्य स्थायी रूप से बंद हो जाएगा।",
    rotated_return_pricing_btn: "मूल्य निर्धारण पर लौटें",
    rotated_app_h2: "S3nomi ऐप अपडेट करना (डेस्कटॉप, मोबाइल और वेब)",
    rotated_app_download_btn: "S3nomi ऐप डाउनलोड करें (नया टैब)",
    rotated_app_webvault_btn: "वेब वॉल्ट लॉन्च करें (नया टैब)",
    rotate_download_kit_btn: "रोटेट करें और s3nomi-rotation-kit.s3nomi-kit डाउनलोड करें",
    rotated_kit_h3: "1-क्लिक ऐप रोटेशन किट (`.s3nomi-kit` / टोकन / QR)",
    rotated_kit_body: "`s3nomi_app` में आपकी मौजूदा `Vault Key` / मास्टर पासफ़्रेज़ और बकेट को बदले बिना केवल `AWS_ACCESS_KEY_ID` और `AWS_SECRET_ACCESS_KEY` (`m: rotate`, बिना `vk`) को अपडेट करता है।",
    rotated_download_kit_btn: "s3nomi-rotation-kit.s3nomi-kit डाउनलोड करें",
    rotated_copy_token_btn: "रोटेशन सेटअप टोकन कॉपी करें",
    rotated_copy_token_aria: "s3nomi-kit-v1 रोटेशन सेटअप टोकन कॉपी करें",
    rotated_show_qr_btn: "पेयरिंग QR कोड दिखाएं",
    rotated_hide_qr_btn: "पेयरिंग QR कोड छिपाएं",
    rotated_qr_title: "S3nomi कुंजी रोटेशन पेयरिंग QR कोड",
    rotated_qr_caption: "अपनी एन्क्रिप्शन कुंजियों को बदले बिना रोटेट किए गए S3 क्रेडेंशियल लागू करने के लिए `s3nomi_app` में यह `s3nomi://claim/v1#...` QR कोड स्कैन करें।",
    rotated_kit_dl_ok: "s3nomi-rotation-kit.s3nomi-kit डाउनलोड हो गई (अनुमतियाँ 0600 रखें)।",
    rotated_kit_dl_blocked: "ब्राउज़र ने स्वचालित डाउनलोड अवरुद्ध किया — इसके बजाय \"रोटेशन सेटअप टोकन कॉपी करें\" का उपयोग करें।",
    rotated_kit_pre_aria: "s3nomi-kit-v1 रोटेशन सेटअप टोकन",
    guard_page_title: "चेकआउट सुरक्षा जांच — S3nomi",
    guard_return_btn: "मूल्य निर्धारण पर लौटें",
    guard_csrf_checkout_h1: "क्रॉस-ओरिजिन चेकआउट अवरुद्ध",
    guard_csrf_checkout_msg: "सुरक्षा के लिए, चेकआउट सत्र सीधे S3nomi वेबसाइट से ही शुरू किए जाने चाहिए।",
    guard_rate_checkout_h1: "बहुत अधिक चेकआउट प्रयास",
    guard_invalid_checkout_h1: "अमान्य चेकआउट अनुरोध",
    guard_invalid_utf8_msg: "चेकआउट फ़ॉर्म डेटा मान्य UTF-8 होना चाहिए।",
    guard_waiver_h1: "गैर-EEA और तत्काल प्रोविज़निंग पुष्टि आवश्यक",
    guard_csrf_ticket_h1: "क्रॉस-ओरिजिन क्लेम टिकट अनुरोध अवरुद्ध",
    guard_csrf_ticket_msg: "सुरक्षा के लिए, चेकआउट क्लेम टिकट सीधे S3nomi से ही डाउनलोड किए जाने चाहिए।",
    guard_rate_ticket_h1: "बहुत अधिक अनुरोध",
    guard_invalid_ticket_h1: "अमान्य क्लेम टिकट अनुरोध",
    guard_missing_sid_ticket_h1: "चेकआउट सत्र ID अनुपस्थित",
    guard_missing_sid_ticket_msg: "क्लेम टिकट डाउनलोड करने के लिए चेकआउट सत्र ID आवश्यक है।",
    guard_dup_sid_ticket_msg: "दोहराया गया या अमान्य `session_id` पैरामीटर।",
    guard_not_found_ticket_h1: "क्लेम टिकट नहीं मिला",
    guard_not_found_ticket_msg: "यह चेकआउट सत्र इस सर्वर द्वारा जारी नहीं किया गया था या सक्रिय ट्रैकिंग से समाप्त हो गया है।",
    guard_csrf_topup_h1: "क्रॉस-ओरिजिन टॉप-अप अवरुद्ध",
    guard_csrf_topup_msg: "सुरक्षा के लिए, स्टोरेज टॉप-अप चेकआउट सीधे S3nomi मूल्य निर्धारण पृष्ठ से ही सबमिट किए जाने चाहिए।",
    guard_rate_topup_h1: "बहुत अधिक टॉप-अप प्रयास",
    guard_csrf_billing_h1: "क्रॉस-ओरिजिन बिलिंग अनुरोध अवरुद्ध",
    guard_csrf_billing_msg: "सुरक्षा के लिए, Stripe बिलिंग पोर्टल सत्र सीधे S3nomi वेबसाइट से ही शुरू किए जाने चाहिए।",
    guard_rate_billing_h1: "बिलिंग पोर्टल के बहुत अधिक प्रयास",
    guard_csrf_rotate_h1: "क्रॉस-ओरिजिन क्रेडेंशियल रोटेशन अवरुद्ध",
    guard_csrf_rotate_msg: "सुरक्षा के लिए, S3 क्रेडेंशियल रोटेशन सीधे S3nomi वेबसाइट से ही सबमिट किया जाना चाहिए।",
    guard_rate_rotate_h1: "क्रेडेंशियल रोटेशन के बहुत अधिक प्रयास",
    guard_csrf_status_h1: "क्रॉस-ओरिजिन खाता स्थिति अनुरोध अवरुद्ध",
    guard_csrf_status_msg: "सुरक्षा के लिए, S3 खाता स्थिति अनुरोध सीधे S3nomi वेबसाइट से ही सबमिट किए जाने चाहिए।",
    guard_rate_status_h1: "खाता स्थिति जांच के बहुत अधिक प्रयास",
    guard_invalid_status_h1: "अमान्य खाता स्थिति अनुरोध",
    guard_dup_status_msg: "दोहरे या अमान्य फ़ॉर्म पैरामीटर सबमिट किए गए थे।",
    guard_invalid_topup_h1: "अमान्य टॉप-अप अनुरोध",
    guard_invalid_billing_h1: "अमान्य बिलिंग पोर्टल अनुरोध",
    guard_invalid_rotate_h1: "अमान्य कुंजी रोटेशन अनुरोध",
    guard_dup_form_msg: "दोहरे या अमान्य फ़ॉर्म पैरामीटर सबमिट किए गए थे।",
    beta_paused_banner_strong: "क्लोज्ड-बीटा साइनअप अस्थायी विराम: ",
    beta_paused_banner_body: "वर्तमान बीटा क्षमता पूरी होने के कारण नए वार्षिक खाता चेकआउट अस्थायी रूप से रोके गए हैं। मौजूदा बीटा ग्राहक अभी भी नीचे 10 GiB टॉप-अप जोड़ सकते हैं, Stripe बिलिंग पोर्टल खोल सकते हैं, खाता स्थिति जांच सकते हैं, S3 कुंजियाँ रोटेट कर सकते हैं, और `/welcome` क्रेडेंशियल क्लेम कर सकते हैं।",
    beta_paused_submit_label: "नए बीटा साइनअप अस्थायी रूप से रुके हैं",
    beta_invite_label: "बीटा आमंत्रण कोड",
    beta_invite_placeholder: "बीटा आमंत्रण कोड दर्ज करें",
    beta_invite_hint: "क्लोज्ड बीटा वर्तमान में केवल आमंत्रण-आधारित है। Stripe Checkout पर आगे बढ़ने के लिए अपना बीटा आमंत्रण कोड दर्ज करें।",
    checkout_error_invalid_invite: "अमान्य या अनुपस्थित बीटा आमंत्रण कोड। कृपया अपना आमंत्रण कोड जांचें और पुनः प्रयास करें। कोई शुल्क नहीं काटा गया है।",
    checkout_error_paused: "वर्तमान बीटा क्षमता पूरी होने के कारण नए खाता चेकआउट अस्थायी रूप से रोके गए हैं। मौजूदा ग्राहक अभी भी नीचे 10 GiB टॉप-अप खरीद सकते हैं और बिलिंग प्रबंधित कर सकते हैं।",
    guard_paused_checkout_h1: "नए बीटा साइनअप अस्थायी रूप से रुके हैं",
    guard_invalid_invite_h1: "बीटा आमंत्रण कोड आवश्यक है",
    clickwrap_summary: "प्लेनटेक्स्ट अपलोड अस्वीकार किए जाते हैं (HTTP 403 — क्लाइंट-साइड एन्क्रिप्शन अनिवार्य)। s3nomi LLC खोई हुई Vault Key या 24-शब्द वाक्यांश पुनर्प्राप्त नहीं कर सकता। चेकआउट पर सभी खरीद अंतिम और गैर-रिफंडेबल हैं (स्वचालित EEA बहिष्करण रिफंड या कानून द्वारा आवश्यक मामलों को छोड़कर)।",
    pass_h2: "1-वर्षीय प्रीपेड पास (100 GiB)",
    pass_lead: "एक-बारगी भुगतान (`mode: \"payment\"`), कोई ऑटो-रिन्यू नहीं, और रिटेल Visa/Mastercard गिफ्ट कार्ड के साथ संगत।",
    pass_submit_label: "1-वर्षीय प्रीपेड पास खरीदें (100 GiB) — $100",
    starter_h2: "6-माह का स्टार्टर पास (40 GiB)",
    starter_lead: "एक-बारगी भुगतान (`mode: \"payment\"`), 180 दिनों में 40 GiB (6.7 GiB/30-दिन चक्र), कोई ऑटो-रिन्यू नहीं — $50 गिफ्ट कार्ड के लिए उपयुक्त।",
    starter_per_6mo: "/ 6 माह",
    starter_submit_label: "6-माह स्टार्टर पास खरीदें (40 GiB) — $40",
    renew_h2: "प्रीपेड पास नवीनीकृत करें",
    renew_lead: "नए कार्ड या गिफ्ट कार्ड से अपनी मौजूदा Tenant ID और बकेट को 365 दिनों ($100 / 100 GiB) या 180 दिनों ($40 / 40 GiB) के लिए बढ़ाएँ — बिना कुंजी रोटेशन या डेटा माइग्रेशन के।",
    renew_plan_label: "नवीनीकरण पास अवधि",
    renew_plan_annual_opt: "1-वर्षीय पास — 100 GiB / 365 दिन ($100)",
    renew_plan_starter_opt: "6-माह स्टार्टर पास — 40 GiB / 180 दिन ($40)",
    renew_submit_label: "मौजूदा पास नवीनीकृत करें",
    prepaid_topup_cap_note: "प्रीपेड/गिफ्ट कार्ड प्रति लेनदेन अधिकतम 2 टॉप-अप पैक ($20 / 20 GiB) तक सीमित हैं।",
    toc_nav_aria: "अनुभाग पर जाएँ",
    toc_plans: "स्टोरेज प्लान",
    toc_topup: "टॉप-अप ($10 / 10 GiB)",
    toc_renew: "पास नवीनीकृत करें",
    toc_manage: "खाता स्थिति और कुंजियाँ",
    shared_features_h3: "हर प्लान में शामिल",
    toc_payment_privacy: "Stripe IP और VPN गाइड",
    stripe_privacy_heading: "Stripe IP लॉगिंग, Radar टेलीमेट्री और VPN गोपनीयता गाइड",
    stripe_privacy_lead: "जहाँ S3nomi शून्य ईमेल व शून्य स्थायी IP लॉग रखता है और केवल शर्तें स्वीकार करने के बाद रूट-स्कोप्ड CSP के अंतर्गत Stripe लोड करता है, वहीं Stripe, Inc. ज़ीरो-IP नहीं है। `js.stripe.com`, `api.stripe.com`, `hooks.stripe.com`, `m.stripe.network`, या `checkout.stripe.com` लोड करते ही Stripe आपका IPv4/IPv6, TLS/ब्राउज़र/डिवाइस एंटी-फ्रॉड फ़िंगरप्रिंट (`m.stripe.network` / Stripe Radar), कार्ड BIN/अंतिम-4 अंक और टाइमस्टैम्प लॉग व संरक्षित करता है, जो अमेरिकी कानूनी प्रक्रिया (`18 U.S.C. § 2703`, FinCEN, समन) के अधीन हैं। यदि Stripe से अपना असली IP छिपाना ज़रूरी है, तो घरेलू Wi-Fi या मोबाइल डेटा पर वापस न जाएँ। बिना-3DS प्रीपेड कार्ड पर पब्लिक Tor एग्जिट अक्सर Radar अस्वीकृति ट्रिगर करते हैं; पहले विश्वसनीय नो-लॉग VPN से जुड़ें:",
    stripe_privacy_vpns: [
        "Obscura VPN — टू-हॉप ज़ीरो-नॉलेज ब्लाइंड रूटिंग (Obscura एंट्री + Mullvad WireGuard एग्जिट)।",
        "Mullvad VPN — बिना ईमेल 16-अंकीय खाता (नकद/Monero/वाउचर), ऑडिटेड नो-लॉग RAM-only सर्वर।",
        "IVPN — बिना ईमेल `i-...` खाता (नकद/Monero), ऑडिटेड नो-लॉग और Multi-Hop WireGuard।",
        "Proton VPN — स्विस ऑडिटेड नो-लॉग, Secure Core टू-हॉप और साफ़ IP पूल।",
    ],
    stripe_privacy_cross_border: "अमेरिकी मर्चेंट क्रॉस-बॉर्डर BIN नियम (`s3nomi LLC`, `Bremerton, WA, USA`): अमेरिकी रिटेल गिफ्ट कार्ड ('Valid Only in the US' / केवल अमेरिका में मान्य) के लिए यूएस VPN एग्जिट चुनें (अपंजीकृत कार्ड पर ज़िप कोड छोड़ें विकल्प चुनें)। अमेरिका के बाहर के केवल-घरेलू गिफ्ट कार्ड अक्सर अमेरिकी क्रॉस-बॉर्डर शुल्क पर अस्वीकार हो जाते हैं—अंतरराष्ट्रीय अमेरिकी भुगतान समर्थित कार्ड और जारी करने वाले देश का गैर-EEA VPN एग्जिट चुनें। कभी भी EEA एग्जिट न चुनें (`EEA_EXCLUDED_COUNTRIES`)।",
};

pub const fn pricing_copy(locale: SiteLocale) -> &'static PricingCopy {
    match locale {
        SiteLocale::En => &PRICING_EN,
        SiteLocale::Es => &PRICING_ES,
        SiteLocale::Ar => &PRICING_AR,
        SiteLocale::Zh => &PRICING_ZH,
        SiteLocale::Ru => &PRICING_RU,
        SiteLocale::Hi => &PRICING_HI,
    }
}

pub fn format_annual_submit_label(
    locale: SiteLocale,
    quota_gb: u32,
    monthly_quota_gb: &str,
    price_usd: u32,
) -> String {
    match locale {
        SiteLocale::En => {
            format!("Get {quota_gb} GiB/yr ({monthly_quota_gb} GiB/mo) — ${price_usd}/year")
        }
        SiteLocale::Es => {
            format!("Obtener {quota_gb} GiB/año ({monthly_quota_gb} GiB/mes) — ${price_usd}/año")
        }
        SiteLocale::Ar => {
            format!(
                "احصل على {quota_gb} GiB/سنة ({monthly_quota_gb} GiB/شهر) — {price_usd} دولار/سنة"
            )
        }
        SiteLocale::Zh => {
            format!("获取 {quota_gb} GiB/年（{monthly_quota_gb} GiB/月）— ${price_usd}/年")
        }
        SiteLocale::Ru => {
            format!("Получить {quota_gb} GiB/год ({monthly_quota_gb} GiB/мес) — ${price_usd}/год")
        }
        SiteLocale::Hi => {
            format!("{quota_gb} GiB/वर्ष ({monthly_quota_gb} GiB/माह) प्राप्त करें — ${price_usd}/वर्ष")
        }
    }
}

pub fn format_checkout_fine_before_terms(
    locale: SiteLocale,
    topup_gb: u32,
    topup_usd: u32,
) -> String {
    match locale {
        SiteLocale::En => format!(
            "Secure checkout by Stripe. Renews yearly; cancel any time. Need extra room? Add {topup_gb} GiB top-ups for ${topup_usd}. By subscribing you agree to the "
        ),
        SiteLocale::Es => format!(
            "Pago seguro mediante Stripe. Se renueva anualmente; cancela cuando quieras. ¿Necesitas más espacio? Agrega recargas de {topup_gb} GiB por ${topup_usd}. Al suscribirte aceptas los "
        ),
        SiteLocale::Ar => format!(
            "دفع آمن عبر Stripe. يتجدد سنوياً؛ يمكنك الإلغاء في أي وقت. هل تحتاج مساحة إضافية؟ أضف شحنات {topup_gb} GiB مقابل {topup_usd} دولارات. بالاشتراك فإنك توافق على "
        ),
        SiteLocale::Zh => format!(
            "由 Stripe 提供安全结账。按年自动续费，可随时取消。需要更多空间？可按 ${topup_usd} 购买 {topup_gb} GiB 扩容包。订阅即表示您同意"
        ),
        SiteLocale::Ru => format!(
            "Безопасная оплата через Stripe. Ежегодное продление; отмена в любой момент. Нужно больше места? Докупайте пакеты {topup_gb} GiB за ${topup_usd}. Подписываясь, вы принимаете "
        ),
        SiteLocale::Hi => format!(
            "Stripe द्वारा सुरक्षित चेकआउट। वार्षिक नवीनीकरण; कभी भी रद्द करें। अधिक स्थान चाहिए? ${topup_usd} में {topup_gb} GiB टॉप-अप जोड़ें। सदस्यता लेकर आप हमारी "
        ),
    }
}

pub fn format_pass_checkout_fine_before_terms(
    locale: SiteLocale,
    topup_gb: u32,
    topup_usd: u32,
) -> String {
    match locale {
        SiteLocale::En => format!(
            "Secure one-time checkout by Stripe. Does not auto-renew. Need extra room? Add {topup_gb} GiB top-ups for ${topup_usd}. By purchasing you agree to the "
        ),
        SiteLocale::Es => format!(
            "Pago único seguro mediante Stripe. No se renueva automáticamente. ¿Necesitas más espacio? Agrega recargas de {topup_gb} GiB por ${topup_usd}. Al comprar aceptas los "
        ),
        SiteLocale::Ar => format!(
            "دفع آمن لمرة واحدة عبر Stripe. لا يتجدد تلقائياً. هل تحتاج مساحة إضافية؟ أضف شحنات {topup_gb} GiB مقابل {topup_usd} دولارات. بالشراء فإنك توافق على "
        ),
        SiteLocale::Zh => format!(
            "由 Stripe 提供安全一次性结账。不会自动续费。需要更多空间？可按 ${topup_usd} 购买 {topup_gb} GiB 扩容包。购买即表示您同意"
        ),
        SiteLocale::Ru => format!(
            "Безопасная разовая оплата через Stripe. Без автопродления. Нужно больше места? Докупайте пакеты {topup_gb} GiB за ${topup_usd}. Покупая, вы принимаете "
        ),
        SiteLocale::Hi => format!(
            "Stripe द्वारा सुरक्षित एकमुश्त चेकआउट। स्वतः नवीनीकरण नहीं होता। अधिक स्थान चाहिए? ${topup_usd} में {topup_gb} GiB टॉप-अप जोड़ें। खरीदकर आप हमारी "
        ),
    }
}

pub fn format_checkout_error_unavailable(locale: SiteLocale, err_ref: &str) -> String {
    let ref_suffix = if err_ref.is_empty() {
        String::new()
    } else {
        match locale {
            SiteLocale::En => format!(" (ref {err_ref})"),
            SiteLocale::Es => format!(" (ref. {err_ref})"),
            SiteLocale::Ar => format!(" (المرجع {err_ref})"),
            SiteLocale::Zh => format!("（参考编号 {err_ref}）"),
            SiteLocale::Ru => format!(" (код {err_ref})"),
            SiteLocale::Hi => format!(" (संदर्भ {err_ref})"),
        }
    };
    match locale {
        SiteLocale::En => format!(
            "Could not prepare your Stripe Checkout session right now{ref_suffix}. Please try again in a moment."
        ),
        SiteLocale::Es => format!(
            "No pudimos preparar tu sesión de Stripe Checkout en este momento{ref_suffix}. Intenta de nuevo en un momento."
        ),
        SiteLocale::Ar => format!(
            "تعذر تجهيز جلسة Stripe Checkout الآن{ref_suffix}. يرجى المحاولة مرة أخرى بعد قليل."
        ),
        SiteLocale::Zh => {
            format!("暂时无法准备您的 Stripe Checkout 会话{ref_suffix}，请稍后再试。")
        }
        SiteLocale::Ru => format!(
            "Сейчас не удалось подготовить сессию Stripe Checkout{ref_suffix}. Попробуйте снова через мгновение."
        ),
        SiteLocale::Hi => format!(
            "अभी आपका Stripe Checkout सत्र तैयार नहीं किया जा सका{ref_suffix}। कृपया कुछ क्षण बाद पुनः प्रयास करें।"
        ),
    }
}

pub fn format_topup_h2(locale: SiteLocale, price_usd: u32, gib: u32) -> String {
    match locale {
        SiteLocale::En => format!("Need extra room? ${price_usd} / {gib} GiB top-ups"),
        SiteLocale::Es => format!("¿Necesitas más espacio? Recargas de ${price_usd} / {gib} GiB"),
        SiteLocale::Ar => format!("هل تحتاج مساحة إضافية؟ شحنات {price_usd} دولارات / {gib} GiB"),
        SiteLocale::Zh => format!("需要更多空间？${price_usd} / {gib} GiB 扩容包"),
        SiteLocale::Ru => format!("Нужно больше места? Доп. пакеты ${price_usd} / {gib} GiB"),
        SiteLocale::Hi => format!("अधिक स्थान चाहिए? ${price_usd} / {gib} GiB टॉप-अप"),
    }
}

pub fn format_topup_per_pack(locale: SiteLocale, gib: u32, max_qty: u32) -> String {
    match locale {
        SiteLocale::En => format!(" per {gib} GiB top-up (1–{max_qty} packs)"),
        SiteLocale::Es => format!(" por recarga de {gib} GiB (1–{max_qty} paquetes)"),
        SiteLocale::Ar => format!(" لكل شحنة {gib} GiB (1–{max_qty} حزم)"),
        SiteLocale::Zh => format!(" / 每份 {gib} GiB 扩容包（1–{max_qty} 份）"),
        SiteLocale::Ru => format!(" за пакет {gib} GiB (1–{max_qty} пакетов)"),
        SiteLocale::Hi => format!(" प्रति {gib} GiB टॉप-अप (1–{max_qty} पैक)"),
    }
}

pub fn format_topup_qty_label(locale: SiteLocale, gib: u32) -> String {
    match locale {
        SiteLocale::En => format!("Top-up size ({gib} GiB packs)"),
        SiteLocale::Es => format!("Tamaño de recarga (paquetes de {gib} GiB)"),
        SiteLocale::Ar => format!("حجم الشحن (حزم {gib} GiB)"),
        SiteLocale::Zh => format!("扩容大小（{gib} GiB 份数）"),
        SiteLocale::Ru => format!("Размер пополнения (пакеты по {gib} GiB)"),
        SiteLocale::Hi => format!("टॉप-अप आकार ({gib} GiB पैक)"),
    }
}

pub fn format_topup_pack_option(locale: SiteLocale, qty: u32, gib: u32, usd: u32) -> String {
    match locale {
        SiteLocale::En => {
            if qty == 1 {
                format!("{qty} pack — +{gib} GiB (${usd})")
            } else {
                format!("{qty} packs — +{gib} GiB (${usd})")
            }
        }
        SiteLocale::Es => {
            if qty == 1 {
                format!("{qty} paquete — +{gib} GiB (${usd})")
            } else {
                format!("{qty} paquetes — +{gib} GiB (${usd})")
            }
        }
        SiteLocale::Ar => {
            if qty == 1 {
                format!("حزمة واحدة — +{gib} GiB ({usd} دولار)")
            } else if qty == 2 {
                format!("حزمتان — +{gib} GiB ({usd} دولاراً)")
            } else if qty <= 10 {
                format!("{qty} حزم — +{gib} GiB ({usd} دولارات)")
            } else {
                format!("{qty} حزمة — +{gib} GiB ({usd} دولاراً)")
            }
        }
        SiteLocale::Zh => format!("{qty} 份 — +{gib} GiB (${usd})"),
        SiteLocale::Ru => {
            let word = if qty % 10 == 1 && qty % 100 != 11 {
                "пакет"
            } else if (2..=4).contains(&(qty % 10)) && !(12..=14).contains(&(qty % 100)) {
                "пакета"
            } else {
                "пакетов"
            };
            format!("{qty} {word} — +{gib} GiB (${usd})")
        }
        SiteLocale::Hi => format!("{qty} पैक — +{gib} GiB (${usd})"),
    }
}

pub fn format_topup_submit_label(locale: SiteLocale, gib: u32, usd: u32) -> String {
    match locale {
        SiteLocale::En => format!("Add {gib} GiB top-up — ${usd}"),
        SiteLocale::Es => format!("Agregar recarga de {gib} GiB — ${usd}"),
        SiteLocale::Ar => format!("إضافة شحن {gib} GiB — {usd} دولار"),
        SiteLocale::Zh => format!("添加 {gib} GiB 扩容 — ${usd}"),
        SiteLocale::Ru => format!("Добавить пакет {gib} GiB — ${usd}"),
        SiteLocale::Hi => format!("{gib} GiB टॉप-अप जोड़ें — ${usd}"),
    }
}

pub fn format_topup_fine(locale: SiteLocale, gib: u32) -> String {
    match locale {
        SiteLocale::En => format!(
            "One-time Stripe checkout for existing subscribers. Applies {gib} GiB directly to the account owning your `AWS_ACCESS_KEY_ID` (both current month's allowance and annual total) and carries over until exhausted or the end of your annual term. Subject to the "
        ),
        SiteLocale::Es => format!(
            "Pago único en Stripe para suscriptores actuales. Aplica {gib} GiB directamente a la cuenta propietaria de tu `AWS_ACCESS_KEY_ID` (tanto en la asignación del mes actual como en el total anual) y se acumula hasta agotarse o finalizar tu plazo anual. Sujeto a los "
        ),
        SiteLocale::Ar => format!(
            "دفع لمرة واحدة عبر Stripe للمشتركين الحاليين. يضيف {gib} GiB مباشرة إلى الحساب المالك لـ `AWS_ACCESS_KEY_ID` (في رصيد الشهر الحالي والإجمالي السنوي معاً) وينتقل الرصيد حتى ينفد أو تنتهي مدتك السنوية. يخضع لـ "
        ),
        SiteLocale::Zh => format!(
            "面向现有订阅用户的一次性 Stripe 结账。将 {gib} GiB 直接计入您 `AWS_ACCESS_KEY_ID` 所属账户（同时增加当月额度与年度总额度），并可跨月结转直至用尽或年度周期结束。须遵守"
        ),
        SiteLocale::Ru => format!(
            "Разовая оплата в Stripe для действующих подписчиков. Добавляет {gib} GiB напрямую аккаунту вашего `AWS_ACCESS_KEY_ID` (как к месячному лимиту, так и к годовому итогу) и переносится до исчерпания или конца годового срока. Действуют "
        ),
        SiteLocale::Hi => format!(
            "मौजूदा ग्राहकों के लिए एक-बार का Stripe चेकआउट। यह सीधे आपके `AWS_ACCESS_KEY_ID` वाले खाते में {gib} GiB जोड़ता है (वर्तमान माह के कोटे और वार्षिक कुल दोनों में) और समाप्त होने या वार्षिक अवधि पूरी होने तक आगे बढ़ता है। यह "
        ),
    }
}

pub fn format_topup_invalid_qty(
    locale: SiteLocale,
    max_qty: u32,
    max_gib: u32,
    min_gib: u32,
) -> String {
    match locale {
        SiteLocale::En => format!(
            "Please select between 1 (+{min_gib} GiB) and {max_qty} (+{max_gib} GiB) top-up packs. Nothing was charged."
        ),
        SiteLocale::Es => format!(
            "Selecciona entre 1 (+{min_gib} GiB) y {max_qty} (+{max_gib} GiB) paquetes de recarga. No se realizó ningún cargo."
        ),
        SiteLocale::Ar => format!(
            "يرجى اختيار ما بين 1 (+{min_gib} GiB) و{max_qty} (+{max_gib} GiB) حزم شحن. لم يُخصم أي مبلغ."
        ),
        SiteLocale::Zh => format!(
            "请选择 1（+{min_gib} GiB）至 {max_qty}（+{max_gib} GiB）份扩容包。尚未产生任何扣款。"
        ),
        SiteLocale::Ru => format!(
            "Выберите от 1 (+{min_gib} GiB) до {max_qty} (+{max_gib} GiB) пакетов пополнения. Списания не было."
        ),
        SiteLocale::Hi => format!(
            "कृपया 1 (+{min_gib} GiB) से {max_qty} (+{max_gib} GiB) के बीच टॉप-अप पैक चुनें। कोई शुल्क नहीं काटा गया है।"
        ),
    }
}

pub fn format_topup_secret_mismatch(locale: SiteLocale, ak_opt: Option<&str>) -> String {
    let copy = pricing_copy(locale);
    let target = match ak_opt {
        Some(ak) if !ak.is_empty() => format!("`{ak}`"),
        Some(_) | None => copy.topup_err_secret_mismatch_fallback_target.to_string(),
    };
    format!(
        "{}{}{}",
        copy.topup_err_secret_mismatch_prefix, target, copy.topup_err_secret_mismatch_suffix
    )
}

pub fn account_status_state_label(
    locale: SiteLocale,
    is_active: bool,
    reason: Option<&str>,
) -> &'static str {
    if is_active {
        return match locale {
            SiteLocale::En => "Active",
            SiteLocale::Es => "Activo",
            SiteLocale::Ar => "نشط",
            SiteLocale::Zh => "正常激活",
            SiteLocale::Ru => "Активен",
            SiteLocale::Hi => "सक्रिय",
        };
    }
    match reason {
        Some("LapsedNaturalExpiry") => match locale {
            SiteLocale::En => "Inactive — Lapsed (Natural Expiry)",
            SiteLocale::Es => "Inactivo — Vencido (Expiración natural)",
            SiteLocale::Ar => "غير نشط — منتهٍ (انتهاء طبيعي)",
            SiteLocale::Zh => "已停用 — 自然到期（LapsedNaturalExpiry）",
            SiteLocale::Ru => "Неактивен — Истёк (естественное завершение срока)",
            SiteLocale::Hi => "निष्क्रिय — अवधि समाप्त (स्वाभाविक समाप्ति)",
        },
        Some("PaymentRevoked") => match locale {
            SiteLocale::En => "Inactive — Payment Revoked (Chargeback / Refund)",
            SiteLocale::Es => "Inactivo — Pago revocado (Contracargo / Reembolso)",
            SiteLocale::Ar => "غير نشط — تم إبطال الدفع (رد مدفوعات / استرداد)",
            SiteLocale::Zh => "已停用 — 付款已撤销（拒付 / 退款）",
            SiteLocale::Ru => "Неактивен — Оплата отозвана (чарджбэк / возврат)",
            SiteLocale::Hi => "निष्क्रिय — भुगतान रद्द (चार्जबैक / रिफंड)",
        },
        Some("SuspendedAbuse") => match locale {
            SiteLocale::En => "Inactive — Suspended (Policy / DMCA Enforcement)",
            SiteLocale::Es => "Inactivo — Suspendido (Política / Aplicación DMCA)",
            SiteLocale::Ar => "غير نشط — موقوف (إنفاذ السياسة / DMCA)",
            SiteLocale::Zh => "已停用 — 已封禁（政策 / DMCA 合规处置）",
            SiteLocale::Ru => "Неактивен — Приостановлен (нарушение правил / DMCA)",
            SiteLocale::Hi => "निष्क्रिय — निलंबित (नीति / DMCA प्रवर्तन)",
        },
        Some(_) | None => match locale {
            SiteLocale::En => "Inactive",
            SiteLocale::Es => "Inactivo",
            SiteLocale::Ar => "غير نشط",
            SiteLocale::Zh => "未激活",
            SiteLocale::Ru => "Неактивен",
            SiteLocale::Hi => "निष्क्रिय",
        },
    }
}

pub fn meter_unit_label_localized(locale: SiteLocale, meter_kind: &'static str) -> &'static str {
    if meter_kind == "monthly" || meter_kind == "monthly storage" {
        match locale {
            SiteLocale::En => "monthly storage",
            SiteLocale::Es => "almacenamiento mensual",
            SiteLocale::Ar => "من التخزين الشهري",
            SiteLocale::Zh => "月度存储",
            SiteLocale::Ru => "месячного хранилища",
            SiteLocale::Hi => "मासिक स्टोरेज",
        }
    } else if meter_kind == "annual" || meter_kind == "annual storage" {
        match locale {
            SiteLocale::En => "annual storage",
            SiteLocale::Es => "almacenamiento anual",
            SiteLocale::Ar => "من التخزين السنوي",
            SiteLocale::Zh => "年度存储",
            SiteLocale::Ru => "годового хранилища",
            SiteLocale::Hi => "वार्षिक स्टोरेज",
        }
    } else if meter_kind == "ingress" || meter_kind == "annual ingress" {
        match locale {
            SiteLocale::En => "annual ingress",
            SiteLocale::Es => "ingreso anual",
            SiteLocale::Ar => "من الرفع السنوي",
            SiteLocale::Zh => "年度入站",
            SiteLocale::Ru => "годового входящего трафика",
            SiteLocale::Hi => "वार्षिक इनग्रेस",
        }
    } else if meter_kind == "egress" || meter_kind == "annual egress" {
        match locale {
            SiteLocale::En => "annual egress",
            SiteLocale::Es => "egreso anual",
            SiteLocale::Ar => "من التنزيل السنوي",
            SiteLocale::Zh => "年度出站",
            SiteLocale::Ru => "годового исходящего трафика",
            SiteLocale::Hi => "वार्षिक इग्रेस",
        }
    } else if meter_kind == "rescue" || meter_kind == "manifest rescue reserve" {
        match locale {
            SiteLocale::En => "manifest rescue reserve",
            SiteLocale::Es => "reserva de rescate de manifiesto",
            SiteLocale::Ar => "من احتياطي إنقاذ البيان",
            SiteLocale::Zh => "清单救援保留额度",
            SiteLocale::Ru => "резерва спасения манифеста",
            SiteLocale::Hi => "मैनिफ़ेस्ट बचाव रिज़र्व",
        }
    } else {
        meter_kind
    }
}

pub fn format_meter_readout_localized(
    locale: SiteLocale,
    used_str: &str,
    max_str: &str,
    meter_kind: &'static str,
) -> String {
    let unit = meter_unit_label_localized(locale, meter_kind);
    match locale {
        SiteLocale::En => format!("{used_str} of {max_str} {unit} used"),
        SiteLocale::Es => format!("Usados {used_str} de {max_str} ({unit})"),
        SiteLocale::Ar => format!("تم استخدام {used_str} من أصل {max_str} {unit}"),
        SiteLocale::Zh => format!("已使用 {used_str} / {max_str}（{unit}）"),
        SiteLocale::Ru => format!("Использовано {used_str} из {max_str} {unit}"),
        SiteLocale::Hi => format!("{max_str} {unit} में से {used_str} प्रयुक्त"),
    }
}

pub fn format_meter_fallback_localized(
    locale: SiteLocale,
    amount_str: &str,
    meter_kind: &'static str,
) -> String {
    if meter_kind == "monthly" {
        match locale {
            SiteLocale::En => {
                format!("{amount_str} monthly storage allowance (usage counter not reported)")
            }
            SiteLocale::Es => format!(
                "{amount_str} de asignación de almacenamiento mensual (contador de uso no reportado)"
            ),
            SiteLocale::Ar => format!("{amount_str} حصة تخزين شهرية (عداد الاستخدام غير مُبلّغ عنه)"),
            SiteLocale::Zh => format!("{amount_str} 月度存储配额（未报告用量计数器）"),
            SiteLocale::Ru => {
                format!("{amount_str} месячная квота хранения (счётчик расхода не передан)")
            }
            SiteLocale::Hi => {
                format!("{amount_str} मासिक स्टोरेज कोटा (उपयोग काउंटर रिपोर्ट नहीं किया गया)")
            }
        }
    } else if meter_kind == "annual" {
        match locale {
            SiteLocale::En => {
                format!("{amount_str} annual storage allowance (usage counter not reported)")
            }
            SiteLocale::Es => format!(
                "{amount_str} de asignación de almacenamiento anual (contador de uso no reportado)"
            ),
            SiteLocale::Ar => format!("{amount_str} حصة تخزين سنوية (عداد الاستخدام غير مُبلّغ عنه)"),
            SiteLocale::Zh => format!("{amount_str} 年度存储配额（未报告用量计数器）"),
            SiteLocale::Ru => {
                format!("{amount_str} годовая квота хранения (счётчик расхода не передан)")
            }
            SiteLocale::Hi => {
                format!("{amount_str} वार्षिक स्टोरेज कोटा (उपयोग काउंटर रिपोर्ट नहीं किया गया)")
            }
        }
    } else if meter_kind == "ingress" {
        match locale {
            SiteLocale::En => {
                format!("{amount_str} annual ingress cap (3× annual quota; counter not reported)")
            }
            SiteLocale::Es => format!(
                "{amount_str} de límite de ingreso anual (3× cuota anual; contador no reportado)"
            ),
            SiteLocale::Ar => {
                format!("{amount_str} حد الرفع السنوي (3× الحصة السنوية؛ العداد غير مُبلّغ عنه)")
            }
            SiteLocale::Zh => format!("{amount_str} 年度入站上限（年度配额的 3×；未报告计数器）"),
            SiteLocale::Ru => format!(
                "{amount_str} годовой лимит входящего трафика (3× годовой квоты; счётчик не передан)"
            ),
            SiteLocale::Hi => format!(
                "{amount_str} वार्षिक इनग्रेस सीमा (वार्षिक कोटा का 3×; काउंटर रिपोर्ट नहीं किया गया)"
            ),
        }
    } else if meter_kind == "egress" {
        match locale {
            SiteLocale::En => {
                format!("{amount_str} annual egress cap (10× annual quota; counter not reported)")
            }
            SiteLocale::Es => format!(
                "{amount_str} de límite de egreso anual (10× cuota anual; contador no reportado)"
            ),
            SiteLocale::Ar => {
                format!("{amount_str} حد التنزيل السنوي (10× الحصة السنوية؛ العداد غير مُبلّغ عنه)")
            }
            SiteLocale::Zh => format!("{amount_str} 年度出站上限（年度配额的 10×；未报告计数器）"),
            SiteLocale::Ru => format!(
                "{amount_str} годовой лимит исходящего трафика (10× годовой квоты; счётчик не передан)"
            ),
            SiteLocale::Hi => format!(
                "{amount_str} वार्षिक इग्रेस सीमा (वार्षिक कोटा का 10×; काउंटर रिपोर्ट नहीं किया गया)"
            ),
        }
    } else {
        match locale {
            SiteLocale::En => format!(
                "{amount_str} protected monthly read-only /_s3nomi/manifest reserve (counter not reported)"
            ),
            SiteLocale::Es => format!(
                "{amount_str} de reserva mensual protegida de solo lectura /_s3nomi/manifest (contador no reportado)"
            ),
            SiteLocale::Ar => format!(
                "{amount_str} احتياطي شهري محمي للقراءة فقط /_s3nomi/manifest (العداد غير مُبلّغ عنه)"
            ),
            SiteLocale::Zh => {
                format!("{amount_str} 受保护的每月只读 /_s3nomi/manifest 保留额度（未报告计数器）")
            }
            SiteLocale::Ru => format!(
                "{amount_str} защищённый месячный резерв только для чтения /_s3nomi/manifest (счётчик не передан)"
            ),
            SiteLocale::Hi => format!(
                "{amount_str} सुरक्षित मासिक रीड-ओनली /_s3nomi/manifest रिज़र्व (काउंटर रिपोर्ट नहीं किया गया)"
            ),
        }
    }
}

pub fn format_notices_heading(locale: SiteLocale, unread: usize, total: usize) -> String {
    match locale {
        SiteLocale::En => format!("Statutory & Account Notices ({unread} unread / {total} total)"),
        SiteLocale::Es => {
            format!("Avisos legales y de cuenta ({unread} sin leer / {total} en total)")
        }
        SiteLocale::Ar => {
            format!("الإشعارات القانونية وإشعارات الحساب ({unread} غير مقروء / {total} إجمالاً)")
        }
        SiteLocale::Zh => format!("法定与账户通知（{unread} 条未读 / 共 {total} 条）"),
        SiteLocale::Ru => {
            format!("Юридические и сервисные уведомления ({unread} непрочитано / {total} всего)")
        }
        SiteLocale::Hi => format!("वैधानिक और खाता सूचनाएँ ({unread} अपठित / कुल {total})"),
    }
}

pub fn format_status_rate_limited_secs(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => {
            format!("Too many account status attempts. Please wait {secs} seconds and try again.")
        }
        SiteLocale::Es => format!(
            "Demasiados intentos de consulta de estado. Espera {secs} segundos e intenta de nuevo."
        ),
        SiteLocale::Ar => {
            format!("محاولات فحص حالة كثيرة جداً. يرجى الانتظار {secs} ثانية ثم المحاولة مرة أخرى.")
        }
        SiteLocale::Zh => format!("账户状态查询过于频繁。请等待 {secs} 秒后再试。"),
        SiteLocale::Ru => format!(
            "Слишком много попыток проверки статуса аккаунта. Подождите {secs} секунд и попробуйте снова."
        ),
        SiteLocale::Hi => format!(
            "खाता स्थिति जांच के बहुत अधिक प्रयास किए गए हैं। कृपया {secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
        ),
    }
}

pub fn format_rotate_rate_limited_secs(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Too many credential attempts. Please wait {secs} seconds before trying again—your existing key was NOT revoked."
        ),
        SiteLocale::Es => format!(
            "Demasiados intentos con credenciales. Espera {secs} segundos antes de intentar de nuevo—tu clave actual NO fue revocada."
        ),
        SiteLocale::Ar => format!(
            "محاولات بيانات اعتماد كثيرة جداً. يرجى الانتظار {secs} ثانية قبل المحاولة مرة أخرى — لم يتم إبطال مفتاحك الحالي."
        ),
        SiteLocale::Zh => {
            format!("凭据尝试过于频繁。请等待 {secs} 秒后再试 — 您的现有密钥未被吊销。")
        }
        SiteLocale::Ru => format!(
            "Слишком много попыток проверки учётных данных. Подождите {secs} секунд перед следующей попыткой — ваш текущий ключ НЕ был отозван."
        ),
        SiteLocale::Hi => format!(
            "क्रेडेंशियल प्रयास बहुत अधिक हुए हैं। कृपया पुनः प्रयास करने से पहले {secs} सेकंड प्रतीक्षा करें — आपकी मौजूदा कुंजी रद्द नहीं की गई है।"
        ),
    }
}

pub fn format_rotated_alert(locale: SiteLocale, old_ak: &str) -> String {
    match locale {
        SiteLocale::En => format!(
            "S3 credentials rotated! Previous key `{old_ak}` has been immediately and permanently revoked. Save your new `AWS_ACCESS_KEY_ID` and one-time `AWS_SECRET_ACCESS_KEY` below before closing or leaving this page."
        ),
        SiteLocale::Es => format!(
            "¡Credenciales S3 rotadas! La clave anterior `{old_ak}` ha sido revocada de inmediato y de forma permanente. Guarda tu nuevo `AWS_ACCESS_KEY_ID` y tu `AWS_SECRET_ACCESS_KEY` de un solo uso abajo antes de cerrar o salir de esta página."
        ),
        SiteLocale::Ar => format!(
            "تم تدوير بيانات اعتماد S3! تم إبطال المفتاح السابق `{old_ak}` فوراً وبشكل دائم. احفظ `AWS_ACCESS_KEY_ID` الجديد و`AWS_SECRET_ACCESS_KEY` ذا المرة الواحدة أدناه قبل إغلاق هذه الصفحة أو مغادرتها."
        ),
        SiteLocale::Zh => format!(
            "S3 凭据已轮换！原密钥 `{old_ak}` 已立即被永久吊销。请在关闭或离开本页面之前，务必保存下方新的 `AWS_ACCESS_KEY_ID` 和一次性 `AWS_SECRET_ACCESS_KEY`。"
        ),
        SiteLocale::Ru => format!(
            "Ключи S3 ротированы! Прежний ключ `{old_ak}` немедленно и безвозвратно отозван. Сохраните новый `AWS_ACCESS_KEY_ID` и одноразовый `AWS_SECRET_ACCESS_KEY` ниже перед закрытием или уходом с этой страницы."
        ),
        SiteLocale::Hi => format!(
            "S3 क्रेडेंशियल रोटेट हो गए हैं! पिछली कुंजी `{old_ak}` तुरंत और स्थायी रूप से रद्द कर दी गई है। इस पृष्ठ को बंद करने या छोड़ने से पहले नीचे दी गई अपनी नई `AWS_ACCESS_KEY_ID` और एक-बार की `AWS_SECRET_ACCESS_KEY` सहेज लें।"
        ),
    }
}

pub fn format_rotated_app_note(locale: SiteLocale, tenant_id: &str, new_ak: &str) -> String {
    match locale {
        SiteLocale::En => format!(
            "Your `Tenant ID` (`{tenant_id}`), Master Passphrase, buckets, quotas, and all stored encrypted objects are unchanged! Simply open `s3nomi_app` → Connection & Vault, replace `AWS Access Key ID` (`{new_ak}`) and `AWS Secret Access Key`, and click Connect to Gateway."
        ),
        SiteLocale::Es => format!(
            "Tu `Tenant ID` (`{tenant_id}`), Frase de Contraseña Maestra, buckets, cuotas y todos los objetos cifrados almacenados permanecen sin cambios. Simplemente abre `s3nomi_app` → Conexión y Bóveda, reemplaza `AWS Access Key ID` (`{new_ak}`) y `AWS Secret Access Key`, y haz clic en Conectar a la pasarela."
        ),
        SiteLocale::Ar => format!(
            "إن `Tenant ID` (`{tenant_id}`) وعبارة المرور الرئيسية والحاويات والحصص وجميع الكائنات المشفرة المخزنة لم تتغير! ما عليك سوى فتح `s3nomi_app` ← الاتصال والخزنة، واستبدال `AWS Access Key ID` (`{new_ak}`) و`AWS Secret Access Key`، ثم النقر على الاتصال بالبوابة."
        ),
        SiteLocale::Zh => format!(
            "您的 `Tenant ID`（`{tenant_id}`）、主口令、存储桶、配额以及所有已存储的加密对象均保持不变！只需打开 `s3nomi_app` → 连接与保险库，替换 `AWS Access Key ID`（`{new_ak}`）和 `AWS Secret Access Key`，然后点击连接到网关即可。"
        ),
        SiteLocale::Ru => format!(
            "Ваш `Tenant ID` (`{tenant_id}`), мастер-парольная фраза, бакеты, квоты и все сохранённые зашифрованные объекты остались без изменений! Просто откройте `s3nomi_app` → Подключение и хранилище, замените `AWS Access Key ID` (`{new_ak}`) и `AWS Secret Access Key`, и нажмите Подключиться к шлюзу."
        ),
        SiteLocale::Hi => format!(
            "आपका `Tenant ID` (`{tenant_id}`), मास्टर पासफ़्रेज़, बकेट, कोटा और सभी संग्रहीत एन्क्रिप्टेड ऑब्जेक्ट्स अपरिवर्तित हैं! बस `s3nomi_app` → कनेक्शन और वॉल्ट खोलें, `AWS Access Key ID` (`{new_ak}`) और `AWS Secret Access Key` बदलें, और गेटवे से कनेक्ट करें पर क्लिक करें।"
        ),
    }
}

pub fn format_guard_rate_checkout_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => {
            format!("Please wait {secs} seconds before starting another checkout session.")
        }
        SiteLocale::Es => format!("Espera {secs} segundos antes de iniciar otra sesión de pago."),
        SiteLocale::Ar => format!("يرجى الانتظار {secs} ثانية قبل بدء جلسة دفع أخرى."),
        SiteLocale::Zh => format!("请等待 {secs} 秒后再发起新的结账会话。"),
        SiteLocale::Ru => format!("Подождите {secs} секунд перед запуском новой сессии оплаты."),
        SiteLocale::Hi => format!("कृपया नया चेकआउट सत्र शुरू करने से पहले {secs} सेकंड प्रतीक्षा करें।"),
    }
}

pub fn format_guard_rate_ticket_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => {
            format!("Please wait {secs} seconds before requesting another claim ticket.")
        }
        SiteLocale::Es => {
            format!("Espera {secs} segundos antes de solicitar otro ticket de reclamo.")
        }
        SiteLocale::Ar => format!("يرجى الانتظار {secs} ثانية قبل طلب تذكرة مطالبة أخرى."),
        SiteLocale::Zh => format!("请等待 {secs} 秒后再请求另一个认领票据。"),
        SiteLocale::Ru => {
            format!("Подождите {secs} секунд перед запросом нового тикета получения.")
        }
        SiteLocale::Hi => format!("कृपया एक और क्लेम टिकट मांगने से पहले {secs} सेकंड प्रतीक्षा करें।"),
    }
}

pub fn format_guard_rate_topup_pre_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Too many top-up key checks from this address. Please wait {secs} seconds and try again."
        ),
        SiteLocale::Es => format!(
            "Demasiadas verificaciones de clave de recarga desde esta dirección. Espera {secs} segundos e intenta de nuevo."
        ),
        SiteLocale::Ar => format!(
            "عمليات فحص مفاتيح شحن كثيرة جداً من هذا العنوان. يرجى الانتظار {secs} ثانية ثم المحاولة مرة أخرى."
        ),
        SiteLocale::Zh => format!("来自此地址的扩容密钥检查过于频繁。请等待 {secs} 秒后再试。"),
        SiteLocale::Ru => format!(
            "Слишком много проверок ключей пополнения с этого адреса. Подождите {secs} секунд и попробуйте снова."
        ),
        SiteLocale::Hi => format!(
            "इस पते से टॉप-अप कुंजी जांच के बहुत अधिक प्रयास हुए हैं। कृपया {secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
        ),
    }
}

pub fn format_guard_rate_topup_target_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => {
            format!("Please wait {secs} seconds before starting another top-up for this key.")
        }
        SiteLocale::Es => {
            format!("Espera {secs} segundos antes de iniciar otra recarga para esta clave.")
        }
        SiteLocale::Ar => format!("يرجى الانتظار {secs} ثانية قبل بدء شحن آخر لهذا المفتاح."),
        SiteLocale::Zh => format!("请等待 {secs} 秒后再为此密钥发起另一次扩容。"),
        SiteLocale::Ru => {
            format!("Подождите {secs} секунд перед запуском нового пополнения для этого ключа.")
        }
        SiteLocale::Hi => {
            format!("कृपया इस कुंजी के लिए एक और टॉप-अप शुरू करने से पहले {secs} सेकंड प्रतीक्षा करें।")
        }
    }
}

pub fn format_guard_rate_topup_global_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Checkout session creation is temporarily busy. Please wait {secs} seconds and try again."
        ),
        SiteLocale::Es => format!(
            "La creación de sesiones de pago está temporalmente ocupada. Espera {secs} segundos e intenta de nuevo."
        ),
        SiteLocale::Ar => format!(
            "إنشاء جلسات الدفع مشغول مؤقتاً. يرجى الانتظار {secs} ثانية ثم المحاولة مرة أخرى."
        ),
        SiteLocale::Zh => format!("结账会话创建暂时繁忙。请等待 {secs} 秒后再试。"),
        SiteLocale::Ru => format!(
            "Создание сессий оплаты временно перегружено. Подождите {secs} секунд и попробуйте снова."
        ),
        SiteLocale::Hi => format!(
            "चेकआउट सत्र निर्माण अस्थायी रूप से व्यस्त है। कृपया {secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
        ),
    }
}

pub fn format_guard_topup_cap_msg(
    locale: SiteLocale,
    max_packs: u64,
    max_gib: u64,
    requested_packs: u32,
) -> String {
    match locale {
        SiteLocale::En => format!(
            "You requested {requested_packs} top-up packs, but this account currently allows up to {max_packs} packs ({max_gib} GiB). Reduce the pack quantity and try again. Nothing was charged."
        ),
        SiteLocale::Es => format!(
            "Solicitaste {requested_packs} paquetes de recarga, pero esta cuenta actualmente permite hasta {max_packs} paquetes ({max_gib} GiB). Reduce la cantidad e intenta de nuevo. No se realizó ningún cargo."
        ),
        SiteLocale::Ar => format!(
            "طلبت {requested_packs} من حزم الشحن الإضافي، لكن هذا الحساب يسمح حالياً بحد أقصى {max_packs} حزمة ({max_gib} GiB). قلّل الكمية وحاول مرة أخرى. لم يُخصم أي مبلغ."
        ),
        SiteLocale::Zh => format!(
            "您请求了 {requested_packs} 份扩容包，但该账户当前最多允许 {max_packs} 份（{max_gib} GiB）。请减少数量后重试。尚未产生任何扣款。"
        ),
        SiteLocale::Ru => format!(
            "Вы запросили {requested_packs} пакетов пополнения, но для этого аккаунта сейчас доступно не более {max_packs} пакетов ({max_gib} GiB). Уменьшите количество и повторите попытку. Списания не было."
        ),
        SiteLocale::Hi => format!(
            "आपने {requested_packs} टॉप-अप पैक का अनुरोध किया है, लेकिन यह खाता अभी अधिकतम {max_packs} पैक ({max_gib} GiB) की अनुमति देता है। मात्रा कम करें और पुनः प्रयास करें। कोई शुल्क नहीं काटा गया है।"
        ),
    }
}

pub fn format_guard_rate_billing_pre_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Too many credential checks from this address. Please wait {secs} seconds and try again."
        ),
        SiteLocale::Es => format!(
            "Demasiadas verificaciones de credenciales desde esta dirección. Espera {secs} segundos e intenta de nuevo."
        ),
        SiteLocale::Ar => format!(
            "محاولات تحقق من بيانات الاعتماد كثيرة جداً من هذا العنوان. يرجى الانتظار {secs} ثانية ثم المحاولة مرة أخرى."
        ),
        SiteLocale::Zh => format!("来自此地址的凭据验证过于频繁。请等待 {secs} 秒后再试。"),
        SiteLocale::Ru => format!(
            "Слишком много проверок учётных данных с этого адреса. Подождите {secs} секунд и попробуйте снова."
        ),
        SiteLocale::Hi => format!(
            "इस पते से क्रेडेंशियल जांच के बहुत अधिक प्रयास हुए हैं। कृपया {secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
        ),
    }
}

pub fn format_guard_rate_billing_target_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Please wait {secs} seconds before opening another Billing Portal session for this key."
        ),
        SiteLocale::Es => format!(
            "Espera {secs} segundos antes de abrir otra sesión del Portal de Facturación para esta clave."
        ),
        SiteLocale::Ar => {
            format!("يرجى الانتظار {secs} ثانية قبل فتح جلسة أخرى لبوابة الفوترة لهذا المفتاح.")
        }
        SiteLocale::Zh => format!("请等待 {secs} 秒后再为此密钥打开另一个账单门户会话。"),
        SiteLocale::Ru => format!(
            "Подождите {secs} секунд перед открытием новой сессии биллинг-портала для этого ключа."
        ),
        SiteLocale::Hi => {
            format!("कृपया इस कुंजी के लिए एक और बिलिंग पोर्टल सत्र खोलने से पहले {secs} सेकंड प्रतीक्षा करें।")
        }
    }
}

pub fn format_guard_rate_rotate_pre_msg(locale: SiteLocale, secs: u64) -> String {
    format_guard_rate_billing_pre_msg(locale, secs)
}

pub fn format_guard_rate_rotate_no_revoke_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Please wait {secs} seconds before rotating your credentials again—your existing key was NOT revoked."
        ),
        SiteLocale::Es => format!(
            "Espera {secs} segundos antes de rotar tus credenciales de nuevo—tu clave actual NO fue revocada."
        ),
        SiteLocale::Ar => format!(
            "يرجى الانتظار {secs} ثانية قبل تدوير بيانات اعتمادك مرة أخرى — لم يتم إبطال مفتاحك الحالي."
        ),
        SiteLocale::Zh => format!("请等待 {secs} 秒后再尝试轮换凭据 — 您的现有密钥未被吊销。"),
        SiteLocale::Ru => format!(
            "Подождите {secs} секунд перед повторной ротацией учётных данных — ваш текущий ключ НЕ был отозван."
        ),
        SiteLocale::Hi => format!(
            "कृपया अपने क्रेडेंशियल्स दोबारा रोटेट करने से पहले {secs} सेकंड प्रतीक्षा करें — आपकी मौजूदा कुंजी रद्द नहीं की गई है।"
        ),
    }
}

pub fn format_guard_rate_status_target_msg(locale: SiteLocale, secs: u64) -> String {
    match locale {
        SiteLocale::En => format!(
            "Too many credential checks for this key. Please wait {secs} seconds and try again."
        ),
        SiteLocale::Es => format!(
            "Demasiadas verificaciones de credenciales para esta clave. Espera {secs} segundos e intenta de nuevo."
        ),
        SiteLocale::Ar => format!(
            "محاولات تحقق من بيانات الاعتماد كثيرة جداً لهذا المفتاح. يرجى الانتظار {secs} ثانية ثم المحاولة مرة أخرى."
        ),
        SiteLocale::Zh => format!("此密钥的凭据检查过于频繁。请等待 {secs} 秒后再试。"),
        SiteLocale::Ru => format!(
            "Слишком много проверок учётных данных для этого ключа. Подождите {secs} секунд и попробуйте снова."
        ),
        SiteLocale::Hi => format!(
            "इस कुंजी के लिए क्रेडेंशियल जांच के बहुत अधिक प्रयास हुए हैं। कृपया {secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
        ),
    }
}

pub fn format_claim_ticket_txt(locale: SiteLocale, sid: &str, claim_url: &str) -> String {
    match locale {
        SiteLocale::En => format!(
            "S3nomi Checkout Claim Ticket\n\
             ===========================\n\
             Save this ticket before completing payment on Stripe.\n\
             Because checkout collects no email address, closing your browser or\n\
             losing cookies makes this Claim URL the ONLY way to reveal your one-time\n\
             AWS_SECRET_ACCESS_KEY after provisioning completes.\n\n\
             Session ID: {sid}\n\
             Claim URL:  {claim_url}\n"
        ),
        SiteLocale::Es => format!(
            "Ticket de Reclamo de Pago S3nomi\n\
             ================================\n\
             Guarda este ticket antes de completar el pago en Stripe.\n\
             Como el pago no recopila ninguna dirección de correo electrónico, si cierras\n\
             tu navegador o pierdes cookies, esta URL de Reclamo será la ÚNICA forma de\n\
             revelar tu AWS_SECRET_ACCESS_KEY de un solo uso tras el aprovisionamiento.\n\n\
             ID de sesión:    {sid}\n\
             URL de Reclamo:  {claim_url}\n"
        ),
        SiteLocale::Ar => format!(
            "تذكرة مطالبة الدفع S3nomi\n\
             =========================\n\
             احفظ هذه التذكرة قبل إتمام الدفع في Stripe.\n\
             لأن عملية الدفع لا تجمع أي بريد إلكتروني، فإن إغلاق المتصفح أو فقدان\n\
             ملفات تعريف الارتباط يجعل رابط المطالبة هذا الطريقة الوحيدة لكشف\n\
             AWS_SECRET_ACCESS_KEY ذي المرة الواحدة بعد اكتمال التهيئة.\n\n\
             معرّف الجلسة: {sid}\n\
             رابط المطالبة: {claim_url}\n"
        ),
        SiteLocale::Zh => format!(
            "S3nomi 结账认领票据\n\
             ===================\n\
             请在 Stripe 完成付款前保存此票据。\n\
             由于结账不收集任何电子邮箱，若关闭浏览器或丢失 Cookie，\n\
             此认领 URL 将是开通完成后显示一次性 AWS_SECRET_ACCESS_KEY 的唯一方式。\n\n\
             会话 ID：  {sid}\n\
             认领 URL：{claim_url}\n"
        ),
        SiteLocale::Ru => format!(
            "Тикет получения заказа S3nomi\n\
             =============================\n\
             Сохраните этот тикет до завершения оплаты в Stripe.\n\
             Поскольку при оплате email не запрашивается, при закрытии браузера или\n\
             потере cookies этот URL получения остаётся ЕДИНСТВЕННЫМ способом открыть\n\
             одноразовый AWS_SECRET_ACCESS_KEY после завершения настройки.\n\n\
             ID сессии:     {sid}\n\
             URL получения: {claim_url}\n"
        ),
        SiteLocale::Hi => format!(
            "S3nomi चेकआउट क्लेम टिकट\n\
             =========================\n\
             Stripe पर भुगतान पूरा करने से पहले इस टिकट को सहेजें।\n\
             चूँकि चेकआउट कोई ईमेल पता एकत्र नहीं करता, ब्राउज़र बंद होने या कुकीज़ खोने पर\n\
             प्रोविज़निंग पूर्ण होने के बाद अपनी एक-बार की AWS_SECRET_ACCESS_KEY\n\
             प्रकट करने का यही एकमात्र तरीका है।\n\n\
             सत्र ID:   {sid}\n\
             क्लेम URL: {claim_url}\n"
        ),
    }
}

/// Cohesive localized screen-reader annual price phrase (`6.17.1`).
pub fn format_annual_price_sr(locale: SiteLocale, price_usd: u32) -> String {
    match locale {
        SiteLocale::En => format!("${price_usd} USD per year"),
        SiteLocale::Es => format!("${price_usd} USD por año"),
        SiteLocale::Ar => format!("{price_usd} دولار أمريكي سنوياً"),
        SiteLocale::Zh => format!("每年 {price_usd} 美元"),
        SiteLocale::Ru => format!("{price_usd} долларов США в год"),
        SiteLocale::Hi => format!("{price_usd} अमेरिकी डॉलर प्रति वर्ष"),
    }
}

/// Cohesive localized screen-reader top-up price phrase (`6.17.1`).
pub fn format_topup_price_sr(locale: SiteLocale, price_usd: u32, gib: u32, max_qty: u32) -> String {
    match locale {
        SiteLocale::En => format!("${price_usd} USD per {gib} GiB top-up (1 to {max_qty} packs)"),
        SiteLocale::Es => {
            format!("${price_usd} USD por recarga de {gib} GiB (1 a {max_qty} paquetes)")
        }
        SiteLocale::Ar => {
            format!("{price_usd} دولار أمريكي لكل شحنة {gib} GiB (من 1 إلى {max_qty} حزم)")
        }
        SiteLocale::Zh => format!("每份 {gib} GiB 扩容包 {price_usd} 美元（1 至 {max_qty} 份）"),
        SiteLocale::Ru => {
            format!("{price_usd} долларов США за пакет {gib} GiB (от 1 до {max_qty} пакетов)")
        }
        SiteLocale::Hi => {
            format!("प्रति {gib} GiB टॉप-अप {price_usd} अमेरिकी डॉलर (1 से {max_qty} पैक)")
        }
    }
}

/// Polite live-region summary when `#topup-quantity` selection changes (`6.17.4`).
pub fn format_topup_live_summary(locale: SiteLocale, qty: u32, gib: u32, usd: u32) -> String {
    match locale {
        SiteLocale::En => {
            let unit = if qty == 1 { "pack" } else { "packs" };
            format!("Selected: {qty} {unit} — +{gib} GiB (${usd} USD)")
        }
        SiteLocale::Es => {
            let unit = if qty == 1 { "paquete" } else { "paquetes" };
            format!("Seleccionado: {qty} {unit} — +{gib} GiB (${usd} USD)")
        }
        SiteLocale::Ar => {
            let pack_phrase = if qty == 1 {
                "حزمة واحدة".to_string()
            } else if qty == 2 {
                "حزمتان".to_string()
            } else {
                format!("{qty} حزم")
            };
            format!("المحدد: {pack_phrase} — +{gib} GiB ({usd} دولار أمريكي)")
        }
        SiteLocale::Zh => format!("已选择：{qty} 份 — +{gib} GiB（{usd} 美元）"),
        SiteLocale::Ru => {
            let word = if qty % 10 == 1 && qty % 100 != 11 {
                "пакет"
            } else if (2..=4).contains(&(qty % 10)) && !(12..=14).contains(&(qty % 100)) {
                "пакета"
            } else {
                "пакетов"
            };
            format!("Выбрано: {qty} {word} — +{gib} GiB ({usd} долларов США)")
        }
        SiteLocale::Hi => format!("चयनित: {qty} पैक — +{gib} GiB ({usd} अमेरिकी डॉलर)"),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PaymentElementCopy {
    pub promo_label: &'static str,
    pub promo_placeholder: &'static str,
    pub promo_hint: &'static str,
    pub err_invalid_promo: &'static str,
    pub panel_aria: &'static str,
    pub heading: &'static str,
    pub lead: &'static str,
    pub email_label: &'static str,
    pub email_placeholder: &'static str,
    pub email_hint: &'static str,
    pub err_invalid_email: &'static str,
    pub loading_msg: &'static str,
    pub load_failed_msg: &'static str,
    pub confirming_btn: &'static str,
    pub cancel_btn: &'static str,
    pub err_payment_failed_fallback: &'static str,
    pub skip_zip_label: &'static str,
    pub skip_zip_hint: &'static str,
    pub retry_without_zip_btn: &'static str,
    pub fallback_aria: &'static str,
    pub fallback_heading: &'static str,
    pub fallback_body: &'static str,
    pub fallback_pass_1yr_btn: &'static str,
    pub fallback_starter_6mo_btn: &'static str,
    pub stripe_ip_reminder: &'static str,
}

static PAYMENT_ELEMENT_EN: PaymentElementCopy = PaymentElementCopy {
    promo_label: "Optional promotion code",
    promo_placeholder: "Enter promo code",
    promo_hint: "Leave blank if you do not have a promotion code.",
    err_invalid_promo: "That promotion code is invalid or inactive. Clear it or try another code. Nothing was charged.",
    panel_aria: "Embedded Stripe Payment Form",
    heading: "Complete payment without an email",
    lead: "No email address is required. Save your Claim Ticket below before paying so you can always recover your one-time credentials.",
    email_label: "Optional receipt email (browser-to-Stripe only)",
    email_placeholder: "Leave blank for zero-email checkout",
    email_hint: "Leave blank for zero-email checkout. If entered, your browser sends it directly to Stripe for your receipt; S3nomi never receives or stores it.",
    err_invalid_email: "Enter a valid email address (for example, name@example.com), or leave the field blank for zero-email checkout.",
    loading_msg: "Loading secure Stripe payment form…",
    load_failed_msg: "Could not load Stripe.js. Check content blockers or reload this page to try again.",
    confirming_btn: "Confirming payment…",
    cancel_btn: "Cancel",
    err_payment_failed_fallback: "Stripe could not confirm your payment. Please check your card details and try again.",
    skip_zip_label: "Unregistered prepaid debit / gift card (skip billing ZIP / postal code check)",
    skip_zip_hint: "Standard cards can leave this unchecked. Unregistered retail gift cards without a registered ZIP or postal code can enable this option.",
    retry_without_zip_btn: "Retry Without ZIP Code (Unregistered Gift Card)",
    fallback_aria: "Switch to a one-time Prepaid Pass",
    fallback_heading: "Card declined on recurring auto-renew, or using a prepaid / gift card?",
    fallback_body: "Recurring annual subscriptions require mandatory 3D Secure (3DS) and issuer approval for automatic yearly billing—which retail prepaid debit gift cards and some privacy/debit cards block. Switch to a one-time Prepaid Pass instead (no auto-renew, no mandatory 3DS, works even when gift-card ZIP verification fails):",
    fallback_pass_1yr_btn: "Switch to 1-Year Prepaid Pass ($100 one-time) →",
    fallback_starter_6mo_btn: "Switch to 6-Month Starter Pass ($40 — fits $50 gift cards) →",
    stripe_ip_reminder: "Privacy notice: Stripe logs your connecting IP and Radar device telemetry (m.stripe.network) during payment. To keep your real IP out of Stripe's logs, use a card-country-matched no-log VPN (Obscura, Mullvad, IVPN, or Proton; pick a US exit for US gift cards; non-US domestic-only gift cards may decline on cross-border US charges).",
};

static PAYMENT_ELEMENT_ES: PaymentElementCopy = PaymentElementCopy {
    promo_label: "Código promocional opcional",
    promo_placeholder: "Ingresa un código",
    promo_hint: "Déjalo en blanco si no tienes un código promocional.",
    err_invalid_promo: "Ese código promocional no es válido o está inactivo. Bórralo o prueba otro código. No se realizó ningún cargo.",
    panel_aria: "Formulario de pago integrado de Stripe",
    heading: "Completa el pago sin correo electrónico",
    lead: "No se requiere correo electrónico. Guarda tu Ticket de Reclamo abajo antes de pagar para poder recuperar siempre tus credenciales de un solo uso.",
    email_label: "Correo de recibo opcional (solo de tu navegador a Stripe)",
    email_placeholder: "Déjalo en blanco para pago sin correo",
    email_hint: "Déjalo en blanco para pagar sin correo. Si lo ingresas, tu navegador lo envía directamente a Stripe para tu recibo; S3nomi nunca lo recibe ni lo almacena.",
    err_invalid_email: "Ingresa una dirección de correo válida (por ejemplo, nombre@ejemplo.com) o deja el campo en blanco para pagar sin correo.",
    loading_msg: "Cargando formulario seguro de Stripe…",
    load_failed_msg: "No se pudo cargar Stripe.js. Revisa los bloqueadores de contenido o recarga la página para intentarlo de nuevo.",
    confirming_btn: "Confirmando pago…",
    cancel_btn: "Cancelar",
    err_payment_failed_fallback: "Stripe no pudo confirmar tu pago. Revisa los datos de tu tarjeta e intenta de nuevo.",
    skip_zip_label: "Tarjeta prepagada / de regalo no registrada (omitir verificación de código postal)",
    skip_zip_hint: "Las tarjetas estándar pueden dejar esto sin marcar. Las tarjetas de regalo minoristas sin código postal registrado pueden activar esta opción.",
    retry_without_zip_btn: "Reintentar sin código postal (tarjeta de regalo no registrada)",
    fallback_aria: "Cambiar a un pase prepagado de pago único",
    fallback_heading: "¿Tarjeta rechazada en la renovación automática o usas una tarjeta prepagada / de regalo?",
    fallback_body: "Las suscripciones anuales recurrentes exigen 3D Secure (3DS) obligatorio y aprobación del emisor para el cobro anual automático, lo cual suelen bloquear las tarjetas de regalo prepagadas y algunas tarjetas de débito. Cambia a un pase prepagado de pago único (sin renovación automática, sin 3DS obligatorio y compatible incluso si falla el código postal):",
    fallback_pass_1yr_btn: "Cambiar al pase prepagado de 1 año ($100 pago único) →",
    fallback_starter_6mo_btn: "Cambiar al pase inicial de 6 meses ($40 — apto para tarjetas de $50) →",
    stripe_ip_reminder: "Aviso de privacidad: Stripe registra tu IP y telemetría Radar (m.stripe.network) durante el pago. Usa una VPN sin registros del país de tu tarjeta (Obscura, Mullvad, IVPN o Proton; salida EE. UU. para tarjetas de EE. UU.; las tarjetas solo nacionales fuera de EE. UU. pueden rechazarse).",
};

static PAYMENT_ELEMENT_AR: PaymentElementCopy = PaymentElementCopy {
    promo_label: "رمز ترويجي اختياري",
    promo_placeholder: "أدخل الرمز الترويجي",
    promo_hint: "اتركه فارغاً إذا لم يكن لديك رمز ترويجي.",
    err_invalid_promo: "هذا الرمز الترويجي غير صالح أو غير نشط. امسحه أو جرّب رمزاً آخر. لم يتم خصم أي مبلغ.",
    panel_aria: "نموذج دفع Stripe المدمج",
    heading: "أكمل الدفع بدون بريد إلكتروني",
    lead: "لا يلزم إدخال بريد إلكتروني. احفظ تذكرة المطالبة أدناه قبل الدفع حتى تتمكن دائماً من استرداد بيانات الاعتماد ذات الاستخدام الواحد.",
    email_label: "بريد الإيصال الاختياري (من متصفحك إلى Stripe فقط)",
    email_placeholder: "اتركه فارغاً للدفع بدون بريد إلكتروني",
    email_hint: "اتركه فارغاً للدفع بدون بريد إلكتروني. إذا أدخلته، يرسله متصفحك مباشرة إلى Stripe لإرسال الإيصال؛ لا تستلمه S3nomi ولا تخزّنه أبداً.",
    err_invalid_email: "أدخل عنوان بريد إلكتروني صالحاً (مثل name@example.com)، أو اترك الحقل فارغاً للدفع بدون بريد إلكتروني.",
    loading_msg: "جارٍ تحميل نموذج الدفع الآمن من Stripe…",
    load_failed_msg: "تعذّر تحميل Stripe.js. تحقق من أدوات حظر المحتوى أو أعد تحميل الصفحة للمحاولة مرة أخرى.",
    confirming_btn: "جارٍ تأكيد الدفع…",
    cancel_btn: "إلغاء",
    err_payment_failed_fallback: "تعذّر على Stripe تأكيد دفعتك. يرجى التحقق من بيانات البطاقة والمحاولة مرة أخرى.",
    skip_zip_label: "بطاقة خصم مسبقة الدفع / هدية غير مسجلة (تخطّي التحقق من الرمز البريدي)",
    skip_zip_hint: "يمكن للبطاقات العادية ترك هذا الخيار غير محدد. يمكن لبطاقات الهدايا غير المسجلة بدون رمز بريدي تفعيل هذا الخيار.",
    retry_without_zip_btn: "إعادة المحاولة بدون الرمز البريدي (بطاقة هدية غير مسجلة)",
    fallback_aria: "التبديل إلى بطاقة مسبقة الدفع لمرة واحدة",
    fallback_heading: "هل رُفضت البطاقة في التجديد التلقائي، أم تستخدم بطاقة مسبقة الدفع / هدية؟",
    fallback_body: "تتطلب الاشتراكات السنوية المتكررة تحقق 3D Secure (3DS) إلزاميًا وموافقة الجهة المُصدرة على الخصم السنوي التلقائي، وهو ما ترفضه بطاقات الهدايا مسبقة الدفع وبعض بطاقات الخصم. انتقل إلى بطاقة مسبقة الدفع لمرة واحدة (بدون تجديد تلقائي، وبدون 3DS إلزامي، وتعمل حتى عند فشل التحقق من الرمز البريدي):",
    fallback_pass_1yr_btn: "التبديل إلى بطاقة سنة واحدة ($100 دفعة واحدة) ←",
    fallback_starter_6mo_btn: "التبديل إلى بطاقة البداية 6 أشهر ($40 — تناسب بطاقات $50) ←",
    stripe_ip_reminder: "تنبيه خصوصية: تسجّل Stripe عنوان IP وقياسات Radar (m.stripe.network) أثناء الدفع. استخدم VPN بدون سجلات تطابق بلد البطاقة (Obscura أو Mullvad أو IVPN أو Proton؛ مخرج أمريكي لبطاقات الهدايا الأمريكية).",
};

static PAYMENT_ELEMENT_ZH: PaymentElementCopy = PaymentElementCopy {
    promo_label: "可选优惠码",
    promo_placeholder: "输入优惠码",
    promo_hint: "如无优惠码请留空。",
    err_invalid_promo: "该优惠码无效或已停用。请清除后重试或更换其他优惠码。未产生任何扣款。",
    panel_aria: "嵌入式 Stripe 支付表单",
    heading: "无需邮箱即可完成付款",
    lead: "无需填写电子邮箱。请在付款前保存下方的认领票据，以便随时找回一次性凭据。",
    email_label: "可选收据邮箱（仅由浏览器直连 Stripe）",
    email_placeholder: "留空即进行零邮箱结账",
    email_hint: "留空即可零邮箱结账。如填写，您的浏览器会直接将其发送给 Stripe 以接收收据；S3nomi 不会接收或存储该邮箱。",
    err_invalid_email: "请输入有效的电子邮箱地址（例如 name@example.com），或留空以进行零邮箱结账。",
    loading_msg: "正在加载安全的 Stripe 支付表单…",
    load_failed_msg: "无法加载 Stripe.js。请检查内容拦截器或刷新页面后重试。",
    confirming_btn: "正在确认付款…",
    cancel_btn: "取消",
    err_payment_failed_fallback: "Stripe 无法确认您的付款。请核对银行卡信息后重试。",
    skip_zip_label: "未注册预付借记卡/礼品卡（跳过账单邮编验证）",
    skip_zip_hint: "普通银行卡可保持未勾选。未绑定邮编的零售礼品卡可启用此选项。",
    retry_without_zip_btn: "跳过邮编重试（未注册礼品卡）",
    fallback_aria: "切换至一次性预付通行证",
    fallback_heading: "自动续费被拒，或正在使用预付卡/礼品卡？",
    fallback_body: "按年自动续费订阅需要强制 3D Secure (3DS) 及发卡行对年度自动扣款的授权，零售预付礼品卡和部分借记卡通常会拦截此类交易。请改用一次性预付通行证（无自动续费、无强制 3DS，即使礼品卡邮编验证失败也可使用）：",
    fallback_pass_1yr_btn: "切换为 1 年预付通行证（$100 一次性）→",
    fallback_starter_6mo_btn: "切换为 6 个月入门通行证（$40 — 适合 $50 礼品卡）→",
    stripe_ip_reminder: "隐私提示：付款期间 Stripe 会记录您的 IP 与 Radar 设备遥测（m.stripe.network）。建议先连接与发卡国一致的无日志 VPN（Obscura、Mullvad、IVPN 或 Proton；美国礼品卡须用美国出口；非美国本土礼品卡可能因跨境美国商户拒付）。",
};

static PAYMENT_ELEMENT_RU: PaymentElementCopy = PaymentElementCopy {
    promo_label: "Необязательный промокод",
    promo_placeholder: "Введите промокод",
    promo_hint: "Оставьте пустым, если у вас нет промокода.",
    err_invalid_promo: "Этот промокод недействителен или неактивен. Очистите поле или введите другой код. Средства не списаны.",
    panel_aria: "Встроенная платёжная форма Stripe",
    heading: "Оплата без электронной почты",
    lead: "Адрес электронной почты не требуется. Сохраните тикет получения ниже перед оплатой, чтобы всегда иметь доступ к одноразовым учётным данным.",
    email_label: "Email для квитанции (необязательно, напрямую из браузера в Stripe)",
    email_placeholder: "Оставьте пустым для оплаты без email",
    email_hint: "Оставьте пустым для оплаты без email. Если указать адрес, браузер отправит его напрямую в Stripe для квитанции; S3nomi никогда его не получает и не хранит.",
    err_invalid_email: "Введите корректный адрес электронной почты (например, name@example.com) или оставьте поле пустым для оплаты без email.",
    loading_msg: "Загрузка защищённой платёжной формы Stripe…",
    load_failed_msg: "Не удалось загрузить Stripe.js. Проверьте блокировщики контента или перезагрузите страницу.",
    confirming_btn: "Подтверждение оплаты…",
    cancel_btn: "Отмена",
    err_payment_failed_fallback: "Stripe не смог подтвердить платёж. Проверьте данные карты и попробуйте снова.",
    skip_zip_label: "Незарегистрированная предоплаченная / подарочная карта (пропустить проверку индекса)",
    skip_zip_hint: "Для обычных карт оставьте этот флажок снятым. Для подарочных карт без зарегистрированного почтового индекса включите эту опцию.",
    retry_without_zip_btn: "Повторить без индекса (подарочная карта)",
    fallback_aria: "Переключиться на разовый предоплаченный пропуск",
    fallback_heading: "Карта отклонена при автопродлении или вы используете подарочную карту?",
    fallback_body: "Ежегодные подписки с автопродлением требуют обязательной проверки 3D Secure (3DS) и разрешения банка на регулярное списание, которое подарочные карты и часть дебетовых карт отклоняют. Переключитесь на разовый предоплаченный пропуск (без автопродления, без обязательного 3DS и с оплатой даже при сбое проверки индекса):",
    fallback_pass_1yr_btn: "Перейти на пропуск на 1 год ($100 разово) →",
    fallback_starter_6mo_btn: "Перейти на стартовый пропуск на 6 мес. ($40 — подходит для карт $50) →",
    stripe_ip_reminder: "Уведомление о приватности: при оплате Stripe записывает ваш IP и телеметрию Radar (m.stripe.network). Используйте VPN без логов страны вашей карты (Obscura, Mullvad, IVPN или Proton; выход США для карт США; локальные карты вне США могут отклоняться).",
};

static PAYMENT_ELEMENT_HI: PaymentElementCopy = PaymentElementCopy {
    promo_label: "वैकल्पिक प्रोमो कोड",
    promo_placeholder: "प्रोमो कोड दर्ज करें",
    promo_hint: "यदि आपके पास प्रोमो कोड नहीं है तो इसे खाली छोड़ दें।",
    err_invalid_promo: "यह प्रोमो कोड अमान्य या निष्क्रिय है। इसे हटाएँ या कोई अन्य कोड आज़माएँ। कोई शुल्क नहीं लिया गया।",
    panel_aria: "एम्बेडेड Stripe भुगतान फ़ॉर्म",
    heading: "बिना ईमेल के भुगतान पूरा करें",
    lead: "किसी ईमेल पते की आवश्यकता नहीं है। भुगतान करने से पहले नीचे अपना क्लेम टिकट सहेजें ताकि आप अपने एक-बारगी क्रेडेंशियल हमेशा प्राप्त कर सकें।",
    email_label: "वैकल्पिक रसीद ईमेल (केवल ब्राउज़र से Stripe तक)",
    email_placeholder: "शून्य-ईमेल चेकआउट के लिए खाली छोड़ें",
    email_hint: "शून्य-ईमेल चेकआउट के लिए खाली छोड़ें। यदि आप इसे दर्ज करते हैं, तो आपका ब्राउज़र इसे रसीद के लिए सीधे Stripe को भेजता है; S3nomi इसे कभी प्राप्त या संग्रहीत नहीं करता।",
    err_invalid_email: "एक वैध ईमेल पता दर्ज करें (जैसे name@example.com), या शून्य-ईमेल चेकआउट के लिए फ़ील्ड खाली छोड़ दें।",
    loading_msg: "सुरक्षित Stripe भुगतान फ़ॉर्म लोड हो रहा है…",
    load_failed_msg: "Stripe.js लोड नहीं हो सका। सामग्री अवरोधक जांचें या पुनः प्रयास करने के लिए इस पृष्ठ को रीलोड करें।",
    confirming_btn: "भुगतान की पुष्टि हो रही है…",
    cancel_btn: "रद्द करें",
    err_payment_failed_fallback: "Stripe आपके भुगतान की पुष्टि नहीं कर सका। कृपया अपने कार्ड विवरण जांचें और पुनः प्रयास करें।",
    skip_zip_label: "अपंजीकृत प्रीपेड डेबिट / गिफ्ट कार्ड (बिलिंग ज़िप / पोस्टल कोड जांच छोड़ें)",
    skip_zip_hint: "सामान्य कार्ड इसे अनचेक छोड़ सकते हैं। बिना पंजीकृत ज़िप/पोस्टल कोड वाले रिटेल गिफ्ट कार्ड इस विकल्प को चालू कर सकते हैं।",
    retry_without_zip_btn: "ज़िप कोड के बिना पुनः प्रयास करें (अपंजीकृत गिफ्ट कार्ड)",
    fallback_aria: "एक-बारगी प्रीपेड पास पर स्विच करें",
    fallback_heading: "ऑटो-रिन्यू पर कार्ड अस्वीकार हुआ, या प्रीपेड / गिफ्ट कार्ड उपयोग कर रहे हैं?",
    fallback_body: "आवर्ती वार्षिक सदस्यताओं के लिए अनिवार्य 3D Secure (3DS) और स्वचालित वार्षिक बिलिंग की अनुमति आवश्यक होती है, जिसे रिटेल प्रीपेड गिफ्ट कार्ड और कुछ डेबिट कार्ड ब्लॉक कर देते हैं। इसके बजाय एक-बारगी प्रीपेड पास चुनें (कोई ऑटो-रिन्यू नहीं, कोई अनिवार्य 3DS नहीं, ज़िप जांच विफल होने पर भी कार्य करता है):",
    fallback_pass_1yr_btn: "1-वर्ष प्रीपेड पास पर स्विच करें ($100 एक-बारगी) →",
    fallback_starter_6mo_btn: "6-माह स्टार्टर पास पर स्विच करें ($40 — $50 गिफ्ट कार्ड के लिए उपयुक्त) →",
    stripe_ip_reminder: "गोपनीयता सूचना: भुगतान के दौरान Stripe आपका IP और Radar टेलीमेट्री (m.stripe.network) लॉग करता है। कार्ड के देश से मेल खाने वाला नो-लॉग VPN उपयोग करें (Obscura, Mullvad, IVPN, या Proton; अमेरिकी गिफ्ट कार्ड के लिए यूएस एग्जिट)।",
};

pub const fn payment_element_copy(locale: SiteLocale) -> &'static PaymentElementCopy {
    match locale {
        SiteLocale::En => &PAYMENT_ELEMENT_EN,
        SiteLocale::Es => &PAYMENT_ELEMENT_ES,
        SiteLocale::Ar => &PAYMENT_ELEMENT_AR,
        SiteLocale::Zh => &PAYMENT_ELEMENT_ZH,
        SiteLocale::Ru => &PAYMENT_ELEMENT_RU,
        SiteLocale::Hi => &PAYMENT_ELEMENT_HI,
    }
}

pub fn format_payment_element_pay_btn(locale: SiteLocale, amount_cents: u64) -> String {
    let dollars = amount_cents / 100;
    let cents = amount_cents % 100;
    let amt = format!("{dollars}.{cents:02}");
    match locale {
        SiteLocale::En => format!("Pay ${amt} USD"),
        SiteLocale::Es => format!("Pagar ${amt} USD"),
        SiteLocale::Ar => format!("ادفع {amt} دولار أمريكي"),
        SiteLocale::Zh => format!("支付 ${amt} USD"),
        SiteLocale::Ru => format!("Оплатить ${amt} USD"),
        SiteLocale::Hi => format!("${amt} USD का भुगतान करें"),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AlphaInviteModalCopy {
    pub dialog_title: &'static str,
    pub dialog_lead: &'static str,
    pub disclaimer_temp_storage_strong: &'static str,
    pub disclaimer_temp_storage_body: &'static str,
    pub disclaimer_no_charge_strong: &'static str,
    pub disclaimer_no_charge_body: &'static str,
    pub disclaimer_full_claim_strong: &'static str,
    pub disclaimer_full_claim_body: &'static str,
    pub invite_label: &'static str,
    pub invite_placeholder: &'static str,
    pub invite_hint: &'static str,
    pub err_invite_empty: &'static str,
    pub err_skip_forbidden: &'static str,
    pub continue_stripe_btn: &'static str,
    pub continue_stripe_busy_btn: &'static str,
    pub skip_stripe_btn: &'static str,
    pub skip_stripe_busy_btn: &'static str,
    pub cancel_btn: &'static str,
    pub sandbox_card_hint_strong: &'static str,
    pub sandbox_card_hint_body: &'static str,
    pub noscript_disclaimer: &'static str,
}

static ALPHA_MODAL_EN: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "Alpha Test Mode — Invitation Required",
    dialog_lead: "Enter your alpha invitation code to continue. Review the test environment disclaimers below before proceeding:",
    disclaimer_temp_storage_strong: "Temporary storage: ",
    disclaimer_temp_storage_body: "Devnet/alpha storage, buckets, and keys are temporary and may be wiped or reset at any time — do not store irreplaceable data without a backup.",
    disclaimer_no_charge_strong: "Card will not be charged: ",
    disclaimer_no_charge_body: "Stripe runs in sandbox test mode (4242 4242 4242 4242); real credit or debit cards are never charged.",
    disclaimer_full_claim_strong: "Full Stripe sandbox claim flow: ",
    disclaimer_full_claim_body: "Complete the Stripe sandbox test checkout screen (4242 4242 4242 4242) to provision a real devnet S3 account and open your /welcome claim kit.",
    invite_label: "Alpha Invitation Code",
    invite_placeholder: "Enter invitation code",
    invite_hint: "Supports both shared alpha codes and single-use invitation codes.",
    err_invite_empty: "Please enter your alpha invitation code before continuing.",
    err_skip_forbidden: "Skipping payment is only allowed in devnet alpha test mode.",
    continue_stripe_btn: "Continue to Stripe Test Screen",
    continue_stripe_busy_btn: "Opening Stripe Test Screen…",
    skip_stripe_btn: "Skip Payment & Claim Test Account",
    skip_stripe_busy_btn: "Provisioning Test Account…",
    cancel_btn: "Cancel",
    sandbox_card_hint_strong: "Stripe Sandbox Test Mode: ",
    sandbox_card_hint_body: "Real cards will not be charged. You may test with 4242 4242 4242 4242, any future date, and any 3-digit CVC.",
    noscript_disclaimer: "Alpha test mode only: data storage is temporary and may be wiped at any time; real payment cards will never be charged. Enter your invitation code to continue to Stripe sandbox test checkout.",
};

static ALPHA_MODAL_ES: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "Modo de Prueba Alfa — Invitación Requerida",
    dialog_lead: "Ingresa tu código de invitación alfa para continuar. Revisa los avisos del entorno de pruebas antes de proceder:",
    disclaimer_temp_storage_strong: "Almacenamiento temporal: ",
    disclaimer_temp_storage_body: "El almacenamiento, los buckets y las claves devnet/alfa son temporales y pueden borrarse o reiniciarse en cualquier momento — no guardes datos irremplazables sin respaldo.",
    disclaimer_no_charge_strong: "No se cobrará tu tarjeta: ",
    disclaimer_no_charge_body: "Stripe funciona en modo sandbox de pruebas (4242 4242 4242 4242); nunca se cobran tarjetas de crédito o débito reales.",
    disclaimer_full_claim_strong: "Flujo completo en sandbox de Stripe: ",
    disclaimer_full_claim_body: "Completa la pantalla de pago sandbox de Stripe (4242 4242 4242 4242) para aprovisionar una cuenta S3 real de devnet y abrir tu kit /welcome.",
    invite_label: "Código de invitación alfa",
    invite_placeholder: "Ingresa el código de invitación",
    invite_hint: "Admite tanto códigos alfa compartidos como códigos de un solo uso.",
    err_invite_empty: "Ingresa tu código de invitación alfa antes de continuar.",
    err_skip_forbidden: "Omitir el pago solo está permitido en el modo de prueba alfa devnet.",
    continue_stripe_btn: "Continuar a Stripe de prueba",
    continue_stripe_busy_btn: "Abriendo Stripe de prueba…",
    skip_stripe_btn: "Omitir pago y reclamar cuenta de prueba",
    skip_stripe_busy_btn: "Aprovisionando cuenta de prueba…",
    cancel_btn: "Cancelar",
    sandbox_card_hint_strong: "Modo sandbox de Stripe: ",
    sandbox_card_hint_body: "No se cobrarán tarjetas reales. Puedes probar con 4242 4242 4242 4242, cualquier fecha futura y cualquier CVC de 3 dígitos.",
    noscript_disclaimer: "Solo modo de prueba alfa: el almacenamiento es temporal y puede borrarse en cualquier momento; nunca se cobran tarjetas reales. Ingresa tu código de invitación para continuar al pago sandbox de prueba de Stripe.",
};

static ALPHA_MODAL_AR: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "وضع اختبار ألفا — يلزم رمز دعوة",
    dialog_lead: "أدخل رمز دعوة ألفا للمتابعة. يرجى مراجعة تنبيهات بيئة الاختبار أدناه قبل المتابعة:",
    disclaimer_temp_storage_strong: "تخزين مؤقت: ",
    disclaimer_temp_storage_body: "التخزين والحاويات والمفاتيح في بيئة devnet/alpha مؤقتة وقد تُمسح أو يُعاد تعيينها في أي وقت — لا تخزّن بيانات لا يمكن تعويضها بدون نسخة احتياطية.",
    disclaimer_no_charge_strong: "لن يتم الخصم من بطاقتك: ",
    disclaimer_no_charge_body: "يعمل Stripe في وضع sandbox التجريبي (4242 4242 4242 4242)؛ لا يتم الخصم مطلقاً من البطاقات الحقيقية.",
    disclaimer_full_claim_strong: "تجربة استلام كاملة عبر Stripe Sandbox: ",
    disclaimer_full_claim_body: "أكمل شاشة دفع Stripe التجريبية (4242 4242 4242 4242) لتهيئة حساب S3 حقيقي على devnet وفتح حزمة /welcome.",
    invite_label: "رمز دعوة ألفا",
    invite_placeholder: "أدخل رمز الدعوة",
    invite_hint: "يدعم كلاً من رموز ألفا المشتركة ورموز الدعوة ذات الاستخدام الواحد.",
    err_invite_empty: "يرجى إدخال رمز دعوة ألفا قبل المتابعة.",
    err_skip_forbidden: "تخطي الدفع مسموح فقط في وضع اختبار ألفا devnet.",
    continue_stripe_btn: "المتابعة إلى شاشة Stripe التجريبية",
    continue_stripe_busy_btn: "جارٍ فتح شاشة Stripe التجريبية…",
    skip_stripe_btn: "تخطي الدفع واستلام حساب اختبار",
    skip_stripe_busy_btn: "جارٍ تهيئة حساب الاختبار…",
    cancel_btn: "إلغاء",
    sandbox_card_hint_strong: "وضع Stripe Sandbox التجريبي: ",
    sandbox_card_hint_body: "لن يتم الخصم من البطاقات الحقيقية. يمكنك الاختبار بالرقم 4242 4242 4242 4242 وأي تاريخ مستقبلي وأي رمز CVC من 3 أرقام.",
    noscript_disclaimer: "وضع اختبار ألفا فقط: التخزين مؤقت وقد يُمسح في أي وقت؛ لن يتم الخصم من البطاقات الحقيقية. أدخل رمز الدعوة للمتابعة إلى دفع Stripe التجريبي.",
};

static ALPHA_MODAL_ZH: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "Alpha 测试模式 — 需要邀请码",
    dialog_lead: "请输入您的 Alpha 邀请码以继续。继续前请阅读以下测试环境说明：",
    disclaimer_temp_storage_strong: "临时存储：",
    disclaimer_temp_storage_body: "Devnet/alpha 存储、存储桶与密钥均为临时数据，随时可能被清除或重置——在无备份情况下请勿存放不可替代的数据。",
    disclaimer_no_charge_strong: "不会扣款：",
    disclaimer_no_charge_body: "Stripe 运行在沙盒测试模式（4242 4242 4242 4242）；绝不会向真实的信用卡或借记卡扣款。",
    disclaimer_full_claim_strong: "完整的 Stripe 沙盒认领流程：",
    disclaimer_full_claim_body: "完成 Stripe 沙盒测试结账界面（4242 4242 4242 4242），即可开通真实的 devnet S3 账户并打开 /welcome 认领工具包。",
    invite_label: "Alpha 邀请码",
    invite_placeholder: "输入邀请码",
    invite_hint: "支持共享 Alpha 邀请码和一次性邀请码。",
    err_invite_empty: "继续前请输入您的 Alpha 邀请码。",
    err_skip_forbidden: "仅在 devnet Alpha 测试模式下允许跳过付款。",
    continue_stripe_btn: "继续前往 Stripe 测试界面",
    continue_stripe_busy_btn: "正在打开 Stripe 测试界面…",
    skip_stripe_btn: "跳过付款并认领测试账户",
    skip_stripe_busy_btn: "正在开通测试账户…",
    cancel_btn: "取消",
    sandbox_card_hint_strong: "Stripe 沙盒测试模式：",
    sandbox_card_hint_body: "不会向真实银行卡扣款。您可使用 4242 4242 4242 4242、任意未来有效期及任意 3 位 CVC 进行测试。",
    noscript_disclaimer: "仅限 Alpha 测试模式：数据存储为临时数据，随时可能被清除；绝不会向真实银行卡扣款。请输入邀请码以继续前往 Stripe 沙盒测试结账。",
};

static ALPHA_MODAL_RU: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "Режим альфа-теста — требуется приглашение",
    dialog_lead: "Введите код приглашения для продолжения. Ознакомьтесь с предупреждениями тестовой среды перед началом:",
    disclaimer_temp_storage_strong: "Временное хранилище: ",
    disclaimer_temp_storage_body: "Хранилище, бакеты и ключи devnet/alpha являются временными и могут быть удалены или сброшены в любой момент — не храните незаменимые данные без резервной копии.",
    disclaimer_no_charge_strong: "Карта не будет списана: ",
    disclaimer_no_charge_body: "Stripe работает в тестовой песочнице (4242 4242 4242 4242); реальные банковские карты никогда не списываются.",
    disclaimer_full_claim_strong: "Полный процесс получения через Stripe Sandbox: ",
    disclaimer_full_claim_body: "Завершите тестовую оплату на экране Stripe (4242 4242 4242 4242), чтобы создать реальный тестовый аккаунт S3 в devnet и открыть страницу получения /welcome.",
    invite_label: "Код приглашения на альфа-тест",
    invite_placeholder: "Введите код приглашения",
    invite_hint: "Поддерживаются как общие альфа-коды, так и одноразовые коды приглашения.",
    err_invite_empty: "Введите код приглашения перед продолжением.",
    err_skip_forbidden: "Пропуск оплаты разрешён только в тестовом режиме devnet alpha.",
    continue_stripe_btn: "Перейти к тестовому экрану Stripe",
    continue_stripe_busy_btn: "Открываем тестовый экран Stripe…",
    skip_stripe_btn: "Пропустить оплату и получить тестовый аккаунт",
    skip_stripe_busy_btn: "Создаём тестовый аккаунт…",
    cancel_btn: "Отмена",
    sandbox_card_hint_strong: "Тестовая песочница Stripe: ",
    sandbox_card_hint_body: "Реальные карты не списываются. Для теста можно использовать 4242 4242 4242 4242, любую будущую дату и любые 3 цифры CVC.",
    noscript_disclaimer: "Только режим альфа-теста: данные временные и могут быть удалены в любой момент; реальные карты никогда не списываются. Введите код приглашения, чтобы перейти к тестовой оплате Stripe.",
};

static ALPHA_MODAL_HI: AlphaInviteModalCopy = AlphaInviteModalCopy {
    dialog_title: "अल्फ़ा परीक्षण मोड — निमंत्रण आवश्यक",
    dialog_lead: "जारी रखने के लिए अपना अल्फ़ा निमंत्रण कोड दर्ज करें। आगे बढ़ने से पहले नीचे दी गई परीक्षण चेतावनियाँ पढ़ें:",
    disclaimer_temp_storage_strong: "अस्थायी संग्रहण: ",
    disclaimer_temp_storage_body: "Devnet/alpha संग्रहण, बकेट और कुंजियाँ अस्थायी हैं और किसी भी समय मिटाई या रीसेट की जा सकती हैं — बैकअप के बिना अपूरणीय डेटा न सहेजें।",
    disclaimer_no_charge_strong: "कार्ड से शुल्क नहीं कटेगा: ",
    disclaimer_no_charge_body: "Stripe सैंडबॉक्स परीक्षण मोड (4242 4242 4242 4242) में चलता है; वास्तविक क्रेडिट या डेबिट कार्ड से कभी शुल्क नहीं लिया जाता।",
    disclaimer_full_claim_strong: "पूर्ण Stripe सैंडबॉक्स क्लेम फ़्लो: ",
    disclaimer_full_claim_body: "वास्तविक devnet S3 खाता प्रोविज़न करने और अपना /welcome क्लेम किट खोलने के लिए Stripe सैंडबॉक्स परीक्षण चेकआउट स्क्रीन (4242 4242 4242 4242) पूरी करें।",
    invite_label: "अल्फ़ा निमंत्रण कोड",
    invite_placeholder: "निमंत्रण कोड दर्ज करें",
    invite_hint: "साझा अल्फ़ा कोड और एक-बार उपयोग होने वाले निमंत्रण कोड दोनों समर्थित हैं।",
    err_invite_empty: "जारी रखने से पहले कृपया अपना अल्फ़ा निमंत्रण कोड दर्ज करें।",
    err_skip_forbidden: "भुगतान छोड़ना केवल devnet अल्फ़ा परीक्षण मोड में अनुमत है।",
    continue_stripe_btn: "Stripe परीक्षण स्क्रीन पर जारी रखें",
    continue_stripe_busy_btn: "Stripe परीक्षण स्क्रीन खुल रही है…",
    skip_stripe_btn: "भुगतान छोड़ें और परीक्षण खाता क्लेम करें",
    skip_stripe_busy_btn: "परीक्षण खाता प्रोविज़न हो रहा है…",
    cancel_btn: "रद्द करें",
    sandbox_card_hint_strong: "Stripe सैंडबॉक्स परीक्षण मोड: ",
    sandbox_card_hint_body: "वास्तविक कार्ड से शुल्क नहीं कटेगा। आप 4242 4242 4242 4242, किसी भी भविष्य की तिथि और किसी भी 3-अंक CVC से परीक्षण कर सकते हैं।",
    noscript_disclaimer: "केवल अल्फ़ा परीक्षण मोड: डेटा संग्रहण अस्थायी है और किसी भी समय मिटाया जा सकता है; वास्तविक कार्ड से कभी शुल्क नहीं कटेगा। Stripe सैंडबॉक्स परीक्षण चेकआउट पर जाने के लिए निमंत्रण कोड दर्ज करें।",
};

pub const fn alpha_invite_modal_copy(locale: SiteLocale) -> &'static AlphaInviteModalCopy {
    match locale {
        SiteLocale::En => &ALPHA_MODAL_EN,
        SiteLocale::Es => &ALPHA_MODAL_ES,
        SiteLocale::Ar => &ALPHA_MODAL_AR,
        SiteLocale::Zh => &ALPHA_MODAL_ZH,
        SiteLocale::Ru => &ALPHA_MODAL_RU,
        SiteLocale::Hi => &ALPHA_MODAL_HI,
    }
}
