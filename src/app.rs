use crate::docs::Docs;
use crate::download::Download;
#[cfg(feature = "hydrate")]
use crate::i18n::DetailMode;
use crate::i18n::chrome::{chrome_copy, route_announced_parts};
use crate::i18n::docs_faq_simple::faq_simple_copy;
use crate::i18n::faq::{faq_copy, format_faq_web_vault_paragraph};
use crate::i18n::home::{format_price_sr_annual, home_copy};
use crate::i18n::home_mission_simple::{home_simple_copy, mission_simple_copy};
use crate::i18n::legal::terms_copy;
use crate::i18n::legal_simple::terms_plain_summary;
use crate::i18n::mission::{format_mission_web_vault_clause, mission_copy};
use crate::i18n::pricing::{
    account_status_state_label, alpha_invite_modal_copy, format_annual_price_sr,
    format_annual_submit_label, format_checkout_error_unavailable,
    format_checkout_fine_before_terms, format_meter_fallback_localized,
    format_meter_readout_localized, format_notices_heading, format_pass_checkout_fine_before_terms,
    format_payment_element_pay_btn, format_rotate_rate_limited_secs, format_rotated_alert,
    format_status_rate_limited_secs, format_topup_fine, format_topup_h2, format_topup_invalid_qty,
    format_topup_pack_option, format_topup_per_pack, format_topup_price_sr, format_topup_qty_label,
    format_topup_secret_mismatch, format_topup_submit_label, payment_element_copy, pricing_copy,
};
use crate::i18n::pricing_download_simple::pricing_simple_copy;
use crate::i18n::welcome::{
    WelcomePollMilestone, format_added_topup_value, format_claim_err_rate_limited,
    format_gib_localized, format_pair_rate_limited, format_poll_progress, format_rate_limited_lead,
    format_secretless_topup_h1, format_secretless_topup_lead, format_topup_added_lead,
    format_welcome_poll_milestone, welcome_copy,
};
use crate::i18n::{
    ALL_LOCALES, InMemoryDetailModeOverride, InMemoryLocaleOverride, META_SITE_LOCALE,
    META_VIEW_MODE, OneTimeSecretLiveFlag, SiteLocale, active_detail_mode, active_locale,
    build_inline_advanced_href, preserve_view_mode_href, render_prose_with_ltr_code,
    shell_detail_mode, shell_locale,
};
use crate::legal::{LawEnforcement, Privacy, Terms};
#[cfg(any(feature = "hydrate", test))]
use crate::vault_kit::VaultKitErrorCode;
use crate::vault_kit::{
    KitMode, MLKEM768_EK_LEN, NormalizedPairCode, ParsedRecoveryKitV1, ProfilePathMode,
    VaultKitError, X25519_KEY_LEN, ct_eq_bytes, decode_base64url_nopad_bounded,
    encode_base64url_nopad, encode_qr_matrix, encode_qr_svg_path_zeroizing, normalize_crockford_4,
    normalize_crockford_pair_code_12, seal_pair_envelope_local, validate_mlkem768_encaps_key,
    validate_x25519_public_key,
};
use leptos::prelude::*;
use leptos::text_prop::TextProp;
use leptos_meta::{Link, Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    SsrMode, StaticSegment,
    components::{A, ParentRoute, Route, Router, Routes},
    hooks::use_query_map,
    nested_router::Outlet,
};
use zeroize::{Zeroize, Zeroizing};

pub const PRICE_USD: u32 = 100;
pub const QUOTA_GB: u32 = 100;
pub const MONTHLY_QUOTA_GB: &str = "8.4";
pub const ANNUAL_DURATION_DAYS: u32 = 365;
pub const STARTER_PASS_PRICE_USD: u32 = 40;
pub const STARTER_PASS_QUOTA_GB: u32 = 40;
pub const STARTER_PASS_MONTHLY_QUOTA_GB: &str = "6.7";
pub const STARTER_PASS_DURATION_DAYS: u32 = 180;
pub const TOPUP_PRICE_USD: u32 = 10;
pub const TOPUP_QUOTA_GB: u32 = 10;
pub const MAX_TOPUP_QUANTITY: u32 = 10;
pub const MAX_PREPAID_TOPUP_QUANTITY: u32 = 2;

/// Sanitizes an `ak` query parameter on `/pricing` so prefilled `AWS_ACCESS_KEY_ID` values are
/// strictly bounded (`1..=36` ASCII alphanumeric characters) and normalized to uppercase `AKIA...`,
/// rejecting HTML/script metacharacters, whitespace, or arbitrary strings.
pub fn sanitize_prefill_access_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 36
        || !trimmed.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return String::new();
    }
    trimmed.to_ascii_uppercase()
}

/// Normalizes interactive user input inside `#topup-access-key-id` by stripping accidental
/// pasted whitespace and uppercasing ASCII characters so lowercase `akia...` pastes match
/// `s3nomi`'s uppercase `AKIA[A-Z0-9]{16}` keys.
pub fn normalize_topup_access_key_input(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace())
        .take(36)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Parses an optional `qty` / `quantity` value in `1..=MAX_TOPUP_QUANTITY` (`1..=10`),
/// defaulting to `1` when absent or out of range.
pub fn parse_prefill_topup_quantity(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|q| (1..=MAX_TOPUP_QUANTITY).contains(q))
        .unwrap_or(1)
}

const HOME_CLI_SNIPPET: &str = r#"export AWS_ACCESS_KEY_ID='AKIA...'
export AWS_SECRET_ACCESS_KEY='YOUR_ONE_TIME_SECRET_KEY'
export AWS_ENDPOINT_URL='https://s3.s3nomi.net'
export AWS_DEFAULT_REGION='eu-north-1'
export S3NOMI_BUCKET='sn-a7k9m2p4q8r3t5v2'

# configure explicit path-style S3 addressing against https://s3.s3nomi.net:
# (rclone: force_path_style = true | restic: -o s3.bucket-lookup=path | s3nomi-cli: native path-style default)
aws configure set default.s3.addressing_style path

# encrypt first (plaintext uploads are rejected with HTTP 403):
# prefer hybrid post-quantum X25519 + ML-KEM-768 recipients (`age-keygen -pq` -> age1pq1...):
age -r age1pq1... -o backup.tar.enc backup.tar
# or `age -p -o backup.tar.enc backup.tar` with >= 20 random words (>= 256-bit Grover-resistant passphrase)
aws --endpoint-url "$AWS_ENDPOINT_URL" s3 cp backup.tar.enc "s3://$S3NOMI_BUCKET/"
aws --endpoint-url "$AWS_ENDPOINT_URL" s3api put-bucket-versioning --bucket "$S3NOMI_BUCKET" \
  --versioning-configuration Status=Enabled
aws --endpoint-url "$AWS_ENDPOINT_URL" s3 ls "s3://$S3NOMI_BUCKET/""#;

/// Alternate `<link rel="alternate" hreflang="...">` tags for all 6 locales, Simplified Chinese
/// aliases (`zh-Hans`, `zh-CN` for Baidu/Sogou/360/Bing/Yandex), and `x-default` (`9` children `< 16`).
#[component]
fn HreflangLinks(canonical_path: &'static str) -> impl IntoView {
    let origin = crate::legal::active_site_origin();
    let en_href = format!("{origin}{}", SiteLocale::En.localize_path(canonical_path));
    let es_href = format!("{origin}{}", SiteLocale::Es.localize_path(canonical_path));
    let ar_href = format!("{origin}{}", SiteLocale::Ar.localize_path(canonical_path));
    let zh_href = format!("{origin}{}", SiteLocale::Zh.localize_path(canonical_path));
    let zh_hans_href = zh_href.clone();
    let zh_cn_href = zh_href.clone();
    let ru_href = format!("{origin}{}", SiteLocale::Ru.localize_path(canonical_path));
    let hi_href = format!("{origin}{}", SiteLocale::Hi.localize_path(canonical_path));
    let x_default_href = en_href.clone();
    view! {
        <Link rel="alternate" hreflang="en" href=en_href />
        <Link rel="alternate" hreflang="es" href=es_href />
        <Link rel="alternate" hreflang="ar" href=ar_href />
        <Link rel="alternate" hreflang="zh" href=zh_href />
        <Link rel="alternate" hreflang="zh-Hans" href=zh_hans_href />
        <Link rel="alternate" hreflang="zh-CN" href=zh_cn_href />
        <Link rel="alternate" hreflang="ru" href=ru_href />
        <Link rel="alternate" hreflang="hi" href=hi_href />
        <Link rel="alternate" hreflang="x-default" href=x_default_href />
    }
}

/// Search-engine crawler directives and localized high-intent keywords for indexable pages
/// (`3` children `< 16`). Keeping `<Meta name="keywords">` here keeps `PageMeta` at `13` children
/// and leaves `NoIndexPageMeta` (`/welcome`, `404`) keyword-free.
#[component]
fn CrawlerDirectiveMeta() -> impl IntoView {
    #[cfg(feature = "ssr")]
    let keywords_prop: TextProp = crate::i18n::seo_keywords_for_locale(active_locale()).into();
    #[cfg(not(feature = "ssr"))]
    let keywords_prop: TextProp =
        (move || crate::i18n::seo_keywords_for_locale(active_locale())).into();
    view! {
        <Meta
            name="robots"
            content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1"
        />
        <Meta name="applicable-device" content="pc,mobile" />
        <Meta name="keywords" content=keywords_prop />
    }
}

/// OpenGraph raster PNG image and Twitter/X large-image card tags (`10` children `< 16`).
#[component]
fn SocialCardMeta(title: TextProp, description: TextProp, origin: String) -> impl IntoView {
    let og_image_url = format!("{origin}/og-card.png");
    let twitter_image_url = og_image_url.clone();
    let og_alt = title.clone();
    let twitter_title = title;
    let twitter_desc = description;
    let twitter_alt = og_alt.clone();
    view! {
        <Meta property="og:image" content=og_image_url />
        <Meta property="og:image:type" content="image/png" />
        <Meta property="og:image:width" content="1200" />
        <Meta property="og:image:height" content="630" />
        <Meta property="og:image:alt" content=og_alt />
        <Meta name="twitter:card" content="summary_large_image" />
        <Meta name="twitter:title" content=twitter_title />
        <Meta name="twitter:description" content=twitter_desc />
        <Meta name="twitter:image" content=twitter_image_url />
        <Meta name="twitter:image:alt" content=twitter_alt />
    }
}

/// `og:locale:alternate` tags for the 5 locales other than the active locale.
#[component]
fn OgLocaleAlternates(active: SiteLocale) -> impl IntoView {
    crate::i18n::ALL_LOCALES
        .into_iter()
        .filter(|&l| l != active)
        .map(|l| view! { <Meta property="og:locale:alternate" content=l.og_locale() /> })
        .collect_view()
}

/// Emits a CSP-nonce-signed `<script type="application/ld+json">` structured-data block with `</`
/// escaped as `<\/` so embedded text can never terminate the `<script>` tag early.
#[component]
pub(crate) fn PageJsonLd(json: String) -> impl IntoView {
    let nonce = leptos::nonce::use_nonce().map(|n| n.to_string());
    let safe_json = json.replace("</", "<\\/");
    view! {
        <script type="application/ld+json" nonce=nonce inner_html=safe_json></script>
    }
}

pub(crate) fn build_home_json_ld(loc: SiteLocale) -> String {
    let origin = crate::legal::active_site_origin();
    let legal = crate::legal::active_legal_config();
    let page_url = format!("{origin}{}", loc.localize_path("/"));
    let description = home_simple_copy(loc).meta_description;
    let keywords = crate::i18n::seo_keywords_for_locale(loc);
    let feature_list = crate::i18n::seo_feature_list_for_locale(loc);
    serde_json::json!({
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "Organization",
                "name": "s3nomi",
                "legalName": legal.company_name,
                "url": origin,
                "logo": format!("{origin}/apple-touch-icon.png")
            },
            {
                "@type": "WebSite",
                "name": "s3nomi",
                "description": description,
                "url": page_url,
                "inLanguage": loc.code()
            },
            {
                "@type": "SoftwareApplication",
                "name": "s3nomi",
                "description": description,
                "keywords": keywords,
                "featureList": feature_list,
                "applicationCategory": "SecurityApplication",
                "operatingSystem": "Linux, Windows, macOS, Android, iOS, Web",
                "inLanguage": loc.code(),
                "url": page_url
            }
        ]
    })
    .to_string()
}

pub(crate) fn build_offer_json_ld(loc: SiteLocale, canonical_path: &str) -> String {
    let origin = crate::legal::active_site_origin();
    let page_url = format!("{origin}{}", loc.localize_path(canonical_path));
    let description = pricing_simple_copy(loc).meta_description;
    let keywords = crate::i18n::seo_keywords_for_locale(loc);
    let feature_list = crate::i18n::seo_feature_list_for_locale(loc);
    serde_json::json!({
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "s3nomi",
        "description": description,
        "keywords": keywords,
        "featureList": feature_list,
        "applicationCategory": "SecurityApplication",
        "operatingSystem": "Linux, Windows, macOS, Android, iOS, Web",
        "url": page_url,
        "inLanguage": loc.code(),
        "offers": {
            "@type": "AggregateOffer",
            "lowPrice": "40.00",
            "highPrice": "100.00",
            "priceCurrency": "USD",
            "offerCount": 3
        }
    })
    .to_string()
}

pub(crate) fn build_faq_json_ld(loc: SiteLocale, is_adv: bool) -> String {
    let pairs: Vec<(&str, String)> = if !is_adv {
        faq_simple_copy(loc)
            .items
            .iter()
            .map(|item| (item.question, item.answer.to_owned()))
            .collect()
    } else {
        let f = faq_copy(loc);
        vec![
            (f.q1_autonomi_q, f.q1_autonomi_a.to_owned()),
            (
                f.q2_tools_q,
                format!(
                    "{}{}{}",
                    f.q2_tools_before_link, f.q2_download_link_label, f.q2_tools_after_link
                ),
            ),
            (f.q3_plaintext_q, f.q3_plaintext_a.to_owned()),
            (
                f.q4_recover_q,
                format!(
                    "{}{}{} {}",
                    f.q4_recover_p1_before_setup_link,
                    f.q4_setup_link_label,
                    f.q4_recover_p1_after_setup_link,
                    f.q4_recover_p2_guardian_s3g
                ),
            ),
            (
                f.q5_visibility_q,
                format!(
                    "{}{}{}",
                    f.q5_visibility_before_privacy,
                    f.q5_privacy_link_label,
                    f.q5_visibility_after_privacy
                ),
            ),
            (f.q6_durable_q, f.q6_durable_a.to_owned()),
            (
                f.q7_quotas_q,
                format!(
                    "{}{}{} {}",
                    f.q7_quotas_p1_before_topup_link,
                    f.q7_topup_link_label,
                    f.q7_quotas_p1_after_topup_link,
                    f.q7_quotas_p2_binary_gib_and_cycle_math
                ),
            ),
            (f.q8_delete_copy_q, f.q8_delete_copy_a.to_owned()),
            (
                f.q9_billing_q,
                format!(
                    "{} {}{}{} {}",
                    f.q9_billing_p1,
                    f.q9_billing_p2_before_link,
                    f.q9_manage_billing_link_label,
                    f.q9_billing_p2_after_link,
                    f.q9_zero_email_keys_note
                ),
            ),
            (
                f.q10_rotate_q,
                format!(
                    "{}{}{} {}",
                    f.q10_rotate_p1_before_link,
                    f.q10_rotate_link_label,
                    f.q10_rotate_p1_after_link,
                    f.q10_rotate_p2_zero_email
                ),
            ),
            (
                f.q11_open_source_q,
                format!(
                    "{}{}{}",
                    f.q11_open_source_before_mission,
                    f.q11_mission_link_label,
                    f.q11_open_source_after_mission
                ),
            ),
            (
                f.q12_pq_q,
                format!(
                    "{} {} {}",
                    f.q12_pq_protected_p1, f.q12_pq_grover_p2, f.q12_pq_boundaries_p3
                ),
            ),
            (f.q13_giftcard_tor_q, f.q13_giftcard_tor_a.to_owned()),
            (
                f.q14_breach_immutable_q,
                f.q14_breach_immutable_a.to_owned(),
            ),
        ]
    };
    let entities: Vec<serde_json::Value> = pairs
        .into_iter()
        .map(|(q, a)| {
            serde_json::json!({
                "@type": "Question",
                "name": q,
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": a
                }
            })
        })
        .collect();
    serde_json::json!({
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "inLanguage": loc.code(),
        "mainEntity": entities
    })
    .to_string()
}

pub(crate) fn build_docs_json_ld(loc: SiteLocale, headline: &str, description: &str) -> String {
    let origin = crate::legal::active_site_origin();
    let page_url = format!("{origin}{}", loc.localize_path("/docs"));
    serde_json::json!({
        "@context": "https://schema.org",
        "@type": "TechArticle",
        "headline": headline,
        "description": description,
        "keywords": crate::i18n::seo_keywords_for_locale(loc),
        "url": page_url,
        "inLanguage": loc.code()
    })
    .to_string()
}

/// Per-route SEO, canonical URL, hreflang alternates, crawler directives, OpenGraph, and Twitter
/// Card `<head>` metadata (`13` children `< 16`).
#[component]
pub(crate) fn PageMeta(
    #[prop(into)] title: TextProp,
    #[prop(into)] description: TextProp,
    canonical_path: &'static str,
) -> impl IntoView {
    let origin = crate::legal::active_site_origin();
    let loc = active_locale();
    let canonical_url = format!("{origin}{}", loc.localize_path(canonical_path));
    #[cfg(feature = "ssr")]
    let (title, description, og_url, og_locale_prop): (TextProp, TextProp, TextProp, TextProp) = (
        title.get().into_owned().into(),
        description.get().into_owned().into(),
        canonical_url.clone().into(),
        loc.og_locale().into(),
    );
    #[cfg(not(feature = "ssr"))]
    let (og_url, og_locale_prop): (TextProp, TextProp) = {
        let origin_og = origin.clone();
        (
            (move || {
                format!(
                    "{origin_og}{}",
                    active_locale().localize_path(canonical_path)
                )
            })
            .into(),
            (move || active_locale().og_locale()).into(),
        )
    };
    let title_og = title.clone();
    let desc_og = description.clone();
    let title_social = title.clone();
    let desc_social = description.clone();

    view! {
        <Title text=title />
        <Meta name="description" content=description />
        <Link rel="canonical" href=canonical_url />
        <Meta property="og:type" content="website" />
        <Meta property="og:site_name" content="s3nomi" />
        <Meta property="og:locale" content=og_locale_prop />
        <Meta property="og:title" content=title_og />
        <Meta property="og:description" content=desc_og />
        <Meta property="og:url" content=og_url />
        <CrawlerDirectiveMeta />
        <SocialCardMeta title=title_social description=desc_social origin=origin />
        <OgLocaleAlternates active=loc />
        <HreflangLinks canonical_path=canonical_path />
    }
}

/// Per-route `<head>` metadata for non-indexable pages (`/welcome` and `404 NotFound`),
/// omitting `canonical` and `og:url` so query parameters (`session_id`) are never echoed into DOM metadata.
#[component]
fn NoIndexPageMeta(
    #[prop(into)] title: TextProp,
    #[prop(into)] description: TextProp,
) -> impl IntoView {
    #[cfg(feature = "ssr")]
    let (title, description): (TextProp, TextProp) = (
        title.get().into_owned().into(),
        description.get().into_owned().into(),
    );
    view! {
        <Title text=title />
        <Meta name="description" content=description />
        <Meta name="robots" content="noindex, nofollow" />
    }
}

/// Emits legal, locale, view-mode, public-origin, Stripe publishable-key, and non-secret
/// closed-beta gate SSR-to-WASM hydration `<meta>` tags (`11` children `< 16`).
#[component]
fn HydrationLegalMetas() -> impl IntoView {
    let legal = crate::legal::active_legal_config();
    let site_origin = crate::legal::active_site_origin();
    let locale_code = shell_locale().code();
    let view_mode_code = shell_detail_mode().code();
    let gate = crate::legal::active_checkout_gate_config();
    let stripe_pub = crate::legal::active_stripe_public_config();
    view! {
        <meta name=crate::legal::META_LEGAL_COMPANY content=legal.company_name />
        <meta name=crate::legal::META_LEGAL_ADDRESS content=legal.company_address />
        <meta name=crate::legal::META_LEGAL_STATE content=legal.governing_state />
        <meta name=crate::legal::META_LEGAL_EMAIL content=legal.contact_email />
        <meta name=crate::legal::META_SITE_URL content=site_origin />
        <meta name=META_SITE_LOCALE content=locale_code />
        <meta name=META_VIEW_MODE content=view_mode_code />
        <meta
            name=crate::legal::META_CHECKOUT_PAUSED
            content=if gate.checkout_paused { "1" } else { "0" }
        />
        <meta
            name=crate::legal::META_BETA_INVITE_REQUIRED
            content=if gate.beta_invite_required { "1" } else { "0" }
        />
        <meta
            name=crate::legal::META_DEVNET_ALPHA_MODE
            content=if gate.devnet_alpha_mode { "true" } else { "false" }
        />
        <meta
            name=crate::legal::META_STRIPE_PUBLISHABLE_KEY
            content=stripe_pub.publishable_key.unwrap_or_default()
        />
    }
}

/// Emits app-release URL, version, and pinned SHA-256 SSR-to-WASM hydration `<meta>` tags
/// (`14` children) so every `view!` stays strictly below `tachys`'s 16-child tuple limit.
#[component]
fn HydrationAppReleaseMetas() -> impl IntoView {
    let app_rel = crate::download::active_app_release_config();
    let platform_availability = app_rel.platform_availability_meta_value();
    let effective_cli_linux = app_rel
        .effective_sha256_cli_linux()
        .unwrap_or_default()
        .to_string();
    view! {
        <meta name=crate::download::META_WEB_APP_URL content=app_rel.web_app_url />
        <meta name=crate::download::META_RELEASES_URL content=app_rel.releases_base_url />
        <meta
            name=crate::download::META_RELEASE_MANIFEST_URL
            content=app_rel.release_manifest_url.unwrap_or_default()
        />
        <meta name=crate::download::META_APP_VERSION content=app_rel.app_version />
        <meta
            name=crate::download::META_IOS_URL
            content=app_rel.ios_app_url.unwrap_or_default()
        />
        <meta
            name=crate::download::META_PORTAL_LOGIN_URL
            content=app_rel.stripe_portal_login_url.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_LINUX
            content=app_rel.sha256_linux.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_MACOS
            content=app_rel.sha256_macos.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_WINDOWS
            content=app_rel.sha256_windows.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_ANDROID
            content=app_rel.sha256_android.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_CLI
            content=effective_cli_linux
        />
        <meta
            name=crate::download::META_SHA256_CLI_MACOS
            content=app_rel.sha256_cli_macos.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_CLI_WINDOWS
            content=app_rel.sha256_cli_windows.unwrap_or_default()
        />
        <meta
            name=crate::download::META_PLATFORM_AVAILABILITY
            content=platform_availability
        />
    }
}

/// Emits SSR-to-WASM configuration `<meta>` tags split across two sub-components (`< 16` children
/// each) so `<head>` stays strictly below `tachys`'s 16-child tuple limit (preventing `view!` from
/// auto-boxing `<MetaTags />` into `AnyView`, which breaks `SsrMode::Async` `<Suspense>` flushing).
#[component]
fn HydrationConfigMetas() -> impl IntoView {
    view! {
        <HydrationLegalMetas />
        <HydrationAppReleaseMetas />
    }
}

/// Full HTML document used by the server renderer.
pub fn shell(options: LeptosOptions) -> impl IntoView {
    let loc = shell_locale();
    view! {
        <!DOCTYPE html>
        <html lang=loc.code() dir=loc.dir()>
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <meta name="color-scheme" content="light dark" />
                <link rel="icon" href="/favicon.ico" sizes="48x48" />
                <link rel="icon" type="image/png" sizes="96x96" href="/favicon-96x96.png" />
                <link rel="icon" type="image/png" sizes="48x48" href="/favicon-48x48.png" />
                <link rel="icon" type="image/svg+xml" sizes="any" href="/favicon.svg" />
                <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
                <HydrationConfigMetas />
                <AutoReload options=options.clone() />
                <HydrationScripts options=options.clone() />
                <MetaTags />
            </head>
            <body>
                <App />
            </body>
        </html>
    }
}

/// Synchronizes `<html lang dir>` and `#fragment` anchor targets across initial hydration,
/// client-side `<A>` route transitions, and in-memory one-time-secret language toggles: opens
/// target `<details id="...">` disclosures (such as `/faq#manage-billing` and `/faq#rotate-keys`),
/// scrolls the target element into view after mount, and clears any `InMemoryLocaleOverride`
/// whenever `location.pathname` actually changes across real navigation.
///
/// NOTE: Must return `()` identically across both `ssr` and `hydrate` targets so `tachys`'s
/// `<body>` hydration cursor never diverges between SSR placeholder comments (`<!>`) and
/// `leptos_meta::Html` (`HtmlView`).
#[component]
fn RouteHashSync() -> impl IntoView {
    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            let loc = active_locale();
            s3nomi_replace_url_and_html_lang_dir("", loc.code(), loc.dir());
        });
        let location = leptos_router::hooks::use_location();
        let in_mem = use_context::<InMemoryLocaleOverride>();
        let in_mem_detail = use_context::<InMemoryDetailModeOverride>();
        let popstate_handle: StoredValue<JsTimerHandle, LocalStorage> =
            StoredValue::new_local(None);
        let pop_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            if let Some(ovr) = in_mem_detail {
                let mode = if s3nomi_current_url_is_advanced() {
                    DetailMode::Advanced
                } else {
                    DetailMode::Simple
                };
                ovr.0.set(Some(mode));
            }
        }) as Box<dyn FnMut()>);
        let pop_id = s3nomi_on_popstate(&pop_cb);
        let _ = popstate_handle.try_update_value(|slot| *slot = Some((pop_id, pop_cb)));
        on_cleanup(move || {
            if let Some((pid, _)) = popstate_handle
                .try_update_value(|slot| slot.take())
                .flatten()
            {
                s3nomi_off_popstate(pid);
            }
        });
        let prev_path: StoredValue<Option<String>> = StoredValue::new(None);
        let prev_hash: StoredValue<Option<String>> = StoredValue::new(None);
        Effect::new(move |_| {
            let path = location.pathname.get();
            let (is_initial, changed) = prev_path.with_value(|prev| match prev {
                None => (true, false),
                Some(p) => (false, p != &path),
            });
            prev_path.set_value(Some(path.clone()));
            if changed {
                if let Some(ovr) = in_mem {
                    ovr.0.set(None);
                }
                if let Some(d_ovr) = in_mem_detail {
                    d_ovr.0.set(None);
                }
            }
            let hash = location.hash.get();
            let is_initial_or_path_change = is_initial || changed;
            let hash_changed_same_page = !is_initial_or_path_change
                && prev_hash.with_value(|ph| ph.as_deref() != Some(hash.as_str()));
            prev_hash.set_value(Some(hash.clone()));

            let search = location.search.get();
            let has_post_redirect_error = [
                "topup_error=",
                "renew_error=",
                "billing_error=",
                "rotate_error=",
                "status_error=",
                "checkout_error=",
            ]
            .iter()
            .any(|k| search.contains(k));
            if !hash.is_empty() {
                if hash_changed_same_page {
                    s3nomi_sync_hash_target(&hash, true);
                } else if is_initial_or_path_change {
                    s3nomi_sync_hash_target(&hash, !has_post_redirect_error);
                }
                if changed {
                    s3nomi_clear_route_announcer();
                }
            } else if changed {
                let path_loc =
                    crate::i18n::resolve_locale_from_path_and_query(&path, Some(&search));
                let (prefix, suffix) = route_announced_parts(path_loc);
                s3nomi_announce_route_and_focus_main(
                    prefix.unwrap_or_default(),
                    suffix.unwrap_or_default(),
                    !has_post_redirect_error,
                );
            }
        });
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = route_announced_parts;
    }
}

/// Content-hashed `/pkg/s3nomi_site.css?v=<fnv1a64>` href so `style/main.css` updates bust
/// browser caches immediately across both `cargo leptos watch` live reloads and production deploys.
pub fn main_css_href() -> &'static str {
    static HREF: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HREF.get_or_init(|| {
        const CSS_BYTES: &[u8] = include_str!("../style/main.css").as_bytes();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut i = 0;
        while i < CSS_BYTES.len() {
            h ^= CSS_BYTES[i] as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
            i += 1;
        }
        format!("/pkg/s3nomi_site.css?v={h:016x}")
    })
    .as_str()
}

/// Exposes `leptos_router::location::Location` directly in Leptos context inside `<Router>`
/// (`leptos_router::Router` only provides its private `RouterContext`), so `active_locale()` and
/// `<LanguageSwitcher />` reactively track client-side pathname/query transitions without full
/// page reloads while callers outside `<Router>` (`shell()`) still fall back safely to `None`.
#[component(transparent)]
fn RouterLocationScope<Chil>(children: TypedChildren<Chil>) -> impl IntoView
where
    Chil: IntoView,
{
    provide_context(leptos_router::hooks::use_location());
    let children = children.into_inner();
    children()
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    provide_context(InMemoryLocaleOverride(RwSignal::new(None)));
    provide_context(InMemoryDetailModeOverride(RwSignal::new(None)));
    provide_context(OneTimeSecretLiveFlag(RwSignal::new(false)));

    let on_skip_link_click = move |_ev: leptos::ev::MouseEvent| {
        #[cfg(feature = "hydrate")]
        {
            // `leptos_router` intercepts same-origin `<a href="#main">` clicks with
            // `preventDefault()`, which suppresses native browser focus transfer onto
            // `<main id="main" tabindex="-1">`. Explicitly move focus so keyboard `Tab`
            // navigation skips `<header>` (WCAG 2.1 SC 2.4.1 Bypass Blocks).
            s3nomi_focus_element_by_id("main");
        }
    };

    view! {
        <Stylesheet id="leptos" href=main_css_href() />

        <Router>
            <RouterLocationScope>
                <a class="skip-link" href="#main" on:click=on_skip_link_click>
                {move || chrome_copy(active_locale()).skip_to_main}
            </a>
            <div
                id="s3nomi-route-announcer"
                class="visually-hidden"
                role="status"
                aria-live="polite"
                aria-atomic="true"
            ></div>
            <RouteHashSync />
            <SiteHeader />
            <main id="main" tabindex="-1">
                <Routes fallback=NotFound>
                    <Route path=StaticSegment("") view=Home />
                    <Route path=StaticSegment("pricing") view=Pricing />
                    <Route path=StaticSegment("download") view=Download />
                    <Route path=StaticSegment("mission") view=Mission />
                    <Route path=StaticSegment("faq") view=Faq />
                    <Route path=StaticSegment("docs") view=Docs />
                    <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                    <Route path=StaticSegment("terms") view=Terms />
                    <Route path=StaticSegment("privacy") view=Privacy />
                    <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    <ParentRoute path=StaticSegment("es") view=Outlet>
                        <Route path=StaticSegment("") view=Home />
                        <Route path=StaticSegment("pricing") view=Pricing />
                        <Route path=StaticSegment("download") view=Download />
                        <Route path=StaticSegment("mission") view=Mission />
                        <Route path=StaticSegment("faq") view=Faq />
                        <Route path=StaticSegment("docs") view=Docs />
                        <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                        <Route path=StaticSegment("terms") view=Terms />
                        <Route path=StaticSegment("privacy") view=Privacy />
                        <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    </ParentRoute>
                    <ParentRoute path=StaticSegment("ar") view=Outlet>
                        <Route path=StaticSegment("") view=Home />
                        <Route path=StaticSegment("pricing") view=Pricing />
                        <Route path=StaticSegment("download") view=Download />
                        <Route path=StaticSegment("mission") view=Mission />
                        <Route path=StaticSegment("faq") view=Faq />
                        <Route path=StaticSegment("docs") view=Docs />
                        <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                        <Route path=StaticSegment("terms") view=Terms />
                        <Route path=StaticSegment("privacy") view=Privacy />
                        <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    </ParentRoute>
                    <ParentRoute path=StaticSegment("zh") view=Outlet>
                        <Route path=StaticSegment("") view=Home />
                        <Route path=StaticSegment("pricing") view=Pricing />
                        <Route path=StaticSegment("download") view=Download />
                        <Route path=StaticSegment("mission") view=Mission />
                        <Route path=StaticSegment("faq") view=Faq />
                        <Route path=StaticSegment("docs") view=Docs />
                        <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                        <Route path=StaticSegment("terms") view=Terms />
                        <Route path=StaticSegment("privacy") view=Privacy />
                        <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    </ParentRoute>
                    <ParentRoute path=StaticSegment("ru") view=Outlet>
                        <Route path=StaticSegment("") view=Home />
                        <Route path=StaticSegment("pricing") view=Pricing />
                        <Route path=StaticSegment("download") view=Download />
                        <Route path=StaticSegment("mission") view=Mission />
                        <Route path=StaticSegment("faq") view=Faq />
                        <Route path=StaticSegment("docs") view=Docs />
                        <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                        <Route path=StaticSegment("terms") view=Terms />
                        <Route path=StaticSegment("privacy") view=Privacy />
                        <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    </ParentRoute>
                    <ParentRoute path=StaticSegment("hi") view=Outlet>
                        <Route path=StaticSegment("") view=Home />
                        <Route path=StaticSegment("pricing") view=Pricing />
                        <Route path=StaticSegment("download") view=Download />
                        <Route path=StaticSegment("mission") view=Mission />
                        <Route path=StaticSegment("faq") view=Faq />
                        <Route path=StaticSegment("docs") view=Docs />
                        <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                        <Route path=StaticSegment("terms") view=Terms />
                        <Route path=StaticSegment("privacy") view=Privacy />
                        <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                    </ParentRoute>
                </Routes>
            </main>
            <SiteFooter />
            </RouterLocationScope>
        </Router>
    }
}

/// s3nomi 'S' snake brand mark icon with a pink forked tongue.
/// Naming and SVG geometry are aligned with `S3nomiSnakeIcon` in `s3nomi_app`.
#[component]
pub fn S3nomiSnakeIcon() -> impl IntoView {
    view! {
        <svg
            id="s3nomi-snake-icon"
            class="brand-mark s3nomi-snake-icon"
            viewBox="0 0 32 32"
            aria-hidden="true"
            focusable="false"
        >
            <rect width="32" height="32" rx="9" fill="currentColor" />
            <path
                class="snake-tongue"
                d="M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3"
                fill="none"
                stroke="var(--snake-tongue, #ff9ec0)"
                stroke-width="1.35"
                stroke-linecap="round"
                stroke-linejoin="round"
            />
            <path
                class="snake-body"
                d="M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6"
                fill="none"
                stroke="var(--on-accent)"
                stroke-width="2.4"
                stroke-linecap="round"
            />
        </svg>
    }
}

/// Zero-JS accessible `<details class="lang-menu">` language switcher rendered in both header
/// and footer using plain `<a href=...>` links (`aria-current="true"` on active locale, never
/// `aria-current="page"`). In hydrated WASM mode when a one-time burned secret is live on screen,
/// clicking a language switches in-memory without reloading or discarding the secret.
#[component]
fn LanguageSwitcher(menu_id: &'static str) -> impl IntoView {
    let location = use_context::<leptos_router::location::Location>();
    let in_mem = use_context::<InMemoryLocaleOverride>();
    let one_time_live = use_context::<OneTimeSecretLiveFlag>();
    // Defer `/welcome?session_id=cs_...` query propagation until post-hydration so unverified
    // `session_id` capability tokens are never echoed into SSR `<header>`/`<footer>` HTML (`2.9.3`).
    let hydrated = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        hydrated.set(true);
    });

    let on_keydown = move |ev: leptos::ev::KeyboardEvent| {
        #[cfg(feature = "hydrate")]
        {
            if ev.key() == "Escape" {
                ev.prevent_default();
                s3nomi_close_lang_menu(menu_id, true);
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&ev, menu_id);
        }
    };

    move || {
        let curr_loc = active_locale();
        let mode = active_detail_mode();
        let ch = chrome_copy(curr_loc);
        let pathname = location
            .as_ref()
            .map(|l| l.pathname.get())
            .unwrap_or_else(|| curr_loc.localize_path("/"));
        let is_welcome_path = crate::i18n::strip_locale_prefix(&pathname)
            .0
            .trim_end_matches('/')
            == "/welcome";
        let allow_query = !is_welcome_path || hydrated.get();
        let search_opt = allow_query
            .then(|| {
                location
                    .as_ref()
                    .map(|l| l.search.get())
                    .filter(|s| !s.is_empty())
            })
            .flatten();
        let summary_aria = format!("{}: {}", ch.lang_switcher_aria, curr_loc.endonym());
        let list_items = ALL_LOCALES
            .into_iter()
            .map(|opt| {
                let href =
                    opt.build_safe_switcher_href_with_mode(&pathname, search_opt.as_deref(), mode);
                let href_click = href.clone();
                let is_active = opt == curr_loc;
                let on_opt_click = move |ev: leptos::ev::MouseEvent| {
                    #[cfg(feature = "hydrate")]
                    {
                        let secret_live = one_time_live.is_some_and(|f| f.0.get_untracked());
                        if secret_live {
                            ev.prevent_default();
                            if let Some(ovr) = in_mem {
                                ovr.0.set(Some(opt));
                            }
                            s3nomi_replace_url_and_html_lang_dir(
                                &href_click,
                                opt.code(),
                                opt.dir(),
                            );
                            s3nomi_close_lang_menu(menu_id, false);
                        } else {
                            s3nomi_close_lang_menu(menu_id, false);
                        }
                    }
                    #[cfg(not(feature = "hydrate"))]
                    {
                        let _ = (&ev, &href_click, &in_mem, &one_time_live, menu_id);
                    }
                };
                view! {
                    <li>
                        <a
                            href=href
                            lang=opt.code()
                            dir=opt.dir()
                            hreflang=opt.code()
                            data-s3nomi-lang-switch="1"
                            aria-current=if is_active { Some("true") } else { None }
                            on:click=on_opt_click
                        >
                            <span>{opt.endonym()}</span>
                        </a>
                    </li>
                }
            })
            .collect_view();

        view! {
            <details id=menu_id class="lang-menu" on:keydown=on_keydown>
                <summary aria-label=summary_aria>
                    <span lang=curr_loc.code() dir=curr_loc.dir()>{curr_loc.endonym()}</span>
                </summary>
                <ul class="lang-menu-list" role="list" aria-label=ch.lang_menu_label>
                    {list_items}
                </ul>
            </details>
        }
    }
}

/// Progressive-enhancement inline link that switches into `DetailMode::Advanced`
/// (`?view=advanced[#anchor]`), navigating cleanly without JS and flipping in-memory
/// without reloading or discarding revealed secrets when hydrated.
#[component]
pub(crate) fn InlineAdvancedSwitch(
    label: &'static str,
    #[prop(optional)] anchor: Option<&'static str>,
) -> impl IntoView {
    let location = use_context::<leptos_router::location::Location>();
    let in_mem_detail = use_context::<InMemoryDetailModeOverride>();
    let hydrated = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        hydrated.set(true);
    });

    move || {
        let loc = active_locale();
        let raw_pathname = location
            .as_ref()
            .map(|l| l.pathname.get())
            .unwrap_or_else(|| loc.localize_path("/"));
        let pathname = loc.localize_known_pathname(&raw_pathname);
        let is_welcome_path = crate::i18n::strip_locale_prefix(&pathname)
            .0
            .trim_end_matches('/')
            == "/welcome";
        let allow_query = !is_welcome_path || hydrated.get();
        let search_opt = allow_query
            .then(|| {
                location
                    .as_ref()
                    .map(|l| l.search.get())
                    .filter(|s| !s.is_empty())
            })
            .flatten();
        let href = build_inline_advanced_href(&pathname, search_opt.as_deref(), anchor);
        let anchor_str = anchor.unwrap_or("");
        let on_click = move |ev: leptos::ev::MouseEvent| {
            #[cfg(feature = "hydrate")]
            {
                if ev.button() != 0
                    || ev.meta_key()
                    || ev.ctrl_key()
                    || ev.shift_key()
                    || ev.alt_key()
                {
                    return;
                }
                ev.prevent_default();
                if let Some(d_ovr) = in_mem_detail {
                    d_ovr.0.set(Some(DetailMode::Advanced));
                }
                let announced = chrome_copy(active_locale()).view_mode_announced_advanced;
                s3nomi_set_view_mode_url_and_announce(true, anchor_str, announced, "");
            }
            #[cfg(not(feature = "hydrate"))]
            {
                let _ = (&ev, &in_mem_detail, anchor_str);
            }
        };

        view! {
            <a
                class="inline-advanced-switch"
                href=href
                data-s3nomi-view-switch="1"
                on:click=on_click
            >
                {label}
            </a>
        }
    }
}

/// Builds a safe inline switch URL targeting `current_pathname` in `DetailMode::Simple`
/// (stripping `view=advanced` while preserving whitelisted `ak`/`qty` on `/pricing` and
/// validated `session_id` on `/welcome` strictly when callers pass `raw_query`), plus an
/// optional `#anchor` fragment.
pub(crate) fn build_inline_simple_href(
    current_pathname: &str,
    raw_query: Option<&str>,
    anchor: Option<&str>,
) -> String {
    let loc = crate::i18n::resolve_locale_from_path_and_query(current_pathname, raw_query);
    let base_href = loc.build_safe_switcher_href_with_mode(
        current_pathname,
        raw_query,
        crate::i18n::DetailMode::Simple,
    );
    match anchor.map(str::trim).filter(|s| !s.is_empty()) {
        Some(a) => {
            let clean = a.trim_start_matches('#');
            if clean.is_empty() {
                base_href
            } else {
                format!("{base_href}#{clean}")
            }
        }
        None => base_href,
    }
}

/// Progressive-enhancement inline link that switches back into `DetailMode::Simple`
/// (stripping `view=advanced` while keeping whitelisted parameters and optional `#anchor`),
/// navigating cleanly without JS and flipping in-memory without reloading or discarding
/// revealed one-time secrets when hydrated.
#[component]
pub(crate) fn InlineSimpleSwitch(#[prop(optional)] anchor: Option<&'static str>) -> impl IntoView {
    let location = use_context::<leptos_router::location::Location>();
    let in_mem_detail = use_context::<InMemoryDetailModeOverride>();
    let hydrated = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        hydrated.set(true);
    });

    move || {
        let loc = active_locale();
        let raw_pathname = location
            .as_ref()
            .map(|l| l.pathname.get())
            .unwrap_or_else(|| loc.localize_path("/"));
        let pathname = loc.localize_known_pathname(&raw_pathname);
        let is_welcome_path = crate::i18n::strip_locale_prefix(&pathname)
            .0
            .trim_end_matches('/')
            == "/welcome";
        let allow_query = !is_welcome_path || hydrated.get();
        let search_opt = allow_query
            .then(|| {
                location
                    .as_ref()
                    .map(|l| l.search.get())
                    .filter(|s| !s.is_empty())
            })
            .flatten();
        let href = build_inline_simple_href(&pathname, search_opt.as_deref(), anchor);
        let anchor_str = anchor.unwrap_or("");
        let label = chrome_copy(loc).inline_simple_switch_label;
        let on_click = move |ev: leptos::ev::MouseEvent| {
            #[cfg(feature = "hydrate")]
            {
                if ev.button() != 0
                    || ev.meta_key()
                    || ev.ctrl_key()
                    || ev.shift_key()
                    || ev.alt_key()
                {
                    return;
                }
                ev.prevent_default();
                if let Some(d_ovr) = in_mem_detail {
                    d_ovr.0.set(Some(crate::i18n::DetailMode::Simple));
                }
                let announced = chrome_copy(active_locale()).view_mode_announced_simple;
                s3nomi_set_view_mode_url_and_announce(false, anchor_str, announced, "");
            }
            #[cfg(not(feature = "hydrate"))]
            {
                let _ = (&ev, &in_mem_detail, anchor_str);
            }
        };

        view! {
            <a
                class="inline-advanced-switch inline-simple-switch"
                href=href
                data-s3nomi-simple-switch="1"
                on:click=on_click
            >
                {label}
            </a>
        }
    }
}

/// Progressive-enhancement `"Advanced"` toggle rendered as a native `<form method="get">`
/// in both header and footer (zero cookies, zero `localStorage`, zero `aria-current` collision).
#[component]
fn DetailLevelToggle(toggle_id: &'static str) -> impl IntoView {
    let location = use_context::<leptos_router::location::Location>();
    let in_mem_detail = use_context::<InMemoryDetailModeOverride>();
    let hydrated = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        hydrated.set(true);
    });

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            let next_adv = !active_detail_mode().is_advanced();
            let next_mode = if next_adv {
                DetailMode::Advanced
            } else {
                DetailMode::Simple
            };
            if let Some(d_ovr) = in_mem_detail {
                d_ovr.0.set(Some(next_mode));
            }
            let ch = chrome_copy(active_locale());
            let announced = if next_adv {
                ch.view_mode_announced_advanced
            } else {
                ch.view_mode_announced_simple
            };
            s3nomi_set_view_mode_url_and_announce(next_adv, "", announced, toggle_id);
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&ev, &in_mem_detail, toggle_id);
        }
    };

    move || {
        let loc = active_locale();
        let ch = chrome_copy(loc);
        let is_adv = active_detail_mode().is_advanced();
        let raw_pathname = location
            .as_ref()
            .map(|l| l.pathname.get())
            .unwrap_or_else(|| loc.localize_path("/"));
        let pathname = loc.localize_known_pathname(&raw_pathname);
        let base_path = crate::i18n::strip_locale_prefix(&pathname)
            .0
            .trim_end_matches('/');
        let is_welcome_path = base_path == "/welcome";
        let is_pricing_path = base_path == "/pricing";
        let allow_query = !is_welcome_path || hydrated.get();
        let search_opt = allow_query
            .then(|| {
                location
                    .as_ref()
                    .map(|l| l.search.get())
                    .filter(|s| !s.is_empty())
            })
            .flatten();

        let kept_session_id = if is_welcome_path && hydrated.get() {
            search_opt
                .as_deref()
                .and_then(|q| crate::i18n::extract_raw_query_value(q, "session_id"))
                .filter(|sid| is_safe_session_id_for_url(sid))
        } else {
            None
        };
        let kept_ak = if is_pricing_path {
            search_opt
                .as_deref()
                .and_then(|q| crate::i18n::extract_raw_query_value(q, "ak"))
                .map(|raw| sanitize_prefill_access_key(&raw))
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let kept_qty = if is_pricing_path {
            search_opt
                .as_deref()
                .and_then(|q| {
                    crate::i18n::extract_raw_query_value(q, "qty")
                        .or_else(|| crate::i18n::extract_raw_query_value(q, "quantity"))
                })
                .and_then(|raw| raw.trim().parse::<u32>().ok())
                .filter(|q| (1..=MAX_TOPUP_QUANTITY).contains(q))
                .map(|q| q.to_string())
        } else {
            None
        };

        let action_path = pathname;
        view! {
            <form method="get" action=action_path class="view-mode-form" on:submit=on_submit>
                {kept_session_id.map(|sid| view! {
                    <input type="hidden" name="session_id" value=sid />
                })}
                {kept_ak.map(|ak| view! {
                    <input type="hidden" name="ak" value=ak />
                })}
                {kept_qty.map(|qty| view! {
                    <input type="hidden" name="qty" value=qty />
                })}
                {(!is_adv).then(|| view! {
                    <input type="hidden" name="view" value="advanced" />
                })}
                <button
                    type="submit"
                    id=toggle_id
                    class="view-mode-toggle"
                    aria-pressed=if is_adv { "true" } else { "false" }
                >
                    {ch.view_mode_toggle_label}
                </button>
            </form>
        }
    }
}

#[component]
fn DevnetAlphaBanner() -> impl IntoView {
    move || {
        if !crate::legal::active_checkout_gate_config().devnet_alpha_mode {
            return None;
        }
        let ch = chrome_copy(active_locale());
        Some(view! {
            <div class="alpha-test-banner" role="region" aria-label=ch.alpha_banner_region_aria>
                <div class="wrap alpha-test-banner-inner">
                    <span class="alpha-test-badge">{ch.alpha_banner_badge}</span>
                    <span>{ch.alpha_banner_text}</span>
                </div>
            </div>
        })
    }
}

#[component]
fn SiteHeader(
    #[prop(optional)] initial_hydrated: bool,
    #[prop(optional)] initial_nav_open: bool,
) -> impl IntoView {
    let hydrated = RwSignal::new(initial_hydrated);
    let nav_open = RwSignal::new(initial_nav_open);

    #[cfg(feature = "hydrate")]
    let close_cb_slot: StoredValue<
        Option<wasm_bindgen::closure::Closure<dyn FnMut()>>,
        LocalStorage,
    > = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            if !hydrated.get_untracked() {
                if s3nomi_read_and_clear_prehydrated_nav_toggle() {
                    nav_open.set(true);
                }
                hydrated.set(true);
            }
            let already = close_cb_slot.with_value(|slot| slot.is_some());
            if !already {
                let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                    nav_open.set(false);
                })
                    as Box<dyn FnMut()>);
                s3nomi_install_header_menu_guards(&cb);
                let _ = close_cb_slot.try_update_value(|slot| *slot = Some(cb));
            }
        });
        on_cleanup(move || {
            s3nomi_remove_header_menu_guards();
            let _ = close_cb_slot.try_update_value(|slot| slot.take());
        });
    }

    let on_nav_toggle_change = move |ev: leptos::ev::Event| {
        #[cfg(feature = "hydrate")]
        {
            let checked = event_target_checked(&ev);
            nav_open.set(checked);
            if checked {
                s3nomi_close_lang_menu("lang-menu-header", false);
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&ev, &nav_open);
        }
    };

    let on_nav_button_click = move |_| {
        let next = !nav_open.get_untracked();
        #[cfg(feature = "hydrate")]
        if next {
            s3nomi_close_lang_menu("lang-menu-header", false);
        }
        nav_open.set(next);
    };

    move || {
        let loc = active_locale();
        let mode = active_detail_mode();
        let ch = chrome_copy(loc);
        view! {
            <header class="site-header">
                <DevnetAlphaBanner />
                <div
                    class="wrap header-row"
                    data-mobile-nav-open=move || if nav_open.get() { Some("true") } else { None }
                >
                    <A
                        href=preserve_view_mode_href(&loc.localize_path("/"), mode)
                        exact=true
                        {..}
                        class="brand"
                        aria-label=ch.brand_home_aria
                    >
                        <S3nomiSnakeIcon />
                        <span>"s3nomi"</span>
                    </A>
                    <nav id="site-main-nav" class="site-main-nav" tabindex="-1" aria-label=ch.nav_main_aria>
                        <ul class="nav-list">
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>{ch.nav_pricing}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/download"), mode)>{ch.nav_download}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/docs"), mode)>{ch.nav_developers}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/mission"), mode)>{ch.nav_mission}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/faq"), mode)>{ch.nav_faq}</A></li>
                            <li>
                                <a
                                    href=crate::download::S3NOMI_APP_GITHUB_URL
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    aria-label=ch.nav_github_aria
                                >
                                    {ch.nav_github}
                                </a>
                            </li>
                        </ul>
                    </nav>
                    <div class="header-controls">
                        <DetailLevelToggle toggle_id="view-mode-header" />
                        <LanguageSwitcher menu_id="lang-menu-header" />
                        {move || {
                            if hydrated.get() {
                                view! {
                                    <button
                                        type="button"
                                        id="nav-menu-button"
                                        class="nav-menu-btn"
                                        aria-expanded=move || if nav_open.get() { "true" } else { "false" }
                                        aria-controls="site-main-nav"
                                        aria-label=ch.nav_menu_toggle_aria
                                        on:click=on_nav_button_click
                                    >
                                        <svg
                                            class="nav-menu-icon nav-menu-icon-open"
                                            viewBox="0 0 24 24"
                                            width="24"
                                            height="24"
                                            fill="none"
                                            stroke="currentColor"
                                            stroke-width="2.2"
                                            stroke-linecap="round"
                                            aria-hidden="true"
                                            focusable="false"
                                        >
                                            <line x1="4" y1="6" x2="20" y2="6" />
                                            <line x1="4" y1="12" x2="20" y2="12" />
                                            <line x1="4" y1="18" x2="20" y2="18" />
                                        </svg>
                                        <svg
                                            class="nav-menu-icon nav-menu-icon-close"
                                            viewBox="0 0 24 24"
                                            width="24"
                                            height="24"
                                            fill="none"
                                            stroke="currentColor"
                                            stroke-width="2.2"
                                            stroke-linecap="round"
                                            aria-hidden="true"
                                            focusable="false"
                                        >
                                            <line x1="6" y1="6" x2="18" y2="18" />
                                            <line x1="18" y1="6" x2="6" y2="18" />
                                        </svg>
                                    </button>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <input
                                        type="checkbox"
                                        id="nav-menu-toggle"
                                        class="nav-menu-toggle"
                                        aria-controls="site-main-nav"
                                        aria-label=ch.nav_menu_toggle_aria
                                        on:change=on_nav_toggle_change
                                    />
                                    <label for="nav-menu-toggle" id="nav-menu-button" class="nav-menu-btn">
                                        <span class="visually-hidden">{ch.nav_menu_toggle_aria}</span>
                                        <svg
                                            class="nav-menu-icon nav-menu-icon-open"
                                            viewBox="0 0 24 24"
                                            width="24"
                                            height="24"
                                            fill="none"
                                            stroke="currentColor"
                                            stroke-width="2.2"
                                            stroke-linecap="round"
                                            aria-hidden="true"
                                            focusable="false"
                                        >
                                            <line x1="4" y1="6" x2="20" y2="6" />
                                            <line x1="4" y1="12" x2="20" y2="12" />
                                            <line x1="4" y1="18" x2="20" y2="18" />
                                        </svg>
                                        <svg
                                            class="nav-menu-icon nav-menu-icon-close"
                                            viewBox="0 0 24 24"
                                            width="24"
                                            height="24"
                                            fill="none"
                                            stroke="currentColor"
                                            stroke-width="2.2"
                                            stroke-linecap="round"
                                            aria-hidden="true"
                                            focusable="false"
                                        >
                                            <line x1="6" y1="6" x2="18" y2="18" />
                                            <line x1="18" y1="6" x2="6" y2="18" />
                                        </svg>
                                    </label>
                                    <a href="#site-main-nav" class="nav-menu-jump">
                                        {ch.nav_menu_jump_to_links}
                                    </a>
                                }
                                .into_any()
                            }
                        }}
                    </div>
                </div>
            </header>
        }
    }
}

#[component]
fn SiteFooter() -> impl IntoView {
    move || {
        let loc = active_locale();
        let mode = active_detail_mode();
        let ch = chrome_copy(loc);
        let legal = crate::legal::active_legal_config();
        let mailto_href = format!("mailto:{}", legal.contact_email);
        view! {
            <footer class="site-footer">
                <div class="wrap footer-row">
                    <p>
                        "© 2026 "{legal.company_name}". "{legal.company_address}" · "
                        <a href=mailto_href>{legal.contact_email}</a>
                        {crate::i18n::render_prose_linking_first_autonomi(ch.footer_storage_clause)}
                    </p>
                    <nav aria-label=ch.nav_footer_aria>
                        <ul class="nav-list">
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>{ch.nav_pricing}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/download"), mode)>{ch.nav_download}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/docs"), mode)>{ch.nav_developers}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/mission"), mode)>{ch.nav_mission}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/faq"), mode)>{ch.nav_faq}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/terms"), mode)>{ch.nav_terms}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/privacy"), mode)>{ch.nav_privacy}</A></li>
                            <li><A href=preserve_view_mode_href(&loc.localize_path("/law-enforcement"), mode)>{ch.nav_law_enforcement}</A></li>
                            <li>
                                <a
                                    href=crate::download::S3NOMI_APP_GITHUB_URL
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    aria-label=ch.nav_github_aria
                                >
                                    {ch.nav_github}
                                </a>
                            </li>
                        </ul>
                    </nav>
                    <div class="footer-controls">
                        <DetailLevelToggle toggle_id="view-mode-footer" />
                        <LanguageSwitcher menu_id="lang-menu-footer" />
                    </div>
                </div>
            </footer>
        }
    }
}

/// Progressive-enhanced double-submit lock for native browser-redirect POST forms (`/checkout`,
/// `/checkout/topup`, `/billing-portal`). Blocks rapid duplicate clicks/Enters synchronously via
/// `submitting`, flips DOM `disabled` on the next macrotask (`0ms`) so native form submission
/// succeeds in all browsers, and unlocks automatically on `pageshow` if restored from `bfcache`.
fn use_redirect_submit_lock() -> (
    RwSignal<bool>,
    RwSignal<bool>,
    impl Fn(leptos::ev::SubmitEvent) + Clone + 'static,
) {
    let submitting = RwSignal::new(false);
    let dom_disabled = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    let lock_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let pageshow_handle: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        let ps_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            if let Some((tid, _)) = lock_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            submitting.set(false);
            dom_disabled.set(false);
        }) as Box<dyn FnMut()>);
        let ps_id = s3nomi_on_pageshow(&ps_cb);
        let _ = pageshow_handle.try_update_value(|slot| *slot = Some((ps_id, ps_cb)));

        on_cleanup(move || {
            if let Some((tid, _)) = lock_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            if let Some((pid, _)) = pageshow_handle
                .try_update_value(|slot| slot.take())
                .flatten()
            {
                s3nomi_off_pageshow(pid);
            }
        });
    }

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            if submitting.get_untracked() {
                ev.prevent_default();
                return;
            }
            submitting.set(true);
            let defer_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                if submitting.get_untracked() {
                    dom_disabled.set(true);
                }
            }) as Box<dyn FnMut()>);
            let tid = s3nomi_set_timeout(&defer_cb, 0);
            let _ = lock_timer.try_update_value(|slot| *slot = Some((tid, defer_cb)));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&ev, &submitting, &dom_disabled);
        }
    };

    (submitting, dom_disabled, on_submit)
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
struct HydratedCheckoutTicket {
    session_id: String,
    claim_url: String,
    checkout_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
struct HydratedPaymentElementSession {
    session_id: String,
    claim_url: String,
    client_secret: Zeroizing<String>,
    publishable_key: String,
    amount_cents: u64,
    currency: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
enum WireCheckoutOutcome {
    Ready {
        session_id: String,
        claim_url: String,
        checkout_url: String,
    },
    PaymentElement(HydratedPaymentElementSession),
    Error(String),
}

fn is_valid_ui_payment_element_session_id(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() > 128 {
        return false;
    }
    let Some(rest) = trimmed
        .strip_prefix("pei_live_")
        .or_else(|| trimmed.strip_prefix("pei_test_"))
    else {
        return false;
    };
    if rest.len() < 48 || rest.as_bytes().get(43) != Some(&b'_') {
        return false;
    }
    let cap = &rest[..43];
    let pi_id = &rest[44..];
    cap.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && pi_id.strip_prefix("pi_").is_some_and(|tail| {
            !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn is_valid_ui_checkout_session_id(s: &str) -> bool {
    let t = s.trim();
    (t.starts_with("cs_")
        && (8..=128).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        || is_valid_ui_payment_element_session_id(t)
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn is_valid_optional_receipt_email(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() > 254
        || trimmed.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\'' | b',' | b';')
        })
    {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if domain.contains('@')
        || local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    let Some((host, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    !host.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn is_safe_checkout_redirect_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with("https://checkout.stripe.com/")
        || u.starts_with("http://127.0.0.1:")
        || u.starts_with("http://localhost:")
        || u.starts_with("http://[::1]:")
}

fn parse_saved_claim_session(raw: &str) -> Option<(String, String)> {
    let (sid_raw, url_raw) = raw.split_once(WIRE_CLAIM_SEP)?;
    let sid = sid_raw.trim();
    let url = url_raw.trim();
    if !is_valid_ui_checkout_session_id(sid) {
        return None;
    }
    let is_http_origin = url.starts_with("https://") || url.starts_with("http://");
    let expected_suffix = format!("/welcome?session_id={sid}");
    if !is_http_origin || !url.ends_with(&expected_suffix) {
        return None;
    }
    Some((sid.to_string(), url.to_string()))
}

#[cfg(test)]
fn parse_wire_checkout_response(raw: &str) -> WireCheckoutOutcome {
    parse_wire_checkout_response_for_locale(SiteLocale::En, raw)
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn parse_wire_checkout_response_for_locale(loc: SiteLocale, raw: &str) -> WireCheckoutOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let sid = parts.get(2).copied().unwrap_or("").trim();
    let claim_url = parts.get(3).copied().unwrap_or("").trim();
    let checkout_url = parts.get(4).copied().unwrap_or("").trim();
    let err_ref = parts.get(5).copied().unwrap_or("").trim();

    if http_status == 200
        && json_status == "ok"
        && is_valid_ui_checkout_session_id(sid)
        && parse_saved_claim_session(&format!("{sid}{WIRE_CLAIM_SEP}{claim_url}")).is_some()
        && is_safe_checkout_redirect_url(checkout_url)
    {
        return WireCheckoutOutcome::Ready {
            session_id: sid.to_string(),
            claim_url: claim_url.to_string(),
            checkout_url: checkout_url.to_string(),
        };
    }

    let p = pricing_copy(loc);
    let pe = payment_element_copy(loc);
    let msg = match (http_status, json_status) {
        (400, "waiver_required") => p.checkout_error_waiver.to_string(),
        (400, "invalid_promo_code") | (_, "invalid_promo_code") => pe.err_invalid_promo.to_string(),
        (403, "invalid_invite_code") | (_, "invalid_invite_code") => {
            p.checkout_error_invalid_invite.to_string()
        }
        (503, "checkout_paused") | (_, "checkout_paused") => p.checkout_error_paused.to_string(),
        (429, _) | (_, "rate_limited") => p.checkout_error_rate_limited.to_string(),
        (403, _) | (_, "csrf_rejected") => p.checkout_error_csrf.to_string(),
        (0, _) | (_, "network_error") => p.checkout_error_network.to_string(),
        _ => format_checkout_error_unavailable(loc, err_ref),
    };
    WireCheckoutOutcome::Error(msg)
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn parse_wire_payment_element_response_for_locale(
    loc: SiteLocale,
    raw: &str,
) -> WireCheckoutOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let mode = parts.get(2).copied().unwrap_or("").trim();
    let sid = parts.get(3).copied().unwrap_or("").trim();
    let claim_url = parts.get(4).copied().unwrap_or("").trim();
    let client_secret = parts.get(5).copied().unwrap_or("").trim();
    let publishable_key = parts.get(6).copied().unwrap_or("").trim();
    let amount_cents: u64 = parts
        .get(7)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let currency = parts.get(8).copied().unwrap_or("usd").trim();
    let checkout_url = parts.get(9).copied().unwrap_or("").trim();
    let err_ref = parts.get(10).copied().unwrap_or("").trim();

    if http_status == 200
        && json_status == "ok"
        && mode == "payment_element"
        && is_valid_ui_payment_element_session_id(sid)
        && parse_saved_claim_session(&format!("{sid}{WIRE_CLAIM_SEP}{claim_url}")).is_some()
        && sid
            .strip_prefix("pei_live_")
            .or_else(|| sid.strip_prefix("pei_test_"))
            .and_then(|rest| rest.get(44..))
            .is_some_and(|pi_id| client_secret.starts_with(&format!("{pi_id}_secret_")))
        && crate::legal::sanitize_stripe_publishable_key(publishable_key).is_some()
        && amount_cents > 0
    {
        return WireCheckoutOutcome::PaymentElement(HydratedPaymentElementSession {
            session_id: sid.to_string(),
            claim_url: claim_url.to_string(),
            client_secret: Zeroizing::new(client_secret.to_string()),
            publishable_key: publishable_key.to_string(),
            amount_cents,
            currency: if currency.is_empty() {
                "usd".to_string()
            } else {
                currency.to_ascii_lowercase()
            },
        });
    }

    if http_status == 200
        && json_status == "ok"
        && is_valid_ui_checkout_session_id(sid)
        && parse_saved_claim_session(&format!("{sid}{WIRE_CLAIM_SEP}{claim_url}")).is_some()
        && is_safe_checkout_redirect_url(checkout_url)
    {
        return WireCheckoutOutcome::Ready {
            session_id: sid.to_string(),
            claim_url: claim_url.to_string(),
            checkout_url: checkout_url.to_string(),
        };
    }

    let p = pricing_copy(loc);
    let pe = payment_element_copy(loc);
    let msg = match (http_status, json_status) {
        (400, "waiver_required") => p.checkout_error_waiver.to_string(),
        (400, "invalid_promo_code") | (_, "invalid_promo_code") => pe.err_invalid_promo.to_string(),
        (403, "invalid_invite_code") | (_, "invalid_invite_code") => {
            p.checkout_error_invalid_invite.to_string()
        }
        (503, "checkout_paused") | (_, "checkout_paused") => p.checkout_error_paused.to_string(),
        (429, _) | (_, "rate_limited") => p.checkout_error_rate_limited.to_string(),
        (403, _) | (_, "csrf_rejected") => p.checkout_error_csrf.to_string(),
        (0, _) | (_, "network_error") => p.checkout_error_network.to_string(),
        _ => format_checkout_error_unavailable(loc, err_ref),
    };
    WireCheckoutOutcome::Error(msg)
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn format_topup_wire_error(loc: SiteLocale, code: &str, err_ref: &str) -> String {
    let p = pricing_copy(loc);
    match code {
        "waiver_required" => p.topup_err_waiver_required.to_string(),
        "invalid_key" => p.topup_err_invalid_key.to_string(),
        "secret_mismatch" => format_topup_secret_mismatch(loc, None),
        "expired_subscription" => format!(
            "{}{}{}",
            p.topup_err_expired_before_link,
            p.topup_err_expired_link,
            p.topup_err_expired_after_link
        ),
        "deactivated_key" => p.topup_err_deactivated.to_string(),
        "inactive_account" => format!(
            "{}{}{}",
            p.topup_err_inactive_before_link,
            p.topup_err_inactive_link,
            p.topup_err_inactive_after_link
        ),
        "invalid_quantity" => format_topup_invalid_qty(
            loc,
            MAX_TOPUP_QUANTITY,
            MAX_TOPUP_QUANTITY * TOPUP_QUOTA_GB,
            TOPUP_QUOTA_GB,
        ),
        "rate_limited" => p.checkout_error_rate_limited.to_string(),
        "csrf_rejected" => p.checkout_error_csrf.to_string(),
        "network_error" => p.checkout_error_network.to_string(),
        _ => {
            if err_ref.is_empty() {
                p.topup_err_unavailable.to_string()
            } else {
                format!(
                    "{}{}{}",
                    p.topup_err_unavailable, p.quote_ref_prefix, err_ref
                )
            }
        }
    }
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn format_renew_wire_error(loc: SiteLocale, code: &str, err_ref: &str) -> String {
    let p = pricing_copy(loc);
    match code {
        "waiver_required" => p.renew_err_waiver_required.to_string(),
        "invalid_credentials" => p.renew_err_invalid_credentials.to_string(),
        "rate_limited" => p.renew_err_rate_limited.to_string(),
        "csrf_rejected" => p.checkout_error_csrf.to_string(),
        "network_error" => p.checkout_error_network.to_string(),
        _ => {
            if err_ref.is_empty() {
                p.renew_err_unavailable.to_string()
            } else {
                format!(
                    "{}{}{}",
                    p.renew_err_unavailable, p.quote_ref_prefix, err_ref
                )
            }
        }
    }
}

#[component]
fn PrepaidFallbackCallout(
    #[prop(default = true)] on_pricing_page: bool,
    #[prop(optional)] on_switch_plan: Option<Callback<&'static str>>,
) -> impl IntoView {
    let switch_to = |anchor: &'static str| {
        move |_| {
            if let Some(cb) = on_switch_plan {
                cb.run(anchor);
            }
            #[cfg(feature = "hydrate")]
            s3nomi_sync_hash_target(anchor, true);
            #[cfg(not(feature = "hydrate"))]
            let _ = anchor;
        }
    };
    view! {
        <section
            class="prepaid-fallback-callout"
            role="region"
            aria-label=move || payment_element_copy(active_locale()).fallback_aria
        >
            <h4>{move || payment_element_copy(active_locale()).fallback_heading}</h4>
            <p>{move || payment_element_copy(active_locale()).fallback_body}</p>
            <div class="prepaid-fallback-actions">
                {if on_pricing_page && on_switch_plan.is_some() {
                    view! {
                        <button
                            type="button"
                            class="btn btn-primary"
                            on:click=switch_to("#prepaid-pass")
                        >
                            {move || payment_element_copy(active_locale()).fallback_pass_1yr_btn}
                        </button>
                        <button
                            type="button"
                            class="btn btn-ghost"
                            on:click=switch_to("#starter-pass")
                        >
                            {move || payment_element_copy(active_locale()).fallback_starter_6mo_btn}
                        </button>
                    }
                    .into_any()
                } else if on_pricing_page {
                    view! {
                        <a class="btn btn-primary" href="#prepaid-pass">
                            {move || payment_element_copy(active_locale()).fallback_pass_1yr_btn}
                        </a>
                        <a class="btn btn-ghost" href="#starter-pass">
                            {move || payment_element_copy(active_locale()).fallback_starter_6mo_btn}
                        </a>
                    }
                    .into_any()
                } else {
                    view! {
                        <a
                            class="btn btn-primary"
                            href=move || crate::i18n::preserve_view_mode_href(
                                &active_locale().localize_path("/pricing#prepaid-pass"),
                                active_detail_mode(),
                            )
                        >
                            {move || payment_element_copy(active_locale()).fallback_pass_1yr_btn}
                        </a>
                        <a
                            class="btn btn-ghost"
                            href=move || crate::i18n::preserve_view_mode_href(
                                &active_locale().localize_path("/pricing#starter-pass"),
                                active_detail_mode(),
                            )
                        >
                            {move || payment_element_copy(active_locale()).fallback_starter_6mo_btn}
                        </a>
                    }
                    .into_any()
                }}
            </div>
        </section>
    }
}

#[component]
fn EmbeddedPaymentElementPanel(
    session: HydratedPaymentElementSession,
    mount_id: String,
    on_cancel: Callback<()>,
    #[prop(default = false)] prepaid_zip_optional: bool,
    #[prop(default = false)] is_annual_auto_renew: bool,
    #[prop(default = false)] on_pricing_page: bool,
) -> impl IntoView {
    let loading = RwSignal::new(true);
    let ready = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    let panel_error = RwSignal::new(Option::<String>::None);
    let skip_postal_code = RwSignal::new(false);
    let email_input = RwSignal::new(String::new());
    let email_invalid = RwSignal::new(false);
    let skip_zip_id = format!("{mount_id}-skip-zip");
    let skip_zip_hint_id = format!("{mount_id}-skip-zip-hint");
    let email_input_id = format!("{mount_id}-receipt-email");
    let email_hint_id = format!("{mount_id}-receipt-email-hint");
    let err_alert_id = format!("{mount_id}-error-alert");

    let claim_url_for_ticket = session.claim_url.clone();
    let sid_for_ticket = session.session_id.clone();
    let amount_cents = session.amount_cents;

    #[cfg(feature = "hydrate")]
    let state_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let confirm_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        let mount_id_eff = mount_id.clone();
        let mount_id_clean = mount_id.clone();
        let pk = session.publishable_key.clone();
        let secret = session.client_secret.clone();
        let loc_init = active_locale();
        let err_alert_id_eff = err_alert_id.clone();
        s3nomi_set_quick_burn_guard("payment_element", "pending_claim");
        Effect::new(move |_| {
            let skip_zip = prepaid_zip_optional && skip_postal_code.get();
            loading.set(true);
            ready.set(false);
            let err_focus = err_alert_id_eff.clone();
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |state: String| {
                loading.set(false);
                if state == "ready" {
                    ready.set(true);
                    panel_error.set(None);
                } else {
                    ready.set(false);
                    panel_error.set(Some(
                        payment_element_copy(loc_init).load_failed_msg.to_string(),
                    ));
                    s3nomi_focus_element_by_id(&err_focus);
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_mount_payment_element(
                &mount_id_eff,
                &pk,
                secret.as_str(),
                loc_init.stripe_locale(),
                skip_zip,
                &cb,
            );
            let _ = state_cb_slot.try_update_value(|slot| *slot = Some(cb));
        });
        on_cleanup(move || {
            s3nomi_set_quick_burn_guard("payment_element", "");
            s3nomi_unmount_payment_element(&mount_id_clean);
            let _ = state_cb_slot.try_update_value(|slot| slot.take());
            let _ = confirm_cb_slot.try_update_value(|slot| slot.take());
        });
    }

    let claim_url_confirm = session.claim_url.clone();
    let mount_id_confirm = mount_id.clone();
    let mount_id_cancel = mount_id.clone();
    let mount_id_retry_zip = mount_id.clone();
    let email_id_confirm = email_input_id.clone();
    let err_id_confirm = err_alert_id.clone();

    let on_pay_click = move |_| {
        #[cfg(feature = "hydrate")]
        {
            if confirming.get_untracked() || !ready.get_untracked() {
                return;
            }
            let loc_now = active_locale();
            let pe_copy = payment_element_copy(loc_now);
            let trimmed_email = email_input.get_untracked().trim().to_string();
            if !is_valid_optional_receipt_email(&trimmed_email) {
                email_invalid.set(true);
                panel_error.set(Some(pe_copy.err_invalid_email.to_string()));
                s3nomi_focus_element_by_id(&email_id_confirm);
                return;
            }
            email_invalid.set(false);
            panel_error.set(None);
            confirming.set(true);
            let err_focus = err_id_confirm.clone();
            let fallback_msg = pe_copy.err_payment_failed_fallback.to_string();
            let skip_zip = prepaid_zip_optional && skip_postal_code.get_untracked();
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |res: String| {
                if res == "ok" {
                    return;
                }
                s3nomi_clear_allow_programmatic_navigation();
                confirming.set(false);
                let msg = res
                    .split_once(WIRE_CLAIM_SEP)
                    .map(|(_, m)| m.trim())
                    .filter(|m| !m.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| fallback_msg.clone());
                panel_error.set(Some(msg));
                s3nomi_focus_element_by_id(&err_focus);
            }) as Box<dyn FnMut(String)>);
            s3nomi_allow_programmatic_navigation();
            s3nomi_confirm_payment_element(
                &mount_id_confirm,
                &claim_url_confirm,
                &trimmed_email,
                skip_zip,
                &cb,
            );
            let _ = confirm_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &claim_url_confirm,
                &mount_id_confirm,
                &email_id_confirm,
                &err_id_confirm,
                &email_input,
                &email_invalid,
                &confirming,
                &ready,
                &skip_postal_code,
            );
        }
    };

    let on_cancel_click = move |_| {
        #[cfg(feature = "hydrate")]
        {
            s3nomi_clear_allow_programmatic_navigation();
            s3nomi_set_quick_burn_guard("payment_element", "");
            s3nomi_unmount_payment_element(&mount_id_cancel);
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = &mount_id_cancel;
        }
        on_cancel.run(());
    };

    let on_retry_without_zip = Callback::new(move |()| {
        panel_error.set(None);
        skip_postal_code.set(true);
        #[cfg(feature = "hydrate")]
        s3nomi_focus_element_by_id(&mount_id_retry_zip);
        #[cfg(not(feature = "hydrate"))]
        let _ = &mount_id_retry_zip;
    });

    let err_alert_id_view = err_alert_id.clone();
    let email_hint_id_view = email_hint_id.clone();
    let email_hint_desc = email_hint_id.clone();
    let err_alert_desc = err_alert_id.clone();
    let switch_cb = on_pricing_page.then_some(Callback::new(move |_anchor: &'static str| {
        on_cancel.run(());
    }));

    view! {
        <section
            class="card pe-panel"
            role="region"
            aria-label=move || payment_element_copy(active_locale()).panel_aria
        >
            <h3>{move || payment_element_copy(active_locale()).heading}</h3>
            <p class="fine">{move || payment_element_copy(active_locale()).lead}</p>
            <p class="ticket-url">
                <code dir="ltr">{claim_url_for_ticket}</code>
            </p>
            <form
                method="post"
                action=move || active_locale().localize_path("/checkout/claim-ticket")
                class="inline-action-form"
            >
                <input type="hidden" name="session_id" value=sid_for_ticket />
                <input type="hidden" name="lang" value=move || active_locale().code() />
                <button class="btn btn-ghost" type="submit">
                    {move || pricing_copy(active_locale()).ticket_download_txt_btn}
                </button>
            </form>
            <Show when=move || loading.get()>
                <p class="fine pe-loading" role="status" aria-live="polite">
                    {move || payment_element_copy(active_locale()).loading_msg}
                </p>
            </Show>
            {move || {
                crate::legal::active_checkout_gate_config()
                    .devnet_alpha_mode
                    .then(|| {
                        view! {
                            <p class="alpha-sandbox-hint" role="note">
                                <strong>{move || alpha_invite_modal_copy(active_locale()).sandbox_card_hint_strong}</strong>
                                {move || alpha_invite_modal_copy(active_locale()).sandbox_card_hint_body}
                            </p>
                        }
                    })
            }}
            {prepaid_zip_optional.then(|| {
                let skip_zip_hint_desc = skip_zip_hint_id.clone();
                view! {
                    <div class="pe-zip-box">
                        <label class="checkbox-row" for=skip_zip_id.clone()>
                            <input
                                id=skip_zip_id.clone()
                                type="checkbox"
                                prop:checked=move || skip_postal_code.get()
                                aria-describedby=skip_zip_hint_desc
                                disabled=move || confirming.get()
                                on:change=move |ev| {
                                    skip_postal_code.set(event_target_checked(&ev));
                                    panel_error.set(None);
                                }
                            />
                            <span>{move || payment_element_copy(active_locale()).skip_zip_label}</span>
                        </label>
                        <p id=skip_zip_hint_id class="fine">
                            {move || payment_element_copy(active_locale()).skip_zip_hint}
                        </p>
                    </div>
                }
            })}
            <div id=mount_id class="pe-mount" dir="ltr" tabindex="-1"></div>
            <div class="field-group pe-email-box">
                <label class="field-label" for=email_input_id.clone()>
                    {move || payment_element_copy(active_locale()).email_label}
                </label>
                <input
                    id=email_input_id
                    class="text-input"
                    type="email"
                    dir="ltr"
                    autocomplete="email"
                    spellcheck="false"
                    placeholder=move || payment_element_copy(active_locale()).email_placeholder
                    aria-invalid=move || email_invalid.get().then_some("true")
                    aria-describedby=move || {
                        if email_invalid.get() {
                            format!("{err_alert_desc} {email_hint_desc}")
                        } else {
                            email_hint_desc.clone()
                        }
                    }
                    prop:value=move || email_input.get()
                    on:input=move |ev| {
                        email_input.set(event_target_value(&ev));
                        email_invalid.set(false);
                    }
                />
                <p id=email_hint_id_view class="fine">
                    {move || payment_element_copy(active_locale()).email_hint}
                </p>
            </div>
            {move || {
                panel_error.get().map(|err_msg| {
                    let show_retry_zip = prepaid_zip_optional && !skip_postal_code.get();
                    let show_annual_fallback = is_annual_auto_renew && !email_invalid.get();
                    view! {
                        <div>
                            <p id=err_alert_id_view.clone() class="alert" role="alert" tabindex="-1">
                                {err_msg}
                            </p>
                            {show_retry_zip.then(|| {
                                view! {
                                    <p class="pe-retry-zip-row">
                                        <button
                                            type="button"
                                            class="btn btn-ghost"
                                            on:click=move |_| on_retry_without_zip.run(())
                                        >
                                            {move || payment_element_copy(active_locale()).retry_without_zip_btn}
                                        </button>
                                    </p>
                                }
                            })}
                            {show_annual_fallback.then(|| {
                                if let Some(cb) = switch_cb {
                                    view! {
                                        <PrepaidFallbackCallout
                                            on_pricing_page=on_pricing_page
                                            on_switch_plan=cb
                                        />
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <PrepaidFallbackCallout on_pricing_page=on_pricing_page />
                                    }
                                    .into_any()
                                }
                            })}
                        </div>
                    }
                })
            }}
            <div class="cta-row pe-actions">
                <button
                    type="button"
                    class="btn btn-primary btn-lg"
                    disabled=move || !ready.get() || confirming.get()
                    aria-busy=move || if confirming.get() { "true" } else { "false" }
                    on:click=on_pay_click
                >
                    {move || {
                        let loc = active_locale();
                        if confirming.get() {
                            payment_element_copy(loc).confirming_btn.to_string()
                        } else {
                            format_payment_element_pay_btn(loc, amount_cents)
                        }
                    }}
                </button>
                <button
                    type="button"
                    class="btn btn-ghost"
                    disabled=move || confirming.get()
                    on:click=on_cancel_click
                >
                    {move || payment_element_copy(active_locale()).cancel_btn}
                </button>
            </div>
        </section>
    }
}

#[component]
fn CheckoutTicketPanel(
    ticket: HydratedCheckoutTicket,
    #[prop(default = "")] id_prefix: &'static str,
) -> impl IntoView {
    #[cfg(feature = "hydrate")]
    {
        s3nomi_set_quick_burn_guard("claim_ticket", "pending_claim");
        on_cleanup(move || {
            s3nomi_set_quick_burn_guard("claim_ticket", "");
        });
    }
    move || {
        let loc = active_locale();
        let p = pricing_copy(loc);
        let notice = p.ticket_lead_standard;
        let claim_url = ticket.claim_url.clone();
        let sid = ticket.session_id.clone();
        let checkout_url = ticket.checkout_url.clone();
        let panel_id = format!("{id_prefix}checkout-ticket-panel");
        view! {
            <section id=panel_id class="card ticket-card" role="region" tabindex="-1" aria-label=p.ticket_region_aria>
                <h3>{p.ticket_h2}</h3>
                <p class="fine">{notice}</p>
                <p class="ticket-url">
                    <code dir="ltr">{claim_url}</code>
                </p>
                <div class="cta-row">
                    <form method="post" action=loc.localize_path("/checkout/claim-ticket") class="inline-action-form">
                        <input type="hidden" name="session_id" value=sid />
                        <input type="hidden" name="lang" value=loc.code() />
                        <button class="btn btn-ghost" type="submit">{p.ticket_download_txt_btn}</button>
                    </form>
                    <a class="btn btn-primary" href=checkout_url rel="noreferrer noopener" data-s3nomi-allow-leave="1">
                        {p.ticket_continue_stripe_btn}
                    </a>
                </div>
            </section>
        }
    }
}

#[cfg(any(feature = "hydrate", test))]
fn is_terminal_non_claimable_welcome_status(status: &str, secret_claimable: bool) -> bool {
    match status {
        "provisioned" => !secret_claimable,
        "claimed"
        | "failed"
        | "not_found"
        | "expired"
        | "refunded_eea_excluded"
        | "refunded_prepaid_cap_exceeded"
        | "refunded"
        | "revoked"
        | "topup_applied"
        | "renewed" => true,
        _ => false,
    }
}

/// Exact mandatory pre-checkout clickwrap copy confirming Terms/Privacy acceptance, non-EEA
/// purchase, immediate digital storage provisioning, unconditional final-sale refund waiver upon
/// checkout, and zero-knowledge key handling.
pub const IMMEDIATE_PROVISIONING_WAIVER_COPY: &str = "I confirm I have read and agree to the Terms of Service and Privacy Policy, am purchasing outside the European Economic Area (EEA), request immediate digital storage provisioning, agree that all sales are final and non-refundable—waiving any statutory cooling-off, withdrawal, or refund right upon checkout—and understand that s3nomi holds zero copy of my encryption keys.";

#[derive(Clone, Copy)]
struct TosScrollwrapState {
    unlocked: RwSignal<bool>,
}

fn use_tos_scrollwrap_unlocked() -> RwSignal<bool> {
    use_context::<TosScrollwrapState>()
        .map(|s| s.unlocked)
        .unwrap_or_else(|| RwSignal::new(false))
}

#[component]
fn TermsScrollwrapBox(id: String, unlocked: RwSignal<bool>) -> impl IntoView {
    let hint_id = format!("{id}-hint");
    let id_for_check = id.clone();
    let check_unlock = move || {
        #[cfg(feature = "hydrate")]
        {
            if s3nomi_is_scrolled_to_bottom(&id_for_check) {
                unlocked.set(true);
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&id_for_check, &unlocked);
        }
    };
    #[cfg(feature = "hydrate")]
    {
        let id_for_eff = id.clone();
        Effect::new(move |_| {
            if s3nomi_is_scrolled_to_bottom(&id_for_eff) {
                unlocked.set(true);
            }
        });
    }
    let id_for_div = id;
    view! {
        <div class="tos-scrollwrap">
            <div class="tos-scrollwrap-header">
                <span class="tos-scrollwrap-title">
                    {move || pricing_copy(active_locale()).tos_scrollwrap_title}
                </span>
                <span class="tos-scrollwrap-links">
                    <a
                        href=move || crate::i18n::preserve_view_mode_href(
                            &active_locale().localize_path("/terms"),
                            active_detail_mode(),
                        )
                        target="_blank"
                        rel="noopener noreferrer"
                    >
                        {move || pricing_copy(active_locale()).tos_scrollwrap_terms_link}
                    </a>
                    <a
                        href=move || crate::i18n::preserve_view_mode_href(
                            &active_locale().localize_path("/privacy"),
                            active_detail_mode(),
                        )
                        target="_blank"
                        rel="noopener noreferrer"
                    >
                        {move || pricing_copy(active_locale()).tos_scrollwrap_privacy_link}
                    </a>
                </span>
            </div>
            <div
                id=id_for_div
                class="tos-scrollwrap-box"
                role="region"
                tabindex="0"
                aria-label=move || pricing_copy(active_locale()).tos_scrollwrap_aria
                aria-describedby=hint_id.clone()
                on:scroll={
                    let check_unlock = check_unlock.clone();
                    move |_| check_unlock()
                }
                on:focus={
                    let check_unlock = check_unlock.clone();
                    move |_| check_unlock()
                }
                on:keyup=move |ev: leptos::ev::KeyboardEvent| {
                    if matches!(ev.key().as_str(), "PageDown" | "End" | "ArrowDown" | " ") {
                        check_unlock();
                    }
                }
            >
                {move || {
                    let loc = active_locale();
                    let summary = terms_plain_summary(loc);
                    let priv_summary = crate::i18n::legal_simple::privacy_plain_summary(loc);
                    let limits_summary = crate::i18n::legal_simple::limits_plain_summary(loc);
                    let t = terms_copy(loc);
                    view! {
                        <p><strong>{summary.heading}</strong></p>
                        <ul class="tos-scrollwrap-list">
                            {summary
                                .bullets
                                .iter()
                                .copied()
                                .map(|b| view! { <li>{b}</li> })
                                .collect_view()}
                        </ul>
                        <p>
                            <strong>{t.c2_4_strong}</strong>
                            {t.c2_4_body}
                        </p>
                        <p>
                            <strong>{t.c2_5_strong}</strong>
                            {t.c2_5_body}
                        </p>
                        <p>{t.c3_1}</p>
                        <p>{t.c4_3}</p>
                        <p>{t.c4_5}</p>
                        <p>{t.s8_suspension}</p>
                        <p>
                            <strong>{t.c9_4_strong}</strong>
                            {t.c9_4_body}
                        </p>
                        <p>{t.c11_2}</p>
                        <p><strong>{priv_summary.heading}</strong></p>
                        <ul class="tos-scrollwrap-list">
                            {priv_summary
                                .bullets
                                .iter()
                                .copied()
                                .map(|b| view! { <li>{b}</li> })
                                .collect_view()}
                        </ul>
                        <p><strong>{limits_summary.heading}</strong></p>
                        <ul class="tos-scrollwrap-list">
                            {limits_summary
                                .bullets
                                .iter()
                                .copied()
                                .map(|b| view! { <li>{b}</li> })
                                .collect_view()}
                        </ul>
                    }
                    .into_any()
                }}
            </div>
            <p id=hint_id class="fine tos-scrollwrap-hint" aria-live="polite">
                {move || {
                    let p = pricing_copy(active_locale());
                    if unlocked.get() {
                        p.tos_scrollwrap_unlocked_hint
                    } else {
                        p.tos_scrollwrap_locked_hint
                    }
                }}
            </p>
        </div>
    }
}

#[component]
fn SecretKeyToggleButton(
    hydrated: RwSignal<bool>,
    revealed: RwSignal<bool>,
    controls_id: &'static str,
) -> impl IntoView {
    view! {
        <Show when=move || hydrated.get()>
            <button
                type="button"
                class="btn btn-ghost copy-btn secret-toggle-btn"
                aria-pressed=move || if revealed.get() { "true" } else { "false" }
                aria-controls=controls_id
                aria-label=move || {
                    let p = pricing_copy(active_locale());
                    if revealed.get() {
                        p.secret_hide_aria
                    } else {
                        p.secret_show_aria
                    }
                }
                on:click=move |_| revealed.update(|v| *v = !*v)
            >
                {move || {
                    let p = pricing_copy(active_locale());
                    if revealed.get() {
                        p.secret_hide_btn
                    } else {
                        p.secret_show_btn
                    }
                }}
            </button>
        </Show>
    }
}

/// Plain HTML form: works without JavaScript (`POST /checkout` -> `200 OK` Claim Ticket page),
/// and enhances progressively when hydrated to save a `sessionStorage` Claim Ticket backup in-place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CheckoutRailKind {
    #[default]
    AnnualAutoRenew,
    PrepaidPass1Yr,
    StarterPass6Mo,
}

#[component]
fn TermsScrollwrapOverlayModal(
    id_prefix: &'static str,
    open: RwSignal<bool>,
    unlocked: RwSignal<bool>,
    on_accept: Callback<()>,
    on_close: Callback<()>,
) -> impl IntoView {
    let dialog_id = format!("{id_prefix}tos-overlay-dialog");
    let title_id = format!("{id_prefix}tos-overlay-title");
    let checkbox_id = format!("{id_prefix}tos-overlay-checkbox");
    let agreed = RwSignal::new(false);

    let dialog_id_eff = dialog_id.clone();
    #[cfg(feature = "hydrate")]
    Effect::new(move |_| {
        if open.get() {
            agreed.set(false);
            unlocked.set(false);
            s3nomi_scroll_to_top_and_focus(&dialog_id_eff);
            if s3nomi_is_scrolled_to_bottom(&dialog_id_eff) {
                unlocked.set(true);
            }
        }
    });
    #[cfg(not(feature = "hydrate"))]
    let _ = &dialog_id_eff;

    let dialog_id_check = dialog_id.clone();
    let check_unlock = move || {
        #[cfg(feature = "hydrate")]
        {
            if s3nomi_is_scrolled_to_bottom(&dialog_id_check) {
                unlocked.set(true);
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&dialog_id_check, &unlocked);
        }
    };

    let dialog_id_sv = StoredValue::new(dialog_id);
    let title_id_sv = StoredValue::new(title_id);
    let checkbox_id_sv = StoredValue::new(checkbox_id);

    let on_keydown = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" {
            ev.prevent_default();
            on_close.run(());
        } else if ev.key() == "Tab" {
            #[cfg(feature = "hydrate")]
            {
                if s3nomi_trap_modal_tab_key(&dialog_id_sv.get_value(), ev.shift_key()) {
                    ev.prevent_default();
                }
            }
            #[cfg(not(feature = "hydrate"))]
            let _ = dialog_id_sv;
        }
    };
    let on_keyup = {
        let check_unlock = check_unlock.clone();
        move |ev: leptos::ev::KeyboardEvent| {
            if matches!(ev.key().as_str(), "PageDown" | "End" | "ArrowDown" | " ") {
                check_unlock();
            }
        }
    };
    let on_scroll = {
        let check_unlock = check_unlock.clone();
        move |_| check_unlock()
    };
    let stop_prop = move |ev: leptos::ev::MouseEvent| {
        ev.stop_propagation();
    };

    view! {
        <Show when=move || open.get()>
            <div
                class="tos-overlay-backdrop"
                on:click=move |_| on_close.run(())
                on:keydown=on_keydown
            >
                <div
                    id=move || dialog_id_sv.get_value()
                    class="tos-overlay-dialog"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby=move || title_id_sv.get_value()
                    tabindex="-1"
                    on:click=stop_prop
                    on:scroll=on_scroll.clone()
                    on:keyup=on_keyup.clone()
                >
                    <header class="tos-overlay-header">
                        <div class="tos-overlay-header-meta">
                            <h2 id=move || title_id_sv.get_value()>
                                {move || pricing_copy(active_locale()).tos_scrollwrap_title}
                            </h2>
                            <span class="tos-scrollwrap-links">
                                <a
                                    href=move || crate::i18n::preserve_view_mode_href(
                                        &active_locale().localize_path("/terms"),
                                        active_detail_mode(),
                                    )
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {move || pricing_copy(active_locale()).tos_scrollwrap_terms_link}
                                </a>
                                <a
                                    href=move || crate::i18n::preserve_view_mode_href(
                                        &active_locale().localize_path("/privacy"),
                                        active_detail_mode(),
                                    )
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {move || pricing_copy(active_locale()).tos_scrollwrap_privacy_link}
                                </a>
                            </span>
                            <Show when=move || !unlocked.get()>
                                <p class="fine">
                                    {move || pricing_copy(active_locale()).tos_scrollwrap_locked_hint}
                                </p>
                            </Show>
                        </div>
                        <button
                            type="button"
                            class="btn btn-ghost"
                            on:click=move |_| on_close.run(())
                        >
                            {move || payment_element_copy(active_locale()).cancel_btn}
                        </button>
                    </header>

                    {view! { <crate::legal::TermsOverlayContent /> }.into_any()}

                    <footer class="tos-overlay-footer">
                        <label
                            class="checkbox-row waiver-checkbox-row"
                            for=move || checkbox_id_sv.get_value()
                        >
                            <input
                                id=move || checkbox_id_sv.get_value()
                                type="checkbox"
                                disabled=move || !unlocked.get()
                                aria-disabled=move || if unlocked.get() { "false" } else { "true" }
                                prop:checked=move || agreed.get()
                                on:change=move |ev| agreed.set(event_target_checked(&ev))
                            />
                            <span>{move || pricing_copy(active_locale()).waiver_checkbox_label}</span>
                        </label>
                        <div class="tos-overlay-actions">
                            <button
                                type="button"
                                class="btn btn-primary btn-lg"
                                disabled=move || !unlocked.get() || !agreed.get()
                                aria-disabled=move || {
                                    if !unlocked.get() || !agreed.get() {
                                        "true"
                                    } else {
                                        "false"
                                    }
                                }
                                on:click=move |_| {
                                    if unlocked.get_untracked() && agreed.get_untracked() {
                                        on_accept.run(());
                                    }
                                }
                            >
                                {move || pricing_copy(active_locale()).tos_scrollwrap_agree_continue_btn}
                            </button>
                            <button
                                type="button"
                                class="btn btn-ghost"
                                on:click=move |_| on_close.run(())
                            >
                                {move || payment_element_copy(active_locale()).cancel_btn}
                            </button>
                        </div>
                    </footer>
                </div>
            </div>
        </Show>
    }
}

#[component]
fn AlphaInviteModal(
    id_prefix: &'static str,
    open: RwSignal<bool>,
    invite_code: RwSignal<Zeroizing<String>>,
    stripe_busy: RwSignal<bool>,
    invite_invalid: RwSignal<bool>,
    modal_error: RwSignal<Option<String>>,
    on_continue_stripe: Callback<()>,
    on_close: Callback<()>,
) -> impl IntoView {
    let title_id = format!("{id_prefix}alpha-modal-title");
    let dialog_id = format!("{id_prefix}alpha-modal-dialog");
    let input_id = format!("{id_prefix}alpha-modal-invite-input");
    let hint_id = format!("{id_prefix}alpha-modal-invite-hint");
    let err_id = format!("{id_prefix}alpha-modal-error-alert");
    let is_busy = move || stripe_busy.get();

    #[cfg(feature = "hydrate")]
    {
        let input_id_eff = input_id.clone();
        Effect::new(move |_| {
            if open.get() {
                s3nomi_focus_element_by_id(&input_id_eff);
            }
        });
    }

    let err_id_sv = StoredValue::new(err_id);
    let hint_id_sv = StoredValue::new(hint_id);
    let title_id_sv = StoredValue::new(title_id);
    let dialog_id_sv = StoredValue::new(dialog_id);
    let input_id_sv = StoredValue::new(input_id);
    let on_keydown = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" && !is_busy() {
            ev.prevent_default();
            on_close.run(());
        } else if ev.key() == "Tab" {
            #[cfg(feature = "hydrate")]
            {
                if s3nomi_trap_modal_tab_key(&dialog_id_sv.get_value(), ev.shift_key()) {
                    ev.prevent_default();
                }
            }
            #[cfg(not(feature = "hydrate"))]
            let _ = dialog_id_sv;
        }
    };
    let on_backdrop_click = move |_| {
        if !is_busy() {
            on_close.run(());
        }
    };
    let stop_prop = move |ev: leptos::ev::MouseEvent| {
        ev.stop_propagation();
    };

    view! {
        <Show when=move || open.get()>
            <div class="alpha-modal-backdrop" on:click=on_backdrop_click on:keydown=on_keydown>
                <div
                    id=move || dialog_id_sv.get_value()
                    class="alpha-modal-dialog"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby=move || title_id_sv.get_value()
                    on:click=stop_prop
                >
                    <h3 id=move || title_id_sv.get_value()>{move || alpha_invite_modal_copy(active_locale()).dialog_title}</h3>
                    <p class="fine">{move || alpha_invite_modal_copy(active_locale()).dialog_lead}</p>
                    <div class="alpha-disclaimer-box" role="note">
                        <ul>
                            <li>
                                <strong>{move || alpha_invite_modal_copy(active_locale()).disclaimer_temp_storage_strong}</strong>
                                {move || alpha_invite_modal_copy(active_locale()).disclaimer_temp_storage_body}
                            </li>
                            <li>
                                <strong>{move || alpha_invite_modal_copy(active_locale()).disclaimer_no_charge_strong}</strong>
                                {move || alpha_invite_modal_copy(active_locale()).disclaimer_no_charge_body}
                            </li>
                            <li>
                                <strong>{move || alpha_invite_modal_copy(active_locale()).disclaimer_full_claim_strong}</strong>
                                {move || alpha_invite_modal_copy(active_locale()).disclaimer_full_claim_body}
                            </li>
                        </ul>
                    </div>
                    <div class="field-group">
                        <label class="field-label" for=move || input_id_sv.get_value()>
                            {move || alpha_invite_modal_copy(active_locale()).invite_label}
                        </label>
                        <input
                            id=move || input_id_sv.get_value()
                            class="text-input"
                            type="text"
                            dir="ltr"
                            autocomplete="off"
                            spellcheck="false"
                            disabled=is_busy
                            placeholder=move || alpha_invite_modal_copy(active_locale()).invite_placeholder
                            aria-invalid=move || invite_invalid.get().then_some("true")
                            aria-describedby=move || {
                                if invite_invalid.get() {
                                    format!("{} {}", err_id_sv.get_value(), hint_id_sv.get_value())
                                } else {
                                    hint_id_sv.get_value()
                                }
                            }
                            prop:value=move || invite_code.with(|z| z.as_str().to_owned())
                            on:input=move |ev| {
                                invite_invalid.set(false);
                                modal_error.set(None);
                                invite_code.set(Zeroizing::new(event_target_value(&ev)));
                            }
                        />
                        <p id=move || hint_id_sv.get_value() class="fine">
                            {move || alpha_invite_modal_copy(active_locale()).invite_hint}
                            " "
                            {move || {
                                let c = alpha_invite_modal_copy(active_locale());
                                let legal = crate::legal::active_legal_config();
                                let mailto_href = format!("mailto:{}", legal.contact_email);
                                let email_label = legal.contact_email;
                                view! {
                                    {c.request_invite_before_email}
                                    <a href=mailto_href dir="ltr">{email_label}</a>
                                    {c.request_invite_after_email}
                                }
                            }}
                        </p>
                    </div>
                    {move || {
                        modal_error.get().map(|msg| {
                            view! {
                                <p id=err_id_sv.get_value() class="alert" role="alert" tabindex="-1">
                                    {msg}
                                </p>
                            }
                        })
                    }}
                    <div class="alpha-modal-actions">
                        <button
                            type="button"
                            class="btn btn-primary"
                            disabled=is_busy
                            aria-busy=move || if stripe_busy.get() { "true" } else { "false" }
                            on:click=move |_| on_continue_stripe.run(())
                        >
                            {move || {
                                let c = alpha_invite_modal_copy(active_locale());
                                if stripe_busy.get() { c.continue_stripe_busy_btn } else { c.continue_stripe_btn }
                            }}
                        </button>
                        <button
                            type="button"
                            class="btn btn-ghost"
                            disabled=is_busy
                            on:click=move |_| on_close.run(())
                        >
                            {move || alpha_invite_modal_copy(active_locale()).cancel_btn}
                        </button>
                    </div>
                </div>
            </div>
        </Show>
    }
}

#[component]
fn CheckoutForm(
    #[prop(optional)] has_page_error_alert: bool,
    #[prop(default = "/checkout")] action_path: &'static str,
    #[prop(optional)] plan: Option<&'static str>,
    #[prop(default = "")] id_prefix: &'static str,
    #[prop(default = CheckoutRailKind::AnnualAutoRenew)] rail_kind: CheckoutRailKind,
    #[prop(default = false)] is_on_pricing_page: bool,
) -> impl IntoView {
    let invite_input_id = format!("{id_prefix}checkout-invite-code");
    let invite_hint_id = format!("{id_prefix}checkout-invite-hint");
    let pe_mount_id = format!("{id_prefix}checkout-pe-mount");
    let waiver_input_id = format!("{id_prefix}checkout-waiver");
    let waiver_hint_id = format!("{id_prefix}checkout-waiver-hint");
    let tos_scrollbox_id = format!("{id_prefix}checkout-tos-scrollbox");
    let tos_unlocked = use_tos_scrollwrap_unlocked();
    let inline_err_id = format!("{id_prefix}checkout-inline-error-alert");
    let gate = crate::legal::active_checkout_gate_config();
    let has_stripe_pk = crate::legal::active_stripe_public_config()
        .publishable_key
        .is_some();
    let query = use_query_map();
    let query_waiver_err =
        move || query.read().get("checkout_error").as_deref() == Some("waiver_required");
    let invite_code = RwSignal::new(Zeroizing::new(String::new()));
    let invite_input_ref = NodeRef::<leptos::html::Input>::new();
    let invite_touched = RwSignal::new(false);
    let inline_invite_err = RwSignal::new(false);
    let query_invite_err = move || {
        !invite_touched.get()
            && query.read().get("checkout_error").as_deref() == Some("invalid_invite_code")
    };
    let is_invite_invalid =
        move || (has_page_error_alert && query_invite_err()) || inline_invite_err.get();
    let hydrated = RwSignal::new(false);
    let modal_open = RwSignal::new(false);
    let modal_stripe_busy = RwSignal::new(false);
    let modal_invite_invalid = RwSignal::new(false);
    let modal_error = RwSignal::new(Option::<String>::None);
    let tos_overlay_open = RwSignal::new(false);
    let submit_btn_id = format!("{id_prefix}checkout-submit-btn");
    let submitting = RwSignal::new(false);
    let waiver_checked = RwSignal::new(false);
    let waiver_input_ref = NodeRef::<leptos::html::Input>::new();
    let checkout_ticket = RwSignal::new(Option::<HydratedCheckoutTicket>::None);
    let pe_session = RwSignal::new(Option::<HydratedPaymentElementSession>::None);
    let checkout_error = RwSignal::new(Option::<String>::None);
    let inline_waiver_err = RwSignal::new(false);
    let is_waiver_invalid = move || {
        !waiver_checked.get()
            && ((has_page_error_alert && query_waiver_err()) || inline_waiver_err.get())
    };
    #[cfg(feature = "hydrate")]
    let did_focus_query_err = StoredValue::new(false);
    #[cfg(feature = "hydrate")]
    let checkout_cb_slot: StoredValue<JsStringCallback, LocalStorage> =
        StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let pageshow_handle: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    {
        let invite_input_id_eff = invite_input_id.clone();
        let waiver_input_id_eff = waiver_input_id.clone();
        Effect::new(move |_| {
            hydrated.set(true);
            if let Some(el) = waiver_input_ref.get() {
                waiver_checked.set(el.checked());
            }
            if let Some(el) = invite_input_ref.get() {
                invite_code.set(Zeroizing::new(el.value()));
            }
            if has_page_error_alert && !did_focus_query_err.with_value(|done| *done) {
                if query_invite_err() && gate.beta_invite_required {
                    did_focus_query_err.set_value(true);
                    s3nomi_focus_element_by_id(&invite_input_id_eff);
                } else if query_waiver_err() {
                    did_focus_query_err.set_value(true);
                    s3nomi_focus_element_by_id(&waiver_input_id_eff);
                }
            }
        });
        let ps_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            submitting.set(false);
            modal_stripe_busy.set(false);
            if let Some(el) = waiver_input_ref.get_untracked() {
                waiver_checked.set(el.checked());
            }
            if let Some(el) = invite_input_ref.get_untracked() {
                invite_code.set(Zeroizing::new(el.value()));
            }
        }) as Box<dyn FnMut()>);
        let ps_id = s3nomi_on_pageshow(&ps_cb);
        let _ = pageshow_handle.try_update_value(|slot| *slot = Some((ps_id, ps_cb)));
        on_cleanup(move || {
            let _ = checkout_cb_slot.try_update_value(|slot| slot.take());
            if let Some((pid, _)) = pageshow_handle
                .try_update_value(|slot| slot.take())
                .flatten()
            {
                s3nomi_off_pageshow(pid);
            }
        });
    }

    let start_checkout_after_waiver = {
        let invite_input_id = invite_input_id.clone();
        let inline_err_id = inline_err_id.clone();
        Callback::new(move |()| {
            #[cfg(feature = "hydrate")]
            {
                let req_loc = active_locale();
                waiver_checked.set(true);
                inline_waiver_err.set(false);
                tos_overlay_open.set(false);
                if gate.devnet_alpha_mode {
                    modal_error.set(None);
                    modal_invite_invalid.set(false);
                    modal_open.set(true);
                    return;
                }
                let raw_invite = if gate.beta_invite_required {
                    let v = invite_input_ref
                        .get_untracked()
                        .map(|el| Zeroizing::new(el.value()))
                        .unwrap_or_else(|| invite_code.with_untracked(|z| z.clone()));
                    invite_code.set(v.clone());
                    if v.trim().is_empty() {
                        inline_invite_err.set(true);
                        checkout_error.set(Some(
                            pricing_copy(req_loc)
                                .checkout_error_invalid_invite
                                .to_string(),
                        ));
                        s3nomi_focus_element_by_id(&invite_input_id);
                        return;
                    }
                    v
                } else {
                    Zeroizing::new(String::new())
                };
                inline_invite_err.set(false);
                submitting.set(true);
                checkout_error.set(None);
                checkout_ticket.set(None);
                pe_session.set(None);
                let invite_focus = invite_input_id.clone();
                let err_focus = inline_err_id.clone();
                let use_pe = has_stripe_pk;
                let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                    submitting.set(false);
                    let is_inv_err = raw.contains("invalid_invite_code");
                    let parsed = if use_pe {
                        parse_wire_payment_element_response_for_locale(req_loc, &raw)
                    } else {
                        parse_wire_checkout_response_for_locale(req_loc, &raw)
                    };
                    match parsed {
                        WireCheckoutOutcome::Ready {
                            session_id,
                            claim_url,
                            checkout_url,
                        } => {
                            s3nomi_save_pending_claim_session(&session_id, &claim_url);
                            checkout_ticket.set(Some(HydratedCheckoutTicket {
                                session_id,
                                claim_url,
                                checkout_url,
                            }));
                        }
                        WireCheckoutOutcome::PaymentElement(pe_sess) => {
                            s3nomi_save_pending_claim_session(
                                &pe_sess.session_id,
                                &pe_sess.claim_url,
                            );
                            pe_session.set(Some(pe_sess));
                        }
                        WireCheckoutOutcome::Error(msg) => {
                            if is_inv_err && gate.beta_invite_required {
                                inline_invite_err.set(true);
                                checkout_error.set(Some(msg));
                                s3nomi_focus_element_by_id(&invite_focus);
                            } else {
                                checkout_error.set(Some(msg));
                                s3nomi_focus_element_by_id(&err_focus);
                            }
                        }
                    }
                })
                    as Box<dyn FnMut(String)>);
                if use_pe {
                    s3nomi_start_checkout_pe_json(
                        action_path,
                        plan.unwrap_or(""),
                        true,
                        raw_invite.as_str(),
                        "",
                        req_loc.code(),
                        &cb,
                    );
                } else {
                    s3nomi_start_checkout_target_json(
                        action_path,
                        plan.unwrap_or(""),
                        true,
                        raw_invite.as_str(),
                        req_loc.code(),
                        &cb,
                    );
                }
                let _ = checkout_cb_slot.try_update_value(|slot| *slot = Some(cb));
            }
            #[cfg(not(feature = "hydrate"))]
            {
                let _ = (
                    &invite_input_id,
                    &inline_err_id,
                    &waiver_checked,
                    &inline_waiver_err,
                    &tos_overlay_open,
                    &modal_error,
                    &modal_invite_invalid,
                    &modal_open,
                    &invite_input_ref,
                    &invite_code,
                    &inline_invite_err,
                    &checkout_error,
                    &submitting,
                    &checkout_ticket,
                    &pe_session,
                    &action_path,
                    &plan,
                    &has_stripe_pk,
                );
            }
        })
    };

    let on_submit = {
        let invite_input_id = invite_input_id.clone();
        let inline_err_id = inline_err_id.clone();
        move |ev: leptos::ev::SubmitEvent| {
            #[cfg(feature = "hydrate")]
            {
                ev.prevent_default();
                if submitting.get_untracked() {
                    return;
                }
                let req_loc = active_locale();
                if gate.checkout_paused {
                    checkout_error.set(Some(
                        pricing_copy(req_loc).checkout_error_paused.to_string(),
                    ));
                    s3nomi_focus_element_by_id(&inline_err_id);
                    return;
                }
                if gate.beta_invite_required && !gate.devnet_alpha_mode {
                    let v = invite_input_ref
                        .get_untracked()
                        .map(|el| Zeroizing::new(el.value()))
                        .unwrap_or_else(|| invite_code.with_untracked(|z| z.clone()));
                    invite_code.set(v.clone());
                    if v.trim().is_empty() {
                        inline_invite_err.set(true);
                        checkout_error.set(Some(
                            pricing_copy(req_loc)
                                .checkout_error_invalid_invite
                                .to_string(),
                        ));
                        s3nomi_focus_element_by_id(&invite_input_id);
                        return;
                    }
                    inline_invite_err.set(false);
                }
                checkout_error.set(None);
                tos_overlay_open.set(true);
            }
            #[cfg(not(feature = "hydrate"))]
            {
                let _ = (
                    &ev,
                    &submitting,
                    &invite_code,
                    &invite_input_ref,
                    &invite_touched,
                    &inline_invite_err,
                    &waiver_checked,
                    &waiver_input_ref,
                    &checkout_ticket,
                    &pe_session,
                    &checkout_error,
                    &inline_waiver_err,
                    &invite_input_id,
                    &tos_unlocked,
                    &inline_err_id,
                    &action_path,
                    &plan,
                    &has_stripe_pk,
                    &hydrated,
                    &modal_open,
                    &modal_stripe_busy,
                    &modal_invite_invalid,
                    &modal_error,
                    &tos_overlay_open,
                    &start_checkout_after_waiver,
                );
            }
        }
    };

    let on_modal_close = {
        let submit_btn_id = submit_btn_id.clone();
        Callback::new(move |()| {
            modal_open.set(false);
            modal_stripe_busy.set(false);
            modal_error.set(None);
            modal_invite_invalid.set(false);
            #[cfg(feature = "hydrate")]
            s3nomi_focus_element_by_id(&submit_btn_id);
            #[cfg(not(feature = "hydrate"))]
            let _ = &submit_btn_id;
        })
    };

    let on_modal_continue_stripe = Callback::new(move |()| {
        #[cfg(feature = "hydrate")]
        {
            if modal_stripe_busy.get_untracked() {
                return;
            }
            let req_loc = active_locale();
            let raw_invite = invite_code.with_untracked(|z| z.clone());
            if raw_invite.trim().is_empty() {
                modal_invite_invalid.set(true);
                modal_error.set(Some(
                    alpha_invite_modal_copy(req_loc)
                        .err_invite_empty
                        .to_string(),
                ));
                s3nomi_focus_element_by_id(&format!("{id_prefix}alpha-modal-invite-input"));
                return;
            }
            let is_waiver_ok = waiver_checked.get_untracked();
            if !is_waiver_ok {
                modal_open.set(false);
                tos_overlay_open.set(true);
                return;
            }
            inline_waiver_err.set(false);
            modal_invite_invalid.set(false);
            modal_error.set(None);
            modal_stripe_busy.set(true);
            checkout_error.set(None);
            checkout_ticket.set(None);
            pe_session.set(None);
            let use_pe = has_stripe_pk;
            let err_focus = format!("{id_prefix}alpha-modal-error-alert");
            let inv_focus = format!("{id_prefix}alpha-modal-invite-input");
            let pe_focus = format!("{id_prefix}checkout-pe-mount");
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                modal_stripe_busy.set(false);
                let is_inv_err = raw.contains("invalid_invite_code");
                let parsed = if use_pe {
                    parse_wire_payment_element_response_for_locale(req_loc, &raw)
                } else {
                    parse_wire_checkout_response_for_locale(req_loc, &raw)
                };
                match parsed {
                    WireCheckoutOutcome::Ready {
                        session_id,
                        claim_url,
                        checkout_url,
                    } => {
                        modal_open.set(false);
                        s3nomi_save_pending_claim_session(&session_id, &claim_url);
                        checkout_ticket.set(Some(HydratedCheckoutTicket {
                            session_id,
                            claim_url,
                            checkout_url,
                        }));
                        s3nomi_focus_element_by_id(&format!("{id_prefix}checkout-ticket-panel"));
                    }
                    WireCheckoutOutcome::PaymentElement(pe_sess) => {
                        modal_open.set(false);
                        s3nomi_save_pending_claim_session(&pe_sess.session_id, &pe_sess.claim_url);
                        pe_session.set(Some(pe_sess));
                        s3nomi_focus_element_by_id(&pe_focus);
                    }
                    WireCheckoutOutcome::Error(msg) => {
                        modal_error.set(Some(msg));
                        if is_inv_err {
                            modal_invite_invalid.set(true);
                            s3nomi_focus_element_by_id(&inv_focus);
                        } else {
                            s3nomi_focus_element_by_id(&err_focus);
                        }
                    }
                }
            }) as Box<dyn FnMut(String)>);
            if use_pe {
                s3nomi_start_checkout_pe_json(
                    action_path,
                    plan.unwrap_or(""),
                    is_waiver_ok,
                    raw_invite.trim(),
                    "",
                    req_loc.code(),
                    &cb,
                );
            } else {
                s3nomi_start_checkout_target_json(
                    action_path,
                    plan.unwrap_or(""),
                    is_waiver_ok,
                    raw_invite.trim(),
                    req_loc.code(),
                    &cb,
                );
            }
            let _ = checkout_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
    });

    let invite_hint_id_attr = invite_hint_id.clone();
    let invite_hint_desc = invite_hint_id.clone();
    let inline_err_desc_inv = inline_err_id.clone();
    let waiver_hint_id_attr = waiver_hint_id.clone();
    let waiver_hint_desc = waiver_hint_id.clone();
    let inline_err_desc_waiv = inline_err_id.clone();

    let waiver_hint_id_sv = StoredValue::new(waiver_hint_id_attr);
    let waiver_hint_desc_sv = StoredValue::new(waiver_hint_desc);
    let inline_err_desc_waiv_sv = StoredValue::new(inline_err_desc_waiv);
    let waiver_input_id_sv = StoredValue::new(waiver_input_id.clone());
    let tos_scrollbox_id_sv = StoredValue::new(tos_scrollbox_id.clone());

    view! {
        <div class="checkout-block" class:pe-active=move || pe_session.get().is_some()>
            <form class="checkout" method="post" action=action_path on:submit=on_submit>
                <input type="hidden" name="lang" value=move || active_locale().code() />
                {plan.map(|p| view! { <input type="hidden" name="plan" value=p /> })}
                {(gate.devnet_alpha_mode && !gate.checkout_paused).then(|| {
                    view! {
                        <Show when=move || !hydrated.get()>
                            <p class="alpha-noscript-box" role="note">
                                {move || alpha_invite_modal_copy(active_locale()).noscript_disclaimer}
                            </p>
                        </Show>
                    }
                })}
                {gate.beta_invite_required.then(|| {
                    let inv_input_sv = StoredValue::new(invite_input_id.clone());
                    let inv_hint_sv = StoredValue::new(invite_hint_id_attr.clone());
                    let inv_err_sv = StoredValue::new(inline_err_desc_inv.clone());
                    let inv_desc_sv = StoredValue::new(invite_hint_desc.clone());
                    view! {
                        <Show when=move || !gate.devnet_alpha_mode || !hydrated.get()>
                        <div class="field-group checkout-invite-box">
                            <label class="field-label" for=move || inv_input_sv.get_value()>
                                {move || pricing_copy(active_locale()).beta_invite_label}
                            </label>
                            <input
                                id=move || inv_input_sv.get_value()
                                node_ref=invite_input_ref
                                class="text-input"
                                type="text"
                                dir="ltr"
                                name="invite_code"
                                autocomplete="off"
                                spellcheck="false"
                                required=true
                                disabled=gate.checkout_paused
                                placeholder=move || pricing_copy(active_locale()).beta_invite_placeholder
                                aria-invalid=move || is_invite_invalid().then_some("true")
                                aria-describedby=move || {
                                    let err_d = inv_err_sv.get_value();
                                    let hint_d = inv_desc_sv.get_value();
                                    match (
                                        has_page_error_alert && query_invite_err(),
                                        inline_invite_err.get(),
                                    ) {
                                        (true, true) => {
                                            format!("checkout-error-alert {err_d} {hint_d}")
                                        }
                                        (true, false) => format!("checkout-error-alert {hint_d}"),
                                        (false, true) => format!("{err_d} {hint_d}"),
                                        (false, false) => hint_d,
                                    }
                                }
                                on:input=move |ev| {
                                    invite_touched.set(true);
                                    inline_invite_err.set(false);
                                    invite_code.set(Zeroizing::new(event_target_value(&ev)));
                                }
                            />
                            <p id=move || inv_hint_sv.get_value() class="fine">
                                {move || pricing_copy(active_locale()).beta_invite_hint}
                                " "
                                {move || {
                                    let p = pricing_copy(active_locale());
                                    let legal = crate::legal::active_legal_config();
                                    let mailto_href = format!("mailto:{}", legal.contact_email);
                                    let email_label = legal.contact_email;
                                    view! {
                                        {p.beta_invite_request_before_email}
                                        <a href=mailto_href dir="ltr">{email_label}</a>
                                        {p.beta_invite_request_after_email}
                                    }
                                }}
                            </p>
                        </div>
                        </Show>
                    }
                })}
                <Show when=move || !hydrated.get()>
                <div class="checkout-waiver-box">
                    <TermsScrollwrapBox id=tos_scrollbox_id_sv.get_value() unlocked=tos_unlocked />
                    <label class="checkbox-row waiver-checkbox-row" for=move || waiver_input_id_sv.get_value()>
                        <input
                            id=move || waiver_input_id_sv.get_value()
                            node_ref=waiver_input_ref
                            type="checkbox"
                            name="confirm_immediate_provisioning"
                            value="1"
                            required=true
                            aria-invalid=move || is_waiver_invalid().then_some("true")
                            aria-describedby=move || {
                                let waiv_err = inline_err_desc_waiv_sv.get_value();
                                let waiv_hint = waiver_hint_desc_sv.get_value();
                                match (
                                    has_page_error_alert && query_waiver_err() && !waiver_checked.get(),
                                    inline_waiver_err.get() && !waiver_checked.get(),
                                ) {
                                    (true, true) => {
                                        format!("checkout-error-alert {waiv_err} {waiv_hint}")
                                    }
                                    (true, false) => format!("checkout-error-alert {waiv_hint}"),
                                    (false, true) => {
                                        format!("{waiv_err} {waiv_hint}")
                                    }
                                    (false, false) => waiv_hint,
                                }
                            }
                            on:change=move |ev| {
                                let checked = event_target_checked(&ev);
                                waiver_checked.set(checked);
                                if checked {
                                    inline_waiver_err.set(false);
                                }
                            }
                        />
                        <span>{move || pricing_copy(active_locale()).waiver_checkbox_label}</span>
                    </label>
                    <p id=move || waiver_hint_id_sv.get_value() class="fine">
                        {move || pricing_copy(active_locale()).waiver_required_hint}
                    </p>
                </div>
                <p class="fine checkout-clickwrap-summary">
                    {move || pricing_copy(active_locale()).clickwrap_summary}
                </p>
                </Show>
                <button
                    id=submit_btn_id.clone()
                    class="btn btn-primary btn-lg"
                    type="submit"
                    disabled=move || gate.checkout_paused || submitting.get()
                    aria-disabled=move || {
                        if gate.checkout_paused || submitting.get() {
                            "true"
                        } else {
                            "false"
                        }
                    }
                    aria-busy=move || if submitting.get() { "true" } else { "false" }
                >
                    {move || {
                        let loc = active_locale();
                        if gate.checkout_paused {
                            pricing_copy(loc).beta_paused_submit_label.to_string()
                        } else if submitting.get() {
                            pricing_copy(loc).submitting_label.to_string()
                        } else {
                            match rail_kind {
                                CheckoutRailKind::AnnualAutoRenew => format_annual_submit_label(
                                    loc,
                                    QUOTA_GB,
                                    MONTHLY_QUOTA_GB,
                                    PRICE_USD,
                                ),
                                CheckoutRailKind::PrepaidPass1Yr => {
                                    pricing_copy(loc).pass_submit_label.to_string()
                                }
                                CheckoutRailKind::StarterPass6Mo => {
                                    pricing_copy(loc).starter_submit_label.to_string()
                                }
                            }
                        }
                    }}
                </button>
                <p class="fine">
                    {move || {
                        let loc = active_locale();
                        let p = pricing_copy(loc);
                        let before_terms = match rail_kind {
                            CheckoutRailKind::AnnualAutoRenew => format_checkout_fine_before_terms(
                                loc,
                                TOPUP_QUOTA_GB,
                                TOPUP_PRICE_USD,
                            ),
                            CheckoutRailKind::PrepaidPass1Yr | CheckoutRailKind::StarterPass6Mo => {
                                format_pass_checkout_fine_before_terms(
                                    loc,
                                    TOPUP_QUOTA_GB,
                                    TOPUP_PRICE_USD,
                                )
                            }
                        };
                        view! {
                            {before_terms}
                            <A href=preserve_view_mode_href(&loc.localize_path("/terms"), active_detail_mode())>{p.terms_label}</A>
                            {p.fine_and}
                            <A href=preserve_view_mode_href(&loc.localize_path("/privacy"), active_detail_mode())>{p.privacy_label}</A>
                            {p.fine_after_privacy}
                        }
                    }}
                </p>
            </form>
            {move || {
                checkout_error
                    .get()
                    .map(|err_msg| {
                        view! {
                            <p
                                id=inline_err_id.clone()
                                class="alert"
                                role="alert"
                                tabindex="-1"
                            >
                                {err_msg}
                            </p>
                        }
                    })
            }}
            {move || {
                checkout_ticket
                    .get()
                    .map(|ticket| view! { <CheckoutTicketPanel ticket=ticket id_prefix=id_prefix /> })
            }}
            {move || {
                let mid = pe_mount_id.clone();
                let is_prepaid_zip = matches!(
                    rail_kind,
                    CheckoutRailKind::PrepaidPass1Yr | CheckoutRailKind::StarterPass6Mo
                );
                let is_annual = matches!(rail_kind, CheckoutRailKind::AnnualAutoRenew);
                pe_session.get().map(|sess| {
                    view! {
                        <EmbeddedPaymentElementPanel
                            session=sess
                            mount_id=mid
                            prepaid_zip_optional=is_prepaid_zip
                            is_annual_auto_renew=is_annual
                            on_pricing_page=is_on_pricing_page
                            on_cancel=Callback::new(move |_| pe_session.set(None))
                        />
                    }
                })
            }}
            <TermsScrollwrapOverlayModal
                id_prefix=id_prefix
                open=tos_overlay_open
                unlocked=tos_unlocked
                on_accept=start_checkout_after_waiver
                on_close={
                    let submit_btn_id = submit_btn_id.clone();
                    Callback::new(move |()| {
                        tos_overlay_open.set(false);
                        #[cfg(feature = "hydrate")]
                        s3nomi_focus_element_by_id(&submit_btn_id);
                        #[cfg(not(feature = "hydrate"))]
                        let _ = &submit_btn_id;
                    })
                }
            />
            {gate.devnet_alpha_mode.then(|| {
                view! {
                    <AlphaInviteModal
                        id_prefix=id_prefix
                        open=modal_open
                        invite_code=invite_code
                        stripe_busy=modal_stripe_busy
                        invite_invalid=modal_invite_invalid
                        modal_error=modal_error
                        on_continue_stripe=on_modal_continue_stripe
                        on_close=on_modal_close
                    />
                }
            })}
        </div>
    }
}

/// Plain HTML form for a one-time $10 / 10 GiB (up to 10 packs / +100 GiB) top-up associated with
/// an existing `AWS_ACCESS_KEY_ID`, handled by `POST /checkout/topup`.
#[component]
fn TopupCheckoutForm(
    #[prop(optional)] initial_ak: String,
    #[prop(default = 1)] initial_qty: u32,
) -> impl IntoView {
    let query = use_query_map();
    let topup_err_code = move || {
        query
            .read()
            .get("topup_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let ak_invalid = move || {
        matches!(
            topup_err_code().as_deref(),
            Some("invalid_key" | "deactivated_key" | "expired_subscription" | "inactive_account")
        )
    };
    let sk_invalid = move || topup_err_code().as_deref() == Some("secret_mismatch");
    let sk_revealed = RwSignal::new(false);
    let qty_invalid = move || topup_err_code().as_deref() == Some("invalid_quantity");
    let inline_waiver_err = RwSignal::new(false);
    let topup_waiver_checked = RwSignal::new(false);
    let waiver_invalid = move || {
        !topup_waiver_checked.get()
            && (topup_err_code().as_deref() == Some("waiver_required") || inline_waiver_err.get())
    };
    let hydrated = RwSignal::new(false);
    let has_stripe_pk = crate::legal::active_stripe_public_config()
        .publishable_key
        .is_some();
    let pe_session = RwSignal::new(Option::<HydratedPaymentElementSession>::None);
    let pe_error = RwSignal::new(Option::<String>::None);
    let pe_submitting = RwSignal::new(false);
    let tos_overlay_open = RwSignal::new(false);

    let ak_input_ref = NodeRef::<leptos::html::Input>::new();
    let sk_input_ref = NodeRef::<leptos::html::Input>::new();
    let waiver_input_ref = NodeRef::<leptos::html::Input>::new();
    let (submitting, dom_disabled, lock_on_submit) = use_redirect_submit_lock();
    #[cfg(feature = "hydrate")]
    let topup_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let did_focus_query_err = StoredValue::new(false);
    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            hydrated.set(true);
            if let Some(el) = waiver_input_ref.get() {
                topup_waiver_checked.set(el.checked());
            }
            if !did_focus_query_err.with_value(|done| *done)
                && let Some(code) = topup_err_code()
            {
                did_focus_query_err.set_value(true);
                let target_id = match code.as_str() {
                    "invalid_key"
                    | "deactivated_key"
                    | "expired_subscription"
                    | "inactive_account" => "topup-access-key-id",
                    "secret_mismatch" => "topup-secret-access-key",
                    "invalid_quantity" => "topup-quantity",
                    "waiver_required" => "topup-waiver",
                    _ => "topup-error-alert",
                };
                s3nomi_focus_element_by_id(target_id);
            }
        });
        on_cleanup(move || {
            let _ = topup_cb_slot.try_update_value(|slot| slot.take());
        });
    }
    let clamped_qty = initial_qty.clamp(1, MAX_TOPUP_QUANTITY);
    let topup_ak = RwSignal::new(sanitize_prefill_access_key(&initial_ak));
    let topup_qty = RwSignal::new(clamped_qty);
    let tos_unlocked = use_tos_scrollwrap_unlocked();

    let start_topup_after_waiver = Callback::new(move |()| {
        #[cfg(feature = "hydrate")]
        {
            topup_waiver_checked.set(true);
            inline_waiver_err.set(false);
            tos_overlay_open.set(false);
            if has_stripe_pk {
                if pe_submitting.get_untracked() {
                    return;
                }
                let req_loc = active_locale();
                let ak_val = ak_input_ref
                    .get_untracked()
                    .map(|el| el.value())
                    .unwrap_or_else(|| topup_ak.get_untracked());
                let sk_val = Zeroizing::new(
                    sk_input_ref
                        .get_untracked()
                        .map(|el| el.value())
                        .unwrap_or_default(),
                );
                let qty_val = topup_qty.get_untracked();
                pe_submitting.set(true);
                pe_error.set(None);
                pe_session.set(None);
                let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                    pe_submitting.set(false);
                    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
                    let status_code = parts.get(1).copied().unwrap_or("").trim();
                    let err_ref = parts.get(10).copied().unwrap_or("").trim();
                    match parse_wire_payment_element_response_for_locale(req_loc, &raw) {
                        WireCheckoutOutcome::PaymentElement(sess) => {
                            s3nomi_clear_input_by_id("topup-secret-access-key");
                            s3nomi_save_pending_claim_session(&sess.session_id, &sess.claim_url);
                            pe_session.set(Some(sess));
                        }
                        WireCheckoutOutcome::Ready { checkout_url, .. } => {
                            s3nomi_clear_input_by_id("topup-secret-access-key");
                            s3nomi_navigate_url(&checkout_url);
                        }
                        WireCheckoutOutcome::Error(_) => {
                            pe_error.set(Some(format_topup_wire_error(
                                req_loc,
                                status_code,
                                err_ref,
                            )));
                            s3nomi_focus_element_by_id("topup-inline-error-alert");
                        }
                    }
                })
                    as Box<dyn FnMut(String)>);
                s3nomi_start_topup_pe_json(
                    ak_val.trim(),
                    sk_val.as_str(),
                    qty_val,
                    true,
                    req_loc.code(),
                    &cb,
                );
                let _ = topup_cb_slot.try_update_value(|slot| *slot = Some(cb));
            } else {
                s3nomi_submit_form_by_id("topup-checkout-form");
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &topup_waiver_checked,
                &inline_waiver_err,
                &tos_overlay_open,
                &has_stripe_pk,
                &pe_submitting,
                &ak_input_ref,
                &sk_input_ref,
                &topup_ak,
                &topup_qty,
                &pe_error,
                &pe_session,
            );
        }
    });

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            if pe_submitting.get_untracked() || submitting.get_untracked() {
                return;
            }
            let ak_val = ak_input_ref
                .get_untracked()
                .map(|el| el.value())
                .unwrap_or_else(|| topup_ak.get_untracked());
            let ak_trim = ak_val.trim();
            if ak_trim.len() < 16
                || ak_trim.len() > 36
                || !ak_trim.to_ascii_uppercase().starts_with("AKIA")
            {
                s3nomi_focus_element_by_id("topup-access-key-id");
                return;
            }
            inline_waiver_err.set(false);
            pe_error.set(None);
            tos_overlay_open.set(true);
            let _ = &lock_on_submit;
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ak_input_ref,
                &sk_input_ref,
                &waiver_input_ref,
                &inline_waiver_err,
                &topup_waiver_checked,
                &hydrated,
                &has_stripe_pk,
                &pe_session,
                &pe_error,
                &pe_submitting,
                &tos_overlay_open,
                &start_topup_after_waiver,
            );
            lock_on_submit(ev);
        }
    };

    view! {
        <div class="checkout-block" class:pe-active=move || pe_session.get().is_some()>
        <form id="topup-checkout-form" class="checkout topup-form" method="post" action="/checkout/topup" on:submit=on_submit>
            <input type="hidden" name="lang" value=move || active_locale().code() />
            <div class="field-group">
                <label class="field-label" for="topup-access-key-id">
                    {move || render_prose_with_ltr_code(pricing_copy(active_locale()).ak_label)}
                </label>
                <input
                    id="topup-access-key-id"
                    node_ref=ak_input_ref
                    class="text-input"
                    type="text"
                    name="access_key_id"
                    dir="ltr"
                    required=true
                    minlength="16"
                    maxlength="36"
                    pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                    placeholder="AKIA..."
                    autocomplete="off"
                    spellcheck="false"
                    aria-invalid=move || ak_invalid().then_some("true")
                    aria-describedby=move || ak_invalid().then_some("topup-error-alert")
                    value=move || topup_ak.get()
                    prop:value=move || topup_ak.get()
                    on:input=move |ev| {
                        topup_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                    }
                />
            </div>
            <div class="field-group">
                <label class="field-label" for="topup-secret-access-key">
                    {move || render_prose_with_ltr_code(pricing_copy(active_locale()).sk_optional_label)}
                </label>
                <div class="secret-input-row">
                    <input
                        id="topup-secret-access-key"
                        node_ref=sk_input_ref
                        class="text-input"
                        type=move || if sk_revealed.get() { "text" } else { "password" }
                        name="secret_access_key"
                        dir="ltr"
                        autocomplete="off"
                        spellcheck="false"
                        aria-invalid=move || sk_invalid().then_some("true")
                        aria-describedby=move || sk_invalid().then_some("topup-error-alert")
                    />
                    <SecretKeyToggleButton
                        hydrated=hydrated
                        revealed=sk_revealed
                        controls_id="topup-secret-access-key"
                    />
                </div>
            </div>
            <div class="field-group">
                <label class="field-label" for="topup-quantity">
                    {move || format_topup_qty_label(active_locale(), TOPUP_QUOTA_GB)}
                </label>
                <select
                    id="topup-quantity"
                    class="text-input"
                    name="quantity"
                    aria-invalid=move || qty_invalid().then_some("true")
                    aria-describedby=move || qty_invalid().then_some("topup-error-alert")
                    prop:value=move || topup_qty.get().to_string()
                    on:change=move |ev| {
                        topup_qty.set(parse_prefill_topup_quantity(Some(&event_target_value(&ev))));
                    }
                >
                    {(1..=MAX_TOPUP_QUANTITY)
                        .map(|q| {
                            let gb = q * TOPUP_QUOTA_GB;
                            let usd = q * TOPUP_PRICE_USD;
                            let val_str = q.to_string();
                            view! {
                                <option value=val_str selected=move || topup_qty.get() == q>
                                    {move || format_topup_pack_option(active_locale(), q, gb, usd)}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            <Show when=move || hydrated.get() && topup_waiver_checked.get()>
                <input type="hidden" name="confirm_immediate_provisioning" value="1" />
            </Show>
            <Show when=move || !hydrated.get()>
            <div class="checkout-waiver-box">
                <TermsScrollwrapBox id="topup-tos-scrollbox".to_string() unlocked=tos_unlocked />
                <label class="checkbox-row waiver-checkbox-row" for="topup-waiver">
                    <input
                        id="topup-waiver"
                        node_ref=waiver_input_ref
                        type="checkbox"
                        name="confirm_immediate_provisioning"
                        value="1"
                        required=true
                        aria-invalid=move || waiver_invalid().then_some("true")
                        aria-describedby=move || {
                            let q_err = !topup_waiver_checked.get()
                                && topup_err_code().as_deref() == Some("waiver_required");
                            let i_err = !topup_waiver_checked.get() && inline_waiver_err.get();
                            match (q_err, i_err) {
                                (true, true) => {
                                    "topup-error-alert topup-inline-error-alert topup-waiver-hint"
                                }
                                (true, false) => "topup-error-alert topup-waiver-hint",
                                (false, true) => "topup-inline-error-alert topup-waiver-hint",
                                (false, false) => "topup-waiver-hint",
                            }
                        }
                        on:change=move |ev| {
                            let checked = event_target_checked(&ev);
                            topup_waiver_checked.set(checked);
                            if checked {
                                inline_waiver_err.set(false);
                            }
                        }
                    />
                    <span>{move || pricing_copy(active_locale()).waiver_checkbox_label}</span>
                </label>
                <p id="topup-waiver-hint" class="fine">
                    {move || pricing_copy(active_locale()).waiver_required_hint}
                </p>
            </div>
            </Show>
            <Show when=move || inline_waiver_err.get() || pe_error.get().is_some()>
                <p
                    id="topup-inline-error-alert"
                    class="alert"
                    role="alert"
                    tabindex="-1"
                >
                    {move || {
                        if let Some(err) = pe_error.get() {
                            err
                        } else {
                            pricing_copy(active_locale()).topup_err_waiver_required.to_string()
                        }
                    }}
                </p>
            </Show>
            <button
                class="btn btn-ghost btn-lg"
                type="submit"
                disabled=move || dom_disabled.get() || pe_submitting.get()
                aria-disabled=move || if submitting.get() || pe_submitting.get() { "true" } else { "false" }
                aria-busy=move || if submitting.get() || pe_submitting.get() { "true" } else { "false" }
            >
                {move || {
                    let loc = active_locale();
                    if submitting.get() || pe_submitting.get() {
                        if has_stripe_pk {
                            pricing_copy(loc).submitting_label.to_string()
                        } else {
                            pricing_copy(loc).topup_submitting_label.to_string()
                        }
                    } else {
                        let q = topup_qty.get();
                        let gb = q * TOPUP_QUOTA_GB;
                        let usd = q * TOPUP_PRICE_USD;
                        format_topup_submit_label(loc, gb, usd)
                    }
                }}
            </button>
            <p class="fine">
                {move || {
                    let loc = active_locale();
                    let p = pricing_copy(loc);
                    let gb = topup_qty.get() * TOPUP_QUOTA_GB;
                    let fine_txt = format_topup_fine(loc, gb);
                    view! {
                        {render_prose_with_ltr_code(&fine_txt)}
                        <A href=preserve_view_mode_href(&loc.localize_path("/terms"), active_detail_mode())>{p.terms_label}</A>
                        {p.fine_and}
                        <A href=preserve_view_mode_href(&loc.localize_path("/privacy"), active_detail_mode())>{p.privacy_label}</A>
                        {p.fine_after_privacy}
                    }
                }}
            </p>
        </form>
        {move || {
            pe_session.get().map(|sess| {
                view! {
                    <EmbeddedPaymentElementPanel
                        session=sess
                        mount_id="topup-pe-mount".to_string()
                        prepaid_zip_optional=true
                        on_pricing_page=true
                        on_cancel=Callback::new(move |_| pe_session.set(None))
                    />
                }
            })
        }}
        <TermsScrollwrapOverlayModal
            id_prefix="topup-"
            open=tos_overlay_open
            unlocked=tos_unlocked
            on_accept=start_topup_after_waiver
            on_close=Callback::new(move |()| tos_overlay_open.set(false))
        />
        </div>
    }
}

fn has_standalone_autonomi(text: &str) -> bool {
    let needle = "Autonomi";
    let mut in_code = false;
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            in_code = !in_code;
            idx += 1;
            continue;
        }
        if !in_code && text[idx..].starts_with(needle) {
            let before_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let end = idx + needle.len();
            let after_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if before_ok && after_ok {
                return true;
            }
        }
        let ch_len = text[idx..].chars().next().map_or(1, char::len_utf8);
        idx += ch_len;
    }
    false
}

#[component]
fn Home() -> impl IntoView {
    provide_context(TosScrollwrapState {
        unlocked: RwSignal::new(false),
    });
    view! {
        <PageMeta
            title=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    home_copy(loc).meta_title
                } else {
                    home_simple_copy(loc).meta_title
                }
            }
            description=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    home_copy(loc).meta_description
                } else {
                    home_simple_copy(loc).meta_description
                }
            }
            canonical_path="/"
        />
        {move || {
            let json = build_home_json_ld(active_locale());
            view! { <PageJsonLd json=json /> }
        }}
        {move || {
            let loc = active_locale();
            let mode = active_detail_mode();
            let web_url = crate::download::active_app_release_config().web_app_url;

            if !mode.is_advanced() {
                let hs = home_simple_copy(loc);
                let ticks_list = hs
                    .plan_ticks
                    .into_iter()
                    .map(|item| view! { <li>{item}</li> })
                    .collect_view();
                let cards_list = hs
                    .feature_cards
                    .into_iter()
                    .map(|(title, body)| {
                        view! {
                            <li class="card">
                                <h3>{title}</h3>
                                <p>{body}</p>
                            </li>
                        }
                    })
                    .collect_view();

                return view! {
                    <section class="hero">
                        <div class="wrap hero-grid">
                            <div>
                                <p class="eyebrow">{hs.hero_eyebrow}</p>
                                <h1>{hs.hero_h1_before_em}<em>{hs.hero_h1_em}</em>{hs.hero_h1_after_em}</h1>
                                <p class="lead">
                                    {
                                        let autonomi_in_before =
                                            has_standalone_autonomi(hs.hero_lead_before_topups);
                                        let before_view = if autonomi_in_before {
                                            crate::i18n::render_prose_linking_first_autonomi(
                                                hs.hero_lead_before_topups,
                                            )
                                        } else {
                                            render_prose_with_ltr_code(hs.hero_lead_before_topups)
                                        };
                                        let after_view = if autonomi_in_before {
                                            render_prose_with_ltr_code(hs.hero_lead_after_topups)
                                        } else {
                                            crate::i18n::render_prose_linking_first_autonomi(
                                                hs.hero_lead_after_topups,
                                            )
                                        };
                                        view! {
                                            {before_view}
                                            <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>
                                                {hs.hero_lead_topups_link_label}
                                            </A>
                                            {after_view}
                                        }
                                    }
                                </p>
                                <div class="cta-row">
                                    <CheckoutForm />
                                    <a class="btn btn-ghost" href="#how">{hs.cta_how_it_works}</a>
                                </div>
                                <p class="adv-prompt-row">
                                    <InlineAdvancedSwitch label=hs.adv_prompt_hero />
                                </p>
                            </div>
                            <aside class="price-card" aria-labelledby="price-card-title">
                                <h2 id="price-card-title" class="visually-hidden">{hs.plan_summary_sr_h2}</h2>
                                <p class="price">
                                    <span class="visually-hidden">{format_price_sr_annual(loc, PRICE_USD)}</span>
                                    <span class="currency" aria-hidden="true">"$"</span>
                                    <span class="amount" aria-hidden="true">{PRICE_USD}</span>
                                    <span class="per" aria-hidden="true">{hs.price_per_year}</span>
                                </p>
                                <ul class="ticks">{ticks_list}</ul>
                                <p class="fine">{hs.plan_fine_print}</p>
                                <p class="fine other-plans-note">
                                    {hs.plan_other_plans_before}
                                    <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>
                                        {hs.plan_other_plans_link_label}
                                    </A>
                                    {hs.plan_other_plans_after}
                                </p>
                            </aside>
                        </div>
                    </section>

                    <section class="band" id="features" aria-labelledby="features-title">
                        <div class="wrap">
                            <h2 id="features-title">{hs.features_h2}</h2>
                            <ul class="cards feature-cards">{cards_list}</ul>
                            <p class="adv-prompt-row">
                                <InlineAdvancedSwitch label=hs.adv_prompt_features anchor="features-title" />
                            </p>
                        </div>
                    </section>

                    <section class="wrap section" id="how" aria-labelledby="how-title">
                        <h2 id="how-title">{hs.how_h2}</h2>
                        <div class="two-col">
                            <article class="panel">
                                <h3>{hs.how_app_h3}</h3>
                                <p>{hs.how_app_body}</p>
                                <p class="fine">{hs.how_app_fine}</p>
                                <div class="cta-row">
                                    <A href=preserve_view_mode_href(&loc.localize_path("/download"), mode) {..} class="btn btn-primary">{hs.cta_download_app}</A>
                                    <a
                                        class="btn btn-ghost"
                                        href=web_url
                                        target="_blank"
                                        rel="noopener noreferrer"
                                    >
                                        {hs.cta_launch_web_vault}
                                    </a>
                                </div>
                            </article>
                            <article class="panel">
                                <h3>{hs.how_tools_h3}</h3>
                                <p>{hs.how_tools_body}</p>
                                <p class="fine">{hs.how_tools_fine}</p>
                                <p class="adv-prompt-row">
                                    <InlineAdvancedSwitch label=hs.adv_prompt_tools anchor="how" />
                                </p>
                            </article>
                        </div>
                    </section>

                    <section class="band mission-band" aria-labelledby="mission-teaser">
                        <div class="wrap narrow">
                            <h2 id="mission-teaser">{hs.mission_h2}</h2>
                            <p class="lead">{crate::i18n::render_prose_linking_first_autonomi(hs.mission_body)}</p>
                            <A href=preserve_view_mode_href(&loc.localize_path("/mission"), mode) {..} class="btn btn-ghost">{hs.cta_read_mission}</A>
                            <p class="adv-prompt-row">
                                <InlineAdvancedSwitch label=hs.adv_prompt_mission anchor="mission-teaser" />
                            </p>
                        </div>
                    </section>
                }
                .into_any();
            }

            let h = home_copy(loc);
            let ticks_list = h
                .plan_ticks
                .into_iter()
                .map(|item| view! { <li>{render_prose_with_ltr_code(item)}</li> })
                .collect_view();
            let cards_list = h
                .feature_cards
                .into_iter()
                .map(|(title, body)| {
                    view! {
                        <li class="card">
                            <h3>{title}</h3>
                            <p>{render_prose_with_ltr_code(body)}</p>
                        </li>
                    }
                })
                .collect_view();

            view! {
                <section class="hero">
                    <div class="wrap hero-grid">
                        <div>
                            <p class="eyebrow">{h.hero_eyebrow}</p>
                            <h1>{h.hero_h1_before_em}<em>{h.hero_h1_em}</em>{h.hero_h1_after_em}</h1>
                            <p class="lead">
                                {
                                    let autonomi_in_before =
                                        has_standalone_autonomi(h.hero_lead_before_topups);
                                    let before_view = if autonomi_in_before {
                                        crate::i18n::render_prose_linking_first_autonomi(
                                            h.hero_lead_before_topups,
                                        )
                                    } else {
                                        render_prose_with_ltr_code(h.hero_lead_before_topups)
                                    };
                                    let after_view = if autonomi_in_before {
                                        render_prose_with_ltr_code(h.hero_lead_after_topups)
                                    } else {
                                        crate::i18n::render_prose_linking_first_autonomi(
                                            h.hero_lead_after_topups,
                                        )
                                    };
                                    view! {
                                        {before_view}
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>
                                            {h.hero_lead_topups_link_label}
                                        </A>
                                        {after_view}
                                    }
                                }
                            </p>
                            <div class="cta-row">
                                <CheckoutForm />
                                <a class="btn btn-ghost" href="#how">{h.cta_how_it_works}</a>
                            </div>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </div>
                        <aside class="price-card" aria-labelledby="price-card-title">
                            <h2 id="price-card-title" class="visually-hidden">{h.plan_summary_sr_h2}</h2>
                            <p class="price">
                                <span class="visually-hidden">{format_price_sr_annual(loc, PRICE_USD)}</span>
                                <span class="currency" aria-hidden="true">"$"</span>
                                <span class="amount" aria-hidden="true">{PRICE_USD}</span>
                                <span class="per" aria-hidden="true">{h.price_per_year}</span>
                            </p>
                            <ul class="ticks">{ticks_list}</ul>
                            <p class="fine">{h.plan_fine_print}</p>
                            <p class="fine other-plans-note">
                                {h.plan_other_plans_before}
                                <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>
                                    {h.plan_other_plans_link_label}
                                </A>
                                {h.plan_other_plans_after}
                            </p>
                        </aside>
                    </div>
                </section>

                <section class="band" aria-labelledby="features-title">
                    <div class="wrap">
                        <h2 id="features-title">{h.features_h2}</h2>
                        <ul class="cards feature-cards">{cards_list}</ul>
                        <p class="simple-prompt-row">
                            <InlineSimpleSwitch anchor="features-title" />
                        </p>
                    </div>
                </section>

                <section class="wrap section" id="how" aria-labelledby="how-title">
                    <h2 id="how-title">{h.how_h2}</h2>
                    <div class="two-col">
                        <article class="panel">
                            <h3>{h.how_s3_h3}</h3>
                            <p>{render_prose_with_ltr_code(h.how_s3_body)}</p>
                            <pre tabindex="0" aria-label=h.how_s3_pre_aria lang="en" dir="ltr"><code>{HOME_CLI_SNIPPET}</code></pre>
                            <p class="fine">
                                {render_prose_with_ltr_code(h.how_s3_fine_before_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/docs"), mode)>{h.how_s3_docs_link_label}</A>
                                {h.how_s3_fine_after_link}
                            </p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch anchor="how" />
                            </p>
                        </article>
                        <article class="panel">
                            <h3>{h.how_app_h3}</h3>
                            <p>{render_prose_with_ltr_code(h.how_app_body)}</p>
                            <p class="fine">{render_prose_with_ltr_code(h.how_app_fine)}</p>
                            <div class="cta-row">
                                <A href=preserve_view_mode_href(&loc.localize_path("/download"), mode) {..} class="btn btn-primary">{h.cta_download_app}</A>
                                <a
                                    class="btn btn-ghost"
                                    href=web_url
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {h.cta_launch_web_vault}
                                </a>
                            </div>
                        </article>
                    </div>
                </section>

                <section class="band mission-band" aria-labelledby="mission-teaser">
                    <div class="wrap narrow">
                        <h2 id="mission-teaser">{h.mission_h2}</h2>
                        <p class="lead">{crate::i18n::render_prose_linking_first_autonomi(h.mission_body)}</p>
                        <A href=preserve_view_mode_href(&loc.localize_path("/mission"), mode) {..} class="btn btn-ghost">{h.cta_read_mission}</A>
                        <p class="simple-prompt-row">
                            <InlineSimpleSwitch anchor="mission-teaser" />
                        </p>
                    </div>
                </section>
            }
            .into_any()
        }}
    }
}

#[component]
fn RenewPassForm(#[prop(optional)] initial_ak: String) -> impl IntoView {
    let query = use_query_map();
    let renew_err_code = move || {
        query
            .read()
            .get("renew_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let ak_invalid = move || renew_err_code().as_deref() == Some("invalid_credentials");
    let sk_invalid = move || renew_err_code().as_deref() == Some("invalid_credentials");
    let sk_revealed = RwSignal::new(false);
    let inline_waiver_err = RwSignal::new(false);
    let renew_waiver_checked = RwSignal::new(false);
    let waiver_invalid = move || {
        !renew_waiver_checked.get()
            && (renew_err_code().as_deref() == Some("waiver_required") || inline_waiver_err.get())
    };
    let hydrated = RwSignal::new(false);
    let has_stripe_pk = crate::legal::active_stripe_public_config()
        .publishable_key
        .is_some();
    let pe_session = RwSignal::new(Option::<HydratedPaymentElementSession>::None);
    let pe_error = RwSignal::new(Option::<String>::None);
    let pe_submitting = RwSignal::new(false);
    let tos_overlay_open = RwSignal::new(false);
    let ak_input_ref = NodeRef::<leptos::html::Input>::new();
    let sk_input_ref = NodeRef::<leptos::html::Input>::new();
    let plan_select_ref = NodeRef::<leptos::html::Select>::new();
    let waiver_input_ref = NodeRef::<leptos::html::Input>::new();
    let (submitting, dom_disabled, lock_on_submit) = use_redirect_submit_lock();
    #[cfg(feature = "hydrate")]
    let renew_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let did_focus_query_err = StoredValue::new(false);
    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            hydrated.set(true);
            if let Some(el) = waiver_input_ref.get() {
                renew_waiver_checked.set(el.checked());
            }
            if !did_focus_query_err.with_value(|done| *done)
                && let Some(code) = renew_err_code()
            {
                did_focus_query_err.set_value(true);
                let target_id = match code.as_str() {
                    "invalid_credentials" => "renew-access-key-id",
                    "waiver_required" => "renew-waiver",
                    _ => "renew-error-alert",
                };
                s3nomi_focus_element_by_id(target_id);
            }
        });
        on_cleanup(move || {
            let _ = renew_cb_slot.try_update_value(|slot| slot.take());
        });
    }
    let renew_ak = RwSignal::new(sanitize_prefill_access_key(&initial_ak));
    let tos_unlocked = use_tos_scrollwrap_unlocked();

    let start_renew_after_waiver = Callback::new(move |()| {
        #[cfg(feature = "hydrate")]
        {
            renew_waiver_checked.set(true);
            inline_waiver_err.set(false);
            tos_overlay_open.set(false);
            if has_stripe_pk {
                if pe_submitting.get_untracked() {
                    return;
                }
                let req_loc = active_locale();
                let ak_val = ak_input_ref
                    .get_untracked()
                    .map(|el| el.value())
                    .unwrap_or_else(|| renew_ak.get_untracked());
                let sk_val = Zeroizing::new(
                    sk_input_ref
                        .get_untracked()
                        .map(|el| el.value())
                        .unwrap_or_default(),
                );
                let plan_val = plan_select_ref
                    .get_untracked()
                    .map(|el| el.value())
                    .unwrap_or_else(|| "annual".to_string());
                pe_submitting.set(true);
                pe_error.set(None);
                pe_session.set(None);
                let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                    pe_submitting.set(false);
                    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
                    let status_code = parts.get(1).copied().unwrap_or("").trim();
                    let err_ref = parts.get(10).copied().unwrap_or("").trim();
                    match parse_wire_payment_element_response_for_locale(req_loc, &raw) {
                        WireCheckoutOutcome::PaymentElement(sess) => {
                            s3nomi_clear_input_by_id("renew-secret-access-key");
                            s3nomi_save_pending_claim_session(&sess.session_id, &sess.claim_url);
                            pe_session.set(Some(sess));
                        }
                        WireCheckoutOutcome::Ready { checkout_url, .. } => {
                            s3nomi_clear_input_by_id("renew-secret-access-key");
                            s3nomi_navigate_url(&checkout_url);
                        }
                        WireCheckoutOutcome::Error(_) => {
                            pe_error.set(Some(format_renew_wire_error(
                                req_loc,
                                status_code,
                                err_ref,
                            )));
                            s3nomi_focus_element_by_id("renew-inline-error-alert");
                        }
                    }
                })
                    as Box<dyn FnMut(String)>);
                s3nomi_start_renew_pe_json(
                    ak_val.trim(),
                    sk_val.as_str(),
                    plan_val.trim(),
                    true,
                    req_loc.code(),
                    &cb,
                );
                let _ = renew_cb_slot.try_update_value(|slot| *slot = Some(cb));
            } else {
                s3nomi_submit_form_by_id("renew-checkout-form");
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &renew_waiver_checked,
                &inline_waiver_err,
                &tos_overlay_open,
                &has_stripe_pk,
                &pe_submitting,
                &ak_input_ref,
                &sk_input_ref,
                &plan_select_ref,
                &renew_ak,
                &pe_error,
                &pe_session,
            );
        }
    });

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            if pe_submitting.get_untracked() || submitting.get_untracked() {
                return;
            }
            let ak_val = ak_input_ref
                .get_untracked()
                .map(|el| el.value())
                .unwrap_or_else(|| renew_ak.get_untracked());
            let ak_trim = ak_val.trim();
            if ak_trim.len() < 16
                || ak_trim.len() > 36
                || !ak_trim.to_ascii_uppercase().starts_with("AKIA")
            {
                s3nomi_focus_element_by_id("renew-access-key-id");
                return;
            }
            inline_waiver_err.set(false);
            pe_error.set(None);
            tos_overlay_open.set(true);
            let _ = &lock_on_submit;
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ak_input_ref,
                &sk_input_ref,
                &plan_select_ref,
                &waiver_input_ref,
                &inline_waiver_err,
                &renew_waiver_checked,
                &hydrated,
                &has_stripe_pk,
                &pe_session,
                &pe_error,
                &pe_submitting,
                &tos_overlay_open,
                &start_renew_after_waiver,
            );
            lock_on_submit(ev);
        }
    };

    view! {
        <div class="checkout-block" class:pe-active=move || pe_session.get().is_some()>
        <form id="renew-checkout-form" class="checkout topup-form" method="post" action="/checkout/renew" on:submit=on_submit>
            <input type="hidden" name="lang" value=move || active_locale().code() />
            <div class="field-group">
                <label class="field-label" for="renew-access-key-id">
                    {move || render_prose_with_ltr_code(pricing_copy(active_locale()).ak_label)}
                </label>
                <input
                    id="renew-access-key-id"
                    node_ref=ak_input_ref
                    class="text-input"
                    type="text"
                    dir="ltr"
                    name="access_key_id"
                    required=true
                    minlength="16"
                    maxlength="36"
                    pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder="AKIA..."
                    aria-invalid=move || ak_invalid().then_some("true")
                    aria-describedby=move || ak_invalid().then_some("renew-error-alert")
                    value=move || renew_ak.get()
                    prop:value=move || renew_ak.get()
                    on:input=move |ev| {
                        renew_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                    }
                />
            </div>
            <div class="field-group">
                <label class="field-label" for="renew-secret-access-key">
                    {move || render_prose_with_ltr_code(pricing_copy(active_locale()).sk_required_label)}
                </label>
                <div class="secret-input-row">
                    <input
                        id="renew-secret-access-key"
                        node_ref=sk_input_ref
                        class="text-input"
                        type=move || if sk_revealed.get() { "text" } else { "password" }
                        dir="ltr"
                        name="secret_access_key"
                        required=true
                        autocomplete="off"
                        spellcheck="false"
                        aria-invalid=move || sk_invalid().then_some("true")
                        aria-describedby=move || sk_invalid().then_some("renew-error-alert")
                    />
                    <SecretKeyToggleButton
                        hydrated=hydrated
                        revealed=sk_revealed
                        controls_id="renew-secret-access-key"
                    />
                </div>
            </div>
            <div class="field-group">
                <label class="field-label" for="renew-plan-select">
                    {move || pricing_copy(active_locale()).renew_plan_label}
                </label>
                <select id="renew-plan-select" node_ref=plan_select_ref class="text-input" name="plan">
                    <option value="annual">{move || pricing_copy(active_locale()).renew_plan_annual_opt}</option>
                    <option value="starter">{move || pricing_copy(active_locale()).renew_plan_starter_opt}</option>
                </select>
            </div>
            <Show when=move || hydrated.get() && renew_waiver_checked.get()>
                <input type="hidden" name="confirm_immediate_provisioning" value="1" />
            </Show>
            <Show when=move || !hydrated.get()>
            <div class="checkout-waiver-box">
                <TermsScrollwrapBox id="renew-tos-scrollbox".to_string() unlocked=tos_unlocked />
                <label class="checkbox-row waiver-checkbox-row" for="renew-waiver">
                    <input
                        id="renew-waiver"
                        node_ref=waiver_input_ref
                        type="checkbox"
                        name="confirm_immediate_provisioning"
                        value="1"
                        required=true
                        aria-invalid=move || waiver_invalid().then_some("true")
                        aria-describedby=move || {
                            let q_err = !renew_waiver_checked.get()
                                && renew_err_code().as_deref() == Some("waiver_required");
                            let i_err = !renew_waiver_checked.get() && inline_waiver_err.get();
                            match (q_err, i_err) {
                                (true, true) => {
                                    "renew-error-alert renew-inline-error-alert renew-waiver-hint"
                                }
                                (true, false) => "renew-error-alert renew-waiver-hint",
                                (false, true) => "renew-inline-error-alert renew-waiver-hint",
                                (false, false) => "renew-waiver-hint",
                            }
                        }
                        on:change=move |ev| {
                            let checked = event_target_checked(&ev);
                            renew_waiver_checked.set(checked);
                            if checked {
                                inline_waiver_err.set(false);
                            }
                        }
                    />
                    <span>{move || pricing_copy(active_locale()).waiver_checkbox_label}</span>
                </label>
                <p id="renew-waiver-hint" class="fine">
                    {move || pricing_copy(active_locale()).waiver_required_hint}
                </p>
            </div>
            </Show>
            <Show when=move || inline_waiver_err.get() || pe_error.get().is_some()>
                <p
                    id="renew-inline-error-alert"
                    class="alert"
                    role="alert"
                    tabindex="-1"
                >
                    {move || {
                        if let Some(err) = pe_error.get() {
                            err
                        } else {
                            pricing_copy(active_locale()).renew_err_waiver_required.to_string()
                        }
                    }}
                </p>
            </Show>
            <Show when=move || !hydrated.get()>
            <p class="fine checkout-clickwrap-summary">
                {move || pricing_copy(active_locale()).clickwrap_summary}
            </p>
            </Show>
            <button
                class="btn btn-primary btn-lg"
                type="submit"
                disabled=move || dom_disabled.get() || pe_submitting.get()
                aria-disabled=move || if submitting.get() || pe_submitting.get() { "true" } else { "false" }
                aria-busy=move || if submitting.get() || pe_submitting.get() { "true" } else { "false" }
            >
                {move || {
                    let loc = active_locale();
                    if submitting.get() || pe_submitting.get() {
                        if has_stripe_pk {
                            pricing_copy(loc).submitting_label
                        } else {
                            pricing_copy(loc).topup_submitting_label
                        }
                    } else {
                        pricing_copy(loc).renew_submit_label
                    }
                }}
            </button>
        </form>
        {move || {
            pe_session.get().map(|sess| {
                view! {
                    <EmbeddedPaymentElementPanel
                        session=sess
                        mount_id="renew-pe-mount".to_string()
                        prepaid_zip_optional=true
                        on_pricing_page=true
                        on_cancel=Callback::new(move |_| pe_session.set(None))
                    />
                }
            })
        }}
        <TermsScrollwrapOverlayModal
            id_prefix="renew-"
            open=tos_overlay_open
            unlocked=tos_unlocked
            on_accept=start_renew_after_waiver
            on_close=Callback::new(move |()| tos_overlay_open.set(false))
        />
        </div>
    }
}

#[component]
fn Pricing() -> impl IntoView {
    provide_context(TosScrollwrapState {
        unlocked: RwSignal::new(false),
    });
    let query = use_query_map();
    let failed = move || query.read().get("error").is_some();
    let annual_fallback = move || {
        query
            .read()
            .get("annual_fallback")
            .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
    };
    let checkout_error = move || {
        query
            .read()
            .get("checkout_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let topup_error = move || {
        query
            .read()
            .get("topup_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let renew_error = move || {
        query
            .read()
            .get("renew_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let prefill_ak = query
        .with_untracked(|q| q.get("ak").map(|s| sanitize_prefill_access_key(&s)))
        .unwrap_or_default();
    let prefill_qty =
        query.with_untracked(|q| parse_prefill_topup_quantity(q.get("qty").as_deref()));
    // Support reference from the failed checkout; only a short alphanumeric id is shown.
    let reference = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    view! {
        <PageMeta
            title=move || pricing_copy(active_locale()).meta_title
            description=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    pricing_copy(loc).meta_description
                } else {
                    pricing_simple_copy(loc).meta_description
                }
            }
            canonical_path="/pricing"
        />
        {move || {
            let json = build_offer_json_ld(active_locale(), "/pricing");
            view! { <PageJsonLd json=json /> }
        }}
        <section class="wrap section pricing-page">
            <h1>{move || pricing_copy(active_locale()).h1}</h1>
            <nav aria-label=move || pricing_copy(active_locale()).toc_nav_aria class="toc">
                <ul>
                    <li><a href="#plans">{move || pricing_copy(active_locale()).toc_plans}</a></li>
                    <li><a href="#topup">{move || pricing_copy(active_locale()).toc_topup}</a></li>
                    <li><a href="#renew-pass">{move || pricing_copy(active_locale()).toc_renew}</a></li>
                    <li><a href="#manage-account">{move || pricing_copy(active_locale()).toc_manage}</a></li>
                </ul>
            </nav>
            <Show when=failed>
                <p class="alert" role="alert">
                    {move || {
                        let p = pricing_copy(active_locale());
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        view! {
                            {p.checkout_failed_msg}
                            {reference().map(|r| {
                                view! {
                                    {p.quote_ref_prefix}
                                    <code>{r}</code>
                                    {p.quote_ref_mid}
                                    <a href=mailto_href>{email_label}</a>
                                    {p.quote_ref_suffix}
                                }
                            })}
                        }
                    }}
                </p>
            </Show>
            <Show when=annual_fallback>
                <PrepaidFallbackCallout on_pricing_page=true />
            </Show>
            <div id="plans" class="pricing-grid">
            <div class="price-card standalone">
                <h2>
                    {move || pricing_copy(active_locale()).annual_h2}
                    <span aria-hidden="true"><br />"\u{00a0}"</span>
                </h2>
                <p class="price">
                    <span class="visually-hidden">
                        {move || format_annual_price_sr(active_locale(), PRICE_USD)}
                    </span>
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount" aria-hidden="true">{PRICE_USD}</span>
                    <span class="per" aria-hidden="true">{move || pricing_copy(active_locale()).per_year}</span>
                </p>
                {move || {
                    let gate = crate::legal::active_checkout_gate_config();
                    gate.checkout_paused.then(|| {
                        let p = pricing_copy(active_locale());
                        view! {
                            <p id="beta-checkout-paused-banner" class="alert" role="note">
                                <strong>{p.beta_paused_banner_strong}</strong>
                                {render_prose_with_ltr_code(p.beta_paused_banner_body)}
                            </p>
                        }
                    })
                }}
                {move || {
                    let p = pricing_copy(active_locale());
                    checkout_error().and_then(|c| {
                        let msg = match c.as_str() {
                            "waiver_required" => Some(p.waiver_required_alert),
                            "invalid_invite_code" => Some(p.checkout_error_invalid_invite),
                            "checkout_paused" => Some(p.checkout_error_paused),
                            _ => None,
                        }?;
                        Some(view! {
                            <p id="checkout-error-alert" class="alert" role="alert" tabindex="-1">
                                {msg}
                            </p>
                        })
                    })
                }}
                <CheckoutForm has_page_error_alert=true is_on_pricing_page=true />
            </div>

            <div class="price-card standalone" id="prepaid-pass">
                <h2>{move || pricing_copy(active_locale()).pass_h2}</h2>
                <p class="price">
                    <span class="visually-hidden">
                        {move || format!("${PRICE_USD} USD {}", pricing_copy(active_locale()).pass_h2)}
                    </span>
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount" aria-hidden="true">{PRICE_USD}</span>
                    <span class="per" aria-hidden="true">{move || pricing_copy(active_locale()).per_year}</span>
                </p>
                <CheckoutForm
                    action_path="/checkout/pass"
                    plan="annual"
                    id_prefix="pass-"
                    rail_kind=CheckoutRailKind::PrepaidPass1Yr
                    is_on_pricing_page=true
                />
            </div>

            <div class="price-card standalone" id="starter-pass">
                <h2>{move || pricing_copy(active_locale()).starter_h2}</h2>
                <p class="price">
                    <span class="visually-hidden">
                        {move || format!("${STARTER_PASS_PRICE_USD} USD {}", pricing_copy(active_locale()).starter_h2)}
                    </span>
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount" aria-hidden="true">{STARTER_PASS_PRICE_USD}</span>
                    <span class="per" aria-hidden="true">{move || pricing_copy(active_locale()).starter_per_6mo}</span>
                </p>
                <CheckoutForm
                    action_path="/checkout/pass"
                    plan="starter"
                    id_prefix="starter-"
                    rail_kind=CheckoutRailKind::StarterPass6Mo
                    is_on_pricing_page=true
                />
            </div>
            </div>

            <p class="fine pricing-gib-note">
                {move || {
                    let loc = active_locale();
                    if active_detail_mode().is_advanced() {
                        let punc = match loc {
                            SiteLocale::Zh => "。",
                            SiteLocale::Hi => "।",
                            SiteLocale::En | SiteLocale::Es | SiteLocale::Ar | SiteLocale::Ru => ".",
                        };
                        view! {
                            {render_prose_with_ltr_code(pricing_copy(loc).annual_ticks_before_app[1])}
                            {punc}
                        }
                        .into_any()
                    } else {
                        pricing_simple_copy(loc).binary_gib_note.into_any()
                    }
                }}
            </p>

            <div class="pricing-grid-2">
            <div class="price-card standalone" id="renew-pass">
                <h2>{move || pricing_copy(active_locale()).renew_h2}</h2>
                <p class="fine">
                    {move || {
                        let loc = active_locale();
                        if active_detail_mode().is_advanced() {
                            render_prose_with_ltr_code(pricing_copy(loc).renew_lead)
                        } else {
                            pricing_simple_copy(loc).renew_desc.into_any()
                        }
                    }}
                </p>
                {
                    move || {
                    let loc = active_locale();
                    let p = pricing_copy(loc);
                    renew_error().map(|code| {
                        let ref_opt = reference();
                        match code.as_str() {
                            "waiver_required" => view! {
                                <p id="renew-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.renew_err_waiver_required}
                                </p>
                            }
                            .into_any(),
                            "invalid_credentials" => view! {
                                <p id="renew-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.renew_err_invalid_credentials)}
                                </p>
                            }
                            .into_any(),
                            "rate_limited" => view! {
                                <p id="renew-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.renew_err_rate_limited}
                                </p>
                            }
                            .into_any(),
                            _ => view! {
                                <p id="renew-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.renew_err_unavailable}
                                    {ref_opt.map(|r| {
                                        let legal = crate::legal::active_legal_config();
                                        let mailto_href = format!("mailto:{}", legal.contact_email);
                                        let email_label = legal.contact_email;
                                        view! {
                                            <span>
                                                {p.quote_ref_prefix}
                                                <code dir="ltr">{r}</code>
                                                {p.quote_ref_mid}
                                                <a href=mailto_href>{email_label}</a>
                                                {p.quote_ref_suffix}
                                            </span>
                                        }
                                    })}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
                <RenewPassForm initial_ak=prefill_ak.clone() />
            </div>

            <div class="price-card standalone" id="topup">
                <h2>{move || format_topup_h2(active_locale(), TOPUP_PRICE_USD, TOPUP_QUOTA_GB)}</h2>
                <p class="price">
                    <span class="visually-hidden">
                        {move || format_topup_price_sr(active_locale(), TOPUP_PRICE_USD, TOPUP_QUOTA_GB, MAX_TOPUP_QUANTITY)}
                    </span>
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount" aria-hidden="true">{TOPUP_PRICE_USD}</span>
                    <span class="per" aria-hidden="true">
                        {move || format_topup_per_pack(active_locale(), TOPUP_QUOTA_GB, MAX_TOPUP_QUANTITY)}
                    </span>
                </p>
                <ul class="ticks">
                    {move || {
                        let loc = active_locale();
                        if active_detail_mode().is_advanced() {
                            pricing_copy(loc)
                                .topup_ticks
                                .into_iter()
                                .map(|t| view! { <li>{render_prose_with_ltr_code(t)}</li> })
                                .collect_view()
                        } else {
                            pricing_simple_copy(loc)
                                .topup_ticks
                                .into_iter()
                                .map(|t| view! { <li>{t.into_any()}</li> })
                                .collect_view()
                        }
                    }}
                </ul>
                {move || {
                    let loc = active_locale();
                    let p = pricing_copy(loc);
                    topup_error().map(|code| {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        let ref_opt = reference();
                        let ak_opt = query
                            .read()
                            .get("ak")
                            .map(|s| sanitize_prefill_access_key(&s))
                            .filter(|s| !s.is_empty());
                        match code.as_str() {
                            "invalid_key" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.topup_err_invalid_key)}
                                </p>
                            }
                            .into_any(),
                            "secret_mismatch" => {
                                let msg = format_topup_secret_mismatch(loc, ak_opt.as_deref());
                                view! {
                                    <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                        {render_prose_with_ltr_code(&msg)}
                                    </p>
                                }
                                .into_any()
                            }
                            "expired_subscription" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.topup_err_expired_before_link)}
                                    <a href="#manage-billing">{p.topup_err_expired_link}</a>
                                    {render_prose_with_ltr_code(p.topup_err_expired_after_link)}
                                </p>
                            }
                            .into_any(),
                            "deactivated_key" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.topup_err_deactivated)}
                                </p>
                            }
                            .into_any(),
                            "inactive_account" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.topup_err_inactive_before_link)}
                                    <a href="#manage-billing">{p.topup_err_inactive_link}</a>
                                    {render_prose_with_ltr_code(p.topup_err_inactive_after_link)}
                                </p>
                            }
                            .into_any(),
                            "invalid_quantity" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {format_topup_invalid_qty(
                                        loc,
                                        MAX_TOPUP_QUANTITY,
                                        TOPUP_QUOTA_GB * MAX_TOPUP_QUANTITY,
                                        TOPUP_QUOTA_GB,
                                    )}
                                </p>
                            }
                            .into_any(),
                            "waiver_required" => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.topup_err_waiver_required}
                                </p>
                            }
                            .into_any(),
                            _ => view! {
                                <p id="topup-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.topup_err_unavailable}
                                    {ref_opt.map(|r| view! {
                                        {p.quote_ref_prefix}
                                        <code>{r}</code>
                                        {p.quote_ref_mid}
                                        <a href=mailto_href>{email_label}</a>
                                        {p.quote_ref_suffix}
                                    })}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
                <TopupCheckoutForm initial_ak=prefill_ak initial_qty=prefill_qty />
            </div>
            </div>

            <SubscriptionAndKeyManagement />

            <p class="fine">{move || pricing_copy(active_locale()).provisional_fine_print}</p>
        </section>
    }
}

#[component]
fn MissionGatewayAndClientSection(loc: SiteLocale) -> impl IntoView {
    let m = mission_copy(loc);
    let web_url = crate::download::active_app_release_config().web_app_url;
    let pq_clause = format_mission_web_vault_clause(loc, &web_url);
    view! {
        <>
            <h2 id="today">{render_prose_with_ltr_code(m.s1_h2)}</h2>
            <p>{render_prose_with_ltr_code(m.s1_intro)}</p>
            <ul class="ticks">
                <li>{render_prose_with_ltr_code(m.s1_gateway_bullet)}</li>
                <li>
                    {render_prose_with_ltr_code(m.s1_client_before_link)}
                    <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode())>{m.s1_download_link_label}</A>
                    {render_prose_with_ltr_code(m.s1_client_after_link)}
                </li>
                <li>
                    {render_prose_with_ltr_code(m.s1_pq_and_boundaries_bullet)}
                    " "
                    {render_prose_with_ltr_code(&pq_clause)}
                </li>
            </ul>
            <p class="simple-prompt-row">
                <InlineSimpleSwitch anchor="today" />
            </p>
        </>
    }
}

#[component]
fn MissionAuditAndHonestySection(loc: SiteLocale) -> impl IntoView {
    let m = mission_copy(loc);
    let layers = m
        .s2_layers
        .into_iter()
        .map(|l| view! { <li>{render_prose_with_ltr_code(l)}</li> })
        .collect_view();
    view! {
        <>
            <h2 id="audit">{render_prose_with_ltr_code(m.s2_h2)}</h2>
            <p>{render_prose_with_ltr_code(m.s2_audit_body)}</p>
            <p>{render_prose_with_ltr_code(m.s2_honesty_note)}</p>
            <ul class="ticks">{layers}</ul>
            <p class="simple-prompt-row">
                <InlineSimpleSwitch anchor="audit" />
            </p>
        </>
    }
}

#[component]
fn MissionSection3ProvedToday(loc: SiteLocale) -> impl IntoView {
    let m = mission_copy(loc);
    let items = m
        .s3_completed_items
        .into_iter()
        .map(|it| view! { <li>{render_prose_with_ltr_code(it)}</li> })
        .collect_view();
    view! {
        <>
            <h2 id="proved">{render_prose_with_ltr_code(m.s3_h2)}</h2>
            <p>{render_prose_with_ltr_code(m.s3_intro)}</p>
            <ul class="ticks">{items}</ul>
            <p class="simple-prompt-row">
                <InlineSimpleSwitch anchor="proved" />
            </p>
        </>
    }
}

#[component]
fn MissionSection4RemainingWork(loc: SiteLocale) -> impl IntoView {
    let m = mission_copy(loc);
    let items = m
        .s4_open_items
        .into_iter()
        .map(|it| view! { <li>{render_prose_with_ltr_code(it)}</li> })
        .collect_view();
    view! {
        <>
            <h2 id="remaining">{render_prose_with_ltr_code(m.s4_h2)}</h2>
            <p>{render_prose_with_ltr_code(m.s4_intro)}</p>
            <ul class="ticks">{items}</ul>
            <p class="simple-prompt-row">
                <InlineSimpleSwitch anchor="remaining" />
            </p>
        </>
    }
}

#[component]
fn MissionFormalVerificationStatus(loc: SiteLocale) -> impl IntoView {
    view! {
        <>
            <MissionSection3ProvedToday loc=loc />
            <MissionSection4RemainingWork loc=loc />
        </>
    }
}

#[component]
fn MissionFundingAndNetworkSection(loc: SiteLocale) -> impl IntoView {
    let m = mission_copy(loc);
    view! {
        <>
            <h2 id="funding">{render_prose_with_ltr_code(m.s5_h2)}</h2>
            <p>{crate::i18n::render_prose_linking_first_autonomi(m.s5_open_source_and_network_body)}</p>

            <h2>{m.s5_funding_h2}</h2>
            <p>
                {render_prose_with_ltr_code(m.s5_funding_disclaimer_before_terms)}
                <A href=preserve_view_mode_href(&loc.localize_path("/terms#funding"), active_detail_mode())>{m.s5_terms_link_label}</A>
                {render_prose_with_ltr_code(m.s5_funding_disclaimer_after_terms)}
            </p>
            <p class="simple-prompt-row">
                <InlineSimpleSwitch anchor="funding" />
            </p>
            <p>
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), active_detail_mode()) {..} class="btn btn-primary">{m.cta_subscribe_pricing}</A>
            </p>
        </>
    }
}

#[component]
fn MissionSimpleIntroAndToday(loc: SiteLocale) -> impl IntoView {
    let ms = mission_simple_copy(loc);
    let mode = active_detail_mode();
    let s1_items = ms
        .s1_bullets
        .into_iter()
        .map(|it| view! { <li>{it}</li> })
        .collect_view();
    view! {
        <>
            <p class="eyebrow">{ms.eyebrow}</p>
            <h1>{ms.h1}</h1>
            <p class="lead">{crate::i18n::render_prose_linking_first_autonomi(ms.lead)}</p>
            <nav class="toc" aria-label=ms.toc_aria_label>
                <ul>
                    <li><a href="#today">{ms.toc_today}</a></li>
                    <li><a href="#audit">{ms.toc_audit}</a></li>
                    <li><a href="#proved">{ms.toc_proved}</a></li>
                    <li><a href="#remaining">{ms.toc_remaining}</a></li>
                    <li><a href="#funding">{ms.toc_funding}</a></li>
                </ul>
            </nav>

            <h2 id="today">{ms.s1_h2}</h2>
            <p>{ms.s1_intro}</p>
            <ul class="ticks">{s1_items}</ul>
            <p>
                <A href=preserve_view_mode_href(&loc.localize_path("/download"), mode)>{ms.s1_download_link_label}</A>
            </p>
            <p class="adv-prompt-row">
                <InlineAdvancedSwitch label=ms.adv_prompt_today anchor="today" />
            </p>
        </>
    }
}

#[component]
fn MissionSimpleAuditAndProved(loc: SiteLocale) -> impl IntoView {
    let ms = mission_simple_copy(loc);
    let s3_items = ms
        .s3_bullets
        .into_iter()
        .map(|it| view! { <li>{it}</li> })
        .collect_view();
    view! {
        <>
            <h2 id="audit">{ms.s2_h2}</h2>
            <p>{ms.s2_body}</p>
            <p>{ms.s2_note}</p>
            <p class="adv-prompt-row">
                <InlineAdvancedSwitch label=ms.adv_prompt_audit anchor="audit" />
            </p>

            <h2 id="proved">{ms.s3_h2}</h2>
            <p>{ms.s3_intro}</p>
            <ul class="ticks">{s3_items}</ul>
            <p class="adv-prompt-row">
                <InlineAdvancedSwitch label=ms.adv_prompt_proved anchor="proved" />
            </p>
        </>
    }
}

#[component]
fn MissionSimpleRemainingAndFunding(loc: SiteLocale) -> impl IntoView {
    let ms = mission_simple_copy(loc);
    let mode = active_detail_mode();
    let s4_items = ms
        .s4_bullets
        .into_iter()
        .map(|it| view! { <li>{it}</li> })
        .collect_view();
    view! {
        <>
            <h2 id="remaining">{ms.s4_h2}</h2>
            <p>{ms.s4_intro}</p>
            <ul class="ticks">{s4_items}</ul>
            <p class="adv-prompt-row">
                <InlineAdvancedSwitch label=ms.adv_prompt_remaining anchor="remaining" />
            </p>

            <h2 id="funding">{ms.s5_h2}</h2>
            <p>{crate::i18n::render_prose_linking_first_autonomi(ms.s5_body)}</p>
            <h2>{ms.s5_funding_h2}</h2>
            <p>
                {ms.s5_funding_before_terms}
                <A href=preserve_view_mode_href(&loc.localize_path("/terms#funding"), mode)>{ms.s5_terms_link_label}</A>
                {ms.s5_funding_after_terms}
            </p>
            <p class="adv-prompt-row">
                <InlineAdvancedSwitch label=ms.adv_prompt_funding anchor="funding" />
            </p>
            <p>
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode) {..} class="btn btn-primary">{ms.cta_subscribe_pricing}</A>
            </p>
        </>
    }
}

#[component]
fn Mission() -> impl IntoView {
    view! {
        <PageMeta
            title=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    mission_copy(loc).meta_title
                } else {
                    mission_simple_copy(loc).meta_title
                }
            }
            description=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    mission_copy(loc).meta_description
                } else {
                    mission_simple_copy(loc).meta_description
                }
            }
            canonical_path="/mission"
        />
        {move || {
            let loc = active_locale();
            let mode = active_detail_mode();
            if !mode.is_advanced() {
                return view! {
                    <section class="wrap section narrow prose">
                        <MissionSimpleIntroAndToday loc=loc />
                        <MissionSimpleAuditAndProved loc=loc />
                        <MissionSimpleRemainingAndFunding loc=loc />
                    </section>
                }
                .into_any();
            }

            let m = mission_copy(loc);
            view! {
                <section class="wrap section narrow prose">
                    <p class="eyebrow">{m.eyebrow}</p>
                    <h1>{m.h1}</h1>
                    <p class="lead">{crate::i18n::render_prose_linking_first_autonomi(m.lead)}</p>
                    <nav class="toc" aria-label=m.toc_aria_label>
                        <ul>
                            <li><a href="#today">{m.toc_today}</a></li>
                            <li><a href="#audit">{m.toc_audit}</a></li>
                            <li><a href="#proved">{m.toc_proved}</a></li>
                            <li><a href="#remaining">{m.toc_remaining}</a></li>
                            <li><a href="#funding">{m.toc_funding}</a></li>
                        </ul>
                    </nav>

                    <MissionGatewayAndClientSection loc=loc />
                    <MissionAuditAndHonestySection loc=loc />
                    <MissionFormalVerificationStatus loc=loc />
                    <MissionFundingAndNetworkSection loc=loc />
                </section>
            }
            .into_any()
        }}
    }
}

#[component]
fn Faq() -> impl IntoView {
    let manage_billing_open = RwSignal::new(false);
    let rotate_keys_open = RwSignal::new(false);
    let immutable_breach_open = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    {
        let location = leptos_router::hooks::use_location();
        Effect::new(move |_| match location.hash.get().as_str() {
            "#manage-billing" => manage_billing_open.set(true),
            "#rotate-keys" => rotate_keys_open.set(true),
            "#immutable-breach-survival" => immutable_breach_open.set(true),
            _ => {}
        });
    }

    view! {
        <PageMeta
            title=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    faq_copy(loc).meta_title
                } else {
                    faq_simple_copy(loc).meta_title
                }
            }
            description=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    faq_copy(loc).meta_description
                } else {
                    faq_simple_copy(loc).meta_description
                }
            }
            canonical_path="/faq"
        />
        {move || {
            let json = build_faq_json_ld(active_locale(), active_detail_mode().is_advanced());
            view! { <PageJsonLd json=json /> }
        }}
        {move || {
            let loc = active_locale();
            let mode = active_detail_mode();
            if !mode.is_advanced() {
                let fs = faq_simple_copy(loc);
                let items = fs
                    .items
                    .into_iter()
                    .map(|item| {
                        let id_attr = item.anchor_id;
                        let is_billing = id_attr == Some("manage-billing");
                        let is_rotate = id_attr == Some("rotate-keys");
                        let is_immutable_breach = id_attr == Some("immutable-breach-survival");
                        let open_sig = move || {
                            if is_billing {
                                manage_billing_open.get()
                            } else if is_rotate {
                                rotate_keys_open.get()
                            } else if is_immutable_breach {
                                immutable_breach_open.get()
                            } else {
                                false
                            }
                        };
                        let link_view = match (item.link_href, item.link_label) {
                            (Some(href), Some(lbl)) => Some(view! {
                                <p>
                                    <A href=preserve_view_mode_href(&loc.localize_path(href), mode)>{lbl}</A>
                                </p>
                            }),
                            _ => None,
                        };
                        let note_view = item.answer_note.map(|n| view! { <p class="fine">{n}</p> });
                        let adv_view = item.adv_prompt.map(|prompt| {
                            view! {
                                <p class="adv-prompt-row">
                                    <InlineAdvancedSwitch label=prompt anchor=id_attr.unwrap_or("") />
                                </p>
                            }
                        });
                        view! {
                            <details id=id_attr prop:open=open_sig>
                                <summary>{item.question}</summary>
                                <p>{crate::i18n::render_prose_linking_first_autonomi(item.answer)}</p>
                                {note_view}
                                {link_view}
                                {adv_view}
                            </details>
                        }
                    })
                    .collect_view();

                return view! {
                    <section class="wrap section narrow prose">
                        <h1>{fs.h1}</h1>
                        <aside class="panel adv-banner" aria-label=fs.adv_banner_link_label>
                            <p>{fs.adv_banner_prompt}</p>
                            <InlineAdvancedSwitch label=fs.adv_banner_link_label />
                        </aside>
                        <div class="faq">
                            {items}
                        </div>
                    </section>
                }
                .into_any();
            }

            let f = faq_copy(loc);
            let rel = crate::download::active_app_release_config();
            let web_vault_para = format_faq_web_vault_paragraph(loc, &rel.web_app_url);

            view! {
                <section class="wrap section narrow prose">
                    <h1>{f.h1}</h1>
                    <p class="simple-prompt-row">
                        <InlineSimpleSwitch />
                    </p>
                    <div class="faq">
                        <details>
                            <summary>{f.q1_autonomi_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q1_autonomi_a)}</p>
                        </details>
                        <details>
                            <summary>{f.q2_tools_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q2_tools_before_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/download"), mode)>{render_prose_with_ltr_code(f.q2_download_link_label)}</A>
                                {render_prose_with_ltr_code(f.q2_tools_after_link)}
                            </p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q3_plaintext_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q3_plaintext_a)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q4_recover_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q4_recover_p1_before_setup_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/download#setup"), mode)>{f.q4_setup_link_label}</A>
                                {render_prose_with_ltr_code(f.q4_recover_p1_after_setup_link)}
                            </p>
                            <p>{render_prose_with_ltr_code(f.q4_recover_p2_guardian_s3g)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q5_visibility_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q5_visibility_before_privacy)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/privacy"), mode)>{f.q5_privacy_link_label}</A>
                                {render_prose_with_ltr_code(f.q5_visibility_after_privacy)}
                            </p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q6_durable_q}</summary>
                            <p>{crate::i18n::render_prose_linking_first_autonomi(f.q6_durable_a)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q7_quotas_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q7_quotas_p1_before_topup_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#topup"), mode)>{f.q7_topup_link_label}</A>
                                {render_prose_with_ltr_code(f.q7_quotas_p1_after_topup_link)}
                            </p>
                            <p>{render_prose_with_ltr_code(f.q7_quotas_p2_binary_gib_and_cycle_math)}</p>
                        </details>
                        <details>
                            <summary>{f.q8_delete_copy_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q8_delete_copy_a)}</p>
                        </details>
                        <details id="manage-billing" prop:open=move || manage_billing_open.get()>
                            <summary>{f.q9_billing_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q9_billing_p1)}</p>
                            <p>
                                {render_prose_with_ltr_code(f.q9_billing_p2_before_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-billing"), mode)>{f.q9_manage_billing_link_label}</A>
                                {render_prose_with_ltr_code(f.q9_billing_p2_after_link)}
                            </p>
                            <p>{render_prose_with_ltr_code(f.q9_zero_email_keys_note)}</p>
                        </details>
                        <details id="rotate-keys" prop:open=move || rotate_keys_open.get()>
                            <summary>{f.q10_rotate_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q10_rotate_p1_before_link)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#rotate-keys"), mode)>{f.q10_rotate_link_label}</A>
                                {render_prose_with_ltr_code(f.q10_rotate_p1_after_link)}
                            </p>
                            <p>{render_prose_with_ltr_code(f.q10_rotate_p2_zero_email)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch anchor="rotate-keys" />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q11_open_source_q}</summary>
                            <p>
                                {render_prose_with_ltr_code(f.q11_open_source_before_mission)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/mission"), mode)>{f.q11_mission_link_label}</A>
                                {render_prose_with_ltr_code(f.q11_open_source_after_mission)}
                            </p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q12_pq_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q12_pq_protected_p1)}</p>
                            <p>{render_prose_with_ltr_code(f.q12_pq_grover_p2)}</p>
                            <p>{render_prose_with_ltr_code(f.q12_pq_boundaries_p3)}</p>
                            <p>{render_prose_with_ltr_code(&web_vault_para)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        </details>
                        <details>
                            <summary>{f.q13_giftcard_tor_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q13_giftcard_tor_a)}</p>
                        </details>
                        <details
                            id="immutable-breach-survival"
                            prop:open=move || immutable_breach_open.get()
                        >
                            <summary>{f.q14_breach_immutable_q}</summary>
                            <p>{render_prose_with_ltr_code(f.q14_breach_immutable_a)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch anchor="immutable-breach-survival" />
                            </p>
                        </details>
                    </div>
                </section>
            }
            .into_any()
        }}
    }
}

/// Internal SSR coordination header stripped by `apply_sensitive_route_headers` to inject
/// `<noscript><meta http-equiv="refresh" ... /></noscript>` inside `<head>` before `<!--HEAD-->`
/// without shifting `leptos_meta`'s hydration cursor or causing JS-enabled reload loops.
pub const INTERNAL_NOSCRIPT_REFRESH_HEADER: &str = "x-s3nomi-internal-noscript-refresh";

/// Bounded client-side `order_res.refetch()` exponential backoff schedule (`60s` total across 7 checks).
pub const PENDING_POLL_BACKOFF_SECS: &[u64] = &[2, 3, 5, 8, 12, 15, 15];

/// Bounded `<noscript>` `<meta http-equiv="refresh">` backoff schedule (`63s` total across 7 checks,
/// starting at `3s`) so No-JS browsers also back off and stop looping if provisioning stalls.
pub const NOJS_POLL_BACKOFF_SECS: &[u64] = &[3, 4, 6, 8, 12, 15, 15];

/// Maximum cumulative automatic polling duration (`60s`) before pausing auto-refresh and showing
/// fallback support instructions while keeping manual refresh active.
pub const MAX_AUTO_POLL_ELAPSED_SECS: u64 = 60;

const WIRE_CLAIM_SEP: char = '\x1f';
const WIRE_NOTICE_SEP: char = '\x1e';
const WIRE_NOTICE_FIELD_SEP: char = '\x1d';

/// Maps canonical `../s3nomi` `DeactivationReason` snake_case wire tokens
/// (`lapsed_natural_expiry`, `payment_revoked`, `suspended_abuse`) to display variant names.
pub fn canonicalize_deactivation_reason(raw: &str) -> Option<String> {
    match raw.trim() {
        "lapsed_natural_expiry" => Some("LapsedNaturalExpiry".to_string()),
        "payment_revoked" => Some("PaymentRevoked".to_string()),
        "suspended_abuse" => Some("SuspendedAbuse".to_string()),
        _ => None,
    }
}

/// Formats a millisecond Unix timestamp deterministically in pure Rust (`YYYY-MM-DD HH:MM:SS UTC`).
pub fn format_unix_ms_utc(ms: i64) -> Option<String> {
    // Bound to 1970-01-01T00:00:00Z ..= 9999-12-31T23:59:59.999Z
    if !(0..=253_402_300_799_999).contains(&ms) {
        return None;
    }
    let total_secs = ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC"
    ))
}

/// Formats a `SLOT4-SAS4-PIN4` pairing code (e.g. `"K7M4-9R2W-T8X3"`) with explicit per-character
/// spaces and em-dash group separators (`"K 7 M 4 — 9 R 2 W — T 8 X 3"`) so screen readers never
/// pronounce segments as nonsense words (`6.17.5`).
pub fn format_pairing_code_for_screen_reader(code: &str) -> String {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let space_chars = |seg: &str| -> String {
        seg.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_uppercase().to_string())
            .collect::<Vec<_>>()
            .join(" ")
    };
    if trimmed.contains('-') {
        trimmed
            .split('-')
            .map(space_chars)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" \u{2014} ")
    } else {
        let clean: Vec<char> = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if clean.len() == 12 {
            clean
                .chunks(4)
                .map(|chunk| {
                    chunk
                        .iter()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect::<Vec<_>>()
                .join(" \u{2014} ")
        } else {
            space_chars(trimmed)
        }
    }
}

/// Renders an accessible single-`<path>` QR SVG shell (`role="img"`, `aria-labelledby`,
/// `focusable="false"`, one `<title>`, one quiet-zone `<rect aria-hidden="true">`, and one
/// compound `<path aria-hidden="true">` with zero module `<rect>`s) (`6.17.5`).
pub fn render_accessible_single_path_svg_shell(
    svg_id: &str,
    title_id: &str,
    title_text: &str,
    view_box_dim: u32,
    compound_path_d: &str,
) -> String {
    let dim = view_box_dim.max(1);
    let mut id_esc = String::new();
    crate::i18n::push_html_escaped(&mut id_esc, svg_id);
    let mut tid_esc = String::new();
    crate::i18n::push_html_escaped(&mut tid_esc, title_id);
    let mut title_esc = String::new();
    crate::i18n::push_html_escaped(&mut title_esc, title_text);
    let mut path_esc = String::new();
    crate::i18n::push_html_escaped(&mut path_esc, compound_path_d);
    format!(
        "<svg id=\"{id_esc}\" class=\"qr-svg\" viewBox=\"0 0 {dim} {dim}\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-labelledby=\"{tid_esc}\" focusable=\"false\"><title id=\"{tid_esc}\">{title_esc}</title><rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\" aria-hidden=\"true\"/><path d=\"{path_esc}\" fill=\"#000000\" shape-rendering=\"crispEdges\" aria-hidden=\"true\"/></svg>"
    )
}

/// Renders an accessible `<ol class="bip39-list" dir="ltr" lang="en">` recovery phrase list with
/// explicit inline `1..N` numbering (never CSS-only `::before` counters) (`6.17.5`).
pub fn render_accessible_bip39_list_html(words: &[&str]) -> String {
    let mut out = String::from("<ol class=\"bip39-list\" role=\"list\" dir=\"ltr\" lang=\"en\">");
    for (idx, word) in words.iter().enumerate() {
        let num = idx + 1;
        out.push_str("<li><span class=\"bip39-idx\">");
        out.push_str(&num.to_string());
        out.push_str(".</span> <code>");
        crate::i18n::push_html_escaped(&mut out, word.trim());
        out.push_str("</code></li>");
    }
    out.push_str("</ol>");
    out
}

/// Computes the throttled live-region milestone for `/welcome` polling (`0s` entry, `15s`/`30s`
/// milestones, and terminal transitions) so per-tick elapsed seconds never spam `aria-live` (`6.17.3`).
pub fn compute_welcome_poll_milestone(
    status: &str,
    secret_claimable: bool,
    elapsed_secs: u64,
    timed_out: bool,
) -> Option<WelcomePollMilestone> {
    match status {
        "provisioned" if secret_claimable => Some(WelcomePollMilestone::ReadyToReveal),
        "awaiting_payment" => Some(WelcomePollMilestone::AwaitingPayment),
        "pending" | "rate_limited" | "temporarily_unavailable" => {
            if timed_out || elapsed_secs >= MAX_AUTO_POLL_ELAPSED_SECS {
                Some(WelcomePollMilestone::Paused60s)
            } else if status == "pending" {
                if elapsed_secs >= 30 {
                    Some(WelcomePollMilestone::Elapsed30s)
                } else if elapsed_secs >= 15 {
                    Some(WelcomePollMilestone::Elapsed15s)
                } else {
                    Some(WelcomePollMilestone::Entry)
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Formats a byte count cleanly in IEC `GiB` or `MiB` units for human-readable status meters.
pub fn format_iec_amount(bytes: i64, force_mib: bool) -> String {
    let clamped = bytes.max(0) as f64;
    if force_mib || (bytes > 0 && bytes < 1_073_741_824) {
        let mib = clamped / (1024.0 * 1024.0);
        format!("{mib:.1} MiB")
    } else {
        let gib = clamped / (1024.0 * 1024.0 * 1024.0);
        format!("{gib:.1} GiB")
    }
}

/// Formats a paired `"<used> of <max> <unit_label> used"` readout accompanying a `<meter>` (`6.17.1`).
pub fn format_iec_meter_readout(used: i64, max: i64, unit_label: &str) -> String {
    let force_mib = max > 0 && max < 1_073_741_824;
    let used_str = format_iec_amount(used, force_mib);
    let max_str = format_iec_amount(max, force_mib);
    format!("{used_str} of {max_str} {unit_label} used")
}

/// Computes HTML5 `<meter>` attributes `(min, max, value, high_threshold)` clamped safely.
pub fn meter_bounds(used: i64, max: i64) -> (i64, i64, i64, i64) {
    let safe_max = max.max(1);
    let clamped_val = used.clamp(0, safe_max);
    let high = ((safe_max as i128 * 4) / 5).max(1).min(safe_max as i128) as i64;
    (0, safe_max, clamped_val, high)
}

/// Non-secret statutory / DMCA / policy notice attached to an account (`../s3nomi` `14.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountNoticeView {
    pub notice_id: String,
    pub created_at_ms: i64,
    pub created_at_utc: Option<String>,
    pub kind: String,
    pub share_id: Option<String>,
    pub bucket: Option<String>,
    pub reason_code: Option<String>,
    pub restore_eligible_after_ms: Option<i64>,
    pub restore_eligible_after_utc: Option<String>,
    pub acknowledged: bool,
}

/// Non-secret live account state returned by `POST /account/status` (`6.15.2`).
/// Never contains `AWS_SECRET_ACCESS_KEY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStatusSnapshot {
    pub tenant_id: String,
    pub access_key: String,
    pub bucket: Option<String>,
    pub is_active: bool,
    pub deactivation_reason: Option<String>,
    pub subscription_expires_at_ms: Option<i64>,
    pub subscription_expires_at_utc: Option<String>,
    pub next_monthly_reset_at_ms: Option<i64>,
    pub next_monthly_reset_at_utc: Option<String>,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub monthly_used_bytes: Option<i64>,
    pub yearly_used_bytes: Option<i64>,
    pub total_uploaded_bytes: Option<i64>,
    pub max_bandwidth_bytes: Option<i64>,
    pub total_egress_bytes: Option<i64>,
    pub max_egress_bytes: Option<i64>,
    pub manifest_rescue_bytes_used: Option<i64>,
    pub manifest_rescue_reserve_bytes: i64,
    pub notices: Vec<AccountNoticeView>,
}

pub fn is_dmca_notice(notice: &AccountNoticeView) -> bool {
    notice.kind.to_ascii_lowercase().contains("dmca")
        || notice.reason_code.as_deref().is_some_and(|r| {
            let rl = r.to_ascii_lowercase();
            rl.contains("dmca") || rl.contains("512")
        })
}

pub fn is_lapsed_natural_expiry(snapshot: &AccountStatusSnapshot) -> bool {
    !snapshot.is_active && snapshot.deactivation_reason.as_deref() == Some("LapsedNaturalExpiry")
}

pub fn account_status_label(snapshot: &AccountStatusSnapshot) -> &'static str {
    if snapshot.is_active {
        return "Active";
    }
    match snapshot.deactivation_reason.as_deref() {
        Some("LapsedNaturalExpiry") => "Inactive — Lapsed (Natural Expiry)",
        Some("PaymentRevoked") => "Inactive — Payment Revoked (Chargeback / Refund)",
        Some("SuspendedAbuse") => "Inactive — Suspended (Policy / DMCA Enforcement)",
        _ => "Inactive",
    }
}

/// Quotes `val` as a strict POSIX single-quoted literal (`'...'`), escaping embedded single quotes
/// as `'\''` and stripping `\r`, `\n`, and `\0` so bash/POSIX shells never expand `$`, `` ` ``,
/// `\`, `"`, or `!` and `.env` lines can never suffer newline injection.
pub fn posix_shell_quote_zeroizing(val: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(val.len() + 2));
    out.push('\'');
    for ch in val.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            '\'' => out.push_str("'\\''"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Builds the downloadable `s3nomi-credentials.env` file contents with POSIX single-quoted exports
/// and the mandatory `s3nomi_app` v3 `S3NOMI_TENANT_ID` (`s3nomi-v3-argon2id-tenant-salt`) notice.
pub fn build_credentials_env_file_zeroizing(
    access_key: &str,
    secret_key: &str,
    endpoint_url: &str,
    bucket: &str,
    tenant_id: &str,
) -> Zeroizing<String> {
    let q_ak = posix_shell_quote_zeroizing(access_key);
    let q_sk = posix_shell_quote_zeroizing(secret_key);
    let q_ep = posix_shell_quote_zeroizing(endpoint_url);
    let q_bkt = posix_shell_quote_zeroizing(bucket);
    let q_tid = posix_shell_quote_zeroizing(tenant_id);
    Zeroizing::new(format!(
        "# s3nomi One-Time Credentials (keep mode 0600; never commit to git)\n\
         # Provisioned buckets use opaque CSPRNG sn-<16-char-base32> identifiers.\n\
         # s3nomi_app & s3nomi-cli add prefix-preserving SIV path encryption (zero GUI/CLI path collisions);\n\
         # for raw S3 tools, pair rclone crypt (filename_encryption = standard EME) or --require-opaque-keys.\n\
         # IMPORTANT (s3nomi_app / s3nomi-cli v3 Vault): Back up S3NOMI_TENANT_ID alongside your Master Passphrase!\n\
         # s3nomi_app derives its Argon2id master key salt from S3NOMI_TENANT_ID (s3nomi-v3-argon2id-tenant-salt);\n\
         # losing either S3NOMI_TENANT_ID or your Master Passphrase makes vault objects undecryptable.\n\
         export AWS_ACCESS_KEY_ID={}\n\
         export AWS_SECRET_ACCESS_KEY={}\n\
         export AWS_ENDPOINT_URL={}\n\
         export AWS_DEFAULT_REGION='eu-north-1'\n\
         export S3NOMI_BUCKET={}\n\
         export S3NOMI_TENANT_ID={}\n",
        q_ak.as_str(),
        q_sk.as_str(),
        q_ep.as_str(),
        q_bkt.as_str(),
        q_tid.as_str(),
    ))
}

/// Builds the AWS CLI + `age` quickstart snippet with every interpolated credential, endpoint URL,
/// and `s3://<bucket>/backup.tar.enc` argument strictly POSIX-single-quoted.
pub fn build_aws_cli_quickstart_zeroizing(
    access_key: &str,
    secret_key: &str,
    endpoint_url: &str,
    bucket: &str,
) -> Zeroizing<String> {
    let q_ak = posix_shell_quote_zeroizing(access_key);
    let q_sk = posix_shell_quote_zeroizing(secret_key);
    let q_ep = posix_shell_quote_zeroizing(endpoint_url);
    let q_bkt = posix_shell_quote_zeroizing(bucket);
    let s3_dest = posix_shell_quote_zeroizing(&format!("s3://{bucket}/backup.tar.enc"));
    Zeroizing::new(format!(
        "export AWS_ACCESS_KEY_ID={}\n\
         export AWS_SECRET_ACCESS_KEY={}\n\
         export AWS_ENDPOINT_URL={}\n\
         export AWS_DEFAULT_REGION='eu-north-1'\n\
         export S3NOMI_BUCKET={}\n\n\
         # Provisioned buckets use opaque CSPRNG sn-<16-char-base32> identifiers (hosted path-style https://s3.s3nomi.net/{{bucket}}/{{key}}).\n\
         # Configure explicit path-style addressing against https://s3.s3nomi.net so external CLIs/SDKs\n\
         # never hit <bucket>.s3.s3nomi.net TLS hostname errors:\n\
         # (rclone: force_path_style = true | restic: -o s3.bucket-lookup=path | s3nomi-cli: path-style by default)\n\
         aws configure set default.s3.addressing_style path\n\
         # Encrypt client-side first (plaintext uploads are rejected with HTTP 403).\n\
         # Use s3nomi_app / s3nomi-cli (prefix-preserving SIV filename encryption, zero GUI/CLI collisions)\n\
         # or rclone crypt (filename_encryption = standard EME; optional --require-opaque-keys) to hide filenames.\n\
         # Prefer hybrid PQ X25519 + ML-KEM-768 recipients (`age-keygen -pq` -> age1pq1...),\n\
         # or `age -p -o backup.tar.enc backup.tar` with >= 20 random words (>= 256-bit Grover-resistant passphrase):\n\
         age -r age1pq1... -o backup.tar.enc backup.tar\n\
         aws --endpoint-url {} s3 cp backup.tar.enc {}",
        q_ak.as_str(),
        q_sk.as_str(),
        q_ep.as_str(),
        q_bkt.as_str(),
        q_ep.as_str(),
        s3_dest.as_str(),
    ))
}

/// Validates that `sid` is a safe `cs_*` Stripe Checkout Session ID suitable for URL query construction.
pub fn is_safe_session_id_for_url(sid: &str) -> bool {
    sid.starts_with("cs_")
        && (4..=128).contains(&sid.len())
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a `poll` query counter (`0..=64`), clamping oversized values and defaulting malformed values to `0`.
pub fn parse_poll_attempt_param(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .map_or(0, |n| n.min(64))
}

/// Computes the next automatic polling delay in seconds for `pending`, `rate_limited`, or
/// `temporarily_unavailable` states, returning `None` once the bounded retry budget is exhausted
/// or when `status` is terminal/non-polling.
pub fn compute_poll_delay_secs(
    status: &str,
    attempt: usize,
    retry_after_secs: u64,
    is_nojs: bool,
) -> Option<u64> {
    let schedule = if is_nojs {
        NOJS_POLL_BACKOFF_SECS
    } else {
        PENDING_POLL_BACKOFF_SECS
    };
    let base = *schedule.get(attempt)?;
    match status {
        "pending" => Some(base),
        "temporarily_unavailable" => Some(base.max(5)),
        "rate_limited" => Some(retry_after_secs.max(base).clamp(2, 60)),
        _ => None,
    }
}

/// Builds the validated `<meta http-equiv="refresh" content="...">` attribute value for No-JS
/// `<noscript>` fallback polling, returning `None` if `sid` is invalid, `status` is non-polling,
/// or `poll_attempt` has reached `NOJS_POLL_BACKOFF_SECS.len()`.
pub fn build_noscript_refresh_content(
    sid: &str,
    status: &str,
    poll_attempt: usize,
    retry_after_secs: u64,
) -> Option<String> {
    build_noscript_refresh_content_for_locale(
        SiteLocale::En,
        sid,
        status,
        poll_attempt,
        retry_after_secs,
    )
}

/// Locale-aware `<meta http-equiv="refresh" content="...">` builder for No-JS `<noscript>`
/// fallback polling on `/welcome` or `/{lang}/welcome`.
pub fn build_noscript_refresh_content_for_locale(
    loc: SiteLocale,
    sid: &str,
    status: &str,
    poll_attempt: usize,
    retry_after_secs: u64,
) -> Option<String> {
    if !is_safe_session_id_for_url(sid) {
        return None;
    }
    let delay = compute_poll_delay_secs(status, poll_attempt, retry_after_secs, true)?;
    let next_poll = poll_attempt.saturating_add(1);
    let welcome_path = loc.localize_path("/welcome");
    Some(format!(
        "{delay};url={welcome_path}?session_id={sid}&poll={next_poll}"
    ))
}

/// Extracts `"retry_after_secs": <N>` from a serialized JSON/server-fn error message when present.
pub fn extract_retry_after_from_error_str(msg: &str) -> Option<u64> {
    let (_, after) = msg.split_once("\"retry_after_secs\"")?;
    let after_colon = after.trim_start().strip_prefix(':')?.trim_start();
    let digits_len = after_colon
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits_len == 0 || digits_len > 6 {
        return None;
    }
    after_colon[..digits_len]
        .parse::<u64>()
        .ok()
        .map(|n| n.clamp(1, 3600))
}

/// Injects `<noscript><meta http-equiv="refresh" content="..." /></noscript>` inside `<head>`
/// immediately prior to `<!--HEAD-->` (or `</head>`) so `leptos_meta`'s hydration cursor is
/// untouched and JS-enabled browsers never execute declarative full-page reloads.
#[cfg(feature = "ssr")]
pub fn inject_noscript_refresh_into_head_html(html: &str, refresh_content: &str) -> String {
    let trimmed = refresh_content.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b';' | b'=' | b'/' | b'?' | b'&' | b'_' | b'-')
        })
    {
        return html.to_string();
    }
    let Some(head_end) = html.find("</head>") else {
        return html.to_string();
    };
    let insert_at = html[..head_end].find("<!--HEAD-->").unwrap_or(head_end);
    let escaped = trimmed.replace('&', "&amp;");
    let tag = format!("<noscript><meta http-equiv=\"refresh\" content=\"{escaped}\" /></noscript>");
    let mut out = String::with_capacity(html.len() + tag.len());
    out.push_str(&html[..insert_at]);
    out.push_str(&tag);
    out.push_str(&html[insert_at..]);
    out
}

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = "
const s3nomiGuardSources = new Map();
let s3nomiGuardInstalled = false;
let s3nomiOneTimeSecretLive = false;
let s3nomiAllowProgrammaticNav = false;
let s3nomiGuardedHref = '';

function s3nomiActiveGuardMode() {
  let hasPending = false;
  for (const mode of s3nomiGuardSources.values()) {
    if (mode === 'secret') return 'secret';
    if (mode === 'pending_claim') hasPending = true;
  }
  return hasPending ? 'pending_claim' : '';
}

function s3nomiGuardPromptMessage(mode) {
  const lang = ((typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'en').toLowerCase();
  if (mode === 'pending_claim') {
    const pendingMsgs = {
      es: 's3nomi no almacena correos electrónicos de clientes y tu compra o credenciales de un solo uso aún no se han generado ni guardado. Si sales sin guardar tu URL del Ticket de Reclamo o reclamar tu Kit de Recuperación, podrías perder acceso a tu cuenta. ¿Seguro que quieres salir?',
      ar: 'لا تخزّن s3nomi أي عناوين بريد إلكتروني للعملاء، ولم يتم بعد إنشاء وحفظ بيانات اعتماد حسابك ذات الاستخدام الواحد. إذا غادرت هذه الصفحة دون حفظ رابط تذكرة المطالبة أو المطالبة بطقم الاسترداد، فقد تفقد الوصول إلى حسابك. هل أنت متأكد من المغادرة؟',
      zh: 's3nomi 不保存客户电子邮箱，您的结账或一次性账户凭据尚未生成并保存。如果在未保存认领票据 URL 或未认领恢复套件的情况下离开此页面，您可能会失去账户访问权限。确定要离开吗？',
      ru: 's3nomi не хранит адреса электронной почты клиентов, а ваши данные оплаты или одноразовые учётные данные ещё не созданы и не сохранены. Если вы покинете эту страницу без сохранения ссылки на тикет получения или Набора восстановления, вы можете потерять доступ к аккаунту. Вы уверены, что хотите уйти?',
      hi: 's3nomi ग्राहकों के ईमेल पते नहीं रखती, और आपके चेकआउट या एक-बारगी खाता क्रेडेंशियल अभी बनाए व सहेजे नहीं गए हैं। क्लेम टिकट URL सहेजे बिना या रिकवरी किट लिए बिना यह पृष्ठ छोड़ने पर आप अपने खाते की पहुँच खो सकते हैं। क्या आप वाकई छोड़ना चाहते हैं?'
    };
    return pendingMsgs[lang] || 's3nomi stores zero customer email addresses, and your checkout or one-time account credentials have not been generated and saved yet. Leaving this page without saving your Claim Ticket URL or claiming your Recovery Kit may cause you to lose access to your account. Leave anyway?';
  }
  const secretMsgs = {
    es: 'Tus credenciales rápidas de un solo uso (AWS_SECRET_ACCESS_KEY, Kit de Recuperación o código de emparejamiento) pueden haberse borrado del servidor. ¿Ya las guardaste antes de salir de esta página?',
    ar: 'قد تكون بيانات الاعتماد السريعة ذات الاستخدام الواحد (AWS_SECRET_ACCESS_KEY أو طقم الاسترداد أو رمز الاقتران) قد مُسحت من الخادم. هل حفظتها قبل مغادرة هذه الصفحة؟',
    zh: '您的一次性快速销毁凭据（AWS_SECRET_ACCESS_KEY、恢复套件或配对码）可能已从服务器擦除。离开此页面前，您是否已将其保存？',
    ru: 'Ваши одноразовые учётные данные быстрого уничтожения (AWS_SECRET_ACCESS_KEY, Набор восстановления или код сопряжения) могли быть удалены с сервера. Вы сохранили их перед уходом с этой страницы?',
    hi: 'आपके एक-बारगी त्वरित-नष्ट क्रेडेंशियल (AWS_SECRET_ACCESS_KEY, रिकवरी किट या पेयरिंग कोड) सर्वर से मिटाए जा चुके हो सकते हैं। क्या इस पृष्ठ को छोड़ने से पहले आपने उन्हें सहेज लिया है?'
  };
  return secretMsgs[lang] || 'Your one-time quick-burn credentials (AWS_SECRET_ACCESS_KEY, Recovery Kit, or pairing code) may have been permanently wiped from our server. Have you saved them before leaving this page?';
}

function s3nomiSyncGuardListener() {
  if (typeof window === 'undefined') return;
  const active = s3nomiActiveGuardMode() !== '';
  if (active) {
    if (!s3nomiGuardedHref && window.location) s3nomiGuardedHref = window.location.href;
    if (!s3nomiGuardInstalled) {
      window.addEventListener('beforeunload', s3nomiOnBeforeUnload);
      s3nomiGuardInstalled = true;
    }
  } else {
    s3nomiGuardedHref = '';
    if (s3nomiGuardInstalled) {
      window.removeEventListener('beforeunload', s3nomiOnBeforeUnload);
      s3nomiGuardInstalled = false;
    }
  }
}

function s3nomiClearAllGuards() {
  s3nomiGuardSources.clear();
  s3nomiSyncGuardListener();
}

function s3nomiSameDocPathAndQuery(hrefA, hrefB) {
  try {
    const a = new URL(String(hrefA || ''), window.location.href);
    const b = new URL(String(hrefB || ''), window.location.href);
    return a.origin === b.origin && a.pathname === b.pathname && a.search === b.search;
  } catch (_) {
    return false;
  }
}

function s3nomiOnBeforeUnload(ev) {
  if (s3nomiAllowProgrammaticNav || !s3nomiActiveGuardMode()) return;
  ev.preventDefault();
  ev.returnValue = '';
  return '';
}

function s3nomiOnPopstateCapture(ev) {
  if (s3nomiAllowProgrammaticNav) return;
  const mode = s3nomiActiveGuardMode();
  if (!mode || typeof window === 'undefined' || !window.location) return;
  if (s3nomiGuardedHref && s3nomiSameDocPathAndQuery(window.location.href, s3nomiGuardedHref)) {
    s3nomiGuardedHref = window.location.href;
    return;
  }
  const ok = window.confirm(s3nomiGuardPromptMessage(mode));
  if (!ok) {
    ev.stopImmediatePropagation();
    ev.preventDefault();
    if (s3nomiGuardedHref && window.history && typeof window.history.pushState === 'function') {
      try { window.history.pushState(window.history.state, '', s3nomiGuardedHref); } catch (_) {}
    }
    return;
  }
  s3nomiClearAllGuards();
}

function s3nomiOnDocSubmitBubble(ev) {
  if (ev.defaultPrevented || s3nomiAllowProgrammaticNav) return;
  const mode = s3nomiActiveGuardMode();
  if (!mode) return;
  const form = ev.target;
  if (!form || !form.tagName || form.tagName.toUpperCase() !== 'FORM') return;
  if (form.getAttribute('data-s3nomi-allow-leave') === '1') return;
  const target = (form.getAttribute('target') || '').toLowerCase();
  if (target === '_blank') return;
  try {
    const actionUrl = new URL(form.getAttribute('action') || window.location.href, window.location.href);
    if (new RegExp('^/(?:(?:en|es|ar|zh|ru|hi)/)?checkout/claim-ticket/?$').test(actionUrl.pathname)) {
      return;
    }
  } catch (_) {}
  const ok = window.confirm(s3nomiGuardPromptMessage(mode));
  if (!ok) {
    ev.preventDefault();
    ev.stopPropagation();
    return;
  }
  s3nomiClearAllGuards();
}

function s3nomiIsWelcomePath(pathname) {
  const p = String(pathname || '');
  return new RegExp('^/(?:(?:en|es|ar|zh|ru|hi)/)?welcome/?$').test(p);
}

function s3nomiOnDocClickCapture(ev) {
  if (ev.defaultPrevented) return;
  if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
  let el = ev.target;
  while (el && (!el.tagName || el.tagName.toUpperCase() !== 'A')) {
    el = el.parentElement;
  }
  if (!el) return;
  if (el.getAttribute('data-s3nomi-lang-switch') === '1' && s3nomiOneTimeSecretLive) return;
  if (el.getAttribute('data-s3nomi-view-switch') === '1') return;
  if (el.getAttribute('data-s3nomi-simple-switch') === '1') return;
  if (el.getAttribute('data-s3nomi-allow-leave') === '1') return;
  if (el.hasAttribute('download')) return;
  const target = (el.getAttribute('target') || '').toLowerCase();
  if (target === '_blank') return;
  const href = el.getAttribute('href') || '';
  if (!href || href.startsWith('#') || href.toLowerCase().startsWith('mailto:')) return;
  const mode = s3nomiActiveGuardMode();
  if (mode && typeof window !== 'undefined' && window.location && !s3nomiSameDocPathAndQuery(el.href, window.location.href)) {
    const ok = window.confirm(s3nomiGuardPromptMessage(mode));
    if (!ok) {
      ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    s3nomiClearAllGuards();
  }
  // Perform a full HTTP document navigation when leaving /welcome so the browser wipes
  // /welcome WASM linear memory and replaces its strict `frame-src 'none'` CSP with the
  // destination route's fresh CSP (preventing silent Stripe iframe blocks after SPA nav).
  try {
    if (typeof window !== 'undefined' && window.location && s3nomiIsWelcomePath(window.location.pathname)) {
      const dest = new URL(el.href, window.location.href);
      if (dest.origin === window.location.origin && dest.pathname !== window.location.pathname) {
        ev.preventDefault();
        ev.stopPropagation();
        window.location.assign(dest.href);
      }
    }
  } catch (_) {}
}

if (typeof document !== 'undefined' && typeof window !== 'undefined' && !window.__s3nomiWelcomeExitInstalled) {
  document.addEventListener('click', s3nomiOnDocClickCapture, true);
  window.addEventListener('popstate', s3nomiOnPopstateCapture, true);
  document.addEventListener('submit', s3nomiOnDocSubmitBubble, false);
  window.__s3nomiWelcomeExitInstalled = true;
}

const MAX_ACTIVE_DOWNLOAD_BLOBS = 32;
const DOWNLOAD_BLOB_REVOKE_MS = 60000;
const s3nomiActiveDownloadBlobs = new Map();

function s3nomiRevokeSingleDownloadBlob(url) {
  const entry = s3nomiActiveDownloadBlobs.get(url);
  if (!entry) return;
  s3nomiActiveDownloadBlobs.delete(url);
  try {
    if (typeof window !== 'undefined' && typeof window.clearTimeout === 'function' && entry.timerId != null) {
      window.clearTimeout(entry.timerId);
    }
  } catch (_) {}
  try {
    if (typeof window !== 'undefined' && window.URL && typeof window.URL.revokeObjectURL === 'function') {
      window.URL.revokeObjectURL(url);
    }
  } catch (_) {}
}

export function s3nomi_revoke_active_download_blobs() {
  const urls = Array.from(s3nomiActiveDownloadBlobs.keys());
  for (const url of urls) {
    s3nomiRevokeSingleDownloadBlob(url);
  }
  s3nomiActiveDownloadBlobs.clear();
}

export function s3nomi_set_one_time_secret_live(live) {
  const nextLive = !!live;
  s3nomiOneTimeSecretLive = nextLive;
  if (!nextLive) {
    s3nomi_revoke_active_download_blobs();
  }
}

export function s3nomi_allow_programmatic_navigation() {
  s3nomiAllowProgrammaticNav = true;
}

export function s3nomi_clear_allow_programmatic_navigation() {
  s3nomiAllowProgrammaticNav = false;
}

export function s3nomi_set_quick_burn_guard(sourceId, mode) {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const key = String(sourceId || 'default');
  const val = String(mode || '');
  if (val === 'secret' || val === 'pending_claim') {
    s3nomiGuardSources.set(key, val);
    if (window.location) s3nomiGuardedHref = window.location.href;
  } else {
    s3nomiGuardSources.delete(key);
  }
  s3nomiSyncGuardListener();
}

export function s3nomi_replace_url_and_html_lang_dir(newHref, lang, dir) {
  try {
    if (typeof document !== 'undefined' && document.documentElement) {
      if (lang) document.documentElement.setAttribute('lang', lang);
      if (dir) document.documentElement.setAttribute('dir', dir);
    }
    if (typeof window !== 'undefined' && window.history && typeof window.history.replaceState === 'function' && newHref) {
      window.history.replaceState(window.history.state, '', newHref);
      if (s3nomiActiveGuardMode() !== '' && window.location) s3nomiGuardedHref = window.location.href;
    }
  } catch (_) {}
}

export function s3nomi_close_lang_menu(menuId, focusSummary) {
  try {
    if (typeof document === 'undefined' || !menuId) return;
    const el = document.getElementById(menuId);
    if (!el) return;
    el.open = false;
    if (focusSummary) {
      const summary = el.querySelector('summary');
      if (summary && typeof summary.focus === 'function') summary.focus();
    }
  } catch (_) {}
}

let s3nomiHeaderMenuState = null;

export function s3nomi_read_and_clear_prehydrated_nav_toggle() {
  try {
    if (typeof document === 'undefined') return false;
    const toggle = document.getElementById('nav-menu-toggle');
    if (!toggle || !toggle.checked) return false;
    toggle.checked = false;
    return true;
  } catch (_) {
    return false;
  }
}

export function s3nomi_remove_header_menu_guards() {
  try {
    if (!s3nomiHeaderMenuState || typeof document === 'undefined' || typeof window === 'undefined') return;
    const s = s3nomiHeaderMenuState;
    document.removeEventListener('click', s.onClick);
    document.removeEventListener('toggle', s.onToggle, true);
    document.removeEventListener('keydown', s.onKeydown);
    document.removeEventListener('focusout', s.onFocusout);
    window.removeEventListener('resize', s.onResize);
    s3nomiHeaderMenuState = null;
  } catch (_) {}
}

export function s3nomi_install_header_menu_guards(onClose) {
  try {
    if (typeof document === 'undefined' || typeof window === 'undefined') return;
    s3nomi_remove_header_menu_guards();
    const isMobileNavViewport = () =>
      Boolean(window.matchMedia && window.matchMedia('(max-width: 48rem)').matches);
    const getControl = () => {
      const btn = document.getElementById('nav-menu-button');
      if (btn && btn.tagName === 'BUTTON') return btn;
      return document.getElementById('nav-menu-toggle');
    };
    const isMenuOpen = () => {
      const row = document.querySelector('.header-row');
      if (row && row.getAttribute('data-mobile-nav-open') === 'true') return true;
      const toggle = document.getElementById('nav-menu-toggle');
      return Boolean(toggle && toggle.checked);
    };
    const closeNavMenu = (focusControl) => {
      const toggle = document.getElementById('nav-menu-toggle');
      if (toggle && toggle.checked) toggle.checked = false;
      if (typeof onClose === 'function') onClose();
      if (focusControl) {
        const ctrl = getControl();
        if (ctrl && typeof ctrl.focus === 'function') ctrl.focus();
      }
    };
    const isVisibleFocusable = (el) => {
      if (!el || typeof el.focus !== 'function') return false;
      if (el.closest('[hidden], [inert], [aria-hidden=\"true\"]')) return false;
      let parent = el.parentElement;
      while (parent) {
        if (parent.tagName === 'DETAILS' && !parent.open) {
          const isDirectSummary = el.tagName === 'SUMMARY' && parent === el.parentElement;
          if (!isDirectSummary) return false;
        }
        parent = parent.parentElement;
      }
      if (typeof el.getClientRects !== 'function' || el.getClientRects().length === 0) {
        return false;
      }
      if (window.getComputedStyle && window.getComputedStyle(el).visibility === 'hidden') {
        return false;
      }
      return true;
    };
    const focusFirstMainTarget = () => {
      const main = document.getElementById('main');
      if (!main) return;
      const candidates = main.querySelectorAll(
        'a[href]:not([tabindex=\"-1\"]), button:not([disabled]):not([tabindex=\"-1\"]), input:not([disabled]):not([type=\"hidden\"]):not([tabindex=\"-1\"]), select:not([disabled]):not([tabindex=\"-1\"]), textarea:not([disabled]):not([tabindex=\"-1\"]), summary:not([tabindex=\"-1\"]), [tabindex]:not([tabindex=\"-1\"])'
      );
      for (let i = 0; i < candidates.length; i++) {
        const el = candidates[i];
        if (!isVisibleFocusable(el)) continue;
        el.focus();
        if (document.activeElement === el) return;
      }
      if (typeof main.focus === 'function') main.focus();
    };
    const onClick = (ev) => {
      if (!isMenuOpen()) return;
      const target = ev.target;
      if (!target || typeof target.closest !== 'function') return;
      if (target.closest('#site-main-nav a') || target.closest('#lang-menu-header')) {
        closeNavMenu(false);
        return;
      }
      if (!target.closest('#site-main-nav') && !target.closest('#nav-menu-button') && !target.closest('#nav-menu-toggle')) {
        closeNavMenu(false);
      }
    };
    const onToggle = (ev) => {
      const target = ev.target;
      if (target && target.id === 'lang-menu-header' && target.open && isMenuOpen()) {
        closeNavMenu(false);
      }
    };
    const onKeydown = (ev) => {
      if (!isMobileNavViewport() || !isMenuOpen()) return;
      if (ev.key === 'Escape') {
        ev.preventDefault();
        closeNavMenu(true);
        return;
      }
      if (ev.key !== 'Tab') return;
      const nav = document.getElementById('site-main-nav');
      const ctrl = getControl();
      if (!nav || !ctrl) return;
      const links = nav.querySelectorAll('a[href]');
      if (!links || links.length === 0) return;
      const firstLink = links[0];
      const lastLink = links[links.length - 1];
      const active = document.activeElement;
      if (active === ctrl) {
        if (!ev.shiftKey) {
          ev.preventDefault();
          firstLink.focus();
        } else {
          closeNavMenu(false);
        }
      } else if (active === firstLink && ev.shiftKey) {
        ev.preventDefault();
        ctrl.focus();
      } else if (active === lastLink && !ev.shiftKey) {
        ev.preventDefault();
        closeNavMenu(false);
        focusFirstMainTarget();
      }
    };
    const onFocusout = (ev) => {
      if (!isMobileNavViewport() || !isMenuOpen()) return;
      const next = ev.relatedTarget;
      if (!next || typeof next.closest !== 'function') return;
      if (!next.closest('#site-main-nav') && !next.closest('#nav-menu-button') && !next.closest('#nav-menu-toggle')) {
        closeNavMenu(false);
      }
    };
    const onResize = () => {
      if (!isMobileNavViewport() && isMenuOpen()) {
        closeNavMenu(false);
      }
    };
    document.addEventListener('click', onClick);
    document.addEventListener('toggle', onToggle, true);
    document.addEventListener('keydown', onKeydown);
    document.addEventListener('focusout', onFocusout);
    window.addEventListener('resize', onResize);
    s3nomiHeaderMenuState = { onClick, onToggle, onKeydown, onFocusout, onResize };
  } catch (_) {}
}

let s3nomiPopstateNextId = 1;
const s3nomiPopstateListeners = new Map();

export function s3nomi_on_popstate(cb) {
  if (typeof window === 'undefined') return 0;
  const id = s3nomiPopstateNextId++;
  const fn = () => cb();
  s3nomiPopstateListeners.set(id, fn);
  window.addEventListener('popstate', fn);
  return id;
}

export function s3nomi_off_popstate(id) {
  if (typeof window === 'undefined') return;
  const fn = s3nomiPopstateListeners.get(id);
  if (fn) {
    window.removeEventListener('popstate', fn);
    s3nomiPopstateListeners.delete(id);
  }
}

export function s3nomi_current_url_is_advanced() {
  try {
    if (typeof window === 'undefined' || !window.location) return false;
    const params = new URLSearchParams(window.location.search || '');
    return (params.get('view') || '').toLowerCase() === 'advanced';
  } catch (_) {
    return false;
  }
}

export function s3nomi_set_view_mode_url_and_announce(isAdv, anchor, announcement, focusBtnId) {
  try {
    if (typeof window !== 'undefined' && window.history && typeof window.history.replaceState === 'function' && window.location) {
      const url = new URL(window.location.href);
      if (isAdv) {
        url.searchParams.set('view', 'advanced');
      } else {
        url.searchParams.delete('view');
      }
      const cleanAnchor = (anchor || '').replace(/^#+/, '');
      if (cleanAnchor) {
        url.hash = '#' + cleanAnchor;
      }
      window.history.replaceState(window.history.state, '', url.pathname + url.search + url.hash);
      if (s3nomiActiveGuardMode() !== '' && window.location) s3nomiGuardedHref = window.location.href;
    }
    if (typeof document !== 'undefined') {
      const live = document.getElementById('s3nomi-route-announcer');
      if (live) {
        live.textContent = '';
        const msg = String(announcement || '').trim();
        if (msg) {
          const writeMsg = () => { live.textContent = msg; };
          if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
            window.requestAnimationFrame(writeMsg);
          } else {
            writeMsg();
          }
        }
      }
      const cleanAnchor = (anchor || '').replace(/^#+/, '');
      if (cleanAnchor) {
        s3nomi_sync_hash_target('#' + cleanAnchor, true);
      } else if (focusBtnId) {
        const btn = document.getElementById(focusBtnId);
        if (btn && typeof btn.focus === 'function') {
          try { btn.focus({ preventScroll: true }); } catch (_) { try { btn.focus(); } catch (__) {} }
        }
      } else {
        const main = document.getElementById('main');
        if (main && typeof main.focus === 'function') {
          try { main.focus({ preventScroll: true }); } catch (_) { try { main.focus(); } catch (__) {} }
        }
      }
    }
  } catch (_) {}
}

export function s3nomi_set_unsaved_secret_guard(active) {
  s3nomi_set_quick_burn_guard('legacy', active ? 'secret' : '');
}

export function s3nomi_set_timeout(cb, delayMs) {
  if (typeof window === 'undefined') return 0;
  return window.setTimeout(cb, delayMs);
}

export function s3nomi_clear_timeout(id) {
  if (typeof window !== 'undefined' && id) {
    window.clearTimeout(id);
  }
}

export function s3nomi_copy_text(text, onDone) {
  const finish = (ok) => { try { onDone(!!ok); } catch (_) {} };
  const fallbackCopy = () => {
    try {
      if (typeof document === 'undefined' || !document.body) return finish(false);
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      ta.value = '';
      document.body.removeChild(ta);
      finish(ok);
    } catch (_) {
      finish(false);
    }
  };
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(text).then(() => finish(true)).catch(() => fallbackCopy());
  } else {
    fallbackCopy();
  }
}

function s3nomi_download_blob_with_mime(filename, content, mimeType) {
  try {
    if (
      typeof navigator !== 'undefined' &&
      navigator.userActivation &&
      !navigator.userActivation.isActive
    ) {
      return false;
    }
    if (typeof window === 'undefined' || typeof document === 'undefined' || typeof Blob === 'undefined' || !window.URL || !window.URL.createObjectURL) {
      return false;
    }
    while (s3nomiActiveDownloadBlobs.size >= MAX_ACTIVE_DOWNLOAD_BLOBS) {
      const oldestKey = s3nomiActiveDownloadBlobs.keys().next().value;
      if (oldestKey === undefined) break;
      s3nomiRevokeSingleDownloadBlob(oldestKey);
    }
    const blob = new Blob([content], { type: mimeType });
    const url = window.URL.createObjectURL(blob);
    try {
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.rel = 'noopener';
      a.style.display = 'none';
      document.body.appendChild(a);
      try {
        a.click();
      } finally {
        document.body.removeChild(a);
      }
    } catch (_) {
      try {
        if (typeof window.URL.revokeObjectURL === 'function') {
          window.URL.revokeObjectURL(url);
        }
      } catch (_) {}
      return false;
    }
    try {
      const entry = { url, timerId: null };
      s3nomiActiveDownloadBlobs.set(url, entry);
      entry.timerId = window.setTimeout(() => {
        s3nomiRevokeSingleDownloadBlob(url);
      }, DOWNLOAD_BLOB_REVOKE_MS);
    } catch (_) {
      s3nomiRevokeSingleDownloadBlob(url);
      return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

export function s3nomi_download_env_blob(filename, content) {
  return s3nomi_download_blob_with_mime(filename, content, 'text/plain;charset=utf-8');
}

export function s3nomi_download_json_blob(filename, content) {
  return s3nomi_download_blob_with_mime(filename, content, 'application/octet-stream');
}

let activeRecoverySaveToken = 0;
export function s3nomi_cancel_recovery_kit_save_as() {
  activeRecoverySaveToken += 1;
}

export async function s3nomi_save_recovery_kit_as(filename, content, onDone) {
  const myToken = ++activeRecoverySaveToken;
  const report = (status) => {
    if (myToken !== activeRecoverySaveToken) return;
    try {
      if (typeof onDone === 'function') onDone(status);
    } catch (_) {}
  };
  let bytes = null;
  try {
    if (
      typeof navigator !== 'undefined' &&
      navigator.userActivation &&
      !navigator.userActivation.isActive
    ) {
      report('blocked');
      return;
    }
    bytes = typeof TextEncoder === 'function' ? new TextEncoder().encode(content) : null;
    if (!bytes) {
      const ok = s3nomi_download_blob_with_mime(filename, content, 'application/octet-stream');
      report(ok ? 'saved' : 'blocked');
      return;
    }
    if (typeof window !== 'undefined' && typeof window.showSaveFilePicker === 'function') {
      let handle = null;
      let pickerUnsupported = false;
      try {
        handle = await window.showSaveFilePicker({
          suggestedName: filename,
          types: [
            {
              description: 's3nomi Complete Recovery Kit',
              accept: { 'application/octet-stream': ['.s3nomi-kit'] }
            }
          ]
        });
      } catch (err) {
        const name = err && err.name ? err.name : '';
        if (name === 'AbortError' || name === 'NotAllowedError') {
          report('cancelled');
          return;
        }
        if (name === 'SecurityError' || name === 'TypeError') {
          pickerUnsupported = true;
        } else {
          report('blocked');
          return;
        }
      }
      if (!pickerUnsupported && handle) {
        let writable = null;
        try {
          writable = await handle.createWritable();
          await writable.write(bytes);
          await writable.close();
          report('saved');
          return;
        } catch (err) {
          if (writable && typeof writable.abort === 'function') {
            try { await writable.abort(); } catch (_) {}
          }
          const name = err && err.name ? err.name : '';
          report(name === 'AbortError' || name === 'NotAllowedError' ? 'cancelled' : 'blocked');
          return;
        }
      }
    }
    const isMobileTouch =
      typeof navigator !== 'undefined' &&
      navigator.maxTouchPoints > 0 &&
      (Boolean(navigator.userAgentData && navigator.userAgentData.mobile) ||
        (typeof window !== 'undefined' &&
          window.matchMedia &&
          window.matchMedia('(pointer: coarse) and (hover: none)').matches)) &&
      typeof File === 'function' &&
      typeof navigator.share === 'function' &&
      typeof navigator.canShare === 'function';
    if (isMobileTouch) {
      try {
        const file = new File([bytes], filename, { type: 'application/octet-stream' });
        if (navigator.canShare({ files: [file] })) {
          await navigator.share({ files: [file] });
          report('saved');
          return;
        }
      } catch (err) {
        const name = err && err.name ? err.name : '';
        if (name === 'AbortError' || name === 'NotAllowedError') {
          report('cancelled');
          return;
        }
      }
    }
    if (
      typeof navigator !== 'undefined' &&
      navigator.userActivation &&
      !navigator.userActivation.isActive
    ) {
      report('blocked');
      return;
    }
    const ok = s3nomi_download_blob_with_mime(filename, bytes, 'application/octet-stream');
    report(ok ? 'saved' : 'blocked');
  } catch (_) {
    report('blocked');
  } finally {
    if (bytes && typeof bytes.fill === 'function') {
      try { bytes.fill(0); } catch (_) {}
    }
  }
}

export function s3nomi_claim_secret_json(sessionId, lang, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/welcome/claim-secret', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({ session_id: sessionId, format: 'json', lang: lang || 'en' })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.order_type),
      clean(data && data.tenant_id),
      clean(data && data.bucket),
      clean(data && data.access_key),
      clean(data && data.secret_key),
      clean(data && data.endpoint_url),
      clean(data && data.quota_gb),
      clean(data && data.monthly_quota_bytes),
      clean(data && data.yearly_quota_bytes)
    ].join(SEP);
    if (data && typeof data === 'object') {
      data.secret_key = '';
    }
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

export function s3nomi_rotate_key_json(accessKeyId, secretAccessKey, confirmRotate, lang, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/account/rotate-key', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({
      access_key_id: accessKeyId,
      secret_access_key: secretAccessKey,
      confirm_rotate: confirmRotate ? '1' : '0',
      format: 'json',
      lang: lang || 'en'
    })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.tenant_id),
      clean(data && data.bucket),
      clean(data && data.old_access_key),
      clean(data && data.access_key),
      clean(data && data.secret_key),
      clean(data && data.endpoint_url),
      clean(data && data.monthly_quota_bytes),
      clean(data && data.yearly_quota_bytes)
    ].join(SEP);
    if (data && typeof data === 'object') {
      data.secret_key = '';
    }
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

export function s3nomi_clear_input_by_id(id) {
  if (typeof document === 'undefined' || !id) return;
  const el = document.getElementById(id);
  if (el && 'value' in el) el.value = '';
}

export function s3nomi_account_status_json(accessKeyId, secretAccessKey, lang, onDone) {
  const SEP = '\\x1f';
  const NSEP = '\\x1e';
  const FSEP = '\\x1d';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('').split(NSEP).join('').split(FSEP).join('');
  const optNum = (v) => (typeof v === 'number' && Number.isFinite(v) ? String(Math.trunc(v)) : '');
  fetch('/account/status', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({
      access_key_id: accessKeyId,
      secret_access_key: secretAccessKey,
      format: 'json',
      lang: lang || 'en'
    })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const rawNotices = Array.isArray(data && data.notices) ? data.notices.slice(0, 64) : [];
    const noticesWire = rawNotices.map((n) => [
      clean(n && n.notice_id),
      optNum(n && n.created_at_ms),
      clean(n && n.created_at_utc),
      clean(n && n.kind),
      clean(n && n.share_id),
      clean(n && n.bucket),
      clean(n && n.reason_code),
      optNum(n && n.restore_eligible_after_ms),
      clean(n && n.restore_eligible_after_utc),
      n && n.acknowledged ? '1' : '0'
    ].join(FSEP)).join(NSEP);
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.tenant_id),
      clean(data && data.access_key),
      clean(data && data.bucket),
      data && data.is_active ? '1' : '0',
      clean(data && data.deactivation_reason),
      optNum(data && data.subscription_expires_at_ms),
      clean(data && data.subscription_expires_at_utc),
      optNum(data && data.next_monthly_reset_at_ms),
      clean(data && data.next_monthly_reset_at_utc),
      optNum(data && data.monthly_quota_bytes),
      optNum(data && data.yearly_quota_bytes),
      optNum(data && data.monthly_used_bytes),
      optNum(data && data.yearly_used_bytes),
      optNum(data && data.total_uploaded_bytes),
      optNum(data && data.max_bandwidth_bytes),
      optNum(data && data.total_egress_bytes),
      optNum(data && data.max_egress_bytes),
      optNum(data && data.manifest_rescue_bytes_used),
      optNum(data && data.manifest_rescue_reserve_bytes),
      noticesWire
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

const s3nomiPageshowMap = new Map();
let s3nomiPageshowSeq = 0;

export function s3nomi_on_pageshow(onShow) {
  if (typeof window === 'undefined') return 0;
  const id = ++s3nomiPageshowSeq;
  const handler = () => { try { onShow(); } catch (_) {} };
  s3nomiPageshowMap.set(id, handler);
  window.addEventListener('pageshow', handler);
  return id;
}

export function s3nomi_off_pageshow(id) {
  if (typeof window === 'undefined' || !id) return;
  const handler = s3nomiPageshowMap.get(id);
  if (handler) {
    s3nomiPageshowMap.delete(id);
    window.removeEventListener('pageshow', handler);
  }
}

export function s3nomi_trap_modal_tab_key(dialogId, shiftKey) {
  try {
    if (typeof document === 'undefined' || !dialogId) return false;
    const dialog = document.getElementById(dialogId);
    if (!dialog) return false;
    const selector = 'input:not([disabled]), button:not([disabled]), [href], select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex=\"-1\"])';
    const nodes = Array.from(dialog.querySelectorAll(selector)).filter((el) => {
      if (!el || typeof el.focus !== 'function') return false;
      const st = window.getComputedStyle ? window.getComputedStyle(el) : null;
      return !st || (st.display !== 'none' && st.visibility !== 'hidden');
    });
    if (nodes.length === 0) return false;
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    const active = document.activeElement;
    if (shiftKey && (active === first || !dialog.contains(active))) {
      last.focus();
      return true;
    }
    if (!shiftKey && (active === last || !dialog.contains(active))) {
      first.focus();
      return true;
    }
    return false;
  } catch (_) {
    return false;
  }
}

export function s3nomi_is_scrolled_to_bottom(id) {
  if (typeof document === 'undefined' || !id) return false;
  const el = document.getElementById(id);
  if (!el) return false;
  return (el.scrollHeight <= el.clientHeight + 4) || (el.scrollTop + el.clientHeight >= el.scrollHeight - 20);
}

export function s3nomi_scroll_to_top_and_focus(id) {
  if (typeof document === 'undefined' || !id) return;
  const run = () => {
    const el = document.getElementById(id);
    if (!el) return;
    try { el.scrollTop = 0; } catch (_) {}
    try { el.focus({ preventScroll: true }); } catch (_) { try { el.focus(); } catch (__) {} }
  };
  run();
  if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(run);
  }
}

export function s3nomi_submit_form_by_id(id) {
  if (typeof document === 'undefined' || !id) return;
  const el = document.getElementById(id);
  if (el && typeof el.submit === 'function') {
    el.submit();
  }
}

export function s3nomi_focus_element_by_id(id) {
  if (typeof document === 'undefined' || !id) return;
  const focusNow = (el) => {
    try {
      el.focus({ preventScroll: false });
      el.scrollIntoView();
    } catch (_) {
      try { el.focus(); } catch (_) {}
    }
  };
  const el = document.getElementById(id);
  if (el) {
    focusNow(el);
  } else if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(() => {
      const el2 = document.getElementById(id);
      if (el2 && typeof el2.focus === 'function') focusNow(el2);
    });
  }
}

export function s3nomi_sync_hash_target(rawHash, focusTarget) {
  if (typeof window === 'undefined' || typeof document === 'undefined' || !rawHash) return;
  let id = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;
  if (!id) return;
  try {
    id = decodeURIComponent(id);
  } catch (_) {}
  const allowFocus = focusTarget !== false;
  const apply = (shouldFocus) => {
    const el = document.getElementById(id);
    if (!el) return;
    let anc = el.parentElement;
    while (anc) {
      if (anc.tagName && anc.tagName.toUpperCase() === 'DETAILS') {
        anc.open = true;
      }
      anc = anc.parentElement;
    }
    const tag = el.tagName ? el.tagName.toUpperCase() : '';
    if (tag === 'DETAILS') {
      el.open = true;
    }
    try {
      el.scrollIntoView();
    } catch (_) {}
    if (shouldFocus) {
      let target = el;
      if (tag === 'DETAILS') {
        const summary = el.querySelector(':scope > summary') || el.querySelector('summary');
        if (summary) target = summary;
      } else if (
        !el.hasAttribute('tabindex') &&
        tag !== 'A' &&
        tag !== 'BUTTON' &&
        tag !== 'INPUT' &&
        tag !== 'SELECT' &&
        tag !== 'TEXTAREA' &&
        tag !== 'SUMMARY'
      ) {
        el.setAttribute('tabindex', '-1');
      }
      try {
        target.focus({ preventScroll: false });
      } catch (_) {
        try { target.focus(); } catch (_) {}
      }
    }
  };
  apply(false);
  if (typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(() => apply(allowFocus));
  } else {
    apply(allowFocus);
  }
}

export function s3nomi_clear_route_announcer() {
  if (typeof document === 'undefined') return;
  const el = document.getElementById('s3nomi-route-announcer');
  if (el) el.textContent = '';
}

export function s3nomi_announce_route_and_focus_main(prefix, suffix, focusMain) {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const allowFocus = focusMain !== false;
  const announcer = document.getElementById('s3nomi-route-announcer');
  if (announcer) announcer.textContent = '';
  const run = () => {
    if (allowFocus) {
      const main = document.getElementById('main');
      if (main) {
        try {
          main.focus({ preventScroll: true });
        } catch (_) {
          try { main.focus(); } catch (_) {}
        }
      }
      try {
        window.scrollTo(0, 0);
      } catch (_) {}
    }
    const live = document.getElementById('s3nomi-route-announcer');
    if (live) {
      const title = (document.title || '').trim();
      live.textContent = title ? (String(prefix || '') + title + String(suffix || '')) : '';
    }
  };
  if (typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(run);
  } else {
    run();
  }
}

const S3NOMI_CLAIM_STORAGE_KEY = 's3nomi_pending_claim_session';

export function s3nomi_save_pending_claim_session(sessionId, claimUrl) {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    if (!sessionId || !claimUrl) return;
    window.sessionStorage.setItem(
      S3NOMI_CLAIM_STORAGE_KEY,
      JSON.stringify({ session_id: sessionId, claim_url: claimUrl })
    );
  } catch (_) {}
}

export function s3nomi_load_pending_claim_session() {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return '';
    const raw = window.sessionStorage.getItem(S3NOMI_CLAIM_STORAGE_KEY);
    if (!raw) return '';
    const parsed = JSON.parse(raw);
    const sid = parsed && typeof parsed.session_id === 'string' ? parsed.session_id.trim() : '';
    const url = parsed && typeof parsed.claim_url === 'string' ? parsed.claim_url.trim() : '';
    if (!sid || !url) return '';
    return sid + '\\x1f' + url;
  } catch (_) {
    return '';
  }
}

export function s3nomi_clear_pending_claim_session(matchingSessionId) {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const raw = window.sessionStorage.getItem(S3NOMI_CLAIM_STORAGE_KEY);
    if (!raw) return;
    if (!matchingSessionId) {
      window.sessionStorage.removeItem(S3NOMI_CLAIM_STORAGE_KEY);
      return;
    }
    const parsed = JSON.parse(raw);
    const storedSid = parsed && typeof parsed.session_id === 'string' ? parsed.session_id.trim() : '';
    if (!storedSid || storedSid === matchingSessionId.trim()) {
      window.sessionStorage.removeItem(S3NOMI_CLAIM_STORAGE_KEY);
    }
  } catch (_) {}
}

export function s3nomi_start_checkout_target_json(actionPath, plan, confirmImmediateProvisioning, inviteCode, lang, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  const payload = {
    confirm_immediate_provisioning: !!confirmImmediateProvisioning,
    lang: lang || 'en'
  };
  if (plan && String(plan).trim() !== '') {
    payload.plan = String(plan).trim();
  }
  if (inviteCode && String(inviteCode).trim() !== '') {
    payload.invite_code = String(inviteCode).trim();
  }
  fetch(actionPath || '/checkout', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify(payload)
  }).then(async (resp) => {
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(data && data.session_id),
      clean(data && data.claim_url),
      clean(data && data.checkout_url),
      clean(data && data.error_ref)
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f\\x1f\\x1f\\x1f');
  });
}

export function s3nomi_start_checkout_json(confirmImmediateProvisioning, inviteCode, lang, onDone) {
  return s3nomi_start_checkout_target_json('/checkout', '', confirmImmediateProvisioning, inviteCode, lang, onDone);
}

let s3nomiStripeJsPromise = null;
const s3nomiPeMounts = new Map();
const s3nomiPeMountSeq = new Map();

function s3nomiLoadStripeJs() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return Promise.reject(new Error('no_window'));
  }
  if (typeof window.Stripe === 'function') {
    return Promise.resolve(window.Stripe);
  }
  if (s3nomiStripeJsPromise) return s3nomiStripeJsPromise;
  s3nomiStripeJsPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-s3nomi-stripe-js=\"1\"]');
    if (existing) {
      existing.addEventListener('load', () => {
        if (typeof window.Stripe === 'function') resolve(window.Stripe);
        else { s3nomiStripeJsPromise = null; reject(new Error('stripe_missing')); }
      });
      existing.addEventListener('error', () => {
        s3nomiStripeJsPromise = null;
        reject(new Error('stripe_load_error'));
      });
      return;
    }
    const script = document.createElement('script');
    script.src = 'https://js.stripe.com/v3/';
    script.async = true;
    script.defer = true;
    script.setAttribute('data-s3nomi-stripe-js', '1');
    const nonceEl = document.querySelector('script[nonce]');
    if (nonceEl) {
      const nonceVal = nonceEl.nonce || nonceEl.getAttribute('nonce') || '';
      if (nonceVal) script.nonce = nonceVal;
    }
    script.onload = () => {
      if (typeof window.Stripe === 'function') resolve(window.Stripe);
      else { s3nomiStripeJsPromise = null; reject(new Error('stripe_missing')); }
    };
    script.onerror = () => {
      s3nomiStripeJsPromise = null;
      try { script.remove(); } catch (_) {}
      reject(new Error('stripe_load_error'));
    };
    (document.head || document.documentElement).appendChild(script);
  });
  return s3nomiStripeJsPromise;
}

export function s3nomi_unmount_payment_element(containerId) {
  const key = String(containerId || '');
  s3nomiPeMountSeq.set(key, (s3nomiPeMountSeq.get(key) || 0) + 1);
  const entry = s3nomiPeMounts.get(key);
  if (entry) {
    s3nomiPeMounts.delete(key);
    try {
      if (typeof entry.cleanup === 'function') entry.cleanup();
    } catch (_) {}
    try {
      if (entry.element && typeof entry.element.destroy === 'function') {
        entry.element.destroy();
      } else if (entry.element && typeof entry.element.unmount === 'function') {
        entry.element.unmount();
      }
    } catch (_) {}
  }
}

export function s3nomi_mount_payment_element(containerId, publishableKey, clientSecret, locale, skipPostalCode, onState) {
  const key = String(containerId || '');
  s3nomi_unmount_payment_element(key);
  const seq = s3nomiPeMountSeq.get(key) || 0;
  s3nomiLoadStripeJs().then((StripeFn) => {
    if ((s3nomiPeMountSeq.get(key) || 0) !== seq) return;
    const mountInto = (target) => {
      let settled = false;
      let watchdog = 0;
      const onCspViolation = (ev) => {
        const blocked = String((ev && ev.blockedURI) || '').toLowerCase();
        const dir = String((ev && ev.effectiveDirective) || '').toLowerCase();
        const isScriptOrFrame =
          dir.startsWith('script-src') || dir.startsWith('frame-src') || dir.startsWith('child-src');
        if (isScriptOrFrame && (blocked.includes('js.stripe.com') || blocked.includes('hooks.stripe.com'))) {
          finish('load_error');
        }
      };
      const cleanup = () => {
        if (watchdog && typeof window !== 'undefined') {
          window.clearTimeout(watchdog);
          watchdog = 0;
        }
        if (typeof document !== 'undefined') {
          document.removeEventListener('securitypolicyviolation', onCspViolation);
        }
      };
      const finish = (state) => {
        if (settled) return;
        settled = true;
        cleanup();
        if ((s3nomiPeMountSeq.get(key) || 0) === seq) onState(state);
      };
      if (typeof document !== 'undefined') {
        document.addEventListener('securitypolicyviolation', onCspViolation);
      }
      if (typeof window !== 'undefined') {
        watchdog = window.setTimeout(() => finish('load_error'), 15000);
      }
      try {
        const isDark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
        const stripe = StripeFn(String(publishableKey || ''));
        const elements = stripe.elements({
          clientSecret: String(clientSecret || ''),
          locale: locale || 'auto',
          appearance: { theme: isDark ? 'night' : 'stripe' }
        });
        const fieldsCfg = skipPostalCode
          ? { billingDetails: { email: 'auto', address: { country: 'auto', postalCode: 'never' } } }
          : { billingDetails: { email: 'auto', address: 'auto' } };
        const element = elements.create('payment', {
          layout: 'tabs',
          fields: fieldsCfg,
          wallets: { link: 'never' }
        });
        element.on('ready', () => finish('ready'));
        element.on('loaderror', () => finish('load_error'));
        s3nomiPeMounts.set(key, { stripe, elements, element, cleanup });
        element.mount(target);
      } catch (_) {
        finish('load_error');
      }
    };
    let tries = 0;
    const tryMount = () => {
      if ((s3nomiPeMountSeq.get(key) || 0) !== seq) return;
      const target = document.getElementById(key);
      if (target && target.isConnected) {
        mountInto(target);
      } else if (tries < 10 && typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
        tries += 1;
        window.requestAnimationFrame(tryMount);
      } else {
        onState('mount_missing');
      }
    };
    tryMount();
  }).catch(() => {
    if ((s3nomiPeMountSeq.get(key) || 0) === seq) onState('load_error');
  });
}

export function s3nomi_confirm_payment_element(containerId, claimUrl, receiptEmail, skipPostalCode, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  const entry = s3nomiPeMounts.get(String(containerId || ''));
  if (!entry) {
    onDone('err' + SEP + '');
    return;
  }
  const trimmedEmail = String(receiptEmail || '').trim();
  const confirmParams = { return_url: String(claimUrl || '') };
  if (trimmedEmail) confirmParams.receipt_email = trimmedEmail;
  if (skipPostalCode) {
    confirmParams.payment_method_data = {
      billing_details: {
        address: {
          postal_code: ''
        }
      }
    };
  }
  entry.stripe.confirmPayment({
    elements: entry.elements,
    confirmParams: confirmParams,
    redirect: 'if_required'
  }).then((res) => {
    if (res && res.error) {
      s3nomiAllowProgrammaticNav = false;
      onDone('err' + SEP + clean(res.error.message || ''));
      return;
    }
    s3nomiAllowProgrammaticNav = true;
    onDone('ok');
    if (typeof window !== 'undefined' && window.location && claimUrl) {
      window.location.assign(String(claimUrl));
    }
  }).catch(() => {
    s3nomiAllowProgrammaticNav = false;
    onDone('err' + SEP + '');
  });
}

function s3nomi_post_pe_json(endpoint, payload, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify(payload)
  }).then(async (resp) => {
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(data && data.mode),
      clean(data && data.session_id),
      clean(data && data.claim_url),
      clean(data && data.client_secret),
      clean(data && data.publishable_key),
      clean(data && data.amount_cents != null ? String(data.amount_cents) : '0'),
      clean(data && data.currency),
      clean(data && data.checkout_url),
      clean(data && data.error_ref)
    ].join(SEP);
    if (data && typeof data === 'object') {
      data.client_secret = '';
    }
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f\\x1f\\x1f\\x1f\\x1f\\x1f0\\x1f\\x1f\\x1f');
  });
}

export function s3nomi_start_checkout_pe_json(actionPath, plan, confirmImmediateProvisioning, inviteCode, promoCode, lang, onDone) {
  const payload = {
    confirm_immediate_provisioning: !!confirmImmediateProvisioning,
    payment_element: true,
    lang: lang || 'en'
  };
  if (plan && String(plan).trim() !== '') {
    payload.plan = String(plan).trim();
  }
  if (inviteCode && String(inviteCode).trim() !== '') {
    payload.invite_code = String(inviteCode).trim();
  }
  if (promoCode && String(promoCode).trim() !== '') {
    payload.promo_code = String(promoCode).trim();
  }
  return s3nomi_post_pe_json(actionPath || '/checkout', payload, onDone);
}

export function s3nomi_start_topup_pe_json(accessKeyId, secretAccessKey, quantity, confirmImmediateProvisioning, lang, onDone) {
  const payload = {
    access_key_id: String(accessKeyId || '').trim(),
    secret_access_key: String(secretAccessKey || ''),
    quantity: Number(quantity) || 1,
    confirm_immediate_provisioning: !!confirmImmediateProvisioning,
    payment_element: true,
    lang: lang || 'en'
  };
  return s3nomi_post_pe_json('/checkout/topup', payload, onDone);
}

export function s3nomi_navigate_url(url) {
  try {
    if (typeof window !== 'undefined' && window.location && url) {
      s3nomiAllowProgrammaticNav = true;
      window.location.assign(String(url));
    }
  } catch (_) {}
}

export function s3nomi_start_renew_pe_json(accessKeyId, secretAccessKey, plan, confirmImmediateProvisioning, lang, onDone) {
  const payload = {
    access_key_id: String(accessKeyId || '').trim(),
    secret_access_key: String(secretAccessKey || ''),
    plan: String(plan || 'annual').trim(),
    confirm_immediate_provisioning: !!confirmImmediateProvisioning,
    payment_element: true,
    lang: lang || 'en'
  };
  return s3nomi_post_pe_json('/checkout/renew', payload, onDone);
}

export function s3nomi_start_devnet_skip_checkout_json(actionPath, plan, inviteCode, lang, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  const payload = {
    confirm_immediate_provisioning: true,
    skip_stripe: true,
    invite_code: String(inviteCode || '').trim(),
    lang: lang || 'en'
  };
  if (plan && String(plan).trim() !== '') {
    payload.plan = String(plan).trim();
  }
  fetch(actionPath || '/checkout', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify(payload)
  }).then(async (resp) => {
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(data && data.mode),
      clean(data && data.session_id),
      clean(data && data.url),
      clean(data && data.error_ref)
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f\\x1f\\x1f\\x1f');
  });
}

export function s3nomi_pair_lookup_json(slot4, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/api/pair/lookup?slot=' + encodeURIComponent(String(slot4 || '')), {
    method: 'GET',
    headers: {
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer'
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.slot_id),
      clean(data && data.app_x25519_pk),
      clean(data && data.app_mlkem768_ek),
      clean(data && data.expires_in)
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

export function s3nomi_pair_seal_json(bodyJson, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/api/pair/seal', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: bodyJson
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal)
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}
")]
extern "C" {
    fn s3nomi_set_quick_burn_guard(source_id: &str, mode: &str);
    fn s3nomi_allow_programmatic_navigation();
    fn s3nomi_clear_allow_programmatic_navigation();
    fn s3nomi_set_one_time_secret_live(live: bool);
    fn s3nomi_replace_url_and_html_lang_dir(new_href: &str, lang: &str, dir: &str);
    fn s3nomi_close_lang_menu(menu_id: &str, focus_summary: bool);
    fn s3nomi_read_and_clear_prehydrated_nav_toggle() -> bool;
    fn s3nomi_install_header_menu_guards(on_close: &wasm_bindgen::closure::Closure<dyn FnMut()>);
    fn s3nomi_remove_header_menu_guards();
    fn s3nomi_on_popstate(cb: &wasm_bindgen::closure::Closure<dyn FnMut()>) -> i32;
    fn s3nomi_off_popstate(id: i32);
    fn s3nomi_current_url_is_advanced() -> bool;
    fn s3nomi_set_view_mode_url_and_announce(
        is_adv: bool,
        anchor: &str,
        announcement: &str,
        focus_btn_id: &str,
    );
    fn s3nomi_set_timeout(cb: &wasm_bindgen::closure::Closure<dyn FnMut()>, delay_ms: u32) -> i32;
    fn s3nomi_clear_timeout(id: i32);
    fn s3nomi_on_pageshow(cb: &wasm_bindgen::closure::Closure<dyn FnMut()>) -> i32;
    fn s3nomi_off_pageshow(id: i32);
    fn s3nomi_trap_modal_tab_key(dialog_id: &str, shift_key: bool) -> bool;
    fn s3nomi_is_scrolled_to_bottom(id: &str) -> bool;
    fn s3nomi_scroll_to_top_and_focus(id: &str);
    fn s3nomi_submit_form_by_id(id: &str);
    fn s3nomi_focus_element_by_id(id: &str);
    fn s3nomi_sync_hash_target(raw_hash: &str, focus_target: bool);
    fn s3nomi_clear_route_announcer();
    fn s3nomi_announce_route_and_focus_main(prefix: &str, suffix: &str, focus_main: bool);
    fn s3nomi_save_pending_claim_session(session_id: &str, claim_url: &str);
    fn s3nomi_load_pending_claim_session() -> String;
    fn s3nomi_clear_pending_claim_session(matching_session_id: &str);
    fn s3nomi_start_checkout_target_json(
        action_path: &str,
        plan: &str,
        confirm_immediate_provisioning: bool,
        invite_code: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_start_checkout_json(
        confirm_immediate_provisioning: bool,
        invite_code: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_mount_payment_element(
        container_id: &str,
        publishable_key: &str,
        client_secret: &str,
        locale: &str,
        skip_postal_code: bool,
        on_state: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_confirm_payment_element(
        container_id: &str,
        claim_url: &str,
        receipt_email: &str,
        skip_postal_code: bool,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_unmount_payment_element(container_id: &str);
    fn s3nomi_start_checkout_pe_json(
        action_path: &str,
        plan: &str,
        confirm_immediate_provisioning: bool,
        invite_code: &str,
        promo_code: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_start_topup_pe_json(
        access_key_id: &str,
        secret_access_key: &str,
        quantity: u32,
        confirm_immediate_provisioning: bool,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_navigate_url(url: &str);
    fn s3nomi_start_renew_pe_json(
        access_key_id: &str,
        secret_access_key: &str,
        plan: &str,
        confirm_immediate_provisioning: bool,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_start_devnet_skip_checkout_json(
        action_path: &str,
        plan: &str,
        invite_code: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_copy_text(text: &str, on_done: &wasm_bindgen::closure::Closure<dyn FnMut(bool)>);
    fn s3nomi_download_env_blob(filename: &str, content: &str) -> bool;
    fn s3nomi_download_json_blob(filename: &str, content: &str) -> bool;
    fn s3nomi_revoke_active_download_blobs();
    fn s3nomi_cancel_recovery_kit_save_as();
    fn s3nomi_save_recovery_kit_as(
        filename: &str,
        content: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_claim_secret_json(
        session_id: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_rotate_key_json(
        access_key_id: &str,
        secret_access_key: &str,
        confirm_rotate: bool,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_clear_input_by_id(id: &str);
    fn s3nomi_account_status_json(
        access_key_id: &str,
        secret_access_key: &str,
        lang: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_pair_lookup_json(
        slot4: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_pair_seal_json(
        body_json: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
}

/// One-time claimed credentials held strictly in component memory on hydrated `/welcome` with
/// `Zeroizing<String>` protection so `secret_key` is scrubbed when `Welcome` unmounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedClaimedCredentials {
    pub session_id: String,
    pub order_type: String,
    pub tenant_id: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub endpoint_url: String,
    pub quota_gb: u64,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
}

/// Parsed outcome of an in-place hydrated `POST /welcome/claim-secret` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireClaimOutcome {
    Claimed(Box<HydratedClaimedCredentials>),
    AlreadyClaimedOrExpired,
    RetryableError(String),
}

/// Parses the `\x1f`-delimited response from `s3nomi_claim_secret_json` without requiring
/// `serde_json` in the WASM bundle, wrapping `secret_key` directly in `Zeroizing<String>`.
pub fn parse_wire_claim_response_zeroizing(session_id: &str, raw: &str) -> WireClaimOutcome {
    parse_wire_claim_response_zeroizing_for_locale(SiteLocale::En, session_id, raw)
}

/// Locale-aware parser for the `\x1f`-delimited `s3nomi_claim_secret_json` wire payload.
pub fn parse_wire_claim_response_zeroizing_for_locale(
    loc: SiteLocale,
    session_id: &str,
    raw: &str,
) -> WireClaimOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "claimed" {
        let secret_raw = parts.get(7).copied().unwrap_or("").trim();
        if !secret_raw.is_empty() {
            return WireClaimOutcome::Claimed(Box::new(HydratedClaimedCredentials {
                session_id: session_id.trim().to_string(),
                order_type: parts
                    .get(3)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("subscription")
                    .trim()
                    .to_string(),
                tenant_id: parts.get(4).copied().unwrap_or("").trim().to_string(),
                bucket: parts.get(5).copied().unwrap_or("").trim().to_string(),
                access_key: parts.get(6).copied().unwrap_or("").trim().to_string(),
                secret_key: Zeroizing::new(secret_raw.to_string()),
                endpoint_url: parts
                    .get(8)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://s3.s3nomi.net")
                    .trim()
                    .to_string(),
                quota_gb: parts
                    .get(9)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(100),
                monthly_quota_bytes: parts
                    .get(10)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                yearly_quota_bytes: parts
                    .get(11)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
            }));
        }
    }

    if http_status == 410 || matches!(json_status, "already_claimed" | "expired") {
        return WireClaimOutcome::AlreadyClaimedOrExpired;
    }

    let w = welcome_copy(loc);
    let msg = match (http_status, json_status) {
        (409, _) | (_, "claim_in_progress") => w.claim_err_in_progress.to_string(),
        (429, _) | (_, "rate_limited") => format_claim_err_rate_limited(loc, retry_after.max(1)),
        (403, _) | (_, "csrf_rejected") => w.claim_err_csrf.to_string(),
        (404, _) | (_, "not_found") => w.claim_err_not_found.to_string(),
        (0, _) | (_, "network_error") => w.claim_err_network.to_string(),
        _ => w.claim_err_temp.to_string(),
    };
    WireClaimOutcome::RetryableError(msg)
}

/// One-time rotated S3 credentials held strictly in component memory with `Zeroizing<String>`
/// protection so `secret_key` is wiped when `SubscriptionAndKeyManagement` unmounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedRotatedCredentials {
    pub tenant_id: String,
    pub bucket: String,
    pub old_access_key: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub endpoint_url: String,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
}

/// Parsed outcome of an in-place hydrated `POST /account/rotate-key` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireRotateOutcome {
    Rotated(Box<HydratedRotatedCredentials>),
    ActionError {
        message: String,
        creds_invalid: bool,
    },
}

/// Parses the `\x1f`-delimited response from `s3nomi_rotate_key_json` without requiring
/// `serde_json` in the WASM bundle, wrapping the new `secret_key` directly in `Zeroizing<String>`.
pub fn parse_wire_rotate_response_zeroizing(raw: &str) -> WireRotateOutcome {
    parse_wire_rotate_response_zeroizing_for_locale(SiteLocale::En, raw)
}

/// Locale-aware parser for the `\x1f`-delimited `s3nomi_rotate_key_json` wire payload.
pub fn parse_wire_rotate_response_zeroizing_for_locale(
    loc: SiteLocale,
    raw: &str,
) -> WireRotateOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "rotated" {
        let new_ak = parts.get(6).copied().unwrap_or("").trim();
        let new_sk = parts.get(7).copied().unwrap_or("").trim();
        if !new_ak.is_empty() && !new_sk.is_empty() {
            return WireRotateOutcome::Rotated(Box::new(HydratedRotatedCredentials {
                tenant_id: parts.get(3).copied().unwrap_or("").trim().to_string(),
                bucket: parts.get(4).copied().unwrap_or("").trim().to_string(),
                old_access_key: parts.get(5).copied().unwrap_or("").trim().to_string(),
                access_key: new_ak.to_string(),
                secret_key: Zeroizing::new(new_sk.to_string()),
                endpoint_url: parts
                    .get(8)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://s3.s3nomi.net")
                    .trim()
                    .to_string(),
                monthly_quota_bytes: parts
                    .get(9)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                yearly_quota_bytes: parts
                    .get(10)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
            }));
        }
    }

    let p = pricing_copy(loc);
    let (msg, creds_invalid) = match (http_status, json_status) {
        (400, "confirm_required") | (_, "confirm_required") => {
            (p.rotate_err_confirm_required.to_string(), false)
        }
        (400 | 401, _) | (_, "invalid_credentials") => {
            (p.rotate_err_invalid_creds.to_string(), true)
        }
        (403, "inactive_account") | (_, "inactive_account") => {
            (p.rotate_err_inactive_account.to_string(), false)
        }
        (403, _) | (_, "csrf_rejected") => (p.rotate_err_csrf.to_string(), false),
        (429, _) | (_, "rate_limited") => (
            format_rotate_rate_limited_secs(loc, retry_after.max(1)),
            false,
        ),
        (0, _) | (_, "network_error") => (p.rotate_err_network.to_string(), false),
        _ => (p.rotate_err_unavailable.to_string(), false),
    };
    WireRotateOutcome::ActionError {
        message: msg,
        creds_invalid,
    }
}

#[component]
fn QrPairingSvg(
    payload_uri: Zeroizing<String>,
    svg_id: &'static str,
    title_id: &'static str,
    title_text: &'static str,
) -> impl IntoView {
    let qr_res = encode_qr_matrix(payload_uri.as_str());
    match qr_res {
        Ok(qr) => {
            let dim = qr.total_svg_modules().to_string();
            let view_box = format!("0 0 {dim} {dim}");
            let path_d = encode_qr_svg_path_zeroizing(&qr);
            let path_d_owned = path_d.as_str().to_owned();
            view! {
                <svg
                    id=svg_id
                    class="qr-svg"
                    viewBox=view_box
                    xmlns="http://www.w3.org/2000/svg"
                    role="img"
                    aria-labelledby=title_id
                    focusable="false"
                >
                    <title id=title_id>{title_text}</title>
                    <rect width=dim.clone() height=dim fill="#ffffff" aria-hidden="true" />
                    <path
                        d=path_d_owned
                        fill="#000000"
                        shape-rendering="crispEdges"
                        aria-hidden="true"
                    />
                </svg>
            }
            .into_any()
        }
        Err(_) => ().into_any(),
    }
}

/// Parsed outcome of a `GET /api/pair/lookup?slot=...` response from `s3nomi_pair_lookup_json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WirePairLookupOutcome {
    Found {
        slot_id: String,
        app_x25519_pk: [u8; X25519_KEY_LEN],
        app_mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
        expires_in: u64,
    },
    SlotUnavailable,
    CsrfRejected,
    RateLimited(u64),
    NetworkError,
}

/// Parses and validates `s3nomi_pair_lookup_json` `\x1f`-delimited wire output in pure Rust,
/// enforcing `slot4` match, `X25519` contributory validation, and FIPS 203 `ML-KEM-768` check.
pub fn parse_wire_pair_lookup_response(
    expected_slot4: &[u8; 4],
    raw: &str,
) -> WirePairLookupOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    match http_status {
        200 => {
            let ret_slot_raw = parts.get(3).copied().unwrap_or("").trim();
            if !ret_slot_raw.is_empty() {
                let Ok(ret_slot4) = normalize_crockford_4(ret_slot_raw, "slot_id") else {
                    return WirePairLookupOutcome::NetworkError;
                };
                if !ct_eq_bytes(&ret_slot4, expected_slot4) {
                    return WirePairLookupOutcome::NetworkError;
                }
            }
            let pk_b64 = parts.get(4).copied().unwrap_or("").trim();
            let ek_b64 = parts.get(5).copied().unwrap_or("").trim();
            let expires_in = parts
                .get(6)
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(120);

            let Ok(pk_vec) = decode_base64url_nopad_bounded(pk_b64, X25519_KEY_LEN) else {
                return WirePairLookupOutcome::NetworkError;
            };
            let Ok(pk_arr): Result<[u8; X25519_KEY_LEN], _> = pk_vec.as_slice().try_into() else {
                return WirePairLookupOutcome::NetworkError;
            };
            if validate_x25519_public_key(&pk_arr).is_err() {
                return WirePairLookupOutcome::NetworkError;
            }

            let Ok(ek_vec) = decode_base64url_nopad_bounded(ek_b64, MLKEM768_EK_LEN) else {
                return WirePairLookupOutcome::NetworkError;
            };
            let Ok(ek_arr): Result<[u8; MLKEM768_EK_LEN], _> = ek_vec.as_slice().try_into() else {
                return WirePairLookupOutcome::NetworkError;
            };
            if validate_mlkem768_encaps_key(&ek_arr).is_err() {
                return WirePairLookupOutcome::NetworkError;
            }

            let slot_id = std::str::from_utf8(expected_slot4)
                .unwrap_or("????")
                .to_owned();
            WirePairLookupOutcome::Found {
                slot_id,
                app_x25519_pk: pk_arr,
                app_mlkem768_ek: Box::new(ek_arr),
                expires_in,
            }
        }
        404 | 409 | 410 => WirePairLookupOutcome::SlotUnavailable,
        403 => WirePairLookupOutcome::CsrfRejected,
        429 => WirePairLookupOutcome::RateLimited(retry_after.max(1)),
        _ => WirePairLookupOutcome::NetworkError,
    }
}

/// Parsed outcome of a `POST /api/pair/seal` response from `s3nomi_pair_seal_json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WirePairSealOutcome {
    Sealed,
    SlotUnavailable,
    CsrfRejected,
    RateLimited(u64),
    NetworkError,
}

/// Parses `s3nomi_pair_seal_json` `\x1f`-delimited wire output.
pub fn parse_wire_pair_seal_response(raw: &str) -> WirePairSealOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    match http_status {
        200 if json_status == "sealed" => WirePairSealOutcome::Sealed,
        404 | 409 | 410 => WirePairSealOutcome::SlotUnavailable,
        403 => WirePairSealOutcome::CsrfRejected,
        429 => WirePairSealOutcome::RateLimited(retry_after.max(1)),
        _ => WirePairSealOutcome::NetworkError,
    }
}

#[derive(serde::Serialize)]
struct WirePairSealBody<'a> {
    slot_id: &'a str,
    sender_x25519_pk: &'a str,
    mlkem768_ct: &'a str,
    ciphertext: &'a str,
}

/// Verifies `sas4` in constant time **before** encapsulation, runs hybrid `X25519 + ML-KEM-768`
/// sealing in pure Rust, and serializes the `POST /api/pair/seal` JSON body inside `Zeroizing`.
pub fn seal_pair_request_body_from_lookup_zeroizing(
    parsed_code: &NormalizedPairCode,
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    payload_json: &[u8],
) -> Result<Zeroizing<String>, VaultKitError> {
    let sealed = seal_pair_envelope_local(
        app_x25519_pk,
        app_mlkem768_ek,
        &parsed_code.slot4,
        &parsed_code.sas4,
        &parsed_code.pin4,
        payload_json,
    )?;
    let slot_str = std::str::from_utf8(&parsed_code.slot4)
        .map_err(|_| VaultKitError::pairing_code_invalid("Invalid pairing slot identifier"))?;
    let sender_pk_b64 = encode_base64url_nopad(&sealed.sender_x25519_pk)?;
    let mlkem_ct_b64 = encode_base64url_nopad(&sealed.mlkem768_ct)?;
    let ct_b64 = encode_base64url_nopad(&sealed.ciphertext)?;
    let req = WirePairSealBody {
        slot_id: slot_str,
        sender_x25519_pk: sender_pk_b64.as_str(),
        mlkem768_ct: mlkem_ct_b64.as_str(),
        ciphertext: ct_b64.as_str(),
    };
    let json = serde_json::to_string(&req).map_err(|e| {
        VaultKitError::internal(format!("Failed serializing pairing seal JSON: {e}"))
    })?;
    Ok(Zeroizing::new(json))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairUiStatusPhase {
    Idle,
    Lookup,
    Sealing,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairUiError {
    InvalidCode,
    SasMismatch,
    SlotUnavailable,
    CsrfRejected,
    RateLimited(u64),
    KitUnavailable,
    Network,
}

#[component]
pub(crate) fn DevicePairingPanel(
    id_prefix: &'static str,
    hydrated: RwSignal<bool>,
    payload_json_fn: Callback<(), Option<Zeroizing<Vec<u8>>>>,
    #[prop(optional)] code_signal: Option<RwSignal<Zeroizing<String>>>,
    #[prop(optional)] status_signal: Option<RwSignal<PairUiStatusPhase>>,
    #[prop(optional)] error_signal: Option<RwSignal<Option<PairUiError>>>,
) -> impl IntoView {
    let code_input = code_signal.unwrap_or_else(|| RwSignal::new(Zeroizing::new(String::new())));
    let status_phase = status_signal.unwrap_or_else(|| RwSignal::new(PairUiStatusPhase::Idle));
    let error_kind = error_signal.unwrap_or_else(|| RwSignal::new(None));

    on_cleanup(move || {
        let _ = code_input.try_update(|z| z.zeroize());
    });

    view! {
        <Show when=move || hydrated.get()>
            <DevicePairingPanelInner
                id_prefix=id_prefix
                payload_json_fn=payload_json_fn
                code_input=code_input
                status_phase=status_phase
                error_kind=error_kind
            />
        </Show>
    }
    .into_any()
}

#[component]
fn DevicePairingPanelInner(
    id_prefix: &'static str,
    payload_json_fn: Callback<(), Option<Zeroizing<Vec<u8>>>>,
    code_input: RwSignal<Zeroizing<String>>,
    status_phase: RwSignal<PairUiStatusPhase>,
    error_kind: RwSignal<Option<PairUiError>>,
) -> impl IntoView {
    let submitting = RwSignal::new(false);

    #[cfg(feature = "hydrate")]
    let lookup_cb: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let seal_cb: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            let phase = status_phase.get();
            let active = submitting.get()
                || matches!(
                    phase,
                    PairUiStatusPhase::Lookup | PairUiStatusPhase::Sealing
                )
                || !code_input.with(|z| z.trim().is_empty());
            s3nomi_set_quick_burn_guard("pairing", if active { "secret" } else { "" });
        });
        on_cleanup(move || {
            s3nomi_set_quick_burn_guard("pairing", "");
            let _ = lookup_cb.try_update_value(|slot| slot.take());
            let _ = seal_cb.try_update_value(|slot| slot.take());
        });
    }

    let panel_id = format!("{id_prefix}-pair-panel");
    let input_id = format!("{id_prefix}-pair-code-input");
    let hint_id = format!("{id_prefix}-pair-code-hint");
    let preview_id = format!("{id_prefix}-pair-code-preview");
    let status_id = format!("{id_prefix}-pair-status");
    let alert_id = format!("{id_prefix}-pair-alert");

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        #[cfg(feature = "hydrate")]
        {
            if submitting.get_untracked() {
                return;
            }
            let alert_id_submit = format!("{id_prefix}-pair-alert");
            let input_id_submit = format!("{id_prefix}-pair-code-input");
            let parsed_code =
                match code_input.with_untracked(|z| normalize_crockford_pair_code_12(z.as_str())) {
                    Ok(c) => c,
                    Err(_) => {
                        status_phase.set(PairUiStatusPhase::Idle);
                        error_kind.set(Some(PairUiError::InvalidCode));
                        s3nomi_focus_element_by_id(&alert_id_submit);
                        return;
                    }
                };
            let Some(payload_json) = payload_json_fn.run(()) else {
                status_phase.set(PairUiStatusPhase::Idle);
                error_kind.set(Some(PairUiError::KitUnavailable));
                s3nomi_focus_element_by_id(&alert_id_submit);
                return;
            };
            let slot_str = std::str::from_utf8(&parsed_code.slot4)
                .unwrap_or("")
                .to_owned();
            error_kind.set(None);
            submitting.set(true);
            status_phase.set(PairUiStatusPhase::Lookup);

            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |lookup_raw: String| {
                let _ = lookup_cb.try_update_value(|slot| slot.take());
                match parse_wire_pair_lookup_response(&parsed_code.slot4, &lookup_raw) {
                    WirePairLookupOutcome::Found {
                        app_x25519_pk,
                        app_mlkem768_ek,
                        ..
                    } => {
                        status_phase.set(PairUiStatusPhase::Sealing);
                        match seal_pair_request_body_from_lookup_zeroizing(
                            &parsed_code,
                            &app_x25519_pk,
                            &app_mlkem768_ek,
                            &payload_json,
                        ) {
                            Ok(seal_body_z) => {
                                let alert_id_seal = alert_id_submit.clone();
                                let input_id_seal = input_id_submit.clone();
                                let s_cb = wasm_bindgen::closure::Closure::wrap(Box::new(
                                    move |seal_raw: String| {
                                        let _ = seal_cb.try_update_value(|slot| slot.take());
                                        submitting.set(false);
                                        match parse_wire_pair_seal_response(&seal_raw) {
                                            WirePairSealOutcome::Sealed => {
                                                status_phase.set(PairUiStatusPhase::Done);
                                                error_kind.set(None);
                                                code_input.update(|z| z.zeroize());
                                                s3nomi_clear_input_by_id(&input_id_seal);
                                            }
                                            WirePairSealOutcome::SlotUnavailable => {
                                                status_phase.set(PairUiStatusPhase::Idle);
                                                error_kind.set(Some(PairUiError::SlotUnavailable));
                                                s3nomi_focus_element_by_id(&alert_id_seal);
                                            }
                                            WirePairSealOutcome::CsrfRejected => {
                                                status_phase.set(PairUiStatusPhase::Idle);
                                                error_kind.set(Some(PairUiError::CsrfRejected));
                                                s3nomi_focus_element_by_id(&alert_id_seal);
                                            }
                                            WirePairSealOutcome::RateLimited(secs) => {
                                                status_phase.set(PairUiStatusPhase::Idle);
                                                error_kind
                                                    .set(Some(PairUiError::RateLimited(secs)));
                                                s3nomi_focus_element_by_id(&alert_id_seal);
                                            }
                                            WirePairSealOutcome::NetworkError => {
                                                status_phase.set(PairUiStatusPhase::Idle);
                                                error_kind.set(Some(PairUiError::Network));
                                                s3nomi_focus_element_by_id(&alert_id_seal);
                                            }
                                        }
                                    },
                                )
                                    as Box<dyn FnMut(String)>);
                                s3nomi_pair_seal_json(seal_body_z.as_str(), &s_cb);
                                let _ = seal_cb.try_update_value(|slot| *slot = Some(s_cb));
                            }
                            Err(err) => {
                                submitting.set(false);
                                status_phase.set(PairUiStatusPhase::Idle);
                                let mapped = if err.code == VaultKitErrorCode::PairingSasMismatch {
                                    PairUiError::SasMismatch
                                } else {
                                    PairUiError::Network
                                };
                                error_kind.set(Some(mapped));
                                s3nomi_focus_element_by_id(&alert_id_submit);
                            }
                        }
                    }
                    WirePairLookupOutcome::SlotUnavailable => {
                        submitting.set(false);
                        status_phase.set(PairUiStatusPhase::Idle);
                        error_kind.set(Some(PairUiError::SlotUnavailable));
                        s3nomi_focus_element_by_id(&alert_id_submit);
                    }
                    WirePairLookupOutcome::CsrfRejected => {
                        submitting.set(false);
                        status_phase.set(PairUiStatusPhase::Idle);
                        error_kind.set(Some(PairUiError::CsrfRejected));
                        s3nomi_focus_element_by_id(&alert_id_submit);
                    }
                    WirePairLookupOutcome::RateLimited(secs) => {
                        submitting.set(false);
                        status_phase.set(PairUiStatusPhase::Idle);
                        error_kind.set(Some(PairUiError::RateLimited(secs)));
                        s3nomi_focus_element_by_id(&alert_id_submit);
                    }
                    WirePairLookupOutcome::NetworkError => {
                        submitting.set(false);
                        status_phase.set(PairUiStatusPhase::Idle);
                        error_kind.set(Some(PairUiError::Network));
                        s3nomi_focus_element_by_id(&alert_id_submit);
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_pair_lookup_json(&slot_str, &cb);
            let _ = lookup_cb.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &id_prefix,
                &payload_json_fn,
                &code_input,
                &submitting,
                &status_phase,
                &error_kind,
            );
        }
    };

    view! {
        <div class="kit-pair-panel" id=panel_id>
            <h3>{move || render_prose_with_ltr_code(welcome_copy(active_locale()).pair_h3)}</h3>
            <p class="fine">{move || render_prose_with_ltr_code(welcome_copy(active_locale()).pair_lead)}</p>
            <form class="topup-form" on:submit=on_submit>
                <div class="field-group">
                    <label class="field-label" for=input_id.clone()>
                        {move || render_prose_with_ltr_code(welcome_copy(active_locale()).pair_code_label)}
                    </label>
                    <p id=hint_id.clone() class="fine">
                        {move || render_prose_with_ltr_code(welcome_copy(active_locale()).pair_code_hint)}
                    </p>
                    <input
                        id=input_id
                        class="text-input pair-code-input"
                        type="text"
                        dir="ltr"
                        autocomplete="off"
                        autocapitalize="characters"
                        spellcheck="false"
                        maxlength="18"
                        placeholder="K7M4-9R2W-T8X3"
                        aria-invalid=move || error_kind.get().is_some().then_some("true")
                        aria-describedby=move || {
                            let has_err = error_kind.get().is_some();
                            let has_preview = code_input
                                .with(|z| normalize_crockford_pair_code_12(z.as_str()).is_ok());
                            match (has_err, has_preview) {
                                (true, true) => format!(
                                    "{id_prefix}-pair-alert {id_prefix}-pair-code-preview {id_prefix}-pair-code-hint"
                                ),
                                (true, false) => {
                                    format!("{id_prefix}-pair-alert {id_prefix}-pair-code-hint")
                                }
                                (false, true) => {
                                    format!("{id_prefix}-pair-code-preview {id_prefix}-pair-code-hint")
                                }
                                (false, false) => format!("{id_prefix}-pair-code-hint"),
                            }
                        }
                        prop:value=move || code_input.with(|z| z.as_str().to_owned())
                        on:input=move |ev| {
                            let val = event_target_value(&ev);
                            code_input.update(|z| {
                                z.zeroize();
                                z.push_str(&val);
                            });
                            if matches!(
                                error_kind.get_untracked(),
                                Some(PairUiError::InvalidCode | PairUiError::SasMismatch)
                            ) {
                                error_kind.set(None);
                            }
                        }
                    />
                    {move || {
                        let parsed = code_input
                            .with(|z| normalize_crockford_pair_code_12(z.as_str()))
                            .ok()?;
                        let readout = format_pairing_code_for_screen_reader(&parsed.formatted);
                        let prefix = welcome_copy(active_locale()).pair_sr_readout_prefix;
                        Some(view! {
                            <p id=preview_id.clone() class="fine pair-code-sr-preview">
                                {prefix}
                                <span dir="ltr" lang="en">{readout}</span>
                            </p>
                        })
                    }}
                </div>
                <div class="cta-row">
                    <button
                        type="submit"
                        class="btn btn-primary"
                        disabled=move || submitting.get()
                        aria-disabled=move || if submitting.get() { "true" } else { "false" }
                        aria-busy=move || if submitting.get() { "true" } else { "false" }
                    >
                        {move || {
                            let w = welcome_copy(active_locale());
                            if submitting.get() {
                                w.pair_submitting_btn
                            } else {
                                w.pair_submit_btn
                            }
                        }}
                    </button>
                </div>
                <p id=status_id class="fine" role="status" aria-live="polite" aria-atomic="true">
                    {move || {
                        let w = welcome_copy(active_locale());
                        match status_phase.get() {
                            PairUiStatusPhase::Idle => String::new(),
                            PairUiStatusPhase::Lookup => w.pair_status_lookup.to_owned(),
                            PairUiStatusPhase::Sealing => w.pair_status_sealing.to_owned(),
                            PairUiStatusPhase::Done => w.pair_status_done.to_owned(),
                        }
                    }}
                </p>
                {move || {
                    let loc = active_locale();
                    let w = welcome_copy(loc);
                    error_kind.get().map(|err| {
                        let alert_id_inner = alert_id.clone();
                        match err {
                            PairUiError::InvalidCode => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_invalid_code)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::SasMismatch => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_sas_mismatch)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::SlotUnavailable => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_slot_unavailable)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::CsrfRejected => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_csrf)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::RateLimited(secs) => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {format_pair_rate_limited(loc, secs)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::KitUnavailable => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_kit_unavailable)}
                                </p>
                            }
                            .into_any(),
                            PairUiError::Network => view! {
                                <p id=alert_id_inner class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(w.pair_err_network)}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
            </form>
        </div>
    }
}

#[component]
pub(crate) fn RotationVaultKitPanel(
    endpoint_url: String,
    tenant_id: String,
    bucket: String,
    access_key: String,
    secret_key: Zeroizing<String>,
    hydrated: RwSignal<bool>,
    #[prop(optional)] initial_qr_expanded: bool,
    #[prop(optional)] qr_expanded_signal: Option<RwSignal<bool>>,
    #[prop(optional)] kit_dl_ok_signal: Option<RwSignal<Option<bool>>>,
) -> impl IntoView {
    let qr_expanded = qr_expanded_signal.unwrap_or_else(|| RwSignal::new(initial_qr_expanded));
    let kit_dl_ok = kit_dl_ok_signal.unwrap_or_else(|| RwSignal::new(None));

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: endpoint_url,
        tenant: tenant_id,
        bucket,
        access_key,
        secret_key: secret_key.as_str().to_owned(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };

    let Ok(kit_json) = kit.to_canonical_json_string() else {
        return ().into_any();
    };
    let Ok(kit_json_bytes) = kit.to_canonical_json_bytes() else {
        return ().into_any();
    };
    let Ok(setup_token) = kit.to_setup_token() else {
        return ().into_any();
    };
    let Ok(qr_uri) = kit.to_claim_qr_uri() else {
        return ().into_any();
    };

    let kit_json_for_dl = StoredValue::new(kit_json);
    let kit_bytes_for_pair = StoredValue::new(Some(kit_json_bytes));
    let qr_uri_for_panel = StoredValue::new(qr_uri);
    let token_copy = setup_token;
    on_cleanup(move || {
        #[cfg(feature = "hydrate")]
        s3nomi_revoke_active_download_blobs();
        let _ = kit_bytes_for_pair.try_update_value(|slot| {
            if let Some(ref mut z) = *slot {
                z.zeroize();
            }
            *slot = None;
        });
        let _ = kit_json_for_dl.try_update_value(|z| z.zeroize());
    });
    let pair_payload_cb = Callback::new(move |()| kit_bytes_for_pair.with_value(Clone::clone));

    let on_download_kit = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = kit_json_for_dl.with_value(|buf| {
                s3nomi_download_json_blob("s3nomi-rotation-kit.s3nomi-kit", buf.as_str())
            });
            kit_dl_ok.set(Some(ok));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&kit_json_for_dl, &kit_dl_ok);
        }
    };

    view! {
        <div class="creds-card" id="rotate-vault-kit">
            <h3>{move || render_prose_with_ltr_code(pricing_copy(active_locale()).rotated_kit_h3)}</h3>
            <p class="fine">{move || render_prose_with_ltr_code(pricing_copy(active_locale()).rotated_kit_body)}</p>
            <div class="cta-row">
                <button type="button" class="btn btn-primary" on:click=on_download_kit>
                    {move || pricing_copy(active_locale()).rotated_download_kit_btn}
                </button>
                <CopyButton
                    value=token_copy
                    aria_label=move || pricing_copy(active_locale()).rotated_copy_token_aria
                    button_text=move || pricing_copy(active_locale()).rotated_copy_token_btn
                    btn_class="btn btn-ghost"
                    hydrated=hydrated
                />
                <button
                    type="button"
                    class="btn btn-ghost"
                    aria-expanded=move || if qr_expanded.get() { "true" } else { "false" }
                    aria-controls="rotate-claim-qr-panel"
                    on:click=move |_| qr_expanded.update(|v| *v = !*v)
                >
                    {move || {
                        let p = pricing_copy(active_locale());
                        if qr_expanded.get() {
                            p.rotated_hide_qr_btn
                        } else {
                            p.rotated_show_qr_btn
                        }
                    }}
                </button>
            </div>
            {move || kit_dl_ok.get().map(|ok| {
                let p = pricing_copy(active_locale());
                let (cls, role, live, msg) = if ok {
                    ("fine", "status", "polite", p.rotated_kit_dl_ok)
                } else {
                    ("alert", "alert", "assertive", p.rotated_kit_dl_blocked)
                };
                view! {
                    <p class=cls role=role aria-live=live>
                        {msg}
                    </p>
                }
            })}
            <div
                id="rotate-claim-qr-panel"
                class="kit-disclosure-panel"
                hidden=move || !qr_expanded.get()
            >
                {move || {
                    let p = pricing_copy(active_locale());
                    qr_expanded.get().then(|| {
                        let uri_z = qr_uri_for_panel.with_value(Clone::clone);
                        view! {
                            <QrPairingSvg
                                payload_uri=uri_z
                                svg_id="rotate-claim-qr-svg"
                                title_id="rotate-claim-qr-title"
                                title_text=p.rotated_qr_title
                            />
                            <p class="fine">{render_prose_with_ltr_code(p.rotated_qr_caption)}</p>
                        }
                    })
                }}
            </div>
            <DevicePairingPanel
                id_prefix="rotate"
                hydrated=hydrated
                payload_json_fn=pair_payload_cb
            />
        </div>
    }
    .into_any()
}

#[component]
fn RotatedCredentialsReveal(
    creds: HydratedRotatedCredentials,
    saved_confirmed: RwSignal<bool>,
    hydrated: RwSignal<bool>,
    #[prop(default = None)] initial_env_dl_ok: Option<bool>,
    #[prop(default = None)] initial_kit_dl_ok: Option<bool>,
) -> impl IntoView {
    let one_time_live = use_context::<OneTimeSecretLiveFlag>();
    if let Some(flag) = one_time_live {
        flag.0.set(true);
    }
    #[cfg(feature = "hydrate")]
    s3nomi_set_one_time_secret_live(true);
    on_cleanup(move || {
        #[cfg(feature = "hydrate")]
        {
            s3nomi_revoke_active_download_blobs();
            s3nomi_set_one_time_secret_live(false);
        }
        if let Some(flag) = one_time_live {
            flag.0.set(false);
        }
    });

    let env_file = build_credentials_env_file_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
        &creds.tenant_id,
    );
    let cli_snippet = build_aws_cli_quickstart_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
    );
    let env_for_download = StoredValue::new(env_file.clone());
    let dl_ok = RwSignal::new(initial_env_dl_ok);
    let kit_dl_ok = RwSignal::new(initial_kit_dl_ok);

    let on_download_env = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = env_for_download
                .with_value(|buf| s3nomi_download_env_blob("s3nomi-credentials.env", buf.as_str()));
            dl_ok.set(Some(ok));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&env_for_download, &dl_ok);
        }
    };

    let kit_ep = creds.endpoint_url.clone();
    let kit_tid = creds.tenant_id.clone();
    let kit_bkt = creds.bucket.clone();
    let kit_ak = creds.access_key.clone();
    let kit_sk = creds.secret_key.clone();

    view! {
        {move || {
            let loc = active_locale();
            let p = pricing_copy(loc);
            let w = welcome_copy(loc);
            let old_ak_display = creds.old_access_key.clone();
            let ak_display = creds.access_key.clone();
            let sk_display = creds.secret_key.as_str().to_owned();
            let bkt_display = creds.bucket.clone();
            let ep_display = creds.endpoint_url.clone();
            let tid_display = creds.tenant_id.clone();
            let cli_display = cli_snippet.as_str().to_owned();

            let ak_copy = Zeroizing::new(creds.access_key.clone());
            let sk_copy = creds.secret_key.clone();
            let bkt_copy = Zeroizing::new(creds.bucket.clone());
            let ep_copy = Zeroizing::new(creds.endpoint_url.clone());
            let tid_copy = Zeroizing::new(creds.tenant_id.clone());

            view! {
                <p class="alert" role="alert">
                    {render_prose_with_ltr_code(&format_rotated_alert(loc, &old_ak_display))}
                </p>
                <dl class="creds-grid">
                    <dt>{p.rotated_new_ak_label}</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code dir="ltr">{ak_display}</code>
                            <CopyButton
                                value=ak_copy
                                aria_label=w.copy_ak_aria
                                hydrated=hydrated
                            />
                        </span>
                    </dd>
                    <dt>{p.rotated_new_sk_label}</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code dir="ltr">{sk_display}</code>
                            <CopyButton
                                value=sk_copy
                                aria_label=w.copy_sk_aria
                                hydrated=hydrated
                            />
                        </span>
                    </dd>
                    {(!bkt_display.is_empty()).then(|| view! {
                        <dt>{p.rotated_bucket_label}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{bkt_display}</code>
                                <CopyButton
                                    value=bkt_copy
                                    aria_label=w.copy_bucket_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                    })}
                    <dt>{p.rotated_endpoint_label}</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code dir="ltr">{ep_display}</code>
                            <CopyButton
                                value=ep_copy
                                aria_label=w.copy_endpoint_aria
                                hydrated=hydrated
                            />
                        </span>
                    </dd>
                    {(!tid_display.is_empty()).then(|| view! {
                        <dt>{p.rotated_tid_label}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{tid_display}</code>
                                <CopyButton
                                    value=tid_copy
                                    aria_label=w.copy_tid_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                    })}
                </dl>
                <p class="fine">
                    {if active_detail_mode().is_advanced() {
                        render_prose_with_ltr_code(p.rotated_unchanged_note)
                    } else {
                        pricing_simple_copy(loc).rotate_unchanged_note.into_any()
                    }}
                </p>
                <div class="cta-row">
                    <button type="button" class="btn btn-primary" on:click=on_download_env>
                        {p.rotated_download_env_btn}
                    </button>
                    <CopyButton
                        value=env_file.clone()
                        aria_label=w.copy_env_aria
                        button_text=p.rotated_copy_env_btn
                        btn_class="btn btn-ghost"
                        hydrated=hydrated
                    />
                    {(!creds.bucket.is_empty()).then(|| view! {
                        <CopyButton
                            value=cli_snippet.clone()
                            aria_label=w.copy_cli_aria
                            button_text=p.rotated_copy_cli_btn
                            btn_class="btn btn-ghost"
                            hydrated=hydrated
                        />
                    })}
                </div>
                {dl_ok.get().map(|ok| {
                    let (cls, role, live, msg) = if ok {
                        ("fine", "status", "polite", p.rotated_dl_ok)
                    } else {
                        ("alert", "alert", "assertive", p.rotated_dl_blocked)
                    };
                    view! {
                        <p class=cls role=role aria-live=live>
                            {msg}
                        </p>
                    }
                })}
                {(!creds.bucket.is_empty()).then(|| view! {
                    <pre tabindex="0" aria-label=p.rotated_cli_aria lang="en" dir="ltr">
                        <code>{cli_display}</code>
                    </pre>
                })}
            }
            .into_any()
        }}
        <RotationVaultKitPanel
            endpoint_url=kit_ep
            tenant_id=kit_tid
            bucket=kit_bkt
            access_key=kit_ak
            secret_key=kit_sk
            hydrated=hydrated
            kit_dl_ok_signal=kit_dl_ok
        />
        <div class="creds-confirm-box">
            <label class="checkbox-row" for="confirm-rotated-secret-saved">
                <input
                    id="confirm-rotated-secret-saved"
                    type="checkbox"
                    prop:checked=move || saved_confirmed.get()
                    on:change=move |ev| saved_confirmed.set(event_target_checked(&ev))
                />
                <span>{move || render_prose_with_ltr_code(pricing_copy(active_locale()).rotated_confirm_saved_label)}</span>
            </label>
        </div>
    }
}

/// Parsed outcome of an in-place hydrated `POST /account/status` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireAccountStatusOutcome {
    Snapshot(Box<AccountStatusSnapshot>),
    ActionError {
        message: String,
        creds_invalid: bool,
    },
}

fn opt_non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
}

fn opt_i64(s: Option<&str>) -> Option<i64> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<i64>().ok())
}

/// Parses the `\x1f`-delimited response from `s3nomi_account_status_json` without requiring
/// `serde_json` in the WASM bundle.
pub fn parse_wire_account_status_response(raw: &str) -> WireAccountStatusOutcome {
    parse_wire_account_status_response_for_locale(SiteLocale::En, raw)
}

/// Locale-aware parser for the `\x1f`-delimited `s3nomi_account_status_json` wire payload.
pub fn parse_wire_account_status_response_for_locale(
    loc: SiteLocale,
    raw: &str,
) -> WireAccountStatusOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "ok" {
        let ak = parts.get(4).copied().unwrap_or("").trim();
        if !ak.is_empty() {
            let sub_ms = opt_i64(parts.get(8).copied());
            let sub_utc = opt_non_empty(parts.get(9).copied())
                .or_else(|| sub_ms.and_then(format_unix_ms_utc));
            let reset_ms = opt_i64(parts.get(10).copied());
            let reset_utc = opt_non_empty(parts.get(11).copied())
                .or_else(|| reset_ms.and_then(format_unix_ms_utc));
            let yearly_quota_bytes = opt_i64(parts.get(13).copied()).unwrap_or(0).max(0);
            let total_uploaded_bytes = opt_i64(parts.get(16).copied()).map(|v| v.max(0));
            let max_bandwidth_bytes = opt_i64(parts.get(17).copied())
                .map(|v| v.max(0))
                .or_else(|| total_uploaded_bytes.and_then(|_| yearly_quota_bytes.checked_mul(3)));
            let total_egress_bytes = opt_i64(parts.get(18).copied()).map(|v| v.max(0));
            let max_egress_bytes = opt_i64(parts.get(19).copied())
                .map(|v| v.max(0))
                .or_else(|| total_egress_bytes.and_then(|_| yearly_quota_bytes.checked_mul(10)));

            let notices_raw = parts.get(22).copied().unwrap_or("").trim();
            let mut notices = Vec::new();
            if !notices_raw.is_empty() {
                for rec in notices_raw.split(WIRE_NOTICE_SEP).take(64) {
                    if rec.is_empty() {
                        continue;
                    }
                    let nf: Vec<&str> = rec.split(WIRE_NOTICE_FIELD_SEP).collect();
                    let created_ms = opt_i64(nf.get(1).copied()).unwrap_or(0);
                    let created_utc = opt_non_empty(nf.get(2).copied())
                        .or_else(|| format_unix_ms_utc(created_ms));
                    let restore_ms = opt_i64(nf.get(7).copied());
                    let restore_utc = opt_non_empty(nf.get(8).copied())
                        .or_else(|| restore_ms.and_then(format_unix_ms_utc));
                    notices.push(AccountNoticeView {
                        notice_id: nf.first().copied().unwrap_or("").trim().to_owned(),
                        created_at_ms: created_ms,
                        created_at_utc: created_utc,
                        kind: nf
                            .get(3)
                            .copied()
                            .unwrap_or("account_notice")
                            .trim()
                            .to_owned(),
                        share_id: opt_non_empty(nf.get(4).copied()),
                        bucket: opt_non_empty(nf.get(5).copied()),
                        reason_code: opt_non_empty(nf.get(6).copied()),
                        restore_eligible_after_ms: restore_ms,
                        restore_eligible_after_utc: restore_utc,
                        acknowledged: nf.get(9).copied().is_some_and(|v| v.trim() == "1"),
                    });
                }
            }

            return WireAccountStatusOutcome::Snapshot(Box::new(AccountStatusSnapshot {
                tenant_id: parts.get(3).copied().unwrap_or("").trim().to_owned(),
                access_key: ak.to_owned(),
                bucket: opt_non_empty(parts.get(5).copied()),
                is_active: parts.get(6).copied().is_some_and(|v| v.trim() == "1"),
                deactivation_reason: opt_non_empty(parts.get(7).copied()),
                subscription_expires_at_ms: sub_ms,
                subscription_expires_at_utc: sub_utc,
                next_monthly_reset_at_ms: reset_ms,
                next_monthly_reset_at_utc: reset_utc,
                monthly_quota_bytes: opt_i64(parts.get(12).copied()).unwrap_or(0).max(0),
                yearly_quota_bytes,
                monthly_used_bytes: opt_i64(parts.get(14).copied()).map(|v| v.max(0)),
                yearly_used_bytes: opt_i64(parts.get(15).copied()).map(|v| v.max(0)),
                total_uploaded_bytes,
                max_bandwidth_bytes,
                total_egress_bytes,
                max_egress_bytes,
                manifest_rescue_bytes_used: opt_i64(parts.get(20).copied()).map(|v| v.max(0)),
                manifest_rescue_reserve_bytes: opt_i64(parts.get(21).copied())
                    .filter(|&v| v > 0)
                    .unwrap_or(67_108_864),
                notices,
            }));
        }
    }

    let p = pricing_copy(loc);
    let (msg, creds_invalid) = match (http_status, json_status) {
        (400 | 401, _) | (_, "invalid_credentials") => {
            (p.status_err_invalid_creds.to_string(), true)
        }
        (403, _) | (_, "csrf_rejected") => (p.status_err_csrf.to_string(), false),
        (429, _) | (_, "rate_limited") => (
            format_status_rate_limited_secs(loc, retry_after.max(1)),
            false,
        ),
        (0, _) | (_, "network_error") => (p.status_err_network.to_string(), false),
        _ => (p.status_err_unavailable.to_string(), false),
    };
    WireAccountStatusOutcome::ActionError {
        message: msg,
        creds_invalid,
    }
}

#[component]
fn AccountStatusSummarySection(
    snapshot: AccountStatusSnapshot,
    hydrated: RwSignal<bool>,
) -> impl IntoView {
    move || {
        let loc = active_locale();
        let p = pricing_copy(loc);
        let w = welcome_copy(loc);
        let status_text = account_status_state_label(
            loc,
            snapshot.is_active,
            snapshot.deactivation_reason.as_deref(),
        );
        let ak_display = snapshot.access_key.clone();
        let ak_copy = Zeroizing::new(snapshot.access_key.clone());
        let tid_opt = (!snapshot.tenant_id.is_empty()).then(|| snapshot.tenant_id.clone());
        let bkt_opt = snapshot.bucket.clone();
        let expires_text = snapshot
            .subscription_expires_at_utc
            .clone()
            .unwrap_or_else(|| p.status_not_reported.to_string());
        let reset_text = snapshot
            .next_monthly_reset_at_utc
            .clone()
            .unwrap_or_else(|| p.status_not_reported.to_string());

        view! {
            <div>
                <h3>{p.status_summary_h3}</h3>
                <dl class="creds-grid">
                    <dt>{p.status_field_status}</dt>
                    <dd><strong>{status_text}</strong></dd>
                    <dt>{p.status_field_ak}</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code dir="ltr">{ak_display}</code>
                            <CopyButton
                                value=ak_copy
                                aria_label=w.copy_ak_aria
                                hydrated=hydrated
                            />
                        </span>
                    </dd>
                    {tid_opt.map(|tid| {
                        let tid_copy = Zeroizing::new(tid.clone());
                        view! {
                            <dt>{p.status_field_tid}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{tid}</code>
                                    <CopyButton
                                        value=tid_copy
                                        aria_label=w.copy_tid_aria
                                        hydrated=hydrated
                                    />
                                </span>
                            </dd>
                        }
                    })}
                    {bkt_opt.map(|bkt| {
                        let bkt_copy = Zeroizing::new(bkt.clone());
                        view! {
                            <dt>{p.status_field_bucket}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{bkt}</code>
                                    <CopyButton
                                        value=bkt_copy
                                        aria_label=w.copy_bucket_aria
                                        hydrated=hydrated
                                    />
                                </span>
                            </dd>
                        }
                    })}
                    <dt>{p.status_field_expires}</dt>
                    <dd><code dir="ltr">{expires_text}</code></dd>
                    <dt>{p.status_field_reset}</dt>
                    <dd><code dir="ltr">{reset_text}</code></dd>
                </dl>
            </div>
        }
        .into_any()
    }
}

#[component]
fn AccountStatusRescueSection(snapshot: AccountStatusSnapshot) -> impl IntoView {
    move || {
        if snapshot.is_active {
            return ().into_any();
        }
        let loc = active_locale();
        let p = pricing_copy(loc);
        let reason = snapshot.deactivation_reason.as_deref().unwrap_or("");
        let bucket_or_placeholder = snapshot
            .bucket
            .clone()
            .unwrap_or_else(|| "YOUR_BUCKET".to_string());
        let rescue_cmd = format!(
            "printf 'x-api-key: %s:%s\\n' \"$AWS_ACCESS_KEY_ID\" \"$AWS_SECRET_ACCESS_KEY\" | \\\n  curl -fsS -H @- 'https://s3.s3nomi.net/_s3nomi/manifest/{bucket_or_placeholder}' > s3nomi-manifest.json"
        );

        match reason {
            "LapsedNaturalExpiry" => view! {
                <div
                    class="creds-card status-rescue-card"
                    role="region"
                    aria-label=p.rescue_region_aria
                >
                    <h3>{render_prose_with_ltr_code(p.rescue_h3)}</h3>
                    <p>{render_prose_with_ltr_code(p.rescue_body)}</p>
                    <pre tabindex="0" aria-label=p.rescue_cmd_aria lang="en" dir="ltr">
                        <code>{rescue_cmd}</code>
                    </pre>
                    <p class="fine">
                        {render_prose_with_ltr_code(p.rescue_fine_before)}
                        <A href=preserve_view_mode_href(&loc.localize_path("/download#setup"), active_detail_mode())>{p.rescue_fine_app_link}</A>
                        {p.rescue_fine_mid}
                        <A href=preserve_view_mode_href(&loc.localize_path("/docs#sources"), active_detail_mode())>{p.rescue_fine_docs_link}</A>
                        {p.rescue_fine_after}
                    </p>
                </div>
            }
            .into_any(),
            "PaymentRevoked" => {
                let legal = crate::legal::active_legal_config();
                let mailto_href = format!("mailto:{}", legal.contact_email);
                let email_label = legal.contact_email;
                view! {
                    <p class="alert" role="alert">
                        {render_prose_with_ltr_code(p.inactive_payment_revoked_before_email)}
                        <a href=mailto_href>{email_label}</a>
                        {p.inactive_payment_revoked_after_email}
                    </p>
                }
                .into_any()
            }
            "SuspendedAbuse" => view! {
                <p class="alert" role="alert">{render_prose_with_ltr_code(p.inactive_suspended_abuse)}</p>
            }
            .into_any(),
            _ => view! {
                <p class="alert" role="alert">{render_prose_with_ltr_code(p.inactive_generic)}</p>
            }
            .into_any(),
        }
    }
}

#[component]
fn AccountStatusMeterRow(
    loc: SiteLocale,
    id_slug: &'static str,
    label: &'static str,
    used: Option<i64>,
    max: i64,
    meter_kind: &'static str,
    fallback_note: String,
) -> impl IntoView {
    let label_id = format!("status-meter-lbl-{id_slug}");
    let meter_id = format!("status-meter-{id_slug}");
    view! {
        <dt id=label_id>{label}</dt>
        <dd>
            {match used {
                Some(u) => {
                    let (min_v, max_v, val_v, high_v) = meter_bounds(u, max);
                    let force_mib = max > 0 && max < 1_073_741_824;
                    let used_str = format_iec_amount(u, force_mib);
                    let max_str = format_iec_amount(max, force_mib);
                    let readout = format_meter_readout_localized(loc, &used_str, &max_str, meter_kind);
                    let meter_aria = format!("{label}: {readout}");
                    view! {
                        <div class="status-meter-wrap">
                            <meter
                                id=meter_id
                                class="status-meter"
                                min=min_v
                                max=max_v
                                low=0
                                high=high_v
                                optimum=0
                                value=val_v
                                aria-label=meter_aria
                            ></meter>
                            <span class="meter-readout">{readout}</span>
                        </div>
                    }
                    .into_any()
                }
                None => view! {
                    <span>{fallback_note}</span>
                }
                .into_any(),
            }}
        </dd>
    }
    .into_any()
}

#[component]
fn AccountStatusMetersSection(snapshot: AccountStatusSnapshot) -> impl IntoView {
    move || {
        let loc = active_locale();
        let p = pricing_copy(loc);
        let monthly_amt = format_iec_amount(snapshot.monthly_quota_bytes, false);
        let monthly_fallback = format_meter_fallback_localized(loc, &monthly_amt, "monthly");
        let yearly_amt = format_iec_amount(snapshot.yearly_quota_bytes, false);
        let yearly_fallback = format_meter_fallback_localized(loc, &yearly_amt, "annual");
        let ingress_cap = snapshot
            .max_bandwidth_bytes
            .or_else(|| snapshot.yearly_quota_bytes.checked_mul(3))
            .unwrap_or(0);
        let ingress_amt = format_iec_amount(ingress_cap, false);
        let ingress_fallback = format_meter_fallback_localized(loc, &ingress_amt, "ingress");
        let egress_cap = snapshot
            .max_egress_bytes
            .or_else(|| snapshot.yearly_quota_bytes.checked_mul(10))
            .unwrap_or(0);
        let egress_amt = format_iec_amount(egress_cap, false);
        let egress_fallback = format_meter_fallback_localized(loc, &egress_amt, "egress");
        let rescue_amt = format_iec_amount(snapshot.manifest_rescue_reserve_bytes, true);
        let rescue_fallback = format_meter_fallback_localized(loc, &rescue_amt, "rescue");

        view! {
            <div>
                <h3>{p.status_meters_h3}</h3>
                <dl class="creds-grid">
                    <AccountStatusMeterRow
                        loc=loc
                        id_slug="monthly"
                        label=p.meter_label_monthly
                        used=snapshot.monthly_used_bytes
                        max=snapshot.monthly_quota_bytes
                        meter_kind="monthly storage"
                        fallback_note=monthly_fallback
                    />
                    <AccountStatusMeterRow
                        loc=loc
                        id_slug="annual"
                        label=p.meter_label_annual
                        used=snapshot.yearly_used_bytes
                        max=snapshot.yearly_quota_bytes
                        meter_kind="annual storage"
                        fallback_note=yearly_fallback
                    />
                    <AccountStatusMeterRow
                        loc=loc
                        id_slug="ingress"
                        label=p.meter_label_ingress
                        used=snapshot.total_uploaded_bytes
                        max=ingress_cap
                        meter_kind="annual ingress"
                        fallback_note=ingress_fallback
                    />
                    <AccountStatusMeterRow
                        loc=loc
                        id_slug="egress"
                        label=p.meter_label_egress
                        used=snapshot.total_egress_bytes
                        max=egress_cap
                        meter_kind="annual egress"
                        fallback_note=egress_fallback
                    />
                    <AccountStatusMeterRow
                        loc=loc
                        id_slug="rescue"
                        label=p.meter_label_rescue
                        used=snapshot.manifest_rescue_bytes_used
                        max=snapshot.manifest_rescue_reserve_bytes
                        meter_kind="manifest rescue reserve"
                        fallback_note=rescue_fallback
                    />
                </dl>
            </div>
        }
        .into_any()
    }
}

#[component]
fn AccountStatusNoticesSection(notices: Vec<AccountNoticeView>) -> impl IntoView {
    move || {
        let loc = active_locale();
        let p = pricing_copy(loc);
        let total_count = notices.len();
        let unread_count = notices.iter().filter(|n| !n.acknowledged).count();

        view! {
            <div id="account-notices">
                <h3>{format_notices_heading(loc, unread_count, total_count)}</h3>
                {if notices.is_empty() {
                    view! {
                        <p class="fine">{p.notices_empty}</p>
                    }
                    .into_any()
                } else {
                    view! {
                        <ul class="faq">
                            {notices.clone().into_iter().map(|n| {
                                let dmca = is_dmca_notice(&n);
                                let ack_label = if n.acknowledged { p.notice_ack } else { p.notice_unread };
                                let created_str = n
                                    .created_at_utc
                                    .clone()
                                    .unwrap_or_else(|| format!("{} ms", n.created_at_ms));
                                let _ = &n.share_id;
                                let restore_str = n
                                    .restore_eligible_after_utc
                                    .clone()
                                    .or_else(|| n.restore_eligible_after_ms.map(|m| format!("{m} ms")));
                                view! {
                                    <li class="card status-notice-card">
                                        <p>
                                            <strong>{n.kind}</strong>" — "<code dir="ltr">{ack_label}</code>
                                        </p>
                                        <dl class="creds-grid">
                                            {(!n.notice_id.is_empty()).then(|| view! {
                                                <dt>{p.notice_id_label}</dt>
                                                <dd><code dir="ltr">{n.notice_id}</code></dd>
                                            })}
                                            <dt>{p.notice_issued_label}</dt>
                                            <dd><code dir="ltr">{created_str}</code></dd>
                                            {n.bucket.map(|b| view! {
                                                <dt>{p.notice_bucket_label}</dt>
                                                <dd><code dir="ltr">{b}</code></dd>
                                            })}
                                            {n.reason_code.map(|rc| view! {
                                                <dt>{p.notice_reason_label}</dt>
                                                <dd><code dir="ltr">{rc}</code></dd>
                                            })}
                                            {restore_str.map(|rs| view! {
                                                <dt>{p.notice_restore_label}</dt>
                                                <dd><code dir="ltr">{rs}</code></dd>
                                            })}
                                        </dl>
                                        {dmca.then(|| view! {
                                            <p class="alert" role="alert">
                                                {render_prose_with_ltr_code(p.dmca_opsec_before_link)}
                                                <A href=preserve_view_mode_href(&loc.localize_path("/terms#dmca"), active_detail_mode())>{p.dmca_opsec_link}</A>
                                                {p.dmca_opsec_after_link}
                                            </p>
                                        })}
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }
                    .into_any()
                }}
            </div>
        }
        .into_any()
    }
}

#[component]
fn AccountStatusReadout(
    snapshot: AccountStatusSnapshot,
    hydrated: RwSignal<bool>,
    on_reset: Callback<()>,
) -> impl IntoView {
    view! {
        <div id="account-status-readout">
            <AccountStatusSummarySection snapshot=snapshot.clone() hydrated=hydrated />
            <AccountStatusRescueSection snapshot=snapshot.clone() />
            <AccountStatusMetersSection snapshot=snapshot.clone() />
            <AccountStatusNoticesSection notices=snapshot.notices />
            <div class="cta-row">
                <button
                    type="button"
                    class="btn btn-ghost"
                    on:click=move |_| on_reset.run(())
                >
                    {move || pricing_copy(active_locale()).status_hide_btn}
                </button>
            </div>
        </div>
    }
    .into_any()
}

fn compute_status_fields_invalid(
    inline_touched: bool,
    inline_creds_invalid: bool,
    query_err: Option<&str>,
) -> bool {
    let active_query = if inline_touched { None } else { query_err };
    inline_creds_invalid || active_query == Some("invalid_credentials")
}

fn compute_rotate_creds_invalid(
    inline_touched: bool,
    inline_creds_invalid: bool,
    query_err: Option<&str>,
) -> bool {
    let active_query = if inline_touched { None } else { query_err };
    inline_creds_invalid || active_query == Some("invalid_credentials")
}

fn compute_rotate_confirm_invalid(
    confirmed_revoke: bool,
    inline_touched: bool,
    inline_has_err: bool,
    inline_is_confirm_err: bool,
    query_err: Option<&str>,
) -> bool {
    let active_query = if inline_touched { None } else { query_err };
    !confirmed_revoke
        && ((inline_has_err && inline_is_confirm_err) || active_query == Some("confirm_required"))
}

/// Key-authenticated read-only account status, quota/bandwidth `<meter>` readout, `LapsedNaturalExpiry`
/// 64 MiB manifest rescue instructions, and statutory/DMCA notice panel (`POST /account/status`).
#[component]
fn AccountStatusPanel(hydrated: RwSignal<bool>) -> impl IntoView {
    let query = use_query_map();
    let status_query_error = move || {
        query
            .read()
            .get("status_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let error_ref_param = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    let status_ak = RwSignal::new(String::new());
    let status_sk = RwSignal::new(Zeroizing::new(String::new()));
    let status_ak_ref = NodeRef::<leptos::html::Input>::new();
    let status_sk_ref = NodeRef::<leptos::html::Input>::new();
    let status_in_flight = RwSignal::new(false);
    let status_inline_touched = RwSignal::new(false);
    let status_inline_error = RwSignal::new(Option::<String>::None);
    let status_inline_creds_invalid = RwSignal::new(false);
    let status_snapshot = RwSignal::new(Option::<AccountStatusSnapshot>::None);
    let status_sk_revealed = RwSignal::new(false);
    let active_status_query_error = move || {
        if status_inline_touched.get() {
            None
        } else {
            status_query_error()
        }
    };
    let status_fields_invalid = move || {
        compute_status_fields_invalid(
            status_inline_touched.get(),
            status_inline_creds_invalid.get(),
            status_query_error().as_deref(),
        )
    };
    #[cfg(feature = "hydrate")]
    let did_focus_status_query_err = StoredValue::new(false);

    #[cfg(feature = "hydrate")]
    let status_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            if let Some(el) = status_ak_ref.get() {
                let dom_val = el.value();
                if !dom_val.is_empty() && status_ak.get_untracked().is_empty() {
                    let norm = normalize_topup_access_key_input(&dom_val);
                    if dom_val != norm {
                        el.set_value(&norm);
                    }
                    status_ak.set(norm);
                }
            }
            if !did_focus_status_query_err.with_value(|done| *done)
                && let Some(code) = status_query_error()
            {
                did_focus_status_query_err.set_value(true);
                let target_id = if code == "invalid_credentials" {
                    "status-access-key-id"
                } else {
                    "status-error-alert"
                };
                s3nomi_focus_element_by_id(target_id);
            }
        });

        on_cleanup(move || {
            let _ = status_cb_slot.try_update_value(|slot| slot.take());
            status_sk.update(|z| z.zeroize());
            status_sk_revealed.set(false);
            if let Some(el) = status_sk_ref.get_untracked() {
                el.set_value("");
            }
        });
    }

    let on_status_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            status_inline_touched.set(true);
            status_sk_revealed.set(false);
            if status_in_flight.get_untracked() {
                return;
            }
            let req_loc = active_locale();
            let ak_dom = status_ak_ref
                .get_untracked()
                .map(|el| el.value())
                .unwrap_or_default();
            let ak_raw = if !ak_dom.trim().is_empty() {
                ak_dom
            } else {
                status_ak.get_untracked()
            };
            let ak_val = normalize_topup_access_key_input(&ak_raw);
            status_ak.set(ak_val.clone());

            let sk_dom = status_sk_ref
                .get_untracked()
                .map(|el| Zeroizing::new(el.value()))
                .unwrap_or_else(|| Zeroizing::new(String::new()));
            let sk_val = if !sk_dom.trim().is_empty() {
                Zeroizing::new(sk_dom.trim().to_owned())
            } else {
                status_sk.with_untracked(|z| Zeroizing::new(z.trim().to_owned()))
            };
            drop(sk_dom);

            status_in_flight.set(true);
            status_inline_error.set(None);
            status_inline_creds_invalid.set(false);

            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                status_in_flight.set(false);
                match parse_wire_account_status_response_for_locale(req_loc, &raw) {
                    WireAccountStatusOutcome::Snapshot(snap_box) => {
                        status_sk.update(|z| z.zeroize());
                        status_sk_revealed.set(false);
                        if let Some(el) = status_sk_ref.get_untracked() {
                            el.set_value("");
                        }
                        s3nomi_clear_input_by_id("status-secret-access-key");
                        status_inline_error.set(None);
                        status_inline_creds_invalid.set(false);
                        status_snapshot.set(Some(*snap_box));
                    }
                    WireAccountStatusOutcome::ActionError {
                        message,
                        creds_invalid,
                    } => {
                        status_snapshot.set(None);
                        status_inline_creds_invalid.set(creds_invalid);
                        status_inline_error.set(Some(message));
                        s3nomi_focus_element_by_id(if creds_invalid {
                            "status-access-key-id"
                        } else {
                            "status-error-alert"
                        });
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_account_status_json(&ak_val, sk_val.as_str(), req_loc.code(), &cb);
            let _ = status_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ev,
                &status_ak,
                &status_sk,
                &status_ak_ref,
                &status_sk_ref,
                &status_in_flight,
                &status_inline_touched,
                &status_inline_error,
                &status_inline_creds_invalid,
                &status_snapshot,
            );
        }
    };

    let on_reset = Callback::new(move |()| {
        status_inline_touched.set(true);
        status_snapshot.set(None);
        status_inline_error.set(None);
        status_inline_creds_invalid.set(false);
        status_sk.update(|z| z.zeroize());
    });

    view! {
        <div class="price-card standalone" id="account-status">
            <h2>{move || pricing_copy(active_locale()).status_h3}</h2>
            {move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    view! {
                        <p>{render_prose_with_ltr_code(pricing_copy(loc).status_body)}</p>
                        <p class="simple-prompt-row">
                            <InlineSimpleSwitch anchor="account-status" />
                        </p>
                    }
                    .into_any()
                } else {
                    let ps = pricing_simple_copy(loc);
                    view! {
                        <p>{ps.status_desc}</p>
                        <p class="alert" role="note">{ps.zero_email_warning}</p>
                        <p class="adv-prompt-row">
                            <InlineAdvancedSwitch label=ps.adv_prompt_zero_email anchor="account-status" />
                        </p>
                    }
                    .into_any()
                }
            }}
            {move || {
                let loc = active_locale();
                let p = pricing_copy(loc);
                if let Some(msg) = status_inline_error.get() {
                    return Some(view! {
                        <p id="status-error-alert" class="alert" role="alert" tabindex="-1">{msg}</p>
                    }.into_any());
                }
                if status_snapshot.with(|opt| opt.is_some()) {
                    return None;
                }
                active_status_query_error().map(|code| {
                    let legal = crate::legal::active_legal_config();
                    let mailto_href = format!("mailto:{}", legal.contact_email);
                    let email_label = legal.contact_email;
                    let ref_opt = error_ref_param();
                    match code.as_str() {
                        "invalid_credentials" => view! {
                            <p id="status-error-alert" class="alert" role="alert" tabindex="-1">
                                {render_prose_with_ltr_code(p.status_err_invalid_creds)}
                            </p>
                        }.into_any(),
                        "rate_limited" => view! {
                            <p id="status-error-alert" class="alert" role="alert" tabindex="-1">{p.status_err_rate_limited}</p>
                        }.into_any(),
                        "invalid_request" => view! {
                            <p id="status-error-alert" class="alert" role="alert" tabindex="-1">{p.status_err_invalid_request}</p>
                        }.into_any(),
                        _ => view! {
                            <p id="status-error-alert" class="alert" role="alert" tabindex="-1">
                                {p.status_err_unavailable}
                                {ref_opt.map(|r| view! {
                                    <span>
                                        {p.quote_ref_prefix}
                                        <code>{r}</code>
                                        {p.quote_ref_mid}
                                        <a href=mailto_href>{email_label}</a>
                                        {p.quote_ref_suffix}
                                    </span>
                                })}
                            </p>
                        }.into_any(),
                    }
                })
            }}
            {move || {
                if let Some(snap) = status_snapshot.get() {
                    return view! {
                        <AccountStatusReadout
                            snapshot=snap
                            hydrated=hydrated
                            on_reset=on_reset
                        />
                    }
                    .into_any();
                }

                view! {
                    <form
                        class="checkout topup-form"
                        method="post"
                        action="/account/status"
                        on:submit=on_status_submit
                    >
                        <input type="hidden" name="return_to" value="pricing" />
                        <input type="hidden" name="format" value="html" />
                        <input type="hidden" name="lang" value=move || active_locale().code() />
                        <div class="field-group">
                            <label class="field-label" for="status-access-key-id">
                                {move || render_prose_with_ltr_code(pricing_copy(active_locale()).ak_required_label)}
                            </label>
                            <input
                                id="status-access-key-id"
                                node_ref=status_ak_ref
                                class="text-input"
                                type="text"
                                name="access_key_id"
                                dir="ltr"
                                required=true
                                minlength="16"
                                maxlength="36"
                                pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                                placeholder="AKIA..."
                                autocomplete="off"
                                spellcheck="false"
                                aria-invalid=move || status_fields_invalid().then_some("true")
                                aria-describedby=move || status_fields_invalid().then_some("status-error-alert")
                                on:input=move |ev| {
                                    let norm = normalize_topup_access_key_input(&event_target_value(&ev));
                                    #[cfg(feature = "hydrate")]
                                    if let Some(el) = status_ak_ref.get_untracked()
                                        && el.value() != norm
                                    {
                                        el.set_value(&norm);
                                    }
                                    status_ak.set(norm);
                                }
                            />
                        </div>
                        <div class="field-group">
                            <label class="field-label" for="status-secret-access-key">
                                {move || render_prose_with_ltr_code(pricing_copy(active_locale()).status_sk_label)}
                            </label>
                            <div class="secret-input-row">
                                <input
                                    id="status-secret-access-key"
                                    node_ref=status_sk_ref
                                    class="text-input"
                                    type=move || if hydrated.get() && status_sk_revealed.get() { "text" } else { "password" }
                                    name="secret_access_key"
                                    dir="ltr"
                                    required=true
                                    minlength="32"
                                    maxlength="128"
                                    placeholder=move || pricing_copy(active_locale()).status_sk_placeholder
                                    autocomplete="off"
                                    aria-invalid=move || status_fields_invalid().then_some("true")
                                    aria-describedby=move || status_fields_invalid().then_some("status-error-alert")
                                    on:input=move |ev| {
                                        status_sk.update(|z| {
                                            z.zeroize();
                                            **z = event_target_value(&ev);
                                        });
                                    }
                                />
                                <SecretKeyToggleButton
                                    hydrated=hydrated
                                    revealed=status_sk_revealed
                                    controls_id="status-secret-access-key"
                                />
                            </div>
                        </div>
                        <div class="cta-row">
                            <button
                                class="btn btn-ghost btn-lg"
                                type="submit"
                                disabled=move || status_in_flight.get()
                                aria-busy=move || if status_in_flight.get() { "true" } else { "false" }
                            >
                                {move || {
                                    let p = pricing_copy(active_locale());
                                    if status_in_flight.get() {
                                        p.checking_status_btn
                                    } else {
                                        p.check_status_btn
                                    }
                                }}
                            </button>
                        </div>
                    </form>
                }
                .into_any()
            }}
        </div>
    }
    .into_any()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
enum AutoDownloadMode {
    None,
    Env,
    Kit,
}

/// Self-service account status panel (`POST /account/status`), Stripe Billing Portal launcher
/// (`POST /billing-portal`), and S3 key rotation panel (`POST /account/rotate-key`) rendered on
/// `/pricing#manage-account`.
#[component]
fn SubscriptionAndKeyManagement() -> impl IntoView {
    let query = use_query_map();
    let billing_error = move || {
        query
            .read()
            .get("billing_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let rotate_query_error = move || {
        query
            .read()
            .get("rotate_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let error_ref_param = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    let (billing_submitting, billing_dom_disabled, on_billing_submit_inner) =
        use_redirect_submit_lock();
    let billing_ak = RwSignal::new(String::new());
    let billing_sk_revealed = RwSignal::new(false);
    let on_billing_submit = move |ev: leptos::ev::SubmitEvent| {
        billing_sk_revealed.set(false);
        on_billing_submit_inner(ev);
    };
    let billing_fields_invalid = move || billing_error().as_deref() == Some("invalid_credentials");
    let hydrated = RwSignal::new(false);
    let rotate_ak = RwSignal::new(String::new());
    let rotate_sk = RwSignal::new(Zeroizing::new(String::new()));
    let rotate_sk_revealed = RwSignal::new(false);
    let rotate_confirmed_revoke = RwSignal::new(false);
    let rotate_in_flight = RwSignal::new(false);
    let rotate_auto_dl = RwSignal::new(AutoDownloadMode::None);
    let rotate_inline_touched = RwSignal::new(false);
    let rotate_inline_error = RwSignal::new(Option::<String>::None);
    let rotate_inline_is_confirm_err = RwSignal::new(false);
    let rotate_inline_creds_invalid = RwSignal::new(false);
    let active_rotate_query_error = move || {
        if rotate_inline_touched.get() {
            None
        } else {
            rotate_query_error()
        }
    };
    let rotate_creds_invalid = move || {
        compute_rotate_creds_invalid(
            rotate_inline_touched.get(),
            rotate_inline_creds_invalid.get(),
            rotate_query_error().as_deref(),
        )
    };
    let rotate_confirm_invalid = move || {
        compute_rotate_confirm_invalid(
            rotate_confirmed_revoke.get(),
            rotate_inline_touched.get(),
            rotate_inline_error.with(|o| o.is_some()),
            rotate_inline_is_confirm_err.get(),
            rotate_query_error().as_deref(),
        )
    };
    let rotated_creds = RwSignal::new(Option::<HydratedRotatedCredentials>::None);
    let rotated_env_dl_ok = RwSignal::new(Option::<bool>::None);
    let rotated_kit_dl_ok = RwSignal::new(Option::<bool>::None);
    let saved_rotated_confirmed = RwSignal::new(false);

    #[cfg(feature = "hydrate")]
    let did_focus_mgmt_query_err = StoredValue::new(false);
    #[cfg(feature = "hydrate")]
    let rotate_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        on_cleanup(move || {
            s3nomi_set_quick_burn_guard("rotate", "");
            let _ = rotate_cb_slot.try_update_value(|slot| slot.take());
            rotate_sk.update(|z| z.zeroize());
            rotate_sk_revealed.set(false);
            billing_sk_revealed.set(false);
            rotated_creds.update(|opt| {
                if let Some(mut c) = opt.take() {
                    c.secret_key.zeroize();
                }
            });
        });

        Effect::new(move |_| {
            hydrated.set(true);
            if !did_focus_mgmt_query_err.with_value(|done| *done) {
                if let Some(code) = billing_error() {
                    did_focus_mgmt_query_err.set_value(true);
                    let target = if code == "invalid_credentials" {
                        "billing-access-key-id"
                    } else {
                        "billing-error-alert"
                    };
                    s3nomi_focus_element_by_id(target);
                } else if let Some(code) = rotate_query_error() {
                    did_focus_mgmt_query_err.set_value(true);
                    let target = match code.as_str() {
                        "confirm_required" => "confirm-rotate-key",
                        "invalid_credentials" => "rotate-access-key-id",
                        _ => "rotate-error-alert",
                    };
                    s3nomi_focus_element_by_id(target);
                }
            }
        });

        Effect::new(move |_| {
            let has_unconfirmed_rotated = (rotated_creds.with(|opt| opt.is_some())
                && !saved_rotated_confirmed.get())
                || rotate_in_flight.get();
            s3nomi_set_quick_burn_guard(
                "rotate",
                if has_unconfirmed_rotated {
                    "secret"
                } else {
                    ""
                },
            );
        });
    }

    let on_rotate_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            rotate_inline_touched.set(true);
            rotate_sk_revealed.set(false);
            if rotate_in_flight.get_untracked() {
                return;
            }
            let req_loc = active_locale();
            if !rotate_confirmed_revoke.get_untracked() {
                rotate_inline_is_confirm_err.set(true);
                rotate_inline_creds_invalid.set(false);
                rotate_inline_error.set(Some(
                    pricing_copy(req_loc)
                        .rotate_err_confirm_required
                        .to_string(),
                ));
                s3nomi_focus_element_by_id("confirm-rotate-key");
                return;
            }
            rotate_inline_is_confirm_err.set(false);
            rotate_inline_creds_invalid.set(false);
            let ak_val = rotate_ak.get_untracked().trim().to_ascii_uppercase();
            let sk_val = rotate_sk.with_untracked(|z| Zeroizing::new(z.trim().to_owned()));
            let auto_dl = rotate_auto_dl.get_untracked();
            rotate_in_flight.set(true);
            rotate_inline_error.set(None);

            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                let zeroized_raw = Zeroizing::new(raw);
                rotate_in_flight.set(false);
                match parse_wire_rotate_response_zeroizing_for_locale(
                    req_loc,
                    zeroized_raw.as_str(),
                ) {
                    WireRotateOutcome::Rotated(creds_box) => {
                        let creds = *creds_box;
                        rotate_sk.update(|z| z.zeroize());
                        rotate_sk_revealed.set(false);
                        rotate_inline_creds_invalid.set(false);
                        let (env_dl_ok, kit_dl_ok) = match auto_dl {
                            AutoDownloadMode::Env => {
                                let env_buf = build_credentials_env_file_zeroizing(
                                    &creds.access_key,
                                    creds.secret_key.as_str(),
                                    &creds.endpoint_url,
                                    &creds.bucket,
                                    &creds.tenant_id,
                                );
                                let ok = s3nomi_download_env_blob(
                                    "s3nomi-credentials.env",
                                    env_buf.as_str(),
                                );
                                (Some(ok), None)
                            }
                            AutoDownloadMode::Kit => {
                                let kit = ParsedRecoveryKitV1 {
                                    mode: KitMode::Rotate,
                                    endpoint: creds.endpoint_url.clone(),
                                    tenant: creds.tenant_id.clone(),
                                    bucket: creds.bucket.clone(),
                                    access_key: creds.access_key.clone(),
                                    secret_key: creds.secret_key.as_str().to_owned(),
                                    vault_key: None,
                                    path_mode: ProfilePathMode::Siv,
                                };
                                let ok = kit
                                    .to_canonical_json_string()
                                    .map(|kit_json| {
                                        s3nomi_download_json_blob(
                                            "s3nomi-rotation-kit.s3nomi-kit",
                                            kit_json.as_str(),
                                        )
                                    })
                                    .unwrap_or(false);
                                (None, Some(ok))
                            }
                            AutoDownloadMode::None => (None, None),
                        };
                        rotated_env_dl_ok.set(env_dl_ok);
                        rotated_kit_dl_ok.set(kit_dl_ok);
                        saved_rotated_confirmed.set(false);
                        rotated_creds.set(Some(creds));
                    }
                    WireRotateOutcome::ActionError {
                        message,
                        creds_invalid,
                    } => {
                        rotate_inline_is_confirm_err.set(false);
                        rotate_inline_creds_invalid.set(creds_invalid);
                        rotate_inline_error.set(Some(message));
                        s3nomi_focus_element_by_id(if creds_invalid {
                            "rotate-access-key-id"
                        } else {
                            "rotate-error-alert"
                        });
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_rotate_key_json(&ak_val, sk_val.as_str(), true, req_loc.code(), &cb);
            let _ = rotate_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ev,
                &rotate_ak,
                &rotate_sk,
                &rotate_sk_revealed,
                &billing_sk_revealed,
                &rotate_confirmed_revoke,
                &rotate_in_flight,
                &rotate_auto_dl,
                &rotate_inline_touched,
                &rotate_inline_error,
                &rotate_inline_is_confirm_err,
                &rotate_inline_creds_invalid,
            );
        }
    };

    view! {
        <div id="manage-account">
            {move || {
                let loc = active_locale();
                if !active_detail_mode().is_advanced() {
                    let ps = pricing_simple_copy(loc);
                    view! {
                        <div class="panel adv-banner">
                            <p>{ps.manage_lead}</p>
                            <InlineAdvancedSwitch label=ps.adv_prompt_manage anchor="manage-account" />
                        </div>
                    }
                    .into_any()
                } else {
                    view! {
                        <p class="simple-prompt-row">
                            <InlineSimpleSwitch anchor="manage-account" />
                        </p>
                    }
                    .into_any()
                }
            }}
            <AccountStatusPanel hydrated=hydrated />
            <div class="price-card standalone" id="manage-billing">
                <h2>{move || pricing_copy(active_locale()).billing_h3}</h2>
                <p>
                    {move || {
                        let loc = active_locale();
                        if active_detail_mode().is_advanced() {
                            pricing_copy(loc).billing_body
                        } else {
                            pricing_simple_copy(loc).billing_desc
                        }
                    }}
                </p>
                {move || {
                    let p = pricing_copy(active_locale());
                    billing_error().map(|code| {
                        let ref_opt = error_ref_param();
                        match code.as_str() {
                            "invalid_credentials" => view! {
                                <p id="billing-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.billing_err_invalid_creds)}
                                </p>
                            }
                            .into_any(),
                            "inactive_account" => view! {
                                <p id="billing-error-alert" class="alert" role="alert" tabindex="-1">
                                    {render_prose_with_ltr_code(p.billing_err_inactive)}
                                </p>
                            }
                            .into_any(),
                            "no_stripe_customer" => view! {
                                <p id="billing-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.billing_err_no_customer}
                                    " "
                                    <a href="#account-status">{p.billing_err_no_customer_status_link}</a>
                                    " · "
                                    <a href="#renew-pass">{p.billing_err_no_customer_renew_link}</a>
                                    " · "
                                    <a href="#topup">{p.billing_err_no_customer_topup_link}</a>
                                </p>
                            }
                            .into_any(),
                            "rate_limited" => view! {
                                <p id="billing-error-alert" class="alert" role="alert" tabindex="-1">{p.billing_err_rate_limited}</p>
                            }
                            .into_any(),
                            _ => view! {
                                <p id="billing-error-alert" class="alert" role="alert" tabindex="-1">
                                    {p.billing_err_unavailable}
                                    {ref_opt.map(|r| {
                                        let legal = crate::legal::active_legal_config();
                                        let mailto_href = format!("mailto:{}", legal.contact_email);
                                        let email_label = legal.contact_email;
                                        view! {
                                            <span>
                                                {p.quote_ref_prefix}
                                                <code>{r}</code>
                                                {p.quote_ref_mid}
                                                <a href=mailto_href>{email_label}</a>
                                                {p.quote_ref_suffix}
                                            </span>
                                        }
                                    })}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
                <form
                    class="checkout topup-form"
                    method="post"
                    action="/billing-portal"
                    on:submit=on_billing_submit
                >
                    <input type="hidden" name="return_to" value="pricing" />
                    <input type="hidden" name="lang" value=move || active_locale().code() />
                    <div class="field-group">
                        <label class="field-label" for="billing-access-key-id">
                            {move || render_prose_with_ltr_code(pricing_copy(active_locale()).ak_required_label)}
                        </label>
                        <input
                            id="billing-access-key-id"
                            class="text-input"
                            type="text"
                            name="access_key_id"
                            dir="ltr"
                            required=true
                            minlength="16"
                            maxlength="36"
                            pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                            placeholder="AKIA..."
                            autocomplete="off"
                            spellcheck="false"
                            aria-invalid=move || billing_fields_invalid().then_some("true")
                            aria-describedby=move || billing_fields_invalid().then_some("billing-error-alert")
                            prop:value=move || billing_ak.get()
                            on:input=move |ev| {
                                billing_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                            }
                        />
                    </div>
                    <div class="field-group">
                        <label class="field-label" for="billing-secret-access-key">
                            {move || render_prose_with_ltr_code(pricing_copy(active_locale()).sk_required_label)}
                        </label>
                        <div class="secret-input-row">
                            <input
                                id="billing-secret-access-key"
                                class="text-input"
                                type=move || if hydrated.get() && billing_sk_revealed.get() { "text" } else { "password" }
                                name="secret_access_key"
                                dir="ltr"
                                required=true
                                minlength="32"
                                maxlength="128"
                                placeholder=move || pricing_copy(active_locale()).status_sk_placeholder
                                autocomplete="off"
                                aria-invalid=move || billing_fields_invalid().then_some("true")
                                aria-describedby=move || billing_fields_invalid().then_some("billing-error-alert")
                            />
                            <SecretKeyToggleButton
                                hydrated=hydrated
                                revealed=billing_sk_revealed
                                controls_id="billing-secret-access-key"
                            />
                        </div>
                    </div>
                    <div class="cta-row">
                        <button
                            class="btn btn-ghost btn-lg"
                            type="submit"
                            disabled=move || billing_dom_disabled.get()
                            aria-disabled=move || if billing_submitting.get() { "true" } else { "false" }
                            aria-busy=move || if billing_submitting.get() { "true" } else { "false" }
                        >
                            {move || {
                                let p = pricing_copy(active_locale());
                                if billing_submitting.get() {
                                    p.opening_billing_btn
                                } else {
                                    p.open_billing_btn
                                }
                            }}
                        </button>
                    </div>
                    <p class="fine">
                        {move || {
                            let loc = active_locale();
                            if active_detail_mode().is_advanced() {
                                render_prose_with_ltr_code(pricing_copy(loc).billing_zero_email_notice)
                            } else {
                                render_prose_with_ltr_code(pricing_simple_copy(loc).billing_zero_email_note)
                            }
                        }}
                    </p>
                </form>
            </div>

            <div class="price-card standalone" id="rotate-keys">
                <h2>{move || pricing_copy(active_locale()).rotate_h3}</h2>
                {move || {
                    let loc = active_locale();
                    if active_detail_mode().is_advanced() {
                        view! {
                            <p>{render_prose_with_ltr_code(pricing_copy(loc).rotate_body)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch anchor="rotate-keys" />
                            </p>
                        }
                        .into_any()
                    } else {
                        let ps = pricing_simple_copy(loc);
                        view! {
                            <p>{ps.rotate_desc}</p>
                            <p class="adv-prompt-row">
                                <InlineAdvancedSwitch label=ps.adv_prompt_rotate anchor="rotate-keys" />
                            </p>
                        }
                        .into_any()
                    }
                }}
                {move || {
                    if let Some(creds) = rotated_creds.get() {
                        let init_env_dl_ok = rotated_env_dl_ok.get_untracked();
                        let init_kit_dl_ok = rotated_kit_dl_ok.get_untracked();
                        return view! {
                            <RotatedCredentialsReveal
                                creds=creds
                                saved_confirmed=saved_rotated_confirmed
                                hydrated=hydrated
                                initial_env_dl_ok=init_env_dl_ok
                                initial_kit_dl_ok=init_kit_dl_ok
                            />
                        }
                        .into_any();
                    }

                    view! {
                        <div>
                            {move || {
                                let p = pricing_copy(active_locale());
                                if let Some(msg) = rotate_inline_error.get() {
                                    return Some(view! {
                                        <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">{msg}</p>
                                    }.into_any());
                                }
                                active_rotate_query_error().map(|code| {
                                    let legal = crate::legal::active_legal_config();
                                    let mailto_href = format!("mailto:{}", legal.contact_email);
                                    let email_label = legal.contact_email;
                                    let ref_opt = error_ref_param();
                                    match code.as_str() {
                                        "confirm_required" => view! {
                                            <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">{p.rotate_err_confirm_required}</p>
                                        }.into_any(),
                                        "invalid_credentials" => view! {
                                            <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">
                                                {render_prose_with_ltr_code(p.rotate_err_invalid_creds)}
                                            </p>
                                        }.into_any(),
                                        "inactive_account" => view! {
                                            <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">{p.rotate_err_inactive_account}</p>
                                        }.into_any(),
                                        "rate_limited" => view! {
                                            <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">{p.rotate_err_rate_limited}</p>
                                        }.into_any(),
                                        _ => view! {
                                            <p id="rotate-error-alert" class="alert" role="alert" tabindex="-1">
                                                {p.rotate_err_unavailable_before_email}
                                                <a href=mailto_href>{email_label}</a>
                                                {ref_opt.map(|r| view! {
                                                    <span>{p.rotate_err_unavailable_quote_ref}<code>{r}</code></span>
                                                })}
                                                {p.rotate_err_unavailable_after_email}
                                            </p>
                                        }.into_any(),
                                    }
                                })
                            }}
                            <form
                                class="checkout topup-form"
                                method="post"
                                action="/account/rotate-key"
                                on:submit=on_rotate_submit
                            >
                                <input type="hidden" name="return_to" value="pricing" />
                                <input type="hidden" name="lang" value=move || active_locale().code() />
                                <div class="field-group">
                                    <label class="field-label" for="rotate-access-key-id">
                                        {move || render_prose_with_ltr_code(pricing_copy(active_locale()).rotate_current_ak_label)}
                                    </label>
                                    <input
                                        id="rotate-access-key-id"
                                        class="text-input"
                                        type="text"
                                        name="access_key_id"
                                        dir="ltr"
                                        required=true
                                        minlength="16"
                                        maxlength="36"
                                        pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                                        placeholder="AKIA..."
                                        autocomplete="off"
                                        spellcheck="false"
                                        aria-invalid=move || rotate_creds_invalid().then_some("true")
                                        aria-describedby=move || rotate_creds_invalid().then_some("rotate-error-alert")
                                        value=move || rotate_ak.get()
                                        prop:value=move || rotate_ak.get()
                                        on:input=move |ev| {
                                            rotate_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                                        }
                                    />
                                </div>
                                <div class="field-group">
                                    <label class="field-label" for="rotate-secret-access-key">
                                        {move || render_prose_with_ltr_code(pricing_copy(active_locale()).rotate_current_sk_label)}
                                    </label>
                                    <div class="secret-input-row">
                                        <input
                                            id="rotate-secret-access-key"
                                            class="text-input"
                                            type=move || if hydrated.get() && rotate_sk_revealed.get() { "text" } else { "password" }
                                            name="secret_access_key"
                                            dir="ltr"
                                            required=true
                                            minlength="32"
                                            maxlength="128"
                                            placeholder=move || pricing_copy(active_locale()).rotate_current_sk_placeholder
                                            autocomplete="off"
                                            aria-invalid=move || rotate_creds_invalid().then_some("true")
                                            aria-describedby=move || rotate_creds_invalid().then_some("rotate-error-alert")
                                            on:input=move |ev| {
                                                rotate_sk.update(|z| {
                                                    z.zeroize();
                                                    **z = event_target_value(&ev);
                                                });
                                            }
                                        />
                                        <SecretKeyToggleButton
                                            hydrated=hydrated
                                            revealed=rotate_sk_revealed
                                            controls_id="rotate-secret-access-key"
                                        />
                                    </div>
                                </div>
                                <label class="checkbox-row" for="confirm-rotate-key">
                                    <input
                                        id="confirm-rotate-key"
                                        type="checkbox"
                                        name="confirm_rotate"
                                        value="1"
                                        required=true
                                        aria-invalid=move || rotate_confirm_invalid().then_some("true")
                                        aria-describedby=move || rotate_confirm_invalid().then_some("rotate-error-alert")
                                        prop:checked=move || rotate_confirmed_revoke.get()
                                        on:change=move |ev| {
                                            let checked = event_target_checked(&ev);
                                            rotate_confirmed_revoke.set(checked);
                                            if checked && rotate_inline_is_confirm_err.get_untracked() {
                                                rotate_inline_is_confirm_err.set(false);
                                                rotate_inline_error.set(None);
                                            }
                                        }
                                    />
                                    <span>{move || render_prose_with_ltr_code(pricing_copy(active_locale()).confirm_rotate_checkbox)}</span>
                                </label>
                                <div class="cta-row">
                                    <button
                                        class="btn btn-ghost btn-lg"
                                        type="submit"
                                        name="format"
                                        value="html"
                                        disabled=move || rotate_in_flight.get()
                                        on:click=move |_| rotate_auto_dl.set(AutoDownloadMode::None)
                                    >
                                        {move || {
                                            let p = pricing_copy(active_locale());
                                            if rotate_in_flight.get() {
                                                p.rotating_btn
                                            } else {
                                                p.rotate_btn
                                            }
                                        }}
                                    </button>
                                    <button
                                        class="btn btn-ghost btn-lg"
                                        type="submit"
                                        name="format"
                                        value="env"
                                        disabled=move || rotate_in_flight.get()
                                        on:click=move |_| rotate_auto_dl.set(AutoDownloadMode::Env)
                                    >
                                        {move || pricing_copy(active_locale()).rotate_download_btn}
                                    </button>
                                    <button
                                        class="btn btn-ghost btn-lg"
                                        type="submit"
                                        name="format"
                                        value="kit"
                                        disabled=move || rotate_in_flight.get()
                                        on:click=move |_| rotate_auto_dl.set(AutoDownloadMode::Kit)
                                    >
                                        {move || pricing_copy(active_locale()).rotate_download_kit_btn}
                                    </button>
                                </div>
                                <p class="fine">
                                    {move || {
                                        let loc = active_locale();
                                        if active_detail_mode().is_advanced() {
                                            render_prose_with_ltr_code(pricing_copy(loc).rotate_zero_email_fine)
                                        } else {
                                            pricing_simple_copy(loc).rotate_zero_email_note.into_any()
                                        }
                                    }}
                                </p>
                            </form>
                        </div>
                    }
                    .into_any()
                }}
            </div>
        </div>
    }
    .into_any()
}

#[cfg(feature = "hydrate")]
type JsTimerHandle = Option<(i32, wasm_bindgen::closure::Closure<dyn FnMut()>)>;
#[cfg(feature = "hydrate")]
type JsBoolCallback = Option<wasm_bindgen::closure::Closure<dyn FnMut(bool)>>;
#[cfg(feature = "hydrate")]
type JsStringCallback = Option<wasm_bindgen::closure::Closure<dyn FnMut(String)>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
enum CopyFeedbackState {
    Idle,
    Copied,
    Failed,
}

/// Progressive-enhanced clipboard Copy button: renders nothing during SSR and initial WASM
/// hydration (avoiding hydration mismatches and dead No-JS buttons), then mounts interactively
/// once `hydrated` flips to `true` with `aria-live="polite"` status feedback.
#[component]
pub fn CopyButton(
    value: Zeroizing<String>,
    #[prop(into)] aria_label: TextProp,
    hydrated: RwSignal<bool>,
    #[prop(optional, into)] button_text: Option<TextProp>,
    #[prop(optional)] btn_class: Option<&'static str>,
    #[prop(optional)] value_signal: Option<Signal<Zeroizing<String>>>,
) -> impl IntoView {
    let class_name = btn_class.unwrap_or("copy-btn");
    let feedback = RwSignal::new(CopyFeedbackState::Idle);
    let stored_val = StoredValue::new(value);

    #[cfg(feature = "hydrate")]
    let pending_cb: StoredValue<JsBoolCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let reset_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    on_cleanup(move || {
        if let Some((tid, _cb)) = reset_timer.try_update_value(|slot| slot.take()).flatten() {
            s3nomi_clear_timeout(tid);
        }
        let _ = pending_cb.try_update_value(|slot| slot.take());
    });

    let on_click = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let text_to_copy = match value_signal {
                Some(sig) => sig.with_untracked(|z| Zeroizing::new(z.as_str().to_owned())),
                None => stored_val.with_value(|z| Zeroizing::new(z.as_str().to_owned())),
            };
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |ok: bool| {
                if let Some((old_tid, _)) =
                    reset_timer.try_update_value(|slot| slot.take()).flatten()
                {
                    s3nomi_clear_timeout(old_tid);
                }
                if ok {
                    feedback.set(CopyFeedbackState::Copied);
                    let timer_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                        feedback.set(CopyFeedbackState::Idle);
                    })
                        as Box<dyn FnMut()>);
                    let tid = s3nomi_set_timeout(&timer_cb, 2000);
                    let _ = reset_timer.try_update_value(|slot| *slot = Some((tid, timer_cb)));
                } else {
                    feedback.set(CopyFeedbackState::Failed);
                }
            }) as Box<dyn FnMut(bool)>);
            s3nomi_copy_text(text_to_copy.as_str(), &cb);
            let _ = pending_cb.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&stored_val, &value_signal, &feedback);
        }
    };

    let stored_aria = StoredValue::new(aria_label);
    let stored_btn_text = StoredValue::new(button_text);

    view! {
        <Show when=move || hydrated.get()>
            <button
                type="button"
                class=class_name
                aria-label=move || stored_aria.with_value(|a| a.get())
                on:click=on_click
            >
                {move || {
                    let dl = crate::i18n::download::download_copy(active_locale());
                    match feedback.get() {
                        CopyFeedbackState::Idle => stored_btn_text.with_value(|opt| {
                            opt.as_ref()
                                .map(|t| t.get().into_owned())
                                .unwrap_or_else(|| dl.copy_default.to_owned())
                        }),
                        CopyFeedbackState::Copied => dl.copied_feedback.to_owned(),
                        CopyFeedbackState::Failed => dl.copy_failed_feedback.to_owned(),
                    }
                }}
            </button>
            <span class="visually-hidden" role="status" aria-live="polite">
                {move || {
                    let lbl = stored_aria.with_value(|a| a.get());
                    let dl = crate::i18n::download::download_copy(active_locale());
                    match feedback.get() {
                        CopyFeedbackState::Idle => String::new(),
                        CopyFeedbackState::Copied => format!("{lbl}: {}", dl.copied_feedback),
                        CopyFeedbackState::Failed => format!("{lbl}: {}", dl.copy_failed_feedback),
                    }
                }}
            </span>
        </Show>
    }
    .into_any()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WelcomeOrderView {
    pub status: String,
    pub order_type: String,
    pub tenant_id: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_claimable: bool,
    pub secret_key_claimed: bool,
    pub endpoint_url: String,
    pub quota_gb: u64,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub retry_after_secs: u64,
}

impl WelcomeOrderView {
    #[cfg(feature = "ssr")]
    fn into_vec(self) -> Vec<String> {
        vec![
            self.status,
            self.order_type,
            self.tenant_id,
            self.bucket,
            self.access_key,
            if self.secret_claimable { "1" } else { "0" }.into(),
            if self.secret_key_claimed { "1" } else { "0" }.into(),
            self.endpoint_url,
            self.quota_gb.to_string(),
            self.monthly_quota_bytes.to_string(),
            self.yearly_quota_bytes.to_string(),
            self.retry_after_secs.to_string(),
        ]
    }

    fn from_vec(v: &[String]) -> Self {
        Self {
            status: v.first().cloned().unwrap_or_default(),
            order_type: v.get(1).cloned().unwrap_or_default(),
            tenant_id: v.get(2).cloned().unwrap_or_default(),
            bucket: v.get(3).cloned().unwrap_or_default(),
            access_key: v.get(4).cloned().unwrap_or_default(),
            secret_claimable: v.get(5).is_some_and(|s| s == "1"),
            secret_key_claimed: v.get(6).is_some_and(|s| s == "1"),
            endpoint_url: v.get(7).cloned().unwrap_or_default(),
            quota_gb: v.get(8).and_then(|s| s.parse().ok()).unwrap_or(100),
            monthly_quota_bytes: v.get(9).and_then(|s| s.parse().ok()).unwrap_or(0),
            yearly_quota_bytes: v.get(10).and_then(|s| s.parse().ok()).unwrap_or(0),
            retry_after_secs: v.get(11).and_then(|s| s.parse().ok()).unwrap_or(0),
        }
    }
}

#[cfg(feature = "ssr")]
fn extract_query_param_simple<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim());
        }
    }
    None
}

#[server]
pub async fn get_welcome_order_view(session_id: String) -> Result<Vec<String>, ServerFnError> {
    let resp_opts = use_context::<leptos_axum::ResponseOptions>();
    if let Some(ref resp) = resp_opts {
        resp.insert_header(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        resp.insert_header(
            axum::http::header::PRAGMA,
            axum::http::HeaderValue::from_static("no-cache"),
        );
        resp.insert_header(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        );
    }
    let Some(cfg) = use_context::<crate::stripe::StripeConfig>() else {
        return Err(ServerFnError::new("missing StripeConfig SSR context"));
    };
    let Some(queue) = use_context::<crate::orders::OrderQueue>() else {
        return Err(ServerFnError::new("missing OrderQueue SSR context"));
    };
    let Some(lookup_guard) = use_context::<crate::stripe::StripeLookupGuard>() else {
        return Err(ServerFnError::new("missing StripeLookupGuard SSR context"));
    };
    let allow_admin_recovery = use_context::<crate::orders::WelcomeAdminRecoveryCap>()
        .map(|c| c.0)
        .unwrap_or(false);
    let req_parts = use_context::<axum::http::request::Parts>();
    // Set HTTP 429/503 status codes only on SSR `GET`/`HEAD` page loads (`GET /welcome`), keeping
    // `200 OK` on `POST /api/get_welcome_order_view` (`order_res.refetch()`) so `server_fn`
    // decodes `WelcomeOrderView` instead of failing with `Err(ServerFnError)`.
    let is_ssr_get_or_head = req_parts
        .as_ref()
        .is_none_or(|p| matches!(p.method, axum::http::Method::GET | axum::http::Method::HEAD));
    let req_locale = req_parts
        .as_ref()
        .map(|p| crate::i18n::resolve_locale_from_path_and_query(p.uri.path(), p.uri.query()))
        .unwrap_or_default();
    let is_ssr_welcome_get = req_parts.as_ref().is_some_and(|p| {
        p.method == axum::http::Method::GET
            && crate::i18n::strip_locale_prefix(p.uri.path()).0 == "/welcome"
    });
    let poll_attempt = req_parts
        .as_ref()
        .and_then(|p| p.uri.query())
        .map(|q| parse_poll_attempt_param(extract_query_param_simple(q, "poll")))
        .unwrap_or(0);
    let client_rate_key = req_parts.as_ref().map(|parts| {
        parts
            .extensions
            .get::<crate::stripe::ClientRateKey>()
            .map(|k| k.0.clone())
            .unwrap_or_else(|| {
                let peer = parts
                    .extensions
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0);
                crate::stripe::extract_canonical_client_ip(&parts.headers, peer)
            })
    });

    let mut resolution = crate::orders::resolve_order_status(
        &cfg,
        &queue,
        &lookup_guard,
        allow_admin_recovery,
        &session_id,
        client_rate_key.as_ref(),
    )
    .await;
    if is_ssr_welcome_get
        && poll_attempt == 0
        && matches!(resolution, crate::orders::OrderStatusResolution::Pending)
    {
        static WELCOME_SSR_PENDING_WAIT_SEM: std::sync::LazyLock<tokio::sync::Semaphore> =
            std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(16));
        if let Ok(_wait_permit) = WELCOME_SSR_PENDING_WAIT_SEM.try_acquire() {
            for _ in 0..6 {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                if let Some(ready) = crate::orders::peek_local_order_terminal_or_ready(
                    &cfg,
                    allow_admin_recovery,
                    &session_id,
                )
                .await
                {
                    resolution = ready;
                    break;
                }
            }
        }
    }
    let view = match resolution {
        crate::orders::OrderStatusResolution::MissingSessionId => WelcomeOrderView {
            status: "missing".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::InvalidSessionId
        | crate::orders::OrderStatusResolution::NotFound => WelcomeOrderView {
            status: "not_found".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Provisioned(meta) => {
            let is_secretless = (meta.order_type.eq_ignore_ascii_case("topup")
                || meta.order_type.eq_ignore_ascii_case("renewal"))
                && !meta.secret_authenticated;
            WelcomeOrderView {
                status: "provisioned".into(),
                order_type: meta.order_type,
                tenant_id: if is_secretless {
                    String::new()
                } else {
                    meta.tenant_id
                },
                bucket: if is_secretless {
                    String::new()
                } else {
                    meta.bucket
                },
                access_key: meta.access_key,
                secret_claimable: if is_secretless {
                    false
                } else {
                    meta.secret_claimable
                },
                secret_key_claimed: meta.secret_key_claimed,
                endpoint_url: meta.endpoint_url,
                quota_gb: meta.quota_gb,
                monthly_quota_bytes: if is_secretless {
                    0
                } else {
                    meta.monthly_quota_bytes
                },
                yearly_quota_bytes: if is_secretless {
                    0
                } else {
                    meta.yearly_quota_bytes
                },
                retry_after_secs: 0,
            }
        }
        crate::orders::OrderStatusResolution::AlreadyClaimedAndCompacted => WelcomeOrderView {
            status: "provisioned".into(),
            order_type: "subscription".into(),
            secret_claimable: false,
            secret_key_claimed: true,
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Failed => WelcomeOrderView {
            status: "failed".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::RefundedEeaExcluded => WelcomeOrderView {
            status: "refunded_eea_excluded".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::RefundedPrepaidCapExceeded => WelcomeOrderView {
            status: "refunded_prepaid_cap_exceeded".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Pending => WelcomeOrderView {
            status: "pending".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::AwaitingAsyncPayment => WelcomeOrderView {
            status: "awaiting_payment".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::RateLimited { retry_after_secs } => {
            let clamped_retry = retry_after_secs.max(1);
            if is_ssr_get_or_head && let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
                if let Ok(hv) = axum::http::HeaderValue::from_str(&clamped_retry.to_string()) {
                    resp.insert_header(axum::http::header::RETRY_AFTER, hv);
                }
            }
            WelcomeOrderView {
                status: "rate_limited".into(),
                quota_gb: clamped_retry,
                retry_after_secs: clamped_retry,
                ..Default::default()
            }
        }
        crate::orders::OrderStatusResolution::TemporaryError => {
            if is_ssr_get_or_head && let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                resp.insert_header(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("5"),
                );
            }
            WelcomeOrderView {
                status: "temporarily_unavailable".into(),
                retry_after_secs: 5,
                ..Default::default()
            }
        }
    };

    if is_ssr_welcome_get
        && let Some(ref resp) = resp_opts
        && let Some(refresh_val) = build_noscript_refresh_content_for_locale(
            req_locale,
            session_id.trim(),
            &view.status,
            poll_attempt,
            view.retry_after_secs,
        )
        && let Ok(hv) = axum::http::HeaderValue::from_str(&refresh_val)
    {
        resp.insert_header(
            axum::http::header::HeaderName::from_static(INTERNAL_NOSCRIPT_REFRESH_HEADER),
            hv,
        );
    }

    Ok(view.into_vec())
}

pub fn format_gib(bytes: i64) -> String {
    let gib = (bytes.max(0) as f64) / (1024.0 * 1024.0 * 1024.0);
    format!("{gib:.1} GiB ({bytes} bytes)")
}

#[component]
pub(crate) fn WelcomeVaultKitPanel(
    endpoint_url: String,
    tenant_id: String,
    bucket: String,
    access_key: String,
    secret_key: Zeroizing<String>,
    local_vk: StoredValue<Option<Zeroizing<[u8; 32]>>>,
    hydrated: RwSignal<bool>,
    #[prop(optional)] initial_qr_expanded: Option<bool>,
    #[prop(optional)] qr_expanded_signal: Option<RwSignal<bool>>,
    #[prop(optional)] kit_dl_ok_signal: Option<RwSignal<Option<bool>>>,
    #[prop(optional)] recovery_dl_ok_signal: Option<RwSignal<Option<bool>>>,
) -> impl IntoView {
    let has_local_vk = local_vk.with_value(|opt| opt.is_some());
    let qr_expanded =
        qr_expanded_signal.unwrap_or_else(|| RwSignal::new(initial_qr_expanded.unwrap_or(true)));
    let kit_dl_ok = kit_dl_ok_signal.unwrap_or_else(|| RwSignal::new(None));
    let recovery_dl_ok = recovery_dl_ok_signal.unwrap_or_else(|| RwSignal::new(None));
    let recovery_save_in_flight = RwSignal::new(false);

    #[cfg(feature = "hydrate")]
    let alive = StoredValue::new(true);
    #[cfg(feature = "hydrate")]
    let save_as_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    on_cleanup(move || {
        let _ = alive.try_set_value(false);
        s3nomi_cancel_recovery_kit_save_as();
        s3nomi_revoke_active_download_blobs();
        let _ = save_as_cb_slot.try_update_value(|slot| slot.take());
    });

    let ep_stored = StoredValue::new(endpoint_url);
    let tid_stored = StoredValue::new(tenant_id);
    let bkt_stored = StoredValue::new(bucket);
    let ak_stored = StoredValue::new(access_key);
    let sk_stored = StoredValue::new(secret_key);

    let build_conn_kit = move || -> Option<ParsedRecoveryKitV1> {
        let kit = ParsedRecoveryKitV1 {
            mode: KitMode::Conn,
            endpoint: ep_stored.with_value(Clone::clone),
            tenant: tid_stored.with_value(Clone::clone),
            bucket: bkt_stored.with_value(Clone::clone),
            access_key: ak_stored.with_value(Clone::clone),
            secret_key: sk_stored.with_value(|s| s.as_str().to_owned()),
            vault_key: None,
            path_mode: ProfilePathMode::Siv,
        };
        kit.validate().ok().map(|()| kit)
    };

    let build_recovery_kit = move || -> Option<ParsedRecoveryKitV1> {
        let vk = local_vk.with_value(|opt| opt.as_ref().map(|z| **z))?;
        let kit = ParsedRecoveryKitV1 {
            mode: KitMode::Claim,
            endpoint: ep_stored.with_value(Clone::clone),
            tenant: tid_stored.with_value(Clone::clone),
            bucket: bkt_stored.with_value(Clone::clone),
            access_key: ak_stored.with_value(Clone::clone),
            secret_key: sk_stored.with_value(|s| s.as_str().to_owned()),
            vault_key: Some(vk),
            path_mode: ProfilePathMode::Siv,
        };
        kit.validate().ok().map(|()| kit)
    };

    let kit_ready = Signal::derive(move || build_conn_kit().is_some());
    let setup_token_sig: Signal<Zeroizing<String>> = Signal::derive(move || {
        build_conn_kit()
            .and_then(|kit| kit.to_setup_token().ok())
            .unwrap_or_else(|| Zeroizing::new(String::new()))
    });

    let on_download_conn_kit = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = build_conn_kit()
                .and_then(|kit| kit.to_canonical_json_string().ok())
                .map(|json_z| {
                    s3nomi_download_json_blob("s3nomi-connection-kit.s3nomi-kit", json_z.as_str())
                })
                .unwrap_or(false);
            kit_dl_ok.set(Some(ok));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&kit_dl_ok, &build_conn_kit);
        }
    };

    let on_download_recovery_kit = move |_| {
        #[cfg(feature = "hydrate")]
        {
            if recovery_save_in_flight.get_untracked() {
                return;
            }
            if let Some(kit) = build_recovery_kit()
                && let Ok(json_z) = kit.to_canonical_json_string()
            {
                recovery_save_in_flight.set(true);
                let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |status: String| {
                    if !alive.try_with_value(|a| *a).unwrap_or(false) {
                        return;
                    }
                    recovery_save_in_flight.set(false);
                    match status.as_str() {
                        "saved" => recovery_dl_ok.set(Some(true)),
                        "blocked" => recovery_dl_ok.set(Some(false)),
                        _ => recovery_dl_ok.set(None),
                    }
                })
                    as Box<dyn FnMut(String)>);
                let _ = save_as_cb_slot.try_update_value(|slot| {
                    *slot = Some(cb);
                    if let Some(ref c) = *slot {
                        s3nomi_save_recovery_kit_as(
                            "s3nomi-recovery-kit.s3nomi-kit",
                            json_z.as_str(),
                            c,
                        );
                    }
                });
                drop(json_z);
            } else {
                recovery_save_in_flight.set(false);
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &recovery_dl_ok,
                &recovery_save_in_flight,
                &build_recovery_kit,
            );
        }
    };

    view! {
        <div class="creds-card" id="welcome-vault-kit">
            <h2>{move || welcome_copy(active_locale()).kit_h2}</h2>
            {has_local_vk.then(|| view! {
                <p class="alert kit-either-or-note" role="note">
                    {move || render_prose_with_ltr_code(welcome_copy(active_locale()).kit_either_or_note)}
                </p>
            })}
            <section class="kit-section" id="welcome-passphrase-setup">
                <h3>{move || welcome_copy(active_locale()).kit_section_a_h3}</h3>
                <p class="fine" role="note">
                    {move || render_prose_with_ltr_code(welcome_copy(active_locale()).kit_conn_no_vk_warning)}
                </p>
                <div
                    id="welcome-claim-qr-panel"
                    class="kit-disclosure-panel"
                    hidden=move || !qr_expanded.get()
                >
                    {move || {
                        let w = welcome_copy(active_locale());
                        qr_expanded.get().then(|| {
                            let kit = build_conn_kit()?;
                            let qr_uri = kit.to_claim_qr_uri().ok()?;
                            Some(view! {
                                <QrPairingSvg
                                    payload_uri=qr_uri
                                    svg_id="welcome-claim-qr-svg"
                                    title_id="welcome-claim-qr-title"
                                    title_text=w.kit_qr_title
                                />
                                <p class="fine">{render_prose_with_ltr_code(w.kit_qr_caption)}</p>
                            })
                        }).flatten()
                    }}
                </div>
                <div class="cta-row">
                    {move || {
                        let loc = active_locale();
                        let mode = active_detail_mode();
                        let web_url = crate::download::active_app_release_config().web_app_url;
                        let (dl_label, web_label) = if mode.is_advanced() {
                            let dl = crate::i18n::download::download_copy(loc);
                            (dl.download_app_new_tab, dl.launch_web_new_tab)
                        } else {
                            let ws = crate::i18n::pricing_download_simple::welcome_simple_copy(loc);
                            (ws.download_app_btn, ws.launch_web_btn)
                        };
                        view! {
                            <a
                                class="btn btn-primary"
                                href=preserve_view_mode_href(&loc.localize_path("/download"), mode)
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {dl_label}
                            </a>
                            <a
                                class="btn btn-ghost"
                                href=web_url
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {web_label}
                            </a>
                        }
                    }}
                </div>
                <div class="cta-row" hidden=move || !kit_ready.get()>
                    <button type="button" class="btn btn-ghost" on:click=on_download_conn_kit>
                        {move || welcome_copy(active_locale()).kit_download_conn_btn}
                    </button>
                    <CopyButton
                        value=Zeroizing::new(String::new())
                        value_signal=setup_token_sig
                        aria_label=move || welcome_copy(active_locale()).kit_copy_token_aria
                        button_text=move || welcome_copy(active_locale()).kit_copy_token_btn
                        btn_class="btn btn-ghost"
                        hydrated=hydrated
                    />
                    <button
                        type="button"
                        class="btn btn-ghost"
                        aria-expanded=move || if qr_expanded.get() { "true" } else { "false" }
                        aria-controls="welcome-claim-qr-panel"
                        on:click=move |_| qr_expanded.update(|v| *v = !*v)
                    >
                        {move || {
                            let w = welcome_copy(active_locale());
                            if qr_expanded.get() {
                                w.kit_hide_qr_btn
                            } else {
                                w.kit_show_qr_btn
                            }
                        }}
                    </button>
                </div>
                {move || kit_dl_ok.get().map(|ok| {
                    let w = welcome_copy(active_locale());
                    let (cls, role, live, msg) = if ok {
                        ("fine", "status", "polite", w.kit_dl_ok_msg)
                    } else {
                        ("alert", "alert", "assertive", w.kit_dl_blocked_msg)
                    };
                    view! {
                        <p class=cls role=role aria-live=live>
                            {render_prose_with_ltr_code(msg)}
                        </p>
                    }
                })}
            </section>
            {has_local_vk.then(|| view! {
                <section class="kit-section kit-recovery-section" id="welcome-recovery-kit">
                    <h3>{move || welcome_copy(active_locale()).kit_section_b_h3}</h3>
                    <p class="alert" role="note">
                        {move || render_prose_with_ltr_code(welcome_copy(active_locale()).kit_recovery_disk_warning)}
                    </p>
                    <div class="cta-row">
                        <button
                            type="button"
                            class="btn btn-ghost"
                            disabled=move || recovery_save_in_flight.get()
                            aria-busy=move || if recovery_save_in_flight.get() { Some("true") } else { None }
                            on:click=on_download_recovery_kit
                        >
                            {move || welcome_copy(active_locale()).kit_download_recovery_btn}
                        </button>
                    </div>
                    {move || recovery_dl_ok.get().map(|ok| {
                        let w = welcome_copy(active_locale());
                        let (cls, role, live, msg) = if ok {
                            ("fine", "status", "polite", w.kit_recovery_dl_ok_msg)
                        } else {
                            ("alert", "alert", "assertive", w.kit_recovery_dl_blocked_msg)
                        };
                        view! {
                            <p class=cls role=role aria-live=live>
                                {render_prose_with_ltr_code(msg)}
                            </p>
                        }
                    })}
                </section>
            })}
            <p class="kit-safety-callout fine">
                {move || render_prose_with_ltr_code(welcome_copy(active_locale()).kit_safety_net_callout)}
            </p>
            <DevicePairingPanel
                id_prefix="welcome"
                hydrated=hydrated
                payload_json_fn=Callback::new(move |()| {
                    build_conn_kit().and_then(|kit| kit.to_canonical_json_bytes().ok())
                })
            />
        </div>
    }
}

#[cfg(any(feature = "hydrate", test))]
fn build_auto_download_kit(
    creds: &HydratedClaimedCredentials,
) -> Option<(ParsedRecoveryKitV1, &'static str)> {
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: creds.endpoint_url.clone(),
        tenant: creds.tenant_id.clone(),
        bucket: creds.bucket.clone(),
        access_key: creds.access_key.clone(),
        secret_key: creds.secret_key.as_str().to_owned(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    kit.validate()
        .ok()
        .map(|()| (kit, "s3nomi-connection-kit.s3nomi-kit"))
}

#[component]
fn WelcomeRevealedCredentials(
    creds: HydratedClaimedCredentials,
    hydrated: RwSignal<bool>,
    #[prop(optional)] pre_minted_vk: Option<Zeroizing<[u8; 32]>>,
    #[prop(default = None)] initial_env_dl_ok: Option<bool>,
    #[prop(default = None)] initial_kit_dl_ok: Option<bool>,
) -> impl IntoView {
    let one_time_live = use_context::<OneTimeSecretLiveFlag>();
    if let Some(flag) = one_time_live {
        flag.0.set(true);
    }
    #[cfg(feature = "hydrate")]
    s3nomi_set_one_time_secret_live(true);

    // Use the pre-minted 256-bit Vault Key when passed from the claim handler so the optional
    // Complete Recovery Kit (`#welcome-recovery-kit`, `KitMode::Claim`) uses a RAM-only key;
    // otherwise mint strictly in client-side hydrated WASM RAM. Setup QR, Setup Token, Connection
    // Kit, `AutoDownloadMode::Kit`, and `DevicePairingPanel` all use `KitMode::Conn` (`vk: None`).
    let local_vk: StoredValue<Option<Zeroizing<[u8; 32]>>> = StoredValue::new({
        #[cfg(feature = "hydrate")]
        {
            pre_minted_vk.or_else(|| crate::vault_kit::generate_nonzero_vault_key().ok())
        }
        #[cfg(not(feature = "hydrate"))]
        {
            pre_minted_vk
        }
    });

    on_cleanup(move || {
        let _ = local_vk.try_update_value(|slot| {
            if let Some(mut z) = slot.take() {
                z.zeroize();
            }
        });
        #[cfg(feature = "hydrate")]
        {
            s3nomi_revoke_active_download_blobs();
            s3nomi_set_one_time_secret_live(false);
        }
        if let Some(flag) = one_time_live {
            flag.0.set(false);
        }
    });

    let env_file = build_credentials_env_file_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
        &creds.tenant_id,
    );
    let cli_snippet = build_aws_cli_quickstart_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
    );
    let env_for_download = StoredValue::new(env_file.clone());
    let dl_ok = RwSignal::new(initial_env_dl_ok);
    let kit_dl_ok = RwSignal::new(initial_kit_dl_ok);

    let on_download_env = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = env_for_download
                .with_value(|buf| s3nomi_download_env_blob("s3nomi-credentials.env", buf.as_str()));
            dl_ok.set(Some(ok));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&env_for_download, &dl_ok);
        }
    };

    let kit_ep = creds.endpoint_url.clone();
    let kit_tid = creds.tenant_id.clone();
    let kit_bkt = creds.bucket.clone();
    let kit_ak = creds.access_key.clone();
    let kit_sk = creds.secret_key.clone();

    view! {
        <h1>{move || welcome_copy(active_locale()).revealed_h1}</h1>
        <p class="alert" role="alert">
            {move || render_prose_with_ltr_code(welcome_copy(active_locale()).revealed_alert)}
        </p>
        <WelcomeVaultKitPanel
            endpoint_url=kit_ep
            tenant_id=kit_tid
            bucket=kit_bkt
            access_key=kit_ak
            secret_key=kit_sk
            local_vk=local_vk
            hydrated=hydrated
            kit_dl_ok_signal=kit_dl_ok
        />
        {move || {
            let loc = active_locale();
            let w = welcome_copy(loc);

            let ak_display = creds.access_key.clone();
            let sk_display = creds.secret_key.as_str().to_owned();
            let bkt_display = creds.bucket.clone();
            let ep_display = creds.endpoint_url.clone();
            let tid_display = creds.tenant_id.clone();
            let cli_display = cli_snippet.as_str().to_owned();

            let ak_copy = Zeroizing::new(creds.access_key.clone());
            let sk_copy = creds.secret_key.clone();
            let bkt_copy = Zeroizing::new(creds.bucket.clone());
            let ep_copy = Zeroizing::new(creds.endpoint_url.clone());
            let tid_copy = Zeroizing::new(creds.tenant_id.clone());

            view! {
                <div class="creds-card">
                    <h2>{w.revealed_card_h2}</h2>
                    <dl class="creds-grid">
                        <dt>{w.field_ak}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{ak_display}</code>
                                <CopyButton
                                    value=ak_copy
                                    aria_label=w.copy_ak_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                        <dt>{w.field_sk}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{sk_display}</code>
                                <CopyButton
                                    value=sk_copy
                                    aria_label=w.copy_sk_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                        <dt>{w.field_bucket}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{bkt_display}</code>
                                <CopyButton
                                    value=bkt_copy
                                    aria_label=w.copy_bucket_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                        <dt>{w.field_endpoint}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{ep_display}</code>
                                <CopyButton
                                    value=ep_copy
                                    aria_label=w.copy_endpoint_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                        <dt>{w.field_region}</dt>
                        <dd><code dir="ltr">"eu-north-1"</code></dd>
                        <dt>{w.field_tid}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{tid_display}</code>
                                <CopyButton
                                    value=tid_copy
                                    aria_label=w.copy_tid_aria
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                        {(creds.monthly_quota_bytes > 0).then(|| view! {
                            <dt>{w.field_monthly_cap}</dt>
                            <dd>{format_gib_localized(loc, creds.monthly_quota_bytes)}</dd>
                        })}
                        {(creds.yearly_quota_bytes > 0).then(|| view! {
                            <dt>{w.field_annual_cap}</dt>
                            <dd>{format_gib_localized(loc, creds.yearly_quota_bytes)}</dd>
                        })}
                    </dl>
                    <div class="cta-row">
                        <button
                            type="button"
                            class="btn btn-primary"
                            on:click=on_download_env
                        >
                            {w.download_env_btn}
                        </button>
                        <CopyButton
                            value=env_file.clone()
                            aria_label=w.copy_env_aria
                            button_text=w.copy_env_btn
                            btn_class="btn btn-ghost"
                            hydrated=hydrated
                        />
                    </div>
                    {dl_ok.get().map(|ok| {
                        let (cls, role, live, msg) = if ok {
                            ("fine", "status", "polite", w.dl_ok_msg)
                        } else {
                            ("alert", "alert", "assertive", w.dl_blocked_msg)
                        };
                        view! {
                            <p class=cls role=role aria-live=live>
                                {msg}
                            </p>
                        }
                    })}
                    <details class="cli-quickstart-expander">
                        <summary>{w.quickstart_cli_h3}</summary>
                        <pre tabindex="0" aria-label=w.cli_pre_aria lang="en" dir="ltr">
                            <code>{cli_display}</code>
                        </pre>
                        <div class="code-actions">
                            <CopyButton
                                value=cli_snippet.clone()
                                aria_label=w.copy_cli_aria
                                button_text=w.copy_cli_btn
                                btn_class="btn btn-ghost"
                                hydrated=hydrated
                            />
                        </div>
                    </details>
                </div>
            }
            .into_any()
        }}
    }
}

#[component]
fn WelcomeStatusAnnouncer(
    session_id: Signal<String>,
    order_res: Resource<Result<Vec<String>, ServerFnError>>,
    claimed_creds: RwSignal<Option<HydratedClaimedCredentials>>,
    auto_poll_elapsed_secs: RwSignal<u64>,
    auto_poll_attempts: RwSignal<usize>,
    poll_from_query: Signal<usize>,
) -> impl IntoView {
    let welcome_milestone = Memo::new(move |_| {
        let sid = session_id.get();
        if sid.is_empty()
            || claimed_creds.with(|opt| opt.as_ref().is_some_and(|c| c.session_id == sid))
        {
            return None;
        }
        let elapsed = auto_poll_elapsed_secs.get();
        let timed_out = poll_from_query.get() >= NOJS_POLL_BACKOFF_SECS.len()
            || auto_poll_attempts.get() >= PENDING_POLL_BACKOFF_SECS.len()
            || elapsed >= MAX_AUTO_POLL_ELAPSED_SECS;
        match order_res.get()? {
            Ok(v) => {
                let ord = WelcomeOrderView::from_vec(&v);
                compute_welcome_poll_milestone(
                    &ord.status,
                    ord.secret_claimable,
                    elapsed,
                    timed_out,
                )
            }
            Err(_) => {
                compute_welcome_poll_milestone("temporarily_unavailable", false, elapsed, timed_out)
            }
        }
    });

    view! {
        <div
            id="welcome-status-announcer"
            class="visually-hidden"
            role="status"
            aria-live="polite"
            aria-atomic="true"
        >
            {move || {
                let loc = active_locale();
                welcome_milestone
                    .get()
                    .map(|m| format_welcome_poll_milestone(loc, m))
            }}
        </div>
    }
}

#[component]
fn Welcome() -> impl IntoView {
    let query = use_query_map();
    let session_id = move || {
        query
            .read()
            .get("session_id")
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let poll_from_query = move || {
        let q = query.read();
        parse_poll_attempt_param(q.get("poll").as_deref())
    };
    let hydrated = RwSignal::new(false);
    let auto_poll_attempts = RwSignal::new(0usize);
    let auto_poll_elapsed_secs = RwSignal::new(0u64);
    let poll_cycle_gen = RwSignal::new(0u32);
    let poll_completion_seq = RwSignal::new(0u64);
    let refetch_in_flight = RwSignal::new(false);
    let manual_refresh_pending = RwSignal::new(false);

    let order_res = Resource::new(session_id, move |sid| async move {
        let out = get_welcome_order_view(sid).await;
        #[cfg(feature = "hydrate")]
        {
            refetch_in_flight.set(false);
            manual_refresh_pending.set(false);
            poll_completion_seq.update(|n| *n = n.wrapping_add(1));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&poll_completion_seq, &refetch_in_flight);
        }
        out
    });

    let claim_in_flight = RwSignal::new(false);
    let want_auto_download_env = RwSignal::new(AutoDownloadMode::None);
    let claim_error = RwSignal::new(Option::<String>::None);
    let claimed_creds = RwSignal::new(Option::<HydratedClaimedCredentials>::None);
    let claimed_env_dl_ok = RwSignal::new(Option::<bool>::None);
    let claimed_kit_dl_ok = RwSignal::new(Option::<bool>::None);
    let pre_minted_vk: StoredValue<Option<Zeroizing<[u8; 32]>>> = StoredValue::new(None);
    let saved_pending_claim = RwSignal::new(Option::<(String, String)>::None);

    #[cfg(feature = "hydrate")]
    let poll_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let claim_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let last_tracked_sid = StoredValue::new(String::new());

    #[cfg(feature = "hydrate")]
    let welcome_one_time_live = use_context::<OneTimeSecretLiveFlag>();

    #[cfg(feature = "hydrate")]
    {
        on_cleanup(move || {
            s3nomi_set_quick_burn_guard("welcome", "");
            s3nomi_set_one_time_secret_live(false);
            if let Some(flag) = welcome_one_time_live {
                flag.0.set(false);
            }
            if let Some((tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            let _ = claim_cb_slot.try_update_value(|slot| slot.take());
            claimed_creds.update(|opt| {
                if let Some(mut c) = opt.take() {
                    c.secret_key.zeroize();
                }
            });
            let _ = pre_minted_vk.try_update_value(|slot| {
                if let Some(mut z) = slot.take() {
                    z.zeroize();
                }
            });
        });

        Effect::new(move |_| {
            hydrated.set(true);
            saved_pending_claim.set(parse_saved_claim_session(
                &s3nomi_load_pending_claim_session(),
            ));
        });

        Effect::new(move |_| {
            let sid = session_id();
            if let Some(creds) = claimed_creds.get() {
                s3nomi_clear_pending_claim_session(&creds.session_id);
                saved_pending_claim.set(None);
                return;
            }
            if !sid.is_empty()
                && let Some(Ok(v)) = order_res.get()
            {
                let ord = WelcomeOrderView::from_vec(&v);
                if (ord.status == "provisioned" && !ord.secret_claimable)
                    || ord.status == "failed"
                    || ord.status == "refunded_eea_excluded"
                    || ord.status == "refunded_prepaid_cap_exceeded"
                {
                    s3nomi_clear_pending_claim_session(&sid);
                    saved_pending_claim.set(None);
                }
            }
        });

        // Reset session-scoped client state if `session_id` changes across SPA navigation.
        Effect::new(move |_| {
            let sid = session_id();
            let changed = last_tracked_sid.with_value(|prev| prev != &sid);
            if changed {
                let had_prev = last_tracked_sid.with_value(|prev| !prev.is_empty());
                last_tracked_sid.set_value(sid);
                if had_prev {
                    if let Some((tid, _)) =
                        poll_timer.try_update_value(|slot| slot.take()).flatten()
                    {
                        s3nomi_clear_timeout(tid);
                    }
                    auto_poll_attempts.set(0);
                    auto_poll_elapsed_secs.set(0);
                    refetch_in_flight.set(false);
                    manual_refresh_pending.set(false);
                    claim_in_flight.set(false);
                    claim_error.set(None);
                    claimed_creds.update(|opt| {
                        if let Some(mut c) = opt.take() {
                            c.secret_key.zeroize();
                        }
                    });
                    claimed_env_dl_ok.set(None);
                    claimed_kit_dl_ok.set(None);
                    let _ = pre_minted_vk.try_update_value(|slot| {
                        if let Some(mut z) = slot.take() {
                            z.zeroize();
                        }
                    });
                }
            }
        });

        // Arm multi-vector leave confirmation (`beforeunload`, `click`, `popstate`, navigating
        // `submit`) across both post-claim one-time secrets and pre-claim pending/ready sessions.
        Effect::new(move |_| {
            let sid = session_id();
            let has_active_secret =
                claimed_creds.with(|opt| opt.as_ref().is_some_and(|c| c.session_id == sid));
            let guard_mode = if has_active_secret {
                "secret"
            } else if !sid.is_empty() {
                let pending = if claim_in_flight.get() {
                    true
                } else {
                    match order_res.get() {
                        None | Some(Err(_)) => true,
                        Some(Ok(v)) => {
                            let ord = WelcomeOrderView::from_vec(&v);
                            !is_terminal_non_claimable_welcome_status(
                                &ord.status,
                                ord.secret_claimable,
                            )
                        }
                    }
                };
                if pending { "pending_claim" } else { "" }
            } else {
                ""
            };
            s3nomi_set_quick_burn_guard("welcome", guard_mode);
            let keep_in_memory = !guard_mode.is_empty();
            s3nomi_set_one_time_secret_live(keep_in_memory);
            if let Some(flag) = welcome_one_time_live {
                flag.0.set(keep_in_memory);
            }
        });

        // Bounded exponential-backoff client polling (`order_res.refetch()`) up to `60s`.
        Effect::new(move |_| {
            let _cycle = poll_cycle_gen.get();
            let _completed = poll_completion_seq.get();
            let sid = session_id();
            let has_claimed =
                claimed_creds.with(|opt| opt.as_ref().is_some_and(|c| c.session_id == sid));
            if refetch_in_flight.get() {
                return;
            }

            if let Some((old_tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(old_tid);
            }
            if sid.is_empty() || has_claimed {
                return;
            }
            let Some(res) = order_res.get() else {
                return;
            };
            let (eff_status, retry_after) = match res {
                Ok(v) => {
                    let parsed = WelcomeOrderView::from_vec(&v);
                    (parsed.status, parsed.retry_after_secs)
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(ra) = extract_retry_after_from_error_str(&msg) {
                        ("rate_limited".to_string(), ra)
                    } else {
                        ("temporarily_unavailable".to_string(), 5)
                    }
                }
            };

            let attempts = auto_poll_attempts.get_untracked().max(poll_from_query());
            let elapsed = auto_poll_elapsed_secs.get_untracked();
            if elapsed >= MAX_AUTO_POLL_ELAPSED_SECS {
                return;
            }
            let Some(delay_secs) =
                compute_poll_delay_secs(&eff_status, attempts, retry_after, false)
            else {
                return;
            };

            let delay_ms = (delay_secs.min(60) as u32).saturating_mul(1000);
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                let q_poll = poll_from_query();
                auto_poll_attempts.update(|n| *n = (*n).max(q_poll).saturating_add(1));
                auto_poll_elapsed_secs.update(|e| *e = (*e).saturating_add(delay_secs));
                refetch_in_flight.set(true);
                order_res.refetch();
            }) as Box<dyn FnMut()>);
            let tid = s3nomi_set_timeout(&cb, delay_ms);
            let _ = poll_timer.try_update_value(|slot| *slot = Some((tid, cb)));
        });
    }

    let trigger_manual_refresh = move || {
        #[cfg(feature = "hydrate")]
        {
            if let Some((tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            if auto_poll_attempts.get_untracked() >= PENDING_POLL_BACKOFF_SECS.len()
                || auto_poll_elapsed_secs.get_untracked() >= MAX_AUTO_POLL_ELAPSED_SECS
            {
                auto_poll_attempts.set(0);
                auto_poll_elapsed_secs.set(0);
            }
            poll_cycle_gen.update(|g| *g = g.wrapping_add(1));
            manual_refresh_pending.set(true);
            refetch_in_flight.set(true);
            order_res.refetch();
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &poll_cycle_gen,
                &auto_poll_attempts,
                &auto_poll_elapsed_secs,
                &manual_refresh_pending,
                &refetch_in_flight,
            );
        }
    };

    let is_refreshing =
        move || manual_refresh_pending.get() || (hydrated.get() && refetch_in_flight.get());
    let session_id_sig = Signal::derive(session_id);
    let poll_from_query_sig = Signal::derive(poll_from_query);

    view! {
        <NoIndexPageMeta
            title=move || welcome_copy(active_locale()).meta_title
            description=move || welcome_copy(active_locale()).meta_description
        />
        <section class="wrap section narrow prose">
            <Suspense fallback=move || {
                let w = welcome_copy(active_locale());
                view! {
                    <h1>{w.suspense_h1}</h1>
                    <p class="lead">{w.suspense_lead}</p>
                }
            }>
                <WelcomeStatusAnnouncer
                    session_id=session_id_sig
                    order_res=order_res
                    claimed_creds=claimed_creds
                    auto_poll_elapsed_secs=auto_poll_elapsed_secs
                    auto_poll_attempts=auto_poll_attempts
                    poll_from_query=poll_from_query_sig
                />
                {move || {
                    let sid = session_id();
                    if let Some(creds) = claimed_creds.get().filter(|c| c.session_id == sid) {
                        let vk_opt = pre_minted_vk.with_value(Clone::clone);
                        let init_env_dl_ok = claimed_env_dl_ok.get_untracked();
                        let init_kit_dl_ok = claimed_kit_dl_ok.get_untracked();
                        return match vk_opt {
                            Some(vk) => view! {
                                <WelcomeRevealedCredentials
                                    creds=creds
                                    hydrated=hydrated
                                    pre_minted_vk=vk
                                    initial_env_dl_ok=init_env_dl_ok
                                    initial_kit_dl_ok=init_kit_dl_ok
                                />
                            }
                            .into_any(),
                            None => view! {
                                <WelcomeRevealedCredentials
                                    creds=creds
                                    hydrated=hydrated
                                    initial_env_dl_ok=init_env_dl_ok
                                    initial_kit_dl_ok=init_kit_dl_ok
                                />
                            }
                            .into_any(),
                        };
                    }
                    let loc = active_locale();
                    let w = welcome_copy(loc);

                    let resolved_order = order_res.get().map(|r| match r {
                        Ok(v) => WelcomeOrderView::from_vec(&v),
                        Err(err) if !sid.is_empty() => {
                            let msg = err.to_string();
                            if let Some(ra) = extract_retry_after_from_error_str(&msg) {
                                WelcomeOrderView {
                                    status: "rate_limited".into(),
                                    retry_after_secs: ra,
                                    ..Default::default()
                                }
                            } else {
                                WelcomeOrderView {
                                    status: "temporarily_unavailable".into(),
                                    retry_after_secs: 5,
                                    ..Default::default()
                                }
                            }
                        }
                        Err(_) => WelcomeOrderView {
                            status: "missing".into(),
                            ..Default::default()
                        },
                    });

                    match resolved_order {
                        Some(order) if order.status == "provisioned" && order.order_type.eq_ignore_ascii_case("topup") => {
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let is_redacted_secretless_topup = order.tenant_id.is_empty()
                                && order.bucket.is_empty()
                                && order.monthly_quota_bytes <= 0
                                && order.yearly_quota_bytes <= 0;
                            if is_redacted_secretless_topup {
                                view! {
                                    <h1>{format_secretless_topup_h1(loc, order.quota_gb)}</h1>
                                    <p class="lead">
                                        {format_secretless_topup_lead(loc, order.quota_gb)}
                                    </p>
                                    <div class="creds-card">
                                        <h2>{w.topup_summary_h2_secretless}</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>{w.field_ak}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label=w.copy_ak_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            <dt>{w.added_topup_label}</dt>
                                            <dd>{format_added_topup_value(loc, order.quota_gb)}</dd>
                                        </dl>
                                        <p class="fine">{w.topup_carryover_fine}</p>
                                    </div>
                                    <p>
                                        <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode()) {..} class="btn btn-primary">{w.open_app_vault_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode()) {..} class="btn btn-ghost">{w.manage_billing_rotate_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                    </p>
                                }.into_any()
                            } else {
                                let bkt_copy = Zeroizing::new(order.bucket.clone());
                                let tid_copy = Zeroizing::new(order.tenant_id.clone());
                                view! {
                                    <h1>{w.topup_confirmed_h1}</h1>
                                    <p class="lead">
                                        {format_topup_added_lead(loc, order.quota_gb)}
                                    </p>
                                    <div class="creds-card">
                                        <h2>{w.topup_summary_h2_auth}</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>{w.field_ak}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label=w.copy_ak_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.bucket.is_empty()).then(|| view! {
                                                <dt>{w.field_bucket}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.bucket.clone()}</code>
                                                        <CopyButton
                                                            value=bkt_copy
                                                            aria_label=w.copy_bucket_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.tenant_id.is_empty()).then(|| view! {
                                                <dt>{w.field_tid}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.tenant_id.clone()}</code>
                                                        <CopyButton
                                                            value=tid_copy
                                                            aria_label=w.copy_tid_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            <dt>{w.added_topup_label}</dt>
                                            <dd>{format_added_topup_value(loc, order.quota_gb)}</dd>
                                            {(order.monthly_quota_bytes > 0).then(|| view! {
                                                <dt>{w.field_monthly_cap}</dt>
                                                <dd>{format_gib_localized(loc, order.monthly_quota_bytes)}</dd>
                                            })}
                                            {(order.yearly_quota_bytes > 0).then(|| view! {
                                                <dt>{w.field_annual_cap}</dt>
                                                <dd>{format_gib_localized(loc, order.yearly_quota_bytes)}</dd>
                                            })}
                                        </dl>
                                        <p class="fine">{w.topup_carryover_fine}</p>
                                    </div>
                                    <p>
                                        <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode()) {..} class="btn btn-primary">{w.open_app_vault_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode()) {..} class="btn btn-ghost">{w.manage_billing_rotate_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                    </p>
                                }.into_any()
                            }
                        }
                        Some(order) if order.status == "provisioned" && order.order_type.eq_ignore_ascii_case("renewal") => {
                            let is_redacted_secretless_renewal = order.tenant_id.is_empty()
                                && order.bucket.is_empty()
                                && order.monthly_quota_bytes <= 0
                                && order.yearly_quota_bytes <= 0;
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            if is_redacted_secretless_renewal {
                                let credited_gb = order.quota_gb;
                                view! {
                                    <h1>{w.renewal_h1_secretless}</h1>
                                    <p class="lead">{w.renewal_lead_secretless}</p>
                                    <div class="creds-card">
                                        <h2>{w.renewal_h2_secretless}</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>{w.field_ak}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label=w.copy_ak_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(credited_gb > 0).then(|| view! {
                                                <dt>{w.renewal_duration_label}</dt>
                                                <dd>{format_added_topup_value(loc, credited_gb)}</dd>
                                            })}
                                        </dl>
                                        <p class="fine">{w.renewal_fine}</p>
                                    </div>
                                    <p>
                                        <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode()) {..} class="btn btn-primary">{w.open_app_vault_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode()) {..} class="btn btn-ghost">{w.manage_billing_rotate_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                    </p>
                                }.into_any()
                            } else {
                                let bkt_copy = Zeroizing::new(order.bucket.clone());
                                let tid_copy = Zeroizing::new(order.tenant_id.clone());
                                view! {
                                    <h1>{w.renewal_h1}</h1>
                                    <p class="lead">{w.renewal_lead}</p>
                                    <div class="creds-card">
                                        <h2>{w.renewal_h2}</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>{w.field_ak}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label=w.copy_ak_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.bucket.is_empty()).then(|| view! {
                                                <dt>{w.field_bucket}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.bucket.clone()}</code>
                                                        <CopyButton
                                                            value=bkt_copy
                                                            aria_label=w.copy_bucket_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.tenant_id.is_empty()).then(|| view! {
                                                <dt>{w.field_tid}</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code dir="ltr">{order.tenant_id.clone()}</code>
                                                        <CopyButton
                                                            value=tid_copy
                                                            aria_label=w.copy_tid_aria
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            <dt>{w.field_monthly_cap}</dt>
                                            <dd>{format_gib_localized(loc, order.monthly_quota_bytes)}</dd>
                                            <dt>{w.field_annual_cap}</dt>
                                            <dd>{format_gib_localized(loc, order.yearly_quota_bytes)}</dd>
                                        </dl>
                                        <p class="fine">{w.renewal_fine}</p>
                                    </div>
                                    <p>
                                        <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode()) {..} class="btn btn-primary">{w.open_app_vault_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode()) {..} class="btn btn-ghost">{w.manage_billing_rotate_btn}</A>
                                        " "
                                        <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                    </p>
                                }.into_any()
                            }
                        }
                        Some(order) if order.status == "provisioned" && order.secret_claimable => {
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let bkt_copy = Zeroizing::new(order.bucket.clone());
                            let ep_copy = Zeroizing::new(order.endpoint_url.clone());
                            let tid_copy = Zeroizing::new(order.tenant_id.clone());
                            let sid_for_submit = sid.clone();

                            let on_claim_submit = move |ev: leptos::ev::SubmitEvent| {
                                #[cfg(feature = "hydrate")]
                                {
                                    ev.prevent_default();
                                    if claim_in_flight.get_untracked() {
                                        return;
                                    }
                                    let req_loc = active_locale();
                                    let auto_dl = want_auto_download_env.get_untracked();
                                    claim_in_flight.set(true);
                                    claim_error.set(None);
                                    let req_sid = sid_for_submit.clone();
                                    let cb_sid = req_sid.clone();
                                    let cb = wasm_bindgen::closure::Closure::wrap(Box::new(
                                        move |raw: String| {
                                            let zeroized_raw = Zeroizing::new(raw);
                                            claim_in_flight.set(false);
                                            match parse_wire_claim_response_zeroizing_for_locale(
                                                req_loc,
                                                &cb_sid,
                                                zeroized_raw.as_str(),
                                            ) {
                                                WireClaimOutcome::Claimed(creds_box) => {
                                                    let creds = *creds_box;
                                                    let minted_vk: Option<Zeroizing<[u8; 32]>> =
                                                        crate::vault_kit::generate_nonzero_vault_key()
                                                            .ok();
                                                    let _ = pre_minted_vk.try_update_value(|slot| {
                                                        if let Some(mut old) = slot.take() {
                                                            old.zeroize();
                                                        }
                                                        *slot = minted_vk.clone();
                                                    });
                                                    let (env_dl_ok, kit_dl_ok) = match auto_dl {
                                                        AutoDownloadMode::Env => {
                                                            let env_buf =
                                                                build_credentials_env_file_zeroizing(
                                                                    &creds.access_key,
                                                                    creds.secret_key.as_str(),
                                                                    &creds.endpoint_url,
                                                                    &creds.bucket,
                                                                    &creds.tenant_id,
                                                                );
                                                            let ok = s3nomi_download_env_blob(
                                                                "s3nomi-credentials.env",
                                                                env_buf.as_str(),
                                                            );
                                                            (Some(ok), None)
                                                        }
                                                        AutoDownloadMode::Kit => {
                                                            let ok = build_auto_download_kit(&creds)
                                                                .and_then(|(kit, filename)| {
                                                                    kit.to_canonical_json_string()
                                                                        .ok()
                                                                        .map(|kit_json| {
                                                                            (filename, kit_json)
                                                                        })
                                                                })
                                                                .map(|(filename, kit_json)| {
                                                                    s3nomi_download_json_blob(
                                                                        filename,
                                                                        kit_json.as_str(),
                                                                    )
                                                                })
                                                                .unwrap_or(false);
                                                            (None, Some(ok))
                                                        }
                                                        AutoDownloadMode::None => (None, None),
                                                    };
                                                    claimed_env_dl_ok.set(env_dl_ok);
                                                    claimed_kit_dl_ok.set(kit_dl_ok);
                                                    s3nomi_clear_pending_claim_session(&creds.session_id);
                                                    saved_pending_claim.set(None);
                                                    claimed_creds.set(Some(creds));
                                                }
                                                WireClaimOutcome::AlreadyClaimedOrExpired => {
                                                    order_res.refetch();
                                                }
                                                WireClaimOutcome::RetryableError(msg) => {
                                                    claim_error.set(Some(msg));
                                                    s3nomi_focus_element_by_id(
                                                        "welcome-claim-error-alert",
                                                    );
                                                }
                                            }
                                        },
                                    )
                                        as Box<dyn FnMut(String)>);
                                    s3nomi_claim_secret_json(&req_sid, req_loc.code(), &cb);
                                    let _ = claim_cb_slot.try_update_value(|slot| *slot = Some(cb));
                                }
                                #[cfg(not(feature = "hydrate"))]
                                {
                                    let _ = (
                                        &ev,
                                        &sid_for_submit,
                                        &claim_in_flight,
                                        &want_auto_download_env,
                                        &claim_error,
                                    );
                                }
                            };

                            view! {
                                <h1>{w.preclaim_h1}</h1>
                                <p class="lead">{render_prose_with_ltr_code(w.preclaim_lead)}</p>
                                <div class="creds-card">
                                    <h2>{w.account_metadata_h2}</h2>
                                    <dl class="creds-grid">
                                        <dt>{w.field_ak}</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code dir="ltr">{order.access_key.clone()}</code>
                                                <CopyButton
                                                    value=ak_copy
                                                    aria_label=w.copy_ak_aria
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>{w.field_bucket}</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code dir="ltr">{order.bucket.clone()}</code>
                                                <CopyButton
                                                    value=bkt_copy
                                                    aria_label=w.copy_bucket_aria
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>{w.field_endpoint}</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code dir="ltr">{order.endpoint_url.clone()}</code>
                                                <CopyButton
                                                    value=ep_copy
                                                    aria_label=w.copy_endpoint_aria
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>{w.field_region}</dt>
                                        <dd><code dir="ltr">"eu-north-1"</code></dd>
                                        <dt>{w.field_tid}</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code dir="ltr">{order.tenant_id.clone()}</code>
                                                <CopyButton
                                                    value=tid_copy
                                                    aria_label=w.copy_tid_aria
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>{w.field_monthly_cap}</dt>
                                        <dd>{format_gib_localized(loc, order.monthly_quota_bytes)}</dd>
                                        <dt>{w.field_annual_cap}</dt>
                                        <dd>{format_gib_localized(loc, order.yearly_quota_bytes)}</dd>
                                    </dl>
                                    <h3>{w.one_time_claim_h3}</h3>
                                    {move || {
                                        claim_error.get().map(|err_msg| view! {
                                            <p
                                                id="welcome-claim-error-alert"
                                                class="alert"
                                                role="alert"
                                                tabindex="-1"
                                            >
                                                {err_msg}
                                            </p>
                                        })
                                    }}
                                    <form
                                        class="checkout"
                                        method="post"
                                        action=move || active_locale().localize_path("/welcome/claim-secret")
                                        on:submit=on_claim_submit
                                    >
                                        <input type="hidden" name="session_id" value=sid.clone() />
                                        <input type="hidden" name="lang" value=move || active_locale().code() />
                                        <div class="cta-row">
                                            <button
                                                class="btn btn-primary btn-lg"
                                                type="submit"
                                                name="format"
                                                value="html"
                                                disabled=move || claim_in_flight.get()
                                                aria-describedby=move || {
                                                    claim_error
                                                        .get()
                                                        .map(|_| "welcome-claim-error-alert")
                                                }
                                                on:click=move |_| want_auto_download_env.set(AutoDownloadMode::None)
                                            >
                                                {move || {
                                                    let w = welcome_copy(active_locale());
                                                    if claim_in_flight.get() {
                                                        w.revealing_secret_btn
                                                    } else {
                                                        w.reveal_secret_btn
                                                    }
                                                }}
                                            </button>
                                            <button
                                                class="btn btn-ghost btn-lg"
                                                type="submit"
                                                name="format"
                                                value="env"
                                                disabled=move || claim_in_flight.get()
                                                aria-describedby=move || {
                                                    claim_error
                                                        .get()
                                                        .map(|_| "welcome-claim-error-alert")
                                                }
                                                on:click=move |_| want_auto_download_env.set(AutoDownloadMode::Env)
                                            >
                                                {w.download_env_btn}
                                            </button>
                                            <button
                                                class="btn btn-ghost btn-lg"
                                                type="submit"
                                                name="format"
                                                value="kit"
                                                disabled=move || claim_in_flight.get()
                                                aria-describedby=move || {
                                                    claim_error
                                                        .get()
                                                        .map(|_| "welcome-claim-error-alert")
                                                }
                                                on:click=move |_| want_auto_download_env.set(AutoDownloadMode::Kit)
                                            >
                                                {w.download_kit_btn}
                                            </button>
                                        </div>
                                        <p class="fine">
                                            {render_prose_with_ltr_code(w.one_time_secret_ready_note)}
                                        </p>
                                        <p class="fine" role="note">
                                            {render_prose_with_ltr_code(w.preclaim_zerojs_kit_note)}
                                        </p>
                                    </form>
                                </div>
                                <p><A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A></p>
                            }.into_any()
                        }
                        Some(order) if order.status == "provisioned" => {
                            let wipe_note = if order.secret_key_claimed {
                                w.already_claimed_note
                            } else {
                                w.expired_unclaimed_note
                            };
                            let has_full_meta = !order.access_key.is_empty()
                                || !order.bucket.is_empty()
                                || !order.tenant_id.is_empty();
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let bkt_copy = Zeroizing::new(order.bucket.clone());
                            let ep_copy = Zeroizing::new(order.endpoint_url.clone());
                            let tid_copy = Zeroizing::new(order.tenant_id.clone());
                            view! {
                                <h1>{w.active_h1}</h1>
                                <p class="alert" role="note">
                                    {render_prose_with_ltr_code(wipe_note)}
                                </p>
                                <div class="creds-card">
                                    <h2>{w.account_metadata_h2}</h2>
                                    {if has_full_meta {
                                        view! {
                                            <dl class="creds-grid">
                                                {(!order.access_key.is_empty()).then(|| view! {
                                                    <dt>{w.field_ak}</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code dir="ltr">{order.access_key.clone()}</code>
                                                            <CopyButton
                                                                value=ak_copy
                                                                aria_label=w.copy_ak_aria
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(!order.bucket.is_empty()).then(|| view! {
                                                    <dt>{w.field_bucket}</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code dir="ltr">{order.bucket.clone()}</code>
                                                            <CopyButton
                                                                value=bkt_copy
                                                                aria_label=w.copy_bucket_aria
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(!order.endpoint_url.is_empty()).then(|| view! {
                                                    <dt>{w.field_endpoint}</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code dir="ltr">{order.endpoint_url.clone()}</code>
                                                            <CopyButton
                                                                value=ep_copy
                                                                aria_label=w.copy_endpoint_aria
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                <dt>{w.field_region}</dt>
                                                <dd><code dir="ltr">"eu-north-1"</code></dd>
                                                {(!order.tenant_id.is_empty()).then(|| view! {
                                                    <dt>{w.field_tid}</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code dir="ltr">{order.tenant_id.clone()}</code>
                                                            <CopyButton
                                                                value=tid_copy
                                                                aria_label=w.copy_tid_aria
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(order.monthly_quota_bytes > 0).then(|| view! {
                                                    <dt>{w.field_monthly_cap}</dt>
                                                    <dd>{format_gib_localized(loc, order.monthly_quota_bytes)}</dd>
                                                })}
                                                {(order.yearly_quota_bytes > 0).then(|| view! {
                                                    <dt>{w.field_annual_cap}</dt>
                                                    <dd>{format_gib_localized(loc, order.yearly_quota_bytes)}</dd>
                                                })}
                                            </dl>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <p class="fine">{w.compacted_note}</p>
                                        }.into_any()
                                    }}
                                </div>
                                <p>
                                    <A href=preserve_view_mode_href(&loc.localize_path("/download"), active_detail_mode()) {..} class="btn btn-primary">{w.download_app_vault_btn}</A>
                                    " "
                                    <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode()) {..} class="btn btn-ghost">{w.manage_billing_rotate_btn}</A>
                                    " "
                                    <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                </p>
                            }.into_any()
                        }
                        Some(order) if order.status == "awaiting_payment" => {
                            view! {
                                <h1>{w.awaiting_h1}</h1>
                                <p class="alert" role="note">
                                    {w.awaiting_part1}
                                    <code dir="ltr">{sid.clone()}</code>
                                    {render_prose_with_ltr_code(w.awaiting_part2)}
                                </p>
                                <div class="cta-row">
                                    <form
                                        class="inline-action-form"
                                        method="get"
                                        action=loc.localize_path("/welcome")
                                        on:submit=move |ev| {
                                            ev.prevent_default();
                                            trigger_manual_refresh();
                                        }
                                    >
                                        <input type="hidden" name="session_id" value=sid />
                                        <button
                                            class="btn btn-primary"
                                            type="submit"
                                            disabled=is_refreshing
                                            aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                        >
                                            {move || {
                                                let w = welcome_copy(active_locale());
                                                if is_refreshing() {
                                                    w.awaiting_checking_btn
                                                } else {
                                                    w.awaiting_check_btn
                                                }
                                            }}
                                        </button>
                                    </form>
                                    <A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "refunded_eea_excluded" => {
                            let legal = crate::legal::active_legal_config();
                            let mailto_btn = format!("mailto:{}", legal.contact_email);
                            let email_label = legal.contact_email;
                            view! {
                                <h1>{w.eea_h1}</h1>
                                <div class="card" role="region" aria-label=w.eea_region_aria>
                                    <p class="alert" role="alert">{w.eea_body}</p>
                                    <p class="fine">
                                        {w.eea_fine_before_sid}
                                        <code dir="ltr">{sid}</code>
                                        {w.eea_fine_before_email}
                                        <a href=mailto_btn.clone()>{email_label}</a>"."
                                    </p>
                                    <div class="cta-row">
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), active_detail_mode()) {..} class="btn btn-primary">{w.return_pricing_btn}</A>
                                        <a class="btn btn-ghost" href=mailto_btn>{w.contact_support_btn}</a>
                                    </div>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "refunded_prepaid_cap_exceeded" => {
                            let legal = crate::legal::active_legal_config();
                            let mailto_btn = format!("mailto:{}", legal.contact_email);
                            let email_label = legal.contact_email;
                            view! {
                                <h1>{w.prepaid_cap_h1}</h1>
                                <div class="card" role="region" aria-label=w.prepaid_cap_region_aria>
                                    <p class="alert" role="alert">{w.prepaid_cap_body}</p>
                                    <p class="fine">
                                        {w.eea_fine_before_sid}
                                        <code dir="ltr">{sid}</code>
                                        {w.eea_fine_before_email}
                                        <a href=mailto_btn.clone()>{email_label}</a>"."
                                    </p>
                                    <div class="cta-row">
                                        <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), active_detail_mode()) {..} class="btn btn-primary">{w.return_pricing_btn}</A>
                                        <a class="btn btn-ghost" href=mailto_btn>{w.contact_support_btn}</a>
                                    </div>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "failed" => {
                            let legal = crate::legal::active_legal_config();
                            let mailto_alert = format!("mailto:{}", legal.contact_email);
                            let mailto_btn = mailto_alert.clone();
                            let email_label = legal.contact_email;
                            view! {
                                <h1>{w.failed_h1}</h1>
                                <p class="alert" role="alert">
                                    {w.failed_before_email}
                                    <a href=mailto_alert>{email_label}</a>
                                    {w.failed_before_sid}
                                    <code dir="ltr">{sid}</code>
                                    {w.failed_after_sid}
                                </p>
                                <p>
                                    <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), active_detail_mode()) {..} class="btn btn-primary">{w.return_pricing_btn}</A>
                                    " "
                                    <a class="btn btn-ghost" href=mailto_btn>{w.contact_support_btn}</a>
                                </p>
                            }.into_any()
                        }
                        Some(order) if order.status == "pending" => {
                            let legal = crate::legal::active_legal_config();
                            let support_mailto = format!("mailto:{}", legal.contact_email);
                            let support_email = legal.contact_email;
                            let sid_alert = sid.clone();
                            let sid_form = sid;
                            let timed_out = move || {
                                poll_from_query() >= NOJS_POLL_BACKOFF_SECS.len()
                                    || auto_poll_attempts.get() >= PENDING_POLL_BACKOFF_SECS.len()
                                    || auto_poll_elapsed_secs.get() >= MAX_AUTO_POLL_ELAPSED_SECS
                            };
                            view! {
                                <h1>{w.pending_h1}</h1>
                                <p class="lead">{w.pending_lead}</p>
                                {move || {
                                    let cur_loc = active_locale();
                                    let w = welcome_copy(cur_loc);
                                    if timed_out() {
                                        let m_href = support_mailto.clone();
                                        let m_lbl = support_email.clone();
                                        let s_code = sid_alert.clone();
                                        view! {
                                            <p class="alert" role="alert">
                                                {w.paused_60s_part1}
                                                <code dir="ltr">{s_code.clone()}</code>
                                                {w.paused_60s_part2}
                                                <strong>{w.refresh_status_btn}</strong>
                                                {w.paused_60s_part3}
                                                <a href=m_href>{m_lbl}</a>
                                                {w.paused_60s_part4}<code dir="ltr">{s_code}</code>
                                                {w.paused_60s_part5}
                                            </p>
                                        }.into_any()
                                    } else {
                                        let elapsed = auto_poll_elapsed_secs.get();
                                        let checks = auto_poll_attempts.get().max(poll_from_query());
                                        let total_checks = if elapsed > 0 {
                                            PENDING_POLL_BACKOFF_SECS.len()
                                        } else {
                                            NOJS_POLL_BACKOFF_SECS.len()
                                        };
                                        (checks > 0).then(|| view! {
                                            <p class="fine">
                                                <span aria-hidden="true">
                                                    {format_poll_progress(cur_loc, elapsed, checks, total_checks)}
                                                </span>
                                            </p>
                                        }).into_any()
                                    }
                                }}
                                <div class="cta-row">
                                    <Show
                                        when=move || !hydrated.get()
                                        fallback=move || {
                                            timed_out().then(|| {
                                                view! {
                                                    <button
                                                        class="btn btn-primary"
                                                        type="button"
                                                        disabled=is_refreshing
                                                        aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                                        on:click=move |_| trigger_manual_refresh()
                                                    >
                                                        {move || {
                                                            let w = welcome_copy(active_locale());
                                                            if is_refreshing() {
                                                                w.refreshing_status_btn
                                                            } else {
                                                                w.refresh_status_btn
                                                            }
                                                        }}
                                                    </button>
                                                }
                                            })
                                        }
                                    >
                                        <form
                                            class="inline-action-form"
                                            method="get"
                                            action=loc.localize_path("/welcome")
                                        >
                                            <input type="hidden" name="session_id" value=sid_form.clone() />
                                            <button
                                                class="btn btn-primary"
                                                type="submit"
                                            >
                                                {move || welcome_copy(active_locale()).refresh_status_btn}
                                            </button>
                                        </form>
                                    </Show>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "rate_limited" || order.status == "temporarily_unavailable" => {
                            let legal = crate::legal::active_legal_config();
                            let support_mailto = format!("mailto:{}", legal.contact_email);
                            let support_email = legal.contact_email;
                            let sid_alert = sid.clone();
                            let sid_form = sid;
                            let retry_hint = order.retry_after_secs.max(5);
                            let is_rl = order.status == "rate_limited";
                            let timed_out = move || {
                                poll_from_query() >= NOJS_POLL_BACKOFF_SECS.len()
                                    || auto_poll_attempts.get() >= PENDING_POLL_BACKOFF_SECS.len()
                                    || auto_poll_elapsed_secs.get() >= MAX_AUTO_POLL_ELAPSED_SECS
                            };
                            view! {
                                <h1>{w.verifying_h1}</h1>
                                <p class="lead">
                                    {if is_rl {
                                        format_rate_limited_lead(loc, retry_hint)
                                    } else {
                                        w.temp_unavailable_lead.to_string()
                                    }}
                                </p>
                                {move || {
                                    let w = welcome_copy(active_locale());
                                    timed_out().then(|| {
                                        let m_href = support_mailto.clone();
                                        let m_lbl = support_email.clone();
                                        let s_code = sid_alert.clone();
                                        view! {
                                            <p class="alert" role="alert">
                                                {w.verifying_paused_part1}
                                                <strong>{w.retry_verification_btn}</strong>
                                                {w.verifying_paused_part2}
                                                <a href=m_href>{m_lbl}</a>
                                                {w.verifying_paused_part3}<code dir="ltr">{s_code}</code>
                                                {w.verifying_paused_part4}
                                            </p>
                                        }
                                    })
                                }}
                                <div class="cta-row">
                                    <form
                                        class="inline-action-form"
                                        method="get"
                                        action=loc.localize_path("/welcome")
                                        on:submit=move |ev| {
                                            ev.prevent_default();
                                            trigger_manual_refresh();
                                        }
                                    >
                                        <input type="hidden" name="session_id" value=sid_form />
                                        <button
                                            class="btn btn-primary"
                                            type="submit"
                                            disabled=is_refreshing
                                            aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                        >
                                            {move || {
                                                let w = welcome_copy(active_locale());
                                                if is_refreshing() {
                                                    w.retrying_verification_btn
                                                } else {
                                                    w.retry_verification_btn
                                                }
                                            }}
                                        </button>
                                    </form>
                                </div>
                            }.into_any()
                        }
                        _ => {
                            let _ = &saved_pending_claim;
                            view! {
                                <h1>{w.missing_h1}</h1>
                                <p class="lead">{render_prose_with_ltr_code(w.missing_lead)}</p>
                                {move || {
                                    let w = welcome_copy(active_locale());
                                    saved_pending_claim.get().map(|(_saved_sid, saved_url)| view! {
                                        <div class="card ticket-card" role="region" aria-label=w.saved_ticket_region_aria>
                                            <h2>{w.saved_ticket_h2}</h2>
                                            <p class="fine">{w.saved_ticket_lead}</p>
                                            <div class="cta-row">
                                                <a class="btn btn-primary" href=saved_url>
                                                    {w.saved_ticket_resume_btn}
                                                </a>
                                            </div>
                                        </div>
                                    })
                                }}
                                <p>
                                    {render_prose_with_ltr_code(w.missing_pricing_before_link)}
                                    <A href=preserve_view_mode_href(&loc.localize_path("/pricing#topup"), active_detail_mode())>{w.missing_pricing_link}</A>
                                    {w.missing_pricing_after_link}
                                </p>
                                <p><A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{w.back_to_home_btn}</A></p>
                            }.into_any()
                        }
                    }
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn NotFound() -> impl IntoView {
    #[cfg(feature = "ssr")]
    {
        if let Some(resp) = use_context::<leptos_axum::ResponseOptions>() {
            resp.set_status(axum::http::StatusCode::NOT_FOUND);
        }
    }
    view! {
        <NoIndexPageMeta
            title=move || chrome_copy(active_locale()).not_found_meta_title
            description=move || chrome_copy(active_locale()).not_found_meta_desc
        />
        {move || {
            let loc = active_locale();
            let ch = chrome_copy(loc);
            view! {
                <section class="wrap section narrow prose">
                    <h1>{ch.not_found_h1}</h1>
                    <p>{ch.not_found_lead}</p>
                    <p><A href=preserve_view_mode_href(&loc.localize_path("/"), active_detail_mode()) exact=true {..} class="btn btn-ghost">{ch.back_to_home}</A></p>
                </section>
            }
        }}
    }
}

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    render_ssr_for_test_with_release(
        uri,
        legal_cfg,
        crate::download::AppReleaseConfig::default(),
        site_url,
    )
    .await
}

/// Computes `leptos_axum::generate_route_list(App)` once per process inside a `OnceLock` (`ssr`).
///
/// `leptos_router::RouteList::generate` temporarily sets `leptos_server`'s process-global
/// `IS_SUPPRESSING_RESOURCE_LOAD: AtomicBool` to `true`, which replaces any `Resource::new`
/// created concurrently on another thread with `std::future::pending()`. Synchronizing route
/// table generation through `OnceLock::get_or_init` ensures `IS_SUPPRESSING_RESOURCE_LOAD` is
/// toggled only once before any SSR request renders `<Suspense>` resources.
#[cfg(feature = "ssr")]
pub fn cached_leptos_route_list() -> Vec<leptos_axum::AxumRouteListing> {
    static ROUTES: std::sync::OnceLock<Vec<leptos_axum::AxumRouteListing>> =
        std::sync::OnceLock::new();
    ROUTES
        .get_or_init(|| leptos_axum::generate_route_list(App))
        .clone()
}

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test_with_release(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    app_release_cfg: crate::download::AppReleaseConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    render_ssr_for_test_with_release_and_gate(
        uri,
        legal_cfg,
        app_release_cfg,
        crate::legal::CheckoutGatePublicConfig::default(),
        site_url,
    )
    .await
}

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test_with_release_and_gate(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    app_release_cfg: crate::download::AppReleaseConfig,
    checkout_gate_cfg: crate::legal::CheckoutGatePublicConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    use http_body_util::BodyExt;

    let _ = cached_leptos_route_list();
    let options = LeptosOptions::builder()
        .output_name("s3nomi_site")
        .site_root("target/site")
        .build();
    let parsed_uri: axum::http::Uri = uri.parse().unwrap();
    let req_locale =
        crate::i18n::resolve_locale_from_path_and_query(parsed_uri.path(), parsed_uri.query());
    let req_detail_mode = crate::i18n::resolve_detail_mode_from_query(parsed_uri.query());
    let origin = crate::legal::SiteOrigin(crate::legal::sanitize_public_site_origin(site_url));
    let handler = leptos_axum::render_app_to_stream_in_order_with_context(
        move || {
            provide_context(legal_cfg.clone());
            provide_context(app_release_cfg.clone());
            provide_context(checkout_gate_cfg);
            provide_context(origin.clone());
            provide_context(req_locale);
            provide_context(req_detail_mode);
        },
        move || shell(options.clone()),
    );
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("accept", "text/html")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = handler(req).await;
    let status = resp.status();
    let noscript_refresh = resp
        .headers()
        .get(INTERNAL_NOSCRIPT_REFRESH_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let mut html = String::from_utf8(bytes.to_vec()).unwrap();
    if let Some(refresh_val) = noscript_refresh {
        html = inject_noscript_refresh_into_head_html(&html, &refresh_val);
    }
    (status, html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_gib_and_welcome_order_view_roundtrip_and_defaults_are_deterministic() {
        assert_eq!(format_gib(0), "0.0 GiB (0 bytes)");
        assert_eq!(format_gib(-500), "0.0 GiB (-500 bytes)");
        assert_eq!(
            format_gib(107_374_182_400),
            "100.0 GiB (107374182400 bytes)"
        );
        assert_eq!(format_gib(9_019_431_321), "8.4 GiB (9019431321 bytes)");

        let empty = WelcomeOrderView::from_vec(&[]);
        assert_eq!(empty.status, "");
        assert!(!empty.secret_claimable);
        assert!(!empty.secret_key_claimed);
        assert_eq!(empty.quota_gb, 100);
        assert_eq!(empty.monthly_quota_bytes, 0);
        assert_eq!(empty.yearly_quota_bytes, 0);
        assert_eq!(empty.retry_after_secs, 0);

        #[cfg(feature = "ssr")]
        {
            let orig = WelcomeOrderView {
                status: "provisioned".into(),
                order_type: "subscription".into(),
                tenant_id: "cus_test_123".into(),
                bucket: "s3nomi-cus-test".into(),
                access_key: "AKIATEST1234567890AB".into(),
                secret_claimable: true,
                secret_key_claimed: false,
                endpoint_url: "https://s3.s3nomi.net".into(),
                quota_gb: 100,
                monthly_quota_bytes: 9_019_431_321,
                yearly_quota_bytes: 107_374_182_400,
                retry_after_secs: 23,
            };
            let encoded = orig.clone().into_vec();
            assert_eq!(encoded.len(), 12);
            assert_eq!(WelcomeOrderView::from_vec(&encoded), orig);
        }
    }

    #[test]
    fn welcome_backoff_shell_quoting_wire_claim_and_noscript_helpers_enforce_bounds_and_safety() {
        // 1. Client exponential backoff sums to exactly 60s across 7 steps and stops afterwards
        let client_total: u64 = (0..PENDING_POLL_BACKOFF_SECS.len())
            .map(|i| compute_poll_delay_secs("pending", i, 0, false).unwrap())
            .sum();
        assert_eq!(client_total, MAX_AUTO_POLL_ELAPSED_SECS);
        assert_eq!(
            compute_poll_delay_secs("pending", PENDING_POLL_BACKOFF_SECS.len(), 0, false),
            None
        );
        assert_eq!(compute_poll_delay_secs("provisioned", 0, 0, false), None);

        // 2. No-JS `<noscript>` backoff starts at 3s, respects `retry_after_secs`, and terminates at cap
        assert_eq!(compute_poll_delay_secs("pending", 0, 0, true), Some(3));
        assert_eq!(
            compute_poll_delay_secs("temporarily_unavailable", 0, 0, true),
            Some(5)
        );
        assert_eq!(
            compute_poll_delay_secs("rate_limited", 0, 27, false),
            Some(27)
        );
        assert_eq!(
            compute_poll_delay_secs("rate_limited", 0, 999, true),
            Some(60)
        );
        assert_eq!(
            build_noscript_refresh_content("cs_live_valid_1234567890", "pending", 0, 0).as_deref(),
            Some("3;url=/welcome?session_id=cs_live_valid_1234567890&poll=1")
        );
        assert_eq!(
            build_noscript_refresh_content(
                "cs_live_valid_1234567890",
                "pending",
                NOJS_POLL_BACKOFF_SECS.len(),
                0
            ),
            None
        );
        // Reject non-`cs_*` or injection strings in `build_noscript_refresh_content`
        assert_eq!(
            build_noscript_refresh_content("evt_not_a_session", "pending", 0, 0),
            None
        );
        assert_eq!(
            build_noscript_refresh_content("cs_bad\"onload=1", "pending", 0, 0),
            None
        );
        assert_eq!(parse_poll_attempt_param(None), 0);
        assert_eq!(parse_poll_attempt_param(Some("4")), 4);
        assert_eq!(parse_poll_attempt_param(Some("999")), 64);
        assert_eq!(parse_poll_attempt_param(Some("-1")), 0);

        // 3. `extract_retry_after_from_error_str` parses router-level 429 JSON error payloads
        assert_eq!(
            extract_retry_after_from_error_str(
                "error: {\"status\":\"rate_limited\",\"retry_after_secs\":19}"
            ),
            Some(19)
        );
        assert_eq!(
            extract_retry_after_from_error_str("503 Service Unavailable"),
            None
        );

        // 4. Shared POSIX single-quoting & `.env` / CLI builders quote all arguments including endpoint & bucket (`3.2.4`, `3.6`)
        let cli = build_aws_cli_quickstart_zeroizing(
            "AKIATEST1234567890AB",
            "SEC$KEY`id`!'\"\\\n0123",
            "https://s3.s3nomi.net",
            "bkt$1'test",
        );
        assert!(cli.contains("export AWS_SECRET_ACCESS_KEY='SEC$KEY`id`!'\\''\"\\0123'\n"));
        assert!(cli.contains("export S3NOMI_BUCKET='bkt$1'\\''test'\n"));
        assert!(cli.contains("sn-<16-char-base32>"));
        assert!(cli.contains("s3nomi-cli"));
        assert!(cli.contains("filename_encryption = standard"));
        assert!(cli.contains("--require-opaque-keys"));
        assert!(cli.contains("age-keygen -pq"));
        assert!(cli.contains("age1pq1..."));
        assert!(cli.contains("age -r age1pq1... -o backup.tar.enc backup.tar"));
        assert!(cli.contains(">= 20 random words"));
        assert!(cli.contains(">= 256-bit"));
        assert!(!cli.contains("age -pq"));
        assert!(
            !cli.lines()
                .any(|l| l.trim() == "age -p -o backup.tar.enc backup.tar"),
            "primary executable encryption command must use `age -r age1pq1...`, not uncommented `age -p`"
        );
        assert!(!cli.contains("s3nomi-cus-"));
        assert!(cli.contains(
            "aws --endpoint-url 'https://s3.s3nomi.net' s3 cp backup.tar.enc 's3://bkt$1'\\''test/backup.tar.enc'"
        ));
        let env_file = build_credentials_env_file_zeroizing(
            "AKIATEST1234567890AB",
            "SEC$KEY'1",
            "https://s3.s3nomi.net",
            "sn-a7k9m2p4q8r3t5v2",
            "cus_TenantSalt42",
        );
        assert!(env_file.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(env_file.contains("sn-<16-char-base32>"));
        assert!(env_file.contains("s3nomi-cli"));
        assert!(env_file.contains("filename_encryption = standard"));
        assert!(env_file.contains("--require-opaque-keys"));
        assert!(env_file.contains("export AWS_SECRET_ACCESS_KEY='SEC$KEY'\\''1'\n"));
        assert!(env_file.contains("export S3NOMI_BUCKET='sn-a7k9m2p4q8r3t5v2'\n"));
        assert!(!env_file.contains("s3nomi-cus-"));
        assert!(env_file.contains("export S3NOMI_TENANT_ID='cus_TenantSalt42'\n"));

        // 5. Wire claim parser covers 200 claimed, 410 gone, 409 conflict, 429 retry-after, and network failure
        let ok_wire = [
            "200",
            "claimed",
            "0",
            "subscription",
            "cus_Wire9",
            "s3nomi-wire9",
            "AKIAWIRE901234567890",
            "WIRE_SECRET_KEY_VALUE_0123456789ABCDEF01",
            "https://s3.s3nomi.net",
            "100",
            "9019431321",
            "107374182400",
        ]
        .join("\x1f");
        match parse_wire_claim_response_zeroizing("cs_wire_9", &ok_wire) {
            WireClaimOutcome::Claimed(c) => {
                assert_eq!(c.session_id, "cs_wire_9");
                assert_eq!(c.tenant_id, "cus_Wire9");
                assert_eq!(
                    c.secret_key.as_str(),
                    "WIRE_SECRET_KEY_VALUE_0123456789ABCDEF01"
                );
                assert_eq!(c.monthly_quota_bytes, 9_019_431_321);
            }
            other => panic!("expected Claimed, got {other:?}"),
        }
        assert_eq!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "410\x1falready_claimed\x1f0"),
            WireClaimOutcome::AlreadyClaimedOrExpired
        );
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "429\x1frate_limited\x1f14"),
            WireClaimOutcome::RetryableError(ref m) if m.contains("14 seconds") && m.contains("not burned")
        ));
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "503\x1fservice_unavailable\x1f0"),
            WireClaimOutcome::RetryableError(ref m) if m.contains("NOT burned")
        ));
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "0\x1fnetwork_error\x1f0"),
            WireClaimOutcome::RetryableError(_)
        ));

        #[cfg(feature = "ssr")]
        {
            let sample_head = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"/><!--HEAD--><title>T</title></head><body>ok</body></html>";
            let injected = inject_noscript_refresh_into_head_html(
                sample_head,
                "3;url=/welcome?session_id=cs_test_1234&poll=1",
            );
            let ns_pos = injected
                .find("<noscript><meta http-equiv=\"refresh\"")
                .unwrap();
            let marker_pos = injected.find("<!--HEAD-->").unwrap();
            assert!(
                ns_pos < marker_pos,
                "<noscript> refresh must be placed before <!--HEAD--> so leptos_meta cursor alignment is preserved"
            );
            assert!(
                injected.contains("content=\"3;url=/welcome?session_id=cs_test_1234&amp;poll=1\"")
            );
            // Malicious characters are rejected without mutating `<head>`
            assert_eq!(
                inject_noscript_refresh_into_head_html(sample_head, "3;url=\"<script>"),
                sample_head
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn home_pricing_mission_faq_and_not_found_ssr_render_expected_html_forms_and_metadata() {
        let legal = crate::legal::LegalConfig::default();

        // 0. Default Abridged (`/`, `/pricing`, `/mission`, `/faq`) renders plain-language copy,
        //    `<meta name="s3nomi-view-mode" content="simple">`, `<DetailLevelToggle />`, and `<InlineAdvancedSwitch />`.
        let (simple_home_st, simple_home_html) =
            render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(simple_home_st, axum::http::StatusCode::OK);
        assert!(simple_home_html.contains(
            "<title>s3nomi — post-quantum, immutable, zero-knowledge cloud storage</title>"
        ));
        assert!(simple_home_html.contains("name=\"s3nomi-view-mode\" content=\"simple\""));
        assert!(simple_home_html.contains("aria-pressed=\"false\""));
        assert!(!simple_home_html.contains("<pre"));
        assert!(simple_home_html.contains("href=\"/?view=advanced\""));

        let (simple_mission_st, simple_mission_html) =
            render_ssr_for_test("/mission", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(simple_mission_st, axum::http::StatusCode::OK);
        assert!(simple_mission_html.contains("<title>Mission — s3nomi</title>"));
        assert!(simple_mission_html.contains("href=\"/mission?view=advanced#today\""));
        assert!(simple_mission_html.contains("42-module"));
        assert!(simple_mission_html.contains("433"));
        assert!(simple_mission_html.contains("55"));
        assert!(!simple_mission_html.contains("413"));
        assert!(!simple_mission_html.contains("pureMultikernelOSLTS"));

        let (simple_faq_st, simple_faq_html) =
            render_ssr_for_test("/faq", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(simple_faq_st, axum::http::StatusCode::OK);
        assert!(simple_faq_html.contains("<title>FAQ — s3nomi</title>"));
        assert!(simple_faq_html.contains("href=\"/faq?view=advanced\""));
        assert!(!simple_faq_html.contains("rclone crypt"));

        // 1. Home (`/?view=advanced`)
        let (home_status, home_html) =
            render_ssr_for_test("/?view=advanced", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(home_status, axum::http::StatusCode::OK);
        assert!(home_html.contains(
            "<title>s3nomi — post-quantum, immutable, zero-knowledge S3 cloud storage</title>"
        ));
        assert_eq!(home_html.matches("name=\"description\"").count(), 1);
        assert!(home_html.contains("rel=\"canonical\""));
        assert!(home_html.contains("href=\"https://s3nomi.net/\""));
        assert!(home_html.contains("property=\"og:url\" content=\"https://s3nomi.net/\""));
        assert!(home_html.contains("action=\"/checkout\""));
        assert!(home_html.contains("export AWS_ACCESS_KEY_ID="));
        assert!(home_html.contains("export AWS_SECRET_ACCESS_KEY="));
        assert!(
            home_html.contains("export AWS_ENDPOINT_URL=&#39;https://s3.s3nomi.net&#39;")
                || home_html.contains("export AWS_ENDPOINT_URL='https://s3.s3nomi.net'")
        );
        assert!(
            home_html.contains("export AWS_DEFAULT_REGION=&#39;eu-north-1&#39;")
                || home_html.contains("export AWS_DEFAULT_REGION='eu-north-1'")
        );
        assert!(home_html.contains("export S3NOMI_BUCKET="));
        assert_eq!(
            home_html.matches("aws --endpoint-url ").count(),
            3,
            "all 3 AWS CLI invocations in HOME_CLI_SNIPPET must pass explicit --endpoint-url for AWS CLI < 2.13 compatibility"
        );
        assert!(home_html.contains("  --versioning-configuration Status=Enabled"));
        assert!(!home_html.contains("YOUR-ENDPOINT"));
        assert!(!home_html.contains("my-bucket"));
        assert!(!home_html.contains("s3nomi-cus-"));
        assert!(home_html.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(
            home_html.contains("sn-&lt;16-char-base32&gt;")
                || home_html.contains("sn-<16-char-base32>")
        );
        assert!(home_html.contains("https://s3.s3nomi.net/{bucket}/{key}"));
        assert!(!home_html.contains("https://{bucket}.s3.s3nomi.net"));
        assert!(home_html.contains("s3nomi-cli"));
        assert!(!home_html.contains("open-share"));
        assert!(!home_html.contains("s3nomi.link"));
        assert!(home_html.contains("audit-web"));
        assert!(home_html.contains("SIV"));
        assert!(home_html.contains("rclone crypt"));
        assert!(home_html.contains("filename_encryption = standard"));
        assert!(home_html.contains("--require-opaque-keys"));
        assert!(home_html.contains("force_path_style"));
        assert!(home_html.contains("href=\"/download?view=advanced\""));
        assert!(home_html.contains("https://app.s3nomi.net"));
        assert!(home_html.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(home_html.contains("id=\"main\""));
        assert!(home_html.contains("id=\"how\""));
        assert!(home_html.contains("class=\"cards feature-cards\""));
        assert!(home_html.contains("MIT OR Apache-2.0"));
        assert!(home_html.contains("auditable for a fee under an NDA"));
        assert!(!home_html.contains("Code Vault"));
        assert!(!home_html.contains("DRM"));
        assert!(!home_html.contains("2,000"));

        // 2. Pricing (`/pricing?view=advanced`, `?error=1&ref=...`, malicious `ref` filtering, and `?topup_error=invalid_key`)
        let (pr_status, pr_html) = render_ssr_for_test(
            "/pricing?view=advanced",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(pr_status, axum::http::StatusCode::OK);
        assert!(pr_html.contains("<title>Pricing — s3nomi</title>"));
        assert_eq!(pr_html.matches("name=\"description\"").count(), 1);
        assert!(pr_html.contains("href=\"https://s3nomi.net/pricing\""));
        assert!(pr_html.contains("action=\"/checkout\""));
        assert!(pr_html.contains("action=\"/checkout/topup\""));
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(!pr_html.contains("pricing-shared-features"));
        assert!(!pr_html.contains("Included with every plan"));
        assert!(pr_html.contains("class=\"fine pricing-gib-note\""));
        assert!(pr_html.contains("1,073,741,824 bytes"));
        assert!(!pr_html.contains("s3nomi-cus-"));
        assert!(!pr_html.contains("Code Vault"));
        assert!(!pr_html.contains("DRM"));
        assert!(!pr_html.contains("2,000"));

        let (_, pr_err_html) = render_ssr_for_test(
            "/pricing?error=1&ref=a1b2c3d4",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(pr_err_html.contains("role=\"alert\""));
        assert!(pr_err_html.contains("<code>a1b2c3d4</code>"));
        assert!(pr_err_html.contains("mailto:info@s3nomi.net"));
        // Query parameters must never pollute canonical or OpenGraph URLs
        assert!(pr_err_html.contains("property=\"og:url\" content=\"https://s3nomi.net/pricing\""));

        let (_, pr_xss_ref_html) = render_ssr_for_test(
            "/pricing?error=1&ref=%3Cscript%3Ealert(1)%3C/script%3E",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!pr_xss_ref_html.contains("alert(1)"));
        assert!(!pr_xss_ref_html.contains("quote reference"));

        let (_, pr_topup_err_html) = render_ssr_for_test(
            "/pricing?topup_error=invalid_key",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(pr_topup_err_html.contains("valid, active S3 Access Key ID"));

        // 3. Mission (`/mission?view=advanced`) and FAQ (`/faq?view=advanced`)
        let (mission_status, mission_html) = render_ssr_for_test(
            "/mission?view=advanced",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(mission_status, axum::http::StatusCode::OK);
        assert!(mission_html.contains("<title>Mission — s3nomi</title>"));
        assert!(mission_html.contains("href=\"https://s3nomi.net/mission\""));
        assert!(mission_html.contains("bigger_picture"));
        assert!(mission_html.contains("af03080"));
        assert!(mission_html.contains("42 Lean modules"));
        assert!(mission_html.contains("156,726"));
        assert!(mission_html.contains("16,112"));
        assert!(mission_html.contains("433 headline theorems"));
        assert!(mission_html.contains("propext"));
        assert!(mission_html.contains("Classical.choice"));
        assert!(mission_html.contains("Quot.sound"));
        assert!(mission_html.contains("pureMultikernelOSLTS"));
        assert!(mission_html.contains("multikernelLTS"));
        assert!(mission_html.contains("CarrelVerifiedCache"));
        assert!(mission_html.contains("55-point"));
        assert!(mission_html.contains("ant-protocol v6.0.0"));
        assert!(mission_html.contains("ant-node v0.24.0"));
        assert!(mission_html.contains("seL4-17.0.0"));
        assert!(mission_html.contains("Microkit 2.4.0"));
        assert!(mission_html.contains("vest_lib v0.2.4"));
        assert!(mission_html.contains("rust-sel4 v6.0.0"));
        assert!(!mission_html.contains("314b1aa"));
        assert!(!mission_html.contains("13,772"));
        assert!(!mission_html.contains("413 headline"));
        assert!(!mission_html.contains("124,319"));
        assert!(!mission_html.contains("5-cone"));
        assert!(!mission_html.contains("closed items"));
        assert!(!mission_html.contains("4.14"));
        assert!(!mission_html.contains("4.15"));
        assert!(!mission_html.contains("ant-node v0.22.0"));
        assert!(!mission_html.contains("37-point"));
        assert!(mission_html.contains("id=\"today\""));
        assert!(mission_html.contains("id=\"funding\""));
        assert!(!mission_html.contains("kcWord"));
        assert!(mission_html.contains("Layers 4–6"));
        assert!(
            mission_html
                .contains("<code dir=\"ltr\">0</code> lines of production Rust/C node code")
        );
        assert!(mission_html.matches("Qualification:").count() >= 3);
        assert!(!mission_html.contains("8,563"));
        assert!(!mission_html.contains("215 headline"));
        assert!(!mission_html.contains("11-step"));
        assert!(!mission_html.contains("only Layers 1 and 2 exist today"));
        assert!(!mission_html.contains("2.46–2.49"));
        assert!(!mission_html.contains("consumed-payment anti-replay ring"));
        assert!(!mission_html.contains("5 MiB to 512 KiB"));
        assert!(mission_html.contains("MIT OR Apache-2.0"));
        assert!(mission_html.contains("auditable for a fee under an NDA"));
        assert!(
            mission_html.contains(
                "Growing the Autonomi network, open-source client &amp; NDA server audits"
            )
        );
        assert!(!mission_html.contains("Code Vault"));
        assert!(!mission_html.contains("DRM"));
        assert!(!mission_html.contains("2,000"));

        let (faq_status, faq_html) =
            render_ssr_for_test("/faq?view=advanced", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(faq_status, axum::http::StatusCode::OK);
        assert!(faq_html.contains("<title>FAQ — s3nomi</title>"));
        assert!(faq_html.contains("href=\"https://s3nomi.net/faq\""));
        assert!(faq_html.contains("Frequently asked questions"));
        assert!(faq_html.contains("up to 240s default wait"));
        assert!(faq_html.contains("clones its DataMap at only the 32 KiB metadata floor"));
        assert!(faq_html.contains("MIT OR Apache-2.0"));
        assert!(faq_html.contains("auditable for a fee under an NDA"));
        assert!(!faq_html.contains("s3nomi-cus-"));
        assert!(faq_html.contains("https://s3.s3nomi.net/{bucket}/{key}"));
        assert!(!faq_html.contains("https://{bucket}.s3.s3nomi.net"));
        assert!(
            faq_html.contains("sn-&lt;16-char-base32&gt;")
                || faq_html.contains("sn-<16-char-base32>")
        );
        assert!(faq_html.contains("s3nomi-cli"));
        assert!(!faq_html.contains("open-share"));
        assert!(!faq_html.contains("s3nomi.link"));
        assert!(!faq_html.contains("/_s3nomi/shares"));
        assert!(faq_html.contains("audit-web"));
        assert!(faq_html.contains("SIV"));
        assert!(faq_html.contains("rclone crypt"));
        assert!(faq_html.contains("filename_encryption = standard"));
        assert!(faq_html.contains("--require-opaque-keys"));
        assert!(!faq_html.contains("Code Vault"));
        assert!(!faq_html.contains("DRM"));
        assert!(!faq_html.contains("2,000"));

        // 6.5 negative & positive assertions across `/`, `/pricing`, `/mission`, and `/faq`
        for (route, html) in [
            ("/", &home_html),
            ("/pricing", &pr_html),
            ("/mission", &mission_html),
            ("/faq", &faq_html),
        ] {
            assert!(!html.contains("$89"), "{route} must not mention $89");
            assert!(!html.contains("$7.42"), "{route} must not mention $7.42");
            assert!(
                !html.contains("14-keyspace"),
                "{route} must not mention 14-keyspace"
            );
            assert!(
                !html.contains("425 unit tests"),
                "{route} must not mention 425 unit tests"
            );
            assert!(
                !html.contains("146 file types"),
                "{route} must not mention 146 file types"
            );
            assert!(
                !html.contains("146 plaintext"),
                "{route} must not mention 146 plaintext"
            );
            assert!(
                !html.contains("146-format"),
                "{route} must not mention 146-format"
            );
            assert!(
                !html.contains("K7M4P-9R2WT"),
                "{route} must not contain stale K7M4P-9R2WT"
            );
            assert!(
                !html.contains("10-character"),
                "{route} must not contain stale 10-character"
            );
        }

        // Home (`/`) 6.5 positive assertions
        assert!(home_html.contains("$100/year"));
        assert!(home_html.contains("~$8.33/month, billed annually — zero automatic overage fees."));
        assert!(home_html.contains("64 KiB"));
        assert!(home_html.contains("Q32.32"));
        assert!(home_html.contains("151"));
        assert!(home_html.contains("/run/s3nomi-fastspool"));
        assert!(home_html.contains("15m–6h"));
        assert!(home_html.contains("100% zero-email"));
        assert!(home_html.contains("pr1:"));
        assert!(!home_html.contains("em2:"));
        assert!(home_html.contains("3-way keyless onboarding"));
        assert!(home_html.contains("SLOT4-SAS4-PIN4"));
        assert!(home_html.contains("K7M4-9R2W-T8X3"));
        assert!(home_html.contains("X-Wing"));
        assert!(home_html.contains("3 local vault postures"));
        assert!(home_html.contains("OS Keychain"));
        assert!(home_html.contains("&lt; 1.2 MiB") || home_html.contains("< 1.2 MiB"));
        assert!(home_html.contains("QUIC"));
        assert!(home_html.contains("WebRTC Direct"));
        assert!(!home_html.contains("/s/&lt;share_id&gt;") && !home_html.contains("/s/<share_id>"));
        assert!(!home_html.contains("S3S\\x01"));
        assert!(home_html.contains(".s3nomi-manifest.v3"));
        assert!(home_html.contains("S3G\\x01"));
        assert!(home_html.contains("Grandparent Preset"));
        assert!(home_html.contains("Ed25519"));
        assert!(home_html.contains("ML-DSA-65"));
        // 6.12 Home positive assertions
        assert!(home_html.contains("X25519 + ML-KEM-768"));
        assert!(home_html.contains("FIPS 203"));
        assert!(home_html.contains("FIPS 204"));
        assert!(home_html.contains("100% offline"));
        assert!(home_html.contains("age-keygen -pq"));
        assert!(home_html.contains("age1pq1..."));
        assert!(home_html.contains("age -r age1pq1... -o backup.tar.enc backup.tar"));
        assert!(home_html.contains("20 random words"));
        assert!(home_html.contains("256-bit"));
        assert!(!home_html.contains("pairing, ("));
        assert!(!home_html.contains("age -pq"));
        assert!(
            !HOME_CLI_SNIPPET
                .lines()
                .any(|l| l.trim() == "age -p -o backup.tar.enc backup.tar")
        );

        // Pricing (`/pricing`) positive assertions (shared feature card removed across desktop & mobile)
        assert!(pr_html.contains("$100/year"));
        assert!(!pr_html.contains("pricing-shared-features"));
        assert!(!pr_html.contains("Included with every plan"));
        assert!(pr_html.contains("class=\"fine pricing-gib-note\""));
        assert!(pr_html.contains("1,073,741,824 bytes"));
        assert!(pr_html.contains("stores zero customer email addresses"));
        assert!(pr_html.contains("pr1:"));
        assert!(!pr_html.contains("em2:"));
        assert_eq!(
            pr_html.matches("Renews yearly; cancel any time.").count(),
            1
        );
        assert_eq!(pr_html.matches("Does not auto-renew.").count(), 2);

        // Mission (`/mission`) concise positive assertions
        assert!(mission_html.contains("8.4 GiB/month"));
        assert!(mission_html.contains("100 GiB/year"));
        assert!(mission_html.contains("age1pq1"));
        assert!(!mission_html.contains("em2:"));
        assert!(mission_html.contains("pr1:"));
        assert!(mission_html.contains("Vault Key"));
        assert!(mission_html.contains("Shamir 2-of-3"));
        assert!(mission_html.contains("X25519 + ML-KEM-768"));
        assert!(mission_html.contains("ML-DSA-65"));
        assert!(mission_html.contains("WebPKI"));
        assert!(mission_html.contains("Arbitrum"));
        assert!(mission_html.contains("BYO-CSE"));
        assert!(mission_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!mission_html.contains("age -pq"));

        // FAQ (`/faq`) 6.5 positive assertions
        assert!(faq_html.contains("$100/year"));
        assert!(faq_html.contains("/run/s3nomi-fastspool"));
        assert!(faq_html.contains("15m–6h"));
        assert!(faq_html.contains("64 KiB"));
        assert!(faq_html.contains("Q32.32"));
        assert!(faq_html.contains("151"));
        assert!(faq_html.contains("age1pq1"));
        assert!(faq_html.contains("never requires or stores email addresses on s3nomi servers"));
        assert!(faq_html.contains("Stripe Hosted Checkout"));
        assert!(!faq_html.contains("em2:"));
        assert!(faq_html.contains("pr1:"));
        assert!(faq_html.contains("3-way keyless onboarding"));
        assert!(faq_html.contains("SLOT4-SAS4-PIN4"));
        assert!(faq_html.contains("K7M4-9R2W-T8X3"));
        assert!(faq_html.contains("3 local vault postures"));
        assert!(faq_html.contains("OS Keychain"));
        assert!(faq_html.contains("S3G\\x01"));
        assert!(faq_html.contains("Grandparent Preset"));
        assert!(faq_html.contains("Fridge Safety Card"));
        assert!(faq_html.contains(".s3nomi-manifest.v3"));
        assert!(!faq_html.contains("s3nomi.link"));
        assert!(!faq_html.contains("sealed_issuer_box"));
        assert!(!faq_html.contains("app.s3nomi.net/s/"));
        // 6.12 FAQ positive assertions
        assert!(faq_html.contains("X25519 + ML-KEM-768"));
        assert!(faq_html.contains("FIPS 203"));
        assert!(faq_html.contains("ML-DSA-65"));
        assert!(faq_html.contains("FIPS 204"));
        assert!(faq_html.contains("100% offline"));
        assert!(faq_html.contains("age-keygen -pq"));
        assert!(faq_html.contains("20 random Diceware/EFF words"));
        assert!(faq_html.contains("256 bits of entropy"));
        assert!(faq_html.contains("WebPKI"));
        assert!(faq_html.contains("X.509"));
        assert!(faq_html.contains("X25519MLKEM768"));
        assert!(faq_html.contains("Arbitrum"));
        assert!(faq_html.contains("secp256k1"));
        assert!(faq_html.contains("BYO-CSE"));
        assert!(faq_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!faq_html.contains("age -pq"));

        // 4. Custom `S3NOMI_WEB_APP_URL` (`https://vault.s3nomi.net`) propagates into `/mission` and `/faq`
        //    Web-Vault `audit-web` notices without leaking hardcoded `https://app.s3nomi.net` (`6.12`).
        let custom_rel = crate::download::AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            ..Default::default()
        };
        for simple_custom_path in ["/mission", "/faq"] {
            let (sc_st, sc_html) = render_ssr_for_test_with_release(
                simple_custom_path,
                legal.clone(),
                custom_rel.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(sc_st, axum::http::StatusCode::OK);
            assert!(
                !sc_html.contains("https://app.s3nomi.net"),
                "{simple_custom_path} must not leak hardcoded https://app.s3nomi.net under custom S3NOMI_WEB_APP_URL"
            );
        }
        for custom_path in ["/mission?view=advanced", "/faq?view=advanced"] {
            let (cst_status, cst_html) = render_ssr_for_test_with_release(
                custom_path,
                legal.clone(),
                custom_rel.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(cst_status, axum::http::StatusCode::OK);
            assert!(
                cst_html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"),
                "{custom_path} must render custom S3NOMI_WEB_APP_URL in audit-web notice"
            );
            assert!(
                !cst_html.contains("https://app.s3nomi.net"),
                "{custom_path} must not leak hardcoded https://app.s3nomi.net under custom S3NOMI_WEB_APP_URL"
            );
        }

        // 5. Fallback `NotFound` (`404`) sets HTTP 404 + `noindex, nofollow` and omits canonical/og:url
        let (nf_status, nf_html) =
            render_ssr_for_test("/nonexistent-route-check", legal, "https://s3nomi.net").await;
        assert_eq!(nf_status, axum::http::StatusCode::NOT_FOUND);
        assert!(nf_html.contains("<title>Page not found — s3nomi</title>"));
        assert!(nf_html.contains("Page not found"));
        assert!(nf_html.contains("name=\"robots\" content=\"noindex, nofollow\""));
        assert!(!nf_html.contains("rel=\"canonical\""));
        assert!(!nf_html.contains("property=\"og:url\""));
    }

    #[test]
    fn wire_rotate_parser_handles_success_and_all_error_modes_zeroizing_secrets() {
        let ok_raw = [
            "200",
            "rotated",
            "0",
            "cus_RotWire42",
            "s3nomi-cus-rotwire",
            "AKIAOLD0000000000001",
            "AKIANEW9999999999999",
            "ROTATED_WIRE_SECRET_0123456789ABCDEF0123",
            "https://s3.s3nomi.net",
            "9019431321",
            "107374182400",
        ]
        .join("\x1f");
        match parse_wire_rotate_response_zeroizing(&ok_raw) {
            WireRotateOutcome::Rotated(c) => {
                assert_eq!(c.tenant_id, "cus_RotWire42");
                assert_eq!(c.old_access_key, "AKIAOLD0000000000001");
                assert_eq!(c.access_key, "AKIANEW9999999999999");
                assert_eq!(
                    c.secret_key.as_str(),
                    "ROTATED_WIRE_SECRET_0123456789ABCDEF0123"
                );
            }
            other => panic!("expected Rotated, got {other:?}"),
        }
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("400\x1fconfirm_required\x1f0"),
            WireRotateOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("confirmation box")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("401\x1finvalid_credentials\x1f0"),
            WireRotateOutcome::ActionError {
                message: ref m,
                creds_invalid: true,
            } if m.contains("NOT revoked")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("403\x1finactive_account\x1f0"),
            WireRotateOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("inactive or expired")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("429\x1frate_limited\x1f22"),
            WireRotateOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("22 seconds") && m.contains("NOT revoked")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("503\x1fservice_unavailable\x1f0"),
            WireRotateOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("temporarily unavailable") && m.contains("NOT revoked")
        ));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_faq_render_billing_portal_key_rotation_zero_email_notices_and_error_banners()
     {
        let legal = crate::legal::LegalConfig::default();
        let rel_with_portal = crate::download::AppReleaseConfig {
            stripe_portal_login_url: Some(
                "https://billing.stripe.com/p/login/live_s3nomi_portal".into(),
            ),
            ..Default::default()
        };

        // 1. `/pricing` renders `#manage-account`, `#manage-billing`, `#rotate-keys`,
        //    content-hashed `/pkg/s3nomi_site.css?v=`, explicit zero-email key-recovery notices,
        //    ZERO email-login / signup-email recovery links, and ZERO `role="alert"` banners!
        let (status, pr_html) = render_ssr_for_test_with_release(
            "/pricing",
            legal.clone(),
            rel_with_portal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("/pkg/s3nomi_site.css?v="));
        assert!(pr_html.contains("id=\"manage-account\""));
        assert!(pr_html.contains("id=\"manage-billing\""));
        assert!(pr_html.contains("id=\"rotate-keys\""));
        assert!(pr_html.contains("action=\"/billing-portal\""));
        assert!(pr_html.contains("action=\"/account/rotate-key\""));
        assert!(pr_html.contains("name=\"confirm_rotate\""));
        assert!(pr_html.contains("name=\"format\" value=\"html\""));
        assert!(pr_html.contains("name=\"format\" value=\"env\""));
        assert!(pr_html.contains(
            "name=\"s3nomi-portal-login-url\" content=\"https://billing.stripe.com/p/login/live_s3nomi_portal\""
        ));
        assert!(!pr_html.contains("href=\"https://billing.stripe.com/p/login/"));
        assert!(!pr_html.contains("Sign in by billing email"));
        assert!(!pr_html.contains("from the billing email"));
        assert!(!pr_html.contains("from your verified Stripe checkout email"));
        assert!(pr_html.contains("stores zero customer email addresses"));

        // 2. Error query states on `/pricing` render clear, non-destructive `role="alert"` guidance
        for (uri, expected_snippet) in [
            (
                "/pricing?billing_error=invalid_credentials",
                "Both your active",
            ),
            (
                "/pricing?billing_error=inactive_account",
                "Check Account Status &amp; Notices",
            ),
            (
                "/pricing?billing_error=no_stripe_customer",
                "No hosted Stripe customer record",
            ),
            (
                "/pricing?billing_error=unavailable&ref=deadbeef",
                "<code>deadbeef</code>",
            ),
            (
                "/pricing?rotate_error=confirm_required",
                "revocation confirmation box",
            ),
            ("/pricing?rotate_error=invalid_credentials", "NOT revoked"),
            (
                "/pricing?rotate_error=inactive_account",
                "inactive or expired",
            ),
            (
                "/pricing?rotate_error=rate_limited",
                "300-second per-account cooldown",
            ),
            (
                "/pricing?billing_error=rate_limited",
                "Too many Billing Portal attempts",
            ),
            (
                "/pricing?rotate_error=unavailable&ref=cafe1234",
                "<code>cafe1234</code>",
            ),
        ] {
            let (_, err_html) = render_ssr_for_test_with_release(
                uri,
                legal.clone(),
                rel_with_portal.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert!(err_html.contains("role=\"alert\""), "uri={uri}");
            assert!(
                err_html.contains(expected_snippet),
                "uri={uri} missing snippet {expected_snippet:?}"
            );
            assert!(
                !err_html.contains("Stripe Billing Portal email link")
                    && !err_html.contains("checkout email"),
                "uri={uri} must not promise checkout-email recovery"
            );
        }

        // 3. `/faq` renders `#manage-billing` and `#rotate-keys` linking to `/pricing` with zero email-recovery claims
        let (_, faq_html) =
            render_ssr_for_test_with_release("/faq", legal, rel_with_portal, "https://s3nomi.net")
                .await;
        assert!(faq_html.contains("id=\"manage-billing\""));
        assert!(faq_html.contains("id=\"rotate-keys\""));
        assert!(faq_html.contains("href=\"/pricing#topup\""));
        assert!(faq_html.contains("href=\"/pricing#manage-billing\""));
        assert!(faq_html.contains("href=\"/pricing#rotate-keys\""));
        assert!(!faq_html.contains("href=\"https://billing.stripe.com/p/login/"));
        assert!(!faq_html.contains("via your checkout email"));
        assert!(!faq_html.contains("email-verified key rotation"));
        assert!(faq_html.contains("stores zero customer email addresses"));
    }

    #[test]
    fn topup_prefill_and_input_helpers_normalize_case_clamp_quantity_and_reject_xss() {
        assert_eq!(
            sanitize_prefill_access_key("  akia1234567890abcdef  "),
            "AKIA1234567890ABCDEF"
        );
        assert_eq!(
            sanitize_prefill_access_key("\"><script>alert(1)</script>"),
            ""
        );
        assert_eq!(sanitize_prefill_access_key("AKIA_WITH_UNDERSCORE"), "");
        assert_eq!(
            sanitize_prefill_access_key(&"A".repeat(37)),
            "",
            "overlong access key prefill must be rejected"
        );
        assert_eq!(
            normalize_topup_access_key_input(" akia 1234\n567890abcdef "),
            "AKIA1234567890ABCDEF"
        );
        assert_eq!(parse_prefill_topup_quantity(None), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("0")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("11")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("abc")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("5")), 5);
        assert_eq!(parse_prefill_topup_quantity(Some("10")), 10);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_renders_topup_anchor_quantity_packs_prefill_and_distinct_error_alerts() {
        let legal = crate::legal::LegalConfig::default();

        // 1. Clean `/pricing` renders `#topup`, 1..=10 quantity selector, case-insensitive AKIA pattern,
        //    128-char optional secret input, and progressive-enhanced aria attributes.
        let (_, base_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert!(base_html.contains("id=\"topup\""));
        assert!(base_html.contains("id=\"topup-quantity\""));
        assert!(base_html.contains("name=\"quantity\""));
        assert!(base_html.contains("1 pack — +10 GiB ($10)"));
        assert!(base_html.contains("5 packs — +50 GiB ($50)"));
        assert!(base_html.contains("10 packs — +100 GiB ($100)"));
        assert!(base_html.contains("Add 10 GiB top-up — $10"));
        assert!(base_html.contains("pattern=\"[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}\""));
        assert!(base_html.contains("maxlength=\"128\""));
        assert!(base_html.contains("aria-busy=\"false\""));

        // 2. Top-up error alerts render strictly INSIDE `#topup` (never above the $100 Annual Plan card!)
        //    and preserve sanitized uppercase `ak` + selected `qty` while stripping XSS payloads.
        for (uri, expected_snippet) in [
            (
                "/pricing?topup_error=invalid_key&ak=akia1234567890abcdef&qty=5",
                "valid, active S3 Access Key ID",
            ),
            (
                "/pricing?topup_error=secret_mismatch&ak=akia1234567890abcdef&qty=3",
                "did not match",
            ),
            (
                "/pricing?topup_error=expired_subscription&ak=AKIA1234567890ABCDEF",
                "annual subscription has expired",
            ),
            (
                "/pricing?topup_error=deactivated_key&ak=AKIA1234567890ABCDEF",
                "revoked or rotated",
            ),
            (
                "/pricing?topup_error=inactive_account&ak=AKIA1234567890ABCDEF",
                "Manage Subscription &amp; Billing",
            ),
            (
                "/pricing?topup_error=invalid_quantity&ak=AKIA1234567890ABCDEF",
                "between 1 (+10 GiB) and 10 (+100 GiB)",
            ),
            (
                "/pricing?topup_error=unavailable&ref=ab12cd34&ak=AKIA1234567890ABCDEF&qty=4",
                "<code>ab12cd34</code>",
            ),
        ] {
            let (_, html) = render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            let topup_idx = html.find("id=\"topup\"").expect("id=topup present");
            let alert_idx = html.find("role=\"alert\"").expect("role=alert present");
            let form_idx = html
                .find("action=\"/checkout/topup\"")
                .expect("topup form present");
            assert!(
                alert_idx > topup_idx && alert_idx < form_idx,
                "uri={uri}: top-up alert must render inside #topup card above the top-up form"
            );
            assert!(
                html.contains(expected_snippet),
                "uri={uri} missing snippet {expected_snippet:?}"
            );
            assert!(
                html.contains("value=\"AKIA1234567890ABCDEF\""),
                "uri={uri} must preserve normalized uppercase AKIA prefill"
            );
        }

        // Verify `qty=5` updates SSR button label to `Add 50 GiB top-up — $50` and XSS `ak` is dropped
        let (_, qty5_html) = render_ssr_for_test(
            "/pricing?topup_error=secret_mismatch&ak=%22%3E%3Cscript%3Eevil()%3C/script%3E&qty=5",
            legal,
            "https://s3nomi.net",
        )
        .await;
        assert!(qty5_html.contains("Add 50 GiB top-up — $50"));
        assert!(!qty5_html.contains("evil()"));
    }

    fn srgb_channel_to_linear(c: u8) -> f64 {
        let v = (c as f64) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }

    fn wcag_relative_luminance(hex: &str) -> f64 {
        let h = hex.trim().strip_prefix('#').expect("6-digit #hex color");
        assert_eq!(h.len(), 6, "expected 6-digit hex color, got {hex}");
        let r = u8::from_str_radix(&h[0..2], 16).expect("red hex");
        let g = u8::from_str_radix(&h[2..4], 16).expect("green hex");
        let b = u8::from_str_radix(&h[4..6], 16).expect("blue hex");
        0.2126 * srgb_channel_to_linear(r)
            + 0.7152 * srgb_channel_to_linear(g)
            + 0.0722 * srgb_channel_to_linear(b)
    }

    fn wcag_contrast_ratio(fg_hex: &str, bg_hex: &str) -> f64 {
        let l1 = wcag_relative_luminance(fg_hex);
        let l2 = wcag_relative_luminance(bg_hex);
        let (bright, dark) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (bright + 0.05) / (dark + 0.05)
    }

    fn extract_css_hex_tokens(block: &str) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        for raw_line in block.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("--")
                && let Some((name, val_part)) = rest.split_once(':')
            {
                let val = val_part.trim().trim_end_matches(';').trim();
                if val.starts_with('#') && val.len() == 7 {
                    map.insert(name.trim().to_string(), val.to_string());
                }
            }
        }
        map
    }

    fn extract_all_hex_colors(text: &str) -> Vec<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i + 7 <= bytes.len() {
            if bytes[i] == b'#' && bytes[i + 1..i + 7].iter().all(|b| b.is_ascii_hexdigit()) {
                let next_is_hex = bytes.get(i + 7).is_some_and(|b| b.is_ascii_hexdigit());
                if !next_is_hex {
                    out.push(text[i..i + 7].to_string());
                    i += 7;
                    continue;
                }
            }
            i += 1;
        }
        out
    }

    #[test]
    fn wcag_2_1_aaa_and_ui_contrast_tokens_mobile_table_and_320px_reflow_regression() {
        let css = include_str!("../style/main.css");
        let favicon = include_str!("../public/favicon.svg");

        let (light_section, dark_and_rest) = css
            .split_once("@media (prefers-color-scheme: dark)")
            .expect("dark mode @media block in style/main.css");
        let dark_root_end = dark_and_rest.find("\n}\n").expect("end of dark @media");
        let dark_section = &dark_and_rest[..dark_root_end];

        let light = extract_css_hex_tokens(light_section);
        let dark = extract_css_hex_tokens(dark_section);

        let (_, light_glow_after) = light_section
            .split_once("--hero-glow:")
            .expect("light --hero-glow");
        let (light_glow_val, _) = light_glow_after.split_once(';').unwrap();
        let light_glow_stops = extract_all_hex_colors(light_glow_val);
        assert_eq!(light_glow_stops.len(), 2, "expected 2 light hero stops");

        let (_, dark_glow_after) = dark_section
            .split_once("--hero-glow:")
            .expect("dark --hero-glow");
        let (dark_glow_val, _) = dark_glow_after.split_once(';').unwrap();
        let dark_glow_stops = extract_all_hex_colors(dark_glow_val);
        assert_eq!(dark_glow_stops.len(), 2, "expected 2 dark hero stops");

        for (mode_name, p, glow_stops) in [
            ("light", &light, &light_glow_stops),
            ("dark", &dark, &dark_glow_stops),
        ] {
            let mut bgs: Vec<(&str, &str)> = vec![
                ("bg", p.get("bg").expect("bg")),
                ("surface", p.get("surface").expect("surface")),
                ("surface-2", p.get("surface-2").expect("surface-2")),
            ];
            for (idx, stop) in glow_stops.iter().enumerate() {
                bgs.push((
                    if idx == 0 {
                        "hero-stop-1"
                    } else {
                        "hero-stop-2"
                    },
                    stop,
                ));
            }

            // 1. Every body, muted, link, and inline accent text pair MUST achieve >= 7.0:1 (WCAG AAA)
            for fg_key in ["text", "muted", "link", "accent"] {
                let fg = p
                    .get(fg_key)
                    .unwrap_or_else(|| panic!("missing --{fg_key}"));
                for &(bg_name, bg) in &bgs {
                    let cr = wcag_contrast_ratio(fg, bg);
                    assert!(
                        cr >= 7.0,
                        "[{mode_name}] --{fg_key} ({fg}) on {bg_name} ({bg}) = {cr:.2}:1 < 7.0:1 WCAG AAA"
                    );
                }
            }

            // 2. Primary button / skip-link foreground on `--accent` and `--accent-hover` MUST achieve >= 7.0:1
            let on_accent = p.get("on-accent").expect("on-accent");
            for acc_key in ["accent", "accent-hover"] {
                let acc = p.get(acc_key).expect(acc_key);
                let cr = wcag_contrast_ratio(on_accent, acc);
                assert!(
                    cr >= 7.0,
                    "[{mode_name}] --on-accent ({on_accent}) on --{acc_key} ({acc}) = {cr:.2}:1 < 7.0:1 WCAG AAA"
                );
            }

            // 3. Alert text & links on `--warn-bg` and `.alert code` on `--surface-2` MUST achieve >= 7.0:1
            let warn_bg = p.get("warn-bg").expect("warn-bg");
            let warn_text = p.get("warn-text").expect("warn-text");
            let link = p.get("link").expect("link");
            let surface_2 = p.get("surface-2").expect("surface-2");
            assert!(wcag_contrast_ratio(warn_text, warn_bg) >= 7.0);
            assert!(wcag_contrast_ratio(link, warn_bg) >= 7.0);
            assert!(wcag_contrast_ratio(warn_text, surface_2) >= 7.0);

            // 4. Interactive `--ui-border` (`.text-input` & `.btn-ghost`) MUST achieve >= 4.5:1 (exceeding WCAG 1.4.11 3.0:1)
            let ui_border = p.get("ui-border").expect("missing --ui-border token");
            for &(bg_name, bg) in &bgs {
                let cr = wcag_contrast_ratio(ui_border, bg);
                assert!(
                    cr >= 4.5,
                    "[{mode_name}] --ui-border ({ui_border}) on {bg_name} ({bg}) = {cr:.2}:1 < 4.5:1 UI target"
                );
            }

            // 5. `:focus-visible` (`--focus`) and brand snake-tongue (`--snake-tongue` on `--accent`) MUST achieve >= 4.5:1
            let focus = p.get("focus").expect("focus");
            for &(bg_name, bg) in &bgs {
                let cr = wcag_contrast_ratio(focus, bg);
                assert!(
                    cr >= 4.5,
                    "[{mode_name}] --focus ({focus}) on {bg_name} ({bg}) = {cr:.2}:1 < 4.5:1"
                );
            }
            assert!(wcag_contrast_ratio(focus, warn_bg) >= 4.5);

            let tongue = p.get("snake-tongue").expect("snake-tongue");
            let accent = p.get("accent").expect("accent");
            let tongue_cr = wcag_contrast_ratio(tongue, accent);
            assert!(
                tongue_cr >= 4.5,
                "[{mode_name}] --snake-tongue ({tongue}) on --accent ({accent}) = {tongue_cr:.2}:1 < 4.5:1"
            );
        }

        // 6. `<pre>` code block & `public/favicon.svg` light + dark strokes meet contrast targets
        assert!(wcag_contrast_ratio("#e6edf3", "#10161d") >= 7.0);
        assert!(favicon.contains("fill=\"#065249\"") && favicon.contains("stroke=\"#ff9ec0\""));
        assert!(favicon.contains(".bg{fill:#5fd6c4}.tongue{stroke:#9e0b41}.body{stroke:#04201b}"));
        assert!(wcag_contrast_ratio("#ff9ec0", "#065249") >= 4.5);
        assert!(wcag_contrast_ratio("#9e0b41", "#5fd6c4") >= 4.5);

        // 7. Verify `.btn-ghost`, `.text-input`, `::placeholder`, mobile `.docs` table, `320px` grid reflow, and `forced-colors` rules
        assert!(
            css.contains(".btn-ghost { background: transparent; color: var(--text); border-color: var(--ui-border); }")
        );
        assert!(css.contains("border: 2px solid var(--ui-border);"));
        assert!(css.contains(".text-input::placeholder { color: var(--muted); opacity: 1; }"));
        assert!(css.contains(".table-scroll { overflow-x: auto; max-width: 100%;"));
        let (_, docs_css) = css.split_once("/* Docs */").expect("Docs CSS section");
        assert!(
            !docs_css.contains("display: block"),
            ".docs and .legal table cells/rows must NOT use display: block at max-width: 40rem (breaks thead alignment and WAI-ARIA table semantics)"
        );
        assert!(
            docs_css.contains(".docs table, .legal table")
                && docs_css.contains(".docs th, .docs td, .legal th, .legal td")
                && docs_css.contains(".docs thead th, .legal thead th")
                && docs_css.contains(".docs tbody th, .legal tbody th"),
            "legal tables (e.g. /law-enforcement SCA matrix) must share .docs responsive table styling"
        );
        assert!(
            css.contains(".docs th, .docs td, .legal th, .legal td { border-color: CanvasText; }")
        );
        assert!(
            !css.contains("minmax(19rem, 1fr)") && !css.contains("minmax(15rem, 1fr)"),
            "grid tracks must clamp with min(100%, ...) so 320px mobile viewports never overflow horizontally"
        );
        assert!(css.contains("minmax(min(100%, 19rem), 1fr)"));
        assert!(css.contains("minmax(min(100%, 15rem), 1fr)"));
        assert!(
            css.contains(
                ".ticks li::before { background: CanvasText; forced-color-adjust: none; }"
            )
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn leptos_router_internal_links_aria_current_and_docs_table_scroll_ssr() {
        let legal = crate::legal::LegalConfig::default();

        // 1. On `/`, `.brand` (`exact=true`) carries `aria-current="page"`, whereas subpage nav links do not
        let (_, home_html) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert!(
            home_html.contains("aria-current=\"page\"")
                && home_html.matches("aria-current=\"page\"").count() == 1,
            "only the exact `/` brand link should carry aria-current=\"page\" on Home"
        );

        // 2. On each subpage, Main + Footer `<A>` nav links carry `aria-current="page"` while `.brand` (`exact=true`) does NOT
        for (path, expected_active_count) in [
            ("/pricing", 2usize),
            ("/download", 2),
            ("/docs", 2),
            ("/mission", 2),
            ("/faq", 2),
            ("/terms", 1),
            ("/privacy", 1),
            ("/law-enforcement", 1),
            ("/nonexistent-404", 0),
        ] {
            let (_, html) = render_ssr_for_test(path, legal.clone(), "https://s3nomi.net").await;
            let active_count = html.matches("aria-current=\"page\"").count();
            assert_eq!(
                active_count, expected_active_count,
                "unexpected aria-current=\"page\" count on {path}"
            );
            assert!(
                !html.contains("href=\"/\" aria-current=\"page\""),
                "brand link href=\"/\" must NOT carry aria-current=\"page\" on {path}"
            );
        }

        // 2b. Mobile hamburger keeps a single `<nav id="site-main-nav">` and trailing header controls
        //     (`#view-mode-header` < `#lang-menu-header` < `#nav-menu-toggle` < `#nav-menu-button`)
        //     across all 6 locales, while CSS scopes `width: 100%` strictly to `.footer-controls`.
        for loc in ALL_LOCALES {
            let ch = chrome_copy(loc);
            let (_, home_loc_html) =
                render_ssr_for_test(&loc.localize_path("/"), legal.clone(), "https://s3nomi.net")
                    .await;
            assert_eq!(
                home_loc_html.matches("id=\"site-main-nav\"").count(),
                1,
                "locale {:?} must emit exactly one #site-main-nav",
                loc
            );
            assert_eq!(home_loc_html.matches("aria-current=\"page\"").count(), 1);
            let (_, pricing_loc_html) = render_ssr_for_test(
                &loc.localize_path("/pricing"),
                legal.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(pricing_loc_html.matches("aria-current=\"page\"").count(), 2);

            let header_end = home_loc_html.find("</header>").expect("missing </header>");
            let header_html = &home_loc_html[..header_end];
            let controls_pos = header_html
                .find("class=\"header-controls\"")
                .expect("missing .header-controls");
            let controls_html = &header_html[controls_pos..];
            let adv_pos = controls_html
                .find("id=\"view-mode-header\"")
                .expect("missing #view-mode-header");
            let lang_pos = controls_html
                .find("id=\"lang-menu-header\"")
                .expect("missing #lang-menu-header");
            let toggle_pos = controls_html
                .find("id=\"nav-menu-toggle\"")
                .expect("missing #nav-menu-toggle");
            let btn_pos = controls_html
                .find("id=\"nav-menu-button\"")
                .expect("missing #nav-menu-button");
            let jump_pos = controls_html
                .find("class=\"nav-menu-jump\"")
                .expect("missing No-JS .nav-menu-jump link");
            assert!(
                adv_pos < lang_pos
                    && lang_pos < toggle_pos
                    && toggle_pos < btn_pos
                    && btn_pos < jump_pos,
                "expected Advanced < Lang < Hamburger toggle < button < jump link order for {:?}",
                loc
            );
            assert!(controls_html.contains("href=\"#site-main-nav\""));
            assert!(controls_html.contains(ch.nav_menu_jump_to_links));
            assert!(controls_html.contains("aria-controls=\"site-main-nav\""));
            assert!(
                controls_html.contains(&format!("aria-label=\"{}\"", ch.nav_menu_toggle_aria)),
                "missing localized hamburger aria-label for {:?}",
                loc
            );
        }
        let css = include_str!("../style/main.css");
        assert!(css.contains(".nav-menu-toggle, .nav-menu-btn, .nav-menu-jump { display: none; }"));
        assert!(css.contains("@media (max-width: 48rem)"));
        assert!(css.contains("flex-wrap: nowrap;"));
        assert!(css.contains("white-space: nowrap;"));
        assert!(css.contains(".nav-menu-toggle:checked + .nav-menu-btn + .nav-menu-jump"));
        assert!(css.contains("@media (max-width: 26rem)"));
        assert!(!css.contains("@media (max-width: 23rem)"));
        assert!(css.contains(".site-header .brand > span"));
        assert!(css.contains(".header-row:has(.nav-menu-toggle:checked) .site-main-nav"));
        assert!(css.contains(".header-row[data-mobile-nav-open=\"true\"] .site-main-nav"));
        assert!(css.contains(".nav-menu-btn[aria-expanded=\"true\"]"));
        assert!(css.contains(".nav-menu-toggle:focus-visible + .nav-menu-btn"));
        assert!(css.contains("header .lang-menu-list { z-index: 70; }"));
        assert!(css.contains(".site-footer .lang-menu-list"));
        assert!(css.contains(".footer-controls { width: 100%; justify-content: flex-start; }"));
        assert!(!css.contains(".header-controls, .footer-controls { width: 100%;"));

        // 2c. Hydrated SiteHeader renders an authentic `<button aria-expanded>` disclosure (no checkbox).
        let hyd_owner = leptos::prelude::Owner::new();
        hyd_owner.with(|| {
            provide_context(leptos_router::location::RequestUrl::new("/"));
            provide_context(SiteLocale::En);
            provide_context(crate::i18n::DetailMode::Simple);
            provide_context(crate::legal::LegalConfig::default());
            provide_context(crate::download::AppReleaseConfig::default());
            provide_context(InMemoryLocaleOverride(RwSignal::new(None)));
            provide_context(InMemoryDetailModeOverride(RwSignal::new(None)));
            provide_context(OneTimeSecretLiveFlag(RwSignal::new(false)));
            let closed_html = view! {
                <Router>
                    <SiteHeader initial_hydrated=true initial_nav_open=false />
                </Router>
            }
            .to_html();
            assert!(!closed_html.contains("id=\"nav-menu-toggle\""));
            assert!(!closed_html.contains("class=\"nav-menu-jump\""));
            let nav_idx = closed_html
                .find("id=\"site-main-nav\"")
                .expect("missing #site-main-nav");
            let nav_start = closed_html[..nav_idx].rfind('<').unwrap();
            let nav_end = closed_html[nav_idx..].find('>').unwrap() + nav_idx;
            let closed_nav_tag = &closed_html[nav_start..=nav_end];
            assert!(closed_nav_tag.contains("class=\"site-main-nav\""));
            assert!(closed_nav_tag.contains("tabindex=\"-1\""));
            assert!(closed_html.contains("aria-expanded=\"false\""));
            assert!(closed_html.contains("aria-controls=\"site-main-nav\""));
            assert!(!closed_html.contains("data-mobile-nav-open=\"true\""));
            assert!(!closed_html.contains("<span class=\"visually-hidden\">Main menu</span>"));

            let open_html = view! {
                <Router>
                    <SiteHeader initial_hydrated=true initial_nav_open=true />
                </Router>
            }
            .to_html();
            assert!(!open_html.contains("id=\"nav-menu-toggle\""));
            assert!(!open_html.contains("class=\"nav-menu-jump\""));
            assert!(open_html.contains("aria-expanded=\"true\""));
            assert!(open_html.contains("data-mobile-nav-open=\"true\""));
        });

        // 3. `/docs` (Simple & `?view=advanced`) wraps `<table>` in keyboard-focusable
        //    `<div class="table-scroll" tabindex="0" role="region" aria-labelledby="coords">`
        //    with intact `<th scope="col">` & `<th scope="row">`
        for (docs_uri, expected_cols) in [
            (
                "/docs",
                "<th scope=\"col\">Detail</th><th scope=\"col\">What it tells you</th>",
            ),
            (
                "/docs?view=advanced",
                "<th scope=\"col\">Field</th><th scope=\"col\">Meaning</th>",
            ),
        ] {
            let (_, docs_html) =
                render_ssr_for_test(docs_uri, legal.clone(), "https://s3nomi.net").await;
            let wrap_attr_idx = docs_html
                .find("class=\"table-scroll\"")
                .expect("/docs table must be wrapped in .table-scroll");
            let wrap_idx = docs_html[..wrap_attr_idx].rfind("<div ").unwrap();
            let wrap_end = docs_html[wrap_idx..].find('>').unwrap() + wrap_idx;
            let wrap_tag = &docs_html[wrap_idx..=wrap_end];
            assert!(wrap_tag.contains("tabindex=\"0\""));
            assert!(wrap_tag.contains("role=\"region\""));
            assert!(wrap_tag.contains("aria-labelledby=\"coords\""));
            let table_idx = docs_html[wrap_idx..]
                .find("<table>")
                .expect("<table> inside .table-scroll");
            assert!(table_idx < 128);
            assert!(docs_html.contains(expected_cols), "uri={docs_uri}");
            assert_eq!(docs_html.matches("<th scope=\"row\">").count(), 4);
        }

        // Also verify `aria-current="page"` remains exact when `?view=advanced` is preserved on nav `<A>` links
        let (_, adv_pricing_html) = render_ssr_for_test(
            "/pricing?view=advanced",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(adv_pricing_html.matches("aria-current=\"page\"").count(), 2);
        assert!(!adv_pricing_html.contains("href=\"/?view=advanced\" aria-current=\"page\""));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_home_render_zero_email_checkout_without_anonymous_email_checkbox() {
        let legal = crate::legal::LegalConfig::default();
        for path in ["/", "/pricing"] {
            let (_, html) = render_ssr_for_test(path, legal.clone(), "https://s3nomi.net").await;
            assert!(
                html.contains("name=\"confirm_immediate_provisioning\"")
                    && !html.contains("name=\"anonymous\"")
                    && !html.contains("checkout-anonymous")
                    && !html.contains("@no-email.s3nomi.net")
                    && !html.contains("no-email.s3nomi.net"),
                "{path} must render zero-email CheckoutForm without @no-email.s3nomi.net anonymous checkbox"
            );
        }

        // Verify progressive `sessionStorage` Claim Ticket parsers validate `cs_` + `/welcome?session_id=` + Stripe Checkout URL!
        let sep = WIRE_CLAIM_SEP;
        let ok_raw = format!(
            "200{sep}ok{sep}cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001{sep}https://checkout.stripe.com/c/pay/cs_live_ui_0001{sep}"
        );
        assert_eq!(
            parse_wire_checkout_response(&ok_raw),
            WireCheckoutOutcome::Ready {
                session_id: "cs_live_ui_0001".into(),
                claim_url: "https://s3nomi.net/welcome?session_id=cs_live_ui_0001".into(),
                checkout_url: "https://checkout.stripe.com/c/pay/cs_live_ui_0001".into(),
            }
        );
        let bad_url = format!(
            "200{sep}ok{sep}cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001{sep}https://evil.example/steal{sep}"
        );
        assert!(matches!(
            parse_wire_checkout_response(&bad_url),
            WireCheckoutOutcome::Error(_)
        ));
        let err_raw = format!("503{sep}checkout_unavailable{sep}{sep}{sep}{sep}ERR99");
        match parse_wire_checkout_response(&err_raw) {
            WireCheckoutOutcome::Error(msg) => assert!(msg.contains("ERR99")),
            other => panic!("expected Error with ref, got {other:?}"),
        }
        assert_eq!(
            parse_saved_claim_session(&format!(
                "cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001"
            )),
            Some((
                "cs_live_ui_0001".into(),
                "https://s3nomi.net/welcome?session_id=cs_live_ui_0001".into()
            ))
        );
        assert!(
            parse_saved_claim_session(&format!("cs_live_ui_0001{sep}https://evil.example/welcome"))
                .is_none()
        );
        assert!(
            parse_saved_claim_session(&format!(
                "pr1:deadbeef{sep}https://s3nomi.net/welcome?session_id=pr1:deadbeef"
            ))
            .is_none()
        );
    }

    fn extract_wasm_inline_js_blocks(src: &str) -> Vec<String> {
        let mut blocks = Vec::new();
        let bytes = src.as_bytes();
        let mut pos = 0usize;
        while let Some(rel) = src[pos..].find("inline_js") {
            let mut cur = pos + rel + "inline_js".len();
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur >= bytes.len() || bytes[cur] != b'=' {
                pos = cur;
                continue;
            }
            cur += 1;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur >= bytes.len() {
                break;
            }
            if bytes[cur] == b'r' {
                let mut hashes = 0usize;
                let mut probe = cur + 1;
                while probe < bytes.len() && bytes[probe] == b'#' {
                    hashes += 1;
                    probe += 1;
                }
                if probe < bytes.len() && bytes[probe] == b'"' {
                    let start = probe + 1;
                    let delim = format!("\"{}", "#".repeat(hashes));
                    if let Some(end_rel) = src[start..].find(&delim) {
                        blocks.push(src[start..start + end_rel].to_string());
                        pos = start + end_rel + delim.len();
                        continue;
                    }
                }
            } else if bytes[cur] == b'"' {
                let mut out = String::new();
                let chars: Vec<(usize, char)> = src[cur + 1..].char_indices().collect();
                let mut i = 0usize;
                let mut ended = None;
                while i < chars.len() {
                    let (byte_off, ch) = chars[i];
                    if ch == '"' {
                        ended = Some(cur + 1 + byte_off + 1);
                        break;
                    }
                    if ch == '\\' && i + 1 < chars.len() {
                        let (_, esc) = chars[i + 1];
                        match esc {
                            '\\' => out.push('\\'),
                            '"' => out.push('"'),
                            '\'' => out.push('\''),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '0' => out.push('\0'),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                        i += 2;
                        continue;
                    }
                    out.push(ch);
                    i += 1;
                }
                if let Some(next_pos) = ended {
                    blocks.push(out);
                    pos = next_pos;
                    continue;
                }
            }
            pos = cur + 1;
        }
        blocks
    }

    fn validate_js_delimiters_and_strings(js: &str) -> Result<(), String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Frame {
            Paren,
            Bracket,
            Brace,
            TemplateExpr,
        }

        let b = js.as_bytes();
        let mut i = 0usize;
        let mut line = 1usize;
        let mut col = 1usize;
        let mut stack: Vec<Frame> = Vec::new();
        let mut template_depth = 0usize;
        let mut allow_regex = true;
        let mut last_ident = String::new();

        let advance = |i: &mut usize, line: &mut usize, col: &mut usize| -> u8 {
            let cur = b[*i];
            *i += 1;
            if cur == b'\n' {
                *line += 1;
                *col = 1;
            } else {
                *col += 1;
            }
            cur
        };

        while i < b.len() {
            let ch = b[i];
            if ch.is_ascii_whitespace() {
                advance(&mut i, &mut line, &mut col);
                continue;
            }
            if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
                while i < b.len() && b[i] != b'\n' {
                    advance(&mut i, &mut line, &mut col);
                }
                continue;
            }
            if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                advance(&mut i, &mut line, &mut col);
                let mut closed = false;
                while i + 1 < b.len() {
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        advance(&mut i, &mut line, &mut col);
                        advance(&mut i, &mut line, &mut col);
                        closed = true;
                        break;
                    }
                    advance(&mut i, &mut line, &mut col);
                }
                if !closed {
                    return Err(format!("unclosed block comment at {sl}:{sc}"));
                }
                continue;
            }
            if ch == b'\'' || ch == b'"' {
                let quote = ch;
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                let mut closed = false;
                while i < b.len() {
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'\n' || cur == b'\r' {
                        return Err(format!("unescaped newline in string literal at {sl}:{sc}"));
                    }
                    advance(&mut i, &mut line, &mut col);
                    if cur == quote {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(format!("unclosed string literal at {sl}:{sc}"));
                }
                allow_regex = false;
                last_ident.clear();
                continue;
            }
            if ch == b'`' {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                template_depth += 1;
                'tpl: loop {
                    if i >= b.len() {
                        return Err(format!("unclosed template literal at {sl}:{sc}"));
                    }
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
                        advance(&mut i, &mut line, &mut col);
                        advance(&mut i, &mut line, &mut col);
                        stack.push(Frame::TemplateExpr);
                        allow_regex = true;
                        last_ident.clear();
                        break 'tpl;
                    }
                    advance(&mut i, &mut line, &mut col);
                    if cur == b'`' {
                        template_depth -= 1;
                        allow_regex = false;
                        last_ident.clear();
                        break 'tpl;
                    }
                }
                continue;
            }
            if ch == b'/' && allow_regex {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                let mut in_class = false;
                let mut closed = false;
                while i < b.len() {
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'\n' || cur == b'\r' {
                        return Err(format!("unclosed regex literal at {sl}:{sc}"));
                    }
                    if cur == b'[' {
                        in_class = true;
                    } else if cur == b']' {
                        in_class = false;
                    } else if cur == b'/' && !in_class {
                        advance(&mut i, &mut line, &mut col);
                        while i < b.len() && b[i].is_ascii_alphabetic() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        closed = true;
                        break;
                    }
                    advance(&mut i, &mut line, &mut col);
                }
                if !closed {
                    return Err(format!("unclosed regex literal at {sl}:{sc}"));
                }
                allow_regex = false;
                last_ident.clear();
                continue;
            }

            if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
                last_ident.clear();
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$')
                {
                    last_ident.push(advance(&mut i, &mut line, &mut col) as char);
                }
                allow_regex = matches!(
                    last_ident.as_str(),
                    "return"
                        | "throw"
                        | "case"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "await"
                        | "yield"
                        | "in"
                        | "instanceof"
                        | "of"
                        | "else"
                );
                continue;
            }

            last_ident.clear();
            match ch {
                b'(' => {
                    stack.push(Frame::Paren);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b'[' => {
                    stack.push(Frame::Bracket);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b'{' => {
                    stack.push(Frame::Brace);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b')' => {
                    if stack.pop() != Some(Frame::Paren) {
                        return Err(format!("unexpected ')' at {line}:{col}"));
                    }
                    allow_regex = false;
                    advance(&mut i, &mut line, &mut col);
                }
                b']' => {
                    if stack.pop() != Some(Frame::Bracket) {
                        return Err(format!("unexpected ']' at {line}:{col}"));
                    }
                    allow_regex = false;
                    advance(&mut i, &mut line, &mut col);
                }
                b'}' => {
                    let (cl, cc) = (line, col);
                    advance(&mut i, &mut line, &mut col);
                    match stack.pop() {
                        Some(Frame::Brace) => {
                            allow_regex = true;
                        }
                        Some(Frame::TemplateExpr) => 'resume_tpl: loop {
                            if i >= b.len() {
                                return Err(format!(
                                    "unclosed template literal after '${{...}}' at {cl}:{cc}"
                                ));
                            }
                            let cur = b[i];
                            if cur == b'\\' {
                                advance(&mut i, &mut line, &mut col);
                                if i < b.len() {
                                    advance(&mut i, &mut line, &mut col);
                                }
                                continue;
                            }
                            if cur == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
                                advance(&mut i, &mut line, &mut col);
                                advance(&mut i, &mut line, &mut col);
                                stack.push(Frame::TemplateExpr);
                                allow_regex = true;
                                break 'resume_tpl;
                            }
                            advance(&mut i, &mut line, &mut col);
                            if cur == b'`' {
                                template_depth -= 1;
                                allow_regex = false;
                                break 'resume_tpl;
                            }
                        },
                        _ => return Err(format!("unexpected '}}' at {cl}:{cc}")),
                    }
                }
                _ => {
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
            }
        }

        if template_depth != 0 {
            return Err("unclosed template literal at EOF".to_string());
        }
        if !stack.is_empty() {
            return Err(format!(
                "unclosed delimiter(s) at EOF (depth {})",
                stack.len()
            ));
        }
        Ok(())
    }

    #[test]
    fn wasm_inline_js_modules_have_balanced_syntax_and_regression_guard() {
        let blocks = extract_wasm_inline_js_blocks(include_str!("app.rs"));
        assert!(
            !blocks.is_empty(),
            "expected at least one #[wasm_bindgen(inline_js = ...)] block in src/app.rs"
        );
        let joined = blocks.join("\n");
        assert!(joined.contains("s3nomi_sync_hash_target"));
        assert!(joined.contains("s3nomi_start_checkout_json"));
        for (idx, js) in blocks.iter().enumerate() {
            validate_js_delimiters_and_strings(js).unwrap_or_else(|err| {
                panic!("inline_js block #{idx} failed JS lexical syntax validation: {err}")
            });
        }

        // Prove the lexical validator itself catches stray braces and broken literals.
        assert!(
            validate_js_delimiters_and_strings("export function f() { return 1; }\n}\n").is_err()
        );
        assert!(
            validate_js_delimiters_and_strings("export function f() { return 'oops; }").is_err()
        );
        assert!(validate_js_delimiters_and_strings("const s = `hi ${x + `;").is_err());
        assert!(
            validate_js_delimiters_and_strings("const s = `ok ${a + { b: 1 }.b} done`;").is_ok()
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn download_blob_helper_enforces_user_activation_octet_stream_grace_window_and_cleanup() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let blocks = extract_wasm_inline_js_blocks(include_str!("app.rs"));
        let raw_js = blocks
            .iter()
            .find(|b| b.contains("s3nomi_download_blob_with_mime"))
            .expect("inline_js block defining s3nomi_download_blob_with_mime");

        assert!(raw_js.contains("const DOWNLOAD_BLOB_REVOKE_MS = 60000;"));
        assert!(raw_js.contains("const MAX_ACTIVE_DOWNLOAD_BLOBS = 32;"));
        assert!(raw_js.contains("export function s3nomi_revoke_active_download_blobs()"));
        assert!(raw_js.contains("s3nomi_revoke_active_download_blobs();"));
        assert!(raw_js.contains(
            "return s3nomi_download_blob_with_mime(filename, content, 'application/octet-stream');"
        ));
        assert!(
            !raw_js.contains("revokeObjectURL(url); } catch (_) {} }, 1000)"),
            "legacy 1000ms revokeObjectURL timer must be replaced by 60000ms grace window"
        );

        let js_no_exports = raw_js
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("export function ") {
                    format!("function {rest}")
                } else if let Some(rest) = line.strip_prefix("export async function ") {
                    format!("async function {rest}")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let harness = r#"
const vm = require('node:vm');
const assert = require('node:assert/strict');
const moduleSrc = JSON.parse(process.env.S3NOMI_JS_SRC);

let nextUrl = 0;
let nextTimer = 0;
let clickShouldThrow = false;
const blobs = [];
const createdUrls = [];
const revokedUrls = [];
const clicks = [];
const removedCount = { value: 0 };
const timers = new Map();
const clearedTimers = [];

const sandbox = {
  Map,
  Array,
  Set,
  Number,
  String,
  Boolean,
  JSON,
  Error,
  RegExp,
  URL,
  console,
  navigator: { userActivation: { isActive: false } },
  Blob: class FakeBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.type = opts && opts.type ? opts.type : '';
      blobs.push(this);
    }
  },
  document: {
    body: {
      appendChild(el) { this.last = el; },
      removeChild() { removedCount.value += 1; }
    },
    createElement(tag) {
      return {
        tagName: tag.toUpperCase(),
        style: {},
        click() {
          if (clickShouldThrow) throw new Error('blocked');
          clicks.push({ href: this.href, download: this.download, rel: this.rel });
        }
      };
    },
    addEventListener() {},
    removeEventListener() {}
  },
  window: {
    URL: {
      createObjectURL(blob) {
        const u = `blob:https://s3nomi.net/${++nextUrl}`;
        createdUrls.push({ url: u, type: blob.type });
        return u;
      },
      revokeObjectURL(url) {
        revokedUrls.push(url);
      }
    },
    setTimeout(fn, delay) {
      const id = ++nextTimer;
      timers.set(id, { fn, delay });
      return id;
    },
    clearTimeout(id) {
      clearedTimers.push(id);
      timers.delete(id);
    },
    addEventListener() {},
    removeEventListener() {}
  }
};

vm.runInNewContext(
  moduleSrc + '\nglobalThis.__api = { s3nomi_download_env_blob, s3nomi_download_json_blob, s3nomi_revoke_active_download_blobs, s3nomi_set_one_time_secret_live };',
  sandbox
);
const api = sandbox.__api;

// 1. Expired transient user activation returns false without creating blobs or object URLs.
assert.equal(api.s3nomi_download_env_blob('s3nomi-credentials.env', 'A=B'), false);
assert.equal(api.s3nomi_download_json_blob('s3nomi-connection-kit.s3nomi-kit', '{}'), false);
assert.equal(blobs.length, 0);
assert.equal(createdUrls.length, 0);
assert.equal(clicks.length, 0);
assert.equal(timers.size, 0);

// 2. Active user gesture downloads .s3nomi-kit as application/octet-stream with a 60000ms timer.
sandbox.navigator.userActivation.isActive = true;
assert.equal(api.s3nomi_download_json_blob('s3nomi-connection-kit.s3nomi-kit', '{"v":1}'), true);
assert.equal(blobs.length, 1);
assert.equal(blobs[0].type, 'application/octet-stream');
assert.equal(createdUrls.length, 1);
assert.equal(clicks.length, 1);
assert.equal(clicks[0].download, 's3nomi-connection-kit.s3nomi-kit');
assert.equal(clicks[0].rel, 'noopener');
assert.equal(removedCount.value, 1);
assert.equal(revokedUrls.length, 0);
assert.equal(timers.size, 1);
const [firstTimerId, firstTimer] = timers.entries().next().value;
assert.ok(firstTimer.delay >= 60000, `expected >= 60000ms grace, got ${firstTimer.delay}`);
assert.equal(firstTimer.delay, 60000);

// 3. Grace timer revokes the URL when fired.
firstTimer.fn();
assert.deepEqual(revokedUrls, [createdUrls[0].url]);
assert.equal(timers.size, 0);

// 4. Browsers without navigator.userActivation remain allowed.
sandbox.navigator.userActivation = undefined;
assert.equal(api.s3nomi_download_env_blob('s3nomi-credentials.env', 'K=V'), true);
assert.equal(blobs[1].type, 'text/plain;charset=utf-8');
assert.equal(timers.size, 1);
api.s3nomi_revoke_active_download_blobs();
assert.equal(timers.size, 0);
assert.equal(revokedUrls.length, 2);

// 5. Bounded tracking evicts oldest entries above MAX_ACTIVE_DOWNLOAD_BLOBS (32).
sandbox.navigator.userActivation = { isActive: true };
const revokedBeforeCap = revokedUrls.length;
const clearedBeforeCap = clearedTimers.length;
const capUrls = [];
for (let i = 0; i < 35; i += 1) {
  assert.equal(api.s3nomi_download_env_blob(`k-${i}.env`, `V=${i}`), true);
  capUrls.push(createdUrls[createdUrls.length - 1].url);
}
assert.equal(timers.size, 32);
assert.deepEqual(revokedUrls.slice(revokedBeforeCap), capUrls.slice(0, 3));
assert.equal(clearedTimers.length - clearedBeforeCap, 3);

// 6. s3nomi_set_one_time_secret_live(false) immediately revokes all remaining blobs and clears timers.
api.s3nomi_set_one_time_secret_live(true);
assert.equal(timers.size, 32);
api.s3nomi_set_one_time_secret_live(false);
assert.equal(timers.size, 0);
assert.equal(revokedUrls.length, revokedBeforeCap + 35);
api.s3nomi_revoke_active_download_blobs();
assert.equal(revokedUrls.length, revokedBeforeCap + 35);

// 7. Synchronous a.click() throw revokes immediately and returns false without leaking a timer.
const revokedBeforeThrow = revokedUrls.length;
clickShouldThrow = true;
assert.equal(api.s3nomi_download_json_blob('s3nomi-rotation-kit.s3nomi-kit', '{}'), false);
assert.equal(timers.size, 0);
assert.equal(revokedUrls.length, revokedBeforeThrow + 1);
assert.equal(removedCount.value, 38);
assert.ok(firstTimerId > 0);
"#;

        let mut child = Command::new("node")
            .arg("-")
            .env(
                "S3NOMI_JS_SRC",
                serde_json::to_string(&js_no_exports).expect("serialize inline js"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn node to verify inline download blob JS");
        child
            .stdin
            .as_mut()
            .expect("node stdin")
            .write_all(harness.as_bytes())
            .expect("write harness to node");
        let output = child.wait_with_output().expect("wait for node");
        assert!(
            output.status.success(),
            "node download blob verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn doc_click_capture_bypasses_leave_guard_for_inline_view_switches_while_guarding_normal_links()
    {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let blocks = extract_wasm_inline_js_blocks(include_str!("app.rs"));
        let raw_js = blocks
            .iter()
            .find(|b| b.contains("function s3nomiOnDocClickCapture(ev)"))
            .expect("inline_js block defining s3nomiOnDocClickCapture");

        let js_no_exports = raw_js
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("export function ") {
                    format!("function {rest}")
                } else if let Some(rest) = line.strip_prefix("export async function ") {
                    format!("async function {rest}")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let harness = r#"
const vm = require('node:vm');
const assert = require('node:assert/strict');
const moduleSrc = JSON.parse(process.env.S3NOMI_JS_SRC);

let docClickHandler = null;
let confirmCalls = 0;
let confirmResult = false;
const locationAssignCalls = [];

function makeAnchor(href, attrs) {
  const map = new Map(Object.entries(attrs || {}));
  map.set('href', href);
  return {
    tagName: 'A',
    parentElement: null,
    href: new URL(href, 'https://s3nomi.net/welcome?session_id=cs_live_1234567890abcdef').href,
    getAttribute(name) { return map.has(name) ? map.get(name) : null; },
    hasAttribute(name) { return map.has(name); }
  };
}

function makeEvent(target, overrides) {
  const ev = Object.assign({
    target,
    button: 0,
    metaKey: false,
    ctrlKey: false,
    shiftKey: false,
    altKey: false,
    defaultPrevented: false,
    propagationStopped: false,
    preventDefault() { this.defaultPrevented = true; },
    stopPropagation() { this.propagationStopped = true; }
  }, overrides || {});
  return ev;
}

const sandbox = {
  Map,
  Array,
  Set,
  Number,
  String,
  Boolean,
  JSON,
  Error,
  RegExp,
  URL,
  console,
  document: {
    documentElement: { lang: 'en' },
    addEventListener(type, handler, capture) {
      if (type === 'click' && capture === true) docClickHandler = handler;
    },
    removeEventListener() {}
  },
  window: {
    location: {
      href: 'https://s3nomi.net/welcome?session_id=cs_live_1234567890abcdef',
      pathname: '/welcome',
      origin: 'https://s3nomi.net',
      assign(dest) { locationAssignCalls.push(dest); }
    },
    confirm() {
      confirmCalls += 1;
      return confirmResult;
    },
    addEventListener() {},
    removeEventListener() {}
  }
};

vm.runInNewContext(
  moduleSrc + '\nglobalThis.__api = { s3nomi_set_quick_burn_guard, s3nomi_set_one_time_secret_live };',
  sandbox
);
assert.equal(typeof docClickHandler, 'function', 's3nomiOnDocClickCapture must install on capture');

const api = sandbox.__api;
api.s3nomi_set_quick_burn_guard('welcome', 'secret');
api.s3nomi_set_one_time_secret_live(true);

// Inline Simple and Advanced view switches bypass leave guard and full-nav interception.
const simpleSwitch = makeAnchor('/pricing', { 'data-s3nomi-simple-switch': '1' });
const simpleEv = makeEvent(simpleSwitch);
docClickHandler(simpleEv);
assert.equal(confirmCalls, 0);
assert.equal(simpleEv.defaultPrevented, false);
assert.equal(simpleEv.propagationStopped, false);
assert.equal(locationAssignCalls.length, 0);

const nestedChild = { tagName: 'SPAN', parentElement: simpleSwitch };
const nestedEv = makeEvent(nestedChild);
docClickHandler(nestedEv);
assert.equal(confirmCalls, 0);
assert.equal(nestedEv.defaultPrevented, false);
assert.equal(locationAssignCalls.length, 0);

const advSwitch = makeAnchor('/pricing?view=advanced', { 'data-s3nomi-view-switch': '1' });
const advEv = makeEvent(advSwitch);
docClickHandler(advEv);
assert.equal(confirmCalls, 0);
assert.equal(advEv.defaultPrevented, false);
assert.equal(advEv.propagationStopped, false);
assert.equal(locationAssignCalls.length, 0);

// Modifier and middle clicks on normal links return early without prompting.
const normalLink = makeAnchor('/pricing', {});
const ctrlEv = makeEvent(normalLink, { ctrlKey: true });
docClickHandler(ctrlEv);
const middleEv = makeEvent(normalLink, { button: 1 });
docClickHandler(middleEv);
assert.equal(confirmCalls, 0);
assert.equal(ctrlEv.defaultPrevented, false);
assert.equal(middleEv.defaultPrevented, false);

// Normal link click on /welcome triggers leave guard; cancelling prevents leaving.
confirmResult = false;
const cancelEv = makeEvent(normalLink);
docClickHandler(cancelEv);
assert.equal(confirmCalls, 1);
assert.equal(cancelEv.defaultPrevented, true);
assert.equal(cancelEv.propagationStopped, true);
assert.equal(locationAssignCalls.length, 0);

// Confirming a normal link click exiting /welcome performs full document navigation.
confirmResult = true;
const leaveEv = makeEvent(normalLink);
docClickHandler(leaveEv);
assert.equal(confirmCalls, 2);
assert.equal(leaveEv.defaultPrevented, true);
assert.equal(leaveEv.propagationStopped, true);
assert.deepEqual(locationAssignCalls, ['https://s3nomi.net/pricing']);
"#;

        let mut child = Command::new("node")
            .arg("-")
            .env(
                "S3NOMI_JS_SRC",
                serde_json::to_string(&js_no_exports).expect("serialize inline js"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn node to verify s3nomiOnDocClickCapture");
        child
            .stdin
            .as_mut()
            .expect("node stdin")
            .write_all(harness.as_bytes())
            .expect("write harness to node");
        let output = child.wait_with_output().expect("wait for node");
        assert!(
            output.status.success(),
            "node s3nomiOnDocClickCapture verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn revealed_credentials_views_keep_confirmation_unlatched_and_alert_when_auto_download_blocked()
    {
        use leptos::prelude::{GetUntracked, Owner, RwSignal};

        fn unescape_html_entities(s: &str) -> String {
            s.replace("&quot;", "\"")
                .replace("&#x27;", "'")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
        }

        fn strip_tags_and_markers(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            let mut in_tag = false;
            for ch in s.chars() {
                match ch {
                    '<' => in_tag = true,
                    '>' if in_tag => in_tag = false,
                    _ if !in_tag => out.push(ch),
                    _ => {}
                }
            }
            unescape_html_entities(&out)
        }

        fn extract_paragraphs_with_role(
            html: &str,
            role_attr: &str,
            live_attr: &str,
        ) -> Vec<String> {
            let mut out = Vec::new();
            let mut cursor = 0;
            while let Some(rel) = html[cursor..].find("<p ") {
                let start = cursor + rel;
                let Some(gt_rel) = html[start..].find('>') else {
                    break;
                };
                let open_tag = &html[start..start + gt_rel + 1];
                let body_start = start + gt_rel + 1;
                let Some(end_rel) = html[body_start..].find("</p>") else {
                    break;
                };
                let body = &html[body_start..body_start + end_rel];
                if open_tag.contains(role_attr) && open_tag.contains(live_attr) {
                    out.push(strip_tags_and_markers(body));
                }
                cursor = body_start + end_rel + 4;
            }
            out
        }

        fn find_opening_tag_by_id<'a>(html: &'a str, id: &str) -> &'a str {
            let needle = format!("id=\"{id}\"");
            let pos = html
                .find(&needle)
                .unwrap_or_else(|| panic!("missing element with {needle}"));
            let start = html[..pos].rfind('<').expect("opening <");
            let end = html[pos..].find('>').expect("closing >") + pos;
            &html[start..=end]
        }

        fn find_button_opening_tag<'a>(html: &'a str, label: &str) -> &'a str {
            let escaped = label
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('\'', "&#x27;");
            let marker = format!(">{escaped}</button>");
            let pos = html
                .find(&marker)
                .or_else(|| html.find(&format!(">{label}</button>")))
                .unwrap_or_else(|| panic!("missing button labeled {label:?}"));
            let start = html[..pos].rfind("<button").expect("opening <button");
            let end = html[start..].find('>').expect("closing >") + start;
            &html[start..=end]
        }

        for loc in crate::i18n::ALL_LOCALES {
            let owner = Owner::new();
            owner.with(|| {
                let in_mem = InMemoryLocaleOverride(RwSignal::new(Some(loc)));
                let one_time_live = OneTimeSecretLiveFlag(RwSignal::new(false));
                provide_context(in_mem);
                provide_context(InMemoryDetailModeOverride(RwSignal::new(None)));
                provide_context(one_time_live);
                provide_context(loc);
                provide_context(crate::i18n::DetailMode::Simple);
                provide_context(crate::legal::LegalConfig::default());
                provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
                provide_context(crate::download::AppReleaseConfig::default());

                let p = pricing_copy(loc);
                let w = welcome_copy(loc);
                let hydrated = RwSignal::new(true);

                // Rotated view with blocked post-fetch auto-downloads keeps checkbox unchecked
                // and surfaces localized alerts + enabled manual download buttons.
                let saved_rot_blocked = RwSignal::new(false);
                let rot_creds = HydratedRotatedCredentials {
                    old_access_key: "AKIABLOCKOLD00000001".to_string(),
                    tenant_id: "cus_blocked_rot".to_string(),
                    bucket: "sn-blocked-rot".to_string(),
                    access_key: "AKIABLOCKNEW00000002".to_string(),
                    secret_key: Zeroizing::new("BLOCKED_ROT_SECRET_0123456789ABCDEFGHIJK".to_string()),
                    endpoint_url: "https://s3.s3nomi.net".to_string(),
                    monthly_quota_bytes: 9_019_431_321,
                    yearly_quota_bytes: 107_374_182_400,
                };
                let rot_blocked_owner = Owner::current().map(|o| o.child()).unwrap_or_default();
                let rot_blocked_html = rot_blocked_owner.with(|| {
                    view! {
                        <RotatedCredentialsReveal
                            creds=rot_creds.clone()
                            saved_confirmed=saved_rot_blocked
                            hydrated=hydrated
                            initial_env_dl_ok=Some(false)
                            initial_kit_dl_ok=Some(false)
                        />
                    }
                    .to_html()
                });
                assert!(!saved_rot_blocked.get_untracked());
                let rot_checkbox =
                    find_opening_tag_by_id(&rot_blocked_html, "confirm-rotated-secret-saved");
                assert!(
                    !rot_checkbox.contains("checked"),
                    "blocked auto-download must never check confirm-rotated-secret-saved for {loc:?}"
                );
                let rot_env_btn = find_button_opening_tag(&rot_blocked_html, p.rotated_download_env_btn);
                let rot_kit_btn = find_button_opening_tag(&rot_blocked_html, p.rotated_download_kit_btn);
                assert!(!rot_env_btn.contains("disabled"));
                assert!(!rot_kit_btn.contains("disabled"));
                let rot_alerts = extract_paragraphs_with_role(
                    &rot_blocked_html,
                    "role=\"alert\"",
                    "aria-live=\"assertive\"",
                );
                assert!(
                    rot_alerts.iter().any(|t| t == p.rotated_dl_blocked),
                    "missing rotated .env blocked alert for {loc:?}: {rot_alerts:?}"
                );
                assert!(
                    rot_alerts.iter().any(|t| t == p.rotated_kit_dl_blocked),
                    "missing rotated .s3nomi-kit blocked alert for {loc:?}: {rot_alerts:?}"
                );
                assert!(one_time_live.0.get_untracked());
                drop(rot_blocked_owner);
                assert!(!one_time_live.0.get_untracked());

                // Rotated view with succeeded auto-downloads still keeps saved_confirmed false
                // and renders polite status feedback without alerts.
                let saved_rot_ok = RwSignal::new(false);
                let rot_ok_owner = Owner::current().map(|o| o.child()).unwrap_or_default();
                let rot_ok_html = rot_ok_owner.with(|| {
                    view! {
                        <RotatedCredentialsReveal
                            creds=rot_creds
                            saved_confirmed=saved_rot_ok
                            hydrated=hydrated
                            initial_env_dl_ok=Some(true)
                            initial_kit_dl_ok=Some(true)
                        />
                    }
                    .to_html()
                });
                assert!(!saved_rot_ok.get_untracked());
                assert!(
                    !find_opening_tag_by_id(&rot_ok_html, "confirm-rotated-secret-saved")
                        .contains("checked")
                );
                let rot_statuses = extract_paragraphs_with_role(
                    &rot_ok_html,
                    "role=\"status\"",
                    "aria-live=\"polite\"",
                );
                assert!(rot_statuses.iter().any(|t| t == p.rotated_dl_ok));
                assert!(rot_statuses.iter().any(|t| t == p.rotated_kit_dl_ok));
                assert!(
                    extract_paragraphs_with_role(
                        &rot_ok_html,
                        "role=\"alert\"",
                        "aria-live=\"assertive\"",
                    )
                    .is_empty()
                );
                drop(rot_ok_owner);

                // Welcome view with blocked post-fetch auto-downloads keeps leave guard live
                // and surfaces localized alerts + enabled manual download buttons.
                let welcome_creds = HydratedClaimedCredentials {
                    session_id: "cs_live_blocked_dl_0001".to_string(),
                    order_type: "new".to_string(),
                    tenant_id: "cus_blocked_welcome".to_string(),
                    bucket: "sn-blocked-welcome".to_string(),
                    access_key: "AKIABLOCKWLC00000001".to_string(),
                    secret_key: Zeroizing::new("BLOCKED_WLC_SECRET_0123456789ABCDEFGHIJK".to_string()),
                    endpoint_url: "https://s3.s3nomi.net".to_string(),
                    quota_gb: 100,
                    monthly_quota_bytes: 9_019_431_321,
                    yearly_quota_bytes: 107_374_182_400,
                };
                let wlc_blocked_owner = Owner::current().map(|o| o.child()).unwrap_or_default();
                let wlc_blocked_html = wlc_blocked_owner.with(|| {
                    view! {
                        <WelcomeRevealedCredentials
                            creds=welcome_creds.clone()
                            hydrated=hydrated
                            initial_env_dl_ok=Some(false)
                            initial_kit_dl_ok=Some(false)
                        />
                    }
                    .to_html()
                });
                assert!(one_time_live.0.get_untracked());
                let wlc_env_btn = find_button_opening_tag(&wlc_blocked_html, w.download_env_btn);
                let wlc_kit_btn =
                    find_button_opening_tag(&wlc_blocked_html, w.kit_download_conn_btn);
                assert!(!wlc_env_btn.contains("disabled"));
                assert!(!wlc_kit_btn.contains("disabled"));
                let wlc_alerts = extract_paragraphs_with_role(
                    &wlc_blocked_html,
                    "role=\"alert\"",
                    "aria-live=\"assertive\"",
                );
                assert!(
                    wlc_alerts.iter().any(|t| t == w.dl_blocked_msg),
                    "missing welcome .env blocked alert for {loc:?}: {wlc_alerts:?}"
                );
                assert!(
                    wlc_alerts.iter().any(|t| t == w.kit_dl_blocked_msg),
                    "missing welcome .s3nomi-kit blocked alert for {loc:?}: {wlc_alerts:?}"
                );
                drop(wlc_blocked_owner);
                assert!(!one_time_live.0.get_untracked());

                // Welcome view with succeeded auto-downloads renders polite status feedback.
                let wlc_ok_owner = Owner::current().map(|o| o.child()).unwrap_or_default();
                let wlc_ok_html = wlc_ok_owner.with(|| {
                    view! {
                        <WelcomeRevealedCredentials
                            creds=welcome_creds
                            hydrated=hydrated
                            initial_env_dl_ok=Some(true)
                            initial_kit_dl_ok=Some(true)
                        />
                    }
                    .to_html()
                });
                assert!(one_time_live.0.get_untracked());
                let wlc_statuses = extract_paragraphs_with_role(
                    &wlc_ok_html,
                    "role=\"status\"",
                    "aria-live=\"polite\"",
                );
                let expected_kit_ok = w.kit_dl_ok_msg.replace('`', "");
                assert!(
                    wlc_statuses.iter().any(|t| t == w.dl_ok_msg),
                    "missing welcome .env ok status for {loc:?}: {wlc_statuses:?}"
                );
                assert!(
                    wlc_statuses.iter().any(|t| t == &expected_kit_ok),
                    "missing welcome .s3nomi-kit ok status for {loc:?}: {wlc_statuses:?}"
                );
                assert!(
                    extract_paragraphs_with_role(
                        &wlc_ok_html,
                        "role=\"alert\"",
                        "aria-live=\"assertive\"",
                    )
                    .is_empty()
                );
                drop(wlc_ok_owner);
            });
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_welcome_render_eea_eligibility_waiver_checkbox_and_refunded_state() {
        let legal = crate::legal::LegalConfig::default();
        let css = include_str!("../style/main.css");

        // 1. Clean `/` and `/pricing` render mandatory `confirm_immediate_provisioning` waiver
        //    checkboxes with exact statutory copy (`CheckoutForm` on `/` & `/pricing`, plus
        //    `TopupCheckoutForm` on `/pricing`), non-EEA eligibility notice (`role="note"`),
        //    and ZERO `role="alert"` banners on clean `/pricing`.
        let (_, home_html) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(
            home_html
                .matches("name=\"confirm_immediate_provisioning\"")
                .count(),
            1
        );
        assert!(home_html.contains(IMMEDIATE_PROVISIONING_WAIVER_COPY));

        let (_, pr_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(!pr_html.contains("Global non-EEA availability"));
        assert_eq!(
            pr_html
                .matches("name=\"confirm_immediate_provisioning\"")
                .count(),
            5,
            "all checkout, pass, renew, and topup forms on /pricing must include confirm_immediate_provisioning"
        );
        assert_eq!(
            pr_html.matches(IMMEDIATE_PROVISIONING_WAIVER_COPY).count(),
            5
        );
        assert!(pr_html.contains("id=\"checkout-waiver\""));
        assert!(pr_html.contains("id=\"topup-waiver\""));
        assert!(pr_html.contains("required"));

        // 2. `?checkout_error=waiver_required` renders alert in Annual Plan card;
        //    `?topup_error=waiver_required` renders alert inside `#topup` above TopupCheckoutForm!
        let (_, co_waiver_html) = render_ssr_for_test(
            "/pricing?checkout_error=waiver_required",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(co_waiver_html.contains("role=\"alert\""));
        assert!(co_waiver_html.contains("non-EEA and immediate-provisioning confirmation box"));

        let (_, topup_waiver_html) = render_ssr_for_test(
            "/pricing?topup_error=waiver_required&ak=AKIA1234567890ABCDEF&qty=3",
            legal,
            "https://s3nomi.net",
        )
        .await;
        let topup_idx = topup_waiver_html.find("id=\"topup\"").unwrap();
        let alert_idx = topup_waiver_html.find("role=\"alert\"").unwrap();
        let form_idx = topup_waiver_html
            .find("action=\"/checkout/topup\"")
            .unwrap();
        assert!(alert_idx > topup_idx && alert_idx < form_idx);
        assert!(topup_waiver_html.contains("purchasing a top-up"));

        // 3. Wire parser handles `400 waiver_required`, and `"refunded_eea_excluded"` stops polling!
        let sep = WIRE_CLAIM_SEP;
        match parse_wire_checkout_response(&format!("400{sep}waiver_required{sep}{sep}{sep}{sep}"))
        {
            WireCheckoutOutcome::Error(msg) => {
                assert!(msg.contains("non-EEA and immediate-provisioning"));
            }
            other => panic!("expected Error for waiver_required, got {other:?}"),
        }
        assert_eq!(
            compute_poll_delay_secs("refunded_eea_excluded", 0, 0, false),
            None
        );
        assert_eq!(
            build_noscript_refresh_content("cs_live_eea_ui_00001", "refunded_eea_excluded", 0, 0),
            None
        );

        // 4. `style/main.css` enforces >= 48x48px (`3rem`) waiver hit area, RTL logical properties,
        //    and forced-colors borders.
        assert!(css.contains(".waiver-checkbox-row {\n  min-height: 3rem; min-width: 3rem;"));
        assert!(css.contains("text-align: start;"));
        assert!(css.contains("padding-inline:"));
        assert!(css.contains(".tos-scrollwrap-box {"));
        assert!(css.contains("max-height: 12rem; overflow-y: auto; overscroll-behavior: contain;"));
        assert!(
            css.contains(
                ".card, .panel, .price-card, .creds-card, .toc, details, .checkout-waiver-box, .tos-scrollwrap-box, .eligibility-note { border: 1px solid CanvasText; }"
            )
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checkout_forms_render_accessible_terms_scrollwrap_unlocked_for_no_js_ssr() {
        let legal = crate::legal::LegalConfig::default();
        let (_, home_html) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        let (_, pricing_html) = render_ssr_for_test("/pricing", legal, "https://s3nomi.net").await;

        assert_eq!(home_html.matches("class=\"tos-scrollwrap-box\"").count(), 1);
        assert_eq!(
            pricing_html.matches("class=\"tos-scrollwrap-box\"").count(),
            5,
            "Annual, 1-Yr Pass, 6-Mo Starter Pass, Renew, and Top-Up forms must each render a ToS scrollwrap"
        );
        for html in [&home_html, &pricing_html] {
            assert!(html.contains("role=\"region\""));
            assert!(html.contains("tabindex=\"0\""));
            assert!(html.contains("aria-live=\"polite\""));
            assert!(html.contains("target=\"_blank\""));
            assert!(html.contains("rel=\"noopener noreferrer\""));
            assert!(html.contains("href=\"/terms\""));
            assert!(html.contains("href=\"/privacy\""));
            assert!(html.contains("final and non-refundable"));
            let idx = html
                .find("name=\"confirm_immediate_provisioning\"")
                .unwrap();
            let start = html[..idx].rfind('<').unwrap();
            let end = idx + html[idx..].find('>').unwrap() + 1;
            let cb_tag = &html[start..end];
            assert!(
                !cb_tag.contains("disabled=\"\"") && !cb_tag.contains("disabled "),
                "raw No-JS SSR checkbox must remain enabled for progressive enhancement: {cb_tag}"
            );
        }
        assert!(pricing_html.contains("id=\"topup-tos-scrollbox\""));
        assert!(pricing_html.contains("id=\"renew-tos-scrollbox\""));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pricing_annual_fallback_renders_prepaid_pass_callout_and_skip_zip_js_bridge() {
        let legal = crate::legal::LegalConfig::default();
        let (_, en_html) = render_ssr_for_test(
            "/pricing?annual_fallback=1",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(en_html.contains("class=\"prepaid-fallback-callout\""));
        assert!(en_html.contains("href=\"#prepaid-pass\""));
        assert!(en_html.contains("href=\"#starter-pass\""));
        assert!(en_html.contains("Switch to 1-Year Prepaid Pass"));
        assert!(en_html.contains("Switch to 6-Month Starter Pass"));

        let (_, es_html) = render_ssr_for_test(
            "/es/pricing?annual_fallback=1",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(es_html.contains("class=\"prepaid-fallback-callout\""));
        assert!(es_html.contains("Cambiar al pase prepagado de 1 año"));

        let (_, ar_html) =
            render_ssr_for_test("/ar/pricing?annual_fallback=1", legal, "https://s3nomi.net").await;
        assert!(ar_html.contains("class=\"prepaid-fallback-callout\""));
        assert!(ar_html.contains("التبديل إلى بطاقة سنة واحدة"));

        let (_, clean_html) = render_ssr_for_test(
            "/pricing",
            crate::legal::LegalConfig::default(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!clean_html.contains("class=\"prepaid-fallback-callout\""));

        // Verify inline JS bridge configures postalCode:'never' and passes empty postal_code when enabled.
        let src = include_str!("app.rs");
        assert!(src.contains("postalCode: 'never'"));
        assert!(src.contains("postal_code: ''"));
        assert!(src.contains("payment_method_data"));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn welcome_secretless_topup_redacts_hydration_and_renders_credited_delta_only() {
        use http_body_util::BodyExt;

        let dir = std::env::temp_dir().join(format!(
            "s3nomi_site_app_welcome_6_14_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");

        let queue = crate::orders::OrderQueue::spawn(&orders_path)
            .await
            .unwrap();
        let sid_sl = "cs_live_secretless_topup_app_1";
        let sid_auth = "cs_live_auth_topup_app_2";
        let sid_sub = "cs_live_sub_quickstart_6_3";

        crate::orders::record_secretless_topup_marker(&orders_path, sid_sl).unwrap();
        queue
            .append(
                "evt_app_sl_1".into(),
                &serde_json::json!({
                    "event_id": "evt_app_sl_1",
                    "session_id": sid_sl,
                    "order_type": "topup",
                    "access_key_id": "AKIAAPPSECRETLESS001",
                    "quota_gb": "30",
                    "secret_authenticated": false,
                }),
            )
            .await
            .unwrap();
        queue
            .append(
                "evt_app_auth_2".into(),
                &serde_json::json!({
                    "event_id": "evt_app_auth_2",
                    "session_id": sid_auth,
                    "order_type": "topup",
                    "access_key_id": "AKIAAPPAUTHENTICATED2",
                    "quota_gb": "20",
                    "secret_authenticated": true,
                }),
            )
            .await
            .unwrap();

        let now_u64 = crate::orders::current_unix_secs();
        let blind_key = crate::orders::default_blind_index_key();
        let pr1_evt = |e: &str| crate::orders::blind_index_payment_ref(&blind_key, e).unwrap();
        let pr1_sid = |s: &str| {
            crate::orders::blind_index_payment_ref(&blind_key, &format!("session:{s}")).unwrap()
        };
        let results_content = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "event_id": pr1_evt("evt_app_sl_1"),
                "session_id": pr1_sid(sid_sl),
                "order_type": "topup",
                "tenant_id": "cus_secretless_leak_99",
                "bucket": "sn-secretless-leak-99",
                "access_key": "AKIAAPPSECRETLESS001",
                "quota_gb": 30,
                "monthly_quota_bytes": 41_875_931_136_i64,
                "yearly_quota_bytes": 139_586_437_120_i64,
                "provisioned_at": now_u64,
            }),
            serde_json::json!({
                "event_id": pr1_evt("evt_app_auth_2"),
                "session_id": pr1_sid(sid_auth),
                "order_type": "topup",
                "tenant_id": "cus_auth_ok_88",
                "bucket": "sn-auth-ok-88",
                "access_key": "AKIAAPPAUTHENTICATED2",
                "quota_gb": 20,
                "monthly_quota_bytes": 31_138_512_896_i64,
                "yearly_quota_bytes": 128_849_018_880_i64,
                "provisioned_at": now_u64,
            }),
            serde_json::json!({
                "event_id": pr1_evt("evt_app_sub_6_3"),
                "session_id": pr1_sid(sid_sub),
                "order_type": "subscription",
                "tenant_id": "cus_sub_6_3_ok",
                "bucket": "sn-a7k9m2p4q8r3t5v2",
                "access_key": "AKIAAPPSUB63OK000001",
                "secret_key": "SECRET_SUB_6_3_VALUE_0123456789ABCDEF012",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_u64,
            }),
        );
        std::fs::write(&results_path, results_content).unwrap();

        let mut stripe_cfg = crate::stripe::StripeConfig::from_env_with(|_| Ok(None));
        stripe_cfg.orders_path = orders_path.clone();
        stripe_cfg.site_url = "https://s3nomi.net".into();
        let lookup_guard = crate::stripe::StripeLookupGuard::new();
        let legal_cfg = crate::legal::LegalConfig::default();
        let app_release_cfg = crate::download::AppReleaseConfig::default();
        let origin = crate::legal::SiteOrigin("https://s3nomi.net".into());

        let _ = cached_leptos_route_list();
        let options = LeptosOptions::builder()
            .output_name("s3nomi_site")
            .site_root("target/site")
            .build();
        // `/welcome` uses `ssr=SsrMode::Async` (`leptos_routes_with_context` dispatches it to
        // `render_app_async_with_context`), never `InOrder` streaming.
        let render = |uri: String| {
            let stripe_c = stripe_cfg.clone();
            let queue_c = queue.clone();
            let guard_c = lookup_guard.clone();
            let legal_c = legal_cfg.clone();
            let rel_c = app_release_cfg.clone();
            let orig_c = origin.clone();
            let opts_c = options.clone();
            async move {
                let parsed: axum::http::Uri = uri.parse().unwrap();
                let req_detail_mode = crate::i18n::resolve_detail_mode_from_query(parsed.query());
                let h = leptos_axum::render_app_async_with_context(
                    move || {
                        provide_context(stripe_c.clone());
                        provide_context(queue_c.clone());
                        provide_context(guard_c.clone());
                        provide_context(crate::orders::WelcomeAdminRecoveryCap(false));
                        provide_context(legal_c.clone());
                        provide_context(rel_c.clone());
                        provide_context(orig_c.clone());
                        provide_context(req_detail_mode);
                    },
                    move || shell(opts_c.clone()),
                );
                let req = axum::http::Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("accept", "text/html")
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = h(req).await;
                assert_eq!(resp.status(), axum::http::StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };

        // 1. Secretless top-up SSR HTML & hydration `<script>` redacts tenant_id, bucket, and cumulative quotas!
        let html_sl = render(format!("/welcome?session_id={sid_sl}")).await;
        assert!(html_sl.contains("Top-Up Credited (+30 GiB)"));
        assert!(html_sl.contains("+30 GiB"));
        assert!(html_sl.contains("AKIAAPPSECRETLESS001"));
        assert!(!html_sl.contains("cus_secretless_leak_99"));
        assert!(!html_sl.contains("sn-secretless-leak-99"));
        assert!(!html_sl.contains("41875931136"));
        assert!(!html_sl.contains("139586437120"));
        assert!(!html_sl.contains("Tenant ID"));
        assert!(!html_sl.contains("Default Bucket"));
        assert!(!html_sl.contains("Monthly Quota Cap"));
        assert!(!html_sl.contains("Annual Quota Cap"));

        // 2. Secret-authenticated top-up continues rendering full account metadata & cumulative quotas!
        let html_auth = render(format!("/welcome?session_id={sid_auth}")).await;
        assert!(html_auth.contains("Storage Quota Top-Up Confirmed"));
        assert!(html_auth.contains("AKIAAPPAUTHENTICATED2"));
        assert!(html_auth.contains("cus_auth_ok_88"));
        assert!(html_auth.contains("sn-auth-ok-88"));
        assert!(html_auth.contains("Tenant ID"));
        assert!(html_auth.contains("Default Bucket"));
        assert!(html_auth.contains("Monthly Quota Cap"));
        assert!(html_auth.contains("Annual Quota Cap"));
        assert!(!html_auth.contains("s3nomi-cus-"));

        // 3a. Default Abridged Subscription Welcome SSR omits duplicate #app-quickstart and
        //     never echoes `session_id` into SSR `<header>`/`<footer>` controls.
        let html_sub_simple = render(format!("/welcome?session_id={sid_sub}")).await;
        assert!(html_sub_simple.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(!html_sub_simple.contains("id=\"app-quickstart\""));
        assert!(!html_sub_simple.contains("rclone crypt"));
        assert!(
            !html_sub_simple
                .split("<main")
                .next()
                .unwrap_or("")
                .contains("session_id")
                && !html_sub_simple
                    .split("</main>")
                    .nth(1)
                    .unwrap_or("")
                    .contains("session_id"),
            "SSR <header>/<footer> controls must never echo unverified session_id tokens"
        );

        // 3b. Advanced Subscription Welcome SSR (`?view=advanced`) shows Passphrase Setup kit note
        //     without duplicate #app-quickstart or legacy share strings.
        let html_sub = render(format!("/welcome?session_id={sid_sub}&view=advanced")).await;
        assert!(html_sub.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(!html_sub.contains("s3nomi-cus-"));
        assert!(!html_sub.contains("id=\"app-quickstart\""));
        assert!(!html_sub.contains("open-share"));
        assert!(!html_sub.contains("s3nomi.link"));
        assert!(html_sub.contains("Passphrase Setup"));

        let custom_welcome_rel = crate::download::AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            ..Default::default()
        };
        let custom_welcome_origin = crate::legal::SiteOrigin("https://s3nomi.net".into());
        let custom_welcome_legal = crate::legal::LegalConfig::default();
        let custom_welcome_options = LeptosOptions::builder()
            .output_name("s3nomi_site")
            .site_root("target/site")
            .build();
        let mut custom_stripe_cfg = crate::stripe::StripeConfig::from_env_with(|_| Ok(None));
        custom_stripe_cfg.orders_path = orders_path.clone();
        custom_stripe_cfg.site_url = "https://s3nomi.net".into();
        let custom_queue = crate::orders::OrderQueue::spawn(&orders_path)
            .await
            .unwrap();
        let custom_lookup_guard = crate::stripe::StripeLookupGuard::new();
        let custom_handler = leptos_axum::render_app_async_with_context(
            move || {
                provide_context(custom_stripe_cfg.clone());
                provide_context(custom_queue.clone());
                provide_context(custom_lookup_guard.clone());
                provide_context(crate::orders::WelcomeAdminRecoveryCap(false));
                provide_context(custom_welcome_legal.clone());
                provide_context(custom_welcome_rel.clone());
                provide_context(custom_welcome_origin.clone());
                provide_context(crate::i18n::DetailMode::Advanced);
            },
            move || shell(custom_welcome_options.clone()),
        );
        let custom_resp = custom_handler(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/welcome?session_id={sid_sub}&view=advanced"))
                .header("accept", "text/html")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(custom_resp.status(), axum::http::StatusCode::OK);
        let html_sub_custom = String::from_utf8(
            custom_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html_sub_custom.contains("content=\"https://vault.s3nomi.net\""));
        assert!(!html_sub_custom.contains("https://app.s3nomi.net"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn account_status_ui_hydration_metas_and_formatting_helpers() {
        // 1. Deterministic UTC timestamp & IEC meter readout formatting
        assert_eq!(
            format_unix_ms_utc(0).as_deref(),
            Some("1970-01-01 00:00:00 UTC")
        );
        assert_eq!(
            format_unix_ms_utc(1_709_251_199_000).as_deref(),
            Some("2024-02-29 23:59:59 UTC")
        );
        assert_eq!(format_unix_ms_utc(-1), None);
        assert_eq!(
            format_iec_meter_readout(15_247_133_900, 107_374_182_400, "annual storage"),
            "14.2 GiB of 100.0 GiB annual storage used"
        );
        assert_eq!(
            format_iec_meter_readout(2_097_152, 67_108_864, "manifest rescue reserve"),
            "2.0 MiB of 64.0 MiB manifest rescue reserve used"
        );

        // 2. Wire parser decodes snapshot + notices and handles error codes cleanly
        let sep = WIRE_CLAIM_SEP;
        let nsep = WIRE_NOTICE_SEP;
        let fsep = WIRE_NOTICE_FIELD_SEP;
        let notice_wire = [
            "ntc_dmca_1",
            "1709251199000",
            "2024-02-29 23:59:59 UTC",
            "dmca_takedown",
            "",
            "sn-bkt615",
            "dmca_512c",
            "1710460799000",
            "",
            "0",
        ]
        .join(&fsep.to_string());
        let ok_wire = [
            "200",
            "ok",
            "0",
            "cus_wire615",
            "AKIAWIRE615000000001",
            "sn-bkt615",
            "0",
            "LapsedNaturalExpiry",
            "1709251199000",
            "",
            "1711843200000",
            "",
            "9019431321",
            "107374182400",
            "1073741824",
            "15247133900",
            "2147483648",
            "",
            "3221225472",
            "",
            "2097152",
            "67108864",
            notice_wire.as_str(),
        ]
        .join(&sep.to_string());
        match parse_wire_account_status_response(&ok_wire) {
            WireAccountStatusOutcome::Snapshot(snap) => {
                assert_eq!(snap.access_key, "AKIAWIRE615000000001");
                assert!(!snap.is_active);
                assert_eq!(
                    snap.deactivation_reason.as_deref(),
                    Some("LapsedNaturalExpiry")
                );
                assert_eq!(
                    snap.subscription_expires_at_utc.as_deref(),
                    Some("2024-02-29 23:59:59 UTC")
                );
                assert_eq!(snap.max_bandwidth_bytes, Some(107_374_182_400 * 3));
                assert_eq!(snap.max_egress_bytes, Some(107_374_182_400 * 10));
                assert_eq!(snap.notices.len(), 1);
                assert!(is_dmca_notice(&snap.notices[0]));
                assert!(!snap.notices[0].acknowledged);
            }
            other => panic!("expected Snapshot, got {other:?}"),
        }
        assert!(matches!(
            parse_wire_account_status_response(&format!("401{sep}invalid_credentials{sep}0")),
            WireAccountStatusOutcome::ActionError {
                message: ref m,
                creds_invalid: true,
            } if m.contains("Could not verify")
        ));
        assert!(matches!(
            parse_wire_account_status_response(&format!("429{sep}rate_limited{sep}19")),
            WireAccountStatusOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("19 seconds")
        ));
        assert!(matches!(
            parse_wire_account_status_response(&format!("0{sep}network_error{sep}0")),
            WireAccountStatusOutcome::ActionError {
                message: ref m,
                creds_invalid: false,
            } if m.contains("interrupted")
        ));
        let _ = nsep;

        // 3. `/pricing` SSR renders `#account-status` with `action="/account/status"`, `META_SHA256_CLI`,
        //    and zero `role="alert"`, while `?status_error=*` displays exact error alerts!
        let legal = crate::legal::LegalConfig::default();
        let rel_with_cli = crate::download::AppReleaseConfig {
            sha256_cli: Some(
                "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2".into(),
            ),
            ..Default::default()
        };
        let (_, pr_html) = render_ssr_for_test_with_release(
            "/pricing",
            legal.clone(),
            rel_with_cli.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("id=\"account-status\""));
        assert!(pr_html.contains("action=\"/account/status\""));
        assert!(pr_html.contains(
            "name=\"s3nomi-sha256-cli\" content=\"f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2\""
        ));

        for (uri, snippet) in [
            (
                "/pricing?status_error=invalid_credentials",
                "Could not verify those S3 credentials",
            ),
            (
                "/pricing?status_error=rate_limited",
                "Too many account status attempts",
            ),
            (
                "/pricing?status_error=invalid_request",
                "Duplicate or malformed parameters were rejected",
            ),
            (
                "/pricing?status_error=unavailable&ref=abcd1234",
                "<code>abcd1234</code>",
            ),
        ] {
            let (_, err_html) = render_ssr_for_test_with_release(
                uri,
                legal.clone(),
                rel_with_cli.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert!(err_html.contains("role=\"alert\""), "uri={uri}");
            assert!(err_html.contains(snippet), "uri={uri} missing {snippet}");
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn binary_gib_quota_labels_clarification_and_cycle_math_render_across_routes() {
        let legal = crate::legal::LegalConfig::default();

        // Positive & negative unit checks across `/`, `/pricing`, `/faq`, `/welcome`, and `404`
        for (uri, expected_status, expected_gib_snippets) in [
            (
                "/",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB per month (100 GiB per year)",
                    "8.4 GiB/month (100 GiB/year)",
                    "10 GiB top-ups",
                ],
            ),
            (
                "/pricing",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB/mo",
                    "100 GiB/yr",
                    "10 GiB top-ups",
                    "10–100 GiB",
                    "1,073,741,824 bytes",
                    "1.074 GB",
                ],
            ),
            (
                "/faq",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB/month and 100 GiB/year",
                    "10–100 GiB",
                    "1,073,741,824 bytes",
                    "1.074 GB",
                    "92.4 GiB",
                    "7.6 GiB",
                    "331–365",
                ],
            ),
            (
                "/welcome",
                axum::http::StatusCode::OK,
                vec!["10–100 GiB top-up"],
            ),
            (
                "/does-not-exist-5-5",
                axum::http::StatusCode::NOT_FOUND,
                vec![],
            ),
        ] {
            let (status, html) =
                render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            assert_eq!(status, expected_status, "uri={uri}");
            for snippet in expected_gib_snippets {
                assert!(
                    html.contains(snippet),
                    "uri={uri} expected positive snippet {snippet:?}"
                );
            }
            for mislabelled in ["8.4 GB", "100 GB", "10 GB", "50 GB"] {
                assert!(
                    !html.contains(mislabelled),
                    "uri={uri} must not contain mislabelled storage unit {mislabelled:?}"
                );
            }
        }
    }

    #[test]
    fn welcome_revealed_credentials_locale_override_never_remounts_or_clears_flag() {
        use leptos::prelude::{Memo, Owner, RwSignal};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let owner = Owner::new();
        owner.with(|| {
            let in_mem = InMemoryLocaleOverride(RwSignal::new(None));
            let one_time_live = OneTimeSecretLiveFlag(RwSignal::new(false));
            provide_context(in_mem);
            provide_context(one_time_live);
            provide_context(SiteLocale::En);
            provide_context(crate::legal::LegalConfig::default());
            provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
            provide_context(crate::download::AppReleaseConfig::default());

            let session_id = RwSignal::new("cs_live_616_reactive_test_0001".to_string());
            let claimed_creds = RwSignal::new(Some(HydratedClaimedCredentials {
                session_id: "cs_live_616_reactive_test_0001".to_string(),
                order_type: "new".to_string(),
                tenant_id: "cus_616reactive".to_string(),
                bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
                access_key: "AKIA616REACTIVE00001".to_string(),
                secret_key: Zeroizing::new(
                    "REACTIVE_616_SECRET_0123456789ABCDEFGHIJK".to_string(),
                ),
                endpoint_url: "https://s3.s3nomi.net".to_string(),
                quota_gb: 100,
                monthly_quota_bytes: 9_019_431_322,
                yearly_quota_bytes: 107_374_182_400,
            }));
            let saved_confirmed = RwSignal::new(false);
            let hydrated = RwSignal::new(true);

            let outer_runs = Arc::new(AtomicUsize::new(0));
            let cleanup_runs = Arc::new(AtomicUsize::new(0));
            let child_owner_slot: StoredValue<Option<Owner>> = StoredValue::new(None);

            let outer_runs_c = Arc::clone(&outer_runs);
            let cleanup_runs_c = Arc::clone(&cleanup_runs);

            // Mirrors `Welcome()`'s outer Suspense branch order: `claimed_creds` check precedes
            // `active_locale()`, so mutating `InMemoryLocaleOverride` must NOT re-run this memo
            // or unmount `<WelcomeRevealedCredentials />`.
            let outer_branch = Memo::new(move |_| {
                outer_runs_c.fetch_add(1, Ordering::SeqCst);
                let _old = child_owner_slot.try_update_value(|slot| slot.take()).flatten();
                let sid = session_id.get();
                if let Some(creds) = claimed_creds.get().filter(|c| c.session_id == sid) {
                    let child = Owner::current().map(|p| p.child()).unwrap_or_default();
                    let _view = child.with(|| {
                        let cr = Arc::clone(&cleanup_runs_c);
                        on_cleanup(move || {
                            cr.fetch_add(1, Ordering::SeqCst);
                        });
                        view! {
                            <WelcomeRevealedCredentials
                                creds=creds
                                hydrated=hydrated
                            />
                        }
                    });
                    child_owner_slot.set_value(Some(child));
                    return true;
                }
                let _loc = active_locale();
                false
            });
            let inner_locale_probe = Memo::new(move |_| active_locale());

            assert!(outer_branch.get());
            assert_eq!(inner_locale_probe.get(), SiteLocale::En);
            assert_eq!(outer_runs.load(Ordering::SeqCst), 1);
            assert_eq!(cleanup_runs.load(Ordering::SeqCst), 0);
            assert!(one_time_live.0.get_untracked());
            assert_eq!(in_mem.0.get_untracked(), None);

            for next_loc in [SiteLocale::Es, SiteLocale::Ar, SiteLocale::Zh] {
                in_mem.0.set(Some(next_loc));
                assert!(outer_branch.get());
                assert_eq!(inner_locale_probe.get(), next_loc);
                assert_eq!(
                    outer_runs.load(Ordering::SeqCst),
                    1,
                    "InMemoryLocaleOverride({next_loc:?}) must NOT re-run outer Welcome branch"
                );
                assert_eq!(
                    cleanup_runs.load(Ordering::SeqCst),
                    0,
                    "InMemoryLocaleOverride({next_loc:?}) must NOT unmount WelcomeRevealedCredentials"
                );
                assert!(
                    one_time_live.0.get_untracked(),
                    "OneTimeSecretLiveFlag must remain true across {next_loc:?}"
                );
                assert_eq!(
                    in_mem.0.get_untracked(),
                    Some(next_loc),
                    "InMemoryLocaleOverride must NOT be cleared to None on {next_loc:?}"
                );
            }

            // Verify rendering `<WelcomeRevealedCredentials />` in its own inner observer
            // renders the localized `Zh` UI without clearing `InMemoryLocaleOverride`.
            let zh_creds = claimed_creds.get_untracked().unwrap();
            let zh_probe_owner = Owner::current().map(|p| p.child()).unwrap_or_default();
            let zh_html = zh_probe_owner.with(|| {
                view! {
                    <WelcomeRevealedCredentials
                        creds=zh_creds
                        hydrated=hydrated
                    />
                }
                .to_html()
            });
            assert!(zh_html.contains("AKIA616REACTIVE00001"));
            assert!(zh_html.contains(crate::i18n::welcome::welcome_copy(SiteLocale::Zh).revealed_h1));
            assert_eq!(in_mem.0.get_untracked(), Some(SiteLocale::Zh));
            drop(zh_probe_owner);
            assert_eq!(in_mem.0.get_untracked(), Some(SiteLocale::Zh));

            // Also verify `<RotatedCredentialsReveal />` does not clear `InMemoryLocaleOverride`
            // on mount or across `Es -> Ar -> Zh` locale changes.
            let rotated = HydratedRotatedCredentials {
                tenant_id: "cus_616rotated".to_string(),
                bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
                old_access_key: "AKIA616OLDKEY0000001".to_string(),
                access_key: "AKIA616ROTATED000002".to_string(),
                secret_key: Zeroizing::new(
                    "ROTATED_616_SECRET_0123456789ABCDEFGHIJKL".to_string(),
                ),
                endpoint_url: "https://s3.s3nomi.net".to_string(),
                monthly_quota_bytes: 9_019_431_322,
                yearly_quota_bytes: 107_374_182_400,
            };
            let rot_child = Owner::current().map(|p| p.child()).unwrap_or_default();
            let rot_html = rot_child.with(|| {
                view! {
                    <RotatedCredentialsReveal
                        creds=rotated
                        saved_confirmed=saved_confirmed
                        hydrated=hydrated
                    />
                }
                .to_html()
            });
            assert!(rot_html.contains("AKIA616ROTATED000002"));
            assert!(one_time_live.0.get_untracked());
            assert_eq!(in_mem.0.get_untracked(), Some(SiteLocale::Zh));

            // Dropping the child owner runs `on_cleanup`, resetting `OneTimeSecretLiveFlag`
            // while STILL preserving `InMemoryLocaleOverride`.
            drop(rot_child);
            assert!(!one_time_live.0.get_untracked());
            assert_eq!(in_mem.0.get_untracked(), Some(SiteLocale::Zh));
        });
    }

    #[test]
    fn detail_mode_in_memory_override_preserves_live_secrets_and_updates_rotated_note() {
        use leptos::prelude::{Memo, Owner, RwSignal};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let owner = Owner::new();
        owner.with(|| {
            let in_mem_loc = InMemoryLocaleOverride(RwSignal::new(None));
            let in_mem_detail = InMemoryDetailModeOverride(RwSignal::new(None));
            let one_time_live = OneTimeSecretLiveFlag(RwSignal::new(false));
            provide_context(in_mem_loc);
            provide_context(in_mem_detail);
            provide_context(one_time_live);
            provide_context(SiteLocale::En);
            provide_context(crate::i18n::DetailMode::Simple);
            provide_context(crate::legal::LegalConfig::default());
            provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
            provide_context(crate::download::AppReleaseConfig::default());

            let cleanup_runs = Arc::new(AtomicUsize::new(0));
            let saved_confirmed = RwSignal::new(false);
            let hydrated = RwSignal::new(true);

            let rot_child = Owner::current().map(|p| p.child()).unwrap_or_default();
            let cleanup_c = Arc::clone(&cleanup_runs);
            let _mounted = rot_child.with(|| {
                on_cleanup(move || {
                    cleanup_c.fetch_add(1, Ordering::SeqCst);
                });
                view! {
                    <RotatedCredentialsReveal
                        creds=HydratedRotatedCredentials {
                            tenant_id: "cus_detail_toggle".to_string(),
                            bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
                            old_access_key: "AKIADETAILOLD0000001".to_string(),
                            access_key: "AKIADETAILNEW0000002".to_string(),
                            secret_key: Zeroizing::new(
                                "DETAIL_TOGGLE_SECRET_0123456789ABCDEFGHIJK".to_string(),
                            ),
                            endpoint_url: "https://s3.s3nomi.net".to_string(),
                            monthly_quota_bytes: 9_019_431_322,
                            yearly_quota_bytes: 107_374_182_400,
                        }
                        saved_confirmed=saved_confirmed
                        hydrated=hydrated
                    />
                }
            });
            let mode_probe = Memo::new(move |_| active_detail_mode());
            assert_eq!(mode_probe.get(), crate::i18n::DetailMode::Simple);
            assert!(one_time_live.0.get_untracked());
            assert_eq!(cleanup_runs.load(Ordering::SeqCst), 0);

            for next_mode in [
                crate::i18n::DetailMode::Advanced,
                crate::i18n::DetailMode::Simple,
                crate::i18n::DetailMode::Advanced,
            ] {
                in_mem_detail.0.set(Some(next_mode));
                assert_eq!(mode_probe.get(), next_mode);
                assert_eq!(
                    cleanup_runs.load(Ordering::SeqCst),
                    0,
                    "toggling InMemoryDetailModeOverride({next_mode:?}) must never unmount live secret view"
                );
                assert!(one_time_live.0.get_untracked());
            }

            // Render in Simple vs Advanced to verify `rotate_unchanged_note` vs `rotated_unchanged_note`.
            in_mem_detail
                .0
                .set(Some(crate::i18n::DetailMode::Simple));
            let simple_html = Owner::current()
                .map(|p| p.child())
                .unwrap_or_default()
                .with(|| {
                    view! {
                        <RotatedCredentialsReveal
                            creds=HydratedRotatedCredentials {
                                tenant_id: "cus_detail_toggle".to_string(),
                                bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
                                old_access_key: "AKIADETAILOLD0000001".to_string(),
                                access_key: "AKIADETAILNEW0000002".to_string(),
                                secret_key: Zeroizing::new(
                                    "DETAIL_TOGGLE_SECRET_0123456789ABCDEFGHIJK".to_string(),
                                ),
                                endpoint_url: "https://s3.s3nomi.net".to_string(),
                                monthly_quota_bytes: 9_019_431_322,
                                yearly_quota_bytes: 107_374_182_400,
                            }
                            saved_confirmed=saved_confirmed
                            hydrated=hydrated
                        />
                    }
                    .to_html()
                });
            assert!(
                simple_html.contains(
                    crate::i18n::pricing_download_simple::pricing_simple_copy(SiteLocale::En)
                        .rotate_unchanged_note
                )
            );

            in_mem_detail
                .0
                .set(Some(crate::i18n::DetailMode::Advanced));
            let adv_html = Owner::current()
                .map(|p| p.child())
                .unwrap_or_default()
                .with(|| {
                    view! {
                        <RotatedCredentialsReveal
                            creds=HydratedRotatedCredentials {
                                tenant_id: "cus_detail_toggle".to_string(),
                                bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
                                old_access_key: "AKIADETAILOLD0000001".to_string(),
                                access_key: "AKIADETAILNEW0000002".to_string(),
                                secret_key: Zeroizing::new(
                                    "DETAIL_TOGGLE_SECRET_0123456789ABCDEFGHIJK".to_string(),
                                ),
                                endpoint_url: "https://s3.s3nomi.net".to_string(),
                                monthly_quota_bytes: 9_019_431_322,
                                yearly_quota_bytes: 107_374_182_400,
                            }
                            saved_confirmed=saved_confirmed
                            hydrated=hydrated
                        />
                    }
                    .to_html()
                });
            assert!(adv_html.contains("Master Passphrase"));
            assert!(adv_html.contains("prefix-preserving SIV path encryption"));
            drop(rot_child);
        });
    }

    #[cfg(feature = "ssr")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wcag_2_1_aaa_screen_reader_hardening_suite() {
        use http_body_util::BodyExt;
        let legal = crate::legal::LegalConfig::default();
        let css = include_str!("../style/main.css");

        // Helper: extract every `<nav ...>` `aria-label="..."` from rendered HTML.
        fn extract_nav_aria_labels(html: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut rest = html;
            while let Some(pos) = rest.find("<nav ") {
                let after = &rest[pos + 5..];
                let tag_end = after.find('>').expect("closing > on <nav>");
                let attrs = &after[..tag_end];
                let lbl_pos = attrs
                    .find("aria-label=\"")
                    .expect("every <nav> must have aria-label");
                let lbl_after = &attrs[lbl_pos + "aria-label=\"".len()..];
                let lbl_end = lbl_after.find('"').expect("closing quote on aria-label");
                let lbl = &lbl_after[..lbl_end];
                assert!(!lbl.trim().is_empty(), "<nav aria-label> must be non-empty");
                out.push(lbl.to_string());
                rest = &after[tag_end + 1..];
            }
            out
        }

        // Helper: find opening tag containing `marker` and return its slice `<tag ...>`.
        fn find_opening_tag<'a>(html: &'a str, marker: &str) -> &'a str {
            let idx = html
                .find(marker)
                .unwrap_or_else(|| panic!("missing tag marker {marker:?}"));
            let start = if marker.starts_with('<') {
                idx
            } else {
                html[..idx].rfind('<').expect("opening <")
            };
            let end = html[idx..].find('>').expect("closing >") + idx;
            &html[start..=end]
        }

        // Helper: verify every `<p class="price">...</p>` marks visual currency spans `aria-hidden="true"`
        // and pairs them with a `<span class="visually-hidden">...</span>` full-currency phrase.
        fn assert_price_blocks_accessible(html: &str, path: &str, expected_sr_substrings: &[&str]) {
            let mut rest = html;
            let mut count = 0usize;
            while let Some(pos) = rest.find("<p class=\"price\">") {
                let after = &rest[pos + "<p class=\"price\">".len()..];
                let end = after.find("</p>").expect("closing </p> for .price");
                let block = &after[..end];
                assert!(
                    block.contains("<span class=\"visually-hidden\">"),
                    "{path} price block missing .visually-hidden readout: {block}"
                );
                for cls in ["class=\"currency\"", "class=\"amount\"", "class=\"per\""] {
                    let span_tag = find_opening_tag(block, cls);
                    assert!(
                        span_tag.contains("aria-hidden=\"true\""),
                        "{path} price block missing aria-hidden on {cls}: {span_tag}"
                    );
                }
                if let Some(expected) = expected_sr_substrings.get(count) {
                    assert!(
                        block.contains(expected),
                        "{path} price block #{count} missing expected SR phrase {expected:?}: {block}"
                    );
                }
                count += 1;
                rest = &after[end + 4..];
            }
            assert_eq!(
                count,
                expected_sr_substrings.len(),
                "unexpected <p class=\"price\"> count on {path}"
            );
        }

        // (a) + (b) Cross-locale checks across all 6 `SiteLocale`s: cohesive price SR readouts,
        //     `#s3nomi-route-announcer`, distinct `<nav aria-label=...>` landmarks, `.table-scroll`
        //     keyboard region, and `lang="en" dir="ltr"` on `<pre>` technical blocks.
        for loc in ALL_LOCALES {
            let home_path = loc.localize_path("/");
            let (_, home_html) =
                render_ssr_for_test(&home_path, legal.clone(), "https://s3nomi.net").await;
            let announcer_tag = find_opening_tag(&home_html, "id=\"s3nomi-route-announcer\"");
            assert!(announcer_tag.contains("class=\"visually-hidden\""));
            assert!(announcer_tag.contains("role=\"status\""));
            assert!(announcer_tag.contains("aria-live=\"polite\""));
            assert!(announcer_tag.contains("aria-atomic=\"true\""));
            let expected_home_price = format_price_sr_annual(loc, PRICE_USD);
            assert_price_blocks_accessible(&home_html, &home_path, &[&expected_home_price]);
            assert!(home_html.contains("id=\"view-mode-header\""));
            assert!(home_html.contains("id=\"view-mode-footer\""));
            assert!(home_html.contains("aria-pressed=\"false\""));

            let adv_home_path = format!("{home_path}?view=advanced");
            let (_, adv_home_html) =
                render_ssr_for_test(&adv_home_path, legal.clone(), "https://s3nomi.net").await;
            assert!(adv_home_html.contains("aria-pressed=\"true\""));
            assert!(adv_home_html.contains("lang=\"en\" dir=\"ltr\""));

            let pricing_path = loc.localize_path("/pricing");
            let (_, pricing_html) =
                render_ssr_for_test(&pricing_path, legal.clone(), "https://s3nomi.net").await;
            let expected_annual_sr = format_annual_price_sr(loc, PRICE_USD);
            let p_copy = pricing_copy(loc);
            let expected_pass_sr = format!("${PRICE_USD} USD {}", p_copy.pass_h2);
            let expected_starter_sr =
                format!("${STARTER_PASS_PRICE_USD} USD {}", p_copy.starter_h2);
            let expected_topup_sr =
                format_topup_price_sr(loc, TOPUP_PRICE_USD, TOPUP_QUOTA_GB, MAX_TOPUP_QUANTITY);
            assert_price_blocks_accessible(
                &pricing_html,
                &pricing_path,
                &[
                    &expected_annual_sr,
                    &expected_pass_sr,
                    &expected_starter_sr,
                    &expected_topup_sr,
                ],
            );

            for sub_path in ["/", "/docs", "/terms", "/privacy", "/law-enforcement"] {
                let localized = loc.localize_path(sub_path);
                let (_, page_html) =
                    render_ssr_for_test(&localized, legal.clone(), "https://s3nomi.net").await;
                let navs = extract_nav_aria_labels(&page_html);
                let expected_nav_count = if sub_path == "/" { 2 } else { 3 };
                assert_eq!(
                    navs.len(),
                    expected_nav_count,
                    "unexpected <nav> count on {localized}: {navs:?}"
                );
                let unique: std::collections::HashSet<&str> =
                    navs.iter().map(|s| s.as_str()).collect();
                assert_eq!(
                    unique.len(),
                    navs.len(),
                    "duplicate <nav aria-label> values on {localized}: {navs:?}"
                );
                if sub_path == "/docs" {
                    let ts_tag = find_opening_tag(&page_html, "class=\"table-scroll\"");
                    assert!(ts_tag.contains("tabindex=\"0\""));
                    assert!(ts_tag.contains("role=\"region\""));
                    assert!(ts_tag.contains("aria-labelledby=\"coords\""));
                    assert_eq!(page_html.matches("<pre").count(), 0);

                    let adv_docs_uri = format!("{localized}?view=advanced");
                    let (_, adv_docs_html) =
                        render_ssr_for_test(&adv_docs_uri, legal.clone(), "https://s3nomi.net")
                            .await;
                    let adv_ts_tag = find_opening_tag(&adv_docs_html, "class=\"table-scroll\"");
                    assert!(adv_ts_tag.contains("tabindex=\"0\""));
                    assert!(adv_ts_tag.contains("role=\"region\""));
                    assert!(adv_ts_tag.contains("aria-labelledby=\"coords\""));
                    assert_eq!(
                        adv_docs_html
                            .matches("<pre tabindex=\"0\" aria-label=\"")
                            .count(),
                        5
                    );
                    assert_eq!(
                        adv_docs_html.matches("\" lang=\"en\" dir=\"ltr\">").count(),
                        5
                    );
                }
                if sub_path == "/law-enforcement" {
                    let ts_tag = find_opening_tag(&page_html, "class=\"table-scroll\"");
                    assert!(ts_tag.contains("tabindex=\"0\""));
                    assert!(ts_tag.contains("role=\"region\""));
                    assert!(ts_tag.contains("aria-labelledby=\"sca\""));
                }
            }
        }

        // Verify English exact phrases & `/download` `<pre>` `lang="en" dir="ltr"` (0 in Abridged, 3 in Advanced)
        let (_, dl_simple_html) =
            render_ssr_for_test("/download", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(dl_simple_html.matches("<pre").count(), 0);
        let (_, dl_html) = render_ssr_for_test(
            "/download?view=advanced",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(dl_html.matches("\" lang=\"en\" dir=\"ltr\">").count(), 3);
        let (_, en_home) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert!(en_home.contains("<span class=\"visually-hidden\">$100 USD per year</span>"));
        let (_, en_pricing) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert!(en_pricing.contains("<span class=\"visually-hidden\">$10 USD per 10 GiB top-up"));

        // (c) Programmatic form error binding (`aria-invalid="true"` + matching `aria-describedby` + alert `id`)
        for (uri, alert_id, expected_controls) in [
            (
                "/pricing?checkout_error=waiver_required",
                "checkout-error-alert",
                vec!["id=\"checkout-waiver\""],
            ),
            (
                "/pricing?topup_error=invalid_key",
                "topup-error-alert",
                vec!["id=\"topup-access-key-id\""],
            ),
            (
                "/pricing?topup_error=invalid_quantity",
                "topup-error-alert",
                vec!["id=\"topup-quantity\""],
            ),
            (
                "/pricing?topup_error=waiver_required",
                "topup-error-alert",
                vec!["id=\"topup-waiver\""],
            ),
            (
                "/pricing?billing_error=invalid_credentials",
                "billing-error-alert",
                vec![
                    "id=\"billing-access-key-id\"",
                    "id=\"billing-secret-access-key\"",
                ],
            ),
            (
                "/pricing?rotate_error=invalid_credentials",
                "rotate-error-alert",
                vec![
                    "id=\"rotate-access-key-id\"",
                    "id=\"rotate-secret-access-key\"",
                ],
            ),
            (
                "/pricing?rotate_error=confirm_required",
                "rotate-error-alert",
                vec!["id=\"confirm-rotate-key\""],
            ),
            (
                "/pricing?status_error=invalid_credentials",
                "status-error-alert",
                vec![
                    "id=\"status-access-key-id\"",
                    "id=\"status-secret-access-key\"",
                ],
            ),
        ] {
            let (_, err_html) = render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            let alert_tag = find_opening_tag(&err_html, &format!("id=\"{alert_id}\""));
            assert!(
                alert_tag.contains("class=\"alert\"") && alert_tag.contains("role=\"alert\""),
                "{uri} missing alert id={alert_id}: {alert_tag}"
            );
            for ctrl_marker in expected_controls {
                let attrs = find_opening_tag(&err_html, ctrl_marker);
                assert!(
                    attrs.contains("aria-invalid=\"true\""),
                    "{uri} control {ctrl_marker} missing aria-invalid=\"true\": {attrs}"
                );
                assert!(
                    attrs.contains("aria-describedby=\"") && attrs.contains(alert_id),
                    "{uri} control {ctrl_marker} missing aria-describedby referencing {alert_id}: {attrs}"
                );
            }
        }

        // Non-credential / post-authentication query errors must render `#*-error-alert` WITHOUT
        // setting `aria-invalid="true"` on credential inputs
        for (uri, alert_id, cred_controls) in [
            (
                "/pricing?rotate_error=inactive_account",
                "rotate-error-alert",
                [
                    "id=\"rotate-access-key-id\"",
                    "id=\"rotate-secret-access-key\"",
                ],
            ),
            (
                "/pricing?billing_error=no_stripe_customer",
                "billing-error-alert",
                [
                    "id=\"billing-access-key-id\"",
                    "id=\"billing-secret-access-key\"",
                ],
            ),
            (
                "/pricing?status_error=rate_limited",
                "status-error-alert",
                [
                    "id=\"status-access-key-id\"",
                    "id=\"status-secret-access-key\"",
                ],
            ),
        ] {
            let (_, non_cred_html) =
                render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            let alert_tag = find_opening_tag(&non_cred_html, &format!("id=\"{alert_id}\""));
            assert!(
                alert_tag.contains("class=\"alert\"") && alert_tag.contains("role=\"alert\""),
                "{uri} missing alert id={alert_id}: {alert_tag}"
            );
            for ctrl_marker in cred_controls {
                let attrs = find_opening_tag(&non_cred_html, ctrl_marker);
                assert!(
                    !attrs.contains("aria-invalid=\"true\""),
                    "{uri} control {ctrl_marker} must NOT set aria-invalid=\"true\" on non-credential error: {attrs}"
                );
            }
        }

        // Confirm Home (`/`) never emits dangling `checkout-error-alert` references in `aria-describedby`
        let (_, home_waiver_query_html) = render_ssr_for_test(
            "/?checkout_error=waiver_required",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!home_waiver_query_html.contains("id=\"checkout-error-alert\""));
        let home_waiver_attrs = find_opening_tag(&home_waiver_query_html, "id=\"checkout-waiver\"");
        assert!(
            !home_waiver_attrs.contains("checkout-error-alert"),
            "Home CheckoutForm must not reference missing #checkout-error-alert: {home_waiver_attrs}"
        );
        assert!(!home_waiver_attrs.contains("aria-invalid=\"true\""));

        // (d) Cryptographic widget speech helpers + single-`<path>` QR SVG shell + `<ol dir="ltr" lang="en">` BIP-39
        assert_eq!(
            format_pairing_code_for_screen_reader("K7M4-9R2W-T8X3"),
            "K 7 M 4 \u{2014} 9 R 2 W \u{2014} T 8 X 3"
        );
        assert_eq!(
            format_pairing_code_for_screen_reader("k7m49r2wt8x3"),
            "K 7 M 4 \u{2014} 9 R 2 W \u{2014} T 8 X 3"
        );
        let qr_svg = render_accessible_single_path_svg_shell(
            "qr-vault",
            "qr-vault-title",
            "s3nomi Recovery Kit QR",
            29,
            "M0 0h7v7H0z",
        );
        assert!(qr_svg.contains("role=\"img\""));
        assert!(qr_svg.contains("aria-labelledby=\"qr-vault-title\""));
        assert!(qr_svg.contains("focusable=\"false\""));
        assert!(qr_svg.contains("<title id=\"qr-vault-title\">s3nomi Recovery Kit QR</title>"));
        assert_eq!(qr_svg.matches("<path ").count(), 1);
        assert_eq!(qr_svg.matches("<rect ").count(), 1);
        assert!(qr_svg.contains("aria-hidden=\"true\""));

        let words = [
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
        ];
        let bip39_html = render_accessible_bip39_list_html(&words);
        assert!(
            bip39_html
                .starts_with("<ol class=\"bip39-list\" role=\"list\" dir=\"ltr\" lang=\"en\">")
        );
        assert!(bip39_html.contains("<span class=\"bip39-idx\">1.</span> <code>abandon</code>"));
        assert!(bip39_html.contains("<span class=\"bip39-idx\">24.</span> <code>actual</code>"));

        // (e) `.copy-btn` & `.btn-sm` `min-height: 2.75rem` (44px WCAG 2.5.5 AAA) & `.bip39-list` / `.qr-svg` CSS
        assert!(
            css.contains(".copy-btn {") && css.contains("min-height: 2.75rem; min-width: 2.75rem;"),
            ".copy-btn must enforce >= 2.75rem x 2.75rem (44x44px) touch target"
        );
        assert!(
            css.contains(".btn-sm { min-height: 2.75rem;")
                && !css.contains(".btn-sm { min-height: 2.25rem;"),
            ".btn-sm must enforce >= 2.75rem (44px) touch target"
        );
        assert!(css.contains(".bip39-list {"));
        assert!(css.contains(".qr-svg {"));
        assert!(css.contains(".secret-input-row {"));

        // (f) `/welcome` pending polling does not embed 1-second ticking counters inside `aria-live`,
        //     throttles milestones (`0s`, `15s`, `30s`, `60s`, terminal), and downgrades `already_claimed`
        //     from `role="alert"` to `role="note"`.
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 0, false),
            Some(WelcomePollMilestone::Entry)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 2, false),
            Some(WelcomePollMilestone::Entry)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 10, false),
            Some(WelcomePollMilestone::Entry)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 18, false),
            Some(WelcomePollMilestone::Elapsed15s)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 30, false),
            Some(WelcomePollMilestone::Elapsed30s)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 45, false),
            Some(WelcomePollMilestone::Elapsed30s)
        );
        assert_eq!(
            compute_welcome_poll_milestone("pending", false, 60, true),
            Some(WelcomePollMilestone::Paused60s)
        );
        assert_eq!(
            compute_welcome_poll_milestone("provisioned", true, 5, false),
            Some(WelcomePollMilestone::ReadyToReveal)
        );
        assert_eq!(
            compute_welcome_poll_milestone("awaiting_payment", false, 5, false),
            Some(WelcomePollMilestone::AwaitingPayment)
        );

        let dir =
            std::env::temp_dir().join(format!("s3nomi_site_app_wcag_6_17_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let sid_pending = "cs_live_617_pending_00001";
        let sid_claimed = "cs_live_617_claimed_00001";
        let sid_awaiting = "cs_live_617_awaiting_00001";
        let queue = crate::orders::OrderQueue::spawn(&orders_path)
            .await
            .unwrap();
        crate::orders::record_awaiting_async_order(
            &orders_path,
            sid_awaiting,
            "subscription",
            "awaiting_payment",
        )
        .unwrap();
        queue
            .append(
                "evt_617_pending".into(),
                &serde_json::json!({
                    "event_id": "evt_617_pending",
                    "session_id": sid_pending,
                    "order_type": "subscription",
                }),
            )
            .await
            .unwrap();
        queue
            .append(
                "evt_617_claimed".into(),
                &serde_json::json!({
                    "event_id": "evt_617_claimed",
                    "session_id": sid_claimed,
                    "order_type": "subscription",
                }),
            )
            .await
            .unwrap();
        let now_u64 = crate::orders::current_unix_secs();
        let blind_key = crate::orders::default_blind_index_key();
        std::fs::write(
            &results_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": crate::orders::blind_index_payment_ref(&blind_key, "evt_617_claimed").unwrap(),
                    "session_id": crate::orders::blind_index_payment_ref(&blind_key, &format!("session:{sid_claimed}")).unwrap(),
                    "order_type": "subscription",
                    "tenant_id": "cus_617",
                    "bucket": "sn-617claimed00001",
                    "access_key": "AKIA617CLAIMED00001",
                    "endpoint_url": "https://s3.s3nomi.net",
                    "monthly_quota_bytes": 9_019_431_321_i64,
                    "yearly_quota_bytes": 107_374_182_400_i64,
                    "secret_key_claimed": true,
                    "provisioned_at": now_u64,
                })
            ),
        )
        .unwrap();

        let mut stripe_cfg = crate::stripe::StripeConfig::from_env_with(|_| Ok(None));
        stripe_cfg.orders_path = orders_path.clone();
        stripe_cfg.site_url = "https://s3nomi.net".into();
        let lookup_guard = crate::stripe::StripeLookupGuard::new();
        let app_rel = crate::download::AppReleaseConfig::default();
        let origin = crate::legal::SiteOrigin("https://s3nomi.net".into());
        let _ = cached_leptos_route_list();
        let options = LeptosOptions::builder()
            .output_name("s3nomi_site")
            .site_root("target/site")
            .build();
        let handler = leptos_axum::render_app_async_with_context(
            move || {
                provide_context(stripe_cfg.clone());
                provide_context(queue.clone());
                provide_context(lookup_guard.clone());
                provide_context(crate::orders::WelcomeAdminRecoveryCap(false));
                provide_context(legal.clone());
                provide_context(app_rel.clone());
                provide_context(origin.clone());
            },
            move || shell(options.clone()),
        );

        let render_welcome = |uri: String| {
            let h = &handler;
            async move {
                let req = axum::http::Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("accept", "text/html")
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = h(req).await;
                assert_eq!(resp.status(), axum::http::StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };

        let pending_html =
            render_welcome(format!("/welcome?session_id={sid_pending}&poll=1")).await;
        assert!(pending_html.contains("id=\"welcome-status-announcer\""));
        assert!(pending_html.contains("Provisioning your s3nomi account…"));
        assert!(pending_html.contains("automatic check 1 of"));
        // Visual poll progress span must be aria-hidden="true" and NOT role="status" aria-live="polite"
        assert!(
            !pending_html.contains("<p class=\"fine\" role=\"status\" aria-live=\"polite\">"),
            "elapsed counter must NOT sit inside aria-live"
        );
        assert!(pending_html.contains("<p class=\"fine\"><span aria-hidden=\"true\">"));

        let claimed_html = render_welcome(format!("/welcome?session_id={sid_claimed}")).await;
        assert!(claimed_html.contains("Your s3nomi Account Is Active"));
        assert!(claimed_html.contains("already been claimed and permanently wiped"));
        assert!(
            !claimed_html.contains("role=\"alert\""),
            "already_claimed informational banner on /welcome must NOT use assertive role=\"alert\""
        );
        let note_tag = find_opening_tag(&claimed_html, "role=\"note\"");
        assert!(note_tag.contains("class=\"alert\""));
        assert!(!note_tag.contains("aria-label=\"S3 Account Metadata\""));

        let awaiting_html = render_welcome(format!("/welcome?session_id={sid_awaiting}")).await;
        assert!(awaiting_html.contains("Bank Payment Processing — Bookmark This Page"));
        assert!(
            !awaiting_html.contains("role=\"alert\""),
            "awaiting_payment status banner on /welcome must NOT use assertive role=\"alert\""
        );
        let awaiting_note_tag = find_opening_tag(&awaiting_html, "role=\"note\"");
        assert!(awaiting_note_tag.contains("class=\"alert\""));
        let _ = std::fs::remove_dir_all(&dir);

        // Verify reactive `*_inline_touched` gating clears stale URL query `aria-invalid` immediately
        // on in-place retry / reset / non-credential failure / success.
        let owner = Owner::new();
        owner.with(|| {
            let status_touched = RwSignal::new(false);
            let status_inline_creds = RwSignal::new(false);
            assert!(compute_status_fields_invalid(
                status_touched.get_untracked(),
                status_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));
            status_touched.set(true);
            assert!(!compute_status_fields_invalid(
                status_touched.get_untracked(),
                status_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));
            status_inline_creds.set(true);
            assert!(compute_status_fields_invalid(
                status_touched.get_untracked(),
                status_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));
            status_inline_creds.set(false);
            assert!(!compute_status_fields_invalid(
                status_touched.get_untracked(),
                status_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));

            let rotate_touched = RwSignal::new(false);
            let rotate_inline_creds = RwSignal::new(false);
            let rotate_confirmed = RwSignal::new(false);
            assert!(compute_rotate_creds_invalid(
                rotate_touched.get_untracked(),
                rotate_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));
            assert!(compute_rotate_confirm_invalid(
                rotate_confirmed.get_untracked(),
                rotate_touched.get_untracked(),
                false,
                false,
                Some("confirm_required"),
            ));
            rotate_touched.set(true);
            assert!(!compute_rotate_creds_invalid(
                rotate_touched.get_untracked(),
                rotate_inline_creds.get_untracked(),
                Some("invalid_credentials"),
            ));
            assert!(!compute_rotate_confirm_invalid(
                rotate_confirmed.get_untracked(),
                rotate_touched.get_untracked(),
                false,
                false,
                Some("confirm_required"),
            ));
            assert!(compute_rotate_confirm_invalid(
                rotate_confirmed.get_untracked(),
                rotate_touched.get_untracked(),
                true,
                true,
                None,
            ));
            rotate_confirmed.set(true);
            assert!(!compute_rotate_confirm_invalid(
                rotate_confirmed.get_untracked(),
                rotate_touched.get_untracked(),
                true,
                true,
                None,
            ));
        });
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn vault_kit_ui_welcome_and_rotate_ssr_and_accessibility() {
        use crate::vault_kit::{
            KitMode, ParsedRecoveryKitV1, ProfilePathMode, qr::test_decoder::decode_svg_path_qr,
        };

        fn find_opening_tag_with<'a>(html: &'a str, marker: &str) -> &'a str {
            let idx = html
                .find(marker)
                .unwrap_or_else(|| panic!("missing tag marker {marker:?}"));
            let start = if marker.starts_with('<') {
                idx
            } else {
                html[..idx].rfind('<').expect("opening <")
            };
            let end = html[idx..].find('>').expect("closing >") + idx;
            &html[start..=end]
        }

        fn extract_svg_slice<'a>(html: &'a str, svg_id: &str) -> &'a str {
            let marker = format!("id=\"{svg_id}\"");
            let idx = html
                .find(&marker)
                .unwrap_or_else(|| panic!("missing svg {svg_id}"));
            let start = html[..idx].rfind("<svg").expect("opening <svg");
            let end = html[idx..].find("</svg>").expect("closing </svg>") + idx + "</svg>".len();
            &html[start..end]
        }

        fn assert_single_path_wcag_aaa_qr_svg(svg: &str, title_id: &str) {
            let svg_tag = find_opening_tag_with(svg, "<svg");
            assert!(svg_tag.contains("role=\"img\""));
            assert!(svg_tag.contains(&format!("aria-labelledby=\"{title_id}\"")));
            assert!(svg_tag.contains("focusable=\"false\""));
            assert!(svg_tag.contains("class=\"qr-svg\""));
            assert!(svg.contains(&format!("<title id=\"{title_id}\">")));
            assert_eq!(svg.matches("<rect ").count(), 1, "only 1 quiet-zone rect");
            assert_eq!(svg.matches("<path ").count(), 1, "must use single <path>");
            let rect_tag = find_opening_tag_with(svg, "<rect ");
            assert!(rect_tag.contains("fill=\"#ffffff\""));
            assert!(rect_tag.contains("aria-hidden=\"true\""));
            let path_tag = find_opening_tag_with(svg, "<path ");
            assert!(path_tag.contains("fill=\"#000000\""));
            assert!(path_tag.contains("shape-rendering=\"crispEdges\""));
            assert!(path_tag.contains("aria-hidden=\"true\""));
        }

        let vk_bytes = [0x7fu8; 32];

        let owner = Owner::new();
        owner.with(|| {
            provide_context(InMemoryLocaleOverride(RwSignal::new(None)));
            provide_context(OneTimeSecretLiveFlag(RwSignal::new(false)));
            provide_context(SiteLocale::En);
            provide_context(crate::legal::LegalConfig::default());
            provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
            provide_context(crate::download::AppReleaseConfig::default());

            let hydrated = RwSignal::new(true);
            let local_vk = StoredValue::new(Some(Zeroizing::new(vk_bytes)));
            let no_vk: StoredValue<Option<Zeroizing<[u8; 32]>>> = StoredValue::new(None);
            let w_en = crate::i18n::welcome::welcome_copy(SiteLocale::En);

            // 1. Default WelcomeVaultKitPanel: either/or split sections, NO mode/pm radios,
            //    NO BIP-39 UI, NO clickwrap; Setup QR expanded by default encoding KitMode::Conn
            //    with vault_key == None and ProfilePathMode::Siv right above Download App CTA.
            let default_html = view! {
                <WelcomeVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_welcome".to_string()
                    bucket="sn-67-welcome".to_string()
                    access_key="AKIA67WELCOME0000001".to_string()
                    secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                    local_vk=local_vk
                    hydrated=hydrated
                />
            }
            .to_html();
            assert!(!default_html.contains("id=\"welcome-kit-mode-claim\""));
            assert!(!default_html.contains("id=\"welcome-kit-mode-conn\""));
            assert!(!default_html.contains("id=\"welcome-kit-pm-siv\""));
            assert!(!default_html.contains("id=\"welcome-kit-pm-cleartext\""));
            assert!(!default_html.contains("id=\"welcome-bip39-panel\""));
            assert!(!default_html.contains("aria-controls=\"welcome-bip39-panel\""));
            assert!(!default_html.contains("<ol class=\"bip39-list\""));
            assert!(!default_html.contains("id=\"confirm-secret-saved\""));
            assert!(!default_html.contains("aria-disabled=\"true\""));
            assert!(default_html.contains("id=\"welcome-passphrase-setup\""));
            assert!(default_html.contains("id=\"welcome-recovery-kit\""));
            assert!(default_html.contains("either") || default_html.contains("EITHER"));

            let qr_btn_open = find_opening_tag_with(
                &default_html,
                "aria-controls=\"welcome-claim-qr-panel\"",
            );
            assert!(qr_btn_open.contains("aria-expanded=\"true\""));
            let qr_panel = find_opening_tag_with(&default_html, "id=\"welcome-claim-qr-panel\"");
            assert!(!qr_panel.contains("hidden"));
            let conn_svg = extract_svg_slice(&default_html, "welcome-claim-qr-svg");
            assert_single_path_wcag_aaa_qr_svg(conn_svg, "welcome-claim-qr-title");
            let conn_uri = decode_svg_path_qr(conn_svg).expect("decode conn SVG QR");
            assert!(conn_uri.as_str().starts_with("s3nomi://claim/v1#"));
            let parsed_conn =
                ParsedRecoveryKitV1::parse_str(conn_uri.as_str()).expect("valid conn QR URI");
            assert_eq!(parsed_conn.mode, KitMode::Conn);
            assert_eq!(parsed_conn.endpoint, "https://s3.s3nomi.net");
            assert_eq!(parsed_conn.tenant, "cus_67_welcome");
            assert_eq!(parsed_conn.bucket, "sn-67-welcome");
            assert_eq!(parsed_conn.access_key, "AKIA67WELCOME0000001");
            assert_eq!(
                parsed_conn.secret_key,
                "SECRET_67_WELCOME_0123456789ABCDEFGHIJ"
            );
            assert_eq!(parsed_conn.vault_key, None);
            assert_eq!(parsed_conn.path_mode, ProfilePathMode::Siv);

            // Ordering: Setup QR < Download App link < Section B Recovery Kit < Pair Directly panel.
            let qr_pos = default_html
                .find("id=\"welcome-claim-qr-svg\"")
                .expect("missing welcome-claim-qr-svg");
            let dl_pos = default_html
                .find("href=\"/download\" target=\"_blank\"")
                .expect("missing un-clickwrapped /download link");
            let rec_pos = default_html
                .find("id=\"welcome-recovery-kit\"")
                .expect("missing welcome-recovery-kit");
            let pair_pos = default_html
                .find("id=\"welcome-pair-panel\"")
                .expect("missing welcome-pair-panel");
            assert!(
                qr_pos < dl_pos && dl_pos < rec_pos && rec_pos < pair_pos,
                "expected QR < Download App < Recovery Kit < Pair Directly"
            );
            assert!(default_html.contains("Save Complete Recovery Kit As…"));
            assert!(default_html.contains("unencrypted directly to your disk"));
            assert!(default_html.contains("removable USB drive"));
            assert!(default_html.contains(w_en.kit_copy_token_btn));
            assert!(default_html.contains(w_en.kit_download_conn_btn));
            assert!(default_html.contains(w_en.kit_download_recovery_btn));
            let app_src = include_str!("app.rs");
            let save_fn_start = app_src
                .find("export async function s3nomi_save_recovery_kit_as")
                .expect("missing s3nomi_save_recovery_kit_as");
            let save_fn_end = app_src[save_fn_start..]
                .find("export function s3nomi_claim_secret_json")
                .expect("missing s3nomi_claim_secret_json boundary");
            let save_fn_src = &app_src[save_fn_start..save_fn_start + save_fn_end];
            assert!(save_fn_src.contains("window.showSaveFilePicker"));
            assert!(save_fn_src.contains("AbortError"));
            assert!(save_fn_src.contains("NotAllowedError"));
            assert!(save_fn_src.contains("report('cancelled')"));
            assert!(save_fn_src.contains("bytes.fill(0)"));
            assert!(save_fn_src.contains("application/octet-stream"));
            assert!(save_fn_src.contains("navigator.canShare"));
            assert!(save_fn_src.contains("navigator.share"));
            assert!(!save_fn_src.contains("gestureExpired"));
            assert!(save_fn_src.contains("activeRecoverySaveToken"));
            assert!(save_fn_src.contains("myToken !== activeRecoverySaveToken"));
            assert!(app_src.contains("export function s3nomi_cancel_recovery_kit_save_as()"));
            assert!(save_fn_src.contains("navigator.userActivation"));
            let entry_ua_pos = save_fn_src
                .find("!navigator.userActivation.isActive")
                .expect("missing entry userActivation check");
            let picker_pos = save_fn_src
                .find("window.showSaveFilePicker(")
                .expect("missing showSaveFilePicker call");
            assert!(entry_ua_pos < picker_pos);
            assert!(welcome_copy(SiteLocale::Ar)
                .kit_recovery_dl_blocked_msg
                .contains("الخيار أ"));
            assert!(!welcome_copy(SiteLocale::Ar)
                .kit_recovery_dl_blocked_msg
                .contains("الخيار A"));
            assert!(welcome_copy(SiteLocale::Ru)
                .kit_recovery_dl_blocked_msg
                .contains("варианта А"));
            assert!(!welcome_copy(SiteLocale::Ru)
                .kit_recovery_dl_blocked_msg
                .contains("варианта A"));
            assert!(save_fn_src.contains("(pointer: coarse) and (hover: none)"));
            assert!(save_fn_src.contains("navigator.userAgentData.mobile"));
            assert!(!save_fn_src.contains("(max-width: 48rem)"));
            let path_c_pos = save_fn_src
                .find("s3nomi_download_blob_with_mime(filename, bytes, 'application/octet-stream')")
                .expect("missing Path C fallback call");
            let pre_path_c = &save_fn_src[..path_c_pos];
            assert!(pre_path_c.rfind("!navigator.userActivation.isActive").unwrap() > pre_path_c.rfind("if (isMobileTouch)").unwrap());
            let focus_start = app_src
                .find("const focusFirstMainTarget = () => {")
                .expect("missing focusFirstMainTarget");
            let focus_end = app_src[focus_start..]
                .find("const onClick = (ev) => {")
                .expect("missing focusFirstMainTarget end");
            let focus_src = &app_src[focus_start..focus_start + focus_end];
            assert!(focus_src.contains("a[href]:not([tabindex=\\\"-1\\\"])"));
            assert!(focus_src.contains("button:not([disabled]):not([tabindex=\\\"-1\\\"])"));
            assert!(focus_src.contains("summary:not([tabindex=\\\"-1\\\"])"));
            let blocked_recovery_html = view! {
                <WelcomeVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_welcome".to_string()
                    bucket="sn-67-welcome".to_string()
                    access_key="AKIA67WELCOME0000001".to_string()
                    secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                    local_vk=local_vk
                    hydrated=hydrated
                    recovery_dl_ok_signal=RwSignal::new(Some(false))
                />
            }
            .to_html();
            assert!(blocked_recovery_html.contains("Do not substitute Option A&#x27;s Setup Token")
                || blocked_recovery_html.contains("Do not substitute Option A's Setup Token"));
            assert!(!blocked_recovery_html.contains("use &quot;Copy App Setup Token&quot; instead"));
            assert!(default_html.contains("Set Up 2-of-3 Family Safety Net"));
            assert!(default_html.contains("S3G\\x01"));

            // 2. Collapsed QR toggle hides SVG cleanly.
            let collapsed_html = view! {
                <WelcomeVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_welcome".to_string()
                    bucket="sn-67-welcome".to_string()
                    access_key="AKIA67WELCOME0000001".to_string()
                    secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                    local_vk=local_vk
                    hydrated=hydrated
                    initial_qr_expanded=false
                />
            }
            .to_html();
            let qr_btn_closed =
                find_opening_tag_with(&collapsed_html, "aria-controls=\"welcome-claim-qr-panel\"");
            assert!(qr_btn_closed.contains("aria-expanded=\"false\""));
            let qr_panel_closed =
                find_opening_tag_with(&collapsed_html, "id=\"welcome-claim-qr-panel\"");
            assert!(qr_panel_closed.contains("hidden"));
            assert!(!collapsed_html.contains("id=\"welcome-claim-qr-svg\""));

            // 3. Without a RAM-minted vk, Section B (#welcome-recovery-kit) is omitted completely.
            let no_vk_html = view! {
                <WelcomeVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_welcome".to_string()
                    bucket="sn-67-welcome".to_string()
                    access_key="AKIA67WELCOME0000001".to_string()
                    secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                    local_vk=no_vk
                    hydrated=hydrated
                />
            }
            .to_html();
            assert!(no_vk_html.contains("id=\"welcome-passphrase-setup\""));
            assert!(!no_vk_html.contains("kit-either-or-note"));
            assert!(!no_vk_html.contains("id=\"welcome-recovery-kit\""));
            assert!(!no_vk_html.contains(w_en.kit_download_recovery_btn));

            // 5. RotationVaultKitPanel with empty bucket MUST emit bkt == "" (NEVER "your-existing-bucket").
            let rot_html = view! {
                <RotationVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_rot".to_string()
                    bucket=String::new()
                    access_key="AKIA67ROTATE00000001".to_string()
                    secret_key=Zeroizing::new("SECRET_67_ROTATE_0123456789ABCDEFGHIJK".to_string())
                    hydrated=hydrated
                    initial_qr_expanded=true
                />
            }
            .to_html();
            let rot_svg = extract_svg_slice(&rot_html, "rotate-claim-qr-svg");
            assert_single_path_wcag_aaa_qr_svg(rot_svg, "rotate-claim-qr-title");
            let rot_uri = decode_svg_path_qr(rot_svg).expect("decode rotate SVG QR");
            assert!(rot_uri.as_str().starts_with("s3nomi://claim/v1#"));
            let parsed_rot =
                ParsedRecoveryKitV1::parse_str(rot_uri.as_str()).expect("valid rotate QR");
            assert_eq!(parsed_rot.mode, KitMode::Rotate);
            assert_eq!(parsed_rot.bucket, "");
            assert_eq!(parsed_rot.vault_key, None);
            assert_eq!(parsed_rot.path_mode, ProfilePathMode::Siv);
            assert!(!rot_html.contains("your-existing-bucket"));

            // 6. WelcomeAppQuickstart component itself has un-clickwrapped links and no checkbox.
            let simple_quickstart_html = view! {
                <crate::download::WelcomeAppQuickstart
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_67_welcome".to_string()
                    bucket="sn-67-welcome".to_string()
                    access_key="AKIA67WELCOME0000001".to_string()
                    secret_claimable=false
                    revealed_secret=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                    hydrated=hydrated
                />
            }
            .to_html();
            assert!(simple_quickstart_html.contains("Connect the s3nomi App in Minutes"));
            assert!(!simple_quickstart_html.contains("id=\"confirm-secret-saved-quickstart\""));
            assert!(!simple_quickstart_html.contains("S3G\\x01"));

            let adv_child = Owner::current().map(|p| p.child()).unwrap_or_default();
            let quickstart_html = adv_child.with(|| {
                provide_context(crate::i18n::DetailMode::Advanced);
                view! {
                    <crate::download::WelcomeAppQuickstart
                        endpoint_url="https://s3.s3nomi.net".to_string()
                        tenant_id="cus_67_welcome".to_string()
                        bucket="sn-67-welcome".to_string()
                        access_key="AKIA67WELCOME0000001".to_string()
                        secret_claimable=false
                        revealed_secret=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                        hydrated=hydrated
                    />
                }
                .to_html()
            });
            assert!(quickstart_html.contains("Set Up 2-of-3 Family Safety Net"));
            assert!(quickstart_html.contains("S3G\\x01"));
            assert!(!quickstart_html.contains("id=\"confirm-secret-saved-quickstart\""));

            // 7. WelcomeRevealedCredentials renders #welcome-vault-kit + S3 card (CLI inside <details>)
            //    with ZERO #app-quickstart, clickwrap, pm toggle, BIP-39 panel, or Back to Home link.
            let revealed_html = view! {
                <WelcomeRevealedCredentials
                    creds=HydratedClaimedCredentials {
                        session_id: "cs_live_67_welcome_only_0001".to_string(),
                        order_type: "new".to_string(),
                        tenant_id: "cus_67_welcome".to_string(),
                        bucket: "sn-67-welcome".to_string(),
                        access_key: "AKIA67WELCOME0000001".to_string(),
                        secret_key: Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string()),
                        endpoint_url: "https://s3.s3nomi.net".to_string(),
                        quota_gb: 100,
                        monthly_quota_bytes: 9_019_431_321,
                        yearly_quota_bytes: 107_374_182_400,
                    }
                    hydrated=hydrated
                    pre_minted_vk=Zeroizing::new(vk_bytes)
                />
            }
            .to_html();
            assert!(revealed_html.contains("id=\"welcome-vault-kit\""));
            assert!(revealed_html.contains("id=\"welcome-recovery-kit\""));
            assert!(!revealed_html.contains("id=\"rotate-vault-kit\""));
            assert!(!revealed_html.contains("id=\"app-quickstart\""));
            assert!(!revealed_html.contains("id=\"confirm-secret-saved\""));
            assert!(!revealed_html.contains("id=\"confirm-secret-saved-quickstart\""));
            assert!(!revealed_html.contains("id=\"welcome-kit-pm-cleartext\""));
            assert!(!revealed_html.contains("id=\"welcome-bip39-panel\""));
            assert!(!revealed_html.contains("s3nomi-rotation-kit.s3nomi-kit"));
            assert!(!revealed_html.contains("aria-disabled=\"true\""));
            assert!(revealed_html.contains("href=\"/download\" target=\"_blank\""));
            assert!(revealed_html.contains("<details class=\"cli-quickstart-expander\">"));
            // Card order: #welcome-vault-kit < S3 Account & Access Keys card < CLI expander.
            let kit_pos = revealed_html
                .find("id=\"welcome-vault-kit\"")
                .expect("missing welcome-vault-kit");
            let s3_card_h2_html = welcome_copy(SiteLocale::En)
                .revealed_card_h2
                .replace('&', "&amp;");
            let s3_card_pos = revealed_html
                .find(&s3_card_h2_html)
                .expect("missing S3 Account & Access Keys card");
            let cli_pos = revealed_html
                .find("class=\"cli-quickstart-expander\"")
                .expect("missing cli-quickstart-expander");
            assert!(
                kit_pos < s3_card_pos && s3_card_pos < cli_pos,
                "expected welcome-vault-kit < S3 Account & Access Keys < cli-quickstart-expander"
            );
            // Redundant Back to Home button MUST be removed on revealed credentials view.
            assert!(!revealed_html.contains(chrome_copy(SiteLocale::En).back_to_home));
            assert!(
                !revealed_html.contains(welcome_copy(SiteLocale::En).back_home_confirm_above_btn)
            );
            // Auto-downloaded .s3nomi-kit on pre-claim ALWAYS emits KitMode::Conn with vault_key == None.
            let sample_creds = HydratedClaimedCredentials {
                session_id: "cs_live_67_welcome_only_0001".to_string(),
                order_type: "new".to_string(),
                tenant_id: "cus_67_welcome".to_string(),
                bucket: "sn-67-welcome".to_string(),
                access_key: "AKIA67WELCOME0000001".to_string(),
                secret_key: Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string()),
                endpoint_url: "https://s3.s3nomi.net".to_string(),
                quota_gb: 100,
                monthly_quota_bytes: 9_019_431_321,
                yearly_quota_bytes: 107_374_182_400,
            };
            let (conn_kit, conn_fname) =
                build_auto_download_kit(&sample_creds).expect("expected valid conn kit");
            assert_eq!(conn_kit.mode, KitMode::Conn);
            assert_eq!(conn_kit.vault_key, None);
            assert_eq!(conn_kit.path_mode, ProfilePathMode::Siv);
            assert_eq!(conn_fname, "s3nomi-connection-kit.s3nomi-kit");
            let conn_json = conn_kit.to_canonical_json_string().unwrap();
            assert!(conn_json.contains("\"m\":\"conn\""));
            assert!(!conn_json.contains("\"vk\":"));

            let rotated_reveal_html = view! {
                <RotatedCredentialsReveal
                    creds=HydratedRotatedCredentials {
                        old_access_key: "AKIA67ROTOLD00000001".to_string(),
                        tenant_id: "cus_67_rot".to_string(),
                        bucket: "sn-67-rot".to_string(),
                        access_key: "AKIA67ROTNEW00000002".to_string(),
                        secret_key: Zeroizing::new("SECRET_67_ROTATE_0123456789ABCDEFGHIJK".to_string()),
                        endpoint_url: "https://s3.s3nomi.net".to_string(),
                        monthly_quota_bytes: 9_019_431_321,
                        yearly_quota_bytes: 107_374_182_400,
                    }
                    saved_confirmed=RwSignal::new(false)
                    hydrated=hydrated
                />
            }
            .to_html();
            assert!(rotated_reveal_html.contains("id=\"rotate-vault-kit\""));
            assert!(!rotated_reveal_html.contains("id=\"welcome-vault-kit\""));

            // 8. Reactive Owner probe: toggling InMemoryLocaleOverride (`En -> Es -> Ar -> En`) while
            //    WelcomeVaultKitPanel & RotationVaultKitPanel are mounted preserves all user-toggled
            //    kit signals (`qr_expanded`, `kit_dl_ok`, `recovery_dl_ok`) and never unmounts.
            let in_mem_ctx = use_context::<InMemoryLocaleOverride>().expect("InMemoryLocaleOverride");
            let qr_expanded_sig = RwSignal::new(false);
            let kit_dl_ok_sig = RwSignal::new(Option::<bool>::None);
            let recovery_dl_ok_sig = RwSignal::new(Option::<bool>::None);
            let rot_qr_expanded_sig = RwSignal::new(false);
            let rot_dl_ok_sig = RwSignal::new(Option::<bool>::None);

            let cleanup_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let cleanup_clone = std::sync::Arc::clone(&cleanup_count);
            let mounted_owner = Owner::current().map(|p| p.child()).unwrap_or_default();
            mounted_owner.with(|| {
                on_cleanup(move || {
                    cleanup_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                });
                let _mounted_welcome_panel = view! {
                    <WelcomeVaultKitPanel
                        endpoint_url="https://s3.s3nomi.net".to_string()
                        tenant_id="cus_67_welcome".to_string()
                        bucket="sn-67-welcome".to_string()
                        access_key="AKIA67WELCOME0000001".to_string()
                        secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                        local_vk=local_vk
                        hydrated=hydrated
                        qr_expanded_signal=qr_expanded_sig
                        kit_dl_ok_signal=kit_dl_ok_sig
                        recovery_dl_ok_signal=recovery_dl_ok_sig
                    />
                };
                let _mounted_rot_panel = view! {
                    <RotationVaultKitPanel
                        endpoint_url="https://s3.s3nomi.net".to_string()
                        tenant_id="cus_67_rot".to_string()
                        bucket=String::new()
                        access_key="AKIA67ROTATE00000001".to_string()
                        secret_key=Zeroizing::new("SECRET_67_ROTATE_0123456789ABCDEFGHIJK".to_string())
                        hydrated=hydrated
                        qr_expanded_signal=rot_qr_expanded_sig
                        kit_dl_ok_signal=rot_dl_ok_sig
                    />
                };
            });

            // Simulate user interactions prior to switching language.
            qr_expanded_sig.set(true);
            kit_dl_ok_sig.set(Some(true));
            recovery_dl_ok_sig.set(Some(true));
            rot_qr_expanded_sig.set(true);
            rot_dl_ok_sig.set(Some(true));

            let locale_observer = Memo::new(move |_| active_locale());
            assert_eq!(locale_observer.get(), SiteLocale::En);
            for next_loc in [SiteLocale::Es, SiteLocale::Ar, SiteLocale::En] {
                let override_val = if next_loc == SiteLocale::En {
                    None
                } else {
                    Some(next_loc)
                };
                in_mem_ctx.0.set(override_val);
                assert_eq!(locale_observer.get(), next_loc);
                assert_eq!(
                    cleanup_count.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "locale switch {next_loc:?} must NOT unmount kit panels"
                );
                assert!(qr_expanded_sig.get_untracked());
                assert_eq!(kit_dl_ok_sig.get_untracked(), Some(true));
                assert_eq!(recovery_dl_ok_sig.get_untracked(), Some(true));
                assert!(rot_qr_expanded_sig.get_untracked());
                assert_eq!(rot_dl_ok_sig.get_untracked(), Some(true));

                // Also verify rendering in the new locale retains live state + localized status copy.
                let probe_html = view! {
                    <WelcomeVaultKitPanel
                        endpoint_url="https://s3.s3nomi.net".to_string()
                        tenant_id="cus_67_welcome".to_string()
                        bucket="sn-67-welcome".to_string()
                        access_key="AKIA67WELCOME0000001".to_string()
                        secret_key=Zeroizing::new("SECRET_67_WELCOME_0123456789ABCDEFGHIJ".to_string())
                        local_vk=local_vk
                        hydrated=hydrated
                        qr_expanded_signal=qr_expanded_sig
                        kit_dl_ok_signal=kit_dl_ok_sig
                        recovery_dl_ok_signal=recovery_dl_ok_sig
                    />
                }
                .to_html();
                let w_loc = crate::i18n::welcome::welcome_copy(next_loc);
                let expected_h2 = w_loc.kit_h2.replace('&', "&amp;");
                assert!(
                    probe_html.contains(&expected_h2),
                    "locale {next_loc:?} missing kit_h2 {expected_h2:?}"
                );
                assert!(probe_html.contains("role=\"status\""));
                assert!(probe_html.contains("id=\"welcome-claim-qr-svg\""));
                assert!(!probe_html.contains("id=\"welcome-bip39-panel\""));
            }
            drop(mounted_owner);
        });

        // 9. SSR /pricing emits Zero-JS `format=kit` download button in `#rotate-keys` and `/download` renders OK.
        let legal = crate::legal::LegalConfig::default();
        let (pr_status, pr_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(pr_status, axum::http::StatusCode::OK);
        assert!(pr_html.contains("name=\"format\" value=\"kit\""));
        let (dl_status, _dl_html) =
            render_ssr_for_test("/download", legal, "https://s3nomi.net").await;
        assert_eq!(dl_status, axum::http::StatusCode::OK);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn device_pairing_panel_wasm_sender_wcag_aaa_sas_abort_and_roundtrip() {
        use crate::vault_kit::{
            MLKEM768_CT_LEN, compute_pair_sas4, generate_csprng_crockford_4,
            generate_mlkem768_keypair, unseal_pair_ciphertext_local,
        };
        use fips203::traits::SerDes;
        use leptos::reactive::owner::Owner;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn find_opening_tag_with<'a>(html: &'a str, marker: &str) -> &'a str {
            let idx = html
                .find(marker)
                .unwrap_or_else(|| panic!("missing tag marker {marker:?}"));
            let start = if marker.starts_with('<') {
                idx
            } else {
                html[..idx].rfind('<').expect("opening <")
            };
            let end = html[idx..].find('>').expect("closing >") + idx;
            &html[start..=end]
        }

        let owner = Owner::new();
        owner.with(|| {
            provide_context(InMemoryLocaleOverride(RwSignal::new(None)));
            provide_context(SiteLocale::En);
            provide_context(crate::legal::LegalConfig::default());
            provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
            provide_context(crate::download::AppReleaseConfig::default());

            // 1. Unhydrated SSR emits ZERO DevicePairingPanel UI (must execute strictly in client WASM).
            let unhydrated = RwSignal::new(false);
            let local_vk = StoredValue::new(Some(Zeroizing::new([0x5Au8; 32])));
            let unhydrated_html = view! {
                <WelcomeVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_68_unhydrated".to_string()
                    bucket="sn-68-unhydrated".to_string()
                    access_key="AKIA68UNHYDRATED0001".to_string()
                    secret_key=Zeroizing::new("SECRET_68_UNHYDRATED_0123456789ABCDEFG".to_string())
                    local_vk=local_vk
                    hydrated=unhydrated
                />
            }
            .to_html();
            assert!(!unhydrated_html.contains("id=\"welcome-pair-panel\""));
            assert!(!unhydrated_html.contains("id=\"welcome-pair-code-input\""));

            // 2. Hydrated WelcomeVaultKitPanel & RotationVaultKitPanel mount DevicePairingPanel with
            //    explicit label, hint, input attrs, persistent role="status", live SR readout, and
            //    aria-invalid + aria-describedby error binding!
            let hydrated = RwSignal::new(true);
            let code_sig = RwSignal::new(Zeroizing::new("k7m49r2wt8x3".to_string()));
            let status_sig = RwSignal::new(PairUiStatusPhase::Sealing);
            let err_sig = RwSignal::new(Some(PairUiError::SasMismatch));
            let payload_cb = Callback::new(|()| Some(Zeroizing::new(br#"{"v":1}"#.to_vec())));

            let panel_html = view! {
                <DevicePairingPanel
                    id_prefix="welcome"
                    hydrated=hydrated
                    payload_json_fn=payload_cb
                    code_signal=code_sig
                    status_signal=status_sig
                    error_signal=err_sig
                />
            }
            .to_html();

            assert!(panel_html.contains("id=\"welcome-pair-panel\""));
            assert!(panel_html.contains("for=\"welcome-pair-code-input\""));
            assert!(panel_html.contains("id=\"welcome-pair-code-hint\""));
            assert!(
                panel_html.contains(
                    "12-character code from s3nomi App or CLI (hyphens optional, e.g. K7M4-9R2W-T8X3)"
                )
            );
            let input_tag =
                find_opening_tag_with(&panel_html, "id=\"welcome-pair-code-input\"");
            assert!(input_tag.contains("dir=\"ltr\""));
            assert!(input_tag.contains("autocomplete=\"off\""));
            assert!(input_tag.contains("autocapitalize=\"characters\""));
            assert!(input_tag.contains("spellcheck=\"false\""));
            assert!(input_tag.contains("maxlength=\"18\""));
            assert!(input_tag.contains("aria-invalid=\"true\""));
            assert!(input_tag.contains(
                "aria-describedby=\"welcome-pair-alert welcome-pair-code-preview welcome-pair-code-hint\""
            ));
            assert!(panel_html.contains("K 7 M 4 \u{2014} 9 R 2 W \u{2014} T 8 X 3"));
            let status_tag = find_opening_tag_with(&panel_html, "id=\"welcome-pair-status\"");
            assert!(status_tag.contains("role=\"status\""));
            assert!(status_tag.contains("aria-live=\"polite\""));
            assert!(status_tag.contains("aria-atomic=\"true\""));
            let alert_tag = find_opening_tag_with(&panel_html, "id=\"welcome-pair-alert\"");
            assert!(alert_tag.contains("role=\"alert\""));
            assert!(alert_tag.contains("tabindex=\"-1\""));
            assert!(
                panel_html.contains("SAS verification failed — aborted before key encapsulation")
            );

            // Both WelcomeVaultKitPanel and RotationVaultKitPanel mount DevicePairingPanel when hydrated.
            let rot_html = view! {
                <RotationVaultKitPanel
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_68_rot".to_string()
                    bucket=String::new()
                    access_key="AKIA68ROTATE00000001".to_string()
                    secret_key=Zeroizing::new("SECRET_68_ROTATE_0123456789ABCDEFGHIJK".to_string())
                    hydrated=hydrated
                />
            }
            .to_html();
            assert!(rot_html.contains("id=\"rotate-pair-panel\""));
            assert!(rot_html.contains("id=\"rotate-pair-code-input\""));

            // 3. Switching InMemoryLocaleOverride (`En -> Es -> Ar -> En`) preserves code & error state
            //    without unmounting DevicePairingPanel.
            let in_mem_ctx =
                use_context::<InMemoryLocaleOverride>().expect("InMemoryLocaleOverride");
            let cleanup_count = Arc::new(AtomicUsize::new(0));
            let cleanup_clone = Arc::clone(&cleanup_count);
            let child = Owner::current().map(|p| p.child()).unwrap_or_default();
            let live_code = RwSignal::new(Zeroizing::new("K7M4-9R2W-T8X3".to_string()));
            let live_err = RwSignal::new(Some(PairUiError::InvalidCode));
            child.with(|| {
                on_cleanup(move || {
                    cleanup_clone.fetch_add(1, Ordering::SeqCst);
                });
                let _mounted = view! {
                    <DevicePairingPanel
                        id_prefix="locale-probe"
                        hydrated=hydrated
                        payload_json_fn=payload_cb
                        code_signal=live_code
                        error_signal=live_err
                    />
                };
            });
            for next_loc in [SiteLocale::Es, SiteLocale::Ar, SiteLocale::En] {
                in_mem_ctx.0.set(if next_loc == SiteLocale::En {
                    None
                } else {
                    Some(next_loc)
                });
                assert_eq!(cleanup_count.load(Ordering::SeqCst), 0);
                assert_eq!(
                    live_code.with_untracked(|z| z.as_str().to_owned()),
                    "K7M4-9R2W-T8X3"
                );
                assert_eq!(live_err.get_untracked(), Some(PairUiError::InvalidCode));
            }
            drop(child);
            assert_eq!(cleanup_count.load(Ordering::SeqCst), 1);
            assert!(
                live_code.with_untracked(|z| z.is_empty()),
                "DevicePairingPanel unmount must zeroize RwSignal<Zeroizing<String>> pairing code"
            );
        });

        // 4. End-to-end pure-Rust WASM wire helpers round-trip + constant-time SAS abort.
        let mut sk_raw = [0u8; 32];
        getrandom::getrandom(&mut sk_raw).unwrap();
        let app_sk = x25519_dalek::StaticSecret::from(sk_raw);
        let app_pk = x25519_dalek::PublicKey::from(&app_sk).to_bytes();
        let (ek, dk) = generate_mlkem768_keypair().unwrap();
        let ek_bytes = ek.into_bytes();
        let dk_bytes = dk.into_bytes();
        let slot4 = *b"K7M4";
        let pin4 = *generate_csprng_crockford_4().unwrap();
        let sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &ek_bytes);
        let code_str = format!(
            "{}-{}-{}",
            std::str::from_utf8(&slot4).unwrap(),
            std::str::from_utf8(&sas4).unwrap(),
            std::str::from_utf8(&pin4).unwrap()
        );
        let parsed_code = normalize_crockford_pair_code_12(&code_str).unwrap();

        let pk_b64 = encode_base64url_nopad(&app_pk).unwrap();
        let ek_b64 = encode_base64url_nopad(&ek_bytes).unwrap();
        let lookup_wire = format!(
            "200{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}0{WIRE_CLAIM_SEP}K7M4{WIRE_CLAIM_SEP}{}{WIRE_CLAIM_SEP}{}{WIRE_CLAIM_SEP}120",
            pk_b64.as_str(),
            ek_b64.as_str()
        );
        let WirePairLookupOutcome::Found {
            app_x25519_pk,
            app_mlkem768_ek,
            ..
        } = parse_wire_pair_lookup_response(&parsed_code.slot4, &lookup_wire)
        else {
            panic!("expected Found lookup outcome");
        };

        let kit_json = ParsedRecoveryKitV1 {
            mode: KitMode::Claim,
            endpoint: "https://s3.s3nomi.net".to_string(),
            tenant: "cus_68_wasm".to_string(),
            bucket: "sn-68-wasm".to_string(),
            access_key: "AKIA68WASMKIT0000001".to_string(),
            secret_key: "SECRET_68_WASM_KIT_0123456789ABCDEFGHIJK".to_string(),
            vault_key: Some([0x7Cu8; 32]),
            path_mode: ProfilePathMode::Siv,
        }
        .to_canonical_json_bytes()
        .unwrap();

        let seal_body_z = seal_pair_request_body_from_lookup_zeroizing(
            &parsed_code,
            &app_x25519_pk,
            &app_mlkem768_ek,
            &kit_json,
        )
        .expect("seal body");
        let parsed_seal_json: serde_json::Value = serde_json::from_str(&seal_body_z).unwrap();
        assert_eq!(parsed_seal_json["slot_id"], "K7M4");
        let spk_dec = decode_base64url_nopad_bounded(
            parsed_seal_json["sender_x25519_pk"].as_str().unwrap(),
            X25519_KEY_LEN,
        )
        .unwrap();
        let ct_dec = decode_base64url_nopad_bounded(
            parsed_seal_json["mlkem768_ct"].as_str().unwrap(),
            MLKEM768_CT_LEN,
        )
        .unwrap();
        let cipher_dec = decode_base64url_nopad_bounded(
            parsed_seal_json["ciphertext"].as_str().unwrap(),
            crate::vault_kit::MAX_PAIR_SEALED_CIPHERTEXT_BYTES,
        )
        .unwrap();
        let spk_arr: [u8; X25519_KEY_LEN] = spk_dec.as_slice().try_into().unwrap();
        let ct_arr: [u8; MLKEM768_CT_LEN] = ct_dec.as_slice().try_into().unwrap();
        let unsealed = unseal_pair_ciphertext_local(
            &sk_raw,
            &app_pk,
            &dk_bytes,
            &ek_bytes,
            &slot4,
            &sas4,
            &pin4,
            &spk_arr,
            &ct_arr,
            &cipher_dec,
        )
        .unwrap();
        assert_eq!(unsealed.as_slice(), kit_json.as_slice());

        // Constant-time SAS mismatch aborts seal_pair_request_body_from_lookup_zeroizing!
        let mut wrong_code = parsed_code.clone();
        wrong_code.sas4[0] = if wrong_code.sas4[0] == b'K' {
            b'M'
        } else {
            b'K'
        };
        assert_eq!(
            seal_pair_request_body_from_lookup_zeroizing(
                &wrong_code,
                &app_x25519_pk,
                &app_mlkem768_ek,
                &kit_json,
            )
            .unwrap_err()
            .code,
            VaultKitErrorCode::PairingSasMismatch
        );

        assert_eq!(
            parse_wire_pair_seal_response(&format!("200{WIRE_CLAIM_SEP}sealed{WIRE_CLAIM_SEP}0")),
            WirePairSealOutcome::Sealed
        );
        assert_eq!(
            parse_wire_pair_seal_response(&format!(
                "409{WIRE_CLAIM_SEP}already_sealed{WIRE_CLAIM_SEP}0"
            )),
            WirePairSealOutcome::SlotUnavailable
        );
        assert_eq!(
            parse_wire_pair_seal_response(&format!(
                "429{WIRE_CLAIM_SEP}rate_limited{WIRE_CLAIM_SEP}15"
            )),
            WirePairSealOutcome::RateLimited(15)
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn checkout_form_omits_beta_controls_by_default_and_renders_accessible_invite_and_pause_states()
     {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();

        // 1. Default GA mode (`checkout_paused = false, beta_invite_required = false`) renders zero extra fields or banners.
        for path in ["/", "/pricing"] {
            let (_, html) = render_ssr_for_test_with_release_and_gate(
                path,
                legal.clone(),
                rel.clone(),
                crate::legal::CheckoutGatePublicConfig::default(),
                "https://s3nomi.net",
            )
            .await;
            assert!(
                !html.contains("name=\"invite_code\"")
                    && !html.contains("id=\"checkout-invite-code\"")
                    && !html.contains("id=\"beta-checkout-paused-banner\""),
                "GA default {path} must render zero beta invite or pause controls"
            );
            assert!(html.contains("name=\"s3nomi-checkout-paused\" content=\"0\""));
            assert!(html.contains("name=\"s3nomi-beta-invite\" content=\"0\""));
        }

        // 2. Active beta invite mode renders accessible `name="invite_code"` (`autocomplete="off"`) across all 6 locales,
        //    and `?checkout_error=invalid_invite_code` binds `aria-invalid="true"` + `aria-describedby`.
        let invite_gate = crate::legal::CheckoutGatePublicConfig {
            checkout_paused: false,
            beta_invite_required: true,
            devnet_alpha_mode: false,
        };
        for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
            let (_, html) = render_ssr_for_test_with_release_and_gate(
                &format!("{prefix}/pricing?checkout_error=invalid_invite_code"),
                legal.clone(),
                rel.clone(),
                invite_gate,
                "https://s3nomi.net",
            )
            .await;
            assert!(html.contains("name=\"s3nomi-beta-invite\" content=\"1\""));
            assert!(html.contains("id=\"checkout-invite-code\""));
            assert!(html.contains("name=\"invite_code\""));
            assert!(html.contains("autocomplete=\"off\""));
            assert!(html.contains("aria-invalid=\"true\""));
            assert!(
                html.contains("aria-describedby=\"checkout-error-alert checkout-invite-hint\"")
            );
            assert!(html.contains("id=\"checkout-error-alert\""));
        }

        // 3. Paused checkout mode renders `#beta-checkout-paused-banner` (`role="note"`) and disables new-account submit
        //    while keeping `TopupCheckoutForm` active, plus wire parser maps `403 invalid_invite_code` and `503 checkout_paused`.
        let paused_gate = crate::legal::CheckoutGatePublicConfig {
            checkout_paused: true,
            beta_invite_required: false,
            devnet_alpha_mode: false,
        };
        for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
            let (_, html) = render_ssr_for_test_with_release_and_gate(
                &format!("{prefix}/pricing"),
                legal.clone(),
                rel.clone(),
                paused_gate,
                "https://s3nomi.net",
            )
            .await;
            assert!(html.contains("name=\"s3nomi-checkout-paused\" content=\"1\""));
            assert!(html.contains("id=\"beta-checkout-paused-banner\""));
            assert!(html.contains("id=\"topup\""));
        }
        assert_eq!(
            parse_wire_checkout_response(&format!(
                "403{WIRE_CLAIM_SEP}invalid_invite_code{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}"
            )),
            WireCheckoutOutcome::Error(
                pricing_copy(SiteLocale::En)
                    .checkout_error_invalid_invite
                    .to_string()
            )
        );
        assert_eq!(
            parse_wire_checkout_response(&format!(
                "503{WIRE_CLAIM_SEP}checkout_paused{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}{WIRE_CLAIM_SEP}"
            )),
            WireCheckoutOutcome::Error(
                pricing_copy(SiteLocale::En)
                    .checkout_error_paused
                    .to_string()
            )
        );

        // 4. `HOME_CLI_SNIPPET` and `build_aws_cli_quickstart_zeroizing` include explicit path-style CLI flags.
        let cli = build_aws_cli_quickstart_zeroizing(
            "AKIA1234567890ABCDEF",
            "SECRET1234567890ABCDEF",
            "https://s3.s3nomi.net",
            "sn-a7k9m2p4q8r3t5v2",
        );
        for snippet in [HOME_CLI_SNIPPET, cli.as_str()] {
            assert!(snippet.contains("aws configure set default.s3.addressing_style path"));
            assert!(snippet.contains("force_path_style = true"));
            assert!(snippet.contains("-o s3.bucket-lookup=path"));
            assert!(snippet.contains("s3nomi-cli"));
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn ssr_body_first_child_is_skip_link_and_ui_sources_have_zero_cfg_gated_view_splits() {
        for path in ["/", "/pricing", "/ar/docs", "/es/faq"] {
            let (_, html) = render_ssr_for_test_with_release(
                path,
                crate::legal::LegalConfig::default(),
                crate::download::AppReleaseConfig::default(),
                "https://s3nomi.net",
            )
            .await;
            let after_body = html
                .split_once("<body>")
                .map(|(_, rest)| rest.trim_start())
                .expect("SSR output must contain <body>");
            let preview: String = after_body.chars().take(96).collect();
            assert!(
                !after_body.starts_with("<!>") && after_body.starts_with("<a "),
                "SSR {path} must emit skip-link `<a ...>` immediately inside `<body>` without any stray `<!>` placeholder that would shift `hydrate_body(App)`'s DOM cursor; got: {preview}"
            );
            if path == "/pricing" {
                assert!(
                    html.contains("href=\"/es/pricing\"") && html.contains("href=\"/ar/pricing\""),
                    "RouterLocationScope must provide Location context so LanguageSwitcher preserves `/pricing` across locales"
                );
            }
            if path == "/ar/docs" {
                assert!(
                    html.contains("href=\"/docs\"") && html.contains("href=\"/es/docs\""),
                    "RouterLocationScope must provide Location context so LanguageSwitcher preserves `/docs` across locales"
                );
            }
        }

        for (name, src) in [
            ("src/app.rs", include_str!("app.rs")),
            ("src/docs.rs", include_str!("docs.rs")),
            ("src/download.rs", include_str!("download.rs")),
            ("src/legal.rs", include_str!("legal.rs")),
        ] {
            let prod_part = src.split("\nmod tests").next().unwrap_or(src);
            assert!(
                !prod_part.contains("<leptos_meta::Html"),
                "{name} must not render `<leptos_meta::Html` under a target-specific cfg gate (causes `()` `<!>` vs `HtmlView` `<body>` hydration cursor mismatch)"
            );
        }
    }

    #[test]
    fn ui_checkout_session_id_accepts_pei_and_cs_while_rejecting_bare_pi() {
        let cap43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        assert_eq!(cap43.len(), 43);
        let pei_test = format!("pei_test_{cap43}_pi_3Test12345");
        let pei_live = format!("pei_live_{cap43}_pi_3Live12345");
        assert!(is_valid_ui_checkout_session_id("cs_test_a1B2c3D4e5"));
        assert!(is_valid_ui_checkout_session_id(&pei_test));
        assert!(is_valid_ui_checkout_session_id(&pei_live));
        assert!(!is_valid_ui_checkout_session_id("pi_3Test12345"));
        assert!(!is_valid_ui_checkout_session_id("in_1Test12345"));
        assert!(!is_valid_ui_checkout_session_id("evt_1Test12345"));
        assert!(!is_valid_ui_checkout_session_id(
            "pei_test_short_pi_3Test12345"
        ));
    }

    #[test]
    fn optional_receipt_email_validation_allows_blank_and_rejects_malformed() {
        assert!(is_valid_optional_receipt_email(""));
        assert!(is_valid_optional_receipt_email("   "));
        assert!(is_valid_optional_receipt_email("alice@example.com"));
        assert!(is_valid_optional_receipt_email("a+b.c@sub.domain.co"));
        assert!(!is_valid_optional_receipt_email("not-an-email"));
        assert!(!is_valid_optional_receipt_email("alice@localhost"));
        assert!(!is_valid_optional_receipt_email("alice @example.com"));
        assert!(!is_valid_optional_receipt_email("alice@example.c"));
        assert!(!is_valid_optional_receipt_email("a@@example.com"));
    }

    #[test]
    fn parse_wire_payment_element_response_requires_matching_pi_client_secret_prefix() {
        let cap43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        let sid = format!("pei_test_{cap43}_pi_3Expected123");
        let claim_url = format!("https://s3nomi.net/welcome?session_id={sid}");
        let sep = WIRE_CLAIM_SEP.to_string();
        let valid_raw = [
            "200",
            "ok",
            "payment_element",
            &sid,
            &claim_url,
            "pi_3Expected123_secret_AbCdEfGhIjKl1234",
            "pk_test_ValidPublishableKey1234",
            "10000",
            "usd",
            "",
            "",
        ]
        .join(&sep);
        assert!(matches!(
            parse_wire_payment_element_response_for_locale(SiteLocale::En, &valid_raw),
            WireCheckoutOutcome::PaymentElement(_)
        ));
        let mismatch_raw = [
            "200",
            "ok",
            "payment_element",
            &sid,
            &claim_url,
            "pi_3Different999_secret_AbCdEfGhIjKl1234",
            "pk_test_ValidPublishableKey1234",
            "10000",
            "usd",
            "",
            "",
        ]
        .join(&sep);
        assert!(matches!(
            parse_wire_payment_element_response_for_locale(SiteLocale::En, &mismatch_raw),
            WireCheckoutOutcome::Error(_)
        ));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn devnet_alpha_mode_renders_banner_across_routes_and_hydrates_meta_tag() {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let alpha_gate = crate::legal::CheckoutGatePublicConfig {
            checkout_paused: false,
            beta_invite_required: true,
            devnet_alpha_mode: true,
        };
        for path in [
            "/",
            "/pricing",
            "/es/docs",
            "/ar/download",
            "/zh/mission",
            "/ru/faq",
            "/hi/privacy",
        ] {
            let (_, html) = render_ssr_for_test_with_release_and_gate(
                path,
                legal.clone(),
                rel.clone(),
                alpha_gate,
                "https://s3nomi.net",
            )
            .await;
            assert!(
                !html.contains("pe-promo-box"),
                "{path} must omit promo code input UI"
            );
            assert!(
                html.contains("name=\"s3nomi-devnet-alpha\" content=\"true\""),
                "{path} must emit s3nomi-devnet-alpha=true meta tag"
            );
            assert!(
                html.contains("class=\"alpha-test-banner\""),
                "{path} must render global alpha-test-banner"
            );
            if path == "/pricing" {
                assert!(
                    !html.contains("name=\"skip_stripe\""),
                    "/pricing must not expose skip_stripe button in UI"
                );
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn stripe_ip_disclosure_vpn_guidance_and_cross_border_rule_render_in_plain_and_advanced_views()
     {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();
        let required_vpns = ["Obscura VPN", "Mullvad VPN", "IVPN", "Proton VPN"];
        let forbidden_old_advice = [
            "regular wi-fi or cellular",
            "standard wi-fi or cellular",
            "wi-fi o celular normal",
            "wi-fi أو خلوي عادي",
            "普通 wi-fi",
            "обычную сеть wi-fi",
            "обычный wi-fi",
            "सामान्य wi-fi",
        ];
        let english_only_leaks = [
            "Stripe is NOT zero-IP",
            "read this before paying",
            "Agree &amp; Continue",
            "Agree & Continue",
            "Switch to 1-Year Prepaid Pass",
            "Unregistered prepaid debit / gift card",
        ];
        for loc in crate::i18n::ALL_LOCALES {
            let pfx = loc.path_prefix();
            for suffix in ["/pricing", "/pricing?view=advanced"] {
                let path = format!("{pfx}{suffix}");
                let (status, html) = render_ssr_for_test_with_release_and_gate(
                    &path,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(status, 200, "{path} must return 200 OK");
                assert!(
                    !html.contains("id=\"payment-privacy\""),
                    "{path} must not render redundant #payment-privacy callout"
                );
                assert!(
                    !html.contains("stripe-ip-reminder"),
                    "{path} must not render redundant stripe-ip-reminder line"
                );
            }
            for suffix in [
                "/faq",
                "/faq?view=advanced",
                "/privacy",
                "/privacy?view=advanced",
            ] {
                let path = format!("{pfx}{suffix}");
                let (status, html) = render_ssr_for_test_with_release_and_gate(
                    &path,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(status, 200, "{path} must return 200 OK");
                let lower = html.to_lowercase();
                for old in forbidden_old_advice {
                    assert!(
                        !lower.contains(old),
                        "{path} must not contain old Wi-Fi fallback advice: {old}"
                    );
                }
                assert!(
                    html.contains("Stripe Radar"),
                    "{path} must disclose Stripe Radar telemetry"
                );
                assert!(
                    html.contains("s3nomi LLC"),
                    "{path} must name US merchant s3nomi LLC"
                );
                for vpn in required_vpns {
                    assert!(html.contains(vpn), "{path} must recommend {vpn}");
                }
                if loc == SiteLocale::En {
                    assert!(
                        html.contains("NOT zero-IP") || html.contains("not zero-IP"),
                        "{path} must disclose that Stripe is NOT zero-IP"
                    );
                    assert!(
                        lower.contains("cross-border"),
                        "{path} must disclose the US-merchant cross-border prepaid card rule"
                    );
                } else {
                    for leak in english_only_leaks {
                        assert!(
                            !html.contains(leak),
                            "{path} ({loc:?}) must not leak English-only string: {leak}"
                        );
                    }
                    assert!(
                        html.contains(
                            crate::i18n::legal_simple::privacy_plain_summary(loc).heading
                        ) || html.contains(faq_copy(loc).q13_giftcard_tor_q)
                            || html.contains("Obscura VPN"),
                        "{path} must render localized content"
                    );
                }
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn terms_overlay_stacks_privacy_key_points_in_plain_and_full_privacy_in_advanced_without_duplicate_ids()
     {
        use leptos::prelude::RenderHtml;
        for loc in crate::i18n::ALL_LOCALES {
            for is_adv in [false, true] {
                let mode = if is_adv {
                    crate::i18n::DetailMode::Advanced
                } else {
                    crate::i18n::DetailMode::Simple
                };
                let owner = leptos::reactive::owner::Owner::new();
                let html = owner.with(|| {
                    provide_context(leptos_router::location::RequestUrl::new("/"));
                    provide_context(crate::i18n::InMemoryLocaleOverride(RwSignal::new(Some(
                        loc,
                    ))));
                    provide_context(crate::i18n::InMemoryDetailModeOverride(RwSignal::new(
                        Some(mode),
                    )));
                    view! {
                        <Router>
                            <crate::legal::TermsOverlayContent />
                        </Router>
                    }
                    .to_html()
                });
                assert!(
                    !html.contains("adv-prompt-row"),
                    "overlay ({loc:?}, adv={is_adv}) must omit inline advanced-switch prompt rows"
                );
                assert!(
                    !html.contains("simple-prompt-row")
                        && !html.contains("data-s3nomi-simple-switch=\"1\""),
                    "overlay ({loc:?}, adv={is_adv}) must omit inline simple-switch prompt rows"
                );
                let terms_c = crate::i18n::legal::terms_copy(loc);
                let priv_c = crate::i18n::legal::privacy_copy(loc);
                let terms_sum = crate::i18n::legal_simple::terms_plain_summary(loc);
                let priv_sum = crate::i18n::legal_simple::privacy_plain_summary(loc);
                let limits_sum = crate::i18n::legal_simple::limits_plain_summary(loc);
                let terms_h2_esc = terms_c.h2_1.replace('&', "&amp;");
                assert!(
                    html.contains(terms_c.h2_1) || html.contains(&terms_h2_esc),
                    "overlay ({loc:?}, adv={is_adv}) must include full Terms"
                );
                let priv_h1_esc = priv_c.h1.replace('&', "&amp;");
                assert!(
                    html.contains(priv_c.h1) || html.contains(&priv_h1_esc),
                    "overlay ({loc:?}, adv={is_adv}) must include Privacy heading"
                );
                if is_adv {
                    assert!(
                        !html.contains("legal-summary-panel"),
                        "advanced overlay ({loc:?}) must omit plain key-point summary cards"
                    );
                    let priv_h2_esc = priv_c.h2_2.replace('&', "&amp;");
                    assert!(
                        html.contains(priv_c.h2_2) || html.contains(&priv_h2_esc),
                        "advanced overlay ({loc:?}) must include full Privacy Policy body"
                    );
                    let limits_h3_esc = priv_c.s4_limits_h3.replace('&', "&amp;");
                    assert!(
                        html.contains(priv_c.s4_limits_h3) || html.contains(&limits_h3_esc),
                        "advanced overlay ({loc:?}) must include technical limits section"
                    );
                } else {
                    assert_eq!(
                        html.matches("legal-summary-panel").count(),
                        3,
                        "plain overlay ({loc:?}) must render Terms + Privacy + Limits key-point cards"
                    );
                    assert!(
                        html.contains(&terms_sum.heading.replace('&', "&amp;")),
                        "plain overlay ({loc:?}) must include Terms key points heading"
                    );
                    assert!(
                        html.contains(&priv_sum.heading.replace('&', "&amp;")),
                        "plain overlay ({loc:?}) must include Privacy key points heading"
                    );
                    assert!(
                        html.contains(&limits_sum.heading.replace('&', "&amp;")),
                        "plain overlay ({loc:?}) must include Limits key points heading"
                    );
                }
                let mut seen_ids = std::collections::HashSet::new();
                let mut rest = html.as_str();
                while let Some(pos) = rest.find(" id=\"") {
                    rest = &rest[pos + 5..];
                    if let Some(end) = rest.find('"') {
                        let id = &rest[..end];
                        assert!(
                            seen_ids.insert(id.to_owned()),
                            "overlay ({loc:?}, adv={is_adv}) emitted duplicate HTML id=\"{id}\""
                        );
                        rest = &rest[end + 1..];
                    }
                }
            }
        }
    }

    #[test]
    fn quick_burn_guard_covers_all_exit_vectors_six_locales_and_terminal_welcome_statuses() {
        let src = include_str!("app.rs");
        for needle in [
            "const s3nomiGuardSources = new Map();",
            "export function s3nomi_set_quick_burn_guard(sourceId, mode)",
            "export function s3nomi_allow_programmatic_navigation()",
            "export function s3nomi_clear_allow_programmatic_navigation()",
            "function s3nomiOnBeforeUnload(ev)",
            "function s3nomiOnPopstateCapture(ev)",
            "function s3nomiOnDocClickCapture(ev)",
            "function s3nomiOnDocSubmitBubble(ev)",
            "window.addEventListener('popstate', s3nomiOnPopstateCapture, true);",
            "document.addEventListener('submit', s3nomiOnDocSubmitBubble, false);",
            "data-s3nomi-allow-leave=\"1\"",
            "s3nomi_set_quick_burn_guard(\"payment_element\", \"pending_claim\")",
            "s3nomi_set_quick_burn_guard(\"claim_ticket\", \"pending_claim\")",
            "s3nomi_set_quick_burn_guard(\"pairing\", if active { \"secret\" } else { \"\" })",
            "s3nomi_set_quick_burn_guard(\"welcome\", guard_mode)",
        ] {
            assert!(
                src.contains(needle),
                "quick-burn leave guard missing required piece: {needle}"
            );
        }
        for locale_key in ["es:", "ar:", "zh:", "ru:", "hi:"] {
            assert!(
                src.matches(&format!("  {locale_key} '")).count() >= 2,
                "expected both pending_claim and secret localized guard prompts for {locale_key}"
            );
        }
        assert!(is_terminal_non_claimable_welcome_status(
            "provisioned",
            false
        ));
        assert!(!is_terminal_non_claimable_welcome_status(
            "provisioned",
            true
        ));
        for terminal in [
            "claimed",
            "failed",
            "not_found",
            "expired",
            "refunded_eea_excluded",
            "refunded_prepaid_cap_exceeded",
            "refunded",
            "revoked",
            "topup_applied",
            "renewed",
        ] {
            assert!(
                is_terminal_non_claimable_welcome_status(terminal, false),
                "{terminal} must be terminal"
            );
        }
        for pending in [
            "pending",
            "provisioning",
            "ready",
            "awaiting_async_payment",
            "rate_limited",
            "temporarily_unavailable",
        ] {
            assert!(
                !is_terminal_non_claimable_welcome_status(pending, false),
                "{pending} must stay guarded"
            );
        }
    }

    #[test]
    fn privacy_and_law_enforcement_avoid_jargon_ingests_stores_wording_across_all_six_locales() {
        for loc in crate::i18n::ALL_LOCALES {
            let p = crate::i18n::legal::privacy_copy(loc);
            let le = crate::i18n::legal::law_enforcement_copy(loc);
            let lower_intro = p.intro_after_company.to_lowercase();
            assert!(
                !lower_intro.contains("ingests, stores") && !lower_intro.contains("zero-ip ram"),
                "privacy intro_after_company ({loc:?}) must use clear human wording"
            );
            assert!(
                !p.h2_2.to_lowercase().contains("zero-ip ram"),
                "privacy h2_2 ({loc:?}) must avoid jargon Zero-IP RAM"
            );
            assert!(
                !le.s2_p.to_lowercase().contains("ingests, stores"),
                "law enforcement s2_p ({loc:?}) must avoid jargon ingests, stores"
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn page_meta_emits_social_cards_zh_aliases_crawler_directives_and_nonce_json_ld() {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();
        for (path, expect_schema) in [
            ("/", "\"@type\":\"Organization\""),
            ("/pricing", "\"@type\":\"AggregateOffer\""),
            ("/download", "\"@type\":\"AggregateOffer\""),
            ("/faq", "\"@type\":\"FAQPage\""),
            ("/zh/docs", "\"@type\":\"TechArticle\""),
        ] {
            let (st, html) = render_ssr_for_test_with_release_and_gate(
                path,
                legal.clone(),
                rel.clone(),
                gate,
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(st, 200, "{path} must return 200 OK");
            assert!(
                html.contains(
                    "rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"/apple-touch-icon.png\""
                ),
                "{path} must emit apple-touch-icon PNG link"
            );
            assert!(
                html.contains("name=\"robots\" content=\"index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1\""),
                "{path} must emit max-image-preview robots directive"
            );
            assert!(
                html.contains("name=\"applicable-device\" content=\"pc,mobile\""),
                "{path} must emit applicable-device meta"
            );
            assert!(
                html.contains("property=\"og:image\" content=\"https://s3nomi.net/og-card.png\""),
                "{path} must emit og:image PNG"
            );
            assert!(
                html.contains("name=\"twitter:card\" content=\"summary_large_image\""),
                "{path} must emit summary_large_image"
            );
            assert!(
                html.contains("hreflang=\"zh-Hans\"") && html.contains("hreflang=\"zh-CN\""),
                "{path} must emit zh-Hans and zh-CN hreflang aliases"
            );
            assert!(
                html.contains("type=\"application/ld+json\""),
                "{path} must emit application/ld+json"
            );
            assert!(
                html.contains(expect_schema),
                "{path} JSON-LD must contain {expect_schema}"
            );
            let head_html = html.split("</head>").next().unwrap_or(&html);
            assert!(
                !head_html.contains("autonomi.com"),
                "{path} SEO metadata must remain independent of autonomi.com"
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn autonomi_links_render_with_noopener_across_six_locales_and_both_views() {
        use leptos::prelude::RenderHtml;
        // Helper skips backtick code spans and compound identifiers while linking standalone `Autonomi`.
        let owner = leptos::reactive::owner::Owner::new();
        let snippet = owner.with(|| {
            crate::i18n::render_prose_linking_first_autonomi(
                "Uses `autonomi://` and `WithAutonomi`, stored on Autonomi and Autonomi again.",
            )
            .to_html()
        });
        assert_eq!(
            snippet.matches("href=\"https://autonomi.com\"").count(),
            1,
            "must link only the first standalone Autonomi outside backticks: {snippet}"
        );
        assert!(
            snippet.contains("target=\"_blank\"")
                && snippet.contains("rel=\"noopener noreferrer\""),
            "Autonomi link must carry target=_blank and rel=noopener noreferrer: {snippet}"
        );
        assert!(snippet.contains("<code dir=\"ltr\">autonomi://</code>"));
        assert!(snippet.contains("<code dir=\"ltr\">WithAutonomi</code>"));

        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();
        for loc in crate::i18n::ALL_LOCALES {
            let pfx = loc.path_prefix();
            for suffix in [
                "/",
                "/?view=advanced",
                "/mission",
                "/mission?view=advanced",
                "/faq",
                "/faq?view=advanced",
                "/docs",
                "/docs?view=advanced",
            ] {
                let path = if suffix.starts_with("/?") {
                    if pfx.is_empty() {
                        suffix.to_string()
                    } else {
                        format!("{pfx}{suffix}")
                    }
                } else if suffix == "/" {
                    if pfx.is_empty() {
                        "/".to_string()
                    } else {
                        pfx.to_string()
                    }
                } else {
                    format!("{pfx}{suffix}")
                };
                let (st, html) = render_ssr_for_test_with_release_and_gate(
                    &path,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(st, 200, "{path} must return 200 OK");
                assert!(
                    html.contains("href=\"https://autonomi.com\""),
                    "{path} must link Autonomi to https://autonomi.com"
                );
                let mut rest = html.as_str();
                while let Some(idx) = rest.find("href=\"https://autonomi.com\"") {
                    let start = rest[..idx].rfind("<a ").unwrap_or(0);
                    let end = rest[idx..].find('>').map(|o| idx + o).unwrap_or(rest.len());
                    let tag = &rest[start..=end.min(rest.len().saturating_sub(1))];
                    assert!(
                        tag.contains("target=\"_blank\"")
                            && tag.contains("rel=\"noopener noreferrer\""),
                        "{path} Autonomi anchor missing target/rel: {tag}"
                    );
                    rest = &rest[end + 1..];
                }
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn seo_meta_keywords_enriched_json_ld_and_immutable_breach_faq_render_across_all_locales()
    {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();
        let origin = "https://s3nomi.net";

        let extract_json_ld = |html: &str| -> serde_json::Value {
            let start = html
                .find("<script type=\"application/ld+json\"")
                .expect("missing JSON-LD script tag");
            let after_tag = html[start..]
                .find('>')
                .expect("unclosed JSON-LD script tag")
                + start
                + 1;
            let end = html[after_tag..]
                .find("</script>")
                .expect("missing closing </script> for JSON-LD")
                + after_tag;
            let raw = html[after_tag..end].replace("<\\/", "</");
            serde_json::from_str(&raw).expect("invalid JSON-LD payload")
        };

        for loc in crate::i18n::ALL_LOCALES {
            let kw = crate::i18n::seo_keywords_for_locale(loc);

            // 1. Indexable routes emit localized <meta name="keywords">
            for base in ["/", "/pricing", "/download", "/docs", "/faq", "/mission"] {
                let path = loc.localize_path(base);
                let (st, html) = render_ssr_for_test_with_release_and_gate(
                    &path,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    origin,
                )
                .await;
                assert_eq!(st, 200, "{path} must return 200 OK");
                assert!(
                    html.contains(&format!("name=\"keywords\" content=\"{kw}\"")),
                    "{path} must emit localized <meta name=\"keywords\">"
                );
            }

            // 2. /welcome and 404 remain free of <meta name="keywords">
            let welcome_path = loc.localize_path("/welcome");
            let (w_st, w_html) = render_ssr_for_test_with_release_and_gate(
                &welcome_path,
                legal.clone(),
                rel.clone(),
                gate,
                origin,
            )
            .await;
            assert_eq!(w_st, 200, "{welcome_path} must return 200 OK");
            assert!(
                !w_html.contains("name=\"keywords\""),
                "{welcome_path} NoIndexPageMeta must not emit <meta name=\"keywords\">"
            );

            // 3. Home JSON-LD carries enriched WebSite & SoftwareApplication fields
            let (_, home_html) = render_ssr_for_test_with_release_and_gate(
                &loc.localize_path("/"),
                legal.clone(),
                rel.clone(),
                gate,
                origin,
            )
            .await;
            let home_ld = extract_json_ld(&home_html);
            let graph = home_ld["@graph"].as_array().expect("home @graph array");
            let sw = graph
                .iter()
                .find(|n| n["@type"] == "SoftwareApplication")
                .expect("SoftwareApplication node on home");
            assert_eq!(sw["keywords"].as_str(), Some(kw));
            assert_eq!(sw["inLanguage"].as_str(), Some(loc.code()));
            assert!(
                sw["description"].as_str().is_some_and(|s| !s.is_empty()),
                "home SoftwareApplication must include localized description"
            );
            assert_eq!(
                sw["featureList"].as_array().map(Vec::len),
                Some(4),
                "home SoftwareApplication must include 4-item featureList"
            );
            let ws = graph
                .iter()
                .find(|n| n["@type"] == "WebSite")
                .expect("WebSite node on home");
            assert!(
                ws["description"].as_str().is_some_and(|s| !s.is_empty()),
                "home WebSite must include localized description"
            );

            // 4. Offer JSON-LD on /pricing and /download
            for offer_base in ["/pricing", "/download"] {
                let (_, offer_html) = render_ssr_for_test_with_release_and_gate(
                    &loc.localize_path(offer_base),
                    legal.clone(),
                    rel.clone(),
                    gate,
                    origin,
                )
                .await;
                let offer_ld = extract_json_ld(&offer_html);
                assert_eq!(offer_ld["@type"].as_str(), Some("SoftwareApplication"));
                assert_eq!(offer_ld["keywords"].as_str(), Some(kw));
                assert_eq!(offer_ld["featureList"].as_array().map(Vec::len), Some(4));
                assert!(
                    offer_ld["description"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty())
                );
            }

            // 5. TechArticle JSON-LD on /docs
            let (_, docs_html) = render_ssr_for_test_with_release_and_gate(
                &loc.localize_path("/docs"),
                legal.clone(),
                rel.clone(),
                gate,
                origin,
            )
            .await;
            let docs_ld = extract_json_ld(&docs_html);
            assert_eq!(docs_ld["@type"].as_str(), Some("TechArticle"));
            assert_eq!(docs_ld["keywords"].as_str(), Some(kw));

            // 6. FAQ (Plain & Advanced) renders 14th immutability/breach-survival Q&A in visible DOM & JSON-LD
            for is_adv in [false, true] {
                let faq_path = if is_adv {
                    format!("{}?view=advanced", loc.localize_path("/faq"))
                } else {
                    loc.localize_path("/faq")
                };
                let (faq_st, faq_html) = render_ssr_for_test_with_release_and_gate(
                    &faq_path,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    origin,
                )
                .await;
                assert_eq!(faq_st, 200, "{faq_path} must return 200 OK");
                assert!(
                    faq_html.contains("id=\"immutable-breach-survival\""),
                    "{faq_path} must render #immutable-breach-survival in SSR HTML"
                );
                let faq_ld = extract_json_ld(&faq_html);
                assert_eq!(faq_ld["@type"].as_str(), Some("FAQPage"));
                let entities = faq_ld["mainEntity"]
                    .as_array()
                    .expect("FAQPage mainEntity array");
                assert_eq!(
                    entities.len(),
                    14,
                    "{faq_path} FAQPage JSON-LD must expose 14 Question entries"
                );
                let expected_q = if is_adv {
                    faq_copy(loc).q14_breach_immutable_q
                } else {
                    faq_simple_copy(loc).items[13].question
                };
                assert_eq!(
                    entities[13]["name"].as_str(),
                    Some(expected_q),
                    "{faq_path} FAQPage JSON-LD 14th question mismatch"
                );
                assert!(
                    faq_html.contains(expected_q),
                    "{faq_path} visible HTML must contain localized 14th FAQ question"
                );
            }
        }

        // Verify 404 route also remains keyword-free
        let (nf_st, nf_html) = render_ssr_for_test_with_release_and_gate(
            "/nonexistent-seo-check-404",
            legal,
            rel,
            gate,
            origin,
        )
        .await;
        assert_eq!(nf_st, 404);
        assert!(
            !nf_html.contains("name=\"keywords\""),
            "404 NoIndexPageMeta must not emit <meta name=\"keywords\">"
        );
    }

    #[test]
    fn invitation_surfaces_render_contact_email_link_across_all_locales_and_custom_legal_config() {
        let default_legal = crate::legal::LegalConfig::default();
        let custom_legal = crate::legal::LegalConfig {
            contact_email: "invites@s3nomi.net".to_string(),
            ..default_legal.clone()
        };

        for loc in ALL_LOCALES {
            let code = loc.code();
            let am = alpha_invite_modal_copy(loc);
            let p = pricing_copy(loc);

            for (legal_cfg, expected_email) in [
                (default_legal.clone(), "info@s3nomi.net"),
                (custom_legal.clone(), "invites@s3nomi.net"),
            ] {
                let expected_anchor =
                    format!(r#"<a href="mailto:{expected_email}" dir="ltr">{expected_email}</a>"#);

                // AlphaInviteModal (open = true)
                let modal_owner = leptos::prelude::Owner::new();
                let modal_html = modal_owner.with(|| {
                    provide_context(loc);
                    provide_context(legal_cfg.clone());
                    let noop = Callback::new(|_: ()| {});
                    let open = RwSignal::new(true);
                    let invite_code = RwSignal::new(Zeroizing::new(String::new()));
                    let stripe_busy = RwSignal::new(false);
                    let invite_invalid = RwSignal::new(false);
                    let modal_error = RwSignal::new(Option::<String>::None);
                    view! {
                        <AlphaInviteModal
                            id_prefix="test-"
                            open=open
                            invite_code=invite_code
                            stripe_busy=stripe_busy
                            invite_invalid=invite_invalid
                            modal_error=modal_error
                            on_continue_stripe=noop
                            on_close=noop
                        />
                    }
                    .to_html()
                });
                assert!(
                    modal_html.contains(am.invite_hint),
                    "[{code}] AlphaInviteModal must keep invite_hint"
                );
                assert!(
                    modal_html.contains(am.request_invite_before_email)
                        && modal_html.contains(am.request_invite_after_email),
                    "[{code}] AlphaInviteModal must render localized invitation request copy around email"
                );
                assert!(
                    modal_html.contains(&expected_anchor),
                    "[{code}] AlphaInviteModal must render {expected_anchor} (got: {modal_html})"
                );

                // CheckoutForm with beta_invite_required = true for both devnet_alpha_mode = true and false
                for devnet_alpha_mode in [true, false] {
                    let gate = crate::legal::CheckoutGatePublicConfig {
                        checkout_paused: false,
                        beta_invite_required: true,
                        devnet_alpha_mode,
                    };
                    let form_owner = leptos::prelude::Owner::new();
                    let form_html = form_owner.with(|| {
                        provide_context(leptos_router::location::RequestUrl::new("/pricing"));
                        provide_context(loc);
                        provide_context(crate::i18n::DetailMode::Simple);
                        provide_context(legal_cfg.clone());
                        provide_context(gate);
                        provide_context(crate::legal::SiteOrigin("https://s3nomi.net".to_string()));
                        provide_context(crate::download::AppReleaseConfig::default());
                        provide_context(InMemoryLocaleOverride(RwSignal::new(None)));
                        provide_context(InMemoryDetailModeOverride(RwSignal::new(None)));
                        provide_context(OneTimeSecretLiveFlag(RwSignal::new(false)));
                        view! {
                            <Router>
                                <CheckoutForm />
                            </Router>
                        }
                        .to_html()
                    });
                    assert!(
                        form_html.contains(p.beta_invite_hint),
                        "[{code}] CheckoutForm (alpha={devnet_alpha_mode}) must keep beta_invite_hint"
                    );
                    assert!(
                        form_html.contains(p.beta_invite_request_before_email)
                            && form_html.contains(p.beta_invite_request_after_email),
                        "[{code}] CheckoutForm (alpha={devnet_alpha_mode}) must render localized invitation request copy"
                    );
                    assert!(
                        form_html.contains(&expected_anchor),
                        "[{code}] CheckoutForm (alpha={devnet_alpha_mode}) must render {expected_anchor}"
                    );
                }
            }
        }
    }

    #[test]
    fn home_hero_price_card_hides_on_mobile_while_desktop_two_column_grid_stays_active() {
        let css = include_str!("../style/main.css");
        assert!(
            css.contains(".hero aside.price-card { display: none; }"),
            "mobile hero price summary card must default to display: none"
        );
        assert!(
            css.contains(
                "@media (min-width: 60rem) {\n  .hero-grid { grid-template-columns: 1.4fr 1fr; }\n  .hero aside.price-card { display: block; }\n}"
            ),
            "desktop hero two-column grid and price summary card must activate together at >= 60rem without fractional-zoom gap"
        );
        assert!(
            !css.contains("max-width: 59.9375rem"),
            "fractional-zoom gap media query must not remain in style/main.css"
        );
        assert!(
            css.contains(".hero:has(.checkout-block.pe-active) .simple-prompt-row")
                && css.contains(".hero:has(.pe-panel) .simple-prompt-row"),
            "Payment Element active state must hide inline simple-switch prompt row in hero"
        );
        assert!(
            !css.contains("pricing-shared-features"),
            "removed pricing-shared-features card CSS must not remain in style/main.css"
        );
        assert!(
            css.contains(".pricing-gib-note"),
            "unboxed pricing-gib-note footnote rule should be styled"
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn home_hero_lead_links_topups_to_pricing_and_preserves_autonomi_links_across_locales() {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();

        for loc in crate::i18n::ALL_LOCALES {
            let code = loc.code();
            let hs = home_simple_copy(loc);
            let h = home_copy(loc);
            let simple_home = loc.localize_path("/");
            let adv_home = format!("{simple_home}?view=advanced");
            let simple_pricing = loc.localize_path("/pricing");
            let adv_pricing = format!("{simple_pricing}?view=advanced");

            for (uri, expected_pricing_href, expected_label, expect_autonomi_in_lead) in [
                (
                    simple_home.as_str(),
                    simple_pricing.as_str(),
                    hs.hero_lead_topups_link_label,
                    true,
                ),
                (
                    adv_home.as_str(),
                    adv_pricing.as_str(),
                    h.hero_lead_topups_link_label,
                    true,
                ),
            ] {
                let (st, html) = render_ssr_for_test_with_release_and_gate(
                    uri,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(st, axum::http::StatusCode::OK, "[{code}] uri={uri}");

                let hero_start = html
                    .find("<section class=\"hero\">")
                    .unwrap_or_else(|| panic!("[{code}] missing hero section on {uri}"));
                let hero_end = html[hero_start..]
                    .find("id=\"features-title\"")
                    .map(|o| hero_start + o)
                    .unwrap_or_else(|| {
                        panic!("[{code}] missing features section after hero on {uri}")
                    });
                let hero_html = &html[hero_start..hero_end];

                let lead_start = hero_html
                    .find("<p class=\"lead\">")
                    .unwrap_or_else(|| panic!("[{code}] missing hero lead on {uri}"));
                let lead_end = hero_html[lead_start..]
                    .find("</p>")
                    .map(|o| lead_start + o)
                    .unwrap_or_else(|| panic!("[{code}] unclosed hero lead on {uri}"));
                let lead_html = &hero_html[lead_start..lead_end];

                let expected_anchor =
                    format!("href=\"{expected_pricing_href}\">{expected_label}</a>");
                assert!(
                    lead_html.contains(&expected_anchor),
                    "[{code}] hero lead on {uri} must link localized top-ups via {expected_anchor} (got: {lead_html})"
                );
                assert!(
                    hero_html
                        .split("<aside ")
                        .skip(1)
                        .filter_map(|s| s.split('>').next())
                        .any(|attrs| attrs.contains("class=\"price-card\"")),
                    "[{code}] desktop hero aside.price-card must stay rendered in SSR HTML on {uri}"
                );
                if expect_autonomi_in_lead {
                    assert!(
                        lead_html.contains(
                            "<a href=\"https://autonomi.com\" target=\"_blank\" rel=\"noopener noreferrer\">Autonomi</a>"
                        ),
                        "[{code}] Advanced hero lead on {uri} must preserve Autonomi external link (got: {lead_html})"
                    );
                }
                assert!(
                    html.contains("href=\"https://autonomi.com\""),
                    "[{code}] {uri} must preserve Autonomi external link"
                );
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_omits_shared_features_card_while_keeping_plans_and_gib_disclosure_across_locales()
     {
        let legal = crate::legal::LegalConfig::default();
        let rel = crate::download::AppReleaseConfig::default();
        let gate = crate::legal::CheckoutGatePublicConfig::default();

        for loc in crate::i18n::ALL_LOCALES {
            let code = loc.code();
            let p = pricing_copy(loc);
            let ps = pricing_simple_copy(loc);
            let simple_pricing = loc.localize_path("/pricing");
            let adv_pricing = format!("{simple_pricing}?view=advanced");

            for (uri, expected_gib_note, expected_zero_email) in [
                (
                    simple_pricing.as_str(),
                    ps.binary_gib_note,
                    ps.billing_zero_email_note,
                ),
                (
                    adv_pricing.as_str(),
                    p.annual_ticks_before_app[1],
                    p.billing_zero_email_notice,
                ),
            ] {
                let (st, html) = render_ssr_for_test_with_release_and_gate(
                    uri,
                    legal.clone(),
                    rel.clone(),
                    gate,
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(st, axum::http::StatusCode::OK, "[{code}] uri={uri}");
                assert!(
                    !html.contains("pricing-shared-features"),
                    "[{code}] {uri} must not render removed pricing-shared-features card"
                );
                assert!(
                    !html.contains(p.shared_features_h3) && !html.contains(ps.shared_features_h3),
                    "[{code}] {uri} must not render removed shared_features_h3 heading"
                );
                for section_id in [
                    "id=\"plans\"",
                    "id=\"prepaid-pass\"",
                    "id=\"starter-pass\"",
                    "id=\"renew-pass\"",
                    "id=\"topup\"",
                    "id=\"manage-account\"",
                ] {
                    assert!(
                        html.contains(section_id),
                        "[{code}] {uri} must retain {section_id}"
                    );
                }
                assert!(
                    html.contains("class=\"fine pricing-gib-note\"")
                        && html.contains(expected_gib_note)
                        && html.contains("1,073,741,824")
                        && html.contains("1.074 GB"),
                    "[{code}] {uri} must keep unboxed binary GiB disclosure footnote"
                );
                let zero_email_prefix = expected_zero_email.split('`').next().unwrap_or("");
                assert!(
                    !zero_email_prefix.is_empty() && html.contains(zero_email_prefix),
                    "[{code}] {uri} must include localized zero-email disclosure prefix {zero_email_prefix:?}"
                );
                assert!(
                    html.contains("pr1:") && !html.contains("`pr1:"),
                    "[{code}] {uri} must render opaque pr1: receipt-token disclosure as HTML code without literal backticks"
                );
                assert!(
                    !html.contains(concat!("em", "2:")),
                    "[{code}] {uri} must not contain retired email-index marker"
                );
            }
        }
    }
}
