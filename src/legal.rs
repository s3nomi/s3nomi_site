//! Legal pages and runtime legal/contact configuration (`LegalConfig`).
//! Adapted from the s3nomi gateway's `TERMS_OF_SERVICE.md`, `PRIVACY.md`, and
//! `LAW_ENFORCEMENT.md` for the $100.00 USD/year plan and $10.00 USD / +10 GiB top-ups.
//!
//! Defaults to **s3nomi LLC** (`Bremerton, WA`, `the State of Washington`, `info@s3nomi.net`)
//! and supports runtime overrides via `LEGAL_COMPANY_NAME`, `LEGAL_COMPANY_ADDRESS`,
//! `LEGAL_GOVERNING_STATE`, and `LEGAL_CONTACT_EMAIL`, validated at startup (`validate_production`)
//! and hydrated deterministically from `<head>` `<meta name="s3nomi-legal-*">` tags on WASM.

use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::{InlineAdvancedSwitch, InlineSimpleSwitch, PageMeta, TOPUP_QUOTA_GB};
use crate::i18n::legal::{
    format_privacy_web_vault_bullet, format_terms_topup_price, format_terms_web_vault_clause,
    law_enforcement_copy, legal_precedence_notice, privacy_copy, terms_copy,
};
use crate::i18n::legal_simple::{
    LegalPlainSummaryCopy, law_enforcement_plain_summary, limits_plain_summary,
    privacy_plain_summary, terms_plain_summary,
};
use crate::i18n::{
    SiteLocale, active_detail_mode, active_locale, preserve_view_mode_href,
    render_prose_with_ltr_code,
};

pub const DEFAULT_COMPANY_NAME: &str = "s3nomi LLC";
pub const DEFAULT_COMPANY_ADDRESS: &str = "Bremerton, WA";
pub const DEFAULT_GOVERNING_STATE: &str = "the State of Washington";
pub const DEFAULT_CONTACT_EMAIL: &str = "info@s3nomi.net";

pub const COMPANY: &str = DEFAULT_COMPANY_NAME;
pub const COMPANY_ADDRESS: &str = DEFAULT_COMPANY_ADDRESS;
pub const GOVERNING_STATE: &str = DEFAULT_GOVERNING_STATE;
pub const LEGAL_EMAIL: &str = DEFAULT_CONTACT_EMAIL;
pub const UPDATED: &str = "December 12, 2026";
pub const UPDATED_ISO: &str = "2026-12-12";

pub const META_LEGAL_COMPANY: &str = "s3nomi-legal-company";
pub const META_LEGAL_ADDRESS: &str = "s3nomi-legal-address";
pub const META_LEGAL_STATE: &str = "s3nomi-legal-state";
pub const META_LEGAL_EMAIL: &str = "s3nomi-legal-email";
pub const META_SITE_URL: &str = "s3nomi-site-url";
pub const META_CHECKOUT_PAUSED: &str = "s3nomi-checkout-paused";
pub const META_BETA_INVITE_REQUIRED: &str = "s3nomi-beta-invite";
pub const META_DEVNET_ALPHA_MODE: &str = "s3nomi-devnet-alpha";
pub const META_STRIPE_PUBLISHABLE_KEY: &str = "s3nomi-stripe-pk";
pub const DEFAULT_PUBLIC_SITE_URL: &str = "https://s3nomi.net";

/// Public closed-beta checkout gate flags emitted via `<meta name="s3nomi-*">` tags and
/// hydrated deterministically across SSR and WASM without exposing any secret invite codes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckoutGatePublicConfig {
    pub checkout_paused: bool,
    pub beta_invite_required: bool,
    pub devnet_alpha_mode: bool,
}

/// Non-secret Stripe publishable key (`pk_live_...` / `pk_test_...`) emitted via
/// `<meta name="s3nomi-stripe-pk">` so hydrated WASM checkout forms can mount Stripe.js
/// `Payment Element` directly without exposing any secret keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripePublicConfig {
    pub publishable_key: Option<String>,
}

/// Validates and normalizes a non-secret Stripe publishable key (`pk_live_...` or `pk_test_...`),
/// returning `None` when empty, malformed, containing non-key characters, or using a placeholder.
pub fn sanitize_stripe_publishable_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 16 || trimmed.len() > 256 {
        return None;
    }
    let body = trimmed
        .strip_prefix("pk_live_")
        .or_else(|| trimmed.strip_prefix("pk_test_"))?;
    if body.len() < 8
        || body.chars().all(|c| c == '.')
        || contains_placeholder_or_template_marker(body)
        || !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validated, trailing-slash-free public site origin (`http(s)://host[:port]`) used for
/// `<link rel="canonical">` and OpenGraph `og:url` across SSR and WASM hydration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteOrigin(pub String);

/// Normalizes a configured `SITE_URL` into a clean `http(s)://host[:port]` origin without
/// trailing slashes, userinfo, paths, queries, fragments, or control characters, falling
/// back to [`DEFAULT_PUBLIC_SITE_URL`] (`https://s3nomi.net`) if malformed or empty.
pub fn sanitize_public_site_origin(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return DEFAULT_PUBLIC_SITE_URL.to_string();
    };
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "http" && scheme_lc != "https" {
        return DEFAULT_PUBLIC_SITE_URL.to_string();
    }
    if rest.contains(['?', '#']) {
        return DEFAULT_PUBLIC_SITE_URL.to_string();
    }
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path_rest.trim_matches('/').is_empty()
        || authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return DEFAULT_PUBLIC_SITE_URL.to_string();
    }
    let authority_lc = authority.to_ascii_lowercase();
    let (host_norm, port_opt) = if let Some(after_bracket) = authority_lc.strip_prefix('[') {
        let Some((v6_str, rem)) = after_bracket.split_once(']') else {
            return DEFAULT_PUBLIC_SITE_URL.to_string();
        };
        let Ok(v6) = v6_str.parse::<std::net::Ipv6Addr>() else {
            return DEFAULT_PUBLIC_SITE_URL.to_string();
        };
        let port = if rem.is_empty() {
            None
        } else {
            let Some(p_str) = rem.strip_prefix(':') else {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            };
            let Ok(p) = p_str.parse::<u16>() else {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            };
            if p == 0 {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            }
            Some(p)
        };
        (format!("[{v6}]"), port)
    } else {
        let colons = authority_lc.bytes().filter(|&b| b == b':').count();
        if colons == 0 {
            (authority_lc, None)
        } else if colons == 1 {
            let Some((h, p_str)) = authority_lc.split_once(':') else {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            };
            if h.is_empty() {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            }
            let Ok(p) = p_str.parse::<u16>() else {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            };
            if p == 0 {
                return DEFAULT_PUBLIC_SITE_URL.to_string();
            }
            (h.to_string(), Some(p))
        } else {
            return DEFAULT_PUBLIC_SITE_URL.to_string();
        }
    };
    if host_norm
        .bytes()
        .any(|b| !(0x21..=0x7E).contains(&b) || matches!(b, b'"' | b'\'' | b'<' | b'>'))
    {
        return DEFAULT_PUBLIC_SITE_URL.to_string();
    }
    let default_port = if scheme_lc == "http" { 80 } else { 443 };
    match port_opt.filter(|&p| p != default_port) {
        Some(p) => format!("{scheme_lc}://{host_norm}:{p}"),
        None => format!("{scheme_lc}://{host_norm}"),
    }
}

const INVALID_UTF8_SENTINEL: &str = "\0<invalid-non-utf8>";

/// Runtime legal entity and support/legal contact configuration rendered across `/terms`, `/privacy`,
/// `/docs`, `/pricing`, `/welcome`, `SiteFooter`, and standalone credential/error HTML pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegalConfig {
    pub company_name: String,
    pub company_address: String,
    pub governing_state: String,
    pub contact_email: String,
    /// Explicit opt-in allowing `LEGAL_CONTACT_EMAIL` to use a registrable domain distinct from `SITE_URL`.
    pub allow_external_email_domain: bool,
}

impl Default for LegalConfig {
    fn default() -> Self {
        Self {
            company_name: DEFAULT_COMPANY_NAME.to_string(),
            company_address: DEFAULT_COMPANY_ADDRESS.to_string(),
            governing_state: DEFAULT_GOVERNING_STATE.to_string(),
            contact_email: DEFAULT_CONTACT_EMAIL.to_string(),
            allow_external_email_domain: false,
        }
    }
}

pub fn contains_placeholder_or_template_marker(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.contains(['[', ']', '<', '>', '{', '}']) || trimmed.contains("...") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "tbd"
            | "todo"
            | "fixme"
            | "changeme"
            | "replace_me"
            | "placeholder"
            | "company legal name"
            | "company physical address"
            | "state/province"
            | "state of state/province"
            | "your company"
            | "your address"
            | "your state"
    ) || lower.starts_with("replace_with_")
        || lower.starts_with("your_")
}

pub fn validate_legal_text_field(val: &str, var_name: &str) -> Result<(), String> {
    if val == INVALID_UTF8_SENTINEL {
        return Err(format!("{var_name} contains invalid non-UTF-8 bytes"));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!("{var_name} must not be empty"));
    }
    if trimmed.len() < 2 || trimmed.len() > 256 {
        return Err(format!(
            "{var_name} must be between 2 and 256 bytes (got {})",
            trimmed.len()
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "{var_name} must not contain control characters or newlines"
        ));
    }
    if contains_placeholder_or_template_marker(trimmed) {
        return Err(format!(
            "{var_name} contains an unfilled placeholder or bracketed template marker"
        ));
    }
    Ok(())
}

/// Validates that `val` is a bare, RFC 6068-safe ASCII mailbox (`local@domain`) with zero `mailto:`
/// query/header/scheme injection characters (`?`, `#`, `&`, `=`, `%`, `/`, `\`, `:`, `;`, `,`, quotes,
/// brackets, whitespace, or control characters). Returns `(local_part, lowercase_domain)`.
pub fn validate_contact_email_syntax(val: &str) -> Result<(&str, String), String> {
    if val == INVALID_UTF8_SENTINEL {
        return Err("LEGAL_CONTACT_EMAIL contains invalid non-UTF-8 bytes".into());
    }
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err("LEGAL_CONTACT_EMAIL must not be empty".into());
    }
    if trimmed.len() > 254 {
        return Err("LEGAL_CONTACT_EMAIL exceeds 254 characters".into());
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "LEGAL_CONTACT_EMAIL must contain only visible ASCII characters without whitespace or control characters"
                .into(),
        );
    }
    if contains_placeholder_or_template_marker(trimmed) {
        return Err(
            "LEGAL_CONTACT_EMAIL contains an unfilled placeholder or bracketed marker".into(),
        );
    }
    if trimmed.contains(['?', '#', '&', '=', '%', '/', '\\', ':', ';', ',', '"', '\'']) {
        return Err(
            "LEGAL_CONTACT_EMAIL must be a bare mailbox address without mailto: scheme, query parameters, or header delimiters"
                .into(),
        );
    }
    let Some((local, domain_raw)) = trimmed.split_once('@') else {
        return Err("LEGAL_CONTACT_EMAIL must contain '@' separating local-part and domain".into());
    };
    if domain_raw.contains('@') {
        return Err("LEGAL_CONTACT_EMAIL must contain exactly one '@'".into());
    }
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err("LEGAL_CONTACT_EMAIL has an invalid mailbox local-part".into());
    }
    if matches!(
        local.to_ascii_lowercase().as_str(),
        "changeme" | "replace_me" | "placeholder" | "todo" | "tbd" | "your_email"
    ) || local.to_ascii_lowercase().starts_with("replace_with_")
    {
        return Err("LEGAL_CONTACT_EMAIL uses a placeholder mailbox local-part".into());
    }

    let domain = domain_raw.to_ascii_lowercase();
    if domain.len() > 253
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || !domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(format!(
            "LEGAL_CONTACT_EMAIL has an invalid domain '{domain_raw}'"
        ));
    }
    let Some(tld) = domain.rsplit('.').next() else {
        return Err("LEGAL_CONTACT_EMAIL is missing a top-level domain".into());
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(format!(
            "LEGAL_CONTACT_EMAIL has an invalid top-level domain '.{tld}'"
        ));
    }
    Ok((local, domain))
}

/// Returns `true` if `host_lc` (lowercase DNS hostname) is a reserved RFC 2606 / RFC 6761 domain,
/// loopback/private suffix, or the legacy unconfigured `s3nomi.io` domain that must never be used in production.
pub fn is_reserved_or_disallowed_production_domain(host_lc: &str) -> bool {
    let h = host_lc.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".invalid")
        || h.ends_with(".test")
        || h.ends_with(".example")
        || h.ends_with(".onion")
        || h == "example.com"
        || h.ends_with(".example.com")
        || h == "example.org"
        || h.ends_with(".example.org")
        || h == "example.net"
        || h.ends_with(".example.net")
        || h == "s3nomi.io"
        || h.ends_with(".s3nomi.io")
}

/// Extracts the registrable parent zone of a multi-label DNS hostname (e.g. `www.s3nomi.net` -> `s3nomi.net`,
/// `s3.s3nomi.net` -> `s3nomi.net`, `portal.s3nomi.co.uk` -> `s3nomi.co.uk`) for cross-checking `SITE_URL`
/// against `LEGAL_CONTACT_EMAIL`.
pub fn registrable_domain_root(host_lc: &str) -> &str {
    let parts: Vec<&str> = host_lc.split('.').collect();
    if parts.len() <= 2 {
        return host_lc;
    }
    let tld = parts[parts.len() - 1];
    let sld = parts[parts.len() - 2];
    let keep = if tld.len() == 2
        && matches!(
            sld,
            "co" | "com" | "org" | "net" | "gov" | "edu" | "ac" | "ltd"
        )
        && parts.len() >= 3
    {
        3
    } else {
        2
    };
    let tail_len: usize = parts[parts.len() - keep..]
        .iter()
        .map(|p| p.len())
        .sum::<usize>()
        + (keep - 1);
    &host_lc[host_lc.len() - tail_len..]
}

fn extract_public_dns_host_from_origin(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let (_, rest) = trimmed.split_once("://")?;
    if rest.contains(['?', '#']) {
        return None;
    }
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path_rest.trim_matches('/').is_empty()
        || authority.is_empty()
        || authority.contains('@')
        || authority.starts_with('[')
    {
        return None;
    }
    let host_part = match authority.split_once(':') {
        Some((h, p)) if !h.is_empty() && !p.contains(':') && p.parse::<u16>().is_ok() => h,
        Some(_) => return None,
        None => authority,
    };
    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return None;
    }
    let host_lc = host_part.to_ascii_lowercase();
    if !host_lc.contains('.') || is_reserved_or_disallowed_production_domain(&host_lc) {
        return None;
    }
    Some(host_lc)
}

impl LegalConfig {
    #[cfg(feature = "ssr")]
    pub fn from_env() -> Self {
        Self::from_env_with(crate::orders::read_utf8_env_zeroizing)
    }

    #[cfg(feature = "ssr")]
    pub fn from_env_with<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<zeroize::Zeroizing<String>>, String>,
    {
        let mut read_or_default = |var: &str, default: &str| -> String {
            match lookup(var) {
                Err(_) => INVALID_UTF8_SENTINEL.to_string(),
                Ok(None) => default.to_string(),
                // Preserve explicit empty/whitespace overrides as `""` so `validate()` flags
                // `LEGAL_*=""` instead of silently masking misconfigured empty env vars.
                Ok(Some(v)) => v.trim().to_string(),
            }
        };
        let company_name = read_or_default("LEGAL_COMPANY_NAME", DEFAULT_COMPANY_NAME);
        let company_address = read_or_default("LEGAL_COMPANY_ADDRESS", DEFAULT_COMPANY_ADDRESS);
        let governing_state = read_or_default("LEGAL_GOVERNING_STATE", DEFAULT_GOVERNING_STATE);
        let contact_email = read_or_default("LEGAL_CONTACT_EMAIL", DEFAULT_CONTACT_EMAIL);
        let allow_external_email_domain = match lookup("LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN") {
            Ok(Some(v)) => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            _ => false,
        };
        Self {
            company_name,
            company_address,
            governing_state,
            contact_email,
            allow_external_email_domain,
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(e) = validate_legal_text_field(&self.company_name, "LEGAL_COMPANY_NAME") {
            problems.push(e);
        }
        if let Err(e) = validate_legal_text_field(&self.company_address, "LEGAL_COMPANY_ADDRESS") {
            problems.push(e);
        }
        if let Err(e) = validate_legal_text_field(&self.governing_state, "LEGAL_GOVERNING_STATE") {
            problems.push(e);
        }
        if let Err(e) = validate_contact_email_syntax(&self.contact_email) {
            problems.push(e);
        }
        problems
    }

    pub fn validate_production(&self, site_url: Option<&str>) -> Vec<String> {
        let mut problems = self.validate();
        if let Ok((_, email_domain)) = validate_contact_email_syntax(&self.contact_email) {
            if is_reserved_or_disallowed_production_domain(&email_domain) {
                problems.push(format!(
                    "LEGAL_CONTACT_EMAIL uses a reserved, local, or legacy domain '{email_domain}' in production"
                ));
            } else if !self.allow_external_email_domain
                && let Some(raw_site) = site_url
                && let Some(site_host) = extract_public_dns_host_from_origin(raw_site)
                && registrable_domain_root(&email_domain) != registrable_domain_root(&site_host)
            {
                problems.push(format!(
                    "LEGAL_CONTACT_EMAIL domain '{email_domain}' does not match SITE_URL host '{site_host}' in production \
                     (align SITE_URL and LEGAL_CONTACT_EMAIL on the same domain, or set LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN=true if intentional)"
                ));
            }
        }
        problems
    }

    /// Defense-in-depth sanitizer ensuring that even when running in non-strict `DEV` mode with invalid
    /// environment variables, rendered HTML and `mailto:` links never contain control bytes, bracketed
    /// placeholders, or RFC 6068 query/header injection parameters.
    pub fn sanitized_for_render(&self) -> Self {
        let company_name =
            if validate_legal_text_field(&self.company_name, "LEGAL_COMPANY_NAME").is_ok() {
                self.company_name.trim().to_string()
            } else {
                DEFAULT_COMPANY_NAME.to_string()
            };
        let company_address =
            if validate_legal_text_field(&self.company_address, "LEGAL_COMPANY_ADDRESS").is_ok() {
                self.company_address.trim().to_string()
            } else {
                DEFAULT_COMPANY_ADDRESS.to_string()
            };
        let governing_state =
            if validate_legal_text_field(&self.governing_state, "LEGAL_GOVERNING_STATE").is_ok() {
                self.governing_state.trim().to_string()
            } else {
                DEFAULT_GOVERNING_STATE.to_string()
            };
        let contact_email = if validate_contact_email_syntax(&self.contact_email).is_ok() {
            self.contact_email.trim().to_string()
        } else {
            DEFAULT_CONTACT_EMAIL.to_string()
        };
        Self {
            company_name,
            company_address,
            governing_state,
            contact_email,
            allow_external_email_domain: self.allow_external_email_domain,
        }
    }
}

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen(
    inline_js = "export function s3nomi_read_meta_content(name) { if (typeof document === 'undefined') return null; const el = document.querySelector('meta[name=\"' + name + '\"]'); return el ? el.getAttribute('content') : null; }"
)]
extern "C" {
    fn s3nomi_read_meta_content(name: &str) -> Option<String>;
}

#[cfg(feature = "hydrate")]
pub(crate) fn read_dom_meta_content(name: &str) -> Option<String> {
    s3nomi_read_meta_content(name)
}

#[cfg(feature = "hydrate")]
static HYDRATED_LEGAL_CONFIG: std::sync::OnceLock<LegalConfig> = std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
static HYDRATED_SITE_ORIGIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
static HYDRATED_CHECKOUT_GATE_CONFIG: std::sync::OnceLock<CheckoutGatePublicConfig> =
    std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
static HYDRATED_STRIPE_PUBLIC_CONFIG: std::sync::OnceLock<StripePublicConfig> =
    std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
fn read_checkout_gate_from_dom_meta() -> CheckoutGatePublicConfig {
    CheckoutGatePublicConfig {
        checkout_paused: read_dom_meta_content(META_CHECKOUT_PAUSED).as_deref() == Some("1"),
        beta_invite_required: read_dom_meta_content(META_BETA_INVITE_REQUIRED).as_deref()
            == Some("1"),
        devnet_alpha_mode: matches!(
            read_dom_meta_content(META_DEVNET_ALPHA_MODE).as_deref(),
            Some("true" | "1")
        ),
    }
}

#[cfg(feature = "hydrate")]
fn read_stripe_public_config_from_dom_meta() -> StripePublicConfig {
    StripePublicConfig {
        publishable_key: read_dom_meta_content(META_STRIPE_PUBLISHABLE_KEY)
            .and_then(|s| sanitize_stripe_publishable_key(&s)),
    }
}

#[cfg(feature = "hydrate")]
fn read_site_origin_from_dom_meta() -> String {
    s3nomi_read_meta_content(META_SITE_URL)
        .map(|s| sanitize_public_site_origin(&s))
        .unwrap_or_else(|| DEFAULT_PUBLIC_SITE_URL.to_string())
}

#[cfg(feature = "hydrate")]
fn read_legal_config_from_dom_meta() -> LegalConfig {
    let company_name = s3nomi_read_meta_content(META_LEGAL_COMPANY)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_COMPANY_NAME.to_string());
    let company_address = s3nomi_read_meta_content(META_LEGAL_ADDRESS)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_COMPANY_ADDRESS.to_string());
    let governing_state = s3nomi_read_meta_content(META_LEGAL_STATE)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GOVERNING_STATE.to_string());
    let contact_email = s3nomi_read_meta_content(META_LEGAL_EMAIL)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CONTACT_EMAIL.to_string());
    LegalConfig {
        company_name,
        company_address,
        governing_state,
        contact_email,
        allow_external_email_domain: false,
    }
    .sanitized_for_render()
}

/// Synchronously caches SSR-emitted `<meta name="s3nomi-legal-*">` and `<meta name="s3nomi-site-url">`
/// values in WASM prior to `hydrate_body(App)` so initial hydration and subsequent client-side SPA
/// route transitions (`<A href="/terms">`, `<A href="/privacy">`, etc.) match the server's runtime
/// configuration byte-for-byte without requiring `<Suspense>` or breaking No-JS rendering.
#[cfg(feature = "hydrate")]
pub fn init_hydrated_legal_config_from_dom() {
    let _ = HYDRATED_LEGAL_CONFIG.get_or_init(read_legal_config_from_dom_meta);
    let _ = HYDRATED_SITE_ORIGIN.get_or_init(read_site_origin_from_dom_meta);
    let _ = HYDRATED_CHECKOUT_GATE_CONFIG.get_or_init(read_checkout_gate_from_dom_meta);
    let _ = HYDRATED_STRIPE_PUBLIC_CONFIG.get_or_init(read_stripe_public_config_from_dom_meta);
}

/// Resolves the active `LegalConfig` for component rendering across both SSR and WASM hydration.
pub fn active_legal_config() -> LegalConfig {
    if let Some(cfg) = use_context::<LegalConfig>() {
        return cfg.sanitized_for_render();
    }
    #[cfg(feature = "hydrate")]
    {
        HYDRATED_LEGAL_CONFIG
            .get_or_init(read_legal_config_from_dom_meta)
            .clone()
    }
    #[cfg(not(feature = "hydrate"))]
    {
        LegalConfig::default()
    }
}

/// Resolves the active canonical site origin (`http(s)://host[:port]`) across SSR and WASM hydration.
pub fn active_site_origin() -> String {
    if let Some(origin) = use_context::<SiteOrigin>() {
        return sanitize_public_site_origin(&origin.0);
    }
    #[cfg(feature = "hydrate")]
    {
        HYDRATED_SITE_ORIGIN
            .get_or_init(read_site_origin_from_dom_meta)
            .clone()
    }
    #[cfg(not(feature = "hydrate"))]
    {
        DEFAULT_PUBLIC_SITE_URL.to_string()
    }
}

/// Resolves the active public closed-beta checkout gate flags across SSR and WASM hydration.
pub fn active_checkout_gate_config() -> CheckoutGatePublicConfig {
    if let Some(cfg) = use_context::<CheckoutGatePublicConfig>() {
        return cfg;
    }
    #[cfg(feature = "hydrate")]
    {
        *HYDRATED_CHECKOUT_GATE_CONFIG.get_or_init(read_checkout_gate_from_dom_meta)
    }
    #[cfg(not(feature = "hydrate"))]
    {
        CheckoutGatePublicConfig::default()
    }
}

/// Resolves the active public Stripe publishable key across SSR and WASM hydration.
pub fn active_stripe_public_config() -> StripePublicConfig {
    if let Some(cfg) = use_context::<StripePublicConfig>() {
        return StripePublicConfig {
            publishable_key: cfg
                .publishable_key
                .as_deref()
                .and_then(sanitize_stripe_publishable_key),
        };
    }
    #[cfg(feature = "hydrate")]
    {
        HYDRATED_STRIPE_PUBLIC_CONFIG
            .get_or_init(read_stripe_public_config_from_dom_meta)
            .clone()
    }
    #[cfg(not(feature = "hydrate"))]
    {
        StripePublicConfig::default()
    }
}

#[component]
fn Clause(#[prop(into)] n: &'static str, children: Children) -> impl IntoView {
    view! { <p><strong>{n}" "</strong>{children()}</p> }
}

#[component]
fn LegalAddressBlock(
    company_name: String,
    company_address: String,
    contact_email: String,
) -> impl IntoView {
    let mailto_addr = format!("mailto:{contact_email}");
    view! {
        <address>
            <strong>{company_name}</strong><br />
            {company_address}<br />
            <a href=mailto_addr>{contact_email}</a>
        </address>
    }
}

#[component]
fn LegalPrecedenceCallout(loc: SiteLocale, en_path: &'static str) -> impl IntoView {
    if loc == SiteLocale::En {
        None
    } else {
        let notice = legal_precedence_notice(loc);
        let en_href = preserve_view_mode_href(en_path, active_detail_mode());
        Some(view! {
            <p class="legal-precedence-note eligibility-note" role="note">
                <strong>{notice.strong_prefix}</strong>
                {notice.before_link}
                <a href=en_href lang="en" dir="ltr" hreflang="en">{notice.english_link_label}</a>
                {notice.after_link}
            </p>
        })
    }
}

#[component]
fn LegalPlainSummaryCard(
    summary: &'static LegalPlainSummaryCopy,
    #[prop(default = true)] show_adv_prompt: bool,
) -> impl IntoView {
    let bullet_items = summary
        .bullets
        .iter()
        .copied()
        .map(|b| view! { <li>{b}</li> })
        .collect_view();
    view! {
        <section class="panel legal-summary-panel" aria-label=summary.badge>
            <p class="eyebrow">{summary.badge}</p>
            <h2>{summary.heading}</h2>
            <p class="fine">{summary.disclaimer}</p>
            <ul class="ticks">{bullet_items}</ul>
            {show_adv_prompt.then(|| view! {
                <p class="adv-prompt-row">
                    <InlineAdvancedSwitch label=summary.adv_prompt />
                </p>
            })}
        </section>
    }
}

#[component]
fn TermsToc(loc: SiteLocale) -> impl IntoView {
    let t = terms_copy(loc);
    let items = t
        .toc_items
        .into_iter()
        .map(|(id, label)| {
            let href = format!("#{id}");
            view! { <li><a href=href>{label}</a></li> }
        })
        .collect_view();
    view! {
        <nav aria-label=t.toc_aria_label class="toc">
            <ul>
                {items}
            </ul>
        </nav>
    }
}

#[component]
fn TermsServiceAndAccounts(loc: SiteLocale, contact_email: String) -> impl IntoView {
    let t = terms_copy(loc);
    let mailto_clause = format!("mailto:{contact_email}");
    view! {
        <section>
            <h2 id="service">{t.h2_1}</h2>
            <p>{render_prose_with_ltr_code(t.s1_p)}</p>

            <h2 id="accounts">{t.h2_2}</h2>
            <Clause n="2.1">{render_prose_with_ltr_code(t.c2_1)}</Clause>
            <Clause n="2.2">{render_prose_with_ltr_code(t.c2_2)}</Clause>
            <Clause n="2.3">
                {render_prose_with_ltr_code(t.c2_3_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#rotate-keys"), active_detail_mode())>{t.c2_3_link_label}</A>
                {render_prose_with_ltr_code(t.c2_3_between_link_and_email)}
                <a href=mailto_clause>{contact_email}</a>
                {t.c2_3_after_email}
            </Clause>
            <Clause n="2.4">
                <strong>{t.c2_4_strong}</strong>
                {render_prose_with_ltr_code(t.c2_4_body)}
            </Clause>
            <Clause n="2.5">
                <strong>{t.c2_5_strong}</strong>
                {render_prose_with_ltr_code(t.c2_5_body)}
            </Clause>
        </section>
    }
}

#[component]
fn TermsEncryptionSection(loc: SiteLocale) -> impl IntoView {
    let t = terms_copy(loc);
    view! {
        <section>
            <h2 id="encryption">{t.h2_3}</h2>
            <Clause n="3.1">{render_prose_with_ltr_code(t.c3_1)}</Clause>
            <Clause n="3.2">{render_prose_with_ltr_code(t.c3_2)}</Clause>
            <Clause n="3.3">
                <strong>{render_prose_with_ltr_code(t.c3_3)}</strong>
            </Clause>
            <Clause n="3.4">{render_prose_with_ltr_code(t.c3_4)}</Clause>
        </section>
    }
}

#[component]
fn TermsBillingSection(loc: SiteLocale) -> impl IntoView {
    let t = terms_copy(loc);
    let topup_price = format_terms_topup_price(loc, TOPUP_QUOTA_GB);
    view! {
        <section>
            <h2 id="billing">{t.h2_4}</h2>
            <Clause n="4.1">
                {render_prose_with_ltr_code(t.c4_1_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode())>{t.c4_1_link_label}</A>
                {render_prose_with_ltr_code(t.c4_1_after_link)}
            </Clause>
            <Clause n="4.2">
                {render_prose_with_ltr_code(t.c4_2_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-billing"), active_detail_mode())>{t.c4_2_link_label}</A>
                {render_prose_with_ltr_code(t.c4_2_after_link)}
            </Clause>
            <Clause n="4.3">{render_prose_with_ltr_code(t.c4_3)}</Clause>
            <Clause n="4.4">
                {render_prose_with_ltr_code(t.c4_4_before_topup)}
                {topup_price}
                {render_prose_with_ltr_code(t.c4_4_after_topup)}
            </Clause>
            <Clause n="4.5">{render_prose_with_ltr_code(t.c4_5)}</Clause>
        </section>
    }
}

#[component]
fn TermsNetworkFundingLiability(loc: SiteLocale) -> impl IntoView {
    let t = terms_copy(loc);
    let web_app_url = crate::download::active_app_release_config().web_app_url;
    let web_vault_clause = format_terms_web_vault_clause(loc, &web_app_url);
    view! {
        <section>
            <h2 id="network">{t.h2_5}</h2>
            <Clause n="5.1">{render_prose_with_ltr_code(t.c5_1)}</Clause>
            <Clause n="5.2">{render_prose_with_ltr_code(t.c5_2)}</Clause>
            <Clause n="5.3">{render_prose_with_ltr_code(t.c5_3)}</Clause>
            <Clause n="5.4">
                {render_prose_with_ltr_code(t.c5_4_before_web_vault)}
                {render_prose_with_ltr_code(&web_vault_clause)}
            </Clause>

            <h2 id="funding">{t.h2_6}</h2>
            <p>{render_prose_with_ltr_code(t.s6_p)}</p>

            <h2 id="liability">{t.h2_7}</h2>
            <Clause n="7.1"><strong>{render_prose_with_ltr_code(t.c7_1)}</strong></Clause>
            <Clause n="7.2"><strong>{render_prose_with_ltr_code(t.c7_2)}</strong></Clause>
            <Clause n="7.3"><strong>{render_prose_with_ltr_code(t.c7_3)}</strong></Clause>
            <Clause n="7.4">{render_prose_with_ltr_code(t.c7_4)}</Clause>
        </section>
    }
}

#[component]
fn TermsAupAndDmcaSection(
    loc: SiteLocale,
    company_name: String,
    company_address: String,
    contact_email: String,
) -> impl IntoView {
    let t = terms_copy(loc);
    let mailto_dmca = format!("mailto:{contact_email}");
    let s8_list = t
        .s8_items
        .into_iter()
        .map(|item| view! { <li>{render_prose_with_ltr_code(item)}</li> })
        .collect_view();
    view! {
        <section>
            <h2 id="aup">{t.h2_8}</h2>
            <p>{t.s8_lead}</p>
            <ol>
                {s8_list}
                <li>
                    <strong>{t.s8_item5_strong}</strong>
                    {render_prose_with_ltr_code(t.s8_item5_body)}
                </li>
            </ol>
            <p>{render_prose_with_ltr_code(t.s8_suspension)}</p>
            <h3>{t.s8_h3}</h3>
            <p>{render_prose_with_ltr_code(t.s8_responsibility)}</p>

            <h2 id="dmca">{t.h2_9}</h2>
            <Clause n="9.1">{render_prose_with_ltr_code(t.c9_1)}</Clause>
            <Clause n="9.2">
                <strong>{render_prose_with_ltr_code(t.c9_2_strong)}</strong>
                {render_prose_with_ltr_code(t.c9_2_before_agent)}
                <strong>{company_name}</strong>", "{company_address}{t.c9_2_email_label}
                <a href=mailto_dmca>{contact_email}</a>
                {render_prose_with_ltr_code(t.c9_2_after_email)}
            </Clause>
            <Clause n="9.3">
                <strong>{render_prose_with_ltr_code(t.c9_3_strong)}</strong>
                {render_prose_with_ltr_code(t.c9_3_body)}
                <strong>{render_prose_with_ltr_code(t.c9_3_warning)}</strong>
            </Clause>
            <Clause n="9.4">
                <strong>{render_prose_with_ltr_code(t.c9_4_strong)}</strong>
                {render_prose_with_ltr_code(t.c9_4_body)}
            </Clause>
        </section>
    }
}

#[component]
fn TermsTerminationDisputesChanges(
    loc: SiteLocale,
    company_name: String,
    company_address: String,
    governing_state: String,
    contact_email: String,
) -> impl IntoView {
    let t = terms_copy(loc);
    view! {
        <section>
            <h2 id="termination">{t.h2_10}</h2>
            <p>
                {render_prose_with_ltr_code(t.s10_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/law-enforcement"), active_detail_mode())>{t.law_enforcement_link_label}</A>
                {render_prose_with_ltr_code(t.s10_after_link)}
            </p>

            <h2 id="disputes">{t.h2_11}</h2>
            <Clause n="11.1">
                {t.governing_law_before_state}
                {governing_state}
                {t.governing_law_after_state}
            </Clause>
            <Clause n="11.2">{render_prose_with_ltr_code(t.c11_2)}</Clause>
            <Clause n="11.3">
                <strong>{render_prose_with_ltr_code(t.c11_3)}</strong>
            </Clause>

            <h2 id="changes">{t.h2_12}</h2>
            <p>
                {render_prose_with_ltr_code(t.s12_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/pricing#manage-account"), active_detail_mode())>{t.s12_link_label}</A>
                {render_prose_with_ltr_code(t.s12_after_link)}
            </p>
            <LegalAddressBlock
                company_name=company_name
                company_address=company_address
                contact_email=contact_email
            />
        </section>
    }
}

#[component]
pub fn TermsOverlayContent() -> impl IntoView {
    move || {
        let loc = active_locale();
        let is_adv = active_detail_mode().is_advanced();
        let t = terms_copy(loc);
        let p = privacy_copy(loc);
        let legal = active_legal_config();
        let company_intro = legal.company_name.clone();
        let privacy_company_intro = legal.company_name.clone();

        let terms_key_points = (!is_adv).then(|| {
            view! {
                <LegalPlainSummaryCard summary=terms_plain_summary(loc) show_adv_prompt=false />
            }
            .into_any()
        });

        let privacy_section = if is_adv {
            view! {
                <section class="tos-overlay-privacy-section">
                    <hr class="tos-overlay-divider" />
                    <h2 id="tos-priv-top">{p.h1}</h2>
                    <p class="fine">{p.last_updated_prefix}{p.updated_date}</p>
                    <p class="lead">
                        {p.intro_before_company}
                        <strong>{privacy_company_intro}</strong>
                        {render_prose_with_ltr_code(p.intro_after_company)}
                    </p>
                    <PrivacyCollectionAndRamSections loc=loc id_prefix="tos-priv-" />
                    <PrivacyZeroCustodyAndOpsecSections loc=loc id_prefix="tos-priv-" />
                    <PrivacySharingRightsAndContact
                        loc=loc
                        company_name=legal.company_name.clone()
                        company_address=legal.company_address.clone()
                        contact_email=legal.contact_email.clone()
                        id_prefix="tos-priv-"
                    />
                </section>
            }
            .into_any()
        } else {
            view! {
                <section class="tos-overlay-privacy-section">
                    <hr class="tos-overlay-divider" />
                    <h2 id="tos-priv-top">{p.h1}</h2>
                    <LegalPlainSummaryCard summary=privacy_plain_summary(loc) show_adv_prompt=false />
                    <LegalPlainSummaryCard summary=limits_plain_summary(loc) show_adv_prompt=false />
                </section>
            }
            .into_any()
        };

        view! {
            <article class="prose legal tos-overlay-article">
                {terms_key_points}
                <LegalPrecedenceCallout loc=loc en_path="/terms" />
                <p class="fine">{t.last_updated_prefix}{t.updated_date}</p>
                <p>
                    {t.intro_before_company}
                    <strong>{company_intro}</strong>
                    {render_prose_with_ltr_code(t.intro_after_company)}
                </p>
                {view! { <TermsServiceAndAccounts loc=loc contact_email=legal.contact_email.clone() /> }.into_any()}
                {view! { <TermsEncryptionSection loc=loc /> }.into_any()}
                {view! { <TermsBillingSection loc=loc /> }.into_any()}
                {view! { <TermsNetworkFundingLiability loc=loc /> }.into_any()}
                {view! {
                    <TermsAupAndDmcaSection
                        loc=loc
                        company_name=legal.company_name.clone()
                        company_address=legal.company_address.clone()
                        contact_email=legal.contact_email.clone()
                    />
                }.into_any()}
                {view! {
                    <TermsTerminationDisputesChanges
                        loc=loc
                        company_name=legal.company_name
                        company_address=legal.company_address
                        governing_state=legal.governing_state
                        contact_email=legal.contact_email
                    />
                }.into_any()}
                {privacy_section}
            </article>
        }
        .into_any()
    }
}

#[component]
pub fn Terms() -> impl IntoView {
    view! {
        <PageMeta
            title=move || terms_copy(active_locale()).meta_title
            description=move || terms_copy(active_locale()).meta_description
            canonical_path="/terms"
        />
        {move || {
            let loc = active_locale();
            let t = terms_copy(loc);
            let legal = active_legal_config();
            let company_intro = legal.company_name.clone();
            view! {
                <article class="wrap section narrow prose legal">
                    <LegalPrecedenceCallout loc=loc en_path="/terms" />
                    <h1>{t.h1}</h1>
                    <p class="fine">{t.last_updated_prefix}{t.updated_date}</p>
                    <p>
                        {t.intro_before_company}
                        <strong>{company_intro}</strong>
                        {render_prose_with_ltr_code(t.intro_after_company)}
                    </p>
                    {if !active_detail_mode().is_advanced() {
                        view! {
                            <LegalPlainSummaryCard summary=terms_plain_summary(loc) />
                        }
                        .into_any()
                    } else {
                        view! {
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        }
                        .into_any()
                    }}
                    <TermsToc loc=loc />
                    <TermsServiceAndAccounts loc=loc contact_email=legal.contact_email.clone() />
                    <TermsEncryptionSection loc=loc />
                    <TermsBillingSection loc=loc />
                    <TermsNetworkFundingLiability loc=loc />
                    <TermsAupAndDmcaSection
                        loc=loc
                        company_name=legal.company_name.clone()
                        company_address=legal.company_address.clone()
                        contact_email=legal.contact_email.clone()
                    />
                    <TermsTerminationDisputesChanges
                        loc=loc
                        company_name=legal.company_name
                        company_address=legal.company_address
                        governing_state=legal.governing_state
                        contact_email=legal.contact_email
                    />
                </article>
            }
        }}
    }
}

#[component]
fn PrivacyToc(loc: SiteLocale) -> impl IntoView {
    let p = privacy_copy(loc);
    let items = p
        .toc_items
        .into_iter()
        .map(|(id, label)| {
            let href = format!("#{id}");
            view! { <li><a href=href>{label}</a></li> }
        })
        .collect_view();
    view! {
        <nav aria-label=p.toc_aria_label class="toc">
            <ul>
                {items}
            </ul>
        </nav>
    }
}

#[component]
fn PrivacyCollectionAndRamSections(
    loc: SiteLocale,
    #[prop(default = "")] id_prefix: &'static str,
) -> impl IntoView {
    let p = privacy_copy(loc);
    let s1_list = p
        .s1_bullets
        .into_iter()
        .map(|(strong, body)| {
            view! {
                <li>
                    <strong>{render_prose_with_ltr_code(strong)}</strong>
                    {render_prose_with_ltr_code(body)}
                </li>
            }
        })
        .collect_view();
    let s2_list = p
        .s2_bullets
        .into_iter()
        .map(|(strong, body)| {
            view! {
                <li>
                    <strong>{render_prose_with_ltr_code(strong)}</strong>
                    {render_prose_with_ltr_code(body)}
                </li>
            }
        })
        .collect_view();
    view! {
        <section>
            <h2 id=format!("{id_prefix}collect")>{p.h2_1}</h2>
            <ul>{s1_list}</ul>

            <h2 id=format!("{id_prefix}ram-and-logs")>{p.h2_2}</h2>
            <ul>{s2_list}</ul>
        </section>
    }
}

#[component]
fn PrivacyZeroCustodyAndOpsecSections(
    loc: SiteLocale,
    #[prop(default = "")] id_prefix: &'static str,
) -> impl IntoView {
    let p = privacy_copy(loc);
    let web_app_url = crate::download::active_app_release_config().web_app_url;
    let s5_list = p
        .s5_bullets
        .into_iter()
        .map(|item| view! { <li>{render_prose_with_ltr_code(item)}</li> })
        .collect_view();
    let web_vault_bullet = format_privacy_web_vault_bullet(loc, &web_app_url);
    let limits_list = p
        .s4_limits_bullets
        .into_iter()
        .map(|item| view! { <li>{render_prose_with_ltr_code(item)}</li> })
        .collect_view();
    view! {
        <section>
            <h2 id=format!("{id_prefix}cannot-see")>{p.h2_3}</h2>
            <p>{render_prose_with_ltr_code(p.s3_p)}</p>

            <h2 id=format!("{id_prefix}opsec")>{p.h2_4}</h2>
            <p class="alert" role="note">
                <strong>{p.s4_alert_strong}</strong>
                {render_prose_with_ltr_code(p.s4_alert_body)}
            </p>
            <h3>{p.s4_limits_h3}</h3>
            <ul>{limits_list}</ul>

            <h2 id=format!("{id_prefix}site-and-app")>{p.h2_5}</h2>
            <ul>
                {s5_list}
                <li>
                    <strong>{p.s5_web_vault_strong}</strong>
                    {render_prose_with_ltr_code(&web_vault_bullet)}
                </li>
            </ul>
        </section>
    }
}

#[component]
fn PrivacySharingRightsAndContact(
    loc: SiteLocale,
    company_name: String,
    company_address: String,
    contact_email: String,
    #[prop(default = "")] id_prefix: &'static str,
) -> impl IntoView {
    let p = privacy_copy(loc);
    let mailto_rights = format!("mailto:{contact_email}");
    let email_rights = contact_email.clone();
    view! {
        <section>
            <h2 id=format!("{id_prefix}sharing-and-law")>{p.h2_6}</h2>
            <p>
                {render_prose_with_ltr_code(p.s6_before_link)}
                <A href=preserve_view_mode_href(&loc.localize_path("/law-enforcement"), active_detail_mode())>{p.s6_link_label}</A>
                {render_prose_with_ltr_code(p.s6_after_link)}
            </p>

            <h2 id=format!("{id_prefix}rights")>{p.h2_7}</h2>
            <p>
                {render_prose_with_ltr_code(p.s7_before_email)}
                <a href=mailto_rights>{email_rights}</a>
                {render_prose_with_ltr_code(p.s7_after_email)}
            </p>

            <h2 id=format!("{id_prefix}contact")>{p.h2_8}</h2>
            <LegalAddressBlock
                company_name=company_name
                company_address=company_address
                contact_email=contact_email
            />
        </section>
    }
}

#[component]
pub fn Privacy() -> impl IntoView {
    view! {
        <PageMeta
            title=move || privacy_copy(active_locale()).meta_title
            description=move || privacy_copy(active_locale()).meta_description
            canonical_path="/privacy"
        />
        {move || {
            let loc = active_locale();
            let p = privacy_copy(loc);
            let legal = active_legal_config();
            let company_lead = legal.company_name.clone();
            view! {
                <article class="wrap section narrow prose legal">
                    <LegalPrecedenceCallout loc=loc en_path="/privacy" />
                    <h1>{p.h1}</h1>
                    <p class="fine">{p.last_updated_prefix}{p.updated_date}</p>
                    <p class="lead">
                        {p.intro_before_company}
                        <strong>{company_lead}</strong>
                        {render_prose_with_ltr_code(p.intro_after_company)}
                    </p>
                    {if !active_detail_mode().is_advanced() {
                        view! {
                            <>
                                <LegalPlainSummaryCard summary=privacy_plain_summary(loc) />
                                <LegalPlainSummaryCard summary=limits_plain_summary(loc) />
                            </>
                        }
                        .into_any()
                    } else {
                        view! {
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        }
                        .into_any()
                    }}
                    <PrivacyToc loc=loc />
                    <PrivacyCollectionAndRamSections loc=loc />
                    <PrivacyZeroCustodyAndOpsecSections loc=loc />
                    <PrivacySharingRightsAndContact
                        loc=loc
                        company_name=legal.company_name
                        company_address=legal.company_address
                        contact_email=legal.contact_email
                    />
                </article>
            }
        }}
    }
}

#[component]
fn LawEnforcementToc(loc: SiteLocale) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    let items = le
        .toc_items
        .into_iter()
        .map(|(id, label)| {
            let href = format!("#{id}");
            view! { <li><a href=href>{label}</a></li> }
        })
        .collect_view();
    view! {
        <nav aria-label=le.toc_aria_label class="toc">
            <ul>
                {items}
            </ul>
        </nav>
    }
}

#[component]
fn LeArchitectureAndSelectors(loc: SiteLocale) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    let s1_list = le
        .s1_bullets
        .into_iter()
        .map(|(strong, body)| {
            view! {
                <li>
                    <strong>{render_prose_with_ltr_code(strong)}</strong>
                    {render_prose_with_ltr_code(body)}
                </li>
            }
        })
        .collect_view();
    view! {
        <section>
            <h2 id="architecture">{le.h2_1}</h2>
            <ul>{s1_list}</ul>

            <h2 id="selectors">{le.h2_2}</h2>
            <p>{render_prose_with_ltr_code(le.s2_p)}</p>
        </section>
    }
}

#[component]
fn LeScaSection(loc: SiteLocale) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    let rows = le
        .sca_rows
        .into_iter()
        .map(|(scope, instr, produced)| {
            view! {
                <tr>
                    <th scope="row"><code dir="ltr">{scope}</code></th>
                    <td>{render_prose_with_ltr_code(instr)}</td>
                    <td>{render_prose_with_ltr_code(produced)}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <section>
            <h2 id="sca">{le.h2_3}</h2>
            <p>{render_prose_with_ltr_code(le.s3_intro)}</p>
            <div class="table-scroll" tabindex="0" role="region" aria-labelledby="sca">
                <table>
                    <thead>
                        <tr>
                            <th scope="col">{le.sca_th_scope}</th>
                            <th scope="col">{le.sca_th_instrument}</th>
                            <th scope="col">{le.sca_th_produced}</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
            <p>
                <strong>{render_prose_with_ltr_code(le.s3_holds_strong)}</strong>
                {render_prose_with_ltr_code(le.s3_holds_body)}
            </p>
        </section>
    }
}

#[component]
fn LeBlockingAndBackdoorsSection(loc: SiteLocale) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    view! {
        <section>
            <h2 id="blocking-cloud">{le.h2_4}</h2>
            <p>{render_prose_with_ltr_code(le.s4_p)}</p>

            <h2 id="backdoor-rejection">{le.h2_5}</h2>
            <p>{render_prose_with_ltr_code(le.s5_p)}</p>
        </section>
    }
}

#[component]
fn LePenRegisterFinlandAndGuardians(loc: SiteLocale) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    view! {
        <section>
            <h2 id="pen-register">{le.h2_6}</h2>
            <p>{render_prose_with_ltr_code(le.s6_p)}</p>

            <h2 id="finland-hel1">{le.h2_7}</h2>
            <p>{render_prose_with_ltr_code(le.s7_p)}</p>

            <h2 id="family-guardians">{le.h2_8}</h2>
            <p>{render_prose_with_ltr_code(le.s8_p)}</p>
        </section>
    }
}

#[component]
fn LeProcessContact(
    loc: SiteLocale,
    company_name: String,
    company_address: String,
    governing_state: String,
    contact_email: String,
) -> impl IntoView {
    let le = law_enforcement_copy(loc);
    view! {
        <section>
            <h2 id="process-contact">{le.h2_9}</h2>
            <p>
                {render_prose_with_ltr_code(le.s9_before_company)}
                <strong>{company_name.clone()}</strong>
                {le.s9_between_company_and_state}
                {governing_state}
                {le.s9_between_state_and_links}
                <A href=preserve_view_mode_href(&loc.localize_path("/terms"), active_detail_mode())>{le.terms_link_label}</A>
                {le.s9_between_links}
                <A href=preserve_view_mode_href(&loc.localize_path("/privacy"), active_detail_mode())>{le.privacy_link_label}</A>
                {le.s9_after_links}
            </p>
            <LegalAddressBlock
                company_name=company_name
                company_address=company_address
                contact_email=contact_email
            />
        </section>
    }
}

#[component]
pub fn LawEnforcement() -> impl IntoView {
    view! {
        <PageMeta
            title=move || law_enforcement_copy(active_locale()).meta_title
            description=move || law_enforcement_copy(active_locale()).meta_description
            canonical_path="/law-enforcement"
        />
        {move || {
            let loc = active_locale();
            let le = law_enforcement_copy(loc);
            let legal = active_legal_config();
            let company_intro = legal.company_name.clone();
            let company_addr = legal.company_address.clone();
            view! {
                <article class="wrap section narrow prose legal">
                    <LegalPrecedenceCallout loc=loc en_path="/law-enforcement" />
                    <h1>{le.h1}</h1>
                    <p class="fine">{le.last_updated_prefix}{le.updated_date}</p>
                    <p>
                        {le.intro_before_company}
                        <strong>{company_intro}</strong>
                        " ("{company_addr}
                        {le.intro_between_addr_and_links}
                        <A href=preserve_view_mode_href(&loc.localize_path("/terms"), active_detail_mode())>{le.terms_link_label}</A>
                        {le.intro_between_links}
                        <A href=preserve_view_mode_href(&loc.localize_path("/privacy"), active_detail_mode())>{le.privacy_link_label}</A>
                        {le.intro_after_links}
                    </p>
                    {if !active_detail_mode().is_advanced() {
                        view! {
                            <LegalPlainSummaryCard summary=law_enforcement_plain_summary(loc) />
                        }
                        .into_any()
                    } else {
                        view! {
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch />
                            </p>
                        }
                        .into_any()
                    }}
                    <LawEnforcementToc loc=loc />
                    <LeArchitectureAndSelectors loc=loc />
                    <LeScaSection loc=loc />
                    <LeBlockingAndBackdoorsSection loc=loc />
                    <LePenRegisterFinlandAndGuardians loc=loc />
                    <LeProcessContact
                        loc=loc
                        company_name=legal.company_name
                        company_address=legal.company_address
                        governing_state=legal.governing_state
                        contact_email=legal.contact_email
                    />
                </article>
            }
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_legal_config_represents_s3nomi_llc_bremerton_wa_and_passes_production_validation() {
        let cfg = LegalConfig::default();
        assert_eq!(cfg.company_name, "s3nomi LLC");
        assert_eq!(cfg.company_address, "Bremerton, WA");
        assert_eq!(cfg.governing_state, "the State of Washington");
        assert_eq!(cfg.contact_email, "info@s3nomi.net");
        assert!(cfg.validate().is_empty());
        assert!(
            cfg.validate_production(Some("https://s3nomi.net"))
                .is_empty()
        );
        assert!(
            cfg.validate_production(Some("https://www.s3nomi.net"))
                .is_empty()
        );
    }

    #[test]
    fn legal_config_rejects_placeholders_empty_overrides_mailto_injection_and_domain_mismatch() {
        for bad_text in [
            "",
            "   ",
            "[Company Legal Name]",
            "[Company Physical Address]",
            "[State/Province]",
            "State of [State/Province]",
            "<Company>",
            "{{COMPANY}}",
            "TBD",
            "TODO",
            "REPLACE_WITH_COMPANY",
            "s3nomi LLC\ninjected",
            "\0<invalid-non-utf8>",
        ] {
            assert!(
                validate_legal_text_field(bad_text, "LEGAL_COMPANY_NAME").is_err(),
                "expected rejection for text={bad_text:?}"
            );
        }

        for bad_email in [
            "",
            "legal@[domain]",
            "[email]@s3nomi.net",
            "info@s3nomi.net?bcc=attacker@evil.org",
            "info@s3nomi.net&subject=hi",
            "info@s3nomi.net#frag",
            "mailto:info@s3nomi.net",
            "info%40s3nomi.net@s3nomi.net",
            "info@s3nomi.net\r\nBcc:evil@attacker.org",
            "changeme@s3nomi.net",
            "info@localhost",
            "info@127.0.0.1",
            "info@-bad.net",
            ".info@s3nomi.net",
            "in..fo@s3nomi.net",
        ] {
            assert!(
                validate_contact_email_syntax(bad_email).is_err(),
                "expected rejection for email={bad_email:?}"
            );
        }

        // Legacy `s3nomi.io` and RFC 2606 `example.com` are rejected in production even if SITE_URL matches
        for legacy_or_reserved in ["legal@s3nomi.io", "info@sub.s3nomi.io", "info@example.com"] {
            let c = LegalConfig {
                contact_email: legacy_or_reserved.into(),
                ..LegalConfig::default()
            };
            let probs = c.validate_production(Some("https://s3nomi.net"));
            assert!(
                probs
                    .iter()
                    .any(|p| p.contains("reserved, local, or legacy")),
                "expected legacy/reserved rejection for {legacy_or_reserved}, got {probs:?}"
            );
        }

        // Cross-domain mismatch (`info@s3nomi.net` vs `https://s3nomi.com`, or `support@s3nomi.com` vs `https://s3nomi.net`) fails closed
        let def = LegalConfig::default();
        let mismatch_probs = def.validate_production(Some("https://s3nomi.com"));
        assert!(
            mismatch_probs
                .iter()
                .any(|p| p.contains("does not match SITE_URL host")),
            "expected cross-domain mismatch error, got {mismatch_probs:?}"
        );
        let mut opt_in = def.clone();
        opt_in.allow_external_email_domain = true;
        assert!(
            opt_in
                .validate_production(Some("https://s3nomi.com"))
                .is_empty()
        );

        // `sanitized_for_render` neutralizes `mailto:` injection and placeholders in DEV mode
        let poisoned = LegalConfig {
            company_name: "[Company Legal Name]".into(),
            company_address: "Bremerton\0WA".into(),
            governing_state: "<script>".into(),
            contact_email: "info@s3nomi.net?bcc=attacker@evil.org".into(),
            allow_external_email_domain: false,
        };
        let safe = poisoned.sanitized_for_render();
        assert_eq!(safe, LegalConfig::default());
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn from_env_with_preserves_explicit_blank_overrides_and_non_utf8_errors_for_validation() {
        let unset_cfg = LegalConfig::from_env_with(|_| Ok(None));
        assert_eq!(unset_cfg, LegalConfig::default());
        assert!(unset_cfg.validate().is_empty());

        let blank_override = LegalConfig::from_env_with(|k| match k {
            "LEGAL_COMPANY_NAME" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
            "LEGAL_CONTACT_EMAIL" => Err("non-utf8".into()),
            _ => Ok(None),
        });
        let probs = blank_override.validate_production(Some("https://s3nomi.net"));
        assert!(
            probs
                .iter()
                .any(|p| p.contains("LEGAL_COMPANY_NAME must not be empty")),
            "got {probs:?}"
        );
        assert!(
            probs
                .iter()
                .any(|p| p.contains("LEGAL_CONTACT_EMAIL contains invalid non-UTF-8")),
            "got {probs:?}"
        );
    }

    #[test]
    fn sanitize_public_site_origin_normalizes_origins_and_falls_back_on_malformed_inputs() {
        assert_eq!(
            sanitize_public_site_origin("https://S3NOMI.NET/"),
            "https://s3nomi.net"
        );
        assert_eq!(
            sanitize_public_site_origin("https://s3nomi.net:443"),
            "https://s3nomi.net"
        );
        assert_eq!(
            sanitize_public_site_origin("http://127.0.0.1:3000/"),
            "http://127.0.0.1:3000"
        );
        assert_eq!(
            sanitize_public_site_origin("http://[::1]:3000"),
            "http://[::1]:3000"
        );
        for bad in [
            "",
            "ftp://s3nomi.net",
            "https://user@s3nomi.net",
            "https://s3nomi.net/subpath",
            "https://s3nomi.net?x=1",
            "https://s3nomi.net#frag",
            "https://s3nomi.net:0",
            "https://s3nomi.net:99999",
            "https://s3nomi.net\r\nInjected: 1",
        ] {
            assert_eq!(
                sanitize_public_site_origin(bad),
                DEFAULT_PUBLIC_SITE_URL,
                "expected fallback for bad origin {bad:?}"
            );
        }
    }

    #[cfg(feature = "ssr")]
    fn assert_all_toc_anchors_resolve(html: &str, route: &str) -> usize {
        let mut rest = html;
        let mut checked_anchors = 0usize;
        while let Some(pos) = rest.find("href=\"#") {
            let after = &rest[pos + "href=\"#".len()..];
            let end = after.find('"').expect("closing quote on href");
            let anchor = &after[..end];
            if anchor != "main" && anchor != "site-main-nav" {
                assert!(
                    html.contains(&format!("id=\"{anchor}\"")),
                    "{route} TOC anchor #{anchor} missing matching id attribute"
                );
                checked_anchors += 1;
            } else {
                assert!(
                    html.contains(&format!("id=\"{anchor}\"")),
                    "{route} chrome anchor #{anchor} missing matching id attribute"
                );
            }
            rest = &after[end + 1..];
        }
        checked_anchors
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn terms_and_privacy_ssr_render_canonical_opengraph_toc_anchors_and_sanitized_legal_config()
     {
        let (terms_status, terms_html) =
            crate::app::render_ssr_for_test("/terms", LegalConfig::default(), "https://s3nomi.net")
                .await;
        assert_eq!(terms_status, axum::http::StatusCode::OK);
        assert!(terms_html.contains("<title>Terms of Service — s3nomi</title>"));
        assert!(terms_html.contains("rel=\"canonical\""));
        assert!(terms_html.contains("href=\"https://s3nomi.net/terms\""));
        assert!(terms_html.contains("property=\"og:url\" content=\"https://s3nomi.net/terms\""));
        assert!(terms_html.contains("s3nomi LLC"));
        assert!(terms_html.contains("Bremerton, WA"));
        assert!(terms_html.contains("the State of Washington"));
        assert!(terms_html.contains("href=\"mailto:info@s3nomi.net\">info@s3nomi.net</a>"));
        assert!(terms_html.contains("$100.00 USD/year"));
        assert!(terms_html.contains("~$8.33/month"));
        assert!(terms_html.contains("$10.00 USD per +10 GiB"));
        assert!(terms_html.contains("30 EEA jurisdictions"));
        assert!(terms_html.contains("final and non-refundable"));
        assert!(!terms_html.contains("14-day"));
        assert!(terms_html.contains("64 MiB/month Sovereign Manifest Rescue Reserve"));
        assert!(terms_html.contains("LapsedNaturalExpiry"));
        assert!(terms_html.contains("PaymentRevoked"));
        assert!(terms_html.contains("SuspendedAbuse"));
        assert!(terms_html.contains("id=\"dmca\""));
        assert!(terms_html.contains("17 U.S.C. § 512(c)"));
        assert!(terms_html.contains("17 U.S.C. § 512(g)(3)"));
        assert!(terms_html.contains("17 U.S.C. § 512(i)"));
        assert!(terms_html.contains("ePHI"));
        assert!(terms_html.contains("Business Associate Agreement (BAA)"));
        assert!(terms_html.contains("S3G\\x01"));
        assert!(terms_html.contains("href=\"/law-enforcement\""));
        assert!(!terms_html.contains("file://"));
        assert!(!terms_html.contains("s3nomi.com"));
        assert!(!terms_html.contains("s3nomi.io"));
        assert!(terms_html.contains("MIT OR Apache-2.0"));
        assert!(terms_html.contains("auditable for a fee under an NDA"));
        assert!(!terms_html.contains("Code Vault"));
        assert!(!terms_html.contains("DRM"));
        assert!(!terms_html.contains("2,000"));
        // 6.12 /terms positive assertions
        assert!(terms_html.contains("X25519 + ML-KEM-768"));
        assert!(terms_html.contains("FIPS 203"));
        assert!(terms_html.contains("ML-DSA-65"));
        assert!(terms_html.contains("FIPS 204"));
        assert!(terms_html.contains("100% offline"));
        assert!(terms_html.contains("age-keygen -pq"));
        assert!(terms_html.contains("age1pq1..."));
        assert!(terms_html.contains("20 random Diceware/EFF words"));
        assert!(terms_html.contains("256 bits of entropy"));
        assert!(terms_html.contains("WebPKI"));
        assert!(terms_html.contains("X.509"));
        assert!(terms_html.contains("X25519MLKEM768"));
        assert!(terms_html.contains("Arbitrum"));
        assert!(terms_html.contains("secp256k1"));
        assert!(terms_html.contains("BYO-CSE"));
        assert!(terms_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!terms_html.contains("age -pq"));
        for token in [
            "dmca@s3nomi.net",
            "dmca.copyright.gov",
            "stop@s3nomi.net",
            "1-Year Prepaid Pass",
            "6-Month Starter Pass",
            "/pricing#renew-pass",
            "revoke_renewal",
        ] {
            assert!(
                terms_html.contains(token),
                "/terms SSR HTML must render `{token}`"
            );
        }
        for forbidden in [
            "s3nomi.link",
            "app.s3nomi.net/s/",
            "/_s3nomi/shares",
            "sealed_issuer_box",
            "seal_box_hybrid_pq",
            "S3S\\x01",
            "open-share",
        ] {
            assert!(
                !terms_html.contains(forbidden),
                "/terms SSR HTML must not render link-sharing token `{forbidden}`"
            );
        }

        let checked_terms_anchors = assert_all_toc_anchors_resolve(&terms_html, "/terms");
        assert_eq!(
            checked_terms_anchors, 12,
            "expected all 12 Terms TOC anchors"
        );

        // Custom `LegalConfig` + custom `SiteOrigin` propagate into both `<head>` and `<body>` on `/privacy`
        let custom_legal = LegalConfig {
            company_name: "Example Storage Co".into(),
            company_address: "Seattle, WA".into(),
            governing_state: "the State of Washington".into(),
            contact_email: "legal@s3nomi.net".into(),
            allow_external_email_domain: false,
        };
        let (priv_status, priv_html) = crate::app::render_ssr_for_test(
            "/privacy",
            custom_legal,
            "https://staging.s3nomi.net/",
        )
        .await;
        assert_eq!(priv_status, axum::http::StatusCode::OK);
        assert!(priv_html.contains("<title>Privacy Policy — s3nomi</title>"));
        assert!(priv_html.contains("href=\"https://staging.s3nomi.net/privacy\""));
        assert!(
            priv_html.contains("name=\"s3nomi-site-url\" content=\"https://staging.s3nomi.net\"")
        );
        assert!(priv_html.contains("Example Storage Co"));
        assert!(priv_html.contains("Seattle, WA"));
        assert!(priv_html.contains("mailto:legal@s3nomi.net"));
        assert!(!priv_html.contains("em2:"));
        assert!(!priv_html.contains("em1:"));
        assert!(!priv_html.contains("@no-email.s3nomi.net"));
        assert!(priv_html.contains("Stripe.js"));
        assert!(priv_html.contains("pr1:"));
        assert!(priv_html.contains("24 hours"));
        assert!(priv_html.contains("30 days"));
        assert!(priv_html.contains("/run/s3nomi-fastspool"));
        assert!(priv_html.contains("SLOT4-SAS4-PIN4"));
        assert!(priv_html.contains("S3G\\x01"));
        assert!(priv_html.contains("HEL1"));
        assert!(priv_html.contains("Tuusula, Finland"));
        assert!(priv_html.contains("s3nomi-cli"));
        assert!(!priv_html.contains("open-share"));
        assert!(priv_html.contains("href=\"/law-enforcement\""));
        assert!(!priv_html.contains("file://"));
        assert!(!priv_html.contains("s3nomi.com"));
        assert!(!priv_html.contains("s3nomi.io"));
        // 6.12 /privacy positive assertions
        assert!(priv_html.contains("Ed25519 + ML-DSA-65"));
        assert!(priv_html.contains("release-manifest.v1.json"));
        assert!(priv_html.contains("inherently trusts the live HTTPS web origin"));
        assert!(priv_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!priv_html.contains("age -pq"));
        assert!(priv_html.contains("NA-East"));
        assert!(priv_html.contains("HyperLogLog"));
        assert!(priv_html.contains("/24"));
        assert!(priv_html.contains("/48"));
        assert!(priv_html.contains("s3nomi.db"));
        for forbidden in [
            "s3nomi.link",
            "app.s3nomi.net/s/",
            "/_s3nomi/shares",
            "sealed_issuer_box",
            "seal_box_hybrid_pq",
            "S3S\\x01",
            "open-share",
            "share_cap",
        ] {
            assert!(
                !priv_html.contains(forbidden),
                "/privacy SSR HTML must not render link-sharing token `{forbidden}`"
            );
        }

        let checked_priv_anchors = assert_all_toc_anchors_resolve(&priv_html, "/privacy");
        assert_eq!(
            checked_priv_anchors, 8,
            "expected all 8 Privacy TOC anchors"
        );

        // Custom `S3NOMI_WEB_APP_URL` propagates into `/terms` §5.4 and `/privacy` §5 Web-Vault `audit-web` notices
        let custom_rel = crate::download::AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            ..Default::default()
        };
        for legal_path in ["/terms", "/privacy"] {
            let (l_status, l_html) = crate::app::render_ssr_for_test_with_release(
                legal_path,
                LegalConfig::default(),
                custom_rel.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(l_status, axum::http::StatusCode::OK);
            assert!(
                l_html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"),
                "{legal_path} must render custom S3NOMI_WEB_APP_URL in audit-web notice"
            );
            assert!(
                !l_html.contains("https://app.s3nomi.net"),
                "{legal_path} must not leak hardcoded https://app.s3nomi.net under custom S3NOMI_WEB_APP_URL"
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn law_enforcement_ssr_renders_statutory_sections_toc_anchors_and_custom_legal_config() {
        let custom_legal = LegalConfig {
            company_name: "Custom Custodian LLC".into(),
            company_address: "Olympia, WA".into(),
            governing_state: "the State of Oregon".into(),
            contact_email: "process@s3nomi.net".into(),
            allow_external_email_domain: false,
        };
        let (status, html) = crate::app::render_ssr_for_test(
            "/law-enforcement",
            custom_legal,
            "https://s3nomi.net/",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(html.contains("<title>Law Enforcement Guidelines — s3nomi</title>"));
        assert!(html.contains("rel=\"canonical\""));
        assert!(html.contains("href=\"https://s3nomi.net/law-enforcement\""));
        assert!(
            html.contains("property=\"og:url\" content=\"https://s3nomi.net/law-enforcement\"")
        );
        assert!(html.contains("Custom Custodian LLC"));
        assert!(html.contains("Olympia, WA"));
        assert!(html.contains("the State of Oregon"));
        assert!(html.contains("href=\"mailto:process@s3nomi.net\">process@s3nomi.net</a>"));
        assert!(html.contains("H ≥ 7.9"));
        assert!(html.contains("151"));
        assert!(html.contains("HTTP 400"));
        assert!(html.contains("X25519 + ML-KEM-768"));
        assert!(html.contains("Negative Search Certificate"));
        assert!(html.contains("--scope basic"));
        assert!(html.contains("--scope metadata"));
        assert!(html.contains("--scope warrant"));
        assert!(html.contains("batch_&lt;uuid&gt;.spool") || html.contains("batch_<uuid>.spool"));
        assert!(html.contains("18 U.S.C. § 2703(f)"));
        assert!(html.contains("180 days maximum"));
        assert!(html.contains("18 U.S.C. § 2702(a)"));
        assert!(html.contains("18 U.S.C. § 2523"));
        assert!(html.contains("TOLA 2018"));
        assert!(html.contains("47 U.S.C. § 1002(b)"));
        assert!(html.contains("18 U.S.C. § 3123"));
        assert!(html.contains("Pakkokeinolaki"));
        assert!(html.contains("806/2011"));
        assert!(html.contains("1061/2026"));
        assert!(html.contains("S3G\\x01"));
        assert!(!html.contains("em2:"));
        assert!(!html.contains("em1:"));
        assert!(html.contains("pr1:"));
        assert!(html.contains("NA-East"));
        assert!(html.contains("HyperLogLog"));
        assert!(html.contains("/24"));
        assert!(html.contains("/48"));
        assert!(html.contains("s3nomi.db"));
        assert!(!html.contains("file://"));
        assert!(!html.contains("s3nomi.com"));
        assert!(!html.contains("s3nomi.io"));
        for forbidden in [
            "s3nomi.link",
            "app.s3nomi.net/s/",
            "/_s3nomi/shares",
            "sealed_issuer_box",
            "seal_box_hybrid_pq",
            "S3S\\x01",
            "open-share",
            "share_cap",
        ] {
            assert!(
                !html.contains(forbidden),
                "/law-enforcement SSR HTML must not render link-sharing token `{forbidden}`"
            );
        }

        let ts_idx = html
            .find("class=\"table-scroll\"")
            .expect("/law-enforcement table must be wrapped in .table-scroll");
        let ts_start = html[..ts_idx].rfind('<').unwrap();
        let ts_end = html[ts_idx..].find('>').unwrap() + ts_idx;
        let ts_tag = &html[ts_start..=ts_end];
        assert!(ts_tag.contains("tabindex=\"0\""));
        assert!(ts_tag.contains("role=\"region\""));
        assert!(ts_tag.contains("aria-labelledby=\"sca\""));
        assert!(html.contains("<th scope=\"col\">CLI Scope</th>"));
        assert_eq!(html.matches("<th scope=\"row\">").count(), 3);

        let checked_le_anchors = assert_all_toc_anchors_resolve(&html, "/law-enforcement");
        assert_eq!(
            checked_le_anchors, 9,
            "expected all 9 Law Enforcement TOC anchors"
        );
    }

    #[test]
    fn checkout_gate_public_config_defaults_and_meta_names_are_deterministic() {
        assert_eq!(META_CHECKOUT_PAUSED, "s3nomi-checkout-paused");
        assert_eq!(META_BETA_INVITE_REQUIRED, "s3nomi-beta-invite");
        let def = CheckoutGatePublicConfig::default();
        assert!(!def.checkout_paused);
        assert!(!def.beta_invite_required);
        assert_eq!(active_checkout_gate_config(), def);
    }
}
