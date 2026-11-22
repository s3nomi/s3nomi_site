//! Legal pages and runtime legal/contact configuration (`LegalConfig`).
//! Adapted from the s3nomi gateway's `TERMS_OF_SERVICE.md` and the `s3nomi_app`
//! privacy/disclaimer documents for the paid $89/year plan and $10/10 GB top-ups.
//!
//! Defaults to **s3nomi LLC** (`Bremerton, WA`, `the State of Washington`, `info@s3nomi.net`)
//! and supports runtime overrides via `LEGAL_COMPANY_NAME`, `LEGAL_COMPANY_ADDRESS`,
//! `LEGAL_GOVERNING_STATE`, and `LEGAL_CONTACT_EMAIL`, validated at startup (`validate_production`)
//! and hydrated deterministically from `<head>` `<meta name="s3nomi-legal-*">` tags on WASM.

use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::{
    MONTHLY_QUOTA_GB, PRICE_USD, PageMeta, QUOTA_GB, TOPUP_PRICE_USD, TOPUP_QUOTA_GB,
};

pub const DEFAULT_COMPANY_NAME: &str = "s3nomi LLC";
pub const DEFAULT_COMPANY_ADDRESS: &str = "Bremerton, WA";
pub const DEFAULT_GOVERNING_STATE: &str = "the State of Washington";
pub const DEFAULT_CONTACT_EMAIL: &str = "info@s3nomi.net";

pub const COMPANY: &str = DEFAULT_COMPANY_NAME;
pub const COMPANY_ADDRESS: &str = DEFAULT_COMPANY_ADDRESS;
pub const GOVERNING_STATE: &str = DEFAULT_GOVERNING_STATE;
pub const LEGAL_EMAIL: &str = DEFAULT_CONTACT_EMAIL;
pub const UPDATED: &str = "November 21, 2026";

pub const META_LEGAL_COMPANY: &str = "s3nomi-legal-company";
pub const META_LEGAL_ADDRESS: &str = "s3nomi-legal-address";
pub const META_LEGAL_STATE: &str = "s3nomi-legal-state";
pub const META_LEGAL_EMAIL: &str = "s3nomi-legal-email";
pub const META_SITE_URL: &str = "s3nomi-site-url";
pub const DEFAULT_PUBLIC_SITE_URL: &str = "https://s3nomi.net";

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

#[component]
fn Clause(#[prop(into)] n: &'static str, children: Children) -> impl IntoView {
    view! { <p><strong>{n}" "</strong>{children()}</p> }
}

#[component]
pub fn Terms() -> impl IntoView {
    let legal = active_legal_config();
    let company_intro = legal.company_name.clone();
    let company_addr_name = legal.company_name;
    let company_address = legal.company_address;
    let governing_state = legal.governing_state;
    let contact_email = legal.contact_email;
    let mailto_clause = format!("mailto:{contact_email}");
    let mailto_addr = mailto_clause.clone();
    let email_clause = contact_email.clone();

    view! {
        <PageMeta
            title="Terms of Service — S3nomi"
            description="Terms of Service for S3nomi zero-knowledge, client-side-encrypted S3 storage on the Autonomi network ($89/year plan and $10/10 GB top-ups)."
            canonical_path="/terms"
        />
        <article class="wrap section narrow prose legal">
            <h1>"Terms of Service"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p>
                "These Terms of Service (the \"Terms\") govern your use of the S3nomi storage service \
                 (the \"Service\") operated by "<strong>{company_intro}</strong>" (\"we\", \"us\"). By \
                 subscribing, purchasing a top-up, generating API keys, or using the Service through \
                 an S3 endpoint, a client tool such as the AWS CLI, or the S3nomi app, you agree to \
                 these Terms. If you do not agree, do not use the Service."
            </p>
            <nav aria-label="On this page" class="toc">
                <ul>
                    <li><a href="#service">"1. The Service"</a></li>
                    <li><a href="#accounts">"2. Accounts and credentials"</a></li>
                    <li><a href="#encryption">"3. Client-side encryption"</a></li>
                    <li><a href="#billing">"4. Subscription, fees, top-ups and quota"</a></li>
                    <li><a href="#network">"5. The Autonomi network and data retention"</a></li>
                    <li><a href="#funding">"6. How subscription revenue is used"</a></li>
                    <li><a href="#liability">"7. Liability and warranties"</a></li>
                    <li><a href="#aup">"8. Acceptable use"</a></li>
                    <li><a href="#termination">"9. Suspension and termination"</a></li>
                    <li><a href="#disputes">"10. Governing law and disputes"</a></li>
                    <li><a href="#changes">"11. Changes and contact"</a></li>
                </ul>
            </nav>

            <h2 id="service">"1. The Service"</h2>
            <p>
                "S3nomi is an S3-compatible gateway that accepts your already-encrypted data, buffers \
                 it briefly in a local NVMe spool on our servers, and stores it on the decentralized \
                 Autonomi peer-to-peer network. You can reach it through standard S3 tools and SDKs, \
                 or through the S3nomi app ("<code>"s3nomi_app"</code>")."
            </p>

            <h2 id="accounts">"2. Accounts and credentials"</h2>
            <Clause n="2.1">
                "Access requires an access key ID and secret access key that we issue to you after \
                 purchase."
            </Clause>
            <Clause n="2.2">
                "Keep your credentials confidential. Activity using your credentials is treated as \
                 yours. Do not share or resell them."
            </Clause>
            <Clause n="2.3">
                "If you suspect your S3 credentials were exposed, rotate them immediately via "
                <A href="/pricing#rotate-keys">"Credential Rotation"</A>
                " and tell us promptly at "
                <a href=mailto_clause>{email_clause}</a>
                "."
            </Clause>

            <h2 id="encryption">"3. Client-side encryption"</h2>
            <Clause n="3.1">
                "Everything you upload must be encrypted on your side before it reaches us. The S3nomi \
                 app does this automatically using in-place ChaCha20-Poly1305 AEAD encryption with \
                 keys derived from your passphrase via Argon2id v0x13 and per-payload keyed BLAKE3 \
                 subkeys. If you use other S3 tools, you must encrypt first, for example with AWS \
                 client-side encryption, "<code>"age"</code>", an encrypted archive, or file-level \
                 AEAD encryption."
            </Clause>
            <Clause n="3.2">
                "We inspect payload headers, magic bytes across 146 file types, and Shannon entropy \
                 (≥ 7.9 bits/byte), and reject content that appears to be unencrypted (for example \
                 plain PDFs, Office documents, databases, media files or unencrypted archives) with an "
                <code>"AccessDenied"</code>" error."
            </Clause>
            <Clause n="3.3">
                <strong>
                    "We do not have, store, or have access to your encryption keys or passphrases, and \
                     we cannot recover or decrypt your data if you lose them. Lost keys mean permanent, \
                     unrecoverable data loss."
                </strong>
            </Clause>
            <Clause n="3.4">
                "Object and bucket names, version IDs, object sizes, custom metadata headers and \
                 timestamps are visible to the gateway because it needs them to operate the service. \
                 Only the contents are encrypted. Do not put sensitive information in object or \
                 bucket names."
            </Clause>

            <h2 id="billing">"4. Subscription, fees, top-ups and quota"</h2>
            <Clause n="4.1">
                "The annual plan costs "<strong>{format!("${PRICE_USD} per year")}</strong>" (USD) \
                 and includes "<strong>{format!("{QUOTA_GB} GB per year")}</strong>" ("
                <code>"100 GiB/year"</code>") of storage, paced at "
                <strong>{format!("{MONTHLY_QUOTA_GB} GB per month")}</strong>" ("
                <code>"8.4 GiB/month"</code>", resetting every 30-day cycle from your subscription \
                 start date). Active subscribers may also purchase optional one-time storage top-ups \
                 at "<strong>{format!("${TOPUP_PRICE_USD} per {TOPUP_QUOTA_GB} GB")}</strong>" (USD), \
                 which apply "<code>"10 GiB"</code>" directly to your current month's allowance \
                 (as well as your annual allowance) and carry over any unused balance across \
                 subsequent months until exhausted or until the end of your current annual \
                 subscription term. Pricing is provisional during early access; we will give you at \
                 least 30 days' notice by email before any subscription price change takes effect at \
                 your next annual renewal."
            </Clause>
            <Clause n="4.2">
                "Payments are processed by Stripe. We never see or store your full card details. The \
                 annual subscription renews automatically each year (every 365 days) until you \
                 cancel. You can update your payment card, download invoices and tax receipts, or \
                 cancel auto-renewal at any time via the "
                <A href="/pricing#manage-billing">"Subscription & Billing Portal"</A>
                "; access continues until the end of the term you have paid for."
            </Clause>
            <Clause n="4.3">
                "Subscription and top-up fees are non-refundable except where required by law or \
                 stated otherwise in writing. You are responsible for applicable taxes."
            </Clause>
            <Clause n="4.4">
                "Your monthly and annual storage quotas are hard limits. To prevent zero-cost \
                 metadata and chunk-padding exhaustion, each batched object upload carries a 16 KiB \
                 minimum billable floor, standalone synchronous uploads ("
                <code>"x-s3nomi-sync: true"</code>" / "<code>"?sync=true"</code>") carry a 12 MiB \
                 minimum billable floor, and metadata disaster-recovery operations (such as \
                 server-side "<code>"CopyObject"</code>" of a committed object, Delete Marker \
                 creation, and initial bucket versioning activation) carry a 32 KiB minimum billable \
                 floor. Because storage on the Autonomi network is permanent and paid for upon \
                 commitment, deleting or overwriting (replacing) an object version that has already \
                 been committed to the network does not refund or reduce your committed storage \
                 quota ("<code>"monthly_used_bytes"</code>" / "<code>"yearly_used_bytes"</code>"). \
                 Retaining prior committed object versions in version-enabled buckets incurs zero \
                 additional storage quota, and cloning committed objects via server-side "
                <code>"CopyObject"</code>" incurs only the 32 KiB metadata floor without re-charging \
                 payload size. Storage quota is credited back when: (a) deleting or overwriting \
                 objects that are still buffered in the local spool prior to network commitment \
                 (including rapid overwrites coalesced under default "
                <code>"EconomicCoalesced"</code>" bucket versioning), (b) aborting an incomplete \
                 multipart upload, or (c) uploading payloads whose convergent "
                <code>"self_encryption"</code>" 4 MiB chunks already exist on the Autonomi network ("
                <code>"AlreadyStored"</code>"), for which the deduplicated byte fraction is credited \
                 back to your monthly and annual storage quotas upon network commitment (down to the \
                 applicable 16 KiB or 12 MiB minimum billable floor) while counting normally toward \
                 your ingress upload bandwidth. When your monthly or annual quota is reached, \
                 further writes are refused while reads and deletions continue to work. There are no \
                 automatic overage charges; you may wait for your next 30-day monthly reset or \
                 purchase a "
                {format!("${TOPUP_PRICE_USD} / {TOPUP_QUOTA_GB} GB")}
                " top-up. We also apply fair-use rate and bandwidth limits to protect the Service \
                 for everyone."
            </Clause>
            <Clause n="4.5">
                "If a renewal payment fails or your 365-day subscription term expires without \
                 renewal, your tenant account is automatically deactivated ("
                <code>"is_active = false"</code>"). Export your data before your term ends if you \
                 do not plan to renew."
            </Clause>

            <h2 id="network">"5. The Autonomi network and data retention"</h2>
            <Clause n="5.1">
                "Your encrypted data is stored across the decentralized Autonomi network. We do not \
                 operate or control that network and are not responsible for network-wide protocol \
                 changes, node outages or other events outside our own infrastructure."
            </Clause>
            <Clause n="5.2">
                "Uploads are first written to a temporary local spool (and for objects ≤ 18 MB in \
                 asynchronous mode, packed into ~18 MiB batch containers) and then sent to the \
                 network in the background. Until an upload is committed, it exists only on our \
                 infrastructure. You can request synchronous commits with the "
                <code>"x-s3nomi-sync: true"</code>" header or "<code>"?sync=true"</code>" query \
                 parameter. Local spool files are unlinked once the data and its disaster-recovery \
                 commit block are confirmed on the network."
            </Clause>
            <Clause n="5.3">
                "Data on a decentralized network can persist independently of our gateway. Deleting an \
                 object removes it from your account's index, but encrypted chunks may remain on \
                 network nodes. Because we cannot decrypt them and you hold the only keys, destroying \
                 your keys makes that data permanently unreadable."
            </Clause>
            <Clause n="5.4">
                "We keep an encrypted, authenticated record of changes in an on-network recovery \
                 chain so the Fjall index can be rebuilt after a loss of our servers. This is a \
                 recovery aid, not a guarantee. Keep independent backups of anything important."
            </Clause>

            <h2 id="funding">"6. How subscription revenue is used"</h2>
            <p>
                "We intend to direct net proceeds from subscriptions and top-ups, after payment \
                 processing, Autonomi network storage commitments, hosting and operating costs, to \
                 development of the "<code>"bigger_picture"</code>" formal verification workspace \
                 and the clean-rewrite "<code>"ant-node-sel4"</code>" project, and we intend to \
                 open-source the "<code>"s3nomi"</code>" gateway server once the Service reaches \
                 2,000 active paying subscribers. While the gateway remains source-available inside \
                 the S3nomi app's built-in DRM Code Vault prior to that milestone, you agree not to \
                 redistribute or exfiltrate proprietary code from the Code Vault. These statements \
                 describe our intent. They are not a donation, investment or promise of specific \
                 deliverables, open-source release dates, timelines or results, and they do not give \
                 you any ownership, voting or other rights in those projects. Payments are not \
                 tax-deductible."
            </p>

            <h2 id="liability">"7. Liability and warranties"</h2>
            <Clause n="7.1">
                <strong>
                    "The Service is provided \"as is\" and \"as available\" without warranties of any \
                     kind, express or implied, including merchantability, fitness for a particular \
                     purpose, title, and non-infringement. We do not warrant that the Service will be \
                     uninterrupted, error-free or secure."
                </strong>
            </Clause>
            <Clause n="7.2">
                <strong>
                    "To the maximum extent permitted by law, our total liability for any claim relating \
                     to the Service is limited to the greater of the amount you paid us in the twelve \
                     (12) months before the claim arose or US $100."
                </strong>
            </Clause>
            <Clause n="7.3">
                <strong>
                    "We are not liable for indirect, incidental, special, consequential or punitive \
                     damages, including lost profits, revenue, goodwill, data loss or business \
                     interruption, however caused."
                </strong>
            </Clause>
            <Clause n="7.4">
                "Decentralized and cloud storage are subject to hardware failure and network \
                 disruption. You are strongly advised to keep independent backups. Some jurisdictions \
                 do not allow certain limitations, so parts of this section may not apply to you."
            </Clause>

            <h2 id="aup">"8. Acceptable use"</h2>
            <p>"You agree not to use the Service to:"</p>
            <ol>
                <li>"store or transmit material that violates applicable law;"</li>
                <li>
                    "store child sexual abuse material, malware, ransomware, botnet infrastructure or \
                     exploit payloads;"
                </li>
                <li>
                    "attempt to bypass authentication or security controls, probe for vulnerabilities \
                     without our written permission, or run denial-of-service attacks against the \
                     Service or the Autonomi network; or"
                </li>
                <li>"resell, sublicense or share your access credentials with third parties."</li>
            </ol>
            <p>"Violations may lead to immediate suspension without refund."</p>
            <h3>"Your responsibility for content"</h3>
            <p>
                "You are responsible for what you store and agree to indemnify us against third-party \
                 claims arising from your breach of these Terms, your content, your loss or compromise \
                 of keys, or your violation of others' rights or the law."
            </p>

            <h2 id="termination">"9. Suspension and termination"</h2>
            <p>
                "You may stop using the Service at any time. We may suspend or end access for breach of \
                 these Terms, non-payment, or legal necessity. Sections that by their nature should \
                 survive termination will survive."
            </p>

            <h2 id="disputes">"10. Governing law and disputes"</h2>
            <Clause n="10.1">
                "These Terms are governed by the laws of "{governing_state}", without regard to \
                 conflict-of-law rules."
            </Clause>
            <Clause n="10.2">
                "Disputes will be resolved by binding arbitration under the commercial arbitration \
                 rules of the American Arbitration Association, except that either party may seek \
                 relief in small-claims court."
            </Clause>
            <Clause n="10.3">
                <strong>
                    "You and we each agree to bring claims only in an individual capacity and not as a \
                     plaintiff or class member in any class or representative proceeding."
                </strong>
            </Clause>

            <h2 id="changes">"11. Changes and contact"</h2>
            <p>
                "We may update these Terms by posting the new version here or emailing you. Continued \
                 use more than thirty (30) days after notice means you accept the update."
            </p>
            <address>
                <strong>{company_addr_name}</strong><br />
                {company_address}<br />
                <a href=mailto_addr>{contact_email}</a>
            </address>
        </article>
    }
}

#[component]
pub fn Privacy() -> impl IntoView {
    let legal = active_legal_config();
    let company_lead = legal.company_name.clone();
    let company_addr_name = legal.company_name;
    let company_address = legal.company_address;
    let contact_email = legal.contact_email;
    let mailto_rights = format!("mailto:{contact_email}");
    let mailto_addr = mailto_rights.clone();
    let email_rights = contact_email.clone();

    view! {
        <PageMeta
            title="Privacy Policy — S3nomi"
            description="Privacy Policy for S3nomi: client-side encryption with keys we never hold, zero analytics or advertising trackers, and minimal billing metadata."
            canonical_path="/privacy"
        />
        <article class="wrap section narrow prose legal">
            <h1>"Privacy Policy"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p class="lead">
                "Short version: S3nomi is operated by "<strong>{company_lead}</strong>
                ". Your files are encrypted before they reach us, this website and the \
                 S3nomi app use no analytics or advertising trackers, and we only keep what we need \
                 to run your account."
            </p>

            <h2>"What we collect"</h2>
            <ul>
                <li>
                    <strong>"Billing details."</strong>
                    " Stripe collects your payment information. We receive your email address, \
                     Stripe customer and subscription identifiers, and the plan or top-up you \
                     bought. We never see your full card number."
                </li>
                <li>
                    <strong>"Account and service data."</strong>
                    " Your access key ID, bucket names, object names, version IDs, object sizes, \
                     custom metadata headers, timestamps, and monthly/annual quota usage. The \
                     gateway needs these to run your storage and index."
                </li>
                <li>
                    <strong>"Operational logs."</strong>
                    " Request logs, including IP addresses, used to keep the service secure and to \
                     investigate abuse and outages. We keep them for a limited time."
                </li>
            </ul>

            <h2>"What we cannot see"</h2>
            <p>
                "The contents of your files. They are encrypted on your device with keys we never \
                 receive, so the gateway and the Autonomi network only handle ciphertext."
            </p>

            <h2>"This website and the app"</h2>
            <ul>
                <li>
                    "This website sets no tracking cookies and uses no analytics, advertising or \
                     fingerprinting scripts. It loads no third-party fonts or CDNs."
                </li>
                <li>
                    "The S3nomi app ("<code>"s3nomi_app"</code>") contains no analytics or \
                     telemetry. All key derivation (Argon2id v0x13 and keyed BLAKE3), ChaCha20-Poly1305 \
                     encryption, and pre-flight entropy/MIME checks run locally on your device, and \
                     the app talks only to the gateway endpoint you configure."
                </li>
                <li>
                    "When you go to checkout you leave this site for Stripe, which has its own privacy \
                     policy."
                </li>
            </ul>

            <h2>"How we use data"</h2>
            <p>
                "To provide and secure the service, process payments and top-ups, provision your \
                 account, send account and billing emails, and meet legal obligations. We do not \
                 sell your personal data or use it for advertising."
            </p>

            <h2>"Who we share it with"</h2>
            <p>
                "Stripe (payments), our hosting providers, and the Autonomi network (which receives \
                 only encrypted chunks). We may disclose information if required by law."
            </p>

            <h2>"Deletion and your rights"</h2>
            <p>
                "You can ask us to access, correct or delete your account data, or to close your \
                 account, by emailing "<a href=mailto_rights>{email_rights}</a>
                ". Data already stored on the decentralized network may persist, but it is \
                 encrypted. Destroying your keys makes it permanently unreadable (cryptographic \
                 erasure under GDPR Article 17). Depending on where you live, you may have \
                 additional rights under laws such as the GDPR or CCPA, and we will honor them."
            </p>

            <h2>"Contact"</h2>
            <address>
                <strong>{company_addr_name}</strong><br />
                {company_address}<br />
                <a href=mailto_addr>{contact_email}</a>
            </address>
        </article>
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
    #[tokio::test]
    async fn terms_and_privacy_ssr_render_canonical_opengraph_toc_anchors_and_sanitized_legal_config()
     {
        let (terms_status, terms_html) =
            crate::app::render_ssr_for_test("/terms", LegalConfig::default(), "https://s3nomi.net")
                .await;
        assert_eq!(terms_status, axum::http::StatusCode::OK);
        assert!(terms_html.contains("<title>Terms of Service — S3nomi</title>"));
        assert!(terms_html.contains("rel=\"canonical\""));
        assert!(terms_html.contains("href=\"https://s3nomi.net/terms\""));
        assert!(terms_html.contains("property=\"og:url\" content=\"https://s3nomi.net/terms\""));
        assert!(terms_html.contains("s3nomi LLC"));
        assert!(terms_html.contains("Bremerton, WA"));
        assert!(terms_html.contains("the State of Washington"));
        assert!(terms_html.contains("href=\"mailto:info@s3nomi.net\">info@s3nomi.net</a>"));

        // Every table-of-contents `#anchor` in `/terms` must resolve to an actual `id="..."` on the page.
        let mut rest = terms_html.as_str();
        let mut checked_anchors = 0usize;
        while let Some(pos) = rest.find("href=\"#") {
            let after = &rest[pos + "href=\"#".len()..];
            let end = after.find('"').expect("closing quote on href");
            let anchor = &after[..end];
            if anchor != "main" {
                assert!(
                    terms_html.contains(&format!("id=\"{anchor}\"")),
                    "/terms TOC anchor #{anchor} missing matching id attribute"
                );
                checked_anchors += 1;
            }
            rest = &after[end + 1..];
        }
        assert_eq!(checked_anchors, 11, "expected all 11 Terms TOC anchors");

        // Custom `LegalConfig` + custom `SiteOrigin` propagate into both `<head>` and `<body>`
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
        assert!(priv_html.contains("<title>Privacy Policy — S3nomi</title>"));
        assert!(priv_html.contains("href=\"https://staging.s3nomi.net/privacy\""));
        assert!(
            priv_html.contains("name=\"s3nomi-site-url\" content=\"https://staging.s3nomi.net\"")
        );
        assert!(priv_html.contains("Example Storage Co"));
        assert!(priv_html.contains("Seattle, WA"));
        assert!(priv_html.contains("mailto:legal@s3nomi.net"));
    }
}
