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

use crate::app::{PageMeta, TOPUP_QUOTA_GB};

pub const DEFAULT_COMPANY_NAME: &str = "s3nomi LLC";
pub const DEFAULT_COMPANY_ADDRESS: &str = "Bremerton, WA";
pub const DEFAULT_GOVERNING_STATE: &str = "the State of Washington";
pub const DEFAULT_CONTACT_EMAIL: &str = "info@s3nomi.net";

pub const COMPANY: &str = DEFAULT_COMPANY_NAME;
pub const COMPANY_ADDRESS: &str = DEFAULT_COMPANY_ADDRESS;
pub const GOVERNING_STATE: &str = DEFAULT_GOVERNING_STATE;
pub const LEGAL_EMAIL: &str = DEFAULT_CONTACT_EMAIL;
pub const UPDATED: &str = "December 12, 2026";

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
fn TermsToc() -> impl IntoView {
    view! {
        <nav aria-label="On this page" class="toc">
            <ul>
                <li><a href="#service">"1. The Service"</a></li>
                <li><a href="#accounts">"2. Accounts, territorial scope & waiver"</a></li>
                <li><a href="#encryption">"3. Client-side encryption & zero custody"</a></li>
                <li><a href="#billing">"4. Subscription, fees, top-ups & quotas"</a></li>
                <li><a href="#network">"5. Autonomi network, PQ DR & retention"</a></li>
                <li><a href="#funding">"6. How subscription revenue is used"</a></li>
                <li><a href="#liability">"7. Liability and warranties"</a></li>
                <li><a href="#aup">"8. Acceptable use (no HIPAA / ePHI)"</a></li>
                <li><a href="#dmca">"9. DMCA notice-and-takedown (17 U.S.C. § 512)"</a></li>
                <li><a href="#termination">"10. Suspension, termination & lawful process"</a></li>
                <li><a href="#disputes">"11. Governing law and disputes"</a></li>
                <li><a href="#changes">"12. Changes and contact"</a></li>
            </ul>
        </nav>
    }
}

#[component]
fn TermsServiceAndAccounts(contact_email: String) -> impl IntoView {
    let mailto_clause = format!("mailto:{contact_email}");
    view! {
        <section>
            <h2 id="service">"1. The Service"</h2>
            <p>
                "S3nomi is an S3-compatible gateway that accepts your already-encrypted data, stages \
                 it briefly in volatile RAM or local encrypted spool containers on our bare-metal \
                 servers, and commits it to the decentralized Autonomi peer-to-peer network. You can \
                 reach the gateway through standard S3 tools and SDKs, "<code>"s3nomi-cli"</code>", \
                 or the S3nomi app ("<code>"s3nomi_app"</code>")."
            </p>

            <h2 id="accounts">"2. Accounts, territorial scope & waiver"</h2>
            <Clause n="2.1">
                "Access requires an access key ID ("<code>"AKIA..."</code>") and one-time secret \
                 access key issued to you upon claim after purchase, or an anonymous zero-email \
                 account ("<code>"email: null"</code>") provisioned via a pre-checkout Claim Ticket."
            </Clause>
            <Clause n="2.2">
                "Keep your credentials confidential. Activity using your credentials is treated as \
                 yours. Do not share or resell them."
            </Clause>
            <Clause n="2.3">
                "If you suspect your S3 credentials were exposed, rotate them immediately via "
                <A href="/pricing#rotate-keys">"Credential Rotation"</A>
                " and notify us promptly at "
                <a href=mailto_clause>{contact_email}</a>
                "."
            </Clause>
            <Clause n="2.4">
                <strong>"Non-EEA Commercial Territorial Scope: "</strong>
                "The Service is offered exclusively to customers outside the European Economic Area \
                 (the 30 EEA jurisdictions: EU-27 plus Iceland, Liechtenstein, and Norway). Customers \
                 in the United States, United Kingdom, Switzerland, Ukraine, Canada, and other non-EEA \
                 jurisdictions are supported. Orders carrying an EEA billing address or EEA-issued \
                 payment instrument are excluded and automatically refunded and canceled prior to \
                 account provisioning."
            </Clause>
            <Clause n="2.5">
                <strong>"14-Day Digital-Provisioning Waiver: "</strong>
                "Prior to checkout for any subscription or top-up, you must confirm that you are \
                 purchasing outside the EEA, request immediate digital service provisioning, and \
                 acknowledge that claiming your credentials or uploading data immediately waives any \
                 statutory 14-day cooling-off or withdrawal/cancellation right (and that S3nomi holds \
                 zero copy of your encryption keys)."
            </Clause>
        </section>
    }
}

#[component]
fn TermsEncryptionSection() -> impl IntoView {
    view! {
        <section>
            <h2 id="encryption">"3. Client-side encryption & zero custody"</h2>
            <Clause n="3.1">
                <span>
                    "Everything you upload must be encrypted on your device before it reaches us. The \
                     S3nomi app and "<code>"s3nomi-cli"</code>" encrypt payloads automatically using \
                     in-place ChaCha20-Poly1305 AEAD ("<code>"S3N\\x03"</code>") with keys derived from \
                     your passphrase via Argon2id v0x13 or a locally generated 256-bit Vault Key, plus \
                     client-side SIV filename encryption. "
                </span>
                <span>
                    "If you use external S3 tools, you must encrypt first—preferring hybrid \
                     post-quantum "<code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>
                    " "<code>"X25519 + ML-KEM-768"</code>" recipients via "
                    <code>"age -r age1pq1..."</code>"), "<code>"rclone crypt"</code>
                    ", or 256-bit file-level AEAD encryption. "
                </span>
                <span>
                    "Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys ("
                    <code>"ChaCha20-Poly1305"</code>", 256-bit keyless "<code>"Vault Key"</code>
                    " / 24-word BIP-39 Recovery Kit, and "<code>"age1pq1..."</code>
                    " recipients) retain 128-bit post-quantum security, "
                </span>
                <span>
                    "whereas passphrases used in Master Passphrase Mode or "<code>"age -p"</code>
                    " should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words) for \
                     equivalent post-quantum HNDL resistance. Server-side encryption headers ("
                    <code>"x-amz-server-side-encryption"</code>", SSE-S3, SSE-KMS, and SSE-C) are \
                     rejected with "<code>"HTTP 400"</code>" so the gateway never receives plaintext \
                     payloads or decryption keys."
                </span>
            </Clause>
            <Clause n="3.2">
                "We perform full-stream sliding-window inspection every "<code>"64 KiB"</code>" for \
                 Shannon entropy ("<code>"H ≥ 7.9"</code>" bits/byte) and "<code>"151"</code>"-node ("
                <code>"150+"</code>" file format) magic-byte/header signatures, rejecting payloads \
                 that appear unencrypted (such as plaintext PDFs, Office files, databases, media, or \
                 unencrypted archives) with "<code>"AccessDenied"</code>"."
            </Clause>
            <Clause n="3.3">
                <strong>
                    "Zero key & zero Family Guardian custody: We never receive, store, or index your \
                     passphrases, Vault Keys, or "<code>"S3G\\x01"</code>" 2-of-3 Shamir Family \
                     Guardian lists, guardian names, contacts, social graphs, or shares. Lost keys \
                     (without an independent Recovery Kit or offline Family Guardian recovery) mean \
                     permanent, unrecoverable data loss."
                </strong>
            </Clause>
            <Clause n="3.4">
                "Bucket names (defaulting to opaque CSPRNG "<code>"sn-<16-char-base32>"</code>" \
                 identifiers), object keys, version IDs, object sizes, custom metadata headers, and \
                 timestamps are visible to the gateway to operate the S3 index unless obfuscated on \
                 your client. Use client-side SIV filename encryption and optional "
                <code>"--require-opaque-keys"</code>" enforcement so sensitive filenames never appear \
                 in gateway metadata."
            </Clause>
        </section>
    }
}

#[component]
fn TermsBillingSection() -> impl IntoView {
    view! {
        <section>
            <h2 id="billing">"4. Subscription, fees, top-ups & quotas"</h2>
            <Clause n="4.1">
                "The annual plan costs "<strong>"$100.00 USD/year"</strong>" (~$8.33/month, billed \
                 annually with zero automatic overage fees) and includes "
                <strong>"100 GiB/year"</strong>" of storage, paced at "
                <strong>"8.4 GiB/month"</strong>" (resetting every 30-day cycle from your \
                 subscription start date). Active subscribers may purchase optional one-time \
                 storage top-ups at "<strong>"$10.00 USD per +10 GiB"</strong>" ("<code>"1"</code>
                " to "<code>"10"</code>" packs per order, i.e., "<code>"+10 GiB"</code>" to "
                <code>"+100 GiB"</code>"), applying directly to your current month's allowance and \
                 annual cap and carrying over unused balance across subsequent months until \
                 exhausted or the end of your current annual term. We give at least 30 days' advance \
                 notice before any subscription price change takes effect at your next renewal via \
                 this page ("<code>"/terms"</code>"), "
                <A href="/pricing#manage-account">"/pricing#manage-account"</A>
                ", in-band "<code>"x-s3nomi-pending-notices"</code>" gateway response headers (for \
                 zero-email "<code>"email: null"</code>" accounts), and email if provided."
            </Clause>
            <Clause n="4.2">
                "Payments are processed by Stripe. We never see or store your full card details. The \
                 annual subscription renews automatically each year (every 365 days) until you \
                 cancel via the "
                <A href="/pricing#manage-billing">"Subscription & Billing Portal"</A>
                "; access continues until the end of the term you have paid for."
            </Clause>
            <Clause n="4.3">
                "Subscription and top-up fees are non-refundable except where required by law (or \
                 upon automatic EEA exclusion refund under Section 2.4). You are responsible for \
                 applicable taxes."
            </Clause>
            <Clause n="4.4">
                "Monthly and annual storage quotas are hard limits, paired with hard bandwidth caps: \
                 annual ingress is capped at "<strong>"3x"</strong>" ("<code>"300 GiB/year"</code>
                ", rejecting excess writes with "<code>"HTTP 400 MaxMessageLengthExceeded"</code>"), \
                 and annual gateway HTTP egress is capped at "<strong>"10x"</strong>" ("
                <code>"1,000 GiB/year"</code>", rejecting excess "<code>"GetObject"</code>" reads \
                 with "<code>"HTTP 403"</code>" while preserving a protected "
                <strong>"64 MiB/month Sovereign Manifest Rescue Reserve"</strong>" on "
                <code>"GET /_s3nomi/manifest/{bucket}"</code>" so egress exhaustion never locks you \
                 out of zero-egress peer-to-peer Autonomi recovery). To prevent zero-cost metadata \
                 and chunk-padding exhaustion: batched uploads carry a "<code>"16 KiB"</code>" \
                 minimum billable floor; standalone synchronous uploads ("
                <code>"x-s3nomi-sync: true"</code>" / "<code>"?sync=true"</code>") and the 2nd+ \
                 rolling-24h solo sub-"<code>"4 MiB"</code>" micro-batch carry a "<code>"12 MiB"</code>
                " minimum billable floor; metadata disaster-recovery operations (server-side "
                <code>"CopyObject"</code>" of committed objects, Delete Markers, and initial bucket \
                 versioning activation) carry a "<code>"32 KiB"</code>" minimum billable floor; and \
                 accounts are capped at "<code>"1,024"</code>" concurrent multipart upload sessions \
                 with automatic "<code>"24h"</code>" orphan expiry. Committed network storage cannot \
                 be refunded upon deletion or overwrite, though "<code>"EconomicCoalesced"</code>
                " spool overwrites, aborted multipart uploads, and convergent "
                <code>"AlreadyStored"</code>" 4 MiB chunks are credited back down to the applicable \
                 floor. You may top up at "
                {format!("$10.00 USD / +{TOPUP_QUOTA_GB} GiB")}
                " at any time."
            </Clause>
            <Clause n="4.5">
                "Account deactivation follows a three-way "<code>"DeactivationReason"</code>" model: \
                 (a) "<code>"LapsedNaturalExpiry"</code>" (non-renewal at 365-day term end or \
                 expired renewal billing) places the tenant into read-only Sovereign Rescue mode, \
                 retaining bounded "<strong>"64 MiB"</strong>" access to "
                <code>"GET /_s3nomi/manifest/{bucket}"</code>" so you can export manifests and \
                 recover files directly from Autonomi; (b) "<code>"PaymentRevoked"</code>" \
                 (chargeback, dispute, or initial-payment refund) immediately blocks all API and \
                 manifest access; and (c) "<code>"SuspendedAbuse"</code>" (Acceptable Use or \
                 repeat-infringer termination) immediately blocks all access."
            </Clause>
        </section>
    }
}

#[component]
fn TermsNetworkFundingLiability() -> impl IntoView {
    view! {
        <section>
            <h2 id="network">"5. Autonomi network, PQ DR & retention"</h2>
            <Clause n="5.1">
                "Your encrypted data is stored across the decentralized Autonomi network. We do not \
                 operate or control that network and are not responsible for network-wide protocol \
                 changes, node outages, or events outside our infrastructure."
            </Clause>
            <Clause n="5.2">
                "Uploads are staged briefly in volatile RAM "<code>"tmpfs"</code>" ("
                <code>"/run/s3nomi-fastspool"</code>" for small containers) or local NVMe batch \
                 containers (~18 MiB) before network commitment, or committed synchronously with "
                <code>"x-s3nomi-sync: true"</code>" / "<code>"?sync=true"</code>" (and standalone "
                <code>"x-s3nomi-standalone: true"</code>" / "<code>"S3S\\x01"</code>" "
                <code>"#fragment"</code>" share capsules). Staging files are unlinked once network \
                 commitment and disaster-recovery blocks are confirmed."
            </Clause>
            <Clause n="5.3">
                "Deleting an object removes it from your gateway index, while encrypted chunks on \
                 the decentralized network may persist independently. Destroying your keys makes \
                 that ciphertext permanently unreadable."
            </Clause>
            <Clause n="5.4">
                <span>
                    "We maintain an encrypted, authenticated disaster-recovery chain (hybrid post-quantum "
                    <code>"X25519 + ML-KEM-768"</code>", "<code>"FIPS 203"</code>
                    " sealed boxes anchored by an "<code>"ML-DSA-65"</code>" ("
                    <code>"FIPS 204"</code>")-signed Autonomi "<code>"Pointer"</code>
                    " whose 32-byte recovery decryption seed is held 100% offline against \
                     Harvest-Now, Decrypt-Later / HNDL adversaries) so the Fjall index can be rebuilt \
                     after server loss. This is a recovery aid, not a guarantee; keep independent \
                     backups and local "<code>".s3nomi-manifest.v3"</code>" exports. "
                </span>
                <span>
                    "Three external boundaries remain classical: (1) public WebPKI ACME X.509 \
                     certificate signatures ("<code>"ECDSA"</code>"/"<code>"RSA"</code>
                    " leaf certificates signed by public browser CAs, even while TLS 1.3 key exchange \
                     uses hybrid "<code>"X25519MLKEM768"</code>" forward secrecy); "
                </span>
                <span>
                    "(2) Arbitrum One "<code>"secp256k1"</code>
                    " EVM gas/payment wallet signatures (used solely by the gateway's hot wallet to \
                     pay on-chain Autonomi storage fees—never holding or encrypting customer data); and \
                     (3) Bring-Your-Own Client-Side Encryption (BYO-CSE) CLI cipher choice if you opt \
                     for classical "<code>"X25519"</code>"-only "<code>"age1..."</code>
                    ", classical PGP, or low-entropy passphrases instead of "
                    <code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>") or 256-bit AEAD keys. "
                </span>
                <span>
                    "Furthermore, unlike native "<code>"s3nomi_app"</code>" and "
                    <code>"s3nomi-cli"</code>" binaries (verified once offline against 2-of-2 "
                    <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                </span>
                <span>
                    "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                    "), the browser Web Vault ("
                    <code>{crate::download::active_app_release_config().web_app_url}</code>
                    ") inherently trusts the live HTTPS web origin on each load—high-assurance users \
                     should run "
                    <code>
                        {format!(
                            "s3nomi-cli audit-web {}",
                            crate::download::active_app_release_config().web_app_url
                        )}
                    </code>
                    " first or use verified native binaries."
                </span>
            </Clause>

            <h2 id="funding">"6. How subscription revenue is used"</h2>
            <p>
                "We intend to direct net proceeds from subscriptions and top-ups, after payment \
                 processing, Autonomi network storage commitments, hosting, and operating costs, to \
                 formal verification engineering in the "<code>"bigger_picture"</code>
                " workspace and the clean-rewrite "<code>"ant-node-sel4"</code>
                " project (while the "<code>"s3nomi"</code>" gateway server and "
                <code>"s3nomi_app"</code>" client are licensed under "<code>"MIT OR Apache-2.0"</code>
                "). Subscriptions and top-ups are commercial storage purchases; these statements \
                 describe our intent and are not a donation, investment, security, or binding promise \
                 of timelines, and payments are not tax-deductible."
            </p>

            <h2 id="liability">"7. Liability and warranties"</h2>
            <Clause n="7.1">
                <strong>
                    "The Service is provided \"as is\" and \"as available\" without warranties of any \
                     kind, express or implied, including merchantability, fitness for a particular \
                     purpose, title, and non-infringement. We do not warrant that the Service will be \
                     uninterrupted, error-free, or secure."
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
                    "We are not liable for indirect, incidental, special, consequential, or punitive \
                     damages, including lost profits, revenue, goodwill, data loss, or business \
                     interruption, however caused."
                </strong>
            </Clause>
            <Clause n="7.4">
                "Decentralized and cloud storage are subject to hardware failure and network \
                 disruption. Maintain independent backups. Some jurisdictions do not allow certain \
                 limitations, so parts of this section may not apply to you."
            </Clause>
        </section>
    }
}

#[component]
fn TermsAupAndDmcaSection(
    company_name: String,
    company_address: String,
    contact_email: String,
) -> impl IntoView {
    let mailto_dmca = format!("mailto:{contact_email}");
    view! {
        <section>
            <h2 id="aup">"8. Acceptable use (no HIPAA / ePHI)"</h2>
            <p>"You agree not to use the Service to:"</p>
            <ol>
                <li>"store or transmit material that violates applicable law;"</li>
                <li>
                    "store child sexual abuse material, malware, ransomware, botnet infrastructure, \
                     or exploit payloads;"
                </li>
                <li>
                    "attempt to bypass authentication or security controls, probe for vulnerabilities \
                     without our written permission, or run denial-of-service attacks against the \
                     Service or the Autonomi network;"
                </li>
                <li>"resell, sublicense, or share your access credentials with third parties; or"</li>
                <li>
                    <strong>"store or transmit HIPAA-regulated Electronic Protected Health Information (ePHI): "</strong>
                    "S3nomi is not a HIPAA-compliant service and does not offer or enter into a \
                     Business Associate Agreement (BAA). You must not use the Service to store \
                     regulated ePHI."
                </li>
            </ol>
            <p>"Violations may lead to immediate suspension ("<code>"SuspendedAbuse"</code>") without refund."</p>
            <h3>"Your responsibility for content"</h3>
            <p>
                "You are responsible for what you store and share, and agree to indemnify us against \
                 third-party claims arising from your breach of these Terms, your content, your loss \
                 or compromise of keys, or your violation of others' rights or the law."
            </p>

            <h2 id="dmca">"9. DMCA notice-and-takedown (17 U.S.C. § 512)"</h2>
            <Clause n="9.1">
                "Under the Digital Millennium Copyright Act ("<code>"17 U.S.C. § 512(c)"</code>"), \
                 we respond expeditiously to valid copyright takedown notices targeting public share \
                 links ("<code>"/s/<share_id>"</code>"). When a valid "<code>"§ 512(c)(3)"</code>" \
                 notice is received, the targeted public share endpoint is disabled and returns "
                <code>"HTTP 451 Unavailable For Legal Reasons"</code>". Because S3nomi holds zero \
                 decryption keys, we never inspect or decrypt underlying ciphertext."
            </Clause>
            <Clause n="9.2">
                <strong>"Designated Copyright Agent ("<code>"17 U.S.C. § 512(c)(2)"</code>"): "</strong>
                "Send written DMCA takedown notices and counter-notices to our Copyright Office \
                 Designated Agent: "<strong>{company_name}</strong>", "{company_address}", email: "
                <a href=mailto_dmca>{contact_email}</a>
                ". A valid takedown notice must include all statutory elements under "
                <code>"17 U.S.C. § 512(c)(3)"</code>" (signature, identification of the copyrighted \
                 work, exact "<code>"/s/<share_id>"</code>" URL claimed to be infringing, contact \
                 information, good-faith statement, and accuracy/authority statement under penalty \
                 of perjury)."
            </Clause>
            <Clause n="9.3">
                <strong>"Counter-Notice & Statutory Identity Disclosure Warning ("<code>"17 U.S.C. § 512(g)(3)"</code>"): "</strong>
                "If your share link was disabled due to mistake or misidentification, you may \
                 submit a written counter-notification under "<code>"17 U.S.C. § 512(g)(3)"</code>
                ". "<strong>
                    "Warning: Under 17 U.S.C. § 512(g)(3), forwarding a valid counter-notice \
                     requires disclosing your full legal name, physical address, telephone number, \
                     and explicit consent to federal judicial district court jurisdiction to the \
                     complaining party—even if your account was created without an email address."
                </strong>
            </Clause>
            <Clause n="9.4">
                <strong>"3-Strike Repeat-Infringer Policy ("<code>"17 U.S.C. § 512(i)"</code>"): "</strong>
                "Accounts that accumulate three (3) valid, uncontested or sustained DMCA \
                 infringement strikes are permanently terminated under "
                <code>"DeactivationReason::SuspendedAbuse"</code>" without refund."
            </Clause>
        </section>
    }
}

#[component]
fn TermsTerminationDisputesChanges(
    company_name: String,
    company_address: String,
    governing_state: String,
    contact_email: String,
) -> impl IntoView {
    view! {
        <section>
            <h2 id="termination">"10. Suspension, termination & lawful process"</h2>
            <p>
                "You may stop using the Service at any time. We may suspend or end access for breach \
                 of these Terms, non-payment, chargeback ("<code>"PaymentRevoked"</code>"), or legal \
                 necessity. Law enforcement demands, statutory preservation holds, and territorial \
                 jurisdiction rules are governed by our public "
                <A href="/law-enforcement">"Law Enforcement Guidelines"</A>
                ". Sections that by their nature should survive termination will survive."
            </p>

            <h2 id="disputes">"11. Governing law and disputes"</h2>
            <Clause n="11.1">
                "These Terms are governed by the laws of "{governing_state}", without regard to \
                 conflict-of-law rules."
            </Clause>
            <Clause n="11.2">
                "Disputes will be resolved by binding arbitration under the commercial arbitration \
                 rules of the American Arbitration Association, except that either party may seek \
                 relief in small-claims court."
            </Clause>
            <Clause n="11.3">
                <strong>
                    "You and we each agree to bring claims only in an individual capacity and not as a \
                     plaintiff or class member in any class or representative proceeding."
                </strong>
            </Clause>

            <h2 id="changes">"12. Changes and contact"</h2>
            <p>
                "We may update these Terms by posting the new version on this page ("
                <code>"/terms"</code>"), surfacing notice banners on "
                <A href="/pricing#manage-account">"/pricing#manage-account"</A>
                ", emitting in-band "<code>"x-s3nomi-pending-notices"</code>" gateway headers (for \
                 zero-email accounts), or emailing you if you provided an address. Continued use more \
                 than thirty (30) days after notice means you accept the update."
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
pub fn Terms() -> impl IntoView {
    let legal = active_legal_config();
    let company_intro = legal.company_name.clone();

    view! {
        <PageMeta
            title="Terms of Service — S3nomi"
            description="Terms of Service for S3nomi zero-knowledge, client-side-encrypted S3 storage on the Autonomi network ($100.00 USD/year plan and $10.00 USD per +10 GiB top-ups)."
            canonical_path="/terms"
        />
        <article class="wrap section narrow prose legal">
            <h1>"Terms of Service"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p>
                "These Terms of Service (the \"Terms\") govern your use of the S3nomi storage service \
                 (the \"Service\") operated by "<strong>{company_intro}</strong>" (\"we\", \"us\"). By \
                 subscribing, purchasing a top-up, generating API keys, or using the Service through \
                 an S3 endpoint, "<code>"s3nomi-cli"</code>", or "<code>"s3nomi_app"</code>", you \
                 agree to these Terms. If you do not agree, do not use the Service."
            </p>
            <TermsToc />
            <TermsServiceAndAccounts contact_email=legal.contact_email.clone() />
            <TermsEncryptionSection />
            <TermsBillingSection />
            <TermsNetworkFundingLiability />
            <TermsAupAndDmcaSection
                company_name=legal.company_name.clone()
                company_address=legal.company_address.clone()
                contact_email=legal.contact_email.clone()
            />
            <TermsTerminationDisputesChanges
                company_name=legal.company_name
                company_address=legal.company_address
                governing_state=legal.governing_state
                contact_email=legal.contact_email
            />
        </article>
    }
}

#[component]
fn PrivacyToc() -> impl IntoView {
    view! {
        <nav aria-label="On this page" class="toc">
            <ul>
                <li><a href="#collect">"1. Minimal billing & blind-indexed records"</a></li>
                <li><a href="#ram-and-logs">"2. Zero-IP RAM logs, tmpfs spools & pairing relay"</a></li>
                <li><a href="#cannot-see">"3. Zero-knowledge & zero Family Guardian custody"</a></li>
                <li><a href="#opsec">"4. Transport & P2P network OpSec disclosure"</a></li>
                <li><a href="#site-and-app">"5. This website and s3nomi_app"</a></li>
                <li><a href="#sharing-and-law">"6. How we use data, third parties & lawful process"</a></li>
                <li><a href="#rights">"7. Deletion, cryptographic erasure & your rights"</a></li>
                <li><a href="#contact">"8. Contact"</a></li>
            </ul>
        </nav>
    }
}

#[component]
fn PrivacyCollectionAndRamSections() -> impl IntoView {
    view! {
        <section>
            <h2 id="collect">"1. Minimal billing & blind-indexed records"</h2>
            <ul>
                <li>
                    <strong>"Zero-email anonymous accounts ("<code>"email: null"</code>"): "</strong>
                    "At checkout you may select an Anonymous Zero-Email Account so no buyer email \
                     is collected or stored by S3nomi. If you voluntarily provide an email address \
                     at Stripe Checkout, it is blind-indexed using "<code>"em2:"</code>" ("
                    <code>"Argon2id"</code>" + keyed "<code>"BLAKE3"</code>") rather than stored in \
                     plaintext in hot order sidecars."
                </li>
                <li>
                    <strong>"Blind-indexed payment & sidecar retention ("<code>"pr1:"</code>"): "</strong>
                    "Stripe processes card details; we never see your full card number. Order sidecars \
                     replace raw session/payment identifiers with keyed-"<code>"BLAKE3"</code>" "
                    <code>"pr1:"</code>" blind indexes. Claimed and revoked sidecar rows are \
                     compacted after "<strong>"24 hours"</strong>", while burned-unclaimed recovery \
                     stubs are retained with zero PII for "<strong>"30 days"</strong>" so delayed \
                     settlements can still claim credentials."
                </li>
                <li>
                    <strong>"Account and service metadata: "</strong>
                    "Your "<code>"tenant_id"</code>", "<code>"access_key"</code>" ID, bucket names \
                     (defaulting to opaque "<code>"sn-<16-char-base32>"</code>"), object keys, \
                     version IDs, sizes, timestamps, and monthly/annual quota counters needed to \
                     operate your S3 index."
                </li>
            </ul>

            <h2 id="ram-and-logs">"2. Zero-IP RAM logs, tmpfs spools & pairing relay"</h2>
            <ul>
                <li>
                    <strong>"32 MiB volatile RAM tmpfs zero-IP logs: "</strong>
                    "Operational logs are bounded to a "<code>"32 MiB"</code>" volatile RAM "
                    <code>"tmpfs"</code>" ring and never record plaintext client IP addresses, \
                     emails, session IDs, or bucket names at rest."
                </li>
                <li>
                    <strong>"Volatile RAM tmpfs spools ("<code>"dlcache"</code>" & "<code>"/run/s3nomi-fastspool"</code>"): "</strong>
                    "Encrypted small-batch upload containers ("<code>"< 18 MiB"</code>" "
                    <code>"fastspool"</code>" in "<code>"/run/s3nomi-fastspool"</code>") and \
                     transient encrypted "<code>"dlcache"</code>" reads reside strictly in volatile \
                     RAM "<code>"tmpfs"</code>" and are unlinked once committed or served."
                </li>
                <li>
                    <strong>"Ephemeral keyed-BLAKE3 rate-limiter IP digests: "</strong>
                    "Abuse-prevention and rate-limit buckets store only truncated "
                    <code>"[u8; 16]"</code>" keyed-"<code>"BLAKE3"</code>" digests of "
                    <code>"/32"</code>" IPv4 or "<code>"/64"</code>" IPv6 prefixes under an \
                     in-memory CSPRNG key rotated every "<strong>"1 hour"</strong>" with a "
                    <strong>"600-second"</strong>" idle sweep—never plaintext IP strings."
                </li>
                <li>
                    <strong>"120-second RAM-only pairing relay ("<code>"/api/pair/*"</code>"): "</strong>
                    "Cross-device onboarding and remote rescue slots ("
                    <code>"SLOT4-SAS4-PIN4"</code>") hold only client-sealed post-quantum "
                    <code>"X25519 + ML-KEM-768"</code>" ("<code>"X-Wing"</code>") ciphertext in \
                     RAM for at most "<strong>"120 seconds"</strong>" and are zeroized immediately \
                     upon first consumption or expiry."
                </li>
            </ul>
        </section>
    }
}

#[component]
fn PrivacyZeroCustodyAndOpsecSections() -> impl IntoView {
    view! {
        <section>
            <h2 id="cannot-see">"3. Zero-knowledge & zero Family Guardian custody"</h2>
            <p>
                "We cannot see the contents of your files or your client-side encrypted filenames. \
                 Payloads are encrypted on your device before upload with keys we never receive. \
                 In addition, neither "<code>"s3nomi"</code>" nor "<code>"s3nomi_site"</code>" ever \
                 receives, stores, or indexes "<code>"S3G\\x01"</code>" Family Guardian lists, \
                 guardian names/emails/phones, social graphs, or 2-of-3 Shamir recovery shares."
            </p>

            <h2 id="opsec">"4. Transport & P2P network OpSec disclosure"</h2>
            <p class="alert" role="note">
                <strong>"Network-layer IP visibility: "</strong>
                "While S3nomi stores zero IP logs in its gateway ring, our bare-metal servers run \
                 inside Hetzner "<code>"HEL1"</code>" (Tuusula, Finland), where outer infrastructure \
                 routers and switches may observe network-layer packet telemetry ("
                <code>"netflow"</code>" / "<code>"sFlow"</code>") outside S3nomi's host boundary. \
                 Furthermore, direct out-of-band Autonomi P2P downloads via "<code>"QUIC"</code>" \
                 or "<code>"WebRTC Direct"</code>", as well as opening "<code>"/s/<share_id>"</code>
                " links in a standard web browser, expose your IP address directly to participating \
                 Autonomi P2P peers or the gateway edge. If your threat model requires network-layer \
                 IP anonymity, route traffic over "<strong>"Tor"</strong>" or a "
                <strong>"trusted no-log VPN"</strong>" and prefer native "
                <code>"s3nomi_app"</code>" or "<code>"s3nomi-cli open-share"</code>"."
            </p>

            <h2 id="site-and-app">"5. This website and s3nomi_app"</h2>
            <ul>
                <li>
                    "This website sets no tracking cookies and uses no analytics, advertising, or \
                     fingerprinting scripts. It loads no third-party fonts or CDNs."
                </li>
                <li>
                    "The S3nomi app ("<code>"s3nomi_app"</code>") and "<code>"s3nomi-cli"</code>" \
                     contain no analytics or telemetry. All key derivation, ChaCha20-Poly1305 AEAD \
                     encryption, and pre-flight entropy checks run locally on your device."
                </li>
                <li>
                    "When you proceed to checkout or billing management, you interact with Stripe, \
                     which is governed by Stripe's own privacy policy."
                </li>
                <li>
                    <span>
                        <strong>"Browser Web-Vault origin trust vs. native binary verification: "</strong>
                        "Unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                        " binaries (verified once offline against 2-of-2 "
                        <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                    </span>
                    <span>
                        "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                        "), launching the browser Web Vault ("
                        <code>{crate::download::active_app_release_config().web_app_url}</code>
                        ") inherently trusts the live HTTPS web origin on each load. High-assurance \
                         users should audit the live origin first with "
                        <code>
                            {format!(
                                "s3nomi-cli audit-web {}",
                                crate::download::active_app_release_config().web_app_url
                            )}
                        </code>
                        " or use verified native binaries."
                    </span>
                </li>
            </ul>
        </section>
    }
}

#[component]
fn PrivacySharingRightsAndContact(
    company_name: String,
    company_address: String,
    contact_email: String,
) -> impl IntoView {
    let mailto_rights = format!("mailto:{contact_email}");
    let email_rights = contact_email.clone();
    view! {
        <section>
            <h2 id="sharing-and-law">"6. How we use data, third parties & lawful process"</h2>
            <p>
                "We use minimal account and billing records solely to provision, secure, and \
                 operate the Service and comply with binding legal obligations. We do not sell your \
                 personal data or use it for advertising. Subprocessors/networks are limited to \
                 Stripe (payments), Hetzner "<code>"HEL1"</code>" Finland (bare-metal hosting), and \
                 the decentralized Autonomi network (ciphertext chunks only). Statutory demand rules \
                 and exact-selector requirements are detailed in our "
                <A href="/law-enforcement">"Law Enforcement Guidelines"</A>"."
            </p>

            <h2 id="rights">"7. Deletion, cryptographic erasure & your rights"</h2>
            <p>
                "You can request access to, correction of, or deletion of your account index data by \
                 emailing "<a href=mailto_rights>{email_rights}</a>
                " (referencing an exact account selector such as "<code>"tenant_id"</code>" or "
                <code>"access_key"</code>" for anonymous accounts). Ciphertext chunks already \
                 committed on the decentralized Autonomi network may persist, but destroying your \
                 encryption keys renders them permanently unreadable (cryptographic erasure). We \
                 honor applicable statutory privacy rights under laws such as the CCPA and UK GDPR."
            </p>

            <h2 id="contact">"8. Contact"</h2>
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
    let legal = active_legal_config();
    let company_lead = legal.company_name.clone();

    view! {
        <PageMeta
            title="Privacy Policy — S3nomi"
            description="Privacy Policy for S3nomi: anonymous zero-email accounts, em2:/pr1: blind indexes, 32 MiB zero-IP RAM logs, ephemeral keyed-BLAKE3 rate limits, zero S3G\\x01 guardian custody, and HEL1/P2P OpSec disclosure."
            canonical_path="/privacy"
        />
        <article class="wrap section narrow prose legal">
            <h1>"Privacy Policy"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p class="lead">
                "Short version: S3nomi is operated by "<strong>{company_lead}</strong>
                ". Your files are encrypted before they reach us, zero-email accounts store no \
                 email at all, operational logs run in zero-IP RAM "<code>"tmpfs"</code>", and we \
                 never hold your Vault Keys or Family Guardian shares."
            </p>
            <PrivacyToc />
            <PrivacyCollectionAndRamSections />
            <PrivacyZeroCustodyAndOpsecSections />
            <PrivacySharingRightsAndContact
                company_name=legal.company_name
                company_address=legal.company_address
                contact_email=legal.contact_email
            />
        </article>
    }
}

#[component]
fn LawEnforcementToc() -> impl IntoView {
    view! {
        <nav aria-label="On this page" class="toc">
            <ul>
                <li><a href="#architecture">"1. Zero-knowledge cryptographic architecture"</a></li>
                <li><a href="#selectors">"2. Mandatory exact selectors & negative certificates"</a></li>
                <li><a href="#sca">"3. US 18 U.S.C. § 2703 production matrix & § 2703(f) holds"</a></li>
                <li><a href="#blocking-cloud">"4. US § 2702(a) blocking bar & US–UK CLOUD Act (§ 2523)"</a></li>
                <li><a href="#backdoor-rejection">"5. Rejection of backdoor notices & CALEA § 1002(b) shield"</a></li>
                <li><a href="#pen-register">"6. US 18 U.S.C. § 3123 pen-register scope"</a></li>
                <li><a href="#finland-hel1">"7. Finnish HEL1 (Tuusula) territorial jurisdiction"</a></li>
                <li><a href="#family-guardians">"8. Zero Family Guardian custody (S3G\\x01)"</a></li>
                <li><a href="#process-contact">"9. Service of legal process & contact"</a></li>
            </ul>
        </nav>
    }
}

#[component]
fn LeArchitectureAndSelectors() -> impl IntoView {
    view! {
        <section>
            <h2 id="architecture">"1. Zero-knowledge cryptographic architecture"</h2>
            <ul>
                <li>
                    <strong>"Mandatory client-side encryption: "</strong>
                    "Every ingress payload undergoes full-stream sliding-window inspection every "
                    <code>"64 KiB"</code>" requiring Shannon entropy "<code>"H ≥ 7.9"</code>
                    " bits/byte and checking "<code>"151"</code>"-node ("<code>"150+"</code>
                    " formats) magic-byte/header signatures. Server-side encryption headers are \
                     rejected with "<code>"HTTP 400"</code>"."
                </li>
                <li>
                    <strong>"Zero exportable keys: "</strong>
                    "S3nomi holds "<strong>"0"</strong>" customer Vault Keys, passphrases, or \
                     exportable S3 "<code>"secret_key"</code>" values (S3 "<code>"secret_key"</code>
                    "s are shown once at claim and hashed/scrubbed thereafter)."
                </li>
                <li>
                    <strong>"100% offline disaster-recovery seed: "</strong>
                    "Gateway disaster-recovery commits use hybrid post-quantum "
                    <code>"X25519 + ML-KEM-768"</code>" boxes whose "<code>"32B"</code>
                    " (32-byte) recovery decryption seed is maintained "<strong>"100% offline"</strong>
                    " outside the production gateway."
                </li>
            </ul>

            <h2 id="selectors">"2. Mandatory exact selectors & negative certificates"</h2>
            <p>
                "Every legal demand or preservation request must specify an "
                <strong>"exact account selector"</strong>": "
                <code>"tenant_id"</code>" ("<code>"cus_..."</code>"), "
                <code>"access_key"</code>" ("<code>"AKIA..."</code>"), "
                <code>"bucket"</code>" ("<code>"sn-..."</code>" or exact bucket name), "
                <code>"em2:"</code>" ("<code>"Argon2id"</code>" + keyed-"<code>"BLAKE3"</code>
                " email blind digest), or "<code>"pr1:"</code>" (keyed-"<code>"BLAKE3"</code>
                " payment-reference blind digest). Wildcard, IP-address, date-range, and bulk \
                 searches are technically unsupported and cannot be executed. Where an exact \
                 selector yields "<code>"0"</code>" matching records, S3nomi issues a deterministic, \
                 SHA-256-manifested "<strong>"Negative Search Certificate"</strong>"."
            </p>
        </section>
    }
}

#[component]
fn LeScaSection() -> impl IntoView {
    view! {
        <section>
            <h2 id="sca">"3. US 18 U.S.C. § 2703 production matrix & § 2703(f) holds"</h2>
            <p>
                "Production for United States governmental demands follows the three-tier Stored \
                 Communications Act ("<code>"18 U.S.C. § 2703"</code>") matrix strictly scoped to \
                 the verified exact selector:"
            </p>
            <div class="table-scroll">
                <table>
                    <thead>
                        <tr>
                            <th scope="col">"CLI Scope"</th>
                            <th scope="col">"Required US Legal Process"</th>
                            <th scope="col">"Responsive Records Produced"</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <th scope="row"><code>"--scope basic"</code></th>
                            <td>"Subpoena or NSL ("<code>"18 U.S.C. § 2703(c)(2)"</code>", "<code>"§ 2709"</code>")"</td>
                            <td>"Basic subscriber metadata ("<code>"tenant_id"</code>", "<code>"access_key"</code>", term timestamps, active state). Zero file contents, zero object listings, zero IP logs."</td>
                        </tr>
                        <tr>
                            <th scope="row"><code>"--scope metadata"</code></th>
                            <td>"Court Order ("<code>"18 U.S.C. § 2703(d)"</code>")"</td>
                            <td>"Non-content storage and billing metadata (buckets, object keys, sizes, timestamps, version IDs, quota ledgers, blinded payment references)."</td>
                        </tr>
                        <tr>
                            <th scope="row"><code>"--scope warrant"</code></th>
                            <td>"Probable-Cause Search Warrant ("<code>"18 U.S.C. § 2703(a)"</code>")"</td>
                            <td>"Stored encrypted ciphertext payloads and manifest entries. Multi-tenant "<code>"batch_<uuid>.spool"</code>" files undergo exact byte-slice isolation so zero unrelated tenant bytes are ever disclosed."</td>
                        </tr>
                    </tbody>
                </table>
            </div>
            <p>
                <strong>"Preservation Holds ("<code>"18 U.S.C. § 2703(f)"</code>"): "</strong>
                "Upon a valid "<code>"§ 2703(f)"</code>" preservation request naming an exact \
                 selector, S3nomi creates a retrospective point-in-time AEAD-encrypted hold capsule \
                 with an initial "<code>"--ttl-days"</code>" of "<strong>"90 days"</strong>" and at \
                 most one "<strong>"+90-day"</strong>" renewal ("<strong>"180 days maximum"</strong>
                "), after which uncompelled holds automatically expire and purge."
            </p>
        </section>
    }
}

#[component]
fn LeBlockingAndBackdoorsSection() -> impl IntoView {
    view! {
        <section>
            <h2 id="blocking-cloud">"4. US § 2702(a) blocking bar & US–UK CLOUD Act (§ 2523)"</h2>
            <p>
                "Under the US Stored Communications Act blocking bar ("
                <code>"18 U.S.C. § 2702(a)"</code>"), S3nomi is federally prohibited from \
                 disclosing stored contents or covered customer records directly to foreign \
                 governments absent qualifying US statutory authority. Certified US–UK CLOUD Act \
                 Overseas Production Orders issued pursuant to "<code>"18 U.S.C. § 2523"</code>
                " are honored strictly for non-US targets identified by an exact selector (and \
                 yield only ciphertext/metadata because S3nomi holds zero decryption keys)."
            </p>

            <h2 id="backdoor-rejection">"5. Rejection of backdoor notices & CALEA § 1002(b) shield"</h2>
            <p>
                "S3nomi categorically rejects any foreign or domestic demand seeking backdoors, \
                 weakened encryption, or silent code mutation—including United Kingdom Investigatory \
                 Powers Act 2016 Technical Capability Notices ("<code>"TCN"</code>") and Australian "
                <code>"TOLA 2018"</code>" Technical Assistance Notices ("<code>"TAN"</code>") or \
                 Technical Capability Notices ("<code>"TCN"</code>"). Under US CALEA ("
                <code>"47 U.S.C. § 1002(b)"</code>"), S3nomi is an information service ("
                <code>"§ 1002(b)(2)"</code>") and does not possess the decryption keys for \
                 customer-controlled encryption ("<code>"§ 1002(b)(3)"</code>")."
            </p>
        </section>
    }
}

#[component]
fn LePenRegisterFinlandAndGuardians() -> impl IntoView {
    view! {
        <section>
            <h2 id="pen-register">"6. US 18 U.S.C. § 3123 pen-register scope"</h2>
            <p>
                "Valid domestic US "<code>"18 U.S.C. § 3123"</code>" pen-register and \
                 trap-and-trace orders operate strictly prospectively and only against an exact "
                <code>"AKIA"</code>" ("<code>"access_key"</code>") selector. Because gateway logs \
                 run in a "<code>"32 MiB"</code>" volatile RAM "<code>"tmpfs"</code>" ring without \
                 client IP addresses and rate-limiters retain only hourly rotated keyed-"
                <code>"BLAKE3"</code>" digests, "<strong>"zero historical IP logs exist"</strong>"."
            </p>

            <h2 id="finland-hel1">"7. Finnish HEL1 (Tuusula) territorial jurisdiction"</h2>
            <p>
                "S3nomi's bare-metal gateway and spool servers operate inside Hetzner "
                <code>"HEL1"</code>" (Tuusula, Finland). Physical hardware, rack access, and \
                 upstream switch-port telemetry are physically subject to Finnish territorial law \
                 under Finland's Coercive Measures Act ("<em>"Pakkokeinolaki"</em>" "
                <code>"806/2011"</code>" and Act "<code>"1061/2026"</code>"). Even in physical \
                 seizure scenarios, stored payloads remain client-side encrypted ciphertext and \
                 gateway disk secrets are post-quantum wrapped."
            </p>

            <h2 id="family-guardians">"8. Zero Family Guardian custody (S3G\\x01)"</h2>
            <p>
                "Neither "<code>"s3nomi"</code>" nor "<code>"s3nomi_site"</code>" ever receives, \
                 stores, or indexes "<code>"S3G\\x01"</code>" Family Guardian lists, guardian names, \
                 emails, phone numbers, social graphs, or 2-of-3 Shamir shares. All guardian setup \
                 and recovery occur client-side; the optional "<code>"/api/pair/*"</code>" relay \
                 buffers only 120-second RAM-only "<code>"X-Wing"</code>" ciphertext envelopes."
            </p>
        </section>
    }
}

#[component]
fn LeProcessContact(
    company_name: String,
    company_address: String,
    governing_state: String,
    contact_email: String,
) -> impl IntoView {
    view! {
        <section>
            <h2 id="process-contact">"9. Service of legal process & contact"</h2>
            <p>
                "Valid legal process, "<code>"§ 2703(f)"</code>" preservation requests, and \
                 verification inquiries for "<strong>{company_name.clone()}</strong>" (organized \
                 under the laws of "{governing_state}") may be served via the contact details \
                 below. See also our "<A href="/terms">"Terms of Service"</A>" and "
                <A href="/privacy">"Privacy Policy"</A>"."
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
    let legal = active_legal_config();
    let company_intro = legal.company_name.clone();
    let company_addr = legal.company_address.clone();

    view! {
        <PageMeta
            title="Law Enforcement Guidelines — S3nomi"
            description="S3nomi Law Enforcement & Statutory Process Guidelines: zero-knowledge architecture, exact account selectors, 18 U.S.C. § 2703 / § 2702 / § 2523 / § 3123, CALEA § 1002(b), Finnish HEL1 jurisdiction, and zero S3G\\x01 guardian custody."
            canonical_path="/law-enforcement"
        />
        <article class="wrap section narrow prose legal">
            <h1>"Law Enforcement & Statutory Process Guidelines"</h1>
            <p class="fine">"Last updated: "{UPDATED}</p>
            <p>
                "These guidelines explain how "<strong>{company_intro}</strong>" ("{company_addr}
                ") responds to subpoenas, court orders, search warrants, preservation requests, and \
                 international statutory demands for the S3nomi zero-knowledge storage gateway. For \
                 subscriber terms and data-handling details, see our "
                <A href="/terms">"Terms of Service"</A>" and "
                <A href="/privacy">"Privacy Policy"</A>"."
            </p>
            <LawEnforcementToc />
            <LeArchitectureAndSelectors />
            <LeScaSection />
            <LeBlockingAndBackdoorsSection />
            <LePenRegisterFinlandAndGuardians />
            <LeProcessContact
                company_name=legal.company_name
                company_address=legal.company_address
                governing_state=legal.governing_state
                contact_email=legal.contact_email
            />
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
    fn assert_all_toc_anchors_resolve(html: &str, route: &str) -> usize {
        let mut rest = html;
        let mut checked_anchors = 0usize;
        while let Some(pos) = rest.find("href=\"#") {
            let after = &rest[pos + "href=\"#".len()..];
            let end = after.find('"').expect("closing quote on href");
            let anchor = &after[..end];
            if anchor != "main" {
                assert!(
                    html.contains(&format!("id=\"{anchor}\"")),
                    "{route} TOC anchor #{anchor} missing matching id attribute"
                );
                checked_anchors += 1;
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
        assert!(terms_html.contains("<title>Terms of Service — S3nomi</title>"));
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
        assert!(terms_html.contains("14-day cooling-off"));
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
        assert!(priv_html.contains("<title>Privacy Policy — S3nomi</title>"));
        assert!(priv_html.contains("href=\"https://staging.s3nomi.net/privacy\""));
        assert!(
            priv_html.contains("name=\"s3nomi-site-url\" content=\"https://staging.s3nomi.net\"")
        );
        assert!(priv_html.contains("Example Storage Co"));
        assert!(priv_html.contains("Seattle, WA"));
        assert!(priv_html.contains("mailto:legal@s3nomi.net"));
        assert!(priv_html.contains("em2:"));
        assert!(priv_html.contains("pr1:"));
        assert!(priv_html.contains("24 hours"));
        assert!(priv_html.contains("30 days"));
        assert!(priv_html.contains("/run/s3nomi-fastspool"));
        assert!(priv_html.contains("SLOT4-SAS4-PIN4"));
        assert!(priv_html.contains("S3G\\x01"));
        assert!(priv_html.contains("HEL1"));
        assert!(priv_html.contains("Tuusula, Finland"));
        assert!(priv_html.contains("s3nomi-cli open-share"));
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
        assert!(html.contains("<title>Law Enforcement Guidelines — S3nomi</title>"));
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
        assert!(!html.contains("file://"));
        assert!(!html.contains("s3nomi.com"));
        assert!(!html.contains("s3nomi.io"));

        assert!(html.contains("<div class=\"table-scroll\">"));
        assert!(html.contains("<th scope=\"col\">CLI Scope</th>"));
        assert_eq!(html.matches("<th scope=\"row\">").count(), 3);

        let checked_le_anchors = assert_all_toc_anchors_resolve(&html, "/law-enforcement");
        assert_eq!(
            checked_le_anchors, 9,
            "expected all 9 Law Enforcement TOC anchors"
        );
    }
}
