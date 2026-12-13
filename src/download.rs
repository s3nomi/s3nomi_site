//! Cross-platform `s3nomi_app` download portal (`/download`), release/Web-Vault runtime
//! configuration (`AppReleaseConfig`), SHA-256 verification snippets, and reusable
//! Connection & Vault onboarding (`WelcomeAppQuickstart`) highlighting the v3 Argon2id
//! `Tenant ID` (`s3nomi-v3-argon2id-tenant-salt`) + Master Passphrase backup requirement.

use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::{CopyButton, PageMeta};
use crate::legal::{
    contains_placeholder_or_template_marker, is_reserved_or_disallowed_production_domain,
};

pub const DEFAULT_WEB_APP_URL: &str = "https://app.s3nomi.net";
pub const DEFAULT_RELEASES_BASE_URL: &str = "https://releases.s3nomi.net/v1.0.0";
pub const DEFAULT_APP_VERSION: &str = "1.0.0";

pub const META_WEB_APP_URL: &str = "s3nomi-web-app-url";
pub const META_RELEASES_URL: &str = "s3nomi-releases-url";
pub const META_APP_VERSION: &str = "s3nomi-app-version";
pub const META_IOS_URL: &str = "s3nomi-ios-url";
pub const META_PORTAL_LOGIN_URL: &str = "s3nomi-portal-login-url";
pub const META_SHA256_LINUX: &str = "s3nomi-sha256-linux";
pub const META_SHA256_MACOS: &str = "s3nomi-sha256-macos";
pub const META_SHA256_WINDOWS: &str = "s3nomi-sha256-windows";
pub const META_SHA256_ANDROID: &str = "s3nomi-sha256-android";
pub const META_SHA256_CLI: &str = "s3nomi-sha256-cli";

/// Compiled-in BLAKE3 fingerprint of the air-gapped offline composite
/// `Ed25519 + FIPS 204 ML-DSA-65` release root public key (`../s3nomi_app` `39.2`).
pub const RELEASE_ROOT_COMPOSITE_FINGERPRINT: &str =
    "pinned-at-release-ceremony-blake3-ed25519-mldsa65";

/// Decentralized Autonomi `ML-DSA-65` `Pointer` witness address corroborating each
/// `release-manifest.v1.json` outside centralized WebPKI/DNS/CDN infrastructure.
pub const RELEASE_AUTONOMI_POINTER_WITNESS: &str =
    "pinned-at-release-ceremony-autonomi-mldsa65-pointer";

/// Out-of-band Codeberg Releases mirror for cross-checking `release-manifest.v1.json` and
/// `SHA256SUMS` outside primary CDN infrastructure.
pub const CODEBERG_RELEASES_MIRROR_URL: &str = "https://codeberg.org/s3nomi/s3nomi_app/releases";

const INVALID_UTF8_SENTINEL: &str = "\0<invalid-non-utf8>";

/// Runtime configuration for `s3nomi_app` Web Vault URL, binary release origin, version tag,
/// optional iOS App Store / TestFlight link, optional Stripe Customer Portal hosted email-login
/// link (`STRIPE_PORTAL_LOGIN_URL`), production-required per-platform SHA-256 digests, and
/// optional `s3nomi-cli` Linux binary SHA-256 digest (`S3NOMI_SHA256_CLI`).
///
/// Validated at server startup (`validate` / `validate_production`) and hydrated deterministically
/// from `<head>` `<meta name="s3nomi-*">` tags on WASM so SSR and client-side navigation stay
/// byte-for-byte identical without `<Suspense>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppReleaseConfig {
    pub web_app_url: String,
    pub releases_base_url: String,
    pub app_version: String,
    pub ios_app_url: Option<String>,
    pub stripe_portal_login_url: Option<String>,
    pub sha256_linux: Option<String>,
    pub sha256_macos: Option<String>,
    pub sha256_windows: Option<String>,
    pub sha256_android: Option<String>,
    pub sha256_cli: Option<String>,
}

impl Default for AppReleaseConfig {
    fn default() -> Self {
        Self {
            web_app_url: DEFAULT_WEB_APP_URL.to_string(),
            releases_base_url: DEFAULT_RELEASES_BASE_URL.to_string(),
            app_version: DEFAULT_APP_VERSION.to_string(),
            ios_app_url: None,
            stripe_portal_login_url: None,
            sha256_linux: None,
            sha256_macos: None,
            sha256_windows: None,
            sha256_android: None,
            sha256_cli: None,
        }
    }
}

/// Validates a public Web App, release-asset base, or App Store URL, normalizing scheme/host case
/// and stripping trailing slashes so `{releases_base_url}/{artifact}` never emits `//`.
pub fn validate_app_external_url(
    raw_url: &str,
    var_name: &str,
    production: bool,
) -> Result<String, String> {
    if raw_url == INVALID_UTF8_SENTINEL {
        return Err(format!("{var_name} contains invalid non-UTF-8 bytes"));
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(format!("{var_name} must not be empty"));
    }
    if trimmed.len() > 512 {
        return Err(format!("{var_name} exceeds 512 characters"));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
        || trimmed.contains(['<', '>', '"', '\'', '\\', '`'])
    {
        return Err(format!(
            "{var_name} must contain only safe visible ASCII URL characters without whitespace, quotes, or backslashes"
        ));
    }
    if contains_placeholder_or_template_marker(trimmed) {
        return Err(format!(
            "{var_name} contains an unfilled placeholder or template marker"
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(format!("{var_name} must start with https://"));
    };
    let scheme_lc = scheme.to_ascii_lowercase();
    if production {
        if scheme_lc != "https" {
            return Err(format!(
                "{var_name} must use https:// in production (got {scheme_lc}://)"
            ));
        }
    } else if scheme_lc != "https" && scheme_lc != "http" {
        return Err(format!(
            "{var_name} must use https:// (or http:// in local dev)"
        ));
    }
    if rest.contains(['?', '#']) {
        return Err(format!(
            "{var_name} must not contain query parameters or fragments"
        ));
    }

    let (authority, path_raw) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!("{var_name} is missing a hostname"));
    }
    if authority.contains('@') {
        return Err(format!("{var_name} must not contain userinfo (@)"));
    }

    let authority_lc = authority.to_ascii_lowercase();
    let (host_norm, port_opt) = if let Some(after_bracket) = authority_lc.strip_prefix('[') {
        if production {
            return Err(format!(
                "{var_name} must use a public DNS hostname in production, not an IPv6 literal"
            ));
        }
        let Some((v6_str, rem)) = after_bracket.split_once(']') else {
            return Err(format!("{var_name} has an unclosed IPv6 bracket"));
        };
        let v6: std::net::Ipv6Addr = v6_str
            .parse()
            .map_err(|_| format!("{var_name} contains an invalid IPv6 literal"))?;
        if v6.is_unspecified() {
            return Err(format!("{var_name} must not use wildcard address [::]"));
        }
        let port = if rem.is_empty() {
            None
        } else {
            let Some(p_str) = rem.strip_prefix(':') else {
                return Err(format!("{var_name} has an invalid IPv6 port suffix"));
            };
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("{var_name} has an invalid port '{p_str}'"))?;
            if p == 0 {
                return Err(format!("{var_name} port must be non-zero"));
            }
            Some(p)
        };
        (format!("[{v6}]"), port)
    } else {
        let colons = authority_lc.bytes().filter(|&b| b == b':').count();
        let (host_part, port) = if colons == 0 {
            (authority_lc.as_str(), None)
        } else if colons == 1 {
            let (h, p_str) = authority_lc.split_once(':').unwrap();
            if h.is_empty() {
                return Err(format!("{var_name} is missing a hostname"));
            }
            let p: u16 = p_str
                .parse()
                .map_err(|_| format!("{var_name} has an invalid port '{p_str}'"))?;
            if p == 0 {
                return Err(format!("{var_name} port must be non-zero"));
            }
            (h, Some(p))
        } else {
            return Err(format!(
                "{var_name} contains an unbracketed IPv6 literal; wrap IPv6 in [...]"
            ));
        };

        if let Ok(v4) = host_part.parse::<std::net::Ipv4Addr>() {
            if production {
                return Err(format!(
                    "{var_name} must use a public DNS hostname in production, not raw IPv4 '{v4}'"
                ));
            }
            if v4.is_unspecified() {
                return Err(format!("{var_name} must not use wildcard address 0.0.0.0"));
            }
            (v4.to_string(), port)
        } else {
            let valid_dns = !host_part.is_empty()
                && host_part.len() <= 253
                && !host_part.starts_with('.')
                && !host_part.ends_with('.')
                && host_part.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !valid_dns {
                return Err(format!("{var_name} has an invalid hostname '{host_part}'"));
            }
            let is_always_disallowed_dummy_or_legacy = host_part == "s3nomi.io"
                || host_part.ends_with(".s3nomi.io")
                || host_part == "example.com"
                || host_part.ends_with(".example.com")
                || host_part == "example.org"
                || host_part.ends_with(".example.org")
                || host_part == "example.net"
                || host_part.ends_with(".example.net")
                || host_part.ends_with(".example")
                || host_part.ends_with(".invalid")
                || host_part.ends_with(".test");
            if is_always_disallowed_dummy_or_legacy {
                return Err(format!(
                    "{var_name} uses a reserved RFC 2606 or legacy domain '{host_part}'"
                ));
            }
            if production {
                let tld = host_part.rsplit('.').next().unwrap_or("");
                if !host_part.contains('.')
                    || tld.len() < 2
                    || !tld.bytes().all(|b| b.is_ascii_lowercase())
                    || is_reserved_or_disallowed_production_domain(host_part)
                {
                    return Err(format!(
                        "{var_name} uses a reserved, local, or disallowed domain '{host_part}' in production"
                    ));
                }
            }
            (host_part.to_string(), port)
        }
    };

    let clean_path = path_raw.trim_end_matches('/');
    if !clean_path.is_empty() {
        for seg in clean_path.split('/') {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+')
                })
            {
                return Err(format!(
                    "{var_name} contains an unsafe or non-canonical URL path segment '{seg}'"
                ));
            }
        }
    }

    let default_port = if scheme_lc == "http" { 80 } else { 443 };
    let origin = match port_opt.filter(|&p| p != default_port) {
        Some(p) => format!("{scheme_lc}://{host_norm}:{p}"),
        None => format!("{scheme_lc}://{host_norm}"),
    };
    if clean_path.is_empty() {
        Ok(origin)
    } else {
        Ok(format!("{origin}/{clean_path}"))
    }
}

/// Validates a semantic version string (`1.0.0`, `v1.0.0`, `1.2.0-rc.1`), stripping an optional
/// leading `'v'`/`'V'` and enforcing safe `[0-9A-Za-z.-]` characters so interpolated artifact
/// filenames and shell/PowerShell verification commands can never contain metacharacters.
pub fn validate_app_version(raw_ver: &str) -> Result<String, String> {
    if raw_ver == INVALID_UTF8_SENTINEL {
        return Err("S3NOMI_APP_VERSION contains invalid non-UTF-8 bytes".into());
    }
    let trimmed = raw_ver.trim();
    if trimmed.is_empty() {
        return Err("S3NOMI_APP_VERSION must not be empty".into());
    }
    if contains_placeholder_or_template_marker(trimmed) {
        return Err("S3NOMI_APP_VERSION contains a placeholder marker".into());
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.len() < 5 || stripped.len() > 48 {
        return Err(format!(
            "S3NOMI_APP_VERSION must be a semantic version such as '1.0.0' (got '{trimmed}')"
        ));
    }
    if !stripped.as_bytes()[0].is_ascii_digit()
        || stripped.ends_with(['.', '-'])
        || stripped.contains("..")
        || stripped.contains("--")
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(format!(
            "S3NOMI_APP_VERSION contains invalid version characters (got '{trimmed}')"
        ));
    }
    let core = stripped.split('-').next().unwrap_or("");
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3
        || nums
            .iter()
            .any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "S3NOMI_APP_VERSION must start with MAJOR.MINOR.PATCH digits (got '{trimmed}')"
        ));
    }
    Ok(stripped.to_string())
}

/// Validates an optional 64-character hexadecimal SHA-256 digest, rejecting placeholders and
/// synthetic dummy digests (`0000...`, `ffff...`, `0123456789abcdef...`, `deadbeef...`).
pub fn validate_sha256_digest(raw_hex: &str, var_name: &str) -> Result<String, String> {
    if raw_hex == INVALID_UTF8_SENTINEL {
        return Err(format!("{var_name} contains invalid non-UTF-8 bytes"));
    }
    let trimmed = raw_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{var_name} must be an exact 64-character hexadecimal SHA-256 digest"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let first = lower.as_bytes()[0];
    if lower.bytes().all(|b| b == first)
        || lower == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        || lower == "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    {
        return Err(format!(
            "{var_name} uses a synthetic/placeholder digest rather than a real artifact SHA-256"
        ));
    }
    Ok(lower)
}

impl AppReleaseConfig {
    #[cfg(feature = "ssr")]
    pub fn from_env() -> Self {
        Self::from_env_with(crate::orders::read_utf8_env_zeroizing)
    }

    #[cfg(feature = "ssr")]
    pub fn from_env_with<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<zeroize::Zeroizing<String>>, String>,
    {
        let (web_app_url, releases_base_url, app_version) = {
            let mut read_or_default = |var: &str, default: &str| -> String {
                match lookup(var) {
                    Err(_) => INVALID_UTF8_SENTINEL.to_string(),
                    Ok(None) => default.to_string(),
                    // Preserve explicit empty `VAR=""` overrides on required URLs/version so `validate()`
                    // flags misconfigurations instead of silently reverting to defaults.
                    Ok(Some(v)) => v.trim().to_string(),
                }
            };
            (
                read_or_default("S3NOMI_WEB_APP_URL", DEFAULT_WEB_APP_URL),
                read_or_default("S3NOMI_RELEASES_BASE_URL", DEFAULT_RELEASES_BASE_URL),
                read_or_default("S3NOMI_APP_VERSION", DEFAULT_APP_VERSION),
            )
        };

        let mut read_optional = |var: &str| -> Option<String> {
            match lookup(var) {
                Err(_) => Some(INVALID_UTF8_SENTINEL.to_string()),
                Ok(None) => None,
                Ok(Some(v)) => {
                    let t = v.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
            }
        };

        Self {
            web_app_url,
            releases_base_url,
            app_version,
            ios_app_url: read_optional("S3NOMI_IOS_APP_URL"),
            stripe_portal_login_url: read_optional("STRIPE_PORTAL_LOGIN_URL"),
            sha256_linux: read_optional("S3NOMI_SHA256_LINUX"),
            sha256_macos: read_optional("S3NOMI_SHA256_MACOS"),
            sha256_windows: read_optional("S3NOMI_SHA256_WINDOWS"),
            sha256_android: read_optional("S3NOMI_SHA256_ANDROID"),
            sha256_cli: read_optional("S3NOMI_SHA256_CLI"),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        self.validate_inner(false)
    }

    pub fn validate_production(&self) -> Vec<String> {
        self.validate_inner(true)
    }

    fn validate_inner(&self, production: bool) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(e) =
            validate_app_external_url(&self.web_app_url, "S3NOMI_WEB_APP_URL", production)
        {
            problems.push(e);
        }
        if let Err(e) = validate_app_external_url(
            &self.releases_base_url,
            "S3NOMI_RELEASES_BASE_URL",
            production,
        ) {
            problems.push(e);
        }
        if let Err(e) = validate_app_version(&self.app_version) {
            problems.push(e);
        }
        if let Some(ref ios) = self.ios_app_url
            && let Err(e) = validate_app_external_url(ios, "S3NOMI_IOS_APP_URL", production)
        {
            problems.push(e);
        }
        if let Some(ref portal_login) = self.stripe_portal_login_url {
            match validate_app_external_url(portal_login, "STRIPE_PORTAL_LOGIN_URL", production) {
                Ok(norm) if production && norm.to_ascii_lowercase().contains("/p/login/test_") => {
                    problems.push(
                        "STRIPE_PORTAL_LOGIN_URL uses a test-mode Stripe Customer Portal link (/p/login/test_...) in production"
                            .into(),
                    );
                }
                Ok(_) => {}
                Err(e) => problems.push(e),
            }
        }
        for (opt_hash, var) in [
            (&self.sha256_linux, "S3NOMI_SHA256_LINUX"),
            (&self.sha256_macos, "S3NOMI_SHA256_MACOS"),
            (&self.sha256_windows, "S3NOMI_SHA256_WINDOWS"),
            (&self.sha256_android, "S3NOMI_SHA256_ANDROID"),
        ] {
            match opt_hash {
                Some(h) => {
                    if let Err(e) = validate_sha256_digest(h, var) {
                        problems.push(e);
                    }
                }
                None if production => {
                    problems.push(format!(
                        "{var} must be set to a verified 64-character hexadecimal SHA-256 digest in production"
                    ));
                }
                None => {}
            }
        }
        if let Some(h) = &self.sha256_cli
            && let Err(e) = validate_sha256_digest(h, "S3NOMI_SHA256_CLI")
        {
            problems.push(e);
        }
        problems
    }

    /// Defense-in-depth sanitizer ensuring rendered links, artifact filenames, and verification
    /// shell snippets never emit unsafe schemes, control bytes, shell metacharacters, or dummy
    /// hashes even when running in non-strict `DEV` mode with malformed environment variables.
    pub fn sanitized_for_render(&self) -> Self {
        let web_app_url = validate_app_external_url(&self.web_app_url, "S3NOMI_WEB_APP_URL", false)
            .unwrap_or_else(|_| DEFAULT_WEB_APP_URL.to_string());
        let releases_base_url =
            validate_app_external_url(&self.releases_base_url, "S3NOMI_RELEASES_BASE_URL", false)
                .unwrap_or_else(|_| DEFAULT_RELEASES_BASE_URL.to_string());
        let app_version = validate_app_version(&self.app_version)
            .unwrap_or_else(|_| DEFAULT_APP_VERSION.to_string());
        let ios_app_url = self
            .ios_app_url
            .as_deref()
            .and_then(|u| validate_app_external_url(u, "S3NOMI_IOS_APP_URL", false).ok());
        let stripe_portal_login_url = self
            .stripe_portal_login_url
            .as_deref()
            .and_then(|u| validate_app_external_url(u, "STRIPE_PORTAL_LOGIN_URL", false).ok());
        let sha256_linux = self
            .sha256_linux
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_LINUX").ok());
        let sha256_macos = self
            .sha256_macos
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_MACOS").ok());
        let sha256_windows = self
            .sha256_windows
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_WINDOWS").ok());
        let sha256_android = self
            .sha256_android
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_ANDROID").ok());
        let sha256_cli = self
            .sha256_cli
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_CLI").ok());

        Self {
            web_app_url,
            releases_base_url,
            app_version,
            ios_app_url,
            stripe_portal_login_url,
            sha256_linux,
            sha256_macos,
            sha256_windows,
            sha256_android,
            sha256_cli,
        }
    }

    /// Extracts the normalized `scheme://authority` origin of `stripe_portal_login_url` when set,
    /// allowing CSP `form-action` to authorize custom Stripe Billing Portal domains alongside
    /// `https://billing.stripe.com`.
    pub fn portal_login_origin(&self) -> Option<String> {
        let valid = validate_app_external_url(
            self.stripe_portal_login_url.as_deref()?,
            "STRIPE_PORTAL_LOGIN_URL",
            false,
        )
        .ok()?;
        let (scheme, rest) = valid.split_once("://")?;
        let authority = rest.split('/').next()?;
        if authority.is_empty() {
            None
        } else {
            Some(format!("{scheme}://{authority}"))
        }
    }

    pub fn linux_filename(&self) -> String {
        format!("s3nomi-app-{}-linux-x86_64.tar.gz", self.app_version)
    }

    pub fn macos_filename(&self) -> String {
        format!("s3nomi-app-{}-macos-universal.dmg", self.app_version)
    }

    pub fn windows_filename(&self) -> String {
        format!("s3nomi-app-{}-windows-x86_64.zip", self.app_version)
    }

    pub fn android_filename(&self) -> String {
        format!("s3nomi-app-{}-android-universal.apk", self.app_version)
    }

    pub fn cli_linux_filename(&self) -> String {
        format!("s3nomi-cli-{}-linux-x86_64.tar.gz", self.app_version)
    }

    pub fn sha256sums_url(&self) -> String {
        format!("{}/SHA256SUMS", self.releases_base_url)
    }

    pub fn release_manifest_url(&self) -> String {
        format!("{}/release-manifest.v1.json", self.releases_base_url)
    }
}

#[cfg(feature = "hydrate")]
static HYDRATED_APP_RELEASE_CONFIG: std::sync::OnceLock<AppReleaseConfig> =
    std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
fn read_app_release_config_from_dom_meta() -> AppReleaseConfig {
    use crate::legal::read_dom_meta_content;
    let web_app_url = read_dom_meta_content(META_WEB_APP_URL)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_WEB_APP_URL.to_string());
    let releases_base_url = read_dom_meta_content(META_RELEASES_URL)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASES_BASE_URL.to_string());
    let app_version = read_dom_meta_content(META_APP_VERSION)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_APP_VERSION.to_string());
    let ios_app_url = read_dom_meta_content(META_IOS_URL).filter(|s| !s.trim().is_empty());
    let stripe_portal_login_url =
        read_dom_meta_content(META_PORTAL_LOGIN_URL).filter(|s| !s.trim().is_empty());
    let sha256_linux = read_dom_meta_content(META_SHA256_LINUX).filter(|s| !s.trim().is_empty());
    let sha256_macos = read_dom_meta_content(META_SHA256_MACOS).filter(|s| !s.trim().is_empty());
    let sha256_windows =
        read_dom_meta_content(META_SHA256_WINDOWS).filter(|s| !s.trim().is_empty());
    let sha256_android =
        read_dom_meta_content(META_SHA256_ANDROID).filter(|s| !s.trim().is_empty());
    let sha256_cli = read_dom_meta_content(META_SHA256_CLI).filter(|s| !s.trim().is_empty());

    AppReleaseConfig {
        web_app_url,
        releases_base_url,
        app_version,
        ios_app_url,
        stripe_portal_login_url,
        sha256_linux,
        sha256_macos,
        sha256_windows,
        sha256_android,
        sha256_cli,
    }
    .sanitized_for_render()
}

/// Synchronously caches SSR-emitted `<meta name="s3nomi-*">` app/release tags in WASM prior to
/// `hydrate_body(App)` so hydration and SPA transitions (`<A href="/download">`) match SSR.
#[cfg(feature = "hydrate")]
pub fn init_hydrated_app_release_config_from_dom() {
    let _ = HYDRATED_APP_RELEASE_CONFIG.get_or_init(read_app_release_config_from_dom_meta);
}

/// Resolves the active sanitized `AppReleaseConfig` across both SSR and WASM hydration.
pub fn active_app_release_config() -> AppReleaseConfig {
    if let Some(cfg) = use_context::<AppReleaseConfig>() {
        return cfg.sanitized_for_render();
    }
    #[cfg(feature = "hydrate")]
    {
        HYDRATED_APP_RELEASE_CONFIG
            .get_or_init(read_app_release_config_from_dom_meta)
            .clone()
    }
    #[cfg(not(feature = "hydrate"))]
    {
        AppReleaseConfig::default()
    }
}

/// Reusable `s3nomi_app` onboarding card for `/welcome` (pre-claim, live revealed secret, and post-claim views).
/// Uses `target="_blank" rel="noopener noreferrer"` on external/download links so subscribers
/// never accidentally navigate away from their active checkout/claim session tab.
#[component]
pub fn WelcomeAppQuickstart(
    endpoint_url: String,
    tenant_id: String,
    bucket: String,
    access_key: String,
    secret_claimable: bool,
    #[prop(optional)] revealed_secret: Option<zeroize::Zeroizing<String>>,
    #[prop(optional)] hydrated: Option<RwSignal<bool>>,
) -> impl IntoView {
    let rel = active_app_release_config();
    let web_url = rel.web_app_url;
    let tid_warn = tenant_id.clone();
    let hydrated_sig = hydrated.unwrap_or_else(|| RwSignal::new(false));
    let ep_copy = zeroize::Zeroizing::new(endpoint_url.clone());
    let tid_copy = zeroize::Zeroizing::new(tenant_id.clone());
    let bkt_copy = zeroize::Zeroizing::new(bucket.clone());
    let ak_copy = zeroize::Zeroizing::new(access_key.clone());

    view! {
        <div class="creds-card" id="app-quickstart">
            <h2>"Quickstart with the S3nomi App (Desktop, Mobile & Web)"</h2>
            <p class="alert" role="note">
                "Back up your "<code>"Tenant ID"</code>" ("<code>{tid_warn}</code>
                ") and Master Passphrase together! The S3nomi app (v3 vault) derives its 256-bit Argon2id master key ("
                <code>"m = 64 MiB, t = 3, p = 1"</code>
                ") using a 16-byte salt bound to your exact case-sensitive "<code>"Tenant ID"</code>" ("
                <code>"s3nomi-v3-argon2id-tenant-salt"</code>
                "). Losing or changing either your "<code>"Tenant ID"</code>
                " or your Master Passphrase makes your encrypted vault objects permanently undecryptable."
            </p>
            <p>
                "Open the S3nomi app (or Web Vault), navigate to "<strong>"Connection & Vault"</strong>
                " ("<code>"S3nomi Zero-Knowledge Vault"</code>"), and enter:"
            </p>
            <dl class="creds-grid">
                {(!endpoint_url.is_empty()).then(|| view! {
                    <dt>"S3nomi Gateway Endpoint URL"</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code>{endpoint_url}</code>
                            <CopyButton
                                value=ep_copy
                                aria_label="Copy S3nomi Gateway Endpoint URL"
                                hydrated=hydrated_sig
                            />
                        </span>
                    </dd>
                })}
                {(!tenant_id.is_empty()).then(|| view! {
                    <dt>"Tenant ID (v3 Vault Salt)"</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code>{tenant_id}</code>
                            <CopyButton
                                value=tid_copy
                                aria_label="Copy Tenant ID"
                                hydrated=hydrated_sig
                            />
                        </span>
                        " — save alongside your Master Passphrase"
                    </dd>
                })}
                {(!bucket.is_empty()).then(|| view! {
                    <dt>"Default Bucket"</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code>{bucket}</code>
                            <CopyButton
                                value=bkt_copy
                                aria_label="Copy Default Bucket"
                                hydrated=hydrated_sig
                            />
                        </span>
                    </dd>
                })}
                {(!access_key.is_empty()).then(|| view! {
                    <dt>"AWS Access Key ID"</dt>
                    <dd>
                        <span class="cred-dd-row">
                            <code>{access_key}</code>
                            <CopyButton
                                value=ak_copy
                                aria_label="Copy AWS Access Key ID"
                                hydrated=hydrated_sig
                            />
                        </span>
                    </dd>
                })}
                <dt>"AWS Secret Access Key"</dt>
                <dd>
                    {match revealed_secret {
                        Some(sk) => {
                            let sk_display = sk.as_str().to_owned();
                            view! {
                                <span class="cred-dd-row">
                                    <code>{sk_display}</code>
                                    <CopyButton
                                        value=sk
                                        aria_label="Copy AWS Secret Access Key"
                                        hydrated=hydrated_sig
                                    />
                                </span>
                            }.into_any()
                        }
                        None if secret_claimable => {
                            "Click \"Reveal One-Time Secret Key\" above when you are ready to copy and paste it.".into_any()
                        }
                        None => {
                            "Paste the 40-character AWS_SECRET_ACCESS_KEY you saved during your one-time claim.".into_any()
                        }
                    }}
                </dd>
                <dt>"Client-Side Master Passphrase"</dt>
                <dd>
                    "Choose a strong zero-knowledge passphrase (confirmed twice via "
                    <code>"Confirm Passphrase"</code>
                    " when initializing a new bucket's "<code>".s3nomi-vault-canary.v3"</code>
                    " sentinel), then click "<strong>"Connect to Gateway"</strong>"."
                </dd>
            </dl>
            <p class="fine">
                <span>
                    "Tip: Click "<strong>"Connect to Gateway"</strong>
                    "—do not click \"Start Local S3nomi Server\" (which is only for local offline gateway development). \
                     Files uploaded through "<code>"s3nomi_app"</code>" or shared-core "<code>"s3nomi-cli"</code>
                    " are encrypted automatically in-place with 8 MiB STREAM ChaCha20-Poly1305 ("
                    <code>"S3N\\x03"</code>"), so do not pre-encrypt them with "<code>"age"</code>"."
                </span>
            </p>
            <p class="fine">
                <span>
                    "Path & key privacy: Both "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                    " ("<code>"open-share"</code>", "<code>"audit-web"</code>") share prefix-preserving \
                     SIV path encryption with zero GUI/CLI path collisions alongside your opaque "
                    <code>"sn-<16-char-base32>"</code>" bucket. "
                </span>
                <span>
                    "Using external S3 tools? Pair "<code>"rclone crypt"</code>" ("
                    <code>"filename_encryption = standard"</code>" EME) and opt-in "
                    <code>"--require-opaque-keys"</code>" to keep object keys opaque, and prefer "
                    <code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>") hybrid "
                    <code>"X25519 + ML-KEM-768"</code>" recipients over classical "<code>"age1..."</code>"."
                </span>
            </p>
            <p class="fine">
                <span>
                    <strong>"Grover passphrase bound & Web-Vault trust boundary: "</strong>
                    "Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys ("
                    <code>"ChaCha20-Poly1305"</code>", 256-bit keyless "<code>"Vault Key"</code>
                    " / 24-word BIP-39 Recovery Kit, and "<code>"age-keygen -pq"</code>" "
                    <code>"age1pq1..."</code>" recipients) retain 128-bit post-quantum security, \
                     whereas Master Passphrase Mode or "<code>"age -p"</code>
                    " passphrases should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words). "
                </span>
                <span>
                    "Unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                    " binaries (verified once offline against 2-of-2 "
                    <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                </span>
                <span>
                    "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                    "), the browser Web Vault ("<code>{web_url.clone()}</code>
                    ") inherently trusts the live HTTPS web origin on each load—high-assurance users \
                     should run "<code>{format!("s3nomi-cli audit-web {web_url}")}</code>
                    " first or use verified native binaries."
                </span>
            </p>
            <div class="cta-row">
                <a
                    class="btn btn-primary"
                    href="/download#platforms"
                    target="_blank"
                    rel="noopener noreferrer"
                >
                    "Download S3nomi App (new tab)"
                </a>
                <a
                    class="btn btn-ghost"
                    href=web_url
                    target="_blank"
                    rel="noopener noreferrer"
                >
                    "Launch Web Vault (new tab)"
                </a>
            </div>
        </div>
    }
    .into_any()
}

#[component]
pub fn Download() -> impl IntoView {
    let cfg = active_app_release_config();
    let ver = cfg.app_version.clone();
    let web_hero_url = cfg.web_app_url.clone();
    let web_card_url = cfg.web_app_url.clone();
    let web_ios_url = cfg.web_app_url.clone();

    let linux_file = cfg.linux_filename();
    let macos_file = cfg.macos_filename();
    let windows_file = cfg.windows_filename();
    let android_file = cfg.android_filename();
    let cli_file = cfg.cli_linux_filename();

    let linux_url = format!("{}/{linux_file}", cfg.releases_base_url);
    let macos_url = format!("{}/{macos_file}", cfg.releases_base_url);
    let windows_url = format!("{}/{windows_file}", cfg.releases_base_url);
    let android_url = format!("{}/{android_file}", cfg.releases_base_url);
    let cli_url = format!("{}/{cli_file}", cfg.releases_base_url);
    let sums_url = cfg.sha256sums_url();
    let manifest_url = cfg.release_manifest_url();
    let sums_card_linux = sums_url.clone();
    let sums_card_macos = sums_url.clone();
    let sums_card_win = sums_url.clone();
    let sums_card_android = sums_url.clone();
    let web_audit_url = cfg.web_app_url.clone();

    let verify_pq_cli_snippet = format!(
        "# 1. Download the 2-of-2 post-quantum signed release manifest and SHA256SUMS\n\
         curl -fsSLO {manifest_url}\n\
         curl -fsSLO {sums_url}\n\n\
         # 2. Verify 2-of-2 attestation (offline Ed25519 + ML-DSA-65 root AND Autonomi Pointer witness)\n\
         s3nomi-cli self-verify\n\n\
         # 3. Audit the live Web Vault origin against the signed release manifest before entering keys\n\
         s3nomi-cli audit-web {web_audit_url}\n\n\
         # Cross-check against out-of-band mirror: {CODEBERG_RELEASES_MIRROR_URL}"
    );
    let verify_posix_snippet = format!(
        "# 1. Download SHA256SUMS and release-manifest.v1.json\n\
         curl -fsSLO {sums_url}\n\
         curl -fsSLO {manifest_url}\n\n\
         # 2. Verify your downloaded archive (Linux sha256sum or macOS shasum)\n\
         sha256sum --ignore-missing -c SHA256SUMS\n\
         shasum -a 256 --ignore-missing -c SHA256SUMS"
    );
    let verify_windows_snippet = format!(
        "# PowerShell: compute SHA-256 and compare against SHA256SUMS / release-manifest.v1.json\n\
         Get-FileHash .\\{windows_file} -Algorithm SHA256\n\
         Invoke-RestMethod {sums_url}\n\
         Invoke-RestMethod {manifest_url}"
    );

    view! {
        <PageMeta
            title="Download S3nomi App and Web Vault — S3nomi"
            description="Download the zero-knowledge S3nomi client (s3nomi_app) for Linux, macOS, Windows, Android, and iOS, verify SHA-256 release checksums, or launch the WebAssembly Vault."
            canonical_path="/download"
        />
        <section class="hero">
            <div class="wrap">
                <p class="eyebrow">
                    {format!("s3nomi_app v{ver} · Open-Source Pure-Rust Core (MIT OR Apache-2.0) · Zero Telemetry")}
                </p>
                <h1>"Download the S3nomi app—or launch the "<em>"Web Vault"</em>"."</h1>
                <p class="lead">
                    "Encrypt files on your device before a single byte touches the network. Available natively \
                     for Linux, macOS, Windows, Android, and iOS, or instantly in your browser via WebAssembly \
                     with 3-way keyless onboarding, 3 local vault postures (zero silent OS Keychain writes), \
                     default Out-of-Band QUIC / WebRTC Direct P2P reads (< 1.2 MiB RAM), S3G\\x01 2-of-3 \
                     Family Guardian recovery, 6 WCAG 2.1 AAA presets, and 2-of-2 post-quantum release attestation."
                </p>
                <div class="cta-row">
                    <a
                        class="btn btn-primary btn-lg"
                        href=web_hero_url
                        target="_blank"
                        rel="noopener noreferrer"
                    >
                        "Launch Web Vault"
                    </a>
                    <a class="btn btn-ghost btn-lg" href="#platforms">"Platform binaries"</a>
                    <a class="btn btn-ghost" href="#verify">"Verify PQ attestation & SHA-256"</a>
                    <a class="btn btn-ghost" href="#setup">"Connection & Vault setup"</a>
                </div>
            </div>
        </section>

        <section class="wrap section" id="platforms" aria-labelledby="platforms-title">
            <h2 id="platforms-title">{format!("Platform downloads (v{ver})")}</h2>
            <p class="lead">
                <span>
                    "Every build—including desktop, mobile, Web Vault, and shared-core "
                    <code>"s3nomi-cli"</code>" ("<code>"open-share"</code>", "<code>"audit-web"</code>
                    ", "<code>"self-verify"</code>")—shares the same pure-Rust engine: 64 MiB Argon2id v0x13, \
                     keyed BLAKE3 subkeys, 8 MiB STREAM ChaCha20-Poly1305 ("<code>"S3N\\x03"</code>
                    "), and prefix-preserving SIV path encryption with zero GUI/CLI path collisions. "
                </span>
                <span>
                    "Start via 3-way keyless onboarding (256-bit Vault Key "<code>".s3nomi-kit"</code>
                    " / 24-word BIP-39 / QR, 12-character "<code>"SLOT4-SAS4-PIN4"</code>" "
                    <code>"K7M4-9R2W-T8X3"</code>" "<code>"X-Wing"</code>
                    " pairing, or Master Passphrase) and choose 1 of 3 local vault postures (RAM-only, \
                     passphrase/PIN-encrypted profile, or explicit opt-in OS Keychain / hardware keystore—zero \
                     silent OS Keychain writes). "
                </span>
                <span>
                    "Reads default to Out-of-Band "<code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>
                    " P2P streams in "<code>"< 1.2 MiB"</code>" RAM with zero gateway egress, paired with "
                    <code>"/s/<share_id>#<capsule_key>"</code>" shares and "
                </span>
                <span>
                    <code>".s3nomi-manifest.v3"</code>" gateway-offline sovereign recovery plus "
                    <code>"S3G\\x01"</code>" 2-of-3 Shamir Family Guardian Recovery (Grandparent Preset, \
                     0 server key or guardian custody)."
                </span>
            </p>
            <ul class="cards platform-cards">
                <li class="card">
                    <p class="platform-badge">"Linux · x86_64 (GTK / Material 3)"</p>
                    <h3>"Linux Desktop"</h3>
                    <p>
                        "Standalone tarball with native zero-copy file streaming and background-isolate \
                         recursive folder transfers."
                    </p>
                    <p class="fine">
                        "Artifact: "<code>{linux_file}</code>
                        {cfg.sha256_linux.map(|h| view! {
                            <br />"SHA-256: "<code>{h}</code>
                        })}
                    </p>
                    <div class="cta-row">
                        <a class="btn btn-primary" href=linux_url rel="noopener noreferrer">
                            "Download .tar.gz"
                        </a>
                        <a class="btn btn-ghost" href=sums_card_linux rel="noopener noreferrer">
                            "SHA256SUMS"
                        </a>
                    </div>
                </li>

                <li class="card">
                    <p class="platform-badge">"macOS 12+ · Universal (Apple Silicon & Intel)"</p>
                    <h3>"macOS Universal"</h3>
                    <p>
                        "Native Cupertino shell for M-series and Intel Macs with zero-copy disk-to-S3 \
                         ciphertext streaming."
                    </p>
                    <p class="fine">
                        "Artifact: "<code>{macos_file}</code>
                        {cfg.sha256_macos.map(|h| view! {
                            <br />"SHA-256: "<code>{h}</code>
                        })}
                    </p>
                    <div class="cta-row">
                        <a class="btn btn-primary" href=macos_url rel="noopener noreferrer">
                            "Download .dmg"
                        </a>
                        <a class="btn btn-ghost" href=sums_card_macos rel="noopener noreferrer">
                            "SHA256SUMS"
                        </a>
                    </div>
                </li>

                <li class="card">
                    <p class="platform-badge">"Windows 10/11 · x86_64 (Fluent UI)"</p>
                    <h3>"Windows Desktop"</h3>
                    <p>
                        "Portable x86_64 archive with native Fluent UI shell, high-contrast forced-colors \
                         support, and multipart transfers up to ~80 GiB."
                    </p>
                    <p class="fine">
                        "Artifact: "<code>{windows_file}</code>
                        {cfg.sha256_windows.map(|h| view! {
                            <br />"SHA-256: "<code>{h}</code>
                        })}
                    </p>
                    <div class="cta-row">
                        <a class="btn btn-primary" href=windows_url rel="noopener noreferrer">
                            "Download .zip"
                        </a>
                        <a class="btn btn-ghost" href=sums_card_win rel="noopener noreferrer">
                            "SHA256SUMS"
                        </a>
                    </div>
                </li>

                <li class="card">
                    <p class="platform-badge">"Web Browser · Rust WASM + Web Workers"</p>
                    <h3>"Web Vault"</h3>
                    <p>
                        "Zero-install browser client running the Rust Argon2id + ChaCha20-Poly1305 engine \
                         in isolated WebAssembly ("<code>"COOP/COEP"</code>")—keys never leave your browser."
                    </p>
                    <p class="fine">
                        "Origin: "<code>{web_card_url.clone()}</code>
                    </p>
                    <div class="cta-row">
                        <a
                            class="btn btn-primary"
                            href=web_card_url
                            target="_blank"
                            rel="noopener noreferrer"
                        >
                            "Launch Web App"
                        </a>
                    </div>
                </li>

                <li class="card">
                    <p class="platform-badge">"Android 8.0+ · Universal APK"</p>
                    <h3>"Android"</h3>
                    <p>
                        "Signed universal APK ("<code>"com.autonomi.s3nomi"</code>") with Material 3 adaptive \
                         navigation, TalkBack live regions, and hardware keystore storage."
                    </p>
                    <p class="fine">
                        "Artifact: "<code>{android_file}</code>
                        {cfg.sha256_android.map(|h| view! {
                            <br />"SHA-256: "<code>{h}</code>
                        })}
                    </p>
                    <div class="cta-row">
                        <a class="btn btn-primary" href=android_url rel="noopener noreferrer">
                            "Download .apk"
                        </a>
                        <a class="btn btn-ghost" href=sums_card_android rel="noopener noreferrer">
                            "SHA256SUMS"
                        </a>
                    </div>
                </li>

                <li class="card">
                    <p class="platform-badge">"iOS & iPadOS 15+ · Cupertino"</p>
                    <h3>"iOS & iPadOS"</h3>
                    <p>
                        "Native Cupertino vault ("<code>"com.autonomi.s3nomi"</code>") with VoiceOver \
                         rotors and Dynamic Type up to 2.0×. Instant access is also available in mobile Safari \
                         via the Web Vault."
                    </p>
                    <div class="cta-row">
                        {match cfg.ios_app_url {
                            Some(ios_href) => view! {
                                <a
                                    class="btn btn-primary"
                                    href=ios_href
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    "Open on App Store / TestFlight"
                                </a>
                            }.into_any(),
                            None => view! {
                                <a
                                    class="btn btn-primary"
                                    href=web_ios_url
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    "Open Web Vault on iOS"
                                </a>
                            }.into_any(),
                        }}
                    </div>
                </li>
            </ul>
        </section>

        <section class="band" id="verify" aria-labelledby="verify-title">
            <div class="wrap narrow prose">
                <h2 id="verify-title">"Verify 2-of-2 post-quantum release attestation & SHA-256 checksums"</h2>
                <p>
                    "Releases use a 2-of-2 split-trust hybrid post-quantum attestation—requiring both \
                     our air-gapped offline composite "<code>"Ed25519 + FIPS 204 ML-DSA-65"</code>
                    " signature in "
                    <a href=manifest_url.clone() rel="noopener noreferrer">
                        <code>"release-manifest.v1.json"</code>
                    </a>
                    " and the independent decentralized Autonomi "<code>"ML-DSA-65"</code>" "
                    <code>"Pointer"</code>" witness—with zero classical PGP or single-CDN trust. \
                     Cross-check "
                    <a href=sums_url.clone() rel="noopener noreferrer"><code>"SHA256SUMS"</code></a>
                    " and "
                    <a href=manifest_url.clone() rel="noopener noreferrer">
                        <code>"release-manifest.v1.json"</code>
                    </a>
                    " against the out-of-band "
                    <a href=CODEBERG_RELEASES_MIRROR_URL target="_blank" rel="noopener noreferrer">
                        "Codeberg Releases mirror"
                    </a>
                    " before entering your S3 credentials or Master Passphrase."
                </p>
                <dl class="creds-grid">
                    <dt>"Release Root Fingerprint (Ed25519 + ML-DSA-65 BLAKE3)"</dt>
                    <dd><code>{RELEASE_ROOT_COMPOSITE_FINGERPRINT}</code></dd>
                    <dt>"Autonomi ML-DSA-65 Pointer Witness Address"</dt>
                    <dd><code>{RELEASE_AUTONOMI_POINTER_WITNESS}</code></dd>
                    <dt>"Signed Release Manifest"</dt>
                    <dd>
                        <a href=manifest_url.clone() rel="noopener noreferrer">
                            <code>"release-manifest.v1.json"</code>
                        </a>
                    </dd>
                    <dt>"SHA-256 Checksums"</dt>
                    <dd>
                        <a href=sums_url.clone() rel="noopener noreferrer">
                            <code>"SHA256SUMS"</code>
                        </a>
                    </dd>
                    <dt>"Out-of-Band Codeberg Mirror"</dt>
                    <dd>
                        <a href=CODEBERG_RELEASES_MIRROR_URL target="_blank" rel="noopener noreferrer">
                            {CODEBERG_RELEASES_MIRROR_URL}
                        </a>
                    </dd>
                    {cfg.sha256_cli.map(|h| view! {
                        <dt>"s3nomi-cli (Linux x86_64)"</dt>
                        <dd>
                            <a href=cli_url rel="noopener noreferrer">
                                <code>{cli_file}</code>
                            </a>
                            <br />"SHA-256: "<code>{h}</code>
                        </dd>
                    })}
                </dl>
                <h3>"2-of-2 Post-Quantum & Web Vault verification (s3nomi-cli)"</h3>
                <pre tabindex="0" aria-label="s3nomi-cli 2-of-2 post-quantum release and Web Vault audit commands">
                    <code>{verify_pq_cli_snippet}</code>
                </pre>
                <h3>"Linux & macOS"</h3>
                <pre tabindex="0" aria-label="Linux and macOS SHA-256 verification commands">
                    <code>{verify_posix_snippet}</code>
                </pre>
                <h3>"Windows PowerShell"</h3>
                <pre tabindex="0" aria-label="Windows PowerShell SHA-256 verification commands">
                    <code>{verify_windows_snippet}</code>
                </pre>
                <p class="fine">
                    <span>
                        <strong>"Browser Web-Vault origin trust vs. native binary verification: "</strong>
                        "Unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                        " binaries (verified once offline against 2-of-2 "
                        <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                    </span>
                    <span>
                        "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                        "), the browser Web Vault ("<code>{web_audit_url.clone()}</code>
                        ") inherently trusts the live HTTPS web origin on each load. "
                    </span>
                    <span>
                        "High-assurance users should audit the live origin first with "
                        <code>{format!("s3nomi-cli audit-web {web_audit_url}")}</code>
                        " or use verified native binaries."
                    </span>
                </p>
            </div>
        </section>

        <section class="wrap section narrow prose" id="setup" aria-labelledby="setup-title">
            <h2 id="setup-title">"Connecting "<code>"s3nomi_app"</code>" to your S3nomi account"</h2>
            <p>
                "After subscribing on the "<A href="/pricing">"Pricing page"</A>
                ", your post-checkout Welcome screen displays your S3 credentials and "
                <code>"Tenant ID"</code>". Open "<code>"s3nomi_app"</code>", select the "
                <strong>"Connection & Vault"</strong>" tab ("<code>"S3nomi Zero-Knowledge Vault"</code>
                "), and populate the six fields:"
            </p>

            <p class="alert" role="note">
                "Critical zero-knowledge backup rule: Save both your exact case-sensitive "
                <code>"Tenant ID"</code>" ("<code>"cus_..."</code>
                ") and your Master Passphrase together in your password manager! "
                <code>"s3nomi_app"</code>" v3 derives its 256-bit Argon2id master key ("
                <code>"m = 64 MiB, t = 3, p = 1"</code>") with a 16-byte salt derived from "
                <code>"blake3::derive_key(\"s3nomi-v3-argon2id-tenant-salt\", tenant_id.trim())"</code>
                ". If either your "<code>"Tenant ID"</code>
                " or your Master Passphrase is lost or altered, a different key is derived and existing vault objects cannot be decrypted."
            </p>

            <ol>
                <li>
                    <strong>"S3nomi Gateway Endpoint URL:"</strong>
                    " Enter the "<code>"S3 Endpoint URL"</code>" from your Welcome screen (default "
                    <code>"https://s3.s3nomi.net"</code>")."
                </li>
                <li>
                    <strong>"Tenant ID:"</strong>
                    " Enter your exact case-sensitive "<code>"Tenant ID"</code>" ("<code>"cus_..."</code>
                    "). Keep this backed up alongside your Master Passphrase."
                </li>
                <li>
                    <strong>"Default Bucket:"</strong>
                    " Enter your opaque CSPRNG provisioned bucket name (format "
                    <code>"sn-<16-char-base32>"</code>", e.g. "<code>"sn-a7k9m2p4q8r3t5v2"</code>")."
                </li>
                <li>
                    <strong>"AWS Access Key ID:"</strong>
                    " Enter your "<code>"AKIA..."</code>" access key."
                </li>
                <li>
                    <strong>"AWS Secret Access Key:"</strong>
                    " Paste the 40-character secret key revealed once on your Welcome screen."
                </li>
                <li>
                    <span>
                        <strong>"Client-Side Master Passphrase (Zero-Knowledge):"</strong>
                        " Enter a high-entropy passphrase (≥ 256 bits of entropy, i.e. ≥ 20 random \
                         Diceware/EFF words, so Master Passphrase Mode matches the 128-bit post-quantum \
                         security of 256-bit "<code>"ChaCha20-Poly1305"</code>" and 256-bit keyless "
                        <code>"Vault Key"</code>" / 24-word BIP-39 Recovery Kits under Grover's 2^(n/2) bound). "
                    </span>
                    <span>
                        "When connecting to a new empty bucket, "<code>"s3nomi_app"</code>
                        " asks you to confirm it twice ("<code>"Confirm Passphrase"</code>
                        ") and writes an encrypted "<code>".s3nomi-vault-canary.v3"</code>
                        " sentinel so future sessions immediately detect passphrase or "
                        <code>"Tenant ID"</code>" typos before uploading."
                    </span>
                </li>
            </ol>
            <p>
                "Click "<strong>"Connect to Gateway"</strong>
                " to unlock your vault. Do not click \"Start Local S3nomi Server\" (that developer utility launches a local loopback daemon rather than connecting to your cloud S3nomi account), and do not pre-encrypt files with "
                <code>"age"</code>" when uploading through "<code>"s3nomi_app"</code>" or shared-core "
                <code>"s3nomi-cli"</code>"."
            </p>
            <p>
                <span>
                    <strong>"3-way keyless onboarding & 3 local vault postures: "</strong>
                    "Initialize or unlock with a 256-bit Vault Key ("<code>".s3nomi-kit"</code>
                    " / 24-word BIP-39 Recovery Kit / QR), 12-character "<code>"SLOT4-SAS4-PIN4"</code>
                    " ("<code>"K7M4-9R2W-T8X3"</code>") "<code>"X-Wing"</code>" ("
                    <code>"X25519 + ML-KEM-768"</code>") cross-device pairing, or a local Master Passphrase. "
                </span>
                <span>
                    "Choose RAM-only session unlock, a local passphrase/PIN-encrypted vault profile, or explicit \
                     opt-in OS Keychain / hardware keystore persistence—S3nomi never writes secrets silently to \
                     the OS Keychain."
                </span>
            </p>
            <p>
                <span>
                    <strong>"Out-of-Band P2P, shares & S3G\\x01 Family Guardian recovery: "</strong>
                    "Downloads default to Out-of-Band "<code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>
                    " P2P reads bounded under "<code>"< 1.2 MiB"</code>" RAM with zero gateway egress, "
                    <code>"/s/<share_id>#<capsule_key>"</code>" ("<code>"S3S\\x01"</code>
                    ") keeps decryption fragments client-side, and "<code>".s3nomi-manifest.v3"</code>
                    " snapshots enable gateway-offline sovereign recovery. "
                </span>
                <span>
                    "Enable "<code>"S3G\\x01"</code>" 2-of-3 Information-Theoretic Shamir Family Guardian \
                     Recovery ("<strong>"Grandparent Preset"</strong>": printed Fridge Safety Card + remote "
                    <code>"SLOT4-SAS4-PIN4"</code>" "<code>"X-Wing"</code>" phone-call rescue + 2-scan offline \
                     optical rescue) with "<strong>"0"</strong>" server key or guardian custody."
                </span>
            </p>
            <p class="fine">
                <span>
                    "Both "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                    " ("<code>"open-share"</code>", "<code>"audit-web"</code>") share prefix-preserving \
                     SIV path encryption so GUI and CLI uploads never collide on object keys. "
                </span>
                <span>
                    "For third-party S3 tools, pair "<code>"rclone crypt"</code>" ("
                    <code>"filename_encryption = standard"</code>" EME) and opt-in "
                    <code>"--require-opaque-keys"</code>" so filenames stay encrypted too, and prefer "
                    <code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>") hybrid "
                    <code>"X25519 + ML-KEM-768"</code>" recipients (or "<code>"age -p"</code>
                    " with ≥ 20 random Diceware/EFF words / ≥ 256 bits of entropy under Grover's 2^(n/2) bound)."
                </span>
            </p>
            <p>
                "Building custom S3 or direct-Autonomi integrations instead? Read the "
                <A href="/docs">"Developer documentation"</A>"."
            </p>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_prod_sha256s() -> (String, String, String, String, String) {
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3".into(),
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c".into(),
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730".into(),
            "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2".into(),
        )
    }

    #[test]
    fn app_release_config_validates_urls_versions_sha256_and_sanitizes_invalid_dev_inputs() {
        let def = AppReleaseConfig::default();
        assert!(def.validate().is_empty());
        let def_prod_errs = def.validate_production();
        assert_eq!(def_prod_errs.len(), 4, "got: {def_prod_errs:?}");
        for req_var in [
            "S3NOMI_SHA256_LINUX",
            "S3NOMI_SHA256_MACOS",
            "S3NOMI_SHA256_WINDOWS",
            "S3NOMI_SHA256_ANDROID",
        ] {
            assert!(
                def_prod_errs.iter().any(|e| e.contains(req_var)),
                "missing error for {req_var}: {def_prod_errs:?}"
            );
        }
        assert_eq!(def.linux_filename(), "s3nomi-app-1.0.0-linux-x86_64.tar.gz");
        assert_eq!(def.macos_filename(), "s3nomi-app-1.0.0-macos-universal.dmg");
        assert_eq!(
            def.windows_filename(),
            "s3nomi-app-1.0.0-windows-x86_64.zip"
        );
        assert_eq!(
            def.android_filename(),
            "s3nomi-app-1.0.0-android-universal.apk"
        );
        assert_eq!(
            def.cli_linux_filename(),
            "s3nomi-cli-1.0.0-linux-x86_64.tar.gz"
        );
        assert_eq!(
            def.sha256sums_url(),
            "https://releases.s3nomi.net/v1.0.0/SHA256SUMS"
        );
        assert_eq!(
            def.release_manifest_url(),
            "https://releases.s3nomi.net/v1.0.0/release-manifest.v1.json"
        );

        let (sha_lin, sha_mac, sha_win, sha_and, sha_cli) = test_prod_sha256s();

        // Leading 'v' on version and trailing '/' on URLs normalize cleanly; `sha256_cli` is optional in PROD
        let valid_custom = AppReleaseConfig {
            web_app_url: "https://app.s3nomi.net/".into(),
            releases_base_url: "https://github.com/s3nomi/s3nomi_app/releases/download/v1.2.3/"
                .into(),
            app_version: "v1.2.3-rc.1".into(),
            ios_app_url: Some("https://apps.apple.com/us/app/s3nomi/id1234567890".into()),
            stripe_portal_login_url: Some(
                "https://billing.stripe.com/p/login/live_abc123def456/".into(),
            ),
            sha256_linux: Some(sha_lin.to_ascii_uppercase()),
            sha256_macos: Some(sha_mac.clone()),
            sha256_windows: Some(sha_win.clone()),
            sha256_android: Some(sha_and.clone()),
            sha256_cli: None,
        };
        assert!(
            valid_custom.validate_production().is_empty(),
            "got: {:?}",
            valid_custom.validate_production()
        );
        let valid_with_cli = AppReleaseConfig {
            sha256_cli: Some(sha_cli.to_ascii_uppercase()),
            ..valid_custom.clone()
        };
        assert!(valid_with_cli.validate_production().is_empty());
        let norm = valid_with_cli.sanitized_for_render();
        assert_eq!(norm.web_app_url, "https://app.s3nomi.net");
        assert_eq!(
            norm.releases_base_url,
            "https://github.com/s3nomi/s3nomi_app/releases/download/v1.2.3"
        );
        assert_eq!(norm.app_version, "1.2.3-rc.1");
        assert_eq!(
            norm.stripe_portal_login_url.as_deref(),
            Some("https://billing.stripe.com/p/login/live_abc123def456")
        );
        assert_eq!(
            norm.portal_login_origin().as_deref(),
            Some("https://billing.stripe.com")
        );
        assert_eq!(norm.sha256_linux.as_deref(), Some(sha_lin.as_str()));
        assert_eq!(norm.sha256_cli.as_deref(), Some(sha_cli.as_str()));

        // `http://` loopback and `/p/login/test_...` are allowed in DEV (`validate()`), rejected in PROD (`validate_production()`)
        let dev_http = AppReleaseConfig {
            web_app_url: "http://127.0.0.1:8090".into(),
            releases_base_url: "http://localhost:8091/v1.0.0".into(),
            stripe_portal_login_url: Some("https://billing.stripe.com/p/login/test_dev123".into()),
            sha256_linux: Some(sha_lin.clone()),
            sha256_macos: Some(sha_mac.clone()),
            sha256_windows: Some(sha_win.clone()),
            sha256_android: Some(sha_and.clone()),
            ..Default::default()
        };
        assert!(dev_http.validate().is_empty(), "{:?}", dev_http.validate());
        let prod_errs = dev_http.validate_production();
        assert_eq!(prod_errs.len(), 3, "{prod_errs:?}");

        // Placeholders, `s3nomi.io`, `example.com`, bad semver, shell-injection chars, and dummy hashes fail!
        let bad = AppReleaseConfig {
            web_app_url: "https://app.s3nomi.io".into(),
            releases_base_url: "https://releases.example.com/[VERSION]".into(),
            app_version: "1.0.0; rm -rf /".into(),
            ios_app_url: Some("javascript:alert(1)".into()),
            stripe_portal_login_url: Some("https://billing.s3nomi.io/p/login/live_123".into()),
            sha256_linux: Some("0".repeat(64)),
            sha256_macos: Some("deadbeef".repeat(8)),
            sha256_windows: Some("not-a-64-char-hex-digest".into()),
            sha256_android: Some(INVALID_UTF8_SENTINEL.into()),
            sha256_cli: Some("0123456789abcdef".repeat(4)),
        };
        assert!(!bad.validate().is_empty());
        let bad_errs = bad.validate_production();
        assert_eq!(
            bad_errs.len(),
            10,
            "expected all 10 fields flagged: {bad_errs:?}"
        );

        // Defense-in-depth `sanitized_for_render()` strips every unsafe field back to safe defaults
        let safe = bad.sanitized_for_render();
        assert_eq!(safe.web_app_url, DEFAULT_WEB_APP_URL);
        assert_eq!(safe.releases_base_url, DEFAULT_RELEASES_BASE_URL);
        assert_eq!(safe.app_version, DEFAULT_APP_VERSION);
        assert!(safe.ios_app_url.is_none());
        assert!(safe.stripe_portal_login_url.is_none());
        assert!(safe.sha256_linux.is_none());
        assert!(safe.sha256_macos.is_none());
        assert!(safe.sha256_windows.is_none());
        assert!(safe.sha256_android.is_none());
        assert!(safe.sha256_cli.is_none());

        #[cfg(feature = "ssr")]
        {
            // Explicit empty `S3NOMI_WEB_APP_URL=""` is preserved so `validate()` flags it, while
            // empty optional `S3NOMI_IOS_APP_URL="   "` cleanly resolves to `None` and non-UTF-8 fails closed.
            let env_cfg = AppReleaseConfig::from_env_with(|k| match k {
                "S3NOMI_WEB_APP_URL" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
                "S3NOMI_IOS_APP_URL" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
                "S3NOMI_SHA256_MACOS" => Err("invalid utf8".into()),
                "S3NOMI_SHA256_CLI" => Err("invalid utf8 cli".into()),
                _ => Ok(None),
            });
            assert!(env_cfg.ios_app_url.is_none());
            assert!(
                env_cfg
                    .validate()
                    .iter()
                    .any(|e| e.contains("S3NOMI_SHA256_CLI contains invalid non-UTF-8"))
            );
            let env_errs = env_cfg.validate_production();
            assert_eq!(env_errs.len(), 6, "{env_errs:?}");
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_WEB_APP_URL must not be empty"))
            );
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_SHA256_MACOS contains invalid non-UTF-8"))
            );
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_SHA256_CLI contains invalid non-UTF-8"))
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn download_ssr_renders_all_platforms_checksums_tenant_salt_warning_and_custom_overrides()
    {
        let (sha_lin, _, _, _, sha_cli) = test_prod_sha256s();
        let custom_rel = AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            releases_base_url: "https://releases.s3nomi.net/v1.4.2".into(),
            app_version: "1.4.2".into(),
            ios_app_url: Some("https://apps.apple.com/us/app/s3nomi/id987654321".into()),
            sha256_linux: Some(sha_lin.clone()),
            sha256_cli: Some(sha_cli.clone()),
            ..Default::default()
        };
        let (status, html) = crate::app::render_ssr_for_test_with_release(
            "/download",
            crate::legal::LegalConfig::default(),
            custom_rel,
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(html.contains("<title>Download S3nomi App and Web Vault — S3nomi</title>"));
        assert!(html.contains("rel=\"canonical\""));
        assert!(html.contains("href=\"https://s3nomi.net/download\""));
        assert!(html.contains("property=\"og:url\" content=\"https://s3nomi.net/download\""));
        assert!(html.contains("name=\"s3nomi-web-app-url\" content=\"https://vault.s3nomi.net\""));
        assert!(html.contains(
            "name=\"s3nomi-releases-url\" content=\"https://releases.s3nomi.net/v1.4.2\""
        ));
        assert!(html.contains("name=\"s3nomi-app-version\" content=\"1.4.2\""));
        assert!(html.contains(&format!(
            "name=\"s3nomi-sha256-linux\" content=\"{sha_lin}\""
        )));
        assert!(html.contains(&format!("name=\"s3nomi-sha256-cli\" content=\"{sha_cli}\"")));
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-linux-x86_64.tar.gz"
            )
        );
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-macos-universal.dmg"
            )
        );
        assert!(
            html.contains("https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-windows-x86_64.zip")
        );
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-android-universal.apk"
            )
        );
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-cli-1.4.2-linux-x86_64.tar.gz"
            )
        );
        assert!(html.contains(&sha_cli));
        assert!(html.contains("https://releases.s3nomi.net/v1.4.2/SHA256SUMS"));
        assert!(html.contains("https://releases.s3nomi.net/v1.4.2/release-manifest.v1.json"));
        assert!(!html.contains("SHA256SUMS.asc"));
        assert!(html.contains(RELEASE_ROOT_COMPOSITE_FINGERPRINT));
        assert!(html.contains(RELEASE_AUTONOMI_POINTER_WITNESS));
        assert!(html.contains(CODEBERG_RELEASES_MIRROR_URL));
        assert!(html.contains("s3nomi-cli self-verify"));
        assert!(html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"));
        assert!(html.contains("open-share"));
        assert!(html.contains("audit-web"));
        assert!(html.contains("SIV"));
        assert!(html.contains("rclone crypt"));
        assert!(html.contains("filename_encryption = standard"));
        assert!(html.contains("--require-opaque-keys"));
        assert!(html.contains("sn-&lt;16-char-base32&gt;") || html.contains("sn-<16-char-base32>"));
        assert!(html.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(!html.contains("s3nomi-cus-"));
        assert!(html.contains("sha256sum --ignore-missing -c SHA256SUMS"));
        assert!(html.contains("shasum -a 256 --ignore-missing -c SHA256SUMS"));
        assert!(html.contains("Get-FileHash"));
        assert!(html.contains("https://apps.apple.com/us/app/s3nomi/id987654321"));
        assert!(html.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(html.contains(".s3nomi-vault-canary.v3"));
        assert!(html.contains("Start Local S3nomi Server"));
        assert!(html.contains("id=\"platforms\""));
        assert!(html.contains("id=\"verify\""));
        assert!(html.contains("id=\"setup\""));
        assert!(html.contains("MIT OR Apache-2.0"));
        assert!(!html.contains("Code Vault"));
        assert!(!html.contains("DRM"));
        assert!(!html.contains("2,000"));
        assert!(!html.contains("$89"));
        assert!(!html.contains("$7.42"));
        assert!(!html.contains("K7M4P-9R2WT"));
        assert!(!html.contains("10-character"));

        // 6.5 positive assertions: 3-way keyless onboarding, 3 vault postures, OOB P2P < 1.2 MiB,
        // /s/<share_id>#<capsule_key>, .s3nomi-manifest.v3, S3G\x01 Family Guardians, & 2-of-2 PQ
        assert!(html.contains("3-way keyless onboarding"));
        assert!(html.contains(".s3nomi-kit"));
        assert!(html.contains("24-word BIP-39"));
        assert!(html.contains("SLOT4-SAS4-PIN4"));
        assert!(html.contains("K7M4-9R2W-T8X3"));
        assert!(html.contains("X-Wing"));
        assert!(html.contains("3 local vault postures"));
        assert!(html.contains("OS Keychain"));
        assert!(
            html.contains("zero silent OS Keychain writes")
                || html.contains("never writes secrets silently to the OS Keychain")
        );
        assert!(html.contains("QUIC"));
        assert!(html.contains("WebRTC Direct"));
        assert!(html.contains("&lt; 1.2 MiB") || html.contains("< 1.2 MiB"));
        assert!(
            html.contains("/s/&lt;share_id&gt;#&lt;capsule_key&gt;")
                || html.contains("/s/<share_id>#<capsule_key>")
        );
        assert!(html.contains(".s3nomi-manifest.v3"));
        assert!(html.contains("S3G\\x01"));
        assert!(html.contains("Grandparent Preset"));
        assert!(html.contains("Fridge Safety Card"));
        assert!(html.contains("Ed25519"));
        assert!(html.contains("ML-DSA-65"));

        // 6.12 positive & negative assertions: custom `S3NOMI_WEB_APP_URL` (`https://vault.s3nomi.net`) propagates
        // consistently into Web-Vault live-origin trust notices (with zero hardcoded `https://app.s3nomi.net` leaks!),
        // while default config renders `https://app.s3nomi.net`.
        assert_eq!(
            html.matches("s3nomi-cli audit-web https://vault.s3nomi.net")
                .count(),
            2
        );
        assert!(!html.contains("https://app.s3nomi.net"));
        assert!(html.contains("inherently trusts the live HTTPS web origin"));
        assert!(html.contains("age-keygen -pq"));
        assert!(html.contains("age1pq1..."));
        assert!(html.contains("20 random Diceware/EFF words"));
        assert!(html.contains("256 bits of entropy"));
        assert!(!html.contains("age -pq"));

        let (def_status, def_html) = crate::app::render_ssr_for_test(
            "/download",
            crate::legal::LegalConfig::default(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(def_status, axum::http::StatusCode::OK);
        assert_eq!(
            def_html
                .matches("s3nomi-cli audit-web https://app.s3nomi.net")
                .count(),
            2
        );
    }
}
