//! Cross-platform `s3nomi_app` download portal (`/download`), release/Web-Vault runtime
//! configuration (`AppReleaseConfig`), SHA-256 verification snippets, and reusable
//! Connection & Vault onboarding (`WelcomeAppQuickstart`) highlighting the v3 Argon2id
//! `Tenant ID` (`s3nomi-v3-argon2id-tenant-salt`) + Master Passphrase backup requirement.

use leptos::prelude::*;
use leptos_router::components::A;

use crate::app::{CopyButton, InlineAdvancedSwitch, InlineSimpleSwitch, PageMeta};
use crate::i18n::download::{
    download_copy, format_eyebrow, format_platforms_h2, format_web_vault_trust_notice,
};
use crate::i18n::pricing_download_simple::{download_simple_copy, welcome_simple_copy};
use crate::i18n::welcome::{format_app_quickstart_grover_note, format_app_quickstart_salt_warning};
use crate::i18n::{
    SiteLocale, active_detail_mode, active_locale, preserve_view_mode_href,
    render_prose_with_ltr_code,
};
use crate::legal::{
    contains_placeholder_or_template_marker, is_reserved_or_disallowed_production_domain,
};

pub const DEFAULT_WEB_APP_URL: &str = "https://app.s3nomi.net";
pub const S3NOMI_APP_GITHUB_URL: &str = "https://github.com/s3nomi/s3nomi_app";
pub const DEFAULT_RELEASES_BASE_URL: &str = "https://releases.s3nomi.net/v1.0.5";
pub const DEFAULT_APP_VERSION: &str = "1.0.5";

/// Derives the canonical versioned release asset base URL for a validated semantic version
/// (`https://releases.s3nomi.net/v<app_version>`).
pub fn default_releases_base_url(app_version: &str) -> String {
    format!("https://releases.s3nomi.net/v{app_version}")
}

fn is_github_release_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case("github.com")
        || host.eq_ignore_ascii_case("www.github.com")
        || host.eq_ignore_ascii_case("objects.githubusercontent.com")
}

pub const META_WEB_APP_URL: &str = "s3nomi-web-app-url";
pub const META_RELEASES_URL: &str = "s3nomi-releases-url";
pub const META_RELEASE_MANIFEST_URL: &str = "s3nomi-release-manifest-url";
pub const META_APP_VERSION: &str = "s3nomi-app-version";
pub const META_IOS_URL: &str = "s3nomi-ios-url";
pub const META_PORTAL_LOGIN_URL: &str = "s3nomi-portal-login-url";
pub const META_SHA256_LINUX: &str = "s3nomi-sha256-linux";
pub const META_SHA256_MACOS: &str = "s3nomi-sha256-macos";
pub const META_SHA256_WINDOWS: &str = "s3nomi-sha256-windows";
pub const META_SHA256_ANDROID: &str = "s3nomi-sha256-android";
pub const META_SHA256_CLI: &str = "s3nomi-sha256-cli";
pub const META_SHA256_CLI_MACOS: &str = "s3nomi-sha256-cli-macos";
pub const META_SHA256_CLI_WINDOWS: &str = "s3nomi-sha256-cli-windows";
pub const META_PLATFORM_AVAILABILITY: &str = "s3nomi-platform-availability";

/// Compiled-in BLAKE3 fingerprint of the air-gapped offline composite
/// `Ed25519 + FIPS 204 ML-DSA-65` release root public key (`../s3nomi_app` `39.2`).
pub const RELEASE_ROOT_COMPOSITE_FINGERPRINT: &str =
    "a76bacae3f24b200e7bf2a3e70ccbb35cfc33367e3fba7592e73294a15118838";

/// Decentralized Autonomi `ML-DSA-65` `Pointer` witness address corroborating each
/// `release-manifest.v1.json` outside centralized WebPKI/DNS/CDN infrastructure.
pub const RELEASE_AUTONOMI_POINTER_WITNESS: &str =
    "05b5b14ac887c3aac3b9234bb1cd857e6d95b4ba0cdf7ae1233f607c8a40569e";

/// Out-of-band Codeberg Releases mirror for cross-checking `release-manifest.v1.json` and
/// `SHA256SUMS` outside primary CDN infrastructure.
pub const CODEBERG_RELEASES_MIRROR_URL: &str = "https://codeberg.org/s3nomi/s3nomi_app/releases";

const INVALID_UTF8_SENTINEL: &str = "\0<invalid-non-utf8>";

/// Runtime configuration for `s3nomi_app` Web Vault URL, binary release origin, optional explicit
/// signed release manifest URL (`S3NOMI_RELEASE_MANIFEST_URL`), version tag, optional iOS App
/// Store / TestFlight link, optional custom Stripe Billing Portal CSP origin URL
/// (`STRIPE_PORTAL_LOGIN_URL`), primary app platform SHA-256 digests (`>= 1` required in
/// non-devnet production for staggered per-OS releases), and optional `s3nomi-cli` per-OS archive
/// SHA-256 digests (`S3NOMI_SHA256_CLI` / `S3NOMI_SHA256_CLI_LINUX`, `S3NOMI_SHA256_CLI_MACOS`,
/// `S3NOMI_SHA256_CLI_WINDOWS`).
///
/// Validated at server startup (`validate` / `validate_production`) and hydrated deterministically
/// from `<head>` `<meta name="s3nomi-*">` tags on WASM so SSR and client-side navigation stay
/// byte-for-byte identical without `<Suspense>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppReleaseConfig {
    pub web_app_url: String,
    pub releases_base_url: String,
    pub release_manifest_url: Option<String>,
    pub app_version: String,
    pub ios_app_url: Option<String>,
    pub stripe_portal_login_url: Option<String>,
    pub sha256_linux: Option<String>,
    pub sha256_macos: Option<String>,
    pub sha256_windows: Option<String>,
    pub sha256_android: Option<String>,
    pub sha256_cli: Option<String>,
    pub sha256_cli_linux: Option<String>,
    pub sha256_cli_macos: Option<String>,
    pub sha256_cli_windows: Option<String>,
    pub linux_available: bool,
    pub macos_available: bool,
    pub windows_available: bool,
    pub android_available: bool,
}

impl Default for AppReleaseConfig {
    fn default() -> Self {
        Self {
            web_app_url: DEFAULT_WEB_APP_URL.to_string(),
            releases_base_url: DEFAULT_RELEASES_BASE_URL.to_string(),
            release_manifest_url: None,
            app_version: DEFAULT_APP_VERSION.to_string(),
            ios_app_url: None,
            stripe_portal_login_url: None,
            sha256_linux: None,
            sha256_macos: None,
            sha256_windows: None,
            sha256_android: None,
            sha256_cli: None,
            sha256_cli_linux: None,
            sha256_cli_macos: None,
            sha256_cli_windows: None,
            linux_available: true,
            macos_available: true,
            windows_available: true,
            android_available: true,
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
    /// Resolves effective Web Vault and release download URLs for a request. In production or
    /// outside devnet alpha mode, returns `sanitized_for_render()` unchanged so Hetzner
    /// production always stays pinned to `https://app.s3nomi.net` and `https://releases.s3nomi.net`.
    /// In devnet alpha mode on a loopback host (`localhost`, `127.0.0.1`, `[::1]`), rewrites
    /// default/loopback-18088 Web Vault and release URLs to `http://<loopback_host>:18088` and
    /// `http://<loopback_host>:18088/releases/v<app_version>` so local VM testing works with
    /// zero manual URL drift.
    pub fn resolve_localhost_devnet_app_release_config(
        &self,
        effective_production: bool,
        devnet_alpha_mode: bool,
        site_url: &str,
        host_header: Option<&str>,
    ) -> AppReleaseConfig {
        let mut cfg = self.sanitized_for_render();
        if effective_production || !devnet_alpha_mode {
            return cfg;
        }
        let is_ascii_digits_port = |p: &str| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n > 0)
        };
        let extract_loopback_host = |authority: &str| -> Option<&'static str> {
            let trimmed = authority.trim();
            let host = if let Some(after_bracket) = trimmed.strip_prefix('[') {
                let (v6, rem) = after_bracket.split_once(']')?;
                if !rem.is_empty() && !rem.strip_prefix(':').is_some_and(is_ascii_digits_port) {
                    return None;
                }
                if v6 == "::1" {
                    return Some("[::1]");
                }
                return None;
            } else {
                match trimmed.split_once(':') {
                    Some((h, p)) if is_ascii_digits_port(p) => h,
                    Some(_) => return None,
                    None => trimmed,
                }
            };
            if host.eq_ignore_ascii_case("localhost") {
                Some("localhost")
            } else if host == "127.0.0.1" {
                Some("127.0.0.1")
            } else {
                None
            }
        };
        let extract_site_loopback_host = |url: &str| -> Option<&'static str> {
            let rest = url
                .trim()
                .strip_prefix("http://")
                .or_else(|| url.trim().strip_prefix("https://"))?;
            let authority = rest.split(['/', '?', '#']).next()?;
            extract_loopback_host(authority)
        };
        let Some(site_lh) = extract_site_loopback_host(site_url) else {
            return cfg;
        };
        let lh = host_header
            .and_then(extract_loopback_host)
            .unwrap_or(site_lh);
        let is_loopback_18088 = |u: &str| -> bool {
            let t = u.trim();
            t == "http://127.0.0.1:18088"
                || t == "http://localhost:18088"
                || t == "http://[::1]:18088"
                || t.starts_with("http://127.0.0.1:18088/")
                || t.starts_with("http://localhost:18088/")
                || t.starts_with("http://[::1]:18088/")
        };
        if cfg.web_app_url == DEFAULT_WEB_APP_URL || is_loopback_18088(&cfg.web_app_url) {
            cfg.web_app_url = format!("http://{lh}:18088");
        }
        let default_rel = default_releases_base_url(&cfg.app_version);
        if cfg.releases_base_url == default_rel
            || (is_loopback_18088(&cfg.releases_base_url)
                && cfg.releases_base_url.contains("/releases/"))
        {
            cfg.releases_base_url = format!("http://{lh}:18088/releases/v{}", cfg.app_version);
        }
        cfg
    }

    #[cfg(feature = "ssr")]
    pub fn from_env() -> Self {
        Self::from_env_with(crate::orders::read_utf8_env_zeroizing)
    }

    #[cfg(feature = "ssr")]
    pub fn from_env_with<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<zeroize::Zeroizing<String>>, String>,
    {
        let (web_app_url, app_version, releases_base_url) = {
            let mut read_or_default = |var: &str, default: &str| -> String {
                match lookup(var) {
                    Err(_) => INVALID_UTF8_SENTINEL.to_string(),
                    Ok(None) => default.to_string(),
                    // Preserve explicit empty `VAR=""` overrides on required URLs/version so `validate()`
                    // flags misconfigurations instead of silently reverting to defaults.
                    Ok(Some(v)) => v.trim().to_string(),
                }
            };
            let web_app_url = read_or_default("S3NOMI_WEB_APP_URL", DEFAULT_WEB_APP_URL);
            let app_version = read_or_default("S3NOMI_APP_VERSION", DEFAULT_APP_VERSION);
            let releases_base_url = match lookup("S3NOMI_RELEASES_BASE_URL") {
                Err(_) => INVALID_UTF8_SENTINEL.to_string(),
                Ok(None) => validate_app_version(&app_version)
                    .map(|v| default_releases_base_url(&v))
                    .unwrap_or_else(|_| DEFAULT_RELEASES_BASE_URL.to_string()),
                // Preserve explicit empty `VAR=""` overrides so `validate()` flags misconfigurations.
                Ok(Some(v)) => v.trim().to_string(),
            };
            (web_app_url, app_version, releases_base_url)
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

        let sha256_linux = read_optional("S3NOMI_SHA256_LINUX");
        let sha256_macos = read_optional("S3NOMI_SHA256_MACOS");
        let sha256_windows = read_optional("S3NOMI_SHA256_WINDOWS");
        let sha256_android = read_optional("S3NOMI_SHA256_ANDROID");
        let any_sha_set = sha256_linux.is_some()
            || sha256_macos.is_some()
            || sha256_windows.is_some()
            || sha256_android.is_some();

        Self {
            web_app_url,
            releases_base_url,
            release_manifest_url: read_optional("S3NOMI_RELEASE_MANIFEST_URL"),
            app_version,
            ios_app_url: read_optional("S3NOMI_IOS_APP_URL"),
            stripe_portal_login_url: read_optional("STRIPE_PORTAL_LOGIN_URL"),
            linux_available: if any_sha_set {
                sha256_linux.is_some()
            } else {
                true
            },
            macos_available: if any_sha_set {
                sha256_macos.is_some()
            } else {
                true
            },
            windows_available: if any_sha_set {
                sha256_windows.is_some()
            } else {
                true
            },
            android_available: if any_sha_set {
                sha256_android.is_some()
            } else {
                true
            },
            sha256_linux,
            sha256_macos,
            sha256_windows,
            sha256_android,
            sha256_cli: read_optional("S3NOMI_SHA256_CLI"),
            sha256_cli_linux: read_optional("S3NOMI_SHA256_CLI_LINUX"),
            sha256_cli_macos: read_optional("S3NOMI_SHA256_CLI_MACOS"),
            sha256_cli_windows: read_optional("S3NOMI_SHA256_CLI_WINDOWS"),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        self.validate_inner(false, false)
    }

    pub fn validate_production(&self) -> Vec<String> {
        self.validate_inner(true, true)
    }

    /// Validates public HTTPS devnet alpha release settings: keeps all HTTPS/URL/version/portal
    /// production checks and strictly validates every non-empty `S3NOMI_SHA256_*` digest, while
    /// allowing unset platform digests (which the server reports via `tracing::warn!`).
    pub fn validate_production_devnet_alpha(&self) -> Vec<String> {
        self.validate_inner(true, false)
    }

    /// Returns `true` when at least one primary app platform SHA-256 digest
    /// (`S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}`) is configured.
    pub fn has_any_primary_sha256(&self) -> bool {
        self.sha256_linux.is_some()
            || self.sha256_macos.is_some()
            || self.sha256_windows.is_some()
            || self.sha256_android.is_some()
    }

    /// Returns the effective Linux `s3nomi-cli` SHA-256 digest, honoring either
    /// `S3NOMI_SHA256_CLI_LINUX` or `S3NOMI_SHA256_CLI`.
    pub fn effective_sha256_cli_linux(&self) -> Option<&str> {
        self.sha256_cli_linux
            .as_deref()
            .or(self.sha256_cli.as_deref())
    }

    /// Returns env var names for platform SHA-256 digests that are currently unset/empty.
    pub fn missing_platform_sha256_vars(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for (opt_hash, var) in [
            (&self.sha256_linux, "S3NOMI_SHA256_LINUX"),
            (&self.sha256_macos, "S3NOMI_SHA256_MACOS"),
            (&self.sha256_windows, "S3NOMI_SHA256_WINDOWS"),
            (&self.sha256_android, "S3NOMI_SHA256_ANDROID"),
        ] {
            if opt_hash.is_none() {
                missing.push(var);
            }
        }
        missing
    }

    fn validate_inner(&self, production: bool, require_at_least_one_primary: bool) -> Vec<String> {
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
        if let Some(ref manifest_url) = self.release_manifest_url
            && let Err(e) =
                validate_app_external_url(manifest_url, "S3NOMI_RELEASE_MANIFEST_URL", production)
        {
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
        let mut any_primary_configured = false;
        for (opt_hash, var) in [
            (&self.sha256_linux, "S3NOMI_SHA256_LINUX"),
            (&self.sha256_macos, "S3NOMI_SHA256_MACOS"),
            (&self.sha256_windows, "S3NOMI_SHA256_WINDOWS"),
            (&self.sha256_android, "S3NOMI_SHA256_ANDROID"),
        ] {
            if let Some(h) = opt_hash {
                any_primary_configured = true;
                if let Err(e) = validate_sha256_digest(h, var) {
                    problems.push(e);
                }
            }
        }
        if require_at_least_one_primary && !any_primary_configured {
            problems.push(
                "At least one of S3NOMI_SHA256_LINUX, S3NOMI_SHA256_MACOS, S3NOMI_SHA256_WINDOWS, or S3NOMI_SHA256_ANDROID must be set to a verified 64-character hexadecimal SHA-256 digest in production"
                    .into(),
            );
        }
        let valid_cli = self.sha256_cli.as_deref().and_then(|h| {
            match validate_sha256_digest(h, "S3NOMI_SHA256_CLI") {
                Ok(v) => Some(v),
                Err(e) => {
                    problems.push(e);
                    None
                }
            }
        });
        let valid_cli_linux = self.sha256_cli_linux.as_deref().and_then(|h| {
            match validate_sha256_digest(h, "S3NOMI_SHA256_CLI_LINUX") {
                Ok(v) => Some(v),
                Err(e) => {
                    problems.push(e);
                    None
                }
            }
        });
        if let (Some(a), Some(b)) = (valid_cli, valid_cli_linux)
            && a != b
        {
            problems.push(
                "S3NOMI_SHA256_CLI and S3NOMI_SHA256_CLI_LINUX must match when both are configured"
                    .into(),
            );
        }
        for (opt_hash, var) in [
            (&self.sha256_cli_macos, "S3NOMI_SHA256_CLI_MACOS"),
            (&self.sha256_cli_windows, "S3NOMI_SHA256_CLI_WINDOWS"),
        ] {
            if let Some(h) = opt_hash
                && let Err(e) = validate_sha256_digest(h, var)
            {
                problems.push(e);
            }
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
        let release_manifest_url = self
            .release_manifest_url
            .as_deref()
            .and_then(|u| validate_app_external_url(u, "S3NOMI_RELEASE_MANIFEST_URL", false).ok());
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
        let any_primary_sha_raw = self.has_any_primary_sha256();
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
        let sha256_cli_raw = self
            .sha256_cli
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_CLI").ok());
        let sha256_cli_linux_raw = self
            .sha256_cli_linux
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_CLI_LINUX").ok());
        let (sha256_cli, sha256_cli_linux) = match (sha256_cli_raw, sha256_cli_linux_raw) {
            (Some(a), Some(b)) if a != b => (None, None),
            pair => pair,
        };
        let sha256_cli_macos = self
            .sha256_cli_macos
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_CLI_MACOS").ok());
        let sha256_cli_windows = self
            .sha256_cli_windows
            .as_deref()
            .and_then(|h| validate_sha256_digest(h, "S3NOMI_SHA256_CLI_WINDOWS").ok());

        Self {
            web_app_url,
            releases_base_url,
            release_manifest_url,
            app_version,
            ios_app_url,
            stripe_portal_login_url,
            linux_available: self.linux_available
                && (!any_primary_sha_raw || sha256_linux.is_some()),
            macos_available: self.macos_available
                && (!any_primary_sha_raw || sha256_macos.is_some()),
            windows_available: self.windows_available
                && (!any_primary_sha_raw || sha256_windows.is_some()),
            android_available: self.android_available
                && (!any_primary_sha_raw || sha256_android.is_some()),
            sha256_linux,
            sha256_macos,
            sha256_windows,
            sha256_android,
            sha256_cli,
            sha256_cli_linux,
            sha256_cli_macos,
            sha256_cli_windows,
        }
    }

    /// Serializes per-platform artifact availability into a deterministic comma-separated
    /// token list (`"linux,macos,windows,android"` or `"none"`) for SSR-to-WASM hydration.
    pub fn platform_availability_meta_value(&self) -> String {
        let mut parts = Vec::with_capacity(4);
        if self.linux_available {
            parts.push("linux");
        }
        if self.macos_available {
            parts.push("macos");
        }
        if self.windows_available {
            parts.push("windows");
        }
        if self.android_available {
            parts.push("android");
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(",")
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
        format!("s3nomi-app-{}-linux-x86_64.AppImage", self.app_version)
    }

    pub fn macos_filename(&self) -> String {
        format!("s3nomi-app-{}-macos-universal.dmg", self.app_version)
    }

    pub fn windows_filename(&self) -> String {
        format!("s3nomi-app-{}-windows-x86_64.exe", self.app_version)
    }

    pub fn android_filename(&self) -> String {
        format!("s3nomi-app-{}-android-universal.apk", self.app_version)
    }

    pub fn cli_linux_filename(&self) -> String {
        format!("s3nomi-cli-{}-linux-x86_64.tar.gz", self.app_version)
    }

    pub fn cli_macos_filename(&self) -> String {
        format!("s3nomi-cli-{}-macos-universal.tar.gz", self.app_version)
    }

    pub fn cli_windows_filename(&self) -> String {
        format!("s3nomi-cli-{}-windows-x86_64.zip", self.app_version)
    }

    pub fn sha256sums_url(&self) -> String {
        format!(
            "{}/SHA256SUMS",
            self.releases_base_url.trim_end_matches('/')
        )
    }

    pub fn release_manifest_url(&self) -> String {
        if let Some(ref explicit) = self.release_manifest_url {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return trimmed.trim_end_matches('/').to_string();
            }
        }
        if is_github_release_url(&self.releases_base_url) {
            let trimmed_ver = self.app_version.trim();
            let ver = trimmed_ver
                .strip_prefix('v')
                .or_else(|| trimmed_ver.strip_prefix('V'))
                .unwrap_or(trimmed_ver);
            return format!(
                "{}/release-manifest.v1.json",
                default_releases_base_url(ver)
            );
        }
        format!(
            "{}/release-manifest.v1.json",
            self.releases_base_url.trim_end_matches('/')
        )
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
    let release_manifest_url =
        read_dom_meta_content(META_RELEASE_MANIFEST_URL).filter(|s| !s.trim().is_empty());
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
    let sha256_cli_macos =
        read_dom_meta_content(META_SHA256_CLI_MACOS).filter(|s| !s.trim().is_empty());
    let sha256_cli_windows =
        read_dom_meta_content(META_SHA256_CLI_WINDOWS).filter(|s| !s.trim().is_empty());
    let (linux_available, macos_available, windows_available, android_available) =
        match read_dom_meta_content(META_PLATFORM_AVAILABILITY) {
            None => (true, true, true, true),
            Some(raw) => {
                let mut lin = false;
                let mut mac = false;
                let mut win = false;
                let mut and = false;
                for tok in raw.split(',').map(str::trim) {
                    match tok {
                        "linux" => lin = true,
                        "macos" => mac = true,
                        "windows" => win = true,
                        "android" => and = true,
                        _ => {}
                    }
                }
                (lin, mac, win, and)
            }
        };

    AppReleaseConfig {
        web_app_url,
        releases_base_url,
        release_manifest_url,
        app_version,
        ios_app_url,
        stripe_portal_login_url,
        sha256_linux,
        sha256_macos,
        sha256_windows,
        sha256_android,
        sha256_cli,
        sha256_cli_linux: None,
        sha256_cli_macos,
        sha256_cli_windows,
        linux_available,
        macos_available,
        windows_available,
        android_available,
    }
    .sanitized_for_render()
}

#[cfg(feature = "ssr")]
const AVAIL_BIT_LINUX: u8 = 1 << 0;
#[cfg(feature = "ssr")]
const AVAIL_BIT_MACOS: u8 = 1 << 1;
#[cfg(feature = "ssr")]
const AVAIL_BIT_WINDOWS: u8 = 1 << 2;
#[cfg(feature = "ssr")]
const AVAIL_BIT_ANDROID: u8 = 1 << 3;

/// Lock-free per-platform release-artifact availability bitmask updated at server startup and
/// refreshed periodically via HTTP `HEAD` probes against the predetermined release URLs.
/// When `enforce_pinned` is active (any primary platform SHA-256 configured or non-devnet
/// production), unpinned platforms remain permanently disabled regardless of HTTP `HEAD` status.
#[cfg(feature = "ssr")]
pub struct ReleaseAvailabilityTracker {
    bits: std::sync::atomic::AtomicU8,
    pinned_mask: u8,
    enforce_pinned: bool,
}

#[cfg(feature = "ssr")]
impl ReleaseAvailabilityTracker {
    pub fn from_config(cfg: &AppReleaseConfig) -> Self {
        Self::from_config_for_mode(cfg, cfg.has_any_primary_sha256())
    }

    pub fn from_config_for_mode(cfg: &AppReleaseConfig, require_pinned_sha: bool) -> Self {
        let san = cfg.sanitized_for_render();
        let enforce_pinned = require_pinned_sha || cfg.has_any_primary_sha256();
        let mut pinned_mask = 0u8;
        if san.sha256_linux.is_some() {
            pinned_mask |= AVAIL_BIT_LINUX;
        }
        if san.sha256_macos.is_some() {
            pinned_mask |= AVAIL_BIT_MACOS;
        }
        if san.sha256_windows.is_some() {
            pinned_mask |= AVAIL_BIT_WINDOWS;
        }
        if san.sha256_android.is_some() {
            pinned_mask |= AVAIL_BIT_ANDROID;
        }
        let mut bits = 0u8;
        for (bit, avail) in [
            (AVAIL_BIT_LINUX, san.linux_available),
            (AVAIL_BIT_MACOS, san.macos_available),
            (AVAIL_BIT_WINDOWS, san.windows_available),
            (AVAIL_BIT_ANDROID, san.android_available),
        ] {
            if avail && (!enforce_pinned || (pinned_mask & bit) != 0) {
                bits |= bit;
            }
        }
        Self {
            bits: std::sync::atomic::AtomicU8::new(bits),
            pinned_mask,
            enforce_pinned,
        }
    }

    pub fn set_bit(&self, bit: u8, available: bool) {
        use std::sync::atomic::Ordering;
        if available {
            if self.enforce_pinned && (self.pinned_mask & bit) == 0 {
                self.bits.fetch_and(!bit, Ordering::Relaxed);
                return;
            }
            self.bits.fetch_or(bit, Ordering::Relaxed);
        } else {
            self.bits.fetch_and(!bit, Ordering::Relaxed);
        }
    }

    pub fn apply_to(&self, cfg: &mut AppReleaseConfig) {
        let bits = self.bits.load(std::sync::atomic::Ordering::Relaxed);
        let mask = if self.enforce_pinned {
            self.pinned_mask
        } else {
            AVAIL_BIT_LINUX | AVAIL_BIT_MACOS | AVAIL_BIT_WINDOWS | AVAIL_BIT_ANDROID
        };
        let effective = bits & mask;
        cfg.linux_available = (effective & AVAIL_BIT_LINUX) != 0;
        cfg.macos_available = (effective & AVAIL_BIT_MACOS) != 0;
        cfg.windows_available = (effective & AVAIL_BIT_WINDOWS) != 0;
        cfg.android_available = (effective & AVAIL_BIT_ANDROID) != 0;
    }
}

/// Builds a `no_proxy`, `no_redirect`, post-quantum TLS `reqwest::Client` for bounded `HEAD`
/// release-artifact availability probes.
#[cfg(feature = "ssr")]
pub fn build_release_probe_client() -> Result<reqwest::Client, String> {
    let tls = crate::stripe::build_pq_rustls_client_config()?;
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(4))
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|e| format!("failed to build release probe HTTP client: {e}"))
}

#[cfg(feature = "ssr")]
async fn probe_single_artifact_url(client: &reqwest::Client, url: &str) -> Option<bool> {
    let resp = client.head(url).send().await.ok()?;
    let status = resp.status().as_u16();
    match status {
        200..=299 => Some(true),
        301 | 302 | 303 | 307 | 308 => {
            let has_location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| !s.trim().is_empty());
            Some(has_location)
        }
        403 | 404 | 410 => Some(false),
        _ => None,
    }
}

/// Concurrently probes all 4 predetermined native release-artifact URLs with HTTP `HEAD` and
/// updates `tracker` in place. Transient network errors and `5xx` responses preserve the existing
/// availability bit for that platform. Whenever checksum pinning is active (`tracker.enforce_pinned`
/// or `cfg.has_any_primary_sha256()`), any platform lacking a valid SHA-256 digest stays `false`
/// even if the remote host responds `200`/`30x`.
#[cfg(feature = "ssr")]
pub async fn probe_release_artifact_links(
    client: &reqwest::Client,
    cfg: &AppReleaseConfig,
    tracker: &ReleaseAvailabilityTracker,
) {
    let san = cfg.sanitized_for_render();
    let enforce_pinned = tracker.enforce_pinned || cfg.has_any_primary_sha256();
    let base = san.releases_base_url.trim_end_matches('/');
    let linux_pinned = san.sha256_linux.is_some();
    let macos_pinned = san.sha256_macos.is_some();
    let windows_pinned = san.sha256_windows.is_some();
    let android_pinned = san.sha256_android.is_some();
    let linux_url = format!("{base}/{}", san.linux_filename());
    let macos_url = format!("{base}/{}", san.macos_filename());
    let windows_url = format!("{base}/{}", san.windows_filename());
    let android_url = format!("{base}/{}", san.android_filename());
    async fn probe_if_allowed(
        client: &reqwest::Client,
        url: &str,
        enforce_pinned: bool,
        pinned: bool,
    ) -> Option<bool> {
        if enforce_pinned && !pinned {
            return Some(false);
        }
        probe_single_artifact_url(client, url).await
    }
    let (lin, mac, win, and) = tokio::join!(
        probe_if_allowed(client, &linux_url, enforce_pinned, linux_pinned),
        probe_if_allowed(client, &macos_url, enforce_pinned, macos_pinned),
        probe_if_allowed(client, &windows_url, enforce_pinned, windows_pinned),
        probe_if_allowed(client, &android_url, enforce_pinned, android_pinned),
    );
    for (bit, res, pinned) in [
        (AVAIL_BIT_LINUX, lin, linux_pinned),
        (AVAIL_BIT_MACOS, mac, macos_pinned),
        (AVAIL_BIT_WINDOWS, win, windows_pinned),
        (AVAIL_BIT_ANDROID, and, android_pinned),
    ] {
        if enforce_pinned && !pinned {
            tracker.set_bit(bit, false);
        } else if let Some(avail) = res {
            tracker.set_bit(bit, avail);
        }
    }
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
    let hydrated_sig = hydrated.unwrap_or_else(|| RwSignal::new(false));
    let ep_copy = zeroize::Zeroizing::new(endpoint_url.clone());
    let tid_copy = zeroize::Zeroizing::new(tenant_id.clone());
    let bkt_copy = zeroize::Zeroizing::new(bucket.clone());
    let ak_copy = zeroize::Zeroizing::new(access_key.clone());

    move || {
        let loc = active_locale();
        let mode = active_detail_mode();
        let dl = download_copy(loc);
        let ws = welcome_simple_copy(loc);
        let tid_warn = tenant_id.clone();
        let ep_val = endpoint_url.clone();
        let tid_val = tenant_id.clone();
        let bkt_val = bucket.clone();
        let ak_val = access_key.clone();
        let web_url_btn = web_url.clone();
        let web_url_note = web_url.clone();

        let sk_dd = match revealed_secret.clone() {
            Some(sk) => {
                let sk_display = sk.as_str().to_owned();
                view! {
                    <span class="cred-dd-row">
                        <code dir="ltr">{sk_display}</code>
                        <CopyButton
                            value=sk
                            aria_label=move || download_copy(active_locale()).copy_aria_sk
                            hydrated=hydrated_sig
                        />
                    </span>
                }
                .into_any()
            }
            None if secret_claimable => {
                if mode.is_advanced() {
                    dl.sk_click_reveal_msg.into_any()
                } else {
                    ws.sk_click_reveal_msg.into_any()
                }
            }
            None => {
                if mode.is_advanced() {
                    render_prose_with_ltr_code(dl.sk_paste_saved_msg)
                } else {
                    ws.sk_paste_saved_msg.into_any()
                }
            }
        };

        if !mode.is_advanced() {
            return view! {
                <div class="creds-card" id="app-quickstart">
                    <h2>{ws.h2}</h2>
                    <p class="alert" role="note">{ws.backup_warning}</p>
                    <p>{ws.open_app_intro}</p>
                    <dl class="creds-grid">
                        {(!ep_val.is_empty()).then(|| view! {
                            <dt>{ws.field_endpoint_label}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{ep_val}</code>
                                    <CopyButton
                                        value=ep_copy.clone()
                                        aria_label=move || download_copy(active_locale()).copy_aria_endpoint
                                        hydrated=hydrated_sig
                                    />
                                </span>
                            </dd>
                        })}
                        {(!tid_val.is_empty()).then(|| view! {
                            <dt>{ws.field_account_id_label}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{tid_val}</code>
                                    <CopyButton
                                        value=tid_copy.clone()
                                        aria_label=move || download_copy(active_locale()).copy_aria_tenant
                                        hydrated=hydrated_sig
                                    />
                                </span>
                            </dd>
                        })}
                        {(!bkt_val.is_empty()).then(|| view! {
                            <dt>{ws.field_space_label}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{bkt_val}</code>
                                    <CopyButton
                                        value=bkt_copy.clone()
                                        aria_label=move || download_copy(active_locale()).copy_aria_bucket
                                        hydrated=hydrated_sig
                                    />
                                </span>
                            </dd>
                        })}
                        {(!ak_val.is_empty()).then(|| view! {
                            <dt>{ws.field_access_key_label}</dt>
                            <dd>
                                <span class="cred-dd-row">
                                    <code dir="ltr">{ak_val}</code>
                                    <CopyButton
                                        value=ak_copy.clone()
                                        aria_label=move || download_copy(active_locale()).copy_aria_ak
                                        hydrated=hydrated_sig
                                    />
                                </span>
                            </dd>
                        })}
                        <dt>{ws.field_secret_key_label}</dt>
                        <dd>{sk_dd}</dd>
                        <dt>{ws.field_password_label}</dt>
                        <dd>{ws.field_password_hint}</dd>
                    </dl>
                    <p class="fine">{ws.auto_encrypt_note}</p>
                    <p class="fine">{ws.family_safety_note}</p>
                    <p class="fine">{ws.web_vault_note}</p>
                    <p class="adv-prompt-row">
                        <InlineAdvancedSwitch label=ws.adv_prompt_quickstart anchor="app-quickstart" />
                    </p>
                    <div class="cta-row">
                        {move || {
                            let cur_loc = active_locale();
                            let cur_mode = active_detail_mode();
                            let cur_ws = welcome_simple_copy(cur_loc);
                            view! {
                                <a
                                    class="btn btn-primary"
                                    href=preserve_view_mode_href(&cur_loc.localize_path("/download#platforms"), cur_mode)
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {cur_ws.download_app_btn}
                                </a>
                                <a
                                    class="btn btn-ghost"
                                    href=web_url_btn.clone()
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {cur_ws.launch_web_btn}
                                </a>
                            }
                        }}
                    </div>
                </div>
            }
            .into_any();
        }

        let salt_warning = format_app_quickstart_salt_warning(loc, &tid_warn);
        let grover_view = if loc == SiteLocale::En {
            let audit_cmd = format!("s3nomi-cli audit-web {web_url_note}");
            view! {
                <span>
                    <strong>"Grover passphrase bound & Web-Vault trust boundary: "</strong>
                    "Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys ("
                    <code dir="ltr">"ChaCha20-Poly1305"</code>", 256-bit keyless "<code dir="ltr">"Vault Key"</code>
                    " / 24-word BIP-39 Recovery Kit, and "<code dir="ltr">"age-keygen -pq"</code>" "
                    <code dir="ltr">"age1pq1..."</code>" recipients) retain 128-bit post-quantum security, \
                     whereas Master Passphrase Mode or "<code dir="ltr">"age -p"</code>
                    " passphrases should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words). "
                </span>
                <span>
                    "Unlike native "<code dir="ltr">"s3nomi_app"</code>" and "<code dir="ltr">"s3nomi-cli"</code>
                    " binaries (verified once offline against 2-of-2 "
                    <code dir="ltr">"Ed25519 + ML-DSA-65"</code>" "<code dir="ltr">"release-manifest.v1.json"</code>" "
                </span>
                <span>
                    "+ the Autonomi "<code dir="ltr">"ML-DSA-65"</code>" "<code dir="ltr">"Pointer"</code>
                    "), the browser Web Vault ("<code>{web_url_note}</code>
                    ") inherently trusts the live HTTPS web origin on each load—high-assurance users \
                     should run "<code dir="ltr">{audit_cmd}</code>
                    " first or use verified native binaries."
                </span>
            }
            .into_any()
        } else {
            let formatted = format_app_quickstart_grover_note(loc, &web_url_note);
            render_prose_with_ltr_code(&formatted)
        };

        view! {
            <div class="creds-card" id="app-quickstart">
                <h2>{dl.h2}</h2>
                <p class="alert" role="note">
                    {render_prose_with_ltr_code(&salt_warning)}
                </p>
                <p>{render_prose_with_ltr_code(dl.open_app_intro)}</p>
                <dl class="creds-grid">
                    {(!ep_val.is_empty()).then(|| view! {
                        <dt>{dl.dt_endpoint}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{ep_val}</code>
                                <CopyButton
                                    value=ep_copy.clone()
                                    aria_label=move || download_copy(active_locale()).copy_aria_endpoint
                                    hydrated=hydrated_sig
                                />
                            </span>
                        </dd>
                    })}
                    {(!tid_val.is_empty()).then(|| view! {
                        <dt>{render_prose_with_ltr_code(dl.dt_tenant)}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{tid_val}</code>
                                <CopyButton
                                    value=tid_copy.clone()
                                    aria_label=move || download_copy(active_locale()).copy_aria_tenant
                                    hydrated=hydrated_sig
                                />
                            </span>
                            {dl.save_alongside_passphrase}
                        </dd>
                    })}
                    {(!bkt_val.is_empty()).then(|| view! {
                        <dt>{dl.dt_bucket}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{bkt_val}</code>
                                <CopyButton
                                    value=bkt_copy.clone()
                                    aria_label=move || download_copy(active_locale()).copy_aria_bucket
                                    hydrated=hydrated_sig
                                />
                            </span>
                        </dd>
                    })}
                    {(!ak_val.is_empty()).then(|| view! {
                        <dt>{dl.dt_ak}</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code dir="ltr">{ak_val}</code>
                                <CopyButton
                                    value=ak_copy.clone()
                                    aria_label=move || download_copy(active_locale()).copy_aria_ak
                                    hydrated=hydrated_sig
                                />
                            </span>
                        </dd>
                    })}
                    <dt>{dl.dt_sk}</dt>
                    <dd>{sk_dd}</dd>
                    <dt>{dl.dt_passphrase}</dt>
                    <dd>{render_prose_with_ltr_code(dl.dd_passphrase)}</dd>
                </dl>
                <p class="fine">{render_prose_with_ltr_code(dl.tip_connect_gateway)}</p>
                <p class="fine">{render_prose_with_ltr_code(dl.path_privacy_note)}</p>
                <p class="fine">{grover_view}</p>
                <p class="fine">{render_prose_with_ltr_code(dl.family_safety_callout)}</p>
                <p class="simple-prompt-row">
                    <InlineSimpleSwitch anchor="app-quickstart" />
                </p>
                <div class="cta-row">
                    {move || {
                        let cur_loc = active_locale();
                        let cur_mode = active_detail_mode();
                        let cur_dl = download_copy(cur_loc);
                        view! {
                            <a
                                class="btn btn-primary"
                                href=preserve_view_mode_href(&cur_loc.localize_path("/download#platforms"), cur_mode)
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {cur_dl.download_app_new_tab}
                            </a>
                            <a
                                class="btn btn-ghost"
                                href=web_url_btn.clone()
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {cur_dl.launch_web_new_tab}
                            </a>
                        }
                    }}
                </div>
            </div>
        }
        .into_any()
    }
}

#[component]
pub fn Download() -> impl IntoView {
    view! {
        <PageMeta
            title=move || download_copy(active_locale()).meta_title
            description=move || {
                let loc = active_locale();
                if active_detail_mode().is_advanced() {
                    download_copy(loc).meta_description
                } else {
                    download_simple_copy(loc).meta_description
                }
            }
            canonical_path="/download"
        />
        {move || {
            let json = crate::app::build_offer_json_ld(active_locale(), "/download");
            view! { <crate::app::PageJsonLd json=json /> }
        }}
        {move || {
            let loc = active_locale();
            let mode = active_detail_mode();
            let is_adv = mode.is_advanced();
            let dl = download_copy(loc);
            let dls = download_simple_copy(loc);
            let cfg = active_app_release_config();
            let ver = cfg.app_version.clone();
            let web_hero_url = cfg.web_app_url.clone();
            let web_card_url = cfg.web_app_url.clone();
            let web_ios_url = cfg.web_app_url.clone();

            let linux_file = cfg.linux_filename();
            let macos_file = cfg.macos_filename();
            let windows_file = cfg.windows_filename();
            let android_file = cfg.android_filename();
            let cli_linux_file = cfg.cli_linux_filename();
            let cli_macos_file = cfg.cli_macos_filename();
            let cli_windows_file = cfg.cli_windows_filename();

            let linux_url = format!("{}/{linux_file}", cfg.releases_base_url);
            let macos_url = format!("{}/{macos_file}", cfg.releases_base_url);
            let windows_url = format!("{}/{windows_file}", cfg.releases_base_url);
            let android_url = format!("{}/{android_file}", cfg.releases_base_url);
            let cli_linux_url = format!("{}/{cli_linux_file}", cfg.releases_base_url);
            let cli_macos_url = format!("{}/{cli_macos_file}", cfg.releases_base_url);
            let cli_windows_url = format!("{}/{cli_windows_file}", cfg.releases_base_url);
            let cli_linux_sha = cfg.effective_sha256_cli_linux().map(str::to_owned);
            let cli_macos_sha = cfg.sha256_cli_macos.clone();
            let cli_windows_sha = cfg.sha256_cli_windows.clone();
            let sums_url = cfg.sha256sums_url();
            let manifest_url = cfg.release_manifest_url();
            let sums_card_linux = sums_url.clone();
            let sums_card_macos = sums_url.clone();
            let sums_card_win = sums_url.clone();
            let sums_card_android = sums_url.clone();
            let web_audit_url = cfg.web_app_url.clone();

            let verify_pq_cli_snippet = format!(
                "# 1. Download the 2-of-2 post-quantum signed release manifest and SHA256SUMS\n\
                 curl -fsSL -o release-manifest.v1.json {manifest_url}\n\
                 curl -fsSLO {sums_url}\n\n\
                 # 2. Verify 2-of-2 attestation (offline Ed25519 + ML-DSA-65 root AND Autonomi Pointer witness)\n\
                 s3nomi-cli self-verify\n\n\
                 # 3. Audit the live Web Vault origin against the signed release manifest before entering keys\n\
                 s3nomi-cli audit-web {web_audit_url} --manifest release-manifest.v1.json\n\n\
                 # Cross-check against out-of-band mirror: {CODEBERG_RELEASES_MIRROR_URL}"
            );
            let verify_posix_snippet = format!(
                "# 1. Download SHA256SUMS and release-manifest.v1.json\n\
                 curl -fsSLO {sums_url}\n\
                 curl -fsSL -o release-manifest.v1.json {manifest_url}\n\n\
                 # 2. Verify your downloaded binary or archive (Linux sha256sum or macOS shasum)\n\
                 sha256sum --ignore-missing -c SHA256SUMS\n\
                 shasum -a 256 --ignore-missing -c SHA256SUMS"
            );
            let verify_windows_snippet = format!(
                "# PowerShell: compute SHA-256 and compare against SHA256SUMS / release-manifest.v1.json\n\
                 Get-FileHash .\\{windows_file} -Algorithm SHA256\n\
                 Invoke-RestMethod {sums_url}\n\
                 Invoke-RestMethod {manifest_url}"
            );
            let eyebrow_text = format_eyebrow(loc, &ver);
            let platforms_h2_text = format_platforms_h2(loc, &ver);
            let trust_notice = format_web_vault_trust_notice(loc, &web_audit_url);
            let setup_step_items = dl
                .setup_steps
                .into_iter()
                .map(|step| view! { <li>{render_prose_with_ltr_code(step)}</li> })
                .collect_view();
            let simple_verify_bullets = dls
                .verify_bullets
                .into_iter()
                .map(|it| view! { <li>{it}</li> })
                .collect_view();
            let simple_setup_steps = dls
                .setup_steps
                .into_iter()
                .map(|it| view! { <li>{it}</li> })
                .collect_view();

            view! {
                <section class="hero">
                    <div class="wrap">
                        <p class="eyebrow">{if is_adv { eyebrow_text } else { dls.eyebrow.to_string() }}</p>
                        {if is_adv {
                            view! { <h1>{dl.h1_before_em}<em>{dl.h1_em}</em>{dl.h1_after_em}</h1> }.into_any()
                        } else {
                            view! { <h1>{dls.hero_h1_before_em}<em>{dls.hero_h1_em}</em>{dls.hero_h1_after_em}</h1> }.into_any()
                        }}
                        <p class="lead">
                            {if is_adv { render_prose_with_ltr_code(dl.lead) } else { dls.hero_lead.into_any() }}
                        </p>
                        <div class="cta-row">
                            <a class="btn btn-primary btn-lg" href="#platforms">{dl.cta_platforms}</a>
                            <a
                                class="btn btn-ghost btn-lg"
                                href=web_hero_url
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {dl.cta_launch_web}
                            </a>
                            <a class="btn btn-ghost" href="#verify">{if is_adv { dl.cta_verify_pq } else { dls.cta_verify }}</a>
                            <a class="btn btn-ghost" href="#setup">{if is_adv { dl.cta_setup } else { dls.cta_setup }}</a>
                            <a
                                class="btn btn-ghost"
                                href=S3NOMI_APP_GITHUB_URL
                                target="_blank"
                                rel="noopener noreferrer"
                            >
                                {dl.cta_github}
                            </a>
                        </div>
                    </div>
                </section>

                <section class="wrap section" id="platforms" aria-labelledby="platforms-title">
                    <h2 id="platforms-title">{platforms_h2_text}</h2>
                    {(!is_adv).then(|| view! { <p class="lead">{dls.platforms_lead}</p> })}
                    <ul class="cards platform-cards">
                        <li class=if cfg.linux_available { "card" } else { "card platform-card-unavailable" }>
                            <h3>{dl.linux_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.linux_desc) } else { dls.linux_desc.into_any() }}</p>
                            {is_adv.then(|| view! {
                                <p class="fine">
                                    {dl.artifact_label}<code dir="ltr">{linux_file.clone()}</code>
                                    {cfg.sha256_linux.clone().map(|h| view! {
                                        <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                    })}
                                </p>
                            })}
                            {(!cfg.linux_available).then(|| view! {
                                <p class="fine platform-unavailable-note">{dl.platform_unavailable_note}</p>
                            })}
                            <div class="cta-row">
                                {if cfg.linux_available {
                                    view! {
                                        <a class="btn btn-primary" href=linux_url rel="noopener noreferrer">
                                            {dl.linux_btn}
                                        </a>
                                        <a class="btn btn-ghost" href=sums_card_linux rel="noopener noreferrer">
                                            {dl.sha256sums_btn}
                                        </a>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button type="button" class="btn btn-disabled" disabled=true aria-disabled="true">
                                            {dl.linux_btn}
                                        </button>
                                        <a class="btn btn-ghost" href=web_card_url.clone() target="_blank" rel="noopener noreferrer">
                                            {dl.use_web_vault_instead_btn}
                                        </a>
                                    }.into_any()
                                }}
                            </div>
                        </li>

                        <li class=if cfg.macos_available { "card" } else { "card platform-card-unavailable" }>
                            <h3>{dl.macos_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.macos_desc) } else { dls.macos_desc.into_any() }}</p>
                            {is_adv.then(|| view! {
                                <p class="fine">
                                    {dl.artifact_label}<code dir="ltr">{macos_file.clone()}</code>
                                    {cfg.sha256_macos.clone().map(|h| view! {
                                        <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                    })}
                                </p>
                            })}
                            {(!cfg.macos_available).then(|| view! {
                                <p class="fine platform-unavailable-note">{dl.platform_unavailable_note}</p>
                            })}
                            <div class="cta-row">
                                {if cfg.macos_available {
                                    view! {
                                        <a class="btn btn-primary" href=macos_url rel="noopener noreferrer">
                                            {dl.macos_btn}
                                        </a>
                                        <a class="btn btn-ghost" href=sums_card_macos rel="noopener noreferrer">
                                            {dl.sha256sums_btn}
                                        </a>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button type="button" class="btn btn-disabled" disabled=true aria-disabled="true">
                                            {dl.macos_btn}
                                        </button>
                                        <a class="btn btn-ghost" href=web_card_url.clone() target="_blank" rel="noopener noreferrer">
                                            {dl.use_web_vault_instead_btn}
                                        </a>
                                    }.into_any()
                                }}
                            </div>
                        </li>

                        <li class=if cfg.windows_available { "card" } else { "card platform-card-unavailable" }>
                            <h3>{dl.windows_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.windows_desc) } else { dls.windows_desc.into_any() }}</p>
                            {is_adv.then(|| view! {
                                <p class="fine">
                                    {dl.artifact_label}<code dir="ltr">{windows_file.clone()}</code>
                                    {cfg.sha256_windows.clone().map(|h| view! {
                                        <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                    })}
                                </p>
                            })}
                            {(!cfg.windows_available).then(|| view! {
                                <p class="fine platform-unavailable-note">{dl.platform_unavailable_note}</p>
                            })}
                            <div class="cta-row">
                                {if cfg.windows_available {
                                    view! {
                                        <a class="btn btn-primary" href=windows_url rel="noopener noreferrer">
                                            {dl.windows_btn}
                                        </a>
                                        <a class="btn btn-ghost" href=sums_card_win rel="noopener noreferrer">
                                            {dl.sha256sums_btn}
                                        </a>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button type="button" class="btn btn-disabled" disabled=true aria-disabled="true">
                                            {dl.windows_btn}
                                        </button>
                                        <a class="btn btn-ghost" href=web_card_url.clone() target="_blank" rel="noopener noreferrer">
                                            {dl.use_web_vault_instead_btn}
                                        </a>
                                    }.into_any()
                                }}
                            </div>
                        </li>

                        <li class="card">
                            <h3>{dl.web_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.web_desc) } else { dls.web_desc.into_any() }}</p>
                            {is_adv.then(|| view! {
                                <p class="fine">
                                    {dl.origin_label}<code dir="ltr">{web_card_url.clone()}</code>
                                </p>
                            })}
                            <div class="cta-row">
                                <a
                                    class="btn btn-ghost"
                                    href=web_card_url.clone()
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    {dl.web_btn}
                                </a>
                            </div>
                        </li>

                        <li class=if cfg.android_available { "card" } else { "card platform-card-unavailable" }>
                            <h3>{dl.android_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.android_desc) } else { dls.android_desc.into_any() }}</p>
                            {is_adv.then(|| view! {
                                <p class="fine">
                                    {dl.artifact_label}<code dir="ltr">{android_file.clone()}</code>
                                    {cfg.sha256_android.clone().map(|h| view! {
                                        <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                    })}
                                </p>
                            })}
                            {(!cfg.android_available).then(|| view! {
                                <p class="fine platform-unavailable-note">{dl.platform_unavailable_note}</p>
                            })}
                            <div class="cta-row">
                                {if cfg.android_available {
                                    view! {
                                        <a class="btn btn-primary" href=android_url rel="noopener noreferrer">
                                            {dl.android_btn}
                                        </a>
                                        <a class="btn btn-ghost" href=sums_card_android rel="noopener noreferrer">
                                            {dl.sha256sums_btn}
                                        </a>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button type="button" class="btn btn-disabled" disabled=true aria-disabled="true">
                                            {dl.android_btn}
                                        </button>
                                        <a class="btn btn-ghost" href=web_card_url target="_blank" rel="noopener noreferrer">
                                            {dl.use_web_vault_instead_btn}
                                        </a>
                                    }.into_any()
                                }}
                            </div>
                        </li>

                        <li class=if cfg.ios_app_url.is_some() { "card" } else { "card platform-card-unavailable" }>
                            <h3>{dl.ios_h3}</h3>
                            <p>{if is_adv { render_prose_with_ltr_code(dl.ios_desc) } else { dls.ios_desc.into_any() }}</p>
                            {cfg.ios_app_url.is_none().then(|| view! {
                                <p class="fine platform-unavailable-note">{dl.platform_unavailable_note}</p>
                            })}
                            <div class="cta-row">
                                {match cfg.ios_app_url.clone() {
                                    Some(ios_href) => view! {
                                        <a
                                            class="btn btn-primary"
                                            href=ios_href
                                            target="_blank"
                                            rel="noopener noreferrer"
                                        >
                                            {dl.ios_store_btn}
                                        </a>
                                    }.into_any(),
                                    None => view! {
                                        <button
                                            type="button"
                                            class="btn btn-disabled"
                                            disabled=true
                                            aria-disabled="true"
                                        >
                                            {dl.ios_store_btn}
                                        </button>
                                        <a
                                            class="btn btn-ghost"
                                            href=web_ios_url
                                            target="_blank"
                                            rel="noopener noreferrer"
                                        >
                                            {dl.ios_web_fallback_btn}
                                        </a>
                                    }.into_any(),
                                }}
                            </div>
                        </li>
                    </ul>
                </section>

                <section class="band" id="verify" aria-labelledby="verify-title">
                    <div class="wrap narrow prose">
                        {if !is_adv {
                            view! {
                                <h2 id="verify-title">{dls.verify_h2}</h2>
                                <p>{dls.verify_lead}</p>
                                <ul class="ticks">{simple_verify_bullets}</ul>
                                <p class="fine">{dls.verify_note}</p>
                                <p class="adv-prompt-row">
                                    <InlineAdvancedSwitch label=dls.adv_prompt_verify anchor="verify" />
                                </p>
                            }
                            .into_any()
                        } else {
                            view! {
                                <h2 id="verify-title">{dl.verify_h2}</h2>
                                <p>
                                    {render_prose_with_ltr_code(dl.intro_before_manifest)}
                                    <a href=manifest_url.clone() rel="noopener noreferrer">
                                        <code dir="ltr">"release-manifest.v1.json"</code>
                                    </a>
                                    {render_prose_with_ltr_code(dl.intro_mid_pointer)}
                                    <a href=sums_url.clone() rel="noopener noreferrer"><code dir="ltr">"SHA256SUMS"</code></a>
                                    {dl.intro_before_sums}
                                    <a href=manifest_url.clone() rel="noopener noreferrer">
                                        <code dir="ltr">"release-manifest.v1.json"</code>
                                    </a>
                                    {dl.intro_before_mirror}
                                    <a href=CODEBERG_RELEASES_MIRROR_URL target="_blank" rel="noopener noreferrer">
                                        {dl.mirror_link_label}
                                    </a>
                                    {dl.intro_after_mirror}
                                </p>
                                <dl class="creds-grid">
                                    <dt>{dl.dt_root_fp}</dt>
                                    <dd><code dir="ltr">{RELEASE_ROOT_COMPOSITE_FINGERPRINT}</code></dd>
                                    <dt>{dl.dt_pointer_witness}</dt>
                                    <dd><code dir="ltr">{RELEASE_AUTONOMI_POINTER_WITNESS}</code></dd>
                                    <dt>{dl.dt_manifest}</dt>
                                    <dd>
                                        <a href=manifest_url.clone() rel="noopener noreferrer">
                                            <code dir="ltr">"release-manifest.v1.json"</code>
                                        </a>
                                    </dd>
                                    <dt>{dl.dt_sha256sums}</dt>
                                    <dd>
                                        <a href=sums_url.clone() rel="noopener noreferrer">
                                            <code dir="ltr">"SHA256SUMS"</code>
                                        </a>
                                    </dd>
                                    <dt>{dl.dt_codeberg}</dt>
                                    <dd>
                                        <a href=CODEBERG_RELEASES_MIRROR_URL target="_blank" rel="noopener noreferrer">
                                            {CODEBERG_RELEASES_MIRROR_URL}
                                        </a>
                                    </dd>
                                    <dt>{dl.dt_github}</dt>
                                    <dd>
                                        <a href=S3NOMI_APP_GITHUB_URL target="_blank" rel="noopener noreferrer">
                                            {S3NOMI_APP_GITHUB_URL}
                                        </a>
                                    </dd>
                                    {view! {
                                        <dt><span lang="en" dir="ltr">{dl.dt_cli_linux}</span></dt>
                                        <dd>
                                            <a href=cli_linux_url rel="noopener noreferrer">
                                                <code dir="ltr">{cli_linux_file}</code>
                                            </a>
                                            {cli_linux_sha.map(|h| view! {
                                                <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                            })}
                                        </dd>
                                        <dt><span lang="en" dir="ltr">"s3nomi-cli (macOS Universal)"</span></dt>
                                        <dd>
                                            <a href=cli_macos_url rel="noopener noreferrer">
                                                <code dir="ltr">{cli_macos_file}</code>
                                            </a>
                                            {cli_macos_sha.map(|h| view! {
                                                <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                            })}
                                        </dd>
                                        <dt><span lang="en" dir="ltr">"s3nomi-cli (Windows x86_64)"</span></dt>
                                        <dd>
                                            <a href=cli_windows_url rel="noopener noreferrer">
                                                <code dir="ltr">{cli_windows_file}</code>
                                            </a>
                                            {cli_windows_sha.map(|h| view! {
                                                <br />{dl.sha256_label}<code dir="ltr">{h}</code>
                                            })}
                                        </dd>
                                    }}
                                </dl>
                                <h3>{dl.h3_pq_cli}</h3>
                                <pre tabindex="0" aria-label=dl.pre_pq_cli_aria lang="en" dir="ltr">
                                    <code>{verify_pq_cli_snippet}</code>
                                </pre>
                                <h3>{dl.h3_posix}</h3>
                                <pre tabindex="0" aria-label=dl.pre_posix_aria lang="en" dir="ltr">
                                    <code>{verify_posix_snippet}</code>
                                </pre>
                                <h3>{dl.h3_windows}</h3>
                                <pre tabindex="0" aria-label=dl.pre_windows_aria lang="en" dir="ltr">
                                    <code>{verify_windows_snippet}</code>
                                </pre>
                                <p class="fine">{render_prose_with_ltr_code(&trust_notice)}</p>
                                <p class="simple-prompt-row">
                                    <InlineSimpleSwitch anchor="verify" />
                                </p>
                            }
                            .into_any()
                        }}
                    </div>
                </section>

                <section class="wrap section narrow prose" id="setup" aria-labelledby="setup-title">
                    {if !is_adv {
                        view! {
                            <h2 id="setup-title">{dls.setup_h2}</h2>
                            <p>{dls.setup_intro}</p>
                            <p class="alert" role="note">{dls.setup_backup_alert}</p>
                            <ol>{simple_setup_steps}</ol>
                            <p>{dls.setup_connect_note}</p>
                            <p>{dls.setup_family_note}</p>
                            <p class="adv-prompt-row">
                                <InlineAdvancedSwitch label=dls.adv_prompt_setup anchor="setup" />
                            </p>
                            <p>
                                {dl.dev_docs_before_link}
                                <A href=preserve_view_mode_href(&loc.localize_path("/docs"), mode)>{dl.dev_docs_link_label}</A>
                                {dl.dev_docs_after_link}
                            </p>
                        }
                        .into_any()
                    } else {
                        view! {
                            <h2 id="setup-title">{render_prose_with_ltr_code(dl.setup_h2)}</h2>
                            <p>
                                {render_prose_with_ltr_code(dl.intro_before_pricing)}
                                <A href=preserve_view_mode_href(&loc.localize_path("/pricing"), mode)>{dl.pricing_link_label}</A>
                                {render_prose_with_ltr_code(dl.intro_after_pricing)}
                            </p>

                            <p class="alert" role="note">
                                {render_prose_with_ltr_code(dl.backup_rule_alert)}
                            </p>

                            <ol>{setup_step_items}</ol>
                            <p>{render_prose_with_ltr_code(dl.connect_note)}</p>
                            <p>{render_prose_with_ltr_code(dl.onboarding_postures_note)}</p>
                            <p>{render_prose_with_ltr_code(dl.p2p_guardian_note)}</p>
                            <p class="fine">{render_prose_with_ltr_code(dl.third_party_tools_note)}</p>
                            <p class="simple-prompt-row">
                                <InlineSimpleSwitch anchor="setup" />
                            </p>
                            <p>
                                {dl.dev_docs_before_link}
                                <A href=preserve_view_mode_href(&loc.localize_path("/docs"), mode)>{dl.dev_docs_link_label}</A>
                                {dl.dev_docs_after_link}
                            </p>
                        }
                        .into_any()
                    }}
                </section>
            }
        }}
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
        assert_eq!(def_prod_errs.len(), 1, "got: {def_prod_errs:?}");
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
        assert_eq!(DEFAULT_APP_VERSION, "1.0.5");
        assert_eq!(
            DEFAULT_RELEASES_BASE_URL,
            "https://releases.s3nomi.net/v1.0.5"
        );
        assert_eq!(
            def.linux_filename(),
            "s3nomi-app-1.0.5-linux-x86_64.AppImage"
        );
        assert_eq!(def.macos_filename(), "s3nomi-app-1.0.5-macos-universal.dmg");
        assert_eq!(
            def.windows_filename(),
            "s3nomi-app-1.0.5-windows-x86_64.exe"
        );
        assert_eq!(
            def.android_filename(),
            "s3nomi-app-1.0.5-android-universal.apk"
        );
        assert_eq!(
            def.cli_linux_filename(),
            "s3nomi-cli-1.0.5-linux-x86_64.tar.gz"
        );
        assert_eq!(
            def.cli_macos_filename(),
            "s3nomi-cli-1.0.5-macos-universal.tar.gz"
        );
        assert_eq!(
            def.cli_windows_filename(),
            "s3nomi-cli-1.0.5-windows-x86_64.zip"
        );
        assert_eq!(
            def.sha256sums_url(),
            "https://releases.s3nomi.net/v1.0.5/SHA256SUMS"
        );
        assert_eq!(
            def.release_manifest_url(),
            "https://releases.s3nomi.net/v1.0.5/release-manifest.v1.json"
        );

        let (sha_lin, sha_mac, sha_win, sha_and, sha_cli) = test_prod_sha256s();
        let sha_cli_mac = "315f5bdb76d078c43b8ac0064e4a0164612b1fce77c869345bfc94c75894edd3";
        let sha_cli_win = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b";

        // CLI-only digests without any primary platform SHA-256 MUST still fail closed in PROD.
        let cli_only = AppReleaseConfig {
            sha256_cli: Some(sha_cli.clone()),
            sha256_cli_macos: Some(sha_cli_mac.into()),
            sha256_cli_windows: Some(sha_cli_win.into()),
            ..Default::default()
        };
        assert!(!cli_only.validate_production().is_empty());

        // Staggered per-OS release (`>= 1` primary platform digest) succeeds in PROD.
        let linux_only = AppReleaseConfig {
            sha256_linux: Some(sha_lin.clone()),
            ..Default::default()
        };
        assert!(
            linux_only.validate_production().is_empty(),
            "got: {:?}",
            linux_only.validate_production()
        );
        assert_eq!(
            linux_only.missing_platform_sha256_vars(),
            vec![
                "S3NOMI_SHA256_MACOS",
                "S3NOMI_SHA256_WINDOWS",
                "S3NOMI_SHA256_ANDROID",
            ]
        );

        // GitHub Releases override resolves `release_manifest_url()` to `releases.s3nomi.net`
        // unless explicit `S3NOMI_RELEASE_MANIFEST_URL` is configured.
        let gh_mirror = AppReleaseConfig {
            releases_base_url: "https://github.com/s3nomi/s3nomi_app/releases/download/v1.0.5"
                .into(),
            sha256_linux: Some(sha_lin.clone()),
            ..Default::default()
        };
        assert_eq!(
            gh_mirror.release_manifest_url(),
            "https://releases.s3nomi.net/v1.0.5/release-manifest.v1.json"
        );
        let gh_mirror_prefixed_v = AppReleaseConfig {
            app_version: "v1.0.5".into(),
            ..gh_mirror.clone()
        };
        assert_eq!(
            gh_mirror_prefixed_v.release_manifest_url(),
            "https://releases.s3nomi.net/v1.0.5/release-manifest.v1.json"
        );
        let explicit_manifest = AppReleaseConfig {
            release_manifest_url: Some("https://mirror.s3nomi.net/custom-manifest.json/".into()),
            ..gh_mirror
        };
        assert_eq!(
            explicit_manifest
                .sanitized_for_render()
                .release_manifest_url(),
            "https://mirror.s3nomi.net/custom-manifest.json"
        );

        // Matching `S3NOMI_SHA256_CLI` + `S3NOMI_SHA256_CLI_LINUX` (case-insensitive) succeeds;
        // differing values fail closed and sanitize both to `None`.
        let matching_cli = AppReleaseConfig {
            sha256_linux: Some(sha_lin.clone()),
            sha256_cli: Some(sha_cli.to_ascii_uppercase()),
            sha256_cli_linux: Some(sha_cli.clone()),
            ..Default::default()
        };
        assert!(matching_cli.validate_production().is_empty());
        assert_eq!(
            matching_cli
                .sanitized_for_render()
                .effective_sha256_cli_linux(),
            Some(sha_cli.as_str())
        );
        let conflicting_cli = AppReleaseConfig {
            sha256_linux: Some(sha_lin.clone()),
            sha256_cli: Some(sha_cli.clone()),
            sha256_cli_linux: Some(sha_cli_mac.into()),
            ..Default::default()
        };
        assert!(
            conflicting_cli
                .validate_production()
                .iter()
                .any(|e| e.contains("S3NOMI_SHA256_CLI") && e.contains("S3NOMI_SHA256_CLI_LINUX"))
        );
        assert!(
            conflicting_cli
                .sanitized_for_render()
                .effective_sha256_cli_linux()
                .is_none()
        );

        // Leading 'v' on version and trailing '/' on URLs normalize cleanly; `sha256_cli*` are optional in PROD
        let valid_custom = AppReleaseConfig {
            web_app_url: "https://app.s3nomi.net/".into(),
            releases_base_url: "https://github.com/s3nomi/s3nomi_app/releases/download/v1.2.3/"
                .into(),
            release_manifest_url: None,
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
            sha256_cli_linux: None,
            sha256_cli_macos: None,
            sha256_cli_windows: None,
            linux_available: true,
            macos_available: true,
            windows_available: true,
            android_available: true,
        };
        assert!(
            valid_custom.validate_production().is_empty(),
            "got: {:?}",
            valid_custom.validate_production()
        );
        let valid_with_cli = AppReleaseConfig {
            sha256_cli: Some(sha_cli.to_ascii_uppercase()),
            sha256_cli_macos: Some(sha_cli_mac.to_ascii_uppercase()),
            sha256_cli_windows: Some(sha_cli_win.to_ascii_uppercase()),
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
            norm.release_manifest_url(),
            "https://releases.s3nomi.net/v1.2.3-rc.1/release-manifest.v1.json"
        );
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
        assert_eq!(norm.sha256_cli_macos.as_deref(), Some(sha_cli_mac));
        assert_eq!(norm.sha256_cli_windows.as_deref(), Some(sha_cli_win));

        // `http://` loopback and `/p/login/test_...` are allowed in DEV (`validate()`), rejected in PROD (`validate_production()`)
        let dev_http = AppReleaseConfig {
            web_app_url: "http://127.0.0.1:8090".into(),
            releases_base_url: "http://localhost:8091/v1.0.2".into(),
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
            release_manifest_url: Some("https://releases.s3nomi.io/manifest.json".into()),
            app_version: "1.0.2; rm -rf /".into(),
            ios_app_url: Some("javascript:alert(1)".into()),
            stripe_portal_login_url: Some("https://billing.s3nomi.io/p/login/live_123".into()),
            sha256_linux: Some("0".repeat(64)),
            sha256_macos: Some("deadbeef".repeat(8)),
            sha256_windows: Some("not-a-64-char-hex-digest".into()),
            sha256_android: Some(INVALID_UTF8_SENTINEL.into()),
            sha256_cli: Some("0123456789abcdef".repeat(4)),
            sha256_cli_linux: Some("f".repeat(64)),
            sha256_cli_macos: Some("not-hex".into()),
            sha256_cli_windows: Some("0".repeat(64)),
            linux_available: true,
            macos_available: true,
            windows_available: true,
            android_available: true,
        };
        assert!(!bad.validate().is_empty());
        let bad_errs = bad.validate_production();
        assert_eq!(
            bad_errs.len(),
            14,
            "expected all 14 fields flagged: {bad_errs:?}"
        );

        // Defense-in-depth `sanitized_for_render()` strips every unsafe field back to safe defaults
        // and disables platforms whose raw digest was invalid.
        let safe = bad.sanitized_for_render();
        assert_eq!(safe.web_app_url, DEFAULT_WEB_APP_URL);
        assert_eq!(safe.releases_base_url, DEFAULT_RELEASES_BASE_URL);
        assert!(safe.release_manifest_url.is_none());
        assert_eq!(safe.app_version, DEFAULT_APP_VERSION);
        assert!(safe.ios_app_url.is_none());
        assert!(safe.stripe_portal_login_url.is_none());
        assert!(safe.sha256_linux.is_none());
        assert!(safe.sha256_macos.is_none());
        assert!(safe.sha256_windows.is_none());
        assert!(safe.sha256_android.is_none());
        assert!(safe.sha256_cli.is_none());
        assert!(safe.sha256_cli_linux.is_none());
        assert!(safe.sha256_cli_macos.is_none());
        assert!(safe.sha256_cli_windows.is_none());
        assert!(
            !safe.linux_available
                && !safe.macos_available
                && !safe.windows_available
                && !safe.android_available
        );

        #[cfg(feature = "ssr")]
        {
            // Explicit empty `S3NOMI_WEB_APP_URL=""` is preserved so `validate()` flags it, while
            // empty optional `S3NOMI_IOS_APP_URL="   "` cleanly resolves to `None` and non-UTF-8 fails closed.
            let env_cfg = AppReleaseConfig::from_env_with(|k| match k {
                "S3NOMI_WEB_APP_URL" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
                "S3NOMI_IOS_APP_URL" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
                "S3NOMI_SHA256_MACOS" => Err("invalid utf8".into()),
                "S3NOMI_SHA256_CLI" => Err("invalid utf8 cli".into()),
                "S3NOMI_SHA256_CLI_MACOS" => Err("invalid utf8 cli mac".into()),
                "S3NOMI_RELEASE_MANIFEST_URL" => Err("invalid utf8 manifest".into()),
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
            assert_eq!(env_errs.len(), 5, "{env_errs:?}");
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_WEB_APP_URL must not be empty"))
            );
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_RELEASE_MANIFEST_URL contains invalid non-UTF-8"))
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
            assert!(
                env_errs
                    .iter()
                    .any(|e| e.contains("S3NOMI_SHA256_CLI_MACOS contains invalid non-UTF-8"))
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[test]
    fn release_attestation_roots_are_pinned_64_hex_digests_without_placeholders() {
        for (name, val) in [
            (
                "RELEASE_ROOT_COMPOSITE_FINGERPRINT",
                RELEASE_ROOT_COMPOSITE_FINGERPRINT,
            ),
            (
                "RELEASE_AUTONOMI_POINTER_WITNESS",
                RELEASE_AUTONOMI_POINTER_WITNESS,
            ),
        ] {
            assert!(
                !val.contains("pinned-at-release-ceremony"),
                "{name} must not contain ceremony placeholder text"
            );
            assert_eq!(val.len(), 64, "{name} must be a 64-character hex digest");
            assert!(
                val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{name} must contain only lowercase hexadecimal characters"
            );
        }
    }

    #[tokio::test]
    async fn download_ssr_renders_all_platforms_checksums_tenant_salt_warning_and_custom_overrides()
    {
        let (sha_lin, sha_mac, sha_win, sha_and, sha_cli) = test_prod_sha256s();
        let sha_cli_mac = "315f5bdb76d078c43b8ac0064e4a0164612b1fce77c869345bfc94c75894edd3";
        let sha_cli_win = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b";
        let custom_rel = AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            releases_base_url: "https://releases.s3nomi.net/v1.4.2".into(),
            release_manifest_url: Some("https://releases.s3nomi.net/custom-manifest.json".into()),
            app_version: "1.4.2".into(),
            ios_app_url: Some("https://apps.apple.com/us/app/s3nomi/id987654321".into()),
            sha256_linux: Some(sha_lin.clone()),
            sha256_macos: Some(sha_mac.clone()),
            sha256_windows: Some(sha_win.clone()),
            sha256_android: Some(sha_and.clone()),
            sha256_cli: Some(sha_cli.clone()),
            sha256_cli_macos: Some(sha_cli_mac.into()),
            sha256_cli_windows: Some(sha_cli_win.into()),
            ..Default::default()
        };
        // 1. Default Abridged (`/download`) keeps direct platform binaries, custom Web Vault URL,
        //    and plain-language setup/verification with zero `<pre>` CLI blocks.
        let (simple_st, simple_html) = crate::app::render_ssr_for_test_with_release(
            "/download",
            crate::legal::LegalConfig::default(),
            custom_rel.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(simple_st, axum::http::StatusCode::OK);
        assert!(simple_html.contains("name=\"s3nomi-view-mode\" content=\"simple\""));
        assert!(simple_html.contains("href=\"https://s3nomi.net/download\""));
        assert!(!simple_html.contains("<pre"));
        assert!(
            simple_html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-linux-x86_64.AppImage"
            )
        );
        assert!(simple_html.contains("href=\"https://vault.s3nomi.net\""));
        assert!(simple_html.contains("href=\"/download?view=advanced#verify\""));
        assert!(simple_html.contains("href=\"/download?view=advanced#setup\""));

        // 2. Advanced (`/download?view=advanced`) renders SHA-256 digests, 2-of-2 PQ verification
        //    CLI blocks, and full onboarding posture technical details.
        let (status, html) = crate::app::render_ssr_for_test_with_release(
            "/download?view=advanced",
            crate::legal::LegalConfig::default(),
            custom_rel,
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(html.contains("<title>Download s3nomi App and Web Vault — s3nomi</title>"));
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
        assert!(html.contains(&format!(
            "name=\"s3nomi-sha256-cli-macos\" content=\"{sha_cli_mac}\""
        )));
        assert!(html.contains(&format!(
            "name=\"s3nomi-sha256-cli-windows\" content=\"{sha_cli_win}\""
        )));
        assert!(html.contains(
            "name=\"s3nomi-release-manifest-url\" content=\"https://releases.s3nomi.net/custom-manifest.json\""
        ));
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-linux-x86_64.AppImage"
            )
        );
        assert!(
            html.contains(
                "https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-macos-universal.dmg"
            )
        );
        assert!(
            html.contains("https://releases.s3nomi.net/v1.4.2/s3nomi-app-1.4.2-windows-x86_64.exe")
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
        assert!(html.contains(
            "https://releases.s3nomi.net/v1.4.2/s3nomi-cli-1.4.2-macos-universal.tar.gz"
        ));
        assert!(
            html.contains("https://releases.s3nomi.net/v1.4.2/s3nomi-cli-1.4.2-windows-x86_64.zip")
        );
        assert!(html.contains("s3nomi-cli (macOS Universal)"));
        assert!(html.contains("s3nomi-cli (Windows x86_64)"));
        assert!(html.contains(&sha_cli));
        assert!(html.contains(sha_cli_mac));
        assert!(html.contains(sha_cli_win));
        assert!(html.contains("https://releases.s3nomi.net/v1.4.2/SHA256SUMS"));
        assert!(html.contains("https://releases.s3nomi.net/custom-manifest.json"));
        assert_eq!(
            html.matches(
                "curl -fsSL -o release-manifest.v1.json https://releases.s3nomi.net/custom-manifest.json"
            )
            .count(),
            2
        );
        assert!(!html.contains("curl -fsSLO https://releases.s3nomi.net/custom-manifest.json"));
        assert!(!html.contains("SHA256SUMS.asc"));
        assert!(html.contains(RELEASE_ROOT_COMPOSITE_FINGERPRINT));
        assert!(html.contains(RELEASE_AUTONOMI_POINTER_WITNESS));
        assert!(!html.contains("pinned-at-release-ceremony"));
        assert!(html.contains(CODEBERG_RELEASES_MIRROR_URL));
        assert!(html.contains("s3nomi-cli self-verify"));
        assert!(html.contains(
            "s3nomi-cli audit-web https://vault.s3nomi.net --manifest release-manifest.v1.json"
        ));
        assert!(!html.contains("open-share"));
        assert!(!html.contains("s3nomi.link"));
        assert!(!html.contains("/_s3nomi/shares"));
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
        assert!(html.contains("Start Local s3nomi Server"));
        assert!(html.contains("id=\"platforms\""));
        assert!(html.contains("id=\"verify\""));
        assert!(html.contains("id=\"setup\""));
        assert!(!html.contains("platform-badge"));
        let hero_platforms_idx = html
            .find("class=\"btn btn-primary btn-lg\" href=\"#platforms\"")
            .or_else(|| html.find("href=\"#platforms\" class=\"btn btn-primary btn-lg\""))
            .expect("Platform Binaries hero CTA must be primary btn-primary btn-lg");
        let hero_web_idx = html
            .find(">Launch Web Vault<")
            .expect("Launch Web Vault hero CTA must render");
        assert!(
            hero_platforms_idx < hero_web_idx,
            "Platform Binaries primary CTA must appear before Launch Web Vault"
        );
        assert!(
            html[..hero_web_idx]
                .rsplit('<')
                .next()
                .unwrap_or("")
                .contains("btn btn-ghost btn-lg"),
            "Launch Web Vault hero CTA must use non-primary btn-ghost styling"
        );
        assert!(html.contains("MIT OR Apache-2.0"));
        assert!(!html.contains("Code Vault"));
        assert!(!html.contains("DRM"));
        assert!(!html.contains("2,000"));
        assert!(!html.contains("$89"));
        assert!(!html.contains("$7.42"));
        assert!(!html.contains("K7M4P-9R2WT"));
        assert!(!html.contains("10-character"));

        // 6.5 positive assertions: 3-way keyless onboarding, 3 vault postures, OOB P2P < 1.2 MiB,
        // .s3nomi-manifest.v3, S3G\x01 Family Guardians, & 2-of-2 PQ (zero public share mentions)
        assert!(html.contains("3-way keyless onboarding"));
        assert!(html.contains(".s3nomi-kit"));
        assert!(html.contains("24-word BIP-39"));
        assert!(html.contains("SLOT4-SAS4-PIN4"));
        assert!(html.contains("K7M4-9R2W-T8X3"));
        assert!(html.contains("X-Wing"));
        assert!(html.contains("3 local vault postures"));
        assert!(html.contains("OS Keychain"));
        assert!(
            html.contains("zero OS Keychain writes")
                || html.contains("never writes secrets to the OS Keychain")
        );
        assert!(html.contains("QUIC"));
        assert!(html.contains("WebRTC Direct"));
        assert!(html.contains("&lt; 1.2 MiB") || html.contains("< 1.2 MiB"));
        assert!(!html.contains("/s/&lt;share_id&gt;") && !html.contains("/s/<share_id>"));
        assert!(!html.contains("S3S\\x01"));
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
            "/download?view=advanced",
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

    #[cfg(feature = "ssr")]
    #[test]
    fn resolve_localhost_devnet_app_release_config_routes_loopback_and_isolates_prod() {
        let base = AppReleaseConfig::default();

        let dev_localhost = base.resolve_localhost_devnet_app_release_config(
            false,
            true,
            "http://127.0.0.1:13000",
            Some("localhost:13000"),
        );
        assert_eq!(dev_localhost.web_app_url, "http://localhost:18088");
        assert_eq!(
            dev_localhost.releases_base_url,
            "http://localhost:18088/releases/v1.0.5"
        );
        assert_eq!(
            dev_localhost.release_manifest_url(),
            "http://localhost:18088/releases/v1.0.5/release-manifest.v1.json"
        );

        let dev_127 = base.resolve_localhost_devnet_app_release_config(
            false,
            true,
            "http://127.0.0.1:13000",
            Some("127.0.0.1:13000"),
        );
        assert_eq!(dev_127.web_app_url, "http://127.0.0.1:18088");
        assert_eq!(
            dev_127.releases_base_url,
            "http://127.0.0.1:18088/releases/v1.0.5"
        );

        // Production MUST ignore devnet flag and loopback Host headers.
        let prod = base.resolve_localhost_devnet_app_release_config(
            true,
            true,
            "https://s3nomi.net",
            Some("localhost:13000"),
        );
        assert_eq!(prod.web_app_url, DEFAULT_WEB_APP_URL);
        assert_eq!(
            prod.releases_base_url,
            default_releases_base_url(&base.app_version)
        );

        // Non-devnet mode MUST leave default URLs untouched.
        let non_dev = base.resolve_localhost_devnet_app_release_config(
            false,
            false,
            "http://127.0.0.1:13000",
            Some("localhost:13000"),
        );
        assert_eq!(non_dev.web_app_url, DEFAULT_WEB_APP_URL);

        // Custom operator URLs must be preserved in devnet mode.
        let custom = AppReleaseConfig {
            web_app_url: "https://vault.custom-mirror.org".into(),
            releases_base_url: "https://dl.custom-mirror.org/v1.0.2".into(),
            ..AppReleaseConfig::default()
        };
        let dev_custom = custom.resolve_localhost_devnet_app_release_config(
            false,
            true,
            "http://127.0.0.1:13000",
            Some("localhost:13000"),
        );
        assert_eq!(dev_custom.web_app_url, "https://vault.custom-mirror.org");
        assert_eq!(
            dev_custom.releases_base_url,
            "https://dl.custom-mirror.org/v1.0.2"
        );

        // Public internet alpha site_url must NEVER be rewritten to localhost:18088 via spoofed Host.
        let public_alpha = base.resolve_localhost_devnet_app_release_config(
            false,
            true,
            "https://alpha.s3nomi.net",
            Some("localhost:13000"),
        );
        assert_eq!(public_alpha.web_app_url, DEFAULT_WEB_APP_URL);
        assert_eq!(
            public_alpha.releases_base_url,
            default_releases_base_url(&base.app_version)
        );

        // Non-digit port signs (e.g. `localhost:+13000`) must be rejected, falling back to site_url.
        let plus_port = base.resolve_localhost_devnet_app_release_config(
            false,
            true,
            "http://127.0.0.1:13000",
            Some("localhost:+13000"),
        );
        assert_eq!(plus_port.web_app_url, "http://127.0.0.1:18088");
        assert_eq!(
            plus_port.releases_base_url,
            "http://127.0.0.1:18088/releases/v1.0.5"
        );
    }

    #[test]
    fn derives_canonical_releases_base_url_from_app_version_when_unset() {
        let derived = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_APP_VERSION" => Ok(Some(zeroize::Zeroizing::new("1.2.0".into()))),
            _ => Ok(None),
        });
        assert_eq!(
            derived.releases_base_url,
            "https://releases.s3nomi.net/v1.2.0"
        );
        assert_eq!(
            derived.release_manifest_url(),
            "https://releases.s3nomi.net/v1.2.0/release-manifest.v1.json"
        );
        assert_eq!(
            derived.linux_filename(),
            "s3nomi-app-1.2.0-linux-x86_64.AppImage"
        );
        assert_eq!(
            derived.windows_filename(),
            "s3nomi-app-1.2.0-windows-x86_64.exe"
        );

        let normalized_v = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_APP_VERSION" => Ok(Some(zeroize::Zeroizing::new("v2.3.4-rc.1".into()))),
            _ => Ok(None),
        });
        assert_eq!(
            normalized_v.releases_base_url,
            "https://releases.s3nomi.net/v2.3.4-rc.1"
        );

        let invalid_ver = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_APP_VERSION" => Ok(Some(zeroize::Zeroizing::new("not-a-semver!".into()))),
            _ => Ok(None),
        });
        assert_eq!(invalid_ver.releases_base_url, DEFAULT_RELEASES_BASE_URL);
        assert!(
            invalid_ver
                .validate()
                .iter()
                .any(|e| e.contains("S3NOMI_APP_VERSION"))
        );

        let explicit_override = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_APP_VERSION" => Ok(Some(zeroize::Zeroizing::new("1.2.0".into()))),
            "S3NOMI_RELEASES_BASE_URL" => Ok(Some(zeroize::Zeroizing::new(
                "https://releases.s3nomi.net/v1.2.0".into(),
            ))),
            _ => Ok(None),
        });
        assert_eq!(
            explicit_override.releases_base_url,
            "https://releases.s3nomi.net/v1.2.0"
        );

        let explicit_empty = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_RELEASES_BASE_URL" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
            _ => Ok(None),
        });
        assert!(explicit_empty.releases_base_url.is_empty());
        assert!(
            explicit_empty
                .validate()
                .iter()
                .any(|e| e.contains("S3NOMI_RELEASES_BASE_URL must not be empty"))
        );

        let non_utf8_releases = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_RELEASES_BASE_URL" => Err("invalid utf8".into()),
            _ => Ok(None),
        });
        assert!(
            non_utf8_releases.validate().iter().any(|e| {
                e.contains("S3NOMI_RELEASES_BASE_URL contains invalid non-UTF-8 bytes")
            })
        );
        assert!(
            non_utf8_releases.validate_production().iter().any(|e| {
                e.contains("S3NOMI_RELEASES_BASE_URL contains invalid non-UTF-8 bytes")
            })
        );

        let loopback_http_override = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_RELEASES_BASE_URL" => Ok(Some(zeroize::Zeroizing::new(
                "http://127.0.0.1:9000/releases".into(),
            ))),
            _ => Ok(None),
        });
        assert!(
            loopback_http_override
                .validate_production()
                .iter()
                .any(|e| e.contains("S3NOMI_RELEASES_BASE_URL")),
            "production validation must reject non-HTTPS loopback S3NOMI_RELEASES_BASE_URL override"
        );

        let unsafe_scheme_override = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_RELEASES_BASE_URL" => {
                Ok(Some(zeroize::Zeroizing::new("javascript:alert(1)".into())))
            }
            _ => Ok(None),
        });
        assert!(
            unsafe_scheme_override
                .validate()
                .iter()
                .any(|e| e.contains("S3NOMI_RELEASES_BASE_URL")),
            "validation must reject unsafe javascript: scheme in S3NOMI_RELEASES_BASE_URL"
        );
    }

    #[tokio::test]
    async fn download_ssr_links_canonical_release_binaries_and_cli_archives_across_locales() {
        let (status, html) = crate::app::render_ssr_for_test(
            "/download",
            crate::legal::LegalConfig::default(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-app-1.0.5-linux-x86_64.AppImage\""
        ));
        assert!(html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-app-1.0.5-macos-universal.dmg\""
        ));
        assert!(html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-app-1.0.5-windows-x86_64.exe\""
        ));
        assert!(html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-app-1.0.5-android-universal.apk\""
        ));
        assert!(
            !html.contains("href=\"https://github.com/s3nomi/s3nomi_app/releases\""),
            "platform download links must target direct release binaries, not the HTML releases page"
        );
        assert!(!html.contains("com.autonomi.s3nomi"));

        let (adv_status, adv_html) = crate::app::render_ssr_for_test(
            "/download?view=advanced",
            crate::legal::LegalConfig::default(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(adv_status, axum::http::StatusCode::OK);
        assert!(adv_html.contains("com.s3nomi.app"));
        assert!(!adv_html.contains("com.autonomi.s3nomi"));
        assert!(adv_html.contains("downloaded binary or archive"));
        assert!(adv_html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-cli-1.0.5-linux-x86_64.tar.gz\""
        ));
        assert!(adv_html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-cli-1.0.5-macos-universal.tar.gz\""
        ));
        assert!(adv_html.contains(
            "href=\"https://releases.s3nomi.net/v1.0.5/s3nomi-cli-1.0.5-windows-x86_64.zip\""
        ));
        assert!(adv_html.contains(
            "s3nomi-cli audit-web https://app.s3nomi.net --manifest release-manifest.v1.json"
        ));

        for loc in crate::i18n::ALL_LOCALES {
            let base_dl = loc.localize_path("/download");
            for (path, expected_gh_count) in [
                (base_dl.clone(), 3usize),
                (format!("{base_dl}?view=advanced"), 4usize),
            ] {
                let (loc_status, loc_html) = crate::app::render_ssr_for_test(
                    &path,
                    crate::legal::LegalConfig::default(),
                    "https://s3nomi.net",
                )
                .await;
                assert_eq!(loc_status, axum::http::StatusCode::OK, "path={path}");
                let gh_href_attr = format!("href=\"{S3NOMI_APP_GITHUB_URL}\"");
                let gh_anchor_tags: Vec<&str> = loc_html
                    .match_indices(&gh_href_attr)
                    .map(|(idx, _)| {
                        let start = loc_html[..idx].rfind("<a ").unwrap_or_else(|| {
                            panic!(
                                "[{}] missing opening <a tag before {gh_href_attr}",
                                loc.code()
                            )
                        });
                        let end_rel = loc_html[idx..].find('>').unwrap_or_else(|| {
                            panic!("[{}] missing closing > for {gh_href_attr}", loc.code())
                        });
                        &loc_html[start..=idx + end_rel]
                    })
                    .collect();
                assert_eq!(
                    gh_anchor_tags.len(),
                    expected_gh_count,
                    "[{code}] unexpected GitHub repo link count on {path} (found {})",
                    gh_anchor_tags.len(),
                    code = loc.code()
                );
                for tag in gh_anchor_tags {
                    assert!(
                        tag.contains("target=\"_blank\"")
                            && tag.contains("rel=\"noopener noreferrer\""),
                        "[{code}] GitHub anchor tag must include both target=\"_blank\" and rel=\"noopener noreferrer\": {tag}",
                        code = loc.code()
                    );
                }
                assert!(
                    !loc_html.contains("com.autonomi.s3nomi"),
                    "[{code}] stale bundle ID com.autonomi.s3nomi leaked into {path}",
                    code = loc.code()
                );
            }
        }
    }

    #[tokio::test]
    async fn download_greys_out_unavailable_platforms_and_offers_web_vault_across_all_six_locales()
    {
        let rel = AppReleaseConfig {
            app_version: "1.0.0".into(),
            releases_base_url: "https://releases.s3nomi.net/v1.0.0".into(),
            web_app_url: "https://app.s3nomi.net".into(),
            ios_app_url: None,
            linux_available: true,
            macos_available: false,
            windows_available: true,
            android_available: true,
            ..Default::default()
        };
        assert_eq!(
            rel.platform_availability_meta_value(),
            "linux,windows,android"
        );
        let all_off = AppReleaseConfig {
            linux_available: false,
            macos_available: false,
            windows_available: false,
            android_available: false,
            ..Default::default()
        };
        assert_eq!(all_off.platform_availability_meta_value(), "none");

        // `from_env_with`: when at least one SHA-256 is set, unset platforms start unavailable;
        // when none are set, all 4 start available pending live HEAD probe.
        let (sha_lin, _, sha_win, sha_and, _) = test_prod_sha256s();
        let partial = AppReleaseConfig::from_env_with(|k| match k {
            "S3NOMI_SHA256_LINUX" => Ok(Some(zeroize::Zeroizing::new(sha_lin.clone()))),
            "S3NOMI_SHA256_WINDOWS" => Ok(Some(zeroize::Zeroizing::new(sha_win.clone()))),
            "S3NOMI_SHA256_ANDROID" => Ok(Some(zeroize::Zeroizing::new(sha_and.clone()))),
            _ => Ok(None),
        });
        assert!(partial.linux_available);
        assert!(!partial.macos_available);
        assert!(partial.windows_available);
        assert!(partial.android_available);
        let none_set = AppReleaseConfig::from_env_with(|_| Ok(None));
        assert!(none_set.linux_available && none_set.macos_available);
        assert!(none_set.windows_available && none_set.android_available);

        for loc in crate::i18n::ALL_LOCALES {
            let dl = crate::i18n::download::download_copy(loc);
            let path = format!("{}/download", loc.path_prefix());
            let (st, html) = crate::app::render_ssr_for_test_with_release(
                &path,
                crate::legal::LegalConfig::default(),
                rel.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(st, axum::http::StatusCode::OK);
            assert!(
                html.contains(
                    "name=\"s3nomi-platform-availability\" content=\"linux,windows,android\""
                ),
                "{path} must emit s3nomi-platform-availability=linux,windows,android"
            );
            assert!(
                !html.contains("href=\"https://releases.s3nomi.net/v1.0.0/s3nomi-app-1.0.0-macos-universal.dmg\""),
                "{path} must not link missing macOS DMG"
            );
            assert!(
                html.contains("class=\"btn btn-disabled\"")
                    && html.contains(" disabled")
                    && html.contains("aria-disabled=\"true\""),
                "{path} must render disabled button for unavailable platforms"
            );
            assert!(
                html.contains("platform-card-unavailable"),
                "{path} must mark unavailable platform cards"
            );
            assert!(
                html.contains(dl.platform_unavailable_note),
                "{path} must render localized platform_unavailable_note"
            );
            assert!(
                html.contains(dl.use_web_vault_instead_btn),
                "{path} must render localized use_web_vault_instead_btn"
            );
            if loc != crate::i18n::SiteLocale::En {
                assert!(
                    !html.contains("Not yet published for this release"),
                    "{path} must not leak English unavailable note"
                );
                assert!(
                    !html.contains("Use Web Vault instead"),
                    "{path} must not leak English Web Vault fallback button"
                );
            }
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn probe_release_artifact_links_handles_redirects_200_404_and_preserves_on_503() {
        use axum::{Router, http::StatusCode, http::header, response::IntoResponse, routing::head};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/v1.0.0/s3nomi-app-1.0.0-linux-x86_64.AppImage",
                head(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://objects.example/linux.AppImage")],
                    )
                        .into_response()
                }),
            )
            .route(
                "/v1.0.0/s3nomi-app-1.0.0-macos-universal.dmg",
                head(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/v1.0.0/s3nomi-app-1.0.0-windows-x86_64.exe",
                head(|| async { StatusCode::OK }),
            )
            .route(
                "/v1.0.0/s3nomi-app-1.0.0-android-universal.apk",
                head(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = AppReleaseConfig {
            app_version: "1.0.0".into(),
            releases_base_url: format!("http://{addr}/v1.0.0"),
            linux_available: false,
            macos_available: true,
            windows_available: false,
            android_available: true,
            ..Default::default()
        };
        let tracker = ReleaseAvailabilityTracker::from_config(&cfg);
        let client = build_release_probe_client().expect("probe client");
        probe_release_artifact_links(&client, &cfg, &tracker).await;
        tracker.apply_to(&mut cfg);
        assert!(cfg.linux_available, "302 with Location must mark available");
        assert!(!cfg.macos_available, "404 must mark unavailable");
        assert!(cfg.windows_available, "200 must mark available");
        assert!(
            cfg.android_available,
            "503 must preserve prior available bit"
        );

        srv.abort();
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn probe_release_artifact_links_keeps_unpinned_platforms_disabled_even_on_200_ok() {
        use axum::{Router, http::StatusCode, routing::head};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/v1.0.2/s3nomi-app-1.0.2-linux-x86_64.AppImage",
                head(|| async { StatusCode::OK }),
            )
            .route(
                "/v1.0.2/s3nomi-app-1.0.2-macos-universal.dmg",
                head(|| async { StatusCode::OK }),
            )
            .route(
                "/v1.0.2/s3nomi-app-1.0.2-windows-x86_64.exe",
                head(|| async { StatusCode::OK }),
            )
            .route(
                "/v1.0.2/s3nomi-app-1.0.2-android-universal.apk",
                head(|| async { StatusCode::OK }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (sha_lin, _, _, _, _) = test_prod_sha256s();
        let mut partial_cfg = AppReleaseConfig {
            app_version: "1.0.2".into(),
            releases_base_url: format!("http://{addr}/v1.0.2"),
            sha256_linux: Some(sha_lin),
            linux_available: false,
            macos_available: true,
            windows_available: true,
            android_available: true,
            ..Default::default()
        };
        let tracker = ReleaseAvailabilityTracker::from_config(&partial_cfg);
        let client = build_release_probe_client().expect("probe client");
        probe_release_artifact_links(&client, &partial_cfg, &tracker).await;
        tracker.apply_to(&mut partial_cfg);
        assert!(
            partial_cfg.linux_available,
            "pinned platform returning 200 must become available"
        );
        assert!(
            !partial_cfg.macos_available
                && !partial_cfg.windows_available
                && !partial_cfg.android_available,
            "unpinned platforms must remain unavailable even when HEAD returns 200 OK"
        );

        let mut forced_pin_zero = AppReleaseConfig {
            app_version: "1.0.2".into(),
            releases_base_url: format!("http://{addr}/v1.0.2"),
            linux_available: true,
            macos_available: true,
            windows_available: true,
            android_available: true,
            ..Default::default()
        };
        let zero_tracker = ReleaseAvailabilityTracker::from_config_for_mode(&forced_pin_zero, true);
        probe_release_artifact_links(&client, &forced_pin_zero, &zero_tracker).await;
        zero_tracker.apply_to(&mut forced_pin_zero);
        assert!(
            !forced_pin_zero.linux_available
                && !forced_pin_zero.macos_available
                && !forced_pin_zero.windows_available
                && !forced_pin_zero.android_available,
            "enforced pinning with zero SHA-256 digests must keep every platform disabled even on 200 OK"
        );

        let raw_malformed_dev = AppReleaseConfig {
            app_version: "1.0.2".into(),
            releases_base_url: format!("http://{addr}/v1.0.2"),
            sha256_linux: Some("not-a-valid-sha256".into()),
            linux_available: true,
            macos_available: true,
            windows_available: true,
            android_available: true,
            ..Default::default()
        };
        assert!(raw_malformed_dev.has_any_primary_sha256());
        let mut sanitized_dev = raw_malformed_dev.sanitized_for_render();
        let malformed_dev_tracker = ReleaseAvailabilityTracker::from_config_for_mode(
            &sanitized_dev,
            raw_malformed_dev.has_any_primary_sha256(),
        );
        probe_release_artifact_links(&client, &sanitized_dev, &malformed_dev_tracker).await;
        malformed_dev_tracker.apply_to(&mut sanitized_dev);
        assert!(
            !sanitized_dev.linux_available
                && !sanitized_dev.macos_available
                && !sanitized_dev.windows_available
                && !sanitized_dev.android_available,
            "malformed primary SHA-256 in DEV must keep all platforms disabled even after HEAD 200 OK"
        );

        srv.abort();
    }
}
