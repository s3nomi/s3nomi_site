#![recursion_limit = "256"]

#[cfg(feature = "ssr")]
mod server {
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use axum::{
        Router,
        body::{Body, Bytes},
        extract::{Request, State},
        http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
        middleware::{self, Next},
        response::{Html, IntoResponse, Redirect, Response},
        routing::{get, post},
    };
    use http_body_util::{BodyExt, Limited};
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        server::conn::auto::Builder as HyperAutoBuilder,
    };
    use leptos::config::Env;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, file_and_error_handler_with_context};
    use s3nomi_site::{
        app::{
            AccountNoticeView, AccountStatusSnapshot, cached_leptos_route_list,
            canonicalize_deactivation_reason, format_iec_amount, format_unix_ms_utc,
            is_dmca_notice, is_lapsed_natural_expiry, meter_bounds, shell,
        },
        download::AppReleaseConfig,
        i18n::{
            ALL_LOCALES, PREFIXED_LOCALES, SiteLocale,
            chrome::{chrome_copy, format_rate_limit_body},
            format_backtick_html_escaped,
            pricing::{
                account_status_state_label, format_claim_ticket_txt,
                format_guard_rate_billing_pre_msg, format_guard_rate_billing_target_msg,
                format_guard_rate_checkout_msg, format_guard_rate_rotate_no_revoke_msg,
                format_guard_rate_rotate_pre_msg, format_guard_rate_status_target_msg,
                format_guard_rate_ticket_msg, format_guard_rate_topup_global_msg,
                format_guard_rate_topup_pre_msg, format_guard_rate_topup_target_msg,
                format_meter_fallback_localized, format_meter_readout_localized,
                format_notices_heading, format_rotated_alert, format_rotated_app_note,
                pricing_copy,
            },
            welcome::{
                format_app_quickstart_grover_note, format_app_quickstart_salt_warning,
                format_claim_err_zerojs_rate_limited, format_gib_localized, welcome_copy,
            },
        },
        legal::LegalConfig,
        orders::{
            self, ClaimedCredentials, OrderQueue, OrderStatusResolution, ProvisionedOrderMetadata,
            SecretClaimAttempt, WelcomeAdminRecoveryCap,
        },
        stripe::{self, StripeConfig},
        vault_kit::{
            MLKEM768_CT_LEN, MLKEM768_EK_LEN, X25519_KEY_LEN, ct_eq_bytes,
            decode_base64url_nopad_bounded, encode_base64url_nopad, generate_csprng_crockford_4,
            normalize_crockford_4, validate_mlkem768_ciphertext, validate_mlkem768_encaps_key,
            validate_x25519_public_key,
        },
    };
    use tower::limit::GlobalConcurrencyLimitLayer;
    use tower_http::timeout::TimeoutLayer;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    const MAX_CHECKOUT_FORM_BYTES: usize = 8 * 1024;
    const MAX_STRIPE_WEBHOOK_BYTES: usize = 256 * 1024;
    pub(crate) const MAX_ACTIVE_PAIR_SLOTS: usize = 1_024;
    pub(crate) const PAIR_SLOT_TTL: Duration = Duration::from_secs(120);
    pub(crate) const MAX_PAIR_BODY_BYTES: usize = 16_384;
    pub(crate) const MAX_PAIR_SEALED_CIPHERTEXT_BYTES: usize =
        s3nomi_site::vault_kit::MAX_PAIR_SEALED_CIPHERTEXT_BYTES;
    const MAX_PAIR_TOMBSTONES: usize = 2_048;
    pub(crate) const FAVICON_SVG: &str = include_str!("../public/favicon.svg");
    pub(crate) const ROBOTS_TXT: &str = include_str!("../public/robots.txt");
    pub(crate) const MAIN_CSS: &str = include_str!("../style/main.css");
    pub(crate) const DEFAULT_LEPTOS_OUTPUT_NAME: &str = "s3nomi_site";

    /// Publicly-known Void VM demo bearer token seeded by `../s3nomi/deploy.sh`;
    /// MUST NEVER be accepted in production (`LEPTOS_ENV=PROD` or live Stripe key).
    pub(crate) const INSECURE_DEMO_ADMIN_TOKEN: &str =
        "void_vm_metrics_bearer_token_9f8e7d6c5b4a3928";

    const INVALID_UTF8_SENTINEL: &str = "\0<invalid-non-utf8>";

    /// Resolves the default local `s3nomi` admin URL from `S3NOMI_BIND` when `S3NOMI_ADMIN_URL`
    /// is unset, translating wildcard bind addresses (`0.0.0.0:PORT` -> `http://127.0.0.1:PORT`,
    /// `[::]:PORT` -> `http://[::1]:PORT`) to match `s3nomi-onboard` (`../s3nomi/src/bin/onboard.rs`).
    pub(crate) fn resolve_default_admin_url_from_bind(s3nomi_bind: Option<&str>) -> String {
        let Some(raw) = s3nomi_bind.map(str::trim).filter(|s| !s.is_empty()) else {
            return "http://127.0.0.1:8080".to_string();
        };
        if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
            let port = sock.port();
            if port == 0 {
                return "http://127.0.0.1:8080".to_string();
            }
            return match sock {
                std::net::SocketAddr::V4(v4) => {
                    let ip = if v4.ip().is_unspecified() {
                        std::net::Ipv4Addr::LOCALHOST
                    } else {
                        *v4.ip()
                    };
                    format!("http://{ip}:{port}")
                }
                std::net::SocketAddr::V6(v6) => {
                    let ip = if v6.ip().is_unspecified() {
                        std::net::Ipv6Addr::LOCALHOST
                    } else {
                        *v6.ip()
                    };
                    format!("http://[{ip}]:{port}")
                }
            };
        }
        if let Some(port_str) = raw.strip_prefix(':').or_else(|| raw.strip_prefix(":::"))
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return format!("http://127.0.0.1:{port}");
        }
        "http://127.0.0.1:8080".to_string()
    }

    fn is_local_or_vpn_ipv4(v4: std::net::Ipv4Addr) -> bool {
        let o = v4.octets();
        let is_rfc6598_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
        v4.is_loopback() || v4.is_private() || is_rfc6598_cgnat
    }

    /// Validates that `raw_url` is a clean `http://` base origin pointing strictly to a loopback,
    /// RFC 1918 / RFC 6598 / IPv6 ULA private IP, `localhost`, or single-label/`.internal`/`.local` private
    /// service hostname with a valid non-zero port and no userinfo, path suffix, query, or fragment.
    ///
    /// Refuses public domains/IPs, `https://`, and wildcard bind addresses (`0.0.0.0`, `[::]`) so
    /// `S3NOMI_ADMIN_TOKEN` and customer `AWS_SECRET_ACCESS_KEY` values are never transmitted over
    /// cleartext HTTP to external hosts or misrouted by path/query concatenation.
    pub(crate) fn validate_local_admin_base_url(raw_url: &str) -> Result<String, String> {
        if raw_url == INVALID_UTF8_SENTINEL {
            return Err("S3NOMI_ADMIN_URL contains invalid non-UTF-8 bytes".into());
        }
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("S3NOMI_ADMIN_URL must not be empty".into());
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(
                "S3NOMI_ADMIN_URL must not contain whitespace or control characters".into(),
            );
        }
        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return Err(
                "S3NOMI_ADMIN_URL must start with http:// (e.g. http://127.0.0.1:8080)".into(),
            );
        };
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(format!(
                "S3NOMI_ADMIN_URL must use http:// for local loopback/private admin calls (got {}://)",
                scheme.to_ascii_lowercase()
            ));
        }
        if rest.contains('?') || rest.contains('#') {
            return Err("S3NOMI_ADMIN_URL must not contain query parameters or fragments".into());
        }
        let (authority, path_rest) = match rest.split_once('/') {
            Some((a, p)) => (a, p),
            None => (rest, ""),
        };
        if !path_rest.trim_matches('/').is_empty() {
            return Err(
                "S3NOMI_ADMIN_URL must be a base origin without a path suffix (s3nomi_site appends /_s3nomi/admin/onboard)"
                    .into(),
            );
        }
        if authority.is_empty() {
            return Err("S3NOMI_ADMIN_URL is missing a host".into());
        }
        if authority.contains('@') {
            return Err("S3NOMI_ADMIN_URL must not contain userinfo (@)".into());
        }

        if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some((v6_str, rem)) = after_bracket.split_once(']') else {
                return Err("S3NOMI_ADMIN_URL has an unclosed IPv6 bracket".into());
            };
            let v6: std::net::Ipv6Addr = v6_str
                .parse()
                .map_err(|_| "S3NOMI_ADMIN_URL contains an invalid IPv6 address".to_string())?;
            if v6.is_unspecified() {
                return Err(
                    "S3NOMI_ADMIN_URL must not use wildcard bind address [::]; use [::1]".into(),
                );
            }
            let is_local_or_private_v6 = v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || v6.to_ipv4_mapped().is_some_and(is_local_or_vpn_ipv4);
            if !is_local_or_private_v6 {
                return Err(
                    "S3NOMI_ADMIN_URL must point to a loopback or private IPv6 address (refusing to send bearer token over cleartext HTTP to a public address)"
                        .into(),
                );
            }
            if rem.is_empty() {
                return Ok(format!("http://[{v6}]"));
            }
            let Some(port_str) = rem.strip_prefix(':') else {
                return Err("S3NOMI_ADMIN_URL has an invalid IPv6 port suffix".into());
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("S3NOMI_ADMIN_URL has an invalid port '{port_str}'"))?;
            if port == 0 {
                return Err("S3NOMI_ADMIN_URL port must be non-zero".into());
            }
            return Ok(format!("http://[{v6}]:{port}"));
        }

        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        let (host_part, port_opt) = if colon_count == 0 {
            (authority, None)
        } else if colon_count == 1 {
            let (h, p_str) = authority.split_once(':').unwrap();
            if h.is_empty() {
                return Err("S3NOMI_ADMIN_URL is missing a host".into());
            }
            let port: u16 = p_str
                .parse()
                .map_err(|_| format!("S3NOMI_ADMIN_URL has an invalid port '{p_str}'"))?;
            if port == 0 {
                return Err("S3NOMI_ADMIN_URL port must be non-zero".into());
            }
            (h, Some(port))
        } else {
            return Err(
                "S3NOMI_ADMIN_URL contains an unbracketed IPv6 address; wrap IPv6 literal in [...]"
                    .into(),
            );
        };

        let normalized_host = if let Ok(v4) = host_part.parse::<std::net::Ipv4Addr>() {
            if v4.is_unspecified() {
                return Err(
                    "S3NOMI_ADMIN_URL must not use wildcard bind address 0.0.0.0; use 127.0.0.1"
                        .into(),
                );
            }
            if !is_local_or_vpn_ipv4(v4) {
                return Err(
                    "S3NOMI_ADMIN_URL must point to a loopback, RFC 1918 private, or RFC 6598 shared/VPN IP (refusing to send bearer token over cleartext HTTP to a public IP)"
                        .into(),
                );
            }
            v4.to_string()
        } else {
            let host_lc = host_part.to_ascii_lowercase();
            let valid_hostname = !host_lc.is_empty()
                && host_lc.len() <= 253
                && !host_lc.starts_with('.')
                && !host_lc.ends_with('.')
                && host_lc.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && !host_lc
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
            if !valid_hostname {
                return Err(format!(
                    "S3NOMI_ADMIN_URL contains an invalid host '{host_part}'"
                ));
            }
            let is_local_service_name = host_lc == "localhost"
                || host_lc.ends_with(".localhost")
                || !host_lc.contains('.')
                || host_lc.ends_with(".internal")
                || host_lc.ends_with(".local");
            if !is_local_service_name {
                return Err(
                    "S3NOMI_ADMIN_URL must point to localhost, a private container hostname, or a loopback/private IP (refusing to send bearer token over cleartext HTTP to a public domain)"
                        .into(),
                );
            }
            host_lc
        };

        match port_opt {
            Some(port) => Ok(format!("http://{normalized_host}:{port}")),
            None => Ok(format!("http://{normalized_host}")),
        }
    }

    #[derive(Clone)]
    pub(crate) struct AdminAuthConfig {
        pub(crate) admin_url: String,
        pub(crate) admin_token: Option<Zeroizing<String>>,
        pub(crate) admin_token_error: Option<String>,
    }

    impl std::fmt::Debug for AdminAuthConfig {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AdminAuthConfig")
                .field("admin_url", &self.admin_url)
                .field(
                    "admin_token",
                    &self.admin_token.as_ref().map(|_| "[REDACTED]"),
                )
                .field("admin_token_error", &self.admin_token_error)
                .finish()
        }
    }

    impl AdminAuthConfig {
        pub(crate) fn from_env() -> Self {
            Self::from_env_with(orders::read_utf8_env_zeroizing)
        }

        pub(crate) fn from_env_with<F>(mut lookup: F) -> Self
        where
            F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
        {
            let admin_url = match lookup("S3NOMI_ADMIN_URL") {
                Err(_) => INVALID_UTF8_SENTINEL.to_string(),
                Ok(Some(v)) if !v.trim().is_empty() => v.trim().to_string(),
                Ok(_) => {
                    let bind_opt = lookup("S3NOMI_BIND").ok().flatten();
                    resolve_default_admin_url_from_bind(bind_opt.as_deref().map(String::as_str))
                }
            };

            // Fail closed on non-UTF-8 `S3NOMI_ADMIN_TOKEN`: NEVER silently downgrade to
            // `S3NOMI_METRICS_TOKEN`, matching `s3nomi::resolve_required_admin_token`.
            let (admin_token, admin_token_error) = match lookup("S3NOMI_ADMIN_TOKEN") {
                Err(e) => (None, Some(e)),
                Ok(Some(tok)) if !tok.trim().is_empty() => {
                    (Some(Zeroizing::new(tok.trim().to_owned())), None)
                }
                Ok(_) => match lookup("S3NOMI_METRICS_TOKEN") {
                    Err(e) => (None, Some(e)),
                    Ok(Some(mtok)) if !mtok.trim().is_empty() => {
                        (Some(Zeroizing::new(mtok.trim().to_owned())), None)
                    }
                    Ok(_) => (None, None),
                },
            };

            Self {
                admin_url,
                admin_token,
                admin_token_error,
            }
        }

        pub(crate) fn validated_bearer_token(&self) -> Result<&str, String> {
            if let Some(ref err) = self.admin_token_error {
                return Err(err.clone());
            }
            let Some(ref raw_tok) = self.admin_token else {
                return Err("S3NOMI_ADMIN_TOKEN (or S3NOMI_METRICS_TOKEN) is not set".into());
            };
            let trimmed = raw_tok.trim();
            if trimmed.is_empty() {
                return Err("S3NOMI_ADMIN_TOKEN (or S3NOMI_METRICS_TOKEN) is not set".into());
            }
            if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
                return Err(
                    "S3NOMI_ADMIN_TOKEN / S3NOMI_METRICS_TOKEN must contain only visible ASCII characters without whitespace or control characters"
                        .into(),
                );
            }
            Ok(trimmed)
        }

        pub(crate) fn normalized_local_endpoint(&self) -> Result<String, String> {
            let base = validate_local_admin_base_url(&self.admin_url)?;
            Ok(format!("{base}/_s3nomi/admin/onboard"))
        }

        pub(crate) fn can_talk_to_local_admin(&self) -> bool {
            self.validated_bearer_token().is_ok() && self.normalized_local_endpoint().is_ok()
        }

        pub(crate) fn validate(&self) -> Vec<String> {
            let mut problems = Vec::new();
            if let Err(e) = self.validated_bearer_token() {
                problems.push(format!(
                    "{e} (top-up key validation and delayed-payment secret recovery will fail closed)"
                ));
            }
            if let Err(e) = self.normalized_local_endpoint() {
                problems.push(e);
            }
            problems
        }

        pub(crate) fn validate_production(&self) -> Vec<String> {
            let mut problems = self.validate();
            if let Ok(tok) = self.validated_bearer_token() {
                if tok == INSECURE_DEMO_ADMIN_TOKEN {
                    problems.push(
                        "S3NOMI_ADMIN_TOKEN / S3NOMI_METRICS_TOKEN uses the hardcoded Void VM demo token in production"
                            .into(),
                    );
                } else if tok.chars().all(|c| c == '.')
                    || tok.contains("...")
                    || (tok.starts_with('<') && tok.ends_with('>'))
                    || (tok.starts_with('[') && tok.ends_with(']'))
                    || tok.eq_ignore_ascii_case("changeme")
                    || tok.eq_ignore_ascii_case("replace_me")
                    || tok.starts_with("REPLACE_WITH_")
                {
                    problems.push(
                        "S3NOMI_ADMIN_TOKEN / S3NOMI_METRICS_TOKEN uses a placeholder value in production"
                            .into(),
                    );
                }
            }
            problems
        }
    }

    pub(crate) fn is_explicit_mainnet_devnet_env(raw_devnet: Option<&str>) -> bool {
        raw_devnet.map(str::trim).is_some_and(|v| {
            v.eq_ignore_ascii_case("false")
                || v == "0"
                || v.eq_ignore_ascii_case("no")
                || v.eq_ignore_ascii_case("off")
        })
    }

    /// Parses `S3NOMI_ALLOW_DEV`, accepting only explicit truthy (`1`/`true`/`yes`/`on`) or falsy
    /// (`0`/`false`/`no`/`off`) tokens so typos or non-UTF-8 bytes fail closed with a clear diagnostic.
    pub(crate) fn parse_allow_dev_env(raw_allow_dev: Option<&str>) -> Result<bool, String> {
        let Some(raw) = raw_allow_dev else {
            return Ok(false);
        };
        if raw == INVALID_UTF8_SENTINEL {
            return Err("S3NOMI_ALLOW_DEV contains invalid non-UTF-8 bytes".into());
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
            || trimmed.eq_ignore_ascii_case("on")
        {
            return Ok(true);
        }
        if trimmed == "0"
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("no")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return Ok(false);
        }
        Err(format!(
            "S3NOMI_ALLOW_DEV has unrecognized value '{trimmed}'; expected 1/true or 0/false"
        ))
    }

    pub(crate) fn is_effective_production_for_build(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        raw_s3nomi_devnet: Option<&str>,
        raw_allow_dev: Option<&str>,
        is_release_build: bool,
    ) -> bool {
        let allow_dev = matches!(parse_allow_dev_env(raw_allow_dev), Ok(true));
        !matches!(leptos_env, Env::DEV)
            || stripe_cfg.is_live_key()
            || is_explicit_mainnet_devnet_env(raw_s3nomi_devnet)
            || (is_release_build && !allow_dev)
    }

    pub(crate) const DEFAULT_LOG_FILTER: &str = "warn,s3nomi_site=info";

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct StartupValidationReport {
        pub(crate) effective_production: bool,
        pub(crate) fatal_dev_error: bool,
        pub(crate) problems: Vec<String>,
        pub(crate) warnings: Vec<String>,
        pub(crate) secret_ttl_secs: u64,
    }

    #[cfg(test)]
    pub(crate) fn test_valid_prod_app_release_config() -> AppReleaseConfig {
        AppReleaseConfig {
            sha256_linux: Some(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            ),
            sha256_macos: Some(
                "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3".into(),
            ),
            sha256_windows: Some(
                "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c".into(),
            ),
            sha256_android: Some(
                "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730".into(),
            ),
            ..AppReleaseConfig::default()
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_startup_config(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        admin_cfg: &AdminAuthConfig,
        legal_cfg: &LegalConfig,
        raw_s3nomi_devnet: Option<&str>,
        ttl_resolution: orders::SecretKeyTtlResolution,
        blind_index_resolution: orders::BlindIndexKeyResolution,
    ) -> StartupValidationReport {
        let prod_app_rel = test_valid_prod_app_release_config();
        evaluate_startup_config_for_build(
            leptos_env,
            stripe_cfg,
            admin_cfg,
            legal_cfg,
            &prod_app_rel,
            raw_s3nomi_devnet,
            None,
            false,
            ttl_resolution,
            blind_index_resolution,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_startup_config_for_build(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        admin_cfg: &AdminAuthConfig,
        legal_cfg: &LegalConfig,
        app_release_cfg: &AppReleaseConfig,
        raw_s3nomi_devnet: Option<&str>,
        raw_allow_dev: Option<&str>,
        is_release_build: bool,
        ttl_resolution: orders::SecretKeyTtlResolution,
        blind_index_resolution: orders::BlindIndexKeyResolution,
    ) -> StartupValidationReport {
        evaluate_startup_config_for_build_with_checkout_gate(
            leptos_env,
            stripe_cfg,
            admin_cfg,
            legal_cfg,
            app_release_cfg,
            &stripe::BetaCheckoutGate::default(),
            raw_s3nomi_devnet,
            raw_allow_dev,
            is_release_build,
            ttl_resolution,
            blind_index_resolution,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_startup_config_for_build_with_checkout_gate(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        admin_cfg: &AdminAuthConfig,
        legal_cfg: &LegalConfig,
        app_release_cfg: &AppReleaseConfig,
        checkout_gate: &stripe::BetaCheckoutGate,
        raw_s3nomi_devnet: Option<&str>,
        raw_allow_dev: Option<&str>,
        is_release_build: bool,
        ttl_resolution: orders::SecretKeyTtlResolution,
        blind_index_resolution: orders::BlindIndexKeyResolution,
    ) -> StartupValidationReport {
        let allow_dev_res = parse_allow_dev_env(raw_allow_dev);
        let allow_dev_enabled = matches!(allow_dev_res, Ok(true));
        let forced_prod_by_env_or_keys = !matches!(leptos_env, Env::DEV)
            || stripe_cfg.is_live_key()
            || is_explicit_mainnet_devnet_env(raw_s3nomi_devnet);
        let effective_production = is_effective_production_for_build(
            leptos_env,
            stripe_cfg,
            raw_s3nomi_devnet,
            raw_allow_dev,
            is_release_build,
        );
        let mut fatal_dev_error = false;
        let mut problems = if effective_production {
            let mut p = stripe_cfg.validate_production();
            p.extend(admin_cfg.validate_production());
            p.extend(legal_cfg.validate_production(Some(&stripe_cfg.site_url)));
            p.extend(app_release_cfg.validate_production());
            p.extend(orders::validate_public_s3_endpoint_env(true));
            if let Some(err) = blind_index_resolution.explicit_error {
                p.push(err);
            } else if let Some(err) = blind_index_resolution.missing_for_prod {
                p.push(err);
            }
            if let Err(err) = checkout_gate.validate() {
                p.push(err);
            }
            if let Err(err) = allow_dev_res {
                p.push(err);
            } else if allow_dev_enabled && forced_prod_by_env_or_keys {
                p.push(
                    "S3NOMI_ALLOW_DEV must not be enabled in production (unset S3NOMI_ALLOW_DEV when LEPTOS_ENV=PROD, STRIPE_SECRET_KEY is live, or S3NOMI_DEVNET=false)"
                        .into(),
                );
            }
            if matches!(leptos_env, Env::DEV) {
                if stripe_cfg.is_live_key() || is_explicit_mainnet_devnet_env(raw_s3nomi_devnet) {
                    p.push(
                        "LEPTOS_ENV must be set to PROD when STRIPE_SECRET_KEY is a live key or S3NOMI_DEVNET=false"
                            .into(),
                    );
                } else {
                    p.push(
                        "LEPTOS_ENV is DEV in a release binary build; set LEPTOS_ENV=PROD for production or S3NOMI_ALLOW_DEV=1 to explicitly allow local/staging development mode"
                            .into(),
                    );
                }
            }
            p
        } else {
            let mut p = stripe_cfg.validate();
            p.extend(admin_cfg.validate());
            p.extend(legal_cfg.validate());
            p.extend(app_release_cfg.validate());
            p.extend(orders::validate_public_s3_endpoint_env(false));
            if let Some(err) = blind_index_resolution.explicit_error {
                p.push(err);
                fatal_dev_error = true;
            }
            if let Err(err) = checkout_gate.validate() {
                p.push(err);
                fatal_dev_error = true;
            }
            if let Err(err) = allow_dev_res {
                p.push(err);
            }
            p
        };
        let mut seen = std::collections::HashSet::new();
        problems.retain(|m| seen.insert(m.clone()));

        let mut warnings = Vec::new();
        if let Some(ttl_warn) = ttl_resolution.warning {
            warnings.push(ttl_warn);
        }
        StartupValidationReport {
            effective_production,
            fatal_dev_error,
            problems,
            warnings,
            secret_ttl_secs: ttl_resolution.ttl_secs,
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct HttpServerLimits {
        pub(crate) header_read_timeout: Duration,
        pub(crate) form_body_timeout: Duration,
        pub(crate) webhook_body_timeout: Duration,
        pub(crate) request_timeout: Duration,
        pub(crate) concurrency_acquire_timeout: Duration,
        pub(crate) max_concurrent_requests: usize,
        pub(crate) max_connections: usize,
        pub(crate) idle_keepalive_timeout: Duration,
        pub(crate) h2_keep_alive_interval: Duration,
        pub(crate) shutdown_drain_timeout: Duration,
    }

    impl Default for HttpServerLimits {
        fn default() -> Self {
            Self {
                header_read_timeout: Duration::from_secs(10),
                form_body_timeout: Duration::from_secs(5),
                webhook_body_timeout: Duration::from_secs(10),
                request_timeout: Duration::from_secs(25),
                concurrency_acquire_timeout: Duration::from_secs(2),
                max_concurrent_requests: 256,
                max_connections: 512,
                idle_keepalive_timeout: Duration::from_secs(60),
                h2_keep_alive_interval: Duration::from_secs(20),
                // Must stay strictly below `runit`'s default 7-second `sv stop` SIGKILL timeout
                // so `OrderQueue::flush()` is guaranteed to run on shutdown even under Slowloris load.
                shutdown_drain_timeout: Duration::from_secs(5),
            }
        }
    }

    struct SealedSlotPayload {
        sender_x25519_pk: [u8; X25519_KEY_LEN],
        mlkem768_ct: Box<[u8; MLKEM768_CT_LEN]>,
        ciphertext: Vec<u8>,
    }

    impl Zeroize for SealedSlotPayload {
        fn zeroize(&mut self) {
            self.sender_x25519_pk.zeroize();
            self.mlkem768_ct.as_mut().zeroize();
            self.ciphertext.zeroize();
        }
    }

    impl Drop for SealedSlotPayload {
        fn drop(&mut self) {
            self.zeroize();
        }
    }

    struct ActivePairSlot {
        app_x25519_pk: [u8; X25519_KEY_LEN],
        app_mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
        consume_token_hash: [u8; 32],
        created_at: Instant,
        sealed: Option<SealedSlotPayload>,
    }

    impl Zeroize for ActivePairSlot {
        fn zeroize(&mut self) {
            self.app_x25519_pk.zeroize();
            self.app_mlkem768_ek.as_mut().zeroize();
            self.consume_token_hash.zeroize();
            if let Some(ref mut s) = self.sealed {
                s.zeroize();
            }
        }
    }

    impl Drop for ActivePairSlot {
        fn drop(&mut self) {
            self.zeroize();
        }
    }

    struct PairingRelayInner {
        slots: HashMap<[u8; 4], ActivePairSlot>,
        tombstones: HashMap<[u8; 4], Instant>,
    }

    impl PairingRelayInner {
        fn record_tombstone_at(&mut self, slot4: [u8; 4], now: Instant) {
            if self.tombstones.len() >= MAX_PAIR_TOMBSTONES && !self.tombstones.contains_key(&slot4)
            {
                self.tombstones
                    .retain(|_, ts| now.saturating_duration_since(*ts) < PAIR_SLOT_TTL);
                if self.tombstones.len() >= MAX_PAIR_TOMBSTONES
                    && let Some(oldest) = self
                        .tombstones
                        .iter()
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(k, _)| *k)
                {
                    self.tombstones.remove(&oldest);
                }
            }
            self.tombstones.insert(slot4, now);
        }

        fn sweep_expired_at(&mut self, now: Instant) {
            let expired: Vec<[u8; 4]> = self
                .slots
                .iter()
                .filter(|(_, s)| now.saturating_duration_since(s.created_at) >= PAIR_SLOT_TTL)
                .map(|(k, _)| *k)
                .collect();
            for k in expired {
                let _dropped_and_zeroized = self.slots.remove(&k);
                self.record_tombstone_at(k, now);
            }
            self.tombstones
                .retain(|_, ts| now.saturating_duration_since(*ts) < PAIR_SLOT_TTL);
        }
    }

    #[derive(Debug)]
    pub(crate) enum PairInitError {
        RelayBusy,
        CryptoRng,
    }

    pub(crate) enum PairLookupOutcome {
        Found {
            app_x25519_pk: [u8; X25519_KEY_LEN],
            app_mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
            expires_in: u64,
        },
        AlreadySealed,
        Gone,
        NotFound,
    }

    pub(crate) enum PairSealOutcome {
        Sealed,
        AlreadySealed,
        Gone,
        NotFound,
    }

    pub(crate) enum PairConsumeOutcome {
        Consumed {
            sender_x25519_pk: [u8; X25519_KEY_LEN],
            mlkem768_ct: Box<Zeroizing<[u8; MLKEM768_CT_LEN]>>,
            ciphertext: Zeroizing<Vec<u8>>,
        },
        Pending {
            expires_in: u64,
        },
        Unauthorized,
        Gone,
        NotFound,
    }

    /// Ephemeral RAM-only (`0` disk writes) `SLOT4-SAS4-PIN4` `X-Wing` rendezvous store (`6.8`).
    #[derive(Clone)]
    pub(crate) struct PairingRelayStore {
        inner: Arc<Mutex<PairingRelayInner>>,
    }

    impl PairingRelayStore {
        pub(crate) fn new() -> Self {
            let inner = Arc::new(Mutex::new(PairingRelayInner {
                slots: HashMap::new(),
                tombstones: HashMap::new(),
            }));
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let weak = Arc::downgrade(&inner);
                handle.spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(30));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    tick.tick().await;
                    loop {
                        tick.tick().await;
                        let Some(strong) = weak.upgrade() else {
                            break;
                        };
                        let mut g = strong.lock().unwrap_or_else(|e| e.into_inner());
                        g.sweep_expired_at(Instant::now());
                    }
                });
            }
            Self { inner }
        }

        pub(crate) fn init_slot_at(
            &self,
            app_x25519_pk: [u8; X25519_KEY_LEN],
            app_mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
            now: Instant,
        ) -> Result<([u8; 4], Zeroizing<String>, u64), PairInitError> {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.sweep_expired_at(now);
            if g.slots.len() >= MAX_ACTIVE_PAIR_SLOTS {
                return Err(PairInitError::RelayBusy);
            }

            let mut chosen_slot = None;
            for _ in 0..64 {
                let cand = generate_csprng_crockford_4().map_err(|_| PairInitError::CryptoRng)?;
                if !g.slots.contains_key(&*cand) && !g.tombstones.contains_key(&*cand) {
                    chosen_slot = Some(*cand);
                    break;
                }
            }
            let Some(slot4) = chosen_slot else {
                return Err(PairInitError::RelayBusy);
            };

            let mut raw_token = Zeroizing::new([0u8; 32]);
            if getrandom::getrandom(&mut raw_token[..]).is_err() {
                return Err(PairInitError::CryptoRng);
            }
            let consume_token_hash = *blake3::hash(&*raw_token).as_bytes();
            let consume_token_b64 =
                encode_base64url_nopad(&*raw_token).map_err(|_| PairInitError::CryptoRng)?;

            g.slots.insert(
                slot4,
                ActivePairSlot {
                    app_x25519_pk,
                    app_mlkem768_ek,
                    consume_token_hash,
                    created_at: now,
                    sealed: None,
                },
            );
            Ok((slot4, consume_token_b64, PAIR_SLOT_TTL.as_secs()))
        }

        pub(crate) fn lookup_slot_at(&self, slot4: &[u8; 4], now: Instant) -> PairLookupOutcome {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.sweep_expired_at(now);
            if let Some(slot) = g.slots.get(slot4) {
                if slot.sealed.is_some() {
                    return PairLookupOutcome::AlreadySealed;
                }
                let rem = PAIR_SLOT_TTL
                    .saturating_sub(now.saturating_duration_since(slot.created_at))
                    .as_secs()
                    .max(1);
                return PairLookupOutcome::Found {
                    app_x25519_pk: slot.app_x25519_pk,
                    app_mlkem768_ek: slot.app_mlkem768_ek.clone(),
                    expires_in: rem,
                };
            }
            if g.tombstones.contains_key(slot4) {
                PairLookupOutcome::Gone
            } else {
                PairLookupOutcome::NotFound
            }
        }

        pub(crate) fn seal_slot_at(
            &self,
            slot4: &[u8; 4],
            sender_x25519_pk: [u8; X25519_KEY_LEN],
            mlkem768_ct: Box<[u8; MLKEM768_CT_LEN]>,
            ciphertext: Vec<u8>,
            now: Instant,
        ) -> PairSealOutcome {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.sweep_expired_at(now);
            if let Some(slot) = g.slots.get_mut(slot4) {
                if slot.sealed.is_some() {
                    return PairSealOutcome::AlreadySealed;
                }
                slot.sealed = Some(SealedSlotPayload {
                    sender_x25519_pk,
                    mlkem768_ct,
                    ciphertext,
                });
                return PairSealOutcome::Sealed;
            }
            if g.tombstones.contains_key(slot4) {
                PairSealOutcome::Gone
            } else {
                PairSealOutcome::NotFound
            }
        }

        pub(crate) fn consume_slot_at(
            &self,
            slot4: &[u8; 4],
            provided_token_hash: &[u8; 32],
            now: Instant,
        ) -> PairConsumeOutcome {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.sweep_expired_at(now);
            let Some(slot) = g.slots.get(slot4) else {
                return if g.tombstones.contains_key(slot4) {
                    PairConsumeOutcome::Gone
                } else {
                    PairConsumeOutcome::NotFound
                };
            };

            // Constant-time consume_token hash verification BEFORE revealing pending vs sealed state.
            if !ct_eq_bytes(&slot.consume_token_hash, provided_token_hash) {
                return PairConsumeOutcome::Unauthorized;
            }
            if slot.sealed.is_none() {
                let rem = PAIR_SLOT_TTL
                    .saturating_sub(now.saturating_duration_since(slot.created_at))
                    .as_secs()
                    .max(1);
                return PairConsumeOutcome::Pending { expires_in: rem };
            }

            let mut removed = g.slots.remove(slot4).expect("slot present");
            g.record_tombstone_at(*slot4, now);
            let sealed = removed.sealed.as_mut().expect("sealed checked");
            let sender_x25519_pk = sealed.sender_x25519_pk;
            let mlkem768_ct = Box::new(Zeroizing::new(*sealed.mlkem768_ct));
            let ciphertext = Zeroizing::new(std::mem::take(&mut sealed.ciphertext));
            drop(removed);

            PairConsumeOutcome::Consumed {
                sender_x25519_pk,
                mlkem768_ct,
                ciphertext,
            }
        }

        #[cfg(test)]
        pub(crate) fn active_len(&self) -> usize {
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .slots
                .len()
        }
    }

    #[derive(Clone)]
    pub(crate) struct AppState {
        pub(crate) leptos: LeptosOptions,
        pub(crate) stripe: StripeConfig,
        pub(crate) stripe_lookup_guard: stripe::StripeLookupGuard,
        pub(crate) rate_limiter: stripe::EndpointRateLimiter,
        pub(crate) pairing_relay: PairingRelayStore,
        pub(crate) server_limits: HttpServerLimits,
        pub(crate) effective_production: bool,
        pub(crate) orders: OrderQueue,
        pub(crate) admin: AdminAuthConfig,
        pub(crate) legal: LegalConfig,
        pub(crate) app_release: AppReleaseConfig,
        pub(crate) checkout_gate: stripe::BetaCheckoutGate,
    }

    impl AppState {
        pub(crate) fn is_production(&self) -> bool {
            self.effective_production
                || !matches!(self.leptos.env, Env::DEV)
                || self.stripe.is_live_key()
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum KeyValidationOutcome {
        Valid { tenant_id: Option<String> },
        InvalidKey,
        SecretMismatch,
        SubscriptionExpired,
        KeyDeactivated,
        AccountInactive,
        ServiceUnavailable(String),
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum BillingAuthOutcome {
        Valid {
            tenant_id: Option<String>,
            access_key: String,
        },
        AccountInactive,
        InvalidCredentials,
        ServiceUnavailable(String),
    }

    #[derive(Debug)]
    pub(crate) struct RotatedCredentials {
        pub(crate) tenant_id: String,
        pub(crate) bucket: String,
        pub(crate) old_access_key: String,
        pub(crate) access_key: String,
        pub(crate) secret_key: Zeroizing<String>,
        pub(crate) endpoint_url: String,
        pub(crate) monthly_quota_bytes: i64,
        pub(crate) yearly_quota_bytes: i64,
    }

    #[derive(Debug)]
    pub(crate) enum KeyRotationOutcome {
        Rotated(RotatedCredentials),
        RateLimited { retry_after_secs: u64 },
        AccountInactive,
        InvalidCredentials,
        UnsupportedByGateway(String),
        ServiceUnavailable(String),
    }

    #[derive(Debug)]
    pub(crate) enum AccountStatusOutcome {
        Ok(Box<AccountStatusSnapshot>),
        RateLimited { retry_after_secs: u64 },
        InvalidCredentials,
        ServiceUnavailable(String),
    }

    fn admin_http_client() -> Result<&'static reqwest::Client, String> {
        static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
        CLIENT
            .get_or_init(|| {
                let tls_config = stripe::build_pq_rustls_client_config()?;
                reqwest::Client::builder()
                    .use_preconfigured_tls(tls_config)
                    .connect_timeout(Duration::from_secs(3))
                    .timeout(Duration::from_secs(5))
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .build()
                    .map_err(|e| format!("cannot initialize admin HTTP client: {e}"))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Short id shown to the customer and logged next to the real error, so
    /// support can find the cause without exposing internal error details.
    fn error_ref() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("{:08x}", nanos.rotate_left(7) ^ n.wrapping_mul(0x9E37_79B9))
    }

    impl axum::extract::FromRef<AppState> for LeptosOptions {
        fn from_ref(s: &AppState) -> Self {
            s.leptos.clone()
        }
    }

    fn url_decode_zeroizing(input: &str) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(input.len()));
        let raw = input.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            match raw[i] {
                b'+' => {
                    bytes.push(b' ');
                    i += 1;
                }
                b'%' if i + 2 < raw.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&raw[i + 1..i + 3])
                        && let Ok(val) = u8::from_str_radix(hex_str, 16)
                    {
                        bytes.push(val);
                        i += 3;
                        continue;
                    }
                    bytes.push(raw[i]);
                    i += 1;
                }
                b => {
                    bytes.push(b);
                    i += 1;
                }
            }
        }
        Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn parse_query_or_form_field_zeroizing(encoded: &str, key: &str) -> Option<Zeroizing<String>> {
        for pair in encoded.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && url_decode_zeroizing(k.trim()).as_str() == key
            {
                return Some(url_decode_zeroizing(v.trim()));
            }
        }
        None
    }

    /// Parses a form/query parameter while rejecting duplicate occurrences (`?quantity=1&quantity=10`)
    /// so HTTP Parameter Pollution can never smuggle conflicting credentials or top-up quantities.
    fn parse_unique_form_field_zeroizing(
        encoded: &str,
        key: &str,
    ) -> Result<Option<Zeroizing<String>>, &'static str> {
        let mut found: Option<Zeroizing<String>> = None;
        for pair in encoded.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && url_decode_zeroizing(k.trim()).as_str() == key
            {
                if found.is_some() {
                    return Err("duplicate form field");
                }
                found = Some(url_decode_zeroizing(v.trim()));
            }
        }
        Ok(found)
    }

    fn classify_topup_validation_error(
        status: reqwest::StatusCode,
        err_code: &str,
        err_msg: &str,
        has_secret: bool,
    ) -> KeyValidationOutcome {
        let code_lc = err_code.trim().to_ascii_lowercase();
        let msg_lc = err_msg.trim().to_ascii_lowercase();

        match code_lc.as_str() {
            "key_revoked" | "deactivated_key" | "key_deactivated" => {
                return KeyValidationOutcome::KeyDeactivated;
            }
            "expired_subscription" | "subscription_expired" => {
                return KeyValidationOutcome::SubscriptionExpired;
            }
            "account_inactive" | "tenant_deactivated" | "payment_revoked" => {
                return KeyValidationOutcome::AccountInactive;
            }
            "secret_mismatch" | "invalid_secret" => {
                return KeyValidationOutcome::SecretMismatch;
            }
            "invalid_key" | "not_found" => {
                return KeyValidationOutcome::InvalidKey;
            }
            _ => {}
        }

        if msg_lc.contains("revoked") || msg_lc.contains("deleted api key") {
            return KeyValidationOutcome::KeyDeactivated;
        }
        if msg_lc.contains("subscription has expired") && !msg_lc.contains("deactivated") {
            return KeyValidationOutcome::SubscriptionExpired;
        }
        if status == reqwest::StatusCode::GONE || is_inactive_account_error_msg(&msg_lc) {
            return KeyValidationOutcome::AccountInactive;
        }
        if has_secret
            && (msg_lc.contains("secret_key does not match")
                || msg_lc.contains("invalid credentials")
                || msg_lc.contains("invalid secret"))
        {
            return KeyValidationOutcome::SecretMismatch;
        }
        KeyValidationOutcome::InvalidKey
    }

    /// Validates `access_key_id` (normalized to uppercase `AKIA...`) and optional `secret_access_key`
    /// against the local `s3nomi` daemon on a strict **fail-closed** basis (`3.4`, `3.10`):
    /// - Returns `Valid` *only* when `s3nomi` responds `200 OK` with `status == "ok"`,
    /// - Rejects syntactically invalid `access_key_id` (`InvalidKey`) and malformed non-empty
    ///   `secret_access_key` (`SecretMismatch`) locally before making any loopback HTTP call,
    /// - Distinguishes `SecretMismatch`, `SubscriptionExpired`, `KeyDeactivated`, `AccountInactive`,
    ///   and `InvalidKey` on `400`/`404`/`410`/`422`, and
    /// - Returns `ServiceUnavailable` on missing token, `401`/`403`, `5xx`, connection error, or timeout.
    pub(crate) async fn validate_key_against_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: Option<&str>,
    ) -> KeyValidationOutcome {
        let ak = stripe::normalize_access_key_id(access_key_id);
        if !stripe::is_valid_access_key_id(&ak) {
            return KeyValidationOutcome::InvalidKey;
        }
        let sk_trimmed = secret_access_key.map(str::trim).filter(|s| !s.is_empty());
        if let Some(sk) = sk_trimmed
            && !stripe::is_valid_secret_access_key(sk)
        {
            return KeyValidationOutcome::SecretMismatch;
        }
        let token = match admin.validated_bearer_token() {
            Ok(t) => t,
            Err(reason) => return KeyValidationOutcome::ServiceUnavailable(reason),
        };
        let endpoint = match admin.normalized_local_endpoint() {
            Ok(ep) => ep,
            Err(reason) => return KeyValidationOutcome::ServiceUnavailable(reason),
        };
        let mut payload = serde_json::json!({
            "order_type": "validate_key",
            "access_key": ak,
        });
        if let Some(sk) = sk_trimmed {
            payload["secret_key"] = serde_json::json!(sk);
        }
        let body_str = match serde_json::to_string(&payload) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                orders::zeroize_json_value(&mut payload);
                return KeyValidationOutcome::ServiceUnavailable(e.to_string());
            }
        };
        orders::zeroize_json_value(&mut payload);

        let client = match admin_http_client() {
            Ok(c) => c,
            Err(e) => return KeyValidationOutcome::ServiceUnavailable(e),
        };
        let resp = match client
            .post(&endpoint)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(reqwest::Body::from(Bytes::from_owner(body_str)))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return KeyValidationOutcome::ServiceUnavailable(format!(
                    "admin key validation request failed: {}",
                    e.without_url()
                ));
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            match resp.json::<serde_json::Value>().await {
                Ok(mut json) => {
                    let is_ok = json["status"].as_str() == Some("ok");
                    let tenant_id = json["tenant_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    orders::zeroize_json_value(&mut json);
                    if is_ok {
                        KeyValidationOutcome::Valid { tenant_id }
                    } else {
                        KeyValidationOutcome::ServiceUnavailable(
                            "unexpected JSON payload from /_s3nomi/admin/onboard".into(),
                        )
                    }
                }
                Err(e) => KeyValidationOutcome::ServiceUnavailable(format!(
                    "malformed JSON from /_s3nomi/admin/onboard: {}",
                    e.without_url()
                )),
            }
        } else if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let mut json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let err_code = json["error_code"].as_str().unwrap_or("").to_owned();
            let err_msg = json["error"].as_str().unwrap_or("").to_owned();
            orders::zeroize_json_value(&mut json);
            classify_topup_validation_error(status, &err_code, &err_msg, sk_trimmed.is_some())
        } else {
            KeyValidationOutcome::ServiceUnavailable(format!(
                "admin endpoint returned HTTP {status}"
            ))
        }
    }

    fn is_inactive_account_error_msg(err_msg: &str) -> bool {
        let lower = err_msg.to_ascii_lowercase();
        lower.contains("deactivated") || lower.contains("subscription has expired")
    }

    /// Authenticates a subscriber's `(access_key_id, secret_access_key)` pair against local `s3nomi`
    /// (`/_s3nomi/admin/onboard`) on a strict **fail-closed, secret-mandatory** basis (`3.3.1`, `3.9.2`):
    /// - Rejects empty/malformed `secret_access_key` BEFORE sending any request so secretless `AKIA...`
    ///   strings can never hijack a subscriber's Stripe Billing Portal session,
    /// - Passes `"allow_inactive": true` for Billing Portal recovery so past-due/expired subscribers
    ///   receive actionable billing-email recovery guidance rather than a false `"invalid key"` error.
    pub(crate) async fn authenticate_billing_against_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> BillingAuthOutcome {
        authenticate_account_against_s3nomi(admin, access_key_id, secret_access_key, true).await
    }

    /// Authenticates a subscriber's `(access_key_id, secret_access_key)` pair against local `s3nomi`
    /// (`/_s3nomi/admin/onboard` `"validate_key"`) with caller-controlled `allow_inactive`:
    /// `true` for `/billing-portal` recovery, `false` for `/account/rotate-key` pre-checks (`6.10`).
    pub(crate) async fn authenticate_account_against_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: &str,
        allow_inactive: bool,
    ) -> BillingAuthOutcome {
        let ak = stripe::normalize_access_key_id(access_key_id);
        let sk = secret_access_key.trim();
        if !stripe::is_valid_access_key_id(&ak) || !stripe::is_valid_secret_access_key(sk) {
            return BillingAuthOutcome::InvalidCredentials;
        }
        let token = match admin.validated_bearer_token() {
            Ok(t) => t,
            Err(reason) => return BillingAuthOutcome::ServiceUnavailable(reason),
        };
        let endpoint = match admin.normalized_local_endpoint() {
            Ok(ep) => ep,
            Err(reason) => return BillingAuthOutcome::ServiceUnavailable(reason),
        };
        let mut payload = serde_json::json!({
            "order_type": "validate_key",
            "access_key": ak,
            "secret_key": sk,
            "allow_inactive": allow_inactive,
        });
        let body_str = match serde_json::to_string(&payload) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                orders::zeroize_json_value(&mut payload);
                return BillingAuthOutcome::ServiceUnavailable(e.to_string());
            }
        };
        orders::zeroize_json_value(&mut payload);

        let client = match admin_http_client() {
            Ok(c) => c,
            Err(e) => return BillingAuthOutcome::ServiceUnavailable(e),
        };
        let resp = match client
            .post(&endpoint)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(reqwest::Body::from(Bytes::from_owner(body_str)))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return BillingAuthOutcome::ServiceUnavailable(format!(
                    "admin billing authentication request failed: {}",
                    e.without_url()
                ));
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            match resp.json::<serde_json::Value>().await {
                Ok(mut json) => {
                    let is_ok = json["status"].as_str() == Some("ok");
                    let tenant_id = json["tenant_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    orders::zeroize_json_value(&mut json);
                    if is_ok {
                        BillingAuthOutcome::Valid {
                            tenant_id,
                            access_key: ak,
                        }
                    } else {
                        BillingAuthOutcome::ServiceUnavailable(
                            "unexpected JSON payload from /_s3nomi/admin/onboard".into(),
                        )
                    }
                }
                Err(e) => BillingAuthOutcome::ServiceUnavailable(format!(
                    "malformed JSON from /_s3nomi/admin/onboard: {}",
                    e.without_url()
                )),
            }
        } else if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let mut json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let err_code = json["error_code"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let err_msg = json["error"].as_str().unwrap_or("").to_owned();
            orders::zeroize_json_value(&mut json);
            match err_code.as_str() {
                "invalid_key" | "not_found" | "secret_mismatch" | "invalid_secret"
                | "key_revoked" | "deactivated_key" | "key_deactivated" => {
                    BillingAuthOutcome::InvalidCredentials
                }
                "expired_subscription"
                | "subscription_expired"
                | "payment_revoked"
                | "account_inactive"
                | "tenant_deactivated" => BillingAuthOutcome::AccountInactive,
                _ if status == reqwest::StatusCode::GONE
                    || is_inactive_account_error_msg(&err_msg) =>
                {
                    BillingAuthOutcome::AccountInactive
                }
                _ => BillingAuthOutcome::InvalidCredentials,
            }
        } else {
            BillingAuthOutcome::ServiceUnavailable(format!("admin endpoint returned HTTP {status}"))
        }
    }

    fn sanitize_status_text(raw: &str, max_len: usize) -> String {
        let mut out = String::new();
        for ch in raw.trim().chars() {
            if ch.is_control() {
                continue;
            }
            if out.len() + ch.len_utf8() > max_len {
                break;
            }
            out.push(ch);
        }
        out.trim().to_owned()
    }

    fn opt_sanitized_status_text(val: Option<&str>, max_len: usize) -> Option<String> {
        val.map(|s| sanitize_status_text(s, max_len))
            .filter(|s| !s.is_empty())
    }

    fn parse_account_status_snapshot(
        json: &serde_json::Value,
        ak_norm: &str,
    ) -> AccountStatusSnapshot {
        let tenant_id =
            opt_sanitized_status_text(json["tenant_id"].as_str(), 128).unwrap_or_default();
        let access_key = opt_sanitized_status_text(json["access_key"].as_str(), 64)
            .map(|s| stripe::normalize_access_key_id(&s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ak_norm.to_owned());
        let bucket = opt_sanitized_status_text(json["bucket"].as_str(), 128);
        let deactivation_reason = json["deactivation_reason"]
            .as_str()
            .and_then(canonicalize_deactivation_reason);
        let is_active = json["is_active"]
            .as_bool()
            .unwrap_or(deactivation_reason.is_none());
        let subscription_expires_at_ms = json["subscription_expires_at_ms"].as_i64();
        let subscription_expires_at_utc = subscription_expires_at_ms.and_then(format_unix_ms_utc);
        let next_monthly_reset_at_ms = json["next_monthly_reset_at_ms"].as_i64();
        let next_monthly_reset_at_utc = next_monthly_reset_at_ms.and_then(format_unix_ms_utc);

        let monthly_quota_bytes = json["monthly_quota_bytes"].as_i64().unwrap_or(0).max(0);
        let yearly_quota_bytes = json["yearly_quota_bytes"].as_i64().unwrap_or(0).max(0);
        let monthly_used_bytes = json
            .get("monthly_used_bytes")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0));
        let yearly_used_bytes = json
            .get("yearly_used_bytes")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0));
        let total_uploaded_bytes = json
            .get("total_uploaded_bytes")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0));
        let max_bandwidth_bytes = json
            .get("max_bandwidth_bytes")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0))
            .or_else(|| total_uploaded_bytes.and_then(|_| yearly_quota_bytes.checked_mul(3)));
        let total_egress_bytes = json
            .get("total_egress_bytes")
            .or_else(|| json.get("total_downloaded_bytes"))
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0));
        let max_egress_bytes = json
            .get("max_egress_bytes")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0))
            .or_else(|| total_egress_bytes.and_then(|_| yearly_quota_bytes.checked_mul(10)));
        let manifest_rescue_bytes_used = json
            .get("manifest_rescue_bytes_used")
            .and_then(serde_json::Value::as_i64)
            .map(|v| v.max(0));
        let manifest_rescue_reserve_bytes = json
            .get("manifest_rescue_reserve_bytes")
            .and_then(serde_json::Value::as_i64)
            .filter(|&v| v > 0)
            .unwrap_or(67_108_864);

        let raw_notices = json
            .get("pending_notices")
            .or_else(|| json.get("notices"))
            .and_then(serde_json::Value::as_array);
        let mut notices = Vec::new();
        if let Some(arr) = raw_notices {
            for item in arr.iter().take(64) {
                let created_at_ms = item["created_at_ms"].as_i64().unwrap_or(0);
                let restore_eligible_after_ms = item["restore_eligible_after_ms"].as_i64();
                notices.push(AccountNoticeView {
                    notice_id: opt_sanitized_status_text(
                        item["notice_id"].as_str().or_else(|| item["id"].as_str()),
                        128,
                    )
                    .unwrap_or_default(),
                    created_at_ms,
                    created_at_utc: format_unix_ms_utc(created_at_ms),
                    kind: opt_sanitized_status_text(item["kind"].as_str(), 64)
                        .unwrap_or_else(|| "account_notice".to_string()),
                    share_id: opt_sanitized_status_text(item["share_id"].as_str(), 128),
                    bucket: opt_sanitized_status_text(item["bucket"].as_str(), 128),
                    reason_code: opt_sanitized_status_text(item["reason_code"].as_str(), 128),
                    restore_eligible_after_ms,
                    restore_eligible_after_utc: restore_eligible_after_ms
                        .and_then(format_unix_ms_utc),
                    acknowledged: item["acknowledged"].as_bool().unwrap_or(false),
                });
            }
        }

        AccountStatusSnapshot {
            tenant_id,
            access_key,
            bucket,
            is_active,
            deactivation_reason,
            subscription_expires_at_ms,
            subscription_expires_at_utc,
            next_monthly_reset_at_ms,
            next_monthly_reset_at_utc,
            monthly_quota_bytes,
            yearly_quota_bytes,
            monthly_used_bytes,
            yearly_used_bytes,
            total_uploaded_bytes,
            max_bandwidth_bytes,
            total_egress_bytes,
            max_egress_bytes,
            manifest_rescue_bytes_used,
            manifest_rescue_reserve_bytes,
            notices,
        }
    }

    /// Queries local `s3nomi` (`/_s3nomi/admin/onboard` `"validate_key"` with `"allow_inactive": true`)
    /// for non-secret read-only account status, quota counters, deactivation reason, and notices (`6.15.2`).
    ///
    /// Uniformly maps `400`/`404`/`410`/`422` to `AccountStatusOutcome::InvalidCredentials` so
    /// wrong-secret probes against active, lapsed, revoked, and nonexistent `AKIA...` keys remain
    /// 100% indistinguishable, maps `429` to `RateLimited`, and maps `401`/`403`/`5xx` (admin token
    /// or upstream failures) to `ServiceUnavailable`.
    pub(crate) async fn fetch_account_status_from_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> AccountStatusOutcome {
        let ak = stripe::normalize_access_key_id(access_key_id);
        let sk = secret_access_key.trim();
        if !stripe::is_valid_access_key_id(&ak) || !stripe::is_valid_secret_access_key(sk) {
            return AccountStatusOutcome::InvalidCredentials;
        }
        let token = match admin.validated_bearer_token() {
            Ok(t) => t,
            Err(reason) => return AccountStatusOutcome::ServiceUnavailable(reason),
        };
        let endpoint = match admin.normalized_local_endpoint() {
            Ok(ep) => ep,
            Err(reason) => return AccountStatusOutcome::ServiceUnavailable(reason),
        };
        let mut payload = serde_json::json!({
            "order_type": "validate_key",
            "access_key": ak,
            "secret_key": sk,
            "allow_inactive": true,
        });
        let body_str = match serde_json::to_string(&payload) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                orders::zeroize_json_value(&mut payload);
                return AccountStatusOutcome::ServiceUnavailable(e.to_string());
            }
        };
        orders::zeroize_json_value(&mut payload);

        let client = match admin_http_client() {
            Ok(c) => c,
            Err(e) => return AccountStatusOutcome::ServiceUnavailable(e),
        };
        let resp = match client
            .post(&endpoint)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(reqwest::Body::from(Bytes::from_owner(body_str)))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return AccountStatusOutcome::ServiceUnavailable(format!(
                    "admin account status request failed: {}",
                    e.without_url()
                ));
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            match resp.json::<serde_json::Value>().await {
                Ok(mut json) => {
                    let is_ok = json["status"].as_str() == Some("ok");
                    if !is_ok {
                        orders::zeroize_json_value(&mut json);
                        return AccountStatusOutcome::ServiceUnavailable(
                            "unexpected JSON payload from /_s3nomi/admin/onboard".into(),
                        );
                    }
                    let snapshot = parse_account_status_snapshot(&json, &ak);
                    orders::zeroize_json_value(&mut json);
                    AccountStatusOutcome::Ok(Box::new(snapshot))
                }
                Err(e) => AccountStatusOutcome::ServiceUnavailable(format!(
                    "malformed JSON from /_s3nomi/admin/onboard: {}",
                    e.without_url()
                )),
            }
        } else if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let header_retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            let mut json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let json_retry = json.get("retry_after_secs").and_then(|v| v.as_u64());
            orders::zeroize_json_value(&mut json);
            let retry_after_secs = header_retry.or(json_retry).unwrap_or(60).clamp(1, 3600);
            AccountStatusOutcome::RateLimited { retry_after_secs }
        } else if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ) {
            AccountStatusOutcome::InvalidCredentials
        } else {
            AccountStatusOutcome::ServiceUnavailable(format!(
                "admin endpoint returned HTTP {status}"
            ))
        }
    }

    /// Atomically rotates an authenticated subscriber's S3 credentials against local `s3nomi`
    /// (`POST /_s3nomi/admin/onboard` with `"order_type": "rotate_key"`), failing closed if either
    /// `access_key_id` or `secret_access_key` is missing/invalid (`3.3.2`, `3.9.2`, `5.15`).
    pub(crate) async fn rotate_key_against_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: &str,
        default_endpoint_url: &str,
    ) -> KeyRotationOutcome {
        let old_ak = stripe::normalize_access_key_id(access_key_id);
        let sk = secret_access_key.trim();
        if !stripe::is_valid_access_key_id(&old_ak) || !stripe::is_valid_secret_access_key(sk) {
            return KeyRotationOutcome::InvalidCredentials;
        }
        let token = match admin.validated_bearer_token() {
            Ok(t) => t,
            Err(reason) => return KeyRotationOutcome::ServiceUnavailable(reason),
        };
        let endpoint = match admin.normalized_local_endpoint() {
            Ok(ep) => ep,
            Err(reason) => return KeyRotationOutcome::ServiceUnavailable(reason),
        };
        let mut payload = serde_json::json!({
            "order_type": "rotate_key",
            "access_key": old_ak,
            "secret_key": sk,
        });
        let body_str = match serde_json::to_string(&payload) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                orders::zeroize_json_value(&mut payload);
                return KeyRotationOutcome::ServiceUnavailable(e.to_string());
            }
        };
        orders::zeroize_json_value(&mut payload);

        let client = match admin_http_client() {
            Ok(c) => c,
            Err(e) => return KeyRotationOutcome::ServiceUnavailable(e),
        };
        let resp = match client
            .post(&endpoint)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(reqwest::Body::from(Bytes::from_owner(body_str)))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return KeyRotationOutcome::ServiceUnavailable(format!(
                    "admin rotate_key request failed: {}",
                    e.without_url()
                ));
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            match resp.json::<serde_json::Value>().await {
                Ok(mut json) => {
                    let is_ok = json["status"].as_str() == Some("ok");
                    let new_ak = json["access_key"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| stripe::is_valid_access_key_id(s))
                        .map(ToOwned::to_owned);
                    let new_sk = json["secret_key"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Zeroizing::new(s.to_owned()));
                    let tenant_id = json["tenant_id"]
                        .as_str()
                        .map(str::trim)
                        .unwrap_or("")
                        .to_owned();
                    let bucket = json["bucket"]
                        .as_str()
                        .map(str::trim)
                        .unwrap_or("")
                        .to_owned();
                    let endpoint_url = json["endpoint_url"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(default_endpoint_url)
                        .to_owned();
                    let monthly_quota_bytes = json["monthly_quota_bytes"].as_i64().unwrap_or(0);
                    let yearly_quota_bytes = json["yearly_quota_bytes"].as_i64().unwrap_or(0);
                    orders::zeroize_json_value(&mut json);
                    match (is_ok, new_ak, new_sk) {
                        (true, Some(access_key), Some(secret_key)) => {
                            KeyRotationOutcome::Rotated(RotatedCredentials {
                                tenant_id,
                                bucket,
                                old_access_key: old_ak,
                                access_key,
                                secret_key,
                                endpoint_url,
                                monthly_quota_bytes,
                                yearly_quota_bytes,
                            })
                        }
                        _ => KeyRotationOutcome::ServiceUnavailable(
                            "incomplete rotate_key payload from /_s3nomi/admin/onboard".into(),
                        ),
                    }
                }
                Err(e) => KeyRotationOutcome::ServiceUnavailable(format!(
                    "malformed JSON from /_s3nomi/admin/onboard rotate_key: {}",
                    e.without_url()
                )),
            }
        } else if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let header_retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            let mut json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let json_retry = json.get("retry_after_secs").and_then(|v| v.as_u64());
            orders::zeroize_json_value(&mut json);
            let retry_after_secs = header_retry.or(json_retry).unwrap_or(300).clamp(1, 3600);
            KeyRotationOutcome::RateLimited { retry_after_secs }
        } else if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ) {
            let mut json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            let err_msg = json["error"].as_str().unwrap_or("").to_owned();
            orders::zeroize_json_value(&mut json);
            if err_msg.contains("Invalid order_type") {
                KeyRotationOutcome::UnsupportedByGateway(format!(
                    "unsupported order_type rejected (HTTP {status})"
                ))
            } else if status == reqwest::StatusCode::GONE || is_inactive_account_error_msg(&err_msg)
            {
                KeyRotationOutcome::AccountInactive
            } else {
                KeyRotationOutcome::InvalidCredentials
            }
        } else {
            KeyRotationOutcome::ServiceUnavailable(format!("admin endpoint returned HTTP {status}"))
        }
    }

    fn extract_request_rate_key(req: &Request) -> stripe::CanonicalClientIp {
        req.extensions()
            .get::<stripe::ClientRateKey>()
            .map(|k| k.0.clone())
            .unwrap_or_else(|| {
                let peer = req
                    .extensions()
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0);
                stripe::extract_canonical_client_ip(req.headers(), peer)
            })
    }

    fn content_length_exceeds(headers: &HeaderMap, max_bytes: usize) -> bool {
        headers
            .get_all(axum::http::header::CONTENT_LENGTH)
            .iter()
            .any(|v| {
                v.to_str()
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .is_some_and(|len| len > max_bytes as u64)
            })
    }

    async fn read_bounded_body_with_timeout(
        body: Body,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Bytes, StatusCode> {
        match tokio::time::timeout(timeout, Limited::new(body, max_bytes).collect()).await {
            Ok(Ok(collected)) => Ok(collected.to_bytes()),
            Ok(Err(err)) => {
                if err
                    .downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    Err(StatusCode::PAYLOAD_TOO_LARGE)
                } else {
                    Err(StatusCode::BAD_REQUEST)
                }
            }
            Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
        }
    }

    fn prefers_json_response(headers: &HeaderMap) -> bool {
        let content_type = headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let accept = headers
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        content_type.contains("application/json")
            || (accept.contains("application/json") && !accept.contains("text/html"))
    }

    /// Response-extension marker set on standalone HTML pages (`build_standalone_welcome_page_for_locale_zeroizing`)
    /// that contain zero `<script>` tags so the outermost CSP middleware enforces `script-src 'none'`.
    fn resolve_locale_from_referer_header(headers: &HeaderMap) -> SiteLocale {
        let Some(ref_val) = headers
            .get(axum::http::header::REFERER)
            .and_then(|v| v.to_str().ok())
        else {
            return SiteLocale::En;
        };
        let Ok(uri) = ref_val.trim().parse::<axum::http::Uri>() else {
            return SiteLocale::En;
        };
        s3nomi_site::i18n::resolve_locale_from_path_and_query(uri.path(), uri.query())
    }

    fn resolve_locale_from_code_or_referer(
        code_opt: Option<&str>,
        headers: &HeaderMap,
    ) -> SiteLocale {
        if let Some(code) = code_opt.map(str::trim).filter(|s| !s.is_empty())
            && let Some(loc) = SiteLocale::from_code(code)
        {
            return loc;
        }
        resolve_locale_from_referer_header(headers)
    }

    fn parse_unique_locale_from_form(
        encoded: &str,
        headers: &HeaderMap,
    ) -> Result<SiteLocale, &'static str> {
        let code_opt = parse_unique_form_field_zeroizing(encoded, "lang")?;
        Ok(resolve_locale_from_code_or_referer(
            code_opt.as_ref().map(|z| z.as_str()),
            headers,
        ))
    }

    #[derive(Clone, Copy, Debug)]
    struct StandaloneZeroJsHtml;

    #[allow(clippy::too_many_arguments)]
    fn render_checkout_guard_error_for_locale(
        loc: SiteLocale,
        status_code: StatusCode,
        json_status: &'static str,
        retry_after_secs: Option<u64>,
        heading: &str,
        message_html: &str,
        prefers_json: bool,
        legal: &LegalConfig,
        return_href: &str,
    ) -> Response {
        let mut resp = if prefers_json {
            let payload = match retry_after_secs {
                Some(secs) => serde_json::json!({
                    "status": json_status,
                    "retry_after_secs": secs,
                }),
                None => serde_json::json!({ "status": json_status }),
            };
            (status_code, axum::Json(payload)).into_response()
        } else {
            let p = pricing_copy(loc);
            let h_esc = escape_html_zeroizing(heading);
            let href_esc = escape_html_zeroizing(return_href);
            let btn_esc = escape_html_zeroizing(p.guard_return_btn);
            let inner = format!(
                "<h1>{}</h1>\
                 <p class=\"alert\" role=\"alert\">{message_html}</p>\
                 <p><a class=\"btn btn-primary\" href=\"{}\">{}</a></p>",
                h_esc.as_str(),
                href_esc.as_str(),
                btn_esc.as_str()
            );
            let page = build_standalone_welcome_page_for_locale_zeroizing(
                loc,
                p.guard_page_title,
                &inner,
                legal,
                false,
                "/pricing",
                None,
            );
            let mut r = (status_code, Html(page.as_str().to_owned())).into_response();
            r.extensions_mut().insert(StandaloneZeroJsHtml);
            r
        };
        if let Some(secs) = retry_after_secs
            && let Ok(hv) = HeaderValue::from_str(&secs.max(1).to_string())
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, hv);
        }
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn build_topup_error_redirect_url_for_locale(
        loc: SiteLocale,
        error_code: &str,
        raw_ak: &str,
        quantity: Option<u32>,
        error_ref_opt: Option<&str>,
    ) -> String {
        let safe_ak = s3nomi_site::app::sanitize_prefill_access_key(raw_ak);
        let mut query_parts = vec![format!("topup_error={error_code}")];
        if let Some(r) = error_ref_opt.filter(|s| !s.is_empty()) {
            query_parts.push(format!("ref={r}"));
        }
        if !safe_ak.is_empty() {
            query_parts.push(format!("ak={safe_ak}"));
        }
        if let Some(q) =
            quantity.filter(|&q| (2..=s3nomi_site::app::MAX_TOPUP_QUANTITY).contains(&q))
        {
            query_parts.push(format!("qty={q}"));
        }
        format!(
            "{}?{}#topup",
            loc.localize_path("/pricing"),
            query_parts.join("&")
        )
    }

    fn build_topup_error_redirect_for_locale(
        loc: SiteLocale,
        error_code: &str,
        raw_ak: &str,
        quantity: Option<u32>,
        error_ref_opt: Option<&str>,
    ) -> Response {
        let target = build_topup_error_redirect_url_for_locale(
            loc,
            error_code,
            raw_ak,
            quantity,
            error_ref_opt,
        );
        let mut resp = Redirect::to(&target).into_response();
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn parse_topup_quantity_field(raw_opt: Option<&str>) -> Result<u32, &'static str> {
        let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(1);
        };
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("topup quantity must be digits");
        }
        let qty: u32 = raw.parse().map_err(|_| "topup quantity overflow")?;
        if !(1..=s3nomi_site::app::MAX_TOPUP_QUANTITY).contains(&qty) {
            return Err("topup quantity out of 1..=10 range");
        }
        Ok(qty)
    }

    fn parse_checkout_bool_value_from_json(
        val: &serde_json::Value,
        field_name: &str,
        err_label: &'static str,
    ) -> Result<bool, &'static str> {
        let Some(obj) = val.as_object() else {
            return Err("checkout JSON payload must be an object");
        };
        match obj.get(field_name) {
            None | Some(serde_json::Value::Null) => Ok(false),
            Some(serde_json::Value::Bool(b)) => Ok(*b),
            Some(serde_json::Value::Number(n)) if n.as_u64() == Some(1) => Ok(true),
            Some(serde_json::Value::Number(n)) if n.as_u64() == Some(0) => Ok(false),
            Some(serde_json::Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "1" | "on" | "true" => Ok(true),
                "" | "0" | "off" | "false" => Ok(false),
                _ => Err(err_label),
            },
            _ => Err(err_label),
        }
    }

    fn parse_checkout_bool_flag(
        body_str: &str,
        is_json: bool,
        field_name: &str,
        err_label: &'static str,
    ) -> Result<bool, &'static str> {
        let trimmed = body_str.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if is_json {
            let mut val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|_| "invalid JSON checkout payload")?;
            let res = parse_checkout_bool_value_from_json(&val, field_name, err_label);
            orders::zeroize_json_value(&mut val);
            return res;
        }
        match parse_unique_form_field_zeroizing(body_str, field_name)? {
            None => Ok(false),
            Some(v) => match v.trim().to_ascii_lowercase().as_str() {
                "1" | "on" | "true" => Ok(true),
                "" | "0" | "off" | "false" => Ok(false),
                _ => Err(err_label),
            },
        }
    }

    fn parse_checkout_anonymous_flag(body_str: &str, is_json: bool) -> Result<bool, &'static str> {
        let trimmed = body_str.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if is_json {
            let mut val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|_| "invalid JSON checkout payload")?;
            let res = match val.as_object() {
                None => Err("checkout JSON payload must be an object"),
                Some(obj) => match obj.get("anonymous") {
                    None | Some(serde_json::Value::Null) => Ok(false),
                    Some(serde_json::Value::Bool(b)) => Ok(*b),
                    _ => Err("anonymous field must be boolean"),
                },
            };
            orders::zeroize_json_value(&mut val);
            return res;
        }
        parse_checkout_bool_flag(body_str, false, "anonymous", "unrecognized anonymous flag")
    }

    fn parse_checkout_waiver_flag(body_str: &str, is_json: bool) -> Result<bool, &'static str> {
        parse_checkout_bool_flag(
            body_str,
            is_json,
            "confirm_immediate_provisioning",
            "unrecognized immediate-provisioning confirmation flag",
        )
    }

    fn parse_checkout_invite_code_zeroizing(
        body_str: &str,
        is_json: bool,
    ) -> Result<Option<Zeroizing<String>>, &'static str> {
        let trimmed = body_str.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if is_json {
            let mut val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|_| "invalid JSON checkout payload")?;
            let res = match val.as_object() {
                None => Err("checkout JSON payload must be an object"),
                Some(obj) => match obj.get("invite_code") {
                    None | Some(serde_json::Value::Null) => Ok(None),
                    Some(serde_json::Value::String(s)) => Ok(Some(Zeroizing::new(s.clone()))),
                    _ => Err("invite_code field must be a string"),
                },
            };
            orders::zeroize_json_value(&mut val);
            return res;
        }
        parse_unique_form_field_zeroizing(body_str, "invite_code")
    }

    fn build_claim_ticket_page_zeroizing(
        loc: SiteLocale,
        sid: &str,
        claim_url: &str,
        checkout_url: &str,
        anonymous: bool,
        legal: &LegalConfig,
    ) -> Zeroizing<String> {
        let p = pricing_copy(loc);
        let h1_esc = escape_html_zeroizing(p.ticket_h1);
        let sid_esc = escape_html_zeroizing(sid);
        let claim_url_esc = escape_html_zeroizing(claim_url);
        let checkout_url_esc = escape_html_zeroizing(checkout_url);
        let url_label_esc = escape_html_zeroizing(p.ticket_url_label);
        let dl_btn_esc = escape_html_zeroizing(p.ticket_download_txt_btn);
        let cont_btn_esc = escape_html_zeroizing(p.ticket_continue_stripe_btn);
        let anon_notice = if anonymous {
            format!(
                "<p class=\"alert\" role=\"note\">{}</p>",
                escape_html_zeroizing(p.ticket_lead_anon).as_str()
            )
        } else {
            format!(
                "<p class=\"fine\">{}</p>",
                escape_html_zeroizing(p.ticket_lead_standard).as_str()
            )
        };
        let inner = format!(
            "<h1>{}</h1>\
             {anon_notice}\
             <div class=\"card\">\
                 <p><strong>{}</strong></p>\
                 <p class=\"ticket-url\"><code dir=\"ltr\">{}</code></p>\
                 <div class=\"cta-row\">\
                     <form method=\"post\" action=\"/checkout/claim-ticket\" class=\"inline-action-form\">\
                         <input type=\"hidden\" name=\"session_id\" value=\"{}\" />\
                         <input type=\"hidden\" name=\"lang\" value=\"{}\" />\
                         <button class=\"btn btn-ghost\" type=\"submit\">{}</button>\
                     </form>\
                     <a class=\"btn btn-primary\" href=\"{}\" rel=\"noreferrer noopener\">{}</a>\
                 </div>\
             </div>",
            h1_esc.as_str(),
            url_label_esc.as_str(),
            claim_url_esc.as_str(),
            sid_esc.as_str(),
            loc.code(),
            dl_btn_esc.as_str(),
            checkout_url_esc.as_str(),
            cont_btn_esc.as_str(),
        );
        build_standalone_welcome_page_for_locale_zeroizing(
            loc,
            p.ticket_page_title,
            &inner,
            legal,
            true,
            "/pricing",
            None,
        )
    }

    async fn checkout(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let prefers_json = prefers_json_response(req.headers());
        let is_json_ct = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("application/json"));
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let pre_pricing_href = pre_loc.localize_path("/pricing");
        if !verify_same_origin_post(req.headers(), &st.stripe.site_url, st.is_production()) {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p.guard_csrf_checkout_h1,
                &format_backtick_html_escaped(p.guard_csrf_checkout_msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        }
        let client_key = extract_request_rate_key(&req);
        let enforce_pre_body_invite_backoff =
            !st.checkout_gate.is_paused() && st.checkout_gate.is_invite_required();
        if let Err(retry_secs) = st
            .rate_limiter
            .check_checkout_pre_body(&client_key, enforce_pre_body_invite_backoff)
        {
            let p = pricing_copy(pre_loc);
            let msg = format_guard_rate_checkout_msg(pre_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_checkout_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        }
        let (parts, body) = req.into_parts();
        let body_bytes = match read_bounded_body_with_timeout(
            body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };
        let raw_body = Zeroizing::new(Vec::<u8>::from(body_bytes));
        let Ok(body_str) = std::str::from_utf8(&raw_body) else {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                None,
                p.guard_invalid_checkout_h1,
                &format_backtick_html_escaped(p.guard_invalid_utf8_msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        };
        let req_loc = if is_json_ct {
            let parsed_lang = serde_json::from_str::<serde_json::Value>(body_str.trim())
                .ok()
                .and_then(|mut v| {
                    let lang = v
                        .get("lang")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    orders::zeroize_json_value(&mut v);
                    lang
                });
            resolve_locale_from_code_or_referer(parsed_lang.as_deref(), &parts.headers)
        } else {
            match parse_unique_locale_from_form(body_str, &parts.headers) {
                Ok(l) => l,
                Err(_msg) => {
                    let p = pricing_copy(pre_loc);
                    return render_checkout_guard_error_for_locale(
                        pre_loc,
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        None,
                        p.guard_invalid_checkout_h1,
                        &format_backtick_html_escaped(p.guard_dup_form_msg),
                        prefers_json,
                        &st.legal,
                        &pre_pricing_href,
                    );
                }
            }
        };
        let pricing_href = req_loc.localize_path("/pricing");
        if st.checkout_gate.is_paused() {
            let p = pricing_copy(req_loc);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::SERVICE_UNAVAILABLE,
                "checkout_paused",
                None,
                p.guard_paused_checkout_h1,
                &format_backtick_html_escaped(p.checkout_error_paused),
                prefers_json,
                &st.legal,
                &format!("{pricing_href}?checkout_error=checkout_paused"),
            );
        }
        if st.checkout_gate.is_invite_required() {
            if let Err(retry_secs) = st.rate_limiter.check_beta_invite_backoff(&client_key) {
                let p = pricing_copy(req_loc);
                let msg = format_guard_rate_checkout_msg(req_loc, retry_secs);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    Some(retry_secs),
                    p.guard_rate_checkout_h1,
                    &format_backtick_html_escaped(&msg),
                    prefers_json,
                    &st.legal,
                    &pricing_href,
                );
            }
            let invite_candidate = match parse_checkout_invite_code_zeroizing(body_str, is_json_ct)
            {
                Ok(opt) => opt.unwrap_or_else(|| Zeroizing::new(String::new())),
                Err(msg) => {
                    let p = pricing_copy(req_loc);
                    let localized_msg = if msg == "duplicate form field" {
                        p.guard_dup_form_msg
                    } else {
                        p.checkout_error_invalid_invite
                    };
                    return render_checkout_guard_error_for_locale(
                        req_loc,
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        None,
                        p.guard_invalid_checkout_h1,
                        &format_backtick_html_escaped(localized_msg),
                        prefers_json,
                        &st.legal,
                        &pricing_href,
                    );
                }
            };
            if !st
                .checkout_gate
                .verify_invite_code(invite_candidate.as_str())
            {
                let _ = st.rate_limiter.record_beta_invite_failure(&client_key);
                let p = pricing_copy(req_loc);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::FORBIDDEN,
                    "invalid_invite_code",
                    None,
                    p.guard_invalid_invite_h1,
                    &format_backtick_html_escaped(p.checkout_error_invalid_invite),
                    prefers_json,
                    &st.legal,
                    &format!("{pricing_href}?checkout_error=invalid_invite_code"),
                );
            }
            st.rate_limiter.record_beta_invite_valid(&client_key);
        }
        let anonymous = match parse_checkout_anonymous_flag(body_str, is_json_ct) {
            Ok(flag) => flag,
            Err(msg) => {
                let p = pricing_copy(req_loc);
                let localized_msg = if msg == "duplicate form field" {
                    p.guard_dup_form_msg
                } else {
                    p.guard_invalid_anon_flag_msg
                };
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    None,
                    p.guard_invalid_checkout_h1,
                    &format_backtick_html_escaped(localized_msg),
                    prefers_json,
                    &st.legal,
                    &pricing_href,
                );
            }
        };
        match parse_checkout_waiver_flag(body_str, is_json_ct) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                let p = pricing_copy(req_loc);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::BAD_REQUEST,
                    "waiver_required",
                    None,
                    p.guard_waiver_h1,
                    &format_backtick_html_escaped(p.waiver_required_alert),
                    prefers_json,
                    &st.legal,
                    &format!("{pricing_href}?checkout_error=waiver_required"),
                );
            }
        }
        if let Err(retry_secs) = st.rate_limiter.check_topup_global_checkout() {
            let p = pricing_copy(req_loc);
            let msg = format_guard_rate_checkout_msg(req_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_checkout_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &pricing_href,
            );
        }

        let mut resp = match stripe::create_checkout_session_with_options_and_locale_tracked(
            &st.stripe,
            anonymous,
            req_loc,
            Some(&st.stripe_lookup_guard),
        )
        .await
        {
            Ok((sid, checkout_url)) => {
                let claim_url = format!(
                    "{}{}?session_id={sid}",
                    st.stripe.site_url.trim_end_matches('/'),
                    req_loc.localize_path("/welcome")
                );
                if prefers_json {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "status": "ok",
                            "session_id": sid,
                            "claim_url": claim_url,
                            "checkout_url": checkout_url,
                        })),
                    )
                        .into_response()
                } else {
                    let page = build_claim_ticket_page_zeroizing(
                        req_loc,
                        &sid,
                        &claim_url,
                        &checkout_url,
                        anonymous,
                        &st.legal,
                    );
                    let mut r = Response::builder()
                        .status(StatusCode::OK)
                        .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                        .body(Body::from(Bytes::from_owner(page)))
                        .unwrap();
                    r.extensions_mut().insert(StandaloneZeroJsHtml);
                    r
                }
            }
            Err(e) => {
                let reference = error_ref();
                tracing::error!(error_ref = %reference, "checkout failed: {e}");
                if prefers_json {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "status": "checkout_unavailable",
                            "error_ref": reference,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!("{pricing_href}?error=1&ref={reference}")).into_response()
                }
            }
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    async fn checkout_claim_ticket(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let prefers_json = prefers_json_response(req.headers());
        let is_json_ct = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("application/json"));
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let pre_pricing_href = pre_loc.localize_path("/pricing");
        if !verify_same_origin_post(req.headers(), &st.stripe.site_url, st.is_production()) {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p.guard_csrf_ticket_h1,
                &format_backtick_html_escaped(p.guard_csrf_ticket_msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        }
        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_order_status(&client_key) {
            let p = pricing_copy(pre_loc);
            let msg = format_guard_rate_ticket_msg(pre_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_ticket_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        }
        let (parts, body) = req.into_parts();
        let body_bytes = match read_bounded_body_with_timeout(
            body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };
        let Ok(body_str) = std::str::from_utf8(&body_bytes) else {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                None,
                p.guard_invalid_ticket_h1,
                &format_backtick_html_escaped(p.guard_invalid_utf8_msg),
                prefers_json,
                &st.legal,
                &pre_pricing_href,
            );
        };
        let (sid_opt, req_loc) = if is_json_ct {
            match serde_json::from_str::<serde_json::Value>(body_str.trim()) {
                Ok(v) => {
                    let l = resolve_locale_from_code_or_referer(
                        v.get("lang").and_then(serde_json::Value::as_str),
                        &parts.headers,
                    );
                    let s = v
                        .get("session_id")
                        .and_then(serde_json::Value::as_str)
                        .map(|s| Zeroizing::new(s.trim().to_owned()));
                    (Ok(s), l)
                }
                Err(_) => (Err("invalid JSON payload"), pre_loc),
            }
        } else {
            let l = match parse_unique_locale_from_form(body_str, &parts.headers) {
                Ok(l) => l,
                Err(_msg) => {
                    let p = pricing_copy(pre_loc);
                    return render_checkout_guard_error_for_locale(
                        pre_loc,
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        None,
                        p.guard_invalid_ticket_h1,
                        &format_backtick_html_escaped(p.guard_dup_form_msg),
                        prefers_json,
                        &st.legal,
                        &pre_pricing_href,
                    );
                }
            };
            (parse_unique_form_field_zeroizing(body_str, "session_id"), l)
        };
        let pricing_href = req_loc.localize_path("/pricing");
        let sid = match sid_opt {
            Ok(Some(s)) if !s.trim().is_empty() => Zeroizing::new(s.trim().to_owned()),
            Ok(_) => {
                let p = pricing_copy(req_loc);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::BAD_REQUEST,
                    "missing_session_id",
                    None,
                    p.guard_missing_sid_ticket_h1,
                    &format_backtick_html_escaped(p.guard_missing_sid_ticket_msg),
                    prefers_json,
                    &st.legal,
                    &pricing_href,
                );
            }
            Err(_) => {
                let p = pricing_copy(req_loc);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    None,
                    p.guard_invalid_ticket_h1,
                    &format_backtick_html_escaped(p.guard_dup_sid_ticket_msg),
                    prefers_json,
                    &st.legal,
                    &pricing_href,
                );
            }
        };

        if !stripe::is_valid_stripe_checkout_session_id(&st.stripe, &sid)
            || !st.stripe_lookup_guard.is_locally_minted(&sid)
        {
            let p = pricing_copy(req_loc);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::NOT_FOUND,
                "not_found",
                None,
                p.guard_not_found_ticket_h1,
                &format_backtick_html_escaped(p.guard_not_found_ticket_msg),
                prefers_json,
                &st.legal,
                &pricing_href,
            );
        }

        let claim_url = format!(
            "{}{}?session_id={}",
            st.stripe.site_url.trim_end_matches('/'),
            req_loc.localize_path("/welcome"),
            sid.as_str()
        );
        let ticket = Zeroizing::new(format_claim_ticket_txt(req_loc, sid.as_str(), &claim_url));
        let mut resp = Response::new(Body::from(Bytes::from_owner(ticket)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp.headers_mut().insert(
            axum::http::header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"s3nomi-claim-ticket.txt\""),
        );
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    pub(crate) async fn checkout_topup(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let prefers_json = prefers_json_response(req.headers());
        let is_json_ct = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("application/json"));
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let pre_topup_href = format!("{}#topup", pre_loc.localize_path("/pricing"));
        if !verify_same_origin_post(req.headers(), &st.stripe.site_url, st.is_production()) {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p.guard_csrf_topup_h1,
                &format_backtick_html_escaped(p.guard_csrf_topup_msg),
                prefers_json,
                &st.legal,
                &pre_topup_href,
            );
        }
        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_topup_pre_body(&client_key) {
            let p = pricing_copy(pre_loc);
            let msg = format_guard_rate_topup_pre_msg(pre_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_topup_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &pre_topup_href,
            );
        }

        let (parts, body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
        let (waiver_res, parsed_ak, mut parsed_sk, parsed_qty, json_qty_type_invalid, req_loc) =
            if is_json_ct {
                let trimmed = form_str.trim();
                if trimmed.is_empty() {
                    (Ok(false), Ok(None), Ok(None), Ok(None), false, pre_loc)
                } else {
                    match serde_json::from_str::<serde_json::Value>(trimmed) {
                        Ok(mut parsed_json) => {
                            let w_res = parse_checkout_bool_value_from_json(
                                &parsed_json,
                                "confirm_immediate_provisioning",
                                "unrecognized immediate-provisioning confirmation flag",
                            );
                            let json_loc = resolve_locale_from_code_or_referer(
                                parsed_json.get("lang").and_then(serde_json::Value::as_str),
                                &parts.headers,
                            );
                            let (ak_res, sk_res, qty_res, qty_bad_type) = match parsed_json
                                .as_object()
                            {
                                Some(obj) => {
                                    let ak = match obj.get("access_key_id") {
                                        None | Some(serde_json::Value::Null) => Ok(None),
                                        Some(serde_json::Value::String(s)) => {
                                            Ok(Some(Zeroizing::new(s.clone())))
                                        }
                                        Some(_) => Err("invalid access_key_id JSON type"),
                                    };
                                    let sk = match obj.get("secret_access_key") {
                                        None | Some(serde_json::Value::Null) => Ok(None),
                                        Some(serde_json::Value::String(s)) => {
                                            Ok(Some(Zeroizing::new(s.clone())))
                                        }
                                        Some(_) => Err("invalid secret_access_key JSON type"),
                                    };
                                    let (qty, bad_qty) = match obj.get("quantity") {
                                        None | Some(serde_json::Value::Null) => (Ok(None), false),
                                        Some(serde_json::Value::String(s)) => {
                                            (Ok(Some(Zeroizing::new(s.clone()))), false)
                                        }
                                        Some(serde_json::Value::Number(n)) => {
                                            if n.as_u64().is_some() {
                                                (Ok(Some(Zeroizing::new(n.to_string()))), false)
                                            } else {
                                                (Ok(None), true)
                                            }
                                        }
                                        Some(_) => (Ok(None), true),
                                    };
                                    (ak, sk, qty, bad_qty)
                                }
                                None => (
                                    Err("topup JSON payload must be an object"),
                                    Ok(None),
                                    Ok(None),
                                    false,
                                ),
                            };
                            orders::zeroize_json_value(&mut parsed_json);
                            (w_res, ak_res, sk_res, qty_res, qty_bad_type, json_loc)
                        }
                        Err(_) => (
                            Err("invalid JSON checkout payload"),
                            Ok(None),
                            Ok(None),
                            Ok(None),
                            false,
                            pre_loc,
                        ),
                    }
                }
            } else {
                let f_loc = match parse_unique_locale_from_form(&form_str, &parts.headers) {
                    Ok(l) => l,
                    Err(_msg) => {
                        form_str.zeroize();
                        let p = pricing_copy(pre_loc);
                        return render_checkout_guard_error_for_locale(
                            pre_loc,
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            None,
                            p.guard_invalid_topup_h1,
                            &format_backtick_html_escaped(p.guard_dup_form_msg),
                            prefers_json,
                            &st.legal,
                            &pre_topup_href,
                        );
                    }
                };
                (
                    parse_checkout_waiver_flag(&form_str, false),
                    parse_unique_form_field_zeroizing(&form_str, "access_key_id"),
                    parse_unique_form_field_zeroizing(&form_str, "secret_access_key"),
                    parse_unique_form_field_zeroizing(&form_str, "quantity"),
                    false,
                    f_loc,
                )
            };
        form_str.zeroize();
        let topup_href = format!("{}#topup", req_loc.localize_path("/pricing"));

        match waiver_res {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                if let Ok(Some(ref mut s)) = parsed_sk {
                    s.zeroize();
                }
                let raw_ak_for_href = parsed_ak
                    .as_ref()
                    .ok()
                    .and_then(|o| o.as_ref())
                    .map(|z| stripe::normalize_access_key_id(z.as_str()))
                    .unwrap_or_default();
                let qty_for_href = if json_qty_type_invalid {
                    None
                } else {
                    parsed_qty.as_ref().ok().and_then(|o| {
                        parse_topup_quantity_field(o.as_ref().map(|z| z.as_str())).ok()
                    })
                };
                let return_href = build_topup_error_redirect_url_for_locale(
                    req_loc,
                    "waiver_required",
                    &raw_ak_for_href,
                    qty_for_href,
                    None,
                );
                let p = pricing_copy(req_loc);
                return render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::BAD_REQUEST,
                    "waiver_required",
                    None,
                    p.guard_waiver_h1,
                    &format_backtick_html_escaped(p.topup_err_waiver_required),
                    prefers_json,
                    &st.legal,
                    &return_href,
                );
            }
        }

        let (Ok(ak_field), Ok(sk_field), Ok(qty_field)) = (&parsed_ak, &mut parsed_sk, &parsed_qty)
        else {
            if let Ok(Some(s)) = &mut parsed_sk {
                s.zeroize();
            }
            let _ = st.rate_limiter.record_topup_invalid_key(&client_key, None);
            return build_topup_error_redirect_for_locale(req_loc, "invalid_key", "", None, None);
        };

        let ak_raw = ak_field
            .as_ref()
            .map(|z| z.as_str().trim().to_string())
            .unwrap_or_default();
        let ak_norm = stripe::normalize_access_key_id(&ak_raw);
        let mut sk = sk_field.take().filter(|s| !s.trim().is_empty());

        let quantity = if json_qty_type_invalid {
            if let Some(ref mut s) = sk {
                s.zeroize();
            }
            return build_topup_error_redirect_for_locale(
                req_loc,
                "invalid_quantity",
                &ak_norm,
                None,
                None,
            );
        } else {
            match parse_topup_quantity_field(qty_field.as_ref().map(|z| z.as_str())) {
                Ok(q) => q,
                Err(_) => {
                    if let Some(ref mut s) = sk {
                        s.zeroize();
                    }
                    return build_topup_error_redirect_for_locale(
                        req_loc,
                        "invalid_quantity",
                        &ak_norm,
                        None,
                        None,
                    );
                }
            }
        };

        if !stripe::is_valid_access_key_id(&ak_norm) {
            if let Some(ref mut s) = sk {
                s.zeroize();
            }
            let _ = st.rate_limiter.record_topup_invalid_key(&client_key, None);
            return build_topup_error_redirect_for_locale(
                req_loc,
                "invalid_key",
                &ak_norm,
                Some(quantity),
                None,
            );
        }

        if let Some(ref mut bad_sk) = sk
            && !stripe::is_valid_secret_access_key(bad_sk.as_str())
        {
            bad_sk.zeroize();
            let _ = st
                .rate_limiter
                .record_topup_invalid_key(&client_key, Some(&ak_norm));
            return build_topup_error_redirect_for_locale(
                req_loc,
                "secret_mismatch",
                &ak_norm,
                Some(quantity),
                None,
            );
        }

        let has_secret = sk.is_some();
        if let Err(retry_secs) = st
            .rate_limiter
            .check_topup_target_rate(&ak_norm, has_secret)
        {
            if let Some(ref mut s) = sk {
                s.zeroize();
            }
            let p = pricing_copy(req_loc);
            let msg = format_guard_rate_topup_target_msg(req_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_topup_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &topup_href,
            );
        }

        let validation =
            validate_key_against_s3nomi(&st.admin, &ak_norm, sk.as_deref().map(String::as_str))
                .await;
        if let Some(ref mut s) = sk {
            s.zeroize();
        }
        let validated_tenant_id = match validation {
            KeyValidationOutcome::Valid { tenant_id } => {
                st.rate_limiter
                    .record_topup_valid_key(&client_key, has_secret.then_some(&ak_norm));
                tenant_id
            }
            KeyValidationOutcome::InvalidKey => {
                let _ = st
                    .rate_limiter
                    .record_topup_invalid_key(&client_key, has_secret.then_some(&ak_norm));
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "invalid_key",
                    &ak_norm,
                    Some(quantity),
                    None,
                );
            }
            KeyValidationOutcome::SecretMismatch => {
                let _ = st
                    .rate_limiter
                    .record_topup_invalid_key(&client_key, Some(&ak_norm));
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "secret_mismatch",
                    &ak_norm,
                    Some(quantity),
                    None,
                );
            }
            KeyValidationOutcome::SubscriptionExpired => {
                let _ = st
                    .rate_limiter
                    .record_topup_invalid_key(&client_key, has_secret.then_some(&ak_norm));
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "expired_subscription",
                    &ak_norm,
                    Some(quantity),
                    None,
                );
            }
            KeyValidationOutcome::KeyDeactivated => {
                let _ = st
                    .rate_limiter
                    .record_topup_invalid_key(&client_key, has_secret.then_some(&ak_norm));
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "deactivated_key",
                    &ak_norm,
                    Some(quantity),
                    None,
                );
            }
            KeyValidationOutcome::AccountInactive => {
                let _ = st
                    .rate_limiter
                    .record_topup_invalid_key(&client_key, has_secret.then_some(&ak_norm));
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "inactive_account",
                    &ak_norm,
                    Some(quantity),
                    None,
                );
            }
            KeyValidationOutcome::ServiceUnavailable(reason) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "top-up key validation unavailable (failing closed): {reason}"
                );
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "unavailable",
                    &ak_norm,
                    Some(quantity),
                    Some(&reference),
                );
            }
        };

        if let Err(retry_secs) = st.rate_limiter.check_topup_global_checkout() {
            let p = pricing_copy(req_loc);
            let msg = format_guard_rate_topup_global_msg(req_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_checkout_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &topup_href,
            );
        }

        let secret_authenticated = has_secret;
        let stripe_customer_id = if secret_authenticated {
            validated_tenant_id
                .as_deref()
                .filter(|id| stripe::is_valid_stripe_customer_id(id))
        } else {
            None
        };
        let (minted_session_id, checkout_url) =
            match stripe::create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
                &st.stripe,
                &ak_norm,
                quantity,
                stripe_customer_id,
                secret_authenticated,
                req_loc,
                Some(&st.stripe_lookup_guard),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    let reference = error_ref();
                    tracing::error!(error_ref = %reference, "top-up checkout failed: {e}");
                    return build_topup_error_redirect_for_locale(
                        req_loc,
                        "unavailable",
                        &ak_norm,
                        Some(quantity),
                        Some(&reference),
                    );
                }
            };
        if !secret_authenticated {
            let orders_path = st.stripe.orders_path.clone();
            let orders_path_inner = orders_path.clone();
            let sid_owned = minted_session_id;
            if let Err(e) = orders::run_queue_blocking_io(&orders_path, move || {
                orders::record_secretless_topup_marker(&orders_path_inner, &sid_owned)
            })
            .await
            {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "cannot persist secretless top-up marker: {e}"
                );
                return build_topup_error_redirect_for_locale(
                    req_loc,
                    "unavailable",
                    &ak_norm,
                    Some(quantity),
                    Some(&reference),
                );
            }
        }
        let mut resp = Redirect::to(&checkout_url).into_response();
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn resolve_account_return_base_page(raw_return_to: Option<&str>) -> &'static str {
        match raw_return_to.map(str::trim) {
            Some("faq" | "/faq") => "/faq",
            _ => "/pricing",
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reject_account_mgmt_invalid_credentials(
        loc: SiteLocale,
        rate_limiter: &stripe::EndpointRateLimiter,
        client_key: &stripe::CanonicalClientIp,
        backoff_target_access_key: Option<&str>,
        is_json_out: bool,
        return_page: &str,
        error_query_key: &str,
        return_anchor: &str,
    ) -> Response {
        let _ = rate_limiter
            .record_account_mgmt_invalid_credentials(client_key, backoff_target_access_key);
        let localized_return = loc.localize_path(return_page);
        let mut resp = if is_json_out {
            (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({ "status": "invalid_credentials" })),
            )
                .into_response()
        } else {
            Redirect::to(&format!(
                "{localized_return}?{error_query_key}=invalid_credentials#{return_anchor}"
            ))
            .into_response()
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    pub(crate) async fn billing_portal(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let prefers_json = prefers_json_response(req.headers());
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let pre_billing_href = format!("{}#manage-billing", pre_loc.localize_path("/pricing"));
        if !verify_same_origin_post(req.headers(), &st.stripe.site_url, st.is_production()) {
            let p = pricing_copy(pre_loc);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p.guard_csrf_billing_h1,
                &format_backtick_html_escaped(p.guard_csrf_billing_msg),
                prefers_json,
                &st.legal,
                &pre_billing_href,
            );
        }
        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_account_mgmt_pre_body(&client_key) {
            let p = pricing_copy(pre_loc);
            let msg = format_guard_rate_billing_pre_msg(pre_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_billing_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &pre_billing_href,
            );
        }

        let (parts, body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
        let ak_norm = parse_query_or_form_field_zeroizing(&form_str, "access_key_id")
            .map(|z| stripe::normalize_access_key_id(z.as_str()))
            .unwrap_or_default();
        let mut sk = parse_query_or_form_field_zeroizing(&form_str, "secret_access_key")
            .unwrap_or_else(|| Zeroizing::new(String::new()));
        let return_page = resolve_account_return_base_page(
            parse_query_or_form_field_zeroizing(&form_str, "return_to")
                .as_ref()
                .map(|z| z.as_str()),
        );
        let req_loc = match parse_unique_locale_from_form(&form_str, &parts.headers) {
            Ok(l) => l,
            Err(_msg) => {
                form_str.zeroize();
                sk.zeroize();
                let p = pricing_copy(pre_loc);
                return render_checkout_guard_error_for_locale(
                    pre_loc,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    None,
                    p.guard_invalid_billing_h1,
                    &format_backtick_html_escaped(p.guard_dup_form_msg),
                    prefers_json,
                    &st.legal,
                    &pre_billing_href,
                );
            }
        };
        form_str.zeroize();
        let localized_return = req_loc.localize_path(return_page);
        let billing_return_href = format!("{localized_return}#manage-billing");

        let ak_valid = stripe::is_valid_access_key_id(&ak_norm);
        let sk_valid = stripe::is_valid_secret_access_key(sk.as_str());
        if !ak_valid || !sk_valid {
            sk.zeroize();
            return reject_account_mgmt_invalid_credentials(
                req_loc,
                &st.rate_limiter,
                &client_key,
                ak_valid.then_some(&ak_norm),
                prefers_json,
                return_page,
                "billing_error",
                "manage-billing",
            );
        }

        if let Err(retry_secs) = st
            .rate_limiter
            .check_billing_portal_target_and_global(&ak_norm)
        {
            sk.zeroize();
            let p = pricing_copy(req_loc);
            let msg = format_guard_rate_billing_target_msg(req_loc, retry_secs);
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_billing_h1,
                &format_backtick_html_escaped(&msg),
                prefers_json,
                &st.legal,
                &billing_return_href,
            );
        }

        let auth_outcome =
            authenticate_billing_against_s3nomi(&st.admin, &ak_norm, sk.as_str()).await;
        sk.zeroize();

        let tenant_id = match auth_outcome {
            BillingAuthOutcome::Valid { tenant_id, .. } => {
                st.rate_limiter
                    .record_account_mgmt_valid_credentials(&client_key, &ak_norm);
                tenant_id
            }
            BillingAuthOutcome::InvalidCredentials => {
                return reject_account_mgmt_invalid_credentials(
                    req_loc,
                    &st.rate_limiter,
                    &client_key,
                    Some(&ak_norm),
                    prefers_json,
                    return_page,
                    "billing_error",
                    "manage-billing",
                );
            }
            BillingAuthOutcome::AccountInactive => {
                let _ = st
                    .rate_limiter
                    .record_account_mgmt_invalid_credentials(&client_key, None);
                let mut resp = if prefers_json {
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({ "status": "inactive_account" })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return}?billing_error=inactive_account#manage-billing"
                    ))
                    .into_response()
                };
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            BillingAuthOutcome::ServiceUnavailable(reason) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "billing portal authentication unavailable (failing closed): {reason}"
                );
                let mut resp = if prefers_json {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "status": "service_unavailable",
                            "ref": reference,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return}?billing_error=unavailable&ref={reference}#manage-billing"
                    ))
                    .into_response()
                };
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let Some(cid) = tenant_id
            .as_deref()
            .filter(|id| stripe::is_valid_stripe_customer_id(id))
        else {
            let mut resp = if prefers_json {
                (
                    StatusCode::NOT_FOUND,
                    axum::Json(serde_json::json!({ "status": "no_stripe_customer" })),
                )
                    .into_response()
            } else {
                Redirect::to(&format!(
                    "{localized_return}?billing_error=no_stripe_customer#manage-billing"
                ))
                .into_response()
            };
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        };

        let mut resp = match stripe::create_billing_portal_session_for_locale(
            &st.stripe,
            cid,
            return_page,
            req_loc,
        )
        .await
        {
            Ok(url) => {
                if prefers_json {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "status": "ok",
                            "url": url,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&url).into_response()
                }
            }
            Err(
                stripe::BillingPortalError::InvalidCustomerId
                | stripe::BillingPortalError::MissingStripeCustomer,
            ) => {
                if prefers_json {
                    (
                        StatusCode::NOT_FOUND,
                        axum::Json(serde_json::json!({ "status": "no_stripe_customer" })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return}?billing_error=no_stripe_customer#manage-billing"
                    ))
                    .into_response()
                }
            }
            Err(
                stripe::BillingPortalError::PortalNotConfigured(e)
                | stripe::BillingPortalError::Other(e),
            ) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "stripe billing portal session creation failed: {e}"
                );
                if prefers_json {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "status": "service_unavailable",
                            "ref": reference,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return}?billing_error=unavailable&ref={reference}#manage-billing"
                    ))
                    .into_response()
                }
            }
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    /// Extracts a single non-empty `Stripe-Signature` header value, failing closed (`None`)
    /// when duplicate `Stripe-Signature` headers are present to prevent header-smuggling ambiguity.
    fn extract_single_stripe_signature(headers: &HeaderMap) -> Option<&str> {
        let mut iter = headers.get_all("stripe-signature").iter();
        let first = iter.next()?;
        if iter.next().is_some() {
            return None;
        }
        first.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
    }

    pub(crate) async fn webhook_http(State(st): State<AppState>, req: Request) -> StatusCode {
        if content_length_exceeds(req.headers(), MAX_STRIPE_WEBHOOK_BYTES) {
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
        let Some(secret) = st.stripe.webhook_secret_str() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        if secret == stripe::INSECURE_STAGING_WEBHOOK_SECRET && st.is_production() {
            tracing::error!(
                "refusing webhook verification with hardcoded staging secret in production/live mode"
            );
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let Some(sig) = extract_single_stripe_signature(req.headers()) else {
            return StatusCode::BAD_REQUEST;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !stripe::has_plausible_signature_header(sig, now) {
            return StatusCode::BAD_REQUEST;
        }
        let (parts, body) = req.into_parts();
        let body_bytes = match read_bounded_body_with_timeout(
            body,
            MAX_STRIPE_WEBHOOK_BYTES,
            st.server_limits.webhook_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => return code,
        };
        webhook(State(st), parts.headers, body_bytes).await
    }

    pub(crate) async fn webhook(
        State(st): State<AppState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let Some(secret) = st.stripe.webhook_secret_str() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        if secret == stripe::INSECURE_STAGING_WEBHOOK_SECRET && st.is_production() {
            tracing::error!(
                "refusing webhook verification with hardcoded staging secret in production/live mode"
            );
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let Some(sig) = extract_single_stripe_signature(&headers) else {
            return StatusCode::BAD_REQUEST;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !stripe::verify_signature(secret, sig, &body, now) {
            return StatusCode::BAD_REQUEST;
        }
        let Ok(mut event) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return StatusCode::BAD_REQUEST;
        };
        let event_type = event["type"].as_str().unwrap_or("");
        if matches!(
            event_type,
            "checkout.session.completed" | "checkout.session.async_payment_succeeded"
        ) {
            if let Some(live) = event.get("livemode").and_then(serde_json::Value::as_bool) {
                if st.stripe.is_live_key() && !live {
                    tracing::warn!("rejected test-mode webhook event in live mode");
                    return StatusCode::BAD_REQUEST;
                }
                if st.stripe.is_test_key() && live {
                    tracing::warn!("rejected live-mode webhook event in test mode");
                    return StatusCode::BAD_REQUEST;
                }
            }
            match stripe::classify_s3nomi_session_ownership(
                &event["data"]["object"],
                Some(&st.stripe),
            ) {
                stripe::SessionOwnership::S3nomi(_) => {}
                stripe::SessionOwnership::Foreign => return StatusCode::OK,
                stripe::SessionOwnership::Invalid(reason) => {
                    tracing::warn!("rejected malformed Stripe checkout session webhook: {reason}");
                    return StatusCode::BAD_REQUEST;
                }
            }
            if event_type == "checkout.session.async_payment_succeeded"
                && let Some(ps) = event["data"]["object"]
                    .get("payment_status")
                    .and_then(serde_json::Value::as_str)
                && !matches!(ps, "paid" | "no_payment_required")
            {
                tracing::warn!("rejected unpaid async_payment_succeeded webhook payload");
                return StatusCode::BAD_REQUEST;
            }
            if let Err(e) = stripe::hydrate_checkout_session_payment_details_for_eea(
                &st.stripe,
                &mut event["data"]["object"],
            )
            .await
            {
                tracing::error!(
                    "cannot hydrate Stripe Checkout Session payment details for EEA check: {e}"
                );
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
            let eea = stripe::inspect_checkout_session_eea_details(&event["data"]["object"]);
            if eea.eea_excluded {
                if let Err(e) = orders::enforce_eea_excluded_checkout_session(
                    &st.stripe,
                    Some(&st.stripe_lookup_guard),
                    &eea,
                )
                .await
                {
                    tracing::error!("cannot enforce EEA exclusion on Stripe webhook: {e}");
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
                return StatusCode::OK;
            }
        }
        let async_update =
            match stripe::extract_async_checkout_payment_state_with_cfg(&event, Some(&st.stripe)) {
                Ok(v) => v,
                Err(reason) => {
                    tracing::warn!("rejected malformed Stripe async webhook payload: {reason}");
                    return StatusCode::BAD_REQUEST;
                }
            };
        if let Some((sid, order_type, async_state)) = async_update {
            let is_secretless_topup = order_type.eq_ignore_ascii_case("topup")
                && !stripe::is_topup_checkout_session_secret_authenticated(
                    &event["data"]["object"],
                );
            let orders_path = st.stripe.orders_path.clone();
            let orders_path_inner = orders_path.clone();
            match orders::run_queue_blocking_io(&orders_path, move || {
                orders::record_awaiting_async_order(
                    &orders_path_inner,
                    &sid,
                    &order_type,
                    async_state,
                )?;
                if is_secretless_topup {
                    orders::record_secretless_topup_marker(&orders_path_inner, &sid)?;
                }
                Ok(())
            })
            .await
            {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!("cannot record async checkout state: {e}");
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
            }
        }
        if stripe::dispute_event_needs_charge_hydration(&event, Some(&st.stripe))
            && let Err(e) = stripe::hydrate_dispute_webhook_charge(&st.stripe, &mut event).await
        {
            tracing::error!("cannot hydrate disputed charge on Stripe webhook: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        let extracted =
            match stripe::extract_webhook_order_record_with_cfg(&event, Some(&st.stripe)) {
                Ok(v) => v,
                Err(reason) => {
                    tracing::warn!("rejected malformed Stripe webhook payload: {reason}");
                    return StatusCode::BAD_REQUEST;
                }
            };
        if let Some((event_id, record)) = extracted {
            if matches!(
                record["order_type"].as_str(),
                Some("deactivate" | "revoke_topup")
            ) {
                let mut eea_refs: Vec<String> = Vec::new();
                for opt in [
                    record["charge_id"].as_str(),
                    record["payment_intent_id"].as_str(),
                    record["target_invoice_id"].as_str(),
                    record["subscription"].as_str(),
                    record["target_session_id"].as_str(),
                    event["data"]["object"]["id"].as_str(),
                    event["data"]["object"]["charge"].as_str(),
                    event["data"]["object"]["charge"]["id"].as_str(),
                    event["data"]["object"]["payment_intent"].as_str(),
                    event["data"]["object"]["payment_intent"]["id"].as_str(),
                    event["data"]["object"]["invoice"].as_str(),
                    event["data"]["object"]["invoice"]["id"].as_str(),
                    event["data"]["object"]["subscription"].as_str(),
                    event["data"]["object"]["subscription"]["id"].as_str(),
                    event["data"]["object"]["latest_invoice"].as_str(),
                    event["data"]["object"]["latest_invoice"]["id"].as_str(),
                ] {
                    if let Some(r) = opt.map(str::trim).filter(|s| !s.is_empty()) {
                        eea_refs.push(r.to_owned());
                    }
                }
                if !eea_refs.is_empty() {
                    let orders_path = st.stripe.orders_path.clone();
                    let orders_path_inner = orders_path.clone();
                    match orders::run_queue_blocking_io(&orders_path, move || {
                        let slices: Vec<&str> = eea_refs.iter().map(String::as_str).collect();
                        orders::try_is_refunded_eea_excluded_by_refs(&orders_path_inner, &slices)
                    })
                    .await
                    {
                        Ok(true) => {
                            return StatusCode::OK;
                        }
                        Ok(false) => {}
                        Err(e) => {
                            tracing::error!("cannot check local EEA refund tombstones: {e}");
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                    }
                }
            }
            if record["order_type"].as_str() == Some("topup")
                && record["secret_authenticated"].as_bool() == Some(false)
                && let Some(sid) = record["session_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let orders_path = st.stripe.orders_path.clone();
                let orders_path_inner = orders_path.clone();
                let sid_owned = sid.to_owned();
                if let Err(e) = orders::run_queue_blocking_io(&orders_path, move || {
                    orders::record_secretless_topup_marker(&orders_path_inner, &sid_owned)
                })
                .await
                {
                    tracing::error!("cannot record secretless topup marker: {e}");
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
            }
            if let Err(e) = st.orders.append(event_id.clone(), &record).await {
                tracing::error!("cannot record order: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR; // Stripe will retry
            }
            if record["order_type"].as_str() == Some("deactivate") {
                let orders_path = st.stripe.orders_path.clone();
                let orders_path_inner = orders_path.clone();
                let cid = record["customer"].as_str().map(ToOwned::to_owned);
                let ak = record["access_key_id"].as_str().map(ToOwned::to_owned);
                let tsid = record["target_session_id"].as_str().map(ToOwned::to_owned);
                if let Err(e) = orders::run_queue_blocking_io(&orders_path, move || {
                    orders::revoke_provisioned_secrets_for_deactivation(
                        &orders_path_inner,
                        cid.as_deref(),
                        ak.as_deref(),
                        tsid.as_deref(),
                    )
                    .map(|_| ())
                })
                .await
                {
                    tracing::error!(
                        "cannot scrub revoked credentials for deactivation webhook: {e}"
                    );
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
            }
            if let Some(sid) = record["session_id"].as_str() {
                st.stripe_lookup_guard.clear_session(sid);
            }
            if let Some(tsid) = record["target_session_id"].as_str() {
                st.stripe_lookup_guard.clear_session(tsid);
            }
        }
        StatusCode::OK
    }

    fn insert_no_store_no_referrer_headers(headers: &mut HeaderMap) {
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        headers.insert(
            HeaderName::from_static("pragma"),
            HeaderValue::from_static("no-cache"),
        );
        headers.insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        );
        headers.insert(
            HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow, noarchive, nosnippet"),
        );
    }

    fn base64_encode_32(bytes: &[u8; 32]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        let mut i = 0;
        while i + 3 <= 30 {
            let n =
                ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push(TABLE[(n & 0x3f) as usize] as char);
            i += 3;
        }
        let n = ((bytes[30] as u32) << 16) | ((bytes[31] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
        out
    }

    fn favicon_svg_csp_header_value() -> HeaderValue {
        static SVG_CSP: OnceLock<HeaderValue> = OnceLock::new();
        SVG_CSP
            .get_or_init(|| {
                use sha2::{Digest, Sha256};
                let style_src = if let Some((_, after_open)) = FAVICON_SVG.split_once("<style>")
                    && let Some((css_body, _)) = after_open.split_once("</style>")
                {
                    let digest: [u8; 32] = Sha256::digest(css_body.as_bytes()).into();
                    format!("'sha256-{}'", base64_encode_32(&digest))
                } else {
                    "'none'".to_string()
                };
                let csp = format!(
                    "default-src 'none'; script-src 'none'; style-src {style_src}; img-src 'none'; font-src 'none'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                );
                HeaderValue::from_str(&csp).expect("valid SVG CSP header")
            })
            .clone()
    }

    fn is_sensitive_no_store_path(path: &str) -> bool {
        let (base_path, loc_opt) = s3nomi_site::i18n::strip_locale_prefix(path);
        let base_trimmed = base_path.trim_end_matches('/');
        if base_trimmed == "/welcome" || base_path.starts_with("/welcome/") {
            return true;
        }
        if loc_opt.is_some() {
            return false;
        }
        let trimmed = path.trim_end_matches('/');
        trimmed == "/api"
            || path.starts_with("/api/")
            || trimmed == "/checkout"
            || path.starts_with("/checkout/")
            || trimmed == "/billing-portal"
            || path.starts_with("/billing-portal/")
            || trimmed == "/account"
            || path.starts_with("/account/")
            || trimmed == "/stripe/webhook"
            || path.starts_with("/stripe/webhook/")
    }

    fn is_welcome_or_api_path(path: &str) -> bool {
        let (base_path, loc_opt) = s3nomi_site::i18n::strip_locale_prefix(path);
        let base_trimmed = base_path.trim_end_matches('/');
        if base_trimmed == "/welcome" || base_path.starts_with("/welcome/") {
            return true;
        }
        if loc_opt.is_some() {
            return false;
        }
        let trimmed = path.trim_end_matches('/');
        trimmed == "/api"
            || path.starts_with("/api/")
            || trimmed == "/account"
            || path.starts_with("/account/")
    }

    fn build_csp_header_value(
        st: &AppState,
        path: &str,
        csp_nonce: &str,
        is_standalone_zero_js: bool,
        content_type: &str,
    ) -> HeaderValue {
        const ZERO_JS_STANDALONE_CSP: &str = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        const NON_HTML_CSP: &str = "default-src 'none'; script-src 'none'; style-src 'none'; img-src 'self' data:; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        const CSS_ASSET_CSP: &str = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        const JS_ASSET_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

        if is_standalone_zero_js {
            return HeaderValue::from_static(ZERO_JS_STANDALONE_CSP);
        }
        let ct_lc = content_type.trim().to_ascii_lowercase();
        if ct_lc.starts_with("text/html") || ct_lc.starts_with("application/xhtml+xml") {
            let production = st.is_production();
            let connect_src = if !production && std::env::var_os("LEPTOS_WATCH").is_some() {
                let rp = st
                    .leptos
                    .reload_external_port
                    .unwrap_or(st.leptos.reload_port);
                format!("'self' ws://127.0.0.1:{rp} ws://localhost:{rp} ws://[::1]:{rp}")
            } else {
                "'self'".to_string()
            };
            let custom_portal_origin = st
                .app_release
                .sanitized_for_render()
                .portal_login_origin()
                .filter(|orig| {
                    orig != "https://billing.stripe.com" && orig != "https://checkout.stripe.com"
                });
            let form_action = if is_welcome_or_api_path(path) {
                "'self'".to_string()
            } else {
                let mut fa = if production {
                    "'self' https://checkout.stripe.com https://billing.stripe.com".to_string()
                } else {
                    "'self' https://checkout.stripe.com https://billing.stripe.com http://127.0.0.1:* http://localhost:* http://[::1]:*".to_string()
                };
                if let Some(extra) = custom_portal_origin {
                    fa.push(' ');
                    fa.push_str(&extra);
                }
                fa
            };
            let dynamic_csp = format!(
                "default-src 'none'; script-src 'self' 'nonce-{csp_nonce}' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src {connect_src}; manifest-src 'self'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action {form_action}"
            );
            HeaderValue::from_str(&dynamic_csp)
                .unwrap_or_else(|_| HeaderValue::from_static(ZERO_JS_STANDALONE_CSP))
        } else if ct_lc.starts_with("image/svg+xml") {
            favicon_svg_csp_header_value()
        } else if ct_lc.starts_with("text/css") {
            HeaderValue::from_static(CSS_ASSET_CSP)
        } else if ct_lc.starts_with("application/javascript")
            || ct_lc.starts_with("text/javascript")
        {
            HeaderValue::from_static(JS_ASSET_CSP)
        } else {
            HeaderValue::from_static(NON_HTML_CSP)
        }
    }

    /// Outermost security-header middleware wrapping `TimeoutLayer` and `concurrency_sem` so
    /// **every** HTTP response (including `408 Request Timeout` and `503 Service Unavailable`
    /// overload-shedding responses on `/welcome` and `/api/*`) deterministically carries:
    /// - Per-request CSPRNG nonce `Content-Security-Policy` (or `script-src 'none'` on zero-JS credential pages & non-HTML responses),
    /// - `Cross-Origin-Opener-Policy: same-origin` & `Cross-Origin-Resource-Policy: same-origin`,
    /// - `Strict-Transport-Security` when `st.is_production()` is `true`,
    /// - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Permissions-Policy`, and
    /// - `Cache-Control: no-store`, `Pragma: no-cache`, and `Referrer-Policy: no-referrer` on all sensitive paths.
    fn is_safe_pkg_asset_path(path: &str) -> bool {
        let Some(asset) = path.strip_prefix("/pkg/") else {
            return false;
        };
        if asset.is_empty()
            || asset.len() > 128
            || asset.contains("..")
            || !asset.as_bytes()[0].is_ascii_alphanumeric()
            || !asset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return false;
        }
        asset.ends_with(".js") || asset.ends_with(".wasm") || asset.ends_with(".css")
    }

    /// Classifies known `GET`/`HEAD` routes and static assets pre-permit (`6.9.2`), stripping an
    /// optional `6.16` locale prefix (`/(es|ar|zh|ru|hi)(/|$)`) before matching known public routes.
    /// Returns `false` for unknown `404` scanner paths (`/.env`, `/wp-admin`, `/phpmyadmin`, etc.).
    pub(crate) fn is_known_get_route_or_asset(path: &str) -> bool {
        let (normalized, loc_opt) = s3nomi_site::i18n::strip_locale_prefix(path);
        if matches!(
            normalized,
            "/" | "/pricing"
                | "/pricing/"
                | "/download"
                | "/download/"
                | "/app"
                | "/app/"
                | "/docs"
                | "/docs/"
                | "/mission"
                | "/mission/"
                | "/faq"
                | "/faq/"
                | "/welcome"
                | "/welcome/"
                | "/terms"
                | "/terms/"
                | "/privacy"
                | "/privacy/"
                | "/law-enforcement"
                | "/law-enforcement/"
        ) {
            return true;
        }
        if loc_opt.is_some() {
            return false;
        }
        matches!(
            normalized,
            "/healthz"
                | "/healthz/"
                | "/api/order-status"
                | "/api/pair/lookup"
                | "/favicon.svg"
                | "/robots.txt"
        ) || is_safe_pkg_asset_path(normalized)
    }

    fn render_ssr_rate_limited_response(
        path: &str,
        is_known: bool,
        is_head: bool,
        retry_secs: u64,
        req_headers: &HeaderMap,
        legal: &LegalConfig,
    ) -> Response {
        let retry_secs = retry_secs.max(1);
        let is_api = path == "/api" || path.starts_with("/api/");
        let is_non_html_asset = matches!(
            path,
            "/healthz" | "/healthz/" | "/favicon.svg" | "/robots.txt"
        ) || path.starts_with("/pkg/");

        let mut resp = if is_api || prefers_json_response(req_headers) {
            (
                StatusCode::TOO_MANY_REQUESTS,
                axum::Json(serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_secs,
                })),
            )
                .into_response()
        } else if is_known && !is_non_html_asset {
            let loc = s3nomi_site::i18n::resolve_locale_from_path_and_query(path, None);
            let ch = chrome_copy(loc);
            let h1_esc = escape_html_zeroizing(ch.rate_limit_h1);
            let body_esc = escape_html_zeroizing(&format_rate_limit_body(loc, retry_secs));
            let home_esc = escape_html_zeroizing(&loc.localize_path("/"));
            let back_esc = escape_html_zeroizing(ch.back_to_home);
            let inner = format!(
                "<h1>{}</h1>\
                 <p class=\"alert\" role=\"alert\">{}</p>\
                 <p><a class=\"btn btn-primary\" href=\"{}\">{}</a></p>",
                h1_esc.as_str(),
                body_esc.as_str(),
                home_esc.as_str(),
                back_esc.as_str()
            );
            let base_switcher = s3nomi_site::i18n::strip_locale_prefix(path).0;
            let page = build_standalone_welcome_page_for_locale_zeroizing(
                loc,
                ch.rate_limit_title,
                &inner,
                legal,
                false,
                base_switcher,
                None,
            );
            let mut r = (
                StatusCode::TOO_MANY_REQUESTS,
                Html(page.as_str().to_owned()),
            )
                .into_response();
            r.extensions_mut().insert(StandaloneZeroJsHtml);
            r
        } else {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests. Please try again later.\n",
            )
                .into_response()
        };

        if let Ok(hv) = HeaderValue::from_str(&retry_secs.to_string()) {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, hv);
        }
        insert_no_store_no_referrer_headers(resp.headers_mut());
        if is_head {
            let (mut parts, _) = resp.into_parts();
            parts.headers.remove(axum::http::header::CONTENT_LENGTH);
            resp = Response::from_parts(parts, Body::empty());
        }
        resp
    }

    /// Pre-permit per-IP `GET`/`HEAD` rate limiter positioned ahead of `concurrency_sem` and
    /// `GlobalConcurrencyLimitLayer` (and inside `apply_outer_security_headers`) so SSR floods and
    /// `404` scanner probes receive `429 Too Many Requests` + full CSP/HSTS/`no-store` headers
    /// without starving SSR concurrency permits or logging client IPs.
    async fn pre_permit_ssr_rate_limit(
        State(st): State<AppState>,
        mut req: Request,
        next: Next,
    ) -> Response {
        let peer_addr = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0);
        let rate_key = stripe::extract_canonical_client_ip(req.headers(), peer_addr);
        req.extensions_mut()
            .insert(stripe::ClientRateKey(rate_key.clone()));

        let is_get = *req.method() == axum::http::Method::GET;
        let is_head = *req.method() == axum::http::Method::HEAD;
        if is_get || is_head {
            let path = req.uri().path();
            let is_healthz = matches!(path, "/healthz" | "/healthz/");
            let has_forwarded_ip = req.headers().contains_key("x-real-ip")
                || req.headers().contains_key("x-forwarded-for");
            let is_direct_loopback = peer_addr.is_none_or(|p| p.ip().to_canonical().is_loopback());
            let exempt_healthz = is_healthz && is_direct_loopback && !has_forwarded_ip;

            if !exempt_healthz {
                let is_known = is_known_get_route_or_asset(path);
                if let Err(retry_secs) = st.rate_limiter.check_ssr_get(&rate_key) {
                    return render_ssr_rate_limited_response(
                        path,
                        is_known,
                        is_head,
                        retry_secs,
                        req.headers(),
                        &st.legal,
                    );
                }
            }
        }

        next.run(req).await
    }

    fn is_query_bearing_feedback_page(path: &str, has_query: bool) -> bool {
        if !has_query {
            return false;
        }
        let (base_path, _) = s3nomi_site::i18n::strip_locale_prefix(path);
        let trimmed = base_path.trim_end_matches('/');
        trimmed == "/pricing" || trimmed == "/faq"
    }

    async fn apply_outer_security_headers(
        State(st): State<AppState>,
        mut req: Request,
        next: Next,
    ) -> Response {
        let path = req.uri().path().to_owned();
        let req_method = req.method().clone();
        let has_non_empty_query = req.uri().query().is_some_and(|q| !q.trim().is_empty());
        let single_origin = extract_single_normalized_origin(req.headers())
            .ok()
            .flatten();
        let matched_cors_origin = resolve_matched_pair_cors_origin(req.headers(), &st)
            .ok()
            .flatten();
        let is_json_req = has_json_content_type(req.headers()).unwrap_or(false);
        let trimmed_path = path.trim_end_matches('/');
        let is_pair_route = trimmed_path == "/api/pair" || path.starts_with("/api/pair/");
        let is_rotate_route = trimmed_path == "/account/rotate-key";
        let web_app_norm = normalize_origin_scheme_authority(&st.app_release.web_app_url);
        let origin_is_web_app = single_origin.is_some() && single_origin == web_app_norm;
        let allow_cross_origin_resource = is_pair_route
            || (is_rotate_route
                && (req_method == axum::http::Method::OPTIONS || is_json_req || origin_is_web_app));

        let csp_nonce = leptos::nonce::Nonce::new();
        req.extensions_mut().insert(csp_nonce.clone());

        let mut resp = next.run(req).await;

        let is_standalone_zero_js = resp.extensions().get::<StandaloneZeroJsHtml>().is_some();
        let content_type = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let csp_hv = build_csp_header_value(
            &st,
            &path,
            csp_nonce.as_ref(),
            is_standalone_zero_js,
            &content_type,
        );

        let is_rate_limited = resp.status() == StatusCode::TOO_MANY_REQUESTS;
        let headers = resp.headers_mut();
        headers
            .entry(HeaderName::from_static("content-security-policy"))
            .or_insert(csp_hv);
        headers
            .entry(HeaderName::from_static("cross-origin-opener-policy"))
            .or_insert(HeaderValue::from_static("same-origin"));
        if allow_cross_origin_resource {
            headers.insert(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("cross-origin"),
            );
            if let Some(ref allow_orig) = matched_cors_origin
                && let Ok(hv) = HeaderValue::from_str(allow_orig)
            {
                headers
                    .entry(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .or_insert(hv);
                headers
                    .entry(axum::http::header::VARY)
                    .or_insert(HeaderValue::from_static("Origin"));
            }
        }
        headers
            .entry(HeaderName::from_static("cross-origin-resource-policy"))
            .or_insert(HeaderValue::from_static("same-origin"));
        headers
            .entry(HeaderName::from_static("x-content-type-options"))
            .or_insert(HeaderValue::from_static("nosniff"));
        headers
            .entry(HeaderName::from_static("x-frame-options"))
            .or_insert(HeaderValue::from_static("DENY"));
        headers
            .entry(HeaderName::from_static("permissions-policy"))
            .or_insert(HeaderValue::from_static(
                "camera=(), microphone=(), geolocation=()",
            ));
        if st.is_production() {
            headers
                .entry(axum::http::header::STRICT_TRANSPORT_SECURITY)
                .or_insert(HeaderValue::from_static(
                    "max-age=31536000; includeSubDomains; preload",
                ));
        }
        if is_sensitive_no_store_path(&path) {
            insert_no_store_no_referrer_headers(headers);
        } else if !is_rate_limited && is_query_bearing_feedback_page(&path, has_non_empty_query) {
            // Query-bearing feedback/prefill pages (`/pricing?topup_error=...&ak=AKIA...`,
            // `/pricing?billing_error=...`, `/faq?...`) must never be cached by proxies/browsers,
            // indexed by search engines, or leaked via cross-origin `Referer`, while keeping
            // `Referrer-Policy: same-origin` so same-origin form retries validate cleanly (`3.10.3`).
            headers.insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-cache, must-revalidate"),
            );
            headers.insert(
                axum::http::header::PRAGMA,
                HeaderValue::from_static("no-cache"),
            );
            headers.insert(
                HeaderName::from_static("x-robots-tag"),
                HeaderValue::from_static("noindex, nofollow, noarchive, nosnippet"),
            );
            headers.insert(
                axum::http::header::REFERRER_POLICY,
                HeaderValue::from_static("same-origin"),
            );
        } else {
            headers
                .entry(axum::http::header::REFERRER_POLICY)
                .or_insert(HeaderValue::from_static("strict-origin-when-cross-origin"));
        }
        resp
    }

    async fn apply_sensitive_route_headers(
        State(st): State<AppState>,
        mut req: Request,
        next: Next,
    ) -> Response {
        let rate_key = if let Some(existing) = req.extensions().get::<stripe::ClientRateKey>() {
            existing.0.clone()
        } else {
            let peer_addr = req
                .extensions()
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|c| c.0);
            let extracted = stripe::extract_canonical_client_ip(req.headers(), peer_addr);
            req.extensions_mut()
                .insert(stripe::ClientRateKey(extracted.clone()));
            extracted
        };

        let req_method = req.method().clone();
        let path = req.uri().path().to_owned();
        let sensitive = is_sensitive_no_store_path(&path);
        let trimmed_path = path.trim_end_matches('/');
        let is_known_pair_route = matches!(
            trimmed_path,
            "/api/pair/init" | "/api/pair/lookup" | "/api/pair/seal" | "/api/pair/consume"
        );
        let is_pair_or_rotate_options = req_method == axum::http::Method::OPTIONS
            && (is_known_pair_route || trimmed_path == "/account/rotate-key");
        let is_pair_api_mutation = (trimmed_path == "/api/pair" || path.starts_with("/api/pair/"))
            && is_known_pair_route
            && !matches!(
                req_method,
                axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
            );
        let is_api_mutation = (trimmed_path == "/api" || path.starts_with("/api/"))
            && !is_known_pair_route
            && !matches!(
                req_method,
                axum::http::Method::GET | axum::http::Method::HEAD
            )
            && !is_pair_or_rotate_options;

        if is_pair_api_mutation && content_length_exceeds(req.headers(), MAX_PAIR_BODY_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }

        if is_api_mutation {
            if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
                let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            if !verify_same_origin_post(req.headers(), &st.stripe.site_url, st.is_production()) {
                let mut resp = (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({ "status": "csrf_rejected" })),
                )
                    .into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            if let Err(retry_secs) = st.rate_limiter.check_order_status(&rate_key) {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(serde_json::json!({
                        "status": "rate_limited",
                        "retry_after_secs": retry_secs,
                    })),
                )
                    .into_response();
                if let Ok(hv) = HeaderValue::from_str(&retry_secs.max(1).to_string()) {
                    resp.headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, hv);
                }
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            let (parts, body) = req.into_parts();
            let bytes = match read_bounded_body_with_timeout(
                body,
                MAX_CHECKOUT_FORM_BYTES,
                st.server_limits.form_body_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(code) => {
                    let mut resp = code.into_response();
                    insert_no_store_no_referrer_headers(resp.headers_mut());
                    return resp;
                }
            };
            req = Request::from_parts(parts, Body::from(bytes));
        }

        let mut resp = next.run(req).await;
        let noscript_refresh = resp
            .headers_mut()
            .remove(s3nomi_site::app::INTERNAL_NOSCRIPT_REFRESH_HEADER)
            .and_then(|hv| hv.to_str().ok().map(str::to_owned));
        if let Some(refresh_val) = noscript_refresh
            && req_method == axum::http::Method::GET
            && s3nomi_site::i18n::strip_locale_prefix(&path).0 == "/welcome"
        {
            let (mut parts, body) = resp.into_parts();
            if let Ok(collected) = body.collect().await {
                let raw_bytes = collected.to_bytes();
                if let Ok(html_str) = std::str::from_utf8(&raw_bytes) {
                    let updated = s3nomi_site::app::inject_noscript_refresh_into_head_html(
                        html_str,
                        &refresh_val,
                    );
                    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                    resp = Response::from_parts(parts, Body::from(updated));
                } else {
                    resp = Response::from_parts(parts, Body::from(raw_bytes));
                }
            } else {
                resp = Response::from_parts(parts, Body::empty());
            }
        }
        if sensitive {
            insert_no_store_no_referrer_headers(resp.headers_mut());
        }
        resp
    }

    fn redirect_canonical_trailing_slash(
        canonical_path: &str,
        sensitive: bool,
        uri: axum::http::Uri,
    ) -> Response {
        let target = match uri.query() {
            Some(q) if !q.is_empty() => format!("{canonical_path}?{q}"),
            _ => canonical_path.to_string(),
        };
        let mut resp = Redirect::permanent(&target).into_response();
        if sensitive {
            insert_no_store_no_referrer_headers(resp.headers_mut());
        }
        resp
    }

    async fn redirect_welcome_trailing_slash(uri: axum::http::Uri) -> Response {
        redirect_canonical_trailing_slash("/welcome", true, uri)
    }

    async fn serve_favicon_svg() -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "image/svg+xml")
            .header(axum::http::header::CACHE_CONTROL, "public, max-age=86400")
            .body(Body::from(FAVICON_SVG))
            .unwrap()
    }

    async fn serve_robots_txt() -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )
            .header(axum::http::header::CACHE_CONTROL, "public, max-age=3600")
            .body(Body::from(ROBOTS_TXT))
            .unwrap()
    }

    async fn serve_main_css() -> Response {
        Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")
            .header(axum::http::header::CACHE_CONTROL, "public, max-age=3600")
            .body(Body::from(MAIN_CSS))
            .unwrap()
    }

    fn normalize_origin_scheme_authority(raw_url: &str) -> Option<String> {
        let trimmed = raw_url.trim();
        let (scheme, rest) = trimmed.split_once("://")?;
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc != "http" && scheme_lc != "https" {
            return None;
        }
        let authority = rest.split(['/', '?', '#']).next()?.trim();
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains('\\')
            || authority
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        let authority_lc = authority.to_ascii_lowercase();
        let (host_norm, port_opt) = if let Some(after_bracket) = authority_lc.strip_prefix('[') {
            let (v6_str, rem) = after_bracket.split_once(']')?;
            if v6_str.is_empty() || v6_str.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
            let port = if rem.is_empty() {
                None
            } else {
                let p_str = rem.strip_prefix(':')?;
                let p: u16 = p_str.parse().ok()?;
                if p == 0 {
                    return None;
                }
                Some(p)
            };
            (format!("[{v6_str}]"), port)
        } else {
            let colons = authority_lc.bytes().filter(|&b| b == b':').count();
            if colons == 0 {
                (authority_lc, None)
            } else if colons == 1 {
                let (h, p_str) = authority_lc.split_once(':')?;
                if h.is_empty() {
                    return None;
                }
                let p: u16 = p_str.parse().ok()?;
                if p == 0 {
                    return None;
                }
                (h.to_string(), Some(p))
            } else {
                return None;
            }
        };
        let default_port = if scheme_lc == "http" { 80 } else { 443 };
        match port_opt.filter(|&p| p != default_port) {
            Some(p) => Some(format!("{scheme_lc}://{host_norm}:{p}")),
            None => Some(format!("{scheme_lc}://{host_norm}")),
        }
    }

    fn is_loopback_authority(auth: &str) -> bool {
        let trimmed = auth.trim().to_ascii_lowercase();
        let (host, rem) = if let Some(bracketed) = trimmed.strip_prefix('[') {
            let Some((v6, after)) = bracketed.split_once(']') else {
                return false;
            };
            (v6, after)
        } else if let Some((h, p)) = trimmed.split_once(':') {
            if p.contains(':') {
                return false;
            }
            (h, &trimmed[h.len()..])
        } else {
            (trimmed.as_str(), "")
        };
        if !rem.is_empty() {
            let Some(p_str) = rem.strip_prefix(':') else {
                return false;
            };
            let Ok(p) = p_str.parse::<u16>() else {
                return false;
            };
            if p == 0 {
                return false;
            }
        }
        matches!(host, "127.0.0.1" | "localhost" | "::1")
    }

    pub(crate) fn verify_same_origin_post(
        headers: &HeaderMap,
        site_url: &str,
        production: bool,
    ) -> bool {
        verify_same_origin_post_ext(headers, site_url, production, false)
    }

    pub(crate) fn verify_same_origin_post_ext(
        headers: &HeaderMap,
        site_url: &str,
        production: bool,
        allow_claim_header: bool,
    ) -> bool {
        let site_origin = normalize_origin_scheme_authority(site_url);
        let has_proxy_headers = headers.contains_key("forwarded")
            || headers.contains_key("x-forwarded-for")
            || headers.contains_key("x-real-ip")
            || headers.contains_key("x-forwarded-proto");
        let loopback_origin = if !production && !has_proxy_headers {
            let mut host_iter = headers.get_all(axum::http::header::HOST).iter();
            match (host_iter.next(), host_iter.next()) {
                (Some(h_val), None) => h_val
                    .to_str()
                    .ok()
                    .map(str::trim)
                    .filter(|h| is_loopback_authority(h))
                    .and_then(|h| normalize_origin_scheme_authority(&format!("http://{h}"))),
                _ => None,
            }
        } else {
            None
        };

        let is_allowed_origin = |candidate: &str| -> bool {
            site_origin.as_deref() == Some(candidate)
                || loopback_origin.as_deref() == Some(candidate)
        };

        let mut positive_proof = false;

        let sfs_vals: Vec<_> = headers.get_all("sec-fetch-site").iter().collect();
        if sfs_vals.len() > 1 {
            return false;
        }
        if let Some(sfs_hdr) = sfs_vals.first() {
            let Ok(sfs_raw) = sfs_hdr.to_str() else {
                return false;
            };
            let sfs = sfs_raw.trim();
            if sfs.is_empty() || !sfs.eq_ignore_ascii_case("same-origin") {
                return false;
            }
            positive_proof = true;
        }

        let orig_vals: Vec<_> = headers.get_all(axum::http::header::ORIGIN).iter().collect();
        if orig_vals.len() > 1 {
            return false;
        }
        if let Some(orig_hdr) = orig_vals.first() {
            let Ok(orig_str) = orig_hdr.to_str() else {
                return false;
            };
            let trimmed = orig_str.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                return false;
            }
            let Some(norm_orig) = normalize_origin_scheme_authority(trimmed) else {
                return false;
            };
            if !is_allowed_origin(&norm_orig) {
                return false;
            }
            positive_proof = true;
        }

        let ref_vals: Vec<_> = headers
            .get_all(axum::http::header::REFERER)
            .iter()
            .collect();
        if ref_vals.len() > 1 {
            return false;
        }
        if let Some(ref_hdr) = ref_vals.first() {
            let Ok(ref_str) = ref_hdr.to_str() else {
                return false;
            };
            let trimmed = ref_str.trim();
            if !trimmed.is_empty() {
                let Some(norm_ref) = normalize_origin_scheme_authority(trimmed) else {
                    return false;
                };
                if !is_allowed_origin(&norm_ref) {
                    return false;
                }
                positive_proof = true;
            }
        }

        if allow_claim_header {
            let claim_vals: Vec<_> = headers.get_all("x-s3nomi-claim").iter().collect();
            if claim_vals.len() > 1 {
                return false;
            }
            if claim_vals
                .first()
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "1")
            {
                positive_proof = true;
            }
        }

        positive_proof
    }

    fn single_header_str<'a>(
        headers: &'a HeaderMap,
        name: &HeaderName,
    ) -> Result<Option<&'a str>, ()> {
        let mut iter = headers.get_all(name).iter();
        match (iter.next(), iter.next()) {
            (None, _) => Ok(None),
            (Some(_), Some(_)) => Err(()),
            (Some(v), None) => v.to_str().map(str::trim).map(Some).map_err(|_| ()),
        }
    }

    fn extract_single_normalized_origin(headers: &HeaderMap) -> Result<Option<String>, ()> {
        let Some(raw) = single_header_str(headers, &axum::http::header::ORIGIN)? else {
            return Ok(None);
        };
        if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
            return Err(());
        }
        normalize_origin_scheme_authority(raw).map(Some).ok_or(())
    }

    fn compute_dev_loopback_origin(
        headers: &HeaderMap,
        production: bool,
    ) -> Result<(Option<&str>, Option<String>), ()> {
        let host_opt = single_header_str(headers, &axum::http::header::HOST)?;
        let has_proxy_headers = headers.contains_key("forwarded")
            || headers.contains_key("x-forwarded-for")
            || headers.contains_key("x-real-ip")
            || headers.contains_key("x-forwarded-proto");
        let loopback = if !production && !has_proxy_headers {
            host_opt
                .filter(|h| is_loopback_authority(h))
                .and_then(|h| normalize_origin_scheme_authority(&format!("http://{h}")))
        } else {
            None
        };
        Ok((host_opt, loopback))
    }

    fn has_json_content_type(headers: &HeaderMap) -> Result<bool, ()> {
        let Some(raw) = single_header_str(headers, &axum::http::header::CONTENT_TYPE)? else {
            return Ok(false);
        };
        let lc = raw.to_ascii_lowercase();
        Ok(lc == "application/json"
            || lc.starts_with("application/json;")
            || lc.starts_with("application/json "))
    }

    fn host_matches_site_url(host_raw: &str, site_url: &str) -> bool {
        if host_raw.is_empty() {
            return false;
        }
        let Some(site_norm) = normalize_origin_scheme_authority(site_url) else {
            return false;
        };
        let Some((site_scheme, _)) = site_norm.split_once("://") else {
            return false;
        };
        normalize_origin_scheme_authority(&format!("{site_scheme}://{host_raw}")).as_deref()
            == Some(site_norm.as_str())
    }

    fn resolve_matched_pair_cors_origin(
        headers: &HeaderMap,
        st: &AppState,
    ) -> Result<Option<String>, ()> {
        let _host_check = single_header_str(headers, &axum::http::header::HOST)?;
        let sfs_opt = single_header_str(headers, &HeaderName::from_static("sec-fetch-site"))?;
        let Some(norm_orig) = extract_single_normalized_origin(headers)? else {
            return Ok(None);
        };
        let site_origin = normalize_origin_scheme_authority(&st.stripe.site_url);
        let web_app_origin = normalize_origin_scheme_authority(&st.app_release.web_app_url);
        let (_, loopback_origin) = compute_dev_loopback_origin(headers, st.is_production())?;

        let is_site_or_loopback = site_origin.as_deref() == Some(norm_orig.as_str())
            || loopback_origin.as_deref() == Some(norm_orig.as_str());
        let is_web_app = web_app_origin.as_deref() == Some(norm_orig.as_str());

        if !is_site_or_loopback && !is_web_app {
            return Ok(None);
        }
        if let Some(sfs) = sfs_opt {
            let ok = if is_web_app {
                sfs.eq_ignore_ascii_case("same-origin") || sfs.eq_ignore_ascii_case("same-site")
            } else {
                sfs.eq_ignore_ascii_case("same-origin")
            };
            if !ok {
                return Err(());
            }
        }
        Ok(Some(norm_orig))
    }

    pub(crate) fn verify_pair_or_json_rotate_origin(
        headers: &HeaderMap,
        site_url: &str,
        web_app_url: &str,
        production: bool,
        require_json_for_native: bool,
    ) -> bool {
        let Ok(origin_opt) = extract_single_normalized_origin(headers) else {
            return false;
        };
        let Ok(sfs_opt) = single_header_str(headers, &HeaderName::from_static("sec-fetch-site"))
        else {
            return false;
        };
        let Ok(ref_opt) = single_header_str(headers, &axum::http::header::REFERER) else {
            return false;
        };
        let Ok(claim_opt) = single_header_str(headers, &HeaderName::from_static("x-s3nomi-claim"))
        else {
            return false;
        };
        let Ok(is_json_ct) = has_json_content_type(headers) else {
            return false;
        };
        let Ok((host_opt, loopback_origin)) = compute_dev_loopback_origin(headers, production)
        else {
            return false;
        };

        let site_origin = normalize_origin_scheme_authority(site_url);
        let web_app_origin = normalize_origin_scheme_authority(web_app_url);

        if let Some(sfs) = sfs_opt
            && !sfs.eq_ignore_ascii_case("same-origin")
            && !sfs.eq_ignore_ascii_case("same-site")
        {
            return false;
        }

        let ref_norm_opt = match ref_opt.filter(|r| !r.is_empty()) {
            Some(r) => match normalize_origin_scheme_authority(r) {
                Some(norm) => Some(norm),
                None => return false,
            },
            None => None,
        };

        if let Some(norm_orig) = origin_opt {
            let is_site_or_loopback = site_origin.as_deref() == Some(norm_orig.as_str())
                || loopback_origin.as_deref() == Some(norm_orig.as_str());
            let is_web_app = web_app_origin.as_deref() == Some(norm_orig.as_str());
            if is_site_or_loopback {
                if sfs_opt.is_some_and(|s| !s.eq_ignore_ascii_case("same-origin")) {
                    return false;
                }
                if let Some(ref_norm) = ref_norm_opt
                    && site_origin.as_deref() != Some(ref_norm.as_str())
                    && loopback_origin.as_deref() != Some(ref_norm.as_str())
                {
                    return false;
                }
                true
            } else if is_web_app {
                if let Some(ref_norm) = ref_norm_opt
                    && web_app_origin.as_deref() != Some(ref_norm.as_str())
                    && site_origin.as_deref() != Some(ref_norm.as_str())
                {
                    return false;
                }
                true
            } else {
                false
            }
        } else {
            if sfs_opt.is_some_and(|s| s.eq_ignore_ascii_case("same-site")) {
                return false;
            }
            if production
                && let Some(host_val) = host_opt
                && !host_matches_site_url(host_val, site_url)
            {
                return false;
            }
            if let Some(ref_norm) = ref_norm_opt.as_deref()
                && site_origin.as_deref() != Some(ref_norm)
                && loopback_origin.as_deref() != Some(ref_norm)
            {
                return false;
            }
            let sfs_same_origin = sfs_opt.is_some_and(|s| s.eq_ignore_ascii_case("same-origin"));
            let valid_same_origin_ref = ref_norm_opt.is_some();
            let valid_native = claim_opt == Some("1") && (!require_json_for_native || is_json_ct);
            sfs_same_origin || valid_same_origin_ref || valid_native
        }
    }

    pub(crate) fn verify_pair_lookup_origin(
        headers: &HeaderMap,
        site_url: &str,
        web_app_url: &str,
        production: bool,
    ) -> bool {
        let Ok(origin_opt) = extract_single_normalized_origin(headers) else {
            return false;
        };
        let Ok(sfs_opt) = single_header_str(headers, &HeaderName::from_static("sec-fetch-site"))
        else {
            return false;
        };
        let Ok(ref_opt) = single_header_str(headers, &axum::http::header::REFERER) else {
            return false;
        };
        let Ok(_claim_opt) = single_header_str(headers, &HeaderName::from_static("x-s3nomi-claim"))
        else {
            return false;
        };
        let Ok((_host_opt, loopback_origin)) = compute_dev_loopback_origin(headers, production)
        else {
            return false;
        };

        let site_origin = normalize_origin_scheme_authority(site_url);
        let web_app_origin = normalize_origin_scheme_authority(web_app_url);

        if let Some(sfs) = sfs_opt
            && !sfs.eq_ignore_ascii_case("same-origin")
            && !sfs.eq_ignore_ascii_case("same-site")
        {
            return false;
        }
        let ref_norm_opt = match ref_opt.filter(|r| !r.is_empty()) {
            Some(r) => match normalize_origin_scheme_authority(r) {
                Some(norm) => Some(norm),
                None => return false,
            },
            None => None,
        };

        if let Some(norm_orig) = origin_opt {
            let is_site_or_loopback = site_origin.as_deref() == Some(norm_orig.as_str())
                || loopback_origin.as_deref() == Some(norm_orig.as_str());
            let is_web_app = web_app_origin.as_deref() == Some(norm_orig.as_str());
            if is_site_or_loopback {
                if sfs_opt.is_some_and(|s| !s.eq_ignore_ascii_case("same-origin")) {
                    return false;
                }
                if let Some(ref_norm) = ref_norm_opt
                    && site_origin.as_deref() != Some(ref_norm.as_str())
                    && loopback_origin.as_deref() != Some(ref_norm.as_str())
                {
                    return false;
                }
                true
            } else if is_web_app {
                if let Some(ref_norm) = ref_norm_opt
                    && web_app_origin.as_deref() != Some(ref_norm.as_str())
                    && site_origin.as_deref() != Some(ref_norm.as_str())
                {
                    return false;
                }
                true
            } else {
                false
            }
        } else {
            if sfs_opt.is_some_and(|s| s.eq_ignore_ascii_case("same-site")) {
                return false;
            }
            if let Some(ref_norm) = ref_norm_opt.as_deref()
                && site_origin.as_deref() != Some(ref_norm)
                && loopback_origin.as_deref() != Some(ref_norm)
            {
                return false;
            }
            true
        }
    }

    fn escape_html_zeroizing(val: &str) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(val.len()));
        for ch in val.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#x27;"),
                c => out.push(c),
            }
        }
        out
    }

    #[derive(Debug)]
    enum AdminRecoverFailure {
        Permanent(String),
        Transient(String),
    }

    async fn recover_unclaimed_secret_from_s3nomi(
        admin: &AdminAuthConfig,
        meta: &ProvisionedOrderMetadata,
        payment_ref: &str,
    ) -> Result<Zeroizing<String>, AdminRecoverFailure> {
        let token = admin
            .validated_bearer_token()
            .map_err(AdminRecoverFailure::Transient)?;
        let endpoint = admin
            .normalized_local_endpoint()
            .map_err(AdminRecoverFailure::Transient)?;
        let mut payload = serde_json::json!({
            "order_type": "subscription",
            "tenant_id": meta.tenant_id,
            "quota_gb": meta.quota_gb.max(1),
            "payment_ref": payment_ref,
        });
        if !meta.bucket.is_empty() {
            payload["bucket"] = serde_json::json!(meta.bucket);
        }
        let client = admin_http_client().map_err(AdminRecoverFailure::Transient)?;
        let resp = client
            .post(&endpoint)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                AdminRecoverFailure::Transient(format!(
                    "admin unclaimed-secret recovery failed: {}",
                    e.without_url()
                ))
            })?;

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            let mut json = resp.json::<serde_json::Value>().await.map_err(|e| {
                AdminRecoverFailure::Transient(format!(
                    "malformed JSON from /_s3nomi/admin/onboard: {}",
                    e.without_url()
                ))
            })?;
            let sk_opt = json["secret_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_owned()));
            let is_ok = json["status"].as_str() == Some("ok");
            orders::zeroize_json_value(&mut json);
            match (is_ok, sk_opt) {
                (true, Some(sk)) => Ok(sk),
                _ => Err(AdminRecoverFailure::Transient(
                    "missing secret_key in /_s3nomi/admin/onboard replay response".into(),
                )),
            }
        } else if matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        ) {
            Err(AdminRecoverFailure::Permanent(format!(
                "admin endpoint rejected claim with HTTP {status}"
            )))
        } else {
            Err(AdminRecoverFailure::Transient(format!(
                "admin endpoint returned HTTP {status}"
            )))
        }
    }

    fn build_standalone_lang_switcher_html(
        locale: SiteLocale,
        base_path: &str,
        query: Option<&str>,
        nav_target: &str,
    ) -> String {
        let c = chrome_copy(locale);
        let menu_aria = escape_html_zeroizing(c.lang_menu_label);
        let summary_aria =
            escape_html_zeroizing(&format!("{}: {}", c.lang_switcher_aria, locale.endonym()));
        let current_endonym = escape_html_zeroizing(locale.endonym());
        let mut items = String::new();
        for opt in ALL_LOCALES {
            let href = escape_html_zeroizing(&opt.build_safe_switcher_href(base_path, query));
            let endonym = escape_html_zeroizing(opt.endonym());
            let aria_cur = if opt == locale {
                " aria-current=\"true\""
            } else {
                ""
            };
            items.push_str(&format!(
                "<li><a href=\"{}\" lang=\"{}\" dir=\"{}\" hreflang=\"{}\"{}{nav_target}>{}</a></li>",
                href.as_str(),
                opt.code(),
                opt.dir(),
                opt.code(),
                aria_cur,
                endonym.as_str(),
            ));
        }
        format!(
            "<details class=\"lang-menu\">\
                 <summary aria-label=\"{}\"><span lang=\"{}\" dir=\"{}\">{}</span></summary>\
                 <ul class=\"lang-menu-list\" role=\"list\" aria-label=\"{}\">{items}</ul>\
             </details>",
            summary_aria.as_str(),
            locale.code(),
            locale.dir(),
            current_endonym.as_str(),
            menu_aria.as_str(),
        )
    }

    fn build_standalone_welcome_page_for_locale_zeroizing(
        locale: SiteLocale,
        title: &str,
        main_inner_html: &str,
        legal: &LegalConfig,
        protect_one_time_tab: bool,
        switcher_base_path: &str,
        switcher_query: Option<&str>,
    ) -> Zeroizing<String> {
        let c = chrome_copy(locale);
        let title_esc = escape_html_zeroizing(title);
        let safe_legal = legal.sanitized_for_render();
        let company_esc = escape_html_zeroizing(&safe_legal.company_name);
        let address_esc = escape_html_zeroizing(&safe_legal.company_address);
        let email_esc = escape_html_zeroizing(&safe_legal.contact_email);
        let skip_esc = escape_html_zeroizing(c.skip_to_main);
        let brand_aria_esc = escape_html_zeroizing(c.brand_home_aria);
        let nav_main_aria_esc = escape_html_zeroizing(c.nav_main_aria);
        let nav_footer_aria_esc = escape_html_zeroizing(c.nav_footer_aria);
        let pricing_lbl = escape_html_zeroizing(c.nav_pricing);
        let download_lbl = escape_html_zeroizing(c.nav_download);
        let docs_lbl = escape_html_zeroizing(c.nav_developers);
        let mission_lbl = escape_html_zeroizing(c.nav_mission);
        let faq_lbl = escape_html_zeroizing(c.nav_faq);
        let terms_lbl = escape_html_zeroizing(c.nav_terms);
        let privacy_lbl = escape_html_zeroizing(c.nav_privacy);
        let law_lbl = escape_html_zeroizing(c.nav_law_enforcement);
        let footer_clause = escape_html_zeroizing(c.footer_storage_clause);
        let home_href = escape_html_zeroizing(&locale.localize_path("/"));
        let pricing_href = escape_html_zeroizing(&locale.localize_path("/pricing"));
        let download_href = escape_html_zeroizing(&locale.localize_path("/download"));
        let docs_href = escape_html_zeroizing(&locale.localize_path("/docs"));
        let mission_href = escape_html_zeroizing(&locale.localize_path("/mission"));
        let faq_href = escape_html_zeroizing(&locale.localize_path("/faq"));
        let terms_href = escape_html_zeroizing(&locale.localize_path("/terms"));
        let privacy_href = escape_html_zeroizing(&locale.localize_path("/privacy"));
        let law_href = escape_html_zeroizing(&locale.localize_path("/law-enforcement"));
        let nav_target = if protect_one_time_tab {
            " target=\"_blank\" rel=\"noopener noreferrer\""
        } else {
            ""
        };
        let switcher_html = build_standalone_lang_switcher_html(
            locale,
            switcher_base_path,
            switcher_query,
            nav_target,
        );
        Zeroizing::new(format!(
            "<!DOCTYPE html>\
            <html lang=\"{}\" dir=\"{}\">\
            <head>\
                <meta charset=\"utf-8\" />\
                <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\
                <meta name=\"color-scheme\" content=\"light dark\" />\
                <meta name=\"referrer\" content=\"no-referrer\" />\
                <meta name=\"robots\" content=\"noindex, nofollow\" />\
                <link id=\"leptos\" rel=\"stylesheet\" href=\"/pkg/s3nomi_site.css\" />\
                <link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\" />\
                <title>{}</title>\
            </head>\
            <body>\
                <a class=\"skip-link\" href=\"#main\">{}</a>\
                <header class=\"site-header\">\
                    <div class=\"wrap header-row\">\
                        <a class=\"brand\" href=\"{}\"{nav_target} aria-label=\"{}\">\
                            <svg id=\"s3nomi-snake-icon\" class=\"brand-mark s3nomi-snake-icon\" viewBox=\"0 0 32 32\" aria-hidden=\"true\" focusable=\"false\">\
                                <rect width=\"32\" height=\"32\" rx=\"9\" fill=\"currentColor\" />\
                                <path class=\"snake-tongue\" d=\"M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3\" fill=\"none\" stroke=\"var(--snake-tongue, #ff9ec0)\" stroke-width=\"1.35\" stroke-linecap=\"round\" stroke-linejoin=\"round\" />\
                                <path class=\"snake-body\" d=\"M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6\" fill=\"none\" stroke=\"var(--on-accent)\" stroke-width=\"2.4\" stroke-linecap=\"round\" />\
                            </svg>\
                            <span>S3nomi</span>\
                        </a>\
                        <nav aria-label=\"{}\">\
                            <ul class=\"nav-list\">\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                            </ul>\
                        </nav>\
                        {switcher_html}\
                    </div>\
                </header>\
                <main id=\"main\" tabindex=\"-1\">\
                    <section class=\"wrap section narrow prose\">{main_inner_html}</section>\
                </main>\
                <footer class=\"site-footer\">\
                    <div class=\"wrap footer-row\">\
                        <p>© 2026 {}. {} · <a href=\"mailto:{}\">{}</a>{}</p>\
                        <nav aria-label=\"{}\">\
                            <ul class=\"nav-list\">\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                                <li><a href=\"{}\"{nav_target}>{}</a></li>\
                            </ul>\
                        </nav>\
                        {switcher_html}\
                    </div>\
                </footer>\
            </body>\
            </html>",
            locale.code(),
            locale.dir(),
            title_esc.as_str(),
            skip_esc.as_str(),
            home_href.as_str(),
            brand_aria_esc.as_str(),
            nav_main_aria_esc.as_str(),
            pricing_href.as_str(),
            pricing_lbl.as_str(),
            download_href.as_str(),
            download_lbl.as_str(),
            docs_href.as_str(),
            docs_lbl.as_str(),
            mission_href.as_str(),
            mission_lbl.as_str(),
            faq_href.as_str(),
            faq_lbl.as_str(),
            company_esc.as_str(),
            address_esc.as_str(),
            email_esc.as_str(),
            email_esc.as_str(),
            footer_clause.as_str(),
            nav_footer_aria_esc.as_str(),
            pricing_href.as_str(),
            pricing_lbl.as_str(),
            download_href.as_str(),
            download_lbl.as_str(),
            docs_href.as_str(),
            docs_lbl.as_str(),
            mission_href.as_str(),
            mission_lbl.as_str(),
            faq_href.as_str(),
            faq_lbl.as_str(),
            terms_href.as_str(),
            terms_lbl.as_str(),
            privacy_href.as_str(),
            privacy_lbl.as_str(),
            law_href.as_str(),
            law_lbl.as_str(),
        ))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn render_claimed_credentials_response(
        creds: ClaimedCredentials,
        output_mode: &str,
        legal: &LegalConfig,
        app_release: &AppReleaseConfig,
    ) -> Response {
        render_claimed_credentials_response_for_locale(
            SiteLocale::En,
            creds,
            output_mode,
            legal,
            app_release,
        )
    }

    fn render_claimed_credentials_response_for_locale(
        locale: SiteLocale,
        creds: ClaimedCredentials,
        output_mode: &str,
        legal: &LegalConfig,
        app_release: &AppReleaseConfig,
    ) -> Response {
        let mut resp = match output_mode {
            "json" => {
                let mut payload = serde_json::json!({
                    "status": "claimed",
                    "order_type": creds.metadata.order_type,
                    "tenant_id": creds.metadata.tenant_id,
                    "bucket": creds.metadata.bucket,
                    "access_key": creds.metadata.access_key,
                    "secret_key": creds.secret_key.as_str(),
                    "endpoint_url": creds.metadata.endpoint_url,
                    "quota_gb": creds.metadata.quota_gb,
                    "monthly_quota_bytes": creds.metadata.monthly_quota_bytes,
                    "yearly_quota_bytes": creds.metadata.yearly_quota_bytes,
                });
                let body = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
                orders::zeroize_json_value(&mut payload);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(Bytes::from_owner(body)))
                    .unwrap()
            }
            "env" => {
                let env_file = s3nomi_site::app::build_credentials_env_file_zeroizing(
                    &creds.metadata.access_key,
                    &creds.secret_key,
                    &creds.metadata.endpoint_url,
                    &creds.metadata.bucket,
                    &creds.metadata.tenant_id,
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; charset=utf-8",
                    )
                    .header(
                        axum::http::header::CONTENT_DISPOSITION,
                        "attachment; filename=\"s3nomi-credentials.env\"",
                    )
                    .body(Body::from(Bytes::from_owner(env_file)))
                    .unwrap()
            }
            "kit" => {
                let kit = s3nomi_site::vault_kit::ParsedRecoveryKitV1 {
                    mode: s3nomi_site::vault_kit::KitMode::Conn,
                    endpoint: creds.metadata.endpoint_url.clone(),
                    tenant: creds.metadata.tenant_id.clone(),
                    bucket: creds.metadata.bucket.clone(),
                    access_key: creds.metadata.access_key.clone(),
                    secret_key: creds.secret_key.as_str().to_owned(),
                    vault_key: None,
                    path_mode: s3nomi_site::vault_kit::ProfilePathMode::Siv,
                };
                match kit.to_canonical_json_bytes() {
                    Ok(body_z) => Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            axum::http::header::CONTENT_TYPE,
                            "application/json; charset=utf-8",
                        )
                        .header(
                            axum::http::header::CONTENT_DISPOSITION,
                            "attachment; filename=\"s3nomi-connection-kit.s3nomi-kit\"",
                        )
                        .body(Body::from(Bytes::from_owner(body_z)))
                        .unwrap(),
                    Err(_) => {
                        let payload = serde_json::json!({ "status": "invalid_kit_metadata" });
                        let body = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
                        Response::builder()
                            .status(StatusCode::UNPROCESSABLE_ENTITY)
                            .header(axum::http::header::CONTENT_TYPE, "application/json")
                            .body(Body::from(Bytes::from_owner(body)))
                            .unwrap()
                    }
                }
            }
            _ => {
                let w = welcome_copy(locale);
                let c = chrome_copy(locale);
                let safe_app_rel = app_release.sanitized_for_render();
                let web_app_html = escape_html_zeroizing(&safe_app_rel.web_app_url);
                let ak_html = escape_html_zeroizing(&creds.metadata.access_key);
                let sk_html = escape_html_zeroizing(&creds.secret_key);
                let bkt_html = escape_html_zeroizing(&creds.metadata.bucket);
                let ep_html = escape_html_zeroizing(&creds.metadata.endpoint_url);
                let tid_html = escape_html_zeroizing(&creds.metadata.tenant_id);
                let monthly_html = escape_html_zeroizing(&format_gib_localized(
                    locale,
                    creds.metadata.monthly_quota_bytes,
                ));
                let yearly_html = escape_html_zeroizing(&format_gib_localized(
                    locale,
                    creds.metadata.yearly_quota_bytes,
                ));

                let raw_cli = s3nomi_site::app::build_aws_cli_quickstart_zeroizing(
                    &creds.metadata.access_key,
                    &creds.secret_key,
                    &creds.metadata.endpoint_url,
                    &creds.metadata.bucket,
                );
                let cli_html = escape_html_zeroizing(&raw_cli);

                let h1_html = escape_html_zeroizing(w.revealed_h1);
                let alert_html = format_backtick_html_escaped(w.revealed_alert);
                let card_h2_html = escape_html_zeroizing(w.revealed_card_h2);
                let cli_h3_html = escape_html_zeroizing(w.quickstart_cli_h3);
                let cli_aria_html = escape_html_zeroizing(w.cli_pre_aria);
                let app_h2_html = escape_html_zeroizing(w.app_quickstart_h2);
                let salt_warn_html = format_backtick_html_escaped(
                    &format_app_quickstart_salt_warning(locale, &creds.metadata.tenant_id),
                );
                let open_lead_html = format_backtick_html_escaped(w.app_quickstart_open_lead);
                let passphrase_desc_html =
                    format_backtick_html_escaped(w.app_field_passphrase_desc);
                let connect_note_html = format_backtick_html_escaped(w.app_quickstart_connect_note);
                let privacy_note_html = format_backtick_html_escaped(w.app_quickstart_privacy_note);
                let grover_note_html = if locale == SiteLocale::En {
                    format!(
                        "<strong>Grover passphrase bound &amp; Web-Vault trust boundary:</strong> \
                         Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys (<code>ChaCha20-Poly1305</code>, \
                         256-bit keyless <code>Vault Key</code> / 24-word BIP-39 Recovery Kit, and <code>age-keygen -pq</code> \
                         <code>age1pq1...</code> recipients) retain 128-bit post-quantum security, whereas Master Passphrase \
                         Mode or <code>age -p</code> passphrases should carry &ge; 256 bits of entropy (&ge; 20 random \
                         Diceware/EFF words). Unlike native <code>s3nomi_app</code> and <code>s3nomi-cli</code> binaries \
                         (verified once offline against 2-of-2 <code>Ed25519 + ML-DSA-65</code> \
                         <code>release-manifest.v1.json</code> + the Autonomi <code>ML-DSA-65</code> <code>Pointer</code>), \
                         the browser Web Vault (<code>{}</code>) inherently trusts the live HTTPS web \
                         origin on each load—high-assurance users should run \
                         <code>s3nomi-cli audit-web {}</code> first or use verified native binaries.",
                        web_app_html.as_str(),
                        web_app_html.as_str(),
                    )
                } else {
                    format_backtick_html_escaped(&format_app_quickstart_grover_note(
                        locale,
                        &safe_app_rel.web_app_url,
                    ))
                };
                let dl_href = escape_html_zeroizing(&format!(
                    "{}#platforms",
                    locale.localize_path("/download")
                ));
                let dl_btn = escape_html_zeroizing(w.app_download_new_tab_btn);
                let wv_btn = escape_html_zeroizing(w.app_webvault_new_tab_btn);
                let leave_summary = escape_html_zeroizing(w.confirm_leave_summary);
                let leave_fine = escape_html_zeroizing(w.confirm_leave_fine);
                let home_href = escape_html_zeroizing(&locale.localize_path("/"));
                let home_lbl = escape_html_zeroizing(c.back_to_home);

                let conn_kit = s3nomi_site::vault_kit::ParsedRecoveryKitV1 {
                    mode: s3nomi_site::vault_kit::KitMode::Conn,
                    endpoint: creds.metadata.endpoint_url.clone(),
                    tenant: creds.metadata.tenant_id.clone(),
                    bucket: creds.metadata.bucket.clone(),
                    access_key: creds.metadata.access_key.clone(),
                    secret_key: creds.secret_key.as_str().to_owned(),
                    vault_key: None,
                    path_mode: s3nomi_site::vault_kit::ProfilePathMode::Siv,
                };
                let conn_kit_card_html = if let Ok(setup_token) = conn_kit.to_setup_token() {
                    let token_html = escape_html_zeroizing(setup_token.as_str());
                    let kit_h2_html = escape_html_zeroizing(w.kit_zerojs_conn_h2);
                    let no_vk_warn_html = format_backtick_html_escaped(w.kit_conn_no_vk_warning);
                    let zerojs_note_html = format_backtick_html_escaped(w.preclaim_zerojs_kit_note);
                    let pre_aria_html = escape_html_zeroizing(w.kit_zerojs_conn_pre_aria);
                    let safety_html = format_backtick_html_escaped(w.kit_safety_net_callout);
                    Zeroizing::new(format!(
                        "<div class=\"creds-card\" id=\"welcome-conn-kit\">\
                             <h2>{}</h2>\
                             <p class=\"alert\" role=\"note\">{no_vk_warn_html}</p>\
                             <p class=\"fine\">{zerojs_note_html}</p>\
                             <pre tabindex=\"0\" aria-label=\"{}\" lang=\"en\" dir=\"ltr\"><code>{}</code></pre>\
                             <p class=\"kit-safety-callout fine\">{safety_html}</p>\
                         </div>",
                        kit_h2_html.as_str(),
                        pre_aria_html.as_str(),
                        token_html.as_str(),
                    ))
                } else {
                    Zeroizing::new(String::new())
                };

                let inner = Zeroizing::new(format!(
                    "<h1>{}</h1>\
                     <p class=\"alert\" role=\"alert\">{alert_html}</p>\
                     <div class=\"creds-card\">\
                         <h2>{}</h2>\
                         <dl class=\"creds-grid\">\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">us-east-1</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd>{}</dd>\
                             <dt>{}</dt><dd>{}</dd>\
                         </dl>\
                         <h3>{}</h3>\
                         <pre tabindex=\"0\" aria-label=\"{}\" lang=\"en\" dir=\"ltr\"><code>{}</code></pre>\
                     </div>\
                     {}\
                     <div class=\"creds-card\" id=\"app-quickstart\">\
                         <h2>{}</h2>\
                         <p class=\"alert\" role=\"note\">{salt_warn_html}</p>\
                         <p>{open_lead_html}</p>\
                         <dl class=\"creds-grid\">\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code>{}</dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd>{passphrase_desc_html}</dd>\
                         </dl>\
                         <p class=\"fine\">{connect_note_html}</p>\
                         <p class=\"fine\">{privacy_note_html}</p>\
                         <p class=\"fine\">{grover_note_html}</p>\
                         <div class=\"cta-row\">\
                             <a class=\"btn btn-primary\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>\
                             <a class=\"btn btn-ghost\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>\
                         </div>\
                     </div>\
                     <details class=\"confirm-leave-gate\">\
                         <summary class=\"btn btn-ghost\">{}</summary>\
                         <div class=\"confirm-leave-body\">\
                             <p class=\"fine\">{}</p>\
                             <p><a class=\"btn btn-ghost\" href=\"{}\">{}</a></p>\
                         </div>\
                     </details>",
                    h1_html.as_str(),
                    card_h2_html.as_str(),
                    escape_html_zeroizing(w.field_ak).as_str(),
                    ak_html.as_str(),
                    escape_html_zeroizing(w.field_sk).as_str(),
                    sk_html.as_str(),
                    escape_html_zeroizing(w.field_bucket).as_str(),
                    bkt_html.as_str(),
                    escape_html_zeroizing(w.field_endpoint).as_str(),
                    ep_html.as_str(),
                    escape_html_zeroizing(w.field_region).as_str(),
                    escape_html_zeroizing(w.field_tid).as_str(),
                    tid_html.as_str(),
                    escape_html_zeroizing(w.field_monthly_cap).as_str(),
                    monthly_html.as_str(),
                    escape_html_zeroizing(w.field_annual_cap).as_str(),
                    yearly_html.as_str(),
                    cli_h3_html.as_str(),
                    cli_aria_html.as_str(),
                    cli_html.as_str(),
                    conn_kit_card_html.as_str(),
                    app_h2_html.as_str(),
                    escape_html_zeroizing(w.app_field_ep).as_str(),
                    ep_html.as_str(),
                    escape_html_zeroizing(w.app_field_tid).as_str(),
                    tid_html.as_str(),
                    escape_html_zeroizing(w.app_field_tid_suffix).as_str(),
                    escape_html_zeroizing(w.field_bucket).as_str(),
                    bkt_html.as_str(),
                    escape_html_zeroizing(w.app_field_ak).as_str(),
                    ak_html.as_str(),
                    escape_html_zeroizing(w.app_field_sk).as_str(),
                    sk_html.as_str(),
                    escape_html_zeroizing(w.app_field_passphrase).as_str(),
                    dl_href.as_str(),
                    dl_btn.as_str(),
                    web_app_html.as_str(),
                    wv_btn.as_str(),
                    leave_summary.as_str(),
                    leave_fine.as_str(),
                    home_href.as_str(),
                    home_lbl.as_str(),
                ));
                let full_page = build_standalone_welcome_page_for_locale_zeroizing(
                    locale,
                    w.revealed_page_title,
                    &inner,
                    legal,
                    true,
                    "/",
                    None,
                );
                let mut r = Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .body(Body::from(Bytes::from_owner(full_page)))
                    .unwrap();
                r.extensions_mut().insert(StandaloneZeroJsHtml);
                r
            }
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn render_rotated_credentials_response_for_locale(
        locale: SiteLocale,
        creds: RotatedCredentials,
        output_mode: &str,
        legal: &LegalConfig,
        app_release: &AppReleaseConfig,
    ) -> Response {
        let mut resp = match output_mode {
            "json" => {
                let mut payload = serde_json::json!({
                    "status": "rotated",
                    "order_type": "rotate_key",
                    "tenant_id": creds.tenant_id,
                    "bucket": creds.bucket,
                    "old_access_key": creds.old_access_key,
                    "access_key": creds.access_key,
                    "secret_key": creds.secret_key.as_str(),
                    "endpoint_url": creds.endpoint_url,
                    "monthly_quota_bytes": creds.monthly_quota_bytes,
                    "yearly_quota_bytes": creds.yearly_quota_bytes,
                });
                let body = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
                orders::zeroize_json_value(&mut payload);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(Bytes::from_owner(body)))
                    .unwrap()
            }
            "env" => {
                let env_file = s3nomi_site::app::build_credentials_env_file_zeroizing(
                    &creds.access_key,
                    &creds.secret_key,
                    &creds.endpoint_url,
                    &creds.bucket,
                    &creds.tenant_id,
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; charset=utf-8",
                    )
                    .header(
                        axum::http::header::CONTENT_DISPOSITION,
                        "attachment; filename=\"s3nomi-credentials.env\"",
                    )
                    .body(Body::from(Bytes::from_owner(env_file)))
                    .unwrap()
            }
            "kit" => {
                let kit = s3nomi_site::vault_kit::ParsedRecoveryKitV1 {
                    mode: s3nomi_site::vault_kit::KitMode::Rotate,
                    endpoint: creds.endpoint_url.clone(),
                    tenant: creds.tenant_id.clone(),
                    bucket: creds.bucket.clone(),
                    access_key: creds.access_key.clone(),
                    secret_key: creds.secret_key.as_str().to_owned(),
                    vault_key: None,
                    path_mode: s3nomi_site::vault_kit::ProfilePathMode::Siv,
                };
                match kit.to_canonical_json_bytes() {
                    Ok(body_z) => Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            axum::http::header::CONTENT_TYPE,
                            "application/json; charset=utf-8",
                        )
                        .header(
                            axum::http::header::CONTENT_DISPOSITION,
                            "attachment; filename=\"s3nomi-rotation-kit.s3nomi-kit\"",
                        )
                        .body(Body::from(Bytes::from_owner(body_z)))
                        .unwrap(),
                    Err(_) => {
                        let payload = serde_json::json!({ "status": "invalid_kit_metadata" });
                        let body = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
                        Response::builder()
                            .status(StatusCode::UNPROCESSABLE_ENTITY)
                            .header(axum::http::header::CONTENT_TYPE, "application/json")
                            .body(Body::from(Bytes::from_owner(body)))
                            .unwrap()
                    }
                }
            }
            _ => {
                let p = pricing_copy(locale);
                let safe_app_rel = app_release.sanitized_for_render();
                let web_app_html = escape_html_zeroizing(&safe_app_rel.web_app_url);
                let old_ak_html = escape_html_zeroizing(&creds.old_access_key);
                let ak_html = escape_html_zeroizing(&creds.access_key);
                let sk_html = escape_html_zeroizing(&creds.secret_key);
                let bkt_raw = if creds.bucket.is_empty() {
                    "your-existing-bucket"
                } else {
                    &creds.bucket
                };
                let bkt_html = escape_html_zeroizing(bkt_raw);
                let ep_html = escape_html_zeroizing(&creds.endpoint_url);
                let tid_html = escape_html_zeroizing(&creds.tenant_id);
                let raw_cli = s3nomi_site::app::build_aws_cli_quickstart_zeroizing(
                    &creds.access_key,
                    &creds.secret_key,
                    &creds.endpoint_url,
                    bkt_raw,
                );
                let cli_html = escape_html_zeroizing(&raw_cli);

                let alert_html = format_backtick_html_escaped(&format_rotated_alert(
                    locale,
                    &creds.old_access_key,
                ));
                let app_note_html = format_backtick_html_escaped(&format_rotated_app_note(
                    locale,
                    &creds.tenant_id,
                    &creds.access_key,
                ));
                let unchanged_html = format_backtick_html_escaped(p.rotated_unchanged_note);
                let dl_href = escape_html_zeroizing(&format!(
                    "{}#platforms",
                    locale.localize_path("/download")
                ));
                let return_href = escape_html_zeroizing(&format!(
                    "{}#rotate-keys",
                    locale.localize_path("/pricing")
                ));

                let rot_kit = s3nomi_site::vault_kit::ParsedRecoveryKitV1 {
                    mode: s3nomi_site::vault_kit::KitMode::Rotate,
                    endpoint: creds.endpoint_url.clone(),
                    tenant: creds.tenant_id.clone(),
                    bucket: creds.bucket.clone(),
                    access_key: creds.access_key.clone(),
                    secret_key: creds.secret_key.as_str().to_owned(),
                    vault_key: None,
                    path_mode: s3nomi_site::vault_kit::ProfilePathMode::Siv,
                };
                let rot_kit_card_html = if let Ok(setup_token) = rot_kit.to_setup_token() {
                    let token_html = escape_html_zeroizing(setup_token.as_str());
                    let kit_h3_html = format_backtick_html_escaped(p.rotated_kit_h3);
                    let kit_body_html = format_backtick_html_escaped(p.rotated_kit_body);
                    let pre_aria_html = escape_html_zeroizing(p.rotated_kit_pre_aria);
                    Zeroizing::new(format!(
                        "<div class=\"creds-card\" id=\"rotate-vault-kit\">\
                             <h3>{kit_h3_html}</h3>\
                             <p class=\"fine\">{kit_body_html}</p>\
                             <pre tabindex=\"0\" aria-label=\"{}\" lang=\"en\" dir=\"ltr\"><code>{}</code></pre>\
                         </div>",
                        pre_aria_html.as_str(),
                        token_html.as_str(),
                    ))
                } else {
                    Zeroizing::new(String::new())
                };

                let inner = Zeroizing::new(format!(
                    "<h1>{}</h1>\
                     <p class=\"alert\" role=\"alert\">{alert_html}</p>\
                     <div class=\"creds-card\">\
                         <h2>{}</h2>\
                         <dl class=\"creds-grid\">\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">us-east-1</code></dd>\
                             <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                         </dl>\
                         <h3>{}</h3>\
                         <pre tabindex=\"0\" aria-label=\"{}\" lang=\"en\" dir=\"ltr\"><code>{}</code></pre>\
                     </div>\
                     {}\
                     <div class=\"creds-card\" id=\"app-quickstart\">\
                         <h2>{}</h2>\
                         <p class=\"alert\" role=\"note\">{app_note_html}</p>\
                         <p class=\"fine\">{unchanged_html}</p>\
                         <div class=\"cta-row\">\
                             <a class=\"btn btn-primary\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>\
                             <a class=\"btn btn-ghost\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>\
                         </div>\
                     </div>\
                     <details class=\"confirm-leave-gate\">\
                         <summary class=\"btn btn-ghost\">{}</summary>\
                         <div class=\"confirm-leave-body\">\
                             <p class=\"fine\">{}</p>\
                             <p><a class=\"btn btn-ghost\" href=\"{}\">{}</a></p>\
                         </div>\
                     </details>",
                    escape_html_zeroizing(p.rotated_h1).as_str(),
                    escape_html_zeroizing(p.rotated_card_h2).as_str(),
                    escape_html_zeroizing(p.rotated_new_ak_label).as_str(),
                    ak_html.as_str(),
                    escape_html_zeroizing(p.rotated_new_sk_label).as_str(),
                    sk_html.as_str(),
                    escape_html_zeroizing(p.rotated_old_ak_label).as_str(),
                    old_ak_html.as_str(),
                    escape_html_zeroizing(p.rotated_bucket_label).as_str(),
                    bkt_html.as_str(),
                    escape_html_zeroizing(p.rotated_endpoint_label).as_str(),
                    ep_html.as_str(),
                    escape_html_zeroizing(p.rotated_region_label).as_str(),
                    escape_html_zeroizing(p.rotated_tid_label).as_str(),
                    tid_html.as_str(),
                    escape_html_zeroizing(p.rotated_cli_h3).as_str(),
                    escape_html_zeroizing(p.rotated_cli_aria).as_str(),
                    cli_html.as_str(),
                    rot_kit_card_html.as_str(),
                    escape_html_zeroizing(p.rotated_app_h2).as_str(),
                    dl_href.as_str(),
                    escape_html_zeroizing(p.rotated_app_download_btn).as_str(),
                    web_app_html.as_str(),
                    escape_html_zeroizing(p.rotated_app_webvault_btn).as_str(),
                    escape_html_zeroizing(p.rotated_leave_summary).as_str(),
                    escape_html_zeroizing(p.rotated_leave_fine).as_str(),
                    return_href.as_str(),
                    escape_html_zeroizing(p.rotated_return_pricing_btn).as_str(),
                ));
                let full_page = build_standalone_welcome_page_for_locale_zeroizing(
                    locale,
                    p.rotated_page_title,
                    &inner,
                    legal,
                    true,
                    "/pricing",
                    None,
                );
                let mut r = Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .body(Body::from(Bytes::from_owner(full_page)))
                    .unwrap();
                r.extensions_mut().insert(StandaloneZeroJsHtml);
                r
            }
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    /// Handles `POST /account/rotate-key`: verifies same-origin CSRF, rate-limit + shared per-`AKIA`
    /// brute-force backoff, explicit revocation confirmation (`confirm_rotate`), and current
    /// `(access_key_id, secret_access_key)` against local `s3nomi`, scrubs any matching `results.jsonl`
    /// secret/recovery state (`3.9.3`), and reveals the replacement one-time secret (`html`, `env`, or `json`).
    pub(crate) async fn rotate_account_key(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let p_pre = pricing_copy(pre_loc);
        let pre_return_href = format!("{}#rotate-keys", pre_loc.localize_path("/pricing"));
        let prefers_json = prefers_json_response(req.headers());
        let is_json_body = match has_json_content_type(req.headers()) {
            Ok(v) => v,
            Err(()) => {
                return render_checkout_guard_error_for_locale(
                    pre_loc,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    None,
                    p_pre.guard_invalid_rotate_h1,
                    &format_backtick_html_escaped(p_pre.guard_dup_form_msg),
                    prefers_json,
                    &st.legal,
                    &pre_return_href,
                );
            }
        };

        let origin_ok = if is_json_body {
            verify_pair_or_json_rotate_origin(
                req.headers(),
                &st.stripe.site_url,
                &st.app_release.web_app_url,
                st.is_production(),
                true,
            )
        } else {
            verify_same_origin_post_ext(
                req.headers(),
                &st.stripe.site_url,
                st.is_production(),
                false,
            )
        };
        if !origin_ok {
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p_pre.guard_csrf_rotate_h1,
                &format_backtick_html_escaped(p_pre.guard_csrf_rotate_msg),
                prefers_json,
                &st.legal,
                &pre_return_href,
            );
        }

        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_account_mgmt_pre_body(&client_key) {
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p_pre.guard_rate_rotate_h1,
                &format_backtick_html_escaped(&format_guard_rate_rotate_pre_msg(
                    pre_loc, retry_secs,
                )),
                prefers_json,
                &st.legal,
                &pre_return_href,
            );
        }

        let (parts, raw_body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            raw_body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let (ak_norm, mut sk, confirmed, fmt_owned, return_page, req_loc) = if is_json_body {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(mut j) => {
                    let ak =
                        stripe::normalize_access_key_id(j["access_key_id"].as_str().unwrap_or(""));
                    let sk_z =
                        Zeroizing::new(j["secret_access_key"].as_str().unwrap_or("").to_owned());
                    let conf = j["confirm_rotate"].as_bool().unwrap_or_else(|| {
                        matches!(
                            j["confirm_rotate"].as_str().map(str::trim),
                            Some("1" | "true" | "on")
                        )
                    });
                    let fmt = j["format"]
                        .as_str()
                        .unwrap_or("json")
                        .trim()
                        .to_ascii_lowercase();
                    let ret = resolve_account_return_base_page(j["return_to"].as_str());
                    let loc =
                        resolve_locale_from_code_or_referer(j["lang"].as_str(), &parts.headers);
                    orders::zeroize_json_value(&mut j);
                    (ak, sk_z, conf, fmt, ret, loc)
                }
                Err(_) => (
                    String::new(),
                    Zeroizing::new(String::new()),
                    false,
                    "json".to_string(),
                    "/pricing",
                    pre_loc,
                ),
            }
        } else {
            let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
            let ak = parse_query_or_form_field_zeroizing(&form_str, "access_key_id")
                .map(|z| stripe::normalize_access_key_id(z.as_str()))
                .unwrap_or_default();
            let mut sk_z = parse_query_or_form_field_zeroizing(&form_str, "secret_access_key")
                .unwrap_or_else(|| Zeroizing::new(String::new()));
            let conf = parse_query_or_form_field_zeroizing(&form_str, "confirm_rotate")
                .is_some_and(|z| {
                    matches!(
                        z.as_str().trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "on"
                    )
                });
            let fmt = parse_query_or_form_field_zeroizing(&form_str, "format")
                .map(|z| z.as_str().trim().to_ascii_lowercase())
                .unwrap_or_default();
            let ret = resolve_account_return_base_page(
                parse_query_or_form_field_zeroizing(&form_str, "return_to")
                    .as_ref()
                    .map(|z| z.as_str()),
            );
            let loc = match parse_unique_locale_from_form(&form_str, &parts.headers) {
                Ok(l) => l,
                Err(_msg) => {
                    form_str.zeroize();
                    sk_z.zeroize();
                    let err_is_json = match fmt.as_str() {
                        "json" => true,
                        "html" | "env" | "download" | "kit" => false,
                        _ => prefers_json,
                    };
                    return render_checkout_guard_error_for_locale(
                        pre_loc,
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        None,
                        p_pre.guard_invalid_rotate_h1,
                        &format_backtick_html_escaped(p_pre.guard_dup_form_msg),
                        err_is_json,
                        &st.legal,
                        &pre_return_href,
                    );
                }
            };
            form_str.zeroize();
            (ak, sk_z, conf, fmt, ret, loc)
        };

        let p = pricing_copy(req_loc);
        let localized_return_page = req_loc.localize_path(return_page);
        let output_mode = match fmt_owned.as_str() {
            "json" => "json",
            "env" | "download" => "env",
            "kit" => "kit",
            "html" => "html",
            _ if prefers_json => "json",
            _ => "html",
        };
        let is_json_out = output_mode == "json";

        if !confirmed {
            sk.zeroize();
            let mut resp = if is_json_out {
                (
                    StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({ "status": "confirm_required" })),
                )
                    .into_response()
            } else {
                Redirect::to(&format!(
                    "{localized_return_page}?rotate_error=confirm_required#rotate-keys"
                ))
                .into_response()
            };
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }

        let ak_valid = stripe::is_valid_access_key_id(&ak_norm);
        let sk_valid = stripe::is_valid_secret_access_key(sk.as_str());
        if !ak_valid || !sk_valid {
            sk.zeroize();
            return reject_account_mgmt_invalid_credentials(
                req_loc,
                &st.rate_limiter,
                &client_key,
                ak_valid.then_some(&ak_norm),
                is_json_out,
                return_page,
                "rotate_error",
                "rotate-keys",
            );
        }

        let rotate_return_href = format!("{localized_return_page}#rotate-keys");

        if let Err(retry_secs) = st.rate_limiter.check_rotate_key_target(&ak_norm) {
            sk.zeroize();
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_rotate_h1,
                &format_backtick_html_escaped(&format_guard_rate_rotate_no_revoke_msg(
                    req_loc, retry_secs,
                )),
                is_json_out,
                &st.legal,
                &rotate_return_href,
            );
        }

        if st.rate_limiter.has_any_active_tenant_rotation_cooldown() {
            match authenticate_account_against_s3nomi(&st.admin, &ak_norm, sk.as_str(), false).await
            {
                BillingAuthOutcome::Valid { tenant_id, .. } => {
                    st.rate_limiter
                        .record_account_mgmt_valid_credentials(&client_key, &ak_norm);
                    let cooldown_retry = st
                        .rate_limiter
                        .check_key_rotation_cooldown(&ak_norm)
                        .err()
                        .max(tenant_id.as_deref().and_then(|tid| {
                            st.rate_limiter.check_tenant_rotation_cooldown(tid).err()
                        }));
                    if let Some(retry_secs) = cooldown_retry {
                        sk.zeroize();
                        return render_checkout_guard_error_for_locale(
                            req_loc,
                            StatusCode::TOO_MANY_REQUESTS,
                            "rate_limited",
                            Some(retry_secs),
                            p.guard_rate_rotate_h1,
                            &format_backtick_html_escaped(&format_guard_rate_rotate_no_revoke_msg(
                                req_loc, retry_secs,
                            )),
                            is_json_out,
                            &st.legal,
                            &rotate_return_href,
                        );
                    }
                }
                BillingAuthOutcome::InvalidCredentials => {
                    sk.zeroize();
                    return reject_account_mgmt_invalid_credentials(
                        req_loc,
                        &st.rate_limiter,
                        &client_key,
                        Some(&ak_norm),
                        is_json_out,
                        return_page,
                        "rotate_error",
                        "rotate-keys",
                    );
                }
                BillingAuthOutcome::AccountInactive => {
                    sk.zeroize();
                    let _ = st
                        .rate_limiter
                        .record_account_mgmt_invalid_credentials(&client_key, None);
                    let mut resp = if is_json_out {
                        (
                            StatusCode::FORBIDDEN,
                            axum::Json(serde_json::json!({ "status": "inactive_account" })),
                        )
                            .into_response()
                    } else {
                        Redirect::to(&format!(
                            "{localized_return_page}?rotate_error=inactive_account#rotate-keys"
                        ))
                        .into_response()
                    };
                    insert_no_store_no_referrer_headers(resp.headers_mut());
                    return resp;
                }
                BillingAuthOutcome::ServiceUnavailable(reason) => {
                    sk.zeroize();
                    let reference = error_ref();
                    tracing::error!(
                        error_ref = %reference,
                        "credential rotation pre-check unavailable (failing closed without revoking key): {reason}"
                    );
                    let mut resp = if is_json_out {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            axum::Json(serde_json::json!({
                                "status": "service_unavailable",
                                "ref": reference,
                            })),
                        )
                            .into_response()
                    } else {
                        Redirect::to(&format!(
                            "{localized_return_page}?rotate_error=unavailable&ref={reference}#rotate-keys"
                        ))
                        .into_response()
                    };
                    insert_no_store_no_referrer_headers(resp.headers_mut());
                    return resp;
                }
            }
        }

        let default_s3_endpoint = orders::resolve_default_public_s3_endpoint();
        let outcome =
            rotate_key_against_s3nomi(&st.admin, &ak_norm, sk.as_str(), &default_s3_endpoint).await;
        sk.zeroize();

        match outcome {
            KeyRotationOutcome::Rotated(creds) => {
                st.rate_limiter
                    .record_account_mgmt_valid_credentials(&client_key, &ak_norm);
                st.rate_limiter
                    .record_successful_key_rotation(&creds.tenant_id, &creds.access_key);
                let orders_path = st.stripe.orders_path.clone();
                let orders_path_scrub = orders_path.clone();
                let tid_scrub = creds.tenant_id.clone();
                let old_ak_scrub = creds.old_access_key.clone();
                let new_ak_scrub = creds.access_key.clone();
                if let Err(e) = orders::run_queue_blocking_io(&orders_path, move || {
                    orders::record_rotated_key_in_results(
                        &orders_path_scrub,
                        (!tid_scrub.is_empty()).then_some(tid_scrub.as_str()),
                        &old_ak_scrub,
                        &new_ak_scrub,
                    )
                    .map(|_| ())
                })
                .await
                {
                    tracing::error!(
                        "rotated credentials in s3nomi, but failed to scrub results.jsonl: {e}"
                    );
                }
                render_rotated_credentials_response_for_locale(
                    req_loc,
                    creds,
                    output_mode,
                    &st.legal,
                    &st.app_release,
                )
            }
            KeyRotationOutcome::RateLimited { retry_after_secs } => {
                render_checkout_guard_error_for_locale(
                    req_loc,
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    Some(retry_after_secs),
                    p.guard_rate_rotate_h1,
                    &format_backtick_html_escaped(&format_guard_rate_rotate_no_revoke_msg(
                        req_loc,
                        retry_after_secs,
                    )),
                    is_json_out,
                    &st.legal,
                    &rotate_return_href,
                )
            }
            KeyRotationOutcome::InvalidCredentials => reject_account_mgmt_invalid_credentials(
                req_loc,
                &st.rate_limiter,
                &client_key,
                Some(&ak_norm),
                is_json_out,
                return_page,
                "rotate_error",
                "rotate-keys",
            ),
            KeyRotationOutcome::AccountInactive => {
                let _ = st
                    .rate_limiter
                    .record_account_mgmt_invalid_credentials(&client_key, None);
                let mut resp = if is_json_out {
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({ "status": "inactive_account" })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return_page}?rotate_error=inactive_account#rotate-keys"
                    ))
                    .into_response()
                };
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
            KeyRotationOutcome::UnsupportedByGateway(reason)
            | KeyRotationOutcome::ServiceUnavailable(reason) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "credential rotation unavailable (failing closed without revoking key): {reason}"
                );
                let mut resp = if is_json_out {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "status": "service_unavailable",
                            "ref": reference,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return_page}?rotate_error=unavailable&ref={reference}#rotate-keys"
                    ))
                    .into_response()
                };
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
        }
    }

    fn render_account_status_meter_row_html_for_locale(
        locale: SiteLocale,
        id_slug: &str,
        label: &str,
        used: Option<i64>,
        max: i64,
        meter_kind: &'static str,
        fallback_note: &str,
    ) -> String {
        let lbl_esc = escape_html_zeroizing(label);
        let fallback_esc = escape_html_zeroizing(fallback_note);
        match used {
            Some(u) => {
                let (min_v, max_v, val_v, high_v) = meter_bounds(u, max);
                let force_mib = max > 0 && max < 1_073_741_824;
                let used_str = format_iec_amount(u, force_mib);
                let max_str = format_iec_amount(max, force_mib);
                let readout =
                    format_meter_readout_localized(locale, &used_str, &max_str, meter_kind);
                let readout_esc = escape_html_zeroizing(&readout);
                format!(
                    "<dt id=\"status-meter-lbl-{id_slug}\">{}</dt>\
                     <dd><div class=\"status-meter-wrap\">\
                     <meter id=\"status-meter-{id_slug}\" class=\"status-meter\" min=\"{min_v}\" max=\"{max_v}\" low=\"0\" high=\"{high_v}\" optimum=\"0\" value=\"{val_v}\" aria-label=\"{}: {}\"></meter>\
                     <span class=\"meter-readout\">{}</span>\
                     </div></dd>",
                    lbl_esc.as_str(),
                    lbl_esc.as_str(),
                    readout_esc.as_str(),
                    readout_esc.as_str(),
                )
            }
            None => format!(
                "<dt id=\"status-meter-lbl-{id_slug}\">{}</dt><dd><span>{}</span></dd>",
                lbl_esc.as_str(),
                fallback_esc.as_str(),
            ),
        }
    }

    fn render_account_status_response_for_locale(
        locale: SiteLocale,
        snapshot: &AccountStatusSnapshot,
        output_mode: &str,
        return_page: &str,
        legal: &LegalConfig,
    ) -> Response {
        let mut resp = if output_mode == "json" {
            let notices_json: Vec<serde_json::Value> = snapshot
                .notices
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "notice_id": n.notice_id,
                        "created_at_ms": n.created_at_ms,
                        "created_at_utc": n.created_at_utc,
                        "kind": n.kind,
                        "share_id": n.share_id,
                        "bucket": n.bucket,
                        "reason_code": n.reason_code,
                        "restore_eligible_after_ms": n.restore_eligible_after_ms,
                        "restore_eligible_after_utc": n.restore_eligible_after_utc,
                        "acknowledged": n.acknowledged,
                    })
                })
                .collect();
            let payload = serde_json::json!({
                "status": "ok",
                "tenant_id": snapshot.tenant_id,
                "access_key": snapshot.access_key,
                "bucket": snapshot.bucket,
                "is_active": snapshot.is_active,
                "deactivation_reason": snapshot.deactivation_reason,
                "subscription_expires_at_ms": snapshot.subscription_expires_at_ms,
                "subscription_expires_at_utc": snapshot.subscription_expires_at_utc,
                "next_monthly_reset_at_ms": snapshot.next_monthly_reset_at_ms,
                "next_monthly_reset_at_utc": snapshot.next_monthly_reset_at_utc,
                "monthly_quota_bytes": snapshot.monthly_quota_bytes,
                "yearly_quota_bytes": snapshot.yearly_quota_bytes,
                "monthly_used_bytes": snapshot.monthly_used_bytes,
                "yearly_used_bytes": snapshot.yearly_used_bytes,
                "total_uploaded_bytes": snapshot.total_uploaded_bytes,
                "max_bandwidth_bytes": snapshot.max_bandwidth_bytes,
                "total_egress_bytes": snapshot.total_egress_bytes,
                "max_egress_bytes": snapshot.max_egress_bytes,
                "manifest_rescue_bytes_used": snapshot.manifest_rescue_bytes_used,
                "manifest_rescue_reserve_bytes": snapshot.manifest_rescue_reserve_bytes,
                "notices": notices_json,
            });
            let body = Zeroizing::new(serde_json::to_vec(&payload).unwrap_or_default());
            Response::builder()
                .status(StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(Bytes::from_owner(body)))
                .unwrap()
        } else {
            let p = pricing_copy(locale);
            let canonical_reason = snapshot
                .deactivation_reason
                .as_deref()
                .and_then(canonicalize_deactivation_reason);
            let status_label_esc = escape_html_zeroizing(account_status_state_label(
                locale,
                snapshot.is_active,
                canonical_reason.as_deref(),
            ));
            let ak_esc = escape_html_zeroizing(&snapshot.access_key);
            let tid_row = if snapshot.tenant_id.is_empty() {
                String::new()
            } else {
                let tid_esc = escape_html_zeroizing(&snapshot.tenant_id);
                let tid_lbl = escape_html_zeroizing(p.status_field_tid);
                format!(
                    "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                    tid_lbl.as_str(),
                    tid_esc.as_str()
                )
            };
            let bkt_row = match snapshot.bucket.as_deref() {
                Some(b) => {
                    let b_esc = escape_html_zeroizing(b);
                    let b_lbl = escape_html_zeroizing(p.status_field_bucket);
                    format!(
                        "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                        b_lbl.as_str(),
                        b_esc.as_str()
                    )
                }
                None => String::new(),
            };
            let expires_esc = escape_html_zeroizing(
                snapshot
                    .subscription_expires_at_utc
                    .as_deref()
                    .unwrap_or(p.status_not_reported),
            );
            let reset_esc = escape_html_zeroizing(
                snapshot
                    .next_monthly_reset_at_utc
                    .as_deref()
                    .unwrap_or(p.status_not_reported),
            );

            let safe_legal = legal.sanitized_for_render();
            let contact_esc = escape_html_zeroizing(&safe_legal.contact_email);
            let rescue_html = if snapshot.is_active {
                String::new()
            } else if is_lapsed_natural_expiry(snapshot) {
                let bkt_raw = snapshot.bucket.as_deref().unwrap_or("YOUR_BUCKET");
                let bkt_cmd_esc = escape_html_zeroizing(bkt_raw);
                let dl_setup_href =
                    escape_html_zeroizing(&format!("{}#setup", locale.localize_path("/download")));
                let docs_sources_href =
                    escape_html_zeroizing(&format!("{}#sources", locale.localize_path("/docs")));
                format!(
                    "<div class=\"creds-card status-rescue-card\" role=\"region\" aria-label=\"{}\">\
                         <h2>{}</h2>\
                         <p>{}</p>\
                         <pre tabindex=\"0\" aria-label=\"{}\" lang=\"en\" dir=\"ltr\"><code>printf 'x-api-key: %s:%s\\n' \"$AWS_ACCESS_KEY_ID\" \"$AWS_SECRET_ACCESS_KEY\" | \\\n  curl -fsS -H @- 'https://s3.s3nomi.net/_s3nomi/manifest/{}' &gt; s3nomi-manifest.json</code></pre>\
                         <p class=\"fine\">{}<a href=\"{}\">{}</a>{}<a href=\"{}\">{}</a>{}</p>\
                     </div>",
                    escape_html_zeroizing(p.rescue_region_aria).as_str(),
                    format_backtick_html_escaped(p.rescue_h3),
                    format_backtick_html_escaped(p.rescue_body),
                    escape_html_zeroizing(p.rescue_cmd_aria).as_str(),
                    bkt_cmd_esc.as_str(),
                    format_backtick_html_escaped(p.rescue_fine_before),
                    dl_setup_href.as_str(),
                    escape_html_zeroizing(p.rescue_fine_app_link).as_str(),
                    format_backtick_html_escaped(p.rescue_fine_mid),
                    docs_sources_href.as_str(),
                    escape_html_zeroizing(p.rescue_fine_docs_link).as_str(),
                    format_backtick_html_escaped(p.rescue_fine_after),
                )
            } else if canonical_reason.as_deref() == Some("PaymentRevoked") {
                format!(
                    "<p class=\"alert\" role=\"alert\">{}<a href=\"mailto:{}\">{}</a>{}</p>",
                    format_backtick_html_escaped(p.inactive_payment_revoked_before_email),
                    contact_esc.as_str(),
                    contact_esc.as_str(),
                    format_backtick_html_escaped(p.inactive_payment_revoked_after_email),
                )
            } else if canonical_reason.as_deref() == Some("SuspendedAbuse") {
                format!(
                    "<p class=\"alert\" role=\"alert\">{}</p>",
                    format_backtick_html_escaped(p.inactive_suspended_abuse)
                )
            } else {
                format!(
                    "<p class=\"alert\" role=\"alert\">{}</p>",
                    format_backtick_html_escaped(p.inactive_generic)
                )
            };

            let ingress_cap = snapshot
                .max_bandwidth_bytes
                .or_else(|| snapshot.yearly_quota_bytes.checked_mul(3))
                .unwrap_or(0);
            let egress_cap = snapshot
                .max_egress_bytes
                .or_else(|| snapshot.yearly_quota_bytes.checked_mul(10))
                .unwrap_or(0);
            let meters_html = format!(
                "{}{}{}{}{}",
                render_account_status_meter_row_html_for_locale(
                    locale,
                    "monthly",
                    p.meter_label_monthly,
                    snapshot.monthly_used_bytes,
                    snapshot.monthly_quota_bytes,
                    "monthly",
                    &format_meter_fallback_localized(
                        locale,
                        &format_iec_amount(snapshot.monthly_quota_bytes, false),
                        "monthly",
                    ),
                ),
                render_account_status_meter_row_html_for_locale(
                    locale,
                    "annual",
                    p.meter_label_annual,
                    snapshot.yearly_used_bytes,
                    snapshot.yearly_quota_bytes,
                    "annual",
                    &format_meter_fallback_localized(
                        locale,
                        &format_iec_amount(snapshot.yearly_quota_bytes, false),
                        "annual",
                    ),
                ),
                render_account_status_meter_row_html_for_locale(
                    locale,
                    "ingress",
                    p.meter_label_ingress,
                    snapshot.total_uploaded_bytes,
                    ingress_cap,
                    "ingress",
                    &format_meter_fallback_localized(
                        locale,
                        &format_iec_amount(ingress_cap, false),
                        "ingress",
                    ),
                ),
                render_account_status_meter_row_html_for_locale(
                    locale,
                    "egress",
                    p.meter_label_egress,
                    snapshot.total_egress_bytes,
                    egress_cap,
                    "egress",
                    &format_meter_fallback_localized(
                        locale,
                        &format_iec_amount(egress_cap, false),
                        "egress",
                    ),
                ),
                render_account_status_meter_row_html_for_locale(
                    locale,
                    "rescue",
                    p.meter_label_rescue,
                    snapshot.manifest_rescue_bytes_used,
                    snapshot.manifest_rescue_reserve_bytes,
                    "rescue",
                    &format_meter_fallback_localized(
                        locale,
                        &format_iec_amount(snapshot.manifest_rescue_reserve_bytes, true),
                        "rescue",
                    ),
                ),
            );

            let total_notices = snapshot.notices.len();
            let unread_notices = snapshot.notices.iter().filter(|n| !n.acknowledged).count();
            let notices_heading_esc = escape_html_zeroizing(&format_notices_heading(
                locale,
                unread_notices,
                total_notices,
            ));
            let terms_dmca_href =
                escape_html_zeroizing(&format!("{}#dmca", locale.localize_path("/terms")));
            let notices_html = if snapshot.notices.is_empty() {
                format!(
                    "<p class=\"fine\">{}</p>",
                    escape_html_zeroizing(p.notices_empty).as_str()
                )
            } else {
                let mut items = String::from("<ul class=\"faq\">");
                for n in &snapshot.notices {
                    let kind_esc = escape_html_zeroizing(&n.kind);
                    let ack_label = escape_html_zeroizing(if n.acknowledged {
                        p.notice_ack
                    } else {
                        p.notice_unread
                    });
                    let nid_row = if n.notice_id.is_empty() {
                        String::new()
                    } else {
                        let nid_esc = escape_html_zeroizing(&n.notice_id);
                        format!(
                            "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                            escape_html_zeroizing(p.notice_id_label).as_str(),
                            nid_esc.as_str()
                        )
                    };
                    let created_fallback = format!("{} ms", n.created_at_ms);
                    let created_esc = escape_html_zeroizing(
                        n.created_at_utc.as_deref().unwrap_or(&created_fallback),
                    );
                    let bkt_n_row = match n.bucket.as_deref() {
                        Some(b) => {
                            let b_esc = escape_html_zeroizing(b);
                            format!(
                                "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                                escape_html_zeroizing(p.notice_bucket_label).as_str(),
                                b_esc.as_str()
                            )
                        }
                        None => String::new(),
                    };
                    let share_row = match n.share_id.as_deref() {
                        Some(s) => {
                            let s_esc = escape_html_zeroizing(s);
                            format!(
                                "<dt>{}</dt><dd><code dir=\"ltr\">/s/{}</code></dd>",
                                escape_html_zeroizing(p.notice_share_label).as_str(),
                                s_esc.as_str()
                            )
                        }
                        None => String::new(),
                    };
                    let reason_row = match n.reason_code.as_deref() {
                        Some(rc) => {
                            let rc_esc = escape_html_zeroizing(rc);
                            format!(
                                "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                                escape_html_zeroizing(p.notice_reason_label).as_str(),
                                rc_esc.as_str()
                            )
                        }
                        None => String::new(),
                    };
                    let restore_row = match n.restore_eligible_after_ms {
                        Some(ms) => {
                            let fallback = format!("{ms} ms");
                            let r_esc = escape_html_zeroizing(
                                n.restore_eligible_after_utc.as_deref().unwrap_or(&fallback),
                            );
                            format!(
                                "<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>",
                                escape_html_zeroizing(p.notice_restore_label).as_str(),
                                r_esc.as_str()
                            )
                        }
                        None => String::new(),
                    };
                    let dmca_warn = if is_dmca_notice(n) {
                        format!(
                            "<p class=\"alert\" role=\"alert\">{}<a href=\"{}\">{}</a>{}</p>",
                            format_backtick_html_escaped(p.dmca_opsec_before_link),
                            terms_dmca_href.as_str(),
                            escape_html_zeroizing(p.dmca_opsec_link).as_str(),
                            escape_html_zeroizing(p.dmca_opsec_after_link).as_str(),
                        )
                    } else {
                        String::new()
                    };
                    items.push_str(&format!(
                        "<li class=\"card status-notice-card\">\
                             <p><strong>{}</strong> — <code>{}</code></p>\
                             <dl class=\"creds-grid\">{nid_row}<dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>{bkt_n_row}{share_row}{reason_row}{restore_row}</dl>\
                             {dmca_warn}\
                         </li>",
                        kind_esc.as_str(),
                        ack_label.as_str(),
                        escape_html_zeroizing(p.notice_issued_label).as_str(),
                        created_esc.as_str(),
                    ));
                }
                items.push_str("</ul>");
                items
            };

            let return_href_esc = escape_html_zeroizing(&format!(
                "{}#account-status",
                locale.localize_path(return_page)
            ));
            let inner = format!(
                "<h1>{}</h1>\
                 <div class=\"creds-card\">\
                     <h2>{}</h2>\
                     <dl class=\"creds-grid\">\
                         <dt>{}</dt><dd><strong>{}</strong></dd>\
                         <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                         {tid_row}{bkt_row}\
                         <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                         <dt>{}</dt><dd><code dir=\"ltr\">{}</code></dd>\
                     </dl>\
                 </div>\
                 {rescue_html}\
                 <div class=\"creds-card\">\
                     <h2>{}</h2>\
                     <dl class=\"creds-grid\">{meters_html}</dl>\
                 </div>\
                 <div class=\"creds-card\" id=\"account-notices\">\
                     <h2>{}</h2>\
                     {notices_html}\
                 </div>\
                 <p><a class=\"btn btn-primary\" href=\"{}\">{}</a></p>",
                escape_html_zeroizing(p.status_page_h1).as_str(),
                escape_html_zeroizing(p.status_summary_h3).as_str(),
                escape_html_zeroizing(p.status_field_status).as_str(),
                status_label_esc.as_str(),
                escape_html_zeroizing(p.status_field_ak).as_str(),
                ak_esc.as_str(),
                escape_html_zeroizing(p.status_field_expires).as_str(),
                expires_esc.as_str(),
                escape_html_zeroizing(p.status_field_reset).as_str(),
                reset_esc.as_str(),
                escape_html_zeroizing(p.status_meters_h3).as_str(),
                notices_heading_esc.as_str(),
                return_href_esc.as_str(),
                escape_html_zeroizing(p.status_return_btn).as_str(),
            );
            let full_page = build_standalone_welcome_page_for_locale_zeroizing(
                locale,
                p.status_page_title,
                &inner,
                legal,
                false,
                return_page,
                None,
            );
            let mut r = Response::builder()
                .status(StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                .body(Body::from(Bytes::from_owner(full_page)))
                .unwrap();
            r.extensions_mut().insert(StandaloneZeroJsHtml);
            r
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    /// Handles `POST /account/status`: verifies same-origin CSRF, `account_mgmt` rate-limit +
    /// shared per-`AKIA` brute-force backoff, and `(access_key_id, secret_access_key)` via local
    /// `s3nomi` `validate_key` (`allow_inactive: true`), returning non-secret live account status,
    /// quota/bandwidth meters, `LapsedNaturalExpiry` 64 MiB manifest rescue instructions, and
    /// statutory/DMCA notices (`6.15.2`).
    pub(crate) async fn account_status(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let is_json_body = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("application/json");
        let prefers_json = prefers_json_response(req.headers());
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let p_pre = pricing_copy(pre_loc);
        let pre_return_href = format!("{}#account-status", pre_loc.localize_path("/pricing"));

        if !verify_same_origin_post_ext(
            req.headers(),
            &st.stripe.site_url,
            st.is_production(),
            true,
        ) {
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                None,
                p_pre.guard_csrf_status_h1,
                &format_backtick_html_escaped(p_pre.guard_csrf_status_msg),
                prefers_json,
                &st.legal,
                &pre_return_href,
            );
        }

        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_account_mgmt_pre_body(&client_key) {
            return render_checkout_guard_error_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p_pre.guard_rate_status_h1,
                &format_backtick_html_escaped(&format_guard_rate_billing_pre_msg(
                    pre_loc, retry_secs,
                )),
                prefers_json,
                &st.legal,
                &pre_return_href,
            );
        }

        let (parts, raw_body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            raw_body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let (ak_norm, mut sk, fmt_owned, return_page, req_loc, has_dup_hpp) = if is_json_body {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(mut j) => {
                    let ak =
                        stripe::normalize_access_key_id(j["access_key_id"].as_str().unwrap_or(""));
                    let sk_z =
                        Zeroizing::new(j["secret_access_key"].as_str().unwrap_or("").to_owned());
                    let fmt = j["format"]
                        .as_str()
                        .unwrap_or("json")
                        .trim()
                        .to_ascii_lowercase();
                    let ret = resolve_account_return_base_page(j["return_to"].as_str());
                    let loc =
                        resolve_locale_from_code_or_referer(j["lang"].as_str(), &parts.headers);
                    orders::zeroize_json_value(&mut j);
                    (ak, sk_z, fmt, ret, loc, false)
                }
                Err(_) => (
                    String::new(),
                    Zeroizing::new(String::new()),
                    "json".to_string(),
                    "/pricing",
                    pre_loc,
                    false,
                ),
            }
        } else {
            let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
            let ak_res = parse_unique_form_field_zeroizing(&form_str, "access_key_id");
            let sk_res = parse_unique_form_field_zeroizing(&form_str, "secret_access_key");
            let fmt_res = parse_unique_form_field_zeroizing(&form_str, "format");
            let ret_res = parse_unique_form_field_zeroizing(&form_str, "return_to");
            let lang_res = parse_unique_form_field_zeroizing(&form_str, "lang");
            form_str.zeroize();

            let ret = resolve_account_return_base_page(
                ret_res
                    .as_ref()
                    .ok()
                    .and_then(|o| o.as_ref())
                    .map(|z| z.as_str()),
            );
            let fmt = fmt_res
                .as_ref()
                .ok()
                .and_then(|o| o.as_ref())
                .map(|z| z.as_str().trim().to_ascii_lowercase())
                .unwrap_or_default();
            let loc = resolve_locale_from_code_or_referer(
                lang_res
                    .as_ref()
                    .ok()
                    .and_then(|o| o.as_ref())
                    .map(|z| z.as_str()),
                &parts.headers,
            );

            match (ak_res, sk_res, fmt_res, ret_res, lang_res) {
                (Ok(ak_opt), Ok(sk_opt), Ok(_), Ok(_), Ok(_)) => (
                    ak_opt
                        .map(|z| stripe::normalize_access_key_id(z.as_str()))
                        .unwrap_or_default(),
                    sk_opt.unwrap_or_else(|| Zeroizing::new(String::new())),
                    fmt,
                    ret,
                    loc,
                    false,
                ),
                _ => (
                    String::new(),
                    Zeroizing::new(String::new()),
                    fmt,
                    ret,
                    loc,
                    true,
                ),
            }
        };

        let p = pricing_copy(req_loc);
        let localized_return_page = req_loc.localize_path(return_page);
        let output_mode = match fmt_owned.as_str() {
            "json" => "json",
            "html" => "html",
            _ if prefers_json => "json",
            _ => "html",
        };
        let is_json_out = output_mode == "json";
        let status_return_href = format!("{localized_return_page}#account-status");

        if has_dup_hpp {
            sk.zeroize();
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                None,
                p.guard_invalid_status_h1,
                &format_backtick_html_escaped(p.guard_dup_status_msg),
                is_json_out,
                &st.legal,
                &status_return_href,
            );
        }

        let ak_valid = stripe::is_valid_access_key_id(&ak_norm);
        let sk_valid = stripe::is_valid_secret_access_key(sk.as_str());
        if !ak_valid || !sk_valid {
            sk.zeroize();
            return reject_account_mgmt_invalid_credentials(
                req_loc,
                &st.rate_limiter,
                &client_key,
                ak_valid.then_some(&ak_norm),
                is_json_out,
                return_page,
                "status_error",
                "account-status",
            );
        }

        if let Err(retry_secs) = st.rate_limiter.check_account_status_target(&ak_norm) {
            sk.zeroize();
            return render_checkout_guard_error_for_locale(
                req_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                p.guard_rate_status_h1,
                &format_backtick_html_escaped(&format_guard_rate_status_target_msg(
                    req_loc, retry_secs,
                )),
                is_json_out,
                &st.legal,
                &status_return_href,
            );
        }

        let outcome = fetch_account_status_from_s3nomi(&st.admin, &ak_norm, sk.as_str()).await;
        sk.zeroize();

        match outcome {
            AccountStatusOutcome::Ok(snapshot) => {
                st.rate_limiter
                    .record_account_mgmt_valid_credentials(&client_key, &ak_norm);
                render_account_status_response_for_locale(
                    req_loc,
                    &snapshot,
                    output_mode,
                    return_page,
                    &st.legal,
                )
            }
            AccountStatusOutcome::RateLimited { retry_after_secs } => {
                let mut resp = if is_json_out {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(serde_json::json!({
                            "status": "rate_limited",
                            "retry_after_secs": retry_after_secs,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return_page}?status_error=rate_limited#account-status"
                    ))
                    .into_response()
                };
                if let Ok(hv) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                    resp.headers_mut()
                        .insert(axum::http::header::RETRY_AFTER, hv);
                }
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
            AccountStatusOutcome::InvalidCredentials => reject_account_mgmt_invalid_credentials(
                req_loc,
                &st.rate_limiter,
                &client_key,
                Some(&ak_norm),
                is_json_out,
                return_page,
                "status_error",
                "account-status",
            ),
            AccountStatusOutcome::ServiceUnavailable(reason) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "account status lookup unavailable (failing closed): {reason}"
                );
                let mut resp = if is_json_out {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({
                            "status": "service_unavailable",
                            "ref": reference,
                        })),
                    )
                        .into_response()
                } else {
                    Redirect::to(&format!(
                        "{localized_return_page}?status_error=unavailable&ref={reference}#account-status"
                    ))
                    .into_response()
                };
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_claim_error_response_ext_for_locale(
        locale: SiteLocale,
        status_code: StatusCode,
        json_status: &'static str,
        retry_after_secs: Option<u64>,
        return_sid: Option<&str>,
        heading: &str,
        message_html: &str,
        output_mode: &str,
        legal: &LegalConfig,
    ) -> Response {
        let mut resp = if output_mode == "json" {
            let payload = match retry_after_secs {
                Some(secs) => serde_json::json!({
                    "status": json_status,
                    "retry_after_secs": secs,
                }),
                None => serde_json::json!({ "status": json_status }),
            };
            (status_code, axum::Json(payload)).into_response()
        } else {
            let w = welcome_copy(locale);
            let c = chrome_copy(locale);
            let h_esc = escape_html_zeroizing(heading);
            let welcome_path = escape_html_zeroizing(&locale.localize_path("/welcome"));
            let return_lbl = escape_html_zeroizing(w.return_welcome_btn);
            let home_href = escape_html_zeroizing(&locale.localize_path("/"));
            let home_lbl = escape_html_zeroizing(c.back_to_home);
            let return_btn = return_sid
                .filter(|s| orders::is_valid_checkout_session_id(s))
                .map(|s| {
                    let s_esc = escape_html_zeroizing(s);
                    format!(
                        "<a class=\"btn btn-primary\" href=\"{}?session_id={}\">{}</a> ",
                        welcome_path.as_str(),
                        s_esc.as_str(),
                        return_lbl.as_str(),
                    )
                })
                .unwrap_or_default();
            let inner = format!(
                "<h1>{}</h1>\
                 <p class=\"alert\" role=\"alert\">{message_html}</p>\
                 <p>{return_btn}<a class=\"btn btn-ghost\" href=\"{}\">{}</a></p>",
                h_esc.as_str(),
                home_href.as_str(),
                home_lbl.as_str(),
            );
            let switcher_q = return_sid
                .filter(|s| orders::is_valid_checkout_session_id(s))
                .map(|s| format!("session_id={s}"));
            let page = build_standalone_welcome_page_for_locale_zeroizing(
                locale,
                w.claim_err_page_title,
                &inner,
                legal,
                false,
                "/welcome",
                switcher_q.as_deref(),
            );
            let mut r = (status_code, Html(page.as_str().to_owned())).into_response();
            r.extensions_mut().insert(StandaloneZeroJsHtml);
            r
        };
        if let Some(secs) = retry_after_secs
            && let Ok(hv) = HeaderValue::from_str(&secs.max(1).to_string())
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, hv);
        }
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn render_claim_error_response_for_locale(
        locale: SiteLocale,
        status_code: StatusCode,
        json_status: &'static str,
        heading: &str,
        message_html: &str,
        output_mode: &str,
        legal: &LegalConfig,
    ) -> Response {
        render_claim_error_response_ext_for_locale(
            locale,
            status_code,
            json_status,
            None,
            None,
            heading,
            message_html,
            output_mode,
            legal,
        )
    }

    pub(crate) async fn claim_welcome_secret(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_CHECKOUT_FORM_BYTES) {
            let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
            insert_no_store_no_referrer_headers(resp.headers_mut());
            return resp;
        }
        let is_json_body = req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("application/json");
        let prefers_json = prefers_json_response(req.headers());
        let pre_output_mode = if prefers_json { "json" } else { "html" };
        let pre_loc = resolve_locale_from_referer_header(req.headers());
        let w_pre = welcome_copy(pre_loc);

        if !verify_same_origin_post_ext(
            req.headers(),
            &st.stripe.site_url,
            st.is_production(),
            true,
        ) {
            return render_claim_error_response_for_locale(
                pre_loc,
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                w_pre.claim_err_csrf_rejected_h1,
                &escape_html_zeroizing(w_pre.claim_err_csrf_rejected_msg),
                pre_output_mode,
                &st.legal,
            );
        }

        let client_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_claim_secret(&client_key) {
            return render_claim_error_response_ext_for_locale(
                pre_loc,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                Some(retry_secs),
                None,
                w_pre.claim_err_rate_limited_h1,
                &escape_html_zeroizing(&format_claim_err_zerojs_rate_limited(pre_loc, retry_secs)),
                pre_output_mode,
                &st.legal,
            );
        }

        let (parts, raw_body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            raw_body,
            MAX_CHECKOUT_FORM_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                let mut resp = code.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
        };

        let (sid_owned, fmt_owned, req_loc) = if is_json_body {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(mut j) => {
                    let s = j["session_id"].as_str().unwrap_or("").trim().to_string();
                    let f = j["format"]
                        .as_str()
                        .unwrap_or("json")
                        .trim()
                        .to_ascii_lowercase();
                    let loc =
                        resolve_locale_from_code_or_referer(j["lang"].as_str(), &parts.headers);
                    orders::zeroize_json_value(&mut j);
                    (s, f, loc)
                }
                Err(_) => (String::new(), "json".to_string(), pre_loc),
            }
        } else {
            let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
            let s = parse_query_or_form_field_zeroizing(&form_str, "session_id")
                .map(|z| z.as_str().trim().to_string())
                .unwrap_or_default();
            let f = parse_query_or_form_field_zeroizing(&form_str, "format")
                .map(|z| z.as_str().trim().to_ascii_lowercase())
                .unwrap_or_default();
            let loc = match parse_unique_locale_from_form(&form_str, &parts.headers) {
                Ok(l) => l,
                Err(_msg) => {
                    form_str.zeroize();
                    let err_output_mode = match f.as_str() {
                        "json" => "json",
                        "env" | "download" => "env",
                        "kit" => "kit",
                        "html" => "html",
                        _ if prefers_json => "json",
                        _ => "html",
                    };
                    let return_sid = (!s.is_empty()).then_some(s.as_str());
                    return render_claim_error_response_ext_for_locale(
                        pre_loc,
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        None,
                        return_sid,
                        w_pre.claim_err_invalid_req_h1,
                        &format_backtick_html_escaped(w_pre.claim_err_dup_form_msg),
                        err_output_mode,
                        &st.legal,
                    );
                }
            };
            form_str.zeroize();
            (s, f, loc)
        };

        let w = welcome_copy(req_loc);
        let output_mode = match fmt_owned.as_str() {
            "json" => "json",
            "env" | "download" => "env",
            "kit" => "kit",
            "html" => "html",
            _ if prefers_json => "json",
            _ => "html",
        };

        let sid = sid_owned.trim();
        if sid.is_empty() {
            return render_claim_error_response_for_locale(
                req_loc,
                StatusCode::BAD_REQUEST,
                "missing_session_id",
                w.claim_err_missing_sid_h1,
                &format_backtick_html_escaped(w.claim_err_missing_sid_msg),
                output_mode,
                &st.legal,
            );
        }
        if !orders::is_valid_checkout_session_id(sid) {
            return render_claim_error_response_for_locale(
                req_loc,
                StatusCode::BAD_REQUEST,
                "invalid_session_id",
                w.claim_err_invalid_sid_h1,
                &format_backtick_html_escaped(w.claim_err_invalid_sid_msg),
                output_mode,
                &st.legal,
            );
        }

        let sid_esc = escape_html_zeroizing(sid);
        let welcome_href = format!(
            "{}?session_id={}",
            req_loc.localize_path("/welcome"),
            sid_esc.as_str()
        );
        let welcome_href_esc = escape_html_zeroizing(&welcome_href);

        let orders_path = st.stripe.orders_path.clone();
        let orders_path_claim = orders_path.clone();
        let sid_for_claim = sid.to_owned();
        let allow_admin = st.admin.can_talk_to_local_admin();
        let claim_attempt = match orders::run_queue_blocking_io(&orders_path, move || {
            Ok(orders::attempt_claim_provisioned_secret(
                &orders_path_claim,
                &sid_for_claim,
                allow_admin,
            ))
        })
        .await
        {
            Ok(res) => res,
            Err(e) => SecretClaimAttempt::StorageError(e.to_string()),
        };

        match claim_attempt {
            SecretClaimAttempt::Claimed(creds) => render_claimed_credentials_response_for_locale(
                req_loc,
                creds,
                output_mode,
                &st.legal,
                &st.app_release,
            ),
            SecretClaimAttempt::NeedsAdminRecovery {
                metadata,
                payment_ref,
            } => {
                match recover_unclaimed_secret_from_s3nomi(&st.admin, &metadata, &payment_ref).await
                {
                    Ok(mut secret_key) => {
                        let orders_path = st.stripe.orders_path.clone();
                        let orders_path_fin = orders_path.clone();
                        let sid_fin = sid.to_owned();
                        let fin_res = orders::run_queue_blocking_io(&orders_path, move || {
                            orders::finalize_admin_secret_claim(&orders_path_fin, &sid_fin)
                        })
                        .await;
                        match fin_res {
                            Ok(true) => render_claimed_credentials_response_for_locale(
                                req_loc,
                                ClaimedCredentials {
                                    metadata: ProvisionedOrderMetadata {
                                        secret_claimable: false,
                                        secret_key_burned: true,
                                        secret_key_claimed: true,
                                        ..metadata
                                    },
                                    secret_key,
                                },
                                output_mode,
                                &st.legal,
                                &st.app_release,
                            ),
                            Ok(false) => {
                                secret_key.zeroize();
                                render_claim_error_response_ext_for_locale(
                                    req_loc,
                                    StatusCode::GONE,
                                    "already_claimed",
                                    None,
                                    Some(sid),
                                    w.claim_err_already_claimed_h1,
                                    &format_backtick_html_escaped(w.claim_err_already_claimed_msg),
                                    output_mode,
                                    &st.legal,
                                )
                            }
                            Err(e) => {
                                secret_key.zeroize();
                                let reference = error_ref();
                                tracing::error!(
                                    error_ref = %reference,
                                    "failed to persist finalized secret claim (failing closed): {e}"
                                );
                                render_claim_error_response_ext_for_locale(
                                    req_loc,
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal_error",
                                    None,
                                    Some(sid),
                                    w.claim_err_temp_storage_h1,
                                    &format!(
                                        "{}<code dir=\"ltr\">{reference}</code>{}<a href=\"{}\">{}</a>{}",
                                        escape_html_zeroizing(w.claim_err_internal_before_ref)
                                            .as_str(),
                                        escape_html_zeroizing(w.claim_err_internal_mid).as_str(),
                                        welcome_href_esc.as_str(),
                                        escape_html_zeroizing(w.claim_err_internal_link).as_str(),
                                        escape_html_zeroizing(w.claim_err_internal_after).as_str(),
                                    ),
                                    output_mode,
                                    &st.legal,
                                )
                            }
                        }
                    }
                    Err(AdminRecoverFailure::Permanent(reason)) => {
                        tracing::warn!("permanent failure recovering unclaimed secret: {reason}");
                        let orders_path = st.stripe.orders_path.clone();
                        let orders_path_ab = orders_path.clone();
                        let sid_ab = sid.to_owned();
                        let _ = orders::run_queue_blocking_io(&orders_path, move || {
                            orders::abort_admin_secret_claim(&orders_path_ab, &sid_ab, true);
                            Ok(())
                        })
                        .await;
                        render_claim_error_response_ext_for_locale(
                            req_loc,
                            StatusCode::GONE,
                            "expired",
                            None,
                            Some(sid),
                            w.claim_err_expired_h1,
                            &format_backtick_html_escaped(w.claim_err_expired_permanent_msg),
                            output_mode,
                            &st.legal,
                        )
                    }
                    Err(AdminRecoverFailure::Transient(reason)) => {
                        let reference = error_ref();
                        tracing::error!(
                            error_ref = %reference,
                            "transient failure recovering unclaimed secret: {reason}"
                        );
                        let orders_path = st.stripe.orders_path.clone();
                        let orders_path_ab = orders_path.clone();
                        let sid_ab = sid.to_owned();
                        let _ = orders::run_queue_blocking_io(&orders_path, move || {
                            orders::abort_admin_secret_claim(&orders_path_ab, &sid_ab, false);
                            Ok(())
                        })
                        .await;
                        render_claim_error_response_ext_for_locale(
                            req_loc,
                            StatusCode::SERVICE_UNAVAILABLE,
                            "service_unavailable",
                            None,
                            Some(sid),
                            w.claim_err_temp_daemon_h1,
                            &format!(
                                "{}<code dir=\"ltr\">{reference}</code>{}<a href=\"{}\">{}</a>{}",
                                escape_html_zeroizing(w.claim_err_daemon_before_ref).as_str(),
                                escape_html_zeroizing(w.claim_err_internal_mid).as_str(),
                                welcome_href_esc.as_str(),
                                escape_html_zeroizing(w.claim_err_internal_link).as_str(),
                                escape_html_zeroizing(w.claim_err_daemon_after).as_str(),
                            ),
                            output_mode,
                            &st.legal,
                        )
                    }
                }
            }
            SecretClaimAttempt::ClaimInProgress => render_claim_error_response_ext_for_locale(
                req_loc,
                StatusCode::CONFLICT,
                "claim_in_progress",
                None,
                Some(sid),
                w.claim_err_in_progress_h1,
                &escape_html_zeroizing(w.claim_err_in_progress_msg),
                output_mode,
                &st.legal,
            ),
            SecretClaimAttempt::AlreadyClaimed(_) => render_claim_error_response_ext_for_locale(
                req_loc,
                StatusCode::GONE,
                "already_claimed",
                None,
                Some(sid),
                w.claim_err_already_claimed_h1,
                &format_backtick_html_escaped(w.claim_err_already_claimed_msg),
                output_mode,
                &st.legal,
            ),
            SecretClaimAttempt::Expired(_) => render_claim_error_response_ext_for_locale(
                req_loc,
                StatusCode::GONE,
                "expired",
                None,
                Some(sid),
                w.claim_err_expired_h1,
                &escape_html_zeroizing(w.claim_err_expired_msg),
                output_mode,
                &st.legal,
            ),
            SecretClaimAttempt::StorageError(err) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "storage error while claiming provisioned secret (failing closed): {err}"
                );
                render_claim_error_response_ext_for_locale(
                    req_loc,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    None,
                    Some(sid),
                    w.claim_err_temp_storage_h1,
                    &format!(
                        "{}<code dir=\"ltr\">{reference}</code>{}<a href=\"{}\">{}</a>{}",
                        escape_html_zeroizing(w.claim_err_durable_before_ref).as_str(),
                        escape_html_zeroizing(w.claim_err_internal_mid).as_str(),
                        welcome_href_esc.as_str(),
                        escape_html_zeroizing(w.claim_err_internal_link).as_str(),
                        escape_html_zeroizing(w.claim_err_internal_after).as_str(),
                    ),
                    output_mode,
                    &st.legal,
                )
            }
            SecretClaimAttempt::NotFound => render_claim_error_response_ext_for_locale(
                req_loc,
                StatusCode::NOT_FOUND,
                "not_found",
                None,
                Some(sid),
                w.claim_err_not_ready_h1,
                &escape_html_zeroizing(w.claim_err_not_ready_msg),
                output_mode,
                &st.legal,
            ),
        }
    }

    pub(crate) async fn order_status_api(
        State(st): State<AppState>,
        req: Request,
    ) -> (StatusCode, HeaderMap, axum::Json<serde_json::Value>) {
        let mut headers = HeaderMap::new();
        insert_no_store_no_referrer_headers(&mut headers);
        let client_rate_key = extract_request_rate_key(&req);
        if let Err(retry_after_secs) = st.rate_limiter.check_order_status(&client_rate_key) {
            if let Ok(hv) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                headers.insert(axum::http::header::RETRY_AFTER, hv);
            }
            return (
                StatusCode::TOO_MANY_REQUESTS,
                headers,
                axum::Json(serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_after_secs,
                })),
            );
        }
        let sid_owned = req
            .uri()
            .query()
            .and_then(|q| parse_query_or_form_field_zeroizing(q, "session_id"))
            .map(|z| z.as_str().to_string())
            .unwrap_or_default();

        match orders::resolve_order_status(
            &st.stripe,
            &st.orders,
            &st.stripe_lookup_guard,
            st.admin.can_talk_to_local_admin(),
            &sid_owned,
            Some(&client_rate_key),
        )
        .await
        {
            OrderStatusResolution::MissingSessionId => (
                StatusCode::BAD_REQUEST,
                headers,
                axum::Json(serde_json::json!({ "status": "missing_session_id" })),
            ),
            OrderStatusResolution::InvalidSessionId => (
                StatusCode::BAD_REQUEST,
                headers,
                axum::Json(serde_json::json!({ "status": "invalid_session_id" })),
            ),
            OrderStatusResolution::Provisioned(meta) => {
                let is_topup = meta.order_type.eq_ignore_ascii_case("topup");
                let is_secretless_topup = is_topup && !meta.secret_authenticated;
                let mut out = serde_json::json!({
                    "status": "provisioned",
                    "order_type": meta.order_type,
                    "tenant_id": if is_secretless_topup {
                        serde_json::Value::Null
                    } else {
                        serde_json::Value::String(meta.tenant_id)
                    },
                    "bucket": if is_secretless_topup {
                        serde_json::Value::Null
                    } else {
                        serde_json::Value::String(meta.bucket)
                    },
                    "access_key": meta.access_key,
                    "secret_key": serde_json::Value::Null,
                    "secret_claimable": if is_secretless_topup {
                        false
                    } else {
                        meta.secret_claimable
                    },
                    "secret_key_redacted": true,
                    "secret_key_burned": meta.secret_key_burned,
                    "secret_key_claimed": meta.secret_key_claimed,
                    "endpoint_url": meta.endpoint_url,
                    "quota_gb": meta.quota_gb,
                    "monthly_quota_bytes": if is_secretless_topup {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!(meta.monthly_quota_bytes)
                    },
                    "yearly_quota_bytes": if is_secretless_topup {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!(meta.yearly_quota_bytes)
                    },
                });
                if is_topup {
                    out["secret_authenticated"] =
                        serde_json::Value::Bool(meta.secret_authenticated);
                }
                (StatusCode::OK, headers, axum::Json(out))
            }
            OrderStatusResolution::AlreadyClaimedAndCompacted => {
                let out = serde_json::json!({
                    "status": "provisioned",
                    "order_type": "subscription",
                    "tenant_id": "",
                    "bucket": "",
                    "access_key": "",
                    "secret_key": serde_json::Value::Null,
                    "secret_claimable": false,
                    "secret_key_redacted": true,
                    "secret_key_burned": true,
                    "secret_key_claimed": true,
                    "compacted": true,
                });
                (StatusCode::OK, headers, axum::Json(out))
            }
            OrderStatusResolution::Failed => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "failed" })),
            ),
            OrderStatusResolution::RefundedEeaExcluded => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "refunded_eea_excluded" })),
            ),
            OrderStatusResolution::Pending => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "pending" })),
            ),
            OrderStatusResolution::AwaitingAsyncPayment => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "awaiting_payment" })),
            ),
            OrderStatusResolution::RateLimited { retry_after_secs } => {
                if let Ok(hv) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    headers.insert(axum::http::header::RETRY_AFTER, hv);
                }
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    headers,
                    axum::Json(serde_json::json!({
                        "status": "rate_limited",
                        "retry_after_secs": retry_after_secs,
                    })),
                )
            }
            OrderStatusResolution::TemporaryError => {
                headers.insert(
                    axum::http::header::RETRY_AFTER,
                    HeaderValue::from_static("5"),
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    headers,
                    axum::Json(serde_json::json!({ "status": "temporarily_unavailable" })),
                )
            }
            OrderStatusResolution::NotFound => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "not_found" })),
            ),
        }
    }

    fn pair_json_response(
        status: StatusCode,
        body: serde_json::Value,
        retry_after_secs: Option<u64>,
    ) -> Response {
        let mut resp = (status, axum::Json(body)).into_response();
        if let Some(secs) = retry_after_secs
            && let Ok(hv) = HeaderValue::from_str(&secs.max(1).to_string())
        {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, hv);
        }
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn parse_strict_pair_slot_id(raw: &str) -> Option<[u8; 4]> {
        if raw.len() != 4 || !raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        normalize_crockford_4(raw, "slot_id").ok()
    }

    fn parse_strict_pair_lookup_slot(query: Option<&str>) -> Option<[u8; 4]> {
        let q = query?.trim();
        if q.is_empty() {
            return None;
        }
        let mut found: Option<[u8; 4]> = None;
        for part in q.split('&') {
            let (k, v) = part.split_once('=')?;
            if k != "slot" || found.is_some() {
                return None;
            }
            found = Some(parse_strict_pair_slot_id(v)?);
        }
        found
    }

    fn extract_consume_token_zeroizing(
        headers: &HeaderMap,
        json_token: Option<&str>,
    ) -> Result<Zeroizing<[u8; 32]>, StatusCode> {
        let auth_vals: Vec<_> = headers
            .get_all(axum::http::header::AUTHORIZATION)
            .iter()
            .collect();
        if auth_vals.len() > 1 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let header_tok_opt = if let Some(hv) = auth_vals.first() {
            let Ok(raw) = hv.to_str() else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            let trimmed = raw.trim();
            let Some((scheme, rest)) = trimmed.split_once(' ') else {
                return Err(StatusCode::UNAUTHORIZED);
            };
            if !scheme.eq_ignore_ascii_case("bearer") {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let tok = rest.trim();
            if tok.is_empty() {
                return Err(StatusCode::UNAUTHORIZED);
            }
            Some(Zeroizing::new(tok.to_owned()))
        } else {
            None
        };

        let body_tok_opt = json_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_owned()));

        let selected = match (header_tok_opt, body_tok_opt) {
            (Some(h), Some(b)) => {
                if !ct_eq_bytes(h.as_bytes(), b.as_bytes()) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                h
            }
            (Some(h), None) => h,
            (None, Some(b)) => b,
            (None, None) => return Err(StatusCode::UNAUTHORIZED),
        };

        let Ok(decoded) = decode_base64url_nopad_bounded(selected.as_str(), 32) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if decoded.len() != 32 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&decoded);
        Ok(arr)
    }

    pub(crate) async fn pair_cors_preflight(State(st): State<AppState>, req: Request) -> Response {
        match resolve_matched_pair_cors_origin(req.headers(), &st) {
            Ok(Some(matched_orig)) => {
                let mut resp = StatusCode::NO_CONTENT.into_response();
                let headers = resp.headers_mut();
                if let Ok(hv) = HeaderValue::from_str(&matched_orig) {
                    headers.insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
                }
                headers.insert(
                    axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("GET, POST, OPTIONS"),
                );
                headers.insert(
                    axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static("content-type, authorization, x-s3nomi-claim"),
                );
                headers.insert(
                    axum::http::header::ACCESS_CONTROL_MAX_AGE,
                    HeaderValue::from_static("600"),
                );
                headers.insert(axum::http::header::VARY, HeaderValue::from_static("Origin"));
                insert_no_store_no_referrer_headers(headers);
                resp
            }
            Ok(None) | Err(()) => pair_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "status": "csrf_rejected" }),
                None,
            ),
        }
    }

    pub(crate) async fn pair_init(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_PAIR_BODY_BYTES) {
            return pair_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "status": "payload_too_large" }),
                None,
            );
        }
        if !verify_pair_or_json_rotate_origin(
            req.headers(),
            &st.stripe.site_url,
            &st.app_release.web_app_url,
            st.is_production(),
            true,
        ) {
            return pair_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "status": "csrf_rejected" }),
                None,
            );
        }
        let rate_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_pair_init(&rate_key) {
            return pair_json_response(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_secs.max(1),
                }),
                Some(retry_secs.max(1)),
            );
        }

        let body = match read_bounded_body_with_timeout(
            req.into_body(),
            MAX_PAIR_BODY_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                return pair_json_response(
                    code,
                    serde_json::json!({ "status": "invalid_request" }),
                    None,
                );
            }
        };

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PairInitRequest {
            app_x25519_pk: String,
            app_mlkem768_ek: String,
        }

        let Ok(parsed) = serde_json::from_slice::<PairInitRequest>(&body) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_request" }),
                None,
            );
        };

        let Ok(pk_vec) =
            decode_base64url_nopad_bounded(parsed.app_x25519_pk.trim(), X25519_KEY_LEN)
        else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        let Ok(app_pk): Result<[u8; X25519_KEY_LEN], _> = pk_vec.as_slice().try_into() else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        if validate_x25519_public_key(&app_pk).is_err() {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        }

        let Ok(ek_vec) =
            decode_base64url_nopad_bounded(parsed.app_mlkem768_ek.trim(), MLKEM768_EK_LEN)
        else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        let Ok(app_ek_arr): Result<[u8; MLKEM768_EK_LEN], _> = ek_vec.as_slice().try_into() else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        if validate_mlkem768_encaps_key(&app_ek_arr).is_err() {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        }

        match st
            .pairing_relay
            .init_slot_at(app_pk, Box::new(app_ek_arr), Instant::now())
        {
            Ok((slot4, consume_token_b64, expires_in)) => {
                #[derive(serde::Serialize)]
                struct PairInitResp<'a> {
                    slot_id: &'a str,
                    consume_token: &'a str,
                    expires_in: u64,
                }
                let slot_str = std::str::from_utf8(&slot4).unwrap_or("????");
                let payload = Zeroizing::new(
                    serde_json::to_vec(&PairInitResp {
                        slot_id: slot_str,
                        consume_token: consume_token_b64.as_str(),
                        expires_in,
                    })
                    .unwrap_or_default(),
                );
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(Bytes::from_owner(payload)))
                    .unwrap();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
            Err(PairInitError::RelayBusy) => pair_json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "status": "relay_busy",
                    "retry_after_secs": 5,
                }),
                Some(5),
            ),
            Err(PairInitError::CryptoRng) => {
                tracing::error!("pairing slot initialization failed due to CSPRNG error");
                pair_json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({ "status": "internal_error" }),
                    None,
                )
            }
        }
    }

    pub(crate) async fn pair_lookup(State(st): State<AppState>, req: Request) -> Response {
        if !verify_pair_lookup_origin(
            req.headers(),
            &st.stripe.site_url,
            &st.app_release.web_app_url,
            st.is_production(),
        ) {
            return pair_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "status": "csrf_rejected" }),
                None,
            );
        }
        let rate_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_pair_lookup(&rate_key) {
            return pair_json_response(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_secs.max(1),
                }),
                Some(retry_secs.max(1)),
            );
        }

        let Some(slot4) = parse_strict_pair_lookup_slot(req.uri().query()) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_slot" }),
                None,
            );
        };

        match st.pairing_relay.lookup_slot_at(&slot4, Instant::now()) {
            PairLookupOutcome::Found {
                app_x25519_pk,
                app_mlkem768_ek,
                expires_in,
            } => {
                let Ok(pk_b64) = encode_base64url_nopad(&app_x25519_pk) else {
                    return pair_json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "status": "internal_error" }),
                        None,
                    );
                };
                let Ok(ek_b64) = encode_base64url_nopad(&*app_mlkem768_ek) else {
                    return pair_json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "status": "internal_error" }),
                        None,
                    );
                };
                let slot_str = std::str::from_utf8(&slot4).unwrap_or("????");
                pair_json_response(
                    StatusCode::OK,
                    serde_json::json!({
                        "slot_id": slot_str,
                        "app_x25519_pk": pk_b64.as_str(),
                        "app_mlkem768_ek": ek_b64.as_str(),
                        "expires_in": expires_in,
                    }),
                    None,
                )
            }
            PairLookupOutcome::AlreadySealed => pair_json_response(
                StatusCode::CONFLICT,
                serde_json::json!({ "status": "already_sealed" }),
                None,
            ),
            PairLookupOutcome::Gone => pair_json_response(
                StatusCode::GONE,
                serde_json::json!({ "status": "expired_or_consumed" }),
                None,
            ),
            PairLookupOutcome::NotFound => pair_json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "status": "not_found" }),
                None,
            ),
        }
    }

    pub(crate) async fn pair_seal(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_PAIR_BODY_BYTES) {
            return pair_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "status": "payload_too_large" }),
                None,
            );
        }
        if !verify_pair_or_json_rotate_origin(
            req.headers(),
            &st.stripe.site_url,
            &st.app_release.web_app_url,
            st.is_production(),
            true,
        ) {
            return pair_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "status": "csrf_rejected" }),
                None,
            );
        }
        let rate_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_pair_seal(&rate_key) {
            return pair_json_response(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_secs.max(1),
                }),
                Some(retry_secs.max(1)),
            );
        }

        let body = match read_bounded_body_with_timeout(
            req.into_body(),
            MAX_PAIR_BODY_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                return pair_json_response(
                    code,
                    serde_json::json!({ "status": "invalid_request" }),
                    None,
                );
            }
        };

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PairSealRequest {
            slot_id: String,
            sender_x25519_pk: String,
            mlkem768_ct: String,
            ciphertext: String,
        }

        let Ok(parsed) = serde_json::from_slice::<PairSealRequest>(&body) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_request" }),
                None,
            );
        };
        let Some(slot4) = parse_strict_pair_slot_id(parsed.slot_id.trim()) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_slot" }),
                None,
            );
        };

        let Ok(spk_vec) =
            decode_base64url_nopad_bounded(parsed.sender_x25519_pk.trim(), X25519_KEY_LEN)
        else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        let Ok(sender_pk): Result<[u8; X25519_KEY_LEN], _> = spk_vec.as_slice().try_into() else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        };
        if validate_x25519_public_key(&sender_pk).is_err() {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_public_key" }),
                None,
            );
        }

        let Ok(ct_vec) = decode_base64url_nopad_bounded(parsed.mlkem768_ct.trim(), MLKEM768_CT_LEN)
        else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_ciphertext" }),
                None,
            );
        };
        let Ok(mlkem_ct): Result<[u8; MLKEM768_CT_LEN], _> = ct_vec.as_slice().try_into() else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_ciphertext" }),
                None,
            );
        };
        if validate_mlkem768_ciphertext(&mlkem_ct).is_err() {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_ciphertext" }),
                None,
            );
        }

        let mut sealed_ct_z = match decode_base64url_nopad_bounded(
            parsed.ciphertext.trim(),
            MAX_PAIR_SEALED_CIPHERTEXT_BYTES,
        ) {
            Ok(v) if v.len() >= 17 => v,
            Ok(_) => {
                return pair_json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "status": "invalid_ciphertext" }),
                    None,
                );
            }
            Err(err) if err.code == s3nomi_site::vault_kit::VaultKitErrorCode::PayloadTooLarge => {
                return pair_json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    serde_json::json!({ "status": "ciphertext_too_large" }),
                    None,
                );
            }
            Err(_) => {
                return pair_json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "status": "invalid_ciphertext" }),
                    None,
                );
            }
        };

        let ciphertext = std::mem::take(&mut *sealed_ct_z);
        match st.pairing_relay.seal_slot_at(
            &slot4,
            sender_pk,
            Box::new(mlkem_ct),
            ciphertext,
            Instant::now(),
        ) {
            PairSealOutcome::Sealed => pair_json_response(
                StatusCode::OK,
                serde_json::json!({ "status": "sealed" }),
                None,
            ),
            PairSealOutcome::AlreadySealed => pair_json_response(
                StatusCode::CONFLICT,
                serde_json::json!({ "status": "already_sealed" }),
                None,
            ),
            PairSealOutcome::Gone => pair_json_response(
                StatusCode::GONE,
                serde_json::json!({ "status": "expired_or_consumed" }),
                None,
            ),
            PairSealOutcome::NotFound => pair_json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "status": "not_found" }),
                None,
            ),
        }
    }

    pub(crate) async fn pair_consume(State(st): State<AppState>, req: Request) -> Response {
        if content_length_exceeds(req.headers(), MAX_PAIR_BODY_BYTES) {
            return pair_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "status": "payload_too_large" }),
                None,
            );
        }
        if !verify_pair_or_json_rotate_origin(
            req.headers(),
            &st.stripe.site_url,
            &st.app_release.web_app_url,
            st.is_production(),
            true,
        ) {
            return pair_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({ "status": "csrf_rejected" }),
                None,
            );
        }
        let rate_key = extract_request_rate_key(&req);
        if let Err(retry_secs) = st.rate_limiter.check_pair_consume(&rate_key) {
            return pair_json_response(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "status": "rate_limited",
                    "retry_after_secs": retry_secs.max(1),
                }),
                Some(retry_secs.max(1)),
            );
        }

        if req
            .headers()
            .get_all(axum::http::header::AUTHORIZATION)
            .iter()
            .nth(1)
            .is_some()
        {
            return pair_json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "status": "unauthorized" }),
                None,
            );
        }

        let (parts, raw_body) = req.into_parts();
        let body = match read_bounded_body_with_timeout(
            raw_body,
            MAX_PAIR_BODY_BYTES,
            st.server_limits.form_body_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(code) => {
                return pair_json_response(
                    code,
                    serde_json::json!({ "status": "invalid_request" }),
                    None,
                );
            }
        };

        #[derive(serde::Deserialize, Zeroize, ZeroizeOnDrop)]
        #[serde(deny_unknown_fields)]
        struct PairConsumeRequest {
            slot_id: String,
            #[serde(default)]
            consume_token: Option<String>,
        }

        let Ok(parsed) = serde_json::from_slice::<PairConsumeRequest>(&body) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_request" }),
                None,
            );
        };
        let Some(slot4) = parse_strict_pair_slot_id(parsed.slot_id.trim()) else {
            return pair_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "status": "invalid_slot" }),
                None,
            );
        };

        let raw_tok = match extract_consume_token_zeroizing(
            &parts.headers,
            parsed.consume_token.as_deref(),
        ) {
            Ok(t) => t,
            Err(code) => {
                return pair_json_response(
                    code,
                    serde_json::json!({ "status": "unauthorized" }),
                    None,
                );
            }
        };
        let token_hash = Zeroizing::new(*blake3::hash(&*raw_tok).as_bytes());

        match st
            .pairing_relay
            .consume_slot_at(&slot4, &token_hash, Instant::now())
        {
            PairConsumeOutcome::Consumed {
                sender_x25519_pk,
                mlkem768_ct,
                ciphertext,
            } => {
                let Ok(spk_b64) = encode_base64url_nopad(&sender_x25519_pk) else {
                    return pair_json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "status": "internal_error" }),
                        None,
                    );
                };
                let Ok(ct_b64) = encode_base64url_nopad(&**mlkem768_ct) else {
                    return pair_json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "status": "internal_error" }),
                        None,
                    );
                };
                let Ok(cipher_b64) = encode_base64url_nopad(&ciphertext) else {
                    return pair_json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "status": "internal_error" }),
                        None,
                    );
                };
                #[derive(serde::Serialize)]
                struct PairConsumeResp<'a> {
                    sender_x25519_pk: &'a str,
                    mlkem768_ct: &'a str,
                    ciphertext: &'a str,
                }
                let payload = Zeroizing::new(
                    serde_json::to_vec(&PairConsumeResp {
                        sender_x25519_pk: spk_b64.as_str(),
                        mlkem768_ct: ct_b64.as_str(),
                        ciphertext: cipher_b64.as_str(),
                    })
                    .unwrap_or_default(),
                );
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(Bytes::from_owner(payload)))
                    .unwrap();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                resp
            }
            PairConsumeOutcome::Pending { expires_in } => pair_json_response(
                StatusCode::ACCEPTED,
                serde_json::json!({
                    "status": "pending",
                    "expires_in": expires_in,
                }),
                None,
            ),
            PairConsumeOutcome::Unauthorized => pair_json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "status": "unauthorized" }),
                None,
            ),
            PairConsumeOutcome::Gone => pair_json_response(
                StatusCode::GONE,
                serde_json::json!({ "status": "expired_or_consumed" }),
                None,
            ),
            PairConsumeOutcome::NotFound => pair_json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "status": "not_found" }),
                None,
            ),
        }
    }

    pub(crate) async fn wait_for_shutdown_signal() {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received SIGINT; shutting down s3nomi_site cleanly");
                }
                _ = async {
                    if let Some(ref mut st) = sigterm {
                        st.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("received SIGTERM; shutting down s3nomi_site cleanly");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received shutdown signal; shutting down s3nomi_site cleanly");
        }
    }

    pub(crate) fn build_app_router(state: AppState) -> Router {
        let leptos_options = state.leptos.clone();
        let routes = cached_leptos_route_list();
        let orders_ctx = state.orders.clone();
        let stripe_ctx = state.stripe.without_webhook_secret();
        let lookup_guard_ctx = state.stripe_lookup_guard.clone();
        let admin_cap = WelcomeAdminRecoveryCap(state.admin.can_talk_to_local_admin());
        let legal_ctx = state.legal.clone();
        let app_release_ctx = state.app_release.clone();
        let checkout_gate_ctx = s3nomi_site::legal::CheckoutGatePublicConfig {
            checkout_paused: state.checkout_gate.is_paused(),
            beta_invite_required: state.checkout_gate.is_invite_required(),
        };
        let site_origin_ctx = s3nomi_site::legal::SiteOrigin(
            s3nomi_site::legal::sanitize_public_site_origin(&stripe_ctx.site_url),
        );
        let provide_ssr_ctx = move || {
            let req_parts = use_context::<axum::http::request::Parts>();
            let req_locale = req_parts
                .as_ref()
                .map(|p| {
                    s3nomi_site::i18n::resolve_locale_from_path_and_query(
                        p.uri.path(),
                        p.uri.query(),
                    )
                })
                .unwrap_or_default();
            if let Some(req_nonce) = req_parts
                .as_ref()
                .and_then(|p| p.extensions.get::<leptos::nonce::Nonce>().cloned())
            {
                provide_context(req_nonce);
            }
            provide_context(req_locale);
            provide_context(orders_ctx.clone());
            provide_context(stripe_ctx.clone());
            provide_context(lookup_guard_ctx.clone());
            provide_context(admin_cap);
            provide_context(legal_ctx.clone());
            provide_context(app_release_ctx.clone());
            provide_context(checkout_gate_ctx);
            provide_context(site_origin_ctx.clone());
        };

        let max_concurrent = state.server_limits.max_concurrent_requests.max(1);
        let acquire_timeout = state.server_limits.concurrency_acquire_timeout;
        let request_timeout = state.server_limits.request_timeout;
        let concurrency_sem = Arc::new(tokio::sync::Semaphore::new(max_concurrent));
        let rate_limit_state = state.clone();
        let outer_state = state.clone();

        let mut router = Router::new()
            .route("/favicon.svg", get(serve_favicon_svg))
            .route("/robots.txt", get(serve_robots_txt))
            .route("/pkg/s3nomi_site.css", get(serve_main_css))
            .route("/checkout", post(checkout))
            .route("/checkout/claim-ticket", post(checkout_claim_ticket))
            .route("/checkout/topup", post(checkout_topup))
            .route("/billing-portal", post(billing_portal))
            .route("/account/status", post(account_status))
            .route(
                "/account/rotate-key",
                post(rotate_account_key).options(pair_cors_preflight),
            )
            .route("/welcome/claim-secret", post(claim_welcome_secret))
            .route("/welcome/", get(redirect_welcome_trailing_slash))
            .route(
                "/pricing/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/pricing", false, uri)
                }),
            )
            .route(
                "/download/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/download", false, uri)
                }),
            )
            .route(
                "/app",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/download", false, uri)
                }),
            )
            .route(
                "/app/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/download", false, uri)
                }),
            )
            .route(
                "/docs/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/docs", false, uri)
                }),
            )
            .route(
                "/mission/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/mission", false, uri)
                }),
            )
            .route(
                "/faq/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/faq", false, uri)
                }),
            )
            .route(
                "/terms/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/terms", false, uri)
                }),
            )
            .route(
                "/privacy/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/privacy", false, uri)
                }),
            )
            .route(
                "/law-enforcement/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/law-enforcement", false, uri)
                }),
            )
            .route(
                "/healthz/",
                get(|uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash("/healthz", false, uri)
                }),
            )
            .route("/stripe/webhook", post(webhook_http))
            .route("/api/order-status", get(order_status_api))
            .route(
                "/api/pair/init",
                post(pair_init).options(pair_cors_preflight),
            )
            .route(
                "/api/pair/lookup",
                get(pair_lookup).options(pair_cors_preflight),
            )
            .route(
                "/api/pair/seal",
                post(pair_seal).options(pair_cors_preflight),
            )
            .route(
                "/api/pair/consume",
                post(pair_consume).options(pair_cors_preflight),
            )
            .route("/healthz", get(|| async { "ok" }));

        for loc in PREFIXED_LOCALES {
            let pfx = loc.path_prefix();
            router = router.route(
                &format!("{pfx}/"),
                get(move |uri: axum::http::Uri| async move {
                    redirect_canonical_trailing_slash(pfx, false, uri)
                }),
            );
            let welcome_dst = format!("{pfx}/welcome");
            router = router.route(
                &format!("{pfx}/welcome/"),
                get(move |uri: axum::http::Uri| {
                    let dst = welcome_dst.clone();
                    async move { redirect_canonical_trailing_slash(&dst, true, uri) }
                }),
            );
            let dl_dst = format!("{pfx}/download");
            let dl_dst_app = dl_dst.clone();
            let dl_dst_app_slash = dl_dst.clone();
            router = router
                .route(
                    &format!("{pfx}/download/"),
                    get(move |uri: axum::http::Uri| {
                        let dst = dl_dst.clone();
                        async move { redirect_canonical_trailing_slash(&dst, false, uri) }
                    }),
                )
                .route(
                    &format!("{pfx}/app"),
                    get(move |uri: axum::http::Uri| {
                        let dst = dl_dst_app.clone();
                        async move { redirect_canonical_trailing_slash(&dst, false, uri) }
                    }),
                )
                .route(
                    &format!("{pfx}/app/"),
                    get(move |uri: axum::http::Uri| {
                        let dst = dl_dst_app_slash.clone();
                        async move { redirect_canonical_trailing_slash(&dst, false, uri) }
                    }),
                );
            for slug in [
                "/pricing",
                "/docs",
                "/mission",
                "/faq",
                "/terms",
                "/privacy",
                "/law-enforcement",
            ] {
                let dst = format!("{pfx}{slug}");
                router = router.route(
                    &format!("{dst}/"),
                    get(move |uri: axum::http::Uri| {
                        let dst = dst.clone();
                        async move { redirect_canonical_trailing_slash(&dst, false, uri) }
                    }),
                );
            }
        }

        router
            .leptos_routes_with_context(&state, routes, provide_ssr_ctx.clone(), {
                let o = leptos_options.clone();
                move || shell(o.clone())
            })
            .fallback(file_and_error_handler_with_context::<AppState, _>(
                provide_ssr_ctx,
                shell,
            ))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                apply_sensitive_route_headers,
            ))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                request_timeout,
            ))
            .layer(GlobalConcurrencyLimitLayer::new(max_concurrent))
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                let sem = concurrency_sem.clone();
                async move {
                    let Ok(Ok(_permit)) =
                        tokio::time::timeout(acquire_timeout, sem.acquire_owned()).await
                    else {
                        let mut resp = StatusCode::SERVICE_UNAVAILABLE.into_response();
                        resp.headers_mut().insert(
                            axum::http::header::RETRY_AFTER,
                            HeaderValue::from_static("1"),
                        );
                        insert_no_store_no_referrer_headers(resp.headers_mut());
                        return resp;
                    };
                    next.run(req).await
                }
            }))
            .layer(middleware::from_fn_with_state(
                rate_limit_state,
                pre_permit_ssr_rate_limit,
            ))
            .layer(middleware::from_fn_with_state(
                outer_state,
                apply_outer_security_headers,
            ))
            .with_state(state)
    }

    const H2_CONN_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    /// Tokio I/O wrapper enforcing:
    /// 1. A strict pre-preface deadline (`header_read_timeout`) while `hyper_util::auto::Builder`
    ///    sniffs the HTTP/1 vs HTTP/2 connection preface (`ReadVersion`), closing 0-byte and
    ///    partial-`"PRI "` Slowloris sockets before `http1.header_read_timeout` even starts, and
    /// 2. A sliding socket idle timeout (`idle_keepalive_timeout`) so silent dead keep-alive sockets
    ///    cannot hold `max_connections` permits indefinitely.
    struct PrefaceAndIdleTimeoutIo<S> {
        inner: S,
        preface_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        preface_matched: usize,
        idle_timeout: Duration,
        idle_sleep: Pin<Box<tokio::time::Sleep>>,
    }

    impl<S> PrefaceAndIdleTimeoutIo<S> {
        fn new(inner: S, header_read_timeout: Duration, idle_timeout: Duration) -> Self {
            Self {
                inner,
                preface_sleep: Some(Box::pin(tokio::time::sleep(header_read_timeout))),
                preface_matched: 0,
                idle_timeout,
                idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            }
        }
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefaceAndIdleTimeoutIo<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            let before = buf.filled().len();
            match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    let added = &buf.filled()[before..];
                    if !added.is_empty() {
                        this.idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + this.idle_timeout);
                        if this.preface_sleep.is_some() {
                            for &b in added {
                                if this.preface_matched < H2_CONN_PREFACE.len()
                                    && b == H2_CONN_PREFACE[this.preface_matched]
                                {
                                    this.preface_matched += 1;
                                    if this.preface_matched >= H2_CONN_PREFACE.len() {
                                        this.preface_sleep = None;
                                        break;
                                    }
                                } else {
                                    this.preface_sleep = None;
                                    break;
                                }
                            }
                        }
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => {
                    if let Some(ref mut ps) = this.preface_sleep
                        && ps.as_mut().poll(cx).is_ready()
                    {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "HTTP connection preface read timed out",
                        )));
                    }
                    if this.idle_sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "HTTP connection idle timeout exceeded",
                        )));
                    }
                    Poll::Pending
                }
            }
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefaceAndIdleTimeoutIo<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = &mut *self;
            match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    if n > 0 {
                        this.idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + this.idle_timeout);
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Serves `app` over `listener` with bounded TCP connection concurrency (`limits.max_connections`),
    /// Hyper HTTP/1 `header_read_timeout` + `TokioTimer`, pre-preface Slowloris timeout, HTTP/2 keep-alive
    /// ping timeouts, idle keep-alive socket eviction, and a hard-bounded graceful-shutdown drain
    /// (`limits.shutdown_drain_timeout`) so `OrderQueue::flush()` is never starved by stalled sockets.
    pub(crate) async fn serve_http_with_limits<F>(
        listener: tokio::net::TcpListener,
        app: Router,
        limits: HttpServerLimits,
        shutdown_signal: F,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1)));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal.await;
            let _ = shutdown_tx.send(true);
        });

        let mut conn_tasks = tokio::task::JoinSet::new();
        let mut accept_shutdown_rx = shutdown_rx.clone();

        loop {
            while conn_tasks.try_join_next().is_some() {}

            let permit = tokio::select! {
                biased;
                _ = async {
                    if !*accept_shutdown_rx.borrow_and_update() {
                        let _ = accept_shutdown_rx.changed().await;
                    }
                } => {
                    break;
                }
                res = conn_sem.clone().acquire_owned() => {
                    match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                }
            };

            let accepted = tokio::select! {
                biased;
                _ = async {
                    if !*accept_shutdown_rx.borrow_and_update() {
                        let _ = accept_shutdown_rx.changed().await;
                    }
                } => {
                    drop(permit);
                    break;
                }
                res = listener.accept() => res,
            };

            let (stream, remote_addr) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    tracing::warn!("TCP accept error on s3nomi_site listener: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);

            let app_conn = app.clone();
            let mut conn_shutdown_rx = shutdown_rx.clone();
            conn_tasks.spawn(async move {
                let _conn_permit = permit;
                let guarded_io = PrefaceAndIdleTimeoutIo::new(
                    stream,
                    limits.header_read_timeout,
                    limits.idle_keepalive_timeout,
                );
                let io = TokioIo::new(guarded_io);
                let hyper_svc = hyper::service::service_fn(
                    move |mut req: axum::http::Request<hyper::body::Incoming>| {
                        let router = app_conn.clone();
                        req.extensions_mut()
                            .insert(axum::extract::ConnectInfo(remote_addr));
                        let req = req.map(Body::new);
                        async move { tower::ServiceExt::oneshot(router, req).await }
                    },
                );

                let mut builder = HyperAutoBuilder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(limits.header_read_timeout)
                    .max_headers(64)
                    .max_buf_size(64 * 1024);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .enable_connect_protocol()
                    .max_concurrent_streams(64)
                    .max_header_list_size(64 * 1024)
                    .keep_alive_interval(Some(limits.h2_keep_alive_interval))
                    .keep_alive_timeout(limits.header_read_timeout);

                let mut conn =
                    std::pin::pin!(builder.serve_connection_with_upgrades(io, hyper_svc));
                let mut graceful_triggered = false;

                loop {
                    tokio::select! {
                        res = conn.as_mut() => {
                            if let Err(err) = res {
                                tracing::debug!("HTTP connection closed: {err}");
                            }
                            break;
                        }
                        _ = async {
                            if !*conn_shutdown_rx.borrow_and_update() {
                                let _ = conn_shutdown_rx.changed().await;
                            }
                        }, if !graceful_triggered => {
                            graceful_triggered = true;
                            conn.as_mut().graceful_shutdown();
                        }
                    }
                }
            });
        }

        drop(listener);
        if !conn_tasks.is_empty() {
            let drain = async { while conn_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(limits.shutdown_drain_timeout, drain)
                .await
                .is_err()
            {
                tracing::warn!(
                    "graceful HTTP drain timed out after {:?}; aborting {} stalled connection(s) so OrderQueue can flush",
                    limits.shutdown_drain_timeout,
                    conn_tasks.len()
                );
                conn_tasks.abort_all();
                while conn_tasks.join_next().await.is_some() {}
            }
        }
        Ok(())
    }

    /// Loads [`LeptosOptions`] from `LEPTOS_*` environment variables with deterministic, panic-free
    /// defaults (`output_name = "s3nomi_site"`, `site_root = "target/site"`, `site_pkg_dir = "pkg"`,
    /// `site_addr = 127.0.0.1:3000`, `reload_port = 3001`, `env = DEV`).
    ///
    /// Unlike `leptos::config::get_configuration(None)`, this helper:
    /// 1. Defaults an unset/blank `LEPTOS_OUTPUT_NAME` to `"s3nomi_site"` (or compile-time
    ///    `option_env!("LEPTOS_OUTPUT_NAME")`) instead of silently setting `output_name = ""`
    ///    and emitting broken `/pkg/.js` & `/pkg/_bg.wasm` hydration links (`2.10.1`),
    /// 2. Rejects path-traversal or HTML-unsafe characters in `LEPTOS_OUTPUT_NAME`, and
    /// 3. Returns structured `Err(String)` diagnostics instead of panicking on malformed `LEPTOS_*` values.
    pub(crate) fn load_leptos_options_with<F>(mut lookup: F) -> Result<LeptosOptions, String>
    where
        F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
    {
        let read_opt = |lookup: &mut F, key: &str| -> Result<Option<String>, String> {
            match lookup(key) {
                Err(_) => Err(format!("{key} contains invalid non-UTF-8 bytes")),
                Ok(None) => Ok(None),
                Ok(Some(z)) => {
                    let t = z.trim();
                    if t.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(t.to_string()))
                    }
                }
            }
        };

        let compile_time_output = std::option_env!("LEPTOS_OUTPUT_NAME")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_LEPTOS_OUTPUT_NAME);
        let output_name = read_opt(&mut lookup, "LEPTOS_OUTPUT_NAME")?
            .unwrap_or_else(|| compile_time_output.into());
        if output_name.len() > 64
            || !output_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!(
                "LEPTOS_OUTPUT_NAME '{output_name}' must contain 1..=64 ASCII alphanumeric, '_', or '-' characters"
            ));
        }

        let site_root =
            read_opt(&mut lookup, "LEPTOS_SITE_ROOT")?.unwrap_or_else(|| "target/site".into());
        let site_pkg_dir =
            read_opt(&mut lookup, "LEPTOS_SITE_PKG_DIR")?.unwrap_or_else(|| "pkg".into());

        let env = match read_opt(&mut lookup, "LEPTOS_ENV")? {
            None => Env::DEV,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "dev" | "development" => Env::DEV,
                "prod" | "production" => Env::PROD,
                _ => {
                    return Err(format!(
                        "LEPTOS_ENV '{raw}' is not supported; expected DEV or PROD"
                    ));
                }
            },
        };

        let site_addr: std::net::SocketAddr = match read_opt(&mut lookup, "LEPTOS_SITE_ADDR")? {
            None => std::net::SocketAddr::from(([127, 0, 0, 1], 3000)),
            Some(raw) => raw.parse().map_err(|e| {
                format!("LEPTOS_SITE_ADDR '{raw}' is not a valid socket address: {e}")
            })?,
        };

        let reload_port: u32 = match read_opt(&mut lookup, "LEPTOS_RELOAD_PORT")? {
            None => 3001,
            Some(raw) => raw
                .parse()
                .map_err(|e| format!("LEPTOS_RELOAD_PORT '{raw}' is not a valid port: {e}"))?,
        };

        let reload_external_port: Option<u32> =
            match read_opt(&mut lookup, "LEPTOS_RELOAD_EXTERNAL_PORT")? {
                None => None,
                Some(raw) => Some(raw.parse().map_err(|e| {
                    format!("LEPTOS_RELOAD_EXTERNAL_PORT '{raw}' is not a valid port: {e}")
                })?),
            };

        let reload_ws_protocol = match read_opt(&mut lookup, "LEPTOS_RELOAD_WS_PROTOCOL")? {
            None => leptos::config::ReloadWSProtocol::WS,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "ws" => leptos::config::ReloadWSProtocol::WS,
                "wss" => leptos::config::ReloadWSProtocol::WSS,
                _ => {
                    return Err(format!(
                        "LEPTOS_RELOAD_WS_PROTOCOL '{raw}' is not supported; expected ws or wss"
                    ));
                }
            },
        };

        let not_found_path =
            read_opt(&mut lookup, "LEPTOS_NOT_FOUND_PATH")?.unwrap_or_else(|| "/404".into());
        let hash_file =
            read_opt(&mut lookup, "LEPTOS_HASH_FILE_NAME")?.unwrap_or_else(|| "hash.txt".into());
        let hash_files: bool = match read_opt(&mut lookup, "LEPTOS_HASH_FILES")? {
            None => false,
            Some(raw) => raw
                .parse()
                .map_err(|e| format!("LEPTOS_HASH_FILES '{raw}' must be true or false: {e}"))?,
        };
        let server_fn_prefix = read_opt(&mut lookup, "SERVER_FN_PREFIX")?;
        let disable_server_fn_hash = read_opt(&mut lookup, "DISABLE_SERVER_FN_HASH")?.is_some();
        let server_fn_mod_path = read_opt(&mut lookup, "SERVER_FN_MOD_PATH")?.is_some();

        let mut opts = LeptosOptions::builder()
            .output_name(output_name)
            .site_root(site_root)
            .site_pkg_dir(site_pkg_dir)
            .env(env)
            .site_addr(site_addr)
            .reload_port(reload_port)
            .reload_ws_protocol(reload_ws_protocol)
            .not_found_path(not_found_path.into())
            .hash_file(hash_file.into())
            .hash_files(hash_files)
            .disable_server_fn_hash(disable_server_fn_hash)
            .server_fn_mod_path(server_fn_mod_path)
            .build();
        opts.reload_external_port = reload_external_port;
        opts.server_fn_prefix = server_fn_prefix;
        Ok(opts)
    }

    pub(crate) fn load_leptos_options() -> Result<LeptosOptions, String> {
        load_leptos_options_with(orders::read_utf8_env_zeroizing)
    }

    pub async fn run() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_LOG_FILTER)),
            )
            .init();

        let leptos_options = match load_leptos_options() {
            Ok(opts) => opts,
            Err(err) => {
                tracing::error!("configuration error: {err}");
                eprintln!("configuration error: {err}");
                eprintln!("refusing to start: fix the LEPTOS_* configuration error above");
                std::process::exit(1);
            }
        };
        let addr = leptos_options.site_addr;
        let stripe_cfg = StripeConfig::from_env();
        let admin_cfg = AdminAuthConfig::from_env();
        let legal_cfg = LegalConfig::from_env();
        let app_release_cfg = AppReleaseConfig::from_env();
        let checkout_gate = stripe::BetaCheckoutGate::from_env();
        let s3nomi_devnet_env = orders::read_utf8_env_zeroizing("S3NOMI_DEVNET")
            .ok()
            .flatten();
        let s3nomi_allow_dev_env = match orders::read_utf8_env_zeroizing("S3NOMI_ALLOW_DEV") {
            Ok(opt) => opt.map(|z| z.as_str().to_owned()),
            Err(_) => Some(INVALID_UTF8_SENTINEL.to_owned()),
        };
        let ttl_resolution = orders::inspect_secret_key_ttl_env();
        let blind_index_res = orders::inspect_blind_index_key_env();
        let blind_index_key = blind_index_res
            .key
            .clone()
            .unwrap_or_else(|| Zeroizing::new(orders::default_blind_index_key()));
        let report = evaluate_startup_config_for_build_with_checkout_gate(
            &leptos_options.env,
            &stripe_cfg,
            &admin_cfg,
            &legal_cfg,
            &app_release_cfg,
            &checkout_gate,
            s3nomi_devnet_env.as_deref().map(String::as_str),
            s3nomi_allow_dev_env.as_deref(),
            cfg!(not(debug_assertions)),
            ttl_resolution,
            blind_index_res,
        );
        for w in &report.warnings {
            tracing::warn!("configuration warning: {w}");
        }
        // Prime `resolve_secret_key_ttl_secs()` deduplication state so startup warnings aren't logged twice.
        let _ = orders::resolve_secret_key_ttl_secs();
        if !report.problems.is_empty() {
            for p in &report.problems {
                if report.effective_production || report.fatal_dev_error {
                    tracing::error!("configuration error: {p}");
                    eprintln!("configuration error: {p}");
                } else {
                    tracing::warn!("configuration (dev mode, continuing): {p}");
                }
            }
            if report.effective_production || report.fatal_dev_error {
                eprintln!(
                    "refusing to start: fix the configuration errors above \
                     (set LEPTOS_ENV=DEV — plus S3NOMI_ALLOW_DEV=1 for release builds — without live Stripe keys to run locally in development mode)"
                );
                std::process::exit(1);
            }
        }
        let orders = OrderQueue::spawn_with_policy_and_blind_key(
            &stripe_cfg.orders_path,
            orders::QueueRetentionPolicy::default(),
            *blind_index_key,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("refusing to start: {e}");
            std::process::exit(1);
        });
        let orders_for_shutdown = orders.clone();
        let server_limits = HttpServerLimits::default();
        let state = AppState {
            leptos: leptos_options,
            stripe: stripe_cfg,
            stripe_lookup_guard: stripe::StripeLookupGuard::new(),
            rate_limiter: stripe::EndpointRateLimiter::new(),
            pairing_relay: PairingRelayStore::new(),
            server_limits,
            effective_production: report.effective_production,
            orders,
            admin: admin_cfg,
            legal: legal_cfg,
            app_release: app_release_cfg,
            checkout_gate,
        };
        let app = build_app_router(state);

        let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
        tracing::info!("listening on http://{addr}");
        serve_http_with_limits(listener, app, server_limits, wait_for_shutdown_signal())
            .await
            .expect("server");
        orders_for_shutdown.flush().await;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use hmac::{Hmac, Mac};
        use s3nomi_site::download::{
            CODEBERG_RELEASES_MIRROR_URL, RELEASE_AUTONOMI_POINTER_WITNESS,
            RELEASE_ROOT_COMPOSITE_FINGERPRINT,
        };
        use sha2::Sha256;

        fn test_reqwest_builder() -> reqwest::ClientBuilder {
            reqwest::Client::builder()
                .no_proxy()
                .use_preconfigured_tls(stripe::build_pq_rustls_client_config().unwrap())
        }

        fn sign_webhook(secret: &str, ts: i64, body: &[u8]) -> String {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
            mac.update(format!("{ts}.").as_bytes());
            mac.update(body);
            format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()))
        }

        async fn make_test_state(
            orders_path: &str,
            admin_url: &str,
            admin_token: Option<&str>,
        ) -> AppState {
            let orders = OrderQueue::spawn(orders_path).await.unwrap();
            AppState {
                leptos: LeptosOptions::builder()
                    .output_name("s3nomi_site")
                    .site_root("target/site")
                    .build(),
                stripe: StripeConfig {
                    secret_key: None,
                    webhook_secret: Some(stripe::shared_secret("whsec_test_secret_821")),
                    site_url: "https://s3nomi.com".into(),
                    api_base: "https://api.stripe.com".into(),
                    price_id: None,
                    topup_price_id: None,
                    portal_config_id: None,
                    orders_path: orders_path.into(),
                },
                stripe_lookup_guard: stripe::StripeLookupGuard::new(),
                rate_limiter: stripe::EndpointRateLimiter::new(),
                pairing_relay: PairingRelayStore::new(),
                server_limits: HttpServerLimits::default(),
                effective_production: false,
                orders,
                admin: AdminAuthConfig {
                    admin_url: admin_url.into(),
                    admin_token: admin_token.map(|s| Zeroizing::new(s.into())),
                    admin_token_error: None,
                },
                legal: LegalConfig::default(),
                app_release: AppReleaseConfig::default(),
                checkout_gate: stripe::BetaCheckoutGate::default(),
            }
        }

        #[tokio::test]
        async fn validate_key_fails_closed_on_missing_token_401_403_503_and_unreachable() {
            // 1. Missing admin token -> ServiceUnavailable (NEVER fail-open!)
            let missing_cfg = AdminAuthConfig {
                admin_url: "http://127.0.0.1:9".into(),
                admin_token: None,
                admin_token_error: None,
            };
            assert!(matches!(
                validate_key_against_s3nomi(&missing_cfg, "AKIA1234567890ABCDEF", None).await,
                KeyValidationOutcome::ServiceUnavailable(_)
            ));

            // 2. Unreachable daemon -> ServiceUnavailable
            let dead_cfg = AdminAuthConfig {
                admin_url: "http://127.0.0.1:9".into(),
                admin_token: Some(Zeroizing::new("tok_test".into())),
                admin_token_error: None,
            };
            assert!(matches!(
                validate_key_against_s3nomi(&dead_cfg, "AKIA1234567890ABCDEF", None).await,
                KeyValidationOutcome::ServiceUnavailable(_)
            ));

            // 3. Mock s3nomi admin server returning 401, 403, 503, 400, and 200
            let next_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(401));
            let ns_srv = next_status.clone();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mock_app = Router::new().route(
                "/_s3nomi/admin/onboard",
                post(move || {
                    let code =
                        StatusCode::from_u16(ns_srv.load(std::sync::atomic::Ordering::SeqCst))
                            .unwrap();
                    async move {
                        if code == StatusCode::OK {
                            (
                                code,
                                axum::Json(serde_json::json!({
                                    "status": "ok",
                                    "order_type": "validate_key",
                                    "tenant_id": "cus_1"
                                })),
                            )
                        } else {
                            (code, axum::Json(serde_json::json!({ "error": "err" })))
                        }
                    }
                }),
            );
            let srv_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, mock_app).await;
            });

            let live_cfg = AdminAuthConfig {
                admin_url: format!("http://{addr}"),
                admin_token: Some(Zeroizing::new("tok_test".into())),
                admin_token_error: None,
            };
            for code in [401u16, 403, 500, 503] {
                next_status.store(code, std::sync::atomic::Ordering::SeqCst);
                assert!(
                    matches!(
                        validate_key_against_s3nomi(&live_cfg, "AKIA1234567890ABCDEF", None).await,
                        KeyValidationOutcome::ServiceUnavailable(_)
                    ),
                    "HTTP {code} must fail closed as ServiceUnavailable"
                );
            }

            next_status.store(400, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                validate_key_against_s3nomi(&live_cfg, "AKIA1234567890ABCDEF", None).await,
                KeyValidationOutcome::InvalidKey
            );

            next_status.store(200, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                validate_key_against_s3nomi(
                    &live_cfg,
                    "AKIA1234567890ABCDEF",
                    Some("0123456789abcdef0123456789abcdef01234567")
                )
                .await,
                KeyValidationOutcome::Valid {
                    tenant_id: Some("cus_1".into()),
                }
            );

            // Verify `/checkout/topup` redirects to `/pricing?error=1&ref=...` on 503 and `/pricing?topup_error=invalid_key` on 400
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_821_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let st =
                make_test_state(&orders_path, &format!("http://{addr}"), Some("tok_test")).await;

            next_status.store(503, std::sync::atomic::Ordering::SeqCst);
            let req_503 = Request::builder()
                .method("POST")
                .uri("/checkout/topup")
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    "access_key_id=AKIA1234567890ABCDEF&confirm_immediate_provisioning=1",
                ))
                .unwrap();
            let resp_503 = checkout_topup(State(st.clone()), req_503).await;
            let loc_503 = resp_503
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                loc_503.starts_with("/pricing?topup_error=unavailable&ref=")
                    && loc_503.ends_with("&ak=AKIA1234567890ABCDEF#topup"),
                "unexpected 503 redirect location: {loc_503}"
            );

            next_status.store(400, std::sync::atomic::Ordering::SeqCst);
            let req_400 = Request::builder()
                .method("POST")
                .uri("/checkout/topup")
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    "access_key_id=AKIA1234567890ABCDEF&confirm_immediate_provisioning=1",
                ))
                .unwrap();
            let resp_400 = checkout_topup(State(st), req_400).await;
            let loc_400 = resp_400
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert_eq!(
                loc_400,
                "/pricing?topup_error=invalid_key&ak=AKIA1234567890ABCDEF#topup"
            );

            srv_handle.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn webhook_renewals_and_order_status_burn_failed_headers_and_not_found() {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_api_821_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok")).await;
            let router = build_app_router(st.clone());
            let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api_addr = api_listener.local_addr().unwrap();
            let api_srv = tokio::spawn(async move {
                let _ = axum::serve(api_listener, router).await;
            });
            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;

            // 1. Send Year-1 `invoice.paid` (`subscription_create`) -> ignored, 0 lines in orders.jsonl
            let yr1_body = serde_json::to_vec(&serde_json::json!({
                "id": "evt_yr1_inv",
                "type": "invoice.paid",
                "data": { "object": { "id": "in_yr1", "status": "paid", "paid": true, "billing_reason": "subscription_create", "customer": "cus_821", "subscription": "sub_821" } }
            })).unwrap();
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                "stripe-signature",
                sign_webhook("whsec_test_secret_821", now, &yr1_body)
                    .parse()
                    .unwrap(),
            );
            assert_eq!(
                webhook(State(st.clone()), hdrs, Bytes::from(yr1_body)).await,
                StatusCode::OK
            );
            assert_eq!(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .count(),
                0
            );

            // 2. Send Year-2 `invoice.paid` AND `invoice.payment_succeeded` for `in_yr2_821` -> queued ONCE as `"order_type": "renewal"`!
            for (eid, etype) in [
                ("evt_yr2_paid", "invoice.paid"),
                ("evt_yr2_succ", "invoice.payment_succeeded"),
            ] {
                let body = serde_json::to_vec(&serde_json::json!({
                    "id": eid,
                    "type": etype,
                    "data": {
                        "object": {
                            "id": "in_yr2_821",
                            "status": "paid",
                            "paid": true,
                            "billing_reason": "subscription_cycle",
                            "customer": "cus_821",
                            "customer_email": "sub821@example.com",
                            "subscription": "sub_821"
                        }
                    }
                }))
                .unwrap();
                let mut h = HeaderMap::new();
                h.insert(
                    "stripe-signature",
                    sign_webhook("whsec_test_secret_821", now, &body)
                        .parse()
                        .unwrap(),
                );
                assert_eq!(
                    webhook(State(st.clone()), h, Bytes::from(body)).await,
                    StatusCode::OK
                );
            }
            let queued_lines: Vec<serde_json::Value> = std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(queued_lines.len(), 1);
            assert_eq!(queued_lines[0]["order_type"], "renewal");
            assert_eq!(queued_lines[0]["invoice_id"], "in_yr2_821");
            assert!(queued_lines[0]["email"].is_null());
            assert!(
                !std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .contains("sub821@example.com")
            );

            // 3. Unknown `cs_*` session ID returns `"status": "not_found"` (NOT infinite `"pending"` spinner!)
            //    with `Referrer-Policy: no-referrer`, `Pragma: no-cache`, and `Cache-Control: no-store`!
            let resp_unknown = client
                .get(format!(
                    "http://{api_addr}/api/order-status?session_id=cs_unknown_arbitrary_999"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(resp_unknown.status(), reqwest::StatusCode::OK);
            assert_eq!(
                resp_unknown.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert_eq!(resp_unknown.headers().get("pragma").unwrap(), "no-cache");
            assert!(
                resp_unknown
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let unknown_json: serde_json::Value = resp_unknown.json().await.unwrap();
            assert_eq!(unknown_json["status"], "not_found");

            // 4. Dead-lettered order present in BOTH `orders.jsonl` AND `orders.jsonl.failed` returns `"status": "failed"`!
            let dead_rec = serde_json::json!({
                "event_id": "evt_dead_821",
                "session_id": "cs_dead_821",
                "order_type": "topup"
            });
            st.orders
                .append("evt_dead_821".into(), &dead_rec)
                .await
                .unwrap();
            std::fs::write(format!("{orders_path}.failed"), format!("{dead_rec}\n")).unwrap();
            let resp_failed = client
                .get(format!(
                    "http://{api_addr}/api/order-status?session_id=cs_dead_821"
                ))
                .send()
                .await
                .unwrap();
            let failed_json: serde_json::Value = resp_failed.json().await.unwrap();
            assert_eq!(failed_json["status"], "failed");

            // 5. Provisioned order NEVER leaks or burns `secret_key` on passive `GET` / `HEAD`,
            //    and burns `secret_key` ONLY upon same-origin `POST /welcome/claim-secret`!
            let prov_rec = serde_json::json!({
                "event_id": "evt_prov_821",
                "session_id": "cs_prov_821",
                "order_type": "subscription",
                "tenant_id": "cus_prov_821",
                "bucket": "s3nomi-cus-prov-821",
                "access_key": "AKIAPROV821KEYABCDEF",
                "secret_key": "ONE_TIME_SECRET_KEY_VALUE_0123456789ABCD",
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "provisioned_at": orders::current_unix_secs()
            });
            std::fs::write(
                format!("{orders_path}.results.jsonl"),
                format!("{prov_rec}\n"),
            )
            .unwrap();

            for _ in 0..3 {
                let r_get = client
                    .get(format!(
                        "http://{api_addr}/api/order-status?session_id=cs_prov_821"
                    ))
                    .send()
                    .await
                    .unwrap();
                let j_get: serde_json::Value = r_get.json().await.unwrap();
                assert_eq!(j_get["status"], "provisioned");
                assert!(j_get["secret_key"].is_null());
                assert_eq!(j_get["secret_claimable"], true);
                assert_eq!(j_get["secret_key_redacted"], true);
                assert_eq!(j_get["secret_key_burned"], false);
            }

            // Cross-site CSRF attempt on `POST /welcome/claim-secret` is blocked (403) without burning!
            let csrf_resp = client
                .post(format!("http://{api_addr}/welcome/claim-secret"))
                .header("origin", "https://evil.attacker.example")
                .header("sec-fetch-site", "cross-site")
                .body("session_id=cs_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);

            // Sandboxed-iframe `Origin: null` CSRF attempt is also blocked (403)!
            let null_orig_resp = client
                .post(format!("http://{api_addr}/welcome/claim-secret"))
                .header("origin", "null")
                .body("session_id=cs_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(null_orig_resp.status(), reqwest::StatusCode::FORBIDDEN);

            // Missing Origin/Referer/Sec-Fetch-Site/X-S3nomi-Claim headers is also blocked (403)!
            let bare_csrf_resp = client
                .post(format!("http://{api_addr}/welcome/claim-secret"))
                .body("session_id=cs_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(bare_csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);

            // Regression test for 1.14.3: Storage/lock error on `POST /welcome/claim-secret` returns
            // HTTP `503 Service Unavailable` (NOT `404 Not Found`) without burning `secret_key`!
            #[cfg(unix)]
            {
                let lock_path = format!("{orders_path}.results.lock");
                let _ = std::fs::remove_file(&lock_path);
                std::os::unix::fs::symlink("/dev/null", &lock_path).unwrap();
                let storage_err_resp = client
                    .post(format!("http://{api_addr}/welcome/claim-secret"))
                    .header("origin", "https://s3nomi.com")
                    .header("sec-fetch-site", "same-origin")
                    .body("session_id=cs_prov_821&format=json")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    storage_err_resp.status(),
                    reqwest::StatusCode::SERVICE_UNAVAILABLE
                );
                assert_eq!(
                    storage_err_resp.json::<serde_json::Value>().await.unwrap()["status"],
                    "service_unavailable"
                );
                std::fs::remove_file(&lock_path).unwrap();
            }

            // Legitimate same-origin `POST /welcome/claim-secret` claims `secret_key` ONCE!
            let claim_ok = client
                .post(format!("http://{api_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_ok.status(), reqwest::StatusCode::OK);
            assert_eq!(
                claim_ok.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                claim_ok
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let claim_json: serde_json::Value = claim_ok.json().await.unwrap();
            assert_eq!(claim_json["status"], "claimed");
            assert_eq!(
                claim_json["secret_key"],
                "ONE_TIME_SECRET_KEY_VALUE_0123456789ABCD"
            );

            // Second `POST /welcome/claim-secret` returns 410 Gone (`already_claimed`)!
            let claim_replay = client
                .post(format!("http://{api_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_replay.status(), reqwest::StatusCode::GONE);

            let r_after = client
                .get(format!(
                    "http://{api_addr}/api/order-status?session_id=cs_prov_821"
                ))
                .send()
                .await
                .unwrap();
            let j_after: serde_json::Value = r_after.json().await.unwrap();
            assert_eq!(j_after["status"], "provisioned");
            assert!(j_after["secret_key"].is_null());
            assert_eq!(j_after["secret_claimable"], false);
            assert_eq!(j_after["secret_key_burned"], true);
            assert_eq!(j_after["secret_key_claimed"], true);

            // 6. Oversized form POST to `/checkout`, `/checkout/topup`, and `/welcome/claim-secret` (> 8 KiB) -> 413!
            let huge_form = vec![b'a'; MAX_CHECKOUT_FORM_BYTES + 256];
            for path in ["/checkout", "/checkout/topup", "/welcome/claim-secret"] {
                let resp_413 = client
                    .post(format!("http://{api_addr}{path}"))
                    .body(huge_form.clone())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp_413.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
            }

            api_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn checkout_dos_protection_minted_isolation_capability_guard_and_api_csrf_limits() {
            use axum::extract::Path as AxumPath;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let stripe_get_calls = std::sync::Arc::new(AtomicUsize::new(0));
            let stripe_post_calls = std::sync::Arc::new(AtomicUsize::new(0));
            let get_srv = stripe_get_calls.clone();
            let post_srv = stripe_post_calls.clone();

            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let mock_stripe = Router::new()
                .route(
                    "/v1/checkout/sessions",
                    post(move || {
                        let pc = post_srv.clone();
                        async move {
                            let idx = pc.fetch_add(1, Ordering::SeqCst) + 1;
                            let sid = format!("cs_live_minted_session_{idx:012}");
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                                })),
                            )
                        }
                    }),
                )
                .route(
                    "/v1/checkout/sessions/{sid}",
                    get(move |AxumPath(sid): AxumPath<String>| {
                        let gc = get_srv.clone();
                        async move {
                            gc.fetch_add(1, Ordering::SeqCst);
                            if sid.starts_with("cs_live_minted_session_") {
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": sid,
                                        "object": "checkout.session",
                                        "livemode": true,
                                        "mode": "subscription",
                                        "status": "complete",
                                        "payment_status": "paid",
                                        "customer": { "id": "cus_minted_live_1" },
                                        "subscription": { "id": "sub_minted_live_1" },
                                        "customer_email": "minted@example.com",
                                        "success_url": "https://s3nomi.com/welcome?session_id={CHECKOUT_SESSION_ID}",
                                        "metadata": {
                                            "order_type": "subscription",
                                            "quota_gb": "100",
                                            "monthly_quota_gb": "8.4"
                                        }
                                    })),
                                )
                            } else if sid == "cs_live_stripe_503_outage_12345" {
                                (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    axum::Json(serde_json::json!({ "error": { "message": "upstream" } })),
                                )
                            } else {
                                (
                                    StatusCode::NOT_FOUND,
                                    axum::Json(serde_json::json!({ "error": { "message": "not found" } })),
                                )
                            }
                        }
                    }),
                );
            let stripe_srv = tokio::spawn(async move {
                let _ = axum::serve(stripe_listener, mock_stripe).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_1_2_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_1_2")).await;
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_test_1_2"));
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.stripe_lookup_guard =
                stripe::StripeLookupGuard::with_limits(stripe::StripeLookupRateLimits {
                    per_ip_burst: 2.0,
                    per_ip_refill_per_sec: 0.05,
                    minted_burst: 10.0,
                    minted_refill_per_sec: 5.0,
                    unminted_burst: 3.0,
                    unminted_refill_per_sec: 0.05,
                });

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    site_listener,
                    router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });
            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Non-`cs_` / `evt_` / `in_` IDs & `cs_test_` in live mode make ZERO Stripe API calls!
            for bad in [
                "evt_12345678901234567890",
                "in_12345678901234567890",
                "not_a_session",
            ] {
                let r = client
                    .get(format!(
                        "http://{site_addr}/api/order-status?session_id={bad}"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST);
                let j: serde_json::Value = r.json().await.unwrap();
                assert_eq!(j["status"], "invalid_session_id");
            }
            let r_wrong_mode = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_test_wrong_mode_1234567890"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(r_wrong_mode.status(), reqwest::StatusCode::OK);
            assert_eq!(
                r_wrong_mode.json::<serde_json::Value>().await.unwrap()["status"],
                "not_found"
            );
            assert_eq!(stripe_get_calls.load(Ordering::SeqCst), 0);

            // 2. Legitimate same-origin customer starts `POST /checkout` -> `200 OK` Claim Ticket HTML records `cs_live_minted_session_000000000001` as minted!
            let checkout_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(checkout_resp.status(), reqwest::StatusCode::OK);
            let checkout_html = checkout_resp.text().await.unwrap();
            assert!(checkout_html.contains("cs_live_minted_session_000000000001"));
            assert!(checkout_html.contains("https://checkout.stripe.com/"));
            assert!(checkout_html.contains("/checkout/claim-ticket"));
            assert!(checkout_html.contains("<code dir=\"ltr\">"));

            // 3. Distributed botnet floods `/api/order-status` from 20 distinct IPs with random `cs_live_*` IDs:
            //    - At most `unminted_burst == 3` outbound Stripe GET calls occur globally,
            //    - Subsequent botnet probes receive HTTP `429 Too Many Requests` + `Retry-After`!
            let mut saw_429 = false;
            for i in 1..=10 {
                let bot_resp = client
                    .get(format!(
                        "http://{site_addr}/api/order-status?session_id=cs_live_botnet_probe_{i:012}"
                    ))
                    .header("x-real-ip", format!("198.51.100.{i}"))
                    .send()
                    .await
                    .unwrap();
                if bot_resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    assert!(bot_resp.headers().get("retry-after").is_some());
                    saw_429 = true;
                }
            }
            assert!(
                saw_429,
                "un-minted flood must trigger HTTP 429 rate limiting"
            );
            assert_eq!(
                stripe_get_calls.load(Ordering::SeqCst),
                3,
                "global un-minted token bucket must cap outbound Stripe GET calls at burst=3"
            );

            // 4. Even while the un-minted bucket is completely exhausted, the legitimate customer returning
            //    from Stripe Checkout (`cs_live_minted_session_000000000001`) succeeds immediately, queues
            //    the normalized order record (`customer`, `subscription`, `email`), and renders `pending`!
            let legit_welcome = client
                .get(format!(
                    "http://{site_addr}/welcome?session_id=cs_live_minted_session_000000000001"
                ))
                .header("x-real-ip", "203.0.113.200")
                .send()
                .await
                .unwrap();
            assert_eq!(legit_welcome.status(), reqwest::StatusCode::OK);
            let legit_html = legit_welcome.text().await.unwrap();
            assert!(legit_html.contains("Provisioning your S3nomi account"));

            let queued_line: serde_json::Value = serde_json::from_str(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(queued_line["customer"], "cus_minted_live_1");
            assert_eq!(queued_line["subscription"], "sub_minted_live_1");
            assert!(queued_line["email"].is_null());
            assert!(
                !std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .contains("minted@example.com")
            );

            // 5. Stripe 503 outage on a minted session returns HTTP `503 Service Unavailable` (`temporarily_unavailable`
            //    with `<meta http-equiv="refresh" content="5">` on `/welcome`) instead of `"not_found"`!
            st.stripe_lookup_guard
                .record_minted_session("cs_live_stripe_503_outage_12345");
            let r_503_api = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_live_stripe_503_outage_12345"
                ))
                .header("x-real-ip", "203.0.113.201")
                .send()
                .await
                .unwrap();
            assert_eq!(r_503_api.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                r_503_api.json::<serde_json::Value>().await.unwrap()["status"],
                "temporarily_unavailable"
            );

            let r_503_welcome = client
                .get(format!(
                    "http://{site_addr}/welcome?session_id=cs_live_stripe_503_outage_12345"
                ))
                .header("x-real-ip", "203.0.113.202")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_503_welcome.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );
            let html_503 = r_503_welcome.text().await.unwrap();
            assert!(html_503.contains("Verifying your S3nomi checkout"));
            assert!(html_503.contains("http-equiv=\"refresh\""));

            // 6. Regression test for 1.11: Cross-site `POST /api/*` is blocked with `403 Forbidden`,
            //    and oversized `POST /api/*` (> 8 KiB) is rejected with `413 Payload Too Large`!
            let server_fn_csrf = client
                .post(format!("http://{site_addr}/api/get_welcome_order_view"))
                .header("origin", "https://evil.attacker.example")
                .header("sec-fetch-site", "cross-site")
                .body("session_id=cs_live_minted_session_000000000001")
                .send()
                .await
                .unwrap();
            assert_eq!(server_fn_csrf.status(), reqwest::StatusCode::FORBIDDEN);

            let server_fn_huge = client
                .post(format!("http://{site_addr}/api/get_welcome_order_view"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body(vec![b'x'; MAX_CHECKOUT_FORM_BYTES + 512])
                .send()
                .await
                .unwrap();
            assert_eq!(
                server_fn_huge.status(),
                reqwest::StatusCode::PAYLOAD_TOO_LARGE
            );

            // 7. Regression test for 1.10 on `POST /welcome/claim-secret`: `evt_*` is rejected with `400 invalid_session_id`!
            let evt_claim = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=evt_prov_821&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(evt_claim.status(), reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(
                evt_claim.json::<serde_json::Value>().await.unwrap()["status"],
                "invalid_session_id"
            );

            site_srv.abort();
            stripe_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn welcome_ssr_async_headers_no_js_no_hydration_secret_and_async_payment_recovery() {
            // Mock `s3nomi` admin server supporting onboarding secret replay for delayed SEPA/ACH claim!
            let admin_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let fail_next_admin_503 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let admin_calls_srv = admin_calls.clone();
            let fail_next_srv = fail_next_admin_503.clone();
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let mock_admin = Router::new().route(
                "/_s3nomi/admin/onboard",
                post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                    let calls = admin_calls_srv.clone();
                    let fail_next = fail_next_srv.clone();
                    async move {
                        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if fail_next.swap(false, std::sync::atomic::Ordering::SeqCst) {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                axum::Json(serde_json::json!({ "error": "shutting down" })),
                            );
                        }
                        assert_eq!(req["order_type"], "subscription");
                        assert_eq!(req["tenant_id"], "cus_sepa_11");
                        assert_eq!(req["payment_ref"], "cs_sepa_11");
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "status": "ok",
                                "order_type": "subscription",
                                "tenant_id": "cus_sepa_11",
                                "bucket": "s3nomi-cus-sepa-11",
                                "access_key": "AKIASEPA11KEYABCDEF0",
                                "secret_key": "RECOVERED_SEPA_SECRET_KEY_VALUE_01234567",
                                "monthly_quota_bytes": 9_019_431_321i64,
                                "yearly_quota_bytes": 107_374_182_400i64
                            })),
                        )
                    }
                }),
            );
            let admin_srv = tokio::spawn(async move {
                let _ = axum::serve(admin_listener, mock_admin).await;
            });

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_welcome_1_1_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_1_1"),
            )
            .await;
            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, router).await;
            });
            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Trailing-slash `/welcome/?session_id=...` redirects cleanly with `no-referrer` + `no-store` (not 404!)
            let slash_resp = client
                .get(format!("http://{site_addr}/welcome/?session_id=cs_sepa_11"))
                .send()
                .await
                .unwrap();
            assert_eq!(slash_resp.status(), reqwest::StatusCode::PERMANENT_REDIRECT);
            assert_eq!(
                slash_resp.headers().get("location").unwrap(),
                "/welcome?session_id=cs_sepa_11"
            );
            assert_eq!(
                slash_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                slash_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            // 2. SEPA/ACH `checkout.session.completed` (`payment_status == "unpaid"`) renders `awaiting_payment` on `/welcome`!
            let now = orders::current_unix_secs() as i64;
            let unpaid_body = serde_json::to_vec(&serde_json::json!({
                "id": "evt_sepa_init",
                "type": "checkout.session.completed",
                "data": { "object": { "id": "cs_sepa_11", "status": "complete", "payment_status": "unpaid", "metadata": { "order_type": "subscription" } } }
            }))
            .unwrap();
            let mut h = HeaderMap::new();
            h.insert(
                "stripe-signature",
                sign_webhook("whsec_test_secret_821", now, &unpaid_body)
                    .parse()
                    .unwrap(),
            );
            assert_eq!(
                webhook(State(st.clone()), h, Bytes::from(unpaid_body)).await,
                StatusCode::OK
            );
            let awaiting_html_resp = client
                .get(format!("http://{site_addr}/welcome?session_id=cs_sepa_11"))
                .send()
                .await
                .unwrap();
            assert_eq!(awaiting_html_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                awaiting_html_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                awaiting_html_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let awaiting_html = awaiting_html_resp.text().await.unwrap();
            assert!(awaiting_html.contains("Bank Payment Processing"));
            assert!(!awaiting_html.contains("Preparing your S3nomi account"));

            // 3. Pending order on `/welcome` emits `<meta http-equiv="refresh" content="2"` inside `<head>` for No-JS!
            st.orders
                .append(
                    "evt_sepa_cleared".into(),
                    &serde_json::json!({
                        "event_id": "evt_sepa_cleared",
                        "session_id": "cs_sepa_11",
                        "order_type": "subscription"
                    }),
                )
                .await
                .unwrap();
            let pending_html = client
                .get(format!("http://{site_addr}/welcome?session_id=cs_sepa_11"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            let head_end = pending_html.find("</head>").expect("has </head>");
            assert!(
                pending_html[..head_end].contains("http-equiv=\"refresh\""),
                "SsrMode::Async must emit <meta http-equiv=\"refresh\"> inside <head> for No-JS users"
            );
            assert!(pending_html.contains("Provisioning your S3nomi account"));

            // 4. Provisioned subscription:
            //    - `GET /welcome` + `HEAD /welcome` NEVER burn `secret_key`,
            //    - `GET /welcome` renders full No-JS HTML with `<form ... action="/welcome/claim-secret">`,
            //    - `GET /welcome` NEVER embeds `secret_key` anywhere in HTML or inline hydration `<script>`!
            let secret_with_shell_chars = "SEC$KEY`whoami`!\"'\\0123456789ABCDEF";
            let prov_rec = serde_json::json!({
                "event_id": "evt_card_11",
                "session_id": "cs_card_11",
                "order_type": "subscription",
                "tenant_id": "cus_card_11",
                "bucket": "s3nomi-cus-card-11",
                "access_key": "AKIACARD11KEYABCDEF0",
                "secret_key": secret_with_shell_chars,
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321i64,
                "yearly_quota_bytes": 107_374_182_400i64,
                "provisioned_at": orders::current_unix_secs()
            });
            std::fs::write(
                format!("{orders_path}.results.jsonl"),
                format!("{prov_rec}\n"),
            )
            .unwrap();

            // HEAD scanner + multiple GET reloads
            let head_resp = client
                .head(format!("http://{site_addr}/welcome?session_id=cs_card_11"))
                .send()
                .await
                .unwrap();
            assert_eq!(head_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                head_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );

            let welcome_html = client
                .get(format!("http://{site_addr}/welcome?session_id=cs_card_11"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(welcome_html.contains("AKIACARD11KEYABCDEF0"));
            assert!(welcome_html.contains("action=\"/welcome/claim-secret\""));
            assert!(!welcome_html.contains("Preparing your S3nomi account"));
            assert!(
                !welcome_html.contains("SEC$KEY"),
                "GET /welcome HTML & hydration <script> must NEVER contain AWS_SECRET_ACCESS_KEY"
            );

            // Explicit HTML form POST reveals POSIX-single-quoted credentials with ZERO <script> tags!
            let revealed_resp = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_card_11&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(revealed_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                revealed_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            let revealed_html = revealed_resp.text().await.unwrap();
            assert!(revealed_html.contains("Your S3nomi Credentials"));
            assert!(
                !revealed_html.contains("<script"),
                "one-time secret HTML response must contain zero <script> tags"
            );
            // Verify strict POSIX single-quoting of `$`, backticks, `!`, quotes, and single-quote `'\\''`!
            assert!(
                revealed_html.contains(
                    "export AWS_SECRET_ACCESS_KEY=&#x27;SEC$KEY`whoami`!&quot;&#x27;\\&#x27;&#x27;\\0123456789ABCDEF&#x27;"
                ),
                "CLI snippet must POSIX single-quote shell metacharacters, got:\n{revealed_html}"
            );
            assert!(
                revealed_html.contains(
                    "aws --endpoint-url &#x27;https://s3.s3nomi.com&#x27; s3 cp backup.tar.enc &#x27;s3://s3nomi-cus-card-11/backup.tar.enc&#x27;"
                )
            );
            assert!(
                revealed_html.contains("10 GiB quota top-up"),
                "standalone Zero-JS HTML must render binary GiB top-up note:\n{revealed_html}"
            );
            assert!(
                !revealed_html.contains("10 GB"),
                "standalone Zero-JS HTML must not mislabel top-up as decimal GB:\n{revealed_html}"
            );

            // 5. Delayed SEPA/ACH `checkout.session.async_payment_succeeded` whose disk `secret_key`
            //    was scrubbed hours ago (`provisioned_at = now - 7200`) STILL claims once via admin loopback!
            let sepa_scrubbed_rec = serde_json::json!({
                "event_id": "evt_sepa_cleared",
                "session_id": "cs_sepa_11",
                "order_type": "subscription",
                "tenant_id": "cus_sepa_11",
                "bucket": "s3nomi-cus-sepa-11",
                "access_key": "AKIASEPA11KEYABCDEF0",
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321i64,
                "yearly_quota_bytes": 107_374_182_400i64,
                "provisioned_at": orders::current_unix_secs().saturating_sub(7200)
            });
            std::fs::write(
                format!("{orders_path}.results.jsonl"),
                format!("{sepa_scrubbed_rec}\n"),
            )
            .unwrap();

            let sepa_welcome_html = client
                .get(format!("http://{site_addr}/welcome?session_id=cs_sepa_11"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(
                sepa_welcome_html.contains("Reveal One-Time Secret Key"),
                "unclaimed SEPA order with scrubbed disk secret must still be claimable via admin recovery"
            );

            // Transient 503 from `s3nomi` releases the lease WITHOUT burning the secret so retry succeeds!
            let transient_503 = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_sepa_11&format=env")
                .send()
                .await
                .unwrap();
            assert_eq!(
                transient_503.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );

            // Claim as downloadable `s3nomi-credentials.env` file (`format=env`) on retry!
            let env_dl_resp = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_sepa_11&format=env")
                .send()
                .await
                .unwrap();
            assert_eq!(env_dl_resp.status(), reqwest::StatusCode::OK);
            assert!(
                env_dl_resp
                    .headers()
                    .get("content-disposition")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("s3nomi-credentials.env")
            );
            let env_dl_text = env_dl_resp.text().await.unwrap();
            assert!(env_dl_text.contains(
                "export AWS_SECRET_ACCESS_KEY='RECOVERED_SEPA_SECRET_KEY_VALUE_01234567'"
            ));
            assert_eq!(admin_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

            // Replay of `cs_sepa_11` after claim MUST return 410 Gone WITHOUT calling admin endpoint again!
            let sepa_replay = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_sepa_11&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(sepa_replay.status(), reqwest::StatusCode::GONE);
            assert_eq!(
                admin_calls.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "already-claimed order must never query /_s3nomi/admin/onboard after finalized claim"
            );

            // 5b. `checkout.session.async_payment_failed` transitions an awaiting session to `"failed"`!
            let sepa_fail_ev = serde_json::to_vec(&serde_json::json!({
                "id": "evt_sepa_bounced",
                "type": "checkout.session.async_payment_failed",
                "data": { "object": { "id": "cs_sepa_bounced_1", "metadata": { "order_type": "subscription" } } }
            }))
            .unwrap();
            let mut hf = HeaderMap::new();
            hf.insert(
                "stripe-signature",
                sign_webhook("whsec_test_secret_821", now, &sepa_fail_ev)
                    .parse()
                    .unwrap(),
            );
            assert_eq!(
                webhook(State(st.clone()), hf, Bytes::from(sepa_fail_ev)).await,
                StatusCode::OK
            );
            let bounced_json: serde_json::Value = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_sepa_bounced_1"
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(bounced_json["status"], "failed");

            // 6. Unknown route (`/does-not-exist`) still returns 404 with non-sensitive default referrer-policy!
            let r_404 = client
                .get(format!("http://{site_addr}/does-not-exist"))
                .send()
                .await
                .unwrap();
            assert_eq!(r_404.status(), reqwest::StatusCode::NOT_FOUND);
            assert_eq!(
                r_404.headers().get("referrer-policy").unwrap(),
                "strict-origin-when-cross-origin"
            );

            // 7. Regression test for 1.4.3 / 1.16.1: When `results.jsonl` is unreadable/symlinked,
            //    `GET /api/order-status` and `GET /welcome` return HTTP `503 Service Unavailable`
            //    (`"temporarily_unavailable"`) instead of falling through to `orders.jsonl` and
            //    trapping an already-provisioned customer in infinite `200 OK "pending"`!
            #[cfg(unix)]
            {
                let res_file = format!("{orders_path}.results.jsonl");
                let res_bak = format!("{orders_path}.results.jsonl.bak_1_4");
                std::fs::rename(&res_file, &res_bak).unwrap();
                std::os::unix::fs::symlink(&res_bak, &res_file).unwrap();

                let api_err = client
                    .get(format!(
                        "http://{site_addr}/api/order-status?session_id=cs_sepa_11"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(api_err.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(
                    api_err.json::<serde_json::Value>().await.unwrap()["status"],
                    "temporarily_unavailable"
                );

                let welcome_err = client
                    .get(format!("http://{site_addr}/welcome?session_id=cs_sepa_11"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    welcome_err.status(),
                    reqwest::StatusCode::SERVICE_UNAVAILABLE
                );
                let welcome_err_html = welcome_err.text().await.unwrap();
                assert!(welcome_err_html.contains("Verifying your S3nomi checkout"));
                assert!(!welcome_err_html.contains("Provisioning your S3nomi account"));

                std::fs::remove_file(&res_file).unwrap();
                std::fs::rename(&res_bak, &res_file).unwrap();
            }

            // 8. Regression test for 1.4.4: Compacted historical tombstone in `results.jsonl` renders
            //    cleanly on `GET /welcome` (`200 OK`, no empty `<code></code>` tags) and returns `410 Gone` on claim!
            let tomb_rec = serde_json::json!({
                "event_id": "evt_tomb_hist_1",
                "session_id": "cs_tomb_hist_1",
                "order_type": "subscription",
                "provisioned_at": orders::current_unix_secs().saturating_sub(86400 * 60),
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true
            });
            std::fs::write(
                format!("{orders_path}.results.jsonl"),
                format!("{tomb_rec}\n"),
            )
            .unwrap();
            let tomb_resp = client
                .get(format!(
                    "http://{site_addr}/welcome?session_id=cs_tomb_hist_1"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(tomb_resp.status(), reqwest::StatusCode::OK);
            let tomb_html = tomb_resp.text().await.unwrap();
            assert!(tomb_html.contains("Your S3nomi Account Is Active"));
            assert!(tomb_html.contains("archived from the web server"));
            assert!(!tomb_html.contains("<code></code>"));

            let tomb_claim = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_tomb_hist_1&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(tomb_claim.status(), reqwest::StatusCode::GONE);

            site_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn admin_auth_config_and_startup_validation_enforce_token_local_url_and_no_downgrade()
        {
            // 1. Valid production configuration passes cleanly
            let valid_stripe = StripeConfig {
                secret_key: Some(stripe::shared_secret("sk_live_prod_secret_123")),
                webhook_secret: Some(stripe::shared_secret("whsec_prod_secret_123")),
                site_url: "https://s3nomi.net".into(),
                api_base: "https://api.stripe.com".into(),
                price_id: None,
                topup_price_id: None,
                portal_config_id: None,
                orders_path: "data/orders.jsonl".into(),
            };
            let valid_legal = LegalConfig::default();
            let valid_admin = AdminAuthConfig::from_env_with(|k| match k {
                "S3NOMI_ADMIN_TOKEN" => {
                    Ok(Some(Zeroizing::new("  live_admin_bearer_tok_123  ".into())))
                }
                "S3NOMI_BIND" => Ok(Some(Zeroizing::new("0.0.0.0:9080".into()))),
                _ => Ok(None),
            });
            assert_eq!(valid_admin.admin_url, "http://127.0.0.1:9080");
            assert!(valid_admin.can_talk_to_local_admin());
            let ok_report = evaluate_startup_config(
                &Env::PROD,
                &valid_stripe,
                &valid_admin,
                &valid_legal,
                Some("false"),
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(ok_report.effective_production);
            assert!(
                ok_report.problems.is_empty(),
                "got: {:?}",
                ok_report.problems
            );
            assert!(ok_report.warnings.is_empty());
            assert_eq!(ok_report.secret_ttl_secs, 900);

            // 2. Regression test for 1.5.1: Missing `S3NOMI_ADMIN_TOKEN` / `S3NOMI_METRICS_TOKEN`
            //    is flagged in both PROD (fatal) and DEV (warning), while `S3NOMI_METRICS_TOKEN`
            //    fallback works ONLY when `S3NOMI_ADMIN_TOKEN` is unset/blank (NEVER on non-UTF-8 `S3NOMI_ADMIN_TOKEN`!)
            let missing_admin = AdminAuthConfig::from_env_with(|_| Ok(None));
            assert!(!missing_admin.can_talk_to_local_admin());
            let prod_missing = evaluate_startup_config(
                &Env::PROD,
                &valid_stripe,
                &missing_admin,
                &valid_legal,
                None,
                orders::resolve_secret_key_ttl_from_env_result(Ok(Some("0"))),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(prod_missing.effective_production);
            assert!(
                prod_missing
                    .problems
                    .iter()
                    .any(|p| p.contains("S3NOMI_ADMIN_TOKEN")),
                "PROD must fail startup when admin token is missing: {:?}",
                prod_missing.problems
            );
            assert_eq!(prod_missing.secret_ttl_secs, 60);
            assert_eq!(prod_missing.warnings.len(), 1);

            let metrics_fallback = AdminAuthConfig::from_env_with(|k| match k {
                "S3NOMI_ADMIN_TOKEN" => Ok(Some(Zeroizing::new("   ".into()))),
                "S3NOMI_METRICS_TOKEN" => {
                    Ok(Some(Zeroizing::new("metrics_tok_fallback_99".into())))
                }
                "S3NOMI_BIND" => Ok(Some(Zeroizing::new("[::]:9090".into()))),
                _ => Ok(None),
            });
            assert_eq!(metrics_fallback.admin_url, "http://[::1]:9090");
            assert_eq!(
                metrics_fallback.validated_bearer_token().unwrap(),
                "metrics_tok_fallback_99"
            );

            // Regression test for 1.17.2: Non-UTF-8 `S3NOMI_ADMIN_TOKEN` MUST NOT silently downgrade to `S3NOMI_METRICS_TOKEN`!
            let non_utf8_admin = AdminAuthConfig::from_env_with(|k| match k {
                "S3NOMI_ADMIN_TOKEN" => {
                    Err("S3NOMI_ADMIN_TOKEN contains invalid non-UTF-8 bytes".into())
                }
                "S3NOMI_METRICS_TOKEN" => Ok(Some(Zeroizing::new(
                    "metrics_tok_should_not_be_used".into(),
                ))),
                _ => Ok(None),
            });
            assert!(!non_utf8_admin.can_talk_to_local_admin());
            assert!(
                non_utf8_admin
                    .validate_production()
                    .iter()
                    .any(|m| m.contains("S3NOMI_ADMIN_TOKEN contains invalid non-UTF-8"))
            );

            // 3. Regression test for 1.17.1: Rejects public domains, public IPs, `https://`, wildcard `0.0.0.0`/`[::]`,
            //    path suffixes, queries, fragments, userinfo, and header-invalid tokens both at startup AND before any HTTP send!
            for valid_url in [
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/",
                "http://[::1]:8080",
                "http://localhost:8080",
                "http://10.0.1.5:8080",
                "http://172.18.0.2:8080",
                "http://192.168.1.20:8080",
                "http://[fd00::1]:8080",
                "http://s3nomi:8080",
                "http://s3nomi.internal:8080",
            ] {
                assert!(
                    validate_local_admin_base_url(valid_url).is_ok(),
                    "expected valid local admin URL for {valid_url}"
                );
            }
            for bad_url in [
                "",
                "127.0.0.1:8080",
                "https://127.0.0.1:8080",
                "http://0.0.0.0:8080",
                "http://[::]:8080",
                "http://::1:8080",
                "http://127.0.0.1:0",
                "http://127.0.0.1:99999",
                "http://127.0.0.1:8080/_s3nomi/admin/onboard",
                "http://127.0.0.1:8080?x=1",
                "http://127.0.0.1:8080#frag",
                "http://user@127.0.0.1:8080",
                "http://s3.s3nomi.com:8080",
                "http://203.0.113.10:8080",
                "http://[2001:db8::1]:8080",
            ] {
                assert!(
                    validate_local_admin_base_url(bad_url).is_err(),
                    "expected error for malformed/non-local S3NOMI_ADMIN_URL={bad_url:?}"
                );
            }

            let public_url_cfg = AdminAuthConfig {
                admin_url: "http://s3.s3nomi.com:8080".into(),
                admin_token: Some(Zeroizing::new("secret_admin_tok".into())),
                admin_token_error: None,
            };
            assert!(!public_url_cfg.can_talk_to_local_admin());
            match validate_key_against_s3nomi(
                &public_url_cfg,
                "AKIA1234567890ABCDEF",
                Some("CUSTOMER_SECRET_MUST_NOT_LEAVE_HOST"),
            )
            .await
            {
                KeyValidationOutcome::ServiceUnavailable(msg) => {
                    assert!(msg.contains("S3NOMI_ADMIN_URL"));
                }
                other => panic!("expected ServiceUnavailable for public admin_url, got {other:?}"),
            }

            // 4. Regression test for 1.17.3 & 1.18: Demo token (`void_vm_metrics_bearer_token_9f8e7d6c5b4a3928`) is rejected in PROD,
            //    `LEPTOS_ENV=DEV` with a live `sk_live_*` key or `S3NOMI_DEVNET=false` forces `effective_production == true`,
            //    and `webhook` rejects `whsec_staging_void_vm_secret_key_0123456789` with 503 in live/prod mode!
            let demo_tok_admin = AdminAuthConfig {
                admin_url: "http://127.0.0.1:8080".into(),
                admin_token: Some(Zeroizing::new(INSECURE_DEMO_ADMIN_TOKEN.into())),
                admin_token_error: None,
            };
            assert!(demo_tok_admin.validate().is_empty());
            assert!(
                demo_tok_admin
                    .validate_production()
                    .iter()
                    .any(|p| p.contains("hardcoded Void VM demo token"))
            );

            let live_in_dev = evaluate_startup_config(
                &Env::DEV,
                &valid_stripe,
                &valid_admin,
                &valid_legal,
                None,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(live_in_dev.effective_production);
            assert!(
                live_in_dev
                    .problems
                    .iter()
                    .any(|p| p.contains("LEPTOS_ENV must be set to PROD"))
            );

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_1_18_wh_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let mut st_staging =
                make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_ok")).await;
            st_staging.stripe.secret_key = Some(stripe::shared_secret("sk_live_prod_123"));
            st_staging.stripe.webhook_secret = Some(stripe::shared_secret(
                stripe::INSECURE_STAGING_WEBHOOK_SECRET,
            ));
            let now = orders::current_unix_secs() as i64;
            let forged_payload = serde_json::to_vec(&serde_json::json!({
                "id": "evt_forged_staging_secret",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": {
                    "object": {
                        "id": "cs_live_forged_12345678901234",
                        "payment_status": "paid",
                        "customer": "cus_attacker",
                        "subscription": "sub_attacker",
                        "metadata": { "order_type": "subscription" }
                    }
                }
            }))
            .unwrap();
            let mut forged_hdrs = HeaderMap::new();
            forged_hdrs.insert(
                "stripe-signature",
                sign_webhook(
                    stripe::INSECURE_STAGING_WEBHOOK_SECRET,
                    now,
                    &forged_payload,
                )
                .parse()
                .unwrap(),
            );
            assert_eq!(
                webhook(State(st_staging), forged_hdrs, Bytes::from(forged_payload)).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook handler must refuse forged payloads signed with the public staging secret in live/prod mode"
            );
            assert_eq!(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .count(),
                0
            );
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn end_to_end_webhook_dispute_hydration_secret_revocation_and_topup_customer_binding()
        {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_1_6_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");

            // 1. Mock local `s3nomi` admin server (`validate_key` returning `tenant_id = "cus_existing_sub_1"`)
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(|| async {
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "status": "ok",
                                "order_type": "validate_key",
                                "tenant_id": "cus_existing_sub_1",
                                "access_key": "AKIA1234567890ABCDEF",
                                "monthly_quota_bytes": 9_019_431_321i64,
                                "yearly_quota_bytes": 107_374_182_400i64
                            })),
                        )
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            // 2. Mock Stripe API server (`POST /v1/checkout/sessions` & `GET /v1/charges/ch_disputed_1`)
            let charge_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
            let cs_srv = charge_status.clone();
            let captured_checkout_body = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let ccb_srv = captured_checkout_body.clone();

            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/checkout/sessions",
                        post(move |body: Bytes| {
                            let ccb = ccb_srv.clone();
                            async move {
                                *ccb.lock().unwrap() =
                                    String::from_utf8_lossy(&body).into_owned();
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "cs_test_topup_bound_1234567890",
                                        "url": "https://checkout.stripe.com/c/pay/cs_test_topup_bound_1234567890"
                                    })),
                                )
                            }
                        }),
                    )
                    .route(
                        "/v1/charges/{id}",
                        get(move || {
                            let code = StatusCode::from_u16(
                                cs_srv.load(std::sync::atomic::Ordering::SeqCst),
                            )
                            .unwrap();
                            async move {
                                if code == StatusCode::OK {
                                    (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "id": "ch_disputed_1",
                                            "object": "charge",
                                            "customer": "cus_fraud_victim_99",
                                            "billing_details": { "email": "fraud99@example.com" },
                                            "invoice": {
                                                "id": "in_fraud_99",
                                                "subscription": "sub_fraud_99",
                                                "subscription_details": {
                                                    "metadata": { "order_type": "subscription" }
                                                }
                                            },
                                            "metadata": {}
                                        })),
                                    )
                                } else {
                                    (
                                        code,
                                        axum::Json(serde_json::json!({
                                            "error": { "message": "temporary upstream error" }
                                        })),
                                    )
                                }
                            }
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_1_6"),
            )
            .await;
            st.stripe.secret_key = Some(stripe::shared_secret("sk_test_1_6_key"));
            st.stripe.api_base = format!("http://{stripe_addr}");

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, router).await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // A1. Secretless `POST /checkout/topup` (omitting `secret_access_key`) MUST isolate the
            //     guest Checkout Session: NEVER send `customer=cus_existing_sub_1` or `customer_creation`,
            //     and stamp `metadata[secret_authenticated]=0` + `payment_intent_data[metadata][secret_authenticated]=0`!
            let secretless_topup_resp = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("access_key_id=AKIA1234567890ABCDEF&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                secretless_topup_resp.status(),
                reqwest::StatusCode::SEE_OTHER
            );
            assert_eq!(
                secretless_topup_resp.headers().get("location").unwrap(),
                "https://checkout.stripe.com/c/pay/cs_test_topup_bound_1234567890"
            );
            {
                let posted = captured_checkout_body.lock().unwrap().clone();
                assert!(!posted.contains("customer="));
                assert!(!posted.contains("customer_creation"));
                assert!(posted.contains("metadata%5Bsecret_authenticated%5D=0"));
                assert!(
                    posted
                        .contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=0")
                );
                assert!(posted.contains("payment_intent_data%5Bmetadata%5D%5Border_type%5D=topup"));
            }

            // A2. Secret-authenticated `POST /checkout/topup` (with verified `secret_access_key`)
            //     binds `customer=cus_existing_sub_1` without `customer_creation=always` and stamps `secret_authenticated=1`!
            let auth_topup_resp = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("access_key_id=AKIA1234567890ABCDEF&secret_access_key=VALID_TEST_SECRET_KEY_0123456789ABCDEF&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(auth_topup_resp.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                auth_topup_resp.headers().get("location").unwrap(),
                "https://checkout.stripe.com/c/pay/cs_test_topup_bound_1234567890"
            );
            {
                let posted = captured_checkout_body.lock().unwrap().clone();
                assert!(posted.contains("customer=cus_existing_sub_1"));
                assert!(!posted.contains("customer_creation"));
                assert!(posted.contains("metadata%5Bsecret_authenticated%5D=1"));
                assert!(
                    posted
                        .contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=1")
                );
                assert!(posted.contains("payment_intent_data%5Bmetadata%5D%5Border_type%5D=topup"));
            }

            // B. Seed an unclaimed subscription secret for `cus_fraud_victim_99` (`cs_fraud_99`)
            let now_u64 = orders::current_unix_secs();
            let prov_rec = serde_json::json!({
                "event_id": "evt_prov_fraud_99",
                "session_id": "cs_fraud_99",
                "order_type": "subscription",
                "tenant_id": "cus_fraud_victim_99",
                "bucket": "s3nomi-cus-fraud-99",
                "access_key": "AKIAFRAUD99KEYABCDEF",
                "secret_key": "STOLEN_CARD_SECRET_KEY_MUST_NEVER_LEAK",
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "provisioned_at": now_u64
            });
            std::fs::write(&results_path, format!("{prov_rec}\n")).unwrap();

            // C. Send realistic unexpanded `charge.dispute.created` webhook (`charge: "ch_disputed_1"`, NO top-level `customer`!):
            //    - Attempt 1 (Stripe `/v1/charges/ch_disputed_1` returns 503): webhook returns 500 so Stripe retries!
            let dispute_payload = serde_json::to_vec(&serde_json::json!({
                "id": "evt_dispute_live_99",
                "type": "charge.dispute.created",
                "livemode": false,
                "data": {
                    "object": {
                        "id": "dp_unexpanded_99",
                        "object": "dispute",
                        "amount": 10000,
                        "charge": "ch_disputed_1",
                        "payment_intent": "pi_disputed_1",
                        "reason": "fraudulent",
                        "status": "needs_response",
                        "metadata": {}
                    }
                }
            }))
            .unwrap();
            let sig = sign_webhook("whsec_test_secret_821", now_u64 as i64, &dispute_payload);

            let wh_503 = client
                .post(format!("http://{site_addr}/stripe/webhook"))
                .header("stripe-signature", &sig)
                .body(dispute_payload.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(
                wh_503.status(),
                reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                "transient charge hydration failure must return 500 so Stripe retries"
            );

            //    - Attempt 2 (Stripe `/v1/charges/ch_disputed_1` returns 200): webhook returns 200, queues `"deactivate"`,
            //      AND immediately wipes `STOLEN_CARD_SECRET_KEY_MUST_NEVER_LEAK` from `results.jsonl`!
            charge_status.store(200, std::sync::atomic::Ordering::SeqCst);
            let wh_200 = client
                .post(format!("http://{site_addr}/stripe/webhook"))
                .header("stripe-signature", &sig)
                .body(dispute_payload)
                .send()
                .await
                .unwrap();
            assert_eq!(wh_200.status(), reqwest::StatusCode::OK);

            let queued: Vec<serde_json::Value> = std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(queued.len(), 1);
            assert_eq!(queued[0]["order_type"], "deactivate");
            assert_eq!(queued[0]["reason"], "dispute_created");
            assert_eq!(queued[0]["customer"], "cus_fraud_victim_99");
            assert_eq!(queued[0]["subscription"], "sub_fraud_99");
            assert!(queued[0]["email"].is_null());
            assert!(
                !std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .contains("fraud99@example.com")
            );

            // Fraudster trying to claim `cs_fraud_99` gets `410 Gone` (`expired`), and `/api/order-status` reports `"failed"`!
            let claim_denied = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_fraud_99&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_denied.status(), reqwest::StatusCode::GONE);
            let denied_body = claim_denied.text().await.unwrap();
            assert!(!denied_body.contains("STOLEN_CARD_SECRET_KEY_MUST_NEVER_LEAK"));

            let status_after: serde_json::Value = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_fraud_99"
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(status_after["status"], "failed");

            site_srv.abort();
            stripe_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn checkout_and_topup_csrf_rate_limits_invalid_key_backoff_and_spoof_guards() {
            use std::sync::atomic::{AtomicUsize, Ordering};

            let admin_calls = Arc::new(AtomicUsize::new(0));
            let ac_srv = admin_calls.clone();
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                        let ac = ac_srv.clone();
                        async move {
                            ac.fetch_add(1, Ordering::SeqCst);
                            let ak = req["access_key"].as_str().unwrap_or("");
                            let sk = req["secret_key"].as_str();
                            if ak == "AKIAVALIDKEY12345678"
                                && (sk.is_none()
                                    || sk == Some("CORRECT_SECRET_KEY_VALUE_0123456789ABCDE"))
                            {
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "validate_key",
                                        "tenant_id": "cus_valid_2_1"
                                    })),
                                )
                            } else {
                                (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({ "error": "Invalid key" })),
                                )
                            }
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let stripe_posts = Arc::new(AtomicUsize::new(0));
            let sp_srv = stripe_posts.clone();
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions",
                    post(move || {
                        let sp = sp_srv.clone();
                        async move {
                            let n = sp.fetch_add(1, Ordering::SeqCst) + 1;
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": format!("cs_test_2_1_{n:014}"),
                                    "url": format!("https://checkout.stripe.com/c/pay/cs_test_2_1_{n:014}")
                                })),
                            )
                        }
                    }),
                );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_2_1_csrf_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_2_1"),
            )
            .await;
            st.stripe.secret_key = Some(stripe::shared_secret("sk_test_2_1_key"));
            st.stripe.api_base = format!("http://{stripe_addr}");
            // Simulate `S3NOMI_DEVNET=false` while `LEPTOS_ENV=DEV`: `effective_production = true`
            // MUST block loopback `Host:` CSRF fallback (2.5.3)!
            st.effective_production = true;
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    checkout_per_ip_burst: 2.0,
                    checkout_per_ip_refill_per_sec: 0.05,
                    topup_per_ip_burst: 5.0,
                    topup_per_ip_refill_per_sec: 5.0 / 60.0,
                    topup_per_key_burst: 2.0,
                    topup_per_key_refill_per_sec: 0.05,
                    checkout_global_burst: 20.0,
                    checkout_global_refill_per_sec: 5.0,
                    account_mgmt_per_ip_burst: 4.0,
                    account_mgmt_per_ip_refill_per_sec: 0.1,
                    account_mgmt_per_key_burst: 2.0,
                    account_mgmt_per_key_refill_per_sec: 0.05,
                    billing_portal_global_burst: 10.0,
                    billing_portal_global_refill_per_sec: 2.0,
                    order_status_per_ip_burst: 4.0,
                    order_status_per_ip_refill_per_sec: 0.1,
                    claim_secret_per_ip_burst: 2.0,
                    claim_secret_per_ip_refill_per_sec: 0.1,
                    ssr_get_per_ip_burst: 60.0,
                    ssr_get_per_ip_refill_per_sec: 2.0,
                    invalid_key_base_backoff: Duration::from_secs(2),
                    invalid_key_max_backoff: Duration::from_secs(60),
                    rotate_key_tenant_cooldown: Duration::from_secs(300),
                    ..Default::default()
                });
            st.stripe_lookup_guard =
                stripe::StripeLookupGuard::new().with_local_probe_limits(3.0, 0.1);

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let limits = st.server_limits;
            let site_srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(site_listener, router, limits, async move {
                    let _ = stop_rx.await;
                })
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Cross-origin, `same-site`, `Origin: null`, missing-header, duplicate-Origin smuggling,
            //    `X-S3nomi-Claim: 1`, and loopback-Host under `effective_production` on `/checkout` & `/checkout/topup`
            //    ALL fail with `403 Forbidden` and ZERO calls to `s3nomi` or Stripe!
            for path in ["/checkout", "/checkout/topup"] {
                let url = format!("http://{site_addr}{path}");
                // Missing Origin / Sec-Fetch-Site / Referer
                let r_bare = client
                    .post(&url)
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_bare.status(), reqwest::StatusCode::FORBIDDEN);
                assert_eq!(
                    r_bare.headers().get("x-content-type-options").unwrap(),
                    "nosniff"
                );
                assert_eq!(r_bare.headers().get("x-frame-options").unwrap(), "DENY");

                // Cross-site auto-submitted form
                let r_cross = client
                    .post(&url)
                    .header("origin", "https://evil.example")
                    .header("sec-fetch-site", "cross-site")
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_cross.status(), reqwest::StatusCode::FORBIDDEN);

                // Untrusted subdomain (`same-site`)
                let r_samesite = client
                    .post(&url)
                    .header("origin", "https://sub.s3nomi.com")
                    .header("sec-fetch-site", "same-site")
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_samesite.status(), reqwest::StatusCode::FORBIDDEN);

                // Sandboxed iframe `Origin: null`
                let r_null = client
                    .post(&url)
                    .header("origin", "null")
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_null.status(), reqwest::StatusCode::FORBIDDEN);

                // Duplicate `Origin` header smuggling (`Origin: https://s3nomi.com` + `Origin: https://evil.example`)
                let r_dup = client
                    .post(&url)
                    .header("origin", "https://s3nomi.com")
                    .header("origin", "https://evil.example")
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_dup.status(), reqwest::StatusCode::FORBIDDEN);

                // `X-S3nomi-Claim: 1` without Origin/Sec-Fetch-Site is rejected on `/checkout*`
                let r_claim_hdr = client
                    .post(&url)
                    .header("x-s3nomi-claim", "1")
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_claim_hdr.status(), reqwest::StatusCode::FORBIDDEN);

                // Loopback `Origin: http://127.0.0.1:...` is rejected when `effective_production == true`
                let r_loopback_prod = client
                    .post(&url)
                    .header("origin", format!("http://{site_addr}"))
                    .body("access_key_id=AKIAVALIDKEY12345678")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_loopback_prod.status(), reqwest::StatusCode::FORBIDDEN);
            }
            assert_eq!(admin_calls.load(Ordering::SeqCst), 0);
            assert_eq!(stripe_posts.load(Ordering::SeqCst), 0);

            // 2. Per-IP `POST /checkout` rate limit (`burst == 2`): 2 succeed (`200`), 3rd gets `429` + `Retry-After`!
            for _ in 0..2 {
                let ok_co = client
                    .post(format!("http://{site_addr}/checkout"))
                    .header("origin", "https://s3nomi.com")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", "198.51.100.10")
                    .body("confirm_immediate_provisioning=1")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(ok_co.status(), reqwest::StatusCode::OK);
            }
            let limited_co = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.10")
                .body("confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(limited_co.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(limited_co.headers().get("retry-after").is_some());
            assert_eq!(stripe_posts.load(Ordering::SeqCst), 2);

            // 3. `POST /checkout/topup` `InvalidKey` exponential backoff (`2s` after 1st bad key):
            //    - Attempt 1 with bad key -> calls `s3nomi` once (`admin_calls == 1`) & redirects `invalid_key`,
            //    - Immediate Attempt 2 from same IP (even trying to spoof a first `X-Forwarded-For` header!)
            //      is blocked with `429 Too Many Requests` + `Retry-After` WITHOUT calling `s3nomi` (`admin_calls == 1`)!
            let bad_topup_1 = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-for", "198.51.100.25")
                .body("access_key_id=AKIABADKEY0000000000&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(bad_topup_1.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                bad_topup_1.headers().get("location").unwrap(),
                "/pricing?topup_error=invalid_key&ak=AKIABADKEY0000000000#topup"
            );
            assert_eq!(admin_calls.load(Ordering::SeqCst), 1);

            // Attacker injects a fake first `X-Forwarded-For: 203.0.113.1` while proxy appends `198.51.100.25`
            let spoof_retry = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-forwarded-for", "203.0.113.1")
                .header("x-forwarded-for", "198.51.100.25")
                .body("access_key_id=AKIAVALIDKEY12345678&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                spoof_retry.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                "multi-header X-Forwarded-For spoofing must not bypass InvalidKey exponential backoff"
            );
            assert!(spoof_retry.headers().get("retry-after").is_some());
            assert_eq!(
                admin_calls.load(Ordering::SeqCst),
                1,
                "locked-out IP must make zero loopback admin calls"
            );

            // 4. Distributed botnet `secret_access_key` brute-force against `AKIAVALIDKEY12345678`:
            //    - IP A submits wrong `secret_access_key` -> `invalid_key`, triggers per-`AKIA` secret backoff,
            //    - IP B immediately submits another `secret_access_key` guess -> `429` (`admin_calls` unchanged!),
            //    - Legitimate subscriber on IP C tops up WITHOUT `secret_access_key` -> succeeds (`303`) up to `topup_per_key_burst == 2`,
            //    - Botnet IP D trying to spam a 3rd Checkout Session on that valid key -> `429`!
            let wrong_sk_a = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.31")
                .body("access_key_id=AKIAVALIDKEY12345678&secret_access_key=WRONG_SECRET_GUESS_000000000000000000000&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(wrong_sk_a.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                wrong_sk_a.headers().get("location").unwrap(),
                "/pricing?topup_error=invalid_key&ak=AKIAVALIDKEY12345678#topup"
            );
            assert_eq!(admin_calls.load(Ordering::SeqCst), 2);

            let wrong_sk_b = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.32")
                .body("access_key_id=AKIAVALIDKEY12345678&secret_access_key=WRONG_SECRET_GUESS_111111111111111111111&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(wrong_sk_b.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(admin_calls.load(Ordering::SeqCst), 2);

            let legit_topup_c = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.33")
                .body("access_key_id=AKIAVALIDKEY12345678&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(legit_topup_c.status(), reqwest::StatusCode::SEE_OTHER);
            assert!(
                legit_topup_c
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("https://checkout.stripe.com/")
            );

            // `topup_per_key_burst == 2` was consumed by `wrong_sk_a` + `legit_topup_c`; 3rd session spam gets `429`!
            let spam_topup_d = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.34")
                .body("access_key_id=AKIAVALIDKEY12345678&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                spam_topup_d.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );

            // 5. `GET /api/order-status`, `GET /welcome`, and `POST /welcome/claim-secret` enforce per-IP rate limits
            //    even on local/short `cs_*` IDs that never touch Stripe (`2.6.1`)!
            for _ in 0..3 {
                let r = client
                    .get(format!(
                        "http://{site_addr}/api/order-status?session_id=cs_local_short"
                    ))
                    .header("x-real-ip", "198.51.100.70")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
            }
            let r_status_429 = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_local_short"
                ))
                .header("x-real-ip", "198.51.100.70")
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_status_429.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            assert!(r_status_429.headers().get("retry-after").is_some());

            for _ in 0..2 {
                let r = client
                    .post(format!("http://{site_addr}/welcome/claim-secret"))
                    .header("origin", "https://s3nomi.com")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", "198.51.100.71")
                    .body("session_id=cs_nonexistent_12345&format=json")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
            }
            let r_claim_429 = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.com")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.71")
                .body("session_id=cs_nonexistent_12345&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(r_claim_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(r_claim_429.headers().get("retry-after").is_some());

            site_srv.abort();
            stripe_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn http_server_slowloris_header_body_request_timeouts_concurrency_headers_and_shutdown_drain()
         {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_2_1_timeouts_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            // Mock slow admin server to exercise end-to-end `request_timeout` + `max_concurrent_requests`
            let admin_delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(600));
            let ad_srv = admin_delay_ms.clone();
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move || {
                        let ms = ad_srv.load(std::sync::atomic::Ordering::SeqCst);
                        async move {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            (
                                StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({ "error": "Invalid key" })),
                            )
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_timeout_2_1"),
            )
            .await;
            let fast_limits = HttpServerLimits {
                header_read_timeout: Duration::from_millis(180),
                form_body_timeout: Duration::from_millis(180),
                webhook_body_timeout: Duration::from_millis(180),
                request_timeout: Duration::from_millis(320),
                concurrency_acquire_timeout: Duration::from_millis(60),
                max_concurrent_requests: 2,
                max_connections: 8,
                idle_keepalive_timeout: Duration::from_secs(2),
                h2_keep_alive_interval: Duration::from_secs(2),
                shutdown_drain_timeout: Duration::from_millis(180),
            };
            st.server_limits = fast_limits;
            let orders_for_flush = st.orders.clone();

            let router = build_app_router(st.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let srv_task = tokio::spawn(async move {
                serve_http_with_limits(listener, router, fast_limits, async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
                orders_for_flush.flush().await;
            });

            // 1. Pre-preface 0-byte Slowloris TCP socket AND partial `"PRI "` H2-preface Slowloris socket
            //    AND partial HTTP/1 header Slowloris socket are ALL closed within < 1s (`header_read_timeout`)!
            for payload in [
                &b""[..],
                &b"PRI "[..],
                &b"GET /healthz HTTP/1.1\r\nX-Slow: a"[..],
            ] {
                let mut sock = tokio::net::TcpStream::connect(site_addr).await.unwrap();
                if !payload.is_empty() {
                    sock.write_all(payload).await.unwrap();
                }
                let mut buf = [0u8; 256];
                let read_res =
                    tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
                let n = read_res
                    .expect("slowloris header/preface socket must close promptly")
                    .unwrap_or(0);
                // Hyper either closes with EOF (`0` bytes) or writes `408` before closing
                if n > 0 {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    assert!(text.contains("408") || text.contains("400"), "got: {text}");
                }
            }

            // 2. Slowloris 1-byte-trickle `POST /checkout/topup` body (headers sent quickly, body stalled)
            //    returns `408 Request Timeout` with outer security headers (`nosniff`, `DENY`)!
            {
                let mut sock = tokio::net::TcpStream::connect(site_addr).await.unwrap();
                let req_head = format!(
                    "POST /checkout/topup HTTP/1.1\r\n\
                     Host: {site_addr}\r\n\
                     Origin: https://s3nomi.com\r\n\
                     Sec-Fetch-Site: same-origin\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\n\
                     Content-Length: 64\r\n\
                     Connection: close\r\n\r\na"
                );
                sock.write_all(req_head.as_bytes()).await.unwrap();
                let mut resp_bytes = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp_bytes))
                    .await
                    .expect("slowloris body read must time out promptly")
                    .unwrap();
                let resp_text = String::from_utf8_lossy(&resp_bytes).to_ascii_lowercase();
                assert!(
                    resp_text.starts_with("http/1.1 408"),
                    "expected 408 Request Timeout, got:\n{resp_text}"
                );
                assert!(resp_text.contains("x-content-type-options: nosniff"));
                assert!(resp_text.contains("x-frame-options: deny"));
            }

            // 3. `POST /stripe/webhook` rejects missing/invalid `Stripe-Signature` with `400 Bad Request`
            //    BEFORE reading a stalled body, and times out stalled validly-signed bodies with `408`!
            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let wh_no_sig = client
                .post(format!("http://{site_addr}/stripe/webhook"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(wh_no_sig.status(), reqwest::StatusCode::BAD_REQUEST);

            {
                let now = orders::current_unix_secs() as i64;
                let sig = sign_webhook("whsec_test_secret_821", now, b"{}");
                let mut sock = tokio::net::TcpStream::connect(site_addr).await.unwrap();
                let req_head = format!(
                    "POST /stripe/webhook HTTP/1.1\r\n\
                     Host: {site_addr}\r\n\
                     Stripe-Signature: {sig}\r\n\
                     Content-Length: 128\r\n\
                     Connection: close\r\n\r\n{{"
                );
                sock.write_all(req_head.as_bytes()).await.unwrap();
                let mut resp_bytes = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut resp_bytes))
                    .await
                    .expect("slowloris webhook body must time out promptly")
                    .unwrap();
                let resp_text = String::from_utf8_lossy(&resp_bytes);
                assert!(
                    resp_text.starts_with("HTTP/1.1 408"),
                    "expected 408 on stalled webhook body, got:\n{resp_text}"
                );
            }

            // 4. End-to-end `TimeoutLayer` (`320ms`) + `max_concurrent_requests = 2` overload shedding (`503`):
            //    Launch 4 concurrent `POST /checkout/topup` requests against the `600ms`-delayed admin backend:
            //    - 2 acquire permits and time out at `320ms` with `408 Request Timeout`,
            //    - Excess concurrent requests exceed `concurrency_acquire_timeout` (`60ms`) and fail fast
            //      with `503 Service Unavailable` + `Retry-After: 1`!
            let mut handles = Vec::new();
            for i in 1..=4 {
                let c = client.clone();
                handles.push(tokio::spawn(async move {
                    c.post(format!("http://{site_addr}/checkout/topup"))
                        .header("origin", "https://s3nomi.com")
                        .header("sec-fetch-site", "same-origin")
                        .header("x-real-ip", format!("198.51.100.10{i}"))
                        .body("access_key_id=AKIA1234567890ABCDEF&confirm_immediate_provisioning=1")
                        .send()
                        .await
                        .unwrap()
                        .status()
                }));
            }
            let mut statuses = Vec::new();
            for h in handles {
                statuses.push(h.await.unwrap());
            }
            assert!(
                statuses.contains(&reqwest::StatusCode::REQUEST_TIMEOUT),
                "expected at least one 408 Request Timeout, got {statuses:?}"
            );
            assert!(
                statuses.contains(&reqwest::StatusCode::SERVICE_UNAVAILABLE),
                "expected excess concurrent requests to shed with 503 Service Unavailable, got {statuses:?}"
            );

            // 5. Bounded graceful-shutdown drain (`2.6.3`): hold an idle/stalled socket open during shutdown
            //    and verify `serve_http_with_limits` + `OrderQueue::flush()` still completes cleanly in < 1s!
            st.orders
                .append(
                    "evt_drain_flush_2_1".into(),
                    &serde_json::json!({
                        "event_id": "evt_drain_flush_2_1",
                        "session_id": "cs_drain_flush_2_1",
                        "order_type": "subscription"
                    }),
                )
                .await
                .unwrap();
            let _held_slow_sock = tokio::net::TcpStream::connect(site_addr).await.unwrap();
            let _ = shutdown_tx.send(());
            tokio::time::timeout(Duration::from_secs(2), srv_task)
                .await
                .expect("bounded graceful shutdown drain must not hang on stalled sockets")
                .unwrap();
            assert_eq!(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .count(),
                1
            );

            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn legal_ssr_pages_hydration_meta_error_support_links_and_standalone_footer_regression()
         {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_2_2_legal_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let failed_path = format!("{orders_path}.failed");
            let results_path = format!("{orders_path}.results.jsonl");

            // Seed one failed order (`cs_failed_2_2`) and one provisioned order omitting `endpoint_url` (`cs_net_ep_2_2`)
            std::fs::write(
                &failed_path,
                format!(
                    "{}\n",
                    serde_json::json!({
                        "event_id": "evt_failed_2_2",
                        "session_id": "cs_failed_2_2",
                        "order_type": "subscription"
                    })
                ),
            )
            .unwrap();
            std::fs::write(
                &results_path,
                format!(
                    "{}\n",
                    serde_json::json!({
                        "event_id": "evt_net_ep_2_2",
                        "session_id": "cs_net_ep_2_2",
                        "order_type": "subscription",
                        "tenant_id": "cus_net_ep_2_2",
                        "bucket": "s3nomi-cus-net-ep",
                        "access_key": "AKIANETEP22012345678",
                        "secret_key": "SECRET_KEY_2_2_STANDALONE_FOOTER_CHECK",
                        "quota_gb": 100,
                        "provisioned_at": orders::current_unix_secs()
                    })
                ),
            )
            .unwrap();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_2_2")).await;
            st.stripe.site_url = "https://s3nomi.net".into();
            let app = build_app_router(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(
                    listener,
                    app,
                    HttpServerLimits::default(),
                    std::future::pending(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // 1. `/terms` renders `s3nomi LLC`, `Bremerton, WA`, `the State of Washington`, clickable `mailto:info@s3nomi.net`
            //    (both in Clause 2.3 and Section 11 `<address>`), `<meta name="s3nomi-legal-*">` hydration tags,
            //    and ZERO bracketed placeholders or `s3nomi.io`!
            let terms_resp = client
                .get(format!("http://{addr}/terms"))
                .send()
                .await
                .unwrap();
            assert_eq!(terms_resp.status(), reqwest::StatusCode::OK);
            let terms_html = terms_resp.text().await.unwrap();
            assert!(terms_html.contains("s3nomi LLC"), "{terms_html}");
            assert!(terms_html.contains("Bremerton, WA"), "{terms_html}");
            assert!(
                terms_html.contains("the State of Washington"),
                "{terms_html}"
            );
            assert!(
                terms_html.contains("href=\"mailto:info@s3nomi.net\">info@s3nomi.net</a>"),
                "{terms_html}"
            );
            assert!(
                terms_html.contains("name=\"s3nomi-legal-company\" content=\"s3nomi LLC\""),
                "{terms_html}"
            );
            assert!(
                terms_html.contains("name=\"s3nomi-legal-email\" content=\"info@s3nomi.net\""),
                "{terms_html}"
            );
            assert!(!terms_html.contains("[Company Legal Name]"));
            assert!(!terms_html.contains("[Company Physical Address]"));
            assert!(!terms_html.contains("[State/Province]"));
            assert!(!terms_html.contains("s3nomi.io"));

            // 2. `/privacy`, `/docs`, `/pricing?error=1&ref=deadbeef`, and `/welcome?session_id=cs_failed_2_2`
            //    all expose `mailto:info@s3nomi.net` and `s3nomi LLC` without placeholders
            for path in [
                "/privacy",
                "/law-enforcement",
                "/docs",
                "/pricing?error=1&ref=deadbeef",
                "/welcome?session_id=cs_failed_2_2",
            ] {
                let r = client
                    .get(format!("http://{addr}{path}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK, "path={path}");
                let body = r.text().await.unwrap();
                assert!(
                    body.contains("mailto:info@s3nomi.net"),
                    "missing mailto:info@s3nomi.net on {path}:\n{body}"
                );
                assert!(
                    body.contains("s3nomi LLC"),
                    "missing s3nomi LLC footer/entity on {path}:\n{body}"
                );
                assert!(!body.contains("s3nomi.io"), "leaked s3nomi.io on {path}");
            }

            // 3. Provisioned record omitting `endpoint_url` defaults to `https://s3.s3nomi.net` on `/welcome`,
            //    `/api/order-status`, and `POST /welcome/claim-secret`, and the standalone HTML claim page
            //    renders `s3nomi LLC`, `Bremerton, WA`, `mailto:info@s3nomi.net`, and `<nav aria-label="Footer">`!
            let status_json: serde_json::Value = client
                .get(format!(
                    "http://{addr}/api/order-status?session_id=cs_net_ep_2_2"
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(status_json["endpoint_url"], "https://s3.s3nomi.net");

            let claim_resp = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_net_ep_2_2&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_resp.status(), reqwest::StatusCode::OK);
            let claim_html = claim_resp.text().await.unwrap();
            assert!(claim_html.contains("https://s3.s3nomi.net"), "{claim_html}");
            assert!(
                claim_html.contains("© 2026 s3nomi LLC. Bremerton, WA"),
                "{claim_html}"
            );
            assert!(
                claim_html.contains("mailto:info@s3nomi.net"),
                "{claim_html}"
            );
            assert!(
                claim_html.contains("aria-label=\"Footer\"")
                    && claim_html.contains("href=\"/terms\"")
                    && claim_html.contains("href=\"/privacy\"")
                    && claim_html.contains(
                        "href=\"/law-enforcement\" target=\"_blank\" rel=\"noopener noreferrer\""
                    ),
                "standalone claim page must include full legal footer nav with tab protection:\n{claim_html}"
            );

            srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        fn extract_csp_nonce_from_header(csp: &str) -> Option<String> {
            let after = csp.split_once("'nonce-")?;
            let nonce = after.1.split_once('\'')?.0;
            (!nonce.is_empty()).then(|| nonce.to_string())
        }

        fn extract_script_nonces_from_html(html: &str) -> Vec<Option<String>> {
            let mut out = Vec::new();
            let mut rest = html;
            while let Some(idx) = rest.find("<script") {
                let after = &rest[idx + "<script".len()..];
                let Some(end_tag) = after.find('>') else {
                    break;
                };
                let attrs = &after[..end_tag];
                let nonce = attrs
                    .split_once("nonce=\"")
                    .and_then(|(_, r)| r.split_once('"').map(|(n, _)| n.to_string()));
                out.push(nonce);
                rest = &after[end_tag + 1..];
            }
            out
        }

        #[tokio::test]
        async fn csp_coop_corp_hsts_nonce_alignment_timeout_headers_duplicate_sig_and_release_allow_dev()
         {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_2_3_sec_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");

            let now_u64 = orders::current_unix_secs();
            let rec = serde_json::json!({
                "event_id": "evt_2_3_csp",
                "session_id": "cs_2_3_csp_claim",
                "order_type": "subscription",
                "tenant_id": "cus_2_3_csp",
                "bucket": "s3nomi-cus-2-3",
                "access_key": "AKIA23CSPKEY12345678",
                "secret_key": "ULTRA_SENSITIVE_ONE_TIME_SECRET_2_3_ABCDEF",
                "quota_gb": 100,
                "provisioned_at": now_u64
            });
            std::fs::write(&results_path, format!("{rec}\n")).unwrap();

            // 1. DEV mode (`effective_production = false`): CSP + COOP + CORP active, NO HSTS on HTTP dev!
            let st_dev = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_dev")).await;
            let dbg_admin = format!("{:?}", st_dev.admin);
            assert!(dbg_admin.contains("[REDACTED]"));
            assert!(!dbg_admin.contains("tok_dev"));

            let dev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dev_addr = dev_listener.local_addr().unwrap();
            let dev_srv = tokio::spawn({
                let r = build_app_router(st_dev.clone());
                async move {
                    let _ = axum::serve(dev_listener, r).await;
                }
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            let dev_home = client
                .get(format!("http://{dev_addr}/"))
                .send()
                .await
                .unwrap();
            assert_eq!(dev_home.status(), reqwest::StatusCode::OK);
            assert_eq!(
                dev_home
                    .headers()
                    .get("cross-origin-opener-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("same-origin")
            );
            assert_eq!(
                dev_home
                    .headers()
                    .get("cross-origin-resource-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("same-origin")
            );
            assert!(
                dev_home
                    .headers()
                    .get("strict-transport-security")
                    .is_none(),
                "DEV mode must NOT emit Strict-Transport-Security on local HTTP"
            );
            let dev_csp = dev_home
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let dev_nonce_1 = extract_csp_nonce_from_header(&dev_csp).expect("CSP nonce");
            let dev_html = dev_home.text().await.unwrap();
            let dev_scripts = extract_script_nonces_from_html(&dev_html);
            assert!(
                !dev_scripts.is_empty(),
                "expected HydrationScripts <script>"
            );
            for sn in &dev_scripts {
                assert_eq!(
                    sn.as_deref(),
                    Some(dev_nonce_1.as_str()),
                    "every SSR <script> tag must carry the exact per-response CSP nonce"
                );
            }

            // 2. PROD mode (`effective_production = true`): HSTS + per-request fresh nonces across
            //    `OutOfOrder` (`/`), `Async` (`/welcome`), `404` (`NotFound`), and `script-src 'none'`
            //    on standalone zero-JS `POST /welcome/claim-secret`!
            let mut st_prod =
                make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_prod_2_3")).await;
            st_prod.leptos.env = Env::PROD;
            st_prod.effective_production = true;
            st_prod.stripe.site_url = "https://s3nomi.net".into();
            st_prod.stripe.secret_key = Some(stripe::shared_secret("sk_live_2_3_prod_key"));
            st_prod.stripe.webhook_secret = Some(stripe::shared_secret("whsec_2_3_prod_secret"));

            let prod_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let prod_addr = prod_listener.local_addr().unwrap();
            let prod_srv = tokio::spawn({
                let r = build_app_router(st_prod.clone());
                async move {
                    let _ = axum::serve(prod_listener, r).await;
                }
            });

            // 2a. `/` (`OutOfOrder`) has HSTS, `form-action 'self' https://checkout.stripe.com`, and matching nonce
            let prod_home = client
                .get(format!("http://{prod_addr}/"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                prod_home
                    .headers()
                    .get("strict-transport-security")
                    .and_then(|v| v.to_str().ok()),
                Some("max-age=31536000; includeSubDomains; preload")
            );
            let home_csp = prod_home
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(home_csp.contains("frame-ancestors 'none'"));
            assert!(home_csp.contains("base-uri 'self'"));
            assert!(home_csp.contains("object-src 'none'"));
            assert!(home_csp.contains("connect-src 'self'"));
            assert!(home_csp.contains("'wasm-unsafe-eval'"));
            assert!(home_csp.contains("img-src 'self' data:"));
            assert!(home_csp.contains("form-action 'self' https://checkout.stripe.com"));
            let home_nonce = extract_csp_nonce_from_header(&home_csp).unwrap();
            assert_ne!(
                home_nonce, dev_nonce_1,
                "each HTTP response must mint a fresh CSPRNG nonce"
            );
            let home_scripts = extract_script_nonces_from_html(&prod_home.text().await.unwrap());
            assert!(!home_scripts.is_empty());
            for sn in &home_scripts {
                assert_eq!(sn.as_deref(), Some(home_nonce.as_str()));
            }

            // 2b. `/welcome` (`SsrMode::Async`) restricts `form-action 'self'`, sets `no-store` + `no-referrer`,
            //     and aligns CSP nonce across BOTH `<HydrationScripts>` AND `__RESOLVED_RESOURCES` `<script>` tags!
            let welcome_resp = client
                .get(format!(
                    "http://{prod_addr}/welcome?session_id=cs_2_3_csp_claim"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(welcome_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                welcome_resp
                    .headers()
                    .get("referrer-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );
            assert_eq!(
                welcome_resp
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok()),
                Some("no-store, no-cache, must-revalidate")
            );
            assert_eq!(
                welcome_resp
                    .headers()
                    .get("cross-origin-opener-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("same-origin")
            );
            let welcome_csp = welcome_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                welcome_csp.contains("form-action 'self'")
                    && !welcome_csp.contains("checkout.stripe.com"),
                "GET /welcome must lock form-action strictly to 'self': {welcome_csp}"
            );
            let welcome_nonce = extract_csp_nonce_from_header(&welcome_csp).unwrap();
            assert_ne!(welcome_nonce, home_nonce);
            let welcome_html = welcome_resp.text().await.unwrap();
            let welcome_scripts = extract_script_nonces_from_html(&welcome_html);
            assert!(
                welcome_scripts.len() >= 2,
                "expected both HydrationScripts and __RESOLVED_RESOURCES <script> tags on /welcome"
            );
            for sn in &welcome_scripts {
                assert_eq!(sn.as_deref(), Some(welcome_nonce.as_str()));
            }

            // 2c. `404 NotFound` fallback also aligns per-request CSP nonce with SSR `<script>` tags!
            let nf_resp = client
                .get(format!("http://{prod_addr}/does-not-exist-2-3"))
                .send()
                .await
                .unwrap();
            assert_eq!(nf_resp.status(), reqwest::StatusCode::NOT_FOUND);
            let nf_csp = nf_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let nf_nonce = extract_csp_nonce_from_header(&nf_csp).unwrap();
            let nf_scripts = extract_script_nonces_from_html(&nf_resp.text().await.unwrap());
            assert!(!nf_scripts.is_empty());
            for sn in &nf_scripts {
                assert_eq!(sn.as_deref(), Some(nf_nonce.as_str()));
            }

            // 2d. `POST /welcome/claim-secret` (`format=html`) enforces `script-src 'none'; connect-src 'none'`!
            let claim_resp = client
                .post(format!("http://{prod_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_2_3_csp_claim&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_resp.status(), reqwest::StatusCode::OK);
            let claim_csp = claim_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                claim_csp.contains("script-src 'none'")
                    && claim_csp.contains("connect-src 'none'")
                    && claim_csp.contains("frame-ancestors 'none'")
                    && claim_csp.contains("base-uri 'none'")
                    && claim_csp.contains("form-action 'self'"),
                "credential reveal page must forbid all scripts & network connections: {claim_csp}"
            );
            assert_eq!(
                claim_resp
                    .headers()
                    .get("strict-transport-security")
                    .and_then(|v| v.to_str().ok()),
                Some("max-age=31536000; includeSubDomains; preload")
            );
            let claim_html = claim_resp.text().await.unwrap();
            assert!(claim_html.contains("ULTRA_SENSITIVE_ONE_TIME_SECRET_2_3_ABCDEF"));
            assert!(!claim_html.contains("<script"));

            // 3. Regression test for 2.8.1: Duplicate `Stripe-Signature` HTTP headers MUST be rejected with 400!
            let wh_body = serde_json::to_vec(&serde_json::json!({
                "id": "evt_dup_sig_hdr",
                "type": "invoice.paid",
                "livemode": true,
                "data": { "object": { "id": "in_1", "status": "paid", "paid": true, "billing_reason": "subscription_create", "customer": "cus_1", "subscription": "sub_1" } }
            }))
            .unwrap();
            let valid_wh_sig = sign_webhook("whsec_2_3_prod_secret", now_u64 as i64, &wh_body);
            let mut dup_hdr_req = HeaderMap::new();
            dup_hdr_req.append("stripe-signature", valid_wh_sig.parse().unwrap());
            dup_hdr_req.append("stripe-signature", valid_wh_sig.parse().unwrap());
            assert_eq!(
                webhook(
                    State(st_prod.clone()),
                    dup_hdr_req,
                    Bytes::from(wh_body.clone())
                )
                .await,
                StatusCode::BAD_REQUEST,
                "duplicate Stripe-Signature headers must be rejected"
            );
            let dup_http = client
                .post(format!("http://{prod_addr}/stripe/webhook"))
                .header("stripe-signature", &valid_wh_sig)
                .header("stripe-signature", "t=1,v1=deadbeef")
                .body(wh_body)
                .send()
                .await
                .unwrap();
            assert_eq!(dup_http.status(), reqwest::StatusCode::BAD_REQUEST);

            // 4. Regression test for 2.8.3: `TimeoutLayer` `408 Request Timeout` on `/welcome` or `/api/order-status`
            //    STILL receives `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, CSP, COOP, CORP, and HSTS!
            let slow_stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let slow_stripe_addr = slow_stripe_listener.local_addr().unwrap();
            let slow_stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions/{id}",
                    get(|| async move {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        StatusCode::NOT_FOUND
                    }),
                );
                let _ = axum::serve(slow_stripe_listener, app).await;
            });
            let mut st_timeout = st_prod.clone();
            st_timeout.stripe.api_base = format!("http://{slow_stripe_addr}");
            st_timeout.server_limits.request_timeout = Duration::from_millis(40);
            let to_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to_addr = to_listener.local_addr().unwrap();
            let to_srv = tokio::spawn({
                let r = build_app_router(st_timeout);
                async move {
                    let _ = axum::serve(to_listener, r).await;
                }
            });
            let to_resp = client
                .get(format!(
                    "http://{to_addr}/welcome?session_id=cs_live_timeout_test_1234567890"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(to_resp.status(), reqwest::StatusCode::REQUEST_TIMEOUT);
            assert_eq!(
                to_resp
                    .headers()
                    .get("referrer-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer"),
                "408 timeout on /welcome must NEVER leak session_id via strict-origin-when-cross-origin"
            );
            assert_eq!(
                to_resp
                    .headers()
                    .get("cache-control")
                    .and_then(|v| v.to_str().ok()),
                Some("no-store, no-cache, must-revalidate")
            );
            assert!(to_resp.headers().get("content-security-policy").is_some());
            assert_eq!(
                to_resp
                    .headers()
                    .get("cross-origin-opener-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("same-origin")
            );
            assert!(to_resp.headers().get("strict-transport-security").is_some());

            // 5. Regression test for 2.3.4: Release builds (`is_release_build = true`) enforce strict production
            //    validation by default even when `LEPTOS_ENV=DEV` (`Cargo.toml` default), unless `S3NOMI_ALLOW_DEV=1`
            //    is explicitly set — and `S3NOMI_ALLOW_DEV=1` NEVER weakens `LEPTOS_ENV=PROD`, live keys, or `S3NOMI_DEVNET=false`!
            let dev_stripe = StripeConfig::from_env_with(|_| Ok(None));
            let dev_admin = AdminAuthConfig::from_env_with(|_| Ok(None));
            let dev_legal = LegalConfig::default();
            let dev_app_rel = AppReleaseConfig::default();

            let dev_blind_default = orders::resolve_blind_index_key_from_env_with(
                |_| Ok(None),
                |_| Ok(Zeroizing::new(Vec::new())),
            );
            let rel_default = evaluate_startup_config_for_build(
                &Env::DEV,
                &dev_stripe,
                &dev_admin,
                &dev_legal,
                &dev_app_rel,
                None,
                None,
                true,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                dev_blind_default.clone(),
            );
            assert!(
                rel_default.effective_production,
                "release binary must default to strict production validation when S3NOMI_ALLOW_DEV is unset"
            );
            assert!(
                rel_default
                    .problems
                    .iter()
                    .any(|p| p.contains("S3NOMI_ALLOW_DEV=1")),
                "expected S3NOMI_ALLOW_DEV=1 guidance in release-mode DEV error: {:?}",
                rel_default.problems
            );

            let rel_opted_in = evaluate_startup_config_for_build(
                &Env::DEV,
                &dev_stripe,
                &dev_admin,
                &dev_legal,
                &dev_app_rel,
                Some("true"),
                Some("1"),
                true,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                dev_blind_default,
            );
            assert!(
                !rel_opted_in.effective_production,
                "S3NOMI_ALLOW_DEV=1 without live keys/PROD/mainnet must permit local/staging DEV mode"
            );

            // `S3NOMI_ALLOW_DEV=1` MUST be rejected if paired with `LEPTOS_ENV=PROD`, a live key, or `S3NOMI_DEVNET=false`!
            let valid_prod_stripe = StripeConfig {
                secret_key: Some(stripe::shared_secret("sk_live_prod_2_3")),
                webhook_secret: Some(stripe::shared_secret("whsec_prod_2_3")),
                site_url: "https://s3nomi.net".into(),
                api_base: "https://api.stripe.com".into(),
                price_id: None,
                topup_price_id: None,
                portal_config_id: None,
                orders_path: "data/orders.jsonl".into(),
            };
            let valid_prod_admin = AdminAuthConfig {
                admin_url: "http://127.0.0.1:8080".into(),
                admin_token: Some(Zeroizing::new("prod_admin_tok_2_3".into())),
                admin_token_error: None,
            };
            for (env_mode, devnet_flag) in [
                (&Env::PROD, None),
                (&Env::DEV, None),
                (&Env::DEV, Some("false")),
            ] {
                let rep = evaluate_startup_config_for_build(
                    env_mode,
                    &valid_prod_stripe,
                    &valid_prod_admin,
                    &dev_legal,
                    &dev_app_rel,
                    devnet_flag,
                    Some("1"),
                    true,
                    orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                    orders::BlindIndexKeyResolution::for_key([0x11; 32]),
                );
                assert!(rep.effective_production);
                assert!(
                    rep.problems
                        .iter()
                        .any(|p| p.contains("S3NOMI_ALLOW_DEV must not be enabled in production")),
                    "expected S3NOMI_ALLOW_DEV rejection in production, got: {:?}",
                    rep.problems
                );
            }

            let bad_allow_dev = evaluate_startup_config_for_build(
                &Env::DEV,
                &dev_stripe,
                &dev_admin,
                &dev_legal,
                &dev_app_rel,
                None,
                Some("maybe"),
                true,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(bad_allow_dev.effective_production);
            assert!(
                bad_allow_dev
                    .problems
                    .iter()
                    .any(|p| p.contains("S3NOMI_ALLOW_DEV has unrecognized value"))
            );

            dev_srv.abort();
            prod_srv.abort();
            to_srv.abort();
            slow_stripe_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn full_router_ssr_routes_trailing_slashes_canonical_og_robots_favicon_and_link_integrity()
         {
            use sha2::Digest;
            use std::collections::{HashMap, HashSet};
            use std::path::Path;

            // 1. Repository asset & scratch-file hygiene invariants (`2.4.3`)
            let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
            assert!(
                !manifest_dir.join("nots").exists(),
                "dead scratch file 'nots' must not exist in repository root"
            );
            assert!(
                !manifest_dir.join("public/s3nomi_snake_icon.svg").exists(),
                "duplicate unused public/s3nomi_snake_icon.svg must not exist"
            );
            assert!(
                !manifest_dir
                    .join("public/s3nomi_snake_icon_animated.svg")
                    .exists(),
                "unused 53.5 KB public/s3nomi_snake_icon_animated.svg must not exist"
            );

            // Verify README.md relative file & heading anchor links and $100/year pricing parity (6.5)
            let readme = std::fs::read_to_string(manifest_dir.join("README.md")).unwrap();
            assert!(
                !readme.contains("$89"),
                "README.md must not mention stale $89"
            );
            assert!(
                !readme.contains("$7.42"),
                "README.md must not mention stale $7.42"
            );
            assert!(
                readme.contains("$100/year"),
                "README.md must state $100/year"
            );
            assert!(readme.contains("$100/yr"), "README.md must state $100/yr");
            let mut rest_md = readme.as_str();
            while let Some(open) = rest_md.find("](") {
                let after = &rest_md[open + 2..];
                let Some(close) = after.find(')') else {
                    break;
                };
                let target = after[..close].trim();
                if !target.starts_with("http://")
                    && !target.starts_with("https://")
                    && !target.starts_with("mailto:")
                    && !target.starts_with('#')
                {
                    let rel = target.split('#').next().unwrap_or("");
                    if !rel.is_empty() {
                        assert!(
                            manifest_dir.join(rel).exists(),
                            "broken relative link in README.md: {target}"
                        );
                    }
                }
                rest_md = &after[close + 1..];
            }

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_2_4_full_ssr_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mock_stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mock_stripe_addr = mock_stripe_listener.local_addr().unwrap();
            let mock_stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions/{id}",
                    get(|| async { StatusCode::NOT_FOUND }),
                );
                let _ = axum::serve(mock_stripe_listener, app).await;
            });

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_2_4")).await;
            st.leptos.env = Env::PROD;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.api_base = format!("http://{mock_stripe_addr}");
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_2_4_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_2_4_secret"));

            let app = build_app_router(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(
                    listener,
                    app,
                    HttpServerLimits::default(),
                    std::future::pending(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // 2. `/robots.txt` & `/favicon.svg` serve cleanly via `GET` and `HEAD` even without `target/site/` (`2.4.3`, `2.9.2`)
            let robots_head = client
                .head(format!("http://{addr}/robots.txt"))
                .send()
                .await
                .unwrap();
            assert_eq!(robots_head.status(), reqwest::StatusCode::OK);
            assert_eq!(
                robots_head
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("text/plain; charset=utf-8")
            );
            let robots_resp = client
                .get(format!("http://{addr}/robots.txt"))
                .send()
                .await
                .unwrap();
            assert_eq!(robots_resp.status(), reqwest::StatusCode::OK);
            let robots_body = robots_resp.text().await.unwrap();
            assert!(robots_body.contains("User-agent: *"));
            assert!(robots_body.contains("Disallow: /welcome"));
            for loc in PREFIXED_LOCALES {
                assert!(
                    robots_body.contains(&format!("Disallow: {}/welcome", loc.path_prefix())),
                    "robots.txt missing Disallow for {}/welcome",
                    loc.path_prefix()
                );
            }
            assert!(robots_body.contains("Disallow: /api/"));
            assert!(robots_body.contains("Disallow: /checkout"));
            assert!(robots_body.contains("Disallow: /stripe/"));

            let fav_head = client
                .head(format!("http://{addr}/favicon.svg"))
                .send()
                .await
                .unwrap();
            assert_eq!(fav_head.status(), reqwest::StatusCode::OK);
            let fav_resp = client
                .get(format!("http://{addr}/favicon.svg"))
                .send()
                .await
                .unwrap();
            assert_eq!(fav_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                fav_resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("image/svg+xml")
            );
            let fav_csp = fav_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let fav_svg = fav_resp.text().await.unwrap();
            assert!(
                fav_svg.contains("@media (prefers-color-scheme:dark)"),
                "favicon.svg must include dark-mode styling"
            );
            let (_, after_style) = fav_svg.split_once("<style>").expect("favicon <style>");
            let (css_text, _) = after_style
                .split_once("</style>")
                .expect("favicon </style>");
            let expected_hash = base64_encode_32(&sha2::Sha256::digest(css_text.as_bytes()).into());
            assert!(
                fav_csp.contains(&format!("style-src 'sha256-{expected_hash}'"))
                    && fav_csp.contains("script-src 'none'"),
                "image/svg+xml CSP must authorize exact favicon <style> SHA-256 hash instead of blocking with style-src 'none': {fav_csp}"
            );

            // `/pkg/s3nomi_site.css` serves cleanly via `GET` and `HEAD` with `text/css` + `CSS_ASSET_CSP` even without `target/site/` (`3.11.1`)
            let css_head = client
                .head(format!("http://{addr}/pkg/s3nomi_site.css"))
                .send()
                .await
                .unwrap();
            assert_eq!(css_head.status(), reqwest::StatusCode::OK);
            assert_eq!(
                css_head
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("text/css; charset=utf-8")
            );
            let css_resp = client
                .get(format!("http://{addr}/pkg/s3nomi_site.css"))
                .send()
                .await
                .unwrap();
            assert_eq!(css_resp.status(), reqwest::StatusCode::OK);
            let css_csp = css_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                css_csp.contains("style-src 'self'") && css_csp.contains("script-src 'none'"),
                "unexpected CSS CSP: {css_csp}"
            );
            let css_body = css_resp.text().await.unwrap();
            assert!(
                css_body.contains("--ui-border:") && css_body.contains(".table-scroll"),
                "served stylesheet must match embedded style/main.css"
            );

            // 3. Every public SSR route across all 6 locales (`54` routes total) renders `200 OK` (`GET` & `HEAD`)
            //    with single `<title>`, single `<meta name="description">`, exact `<html lang dir>`, `<meta name="s3nomi-locale">`,
            //    exact `<link rel="canonical">`, `7` `hreflang` alternates, OpenGraph metadata, and aligned CSP nonces (`2.4.1`, `2.4.3`, `2.9.3`, `6.16`)
            let base_public_routes = [
                "/",
                "/pricing",
                "/download",
                "/docs",
                "/mission",
                "/faq",
                "/terms",
                "/privacy",
                "/law-enforcement",
            ];
            let mut rendered_pages: HashMap<String, String> = HashMap::new();

            for (loc_idx, loc) in ALL_LOCALES.into_iter().enumerate() {
                // Distinct per-locale IP so `54 * 2 = 108` HEAD+GET probes do not trip a single IP's 60-burst SSR bucket.
                let client_ip = format!("198.51.100.{}", 10 + loc_idx);
                for base_path in base_public_routes {
                    let path = loc.localize_path(base_path);
                    let expected_canonical = format!("https://s3nomi.net{path}");
                    let head_r = client
                        .head(format!("http://{addr}{path}"))
                        .header("x-real-ip", &client_ip)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(head_r.status(), reqwest::StatusCode::OK, "HEAD {path}");

                    let get_r = client
                        .get(format!("http://{addr}{path}"))
                        .header("x-real-ip", &client_ip)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(get_r.status(), reqwest::StatusCode::OK, "GET {path}");
                    assert_eq!(
                        get_r
                            .headers()
                            .get("referrer-policy")
                            .and_then(|v| v.to_str().ok()),
                        Some("strict-origin-when-cross-origin"),
                        "path={path}"
                    );
                    let csp = get_r
                        .headers()
                        .get("content-security-policy")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                    let nonce = extract_csp_nonce_from_header(&csp).expect("HTML CSP nonce");

                    let html = get_r.text().await.unwrap();
                    assert!(
                        html.contains(&format!(
                            "<html lang=\"{}\" dir=\"{}\">",
                            loc.code(),
                            loc.dir()
                        )),
                        "missing <html lang=\"{}\" dir=\"{}\"> on {path}",
                        loc.code(),
                        loc.dir()
                    );
                    assert!(
                        html.contains(&format!(
                            "name=\"s3nomi-locale\" content=\"{}\"",
                            loc.code()
                        )),
                        "missing s3nomi-locale hydration meta on {path}"
                    );
                    assert_eq!(
                        html.matches("<title>").count(),
                        1,
                        "expected single <title> on {path}"
                    );
                    assert_eq!(
                        html.matches("name=\"description\"").count(),
                        1,
                        "expected single <meta name=\"description\"> on {path}"
                    );
                    assert!(
                        html.contains(&format!("href=\"{expected_canonical}\""))
                            && html.contains("rel=\"canonical\""),
                        "missing canonical {expected_canonical} on {path}"
                    );
                    assert!(
                        html.contains(&format!(
                            "property=\"og:url\" content=\"{expected_canonical}\""
                        )),
                        "missing og:url {expected_canonical} on {path}"
                    );
                    assert!(
                        html.contains(&format!(
                            "property=\"og:locale\" content=\"{}\"",
                            loc.og_locale()
                        )),
                        "missing og:locale {} on {path}",
                        loc.og_locale()
                    );
                    assert!(
                        html.contains("property=\"og:site_name\" content=\"S3nomi\"")
                            && html.contains("property=\"og:type\" content=\"website\"")
                            && html.contains("property=\"og:title\"")
                            && html.contains("property=\"og:description\""),
                        "missing OpenGraph tags on {path}"
                    );
                    for alt_loc in ALL_LOCALES {
                        let alt_href =
                            format!("https://s3nomi.net{}", alt_loc.localize_path(base_path));
                        assert!(
                            html.split("<link ")
                                .skip(1)
                                .filter_map(|s| s.split('>').next())
                                .any(|attrs| attrs.contains("rel=\"alternate\"")
                                    && attrs.contains(&format!("hreflang=\"{}\"", alt_loc.code()))
                                    && attrs.contains(&format!("href=\"{alt_href}\""))),
                            "missing hreflang={} on {path}",
                            alt_loc.code()
                        );
                    }
                    let x_default_href = format!(
                        "https://s3nomi.net{}",
                        SiteLocale::En.localize_path(base_path)
                    );
                    assert!(
                        html.split("<link ")
                            .skip(1)
                            .filter_map(|s| s.split('>').next())
                            .any(|attrs| attrs.contains("rel=\"alternate\"")
                                && attrs.contains("hreflang=\"x-default\"")
                                && attrs.contains(&format!("href=\"{x_default_href}\""))),
                        "missing hreflang=x-default on {path}"
                    );
                    assert!(
                        html.contains("name=\"s3nomi-site-url\" content=\"https://s3nomi.net\""),
                        "missing s3nomi-site-url hydration meta on {path}"
                    );
                    assert!(
                        !html.contains("noindex"),
                        "public route {path} must be indexable"
                    );
                    for sn in extract_script_nonces_from_html(&html) {
                        assert_eq!(sn.as_deref(), Some(nonce.as_str()), "nonce on {path}");
                    }
                    rendered_pages.insert(path, html);
                }
            }
            assert_eq!(
                rendered_pages.len(),
                54,
                "expected 6 locales * 9 public routes = 54 rendered pages"
            );

            // 4. Cross-page internal link & `#fragment` integrity check across all public SSR pages!
            let mut verified_links = 0usize;
            for (src_path, html) in &rendered_pages {
                let mut scan = html.as_str();
                while let Some(idx) = scan.find("href=\"") {
                    let after = &scan[idx + "href=\"".len()..];
                    let Some(end) = after.find('"') else {
                        break;
                    };
                    let href = &after[..end];
                    scan = &after[end + 1..];

                    if href.starts_with("http://")
                        || href.starts_with("https://")
                        || href.starts_with("mailto:")
                        || href.starts_with("/pkg/")
                        || href == "/favicon.svg"
                    {
                        continue;
                    }
                    if let Some(frag) = href.strip_prefix('#') {
                        assert!(
                            html.contains(&format!("id=\"{frag}\"")),
                            "page {src_path} links to missing local anchor #{frag}"
                        );
                        verified_links += 1;
                    } else if href.starts_with('/') {
                        let (target_path, frag_opt) = match href.split_once('#') {
                            Some((p, f)) => (if p.is_empty() { "/" } else { p }, Some(f)),
                            None => (href, None),
                        };
                        let target_html = rendered_pages.get(target_path).unwrap_or_else(|| {
                            panic!(
                                "page {src_path} contains internal link '{href}' to unrendered/unknown public route '{target_path}'"
                            )
                        });
                        if let Some(frag) = frag_opt {
                            assert!(
                                target_html.contains(&format!("id=\"{frag}\"")),
                                "page {src_path} links to '{href}', but target page '{target_path}' has no id=\"{frag}\""
                            );
                        }
                        verified_links += 1;
                    }
                }
            }
            assert!(
                verified_links >= 360,
                "expected to verify >= 360 internal nav/switcher/body/TOC links across 54 SSR pages, got {verified_links}"
            );

            // 5. Regression test for `2.9.1`: Trailing-slash public routes (`/pricing/`, `/docs/`, `/mission/`,
            //    `/faq/`, `/terms/`, `/privacy/`, `/healthz/`) redirect cleanly (`308 Permanent Redirect`)
            //    instead of returning `404 Not Found` via `file_and_error_handler_with_context`!
            let trailing_cases = [
                ("/pricing/", "/pricing"),
                (
                    "/pricing/?topup_error=invalid_key",
                    "/pricing?topup_error=invalid_key",
                ),
                ("/download/", "/download"),
                ("/app", "/download"),
                ("/app/", "/download"),
                ("/docs/", "/docs"),
                ("/mission/", "/mission"),
                ("/faq/", "/faq"),
                ("/terms/", "/terms"),
                ("/privacy/", "/privacy"),
                ("/law-enforcement/", "/law-enforcement"),
                ("/healthz/", "/healthz"),
            ];
            for (req_uri, expected_loc) in trailing_cases {
                let r = client
                    .get(format!("http://{addr}{req_uri}"))
                    .header("x-real-ip", "198.51.100.99")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::PERMANENT_REDIRECT,
                    "trailing-slash {req_uri} must return 308 Permanent Redirect, not 404"
                );
                assert_eq!(
                    r.headers().get("location").and_then(|v| v.to_str().ok()),
                    Some(expected_loc),
                    "req_uri={req_uri}"
                );
            }

            // 6. Sensitive `/welcome` & `/api/order-status` & `404` enforce `noindex` (`X-Robots-Tag` + `<meta name="robots">`)
            //    and NEVER echo `session_id` into `<link rel="canonical">` or `og:url` (`2.9.3`)!
            let welcome_resp = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_secret_capability_token_12345"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(welcome_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                welcome_resp
                    .headers()
                    .get("x-robots-tag")
                    .and_then(|v| v.to_str().ok()),
                Some("noindex, nofollow, noarchive, nosnippet")
            );
            let welcome_html = welcome_resp.text().await.unwrap();
            assert!(welcome_html.contains("name=\"robots\" content=\"noindex, nofollow\""));
            assert!(!welcome_html.contains("rel=\"canonical\""));
            assert!(!welcome_html.contains("property=\"og:url\""));
            assert!(
                !welcome_html.contains("cs_live_secret_capability_token_12345"),
                "unknown/not-found session_id must not be echoed into /welcome meta or body"
            );

            // Standalone error page from `POST /welcome/claim-secret` also carries `X-Robots-Tag`,
            // `<meta name="robots" content="noindex, nofollow">`, and the inline `s3nomi-snake-icon` SVG!
            let standalone_err = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(standalone_err.status(), reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(
                standalone_err
                    .headers()
                    .get("x-robots-tag")
                    .and_then(|v| v.to_str().ok()),
                Some("noindex, nofollow, noarchive, nosnippet")
            );
            let standalone_html = standalone_err.text().await.unwrap();
            assert!(standalone_html.contains("name=\"robots\" content=\"noindex, nofollow\""));
            assert!(standalone_html.contains("id=\"s3nomi-snake-icon\""));
            assert!(standalone_html.contains("href=\"/download\">Download</a>"));

            // 7. Regression test for `3.1` & `3.7`: `/download` exposes all 6 platforms + SHA256SUMS + hydration metas,
            //    and `GET /welcome` + `POST /welcome/claim-secret` (`html` & `env`) render `s3nomi_app` Connection & Vault
            //    onboarding with the `Tenant ID` (`s3nomi-v3-argon2id-tenant-salt`) backup warning and tab-safe links!
            let dl_html = rendered_pages.get("/download").expect("/download rendered");
            assert!(
                dl_html.contains("name=\"s3nomi-web-app-url\" content=\"https://app.s3nomi.net\"")
            );
            assert!(dl_html.contains(
                "name=\"s3nomi-releases-url\" content=\"https://releases.s3nomi.net/v1.0.0\""
            ));
            assert!(dl_html.contains("name=\"s3nomi-app-version\" content=\"1.0.0\""));
            assert!(dl_html.contains("s3nomi-app-1.0.0-linux-x86_64.tar.gz"));
            assert!(dl_html.contains("s3nomi-app-1.0.0-macos-universal.dmg"));
            assert!(dl_html.contains("s3nomi-app-1.0.0-windows-x86_64.zip"));
            assert!(dl_html.contains("s3nomi-app-1.0.0-android-universal.apk"));
            assert!(dl_html.contains("release-manifest.v1.json"));
            assert!(!dl_html.contains("SHA256SUMS.asc"));
            assert!(dl_html.contains(RELEASE_ROOT_COMPOSITE_FINGERPRINT));
            assert!(dl_html.contains(RELEASE_AUTONOMI_POINTER_WITNESS));
            assert!(dl_html.contains(CODEBERG_RELEASES_MIRROR_URL));
            assert!(dl_html.contains("s3nomi-cli self-verify"));
            assert!(dl_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
            assert!(dl_html.contains("s3nomi-v3-argon2id-tenant-salt"));

            let results_path = format!("{orders_path}.results.jsonl");
            let now_ts = orders::current_unix_secs();
            let sub_html_rec = serde_json::json!({
                "event_id": "evt_3_1_html",
                "session_id": "cs_live_3_1_onboarding_html_12345",
                "order_type": "subscription",
                "tenant_id": "cus_CaseSensitiveSalt99",
                "bucket": "s3nomi-cus-salt99",
                "access_key": "AKIASALT990123456789",
                "secret_key": "SECRET_3_1_HTML_CLAIM_KEY_0123456789ABCD",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_ts
            });
            let sub_env_rec = serde_json::json!({
                "event_id": "evt_3_1_env",
                "session_id": "cs_live_3_1_onboarding_env_123456",
                "order_type": "subscription",
                "tenant_id": "cus_EnvSalt77",
                "bucket": "s3nomi-cus-env77",
                "access_key": "AKIAENV7701234567890",
                "secret_key": "SECRET_3_1_ENV_CLAIM_KEY_0123456789ABCDE",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts
            });
            std::fs::write(&results_path, format!("{sub_html_rec}\n{sub_env_rec}\n")).unwrap();

            let pre_claim_welcome = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_1_onboarding_html_12345"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(pre_claim_welcome.contains("id=\"app-quickstart\""));
            assert!(pre_claim_welcome.contains("Quickstart with the S3nomi App"));
            assert!(pre_claim_welcome.contains("cus_CaseSensitiveSalt99"));
            assert!(pre_claim_welcome.contains("s3nomi-v3-argon2id-tenant-salt"));
            assert!(pre_claim_welcome.contains("Connect to Gateway"));
            assert!(pre_claim_welcome.contains(
                "href=\"/download#platforms\" target=\"_blank\" rel=\"noopener noreferrer\""
            ));
            assert!(pre_claim_welcome.contains(
                "href=\"https://app.s3nomi.net\" target=\"_blank\" rel=\"noopener noreferrer\""
            ));

            let claimed_html = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_live_3_1_onboarding_html_12345&format=html")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(claimed_html.contains("SECRET_3_1_HTML_CLAIM_KEY_0123456789ABCD"));
            assert!(claimed_html.contains("Quickstart with AWS CLI"));
            assert!(claimed_html.contains("Quickstart with the S3nomi App"));
            assert!(claimed_html.contains("cus_CaseSensitiveSalt99"));
            assert!(claimed_html.contains("s3nomi-v3-argon2id-tenant-salt"));
            assert!(claimed_html.contains("Start Local S3nomi Server"));
            assert!(claimed_html.contains(
                "href=\"/download#platforms\" target=\"_blank\" rel=\"noopener noreferrer\""
            ));
            assert!(claimed_html.contains(
                "href=\"https://app.s3nomi.net\" target=\"_blank\" rel=\"noopener noreferrer\""
            ));
            assert!(claimed_html.contains("10 GiB quota top-up"));
            assert!(claimed_html.contains("s3nomi-cli"));
            assert!(claimed_html.contains("open-share"));
            assert!(claimed_html.contains("audit-web"));
            assert!(claimed_html.contains("SIV"));
            assert!(claimed_html.contains("rclone crypt"));
            assert!(claimed_html.contains("filename_encryption = standard"));
            assert!(claimed_html.contains("--require-opaque-keys"));
            assert!(
                claimed_html.contains("sn-&lt;16-char-base32&gt;")
                    || claimed_html.contains("sn-<16-char-base32>")
            );
            assert!(claimed_html.contains("8.4 GiB (9019431321 bytes)"));
            assert!(claimed_html.contains("100.0 GiB (107374182400 bytes)"));
            assert!(!claimed_html.contains("10 GB"));
            assert!(!claimed_html.contains("8.4 GB"));
            assert!(!claimed_html.contains("100.0 GB"));
            // 6.12 Zero-JS claimed HTML positive assertions
            assert!(claimed_html.contains("age-keygen -pq"));
            assert!(claimed_html.contains("age1pq1..."));
            assert!(claimed_html.contains("20 random Diceware/EFF words"));
            assert!(claimed_html.contains("256 bits of entropy"));
            assert!(claimed_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
            assert!(claimed_html.contains("Ed25519 + ML-DSA-65"));
            assert!(!claimed_html.contains("age -pq"));

            // Verify custom `S3NOMI_WEB_APP_URL` propagates across all 3 slots of Zero-JS `render_claimed_credentials_response`
            let custom_zerojs_resp = render_claimed_credentials_response(
                orders::ClaimedCredentials {
                    metadata: orders::ProvisionedOrderMetadata {
                        event_id: "evt_6_12_custom_vault".into(),
                        session_id: "cs_live_6_12_custom_vault".into(),
                        invoice_id: String::new(),
                        order_type: "subscription".into(),
                        tenant_id: "cus_CustomVault612".into(),
                        bucket: "sn-a7k9m2p4q8r3t5v2".into(),
                        access_key: "AKIACUSTOMVAULT61200".into(),
                        endpoint_url: "https://s3.s3nomi.net".into(),
                        quota_gb: 100,
                        monthly_quota_bytes: 9_019_431_321,
                        yearly_quota_bytes: 107_374_182_400,
                        secret_claimable: false,
                        secret_key_burned: true,
                        secret_key_claimed: true,
                        secret_authenticated: true,
                        revoked: false,
                    },
                    secret_key: Zeroizing::new("CUSTOM_VAULT_612_SECRET_0123456789ABCDEF".into()),
                },
                "html",
                &LegalConfig::default(),
                &AppReleaseConfig {
                    web_app_url: "https://vault.s3nomi.net".into(),
                    ..Default::default()
                },
            );
            assert_eq!(custom_zerojs_resp.status(), StatusCode::OK);
            let custom_zerojs_html = String::from_utf8(
                axum::body::to_bytes(custom_zerojs_resp.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                custom_zerojs_html.contains("Web Vault (<code>https://vault.s3nomi.net</code>)")
            );
            assert!(custom_zerojs_html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"));
            assert!(custom_zerojs_html.contains("href=\"https://vault.s3nomi.net\""));
            assert!(!custom_zerojs_html.contains("https://app.s3nomi.net"));

            let post_claim_welcome = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_1_onboarding_html_12345"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(post_claim_welcome.contains("Your S3nomi Account Is Active"));
            assert!(post_claim_welcome.contains("id=\"app-quickstart\""));
            assert!(post_claim_welcome.contains("s3nomi-v3-argon2id-tenant-salt"));

            let claimed_env = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_live_3_1_onboarding_env_123456&format=env")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(claimed_env.contains("s3nomi-v3-argon2id-tenant-salt"));
            assert!(claimed_env.contains("sn-<16-char-base32>"));
            assert!(claimed_env.contains("s3nomi-cli"));
            assert!(claimed_env.contains("filename_encryption = standard"));
            assert!(claimed_env.contains("--require-opaque-keys"));
            assert!(claimed_env.contains("export S3NOMI_TENANT_ID='cus_EnvSalt77'"));

            // Also verify `sn-<16-char-base32>` provisioned accounts render zero `s3nomi-cus-` strings across
            // `/welcome` SSR, Zero-JS `POST /welcome/claim-secret` HTML, and `.env` output (`6.3`).
            let sub_sn_rec = serde_json::json!({
                "event_id": "evt_6_3_sn_html",
                "session_id": "cs_live_6_3_sn_bucket_000001",
                "order_type": "subscription",
                "tenant_id": "cus_Sn63Tenant",
                "bucket": "sn-a7k9m2p4q8r3t5v2",
                "access_key": "AKIASN63001234567890",
                "secret_key": "SECRET_6_3_SN_CLAIM_KEY_0123456789ABCDEF",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts
            });
            let sub_sn_env_rec = serde_json::json!({
                "event_id": "evt_6_3_sn_env",
                "session_id": "cs_live_6_3_sn_env_000000002",
                "order_type": "subscription",
                "tenant_id": "cus_Sn63EnvTenant",
                "bucket": "sn-b8m2n4p6q9r3t7v5",
                "access_key": "AKIASN63ENV123456789",
                "secret_key": "SECRET_6_3_SN_ENV_KEY_0123456789ABCDEF01",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts
            });
            std::fs::write(&results_path, format!("{sub_sn_rec}\n{sub_sn_env_rec}\n")).unwrap();
            let pre_claim_sn = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_6_3_sn_bucket_000001"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(pre_claim_sn.contains("sn-a7k9m2p4q8r3t5v2"));
            assert!(!pre_claim_sn.contains("s3nomi-cus-"));
            let claimed_sn_html = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_live_6_3_sn_bucket_000001&format=html")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(claimed_sn_html.contains("sn-a7k9m2p4q8r3t5v2"));
            assert!(!claimed_sn_html.contains("s3nomi-cus-"));
            let claimed_sn_env = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("session_id=cs_live_6_3_sn_env_000000002&format=env")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(claimed_sn_env.contains("export S3NOMI_BUCKET='sn-b8m2n4p6q9r3t7v5'"));
            assert!(!claimed_sn_env.contains("s3nomi-cus-"));

            // Unknown paths (both with and without trailing slash) still return `404 Not Found` with `noindex, nofollow`!
            let mut seen_404 = HashSet::new();
            for unknown in ["/definitely-not-a-route", "/definitely-not-a-route/"] {
                let r = client
                    .get(format!("http://{addr}{unknown}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND, "uri={unknown}");
                let body = r.text().await.unwrap();
                assert!(body.contains("Page not found"));
                assert!(body.contains("name=\"robots\" content=\"noindex, nofollow\""));
                assert!(!body.contains("rel=\"canonical\""));
                seen_404.insert(unknown);
            }
            assert_eq!(seen_404.len(), 2);

            srv.abort();
            mock_stripe_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn welcome_3_2_and_3_8_noscript_backoff_timeout_support_api_refetch_and_tab_safe_claim()
         {
            // Mock Stripe server returning 503 on `cs_live_3_2_stripe_503_check_12345` to test
            // `GET /welcome` (`503`) vs hydrated `POST /api/get_welcome_order_view` (`200 OK` structured retry)
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions/{id}",
                    get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
                );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_3_2_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_3_2")).await;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_3_2_test_key"));
            st.stripe.api_base = format!("http://{stripe_addr}");

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn({
                let r = build_app_router(st.clone());
                async move {
                    let _ = axum::serve(listener, r).await;
                }
            });
            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Queue a pending subscription order (`cs_live_3_2_pending_session_0001`):
            //    - `poll=0` emits `<noscript><meta http-equiv="refresh" content="3;url=..." /></noscript>`
            //      inside `<head>` BEFORE `<!--HEAD-->`, strips internal header, emits zero bare `<meta>`
            //      refresh outside `<noscript>`, and renders `<form method="get" action="/welcome">` button!
            st.orders
                .append(
                    "evt_3_2_pending".into(),
                    &serde_json::json!({
                        "event_id": "evt_3_2_pending",
                        "session_id": "cs_live_3_2_pending_session_0001",
                        "order_type": "subscription"
                    }),
                )
                .await
                .unwrap();

            let head_pending = client
                .head(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_pending_session_0001"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(head_pending.status(), reqwest::StatusCode::OK);
            assert!(
                head_pending
                    .headers()
                    .get(s3nomi_site::app::INTERNAL_NOSCRIPT_REFRESH_HEADER)
                    .is_none(),
                "internal noscript coordination header must never leak on HEAD"
            );

            let poll0_resp = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_pending_session_0001"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(poll0_resp.status(), reqwest::StatusCode::OK);
            assert!(
                poll0_resp
                    .headers()
                    .get(s3nomi_site::app::INTERNAL_NOSCRIPT_REFRESH_HEADER)
                    .is_none(),
                "internal noscript coordination header must never leak on GET"
            );
            let poll0_html = poll0_resp.text().await.unwrap();
            let head_end = poll0_html.find("</head>").unwrap();
            let head_slice = &poll0_html[..head_end];
            assert!(
                head_slice.contains(
                    "<noscript><meta http-equiv=\"refresh\" content=\"3;url=/welcome?session_id=cs_live_3_2_pending_session_0001&amp;poll=1\" /></noscript>"
                ),
                "expected <noscript> 3s backoff refresh in <head>, got:\n{head_slice}"
            );
            assert_eq!(
                head_slice.matches("http-equiv=\"refresh\"").count(),
                1,
                "must not emit any bare non-<noscript> meta refresh tag"
            );
            assert!(
                head_slice.find("<noscript>").unwrap() < head_slice.find("<!--HEAD-->").unwrap(),
                "<noscript> refresh must precede <!--HEAD--> to preserve leptos_meta hydration cursor"
            );
            assert!(poll0_html.contains("action=\"/welcome\""));
            assert!(poll0_html.contains(">Refresh credentials now</button>"));
            assert!(!poll0_html.contains("taking longer than expected"));

            // `poll=3` escalates backoff delay to `8s` (`poll=4`) and renders check progress
            let poll3_html = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_pending_session_0001&poll=3"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(poll3_html.contains(
                "content=\"8;url=/welcome?session_id=cs_live_3_2_pending_session_0001&amp;poll=4\""
            ));
            assert!(poll3_html.contains("automatic check 3 of 7"));

            // `poll=7` (>= 60s elapsed!) halts `<noscript>` auto-refresh and shows support instructions!
            let poll7_html = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_pending_session_0001&poll=7"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(
                !poll7_html.contains("http-equiv=\"refresh\""),
                "after bounded ~60s backoff, /welcome must stop auto-reloading"
            );
            assert!(poll7_html.contains("taking longer than expected"));
            assert!(poll7_html.contains("mailto:info@s3nomi.net"));
            assert!(poll7_html.contains("cs_live_3_2_pending_session_0001"));
            assert!(poll7_html.contains(">Refresh credentials now</button>"));

            // 2. Regression test for `3.8.1`: On upstream `503`, `GET /welcome` returns HTTP `503`
            //    for No-JS/crawlers, while hydrated `POST /api/get_welcome_order_view` returns
            //    HTTP `200 OK` with `["temporarily_unavailable", ..., "5"]` so `server_fn` never
            //    drops into `Err(ServerFnError)` and wipes the customer's provisioning screen!
            st.stripe_lookup_guard
                .record_minted_session("cs_live_3_2_stripe_503_check_12345");
            let get_503 = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_stripe_503_check_12345"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(get_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

            let server_fn_path =
                <s3nomi_site::app::GetWelcomeOrderView as leptos::server_fn::ServerFn>::PATH;
            let refetch_200 = client
                .post(format!("http://{addr}{server_fn_path}"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_3_2_stripe_503_check_12345")
                .send()
                .await
                .unwrap();
            assert_eq!(
                refetch_200.status(),
                reqwest::StatusCode::OK,
                "POST /api/get_welcome_order_view must return 200 OK on TemporaryError so server_fn decodes WelcomeOrderView"
            );
            let refetch_vec: Vec<String> = refetch_200.json().await.unwrap();
            assert_eq!(refetch_vec[0], "temporarily_unavailable");
            assert_eq!(refetch_vec[11], "5");

            // 3. Provisioned claimable order (`3.2.3`, `3.8.2`, `3.8.3`):
            //    - Pre-claim `GET /welcome` exposes BOTH `value="html"` and `value="env"` submit buttons
            //      without a hidden `format=html` override, and emits zero dead `.copy-btn` elements in SSR!
            //    - `POST /welcome/claim-secret` (`format=html`) keeps `script-src 'none'`, opens header/footer
            //      nav links in `target="_blank" rel="noopener noreferrer"`, and gates `"Back to home"`
            //      inside `<details class="confirm-leave-gate">`!
            //    - Subsequent `410 Gone` HTML error includes `"Return to Welcome summary"` link!
            //    - Hydrated JSON claim (`Content-Type: Application/JSON`, `X-S3nomi-Claim: 1`) succeeds cleanly!
            let now_ts = orders::current_unix_secs();
            let rec_html = serde_json::json!({
                "event_id": "evt_3_2_html",
                "session_id": "cs_live_3_2_claim_html_00000001",
                "order_type": "subscription",
                "tenant_id": "cus_3_2_Html",
                "bucket": "s3nomi-cus-3-2-html",
                "access_key": "AKIA32HTML0123456789",
                "secret_key": "SECRET_3_2_HTML_VALUE_0123456789ABCDEF01",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts
            });
            let rec_json = serde_json::json!({
                "event_id": "evt_3_2_json",
                "session_id": "cs_live_3_2_claim_json_00000002",
                "order_type": "subscription",
                "tenant_id": "cus_3_2_Json",
                "bucket": "s3nomi-cus-3-2-json",
                "access_key": "AKIA32JSON0123456789",
                "secret_key": "SECRET_3_2_JSON_VALUE_0123456789ABCDEF02",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts
            });
            std::fs::write(
                format!("{orders_path}.results.jsonl"),
                format!("{rec_html}\n{rec_json}\n"),
            )
            .unwrap();

            let pre_claim = client
                .get(format!(
                    "http://{addr}/welcome?session_id=cs_live_3_2_claim_html_00000001"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(pre_claim.contains("name=\"format\" value=\"html\""));
            assert!(pre_claim.contains("name=\"format\" value=\"env\""));
            assert!(pre_claim.contains("Download s3nomi-credentials.env"));
            assert!(!pre_claim.contains("type=\"hidden\" name=\"format\""));
            assert!(
                !pre_claim.contains("class=\"copy-btn\""),
                "SSR No-JS HTML must not render dead JS-only Copy buttons prior to hydration"
            );

            let claim_html_resp = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_3_2_claim_html_00000001&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_html_resp.status(), reqwest::StatusCode::OK);
            let claim_csp = claim_html_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(claim_csp.contains("script-src 'none'"));
            let claim_html = claim_html_resp.text().await.unwrap();
            assert!(claim_html.contains("SECRET_3_2_HTML_VALUE_0123456789ABCDEF01"));
            assert!(claim_html.contains("<details class=\"confirm-leave-gate\">"));
            assert!(claim_html.contains("I have saved my AWS_SECRET_ACCESS_KEY"));
            assert!(
                claim_html.contains(
                    "<a href=\"/pricing\" target=\"_blank\" rel=\"noopener noreferrer\">Pricing</a>"
                ),
                "standalone one-time secret page must open nav links in new tab"
            );

            let replay_html_resp = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_3_2_claim_html_00000001&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(replay_html_resp.status(), reqwest::StatusCode::GONE);
            let replay_html = replay_html_resp.text().await.unwrap();
            assert!(replay_html.contains(
                "href=\"/welcome?session_id=cs_live_3_2_claim_html_00000001\">Return to Welcome summary</a>"
            ));

            let claim_json_resp = client
                .post(format!("http://{addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "Application/JSON; charset=utf-8")
                .header("accept", "Application/JSON")
                .body(
                    serde_json::json!({
                        "session_id": "cs_live_3_2_claim_json_00000002",
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(claim_json_resp.status(), reqwest::StatusCode::OK);
            let claim_json: serde_json::Value = claim_json_resp.json().await.unwrap();
            assert_eq!(claim_json["status"], "claimed");
            assert_eq!(
                claim_json["secret_key"],
                "SECRET_3_2_JSON_VALUE_0123456789ABCDEF02"
            );
            assert_eq!(claim_json["tenant_id"], "cus_3_2_Json");

            srv.abort();
            stripe_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn billing_portal_and_key_rotation_3_3_and_3_9_end_to_end_security_and_recovery() {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let admin_calls = Arc::new(AtomicUsize::new(0));
            let rotate_calls = Arc::new(AtomicUsize::new(0));
            let rotate_supported = Arc::new(AtomicBool::new(false));
            let ac_srv = admin_calls.clone();
            let rc_srv = rotate_calls.clone();
            let rs_srv = rotate_supported.clone();

            // 1. Mock local `s3nomi` admin server handling `validate_key` (`allow_inactive`) and `rotate_key`
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                        let ac = ac_srv.clone();
                        let rc = rc_srv.clone();
                        let rs = rs_srv.clone();
                        async move {
                            ac.fetch_add(1, Ordering::SeqCst);
                            let ot = req["order_type"].as_str().unwrap_or("");
                            let ak = req["access_key"].as_str().unwrap_or("");
                            let sk = req["secret_key"].as_str();

                            if ot == "validate_key" {
                                if ak == "AKIAACTIVE1234567890" {
                                    if sk.is_none()
                                        || sk
                                            == Some("ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF")
                                    {
                                        return (
                                            StatusCode::OK,
                                            axum::Json(serde_json::json!({
                                                "status": "ok",
                                                "order_type": "validate_key",
                                                "tenant_id": "cus_active_sub_3_3"
                                            })),
                                        );
                                    }
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        axum::Json(serde_json::json!({
                                            "error": "Invalid credentials: secret_key does not match access_key"
                                        })),
                                    );
                                }
                                if ak == "AKIAROTATED999999999"
                                    && sk == Some("BRAND_NEW_ROTATED_SECRET_0123456789ABCDE")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_active_sub_3_3"
                                        })),
                                    );
                                }
                                if ak == "AKIAPASTDUE123456789"
                                    && sk == Some("PASTDUE_SECRET_KEY_VALUE_0123456789ABCDE")
                                {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        axum::Json(serde_json::json!({
                                            "error": "Tenant account is deactivated or subscription has expired"
                                        })),
                                    );
                                }
                                if ak == "AKIACLILOCAL12345678"
                                    && sk == Some("CLI_LOCAL_SECRET_VALUE_0123456789ABCDEF0")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cli-manual-tenant-01"
                                        })),
                                    );
                                }
                                if (ak == "AKIASNOPAQUE12345678"
                                    && sk == Some("SN_OPAQUE_SECRET_VALUE_0123456789ABCDEF0"))
                                    || (ak == "AKIASNROTATED7777777"
                                        && sk == Some("SN_OPAQUE_ROTATED_SECRET_0123456789ABCDE"))
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_sn_opaque_6_3"
                                        })),
                                    );
                                }
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({ "error": "Tenant not found" })),
                                );
                            }

                            if ot == "rotate_key" {
                                rc.fetch_add(1, Ordering::SeqCst);
                                if !rs.load(Ordering::SeqCst) {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        axum::Json(serde_json::json!({
                                            "error": "Invalid order_type 'rotate_key': must be 'subscription', 'topup', 'renewal', or 'validate_key'"
                                        })),
                                    );
                                }
                                if ak == "AKIAACTIVE1234567890"
                                    && sk == Some("ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_active_sub_3_3",
                                            "bucket": "s3nomi-cus-3-3",
                                            "access_key": "AKIAROTATED999999999",
                                            "secret_key": "BRAND_NEW_ROTATED_SECRET_0123456789ABCDE",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIAROTATED999999999"
                                    && sk == Some("BRAND_NEW_ROTATED_SECRET_0123456789ABCDE")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_active_sub_3_3",
                                            "bucket": "s3nomi-cus-3-3",
                                            "access_key": "AKIAROTATED888888888",
                                            "secret_key": "SECOND_ROTATED_SECRET_VALUE_0123456789AB",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIASNOPAQUE12345678"
                                    && sk == Some("SN_OPAQUE_SECRET_VALUE_0123456789ABCDEF0")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_sn_opaque_6_3",
                                            "bucket": "sn-a7k9m2p4q8r3t5v2",
                                            "access_key": "AKIASNROTATED7777777",
                                            "secret_key": "SN_OPAQUE_ROTATED_SECRET_0123456789ABCDE",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIASNROTATED7777777"
                                    && sk == Some("SN_OPAQUE_ROTATED_SECRET_0123456789ABCDE")
                                {
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_sn_opaque_6_3",
                                            "bucket": "sn-a7k9m2p4q8r3t5v2",
                                            "access_key": "AKIASNROTATED6666666",
                                            "secret_key": "SN_OPAQUE_ENV_SECRET_0123456789ABCDEF012",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "Invalid credentials: secret_key does not match access_key"
                                    })),
                                );
                            }

                            // If `recover_unclaimed_secret_from_s3nomi` were ever allowed to run after rotation,
                            // `s3nomi` would return the newly rotated key!
                            if ot == "subscription" {
                                return (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "subscription",
                                        "secret_key": "LEAKED_VIA_NEEDS_ADMIN_RECOVERY_BUG"
                                    })),
                                );
                            }

                            (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({})))
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            // 2. Mock Stripe API server (`POST /v1/billing_portal/sessions` & `POST /v1/checkout/sessions`)
            let captured_portal_form = Arc::new(std::sync::Mutex::new(String::new()));
            let cpf_srv = captured_portal_form.clone();
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/billing_portal/sessions",
                        post(move |body: Bytes| {
                            let cpf = cpf_srv.clone();
                            async move {
                                *cpf.lock().unwrap() =
                                    String::from_utf8_lossy(&body).into_owned();
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "bps_live_3_3_ok",
                                        "object": "billing_portal.session",
                                        "livemode": true,
                                        "url": "https://billing.stripe.com/p/session/live_portal_3_3_session"
                                    })),
                                )
                            }
                        }),
                    )
                    .route(
                        "/v1/checkout/sessions",
                        post(|| async {
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": "cs_live_3_3_topup_secretless_123",
                                    "url": "https://checkout.stripe.com/c/pay/cs_live_3_3_topup_secretless_123"
                                })),
                            )
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_3_3_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");

            // Seed a TTL-scrubbed subscription result (`secret_key: null`, `secret_key_claimed: false`) for
            // `cus_active_sub_3_3` (`AKIAACTIVE1234567890`) to test `3.9.3` `NeedsAdminRecovery` protection!
            let now_ts = orders::current_unix_secs();
            let seeded_res = serde_json::json!({
                "event_id": "evt_3_3_seed",
                "session_id": "cs_live_3_3_seeded_session_12345",
                "order_type": "subscription",
                "tenant_id": "cus_active_sub_3_3",
                "bucket": "s3nomi-cus-3-3",
                "access_key": "AKIAACTIVE1234567890",
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": false,
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": now_ts.saturating_sub(1800)
            });
            std::fs::write(&results_path, format!("{seeded_res}\n")).unwrap();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_3_3"),
            )
            .await;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_3_3_test_key"));
            st.stripe.portal_config_id = Some("bpc_live_3_3_cfg".into());
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.app_release.stripe_portal_login_url =
                Some("https://portal.s3nomi.net/p/login/live_custom_domain".into());

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn({
                let r = build_app_router(st.clone());
                async move {
                    let _ = axum::serve(listener, r).await;
                }
            });
            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // A. Regression test for `3.9.1`: Public `/pricing` CSP `form-action` allows BOTH
            //    `https://checkout.stripe.com`, `https://billing.stripe.com`, AND custom `portal_login_origin()`,
            //    and `/robots.txt` disallows `/billing-portal` and `/account/`!
            let pricing_resp = client
                .get(format!("http://{site_addr}/pricing"))
                .send()
                .await
                .unwrap();
            let pricing_csp = pricing_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                pricing_csp.contains(
                    "form-action 'self' https://checkout.stripe.com https://billing.stripe.com https://portal.s3nomi.net"
                ),
                "unexpected /pricing CSP: {pricing_csp}"
            );
            let robots_txt = client
                .get(format!("http://{site_addr}/robots.txt"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(robots_txt.contains("Disallow: /billing-portal"));
            assert!(robots_txt.contains("Disallow: /account/"));

            // B. Cross-origin CSRF & secretless `AKIA` rejection (`3.9.2`):
            //    - Cross-origin POSTs to `/billing-portal` and `/account/rotate-key` return `403` with `no-store` + `no-referrer`!
            //    - Same-origin `POST /billing-portal` with ONLY `access_key_id=AKIAACTIVE1234567890` (empty secret!)
            //      is rejected BEFORE contacting `s3nomi` (`admin_calls == 0`)!
            for (path, expected_return_anchor) in [
                ("/billing-portal", "href=\"/pricing#manage-billing\""),
                ("/account/rotate-key", "href=\"/pricing#rotate-keys\""),
            ] {
                let csrf_resp = client
                    .post(format!("http://{site_addr}{path}"))
                    .header("origin", "https://evil.example")
                    .header("sec-fetch-site", "cross-site")
                    .body("access_key_id=AKIAACTIVE1234567890&secret_access_key=ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF&confirm_rotate=1")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);
                assert_eq!(
                    csrf_resp.headers().get("referrer-policy").unwrap(),
                    "no-referrer"
                );
                assert!(
                    csrf_resp
                        .headers()
                        .get("cache-control")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .contains("no-store")
                );
                let csrf_html = csrf_resp.text().await.unwrap();
                assert!(
                    csrf_html.contains(expected_return_anchor),
                    "guard error page on {path} must return user to {expected_return_anchor}"
                );
            }
            let secretless_portal = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.41")
                .body("access_key_id=AKIAACTIVE1234567890&secret_access_key=")
                .send()
                .await
                .unwrap();
            assert_eq!(secretless_portal.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                secretless_portal.headers().get("location").unwrap(),
                "/pricing?billing_error=invalid_credentials#manage-billing"
            );
            assert_eq!(
                admin_calls.load(Ordering::SeqCst),
                0,
                "secretless billing-portal attempt must NEVER call s3nomi validate_key"
            );

            // C. Cross-endpoint per-`AKIA` secret brute-force protection (`3.9.2`):
            //    `198.51.100.41` already triggered secret backoff on `AKIAACTIVE1234567890` above;
            //    an immediate secret-bearing attempt from a DIFFERENT IP (`198.51.100.42`) on `/account/rotate-key`
            //    is blocked (`429`), while a secretless `$10` top-up on `AKIAACTIVE1234567890` from `198.51.100.43` succeeds!
            let botnet_rotate = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.42")
                .body("access_key_id=AKIAACTIVE1234567890&secret_access_key=WRONG_GUESS_SECRET_0123456789ABCDEF000&confirm_rotate=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                botnet_rotate.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            let legit_secretless_topup = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.43")
                .body("access_key_id=AKIAACTIVE1234567890&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                legit_secretless_topup.status(),
                reqwest::StatusCode::SEE_OTHER
            );

            // Clear backoff via `st.rate_limiter.record_account_mgmt_valid_credentials` so we don't sleep 2s in test
            st.rate_limiter
                .record_account_mgmt_valid_credentials("198.51.100.41", "AKIAACTIVE1234567890");

            // D. Valid `POST /billing-portal` with lowercase `akiaactive...` normalizes key, authenticates secret,
            //    passes `bpc_live_3_3_cfg` + whitelisted `return_url` to Stripe, and redirects `303` to `billing.stripe.com`!
            let ok_portal = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.50")
                .body("access_key_id=akiaactive1234567890&secret_access_key=ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF&return_to=faq")
                .send()
                .await
                .unwrap();
            assert_eq!(ok_portal.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                ok_portal.headers().get("location").unwrap(),
                "https://billing.stripe.com/p/session/live_portal_3_3_session"
            );
            {
                let form = captured_portal_form.lock().unwrap().clone();
                assert!(form.contains("customer=cus_active_sub_3_3"));
                assert!(form.contains("configuration=bpc_live_3_3_cfg"));
                assert!(
                    form.contains("return_url=https%3A%2F%2Fs3nomi.net%2Ffaq%23manage-billing")
                );
            }

            // Inactive/past-due account -> `billing_error=inactive_account`; CLI non-`cus_*` account -> `no_stripe_customer`
            let inactive_portal = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.51")
                .body("access_key_id=AKIAPASTDUE123456789&secret_access_key=PASTDUE_SECRET_KEY_VALUE_0123456789ABCDE")
                .send()
                .await
                .unwrap();
            assert_eq!(
                inactive_portal.headers().get("location").unwrap(),
                "/pricing?billing_error=inactive_account#manage-billing"
            );

            let cli_portal = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.52")
                .body("access_key_id=AKIACLILOCAL12345678&secret_access_key=CLI_LOCAL_SECRET_VALUE_0123456789ABCDEF0")
                .send()
                .await
                .unwrap();
            assert_eq!(
                cli_portal.headers().get("location").unwrap(),
                "/pricing?billing_error=no_stripe_customer#manage-billing"
            );

            // E. `POST /account/rotate-key`:
            //    1. Missing `confirm_rotate` fails non-destructively (`confirm_required`) without calling `s3nomi`,
            //    2. Pre-`5.15` `s3nomi` (`Invalid order_type 'rotate_key'`) maps to `unavailable` (`503` JSON) without locking out the user,
            //    3. Once `rotate_supported == true`, `format=html` returns zero-JS (`script-src 'none'`) one-time credentials,
            //       scrubs `results.jsonl` so `POST /welcome/claim-secret` on `cs_live_3_3_seeded_session_12345` returns `410 Gone`
            //       (`already_claimed` — NEVER leaking via `NeedsAdminRecovery`!), and subsequent hydrated `format=json` rotation works!
            let calls_before_unconfirmed = admin_calls.load(Ordering::SeqCst);
            let unconfirmed = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.60")
                .body("access_key_id=AKIAACTIVE1234567890&secret_access_key=ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(
                unconfirmed.headers().get("location").unwrap(),
                "/pricing?rotate_error=confirm_required#rotate-keys"
            );
            assert_eq!(admin_calls.load(Ordering::SeqCst), calls_before_unconfirmed);

            let unupgraded_json = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.60")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIAACTIVE1234567890",
                        "secret_access_key": "ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                unupgraded_json.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );

            rotate_supported.store(true, Ordering::SeqCst);

            let rot_html_resp = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.60")
                .body("access_key_id=akiaactive1234567890&secret_access_key=ACTIVE_SECRET_KEY_VALUE_0123456789ABCDEF&confirm_rotate=1&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(rot_html_resp.status(), reqwest::StatusCode::OK);
            let rot_csp = rot_html_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(rot_csp.contains("script-src 'none'"));
            assert!(rot_csp.contains("form-action 'self'"));
            let rot_html = rot_html_resp.text().await.unwrap();
            assert!(rot_html.contains("AKIAROTATED999999999"));
            assert!(rot_html.contains("BRAND_NEW_ROTATED_SECRET_0123456789ABCDE"));
            assert!(rot_html.contains("AKIAACTIVE1234567890"));
            assert!(rot_html.contains("cus_active_sub_3_3"));
            assert!(rot_html.contains("<details class=\"confirm-leave-gate\">"));
            assert!(rot_html.contains("href=\"/pricing#rotate-keys\">Return to Pricing</a>"));
            assert!(rot_html.contains("s3nomi-cli"));
            assert!(rot_html.contains("open-share"));
            assert!(rot_html.contains("audit-web"));
            assert!(rot_html.contains("prefix-preserving SIV path encryption"));
            assert!(rot_html.contains("sn-&lt;16-char-base32&gt;"));
            assert!(rot_html.contains("rclone crypt"));
            assert!(rot_html.contains("filename_encryption = standard"));
            assert!(rot_html.contains("--require-opaque-keys"));

            // Regression check for `3.9.3`: Old `/welcome?session_id=cs_live_3_3_seeded_session_12345` MUST NOT
            // trigger `NeedsAdminRecovery` (`LEAKED_VIA_NEEDS_ADMIN_RECOVERY_BUG`), and reflects `AKIAROTATED999999999`!
            let claim_after_rot = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.70")
                .body("session_id=cs_live_3_3_seeded_session_12345&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(claim_after_rot.status(), reqwest::StatusCode::GONE);
            let claim_after_txt = claim_after_rot.text().await.unwrap();
            assert!(!claim_after_txt.contains("LEAKED_VIA_NEEDS_ADMIN_RECOVERY_BUG"));
            assert!(!claim_after_txt.contains("BRAND_NEW_ROTATED_SECRET_0123456789ABCDE"));

            let status_after_rot: serde_json::Value = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_live_3_3_seeded_session_12345"
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(status_after_rot["status"], "provisioned");
            assert_eq!(status_after_rot["access_key"], "AKIAROTATED999999999");
            assert_eq!(status_after_rot["secret_claimable"], false);

            // Immediate chained rotation on the newly minted `AKIAROTATED999999999` within 300s is
            // blocked with `429` (`Retry-After`, `"status": "rate_limited"`) after read-only
            // `validate_key` verification and with ZERO destructive `rotate_key` calls!
            let calls_before_chained_429 = admin_calls.load(Ordering::SeqCst);
            let rotates_before_chained_429 = rotate_calls.load(Ordering::SeqCst);
            let chained_429 = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.60")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIAROTATED999999999",
                        "secret_access_key": "BRAND_NEW_ROTATED_SECRET_0123456789ABCDE",
                        "confirm_rotate": "1",
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(chained_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            let chained_ra: u64 = chained_429
                .headers()
                .get("retry-after")
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((290..=300).contains(&chained_ra));
            let chained_429_json: serde_json::Value = chained_429.json().await.unwrap();
            assert_eq!(chained_429_json["status"], "rate_limited");
            assert_eq!(
                rotate_calls.load(Ordering::SeqCst),
                rotates_before_chained_429,
                "chained rotation on newly minted AKIA within 300s must make 0 destructive rotate_key calls"
            );
            assert_eq!(
                admin_calls.load(Ordering::SeqCst),
                calls_before_chained_429 + 1,
                "chained rotation must authenticate secret via exactly 1 read-only validate_key call"
            );

            // Once 300s elapses, second rotation via hydrated `format=json` (`X-S3nomi-Claim: 1`) succeeds cleanly!
            st.rate_limiter
                .sweep_idle_at(std::time::Instant::now() + Duration::from_secs(301));
            let rot_json_resp = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.60")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIAROTATED999999999",
                        "secret_access_key": "BRAND_NEW_ROTATED_SECRET_0123456789ABCDE",
                        "confirm_rotate": "1",
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(rot_json_resp.status(), reqwest::StatusCode::OK);
            let rot_json: serde_json::Value = rot_json_resp.json().await.unwrap();
            assert_eq!(rot_json["status"], "rotated");
            assert_eq!(rot_json["old_access_key"], "AKIAROTATED999999999");
            assert_eq!(rot_json["access_key"], "AKIAROTATED888888888");
            assert_eq!(
                rot_json["secret_key"],
                "SECOND_ROTATED_SECRET_VALUE_0123456789AB"
            );

            // Verify opaque `sn-<16-char-base32>` tenant rotation in both Zero-JS `format=html` and `format=env`
            // emits zero `s3nomi-cus-` strings while including all `6.3` guidance (`s3nomi-cli`, SIV, `rclone crypt`, `--require-opaque-keys`).
            let rot_sn_html = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.62")
                .body("access_key_id=AKIASNOPAQUE12345678&secret_access_key=SN_OPAQUE_SECRET_VALUE_0123456789ABCDEF0&confirm_rotate=1&format=html")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(rot_sn_html.contains("AKIASNROTATED7777777"));
            assert!(rot_sn_html.contains("sn-a7k9m2p4q8r3t5v2"));
            assert!(rot_sn_html.contains("sn-&lt;16-char-base32&gt;"));
            assert!(rot_sn_html.contains("s3nomi-cli"));
            assert!(rot_sn_html.contains("open-share"));
            assert!(rot_sn_html.contains("audit-web"));
            assert!(rot_sn_html.contains("filename_encryption = standard"));
            assert!(rot_sn_html.contains("--require-opaque-keys"));
            assert!(!rot_sn_html.contains("s3nomi-cus-"));

            st.rate_limiter
                .sweep_idle_at(std::time::Instant::now() + Duration::from_secs(605));
            let rot_sn_env = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.62")
                .body("access_key_id=AKIASNROTATED7777777&secret_access_key=SN_OPAQUE_ROTATED_SECRET_0123456789ABCDE&confirm_rotate=1&format=env")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(rot_sn_env.contains("export S3NOMI_BUCKET='sn-a7k9m2p4q8r3t5v2'\n"));
            assert!(rot_sn_env.contains("sn-<16-char-base32>"));
            assert!(rot_sn_env.contains("s3nomi-cli"));
            assert!(rot_sn_env.contains("filename_encryption = standard"));
            assert!(rot_sn_env.contains("--require-opaque-keys"));
            assert!(!rot_sn_env.contains("s3nomi-cus-"));

            site_srv.abort();
            stripe_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn topup_3_4_and_3_10_case_normalization_distinct_errors_multi_pack_hpp_cache_headers_and_dos_isolation()
         {
            use std::sync::atomic::{AtomicUsize, Ordering};

            let admin_calls = Arc::new(AtomicUsize::new(0));
            let ac_srv = admin_calls.clone();
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                        let ac = ac_srv.clone();
                        async move {
                            ac.fetch_add(1, Ordering::SeqCst);
                            let ak = req["access_key"].as_str().unwrap_or("");
                            let sk = req["secret_key"].as_str();
                            match ak {
                                "AKIAACTIVE1234567890" => {
                                    if let Some(s) = sk
                                        && s != "VALID_TOPUP_SECRET_KEY_0123456789ABCDEF0"
                                    {
                                        return (
                                            StatusCode::BAD_REQUEST,
                                            axum::Json(serde_json::json!({
                                                "error": "Storage error: Invalid credentials: secret_key does not match access_key"
                                            })),
                                        );
                                    }
                                    (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_topup_3_4"
                                        })),
                                    )
                                }
                                "AKIAEXPIRED123456789" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "Annual subscription has expired"
                                    })),
                                ),
                                "AKIAREVOKED123456789" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "API key has been revoked"
                                    })),
                                ),
                                "AKIAINACTIVE12345678" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "Tenant account is deactivated or subscription has expired"
                                    })),
                                ),
                                _ => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "Tenant not found"
                                    })),
                                ),
                            }
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let stripe_forms: Arc<std::sync::Mutex<Vec<String>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            let sf_srv = stripe_forms.clone();
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions",
                    post(move |body: Bytes| {
                        let sf = sf_srv.clone();
                        async move {
                            let s = String::from_utf8_lossy(&body).into_owned();
                            let idx = {
                                let mut g = sf.lock().unwrap();
                                g.push(s);
                                g.len()
                            };
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": format!("cs_test_3_4_pack_{idx:012}"),
                                    "url": format!("https://checkout.stripe.com/c/pay/cs_test_3_4_pack_{idx:012}")
                                })),
                            )
                        }
                    }),
                );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_3_4_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_3_4"),
            )
            .await;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_test_3_4_key_valid_012345"));
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    checkout_global_burst: 3.0,
                    checkout_global_refill_per_sec: 0.01,
                    checkout_per_ip_burst: 5.0,
                    checkout_per_ip_refill_per_sec: 1.0,
                    topup_per_ip_burst: 5.0,
                    topup_per_ip_refill_per_sec: 1.0,
                    topup_per_key_burst: 5.0,
                    topup_per_key_refill_per_sec: 1.0,
                    invalid_key_base_backoff: Duration::from_secs(2),
                    invalid_key_max_backoff: Duration::from_secs(60),
                    ..stripe::EndpointRateLimits::default()
                });

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    site_listener,
                    router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Flooding `POST /checkout/topup` with 6 fake `AKIA...` keys across distinct IPs:
            //    - Redirects to `/pricing?topup_error=invalid_key&ak=...#topup`,
            //    - NEVER consumes `checkout_global` (`burst == 3`), so legitimate `POST /checkout` STILL succeeds!
            for i in 0..6 {
                let fake_resp = client
                    .post(format!("http://{site_addr}/checkout/topup"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", format!("198.51.100.{}", 10 + i))
                    .body(format!(
                        "access_key_id=akiafake0000000000{i:02}&quantity=3&confirm_immediate_provisioning=1"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(fake_resp.status(), reqwest::StatusCode::SEE_OTHER);
                assert_eq!(
                    fake_resp.headers().get("location").unwrap(),
                    &format!(
                        "/pricing?topup_error=invalid_key&ak=AKIAFAKE0000000000{i:02}&qty=3#topup"
                    )
                );
            }
            assert_eq!(admin_calls.load(Ordering::SeqCst), 6);

            // Legitimate annual subscription checkout still succeeds (`checkout_global` untouched by fake probes!)
            let sub_ok = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.90")
                .body("confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(sub_ok.status(), reqwest::StatusCode::OK);

            // 2. Syntactically invalid optional `secret_access_key` (`"short_typo"`) is rejected locally
            //    as `secret_mismatch` WITHOUT calling `s3nomi`, and triggers per-IP + per-AKIA secret backoff!
            let calls_before_short = admin_calls.load(Ordering::SeqCst);
            let short_sk = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.41")
                .body("access_key_id=akiaactive1234567890&secret_access_key=short_typo&quantity=4&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(short_sk.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                short_sk.headers().get("location").unwrap(),
                "/pricing?topup_error=secret_mismatch&ak=AKIAACTIVE1234567890&qty=4#topup"
            );
            assert_eq!(
                admin_calls.load(Ordering::SeqCst),
                calls_before_short,
                "malformed optional secret must be rejected before loopback HTTP"
            );

            // 3. Lowercase `akiaactive1234567890` + `quantity=4` (secretless, clearing secret backoff not needed)
            //    normalizes to uppercase `AKIAACTIVE1234567890`, forwards `quantity=4` (`quota_gb=40`) to Stripe,
            //    and omits `customer=cus_...` with `metadata[secret_authenticated]=0` (`6.14`)!
            let ok_pack4 = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.42")
                .body("access_key_id=akiaactive1234567890&quantity=4&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(ok_pack4.status(), reqwest::StatusCode::SEE_OTHER);
            assert!(
                ok_pack4
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("https://checkout.stripe.com/")
            );
            {
                let forms = stripe_forms.lock().unwrap();
                let last = forms.last().unwrap();
                assert!(last.contains("line_items%5B0%5D%5Bquantity%5D=4"));
                assert!(last.contains("metadata%5Baccess_key_id%5D=AKIAACTIVE1234567890"));
                assert!(last.contains("metadata%5Bquota_gb%5D=40"));
                assert!(last.contains("metadata%5Bsecret_authenticated%5D=0"));
                assert!(!last.contains("customer="));
            }

            // 4. Distinct failure codes (`expired_subscription`, `deactivated_key`, `inactive_account`,
            //    `invalid_quantity` on `0` / `11`, and HPP duplicate `quantity=1&quantity=5` rejection)
            for (ip, body_str, expected_loc) in [
                (
                    "198.51.100.51",
                    "access_key_id=akiaexpired123456789&quantity=2&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=expired_subscription&ak=AKIAEXPIRED123456789&qty=2#topup",
                ),
                (
                    "198.51.100.52",
                    "access_key_id=akiarevoked123456789&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=deactivated_key&ak=AKIAREVOKED123456789#topup",
                ),
                (
                    "198.51.100.53",
                    "access_key_id=akiainactive12345678&quantity=5&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=inactive_account&ak=AKIAINACTIVE12345678&qty=5#topup",
                ),
                (
                    "198.51.100.54",
                    "access_key_id=akiaactive1234567890&quantity=0&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=invalid_quantity&ak=AKIAACTIVE1234567890#topup",
                ),
                (
                    "198.51.100.55",
                    "access_key_id=akiaactive1234567890&quantity=11&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=invalid_quantity&ak=AKIAACTIVE1234567890#topup",
                ),
                (
                    "198.51.100.56",
                    "access_key_id=akiaactive1234567890&quantity=1&quantity=5&confirm_immediate_provisioning=1",
                    "/pricing?topup_error=invalid_key#topup",
                ),
            ] {
                let r = client
                    .post(format!("http://{site_addr}/checkout/topup"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", ip)
                    .body(body_str)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::SEE_OTHER,
                    "body={body_str}"
                );
                assert_eq!(
                    r.headers().get("location").unwrap(),
                    expected_loc,
                    "body={body_str}"
                );
            }

            // 5. Query-bearing `/pricing?topup_error=...&ak=...` sets `Cache-Control: no-store`,
            //    `X-Robots-Tag: noindex`, and `Referrer-Policy: same-origin` while clean `/pricing` stays indexable!
            let pr_query_resp = client
                .get(format!(
                    "http://{site_addr}/pricing?topup_error=secret_mismatch&ak=AKIAACTIVE1234567890&qty=4"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(pr_query_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                pr_query_resp.headers().get("cache-control").unwrap(),
                "no-store, no-cache, must-revalidate"
            );
            assert_eq!(
                pr_query_resp.headers().get("x-robots-tag").unwrap(),
                "noindex, nofollow, noarchive, nosnippet"
            );
            assert_eq!(
                pr_query_resp.headers().get("referrer-policy").unwrap(),
                "same-origin"
            );

            let pr_clean_resp = client
                .get(format!("http://{site_addr}/pricing"))
                .send()
                .await
                .unwrap();
            assert_eq!(pr_clean_resp.status(), reqwest::StatusCode::OK);
            assert!(pr_clean_resp.headers().get("x-robots-tag").is_none());
            assert_eq!(
                pr_clean_resp.headers().get("referrer-policy").unwrap(),
                "strict-origin-when-cross-origin"
            );

            site_srv.abort();
            stripe_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[test]
        fn load_leptos_options_defaults_output_name_and_rejects_malformed_or_unsafe_env_2_10() {
            // 1. Completely empty environment defaults `output_name` to `"s3nomi_site"` (never `""`)
            let def = load_leptos_options_with(|_| Ok(None)).expect("default leptos options");
            assert_eq!(&*def.output_name, "s3nomi_site");
            assert_eq!(&*def.site_root, "target/site");
            assert_eq!(&*def.site_pkg_dir, "pkg");
            assert_eq!(def.env, Env::DEV);
            assert_eq!(
                def.site_addr,
                std::net::SocketAddr::from(([127, 0, 0, 1], 3000))
            );
            assert_eq!(def.reload_port, 3001);

            // 2. Blank `LEPTOS_OUTPUT_NAME="   "` still normalizes cleanly to `"s3nomi_site"`,
            //    and `LEPTOS_ENV=production` / `LEPTOS_RELOAD_WS_PROTOCOL=wss` parse case-insensitively
            let prod_opts = load_leptos_options_with(|k| match k {
                "LEPTOS_OUTPUT_NAME" => Ok(Some(Zeroizing::new("   ".into()))),
                "LEPTOS_ENV" => Ok(Some(Zeroizing::new("PROD".into()))),
                "LEPTOS_SITE_ADDR" => Ok(Some(Zeroizing::new("0.0.0.0:3080".into()))),
                "LEPTOS_SITE_ROOT" => Ok(Some(Zeroizing::new(
                    "/var/www/s3nomi_site/target/site".into(),
                ))),
                "LEPTOS_RELOAD_WS_PROTOCOL" => Ok(Some(Zeroizing::new("wss".into()))),
                "LEPTOS_RELOAD_EXTERNAL_PORT" => Ok(Some(Zeroizing::new("443".into()))),
                _ => Ok(None),
            })
            .expect("prod leptos options");
            assert_eq!(&*prod_opts.output_name, "s3nomi_site");
            assert_eq!(prod_opts.env, Env::PROD);
            assert_eq!(prod_opts.site_addr.port(), 3080);
            assert_eq!(prod_opts.reload_external_port, Some(443));
            assert_eq!(
                prod_opts.reload_ws_protocol,
                leptos::config::ReloadWSProtocol::WSS
            );

            // 3. Path traversal / XSS `LEPTOS_OUTPUT_NAME`, bad `LEPTOS_ENV`, bad `LEPTOS_SITE_ADDR`, and non-UTF-8 fail cleanly without panicking
            for (bad_key, bad_val) in [
                ("LEPTOS_OUTPUT_NAME", "../evil"),
                ("LEPTOS_OUTPUT_NAME", "bad\"script"),
                ("LEPTOS_ENV", "staging"),
                ("LEPTOS_SITE_ADDR", "not_a_socket"),
                ("LEPTOS_RELOAD_PORT", "abc"),
                ("LEPTOS_RELOAD_WS_PROTOCOL", "http"),
                ("LEPTOS_HASH_FILES", "yes"),
            ] {
                let err = load_leptos_options_with(|k| {
                    if k == bad_key {
                        Ok(Some(Zeroizing::new(bad_val.into())))
                    } else {
                        Ok(None)
                    }
                })
                .unwrap_err();
                assert!(
                    err.contains(bad_key),
                    "expected error mentioning {bad_key} for value {bad_val:?}, got {err}"
                );
            }
            let utf8_err = load_leptos_options_with(|k| {
                if k == "LEPTOS_ENV" {
                    Err("non-utf8".into())
                } else {
                    Ok(None)
                }
            })
            .unwrap_err();
            assert!(utf8_err.contains("LEPTOS_ENV contains invalid non-UTF-8"));
        }

        #[test]
        fn readme_documents_watch_orders_daemon_safe_manual_onboard_flags_and_all_env_vars_5_1_and_2_10()
         {
            let readme = include_str!("../README.md");

            // 1. Primary automated `s3nomi-onboard --watch-orders` daemon workflow (`5.1.3`)
            assert!(
                readme.contains("s3nomi-onboard \\\n  --watch-orders /var/lib/s3nomi_site/orders.jsonl \\\n  --admin-url http://127.0.0.1:8080 \\\n  --endpoint-url https://s3.s3nomi.net \\\n  --devnet=false"),
                "README.md §4 must document the production s3nomi-onboard --watch-orders daemon command"
            );
            for sidecar in [
                ".results.jsonl",
                ".results.lock",
                ".processed",
                ".failed",
                ".awaiting.jsonl",
                ".archive.jsonl",
                ".corrupt",
            ] {
                assert!(
                    readme.contains(sidecar),
                    "README.md §4 must document queue sidecar file {sidecar}"
                );
            }

            // 2. Manual `cargo run --release --bin onboard` example MUST include `--devnet=false` and `--admin-url` (`5.1.1`, `5.1.2`)
            //    and MUST NOT pass bare `--db /var/lib/s3nomi/s3nomi.db` without `--admin-url`!
            let (_, after_manual) = readme
                .split_once("cargo run --release --bin onboard --")
                .expect("manual onboard CLI example in README.md");
            let manual_block = after_manual.split("```").next().unwrap_or("");
            assert!(
                manual_block.contains("--devnet=false"),
                "manual onboard CLI snippet must explicitly pass --devnet=false:\n{manual_block}"
            );
            assert!(
                manual_block.contains("--admin-url http://127.0.0.1:8080"),
                "manual onboard CLI snippet must pass --admin-url http://127.0.0.1:8080:\n{manual_block}"
            );
            assert!(
                manual_block.contains("--endpoint-url https://s3.s3nomi.net"),
                "manual onboard CLI snippet must pass --endpoint-url https://s3.s3nomi.net:\n{manual_block}"
            );
            assert!(
                !manual_block.contains("--db /var/lib/s3nomi/s3nomi.db"),
                "manual production onboard CLI snippet must not open locked /var/lib/s3nomi/s3nomi.db directly:\n{manual_block}"
            );

            // 3. Zero stale `s3nomi.com` or `s3nomi.io` domains anywhere in `README.md` (`2.2`, `2.7`)
            assert!(
                !readme.contains("s3nomi.com") && !readme.contains("s3nomi.io"),
                "README.md must use s3nomi.net exclusively (never s3nomi.com or s3nomi.io)"
            );

            // 4. Every runtime environment variable read across `s3nomi_site` is documented in `README.md` §3 (`2.10.2`, `5.2`)
            let (_, env_table_section) = readme
                .split_once("## 3. Environment Variables Reference")
                .expect("§3 Environment Variables Reference");
            let env_table = env_table_section
                .split("## 4.")
                .next()
                .expect("§3 table body");
            for var in [
                "LEPTOS_ENV",
                "S3NOMI_ALLOW_DEV",
                "S3NOMI_DEVNET",
                "LEPTOS_OUTPUT_NAME",
                "LEPTOS_SITE_ADDR",
                "LEPTOS_SITE_ROOT",
                "LEPTOS_SITE_PKG_DIR",
                "SITE_URL",
                "STRIPE_SECRET_KEY",
                "STRIPE_WEBHOOK_SECRET",
                "STRIPE_API_BASE",
                "STRIPE_PRICE_ID",
                "STRIPE_TOPUP_PRICE_ID",
                "STRIPE_PORTAL_CONFIG_ID",
                "STRIPE_PORTAL_LOGIN_URL",
                "S3NOMI_ADMIN_URL",
                "S3NOMI_BIND",
                "S3NOMI_ADMIN_TOKEN",
                "S3NOMI_METRICS_TOKEN",
                "S3NOMI_PUBLIC_ENDPOINT",
                "S3NOMI_WEB_APP_URL",
                "S3NOMI_RELEASES_BASE_URL",
                "S3NOMI_APP_VERSION",
                "S3NOMI_IOS_APP_URL",
                "S3NOMI_SHA256_LINUX",
                "S3NOMI_SHA256_MACOS",
                "S3NOMI_SHA256_WINDOWS",
                "S3NOMI_SHA256_ANDROID",
                "S3NOMI_SHA256_CLI",
                "LEGAL_COMPANY_NAME",
                "LEGAL_COMPANY_ADDRESS",
                "LEGAL_GOVERNING_STATE",
                "LEGAL_CONTACT_EMAIL",
                "LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN",
                "ORDERS_FILE",
                "S3NOMI_SECRET_TTL_SECS",
                "S3NOMI_BLIND_INDEX_KEY",
                "S3NOMI_BLIND_INDEX_KEY_FILE",
                "RUST_LOG",
            ] {
                assert!(
                    env_table.contains(&format!("| `{var}`")),
                    "README.md §3 Environment Variables Reference is missing `{var}`"
                );
            }
            for required_gib in ["8.4 GiB/month", "100 GiB/year", "10 GiB"] {
                assert!(
                    readme.contains(required_gib),
                    "README.md must document binary GiB storage units (`{required_gib}`)"
                );
            }
            for stale_gb in ["8.4 GB", "100 GB", "10 GB"] {
                assert!(
                    !readme.contains(stale_gb),
                    "README.md must not mislabel binary GiB quotas as `{stale_gb}`"
                );
            }

            // 5. `13.6` opaque `sn-<16-char-base32>` buckets & `s3nomi-cli` / SIV path encryption (`6.3`)
            assert!(!readme.contains("s3nomi-cus-"));
            assert!(readme.contains("--bucket \"sn-a7k9m2p4q8r3t5v2\""));
            assert!(readme.contains("sn-<16-char-base32>"));
            assert!(readme.contains("s3nomi-cli"));
            assert!(readme.contains("filename_encryption = standard"));
            assert!(readme.contains("--require-opaque-keys"));

            // 6. Post-quantum outbound TLS, PQ DR, age-keygen -pq, Grover bound, 3 external classical boundaries & audit-web (`6.12`)
            assert!(readme.contains("X25519MLKEM768"));
            assert!(readme.contains("rustls-post-quantum"));
            assert!(readme.contains("X25519 + ML-KEM-768"));
            assert!(readme.contains("100%` offline"));
            assert!(readme.contains("age-keygen -pq"));
            assert!(readme.contains("age1pq1..."));
            assert!(readme.contains("20` random Diceware/EFF words"));
            assert!(readme.contains("256`-bit"));
            assert!(readme.contains("WebPKI ACME X.509"));
            assert!(readme.contains("Arbitrum One"));
            assert!(readme.contains("secp256k1"));
            assert!(readme.contains("BYO-CSE"));
            assert!(readme.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
            assert!(!readme.contains("age -pq"));
        }

        const FOURTEEN_DOC_SUITE: [(&str, &str); 14] = [
            ("ACCESSIBILITY.md", include_str!("../ACCESSIBILITY.md")),
            ("AGENTS.md", include_str!("../AGENTS.md")),
            ("COMPLIANCE.md", include_str!("../COMPLIANCE.md")),
            ("CONTRIBUTING.md", include_str!("../CONTRIBUTING.md")),
            ("LAUNCH.md", include_str!("../LAUNCH.md")),
            ("LAW_ENFORCEMENT.md", include_str!("../LAW_ENFORCEMENT.md")),
            ("PRIVACY.md", include_str!("../PRIVACY.md")),
            ("README.md", include_str!("../README.md")),
            ("SCALING.md", include_str!("../SCALING.md")),
            ("SECURITY.md", include_str!("../SECURITY.md")),
            ("SETUP.md", include_str!("../SETUP.md")),
            ("SPECIFICATION.md", include_str!("../SPECIFICATION.md")),
            (
                "TERMS_OF_SERVICE.md",
                include_str!("../TERMS_OF_SERVICE.md"),
            ),
            ("THREAT_MODEL.md", include_str!("../THREAT_MODEL.md")),
        ];

        fn markdown_heading_slug(raw_title: &str) -> String {
            // Strict GitHub GFM `github-slugger` behavior: lowercase, keep alphanumeric / `_` /
            // spaces / `-`, and convert each space to `-` without collapsing double spaces from
            // stripped punctuation (e.g. `foo & bar` -> `foo--bar`).
            raw_title
                .trim()
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == ' ' || *c == '-')
                .map(|c| if c == ' ' { '-' } else { c })
                .collect()
        }

        fn extract_markdown_heading_slugs(md: &str) -> std::collections::HashSet<String> {
            let mut slugs = std::collections::HashSet::new();
            let mut counts: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            let mut in_fence = false;
            for line in md.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
                if (1..=6).contains(&hashes) {
                    let rest = &trimmed[hashes..];
                    if rest.starts_with(' ') || rest.starts_with('\t') {
                        let base = markdown_heading_slug(rest);
                        if !base.is_empty() {
                            let seen = counts.entry(base.clone()).or_insert(0);
                            let slug = if *seen == 0 {
                                base
                            } else {
                                format!("{base}-{}", *seen)
                            };
                            *seen += 1;
                            slugs.insert(slug);
                        }
                    }
                }
            }
            slugs
        }

        fn extract_markdown_links(md: &str) -> Vec<(String, String)> {
            let mut links = Vec::new();
            let mut in_fence = false;
            for line in md.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                let bytes = line.as_bytes();
                let mut i = 0usize;
                let mut in_inline_code = false;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        in_inline_code = !in_inline_code;
                        i += 1;
                        continue;
                    }
                    if in_inline_code || bytes[i] != b'[' {
                        i += 1;
                        continue;
                    }
                    if let Some(close_bracket_rel) = line[i + 1..].find(']') {
                        let label_end = i + 1 + close_bracket_rel;
                        if line[label_end + 1..].starts_with('(')
                            && let Some(close_paren_rel) = line[label_end + 2..].find(')')
                        {
                            let label = &line[i + 1..label_end];
                            let target = &line[label_end + 2..label_end + 2 + close_paren_rel];
                            if !label.contains('\n') && !target.contains('\n') {
                                links.push((label.to_string(), target.trim().to_string()));
                            }
                            i = label_end + 2 + close_paren_rel + 1;
                            continue;
                        }
                    }
                    i += 1;
                }
            }
            links
        }

        #[test]
        fn fourteen_doc_suite_all_files_exist_and_resolve_internal_links_and_anchors() {
            let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let mut heading_map: std::collections::HashMap<
                &str,
                std::collections::HashSet<String>,
            > = std::collections::HashMap::new();

            for (name, content) in FOURTEEN_DOC_SUITE {
                assert!(
                    !content.trim().is_empty(),
                    "{name} must exist and be non-empty"
                );
                assert!(
                    root.join(name).is_file(),
                    "{name} must exist on disk at repo root"
                );
                heading_map.insert(name, extract_markdown_heading_slugs(content));
            }

            for (name, content) in FOURTEEN_DOC_SUITE {
                let own_headings = heading_map.get(name).expect("doc heading set");
                for (label, target) in extract_markdown_links(content) {
                    if target.starts_with("http://")
                        || target.starts_with("https://")
                        || target.starts_with("mailto:")
                    {
                        continue;
                    }
                    if let Some(anchor) = target.strip_prefix('#') {
                        assert!(
                            own_headings.contains(anchor),
                            "{name} has broken local anchor link [{label}]({target})"
                        );
                    } else {
                        let (rel_path, opt_anchor) = match target.split_once('#') {
                            Some((p, a)) => (p, Some(a)),
                            None => (target.as_str(), None),
                        };
                        assert!(
                            !rel_path.is_empty(),
                            "{name} has empty relative link target [{label}]({target})"
                        );
                        let resolved = root.join(rel_path);
                        assert!(
                            resolved.exists(),
                            "{name} has broken relative link [{label}]({target})"
                        );
                        if let Some(anchor) = opt_anchor {
                            let target_headings = heading_map.get(rel_path).unwrap_or_else(|| {
                                panic!("{name} links to unknown doc anchor [{label}]({target})")
                            });
                            assert!(
                                target_headings.contains(anchor),
                                "{name} has broken cross-doc anchor [{label}]({target})"
                            );
                        }
                    }
                }
            }
        }

        #[test]
        fn fourteen_doc_suite_rejects_stale_pricing_domains_and_legacy_pairing_terms() {
            for (name, content) in FOURTEEN_DOC_SUITE {
                for stale in [
                    "$89",
                    "$7.42",
                    "8.4 GB",
                    "100 GB",
                    "10 GB",
                    "s3nomi.com",
                    "s3nomi.io",
                    "Code Vault",
                    "s3nomi-cus-",
                    "age -pq",
                    "K7M4P-9R2WT",
                    "slot5-sas5",
                    "s3nomi-pair-sas-v2",
                    "s3nomi-pair-xwing-seal-v2",
                    "10-character",
                    "10-Character",
                    "404 sub-bucket",
                    "sub-bucket",
                    "20–30",
                    "20-30",
                    "STANDALONE_ZERO_JS_HTML_CSP",
                    "s3nomi-connection.s3nomi-kit",
                    "PairingRendezvousRegistry",
                    "extract_client_rate_key",
                    "DeactivationReason::",
                    "stripe::http_client",
                    "SHA256SUMS.asc",
                    "curve25519-dalek >= 5.1.0",
                    "check_and_record_tenant_rotation",
                    "\"m\":\"claim\",\"pm\"",
                    "\"m\":\"claim\"|\"conn\"|\"rotate\",\"pm\"",
                    "em2:",
                    "em1:",
                    "app.s3nomi.net/s/",
                    "GET /_s3nomi/shares?",
                ] {
                    assert!(
                        !content.contains(stale),
                        "{name} must not contain stale regression string `{stale}`"
                    );
                }
            }
        }

        #[test]
        fn fourteen_doc_suite_documents_current_pricing_pairing_i18n_and_accessibility_contracts() {
            let doc = |target: &str| -> &'static str {
                FOURTEEN_DOC_SUITE
                    .iter()
                    .find(|(name, _)| *name == target)
                    .map(|(_, body)| *body)
                    .expect("doc present")
            };

            for name in [
                "SPECIFICATION.md",
                "SECURITY.md",
                "THREAT_MODEL.md",
                "ACCESSIBILITY.md",
                "README.md",
                "AGENTS.md",
            ] {
                let body = doc(name);
                assert!(
                    body.contains("SLOT4-SAS4-PIN4") && body.contains("K7M4-9R2W-T8X3"),
                    "{name} must document 12-Character SLOT4-SAS4-PIN4 (K7M4-9R2W-T8X3)"
                );
            }

            for name in ["SPECIFICATION.md", "SECURITY.md", "AGENTS.md"] {
                let body = doc(name);
                for needle in [
                    "s3nomi-pair-sas-v3",
                    "s3nomi-pair-xwing-seal-v3",
                    "S3P\\x03",
                    "guardian_share",
                    "S3G\\x01",
                    "16,384",
                    "8,192",
                ] {
                    assert!(
                        body.contains(needle),
                        "{name} must document updated pairing relay parameter `{needle}`"
                    );
                }
            }

            for name in [
                "TERMS_OF_SERVICE.md",
                "LAUNCH.md",
                "README.md",
                "SPECIFICATION.md",
            ] {
                let body = doc(name);
                for needle in ["$100", "100 GiB", "8.4 GiB", "10 GiB"] {
                    assert!(
                        body.contains(needle),
                        "{name} must document current pricing/quota `{needle}`"
                    );
                }
            }

            for name in [
                "PRIVACY.md",
                "LAW_ENFORCEMENT.md",
                "TERMS_OF_SERVICE.md",
                "SPECIFICATION.md",
            ] {
                let body = doc(name);
                for needle in ["pr1:", "S3G\\x01"] {
                    assert!(body.contains(needle), "{name} must document `{needle}`");
                }
            }
            assert!(
                doc("SETUP.md").contains("no-email.s3nomi.net")
                    && doc("SETUP.md").contains("MX 0 ."),
                "SETUP.md must document RFC 7505 null-MX (`MX 0 .`) hygiene for no-email.s3nomi.net"
            );
            for name in [
                "PRIVACY.md",
                "LAW_ENFORCEMENT.md",
                "SPECIFICATION.md",
                "COMPLIANCE.md",
                "TERMS_OF_SERVICE.md",
            ] {
                let body = doc(name);
                for needle in ["/24", "/48", "NA-East", "HyperLogLog"] {
                    assert!(
                        body.contains(needle),
                        "{name} must document identity-blind 24h macro-zone capacity planning `{needle}`"
                    );
                }
            }
            for name in [
                "PRIVACY.md",
                "LAW_ENFORCEMENT.md",
                "TERMS_OF_SERVICE.md",
                "COMPLIANCE.md",
                "SPECIFICATION.md",
                "SECURITY.md",
                "SETUP.md",
                "LAUNCH.md",
            ] {
                let body = doc(name);
                assert!(
                    body.contains("s3nomi.link"),
                    "{name} must document dedicated s3nomi.link share-drop domain"
                );
            }
            for name in [
                "PRIVACY.md",
                "LAW_ENFORCEMENT.md",
                "TERMS_OF_SERVICE.md",
                "SPECIFICATION.md",
                "SECURITY.md",
            ] {
                let body = doc(name);
                for needle in ["sealed_issuer_box", "dmca@s3nomi.net", "abuse@s3nomi.net"] {
                    assert!(
                        body.contains(needle),
                        "{name} must document offline hybrid-PQ abuse escrow `{needle}`"
                    );
                }
            }
            for name in ["README.md", "SETUP.md", "SPECIFICATION.md"] {
                let body = doc(name);
                for needle in [
                    "aws configure set default.s3.addressing_style path",
                    "force_path_style = true",
                    "-o s3.bucket-lookup=path",
                    "S3NOMI_BETA_INVITE_CODE",
                    "S3NOMI_CHECKOUT_PAUSED",
                ] {
                    assert!(
                        body.contains(needle),
                        "{name} must document closed-beta gate and path-style S3 CLI contract `{needle}`"
                    );
                }
            }
            for needle in [
                "anon-",
                "LapsedNaturalExpiry",
                "PaymentRevoked",
                "17 U.S.C. § 512(c)",
                "17 U.S.C. § 512(g)(3)",
                "MIT OR Apache-2.0",
            ] {
                assert!(
                    doc("TERMS_OF_SERVICE.md").contains(needle),
                    "TERMS_OF_SERVICE.md must document `{needle}`"
                );
            }
            assert!(doc("PRIVACY.md").contains("anon-"));
            assert!(doc("LAW_ENFORCEMENT.md").contains("HEL1"));

            for name in [
                "ACCESSIBILITY.md",
                "SPECIFICATION.md",
                "CONTRIBUTING.md",
                "COMPLIANCE.md",
                "README.md",
                "AGENTS.md",
            ] {
                let body = doc(name);
                for locale_code in ["`en`", "`es`", "`ar`", "`zh`", "`ru`", "`hi`"] {
                    assert!(
                        body.contains(locale_code),
                        "{name} must document 6-locale parity including {locale_code}"
                    );
                }
            }

            let a11y = doc("ACCESSIBILITY.md");
            for needle in [
                "#s3nomi-route-announcer",
                "#welcome-status-announcer",
                ".visually-hidden",
                "bip39-list",
                "SecretKeyToggleButton",
                "2.75rem",
                "44px",
                "tabindex=\"0\" role=\"region\"",
            ] {
                assert!(
                    a11y.contains(needle),
                    "ACCESSIBILITY.md must document WCAG 2.1 AAA hardening `{needle}`"
                );
            }

            for name in ["SPECIFICATION.md", "SECURITY.md"] {
                let body = doc(name);
                for needle in [
                    "ZERO_JS_STANDALONE_CSP",
                    "verify_pair_or_json_rotate_origin",
                    "verify_pair_lookup_origin",
                    "stripe::build_pq_rustls_client_config",
                ] {
                    assert!(
                        body.contains(needle),
                        "{name} must document exact security symbol `{needle}`"
                    );
                }
            }

            let spec = doc("SPECIFICATION.md");
            for needle in [
                "s3nomi-connection-kit.s3nomi-kit",
                "QueueRetentionPolicy",
                "fnv1a64",
                "FileIdentity",
                "extract_canonical_client_ip",
            ] {
                assert!(
                    spec.contains(needle),
                    "SPECIFICATION.md must document exact implementation contract `{needle}`"
                );
            }

            for name in ["PRIVACY.md", "AGENTS.md"] {
                assert!(
                    doc(name).contains("PairingRelayStore"),
                    "{name} must reference PairingRelayStore"
                );
            }
        }

        #[test]
        fn fourteen_doc_suite_enforces_complete_runtime_env_var_parity() {
            const ALL_RUNTIME_ENV_VARS: &[&str] = &[
                "LEPTOS_ENV",
                "S3NOMI_ALLOW_DEV",
                "S3NOMI_DEVNET",
                "LEPTOS_OUTPUT_NAME",
                "LEPTOS_SITE_ADDR",
                "LEPTOS_SITE_ROOT",
                "LEPTOS_SITE_PKG_DIR",
                "LEPTOS_RELOAD_PORT",
                "LEPTOS_RELOAD_EXTERNAL_PORT",
                "LEPTOS_RELOAD_WS_PROTOCOL",
                "LEPTOS_WATCH",
                "LEPTOS_NOT_FOUND_PATH",
                "LEPTOS_HASH_FILES",
                "LEPTOS_HASH_FILE_NAME",
                "SERVER_FN_PREFIX",
                "DISABLE_SERVER_FN_HASH",
                "SERVER_FN_MOD_PATH",
                "SITE_URL",
                "STRIPE_SECRET_KEY",
                "STRIPE_WEBHOOK_SECRET",
                "STRIPE_API_BASE",
                "STRIPE_PRICE_ID",
                "STRIPE_TOPUP_PRICE_ID",
                "STRIPE_PORTAL_CONFIG_ID",
                "STRIPE_PORTAL_LOGIN_URL",
                "S3NOMI_ADMIN_URL",
                "S3NOMI_BIND",
                "S3NOMI_ADMIN_TOKEN",
                "S3NOMI_METRICS_TOKEN",
                "S3NOMI_BLIND_INDEX_KEY",
                "S3NOMI_BLIND_INDEX_KEY_FILE",
                "S3NOMI_PUBLIC_ENDPOINT",
                "S3NOMI_WEB_APP_URL",
                "S3NOMI_RELEASES_BASE_URL",
                "S3NOMI_APP_VERSION",
                "S3NOMI_IOS_APP_URL",
                "S3NOMI_SHA256_LINUX",
                "S3NOMI_SHA256_MACOS",
                "S3NOMI_SHA256_WINDOWS",
                "S3NOMI_SHA256_ANDROID",
                "S3NOMI_SHA256_CLI",
                "LEGAL_COMPANY_NAME",
                "LEGAL_COMPANY_ADDRESS",
                "LEGAL_GOVERNING_STATE",
                "LEGAL_CONTACT_EMAIL",
                "LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN",
                "ORDERS_FILE",
                "S3NOMI_SECRET_TTL_SECS",
                "S3NOMI_CHECKOUT_PAUSED",
                "S3NOMI_BETA_INVITE_CODE",
                "S3NOMI_BETA_INVITE_CODE_FILE",
                "RUST_LOG",
            ];
            assert_eq!(ALL_RUNTIME_ENV_VARS.len(), 52);

            let doc = |target: &str| -> &'static str {
                FOURTEEN_DOC_SUITE
                    .iter()
                    .find(|(name, _)| *name == target)
                    .map(|(_, body)| *body)
                    .expect("doc present")
            };

            let readme = doc("README.md");
            let (_, env_table_section) = readme
                .split_once("## 3. Environment Variables Reference")
                .expect("README.md §3 Environment Variables Reference");
            let env_table = env_table_section
                .split("## 4.")
                .next()
                .expect("README.md §3 table body");

            for var in ALL_RUNTIME_ENV_VARS {
                assert!(
                    env_table.contains(&format!("| `{var}` |")),
                    "README.md §3 Environment Variables Reference must document `{var}`"
                );
            }
            let table_var_rows = env_table
                .lines()
                .filter(|line| line.trim_start().starts_with("| `"))
                .count();
            assert_eq!(
                table_var_rows,
                ALL_RUNTIME_ENV_VARS.len(),
                "README.md §3 row count ({table_var_rows}) must match ALL_RUNTIME_ENV_VARS ({})",
                ALL_RUNTIME_ENV_VARS.len()
            );

            for deploy_doc in ["SETUP.md", "LAUNCH.md"] {
                let body = doc(deploy_doc);
                for prod_var in [
                    "LEPTOS_ENV",
                    "SITE_URL",
                    "STRIPE_SECRET_KEY",
                    "STRIPE_WEBHOOK_SECRET",
                    "S3NOMI_ADMIN_URL",
                    "S3NOMI_ADMIN_TOKEN",
                    "S3NOMI_BLIND_INDEX_KEY_FILE",
                    "S3NOMI_PUBLIC_ENDPOINT",
                    "S3NOMI_WEB_APP_URL",
                    "S3NOMI_RELEASES_BASE_URL",
                    "S3NOMI_APP_VERSION",
                    "S3NOMI_SHA256_LINUX",
                    "S3NOMI_SHA256_MACOS",
                    "S3NOMI_SHA256_WINDOWS",
                    "S3NOMI_SHA256_ANDROID",
                    "LEGAL_COMPANY_NAME",
                    "LEGAL_COMPANY_ADDRESS",
                    "LEGAL_GOVERNING_STATE",
                    "LEGAL_CONTACT_EMAIL",
                ] {
                    assert!(
                        body.contains(prod_var),
                        "{deploy_doc} must document production env var `{prod_var}`"
                    );
                }
            }

            const ALLOWED_EXTERNAL_OR_WILDCARD_PREFIX_TOKENS: &[&str] = &[
                "S3NOMI_SERVER_KEY",
                "S3NOMI_SHA256_",
                "S3NOMI_BUCKET",
                "S3NOMI_TENANT_ID",
            ];
            for (name, content) in FOURTEEN_DOC_SUITE {
                let bytes = content.as_bytes();
                let mut idx = 0;
                while idx < bytes.len() {
                    if bytes[idx].is_ascii_uppercase()
                        && (idx == 0
                            || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_'))
                    {
                        let start = idx;
                        while idx < bytes.len()
                            && (bytes[idx].is_ascii_uppercase()
                                || bytes[idx].is_ascii_digit()
                                || bytes[idx] == b'_')
                        {
                            idx += 1;
                        }
                        let token = &content[start..idx];
                        let is_tracked_prefix = token.starts_with("LEPTOS_")
                            || token.starts_with("STRIPE_")
                            || token.starts_with("LEGAL_")
                            || token.starts_with("SERVER_FN_")
                            || token.starts_with("DISABLE_SERVER_FN_")
                            || token.starts_with("S3NOMI_");
                        if is_tracked_prefix {
                            assert!(
                                ALL_RUNTIME_ENV_VARS.contains(&token)
                                    || ALLOWED_EXTERNAL_OR_WILDCARD_PREFIX_TOKENS.contains(&token),
                                "{name} references undocumented env var token `{token}` missing from README.md §3"
                            );
                        }
                    } else {
                        idx += 1;
                    }
                }
            }
        }

        #[test]
        fn gitignore_ignores_root_sidecar_patterns_while_tracking_cargo_lock_6_6() {
            let gitignore = include_str!("../.gitignore");
            let lines: Vec<&str> = gitignore.lines().map(str::trim).collect();
            for required in [
                "/target",
                "/data",
                "*.jsonl",
                "*.jsonl.*",
                "*.lock",
                "!Cargo.lock",
            ] {
                assert!(
                    lines.contains(&required),
                    ".gitignore must contain `{required}` rule"
                );
            }
            let lock_idx = lines
                .iter()
                .position(|&l| l == "*.lock")
                .expect("*.lock rule");
            let unignore_idx = lines
                .iter()
                .position(|&l| l == "!Cargo.lock")
                .expect("!Cargo.lock rule");
            assert!(
                unignore_idx > lock_idx,
                "!Cargo.lock must appear after *.lock so Cargo.lock remains tracked"
            );

            // Negative assertions: ensure no negation override re-exposes sidecars.
            for line in &lines {
                if let Some(negated) = line.strip_prefix('!') {
                    assert_eq!(
                        negated, "Cargo.lock",
                        ".gitignore must not contain sidecar negation override `{line}`"
                    );
                }
            }

            let eval_ignored = |filename: &str| -> bool {
                let mut ignored = false;
                for &rule in &lines {
                    if rule.is_empty() || rule.starts_with('#') || rule.starts_with('/') {
                        continue;
                    }
                    let (is_neg, pat) = match rule.strip_prefix('!') {
                        Some(rest) => (true, rest),
                        None => (false, rule),
                    };
                    let matches = if pat == "*.jsonl" {
                        filename.ends_with(".jsonl")
                    } else if pat == "*.jsonl.*" {
                        filename.contains(".jsonl.")
                    } else if pat == "*.lock" {
                        filename.ends_with(".lock")
                    } else {
                        filename == pat
                    };
                    if matches {
                        ignored = !is_neg;
                    }
                }
                ignored
            };

            for sidecar in [
                "orders.jsonl",
                "orders.jsonl.results.jsonl",
                "orders.jsonl.results.lock",
                ".results.lock",
                "orders.jsonl.failed.1",
                "orders.jsonl.processed",
            ] {
                assert!(
                    eval_ignored(sidecar),
                    "sidecar `{sidecar}` must be ignored by .gitignore"
                );
            }
            assert!(
                !eval_ignored("Cargo.lock"),
                "`Cargo.lock` must NOT be ignored by .gitignore"
            );
            assert!(
                !eval_ignored("Cargo.toml"),
                "`Cargo.toml` must NOT be ignored by .gitignore"
            );
        }

        #[tokio::test]
        async fn pq_rustls_admin_http_client_works_on_loopback_and_refuses_redirects_6_11() {
            use std::sync::atomic::{AtomicUsize, Ordering};

            // Positive: repeated config + client builds succeed with X25519MLKEM768 first
            // and never install a process-global CryptoProvider.
            for _ in 0..3 {
                let cfg = stripe::build_pq_rustls_client_config().expect("PQ TLS config");
                assert_eq!(
                    cfg.crypto_provider().kx_groups[0].name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
                assert_eq!(u16::from(cfg.crypto_provider().kx_groups[0].name()), 0x11ec);
                assert!(rustls::crypto::CryptoProvider::get_default().is_none());
            }

            let c1 = admin_http_client().expect("first admin_http_client()");
            let c2 = admin_http_client().expect("second admin_http_client()");
            assert!(std::ptr::eq(c1, c2));
            assert!(rustls::crypto::CryptoProvider::get_default().is_none());

            let target_hits = Arc::new(AtomicUsize::new(0));
            let target_hits_clone = Arc::clone(&target_hits);
            let app = Router::new()
                .route("/_s3nomi/admin/ping", get(|| async { "admin_ok" }))
                .route(
                    "/_s3nomi/admin/redir",
                    get(|| async { Redirect::temporary("/_s3nomi/admin/target") }),
                )
                .route(
                    "/_s3nomi/admin/target",
                    get(move || {
                        let hits = Arc::clone(&target_hits_clone);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            "should_not_follow"
                        }
                    }),
                );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let ok_resp = c1
                .get(format!("http://{addr}/_s3nomi/admin/ping"))
                .send()
                .await
                .expect("loopback admin HTTP GET");
            assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(ok_resp.text().await.unwrap(), "admin_ok");

            // Negative: redirect responses are never followed and wrong preconfigured TLS type fails cleanly.
            let redir_resp = c1
                .get(format!("http://{addr}/_s3nomi/admin/redir"))
                .send()
                .await
                .expect("admin redirect response");
            assert_eq!(redir_resp.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(
                target_hits.load(Ordering::SeqCst),
                0,
                "admin_http_client Policy::none() must not follow redirects"
            );

            assert!(
                reqwest::Client::builder()
                    .use_preconfigured_tls("invalid_tls_config_type")
                    .build()
                    .is_err(),
                "mismatched preconfigured TLS type must error cleanly rather than panicking"
            );

            srv.abort();
        }

        #[test]
        fn is_known_get_route_or_asset_handles_locales_assets_and_rejects_scanners_6_9() {
            for known in [
                "/",
                "/pricing",
                "/pricing/",
                "/download",
                "/download/",
                "/app",
                "/app/",
                "/docs",
                "/docs/",
                "/mission",
                "/mission/",
                "/faq",
                "/faq/",
                "/welcome",
                "/welcome/",
                "/terms",
                "/terms/",
                "/privacy",
                "/privacy/",
                "/law-enforcement",
                "/law-enforcement/",
                "/healthz",
                "/healthz/",
                "/api/order-status",
                "/api/pair/lookup",
                "/favicon.svg",
                "/robots.txt",
                "/pkg/s3nomi_site.css",
                "/pkg/s3nomi_site.js",
                "/pkg/s3nomi_site_bg.wasm",
                "/es",
                "/es/",
                "/es/pricing",
                "/es/pricing/",
                "/ar",
                "/ar/download",
                "/zh/docs",
                "/ru/law-enforcement",
                "/hi/welcome",
                "/hi/terms/",
            ] {
                assert!(
                    is_known_get_route_or_asset(known),
                    "expected known GET route/asset to match: {known}"
                );
            }

            for unknown in [
                "/.env",
                "/wp-admin",
                "/wp-login.php",
                "/phpmyadmin",
                "/random-404",
                "/escape",
                "/arduino",
                "/zhuang",
                "/rust",
                "/hindi",
                "/es/wp-admin",
                "/ar/.env",
                "/es/healthz",
                "/es/api/order-status",
                "/es/favicon.svg",
                "/pkg/",
                "/pkg/.js",
                "/pkg/_bg.wasm",
                "/pkg/.env",
                "/pkg/../etc/passwd",
                "/pkg/sub/s3nomi_site.js",
                "/pkg/evil.php",
            ] {
                assert!(
                    !is_known_get_route_or_asset(unknown),
                    "expected scanner/unknown path to return false: {unknown}"
                );
            }
        }

        #[tokio::test]
        async fn pre_permit_ssr_and_scanner_404_rate_limit_prevents_503_starvation_enforces_headers_and_spoof_guards_6_9()
         {
            use axum::routing::get;
            use tower::ServiceExt;

            // Slow mock Stripe endpoint so an independent IP can hold the single concurrency_sem
            // permit while we prove rate-limited scanner requests fail fast with `429` pre-permit!
            let slow_stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let slow_stripe_addr = slow_stripe_listener.local_addr().unwrap();
            let slow_stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions/{id}",
                    get(|| async {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        StatusCode::NOT_FOUND
                    }),
                );
                let _ = axum::serve(slow_stripe_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_9_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_6_9")).await;
            st.leptos.env = Env::PROD;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.api_base = format!("http://{slow_stripe_addr}");
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_6_9_test_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_6_9_test_secret"));
            st.server_limits.max_concurrent_requests = 1;
            st.server_limits.concurrency_acquire_timeout = Duration::from_millis(80);
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    ssr_get_per_ip_burst: 3.0,
                    ssr_get_per_ip_refill_per_sec: 0.01,
                    ..Default::default()
                });

            let router_for_oneshot = build_app_router(st.clone());
            let router = build_app_router(st.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let limits = st.server_limits;
            let srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(listener, router, limits, async move {
                    let _ = stop_rx.await;
                })
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // 1. Scanner IP `198.51.100.50` burns its 3-token burst on unknown 404 scanner paths.
            for p in ["/.env", "/wp-admin", "/phpmyadmin"] {
                let r = client
                    .get(format!("http://{addr}{p}"))
                    .header("x-real-ip", "198.51.100.50")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
            }

            // Hold the single `concurrency_sem` permit in flight from independent IP `203.0.113.10`.
            let client_holder = client.clone();
            let holder_task = tokio::spawn(async move {
                client_holder
                    .get(format!(
                        "http://{addr}/api/order-status?session_id=cs_live_69_permit_holder_123456"
                    ))
                    .header("x-real-ip", "203.0.113.10")
                    .send()
                    .await
                    .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(35)).await;

            // While the sole concurrency permit is held (acquire timeout = 80ms), rate-limited
            // requests from `198.51.100.50` MUST still fail fast with `429` (NEVER `503`) AND carry
            // full outermost CSP, HSTS, COOP, CORP, X-Frame-Options, Retry-After, and no-store!
            for (path, expect_html, expect_json) in [
                ("/wp-admin", false, false),
                ("/pricing?foo=bar", true, false),
                ("/api/order-status?session_id=cs_live_x", false, true),
            ] {
                let r = client
                    .get(format!("http://{addr}{path}"))
                    .header("x-real-ip", "198.51.100.50")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::TOO_MANY_REQUESTS,
                    "pre-permit check_ssr_get must return 429 before touching concurrency_sem on {path}"
                );
                let hdrs = r.headers().clone();
                assert!(
                    hdrs.get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_some_and(|s| s >= 1),
                    "expected numeric Retry-After >= 1 on {path}"
                );
                assert_eq!(
                    hdrs.get("cache-control").unwrap(),
                    "no-store, no-cache, must-revalidate"
                );
                assert_eq!(hdrs.get("pragma").unwrap(), "no-cache");
                assert_eq!(hdrs.get("referrer-policy").unwrap(), "no-referrer");
                assert_eq!(hdrs.get("x-frame-options").unwrap(), "DENY");
                assert_eq!(hdrs.get("x-content-type-options").unwrap(), "nosniff");
                assert_eq!(
                    hdrs.get("cross-origin-opener-policy").unwrap(),
                    "same-origin"
                );
                assert_eq!(
                    hdrs.get("cross-origin-resource-policy").unwrap(),
                    "same-origin"
                );
                assert_eq!(
                    hdrs.get("strict-transport-security").unwrap(),
                    "max-age=31536000; includeSubDomains; preload"
                );
                let csp = hdrs
                    .get("content-security-policy")
                    .unwrap()
                    .to_str()
                    .unwrap();
                assert!(
                    csp.contains("script-src 'none'") && csp.contains("frame-ancestors 'none'"),
                    "429 CSP on {path} must enforce script-src 'none': {csp}"
                );

                let body = r.text().await.unwrap();
                if expect_json {
                    let j: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(j["status"], "rate_limited");
                    assert!(j["retry_after_secs"].as_u64().is_some_and(|s| s >= 1));
                } else if expect_html {
                    assert!(
                        body.contains("Too Many Requests") && !body.contains("<script"),
                        "Zero-JS HTML 429 must have zero <script> tags"
                    );
                }
            }

            // `HEAD` rate-limited response carries `429` + headers and empty body.
            let head_429 = client
                .head(format!("http://{addr}/es/pricing"))
                .header("x-real-ip", "198.51.100.50")
                .send()
                .await
                .unwrap();
            assert_eq!(head_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(head_429.headers().get("retry-after").is_some());
            assert!(head_429.text().await.unwrap().is_empty());

            // Wait for the slow holder request to finish and verify an independent legitimate
            // visitor IP (`203.0.113.88`) is never starved and receives `200 OK`!
            let holder_resp = holder_task.await.unwrap();
            assert_eq!(holder_resp.status(), reqwest::StatusCode::OK);
            let legit_home = client
                .get(format!("http://{addr}/"))
                .header("x-real-ip", "203.0.113.88")
                .send()
                .await
                .unwrap();
            assert_eq!(legit_home.status(), reqwest::StatusCode::OK);

            // 2. IPv6 `/64` grouping: rotating interface IDs inside `2001:db8:cafe:42::/64` shares 1 bucket,
            //    while `2001:db8:cafe:43::1` has its own bucket.
            for iface in ["1", "2", "dead:beef"] {
                let r = client
                    .get(format!("http://{addr}/robots.txt"))
                    .header("x-real-ip", format!("2001:db8:cafe:42::{iface}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
            }
            let v6_blocked = client
                .get(format!("http://{addr}/robots.txt"))
                .header("x-real-ip", "2001:db8:cafe:42::9999")
                .send()
                .await
                .unwrap();
            assert_eq!(v6_blocked.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

            let v6_other_subnet = client
                .get(format!("http://{addr}/robots.txt"))
                .header("x-real-ip", "2001:db8:cafe:43::1")
                .send()
                .await
                .unwrap();
            assert_eq!(v6_other_subnet.status(), reqwest::StatusCode::OK);

            // 3. Direct non-forwarded loopback `/healthz` (and `/healthz/`) bypasses `check_ssr_get`,
            //    while forwarded `X-Real-IP` / `X-Forwarded-For` `/healthz` is NOT exempt!
            for _ in 0..8 {
                let hz = client
                    .get(format!("http://{addr}/healthz"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(hz.status(), reqwest::StatusCode::OK);
            }
            let hz_slash = client
                .get(format!("http://{addr}/healthz/"))
                .send()
                .await
                .unwrap();
            assert_eq!(hz_slash.status(), reqwest::StatusCode::PERMANENT_REDIRECT);

            for _ in 0..3 {
                let hz_fwd = client
                    .get(format!("http://{addr}/healthz"))
                    .header("x-real-ip", "198.51.100.77")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(hz_fwd.status(), reqwest::StatusCode::OK);
            }
            let hz_fwd_blocked = client
                .get(format!("http://{addr}/healthz"))
                .header("x-real-ip", "198.51.100.77")
                .send()
                .await
                .unwrap();
            assert_eq!(
                hz_fwd_blocked.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                "forwarded X-Real-IP /healthz must NOT be exempt from check_ssr_get"
            );
            for _ in 0..3 {
                let hz_xff = client
                    .get(format!("http://{addr}/healthz"))
                    .header("x-forwarded-for", "198.51.100.78")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(hz_xff.status(), reqwest::StatusCode::OK);
            }
            let hz_xff_blocked = client
                .get(format!("http://{addr}/healthz"))
                .header("x-forwarded-for", "198.51.100.78")
                .send()
                .await
                .unwrap();
            assert_eq!(
                hz_xff_blocked.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                "forwarded X-Forwarded-For /healthz must NOT be exempt from check_ssr_get"
            );

            // 4. Direct non-loopback `ConnectInfo` peer cannot spoof `X-Real-IP` / `X-Forwarded-For`
            //    to evade `check_ssr_get` (and is NOT exempt on `/healthz`).
            let non_loopback_peer: std::net::SocketAddr = "203.0.113.99:55555".parse().unwrap();
            for i in 1..=3 {
                let mut req = Request::builder()
                    .method(axum::http::Method::GET)
                    .uri("/healthz")
                    .header("x-real-ip", format!("198.51.100.{i}"))
                    .header("x-forwarded-for", format!("192.0.2.{i}"))
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(non_loopback_peer));
                let resp = router_for_oneshot.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
            let mut spoof_blocked_req = Request::builder()
                .method(axum::http::Method::GET)
                .uri("/healthz")
                .header("x-real-ip", "198.51.100.250")
                .header("x-forwarded-for", "192.0.2.250")
                .body(Body::empty())
                .unwrap();
            spoof_blocked_req
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(non_loopback_peer));
            let spoof_blocked_resp = router_for_oneshot.oneshot(spoof_blocked_req).await.unwrap();
            assert_eq!(
                spoof_blocked_resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "non-loopback ConnectInfo peer must ignore spoofed X-Real-IP / X-Forwarded-For and enforce rate limit even on /healthz"
            );

            srv.abort();
            slow_stripe_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn account_mgmt_6_10_rotation_cooldown_upstream_429_ip_backoff_preservation_and_anti_oracle()
         {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let validate_calls = Arc::new(AtomicUsize::new(0));
            let rotate_calls = Arc::new(AtomicUsize::new(0));
            let force_upstream_429 = Arc::new(AtomicBool::new(false));
            let key2_revoked = Arc::new(AtomicBool::new(false));

            let vc_srv = validate_calls.clone();
            let rc_srv = rotate_calls.clone();
            let fu_srv = force_upstream_429.clone();
            let kr_srv = key2_revoked.clone();

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                        let vc = vc_srv.clone();
                        let rc = rc_srv.clone();
                        let fu = fu_srv.clone();
                        let kr = kr_srv.clone();
                        async move {
                            let ot = req["order_type"].as_str().unwrap_or("");
                            let ak = req["access_key"].as_str().unwrap_or("");
                            let sk = req["secret_key"].as_str();

                            if ot == "validate_key" {
                                vc.fetch_add(1, Ordering::SeqCst);
                                if ak == "AKIATWOKEYA123456789"
                                    && sk == Some("KEY_A_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_multi_key_6_10"
                                        })),
                                    );
                                }
                                if ak == "AKIATWOKEYB123456789"
                                    && sk == Some("KEY_B_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    if kr.load(Ordering::SeqCst) {
                                        return (
                                            StatusCode::BAD_REQUEST,
                                            HeaderMap::new(),
                                            axum::Json(serde_json::json!({
                                                "error": "API key has been revoked"
                                            })),
                                        );
                                    }
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_multi_key_6_10"
                                        })),
                                    );
                                }
                                if ak == "AKIAOTHER610TENANT12"
                                    && sk == Some("OTHER_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "validate_key",
                                            "tenant_id": "cus_other_6_10"
                                        })),
                                    );
                                }
                                if ak == "AKIAREVOKED610123456" {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "error": "API key has been revoked"
                                        })),
                                    );
                                }
                                if ak == "AKIAMINTED610B999999" {
                                    if sk == Some("MINTED_B_SECRET_0123456789ABCDEFGHIJKLMN") {
                                        return (
                                            StatusCode::OK,
                                            HeaderMap::new(),
                                            axum::Json(serde_json::json!({
                                                "status": "ok",
                                                "order_type": "validate_key",
                                                "tenant_id": "cus_multi_key_6_10"
                                            })),
                                        );
                                    }
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "error": "Invalid credentials: secret_key does not match access_key"
                                        })),
                                    );
                                }
                                if ak == "AKIAPASTDUE610123456"
                                    && sk == Some("PASTDUE_SECRET_VALUE_0123456789ABCDEF0")
                                {
                                    let allow_inactive =
                                        req["allow_inactive"].as_bool().unwrap_or(false);
                                    if allow_inactive {
                                        return (
                                            StatusCode::OK,
                                            HeaderMap::new(),
                                            axum::Json(serde_json::json!({
                                                "status": "ok",
                                                "order_type": "validate_key",
                                                "tenant_id": "cus_pastdue_6_10"
                                            })),
                                        );
                                    }
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "error": "Tenant account is deactivated or subscription has expired"
                                        })),
                                    );
                                }
                                return (
                                    StatusCode::BAD_REQUEST,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({ "error": "Tenant not found" })),
                                );
                            }

                            if ot == "rotate_key" {
                                rc.fetch_add(1, Ordering::SeqCst);
                                if fu.load(Ordering::SeqCst) {
                                    let mut hdrs = HeaderMap::new();
                                    hdrs.insert(
                                        axum::http::header::RETRY_AFTER,
                                        HeaderValue::from_static("120"),
                                    );
                                    return (
                                        StatusCode::TOO_MANY_REQUESTS,
                                        hdrs,
                                        axum::Json(serde_json::json!({
                                            "error": "Rotation cooldown active"
                                        })),
                                    );
                                }
                                if ak == "AKIATWOKEYA123456789"
                                    && sk == Some("KEY_A_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_multi_key_6_10",
                                            "bucket": "s3nomi-cus-6-10",
                                            "access_key": "AKIAMINTED610A999999",
                                            "secret_key": "MINTED_A_SECRET_0123456789ABCDEFGHIJKLMN",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIATWOKEYB123456789"
                                    && sk == Some("KEY_B_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    kr.store(true, Ordering::SeqCst);
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_multi_key_6_10",
                                            "bucket": "s3nomi-cus-6-10",
                                            "access_key": "AKIAMINTED610B999999",
                                            "secret_key": "MINTED_B_SECRET_0123456789ABCDEFGHIJKLMN",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIAOTHER610TENANT12"
                                    && sk == Some("OTHER_SECRET_VALUE_0123456789ABCDEFGHIJK")
                                {
                                    return (
                                        StatusCode::OK,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "status": "ok",
                                            "order_type": "rotate_key",
                                            "tenant_id": "cus_other_6_10",
                                            "bucket": "s3nomi-other-6-10",
                                            "access_key": "AKIAOTHERMINTED61099",
                                            "secret_key": "MINTED_OTHER_SECRET_0123456789ABCDEFGHIJ",
                                            "endpoint_url": "https://s3.s3nomi.net",
                                            "monthly_quota_bytes": 9_019_431_321_i64,
                                            "yearly_quota_bytes": 107_374_182_400_i64
                                        })),
                                    );
                                }
                                if ak == "AKIAREVOKED610123456" {
                                    return (
                                        StatusCode::BAD_REQUEST,
                                        HeaderMap::new(),
                                        axum::Json(serde_json::json!({
                                            "error": "API key has been revoked"
                                        })),
                                    );
                                }
                                return (
                                    StatusCode::BAD_REQUEST,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "error": "Invalid credentials: secret_key does not match access_key"
                                    })),
                                );
                            }

                            (
                                StatusCode::BAD_REQUEST,
                                HeaderMap::new(),
                                axum::Json(serde_json::json!({})),
                            )
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_10_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");
            let seeded_res = serde_json::json!({
                "event_id": "evt_6_10_seed",
                "session_id": "cs_live_6_10_seeded_0000000001",
                "order_type": "subscription",
                "tenant_id": "cus_multi_key_6_10",
                "bucket": "s3nomi-cus-6-10",
                "access_key": "AKIATWOKEYB123456789",
                "secret_key": "SEEDED_UNCLAIMED_SECRET_6_10",
                "secret_key_burned": false,
                "secret_key_claimed": false,
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "provisioned_at": orders::current_unix_secs()
            });
            std::fs::write(&results_path, format!("{seeded_res}\n")).unwrap();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_6_10"),
            )
            .await;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_6_10_test_key"));
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    account_mgmt_per_key_burst: 10.0,
                    invalid_key_base_backoff: Duration::from_secs(10),
                    invalid_key_max_backoff: Duration::from_secs(60),
                    rotate_key_tenant_cooldown: Duration::from_secs(300),
                    ..Default::default()
                });

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn({
                let r = build_app_router(st.clone());
                async move {
                    let _ = axum::serve(listener, r).await;
                }
            });
            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Upstream `HTTP 429` (`Retry-After: 120`) from `s3nomi` maps cleanly to `429`
            //    (`Retry-After: 120`, `"status": "rate_limited"`) WITHOUT touching `results.jsonl`.
            force_upstream_429.store(true, Ordering::SeqCst);
            let upstream_429 = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.10")
                .body("access_key_id=AKIATWOKEYA123456789&secret_access_key=KEY_A_SECRET_VALUE_0123456789ABCDEFGHIJK&confirm_rotate=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                upstream_429.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(upstream_429.headers().get("retry-after").unwrap(), "120");
            let u429_json: serde_json::Value = upstream_429.json().await.unwrap();
            assert_eq!(u429_json["status"], "rate_limited");
            assert_eq!(u429_json["retry_after_secs"], 120);
            let res_unchanged = std::fs::read_to_string(&results_path).unwrap();
            assert!(
                res_unchanged.contains("SEEDED_UNCLAIMED_SECRET_6_10"),
                "upstream 429 must NOT scrub results.jsonl"
            );
            force_upstream_429.store(false, Ordering::SeqCst);

            // 2. Rotate `AKIATWOKEYA123456789` -> `AKIAMINTED610A999999` (succeeds, 1 rotate call).
            let rot_a = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.11")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIATWOKEYA123456789",
                        "secret_access_key": "KEY_A_SECRET_VALUE_0123456789ABCDEFGHIJK",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(rot_a.status(), reqwest::StatusCode::OK);

            // 3. Chained rotation using a SECOND key `AKIATWOKEYB123456789` of the SAME tenant
            //    (`cus_multi_key_6_10`) from a DIFFERENT IP (`198.51.100.12`) is blocked via
            //    read-only `validate_key` (`429`, `Retry-After`) WITHOUT calling `rotate_key`
            //    and WITHOUT revoking `AKIATWOKEYB123456789`!
            let rc_before = rotate_calls.load(Ordering::SeqCst);
            let vc_before = validate_calls.load(Ordering::SeqCst);
            let chained_b = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.12")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIATWOKEYB123456789",
                        "secret_access_key": "KEY_B_SECRET_VALUE_0123456789ABCDEFGHIJK",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(chained_b.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(chained_b.headers().get("retry-after").is_some());
            assert_eq!(
                rotate_calls.load(Ordering::SeqCst),
                rc_before,
                "same-tenant second key within 300s must NEVER call upstream rotate_key"
            );
            assert_eq!(validate_calls.load(Ordering::SeqCst), vc_before + 1);
            assert!(!key2_revoked.load(Ordering::SeqCst));

            // Yet an independent tenant (`AKIAOTHER610TENANT12`) rotates cleanly during `cus_multi_key_6_10`'s cooldown!
            let rot_other = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.13")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIAOTHER610TENANT12",
                        "secret_access_key": "OTHER_SECRET_VALUE_0123456789ABCDEFGHIJK",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(rot_other.status(), reqwest::StatusCode::OK);

            // Once 300s elapses, `AKIATWOKEYB123456789` rotates cleanly!
            st.rate_limiter
                .sweep_idle_at(std::time::Instant::now() + Duration::from_secs(301));
            let rot_b_after = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.14")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIATWOKEYB123456789",
                        "secret_access_key": "KEY_B_SECRET_VALUE_0123456789ABCDEFGHIJK",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(rot_b_after.status(), reqwest::StatusCode::OK);
            assert!(key2_revoked.load(Ordering::SeqCst));

            // 3b. [FAIL-2] While `AKIAMINTED610B999999` / `cus_multi_key_6_10` has an active
            //     rotation cooldown, rotation pre-check MUST send `"allow_inactive": false` so an
            //     inactive/deactivated account fails closed with `403 inactive_account` (NOT `429` or `200`).
            let inactive_during_cooldown = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.15")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIAPASTDUE610123456",
                        "secret_access_key": "PASTDUE_SECRET_VALUE_0123456789ABCDEF0",
                        "confirm_rotate": true,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                inactive_during_cooldown.status(),
                reqwest::StatusCode::FORBIDDEN,
                "rotation pre-check must pass allow_inactive=false and fail closed with 403"
            );
            let inactive_json: serde_json::Value = inactive_during_cooldown.json().await.unwrap();
            assert_eq!(inactive_json["status"], "inactive_account");

            // 4. `account_mgmt_ip_backoff` accumulated on IP `198.51.100.80` is NEVER wiped by
            //    a valid credential call (`record_account_mgmt_valid_credentials`).
            let ip_victim = "198.51.100.80";
            let bad_guess = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", ip_victim)
                .body("access_key_id=AKIAUNKNOWN610000001&secret_access_key=WRONG_SECRET_KEY_VALUE_0123456789ABCDEF0")
                .send()
                .await
                .unwrap();
            assert_eq!(bad_guess.status(), reqwest::StatusCode::UNAUTHORIZED);
            st.rate_limiter
                .record_account_mgmt_valid_credentials(ip_victim, "AKIAOTHER610TENANT12");
            let still_backed_off = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", ip_victim)
                .body("access_key_id=AKIAOTHER610TENANT12&secret_access_key=OTHER_SECRET_VALUE_0123456789ABCDEFGHIJK&confirm_rotate=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                still_backed_off.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                "valid credentials must NEVER clear prior account_mgmt_ip_backoff"
            );

            // 5. Byte-identical `401` / `invalid_credentials` anti-oracle responses across:
            //    malformed AKIA, short secret, unknown AKIA, wrong secret, revoked AKIA, AND
            //    wrong secret against a newly minted key currently in active 300s cooldown
            //    (`AKIAMINTED610B999999` — must return `401 invalid_credentials`, NEVER `429`!)
            //    on BOTH `/account/rotate-key` and `/billing-portal` (JSON + form modes).
            let oracle_cases = [
                ("NOTAKIA", "WRONG_SECRET_KEY_VALUE_0123456789ABCDEF0"),
                ("AKIAORACLE6100000001", "short"),
                (
                    "AKIAUNKNOWN610000002",
                    "WRONG_SECRET_KEY_VALUE_0123456789ABCDEF0",
                ),
                (
                    "AKIATWOKEYA123456789",
                    "WRONG_SECRET_KEY_VALUE_0123456789ABCDEF0",
                ),
                (
                    "AKIAREVOKED610123456",
                    "REVOKED_SECRET_VALUE_0123456789ABCDEFGHI",
                ),
                (
                    "AKIAMINTED610B999999",
                    "WRONG_SECRET_KEY_VALUE_0123456789ABCDEF0",
                ),
            ];
            let mut rotate_json_bodies = Vec::new();
            let mut rotate_form_locs = Vec::new();
            let mut portal_json_bodies = Vec::new();
            let mut portal_form_locs = Vec::new();
            for (idx, (ak, sk)) in oracle_cases.iter().enumerate() {
                let ip_rj = format!("198.51.100.{}", 100 + idx);
                let rj = client
                    .post(format!("http://{site_addr}/account/rotate-key"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-s3nomi-claim", "1")
                    .header("content-type", "application/json")
                    .header("accept", "application/json")
                    .header("x-real-ip", &ip_rj)
                    .body(
                        serde_json::json!({
                            "access_key_id": ak,
                            "secret_access_key": sk,
                            "confirm_rotate": true,
                            "format": "json"
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(rj.status(), reqwest::StatusCode::UNAUTHORIZED);
                assert_eq!(rj.headers().get("referrer-policy").unwrap(), "no-referrer");
                rotate_json_bodies.push(rj.bytes().await.unwrap().to_vec());
                st.rate_limiter
                    .record_account_mgmt_valid_credentials("198.51.100.254", ak);

                let ip_rf = format!("198.51.100.{}", 120 + idx);
                let rf = client
                    .post(format!("http://{site_addr}/account/rotate-key"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", &ip_rf)
                    .body(format!(
                        "access_key_id={ak}&secret_access_key={sk}&confirm_rotate=1"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(rf.status(), reqwest::StatusCode::SEE_OTHER);
                assert_eq!(rf.headers().get("referrer-policy").unwrap(), "no-referrer");
                rotate_form_locs.push(
                    rf.headers()
                        .get("location")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
                st.rate_limiter
                    .record_account_mgmt_valid_credentials("198.51.100.254", ak);

                let ip_pj = format!("198.51.100.{}", 140 + idx);
                let pj = client
                    .post(format!("http://{site_addr}/billing-portal"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .header("x-real-ip", &ip_pj)
                    .body(format!("access_key_id={ak}&secret_access_key={sk}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(pj.status(), reqwest::StatusCode::UNAUTHORIZED);
                assert_eq!(pj.headers().get("referrer-policy").unwrap(), "no-referrer");
                portal_json_bodies.push(pj.bytes().await.unwrap().to_vec());
                st.rate_limiter
                    .record_account_mgmt_valid_credentials("198.51.100.254", ak);

                let ip_pf = format!("198.51.100.{}", 160 + idx);
                let pf = client
                    .post(format!("http://{site_addr}/billing-portal"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", &ip_pf)
                    .body(format!("access_key_id={ak}&secret_access_key={sk}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(pf.status(), reqwest::StatusCode::SEE_OTHER);
                assert_eq!(pf.headers().get("referrer-policy").unwrap(), "no-referrer");
                portal_form_locs.push(
                    pf.headers()
                        .get("location")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
                st.rate_limiter
                    .record_account_mgmt_valid_credentials("198.51.100.254", ak);
            }
            for b in &rotate_json_bodies {
                assert_eq!(b, &rotate_json_bodies[0]);
            }
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&rotate_json_bodies[0]).unwrap(),
                serde_json::json!({ "status": "invalid_credentials" })
            );
            for loc in &rotate_form_locs {
                assert_eq!(loc, "/pricing?rotate_error=invalid_credentials#rotate-keys");
            }
            for b in &portal_json_bodies {
                assert_eq!(b, &portal_json_bodies[0]);
                assert_eq!(b, &rotate_json_bodies[0]);
            }
            for loc in &portal_form_locs {
                assert_eq!(
                    loc,
                    "/pricing?billing_error=invalid_credentials#manage-billing"
                );
            }

            site_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn checkout_claim_ticket_anonymous_cgnat_admin_url_and_compacted_status_6_1() {
            use std::sync::Mutex;
            use std::sync::atomic::{AtomicUsize, Ordering};

            // 1. Verify RFC 6598 WireGuard/CGNAT `100.64.0.0/10` validation bounds vs public IPv4 rejection.
            for good in [
                "http://100.64.0.1:8080",
                "http://100.100.5.12:9080",
                "http://100.127.255.254:8080",
                "http://[::ffff:100.64.0.1]:8080",
            ] {
                assert!(
                    validate_local_admin_base_url(good).is_ok(),
                    "expected RFC 6598 URL {good} to be allowed"
                );
            }
            for bad in [
                "http://100.63.255.254:8080",
                "http://100.128.0.1:8080",
                "http://[::ffff:100.128.0.1]:8080",
                "http://1.1.1.1:8080",
            ] {
                assert!(
                    validate_local_admin_base_url(bad).is_err(),
                    "expected public IPv4 {bad} to be rejected"
                );
            }

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_1_http_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let blind_key = [0x55; 32];

            // Seed a `>24h` compacted session existing ONLY in `.processed.1` via `pr1:` blind index.
            let compacted_sid = "cs_live_compacted_http_001";
            let pr1_compacted =
                orders::blind_index_payment_ref(&blind_key, &format!("session:{compacted_sid}"))
                    .unwrap();
            std::fs::write(
                format!("{orders_path}.processed.1"),
                format!("{pr1_compacted}\n"),
            )
            .unwrap();

            let captured_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let cf_srv = captured_forms.clone();
            let customer_calls = Arc::new(AtomicUsize::new(0));
            let cc_srv = customer_calls.clone();
            let stripe_get_calls = Arc::new(AtomicUsize::new(0));
            let sg_srv = stripe_get_calls.clone();
            let seq = Arc::new(AtomicUsize::new(0));
            let fail_checkout = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fc_srv = fail_checkout.clone();

            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/customers",
                        post(move || {
                            cc_srv.fetch_add(1, Ordering::SeqCst);
                            async { StatusCode::INTERNAL_SERVER_ERROR }
                        }),
                    )
                    .route(
                        "/v1/checkout/sessions",
                        post(move |body: Bytes| {
                            let cf = cf_srv.clone();
                            let s = seq.clone();
                            let fc = fc_srv.clone();
                            async move {
                                if fc.load(Ordering::SeqCst) {
                                    return (
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        axum::Json(serde_json::json!({
                                            "error": { "type": "api_error", "code": "upstream_down" }
                                        })),
                                    )
                                        .into_response();
                                }
                                cf.lock()
                                    .unwrap()
                                    .push(String::from_utf8_lossy(&body).into_owned());
                                let n = s.fetch_add(1, Ordering::SeqCst) + 1;
                                let sid = format!("cs_live_ticket_sess_{n:010}");
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                                }))
                                .into_response()
                            }
                        }),
                    )
                    .route(
                        "/v1/checkout/sessions/{id}",
                        get(move || {
                            sg_srv.fetch_add(1, Ordering::SeqCst);
                            async { StatusCode::NOT_FOUND }
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let st = AppState {
                leptos: LeptosOptions::builder()
                    .output_name("s3nomi_site")
                    .env(Env::PROD)
                    .site_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
                    .build(),
                stripe: StripeConfig {
                    secret_key: Some(stripe::shared_secret("sk_live_ticket_test_key")),
                    webhook_secret: Some(stripe::shared_secret("whsec_ticket_test_secret")),
                    site_url: "https://s3nomi.net".into(),
                    api_base: format!("http://{stripe_addr}"),
                    price_id: Some("price_ticket_annual".into()),
                    topup_price_id: Some("price_ticket_topup".into()),
                    portal_config_id: None,
                    orders_path: orders_path.clone(),
                },
                stripe_lookup_guard: stripe::StripeLookupGuard::new(),
                rate_limiter: stripe::EndpointRateLimiter::new(),
                pairing_relay: PairingRelayStore::new(),
                server_limits: HttpServerLimits::default(),
                effective_production: true,
                orders: OrderQueue::spawn_with_blind_key(&orders_path, blind_key)
                    .await
                    .unwrap(),
                admin: AdminAuthConfig {
                    admin_url: "http://100.64.0.10:8080".into(),
                    admin_token: Some(Zeroizing::new("prod_tok_6_1".into())),
                    admin_token_error: None,
                },
                legal: LegalConfig::default(),
                app_release: AppReleaseConfig::default(),
                checkout_gate: stripe::BetaCheckoutGate::default(),
            };

            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let app = build_app_router(st);
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    site_listener,
                    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            let client = reqwest::Client::builder()
                .use_preconfigured_tls(stripe::build_pq_rustls_client_config().unwrap())
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .unwrap();

            // 2. HTML `POST /checkout` with `anonymous=1`: `200 OK` Zero-JS Claim Ticket page + CSP `script-src 'none'`.
            let anon_html_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("anonymous=1&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(anon_html_resp.status(), reqwest::StatusCode::OK);
            assert!(
                anon_html_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(
                anon_html_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                anon_html_resp
                    .headers()
                    .get("content-security-policy")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("script-src 'none'")
            );
            let anon_html = anon_html_resp.text().await.unwrap();
            assert!(anon_html.contains("cs_live_ticket_sess_0000000001"));
            assert!(anon_html.contains(
                "<code dir=\"ltr\">https://s3nomi.net/welcome?session_id=cs_live_ticket_sess_0000000001</code>"
            ));
            assert!(anon_html.contains("class=\"ticket-url\""));
            assert!(anon_html.contains("class=\"cta-row\""));
            assert!(anon_html.contains("class=\"inline-action-form\""));
            assert!(anon_html.contains("class=\"btn btn-ghost\""));
            assert!(!anon_html.contains("btn-secondary"));
            assert!(!anon_html.contains("class=\"muted\""));
            assert!(anon_html.contains("/checkout/claim-ticket"));
            assert!(anon_html.contains("Anonymous zero-email checkout selected"));
            assert!(
                anon_html
                    .contains("https://checkout.stripe.com/c/pay/cs_live_ticket_sess_0000000001")
            );
            assert_eq!(customer_calls.load(Ordering::SeqCst), 0);

            // 3. `POST /checkout/claim-ticket` downloads `.txt` receipt for minted session, 404s un-minted, 400s HPP, 403s CSRF.
            let txt_resp = client
                .post(format!("http://{site_addr}/checkout/claim-ticket"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_ticket_sess_0000000001")
                .send()
                .await
                .unwrap();
            assert_eq!(txt_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                txt_resp.headers().get("content-disposition").unwrap(),
                "attachment; filename=\"s3nomi-claim-ticket.txt\""
            );
            assert!(
                txt_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let txt_body = txt_resp.text().await.unwrap();
            assert!(txt_body.contains("cs_live_ticket_sess_0000000001"));
            assert!(
                txt_body.contains(
                    "https://s3nomi.net/welcome?session_id=cs_live_ticket_sess_0000000001"
                )
            );

            let unminted_resp = client
                .post(format!("http://{site_addr}/checkout/claim-ticket"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_unminted_0000000001")
                .send()
                .await
                .unwrap();
            assert_eq!(unminted_resp.status(), reqwest::StatusCode::NOT_FOUND);

            let hpp_ticket = client
                .post(format!("http://{site_addr}/checkout/claim-ticket"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_ticket_sess_0000000001&session_id=cs_live_other")
                .send()
                .await
                .unwrap();
            assert_eq!(hpp_ticket.status(), reqwest::StatusCode::BAD_REQUEST);

            let csrf_ticket = client
                .post(format!("http://{site_addr}/checkout/claim-ticket"))
                .header("origin", "https://evil.example")
                .header("sec-fetch-site", "cross-site")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("session_id=cs_live_ticket_sess_0000000001")
                .send()
                .await
                .unwrap();
            assert_eq!(csrf_ticket.status(), reqwest::StatusCode::FORBIDDEN);

            // 4. JSON `POST /checkout` returns JSON Claim Ticket payload, and HPP `anonymous=0&anonymous=1` returns `400`.
            let json_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.77")
                .body("{\"anonymous\":false,\"confirm_immediate_provisioning\":true}")
                .send()
                .await
                .unwrap();
            assert_eq!(json_resp.status(), reqwest::StatusCode::OK);
            let json_val: serde_json::Value = json_resp.json().await.unwrap();
            assert_eq!(json_val["status"], "ok");
            assert_eq!(json_val["session_id"], "cs_live_ticket_sess_0000000002");
            assert_eq!(
                json_val["claim_url"],
                "https://s3nomi.net/welcome?session_id=cs_live_ticket_sess_0000000002"
            );
            assert_eq!(
                json_val["checkout_url"],
                "https://checkout.stripe.com/c/pay/cs_live_ticket_sess_0000000002"
            );

            let hpp_checkout = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-real-ip", "198.51.100.78")
                .body("anonymous=0&anonymous=1&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(hpp_checkout.status(), reqwest::StatusCode::BAD_REQUEST);

            // 5. `GET /api/order-status` returns `provisioned` + `compacted: true` for `.processed.1` `pr1:`
            //    without querying Stripe (`stripe_get_calls == 0`), while `?session_id=pr1:...` is rejected (`400`)!
            let compacted_resp = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id={compacted_sid}"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(compacted_resp.status(), reqwest::StatusCode::OK);
            let compacted_json: serde_json::Value = compacted_resp.json().await.unwrap();
            assert_eq!(compacted_json["status"], "provisioned");
            assert_eq!(compacted_json["secret_claimable"], false);
            assert_eq!(compacted_json["secret_key_claimed"], true);
            assert_eq!(compacted_json["compacted"], true);
            assert_eq!(stripe_get_calls.load(Ordering::SeqCst), 0);

            let pr1_query_resp = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id={pr1_compacted}"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(pr1_query_resp.status(), reqwest::StatusCode::BAD_REQUEST);
            assert_eq!(
                pr1_query_resp.json::<serde_json::Value>().await.unwrap()["status"],
                "invalid_session_id"
            );

            // 6. Upstream Stripe error parity: JSON `Accept` returns `503` JSON `{status, error_ref}`,
            //    while HTML form returns `303` `/pricing?error=1&ref=...`, both with `no-store` & `no-referrer`.
            fail_checkout.store(true, Ordering::SeqCst);
            let err_json_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.79")
                .body("{\"anonymous\":true,\"confirm_immediate_provisioning\":true}")
                .send()
                .await
                .unwrap();
            assert_eq!(
                err_json_resp.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(
                err_json_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(
                err_json_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            let err_json: serde_json::Value = err_json_resp.json().await.unwrap();
            assert_eq!(err_json["status"], "checkout_unavailable");
            assert!(
                err_json["error_ref"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );

            let err_html_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.80")
                .body("confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(err_html_resp.status(), reqwest::StatusCode::SEE_OTHER);
            assert!(
                err_html_resp
                    .headers()
                    .get("location")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("/pricing?error=1&ref=")
            );

            stripe_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[test]
        fn zero_metadata_logging_policy_and_tracing_audit_6_1_3() {
            assert_eq!(DEFAULT_LOG_FILTER, "warn,s3nomi_site=info");

            let files = [
                ("src/main.rs", include_str!("main.rs")),
                ("src/stripe.rs", include_str!("stripe.rs")),
                ("src/orders.rs", include_str!("orders.rs")),
            ];
            for (name, src) in files {
                // Only inspect production code before `mod tests`.
                let prod_slice = src.split("mod tests").next().unwrap_or(src);
                let mut offset = 0usize;
                while let Some(rel_pos) = prod_slice[offset..].find("tracing::") {
                    let start = offset + rel_pos;
                    let after = &prod_slice[start..];
                    offset = start + "tracing::".len();
                    if !(after.starts_with("tracing::error!")
                        || after.starts_with("tracing::warn!")
                        || after.starts_with("tracing::info!")
                        || after.starts_with("tracing::debug!")
                        || after.starts_with("tracing::trace!"))
                    {
                        continue;
                    }
                    let Some(open_paren) = after.find('(') else {
                        continue;
                    };
                    let mut depth = 0i32;
                    let mut end = after.len();
                    for (i, ch) in after[open_paren..].char_indices() {
                        match ch {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = open_paren + i + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let call_src = &after[..end];
                    for forbidden in [
                        "{sid}",
                        "{sid_for_log}",
                        "{event_id}",
                        "{remote_addr}",
                        "{cid}",
                        "{ak}",
                        "old_access_key",
                        "session_id.trim()",
                        "customer_email",
                        "client_ip",
                    ] {
                        assert!(
                            !call_src.contains(forbidden),
                            "{name} tracing call must never log {forbidden}: {call_src}"
                        );
                    }
                }
            }
        }

        #[tokio::test]
        async fn waiver_checkbox_400_non_eea_multi_currency_and_all_30_eea_auto_refund_anti_clawback_6_13()
         {
            use axum::extract::Path as AxumPath;
            use axum::routing::{delete, get, post};
            use std::sync::Mutex;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_eea_6_13_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let awaiting_path = format!("{orders_path}.awaiting.jsonl");

            // 1. Mock `s3nomi` admin daemon counting `validate_key` invocations
            let admin_calls = Arc::new(AtomicUsize::new(0));
            let ac_srv = admin_calls.clone();
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move || {
                        let ac = ac_srv.clone();
                        async move {
                            ac.fetch_add(1, Ordering::SeqCst);
                            axum::Json(serde_json::json!({
                                "status": "ok",
                                "valid": true,
                                "tenant_id": "cus_victim_eea_999"
                            }))
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            // 2. Mock Stripe API tracking outbound checkout posts, subscription deletes, refunds,
            //    unpaid PI cancels, and supporting conditional hydration + race/outage scenarios.
            let checkout_posts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let sub_deletes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let refund_posts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let pi_cancels: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let race_session_gets = Arc::new(AtomicUsize::new(0));
            let fail_pi_hydration = Arc::new(AtomicBool::new(false));

            let cp_srv = checkout_posts.clone();
            let sd_srv = sub_deletes.clone();
            let rp_srv = refund_posts.clone();
            let pc_srv = pi_cancels.clone();
            let rsg_srv = race_session_gets.clone();
            let fph_srv = fail_pi_hydration.clone();

            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/checkout/sessions",
                        post(move |body: Bytes| {
                            let cp = cp_srv.clone();
                            async move {
                                let body_str = String::from_utf8_lossy(&body).into_owned();
                                let n = {
                                    let mut guard = cp.lock().unwrap();
                                    guard.push(body_str);
                                    guard.len()
                                };
                                let sid = format!("cs_live_eea_minted_{n:012}");
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                                }))
                            }
                        }),
                    )
                    .route(
                        "/v1/checkout/sessions/{sid}",
                        get(move |AxumPath(sid): AxumPath<String>| {
                            let rsg = rsg_srv.clone();
                            async move {
                                if sid.starts_with("cs_live_eea_race_") {
                                    rsg.fetch_add(1, Ordering::SeqCst);
                                    return axum::Json(serde_json::json!({
                                        "id": sid,
                                        "object": "checkout.session",
                                        "livemode": true,
                                        "mode": "subscription",
                                        "status": "complete",
                                        "payment_status": "paid",
                                        "amount_total": 10000,
                                        "customer": "cus_eea_race_1",
                                        "subscription": "sub_eea_race_1",
                                        "invoice": "in_eea_race_1",
                                        "customer_details": { "address": { "country": "US" } },
                                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                                        "metadata": { "order_type": "subscription" }
                                    }));
                                }
                                if sid.starts_with("cs_live_eea_outage_") {
                                    return axum::Json(serde_json::json!({
                                        "id": sid,
                                        "object": "checkout.session",
                                        "livemode": true,
                                        "mode": "payment",
                                        "status": "complete",
                                        "payment_status": "paid",
                                        "amount_total": 1000,
                                        "payment_intent": "pi_outage_hyd_1",
                                        "customer_details": { "address": { "country": "US" } },
                                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                                        "metadata": {
                                            "order_type": "topup",
                                            "access_key_id": "AKIAVICTIM9999999999"
                                        }
                                    }));
                                }
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "livemode": true,
                                    "status": "open"
                                }))
                            }
                        }),
                    )
                    .route(
                        "/v1/payment_intents/{id}",
                        get(move |AxumPath(id): AxumPath<String>| {
                            let fph = fph_srv.clone();
                            async move {
                                if fph.load(Ordering::SeqCst) || id == "pi_outage_hyd_1" {
                                    return (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        axum::Json(serde_json::json!({ "error": { "type": "api_error" } })),
                                    );
                                }
                                if let Some(cc) = id.strip_prefix("pi_hyd_card_") {
                                    let cc_code = cc.split('_').next().unwrap_or("DE");
                                    return (
                                        StatusCode::OK,
                                        axum::Json(serde_json::json!({
                                            "id": id,
                                            "latest_charge": {
                                                "id": format!("ch_hyd_{id}"),
                                                "payment_method_details": {
                                                    "type": "card",
                                                    "card": { "country": cc_code }
                                                }
                                            }
                                        })),
                                    );
                                }
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": id,
                                        "latest_charge": {
                                            "id": format!("ch_for_{id}"),
                                            "payment_method_details": {
                                                "type": "card",
                                                "card": { "country": "US" }
                                            }
                                        }
                                    })),
                                )
                            }
                        }),
                    )
                    .route(
                        "/v1/invoices/{id}",
                        get(move |AxumPath(id): AxumPath<String>| async move {
                            if id == "in_eea_race_1" {
                                return axum::Json(serde_json::json!({
                                    "id": id,
                                    "payment_intent": {
                                        "id": "pi_eea_race_1",
                                        "latest_charge": {
                                            "id": "ch_eea_race_1",
                                            "payment_method_details": {
                                                "type": "card",
                                                "card": { "country": "DE" }
                                            }
                                        }
                                    }
                                }));
                            }
                            axum::Json(serde_json::json!({
                                "id": id,
                                "payment_intent": format!("pi_from_{id}"),
                                "charge": format!("ch_from_{id}")
                            }))
                        }),
                    )
                    .route(
                        "/v1/subscriptions/{id}",
                        delete(move |AxumPath(id): AxumPath<String>| {
                            let sd = sd_srv.clone();
                            async move {
                                sd.lock().unwrap().push(id.clone());
                                axum::Json(serde_json::json!({ "id": id, "status": "canceled" }))
                            }
                        }),
                    )
                    .route(
                        "/v1/refunds",
                        post(move |body: Bytes| {
                            let rp = rp_srv.clone();
                            async move {
                                let b = String::from_utf8_lossy(&body).into_owned();
                                rp.lock().unwrap().push(b.clone());
                                let pi_echo = reqwest::Url::parse(&format!("http://localhost/?{b}"))
                                    .ok()
                                    .and_then(|u| {
                                        u.query_pairs()
                                            .find(|(k, _)| k == "payment_intent")
                                            .map(|(_, v)| v.into_owned())
                                    })
                                    .unwrap_or_else(|| "pi_refunded_1".to_string());
                                axum::Json(serde_json::json!({
                                    "id": "re_mock_1",
                                    "charge": format!("ch_ref_{pi_echo}"),
                                    "payment_intent": pi_echo
                                }))
                            }
                        }),
                    )
                    .route(
                        "/v1/payment_intents/{id}/cancel",
                        post(move |AxumPath(id): AxumPath<String>| {
                            let pc = pc_srv.clone();
                            async move {
                                pc.lock().unwrap().push(id);
                                // Simulate SEPA already locked/uncancelable -> HTTP 400!
                                (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": { "code": "payment_intent_unexpected_state" }
                                    })),
                                )
                            }
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_6_13"),
            )
            .await;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_eea_6_13_test"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_eea_6_13_test"));
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    checkout_per_ip_burst: 500.0,
                    checkout_global_burst: 500.0,
                    topup_per_ip_burst: 500.0,
                    topup_per_key_burst: 500.0,
                    order_status_per_ip_burst: 500.0,
                    ..Default::default()
                });

            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let app = build_app_router(st.clone());
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, app).await;
            });
            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // A. Mandatory `confirm_immediate_provisioning` waiver rejected `400 Bad Request`
            //    with ZERO `s3nomi` or Stripe API calls on BOTH `/checkout` and `/checkout/topup`!
            for (bad_body, is_json) in [
                ("", false),
                ("anonymous=1", false),
                ("confirm_immediate_provisioning=0", false),
                (
                    "confirm_immediate_provisioning=0&confirm_immediate_provisioning=1",
                    false,
                ),
                ("{\"anonymous\":false}", true),
                (
                    "{\"anonymous\":true,\"confirm_immediate_provisioning\":false}",
                    true,
                ),
            ] {
                let mut req = client
                    .post(format!("http://{site_addr}/checkout"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin");
                if is_json {
                    req = req
                        .header("content-type", "application/json")
                        .header("accept", "application/json");
                } else {
                    req = req.header("content-type", "application/x-www-form-urlencoded");
                }
                let r = req.body(bad_body).send().await.unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::BAD_REQUEST,
                    "body={bad_body}"
                );
                assert!(
                    r.headers()
                        .get("cache-control")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .contains("no-store")
                );
                assert_eq!(r.headers().get("referrer-policy").unwrap(), "no-referrer");
                if is_json {
                    let j: serde_json::Value = r.json().await.unwrap();
                    assert_eq!(j["status"], "waiver_required");
                } else {
                    let csp = r
                        .headers()
                        .get("content-security-policy")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert!(csp.contains("script-src 'none'"));
                    let html = r.text().await.unwrap();
                    assert!(html.contains("/pricing?checkout_error=waiver_required"));
                }
            }

            for (bad_topup, is_json, expected_href) in [
                (
                    "access_key_id=AKIAVICTIM9999999999&quantity=3",
                    false,
                    "/pricing?topup_error=waiver_required&amp;ak=AKIAVICTIM9999999999&amp;qty=3#topup",
                ),
                (
                    "access_key_id=AKIAVICTIM9999999999&confirm_immediate_provisioning=0",
                    false,
                    "/pricing?topup_error=waiver_required&amp;ak=AKIAVICTIM9999999999#topup",
                ),
                (
                    "access_key_id=AKIAVICTIM9999999999&confirm_immediate_provisioning=0&confirm_immediate_provisioning=1",
                    false,
                    "/pricing?topup_error=waiver_required&amp;ak=AKIAVICTIM9999999999#topup",
                ),
                (
                    "{\"access_key_id\":\"AKIAVICTIM9999999999\",\"confirm_immediate_provisioning\":false}",
                    true,
                    "",
                ),
                (
                    "{\"access_key_id\":\"AKIAVICTIM9999999999\",\"secret_access_key\":\"TOP_SECRET_VALUE_0123456789ABCDEF0123456\"}",
                    true,
                    "",
                ),
            ] {
                let mut req = client
                    .post(format!("http://{site_addr}/checkout/topup"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin");
                if is_json {
                    req = req
                        .header("content-type", "application/json")
                        .header("accept", "application/json");
                } else {
                    req = req.header("content-type", "application/x-www-form-urlencoded");
                }
                let r = req.body(bad_topup).send().await.unwrap();
                assert_eq!(
                    r.status(),
                    reqwest::StatusCode::BAD_REQUEST,
                    "topup={bad_topup}"
                );
                assert!(
                    r.headers()
                        .get("cache-control")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .contains("no-store")
                );
                assert_eq!(r.headers().get("referrer-policy").unwrap(), "no-referrer");
                if is_json {
                    let j: serde_json::Value = r.json().await.unwrap();
                    assert_eq!(j["status"], "waiver_required");
                } else {
                    let csp = r
                        .headers()
                        .get("content-security-policy")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert!(csp.contains("script-src 'none'"));
                    let html = r.text().await.unwrap();
                    assert!(
                        html.contains(expected_href),
                        "expected {expected_href} in:\n{html}"
                    );
                }
            }
            assert_eq!(admin_calls.load(Ordering::SeqCst), 0);
            assert!(checkout_posts.lock().unwrap().is_empty());

            // Non-null/non-string/non-integer JSON `quantity` types (`false`, `[10]`, `1.5`) must fail
            // with `invalid_quantity` rather than silently defaulting to `1` (`0` admin/Stripe calls).
            for bad_json_qty in ["false", "[10]", "1.5"] {
                let r = client
                    .post(format!("http://{site_addr}/checkout/topup"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("content-type", "application/json")
                    .body(format!(
                        "{{\"access_key_id\":\"AKIAVICTIM9999999999\",\"quantity\":{bad_json_qty},\"confirm_immediate_provisioning\":true}}"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::SEE_OTHER);
                assert_eq!(
                    r.headers().get("location").unwrap(),
                    "/pricing?topup_error=invalid_quantity&ak=AKIAVICTIM9999999999#topup",
                    "unexpected location for JSON quantity={bad_json_qty}"
                );
            }
            assert_eq!(admin_calls.load(Ordering::SeqCst), 0);
            assert!(checkout_posts.lock().unwrap().is_empty());

            // B. Valid `confirm_immediate_provisioning=1` creates Checkout Sessions with
            //    `billing_address_collection=required` (and NEVER `allowed_countries`)!
            let sub_ok = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("confirm_immediate_provisioning=on")
                .send()
                .await
                .unwrap();
            assert_eq!(sub_ok.status(), reqwest::StatusCode::OK);
            let topup_ok = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .body("access_key_id=AKIAVICTIM9999999999&confirm_immediate_provisioning=true")
                .send()
                .await
                .unwrap();
            assert_eq!(topup_ok.status(), reqwest::StatusCode::SEE_OTHER);
            {
                let forms = checkout_posts.lock().unwrap();
                assert_eq!(forms.len(), 2);
                for f in forms.iter() {
                    assert!(f.contains("billing_address_collection=required"));
                    assert!(!f.contains("allowed_countries"));
                }
            }

            // Helper to send signed webhooks cleanly
            let now_ts = orders::current_unix_secs() as i64;
            let post_webhook = |payload: serde_json::Value| {
                let c = client.clone();
                let url = format!("http://{site_addr}/stripe/webhook");
                async move {
                    let raw = serde_json::to_vec(&payload).unwrap();
                    let sig = sign_webhook("whsec_eea_6_13_test", now_ts, &raw);
                    c.post(url)
                        .header("stripe-signature", sig)
                        .body(raw)
                        .send()
                        .await
                        .unwrap()
                        .status()
                }
            };

            // C. Non-EEA global multi-currency orders (`GB`, `CH`, `UA`, `CA`, `US`) provision normally!
            for (idx, cc) in ["GB", "CH", "UA", "CA", "US"].iter().enumerate() {
                let ev = serde_json::json!({
                    "id": format!("evt_non_eea_{cc}_{idx}"),
                    "type": "checkout.session.completed",
                    "livemode": true,
                    "data": { "object": {
                        "id": format!("cs_live_non_eea_{cc}_{idx:012}"),
                        "object": "checkout.session",
                        "livemode": true,
                        "mode": "subscription",
                        "status": "complete",
                        "payment_status": "paid",
                        "amount_total": 10000,
                        "customer": format!("cus_non_eea_{cc}"),
                        "subscription": format!("sub_non_eea_{cc}"),
                        "customer_details": {
                            "email": format!("{cc}@example.net"),
                            "address": { "country": cc }
                        },
                        "payment_intent": {
                            "id": format!("pi_non_eea_{cc}"),
                            "latest_charge": {
                                "id": format!("ch_non_eea_{cc}"),
                                "payment_method_details": {
                                    "type": "card",
                                    "card": { "country": cc }
                                }
                            }
                        },
                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                        "metadata": { "order_type": "subscription" }
                    }}
                });
                assert_eq!(post_webhook(ev).await, reqwest::StatusCode::OK);
            }
            assert_eq!(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .count(),
                5,
                "GB, CH, UA, CA, and US purchases must provision into orders.jsonl"
            );

            // D. ALL 30 EEA countries trigger automatic refund + sub cancellation + blinded tombstone
            //    with ZERO entries added to `orders.jsonl` (testing both EEA billing + US card AND US billing + hydrated EEA card)!
            for (idx, cc) in stripe::EEA_EXCLUDED_COUNTRIES.iter().enumerate() {
                // 1) EEA billing country + US card (subscription)
                let sub_ev = serde_json::json!({
                    "id": format!("evt_eea_bill_{cc}_{idx}"),
                    "type": "checkout.session.completed",
                    "livemode": true,
                    "data": { "object": {
                        "id": format!("cs_live_eea_bill_{cc}_{idx:08}"),
                        "object": "checkout.session",
                        "livemode": true,
                        "mode": "subscription",
                        "status": "complete",
                        "payment_status": "paid",
                        "amount_total": 10000,
                        "customer": format!("cus_eea_bill_{cc}"),
                        "subscription": format!("sub_eea_bill_{cc}"),
                        "invoice": format!("in_eea_bill_{cc}"),
                        "customer_details": { "address": { "country": cc } },
                        "payment_intent": {
                            "id": format!("pi_us_card_for_{cc}"),
                            "latest_charge": {
                                "id": format!("ch_us_card_for_{cc}"),
                                "payment_method_details": {
                                    "type": "card",
                                    "card": { "country": "US" }
                                }
                            }
                        },
                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                        "metadata": { "order_type": "subscription" }
                    }}
                });
                assert_eq!(post_webhook(sub_ev).await, reqwest::StatusCode::OK);

                // 2) US billing country + hydrated EEA-issued card (top-up)
                let topup_ev = serde_json::json!({
                    "id": format!("evt_eea_card_{cc}_{idx}"),
                    "type": "checkout.session.completed",
                    "livemode": true,
                    "data": { "object": {
                        "id": format!("cs_live_eea_card_{cc}_{idx:08}"),
                        "object": "checkout.session",
                        "livemode": true,
                        "mode": "payment",
                        "status": "complete",
                        "payment_status": "paid",
                        "amount_total": 1000,
                        "payment_intent": format!("pi_hyd_card_{cc}_{idx}"),
                        "customer_details": { "address": { "country": "US" } },
                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM9999999999",
                            "quota_gb": "10"
                        }
                    }}
                });
                assert_eq!(post_webhook(topup_ev).await, reqwest::StatusCode::OK);
            }
            // Still ONLY the 5 non-EEA lines in `orders.jsonl`!
            assert_eq!(
                std::fs::read_to_string(&orders_path)
                    .unwrap()
                    .lines()
                    .count(),
                5
            );
            assert_eq!(sub_deletes.lock().unwrap().len(), 30);
            assert_eq!(refund_posts.lock().unwrap().len(), 60);
            assert!(
                refund_posts
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|r| r.contains("metadata%5Bs3nomi_eea_excluded%5D=1"))
            );

            // E. Unpaid SEPA (`payment_status == "unpaid"`, `DE`) cancels `sub_` + best-effort cancels `pi_`
            //    (mock returns 400 locked) without failing 500, then refunds on `async_payment_succeeded`!
            let sepa_unpaid_ev = serde_json::json!({
                "id": "evt_eea_sepa_unpaid_1",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_eea_sepa_unpaid_0001",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "subscription",
                    "status": "complete",
                    "payment_status": "unpaid",
                    "amount_total": 10000,
                    "customer": "cus_eea_sepa_1",
                    "subscription": "sub_eea_sepa_1",
                    "payment_intent": "pi_eea_sepa_locked_1",
                    "customer_details": { "address": { "country": "DE" } },
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": { "order_type": "subscription" }
                }}
            });
            assert_eq!(post_webhook(sepa_unpaid_ev).await, reqwest::StatusCode::OK);
            assert_eq!(
                pi_cancels.lock().unwrap().as_slice(),
                &["pi_eea_sepa_locked_1"]
            );
            assert!(
                sub_deletes
                    .lock()
                    .unwrap()
                    .contains(&"sub_eea_sepa_1".to_string())
            );
            // `/welcome` immediately displays EEA refund notice
            let sepa_welcome = client
                .get(format!(
                    "http://{site_addr}/welcome?session_id=cs_live_eea_sepa_unpaid_0001"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(sepa_welcome.status(), reqwest::StatusCode::OK);
            let sepa_html = sepa_welcome.text().await.unwrap();
            assert!(sepa_html.contains("Order Automatically Refunded — EEA Purchases Excluded"));
            assert!(!sepa_html.contains("http-equiv=\"refresh\""));

            // Locked SEPA later settles -> `async_payment_succeeded` refunds with `s3nomi_eea_excluded=1`!
            let refunds_before_sepa_settle = refund_posts.lock().unwrap().len();
            let sepa_settled_ev = serde_json::json!({
                "id": "evt_eea_sepa_settled_1",
                "type": "checkout.session.async_payment_succeeded",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_eea_sepa_unpaid_0001",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "subscription",
                    "status": "complete",
                    "payment_status": "paid",
                    "amount_total": 10000,
                    "customer": "cus_eea_sepa_1",
                    "subscription": "sub_eea_sepa_1",
                    "payment_intent": "pi_eea_sepa_locked_1",
                    "customer_details": { "address": { "country": "DE" } },
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": { "order_type": "subscription" }
                }}
            });
            assert_eq!(post_webhook(sepa_settled_ev).await, reqwest::StatusCode::OK);
            assert_eq!(
                refund_posts.lock().unwrap().len(),
                refunds_before_sepa_settle + 1
            );
            assert!(
                refund_posts
                    .lock()
                    .unwrap()
                    .last()
                    .unwrap()
                    .contains("payment_intent=pi_eea_sepa_locked_1")
            );

            // F. Synchronous `/welcome` & `/api/order-status` fallback racing ahead of webhook
            //    auto-refunds once and caches `"refunded_eea_excluded"` in `.awaiting.jsonl` (0 subsequent Stripe calls)!
            let race_sid = "cs_live_eea_race_000000000001";
            st.stripe_lookup_guard.record_minted_session(race_sid);
            let race_welcome = client
                .get(format!("http://{site_addr}/welcome?session_id={race_sid}"))
                .send()
                .await
                .unwrap();
            assert_eq!(race_welcome.status(), reqwest::StatusCode::OK);
            let race_html = race_welcome.text().await.unwrap();
            assert!(race_html.contains("Order Automatically Refunded — EEA Purchases Excluded"));
            assert!(!race_html.contains("http-equiv=\"refresh\""));
            assert_eq!(race_session_gets.load(Ordering::SeqCst), 1);

            for _ in 0..2 {
                let api_r = client
                    .get(format!(
                        "http://{site_addr}/api/order-status?session_id={race_sid}"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(api_r.status(), reqwest::StatusCode::OK);
                let api_j: serde_json::Value = api_r.json().await.unwrap();
                assert_eq!(api_j["status"], "refunded_eea_excluded");
            }
            assert_eq!(
                race_session_gets.load(Ordering::SeqCst),
                1,
                "already-refunded EEA session must never re-query Stripe"
            );

            // G. Transient 503 hydration failure fails closed (`500` on webhook, `503` on `/api/order-status`)
            let outage_sid = "cs_live_eea_outage_0000000001";
            st.stripe_lookup_guard.record_minted_session(outage_sid);
            let outage_api = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id={outage_sid}"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(
                outage_api.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );

            fail_pi_hydration.store(true, Ordering::SeqCst);
            let outage_wh = serde_json::json!({
                "id": "evt_eea_hyd_503",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_eea_hyd_outage_0001",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "payment",
                    "status": "complete",
                    "payment_status": "paid",
                    "amount_total": 1000,
                    "payment_intent": "pi_outage_hyd_1",
                    "customer_details": { "address": { "country": "US" } },
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIAVICTIM9999999999"
                    }
                }}
            });
            assert_eq!(
                post_webhook(outage_wh).await,
                reqwest::StatusCode::INTERNAL_SERVER_ERROR
            );
            fail_pi_hydration.store(false, Ordering::SeqCst);

            // H. `$0`-Cost Secretless Top-Up Clawback Exploit Blocked!
            //    When `charge.refunded` / `customer.subscription.deleted` / `charge.dispute.created` arrives
            //    for an EEA-excluded top-up or subscription (EVEN WITHOUT `s3nomi_eea_excluded` metadata on
            //    the webhook object, matched solely via `.awaiting.jsonl` blinded refs!), `orders.jsonl`
            //    receives ZERO `"revoke_topup"` or `"deactivate"` records!
            let fr_idx = stripe::EEA_EXCLUDED_COUNTRIES
                .iter()
                .position(|&c| c == "FR")
                .unwrap();
            let fr_pi = format!("pi_hyd_card_FR_{fr_idx}");
            let fr_ch = format!("ch_hyd_{fr_pi}");
            let clawback_attempts = [
                // 1) `charge.refunded` carrying `refunds.data[0].metadata.s3nomi_eea_excluded = "1"`
                serde_json::json!({
                    "id": "evt_clawback_rf_meta",
                    "type": "charge.refunded",
                    "livemode": true,
                    "data": { "object": {
                        "id": fr_ch,
                        "refunded": true,
                        "amount": 1000,
                        "amount_refunded": 1000,
                        "payment_intent": fr_pi,
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM9999999999",
                            "quota_gb": "10"
                        },
                        "refunds": { "data": [{ "id": "re_fr_1", "metadata": { "s3nomi_eea_excluded": "1" } }] }
                    }}
                }),
                // 2) `charge.refunded` WITHOUT `s3nomi_eea_excluded` metadata (matched via `.awaiting.jsonl` blinded refs!)
                serde_json::json!({
                    "id": "evt_clawback_rf_local_ref",
                    "type": "charge.refunded",
                    "livemode": true,
                    "data": { "object": {
                        "id": format!("ch_ref_{fr_pi}"),
                        "refunded": true,
                        "amount": 1000,
                        "amount_refunded": 1000,
                        "payment_intent": fr_pi,
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM9999999999",
                            "quota_gb": "10"
                        }
                    }}
                }),
                // 3) `customer.subscription.deleted` for canceled EEA subscription `sub_eea_bill_FR`
                serde_json::json!({
                    "id": "evt_clawback_sub_del",
                    "type": "customer.subscription.deleted",
                    "livemode": true,
                    "data": { "object": {
                        "id": "sub_eea_bill_FR",
                        "status": "canceled",
                        "customer": "cus_victim_eea_999",
                        "metadata": { "order_type": "subscription" }
                    }}
                }),
                // 4) `charge.dispute.created` referencing the EEA top-up charge `fr_ch`
                serde_json::json!({
                    "id": "evt_clawback_dispute",
                    "type": "charge.dispute.created",
                    "livemode": true,
                    "data": { "object": {
                        "id": "dp_clawback_1",
                        "charge": {
                            "id": fr_ch,
                            "payment_intent": fr_pi,
                            "metadata": {
                                "order_type": "topup",
                                "access_key_id": "AKIAVICTIM9999999999"
                            }
                        }
                    }}
                }),
            ];
            for ev in clawback_attempts {
                assert_eq!(post_webhook(ev).await, reqwest::StatusCode::OK);
            }
            let orders_raw_before_legit = std::fs::read_to_string(&orders_path).unwrap();
            assert_eq!(orders_raw_before_legit.lines().count(), 5);
            assert!(!orders_raw_before_legit.contains("revoke_topup"));
            assert!(!orders_raw_before_legit.contains("deactivate"));

            // Legitimate non-EEA top-up dispute on the same `AKIAVICTIM9999999999` still emits `revoke_topup`!
            let legit_topup_dispute = serde_json::json!({
                "id": "evt_legit_non_eea_dispute",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_legit_non_eea_1",
                    "charge": {
                        "id": "ch_legit_non_eea_1",
                        "payment_intent": "pi_legit_non_eea_1",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM9999999999",
                            "quota_gb": "10"
                        }
                    }
                }}
            });
            assert_eq!(
                post_webhook(legit_topup_dispute).await,
                reqwest::StatusCode::OK
            );
            let orders_after_legit = std::fs::read_to_string(&orders_path).unwrap();
            assert_eq!(orders_after_legit.lines().count(), 6);
            assert!(orders_after_legit.contains("\"order_type\":\"revoke_topup\""));

            // Verify `.awaiting.jsonl` holds zero plaintext EEA session/PI/charge/sub IDs!
            let awaiting_raw = std::fs::read_to_string(&awaiting_path).unwrap();
            assert!(!awaiting_raw.contains(race_sid));
            assert!(!awaiting_raw.contains(&fr_pi));
            assert!(!awaiting_raw.contains(&fr_ch));
            assert!(!awaiting_raw.contains("sub_eea_bill_FR"));

            admin_srv.abort();
            stripe_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn secretless_topup_6_14_e2e_isolation_redaction_and_deactivation_reason() {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_14_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");
            let processed_path = format!("{orders_path}.processed");
            let awaiting_path = format!("{orders_path}.awaiting.jsonl");

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(|axum::Json(req): axum::Json<serde_json::Value>| async move {
                        if let Some(sk) = req["secret_key"].as_str()
                            && sk != "VALID_SECRET_KEY_614_0123456789ABCDEF"
                        {
                            return (
                                StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({
                                    "error": "Invalid credentials: secret_key does not match access_key"
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "status": "ok",
                                "order_type": "validate_key",
                                "tenant_id": "cus_victim_e2e_614",
                                "access_key": "AKIAVICTIM6140000001",
                            })),
                        )
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let stripe_posts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let sp_srv = stripe_posts.clone();
            let stripe_seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let ss_srv = stripe_seq.clone();
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions",
                    post(move |body: Bytes| {
                        let sp = sp_srv.clone();
                        let ss = ss_srv.clone();
                        async move {
                            sp.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&body).into_owned());
                            let n = ss.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            let sid = format!("cs_live_614_e2e_{n:010}");
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                                })),
                            )
                        }
                    }),
                );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_6_14"),
            )
            .await;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_6_14_test_key"));
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.stripe.topup_price_id = Some("price_topup_6_14".into());

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    site_listener,
                    router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Secretless `POST /checkout/topup` omits `customer=` and `customer_creation`,
            //    stamps `secret_authenticated=0`, and persists `pr1:`-blinded `"secretless_topup"` in `.awaiting.jsonl`!
            let r_sl = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.11")
                .body("access_key_id=AKIAVICTIM6140000001&quantity=2&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(r_sl.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                r_sl.headers().get("location").unwrap(),
                "https://checkout.stripe.com/c/pay/cs_live_614_e2e_0000000001"
            );
            let sid_sl = "cs_live_614_e2e_0000000001";

            // 2. Secret-authenticated `POST /checkout/topup` binds `customer=cus_victim_e2e_614`
            //    and stamps `secret_authenticated=1`!
            let r_auth = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.12")
                .body("access_key_id=AKIAVICTIM6140000001&secret_access_key=VALID_SECRET_KEY_614_0123456789ABCDEF&quantity=3&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(r_auth.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                r_auth.headers().get("location").unwrap(),
                "https://checkout.stripe.com/c/pay/cs_live_614_e2e_0000000002"
            );
            let sid_auth = "cs_live_614_e2e_0000000002";

            {
                let posts = stripe_posts.lock().unwrap();
                assert_eq!(posts.len(), 2);
                assert!(!posts[0].contains("customer="));
                assert!(!posts[0].contains("customer_creation"));
                assert!(posts[0].contains("metadata%5Bsecret_authenticated%5D=0"));
                assert!(
                    posts[0]
                        .contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=0")
                );

                assert!(posts[1].contains("customer=cus_victim_e2e_614"));
                assert!(!posts[1].contains("customer_creation"));
                assert!(posts[1].contains("metadata%5Bsecret_authenticated%5D=1"));
                assert!(
                    posts[1]
                        .contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=1")
                );
            }

            let awaiting_raw = std::fs::read_to_string(&awaiting_path).unwrap();
            assert!(
                !awaiting_raw.contains(sid_sl),
                ".awaiting.jsonl must not store plaintext cs_ session_id"
            );
            assert!(awaiting_raw.contains("\"status\":\"secretless_topup\""));

            // 3. Deliver Stripe webhooks for both sessions, simulate `s3nomi-onboard` writing
            //    `.results.jsonl` WITHOUT `secret_authenticated`, mark processed, and compact `orders.jsonl`!
            let now_i64 = orders::current_unix_secs() as i64;
            let post_wh = |ev: serde_json::Value| {
                let cli = &client;
                let url = format!("http://{site_addr}/stripe/webhook");
                async move {
                    let body = serde_json::to_vec(&ev).unwrap();
                    let sig = sign_webhook("whsec_test_secret_821", now_i64, &body);
                    cli.post(url)
                        .header("stripe-signature", sig)
                        .body(body)
                        .send()
                        .await
                        .unwrap()
                        .status()
                }
            };

            assert_eq!(
                post_wh(serde_json::json!({
                    "id": "evt_614_sl_done",
                    "type": "checkout.session.completed",
                    "livemode": true,
                    "data": { "object": {
                        "id": sid_sl,
                        "mode": "payment",
                        "payment_status": "paid",
                        "customer_details": { "address": { "country": "US" } },
                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM6140000001",
                            "unit_quota_gb": "10",
                            "topup_quantity": "2",
                            "quota_gb": "20",
                            "price_id": "price_topup_6_14",
                            "secret_authenticated": "0"
                        }
                    }}
                }))
                .await,
                reqwest::StatusCode::OK
            );
            assert_eq!(
                post_wh(serde_json::json!({
                    "id": "evt_614_auth_done",
                    "type": "checkout.session.completed",
                    "livemode": true,
                    "data": { "object": {
                        "id": sid_auth,
                        "mode": "payment",
                        "payment_status": "paid",
                        "customer": "cus_victim_e2e_614",
                        "customer_details": { "address": { "country": "US" } },
                        "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAVICTIM6140000001",
                            "unit_quota_gb": "10",
                            "topup_quantity": "3",
                            "quota_gb": "30",
                            "price_id": "price_topup_6_14",
                            "secret_authenticated": "1"
                        }
                    }}
                }))
                .await,
                reqwest::StatusCode::OK
            );

            let now_u64 = orders::current_unix_secs();
            let results_body = format!(
                "{}\n{}\n",
                serde_json::json!({
                    "event_id": "evt_614_sl_done",
                    "session_id": sid_sl,
                    "order_type": "topup",
                    "tenant_id": "cus_victim_e2e_614",
                    "bucket": "sn-victim-e2e-614",
                    "access_key": "AKIAVICTIM6140000001",
                    "quota_gb": 20,
                    "monthly_quota_bytes": 9_019_431_321_i64,
                    "yearly_quota_bytes": 107_374_182_400_i64,
                    "provisioned_at": now_u64,
                }),
                serde_json::json!({
                    "event_id": "evt_614_auth_done",
                    "session_id": sid_auth,
                    "order_type": "topup",
                    "tenant_id": "cus_victim_e2e_614",
                    "bucket": "sn-victim-e2e-614",
                    "access_key": "AKIAVICTIM6140000001",
                    "quota_gb": 30,
                    "monthly_quota_bytes": 41_875_931_136_i64,
                    "yearly_quota_bytes": 139_586_437_120_i64,
                    "provisioned_at": now_u64,
                }),
            );
            std::fs::write(&results_path, results_body).unwrap();
            std::fs::write(&processed_path, "evt_614_sl_done\nevt_614_auth_done\n").unwrap();
            st.orders.compact_now().await.unwrap();

            // 4. `GET /api/order-status` & `GET /welcome` redact secretless top-up completely!
            let api_sl_text = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id={sid_sl}"
                ))
                .header("x-real-ip", "198.51.100.21")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(!api_sl_text.contains("cus_victim_e2e_614"));
            assert!(!api_sl_text.contains("sn-victim-e2e-614"));
            assert!(!api_sl_text.contains("9019431321"));
            assert!(!api_sl_text.contains("107374182400"));
            let api_sl: serde_json::Value = serde_json::from_str(&api_sl_text).unwrap();
            assert_eq!(api_sl["status"], "provisioned");
            assert_eq!(api_sl["order_type"], "topup");
            assert_eq!(api_sl["secret_authenticated"], false);
            assert_eq!(api_sl["quota_gb"], 20);
            assert_eq!(api_sl["secret_claimable"], false);
            assert!(api_sl["tenant_id"].is_null());
            assert!(api_sl["bucket"].is_null());
            assert!(api_sl["monthly_quota_bytes"].is_null());
            assert!(api_sl["yearly_quota_bytes"].is_null());

            let welcome_sl = client
                .get(format!("http://{site_addr}/welcome?session_id={sid_sl}"))
                .header("x-real-ip", "198.51.100.22")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(welcome_sl.contains("Top-Up Credited (+20 GiB)"));
            assert!(!welcome_sl.contains("cus_victim_e2e_614"));
            assert!(!welcome_sl.contains("sn-victim-e2e-614"));
            assert!(!welcome_sl.contains("9019431321"));
            assert!(!welcome_sl.contains("107374182400"));

            // 5. Secret-authenticated top-up exposes full metadata on `/api/order-status` & `/welcome`!
            let api_auth: serde_json::Value = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id={sid_auth}"
                ))
                .header("x-real-ip", "198.51.100.23")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(api_auth["status"], "provisioned");
            assert_eq!(api_auth["order_type"], "topup");
            assert_eq!(api_auth["secret_authenticated"], true);
            assert_eq!(api_auth["tenant_id"], "cus_victim_e2e_614");
            assert_eq!(api_auth["bucket"], "sn-victim-e2e-614");
            assert_eq!(api_auth["quota_gb"], 30);
            assert_eq!(api_auth["monthly_quota_bytes"], 41_875_931_136_i64);
            assert_eq!(api_auth["yearly_quota_bytes"], 139_586_437_120_i64);

            let welcome_auth = client
                .get(format!("http://{site_addr}/welcome?session_id={sid_auth}"))
                .header("x-real-ip", "198.51.100.24")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(welcome_auth.contains("Storage Quota Top-Up Confirmed"));
            assert!(welcome_auth.contains("cus_victim_e2e_614"));
            assert!(welcome_auth.contains("sn-victim-e2e-614"));
            assert!(welcome_auth.contains("+30 GiB"));
            assert!(welcome_auth.contains("39.0 GiB (41875931136 bytes)"));
            assert!(welcome_auth.contains("130.0 GiB (139586437120 bytes)"));
            assert!(!welcome_auth.contains("30 GB"));
            assert!(!welcome_auth.contains("39.0 GB"));
            assert!(!welcome_auth.contains("130.0 GB"));

            // 6. Top-up chargeback/refund emits `revoke_topup` (NEVER `deactivate`), while subscription
            //    deactivations emit `PaymentRevoked` vs `LapsedNaturalExpiry`!
            assert_eq!(
                post_wh(serde_json::json!({
                    "id": "evt_614_e2e_topup_dispute",
                    "type": "charge.dispute.created",
                    "livemode": true,
                    "data": { "object": {
                        "id": "dp_614_e2e_topup",
                        "charge": {
                            "id": "ch_614_e2e_topup",
                            "metadata": {
                                "order_type": "topup",
                                "access_key_id": "AKIAVICTIM6140000001",
                                "quota_gb": "20",
                                "price_id": "price_topup_6_14",
                                "secret_authenticated": "0"
                            }
                        }
                    }}
                }))
                .await,
                reqwest::StatusCode::OK
            );
            assert_eq!(
                post_wh(serde_json::json!({
                    "id": "evt_614_e2e_sub_del",
                    "type": "customer.subscription.deleted",
                    "livemode": true,
                    "data": { "object": {
                        "id": "sub_614_e2e_del",
                        "status": "canceled",
                        "customer": "cus_614_e2e_lapsed",
                        "metadata": { "order_type": "subscription" }
                    }}
                }))
                .await,
                reqwest::StatusCode::OK
            );

            let orders_tail = std::fs::read_to_string(&orders_path).unwrap();
            let parsed_tail: Vec<serde_json::Value> = orders_tail
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let topup_dp = parsed_tail
                .iter()
                .find(|v| v["event_id"] == "evt_614_e2e_topup_dispute")
                .expect("topup dispute queued");
            assert_eq!(topup_dp["order_type"], "revoke_topup");
            assert_eq!(topup_dp["reason"], "dispute_created");
            assert!(topup_dp["deactivation_reason"].is_null());

            let sub_del = parsed_tail
                .iter()
                .find(|v| v["event_id"] == "evt_614_e2e_sub_del")
                .expect("sub deleted queued");
            assert_eq!(sub_del["order_type"], "deactivate");
            assert_eq!(sub_del["reason"], "subscription_deleted");
            assert_eq!(sub_del["deactivation_reason"], "LapsedNaturalExpiry");

            admin_srv.abort();
            stripe_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn prod_startup_requires_platform_sha256s_and_5_16_validate_key_error_code_parity() {
            // 1. `evaluate_startup_config_for_build` rejects missing `S3NOMI_SHA256_*` in PROD
            //    while keeping `S3NOMI_SHA256_CLI` optional.
            let valid_stripe = StripeConfig {
                secret_key: Some(stripe::shared_secret("sk_live_prod_615_key")),
                webhook_secret: Some(stripe::shared_secret("whsec_prod_615_secret")),
                site_url: "https://s3nomi.net".into(),
                api_base: "https://api.stripe.com".into(),
                price_id: None,
                topup_price_id: None,
                portal_config_id: None,
                orders_path: "data/orders.jsonl".into(),
            };
            let valid_admin = AdminAuthConfig {
                admin_url: "http://127.0.0.1:8080".into(),
                admin_token: Some(Zeroizing::new("live_admin_tok_615".into())),
                admin_token_error: None,
            };
            let valid_legal = LegalConfig::default();

            let missing_sha_report = evaluate_startup_config_for_build(
                &Env::PROD,
                &valid_stripe,
                &valid_admin,
                &valid_legal,
                &AppReleaseConfig::default(),
                Some("false"),
                None,
                true,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(missing_sha_report.effective_production);
            assert_eq!(missing_sha_report.problems.len(), 4);
            for var in [
                "S3NOMI_SHA256_LINUX",
                "S3NOMI_SHA256_MACOS",
                "S3NOMI_SHA256_WINDOWS",
                "S3NOMI_SHA256_ANDROID",
            ] {
                assert!(
                    missing_sha_report.problems.iter().any(|p| p.contains(var)),
                    "missing {var} in {:?}",
                    missing_sha_report.problems
                );
            }

            let ok_prod_report = evaluate_startup_config_for_build(
                &Env::PROD,
                &valid_stripe,
                &valid_admin,
                &valid_legal,
                &test_valid_prod_app_release_config(),
                Some("false"),
                None,
                true,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
                orders::BlindIndexKeyResolution::for_key([0x11; 32]),
            );
            assert!(
                ok_prod_report.problems.is_empty(),
                "expected valid PROD report with 4 platform SHA-256s and None CLI: {:?}",
                ok_prod_report.problems
            );

            // 2. `5.16` `classify_topup_validation_error` maps all 6 structured `../s3nomi` `14.2`
            //    `error_code`s 1-for-1 (and keeps legacy `error` message fallbacks when absent).
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::NOT_FOUND,
                    "invalid_key",
                    "Tenant account deactivated",
                    true
                ),
                KeyValidationOutcome::InvalidKey
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::BAD_REQUEST,
                    "secret_mismatch",
                    "deactivated or wrong secret",
                    true
                ),
                KeyValidationOutcome::SecretMismatch
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::GONE,
                    "expired_subscription",
                    "expired",
                    true
                ),
                KeyValidationOutcome::SubscriptionExpired
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::BAD_REQUEST,
                    "payment_revoked",
                    "API key revoked due to payment dispute",
                    true
                ),
                KeyValidationOutcome::AccountInactive
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::BAD_REQUEST,
                    "key_revoked",
                    "Tenant account is deactivated",
                    true
                ),
                KeyValidationOutcome::KeyDeactivated
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::GONE,
                    "account_inactive",
                    "suspended",
                    true
                ),
                KeyValidationOutcome::AccountInactive
            );
            assert_eq!(
                classify_topup_validation_error(
                    reqwest::StatusCode::BAD_REQUEST,
                    "",
                    "API key has been revoked",
                    false
                ),
                KeyValidationOutcome::KeyDeactivated
            );

            // 3. `5.16` `authenticate_account_against_s3nomi` inspects `error_code` BEFORE `error` text
            //    so `"key_revoked"` / `"secret_mismatch"` / `"invalid_key"` ALWAYS return
            //    `BillingAuthOutcome::InvalidCredentials` even when `err_msg` mentions `"deactivated"`!
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(
                        |axum::Json(req): axum::Json<serde_json::Value>| async move {
                            let ak = req["access_key"].as_str().unwrap_or("");
                            match ak {
                                "AKIA516REVOKED000001" => (
                                    StatusCode::GONE,
                                    axum::Json(serde_json::json!({
                                        "error_code": "key_revoked",
                                        "error": "Key deactivated or subscription has expired"
                                    })),
                                ),
                                "AKIA516SECRETMISM002" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error_code": "secret_mismatch",
                                        "error": "Tenant deactivated notice"
                                    })),
                                ),
                                "AKIA516INVALIDKEY003" => (
                                    StatusCode::NOT_FOUND,
                                    axum::Json(serde_json::json!({
                                        "error_code": "invalid_key",
                                        "error": "Tenant deactivated notice"
                                    })),
                                ),
                                "AKIA516PAYREVOKED004" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error_code": "payment_revoked",
                                        "error": "Payment chargeback"
                                    })),
                                ),
                                "AKIA516EXPIRED000005" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error_code": "expired_subscription",
                                        "error": "Subscription expired"
                                    })),
                                ),
                                "AKIA516INACTIVE00006" => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error_code": "account_inactive",
                                        "error": "Account inactive"
                                    })),
                                ),
                                _ => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({ "error": "Unknown" })),
                                ),
                            }
                        },
                    ),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let cfg = AdminAuthConfig {
                admin_url: format!("http://{admin_addr}"),
                admin_token: Some(Zeroizing::new("tok_5_16".into())),
                admin_token_error: None,
            };
            let valid_sk = "VALID_TEST_SECRET_VALUE_0123456789ABCDEF";
            for ak in [
                "AKIA516REVOKED000001",
                "AKIA516SECRETMISM002",
                "AKIA516INVALIDKEY003",
            ] {
                assert_eq!(
                    authenticate_account_against_s3nomi(&cfg, ak, valid_sk, false).await,
                    BillingAuthOutcome::InvalidCredentials,
                    "ak={ak} must return InvalidCredentials via error_code precedence"
                );
            }
            for ak in [
                "AKIA516PAYREVOKED004",
                "AKIA516EXPIRED000005",
                "AKIA516INACTIVE00006",
            ] {
                assert_eq!(
                    authenticate_account_against_s3nomi(&cfg, ak, valid_sk, false).await,
                    BillingAuthOutcome::AccountInactive,
                    "ak={ak} must return AccountInactive via error_code"
                );
            }
            admin_srv.abort();
        }

        #[tokio::test]
        async fn account_status_6_15_enforces_csrf_anti_oracle_no_store_meters_rescue_and_notices()
        {
            use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

            let upstream_status = Arc::new(AtomicU16::new(200));
            let admin_calls = Arc::new(AtomicUsize::new(0));
            let us_srv = upstream_status.clone();
            let ac_srv = admin_calls.clone();

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |axum::Json(req): axum::Json<serde_json::Value>| {
                        let us = us_srv.clone();
                        let ac = ac_srv.clone();
                        async move {
                            ac.fetch_add(1, Ordering::SeqCst);
                            let forced = us.load(Ordering::SeqCst);
                            if forced == 429 {
                                let mut hdrs = HeaderMap::new();
                                hdrs.insert(
                                    axum::http::header::RETRY_AFTER,
                                    HeaderValue::from_static("45"),
                                );
                                return (
                                    StatusCode::TOO_MANY_REQUESTS,
                                    hdrs,
                                    axum::Json(serde_json::json!({
                                        "error": "upstream rate limit",
                                        "retry_after_secs": 45
                                    })),
                                );
                            }
                            if forced != 200 {
                                let code = StatusCode::from_u16(forced)
                                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                                return (
                                    code,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "error": format!("forced status {forced}")
                                    })),
                                );
                            }
                            let ot = req["order_type"].as_str().unwrap_or("");
                            let ak = req["access_key"].as_str().unwrap_or("");
                            let sk = req["secret_key"].as_str().unwrap_or("");
                            let allow_inactive = req["allow_inactive"].as_bool().unwrap_or(false);
                            if ot != "validate_key" || !allow_inactive {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({ "error": "expected validate_key allow_inactive=true" })),
                                );
                            }

                            match (ak, sk) {
                                ("AKIASTATUSACTIVE0001", "ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK") => (
                                    StatusCode::OK,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "validate_key",
                                        "tenant_id": "cus_active_615",
                                        "access_key": "AKIASTATUSACTIVE0001",
                                        "bucket": "sn-active-615",
                                        "is_active": true,
                                        "subscription_expires_at_ms": 1_800_000_000_000_i64,
                                        "next_monthly_reset_at_ms": 1_769_904_000_000_i64,
                                        "monthly_quota_bytes": 9_019_431_321_i64,
                                        "yearly_quota_bytes": 107_374_182_400_i64,
                                        "monthly_used_bytes": 2_147_483_648_i64,
                                        "yearly_used_bytes": 15_247_133_900_i64,
                                        "total_uploaded_bytes": 21_474_836_480_i64,
                                        "total_downloaded_bytes": 32_212_254_720_i64,
                                        "manifest_rescue_bytes_used": 1_048_576_i64,
                                        "pending_notices": []
                                    })),
                                ),
                                ("AKIASTATUSLAPSED0002", "LAPSED_STATUS_SECRET_0123456789ABCDEFGHIJK") => (
                                    StatusCode::OK,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "validate_key",
                                        "tenant_id": "cus_lapsed_615",
                                        "access_key": "AKIASTATUSLAPSED0002",
                                        "bucket": "sn-lapsed-615",
                                        "is_active": false,
                                        "deactivation_reason": "lapsed_natural_expiry",
                                        "subscription_expires_at_ms": 1_709_251_199_000_i64,
                                        "next_monthly_reset_at_ms": 1_711_843_200_000_i64,
                                        "monthly_quota_bytes": 9_019_431_321_i64,
                                        "yearly_quota_bytes": 107_374_182_400_i64,
                                        "monthly_used_bytes": 1_073_741_824_i64,
                                        "yearly_used_bytes": 53_687_091_200_i64,
                                        "total_uploaded_bytes": 53_687_091_200_i64,
                                        "total_egress_bytes": 10_737_418_240_i64,
                                        "manifest_rescue_bytes_used": 2_097_152_i64,
                                        "manifest_rescue_reserve_bytes": 67_108_864_i64,
                                        "notices": [{
                                            "notice_id": "ntc_<script>615</script>",
                                            "created_at_ms": 1_709_251_199_000_i64,
                                            "kind": "dmca_share_takedown",
                                            "share_id": "shr_615_dmca",
                                            "bucket": "sn-lapsed-615",
                                            "reason_code": "dmca_512c",
                                            "restore_eligible_after_ms": 1_710_460_799_000_i64,
                                            "acknowledged": false
                                        }]
                                    })),
                                ),
                                ("AKIASTATUSREVOKED003", "PAYREV_STATUS_SECRET_0123456789ABCDEFGHIJK") => (
                                    StatusCode::OK,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "tenant_id": "cus_payrev_615",
                                        "access_key": "AKIASTATUSREVOKED003",
                                        "bucket": "sn-payrev-615",
                                        "is_active": false,
                                        "deactivation_reason": "PaymentRevoked",
                                        "monthly_quota_bytes": 9_019_431_321_i64,
                                        "yearly_quota_bytes": 107_374_182_400_i64,
                                    })),
                                ),
                                ("AKIASTATUSSUSPEND004", "SUSPAB_STATUS_SECRET_0123456789ABCDEFGHIJK") => (
                                    StatusCode::OK,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "tenant_id": "cus_susp_615",
                                        "access_key": "AKIASTATUSSUSPEND004",
                                        "bucket": "sn-susp-615",
                                        "is_active": false,
                                        "deactivation_reason": "SuspendedAbuse",
                                        "monthly_quota_bytes": 9_019_431_321_i64,
                                        "yearly_quota_bytes": 107_374_182_400_i64,
                                    })),
                                ),
                                _ => (
                                    StatusCode::BAD_REQUEST,
                                    HeaderMap::new(),
                                    axum::Json(serde_json::json!({
                                        "error_code": "secret_mismatch",
                                        "error": "Invalid credentials"
                                    })),
                                ),
                            }
                        }
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_6_15_status_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_615"),
            )
            .await;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.rate_limiter =
                stripe::EndpointRateLimiter::with_limits(stripe::EndpointRateLimits {
                    account_mgmt_per_key_burst: 10.0,
                    ..Default::default()
                });

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn({
                let r = build_app_router(st.clone());
                async move {
                    let _ = axum::serve(listener, r).await;
                }
            });
            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. CSRF rejection (`403` + `no-store` + `no-referrer`)
            let csrf_resp = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://evil.example")
                .header("sec-fetch-site", "cross-site")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK")
                .send()
                .await
                .unwrap();
            assert_eq!(csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);
            assert_eq!(
                csrf_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                csrf_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert!(
                csrf_resp
                    .text()
                    .await
                    .unwrap()
                    .contains("href=\"/pricing#account-status\"")
            );

            // 2. Local validation rejects malformed AK/SK before contacting `s3nomi`
            let local_rej = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.10")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=")
                .send()
                .await
                .unwrap();
            assert_eq!(local_rej.status(), reqwest::StatusCode::UNAUTHORIZED);
            assert_eq!(admin_calls.load(Ordering::SeqCst), 0);

            // Cross-endpoint per-AKIA backoff blocks immediate rotation guess from a different IP
            let cross_rot_429 = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.11")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=WRONG_SECRET_0123456789ABCDEFGHIJKLMNOP&confirm_rotate=1")
                .send()
                .await
                .unwrap();
            assert_eq!(
                cross_rot_429.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            st.rate_limiter
                .record_account_mgmt_valid_credentials("198.51.100.10", "AKIASTATUSACTIVE0001");

            // 3. Anti-oracle: `400`, `404`, `410`, `422` from `validate_key` map uniformly to
            //    byte-identical `401 {"status":"invalid_credentials"}` (and `303` in form mode),
            //    `401`/`403`/`500` map to `503` `service_unavailable` with zero credential backoff,
            //    and upstream `429` maps to `429` `rate_limited` with `Retry-After` & zero backoff!
            let mut oracle_json_bodies = Vec::new();
            for (idx, code) in [400u16, 404, 410, 422].into_iter().enumerate() {
                upstream_status.store(code, Ordering::SeqCst);
                let ak = format!("AKIAORACLE61500000{idx:02}");
                let r = client
                    .post(format!("http://{site_addr}/account/status"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-s3nomi-claim", "1")
                    .header("content-type", "application/json")
                    .header("accept", "application/json")
                    .header("x-real-ip", format!("198.51.100.{}", 30 + idx))
                    .body(
                        serde_json::json!({
                            "access_key_id": ak,
                            "secret_access_key": "WRONG_SECRET_VALUE_0123456789ABCDEFGHIJ",
                            "format": "json"
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED, "code={code}");
                oracle_json_bodies.push(r.bytes().await.unwrap().to_vec());

                let rf = client
                    .post(format!("http://{site_addr}/account/status"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", format!("198.51.100.{}", 40 + idx))
                    .body(format!(
                        "access_key_id=AKIAORACLE615F000{idx:02}&secret_access_key=WRONG_SECRET_VALUE_0123456789ABCDEFGHIJ"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(rf.status(), reqwest::StatusCode::SEE_OTHER, "code={code}");
                assert_eq!(
                    rf.headers().get("location").unwrap(),
                    "/pricing?status_error=invalid_credentials#account-status"
                );
            }
            for b in &oracle_json_bodies {
                assert_eq!(b, &oracle_json_bodies[0]);
            }

            // `401`, `403`, and `500` map to `503 service_unavailable` with zero credential backoff!
            for (idx, code) in [401u16, 403, 500].into_iter().enumerate() {
                upstream_status.store(code, Ordering::SeqCst);
                let r503 = client
                    .post(format!("http://{site_addr}/account/status"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .header("x-real-ip", format!("198.51.100.{}", 60 + idx))
                    .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK&format=json")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r503.status(),
                    reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    "upstream code={code} must return 503"
                );
                let j503: serde_json::Value = r503.json().await.unwrap();
                assert_eq!(j503["status"], "service_unavailable");
            }

            // Upstream `429` maps to `429 rate_limited` (JSON & form `return_to=faq`) with `Retry-After: 45`
            // and ZERO invalid-credential backoff!
            upstream_status.store(429, Ordering::SeqCst);
            let r429_json = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.65")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(r429_json.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(r429_json.headers().get("retry-after").unwrap(), "45");
            let j429: serde_json::Value = r429_json.json().await.unwrap();
            assert_eq!(j429["status"], "rate_limited");
            assert_eq!(j429["retry_after_secs"], 45);

            let r429_form = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.66")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK&return_to=faq&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(r429_form.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(r429_form.headers().get("retry-after").unwrap(), "45");
            assert_eq!(
                r429_form.headers().get("location").unwrap(),
                "/faq?status_error=rate_limited#account-status"
            );
            upstream_status.store(200, Ordering::SeqCst);

            // Prove `401`/`403`/`500`/`429` left zero credential backoff: immediate valid call on SAME IP `198.51.100.60` succeeds!
            let post_transient_ok = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.60")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK&format=json")
                .send()
                .await
                .unwrap();
            assert_eq!(
                post_transient_ok.status(),
                reqwest::StatusCode::OK,
                "upstream 401/403/500/429 must never record credential backoff"
            );

            // 3b. Duplicate HPP form parameters are rejected cleanly (`400 invalid_request`) without
            //     poisoning `AKIASTATUSACTIVE0001` backoff, and `return_to=faq` propagates on errors
            //     and target `429`!
            let dup_json = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.67")
                .body("access_key_id=AKIASTATUSACTIVE0001&access_key_id=AKIAOTHER61500000001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK")
                .send()
                .await
                .unwrap();
            assert_eq!(dup_json.status(), reqwest::StatusCode::BAD_REQUEST);
            let dup_j: serde_json::Value = dup_json.json().await.unwrap();
            assert_eq!(dup_j["status"], "invalid_request");

            let dup_form = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.68")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=A&secret_access_key=B&return_to=faq")
                .send()
                .await
                .unwrap();
            assert_eq!(dup_form.status(), reqwest::StatusCode::BAD_REQUEST);
            assert!(
                dup_form
                    .text()
                    .await
                    .unwrap()
                    .contains("href=\"/faq#account-status\"")
            );

            // Confirm duplicate HPP above did NOT trigger per-AKIA backoff, then trigger target backoff
            // on `AKIASTATUSACTIVE0001` with `return_to=faq` and verify `/faq#account-status` return href!
            let faq_bad = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.69")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=WRONG_SECRET_VALUE_0123456789ABCDEFGHIJ&return_to=faq")
                .send()
                .await
                .unwrap();
            assert_eq!(faq_bad.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                faq_bad.headers().get("location").unwrap(),
                "/faq?status_error=invalid_credentials#account-status"
            );
            let faq_target_429 = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.73")
                .body("access_key_id=AKIASTATUSACTIVE0001&secret_access_key=ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK&return_to=faq&format=html")
                .send()
                .await
                .unwrap();
            assert_eq!(
                faq_target_429.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            assert!(
                faq_target_429
                    .text()
                    .await
                    .unwrap()
                    .contains("href=\"/faq#account-status\"")
            );
            st.rate_limiter
                .record_account_mgmt_valid_credentials("198.51.100.69", "AKIASTATUSACTIVE0001");

            // 4. Active account JSON mode: non-secret snapshot, computed 3x/10x limits, `total_downloaded_bytes` alias,
            //    zero `secret_access_key` echo!
            let active_sk = "ACTIVE_STATUS_SECRET_0123456789ABCDEFGHIJK";
            let active_json_resp = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-s3nomi-claim", "1")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-real-ip", "198.51.100.70")
                .body(
                    serde_json::json!({
                        "access_key_id": "akiastatusactive0001",
                        "secret_access_key": active_sk,
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(active_json_resp.status(), reqwest::StatusCode::OK);
            assert!(
                active_json_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let active_body = active_json_resp.text().await.unwrap();
            assert!(!active_body.contains(active_sk));
            let active_json: serde_json::Value = serde_json::from_str(&active_body).unwrap();
            assert_eq!(active_json["status"], "ok");
            assert_eq!(active_json["access_key"], "AKIASTATUSACTIVE0001");
            assert_eq!(active_json["is_active"], true);
            assert_eq!(active_json["max_bandwidth_bytes"], 107_374_182_400_i64 * 3);
            assert_eq!(active_json["max_egress_bytes"], 107_374_182_400_i64 * 10);
            assert_eq!(active_json["manifest_rescue_reserve_bytes"], 67_108_864);

            // 5. `LapsedNaturalExpiry` Zero-JS `StandaloneZeroJsHtml`: enforces `script-src 'none'`,
            //    renders `<meter>` + `<dl>` GiB/MiB readouts, UTC dates, 64 MiB `/_s3nomi/manifest`
            //    rescue instructions, escaped DMCA notice + `17 U.S.C. § 512(g)(3)` warning, and ZERO secret!
            let lapsed_sk = "LAPSED_STATUS_SECRET_0123456789ABCDEFGHIJK";
            let lapsed_html_resp = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.71")
                .body(format!(
                    "access_key_id=AKIASTATUSLAPSED0002&secret_access_key={lapsed_sk}&format=html"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(lapsed_html_resp.status(), reqwest::StatusCode::OK);
            let lapsed_csp = lapsed_html_resp
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(lapsed_csp.contains("script-src 'none'"));
            assert!(lapsed_csp.contains("form-action 'self'"));
            assert_eq!(
                lapsed_html_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            let lapsed_html = lapsed_html_resp.text().await.unwrap();
            assert!(!lapsed_html.contains(lapsed_sk));
            assert!(!lapsed_html.contains("ntc_<script>615</script>"));
            assert!(lapsed_html.contains("ntc_&lt;script&gt;615&lt;/script&gt;"));
            assert!(lapsed_html.contains("<meter"));
            assert!(lapsed_html.contains("50.0 GiB of 100.0 GiB annual storage used"));
            assert!(lapsed_html.contains("2.0 MiB of 64.0 MiB manifest rescue reserve used"));
            assert!(lapsed_html.contains("2024-02-29 23:59:59 UTC"));
            assert!(lapsed_html.contains("LapsedNaturalExpiry"));
            assert!(lapsed_html.contains("https://s3.s3nomi.net/_s3nomi/manifest/sn-lapsed-615"));
            assert!(lapsed_html.contains("17 U.S.C. § 512(g)(3)"));
            assert!(lapsed_html.contains("/s/shr_615_dmca"));

            // 6. `PaymentRevoked` and `SuspendedAbuse` HTML outputs explicitly block gateway manifest rescue
            for (ak, sk, expected_reason) in [
                (
                    "AKIASTATUSREVOKED003",
                    "PAYREV_STATUS_SECRET_0123456789ABCDEFGHIJK",
                    "PaymentRevoked",
                ),
                (
                    "AKIASTATUSSUSPEND004",
                    "SUSPAB_STATUS_SECRET_0123456789ABCDEFGHIJK",
                    "SuspendedAbuse",
                ),
            ] {
                let r = client
                    .post(format!("http://{site_addr}/account/status"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", "198.51.100.72")
                    .body(format!(
                        "access_key_id={ak}&secret_access_key={sk}&format=html"
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
                let h = r.text().await.unwrap();
                assert!(!h.contains(sk));
                assert!(h.contains(expected_reason));
                assert!(!h.contains("64 MiB Read-Only Manifest Rescue Available"));
            }

            admin_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn e2e_six_locale_router_security_headers_and_stripe_locale_6_16() {
            use axum::extract::Path as AxumPath;
            use axum::routing::{get, post};

            let captured_checkout_forms = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let captured_portal_forms = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let ccf_srv = captured_checkout_forms.clone();
            let cpf_srv = captured_portal_forms.clone();

            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/checkout/sessions",
                        post(move |body: Bytes| {
                            let ccf = ccf_srv.clone();
                            async move {
                                let body_str = String::from_utf8_lossy(&body).into_owned();
                                let n = {
                                    let mut g = ccf.lock().unwrap();
                                    g.push(body_str);
                                    g.len()
                                };
                                let sid = format!("cs_live_616_minted_{n:08}");
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                                }))
                            }
                        }),
                    )
                    .route(
                        "/v1/checkout/sessions/{sid}",
                        get(|AxumPath(sid): AxumPath<String>| async move {
                            if sid == "cs_live_616_pending_ar_0001" {
                                return (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": sid,
                                        "object": "checkout.session",
                                        "livemode": true,
                                        "mode": "subscription",
                                        "status": "complete",
                                        "payment_status": "paid",
                                        "amount_total": 10000,
                                        "customer": "cus_616_pending_ar",
                                        "subscription": "sub_616_pending_ar",
                                        "invoice": "in_616_pending_ar",
                                        "customer_details": { "address": { "country": "AE" } },
                                        "success_url": "https://s3nomi.net/ar/welcome?session_id={CHECKOUT_SESSION_ID}",
                                        "metadata": { "order_type": "subscription" }
                                    })),
                                );
                            }
                            (
                                StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({ "error": { "message": "not found" } })),
                            )
                        }),
                    )
                    .route(
                        "/v1/billing_portal/sessions",
                        post(move |body: Bytes| {
                            let cpf = cpf_srv.clone();
                            async move {
                                cpf.lock()
                                    .unwrap()
                                    .push(String::from_utf8_lossy(&body).into_owned());
                                axum::Json(serde_json::json!({
                                    "id": "bps_live_616_ok",
                                    "object": "billing_portal.session",
                                    "livemode": true,
                                    "url": "https://billing.stripe.com/p/session/bps_live_616_ok"
                                }))
                            }
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(|body: Bytes| async move {
                        let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(&body)
                        else {
                            return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({})));
                        };
                        let ot = req_json["order_type"].as_str().unwrap_or("");
                        let ak = req_json["access_key"].as_str().unwrap_or("");
                        let sk = req_json["secret_key"].as_str();
                        if ot == "validate_key" && ak == "AKIA616VALIDKEY00001" {
                            if sk.is_none() {
                                return (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "validate_key",
                                        "tenant_id": "cus_616_hi",
                                        "is_active": true
                                    })),
                                );
                            }
                            if sk == Some("VALID_616_SECRET_0123456789ABCDEFGHIJK") {
                                return (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "status": "ok",
                                        "order_type": "validate_key",
                                        "tenant_id": "cus_616_hi",
                                        "bucket": "sn-616-es-status",
                                        "access_key": "AKIA616VALIDKEY00001",
                                        "is_active": true,
                                        "monthly_quota_bytes": 9_019_431_321_i64,
                                        "yearly_quota_bytes": 107_374_182_400_i64,
                                        "monthly_used_bytes": 1_073_741_824_i64,
                                        "yearly_used_bytes": 10_737_418_240_i64,
                                        "total_uploaded_bytes": 10_737_418_240_i64,
                                        "total_egress_bytes": 2_147_483_648_i64,
                                        "manifest_rescue_bytes_used": 0_i64,
                                        "manifest_rescue_reserve_bytes": 67_108_864_i64,
                                        "notices": []
                                    })),
                                );
                            }
                        }
                        (
                            StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({ "error": "Invalid credentials" })),
                        )
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_16_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");
            let now_ts = orders::current_unix_secs();
            let ar_unclaimed_rec = serde_json::json!({
                "event_id": "evt_616_ar_claim",
                "session_id": "cs_live_616_ar_claim_test_0001",
                "order_type": "subscription",
                "tenant_id": "cus_616_ar_tenant",
                "bucket": "sn-616-ar-bucket",
                "access_key": "AKIA616ARCLAIM000001",
                "secret_key": "SECRET_616_AR_CLAIM_KEY_0123456789ABCDEF",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_ts
            });
            std::fs::write(&results_path, format!("{ar_unclaimed_rec}\n")).unwrap();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_616"),
            )
            .await;
            st.leptos.env = Env::PROD;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_616_test_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_616_test_secret"));
            st.stripe.portal_config_id = Some("bpc_live_616_cfg".into());

            let router = build_app_router(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(
                    listener,
                    router,
                    HttpServerLimits::default(),
                    std::future::pending(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // (a) Localized routes render 200 OK with proper `<html lang dir>`, trailing slashes redirect 308,
            //     and unknown slugs (`/random-slug`, `/es/random-slug`) still return 404 NotFound.
            for (path, expected_lang, expected_dir) in [
                ("/es/pricing", "es", "ltr"),
                ("/ar/pricing", "ar", "rtl"),
                ("/zh/docs", "zh", "ltr"),
                ("/ru/mission", "ru", "ltr"),
                ("/hi/faq", "hi", "ltr"),
            ] {
                let r = client
                    .get(format!("http://{site_addr}{path}"))
                    .header("x-real-ip", "198.51.100.80")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK, "path={path}");
                let body = r.text().await.unwrap();
                assert!(
                    body.contains(&format!(
                        "<html lang=\"{expected_lang}\" dir=\"{expected_dir}\">"
                    )),
                    "missing <html lang=\"{expected_lang}\" dir=\"{expected_dir}\"> on {path}"
                );
            }

            let es_slash = client
                .get(format!("http://{site_addr}/es/pricing/"))
                .header("x-real-ip", "198.51.100.80")
                .send()
                .await
                .unwrap();
            assert_eq!(es_slash.status(), reqwest::StatusCode::PERMANENT_REDIRECT);
            assert_eq!(es_slash.headers().get("location").unwrap(), "/es/pricing");

            let ar_welcome_slash = client
                .get(format!("http://{site_addr}/ar/welcome/?session_id=cs_test"))
                .header("x-real-ip", "198.51.100.80")
                .send()
                .await
                .unwrap();
            assert_eq!(
                ar_welcome_slash.status(),
                reqwest::StatusCode::PERMANENT_REDIRECT
            );
            assert_eq!(
                ar_welcome_slash.headers().get("location").unwrap(),
                "/ar/welcome?session_id=cs_test"
            );
            assert!(
                ar_welcome_slash
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            for (bad_path, expected_lang) in [("/random-slug", "en"), ("/es/random-slug", "es")] {
                let r404 = client
                    .get(format!("http://{site_addr}{bad_path}"))
                    .header("x-real-ip", "198.51.100.81")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r404.status(),
                    reqwest::StatusCode::NOT_FOUND,
                    "bad_path={bad_path}"
                );
                let b404 = r404.text().await.unwrap();
                assert!(b404.contains(&format!("<html lang=\"{expected_lang}\"")));
            }

            // (b) Passive `GET /ar/welcome?session_id=...` never burns `secret_key`, enforces `no-store`,
            //     `no-referrer`, `noindex`, CSP `form-action 'self'`, and emits `<noscript>` refresh `url=/ar/welcome?...`;
            //     `/es/pricing?ak=AKIATEST234567234567` enforces `no-store` + `noindex`.
            let ar_preclaim = client
                .get(format!(
                    "http://{site_addr}/ar/welcome?session_id=cs_live_616_ar_claim_test_0001"
                ))
                .header("x-real-ip", "198.51.100.82")
                .send()
                .await
                .unwrap();
            assert_eq!(ar_preclaim.status(), reqwest::StatusCode::OK);
            assert!(
                ar_preclaim
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(
                ar_preclaim.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                ar_preclaim
                    .headers()
                    .get("x-robots-tag")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("noindex")
            );
            let ar_preclaim_csp = ar_preclaim
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(ar_preclaim_csp.contains("form-action 'self'"));
            let ar_preclaim_html = ar_preclaim.text().await.unwrap();
            assert!(ar_preclaim_html.contains("<html lang=\"ar\" dir=\"rtl\">"));
            assert!(!ar_preclaim_html.contains("SECRET_616_AR_CLAIM_KEY_0123456789ABCDEF"));
            assert!(ar_preclaim_html.contains("name=\"lang\" value=\"ar\""));

            // Confirm passive GET left `secret_claimable: true` and `secret_key: null`
            let status_api = client
                .get(format!(
                    "http://{site_addr}/api/order-status?session_id=cs_live_616_ar_claim_test_0001"
                ))
                .header("x-real-ip", "198.51.100.82")
                .send()
                .await
                .unwrap();
            assert_eq!(status_api.status(), reqwest::StatusCode::OK);
            let status_json: serde_json::Value = status_api.json().await.unwrap();
            assert_eq!(status_json["secret_claimable"], true);
            assert!(status_json["secret_key"].is_null());

            // Pending `/ar/welcome?session_id=...` emits `<noscript><meta http-equiv="refresh" content="3;url=/ar/welcome?...`
            let ar_pending = client
                .get(format!(
                    "http://{site_addr}/ar/welcome?session_id=cs_live_616_pending_ar_0001"
                ))
                .header("x-real-ip", "198.51.100.82")
                .send()
                .await
                .unwrap();
            assert_eq!(ar_pending.status(), reqwest::StatusCode::OK);
            let ar_pending_html = ar_pending.text().await.unwrap();
            assert!(
                ar_pending_html.contains("url=/ar/welcome?session_id=cs_live_616_pending_ar_0001"),
                "expected localized <noscript> refresh url=/ar/welcome?... in {ar_pending_html}"
            );

            // Query-bearing `/es/pricing?ak=AKIATEST234567234567` carries `no-store` + `noindex`
            let es_ak_pricing = client
                .get(format!(
                    "http://{site_addr}/es/pricing?ak=AKIATEST234567234567"
                ))
                .header("x-real-ip", "198.51.100.83")
                .send()
                .await
                .unwrap();
            assert_eq!(es_ak_pricing.status(), reqwest::StatusCode::OK);
            assert!(
                es_ak_pricing
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert!(
                es_ak_pricing
                    .headers()
                    .get("x-robots-tag")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("noindex")
            );

            // (c) Zero-JS `POST /checkout` (`lang=ar`, `lang=es`), `POST /checkout/topup` (`lang=hi`),
            //     and `POST /billing-portal` (`lang=es`) pass Stripe-safe `locale` and localized URLs,
            //     and Zero-JS `POST /welcome/claim-secret` (`lang=ar`) + `POST /account/status` (`lang=es`)
            //     render localized `StandaloneZeroJsHtml` with `script-src 'none'` and tab protection!
            let co_ar = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.84")
                .body("lang=ar&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(co_ar.status(), reqwest::StatusCode::OK);
            let co_ar_html = co_ar.text().await.unwrap();
            assert!(co_ar_html.contains("<html lang=\"ar\" dir=\"rtl\">"));
            assert!(
                co_ar_html.contains(
                    "https://s3nomi.net/ar/welcome?session_id=cs_live_616_minted_00000001"
                )
            );
            assert!(co_ar_html.contains("name=\"lang\" value=\"ar\""));

            let co_es = client
                .post(format!("http://{site_addr}/checkout"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.84")
                .body("lang=es&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(co_es.status(), reqwest::StatusCode::OK);
            let co_es_html = co_es.text().await.unwrap();
            assert!(co_es_html.contains("<html lang=\"es\" dir=\"ltr\">"));
            assert!(
                co_es_html.contains(
                    "https://s3nomi.net/es/welcome?session_id=cs_live_616_minted_00000002"
                )
            );
            assert!(co_es_html.contains("name=\"lang\" value=\"es\""));

            let topup_hi = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.85")
                .body("lang=hi&access_key_id=AKIA616VALIDKEY00001&quantity=2&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(topup_hi.status(), reqwest::StatusCode::SEE_OTHER);

            let portal_es = client
                .post(format!("http://{site_addr}/billing-portal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.86")
                .body("lang=es&access_key_id=AKIA616VALIDKEY00001&secret_access_key=VALID_616_SECRET_0123456789ABCDEFGHIJK")
                .send()
                .await
                .unwrap();
            assert_eq!(portal_es.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                portal_es.headers().get("location").unwrap(),
                "https://billing.stripe.com/p/session/bps_live_616_ok"
            );

            {
                let co_forms = captured_checkout_forms.lock().unwrap();
                assert_eq!(co_forms.len(), 3);
                // 1. Arabic checkout -> `locale=auto` + `/ar/welcome` + `/ar/pricing`
                assert!(co_forms[0].contains("locale=auto"));
                assert!(co_forms[0].contains(
                    "success_url=https%3A%2F%2Fs3nomi.net%2Far%2Fwelcome%3Fsession_id%3D%7BCHECKOUT_SESSION_ID%7D"
                ));
                assert!(co_forms[0].contains("cancel_url=https%3A%2F%2Fs3nomi.net%2Far%2Fpricing"));
                // 2. Spanish checkout -> `locale=es-419` + `/es/welcome` + `/es/pricing`
                assert!(co_forms[1].contains("locale=es-419"));
                assert!(co_forms[1].contains(
                    "success_url=https%3A%2F%2Fs3nomi.net%2Fes%2Fwelcome%3Fsession_id%3D%7BCHECKOUT_SESSION_ID%7D"
                ));
                assert!(co_forms[1].contains("cancel_url=https%3A%2F%2Fs3nomi.net%2Fes%2Fpricing"));
                // 3. Hindi top-up -> `locale=auto` + `/hi/welcome` + `/hi/pricing#topup`
                assert!(co_forms[2].contains("locale=auto"));
                assert!(co_forms[2].contains(
                    "success_url=https%3A%2F%2Fs3nomi.net%2Fhi%2Fwelcome%3Fsession_id%3D%7BCHECKOUT_SESSION_ID%7D"
                ));
                assert!(
                    co_forms[2]
                        .contains("cancel_url=https%3A%2F%2Fs3nomi.net%2Fhi%2Fpricing%23topup")
                );
            }
            {
                let bp_forms = captured_portal_forms.lock().unwrap();
                assert_eq!(bp_forms.len(), 1);
                assert!(bp_forms[0].contains("locale=es-419"));
                assert!(bp_forms[0].contains(
                    "return_url=https%3A%2F%2Fs3nomi.net%2Fes%2Fpricing%23manage-billing"
                ));
            }

            // Zero-JS `POST /welcome/claim-secret` (`lang=ar`)
            let ar_claim = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.87")
                .body("session_id=cs_live_616_ar_claim_test_0001&format=html&lang=ar")
                .send()
                .await
                .unwrap();
            assert_eq!(ar_claim.status(), reqwest::StatusCode::OK);
            let ar_claim_csp = ar_claim
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(ar_claim_csp.contains("script-src 'none'"));
            let ar_claim_html = ar_claim.text().await.unwrap();
            assert!(ar_claim_html.contains("<html lang=\"ar\" dir=\"rtl\">"));
            assert!(ar_claim_html.contains("SECRET_616_AR_CLAIM_KEY_0123456789ABCDEF"));
            assert!(ar_claim_html.contains("target=\"_blank\" rel=\"noopener noreferrer\""));
            assert!(ar_claim_html.contains("class=\"lang-menu-list\" role=\"list\" aria-label=\""));
            assert!(ar_claim_html.contains("<details class=\"lang-menu\"><summary aria-label=\""));
            assert!(!ar_claim_html.contains("lang-summary"));
            assert!(ar_claim_html.contains("href=\"/es\" lang=\"es\" dir=\"ltr\" hreflang=\"es\" target=\"_blank\" rel=\"noopener noreferrer\""));
            assert!(!ar_claim_html.contains("</a>. ."));
            assert!(!ar_claim_html.contains("</a>. 。"));
            assert!(!ar_claim_html.contains("</a>. ।"));

            // Second Zero-JS `POST /welcome/claim-secret` (`410 AlreadyClaimed`) preserves `?session_id=cs_...` in switcher!
            let ar_claim_again = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.89")
                .body("session_id=cs_live_616_ar_claim_test_0001&format=html&lang=ar")
                .send()
                .await
                .unwrap();
            assert_eq!(ar_claim_again.status(), reqwest::StatusCode::GONE);
            let ar_claim_again_html = ar_claim_again.text().await.unwrap();
            assert!(
                ar_claim_again_html
                    .contains("href=\"/es/welcome?session_id=cs_live_616_ar_claim_test_0001\"")
            );
            assert!(
                ar_claim_again_html
                    .contains("href=\"/welcome?session_id=cs_live_616_ar_claim_test_0001\"")
            );

            // Duplicate `lang=en&lang=ar` form submissions fail closed (`400 Bad Request`) with
            // localized headings & messages across Zero-JS POST endpoints!
            let ar_p = pricing_copy(SiteLocale::Ar);
            let ar_w = welcome_copy(SiteLocale::Ar);
            for (ip, path, referer, expected_h1, expected_msg, body) in [
                (
                    "198.51.100.90",
                    "/checkout/topup",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_topup_h1,
                    ar_p.guard_dup_form_msg,
                    "lang=en&lang=ar&access_key_id=AKIA616VALIDKEY00001&quantity=2&confirm_immediate_provisioning=1",
                ),
                (
                    "198.51.100.91",
                    "/billing-portal",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_billing_h1,
                    ar_p.guard_dup_form_msg,
                    "lang=en&lang=ar&access_key_id=AKIA616VALIDKEY00001&secret_access_key=VALID_616_SECRET_0123456789ABCDEFGHIJK",
                ),
                (
                    "198.51.100.92",
                    "/account/rotate-key",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_rotate_h1,
                    ar_p.guard_dup_form_msg,
                    "lang=en&lang=ar&access_key_id=AKIA616VALIDKEY00001&secret_access_key=VALID_616_SECRET_0123456789ABCDEFGHIJK&confirm_rotate=1&format=html",
                ),
                (
                    "198.51.100.93",
                    "/welcome/claim-secret",
                    "https://s3nomi.net/ar/welcome",
                    ar_w.claim_err_invalid_req_h1,
                    ar_w.claim_err_dup_form_msg,
                    "lang=en&lang=ar&session_id=cs_live_616_ar_claim_test_0001&format=html",
                ),
                (
                    "198.51.100.94",
                    "/checkout/claim-ticket",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_ticket_h1,
                    ar_p.guard_dup_form_msg,
                    "lang=en&lang=ar&session_id=cs_live_616_minted_00000001",
                ),
                (
                    "198.51.100.95",
                    "/checkout",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_checkout_h1,
                    ar_p.guard_dup_form_msg,
                    "lang=en&lang=ar&confirm_immediate_provisioning=1",
                ),
                (
                    "198.51.100.96",
                    "/checkout",
                    "https://s3nomi.net/ar/pricing",
                    ar_p.guard_invalid_checkout_h1,
                    ar_p.guard_invalid_anon_flag_msg,
                    "lang=ar&anonymous=bogus&confirm_immediate_provisioning=1",
                ),
            ] {
                let dup_resp = client
                    .post(format!("http://{site_addr}{path}"))
                    .header("origin", "https://s3nomi.net")
                    .header("referer", referer)
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", ip)
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    dup_resp.status(),
                    reqwest::StatusCode::BAD_REQUEST,
                    "invalid/duplicate form request must fail closed with 400 on {path}"
                );
                assert!(
                    dup_resp
                        .headers()
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.contains("no-store")),
                    "400 response must emit Cache-Control: no-store on {path}"
                );
                let dup_html = dup_resp.text().await.unwrap();
                assert!(
                    dup_html.contains("<html lang=\"ar\" dir=\"rtl\">"),
                    "400 response on {path} must respect Arabic Referer"
                );
                assert!(
                    dup_html.contains(&format!("<h1>{expected_h1}</h1>")),
                    "400 response on {path} missing localized Arabic <h1>{expected_h1}</h1>"
                );
                assert!(
                    dup_html.contains(expected_msg),
                    "400 response on {path} missing localized Arabic message {expected_msg:?}"
                );
                for forbidden_en in [
                    "duplicate form field",
                    "unrecognized anonymous flag",
                    "Invalid Account Status Request",
                    "Invalid Checkout Session",
                    "Invalid Session ID",
                ] {
                    assert!(
                        !dup_html.contains(forbidden_en),
                        "400 response on {path} leaked raw English string {forbidden_en:?}"
                    );
                }
            }

            // Zero-JS `POST /account/status` (`lang=es`)
            let es_status = client
                .post(format!("http://{site_addr}/account/status"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.88")
                .body("access_key_id=AKIA616VALIDKEY00001&secret_access_key=VALID_616_SECRET_0123456789ABCDEFGHIJK&format=html&lang=es")
                .send()
                .await
                .unwrap();
            assert_eq!(es_status.status(), reqwest::StatusCode::OK);
            let es_status_csp = es_status
                .headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(es_status_csp.contains("script-src 'none'"));
            let es_status_html = es_status.text().await.unwrap();
            assert!(es_status_html.contains("<html lang=\"es\" dir=\"ltr\">"));
            assert!(!es_status_html.contains("VALID_616_SECRET_0123456789ABCDEFGHIJK"));
            assert!(es_status_html.contains("Activo"));

            admin_srv.abort();
            stripe_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn e2e_zerojs_format_kit_claim_and_rotate_parity_6_7() {
            use axum::routing::post;
            use s3nomi_site::vault_kit::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};

            fn extract_s3nomi_kit_token_in_section<'a>(html: &'a str, section_id: &str) -> &'a str {
                let sec_marker = format!("id=\"{section_id}\"");
                let sec_start = html
                    .find(&sec_marker)
                    .unwrap_or_else(|| panic!("missing section {section_id}"));
                let tail = &html[sec_start..];
                let tok_start = tail
                    .find("s3nomi-kit-v1:")
                    .unwrap_or_else(|| panic!("missing s3nomi-kit-v1 token in {section_id}"));
                let after = &tail[tok_start..];
                let tok_end = after
                    .find("</code>")
                    .expect("closing </code> after setup token");
                after[..tok_end].trim()
            }

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(|body: Bytes| async move {
                        let Ok(req_json) = serde_json::from_slice::<serde_json::Value>(&body)
                        else {
                            return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({})));
                        };
                        let ot = req_json["order_type"].as_str().unwrap_or("");
                        let ak = req_json["access_key"].as_str().unwrap_or("");
                        let sk = req_json["secret_key"].as_str();
                        if ot == "rotate_key"
                            && ak == "AKIA67ROTOLD00000001"
                            && sk == Some("OLD_67_SECRET_0123456789ABCDEFGHIJKLMNOP")
                        {
                            return (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "status": "ok",
                                    "order_type": "rotate_key",
                                    "tenant_id": "cus_67_rot_empty_bkt",
                                    "bucket": "",
                                    "access_key": "AKIA67ROTNEW00000002",
                                    "secret_key": "NEW_67_SECRET_0123456789ABCDEFGHIJKLMNOP",
                                    "endpoint_url": "https://s3.s3nomi.net",
                                    "monthly_quota_bytes": 9_019_431_321_i64,
                                    "yearly_quota_bytes": 107_374_182_400_i64
                                })),
                            );
                        }
                        if ot == "validate_key"
                            && ak == "AKIA67ROTHTML0000004"
                            && sk == Some("HTML_67_SECRET_0123456789ABCDEFGHIJKLMN")
                        {
                            return (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "status": "ok",
                                    "order_type": "validate_key",
                                    "tenant_id": "cus_67_rot_known_bkt",
                                    "is_active": true
                                })),
                            );
                        }
                        if ot == "rotate_key"
                            && ak == "AKIA67ROTHTML0000004"
                            && sk == Some("HTML_67_SECRET_0123456789ABCDEFGHIJKLMN")
                        {
                            return (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "status": "ok",
                                    "order_type": "rotate_key",
                                    "tenant_id": "cus_67_rot_known_bkt",
                                    "bucket": "sn-67-rot-known",
                                    "access_key": "AKIA67ROTNEW00000003",
                                    "secret_key": "THIRD_67_SECRET_0123456789ABCDEFGHIJKLMN",
                                    "endpoint_url": "https://s3.s3nomi.net",
                                    "monthly_quota_bytes": 9_019_431_321_i64,
                                    "yearly_quota_bytes": 107_374_182_400_i64
                                })),
                            );
                        }
                        (
                            StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({ "error": "Invalid credentials" })),
                        )
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_6_7_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let results_path = format!("{orders_path}.results.jsonl");
            let now_ts = orders::current_unix_secs();
            let rec_kit = serde_json::json!({
                "event_id": "evt_67_kit_claim",
                "session_id": "cs_live_67_kit_claim_0001",
                "order_type": "subscription",
                "tenant_id": "cus_67_kit1",
                "bucket": "sn-67-kit1",
                "access_key": "AKIA67KITCLAIM000001",
                "secret_key": "SECRET_67_KIT_CLAIM_0123456789ABCDEFGHI",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_ts
            });
            let rec_html = serde_json::json!({
                "event_id": "evt_67_html_claim",
                "session_id": "cs_live_67_html_claim_0002",
                "order_type": "subscription",
                "tenant_id": "cus_67_html2",
                "bucket": "sn-67-html2",
                "access_key": "AKIA67HTMLCLAIM00002",
                "secret_key": "SECRET_67_HTML_CLAIM_0123456789ABCDEFGH",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_ts
            });
            std::fs::write(&results_path, format!("{rec_kit}\n{rec_html}\n")).unwrap();

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_67"),
            )
            .await;
            st.leptos.env = Env::PROD;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_67_test_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_67_test_secret"));

            let router = build_app_router(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(
                    listener,
                    router,
                    HttpServerLimits::default(),
                    std::future::pending(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // 1. Pre-claim GET /welcome renders Zero-JS format=kit button + role=note warning without burning secret.
            let pre = client
                .get(format!(
                    "http://{site_addr}/welcome?session_id=cs_live_67_kit_claim_0001"
                ))
                .header("x-real-ip", "198.51.100.120")
                .send()
                .await
                .unwrap();
            assert_eq!(pre.status(), reqwest::StatusCode::OK);
            let pre_html = pre.text().await.unwrap();
            assert!(pre_html.contains("name=\"format\" value=\"kit\""));
            assert!(pre_html.contains("role=\"note\""));
            assert!(!pre_html.contains("SECRET_67_KIT_CLAIM_0123456789ABCDEFGHI"));

            // 2. Zero-JS POST /welcome/claim-secret with format=kit burns secret once & returns Conn kit JSON.
            let kit_resp = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.121")
                .body("session_id=cs_live_67_kit_claim_0001&format=kit&lang=en")
                .send()
                .await
                .unwrap();
            assert_eq!(kit_resp.status(), reqwest::StatusCode::OK);
            assert!(
                kit_resp
                    .headers()
                    .get("content-type")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("application/json")
            );
            assert_eq!(
                kit_resp.headers().get("content-disposition").unwrap(),
                "attachment; filename=\"s3nomi-connection-kit.s3nomi-kit\""
            );
            assert!(
                kit_resp
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(
                kit_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert!(
                kit_resp
                    .headers()
                    .get("x-robots-tag")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("noindex")
            );
            let kit_bytes = kit_resp.bytes().await.unwrap();
            let parsed_claim_kit = ParsedRecoveryKitV1::from_canonical_json_bytes(&kit_bytes)
                .expect("valid conn .s3nomi-kit");
            assert_eq!(parsed_claim_kit.mode, KitMode::Conn);
            assert_eq!(parsed_claim_kit.vault_key, None);
            assert_eq!(parsed_claim_kit.path_mode, ProfilePathMode::Siv);
            assert_eq!(parsed_claim_kit.endpoint, "https://s3.s3nomi.net");
            assert_eq!(parsed_claim_kit.tenant, "cus_67_kit1");
            assert_eq!(parsed_claim_kit.bucket, "sn-67-kit1");
            assert_eq!(parsed_claim_kit.access_key, "AKIA67KITCLAIM000001");
            assert_eq!(
                parsed_claim_kit.secret_key,
                "SECRET_67_KIT_CLAIM_0123456789ABCDEFGHI"
            );

            // 3. Second POST /welcome/claim-secret with format=kit MUST return 410 Gone (burned on first claim).
            let second_kit = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.122")
                .body("session_id=cs_live_67_kit_claim_0001&format=kit&lang=en")
                .send()
                .await
                .unwrap();
            assert_eq!(second_kit.status(), reqwest::StatusCode::GONE);
            assert!(
                second_kit
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            // 4. Zero-JS HTML claim reveal (`lang=ar`) emits #welcome-conn-kit with valid s3nomi-kit-v1 token.
            let html_claim = client
                .post(format!("http://{site_addr}/welcome/claim-secret"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.123")
                .body("session_id=cs_live_67_html_claim_0002&format=html&lang=ar")
                .send()
                .await
                .unwrap();
            assert_eq!(html_claim.status(), reqwest::StatusCode::OK);
            assert!(
                html_claim
                    .headers()
                    .get("content-security-policy")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("script-src 'none'")
            );
            let claim_html_body = html_claim.text().await.unwrap();
            assert!(claim_html_body.contains("<html lang=\"ar\" dir=\"rtl\">"));
            assert!(claim_html_body.contains("class=\"alert\" role=\"note\""));
            let tok = extract_s3nomi_kit_token_in_section(&claim_html_body, "welcome-conn-kit");
            assert!(tok.starts_with("s3nomi-kit-v1:"));
            let parsed_tok =
                ParsedRecoveryKitV1::parse_str(tok).expect("valid welcome s3nomi-kit-v1 token");
            assert_eq!(parsed_tok.mode, KitMode::Conn);
            assert_eq!(parsed_tok.vault_key, None);
            assert_eq!(parsed_tok.access_key, "AKIA67HTMLCLAIM00002");

            // 5. Zero-JS POST /account/rotate-key with format=kit & empty bucket emits "bkt":"" (NEVER your-existing-bucket).
            let rot_kit = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.124")
                .body("access_key_id=AKIA67ROTOLD00000001&secret_access_key=OLD_67_SECRET_0123456789ABCDEFGHIJKLMNOP&confirm_rotate=1&format=kit&lang=en")
                .send()
                .await
                .unwrap();
            assert_eq!(rot_kit.status(), reqwest::StatusCode::OK);
            assert_eq!(
                rot_kit.headers().get("content-disposition").unwrap(),
                "attachment; filename=\"s3nomi-rotation-kit.s3nomi-kit\""
            );
            assert!(
                rot_kit
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            let rot_bytes = rot_kit.bytes().await.unwrap();
            let rot_raw = std::str::from_utf8(&rot_bytes).unwrap();
            assert!(rot_raw.contains("\"bkt\":\"\""));
            assert!(!rot_raw.contains("your-existing-bucket"));
            let parsed_rot = ParsedRecoveryKitV1::from_canonical_json_bytes(&rot_bytes)
                .expect("valid rotate .s3nomi-kit");
            assert_eq!(parsed_rot.mode, KitMode::Rotate);
            assert_eq!(parsed_rot.bucket, "");
            assert_eq!(parsed_rot.vault_key, None);
            assert_eq!(parsed_rot.access_key, "AKIA67ROTNEW00000002");
            assert_eq!(
                parsed_rot.secret_key,
                "NEW_67_SECRET_0123456789ABCDEFGHIJKLMNOP"
            );

            // 6. Zero-JS HTML rotate reveal (`lang=ar`) emits #rotate-vault-kit with valid s3nomi-kit-v1 Rotate token.
            let rot_html = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.125")
                .body("access_key_id=AKIA67ROTHTML0000004&secret_access_key=HTML_67_SECRET_0123456789ABCDEFGHIJKLMN&confirm_rotate=1&format=html&lang=ar")
                .send()
                .await
                .unwrap();
            assert_eq!(
                rot_html.status(),
                reqwest::StatusCode::OK,
                "location={:?}",
                rot_html.headers().get("location")
            );
            let rot_html_body = rot_html.text().await.unwrap();
            assert!(rot_html_body.contains("<html lang=\"ar\" dir=\"rtl\">"));
            let rot_tok = extract_s3nomi_kit_token_in_section(&rot_html_body, "rotate-vault-kit");
            assert!(rot_tok.starts_with("s3nomi-kit-v1:"));
            let parsed_rot_tok =
                ParsedRecoveryKitV1::parse_str(rot_tok).expect("valid rotate s3nomi-kit-v1 token");
            assert_eq!(parsed_rot_tok.mode, KitMode::Rotate);
            assert_eq!(parsed_rot_tok.bucket, "sn-67-rot-known");
            assert_eq!(parsed_rot_tok.vault_key, None);
            assert_eq!(parsed_rot_tok.access_key, "AKIA67ROTNEW00000003");

            admin_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn pairing_relay_xwing_e2e_claim_guardian_cors_options_rotate_and_rate_limits_6_8() {
            use axum::routing::post;
            use fips203::traits::SerDes;
            use s3nomi_site::vault_kit::{
                KitMode, ParsedRecoveryKitV1, ProfilePathMode, compute_pair_sas4,
                generate_csprng_crockford_4, generate_mlkem768_keypair,
                normalize_crockford_pair_code_12, seal_pair_envelope_local,
                unseal_pair_ciphertext_local,
            };

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_pair_6_8_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            // Mock `s3nomi` admin server for JSON + form POST /account/rotate-key CORS/CSRF tests
            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(move |body: Bytes| async move {
                        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if req["order_type"] == "rotate_key" {
                            return axum::Json(serde_json::json!({
                                "status": "ok",
                                "order_type": "rotate_key",
                                "tenant_id": "cus_68_rot_tenant",
                                "bucket": "sn-68-rot-bucket",
                                "old_access_key": req["access_key_id"],
                                "access_key": "AKIA68ROTNEW00000009",
                                "secret_key": "NEW_68_ROT_SECRET_0123456789ABCDEFGHIJKL",
                                "endpoint_url": "https://s3.s3nomi.net",
                                "monthly_quota_bytes": 9_019_431_321_i64,
                                "yearly_quota_bytes": 107_374_182_400_i64
                            }));
                        }
                        axum::Json(serde_json::json!({ "status": "ok", "valid": true }))
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let mut st = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_admin_68"),
            )
            .await;
            st.leptos.env = Env::PROD;
            st.effective_production = true;
            st.stripe.site_url = "https://s3nomi.net".into();
            st.stripe.secret_key = Some(stripe::shared_secret("sk_live_68_test_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_68_test_secret"));
            st.app_release.web_app_url = "https://app.s3nomi.net".into();

            let st_for_relay = st.clone();
            let router = build_app_router(st);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = serve_http_with_limits(
                    listener,
                    router,
                    HttpServerLimits::default(),
                    std::future::pending(),
                )
                .await;
            });

            let client = test_reqwest_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();

            // Helper: generate a fresh ephemeral X25519 + FIPS 203 ML-KEM-768 device keypair + pin4
            let gen_device = || {
                let mut sk_raw = [0u8; 32];
                getrandom::getrandom(&mut sk_raw).unwrap();
                let sk = x25519_dalek::StaticSecret::from(sk_raw);
                let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
                let (ek, dk) = generate_mlkem768_keypair().unwrap();
                let ek_bytes = ek.into_bytes();
                let dk_bytes = dk.into_bytes();
                let pin4 = *generate_csprng_crockford_4().unwrap();
                (sk_raw, pk, ek_bytes, dk_bytes, pin4)
            };

            // 1. OPTIONS preflights across `/api/pair/{init,lookup,seal,consume}` and `/account/rotate-key`
            for path in [
                "/api/pair/init",
                "/api/pair/lookup",
                "/api/pair/seal",
                "/api/pair/consume",
                "/account/rotate-key",
            ] {
                let opt_ok = client
                    .request(
                        reqwest::Method::OPTIONS,
                        format!("http://{site_addr}{path}"),
                    )
                    .header("origin", "https://app.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("access-control-request-method", "POST")
                    .header(
                        "access-control-request-headers",
                        "content-type, authorization, x-s3nomi-claim",
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(opt_ok.status(), reqwest::StatusCode::NO_CONTENT, "{path}");
                assert_eq!(
                    opt_ok.headers().get("access-control-allow-origin").unwrap(),
                    "https://app.s3nomi.net"
                );
                assert_eq!(
                    opt_ok
                        .headers()
                        .get("cross-origin-resource-policy")
                        .unwrap(),
                    "cross-origin"
                );
                assert_eq!(opt_ok.headers().get("vary").unwrap(), "Origin");
                assert!(
                    opt_ok
                        .headers()
                        .get("cache-control")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .contains("no-store")
                );

                // Untrusted subdomain or external origin returns 403 WITHOUT ACAO
                for bad_orig in [
                    "https://evil.s3.s3nomi.net",
                    "https://attacker.example",
                    "null",
                ] {
                    let opt_bad = client
                        .request(
                            reqwest::Method::OPTIONS,
                            format!("http://{site_addr}{path}"),
                        )
                        .header("origin", bad_orig)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(
                        opt_bad.status(),
                        reqwest::StatusCode::FORBIDDEN,
                        "{path} {bad_orig}"
                    );
                    assert!(
                        opt_bad
                            .headers()
                            .get("access-control-allow-origin")
                            .is_none(),
                        "untrusted origin {bad_orig} must never receive ACAO"
                    );
                }
            }

            // 2. Full /api/pair/init -> lookup -> pending consume -> auth failure -> seal -> conflict ->
            //    consume -> X-Wing unseal -> 410 Gone (Claim Kit AND app-to-app S3G\x01 Guardian Rescue!)
            let claim_kit_bytes = ParsedRecoveryKitV1 {
                mode: KitMode::Claim,
                endpoint: "https://s3.s3nomi.net".to_string(),
                tenant: "cus_68_claim".to_string(),
                bucket: "sn-68-claim".to_string(),
                access_key: "AKIA68CLAIMKIT000001".to_string(),
                secret_key: "SECRET_68_CLAIM_KIT_0123456789ABCDEFGHIJ".to_string(),
                vault_key: Some([0x3Eu8; 32]),
                path_mode: ProfilePathMode::Siv,
            }
            .to_canonical_json_bytes()
            .unwrap()
            .to_vec();

            let guardian_wire = b"S3G\x01\x01\x03\x05guardian-share-frame-e2e";
            let manifest_wire = b"S3N\x03\x00\x02manifest-v3-capsule-e2e";
            let guardian_payload_bytes = serde_json::json!({
                "v": 1,
                "m": "guardian_share",
                "share_b64": encode_base64url_nopad(guardian_wire).unwrap().as_str(),
                "manifest_b64": encode_base64url_nopad(manifest_wire).unwrap().as_str(),
            })
            .to_string()
            .into_bytes();

            for (round_idx, (label, payload_plain, from_web_app)) in [
                ("claim", claim_kit_bytes, false),
                ("guardian_share", guardian_payload_bytes, true),
            ]
            .into_iter()
            .enumerate()
            {
                let (app_sk, app_pk, app_ek, app_dk, pin4) = gen_device();
                let pk_b64 = encode_base64url_nopad(&app_pk).unwrap();
                let ek_b64 = encode_base64url_nopad(&app_ek).unwrap();
                let init_ip = format!("198.51.100.{}", 10 + round_idx);

                // Origin-less native s3nomi_app client init (requires Content-Type: application/json + X-S3nomi-Claim: 1 + Host in prod)
                let init_resp = client
                    .post(format!("http://{site_addr}/api/pair/init"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", &init_ip)
                    .body(
                        serde_json::json!({
                            "app_x25519_pk": pk_b64.as_str(),
                            "app_mlkem768_ek": ek_b64.as_str(),
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(init_resp.status(), reqwest::StatusCode::OK, "{label}");
                assert_eq!(
                    init_resp
                        .headers()
                        .get("cross-origin-resource-policy")
                        .unwrap(),
                    "cross-origin"
                );
                let init_json: serde_json::Value = init_resp.json().await.unwrap();
                let slot_str = init_json["slot_id"].as_str().unwrap().to_owned();
                let consume_tok = init_json["consume_token"].as_str().unwrap().to_owned();
                assert_eq!(slot_str.len(), 4);
                assert_eq!(init_json["expires_in"], 120);

                let slot4 = normalize_crockford_4(&slot_str, "slot").unwrap();
                let sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &app_ek);
                let formatted_code = format!(
                    "{}-{}-{}",
                    slot_str,
                    std::str::from_utf8(&sas4).unwrap(),
                    std::str::from_utf8(&pin4).unwrap()
                );
                let parsed_code = normalize_crockford_pair_code_12(&formatted_code).unwrap();

                // Verify lookup rejects full 12-char code, hyphens, `?verify_pin=`, and duplicate `slot` HPP with 400!
                let lookup_ip = format!("198.51.100.{}", 20 + round_idx);
                for bad_q in [
                    format!("slot={formatted_code}"),
                    format!("slot={slot_str}&verify_pin=1234"),
                    "slot=K7-4".to_string(),
                    format!("slot={slot_str}&slot={slot_str}"),
                    "slot=K7U4".to_string(),
                ] {
                    let bad_lookup = client
                        .get(format!("http://{site_addr}/api/pair/lookup?{bad_q}"))
                        .header("origin", "https://s3nomi.net")
                        .header("sec-fetch-site", "same-origin")
                        .header("x-real-ip", &lookup_ip)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(
                        bad_lookup.status(),
                        reqwest::StatusCode::BAD_REQUEST,
                        "lookup must reject {bad_q}"
                    );
                }

                // Untrusted Origin on lookup returns 403 without ACAO
                let evil_lookup = client
                    .get(format!(
                        "http://{site_addr}/api/pair/lookup?slot={slot_str}"
                    ))
                    .header("origin", "https://evil.s3.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("x-real-ip", &lookup_ip)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(evil_lookup.status(), reqwest::StatusCode::FORBIDDEN);
                assert!(
                    evil_lookup
                        .headers()
                        .get("access-control-allow-origin")
                        .is_none()
                );

                // Valid lookup (from either s3nomi.net OR app.s3nomi.net!)
                let mut l_req = client
                    .get(format!(
                        "http://{site_addr}/api/pair/lookup?slot={slot_str}"
                    ))
                    .header("x-real-ip", &lookup_ip);
                if from_web_app {
                    l_req = l_req
                        .header("origin", "https://app.s3nomi.net")
                        .header("sec-fetch-site", "same-site");
                } else {
                    l_req = l_req
                        .header("origin", "https://s3nomi.net")
                        .header("sec-fetch-site", "same-origin");
                }
                let ok_lookup = l_req.send().await.unwrap();
                assert_eq!(ok_lookup.status(), reqwest::StatusCode::OK);
                assert_eq!(
                    ok_lookup
                        .headers()
                        .get("access-control-allow-origin")
                        .unwrap(),
                    if from_web_app {
                        "https://app.s3nomi.net"
                    } else {
                        "https://s3nomi.net"
                    }
                );
                let l_json: serde_json::Value = ok_lookup.json().await.unwrap();
                assert_eq!(l_json["slot_id"], slot_str);
                assert_eq!(l_json["app_x25519_pk"], pk_b64.as_str());
                assert_eq!(l_json["app_mlkem768_ek"], ek_b64.as_str());

                // Pending consume returns 202 Accepted; wrong consume_token returns 401 WITHOUT burning slot!
                let consume_ip = format!("198.51.100.{}", 30 + round_idx);
                let wrong_tok_resp = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header(
                        "authorization",
                        "Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    )
                    .header("x-real-ip", &consume_ip)
                    .body(serde_json::json!({ "slot_id": slot_str }).to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(wrong_tok_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

                // Mismatched Bearer vs JSON token returns 401
                let mismatch_tok_resp = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("x-real-ip", &consume_ip)
                    .body(
                        serde_json::json!({
                            "slot_id": slot_str,
                            "consume_token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    mismatch_tok_resp.status(),
                    reqwest::StatusCode::UNAUTHORIZED
                );

                // Duplicate Authorization header returns 401
                let dup_auth_resp = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("x-real-ip", &consume_ip)
                    .body(serde_json::json!({ "slot_id": slot_str }).to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(dup_auth_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

                // Valid pending consume returns 202 Accepted
                let pending_resp = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("x-real-ip", &consume_ip)
                    .body(
                        serde_json::json!({
                            "slot_id": slot_str,
                            "consume_token": consume_tok,
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(pending_resp.status(), reqwest::StatusCode::ACCEPTED);

                // Seal with X-Wing locally and upload via POST /api/pair/seal
                let sealed = seal_pair_envelope_local(
                    &app_pk,
                    &app_ek,
                    &parsed_code.slot4,
                    &parsed_code.sas4,
                    &parsed_code.pin4,
                    &payload_plain,
                )
                .expect("local X-Wing seal");
                let spk_b64 = encode_base64url_nopad(&sealed.sender_x25519_pk).unwrap();
                let ct_b64 = encode_base64url_nopad(&sealed.mlkem768_ct).unwrap();
                let cipher_b64 = encode_base64url_nopad(&sealed.ciphertext).unwrap();

                let seal_ip = format!("198.51.100.{}", 40 + round_idx);
                let mut seal_req = client
                    .post(format!("http://{site_addr}/api/pair/seal"))
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", &seal_ip)
                    .body(
                        serde_json::json!({
                            "slot_id": slot_str,
                            "sender_x25519_pk": spk_b64.as_str(),
                            "mlkem768_ct": ct_b64.as_str(),
                            "ciphertext": cipher_b64.as_str(),
                        })
                        .to_string(),
                    );
                if from_web_app {
                    seal_req = seal_req
                        .header("origin", "https://app.s3nomi.net")
                        .header("sec-fetch-site", "same-site");
                } else {
                    seal_req = seal_req
                        .header("origin", "https://s3nomi.net")
                        .header("sec-fetch-site", "same-origin");
                }
                let seal_resp = seal_req.send().await.unwrap();
                assert_eq!(seal_resp.status(), reqwest::StatusCode::OK);

                // Write-once enforcement: second seal AND lookup on sealed slot return 409 Conflict
                let second_seal = client
                    .post(format!("http://{site_addr}/api/pair/seal"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", &seal_ip)
                    .body(
                        serde_json::json!({
                            "slot_id": slot_str,
                            "sender_x25519_pk": spk_b64.as_str(),
                            "mlkem768_ct": ct_b64.as_str(),
                            "ciphertext": cipher_b64.as_str(),
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(second_seal.status(), reqwest::StatusCode::CONFLICT);
                let lookup_sealed = client
                    .get(format!(
                        "http://{site_addr}/api/pair/lookup?slot={slot_str}"
                    ))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", &lookup_ip)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(lookup_sealed.status(), reqwest::StatusCode::CONFLICT);

                // Consume sealed slot -> 200 OK & unseal X-Wing ciphertext identically!
                let consume_ok = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("x-real-ip", &consume_ip)
                    .body(serde_json::json!({ "slot_id": slot_str }).to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(consume_ok.status(), reqwest::StatusCode::OK);
                let c_json: serde_json::Value = consume_ok.json().await.unwrap();
                let spk_ret = decode_base64url_nopad_bounded(
                    c_json["sender_x25519_pk"].as_str().unwrap(),
                    X25519_KEY_LEN,
                )
                .unwrap();
                let ct_ret = decode_base64url_nopad_bounded(
                    c_json["mlkem768_ct"].as_str().unwrap(),
                    MLKEM768_CT_LEN,
                )
                .unwrap();
                let cipher_ret = decode_base64url_nopad_bounded(
                    c_json["ciphertext"].as_str().unwrap(),
                    MAX_PAIR_SEALED_CIPHERTEXT_BYTES,
                )
                .unwrap();
                let unsealed = unseal_pair_ciphertext_local(
                    &app_sk,
                    &app_pk,
                    &app_dk,
                    &app_ek,
                    &slot4,
                    &sas4,
                    &pin4,
                    spk_ret.as_slice().try_into().unwrap(),
                    ct_ret.as_slice().try_into().unwrap(),
                    &cipher_ret,
                )
                .unwrap();
                assert_eq!(unsealed.as_slice(), payload_plain.as_slice(), "{label}");

                // Subsequent consume OR lookup on consumed slot MUST return 410 Gone!
                let after_consume = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("host", "s3nomi.net")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("authorization", format!("Bearer {consume_tok}"))
                    .header("x-real-ip", &consume_ip)
                    .body(serde_json::json!({ "slot_id": slot_str }).to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(after_consume.status(), reqwest::StatusCode::GONE);
                let lookup_after = client
                    .get(format!(
                        "http://{site_addr}/api/pair/lookup?slot={slot_str}"
                    ))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("x-real-ip", &lookup_ip)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(lookup_after.status(), reqwest::StatusCode::GONE);
            }

            // Never-existed slot returns 404 Not Found
            let never_lookup = client
                .get(format!("http://{site_addr}/api/pair/lookup?slot=ZZZZ"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("x-real-ip", "198.51.100.55")
                .send()
                .await
                .unwrap();
            assert_eq!(never_lookup.status(), reqwest::StatusCode::NOT_FOUND);

            // 3. Body size (> 16 KiB -> 413) & decoded ciphertext (> 8,192 B -> 413) caps on /api/pair/seal
            let big_body = "x".repeat(MAX_PAIR_BODY_BYTES + 1);
            let too_big_http = client
                .post(format!("http://{site_addr}/api/pair/seal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "198.51.100.56")
                .body(big_body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                too_big_http.status(),
                reqwest::StatusCode::PAYLOAD_TOO_LARGE
            );

            let (_sk_o, pk_o, ek_o, _dk_o, _) = gen_device();
            let oversized_ct_b64 =
                encode_base64url_nopad(&vec![0xAAu8; MAX_PAIR_SEALED_CIPHERTEXT_BYTES + 1])
                    .unwrap();
            let ct_dummy_b64 = encode_base64url_nopad(&[0u8; MLKEM768_CT_LEN]).unwrap();
            let (_, spk_dummy, _, _, _) = gen_device();
            let spk_dummy_b64 = encode_base64url_nopad(&spk_dummy).unwrap();
            // Even under 16 KiB HTTP body (~12.5 KiB JSON), decoded ciphertext > 8,192 B fails 413!
            let (_s4, _, _) = st_for_relay
                .pairing_relay
                .init_slot_at(pk_o, Box::new(ek_o), Instant::now())
                .unwrap();
            let ct_too_big_resp = client
                .post(format!("http://{site_addr}/api/pair/seal"))
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "198.51.100.57")
                .body(
                    serde_json::json!({
                        "slot_id": std::str::from_utf8(&_s4).unwrap(),
                        "sender_x25519_pk": spk_dummy_b64.as_str(),
                        "mlkem768_ct": ct_dummy_b64.as_str(),
                        "ciphertext": oversized_ct_b64.as_str(),
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                ct_too_big_resp.status(),
                reqwest::StatusCode::PAYLOAD_TOO_LARGE
            );

            // 4. Cross-origin JSON vs Form POST /account/rotate-key & Origin-less native checks
            // 4a. JSON POST /account/rotate-key from https://app.s3nomi.net (same-site) SUCCEEDS with ACAO & CORP: cross-origin!
            let web_app_rotate = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "198.51.100.60")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIA68ROTWEBAPP00001",
                        "secret_access_key": "WEB_APP_ROTATE_SECRET_0123456789ABCDEFGH",
                        "confirm_rotate": "1",
                        "format": "json",
                        "lang": "en"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(web_app_rotate.status(), reqwest::StatusCode::OK);
            assert_eq!(
                web_app_rotate
                    .headers()
                    .get("access-control-allow-origin")
                    .unwrap(),
                "https://app.s3nomi.net"
            );
            assert_eq!(
                web_app_rotate
                    .headers()
                    .get("cross-origin-resource-policy")
                    .unwrap(),
                "cross-origin"
            );
            let rot_json: serde_json::Value = web_app_rotate.json().await.unwrap();
            assert_eq!(rot_json["access_key"], "AKIA68ROTNEW00000009");

            // 4b. Form-encoded POST /account/rotate-key from https://app.s3nomi.net MUST FAIL with 403!
            let form_from_app = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-real-ip", "198.51.100.61")
                .body("access_key_id=AKIA68FORMFAIL000001&secret_access_key=WEB_APP_ROTATE_SECRET_0123456789ABCDEFGH&confirm_rotate=1")
                .send()
                .await
                .unwrap();
            assert_eq!(form_from_app.status(), reqwest::StatusCode::FORBIDDEN);

            // 4c. Untrusted subdomain Origin on JSON /account/rotate-key MUST FAIL with 403!
            let evil_sub_rotate = client
                .post(format!("http://{site_addr}/account/rotate-key"))
                .header("origin", "https://evil.s3.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "198.51.100.62")
                .body(
                    serde_json::json!({
                        "access_key_id": "AKIA68EVILSUB0000001",
                        "secret_access_key": "WEB_APP_ROTATE_SECRET_0123456789ABCDEFGH",
                        "confirm_rotate": "1",
                        "format": "json"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(evil_sub_rotate.status(), reqwest::StatusCode::FORBIDDEN);

            // 4d. Origin-less native caller WITHOUT X-S3nomi-Claim: 1, OR with wrong Host in prod, fails 403;
            //     WITH X-S3nomi-Claim: 1 + Content-Type: application/json + Host: s3nomi.net succeeds!
            let no_claim_hdr = client
                .post(format!("http://{site_addr}/api/pair/init"))
                .header("host", "s3nomi.net")
                .header("content-type", "application/json")
                .header("x-real-ip", "198.51.100.63")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(no_claim_hdr.status(), reqwest::StatusCode::FORBIDDEN);

            let bad_host_prod = client
                .post(format!("http://{site_addr}/api/pair/init"))
                .header("host", "evil.example")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "198.51.100.64")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(bad_host_prod.status(), reqwest::StatusCode::FORBIDDEN);

            // 5. Per-endpoint /64-IP rate limits (5/min init, 10/min lookup, 5/min seal, 30/min consume)
            //    enforce 429 + Retry-After + no-store + CORP: cross-origin + ACAO!
            let (_sk_r, pk_r, ek_r, _, _) = gen_device();
            let pk_r_b64 = encode_base64url_nopad(&pk_r).unwrap();
            let ek_r_b64 = encode_base64url_nopad(&ek_r).unwrap();
            for i in 0..5 {
                let r = client
                    .post(format!("http://{site_addr}/api/pair/init"))
                    .header("origin", "https://app.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", format!("2001:db8:8888:1::{i:x}"))
                    .body(
                        serde_json::json!({
                            "app_x25519_pk": pk_r_b64.as_str(),
                            "app_mlkem768_ek": ek_r_b64.as_str(),
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
            }
            let init_429 = client
                .post(format!("http://{site_addr}/api/pair/init"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "2001:db8:8888:1::99")
                .body(
                    serde_json::json!({
                        "app_x25519_pk": pk_r_b64.as_str(),
                        "app_mlkem768_ek": ek_r_b64.as_str(),
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(init_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(init_429.headers().get("retry-after").is_some());
            assert!(
                init_429
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );
            assert_eq!(
                init_429
                    .headers()
                    .get("cross-origin-resource-policy")
                    .unwrap(),
                "cross-origin"
            );
            assert_eq!(
                init_429
                    .headers()
                    .get("access-control-allow-origin")
                    .unwrap(),
                "https://app.s3nomi.net"
            );

            // Verify 10/min lookup, 5/min seal, and 30/min consume also return 429 + Retry-After + no-store + CORP: cross-origin
            for i in 0..10 {
                let r = client
                    .get(format!("http://{site_addr}/api/pair/lookup?slot=ZZZZ"))
                    .header("origin", "https://app.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("x-real-ip", format!("2001:db8:8888:2::{i:x}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
            }
            let lookup_429 = client
                .get(format!("http://{site_addr}/api/pair/lookup?slot=ZZZZ"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("x-real-ip", "2001:db8:8888:2::99")
                .send()
                .await
                .unwrap();
            assert_eq!(lookup_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(lookup_429.headers().get("retry-after").is_some());
            assert_eq!(
                lookup_429
                    .headers()
                    .get("cross-origin-resource-policy")
                    .unwrap(),
                "cross-origin"
            );
            assert!(
                lookup_429
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            for i in 0..5 {
                let r = client
                    .post(format!("http://{site_addr}/api/pair/seal"))
                    .header("origin", "https://app.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", format!("2001:db8:8888:3::{i:x}"))
                    .body(
                        serde_json::json!({
                            "slot_id": "ZZZZ",
                            "sender_x25519_pk": spk_dummy_b64.as_str(),
                            "mlkem768_ct": ct_dummy_b64.as_str(),
                            "ciphertext": encode_base64url_nopad(&[0x11u8; 32]).unwrap().as_str(),
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
            }
            let seal_429 = client
                .post(format!("http://{site_addr}/api/pair/seal"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "2001:db8:8888:3::99")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(seal_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(seal_429.headers().get("retry-after").is_some());
            assert_eq!(
                seal_429
                    .headers()
                    .get("cross-origin-resource-policy")
                    .unwrap(),
                "cross-origin"
            );
            assert!(
                seal_429
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            for i in 0..30 {
                let r = client
                    .post(format!("http://{site_addr}/api/pair/consume"))
                    .header("origin", "https://app.s3nomi.net")
                    .header("sec-fetch-site", "same-site")
                    .header("content-type", "application/json")
                    .header("x-s3nomi-claim", "1")
                    .header("x-real-ip", format!("2001:db8:8888:4::{i:x}"))
                    .body(
                        serde_json::json!({
                            "slot_id": "ZZZZ",
                            "consume_token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        })
                        .to_string(),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
            }
            let consume_429 = client
                .post(format!("http://{site_addr}/api/pair/consume"))
                .header("origin", "https://app.s3nomi.net")
                .header("sec-fetch-site", "same-site")
                .header("content-type", "application/json")
                .header("x-s3nomi-claim", "1")
                .header("x-real-ip", "2001:db8:8888:4::99")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(consume_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert!(consume_429.headers().get("retry-after").is_some());
            assert_eq!(
                consume_429
                    .headers()
                    .get("cross-origin-resource-policy")
                    .unwrap(),
                "cross-origin"
            );
            assert!(
                consume_429
                    .headers()
                    .get("cache-control")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("no-store")
            );

            // 6. PairingRelayStore unit checks: 1,024 active slot cap -> RelayBusy (503) & 120s TTL expiry -> Gone (410)
            let now = Instant::now();
            let cap_store = PairingRelayStore::new();
            let mut last_slot4 = [0u8; 4];
            for _ in 0..MAX_ACTIVE_PAIR_SLOTS {
                let (s4, _, _) = cap_store
                    .init_slot_at(pk_r, Box::new(ek_r), now)
                    .expect("slot under 1024 cap");
                last_slot4 = s4;
            }
            assert_eq!(cap_store.active_len(), MAX_ACTIVE_PAIR_SLOTS);
            assert!(matches!(
                cap_store.init_slot_at(pk_r, Box::new(ek_r), now),
                Err(PairInitError::RelayBusy)
            ));
            // Advance past 120s TTL -> all slots sweep/zeroize -> lookup returns Gone (410) and store frees RAM!
            let expired_t = now + PAIR_SLOT_TTL;
            assert!(matches!(
                cap_store.lookup_slot_at(&last_slot4, expired_t),
                PairLookupOutcome::Gone
            ));
            assert_eq!(cap_store.active_len(), 0);

            admin_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn checkouts_webhooks_and_all_six_locales_enforce_zero_email_infrastructure() {
            use axum::routing::post;
            use std::sync::Mutex;

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_zero_email_e2e_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let posted_checkout_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let posted_bodies_srv = posted_checkout_bodies.clone();
            let session_seq = Arc::new(std::sync::atomic::AtomicUsize::new(1));
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/v1/checkout/sessions",
                    post(move |body: Bytes| {
                        let cap = posted_bodies_srv.clone();
                        let seq = session_seq.clone();
                        async move {
                            let s = String::from_utf8_lossy(&body).into_owned();
                            cap.lock().unwrap().push(s);
                            let n = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let sid = format!("cs_test_zero_email_session_{n:04}");
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "url": format!("https://checkout.stripe.com/c/pay/{sid}"),
                                })),
                            )
                        }
                    }),
                );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", None).await;
            st.stripe.api_base = format!("http://{stripe_addr}");
            st.stripe.secret_key = Some(stripe::shared_secret("sk_test_zero_email_key"));
            st.stripe.webhook_secret = Some(stripe::shared_secret("whsec_zero_email_secret"));
            st.stripe.site_url = "https://s3nomi.net".into();

            let site_router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, site_router).await;
            });

            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Standard checkout (`anonymous` omitted) vs Anonymous checkout (`anonymous=1`):
            //    Standard omits `customer_email` so Stripe collects its own receipt email on `checkout.stripe.com`,
            //    whereas `anonymous=1` sends `customer_email=anon-<32hex>%40no-email.s3nomi.net`.
            for (body_form, expect_discard_addr) in [
                ("confirm_immediate_provisioning=1", false),
                ("confirm_immediate_provisioning=1&anonymous=1", true),
            ] {
                let r = client
                    .post(format!("http://{site_addr}/checkout"))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(body_form)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
                let _ = r.text().await.unwrap();
                let last_posted = posted_checkout_bodies
                    .lock()
                    .unwrap()
                    .last()
                    .cloned()
                    .unwrap();
                if expect_discard_addr {
                    assert!(
                        last_posted.contains("customer_email=anon-")
                            && last_posted.contains("%40no-email.s3nomi.net"),
                        "anonymous=1 checkout must pass anon-<hex>@no-email.s3nomi.net to Stripe: {last_posted}"
                    );
                } else {
                    assert!(
                        !last_posted.contains("customer_email="),
                        "standard checkout must let Stripe collect receipt email solely on checkout.stripe.com: {last_posted}"
                    );
                }
            }

            // 2. All 6 Stripe webhook event families carrying rich email PII must append `"email": null`
            //    and leak zero email substrings anywhere in `orders.jsonl`.
            let now = orders::current_unix_secs() as i64;
            let webhook_events = [
                serde_json::json!({
                    "id": "evt_ze_sub_1",
                    "type": "checkout.session.completed",
                    "data": {
                        "object": {
                            "id": "cs_test_ze_sub_0001",
                            "mode": "subscription",
                            "payment_status": "paid",
                            "customer": "cus_ze_0001",
                            "subscription": "sub_ze_0001",
                            "customer_email": "alice.standard@example.com",
                            "customer_details": {
                                "email": "alice.details@example.com",
                                "address": { "country": "US" }
                            },
                            "metadata": {
                                "order_type": "subscription",
                                "email": "alice.meta@example.com"
                            }
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_async_2",
                    "type": "checkout.session.async_payment_succeeded",
                    "data": {
                        "object": {
                            "id": "cs_test_ze_topup_0002",
                            "mode": "payment",
                            "payment_status": "paid",
                            "customer": "cus_ze_0001",
                            "customer_email": "bob.topup@example.com",
                            "customer_details": {
                                "email": "bob.details@example.com",
                                "address": { "country": "US" }
                            },
                            "metadata": {
                                "order_type": "topup",
                                "access_key_id": "AKIAZEROEMAILTEST001",
                                "quota_gb": "20",
                                "secret_authenticated": "1",
                                "email": "bob.meta@example.com"
                            }
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_renew_3",
                    "type": "invoice.paid",
                    "data": {
                        "object": {
                            "id": "in_ze_renew_0003",
                            "status": "paid",
                            "paid": true,
                            "billing_reason": "subscription_cycle",
                            "customer": "cus_ze_0001",
                            "customer_email": "carol.renewal@example.com",
                            "receipt_email": "carol.receipt@example.com",
                            "subscription": "sub_ze_0001"
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_invfail_4",
                    "type": "invoice.payment_failed",
                    "data": {
                        "object": {
                            "id": "in_ze_fail_0004",
                            "status": "open",
                            "paid": false,
                            "attempted": true,
                            "next_payment_attempt": null,
                            "billing_reason": "subscription_cycle",
                            "customer": "cus_ze_0001",
                            "customer_email": "dave.failed@example.com",
                            "subscription": "sub_ze_0001"
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_dispute_5",
                    "type": "charge.dispute.created",
                    "data": {
                        "object": {
                            "id": "dp_ze_0005",
                            "charge": {
                                "id": "ch_ze_0005",
                                "customer": "cus_ze_0005",
                                "receipt_email": "eve.dispute@example.com",
                                "billing_details": { "email": "eve.billing@example.com" },
                                "metadata": {
                                    "order_type": "subscription",
                                    "email": "eve.meta@example.com"
                                }
                            }
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_refund_6",
                    "type": "charge.refunded",
                    "data": {
                        "object": {
                            "id": "ch_ze_0006",
                            "amount": 1000,
                            "amount_refunded": 1000,
                            "refunded": true,
                            "customer": "cus_ze_0006",
                            "receipt_email": "frank.refund@example.com",
                            "billing_details": { "email": "frank.billing@example.com" },
                            "metadata": {
                                "order_type": "topup",
                                "access_key_id": "AKIAZEROEMAILTEST006",
                                "quota_gb": "10",
                                "checkout_session_id": "cs_test_ze_topup_0006",
                                "email": "frank.meta@example.com"
                            }
                        }
                    }
                }),
                serde_json::json!({
                    "id": "evt_ze_subdel_7",
                    "type": "customer.subscription.deleted",
                    "data": {
                        "object": {
                            "id": "sub_ze_0007",
                            "status": "canceled",
                            "customer": "cus_ze_0007",
                            "metadata": {
                                "email": "grace.subdel@example.com"
                            }
                        }
                    }
                }),
            ];

            for ev in &webhook_events {
                let raw = serde_json::to_vec(ev).unwrap();
                let sig = sign_webhook("whsec_zero_email_secret", now, &raw);
                let resp = client
                    .post(format!("http://{site_addr}/stripe/webhook"))
                    .header("stripe-signature", sig)
                    .header("content-type", "application/json")
                    .body(raw)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
            }

            let raw_orders = std::fs::read_to_string(&orders_path).unwrap();
            assert!(
                !raw_orders.contains("@example.com"),
                "orders.jsonl must contain zero customer email substrings: {raw_orders}"
            );
            let parsed_orders: Vec<serde_json::Value> = raw_orders
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(parsed_orders.len(), webhook_events.len());
            for rec in &parsed_orders {
                assert!(
                    rec.get("email").is_some_and(serde_json::Value::is_null),
                    "every orders.jsonl record must serialize `\"email\": null`: {rec}"
                );
            }

            // 3. All 6 locales render updated zero-email `/pricing`, `/privacy`, and `/law-enforcement`
            //    copy with zero remaining `em2:` or `em1:` claims.
            for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
                for route in ["/pricing", "/privacy", "/law-enforcement"] {
                    let resp = client
                        .get(format!("http://{site_addr}{prefix}{route}"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), reqwest::StatusCode::OK);
                    let html = resp.text().await.unwrap();
                    assert!(
                        !html.contains("em2:") && !html.contains("em1:"),
                        "{prefix}{route} must not render retired em2:/em1: claims"
                    );
                    if route == "/pricing" {
                        assert!(
                            html.contains("@no-email.s3nomi.net") && html.contains("Stripe"),
                            "{prefix}{route} must render updated Stripe receipt vs @no-email.s3nomi.net checkbox copy"
                        );
                    } else {
                        assert!(
                            html.contains("pr1:"),
                            "{prefix}{route} must document pr1: payment-reference blind digests"
                        );
                    }
                }
            }

            stripe_srv.abort();
            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn all_six_locales_render_macro_zone_differential_privacy_disclosures_on_privacy_and_law_enforcement()
         {
            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_macro_zone_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", None).await;
            st.stripe.site_url = "https://s3nomi.net".into();
            let site_router = build_app_router(st);
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, site_router).await;
            });

            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
                for route in ["/privacy", "/law-enforcement"] {
                    let resp = client
                        .get(format!("http://{site_addr}{prefix}{route}"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), reqwest::StatusCode::OK);
                    let html = resp.text().await.unwrap();
                    for needle in ["/24", "/48", "NA-East", "HyperLogLog", "s3nomi.db", "HEL1"] {
                        assert!(
                            html.contains(needle),
                            "{prefix}{route} must render macro-zone differential-privacy disclosure `{needle}`"
                        );
                    }
                }
            }

            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn all_six_locales_render_s3nomi_link_capability_shares_and_offline_pq_abuse_escrow()
        {
            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_s3nomi_link_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st = make_test_state(&orders_path, "http://127.0.0.1:9", None).await;
            st.stripe.site_url = "https://s3nomi.net".into();
            let site_router = build_app_router(st);
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, site_router).await;
            });

            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
                for route in ["/docs", "/faq", "/terms", "/privacy", "/law-enforcement"] {
                    let resp = client
                        .get(format!("http://{site_addr}{prefix}{route}"))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), reqwest::StatusCode::OK);
                    let html = resp.text().await.unwrap();
                    assert!(
                        !html.contains("app.s3nomi.net/s/")
                            && !html.contains("GET /_s3nomi/shares?"),
                        "{prefix}{route} must not render stale app.s3nomi.net/s/ or GET /_s3nomi/shares? URLs"
                    );
                    assert!(
                        html.contains("s3nomi.link/s/") && html.contains("sealed_issuer_box"),
                        "{prefix}{route} must render dedicated s3nomi.link/s/ and offline-PQ sealed_issuer_box disclosures"
                    );
                    if route == "/docs" {
                        for needle in [
                            "/_s3nomi/shares/status",
                            "X-S3nomi-Share-Revoke-Token",
                            "capsule_id_token_b64",
                            "s3nomi_oob_wasm",
                        ] {
                            assert!(
                                html.contains(needle),
                                "{prefix}{route} must render capability share contract `{needle}`"
                            );
                        }
                    } else if matches!(route, "/terms" | "/privacy" | "/law-enforcement") {
                        for needle in [
                            "seal_box_hybrid_pq",
                            "dmca@s3nomi.net",
                            "dmca.copyright.gov",
                            "abuse@s3nomi.net",
                        ] {
                            assert!(
                                html.contains(needle),
                                "{prefix}{route} must render statutory DMCA/abuse escrow contract `{needle}`"
                            );
                        }
                    }
                }
            }

            site_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn closed_beta_checkout_gate_enforces_invite_codes_pause_503_topup_portal_continuity_and_path_style_quickstarts()
         {
            use axum::routing::post;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let tmp_dir =
                std::env::temp_dir().join(format!("s3nomi_site_beta_gate_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let invite_file = tmp_dir.join("beta_invite_code.key");
            std::fs::write(&invite_file, "BETA-ALPHA-2026, BETA-BRAVO-2026\n").unwrap();

            let checkout_calls = Arc::new(AtomicUsize::new(0));
            let portal_calls = Arc::new(AtomicUsize::new(0));
            let cc_srv = checkout_calls.clone();
            let pc_srv = portal_calls.clone();
            let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stripe_addr = stripe_listener.local_addr().unwrap();
            let stripe_srv = tokio::spawn(async move {
                let app = Router::new()
                    .route(
                        "/v1/checkout/sessions",
                        post(move || {
                            let cc = cc_srv.clone();
                            async move {
                                let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                                let sid = format!("cs_test_beta_session_{n:04}");
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": sid,
                                        "url": format!("https://checkout.stripe.com/c/pay/{sid}"),
                                    })),
                                )
                            }
                        }),
                    )
                    .route(
                        "/v1/billing_portal/sessions",
                        post(move || {
                            let pc = pc_srv.clone();
                            async move {
                                pc.fetch_add(1, Ordering::SeqCst);
                                (
                                    StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "bps_beta_test_1",
                                        "url": "https://billing.stripe.com/p/session/bps_beta_test_1",
                                    })),
                                )
                            }
                        }),
                    );
                let _ = axum::serve(stripe_listener, app).await;
            });

            let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let admin_addr = admin_listener.local_addr().unwrap();
            let admin_srv = tokio::spawn(async move {
                let app = Router::new().route(
                    "/_s3nomi/admin/onboard",
                    post(|| async {
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "status": "ok",
                                "valid": true,
                                "is_active": true,
                                "tenant_id": "cus_beta_tester_1",
                            })),
                        )
                    }),
                );
                let _ = axum::serve(admin_listener, app).await;
            });

            let client = test_reqwest_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // (0) Default unset GA mode (`BetaCheckoutGate::default()`): zero invite inputs or pause
            //     banners on `/pricing` and standard friction-free `POST /checkout` succeeds (`200 OK`).
            let mut st_open = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_beta_admin"),
            )
            .await;
            st_open.stripe.api_base = format!("http://{stripe_addr}");
            st_open.stripe.secret_key = Some(stripe::shared_secret("sk_test_beta_key"));
            st_open.stripe.site_url = "https://s3nomi.net".into();

            let open_router = build_app_router(st_open);
            let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let open_addr = open_listener.local_addr().unwrap();
            let open_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    open_listener,
                    open_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            let open_pr = client
                .get(format!("http://{open_addr}/pricing"))
                .send()
                .await
                .unwrap();
            assert_eq!(open_pr.status(), reqwest::StatusCode::OK);
            let open_pr_html = open_pr.text().await.unwrap();
            assert!(!open_pr_html.contains("name=\"invite_code\""));
            assert!(!open_pr_html.contains("id=\"beta-checkout-paused-banner\""));

            let open_checkout = client
                .post(format!("http://{open_addr}/checkout"))
                .header("x-real-ip", "198.51.100.40")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(r#"{"anonymous":false,"confirm_immediate_provisioning":true,"lang":"en"}"#)
                .send()
                .await
                .unwrap();
            assert_eq!(open_checkout.status(), reqwest::StatusCode::OK);
            assert_eq!(
                open_checkout.json::<serde_json::Value>().await.unwrap()["status"],
                "ok"
            );
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 1);

            // (a) Active `S3NOMI_BETA_INVITE_CODE_FILE` mode:
            let invite_file_str = invite_file.to_string_lossy().into_owned();
            let invite_gate = stripe::BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_BETA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(invite_file_str.clone()))),
                _ => Ok(None),
            });
            assert!(invite_gate.validate().is_ok());
            assert!(!invite_gate.is_paused());
            assert!(invite_gate.is_invite_required());

            let mut st_invite = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_beta_admin"),
            )
            .await;
            st_invite.stripe.api_base = format!("http://{stripe_addr}");
            st_invite.stripe.secret_key = Some(stripe::shared_secret("sk_test_beta_key"));
            st_invite.stripe.site_url = "https://s3nomi.net".into();
            st_invite.checkout_gate = invite_gate;

            let invite_router = build_app_router(st_invite);
            let invite_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let invite_addr = invite_listener.local_addr().unwrap();
            let invite_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    invite_listener,
                    invite_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            // All 6 locales render `name="invite_code"` (`autocomplete="off"`) on `/pricing` and path-style flags on `/docs`.
            for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
                let pr = client
                    .get(format!("http://{invite_addr}{prefix}/pricing"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(pr.status(), reqwest::StatusCode::OK);
                let pr_html = pr.text().await.unwrap();
                assert!(pr_html.contains("name=\"invite_code\""));
                assert!(pr_html.contains("autocomplete=\"off\""));

                let dc = client
                    .get(format!("http://{invite_addr}{prefix}/docs"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(dc.status(), reqwest::StatusCode::OK);
                let dc_html = dc.text().await.unwrap();
                for flag in [
                    "aws configure set default.s3.addressing_style path",
                    "force_path_style = true",
                    "-o s3.bucket-lookup=path",
                ] {
                    assert!(
                        dc_html.contains(flag),
                        "{prefix}/docs must render path-style S3 CLI flag `{flag}`"
                    );
                }
            }

            // Missing or wrong invite codes fail pre-Stripe (`0` new Stripe calls!) with `403 Forbidden`,
            // and repeated failures from the same IP trigger `429` IP failure backoff!
            let miss_resp = client
                .post(format!("http://{invite_addr}/checkout"))
                .header("x-real-ip", "198.51.100.41")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(r#"{"anonymous":false,"confirm_immediate_provisioning":true,"lang":"en"}"#)
                .send()
                .await
                .unwrap();
            assert_eq!(miss_resp.status(), reqwest::StatusCode::FORBIDDEN);
            assert_eq!(
                miss_resp.json::<serde_json::Value>().await.unwrap()["status"],
                "invalid_invite_code"
            );
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 1);

            let wrong_resp = client
                .post(format!("http://{invite_addr}/checkout"))
                .header("x-real-ip", "198.51.100.43")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("confirm_immediate_provisioning=1&invite_code=WRONG-CODE-999")
                .send()
                .await
                .unwrap();
            assert_eq!(wrong_resp.status(), reqwest::StatusCode::FORBIDDEN);
            let wrong_html = wrong_resp.text().await.unwrap();
            assert!(wrong_html.contains("/pricing?checkout_error=invalid_invite_code"));
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 1);

            // Next attempt from `198.51.100.41` immediately hits `429` IP failure backoff pre-body
            // (verified by sending invalid non-UTF-8 bytes `[0xff, 0xfe]` and still receiving `429`, not `400`)!
            let backoff_resp = client
                .post(format!("http://{invite_addr}/checkout"))
                .header("x-real-ip", "198.51.100.41")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(vec![0xffu8, 0xfeu8])
                .send()
                .await
                .unwrap();
            assert_eq!(
                backoff_resp.status(),
                reqwest::StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 1);

            // 35 invalid-invite probes across distinct IPs (`> 25` `checkout_global` burst) all return `403`
            // without draining `checkout_global` for invited checkouts or `POST /checkout/topup`!
            for idx in 0..35u8 {
                let probe = client
                    .post(format!("http://{invite_addr}/checkout"))
                    .header("x-real-ip", format!("198.51.101.{}", 10 + idx))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .body(r#"{"anonymous":false,"confirm_immediate_provisioning":true,"invite_code":"WRONG","lang":"en"}"#)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(probe.status(), reqwest::StatusCode::FORBIDDEN);
            }
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 1);

            // Valid 2nd comma-separated invite code from a clean IP still succeeds (`200 OK` Claim Ticket)!
            let valid_resp = client
                .post(format!("http://{invite_addr}/checkout"))
                .header("x-real-ip", "198.51.100.42")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .body(r#"{"anonymous":false,"confirm_immediate_provisioning":true,"invite_code":"BETA-BRAVO-2026","lang":"en"}"#)
                .send()
                .await
                .unwrap();
            assert_eq!(valid_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                valid_resp.json::<serde_json::Value>().await.unwrap()["status"],
                "ok"
            );
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 2);

            // (b) `S3NOMI_CHECKOUT_PAUSED=true` mode: renders `#beta-checkout-paused-banner` across all 6 locales
            //     and blocks new `POST /checkout` (`503`) pre-Stripe while keeping `POST /checkout/topup`,
            //     `POST /billing-portal`, and Zero-JS `/welcome` claim (with path-style CLI quickstarts across
            //     all 6 locales) `100%` active!
            let mut st_paused = make_test_state(
                &orders_path,
                &format!("http://{admin_addr}"),
                Some("tok_beta_admin"),
            )
            .await;
            st_paused.stripe.api_base = format!("http://{stripe_addr}");
            st_paused.stripe.secret_key = Some(stripe::shared_secret("sk_test_beta_key"));
            st_paused.stripe.site_url = "https://s3nomi.net".into();
            st_paused.checkout_gate = stripe::BetaCheckoutGate::with_paused(true);

            let paused_router = build_app_router(st_paused);
            let paused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let paused_addr = paused_listener.local_addr().unwrap();
            let paused_srv = tokio::spawn(async move {
                let _ = axum::serve(
                    paused_listener,
                    paused_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await;
            });

            for prefix in ["", "/es", "/ar", "/zh", "/ru", "/hi"] {
                let pr = client
                    .get(format!("http://{paused_addr}{prefix}/pricing"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(pr.status(), reqwest::StatusCode::OK);
                let pr_html = pr.text().await.unwrap();
                assert!(
                    pr_html.contains("id=\"beta-checkout-paused-banner\""),
                    "{prefix}/pricing must render `#beta-checkout-paused-banner` when S3NOMI_CHECKOUT_PAUSED=true"
                );
            }

            // 35 paused `POST /checkout` requests across distinct IPs (`> 25` `checkout_global` burst)
            // all return `503 checkout_paused` (never `429`) and never starve `POST /checkout/topup`!
            for idx in 0..35u8 {
                let paused_checkout = client
                    .post(format!("http://{paused_addr}/checkout"))
                    .header("x-real-ip", format!("198.51.102.{}", 10 + idx))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("accept", "application/json")
                    .header("content-type", "application/json")
                    .body(
                        r#"{"anonymous":false,"confirm_immediate_provisioning":true,"lang":"en"}"#,
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    paused_checkout.status(),
                    reqwest::StatusCode::SERVICE_UNAVAILABLE
                );
                assert_eq!(
                    paused_checkout.json::<serde_json::Value>().await.unwrap()["status"],
                    "checkout_paused"
                );
            }
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 2);

            let topup_ok = client
                .post(format!("http://{paused_addr}/checkout/topup"))
                .header("x-real-ip", "198.51.100.51")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("access_key_id=AKIA1234567890ABCDEF&quantity=2&confirm_immediate_provisioning=1")
                .send()
                .await
                .unwrap();
            assert_eq!(topup_ok.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(checkout_calls.load(Ordering::SeqCst), 3);

            let portal_ok = client
                .post(format!("http://{paused_addr}/billing-portal"))
                .header("x-real-ip", "198.51.100.52")
                .header("origin", "https://s3nomi.net")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/x-www-form-urlencoded")
                .body("access_key_id=AKIA1234567890ABCDEF&secret_access_key=VALID_SECRET_KEY_1234567890ABCDEF")
                .send()
                .await
                .unwrap();
            assert_eq!(portal_ok.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(portal_calls.load(Ordering::SeqCst), 1);

            // Verify Zero-JS `/welcome/claim-secret?format=html` renders path-style CLI quickstarts across all 6 locales!
            let results_path = format!("{orders_path}.results.jsonl");
            let now_secs = orders::current_unix_secs();
            for (idx, lang_code) in ["en", "es", "ar", "zh", "ru", "hi"].into_iter().enumerate() {
                let sid = format!("cs_test_beta_claim_{idx:02}");
                let line = format!(
                    "{}\n",
                    serde_json::json!({
                        "event_id": format!("evt_beta_claim_{idx:02}"),
                        "session_id": sid,
                        "order_type": "subscription",
                        "tenant_id": "cus_beta_tester_1",
                        "bucket": "sn-a7k9m2p4q8r3t5v2",
                        "access_key": "AKIA1234567890ABCDEF",
                        "secret_key": "ONE_TIME_BETA_SECRET_KEY_0123456789ABCDEF",
                        "endpoint_url": "https://s3.s3nomi.net",
                        "quota_gb": 100,
                        "provisioned_at_unix": now_secs,
                    })
                );
                use std::io::Write;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&results_path)
                    .unwrap()
                    .write_all(line.as_bytes())
                    .unwrap();
                let claim_resp = client
                    .post(format!("http://{paused_addr}/welcome/claim-secret"))
                    .header("x-real-ip", format!("198.51.100.{}", 60 + idx))
                    .header("origin", "https://s3nomi.net")
                    .header("sec-fetch-site", "same-origin")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(format!("session_id={sid}&format=html&lang={lang_code}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(claim_resp.status(), reqwest::StatusCode::OK);
                let claim_html = claim_resp.text().await.unwrap();
                for flag in [
                    "aws configure set default.s3.addressing_style path",
                    "force_path_style = true",
                    "-o s3.bucket-lookup=path",
                ] {
                    assert!(
                        claim_html.contains(flag),
                        "/welcome claim HTML ({lang_code}) must render path-style S3 CLI flag `{flag}`"
                    );
                }
            }

            open_srv.abort();
            invite_srv.abort();
            paused_srv.abort();
            stripe_srv.abort();
            admin_srv.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    server::run().await;
}

#[cfg(not(feature = "ssr"))]
fn main() {}
