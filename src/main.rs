#[cfg(feature = "ssr")]
mod server {
    use std::sync::OnceLock;
    use std::time::Duration;

    use axum::{
        Router,
        body::{Body, Bytes},
        extract::{DefaultBodyLimit, Request, State},
        http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
        middleware::{self, Next},
        response::{Html, IntoResponse, Redirect, Response},
        routing::{get, post},
    };
    use leptos::config::Env;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, file_and_error_handler_with_context, generate_route_list};
    use s3nomi_site::{
        app::{App, format_gib, shell},
        orders::{
            self, ClaimedCredentials, OrderQueue, OrderStatusResolution,
            ProvisionedOrderMetadata, SecretClaimAttempt, WelcomeAdminRecoveryCap,
        },
        stripe::{self, StripeConfig},
    };
    use tower_http::set_header::SetResponseHeaderLayer;
    use zeroize::{Zeroize, Zeroizing};

    const MAX_CHECKOUT_FORM_BYTES: usize = 8 * 1024;
    const MAX_STRIPE_WEBHOOK_BYTES: usize = 256 * 1024;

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

    /// Validates that `raw_url` is a clean `http://` base origin pointing strictly to a loopback,
    /// RFC 1918 / IPv6 ULA private IP, `localhost`, or single-label/`.internal`/`.local` private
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
        if trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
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
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private());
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
            if !(v4.is_loopback() || v4.is_private()) {
                return Err(
                    "S3NOMI_ADMIN_URL must point to a loopback or RFC 1918 private IP (refusing to send bearer token over cleartext HTTP to a public IP)"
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
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && !host_lc
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
            if !valid_hostname {
                return Err(format!("S3NOMI_ADMIN_URL contains an invalid host '{host_part}'"));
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
                return Err(
                    "S3NOMI_ADMIN_TOKEN (or S3NOMI_METRICS_TOKEN) is not set".into(),
                );
            };
            let trimmed = raw_tok.trim();
            if trimmed.is_empty() {
                return Err(
                    "S3NOMI_ADMIN_TOKEN (or S3NOMI_METRICS_TOKEN) is not set".into(),
                );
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

    pub(crate) fn is_effective_production(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        raw_s3nomi_devnet: Option<&str>,
    ) -> bool {
        !matches!(leptos_env, Env::DEV)
            || stripe_cfg.is_live_key()
            || is_explicit_mainnet_devnet_env(raw_s3nomi_devnet)
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct StartupValidationReport {
        pub(crate) effective_production: bool,
        pub(crate) problems: Vec<String>,
        pub(crate) warnings: Vec<String>,
        pub(crate) secret_ttl_secs: u64,
    }

    pub(crate) fn evaluate_startup_config(
        leptos_env: &Env,
        stripe_cfg: &StripeConfig,
        admin_cfg: &AdminAuthConfig,
        raw_s3nomi_devnet: Option<&str>,
        ttl_resolution: orders::SecretKeyTtlResolution,
    ) -> StartupValidationReport {
        let effective_production =
            is_effective_production(leptos_env, stripe_cfg, raw_s3nomi_devnet);
        let mut problems = if effective_production {
            let mut p = stripe_cfg.validate_production();
            p.extend(admin_cfg.validate_production());
            if matches!(leptos_env, Env::DEV) {
                p.push(
                    "LEPTOS_ENV must be set to PROD when STRIPE_SECRET_KEY is a live key or S3NOMI_DEVNET=false"
                        .into(),
                );
            }
            p
        } else {
            let mut p = stripe_cfg.validate();
            p.extend(admin_cfg.validate());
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
            problems,
            warnings,
            secret_ttl_secs: ttl_resolution.ttl_secs,
        }
    }

    #[derive(Clone)]
    pub(crate) struct AppState {
        pub(crate) leptos: LeptosOptions,
        pub(crate) stripe: StripeConfig,
        pub(crate) stripe_lookup_guard: stripe::StripeLookupGuard,
        pub(crate) orders: OrderQueue,
        pub(crate) admin: AdminAuthConfig,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum KeyValidationOutcome {
        Valid { tenant_id: Option<String> },
        InvalidKey,
        ServiceUnavailable(String),
    }

    fn admin_http_client() -> Result<&'static reqwest::Client, String> {
        static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
        CLIENT
            .get_or_init(|| {
                reqwest::Client::builder()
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

    fn parse_query_or_form_field_zeroizing(
        encoded: &str,
        key: &str,
    ) -> Option<Zeroizing<String>> {
        for pair in encoded.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && url_decode_zeroizing(k.trim()).as_str() == key
            {
                return Some(url_decode_zeroizing(v.trim()));
            }
        }
        None
    }

    /// Validates `access_key_id` (and optional `secret_access_key`) against the local `s3nomi` daemon
    /// on a strict **fail-closed** basis: returns `Valid` *only* when `s3nomi` responds `200 OK` with
    /// `status == "ok"`, `InvalidKey` on `400`/`422`, and `ServiceUnavailable` on missing token,
    /// `401`/`403`, `5xx`, connection error, or timeout.
    pub(crate) async fn validate_key_against_s3nomi(
        admin: &AdminAuthConfig,
        access_key_id: &str,
        secret_access_key: Option<&str>,
    ) -> KeyValidationOutcome {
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
            "access_key": access_key_id.trim(),
        });
        if let Some(sk) = secret_access_key.map(str::trim).filter(|s| !s.is_empty()) {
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
            .body(body_str.as_bytes().to_vec())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return KeyValidationOutcome::ServiceUnavailable(format!(
                    "admin key validation request failed: {e}"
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
                    "malformed JSON from /_s3nomi/admin/onboard: {e}"
                )),
            }
        } else if status == reqwest::StatusCode::BAD_REQUEST
            || status == reqwest::StatusCode::UNPROCESSABLE_ENTITY
        {
            KeyValidationOutcome::InvalidKey
        } else {
            KeyValidationOutcome::ServiceUnavailable(format!(
                "admin endpoint returned HTTP {status}"
            ))
        }
    }

    async fn checkout(State(st): State<AppState>, _body: Bytes) -> Redirect {
        match stripe::create_checkout_session_tracked(&st.stripe, Some(&st.stripe_lookup_guard))
            .await
        {
            Ok(url) => Redirect::to(&url),
            Err(e) => {
                let reference = error_ref();
                tracing::error!(error_ref = %reference, "checkout failed: {e}");
                Redirect::to(&format!("/pricing?error=1&ref={reference}"))
            }
        }
    }

    pub(crate) async fn checkout_topup(
        State(st): State<AppState>,
        body: Bytes,
    ) -> Redirect {
        let mut form_str =
            Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
        let ak = parse_query_or_form_field_zeroizing(&form_str, "access_key_id")
            .map(|z| z.as_str().trim().to_string())
            .unwrap_or_default();
        let mut sk =
            parse_query_or_form_field_zeroizing(&form_str, "secret_access_key")
                .filter(|s| !s.trim().is_empty());
        form_str.zeroize();

        let ak_trimmed = ak.trim();
        if !stripe::is_valid_access_key_id(ak_trimmed) {
            if let Some(ref mut s) = sk {
                s.zeroize();
            }
            return Redirect::to("/pricing?topup_error=invalid_key");
        }
        let validation = validate_key_against_s3nomi(
            &st.admin,
            ak_trimmed,
            sk.as_deref().map(String::as_str),
        )
        .await;
        if let Some(ref mut s) = sk {
            s.zeroize();
        }
        let validated_tenant_id = match validation {
            KeyValidationOutcome::Valid { tenant_id } => tenant_id,
            KeyValidationOutcome::InvalidKey => {
                return Redirect::to("/pricing?topup_error=invalid_key");
            }
            KeyValidationOutcome::ServiceUnavailable(reason) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "top-up key validation unavailable (failing closed): {reason}"
                );
                return Redirect::to(&format!("/pricing?error=1&ref={reference}"));
            }
        };

        let stripe_customer_id = validated_tenant_id
            .as_deref()
            .filter(|id| stripe::is_valid_stripe_customer_id(id));
        match stripe::create_topup_checkout_session_for_customer_tracked(
            &st.stripe,
            ak_trimmed,
            stripe_customer_id,
            Some(&st.stripe_lookup_guard),
        )
        .await
        {
            Ok(url) => Redirect::to(&url),
            Err(e) => {
                let reference = error_ref();
                tracing::error!(error_ref = %reference, "top-up checkout failed: {e}");
                Redirect::to(&format!("/pricing?error=1&ref={reference}"))
            }
        }
    }

    pub(crate) async fn webhook(
        State(st): State<AppState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let Some(secret) = st.stripe.webhook_secret.as_deref() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        if secret == stripe::INSECURE_STAGING_WEBHOOK_SECRET
            && (!matches!(st.leptos.env, Env::DEV) || st.stripe.is_live_key())
        {
            tracing::error!(
                "refusing webhook verification with hardcoded staging secret in production/live mode"
            );
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let sig = headers
            .get("stripe-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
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
        let async_update =
            match stripe::extract_async_checkout_payment_state_with_cfg(&event, Some(&st.stripe)) {
                Ok(v) => v,
                Err(reason) => {
                    tracing::warn!("rejected malformed Stripe async webhook payload: {reason}");
                    return StatusCode::BAD_REQUEST;
                }
            };
        if let Some((sid, order_type, async_state)) = async_update {
            let orders_path = st.stripe.orders_path.clone();
            let orders_path_inner = orders_path.clone();
            let sid_for_log = sid.clone();
            match orders::run_queue_blocking_io(&orders_path, move || {
                orders::record_awaiting_async_order(
                    &orders_path_inner,
                    &sid,
                    &order_type,
                    async_state,
                )
            })
            .await
            {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!(
                        "cannot record async checkout state for {sid_for_log}: {e}"
                    );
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
        let extracted = match stripe::extract_webhook_order_record_with_cfg(&event, Some(&st.stripe))
        {
            Ok(v) => v,
            Err(reason) => {
                tracing::warn!("rejected malformed Stripe webhook payload: {reason}");
                return StatusCode::BAD_REQUEST;
            }
        };
        if let Some((event_id, record)) = extracted {
            if let Err(e) = st.orders.append(event_id.clone(), &record).await {
                tracing::error!("cannot record order {event_id}: {e}");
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
                        "cannot scrub revoked credentials for deactivation event {event_id}: {e}"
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
    }

    fn is_sensitive_no_store_path(path: &str) -> bool {
        let trimmed = path.trim_end_matches('/');
        trimmed == "/welcome"
            || path.starts_with("/welcome/")
            || trimmed == "/api"
            || path.starts_with("/api/")
    }

    async fn apply_sensitive_route_headers(
        State(st): State<AppState>,
        mut req: Request,
        next: Next,
    ) -> Response {
        let peer_addr = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0);
        let rate_key = stripe::extract_client_rate_key(req.headers(), peer_addr);
        req.extensions_mut().insert(stripe::ClientRateKey(rate_key));

        let path = req.uri().path().to_owned();
        let sensitive = is_sensitive_no_store_path(&path);
        let is_api_mutation = (path.trim_end_matches('/') == "/api" || path.starts_with("/api/"))
            && !matches!(
                *req.method(),
                axum::http::Method::GET | axum::http::Method::HEAD
            );

        if is_api_mutation {
            let production = !matches!(st.leptos.env, Env::DEV) || st.stripe.is_live_key();
            if !verify_same_origin_post(req.headers(), &st.stripe.site_url, production) {
                let mut resp = (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({ "status": "csrf_rejected" })),
                )
                    .into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            if req
                .headers()
                .get(axum::http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .is_some_and(|len| len > MAX_CHECKOUT_FORM_BYTES)
            {
                let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            }
            let (parts, body) = req.into_parts();
            let Ok(bytes) = axum::body::to_bytes(body, MAX_CHECKOUT_FORM_BYTES).await else {
                let mut resp = StatusCode::PAYLOAD_TOO_LARGE.into_response();
                insert_no_store_no_referrer_headers(resp.headers_mut());
                return resp;
            };
            req = Request::from_parts(parts, Body::from(bytes));
        }

        let mut resp = next.run(req).await;
        if sensitive {
            insert_no_store_no_referrer_headers(resp.headers_mut());
        }
        resp
    }

    async fn redirect_welcome_trailing_slash(uri: axum::http::Uri) -> Response {
        let target = match uri.query() {
            Some(q) if !q.is_empty() => format!("/welcome?{q}"),
            _ => "/welcome".to_string(),
        };
        let mut resp = Redirect::permanent(&target).into_response();
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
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
            || authority.chars().any(char::is_whitespace)
        {
            return None;
        }
        let authority_lc = authority.to_ascii_lowercase();
        let normalized_auth = if scheme_lc == "http" {
            authority_lc
                .strip_suffix(":80")
                .unwrap_or(&authority_lc)
                .to_string()
        } else {
            authority_lc
                .strip_suffix(":443")
                .unwrap_or(&authority_lc)
                .to_string()
        };
        if normalized_auth.is_empty() {
            return None;
        }
        Some(format!("{scheme_lc}://{normalized_auth}"))
    }

    fn is_loopback_authority(auth: &str) -> bool {
        let host = if let Some(bracketed) = auth.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            auth.split(':').next().unwrap_or("")
        };
        matches!(host, "127.0.0.1" | "localhost" | "::1")
    }

    pub(crate) fn verify_same_origin_post(
        headers: &HeaderMap,
        site_url: &str,
        production: bool,
    ) -> bool {
        let site_origin = normalize_origin_scheme_authority(site_url);
        let has_proxy_headers = headers.contains_key("forwarded")
            || headers.contains_key("x-forwarded-for")
            || headers.contains_key("x-real-ip")
            || headers.contains_key("x-forwarded-proto");
        let loopback_origin = if !production && !has_proxy_headers {
            headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|h| is_loopback_authority(&h.to_ascii_lowercase()))
                .and_then(|h| normalize_origin_scheme_authority(&format!("http://{h}")))
        } else {
            None
        };

        let is_allowed_origin = |candidate: &str| -> bool {
            site_origin.as_deref() == Some(candidate)
                || loopback_origin.as_deref() == Some(candidate)
        };

        let mut positive_proof = false;

        if let Some(sfs) = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !sfs.eq_ignore_ascii_case("same-origin") {
                return false;
            }
            positive_proof = true;
        }

        if let Some(orig_hdr) = headers.get(axum::http::header::ORIGIN) {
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

        if let Some(ref_hdr) = headers.get(axum::http::header::REFERER) {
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

        if headers
            .get("x-s3nomi-claim")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "1")
        {
            positive_proof = true;
        }

        positive_proof
    }

    pub(crate) fn posix_shell_quote_zeroizing(val: &str) -> Zeroizing<String> {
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
                    "admin unclaimed-secret recovery failed: {e}"
                ))
            })?;

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            let mut json = resp.json::<serde_json::Value>().await.map_err(|e| {
                AdminRecoverFailure::Transient(format!(
                    "malformed JSON from /_s3nomi/admin/onboard: {e}"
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

    fn build_standalone_welcome_page_zeroizing(
        title: &str,
        main_inner_html: &str,
    ) -> Zeroizing<String> {
        let title_esc = escape_html_zeroizing(title);
        Zeroizing::new(format!(
            "<!DOCTYPE html>\
            <html lang=\"en\">\
            <head>\
                <meta charset=\"utf-8\" />\
                <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\
                <meta name=\"color-scheme\" content=\"light dark\" />\
                <meta name=\"referrer\" content=\"no-referrer\" />\
                <link id=\"leptos\" rel=\"stylesheet\" href=\"/pkg/s3nomi_site.css\" />\
                <link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\" />\
                <title>{}</title>\
            </head>\
            <body>\
                <a class=\"skip-link\" href=\"#main\">Skip to main content</a>\
                <header class=\"site-header\">\
                    <div class=\"wrap header-row\">\
                        <a class=\"brand\" href=\"/\" aria-label=\"S3nomi home\"><span>S3nomi</span></a>\
                        <nav aria-label=\"Main\">\
                            <ul class=\"nav-list\">\
                                <li><a href=\"/pricing\">Pricing</a></li>\
                                <li><a href=\"/docs\">Developers</a></li>\
                                <li><a href=\"/mission\">Mission</a></li>\
                                <li><a href=\"/faq\">FAQ</a></li>\
                            </ul>\
                        </nav>\
                    </div>\
                </header>\
                <main id=\"main\" tabindex=\"-1\">\
                    <section class=\"wrap section narrow prose\">{main_inner_html}</section>\
                </main>\
                <footer class=\"site-footer\">\
                    <div class=\"wrap footer-row\">\
                        <p>© 2026 S3nomi. Storage lives on the Autonomi network; we never hold your encryption keys.</p>\
                    </div>\
                </footer>\
            </body>\
            </html>",
            title_esc.as_str()
        ))
    }

    fn render_claimed_credentials_response(
        creds: ClaimedCredentials,
        output_mode: &str,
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
                    .body(Body::from(body.as_slice().to_vec()))
                    .unwrap()
            }
            "env" => {
                let q_ak = posix_shell_quote_zeroizing(&creds.metadata.access_key);
                let q_sk = posix_shell_quote_zeroizing(&creds.secret_key);
                let q_ep = posix_shell_quote_zeroizing(&creds.metadata.endpoint_url);
                let q_bkt = posix_shell_quote_zeroizing(&creds.metadata.bucket);
                let q_tid = posix_shell_quote_zeroizing(&creds.metadata.tenant_id);
                let env_file = Zeroizing::new(format!(
                    "# S3nomi One-Time Credentials (keep mode 0600; never commit to git)\n\
                     export AWS_ACCESS_KEY_ID={}\n\
                     export AWS_SECRET_ACCESS_KEY={}\n\
                     export AWS_ENDPOINT_URL={}\n\
                     export AWS_DEFAULT_REGION='us-east-1'\n\
                     export S3NOMI_BUCKET={}\n\
                     export S3NOMI_TENANT_ID={}\n",
                    q_ak.as_str(),
                    q_sk.as_str(),
                    q_ep.as_str(),
                    q_bkt.as_str(),
                    q_tid.as_str(),
                ));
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
                    .body(Body::from(env_file.as_bytes().to_vec()))
                    .unwrap()
            }
            _ => {
                let ak_html = escape_html_zeroizing(&creds.metadata.access_key);
                let sk_html = escape_html_zeroizing(&creds.secret_key);
                let bkt_html = escape_html_zeroizing(&creds.metadata.bucket);
                let ep_html = escape_html_zeroizing(&creds.metadata.endpoint_url);
                let tid_html = escape_html_zeroizing(&creds.metadata.tenant_id);
                let monthly_html =
                    escape_html_zeroizing(&format_gib(creds.metadata.monthly_quota_bytes));
                let yearly_html =
                    escape_html_zeroizing(&format_gib(creds.metadata.yearly_quota_bytes));

                let q_ak = posix_shell_quote_zeroizing(&creds.metadata.access_key);
                let q_sk = posix_shell_quote_zeroizing(&creds.secret_key);
                let q_ep = posix_shell_quote_zeroizing(&creds.metadata.endpoint_url);
                let s3_dest = posix_shell_quote_zeroizing(&format!(
                    "s3://{}/backup.tar.enc",
                    creds.metadata.bucket
                ));
                let raw_cli = Zeroizing::new(format!(
                    "export AWS_ACCESS_KEY_ID={}\n\
                     export AWS_SECRET_ACCESS_KEY={}\n\
                     export AWS_ENDPOINT_URL={}\n\
                     export AWS_DEFAULT_REGION='us-east-1'\n\n\
                     # Encrypt client-side first (plaintext uploads are rejected with HTTP 403)\n\
                     age -p -o backup.tar.enc backup.tar\n\
                     aws --endpoint-url {} s3 cp backup.tar.enc {}",
                    q_ak.as_str(),
                    q_sk.as_str(),
                    q_ep.as_str(),
                    q_ep.as_str(),
                    s3_dest.as_str()
                ));
                let cli_html = escape_html_zeroizing(&raw_cli);

                let inner = Zeroizing::new(format!(
                    "<h1>Your S3nomi Credentials</h1>\
                     <p class=\"alert\" role=\"alert\">\
                         Save your <code>AWS_ACCESS_KEY_ID</code> and <code>AWS_SECRET_ACCESS_KEY</code> now—this secret key \
                         is shown only once and has now been permanently erased from our server. S3nomi is zero-knowledge and \
                         never emails your secret key. Keep your <code>AWS_ACCESS_KEY_ID</code> handy—you will also use it \
                         whenever you purchase a 10 GB quota top-up.\
                     </p>\
                     <div class=\"creds-card\">\
                         <h2>S3 Account &amp; Access Keys</h2>\
                         <dl class=\"creds-grid\">\
                             <dt>AWS_ACCESS_KEY_ID</dt><dd><code>{}</code></dd>\
                             <dt>AWS_SECRET_ACCESS_KEY</dt><dd><code>{}</code></dd>\
                             <dt>Default Bucket</dt><dd><code>{}</code></dd>\
                             <dt>S3 Endpoint URL</dt><dd><code>{}</code></dd>\
                             <dt>S3 Region</dt><dd><code>us-east-1</code></dd>\
                             <dt>Tenant ID</dt><dd><code>{}</code></dd>\
                             <dt>Monthly Quota Cap</dt><dd>{}</dd>\
                             <dt>Annual Quota Cap</dt><dd>{}</dd>\
                         </dl>\
                         <h3>Quickstart with AWS CLI</h3>\
                         <pre tabindex=\"0\" aria-label=\"AWS CLI environment variables and upload command\"><code>{}</code></pre>\
                     </div>\
                     <p><a class=\"btn btn-ghost\" href=\"/\">Back to home</a></p>",
                    ak_html.as_str(),
                    sk_html.as_str(),
                    bkt_html.as_str(),
                    ep_html.as_str(),
                    tid_html.as_str(),
                    monthly_html.as_str(),
                    yearly_html.as_str(),
                    cli_html.as_str()
                ));
                let full_page = build_standalone_welcome_page_zeroizing(
                    "Your S3nomi Credentials — S3nomi",
                    &inner,
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        axum::http::header::CONTENT_TYPE,
                        "text/html; charset=utf-8",
                    )
                    .body(Body::from(full_page.as_bytes().to_vec()))
                    .unwrap()
            }
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    fn render_claim_error_response(
        status_code: StatusCode,
        json_status: &'static str,
        heading: &str,
        message_html: &str,
        output_mode: &str,
    ) -> Response {
        let mut resp = if output_mode == "json" {
            (
                status_code,
                axum::Json(serde_json::json!({ "status": json_status })),
            )
                .into_response()
        } else {
            let h_esc = escape_html_zeroizing(heading);
            let inner = format!(
                "<h1>{}</h1>\
                 <p class=\"alert\" role=\"alert\">{message_html}</p>\
                 <p><a class=\"btn btn-ghost\" href=\"/\">Back to home</a></p>",
                h_esc.as_str()
            );
            let page = build_standalone_welcome_page_zeroizing(
                "S3nomi Credential Claim — S3nomi",
                &inner,
            );
            (status_code, Html(page.as_str().to_owned())).into_response()
        };
        insert_no_store_no_referrer_headers(resp.headers_mut());
        resp
    }

    pub(crate) async fn claim_welcome_secret(
        State(st): State<AppState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let content_type = headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let accept = headers
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let is_json_body = content_type.contains("application/json");
        let prefers_json = is_json_body
            || (accept.contains("application/json") && !accept.contains("text/html"));

        let production = !matches!(st.leptos.env, Env::DEV) || st.stripe.is_live_key();
        if !verify_same_origin_post(&headers, &st.stripe.site_url, production) {
            return render_claim_error_response(
                StatusCode::FORBIDDEN,
                "csrf_rejected",
                "Cross-Origin Request Blocked",
                "For security, one-time secret claims must be submitted directly from the S3nomi Welcome page.",
                if prefers_json { "json" } else { "html" },
            );
        }

        let (sid_owned, fmt_owned) = if is_json_body {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(mut j) => {
                    let s = j["session_id"]
                        .as_str()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let f = j["format"]
                        .as_str()
                        .unwrap_or("json")
                        .trim()
                        .to_ascii_lowercase();
                    orders::zeroize_json_value(&mut j);
                    (s, f)
                }
                Err(_) => (String::new(), "json".to_string()),
            }
        } else {
            let mut form_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
            let s = parse_query_or_form_field_zeroizing(&form_str, "session_id")
                .map(|z| z.as_str().trim().to_string())
                .unwrap_or_default();
            let f = parse_query_or_form_field_zeroizing(&form_str, "format")
                .map(|z| z.as_str().trim().to_ascii_lowercase())
                .unwrap_or_default();
            form_str.zeroize();
            (s, f)
        };

        let output_mode = match fmt_owned.as_str() {
            "json" => "json",
            "env" | "download" => "env",
            "html" => "html",
            _ if prefers_json => "json",
            _ => "html",
        };

        let sid = sid_owned.trim();
        if sid.is_empty() {
            return render_claim_error_response(
                StatusCode::BAD_REQUEST,
                "missing_session_id",
                "Missing Session ID",
                "A valid Stripe Checkout <code>session_id</code> is required to claim credentials.",
                output_mode,
            );
        }
        if !orders::is_valid_checkout_session_id(sid) {
            return render_claim_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_session_id",
                "Invalid Session ID",
                "The supplied <code>session_id</code> format is invalid.",
                output_mode,
            );
        }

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
            SecretClaimAttempt::Claimed(creds) => {
                render_claimed_credentials_response(creds, output_mode)
            }
            SecretClaimAttempt::NeedsAdminRecovery {
                metadata,
                payment_ref,
            } => {
                match recover_unclaimed_secret_from_s3nomi(&st.admin, &metadata, &payment_ref)
                    .await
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
                            Ok(true) => render_claimed_credentials_response(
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
                            ),
                            Ok(false) => {
                                secret_key.zeroize();
                                render_claim_error_response(
                                    StatusCode::GONE,
                                    "already_claimed",
                                    "Secret Key Already Claimed",
                                    "Your <code>AWS_SECRET_ACCESS_KEY</code> has already been claimed and permanently wiped from our server.",
                                    output_mode,
                                )
                            }
                            Err(e) => {
                                secret_key.zeroize();
                                let reference = error_ref();
                                tracing::error!(
                                    error_ref = %reference,
                                    "failed to persist finalized secret claim for {sid} (failing closed): {e}"
                                );
                                render_claim_error_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal_error",
                                    "Temporary Storage Error",
                                    &format!(
                                        "We could not record your secret claim right now (ref <code>{reference}</code>). Your secret key was not burned—please return to your Welcome link and try again."
                                    ),
                                    output_mode,
                                )
                            }
                        }
                    }
                    Err(AdminRecoverFailure::Permanent(reason)) => {
                        tracing::warn!("permanent failure recovering unclaimed secret for {sid}: {reason}");
                        let orders_path = st.stripe.orders_path.clone();
                        let orders_path_ab = orders_path.clone();
                        let sid_ab = sid.to_owned();
                        let _ = orders::run_queue_blocking_io(&orders_path, move || {
                            orders::abort_admin_secret_claim(&orders_path_ab, &sid_ab, true);
                            Ok(())
                        })
                        .await;
                        render_claim_error_response(
                            StatusCode::GONE,
                            "expired",
                            "Secret Key No Longer Available",
                            "Your one-time <code>AWS_SECRET_ACCESS_KEY</code> is no longer available for retrieval.",
                            output_mode,
                        )
                    }
                    Err(AdminRecoverFailure::Transient(reason)) => {
                        let reference = error_ref();
                        tracing::error!(
                            error_ref = %reference,
                            "transient failure recovering unclaimed secret for {sid}: {reason}"
                        );
                        let orders_path = st.stripe.orders_path.clone();
                        let orders_path_ab = orders_path.clone();
                        let sid_ab = sid.to_owned();
                        let _ = orders::run_queue_blocking_io(&orders_path, move || {
                            orders::abort_admin_secret_claim(&orders_path_ab, &sid_ab, false);
                            Ok(())
                        })
                        .await;
                        let sid_esc = escape_html_zeroizing(sid);
                        render_claim_error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "service_unavailable",
                            "Temporary Error Retrieving Secret Key",
                            &format!(
                                "Our storage daemon is temporarily busy (ref <code>{reference}</code>). Your secret key was <strong>not</strong> burned—please <a href=\"/welcome?session_id={}\">return to your Welcome page</a> and try again in a moment.",
                                sid_esc.as_str()
                            ),
                            output_mode,
                        )
                    }
                }
            }
            SecretClaimAttempt::ClaimInProgress => render_claim_error_response(
                StatusCode::CONFLICT,
                "claim_in_progress",
                "Secret Claim In Progress",
                "Another request is currently claiming this secret key. Please wait a moment.",
                output_mode,
            ),
            SecretClaimAttempt::AlreadyClaimed(_) => render_claim_error_response(
                StatusCode::GONE,
                "already_claimed",
                "Secret Key Already Claimed",
                "For zero-knowledge security, your <code>AWS_SECRET_ACCESS_KEY</code> is revealed only once and has already been permanently wiped from our server.",
                output_mode,
            ),
            SecretClaimAttempt::Expired(_) => render_claim_error_response(
                StatusCode::GONE,
                "expired",
                "Secret Key Retrieval Window Expired",
                "For zero-knowledge security, unclaimed plaintext secret keys expire automatically and have been permanently wiped from our server.",
                output_mode,
            ),
            SecretClaimAttempt::StorageError(err) => {
                let reference = error_ref();
                tracing::error!(
                    error_ref = %reference,
                    "storage error while claiming provisioned secret for {sid} (failing closed): {err}"
                );
                let sid_esc = escape_html_zeroizing(sid);
                render_claim_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "Temporary Storage Error",
                    &format!(
                        "We could not durably record your secret claim right now (ref <code>{reference}</code>). Your secret key was <strong>not</strong> burned—please <a href=\"/welcome?session_id={}\">return to your Welcome page</a> and try again.",
                        sid_esc.as_str()
                    ),
                    output_mode,
                )
            }
            SecretClaimAttempt::NotFound => render_claim_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Order Not Found or Still Provisioning",
                "No claimable credentials were found for this session ID.",
                output_mode,
            ),
        }
    }

    pub(crate) async fn order_status_api(
        State(st): State<AppState>,
        req: Request,
    ) -> (StatusCode, HeaderMap, axum::Json<serde_json::Value>) {
        let mut headers = HeaderMap::new();
        insert_no_store_no_referrer_headers(&mut headers);
        let client_rate_key = req
            .extensions()
            .get::<stripe::ClientRateKey>()
            .map(|k| k.0.clone())
            .unwrap_or_else(|| {
                let peer = req
                    .extensions()
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0);
                stripe::extract_client_rate_key(req.headers(), peer)
            });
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
                let out = serde_json::json!({
                    "status": "provisioned",
                    "order_type": meta.order_type,
                    "tenant_id": meta.tenant_id,
                    "bucket": meta.bucket,
                    "access_key": meta.access_key,
                    "secret_key": serde_json::Value::Null,
                    "secret_claimable": meta.secret_claimable,
                    "secret_key_redacted": true,
                    "secret_key_burned": meta.secret_key_burned,
                    "secret_key_claimed": meta.secret_key_claimed,
                    "endpoint_url": meta.endpoint_url,
                    "quota_gb": meta.quota_gb,
                    "monthly_quota_bytes": meta.monthly_quota_bytes,
                    "yearly_quota_bytes": meta.yearly_quota_bytes,
                });
                (StatusCode::OK, headers, axum::Json(out))
            }
            OrderStatusResolution::Failed => (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "failed" })),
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

    pub(crate) async fn wait_for_shutdown_signal() {
        #[cfg(unix)]
        {
            let mut sigterm = tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            )
            .ok();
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
        let hdr = |n: &'static str, v: &'static str| {
            SetResponseHeaderLayer::if_not_present(
                HeaderName::from_static(n),
                HeaderValue::from_static(v),
            )
        };

        let leptos_options = state.leptos.clone();
        let routes = generate_route_list(App);
        let orders_ctx = state.orders.clone();
        let stripe_ctx = state.stripe.clone();
        let lookup_guard_ctx = state.stripe_lookup_guard.clone();
        let admin_cap = WelcomeAdminRecoveryCap(state.admin.can_talk_to_local_admin());
        let provide_ssr_ctx = move || {
            provide_context(orders_ctx.clone());
            provide_context(stripe_ctx.clone());
            provide_context(lookup_guard_ctx.clone());
            provide_context(admin_cap);
        };

        Router::new()
            .route(
                "/checkout",
                post(checkout).layer(DefaultBodyLimit::max(MAX_CHECKOUT_FORM_BYTES)),
            )
            .route(
                "/checkout/topup",
                post(checkout_topup).layer(DefaultBodyLimit::max(MAX_CHECKOUT_FORM_BYTES)),
            )
            .route(
                "/welcome/claim-secret",
                post(claim_welcome_secret)
                    .layer(DefaultBodyLimit::max(MAX_CHECKOUT_FORM_BYTES)),
            )
            .route("/welcome/", get(redirect_welcome_trailing_slash))
            .route(
                "/stripe/webhook",
                post(webhook).layer(DefaultBodyLimit::max(MAX_STRIPE_WEBHOOK_BYTES)),
            )
            .route("/api/order-status", get(order_status_api))
            .route("/healthz", get(|| async { "ok" }))
            .leptos_routes_with_context(
                &state,
                routes,
                provide_ssr_ctx.clone(),
                {
                    let o = leptos_options.clone();
                    move || shell(o.clone())
                },
            )
            .fallback(file_and_error_handler_with_context::<AppState, _>(
                provide_ssr_ctx,
                shell,
            ))
            .layer(hdr("x-content-type-options", "nosniff"))
            .layer(hdr("referrer-policy", "strict-origin-when-cross-origin"))
            .layer(hdr("x-frame-options", "DENY"))
            .layer(hdr(
                "permissions-policy",
                "camera=(), microphone=(), geolocation=()",
            ))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                apply_sensitive_route_headers,
            ))
            .with_state(state)
    }

    pub async fn run() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();

        let conf = get_configuration(None).expect("leptos configuration");
        let addr = conf.leptos_options.site_addr;
        let leptos_options = conf.leptos_options;
        let stripe_cfg = StripeConfig::from_env();
        let admin_cfg = AdminAuthConfig::from_env();
        let s3nomi_devnet_env = orders::read_utf8_env_zeroizing("S3NOMI_DEVNET")
            .ok()
            .flatten();
        let ttl_resolution = orders::inspect_secret_key_ttl_env();
        let report = evaluate_startup_config(
            &leptos_options.env,
            &stripe_cfg,
            &admin_cfg,
            s3nomi_devnet_env.as_deref().map(String::as_str),
            ttl_resolution,
        );
        for w in &report.warnings {
            tracing::warn!("configuration warning: {w}");
        }
        // Prime `resolve_secret_key_ttl_secs()` deduplication state so startup warnings aren't logged twice.
        let _ = orders::resolve_secret_key_ttl_secs();
        if !report.problems.is_empty() {
            for p in &report.problems {
                if report.effective_production {
                    tracing::error!("configuration error: {p}");
                    eprintln!("configuration error: {p}");
                } else {
                    tracing::warn!("configuration (dev mode, continuing): {p}");
                }
            }
            if report.effective_production {
                eprintln!(
                    "refusing to start: fix the configuration errors above \
                     (set LEPTOS_ENV=DEV without live Stripe keys to run locally in development mode)"
                );
                std::process::exit(1);
            }
        }
        let orders = OrderQueue::spawn(&stripe_cfg.orders_path)
            .await
            .unwrap_or_else(|e| {
                eprintln!("refusing to start: {e}");
                std::process::exit(1);
            });
        let orders_for_shutdown = orders.clone();
        let state = AppState {
            leptos: leptos_options,
            stripe: stripe_cfg,
            stripe_lookup_guard: stripe::StripeLookupGuard::new(),
            orders,
            admin: admin_cfg,
        };
        let app = build_app_router(state);

        let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
        tracing::info!("listening on http://{addr}");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(wait_for_shutdown_signal())
        .await
        .expect("server");
        orders_for_shutdown.flush().await;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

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
                    webhook_secret: Some("whsec_test_secret_821".into()),
                    site_url: "https://s3nomi.com".into(),
                    api_base: "https://api.stripe.com".into(),
                    price_id: None,
                    topup_price_id: None,
                    orders_path: orders_path.into(),
                },
                stripe_lookup_guard: stripe::StripeLookupGuard::new(),
                orders,
                admin: AdminAuthConfig {
                    admin_url: admin_url.into(),
                    admin_token: admin_token.map(|s| Zeroizing::new(s.into())),
                    admin_token_error: None,
                },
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
                    let code = StatusCode::from_u16(
                        ns_srv.load(std::sync::atomic::Ordering::SeqCst),
                    )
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
            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_821_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let st = make_test_state(&orders_path, &format!("http://{addr}"), Some("tok_test")).await;

            next_status.store(503, std::sync::atomic::Ordering::SeqCst);
            let resp_503 = checkout_topup(
                State(st.clone()),
                Bytes::from("access_key_id=AKIA1234567890ABCDEF"),
            )
            .await;
            let loc_503 = axum::response::IntoResponse::into_response(resp_503)
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(loc_503.starts_with("/pricing?error=1&ref="));

            next_status.store(400, std::sync::atomic::Ordering::SeqCst);
            let resp_400 = checkout_topup(
                State(st),
                Bytes::from("access_key_id=AKIA1234567890ABCDEF"),
            )
            .await;
            let loc_400 = axum::response::IntoResponse::into_response(resp_400)
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert_eq!(loc_400, "/pricing?topup_error=invalid_key");

            srv_handle.abort();
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn webhook_renewals_and_order_status_burn_failed_headers_and_not_found() {
            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_api_821_{}", std::process::id()));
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
            let client = reqwest::Client::builder()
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
                sign_webhook("whsec_test_secret_821", now, &yr1_body).parse().unwrap(),
            );
            assert_eq!(
                webhook(State(st.clone()), hdrs, Bytes::from(yr1_body)).await,
                StatusCode::OK
            );
            assert_eq!(std::fs::read_to_string(&orders_path).unwrap().lines().count(), 0);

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
                    sign_webhook("whsec_test_secret_821", now, &body).parse().unwrap(),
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
            assert_eq!(
                resp_unknown.headers().get("pragma").unwrap(),
                "no-cache"
            );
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
            st.orders.append("evt_dead_821".into(), &dead_rec).await.unwrap();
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
            assert_eq!(claim_ok.headers().get("referrer-policy").unwrap(), "no-referrer");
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

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_1_2_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

            let mut st =
                make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_1_2")).await;
            st.stripe.secret_key = Some("sk_live_test_1_2".into());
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
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // 1. Non-`cs_` / `evt_` / `in_` IDs & `cs_test_` in live mode make ZERO Stripe API calls!
            for bad in ["evt_12345678901234567890", "in_12345678901234567890", "not_a_session"] {
                let r = client
                    .get(format!("http://{site_addr}/api/order-status?session_id={bad}"))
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

            // 2. Legitimate customer starts `POST /checkout` -> `cs_live_minted_session_000000000001` is recorded as minted!
            let checkout_resp = client
                .post(format!("http://{site_addr}/checkout"))
                .send()
                .await
                .unwrap();
            assert_eq!(checkout_resp.status(), reqwest::StatusCode::SEE_OTHER);
            let checkout_loc = checkout_resp
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(checkout_loc.contains("cs_live_minted_session_000000000001"));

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
            assert!(saw_429, "un-minted flood must trigger HTTP 429 rate limiting");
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
            assert_eq!(queued_line["email"], "minted@example.com");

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
            assert_eq!(
                r_503_api.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE
            );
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

        #[tokio::test]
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
            let client = reqwest::Client::builder()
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
            assert_eq!(slash_resp.headers().get("referrer-policy").unwrap(), "no-referrer");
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
            assert_eq!(head_resp.headers().get("referrer-policy").unwrap(), "no-referrer");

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
            assert_eq!(revealed_resp.headers().get("referrer-policy").unwrap(), "no-referrer");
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
            assert!(
                env_dl_text
                    .contains("export AWS_SECRET_ACCESS_KEY='RECOVERED_SEPA_SECRET_KEY_VALUE_01234567'")
            );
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
                    .get(format!("http://{site_addr}/api/order-status?session_id=cs_sepa_11"))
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
                .get(format!("http://{site_addr}/welcome?session_id=cs_tomb_hist_1"))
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
        async fn admin_auth_config_and_startup_validation_enforce_token_local_url_and_no_downgrade() {
            // 1. Valid production configuration passes cleanly
            let valid_stripe = StripeConfig {
                secret_key: Some("sk_live_prod_secret_123".into()),
                webhook_secret: Some("whsec_prod_secret_123".into()),
                site_url: "https://s3nomi.com".into(),
                api_base: "https://api.stripe.com".into(),
                price_id: None,
                topup_price_id: None,
                orders_path: "data/orders.jsonl".into(),
            };
            let valid_admin = AdminAuthConfig::from_env_with(|k| match k {
                "S3NOMI_ADMIN_TOKEN" => Ok(Some(Zeroizing::new("  live_admin_bearer_tok_123  ".into()))),
                "S3NOMI_BIND" => Ok(Some(Zeroizing::new("0.0.0.0:9080".into()))),
                _ => Ok(None),
            });
            assert_eq!(valid_admin.admin_url, "http://127.0.0.1:9080");
            assert!(valid_admin.can_talk_to_local_admin());
            let ok_report = evaluate_startup_config(
                &Env::PROD,
                &valid_stripe,
                &valid_admin,
                Some("false"),
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
            );
            assert!(ok_report.effective_production);
            assert!(ok_report.problems.is_empty(), "got: {:?}", ok_report.problems);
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
                None,
                orders::resolve_secret_key_ttl_from_env_result(Ok(Some("0"))),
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
                "S3NOMI_METRICS_TOKEN" => Ok(Some(Zeroizing::new("metrics_tok_fallback_99".into()))),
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
                "S3NOMI_ADMIN_TOKEN" => Err("S3NOMI_ADMIN_TOKEN contains invalid non-UTF-8 bytes".into()),
                "S3NOMI_METRICS_TOKEN" => Ok(Some(Zeroizing::new("metrics_tok_should_not_be_used".into()))),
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
                None,
                orders::resolve_secret_key_ttl_from_env_result(Ok(None)),
            );
            assert!(live_in_dev.effective_production);
            assert!(
                live_in_dev
                    .problems
                    .iter()
                    .any(|p| p.contains("LEPTOS_ENV must be set to PROD"))
            );

            let tmp_dir = std::env::temp_dir()
                .join(format!("s3nomi_site_1_18_wh_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
            let mut st_staging =
                make_test_state(&orders_path, "http://127.0.0.1:9", Some("tok_ok")).await;
            st_staging.stripe.secret_key = Some("sk_live_prod_123".into());
            st_staging.stripe.webhook_secret =
                Some(stripe::INSECURE_STAGING_WEBHOOK_SECRET.into());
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
            assert_eq!(std::fs::read_to_string(&orders_path).unwrap().lines().count(), 0);
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }

        #[tokio::test]
        async fn end_to_end_webhook_dispute_hydration_secret_revocation_and_topup_customer_binding()
         {
            let tmp_dir = std::env::temp_dir().join(format!(
                "s3nomi_site_1_6_e2e_{}",
                std::process::id()
            ));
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
            st.stripe.secret_key = Some("sk_test_1_6_key".into());
            st.stripe.api_base = format!("http://{stripe_addr}");

            let router = build_app_router(st.clone());
            let site_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site_addr = site_listener.local_addr().unwrap();
            let site_srv = tokio::spawn(async move {
                let _ = axum::serve(site_listener, router).await;
            });

            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();

            // A. `POST /checkout/topup` binds `customer=cus_existing_sub_1` from `validate_key` without `customer_creation=always`!
            let topup_resp = client
                .post(format!("http://{site_addr}/checkout/topup"))
                .body("access_key_id=AKIA1234567890ABCDEF")
                .send()
                .await
                .unwrap();
            assert_eq!(topup_resp.status(), reqwest::StatusCode::SEE_OTHER);
            assert_eq!(
                topup_resp.headers().get("location").unwrap(),
                "https://checkout.stripe.com/c/pay/cs_test_topup_bound_1234567890"
            );
            {
                let posted = captured_checkout_body.lock().unwrap().clone();
                assert!(posted.contains("customer=cus_existing_sub_1"));
                assert!(!posted.contains("customer_creation"));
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
                        "amount": 8900,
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
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    server::run().await;
}

#[cfg(not(feature = "ssr"))]
fn main() {}
