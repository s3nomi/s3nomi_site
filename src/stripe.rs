//! Stripe integration: Checkout Session creation, webhook signature verification,
//! and checkout/renewal event normalization.
//! Uses Stripe's REST API directly with bounded HTTP timeouts so the dependency surface stays small.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::app::{MONTHLY_QUOTA_GB, PRICE_USD, QUOTA_GB, TOPUP_PRICE_USD, TOPUP_QUOTA_GB};

const STRIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STRIPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_STRIPE_API_BASE: &str = "https://api.stripe.com";

/// Publicly-known Void VM staging webhook secret seeded by `../s3nomi/deploy.sh`;
/// MUST NEVER be accepted in production (`LEPTOS_ENV=PROD` or live Stripe key).
pub const INSECURE_STAGING_WEBHOOK_SECRET: &str =
    "whsec_staging_void_vm_secret_key_0123456789";

const INVALID_UTF8_SENTINEL: &str = "\0<invalid-non-utf8>";

/// Negative-cache TTL (5 minutes) for `cs_*` IDs that Stripe explicitly reports as HTTP `404 Not Found`.
pub const NEGATIVE_NONEXISTENT_TTL: Duration = Duration::from_secs(300);
/// Short negative-cache TTL (5 seconds) for `cs_*` sessions that are still `"open"` or foreign,
/// preventing tight-loop polling amplification without delaying legitimate checkout completion.
pub const NEGATIVE_UNPAID_OR_FOREIGN_TTL: Duration = Duration::from_secs(5);

const MAX_MINTED_SESSIONS: usize = 16_384;
const MINTED_SESSION_TTL: Duration = Duration::from_secs(48 * 60 * 60);
const MAX_NEGATIVE_CACHE_ENTRIES: usize = 16_384;
const MAX_IP_BUCKETS: usize = 8_192;
const IP_BUCKET_IDLE_TTL: Duration = Duration::from_secs(600);

fn http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(STRIPE_CONNECT_TIMEOUT)
                .timeout(STRIPE_REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("cannot initialize Stripe HTTP client: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[derive(Clone)]
pub struct StripeConfig {
    pub secret_key: Option<String>,
    pub webhook_secret: Option<String>,
    pub site_url: String,
    /// Base URL for Stripe's REST API (`https://api.stripe.com` in production; overridable in tests).
    pub api_base: String,
    /// Optional pre-created Stripe Price id for the annual plan; otherwise inline price_data is used.
    pub price_id: Option<String>,
    /// Optional pre-created Stripe Price id for the 10 GB top-up; otherwise inline price_data is used.
    pub topup_price_id: Option<String>,
    pub orders_path: String,
}

fn trim_origin_trailing_slashes(s: &str) -> String {
    if let Some((scheme, rest)) = s.split_once("://")
        && (rest.is_empty() || rest.chars().all(|c| c == '/'))
    {
        return format!("{scheme}://");
    }
    s.trim_end_matches('/').to_string()
}

fn is_visible_ascii_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn is_placeholder_token_body(body: &str) -> bool {
    body.is_empty()
        || body.chars().all(|c| c == '.')
        || body.contains("...")
        || body.starts_with('<')
        || body.starts_with('[')
        || body.eq_ignore_ascii_case("changeme")
        || body.eq_ignore_ascii_case("replace_me")
        || body.eq_ignore_ascii_case("your_key_here")
}

/// Validates that `raw` is a clean `http://` or `https://` origin base URL (with non-empty host,
/// valid optional non-zero `u16` port, and no userinfo `@`, path suffix, query `?`, or fragment `#`).
/// Returns the parsed lowercase host string on success.
pub(crate) fn validate_origin_base_url(raw: &str, var_name: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "{var_name} must not contain whitespace or control characters"
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(format!("{var_name} must start with http:// or https://"));
    };
    if scheme != "http" && scheme != "https" {
        return Err(format!("{var_name} must start with http:// or https://"));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "{var_name} must not contain query parameters or fragments"
        ));
    }
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path_rest.trim_matches('/').is_empty() {
        return Err(format!(
            "{var_name} must be a base origin without a path suffix"
        ));
    }
    if authority.is_empty() {
        return Err(format!("{var_name} is missing a host"));
    }
    if authority.contains('@') {
        return Err(format!("{var_name} must not contain userinfo (@)"));
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((v6_str, rem)) = after_bracket.split_once(']') else {
            return Err(format!("{var_name} has an unclosed IPv6 bracket"));
        };
        if v6_str.is_empty() || v6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("{var_name} contains an invalid IPv6 literal"));
        }
        if !rem.is_empty() {
            let Some(port_str) = rem.strip_prefix(':') else {
                return Err(format!("{var_name} has an invalid port suffix"));
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("{var_name} has an invalid port"))?;
            if port == 0 {
                return Err(format!("{var_name} port must be non-zero"));
            }
        }
        return Ok(format!("[{}]", v6_str.to_ascii_lowercase()));
    }
    let colons = authority.bytes().filter(|&b| b == b':').count();
    let host_part = if colons == 0 {
        authority
    } else if colons == 1 {
        let (h, p) = authority.split_once(':').unwrap();
        if h.is_empty() {
            return Err(format!("{var_name} is missing a host"));
        }
        let port: u16 = p
            .parse()
            .map_err(|_| format!("{var_name} has an invalid port"))?;
        if port == 0 {
            return Err(format!("{var_name} port must be non-zero"));
        }
        h
    } else {
        return Err(format!(
            "{var_name} contains an unbracketed IPv6 address; wrap IPv6 literal in [...]"
        ));
    };
    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(host_part.to_ascii_lowercase());
    }
    let host_lc = host_part.to_ascii_lowercase();
    if host_lc.len() > 253
        || host_lc.starts_with('.')
        || host_lc.ends_with('.')
        || !host_lc.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || host_lc
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("{var_name} contains an invalid host '{host_part}'"));
    }
    Ok(host_lc)
}

fn site_url_points_to_local_or_private(site_url: &str) -> bool {
    let lower = site_url.to_ascii_lowercase();
    if lower.contains("127.0.0.1") || lower.contains("localhost") {
        return true;
    }
    let Ok(host) = validate_origin_base_url(site_url, "SITE_URL") else {
        return false;
    };
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || !host.contains('.')
    {
        return true;
    }
    if let Some(v6_str) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = v6_str.parse::<std::net::Ipv6Addr>()
    {
        return v6.is_loopback()
            || v6.is_unspecified()
            || (v6.segments()[0] & 0xfe00) == 0xfc00
            || v6.to_ipv4_mapped().is_some_and(|v4| {
                v4.is_loopback() || v4.is_private() || v4.is_unspecified() || v4.is_link_local()
            });
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback() || v4.is_private() || v4.is_unspecified() || v4.is_link_local();
    }
    false
}

impl StripeConfig {
    pub fn from_env() -> Self {
        Self::from_env_with(crate::orders::read_utf8_env_zeroizing)
    }

    pub fn from_env_with<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<zeroize::Zeroizing<String>>, String>,
    {
        let mut get = |k: &str| -> Option<String> {
            match lookup(k) {
                Err(_) => Some(INVALID_UTF8_SENTINEL.to_string()),
                Ok(None) => None,
                Ok(Some(v)) => {
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                }
            }
        };
        Self {
            secret_key: get("STRIPE_SECRET_KEY"),
            webhook_secret: get("STRIPE_WEBHOOK_SECRET"),
            site_url: get("SITE_URL")
                .map(|s| trim_origin_trailing_slashes(&s))
                .unwrap_or_else(|| "http://127.0.0.1:3000".into()),
            api_base: get("STRIPE_API_BASE")
                .map(|s| trim_origin_trailing_slashes(&s))
                .unwrap_or_else(|| DEFAULT_STRIPE_API_BASE.into()),
            price_id: get("STRIPE_PRICE_ID"),
            topup_price_id: get("STRIPE_TOPUP_PRICE_ID"),
            orders_path: get("ORDERS_FILE").unwrap_or_else(|| "data/orders.jsonl".into()),
        }
    }

    pub fn is_live_key(&self) -> bool {
        self.secret_key.as_deref().is_some_and(|k| {
            let trimmed = k.trim();
            is_visible_ascii_token(trimmed)
                && (trimmed.starts_with("sk_live_") || trimmed.starts_with("rk_live_"))
        })
    }

    pub fn is_test_key(&self) -> bool {
        self.secret_key.as_deref().is_some_and(|k| {
            let trimmed = k.trim();
            is_visible_ascii_token(trimmed)
                && (trimmed.starts_with("sk_test_") || trimmed.starts_with("rk_test_"))
        })
    }
}

impl StripeConfig {
    /// Checks the configuration. In `strict` (production) mode every problem is
    /// an error so the server refuses to boot; otherwise problems are returned
    /// as warnings for the caller to log.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        match self.secret_key.as_deref() {
            None => problems.push("STRIPE_SECRET_KEY is not set".into()),
            Some(k) if k == INVALID_UTF8_SENTINEL => {
                problems.push("STRIPE_SECRET_KEY contains invalid non-UTF-8 bytes".into())
            }
            Some(k) if !is_visible_ascii_token(k) => problems.push(
                "STRIPE_SECRET_KEY must contain only visible ASCII characters without whitespace"
                    .into(),
            ),
            Some(k) if !(k.starts_with("sk_") || k.starts_with("rk_")) => {
                problems.push("STRIPE_SECRET_KEY must start with sk_ or rk_".into())
            }
            Some(k) => {
                let body = k
                    .strip_prefix("sk_live_")
                    .or_else(|| k.strip_prefix("rk_live_"))
                    .or_else(|| k.strip_prefix("sk_test_"))
                    .or_else(|| k.strip_prefix("rk_test_"))
                    .or_else(|| k.strip_prefix("sk_"))
                    .or_else(|| k.strip_prefix("rk_"))
                    .unwrap_or("");
                if is_placeholder_token_body(body) {
                    problems.push(
                        "STRIPE_SECRET_KEY is incomplete or uses a placeholder value".into(),
                    );
                }
            }
        }
        match self.webhook_secret.as_deref() {
            None => problems.push("STRIPE_WEBHOOK_SECRET is not set".into()),
            Some(k) if k == INVALID_UTF8_SENTINEL => {
                problems.push("STRIPE_WEBHOOK_SECRET contains invalid non-UTF-8 bytes".into())
            }
            Some(k) if !is_visible_ascii_token(k) => problems.push(
                "STRIPE_WEBHOOK_SECRET must contain only visible ASCII characters without whitespace"
                    .into(),
            ),
            Some(k) if !k.starts_with("whsec_") => {
                problems.push("STRIPE_WEBHOOK_SECRET must start with whsec_".into())
            }
            Some(k) => {
                let body = k.strip_prefix("whsec_").unwrap_or("");
                if is_placeholder_token_body(body) {
                    problems.push(
                        "STRIPE_WEBHOOK_SECRET is incomplete or uses a placeholder value".into(),
                    );
                }
            }
        }
        if let Some(id) = self.price_id.as_deref() {
            if id == INVALID_UTF8_SENTINEL {
                problems.push("STRIPE_PRICE_ID contains invalid non-UTF-8 bytes".into());
            } else if !is_visible_ascii_token(id) {
                problems.push(
                    "STRIPE_PRICE_ID must contain only visible ASCII characters without whitespace"
                        .into(),
                );
            } else if !id.starts_with("price_") {
                problems.push("STRIPE_PRICE_ID must start with price_".into());
            } else if is_placeholder_token_body(id.strip_prefix("price_").unwrap_or("")) {
                problems
                    .push("STRIPE_PRICE_ID is incomplete or uses a placeholder value".into());
            }
        }
        if let Some(id) = self.topup_price_id.as_deref() {
            if id == INVALID_UTF8_SENTINEL {
                problems.push("STRIPE_TOPUP_PRICE_ID contains invalid non-UTF-8 bytes".into());
            } else if !is_visible_ascii_token(id) {
                problems.push(
                    "STRIPE_TOPUP_PRICE_ID must contain only visible ASCII characters without whitespace"
                        .into(),
                );
            } else if !id.starts_with("price_") {
                problems.push("STRIPE_TOPUP_PRICE_ID must start with price_".into());
            } else if is_placeholder_token_body(id.strip_prefix("price_").unwrap_or("")) {
                problems.push(
                    "STRIPE_TOPUP_PRICE_ID is incomplete or uses a placeholder value".into(),
                );
            }
        }
        if self.site_url == INVALID_UTF8_SENTINEL {
            problems.push("SITE_URL contains invalid non-UTF-8 bytes".into());
        } else if !(self.site_url.starts_with("http://") || self.site_url.starts_with("https://"))
        {
            problems.push("SITE_URL must start with http:// or https://".into());
        } else if let Err(e) = validate_origin_base_url(&self.site_url, "SITE_URL") {
            problems.push(e);
        }
        if self.api_base == INVALID_UTF8_SENTINEL {
            problems.push("STRIPE_API_BASE contains invalid non-UTF-8 bytes".into());
        } else if !(self.api_base.starts_with("http://") || self.api_base.starts_with("https://"))
        {
            problems.push("STRIPE_API_BASE must start with http:// or https://".into());
        } else if let Err(e) = validate_origin_base_url(&self.api_base, "STRIPE_API_BASE") {
            problems.push(e);
        }
        if self.orders_path == INVALID_UTF8_SENTINEL {
            problems.push("ORDERS_FILE contains invalid non-UTF-8 bytes".into());
        } else if self.orders_path.trim().is_empty() || self.orders_path.contains('\0') {
            problems.push("ORDERS_FILE must be a non-empty file path".into());
        }
        problems
    }

    /// Extra checks that only make sense in production.
    pub fn validate_production(&self) -> Vec<String> {
        let mut problems = self.validate();
        if !self.site_url.starts_with("https://") {
            problems.push("SITE_URL must be https:// in production".into());
        }
        if site_url_points_to_local_or_private(&self.site_url) {
            problems.push("SITE_URL points at localhost or a non-public address in production".into());
        }
        if self.api_base.trim_end_matches('/') != DEFAULT_STRIPE_API_BASE {
            problems.push("STRIPE_API_BASE must be https://api.stripe.com in production".into());
        }
        if let Some(k) = self.secret_key.as_deref()
            && k != INVALID_UTF8_SENTINEL
        {
            if k.starts_with("sk_test_") || k.starts_with("rk_test_") {
                problems.push("STRIPE_SECRET_KEY is a test-mode key in production".into());
            } else if !(k.starts_with("sk_live_") || k.starts_with("rk_live_")) {
                problems.push(
                    "STRIPE_SECRET_KEY must start with sk_live_ or rk_live_ in production".into(),
                );
            }
        }
        if self.webhook_secret.as_deref() == Some(INSECURE_STAGING_WEBHOOK_SECRET) {
            problems.push(
                "STRIPE_WEBHOOK_SECRET uses the hardcoded staging secret in production".into(),
            );
        }
        problems
    }
}

/// Validates that `id` is a syntactically well-formed Checkout Session identifier (`cs_` prefix,
/// length `4..=128`, ASCII `[A-Za-z0-9_-]`). Rejects `evt_*` and `in_*` references so non-secret
/// event/invoice IDs can never be used as bearer capability tokens on `/welcome` or `/api/order-status`.
pub fn is_valid_checkout_session_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.len() >= 4
        && trimmed.len() <= 128
        && trimmed.starts_with("cs_")
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Validates that `session_id` is eligible for an outbound `GET /v1/checkout/sessions/{id}` call to Stripe:
/// requires `cs_live_` or `cs_test_` prefix, total length `20..=128`, ASCII `[A-Za-z0-9_-]`, and
/// live/test prefix alignment with `cfg.secret_key`.
pub fn is_valid_stripe_checkout_session_id(cfg: &StripeConfig, session_id: &str) -> bool {
    let sid = session_id.trim();
    if sid.len() < 20
        || sid.len() > 128
        || !sid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return false;
    }
    let is_live_sid = sid.starts_with("cs_live_");
    let is_test_sid = sid.starts_with("cs_test_");
    if !is_live_sid && !is_test_sid {
        return false;
    }
    if cfg.is_live_key() && !is_live_sid {
        return false;
    }
    if cfg.is_test_key() && !is_test_sid {
        return false;
    }
    true
}

/// Canonical per-client rate-limit key injected by Axum middleware (IPv4 or `/64`-masked IPv6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRateKey(pub String);

/// Normalizes an `IpAddr` into a rate-limiting bucket key, collapsing IPv4-mapped IPv6 addresses
/// and masking global IPv6 addresses to `/64` so attackers cannot rotate interface IDs within a `/64`.
pub fn normalize_rate_limit_ip(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                "::1".to_string()
            } else {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        }
    }
}

/// Extracts a spoof-resistant client rate-limit key: `X-Real-IP` / `X-Forwarded-For` are trusted
/// **only** when the TCP peer is loopback (e.g. local Caddy reverse proxy with `trusted_proxies_strict`)
/// or absent in unit tests. Direct non-loopback peers always use their socket IP.
pub fn extract_client_rate_key(headers: &HeaderMap, peer_addr: Option<SocketAddr>) -> String {
    if let Some(peer) = peer_addr
        && !peer.ip().is_loopback()
    {
        return normalize_rate_limit_ip(peer.ip());
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return normalize_rate_limit_ip(real_ip);
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = xff
            .rsplit(',')
            .find_map(|part| part.trim().parse::<IpAddr>().ok())
    {
        return normalize_rate_limit_ip(ip);
    }
    peer_addr
        .map(|a| normalize_rate_limit_ip(a.ip()))
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Configurable token-bucket rate limits for outbound `GET /v1/checkout/sessions/{id}` fallback calls.
#[derive(Clone, Copy, Debug)]
pub struct StripeLookupRateLimits {
    pub per_ip_burst: f64,
    pub per_ip_refill_per_sec: f64,
    pub minted_burst: f64,
    pub minted_refill_per_sec: f64,
    pub unminted_burst: f64,
    pub unminted_refill_per_sec: f64,
}

impl Default for StripeLookupRateLimits {
    fn default() -> Self {
        Self {
            per_ip_burst: 6.0,
            per_ip_refill_per_sec: 0.5,
            minted_burst: 25.0,
            minted_refill_per_sec: 15.0,
            // Hard-caps unknown/un-minted session guesses globally to <= 2% of Stripe's 100 req/s live limit!
            unminted_burst: 5.0,
            unminted_refill_per_sec: 2.0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
        }
    }

    fn refill(&mut self, burst: f64, refill_per_sec: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * refill_per_sec).min(burst);
            self.last_refill = now;
        }
    }

    fn retry_after_secs(&self, refill_per_sec: f64) -> u64 {
        if self.tokens >= 1.0 {
            return 0;
        }
        if refill_per_sec <= 0.0 {
            return 60;
        }
        ((1.0 - self.tokens) / refill_per_sec).ceil().max(1.0) as u64
    }
}

/// Decision returned by `StripeLookupGuard` before making an outbound Stripe session lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripeLookupGate {
    Allow { is_minted: bool },
    CachedNotFound,
    RateLimited { retry_after_secs: u64 },
}

struct StripeLookupGuardInner {
    limits: StripeLookupRateLimits,
    minted_sessions: HashMap<String, Instant>,
    negative_cache: HashMap<String, Instant>,
    per_ip_buckets: HashMap<String, TokenBucket>,
    minted_global: TokenBucket,
    unminted_global: TokenBucket,
}

/// Bounded in-memory guard protecting Stripe's account rate limit (`100 req/s`) from unauthenticated
/// `GET /api/order-status` and `/welcome` amplification:
/// 1. Tracks locally-minted `cs_*` IDs from `POST /checkout` & `POST /checkout/topup` in a bounded TTL map,
/// 2. Caches `404` (`300s`) and `"open"`/foreign (`5s`) negative lookups in a bounded TTL map,
/// 3. Enforces per-IP token buckets plus isolated global buckets for minted vs un-minted sessions so a
///    distributed botnet probing random `cs_live_*` IDs can never starve legitimate checkouts.
#[derive(Clone)]
pub struct StripeLookupGuard {
    inner: Arc<Mutex<StripeLookupGuardInner>>,
}

impl Default for StripeLookupGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StripeLookupGuard {
    pub fn new() -> Self {
        Self::with_limits(StripeLookupRateLimits::default())
    }

    pub fn with_limits(limits: StripeLookupRateLimits) -> Self {
        let now = Instant::now();
        Self {
            inner: Arc::new(Mutex::new(StripeLookupGuardInner {
                limits,
                minted_sessions: HashMap::new(),
                negative_cache: HashMap::new(),
                per_ip_buckets: HashMap::new(),
                minted_global: TokenBucket::new(limits.minted_burst, now),
                unminted_global: TokenBucket::new(limits.unminted_burst, now),
            })),
        }
    }

    pub fn record_minted_session(&self, session_id: &str) {
        let sid = session_id.trim();
        if sid.is_empty() || sid.len() > 128 {
            return;
        }
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.negative_cache.remove(sid);
        if g.minted_sessions.len() >= MAX_MINTED_SESSIONS && !g.minted_sessions.contains_key(sid) {
            g.minted_sessions.retain(|_, exp| *exp > now);
            if g.minted_sessions.len() >= MAX_MINTED_SESSIONS
                && let Some(oldest_key) = g
                    .minted_sessions
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
            {
                g.minted_sessions.remove(&oldest_key);
            }
        }
        g.minted_sessions
            .insert(sid.to_owned(), now + MINTED_SESSION_TTL);
    }

    pub fn is_minted_session(&self, session_id: &str) -> bool {
        let sid = session_id.trim();
        let now = Instant::now();
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.minted_sessions.get(sid).is_some_and(|&exp| exp > now)
    }

    pub fn record_negative_lookup(&self, session_id: &str, ttl: Duration) {
        let sid = session_id.trim();
        if sid.is_empty() || sid.len() > 128 || ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.negative_cache.len() >= MAX_NEGATIVE_CACHE_ENTRIES
            && !g.negative_cache.contains_key(sid)
        {
            g.negative_cache.retain(|_, exp| *exp > now);
            if g.negative_cache.len() >= MAX_NEGATIVE_CACHE_ENTRIES
                && let Some(oldest_key) = g
                    .negative_cache
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
            {
                g.negative_cache.remove(&oldest_key);
            }
        }
        g.negative_cache.insert(sid.to_owned(), now + ttl);
    }

    pub fn clear_session(&self, session_id: &str) {
        let sid = session_id.trim();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.negative_cache.remove(sid);
        g.minted_sessions.remove(sid);
    }

    pub fn check_before_stripe_lookup(
        &self,
        session_id: &str,
        client_key: Option<&str>,
    ) -> StripeLookupGate {
        let sid = session_id.trim();
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(&exp) = g.negative_cache.get(sid) {
            if exp > now {
                return StripeLookupGate::CachedNotFound;
            }
            g.negative_cache.remove(sid);
        }

        let is_minted = match g.minted_sessions.get(sid).copied() {
            Some(exp) if exp > now => true,
            Some(_) => {
                g.minted_sessions.remove(sid);
                false
            }
            None => false,
        };

        let limits = g.limits;
        let ip_key = client_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("global");

        if g.per_ip_buckets.len() >= MAX_IP_BUCKETS && !g.per_ip_buckets.contains_key(ip_key) {
            g.per_ip_buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill) < IP_BUCKET_IDLE_TTL);
            if g.per_ip_buckets.len() >= MAX_IP_BUCKETS
                && let Some(oldest_ip) = g
                    .per_ip_buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| k.clone())
            {
                g.per_ip_buckets.remove(&oldest_ip);
            }
        }

        let ip_retry = {
            let ip_b = g
                .per_ip_buckets
                .entry(ip_key.to_owned())
                .or_insert_with(|| TokenBucket::new(limits.per_ip_burst, now));
            ip_b.refill(limits.per_ip_burst, limits.per_ip_refill_per_sec, now);
            ip_b.retry_after_secs(limits.per_ip_refill_per_sec)
        };

        let global_retry = if is_minted {
            g.minted_global
                .refill(limits.minted_burst, limits.minted_refill_per_sec, now);
            g.minted_global
                .retry_after_secs(limits.minted_refill_per_sec)
        } else {
            g.unminted_global
                .refill(limits.unminted_burst, limits.unminted_refill_per_sec, now);
            g.unminted_global
                .retry_after_secs(limits.unminted_refill_per_sec)
        };

        if ip_retry > 0 || global_retry > 0 {
            return StripeLookupGate::RateLimited {
                retry_after_secs: ip_retry.max(global_retry).max(1),
            };
        }

        if let Some(ip_b) = g.per_ip_buckets.get_mut(ip_key) {
            ip_b.tokens -= 1.0;
        }
        if is_minted {
            g.minted_global.tokens -= 1.0;
        } else {
            g.unminted_global.tokens -= 1.0;
        }
        StripeLookupGate::Allow { is_minted }
    }
}

/// Creates a subscription Checkout Session ($89/year for 8.4 GB/month, 100 GB/year) and returns its hosted URL.
pub async fn create_checkout_session(cfg: &StripeConfig) -> Result<String, String> {
    create_checkout_session_tracked(cfg, None).await
}

/// Creates a subscription Checkout Session and registers its minted `cs_*` ID in `guard`.
pub async fn create_checkout_session_tracked(
    cfg: &StripeConfig,
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    let key = cfg.secret_key.as_ref().ok_or("STRIPE_SECRET_KEY not set")?;

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "subscription".into()),
        (
            "success_url".into(),
            format!("{}/welcome?session_id={{CHECKOUT_SESSION_ID}}", cfg.site_url),
        ),
        ("cancel_url".into(), format!("{}/pricing", cfg.site_url)),
        ("allow_promotion_codes".into(), "true".into()),
        (
            "custom_text[submit][message]".into(),
            format!(
                "By subscribing you agree to the Terms ({0}/terms) and Privacy Policy ({0}/privacy). \
                 Data is encrypted client-side; we cannot recover lost keys.",
                cfg.site_url
            ),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[quota_gb]".into(), QUOTA_GB.to_string()),
        ("metadata[monthly_quota_gb]".into(), MONTHLY_QUOTA_GB.into()),
        ("subscription_data[metadata][order_type]".into(), "subscription".into()),
        ("subscription_data[metadata][quota_gb]".into(), QUOTA_GB.to_string()),
        ("subscription_data[metadata][monthly_quota_gb]".into(), MONTHLY_QUOTA_GB.into()),
    ];
    match &cfg.price_id {
        Some(id) => {
            form.push(("line_items[0][price]".into(), id.clone()));
            form.push(("metadata[price_id]".into(), id.clone()));
        }
        None => {
            let p = "line_items[0][price_data]";
            form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (format!("{p}[unit_amount]"), (PRICE_USD * 100).to_string()),
                (format!("{p}[recurring][interval]"), "year".into()),
                (
                    format!("{p}[product_data][name]"),
                    format!("S3nomi {QUOTA_GB} GB annual ({MONTHLY_QUOTA_GB} GB/month)"),
                ),
                (
                    format!("{p}[product_data][description]"),
                    "S3-compatible private storage (8.4 GB/mo, 100 GB/yr); funds formally verified seL4 node development".into(),
                ),
            ]);
        }
    }

    send_checkout_form(cfg, key, &form, guard).await
}

/// Validates that `access_key_id` is a well-formed S3nomi Access Key ID (`AKIA` followed by 12..=32 ASCII alphanumeric characters).
pub fn is_valid_access_key_id(access_key_id: &str) -> bool {
    let trimmed = access_key_id.trim();
    trimmed.len() >= 16
        && trimmed.len() <= 36
        && trimmed.starts_with("AKIA")
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Creates a one-time top-up Checkout Session ($10 for 10 GB) associated with `access_key_id` and returns its hosted URL.
pub async fn create_topup_checkout_session(
    cfg: &StripeConfig,
    access_key_id: &str,
) -> Result<String, String> {
    create_topup_checkout_session_tracked(cfg, access_key_id, None).await
}

/// Creates a one-time top-up Checkout Session and registers its minted `cs_*` ID in `guard`.
pub async fn create_topup_checkout_session_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    let ak = access_key_id.trim();
    if !is_valid_access_key_id(ak) {
        return Err("invalid access_key_id: must start with AKIA and contain 16..=36 alphanumeric characters".into());
    }
    let key = cfg.secret_key.as_ref().ok_or("STRIPE_SECRET_KEY not set")?;

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("customer_creation".into(), "always".into()),
        ("client_reference_id".into(), ak.to_string()),
        (
            "success_url".into(),
            format!("{}/welcome?session_id={{CHECKOUT_SESSION_ID}}", cfg.site_url),
        ),
        ("cancel_url".into(), format!("{}/pricing", cfg.site_url)),
        ("allow_promotion_codes".into(), "true".into()),
        (
            "custom_text[submit][message]".into(),
            format!(
                "Applies {TOPUP_QUOTA_GB} GB directly to S3 Access Key {ak} (current month's allowance + annual cap, \
                 carrying over until exhausted or the end of your annual term). Subject to the Terms ({0}/terms) and Privacy Policy ({0}/privacy).",
                cfg.site_url
            ),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[order_type]".into(), "topup".into()),
        ("metadata[access_key_id]".into(), ak.to_string()),
        ("metadata[quota_gb]".into(), TOPUP_QUOTA_GB.to_string()),
    ];
    match &cfg.topup_price_id {
        Some(id) => {
            form.push(("line_items[0][price]".into(), id.clone()));
            form.push(("metadata[price_id]".into(), id.clone()));
        }
        None => {
            let p = "line_items[0][price_data]";
            form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (format!("{p}[unit_amount]"), (TOPUP_PRICE_USD * 100).to_string()),
                (
                    format!("{p}[product_data][name]"),
                    format!("S3nomi {TOPUP_QUOTA_GB} GB top-up ({ak})"),
                ),
                (
                    format!("{p}[product_data][description]"),
                    format!("{TOPUP_QUOTA_GB} GB storage quota top-up for S3 Access Key {ak}"),
                ),
            ]);
        }
    }

    send_checkout_form(cfg, key, &form, guard).await
}

/// Outcome of inspecting a Checkout Session via Stripe's REST API.
#[derive(Debug, Clone)]
pub enum CheckoutSessionLookup {
    /// Verified S3nomi session is paid (`"paid"` or `"no_payment_required"`, e.g. 100% promo code) and ready to provision.
    Paid(serde_json::Value),
    /// Verified S3nomi checkout completed (`status == "complete"`), but asynchronous bank/SEPA/ACH settlement is still `"unpaid"`.
    AwaitingAsyncPayment(serde_json::Value),
    /// Verified S3nomi checkout expired without payment (`status == "expired"`).
    Expired,
    /// Session ID returned HTTP `404 Not Found` from Stripe.
    NonExistent,
    /// Session is still `"open"`, belongs to a non-S3nomi product, has ineligible ID prefix, or `STRIPE_SECRET_KEY` is unconfigured.
    NotFound,
}

/// Fetches a Checkout Session by `session_id` from Stripe's REST API when `STRIPE_SECRET_KEY` is configured:
/// - Requires strict `cs_live_` / `cs_test_` prefix & length (`20..=128`) aligned with `STRIPE_SECRET_KEY`,
/// - Verifies that the returned Checkout Session belongs to `s3nomi_site` (`metadata.order_type`, `mode`, `price_id`, `success_url`, `livemode`),
/// - Returns `Ok(NonExistent)` **only** on HTTP `404` and propagates `401`/`403`/`429`/`5xx` as `Err(...)` so transient Stripe errors are never treated or cached as `NotFound`.
pub async fn fetch_checkout_session_status(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<CheckoutSessionLookup, String> {
    let sid = session_id.trim();
    if !is_valid_stripe_checkout_session_id(cfg, sid) {
        return Ok(CheckoutSessionLookup::NotFound);
    }
    let Some(key) = cfg.secret_key.as_deref().map(str::trim) else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let url = format!(
        "{}/v1/checkout/sessions/{sid}",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| format!("stripe session fetch failed: {e}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(CheckoutSessionLookup::NonExistent);
    }
    if !status.is_success() {
        return Err(format!("stripe session fetch returned HTTP {status}"));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("bad stripe session response: {e}"))?;
    classify_checkout_session_json_with_cfg(body, Some(cfg))
}

#[cfg(test)]
pub(crate) fn classify_checkout_session_json(
    body: serde_json::Value,
) -> Result<CheckoutSessionLookup, String> {
    classify_checkout_session_json_with_cfg(body, None)
}

pub(crate) fn classify_checkout_session_json_with_cfg(
    body: serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> Result<CheckoutSessionLookup, String> {
    match classify_s3nomi_session_ownership(&body, cfg) {
        SessionOwnership::S3nomi(_) => {}
        SessionOwnership::Foreign => return Ok(CheckoutSessionLookup::NotFound),
        SessionOwnership::Invalid(reason) => {
            tracing::warn!("rejected invalid S3nomi Checkout Session response: {reason}");
            return Ok(CheckoutSessionLookup::NotFound);
        }
    }
    match body["payment_status"].as_str() {
        Some("paid") | Some("no_payment_required") => Ok(CheckoutSessionLookup::Paid(body)),
        Some("unpaid") if body["status"].as_str() == Some("complete") => {
            Ok(CheckoutSessionLookup::AwaitingAsyncPayment(body))
        }
        Some("unpaid") if body["status"].as_str() == Some("expired") => {
            Ok(CheckoutSessionLookup::Expired)
        }
        _ => Ok(CheckoutSessionLookup::NotFound),
    }
}

/// Fetches a Checkout Session by `session_id` from Stripe's REST API when `STRIPE_SECRET_KEY` is configured,
/// returning `Some(session_json)` only if it is a verified S3nomi session with `payment_status` `"paid"` or `"no_payment_required"`.
pub async fn fetch_paid_checkout_session(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<Option<serde_json::Value>, String> {
    match fetch_checkout_session_status(cfg, session_id).await? {
        CheckoutSessionLookup::Paid(body) => Ok(Some(body)),
        CheckoutSessionLookup::AwaitingAsyncPayment(_)
        | CheckoutSessionLookup::Expired
        | CheckoutSessionLookup::NonExistent
        | CheckoutSessionLookup::NotFound => Ok(None),
    }
}

async fn send_checkout_form(
    cfg: &StripeConfig,
    key: &str,
    form: &[(String, String)],
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    let key = key.trim();
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let endpoint = format!(
        "{}/v1/checkout/sessions",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .post(&endpoint)
        .bearer_auth(key)
        .form(form)
        .send()
        .await
        .map_err(|e| format!("stripe request failed: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("bad stripe response: {e}"))?;
    if !status.is_success() {
        return Err(format!("stripe error {status}: {}", body["error"]["message"]));
    }
    if let (Some(g), Some(sid)) = (guard, body["id"].as_str()) {
        g.record_minted_session(sid);
    }
    body["url"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "no url in session".into())
}

fn str_or_obj_id(v: &serde_json::Value) -> Option<&str> {
    v.as_str()
        .or_else(|| v.get("id").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn non_empty_field<'a>(
    candidates: &[&'a serde_json::Value],
    key: &str,
) -> Option<&'a serde_json::Value> {
    for obj in candidates {
        if let Some(val) = obj.get(key) {
            match val {
                serde_json::Value::Null => {}
                serde_json::Value::String(s) if s.trim().is_empty() => {}
                _ => return Some(val),
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionOwnership {
    /// Verified S3nomi Checkout Session (`"subscription"` or `"topup"`).
    S3nomi(&'static str),
    /// Checkout Session belonging to another product/site on the same Stripe account.
    Foreign,
    /// Claims to be an S3nomi session (or violates `livemode`), but fails structural/ownership checks.
    Invalid(&'static str),
}

pub(crate) fn classify_s3nomi_session_ownership(
    s: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> SessionOwnership {
    if let Some(obj) = s.get("object").and_then(serde_json::Value::as_str)
        && obj != "checkout.session"
    {
        return SessionOwnership::Invalid("object is not checkout.session");
    }
    if let (Some(c), Some(live)) = (cfg, s.get("livemode").and_then(serde_json::Value::as_bool)) {
        if c.is_live_key() && !live {
            return SessionOwnership::Invalid("test-mode checkout session rejected in live mode");
        }
        if c.is_test_key() && live {
            return SessionOwnership::Invalid("live-mode checkout session rejected in test mode");
        }
    }
    if let (Some(c), Some(su)) = (
        cfg,
        s["success_url"]
            .as_str()
            .map(str::trim)
            .filter(|u| !u.is_empty()),
    ) {
        let expected_prefix = format!("{}/welcome", c.site_url.trim_end_matches('/'));
        if !su.starts_with(&expected_prefix) {
            return SessionOwnership::Foreign;
        }
    }
    let Some(raw_order_type) = s["metadata"]["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return SessionOwnership::Foreign;
    };
    let order_type = if raw_order_type.eq_ignore_ascii_case("subscription") {
        "subscription"
    } else if raw_order_type.eq_ignore_ascii_case("topup") {
        "topup"
    } else {
        return if s.get("success_url").is_some() {
            SessionOwnership::Invalid("unsupported S3nomi metadata.order_type")
        } else {
            SessionOwnership::Foreign
        };
    };

    if let Some(mode) = s["mode"]
        .as_str()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        if order_type == "subscription" && mode != "subscription" {
            return SessionOwnership::Invalid(
                "subscription checkout session must have mode=subscription",
            );
        }
        if order_type == "topup" && mode != "payment" {
            return SessionOwnership::Invalid("topup checkout session must have mode=payment");
        }
    }

    if order_type == "topup" {
        let Some(ak) = s["metadata"]["access_key_id"]
            .as_str()
            .or_else(|| s["client_reference_id"].as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return SessionOwnership::Invalid("topup checkout session missing access_key_id");
        };
        if !is_valid_access_key_id(ak) {
            return SessionOwnership::Invalid("topup checkout session has invalid access_key_id");
        }
    }

    if let Some(c) = cfg {
        let session_price_id = s["metadata"]["price_id"].as_str().or_else(|| {
            s["line_items"]["data"]
                .get(0)
                .and_then(|li| str_or_obj_id(&li["price"]))
        });
        if order_type == "subscription"
            && let (Some(expected), Some(actual)) = (c.price_id.as_deref(), session_price_id)
            && expected != actual.trim()
        {
            return SessionOwnership::Invalid("subscription checkout session price_id mismatch");
        }
        if order_type == "topup"
            && let (Some(expected), Some(actual)) = (c.topup_price_id.as_deref(), session_price_id)
            && expected != actual.trim()
        {
            return SessionOwnership::Invalid("topup checkout session price_id mismatch");
        }
    }

    SessionOwnership::S3nomi(order_type)
}

/// Validates and normalizes a Stripe Checkout Session JSON object into a `pending_provisioning` order record,
/// using `evt_sync_{session_id}` as the synthetic event identifier.
pub fn normalize_checkout_session_record(
    s: &serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    let sid = str_or_obj_id(s)
        .filter(|id| is_valid_checkout_session_id(id))
        .ok_or("checkout session missing valid cs_ session_id")?;
    let evt_id = format!("evt_sync_{sid}");
    normalize_checkout_session_order_record_with_cfg(&evt_id, s, Some(sid), None)
}

/// Validates and normalizes a Stripe Checkout Session JSON object into a `pending_provisioning` order queue record
/// shared by both webhook ingestion and fallback Checkout Session resolution.
pub fn normalize_checkout_session_order_record_with_cfg(
    event_id: &str,
    s: &serde_json::Value,
    fallback_session_id: Option<&str>,
    cfg: Option<&StripeConfig>,
) -> Result<serde_json::Value, &'static str> {
    let order_type = match classify_s3nomi_session_ownership(s, cfg) {
        SessionOwnership::S3nomi(ot) => ot,
        SessionOwnership::Foreign => return Err("not an S3nomi checkout session"),
        SessionOwnership::Invalid(reason) => return Err(reason),
    };
    let session_id = str_or_obj_id(s)
        .or_else(|| fallback_session_id.map(str::trim).filter(|v| !v.is_empty()))
        .filter(|id| is_valid_checkout_session_id(id))
        .ok_or("checkout session missing valid cs_ session_id")?;
    let access_key_id = s["metadata"]["access_key_id"]
        .as_str()
        .or_else(|| s["client_reference_id"].as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let email = s["customer_details"]["email"]
        .as_str()
        .or_else(|| s["customer_email"].as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let customer = str_or_obj_id(&s["customer"]);
    let subscription = str_or_obj_id(&s["subscription"]);
    let default_quota = if order_type == "topup" {
        serde_json::json!(TOPUP_QUOTA_GB.to_string())
    } else {
        serde_json::json!(QUOTA_GB.to_string())
    };
    let quota_gb = non_empty_field(&[&s["metadata"]], "quota_gb")
        .cloned()
        .unwrap_or(default_quota);
    let monthly_quota_gb = if order_type == "topup" {
        serde_json::Value::Null
    } else {
        non_empty_field(&[&s["metadata"]], "monthly_quota_gb")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(MONTHLY_QUOTA_GB))
    };
    Ok(serde_json::json!({
        "event_id": event_id,
        "session_id": session_id,
        "order_type": order_type,
        "access_key_id": access_key_id,
        "email": email,
        "customer": customer,
        "subscription": subscription,
        "quota_gb": quota_gb,
        "monthly_quota_gb": monthly_quota_gb,
        "status": "pending_provisioning",
    }))
}

/// Extracts delayed/asynchronous checkout session state changes that should NOT yet trigger provisioning:
/// - `checkout.session.completed` with `payment_status == "unpaid"` -> `("cs_...", order_type, "awaiting_payment")`
/// - `checkout.session.async_payment_failed` -> `("cs_...", order_type, "failed")`
pub fn extract_async_checkout_payment_state(
    event: &serde_json::Value,
) -> Option<(String, String, &'static str)> {
    extract_async_checkout_payment_state_with_cfg(event, None)
        .ok()
        .flatten()
}

pub fn extract_async_checkout_payment_state_with_cfg(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> Result<Option<(String, String, &'static str)>, &'static str> {
    if let (Some(c), Some(live)) = (cfg, event.get("livemode").and_then(serde_json::Value::as_bool))
    {
        if c.is_live_key() && !live {
            return Err("test-mode webhook event rejected in live mode");
        }
        if c.is_test_key() && live {
            return Err("live-mode webhook event rejected in test mode");
        }
    }
    let Some(event_type) = event["type"].as_str() else {
        return Ok(None);
    };
    let s = &event["data"]["object"];
    let async_state = match event_type {
        "checkout.session.completed"
            if s.get("payment_status").and_then(serde_json::Value::as_str) == Some("unpaid") =>
        {
            "awaiting_payment"
        }
        "checkout.session.async_payment_failed" => "failed",
        _ => return Ok(None),
    };
    let order_type = match classify_s3nomi_session_ownership(s, cfg) {
        SessionOwnership::S3nomi(ot) => ot,
        SessionOwnership::Foreign => return Ok(None),
        SessionOwnership::Invalid(reason) => return Err(reason),
    };
    let Some(session_id) = str_or_obj_id(s)
        .filter(|id| is_valid_checkout_session_id(id))
        .map(ToOwned::to_owned)
    else {
        return Err("async checkout session missing valid cs_ session_id");
    };
    Ok(Some((session_id, order_type.to_owned(), async_state)))
}

/// Extracts an `(event_id, order_record)` pair from a verified Stripe webhook event payload.
///
/// Supported events:
/// - `checkout.session.completed` (only when `payment_status` is `"paid"` or `"no_payment_required"`; deferred/unpaid sessions wait for
///   `checkout.session.async_payment_succeeded`)
/// - `checkout.session.async_payment_succeeded`
/// - `invoice.paid` / `invoice.payment_succeeded` for recurring annual subscription renewals (`billing_reason == "subscription_cycle"`,
///   ignoring Year-1 `"subscription_create"` and mid-term `"subscription_update"` / `"upcoming"` / `"manual"` invoices)
pub fn extract_webhook_order_record(
    event: &serde_json::Value,
) -> Result<Option<(String, serde_json::Value)>, &'static str> {
    extract_webhook_order_record_with_cfg(event, None)
}

pub fn extract_webhook_order_record_with_cfg(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> Result<Option<(String, serde_json::Value)>, &'static str> {
    let Some(event_id) = event["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("missing event id");
    };
    let Some(event_type) = event["type"].as_str() else {
        return Err("missing event type");
    };
    if let (Some(c), Some(live)) = (cfg, event.get("livemode").and_then(serde_json::Value::as_bool))
    {
        if c.is_live_key() && !live {
            return Err("test-mode webhook event rejected in live mode");
        }
        if c.is_test_key() && live {
            return Err("live-mode webhook event rejected in test mode");
        }
    }

    match event_type {
        "checkout.session.completed" | "checkout.session.async_payment_succeeded" => {
            let s = &event["data"]["object"];
            if event_type == "checkout.session.completed" {
                match s.get("payment_status").and_then(serde_json::Value::as_str) {
                    Some("paid") | Some("no_payment_required") => {}
                    _ => return Ok(None),
                }
            } else if let Some(ps) = s.get("payment_status").and_then(serde_json::Value::as_str)
                && !matches!(ps, "paid" | "no_payment_required")
            {
                return Err("async_payment_succeeded session is not paid");
            }

            match classify_s3nomi_session_ownership(s, cfg) {
                SessionOwnership::S3nomi(_) => {}
                SessionOwnership::Foreign => return Ok(None),
                SessionOwnership::Invalid(reason) => return Err(reason),
            }
            let record = normalize_checkout_session_order_record_with_cfg(event_id, s, None, cfg)?;
            Ok(Some((event_id.to_owned(), record)))
        }
        "invoice.paid" | "invoice.payment_succeeded" => {
            let inv = &event["data"]["object"];
            if inv.get("paid") == Some(&serde_json::Value::Bool(false)) {
                return Ok(None);
            }
            if let Some(status) = inv.get("status").and_then(serde_json::Value::as_str)
                && status != "paid"
            {
                return Ok(None);
            }
            let billing_reason = inv["billing_reason"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if matches!(
                billing_reason,
                Some(
                    "subscription_create"
                        | "subscription_update"
                        | "upcoming"
                        | "manual"
                )
            ) {
                return Ok(None);
            }

            let subscription = str_or_obj_id(&inv["subscription"])
                .or_else(|| {
                    str_or_obj_id(&inv["parent"]["subscription_details"]["subscription"])
                })
                .or_else(|| {
                    inv["lines"]["data"]
                        .get(0)
                        .and_then(|line| str_or_obj_id(&line["subscription"]))
                });
            if subscription.is_none() && billing_reason != Some("subscription_cycle") {
                return Ok(None);
            }

            let invoice_id = str_or_obj_id(inv);
            let customer = str_or_obj_id(&inv["customer"]);
            let email = inv["customer_email"]
                .as_str()
                .or_else(|| inv["customer_details"]["email"].as_str())
                .map(str::trim)
                .filter(|v| !v.is_empty());
            if customer.is_none() && email.is_none() {
                return Err("renewal invoice missing both customer and customer_email");
            }

            let line0_meta = inv["lines"]["data"]
                .get(0)
                .map(|l| &l["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let meta_sources = [
                &inv["subscription_details"]["metadata"],
                &inv["parent"]["subscription_details"]["metadata"],
                line0_meta,
                &inv["metadata"],
            ];
            let access_key_id = non_empty_field(&meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let quota_gb = non_empty_field(&meta_sources, "quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let monthly_quota_gb = non_empty_field(&meta_sources, "monthly_quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null);

            let record = serde_json::json!({
                "event_id": event_id,
                "invoice_id": invoice_id,
                "order_type": "renewal",
                "access_key_id": access_key_id,
                "email": email,
                "customer": customer,
                "subscription": subscription,
                "quota_gb": quota_gb,
                "monthly_quota_gb": monthly_quota_gb,
                "status": "pending_provisioning",
            });
            Ok(Some((event_id.to_owned(), record)))
        }
        _ => Ok(None),
    }
}

/// Verifies a `Stripe-Signature` header (scheme v1) with a 5 minute tolerance.
pub fn verify_signature(secret: &str, header: &str, payload: &[u8], now_unix: i64) -> bool {
    let mut ts: Option<i64> = None;
    let mut sigs: Vec<&str> = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => ts = v.parse().ok(),
            Some(("v1", v)) => sigs.push(v),
            _ => {}
        }
    }
    let Some(ts) = ts else { return false };
    if ts <= 0 || now_unix.abs_diff(ts) > 300 {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(payload);
    let expected = mac.finalize().into_bytes();
    sigs.iter().any(|s| match hex::decode(s) {
        Ok(b) => b.ct_eq(expected.as_slice()).into(),
        Err(_) => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, ts: i64, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{ts}.").as_bytes());
        mac.update(body);
        format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_valid_signature() {
        let h = sign("whsec_x", 1000, b"{}");
        assert!(verify_signature("whsec_x", &h, b"{}", 1100));
    }

    #[test]
    fn rejects_tampered_wrong_secret_stale_and_i64_min_overflow() {
        let h = sign("whsec_x", 1000, b"{}");
        assert!(!verify_signature("whsec_x", &h, b"{ }", 1100));
        assert!(!verify_signature("other", &h, b"{}", 1100));
        assert!(!verify_signature("whsec_x", &h, b"{}", 2000));
        assert!(!verify_signature("whsec_x", "garbage", b"{}", 1100));
        // Negative / i64::MIN timestamps must never panic or wrap around abs()!
        let min_hdr = sign("whsec_x", i64::MIN, b"{}");
        assert!(!verify_signature("whsec_x", &min_hdr, b"{}", 1100));
        let wrap_ts = 1100i64.wrapping_sub(i64::MIN);
        let wrap_hdr = sign("whsec_x", wrap_ts, b"{}");
        assert!(!verify_signature("whsec_x", &wrap_hdr, b"{}", 1100));
    }

    #[test]
    fn extracts_paid_checkout_and_annual_renewal_invoices_cleanly() {
        // 1. Unpaid deferred checkout.session.completed must be ignored
        let unpaid_ev = serde_json::json!({
            "id": "evt_unpaid_1",
            "type": "checkout.session.completed",
            "data": { "object": { "id": "cs_unpaid_1", "payment_status": "unpaid", "customer": "cus_1" } }
        });
        assert!(extract_webhook_order_record(&unpaid_ev).unwrap().is_none());

        // 2. Paid checkout.session.completed is queued
        let paid_ev = serde_json::json!({
            "id": "evt_paid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_paid_1",
                    "payment_status": "paid",
                    "customer": "cus_1",
                    "subscription": "sub_1",
                    "customer_details": { "email": "alice@example.com" },
                    "metadata": { "order_type": "subscription", "quota_gb": "100", "monthly_quota_gb": "8.4" }
                }
            }
        });
        let (eid, rec) = extract_webhook_order_record(&paid_ev).unwrap().unwrap();
        assert_eq!(eid, "evt_paid_1");
        assert_eq!(rec["order_type"], "subscription");
        assert_eq!(rec["session_id"], "cs_paid_1");

        // 3. Year-1 `invoice.paid` with `billing_reason: "subscription_create"` is ignored (handled by checkout.session.completed)
        let yr1_inv = serde_json::json!({
            "id": "evt_inv_yr1",
            "type": "invoice.paid",
            "data": {
                "object": {
                    "id": "in_yr1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_create",
                    "customer": "cus_1",
                    "subscription": "sub_1"
                }
            }
        });
        assert!(extract_webhook_order_record(&yr1_inv).unwrap().is_none());

        // 4. Year-2+ `invoice.paid` (`billing_reason: "subscription_cycle"`) emits `order_type: "renewal"`
        //    even when `subscription_details.metadata.order_type` says `"subscription"`!
        let yr2_inv = serde_json::json!({
            "id": "evt_inv_yr2",
            "type": "invoice.paid",
            "data": {
                "object": {
                    "id": "in_yr2_cycle",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_1",
                    "customer_email": "alice@example.com",
                    "subscription": "sub_1",
                    "subscription_details": {
                        "metadata": {
                            "order_type": "subscription",
                            "quota_gb": "200",
                            "monthly_quota_gb": "25"
                        }
                    }
                }
            }
        });
        let (r_eid, r_rec) = extract_webhook_order_record(&yr2_inv).unwrap().unwrap();
        assert_eq!(r_eid, "evt_inv_yr2");
        assert_eq!(r_rec["order_type"], "renewal");
        assert_eq!(r_rec["invoice_id"], "in_yr2_cycle");
        assert_eq!(r_rec["customer"], "cus_1");
        assert_eq!(r_rec["email"], "alice@example.com");
        assert_eq!(r_rec["quota_gb"], "200");
        assert_eq!(r_rec["monthly_quota_gb"], "25");
    }

    fn cfg() -> StripeConfig {
        StripeConfig {
            secret_key: Some("sk_live_x".into()),
            webhook_secret: Some("whsec_x".into()),
            site_url: "https://s3nomi.example".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            topup_price_id: None,
            orders_path: "data/orders.jsonl".into(),
        }
    }

    #[test]
    fn valid_production_config_has_no_problems() {
        assert!(cfg().validate_production().is_empty());
    }

    #[test]
    fn production_config_flags_each_problem() {
        let mut c = cfg();
        c.secret_key = Some("sk_test_x".into());
        c.webhook_secret = None;
        c.site_url = "http://localhost:3000".into();
        c.api_base = "http://127.0.0.1:9999".into();
        c.topup_price_id = Some("bad_id".into());
        let p = c.validate_production();
        assert!(p.iter().any(|m| m.contains("test-mode")));
        assert!(p.iter().any(|m| m.contains("STRIPE_WEBHOOK_SECRET")));
        assert!(p.iter().any(|m| m.contains("https://")));
        assert!(p.iter().any(|m| m.contains("localhost")));
        assert!(p.iter().any(|m| m.contains("STRIPE_API_BASE")));
        assert!(p.iter().any(|m| m.contains("STRIPE_TOPUP_PRICE_ID")));
    }

    #[test]
    fn validates_access_key_id_format() {
        assert!(is_valid_access_key_id("AKIA1234567890ABCDEF"));
        assert!(!is_valid_access_key_id(""));
        assert!(!is_valid_access_key_id("AKIAshort"));
        assert!(!is_valid_access_key_id("NOTAKIA1234567890ABCDEF"));
        assert!(!is_valid_access_key_id("AKIA1234567890ABCD-!"));
    }

    #[test]
    fn classifies_no_payment_required_and_awaiting_async_payment_sessions() {
        let promo_paid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_promo_100",
            "status": "complete",
            "payment_status": "no_payment_required",
            "metadata": { "order_type": "subscription" }
        }))
        .unwrap();
        assert!(matches!(promo_paid, CheckoutSessionLookup::Paid(_)));

        let sepa_unpaid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_sepa_1",
            "status": "complete",
            "payment_status": "unpaid",
            "metadata": { "order_type": "subscription" }
        }))
        .unwrap();
        assert!(matches!(
            sepa_unpaid,
            CheckoutSessionLookup::AwaitingAsyncPayment(_)
        ));

        let open_unpaid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_open_1",
            "status": "open",
            "payment_status": "unpaid",
            "metadata": { "order_type": "subscription" }
        }))
        .unwrap();
        assert!(matches!(open_unpaid, CheckoutSessionLookup::NotFound));

        // Foreign paid Checkout Session (missing `metadata.order_type`) MUST NEVER provision!
        let foreign_paid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_foreign_1",
            "status": "complete",
            "payment_status": "paid",
            "metadata": {}
        }))
        .unwrap();
        assert!(matches!(foreign_paid, CheckoutSessionLookup::NotFound));

        let async_unpaid_ev = serde_json::json!({
            "id": "evt_sepa_unpaid",
            "type": "checkout.session.completed",
            "data": { "object": { "id": "cs_sepa_1", "payment_status": "unpaid", "metadata": { "order_type": "subscription" } } }
        });
        assert_eq!(
            extract_async_checkout_payment_state(&async_unpaid_ev),
            Some(("cs_sepa_1".into(), "subscription".into(), "awaiting_payment"))
        );

        let async_fail_ev = serde_json::json!({
            "id": "evt_sepa_fail",
            "type": "checkout.session.async_payment_failed",
            "data": { "object": { "id": "cs_sepa_1", "metadata": { "order_type": "subscription" } } }
        });
        assert_eq!(
            extract_async_checkout_payment_state(&async_fail_ev),
            Some(("cs_sepa_1".into(), "subscription".into(), "failed"))
        );
    }

    #[test]
    fn enforces_checkout_session_prefix_mode_ownership_and_lookup_guard_isolation() {
        let mut live_cfg = cfg();
        live_cfg.price_id = Some("price_annual_live".into());
        live_cfg.topup_price_id = Some("price_topup_live".into());

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some("sk_test_xyz".into());

        // 1. Strict `cs_live_` / `cs_test_` length & mode alignment for outbound Stripe calls
        assert!(!is_valid_checkout_session_id("evt_1234567890"));
        assert!(!is_valid_checkout_session_id("in_1234567890"));
        assert!(is_valid_checkout_session_id("cs_short_local"));
        assert!(!is_valid_stripe_checkout_session_id(&live_cfg, "cs_short_local"));
        assert!(!is_valid_stripe_checkout_session_id(
            &live_cfg,
            "cs_test_a1b2c3d4e5f6g7h8i9j0"
        ));
        assert!(is_valid_stripe_checkout_session_id(
            &live_cfg,
            "cs_live_a1b2c3d4e5f6g7h8i9j0"
        ));
        assert!(is_valid_stripe_checkout_session_id(
            &test_cfg,
            "cs_test_a1b2c3d4e5f6g7h8i9j0"
        ));
        assert!(!is_valid_stripe_checkout_session_id(
            &test_cfg,
            "cs_live_a1b2c3d4e5f6g7h8i9j0"
        ));

        // 2. Ownership validation: rejects foreign Payment Links, wrong `success_url`, wrong `price_id`,
        //    invalid topup `access_key_id`, and `livemode: false` in live mode!
        let foreign_ev = serde_json::json!({
            "id": "evt_foreign",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": { "object": { "id": "cs_live_foreign_12345678901234", "payment_status": "paid", "metadata": {} } }
        });
        assert!(
            extract_webhook_order_record_with_cfg(&foreign_ev, Some(&live_cfg))
                .unwrap()
                .is_none()
        );

        let other_site_ev = serde_json::json!({
            "id": "evt_other_site",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "cs_live_othersite_123456789012",
                    "payment_status": "paid",
                    "success_url": "https://other.example/welcome?session_id=cs_1",
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        assert!(
            extract_webhook_order_record_with_cfg(&other_site_ev, Some(&live_cfg))
                .unwrap()
                .is_none()
        );

        let wrong_price_ev = serde_json::json!({
            "id": "evt_wrong_price",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "cs_live_wrongprice_12345678901",
                    "payment_status": "paid",
                    "metadata": { "order_type": "subscription", "price_id": "price_cheap_1usd" }
                }
            }
        });
        assert!(extract_webhook_order_record_with_cfg(&wrong_price_ev, Some(&live_cfg)).is_err());

        let test_in_live_ev = serde_json::json!({
            "id": "evt_test_in_live",
            "type": "checkout.session.completed",
            "livemode": false,
            "data": {
                "object": {
                    "id": "cs_test_spoof_123456789012345",
                    "payment_status": "paid",
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        assert!(extract_webhook_order_record_with_cfg(&test_in_live_ev, Some(&live_cfg)).is_err());

        // Shared `normalize_checkout_session_record` normalizes expanded `customer`/`subscription` objects & `customer_email` fallback
        let norm = normalize_checkout_session_record(&serde_json::json!({
            "id": "cs_live_norm_1234567890123456",
            "mode": "subscription",
            "customer": { "id": "cus_expanded_1" },
            "subscription": { "id": "sub_expanded_1" },
            "customer_email": "fallback@example.com",
            "metadata": { "order_type": "subscription" }
        }))
        .unwrap();
        assert_eq!(norm["customer"], "cus_expanded_1");
        assert_eq!(norm["subscription"], "sub_expanded_1");
        assert_eq!(norm["email"], "fallback@example.com");
        assert_eq!(norm["quota_gb"], "100");
        assert_eq!(norm["monthly_quota_gb"], "8.4");

        // 3. `StripeLookupGuard`: botnet exhausting un-minted global bucket NEVER blocks minted sessions!
        let guard = StripeLookupGuard::with_limits(StripeLookupRateLimits {
            per_ip_burst: 2.0,
            per_ip_refill_per_sec: 0.1,
            minted_burst: 4.0,
            minted_refill_per_sec: 10.0,
            unminted_burst: 2.0,
            unminted_refill_per_sec: 0.1,
        });
        guard.record_minted_session("cs_live_minted_customer_123456");

        assert_eq!(
            guard.check_before_stripe_lookup("cs_live_bot_guess_00000000001", Some("198.51.100.1")),
            StripeLookupGate::Allow { is_minted: false }
        );
        assert_eq!(
            guard.check_before_stripe_lookup("cs_live_bot_guess_00000000002", Some("198.51.100.2")),
            StripeLookupGate::Allow { is_minted: false }
        );
        // 3rd un-minted guess from a fresh IP is blocked by the global un-minted bucket!
        assert!(matches!(
            guard.check_before_stripe_lookup("cs_live_bot_guess_00000000003", Some("198.51.100.3")),
            StripeLookupGate::RateLimited { .. }
        ));
        // Meanwhile, the legitimate customer's locally-minted session from a fresh IP STILL succeeds!
        assert_eq!(
            guard.check_before_stripe_lookup(
                "cs_live_minted_customer_123456",
                Some("203.0.113.42")
            ),
            StripeLookupGate::Allow { is_minted: true }
        );

        // Negative cache short-circuits repeated lookups without burning tokens
        guard.record_negative_lookup("cs_live_404_cached_1234567890", NEGATIVE_NONEXISTENT_TTL);
        assert_eq!(
            guard.check_before_stripe_lookup(
                "cs_live_404_cached_1234567890",
                Some("203.0.113.99")
            ),
            StripeLookupGate::CachedNotFound
        );

        // 4. Spoof-resistant IP extraction: ignores `X-Real-IP` on direct non-loopback peers, masks IPv6 to `/64`
        let mut spoof_hdrs = HeaderMap::new();
        spoof_hdrs.insert("x-real-ip", "1.2.3.4".parse().unwrap());
        assert_eq!(
            extract_client_rate_key(&spoof_hdrs, Some("198.51.100.77:54321".parse().unwrap())),
            "198.51.100.77"
        );
        assert_eq!(
            extract_client_rate_key(&spoof_hdrs, Some("127.0.0.1:44112".parse().unwrap())),
            "1.2.3.4"
        );
        assert_eq!(
            normalize_rate_limit_ip("2001:db8:abcd:0012:9999:8888:7777:6666".parse().unwrap()),
            "2001:db8:abcd:12::/64"
        );
    }

    #[test]
    fn stripe_config_rejects_staging_secrets_placeholders_whitespace_and_malformed_origins() {
        // 1. `from_env_with` trims outer whitespace, treats blank as unset, and preserves non-UTF-8 error markers
        let env_cfg = StripeConfig::from_env_with(|k| match k {
            "STRIPE_SECRET_KEY" => Ok(Some(zeroize::Zeroizing::new("  sk_live_trimmed_123  \n".into()))),
            "STRIPE_WEBHOOK_SECRET" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
            "SITE_URL" => Ok(Some(zeroize::Zeroizing::new(" https://s3nomi.com/// ".into()))),
            "STRIPE_PRICE_ID" => Err("STRIPE_PRICE_ID contains invalid non-UTF-8 bytes".into()),
            _ => Ok(None),
        });
        assert_eq!(env_cfg.secret_key.as_deref(), Some("sk_live_trimmed_123"));
        assert!(env_cfg.webhook_secret.is_none());
        assert_eq!(env_cfg.site_url, "https://s3nomi.com");
        let env_probs = env_cfg.validate();
        assert!(env_probs.iter().any(|m| m.contains("STRIPE_WEBHOOK_SECRET is not set")));
        assert!(env_probs.iter().any(|m| m.contains("STRIPE_PRICE_ID contains invalid non-UTF-8")));

        // 2. Rejects git-committed Void VM staging webhook secret (`whsec_staging_void_vm_secret_key_0123456789`) in production!
        let mut staging_wh = cfg();
        staging_wh.webhook_secret = Some(INSECURE_STAGING_WEBHOOK_SECRET.into());
        let p_staging = staging_wh.validate_production();
        assert!(
            p_staging.iter().any(|m| m.contains("hardcoded staging secret")),
            "production must reject whsec_staging_void_vm_secret_key_0123456789, got {p_staging:?}"
        );

        // 3. Rejects README copy-paste placeholders (`sk_live_...`, `whsec_...`, `price_...`), bare prefixes,
        //    non-live `sk_custom` keys, and control/whitespace chars!
        for bad_sk in ["sk_live_", "sk_live_...", "sk_live_<key>", "sk_custom_nonlive", "sk_live_a b", "sk_live_a\rb"] {
            let mut c = cfg();
            c.secret_key = Some(bad_sk.into());
            assert!(
                !c.validate_production().is_empty(),
                "expected validate_production failure for secret_key={bad_sk:?}"
            );
        }
        for bad_wh in ["whsec_", "whsec_...", "whsec_[secret]", "whsec_a\nb"] {
            let mut c = cfg();
            c.webhook_secret = Some(bad_wh.into());
            assert!(
                !c.validate().is_empty(),
                "expected validate failure for webhook_secret={bad_wh:?}"
            );
        }

        // 4. Rejects malformed/local/private `SITE_URL` values that would break `verify_same_origin_post` or redirects!
        for bad_site in [
            "https://",
            "https://[::1]:3000",
            "https://0.0.0.0:3000",
            "https://10.0.0.5",
            "https://192.168.1.50",
            "https://user@s3nomi.com",
            "https://s3nomi.com/subpath",
            "https://s3nomi.com?x=1",
            "https://s3nomi.com#frag",
            "https://s3nomi.com:0",
        ] {
            let mut c = cfg();
            c.site_url = bad_site.into();
            let probs = c.validate_production();
            assert!(
                !probs.is_empty(),
                "expected validate_production failure for SITE_URL={bad_site:?}"
            );
        }
    }
}
