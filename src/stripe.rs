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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::app::{
    ANNUAL_DURATION_DAYS, MAX_PREPAID_TOPUP_QUANTITY, MAX_TOPUP_QUANTITY, MONTHLY_QUOTA_GB,
    PRICE_USD, QUOTA_GB, STARTER_PASS_DURATION_DAYS, STARTER_PASS_MONTHLY_QUOTA_GB,
    STARTER_PASS_PRICE_USD, STARTER_PASS_QUOTA_GB, TOPUP_PRICE_USD, TOPUP_QUOTA_GB,
};

/// Maximum number of top-up quantity packs per checkout session (`$10 / 10 GiB` each).
/// (Imported from `crate::app::MAX_TOPUP_QUANTITY`.)
///
/// The 30 EEA jurisdictions excluded at launch (`EU-27` + `IS`, `LI`, `NO`) to avoid triggering
/// EU commercial targeting mandates (`EU e-Evidence 2023/1544`, `GDPR Art. 27`, `EU VAT OSS`),
/// while preserving non-EEA multi-currency Stripe payments (`US`, `GB`, `CH`, `UA`, `CA`, etc.).
pub const EEA_EXCLUDED_COUNTRIES: [&str; 30] = [
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO",
];

/// Metadata flag stamped on automatic EEA-exclusion refunds (`POST /v1/refunds`) so downstream
/// `charge.refunded` / `charge.dispute.created` webhooks never trigger `"revoke_topup"` or `"deactivate"`.
pub const EEA_EXCLUDED_REFUND_META_KEY: &str = "s3nomi_eea_excluded";

/// Metadata flag stamped on automatic prepaid top-up cap refunds (`POST /v1/refunds`) so downstream
/// `charge.refunded` / `charge.dispute.created` webhooks never trigger a bogus `"revoke_topup"`.
pub const PREPAID_CAP_EXCEEDED_REFUND_META_KEY: &str = "s3nomi_prepaid_cap_exceeded";

const EEA_ONLY_PAYMENT_METHOD_TYPES: [&str; 12] = [
    "bancontact",
    "ideal",
    "eps",
    "p24",
    "blik",
    "giropay",
    "sofort",
    "multibanco",
    "twint",
    "mobilepay",
    "alma",
    "revolut_pay",
];

/// Returns `true` when `code` (trimmed, ASCII-uppercased) is one of the 30 excluded EEA ISO-3166-1
/// alpha-2 country codes (`EU-27` + `IS`, `LI`, `NO`). Returns `false` for `US`, `GB`, `CH`, `UA`,
/// `CA`, `AU`, `JP`, and all other non-EEA codes.
pub fn is_eea_excluded_country(code: &str) -> bool {
    let trimmed = code.trim();
    trimmed.len() == 2
        && trimmed.is_ascii()
        && EEA_EXCLUDED_COUNTRIES
            .iter()
            .any(|&eea| eea.eq_ignore_ascii_case(trimmed))
}

fn is_eea_only_payment_method_type(pm_type: &str) -> bool {
    let trimmed = pm_type.trim();
    EEA_ONLY_PAYMENT_METHOD_TYPES
        .iter()
        .any(|&eea_pm| eea_pm.eq_ignore_ascii_case(trimmed))
}

/// Returns `true` if `val` is a truthy JSON boolean (`true`), string (`"1"` / `"true"`), or number (`1`).
fn is_truthy_json_flag(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(s) => {
            let t = s.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        }
        serde_json::Value::Number(n) => n.as_u64() == Some(1),
        _ => false,
    }
}

/// Validates a Stripe object ID bearing `prefix` (`pi_`, `in_`, `sub_`, `pm_`) followed by
/// `1..=124` ASCII `[A-Za-z0-9_]` characters.
fn is_valid_stripe_prefixed_id(id: &str, prefix: &str) -> bool {
    let trimmed = id.trim();
    trimmed.len() <= 128
        && trimmed.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

pub fn is_valid_stripe_payment_intent_id(id: &str) -> bool {
    is_valid_stripe_prefixed_id(id, "pi_")
}

pub fn is_valid_stripe_invoice_id(id: &str) -> bool {
    is_valid_stripe_prefixed_id(id, "in_")
}

pub fn is_valid_stripe_subscription_id(id: &str) -> bool {
    is_valid_stripe_prefixed_id(id, "sub_")
}

pub fn is_valid_stripe_payment_method_id(id: &str) -> bool {
    is_valid_stripe_prefixed_id(id, "pm_")
}

const STRIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STRIPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_STRIPE_API_BASE: &str = "https://api.stripe.com";

/// Publicly-known Void VM staging webhook secret seeded by `../s3nomi/deploy.sh`;
/// MUST NEVER be accepted in production (`LEPTOS_ENV=PROD` or live Stripe key).
pub const INSECURE_STAGING_WEBHOOK_SECRET: &str = "whsec_staging_void_vm_secret_key_0123456789";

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
pub const EPHEMERAL_IP_KEY_ROTATION_INTERVAL: Duration = Duration::from_secs(3600);
pub const EPHEMERAL_IP_KEY_OVERLAP_TTL: Duration = Duration::from_secs(300);
pub const IP_BUCKET_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Verifies that `provider` offers hybrid post-quantum `X25519MLKEM768` (`0x11ec`) as its
/// highest-priority key exchange group ahead of classical curves.
pub fn validate_pq_rustls_provider(
    provider: &rustls::crypto::CryptoProvider,
) -> Result<(), String> {
    let first_kx = provider.kx_groups.first().map(|group| group.name());
    if first_kx != Some(rustls::NamedGroup::X25519MLKEM768) {
        return Err(format!(
            "rustls CryptoProvider must prioritize X25519MLKEM768 (0x11ec) first (got {first_kx:?})"
        ));
    }
    Ok(())
}

/// Builds an explicit post-quantum hybrid (`X25519MLKEM768`) `rustls::ClientConfig` without
/// installing a process-global `CryptoProvider`, combining Mozilla `webpki-roots` with
/// best-effort platform/native CAs (`rustls-native-certs`).
pub fn build_pq_rustls_client_config() -> Result<rustls::ClientConfig, String> {
    let provider = rustls_post_quantum::provider();
    validate_pq_rustls_provider(&provider)?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    if !native.certs.is_empty() {
        root_store.add_parsable_certificates(native.certs);
    }

    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cannot configure safe TLS protocol versions: {e}"))
        .map(|builder| {
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        })
}

fn build_http_client() -> Result<reqwest::Client, String> {
    let tls_config = build_pq_rustls_client_config()?;
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_config)
        .no_proxy()
        .connect_timeout(STRIPE_CONNECT_TIMEOUT)
        .timeout(STRIPE_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("cannot initialize Stripe HTTP client: {e}"))
}

fn http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(build_http_client)
        .as_ref()
        .map_err(Clone::clone)
}

/// Reference-counted secret string whose heap allocation is never duplicated across `.clone()`
/// and is deterministically zeroized when the final `Arc` reference drops.
pub type SharedZeroizedSecret = Arc<Zeroizing<String>>;

/// Wraps `secret` in a `SharedZeroizedSecret` (`Arc<Zeroizing<String>>`).
pub fn shared_secret(secret: impl Into<String>) -> SharedZeroizedSecret {
    Arc::new(Zeroizing::new(secret.into()))
}

#[derive(Clone)]
pub struct StripeConfig {
    pub secret_key: Option<SharedZeroizedSecret>,
    pub secret_key_error: Option<String>,
    pub webhook_secret: Option<SharedZeroizedSecret>,
    pub webhook_secret_error: Option<String>,
    pub site_url: String,
    /// Base URL for Stripe's REST API (`https://api.stripe.com` in production; overridable in tests).
    pub api_base: String,
    /// Optional pre-created Stripe Price id for the annual auto-renew plan; otherwise inline price_data is used.
    pub price_id: Option<String>,
    /// Optional pre-created Stripe Price id for the 1-year prepaid pass (`mode: "payment"`); otherwise inline price_data is used.
    pub pass_price_id: Option<String>,
    /// Optional pre-created Stripe Price id for the 6-month / 40 GiB starter pass (`mode: "payment"`); otherwise inline price_data is used.
    pub starter_pass_price_id: Option<String>,
    /// Optional pre-created Stripe Price id for the 10 GiB top-up; otherwise inline price_data is used.
    pub topup_price_id: Option<String>,
    /// Optional Stripe Billing Portal Configuration ID (`bpc_...`) passed to `POST /v1/billing_portal/sessions`.
    pub portal_config_id: Option<String>,
    /// When `true` (`STRIPE_AUTOMATIC_TAX=true`), Checkout Sessions send `automatic_tax[enabled]=true`
    /// and send `customer_update[address]=auto` iff `customer` is bound.
    pub automatic_tax: bool,
    pub automatic_tax_error: Option<String>,
    /// Optional non-secret Stripe publishable key (`pk_live_...` or `pk_test_...`) enabling
    /// embedded zero-email `Payment Element` checkouts on `/` and `/pricing`.
    pub publishable_key: Option<String>,
    /// `true` when `S3NOMI_DEVNET` is explicitly truthy (`1`/`true`), automatically
    /// selecting `STRIPE_TEST_*` sandbox credentials and forbidding live Stripe keys.
    pub devnet_sandbox: bool,
    pub devnet_sandbox_error: Option<String>,
    pub orders_path: String,
}

impl Default for StripeConfig {
    fn default() -> Self {
        Self {
            secret_key: None,
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "http://127.0.0.1:3000".into(),
            api_base: DEFAULT_STRIPE_API_BASE.into(),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: "data/orders.jsonl".into(),
        }
    }
}

impl std::fmt::Debug for StripeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StripeConfig")
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("secret_key_error", &self.secret_key_error)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("webhook_secret_error", &self.webhook_secret_error)
            .field("site_url", &self.site_url)
            .field("api_base", &self.api_base)
            .field("price_id", &self.price_id)
            .field("pass_price_id", &self.pass_price_id)
            .field("starter_pass_price_id", &self.starter_pass_price_id)
            .field("topup_price_id", &self.topup_price_id)
            .field("portal_config_id", &self.portal_config_id)
            .field("automatic_tax", &self.automatic_tax)
            .field("automatic_tax_error", &self.automatic_tax_error)
            .field("publishable_key", &self.publishable_key)
            .field("devnet_sandbox", &self.devnet_sandbox)
            .field("devnet_sandbox_error", &self.devnet_sandbox_error)
            .field("orders_path", &self.orders_path)
            .finish()
    }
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
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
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
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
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
        || crate::legal::is_reserved_or_disallowed_production_domain(&host)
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
        Self::from_env_and_file_with(
            crate::orders::read_utf8_env_zeroizing,
            crate::orders::read_secret_file_zeroizing,
        )
    }

    pub fn from_env_with<F>(lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
    {
        Self::from_env_and_file_with(lookup, crate::orders::read_secret_file_zeroizing)
    }

    pub fn from_env_and_file_with<F, R>(mut lookup: F, mut read_file: R) -> Self
    where
        F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
        R: FnMut(&str, &str) -> Result<Zeroizing<Vec<u8>>, String>,
    {
        fn get_secret<F, R>(
            lookup: &mut F,
            read_file: &mut R,
            env_var: &str,
            file_env_var: &str,
        ) -> (Option<SharedZeroizedSecret>, Option<String>)
        where
            F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
            R: FnMut(&str, &str) -> Result<Zeroizing<Vec<u8>>, String>,
        {
            match crate::orders::resolve_secret_env_or_file_with(
                env_var,
                file_env_var,
                &mut *lookup,
                &mut *read_file,
            ) {
                Ok(Some(z)) => (Some(Arc::new(z)), None),
                Ok(None) => (None, None),
                Err(err) => (None, Some(err)),
            }
        }
        fn get_plain<F>(lookup: &mut F, k: &str) -> Option<String>
        where
            F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
        {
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
        }
        let (devnet_sandbox, devnet_sandbox_error) =
            match parse_bool_env_flag(lookup("S3NOMI_DEVNET"), "S3NOMI_DEVNET") {
                Ok(v) => (v, None),
                Err(err) => (false, Some(err)),
            };

        let mut used_test_secret_override = false;
        let (secret_key, secret_key_error) = if devnet_sandbox {
            let (test_sk, test_sk_err) = get_secret(
                &mut lookup,
                &mut read_file,
                "STRIPE_TEST_SECRET_KEY",
                "STRIPE_TEST_SECRET_KEY_FILE",
            );
            if test_sk.is_some() || test_sk_err.is_some() {
                let (base_sk, _) = get_secret(
                    &mut lookup,
                    &mut read_file,
                    "STRIPE_SECRET_KEY",
                    "STRIPE_SECRET_KEY_FILE",
                );
                if base_sk.as_deref().is_some_and(|k| {
                    let t = k.trim();
                    t.starts_with("sk_live_") || t.starts_with("rk_live_")
                }) {
                    used_test_secret_override = true;
                }
                (test_sk, test_sk_err)
            } else {
                get_secret(
                    &mut lookup,
                    &mut read_file,
                    "STRIPE_SECRET_KEY",
                    "STRIPE_SECRET_KEY_FILE",
                )
            }
        } else {
            get_secret(
                &mut lookup,
                &mut read_file,
                "STRIPE_SECRET_KEY",
                "STRIPE_SECRET_KEY_FILE",
            )
        };

        let (webhook_secret, webhook_secret_error) = if devnet_sandbox {
            let (test_wh, test_wh_err) = get_secret(
                &mut lookup,
                &mut read_file,
                "STRIPE_TEST_WEBHOOK_SECRET",
                "STRIPE_TEST_WEBHOOK_SECRET_FILE",
            );
            if test_wh.is_some() || test_wh_err.is_some() {
                (test_wh, test_wh_err)
            } else if used_test_secret_override {
                (None, None)
            } else {
                get_secret(
                    &mut lookup,
                    &mut read_file,
                    "STRIPE_WEBHOOK_SECRET",
                    "STRIPE_WEBHOOK_SECRET_FILE",
                )
            }
        } else {
            get_secret(
                &mut lookup,
                &mut read_file,
                "STRIPE_WEBHOOK_SECRET",
                "STRIPE_WEBHOOK_SECRET_FILE",
            )
        };

        let publishable_key = if devnet_sandbox {
            if let Some(test_pk) = get_plain(&mut lookup, "STRIPE_TEST_PUBLISHABLE_KEY") {
                Some(test_pk)
            } else {
                get_plain(&mut lookup, "STRIPE_PUBLISHABLE_KEY")
                    .filter(|pk| !(used_test_secret_override && pk.trim().starts_with("pk_live_")))
            }
        } else {
            get_plain(&mut lookup, "STRIPE_PUBLISHABLE_KEY")
        };

        let resolve_id = |lookup: &mut F, test_var: &str, std_var: &str| -> Option<String> {
            if devnet_sandbox {
                if let Some(test_id) = get_plain(lookup, test_var) {
                    return Some(test_id);
                }
                if used_test_secret_override {
                    return None;
                }
            }
            get_plain(lookup, std_var)
        };

        let (automatic_tax, automatic_tax_error) =
            match parse_bool_env_flag(lookup("STRIPE_AUTOMATIC_TAX"), "STRIPE_AUTOMATIC_TAX") {
                Ok(v) => (v, None),
                Err(err) => (false, Some(err)),
            };
        Self {
            secret_key,
            secret_key_error,
            webhook_secret,
            webhook_secret_error,
            site_url: get_plain(&mut lookup, "SITE_URL")
                .map(|s| trim_origin_trailing_slashes(&s))
                .unwrap_or_else(|| "http://127.0.0.1:3000".into()),
            api_base: get_plain(&mut lookup, "STRIPE_API_BASE")
                .map(|s| trim_origin_trailing_slashes(&s))
                .unwrap_or_else(|| DEFAULT_STRIPE_API_BASE.into()),
            price_id: resolve_id(&mut lookup, "STRIPE_TEST_PRICE_ID", "STRIPE_PRICE_ID"),
            pass_price_id: resolve_id(
                &mut lookup,
                "STRIPE_TEST_PASS_PRICE_ID",
                "STRIPE_PASS_PRICE_ID",
            ),
            starter_pass_price_id: resolve_id(
                &mut lookup,
                "STRIPE_TEST_STARTER_PASS_PRICE_ID",
                "STRIPE_STARTER_PASS_PRICE_ID",
            ),
            topup_price_id: resolve_id(
                &mut lookup,
                "STRIPE_TEST_TOPUP_PRICE_ID",
                "STRIPE_TOPUP_PRICE_ID",
            ),
            portal_config_id: resolve_id(
                &mut lookup,
                "STRIPE_TEST_PORTAL_CONFIG_ID",
                "STRIPE_PORTAL_CONFIG_ID",
            ),
            automatic_tax,
            automatic_tax_error,
            publishable_key,
            devnet_sandbox,
            devnet_sandbox_error,
            orders_path: get_plain(&mut lookup, "ORDERS_FILE")
                .unwrap_or_else(|| "data/orders.jsonl".into()),
        }
    }

    pub fn secret_key_str(&self) -> Option<&str> {
        self.secret_key.as_deref().map(|z| z.as_str())
    }

    pub fn webhook_secret_str(&self) -> Option<&str> {
        self.webhook_secret.as_deref().map(|z| z.as_str())
    }

    /// Returns `true` when loading `STRIPE_SECRET_KEY[_FILE]` or `STRIPE_WEBHOOK_SECRET[_FILE]`
    /// encountered an explicit error (missing/unreadable/symlink/oversized/non-regular/conflict/non-UTF-8)
    /// or when `S3NOMI_DEVNET=true` conflicts with a live Stripe key.
    pub fn has_explicit_secret_error(&self) -> bool {
        self.secret_key_error.is_some()
            || self.webhook_secret_error.is_some()
            || self.devnet_sandbox_error.is_some()
            || (self.devnet_sandbox && self.is_live_key())
            || (self.devnet_sandbox
                && self
                    .publishable_key
                    .as_deref()
                    .is_some_and(|pk| pk.trim().starts_with("pk_live_")))
            || self.has_publishable_key_mode_mismatch()
    }

    fn has_publishable_key_mode_mismatch(&self) -> bool {
        let Some(pk) = self.publishable_key.as_deref().map(str::trim) else {
            return false;
        };
        (self.is_live_key() && pk.starts_with("pk_test_"))
            || (self.is_test_key() && pk.starts_with("pk_live_"))
    }

    /// Returns the validated non-secret Stripe publishable key (`pk_live_...` / `pk_test_...`)
    /// only when automatic tax is disabled, the key is syntactically well-formed, it is aligned
    /// with `secret_key` live/test mode, and it is never `pk_live_` while `devnet_sandbox` is
    /// active. When `automatic_tax` is enabled, embedded Payment Element checkouts are disabled
    /// so every buyer routes through Hosted Checkout Sessions with `automatic_tax[enabled]=true`.
    pub fn sanitized_publishable_key(&self) -> Option<String> {
        if self.automatic_tax {
            return None;
        }
        let pk = self
            .publishable_key
            .as_deref()
            .and_then(crate::legal::sanitize_stripe_publishable_key)?;
        if self.devnet_sandbox && pk.starts_with("pk_live_") {
            return None;
        }
        if self.is_live_key() && !pk.starts_with("pk_live_") {
            return None;
        }
        if self.is_test_key() && !pk.starts_with("pk_test_") {
            return None;
        }
        self.secret_key.as_ref()?;
        Some(pk)
    }

    pub fn has_valid_publishable_key(&self) -> bool {
        self.sanitized_publishable_key().is_some()
    }

    /// Returns a shallow clone with `webhook_secret` cleared so Leptos SSR route contexts
    /// never carry `STRIPE_WEBHOOK_SECRET` outside `POST /stripe/webhook`.
    pub fn without_webhook_secret(&self) -> Self {
        let mut cloned = self.clone();
        cloned.webhook_secret = None;
        cloned.webhook_secret_error = None;
        cloned
    }

    pub fn is_live_key(&self) -> bool {
        self.secret_key_str().is_some_and(|k| {
            let trimmed = k.trim();
            is_visible_ascii_token(trimmed)
                && (trimmed.starts_with("sk_live_") || trimmed.starts_with("rk_live_"))
        })
    }

    pub fn is_test_key(&self) -> bool {
        self.secret_key_str().is_some_and(|k| {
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
        if let Some(ref err) = self.secret_key_error {
            problems.push(err.clone());
        } else {
            match self.secret_key_str() {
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
        }
        if let Some(ref err) = self.webhook_secret_error {
            problems.push(err.clone());
        } else {
            match self.webhook_secret_str() {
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
        }
        fn validate_optional_prefixed_id(
            val: Option<&str>,
            env_name: &str,
            prefix: &str,
            problems: &mut Vec<String>,
        ) {
            if let Some(id) = val {
                if id == INVALID_UTF8_SENTINEL {
                    problems.push(format!("{env_name} contains invalid non-UTF-8 bytes"));
                } else if !is_visible_ascii_token(id) {
                    problems.push(format!(
                        "{env_name} must contain only visible ASCII characters without whitespace"
                    ));
                } else if !id.starts_with(prefix) {
                    problems.push(format!("{env_name} must start with {prefix}"));
                } else if is_placeholder_token_body(id.strip_prefix(prefix).unwrap_or("")) {
                    problems.push(format!(
                        "{env_name} is incomplete or uses a placeholder value"
                    ));
                }
            }
        }
        validate_optional_prefixed_id(
            self.price_id.as_deref(),
            "STRIPE_PRICE_ID",
            "price_",
            &mut problems,
        );
        validate_optional_prefixed_id(
            self.pass_price_id.as_deref(),
            "STRIPE_PASS_PRICE_ID",
            "price_",
            &mut problems,
        );
        validate_optional_prefixed_id(
            self.starter_pass_price_id.as_deref(),
            "STRIPE_STARTER_PASS_PRICE_ID",
            "price_",
            &mut problems,
        );
        validate_optional_prefixed_id(
            self.topup_price_id.as_deref(),
            "STRIPE_TOPUP_PRICE_ID",
            "price_",
            &mut problems,
        );
        validate_optional_prefixed_id(
            self.portal_config_id.as_deref(),
            "STRIPE_PORTAL_CONFIG_ID",
            "bpc_",
            &mut problems,
        );
        if let Some(ref err) = self.automatic_tax_error {
            problems.push(err.clone());
        }
        if let Some(ref err) = self.devnet_sandbox_error {
            problems.push(err.clone());
        }
        if self.devnet_sandbox && self.is_live_key() {
            problems.push(
                "S3NOMI_DEVNET=true requires a Stripe sandbox test key (sk_test_/rk_test_ or STRIPE_TEST_SECRET_KEY); refusing live Stripe key in devnet"
                    .into(),
            );
        }
        if let Some(ref raw_pk) = self.publishable_key {
            let pk = raw_pk.trim();
            if raw_pk == INVALID_UTF8_SENTINEL {
                problems.push("STRIPE_PUBLISHABLE_KEY contains invalid non-UTF-8 bytes".into());
            } else if !is_visible_ascii_token(pk) {
                problems.push(
                    "STRIPE_PUBLISHABLE_KEY must contain only visible ASCII characters without whitespace"
                        .into(),
                );
            } else if !(pk.starts_with("pk_live_") || pk.starts_with("pk_test_")) {
                problems.push("STRIPE_PUBLISHABLE_KEY must start with pk_live_ or pk_test_".into());
            } else if crate::legal::sanitize_stripe_publishable_key(pk).is_none() {
                problems.push(
                    "STRIPE_PUBLISHABLE_KEY is incomplete or uses a placeholder value".into(),
                );
            } else {
                if self.devnet_sandbox && pk.starts_with("pk_live_") {
                    problems.push(
                        "S3NOMI_DEVNET=true requires a Stripe sandbox publishable key (pk_test_ or STRIPE_TEST_PUBLISHABLE_KEY); refusing pk_live_ in devnet"
                            .into(),
                    );
                }
                if self.is_live_key() && pk.starts_with("pk_test_") {
                    problems.push(
                        "STRIPE_PUBLISHABLE_KEY (pk_test_) does not match live STRIPE_SECRET_KEY"
                            .into(),
                    );
                } else if self.is_test_key() && pk.starts_with("pk_live_") {
                    problems.push(
                        "STRIPE_PUBLISHABLE_KEY (pk_live_) does not match test STRIPE_SECRET_KEY"
                            .into(),
                    );
                }
            }
        }
        if self.site_url == INVALID_UTF8_SENTINEL {
            problems.push("SITE_URL contains invalid non-UTF-8 bytes".into());
        } else if !(self.site_url.starts_with("http://") || self.site_url.starts_with("https://")) {
            problems.push("SITE_URL must start with http:// or https://".into());
        } else if let Err(e) = validate_origin_base_url(&self.site_url, "SITE_URL") {
            problems.push(e);
        }
        if self.api_base == INVALID_UTF8_SENTINEL {
            problems.push("STRIPE_API_BASE contains invalid non-UTF-8 bytes".into());
        } else if !(self.api_base.starts_with("http://") || self.api_base.starts_with("https://")) {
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
            problems
                .push("SITE_URL points at localhost or a non-public address in production".into());
        }
        if self.api_base.trim_end_matches('/') != DEFAULT_STRIPE_API_BASE {
            problems.push("STRIPE_API_BASE must be https://api.stripe.com in production".into());
        }
        if let Some(k) = self.secret_key_str()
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
        if self.webhook_secret_str() == Some(INSECURE_STAGING_WEBHOOK_SECRET) {
            problems.push(
                "STRIPE_WEBHOOK_SECRET uses the hardcoded staging secret in production".into(),
            );
        }
        if let Some(ref pk) = self.publishable_key
            && pk != INVALID_UTF8_SENTINEL
            && pk.trim().starts_with("pk_test_")
        {
            problems.push("STRIPE_PUBLISHABLE_KEY is a test-mode key in production".into());
        }
        problems
    }

    /// Production-edge checks for public HTTPS devnet alpha mode (`LEPTOS_ENV=PROD` +
    /// `S3NOMI_DEVNET=true`):
    /// - Enforces non-loopback `https://` `SITE_URL` and default `STRIPE_API_BASE`.
    /// - Unconditionally rejects any live Stripe key (`sk_live_`, `rk_live_`, `pk_live_`).
    /// - Allows either an empty Stripe secret key (for `skip_stripe`-only invite testing) OR
    ///   Stripe Sandbox test keys (`sk_test_`/`rk_test_`) paired with a valid non-demo `whsec_`
    ///   webhook secret (and optional `pk_test_` publishable key + `price_` IDs).
    /// - Allows `STRIPE_AUTOMATIC_TAX` to be either `true` or `false`.
    pub fn validate_production_devnet_alpha(&self) -> Vec<String> {
        let mut problems = self.validate();
        let allow_empty_stripe = self.secret_key_str().is_none() && self.secret_key_error.is_none();
        if allow_empty_stripe {
            problems.retain(|p| {
                p != "STRIPE_SECRET_KEY is not set" && p != "STRIPE_WEBHOOK_SECRET is not set"
            });
        }
        if !self.site_url.starts_with("https://") {
            problems.push("SITE_URL must be https:// in production".into());
        }
        if site_url_points_to_local_or_private(&self.site_url) {
            problems
                .push("SITE_URL points at localhost or a non-public address in production".into());
        }
        if self.api_base.trim_end_matches('/') != DEFAULT_STRIPE_API_BASE {
            problems.push("STRIPE_API_BASE must be https://api.stripe.com in production".into());
        }
        if let Some(k) = self.secret_key_str()
            && k != INVALID_UTF8_SENTINEL
        {
            if k.starts_with("sk_live_") || k.starts_with("rk_live_") {
                problems.push(
                    "S3NOMI_DEVNET=true requires a Stripe sandbox test key (sk_test_/rk_test_ or STRIPE_TEST_SECRET_KEY); refusing live Stripe key in devnet"
                        .into(),
                );
            } else if !(k.starts_with("sk_test_") || k.starts_with("rk_test_")) {
                problems.push(
                    "STRIPE_SECRET_KEY must start with sk_test_ or rk_test_ in devnet alpha mode"
                        .into(),
                );
            }
        }
        if self.webhook_secret_str() == Some(INSECURE_STAGING_WEBHOOK_SECRET) {
            problems.push(
                "STRIPE_WEBHOOK_SECRET uses the hardcoded staging secret in production".into(),
            );
        }
        if let Some(ref pk) = self.publishable_key
            && pk != INVALID_UTF8_SENTINEL
            && pk.trim().starts_with("pk_live_")
        {
            problems.push(
                "S3NOMI_DEVNET=true requires a Stripe sandbox publishable key (pk_test_ or STRIPE_TEST_PUBLISHABLE_KEY); refusing pk_live_ in devnet"
                    .into(),
            );
        }
        problems
    }
}

const BETA_INVITE_CODE_MAX_BYTES: usize = 256;

/// Reads `S3NOMI_ALPHA_INVITE_CODE_FILE` via `O_NOFOLLOW` non-symlink regular-file I/O
/// bounded to `4,096` bytes into `Zeroizing<Vec<u8>>`.
fn read_beta_invite_file_zeroizing(path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    crate::orders::read_secret_file_zeroizing(path, "S3NOMI_ALPHA_INVITE_CODE_FILE")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteMatch {
    Invalid,
    MultiUse,
    SingleUse,
}

#[derive(Clone)]
struct BetaInviteVerifier {
    hash_key: Zeroizing<[u8; 32]>,
    entries: Vec<(Zeroizing<[u8; 32]>, bool)>,
}

impl std::fmt::Debug for BetaInviteVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BetaInviteVerifier")
            .field("hash_key", &"[REDACTED]")
            .field("entries", &"[REDACTED]")
            .finish()
    }
}

fn compile_invite_verifier(raw_csv: &str) -> Result<Option<Arc<BetaInviteVerifier>>, String> {
    let mut parsed_entries: Vec<(&str, bool)> = Vec::new();
    let mut seen_codes: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for token in raw_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if token.len() > BETA_INVITE_CODE_MAX_BYTES || token.bytes().any(|b| b.is_ascii_control()) {
            return Err(
                "S3NOMI_ALPHA_INVITE_CODE entries must be 1..=256 bytes without ASCII control characters"
                    .into(),
            );
        }
        let (code, single_use) = if let Some(rest) = token.strip_prefix("once:") {
            let trimmed_code = rest.trim();
            if trimmed_code.is_empty() {
                return Err("S3NOMI_ALPHA_INVITE_CODE once: entry must not be empty".into());
            }
            (trimmed_code, true)
        } else {
            (token, false)
        };
        if !seen_codes.insert(code) {
            return Err("S3NOMI_ALPHA_INVITE_CODE contains duplicate invite code entries".into());
        }
        parsed_entries.push((code, single_use));
    }
    if parsed_entries.is_empty() {
        return Ok(None);
    }
    let mut hash_key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(hash_key.as_mut())
        .map_err(|e| format!("CSPRNG failed while initializing beta invite verifier: {e}"))?;
    let mut entries = Vec::with_capacity(parsed_entries.len());
    for (code, single_use) in parsed_entries {
        let mut hash = blake3::keyed_hash(&hash_key, code.as_bytes());
        let digest = Zeroizing::new(*hash.as_bytes());
        hash.zeroize();
        entries.push((digest, single_use));
    }
    Ok(Some(Arc::new(BetaInviteVerifier { hash_key, entries })))
}

fn parse_bool_env_flag(
    lookup_res: Result<Option<Zeroizing<String>>, String>,
    env_name: &str,
) -> Result<bool, String> {
    match lookup_res {
        Ok(None) => Ok(false),
        Ok(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
                Ok(false)
            } else if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
                Ok(true)
            } else {
                Err(format!("{env_name} must be 1/true or 0/false"))
            }
        }
        Err(_) => Err(format!("{env_name} contains invalid non-UTF-8 bytes")),
    }
}

fn parse_checkout_paused_flag(
    lookup_res: Result<Option<Zeroizing<String>>, String>,
) -> Result<bool, String> {
    parse_bool_env_flag(lookup_res, "S3NOMI_CHECKOUT_PAUSED")
}

fn push_gate_error(slot: &mut Option<String>, msg: String) {
    match slot {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&msg);
        }
        None => *slot = Some(msg),
    }
}

/// Optional closed-beta / devnet-alpha launch gate controlling new-account checkout pauses
/// (`S3NOMI_CHECKOUT_PAUSED`) and constant-time invite verification (`S3NOMI_ALPHA_INVITE_CODE_FILE`
/// / `S3NOMI_ALPHA_INVITE_CODE`). When `S3NOMI_DEVNET=true`, invitation-only mode is automatically
/// enabled and `once:<CODE>` single-use entries are supported alongside shared codes.
/// Defaults to general availability (`is_paused() == false`, `is_invite_required() == false`).
#[derive(Clone, Default)]
pub struct BetaCheckoutGate {
    checkout_paused: bool,
    devnet_mode: bool,
    invite_required: bool,
    verifier: Option<Arc<BetaInviteVerifier>>,
    config_error: Option<String>,
}

impl std::fmt::Debug for BetaCheckoutGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BetaCheckoutGate")
            .field("checkout_paused", &self.checkout_paused)
            .field("devnet_mode", &self.devnet_mode)
            .field("invite_required", &self.invite_required)
            .field("verifier", &self.verifier.as_ref().map(|_| "[REDACTED]"))
            .field("config_error", &self.config_error)
            .finish()
    }
}

impl BetaCheckoutGate {
    pub fn from_env() -> Self {
        Self::from_env_with(crate::orders::read_utf8_env_zeroizing)
    }

    pub fn from_env_with<F>(lookup: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
    {
        Self::from_env_and_file_with(lookup, read_beta_invite_file_zeroizing)
    }

    pub fn from_env_and_file_with<F, R>(mut lookup: F, mut read_file: R) -> Self
    where
        F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
        R: FnMut(&str) -> Result<Zeroizing<Vec<u8>>, String>,
    {
        let mut config_error = None;
        let mut checkout_paused = match parse_checkout_paused_flag(lookup("S3NOMI_CHECKOUT_PAUSED"))
        {
            Ok(paused) => paused,
            Err(err) => {
                push_gate_error(&mut config_error, err);
                true
            }
        };
        let devnet_mode = match parse_bool_env_flag(lookup("S3NOMI_DEVNET"), "S3NOMI_DEVNET") {
            Ok(devnet) => devnet,
            Err(err) => {
                push_gate_error(&mut config_error, err);
                checkout_paused = true;
                false
            }
        };

        let mut saw_whitespace_only_env = false;
        let mut saw_file_path = false;
        let has_alpha_env_or_file =
            matches!(lookup("S3NOMI_ALPHA_INVITE_CODE"), Ok(Some(_)) | Err(_))
                || matches!(
                    lookup("S3NOMI_ALPHA_INVITE_CODE_FILE"),
                    Ok(Some(_)) | Err(_)
                );
        let (active_env_var, active_file_var) = if has_alpha_env_or_file {
            ("S3NOMI_ALPHA_INVITE_CODE", "S3NOMI_ALPHA_INVITE_CODE_FILE")
        } else {
            // Undocumented rolling-upgrade compatibility shim for hosts still exporting legacy names.
            ("S3NOMI_BETA_INVITE_CODE", "S3NOMI_BETA_INVITE_CODE_FILE")
        };
        let resolved = crate::orders::resolve_secret_env_or_file_with(
            active_env_var,
            active_file_var,
            |k| {
                let v = lookup(k)?;
                if k == active_env_var
                    && matches!(v.as_deref(), Some(s) if !s.is_empty() && s.trim().is_empty())
                {
                    saw_whitespace_only_env = true;
                }
                if k == active_file_var && matches!(v.as_deref(), Some(s) if !s.is_empty()) {
                    saw_file_path = true;
                }
                Ok(v)
            },
            |path, _var| read_file(path),
        );

        let (invite_required, verifier) = match resolved {
            Err(err) => {
                push_gate_error(&mut config_error, err);
                (true, None)
            }
            _ if saw_whitespace_only_env => {
                push_gate_error(
                    &mut config_error,
                    "S3NOMI_ALPHA_INVITE_CODE must contain at least one non-empty invite code when set"
                        .into(),
                );
                (true, None)
            }
            Ok(Some(raw_csv)) => match compile_invite_verifier(&raw_csv) {
                Ok(Some(v)) => (true, Some(v)),
                Ok(None) => {
                    let msg = if saw_file_path {
                        "S3NOMI_ALPHA_INVITE_CODE_FILE must contain at least one non-empty invite code"
                    } else {
                        "S3NOMI_ALPHA_INVITE_CODE must contain at least one non-empty invite code when set"
                    };
                    push_gate_error(&mut config_error, msg.into());
                    (true, None)
                }
                Err(err) => {
                    push_gate_error(&mut config_error, err);
                    (true, None)
                }
            },
            Ok(None) => (devnet_mode, None),
        };

        Self {
            checkout_paused,
            devnet_mode,
            invite_required,
            verifier,
            config_error,
        }
    }

    pub fn with_paused(paused: bool) -> Self {
        Self {
            checkout_paused: paused,
            ..Self::default()
        }
    }

    pub fn from_codes_csv(paused: bool, raw_csv: &str) -> Result<Self, String> {
        Self::with_devnet_codes_csv(paused, false, raw_csv)
    }

    pub fn with_devnet_codes_csv(
        paused: bool,
        devnet_mode: bool,
        raw_csv: &str,
    ) -> Result<Self, String> {
        if raw_csv.is_empty() {
            return Ok(Self {
                checkout_paused: paused,
                devnet_mode,
                invite_required: devnet_mode,
                verifier: None,
                config_error: None,
            });
        }
        let Some(verifier) = compile_invite_verifier(raw_csv)? else {
            return Err(
                "S3NOMI_ALPHA_INVITE_CODE must contain at least one non-empty invite code when set"
                    .into(),
            );
        };
        Ok(Self {
            checkout_paused: paused,
            devnet_mode,
            invite_required: true,
            verifier: Some(verifier),
            config_error: None,
        })
    }

    pub fn is_paused(&self) -> bool {
        self.checkout_paused
    }

    pub fn is_devnet_mode(&self) -> bool {
        self.devnet_mode
    }

    pub fn is_invite_required(&self) -> bool {
        self.invite_required
    }

    pub fn has_configured_verifier(&self) -> bool {
        self.verifier.is_some()
    }

    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(err) = &self.config_error {
            Err(err.clone())
        } else {
            Ok(())
        }
    }

    /// Constant-time classification over keyed 32-byte BLAKE3 digests of configured invite codes,
    /// distinguishing shared multi-use codes from `once:` single-use entries.
    pub fn classify_invite_code(&self, candidate: &str) -> InviteMatch {
        if self.config_error.is_some() {
            return InviteMatch::Invalid;
        }
        if !self.invite_required {
            return InviteMatch::MultiUse;
        }
        let Some(v) = &self.verifier else {
            return InviteMatch::Invalid;
        };
        let trimmed = candidate.trim();
        let valid_shape = subtle::Choice::from(
            (!trimmed.is_empty()
                && trimmed.len() <= BETA_INVITE_CODE_MAX_BYTES
                && !trimmed.bytes().any(|b| b.is_ascii_control())) as u8,
        );
        let mut hash = blake3::keyed_hash(&v.hash_key, trimmed.as_bytes());
        let cand_digest = Zeroizing::new(*hash.as_bytes());
        hash.zeroize();
        let mut matched_multi = subtle::Choice::from(0u8);
        let mut matched_single = subtle::Choice::from(0u8);
        for (d, single_use) in &v.entries {
            let eq = d.as_slice().ct_eq(cand_digest.as_slice());
            let is_single = subtle::Choice::from(*single_use as u8);
            matched_single |= eq & is_single;
            matched_multi |= eq & !is_single;
        }
        if bool::from(matched_multi & valid_shape) {
            InviteMatch::MultiUse
        } else if bool::from(matched_single & valid_shape) {
            InviteMatch::SingleUse
        } else {
            InviteMatch::Invalid
        }
    }

    /// Constant-time verification over keyed 32-byte BLAKE3 digests of configured invite codes.
    /// Fails closed whenever configuration is invalid or an invite verifier is absent while required.
    pub fn verify_invite_code(&self, candidate: &str) -> bool {
        !matches!(self.classify_invite_code(candidate), InviteMatch::Invalid)
    }
}

/// Metadata key stamped onto Stripe Checkout Sessions, PaymentIntents, Subscriptions, and Invoices
/// holding **only** the keyed-BLAKE3 hex digest (never the raw invite code) of a `once:<CODE>`
/// single-use invitation so it is permanently burned on paid settlement and never on abandonment.
pub const ONCE_INVITE_DIGEST_META_KEY: &str = "s3nomi_once_invite_digest";

/// In-memory TTL for a reserved `once:<CODE>` single-use invitation while awaiting Stripe checkout
/// payment completion or cancellation/expiration.
pub const PENDING_ONCE_INVITE_TTL: Duration = Duration::from_secs(30 * 60);

const MAX_PENDING_ONCE_INVITES: usize = 4_096;

/// Immutable Stripe dispute-evidence metadata keys confirming explicit pre-checkout scrollwrap +
/// clickwrap Terms of Service acceptance and unconditional final-sale refund waiver.
pub const TOS_ACCEPTED_META_KEY: &str = "s3nomi_tos_accepted";
pub const TOS_VERSION_META_KEY: &str = "s3nomi_tos_version";
pub const REFUND_WAIVER_META_KEY: &str = "s3nomi_refund_waiver";
pub const REFUND_WAIVER_META_VALUE: &str = "final_non_refundable_scrollwrap";

fn append_tos_evidence_metadata(form: &mut Vec<(String, String)>, nested_prefix: Option<&str>) {
    let tos_ver = crate::legal::UPDATED_ISO;
    form.push((format!("metadata[{TOS_ACCEPTED_META_KEY}]"), "true".into()));
    form.push((format!("metadata[{TOS_VERSION_META_KEY}]"), tos_ver.into()));
    form.push((
        format!("metadata[{REFUND_WAIVER_META_KEY}]"),
        REFUND_WAIVER_META_VALUE.into(),
    ));
    if let Some(pfx) = nested_prefix {
        form.push((format!("{pfx}[{TOS_ACCEPTED_META_KEY}]"), "true".into()));
        form.push((format!("{pfx}[{TOS_VERSION_META_KEY}]"), tos_ver.into()));
        form.push((
            format!("{pfx}[{REFUND_WAIVER_META_KEY}]"),
            REFUND_WAIVER_META_VALUE.into(),
        ));
    }
}

/// Metadata key stamped onto Payment Element `PaymentIntent`s (and `Subscription`s) holding the
/// 256-bit (43-char base64url) bearer capability token required to poll `/api/order-status` or
/// claim `AWS_SECRET_ACCESS_KEY` on `/welcome`.
pub const PAYMENT_ELEMENT_CLAIM_CAP_META_KEY: &str = "s3nomi_claim_cap";

fn is_valid_claim_cap_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a Payment Element capability session identifier (`pei_{live|test}_{43_b64url}_{pi_id}`),
/// returning `(is_live, claim_cap_43, payment_intent_id)`.
pub fn parse_payment_element_session_id(id: &str) -> Option<(bool, &str, &str)> {
    let trimmed = id.trim();
    if trimmed.len() > 128 {
        return None;
    }
    let (is_live, rest) = if let Some(r) = trimmed.strip_prefix("pei_live_") {
        (true, r)
    } else {
        let r = trimmed.strip_prefix("pei_test_")?;
        (false, r)
    };
    if rest.len() < 48 || rest.as_bytes().get(43) != Some(&b'_') {
        return None;
    }
    let cap = &rest[..43];
    let pi_id = &rest[44..];
    if !is_valid_claim_cap_43(cap) || !is_valid_stripe_payment_intent_id(pi_id) {
        return None;
    }
    Some((is_live, cap, pi_id))
}

pub fn is_valid_payment_element_session_id(id: &str) -> bool {
    parse_payment_element_session_id(id).is_some()
}

pub fn is_valid_stripe_payment_element_session_id(cfg: &StripeConfig, session_id: &str) -> bool {
    let Some((is_live_sid, _, _)) = parse_payment_element_session_id(session_id) else {
        return false;
    };
    if cfg.is_live_key() && !is_live_sid {
        return false;
    }
    if cfg.is_test_key() && is_live_sid {
        return false;
    }
    true
}

pub fn is_valid_stripe_claim_session_id(cfg: &StripeConfig, session_id: &str) -> bool {
    is_valid_stripe_checkout_session_id(cfg, session_id)
        || is_valid_stripe_payment_element_session_id(cfg, session_id)
}

fn verify_payment_element_claim_cap_ct(expected_cap: &str, actual_cap: &str) -> bool {
    expected_cap.len() == 43
        && actual_cap.len() == 43
        && bool::from(expected_cap.as_bytes().ct_eq(actual_cap.as_bytes()))
}

pub fn reconstruct_payment_element_session_id_from_meta(
    meta_sources: &[&serde_json::Value],
    payment_intent_id: Option<&str>,
    livemode: Option<bool>,
    cfg: Option<&StripeConfig>,
) -> Option<String> {
    if let Some(explicit) = non_empty_field(meta_sources, "session_id")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|id| is_valid_checkout_session_id(id))
    {
        return Some(explicit.to_owned());
    }
    let cap = non_empty_field(meta_sources, PAYMENT_ELEMENT_CLAIM_CAP_META_KEY)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|c| is_valid_claim_cap_43(c))?;
    let pi_id = payment_intent_id
        .map(str::trim)
        .filter(|id| is_valid_stripe_payment_intent_id(id))?;
    let is_live = livemode.or_else(|| {
        cfg.and_then(|c| {
            if c.is_live_key() {
                Some(true)
            } else if c.is_test_key() {
                Some(false)
            } else {
                None
            }
        })
    })?;
    let mode_tag = if is_live { "live" } else { "test" };
    let candidate = format!("pei_{mode_tag}_{cap}_{pi_id}");
    is_valid_payment_element_session_id(&candidate).then_some(candidate)
}

/// Validates that `id` is a syntactically well-formed Checkout Session (`cs_` prefix) or
/// 256-bit Payment Element capability identifier (`pei_{live|test}_{43_b64url}_{pi_id}`),
/// length `4..=128`, ASCII `[A-Za-z0-9_-]`. Rejects bare `pi_*`, `evt_*`, and `in_*` references so
/// non-secret payment/event/invoice IDs can never be used as bearer capability tokens on `/welcome`.
pub fn is_valid_checkout_session_id(id: &str) -> bool {
    let trimmed = id.trim();
    (trimmed.len() >= 4
        && trimmed.len() <= 128
        && trimmed.starts_with("cs_")
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        || is_valid_payment_element_session_id(trimmed)
}

pub const DEVNET_SKIP_SESSION_PREFIX: &str = "cs_test_skip_";

pub fn is_valid_devnet_skip_session_id(sid: &str) -> bool {
    let trimmed = sid.trim();
    trimmed.len() == DEVNET_SKIP_SESSION_PREFIX.len() + 43
        && trimmed
            .strip_prefix(DEVNET_SKIP_SESSION_PREFIX)
            .is_some_and(is_valid_claim_cap_43)
}

pub fn mint_devnet_skip_session_id() -> Result<String, String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut())
        .map_err(|e| format!("CSPRNG failed minting devnet skip session_id: {e}"))?;
    let cap = crate::vault_kit::encode_base64url_nopad(raw.as_ref())
        .map_err(|e| format!("base64url encoding failed for devnet skip session_id: {e}"))?;
    Ok(format!("{DEVNET_SKIP_SESSION_PREFIX}{}", cap.as_str()))
}

/// Validates that `session_id` is eligible for an outbound `GET /v1/checkout/sessions/{id}` call to Stripe:
/// requires `cs_live_` or `cs_test_` prefix, total length `20..=128`, ASCII `[A-Za-z0-9_-]`, and
/// live/test prefix alignment with `cfg.secret_key`. Never permits `cs_test_skip_*` devnet skip tokens.
pub fn is_valid_stripe_checkout_session_id(cfg: &StripeConfig, session_id: &str) -> bool {
    let sid = session_id.trim();
    if sid.starts_with(DEVNET_SKIP_SESSION_PREFIX) {
        return false;
    }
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

/// Fixed stack-allocated canonical representation of a client IP prefix (`ZeroizeOnDrop`),
/// ensuring zero plaintext client IP `String` allocations persist on the heap or in rate-limit maps:
/// - `0x00` (`len = 1`): fallback `"global"` bucket when no client IP is provided,
/// - `0x01` (`len = 1`): loopback (`127.0.0.0/8`, `::1`, or `::ffff:127.0.0.0/104`),
/// - `0x04 || ipv4_4B` (`len = 5`): canonical IPv4 `/32` (including IPv4-mapped IPv6),
/// - `0x06 || ipv6_net64_8B` (`len = 9`): non-loopback IPv6 `/64` prefix,
/// - `0x02 || blake3_8B` (`len = 9`): unparseable non-empty label isolated from all IP families.
#[derive(Clone, PartialEq, Eq)]
pub struct CanonicalClientIp {
    buf: [u8; 9],
    len: u8,
}

impl Zeroize for CanonicalClientIp {
    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.len.zeroize();
    }
}

impl Drop for CanonicalClientIp {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CanonicalClientIp {}

impl std::fmt::Debug for CanonicalClientIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CanonicalClientIp")
            .field(&"[REDACTED]")
            .finish()
    }
}

impl CanonicalClientIp {
    /// Canonical fallback bucket when no client IP key is supplied.
    pub fn global() -> Self {
        let mut buf = [0u8; 9];
        buf[0] = 0x00;
        Self { buf, len: 1 }
    }

    /// Canonical loopback representation (`127.0.0.1` / `::1`).
    pub fn loopback() -> Self {
        let mut buf = [0u8; 9];
        buf[0] = 0x01;
        Self { buf, len: 1 }
    }

    /// Normalizes an `IpAddr` into a fixed stack prefix: collapses IPv4-mapped IPv6 via
    /// `to_canonical()`, unifies loopback to `0x01`, preserves IPv4 `/32`, and masks non-loopback
    /// IPv6 addresses to `/64` so attackers cannot rotate interface IDs within a `/64`.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    Self::loopback()
                } else {
                    let mut buf = [0u8; 9];
                    buf[0] = 0x04;
                    buf[1..5].copy_from_slice(&v4.octets());
                    Self { buf, len: 5 }
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    Self::loopback()
                } else {
                    let mut buf = [0u8; 9];
                    buf[0] = 0x06;
                    buf[1..9].copy_from_slice(&v6.octets()[..8]);
                    Self { buf, len: 9 }
                }
            }
        }
    }

    /// Parses a client IP literal or normalized `/64` IPv6 CIDR string on the stack without
    /// allocating a `String`.
    pub fn parse_str(raw: &str) -> Self {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("global") {
            return Self::global();
        }
        if let Some(prefix) = s.strip_suffix("/64")
            && let Ok(v6) = prefix.trim().parse::<std::net::Ipv6Addr>()
            && v6.to_ipv4_mapped().is_none()
        {
            return Self::from_ip(IpAddr::V6(v6));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Self::from_ip(ip);
        }
        let mut hash = blake3::hash(s.as_bytes());
        let mut buf = [0u8; 9];
        buf[0] = 0x02;
        buf[1..9].copy_from_slice(&hash.as_bytes()[..8]);
        hash.zeroize();
        Self { buf, len: 9 }
    }

    /// Returns the exact canonical byte slice (`1`, `5`, or `9` bytes).
    pub fn as_bytes(&self) -> &[u8] {
        let n = (self.len as usize).min(self.buf.len());
        &self.buf[..n]
    }

    /// Returns `true` when this canonical key represents a loopback peer (`127.0.0.0/8` / `::1`).
    pub fn is_loopback(&self) -> bool {
        self.len == 1 && self.buf[0] == 0x01
    }
}

impl From<IpAddr> for CanonicalClientIp {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<&str> for CanonicalClientIp {
    fn from(raw: &str) -> Self {
        Self::parse_str(raw)
    }
}

/// Accepts `&CanonicalClientIp`, `CanonicalClientIp`, `IpAddr`, or `&str` cleanly without forcing
/// callers to allocate plaintext IP strings.
pub trait IntoCanonicalClientIp {
    fn into_canonical_client_ip(self) -> CanonicalClientIp;
}

impl IntoCanonicalClientIp for CanonicalClientIp {
    fn into_canonical_client_ip(self) -> CanonicalClientIp {
        self
    }
}

impl IntoCanonicalClientIp for &CanonicalClientIp {
    fn into_canonical_client_ip(self) -> CanonicalClientIp {
        self.clone()
    }
}

impl IntoCanonicalClientIp for IpAddr {
    fn into_canonical_client_ip(self) -> CanonicalClientIp {
        CanonicalClientIp::from_ip(self)
    }
}

impl IntoCanonicalClientIp for &str {
    fn into_canonical_client_ip(self) -> CanonicalClientIp {
        CanonicalClientIp::parse_str(self)
    }
}

/// Canonical per-client rate-limit key injected by Axum middleware (stack `CanonicalClientIp`,
/// zeroized on drop with redacted `Debug`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRateKey(pub CanonicalClientIp);

impl Zeroize for ClientRateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ClientRateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ClientRateKey {}

/// Normalizes an `IpAddr` into a canonical fixed-byte prefix without allocating a `String`.
pub fn normalize_canonical_client_ip(ip: IpAddr) -> CanonicalClientIp {
    CanonicalClientIp::from_ip(ip)
}

/// Parsed IPv4 or IPv6 CIDR range allowed to supply `X-Real-IP` / rightmost `X-Forwarded-For`
/// client IP headers (`S3NOMI_TRUSTED_PROXY_CIDRS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustedProxyCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl TrustedProxyCidr {
    /// Parses a single CIDR (`100.64.0.0/10`, `2001:db8::/32`) or bare IP (`100.64.0.1`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty CIDR entry".into());
        }
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str.parse().map_err(|e| {
            format!("invalid IP address '{addr_str}' in S3NOMI_TRUSTED_PROXY_CIDRS: {e}")
        })?;
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    None => 32u8,
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&n| (1..=32).contains(&n))
                        .ok_or_else(|| {
                            format!(
                                "invalid IPv4 prefix '/{p}' in S3NOMI_TRUSTED_PROXY_CIDRS (expected /1..=/32)"
                            )
                        })?,
                };
                let mask = u32::MAX << (32 - prefix);
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    None => 128u8,
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&n| (1..=128).contains(&n))
                        .ok_or_else(|| {
                            format!(
                                "invalid IPv6 prefix '/{p}' in S3NOMI_TRUSTED_PROXY_CIDRS (expected /1..=/128)"
                            )
                        })?,
                };
                let mask = u128::MAX << (128 - prefix);
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

/// Parses a comma-separated `S3NOMI_TRUSTED_PROXY_CIDRS` value into validated CIDR entries.
/// An empty/unset value yields an empty slice (loopback-only proxy trust).
pub fn parse_trusted_proxy_cidrs(raw: &str) -> Result<Vec<TrustedProxyCidr>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        out.push(TrustedProxyCidr::parse(item)?);
    }
    Ok(out)
}

/// Reads and validates `S3NOMI_TRUSTED_PROXY_CIDRS` from the process environment.
/// Returns an error message on malformed CIDR syntax so startup validation fails closed.
pub fn validate_trusted_proxy_cidrs_from_env() -> Result<(), String> {
    match crate::orders::read_utf8_env_zeroizing("S3NOMI_TRUSTED_PROXY_CIDRS") {
        Ok(None) => Ok(()),
        Ok(Some(raw)) => parse_trusted_proxy_cidrs(&raw).map(|_| ()),
        Err(_) => Err("S3NOMI_TRUSTED_PROXY_CIDRS contains invalid non-UTF-8 bytes".into()),
    }
}

fn configured_trusted_proxy_cidrs() -> &'static [TrustedProxyCidr] {
    static CIDRS: std::sync::OnceLock<Vec<TrustedProxyCidr>> = std::sync::OnceLock::new();
    CIDRS
        .get_or_init(|| {
            let Ok(Some(raw)) =
                crate::orders::read_utf8_env_zeroizing("S3NOMI_TRUSTED_PROXY_CIDRS")
            else {
                return Vec::new();
            };
            parse_trusted_proxy_cidrs(&raw).unwrap_or_default()
        })
        .as_slice()
}

/// Extracts a spoof-resistant canonical client IP using an explicit slice of additional
/// `trusted_proxy_cidrs` (loopback peers are always trusted). Direct untrusted peers always
/// use their socket IP.
///
/// Defends against HTTP multi-header rate-limit bypass (`HeaderMap::get` reading an attacker-injected
/// first header ahead of a proxy-appended second header) by inspecting only the **last** header
/// instance and strictly parsing only the immediate rightmost `X-Forwarded-For` hop.
pub fn extract_canonical_client_ip_with_trusted_proxies(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxy_cidrs: &[TrustedProxyCidr],
) -> CanonicalClientIp {
    if let Some(peer) = peer_addr {
        let peer_ip = peer.ip().to_canonical();
        let is_trusted_proxy =
            peer_ip.is_loopback() || trusted_proxy_cidrs.iter().any(|c| c.contains(peer_ip));
        if !is_trusted_proxy {
            return CanonicalClientIp::from_ip(peer.ip());
        }
    }
    if let Some(last_real_ip) = headers.get_all("x-real-ip").iter().next_back()
        && let Ok(raw) = last_real_ip.to_str()
        && let Ok(real_ip) = raw.trim().parse::<IpAddr>()
    {
        return CanonicalClientIp::from_ip(real_ip);
    }
    if let Some(last_xff) = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .find(|s| !s.is_empty())
        && let Some(rightmost_hop) = last_xff.rsplit(',').next()
        && let Ok(ip) = rightmost_hop.trim().parse::<IpAddr>()
    {
        return CanonicalClientIp::from_ip(ip);
    }
    peer_addr
        .map(|a| CanonicalClientIp::from_ip(a.ip()))
        .unwrap_or_else(CanonicalClientIp::loopback)
}

/// Extracts a spoof-resistant canonical client IP: `X-Real-IP` / `X-Forwarded-For` are trusted
/// **only** when the TCP peer is loopback (e.g. local Caddy reverse proxy with `trusted_proxies_strict`),
/// matches an opt-in CIDR in `S3NOMI_TRUSTED_PROXY_CIDRS` (e.g. split-host WireGuard `100.64.0.0/10`),
/// or is absent in unit tests. Direct untrusted peers always use their socket IP.
pub fn extract_canonical_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> CanonicalClientIp {
    extract_canonical_client_ip_with_trusted_proxies(
        headers,
        peer_addr,
        configured_trusted_proxy_cidrs(),
    )
}

fn generate_ephemeral_ip_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(key.as_mut())
        .expect("OS CSPRNG getrandom failed while generating ephemeral IP rate-limit key");
    key
}

fn keyed_blake3_digest_16(key: &[u8; 32], canonical_bytes: &[u8]) -> [u8; 16] {
    let mut hash = blake3::keyed_hash(key, canonical_bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    hash.zeroize();
    out
}

struct EphemeralIpHasher {
    current_key: Zeroizing<[u8; 32]>,
    rotated_at: Instant,
    prev_key: Option<(Zeroizing<[u8; 32]>, Instant)>,
}

impl Drop for EphemeralIpHasher {
    fn drop(&mut self) {
        self.current_key.zeroize();
        if let Some((ref mut pk, _)) = self.prev_key {
            pk.zeroize();
        }
        self.prev_key = None;
    }
}

impl EphemeralIpHasher {
    fn new_at(now: Instant) -> Self {
        Self {
            current_key: generate_ephemeral_ip_key(),
            rotated_at: now,
            prev_key: None,
        }
    }

    fn expire_prev_if_needed(&mut self, now: Instant) {
        if let Some((ref mut old_k, prev_rotated_at)) = self.prev_key
            && now.saturating_duration_since(prev_rotated_at) >= EPHEMERAL_IP_KEY_OVERLAP_TTL
        {
            old_k.zeroize();
            self.prev_key = None;
        }
    }

    fn rotate_with_key_at(&mut self, fresh_key: Zeroizing<[u8; 32]>, now: Instant) {
        if let Some((ref mut stale, _)) = self.prev_key {
            stale.zeroize();
        }
        let old = std::mem::replace(&mut self.current_key, fresh_key);
        self.prev_key = Some((old, now));
        self.rotated_at = now;
    }

    fn maybe_rotate(&mut self, now: Instant) {
        self.expire_prev_if_needed(now);
        if now.saturating_duration_since(self.rotated_at) >= EPHEMERAL_IP_KEY_ROTATION_INTERVAL {
            self.rotate_with_key_at(generate_ephemeral_ip_key(), now);
        }
    }

    fn hash_pair(&mut self, ip: &CanonicalClientIp, now: Instant) -> ([u8; 16], Option<[u8; 16]>) {
        self.maybe_rotate(now);
        let bytes = ip.as_bytes();
        let curr = keyed_blake3_digest_16(&self.current_key, bytes);
        let prev = self
            .prev_key
            .as_ref()
            .map(|(k, _)| keyed_blake3_digest_16(k, bytes));
        (curr, prev)
    }
}

fn spawn_periodic_idle_sweep<T: Send + 'static>(
    inner: &Arc<Mutex<T>>,
    sweep_fn: fn(&mut T, Instant),
) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(inner);
    handle.spawn(async move {
        let mut interval = tokio::time::interval(IP_BUCKET_SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            let Some(strong) = weak.upgrade() else {
                break;
            };
            let mut guard = strong.lock().unwrap_or_else(|e| e.into_inner());
            sweep_fn(&mut *guard, Instant::now());
        }
    });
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
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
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
    local_probe_burst: f64,
    local_probe_refill_per_sec: f64,
    ip_hasher: EphemeralIpHasher,
    minted_sessions: HashMap<String, Instant>,
    negative_cache: HashMap<String, Instant>,
    pending_once_invites: HashMap<[u8; 32], Instant>,
    local_probe_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    per_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    minted_global: TokenBucket,
    unminted_global: TokenBucket,
}

impl StripeLookupGuardInner {
    fn sweep_idle_at(&mut self, now: Instant) {
        self.ip_hasher.maybe_rotate(now);
        self.minted_sessions.retain(|_, exp| *exp > now);
        self.negative_cache.retain(|_, exp| *exp > now);
        self.pending_once_invites.retain(|_, exp| *exp > now);
        sweep_token_buckets(&mut self.local_probe_ip_buckets, now);
        sweep_token_buckets(&mut self.per_ip_buckets, now);
    }
}

fn sweep_token_buckets<K: Eq + std::hash::Hash>(map: &mut HashMap<K, TokenBucket>, now: Instant) {
    map.retain(|_, b| now.saturating_duration_since(b.last_refill) < IP_BUCKET_IDLE_TTL);
}

fn evict_bucket_map_if_needed<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, TokenBucket>,
    key: &K,
    now: Instant,
) {
    if map.len() >= MAX_IP_BUCKETS && !map.contains_key(key) {
        sweep_token_buckets(map, now);
        if map.len() >= MAX_IP_BUCKETS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, b)| b.last_refill)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
}

fn migrate_token_bucket_if_needed(
    map: &mut HashMap<[u8; 16], TokenBucket>,
    curr_key: [u8; 16],
    prev_key: Option<[u8; 16]>,
    burst: f64,
    refill_per_sec: f64,
    now: Instant,
) {
    if !map.contains_key(&curr_key)
        && let Some(prev_k) = prev_key
        && let Some(mut prev_bucket) = map.remove(&prev_k)
    {
        prev_bucket.refill(burst, refill_per_sec, now);
        if prev_bucket.tokens < burst {
            map.insert(curr_key, prev_bucket);
        }
    }
}

fn try_consume_bucket<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, TokenBucket>,
    key: K,
    burst: f64,
    refill_per_sec: f64,
    now: Instant,
) -> Result<(), u64> {
    evict_bucket_map_if_needed(map, &key, now);
    let b = map
        .entry(key)
        .or_insert_with(|| TokenBucket::new(burst, now));
    b.refill(burst, refill_per_sec, now);
    let retry = b.retry_after_secs(refill_per_sec);
    if retry > 0 {
        return Err(retry.max(1));
    }
    b.tokens -= 1.0;
    Ok(())
}

/// Bounded in-memory guard protecting Stripe's account rate limit (`100 req/s`) and local queue I/O
/// from unauthenticated `GET /api/order-status` and `/welcome` amplification:
/// 1. Tracks locally-minted `cs_*` IDs from `POST /checkout` & `POST /checkout/topup` in a bounded TTL map,
/// 2. Caches `404` (`300s`) and `"open"`/foreign (`5s`) negative lookups in a bounded TTL map,
/// 3. Enforces keyed-BLAKE3 `[u8; 16]` per-IP token buckets on both local order-status probes and
///    outbound Stripe lookups (with `1h` key rotation, `5m` overlap carryover, and `60s` idle sweep),
///    plus isolated global buckets for minted vs un-minted sessions so a distributed botnet probing
///    random `cs_live_*` IDs can never starve legitimate checkouts.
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
        Self::with_limits_at(limits, Instant::now())
    }

    pub fn with_limits_at(limits: StripeLookupRateLimits, now: Instant) -> Self {
        let inner = Arc::new(Mutex::new(StripeLookupGuardInner {
            limits,
            local_probe_burst: 30.0,
            local_probe_refill_per_sec: 1.0,
            ip_hasher: EphemeralIpHasher::new_at(now),
            minted_sessions: HashMap::new(),
            negative_cache: HashMap::new(),
            pending_once_invites: HashMap::new(),
            local_probe_ip_buckets: HashMap::new(),
            per_ip_buckets: HashMap::new(),
            minted_global: TokenBucket::new(limits.minted_burst, now),
            unminted_global: TokenBucket::new(limits.unminted_burst, now),
        }));
        spawn_periodic_idle_sweep(&inner, StripeLookupGuardInner::sweep_idle_at);
        Self { inner }
    }

    pub fn with_local_probe_limits(self, burst: f64, refill_per_sec: f64) -> Self {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.local_probe_burst = burst;
            g.local_probe_refill_per_sec = refill_per_sec;
            g.local_probe_ip_buckets.clear();
        }
        self
    }

    /// Deterministic idle sweep & key rotation hook (also invoked every `60s` in background).
    pub fn sweep_idle_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.sweep_idle_at(now);
    }

    /// Forces an ephemeral keyed-BLAKE3 key rotation at `now` (retaining `prev_key` for `5m`).
    pub fn rotate_ephemeral_key_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ip_hasher.expire_prev_if_needed(now);
        g.ip_hasher
            .rotate_with_key_at(generate_ephemeral_ip_key(), now);
    }

    /// Enforces per-IP HTTP rate limiting before `resolve_order_status` acquires any blocking queue I/O
    /// permit (`Semaphore(8)`) on `GET /api/order-status`, `GET /welcome`, or `POST /api/get_welcome_order_view`.
    pub fn check_local_probe_rate(
        &self,
        client_key: Option<&CanonicalClientIp>,
    ) -> Result<(), u64> {
        self.check_local_probe_rate_at(client_key, Instant::now())
    }

    pub fn check_local_probe_rate_at(
        &self,
        client_key: Option<&CanonicalClientIp>,
        now: Instant,
    ) -> Result<(), u64> {
        let Some(ip) = client_key else {
            return Ok(());
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let burst = g.local_probe_burst;
        let refill = g.local_probe_refill_per_sec;
        let (curr, prev) = g.ip_hasher.hash_pair(ip, now);
        migrate_token_bucket_if_needed(
            &mut g.local_probe_ip_buckets,
            curr,
            prev,
            burst,
            refill,
            now,
        );
        try_consume_bucket(&mut g.local_probe_ip_buckets, curr, burst, refill, now)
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

    pub fn is_locally_minted(&self, session_id: &str) -> bool {
        self.is_minted_session(session_id)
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

    /// Acquires a bounded in-memory pending reservation for a `once:<CODE>` invite digest
    /// (`PENDING_ONCE_INVITE_TTL` = 30m) so concurrent checkouts cannot double-spend the code
    /// before payment settles while abandoned/declined checkouts never permanently burn it.
    pub fn try_reserve_once_invite(&self, digest: &[u8; 32]) -> bool {
        self.try_reserve_once_invite_at(digest, Instant::now())
    }

    pub fn try_reserve_once_invite_at(&self, digest: &[u8; 32], now: Instant) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&exp) = g.pending_once_invites.get(digest) {
            if exp > now {
                return false;
            }
            g.pending_once_invites.remove(digest);
        }
        if g.pending_once_invites.len() >= MAX_PENDING_ONCE_INVITES {
            g.pending_once_invites.retain(|_, exp| *exp > now);
            if g.pending_once_invites.len() >= MAX_PENDING_ONCE_INVITES {
                return false;
            }
        }
        g.pending_once_invites
            .insert(*digest, now + PENDING_ONCE_INVITE_TTL);
        true
    }

    pub fn release_once_invite(&self, digest: &[u8; 32]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending_once_invites.remove(digest);
    }

    pub fn is_once_invite_reserved_at(&self, digest: &[u8; 32], now: Instant) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending_once_invites
            .get(digest)
            .is_some_and(|&exp| exp > now)
    }

    pub fn check_before_stripe_lookup(
        &self,
        session_id: &str,
        client_key: Option<&CanonicalClientIp>,
    ) -> StripeLookupGate {
        self.check_before_stripe_lookup_at(session_id, client_key, Instant::now())
    }

    pub fn check_before_stripe_lookup_at(
        &self,
        session_id: &str,
        client_key: Option<&CanonicalClientIp>,
        now: Instant,
    ) -> StripeLookupGate {
        let sid = session_id.trim();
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
        let fallback_ip = CanonicalClientIp::global();
        let ip = client_key.unwrap_or(&fallback_ip);
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(ip, now);
        migrate_token_bucket_if_needed(
            &mut g.per_ip_buckets,
            curr_key,
            prev_key,
            limits.per_ip_burst,
            limits.per_ip_refill_per_sec,
            now,
        );
        evict_bucket_map_if_needed(&mut g.per_ip_buckets, &curr_key, now);

        let ip_retry = {
            let ip_b = g
                .per_ip_buckets
                .entry(curr_key)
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

        if let Some(ip_b) = g.per_ip_buckets.get_mut(&curr_key) {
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

/// Configurable token-bucket and exponential-backoff parameters for public HTTP endpoints
/// (`POST /checkout`, `POST /checkout/topup`, `POST /billing-portal`, `POST /account/rotate-key`,
/// `GET /api/order-status`, `POST /welcome/claim-secret`, `POST /api/*`, and pre-permit `GET`/`HEAD`).
#[derive(Clone, Copy, Debug)]
pub struct EndpointRateLimits {
    pub checkout_per_ip_burst: f64,
    pub checkout_per_ip_refill_per_sec: f64,
    pub topup_per_ip_burst: f64,
    pub topup_per_ip_refill_per_sec: f64,
    pub topup_per_key_burst: f64,
    pub topup_per_key_refill_per_sec: f64,
    pub checkout_global_burst: f64,
    pub checkout_global_refill_per_sec: f64,
    pub account_mgmt_per_ip_burst: f64,
    pub account_mgmt_per_ip_refill_per_sec: f64,
    pub account_mgmt_per_key_burst: f64,
    pub account_mgmt_per_key_refill_per_sec: f64,
    pub billing_portal_global_burst: f64,
    pub billing_portal_global_refill_per_sec: f64,
    pub order_status_per_ip_burst: f64,
    pub order_status_per_ip_refill_per_sec: f64,
    pub claim_secret_per_ip_burst: f64,
    pub claim_secret_per_ip_refill_per_sec: f64,
    pub ssr_get_per_ip_burst: f64,
    pub ssr_get_per_ip_refill_per_sec: f64,
    pub pair_init_per_ip_burst: f64,
    pub pair_init_per_ip_refill_per_sec: f64,
    pub pair_lookup_per_ip_burst: f64,
    pub pair_lookup_per_ip_refill_per_sec: f64,
    pub pair_seal_per_ip_burst: f64,
    pub pair_seal_per_ip_refill_per_sec: f64,
    pub pair_consume_per_ip_burst: f64,
    pub pair_consume_per_ip_refill_per_sec: f64,
    pub invalid_key_base_backoff: Duration,
    pub invalid_key_max_backoff: Duration,
    pub rotate_key_tenant_cooldown: Duration,
}

impl Default for EndpointRateLimits {
    fn default() -> Self {
        Self {
            // 5 req/min per IP on `POST /checkout`
            checkout_per_ip_burst: 5.0,
            checkout_per_ip_refill_per_sec: 5.0 / 60.0,
            // Strict 5 req/min per IP on `POST /checkout/topup`
            topup_per_ip_burst: 5.0,
            topup_per_ip_refill_per_sec: 5.0 / 60.0,
            // Max 3 top-up checkout attempts/min per target `AKIA...` across all IPs (anti-botnet session spam)
            topup_per_key_burst: 3.0,
            topup_per_key_refill_per_sec: 3.0 / 60.0,
            // Global outbound `POST /v1/checkout/sessions` cap (<= 10% of Stripe's 100 req/s live limit)
            checkout_global_burst: 25.0,
            checkout_global_refill_per_sec: 10.0,
            // Strict 5 req/min per IP + 3 req/min per `AKIA...` on `POST /billing-portal` & `POST /account/rotate-key`
            account_mgmt_per_ip_burst: 5.0,
            account_mgmt_per_ip_refill_per_sec: 5.0 / 60.0,
            account_mgmt_per_key_burst: 3.0,
            account_mgmt_per_key_refill_per_sec: 3.0 / 60.0,
            // Isolated global outbound `POST /v1/billing_portal/sessions` cap (cannot starve `checkout_global`!)
            billing_portal_global_burst: 15.0,
            billing_portal_global_refill_per_sec: 5.0,
            // 60 req/min sustained (burst 30) per IP on `GET /api/order-status` & `POST /api/*`
            order_status_per_ip_burst: 30.0,
            order_status_per_ip_refill_per_sec: 1.0,
            // 15 req/min sustained (burst 10) per IP on `POST /welcome/claim-secret` (protects `.results.lock` LOCK_EX)
            claim_secret_per_ip_burst: 10.0,
            claim_secret_per_ip_refill_per_sec: 0.25,
            // Pre-permit SSR GET/HEAD & scanner-404 rate cap: burst 60, sustained 2.0 req/s per IP (/32 IPv4, /64 IPv6)
            ssr_get_per_ip_burst: 60.0,
            ssr_get_per_ip_refill_per_sec: 2.0,
            // Pairing relay limits (`6.8`, `6.24`): 5/min init, 10/min lookup, 5/min seal, 120/min (burst 90) consume per /64 IP
            pair_init_per_ip_burst: 5.0,
            pair_init_per_ip_refill_per_sec: 5.0 / 60.0,
            pair_lookup_per_ip_burst: 10.0,
            pair_lookup_per_ip_refill_per_sec: 10.0 / 60.0,
            pair_seal_per_ip_burst: 5.0,
            pair_seal_per_ip_refill_per_sec: 5.0 / 60.0,
            pair_consume_per_ip_burst: 90.0,
            pair_consume_per_ip_refill_per_sec: 2.0,
            // Exponential backoff on `InvalidKey`: 2s, 4s, 8s, 16s, 32s, 64s, 128s, 256s, 300s max
            invalid_key_base_backoff: Duration::from_secs(2),
            invalid_key_max_backoff: Duration::from_secs(300),
            // Per-tenant / newly-minted-`AKIA` cooldown on chained `POST /account/rotate-key` mutations
            rotate_key_tenant_cooldown: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ExponentialBackoffEntry {
    failures: u32,
    backoff_until: Instant,
    last_updated: Instant,
}

impl ExponentialBackoffEntry {
    fn active_retry_after_secs(&self, now: Instant) -> Option<u64> {
        if self.backoff_until > now {
            let rem = self
                .backoff_until
                .saturating_duration_since(now)
                .as_secs_f64();
            Some(rem.ceil().max(1.0) as u64)
        } else {
            None
        }
    }
}

fn sweep_backoff_entries<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, ExponentialBackoffEntry>,
    now: Instant,
) {
    map.retain(|_, b| {
        b.backoff_until > now || now.saturating_duration_since(b.last_updated) < IP_BUCKET_IDLE_TTL
    });
}

fn evict_backoff_map_if_needed<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, ExponentialBackoffEntry>,
    key: &K,
    now: Instant,
) {
    if map.len() >= MAX_IP_BUCKETS && !map.contains_key(key) {
        sweep_backoff_entries(map, now);
        if map.len() >= MAX_IP_BUCKETS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, b)| b.last_updated)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
}

fn migrate_backoff_if_needed(
    map: &mut HashMap<[u8; 16], ExponentialBackoffEntry>,
    curr_key: [u8; 16],
    prev_key: Option<[u8; 16]>,
    now: Instant,
) {
    if !map.contains_key(&curr_key)
        && let Some(prev_k) = prev_key
        && let Some(prev_entry) = map.remove(&prev_k)
    {
        let has_active_backoff = prev_entry.backoff_until > now
            || (prev_entry.failures > 0
                && now.saturating_duration_since(prev_entry.last_updated) < IP_BUCKET_IDLE_TTL);
        if has_active_backoff {
            map.insert(curr_key, prev_entry);
        }
    }
}

fn record_backoff_failure<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, ExponentialBackoffEntry>,
    key: K,
    base: Duration,
    max_backoff: Duration,
    now: Instant,
) -> Duration {
    if base.is_zero() || max_backoff.is_zero() {
        return Duration::ZERO;
    }
    evict_backoff_map_if_needed(map, &key, now);
    let next_failures = match map.get(&key) {
        Some(prev) if now.saturating_duration_since(prev.last_updated) < IP_BUCKET_IDLE_TTL => {
            prev.failures.saturating_add(1)
        }
        _ => 1,
    };
    let shift = next_failures.saturating_sub(1).min(16);
    let factor = 1u64 << shift;
    let delay = base
        .checked_mul(u32::try_from(factor).unwrap_or(u32::MAX))
        .unwrap_or(max_backoff)
        .min(max_backoff);
    map.insert(
        key,
        ExponentialBackoffEntry {
            failures: next_failures,
            backoff_until: now + delay,
            last_updated: now,
        },
    );
    delay
}

fn sweep_cooldown_entries(map: &mut HashMap<String, Instant>, now: Instant) {
    map.retain(|_, until| *until > now);
}

fn evict_cooldown_map_if_needed(map: &mut HashMap<String, Instant>, key: &str, now: Instant) {
    if map.len() >= MAX_IP_BUCKETS && !map.contains_key(key) {
        sweep_cooldown_entries(map, now);
        if map.len() >= MAX_IP_BUCKETS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, until)| *until)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
}

pub const MAX_UNCOMPLETED_CHECKOUTS_PER_IP_HOUR: usize = 3;
pub const UNCOMPLETED_CHECKOUT_WINDOW: Duration = Duration::from_secs(3600);

struct EndpointRateLimiterInner {
    limits: EndpointRateLimits,
    ip_hasher: EphemeralIpHasher,
    checkout_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    uncompleted_checkouts_by_ip: HashMap<[u8; 16], Vec<Instant>>,
    uncompleted_session_owners: HashMap<String, ([u8; 16], Instant)>,
    topup_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    topup_key_buckets: HashMap<String, TokenBucket>,
    topup_ip_backoff: HashMap<[u8; 16], ExponentialBackoffEntry>,
    topup_key_secret_backoff: HashMap<String, ExponentialBackoffEntry>,
    topup_validate_global: TokenBucket,
    account_mgmt_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    account_mgmt_key_buckets: HashMap<String, TokenBucket>,
    account_mgmt_ip_backoff: HashMap<[u8; 16], ExponentialBackoffEntry>,
    beta_invite_ip_backoff: HashMap<[u8; 16], ExponentialBackoffEntry>,
    tenant_rotation_cooldowns: HashMap<String, Instant>,
    rotated_key_cooldowns: HashMap<String, Instant>,
    billing_portal_global: TokenBucket,
    order_status_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    claim_secret_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    ssr_get_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    pair_init_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    pair_lookup_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    pair_seal_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    pair_consume_ip_buckets: HashMap<[u8; 16], TokenBucket>,
    checkout_global: TokenBucket,
}

impl EndpointRateLimiterInner {
    fn sweep_idle_at(&mut self, now: Instant) {
        self.ip_hasher.maybe_rotate(now);
        sweep_token_buckets(&mut self.checkout_ip_buckets, now);
        sweep_token_buckets(&mut self.topup_ip_buckets, now);
        sweep_token_buckets(&mut self.topup_key_buckets, now);
        sweep_backoff_entries(&mut self.topup_ip_backoff, now);
        sweep_backoff_entries(&mut self.topup_key_secret_backoff, now);
        sweep_token_buckets(&mut self.account_mgmt_ip_buckets, now);
        sweep_token_buckets(&mut self.account_mgmt_key_buckets, now);
        sweep_backoff_entries(&mut self.account_mgmt_ip_backoff, now);
        sweep_backoff_entries(&mut self.beta_invite_ip_backoff, now);
        sweep_cooldown_entries(&mut self.tenant_rotation_cooldowns, now);
        sweep_cooldown_entries(&mut self.rotated_key_cooldowns, now);
        sweep_token_buckets(&mut self.order_status_ip_buckets, now);
        sweep_token_buckets(&mut self.claim_secret_ip_buckets, now);
        sweep_token_buckets(&mut self.ssr_get_ip_buckets, now);
        sweep_token_buckets(&mut self.pair_init_ip_buckets, now);
        sweep_token_buckets(&mut self.pair_lookup_ip_buckets, now);
        sweep_token_buckets(&mut self.pair_seal_ip_buckets, now);
        sweep_token_buckets(&mut self.pair_consume_ip_buckets, now);
        let cutoff = now.checked_sub(UNCOMPLETED_CHECKOUT_WINDOW);
        self.uncompleted_checkouts_by_ip.retain(|_, ts| {
            if let Some(c) = cutoff {
                ts.retain(|t| *t > c);
            }
            !ts.is_empty()
        });
        if let Some(c) = cutoff {
            self.uncompleted_session_owners.retain(|_, (_, t)| *t > c);
        }
    }
}

/// Bounded in-memory HTTP rate limiter and brute-force backoff guard protecting `/checkout`,
/// `/checkout/topup`, `/billing-portal`, `/account/rotate-key`, `/api/order-status`, `/api/*`,
/// `/welcome/claim-secret`, and pre-permit `GET`/`HEAD` routes using keyed-BLAKE3 `[u8; 16]`
/// ephemeral IP keys (`1h` rotation, `5m` overlap carryover, and `60s` idle sweep).
#[derive(Clone)]
pub struct EndpointRateLimiter {
    inner: Arc<Mutex<EndpointRateLimiterInner>>,
}

impl Default for EndpointRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointRateLimiter {
    pub fn new() -> Self {
        Self::with_limits(EndpointRateLimits::default())
    }

    pub fn with_limits(limits: EndpointRateLimits) -> Self {
        Self::with_limits_at(limits, Instant::now())
    }

    pub fn with_limits_at(limits: EndpointRateLimits, now: Instant) -> Self {
        let inner = Arc::new(Mutex::new(EndpointRateLimiterInner {
            limits,
            ip_hasher: EphemeralIpHasher::new_at(now),
            checkout_ip_buckets: HashMap::new(),
            uncompleted_checkouts_by_ip: HashMap::new(),
            uncompleted_session_owners: HashMap::new(),
            topup_ip_buckets: HashMap::new(),
            topup_key_buckets: HashMap::new(),
            topup_ip_backoff: HashMap::new(),
            topup_key_secret_backoff: HashMap::new(),
            topup_validate_global: TokenBucket::new(
                (limits.checkout_global_burst * 2.0).max(10.0),
                now,
            ),
            account_mgmt_ip_buckets: HashMap::new(),
            account_mgmt_key_buckets: HashMap::new(),
            account_mgmt_ip_backoff: HashMap::new(),
            beta_invite_ip_backoff: HashMap::new(),
            tenant_rotation_cooldowns: HashMap::new(),
            rotated_key_cooldowns: HashMap::new(),
            billing_portal_global: TokenBucket::new(limits.billing_portal_global_burst, now),
            order_status_ip_buckets: HashMap::new(),
            claim_secret_ip_buckets: HashMap::new(),
            ssr_get_ip_buckets: HashMap::new(),
            pair_init_ip_buckets: HashMap::new(),
            pair_lookup_ip_buckets: HashMap::new(),
            pair_seal_ip_buckets: HashMap::new(),
            pair_consume_ip_buckets: HashMap::new(),
            checkout_global: TokenBucket::new(limits.checkout_global_burst, now),
        }));
        spawn_periodic_idle_sweep(&inner, EndpointRateLimiterInner::sweep_idle_at);
        Self { inner }
    }

    /// Deterministic idle sweep & key rotation hook (also invoked every `60s` in background).
    pub fn sweep_idle_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.sweep_idle_at(now);
    }

    /// Forces an ephemeral keyed-BLAKE3 key rotation at `now` (retaining `prev_key` for `5m`).
    pub fn rotate_ephemeral_key_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ip_hasher.expire_prev_if_needed(now);
        g.ip_hasher
            .rotate_with_key_at(generate_ephemeral_ip_key(), now);
    }

    /// Gates `GET`/`HEAD` SSR routes and `404` scanner paths per canonical IP ahead of `concurrency_sem`.
    pub fn check_ssr_get(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_ssr_get_at(client_key, Instant::now())
    }

    pub fn check_ssr_get_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_token_bucket_if_needed(
            &mut g.ssr_get_ip_buckets,
            curr_key,
            prev_key,
            lim.ssr_get_per_ip_burst,
            lim.ssr_get_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.ssr_get_ip_buckets,
            curr_key,
            lim.ssr_get_per_ip_burst,
            lim.ssr_get_per_ip_refill_per_sec,
            now,
        )
    }

    /// Gates `POST /checkout` against both per-IP (`5 req/min`) and global outbound Stripe session creation budgets.
    pub fn check_checkout(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_checkout_at(client_key, Instant::now())
    }

    pub fn check_checkout_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_token_bucket_if_needed(
            &mut g.checkout_ip_buckets,
            curr_key,
            prev_key,
            lim.checkout_per_ip_burst,
            lim.checkout_per_ip_refill_per_sec,
            now,
        );
        evict_bucket_map_if_needed(&mut g.checkout_ip_buckets, &curr_key, now);

        let ip_retry = {
            let b = g
                .checkout_ip_buckets
                .entry(curr_key)
                .or_insert_with(|| TokenBucket::new(lim.checkout_per_ip_burst, now));
            b.refill(
                lim.checkout_per_ip_burst,
                lim.checkout_per_ip_refill_per_sec,
                now,
            );
            b.retry_after_secs(lim.checkout_per_ip_refill_per_sec)
        };
        g.checkout_global.refill(
            lim.checkout_global_burst,
            lim.checkout_global_refill_per_sec,
            now,
        );
        let global_retry = g
            .checkout_global
            .retry_after_secs(lim.checkout_global_refill_per_sec);
        if ip_retry > 0 || global_retry > 0 {
            return Err(ip_retry.max(global_retry).max(1));
        }
        if let Some(b) = g.checkout_ip_buckets.get_mut(&curr_key) {
            b.tokens -= 1.0;
        }
        g.checkout_global.tokens -= 1.0;
        Ok(())
    }

    /// Rejects callers that already have `>= MAX_UNCOMPLETED_CHECKOUTS_PER_IP_HOUR` (`3`)
    /// uncompleted Stripe Checkout Sessions created from the same `/32` IPv4 or `/64` IPv6
    /// within the last hour (`3600s`) so gift-card balance-testing bots cannot probe BINs.
    pub fn check_uncompleted_checkout_cap(
        &self,
        client_key: impl IntoCanonicalClientIp,
    ) -> Result<(), u64> {
        self.check_uncompleted_checkout_cap_at(client_key, Instant::now())
    }

    pub fn check_uncompleted_checkout_cap_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        if let Some(pk) = prev_key
            && curr_key != pk
            && let Some(prev_vec) = g.uncompleted_checkouts_by_ip.remove(&pk)
        {
            g.uncompleted_checkouts_by_ip
                .entry(curr_key)
                .or_default()
                .extend(prev_vec);
        }
        let cutoff = now.checked_sub(UNCOMPLETED_CHECKOUT_WINDOW);
        if let Some(ts) = g.uncompleted_checkouts_by_ip.get_mut(&curr_key) {
            if let Some(c) = cutoff {
                ts.retain(|t| *t > c);
            }
            if ts.len() >= MAX_UNCOMPLETED_CHECKOUTS_PER_IP_HOUR {
                let oldest = ts.iter().copied().min().unwrap_or(now);
                let retry_after = UNCOMPLETED_CHECKOUT_WINDOW
                    .saturating_sub(now.saturating_duration_since(oldest))
                    .as_secs()
                    .max(1);
                return Err(retry_after);
            }
        }
        Ok(())
    }

    /// Records a newly minted uncompleted Stripe Checkout Session (`cs_*`) against the caller's
    /// `/32` IPv4 or `/64` IPv6 digest.
    pub fn record_minted_checkout_session(
        &self,
        client_key: impl IntoCanonicalClientIp,
        session_id: &str,
    ) {
        self.record_minted_checkout_session_at(client_key, session_id, Instant::now());
    }

    pub fn record_minted_checkout_session_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        session_id: &str,
        now: Instant,
    ) {
        let sid = session_id.trim();
        if sid.is_empty() {
            return;
        }
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, _) = g.ip_hasher.hash_pair(&ip, now);
        if g.uncompleted_checkouts_by_ip.len() >= MAX_IP_BUCKETS
            && !g.uncompleted_checkouts_by_ip.contains_key(&curr_key)
        {
            g.sweep_idle_at(now);
            if g.uncompleted_checkouts_by_ip.len() >= MAX_IP_BUCKETS
                && let Some(oldest_k) = g
                    .uncompleted_checkouts_by_ip
                    .iter()
                    .min_by_key(|(_, v)| v.iter().copied().max().unwrap_or(now))
                    .map(|(k, _)| *k)
            {
                g.uncompleted_checkouts_by_ip.remove(&oldest_k);
            }
        }
        if g.uncompleted_session_owners.len() >= MAX_MINTED_SESSIONS
            && !g.uncompleted_session_owners.contains_key(sid)
            && let Some(oldest_sid) = g
                .uncompleted_session_owners
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone())
        {
            g.uncompleted_session_owners.remove(&oldest_sid);
        }
        g.uncompleted_checkouts_by_ip
            .entry(curr_key)
            .or_default()
            .push(now);
        g.uncompleted_session_owners
            .insert(sid.to_owned(), (curr_key, now));
    }

    /// Clears a Checkout Session from the caller's uncompleted-session cap once paid/completed.
    pub fn mark_checkout_session_completed(&self, session_id: &str) {
        let sid = session_id.trim();
        if sid.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ip_key, minted_at)) = g.uncompleted_session_owners.remove(sid)
            && let Some(ts) = g.uncompleted_checkouts_by_ip.get_mut(&ip_key)
        {
            if let Some(pos) = ts.iter().position(|t| *t == minted_at) {
                ts.swap_remove(pos);
            }
            if ts.is_empty() {
                g.uncompleted_checkouts_by_ip.remove(&ip_key);
            }
        }
    }

    /// Pre-body gate for `POST /checkout`: rejects callers currently in `beta_invite_ip_backoff`
    /// (when `check_invite_backoff` is active) or exceeding the per-IP `5 req/min` token bucket
    /// before reading the request body, without touching the shared `checkout_global` budget
    /// (which is consumed only after pause, invite, and waiver checks pass right before Stripe).
    pub fn check_checkout_pre_body(
        &self,
        client_key: impl IntoCanonicalClientIp,
        check_invite_backoff: bool,
    ) -> Result<(), u64> {
        self.check_checkout_pre_body_at(client_key, check_invite_backoff, Instant::now())
    }

    pub fn check_checkout_pre_body_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        check_invite_backoff: bool,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        if check_invite_backoff {
            migrate_backoff_if_needed(&mut g.beta_invite_ip_backoff, curr_key, prev_key, now);
            if let Some(entry) = g.beta_invite_ip_backoff.get(&curr_key)
                && let Some(retry) = entry.active_retry_after_secs(now)
            {
                return Err(retry);
            }
        }
        let lim = g.limits;
        migrate_token_bucket_if_needed(
            &mut g.checkout_ip_buckets,
            curr_key,
            prev_key,
            lim.checkout_per_ip_burst,
            lim.checkout_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.checkout_ip_buckets,
            curr_key,
            lim.checkout_per_ip_burst,
            lim.checkout_per_ip_refill_per_sec,
            now,
        )
    }

    /// Pre-body gate for `POST /checkout/topup`: rejects callers currently under `InvalidKey`
    /// exponential backoff or exceeding the strict per-IP `5 req/min` token bucket before reading
    /// the form body or contacting local `s3nomi`.
    pub fn check_topup_pre_body(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_topup_pre_body_at(client_key, Instant::now())
    }

    pub fn check_topup_pre_body_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.topup_ip_backoff, curr_key, prev_key, now);
        if let Some(entry) = g.topup_ip_backoff.get(&curr_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        let lim = g.limits;
        migrate_token_bucket_if_needed(
            &mut g.topup_ip_buckets,
            curr_key,
            prev_key,
            lim.topup_per_ip_burst,
            lim.topup_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.topup_ip_buckets,
            curr_key,
            lim.topup_per_ip_burst,
            lim.topup_per_ip_refill_per_sec,
            now,
        )
    }

    /// Post-form-parse gate for `POST /checkout/topup` BEFORE calling local `s3nomi` (`3.10.1`):
    /// 1. When `has_secret == true`, enforces per-`AKIA` exponential backoff against distributed
    ///    multi-IP `secret_access_key` brute-forcing (without locking out secretless top-ups!),
    /// 2. Enforces per-`AKIA` top-up rate limiting (`3/min`) + an isolated `topup_validate_global`
    ///    loopback budget so fake/unvalidated `AKIA...` probes NEVER consume `checkout_global`
    ///    tokens or starve legitimate `POST /checkout` subscriptions.
    pub fn check_topup_target_rate(
        &self,
        access_key_id: &str,
        has_secret: bool,
    ) -> Result<(), u64> {
        let ak_key = access_key_id.trim().to_ascii_uppercase();
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if has_secret
            && let Some(entry) = g.topup_key_secret_backoff.get(&ak_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        let lim = g.limits;
        let validate_burst = (lim.checkout_global_burst * 2.0).max(10.0);
        let validate_refill = (lim.checkout_global_refill_per_sec * 2.0).max(2.0);
        evict_bucket_map_if_needed(&mut g.topup_key_buckets, &ak_key, now);
        let key_retry = {
            let b = g
                .topup_key_buckets
                .entry(ak_key.clone())
                .or_insert_with(|| TokenBucket::new(lim.topup_per_key_burst, now));
            b.refill(
                lim.topup_per_key_burst,
                lim.topup_per_key_refill_per_sec,
                now,
            );
            b.retry_after_secs(lim.topup_per_key_refill_per_sec)
        };
        g.topup_validate_global
            .refill(validate_burst, validate_refill, now);
        let validate_retry = g.topup_validate_global.retry_after_secs(validate_refill);
        if key_retry > 0 || validate_retry > 0 {
            return Err(key_retry.max(validate_retry).max(1));
        }
        if let Some(b) = g.topup_key_buckets.get_mut(&ak_key) {
            b.tokens -= 1.0;
        }
        g.topup_validate_global.tokens -= 1.0;
        Ok(())
    }

    /// Consumes 1 token from the shared outbound `POST /v1/checkout/sessions` budget (`checkout_global`)
    /// ONLY AFTER `validate_key_against_s3nomi` has verified `access_key_id` is active.
    pub fn check_topup_global_checkout(&self) -> Result<(), u64> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        g.checkout_global.refill(
            lim.checkout_global_burst,
            lim.checkout_global_refill_per_sec,
            now,
        );
        let global_retry = g
            .checkout_global
            .retry_after_secs(lim.checkout_global_refill_per_sec);
        if global_retry > 0 {
            return Err(global_retry.max(1));
        }
        g.checkout_global.tokens -= 1.0;
        Ok(())
    }

    /// Combined target + global top-up gate retained for direct callers/unit tests.
    pub fn check_topup_target_and_global(
        &self,
        access_key_id: &str,
        has_secret: bool,
    ) -> Result<(), u64> {
        self.check_topup_target_rate(access_key_id, has_secret)?;
        self.check_topup_global_checkout()
    }

    /// Records an `InvalidKey` outcome on `POST /checkout/topup`, escalating exponential backoff
    /// (`2s, 4s, 8s, 16s, ..., 300s`) per client IP and (when `secret_failed_access_key` is `Some`)
    /// per target `AKIA...` secret-verification key.
    pub fn record_topup_invalid_key(
        &self,
        client_key: impl IntoCanonicalClientIp,
        secret_failed_access_key: Option<&str>,
    ) -> Duration {
        self.record_topup_invalid_key_at(client_key, secret_failed_access_key, Instant::now())
    }

    pub fn record_topup_invalid_key_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        secret_failed_access_key: Option<&str>,
        now: Instant,
    ) -> Duration {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.topup_ip_backoff, curr_key, prev_key, now);
        let ip_delay = record_backoff_failure(
            &mut g.topup_ip_backoff,
            curr_key,
            lim.invalid_key_base_backoff,
            lim.invalid_key_max_backoff,
            now,
        );
        if let Some(ak) = secret_failed_access_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ak_upper = ak.to_ascii_uppercase();
            let _ = record_backoff_failure(
                &mut g.topup_key_secret_backoff,
                ak_upper,
                lim.invalid_key_base_backoff,
                lim.invalid_key_max_backoff,
                now,
            );
        }
        ip_delay
    }

    /// Clears `InvalidKey` exponential backoff state upon a successful key validation.
    pub fn record_topup_valid_key(
        &self,
        client_key: impl IntoCanonicalClientIp,
        secret_verified_access_key: Option<&str>,
    ) {
        self.record_topup_valid_key_at(client_key, secret_verified_access_key, Instant::now())
    }

    pub fn record_topup_valid_key_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        secret_verified_access_key: Option<&str>,
        now: Instant,
    ) {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        g.topup_ip_backoff.remove(&curr_key);
        if let Some(prev_k) = prev_key {
            g.topup_ip_backoff.remove(&prev_k);
        }
        if let Some(ak) = secret_verified_access_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            g.topup_key_secret_backoff.remove(&ak.to_ascii_uppercase());
        }
    }

    /// Gates `GET /api/order-status` and `POST /api/*` per client IP.
    pub fn check_order_status(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_order_status_at(client_key, Instant::now())
    }

    pub fn check_order_status_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_token_bucket_if_needed(
            &mut g.order_status_ip_buckets,
            curr_key,
            prev_key,
            lim.order_status_per_ip_burst,
            lim.order_status_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.order_status_ip_buckets,
            curr_key,
            lim.order_status_per_ip_burst,
            lim.order_status_per_ip_refill_per_sec,
            now,
        )
    }

    fn check_ip_bucket_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
        select_map: impl FnOnce(&mut EndpointRateLimiterInner) -> &mut HashMap<[u8; 16], TokenBucket>,
        select_limits: impl FnOnce(&EndpointRateLimits) -> (f64, f64),
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (burst, refill_per_sec) = select_limits(&g.limits);
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        let map = select_map(&mut g);
        migrate_token_bucket_if_needed(map, curr_key, prev_key, burst, refill_per_sec, now);
        try_consume_bucket(map, curr_key, burst, refill_per_sec, now)
    }

    /// Gates `POST /api/pair/init` (`5/min` per `/64`-normalized IP).
    pub fn check_pair_init(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_pair_init_at(client_key, Instant::now())
    }

    pub fn check_pair_init_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        self.check_ip_bucket_at(
            client_key,
            now,
            |g| &mut g.pair_init_ip_buckets,
            |l| (l.pair_init_per_ip_burst, l.pair_init_per_ip_refill_per_sec),
        )
    }

    /// Gates `GET /api/pair/lookup` (`10/min` per `/64`-normalized IP).
    pub fn check_pair_lookup(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_pair_lookup_at(client_key, Instant::now())
    }

    pub fn check_pair_lookup_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        self.check_ip_bucket_at(
            client_key,
            now,
            |g| &mut g.pair_lookup_ip_buckets,
            |l| {
                (
                    l.pair_lookup_per_ip_burst,
                    l.pair_lookup_per_ip_refill_per_sec,
                )
            },
        )
    }

    /// Gates `POST /api/pair/seal` (`5/min` per `/64`-normalized IP).
    pub fn check_pair_seal(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_pair_seal_at(client_key, Instant::now())
    }

    pub fn check_pair_seal_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        self.check_ip_bucket_at(
            client_key,
            now,
            |g| &mut g.pair_seal_ip_buckets,
            |l| (l.pair_seal_per_ip_burst, l.pair_seal_per_ip_refill_per_sec),
        )
    }

    /// Gates `POST /api/pair/consume` (`30/min` per `/64`-normalized IP).
    pub fn check_pair_consume(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_pair_consume_at(client_key, Instant::now())
    }

    pub fn check_pair_consume_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        self.check_ip_bucket_at(
            client_key,
            now,
            |g| &mut g.pair_consume_ip_buckets,
            |l| {
                (
                    l.pair_consume_per_ip_burst,
                    l.pair_consume_per_ip_refill_per_sec,
                )
            },
        )
    }

    /// Gates `POST /welcome/claim-secret` per client IP so a single IP cannot starve exclusive
    /// `flock(LOCK_EX)` acquisition on `<orders_path>.results.lock`.
    pub fn check_claim_secret(&self, client_key: impl IntoCanonicalClientIp) -> Result<(), u64> {
        self.check_claim_secret_at(client_key, Instant::now())
    }

    pub fn check_claim_secret_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_token_bucket_if_needed(
            &mut g.claim_secret_ip_buckets,
            curr_key,
            prev_key,
            lim.claim_secret_per_ip_burst,
            lim.claim_secret_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.claim_secret_ip_buckets,
            curr_key,
            lim.claim_secret_per_ip_burst,
            lim.claim_secret_per_ip_refill_per_sec,
            now,
        )
    }

    /// Pre-body gate for `POST /billing-portal`, `POST /account/rotate-key`, and
    /// `POST /account/status`: blocks callers under exponential credential-failure backoff
    /// (either from account-mgmt or top-up probes) and enforces the strict per-IP `5 req/min`
    /// token bucket before reading body bytes.
    pub fn check_account_mgmt_pre_body(
        &self,
        client_key: impl IntoCanonicalClientIp,
    ) -> Result<(), u64> {
        self.check_account_mgmt_pre_body_at(client_key, Instant::now())
    }

    pub fn check_account_mgmt_pre_body_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.account_mgmt_ip_backoff, curr_key, prev_key, now);
        migrate_backoff_if_needed(&mut g.topup_ip_backoff, curr_key, prev_key, now);
        if let Some(entry) = g.account_mgmt_ip_backoff.get(&curr_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        if let Some(entry) = g.topup_ip_backoff.get(&curr_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        let lim = g.limits;
        migrate_token_bucket_if_needed(
            &mut g.account_mgmt_ip_buckets,
            curr_key,
            prev_key,
            lim.account_mgmt_per_ip_burst,
            lim.account_mgmt_per_ip_refill_per_sec,
            now,
        );
        try_consume_bucket(
            &mut g.account_mgmt_ip_buckets,
            curr_key,
            lim.account_mgmt_per_ip_burst,
            lim.account_mgmt_per_ip_refill_per_sec,
            now,
        )
    }

    /// Post-form-parse gate for `POST /billing-portal`: enforces shared per-`AKIA` secret-failure
    /// exponential backoff (`topup_key_secret_backoff`), per-`AKIA` portal rate cap (`3/min`),
    /// and the isolated `billing_portal_global` token bucket (so portal sessions never starve `checkout_global`).
    pub fn check_billing_portal_target_and_global(&self, access_key_id: &str) -> Result<(), u64> {
        let ak_key = access_key_id.trim().to_ascii_uppercase();
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.topup_key_secret_backoff.get(&ak_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        let lim = g.limits;
        evict_bucket_map_if_needed(&mut g.account_mgmt_key_buckets, &ak_key, now);
        let key_retry = {
            let b = g
                .account_mgmt_key_buckets
                .entry(ak_key.clone())
                .or_insert_with(|| TokenBucket::new(lim.account_mgmt_per_key_burst, now));
            b.refill(
                lim.account_mgmt_per_key_burst,
                lim.account_mgmt_per_key_refill_per_sec,
                now,
            );
            b.retry_after_secs(lim.account_mgmt_per_key_refill_per_sec)
        };
        g.billing_portal_global.refill(
            lim.billing_portal_global_burst,
            lim.billing_portal_global_refill_per_sec,
            now,
        );
        let global_retry = g
            .billing_portal_global
            .retry_after_secs(lim.billing_portal_global_refill_per_sec);
        if key_retry > 0 || global_retry > 0 {
            return Err(key_retry.max(global_retry).max(1));
        }
        if let Some(b) = g.account_mgmt_key_buckets.get_mut(&ak_key) {
            b.tokens -= 1.0;
        }
        g.billing_portal_global.tokens -= 1.0;
        Ok(())
    }

    /// Post-form-parse gate for `POST /account/rotate-key`: enforces shared per-`AKIA` secret-failure
    /// exponential backoff and per-`AKIA` rotation rate cap (`3/min`).
    pub fn check_rotate_key_target(&self, access_key_id: &str) -> Result<(), u64> {
        self.check_account_mgmt_key_target(access_key_id)
    }

    /// Post-form-parse gate for `POST /account/status`: shares per-`AKIA` secret-failure
    /// exponential backoff (`topup_key_secret_backoff`) and per-`AKIA` rate cap (`3/min`) with
    /// `/billing-portal` and `/account/rotate-key`.
    pub fn check_account_status_target(&self, access_key_id: &str) -> Result<(), u64> {
        self.check_account_mgmt_key_target(access_key_id)
    }

    fn check_account_mgmt_key_target(&self, access_key_id: &str) -> Result<(), u64> {
        let ak_key = access_key_id.trim().to_ascii_uppercase();
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.topup_key_secret_backoff.get(&ak_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        let lim = g.limits;
        try_consume_bucket(
            &mut g.account_mgmt_key_buckets,
            ak_key,
            lim.account_mgmt_per_key_burst,
            lim.account_mgmt_per_key_refill_per_sec,
            now,
        )
    }

    /// Records a credential failure on `POST /billing-portal`, `POST /account/rotate-key`, or
    /// `POST /account/status`, escalating exponential backoff (`2s..=300s`) per client IP and (when
    /// `target_access_key` is a valid `AKIA...`) in the shared `topup_key_secret_backoff` map so
    /// attackers cannot multiply secret guesses across `/checkout/topup`, `/billing-portal`,
    /// `/account/rotate-key`, and `/account/status`.
    pub fn record_account_mgmt_invalid_credentials(
        &self,
        client_key: impl IntoCanonicalClientIp,
        target_access_key: Option<&str>,
    ) -> Duration {
        self.record_account_mgmt_invalid_credentials_at(
            client_key,
            target_access_key,
            Instant::now(),
        )
    }

    pub fn record_account_mgmt_invalid_credentials_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        target_access_key: Option<&str>,
        now: Instant,
    ) -> Duration {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.account_mgmt_ip_backoff, curr_key, prev_key, now);
        let ip_delay = record_backoff_failure(
            &mut g.account_mgmt_ip_backoff,
            curr_key,
            lim.invalid_key_base_backoff,
            lim.invalid_key_max_backoff,
            now,
        );
        if let Some(ak) = target_access_key.map(str::trim).filter(|s| !s.is_empty()) {
            let ak_upper = ak.to_ascii_uppercase();
            let _ = record_backoff_failure(
                &mut g.topup_key_secret_backoff,
                ak_upper,
                lim.invalid_key_base_backoff,
                lim.invalid_key_max_backoff,
                now,
            );
        }
        ip_delay
    }

    /// Clears per-`AKIA` secret-failure exponential backoff for `verified_access_key` after verified
    /// credential authentication, while intentionally preserving `account_mgmt_ip_backoff` and
    /// `topup_ip_backoff` so an attacker with one valid account cannot wipe IP brute-force backoff
    /// accumulated from failed guesses against other keys (`6.10`).
    pub fn record_account_mgmt_valid_credentials(
        &self,
        client_key: impl IntoCanonicalClientIp,
        verified_access_key: &str,
    ) {
        self.record_account_mgmt_valid_credentials_at(
            client_key,
            verified_access_key,
            Instant::now(),
        )
    }

    pub fn record_account_mgmt_valid_credentials_at(
        &self,
        _client_key: impl IntoCanonicalClientIp,
        verified_access_key: &str,
        _now: Instant,
    ) {
        let ak_trimmed = verified_access_key.trim();
        if ak_trimmed.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.topup_key_secret_backoff
            .remove(&ak_trimmed.to_ascii_uppercase());
    }

    /// Pre-Stripe beta-invite backoff check for `POST /checkout`: returns `Err(retry_after_secs)`
    /// when `client_key` (canonical `/32` IPv4 or `/64` IPv6 prefix) is currently locked out by
    /// exponential backoff from failed `invite_code` guesses.
    pub fn check_beta_invite_backoff(
        &self,
        client_key: impl IntoCanonicalClientIp,
    ) -> Result<(), u64> {
        self.check_beta_invite_backoff_at(client_key, Instant::now())
    }

    pub fn check_beta_invite_backoff_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Result<(), u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.beta_invite_ip_backoff, curr_key, prev_key, now);
        if let Some(entry) = g.beta_invite_ip_backoff.get(&curr_key)
            && let Some(retry) = entry.active_retry_after_secs(now)
        {
            return Err(retry);
        }
        Ok(())
    }

    /// Records a failed or missing beta invite submission for `client_key`, escalating exponential
    /// backoff (`invalid_key_base_backoff..=invalid_key_max_backoff`, `2s..=300s` by default) across
    /// the canonical `/32` IPv4 or `/64` IPv6 prefix and returning `Some(retry_after_secs)` while active.
    pub fn record_beta_invite_failure(
        &self,
        client_key: impl IntoCanonicalClientIp,
    ) -> Option<u64> {
        self.record_beta_invite_failure_at(client_key, Instant::now())
    }

    pub fn record_beta_invite_failure_at(
        &self,
        client_key: impl IntoCanonicalClientIp,
        now: Instant,
    ) -> Option<u64> {
        let ip = client_key.into_canonical_client_ip();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lim = g.limits;
        let (curr_key, prev_key) = g.ip_hasher.hash_pair(&ip, now);
        migrate_backoff_if_needed(&mut g.beta_invite_ip_backoff, curr_key, prev_key, now);
        let delay = record_backoff_failure(
            &mut g.beta_invite_ip_backoff,
            curr_key,
            lim.invalid_key_base_backoff,
            lim.invalid_key_max_backoff,
            now,
        );
        if delay.is_zero() {
            None
        } else {
            Some(delay.as_secs_f64().ceil().max(1.0) as u64)
        }
    }

    /// Records a valid beta invite verification while intentionally preserving any accumulated
    /// `beta_invite_ip_backoff` so an attacker possessing one valid invite code cannot reset IP
    /// brute-force backoff accumulated from invalid guesses.
    pub fn record_beta_invite_valid(&self, client_key: impl IntoCanonicalClientIp) {
        self.record_beta_invite_valid_at(client_key, Instant::now())
    }

    pub fn record_beta_invite_valid_at(
        &self,
        _client_key: impl IntoCanonicalClientIp,
        _now: Instant,
    ) {
    }

    /// Returns `Err(retry_after_secs)` when `tenant_id` is still inside the `300s` per-tenant
    /// rotation cooldown window (`6.10`), preventing chained rotations across distinct keys/IPs.
    pub fn check_tenant_rotation_cooldown(&self, tenant_id: &str) -> Result<(), u64> {
        self.check_tenant_rotation_cooldown_at(tenant_id, Instant::now())
    }

    pub fn check_tenant_rotation_cooldown_at(
        &self,
        tenant_id: &str,
        now: Instant,
    ) -> Result<(), u64> {
        let tid = tenant_id.trim();
        if tid.is_empty() {
            return Ok(());
        }
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&until) = g.tenant_rotation_cooldowns.get(tid)
            && until > now
        {
            let rem = until.saturating_duration_since(now).as_secs_f64();
            return Err(rem.ceil().max(1.0) as u64);
        }
        Ok(())
    }

    /// Returns `Err(retry_after_secs)` when `access_key` was newly minted by a recent rotation
    /// within the `300s` cooldown window (`6.10`), blocking chained rotation before calling `s3nomi`.
    pub fn check_key_rotation_cooldown(&self, access_key: &str) -> Result<(), u64> {
        self.check_key_rotation_cooldown_at(access_key, Instant::now())
    }

    pub fn check_key_rotation_cooldown_at(
        &self,
        access_key: &str,
        now: Instant,
    ) -> Result<(), u64> {
        let ak_upper = access_key.trim().to_ascii_uppercase();
        if ak_upper.is_empty() {
            return Ok(());
        }
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&until) = g.rotated_key_cooldowns.get(&ak_upper)
            && until > now
        {
            let rem = until.saturating_duration_since(now).as_secs_f64();
            return Err(rem.ceil().max(1.0) as u64);
        }
        Ok(())
    }

    /// Returns `true` when at least one tenant or newly rotated `AKIA...` has an active rotation
    /// cooldown entry (`6.10`), signaling `POST /account/rotate-key` to run read-only `validate_key`
    /// (verifying secret & active status) before checking cooldowns or invoking `rotate_key`.
    pub fn has_any_active_tenant_rotation_cooldown(&self) -> bool {
        self.has_any_active_tenant_rotation_cooldown_at(Instant::now())
    }

    pub fn has_any_active_tenant_rotation_cooldown_at(&self, now: Instant) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tenant_rotation_cooldowns
            .values()
            .any(|&until| until > now)
            || g.rotated_key_cooldowns.values().any(|&until| until > now)
    }

    /// Records a successful key rotation cooldown (`300s` default) for both `tenant_id` and the
    /// newly minted uppercase `new_access_key` (`6.10`).
    pub fn record_successful_key_rotation(&self, tenant_id: &str, new_access_key: &str) {
        self.record_successful_key_rotation_at(tenant_id, new_access_key, Instant::now())
    }

    pub fn record_successful_key_rotation_at(
        &self,
        tenant_id: &str,
        new_access_key: &str,
        now: Instant,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cooldown = g.limits.rotate_key_tenant_cooldown;
        if cooldown.is_zero() {
            return;
        }
        let until = now + cooldown;
        let tid = tenant_id.trim();
        if !tid.is_empty() {
            evict_cooldown_map_if_needed(&mut g.tenant_rotation_cooldowns, tid, now);
            g.tenant_rotation_cooldowns.insert(tid.to_owned(), until);
        }
        let ak_upper = new_access_key.trim().to_ascii_uppercase();
        if !ak_upper.is_empty() {
            evict_cooldown_map_if_needed(&mut g.rotated_key_cooldowns, &ak_upper, now);
            g.rotated_key_cooldowns.insert(ak_upper, until);
        }
    }
}

/// Creates a subscription Checkout Session ($100/year for 8.4 GiB/month, 100 GiB/year) and returns
/// `(session_id, checkout_url)`.
pub async fn create_checkout_session(cfg: &StripeConfig) -> Result<(String, String), String> {
    create_checkout_session_tracked(cfg, None).await
}

/// Creates a subscription Checkout Session and registers its minted `cs_*` ID in `guard`,
/// returning `(session_id, checkout_url)`.
pub async fn create_checkout_session_tracked(
    cfg: &StripeConfig,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    create_checkout_session_with_locale_tracked(cfg, crate::i18n::SiteLocale::En, guard).await
}

/// Locale-aware zero-email subscription Checkout Session creator: localizes `success_url`,
/// `cancel_url`, and Stripe `locale` (mapping `Ar`/`Hi` -> `"auto"`, `Es` -> `"es-419"`),
/// omits `customer` and `customer_email`, and registers the minted `cs_*` ID in `guard`.
pub async fn create_checkout_session_with_locale_tracked(
    cfg: &StripeConfig,
    locale: crate::i18n::SiteLocale,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    create_checkout_session_with_locale_and_invite_tracked(cfg, locale, None, guard).await
}

/// Like [`create_checkout_session_with_locale_tracked`], attaching an optional keyed-BLAKE3
/// single-use invite digest (`s3nomi_once_invite_digest`, never raw invite code) to metadata.
pub async fn create_checkout_session_with_locale_and_invite_tracked(
    cfg: &StripeConfig,
    locale: crate::i18n::SiteLocale,
    once_invite_digest_hex: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let base_site = cfg.site_url.trim_end_matches('/');
    let pfx = locale.path_prefix();

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "subscription".into()),
        ("locale".into(), locale.stripe_locale().into()),
        (
            "success_url".into(),
            format!("{base_site}{pfx}/welcome?session_id={{CHECKOUT_SESSION_ID}}"),
        ),
        (
            "cancel_url".into(),
            format!("{base_site}{pfx}/pricing?annual_fallback=1"),
        ),
        ("billing_address_collection".into(), "required".into()),
        (
            "payment_method_options[card][request_three_d_secure]".into(),
            "any".into(),
        ),
        (
            "custom_text[submit][message]".into(),
            format!(
                "Immediate provisioning: all sales are final and non-refundable upon checkout. \
                 By subscribing you accept the Terms ({base_site}{pfx}/terms) and Privacy Policy ({base_site}{pfx}/privacy). \
                 Data is encrypted client-side; we cannot recover lost keys."
            ),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[quota_gb]".into(), QUOTA_GB.to_string()),
        ("metadata[monthly_quota_gb]".into(), MONTHLY_QUOTA_GB.into()),
        (
            "subscription_data[metadata][order_type]".into(),
            "subscription".into(),
        ),
        (
            "subscription_data[metadata][quota_gb]".into(),
            QUOTA_GB.to_string(),
        ),
        (
            "subscription_data[metadata][monthly_quota_gb]".into(),
            MONTHLY_QUOTA_GB.into(),
        ),
    ];
    match &cfg.price_id {
        Some(id) => {
            form.push(("line_items[0][price]".into(), id.clone()));
            form.push(("metadata[price_id]".into(), id.clone()));
            form.push(("subscription_data[metadata][price_id]".into(), id.clone()));
        }
        None => {
            let p = "line_items[0][price_data]";
            form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (format!("{p}[unit_amount]"), (PRICE_USD * 100).to_string()),
                (format!("{p}[recurring][interval]"), "year".into()),
                (
                    format!("{p}[product_data][name]"),
                    format!("s3nomi {QUOTA_GB} GiB annual ({MONTHLY_QUOTA_GB} GiB/month)"),
                ),
                (
                    format!("{p}[product_data][description]"),
                    "S3-compatible private storage (8.4 GiB/mo, 100 GiB/yr); funds formally verified seL4 node development".into(),
                ),
            ]);
        }
    }

    if let Some(hex_digest) = once_invite_digest_hex
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        form.push((
            format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.to_ascii_lowercase(),
        ));
        form.push((
            format!("subscription_data[metadata][{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.to_ascii_lowercase(),
        ));
    }
    append_tos_evidence_metadata(&mut form, Some("subscription_data[metadata]"));
    append_automatic_tax_params(cfg, &mut form);
    let res = send_checkout_form(cfg, key, &form, guard).await;
    for (_, val) in &mut form {
        val.zeroize();
    }
    res
}

fn append_automatic_tax_params(cfg: &StripeConfig, form: &mut Vec<(String, String)>) {
    if !cfg.automatic_tax {
        return;
    }
    const PRICE_DATA_PREFIX: &str = "line_items[0][price_data]";
    if form.iter().any(|(k, _)| k.starts_with(PRICE_DATA_PREFIX))
        && !form
            .iter()
            .any(|(k, _)| k == "line_items[0][price_data][tax_behavior]")
    {
        form.push((
            format!("{PRICE_DATA_PREFIX}[tax_behavior]"),
            "exclusive".into(),
        ));
    }
    form.push(("automatic_tax[enabled]".into(), "true".into()));
    if form.iter().any(|(k, _)| k == "customer") {
        form.push(("customer_update[address]".into(), "auto".into()));
    }
}

/// Prepaid one-time pass tiers (`mode: "payment"`, `auto_renew=false`) compatible with
/// non-reloadable retail Visa/Mastercard gift cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckoutPassPlan {
    /// 1-Year Prepaid Pass: `$100.00 USD`, `100 GiB/yr`, `8.4 GiB/30-day cycle`, `365` days.
    Annual1Yr,
    /// 6-Month Starter Pass: `$40.00 USD`, `40 GiB / 6 months`, `6.7 GiB/30-day cycle`, `180` days.
    Starter6Mo,
}

impl CheckoutPassPlan {
    pub fn from_form_str(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Annual1Yr),
            Some(v) if v.eq_ignore_ascii_case("annual") || v.eq_ignore_ascii_case("1y") => {
                Ok(Self::Annual1Yr)
            }
            Some(v)
                if v.eq_ignore_ascii_case("starter")
                    || v.eq_ignore_ascii_case("6m")
                    || v.eq_ignore_ascii_case("starter_6m") =>
            {
                Ok(Self::Starter6Mo)
            }
            Some(_) => Err("unsupported pass plan"),
        }
    }

    pub const fn price_usd(self) -> u32 {
        match self {
            Self::Annual1Yr => PRICE_USD,
            Self::Starter6Mo => STARTER_PASS_PRICE_USD,
        }
    }

    pub const fn quota_gb(self) -> u32 {
        match self {
            Self::Annual1Yr => QUOTA_GB,
            Self::Starter6Mo => STARTER_PASS_QUOTA_GB,
        }
    }

    pub const fn monthly_quota_gb(self) -> &'static str {
        match self {
            Self::Annual1Yr => MONTHLY_QUOTA_GB,
            Self::Starter6Mo => STARTER_PASS_MONTHLY_QUOTA_GB,
        }
    }

    pub const fn duration_days(self) -> u32 {
        match self {
            Self::Annual1Yr => ANNUAL_DURATION_DAYS,
            Self::Starter6Mo => STARTER_PASS_DURATION_DAYS,
        }
    }

    pub fn configured_price_id(self, cfg: &StripeConfig) -> Option<&str> {
        match self {
            Self::Annual1Yr => cfg.pass_price_id.as_deref(),
            Self::Starter6Mo => cfg.starter_pass_price_id.as_deref(),
        }
    }
}

fn append_pass_plan_line_item(
    cfg: &StripeConfig,
    plan: CheckoutPassPlan,
    form: &mut Vec<(String, String)>,
) {
    match plan.configured_price_id(cfg) {
        Some(id) => {
            form.push(("line_items[0][price]".into(), id.to_owned()));
            form.push(("metadata[price_id]".into(), id.to_owned()));
            form.push((
                "payment_intent_data[metadata][price_id]".into(),
                id.to_owned(),
            ));
        }
        None => {
            let p = "line_items[0][price_data]";
            let name = match plan {
                CheckoutPassPlan::Annual1Yr => {
                    format!(
                        "s3nomi 1-Year Prepaid Pass ({QUOTA_GB} GiB, {MONTHLY_QUOTA_GB} GiB/30d)"
                    )
                }
                CheckoutPassPlan::Starter6Mo => format!(
                    "s3nomi 6-Month Starter Pass ({STARTER_PASS_QUOTA_GB} GiB, {STARTER_PASS_MONTHLY_QUOTA_GB} GiB/30d)"
                ),
            };
            form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (
                    format!("{p}[unit_amount]"),
                    (plan.price_usd() * 100).to_string(),
                ),
                (format!("{p}[product_data][name]"), name),
                (
                    format!("{p}[product_data][description]"),
                    format!(
                        "One-time prepaid pass ({} GiB total, {} GiB/30d, {} days, no auto-renew)",
                        plan.quota_gb(),
                        plan.monthly_quota_gb(),
                        plan.duration_days()
                    ),
                ),
            ]);
        }
    }
}

/// Creates a one-time zero-email Prepaid Pass Checkout Session (`mode: "payment"`, `auto_renew: "false"`)
/// for either the 1-Year Prepaid Pass (`$100 / 100 GiB`) or 6-Month Starter Pass (`$40 / 40 GiB`),
/// passing `customer_creation: "always"` (while still ingesting `0` customer emails per `6.19`) so
/// every Prepaid Pass gets a real `cus_...` identifier for EFW/dispute/refund webhooks and receipts.
pub async fn create_pass_checkout_session_with_locale_tracked(
    cfg: &StripeConfig,
    plan: CheckoutPassPlan,
    locale: crate::i18n::SiteLocale,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    create_pass_checkout_session_with_locale_and_invite_tracked(cfg, plan, locale, None, guard)
        .await
}

/// Like [`create_pass_checkout_session_with_locale_tracked`], attaching an optional keyed-BLAKE3
/// single-use invite digest (`s3nomi_once_invite_digest`, never raw invite code) to metadata.
pub async fn create_pass_checkout_session_with_locale_and_invite_tracked(
    cfg: &StripeConfig,
    plan: CheckoutPassPlan,
    locale: crate::i18n::SiteLocale,
    once_invite_digest_hex: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let base_site = cfg.site_url.trim_end_matches('/');
    let pfx = locale.path_prefix();
    let quota_str = plan.quota_gb().to_string();
    let monthly_str = plan.monthly_quota_gb().to_string();
    let duration_str = plan.duration_days().to_string();

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("customer_creation".into(), "always".into()),
        ("locale".into(), locale.stripe_locale().into()),
        (
            "success_url".into(),
            format!("{base_site}{pfx}/welcome?session_id={{CHECKOUT_SESSION_ID}}"),
        ),
        ("cancel_url".into(), format!("{base_site}{pfx}/pricing")),
        ("billing_address_collection".into(), "required".into()),
        (
            "custom_text[submit][message]".into(),
            format!(
                "One-time prepaid pass (no auto-renew). Immediate provisioning: all sales are final and non-refundable upon checkout. \
                 By purchasing you accept the Terms ({base_site}{pfx}/terms) and Privacy Policy ({base_site}{pfx}/privacy). \
                 Data is encrypted client-side; we cannot recover lost keys."
            ),
        ),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[quota_gb]".into(), quota_str.clone()),
        ("metadata[monthly_quota_gb]".into(), monthly_str.clone()),
        ("metadata[duration_days]".into(), duration_str.clone()),
        (
            "payment_intent_data[metadata][order_type]".into(),
            "subscription".into(),
        ),
        (
            "payment_intent_data[metadata][auto_renew]".into(),
            "false".into(),
        ),
        ("payment_intent_data[metadata][quota_gb]".into(), quota_str),
        (
            "payment_intent_data[metadata][monthly_quota_gb]".into(),
            monthly_str,
        ),
        (
            "payment_intent_data[metadata][duration_days]".into(),
            duration_str,
        ),
    ];
    if let Some(hex_digest) = once_invite_digest_hex
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        form.push((
            format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.to_ascii_lowercase(),
        ));
        form.push((
            format!("payment_intent_data[metadata][{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.to_ascii_lowercase(),
        ));
    }
    append_tos_evidence_metadata(&mut form, Some("payment_intent_data[metadata]"));
    append_pass_plan_line_item(cfg, plan, &mut form);
    append_automatic_tax_params(cfg, &mut form);

    let res = send_checkout_form(cfg, key, &form, guard).await;
    for (_, val) in &mut form {
        val.zeroize();
    }
    res
}

/// Creates a one-time manual pass renewal Checkout Session (`mode: "payment"`, `order_type: "renewal"`)
/// bound to an existing `access_key_id` (`AKIA...`) so prepaid pass holders can extend their existing
/// Tenant ID and bucket without rotating keys or migrating data.
pub async fn create_renew_checkout_session_with_auth_plan_and_locale_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    plan: CheckoutPassPlan,
    customer_id: Option<&str>,
    secret_authenticated: bool,
    locale: crate::i18n::SiteLocale,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let ak = normalize_access_key_id(access_key_id);
    if !is_valid_access_key_id(&ak) {
        return Err("invalid AWS_ACCESS_KEY_ID format (expected AKIA...)".into());
    }
    let base_site = cfg.site_url.trim_end_matches('/');
    let pfx = locale.path_prefix();
    let quota_str = plan.quota_gb().to_string();
    let monthly_str = plan.monthly_quota_gb().to_string();
    let duration_str = plan.duration_days().to_string();
    let auth_flag = if secret_authenticated { "1" } else { "0" };

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("locale".into(), locale.stripe_locale().into()),
        (
            "success_url".into(),
            format!("{base_site}{pfx}/welcome?session_id={{CHECKOUT_SESSION_ID}}"),
        ),
        ("cancel_url".into(), format!("{base_site}{pfx}/pricing")),
        ("billing_address_collection".into(), "required".into()),
        (
            "custom_text[submit][message]".into(),
            format!(
                "One-time pass renewal (no auto-renew). Immediate provisioning: all sales are final and non-refundable upon checkout. \
                 By purchasing you accept the Terms ({base_site}{pfx}/terms) and Privacy Policy ({base_site}{pfx}/privacy). \
                 Data is encrypted client-side; we cannot recover lost keys."
            ),
        ),
        ("client_reference_id".into(), ak.clone()),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[order_type]".into(), "renewal".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[access_key_id]".into(), ak.clone()),
        ("metadata[quota_gb]".into(), quota_str.clone()),
        ("metadata[monthly_quota_gb]".into(), monthly_str.clone()),
        ("metadata[duration_days]".into(), duration_str.clone()),
        (
            "metadata[secret_authenticated]".into(),
            auth_flag.to_string(),
        ),
        (
            "payment_intent_data[metadata][order_type]".into(),
            "renewal".into(),
        ),
        (
            "payment_intent_data[metadata][auto_renew]".into(),
            "false".into(),
        ),
        ("payment_intent_data[metadata][access_key_id]".into(), ak),
        ("payment_intent_data[metadata][quota_gb]".into(), quota_str),
        (
            "payment_intent_data[metadata][monthly_quota_gb]".into(),
            monthly_str,
        ),
        (
            "payment_intent_data[metadata][duration_days]".into(),
            duration_str,
        ),
        (
            "payment_intent_data[metadata][secret_authenticated]".into(),
            auth_flag.to_string(),
        ),
    ];
    if secret_authenticated
        && let Some(cid) = customer_id
            .map(str::trim)
            .filter(|c| is_bindable_stripe_customer_id(c))
    {
        form.push(("customer".into(), cid.to_owned()));
    }
    append_tos_evidence_metadata(&mut form, Some("payment_intent_data[metadata]"));
    append_pass_plan_line_item(cfg, plan, &mut form);
    append_automatic_tax_params(cfg, &mut form);

    let res = match send_checkout_form(cfg, key, &form, guard).await {
        Ok(ok) => Ok(ok),
        Err(err)
            if secret_authenticated
                && customer_id
                    .map(str::trim)
                    .is_some_and(is_bindable_stripe_customer_id)
                && err.contains("resource_missing") =>
        {
            form.retain(|(k, _)| k != "customer" && k != "customer_update[address]");
            send_checkout_form(cfg, key, &form, guard).await
        }
        Err(err) => Err(err),
    };
    for (_, val) in &mut form {
        val.zeroize();
    }
    res
}

/// Normalizes a user-supplied `AWS_ACCESS_KEY_ID` by trimming whitespace and uppercasing ASCII
/// characters so accidental lowercase `akia...` pastes match `s3nomi`'s uppercase `AKIA...` store keys.
pub fn normalize_access_key_id(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

/// Validates that `access_key_id` is a well-formed s3nomi Access Key ID (`AKIA` followed by 12..=32 ASCII alphanumeric characters).
pub fn is_valid_access_key_id(access_key_id: &str) -> bool {
    let trimmed = access_key_id.trim();
    trimmed.len() >= 16
        && trimmed.len() <= 36
        && trimmed.starts_with("AKIA")
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Validates that `secret_access_key` is a non-empty, syntactically plausible S3 Secret Access Key
/// (`32..=128` visible ASCII characters `0x21..=0x7E` with zero whitespace or control bytes).
/// Strictly required on privileged account endpoints (`POST /billing-portal`, `POST /account/rotate-key`)
/// so secretless `AKIA...` strings can never open billing sessions or rotate keys (`3.9.2`).
pub fn is_valid_secret_access_key(secret_key: &str) -> bool {
    let trimmed = secret_key.trim();
    (32..=128).contains(&trimmed.len()) && is_visible_ascii_token(trimmed)
}

/// Validates that `customer_id` is a syntactically well-formed Stripe Customer ID
/// (`cus_` followed by 1..=124 ASCII `[A-Za-z0-9_]` characters).
/// Rejects local/synthetic tenant identifiers such as `tenant-...` or `cus-storm-...`.
pub fn is_valid_stripe_customer_id(customer_id: &str) -> bool {
    let trimmed = customer_id.trim();
    trimmed.len() >= 5
        && trimmed.len() <= 128
        && trimmed.starts_with("cus_")
        && trimmed[4..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn is_bindable_stripe_customer_id(customer_id: &str) -> bool {
    let trimmed = customer_id.trim();
    is_valid_stripe_customer_id(trimmed) && !trimmed.starts_with("cus_devskip_")
}

/// Validates that `charge_id` is a syntactically well-formed Stripe Charge ID
/// (`ch_` or `py_` followed by 1..=124 ASCII `[A-Za-z0-9_]` characters).
pub fn is_valid_stripe_charge_id(charge_id: &str) -> bool {
    let trimmed = charge_id.trim();
    let rest = trimmed
        .strip_prefix("ch_")
        .or_else(|| trimmed.strip_prefix("py_"));
    trimmed.len() <= 128
        && rest.is_some_and(|r| {
            !r.is_empty() && r.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Creates a one-time top-up Checkout Session ($10 for 10 GiB) associated with `access_key_id` and returns its hosted URL.
pub async fn create_topup_checkout_session(
    cfg: &StripeConfig,
    access_key_id: &str,
) -> Result<String, String> {
    create_topup_checkout_session_for_customer_tracked(cfg, access_key_id, None, None).await
}

/// Creates a one-time top-up Checkout Session and registers its minted `cs_*` ID in `guard`.
pub async fn create_topup_checkout_session_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    create_topup_checkout_session_for_customer_tracked(cfg, access_key_id, None, guard).await
}

/// Creates a one-time top-up Checkout Session ($10 for 10 GiB) bound to `access_key_id` (and to the
/// subscriber's existing Stripe `Customer` when `customer_id` is a valid `cus_*` ID, automatically
/// falling back to guest payment mode without `customer_creation=always` if the local `cus_*` ID
/// does not exist in Stripe) and stamps `payment_intent_data[metadata]` so downstream `Charge`
/// refund/dispute webhooks retain full s3nomi top-up ownership metadata.
pub async fn create_topup_checkout_session_for_customer_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    customer_id: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    create_topup_checkout_session_with_quantity_tracked(cfg, access_key_id, 1, customer_id, guard)
        .await
}

/// Creates a one-time multi-pack top-up Checkout Session (`quantity` in `1..=MAX_TOPUP_QUANTITY`,
/// `quantity * $10` for `quantity * 10 GiB`) bound to normalized uppercase `access_key_id` (`AKIA...`)
/// and optional existing `customer_id` (`cus_*`), stamping exact `unit_quota_gb`, `topup_quantity`,
/// `quota_gb`, and `secret_authenticated` metadata on both the Checkout Session and
/// `payment_intent_data[metadata]`.
pub async fn create_topup_checkout_session_with_quantity_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    quantity: u32,
    customer_id: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<String, String> {
    let secret_authenticated = customer_id
        .map(str::trim)
        .is_some_and(is_valid_stripe_customer_id);
    create_topup_checkout_session_with_auth_and_quantity_tracked(
        cfg,
        access_key_id,
        quantity,
        customer_id,
        secret_authenticated,
        guard,
    )
    .await
    .map(|(_sid, url)| url)
}

/// Creates a one-time multi-pack top-up Checkout Session (`quantity` in `1..=MAX_TOPUP_QUANTITY`),
/// returning `(session_id, checkout_url)`.
///
/// Anti-griefing isolation (`6.14`):
/// - When `secret_authenticated == false` (`secret_access_key` omitted), **never** sends
///   `customer` or `customer_creation` to Stripe, creating an isolated guest session stamped with
///   `metadata[secret_authenticated]="0"` and `payment_intent_data[metadata][secret_authenticated]="0"`.
/// - When `secret_authenticated == true` (`secret_access_key` supplied & verified), binds
///   `("customer", cus_id)` (with automatic guest fallback on `No such customer`) and stamps
///   `metadata[secret_authenticated]="1"` + `payment_intent_data[metadata][secret_authenticated]="1"`.
pub async fn create_topup_checkout_session_with_auth_and_quantity_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    quantity: u32,
    customer_id: Option<&str>,
    secret_authenticated: bool,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
        cfg,
        access_key_id,
        quantity,
        customer_id,
        secret_authenticated,
        crate::i18n::SiteLocale::En,
        guard,
    )
    .await
}

/// Locale-aware top-up Checkout Session creator (`6.16`): localizes `success_url`, `cancel_url`,
/// and Stripe `locale` (`Ar`/`Hi` -> `"auto"`, `Es` -> `"es-419"`).
pub async fn create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    quantity: u32,
    customer_id: Option<&str>,
    secret_authenticated: bool,
    locale: crate::i18n::SiteLocale,
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    if !(1..=MAX_TOPUP_QUANTITY).contains(&quantity) {
        return Err(format!(
            "invalid top-up quantity {quantity}: must be between 1 and {MAX_TOPUP_QUANTITY}"
        ));
    }
    let ak = normalize_access_key_id(access_key_id);
    if !is_valid_access_key_id(&ak) {
        return Err("invalid access_key_id: must start with AKIA and contain 16..=36 alphanumeric characters".into());
    }
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let total_quota_gb = u64::from(TOPUP_QUOTA_GB) * u64::from(quantity);
    let auth_flag = if secret_authenticated { "1" } else { "0" };
    let base_site = cfg.site_url.trim_end_matches('/');
    let pfx = locale.path_prefix();

    let mut base_form: Vec<(String, String)> = vec![
        ("mode".into(), "payment".into()),
        ("locale".into(), locale.stripe_locale().into()),
        ("client_reference_id".into(), ak.clone()),
        (
            "success_url".into(),
            format!("{base_site}{pfx}/welcome?session_id={{CHECKOUT_SESSION_ID}}"),
        ),
        (
            "cancel_url".into(),
            format!("{base_site}{pfx}/pricing#topup"),
        ),
        ("billing_address_collection".into(), "required".into()),
        (
            "custom_text[submit][message]".into(),
            format!(
                "Applies {total_quota_gb} GiB directly to S3 Access Key {ak}. Immediate provisioning: all sales are final and non-refundable upon checkout. \
                 By purchasing you accept the Terms ({base_site}{pfx}/terms) and Privacy Policy ({base_site}{pfx}/privacy). \
                 Data is encrypted client-side; we cannot recover lost keys."
            ),
        ),
        ("line_items[0][quantity]".into(), quantity.to_string()),
        ("metadata[order_type]".into(), "topup".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[access_key_id]".into(), ak.clone()),
        ("metadata[unit_quota_gb]".into(), TOPUP_QUOTA_GB.to_string()),
        ("metadata[topup_quantity]".into(), quantity.to_string()),
        ("metadata[quota_gb]".into(), total_quota_gb.to_string()),
        ("metadata[secret_authenticated]".into(), auth_flag.into()),
        (
            "payment_intent_data[metadata][order_type]".into(),
            "topup".into(),
        ),
        (
            "payment_intent_data[metadata][auto_renew]".into(),
            "false".into(),
        ),
        (
            "payment_intent_data[metadata][access_key_id]".into(),
            ak.clone(),
        ),
        (
            "payment_intent_data[metadata][unit_quota_gb]".into(),
            TOPUP_QUOTA_GB.to_string(),
        ),
        (
            "payment_intent_data[metadata][topup_quantity]".into(),
            quantity.to_string(),
        ),
        (
            "payment_intent_data[metadata][quota_gb]".into(),
            total_quota_gb.to_string(),
        ),
        (
            "payment_intent_data[metadata][secret_authenticated]".into(),
            auth_flag.into(),
        ),
    ];
    append_tos_evidence_metadata(&mut base_form, Some("payment_intent_data[metadata]"));
    match &cfg.topup_price_id {
        Some(id) => {
            base_form.push(("line_items[0][price]".into(), id.clone()));
            base_form.push(("metadata[price_id]".into(), id.clone()));
            base_form.push(("payment_intent_data[metadata][price_id]".into(), id.clone()));
        }
        None => {
            let p = "line_items[0][price_data]";
            base_form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (
                    format!("{p}[unit_amount]"),
                    (TOPUP_PRICE_USD * 100).to_string(),
                ),
                (
                    format!("{p}[product_data][name]"),
                    format!("s3nomi {TOPUP_QUOTA_GB} GiB top-up ({ak})"),
                ),
                (
                    format!("{p}[product_data][description]"),
                    format!(
                        "{TOPUP_QUOTA_GB} GiB storage quota top-up pack for S3 Access Key {ak}"
                    ),
                ),
            ]);
        }
    }

    if secret_authenticated
        && let Some(cid) = customer_id
            .map(str::trim)
            .filter(|c| is_bindable_stripe_customer_id(c))
    {
        let mut with_customer = base_form.clone();
        with_customer.push(("customer".into(), cid.to_owned()));
        append_automatic_tax_params(cfg, &mut with_customer);
        match send_checkout_form_inner(cfg, key, &with_customer, guard).await {
            Ok(pair) => return Ok(pair),
            Err(CheckoutFormSubmitError::MissingStripeCustomer) => {
                tracing::warn!(
                    "Stripe customer not found during top-up checkout; retrying checkout without customer binding"
                );
            }
            Err(CheckoutFormSubmitError::Other(e)) => return Err(e),
        }
    }

    append_automatic_tax_params(cfg, &mut base_form);
    send_checkout_form(cfg, key, &base_form, guard).await
}

/// Failure reasons returned when creating a hosted Stripe Billing Portal session (`POST /v1/billing_portal/sessions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BillingPortalError {
    /// Tenant ID is absent or not a valid `cus_*` Stripe Customer ID (e.g. CLI-provisioned local tenant).
    InvalidCustomerId,
    /// Stripe reported HTTP `400`/`404` `No such customer` for `customer_id`.
    MissingStripeCustomer,
    /// Stripe Customer Portal has not yet been activated/saved in the Stripe Dashboard.
    PortalNotConfigured(String),
    /// Network, timeout, authentication, `429`, `5xx`, or malformed response error.
    Other(String),
}

pub(crate) fn validate_stripe_redirect_url(
    cfg: &StripeConfig,
    raw_url: &str,
) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err("stripe session response contained an empty or unsafe redirect URL".into());
    }
    if trimmed.starts_with("https://") {
        return Ok(trimmed.to_owned());
    }
    if !cfg.is_live_key()
        && (trimmed.starts_with("http://127.0.0.1")
            || trimmed.starts_with("http://localhost")
            || trimmed.starts_with("http://[::1]"))
    {
        return Ok(trimmed.to_owned());
    }
    Err("stripe session response URL must use https://".into())
}

pub(crate) fn validate_stripe_checkout_url(
    cfg: &StripeConfig,
    raw_url: &str,
) -> Result<String, String> {
    let trimmed = validate_stripe_redirect_url(cfg, raw_url)?;
    if cfg.is_live_key() && !trimmed.starts_with("https://checkout.stripe.com/") {
        return Err(
            "stripe checkout session URL must start with https://checkout.stripe.com/ in live mode"
                .into(),
        );
    }
    Ok(trimmed)
}

fn sanitize_stripe_error_token(raw: Option<&str>, default: &str) -> String {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return default.to_string();
    };
    let clean: String = s
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if clean.is_empty() {
        default.to_string()
    } else {
        clean
    }
}

pub fn format_reqwest_error_without_url(err: reqwest::Error) -> String {
    err.without_url().to_string()
}

/// Creates a short-lived, single-use Stripe Billing Portal session (`POST /v1/billing_portal/sessions`)
/// bound to `customer_id` (`cus_...`), allowing the authenticated subscriber to cancel auto-renewal at
/// period end, update an expiring payment method before Year-2 renewal, or download invoices / VAT receipts.
///
/// `return_page` is strictly whitelisted to `"/faq"` (`{site_url}/faq#manage-billing`) or default
/// `"/pricing"` (`{site_url}/pricing#manage-billing`) so `return_url` can never act as an open redirect.
pub async fn create_billing_portal_session(
    cfg: &StripeConfig,
    customer_id: &str,
    return_page: &str,
) -> Result<String, BillingPortalError> {
    create_billing_portal_session_for_locale(
        cfg,
        customer_id,
        return_page,
        crate::i18n::SiteLocale::En,
    )
    .await
}

/// Locale-aware Stripe Billing Portal session creator (`6.16`): localizes `return_url` and passes
/// `("locale", locale.stripe_locale())`.
pub async fn create_billing_portal_session_for_locale(
    cfg: &StripeConfig,
    customer_id: &str,
    return_page: &str,
    locale: crate::i18n::SiteLocale,
) -> Result<String, BillingPortalError> {
    let cid = customer_id.trim();
    if !is_bindable_stripe_customer_id(cid) {
        return Err(BillingPortalError::InvalidCustomerId);
    }
    let key = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| BillingPortalError::Other("STRIPE_SECRET_KEY not set".into()))?;
    if !is_visible_ascii_token(key) {
        return Err(BillingPortalError::Other(
            "STRIPE_SECRET_KEY contains invalid characters".into(),
        ));
    }

    let base_site = cfg.site_url.trim_end_matches('/');
    let return_base = match return_page.trim() {
        "faq" | "/faq" => "/faq",
        _ => "/pricing",
    };
    let return_url = format!(
        "{base_site}{}#manage-billing",
        locale.localize_path(return_base)
    );

    let mut form: Vec<(String, String)> = vec![
        ("customer".into(), cid.to_owned()),
        ("return_url".into(), return_url),
        ("locale".into(), locale.stripe_locale().into()),
    ];
    if let Some(ref bpc) = cfg.portal_config_id {
        let bpc_trimmed = bpc.trim();
        if !bpc_trimmed.is_empty() {
            form.push(("configuration".into(), bpc_trimmed.to_owned()));
        }
    }

    let endpoint = format!(
        "{}/v1/billing_portal/sessions",
        cfg.api_base.trim_end_matches('/')
    );
    let client = http_client().map_err(BillingPortalError::Other)?;
    let resp = client
        .post(&endpoint)
        .bearer_auth(key)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            BillingPortalError::Other(format!(
                "stripe billing portal request failed: {}",
                format_reqwest_error_without_url(e)
            ))
        })?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        BillingPortalError::Other(format!(
            "bad stripe billing portal response: {}",
            format_reqwest_error_without_url(e)
        ))
    })?;
    if !status.is_success() {
        if is_missing_stripe_customer_error(status, &body) {
            return Err(BillingPortalError::MissingStripeCustomer);
        }
        let err_type = sanitize_stripe_error_token(body["error"]["type"].as_str(), "api_error");
        let err_code = sanitize_stripe_error_token(body["error"]["code"].as_str(), "unknown");
        let msg = body["error"]["message"].as_str().unwrap_or("");
        if status == reqwest::StatusCode::BAD_REQUEST
            && msg
                .to_ascii_lowercase()
                .contains("configuration has not been created")
        {
            return Err(BillingPortalError::PortalNotConfigured(
                "stripe billing portal configuration has not been created".into(),
            ));
        }
        return Err(BillingPortalError::Other(format!(
            "stripe billing portal error {status} (type={err_type}, code={err_code})"
        )));
    }
    if let Some(obj) = body.get("object").and_then(serde_json::Value::as_str)
        && obj != "billing_portal.session"
    {
        return Err(BillingPortalError::Other(
            "unexpected object type in billing_portal/sessions response".into(),
        ));
    }
    if let Some(live) = body.get("livemode").and_then(serde_json::Value::as_bool) {
        if cfg.is_live_key() && !live {
            return Err(BillingPortalError::Other(
                "test-mode billing portal session rejected in live mode".into(),
            ));
        }
        if cfg.is_test_key() && live {
            return Err(BillingPortalError::Other(
                "live-mode billing portal session rejected in test mode".into(),
            ));
        }
    }
    let raw_url = body["url"]
        .as_str()
        .ok_or_else(|| BillingPortalError::Other("no url in billing portal session".into()))?;
    validate_stripe_redirect_url(cfg, raw_url).map_err(BillingPortalError::Other)
}

/// Outcome of inspecting a Checkout Session via Stripe's REST API.
#[derive(Debug, Clone)]
pub enum CheckoutSessionLookup {
    /// Verified s3nomi session is paid (`"paid"` or `"no_payment_required"`, e.g. 100% promo code) and ready to provision.
    Paid(serde_json::Value),
    /// Verified s3nomi checkout completed (`status == "complete"`), but asynchronous bank/SEPA/ACH settlement is still `"unpaid"`.
    AwaitingAsyncPayment(serde_json::Value),
    /// Verified s3nomi checkout expired without payment (`status == "expired"`).
    Expired,
    /// Session ID returned HTTP `404 Not Found` from Stripe.
    NonExistent,
    /// Session is still `"open"`, belongs to a non-s3nomi product, has ineligible ID prefix, or `STRIPE_SECRET_KEY` is unconfigured.
    NotFound,
}

/// Fetches a Checkout Session by `session_id` from Stripe's REST API when `STRIPE_SECRET_KEY` is configured:
/// - Requires strict `cs_live_` / `cs_test_` prefix & length (`20..=128`) aligned with `STRIPE_SECRET_KEY`,
/// - Verifies that the returned Checkout Session belongs to `s3nomi_site` (`metadata.order_type`, `mode`, `price_id`, `success_url`, `livemode`),
/// - Returns `Ok(NonExistent)` **only** on HTTP `404` and propagates `401`/`403`/`429`/`5xx` as `Err(...)` so transient Stripe errors are never treated or cached as `NotFound`.
///
/// Client bootstrap payload returned to hydrated WASM forms for embedded zero-email
/// Stripe.js `Payment Element` checkouts (`ZeroizeOnDrop` + redacted `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PaymentElementBootstrap {
    pub session_id: String,
    pub client_secret: String,
    pub publishable_key: String,
    pub amount_cents: u64,
    pub currency: String,
}

impl std::fmt::Debug for PaymentElementBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentElementBootstrap")
            .field("session_id", &"[REDACTED]")
            .field("client_secret", &"[REDACTED]")
            .field("publishable_key", &self.publishable_key)
            .field("amount_cents", &self.amount_cents)
            .field("currency", &self.currency)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentElementCreateError {
    InvalidPromoCode,
    Other(String),
}

impl std::fmt::Display for PaymentElementCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPromoCode => write!(f, "invalid or inactive promotion code"),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

fn mint_payment_element_claim_cap() -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut())
        .map_err(|e| format!("CSPRNG failed minting claim capability token: {e}"))?;
    crate::vault_kit::encode_base64url_nopad(raw.as_ref())
        .map_err(|e| format!("base64url encoding failed for claim capability token: {e}"))
}

fn validate_payment_intent_client_secret(raw: &str, expected_pi_id: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() > 256 || !is_visible_ascii_token(trimmed) {
        return None;
    }
    let (pi_part, secret_tail) = trimmed.split_once("_secret_")?;
    if pi_part != expected_pi_id
        || secret_tail.len() < 12
        || !secret_tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

async fn send_stripe_form_json(
    cfg: &StripeConfig,
    key: &str,
    path: &str,
    form: &[(String, String)],
    idempotency_key: Option<&str>,
) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
    let key = key.trim();
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let endpoint = format!("{}{path}", cfg.api_base.trim_end_matches('/'));
    let mut req = http_client()?.post(&endpoint).bearer_auth(key).form(form);
    if let Some(idem) = idempotency_key {
        req = req.header("Idempotency-Key", idem);
    }
    let resp = req.send().await.map_err(|e| {
        format!(
            "stripe request failed: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    Ok((status, body))
}

fn format_stripe_api_error(status: reqwest::StatusCode, body: &serde_json::Value) -> String {
    let err_type = sanitize_stripe_error_token(body["error"]["type"].as_str(), "api_error");
    let err_code = sanitize_stripe_error_token(body["error"]["code"].as_str(), "unknown");
    let err_param = sanitize_stripe_error_token(body["error"]["param"].as_str(), "none");
    format!("stripe error {status} (type={err_type}, code={err_code}, param={err_param})")
}

async fn best_effort_delete_stripe_resource(cfg: &StripeConfig, key: &str, path: &str) {
    let key = key.trim();
    if !is_visible_ascii_token(key) {
        return;
    }
    let endpoint = format!("{}{path}", cfg.api_base.trim_end_matches('/'));
    if let Ok(client) = http_client() {
        let _ = client.delete(&endpoint).bearer_auth(key).send().await;
    }
}

async fn best_effort_void_stripe_invoice(cfg: &StripeConfig, key: &str, inv_id: &str) {
    let key = key.trim();
    if !is_visible_ascii_token(key) || !is_valid_stripe_invoice_id(inv_id) {
        return;
    }
    let endpoint = format!(
        "{}/v1/invoices/{inv_id}/void",
        cfg.api_base.trim_end_matches('/')
    );
    if let Ok(client) = http_client() {
        let _ = client.post(&endpoint).bearer_auth(key).send().await;
    }
}

async fn fetch_stripe_price_product_id(
    cfg: &StripeConfig,
    key: &str,
    price_id: &str,
) -> Result<String, String> {
    let key = key.trim();
    let price_id = price_id.trim();
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    if !is_valid_stripe_prefixed_id(price_id, "price_") {
        return Err("invalid STRIPE_PRICE_ID format".into());
    }
    let url = format!(
        "{}/v1/prices/{price_id}",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe price lookup failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    if !resp.status().is_success() {
        return Err(format!(
            "stripe price lookup returned HTTP {}",
            resp.status()
        ));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe price response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    body["product"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_prefixed_id(id, "prod_"))
        .map(ToOwned::to_owned)
        .ok_or_else(|| "stripe price response missing valid prod_ id".to_string())
}

async fn create_anonymous_stripe_customer(
    cfg: &StripeConfig,
    key: &str,
    order_type: &str,
    auto_renew: bool,
) -> Result<String, String> {
    let form = [
        ("metadata[order_type]".to_owned(), order_type.to_owned()),
        (
            "metadata[auto_renew]".to_owned(),
            if auto_renew { "true" } else { "false" }.to_owned(),
        ),
        ("metadata[s3nomi_zero_email]".to_owned(), "1".to_owned()),
    ];
    let (status, body) = send_stripe_form_json(cfg, key, "/v1/customers", &form, None).await?;
    if !status.is_success() {
        return Err(format_stripe_api_error(status, &body));
    }
    body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_customer_id(id))
        .map(ToOwned::to_owned)
        .ok_or_else(|| "stripe customer creation response missing valid cus_ id".into())
}

async fn resolve_or_create_annual_subscription_product_id(
    cfg: &StripeConfig,
    key: &str,
) -> Result<String, String> {
    static PRODUCT_CACHE: OnceLock<Mutex<HashMap<(String, bool), String>>> = OnceLock::new();
    let cache_key = (
        cfg.api_base.trim_end_matches('/').to_owned(),
        cfg.is_live_key(),
    );
    if let Some(cached) = PRODUCT_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
        .cloned()
    {
        return Ok(cached);
    }

    let list_url = format!(
        "{}/v1/products?active=true&limit=20",
        cfg.api_base.trim_end_matches('/')
    );
    if let Ok(resp) = http_client()?
        .get(&list_url)
        .bearer_auth(key.trim())
        .send()
        .await
        && resp.status().is_success()
        && let Ok(list_body) = resp.json::<serde_json::Value>().await
        && let Some(items) = list_body["data"].as_array()
    {
        for item in items {
            if item["metadata"]["s3nomi_product"].as_str() == Some("annual_100gib")
                && let Some(pid) = item["id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| is_valid_stripe_prefixed_id(s, "prod_"))
            {
                PRODUCT_CACHE
                    .get_or_init(|| Mutex::new(HashMap::new()))
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(cache_key, pid.to_owned());
                return Ok(pid.to_owned());
            }
        }
    }

    let create_form = [
        (
            "name".to_owned(),
            format!("s3nomi {QUOTA_GB} GiB annual ({MONTHLY_QUOTA_GB} GiB/month)"),
        ),
        (
            "description".to_owned(),
            "S3-compatible private storage (8.4 GiB/mo, 100 GiB/yr); funds formally verified seL4 node development"
                .to_owned(),
        ),
        (
            "metadata[s3nomi_product]".to_owned(),
            "annual_100gib".to_owned(),
        ),
    ];
    let (status, body) = send_stripe_form_json(
        cfg,
        key,
        "/v1/products",
        &create_form,
        Some("s3nomi-annual-100gib-product-v1"),
    )
    .await?;
    if !status.is_success() {
        return Err(format_stripe_api_error(status, &body));
    }
    let pid = body["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_valid_stripe_prefixed_id(s, "prod_"))
        .ok_or_else(|| "stripe product creation response missing valid prod_ id".to_string())?
        .to_owned();
    PRODUCT_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(cache_key, pid.clone());
    Ok(pid)
}

#[derive(Debug)]
struct ResolvedPromoDiscount {
    promo_id: String,
    percent_off: Option<f64>,
    amount_off_cents: Option<u64>,
}

async fn resolve_active_promotion_code(
    cfg: &StripeConfig,
    key: &str,
    raw_code: &str,
    order_amount_cents: u64,
    target_product_id: Option<&str>,
) -> Result<ResolvedPromoDiscount, PaymentElementCreateError> {
    let code = raw_code.trim();
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    let url = format!(
        "{}/v1/promotion_codes?code={code}&active=true&limit=1&expand[]=data.coupon.applies_to",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()
        .map_err(PaymentElementCreateError::Other)?
        .get(&url)
        .bearer_auth(key.trim())
        .send()
        .await
        .map_err(|e| {
            PaymentElementCreateError::Other(format!(
                "stripe promotion code lookup failed: {}",
                format_reqwest_error_without_url(e)
            ))
        })?;
    if !resp.status().is_success() {
        return Err(PaymentElementCreateError::Other(format!(
            "stripe promotion code lookup returned HTTP {}",
            resp.status()
        )));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        PaymentElementCreateError::Other(format!(
            "bad stripe promotion code response: {}",
            format_reqwest_error_without_url(e)
        ))
    })?;
    let Some(entry) = body["data"].as_array().and_then(|a| a.first()) else {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    };
    if entry.get("active") == Some(&serde_json::Value::Bool(false)) {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if entry
        .get("customer")
        .is_some_and(|v| !v.is_null() && v.as_str().is_some_and(|s| !s.trim().is_empty()))
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    let now_secs = crate::orders::current_unix_secs();
    if let Some(exp) = entry["expires_at"].as_u64()
        && now_secs >= exp
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if let Some(max_red) = entry["max_redemptions"].as_u64()
        && let Some(times) = entry["times_redeemed"].as_u64()
        && times >= max_red
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    let restrictions = &entry["restrictions"];
    if restrictions["first_time_transaction"] == serde_json::Value::Bool(true) {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if let Some(min_amt) = restrictions["minimum_amount"].as_u64() {
        let min_cur_is_usd = restrictions["minimum_amount_currency"]
            .as_str()
            .map(|c| c.eq_ignore_ascii_case("usd"))
            .unwrap_or(true);
        if !min_cur_is_usd || order_amount_cents < min_amt {
            return Err(PaymentElementCreateError::InvalidPromoCode);
        }
    }
    let promo_id = entry["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_prefixed_id(id, "promo_"))
        .ok_or(PaymentElementCreateError::InvalidPromoCode)?
        .to_owned();
    let coupon = if entry["promotion"]["coupon"].is_object() {
        &entry["promotion"]["coupon"]
    } else {
        &entry["coupon"]
    };
    if coupon.get("valid") == Some(&serde_json::Value::Bool(false)) {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if let Some(redeem_by) = coupon["redeem_by"].as_u64()
        && now_secs >= redeem_by
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if let Some(max_red) = coupon["max_redemptions"].as_u64()
        && let Some(times) = coupon["times_redeemed"].as_u64()
        && times >= max_red
    {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    if let Some(products) = coupon["applies_to"]["products"].as_array()
        && !products.is_empty()
    {
        let matched = target_product_id.is_some_and(|tp| {
            products
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|p| p.trim() == tp)
        });
        if !matched {
            return Err(PaymentElementCreateError::InvalidPromoCode);
        }
    }
    let percent_off = coupon["percent_off"]
        .as_f64()
        .filter(|p| p.is_finite() && *p > 0.0 && *p <= 100.0);
    let amount_off_cents = coupon["amount_off"].as_u64().filter(|&a| {
        a > 0
            && coupon["currency"]
                .as_str()
                .map(|c| c.eq_ignore_ascii_case("usd"))
                .unwrap_or(true)
    });
    Ok(ResolvedPromoDiscount {
        promo_id,
        percent_off,
        amount_off_cents,
    })
}

fn apply_promo_discount_cents(
    base_cents: u64,
    promo: &ResolvedPromoDiscount,
) -> Result<u64, PaymentElementCreateError> {
    let discounted = if let Some(pct) = promo.percent_off {
        let factor = ((100.0 - pct) / 100.0).clamp(0.0, 1.0);
        ((base_cents as f64) * factor).round() as u64
    } else if let Some(off) = promo.amount_off_cents {
        base_cents.saturating_sub(off)
    } else {
        base_cents
    };
    if discounted < 50 {
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }
    Ok(discounted)
}

/// Creates a zero-email recurring annual subscription (`$100/yr`) backed by an incomplete
/// `Subscription` + `PaymentIntent` for Stripe.js `Payment Element`, enforcing
/// `request_three_d_secure = "any"` strictly on recurring subscriptions.
pub async fn create_subscription_payment_element_tracked(
    cfg: &StripeConfig,
    promo_code: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, PaymentElementCreateError> {
    create_subscription_payment_element_with_invite_tracked(cfg, promo_code, None, guard).await
}

/// Like [`create_subscription_payment_element_tracked`], attaching an optional keyed-BLAKE3
/// single-use invite digest (`s3nomi_once_invite_digest`, never raw invite code) to metadata.
pub async fn create_subscription_payment_element_with_invite_tracked(
    cfg: &StripeConfig,
    promo_code: Option<&str>,
    once_invite_digest_hex: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, PaymentElementCreateError> {
    if cfg.automatic_tax {
        return Err(PaymentElementCreateError::Other(
            "embedded Payment Element checkout is disabled when STRIPE_AUTOMATIC_TAX is enabled; use Hosted Checkout"
                .into(),
        ));
    }
    let key = cfg
        .secret_key_str()
        .ok_or_else(|| PaymentElementCreateError::Other("STRIPE_SECRET_KEY not set".into()))?;
    let publishable_key = cfg.sanitized_publishable_key().ok_or_else(|| {
        PaymentElementCreateError::Other("STRIPE_PUBLISHABLE_KEY not configured".into())
    })?;
    let base_cents = u64::from(PRICE_USD) * 100;
    let promo_code_trimmed = promo_code.map(str::trim).filter(|s| !s.is_empty());
    let resolved_prod_id = match (&cfg.price_id, promo_code_trimmed) {
        (None, _) => Some(
            resolve_or_create_annual_subscription_product_id(cfg, key)
                .await
                .map_err(PaymentElementCreateError::Other)?,
        ),
        (Some(price_id), Some(_)) => Some(
            fetch_stripe_price_product_id(cfg, key, price_id)
                .await
                .map_err(PaymentElementCreateError::Other)?,
        ),
        (Some(_), None) => None,
    };
    let promo = match promo_code_trimmed {
        Some(raw) => {
            let resolved = resolve_active_promotion_code(
                cfg,
                key,
                raw,
                base_cents,
                resolved_prod_id.as_deref(),
            )
            .await?;
            let _ = apply_promo_discount_cents(base_cents, &resolved)?;
            Some(resolved)
        }
        None => None,
    };
    let claim_cap = mint_payment_element_claim_cap().map_err(PaymentElementCreateError::Other)?;
    let cus_id = create_anonymous_stripe_customer(cfg, key, "subscription", true)
        .await
        .map_err(PaymentElementCreateError::Other)?;

    let mut sub_form: Vec<(String, String)> = vec![
        ("customer".into(), cus_id.clone()),
        ("payment_behavior".into(), "default_incomplete".into()),
        (
            "payment_settings[save_default_payment_method]".into(),
            "on_subscription".into(),
        ),
        (
            "payment_settings[payment_method_types][0]".into(),
            "card".into(),
        ),
        (
            "payment_settings[payment_method_options][card][request_three_d_secure]".into(),
            "any".into(),
        ),
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[quota_gb]".into(), QUOTA_GB.to_string()),
        ("metadata[monthly_quota_gb]".into(), MONTHLY_QUOTA_GB.into()),
        (
            format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
            claim_cap.as_str().to_owned(),
        ),
        ("expand[0]".into(), "latest_invoice".into()),
    ];
    append_tos_evidence_metadata(&mut sub_form, None);
    let clean_once_invite = once_invite_digest_hex
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    if let Some(ref hex_digest) = clean_once_invite {
        sub_form.push((
            format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.clone(),
        ));
    }
    if let Some(ref p) = promo {
        sub_form.push(("discounts[0][promotion_code]".into(), p.promo_id.clone()));
    }
    match &cfg.price_id {
        Some(id) => {
            sub_form.push(("items[0][price]".into(), id.clone()));
            sub_form.push(("metadata[price_id]".into(), id.clone()));
        }
        None => {
            let prod_id = resolved_prod_id.unwrap_or_default();
            sub_form.extend([
                ("items[0][price_data][currency]".into(), "usd".into()),
                (
                    "items[0][price_data][unit_amount]".into(),
                    base_cents.to_string(),
                ),
                (
                    "items[0][price_data][recurring][interval]".into(),
                    "year".into(),
                ),
                ("items[0][price_data][product]".into(), prod_id),
            ]);
        }
    }

    let (sub_status, mut sub_body) =
        match send_stripe_form_json(cfg, key, "/v1/subscriptions", &sub_form, None).await {
            Ok(v) => v,
            Err(e) => {
                best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}"))
                    .await;
                return Err(PaymentElementCreateError::Other(e));
            }
        };
    for (_, v) in &mut sub_form {
        v.zeroize();
    }
    if !sub_status.is_success() {
        let err = format_stripe_api_error(sub_status, &sub_body);
        crate::orders::zeroize_json_value(&mut sub_body);
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(err));
    }
    let Some(sub_id) = sub_body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_subscription_id(id))
        .map(ToOwned::to_owned)
    else {
        crate::orders::zeroize_json_value(&mut sub_body);
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(
            "stripe subscription response missing valid sub_ id".into(),
        ));
    };
    let latest_inv = &sub_body["latest_invoice"];
    let inv_amount_due = latest_inv["amount_due"].as_u64().unwrap_or(base_cents);
    if inv_amount_due < 50 {
        crate::orders::zeroize_json_value(&mut sub_body);
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/subscriptions/{sub_id}")).await;
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::InvalidPromoCode);
    }

    let mut extracted_cs: Option<(String, String)> = None;
    if let Some(cs_raw) = latest_inv["confirmation_secret"]["client_secret"]
        .as_str()
        .or_else(|| latest_inv["payment_intent"]["client_secret"].as_str())
        && let Some((pi_prefix, _)) = cs_raw.trim().split_once("_secret_")
        && is_valid_stripe_payment_intent_id(pi_prefix)
        && let Some(valid_cs) = validate_payment_intent_client_secret(cs_raw, pi_prefix)
    {
        extracted_cs = Some((pi_prefix.to_owned(), valid_cs));
    }

    let pi_id_opt = extracted_cs.as_ref().map(|(p, _)| p.clone()).or_else(|| {
        str_or_obj_id(&latest_inv["payment_intent"])
            .filter(|id| is_valid_stripe_payment_intent_id(id))
            .map(ToOwned::to_owned)
    });
    let latest_inv_id_opt = str_or_obj_id(latest_inv)
        .filter(|id| is_valid_stripe_invoice_id(id))
        .map(ToOwned::to_owned);
    crate::orders::zeroize_json_value(&mut sub_body);

    let pi_id = match pi_id_opt {
        Some(p) => p,
        None => {
            let Some(inv_id) = latest_inv_id_opt else {
                best_effort_delete_stripe_resource(
                    cfg,
                    key,
                    &format!("/v1/subscriptions/{sub_id}"),
                )
                .await;
                best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}"))
                    .await;
                return Err(PaymentElementCreateError::Other(
                    "stripe subscription missing latest_invoice id".into(),
                ));
            };
            let inv_url = format!(
                "{}/v1/invoices/{inv_id}?expand[]=confirmation_secret",
                cfg.api_base.trim_end_matches('/')
            );
            let inv_fetch = async {
                let inv_resp = http_client()?
                    .get(&inv_url)
                    .bearer_auth(key.trim())
                    .send()
                    .await
                    .map_err(|e| {
                        format!(
                            "stripe invoice confirmation_secret fetch failed: {}",
                            format_reqwest_error_without_url(e)
                        )
                    })?;
                if !inv_resp.status().is_success() {
                    return Err(format!(
                        "stripe invoice confirmation_secret fetch returned HTTP {}",
                        inv_resp.status()
                    ));
                }
                let mut inv_body: serde_json::Value = inv_resp.json().await.map_err(|e| {
                    format!(
                        "bad stripe invoice response: {}",
                        format_reqwest_error_without_url(e)
                    )
                })?;
                let cs_res = inv_body["confirmation_secret"]["client_secret"]
                    .as_str()
                    .or_else(|| inv_body["payment_intent"]["client_secret"].as_str())
                    .map(str::to_owned);
                crate::orders::zeroize_json_value(&mut inv_body);
                let cs_raw =
                    cs_res.ok_or("stripe invoice missing confirmation_secret client_secret")?;
                let (pi_prefix, _) = cs_raw
                    .trim()
                    .split_once("_secret_")
                    .ok_or("malformed confirmation_secret client_secret")?;
                if !is_valid_stripe_payment_intent_id(pi_prefix) {
                    return Err("invalid payment_intent id in confirmation_secret".into());
                }
                let valid_cs = validate_payment_intent_client_secret(&cs_raw, pi_prefix)
                    .ok_or("invalid payment_intent client_secret")?;
                Ok::<(String, String), String>((pi_prefix.to_owned(), valid_cs))
            }
            .await;
            match inv_fetch {
                Ok((p, cs)) => {
                    extracted_cs = Some((p.clone(), cs));
                    p
                }
                Err(e) => {
                    best_effort_delete_stripe_resource(
                        cfg,
                        key,
                        &format!("/v1/subscriptions/{sub_id}"),
                    )
                    .await;
                    best_effort_delete_stripe_resource(
                        cfg,
                        key,
                        &format!("/v1/customers/{cus_id}"),
                    )
                    .await;
                    return Err(PaymentElementCreateError::Other(e));
                }
            }
        }
    };

    let mode_tag = if cfg.is_live_key() { "live" } else { "test" };
    let session_id = format!("pei_{mode_tag}_{}_{pi_id}", claim_cap.as_str());
    let mut pi_update_form: Vec<(String, String)> = vec![
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[auto_renew]".into(), "true".into()),
        ("metadata[quota_gb]".into(), QUOTA_GB.to_string()),
        ("metadata[monthly_quota_gb]".into(), MONTHLY_QUOTA_GB.into()),
        ("metadata[subscription_id]".into(), sub_id.clone()),
        ("metadata[session_id]".into(), session_id.clone()),
        (
            format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
            claim_cap.as_str().to_owned(),
        ),
        (
            "payment_method_options[card][request_three_d_secure]".into(),
            "any".into(),
        ),
    ];
    append_tos_evidence_metadata(&mut pi_update_form, None);
    if let Some(ref hex_digest) = clean_once_invite {
        pi_update_form.push((
            format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.clone(),
        ));
    }
    if let Some(ref id) = cfg.price_id {
        pi_update_form.push(("metadata[price_id]".into(), id.clone()));
    }
    let (pi_status, mut pi_body) = match send_stripe_form_json(
        cfg,
        key,
        &format!("/v1/payment_intents/{pi_id}"),
        &pi_update_form,
        None,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            for (_, v) in &mut pi_update_form {
                v.zeroize();
            }
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/subscriptions/{sub_id}"))
                .await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(e));
        }
    };
    for (_, v) in &mut pi_update_form {
        v.zeroize();
    }
    if !pi_status.is_success() {
        let err = format_stripe_api_error(pi_status, &pi_body);
        crate::orders::zeroize_json_value(&mut pi_body);
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/subscriptions/{sub_id}")).await;
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(err));
    }
    let client_secret_opt = pi_body["client_secret"]
        .as_str()
        .and_then(|s| validate_payment_intent_client_secret(s, &pi_id))
        .or_else(|| extracted_cs.map(|(_, cs)| cs));
    let amount_cents = pi_body["amount"].as_u64().unwrap_or(inv_amount_due);
    let currency = pi_body["currency"]
        .as_str()
        .unwrap_or("usd")
        .to_ascii_lowercase();
    crate::orders::zeroize_json_value(&mut pi_body);
    let Some(client_secret) = client_secret_opt else {
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/subscriptions/{sub_id}")).await;
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(
            "stripe subscription payment_intent missing valid client_secret".into(),
        ));
    };
    if let Some(g) = guard {
        g.record_minted_session(&session_id);
    }
    Ok(PaymentElementBootstrap {
        session_id,
        client_secret,
        publishable_key,
        amount_cents,
        currency,
    })
}

/// Returns `true` when Stripe rejects `allowed_payment_method_types[0]=card` on an account pinned
/// to an older pre-2026-09-30 ("Endive") API version (`HTTP 400` + `parameter_unknown` or
/// `"Received unknown parameter"` targeting `allowed_payment_method_types`).
fn is_unsupported_allowed_payment_method_types_error(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> bool {
    if status != reqwest::StatusCode::BAD_REQUEST {
        return false;
    }
    let err = &body["error"];
    let param_matches = err["param"]
        .as_str()
        .is_some_and(|p| p.trim().starts_with("allowed_payment_method_types"));
    let code_is_unknown = err["code"].as_str() == Some("parameter_unknown");
    let msg = err["message"].as_str().unwrap_or("");
    let msg_mentions = msg.contains("allowed_payment_method_types");
    (param_matches && (code_is_unknown || msg.contains("unknown parameter") || msg.is_empty()))
        || (msg_mentions && (code_is_unknown || msg.contains("Received unknown parameter")))
}

/// Issues `POST /v1/payment_intents` using `allowed_payment_method_types[0]=card` (required on
/// Stripe 2026-09-30 "Endive"+), transparently retrying if (a) a bound `customer` no longer exists
/// or (b) an older pre-2026-09-30 account returns `parameter_unknown` for
/// `allowed_payment_method_types` (falling back once to `payment_method_types[0]=card`).
async fn send_payment_intent_create_with_pm_fallback(
    cfg: &StripeConfig,
    key: &str,
    form: &mut Vec<(String, String)>,
    has_bound_customer: bool,
) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
    let mut dropped_customer = !has_bound_customer;
    let mut fell_back_pm_param = false;
    loop {
        let (status, body) =
            send_stripe_form_json(cfg, key, "/v1/payment_intents", form, None).await?;
        if status.is_success() {
            return Ok((status, body));
        }
        if !dropped_customer && is_missing_stripe_customer_error(status, &body) {
            form.retain(|(k, _)| k != "customer");
            dropped_customer = true;
            continue;
        }
        if !fell_back_pm_param && is_unsupported_allowed_payment_method_types_error(status, &body) {
            for (k, _) in form.iter_mut() {
                if k == "allowed_payment_method_types[0]" {
                    *k = "payment_method_types[0]".into();
                }
            }
            fell_back_pm_param = true;
            continue;
        }
        return Ok((status, body));
    }
}

/// Creates a zero-email one-time Prepaid Pass `PaymentIntent` (`$40` Starter / `$100` Annual)
/// leaving 3DS on `"automatic"` so non-3DS retail prepaid gift cards succeed smoothly.
pub async fn create_pass_payment_element_tracked(
    cfg: &StripeConfig,
    plan: CheckoutPassPlan,
    promo_code: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, PaymentElementCreateError> {
    create_pass_payment_element_with_invite_tracked(cfg, plan, promo_code, None, guard).await
}

/// Like [`create_pass_payment_element_tracked`], attaching an optional keyed-BLAKE3
/// single-use invite digest (`s3nomi_once_invite_digest`, never raw invite code) to metadata.
pub async fn create_pass_payment_element_with_invite_tracked(
    cfg: &StripeConfig,
    plan: CheckoutPassPlan,
    promo_code: Option<&str>,
    once_invite_digest_hex: Option<&str>,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, PaymentElementCreateError> {
    if cfg.automatic_tax {
        return Err(PaymentElementCreateError::Other(
            "embedded Payment Element checkout is disabled when STRIPE_AUTOMATIC_TAX is enabled; use Hosted Checkout"
                .into(),
        ));
    }
    let key = cfg
        .secret_key_str()
        .ok_or_else(|| PaymentElementCreateError::Other("STRIPE_SECRET_KEY not set".into()))?;
    let publishable_key = cfg.sanitized_publishable_key().ok_or_else(|| {
        PaymentElementCreateError::Other("STRIPE_PUBLISHABLE_KEY not configured".into())
    })?;
    let base_cents = u64::from(plan.price_usd()) * 100;
    let promo = match promo_code.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let resolved = resolve_active_promotion_code(cfg, key, raw, base_cents, None).await?;
            let _ = apply_promo_discount_cents(base_cents, &resolved)?;
            Some(resolved)
        }
        None => None,
    };
    let claim_cap = mint_payment_element_claim_cap().map_err(PaymentElementCreateError::Other)?;
    let cus_id = create_anonymous_stripe_customer(cfg, key, "subscription", false)
        .await
        .map_err(PaymentElementCreateError::Other)?;

    let desc = format!(
        "s3nomi one-time prepaid pass ({} GiB total, {} GiB/30d, {} days, no auto-renew)",
        plan.quota_gb(),
        plan.monthly_quota_gb(),
        plan.duration_days()
    );
    let clean_once_invite = once_invite_digest_hex
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    let mode_tag = if cfg.is_live_key() { "live" } else { "test" };

    if let Some(resolved_promo) = promo {
        let ii_form = [
            ("customer".to_owned(), cus_id.clone()),
            ("amount".to_owned(), base_cents.to_string()),
            ("currency".to_owned(), "usd".to_owned()),
            ("description".to_owned(), desc),
        ];
        let (ii_status, mut ii_body) =
            match send_stripe_form_json(cfg, key, "/v1/invoiceitems", &ii_form, None).await {
                Ok(v) => v,
                Err(e) => {
                    best_effort_delete_stripe_resource(
                        cfg,
                        key,
                        &format!("/v1/customers/{cus_id}"),
                    )
                    .await;
                    return Err(PaymentElementCreateError::Other(e));
                }
            };
        if !ii_status.is_success() {
            let err = format_stripe_api_error(ii_status, &ii_body);
            crate::orders::zeroize_json_value(&mut ii_body);
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(err));
        }
        crate::orders::zeroize_json_value(&mut ii_body);

        let mut inv_form: Vec<(String, String)> = vec![
            ("customer".into(), cus_id.clone()),
            ("collection_method".into(), "charge_automatically".into()),
            (
                "discounts[0][promotion_code]".into(),
                resolved_promo.promo_id.clone(),
            ),
            ("metadata[order_type]".into(), "subscription".into()),
            ("metadata[auto_renew]".into(), "false".into()),
            ("metadata[quota_gb]".into(), plan.quota_gb().to_string()),
            (
                "metadata[monthly_quota_gb]".into(),
                plan.monthly_quota_gb().to_string(),
            ),
            (
                "metadata[duration_days]".into(),
                plan.duration_days().to_string(),
            ),
            (
                format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
                claim_cap.as_str().to_owned(),
            ),
        ];
        append_tos_evidence_metadata(&mut inv_form, None);
        if let Some(ref hex_digest) = clean_once_invite {
            inv_form.push((
                format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
                hex_digest.clone(),
            ));
        }
        if let Some(pid) = plan.configured_price_id(cfg) {
            inv_form.push(("metadata[price_id]".into(), pid.to_owned()));
        }
        let (inv_status, mut inv_body) =
            match send_stripe_form_json(cfg, key, "/v1/invoices", &inv_form, None).await {
                Ok(v) => v,
                Err(e) => {
                    for (_, v) in &mut inv_form {
                        v.zeroize();
                    }
                    best_effort_delete_stripe_resource(
                        cfg,
                        key,
                        &format!("/v1/customers/{cus_id}"),
                    )
                    .await;
                    return Err(PaymentElementCreateError::Other(e));
                }
            };
        for (_, v) in &mut inv_form {
            v.zeroize();
        }
        if !inv_status.is_success() {
            let err = format_stripe_api_error(inv_status, &inv_body);
            crate::orders::zeroize_json_value(&mut inv_body);
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(err));
        }
        let inv_id_opt = inv_body["id"]
            .as_str()
            .map(str::trim)
            .filter(|id| is_valid_stripe_invoice_id(id))
            .map(ToOwned::to_owned);
        crate::orders::zeroize_json_value(&mut inv_body);
        let Some(inv_id) = inv_id_opt else {
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(
                "stripe invoice response missing valid in_ id".into(),
            ));
        };

        let (fin_status, mut fin_body) = match send_stripe_form_json(
            cfg,
            key,
            &format!("/v1/invoices/{inv_id}/finalize?expand[]=confirmation_secret&expand[]=payment_intent"),
            &[],
            None,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}"))
                    .await;
                return Err(PaymentElementCreateError::Other(e));
            }
        };
        if !fin_status.is_success() {
            let err = format_stripe_api_error(fin_status, &fin_body);
            crate::orders::zeroize_json_value(&mut fin_body);
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(err));
        }
        let amount_due = fin_body["amount_due"].as_u64().unwrap_or(base_cents);
        if amount_due < 50 {
            crate::orders::zeroize_json_value(&mut fin_body);
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::InvalidPromoCode);
        }
        let cs_opt = fin_body["confirmation_secret"]["client_secret"]
            .as_str()
            .or_else(|| fin_body["payment_intent"]["client_secret"].as_str())
            .map(str::to_owned);
        let currency_fallback = fin_body["currency"]
            .as_str()
            .unwrap_or("usd")
            .to_ascii_lowercase();
        crate::orders::zeroize_json_value(&mut fin_body);
        let Some(cs_raw) = cs_opt else {
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(
                "finalized pass invoice missing confirmation_secret client_secret".into(),
            ));
        };
        let Some((pi_id, _)) = cs_raw.trim().split_once("_secret_") else {
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(
                "malformed confirmation_secret client_secret".into(),
            ));
        };
        if !is_valid_stripe_payment_intent_id(pi_id) {
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(
                "invalid payment_intent id in confirmation_secret".into(),
            ));
        }
        let pi_id = pi_id.to_owned();
        let Some(valid_cs) = validate_payment_intent_client_secret(&cs_raw, &pi_id) else {
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(
                "invalid payment_intent client_secret".into(),
            ));
        };
        let session_id = format!("pei_{mode_tag}_{}_{pi_id}", claim_cap.as_str());
        let mut pi_update_form: Vec<(String, String)> = vec![
            ("metadata[order_type]".into(), "subscription".into()),
            ("metadata[auto_renew]".into(), "false".into()),
            ("metadata[quota_gb]".into(), plan.quota_gb().to_string()),
            (
                "metadata[monthly_quota_gb]".into(),
                plan.monthly_quota_gb().to_string(),
            ),
            (
                "metadata[duration_days]".into(),
                plan.duration_days().to_string(),
            ),
            ("metadata[session_id]".into(), session_id.clone()),
            ("metadata[promotion_code]".into(), resolved_promo.promo_id),
            (
                format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
                claim_cap.as_str().to_owned(),
            ),
        ];
        append_tos_evidence_metadata(&mut pi_update_form, None);
        if let Some(ref hex_digest) = clean_once_invite {
            pi_update_form.push((
                format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
                hex_digest.clone(),
            ));
        }
        if let Some(pid) = plan.configured_price_id(cfg) {
            pi_update_form.push(("metadata[price_id]".into(), pid.to_owned()));
        }
        let (pi_status, mut pi_body) = match send_stripe_form_json(
            cfg,
            key,
            &format!("/v1/payment_intents/{pi_id}"),
            &pi_update_form,
            None,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                for (_, v) in &mut pi_update_form {
                    v.zeroize();
                }
                best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
                best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}"))
                    .await;
                return Err(PaymentElementCreateError::Other(e));
            }
        };
        for (_, v) in &mut pi_update_form {
            v.zeroize();
        }
        if !pi_status.is_success() {
            let err = format_stripe_api_error(pi_status, &pi_body);
            crate::orders::zeroize_json_value(&mut pi_body);
            best_effort_void_stripe_invoice(cfg, key, &inv_id).await;
            best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
            return Err(PaymentElementCreateError::Other(err));
        }
        let client_secret = pi_body["client_secret"]
            .as_str()
            .and_then(|s| validate_payment_intent_client_secret(s, &pi_id))
            .unwrap_or(valid_cs);
        let amount_cents = pi_body["amount"].as_u64().unwrap_or(amount_due);
        let currency = pi_body["currency"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .unwrap_or(currency_fallback);
        crate::orders::zeroize_json_value(&mut pi_body);
        if let Some(g) = guard {
            g.record_minted_session(&session_id);
        }
        return Ok(PaymentElementBootstrap {
            session_id,
            client_secret,
            publishable_key,
            amount_cents,
            currency,
        });
    }

    let mut form: Vec<(String, String)> = vec![
        ("amount".into(), base_cents.to_string()),
        ("currency".into(), "usd".into()),
        ("customer".into(), cus_id.clone()),
        ("allowed_payment_method_types[0]".into(), "card".into()),
        ("description".into(), desc),
        ("metadata[order_type]".into(), "subscription".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[quota_gb]".into(), plan.quota_gb().to_string()),
        (
            "metadata[monthly_quota_gb]".into(),
            plan.monthly_quota_gb().to_string(),
        ),
        (
            "metadata[duration_days]".into(),
            plan.duration_days().to_string(),
        ),
        (
            format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
            claim_cap.as_str().to_owned(),
        ),
    ];
    append_tos_evidence_metadata(&mut form, None);
    if let Some(ref hex_digest) = clean_once_invite {
        form.push((
            format!("metadata[{ONCE_INVITE_DIGEST_META_KEY}]"),
            hex_digest.clone(),
        ));
    }
    if let Some(pid) = plan.configured_price_id(cfg) {
        form.push(("metadata[price_id]".into(), pid.to_owned()));
    }
    let (status, mut body) =
        match send_payment_intent_create_with_pm_fallback(cfg, key, &mut form, false).await {
            Ok(v) => v,
            Err(e) => {
                for (_, v) in &mut form {
                    v.zeroize();
                }
                best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}"))
                    .await;
                return Err(PaymentElementCreateError::Other(e));
            }
        };
    for (_, v) in &mut form {
        v.zeroize();
    }
    if !status.is_success() {
        let err = format_stripe_api_error(status, &body);
        crate::orders::zeroize_json_value(&mut body);
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(err));
    }
    let pi_id_opt = body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_payment_intent_id(id))
        .map(ToOwned::to_owned);
    let client_secret_opt = pi_id_opt.as_deref().and_then(|pi_id| {
        body["client_secret"]
            .as_str()
            .and_then(|s| validate_payment_intent_client_secret(s, pi_id))
    });
    let amount_cents = body["amount"].as_u64().unwrap_or(base_cents);
    let currency = body["currency"]
        .as_str()
        .unwrap_or("usd")
        .to_ascii_lowercase();
    crate::orders::zeroize_json_value(&mut body);
    let Some(pi_id) = pi_id_opt else {
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(
            "stripe payment_intent response missing valid pi_ id".into(),
        ));
    };
    let Some(client_secret) = client_secret_opt else {
        best_effort_delete_stripe_resource(cfg, key, &format!("/v1/customers/{cus_id}")).await;
        return Err(PaymentElementCreateError::Other(
            "stripe payment_intent response missing valid client_secret".into(),
        ));
    };
    let session_id = format!("pei_{mode_tag}_{}_{pi_id}", claim_cap.as_str());
    if let Some(g) = guard {
        g.record_minted_session(&session_id);
    }
    Ok(PaymentElementBootstrap {
        session_id,
        client_secret,
        publishable_key,
        amount_cents,
        currency,
    })
}

/// Creates a zero-email one-time manual pass renewal `PaymentIntent` (`order_type = "renewal"`)
/// leaving 3DS on `"automatic"` for prepaid card compatibility.
pub async fn create_renew_payment_element_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    plan: CheckoutPassPlan,
    customer_id: Option<&str>,
    secret_authenticated: bool,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, String> {
    if cfg.automatic_tax {
        return Err(
            "embedded Payment Element checkout is disabled when STRIPE_AUTOMATIC_TAX is enabled; use Hosted Checkout"
                .into(),
        );
    }
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let publishable_key = cfg
        .sanitized_publishable_key()
        .ok_or("STRIPE_PUBLISHABLE_KEY not configured")?;
    let ak = normalize_access_key_id(access_key_id);
    if !is_valid_access_key_id(&ak) {
        return Err("invalid AWS_ACCESS_KEY_ID format (expected AKIA...)".into());
    }
    let claim_cap = mint_payment_element_claim_cap()?;
    let amount_cents = u64::from(plan.price_usd()) * 100;
    let auth_flag = if secret_authenticated { "1" } else { "0" };

    let mut form: Vec<(String, String)> = vec![
        ("amount".into(), amount_cents.to_string()),
        ("currency".into(), "usd".into()),
        ("allowed_payment_method_types[0]".into(), "card".into()),
        (
            "description".into(),
            format!(
                "s3nomi pass renewal for {ak} ({} GiB, {} days)",
                plan.quota_gb(),
                plan.duration_days()
            ),
        ),
        ("metadata[order_type]".into(), "renewal".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[access_key_id]".into(), ak),
        ("metadata[quota_gb]".into(), plan.quota_gb().to_string()),
        (
            "metadata[monthly_quota_gb]".into(),
            plan.monthly_quota_gb().to_string(),
        ),
        (
            "metadata[duration_days]".into(),
            plan.duration_days().to_string(),
        ),
        (
            "metadata[secret_authenticated]".into(),
            auth_flag.to_owned(),
        ),
        (
            format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
            claim_cap.as_str().to_owned(),
        ),
    ];
    append_tos_evidence_metadata(&mut form, None);
    if let Some(pid) = plan.configured_price_id(cfg) {
        form.push(("metadata[price_id]".into(), pid.to_owned()));
    }
    let has_bound_customer = secret_authenticated
        && customer_id
            .map(str::trim)
            .is_some_and(is_bindable_stripe_customer_id);
    if has_bound_customer && let Some(cid) = customer_id.map(str::trim) {
        form.push(("customer".into(), cid.to_owned()));
    }
    let (status, mut body) =
        send_payment_intent_create_with_pm_fallback(cfg, key, &mut form, has_bound_customer)
            .await?;
    for (_, v) in &mut form {
        v.zeroize();
    }
    if !status.is_success() {
        let err = format_stripe_api_error(status, &body);
        crate::orders::zeroize_json_value(&mut body);
        return Err(err);
    }
    let pi_id_opt = body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_payment_intent_id(id))
        .map(ToOwned::to_owned);
    let client_secret_opt = pi_id_opt.as_deref().and_then(|pi_id| {
        body["client_secret"]
            .as_str()
            .and_then(|s| validate_payment_intent_client_secret(s, pi_id))
    });
    let resp_amount_cents = body["amount"].as_u64().unwrap_or(amount_cents);
    let resp_currency = body["currency"]
        .as_str()
        .unwrap_or("usd")
        .to_ascii_lowercase();
    crate::orders::zeroize_json_value(&mut body);
    let pi_id = pi_id_opt
        .ok_or_else(|| "stripe payment_intent response missing valid pi_ id".to_string())?;
    let client_secret = client_secret_opt
        .ok_or_else(|| "stripe payment_intent response missing valid client_secret".to_string())?;
    let mode_tag = if cfg.is_live_key() { "live" } else { "test" };
    let session_id = format!("pei_{mode_tag}_{}_{pi_id}", claim_cap.as_str());
    if let Some(g) = guard {
        g.record_minted_session(&session_id);
    }
    Ok(PaymentElementBootstrap {
        session_id,
        client_secret,
        publishable_key,
        amount_cents: resp_amount_cents,
        currency: resp_currency,
    })
}

/// Creates a zero-email one-time capacity top-up `PaymentIntent` (`order_type = "topup"`)
/// preserving strict anti-griefing `cus_*` isolation when `secret_authenticated == false`
/// and leaving 3DS on `"automatic"` for prepaid gift card compatibility.
pub async fn create_topup_payment_element_tracked(
    cfg: &StripeConfig,
    access_key_id: &str,
    quantity: u32,
    customer_id: Option<&str>,
    secret_authenticated: bool,
    guard: Option<&StripeLookupGuard>,
) -> Result<PaymentElementBootstrap, String> {
    if cfg.automatic_tax {
        return Err(
            "embedded Payment Element checkout is disabled when STRIPE_AUTOMATIC_TAX is enabled; use Hosted Checkout"
                .into(),
        );
    }
    if !(1..=MAX_TOPUP_QUANTITY).contains(&quantity) {
        return Err(format!(
            "invalid top-up quantity {quantity}: must be between 1 and {MAX_TOPUP_QUANTITY}"
        ));
    }
    let key = cfg.secret_key_str().ok_or("STRIPE_SECRET_KEY not set")?;
    let publishable_key = cfg
        .sanitized_publishable_key()
        .ok_or("STRIPE_PUBLISHABLE_KEY not configured")?;
    let ak = normalize_access_key_id(access_key_id);
    if !is_valid_access_key_id(&ak) {
        return Err(
            "invalid access_key_id: must start with AKIA and contain 16..=36 alphanumeric characters"
                .into(),
        );
    }
    let claim_cap = mint_payment_element_claim_cap()?;
    let total_quota_gb = u64::from(TOPUP_QUOTA_GB) * u64::from(quantity);
    let amount_cents = u64::from(TOPUP_PRICE_USD) * 100 * u64::from(quantity);
    let auth_flag = if secret_authenticated { "1" } else { "0" };

    let mut form: Vec<(String, String)> = vec![
        ("amount".into(), amount_cents.to_string()),
        ("currency".into(), "usd".into()),
        ("allowed_payment_method_types[0]".into(), "card".into()),
        (
            "description".into(),
            format!("s3nomi {total_quota_gb} GiB storage quota top-up ({ak})"),
        ),
        ("metadata[order_type]".into(), "topup".into()),
        ("metadata[auto_renew]".into(), "false".into()),
        ("metadata[access_key_id]".into(), ak),
        ("metadata[unit_quota_gb]".into(), TOPUP_QUOTA_GB.to_string()),
        ("metadata[topup_quantity]".into(), quantity.to_string()),
        ("metadata[quota_gb]".into(), total_quota_gb.to_string()),
        (
            "metadata[secret_authenticated]".into(),
            auth_flag.to_owned(),
        ),
        (
            format!("metadata[{PAYMENT_ELEMENT_CLAIM_CAP_META_KEY}]"),
            claim_cap.as_str().to_owned(),
        ),
    ];
    append_tos_evidence_metadata(&mut form, None);
    if let Some(ref id) = cfg.topup_price_id {
        form.push(("metadata[price_id]".into(), id.clone()));
    }
    let has_bound_customer = secret_authenticated
        && customer_id
            .map(str::trim)
            .is_some_and(is_bindable_stripe_customer_id);
    if has_bound_customer && let Some(cid) = customer_id.map(str::trim) {
        form.push(("customer".into(), cid.to_owned()));
    }
    let (status, mut body) =
        send_payment_intent_create_with_pm_fallback(cfg, key, &mut form, has_bound_customer)
            .await?;
    for (_, v) in &mut form {
        v.zeroize();
    }
    if !status.is_success() {
        let err = format_stripe_api_error(status, &body);
        crate::orders::zeroize_json_value(&mut body);
        return Err(err);
    }
    let pi_id_opt = body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_payment_intent_id(id))
        .map(ToOwned::to_owned);
    let client_secret_opt = pi_id_opt.as_deref().and_then(|pi_id| {
        body["client_secret"]
            .as_str()
            .and_then(|s| validate_payment_intent_client_secret(s, pi_id))
    });
    let resp_amount_cents = body["amount"].as_u64().unwrap_or(amount_cents);
    let resp_currency = body["currency"]
        .as_str()
        .unwrap_or("usd")
        .to_ascii_lowercase();
    crate::orders::zeroize_json_value(&mut body);
    let pi_id = pi_id_opt
        .ok_or_else(|| "stripe payment_intent response missing valid pi_ id".to_string())?;
    let client_secret = client_secret_opt
        .ok_or_else(|| "stripe payment_intent response missing valid client_secret".to_string())?;
    let mode_tag = if cfg.is_live_key() { "live" } else { "test" };
    let session_id = format!("pei_{mode_tag}_{}_{pi_id}", claim_cap.as_str());
    if let Some(g) = guard {
        g.record_minted_session(&session_id);
    }
    Ok(PaymentElementBootstrap {
        session_id,
        client_secret,
        publishable_key,
        amount_cents: resp_amount_cents,
        currency: resp_currency,
    })
}

fn scrub_payment_intent_emails_in_place(val: &mut serde_json::Value) {
    if let Some(obj) = val.as_object_mut() {
        for key in ["receipt_email", "customer_email", "email"] {
            if let Some(mut removed) = obj.remove(key) {
                crate::orders::zeroize_json_value(&mut removed);
            }
        }
        if let Some(bd) = obj.get_mut("billing_details") {
            scrub_payment_intent_emails_in_place(bd);
        }
        if let Some(meta) = obj.get_mut("metadata") {
            scrub_payment_intent_emails_in_place(meta);
        }
        if let Some(pm) = obj.get_mut("payment_method") {
            scrub_payment_intent_emails_in_place(pm);
        }
        if let Some(lc) = obj.get_mut("latest_charge") {
            scrub_payment_intent_emails_in_place(lc);
        }
        if let Some(ch) = obj.get_mut("charge") {
            scrub_payment_intent_emails_in_place(ch);
        }
        if let Some(charges) = obj
            .get_mut("charges")
            .and_then(|c| c.get_mut("data"))
            .and_then(serde_json::Value::as_array_mut)
        {
            for item in charges {
                scrub_payment_intent_emails_in_place(item);
            }
        }
    }
}

/// Converts a verified Payment Element `PaymentIntent` JSON object into a canonical
/// `checkout.session`-compatible JSON envelope (zeroizing any client-submitted `receipt_email` or
/// `billing_details.email` immediately) so EEA exclusion, prepaid top-up cap auto-refunds, and
/// order queue normalization execute identically across Hosted Checkout and Payment Element rails.
pub fn wrap_payment_element_intent_as_session(
    pi: &serde_json::Value,
    expected_session_id: Option<&str>,
    fallback_livemode: Option<bool>,
    cfg: Option<&StripeConfig>,
) -> Result<serde_json::Value, &'static str> {
    if let Some(obj) = pi.get("object").and_then(serde_json::Value::as_str)
        && obj != "payment_intent"
    {
        return Err("object is not payment_intent");
    }
    let Some(pi_id) = str_or_obj_id(pi).filter(|id| is_valid_stripe_payment_intent_id(id)) else {
        return Err("payment_intent missing valid pi_ id");
    };
    let Some(actual_cap) = pi["metadata"][PAYMENT_ELEMENT_CLAIM_CAP_META_KEY]
        .as_str()
        .map(str::trim)
        .filter(|c| is_valid_claim_cap_43(c))
    else {
        return Err("payment_intent missing s3nomi_claim_cap");
    };
    let livemode_opt = pi
        .get("livemode")
        .and_then(serde_json::Value::as_bool)
        .or(fallback_livemode);
    if let (Some(c), Some(live)) = (cfg, livemode_opt) {
        if c.is_live_key() && !live {
            return Err("test-mode payment_intent rejected in live mode");
        }
        if c.is_test_key() && live {
            return Err("live-mode payment_intent rejected in test mode");
        }
    }
    let session_id = if let Some(exp) = expected_session_id {
        let Some((exp_live, exp_cap, exp_pi)) = parse_payment_element_session_id(exp) else {
            return Err("invalid payment element session_id");
        };
        if exp_pi != pi_id {
            return Err("payment_intent id mismatch");
        }
        if let Some(live) = livemode_opt
            && live != exp_live
        {
            return Err("payment_intent livemode mismatch");
        }
        if !verify_payment_element_claim_cap_ct(exp_cap, actual_cap) {
            return Err("payment_intent claim capability mismatch");
        }
        exp.trim().to_owned()
    } else {
        let is_live = livemode_opt
            .or_else(|| {
                cfg.and_then(|c| {
                    if c.is_live_key() {
                        Some(true)
                    } else if c.is_test_key() {
                        Some(false)
                    } else {
                        None
                    }
                })
            })
            .ok_or("missing payment_intent livemode")?;
        format!(
            "pei_{}_{actual_cap}_{pi_id}",
            if is_live { "live" } else { "test" }
        )
    };

    let mut pi_clean = pi.clone();
    scrub_payment_intent_emails_in_place(&mut pi_clean);

    let is_no_autorenew = match &pi_clean["metadata"]["auto_renew"] {
        serde_json::Value::Bool(false) => true,
        serde_json::Value::String(v) if v.trim().eq_ignore_ascii_case("false") => true,
        _ => false,
    };
    let raw_ot = pi_clean["metadata"]["order_type"]
        .as_str()
        .map(str::trim)
        .unwrap_or("");
    let mode = if raw_ot.eq_ignore_ascii_case("subscription") && !is_no_autorenew {
        "subscription"
    } else {
        "payment"
    };
    let (payment_status, status) = match pi_clean["status"].as_str().unwrap_or("") {
        "succeeded" => ("paid", "complete"),
        "processing" => ("unpaid", "complete"),
        "canceled" => ("unpaid", "expired"),
        _ => ("unpaid", "open"),
    };
    let subscription_val = pi_clean["metadata"]["subscription_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_valid_stripe_subscription_id(s))
        .map(|s| serde_json::Value::String(s.to_owned()))
        .unwrap_or_else(|| pi_clean["subscription"].clone());

    let billing_country = [
        &pi_clean["latest_charge"]["billing_details"]["address"]["country"],
        &pi_clean["payment_method"]["billing_details"]["address"]["country"],
        &pi_clean["charges"]["data"]
            .get(0)
            .unwrap_or(&serde_json::Value::Null)["billing_details"]["address"]["country"],
    ]
    .into_iter()
    .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
    .map(|c| serde_json::json!({ "address": { "country": c } }))
    .unwrap_or(serde_json::Value::Null);

    let mut wrapped = serde_json::json!({
        "id": session_id,
        "object": "checkout.session",
        "mode": mode,
        "payment_status": payment_status,
        "status": status,
        "amount_total": pi_clean["amount"],
        "customer": pi_clean["customer"],
        "subscription": subscription_val,
        "invoice": pi_clean["invoice"],
        "payment_method_types": pi_clean["payment_method_types"],
        "billing_details": billing_country,
        "metadata": pi_clean["metadata"],
        "latest_charge": pi_clean["latest_charge"],
        "payment_method": pi_clean["payment_method"],
        "payment_intent": pi_clean,
    });
    if let Some(live) = livemode_opt {
        wrapped["livemode"] = serde_json::Value::Bool(live);
    }
    Ok(wrapped)
}

async fn fetch_payment_element_session_status(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<CheckoutSessionLookup, String> {
    let sid = session_id.trim();
    if !is_valid_stripe_payment_element_session_id(cfg, sid) {
        return Ok(CheckoutSessionLookup::NotFound);
    }
    let Some((_, _, pi_id)) = parse_payment_element_session_id(sid) else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    let Some(key) = cfg.secret_key_str().map(str::trim) else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let url = format!(
        "{}/v1/payment_intents/{pi_id}?expand[]=latest_charge&expand[]=payment_method",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe payment_intent fetch failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(CheckoutSessionLookup::NonExistent);
    }
    if !status.is_success() {
        return Err(format!(
            "stripe payment_intent fetch returned HTTP {status}"
        ));
    }
    let mut body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe payment_intent response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    let wrapped_res = wrap_payment_element_intent_as_session(&body, Some(sid), None, Some(cfg));
    crate::orders::zeroize_json_value(&mut body);
    let Ok(wrapped) = wrapped_res else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    let lookup = classify_checkout_session_json_with_cfg(wrapped, Some(cfg))?;
    match lookup {
        CheckoutSessionLookup::Paid(mut s) => {
            hydrate_checkout_session_payment_details_for_eea(cfg, &mut s).await?;
            Ok(CheckoutSessionLookup::Paid(s))
        }
        CheckoutSessionLookup::AwaitingAsyncPayment(mut s) => {
            hydrate_checkout_session_payment_details_for_eea(cfg, &mut s).await?;
            Ok(CheckoutSessionLookup::AwaitingAsyncPayment(s))
        }
        other => Ok(other),
    }
}

pub async fn fetch_checkout_session_status(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<CheckoutSessionLookup, String> {
    let sid = session_id.trim();
    if is_valid_stripe_payment_element_session_id(cfg, sid) {
        return fetch_payment_element_session_status(cfg, sid).await;
    }
    if !is_valid_stripe_checkout_session_id(cfg, sid) {
        return Ok(CheckoutSessionLookup::NotFound);
    }
    let Some(key) = cfg.secret_key_str().map(str::trim) else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let url = format!(
        "{}/v1/checkout/sessions/{sid}?expand[]=line_items",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe session fetch failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(CheckoutSessionLookup::NonExistent);
    }
    if !status.is_success() {
        return Err(format!("stripe session fetch returned HTTP {status}"));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe session response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    let lookup = classify_checkout_session_json_with_cfg(body, Some(cfg))?;
    match lookup {
        CheckoutSessionLookup::Paid(mut s) => {
            hydrate_checkout_session_payment_details_for_eea(cfg, &mut s).await?;
            Ok(CheckoutSessionLookup::Paid(s))
        }
        CheckoutSessionLookup::AwaitingAsyncPayment(mut s) => {
            hydrate_checkout_session_payment_details_for_eea(cfg, &mut s).await?;
            Ok(CheckoutSessionLookup::AwaitingAsyncPayment(s))
        }
        other => Ok(other),
    }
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
            tracing::warn!("rejected invalid s3nomi Checkout Session response: {reason}");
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
/// returning `Some(session_json)` only if it is a verified s3nomi session with `payment_status` `"paid"` or `"no_payment_required"`.
pub async fn fetch_paid_checkout_session(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<Option<serde_json::Value>, String> {
    match fetch_checkout_session_status(cfg, session_id).await? {
        CheckoutSessionLookup::Paid(body) => {
            if is_checkout_session_already_refunded(&body) {
                Ok(None)
            } else {
                Ok(Some(body))
            }
        }
        CheckoutSessionLookup::AwaitingAsyncPayment(_)
        | CheckoutSessionLookup::Expired
        | CheckoutSessionLookup::NonExistent
        | CheckoutSessionLookup::NotFound => Ok(None),
    }
}

enum CheckoutFormSubmitError {
    MissingStripeCustomer,
    Other(String),
}

fn is_missing_stripe_customer_error(status: reqwest::StatusCode, body: &serde_json::Value) -> bool {
    if status != reqwest::StatusCode::BAD_REQUEST && status != reqwest::StatusCode::NOT_FOUND {
        return false;
    }
    let err = &body["error"];
    let param = err["param"].as_str().unwrap_or("");
    let code = err["code"].as_str().unwrap_or("");
    let msg = err["message"].as_str().unwrap_or("");
    (param == "customer" && (code == "resource_missing" || msg.contains("No such customer")))
        || msg.starts_with("No such customer:")
}

async fn send_checkout_form_inner(
    cfg: &StripeConfig,
    key: &str,
    form: &[(String, String)],
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), CheckoutFormSubmitError> {
    let key = key.trim();
    if !is_visible_ascii_token(key) {
        return Err(CheckoutFormSubmitError::Other(
            "STRIPE_SECRET_KEY contains invalid characters".into(),
        ));
    }
    let endpoint = format!(
        "{}/v1/checkout/sessions",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()
        .map_err(CheckoutFormSubmitError::Other)?
        .post(&endpoint)
        .bearer_auth(key)
        .form(form)
        .send()
        .await
        .map_err(|e| {
            CheckoutFormSubmitError::Other(format!(
                "stripe request failed: {}",
                format_reqwest_error_without_url(e)
            ))
        })?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        CheckoutFormSubmitError::Other(format!(
            "bad stripe response: {}",
            format_reqwest_error_without_url(e)
        ))
    })?;
    if !status.is_success() {
        if is_missing_stripe_customer_error(status, &body) {
            return Err(CheckoutFormSubmitError::MissingStripeCustomer);
        }
        let err_type = sanitize_stripe_error_token(body["error"]["type"].as_str(), "api_error");
        let err_code = sanitize_stripe_error_token(body["error"]["code"].as_str(), "unknown");
        return Err(CheckoutFormSubmitError::Other(format!(
            "stripe error {status} (type={err_type}, code={err_code})"
        )));
    }
    let sid = body["id"]
        .as_str()
        .map(str::trim)
        .filter(|id| is_valid_stripe_checkout_session_id(cfg, id))
        .ok_or_else(|| {
            CheckoutFormSubmitError::Other(
                "stripe session response missing valid cs_ session id".into(),
            )
        })?;
    let raw_url = body["url"]
        .as_str()
        .ok_or_else(|| CheckoutFormSubmitError::Other("no url in session".into()))?;
    let checkout_url =
        validate_stripe_checkout_url(cfg, raw_url).map_err(CheckoutFormSubmitError::Other)?;
    if let Some(g) = guard {
        g.record_minted_session(sid);
    }
    Ok((sid.to_owned(), checkout_url))
}

async fn send_checkout_form(
    cfg: &StripeConfig,
    key: &str,
    form: &[(String, String)],
    guard: Option<&StripeLookupGuard>,
) -> Result<(String, String), String> {
    match send_checkout_form_inner(cfg, key, form, guard).await {
        Ok(pair) => Ok(pair),
        Err(CheckoutFormSubmitError::MissingStripeCustomer) => {
            Err("stripe error: missing customer".into())
        }
        Err(CheckoutFormSubmitError::Other(e)) => Err(e),
    }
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
pub enum SessionOwnership {
    /// Verified s3nomi Checkout Session (`"subscription"` or `"topup"`).
    S3nomi(&'static str),
    /// Checkout Session belonging to another product/site on the same Stripe account.
    Foreign,
    /// Claims to be an s3nomi session (or violates `livemode`), but fails structural/ownership checks.
    Invalid(&'static str),
}

pub fn classify_s3nomi_session_ownership(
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
        let base_site = c.site_url.trim_end_matches('/');
        let is_owned_welcome = su.strip_prefix(base_site).is_some_and(|tail| {
            let tail_path = tail.split(['?', '#']).next().unwrap_or("");
            let canonical_tail = crate::i18n::strip_locale_prefix(tail_path).0;
            canonical_tail == "/welcome" || canonical_tail == "/welcome/"
        });
        if !is_owned_welcome {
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
    } else if raw_order_type.eq_ignore_ascii_case("renewal") {
        "renewal"
    } else {
        return if s.get("success_url").is_some() {
            SessionOwnership::Invalid("unsupported s3nomi metadata.order_type")
        } else {
            SessionOwnership::Foreign
        };
    };

    let is_pass_no_autorenew = match &s["metadata"]["auto_renew"] {
        serde_json::Value::Bool(false) => true,
        serde_json::Value::String(v) if v.trim().eq_ignore_ascii_case("false") => true,
        _ => false,
    };

    if let Some(mode) = s["mode"].as_str().map(str::trim).filter(|m| !m.is_empty()) {
        if order_type == "subscription" {
            if mode == "payment" {
                if !is_pass_no_autorenew {
                    return SessionOwnership::Invalid(
                        "subscription checkout session with mode=payment requires auto_renew=false",
                    );
                }
            } else if mode != "subscription" {
                return SessionOwnership::Invalid(
                    "subscription checkout session must have mode=subscription",
                );
            }
        }
        if order_type == "topup" && mode != "payment" {
            return SessionOwnership::Invalid("topup checkout session must have mode=payment");
        }
        if order_type == "renewal" && mode != "payment" {
            return SessionOwnership::Invalid("renewal checkout session must have mode=payment");
        }
    }

    if order_type == "topup" || order_type == "renewal" {
        let Some(raw_ak) = s["metadata"]["access_key_id"]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return SessionOwnership::Invalid("topup checkout session missing access_key_id");
        };
        let norm_ak = normalize_access_key_id(raw_ak);
        if !is_valid_access_key_id(&norm_ak) {
            return SessionOwnership::Invalid("topup checkout session has invalid access_key_id");
        }
    }

    if let Some(c) = cfg {
        let session_price_id = s["metadata"]["price_id"].as_str().or_else(|| {
            s["line_items"]["data"]
                .get(0)
                .and_then(|li| str_or_obj_id(&li["price"]))
        });
        if order_type == "subscription" && !is_pass_no_autorenew {
            if let (Some(expected), Some(actual)) = (c.price_id.as_deref(), session_price_id)
                && expected != actual.trim()
            {
                return SessionOwnership::Invalid(
                    "subscription checkout session price_id mismatch",
                );
            }
        } else if (order_type == "renewal"
            || (order_type == "subscription" && is_pass_no_autorenew))
            && let Some(actual) = session_price_id
        {
            let pass_ids: Vec<&str> = [
                c.pass_price_id.as_deref(),
                c.starter_pass_price_id.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect();
            if !pass_ids.is_empty() && !pass_ids.contains(&actual.trim()) {
                return SessionOwnership::Invalid("pass checkout session price_id mismatch");
            }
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

const MAX_SANE_TOPUP_QUOTA_GB: u64 = 100_000;

fn parse_positive_u64_json(val: &serde_json::Value) -> Result<Option<u64>, &'static str> {
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) if s.trim().is_empty() => Ok(None),
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .ok_or("numeric field must be a positive integer")?;
            if v == 0 {
                return Err("numeric field must be greater than zero");
            }
            Ok(Some(v))
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("numeric string field must contain canonical ASCII digits");
            }
            let v = trimmed
                .parse::<u64>()
                .map_err(|_| "numeric string field overflowed u64")?;
            if v == 0 {
                return Err("numeric string field must be greater than zero");
            }
            Ok(Some(v))
        }
        _ => Err("numeric field has unsupported JSON type"),
    }
}

/// Resolves the total `quota_gb` for a top-up Checkout Session from the canonical keys
/// (`unit_quota_gb`, `topup_quantity`, `quota_gb`, and optional expanded `line_items.data[0].quantity`).
fn resolve_topup_session_quota_gb(
    s: &serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    let line_qty = match s["line_items"]["data"].get(0) {
        Some(li) if !li["quantity"].is_null() => {
            Some(parse_positive_u64_json(&li["quantity"])?.ok_or("invalid topup line quantity")?)
        }
        _ => None,
    };
    let meta = &s["metadata"];
    let meta_qty = parse_positive_u64_json(&meta["topup_quantity"])?;
    let meta_unit_gb = parse_positive_u64_json(&meta["unit_quota_gb"])?;
    let meta_quota_gb = parse_positive_u64_json(&meta["quota_gb"])?;

    let resolved = if let (Some(lq), Some(u)) = (line_qty, meta_unit_gb) {
        u.checked_mul(lq)
            .ok_or("topup quota_gb multiplication overflow")?
    } else if let (Some(u), Some(q)) = (meta_unit_gb, meta_qty) {
        u.checked_mul(q)
            .ok_or("topup quota_gb multiplication overflow")?
    } else if let Some(mq) = meta_quota_gb {
        mq
    } else {
        return Err("topup checkout session missing canonical quota_gb metadata");
    };

    if resolved == 0 || resolved > MAX_SANE_TOPUP_QUOTA_GB {
        return Err("topup quota_gb out of allowed range");
    }
    Ok(serde_json::Value::String(resolved.to_string()))
}

/// Resolves total `quota_gb` across `Charge` / `PaymentIntent` metadata sources on top-up disputes
/// and full refunds so multi-pack top-ups claw back the full purchased `quota_gb`.
fn resolve_topup_metadata_quota_gb(meta_sources: &[&serde_json::Value]) -> serde_json::Value {
    let meta_unit_gb = non_empty_field(meta_sources, "unit_quota_gb")
        .and_then(|v| parse_positive_u64_json(v).ok().flatten());
    let meta_qty = non_empty_field(meta_sources, "topup_quantity")
        .and_then(|v| parse_positive_u64_json(v).ok().flatten());
    let meta_quota_gb = non_empty_field(meta_sources, "quota_gb")
        .and_then(|v| parse_positive_u64_json(v).ok().flatten());

    let resolved = if let (Some(u), Some(q)) = (meta_unit_gb, meta_qty) {
        u.saturating_mul(q)
    } else if let Some(mq) = meta_quota_gb {
        mq
    } else {
        u64::from(TOPUP_QUOTA_GB)
    };
    serde_json::Value::String(resolved.clamp(1, MAX_SANE_TOPUP_QUOTA_GB).to_string())
}

fn resolve_renewal_metadata_quota_gb(meta_sources: &[&serde_json::Value]) -> serde_json::Value {
    non_empty_field(meta_sources, "quota_gb")
        .and_then(|v| parse_positive_u64_json(v).ok().flatten())
        .filter(|&q| (1..=100_000).contains(&q))
        .map(|q| serde_json::Value::String(q.to_string()))
        .unwrap_or(serde_json::Value::Null)
}

fn resolve_renewal_metadata_duration_days(
    meta_sources: &[&serde_json::Value],
) -> serde_json::Value {
    non_empty_field(meta_sources, "duration_days")
        .and_then(|v| parse_positive_u64_json(v).ok().flatten())
        .filter(|&d| (1..=3650).contains(&d))
        .map(|d| serde_json::json!(d))
        .unwrap_or(serde_json::Value::Null)
}

fn extract_topup_secret_authenticated(meta_sources: &[&serde_json::Value]) -> Option<bool> {
    for meta in meta_sources {
        match meta
            .get("secret_authenticated")
            .and_then(serde_json::Value::as_str)
        {
            Some("1") => return Some(true),
            Some("0") => return Some(false),
            _ => {}
        }
    }
    None
}

/// Returns `true` when a Stripe top-up Checkout Session carries `metadata.secret_authenticated == "1"`.
/// Defaults to `false` (fail-closed) when missing or `"0"`.
pub fn is_topup_checkout_session_secret_authenticated(s: &serde_json::Value) -> bool {
    let session_meta_sources = [
        &s["metadata"],
        &s["subscription_data"]["metadata"],
        &s["subscription"]["metadata"],
        &s["payment_intent"]["metadata"],
    ];
    extract_topup_secret_authenticated(&session_meta_sources).unwrap_or(false)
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
        SessionOwnership::Foreign => return Err("not an s3nomi checkout session"),
        SessionOwnership::Invalid(reason) => return Err(reason),
    };
    let session_id = str_or_obj_id(s)
        .or_else(|| fallback_session_id.map(str::trim).filter(|v| !v.is_empty()))
        .filter(|id| is_valid_checkout_session_id(id))
        .ok_or("checkout session missing valid cs_ session_id")?;
    let access_key_id = s["metadata"]["access_key_id"]
        .as_str()
        .map(normalize_access_key_id)
        .filter(|v| !v.is_empty() && !v.contains('@'));
    let session_meta_sources = [
        &s["metadata"],
        &s["subscription_data"]["metadata"],
        &s["subscription"]["metadata"],
        &s["payment_intent"]["metadata"],
    ];
    let customer = str_or_obj_id(&s["customer"]).filter(|c| !c.contains('@'));
    let subscription = str_or_obj_id(&s["subscription"]);
    let quota_gb = if order_type == "topup" {
        resolve_topup_session_quota_gb(s)?
    } else {
        non_empty_field(&[&s["metadata"]], "quota_gb")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(QUOTA_GB.to_string()))
    };
    let monthly_quota_gb = if order_type == "topup" {
        serde_json::Value::Null
    } else {
        non_empty_field(&[&s["metadata"]], "monthly_quota_gb")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(MONTHLY_QUOTA_GB))
    };
    let mut rec = serde_json::json!({
        "event_id": event_id,
        "session_id": session_id,
        "order_type": order_type,
        "access_key_id": access_key_id,
        "customer": customer,
        "subscription": subscription,
        "quota_gb": quota_gb,
        "monthly_quota_gb": monthly_quota_gb,
        "status": "pending_provisioning",
    });
    if order_type == "topup" || order_type == "renewal" {
        let secret_authenticated =
            extract_topup_secret_authenticated(&session_meta_sources).unwrap_or(false);
        rec["secret_authenticated"] = serde_json::Value::Bool(secret_authenticated);
    }
    let is_no_autorenew = match &s["metadata"]["auto_renew"] {
        serde_json::Value::Bool(false) => true,
        serde_json::Value::String(v) if v.trim().eq_ignore_ascii_case("false") => true,
        _ => false,
    };
    if is_no_autorenew {
        rec["auto_renew"] = serde_json::Value::Bool(false);
    }
    if let Some(dur) = non_empty_field(
        &[&s["metadata"], &s["payment_intent"]["metadata"]],
        "duration_days",
    ) {
        let parsed = match dur {
            serde_json::Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
            serde_json::Value::String(text)
                if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
            {
                text.parse::<u32>().ok()
            }
            _ => None,
        };
        let Some(days) = parsed.filter(|&d| (1..=3650).contains(&d)) else {
            return Err("checkout session has invalid duration_days");
        };
        rec["duration_days"] = serde_json::json!(days);
    }
    Ok(rec)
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
    if let (Some(c), Some(live)) = (
        cfg,
        event.get("livemode").and_then(serde_json::Value::as_bool),
    ) {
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
    if matches!(
        event_type,
        "payment_intent.processing" | "payment_intent.payment_failed" | "payment_intent.canceled"
    ) {
        if s["metadata"][PAYMENT_ELEMENT_CLAIM_CAP_META_KEY]
            .as_str()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .is_none()
        {
            return Ok(None);
        }
        let wrapped = wrap_payment_element_intent_as_session(
            s,
            None,
            event.get("livemode").and_then(serde_json::Value::as_bool),
            cfg,
        )?;
        let order_type = match classify_s3nomi_session_ownership(&wrapped, cfg) {
            SessionOwnership::S3nomi(ot) => ot,
            SessionOwnership::Foreign => return Ok(None),
            SessionOwnership::Invalid(reason) => return Err(reason),
        };
        let Some(session_id) = str_or_obj_id(&wrapped)
            .filter(|id| is_valid_checkout_session_id(id))
            .map(ToOwned::to_owned)
        else {
            return Err("async payment_intent missing valid session_id");
        };
        let async_state = if event_type == "payment_intent.processing" {
            "awaiting_payment"
        } else {
            "failed"
        };
        return Ok(Some((session_id, order_type.to_owned(), async_state)));
    }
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

fn event_needs_charge_hydration(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
    expected_type: &str,
) -> bool {
    let Some(c) = cfg else {
        return false;
    };
    if c.secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .is_none()
    {
        return false;
    }
    if let Some(live) = event.get("livemode").and_then(serde_json::Value::as_bool) {
        if c.is_live_key() && !live {
            return false;
        }
        if c.is_test_key() && live {
            return false;
        }
    }
    if event["type"].as_str() != Some(expected_type) {
        return false;
    }
    let d = &event["data"]["object"];
    let charge_is_unexpanded_id = d
        .get("charge")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_valid_stripe_charge_id);
    let pi_is_unexpanded_id = d
        .get("payment_intent")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_valid_stripe_payment_intent_id)
        || d["charge"]
            .get("payment_intent")
            .and_then(serde_json::Value::as_str)
            .is_some_and(is_valid_stripe_payment_intent_id);
    let pi_id = str_or_obj_id(&d["payment_intent"])
        .or_else(|| str_or_obj_id(&d["charge"]["payment_intent"]));
    let meta_sources = [
        &d["metadata"],
        &d["charge"]["metadata"],
        &d["payment_intent"]["metadata"],
        &d["charge"]["payment_intent"]["metadata"],
        &d["charge"]["invoice"]["subscription_details"]["metadata"],
        &d["charge"]["invoice"]["parent"]["subscription_details"]["metadata"],
        &d["charge"]["invoice"]["metadata"],
    ];
    let has_order_type = non_empty_field(&meta_sources, "order_type").is_some();
    let has_tenant_id = non_empty_field(&meta_sources, "s3nomi_tenant_id").is_some();
    if pi_is_unexpanded_id && (!has_order_type || !has_tenant_id) {
        return true;
    }
    let has_inline_tenant = str_or_obj_id(&d["customer"]).is_some()
        || str_or_obj_id(&d["charge"]["customer"]).is_some()
        || str_or_obj_id(&d["payment_intent"]["customer"]).is_some()
        || str_or_obj_id(&d["charge"]["invoice"]["customer"]).is_some()
        || non_empty_field(&meta_sources, "access_key_id").is_some()
        || non_empty_field(&meta_sources, "session_id").is_some();
    if has_inline_tenant {
        return false;
    }
    charge_is_unexpanded_id || pi_id.is_some_and(is_valid_stripe_payment_intent_id)
}

/// Returns `true` when `event` is a `charge.dispute.created` webhook carrying an unexpanded
/// `charge: "ch_..."` ID or missing tenant identifiers (so `POST /stripe/webhook` can hydrate
/// the charge and resolve a guest `customer: null` Checkout Session via `payment_intent`).
pub fn dispute_event_needs_charge_hydration(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> bool {
    event_needs_charge_hydration(event, cfg, "charge.dispute.created")
}

/// Returns `true` when `event` is a `radar.early_fraud_warning.created` webhook carrying an
/// unexpanded `charge: "ch_..."` ID or missing tenant identifiers.
pub fn efw_event_needs_charge_hydration(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> bool {
    event_needs_charge_hydration(event, cfg, "radar.early_fraud_warning.created")
}

/// Returns `true` when `event` is a `charge.refunded` webhook missing inline tenant identifiers
/// (`customer`, `access_key_id`, and `metadata.session_id`) while carrying a valid `payment_intent`
/// that can be expanded / resolved back to a Checkout Session (`cs_...`).
pub fn refund_event_needs_charge_hydration(
    event: &serde_json::Value,
    cfg: Option<&StripeConfig>,
) -> bool {
    let Some(c) = cfg else {
        return false;
    };
    if c.secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .is_none()
    {
        return false;
    }
    if let Some(live) = event.get("livemode").and_then(serde_json::Value::as_bool) {
        if c.is_live_key() && !live {
            return false;
        }
        if c.is_test_key() && live {
            return false;
        }
    }
    if event["type"].as_str() != Some("charge.refunded") {
        return false;
    }
    let ch = &event["data"]["object"];
    // Skip partial courtesy refunds before issuing outbound Stripe lookups.
    if ch.get("refunded") == Some(&serde_json::Value::Bool(false)) {
        return false;
    }
    if let (Some(a), Some(r)) = (
        ch.get("amount").and_then(serde_json::Value::as_i64),
        ch.get("amount_refunded")
            .and_then(serde_json::Value::as_i64),
    ) && (a <= 0 || r < a)
    {
        return false;
    }
    let meta_sources = [
        &ch["metadata"],
        &ch["payment_intent"]["metadata"],
        &ch["invoice"]["subscription_details"]["metadata"],
        &ch["invoice"]["parent"]["subscription_details"]["metadata"],
        &ch["invoice"]["metadata"],
    ];
    let pi_is_unexpanded_id = ch
        .get("payment_intent")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_valid_stripe_payment_intent_id);
    let has_order_type = non_empty_field(&meta_sources, "order_type").is_some();
    let has_tenant_id = non_empty_field(&meta_sources, "s3nomi_tenant_id").is_some();
    if pi_is_unexpanded_id && (!has_order_type || !has_tenant_id) {
        return true;
    }
    let has_tenant = str_or_obj_id(&ch["customer"]).is_some()
        || str_or_obj_id(&ch["payment_intent"]["customer"]).is_some()
        || str_or_obj_id(&ch["invoice"]["customer"]).is_some()
        || non_empty_field(&meta_sources, "access_key_id").is_some()
        || non_empty_field(&meta_sources, "session_id").is_some();
    if has_tenant {
        return false;
    }
    str_or_obj_id(&ch["payment_intent"]).is_some_and(is_valid_stripe_payment_intent_id)
}

async fn resolve_checkout_session_by_payment_intent(
    cfg: &StripeConfig,
    key: &str,
    pi_id: &str,
) -> Result<Option<serde_json::Value>, String> {
    if !is_valid_stripe_payment_intent_id(pi_id) {
        return Ok(None);
    }
    let url = format!(
        "{}/v1/checkout/sessions?payment_intent={pi_id}&limit=10",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe checkout session lookup by payment_intent failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!(
            "stripe checkout session lookup by payment_intent returned HTTP {status}"
        ));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe checkout session list response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    let matched = body["data"].as_array().and_then(|arr| {
        arr.iter()
            .find(|s| {
                matches!(
                    classify_s3nomi_session_ownership(s, Some(cfg)),
                    SessionOwnership::S3nomi(_)
                )
            })
            .cloned()
    });
    Ok(matched)
}

fn backfill_charge_metadata_from_session(
    charge_obj: &mut serde_json::Value,
    session: &serde_json::Value,
) {
    let Some(sid) = str_or_obj_id(session).filter(|id| is_valid_checkout_session_id(id)) else {
        return;
    };
    if !charge_obj.is_object() {
        return;
    }
    let Some(ch_map) = charge_obj.as_object_mut() else {
        return;
    };
    if ch_map.get("customer").and_then(str_or_obj_id).is_none()
        && let Some(cid) = str_or_obj_id(&session["customer"]).filter(|c| !c.contains('@'))
    {
        ch_map.insert(
            "customer".to_string(),
            serde_json::Value::String(cid.to_owned()),
        );
    }
    let meta = ch_map
        .entry("metadata".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(meta_map) = meta.as_object_mut() {
        let needs_sid = meta_map
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|s| s.trim().is_empty());
        if needs_sid {
            meta_map.insert(
                "session_id".to_string(),
                serde_json::Value::String(sid.to_owned()),
            );
        }
        for field in [
            "order_type",
            "access_key_id",
            "price_id",
            "quota_gb",
            "monthly_quota_gb",
            "auto_renew",
        ] {
            let is_missing_or_blank = meta_map
                .get(field)
                .is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
            if is_missing_or_blank
                && let Some(val) = non_empty_field(&[&session["metadata"]], field)
            {
                meta_map.insert(field.to_string(), val.clone());
            }
        }
    }
}

/// Returns `true` strictly when an `extract_webhook_order_record_with_cfg` error on a
/// `radar.early_fraud_warning.created` event represents an unlinked s3nomi charge (matching
/// `livemode` and verified `order_type` / `price_id` ownership, failing *only* because tenant
/// identifiers were absent). Prevents pre-abort auto-refunds from ever touching foreign or
/// `livemode`-mismatched charges.
pub fn is_safe_preabort_efw_refund(
    event: &serde_json::Value,
    cfg: &StripeConfig,
    extract_error: &str,
) -> bool {
    if event["type"].as_str() != Some("radar.early_fraud_warning.created") {
        return false;
    }
    if let Some(live) = event.get("livemode").and_then(serde_json::Value::as_bool) {
        if cfg.is_live_key() && !live {
            return false;
        }
        if cfg.is_test_key() && live {
            return false;
        }
    }
    matches!(
        extract_error,
        "early fraud warning webhook missing non-email tenant identifier (customer, access_key_id, or target_session_id)"
            | "early fraud warning topup charge missing access_key_id and customer"
    )
}

/// Hydrates `event["data"]["object"]["charge"]` via `GET {api_base}/v1/charges/{charge_id}?expand[]=invoice&expand[]=payment_intent`
/// for `charge.dispute.created` and `radar.early_fraud_warning.created` webhooks, or hydrates
/// `event["data"]["object"]` for `charge.refunded`. When `customer`, `access_key_id`, and
/// `metadata.session_id` remain absent on a `payment_intent`-backed guest Prepaid Pass charge,
/// resolves `target_session_id = "cs_..."` via `GET /v1/checkout/sessions?payment_intent={pi_id}&limit=10`.
pub async fn hydrate_dispute_webhook_charge(
    cfg: &StripeConfig,
    event: &mut serde_json::Value,
) -> Result<(), String> {
    let Some(key) = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    else {
        return Ok(());
    };
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let is_refund_event = event["type"].as_str() == Some("charge.refunded");
    if is_refund_event {
        let mut ch_obj = event["data"]["object"].clone();
        if let Some(pi_id) = ch_obj
            .get("payment_intent")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|id| is_valid_stripe_payment_intent_id(id))
            .map(ToOwned::to_owned)
        {
            let url = format!(
                "{}/v1/payment_intents/{pi_id}",
                cfg.api_base.trim_end_matches('/')
            );
            let resp = http_client()?
                .get(&url)
                .bearer_auth(key)
                .send()
                .await
                .map_err(|e| {
                    format!(
                        "stripe payment_intent fetch failed: {}",
                        format_reqwest_error_without_url(e)
                    )
                })?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                tracing::warn!("payment_intent lookup returned 404 Not Found from Stripe");
            } else if !status.is_success() {
                return Err(format!(
                    "stripe payment_intent fetch returned HTTP {status}"
                ));
            } else {
                let pi_body: serde_json::Value = resp.json().await.map_err(|e| {
                    format!(
                        "bad stripe payment_intent response: {}",
                        format_reqwest_error_without_url(e)
                    )
                })?;
                if let Some(map) = ch_obj.as_object_mut() {
                    map.insert("payment_intent".to_string(), pi_body);
                }
            }
        }
        let still_missing_tenant = {
            let meta_sources = [
                &ch_obj["metadata"],
                &ch_obj["payment_intent"]["metadata"],
                &ch_obj["invoice"]["subscription_details"]["metadata"],
                &ch_obj["invoice"]["parent"]["subscription_details"]["metadata"],
                &ch_obj["invoice"]["metadata"],
            ];
            str_or_obj_id(&ch_obj["customer"]).is_none()
                && str_or_obj_id(&ch_obj["payment_intent"]["customer"]).is_none()
                && str_or_obj_id(&ch_obj["invoice"]["customer"]).is_none()
                && non_empty_field(&meta_sources, "access_key_id").is_none()
                && non_empty_field(&meta_sources, "session_id").is_none()
        };
        if still_missing_tenant
            && let Some(pi_id) = str_or_obj_id(&ch_obj["payment_intent"]).map(ToOwned::to_owned)
            && let Some(session) =
                resolve_checkout_session_by_payment_intent(cfg, key, &pi_id).await?
            && matches!(
                classify_s3nomi_session_ownership(&session, Some(cfg)),
                SessionOwnership::S3nomi(_)
            )
        {
            backfill_charge_metadata_from_session(&mut ch_obj, &session);
        }
        if let Some(data) = event["data"].as_object_mut() {
            data.insert("object".to_string(), ch_obj);
        }
        return Ok(());
    }

    let mut charge_body: Option<serde_json::Value> =
        if event["data"]["object"]["charge"].is_object() {
            Some(event["data"]["object"]["charge"].clone())
        } else {
            None
        };
    if charge_body.is_none()
        && let Some(ch_id) = event["data"]["object"]["charge"]
            .as_str()
            .map(str::trim)
            .filter(|id| is_valid_stripe_charge_id(id))
            .map(ToOwned::to_owned)
    {
        let url = format!(
            "{}/v1/charges/{ch_id}?expand[]=invoice&expand[]=payment_intent",
            cfg.api_base.trim_end_matches('/')
        );
        let resp = http_client()?
            .get(&url)
            .bearer_auth(key)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "stripe charge fetch failed: {}",
                    format_reqwest_error_without_url(e)
                )
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::warn!("charge lookup returned 404 Not Found from Stripe");
            return Ok(());
        }
        if !status.is_success() {
            return Err(format!("stripe charge fetch returned HTTP {status}"));
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| {
            format!(
                "bad stripe charge response: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
        charge_body = Some(body);
    }

    // If `charge` arrived already expanded as an object whose `payment_intent` is an unexpanded
    // string ID, fetch `/v1/payment_intents/{pi_id}` so `payment_intent.metadata` is preserved.
    if let Some(ref mut ch_obj) = charge_body
        && let Some(pi_id) = ch_obj
            .get("payment_intent")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|id| is_valid_stripe_payment_intent_id(id))
            .map(ToOwned::to_owned)
    {
        let url = format!(
            "{}/v1/payment_intents/{pi_id}",
            cfg.api_base.trim_end_matches('/')
        );
        let resp = http_client()?
            .get(&url)
            .bearer_auth(key)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "stripe payment_intent fetch failed: {}",
                    format_reqwest_error_without_url(e)
                )
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::warn!("payment_intent lookup returned 404 Not Found from Stripe");
        } else if !status.is_success() {
            return Err(format!(
                "stripe payment_intent fetch returned HTTP {status}"
            ));
        } else {
            let pi_body: serde_json::Value = resp.json().await.map_err(|e| {
                format!(
                    "bad stripe payment_intent response: {}",
                    format_reqwest_error_without_url(e)
                )
            })?;
            if let Some(map) = ch_obj.as_object_mut() {
                map.insert("payment_intent".to_string(), pi_body);
            }
        }
    }

    let d = &event["data"]["object"];
    let pi_id = charge_body
        .as_ref()
        .and_then(|c| str_or_obj_id(&c["payment_intent"]))
        .or_else(|| str_or_obj_id(&d["payment_intent"]))
        .map(ToOwned::to_owned);
    let still_missing_tenant = {
        let ch_ref = charge_body.as_ref().unwrap_or(&serde_json::Value::Null);
        let meta_sources = [
            &ch_ref["metadata"],
            &ch_ref["payment_intent"]["metadata"],
            &ch_ref["invoice"]["subscription_details"]["metadata"],
            &ch_ref["invoice"]["parent"]["subscription_details"]["metadata"],
            &ch_ref["invoice"]["metadata"],
            &d["payment_intent"]["metadata"],
            &d["metadata"],
        ];
        str_or_obj_id(&d["customer"]).is_none()
            && str_or_obj_id(&ch_ref["customer"]).is_none()
            && str_or_obj_id(&d["payment_intent"]["customer"]).is_none()
            && str_or_obj_id(&ch_ref["payment_intent"]["customer"]).is_none()
            && str_or_obj_id(&ch_ref["invoice"]["customer"]).is_none()
            && non_empty_field(&meta_sources, "access_key_id").is_none()
            && non_empty_field(&meta_sources, "session_id").is_none()
    };
    if still_missing_tenant
        && let Some(pi) = pi_id.as_deref()
        && let Some(session) = resolve_checkout_session_by_payment_intent(cfg, key, pi).await?
        && matches!(
            classify_s3nomi_session_ownership(&session, Some(cfg)),
            SessionOwnership::S3nomi(_)
        )
    {
        let mut target_ch = charge_body.unwrap_or_else(|| {
            let mut m = serde_json::json!({});
            if let Some(cid) = d["charge"].as_str() {
                m["id"] = serde_json::Value::String(cid.to_owned());
            }
            m["payment_intent"] = serde_json::Value::String(pi.to_owned());
            m
        });
        backfill_charge_metadata_from_session(&mut target_ch, &session);
        charge_body = Some(target_ch);
    }

    if let Some(body) = charge_body
        && let Some(obj) = event["data"]["object"].as_object_mut()
    {
        obj.insert("charge".to_string(), body);
    }
    Ok(())
}

/// Extracted EEA exclusion verdict and payment-object correlation identifiers for a Stripe
/// Checkout Session (`checkout.session.completed`, `async_payment_succeeded`, or `/welcome` lookup).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckoutSessionEeaDetails {
    pub eea_excluded: bool,
    pub has_payment_method_evidence: bool,
    pub session_id: Option<String>,
    pub order_type: String,
    pub payment_status: String,
    pub amount_total: Option<i64>,
    pub subscription_id: Option<String>,
    pub invoice_id: Option<String>,
    pub payment_intent_id: Option<String>,
    pub charge_id: Option<String>,
}

impl CheckoutSessionEeaDetails {
    /// Returns all non-empty payment correlation identifiers (`session_id`, `payment_intent_id`,
    /// `charge_id`, `invoice_id`, `subscription_id`) that should be blinded into `.awaiting.jsonl`
    /// tombstones. Intentionally omits `customer` (`cus_...`) and `access_key_id` (`AKIA...`) so
    /// EEA exclusion tombstones never suppress unrelated legitimate chargebacks on a victim tenant.
    pub fn correlation_refs(&self) -> Vec<&str> {
        let mut refs = Vec::with_capacity(5);
        for opt in [
            self.session_id.as_deref(),
            self.payment_intent_id.as_deref(),
            self.charge_id.as_deref(),
            self.invoice_id.as_deref(),
            self.subscription_id.as_deref(),
        ] {
            if let Some(r) = opt.map(str::trim).filter(|s| !s.is_empty()) {
                refs.push(r);
            }
        }
        refs
    }

    /// Returns `true` when `payment_status == "paid"` and `amount_total` is positive (or absent
    /// alongside a concrete `payment_intent` / `charge` reference requiring refund).
    pub fn should_issue_refund(&self) -> bool {
        if self.payment_status != "paid" {
            return false;
        }
        match self.amount_total {
            Some(amt) => amt > 0,
            None => self.payment_intent_id.is_some() || self.charge_id.is_some(),
        }
    }
}

fn check_country_value_eea(val: &serde_json::Value) -> bool {
    val.as_str().is_some_and(is_eea_excluded_country)
}

fn inspect_charge_or_pm_value(val: &serde_json::Value, eea_hit: &mut bool, pm_resolved: &mut bool) {
    if val.is_null() || val.is_string() {
        return;
    }
    for addr_country in [
        &val["billing_details"]["address"]["country"],
        &val["customer_address"]["country"],
        &val["address"]["country"],
    ] {
        if check_country_value_eea(addr_country) {
            *eea_hit = true;
        }
    }
    let pmd = &val["payment_method_details"];
    if pmd.is_object() {
        if let Some(pm_type) = pmd["type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_eea_only_payment_method_type(pm_type) {
                *eea_hit = true;
                *pm_resolved = true;
            } else if pm_type != "card" && pm_type != "sepa_debit" {
                *pm_resolved = true;
            }
        }
        for eea_pm in EEA_ONLY_PAYMENT_METHOD_TYPES {
            if pmd.get(eea_pm).is_some_and(serde_json::Value::is_object) {
                *eea_hit = true;
                *pm_resolved = true;
            }
        }
        for issuer_country in [&pmd["card"]["country"], &pmd["sepa_debit"]["country"]] {
            if issuer_country
                .as_str()
                .is_some_and(|c| !c.trim().is_empty())
            {
                *pm_resolved = true;
                if check_country_value_eea(issuer_country) {
                    *eea_hit = true;
                }
            }
        }
        if let Some(pmd_obj) = pmd.as_object() {
            for sub_val in pmd_obj.values() {
                if let Some(c) = sub_val.get("country").and_then(serde_json::Value::as_str)
                    && !c.trim().is_empty()
                {
                    *pm_resolved = true;
                    if is_eea_excluded_country(c) {
                        *eea_hit = true;
                    }
                }
            }
        }
    }
    for container in [val, &val["payment_method"]] {
        if container.is_null() || container.is_string() {
            continue;
        }
        if let Some(pm_type) = container["type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_eea_only_payment_method_type(pm_type) {
                *eea_hit = true;
                *pm_resolved = true;
            } else if pm_type != "card" && pm_type != "sepa_debit" && pm_type != "payment_intent" {
                *pm_resolved = true;
            }
        }
        for eea_pm in EEA_ONLY_PAYMENT_METHOD_TYPES {
            if container
                .get(eea_pm)
                .is_some_and(serde_json::Value::is_object)
            {
                *eea_hit = true;
                *pm_resolved = true;
            }
        }
        for issuer_country in [
            &container["card"]["country"],
            &container["sepa_debit"]["country"],
        ] {
            if issuer_country
                .as_str()
                .is_some_and(|c| !c.trim().is_empty())
            {
                *pm_resolved = true;
                if check_country_value_eea(issuer_country) {
                    *eea_hit = true;
                }
            }
        }
        if container["billing_details"]["address"]["country"]
            .as_str()
            .is_some_and(is_eea_excluded_country)
        {
            *eea_hit = true;
        }
    }
}

fn inspect_payment_intent_value(
    pi: &serde_json::Value,
    eea_hit: &mut bool,
    pm_resolved: &mut bool,
    pi_id_out: &mut Option<String>,
    charge_id_out: &mut Option<String>,
) {
    if pi.is_null() {
        return;
    }
    if let Some(id) = str_or_obj_id(pi).filter(|id| is_valid_stripe_payment_intent_id(id))
        && pi_id_out.is_none()
    {
        *pi_id_out = Some(id.to_owned());
    }
    if !pi.is_object() {
        return;
    }
    inspect_charge_or_pm_value(pi, eea_hit, pm_resolved);
    if let Some(ch) = str_or_obj_id(&pi["latest_charge"]).filter(|id| is_valid_stripe_charge_id(id))
        && charge_id_out.is_none()
    {
        *charge_id_out = Some(ch.to_owned());
    }
    inspect_charge_or_pm_value(&pi["latest_charge"], eea_hit, pm_resolved);
    if let Some(charges) = pi["charges"]["data"].as_array() {
        for ch in charges {
            if let Some(cid) = str_or_obj_id(ch).filter(|id| is_valid_stripe_charge_id(id))
                && charge_id_out.is_none()
            {
                *charge_id_out = Some(cid.to_owned());
            }
            inspect_charge_or_pm_value(ch, eea_hit, pm_resolved);
        }
    }
}

fn inspect_invoice_value(
    inv: &serde_json::Value,
    eea_hit: &mut bool,
    pm_resolved: &mut bool,
    inv_id_out: &mut Option<String>,
    pi_id_out: &mut Option<String>,
    charge_id_out: &mut Option<String>,
) {
    if inv.is_null() {
        return;
    }
    if let Some(id) = str_or_obj_id(inv).filter(|id| is_valid_stripe_invoice_id(id))
        && inv_id_out.is_none()
    {
        *inv_id_out = Some(id.to_owned());
    }
    if !inv.is_object() {
        return;
    }
    if check_country_value_eea(&inv["customer_address"]["country"]) {
        *eea_hit = true;
    }
    if let Some(cid) = str_or_obj_id(&inv["charge"]).filter(|id| is_valid_stripe_charge_id(id))
        && charge_id_out.is_none()
    {
        *charge_id_out = Some(cid.to_owned());
    }
    inspect_charge_or_pm_value(&inv["charge"], eea_hit, pm_resolved);
    inspect_payment_intent_value(
        &inv["payment_intent"],
        eea_hit,
        pm_resolved,
        pi_id_out,
        charge_id_out,
    );
}

/// Inspects all billing-country, card/SEPA issuing-country, and EEA-only payment-method fields
/// present on a Stripe Checkout Session JSON object (including any hydrated `payment_intent`,
/// `invoice`, `subscription`, `charge`, or `payment_method` objects).
pub fn inspect_checkout_session_eea_details(s: &serde_json::Value) -> CheckoutSessionEeaDetails {
    let mut eea_hit = false;
    let mut pm_resolved = false;

    let session_id = str_or_obj_id(s)
        .filter(|id| is_valid_checkout_session_id(id))
        .map(ToOwned::to_owned);
    let order_type = s["metadata"]["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "subscription".to_string());
    let payment_status = s["payment_status"]
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    let amount_total = s["amount_total"].as_i64();

    let subscription_id = str_or_obj_id(&s["subscription"])
        .filter(|id| is_valid_stripe_subscription_id(id))
        .map(ToOwned::to_owned);
    let mut invoice_id = str_or_obj_id(&s["invoice"])
        .filter(|id| is_valid_stripe_invoice_id(id))
        .map(ToOwned::to_owned);
    let mut payment_intent_id = str_or_obj_id(&s["payment_intent"])
        .filter(|id| is_valid_stripe_payment_intent_id(id))
        .map(ToOwned::to_owned);
    let mut charge_id = str_or_obj_id(&s["latest_charge"])
        .or_else(|| str_or_obj_id(&s["charge"]))
        .filter(|id| is_valid_stripe_charge_id(id))
        .map(ToOwned::to_owned);

    for billing_country in [
        &s["customer_details"]["address"]["country"],
        &s["customer_address"]["country"],
        &s["billing_details"]["address"]["country"],
    ] {
        if check_country_value_eea(billing_country) {
            eea_hit = true;
        }
    }

    if let Some(pm_types) = s["payment_method_types"].as_array()
        && pm_types.len() == 1
        && let Some(sole_pm) = pm_types[0].as_str()
        && is_eea_only_payment_method_type(sole_pm)
    {
        eea_hit = true;
        pm_resolved = true;
    }

    inspect_charge_or_pm_value(s, &mut eea_hit, &mut pm_resolved);
    inspect_charge_or_pm_value(&s["latest_charge"], &mut eea_hit, &mut pm_resolved);
    inspect_charge_or_pm_value(&s["charge"], &mut eea_hit, &mut pm_resolved);
    inspect_payment_intent_value(
        &s["payment_intent"],
        &mut eea_hit,
        &mut pm_resolved,
        &mut payment_intent_id,
        &mut charge_id,
    );
    inspect_invoice_value(
        &s["invoice"],
        &mut eea_hit,
        &mut pm_resolved,
        &mut invoice_id,
        &mut payment_intent_id,
        &mut charge_id,
    );
    if s["subscription"].is_object() {
        inspect_charge_or_pm_value(
            &s["subscription"]["default_payment_method"],
            &mut eea_hit,
            &mut pm_resolved,
        );
        inspect_invoice_value(
            &s["subscription"]["latest_invoice"],
            &mut eea_hit,
            &mut pm_resolved,
            &mut invoice_id,
            &mut payment_intent_id,
            &mut charge_id,
        );
    }

    CheckoutSessionEeaDetails {
        eea_excluded: eea_hit,
        has_payment_method_evidence: pm_resolved,
        session_id,
        order_type,
        payment_status,
        amount_total,
        subscription_id,
        invoice_id,
        payment_intent_id,
        charge_id,
    }
}

async fn stripe_get_json_or_404(
    cfg: &StripeConfig,
    key: &str,
    path_and_query: &str,
) -> Result<Option<serde_json::Value>, String> {
    let trimmed_key = key.trim();
    if !is_visible_ascii_token(trimmed_key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let url = format!("{}{}", cfg.api_base.trim_end_matches('/'), path_and_query);
    let resp = http_client()?
        .get(&url)
        .bearer_auth(trimmed_key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe hydration GET failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("stripe hydration GET returned HTTP {status}"));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        format!(
            "bad stripe hydration JSON response: {}",
            format_reqwest_error_without_url(e)
        )
    })?;
    Ok(Some(body))
}

async fn hydrate_payment_intent_tree(
    cfg: &StripeConfig,
    key: &str,
    pi_val: &mut serde_json::Value,
    need_pm_evidence: bool,
    need_charge_id: bool,
    need_charge_refund_check: bool,
) -> Result<(), String> {
    let pi_id_opt = str_or_obj_id(pi_val)
        .filter(|id| is_valid_stripe_payment_intent_id(id))
        .map(ToOwned::to_owned);
    let pi_needs_fetch = pi_val.is_string()
        || (pi_val.is_object()
            && pi_val["latest_charge"].is_null()
            && pi_val["charges"]["data"]
                .as_array()
                .is_none_or(Vec::is_empty)
            && pi_val["payment_method"].is_null());
    if pi_needs_fetch
        && let Some(ref pi_id) = pi_id_opt
        && let Some(fetched) = stripe_get_json_or_404(
            cfg,
            key,
            &format!("/v1/payment_intents/{pi_id}?expand[]=latest_charge&expand[]=payment_method"),
        )
        .await?
    {
        *pi_val = fetched;
    }
    if !pi_val.is_object() {
        return Ok(());
    }

    let mut local_eea = false;
    let mut local_pm = false;
    let mut dummy_pi = None;
    let mut local_ch = None;
    inspect_payment_intent_value(
        pi_val,
        &mut local_eea,
        &mut local_pm,
        &mut dummy_pi,
        &mut local_ch,
    );

    if (!local_pm && need_pm_evidence
        || need_charge_id && local_ch.is_none()
        || need_charge_refund_check && pi_val["latest_charge"].is_string())
        && let Some(ch_id) = pi_val["latest_charge"]
            .as_str()
            .map(str::trim)
            .filter(|id| is_valid_stripe_charge_id(id))
            .map(ToOwned::to_owned)
        && let Some(ch_body) =
            stripe_get_json_or_404(cfg, key, &format!("/v1/charges/{ch_id}")).await?
        && let Some(obj) = pi_val.as_object_mut()
    {
        obj.insert("latest_charge".to_string(), ch_body);
        inspect_payment_intent_value(
            pi_val,
            &mut local_eea,
            &mut local_pm,
            &mut dummy_pi,
            &mut local_ch,
        );
    }

    if !local_pm
        && !local_eea
        && need_pm_evidence
        && let Some(pm_id) = pi_val["payment_method"]
            .as_str()
            .map(str::trim)
            .filter(|id| is_valid_stripe_payment_method_id(id))
            .map(ToOwned::to_owned)
        && let Some(pm_body) =
            stripe_get_json_or_404(cfg, key, &format!("/v1/payment_methods/{pm_id}")).await?
        && let Some(obj) = pi_val.as_object_mut()
    {
        obj.insert("payment_method".to_string(), pm_body);
    }

    Ok(())
}

/// Conditionally hydrates unexpanded `payment_intent`, `payment_method`, `invoice`, and `subscription`
/// references on a Stripe Checkout Session so non-EEA billing addresses paired with EEA-issued cards
/// or EEA-only payment rails (`ideal`, `bancontact`, `sepa_debit`, etc.) are always detected, and
/// EEA-excluded subscriptions always resolve their underlying `pi_...`/`ch_...` for refunding.
///
/// Fails closed (`Err(...)`) on non-2xx responses (including `404`, `5xx`, `429`, network, and auth
/// errors) so EEA checks cannot be bypassed during outages or missing-object responses.
pub async fn hydrate_checkout_session_payment_details_for_eea(
    cfg: &StripeConfig,
    session: &mut serde_json::Value,
) -> Result<(), String> {
    let Some(key) = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    else {
        return Ok(());
    };
    if !session.is_object() {
        return Ok(());
    }

    let mut details = inspect_checkout_session_eea_details(session);
    let is_paid_positive = details.payment_status == "paid" && details.amount_total != Some(0);
    let mut is_prepaid_over_cap = is_prepaid_topup_over_cap(session);
    let mut needs_refund_ids = (details.eea_excluded || is_prepaid_over_cap) && is_paid_positive;
    let mut need_pm_evidence = !details.eea_excluded && !details.has_payment_method_evidence;
    let mut need_refund_target =
        needs_refund_ids && details.payment_intent_id.is_none() && details.charge_id.is_none();
    let mut need_charge_refund_check =
        is_paid_positive && !is_checkout_session_already_refunded(session);
    let pi_has_unexpanded_latest_charge = session["payment_intent"].is_object()
        && session["payment_intent"]["latest_charge"].is_string();

    if !need_pm_evidence
        && !need_refund_target
        && !(need_charge_refund_check && pi_has_unexpanded_latest_charge)
    {
        return Ok(());
    }

    // 1. Hydrate direct `session.payment_intent` if present.
    if (need_pm_evidence
        || need_refund_target
        || (need_charge_refund_check && pi_has_unexpanded_latest_charge))
        && !session["payment_intent"].is_null()
    {
        let mut pi_val = session["payment_intent"].clone();
        hydrate_payment_intent_tree(
            cfg,
            key,
            &mut pi_val,
            need_pm_evidence,
            need_refund_target,
            need_charge_refund_check,
        )
        .await?;
        if let Some(obj) = session.as_object_mut() {
            obj.insert("payment_intent".to_string(), pi_val);
        }
        details = inspect_checkout_session_eea_details(session);
        is_prepaid_over_cap = is_prepaid_topup_over_cap(session);
        needs_refund_ids = (details.eea_excluded || is_prepaid_over_cap) && is_paid_positive;
        need_pm_evidence = !details.eea_excluded && !details.has_payment_method_evidence;
        need_refund_target =
            needs_refund_ids && details.payment_intent_id.is_none() && details.charge_id.is_none();
        need_charge_refund_check =
            is_paid_positive && !is_checkout_session_already_refunded(session);
    }

    // 2. Hydrate direct `session.payment_method` if unexpanded string.
    if need_pm_evidence
        && let Some(pm_id) = session["payment_method"]
            .as_str()
            .map(str::trim)
            .filter(|id| is_valid_stripe_payment_method_id(id))
            .map(ToOwned::to_owned)
        && let Some(pm_body) =
            stripe_get_json_or_404(cfg, key, &format!("/v1/payment_methods/{pm_id}")).await?
        && let Some(obj) = session.as_object_mut()
    {
        obj.insert("payment_method".to_string(), pm_body);
        details = inspect_checkout_session_eea_details(session);
        need_pm_evidence = !details.eea_excluded && !details.has_payment_method_evidence;
        need_refund_target =
            needs_refund_ids && details.payment_intent_id.is_none() && details.charge_id.is_none();
    }

    // 3. Hydrate `session.invoice` (subscription initial payment) when still needed.
    if (need_pm_evidence || need_refund_target) && !session["invoice"].is_null() {
        let inv_needs_fetch = session["invoice"].is_string()
            || (session["invoice"].is_object()
                && session["invoice"]["payment_intent"].is_null()
                && session["invoice"]["charge"].is_null());
        if inv_needs_fetch
            && let Some(inv_id) = str_or_obj_id(&session["invoice"])
                .filter(|id| is_valid_stripe_invoice_id(id))
                .map(ToOwned::to_owned)
            && let Some(inv_body) = stripe_get_json_or_404(
                cfg,
                key,
                &format!(
                    "/v1/invoices/{inv_id}?expand[]=payment_intent.latest_charge&expand[]=payment_intent.payment_method&expand[]=charge"
                ),
            )
            .await?
            && let Some(obj) = session.as_object_mut()
        {
            obj.insert("invoice".to_string(), inv_body);
        }
        if session["invoice"].is_object() {
            if !session["invoice"]["payment_intent"].is_null() {
                let mut inv_pi = session["invoice"]["payment_intent"].clone();
                hydrate_payment_intent_tree(
                    cfg,
                    key,
                    &mut inv_pi,
                    need_pm_evidence,
                    need_refund_target,
                    need_charge_refund_check,
                )
                .await?;
                if let Some(inv_obj) = session["invoice"].as_object_mut() {
                    inv_obj.insert("payment_intent".to_string(), inv_pi);
                }
            }
            details = inspect_checkout_session_eea_details(session);
            need_pm_evidence = !details.eea_excluded && !details.has_payment_method_evidence;
            need_refund_target = needs_refund_ids
                && details.payment_intent_id.is_none()
                && details.charge_id.is_none();
            if (need_pm_evidence || need_refund_target)
                && let Some(ch_id) = session["invoice"]["charge"]
                    .as_str()
                    .map(str::trim)
                    .filter(|id| is_valid_stripe_charge_id(id))
                    .map(ToOwned::to_owned)
                && let Some(ch_body) =
                    stripe_get_json_or_404(cfg, key, &format!("/v1/charges/{ch_id}")).await?
                && let Some(inv_obj) = session["invoice"].as_object_mut()
            {
                inv_obj.insert("charge".to_string(), ch_body);
            }
        }
        details = inspect_checkout_session_eea_details(session);
        need_pm_evidence = !details.eea_excluded && !details.has_payment_method_evidence;
        need_refund_target =
            needs_refund_ids && details.payment_intent_id.is_none() && details.charge_id.is_none();
    }

    // 4. Hydrate `session.subscription` when `invoice` was absent/unpopulated and still needed.
    if (need_pm_evidence || need_refund_target) && !session["subscription"].is_null() {
        let sub_needs_fetch = session["subscription"].is_string()
            || (session["subscription"].is_object()
                && session["subscription"]["latest_invoice"].is_null()
                && session["subscription"]["default_payment_method"].is_null());
        if sub_needs_fetch
            && let Some(sub_id) = str_or_obj_id(&session["subscription"])
                .filter(|id| is_valid_stripe_subscription_id(id))
                .map(ToOwned::to_owned)
            && let Some(sub_body) = stripe_get_json_or_404(
                cfg,
                key,
                &format!(
                    "/v1/subscriptions/{sub_id}?expand[]=latest_invoice.payment_intent.latest_charge&expand[]=latest_invoice.payment_intent.payment_method&expand[]=default_payment_method"
                ),
            )
            .await?
            && let Some(obj) = session.as_object_mut()
        {
            obj.insert("subscription".to_string(), sub_body);
        }
        if session["subscription"].is_object()
            && session["subscription"]["latest_invoice"].is_object()
        {
            let mut inv_pi = session["subscription"]["latest_invoice"]["payment_intent"].clone();
            if !inv_pi.is_null() {
                hydrate_payment_intent_tree(
                    cfg,
                    key,
                    &mut inv_pi,
                    need_pm_evidence,
                    need_refund_target,
                    need_charge_refund_check,
                )
                .await?;
                if let Some(inv_obj) = session["subscription"]["latest_invoice"].as_object_mut() {
                    inv_obj.insert("payment_intent".to_string(), inv_pi);
                }
            }
        }
    }

    Ok(())
}

/// Outcome returned by `create_eea_excluded_refund` (`POST /v1/refunds`) carrying any `charge`
/// or `payment_intent` IDs returned by Stripe for `.awaiting.jsonl` tombstone blinding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EeaRefundOutcome {
    pub charge_id: Option<String>,
    pub payment_intent_id: Option<String>,
}

/// Cancels an EEA-excluded recurring Stripe Subscription (`DELETE /v1/subscriptions/{sub_id}`)
/// so Year 2 never re-bills. Treats `404`, `"resource_missing"`, and already-canceled statuses
/// idempotently as `Ok(())`, failing closed (`Err(...)`) on `5xx`/`429`/network errors so Stripe retries.
pub async fn cancel_stripe_subscription_for_eea(
    cfg: &StripeConfig,
    sub_id: &str,
) -> Result<(), String> {
    let sid = sub_id.trim();
    if !is_valid_stripe_subscription_id(sid) {
        return Err("invalid Stripe subscription id for EEA cancellation".into());
    }
    let key = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| "STRIPE_SECRET_KEY not set".to_string())?;
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let endpoint = format!(
        "{}/v1/subscriptions/{sid}",
        cfg.api_base.trim_end_matches('/')
    );
    let resp = http_client()?
        .delete(&endpoint)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe subscription cancel failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        return Ok(());
    }
    let err_code = body["error"]["code"].as_str().unwrap_or("");
    let err_msg = body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if status == reqwest::StatusCode::BAD_REQUEST
        && (err_code == "resource_missing"
            || err_msg.contains("no such subscription")
            || err_msg.contains("already been canceled")
            || err_msg.contains("already canceled"))
    {
        return Ok(());
    }
    let clean_type = sanitize_stripe_error_token(body["error"]["type"].as_str(), "api_error");
    let clean_code = sanitize_stripe_error_token(Some(err_code), "unknown");
    Err(format!(
        "stripe subscription cancel error {status} (type={clean_type}, code={clean_code})"
    ))
}

async fn create_stripe_refund(
    cfg: &StripeConfig,
    payment_intent_id: Option<&str>,
    charge_id: Option<&str>,
    reason: &str,
    meta_key: &str,
    meta_val: &str,
) -> Result<EeaRefundOutcome, String> {
    let pi = payment_intent_id
        .map(str::trim)
        .filter(|id| is_valid_stripe_payment_intent_id(id));
    let ch = charge_id
        .map(str::trim)
        .filter(|id| is_valid_stripe_charge_id(id));
    if pi.is_none() && ch.is_none() {
        return Err("missing payment_intent or charge id for Stripe refund".into());
    }
    let key = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| "STRIPE_SECRET_KEY not set".to_string())?;
    if !is_visible_ascii_token(key) {
        return Err("STRIPE_SECRET_KEY contains invalid characters".into());
    }
    let meta_field = format!("metadata[{meta_key}]");
    let mut form: Vec<(&str, &str)> = Vec::with_capacity(4);
    if let Some(pi_id) = pi {
        form.push(("payment_intent", pi_id));
    } else if let Some(ch_id) = ch {
        form.push(("charge", ch_id));
    }
    form.push(("reason", reason));
    form.push((&meta_field, meta_val));

    let endpoint = format!("{}/v1/refunds", cfg.api_base.trim_end_matches('/'));
    let resp = http_client()?
        .post(&endpoint)
        .bearer_auth(key)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            format!(
                "stripe refund request failed: {}",
                format_reqwest_error_without_url(e)
            )
        })?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        return Ok(EeaRefundOutcome {
            charge_id: str_or_obj_id(&body["charge"])
                .filter(|id| is_valid_stripe_charge_id(id))
                .map(ToOwned::to_owned),
            payment_intent_id: str_or_obj_id(&body["payment_intent"])
                .filter(|id| is_valid_stripe_payment_intent_id(id))
                .map(ToOwned::to_owned),
        });
    }
    let err_code = body["error"]["code"].as_str().unwrap_or("");
    let err_msg = body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if status == reqwest::StatusCode::BAD_REQUEST
        && (err_code == "charge_already_refunded"
            || err_code == "charge_disputed"
            || err_msg.contains("already been refunded")
            || err_msg.contains("has been disputed"))
    {
        return Ok(EeaRefundOutcome {
            charge_id: ch.map(ToOwned::to_owned),
            payment_intent_id: pi.map(ToOwned::to_owned),
        });
    }
    let clean_type = sanitize_stripe_error_token(body["error"]["type"].as_str(), "api_error");
    let clean_code = sanitize_stripe_error_token(Some(err_code), "unknown");
    Err(format!(
        "stripe refund error {status} (type={clean_type}, code={clean_code})"
    ))
}

/// Issues a full automatic refund (`POST /v1/refunds`) stamped with
/// `metadata[s3nomi_eea_excluded]="1"` for a paid EEA-excluded Checkout Session.
/// Treats `"charge_already_refunded"` idempotently as `Ok(...)`, failing closed (`Err(...)`) on
/// `5xx`/`429`/network errors so Stripe retries.
pub async fn create_eea_excluded_refund(
    cfg: &StripeConfig,
    payment_intent_id: Option<&str>,
    charge_id: Option<&str>,
) -> Result<EeaRefundOutcome, String> {
    create_stripe_refund(
        cfg,
        payment_intent_id,
        charge_id,
        "requested_by_customer",
        EEA_EXCLUDED_REFUND_META_KEY,
        "1",
    )
    .await
}

/// Issues a full automatic refund (`POST /v1/refunds`, `reason="fraudulent"`) when
/// `radar.early_fraud_warning.created` fires so the alert never escalates into a `$15` chargeback.
pub async fn create_fraud_warning_refund(
    cfg: &StripeConfig,
    payment_intent_id: Option<&str>,
    charge_id: Option<&str>,
) -> Result<EeaRefundOutcome, String> {
    create_stripe_refund(
        cfg,
        payment_intent_id,
        charge_id,
        "fraudulent",
        "s3nomi_early_fraud_warning",
        "1",
    )
    .await
}

/// Issues a full automatic refund (`POST /v1/refunds`) when a `card_funding = "prepaid"` top-up
/// exceeds `MAX_PREPAID_TOPUP_QUANTITY` (`2` packs = `$20 / 20 GiB`).
pub async fn create_prepaid_cap_refund(
    cfg: &StripeConfig,
    payment_intent_id: Option<&str>,
    charge_id: Option<&str>,
) -> Result<EeaRefundOutcome, String> {
    create_stripe_refund(
        cfg,
        payment_intent_id,
        charge_id,
        "requested_by_customer",
        PREPAID_CAP_EXCEEDED_REFUND_META_KEY,
        "1",
    )
    .await
}

/// Returns `true` when a Stripe Charge object reports a full refund (`refunded == true` or
/// `amount_refunded >= amount > 0`).
pub fn is_charge_value_fully_refunded(ch: &serde_json::Value) -> bool {
    if !ch.is_object() {
        return false;
    }
    if ch.get("refunded") == Some(&serde_json::Value::Bool(true)) {
        return true;
    }
    if let (Some(a), Some(r)) = (
        ch.get("amount").and_then(serde_json::Value::as_i64),
        ch.get("amount_refunded")
            .and_then(serde_json::Value::as_i64),
    ) && a > 0
        && r >= a
    {
        return true;
    }
    false
}

/// Returns `true` when any hydrated charge attached to a Stripe Checkout Session has already been
/// fully refunded (`refunded == true` or `amount_refunded >= amount > 0`). Stripe leaves
/// `checkout.session.payment_status == "paid"` even after `POST /v1/refunds`, so callers must check
/// this before fallback-provisioning `evt_sync_<sid>`.
pub fn is_checkout_session_already_refunded(s: &serde_json::Value) -> bool {
    let pi_first_charge = s["payment_intent"]["charges"]["data"]
        .as_array()
        .and_then(|a| a.first())
        .unwrap_or(&serde_json::Value::Null);
    let inv_pi_first_charge = s["invoice"]["payment_intent"]["charges"]["data"]
        .as_array()
        .and_then(|a| a.first())
        .unwrap_or(&serde_json::Value::Null);
    let sub_inv_pi_first_charge = s["subscription"]["latest_invoice"]["payment_intent"]["charges"]
        ["data"]
        .as_array()
        .and_then(|a| a.first())
        .unwrap_or(&serde_json::Value::Null);
    [
        &s["payment_intent"]["latest_charge"],
        &s["latest_charge"],
        &s["charge"],
        pi_first_charge,
        &s["invoice"]["charge"],
        &s["invoice"]["payment_intent"]["latest_charge"],
        inv_pi_first_charge,
        &s["subscription"]["latest_invoice"]["charge"],
        &s["subscription"]["latest_invoice"]["payment_intent"]["latest_charge"],
        sub_inv_pi_first_charge,
    ]
    .iter()
    .any(|ch| is_charge_value_fully_refunded(ch))
}

fn has_prepaid_cap_exceeded_refund_marker(
    meta_sources: &[&serde_json::Value],
    charge_objs: &[&serde_json::Value],
) -> bool {
    if meta_sources
        .iter()
        .any(|m| is_truthy_json_flag(&m[PREPAID_CAP_EXCEEDED_REFUND_META_KEY]))
    {
        return true;
    }
    for ch in charge_objs {
        if let Some(refunds) = ch["refunds"]["data"].as_array()
            && refunds.iter().any(|rf| {
                is_truthy_json_flag(&rf["metadata"][PREPAID_CAP_EXCEEDED_REFUND_META_KEY])
            })
        {
            return true;
        }
    }
    false
}

/// Returns `true` when a hydrated top-up Checkout Session was paid with a `prepaid` card
/// (`card.funding == "prepaid"`) and requests more than `MAX_PREPAID_TOPUP_QUANTITY` (`2`) packs
/// (`> 20 GiB`), or when `s3nomi_prepaid_cap_exceeded` is already stamped on its session,
/// PaymentIntent, charge, or refund metadata.
pub fn is_prepaid_topup_over_cap(s: &serde_json::Value) -> bool {
    let pi_first_charge = s["payment_intent"]["charges"]["data"]
        .as_array()
        .and_then(|a| a.first())
        .unwrap_or(&serde_json::Value::Null);
    if has_prepaid_cap_exceeded_refund_marker(
        &[
            &s["metadata"],
            &s["payment_intent"]["metadata"],
            &s["payment_intent"]["latest_charge"]["metadata"],
            &s["latest_charge"]["metadata"],
            &s["charge"]["metadata"],
            &pi_first_charge["metadata"],
        ],
        &[
            s,
            &s["payment_intent"]["latest_charge"],
            &s["latest_charge"],
            &s["charge"],
            pi_first_charge,
        ],
    ) {
        return true;
    }
    let is_topup = s["metadata"]["order_type"]
        .as_str()
        .is_some_and(|ot| ot.trim().eq_ignore_ascii_case("topup"));
    if !is_topup {
        return false;
    }
    let funding_is_prepaid = [
        &s["payment_intent"]["latest_charge"]["payment_method_details"]["card"]["funding"],
        &s["latest_charge"]["payment_method_details"]["card"]["funding"],
        &s["charge"]["payment_method_details"]["card"]["funding"],
        &s["payment_intent"]["payment_method"]["card"]["funding"],
        &s["payment_method"]["card"]["funding"],
        &pi_first_charge["payment_method_details"]["card"]["funding"],
    ]
    .iter()
    .any(|v| {
        v.as_str()
            .is_some_and(|f| f.trim().eq_ignore_ascii_case("prepaid"))
    });
    if !funding_is_prepaid {
        return false;
    }
    let max_prepaid_gb = u64::from(MAX_PREPAID_TOPUP_QUANTITY) * u64::from(TOPUP_QUOTA_GB);
    if let Ok(serde_json::Value::String(gb_str)) = resolve_topup_session_quota_gb(s)
        && let Ok(gb) = gb_str.parse::<u64>()
    {
        return gb > max_prepaid_gb;
    }
    false
}

/// Best-effort cancellation of an unpaid/pending async (e.g. SEPA) `PaymentIntent` for an
/// EEA-excluded session (`POST /v1/payment_intents/{pi_id}/cancel`). Never fails `500` when SEPA
/// is already locked/uncancelable—if it later settles, `checkout.session.async_payment_succeeded`
/// issues `POST /v1/refunds` (`metadata[s3nomi_eea_excluded]="1"`).
pub async fn best_effort_cancel_unpaid_payment_intent(cfg: &StripeConfig, pi_id: &str) {
    let pid = pi_id.trim();
    if !is_valid_stripe_payment_intent_id(pid) {
        return;
    }
    let Some(key) = cfg
        .secret_key_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .filter(|k| is_visible_ascii_token(k))
    else {
        return;
    };
    let Ok(client) = http_client() else {
        return;
    };
    let endpoint = format!(
        "{}/v1/payment_intents/{pid}/cancel",
        cfg.api_base.trim_end_matches('/')
    );
    match client
        .post(&endpoint)
        .bearer_auth(key)
        .form(&[("cancellation_reason", "requested_by_customer")])
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            tracing::warn!(
                "best-effort unpaid EEA PaymentIntent cancel returned HTTP {}; any eventual settlement will be auto-refunded",
                resp.status()
            );
        }
        Err(e) => {
            tracing::warn!(
                "best-effort unpaid EEA PaymentIntent cancel request failed ({}); any eventual settlement will be auto-refunded",
                format_reqwest_error_without_url(e)
            );
        }
    }
}

fn has_eea_excluded_refund_marker(
    meta_sources: &[&serde_json::Value],
    charge_obj: Option<&serde_json::Value>,
) -> bool {
    if meta_sources
        .iter()
        .any(|m| is_truthy_json_flag(&m[EEA_EXCLUDED_REFUND_META_KEY]))
    {
        return true;
    }
    if let Some(ch) = charge_obj
        && let Some(refunds) = ch["refunds"]["data"].as_array()
        && refunds
            .iter()
            .any(|rf| is_truthy_json_flag(&rf["metadata"][EEA_EXCLUDED_REFUND_META_KEY]))
    {
        return true;
    }
    false
}

fn select_primary_subscription_invoice_line(inv: &serde_json::Value) -> Option<&serde_json::Value> {
    let lines = inv["lines"]["data"].as_array()?;
    if lines.is_empty() {
        return None;
    }
    lines
        .iter()
        .find(|l| {
            let is_proration = l.get("proration").and_then(serde_json::Value::as_bool)
                == Some(true)
                || l["parent"]["subscription_item_details"]["proration"]
                    .as_bool()
                    .unwrap_or(false);
            let is_sub_line = l["type"].as_str() == Some("subscription")
                || l.get("subscription").is_some_and(|v| !v.is_null())
                || l["parent"]["type"].as_str() == Some("subscription_item_details");
            let non_negative = l["amount"].as_i64().unwrap_or(1) >= 0;
            !is_proration && is_sub_line && non_negative
        })
        .or_else(|| {
            lines
                .iter()
                .find(|l| l.get("proration").and_then(serde_json::Value::as_bool) != Some(true))
        })
        .or_else(|| lines.first())
}

/// Scales a JSON quota value (`"100"`, `"8.4"`, `100`, `8.4`) by `quantity` using exact `u128`
/// fixed-point decimal arithmetic so multi-seat/multi-unit renewals never suffer IEEE-754 drift.
fn scale_quota_json_value(val: &serde_json::Value, quantity: u64) -> serde_json::Value {
    if quantity <= 1 || val.is_null() {
        return val.clone();
    }
    if let Some(n) = val.as_u64() {
        return serde_json::json!(n.saturating_mul(quantity));
    }
    let raw_str_owned: String;
    let raw_str = if let Some(s) = val.as_str() {
        s.trim()
    } else if let Some(f) = val.as_f64().filter(|f| f.is_finite() && *f > 0.0) {
        raw_str_owned = format!("{f}");
        raw_str_owned.as_str()
    } else {
        return val.clone();
    };
    if raw_str.is_empty() {
        return val.clone();
    }
    let (whole_str, frac_str) = match raw_str.split_once('.') {
        Some((w, f)) if !w.is_empty() && !f.is_empty() => (w, f),
        None => (raw_str, ""),
        _ => return val.clone(),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return val.clone();
    }
    let frac_trimmed = frac_str.trim_end_matches('0');
    if frac_trimmed.is_empty() {
        let Ok(w) = whole_str.parse::<u64>() else {
            return val.clone();
        };
        let prod = w.saturating_mul(quantity);
        return if val.is_string() {
            serde_json::Value::String(prod.to_string())
        } else {
            serde_json::json!(prod)
        };
    }
    let frac_capped = &frac_trimmed[..frac_trimmed.len().min(18)];
    let digits = frac_capped.len();
    let scale = 10u128.pow(digits as u32);
    let (Ok(whole), Ok(frac)) = (whole_str.parse::<u128>(), frac_capped.parse::<u128>()) else {
        return val.clone();
    };
    let Some(total_scaled) = whole
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac))
        .and_then(|v| v.checked_mul(u128::from(quantity)))
    else {
        return val.clone();
    };
    let out_whole = total_scaled / scale;
    let out_rem = total_scaled % scale;
    let formatted = if out_rem == 0 {
        out_whole.to_string()
    } else {
        let rem_padded = format!("{out_rem:0width$}", width = digits);
        let rem_clean = rem_padded.trim_end_matches('0');
        format!("{out_whole}.{rem_clean}")
    };
    serde_json::Value::String(formatted)
}

/// Resolves `(quota_gb, monthly_quota_gb)` on a recurring renewal invoice with strict tier isolation:
/// 1. `line["metadata"]` (subscription-item / invoice-line explicit override, verbatim),
/// 2. `line["price"]["metadata"]` / `line["pricing"]["price_details"]["metadata"]` / `line["plan"]["metadata"]`
///    (per-unit Stripe Price tier metadata, scaled by `line["quantity"]`),
/// 3. `inv["metadata"]` (invoice-level explicit override, verbatim),
/// 4. `inv["subscription_details"]["metadata"]` / `inv["parent"]["subscription_details"]["metadata"]`
///    (Year-1 checkout metadata, scaled by `line["quantity"]`, **skipped** if `cfg.price_id` is set and the
///    renewal line's Price ID changed to a different tier so stale Year-1 `"100"`/`"8.4"` values never overwrite upgrades).
///
/// Crucially, `quota_gb` and `monthly_quota_gb` are always resolved from the **same** winning tier so
/// upgrading `line.price.metadata.quota_gb = "500"` (without setting `monthly_quota_gb`) never mixes
/// `"500"` with stale Year-1 `subscription_details.metadata.monthly_quota_gb = "8.4"`.
fn resolve_renewal_invoice_quotas(
    inv: &serde_json::Value,
    primary_line: Option<&serde_json::Value>,
    cfg: Option<&StripeConfig>,
) -> (serde_json::Value, serde_json::Value) {
    let line_qty = primary_line
        .and_then(|l| l["quantity"].as_u64())
        .filter(|&q| q > 0)
        .unwrap_or(1);
    let line_meta = primary_line
        .map(|l| &l["metadata"])
        .unwrap_or(&serde_json::Value::Null);
    if non_empty_field(&[line_meta], "quota_gb").is_some()
        || non_empty_field(&[line_meta], "monthly_quota_gb").is_some()
    {
        return (
            non_empty_field(&[line_meta], "quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            non_empty_field(&[line_meta], "monthly_quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
        );
    }

    if let Some(line) = primary_line {
        let price_meta_sources = [
            &line["price"]["metadata"],
            &line["pricing"]["price_details"]["metadata"],
        ];
        if non_empty_field(&price_meta_sources, "quota_gb").is_some()
            || non_empty_field(&price_meta_sources, "monthly_quota_gb").is_some()
        {
            let q = non_empty_field(&price_meta_sources, "quota_gb")
                .map(|v| scale_quota_json_value(v, line_qty))
                .unwrap_or(serde_json::Value::Null);
            let mq = non_empty_field(&price_meta_sources, "monthly_quota_gb")
                .map(|v| scale_quota_json_value(v, line_qty))
                .unwrap_or(serde_json::Value::Null);
            return (q, mq);
        }
    }

    let inv_meta = &inv["metadata"];
    if non_empty_field(&[inv_meta], "quota_gb").is_some()
        || non_empty_field(&[inv_meta], "monthly_quota_gb").is_some()
    {
        return (
            non_empty_field(&[inv_meta], "quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
            non_empty_field(&[inv_meta], "monthly_quota_gb")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
        );
    }

    let line_price_id = primary_line.and_then(|l| {
        str_or_obj_id(&l["price"])
            .or_else(|| str_or_obj_id(&l["pricing"]["price_details"]["price"]))
    });
    let price_upgraded_away_from_default = cfg
        .and_then(|c| c.price_id.as_deref())
        .zip(line_price_id)
        .is_some_and(|(expected, actual)| expected.trim() != actual.trim());
    if price_upgraded_away_from_default {
        return (serde_json::Value::Null, serde_json::Value::Null);
    }

    let sub_meta_sources = [
        &inv["subscription_details"]["metadata"],
        &inv["parent"]["subscription_details"]["metadata"],
    ];
    let q = non_empty_field(&sub_meta_sources, "quota_gb")
        .map(|v| scale_quota_json_value(v, line_qty))
        .unwrap_or(serde_json::Value::Null);
    let mq = non_empty_field(&sub_meta_sources, "monthly_quota_gb")
        .map(|v| scale_quota_json_value(v, line_qty))
        .unwrap_or(serde_json::Value::Null);
    (q, mq)
}

#[allow(clippy::too_many_arguments)]
fn build_revocation_order_record(
    event_id: &str,
    revocation_id: String,
    order_type: &'static str,
    reason: &'static str,
    access_key_id: Option<&str>,
    customer: Option<&str>,
    subscription: Option<&str>,
    quota_gb: serde_json::Value,
    duration_days: serde_json::Value,
    charge_id: Option<&str>,
    payment_intent_id: Option<&str>,
    dispute_id: Option<&str>,
    target_invoice_id: Option<&str>,
    target_session_id: Option<&str>,
) -> serde_json::Value {
    let deactivation_reason = if order_type == "deactivate" {
        match reason {
            "dispute_created" | "charge_refunded" | "early_fraud_warning" => Some("PaymentRevoked"),
            "subscription_deleted" | "invoice_payment_failed" => Some("LapsedNaturalExpiry"),
            _ => None,
        }
    } else {
        None
    };
    let mut rec = serde_json::json!({
        "event_id": event_id,
        "revocation_id": revocation_id,
        "session_id": serde_json::Value::Null,
        "invoice_id": serde_json::Value::Null,
        "order_type": order_type,
        "reason": reason,
        "deactivation_reason": deactivation_reason,
        "access_key_id": access_key_id,
        "customer": customer,
        "subscription": subscription,
        "quota_gb": quota_gb,
        "monthly_quota_gb": serde_json::Value::Null,
        "charge_id": charge_id,
        "payment_intent_id": payment_intent_id,
        "dispute_id": dispute_id,
        "target_invoice_id": target_invoice_id,
        "target_session_id": target_session_id,
        "status": "pending_provisioning",
    });
    if !duration_days.is_null() {
        rec["duration_days"] = duration_days;
    }
    rec
}

fn charge_price_id_matches_cfg(c: &StripeConfig, is_topup: bool, actual_pid: &str) -> bool {
    if is_topup {
        return c
            .topup_price_id
            .as_deref()
            .is_none_or(|exp| exp == actual_pid);
    }
    let allowed: Vec<&str> = [
        c.price_id.as_deref(),
        c.pass_price_id.as_deref(),
        c.starter_pass_price_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    allowed.is_empty() || allowed.contains(&actual_pid)
}

/// Extracts an `(event_id, order_record)` pair from a verified Stripe webhook event payload.
///
/// Supported events:
/// - `checkout.session.completed` (only when `payment_status` is `"paid"` or `"no_payment_required"`; deferred/unpaid sessions wait for
///   `checkout.session.async_payment_succeeded`)
/// - `checkout.session.async_payment_succeeded`
/// - `invoice.paid` / `invoice.payment_succeeded` for recurring annual subscription renewals (`billing_reason == "subscription_cycle"`,
///   ignoring Year-1 `"subscription_create"` and mid-term `"subscription_update"` / `"upcoming"` / `"manual"` invoices, prioritizing
///   invoice line-item / Price metadata & quantity over Year-1 `subscription_details.metadata`)
/// - `charge.dispute.created` -> `"deactivate"` (subscription chargeback), `"revoke_renewal"` (renewal chargeback), or `"revoke_topup"` (top-up chargeback)
/// - `charge.refunded` -> `"deactivate"` (full subscription refund), `"revoke_renewal"` (full renewal refund), or `"revoke_topup"` (full or proportional partial top-up refund)
/// - `customer.subscription.deleted` (excluding never-paid `incomplete_expired` / `incomplete` sessions) -> `"deactivate"`
/// - `invoice.payment_failed` (recurring `"subscription_cycle"` renewals only) -> `"deactivate"` (preserving `seen_invoices` so a later
///   `invoice.paid` on the same invoice still renews and reactivates the tenant)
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
    if let (Some(c), Some(live)) = (
        cfg,
        event.get("livemode").and_then(serde_json::Value::as_bool),
    ) {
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
        "payment_intent.succeeded" => {
            let pi = &event["data"]["object"];
            if pi["metadata"][PAYMENT_ELEMENT_CLAIM_CAP_META_KEY]
                .as_str()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .is_none()
            {
                return Ok(None);
            }
            if pi.get("status").and_then(serde_json::Value::as_str) != Some("succeeded") {
                return Ok(None);
            }
            let wrapped = wrap_payment_element_intent_as_session(
                pi,
                None,
                event.get("livemode").and_then(serde_json::Value::as_bool),
                cfg,
            )?;
            match classify_s3nomi_session_ownership(&wrapped, cfg) {
                SessionOwnership::S3nomi(_) => {}
                SessionOwnership::Foreign => return Ok(None),
                SessionOwnership::Invalid(reason) => return Err(reason),
            }
            let record =
                normalize_checkout_session_order_record_with_cfg(event_id, &wrapped, None, cfg)?;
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
                Some("subscription_create" | "subscription_update" | "upcoming" | "manual")
            ) {
                return Ok(None);
            }

            let primary_line = select_primary_subscription_invoice_line(inv);
            let subscription = str_or_obj_id(&inv["subscription"])
                .or_else(|| str_or_obj_id(&inv["parent"]["subscription_details"]["subscription"]))
                .or_else(|| primary_line.and_then(|line| str_or_obj_id(&line["subscription"])));
            if subscription.is_none() && billing_reason != Some("subscription_cycle") {
                return Ok(None);
            }

            let line_meta = primary_line
                .map(|l| &l["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let line_price_meta = primary_line
                .map(|l| &l["price"]["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let line_pricing_meta = primary_line
                .map(|l| &l["pricing"]["price_details"]["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let all_meta_sources = [
                line_meta,
                line_price_meta,
                line_pricing_meta,
                &inv["metadata"],
                &inv["subscription_details"]["metadata"],
                &inv["parent"]["subscription_details"]["metadata"],
            ];
            if has_eea_excluded_refund_marker(
                &[
                    &inv["metadata"],
                    &inv["subscription_details"]["metadata"],
                    &inv["parent"]["subscription_details"]["metadata"],
                    &inv["payment_intent"]["metadata"],
                ],
                None,
            ) {
                return Ok(None);
            }
            if let Some(raw_ot) = non_empty_field(&all_meta_sources, "order_type")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !raw_ot.eq_ignore_ascii_case("subscription")
                && !raw_ot.eq_ignore_ascii_case("renewal")
            {
                return Ok(None);
            }

            let invoice_id = str_or_obj_id(inv);
            let customer = str_or_obj_id(&inv["customer"]).filter(|c| !c.contains('@'));
            let access_key_id_owned = non_empty_field(&all_meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            if customer.is_none() && access_key_id.is_none() {
                return Err(
                    "renewal invoice missing non-email tenant identifier (customer or access_key_id)",
                );
            }
            let (quota_gb, monthly_quota_gb) =
                resolve_renewal_invoice_quotas(inv, primary_line, cfg);

            let record = serde_json::json!({
                "event_id": event_id,
                "invoice_id": invoice_id,
                "order_type": "renewal",
                "access_key_id": access_key_id,
                "customer": customer,
                "subscription": subscription,
                "quota_gb": quota_gb,
                "monthly_quota_gb": monthly_quota_gb,
                "status": "pending_provisioning",
            });
            Ok(Some((event_id.to_owned(), record)))
        }
        "charge.dispute.created" => {
            let d = &event["data"]["object"];
            let dispute_id = str_or_obj_id(d);
            let ch = &d["charge"];
            let pi = &d["payment_intent"];
            let ch_inv = &ch["invoice"];
            let charge_id = str_or_obj_id(ch);
            if dispute_id.is_none() && charge_id.is_none() {
                return Err("dispute event missing both dispute id and charge id");
            }
            let payment_intent_id =
                str_or_obj_id(pi).or_else(|| str_or_obj_id(&ch["payment_intent"]));
            let meta_sources = [
                &ch["metadata"],
                &pi["metadata"],
                &ch_inv["subscription_details"]["metadata"],
                &ch_inv["parent"]["subscription_details"]["metadata"],
                &ch_inv["metadata"],
                &d["metadata"],
            ];
            if has_eea_excluded_refund_marker(&meta_sources, Some(ch)) {
                return Ok(None);
            }
            let raw_ot = non_empty_field(&meta_sources, "order_type")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (is_topup, is_renewal) = match raw_ot {
                Some(ot) if ot.eq_ignore_ascii_case("topup") => (true, false),
                Some(ot) if ot.eq_ignore_ascii_case("renewal") => (false, true),
                Some(ot) if ot.eq_ignore_ascii_case("subscription") => (false, false),
                Some(_) => return Ok(None),
                None => (false, false),
            };

            if let Some(c) = cfg
                && let Some(actual_pid) = non_empty_field(&meta_sources, "price_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && !charge_price_id_matches_cfg(c, is_topup, actual_pid)
            {
                return if raw_ot.is_some() {
                    Err("disputed charge price_id mismatch")
                } else {
                    Ok(None)
                };
            }

            let access_key_id_owned = non_empty_field(&meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            if is_topup
                && let Some(ak) = access_key_id
                && !is_valid_access_key_id(ak)
            {
                return Err("disputed topup charge has invalid access_key_id");
            }
            let customer = str_or_obj_id(&d["customer"])
                .or_else(|| str_or_obj_id(&ch["customer"]))
                .or_else(|| str_or_obj_id(&pi["customer"]))
                .or_else(|| str_or_obj_id(&ch_inv["customer"]))
                .filter(|c| !c.contains('@'));
            let subscription = str_or_obj_id(&d["subscription"])
                .or_else(|| str_or_obj_id(&ch_inv["subscription"]))
                .or_else(|| {
                    str_or_obj_id(&ch_inv["parent"]["subscription_details"]["subscription"])
                });
            let target_invoice_id = str_or_obj_id(&d["invoice"]).or_else(|| str_or_obj_id(ch_inv));
            let target_session_id_owned = reconstruct_payment_element_session_id_from_meta(
                &meta_sources,
                payment_intent_id,
                event.get("livemode").and_then(serde_json::Value::as_bool),
                cfg,
            );
            let target_session_id = target_session_id_owned.as_deref();

            if is_topup {
                if access_key_id.is_none() && customer.is_none() {
                    return Err("disputed topup charge missing access_key_id and customer");
                }
            } else if customer.is_none() && access_key_id.is_none() && target_session_id.is_none() {
                return Err(
                    "dispute webhook missing non-email tenant identifier (customer, access_key_id, or target_session_id)",
                );
            }

            let revocation_id = match dispute_id {
                Some(dp) => format!("dispute:{dp}"),
                None => format!("dispute_charge:{}", charge_id.unwrap_or(event_id)),
            };
            let (out_order_type, quota_gb, duration_days) = if is_topup {
                (
                    "revoke_topup",
                    resolve_topup_metadata_quota_gb(&meta_sources),
                    serde_json::Value::Null,
                )
            } else if is_renewal {
                (
                    "revoke_renewal",
                    resolve_renewal_metadata_quota_gb(&meta_sources),
                    resolve_renewal_metadata_duration_days(&meta_sources),
                )
            } else {
                (
                    "deactivate",
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                )
            };
            let rec = build_revocation_order_record(
                event_id,
                revocation_id,
                out_order_type,
                "dispute_created",
                access_key_id,
                customer,
                subscription,
                quota_gb,
                duration_days,
                charge_id,
                payment_intent_id,
                dispute_id,
                target_invoice_id,
                target_session_id,
            );
            Ok(Some((event_id.to_owned(), rec)))
        }
        "radar.early_fraud_warning.created" => {
            let efw = &event["data"]["object"];
            let efw_id = str_or_obj_id(efw);
            let ch = &efw["charge"];
            let pi = &efw["payment_intent"];
            let ch_inv = &ch["invoice"];
            let target_invoice_id = str_or_obj_id(ch_inv);
            let charge_id = str_or_obj_id(ch);
            let payment_intent_id =
                str_or_obj_id(pi).or_else(|| str_or_obj_id(&ch["payment_intent"]));
            let meta_sources = [
                &ch["metadata"],
                &pi["metadata"],
                &ch_inv["subscription_details"]["metadata"],
                &ch_inv["parent"]["subscription_details"]["metadata"],
                &ch_inv["metadata"],
                &efw["metadata"],
            ];
            if has_eea_excluded_refund_marker(&meta_sources, Some(ch)) {
                return Ok(None);
            }
            let raw_ot = non_empty_field(&meta_sources, "order_type")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (is_topup, is_renewal) = match raw_ot {
                Some(ot) if ot.eq_ignore_ascii_case("topup") => (true, false),
                Some(ot) if ot.eq_ignore_ascii_case("renewal") => (false, true),
                Some(ot) if ot.eq_ignore_ascii_case("subscription") => (false, false),
                Some(_) => return Ok(None),
                None => {
                    if target_invoice_id.is_none() {
                        return Ok(None);
                    }
                    (false, false)
                }
            };
            if let Some(c) = cfg
                && let Some(actual_pid) = non_empty_field(&meta_sources, "price_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && !charge_price_id_matches_cfg(c, is_topup, actual_pid)
            {
                return if raw_ot.is_some() {
                    Err("early fraud warning charge price_id mismatch")
                } else {
                    Ok(None)
                };
            }
            let access_key_id_owned = non_empty_field(&meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            if is_topup
                && let Some(ak) = access_key_id
                && !is_valid_access_key_id(ak)
            {
                return Err("early fraud warning topup charge has invalid access_key_id");
            }
            let customer = str_or_obj_id(&ch["customer"])
                .or_else(|| str_or_obj_id(&pi["customer"]))
                .or_else(|| str_or_obj_id(&ch_inv["customer"]))
                .filter(|c| !c.contains('@'));
            let subscription = str_or_obj_id(&ch["subscription"])
                .or_else(|| str_or_obj_id(&ch_inv["subscription"]))
                .or_else(|| {
                    str_or_obj_id(&ch_inv["parent"]["subscription_details"]["subscription"])
                });
            let target_session_id_owned = reconstruct_payment_element_session_id_from_meta(
                &meta_sources,
                payment_intent_id,
                event.get("livemode").and_then(serde_json::Value::as_bool),
                cfg,
            );
            let target_session_id = target_session_id_owned.as_deref();

            if is_topup {
                if access_key_id.is_none() && customer.is_none() {
                    return Err(
                        "early fraud warning topup charge missing access_key_id and customer",
                    );
                }
            } else if customer.is_none() && access_key_id.is_none() && target_session_id.is_none() {
                return Err(
                    "early fraud warning webhook missing non-email tenant identifier (customer, access_key_id, or target_session_id)",
                );
            }

            let revocation_id = match efw_id {
                Some(id) => format!("efw:{id}"),
                None => format!("efw_charge:{}", charge_id.unwrap_or(event_id)),
            };
            let (out_order_type, quota_gb, duration_days) = if is_topup {
                (
                    "revoke_topup",
                    resolve_topup_metadata_quota_gb(&meta_sources),
                    serde_json::Value::Null,
                )
            } else if is_renewal {
                (
                    "revoke_renewal",
                    resolve_renewal_metadata_quota_gb(&meta_sources),
                    resolve_renewal_metadata_duration_days(&meta_sources),
                )
            } else {
                (
                    "deactivate",
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                )
            };
            let rec = build_revocation_order_record(
                event_id,
                revocation_id,
                out_order_type,
                "early_fraud_warning",
                access_key_id,
                customer,
                subscription,
                quota_gb,
                duration_days,
                charge_id,
                payment_intent_id,
                None,
                target_invoice_id,
                target_session_id,
            );
            Ok(Some((event_id.to_owned(), rec)))
        }
        "charge.refunded" => {
            let ch = &event["data"]["object"];
            let amt = ch.get("amount").and_then(serde_json::Value::as_i64);
            let amt_ref = ch
                .get("amount_refunded")
                .and_then(serde_json::Value::as_i64);
            let Some(charge_id) = str_or_obj_id(ch) else {
                return Err("refunded charge missing id");
            };
            let ch_inv = &ch["invoice"];
            let target_invoice_id = str_or_obj_id(ch_inv);
            let eea_meta_sources = [
                &ch["metadata"],
                &ch["payment_intent"]["metadata"],
                &ch_inv["subscription_details"]["metadata"],
                &ch_inv["parent"]["subscription_details"]["metadata"],
                &ch_inv["metadata"],
            ];
            if has_eea_excluded_refund_marker(&eea_meta_sources, Some(ch))
                || has_prepaid_cap_exceeded_refund_marker(&eea_meta_sources, &[ch])
            {
                return Ok(None);
            }
            let meta_sources = [
                &ch["metadata"],
                &ch["payment_intent"]["metadata"],
                &ch_inv["subscription_details"]["metadata"],
                &ch_inv["parent"]["subscription_details"]["metadata"],
                &ch_inv["metadata"],
            ];
            let raw_ot = non_empty_field(&meta_sources, "order_type")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (is_topup, is_renewal) = match raw_ot {
                Some(ot) if ot.eq_ignore_ascii_case("topup") => (true, false),
                Some(ot) if ot.eq_ignore_ascii_case("renewal") => (false, true),
                Some(ot) if ot.eq_ignore_ascii_case("subscription") => (false, false),
                Some(_) => return Ok(None),
                None => {
                    // Subscription/renewal charges always carry an `invoice` reference; untagged one-time charges
                    // lacking both `metadata.order_type` and `invoice` belong to foreign products on shared accounts.
                    if target_invoice_id.is_none() {
                        return Ok(None);
                    }
                    (false, false)
                }
            };

            let partial_topup_refund = if is_topup {
                match (amt, amt_ref) {
                    (Some(a), Some(r)) if a > 0 && r > 0 && r < a => Some((a, r)),
                    _ => None,
                }
            } else {
                None
            };
            if partial_topup_refund.is_none() {
                // Non-topup partial courtesy refunds remain ignored; require a full refund (`refunded == true` and `amount_refunded >= amount > 0` when present).
                if ch.get("refunded") == Some(&serde_json::Value::Bool(false)) {
                    return Ok(None);
                }
                match (amt, amt_ref) {
                    (Some(a), Some(r)) if a <= 0 || r < a => return Ok(None),
                    (None, _) | (_, None)
                        if ch.get("refunded") != Some(&serde_json::Value::Bool(true)) =>
                    {
                        return Ok(None);
                    }
                    _ => {}
                }
            }

            if let Some(c) = cfg
                && let Some(actual_pid) = non_empty_field(&meta_sources, "price_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && !charge_price_id_matches_cfg(c, is_topup, actual_pid)
            {
                return if raw_ot.is_some() {
                    Err("refunded charge price_id mismatch")
                } else {
                    Ok(None)
                };
            }

            let access_key_id_owned = non_empty_field(&meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            if is_topup
                && let Some(ak) = access_key_id
                && !is_valid_access_key_id(ak)
            {
                return Err("refunded topup charge has invalid access_key_id");
            }
            let customer = str_or_obj_id(&ch["customer"])
                .or_else(|| str_or_obj_id(&ch["payment_intent"]["customer"]))
                .or_else(|| str_or_obj_id(&ch_inv["customer"]))
                .filter(|c| !c.contains('@'));
            let subscription = str_or_obj_id(&ch["subscription"])
                .or_else(|| str_or_obj_id(&ch_inv["subscription"]))
                .or_else(|| {
                    str_or_obj_id(&ch_inv["parent"]["subscription_details"]["subscription"])
                });
            let payment_intent_id = str_or_obj_id(&ch["payment_intent"]);
            let target_session_id_owned = reconstruct_payment_element_session_id_from_meta(
                &meta_sources,
                payment_intent_id,
                event.get("livemode").and_then(serde_json::Value::as_bool),
                cfg,
            );
            let target_session_id = target_session_id_owned.as_deref();

            if is_topup {
                if access_key_id.is_none() && customer.is_none() {
                    return Err("refunded topup charge missing access_key_id and customer");
                }
            } else if customer.is_none() && access_key_id.is_none() && target_session_id.is_none() {
                return Err("refunded charge missing non-email tenant identifier");
            }

            let (revocation_id, out_order_type, quota_gb, duration_days) = if is_topup {
                if let (Some(amount), Some(raw_new_cum)) = (amt, amt_ref)
                    && amount > 0
                    && raw_new_cum > 0
                {
                    let new_cum = raw_new_cum.min(amount);
                    let prev_cum = event["data"]["previous_attributes"]["amount_refunded"]
                        .as_i64()
                        .unwrap_or(0)
                        .max(0)
                        .min(new_cum);
                    let full_quota_val = resolve_topup_metadata_quota_gb(&meta_sources);
                    let full_quota_gb = full_quota_val
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(u64::from(TOPUP_QUOTA_GB));
                    let new_cum_gb = if new_cum >= amount {
                        full_quota_gb
                    } else {
                        ((u128::from(full_quota_gb) * (new_cum as u128)).div_ceil(amount as u128))
                            .min(u128::from(full_quota_gb)) as u64
                    };
                    let prev_cum_gb = if prev_cum == 0 {
                        0
                    } else if prev_cum >= amount {
                        full_quota_gb
                    } else {
                        ((u128::from(full_quota_gb) * (prev_cum as u128)).div_ceil(amount as u128))
                            .min(u128::from(full_quota_gb)) as u64
                    };
                    let delta_gb = new_cum_gb.saturating_sub(prev_cum_gb);
                    if delta_gb == 0 {
                        return Ok(None);
                    }
                    let rev_id = if prev_cum == 0 && new_cum >= amount {
                        format!("refund:{charge_id}")
                    } else {
                        format!("refund:{charge_id}:{new_cum}")
                    };
                    (
                        rev_id,
                        "revoke_topup",
                        serde_json::Value::String(delta_gb.to_string()),
                        serde_json::Value::Null,
                    )
                } else {
                    (
                        format!("refund:{charge_id}"),
                        "revoke_topup",
                        resolve_topup_metadata_quota_gb(&meta_sources),
                        serde_json::Value::Null,
                    )
                }
            } else if is_renewal {
                (
                    format!("refund:{charge_id}"),
                    "revoke_renewal",
                    resolve_renewal_metadata_quota_gb(&meta_sources),
                    resolve_renewal_metadata_duration_days(&meta_sources),
                )
            } else {
                (
                    format!("refund:{charge_id}"),
                    "deactivate",
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                )
            };
            let rec = build_revocation_order_record(
                event_id,
                revocation_id,
                out_order_type,
                "charge_refunded",
                access_key_id,
                customer,
                subscription,
                quota_gb,
                duration_days,
                Some(charge_id),
                payment_intent_id,
                None,
                target_invoice_id,
                target_session_id,
            );
            Ok(Some((event_id.to_owned(), rec)))
        }
        "customer.subscription.deleted" => {
            let sub = &event["data"]["object"];
            // Never deactivate an active customer when an abandoned never-paid Checkout subscription (`incomplete` -> `incomplete_expired`) expires!
            if matches!(
                sub.get("status").and_then(serde_json::Value::as_str),
                Some("incomplete_expired" | "incomplete" | "active" | "trialing")
            ) {
                return Ok(None);
            }
            if event["data"]["previous_attributes"]["status"].as_str() == Some("incomplete") {
                return Ok(None);
            }
            if has_eea_excluded_refund_marker(
                &[&sub["metadata"], &sub["latest_invoice"]["metadata"]],
                None,
            ) {
                return Ok(None);
            }

            let raw_ot = sub["metadata"]["order_type"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(ot) = raw_ot
                && !ot.eq_ignore_ascii_case("subscription")
                && !ot.eq_ignore_ascii_case("renewal")
            {
                return Ok(None);
            }
            if raw_ot.is_none()
                && let Some(c) = cfg
                && let Some(expected_pid) = c.price_id.as_deref()
            {
                let item_pid = sub["items"]["data"]
                    .get(0)
                    .and_then(|item| str_or_obj_id(&item["price"]));
                if let Some(actual_pid) = item_pid
                    && expected_pid != actual_pid.trim()
                {
                    return Ok(None);
                }
            }

            let Some(subscription_id) = str_or_obj_id(sub) else {
                return Err("deleted subscription missing id");
            };
            let customer = str_or_obj_id(&sub["customer"]).filter(|c| !c.contains('@'));
            let access_key_id_owned = sub["metadata"]["access_key_id"]
                .as_str()
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            let target_invoice_id = str_or_obj_id(&sub["latest_invoice"]);
            let target_session_id = sub["metadata"]["session_id"]
                .as_str()
                .map(str::trim)
                .filter(|id| is_valid_checkout_session_id(id));
            if customer.is_none() && access_key_id.is_none() && target_session_id.is_none() {
                return Err("deleted subscription missing non-email tenant identifier");
            }

            let rec = build_revocation_order_record(
                event_id,
                format!("sub_deleted:{subscription_id}"),
                "deactivate",
                "subscription_deleted",
                access_key_id,
                customer,
                Some(subscription_id),
                serde_json::Value::Null,
                serde_json::Value::Null,
                None,
                None,
                None,
                target_invoice_id,
                target_session_id,
            );
            Ok(Some((event_id.to_owned(), rec)))
        }
        "invoice.payment_failed" => {
            let inv = &event["data"]["object"];
            if inv.get("paid") == Some(&serde_json::Value::Bool(true))
                || inv.get("status").and_then(serde_json::Value::as_str) == Some("paid")
            {
                return Ok(None);
            }
            // Wait until Stripe Smart Retries are exhausted before deactivating live backups.
            if inv
                .get("next_payment_attempt")
                .is_some_and(|v| !v.is_null())
            {
                return Ok(None);
            }
            let billing_reason = inv["billing_reason"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            // Strictly restrict to recurring annual renewal failures (`subscription_cycle`); never deactivate
            // an account on Year-1 checkout card declines (`subscription_create`) or manual/update invoices!
            if billing_reason != Some("subscription_cycle") {
                return Ok(None);
            }

            let primary_line = select_primary_subscription_invoice_line(inv);
            let line_meta = primary_line
                .map(|l| &l["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let line_price_meta = primary_line
                .map(|l| &l["price"]["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let line_pricing_meta = primary_line
                .map(|l| &l["pricing"]["price_details"]["metadata"])
                .unwrap_or(&serde_json::Value::Null);
            let all_meta_sources = [
                line_meta,
                line_price_meta,
                line_pricing_meta,
                &inv["metadata"],
                &inv["subscription_details"]["metadata"],
                &inv["parent"]["subscription_details"]["metadata"],
            ];
            if has_eea_excluded_refund_marker(
                &[
                    &inv["metadata"],
                    &inv["subscription_details"]["metadata"],
                    &inv["parent"]["subscription_details"]["metadata"],
                    &inv["payment_intent"]["metadata"],
                ],
                None,
            ) {
                return Ok(None);
            }
            if let Some(raw_ot) = non_empty_field(&all_meta_sources, "order_type")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !raw_ot.eq_ignore_ascii_case("subscription")
                && !raw_ot.eq_ignore_ascii_case("renewal")
            {
                return Ok(None);
            }

            let Some(target_invoice_id) = str_or_obj_id(inv) else {
                return Err("failed renewal invoice missing id");
            };
            let subscription = str_or_obj_id(&inv["subscription"])
                .or_else(|| str_or_obj_id(&inv["parent"]["subscription_details"]["subscription"]))
                .or_else(|| primary_line.and_then(|line| str_or_obj_id(&line["subscription"])));
            let customer = str_or_obj_id(&inv["customer"]).filter(|c| !c.contains('@'));
            let access_key_id_owned = non_empty_field(&all_meta_sources, "access_key_id")
                .and_then(serde_json::Value::as_str)
                .map(normalize_access_key_id)
                .filter(|s| !s.is_empty() && !s.contains('@'));
            let access_key_id = access_key_id_owned.as_deref();
            if customer.is_none() && access_key_id.is_none() {
                return Err(
                    "failed renewal invoice missing non-email tenant identifier (customer or access_key_id)",
                );
            }
            let attempt_count = inv["attempt_count"].as_u64().unwrap_or(1);
            let charge_id = str_or_obj_id(&inv["charge"]);
            let payment_intent_id = str_or_obj_id(&inv["payment_intent"]);

            let rec = build_revocation_order_record(
                event_id,
                format!("invoice_failed:{target_invoice_id}:attempt_{attempt_count}"),
                "deactivate",
                "invoice_payment_failed",
                access_key_id,
                customer,
                subscription,
                serde_json::Value::Null,
                serde_json::Value::Null,
                charge_id,
                payment_intent_id,
                None,
                Some(target_invoice_id),
                None,
            );
            Ok(Some((event_id.to_owned(), rec)))
        }
        _ => Ok(None),
    }
}

/// Maximum byte length accepted for a `Stripe-Signature` HTTP header.
pub const MAX_STRIPE_SIGNATURE_HEADER_BYTES: usize = 4096;
/// Maximum number of `v1=` HMAC signatures accepted in a single `Stripe-Signature` header
/// (Stripe sends 1 normally and 2 during signing-secret rollover).
pub const MAX_STRIPE_V1_SIGNATURES: usize = 8;
/// Maximum number of comma-delimited `key=value` parameters accepted in `Stripe-Signature`.
const MAX_STRIPE_SIGNATURE_PARTS: usize = 16;
/// Maximum clock-skew / replay tolerance window (5 minutes) for `Stripe-Signature` timestamps.
const STRIPE_SIGNATURE_TOLERANCE_SECS: u64 = 300;

fn parse_stripe_signature_header<'a>(
    header: &'a str,
    now_unix: i64,
) -> Option<(&'a str, [&'a str; MAX_STRIPE_V1_SIGNATURES], usize)> {
    if now_unix <= 0 || header.is_empty() || header.len() > MAX_STRIPE_SIGNATURE_HEADER_BYTES {
        return None;
    }
    if header.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let mut seen_t = false;
    let mut ts_val: Option<(i64, &'a str)> = None;
    let mut sigs = [""; MAX_STRIPE_V1_SIGNATURES];
    let mut sig_count = 0usize;
    let mut part_count = 0usize;

    for raw_part in header.split(',') {
        part_count += 1;
        if part_count > MAX_STRIPE_SIGNATURE_PARTS {
            return None;
        }
        let part = raw_part.trim();
        if part.is_empty() {
            return None;
        }
        let (k, v) = part.split_once('=')?;
        if k.is_empty()
            || v.is_empty()
            || k.bytes().any(|b| b.is_ascii_whitespace())
            || v.bytes().any(|b| b.is_ascii_whitespace())
        {
            return None;
        }
        match k {
            "t" => {
                // Reject headers carrying multiple `t=` parameters even if the first `t=` was invalid.
                if seen_t {
                    return None;
                }
                seen_t = true;
                // Require canonical non-zero ASCII digits (`1..=20` chars, no leading `+` or `0`)
                // so the header `t=` token matches `{ts}.{payload}` 1:1 without malleability.
                if v.len() > 20 || v.starts_with('0') || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let parsed: i64 = v.parse().ok()?;
                if parsed <= 0 {
                    return None;
                }
                ts_val = Some((parsed, v));
            }
            "v1" => {
                if sig_count >= MAX_STRIPE_V1_SIGNATURES {
                    return None;
                }
                if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                sigs[sig_count] = v;
                sig_count += 1;
            }
            _ => {}
        }
    }

    let (ts, ts_str) = ts_val?;
    if sig_count == 0 || now_unix.abs_diff(ts) > STRIPE_SIGNATURE_TOLERANCE_SECS {
        return None;
    }
    Some((ts_str, sigs, sig_count))
}

/// Fast O(1) pre-body structural and replay-window check on `Stripe-Signature` so unauthenticated,
/// malformed, duplicate-`t=`, or expired `POST /stripe/webhook` requests are rejected before reading
/// up to 256 KiB of body.
pub fn has_plausible_signature_header(header: &str, now_unix: i64) -> bool {
    parse_stripe_signature_header(header, now_unix).is_some()
}

/// Verifies a `Stripe-Signature` header (scheme v1) with a 5-minute tolerance, rejecting duplicate
/// `t=` parameters, non-canonical timestamps, oversized/amplified `v1=` lists, and decoding hex
/// signatures on the stack in constant time without heap allocations.
pub fn verify_signature(secret: &str, header: &str, payload: &[u8], now_unix: i64) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some((ts_str, sigs, sig_count)) = parse_stripe_signature_header(header, now_unix) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(payload);
    let expected = mac.finalize().into_bytes();
    let mut matched = false;
    for s in &sigs[..sig_count] {
        let mut decoded = [0u8; 32];
        if hex::decode_to_slice(s, &mut decoded).is_ok() {
            matched |= bool::from(decoded.ct_eq(expected.as_slice()));
        }
        decoded.zeroize();
    }
    matched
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
        assert!(rec.get("email").is_none());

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
        assert!(r_rec.get("email").is_none());
        assert_eq!(r_rec["quota_gb"], "200");
        assert_eq!(r_rec["monthly_quota_gb"], "25");
    }

    fn cfg() -> StripeConfig {
        StripeConfig {
            secret_key: Some(shared_secret("sk_live_x")),
            secret_key_error: None,
            webhook_secret: Some(shared_secret("whsec_x")),
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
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
        c.secret_key = Some(shared_secret("sk_test_x"));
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
            Some((
                "cs_sepa_1".into(),
                "subscription".into(),
                "awaiting_payment"
            ))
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
        test_cfg.secret_key = Some(shared_secret("sk_test_xyz"));

        // 1. Strict `cs_live_` / `cs_test_` length & mode alignment for outbound Stripe calls
        assert!(!is_valid_checkout_session_id("evt_1234567890"));
        assert!(!is_valid_checkout_session_id("in_1234567890"));
        assert!(is_valid_checkout_session_id("cs_short_local"));
        assert!(!is_valid_stripe_checkout_session_id(
            &live_cfg,
            "cs_short_local"
        ));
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

        // Shared `normalize_checkout_session_record` normalizes expanded `customer`/`subscription` objects & discards `customer_email`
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
        assert!(norm.get("email").is_none());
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
            guard.check_before_stripe_lookup(
                "cs_live_bot_guess_00000000001",
                Some(&CanonicalClientIp::from("198.51.100.1")),
            ),
            StripeLookupGate::Allow { is_minted: false }
        );
        assert_eq!(
            guard.check_before_stripe_lookup(
                "cs_live_bot_guess_00000000002",
                Some(&CanonicalClientIp::from("198.51.100.2")),
            ),
            StripeLookupGate::Allow { is_minted: false }
        );
        // 3rd un-minted guess from a fresh IP is blocked by the global un-minted bucket!
        assert!(matches!(
            guard.check_before_stripe_lookup(
                "cs_live_bot_guess_00000000003",
                Some(&CanonicalClientIp::from("198.51.100.3")),
            ),
            StripeLookupGate::RateLimited { .. }
        ));
        // Meanwhile, the legitimate customer's locally-minted session from a fresh IP STILL succeeds!
        assert_eq!(
            guard.check_before_stripe_lookup(
                "cs_live_minted_customer_123456",
                Some(&CanonicalClientIp::from("203.0.113.42")),
            ),
            StripeLookupGate::Allow { is_minted: true }
        );

        // Negative cache short-circuits repeated lookups without burning tokens
        guard.record_negative_lookup("cs_live_404_cached_1234567890", NEGATIVE_NONEXISTENT_TTL);
        assert_eq!(
            guard.check_before_stripe_lookup(
                "cs_live_404_cached_1234567890",
                Some(&CanonicalClientIp::from("203.0.113.99")),
            ),
            StripeLookupGate::CachedNotFound
        );

        // 4. Spoof-resistant IP extraction: ignores `X-Real-IP` on direct non-loopback peers, masks IPv6 to `/64`
        let mut spoof_hdrs = HeaderMap::new();
        spoof_hdrs.insert("x-real-ip", "1.2.3.4".parse().unwrap());
        assert_eq!(
            extract_canonical_client_ip(&spoof_hdrs, Some("198.51.100.77:54321".parse().unwrap())),
            CanonicalClientIp::from("198.51.100.77")
        );
        assert_eq!(
            extract_canonical_client_ip(&spoof_hdrs, Some("127.0.0.1:44112".parse().unwrap())),
            CanonicalClientIp::from("1.2.3.4")
        );
        assert_eq!(
            normalize_canonical_client_ip(
                "2001:db8:abcd:0012:9999:8888:7777:6666".parse().unwrap()
            ),
            CanonicalClientIp::from("2001:db8:abcd:12::/64")
        );
    }

    #[test]
    fn stripe_config_rejects_staging_secrets_placeholders_whitespace_and_malformed_origins() {
        // 1. `from_env_with` trims outer whitespace, treats blank as unset, and preserves non-UTF-8 error markers
        let env_cfg = StripeConfig::from_env_with(|k| match k {
            "STRIPE_SECRET_KEY" => Ok(Some(zeroize::Zeroizing::new(
                "  sk_live_trimmed_123  \n".into(),
            ))),
            "STRIPE_WEBHOOK_SECRET" => Ok(Some(zeroize::Zeroizing::new("   ".into()))),
            "SITE_URL" => Ok(Some(zeroize::Zeroizing::new(
                " https://s3nomi.com/// ".into(),
            ))),
            "STRIPE_PRICE_ID" => Err("STRIPE_PRICE_ID contains invalid non-UTF-8 bytes".into()),
            _ => Ok(None),
        });
        assert_eq!(env_cfg.secret_key_str(), Some("sk_live_trimmed_123"));
        assert!(env_cfg.webhook_secret.is_none());
        assert_eq!(env_cfg.site_url, "https://s3nomi.com");
        let env_probs = env_cfg.validate();
        assert!(
            env_probs
                .iter()
                .any(|m| m.contains("STRIPE_WEBHOOK_SECRET is not set"))
        );
        assert!(
            env_probs
                .iter()
                .any(|m| m.contains("STRIPE_PRICE_ID contains invalid non-UTF-8"))
        );

        // 1b. File-backed STRIPE_SECRET_KEY_FILE & STRIPE_WEBHOOK_SECRET_FILE load cleanly,
        //     and conflicts or file errors fail closed without leaking secrets.
        let file_cfg = StripeConfig::from_env_and_file_with(
            |k| match k {
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(zeroize::Zeroizing::new(
                    "/run/s3nomi-secrets-site/stripe_secret_key.key".into(),
                ))),
                "STRIPE_WEBHOOK_SECRET_FILE" => Ok(Some(zeroize::Zeroizing::new(
                    "/run/s3nomi-secrets-site/stripe_webhook_secret.key".into(),
                ))),
                "SITE_URL" => Ok(Some(zeroize::Zeroizing::new("https://s3nomi.net".into()))),
                _ => Ok(None),
            },
            |path, _var| match path {
                "/run/s3nomi-secrets-site/stripe_secret_key.key" => Ok(zeroize::Zeroizing::new(
                    b"sk_live_from_file_secret_627\n".to_vec(),
                )),
                "/run/s3nomi-secrets-site/stripe_webhook_secret.key" => Ok(
                    zeroize::Zeroizing::new(b"whsec_from_file_secret_627\n".to_vec()),
                ),
                other => Err(format!("unexpected path {other}")),
            },
        );
        assert!(file_cfg.is_live_key());
        assert!(!file_cfg.has_explicit_secret_error());
        assert!(file_cfg.validate_production().is_empty());
        assert_eq!(
            file_cfg.secret_key_str(),
            Some("sk_live_from_file_secret_627")
        );
        assert_eq!(
            file_cfg.webhook_secret_str(),
            Some("whsec_from_file_secret_627")
        );

        let conflict_cfg = StripeConfig::from_env_and_file_with(
            |k| match k {
                "STRIPE_SECRET_KEY" => Ok(Some(zeroize::Zeroizing::new(
                    "sk_live_env_secret_DO_NOT_LEAK".into(),
                ))),
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(zeroize::Zeroizing::new(
                    "/run/s3nomi-secrets-site/stripe_secret_key.key".into(),
                ))),
                "STRIPE_WEBHOOK_SECRET" => Ok(Some(zeroize::Zeroizing::new(
                    "whsec_env_secret_DO_NOT_LEAK".into(),
                ))),
                "STRIPE_WEBHOOK_SECRET_FILE" => Ok(Some(zeroize::Zeroizing::new(
                    "/run/s3nomi-secrets-site/stripe_webhook_secret.key".into(),
                ))),
                "SITE_URL" => Ok(Some(zeroize::Zeroizing::new("https://s3nomi.net".into()))),
                _ => Ok(None),
            },
            |path, _var| match path {
                "/run/s3nomi-secrets-site/stripe_secret_key.key" => Ok(zeroize::Zeroizing::new(
                    b"sk_live_file_secret_DO_NOT_LEAK\n".to_vec(),
                )),
                "/run/s3nomi-secrets-site/stripe_webhook_secret.key" => Ok(
                    zeroize::Zeroizing::new(b"whsec_file_secret_DO_NOT_LEAK\n".to_vec()),
                ),
                other => Err(format!("unexpected path {other}")),
            },
        );
        assert!(conflict_cfg.has_explicit_secret_error());
        let conflict_probs = conflict_cfg.validate_production().join(" | ");
        assert!(conflict_probs.contains("STRIPE_SECRET_KEY_FILE"));
        assert!(conflict_probs.contains("STRIPE_WEBHOOK_SECRET_FILE"));
        assert!(!conflict_probs.contains("DO_NOT_LEAK"));

        // 2. Rejects git-committed Void VM staging webhook secret (`whsec_staging_void_vm_secret_key_0123456789`) in production!
        let mut staging_wh = cfg();
        staging_wh.webhook_secret = Some(shared_secret(INSECURE_STAGING_WEBHOOK_SECRET));
        let p_staging = staging_wh.validate_production();
        assert!(
            p_staging
                .iter()
                .any(|m| m.contains("hardcoded staging secret")),
            "production must reject whsec_staging_void_vm_secret_key_0123456789, got {p_staging:?}"
        );

        // 3. Rejects README copy-paste placeholders (`sk_live_...`, `whsec_...`, `price_...`), bare prefixes,
        //    non-live `sk_custom` keys, and control/whitespace chars!
        for bad_sk in [
            "sk_live_",
            "sk_live_...",
            "sk_live_<key>",
            "sk_custom_nonlive",
            "sk_live_a b",
            "sk_live_a\rb",
        ] {
            let mut c = cfg();
            c.secret_key = Some(shared_secret(bad_sk));
            assert!(
                !c.validate_production().is_empty(),
                "expected validate_production failure for secret_key={bad_sk:?}"
            );
        }
        for bad_wh in ["whsec_", "whsec_...", "whsec_[secret]", "whsec_a\nb"] {
            let mut c = cfg();
            c.webhook_secret = Some(shared_secret(bad_wh));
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
            "https://s3nomi.example",
            "https://example.com",
            "https://s3nomi.invalid",
            "https://s3nomi.test",
            "https://s3nomi.io",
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

    #[test]
    fn extracts_disputes_full_refunds_subscription_deletions_and_renewal_failures_safely() {
        let mut live_cfg = cfg();
        live_cfg.price_id = Some("price_annual_std".into());
        live_cfg.topup_price_id = Some("price_topup_std".into());

        // 1. `charge.dispute.created`:
        //    (a) Unexpanded `ch_*` / `py_*` dispute needs hydration when `secret_key` is set (and NOT on `livemode` mismatch!)
        let unexp_dispute = serde_json::json!({
            "id": "evt_dp_unexp",
            "type": "charge.dispute.created",
            "livemode": true,
            "data": { "object": { "id": "dp_unexp_1", "charge": "ch_unexp_123", "amount": 10000 } }
        });
        assert!(dispute_event_needs_charge_hydration(
            &unexp_dispute,
            Some(&live_cfg)
        ));
        let test_dispute_in_live = serde_json::json!({
            "id": "evt_dp_test_mismatch",
            "type": "charge.dispute.created",
            "livemode": false,
            "data": { "object": { "id": "dp_test_1", "charge": "ch_test_123", "amount": 10000 } }
        });
        assert!(!dispute_event_needs_charge_hydration(
            &test_dispute_in_live,
            Some(&live_cfg)
        ));
        assert!(
            extract_webhook_order_record_with_cfg(&test_dispute_in_live, Some(&live_cfg)).is_err()
        );

        //    (b) Hydrated/expanded subscription dispute -> `"order_type": "deactivate"`
        let sub_dispute = serde_json::json!({
            "id": "evt_dp_sub_1",
            "type": "charge.dispute.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "dp_sub_1",
                    "amount": 10000,
                    "payment_intent": "pi_sub_1",
                    "charge": {
                        "id": "ch_sub_1",
                        "customer": "cus_fraud_1",
                        "billing_details": { "email": "thief@example.com" },
                        "invoice": {
                            "id": "in_sub_1",
                            "subscription": "sub_fraud_1",
                            "subscription_details": { "metadata": { "order_type": "subscription" } }
                        }
                    }
                }
            }
        });
        let (_, dp_rec) = extract_webhook_order_record_with_cfg(&sub_dispute, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(dp_rec["order_type"], "deactivate");
        assert_eq!(dp_rec["reason"], "dispute_created");
        assert_eq!(dp_rec["revocation_id"], "dispute:dp_sub_1");
        assert_eq!(dp_rec["customer"], "cus_fraud_1");
        assert!(dp_rec.get("email").is_none());
        assert_eq!(dp_rec["subscription"], "sub_fraud_1");
        assert_eq!(dp_rec["charge_id"], "ch_sub_1");
        assert_eq!(dp_rec["target_invoice_id"], "in_sub_1");
        assert!(dp_rec["session_id"].is_null());
        assert!(dp_rec["invoice_id"].is_null());

        //    (c) Disputed `$10` top-up -> `"order_type": "revoke_topup"` (prevents third-party `AKIA` griefing!)
        let topup_dispute = serde_json::json!({
            "id": "evt_dp_topup_1",
            "type": "charge.dispute.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "dp_topup_1",
                    "charge": {
                        "id": "ch_topup_1",
                        "customer": "cus_victim_1",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIA1234567890ABCDEF",
                            "quota_gb": "10",
                            "price_id": "price_topup_std"
                        }
                    }
                }
            }
        });
        let (_, dp_top_rec) =
            extract_webhook_order_record_with_cfg(&topup_dispute, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(dp_top_rec["order_type"], "revoke_topup");
        assert_eq!(dp_top_rec["reason"], "dispute_created");
        assert_eq!(dp_top_rec["access_key_id"], "AKIA1234567890ABCDEF");
        assert_eq!(dp_top_rec["quota_gb"], "10");
        assert_eq!(dp_top_rec["revocation_id"], "dispute:dp_topup_1");

        // 2. `charge.refunded`:
        //    (a) Partial courtesy refund (`refunded: false`, `amount_refunded < amount`) is ignored!
        let partial_refund = serde_json::json!({
            "id": "evt_ref_partial",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_partial_1",
                    "amount": 10000,
                    "amount_refunded": 500,
                    "refunded": false,
                    "customer": "cus_good_1",
                    "invoice": "in_good_1"
                }
            }
        });
        assert!(
            extract_webhook_order_record_with_cfg(&partial_refund, Some(&live_cfg))
                .unwrap()
                .is_none()
        );

        //    (b) Foreign one-time charge (no `invoice` and no `metadata.order_type`) is ignored!
        let foreign_refund = serde_json::json!({
            "id": "evt_ref_foreign",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_foreign_1",
                    "amount": 2500,
                    "amount_refunded": 2500,
                    "refunded": true,
                    "customer": "cus_other_product",
                    "metadata": {}
                }
            }
        });
        assert!(
            extract_webhook_order_record_with_cfg(&foreign_refund, Some(&live_cfg))
                .unwrap()
                .is_none()
        );

        //    (c) Full subscription refund -> `"deactivate"` & full top-up refund -> `"revoke_topup"`
        let full_sub_refund = serde_json::json!({
            "id": "evt_ref_sub_full",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_sub_ref_1",
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "refunded": true,
                    "customer": "cus_ref_1",
                    "invoice": "in_ref_1"
                }
            }
        });
        let (_, ref_sub_rec) =
            extract_webhook_order_record_with_cfg(&full_sub_refund, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(ref_sub_rec["order_type"], "deactivate");
        assert_eq!(ref_sub_rec["reason"], "charge_refunded");
        assert_eq!(ref_sub_rec["revocation_id"], "refund:ch_sub_ref_1");
        assert_eq!(ref_sub_rec["target_invoice_id"], "in_ref_1");
        assert!(ref_sub_rec["invoice_id"].is_null());

        let full_topup_refund = serde_json::json!({
            "id": "evt_ref_topup_full",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_topup_ref_1",
                    "amount": 1000,
                    "amount_refunded": 1000,
                    "refunded": true,
                    "customer": "cus_ref_1",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA9876543210FEDCBA",
                        "quota_gb": "10",
                        "price_id": "price_topup_std"
                    }
                }
            }
        });
        let (_, ref_top_rec) =
            extract_webhook_order_record_with_cfg(&full_topup_refund, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(ref_top_rec["order_type"], "revoke_topup");
        assert_eq!(ref_top_rec["access_key_id"], "AKIA9876543210FEDCBA");
        assert_eq!(ref_top_rec["quota_gb"], "10");

        // 3. `customer.subscription.deleted`:
        //    (a) Abandoned `incomplete_expired` / `previous_attributes.status == "incomplete"` MUST be ignored!
        for abandoned in [
            serde_json::json!({
                "id": "evt_sub_inc_exp",
                "type": "customer.subscription.deleted",
                "livemode": true,
                "data": {
                    "object": {
                        "id": "sub_abandoned_1",
                        "status": "incomplete_expired",
                        "customer": "cus_active_subscriber",
                        "metadata": { "order_type": "subscription" }
                    }
                }
            }),
            serde_json::json!({
                "id": "evt_sub_prev_inc",
                "type": "customer.subscription.deleted",
                "livemode": true,
                "data": {
                    "previous_attributes": { "status": "incomplete" },
                    "object": {
                        "id": "sub_abandoned_2",
                        "status": "canceled",
                        "customer": "cus_active_subscriber",
                        "metadata": { "order_type": "subscription" }
                    }
                }
            }),
        ] {
            assert!(
                extract_webhook_order_record_with_cfg(&abandoned, Some(&live_cfg))
                    .unwrap()
                    .is_none()
            );
        }

        //    (b) Terminated paid subscription -> `"deactivate"`
        let sub_del = serde_json::json!({
            "id": "evt_sub_del_1",
            "type": "customer.subscription.deleted",
            "livemode": true,
            "data": {
                "object": {
                    "id": "sub_canceled_1",
                    "status": "canceled",
                    "customer": "cus_canceled_1",
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        let (_, sub_del_rec) = extract_webhook_order_record_with_cfg(&sub_del, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(sub_del_rec["order_type"], "deactivate");
        assert_eq!(sub_del_rec["reason"], "subscription_deleted");
        assert_eq!(sub_del_rec["subscription"], "sub_canceled_1");
        assert_eq!(sub_del_rec["revocation_id"], "sub_deleted:sub_canceled_1");

        // 4. `invoice.payment_failed`:
        //    (a) Year-1 checkout card decline (`subscription_create`) & `subscription_update` are ignored!
        for non_cycle in [
            "subscription_create",
            "subscription_update",
            "manual",
            "upcoming",
        ] {
            let ev = serde_json::json!({
                "id": format!("evt_inv_fail_{non_cycle}"),
                "type": "invoice.payment_failed",
                "livemode": true,
                "data": {
                    "object": {
                        "id": "in_non_cycle",
                        "status": "open",
                        "paid": false,
                        "billing_reason": non_cycle,
                        "customer": "cus_1",
                        "subscription": "sub_1"
                    }
                }
            });
            assert!(
                extract_webhook_order_record_with_cfg(&ev, Some(&live_cfg))
                    .unwrap()
                    .is_none()
            );
        }

        //    (b) Recurring `subscription_cycle` renewal failure -> `"deactivate"` with `invoice_id: null`!
        let cycle_fail = serde_json::json!({
            "id": "evt_inv_fail_cycle",
            "type": "invoice.payment_failed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "in_yr2_failed_1",
                    "status": "open",
                    "paid": false,
                    "billing_reason": "subscription_cycle",
                    "attempt_count": 2,
                    "customer": "cus_past_due_1",
                    "customer_email": "pastdue@example.com",
                    "subscription": "sub_past_due_1"
                }
            }
        });
        let (_, inv_fail_rec) = extract_webhook_order_record_with_cfg(&cycle_fail, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(inv_fail_rec["order_type"], "deactivate");
        assert_eq!(inv_fail_rec["reason"], "invoice_payment_failed");
        assert!(inv_fail_rec["invoice_id"].is_null());
        assert_eq!(inv_fail_rec["target_invoice_id"], "in_yr2_failed_1");
        assert_eq!(
            inv_fail_rec["revocation_id"],
            "invoice_failed:in_yr2_failed_1:attempt_2"
        );
        assert!(inv_fail_rec.get("email").is_none());
    }

    #[test]
    fn renewal_metadata_prioritizes_line_and_price_tiers_and_scales_quantity_without_float_drift() {
        let mut live_cfg = cfg();
        live_cfg.price_id = Some("price_100gb_base".into());

        // 1. Upgraded `line.price.metadata` (`quota_gb = "500"`, `monthly_quota_gb` omitted) overrides
        //    stale Year-1 `subscription_details.metadata` (`100` / `8.4`) WITHOUT mixing stale `8.4`!
        //    Also skips proration credit line at index 0 to pick the primary subscription line at index 1.
        let upgraded_price_inv = serde_json::json!({
            "id": "evt_inv_upg_price",
            "type": "invoice.paid",
            "livemode": true,
            "data": {
                "object": {
                    "id": "in_upg_price_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_upg_1",
                    "subscription": "sub_upg_1",
                    "subscription_details": {
                        "metadata": {
                            "order_type": "subscription",
                            "quota_gb": "100",
                            "monthly_quota_gb": "8.4"
                        }
                    },
                    "lines": {
                        "data": [
                            {
                                "id": "il_proration_credit",
                                "proration": true,
                                "amount": -1200,
                                "metadata": { "quota_gb": "100", "monthly_quota_gb": "8.4" }
                            },
                            {
                                "id": "il_sub_500gb",
                                "type": "subscription",
                                "subscription": "sub_upg_1",
                                "amount": 39900,
                                "quantity": 1,
                                "price": {
                                    "id": "price_500gb_pro",
                                    "metadata": { "quota_gb": "500" }
                                },
                                "metadata": {}
                            }
                        ]
                    }
                }
            }
        });
        let (_, rec_upg) =
            extract_webhook_order_record_with_cfg(&upgraded_price_inv, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(rec_upg["order_type"], "renewal");
        assert_eq!(rec_upg["quota_gb"], "500");
        assert!(
            rec_upg["monthly_quota_gb"].is_null(),
            "must not mix upgraded quota_gb=500 with stale Year-1 monthly_quota_gb=8.4"
        );

        // 2. Multi-unit quantity upgrade (`quantity: 3` on standard `100` / `8.4` plan) scales with exact
        //    fixed-point arithmetic (`"300"` and `"25.2"`, zero IEEE-754 drift!).
        let qty3_inv = serde_json::json!({
            "id": "evt_inv_qty3",
            "type": "invoice.paid",
            "livemode": true,
            "data": {
                "object": {
                    "id": "in_qty3_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_qty3",
                    "subscription": "sub_qty3",
                    "subscription_details": {
                        "metadata": {
                            "order_type": "subscription",
                            "quota_gb": "100",
                            "monthly_quota_gb": "8.4"
                        }
                    },
                    "lines": {
                        "data": [{
                            "type": "subscription",
                            "subscription": "sub_qty3",
                            "quantity": 3,
                            "price": { "id": "price_100gb_base" },
                            "metadata": {}
                        }]
                    }
                }
            }
        });
        let (_, rec_qty3) = extract_webhook_order_record_with_cfg(&qty3_inv, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(rec_qty3["quota_gb"], "300");
        assert_eq!(rec_qty3["monthly_quota_gb"], "25.2");

        // 3. Upgraded `line.price.id != cfg.price_id` with unexpanded Price metadata skips stale Year-1
        //    `subscription_details.metadata` (`100`/`8.4`), emitting `(null, null)` so `s3nomi` preserves custom quotas!
        let custom_price_inv = serde_json::json!({
            "id": "evt_inv_custom_price",
            "type": "invoice.paid",
            "livemode": true,
            "data": {
                "object": {
                    "id": "in_custom_price_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_ent_1",
                    "subscription": "sub_ent_1",
                    "subscription_details": {
                        "metadata": {
                            "order_type": "subscription",
                            "quota_gb": "100",
                            "monthly_quota_gb": "8.4"
                        }
                    },
                    "lines": {
                        "data": [{
                            "type": "subscription",
                            "subscription": "sub_ent_1",
                            "quantity": 1,
                            "price": "price_enterprise_2tb",
                            "metadata": {}
                        }]
                    }
                }
            }
        });
        let (_, rec_ent) =
            extract_webhook_order_record_with_cfg(&custom_price_inv, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert!(rec_ent["quota_gb"].is_null());
        assert!(rec_ent["monthly_quota_gb"].is_null());
    }

    #[tokio::test]
    async fn topup_checkout_omits_customer_creation_binds_existing_cus_and_falls_back_on_missing_customer()
     {
        let recorded_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rf_srv = recorded_forms.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_stripe = axum::Router::new().route(
            "/v1/checkout/sessions",
            axum::routing::post(move |body: axum::body::Bytes| {
                let rf = rf_srv.clone();
                async move {
                    let s = String::from_utf8_lossy(&body).into_owned();
                    rf.lock().unwrap().push(s.clone());
                    if s.contains("customer=cus_deleted_in_stripe") {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({
                                "error": {
                                    "code": "resource_missing",
                                    "param": "customer",
                                    "message": "No such customer: 'cus_deleted_in_stripe'"
                                }
                            })),
                        )
                    } else {
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "cs_live_topup_session_1234567890",
                                "url": "https://checkout.stripe.com/c/pay/cs_live_topup_session_1234567890"
                            })),
                        )
                    }
                }
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_stripe).await;
        });

        let mut test_cfg = cfg();
        test_cfg.api_base = format!("http://{addr}");
        test_cfg.topup_price_id = Some("price_topup_10gb".into());
        let guard = StripeLookupGuard::new();

        // 1. Existing Stripe customer `cus_existing_42` -> passes `customer=cus_existing_42` + `payment_intent_data[metadata]`,
        //    and NEVER passes `customer_creation=always`!
        let url_1 = create_topup_checkout_session_for_customer_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            Some("cus_existing_42"),
            Some(&guard),
        )
        .await
        .unwrap();
        assert!(url_1.starts_with("https://checkout.stripe.com/"));
        assert!(guard.is_minted_session("cs_live_topup_session_1234567890"));
        {
            let forms = recorded_forms.lock().unwrap();
            assert_eq!(forms.len(), 1);
            let f0 = &forms[0];
            assert!(!f0.contains("customer_creation"));
            assert!(f0.contains("customer=cus_existing_42"));
            assert!(f0.contains("payment_intent_data%5Bmetadata%5D%5Border_type%5D=topup"));
            assert!(f0.contains(
                "payment_intent_data%5Bmetadata%5D%5Baccess_key_id%5D=AKIA1234567890ABCDEF"
            ));
            assert!(f0.contains("payment_intent_data%5Bmetadata%5D%5Bquota_gb%5D=10"));
            assert!(
                f0.contains("payment_intent_data%5Bmetadata%5D%5Bprice_id%5D=price_topup_10gb")
            );
        }

        // 2. Non-Stripe local tenant ID (`cus-storm-tenant-1`) -> skips `customer=`, still no `customer_creation=always`!
        recorded_forms.lock().unwrap().clear();
        create_topup_checkout_session_for_customer_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            Some("cus-storm-tenant-1"),
            None,
        )
        .await
        .unwrap();
        {
            let forms = recorded_forms.lock().unwrap();
            assert_eq!(forms.len(), 1);
            assert!(!forms[0].contains("customer="));
            assert!(!forms[0].contains("customer_creation"));
        }

        // 3. Stale/deleted `cus_deleted_in_stripe` -> automatically retries once without `customer=` and succeeds!
        recorded_forms.lock().unwrap().clear();
        create_topup_checkout_session_for_customer_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            Some("cus_deleted_in_stripe"),
            None,
        )
        .await
        .unwrap();
        {
            let forms = recorded_forms.lock().unwrap();
            assert_eq!(forms.len(), 2);
            assert!(forms[0].contains("customer=cus_deleted_in_stripe"));
            assert!(!forms[1].contains("customer="));
            assert!(!forms[1].contains("customer_creation"));
        }

        srv.abort();
    }

    #[test]
    fn extract_client_rate_key_resists_multi_header_spoofing_and_non_ip_xff_hops() {
        use axum::http::HeaderValue;

        // 1. Direct non-loopback peer ALWAYS uses socket IP regardless of X-Real-IP / X-Forwarded-For
        let mut spoofed = HeaderMap::new();
        spoofed.append("x-real-ip", HeaderValue::from_static("198.51.100.1"));
        spoofed.append("x-forwarded-for", HeaderValue::from_static("198.51.100.2"));
        let direct_peer: SocketAddr = "203.0.113.44:54321".parse().unwrap();
        assert_eq!(
            extract_canonical_client_ip(&spoofed, Some(direct_peer)),
            CanonicalClientIp::from("203.0.113.44")
        );

        // 2. Regression test for 2.5.1: When a client sends a spoofed first `X-Forwarded-For`
        //    header and a local loopback proxy appends a second `X-Forwarded-For` header,
        //    `extract_canonical_client_ip` MUST use the last header's rightmost hop (NOT the first header)!
        let loopback_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let mut multi_xff = HeaderMap::new();
        multi_xff.append("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        multi_xff.append(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.1, 203.0.113.77"),
        );
        assert_eq!(
            extract_canonical_client_ip(&multi_xff, Some(loopback_peer)),
            CanonicalClientIp::from("203.0.113.77")
        );

        // 3. Multi-header `X-Real-IP` also uses the last proxy-set header, not an earlier injected one
        let mut multi_xrip = HeaderMap::new();
        multi_xrip.append("x-real-ip", HeaderValue::from_static("198.51.100.88"));
        multi_xrip.append(
            "x-real-ip",
            HeaderValue::from_static("2001:db8:abcd:1234:ffff::9"),
        );
        assert_eq!(
            extract_canonical_client_ip(&multi_xrip, Some(loopback_peer)),
            CanonicalClientIp::from("2001:db8:abcd:1234::/64")
        );

        // 4. Malformed rightmost `X-Forwarded-For` hop (`unknown`) MUST NOT skip backward to trust
        //    an attacker-supplied left-hand IP!
        let mut malformed_xff = HeaderMap::new();
        malformed_xff.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.55, unknown"),
        );
        assert_eq!(
            extract_canonical_client_ip(&malformed_xff, Some(loopback_peer)),
            CanonicalClientIp::loopback()
        );
    }

    #[test]
    fn endpoint_rate_limiter_enforces_token_buckets_exponential_backoff_and_secret_isolation() {
        let limiter = EndpointRateLimiter::with_limits(EndpointRateLimits {
            checkout_per_ip_burst: 2.0,
            checkout_per_ip_refill_per_sec: 0.1,
            topup_per_ip_burst: 5.0,
            topup_per_ip_refill_per_sec: 5.0 / 60.0,
            topup_per_key_burst: 2.0,
            topup_per_key_refill_per_sec: 0.05,
            checkout_global_burst: 10.0,
            checkout_global_refill_per_sec: 5.0,
            account_mgmt_per_ip_burst: 3.0,
            account_mgmt_per_ip_refill_per_sec: 0.1,
            account_mgmt_per_key_burst: 2.0,
            account_mgmt_per_key_refill_per_sec: 0.05,
            billing_portal_global_burst: 5.0,
            billing_portal_global_refill_per_sec: 1.0,
            order_status_per_ip_burst: 3.0,
            order_status_per_ip_refill_per_sec: 0.5,
            claim_secret_per_ip_burst: 2.0,
            claim_secret_per_ip_refill_per_sec: 0.2,
            ssr_get_per_ip_burst: 60.0,
            ssr_get_per_ip_refill_per_sec: 2.0,
            invalid_key_base_backoff: Duration::from_secs(2),
            invalid_key_max_backoff: Duration::from_secs(16),
            rotate_key_tenant_cooldown: Duration::from_secs(300),
            ..Default::default()
        });

        // 1. Per-IP `POST /checkout` bucket allows 2, rejects 3rd without blocking other IPs
        assert!(limiter.check_checkout("203.0.113.1").is_ok());
        assert!(limiter.check_checkout("203.0.113.1").is_ok());
        assert!(limiter.check_checkout("203.0.113.1").is_err());
        assert!(limiter.check_checkout("203.0.113.2").is_ok());

        // 2. Per-IP `InvalidKey` exponential backoff escalates 2s -> 4s -> 8s -> 16s (capped),
        //    blocks `check_topup_pre_body` immediately, and clears on `record_topup_valid_key`
        assert!(limiter.check_topup_pre_body("198.51.100.10").is_ok());
        assert_eq!(
            limiter.record_topup_invalid_key("198.51.100.10", None),
            Duration::from_secs(2)
        );
        let retry1 = limiter.check_topup_pre_body("198.51.100.10").unwrap_err();
        assert!((1..=2).contains(&retry1));
        assert_eq!(
            limiter.record_topup_invalid_key("198.51.100.10", None),
            Duration::from_secs(4)
        );
        assert_eq!(
            limiter.record_topup_invalid_key("198.51.100.10", None),
            Duration::from_secs(8)
        );
        assert_eq!(
            limiter.record_topup_invalid_key("198.51.100.10", None),
            Duration::from_secs(16)
        );
        assert_eq!(
            limiter.record_topup_invalid_key("198.51.100.10", None),
            Duration::from_secs(16)
        );
        limiter.record_topup_valid_key("198.51.100.10", None);
        assert!(limiter.check_topup_pre_body("198.51.100.10").is_ok());

        // 3. Distributed botnet secret brute-force against `AKIAVICTIM1234567890`:
        //    - Failing with `secret_access_key` locks out subsequent secret-bearing attempts from ANY IP,
        //    - Yet a legitimate secretless top-up (`has_secret = false`) still succeeds up to `topup_per_key_burst`!
        let _ = limiter.record_topup_invalid_key("198.51.100.21", Some("akiavictim1234567890"));
        assert!(
            limiter
                .check_topup_target_and_global("AKIAVICTIM1234567890", true)
                .is_err(),
            "secret-bearing attempt from another IP must be blocked during per-AKIA secret backoff"
        );
        assert!(
            limiter
                .check_topup_target_and_global("AKIAVICTIM1234567890", false)
                .is_ok(),
            "secretless top-up must not be DoS'd by attacker secret guesses"
        );
        assert!(
            limiter
                .check_topup_target_and_global("AKIAVICTIM1234567890", false)
                .is_ok()
        );
        assert!(
            limiter
                .check_topup_target_and_global("AKIAVICTIM1234567890", false)
                .is_err(),
            "per-AKIA valid-key top-up burst cap must block botnet session spam"
        );

        // 4. `order_status` and `claim_secret` per-IP buckets enforce configured bursts
        for _ in 0..3 {
            assert!(limiter.check_order_status("203.0.113.50").is_ok());
        }
        assert!(limiter.check_order_status("203.0.113.50").is_err());

        for _ in 0..2 {
            assert!(limiter.check_claim_secret("203.0.113.50").is_ok());
        }
        assert!(limiter.check_claim_secret("203.0.113.50").is_err());

        // 5. Pre-body `Stripe-Signature` header validation
        let valid_sig = sign("whsec_test", 1_700_000_000, b"{}");
        assert!(has_plausible_signature_header(&valid_sig, 1_700_000_100));
        assert!(!has_plausible_signature_header(&valid_sig, 1_700_000_500));
        assert!(!has_plausible_signature_header(
            "t=1700000000,v1=nothex",
            1_700_000_000
        ));
        assert!(!has_plausible_signature_header("", 1_700_000_000));
    }

    #[test]
    fn signature_verification_rejects_duplicate_t_noncanonical_ts_oversized_v1_and_shares_zeroized_secrets()
     {
        let payload = br#"{"id":"evt_2_3","type":"checkout.session.completed"}"#;
        let ts = 1_700_000_000i64;
        let good = sign("whsec_real_2_3", ts, payload);
        let v1_hex = good.split_once("v1=").unwrap().1;
        let old_rollover_hex = "a".repeat(64);

        // 1. Accepts dual-`v1=` header during Stripe webhook secret rotation + ignored `v0=` tag
        let rollover_hdr =
            format!("t={ts},v1={old_rollover_hex},v1={v1_hex},v0={old_rollover_hex}");
        assert!(has_plausible_signature_header(&rollover_hdr, ts + 30));
        assert!(verify_signature(
            "whsec_real_2_3",
            &rollover_hdr,
            payload,
            ts + 30
        ));

        // 2. Regression test for 2.3.3: Rejects ANY header containing multiple `t=` parameters
        //    (stale+fresh, identical duplicate, or invalid+fresh) in both pre-body and HMAC checks!
        for dup_t_hdr in [
            format!("t=100,t={ts},v1={v1_hex}"),
            format!("t={ts},t=100,v1={v1_hex}"),
            format!("t={ts},t={ts},v1={v1_hex}"),
            format!("t=garbage,t={ts},v1={v1_hex}"),
            format!("t=+1700000000,t={ts},v1={v1_hex}"),
        ] {
            assert!(
                !has_plausible_signature_header(&dup_t_hdr, ts),
                "has_plausible_signature_header must reject duplicate t=: {dup_t_hdr}"
            );
            assert!(
                !verify_signature("whsec_real_2_3", &dup_t_hdr, payload, ts),
                "verify_signature must reject duplicate t=: {dup_t_hdr}"
            );
        }

        // 3. Regression test for 2.8.1: Rejects non-canonical `t=` (`+1700000000`, `01700000000`),
        //    internal whitespace, empty segments, `now_unix <= 0`, `> 8` `v1=` fan-out, and `> 4096`-byte headers!
        for malformed_hdr in [
            format!("t=+{ts},v1={v1_hex}"),
            format!("t=0{ts},v1={v1_hex}"),
            format!("t= {ts},v1={v1_hex}"),
            format!("t={ts}, v1= {v1_hex}"),
            format!("t={ts},,v1={v1_hex}"),
            format!("t={ts},v1={v1_hex},"),
        ] {
            assert!(
                !has_plausible_signature_header(&malformed_hdr, ts),
                "must reject malformed Stripe-Signature: {malformed_hdr}"
            );
            assert!(
                !verify_signature("whsec_real_2_3", &malformed_hdr, payload, ts),
                "must reject malformed Stripe-Signature: {malformed_hdr}"
            );
        }
        assert!(!has_plausible_signature_header(&good, 0));
        assert!(!verify_signature("whsec_real_2_3", &good, payload, 0));
        assert!(!verify_signature("", &good, payload, ts));

        let mut nine_v1 = format!("t={ts}");
        for _ in 0..8 {
            nine_v1.push_str(&format!(",v1={old_rollover_hex}"));
        }
        nine_v1.push_str(&format!(",v1={v1_hex}"));
        assert!(!has_plausible_signature_header(&nine_v1, ts));
        assert!(!verify_signature("whsec_real_2_3", &nine_v1, payload, ts));

        let oversized = format!(
            "{good},v0={}",
            "b".repeat(MAX_STRIPE_SIGNATURE_HEADER_BYTES)
        );
        assert!(!has_plausible_signature_header(&oversized, ts));
        assert!(!verify_signature("whsec_real_2_3", &oversized, payload, ts));

        // 4. Regression test for 2.3.2 & 2.8.4: `StripeConfig` shares `Arc<Zeroizing<String>>` pointers
        //    without duplicating secret bytes on `.clone()`, strips `webhook_secret` via `without_webhook_secret()`,
        //    and redacts secrets in `Debug` output!
        let c1 = StripeConfig {
            secret_key: Some(shared_secret("sk_live_TOP_SECRET_DO_NOT_LOG")),
            secret_key_error: None,
            webhook_secret: Some(shared_secret("whsec_TOP_SECRET_DO_NOT_LOG")),
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: Some("bpc_live_portal_cfg_123".into()),
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: "data/orders.jsonl".into(),
        };
        let c2 = c1.clone();
        assert!(Arc::ptr_eq(
            c1.secret_key.as_ref().unwrap(),
            c2.secret_key.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            c1.webhook_secret.as_ref().unwrap(),
            c2.webhook_secret.as_ref().unwrap()
        ));
        let ssr_cfg = c1.without_webhook_secret();
        assert!(ssr_cfg.webhook_secret.is_none());
        assert!(Arc::ptr_eq(
            c1.secret_key.as_ref().unwrap(),
            ssr_cfg.secret_key.as_ref().unwrap()
        ));
        let dbg = format!("{c1:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("sk_live_TOP_SECRET_DO_NOT_LOG"));
        assert!(!dbg.contains("whsec_TOP_SECRET_DO_NOT_LOG"));
    }

    #[tokio::test]
    async fn billing_portal_session_secret_validation_and_cross_endpoint_backoff_guards() {
        use axum::{Router, routing::post};

        // 1. `normalize_access_key_id`, `is_valid_secret_access_key`, and `STRIPE_PORTAL_CONFIG_ID` validation
        assert_eq!(
            normalize_access_key_id("  akiatest1234567890ab "),
            "AKIATEST1234567890AB"
        );
        assert!(is_valid_access_key_id(&normalize_access_key_id(
            "akiatest1234567890ab"
        )));
        assert!(is_valid_secret_access_key(
            "VALID_40_CHAR_SECRET_KEY_0123456789ABCDE"
        ));
        assert!(!is_valid_secret_access_key(""));
        assert!(!is_valid_secret_access_key("   "));
        assert!(!is_valid_secret_access_key("too_short_secret_key"));
        assert!(!is_valid_secret_access_key(
            "SECRET_WITH_WHITESPACE_0123456789ABCDEF 1"
        ));
        assert!(!is_valid_secret_access_key(
            "SECRET_WITH_NEWLINE_0123456789ABCDEF\n123"
        ));

        let mut bad_portal_cfg = cfg();
        bad_portal_cfg.portal_config_id = Some("price_wrong_prefix".into());
        assert!(
            bad_portal_cfg
                .validate_production()
                .iter()
                .any(|e| e.contains("STRIPE_PORTAL_CONFIG_ID must start with bpc_"))
        );
        bad_portal_cfg.portal_config_id = Some("bpc_...".into());
        assert!(
            bad_portal_cfg
                .validate_production()
                .iter()
                .any(|e| e.contains("STRIPE_PORTAL_CONFIG_ID is incomplete"))
        );
        bad_portal_cfg.portal_config_id = Some("bpc_live_real_cfg_12345".into());
        assert!(bad_portal_cfg.validate_production().is_empty());

        // 2. Cross-endpoint `topup_key_secret_backoff` sharing + isolated `billing_portal_global` bucket (`3.9.2`)
        let limiter = EndpointRateLimiter::with_limits(EndpointRateLimits {
            billing_portal_global_burst: 1.0,
            billing_portal_global_refill_per_sec: 0.01,
            checkout_global_burst: 3.0,
            invalid_key_base_backoff: Duration::from_secs(10),
            invalid_key_max_backoff: Duration::from_secs(60),
            ..Default::default()
        });
        let _ = limiter.record_account_mgmt_invalid_credentials(
            "198.51.100.88",
            Some("akiaCrossEndpoint1234"),
        );
        // Same IP blocked pre-body on both account-mgmt and topup:
        assert!(
            limiter
                .check_account_mgmt_pre_body("198.51.100.88")
                .is_err()
        );
        // Different IP trying to brute-force the SAME `AKIA...` on `/account/rotate-key`, `/billing-portal`,
        // or secret-bearing `/checkout/topup` is blocked immediately!
        assert!(
            limiter
                .check_rotate_key_target("AKIACROSSENDPOINT1234")
                .is_err()
        );
        assert!(
            limiter
                .check_billing_portal_target_and_global("AKIACROSSENDPOINT1234")
                .is_err()
        );
        assert!(
            limiter
                .check_topup_target_and_global("AKIACROSSENDPOINT1234", true)
                .is_err()
        );
        // Yet a legitimate secretless top-up (`has_secret = false`) on that `AKIA...` STILL succeeds!
        assert!(
            limiter
                .check_topup_target_and_global("AKIACROSSENDPOINT1234", false)
                .is_ok()
        );
        // Exhausting `billing_portal_global` (`burst == 1.0`) NEVER starves `checkout_global`!
        assert!(
            limiter
                .check_billing_portal_target_and_global("AKIAOTHERVALIDKEY001")
                .is_ok()
        );
        assert!(
            limiter
                .check_billing_portal_target_and_global("AKIAOTHERVALIDKEY002")
                .is_err()
        );
        assert!(limiter.check_checkout("203.0.113.99").is_ok());

        // 3. `create_billing_portal_session` enforces `cus_*` syntax, `return_url` open-redirect whitelist,
        //    `bpc_*` configuration forwarding, `livemode` checks, `MissingStripeCustomer`, and `PortalNotConfigured`!
        let last_form = Arc::new(Mutex::new(String::new()));
        let lf_srv = last_form.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/billing_portal/sessions",
                post(move |body: axum::body::Bytes| {
                    let lf = lf_srv.clone();
                    async move {
                        let s = String::from_utf8_lossy(&body).into_owned();
                        *lf.lock().unwrap() = s.clone();
                        if s.contains("cus_missing_123") {
                            (
                                axum::http::StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({
                                    "error": {
                                        "code": "resource_missing",
                                        "param": "customer",
                                        "message": "No such customer: 'cus_missing_123'"
                                    }
                                })),
                            )
                        } else if s.contains("cus_unconfigured_123") {
                            (
                                axum::http::StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({
                                    "error": {
                                        "message": "No configuration provided and your live mode default configuration has not been created."
                                    }
                                })),
                            )
                        } else if s.contains("cus_test_mismatch") {
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": "bps_test_1",
                                    "object": "billing_portal.session",
                                    "livemode": false,
                                    "url": "https://billing.stripe.com/p/session/test_mismatch"
                                })),
                            )
                        } else {
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": "bps_live_ok_1",
                                    "object": "billing_portal.session",
                                    "livemode": true,
                                    "url": "https://billing.stripe.com/p/session/live_ok_token_123"
                                })),
                            )
                        }
                    }
                }),
            );
            let _ = axum::serve(listener, app).await;
        });

        let mut portal_cfg = cfg();
        portal_cfg.api_base = format!("http://{addr}");
        portal_cfg.portal_config_id = Some("bpc_live_custom_99".into());

        assert_eq!(
            create_billing_portal_session(&portal_cfg, "cli-tenant-local", "/pricing").await,
            Err(BillingPortalError::InvalidCustomerId)
        );
        assert_eq!(
            create_billing_portal_session(&portal_cfg, "cus_missing_123", "/pricing").await,
            Err(BillingPortalError::MissingStripeCustomer)
        );
        assert!(matches!(
            create_billing_portal_session(&portal_cfg, "cus_unconfigured_123", "/pricing").await,
            Err(BillingPortalError::PortalNotConfigured(_))
        ));
        // Live key rejects `livemode: false` response
        assert!(matches!(
            create_billing_portal_session(&portal_cfg, "cus_test_mismatch", "/pricing").await,
            Err(BillingPortalError::Other(ref e)) if e.contains("test-mode billing portal session rejected")
        ));

        // Open-redirect attempt in `return_page` (`https://evil.example`) safely defaults to `{site_url}/pricing#manage-billing`!
        let ok_url =
            create_billing_portal_session(&portal_cfg, "cus_live_sub_42", "https://evil.example")
                .await
                .unwrap();
        assert_eq!(
            ok_url,
            "https://billing.stripe.com/p/session/live_ok_token_123"
        );
        {
            let posted = last_form.lock().unwrap().clone();
            assert!(posted.contains("customer=cus_live_sub_42"));
            assert!(posted.contains("configuration=bpc_live_custom_99"));
            assert!(
                posted.contains("return_url=https%3A%2F%2Fs3nomi.net%2Fpricing%23manage-billing")
            );
            assert!(!posted.contains("evil.example"));
        }

        // `"faq"` maps strictly to `{site_url}/faq#manage-billing`
        let _ = create_billing_portal_session(&portal_cfg, "cus_live_sub_42", "faq")
            .await
            .unwrap();
        assert!(
            last_form
                .lock()
                .unwrap()
                .contains("return_url=https%3A%2F%2Fs3nomi.net%2Ffaq%23manage-billing")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn multi_pack_topup_checkout_line_items_expansion_webhook_clawback_and_global_bucket_isolation()
     {
        let recorded_posts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_get_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rp_srv = recorded_posts.clone();
        let rq_srv = recorded_get_queries.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_stripe = axum::Router::new()
            .route(
                "/v1/checkout/sessions",
                axum::routing::post(move |body: axum::body::Bytes| {
                    let rp = rp_srv.clone();
                    async move {
                        let s = String::from_utf8_lossy(&body).into_owned();
                        rp.lock().unwrap().push(s);
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "cs_live_multipack_topup_0123456789",
                                "url": "https://checkout.stripe.com/c/pay/cs_live_multipack_topup_0123456789"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/checkout/sessions/{sid}",
                axum::routing::get(
                    move |axum::extract::Path(sid): axum::extract::Path<String>,
                          uri: axum::http::Uri| {
                        let rq = rq_srv.clone();
                        async move {
                            rq.lock()
                                .unwrap()
                                .push(uri.query().unwrap_or("").to_string());
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "livemode": true,
                                    "mode": "payment",
                                    "status": "complete",
                                    "payment_status": "paid",
                                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                                    "metadata": {
                                        "order_type": "topup",
                                        "access_key_id": "akia1234567890abcdef",
                                        "unit_quota_gb": "10",
                                        "topup_quantity": "5",
                                        "quota_gb": "50",
                                        "price_id": "price_topup_10gb"
                                    },
                                    "line_items": {
                                        "data": [
                                            {
                                                "quantity": 5,
                                                "price": { "id": "price_topup_10gb" }
                                            }
                                        ]
                                    }
                                })),
                            )
                        }
                    },
                ),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_stripe).await;
        });

        let mut test_cfg = cfg();
        test_cfg.site_url = "https://s3nomi.net".into();
        test_cfg.api_base = format!("http://{addr}");
        test_cfg.topup_price_id = Some("price_topup_10gb".into());
        let guard = StripeLookupGuard::new();

        // 1. Out-of-range quantities (`0` and `11`) fail closed before contacting Stripe
        assert!(
            create_topup_checkout_session_with_quantity_tracked(
                &test_cfg,
                "AKIA1234567890ABCDEF",
                0,
                None,
                None
            )
            .await
            .is_err()
        );
        assert!(
            create_topup_checkout_session_with_quantity_tracked(
                &test_cfg,
                "AKIA1234567890ABCDEF",
                11,
                None,
                None
            )
            .await
            .is_err()
        );
        assert!(recorded_posts.lock().unwrap().is_empty());

        // 2. Lowercase `akia...` + `quantity = 5` normalizes to uppercase `AKIA...`, stamps `quantity=5`
        //    and `quota_gb=50` on both session and `payment_intent_data[metadata]`, and sets `#topup` cancel_url
        let url = create_topup_checkout_session_with_quantity_tracked(
            &test_cfg,
            "  akia1234567890abcdef  ",
            5,
            Some("cus_multi_42"),
            Some(&guard),
        )
        .await
        .unwrap();
        assert!(url.starts_with("https://checkout.stripe.com/"));
        {
            let posts = recorded_posts.lock().unwrap();
            assert_eq!(posts.len(), 1);
            let f = &posts[0];
            assert!(f.contains("client_reference_id=AKIA1234567890ABCDEF"));
            assert!(f.contains("cancel_url=https%3A%2F%2Fs3nomi.net%2Fpricing%23topup"));
            assert!(f.contains("line_items%5B0%5D%5Bquantity%5D=5"));
            assert!(f.contains("metadata%5Baccess_key_id%5D=AKIA1234567890ABCDEF"));
            assert!(f.contains("metadata%5Bunit_quota_gb%5D=10"));
            assert!(f.contains("metadata%5Btopup_quantity%5D=5"));
            assert!(f.contains("metadata%5Bquota_gb%5D=50"));
            assert!(f.contains(
                "payment_intent_data%5Bmetadata%5D%5Baccess_key_id%5D=AKIA1234567890ABCDEF"
            ));
            assert!(f.contains("payment_intent_data%5Bmetadata%5D%5Btopup_quantity%5D=5"));
            assert!(f.contains("payment_intent_data%5Bmetadata%5D%5Bquota_gb%5D=50"));
            assert!(f.contains("Applies+50+GiB+directly+to+S3+Access+Key+AKIA1234567890ABCDEF"));
            assert!(!f.contains("+GB+") && !f.contains("%20GB"));
        }

        // 3. `fetch_checkout_session_status` requests `?expand[]=line_items` AND normalizing an
        //    expanded 5-pack session yields `quota_gb == "50"` (never double-multiplied to `"250"`!)
        let lookup = fetch_checkout_session_status(&test_cfg, "cs_live_multipack_topup_0123456789")
            .await
            .unwrap();
        assert_eq!(
            recorded_get_queries.lock().unwrap().as_slice(),
            &["expand[]=line_items"]
        );
        let CheckoutSessionLookup::Paid(paid_json) = lookup else {
            panic!("expected Paid lookup, got {lookup:?}");
        };
        let norm_expanded = normalize_checkout_session_order_record_with_cfg(
            "evt_sync_multi",
            &paid_json,
            None,
            Some(&test_cfg),
        )
        .unwrap();
        assert_eq!(norm_expanded["access_key_id"], "AKIA1234567890ABCDEF");
        assert_eq!(norm_expanded["quota_gb"], "50");

        // 4. Unexpanded webhook (no `line_items`) and line-quantity-adjusted sessions also compute exact `quota_gb`
        let unexpanded_ev = serde_json::json!({
            "id": "evt_topup_unexp_5",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "cs_live_multipack_unexp_0123456789",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "payment",
                    "payment_status": "paid",
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "akia1234567890abcdef",
                        "unit_quota_gb": "10",
                        "topup_quantity": "5",
                        "quota_gb": "50",
                        "price_id": "price_topup_10gb"
                    }
                }
            }
        });
        let (_, rec_unexp) = extract_webhook_order_record_with_cfg(&unexpanded_ev, Some(&test_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(rec_unexp["access_key_id"], "AKIA1234567890ABCDEF");
        assert_eq!(rec_unexp["quota_gb"], "50");

        let adjusted_line_ev = serde_json::json!({
            "id": "evt_topup_adj_7",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "cs_live_multipack_adj7_0123456789",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "payment",
                    "payment_status": "paid",
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "1",
                        "quota_gb": "10",
                        "price_id": "price_topup_10gb"
                    },
                    "line_items": { "data": [{ "quantity": 7 }] }
                }
            }
        });
        let (_, rec_adj7) =
            extract_webhook_order_record_with_cfg(&adjusted_line_ev, Some(&test_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(rec_adj7["quota_gb"], "70");

        // Zero or non-numeric `quota_gb` on a top-up session is rejected cleanly
        let zero_quota_ev = serde_json::json!({
            "id": "evt_topup_zero",
            "type": "checkout.session.completed",
            "livemode": true,
            "data": {
                "object": {
                    "id": "cs_live_multipack_zero_0123456789",
                    "object": "checkout.session",
                    "livemode": true,
                    "mode": "payment",
                    "payment_status": "paid",
                    "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "quota_gb": "0",
                        "price_id": "price_topup_10gb"
                    }
                }
            }
        });
        assert!(extract_webhook_order_record_with_cfg(&zero_quota_ev, Some(&test_cfg)).is_err());

        // 5. Multi-pack top-up dispute and full refund emit `"revoke_topup"` with full `quota_gb == "40"` and uppercase `AKIA...`
        let refund_4pack = serde_json::json!({
            "id": "evt_ref_4pack",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_4pack_refund_1",
                    "refunded": true,
                    "amount": 4000,
                    "amount_refunded": 4000,
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "akia1234567890abcdef",
                        "unit_quota_gb": "10",
                        "topup_quantity": "4",
                        "quota_gb": "40",
                        "price_id": "price_topup_10gb"
                    }
                }
            }
        });
        let (_, ref_rec) = extract_webhook_order_record_with_cfg(&refund_4pack, Some(&test_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(ref_rec["order_type"], "revoke_topup");
        assert_eq!(ref_rec["access_key_id"], "AKIA1234567890ABCDEF");
        assert_eq!(ref_rec["quota_gb"], "40");

        // 6. `check_topup_target_rate` never drains `checkout_global`: fake-key probes cannot DoS `POST /checkout`!
        let limiter = EndpointRateLimiter::with_limits(EndpointRateLimits {
            checkout_global_burst: 2.0,
            checkout_global_refill_per_sec: 0.01,
            checkout_per_ip_burst: 5.0,
            checkout_per_ip_refill_per_sec: 1.0,
            ..EndpointRateLimits::default()
        });
        for i in 0..8 {
            let fake_ak = format!("AKIAFAKEKEY0000000{i:02}");
            let _ = limiter.check_topup_target_rate(&fake_ak, false);
        }
        assert!(
            limiter.check_checkout("203.0.113.77").is_ok(),
            "unvalidated top-up probes must never consume checkout_global tokens"
        );
        assert!(limiter.check_checkout("203.0.113.78").is_ok());
        assert!(limiter.check_checkout("203.0.113.79").is_err());

        srv.abort();
    }

    #[test]
    fn pq_rustls_provider_prioritizes_x25519mlkem768_and_rejects_classical_only() {
        let provider = rustls_post_quantum::provider();
        assert!(!provider.kx_groups.is_empty());
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(u16::from(provider.kx_groups[0].name()), 0x11ec);
        let x25519_idx = provider
            .kx_groups
            .iter()
            .position(|g| g.name() == rustls::NamedGroup::X25519)
            .expect("classical X25519 fallback should be present after X25519MLKEM768");
        assert!(
            x25519_idx > 0,
            "X25519MLKEM768 must precede X25519 in kx_groups"
        );
        assert!(validate_pq_rustls_provider(&provider).is_ok());

        // Negative: empty or classical-first kx_groups must fail closed rather than silently downgrading.
        let mut empty_provider = provider.clone();
        empty_provider.kx_groups.clear();
        assert!(validate_pq_rustls_provider(&empty_provider).is_err());

        let mut classical_first = provider;
        classical_first.kx_groups.swap(0, x25519_idx);
        let err = validate_pq_rustls_provider(&classical_first).unwrap_err();
        assert!(err.contains("X25519MLKEM768"));

        // Repeated calls succeed without installing a process-global CryptoProvider.
        for _ in 0..3 {
            let cfg = build_pq_rustls_client_config().expect("PQ rustls config");
            assert_eq!(
                cfg.crypto_provider().kx_groups[0].name(),
                rustls::NamedGroup::X25519MLKEM768
            );
            assert!(
                rustls::crypto::CryptoProvider::get_default().is_none(),
                "must not install a process-global CryptoProvider"
            );
        }
    }

    #[tokio::test]
    async fn pq_rustls_stripe_http_client_works_on_loopback_and_refuses_redirects() {
        use axum::{Router, response::Redirect, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);
        let app = Router::new()
            .route("/ok", get(|| async { "stripe_ok" }))
            .route(
                "/redir",
                get(|| async { Redirect::temporary("/redirect-target") }),
            )
            .route(
                "/redirect-target",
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

        let c1 = http_client().expect("first http_client()");
        let c2 = http_client().expect("second http_client()");
        assert!(std::ptr::eq(c1, c2));
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());

        let ok_resp = c1
            .get(format!("http://{addr}/ok"))
            .send()
            .await
            .expect("loopback HTTP GET");
        assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(ok_resp.text().await.unwrap(), "stripe_ok");

        let redir_resp = c1
            .get(format!("http://{addr}/redir"))
            .send()
            .await
            .expect("redirect response");
        assert_eq!(redir_resp.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            redir_resp.headers().get("location").unwrap(),
            "/redirect-target"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() must never follow redirects"
        );

        srv.abort();
    }

    #[test]
    fn ephemeral_keyed_blake3_ip_keys_zero_plaintext_ram_and_ipv6_64_normalization() {
        // 1. `CanonicalClientIp` byte encoding, loopback unification, IPv4-mapped collapse,
        //    IPv6 `/64` prefix masking, `Debug` redaction, and `Zeroize` hygiene.
        let lo_v4 = CanonicalClientIp::from("127.0.0.1");
        let lo_v4_other = CanonicalClientIp::from("127.0.0.42");
        let lo_v6 = CanonicalClientIp::from("::1");
        let lo_v4_mapped = CanonicalClientIp::from("::ffff:127.0.0.1");
        assert_eq!(lo_v4.as_bytes(), &[0x01]);
        assert_eq!(lo_v4_other.as_bytes(), &[0x01]);
        assert_eq!(lo_v6.as_bytes(), &[0x01]);
        assert_eq!(lo_v4_mapped.as_bytes(), &[0x01]);
        assert!(lo_v4.is_loopback());

        let v4 = CanonicalClientIp::from("203.0.113.5");
        let v4_mapped = CanonicalClientIp::from("::ffff:203.0.113.5");
        assert_eq!(v4.as_bytes(), &[0x04, 203, 0, 113, 5]);
        assert_eq!(v4, v4_mapped);
        assert!(!v4.is_loopback());

        let v6_a = CanonicalClientIp::from("2001:db8:1:2::1");
        let v6_b = CanonicalClientIp::from("2001:db8:1:2::ffff");
        let v6_cidr = CanonicalClientIp::from("2001:db8:1:2::/64");
        let v6_other = CanonicalClientIp::from("2001:db8:1:3::1");
        assert_eq!(
            v6_a.as_bytes(),
            &[0x06, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02]
        );
        assert_eq!(v6_a, v6_b);
        assert_eq!(v6_a, v6_cidr);
        assert_ne!(v6_a, v6_other);

        let rk = ClientRateKey(v4.clone());
        assert_eq!(format!("{v4:?}"), "CanonicalClientIp(\"[REDACTED]\")");
        assert_eq!(
            format!("{rk:?}"),
            "ClientRateKey(CanonicalClientIp(\"[REDACTED]\"))"
        );
        let mut wiped = v4.clone();
        wiped.zeroize();
        assert!(wiped.as_bytes().is_empty());

        // 2. Two independent limiters derive completely different `[u8; 16]` keyed-BLAKE3 digests
        //    from CSPRNG 32-byte keys, and store ZERO plaintext IP bytes across all 10 IP maps.
        let now = Instant::now();
        let limits = EndpointRateLimits {
            ssr_get_per_ip_burst: 2.0,
            ssr_get_per_ip_refill_per_sec: 0.01,
            checkout_per_ip_burst: 2.0,
            checkout_per_ip_refill_per_sec: 0.01,
            ..Default::default()
        };
        let l1 = EndpointRateLimiter::with_limits_at(limits, now);
        let l2 = EndpointRateLimiter::with_limits_at(limits, now);

        assert!(l1.check_ssr_get_at("2001:db8:1:2::1", now).is_ok());
        assert!(l1.check_ssr_get_at("2001:db8:1:2::ffff", now).is_ok());
        assert!(
            l1.check_ssr_get_at("2001:db8:1:2::2", now).is_err(),
            "same /64 IPv6 subnet must share the same keyed-BLAKE3 [u8; 16] bucket"
        );
        assert!(
            l1.check_ssr_get_at("2001:db8:1:3::1", now).is_ok(),
            "different /64 IPv6 prefix must hash to an independent [u8; 16] bucket"
        );
        assert!(l2.check_ssr_get_at("2001:db8:1:2::1", now).is_ok());

        let _ = l1.check_checkout_at("203.0.113.5", now);
        let _ = l1.check_topup_pre_body_at("203.0.113.5", now);
        let _ = l1.record_topup_invalid_key_at("203.0.113.5", None, now);
        // Use distinct IP for `account_mgmt_ip_buckets` since `topup_ip_backoff` intentionally
        // short-circuits `check_account_mgmt_pre_body_at` before touching `account_mgmt_ip_buckets`.
        let _ = l1.check_account_mgmt_pre_body_at("203.0.113.6", now);
        let _ = l1.record_account_mgmt_invalid_credentials_at("203.0.113.5", None, now);
        let _ = l1.check_order_status_at("203.0.113.5", now);
        let _ = l1.check_claim_secret_at("203.0.113.5", now);
        let _ = l1.check_pair_init_at("203.0.113.5", now);
        let _ = l1.check_pair_lookup_at("203.0.113.5", now);
        let _ = l1.check_pair_seal_at("203.0.113.5", now);
        let _ = l1.check_pair_consume_at("203.0.113.5", now);

        let guard = StripeLookupGuard::with_limits_at(StripeLookupRateLimits::default(), now);
        let _ = guard.check_local_probe_rate_at(Some(&v4), now);
        let _ = guard.check_before_stripe_lookup_at("cs_live_test_691_0000000001", Some(&v4), now);

        {
            let g1 = l1.inner.lock().unwrap();
            let g2 = l2.inner.lock().unwrap();
            assert_ne!(&*g1.ip_hasher.current_key, &*g2.ip_hasher.current_key);
            assert_ne!(&*g1.ip_hasher.current_key, &[0u8; 32]);
            let d1: Vec<[u8; 16]> = g1.ssr_get_ip_buckets.keys().copied().collect();
            let d2: Vec<[u8; 16]> = g2.ssr_get_ip_buckets.keys().copied().collect();
            assert_eq!(d1.len(), 2);
            assert_eq!(d2.len(), 1);
            assert!(!d1.contains(&d2[0]));
            let mut raw_v4_padded = [0u8; 16];
            raw_v4_padded[..5].copy_from_slice(v4.as_bytes());
            assert!(!g1.checkout_ip_buckets.contains_key(&raw_v4_padded));
            assert_eq!(g1.checkout_ip_buckets.len(), 1);
            assert_eq!(g1.topup_ip_buckets.len(), 1);
            assert_eq!(g1.topup_ip_backoff.len(), 1);
            assert_eq!(g1.account_mgmt_ip_buckets.len(), 1);
            assert_eq!(g1.account_mgmt_ip_backoff.len(), 1);
            assert_eq!(g1.order_status_ip_buckets.len(), 1);
            assert_eq!(g1.claim_secret_ip_buckets.len(), 1);
            assert_eq!(g1.pair_init_ip_buckets.len(), 1);
            assert_eq!(g1.pair_lookup_ip_buckets.len(), 1);
            assert_eq!(g1.pair_seal_ip_buckets.len(), 1);
            assert_eq!(g1.pair_consume_ip_buckets.len(), 1);
        }
        {
            let gg = guard.inner.lock().unwrap();
            assert_eq!(gg.local_probe_ip_buckets.len(), 1);
            assert_eq!(gg.per_ip_buckets.len(), 1);
        }
    }

    #[test]
    fn ephemeral_ip_key_rotation_carries_over_deficits_and_lockouts_for_5m_then_zeroizes() {
        let t0 = Instant::now();
        let limits = EndpointRateLimits {
            ssr_get_per_ip_burst: 2.0,
            ssr_get_per_ip_refill_per_sec: 0.0001,
            checkout_per_ip_burst: 2.0,
            checkout_per_ip_refill_per_sec: 0.0001,
            invalid_key_base_backoff: Duration::from_secs(15),
            invalid_key_max_backoff: Duration::from_secs(120),
            ..Default::default()
        };
        let limiter = EndpointRateLimiter::with_limits_at(limits, t0);
        let guard = StripeLookupGuard::with_limits_at(
            StripeLookupRateLimits {
                per_ip_burst: 1.0,
                per_ip_refill_per_sec: 0.0001,
                ..Default::default()
            },
            t0,
        )
        .with_local_probe_limits(1.0, 0.0001);

        let initial_key = *limiter.inner.lock().unwrap().ip_hasher.current_key;

        // Establish exhausted buckets at `t_pre = t0 + 3595s` (just before 1h rotation at t0 + 3600s)
        let t_pre = t0 + Duration::from_secs(3595);
        assert!(limiter.check_ssr_get_at("203.0.113.10", t_pre).is_ok());
        assert!(limiter.check_ssr_get_at("203.0.113.10", t_pre).is_ok());
        assert!(limiter.check_ssr_get_at("203.0.113.10", t_pre).is_err());
        assert!(limiter.check_checkout_at("203.0.113.10", t_pre).is_ok());
        assert!(limiter.check_checkout_at("203.0.113.10", t_pre).is_ok());
        assert!(limiter.check_checkout_at("203.0.113.10", t_pre).is_err());

        // Active backoff lockouts created at `t_pre` (15s -> until t0 + 3610s)
        assert_eq!(
            limiter.record_topup_invalid_key_at("198.51.100.20", None, t_pre),
            Duration::from_secs(15)
        );
        assert_eq!(
            limiter.record_account_mgmt_invalid_credentials_at("198.51.100.21", None, t_pre),
            Duration::from_secs(15)
        );

        let guard_ip = CanonicalClientIp::from("203.0.113.30");
        assert!(
            guard
                .check_local_probe_rate_at(Some(&guard_ip), t_pre)
                .is_ok()
        );
        assert!(
            guard
                .check_local_probe_rate_at(Some(&guard_ip), t_pre)
                .is_err()
        );
        assert_eq!(
            guard.check_before_stripe_lookup_at(
                "cs_live_rot_691_0000000001",
                Some(&guard_ip),
                t_pre
            ),
            StripeLookupGate::Allow { is_minted: false }
        );

        // Before 1h elapses (`t0 + 3599s`), key must NOT have rotated yet.
        let t_just_before = t0 + Duration::from_secs(3599);
        limiter.sweep_idle_at(t_just_before);
        {
            let g = limiter.inner.lock().unwrap();
            assert_eq!(*g.ip_hasher.current_key, initial_key);
            assert!(g.ip_hasher.prev_key.is_none());
        }

        // At `t_rot = t0 + 3600s`: automatic 1h key rotation runs and keeps `prev_key` for 5m!
        let t_rot = t0 + EPHEMERAL_IP_KEY_ROTATION_INTERVAL;
        assert!(
            limiter.check_ssr_get_at("203.0.113.10", t_rot).is_err(),
            "exhausted SSR token deficit must carry over across 1h key rotation"
        );
        assert!(
            limiter
                .check_checkout_at("203.0.113.10", t_rot + Duration::from_secs(1))
                .is_err(),
            "exhausted checkout deficit must carry over across 1h key rotation"
        );
        assert!(
            limiter
                .check_topup_pre_body_at("198.51.100.20", t_rot + Duration::from_secs(2))
                .is_err(),
            "active top-up IP backoff must carry over during 5m overlap window"
        );
        assert_eq!(
            limiter.record_topup_invalid_key_at(
                "198.51.100.20",
                None,
                t_rot + Duration::from_secs(3)
            ),
            Duration::from_secs(30),
            "failure counter must escalate (15s -> 30s) rather than resetting after key rotation"
        );
        assert!(
            limiter
                .check_account_mgmt_pre_body_at("198.51.100.21", t_rot + Duration::from_secs(2))
                .is_err(),
            "active account-mgmt IP backoff must carry over during 5m overlap window"
        );
        assert!(
            guard
                .check_local_probe_rate_at(Some(&guard_ip), t_rot + Duration::from_secs(2))
                .is_err(),
            "StripeLookupGuard local probe deficit must carry over across 1h rotation"
        );
        assert!(matches!(
            guard.check_before_stripe_lookup_at(
                "cs_live_rot_691_0000000002",
                Some(&guard_ip),
                t_rot + Duration::from_secs(2),
            ),
            StripeLookupGate::RateLimited { .. }
        ));

        {
            let g = limiter.inner.lock().unwrap();
            assert_ne!(*g.ip_hasher.current_key, initial_key);
            assert_eq!(
                g.ip_hasher.prev_key.as_ref().map(|(k, _)| **k),
                Some(initial_key)
            );
            // Migrated `203.0.113.10` must leave 1 entry (not 2) in `ssr_get_ip_buckets`
            assert_eq!(g.ssr_get_ip_buckets.len(), 1);
            assert_eq!(g.checkout_ip_buckets.len(), 1);
        }

        // At `t_rot + 299s`: `prev_key` is still alive. At `t_rot + 300s`: `prev_key` is zeroized & cleared!
        limiter.sweep_idle_at(t_rot + Duration::from_secs(299));
        assert!(limiter.inner.lock().unwrap().ip_hasher.prev_key.is_some());

        limiter.sweep_idle_at(t_rot + EPHEMERAL_IP_KEY_OVERLAP_TTL);
        assert!(limiter.inner.lock().unwrap().ip_hasher.prev_key.is_none());

        // `guard` rotated at `t_rot + 2s`, so at `t_rot + 300s` (298s elapsed) `prev_key` is still
        // alive, and at `t_rot + 2s + 300s` it is zeroized & cleared.
        guard.sweep_idle_at(t_rot + EPHEMERAL_IP_KEY_OVERLAP_TTL);
        assert!(guard.inner.lock().unwrap().ip_hasher.prev_key.is_some());
        guard.sweep_idle_at(t_rot + Duration::from_secs(2) + EPHEMERAL_IP_KEY_OVERLAP_TTL);
        assert!(guard.inner.lock().unwrap().ip_hasher.prev_key.is_none());
    }

    #[tokio::test]
    async fn idle_sweep_purges_buckets_below_8192_while_preserving_active_lockouts_and_drops_sweeper_cleanly()
     {
        let t0 = Instant::now();
        let limiter = EndpointRateLimiter::with_limits_at(
            EndpointRateLimits {
                invalid_key_base_backoff: Duration::from_secs(700),
                invalid_key_max_backoff: Duration::from_secs(700),
                ..Default::default()
            },
            t0,
        );
        let guard = StripeLookupGuard::with_limits_at(StripeLookupRateLimits::default(), t0);

        // Populate only 2 IP entries (well below MAX_IP_BUCKETS = 8,192) + 1 long active lockout (700s)
        assert!(limiter.check_ssr_get_at("203.0.113.1", t0).is_ok());
        assert!(limiter.check_checkout_at("203.0.113.2", t0).is_ok());
        assert_eq!(
            limiter.record_topup_invalid_key_at("198.51.100.77", None, t0),
            Duration::from_secs(700)
        );
        let guard_ip = CanonicalClientIp::from("203.0.113.3");
        assert!(guard.check_local_probe_rate_at(Some(&guard_ip), t0).is_ok());
        assert_eq!(
            guard.check_before_stripe_lookup_at("cs_live_idle_691_00000001", Some(&guard_ip), t0),
            StripeLookupGate::Allow { is_minted: false }
        );

        // At +599s (< 600s IP_BUCKET_IDLE_TTL): entries remain
        limiter.sweep_idle_at(t0 + Duration::from_secs(599));
        guard.sweep_idle_at(t0 + Duration::from_secs(599));
        assert_eq!(limiter.inner.lock().unwrap().ssr_get_ip_buckets.len(), 1);
        assert_eq!(limiter.inner.lock().unwrap().checkout_ip_buckets.len(), 1);
        assert_eq!(limiter.inner.lock().unwrap().topup_ip_backoff.len(), 1);
        assert_eq!(guard.inner.lock().unwrap().local_probe_ip_buckets.len(), 1);

        // At +600s (>= 600s IP_BUCKET_IDLE_TTL): idle token buckets are purged even with len < 8192,
        // while the active 700s lockout (backoff_until > now) is PRESERVED!
        limiter.sweep_idle_at(t0 + Duration::from_secs(600));
        guard.sweep_idle_at(t0 + Duration::from_secs(600));
        {
            let g = limiter.inner.lock().unwrap();
            assert_eq!(g.ssr_get_ip_buckets.len(), 0);
            assert_eq!(g.checkout_ip_buckets.len(), 0);
            assert_eq!(
                g.topup_ip_backoff.len(),
                1,
                "active lockout (backoff_until > now) must survive 600s idle sweep"
            );
        }
        {
            let gg = guard.inner.lock().unwrap();
            assert_eq!(gg.local_probe_ip_buckets.len(), 0);
            assert_eq!(gg.per_ip_buckets.len(), 0);
        }

        // At +700s: lockout has expired and is >= 600s idle -> purged cleanly!
        limiter.sweep_idle_at(t0 + Duration::from_secs(700));
        assert_eq!(limiter.inner.lock().unwrap().topup_ip_backoff.len(), 0);

        // Background 60s Tokio sweeper holds ONLY a Weak pointer, so dropping `limiter`/`guard`
        // leaves strong_count == 1 (never leaks background Arc references).
        assert_eq!(Arc::strong_count(&limiter.inner), 1);
        assert_eq!(Arc::strong_count(&guard.inner), 1);
    }

    #[test]
    fn rotation_cooldown_blocks_chained_rotations_across_keys_and_ips_and_preserves_ip_backoff() {
        let t0 = Instant::now();
        let limiter = EndpointRateLimiter::with_limits_at(
            EndpointRateLimits {
                invalid_key_base_backoff: Duration::from_secs(2),
                invalid_key_max_backoff: Duration::from_secs(64),
                rotate_key_tenant_cooldown: Duration::from_secs(300),
                ..Default::default()
            },
            t0,
        );

        // 1. Prior failed guesses accumulate IP backoff on `198.51.100.70`; valid credentials for
        //    an attacker-owned `AKIAOWNED12345678901` MUST NOT wipe `account_mgmt_ip_backoff`!
        assert_eq!(
            limiter.record_account_mgmt_invalid_credentials_at(
                "198.51.100.70",
                Some("AKIAVICTIM1234567890"),
                t0,
            ),
            Duration::from_secs(2)
        );
        assert!(
            limiter
                .check_account_mgmt_pre_body_at("198.51.100.70", t0 + Duration::from_secs(1))
                .is_err()
        );

        // Record a failed guess on attacker's own key too so we verify per-key backoff clears ONLY for that key.
        let _ = limiter.record_account_mgmt_invalid_credentials_at(
            "198.51.100.71",
            Some("AKIAOWNED12345678901"),
            t0,
        );
        limiter.record_account_mgmt_valid_credentials_at(
            "198.51.100.70",
            "AKIAOWNED12345678901",
            t0 + Duration::from_secs(1),
        );
        // `198.51.100.70` MUST still be blocked by active IP backoff and escalate 2s -> 4s on next failure!
        assert!(
            limiter
                .check_account_mgmt_pre_body_at("198.51.100.70", t0 + Duration::from_secs(1))
                .is_err(),
            "valid credentials MUST NEVER wipe prior account_mgmt_ip_backoff"
        );
        assert_eq!(
            limiter.record_account_mgmt_invalid_credentials_at(
                "198.51.100.70",
                Some("AKIAVICTIM1234567890"),
                t0 + Duration::from_secs(3),
            ),
            Duration::from_secs(4),
            "failure counter on account_mgmt_ip_backoff must survive valid-credential calls"
        );
        // Verified key's own `topup_key_secret_backoff` WAS cleared, while victim's remains active.
        assert!(
            limiter
                .check_rotate_key_target("AKIAOWNED12345678901")
                .is_ok()
        );
        assert!(
            limiter
                .check_rotate_key_target("AKIAVICTIM1234567890")
                .is_err()
        );

        // 2. Successful rotation records `300s` cooldown for both `tenant_id` and newly-minted `AKIA`.
        assert!(!limiter.has_any_active_tenant_rotation_cooldown_at(t0));
        limiter.record_successful_key_rotation_at("cus_tenant_6_10", "akianewkey1234567890", t0);
        assert!(limiter.has_any_active_tenant_rotation_cooldown_at(t0));

        let key_err = limiter
            .check_key_rotation_cooldown_at("AKIANEWKEY1234567890", t0 + Duration::from_secs(10))
            .unwrap_err();
        assert_eq!(key_err, 290);

        let tenant_err = limiter
            .check_tenant_rotation_cooldown_at("cus_tenant_6_10", t0 + Duration::from_secs(299))
            .unwrap_err();
        assert_eq!(tenant_err, 1);
        assert!(
            limiter
                .check_tenant_rotation_cooldown_at("cus_other_tenant", t0 + Duration::from_secs(10))
                .is_ok()
        );

        // At +300s: cooldowns have expired and `sweep_idle_at` evicts both maps cleanly!
        let t_exp = t0 + Duration::from_secs(300);
        assert!(
            limiter
                .check_key_rotation_cooldown_at("AKIANEWKEY1234567890", t_exp)
                .is_ok()
        );
        assert!(
            limiter
                .check_tenant_rotation_cooldown_at("cus_tenant_6_10", t_exp)
                .is_ok()
        );
        assert!(!limiter.has_any_active_tenant_rotation_cooldown_at(t_exp));
        limiter.sweep_idle_at(t_exp);
        {
            let g = limiter.inner.lock().unwrap();
            assert!(g.tenant_rotation_cooldowns.is_empty());
            assert!(g.rotated_key_cooldowns.is_empty());
        }

        // Also returns true when only `rotated_key_cooldowns` holds an active entry (e.g. empty tenant_id).
        limiter.record_successful_key_rotation_at("", "AKIAONLYKEY123456789", t_exp);
        assert!(limiter.has_any_active_tenant_rotation_cooldown_at(t_exp));
        assert!(
            limiter
                .check_key_rotation_cooldown_at("AKIAONLYKEY123456789", t_exp)
                .is_err()
        );
        limiter.sweep_idle_at(t_exp + Duration::from_secs(300));
        assert!(
            !limiter.has_any_active_tenant_rotation_cooldown_at(t_exp + Duration::from_secs(300))
        );

        // 3. Bounded `MAX_IP_BUCKETS` eviction keeps cooldown maps strictly capped.
        for i in 0..(MAX_IP_BUCKETS + 32) {
            limiter.record_successful_key_rotation_at(
                &format!("cus_bound_{i}"),
                &format!("AKIABOUND{i:011}"),
                t_exp + Duration::from_millis(i as u64),
            );
        }
        {
            let g = limiter.inner.lock().unwrap();
            assert_eq!(g.tenant_rotation_cooldowns.len(), MAX_IP_BUCKETS);
            assert_eq!(g.rotated_key_cooldowns.len(), MAX_IP_BUCKETS);
        }
    }

    #[tokio::test]
    async fn checkout_session_omits_customer_email_and_scrubs_all_webhook_events() {
        use axum::{Router, routing::post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let customer_calls = Arc::new(AtomicUsize::new(0));
        let cc_srv = customer_calls.clone();
        let captured_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cf_srv = captured_forms.clone();
        let seq = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/v1/customers",
                    post(move || {
                        cc_srv.fetch_add(1, Ordering::SeqCst);
                        async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }
                    }),
                )
                .route(
                    "/v1/checkout/sessions",
                    post(move |body: axum::body::Bytes| {
                        let cf = cf_srv.clone();
                        let s = seq.clone();
                        async move {
                            let body_str = String::from_utf8_lossy(&body).into_owned();
                            cf.lock().unwrap().push(body_str);
                            let idx = s.fetch_add(1, Ordering::SeqCst) + 1;
                            let sid = format!("cs_live_zero_email_test_{idx:012}");
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                            }))
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let mut test_cfg = cfg();
        test_cfg.api_base = format!("http://{addr}");
        let guard = StripeLookupGuard::new();

        // 1. Zero-email checkout never calls `POST /v1/customers`, omits both `customer` and
        //    `customer_email`, and records `sid` in `guard`.
        let (sid_en, url_en) = create_checkout_session_with_locale_tracked(
            &test_cfg,
            crate::i18n::SiteLocale::En,
            Some(&guard),
        )
        .await
        .unwrap();
        assert_eq!(customer_calls.load(Ordering::SeqCst), 0);
        assert!(url_en.starts_with("https://checkout.stripe.com/c/pay/"));
        assert!(guard.is_locally_minted(&sid_en));

        let (sid_es, _) = create_checkout_session_with_locale_tracked(
            &test_cfg,
            crate::i18n::SiteLocale::Es,
            Some(&guard),
        )
        .await
        .unwrap();
        assert_eq!(customer_calls.load(Ordering::SeqCst), 0);
        assert!(guard.is_locally_minted(&sid_es));

        let forms = captured_forms.lock().unwrap().clone();
        assert_eq!(forms.len(), 2);
        for form_body in &forms {
            assert!(
                form_body.contains("line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D=10000"),
                "inline subscription checkout must bill 10000 cents ($100): {form_body}",
            );
            let parsed: Vec<(String, String)> =
                reqwest::Url::parse(&format!("http://localhost/?{form_body}"))
                    .unwrap()
                    .query_pairs()
                    .into_owned()
                    .collect();
            assert!(!parsed.iter().any(|(k, _)| k == "customer"));
            assert!(!parsed.iter().any(|(k, _)| k == "customer_email"));
        }

        // 2. All 6 webhook/checkout normalizers unconditionally omit `"email"` and leak zero email strings.
        let evts = [
            serde_json::json!({
                "id": "evt_zero_cs",
                "type": "checkout.session.completed",
                "data": { "object": {
                    "id": "cs_live_zero_evt_1",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_zero_1",
                    "customer_details": { "email": "LEAK-ATTEMPT@EXAMPLE.COM" },
                    "metadata": { "order_type": "subscription" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_in_paid",
                "type": "invoice.paid",
                "data": { "object": {
                    "id": "in_zero_1",
                    "customer": "cus_zero_1",
                    "subscription": "sub_zero_1",
                    "billing_reason": "subscription_cycle",
                    "customer_email": "leak-attempt@example.com",
                    "subscription_details": { "metadata": { "order_type": "subscription" } },
                    "lines": { "data": [{ "quantity": 1, "metadata": { "order_type": "subscription" } }] }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_in_fail",
                "type": "invoice.payment_failed",
                "data": { "object": {
                    "id": "in_zero_fail_1",
                    "customer": "cus_zero_1",
                    "subscription": "sub_zero_1",
                    "customer_email": "leak-attempt@example.com",
                    "billing_reason": "subscription_cycle",
                    "lines": { "data": [{ "metadata": { "order_type": "subscription" } }] }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_sub_del",
                "type": "customer.subscription.deleted",
                "data": { "object": {
                    "id": "sub_zero_1",
                    "status": "canceled",
                    "customer": "cus_zero_1",
                    "customer_email": "leak-attempt@example.com",
                    "metadata": { "order_type": "subscription" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_refund",
                "type": "charge.refunded",
                "data": { "object": {
                    "id": "ch_zero_refund_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_zero_1",
                    "receipt_email": "leak-attempt@example.com",
                    "metadata": { "order_type": "subscription" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_dispute",
                "type": "charge.dispute.created",
                "data": { "object": {
                    "id": "dp_zero_1",
                    "reason": "fraudulent",
                    "metadata": { "order_type": "subscription" },
                    "charge": {
                        "id": "ch_zero_dp_1",
                        "customer": "cus_zero_1",
                        "billing_details": { "email": "should-be-scrubbed@example.com" },
                        "metadata": { "order_type": "subscription" }
                    }
                }}
            }),
        ];
        for ev in evts {
            let (_, rec) = extract_webhook_order_record_with_cfg(&ev, Some(&test_cfg))
                .unwrap()
                .expect("expected order/revocation record");
            assert!(
                rec.get("email").is_none(),
                "email key must be omitted for {}",
                ev["type"]
            );
            assert!(
                !serde_json::to_string(&rec).unwrap().contains('@'),
                "email leaked in {}",
                ev["type"]
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn eea_30_country_blocklist_checkout_billing_collection_hydration_and_refund_suppression()
    {
        use axum::Router;
        use axum::extract::Path as AxumPath;
        use axum::routing::{delete, get, post};
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        // 1. Exact 30-country EEA blocklist (`EU-27` + `IS, LI, NO`) vs non-EEA global countries (`US, GB, CH, UA, CA, AU, JP`)
        assert_eq!(EEA_EXCLUDED_COUNTRIES.len(), 30);
        let uniq: HashSet<&str> = EEA_EXCLUDED_COUNTRIES.iter().copied().collect();
        assert_eq!(uniq.len(), 30);
        for code in EEA_EXCLUDED_COUNTRIES {
            assert!(is_eea_excluded_country(code), "missing EEA code {code}");
            assert!(is_eea_excluded_country(&format!(
                " {} ",
                code.to_ascii_lowercase()
            )));
        }
        for non_eea in [
            "US", "GB", "CH", "UA", "CA", "AU", "JP", "SG", "", "USA", "12",
        ] {
            assert!(
                !is_eea_excluded_country(non_eea),
                "non-EEA code {non_eea:?} must NOT be excluded"
            );
        }

        // 2. Mock Stripe REST API verifying `billing_address_collection=required`, conditional hydration
        //    (404 safe, 500/429 fail-closed), `DELETE /v1/subscriptions/{id}`, `POST /v1/refunds`,
        //    and `POST /v1/payment_intents/{id}/cancel`.
        let checkout_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let refund_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sub_deletes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let pi_cancels: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cf_srv = checkout_forms.clone();
        let rf_srv = refund_forms.clone();
        let sd_srv = sub_deletes.clone();
        let pc_srv = pi_cancels.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_srv = tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/v1/checkout/sessions",
                    post(move |body: axum::body::Bytes| {
                        let cf = cf_srv.clone();
                        async move {
                            cf.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&body).into_owned());
                            axum::Json(serde_json::json!({
                                "id": "cs_live_eea_check_0000000001",
                                "url": "https://checkout.stripe.com/c/pay/cs_live_eea_check_0000000001"
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/payment_intents/{id}",
                    get(move |AxumPath(id): AxumPath<String>| async move {
                        match id.as_str() {
                            "pi_fr_card_1" => (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": id,
                                    "latest_charge": {
                                        "id": "ch_fr_card_1",
                                        "payment_method_details": {
                                            "type": "card",
                                            "card": { "country": "FR" }
                                        }
                                    }
                                })),
                            ),
                            "pi_gb_card_1" => (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": id,
                                    "latest_charge": {
                                        "id": "ch_gb_card_1",
                                        "payment_method_details": {
                                            "type": "card",
                                            "card": { "country": "GB" }
                                        }
                                    }
                                })),
                            ),
                            "pi_500_err" => (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({ "error": { "type": "api_error" } })),
                            ),
                            "pi_429_err" => (
                                axum::http::StatusCode::TOO_MANY_REQUESTS,
                                axum::Json(serde_json::json!({ "error": { "code": "rate_limit" } })),
                            ),
                            _ => (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({ "error": { "code": "resource_missing" } })),
                            ),
                        }
                    }),
                )
                .route(
                    "/v1/invoices/{id}",
                    get(move |AxumPath(id): AxumPath<String>| async move {
                        match id.as_str() {
                            "in_de_sepa_1" => (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": id,
                                    "payment_intent": {
                                        "id": "pi_de_sepa_1",
                                        "payment_method": {
                                            "id": "pm_de_sepa_1",
                                            "type": "sepa_debit",
                                            "sepa_debit": { "country": "DE" }
                                        }
                                    }
                                })),
                            ),
                            "in_503_err" => (
                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                axum::Json(serde_json::json!({ "error": { "type": "api_error" } })),
                            ),
                            _ => (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(serde_json::json!({ "error": { "code": "resource_missing" } })),
                            ),
                        }
                    }),
                )
                .route(
                    "/v1/subscriptions/{id}",
                    delete(move |AxumPath(id): AxumPath<String>| {
                        let sd = sd_srv.clone();
                        async move {
                            sd.lock().unwrap().push(id.clone());
                            match id.as_str() {
                                "sub_already_canceled" => (
                                    axum::http::StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": { "message": "This subscription has already been canceled." }
                                    })),
                                ),
                                "sub_503_err" => (
                                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                    axum::Json(serde_json::json!({ "error": { "type": "api_error" } })),
                                ),
                                _ => (
                                    axum::http::StatusCode::OK,
                                    axum::Json(serde_json::json!({ "id": id, "status": "canceled" })),
                                ),
                            }
                        }
                    }),
                )
                .route(
                    "/v1/refunds",
                    post(move |body: axum::body::Bytes| {
                        let rf = rf_srv.clone();
                        async move {
                            let body_str = String::from_utf8_lossy(&body).into_owned();
                            rf.lock().unwrap().push(body_str.clone());
                            if body_str.contains("pi_already_refunded") {
                                (
                                    axum::http::StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": { "code": "charge_already_refunded" }
                                    })),
                                )
                            } else if body_str.contains("pi_500_refund") {
                                (
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    axum::Json(serde_json::json!({ "error": { "type": "api_error" } })),
                                )
                            } else {
                                (
                                    axum::http::StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "re_eea_1",
                                        "charge": "ch_refund_out_1",
                                        "payment_intent": "pi_fr_card_1"
                                    })),
                                )
                            }
                        }
                    }),
                )
                .route(
                    "/v1/payment_intents/{id}/cancel",
                    post(move |AxumPath(id): AxumPath<String>| {
                        let pc = pc_srv.clone();
                        async move {
                            pc.lock().unwrap().push(id);
                            (
                                axum::http::StatusCode::BAD_REQUEST,
                                axum::Json(serde_json::json!({
                                    "error": { "code": "payment_intent_unexpected_state" }
                                })),
                            )
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let mut test_cfg = cfg();
        test_cfg.api_base = format!("http://{addr}");

        // Both subscription and topup sessions pass `billing_address_collection=required` (and NEVER `allowed_countries`)
        let _ = create_checkout_session_tracked(&test_cfg, None)
            .await
            .unwrap();
        let _ = create_topup_checkout_session_with_quantity_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            2,
            None,
            None,
        )
        .await
        .unwrap();
        {
            let forms = checkout_forms.lock().unwrap();
            assert_eq!(forms.len(), 2);
            for f in forms.iter() {
                assert!(
                    f.contains("billing_address_collection=required"),
                    "missing billing_address_collection=required: {f}"
                );
                assert!(
                    !f.contains("allowed_countries"),
                    "must NEVER pass non-existent billing_address_collection[allowed_countries]: {f}"
                );
                assert!(
                    !f.contains("+GB+") && !f.contains("+GB%2F") && !f.contains("%20GB"),
                    "Stripe inline product_data/submit copy must use binary GiB, not decimal GB: {f}"
                );
            }
            assert!(
                forms[0].contains("s3nomi+100+GiB+annual+%288.4+GiB%2Fmonth%29")
                    && forms[0].contains("8.4+GiB%2Fmo%2C+100+GiB%2Fyr"),
                "subscription inline product_data must render binary GiB: {}",
                forms[0]
            );
            assert!(
                forms[1].contains("s3nomi+10+GiB+top-up+%28AKIA1234567890ABCDEF%29")
                    && forms[1].contains(
                        "10+GiB+storage+quota+top-up+pack+for+S3+Access+Key+AKIA1234567890ABCDEF"
                    )
                    && forms[1]
                        .contains("Applies+20+GiB+directly+to+S3+Access+Key+AKIA1234567890ABCDEF"),
                "topup inline product_data and submit message must render binary GiB: {}",
                forms[1]
            );
        }

        // Non-EEA billing ("US") + EEA card ("FR") hydrated via `payment_intent` -> excluded!
        let mut us_bill_fr_card = serde_json::json!({
            "id": "cs_live_us_bill_fr_card_1",
            "mode": "payment",
            "payment_status": "paid",
            "amount_total": 1000,
            "customer_details": { "address": { "country": "US" } },
            "payment_intent": "pi_fr_card_1"
        });
        hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut us_bill_fr_card)
            .await
            .unwrap();
        let det_fr = inspect_checkout_session_eea_details(&us_bill_fr_card);
        assert!(det_fr.eea_excluded);
        assert_eq!(det_fr.charge_id.as_deref(), Some("ch_fr_card_1"));

        // Non-EEA billing ("UA") + EEA SEPA debit ("DE") hydrated via `invoice` -> excluded!
        let mut ua_bill_de_sepa = serde_json::json!({
            "id": "cs_live_ua_bill_de_sepa_1",
            "mode": "subscription",
            "payment_status": "unpaid",
            "customer_details": { "address": { "country": "UA" } },
            "invoice": "in_de_sepa_1"
        });
        hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut ua_bill_de_sepa)
            .await
            .unwrap();
        assert!(inspect_checkout_session_eea_details(&ua_bill_de_sepa).eea_excluded);

        // Non-EEA billing ("CH") + non-EEA card ("GB") -> NOT excluded!
        let mut ch_bill_gb_card = serde_json::json!({
            "id": "cs_live_ch_bill_gb_card_1",
            "mode": "payment",
            "payment_status": "paid",
            "amount_total": 1000,
            "customer_details": { "address": { "country": "CH" } },
            "payment_intent": "pi_gb_card_1"
        });
        hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut ch_bill_gb_card)
            .await
            .unwrap();
        assert!(!inspect_checkout_session_eea_details(&ch_bill_gb_card).eea_excluded);

        // EEA-only payment method types (`bancontact`, `ideal`, `eps`, `p24`, `blik`, `giropay`, `sofort`) -> excluded!
        for pm_type in [
            "bancontact",
            "ideal",
            "eps",
            "p24",
            "blik",
            "giropay",
            "sofort",
        ] {
            let ev_pm = serde_json::json!({
                "id": "cs_live_eea_pm_1",
                "customer_details": { "address": { "country": "US" } },
                "payment_intent": {
                    "id": "pi_pm_1",
                    "latest_charge": {
                        "id": "ch_pm_1",
                        "payment_method_details": { "type": pm_type }
                    }
                }
            });
            assert!(
                inspect_checkout_session_eea_details(&ev_pm).eea_excluded,
                "EEA-only payment method {pm_type} must be excluded"
            );
        }

        // Transient 500/429/503 hydration errors fail closed (`Err`)!
        for bad_pi in ["pi_500_err", "pi_429_err"] {
            let mut s_err = serde_json::json!({
                "id": "cs_live_err_1",
                "customer_details": { "address": { "country": "US" } },
                "payment_intent": bad_pi
            });
            assert!(
                hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut s_err)
                    .await
                    .is_err()
            );
        }
        let mut inv_err = serde_json::json!({
            "id": "cs_live_inv_err_1",
            "customer_details": { "address": { "country": "US" } },
            "invoice": "in_503_err"
        });
        assert!(
            hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut inv_err)
                .await
                .is_err()
        );

        // 404 on missing payment_intent fails closed so EEA checks cannot be bypassed!
        let mut missing_pi = serde_json::json!({
            "id": "cs_live_404_pi_1",
            "customer_details": { "address": { "country": "US" } },
            "payment_intent": "pi_unmounted_404"
        });
        assert!(
            hydrate_checkout_session_payment_details_for_eea(&test_cfg, &mut missing_pi)
                .await
                .is_err()
        );

        // Subscription delete idempotency + 503 failure
        cancel_stripe_subscription_for_eea(&test_cfg, "sub_eea_1")
            .await
            .unwrap();
        cancel_stripe_subscription_for_eea(&test_cfg, "sub_already_canceled")
            .await
            .unwrap();
        assert!(
            cancel_stripe_subscription_for_eea(&test_cfg, "sub_503_err")
                .await
                .is_err()
        );

        // Refund stamping `metadata[s3nomi_eea_excluded]=1`, idempotency, and 500 failure
        let rf_out = create_eea_excluded_refund(&test_cfg, Some("pi_fr_card_1"), None)
            .await
            .unwrap();
        assert_eq!(rf_out.charge_id.as_deref(), Some("ch_refund_out_1"));
        assert!(
            refund_forms
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .contains("metadata%5Bs3nomi_eea_excluded%5D=1")
        );
        create_eea_excluded_refund(&test_cfg, Some("pi_already_refunded"), None)
            .await
            .unwrap();
        assert!(
            create_eea_excluded_refund(&test_cfg, Some("pi_500_refund"), None)
                .await
                .is_err()
        );
        // Unpaid SEPA cancel failure is best-effort (never panics or errors)
        best_effort_cancel_unpaid_payment_intent(&test_cfg, "pi_sepa_locked_1").await;
        assert_eq!(pi_cancels.lock().unwrap().as_slice(), &["pi_sepa_locked_1"]);

        // 3. `extract_webhook_order_record_with_cfg` suppresses `revoke_topup` / `deactivate` when
        //    `s3nomi_eea_excluded == "1"` appears on refund, charge, subscription, invoice, or dispute metadata!
        let suppressed_events = [
            serde_json::json!({
                "id": "evt_eea_rf_topup",
                "type": "charge.refunded",
                "livemode": true,
                "data": { "object": {
                    "id": "ch_eea_rf_1",
                    "refunded": true,
                    "amount": 1000,
                    "amount_refunded": 1000,
                    "metadata": { "order_type": "topup", "access_key_id": "AKIAVICTIM1234567890" },
                    "refunds": { "data": [{ "id": "re_1", "metadata": { "s3nomi_eea_excluded": "1" } }] }
                }}
            }),
            serde_json::json!({
                "id": "evt_eea_sub_del",
                "type": "customer.subscription.deleted",
                "livemode": true,
                "data": { "object": {
                    "id": "sub_eea_del_1",
                    "status": "canceled",
                    "customer": "cus_victim_1",
                    "metadata": { "order_type": "subscription", "s3nomi_eea_excluded": "1" }
                }}
            }),
            serde_json::json!({
                "id": "evt_eea_inv_fail",
                "type": "invoice.payment_failed",
                "livemode": true,
                "data": { "object": {
                    "id": "in_eea_fail_1",
                    "customer": "cus_victim_1",
                    "billing_reason": "subscription_cycle",
                    "metadata": { "order_type": "subscription", "s3nomi_eea_excluded": "1" }
                }}
            }),
            serde_json::json!({
                "id": "evt_eea_dp_topup",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_eea_1",
                    "charge": {
                        "id": "ch_eea_dp_1",
                        "metadata": { "order_type": "topup", "access_key_id": "AKIAVICTIM1234567890" },
                        "refunds": { "data": [{ "id": "re_2", "metadata": { "s3nomi_eea_excluded": "1" } }] }
                    }
                }}
            }),
        ];
        for ev in suppressed_events {
            assert_eq!(
                extract_webhook_order_record_with_cfg(&ev, Some(&test_cfg)).unwrap(),
                None,
                "EEA-marked webhook {} must NEVER emit deactivate/revoke_topup",
                ev["type"]
            );
        }

        mock_srv.abort();
    }

    #[tokio::test]
    async fn topup_guest_isolation_secret_authenticated_and_deactivation_reason_mapping() {
        let recorded_forms: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rf_srv = recorded_forms.clone();
        let seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seq_srv = seq.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_stripe = axum::Router::new().route(
            "/v1/checkout/sessions",
            axum::routing::post(move |body: axum::body::Bytes| {
                let rf = rf_srv.clone();
                let s_cnt = seq_srv.clone();
                async move {
                    let s = String::from_utf8_lossy(&body).into_owned();
                    rf.lock().unwrap().push(s);
                    let n = s_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let sid = format!("cs_live_614_topup_{n:010}");
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "id": sid,
                            "url": format!("https://checkout.stripe.com/c/pay/{sid}")
                        })),
                    )
                }
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_stripe).await;
        });

        let mut test_cfg = cfg();
        test_cfg.api_base = format!("http://{addr}");
        test_cfg.topup_price_id = Some("price_topup_10gb".into());
        let guard = StripeLookupGuard::new();

        // 1. Secretless top-up (`secret_authenticated = false`): even if a `cus_*` was passed,
        //    customer binding is NEVER sent, `customer_creation` is omitted, and `secret_authenticated=0` is stamped!
        let (sid_guest, url_guest) = create_topup_checkout_session_with_auth_and_quantity_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            2,
            Some("cus_victim_must_not_bind"),
            false,
            Some(&guard),
        )
        .await
        .unwrap();
        assert!(sid_guest.starts_with("cs_live_614_topup_"));
        assert!(url_guest.starts_with("https://checkout.stripe.com/"));

        // 2. Secret-authenticated top-up (`secret_authenticated = true`): binds `customer=cus_auth_bound_42`
        //    without `customer_creation`, and stamps `secret_authenticated=1`!
        let (sid_auth, url_auth) = create_topup_checkout_session_with_auth_and_quantity_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            3,
            Some("cus_auth_bound_42"),
            true,
            Some(&guard),
        )
        .await
        .unwrap();
        assert!(sid_auth.starts_with("cs_live_614_topup_"));
        assert!(url_auth.starts_with("https://checkout.stripe.com/"));

        {
            let forms = recorded_forms.lock().unwrap();
            assert_eq!(forms.len(), 2);
            let f_guest = &forms[0];
            assert!(!f_guest.contains("customer="));
            assert!(!f_guest.contains("customer_creation"));
            assert!(f_guest.contains("metadata%5Bsecret_authenticated%5D=0"));
            assert!(
                f_guest.contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=0")
            );
            assert!(f_guest.contains("metadata%5Bquota_gb%5D=20"));

            let f_auth = &forms[1];
            assert!(f_auth.contains("customer=cus_auth_bound_42"));
            assert!(!f_auth.contains("customer_creation"));
            assert!(f_auth.contains("metadata%5Bsecret_authenticated%5D=1"));
            assert!(
                f_auth.contains("payment_intent_data%5Bmetadata%5D%5Bsecret_authenticated%5D=1")
            );
            assert!(f_auth.contains("metadata%5Bquota_gb%5D=30"));
        }

        // 3. Normalized top-up records preserve `"secret_authenticated": bool` across both
        //    `normalize_checkout_session_record` and `extract_webhook_order_record_with_cfg`.
        for (raw_flag, expected_bool) in [(Some("0"), false), (Some("1"), true), (None, false)] {
            let mut meta = serde_json::json!({
                "order_type": "topup",
                "access_key_id": "AKIA1234567890ABCDEF",
                "quota_gb": "20",
                "price_id": "price_topup_10gb",
            });
            if let Some(f) = raw_flag {
                meta["secret_authenticated"] = serde_json::json!(f);
            }
            let session_obj = serde_json::json!({
                "id": "cs_live_topup_norm_614_0001",
                "mode": "payment",
                "payment_status": "paid",
                "success_url": "https://s3nomi.net/welcome?session_id={CHECKOUT_SESSION_ID}",
                "metadata": meta,
            });
            let norm = normalize_checkout_session_record(&session_obj).unwrap();
            assert_eq!(norm["order_type"], "topup");
            assert_eq!(norm["secret_authenticated"], expected_bool);

            let wh_ev = serde_json::json!({
                "id": "evt_topup_norm_614",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": { "object": session_obj }
            });
            let (_, wh_rec) = extract_webhook_order_record_with_cfg(&wh_ev, Some(&test_cfg))
                .unwrap()
                .unwrap();
            assert_eq!(wh_rec["order_type"], "topup");
            assert_eq!(wh_rec["secret_authenticated"], expected_bool);
        }

        // 4. All 4 `"deactivate"` webhook causes map 1:1 to `PaymentRevoked` vs `LapsedNaturalExpiry`,
        //    while top-up disputes & refunds strictly emit `"revoke_topup"` (NEVER `"deactivate"`).
        let cases = [
            (
                serde_json::json!({
                    "id": "evt_614_dp_sub",
                    "type": "charge.dispute.created",
                    "livemode": true,
                    "data": { "object": {
                        "id": "dp_614_1",
                        "charge": {
                            "id": "ch_614_1",
                            "customer": "cus_614_1",
                            "invoice": {
                                "id": "in_614_1",
                                "subscription": "sub_614_1",
                                "subscription_details": { "metadata": { "order_type": "subscription" } }
                            }
                        }
                    }}
                }),
                "deactivate",
                "dispute_created",
                Some("PaymentRevoked"),
            ),
            (
                serde_json::json!({
                    "id": "evt_614_ref_sub",
                    "type": "charge.refunded",
                    "livemode": true,
                    "data": { "object": {
                        "id": "ch_614_2",
                        "amount": 10000,
                        "amount_refunded": 10000,
                        "refunded": true,
                        "customer": "cus_614_2",
                        "invoice": "in_614_2"
                    }}
                }),
                "deactivate",
                "charge_refunded",
                Some("PaymentRevoked"),
            ),
            (
                serde_json::json!({
                    "id": "evt_614_sub_del",
                    "type": "customer.subscription.deleted",
                    "livemode": true,
                    "data": { "object": {
                        "id": "sub_614_3",
                        "status": "canceled",
                        "customer": "cus_614_3",
                        "metadata": { "order_type": "subscription" }
                    }}
                }),
                "deactivate",
                "subscription_deleted",
                Some("LapsedNaturalExpiry"),
            ),
            (
                serde_json::json!({
                    "id": "evt_614_inv_fail",
                    "type": "invoice.payment_failed",
                    "livemode": true,
                    "data": { "object": {
                        "id": "in_614_4",
                        "status": "open",
                        "paid": false,
                        "billing_reason": "subscription_cycle",
                        "customer": "cus_614_4",
                        "subscription": "sub_614_4"
                    }}
                }),
                "deactivate",
                "invoice_payment_failed",
                Some("LapsedNaturalExpiry"),
            ),
            (
                serde_json::json!({
                    "id": "evt_614_dp_topup",
                    "type": "charge.dispute.created",
                    "livemode": true,
                    "data": { "object": {
                        "id": "dp_614_topup",
                        "charge": {
                            "id": "ch_614_topup",
                            "metadata": {
                                "order_type": "topup",
                                "access_key_id": "AKIA1234567890ABCDEF",
                                "quota_gb": "20",
                                "price_id": "price_topup_10gb",
                                "secret_authenticated": "0"
                            }
                        }
                    }}
                }),
                "revoke_topup",
                "dispute_created",
                None,
            ),
            (
                serde_json::json!({
                    "id": "evt_614_ref_topup",
                    "type": "charge.refunded",
                    "livemode": true,
                    "data": { "object": {
                        "id": "ch_614_ref_topup",
                        "amount": 2000,
                        "amount_refunded": 2000,
                        "refunded": true,
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIA1234567890ABCDEF",
                            "quota_gb": "20",
                            "price_id": "price_topup_10gb",
                            "secret_authenticated": "0"
                        }
                    }}
                }),
                "revoke_topup",
                "charge_refunded",
                None,
            ),
        ];

        for (ev, exp_ot, exp_reason, exp_deact_reason) in cases {
            let (_, rec) = extract_webhook_order_record_with_cfg(&ev, Some(&test_cfg))
                .unwrap()
                .unwrap();
            assert_eq!(rec["order_type"], exp_ot);
            assert_eq!(rec["reason"], exp_reason);
            match exp_deact_reason {
                Some(dr) => assert_eq!(rec["deactivation_reason"], dr),
                None => assert!(rec["deactivation_reason"].is_null()),
            }
        }

        srv.abort();
    }

    #[test]
    fn pairing_relay_rate_limiters_enforce_per_endpoint_caps_ipv6_64_and_sweep() {
        let t0 = Instant::now();
        let t_pre = t0 + Duration::from_secs(3595);
        let limiter = EndpointRateLimiter::with_limits_at(EndpointRateLimits::default(), t0);

        // /64 IPv6 normalization shares bucket across ::1..::ffff for init (5/min), lookup (10/min),
        // seal (5/min), consume (30/min)
        for i in 0..5 {
            assert!(
                limiter
                    .check_pair_init_at(format!("2001:db8:cafe:1::{i:x}").as_str(), t_pre)
                    .is_ok()
            );
        }
        assert!(
            limiter
                .check_pair_init_at("2001:db8:cafe:1::999", t_pre)
                .is_err()
        );
        // Independent /64 subnet gets full fresh burst
        assert!(
            limiter
                .check_pair_init_at("2001:db8:cafe:2::1", t_pre)
                .is_ok()
        );

        for _ in 0..10 {
            assert!(limiter.check_pair_lookup_at("203.0.113.50", t_pre).is_ok());
        }
        assert!(limiter.check_pair_lookup_at("203.0.113.50", t_pre).is_err());

        for _ in 0..5 {
            assert!(limiter.check_pair_seal_at("203.0.113.50", t_pre).is_ok());
        }
        assert!(limiter.check_pair_seal_at("203.0.113.50", t_pre).is_err());

        for _ in 0..90 {
            assert!(limiter.check_pair_consume_at("203.0.113.50", t_pre).is_ok());
        }
        assert!(
            limiter
                .check_pair_consume_at("203.0.113.50", t_pre)
                .is_err()
        );

        // Key rotation at t0 + 3600s carries over exhausted pairing deficits during 5m overlap
        let t_rot = t0 + EPHEMERAL_IP_KEY_ROTATION_INTERVAL;
        assert!(
            limiter
                .check_pair_init_at("2001:db8:cafe:1::1", t_rot)
                .is_err()
        );
        limiter.sweep_idle_at(t_rot + IP_BUCKET_IDLE_TTL + Duration::from_secs(1));
        let g = limiter.inner.lock().unwrap();
        assert!(g.pair_init_ip_buckets.is_empty());
        assert!(g.pair_lookup_ip_buckets.is_empty());
        assert!(g.pair_seal_ip_buckets.is_empty());
        assert!(g.pair_consume_ip_buckets.is_empty());
    }

    #[test]
    fn discards_customer_emails_across_all_checkout_and_webhook_normalizers() {
        let mut live_cfg = cfg();
        live_cfg.price_id = Some("price_annual_live".into());
        live_cfg.topup_price_id = Some("price_topup_live".into());

        // 1. Subscription checkout session normalizations unconditionally omit `"email"`
        //    and leak zero email strings even if upstream payloads include unexpected email fields.
        for (tag, cs_email) in [
            ("sub_a", "buyer-a@example.com"),
            ("sub_b", "buyer-b@example.org"),
        ] {
            let meta = serde_json::json!({
                "order_type": "subscription",
                "price_id": "price_annual_live",
                "email": "meta-email@example.com",
            });
            let session_obj = serde_json::json!({
                "id": format!("cs_live_{tag}_0123456789abcdef"),
                "object": "checkout.session",
                "livemode": true,
                "mode": "subscription",
                "payment_status": "paid",
                "customer": format!("cus_{tag}"),
                "subscription": format!("sub_{tag}"),
                "customer_email": cs_email,
                "customer_details": { "email": "details-buyer@example.com" },
                "metadata": meta,
            });
            let norm = normalize_checkout_session_order_record_with_cfg(
                &format!("evt_norm_{tag}"),
                &session_obj,
                None,
                Some(&live_cfg),
            )
            .unwrap();
            assert!(
                norm.get("email").is_none(),
                "expected omitted email key for {tag}"
            );
            let serialized = serde_json::to_string(&norm).unwrap();
            assert!(
                !serialized.contains('@'),
                "email leaked in {tag}: {serialized}"
            );
        }

        // Top-up checkout sessions also unconditionally omit `"email"`.
        for tag in ["topup_a", "topup_b"] {
            let meta = serde_json::json!({
                "order_type": "topup",
                "access_key_id": "AKIA1234567890ABCDEF",
                "quota_gb": "10",
                "price_id": "price_topup_live",
                "email": "topup-meta@example.com",
            });
            let topup_session = serde_json::json!({
                "id": format!("cs_live_{tag}_0123456789abcdef"),
                "object": "checkout.session",
                "livemode": true,
                "mode": "payment",
                "payment_status": "paid",
                "customer": format!("cus_{tag}"),
                "customer_email": "topup-buyer@example.com",
                "customer_details": { "email": "topup-details@example.com" },
                "metadata": meta,
            });
            let norm = normalize_checkout_session_record(&topup_session).unwrap();
            assert!(
                norm.get("email").is_none(),
                "expected omitted email key for {tag}"
            );
            let serialized = serde_json::to_string(&norm).unwrap();
            assert!(
                !serialized.contains('@'),
                "email leaked in {tag}: {serialized}"
            );
        }

        // 2. All 6 Stripe webhook event families unconditionally omit `"email"` and never retain
        //    `customer_details.email`, `customer_email`, `billing_details.email`, `receipt_email`, or `metadata.email`.
        let webhook_events = [
            serde_json::json!({
                "id": "evt_zero_email_cs_comp",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_zero_comp_12345678901234",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_ze_1",
                    "subscription": "sub_ze_1",
                    "customer_email": "comp-top@example.com",
                    "customer_details": { "email": "comp-details@example.com" },
                    "metadata": { "order_type": "subscription", "price_id": "price_annual_live", "email": "comp-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_cs_async",
                "type": "checkout.session.async_payment_succeeded",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_zero_async_1234567890123",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_ze_2",
                    "subscription": "sub_ze_2",
                    "customer_email": "async-top@example.com",
                    "customer_details": { "email": "async-details@example.com" },
                    "metadata": { "order_type": "subscription", "price_id": "price_annual_live", "email": "async-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_inv_paid",
                "type": "invoice.paid",
                "livemode": true,
                "data": { "object": {
                    "id": "in_ze_paid_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_ze_3",
                    "subscription": "sub_ze_3",
                    "customer_email": "inv-paid@example.com",
                    "customer_details": { "email": "inv-paid-details@example.com" },
                    "metadata": { "order_type": "subscription", "email": "inv-paid-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_inv_succ",
                "type": "invoice.payment_succeeded",
                "livemode": true,
                "data": { "object": {
                    "id": "in_ze_succ_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_ze_4",
                    "subscription": "sub_ze_4",
                    "customer_email": "inv-succ@example.com",
                    "customer_details": { "email": "inv-succ-details@example.com" },
                    "metadata": { "order_type": "subscription", "email": "inv-succ-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_inv_fail",
                "type": "invoice.payment_failed",
                "livemode": true,
                "data": { "object": {
                    "id": "in_ze_fail_1",
                    "status": "open",
                    "paid": false,
                    "billing_reason": "subscription_cycle",
                    "customer": "cus_ze_5",
                    "subscription": "sub_ze_5",
                    "customer_email": "inv-fail@example.com",
                    "customer_details": { "email": "inv-fail-details@example.com" },
                    "metadata": { "order_type": "subscription", "email": "inv-fail-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_dp_sub",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_ze_sub_1",
                    "email": "dp-obj@example.com",
                    "customer_email": "dp-cust@example.com",
                    "metadata": { "order_type": "subscription", "email": "dp-meta@example.com" },
                    "charge": {
                        "id": "ch_ze_dp_1",
                        "customer": "cus_ze_6",
                        "receipt_email": "dp-receipt@example.com",
                        "billing_details": { "email": "dp-billing@example.com" },
                        "invoice": {
                            "id": "in_ze_dp_1",
                            "customer_email": "dp-inv@example.com",
                            "subscription": "sub_ze_6"
                        }
                    }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_dp_topup",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_ze_topup_1",
                    "charge": {
                        "id": "ch_ze_dp_topup_1",
                        "receipt_email": "dp-topup-receipt@example.com",
                        "billing_details": { "email": "dp-topup-billing@example.com" },
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIA1234567890ABCDEF",
                            "quota_gb": "10",
                            "price_id": "price_topup_live",
                            "email": "dp-topup-meta@example.com"
                        }
                    }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_ref_sub",
                "type": "charge.refunded",
                "livemode": true,
                "data": { "object": {
                    "id": "ch_ze_ref_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_ze_7",
                    "invoice": "in_ze_ref_1",
                    "receipt_email": "ref-receipt@example.com",
                    "billing_details": { "email": "ref-billing@example.com" },
                    "metadata": { "order_type": "subscription", "email": "ref-meta@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_ref_topup",
                "type": "charge.refunded",
                "livemode": true,
                "data": { "object": {
                    "id": "ch_ze_ref_topup_1",
                    "refunded": true,
                    "amount": 1000,
                    "amount_refunded": 1000,
                    "receipt_email": "ref-topup-receipt@example.com",
                    "billing_details": { "email": "ref-topup-billing@example.com" },
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "quota_gb": "10",
                        "price_id": "price_topup_live",
                        "email": "ref-topup-meta@example.com"
                    }
                }}
            }),
            serde_json::json!({
                "id": "evt_zero_email_sub_del",
                "type": "customer.subscription.deleted",
                "livemode": true,
                "data": { "object": {
                    "id": "sub_ze_8",
                    "status": "canceled",
                    "customer": "cus_ze_8",
                    "customer_email": "sub-del@example.com",
                    "metadata": { "order_type": "subscription", "email": "sub-del-meta@example.com" }
                }}
            }),
        ];

        for ev in webhook_events {
            let (_, rec) = extract_webhook_order_record_with_cfg(&ev, Some(&live_cfg))
                .expect("valid webhook with non-email identifier")
                .expect("expected normalized order/revocation record");
            assert!(
                rec.get("email").is_none(),
                "email key must be omitted for {} ({})",
                ev["type"],
                ev["id"]
            );
            let serialized = serde_json::to_string(&rec).unwrap();
            assert!(
                !serialized.contains('@'),
                "serialized record for {} ({}) leaked email PII: {serialized}",
                ev["type"],
                ev["id"]
            );
        }
    }

    #[test]
    fn rejects_webhook_records_lacking_non_email_tenant_or_payment_identifiers() {
        let mut live_cfg = cfg();
        live_cfg.price_id = Some("price_annual_live".into());
        live_cfg.topup_price_id = Some("price_topup_live".into());

        let invalid_email_only_events = [
            // Checkout session without valid `cs_...` `session_id`
            serde_json::json!({
                "id": "evt_bad_cs_no_id",
                "type": "checkout.session.completed",
                "livemode": true,
                "data": { "object": {
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer_email": "cs@example.com",
                    "customer_details": { "email": "cs2@example.com" },
                    "metadata": { "order_type": "subscription", "email": "cs3@example.com" }
                }}
            }),
            // Top-up checkout session without `access_key_id`
            serde_json::json!({
                "id": "evt_bad_cs_topup_no_ak",
                "type": "checkout.session.async_payment_succeeded",
                "livemode": true,
                "data": { "object": {
                    "id": "cs_live_no_ak_1234567890123456",
                    "mode": "payment",
                    "payment_status": "paid",
                    "customer_email": "topup@example.com",
                    "customer_details": { "email": "topup2@example.com" },
                    "metadata": { "order_type": "topup", "price_id": "price_topup_live", "email": "topup3@example.com" }
                }}
            }),
            // Renewal invoices with email-only customer identification
            serde_json::json!({
                "id": "evt_bad_inv_paid_email_only",
                "type": "invoice.paid",
                "livemode": true,
                "data": { "object": {
                    "id": "in_email_only_1",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "subscription": "sub_email_only_1",
                    "customer_email": "renew@example.com",
                    "customer_details": { "email": "renew2@example.com" },
                    "metadata": { "order_type": "subscription", "email": "renew3@example.com" }
                }}
            }),
            serde_json::json!({
                "id": "evt_bad_inv_succ_email_only",
                "type": "invoice.payment_succeeded",
                "livemode": true,
                "data": { "object": {
                    "id": "in_email_only_2",
                    "status": "paid",
                    "paid": true,
                    "billing_reason": "subscription_cycle",
                    "subscription": "sub_email_only_2",
                    "customer": "spoofed@example.com",
                    "customer_email": "renew-succ@example.com"
                }}
            }),
            // Renewal failure invoice with email-only customer identification
            serde_json::json!({
                "id": "evt_bad_inv_fail_email_only",
                "type": "invoice.payment_failed",
                "livemode": true,
                "data": { "object": {
                    "id": "in_fail_email_only_1",
                    "status": "open",
                    "paid": false,
                    "billing_reason": "subscription_cycle",
                    "subscription": "sub_fail_email_only_1",
                    "customer_email": "fail@example.com",
                    "customer_details": { "email": "fail2@example.com" },
                    "metadata": { "order_type": "subscription", "email": "fail3@example.com" }
                }}
            }),
            // Subscription dispute with email-only identification
            serde_json::json!({
                "id": "evt_bad_dp_sub_email_only",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_email_only_1",
                    "email": "dp1@example.com",
                    "customer_email": "dp2@example.com",
                    "metadata": { "order_type": "subscription", "email": "dp3@example.com" },
                    "charge": {
                        "id": "ch_dp_email_only_1",
                        "receipt_email": "dp4@example.com",
                        "billing_details": { "email": "dp5@example.com" },
                        "invoice": {
                            "id": "in_dp_email_only_1",
                            "customer_email": "dp6@example.com",
                            "subscription": "sub_dp_email_only_1"
                        }
                    }
                }}
            }),
            // Top-up dispute with email-only identification
            serde_json::json!({
                "id": "evt_bad_dp_topup_email_only",
                "type": "charge.dispute.created",
                "livemode": true,
                "data": { "object": {
                    "id": "dp_topup_email_only_1",
                    "charge": {
                        "id": "ch_dp_topup_email_only_1",
                        "receipt_email": "dp-top@example.com",
                        "billing_details": { "email": "dp-top2@example.com" },
                        "metadata": { "order_type": "topup", "price_id": "price_topup_live", "email": "dp-top3@example.com" }
                    }
                }}
            }),
            // Subscription refund with email-only identification
            serde_json::json!({
                "id": "evt_bad_ref_sub_email_only",
                "type": "charge.refunded",
                "livemode": true,
                "data": { "object": {
                    "id": "ch_ref_email_only_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "invoice": "in_ref_email_only_1",
                    "receipt_email": "ref1@example.com",
                    "billing_details": { "email": "ref2@example.com" },
                    "metadata": { "order_type": "subscription", "email": "ref3@example.com" }
                }}
            }),
            // Top-up refund with email-only identification
            serde_json::json!({
                "id": "evt_bad_ref_topup_email_only",
                "type": "charge.refunded",
                "livemode": true,
                "data": { "object": {
                    "id": "ch_ref_topup_email_only_1",
                    "refunded": true,
                    "amount": 1000,
                    "amount_refunded": 1000,
                    "receipt_email": "ref-top1@example.com",
                    "billing_details": { "email": "ref-top2@example.com" },
                    "metadata": { "order_type": "topup", "price_id": "price_topup_live", "email": "ref-top3@example.com" }
                }}
            }),
            // Subscription deletion with email-only identification
            serde_json::json!({
                "id": "evt_bad_sub_del_email_only",
                "type": "customer.subscription.deleted",
                "livemode": true,
                "data": { "object": {
                    "id": "sub_del_email_only_1",
                    "status": "canceled",
                    "customer_email": "subdel1@example.com",
                    "metadata": { "order_type": "subscription", "email": "subdel2@example.com" }
                }}
            }),
        ];

        for ev in invalid_email_only_events {
            assert!(
                extract_webhook_order_record_with_cfg(&ev, Some(&live_cfg)).is_err(),
                "email-only webhook {} ({}) must be rejected",
                ev["type"],
                ev["id"]
            );
        }

        // Non-email fallback identifiers (`access_key_id` on invoices/deletions and `target_session_id`
        // `cs_...` on revocations) succeed with `"email"` omitted.
        let ak_renewal = serde_json::json!({
            "id": "evt_ak_renewal",
            "type": "invoice.paid",
            "livemode": true,
            "data": { "object": {
                "id": "in_ak_renew_1",
                "status": "paid",
                "paid": true,
                "billing_reason": "subscription_cycle",
                "subscription": "sub_ak_renew_1",
                "customer_email": "ignored@example.com",
                "metadata": { "order_type": "subscription", "access_key_id": "akia1234567890abcdef" }
            }}
        });
        let (_, ak_rec) = extract_webhook_order_record_with_cfg(&ak_renewal, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(ak_rec["access_key_id"], "AKIA1234567890ABCDEF");
        assert!(ak_rec.get("email").is_none());

        let tsid_dispute = serde_json::json!({
            "id": "evt_tsid_dispute",
            "type": "charge.dispute.created",
            "livemode": true,
            "data": { "object": {
                "id": "dp_tsid_1",
                "charge": {
                    "id": "ch_tsid_1",
                    "billing_details": { "email": "ignored@example.com" },
                    "metadata": { "order_type": "subscription", "session_id": "cs_live_target_session_0123456789" }
                }
            }}
        });
        let (_, tsid_rec) = extract_webhook_order_record_with_cfg(&tsid_dispute, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(
            tsid_rec["target_session_id"],
            "cs_live_target_session_0123456789"
        );
        assert!(tsid_rec.get("email").is_none());
    }

    #[test]
    fn beta_checkout_gate_loads_env_and_file_verifies_codes_in_constant_time_and_fails_closed() {
        // 1. General-availability default & unset env: unpaused, no invite code required, accepts empty/any.
        let ga = BetaCheckoutGate::default();
        assert!(!ga.is_paused());
        assert!(!ga.is_invite_required());
        assert!(ga.config_error().is_none());
        assert!(ga.validate().is_ok());
        assert!(ga.verify_invite_code(""));
        assert!(ga.verify_invite_code("anything"));

        let unset = BetaCheckoutGate::from_env_with(|_| Ok(None));
        assert!(!unset.is_paused());
        assert!(!unset.is_invite_required());
        assert!(unset.validate().is_ok());
        assert!(unset.verify_invite_code(""));

        let paused_only = BetaCheckoutGate::with_paused(true);
        assert!(paused_only.is_paused());
        assert!(!paused_only.is_invite_required());
        assert!(paused_only.validate().is_ok());
        assert!(paused_only.verify_invite_code(""));
        assert!(!BetaCheckoutGate::with_paused(false).is_paused());

        // 2. `S3NOMI_CHECKOUT_PAUSED` truthy/falsy/malformed/non-UTF-8 handling.
        for val in ["true", "TRUE", " 1 ", "1"] {
            let g = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_CHECKOUT_PAUSED" => Ok(Some(Zeroizing::new(val.into()))),
                _ => Ok(None),
            });
            assert!(g.is_paused(), "expected paused=true for {val:?}");
            assert!(!g.is_invite_required());
            assert!(g.validate().is_ok());
        }
        for val in ["false", "False", "0", "", "   "] {
            let g = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_CHECKOUT_PAUSED" => Ok(Some(Zeroizing::new(val.into()))),
                _ => Ok(None),
            });
            assert!(!g.is_paused(), "expected paused=false for {val:?}");
            assert!(g.validate().is_ok());
        }
        for bad_res in [
            Ok(Some(Zeroizing::new("maybe".into()))),
            Err("non-utf8".into()),
        ] {
            let g = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_CHECKOUT_PAUSED" => bad_res.clone(),
                "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new("VALID-INVITE".into()))),
                _ => Ok(None),
            });
            assert!(g.is_paused(), "malformed paused flag must fail closed");
            assert!(g.config_error().is_some());
            assert!(g.validate().is_err());
            assert!(
                !g.verify_invite_code("VALID-INVITE"),
                "config_error must fail closed during invite verification"
            );
        }

        // 3. Single and comma-separated `S3NOMI_ALPHA_INVITE_CODE`, exact-empty `""` GA fallback,
        //    fail-closed whitespace/comma-only rejection, and rejection of empty/wrong/prefix/oversized/control-character candidates.
        let exact_empty_env = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(String::new()))),
            "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(String::new()))),
            _ => Ok(None),
        });
        assert!(!exact_empty_env.is_invite_required());
        assert!(exact_empty_env.validate().is_ok());
        assert!(exact_empty_env.verify_invite_code("anything"));

        for bad_blank_csv in ["  , , \n ", "   ", ","] {
            let empty_csv = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(bad_blank_csv.into()))),
                _ => Ok(None),
            });
            assert!(
                empty_csv.is_invite_required(),
                "whitespace/comma-only S3NOMI_ALPHA_INVITE_CODE={bad_blank_csv:?} must fail closed"
            );
            assert!(empty_csv.config_error().is_some());
            assert!(empty_csv.validate().is_err());
            assert!(!empty_csv.verify_invite_code("anything"));
            assert!(!empty_csv.verify_invite_code(""));
        }

        let multi = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(
                "  BETA-ALPHA-01 , BETA-OMEGA-99 , , BETA-GAMMA-42\n".into(),
            ))),
            _ => Ok(None),
        });
        assert!(!multi.is_paused());
        assert!(multi.is_invite_required());
        assert!(multi.validate().is_ok());
        assert!(multi.verify_invite_code("BETA-ALPHA-01"));
        assert!(multi.verify_invite_code("  BETA-OMEGA-99\n"));
        assert!(multi.verify_invite_code("BETA-GAMMA-42"));
        assert!(!multi.verify_invite_code(""));
        assert!(!multi.verify_invite_code("   "));
        assert!(!multi.verify_invite_code("BETA-ALPHA-0"));
        assert!(!multi.verify_invite_code("BETA-ALPHA-01-EXTRA"));
        assert!(!multi.verify_invite_code("BETA-ALPHA-\x0001"));
        assert!(!multi.verify_invite_code(&"X".repeat(257)));
        let dbg = format!("{multi:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("BETA-ALPHA-01"));
        assert!(!dbg.contains("BETA-OMEGA-99"));

        let csv_ctor = BetaCheckoutGate::from_codes_csv(true, "INVITE-ONE, INVITE-TWO").unwrap();
        assert!(csv_ctor.is_paused());
        assert!(csv_ctor.is_invite_required());
        assert!(csv_ctor.verify_invite_code("INVITE-ONE"));
        assert!(csv_ctor.verify_invite_code("INVITE-TWO"));
        assert!(!csv_ctor.verify_invite_code("INVITE-THREE"));
        assert!(BetaCheckoutGate::from_codes_csv(false, "BAD\x00CODE").is_err());
        assert!(BetaCheckoutGate::from_codes_csv(false, &"A".repeat(257)).is_err());

        for bad_env_code in [
            Ok(Some(Zeroizing::new("GOOD,BAD\x07CODE".into()))),
            Ok(Some(Zeroizing::new("BAD\nCODE".into()))),
            Ok(Some(Zeroizing::new("Z".repeat(257)))),
            Err("non-utf8".into()),
        ] {
            let g = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_ALPHA_INVITE_CODE" => bad_env_code.clone(),
                _ => Ok(None),
            });
            assert!(g.is_invite_required());
            assert!(g.config_error().is_some());
            assert!(g.validate().is_err());
            assert!(!g.verify_invite_code("GOOD"));
            assert!(!g.verify_invite_code(""));
        }

        // 4. `S3NOMI_ALPHA_INVITE_CODE_FILE` file-only loading + trailing newline trimming + real file/symlink errors.
        let dir =
            std::env::temp_dir().join(format!("s3nomi_beta_invite_file_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let code_file = dir.join("beta_invite_code.key");
        std::fs::write(&code_file, "FILE-SECRET-1, FILE-SECRET-2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&code_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let from_file = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(format!(
                " {} ",
                code_file.to_string_lossy()
            )))),
            _ => Ok(None),
        });
        assert!(from_file.is_invite_required());
        assert!(from_file.validate().is_ok());
        assert!(from_file.verify_invite_code("FILE-SECRET-1"));
        assert!(from_file.verify_invite_code("FILE-SECRET-2"));
        assert!(!from_file.verify_invite_code("ENV-FALLBACK-IGNORED"));
        let file_dbg = format!("{from_file:?}");
        assert!(file_dbg.contains("[REDACTED]"));
        assert!(!file_dbg.contains("FILE-SECRET-1"));

        // Empty (0-byte or whitespace/comma-only) `S3NOMI_ALPHA_INVITE_CODE_FILE` or whitespace-only file path must fail closed!
        let ws_path_gate = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new("   ".into()))),
            "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new("ENV-FALLBACK-IGNORED".into()))),
            _ => Ok(None),
        });
        assert!(ws_path_gate.is_invite_required());
        assert!(ws_path_gate.validate().is_err());
        assert!(!ws_path_gate.verify_invite_code("ENV-FALLBACK-IGNORED"));

        for empty_contents in ["", " , \n"] {
            let empty_file = dir.join("empty.key");
            std::fs::write(&empty_file, empty_contents).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&empty_file, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let empty_from_file = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(
                    empty_file.to_string_lossy().into_owned(),
                ))),
                "S3NOMI_ALPHA_INVITE_CODE" => {
                    Ok(Some(Zeroizing::new("ENV-FALLBACK-IGNORED".into())))
                }
                _ => Ok(None),
            });
            assert!(empty_from_file.is_invite_required());
            assert!(empty_from_file.config_error().is_some());
            assert!(empty_from_file.validate().is_err());
            assert!(!empty_from_file.verify_invite_code("anything"));
            assert!(!empty_from_file.verify_invite_code("ENV-FALLBACK-IGNORED"));
        }

        // Missing file, oversized file, non-UTF-8 file, directory, and symlinked file all fail closed.
        let missing_file = dir.join("does_not_exist.key");
        let missing_gate = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(
                missing_file.to_string_lossy().into_owned(),
            ))),
            "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new("ENV-FALLBACK-IGNORED".into()))),
            _ => Ok(None),
        });
        assert!(missing_gate.is_invite_required());
        assert!(missing_gate.config_error().is_some());
        assert!(missing_gate.validate().is_err());
        assert!(!missing_gate.verify_invite_code("ENV-FALLBACK-IGNORED"));

        let bad_utf8_file = dir.join("bad_utf8.key");
        std::fs::write(&bad_utf8_file, b"\xff\xfe\xfd\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bad_utf8_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let bad_utf8_gate = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(
                bad_utf8_file.to_string_lossy().into_owned(),
            ))),
            _ => Ok(None),
        });
        assert!(bad_utf8_gate.is_invite_required());
        assert!(bad_utf8_gate.validate().is_err());
        assert!(!bad_utf8_gate.verify_invite_code(""));

        let too_big_file = dir.join("too_big.key");
        std::fs::write(&too_big_file, vec![b'A'; 4097]).unwrap();
        let too_big_gate = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(
                too_big_file.to_string_lossy().into_owned(),
            ))),
            _ => Ok(None),
        });
        assert!(too_big_gate.is_invite_required());
        assert!(too_big_gate.validate().is_err());

        let dir_gate = BetaCheckoutGate::from_env_with(|k| match k {
            "S3NOMI_ALPHA_INVITE_CODE_FILE" => {
                Ok(Some(Zeroizing::new(dir.to_string_lossy().into_owned())))
            }
            _ => Ok(None),
        });
        assert!(dir_gate.is_invite_required());
        assert!(dir_gate.validate().is_err());

        #[cfg(unix)]
        {
            let sym_file = dir.join("sym.key");
            std::os::unix::fs::symlink(&code_file, &sym_file).unwrap();
            let sym_gate = BetaCheckoutGate::from_env_with(|k| match k {
                "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(
                    sym_file.to_string_lossy().into_owned(),
                ))),
                "S3NOMI_ALPHA_INVITE_CODE" => {
                    Ok(Some(Zeroizing::new("ENV-FALLBACK-IGNORED".into())))
                }
                _ => Ok(None),
            });
            assert!(sym_gate.is_invite_required());
            assert!(sym_gate.config_error().is_some());
            assert!(sym_gate.validate().is_err());
            assert!(!sym_gate.verify_invite_code("FILE-SECRET-1"));
            assert!(!sym_gate.verify_invite_code("ENV-FALLBACK-IGNORED"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn beta_checkout_gate_enforces_conflict_detection_and_file_validation() {
        let code_env = "BETA-MATCH-ALPHA, BETA-MATCH-BETA";
        let code_other = "BETA-CONFLICT-SECRET";

        // Matching env + _FILE succeeds after trimming.
        let matching = BetaCheckoutGate::from_env_and_file_with(
            |k| match k {
                "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(format!("  {code_env}  ")))),
                "S3NOMI_ALPHA_INVITE_CODE_FILE" => {
                    Ok(Some(Zeroizing::new("/fake/invite.key".into())))
                }
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(format!("{code_env}\r\n").into_bytes())),
        );
        assert!(matching.is_invite_required());
        assert!(matching.config_error().is_none());
        assert!(matching.validate().is_ok());
        assert!(matching.verify_invite_code("BETA-MATCH-ALPHA"));
        assert!(matching.verify_invite_code("BETA-MATCH-BETA"));

        // Conflicting env + _FILE fails closed naming both vars without leaking either code.
        let conflict = BetaCheckoutGate::from_env_and_file_with(
            |k| match k {
                "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(code_env.into()))),
                "S3NOMI_ALPHA_INVITE_CODE_FILE" => {
                    Ok(Some(Zeroizing::new("/fake/invite.key".into())))
                }
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(format!("{code_other}\n").into_bytes())),
        );
        assert!(conflict.is_invite_required());
        assert!(!conflict.verify_invite_code("BETA-MATCH-ALPHA"));
        assert!(!conflict.verify_invite_code(code_other));
        let err = conflict.config_error().expect("expected conflict error");
        assert!(err.contains("S3NOMI_ALPHA_INVITE_CODE"));
        assert!(err.contains("S3NOMI_ALPHA_INVITE_CODE_FILE"));
        assert!(!err.contains("BETA-MATCH-ALPHA"));
        assert!(!err.contains(code_other));

        // Whitespace-only env var set alongside a valid _FILE fails closed rather than silently ignoring the invalid env var.
        let ws_env_with_file = BetaCheckoutGate::from_env_and_file_with(
            |k| match k {
                "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new("   ".into()))),
                "S3NOMI_ALPHA_INVITE_CODE_FILE" => {
                    Ok(Some(Zeroizing::new("/fake/invite.key".into())))
                }
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(format!("{code_env}\n").into_bytes())),
        );
        assert!(ws_env_with_file.is_invite_required());
        assert!(!ws_env_with_file.verify_invite_code("BETA-MATCH-ALPHA"));
        assert!(
            ws_env_with_file
                .config_error()
                .is_some_and(|e| e.contains("S3NOMI_ALPHA_INVITE_CODE"))
        );

        // Whitespace-only and control-character _FILE paths fail closed.
        for bad_path in ["   ", "\t\n", "/fake/bad\ninvite.key", "/fake/bad\x00.key"] {
            let gate = BetaCheckoutGate::from_env_and_file_with(
                |k| match k {
                    "S3NOMI_ALPHA_INVITE_CODE" => Ok(Some(Zeroizing::new(code_env.into()))),
                    "S3NOMI_ALPHA_INVITE_CODE_FILE" => Ok(Some(Zeroizing::new(bad_path.into()))),
                    _ => Ok(None),
                },
                |_| Ok(Zeroizing::new(code_env.as_bytes().to_vec())),
            );
            assert!(gate.is_invite_required());
            assert!(!gate.verify_invite_code("BETA-MATCH-ALPHA"));
            assert!(
                gate.config_error()
                    .is_some_and(|e| e.contains("S3NOMI_ALPHA_INVITE_CODE_FILE")),
                "expected S3NOMI_ALPHA_INVITE_CODE_FILE error for {bad_path:?}"
            );
        }

        // Empty, whitespace-only, and non-UTF-8 _FILE contents fail closed.
        for bad_bytes in [
            b"".as_slice(),
            b"  \r\n\t ".as_slice(),
            b"\xff\xfe\xfd\n".as_slice(),
        ] {
            let gate = BetaCheckoutGate::from_env_and_file_with(
                |k| match k {
                    "S3NOMI_ALPHA_INVITE_CODE_FILE" => {
                        Ok(Some(Zeroizing::new("/fake/invite.key".into())))
                    }
                    _ => Ok(None),
                },
                |_| Ok(Zeroizing::new(bad_bytes.to_vec())),
            );
            assert!(gate.is_invite_required());
            assert!(gate.validate().is_err());
            assert!(
                gate.config_error()
                    .is_some_and(|e| e.contains("S3NOMI_ALPHA_INVITE_CODE_FILE")),
                "expected S3NOMI_ALPHA_INVITE_CODE_FILE error for {bad_bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn stripe_http_client_bypasses_ambient_proxy_env_vars() {
        use axum::{Router, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        if let Ok(target_url) = std::env::var("S3NOMI_TEST_STRIPE_PROXY_TARGET_URL") {
            let stripe_client = build_http_client().expect("stripe client builds");
            let direct = stripe_client
                .get(&target_url)
                .send()
                .await
                .expect("stripe client must bypass ambient proxy");
            assert_eq!(direct.status(), reqwest::StatusCode::OK);
            assert_eq!(direct.text().await.unwrap(), "direct-target");

            let proxied_tls = build_pq_rustls_client_config().expect("tls config builds");
            let proxied_client = reqwest::Client::builder()
                .use_preconfigured_tls(proxied_tls)
                .timeout(Duration::from_secs(3))
                .build()
                .expect("default client builds");
            let via_proxy = proxied_client
                .get(&target_url)
                .send()
                .await
                .expect("default client should hit test proxy");
            assert_eq!(via_proxy.status(), reqwest::StatusCode::IM_A_TEAPOT);
            assert_eq!(via_proxy.text().await.unwrap(), "proxy-intercepted");
            return;
        }

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);
        let target_app = Router::new().route(
            "/v1/test",
            get(move || {
                let hits = Arc::clone(&target_hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (reqwest::StatusCode::OK, "direct-target")
                }
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_srv = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });

        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_app = Router::new().fallback(move || {
            let hits = Arc::clone(&proxy_hits_srv);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (reqwest::StatusCode::IM_A_TEAPOT, "proxy-intercepted")
            }
        });
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_srv = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        let proxy_url = format!("http://{proxy_addr}");
        let target_url = format!("http://{target_addr}/v1/test");
        let exe = std::env::current_exe().unwrap();

        let status = tokio::task::spawn_blocking(move || {
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    "stripe::tests::stripe_http_client_bypasses_ambient_proxy_env_vars",
                    "--nocapture",
                ])
                .env("S3NOMI_TEST_STRIPE_PROXY_TARGET_URL", &target_url)
                .env("HTTP_PROXY", &proxy_url)
                .env("HTTPS_PROXY", &proxy_url)
                .env("ALL_PROXY", &proxy_url)
                .env("http_proxy", &proxy_url)
                .env("https_proxy", &proxy_url)
                .env("all_proxy", &proxy_url)
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .status()
                .expect("spawn proxy bypass subprocess")
        })
        .await
        .unwrap();

        target_srv.abort();
        proxy_srv.abort();

        assert!(status.success(), "proxy bypass subprocess failed: {status}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn endpoint_rate_limiter_enforces_beta_invite_failure_backoff() {
        let t0 = Instant::now();
        let limiter = EndpointRateLimiter::with_limits_at(
            EndpointRateLimits {
                invalid_key_base_backoff: Duration::from_secs(2),
                invalid_key_max_backoff: Duration::from_secs(16),
                ..Default::default()
            },
            t0,
        );

        // 1. Fresh IPv4 /32 passes; failures escalate 2s -> 4s -> 8s -> 16s (capped) without
        //    blocking distinct IPs.
        assert!(
            limiter
                .check_beta_invite_backoff_at("203.0.113.40", t0)
                .is_ok()
        );
        assert_eq!(
            limiter.record_beta_invite_failure_at("203.0.113.40", t0),
            Some(2)
        );
        let r1 = limiter
            .check_beta_invite_backoff_at("203.0.113.40", t0 + Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(r1, 1);
        assert!(
            limiter
                .check_beta_invite_backoff_at("203.0.113.41", t0 + Duration::from_secs(1))
                .is_ok(),
            "distinct IPv4 /32 must remain unaffected"
        );

        // Valid code submission MUST NOT wipe accumulated IP failure backoff!
        limiter.record_beta_invite_valid_at("203.0.113.40", t0 + Duration::from_secs(1));
        assert!(
            limiter
                .check_beta_invite_backoff_at("203.0.113.40", t0 + Duration::from_secs(1))
                .is_err(),
            "valid invite verification must preserve active IP backoff"
        );
        assert_eq!(
            limiter.record_beta_invite_failure_at("203.0.113.40", t0 + Duration::from_secs(2)),
            Some(4)
        );
        assert_eq!(
            limiter.record_beta_invite_failure_at("203.0.113.40", t0 + Duration::from_secs(6)),
            Some(8)
        );
        assert_eq!(
            limiter.record_beta_invite_failure_at("203.0.113.40", t0 + Duration::from_secs(14)),
            Some(16)
        );
        assert_eq!(
            limiter.record_beta_invite_failure_at("203.0.113.40", t0 + Duration::from_secs(30)),
            Some(16)
        );

        // 2. IPv6 /64 prefix grouping shares backoff across addresses in the same /64 while
        //    isolating distinct /64 allocations.
        assert_eq!(
            limiter.record_beta_invite_failure_at("2001:db8:abcd:0012::1", t0),
            Some(2)
        );
        assert!(
            limiter
                .check_beta_invite_backoff_at(
                    "2001:db8:abcd:0012::ffff",
                    t0 + Duration::from_secs(1)
                )
                .is_err(),
            "siblings within the same IPv6 /64 must share beta invite backoff"
        );
        assert!(
            limiter
                .check_beta_invite_backoff_at("2001:db8:abcd:0013::1", t0 + Duration::from_secs(1))
                .is_ok(),
            "distinct IPv6 /64 must stay independent"
        );

        // 3. Ephemeral BLAKE3 IP key rotation carries active beta invite backoff across the 5m overlap.
        let t_rot = t0 + Duration::from_secs(31);
        limiter.rotate_ephemeral_key_at(t_rot);
        assert!(
            limiter
                .check_beta_invite_backoff_at("203.0.113.40", t_rot + Duration::from_secs(1))
                .is_err()
        );

        // 4. `sweep_idle_at` preserves active lockouts past 600s and purges expired idle entries.
        let long_limiter = EndpointRateLimiter::with_limits_at(
            EndpointRateLimits {
                invalid_key_base_backoff: Duration::from_secs(700),
                invalid_key_max_backoff: Duration::from_secs(700),
                ..Default::default()
            },
            t0,
        );
        assert_eq!(
            long_limiter.record_beta_invite_failure_at("198.51.100.88", t0),
            Some(700)
        );
        long_limiter.sweep_idle_at(t0 + Duration::from_secs(600));
        assert_eq!(
            long_limiter
                .inner
                .lock()
                .unwrap()
                .beta_invite_ip_backoff
                .len(),
            1,
            "active beta invite lockout must survive 600s idle sweep"
        );
        long_limiter.sweep_idle_at(t0 + Duration::from_secs(700));
        assert_eq!(
            long_limiter
                .inner
                .lock()
                .unwrap()
                .beta_invite_ip_backoff
                .len(),
            0,
            "expired beta invite lockout must be swept once >= 600s idle"
        );

        // 5. Disabled backoff (`base = Duration::ZERO`) returns `None`.
        let no_backoff = EndpointRateLimiter::with_limits_at(
            EndpointRateLimits {
                invalid_key_base_backoff: Duration::ZERO,
                ..Default::default()
            },
            t0,
        );
        assert_eq!(
            no_backoff.record_beta_invite_failure_at("203.0.113.99", t0),
            None
        );
        assert!(
            no_backoff
                .check_beta_invite_backoff_at("203.0.113.99", t0)
                .is_ok()
        );
    }

    #[test]
    fn pass_checkout_session_accepts_mode_payment_with_auto_renew_false_and_starter_plan() {
        let mut live_cfg = cfg();
        live_cfg.pass_price_id = Some("price_pass_1yr_live".into());
        live_cfg.starter_pass_price_id = Some("price_starter_6mo_live".into());

        let starter_sess = serde_json::json!({
            "id": "cs_live_starter_pass_1",
            "object": "checkout.session",
            "mode": "payment",
            "payment_status": "paid",
            "livemode": true,
            "customer": "cus_starter_1",
            "customer_details": { "email": "buyer@example.com" },
            "metadata": {
                "order_type": "subscription",
                "auto_renew": "false",
                "price_id": "price_starter_6mo_live",
                "quota_gb": "40",
                "monthly_quota_gb": "6.7",
                "duration_days": "180"
            }
        });
        let rec = normalize_checkout_session_order_record_with_cfg(
            "evt_starter_1",
            &starter_sess,
            None,
            Some(&live_cfg),
        )
        .expect("starter pass with mode=payment and auto_renew=false must normalize");
        assert_eq!(rec["order_type"], "subscription");
        assert_eq!(rec["quota_gb"], "40");
        assert_eq!(rec["monthly_quota_gb"], "6.7");
        assert_eq!(rec["auto_renew"], false);
        assert_eq!(rec["duration_days"], 180);
        assert!(
            rec["duration_days"].is_u64(),
            "duration_days must be a JSON integer"
        );
        assert!(rec.get("email").is_none(), "zero-email contract preserved");

        let bad_mode_payment = serde_json::json!({
            "id": "cs_live_bad_payment_1",
            "object": "checkout.session",
            "mode": "payment",
            "payment_status": "paid",
            "livemode": true,
            "metadata": { "order_type": "subscription" }
        });
        assert!(
            normalize_checkout_session_order_record_with_cfg(
                "evt_bad_1",
                &bad_mode_payment,
                None,
                Some(&live_cfg)
            )
            .is_err(),
            "mode=payment subscription without auto_renew=false must still be rejected"
        );
    }

    #[test]
    fn renew_checkout_session_normalizes_renewal_record_with_zero_email() {
        let mut live_cfg = cfg();
        live_cfg.pass_price_id = Some("price_pass_1yr_live".into());
        let renew_sess = serde_json::json!({
            "id": "cs_live_renew_1",
            "object": "checkout.session",
            "mode": "payment",
            "payment_status": "paid",
            "livemode": true,
            "customer": "cus_pass_holder_1",
            "customer_details": { "email": "giftcard@example.com" },
            "metadata": {
                "order_type": "renewal",
                "auto_renew": "false",
                "access_key_id": "akia1234567890abcdef",
                "price_id": "price_pass_1yr_live",
                "quota_gb": "100",
                "monthly_quota_gb": "8.4",
                "duration_days": "365"
            }
        });
        let rec = normalize_checkout_session_order_record_with_cfg(
            "evt_renew_1",
            &renew_sess,
            None,
            Some(&live_cfg),
        )
        .expect("manual pass renewal must normalize");
        assert_eq!(rec["order_type"], "renewal");
        assert_eq!(rec["access_key_id"], "AKIA1234567890ABCDEF");
        assert_eq!(rec["quota_gb"], "100");
        assert_eq!(rec["auto_renew"], false);
        assert!(rec.get("email").is_none());
    }

    #[test]
    fn uncompleted_checkout_cap_blocks_fourth_abandoned_session_and_clears_on_completion() {
        let t0 = Instant::now();
        let lim = EndpointRateLimiter::with_limits_at(EndpointRateLimits::default(), t0);
        let ip = "198.51.100.42";
        for i in 0..MAX_UNCOMPLETED_CHECKOUTS_PER_IP_HOUR {
            assert!(lim.check_uncompleted_checkout_cap_at(ip, t0).is_ok());
            lim.record_minted_checkout_session_at(ip, &format!("cs_test_abandoned_{i}"), t0);
        }
        assert!(
            lim.check_uncompleted_checkout_cap_at(ip, t0 + Duration::from_secs(60))
                .is_err(),
            "4th uncompleted session within 1 hour must be blocked"
        );
        // Completing one session frees a slot immediately.
        lim.mark_checkout_session_completed("cs_test_abandoned_0");
        assert!(
            lim.check_uncompleted_checkout_cap_at(ip, t0 + Duration::from_secs(61))
                .is_ok(),
            "completing a session must decrement the uncompleted count"
        );
        // After 1 hour + 1s, remaining uncompleted sessions expire.
        assert!(
            lim.check_uncompleted_checkout_cap_at(ip, t0 + Duration::from_secs(3601))
                .is_ok()
        );
    }

    #[test]
    fn early_fraud_warning_webhook_emits_deactivation_and_topup_revocation() {
        let live_cfg = cfg();
        let sub_efw = serde_json::json!({
            "id": "evt_efw_sub_1",
            "type": "radar.early_fraud_warning.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "issfr_sub_1",
                    "charge": {
                        "id": "ch_efw_sub_1",
                        "customer": "cus_efw_1",
                        "payment_intent": "pi_efw_sub_1",
                        "metadata": {
                            "order_type": "subscription",
                            "price_id": "price_live_100"
                        }
                    }
                }
            }
        });
        let (_, sub_rec) = extract_webhook_order_record_with_cfg(&sub_efw, Some(&live_cfg))
            .expect("EFW extraction should succeed")
            .expect("EFW should emit deactivation record");
        assert_eq!(sub_rec["order_type"], "deactivate");
        assert_eq!(sub_rec["reason"], "early_fraud_warning");
        assert_eq!(sub_rec["revocation_id"], "efw:issfr_sub_1");
        assert_eq!(sub_rec["customer"], "cus_efw_1");

        let topup_efw = serde_json::json!({
            "id": "evt_efw_topup_1",
            "type": "radar.early_fraud_warning.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "issfr_topup_1",
                    "charge": {
                        "id": "ch_efw_topup_1",
                        "payment_intent": "pi_efw_topup_1",
                        "metadata": {
                            "order_type": "topup",
                            "access_key_id": "AKIAEFW1234567890ABC",
                            "quota_gb": "20",
                            "price_id": "price_topup_live_10"
                        }
                    }
                }
            }
        });
        let (_, topup_rec) = extract_webhook_order_record_with_cfg(&topup_efw, Some(&live_cfg))
            .expect("top-up EFW extraction should succeed")
            .expect("top-up EFW should emit revoke_topup record");
        assert_eq!(topup_rec["order_type"], "revoke_topup");
        assert_eq!(topup_rec["reason"], "early_fraud_warning");
        assert_eq!(topup_rec["quota_gb"], "20");
    }

    #[test]
    fn prepaid_topup_over_two_packs_is_detected_for_auto_refund() {
        let prepaid_3_packs = serde_json::json!({
            "metadata": {
                "order_type": "topup",
                "unit_quota_gb": "10",
                "topup_quantity": "3"
            },
            "payment_intent": {
                "latest_charge": {
                    "payment_method_details": {
                        "card": { "funding": "prepaid" }
                    }
                }
            }
        });
        assert!(is_prepaid_topup_over_cap(&prepaid_3_packs));

        let prepaid_2_packs = serde_json::json!({
            "metadata": {
                "order_type": "topup",
                "unit_quota_gb": "10",
                "topup_quantity": "2"
            },
            "payment_intent": {
                "latest_charge": {
                    "payment_method_details": {
                        "card": { "funding": "prepaid" }
                    }
                }
            }
        });
        assert!(!is_prepaid_topup_over_cap(&prepaid_2_packs));

        let credit_5_packs = serde_json::json!({
            "metadata": {
                "order_type": "topup",
                "unit_quota_gb": "10",
                "topup_quantity": "5"
            },
            "payment_intent": {
                "latest_charge": {
                    "payment_method_details": {
                        "card": { "funding": "credit" }
                    }
                }
            }
        });
        assert!(!is_prepaid_topup_over_cap(&credit_5_packs));

        // Alternate hydrated `card.funding` locations + explicit metadata marker.
        for alt in [
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "3" },
                "latest_charge": { "payment_method_details": { "card": { "funding": "prepaid" } } }
            }),
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "3" },
                "charge": { "payment_method_details": { "card": { "funding": "prepaid" } } }
            }),
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "3" },
                "payment_intent": { "payment_method": { "card": { "funding": "prepaid" } } }
            }),
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "3" },
                "payment_method": { "card": { "funding": "prepaid" } }
            }),
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "3" },
                "payment_intent": {
                    "charges": {
                        "data": [{ "payment_method_details": { "card": { "funding": "prepaid" } } }]
                    }
                }
            }),
            serde_json::json!({
                "metadata": { "order_type": "topup", "unit_quota_gb": "10", "topup_quantity": "1" },
                "payment_intent": {
                    "latest_charge": {
                        "refunds": { "data": [{ "metadata": { "s3nomi_prepaid_cap_exceeded": "1" } }] }
                    }
                }
            }),
        ] {
            assert!(
                is_prepaid_topup_over_cap(&alt),
                "expected over-cap for {alt}"
            );
        }

        // Refunded-charge inspection detects both `refunded: true` and `amount_refunded >= amount`.
        assert!(is_checkout_session_already_refunded(&serde_json::json!({
            "payment_intent": {
                "charges": { "data": [{ "amount": 5000, "amount_refunded": 5000 }] }
            }
        })));
        assert!(!is_checkout_session_already_refunded(&serde_json::json!({
            "payment_intent": {
                "latest_charge": { "refunded": false, "amount": 5000, "amount_refunded": 500 }
            }
        })));
    }

    #[test]
    fn prepaid_over_cap_charge_refunded_webhook_suppresses_unprovisioned_revoke_topup() {
        let live_cfg = cfg();
        let refund_via_refunds_data = serde_json::json!({
            "id": "evt_prepaid_cap_refund_1",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_prepaid_cap_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_victim_1",
                    "payment_intent": "pi_prepaid_cap_1",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "10",
                        "price_id": "price_live_topup_10"
                    },
                    "refunds": {
                        "data": [{
                            "id": "re_prepaid_cap_1",
                            "metadata": {
                                "s3nomi_prepaid_cap_exceeded": "1"
                            }
                        }]
                    }
                }
            }
        });
        assert_eq!(
            extract_webhook_order_record_with_cfg(&refund_via_refunds_data, Some(&live_cfg))
                .unwrap(),
            None
        );

        let refund_via_charge_meta = serde_json::json!({
            "id": "evt_prepaid_cap_refund_2",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_prepaid_cap_2",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_victim_1",
                    "payment_intent": "pi_prepaid_cap_2",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "10",
                        "s3nomi_prepaid_cap_exceeded": "1",
                        "price_id": "price_live_topup_10"
                    }
                }
            }
        });
        assert_eq!(
            extract_webhook_order_record_with_cfg(&refund_via_charge_meta, Some(&live_cfg))
                .unwrap(),
            None
        );

        // Normal user-requested refund (without `s3nomi_prepaid_cap_exceeded`) still emits `revoke_topup`.
        let normal_refund = serde_json::json!({
            "id": "evt_normal_topup_refund_1",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_normal_topup_1",
                    "refunded": true,
                    "amount": 2000,
                    "amount_refunded": 2000,
                    "customer": "cus_legit_1",
                    "payment_intent": "pi_normal_topup_1",
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "2",
                        "price_id": "price_live_topup_10"
                    }
                }
            }
        });
        let (_, rec) = extract_webhook_order_record_with_cfg(&normal_refund, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(rec["order_type"], "revoke_topup");
        assert_eq!(rec["quota_gb"], "20");
    }

    #[test]
    fn early_fraud_warning_sets_payment_revoked_and_refund_reads_pi_metadata() {
        let live_cfg = cfg();
        let efw = serde_json::json!({
            "id": "evt_efw_revoked",
            "type": "radar.early_fraud_warning.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "issfr_rev_1",
                    "charge": {
                        "id": "ch_efw_rev_1",
                        "customer": "cus_efw_rev_1",
                        "payment_intent": "pi_efw_rev_1",
                        "metadata": {
                            "order_type": "subscription",
                            "price_id": "price_live_100"
                        }
                    }
                }
            }
        });
        let (_, rec) = extract_webhook_order_record_with_cfg(&efw, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(rec["order_type"], "deactivate");
        assert_eq!(rec["reason"], "early_fraud_warning");
        assert_eq!(rec["deactivation_reason"], "PaymentRevoked");

        let refund_with_pi_meta = serde_json::json!({
            "id": "evt_ref_pi_meta",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_ref_pi_meta",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": null,
                    "payment_intent": {
                        "id": "pi_ref_pi_meta",
                        "metadata": {
                            "order_type": "subscription",
                            "price_id": "price_live_100",
                            "session_id": "cs_live_pass_guest_123456"
                        }
                    },
                    "metadata": {}
                }
            }
        });
        let (_, ref_rec) =
            extract_webhook_order_record_with_cfg(&refund_with_pi_meta, Some(&live_cfg))
                .unwrap()
                .unwrap();
        assert_eq!(ref_rec["order_type"], "deactivate");
        assert_eq!(ref_rec["deactivation_reason"], "PaymentRevoked");
        assert_eq!(ref_rec["target_session_id"], "cs_live_pass_guest_123456");
    }

    #[test]
    fn normalize_checkout_session_rejects_malformed_duration_days() {
        let mut live_cfg = cfg();
        live_cfg.starter_pass_price_id = Some("price_starter_6mo_live".into());
        for bad in [
            serde_json::json!("abc"),
            serde_json::json!("0"),
            serde_json::json!("9999"),
            serde_json::json!("+180"),
            serde_json::json!(" 180"),
            serde_json::json!(180.0),
        ] {
            let sess = serde_json::json!({
                "id": "cs_live_bad_dur_123456",
                "object": "checkout.session",
                "mode": "payment",
                "payment_status": "paid",
                "livemode": true,
                "customer": "cus_dur_1",
                "metadata": {
                    "order_type": "subscription",
                    "auto_renew": "false",
                    "price_id": "price_starter_6mo_live",
                    "duration_days": bad
                }
            });
            assert!(
                normalize_checkout_session_order_record_with_cfg(
                    "evt_bad_dur",
                    &sess,
                    None,
                    Some(&live_cfg)
                )
                .is_err(),
                "invalid duration_days must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn prepaid_pass_sets_customer_creation_always_and_automatic_tax_rules() {
        use axum::routing::post;
        use std::sync::{Arc, Mutex};

        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let mock = axum::Router::new().route(
            "/v1/checkout/sessions",
            post(move |body: String| {
                let cap = Arc::clone(&cap_clone);
                async move {
                    cap.lock().unwrap().push(body);
                    axum::Json(serde_json::json!({
                        "id": "cs_test_tax_session_123456",
                        "url": "https://checkout.stripe.com/c/pay/cs_test_tax_session_123456"
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_tax_check_123456"));
        test_cfg.api_base = format!("http://{addr}");
        test_cfg.automatic_tax = true;

        create_checkout_session_with_locale_tracked(&test_cfg, crate::i18n::SiteLocale::En, None)
            .await
            .unwrap();
        create_pass_checkout_session_with_locale_tracked(
            &test_cfg,
            CheckoutPassPlan::Starter6Mo,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_renew_checkout_session_with_auth_plan_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Annual1Yr,
            Some("cus_tax_renew_1"),
            true,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            Some("cus_tax_topup_1"),
            false,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();

        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 4);
        assert!(bodies[0].contains("automatic_tax%5Benabled%5D=true"));
        assert!(
            bodies[0].contains("line_items%5B0%5D%5Bprice_data%5D%5Btax_behavior%5D=exclusive")
        );
        assert!(!bodies[0].contains("customer_update%5Baddress%5D=auto"));
        assert!(bodies[1].contains("customer_creation=always"));
        assert!(bodies[1].contains("automatic_tax%5Benabled%5D=true"));
        assert!(
            bodies[1].contains("line_items%5B0%5D%5Bprice_data%5D%5Btax_behavior%5D=exclusive")
        );
        assert!(!bodies[1].contains("customer_update%5Baddress%5D=auto"));
        assert!(bodies[2].contains("customer=cus_tax_renew_1"));
        assert!(bodies[2].contains("automatic_tax%5Benabled%5D=true"));
        assert!(
            bodies[2].contains("line_items%5B0%5D%5Bprice_data%5D%5Btax_behavior%5D=exclusive")
        );
        assert!(bodies[2].contains("customer_update%5Baddress%5D=auto"));
        assert!(bodies[2].contains("metadata%5Bsecret_authenticated%5D=1"));
        assert!(!bodies[3].contains("customer=cus_tax_topup_1"));
        assert!(bodies[3].contains("automatic_tax%5Benabled%5D=true"));
        assert!(
            bodies[3].contains("line_items%5B0%5D%5Bprice_data%5D%5Btax_behavior%5D=exclusive")
        );
        assert!(!bodies[3].contains("customer_update%5Baddress%5D=auto"));
        assert!(bodies[3].contains("metadata%5Bsecret_authenticated%5D=0"));

        let mut price_id_cfg = test_cfg.clone();
        price_id_cfg.price_id = Some("price_precreated_sub_123".to_owned());
        create_checkout_session_with_locale_tracked(
            &price_id_cfg,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 5);
        assert!(bodies[4].contains("automatic_tax%5Benabled%5D=true"));
        assert!(bodies[4].contains("line_items%5B0%5D%5Bprice%5D=price_precreated_sub_123"));
        assert!(!bodies[4].contains("price_data%5Btax_behavior%5D"));

        srv.abort();
    }

    #[tokio::test]
    async fn guest_pass_dispute_efw_and_refund_hydrate_target_session_id_via_payment_intent() {
        use axum::routing::get;

        let mock = axum::Router::new()
            .route(
                "/v1/charges/ch_guest_pass_1",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "id": "ch_guest_pass_1",
                        "customer": null,
                        "payment_intent": {
                            "id": "pi_guest_pass_1",
                            "metadata": {
                                "order_type": "subscription",
                                "auto_renew": "false"
                            }
                        },
                        "metadata": {}
                    }))
                }),
            )
            .route(
                "/v1/payment_intents/pi_guest_pass_1",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "id": "pi_guest_pass_1",
                        "metadata": {
                            "order_type": "subscription",
                            "auto_renew": "false"
                        }
                    }))
                }),
            )
            .route(
                "/v1/checkout/sessions",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "data": [{
                            "id": "cs_live_guest_pass_12345678",
                            "object": "checkout.session",
                            "mode": "payment",
                            "payment_status": "paid",
                            "livemode": true,
                            "customer": null,
                            "metadata": {
                                "order_type": "subscription",
                                "auto_renew": "false",
                                "price_id": "price_live_100"
                            }
                        }]
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut live_cfg = cfg();
        live_cfg.api_base = format!("http://{addr}");

        for (evt_type, expected_reason) in [
            ("charge.dispute.created", "dispute_created"),
            ("radar.early_fraud_warning.created", "early_fraud_warning"),
        ] {
            let mut evt = serde_json::json!({
                "id": "evt_guest_1",
                "type": evt_type,
                "livemode": true,
                "data": { "object": { "id": "obj_1", "charge": "ch_guest_pass_1" } }
            });
            assert!(
                dispute_event_needs_charge_hydration(&evt, Some(&live_cfg))
                    || efw_event_needs_charge_hydration(&evt, Some(&live_cfg))
            );
            hydrate_dispute_webhook_charge(&live_cfg, &mut evt)
                .await
                .unwrap();
            let (_, rec) = extract_webhook_order_record_with_cfg(&evt, Some(&live_cfg))
                .unwrap()
                .unwrap();
            assert_eq!(rec["order_type"], "deactivate");
            assert_eq!(rec["reason"], expected_reason);
            assert_eq!(rec["deactivation_reason"], "PaymentRevoked");
            assert_eq!(rec["target_session_id"], "cs_live_guest_pass_12345678");
        }

        let mut refund_evt = serde_json::json!({
            "id": "evt_guest_ref_1",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_guest_pass_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": null,
                    "payment_intent": "pi_guest_pass_1",
                    "metadata": {}
                }
            }
        });
        assert!(refund_event_needs_charge_hydration(
            &refund_evt,
            Some(&live_cfg)
        ));
        let partial_refund_evt = serde_json::json!({
            "id": "evt_guest_partial_ref_1",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_guest_pass_1",
                    "refunded": false,
                    "amount": 10000,
                    "amount_refunded": 500,
                    "customer": null,
                    "payment_intent": "pi_guest_pass_1",
                    "metadata": {}
                }
            }
        });
        assert!(!refund_event_needs_charge_hydration(
            &partial_refund_evt,
            Some(&live_cfg)
        ));
        hydrate_dispute_webhook_charge(&live_cfg, &mut refund_evt)
            .await
            .unwrap();
        let (_, ref_rec) = extract_webhook_order_record_with_cfg(&refund_evt, Some(&live_cfg))
            .unwrap()
            .unwrap();
        assert_eq!(ref_rec["order_type"], "deactivate");
        assert_eq!(ref_rec["deactivation_reason"], "PaymentRevoked");
        assert_eq!(ref_rec["target_session_id"], "cs_live_guest_pass_12345678");

        srv.abort();
    }

    #[test]
    fn trusted_proxy_cidrs_allow_forwarded_headers_only_from_loopback_or_configured_ranges() {
        use axum::http::HeaderValue;

        let cidrs = parse_trusted_proxy_cidrs("100.64.0.0/10, 2001:db8:ff::/48").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.77"));

        let wg_peer: SocketAddr = "100.64.0.2:40000".parse().unwrap();
        assert_eq!(
            extract_canonical_client_ip_with_trusted_proxies(&headers, Some(wg_peer), &cidrs),
            CanonicalClientIp::from("198.51.100.77")
        );

        let untrusted_peer: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        assert_eq!(
            extract_canonical_client_ip_with_trusted_proxies(
                &headers,
                Some(untrusted_peer),
                &cidrs
            ),
            CanonicalClientIp::from("203.0.113.9")
        );

        let loopback_peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert_eq!(
            extract_canonical_client_ip_with_trusted_proxies(&headers, Some(loopback_peer), &[]),
            CanonicalClientIp::from("198.51.100.77")
        );

        assert!(parse_trusted_proxy_cidrs("not-a-cidr").is_err());
        assert!(parse_trusted_proxy_cidrs("0.0.0.0/0").is_err());
        assert!(parse_trusted_proxy_cidrs("::/0").is_err());
        assert!(parse_trusted_proxy_cidrs("100.64.0.0/33").is_err());
        assert!(parse_trusted_proxy_cidrs("2001:db8::/129").is_err());
    }

    #[test]
    fn pairing_consume_limiter_permits_two_household_devices_polling_every_two_seconds() {
        let t0 = Instant::now();
        let lim = EndpointRateLimiter::with_limits_at(EndpointRateLimits::default(), t0);
        let nat_ip = "203.0.113.120";
        for sec in (0..120).step_by(2) {
            let now = t0 + Duration::from_secs(sec);
            assert!(
                lim.check_pair_consume_at(nat_ip, now).is_ok(),
                "device 1 dropped at t={sec}s behind shared NAT"
            );
            assert!(
                lim.check_pair_consume_at(nat_ip, now).is_ok(),
                "device 2 dropped at t={sec}s behind shared NAT"
            );
        }
    }

    #[test]
    fn renewal_dispute_efw_and_refund_emit_revoke_renewal_with_quota_and_duration_days() {
        let base_meta = serde_json::json!({
            "order_type": "renewal",
            "access_key_id": "AKIA1234567890ABCDEF",
            "session_id": "cs_live_renew_revoke_12345",
            "quota_gb": "40",
            "duration_days": "180"
        });

        let dispute_ev = serde_json::json!({
            "id": "evt_dp_renew_1",
            "type": "charge.dispute.created",
            "data": {
                "object": {
                    "id": "dp_renew_1",
                    "charge": {
                        "id": "ch_renew_1",
                        "customer": "cus_renew_1",
                        "metadata": base_meta.clone()
                    }
                }
            }
        });
        let (_, dp_rec) = extract_webhook_order_record(&dispute_ev).unwrap().unwrap();
        assert_eq!(dp_rec["order_type"], "revoke_renewal");
        assert_eq!(dp_rec["revocation_id"], "dispute:dp_renew_1");
        assert_eq!(dp_rec["target_session_id"], "cs_live_renew_revoke_12345");
        assert_eq!(dp_rec["quota_gb"], "40");
        assert_eq!(dp_rec["duration_days"], 180);
        assert!(dp_rec["deactivation_reason"].is_null());

        let efw_ev = serde_json::json!({
            "id": "evt_efw_renew_1",
            "type": "radar.early_fraud_warning.created",
            "data": {
                "object": {
                    "id": "issfr_renew_1",
                    "charge": {
                        "id": "ch_renew_2",
                        "customer": "cus_renew_1",
                        "invoice": "in_renew_2",
                        "metadata": base_meta.clone()
                    }
                }
            }
        });
        let (_, efw_rec) = extract_webhook_order_record(&efw_ev).unwrap().unwrap();
        assert_eq!(efw_rec["order_type"], "revoke_renewal");
        assert_eq!(efw_rec["revocation_id"], "efw:issfr_renew_1");
        assert_eq!(efw_rec["target_invoice_id"], "in_renew_2");
        assert_eq!(efw_rec["target_session_id"], "cs_live_renew_revoke_12345");
        assert_eq!(efw_rec["quota_gb"], "40");
        assert_eq!(efw_rec["duration_days"], 180);

        let refund_ev = serde_json::json!({
            "id": "evt_ref_renew_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_renew_3",
                    "customer": "cus_renew_1",
                    "amount": 4000,
                    "amount_refunded": 4000,
                    "refunded": true,
                    "metadata": base_meta
                }
            }
        });
        let (_, ref_rec) = extract_webhook_order_record(&refund_ev).unwrap().unwrap();
        assert_eq!(ref_rec["order_type"], "revoke_renewal");
        assert_eq!(ref_rec["revocation_id"], "refund:ch_renew_3");
        assert_eq!(ref_rec["target_session_id"], "cs_live_renew_revoke_12345");
        assert_eq!(ref_rec["quota_gb"], "40");
        assert_eq!(ref_rec["duration_days"], 180);
    }

    #[test]
    fn partial_topup_refund_emits_proportional_revoke_topup_with_amount_scoped_revocation_id() {
        let partial_ev = serde_json::json!({
            "id": "evt_ref_topup_partial_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_topup_part_1",
                    "customer": "cus_topup_part_1",
                    "amount": 4000,
                    "amount_refunded": 1001,
                    "refunded": false,
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "4",
                        "quota_gb": "40"
                    }
                }
            }
        });
        let (_, rec) = extract_webhook_order_record(&partial_ev).unwrap().unwrap();
        assert_eq!(rec["order_type"], "revoke_topup");
        assert_eq!(rec["revocation_id"], "refund:ch_topup_part_1:1001");
        // ceil(40 * 1001 / 4000) = ceil(10.01) = 11 GiB
        assert_eq!(rec["quota_gb"], "11");

        // Partial courtesy refund on a non-topup subscription must remain ignored.
        let sub_partial_ev = serde_json::json!({
            "id": "evt_ref_sub_partial_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_sub_part_1",
                    "customer": "cus_sub_part_1",
                    "invoice": "in_sub_part_1",
                    "amount": 10000,
                    "amount_refunded": 1000,
                    "refunded": false,
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        assert!(
            extract_webhook_order_record(&sub_partial_ev)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn multi_step_partial_to_full_topup_refund_emits_cumulative_deltas_only() {
        let base_meta = serde_json::json!({
            "order_type": "topup",
            "access_key_id": "AKIA1234567890ABCDEF",
            "unit_quota_gb": "10",
            "topup_quantity": "4",
            "quota_gb": "40"
        });

        let step1 = serde_json::json!({
            "id": "evt_ref_topup_step_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_topup_multi_1",
                    "customer": "cus_topup_multi_1",
                    "amount": 4000,
                    "amount_refunded": 1000,
                    "refunded": false,
                    "metadata": base_meta
                }
            }
        });
        let (_, rec1) = extract_webhook_order_record(&step1).unwrap().unwrap();
        assert_eq!(rec1["order_type"], "revoke_topup");
        assert_eq!(rec1["revocation_id"], "refund:ch_topup_multi_1:1000");
        assert_eq!(rec1["quota_gb"], "10");

        let step2 = serde_json::json!({
            "id": "evt_ref_topup_step_2",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_topup_multi_1",
                    "customer": "cus_topup_multi_1",
                    "amount": 4000,
                    "amount_refunded": 2000,
                    "refunded": false,
                    "metadata": base_meta
                },
                "previous_attributes": {
                    "amount_refunded": 1000
                }
            }
        });
        let (_, rec2) = extract_webhook_order_record(&step2).unwrap().unwrap();
        assert_eq!(rec2["order_type"], "revoke_topup");
        assert_eq!(rec2["revocation_id"], "refund:ch_topup_multi_1:2000");
        assert_eq!(rec2["quota_gb"], "10");

        let step3 = serde_json::json!({
            "id": "evt_ref_topup_step_3",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_topup_multi_1",
                    "customer": "cus_topup_multi_1",
                    "amount": 4000,
                    "amount_refunded": 4000,
                    "refunded": true,
                    "metadata": base_meta
                },
                "previous_attributes": {
                    "amount_refunded": 2000
                }
            }
        });
        let (_, rec3) = extract_webhook_order_record(&step3).unwrap().unwrap();
        assert_eq!(rec3["order_type"], "revoke_topup");
        assert_eq!(rec3["revocation_id"], "refund:ch_topup_multi_1:4000");
        assert_eq!(rec3["quota_gb"], "20");

        let total_revoked: u64 = [&rec1, &rec2, &rec3]
            .iter()
            .map(|r| r["quota_gb"].as_str().unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(total_revoked, 40);
    }

    #[test]
    fn tiny_follow_up_partial_topup_refund_with_zero_gib_delta_is_ignored() {
        let follow_up = serde_json::json!({
            "id": "evt_ref_topup_tiny_delta",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_topup_tiny_1",
                    "customer": "cus_topup_tiny_1",
                    "amount": 4000,
                    "amount_refunded": 2,
                    "refunded": false,
                    "metadata": {
                        "order_type": "topup",
                        "access_key_id": "AKIA1234567890ABCDEF",
                        "unit_quota_gb": "10",
                        "topup_quantity": "4",
                        "quota_gb": "40"
                    }
                },
                "previous_attributes": {
                    "amount_refunded": 1
                }
            }
        });
        assert!(extract_webhook_order_record(&follow_up).unwrap().is_none());
    }

    #[test]
    fn invoice_payment_failed_skips_deactivation_while_smart_retries_remain_pending() {
        let retry_pending = serde_json::json!({
            "id": "evt_inv_fail_retry_1",
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "id": "in_retry_1",
                    "customer": "cus_retry_1",
                    "subscription": "sub_retry_1",
                    "billing_reason": "subscription_cycle",
                    "paid": false,
                    "status": "open",
                    "attempt_count": 1,
                    "next_payment_attempt": 1_800_000_000u64,
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        assert!(
            extract_webhook_order_record(&retry_pending)
                .unwrap()
                .is_none()
        );

        let retries_exhausted = serde_json::json!({
            "id": "evt_inv_fail_final_1",
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "id": "in_retry_1",
                    "customer": "cus_retry_1",
                    "subscription": "sub_retry_1",
                    "billing_reason": "subscription_cycle",
                    "paid": false,
                    "status": "open",
                    "attempt_count": 4,
                    "next_payment_attempt": null,
                    "metadata": { "order_type": "subscription" }
                }
            }
        });
        let (_, rec) = extract_webhook_order_record(&retries_exhausted)
            .unwrap()
            .unwrap();
        assert_eq!(rec["order_type"], "deactivate");
        assert_eq!(rec["deactivation_reason"], "LapsedNaturalExpiry");
        assert_eq!(rec["revocation_id"], "invoice_failed:in_retry_1:attempt_4");
    }

    #[test]
    fn devnet_sandbox_selects_test_keys_and_strips_live_price_ids() {
        let cfg = StripeConfig::from_env_with(|k| {
            let v = match k {
                "S3NOMI_DEVNET" => "true",
                "STRIPE_SECRET_KEY" => "sk_live_unit_test_should_not_win_1234",
                "STRIPE_PUBLISHABLE_KEY" => "pk_live_LivePublishableKeyShouldNotWin1234",
                "STRIPE_WEBHOOK_SECRET" => "whsec_live_should_not_win_123456",
                "STRIPE_PRICE_ID" => "price_live_annual_1",
                "STRIPE_PASS_PRICE_ID" => "price_live_pass_1",
                "STRIPE_STARTER_PASS_PRICE_ID" => "price_live_starter_1",
                "STRIPE_TOPUP_PRICE_ID" => "price_live_topup_1",
                "STRIPE_PORTAL_CONFIG_ID" => "bpc_live_portal_1",
                "STRIPE_TEST_SECRET_KEY" => "sk_test_unit_test_devnet_sandbox_1234",
                "STRIPE_TEST_PUBLISHABLE_KEY" => "pk_test_DevnetSandboxPubKey123456",
                "STRIPE_TEST_WEBHOOK_SECRET" => "whsec_test_sandbox_secret_123456",
                _ => return Ok(None),
            };
            Ok(Some(Zeroizing::new(v.to_string())))
        });
        assert!(cfg.devnet_sandbox);
        assert!(cfg.is_test_key());
        assert!(!cfg.is_live_key());
        assert_eq!(
            cfg.sanitized_publishable_key().as_deref(),
            Some("pk_test_DevnetSandboxPubKey123456")
        );
        assert_eq!(
            cfg.webhook_secret_str(),
            Some("whsec_test_sandbox_secret_123456")
        );
        assert!(cfg.price_id.is_none());
        assert!(cfg.pass_price_id.is_none());
        assert!(cfg.starter_pass_price_id.is_none());
        assert!(cfg.topup_price_id.is_none());
        assert!(cfg.portal_config_id.is_none());
        assert!(!cfg.has_explicit_secret_error());
        assert!(cfg.validate().is_empty());
    }

    #[test]
    fn devnet_sandbox_fails_closed_when_live_secret_or_publishable_key_remains() {
        let cfg_live_sk = StripeConfig::from_env_with(|k| {
            let v = match k {
                "S3NOMI_DEVNET" => "true",
                "STRIPE_SECRET_KEY" => "sk_live_unit_test_active_123456",
                _ => return Ok(None),
            };
            Ok(Some(Zeroizing::new(v.to_string())))
        });
        assert!(cfg_live_sk.devnet_sandbox);
        assert!(cfg_live_sk.has_explicit_secret_error());
        assert!(!cfg_live_sk.validate().is_empty());

        let cfg_live_pk = StripeConfig::from_env_with(|k| {
            let v = match k {
                "S3NOMI_DEVNET" => "true",
                "STRIPE_TEST_SECRET_KEY" => "sk_test_unit_test_sandbox_1234",
                "STRIPE_PUBLISHABLE_KEY" => "pk_live_LivePublishableKeyActive123456",
                _ => return Ok(None),
            };
            Ok(Some(Zeroizing::new(v.to_string())))
        });
        assert!(cfg_live_pk.devnet_sandbox);
        assert!(cfg_live_pk.has_explicit_secret_error());
        assert!(!cfg_live_pk.validate().is_empty());
    }

    #[test]
    fn validate_production_rejects_test_publishable_key() {
        let mut c = cfg();
        c.secret_key = Some(shared_secret("sk_live_ProdSecretKey1234567890"));
        c.webhook_secret = Some(shared_secret("whsec_ProdWebhookSecret1234567890"));
        c.price_id = Some("price_prod_annual_1".into());
        c.topup_price_id = Some("price_prod_topup_1".into());
        c.site_url = "https://s3nomi.net".into();
        c.publishable_key = Some("pk_test_ShouldBeRejectedInProd12345".into());
        let errs = c.validate_production();
        assert!(
            errs.iter()
                .any(|e| e.contains("pk_test_") || e.contains("publishable")),
            "expected pk_test_ rejection in validate_production(), got: {errs:?}"
        );
    }

    #[test]
    fn payment_element_session_id_parses_capability_and_rejects_bare_pi() {
        let cap = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        let pei_test = format!("pei_test_{cap}_pi_3Test12345");
        let parsed = parse_payment_element_session_id(&pei_test).unwrap();
        assert_eq!(parsed, (false, cap, "pi_3Test12345"));

        let pei_live = format!("pei_live_{cap}_pi_3Live12345");
        let parsed_live = parse_payment_element_session_id(&pei_live).unwrap();
        assert_eq!(parsed_live, (true, cap, "pi_3Live12345"));

        assert!(parse_payment_element_session_id("pi_3Test12345").is_none());
        assert!(parse_payment_element_session_id("in_1Test12345").is_none());
        assert!(parse_payment_element_session_id("evt_1Test12345").is_none());
        assert!(parse_payment_element_session_id("pei_test_short_pi_3Test12345").is_none());
    }

    #[test]
    fn payment_element_claim_cap_mismatch_is_rejected() {
        let cap_expected = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        let cap_actual = "0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
        let pi = serde_json::json!({
            "id": "pi_3CapCheck12345",
            "object": "payment_intent",
            "livemode": false,
            "status": "succeeded",
            "amount": 10000,
            "customer": "cus_cap_check_1",
            "metadata": {
                "order_type": "subscription",
                "s3nomi_claim_cap": cap_actual
            }
        });
        let wrong_sid = format!("pei_test_{cap_expected}_pi_3CapCheck12345");
        let err = wrap_payment_element_intent_as_session(&pi, Some(&wrong_sid), Some(false), None)
            .unwrap_err();
        assert!(err.contains("capability mismatch"), "got: {err}");
    }

    #[test]
    fn wrap_payment_element_intent_scrubs_receipt_and_billing_emails() {
        let cap = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        let sid = format!("pei_test_{cap}_pi_3ScrubEmail123");
        let pi = serde_json::json!({
            "id": "pi_3ScrubEmail123",
            "object": "payment_intent",
            "livemode": false,
            "status": "succeeded",
            "amount": 10000,
            "customer": "cus_scrub_1",
            "receipt_email": "customer@example.com",
            "metadata": {
                "order_type": "subscription",
                "s3nomi_claim_cap": cap
            },
            "latest_charge": {
                "id": "ch_scrub_1",
                "receipt_email": "customer@example.com",
                "billing_details": {
                    "email": "customer@example.com",
                    "address": { "country": "US" }
                }
            },
            "payment_method": {
                "id": "pm_scrub_1",
                "billing_details": {
                    "email": "customer@example.com",
                    "address": { "country": "US" }
                }
            }
        });
        let wrapped =
            wrap_payment_element_intent_as_session(&pi, Some(&sid), Some(false), None).unwrap();
        let serialized = wrapped.to_string();
        assert!(
            !serialized.contains("customer@example.com"),
            "wrapped session must scrub all email values: {serialized}"
        );
        assert_eq!(wrapped["billing_details"]["address"]["country"], "US");
        assert_eq!(wrapped["payment_status"], "paid");
        assert_eq!(wrapped["status"], "complete");
    }

    #[tokio::test]
    async fn payment_element_subscription_forces_3ds_while_one_time_flows_omit_it() {
        let captured = std::sync::Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let captured_clone = captured.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let path = req.uri().path().to_string();
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap();
                    let body_str = String::from_utf8_lossy(&body).to_string();
                    let is_empty_body = body_str.is_empty();
                    captured.lock().unwrap().push((path.clone(), body_str));
                    if path == "/v1/customers" {
                        return axum::Json(serde_json::json!({ "id": "cus_pe_3ds_test" }));
                    }
                    if path == "/v1/products" {
                        if is_empty_body {
                            return axum::Json(serde_json::json!({
                                "data": [{ "id": "prod_pe_3ds_test", "active": true }]
                            }));
                        }
                        return axum::Json(serde_json::json!({ "id": "prod_pe_3ds_test" }));
                    }
                    if path == "/v1/subscriptions" {
                        return axum::Json(serde_json::json!({
                            "id": "sub_pe_3ds_test",
                            "latest_invoice": {
                                "id": "in_pe_3ds_test",
                                "amount_due": 10000,
                                "currency": "usd",
                                "payment_intent": {
                                    "id": "pi_pe_sub_3ds",
                                    "client_secret": "pi_pe_sub_3ds_secret_AbCdEfGhIjKl1234",
                                    "amount": 10000,
                                    "currency": "usd"
                                }
                            }
                        }));
                    }
                    axum::Json(serde_json::json!({
                        "id": "pi_pe_onetime_3ds",
                        "client_secret": "pi_pe_onetime_3ds_secret_AbCdEfGhIjKl1234",
                        "amount": 4000,
                        "currency": "usd"
                    }))
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_pe_3ds_123456"));
        test_cfg.publishable_key = Some("pk_test_pe_3ds_1234567890".into());
        test_cfg.api_base = format!("http://{addr}");

        create_subscription_payment_element_tracked(&test_cfg, None, None)
            .await
            .unwrap();
        create_pass_payment_element_tracked(&test_cfg, CheckoutPassPlan::Starter6Mo, None, None)
            .await
            .unwrap();
        create_renew_payment_element_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Starter6Mo,
            Some("cus_pe_3ds_test"),
            true,
            None,
        )
        .await
        .unwrap();
        create_topup_payment_element_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            Some("cus_pe_3ds_test"),
            true,
            None,
        )
        .await
        .unwrap();

        let reqs = captured.lock().unwrap().clone();
        let sub_body = &reqs
            .iter()
            .find(|(p, _)| p == "/v1/subscriptions")
            .unwrap()
            .1;
        assert!(
            sub_body.contains("request_three_d_secure%5D=any"),
            "subscription must force request_three_d_secure=any: {sub_body}"
        );
        let pi_bodies: Vec<&str> = reqs
            .iter()
            .filter(|(p, _)| p == "/v1/payment_intents")
            .map(|(_, b)| b.as_str())
            .collect();
        assert_eq!(pi_bodies.len(), 3);
        for b in pi_bodies {
            assert!(
                !b.contains("request_three_d_secure"),
                "one-time pass/renew/topup PaymentIntent must omit forced 3DS: {b}"
            );
            assert!(
                b.contains("allowed_payment_method_types%5B0%5D=card"),
                "one-time PaymentIntent must restrict allowed_payment_method_types to card: {b}"
            );
            assert!(
                !b.contains("&payment_method_types%5B0%5D=card")
                    && !b.starts_with("payment_method_types%5B0%5D=card"),
                "one-time PaymentIntent must use allowed_payment_method_types by default: {b}"
            );
            assert!(
                !b.contains("automatic_payment_methods"),
                "one-time PaymentIntent must omit automatic_payment_methods: {b}"
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn hosted_checkout_subscription_forces_3ds_while_one_time_flows_omit_it() {
        let captured = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = captured.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap();
                    captured
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).to_string());
                    axum::Json(serde_json::json!({
                        "id": "cs_test_3ds_check_1234567890",
                        "url": "https://checkout.stripe.com/c/pay/cs_test_3ds_check_1234567890"
                    }))
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_hc_3ds_123456"));
        test_cfg.api_base = format!("http://{addr}");

        create_checkout_session_with_locale_tracked(&test_cfg, crate::i18n::SiteLocale::En, None)
            .await
            .unwrap();
        create_pass_checkout_session_with_locale_tracked(
            &test_cfg,
            CheckoutPassPlan::Starter6Mo,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_renew_checkout_session_with_auth_plan_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Annual1Yr,
            Some("cus_hc_3ds_1"),
            true,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            Some("cus_hc_3ds_1"),
            false,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();

        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 4);
        for (idx, body) in bodies.iter().enumerate() {
            assert!(
                !body.contains("allow_promotion_codes"),
                "hosted checkout flow #{idx} must omit allow_promotion_codes: {body}"
            );
        }
        assert!(
            bodies[0].contains("request_three_d_secure%5D=any"),
            "hosted subscription must force request_three_d_secure=any: {}",
            bodies[0]
        );
        for (idx, body) in bodies[1..].iter().enumerate() {
            assert!(
                !body.contains("request_three_d_secure"),
                "hosted one-time flow #{idx} must omit forced 3DS: {body}"
            );
        }
        srv.abort();
    }

    #[test]
    fn payment_element_bootstrap_debug_redacts_session_and_client_secret() {
        let pe = PaymentElementBootstrap {
            session_id: "pei_test_SECRET_SESSION_TOKEN".into(),
            client_secret: "pi_123_secret_SUPER_SECRET_VALUE".into(),
            publishable_key: "pk_test_PublicKey12345".into(),
            amount_cents: 10000,
            currency: "usd".into(),
        };
        let dbg = format!("{pe:?}");
        assert!(!dbg.contains("SECRET_SESSION_TOKEN"));
        assert!(!dbg.contains("SUPER_SECRET_VALUE"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("pk_test_PublicKey12345"));
    }

    #[test]
    fn devnet_sandbox_does_not_inherit_live_webhook_secret_when_overriding_live_secret_key() {
        let cfg = StripeConfig::from_env_with(|k| {
            let v = match k {
                "S3NOMI_DEVNET" => "true",
                "STRIPE_SECRET_KEY" => "sk_live_unit_test_should_not_win_1234",
                "STRIPE_WEBHOOK_SECRET" => "whsec_live_must_not_leak_123456",
                "STRIPE_TEST_SECRET_KEY" => "sk_test_unit_test_devnet_sandbox_1234",
                _ => return Ok(None),
            };
            Ok(Some(Zeroizing::new(v.to_string())))
        });
        assert!(cfg.devnet_sandbox);
        assert!(cfg.is_test_key());
        assert!(cfg.webhook_secret_str().is_none());
    }

    #[test]
    fn wrap_payment_element_intent_fails_closed_without_livemode_or_key_mode() {
        let cap = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123456789_";
        let pi = serde_json::json!({
            "id": "pi_3NoMode12345",
            "object": "payment_intent",
            "status": "succeeded",
            "amount": 10000,
            "metadata": {
                "order_type": "subscription",
                "s3nomi_claim_cap": cap
            }
        });
        assert!(wrap_payment_element_intent_as_session(&pi, None, None, None).is_err());
        assert!(
            reconstruct_payment_element_session_id_from_meta(
                &[&pi["metadata"]],
                Some("pi_3NoMode12345"),
                None,
                None
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn resolve_active_promotion_code_rejects_expired_exhausted_restricted_and_min_amount() {
        let payload = std::sync::Arc::new(Mutex::new(serde_json::json!({ "data": [] })));
        let payload_clone = payload.clone();
        let mock = axum::Router::new().fallback(move || {
            let payload = payload_clone.clone();
            async move { axum::Json(payload.lock().unwrap().clone()) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });
        let mut test_cfg = cfg();
        test_cfg.api_base = format!("http://{addr}");
        let past = crate::orders::current_unix_secs().saturating_sub(60);

        let cases = [
            serde_json::json!({ "data": [{ "id": "promo_1", "active": true, "expires_at": past, "coupon": { "valid": true, "percent_off": 10 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_2", "active": true, "max_redemptions": 1, "times_redeemed": 1, "coupon": { "valid": true, "percent_off": 10 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_3", "active": true, "customer": "cus_only_one", "coupon": { "valid": true, "percent_off": 10 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_4", "active": true, "restrictions": { "first_time_transaction": true }, "coupon": { "valid": true, "percent_off": 10 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_5", "active": true, "restrictions": { "minimum_amount": 15000, "minimum_amount_currency": "usd" }, "coupon": { "valid": true, "percent_off": 10 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_6", "active": true, "coupon": { "valid": true, "percent_off": 10, "redeem_by": past } }] }),
            serde_json::json!({ "data": [{ "id": "promo_7", "active": true, "coupon": { "valid": true, "percent_off": 10, "max_redemptions": 2, "times_redeemed": 2 } }] }),
            serde_json::json!({ "data": [{ "id": "promo_8", "active": true, "coupon": { "valid": true, "percent_off": 10, "applies_to": { "products": ["prod_other"] } } }] }),
        ];
        for (idx, body) in cases.into_iter().enumerate() {
            *payload.lock().unwrap() = body;
            let res = resolve_active_promotion_code(
                &test_cfg,
                "sk_test_promo_123456",
                "TESTCODE",
                10000,
                Some("prod_mine"),
            )
            .await;
            assert!(
                matches!(res, Err(PaymentElementCreateError::InvalidPromoCode)),
                "case #{idx} should fail with InvalidPromoCode, got {res:?}"
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn subscription_payment_element_resolves_price_product_for_scoped_promo_code() {
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = seen.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let seen = seen_clone.clone();
                async move {
                    let method_path = format!("{} {}", req.method(), req.uri().path());
                    seen.lock().unwrap().push(method_path.clone());
                    match method_path.as_str() {
                        "GET /v1/prices/price_prod_annual_1" => axum::Json(serde_json::json!({
                            "id": "price_prod_annual_1",
                            "product": "prod_annual_scoped"
                        })),
                        "GET /v1/promotion_codes" => axum::Json(serde_json::json!({
                            "data": [{
                                "id": "promo_scoped_1",
                                "active": true,
                                "coupon": {
                                    "valid": true,
                                    "percent_off": 20,
                                    "applies_to": { "products": ["prod_annual_scoped"] }
                                }
                            }]
                        })),
                        "POST /v1/customers" => {
                            axum::Json(serde_json::json!({ "id": "cus_scoped_promo_1" }))
                        }
                        "POST /v1/subscriptions" => axum::Json(serde_json::json!({
                            "id": "sub_scoped_promo_1",
                            "latest_invoice": {
                                "id": "in_scoped_promo_1",
                                "amount_due": 8000,
                                "currency": "usd",
                                "payment_intent": {
                                    "id": "pi_scoped_promo_1",
                                    "client_secret": "pi_scoped_promo_1_secret_AbCdEfGhIjKl1234",
                                    "amount": 8000,
                                    "currency": "usd"
                                }
                            }
                        })),
                        _ => axum::Json(serde_json::json!({
                            "id": "pi_scoped_promo_1",
                            "client_secret": "pi_scoped_promo_1_secret_AbCdEfGhIjKl1234",
                            "amount": 8000,
                            "currency": "usd"
                        })),
                    }
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_scoped_promo_123456"));
        test_cfg.publishable_key = Some("pk_test_scoped_promo_1234567890".into());
        test_cfg.price_id = Some("price_prod_annual_1".into());
        test_cfg.api_base = format!("http://{addr}");

        let pe = create_subscription_payment_element_tracked(&test_cfg, Some("SAVE20"), None)
            .await
            .unwrap();
        assert_eq!(pe.amount_cents, 8000);
        let calls = seen.lock().unwrap().clone();
        assert!(calls.contains(&"GET /v1/prices/price_prod_annual_1".to_string()));
        assert!(calls.contains(&"GET /v1/promotion_codes".to_string()));
        srv.abort();
    }

    #[tokio::test]
    async fn pass_payment_element_voids_finalized_invoice_on_payment_intent_update_failure() {
        let seen = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = seen.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let seen = seen_clone.clone();
                async move {
                    let method_path = format!("{} {}", req.method(), req.uri().path());
                    seen.lock().unwrap().push(method_path.clone());
                    match method_path.as_str() {
                        "GET /v1/promotion_codes" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "data": [{
                                    "id": "promo_void_test_1",
                                    "active": true,
                                    "coupon": { "valid": true, "percent_off": 10 }
                                }]
                            })),
                        ),
                        "POST /v1/customers" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": "cus_void_test_1" })),
                        ),
                        "POST /v1/invoiceitems" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": "ii_void_test_1" })),
                        ),
                        "POST /v1/invoices" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": "in_void_test_1" })),
                        ),
                        "POST /v1/invoices/in_void_test_1/finalize" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "in_void_test_1",
                                "amount_due": 3600,
                                "currency": "usd",
                                "confirmation_secret": {
                                    "client_secret": "pi_void_test_1_secret_AbCdEfGhIjKl1234"
                                }
                            })),
                        ),
                        "POST /v1/payment_intents/pi_void_test_1" => (
                            axum::http::StatusCode::BAD_GATEWAY,
                            axum::Json(serde_json::json!({
                                "error": { "type": "api_error", "code": "temporary_failure" }
                            })),
                        ),
                        _ => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "ok": true })),
                        ),
                    }
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_void_test_123456"));
        test_cfg.publishable_key = Some("pk_test_void_test_1234567890".into());
        test_cfg.api_base = format!("http://{addr}");

        let err = create_pass_payment_element_tracked(
            &test_cfg,
            CheckoutPassPlan::Starter6Mo,
            Some("SAVE10"),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PaymentElementCreateError::Other(_)));
        let calls = seen.lock().unwrap().clone();
        assert!(calls.contains(&"POST /v1/invoices/in_void_test_1/void".to_string()));
        assert!(calls.contains(&"DELETE /v1/customers/cus_void_test_1".to_string()));
        srv.abort();
    }

    #[test]
    fn devnet_mode_enables_invite_gate_automatically_and_fails_closed_without_codes() {
        let gate_no_codes = BetaCheckoutGate::from_env_and_file_with(
            |k| match k {
                "S3NOMI_DEVNET" => Ok(Some(Zeroizing::new("true".to_string()))),
                _ => Ok(None),
            },
            |_| Err("unexpected file read".into()),
        );
        assert!(gate_no_codes.is_devnet_mode());
        assert!(gate_no_codes.is_invite_required());
        assert!(!gate_no_codes.has_configured_verifier());
        assert!(gate_no_codes.validate().is_ok());
        assert!(!gate_no_codes.verify_invite_code("ANY-CODE"));
        assert!(!gate_no_codes.verify_invite_code(""));
    }

    #[test]
    fn beta_checkout_gate_enforces_once_prefix_single_use_codes_while_preserving_shared_codes() {
        let gate = BetaCheckoutGate::with_devnet_codes_csv(
            false,
            true,
            "once:ALPHA-ALICE-01, once:ALPHA-BOB-02, SHARED-ALPHA-2026",
        )
        .unwrap();
        assert!(gate.is_devnet_mode());
        assert!(gate.is_invite_required());
        assert!(gate.has_configured_verifier());
        assert_eq!(
            gate.classify_invite_code("ALPHA-ALICE-01"),
            InviteMatch::SingleUse
        );
        assert_eq!(
            gate.classify_invite_code("ALPHA-BOB-02"),
            InviteMatch::SingleUse
        );
        assert_eq!(
            gate.classify_invite_code("SHARED-ALPHA-2026"),
            InviteMatch::MultiUse
        );
        assert_eq!(
            gate.classify_invite_code("once:ALPHA-ALICE-01"),
            InviteMatch::Invalid
        );
        assert_eq!(gate.classify_invite_code("WRONG"), InviteMatch::Invalid);
        assert!(BetaCheckoutGate::with_devnet_codes_csv(false, true, "once:   ").is_err());
        assert!(
            BetaCheckoutGate::with_devnet_codes_csv(false, true, "DUP, once:DUP").is_err(),
            "ambiguous duplicate shared/single-use invite code must be rejected"
        );
        assert!(
            BetaCheckoutGate::with_devnet_codes_csv(false, true, "once:DUP, once:DUP").is_err(),
            "duplicate single-use invite code must be rejected"
        );
    }

    #[test]
    fn devnet_skip_session_id_validates_entropy_and_never_triggers_stripe_api_lookup() {
        let sid = mint_devnet_skip_session_id().unwrap();
        assert!(sid.starts_with(DEVNET_SKIP_SESSION_PREFIX));
        assert_eq!(sid.len(), DEVNET_SKIP_SESSION_PREFIX.len() + 43);
        assert!(is_valid_devnet_skip_session_id(&sid));
        assert!(is_valid_checkout_session_id(&sid));
        assert!(!is_valid_devnet_skip_session_id("cs_test_skip_short"));

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_skip_check_123456"));
        assert!(!is_valid_stripe_checkout_session_id(&test_cfg, &sid));
        assert!(!is_valid_stripe_claim_session_id(&test_cfg, &sid));
        assert!(!is_bindable_stripe_customer_id("cus_devskip_abc123456"));
        assert!(is_bindable_stripe_customer_id("cus_realStripe123456"));
    }

    #[test]
    fn stripe_test_secret_file_loaders_and_public_devnet_alpha_validation() {
        let file_cfg = StripeConfig::from_env_and_file_with(
            |k| match k {
                "S3NOMI_DEVNET" => Ok(Some(Zeroizing::new("true".into()))),
                "SITE_URL" => Ok(Some(Zeroizing::new("https://alpha.s3nomi.net".into()))),
                "STRIPE_TEST_SECRET_KEY_FILE" => {
                    Ok(Some(Zeroizing::new("/run/test_sk.key".into())))
                }
                "STRIPE_TEST_WEBHOOK_SECRET_FILE" => {
                    Ok(Some(Zeroizing::new("/run/test_wh.key".into())))
                }
                "STRIPE_TEST_PUBLISHABLE_KEY" => {
                    Ok(Some(Zeroizing::new("pk_test_alpha_123456".into())))
                }
                "STRIPE_AUTOMATIC_TAX" => Ok(Some(Zeroizing::new("false".into()))),
                _ => Ok(None),
            },
            |path, _var| match path {
                "/run/test_sk.key" => Ok(Zeroizing::new(b"sk_test_file_alpha_123456\n".to_vec())),
                "/run/test_wh.key" => Ok(Zeroizing::new(b"whsec_file_alpha_123456\n".to_vec())),
                _ => Err("unexpected path".into()),
            },
        );
        assert!(file_cfg.devnet_sandbox);
        assert_eq!(file_cfg.secret_key_str(), Some("sk_test_file_alpha_123456"));
        assert_eq!(
            file_cfg.webhook_secret_str(),
            Some("whsec_file_alpha_123456")
        );
        assert!(
            file_cfg.validate_production_devnet_alpha().is_empty(),
            "{:?}",
            file_cfg.validate_production_devnet_alpha()
        );

        let mut tax_on = file_cfg.clone();
        tax_on.automatic_tax = true;
        assert!(tax_on.validate_production_devnet_alpha().is_empty());

        let mut empty_cfg = file_cfg.clone();
        empty_cfg.secret_key = None;
        empty_cfg.webhook_secret = None;
        empty_cfg.publishable_key = None;
        assert!(
            empty_cfg.validate_production_devnet_alpha().is_empty(),
            "{:?}",
            empty_cfg.validate_production_devnet_alpha()
        );

        let mut missing_wh = file_cfg.clone();
        missing_wh.webhook_secret = None;
        assert!(
            missing_wh
                .validate_production_devnet_alpha()
                .iter()
                .any(|e| e.contains("STRIPE_WEBHOOK_SECRET"))
        );

        let mut demo_wh = file_cfg.clone();
        demo_wh.webhook_secret = Some(shared_secret(INSECURE_STAGING_WEBHOOK_SECRET));
        assert!(
            demo_wh
                .validate_production_devnet_alpha()
                .iter()
                .any(|e| e.contains("staging secret"))
        );

        let mut live_sk = file_cfg.clone();
        live_sk.secret_key = Some(shared_secret("sk_live_forbidden_alpha_12345"));
        assert!(
            live_sk
                .validate_production_devnet_alpha()
                .iter()
                .any(|e| e.contains("refusing live Stripe key"))
        );

        let mut conflict_cfg = StripeConfig::from_env_and_file_with(
            |k| match k {
                "S3NOMI_DEVNET" => Ok(Some(Zeroizing::new("true".into()))),
                "STRIPE_TEST_SECRET_KEY" => Ok(Some(Zeroizing::new("sk_test_env_12345".into()))),
                "STRIPE_TEST_SECRET_KEY_FILE" => {
                    Ok(Some(Zeroizing::new("/run/test_sk.key".into())))
                }
                "STRIPE_TEST_WEBHOOK_SECRET" => Ok(Some(Zeroizing::new("whsec_env_12345".into()))),
                "STRIPE_TEST_WEBHOOK_SECRET_FILE" => {
                    Ok(Some(Zeroizing::new("/run/test_wh.key".into())))
                }
                _ => Ok(None),
            },
            |_path, _var| Ok(Zeroizing::new(b"sk_test_file_12345".to_vec())),
        );
        conflict_cfg.site_url = "https://alpha.s3nomi.net".into();
        let conflict_errs = conflict_cfg.validate_production_devnet_alpha().join(" | ");
        assert!(conflict_errs.contains("STRIPE_TEST_SECRET_KEY_FILE"));
        assert!(conflict_errs.contains("STRIPE_TEST_WEBHOOK_SECRET_FILE"));
    }

    #[test]
    fn refund_and_dispute_hydration_triggers_when_order_type_missing_despite_customer() {
        let live_cfg = StripeConfig {
            secret_key: Some(shared_secret("sk_live_hydrate_test_12345")),
            ..cfg()
        };
        let refund_evt = serde_json::json!({
            "id": "evt_ref_cust_no_ot",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_cust_1",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_existing_123",
                    "payment_intent": "pi_unexpanded_123",
                    "metadata": {}
                }
            }
        });
        assert!(refund_event_needs_charge_hydration(
            &refund_evt,
            Some(&live_cfg)
        ));

        let dispute_evt = serde_json::json!({
            "id": "evt_dp_cust_no_ot",
            "type": "charge.dispute.created",
            "livemode": true,
            "data": {
                "object": {
                    "id": "dp_cust_1",
                    "customer": "cus_existing_123",
                    "payment_intent": "pi_unexpanded_456",
                    "charge": {
                        "id": "ch_cust_2",
                        "customer": "cus_existing_123",
                        "payment_intent": "pi_unexpanded_456",
                        "metadata": {}
                    },
                    "metadata": {}
                }
            }
        });
        assert!(dispute_event_needs_charge_hydration(
            &dispute_evt,
            Some(&live_cfg)
        ));

        let already_complete = serde_json::json!({
            "id": "evt_ref_complete",
            "type": "charge.refunded",
            "livemode": true,
            "data": {
                "object": {
                    "id": "ch_cust_3",
                    "refunded": true,
                    "amount": 10000,
                    "amount_refunded": 10000,
                    "customer": "cus_existing_123",
                    "payment_intent": "pi_unexpanded_789",
                    "metadata": {
                        "order_type": "topup",
                        "s3nomi_tenant_id": "cus_existing_123"
                    }
                }
            }
        });
        assert!(!refund_event_needs_charge_hydration(
            &already_complete,
            Some(&live_cfg)
        ));

        for pm in [
            "bancontact",
            "eps",
            "p24",
            "blik",
            "multibanco",
            "ideal",
            "twint",
            "mobilepay",
            "alma",
            "revolut_pay",
        ] {
            assert!(
                is_eea_only_payment_method_type(pm),
                "{pm} must be recognized as EEA-only"
            );
        }
    }

    #[tokio::test]
    async fn checkout_and_payment_element_requests_stamp_tos_dispute_evidence_metadata() {
        let captured = std::sync::Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let captured_clone = captured.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap();
                    captured
                        .lock()
                        .unwrap()
                        .push((path.clone(), String::from_utf8_lossy(&body).into_owned()));
                    match path.as_str() {
                        "/v1/customers" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": "cus_tos_ev_1" })),
                        ),
                        "/v1/checkout/sessions" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "cs_test_tos_ev_12345678",
                                "url": "https://checkout.stripe.com/c/pay/cs_test_tos_ev_12345678"
                            })),
                        ),
                        "/v1/payment_intents" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "pi_tos_ev_12345678",
                                "client_secret": "pi_tos_ev_12345678_secret_abcdefghijklmnop",
                                "amount": 10000,
                                "currency": "usd"
                            })),
                        ),
                        "/v1/products" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "prod_tos_ev_1",
                                "data": []
                            })),
                        ),
                        "/v1/subscriptions" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "sub_tos_ev_1",
                                "latest_invoice": {
                                    "id": "in_tos_ev_1",
                                    "amount_due": 10000,
                                    "payment_intent": {
                                        "id": "pi_tos_sub_1",
                                        "client_secret": "pi_tos_sub_1_secret_abcdefghijklmnop"
                                    }
                                }
                            })),
                        ),
                        p if p.starts_with("/v1/payment_intents/") => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "pi_tos_sub_1",
                                "client_secret": "pi_tos_sub_1_secret_abcdefghijklmnop",
                                "amount": 10000,
                                "currency": "usd"
                            })),
                        ),
                        _ => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({})),
                        ),
                    }
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });

        let test_cfg = StripeConfig {
            secret_key: Some(shared_secret("sk_test_tos_evidence_12345")),
            webhook_secret: Some(shared_secret("whsec_tos_evidence_12345")),
            publishable_key: Some("pk_test_tos_evidence_12345".into()),
            api_base: format!("http://{addr}"),
            site_url: "https://s3nomi.net".into(),
            price_id: Some("price_annual_tos_ev_12345".into()),
            ..cfg()
        };

        create_checkout_session_with_locale_tracked(&test_cfg, crate::i18n::SiteLocale::En, None)
            .await
            .unwrap();
        create_pass_checkout_session_with_locale_tracked(
            &test_cfg,
            CheckoutPassPlan::Annual1Yr,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_renew_checkout_session_with_auth_plan_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Starter6Mo,
            None,
            true,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            None,
            false,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_subscription_payment_element_tracked(&test_cfg, None, None)
            .await
            .unwrap();
        create_pass_payment_element_tracked(&test_cfg, CheckoutPassPlan::Annual1Yr, None, None)
            .await
            .unwrap();
        create_renew_payment_element_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Starter6Mo,
            None,
            true,
            None,
        )
        .await
        .unwrap();
        create_topup_payment_element_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            None,
            false,
            None,
        )
        .await
        .unwrap();

        let requests = captured.lock().unwrap().clone();
        let sessions: Vec<&str> = requests
            .iter()
            .filter(|(p, _)| p == "/v1/checkout/sessions")
            .map(|(_, b)| b.as_str())
            .collect();
        assert_eq!(sessions.len(), 4);
        for (idx, body) in sessions.iter().enumerate() {
            assert!(
                body.contains("metadata%5Bs3nomi_tos_accepted%5D=true")
                    && body.contains(&format!(
                        "metadata%5Bs3nomi_tos_version%5D={}",
                        crate::legal::UPDATED_ISO
                    ))
                    && body.contains(
                        "metadata%5Bs3nomi_refund_waiver%5D=final_non_refundable_scrollwrap"
                    ),
                "session #{idx} missing top-level ToS dispute-evidence metadata: {body}"
            );
            assert!(
                body.contains("final+and+non-refundable+upon+checkout")
                    || body.contains("final%20and%20non-refundable%20upon%20checkout"),
                "session #{idx} submit message must reflect final non-refundable sale: {body}"
            );
            let nested_pfx = if idx == 0 {
                "subscription_data"
            } else {
                "payment_intent_data"
            };
            assert!(
                body.contains(&format!(
                    "{nested_pfx}%5Bmetadata%5D%5Bs3nomi_tos_accepted%5D=true"
                )) && body.contains(&format!(
                    "{nested_pfx}%5Bmetadata%5D%5Bs3nomi_tos_version%5D={}",
                    crate::legal::UPDATED_ISO
                )) && body.contains(&format!(
                    "{nested_pfx}%5Bmetadata%5D%5Bs3nomi_refund_waiver%5D=final_non_refundable_scrollwrap"
                )),
                "session #{idx} missing nested {nested_pfx}[metadata] ToS evidence: {body}"
            );
        }

        let pe_targets: Vec<&str> = requests
            .iter()
            .filter(|(p, _)| {
                p == "/v1/subscriptions"
                    || p == "/v1/payment_intents"
                    || p.starts_with("/v1/payment_intents/")
            })
            .map(|(_, b)| b.as_str())
            .collect();
        assert_eq!(pe_targets.len(), 5);
        for body in pe_targets {
            assert!(
                body.contains("metadata%5Bs3nomi_tos_accepted%5D=true")
                    && body.contains(&format!(
                        "metadata%5Bs3nomi_tos_version%5D={}",
                        crate::legal::UPDATED_ISO
                    ))
                    && body.contains(
                        "metadata%5Bs3nomi_refund_waiver%5D=final_non_refundable_scrollwrap"
                    ),
                "Payment Element target missing ToS dispute-evidence metadata: {body}"
            );
        }

        // Annual Hosted Checkout cancel_url routes straight to prepaid pass fallback.
        assert!(
            sessions[0]
                .contains("cancel_url=https%3A%2F%2Fs3nomi.net%2Fpricing%3Fannual_fallback%3D1"),
            "annual auto-renew cancel_url must include annual_fallback=1: {}",
            sessions[0]
        );
        // One-time pass, renew, and top-up checkouts all stamp auto_renew=false.
        for (idx, body) in sessions.iter().enumerate().skip(1) {
            assert!(
                body.contains("metadata%5Bauto_renew%5D=false")
                    && body.contains("payment_intent_data%5Bmetadata%5D%5Bauto_renew%5D=false"),
                "one-time session #{idx} missing auto_renew=false: {body}"
            );
        }
        let topup_pi = requests
            .iter()
            .filter(|(p, b)| {
                p == "/v1/payment_intents" && b.contains("metadata%5Border_type%5D=topup")
            })
            .map(|(_, b)| b.as_str())
            .next()
            .expect("topup PaymentIntent captured");
        assert!(
            topup_pi.contains("metadata%5Bauto_renew%5D=false"),
            "topup PaymentIntent missing auto_renew=false: {topup_pi}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn payment_intent_create_falls_back_to_legacy_payment_method_types_and_drops_missing_customer()
     {
        let captured = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = captured.clone();
        let mock = axum::Router::new().fallback(
            move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap();
                    let body_str = String::from_utf8_lossy(&body).into_owned();
                    if path == "/v1/customers" {
                        return (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": "cus_legacy_pass_1" })),
                        );
                    }
                    captured.lock().unwrap().push(body_str.clone());
                    if body_str.contains("customer=cus_stale_legacy_1") {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({
                                "error": {
                                    "code": "resource_missing",
                                    "param": "customer",
                                    "message": "No such customer: 'cus_stale_legacy_1'"
                                }
                            })),
                        );
                    }
                    if body_str.contains("allowed_payment_method_types%5B0%5D=card") {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({
                                "error": {
                                    "code": "parameter_unknown",
                                    "param": "allowed_payment_method_types",
                                    "message": "Received unknown parameter: allowed_payment_method_types"
                                }
                            })),
                        );
                    }
                    assert!(body_str.contains("payment_method_types%5B0%5D=card"));
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "id": "pi_legacy_ok_12345",
                            "client_secret": "pi_legacy_ok_12345_secret_abcdefghijklmnop",
                            "amount": 10000,
                            "currency": "usd"
                        })),
                    )
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });

        let test_cfg = StripeConfig {
            secret_key: Some(shared_secret("sk_test_legacy_pm_12345")),
            publishable_key: Some("pk_test_legacy_pm_12345".into()),
            api_base: format!("http://{addr}"),
            site_url: "https://s3nomi.net".into(),
            ..cfg()
        };

        create_pass_payment_element_tracked(&test_cfg, CheckoutPassPlan::Annual1Yr, None, None)
            .await
            .unwrap();
        create_renew_payment_element_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Starter6Mo,
            Some("cus_stale_legacy_1"),
            true,
            None,
        )
        .await
        .unwrap();

        let reqs = captured.lock().unwrap().clone();
        assert_eq!(
            reqs.len(),
            5,
            "expected 2 pass + 3 renew attempts: {reqs:?}"
        );
        assert!(reqs[0].contains("allowed_payment_method_types%5B0%5D=card"));
        assert!(reqs[1].contains("payment_method_types%5B0%5D=card"));
        assert!(reqs[2].contains("customer=cus_stale_legacy_1"));
        assert!(reqs[3].contains("allowed_payment_method_types%5B0%5D=card"));
        assert!(reqs[4].contains("payment_method_types%5B0%5D=card"));

        srv.abort();
    }

    #[test]
    fn prepaid_pass_webhooks_accept_failed_unavailable_and_null_postal_code_checks() {
        let test_cfg = StripeConfig {
            secret_key: Some(shared_secret("sk_test_prepaid_zip_12345")),
            ..cfg()
        };
        let plans = [
            ("annual", 10000u64, "100", "8.4", "365"),
            ("starter", 4000u64, "40", "6.7", "180"),
        ];
        let zip_checks = [
            serde_json::json!("fail"),
            serde_json::json!("unavailable"),
            serde_json::Value::Null,
        ];
        let claim_cap = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

        for (plan_label, amount_cents, quota_gb, monthly_gb, duration_days) in plans {
            for (idx, zip_check) in zip_checks.iter().enumerate() {
                let pi_id = format!("pi_prepaid_{plan_label}_{idx}");
                let ch_id = format!("ch_prepaid_{plan_label}_{idx}");
                let pi_obj = serde_json::json!({
                    "id": pi_id,
                    "object": "payment_intent",
                    "status": "succeeded",
                    "livemode": false,
                    "amount": amount_cents,
                    "currency": "usd",
                    "customer": format!("cus_prepaid_{plan_label}_{idx}"),
                    "payment_method_types": ["card"],
                    "metadata": {
                        "order_type": "subscription",
                        "auto_renew": "false",
                        "quota_gb": quota_gb,
                        "monthly_quota_gb": monthly_gb,
                        "duration_days": duration_days,
                        PAYMENT_ELEMENT_CLAIM_CAP_META_KEY: claim_cap,
                    },
                    "latest_charge": {
                        "id": ch_id,
                        "paid": true,
                        "refunded": false,
                        "amount": amount_cents,
                        "amount_refunded": 0,
                        "billing_details": { "address": { "country": "US", "postal_code": null } },
                        "payment_method_details": {
                            "type": "card",
                            "card": {
                                "funding": "prepaid",
                                "country": "US",
                                "checks": {
                                    "address_line1_check": null,
                                    "address_postal_code_check": zip_check,
                                    "cvc_check": "pass"
                                }
                            }
                        }
                    }
                });

                let wrapped = wrap_payment_element_intent_as_session(
                    &pi_obj,
                    None,
                    Some(false),
                    Some(&test_cfg),
                )
                .unwrap();
                let eea = inspect_checkout_session_eea_details(&wrapped);
                assert!(
                    !eea.eea_excluded,
                    "{plan_label} prepaid zip_check={zip_check} must not be EEA-excluded"
                );
                assert!(
                    !is_checkout_session_already_refunded(&wrapped),
                    "{plan_label} prepaid zip_check={zip_check} must not look refunded"
                );
                let pi_evt = serde_json::json!({
                    "id": format!("evt_pi_prepaid_{plan_label}_{idx}"),
                    "type": "payment_intent.succeeded",
                    "livemode": false,
                    "data": { "object": pi_obj }
                });
                let (_, pi_rec) = extract_webhook_order_record_with_cfg(&pi_evt, Some(&test_cfg))
                    .unwrap()
                    .expect("payment_intent.succeeded prepaid pass must queue");
                assert_eq!(pi_rec["order_type"], "subscription");
                assert_eq!(pi_rec["auto_renew"], false);

                let cs_evt = serde_json::json!({
                    "id": format!("evt_cs_prepaid_{plan_label}_{idx}"),
                    "type": "checkout.session.completed",
                    "livemode": false,
                    "data": {
                        "object": {
                            "id": format!("cs_test_prepaid_{plan_label}_{idx}_1234"),
                            "mode": "payment",
                            "payment_status": "paid",
                            "amount_total": amount_cents,
                            "currency": "usd",
                            "customer": format!("cus_cs_prepaid_{plan_label}_{idx}"),
                            "payment_method_types": ["card"],
                            "customer_details": { "address": { "country": "US", "postal_code": null } },
                            "payment_intent": {
                                "id": format!("pi_cs_prepaid_{plan_label}_{idx}"),
                                "latest_charge": {
                                    "id": format!("ch_cs_prepaid_{plan_label}_{idx}"),
                                    "billing_details": { "address": { "country": "US" } },
                                    "payment_method_details": {
                                        "type": "card",
                                        "card": {
                                            "funding": "prepaid",
                                            "country": "US",
                                            "checks": {
                                                "address_postal_code_check": zip_check
                                            }
                                        }
                                    }
                                }
                            },
                            "metadata": {
                                "order_type": "subscription",
                                "auto_renew": "false",
                                "quota_gb": quota_gb,
                                "monthly_quota_gb": monthly_gb,
                                "duration_days": duration_days
                            }
                        }
                    }
                });
                let (_, cs_rec) = extract_webhook_order_record_with_cfg(&cs_evt, Some(&test_cfg))
                    .unwrap()
                    .expect("checkout.session.completed prepaid pass must queue");
                assert_eq!(cs_rec["order_type"], "subscription");
                assert_eq!(cs_rec["auto_renew"], false);
            }
        }
    }

    #[tokio::test]
    async fn automatic_tax_disables_publishable_key_and_payment_element_with_zero_stripe_requests_while_hosted_checkout_keeps_tax()
     {
        let captured = std::sync::Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let captured_clone = captured.clone();
        let mock =
            axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let path = req.uri().path().to_string();
                    let body = axum::body::to_bytes(req.into_body(), 1024 * 64)
                        .await
                        .unwrap();
                    let body_str = String::from_utf8_lossy(&body).to_string();
                    let is_empty_body = body_str.is_empty();
                    captured.lock().unwrap().push((path.clone(), body_str));
                    if path == "/v1/checkout/sessions" {
                        return axum::Json(serde_json::json!({
                            "id": "cs_test_tax_parity_123456",
                            "url": "https://checkout.stripe.com/c/pay/cs_test_tax_parity_123456"
                        }));
                    }
                    if path == "/v1/customers" {
                        return axum::Json(serde_json::json!({ "id": "cus_tax_parity_1" }));
                    }
                    if path == "/v1/products" {
                        if is_empty_body {
                            return axum::Json(serde_json::json!({
                                "data": [{ "id": "prod_tax_parity_1", "active": true }]
                            }));
                        }
                        return axum::Json(serde_json::json!({ "id": "prod_tax_parity_1" }));
                    }
                    if path == "/v1/subscriptions" {
                        return axum::Json(serde_json::json!({
                            "id": "sub_tax_parity_1",
                            "latest_invoice": {
                                "id": "in_tax_parity_1",
                                "amount_due": 10000,
                                "currency": "usd",
                                "payment_intent": {
                                    "id": "pi_tax_parity_sub",
                                    "client_secret": "pi_tax_parity_sub_secret_AbCdEfGhIjKl1234",
                                    "amount": 10000,
                                    "currency": "usd"
                                }
                            }
                        }));
                    }
                    axum::Json(serde_json::json!({
                        "id": "pi_tax_parity_onetime",
                        "client_secret": "pi_tax_parity_onetime_secret_AbCdEfGhIjKl1234",
                        "amount": 4000,
                        "currency": "usd"
                    }))
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let mut test_cfg = cfg();
        test_cfg.secret_key = Some(shared_secret("sk_test_TaxParitySecret123456"));
        test_cfg.publishable_key = Some("pk_test_TaxParityValidKey123456".into());
        test_cfg.api_base = format!("http://{addr}");
        test_cfg.automatic_tax = true;

        let mut live_cfg = test_cfg.clone();
        live_cfg.secret_key = Some(shared_secret("sk_live_TaxParitySecret123456"));
        live_cfg.publishable_key = Some("pk_live_TaxParityLiveKey123456".into());

        for (label, cfg_case) in [("test", &test_cfg), ("live", &live_cfg)] {
            assert!(
                cfg_case.sanitized_publishable_key().is_none(),
                "{label}: sanitized_publishable_key() must be None when automatic_tax is true"
            );
            assert!(
                !cfg_case.has_valid_publishable_key(),
                "{label}: has_valid_publishable_key() must be false when automatic_tax is true"
            );

            let sub_err =
                create_subscription_payment_element_with_invite_tracked(cfg_case, None, None, None)
                    .await
                    .expect_err("subscription Payment Element must fail closed with automatic_tax");
            assert!(
                sub_err.to_string().contains("STRIPE_AUTOMATIC_TAX"),
                "{label}: unexpected subscription error: {sub_err}"
            );

            let sub_wrap_err = create_subscription_payment_element_tracked(cfg_case, None, None)
                .await
                .expect_err("subscription wrapper must fail closed with automatic_tax");
            assert!(sub_wrap_err.to_string().contains("STRIPE_AUTOMATIC_TAX"));

            let pass_err = create_pass_payment_element_with_invite_tracked(
                cfg_case,
                CheckoutPassPlan::Starter6Mo,
                None,
                None,
                None,
            )
            .await
            .expect_err("pass Payment Element must fail closed with automatic_tax");
            assert!(
                pass_err.to_string().contains("STRIPE_AUTOMATIC_TAX"),
                "{label}: unexpected pass error: {pass_err}"
            );

            let pass_wrap_err = create_pass_payment_element_tracked(
                cfg_case,
                CheckoutPassPlan::Annual1Yr,
                None,
                None,
            )
            .await
            .expect_err("pass wrapper must fail closed with automatic_tax");
            assert!(pass_wrap_err.to_string().contains("STRIPE_AUTOMATIC_TAX"));

            let renew_err = create_renew_payment_element_tracked(
                cfg_case,
                "AKIA1234567890ABCDEF",
                CheckoutPassPlan::Annual1Yr,
                Some("cus_tax_parity_1"),
                true,
                None,
            )
            .await
            .expect_err("renew Payment Element must fail closed with automatic_tax");
            assert!(
                renew_err.contains("STRIPE_AUTOMATIC_TAX"),
                "{label}: unexpected renew error: {renew_err}"
            );

            let topup_err = create_topup_payment_element_tracked(
                cfg_case,
                "AKIA1234567890ABCDEF",
                0,
                Some("cus_tax_parity_1"),
                true,
                None,
            )
            .await
            .expect_err("topup Payment Element must fail closed before validation/HTTP");
            assert!(
                topup_err.contains("STRIPE_AUTOMATIC_TAX"),
                "{label}: unexpected topup error: {topup_err}"
            );
        }

        assert!(
            captured.lock().unwrap().is_empty(),
            "automatic_tax Payment Element rejections must emit zero outbound Stripe HTTP requests: {:?}",
            *captured.lock().unwrap()
        );

        create_checkout_session_with_locale_and_invite_tracked(
            &test_cfg,
            crate::i18n::SiteLocale::En,
            None,
            None,
        )
        .await
        .unwrap();
        create_pass_checkout_session_with_locale_and_invite_tracked(
            &test_cfg,
            CheckoutPassPlan::Starter6Mo,
            crate::i18n::SiteLocale::En,
            None,
            None,
        )
        .await
        .unwrap();
        create_renew_checkout_session_with_auth_plan_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Annual1Yr,
            Some("cus_tax_parity_1"),
            true,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();
        create_topup_checkout_session_with_auth_quantity_and_locale_tracked(
            &test_cfg,
            "AKIA1234567890ABCDEF",
            1,
            Some("cus_tax_parity_1"),
            true,
            crate::i18n::SiteLocale::En,
            None,
        )
        .await
        .unwrap();

        let checkout_reqs = captured.lock().unwrap().clone();
        assert_eq!(checkout_reqs.len(), 4);
        for (path, body) in &checkout_reqs {
            assert_eq!(path, "/v1/checkout/sessions");
            assert!(
                body.contains("automatic_tax%5Benabled%5D=true"),
                "Hosted Checkout must keep automatic_tax[enabled]=true: {body}"
            );
        }

        // Flipping automatic_tax off restores publishable key availability and all four creators.
        captured.lock().unwrap().clear();
        let mut tax_off_cfg = test_cfg.clone();
        tax_off_cfg.automatic_tax = false;
        let mut live_tax_off_cfg = live_cfg.clone();
        live_tax_off_cfg.automatic_tax = false;

        assert_eq!(
            tax_off_cfg.sanitized_publishable_key().as_deref(),
            Some("pk_test_TaxParityValidKey123456")
        );
        assert!(tax_off_cfg.has_valid_publishable_key());
        assert_eq!(
            live_tax_off_cfg.sanitized_publishable_key().as_deref(),
            Some("pk_live_TaxParityLiveKey123456")
        );
        assert!(live_tax_off_cfg.has_valid_publishable_key());

        let sub_pe =
            create_subscription_payment_element_with_invite_tracked(&tax_off_cfg, None, None, None)
                .await
                .expect("subscription Payment Element must succeed when automatic_tax is false");
        assert_eq!(sub_pe.publishable_key, "pk_test_TaxParityValidKey123456");

        let pass_pe = create_pass_payment_element_with_invite_tracked(
            &tax_off_cfg,
            CheckoutPassPlan::Starter6Mo,
            None,
            None,
            None,
        )
        .await
        .expect("pass Payment Element must succeed when automatic_tax is false");
        assert_eq!(pass_pe.publishable_key, "pk_test_TaxParityValidKey123456");

        let renew_pe = create_renew_payment_element_tracked(
            &tax_off_cfg,
            "AKIA1234567890ABCDEF",
            CheckoutPassPlan::Starter6Mo,
            Some("cus_tax_parity_1"),
            true,
            None,
        )
        .await
        .expect("renew Payment Element must succeed when automatic_tax is false");
        assert_eq!(renew_pe.publishable_key, "pk_test_TaxParityValidKey123456");

        let topup_pe = create_topup_payment_element_tracked(
            &tax_off_cfg,
            "AKIA1234567890ABCDEF",
            1,
            Some("cus_tax_parity_1"),
            true,
            None,
        )
        .await
        .expect("topup Payment Element must succeed when automatic_tax is false");
        assert_eq!(topup_pe.publishable_key, "pk_test_TaxParityValidKey123456");

        assert!(
            !captured.lock().unwrap().is_empty(),
            "expected outbound Stripe requests when automatic_tax is false"
        );

        srv.abort();
    }

    #[test]
    fn automatic_tax_preserves_publishable_key_syntax_and_mode_validation() {
        let base_prod = || {
            let mut c = cfg();
            c.secret_key = Some(shared_secret("sk_live_ProdValidKey1234567890"));
            c.webhook_secret = Some(shared_secret("whsec_ProdValidWebhook1234567890"));
            c.price_id = Some("price_prod_annual_1".into());
            c.topup_price_id = Some("price_prod_topup_1".into());
            c.site_url = "https://s3nomi.net".into();
            c.automatic_tax = true;
            c
        };

        let mut valid_prod = base_prod();
        valid_prod.publishable_key = Some("pk_live_ProdValidPubKey1234567890".into());
        assert!(valid_prod.validate_production().is_empty());
        assert!(valid_prod.sanitized_publishable_key().is_none());

        let mut malformed_pk = base_prod();
        malformed_pk.publishable_key = Some("not_a_stripe_publishable_key".into());
        assert!(
            malformed_pk
                .validate()
                .iter()
                .any(|e| e.contains("STRIPE_PUBLISHABLE_KEY")),
            "expected malformed pk rejection in validate(): {:?}",
            malformed_pk.validate()
        );
        assert!(
            malformed_pk
                .validate_production()
                .iter()
                .any(|e| e.contains("STRIPE_PUBLISHABLE_KEY")),
            "expected malformed pk rejection in validate_production(): {:?}",
            malformed_pk.validate_production()
        );

        let mut live_sk_test_pk = base_prod();
        live_sk_test_pk.publishable_key = Some("pk_test_MismatchedInProd1234567890".into());
        assert!(
            live_sk_test_pk
                .validate()
                .iter()
                .any(|e| e.contains("does not match live STRIPE_SECRET_KEY")),
            "expected pk_test_/sk_live_ mismatch in validate(): {:?}",
            live_sk_test_pk.validate()
        );
        assert!(
            live_sk_test_pk
                .validate_production()
                .iter()
                .any(|e| e.contains("STRIPE_PUBLISHABLE_KEY")),
            "expected pk_test_/sk_live_ mismatch in validate_production(): {:?}",
            live_sk_test_pk.validate_production()
        );

        let mut test_sk_live_pk = base_prod();
        test_sk_live_pk.secret_key = Some(shared_secret("sk_test_SandboxKey1234567890"));
        test_sk_live_pk.publishable_key = Some("pk_live_MismatchedWithTestSk123456".into());
        assert!(
            test_sk_live_pk
                .validate()
                .iter()
                .any(|e| e.contains("does not match test STRIPE_SECRET_KEY")),
            "expected pk_live_/sk_test_ mismatch in validate(): {:?}",
            test_sk_live_pk.validate()
        );

        let mut valid_devnet = base_prod();
        valid_devnet.devnet_sandbox = true;
        valid_devnet.secret_key = Some(shared_secret("sk_test_DevnetSandboxKey123456"));
        valid_devnet.publishable_key = Some("pk_test_DevnetSandboxPub12345678".into());
        assert!(valid_devnet.validate_production_devnet_alpha().is_empty());
        assert!(valid_devnet.sanitized_publishable_key().is_none());

        let mut devnet_live_pk = valid_devnet.clone();
        devnet_live_pk.publishable_key = Some("pk_live_ForbiddenInDevnet12345678".into());
        assert!(
            devnet_live_pk
                .validate()
                .iter()
                .any(|e| e.contains("refusing pk_live_ in devnet")),
            "expected pk_live_ rejection in devnet validate(): {:?}",
            devnet_live_pk.validate()
        );
        assert!(
            devnet_live_pk
                .validate_production_devnet_alpha()
                .iter()
                .any(|e| e.contains("refusing pk_live_ in devnet")),
            "expected pk_live_ rejection in devnet alpha validation: {:?}",
            devnet_live_pk.validate_production_devnet_alpha()
        );

        let mut devnet_malformed_pk = valid_devnet;
        devnet_malformed_pk.publishable_key = Some("pk_test_bad space key".into());
        assert!(
            devnet_malformed_pk
                .validate_production_devnet_alpha()
                .iter()
                .any(|e| e.contains("STRIPE_PUBLISHABLE_KEY")),
            "expected malformed pk rejection in devnet alpha validation: {:?}",
            devnet_malformed_pk.validate_production_devnet_alpha()
        );
    }
}
