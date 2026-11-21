//! Stripe integration: Checkout Session creation, webhook signature verification,
//! and checkout/renewal event normalization.
//! Uses Stripe's REST API directly with bounded HTTP timeouts so the dependency surface stays small.

use std::sync::OnceLock;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::app::{MONTHLY_QUOTA_GB, PRICE_USD, QUOTA_GB, TOPUP_PRICE_USD, TOPUP_QUOTA_GB};

const STRIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STRIPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

fn http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(STRIPE_CONNECT_TIMEOUT)
                .timeout(STRIPE_REQUEST_TIMEOUT)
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
    /// Optional pre-created Stripe Price id for the annual plan; otherwise inline price_data is used.
    pub price_id: Option<String>,
    /// Optional pre-created Stripe Price id for the 10 GB top-up; otherwise inline price_data is used.
    pub topup_price_id: Option<String>,
    pub orders_path: String,
}

impl StripeConfig {
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Self {
            secret_key: get("STRIPE_SECRET_KEY"),
            webhook_secret: get("STRIPE_WEBHOOK_SECRET"),
            site_url: get("SITE_URL")
                .unwrap_or_else(|| "http://127.0.0.1:3000".into())
                .trim_end_matches('/')
                .to_string(),
            price_id: get("STRIPE_PRICE_ID"),
            topup_price_id: get("STRIPE_TOPUP_PRICE_ID"),
            orders_path: get("ORDERS_FILE").unwrap_or_else(|| "data/orders.jsonl".into()),
        }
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
            Some(k) if !(k.starts_with("sk_") || k.starts_with("rk_")) => {
                problems.push("STRIPE_SECRET_KEY must start with sk_ or rk_".into())
            }
            _ => {}
        }
        match self.webhook_secret.as_deref() {
            None => problems.push("STRIPE_WEBHOOK_SECRET is not set".into()),
            Some(k) if !k.starts_with("whsec_") => {
                problems.push("STRIPE_WEBHOOK_SECRET must start with whsec_".into())
            }
            _ => {}
        }
        if let Some(id) = self.price_id.as_deref()
            && !id.starts_with("price_")
        {
            problems.push("STRIPE_PRICE_ID must start with price_".into());
        }
        if let Some(id) = self.topup_price_id.as_deref()
            && !id.starts_with("price_")
        {
            problems.push("STRIPE_TOPUP_PRICE_ID must start with price_".into());
        }
        if !(self.site_url.starts_with("http://") || self.site_url.starts_with("https://")) {
            problems.push("SITE_URL must start with http:// or https://".into());
        }
        problems
    }

    /// Extra checks that only make sense in production.
    pub fn validate_production(&self) -> Vec<String> {
        let mut problems = self.validate();
        if !self.site_url.starts_with("https://") {
            problems.push("SITE_URL must be https:// in production".into());
        }
        if self.site_url.contains("127.0.0.1") || self.site_url.contains("localhost") {
            problems.push("SITE_URL points at localhost in production".into());
        }
        if let Some(k) = self.secret_key.as_deref()
            && (k.starts_with("sk_test_") || k.starts_with("rk_test_"))
        {
            problems.push("STRIPE_SECRET_KEY is a test-mode key in production".into());
        }
        problems
    }
}

/// Creates a subscription Checkout Session ($89/year for 8.4 GB/month, 100 GB/year) and returns its hosted URL.
pub async fn create_checkout_session(cfg: &StripeConfig) -> Result<String, String> {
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
        Some(id) => form.push(("line_items[0][price]".into(), id.clone())),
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

    send_checkout_form(key, &form).await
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
        Some(id) => form.push(("line_items[0][price]".into(), id.clone())),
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

    send_checkout_form(key, &form).await
}

/// Outcome of inspecting a Checkout Session via Stripe's REST API.
#[derive(Debug, Clone)]
pub enum CheckoutSessionLookup {
    /// Session is paid (`"paid"` or `"no_payment_required"`, e.g. 100% promo code) and ready to provision.
    Paid(serde_json::Value),
    /// Checkout completed (`status == "complete"`), but asynchronous bank/SEPA/ACH settlement is still `"unpaid"`.
    AwaitingAsyncPayment(serde_json::Value),
    /// Session does not exist, was abandoned/open, or `STRIPE_SECRET_KEY` is unconfigured.
    NotFound,
}

/// Fetches a Checkout Session by `session_id` from Stripe's REST API when `STRIPE_SECRET_KEY` is configured,
/// distinguishing settled sessions (`"paid"` / `"no_payment_required"`) from completed async-payment sessions
/// (`status == "complete"` with `payment_status == "unpaid"`).
pub async fn fetch_checkout_session_status(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<CheckoutSessionLookup, String> {
    let sid = session_id.trim();
    if sid.is_empty()
        || sid.len() > 128
        || !sid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Ok(CheckoutSessionLookup::NotFound);
    }
    let Some(key) = cfg.secret_key.as_ref() else {
        return Ok(CheckoutSessionLookup::NotFound);
    };
    let url = format!("https://api.stripe.com/v1/checkout/sessions/{sid}");
    let resp = http_client()?
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| format!("stripe session fetch failed: {e}"))?;
    if !resp.status().is_success() {
        return Ok(CheckoutSessionLookup::NotFound);
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("bad stripe session response: {e}"))?;
    classify_checkout_session_json(body)
}

pub(crate) fn classify_checkout_session_json(
    body: serde_json::Value,
) -> Result<CheckoutSessionLookup, String> {
    match body["payment_status"].as_str() {
        Some("paid") | Some("no_payment_required") => Ok(CheckoutSessionLookup::Paid(body)),
        Some("unpaid") if body["status"].as_str() == Some("complete") => {
            Ok(CheckoutSessionLookup::AwaitingAsyncPayment(body))
        }
        _ => Ok(CheckoutSessionLookup::NotFound),
    }
}

/// Fetches a Checkout Session by `session_id` from Stripe's REST API when `STRIPE_SECRET_KEY` is configured,
/// returning `Some(session_json)` only if `payment_status` is `"paid"` or `"no_payment_required"`.
pub async fn fetch_paid_checkout_session(
    cfg: &StripeConfig,
    session_id: &str,
) -> Result<Option<serde_json::Value>, String> {
    match fetch_checkout_session_status(cfg, session_id).await? {
        CheckoutSessionLookup::Paid(body) => Ok(Some(body)),
        CheckoutSessionLookup::AwaitingAsyncPayment(_) | CheckoutSessionLookup::NotFound => {
            Ok(None)
        }
    }
}

async fn send_checkout_form(key: &str, form: &[(String, String)]) -> Result<String, String> {
    let resp = http_client()?
        .post("https://api.stripe.com/v1/checkout/sessions")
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

/// Normalizes a Stripe Checkout Session JSON object into a `pending_provisioning` order queue record.
pub fn normalize_checkout_session_order_record(
    event_id: &str,
    s: &serde_json::Value,
    fallback_session_id: Option<&str>,
) -> serde_json::Value {
    let order_type = s["metadata"]["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("subscription");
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
    let session_id = str_or_obj_id(s).or(fallback_session_id);
    serde_json::json!({
        "event_id": event_id,
        "session_id": session_id,
        "order_type": order_type,
        "access_key_id": access_key_id,
        "email": email,
        "customer": customer,
        "subscription": subscription,
        "quota_gb": s["metadata"]["quota_gb"],
        "monthly_quota_gb": s["metadata"]["monthly_quota_gb"],
        "status": "pending_provisioning",
    })
}

/// Extracts delayed/asynchronous checkout session state changes that should NOT yet trigger provisioning:
/// - `checkout.session.completed` with `payment_status == "unpaid"` -> `("cs_...", order_type, "awaiting_payment")`
/// - `checkout.session.async_payment_failed` -> `("cs_...", order_type, "failed")`
pub fn extract_async_checkout_payment_state(
    event: &serde_json::Value,
) -> Option<(String, String, &'static str)> {
    let event_type = event["type"].as_str()?;
    let s = &event["data"]["object"];
    let session_id = str_or_obj_id(s)?.to_owned();
    let order_type = s["metadata"]["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("subscription")
        .to_owned();
    match event_type {
        "checkout.session.completed"
            if s.get("payment_status").and_then(serde_json::Value::as_str) == Some("unpaid") =>
        {
            Some((session_id, order_type, "awaiting_payment"))
        }
        "checkout.session.async_payment_failed" => Some((session_id, order_type, "failed")),
        _ => None,
    }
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

    match event_type {
        "checkout.session.completed" | "checkout.session.async_payment_succeeded" => {
            let s = &event["data"]["object"];
            if event_type == "checkout.session.completed" {
                match s.get("payment_status").and_then(serde_json::Value::as_str) {
                    Some("paid") | Some("no_payment_required") => {}
                    _ => return Ok(None),
                }
            }
            let record = normalize_checkout_session_order_record(event_id, s, None);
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
        c.topup_price_id = Some("bad_id".into());
        let p = c.validate_production();
        assert!(p.iter().any(|m| m.contains("test-mode")));
        assert!(p.iter().any(|m| m.contains("STRIPE_WEBHOOK_SECRET")));
        assert!(p.iter().any(|m| m.contains("https://")));
        assert!(p.iter().any(|m| m.contains("localhost")));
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
            "payment_status": "no_payment_required"
        }))
        .unwrap();
        assert!(matches!(promo_paid, CheckoutSessionLookup::Paid(_)));

        let sepa_unpaid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_sepa_1",
            "status": "complete",
            "payment_status": "unpaid"
        }))
        .unwrap();
        assert!(matches!(
            sepa_unpaid,
            CheckoutSessionLookup::AwaitingAsyncPayment(_)
        ));

        let open_unpaid = classify_checkout_session_json(serde_json::json!({
            "id": "cs_open_1",
            "status": "open",
            "payment_status": "unpaid"
        }))
        .unwrap();
        assert!(matches!(open_unpaid, CheckoutSessionLookup::NotFound));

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
}
