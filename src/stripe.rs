//! Stripe integration: Checkout Session creation and webhook verification.
//! Uses Stripe's REST API directly so the dependency surface stays small.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::app::{PRICE_USD, QUOTA_GB};

#[derive(Clone)]
pub struct StripeConfig {
    pub secret_key: Option<String>,
    pub webhook_secret: Option<String>,
    pub site_url: String,
    /// Optional pre-created Stripe Price id; otherwise inline price_data is used.
    pub price_id: Option<String>,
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
        if let Some(id) = self.price_id.as_deref() {
            if !id.starts_with("price_") {
                problems.push("STRIPE_PRICE_ID must start with price_".into());
            }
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
        if let Some(k) = self.secret_key.as_deref() {
            if k.starts_with("sk_test_") || k.starts_with("rk_test_") {
                problems.push("STRIPE_SECRET_KEY is a test-mode key in production".into());
            }
        }
        problems
    }
}

/// Creates a subscription Checkout Session and returns its hosted URL.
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
        ("metadata[quota_gb]".into(), QUOTA_GB.to_string()),
        ("subscription_data[metadata][quota_gb]".into(), QUOTA_GB.to_string()),
    ];
    match &cfg.price_id {
        Some(id) => form.push(("line_items[0][price]".into(), id.clone())),
        None => {
            let p = "line_items[0][price_data]";
            form.extend([
                (format!("{p}[currency]"), "usd".into()),
                (format!("{p}[unit_amount]"), (PRICE_USD * 100).to_string()),
                (format!("{p}[recurring][interval]"), "year".into()),
                (format!("{p}[product_data][name]"), format!("S3nomi {QUOTA_GB} GB annual")),
                (
                    format!("{p}[product_data][description]"),
                    "S3-compatible private storage; funds verified seL4 node development".into(),
                ),
            ]);
        }
    }

    let resp = reqwest::Client::new()
        .post("https://api.stripe.com/v1/checkout/sessions")
        .bearer_auth(key)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("stripe request failed: {e}"))?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.map_err(|e| format!("bad stripe response: {e}"))?;
    if !status.is_success() {
        return Err(format!("stripe error {status}: {}", body["error"]["message"]));
    }
    body["url"].as_str().map(str::to_owned).ok_or_else(|| "no url in session".into())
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
    if (now_unix - ts).abs() > 300 {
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
    fn rejects_tampered_wrong_secret_and_stale() {
        let h = sign("whsec_x", 1000, b"{}");
        assert!(!verify_signature("whsec_x", &h, b"{ }", 1100));
        assert!(!verify_signature("other", &h, b"{}", 1100));
        assert!(!verify_signature("whsec_x", &h, b"{}", 2000));
        assert!(!verify_signature("whsec_x", "garbage", b"{}", 1100));
    }

    fn cfg() -> StripeConfig {
        StripeConfig {
            secret_key: Some("sk_live_x".into()),
            webhook_secret: Some("whsec_x".into()),
            site_url: "https://s3nomi.example".into(),
            price_id: None,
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
        let p = c.validate_production();
        assert!(p.iter().any(|m| m.contains("test-mode")));
        assert!(p.iter().any(|m| m.contains("STRIPE_WEBHOOK_SECRET")));
        assert!(p.iter().any(|m| m.contains("https://")));
        assert!(p.iter().any(|m| m.contains("localhost")));
    }
}
