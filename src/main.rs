#[cfg(feature = "ssr")]
mod server {
    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
        response::Redirect,
        routing::{get, post},
    };
    use leptos::config::Env;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, generate_route_list};
    use s3nomi_site::{
        app::{App, shell},
        orders::OrderQueue,
        stripe::{self, StripeConfig},
    };
    use tower_http::set_header::SetResponseHeaderLayer;

    #[derive(Clone)]
    struct AppState {
        leptos: LeptosOptions,
        stripe: StripeConfig,
        orders: OrderQueue,
    }

    /// Short id shown to the customer and logged next to the real error, so
    /// support can find the cause without exposing Stripe's message.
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

    fn url_decode(input: &str) -> String {
        let mut bytes = Vec::with_capacity(input.len());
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
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn parse_query_or_form_field(encoded: &str, key: &str) -> Option<String> {
        for pair in encoded.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && url_decode(k.trim()) == key
            {
                return Some(url_decode(v.trim()));
            }
        }
        None
    }

    /// Validates `access_key_id` (and optional `secret_access_key`) against the local `s3nomi` daemon
    /// if `S3NOMI_ADMIN_TOKEN` / `S3NOMI_METRICS_TOKEN` is configured. Returns `true` if valid or if
    /// no local admin token is configured, and `false` if `s3nomi` rejected the key with `400 Bad Request`.
    async fn validate_key_against_s3nomi(
        access_key_id: &str,
        secret_access_key: Option<&str>,
    ) -> bool {
        let token = std::env::var("S3NOMI_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("S3NOMI_METRICS_TOKEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        let Some(token) = token else {
            return true;
        };
        let admin_url = std::env::var("S3NOMI_ADMIN_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8080".into());
        let endpoint = format!(
            "{}/_s3nomi/admin/onboard",
            admin_url.trim_end_matches('/')
        );
        let mut payload = serde_json::json!({
            "order_type": "validate_key",
            "access_key": access_key_id.trim(),
        });
        if let Some(sk) = secret_access_key.map(str::trim).filter(|s| !s.is_empty()) {
            payload["secret_key"] = serde_json::json!(sk);
        }
        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
        else {
            return true;
        };
        !matches!(
            client
                .post(&endpoint)
                .bearer_auth(token.trim())
                .json(&payload)
                .send()
                .await,
            Ok(resp) if resp.status() == reqwest::StatusCode::BAD_REQUEST
        )
    }

    async fn checkout(State(st): State<AppState>) -> Redirect {
        match stripe::create_checkout_session(&st.stripe).await {
            Ok(url) => Redirect::to(&url),
            Err(e) => {
                let reference = error_ref();
                tracing::error!(error_ref = %reference, "checkout failed: {e}");
                Redirect::to(&format!("/pricing?error=1&ref={reference}"))
            }
        }
    }

    async fn checkout_topup(
        State(st): State<AppState>,
        body: Bytes,
    ) -> Redirect {
        let form_str = String::from_utf8_lossy(&body);
        let ak = parse_query_or_form_field(&form_str, "access_key_id")
            .unwrap_or_default();
        let sk = parse_query_or_form_field(&form_str, "secret_access_key")
            .filter(|s| !s.trim().is_empty());
        let ak_trimmed = ak.trim();
        if !stripe::is_valid_access_key_id(ak_trimmed) {
            return Redirect::to("/pricing?topup_error=invalid_key");
        }
        if !validate_key_against_s3nomi(ak_trimmed, sk.as_deref()).await {
            return Redirect::to("/pricing?topup_error=invalid_key");
        }
        match stripe::create_topup_checkout_session(&st.stripe, ak_trimmed).await {
            Ok(url) => Redirect::to(&url),
            Err(e) => {
                let reference = error_ref();
                tracing::error!(error_ref = %reference, "top-up checkout failed: {e}");
                Redirect::to(&format!("/pricing?error=1&ref={reference}"))
            }
        }
    }

    async fn webhook(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> StatusCode {
        let Some(secret) = st.stripe.webhook_secret.as_deref() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let sig = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or("");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !stripe::verify_signature(secret, sig, &body, now) {
            return StatusCode::BAD_REQUEST;
        }
        let Ok(event) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return StatusCode::BAD_REQUEST;
        };
        if event["type"] == "checkout.session.completed" {
            let s = &event["data"]["object"];
            let order_type = s["metadata"]["order_type"]
                .as_str()
                .unwrap_or("subscription");
            let access_key_id = s["metadata"]["access_key_id"]
                .as_str()
                .or_else(|| s["client_reference_id"].as_str())
                .filter(|v| !v.trim().is_empty());
            let record = serde_json::json!({
                "event_id": event["id"],
                "session_id": s["id"],
                "order_type": order_type,
                "access_key_id": access_key_id,
                "email": s["customer_details"]["email"],
                "customer": s["customer"],
                "subscription": s["subscription"],
                "quota_gb": s["metadata"]["quota_gb"],
                "monthly_quota_gb": s["metadata"]["monthly_quota_gb"],
                "status": "pending_provisioning",
            });
            let Some(event_id) = event["id"].as_str() else {
                return StatusCode::BAD_REQUEST;
            };
            // Operator provisions via s3nomi's `s3nomi-onboard` tool from this queue.
            // A single writer task serializes appends and ignores replays.
            if let Err(e) = st.orders.append(event_id.to_owned(), &record).await {
                tracing::error!("cannot record order {event_id}: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR; // Stripe will retry
            }
        }
        StatusCode::OK
    }

    async fn order_status_api(
        State(st): State<AppState>,
        uri: axum::http::Uri,
    ) -> (StatusCode, HeaderMap, axum::Json<serde_json::Value>) {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        let sid_owned = uri
            .query()
            .and_then(|q| parse_query_or_form_field(q, "session_id"))
            .unwrap_or_default();
        let sid = sid_owned.trim();
        if sid.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                headers,
                axum::Json(serde_json::json!({ "status": "missing_session_id" })),
            );
        }
        if let Some(res) = s3nomi_site::orders::find_provisioned_result(&st.stripe.orders_path, sid) {
            return (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({
                    "status": "provisioned",
                    "order_type": res["order_type"],
                    "tenant_id": res["tenant_id"],
                    "bucket": res["bucket"],
                    "access_key": res["access_key"],
                    "secret_key": res["secret_key"],
                    "endpoint_url": res["endpoint_url"],
                    "quota_gb": res["quota_gb"],
                    "monthly_quota_bytes": res["monthly_quota_bytes"],
                    "yearly_quota_bytes": res["yearly_quota_bytes"],
                })),
            );
        }
        if s3nomi_site::orders::find_pending_order(&st.stripe.orders_path, sid).is_some() {
            return (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "pending" })),
            );
        }
        if let Ok(Some(s)) = stripe::fetch_paid_checkout_session(&st.stripe, sid).await {
            let order_type = s["metadata"]["order_type"]
                .as_str()
                .unwrap_or("subscription");
            let access_key_id = s["metadata"]["access_key_id"]
                .as_str()
                .or_else(|| s["client_reference_id"].as_str())
                .filter(|v| !v.trim().is_empty());
            let evt_id = format!("evt_sync_{sid}");
            let record = serde_json::json!({
                "event_id": evt_id,
                "session_id": sid,
                "order_type": order_type,
                "access_key_id": access_key_id,
                "email": s["customer_details"]["email"],
                "customer": s["customer"],
                "subscription": s["subscription"],
                "quota_gb": s["metadata"]["quota_gb"],
                "monthly_quota_gb": s["metadata"]["monthly_quota_gb"],
                "status": "pending_provisioning",
            });
            let _ = st.orders.append(evt_id, &record).await;
            return (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "pending" })),
            );
        }
        (
            StatusCode::OK,
            headers,
            axum::Json(serde_json::json!({ "status": "not_found" })),
        )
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
        let routes = generate_route_list(App);
        let stripe_cfg = StripeConfig::from_env();
        let production = !matches!(leptos_options.env, Env::DEV);
        let problems = if production {
            stripe_cfg.validate_production()
        } else {
            stripe_cfg.validate()
        };
        if !problems.is_empty() {
            for p in &problems {
                if production {
                    tracing::error!("configuration error: {p}");
                } else {
                    tracing::warn!("configuration (dev mode, continuing): {p}");
                }
            }
            if production {
                eprintln!(
                    "refusing to start: fix the configuration errors above \
                     (set LEPTOS_ENV=DEV to run locally without Stripe)"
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
        let state = AppState { leptos: leptos_options.clone(), stripe: stripe_cfg, orders };

        let hdr = |n: &'static str, v: &'static str| {
            SetResponseHeaderLayer::if_not_present(
                HeaderName::from_static(n),
                HeaderValue::from_static(v),
            )
        };

        let app = Router::new()
            .route("/checkout", post(checkout))
            .route("/checkout/topup", post(checkout_topup))
            .route("/stripe/webhook", post(webhook))
            .route("/api/order-status", get(order_status_api))
            .route("/healthz", get(|| async { "ok" }))
            .leptos_routes(&state, routes, {
                let o = leptos_options.clone();
                move || shell(o.clone())
            })
            .fallback(leptos_axum::file_and_error_handler::<AppState, _>(shell))
            .layer(hdr("x-content-type-options", "nosniff"))
            .layer(hdr("referrer-policy", "strict-origin-when-cross-origin"))
            .layer(hdr("x-frame-options", "DENY"))
            .layer(hdr(
                "permissions-policy",
                "camera=(), microphone=(), geolocation=()",
            ))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
        tracing::info!("listening on http://{addr}");
        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .expect("server");
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    server::run().await;
}

#[cfg(not(feature = "ssr"))]
fn main() {}
