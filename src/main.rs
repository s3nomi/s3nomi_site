#[cfg(feature = "ssr")]
mod server {
    use std::sync::OnceLock;
    use std::time::Duration;

    use axum::{
        Router,
        body::Bytes,
        extract::{DefaultBodyLimit, State},
        http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
        response::Redirect,
        routing::{get, post},
    };
    use leptos::config::Env;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes, generate_route_list};
    use s3nomi_site::{
        app::{App, shell},
        orders::{self, OrderQueue},
        stripe::{self, StripeConfig},
    };
    use tower_http::set_header::SetResponseHeaderLayer;
    use zeroize::{Zeroize, Zeroizing};

    const MAX_CHECKOUT_FORM_BYTES: usize = 8 * 1024;
    const MAX_STRIPE_WEBHOOK_BYTES: usize = 256 * 1024;

    #[derive(Clone)]
    pub(crate) struct AdminAuthConfig {
        pub(crate) admin_url: String,
        pub(crate) admin_token: Option<Zeroizing<String>>,
    }

    impl AdminAuthConfig {
        pub(crate) fn from_env() -> Self {
            let admin_url = std::env::var("S3NOMI_ADMIN_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "http://127.0.0.1:8080".into());
            let admin_token = std::env::var("S3NOMI_ADMIN_TOKEN")
                .ok()
                .map(Zeroizing::new)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("S3NOMI_METRICS_TOKEN")
                        .ok()
                        .map(Zeroizing::new)
                        .filter(|s| !s.trim().is_empty())
                });
            Self {
                admin_url,
                admin_token,
            }
        }
    }

    #[derive(Clone)]
    pub(crate) struct AppState {
        pub(crate) leptos: LeptosOptions,
        pub(crate) stripe: StripeConfig,
        pub(crate) orders: OrderQueue,
        pub(crate) admin: AdminAuthConfig,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum KeyValidationOutcome {
        Valid,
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
        let Some(ref token) = admin.admin_token else {
            return KeyValidationOutcome::ServiceUnavailable(
                "S3NOMI_ADMIN_TOKEN / S3NOMI_METRICS_TOKEN is not configured".into(),
            );
        };
        let endpoint = format!(
            "{}/_s3nomi/admin/onboard",
            admin.admin_url.trim().trim_end_matches('/')
        );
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
            .bearer_auth(token.trim())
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
                    orders::zeroize_json_value(&mut json);
                    if is_ok {
                        KeyValidationOutcome::Valid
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
        match stripe::create_checkout_session(&st.stripe).await {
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
        match validation {
            KeyValidationOutcome::Valid => {}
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

    pub(crate) async fn webhook(
        State(st): State<AppState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let Some(secret) = st.stripe.webhook_secret.as_deref() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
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
        let Ok(event) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return StatusCode::BAD_REQUEST;
        };
        let extracted = match stripe::extract_webhook_order_record(&event) {
            Ok(v) => v,
            Err(reason) => {
                tracing::warn!("rejected malformed Stripe webhook payload: {reason}");
                return StatusCode::BAD_REQUEST;
            }
        };
        if let Some((event_id, record)) = extracted
            && let Err(e) = st.orders.append(event_id.clone(), &record).await
        {
            tracing::error!("cannot record order {event_id}: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR; // Stripe will retry
        }
        StatusCode::OK
    }

    pub(crate) async fn order_status_api(
        State(st): State<AppState>,
        uri: axum::http::Uri,
    ) -> (StatusCode, HeaderMap, axum::Json<serde_json::Value>) {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        headers.insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        );
        let sid_owned = uri
            .query()
            .and_then(|q| parse_query_or_form_field_zeroizing(q, "session_id"))
            .map(|z| z.as_str().to_string())
            .unwrap_or_default();
        let sid = sid_owned.trim();
        if sid.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                headers,
                axum::Json(serde_json::json!({ "status": "missing_session_id" })),
            );
        }
        if !orders::is_valid_lookup_id(sid) {
            return (
                StatusCode::BAD_REQUEST,
                headers,
                axum::Json(serde_json::json!({ "status": "invalid_session_id" })),
            );
        }
        if let Some(mut res) =
            orders::find_provisioned_result(&st.stripe.orders_path, sid)
        {
            let secret_redacted = res["secret_key"].is_null()
                || res["secret_key"].as_str().is_some_and(str::is_empty);
            let out = serde_json::json!({
                "status": "provisioned",
                "order_type": res["order_type"],
                "tenant_id": res["tenant_id"],
                "bucket": res["bucket"],
                "access_key": res["access_key"],
                "secret_key": res["secret_key"],
                "secret_key_redacted": secret_redacted,
                "endpoint_url": res["endpoint_url"],
                "quota_gb": res["quota_gb"],
                "monthly_quota_bytes": res["monthly_quota_bytes"],
                "yearly_quota_bytes": res["yearly_quota_bytes"],
            });
            orders::zeroize_json_value(&mut res);
            return (StatusCode::OK, headers, axum::Json(out));
        }
        // Check `.failed` BEFORE `orders.jsonl` since `orders.jsonl` is append-only!
        if orders::find_failed_order(&st.stripe.orders_path, sid).is_some() {
            return (
                StatusCode::OK,
                headers,
                axum::Json(serde_json::json!({ "status": "failed" })),
            );
        }
        if orders::find_pending_order(&st.stripe.orders_path, sid).is_some() {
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

    #[cfg(test)]
    pub(crate) fn build_api_router(state: AppState) -> Router {
        let hdr = |n: &'static str, v: &'static str| {
            SetResponseHeaderLayer::if_not_present(
                HeaderName::from_static(n),
                HeaderValue::from_static(v),
            )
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
                "/stripe/webhook",
                post(webhook).layer(DefaultBodyLimit::max(MAX_STRIPE_WEBHOOK_BYTES)),
            )
            .route("/api/order-status", get(order_status_api))
            .route("/healthz", get(|| async { "ok" }))
            .layer(hdr("x-content-type-options", "nosniff"))
            .layer(hdr("referrer-policy", "strict-origin-when-cross-origin"))
            .layer(hdr("x-frame-options", "DENY"))
            .layer(hdr(
                "permissions-policy",
                "camera=(), microphone=(), geolocation=()",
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
        let routes = generate_route_list(App);
        let stripe_cfg = StripeConfig::from_env();
        let admin_cfg = AdminAuthConfig::from_env();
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
        let orders_for_shutdown = orders.clone();
        let state = AppState {
            leptos: leptos_options.clone(),
            stripe: stripe_cfg.clone(),
            orders: orders.clone(),
            admin: admin_cfg,
        };

        let hdr = |n: &'static str, v: &'static str| {
            SetResponseHeaderLayer::if_not_present(
                HeaderName::from_static(n),
                HeaderValue::from_static(v),
            )
        };

        let orders_ctx = orders.clone();
        let stripe_ctx = stripe_cfg.clone();
        let app = Router::new()
            .route(
                "/checkout",
                post(checkout).layer(DefaultBodyLimit::max(MAX_CHECKOUT_FORM_BYTES)),
            )
            .route(
                "/checkout/topup",
                post(checkout_topup).layer(DefaultBodyLimit::max(MAX_CHECKOUT_FORM_BYTES)),
            )
            .route(
                "/stripe/webhook",
                post(webhook).layer(DefaultBodyLimit::max(MAX_STRIPE_WEBHOOK_BYTES)),
            )
            .route("/api/order-status", get(order_status_api))
            .route("/healthz", get(|| async { "ok" }))
            .leptos_routes_with_context(
                &state,
                routes,
                move || {
                    provide_context(orders_ctx.clone());
                    provide_context(stripe_ctx.clone());
                },
                {
                    let o = leptos_options.clone();
                    move || shell(o.clone())
                },
            )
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
                    price_id: None,
                    topup_price_id: None,
                    orders_path: orders_path.into(),
                },
                orders,
                admin: AdminAuthConfig {
                    admin_url: admin_url.into(),
                    admin_token: admin_token.map(|s| Zeroizing::new(s.into())),
                },
            }
        }

        #[tokio::test]
        async fn validate_key_fails_closed_on_missing_token_401_403_503_and_unreachable() {
            // 1. Missing admin token -> ServiceUnavailable (NEVER fail-open!)
            let missing_cfg = AdminAuthConfig {
                admin_url: "http://127.0.0.1:9".into(),
                admin_token: None,
            };
            assert!(matches!(
                validate_key_against_s3nomi(&missing_cfg, "AKIA1234567890ABCDEF", None).await,
                KeyValidationOutcome::ServiceUnavailable(_)
            ));

            // 2. Unreachable daemon -> ServiceUnavailable
            let dead_cfg = AdminAuthConfig {
                admin_url: "http://127.0.0.1:9".into(),
                admin_token: Some(Zeroizing::new("tok_test".into())),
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
                KeyValidationOutcome::Valid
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
            let router = build_api_router(st.clone());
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
            //    with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`!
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

            // 5. Provisioned order returns `secret_key` ONCE, then `null` + `secret_key_redacted: true` on replay!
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

            let r1 = client
                .get(format!(
                    "http://{api_addr}/api/order-status?session_id=cs_prov_821"
                ))
                .send()
                .await
                .unwrap();
            let j1: serde_json::Value = r1.json().await.unwrap();
            assert_eq!(j1["status"], "provisioned");
            assert_eq!(j1["secret_key"], "ONE_TIME_SECRET_KEY_VALUE_0123456789ABCD");
            assert_eq!(j1["secret_key_redacted"], false);

            let r2 = client
                .get(format!(
                    "http://{api_addr}/api/order-status?session_id=cs_prov_821"
                ))
                .send()
                .await
                .unwrap();
            let j2: serde_json::Value = r2.json().await.unwrap();
            assert_eq!(j2["status"], "provisioned");
            assert!(j2["secret_key"].is_null());
            assert_eq!(j2["secret_key_redacted"], true);

            // 6. Oversized form POST to `/checkout` and `/checkout/topup` (> 8 KiB) is rejected with 413 Payload Too Large!
            let huge_form = vec![b'a'; MAX_CHECKOUT_FORM_BYTES + 256];
            for path in ["/checkout", "/checkout/topup"] {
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
    }
}

#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    server::run().await;
}

#[cfg(not(feature = "ssr"))]
fn main() {}
