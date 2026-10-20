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
            let record = serde_json::json!({
                "event_id": event["id"],
                "session_id": s["id"],
                "email": s["customer_details"]["email"],
                "customer": s["customer"],
                "subscription": s["subscription"],
                "quota_gb": s["metadata"]["quota_gb"],
                "status": "pending_provisioning",
            });
            let Some(event_id) = event["id"].as_str() else {
                return StatusCode::BAD_REQUEST;
            };
            // Operator provisions via s3nomi's `onboard` tool from this queue.
            // A single writer task serializes appends and ignores replays.
            if let Err(e) = st.orders.append(event_id.to_owned(), &record).await {
                tracing::error!("cannot record order {event_id}: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR; // Stripe will retry
            }
        }
        StatusCode::OK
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
            .route("/stripe/webhook", post(webhook))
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
