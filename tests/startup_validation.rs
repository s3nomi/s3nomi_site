#![cfg(feature = "ssr")]

use std::process::{Command, Stdio};
use std::time::Duration;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_s3nomi_site")
}

async fn run_expecting_startup_exit(vars: &[(&str, &str)]) -> (Option<i32>, String) {
    let owned_vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let out = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin_path());
            cmd.env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LEPTOS_OUTPUT_NAME", "s3nomi_site")
                .env("LEPTOS_SITE_ADDR", "127.0.0.1:0")
                .env("LEPTOS_SITE_ROOT", "target/site")
                .env("LEPTOS_SITE_PKG_DIR", "pkg")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            for (k, v) in &owned_vars {
                cmd.env(k, v);
            }
            cmd.output().expect("spawn s3nomi_site")
        }),
    )
    .await
    .expect("s3nomi_site must exit promptly on invalid production config")
    .expect("join blocking task");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), combined)
}

#[tokio::test]
async fn production_startup_rejects_missing_admin_token_bad_admin_url_staging_secrets_and_live_key_in_dev()
 {
    let tmp_dir = std::env::temp_dir().join(format!("s3nomi_site_boot_1_5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

    // 1. Regression test for 1.5.1: PROD with valid Stripe vars but MISSING `S3NOMI_ADMIN_TOKEN` refuses to start!
    let (code_no_tok, out_no_tok) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_no_tok, Some(1), "output:\n{out_no_tok}");
    assert!(
        out_no_tok.contains("S3NOMI_ADMIN_TOKEN"),
        "output:\n{out_no_tok}"
    );
    assert!(
        out_no_tok.contains("refusing to start"),
        "output:\n{out_no_tok}"
    );

    // 2. Regression test for 1.5.1 & 1.17.1: PROD with malformed / public `S3NOMI_ADMIN_URL` refuses to start!
    let (code_bad_url, out_bad_url) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://s3.s3nomi.net:8080"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_bad_url, Some(1), "output:\n{out_bad_url}");
    assert!(
        out_bad_url.contains("S3NOMI_ADMIN_URL"),
        "output:\n{out_bad_url}"
    );

    // 3. Regression test for 1.18.1: PROD with `whsec_staging_void_vm_secret_key_0123456789` or demo admin token refuses to start!
    let (code_staging_wh, out_staging_wh) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        (
            "STRIPE_WEBHOOK_SECRET",
            "whsec_staging_void_vm_secret_key_0123456789",
        ),
        (
            "S3NOMI_ADMIN_TOKEN",
            "void_vm_metrics_bearer_token_9f8e7d6c5b4a3928",
        ),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_staging_wh, Some(1), "output:\n{out_staging_wh}");
    assert!(
        out_staging_wh.contains("hardcoded staging secret"),
        "output:\n{out_staging_wh}"
    );
    assert!(
        out_staging_wh.contains("hardcoded Void VM demo token"),
        "output:\n{out_staging_wh}"
    );

    // 4. Regression test for 1.18.3: `LEPTOS_ENV=DEV` with a live `sk_live_*` key cannot bypass `validate_production()`!
    let (code_live_dev, out_live_dev) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "DEV"),
        ("SITE_URL", "http://127.0.0.1:3000"),
        ("STRIPE_SECRET_KEY", "sk_live_accidental_live_key_in_dev"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_live_dev, Some(1), "output:\n{out_live_dev}");
    assert!(
        out_live_dev.contains("LEPTOS_ENV must be set to PROD"),
        "output:\n{out_live_dev}"
    );

    // 5. Regression test for 2.2 & 2.7: PROD rejects bracketed legal placeholders, blank `LEGAL_*` overrides,
    //    `legal@s3nomi.io` / `mailto:` injection, and cross-domain `SITE_URL` (`s3nomi.com` vs `info@s3nomi.net`)!
    let (code_legal_bad, out_legal_bad) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "[Company Legal Name]"),
        ("LEGAL_COMPANY_ADDRESS", "   "),
        ("LEGAL_GOVERNING_STATE", "[State/Province]"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.io"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_legal_bad, Some(1), "output:\n{out_legal_bad}");
    assert!(
        out_legal_bad.contains("LEGAL_COMPANY_NAME"),
        "{out_legal_bad}"
    );
    assert!(
        out_legal_bad.contains("LEGAL_COMPANY_ADDRESS must not be empty"),
        "{out_legal_bad}"
    );
    assert!(
        out_legal_bad.contains("LEGAL_GOVERNING_STATE"),
        "{out_legal_bad}"
    );
    assert!(
        out_legal_bad.contains("LEGAL_CONTACT_EMAIL"),
        "{out_legal_bad}"
    );

    let (code_dom_mismatch, out_dom_mismatch) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.com"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_dom_mismatch, Some(1), "output:\n{out_dom_mismatch}");
    assert!(
        out_dom_mismatch.contains("does not match SITE_URL host"),
        "{out_dom_mismatch}"
    );

    // 6. Regression test for 2.3.4: `S3NOMI_ALLOW_DEV=1` is rejected when `LEPTOS_ENV=PROD` or live keys are set,
    //    and release builds (`cfg!(not(debug_assertions))`) refuse `LEPTOS_ENV=DEV` unless `S3NOMI_ALLOW_DEV=1` is set!
    let (code_allow_dev_prod, out_allow_dev_prod) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_ALLOW_DEV", "1"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(
        code_allow_dev_prod,
        Some(1),
        "output:\n{out_allow_dev_prod}"
    );
    assert!(
        out_allow_dev_prod.contains("S3NOMI_ALLOW_DEV must not be enabled in production"),
        "{out_allow_dev_prod}"
    );

    if cfg!(not(debug_assertions)) {
        let (code_rel_dev, out_rel_dev) =
            run_expecting_startup_exit(&[("LEPTOS_ENV", "DEV"), ("ORDERS_FILE", &orders_path)])
                .await;
        assert_eq!(code_rel_dev, Some(1), "output:\n{out_rel_dev}");
        assert!(out_rel_dev.contains("S3NOMI_ALLOW_DEV=1"), "{out_rel_dev}");
    }

    // 7. Regression test for 3.1 & 3.7: PROD rejects non-HTTPS / placeholder / `s3nomi.io` app/release URLs,
    //    malformed `S3NOMI_APP_VERSION`, and synthetic/non-hex `S3NOMI_SHA256_*` digests!
    let (code_app_bad, out_app_bad) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("S3NOMI_WEB_APP_URL", "http://app.s3nomi.net"),
        (
            "S3NOMI_RELEASES_BASE_URL",
            "https://releases.s3nomi.io/v1.0.0",
        ),
        ("S3NOMI_APP_VERSION", "[VERSION]"),
        (
            "S3NOMI_SHA256_LINUX",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_app_bad, Some(1), "output:\n{out_app_bad}");
    assert!(out_app_bad.contains("S3NOMI_WEB_APP_URL"), "{out_app_bad}");
    assert!(
        out_app_bad.contains("S3NOMI_RELEASES_BASE_URL"),
        "{out_app_bad}"
    );
    assert!(out_app_bad.contains("S3NOMI_APP_VERSION"), "{out_app_bad}");
    assert!(out_app_bad.contains("S3NOMI_SHA256_LINUX"), "{out_app_bad}");

    // 8. Regression test for 3.3 & 3.9: PROD rejects malformed `STRIPE_PORTAL_CONFIG_ID` and test-mode `STRIPE_PORTAL_LOGIN_URL`!
    let (code_portal_bad, out_portal_bad) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_real_secret_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_real_webhook_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_tok_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("STRIPE_PORTAL_CONFIG_ID", "price_not_a_bpc_id"),
        (
            "STRIPE_PORTAL_LOGIN_URL",
            "https://billing.stripe.com/p/login/test_abc123",
        ),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_portal_bad, Some(1), "output:\n{out_portal_bad}");
    assert!(
        out_portal_bad.contains("STRIPE_PORTAL_CONFIG_ID"),
        "{out_portal_bad}"
    );
    assert!(
        out_portal_bad.contains("STRIPE_PORTAL_LOGIN_URL"),
        "{out_portal_bad}"
    );

    // 9. Regression test for 2.10.1: Malformed `LEPTOS_ENV`, `LEPTOS_SITE_ADDR`, or path-traversal
    //    `LEPTOS_OUTPUT_NAME` exits cleanly with code 1 (`configuration error:`) instead of panicking!
    for (bad_k, bad_v) in [
        ("LEPTOS_ENV", "staging"),
        ("LEPTOS_SITE_ADDR", "not_a_socket_addr"),
        ("LEPTOS_OUTPUT_NAME", "../evil_bundle"),
    ] {
        let (code_leptos_bad, out_leptos_bad) =
            run_expecting_startup_exit(&[(bad_k, bad_v), ("ORDERS_FILE", &orders_path)]).await;
        assert_eq!(code_leptos_bad, Some(1), "{bad_k}: {out_leptos_bad}");
        assert!(
            out_leptos_bad.contains("configuration error:")
                && out_leptos_bad.contains(bad_k)
                && !out_leptos_bad.contains("panicked at"),
            "{bad_k}: {out_leptos_bad}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn dev_startup_logs_warnings_clamps_zero_secret_ttl_to_60s_and_preserves_fresh_secrets() {
    let tmp_dir = std::env::temp_dir().join(format!("s3nomi_site_dev_ttl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
    let results_path = format!("{orders_path}.results.jsonl");

    // Pick a free loopback port for the child server process
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let site_addr = format!("127.0.0.1:{port}");
    let site_url = format!("http://127.0.0.1:{port}");

    // Seed a newly provisioned subscription (`provisioned_at = now - 5s`).
    // Prior to 1.5.2, `S3NOMI_SECRET_TTL_SECS=0` immediately scrubbed this secret on first status check!
    let now = s3nomi_site::orders::current_unix_secs();
    let blind_key = s3nomi_site::orders::default_blind_index_key();
    let rec = serde_json::json!({
        "event_id": s3nomi_site::orders::blind_index_payment_ref(&blind_key, "evt_ttl0_boot").unwrap(),
        "session_id": s3nomi_site::orders::blind_index_payment_ref(&blind_key, "session:cs_ttl0_boot_12345").unwrap(),
        "order_type": "subscription",
        "tenant_id": "cus_ttl0_boot",
        "bucket": "s3nomi-cus-ttl0",
        "access_key": "AKIATTL0BOOT12345678",
        "secret_key": "CLAMPED_60S_SECRET_SURVIVES_ZERO_TTL_ENV",
        "endpoint_url": "https://s3.s3nomi.com",
        "quota_gb": 100,
        "provisioned_at": now.saturating_sub(5)
    });
    std::fs::write(&results_path, format!("{rec}\n")).unwrap();

    let child = Command::new(bin_path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .env("LEPTOS_ENV", "DEV")
        .env("S3NOMI_ALLOW_DEV", "1")
        .env("LEPTOS_OUTPUT_NAME", "s3nomi_site")
        .env("LEPTOS_SITE_ADDR", &site_addr)
        .env("LEPTOS_SITE_ROOT", "target/site")
        .env("LEPTOS_SITE_PKG_DIR", "pkg")
        .env("SITE_URL", &site_url)
        .env("ORDERS_FILE", &orders_path)
        .env("S3NOMI_SECRET_TTL_SECS", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn s3nomi_site in DEV mode");

    let client = reqwest::Client::builder()
        .use_preconfigured_tls(s3nomi_site::stripe::build_pq_rustls_client_config().unwrap())
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let mut healthy = false;
    for _ in 0..50 {
        if let Ok(r) = client.get(format!("{site_url}/healthz")).send().await
            && r.status() == reqwest::StatusCode::OK
        {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(healthy, "DEV server failed to become healthy on {site_url}");

    // Passive `GET /api/order-status` with `S3NOMI_SECRET_TTL_SECS=0` MUST keep `secret_claimable == true`
    // because `0` was clamped to `60s`!
    let status_json: serde_json::Value = client
        .get(format!(
            "{site_url}/api/order-status?session_id=cs_ttl0_boot_12345"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_json["status"], "provisioned");
    assert_eq!(status_json["secret_claimable"], true);
    assert_eq!(status_json["secret_key_burned"], false);

    // Claiming via `POST /welcome/claim-secret` succeeds and returns the preserved secret!
    let claim_resp = client
        .post(format!("{site_url}/welcome/claim-secret"))
        .header("origin", &site_url)
        .header("sec-fetch-site", "same-origin")
        .body("session_id=cs_ttl0_boot_12345&format=json")
        .send()
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), reqwest::StatusCode::OK);
    let claim_json: serde_json::Value = claim_resp.json().await.unwrap();
    assert_eq!(
        claim_json["secret_key"],
        "CLAMPED_60S_SECRET_SURVIVES_ZERO_TTL_ENV"
    );

    #[cfg(unix)]
    {
        let pid = child.id();
        unsafe {
            let _ = libc::kill(pid as i32, libc::SIGTERM);
        }
    }

    let out = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            #[cfg(not(unix))]
            let mut child = child;
            #[cfg(not(unix))]
            let _ = child.kill();
            child.wait_with_output()
        }),
    )
    .await
    .expect("graceful SIGTERM exit")
    .expect("join wait_with_output")
    .unwrap();

    let logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    #[cfg(unix)]
    assert!(
        out.status.success(),
        "expected clean 0 exit on SIGTERM, logs:\n{logs}"
    );
    assert!(
        logs.contains("S3NOMI_ADMIN_TOKEN"),
        "DEV boot logs must warn about missing S3NOMI_ADMIN_TOKEN:\n{logs}"
    );
    assert!(
        logs.contains("clamping to 60s"),
        "DEV boot logs must warn about clamping S3NOMI_SECRET_TTL_SECS=0 to 60s:\n{logs}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn prod_startup_succeeds_with_s3nomi_net_defaults_and_serves_populated_legal_pages() {
    let tmp_dir = std::env::temp_dir().join(format!("s3nomi_site_prod_2_2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let site_addr = format!("127.0.0.1:{port}");
    let local_url = format!("http://127.0.0.1:{port}");

    // Boot from `&tmp_dir` (no `Cargo.toml`!) and WITHOUT `LEPTOS_OUTPUT_NAME` set in env (`2.10.1`)
    // to prove `load_leptos_options()` defaults `output_name` to `"s3nomi_site"` without broken `/pkg/.js` tags!
    let child = Command::new(bin_path())
        .current_dir(&tmp_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("NO_COLOR", "1")
        .env("LEPTOS_ENV", "PROD")
        .env("LEPTOS_SITE_ADDR", &site_addr)
        .env("LEPTOS_SITE_ROOT", "target/site")
        .env("LEPTOS_SITE_PKG_DIR", "pkg")
        .env("SITE_URL", "https://s3nomi.net")
        .env("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345")
        .env("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345")
        .env("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345")
        .env("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080")
        .env(
            "S3NOMI_BLIND_INDEX_KEY",
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .env(
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .env(
            "S3NOMI_SHA256_MACOS",
            "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
        )
        .env(
            "S3NOMI_SHA256_WINDOWS",
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
        )
        .env(
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        )
        .env("ORDERS_FILE", &orders_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn s3nomi_site in PROD mode");

    let client = reqwest::Client::builder()
        .use_preconfigured_tls(s3nomi_site::stripe::build_pq_rustls_client_config().unwrap())
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let mut healthy = false;
    for _ in 0..50 {
        if let Ok(r) = client.get(format!("{local_url}/healthz")).send().await
            && r.status() == reqwest::StatusCode::OK
        {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        healthy,
        "PROD server failed to become healthy on {local_url}"
    );

    let terms_resp = client
        .get(format!("{local_url}/terms"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        terms_resp
            .headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains; preload")
    );
    assert_eq!(
        terms_resp
            .headers()
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert!(
        terms_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|csp| csp.contains("frame-ancestors 'none'") && csp.contains("'nonce-"))
    );
    let terms_html = terms_resp.text().await.unwrap();
    assert!(terms_html.contains("s3nomi LLC"));
    assert!(terms_html.contains("Bremerton, WA"));
    assert!(terms_html.contains("the State of Washington"));
    assert!(terms_html.contains("mailto:info@s3nomi.net"));
    assert!(!terms_html.contains("[Company Legal Name]"));
    assert!(!terms_html.contains("s3nomi.io"));
    // Verify `<HydrationScripts>` emits valid non-empty `s3nomi_site` JS/WASM URLs (hashed when
    // `hash.txt` sits beside the binary per `6.28`, unhashed fallback otherwise — never `/pkg/.js`!).
    let hash_file_path = std::path::Path::new(bin_path())
        .parent()
        .unwrap()
        .join("hash.txt");
    let (expected_js, expected_wasm) = if let Ok(raw) = std::fs::read_to_string(&hash_file_path) {
        let mut js_hash = String::new();
        let mut wasm_hash = String::new();
        for line in raw.lines() {
            if let Some((k, v)) = line.trim().split_once(':') {
                match k.trim() {
                    "js" => js_hash = v.trim().to_owned(),
                    "wasm" => wasm_hash = v.trim().to_owned(),
                    _ => {}
                }
            }
        }
        assert!(
            !js_hash.is_empty() && !wasm_hash.is_empty(),
            "malformed hash.txt: {raw}"
        );
        (
            format!("/pkg/s3nomi_site.{js_hash}.js"),
            format!("/pkg/s3nomi_site.{wasm_hash}.wasm"),
        )
    } else {
        (
            "/pkg/s3nomi_site.js".to_owned(),
            "/pkg/s3nomi_site_bg.wasm".to_owned(),
        )
    };
    assert!(
        terms_html.contains(&expected_js)
            && terms_html.contains(&expected_wasm)
            && !terms_html.contains("/pkg/.js")
            && !terms_html.contains("/pkg/_bg.wasm"),
        "expected {expected_js} and {expected_wasm} in HydrationScripts:\n{terms_html}"
    );

    let privacy_html = client
        .get(format!("{local_url}/privacy"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(privacy_html.contains("s3nomi LLC"));
    assert!(privacy_html.contains("Bremerton, WA"));
    assert!(privacy_html.contains("mailto:info@s3nomi.net"));

    #[cfg(unix)]
    unsafe {
        let _ = libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await
    .expect("graceful SIGTERM exit")
    .expect("join")
    .unwrap();
    let prod_stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !prod_stderr.contains("LEPTOS_OUTPUT_NAME"),
        "unexpected leptos_config stderr warning:\n{prod_stderr}"
    );
    #[cfg(unix)]
    assert!(out.status.success());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn prod_requires_explicit_non_default_blind_index_key_and_dev_rejects_malformed_or_symlinked_keys()
 {
    let tmp_dir =
        std::env::temp_dir().join(format!("s3nomi_site_blind_boot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

    let default_hex: String = s3nomi_site::orders::default_blind_index_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let zeros_hex = "00".repeat(32);

    // 1. Missing blind-index key in PROD fails closed.
    let (code_missing, out_missing) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        (
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "S3NOMI_SHA256_MACOS",
            "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
        ),
        (
            "S3NOMI_SHA256_WINDOWS",
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
        ),
        (
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        ),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_missing, Some(1), "output:\n{out_missing}");
    assert!(
        out_missing.contains("S3NOMI_BLIND_INDEX_KEY"),
        "output:\n{out_missing}"
    );

    // 2. All-zero or devnet-default blind-index key in PROD fails closed.
    for bad_key in [zeros_hex.as_str(), default_hex.as_str()] {
        let (code_bad, out_bad) = run_expecting_startup_exit(&[
            ("LEPTOS_ENV", "PROD"),
            ("SITE_URL", "https://s3nomi.net"),
            ("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345"),
            ("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345"),
            ("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345"),
            ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
            ("S3NOMI_BLIND_INDEX_KEY", bad_key),
            (
                "S3NOMI_SHA256_LINUX",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "S3NOMI_SHA256_MACOS",
                "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
            ),
            (
                "S3NOMI_SHA256_WINDOWS",
                "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
            ),
            (
                "S3NOMI_SHA256_ANDROID",
                "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
            ),
            ("ORDERS_FILE", &orders_path),
        ])
        .await;
        assert_eq!(code_bad, Some(1), "key={bad_key}\noutput:\n{out_bad}");
        assert!(
            out_bad.contains("S3NOMI_BLIND_INDEX_KEY"),
            "output:\n{out_bad}"
        );
    }

    // 3. Explicit malformed or symlinked blind-index key in DEV mode ALSO fails closed (no silent fallback!).
    let (code_dev_bad, out_dev_bad) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "DEV"),
        ("S3NOMI_ALLOW_DEV", "1"),
        ("S3NOMI_BLIND_INDEX_KEY", "not_64_hex_chars"),
        ("ORDERS_FILE", &orders_path),
    ])
    .await;
    assert_eq!(code_dev_bad, Some(1), "output:\n{out_dev_bad}");
    assert!(
        out_dev_bad.contains("S3NOMI_BLIND_INDEX_KEY"),
        "output:\n{out_dev_bad}"
    );

    #[cfg(unix)]
    {
        let real_key_file = tmp_dir.join("real_blind.key");
        std::fs::write(
            &real_key_file,
            "1111111111111111111111111111111111111111111111111111111111111111\n",
        )
        .unwrap();
        let sym_key_file = tmp_dir.join("sym_blind.key");
        std::os::unix::fs::symlink(&real_key_file, &sym_key_file).unwrap();
        let sym_str = sym_key_file.to_string_lossy().into_owned();

        let (code_sym_dev, out_sym_dev) = run_expecting_startup_exit(&[
            ("LEPTOS_ENV", "DEV"),
            ("S3NOMI_ALLOW_DEV", "1"),
            ("S3NOMI_BLIND_INDEX_KEY_FILE", &sym_str),
            ("ORDERS_FILE", &orders_path),
        ])
        .await;
        assert_eq!(code_sym_dev, Some(1), "output:\n{out_sym_dev}");
        assert!(out_sym_dev.contains("symlink"), "output:\n{out_sym_dev}");
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn prod_requires_all_four_platform_sha256_digests_and_rejects_malformed_cli_digest() {
    let tmp_dir =
        std::env::temp_dir().join(format!("s3nomi_site_sha256_boot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

    let all_four = [
        (
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "S3NOMI_SHA256_MACOS",
            "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
        ),
        (
            "S3NOMI_SHA256_WINDOWS",
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c",
        ),
        (
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        ),
    ];

    // 1. Omitting ANY single `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}` exits with code 1 in PROD.
    for omit_var in all_four.iter().map(|(k, _)| *k) {
        let mut envs: Vec<(&str, &str)> = vec![
            ("LEPTOS_ENV", "PROD"),
            ("SITE_URL", "https://s3nomi.net"),
            ("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345"),
            ("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345"),
            ("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345"),
            ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
            (
                "S3NOMI_BLIND_INDEX_KEY",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
            ("ORDERS_FILE", &orders_path),
        ];
        for (k, v) in &all_four {
            if *k != omit_var {
                envs.push((k, v));
            }
        }
        let (code, out) = run_expecting_startup_exit(&envs).await;
        assert_eq!(code, Some(1), "omit={omit_var}\n{out}");
        assert!(out.contains(omit_var), "omit={omit_var}\n{out}");
    }

    // 2. Malformed/dummy `S3NOMI_SHA256_CLI` exits with code 1 in PROD (even when all 4 platform digests are valid).
    let mut bad_cli_envs: Vec<(&str, &str)> = vec![
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        (
            "S3NOMI_BLIND_INDEX_KEY",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "S3NOMI_SHA256_CLI",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("ORDERS_FILE", &orders_path),
    ];
    bad_cli_envs.extend(all_four);
    let (code_bad_cli, out_bad_cli) = run_expecting_startup_exit(&bad_cli_envs).await;
    assert_eq!(code_bad_cli, Some(1), "{out_bad_cli}");
    assert!(out_bad_cli.contains("S3NOMI_SHA256_CLI"), "{out_bad_cli}");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn startup_rejects_malformed_or_empty_beta_checkout_gate_in_prod_and_dev() {
    let tmp_dir =
        std::env::temp_dir().join(format!("s3nomi_site_boot_beta_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
    let empty_invite_file = tmp_dir.join("empty_invite.key");
    std::fs::write(&empty_invite_file, " , \n").unwrap();
    let real_invite_file = tmp_dir.join("real_invite.key");
    std::fs::write(&real_invite_file, "BETA-SECRET-2026\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty_invite_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::set_permissions(&real_invite_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let symlink_invite_file = tmp_dir.join("symlink_invite.key");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_invite_file, &symlink_invite_file).unwrap();

    let prod_base: Vec<(&str, &str)> = vec![
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_prod_boot_test_key_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_test_secret_12345"),
        ("S3NOMI_ADMIN_TOKEN", "live_admin_bearer_token_12345"),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        (
            "S3NOMI_BLIND_INDEX_KEY",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "S3NOMI_SHA256_MACOS",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "S3NOMI_SHA256_WINDOWS",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        ),
        ("ORDERS_FILE", &orders_path),
    ];
    let dev_base: Vec<(&str, &str)> = vec![
        ("LEPTOS_ENV", "DEV"),
        ("S3NOMI_ALLOW_DEV", "1"),
        ("ORDERS_FILE", &orders_path),
    ];

    let empty_file_str = empty_invite_file.to_string_lossy().into_owned();
    let missing_file_str = tmp_dir
        .join("missing_invite.key")
        .to_string_lossy()
        .into_owned();
    let symlink_file_str = symlink_invite_file.to_string_lossy().into_owned();

    let mut invalid_cases: Vec<(&str, &str, &str)> = vec![
        ("S3NOMI_CHECKOUT_PAUSED", "maybe", "S3NOMI_CHECKOUT_PAUSED"),
        (
            "S3NOMI_ALPHA_INVITE_CODE",
            "  , , ",
            "S3NOMI_ALPHA_INVITE_CODE",
        ),
        (
            "S3NOMI_ALPHA_INVITE_CODE_FILE",
            &empty_file_str,
            "S3NOMI_ALPHA_INVITE_CODE_FILE",
        ),
        (
            "S3NOMI_ALPHA_INVITE_CODE_FILE",
            &missing_file_str,
            "S3NOMI_ALPHA_INVITE_CODE_FILE",
        ),
    ];
    #[cfg(unix)]
    invalid_cases.push((
        "S3NOMI_ALPHA_INVITE_CODE_FILE",
        &symlink_file_str,
        "S3NOMI_ALPHA_INVITE_CODE_FILE",
    ));

    for (mode_label, base_envs) in [("PROD", &prod_base), ("DEV", &dev_base)] {
        for &(var_key, var_val, expected_msg) in &invalid_cases {
            let mut envs = base_envs.clone();
            envs.push((var_key, var_val));
            let (code, out) = run_expecting_startup_exit(&envs).await;
            assert_eq!(
                code,
                Some(1),
                "{mode_label} must fail closed on {var_key}={var_val:?}\n{out}"
            );
            assert!(
                out.contains(expected_msg),
                "{mode_label} missing `{expected_msg}` diagnostics for {var_key}={var_val:?}\n{out}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn production_startup_accepts_file_only_secrets_and_rejects_bad_or_conflicting_secret_files()
{
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let tmp_dir = std::env::temp_dir().join(format!(
        "s3nomi_site_boot_secret_files_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();

    let stripe_secret_val = "sk_live_file_only_secret_627_no_leak";
    let webhook_secret_val = "whsec_file_only_secret_627_no_leak";
    let admin_token_val = "live_admin_file_only_tok_627_no_leak";
    let blind_key_hex = "2222222222222222222222222222222222222222222222222222222222222222";

    let stripe_key_file = tmp_dir.join("stripe_secret_key.key");
    let webhook_key_file = tmp_dir.join("stripe_webhook_secret.key");
    let admin_tok_file = tmp_dir.join("admin_token.key");
    let blind_key_file = tmp_dir.join("blind_index.key");
    std::fs::write(&stripe_key_file, format!("{stripe_secret_val}\n")).unwrap();
    std::fs::write(&webhook_key_file, format!("{webhook_secret_val}\r\n")).unwrap();
    std::fs::write(&admin_tok_file, format!("{admin_token_val}\n")).unwrap();
    std::fs::write(&blind_key_file, format!("{blind_key_hex}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [
            &stripe_key_file,
            &webhook_key_file,
            &admin_tok_file,
            &blind_key_file,
        ] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let stripe_key_path = stripe_key_file.to_string_lossy().into_owned();
    let webhook_key_path = webhook_key_file.to_string_lossy().into_owned();
    let admin_tok_path = admin_tok_file.to_string_lossy().into_owned();
    let blind_key_path = blind_key_file.to_string_lossy().into_owned();

    // Pick a free loopback port for the PROD boot smoke check.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let site_addr = format!("127.0.0.1:{port}");

    // (a) PROD starts cleanly and serves 200 OK on /healthz with ONLY *_FILE vars set!
    let mut child = Command::new(bin_path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LEPTOS_ENV", "PROD")
        .env("LEPTOS_OUTPUT_NAME", "s3nomi_site")
        .env("LEPTOS_SITE_ADDR", &site_addr)
        .env("LEPTOS_SITE_ROOT", "target/site")
        .env("LEPTOS_SITE_PKG_DIR", "pkg")
        .env("SITE_URL", "https://s3nomi.net")
        .env("STRIPE_SECRET_KEY_FILE", &stripe_key_path)
        .env("STRIPE_WEBHOOK_SECRET_FILE", &webhook_key_path)
        .env("S3NOMI_ADMIN_TOKEN_FILE", &admin_tok_path)
        .env("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080")
        .env("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_key_path)
        .env(
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .env(
            "S3NOMI_SHA256_MACOS",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .env(
            "S3NOMI_SHA256_WINDOWS",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        )
        .env(
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        )
        .env("ORDERS_FILE", &orders_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn s3nomi_site with *_FILE secrets");

    let mut healthy = false;
    for _ in 0..50 {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "s3nomi_site exited unexpectedly ({status}) with *_FILE-only PROD config:\n{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(&site_addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: s3nomi.net\r\nConnection: close\r\n\r\n",
            );
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200") {
                healthy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        healthy,
        "PROD server with only *_FILE secrets must serve 200 /healthz"
    );

    let base_prod: Vec<(&str, &str)> = vec![
        ("LEPTOS_ENV", "PROD"),
        ("SITE_URL", "https://s3nomi.net"),
        ("STRIPE_SECRET_KEY_FILE", &stripe_key_path),
        ("STRIPE_WEBHOOK_SECRET_FILE", &webhook_key_path),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_tok_path),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_key_path),
        (
            "S3NOMI_SHA256_LINUX",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "S3NOMI_SHA256_MACOS",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "S3NOMI_SHA256_WINDOWS",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            "S3NOMI_SHA256_ANDROID",
            "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
        ),
        ("ORDERS_FILE", &orders_path),
    ];

    // (b) Symlinked, oversized (> 4096 bytes), non-regular (dir), and missing secret files are rejected.
    let oversized_file = tmp_dir.join("oversized.key");
    let oversized_val = format!("sk_live_{}", "A".repeat(4100));
    std::fs::write(&oversized_file, &oversized_val).unwrap();
    let oversized_path = oversized_file.to_string_lossy().into_owned();
    let dir_path = tmp_dir.to_string_lossy().into_owned();
    let missing_path = tmp_dir.join("missing.key").to_string_lossy().into_owned();

    let mut bad_cases: Vec<(&str, &str, &str, &str)> = vec![
        (
            "STRIPE_SECRET_KEY_FILE",
            &oversized_path,
            "STRIPE_SECRET_KEY_FILE",
            "AAAA",
        ),
        (
            "STRIPE_WEBHOOK_SECRET_FILE",
            &dir_path,
            "STRIPE_WEBHOOK_SECRET_FILE",
            webhook_secret_val,
        ),
        (
            "S3NOMI_ADMIN_TOKEN_FILE",
            &missing_path,
            "S3NOMI_ADMIN_TOKEN_FILE",
            admin_token_val,
        ),
    ];
    #[cfg(unix)]
    let symlink_path = {
        let sym = tmp_dir.join("sym_admin.key");
        std::os::unix::fs::symlink(&admin_tok_file, &sym).unwrap();
        sym.to_string_lossy().into_owned()
    };
    #[cfg(unix)]
    bad_cases.push((
        "S3NOMI_ADMIN_TOKEN_FILE",
        &symlink_path,
        "S3NOMI_ADMIN_TOKEN_FILE",
        admin_token_val,
    ));

    for (override_key, override_val, expected_label, must_not_leak) in bad_cases {
        let mut envs: Vec<(&str, &str)> = base_prod
            .iter()
            .copied()
            .filter(|(k, _)| *k != override_key)
            .collect();
        envs.push((override_key, override_val));
        let (code, out) = run_expecting_startup_exit(&envs).await;
        assert_eq!(code, Some(1), "override={override_key}\n{out}");
        assert!(
            out.contains(expected_label),
            "override={override_key}\n{out}"
        );
        assert!(
            !out.contains(must_not_leak),
            "secret leaked for {override_key}:\n{out}"
        );
    }

    // (c) Conflicting plain env + *_FILE values fail closed in PROD without leaking either secret.
    for (plain_key, plain_val, file_key, file_secret) in [
        (
            "STRIPE_SECRET_KEY",
            "sk_live_conflict_env_627_SECRET",
            "STRIPE_SECRET_KEY_FILE",
            stripe_secret_val,
        ),
        (
            "STRIPE_WEBHOOK_SECRET",
            "whsec_conflict_env_627_SECRET",
            "STRIPE_WEBHOOK_SECRET_FILE",
            webhook_secret_val,
        ),
        (
            "S3NOMI_ADMIN_TOKEN",
            "admin_conflict_env_627_SECRET",
            "S3NOMI_ADMIN_TOKEN_FILE",
            admin_token_val,
        ),
    ] {
        let mut envs = base_prod.clone();
        envs.push((plain_key, plain_val));
        let (code, out) = run_expecting_startup_exit(&envs).await;
        assert_eq!(code, Some(1), "conflict={plain_key}/{file_key}\n{out}");
        assert!(out.contains(plain_key), "output:\n{out}");
        assert!(out.contains(file_key), "output:\n{out}");
        assert!(!out.contains(plain_val), "env secret leaked:\n{out}");
        assert!(!out.contains(file_secret), "file secret leaked:\n{out}");
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn public_https_devnet_alpha_and_release_loopback_devnet_enforce_fail_closed_startup() {
    use std::os::unix::fs::PermissionsExt;

    async fn assert_starts_and_responds_healthz(vars: &[(&str, &str)]) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let site_addr = format!("127.0.0.1:{port}");
        let mut cmd = Command::new(bin_path());
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .env("LEPTOS_OUTPUT_NAME", "s3nomi_site")
            .env("LEPTOS_SITE_ADDR", &site_addr)
            .env("LEPTOS_SITE_ROOT", "target/site")
            .env("LEPTOS_SITE_PKG_DIR", "pkg")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in vars {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn s3nomi_site");
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(s3nomi_site::stripe::build_pq_rustls_client_config().unwrap())
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let mut ok = false;
        for _ in 0..40 {
            if let Ok(Some(status)) = child.try_wait() {
                let out = child.wait_with_output().unwrap();
                panic!(
                    "expected server to stay running, exited with {status}\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            if let Ok(resp) = client
                .get(format!("http://{site_addr}/healthz"))
                .send()
                .await
                && resp.status() == reqwest::StatusCode::OK
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(ok, "server did not answer /healthz for vars={vars:?}");
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "s3nomi-devnet-alpha-startup-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let orders_path = tmp_dir.join("orders.jsonl");
    let orders_str = orders_path.to_string_lossy().into_owned();
    let test_sk_path = tmp_dir.join("stripe_test_sk.key");
    let test_wh_path = tmp_dir.join("stripe_test_wh.key");
    let invite_path = tmp_dir.join("beta_invite.key");
    let blind_path = tmp_dir.join("blind_index.key");
    let admin_path = tmp_dir.join("admin_token.key");
    for (p, content) in [
        (&test_sk_path, "sk_test_public_alpha_secret_12345\n"),
        (&test_wh_path, "whsec_public_alpha_webhook_12345\n"),
        (&invite_path, "ALPHA-INVITE-ONE\n"),
        (
            &blind_path,
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff\n",
        ),
        (&admin_path, "alpha_admin_token_value_12345\n"),
    ] {
        std::fs::write(p, content).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    let test_sk_str = test_sk_path.to_string_lossy().into_owned();
    let test_wh_str = test_wh_path.to_string_lossy().into_owned();
    let invite_str = invite_path.to_string_lossy().into_owned();
    let blind_str = blind_path.to_string_lossy().into_owned();
    let admin_str = admin_path.to_string_lossy().into_owned();

    // 1. Public HTTPS devnet alpha boots cleanly with file-backed STRIPE_TEST_* secrets, invite verifier,
    //    and omitted S3NOMI_SHA256_* digests (logging warnings instead of exiting).
    assert_starts_and_responds_healthz(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "https://alpha.s3nomi.net"),
        ("STRIPE_TEST_SECRET_KEY_FILE", &test_sk_str),
        ("STRIPE_TEST_WEBHOOK_SECRET_FILE", &test_wh_str),
        ("STRIPE_TEST_PUBLISHABLE_KEY", "pk_test_alpha_pub_12345"),
        ("STRIPE_AUTOMATIC_TAX", "false"),
        ("S3NOMI_ALPHA_INVITE_CODE_FILE", &invite_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;

    // 2. Public HTTPS devnet alpha boots cleanly with empty Stripe keys for skip_stripe-only testing.
    assert_starts_and_responds_healthz(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "https://alpha.s3nomi.net"),
        ("S3NOMI_ALPHA_INVITE_CODE_FILE", &invite_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;

    // 3. Public HTTPS devnet alpha fails closed when no invite verifier is configured.
    let (code_no_invite, out_no_invite) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "https://alpha.s3nomi.net"),
        ("STRIPE_TEST_SECRET_KEY_FILE", &test_sk_str),
        ("STRIPE_TEST_WEBHOOK_SECRET_FILE", &test_wh_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;
    assert_eq!(code_no_invite, Some(1), "output:\n{out_no_invite}");
    assert!(
        out_no_invite.contains("S3NOMI_ALPHA_INVITE_CODE"),
        "{out_no_invite}"
    );

    // 4. Public HTTPS devnet alpha fails closed on live sk_live_ / pk_live_ keys.
    let (code_live_sk, out_live_sk) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "https://alpha.s3nomi.net"),
        ("STRIPE_SECRET_KEY", "sk_live_forbidden_in_devnet_12345"),
        ("STRIPE_WEBHOOK_SECRET", "whsec_public_alpha_webhook_12345"),
        ("S3NOMI_ALPHA_INVITE_CODE_FILE", &invite_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;
    assert_eq!(code_live_sk, Some(1), "output:\n{out_live_sk}");
    assert!(out_live_sk.contains("S3NOMI_DEVNET=true"), "{out_live_sk}");

    let (code_live_pk, out_live_pk) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "https://alpha.s3nomi.net"),
        ("STRIPE_TEST_SECRET_KEY_FILE", &test_sk_str),
        ("STRIPE_TEST_WEBHOOK_SECRET_FILE", &test_wh_str),
        (
            "STRIPE_PUBLISHABLE_KEY",
            "pk_live_forbidden_in_devnet_12345",
        ),
        ("S3NOMI_ALPHA_INVITE_CODE_FILE", &invite_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;
    assert_eq!(code_live_pk, Some(1), "output:\n{out_live_pk}");
    assert!(out_live_pk.contains("pk_live_"), "{out_live_pk}");

    // 5. Public HTTPS devnet alpha still rejects http:// SITE_URL.
    let (code_http, out_http) = run_expecting_startup_exit(&[
        ("LEPTOS_ENV", "PROD"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "http://alpha.s3nomi.net"),
        ("STRIPE_TEST_SECRET_KEY_FILE", &test_sk_str),
        ("STRIPE_TEST_WEBHOOK_SECRET_FILE", &test_wh_str),
        ("S3NOMI_ALPHA_INVITE_CODE_FILE", &invite_str),
        ("S3NOMI_BLIND_INDEX_KEY_FILE", &blind_str),
        ("S3NOMI_ADMIN_TOKEN_FILE", &admin_str),
        ("S3NOMI_ADMIN_URL", "http://127.0.0.1:8080"),
        ("LEGAL_COMPANY_NAME", "s3nomi LLC"),
        ("LEGAL_COMPANY_ADDRESS", "Bremerton, WA"),
        ("LEGAL_GOVERNING_STATE", "Washington"),
        ("LEGAL_CONTACT_EMAIL", "legal@s3nomi.net"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;
    assert_eq!(code_http, Some(1), "output:\n{out_http}");
    assert!(out_http.contains("https://"), "{out_http}");

    // 6. Release build with LEPTOS_ENV=DEV and stripped S3NOMI_ALLOW_DEV allows loopback devnet
    //    when S3NOMI_DEVNET=true and rejects non-loopback SITE_URL.
    assert_starts_and_responds_healthz(&[
        ("LEPTOS_ENV", "DEV"),
        ("S3NOMI_DEVNET", "true"),
        ("SITE_URL", "http://127.0.0.1:3000"),
        ("ORDERS_FILE", &orders_str),
    ])
    .await;

    if cfg!(not(debug_assertions)) {
        let (code_non_lb, out_non_lb) = run_expecting_startup_exit(&[
            ("LEPTOS_ENV", "DEV"),
            ("S3NOMI_DEVNET", "true"),
            ("SITE_URL", "https://alpha.s3nomi.net"),
            ("ORDERS_FILE", &orders_str),
        ])
        .await;
        assert_eq!(code_non_lb, Some(1), "output:\n{out_non_lb}");
        assert!(out_non_lb.contains("S3NOMI_ALLOW_DEV=1"), "{out_non_lb}");
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
