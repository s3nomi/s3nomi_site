use crate::docs::Docs;
use crate::download::{Download, WelcomeAppQuickstart};
use crate::legal::{LawEnforcement, Privacy, Terms};
use leptos::prelude::*;
use leptos_meta::{Link, Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    SsrMode, StaticSegment,
    components::{A, Route, Router, Routes},
    hooks::use_query_map,
};
use zeroize::{Zeroize, Zeroizing};

pub const PRICE_USD: u32 = 100;
pub const QUOTA_GB: u32 = 100;
pub const MONTHLY_QUOTA_GB: &str = "8.4";
pub const TOPUP_PRICE_USD: u32 = 10;
pub const TOPUP_QUOTA_GB: u32 = 10;
pub const MAX_TOPUP_QUANTITY: u32 = 10;

/// Sanitizes an `ak` query parameter on `/pricing` so prefilled `AWS_ACCESS_KEY_ID` values are
/// strictly bounded (`1..=36` ASCII alphanumeric characters) and normalized to uppercase `AKIA...`,
/// rejecting HTML/script metacharacters, whitespace, or arbitrary strings.
pub fn sanitize_prefill_access_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 36
        || !trimmed.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return String::new();
    }
    trimmed.to_ascii_uppercase()
}

/// Normalizes interactive user input inside `#topup-access-key-id` by stripping accidental
/// pasted whitespace and uppercasing ASCII characters so lowercase `akia...` pastes match
/// `s3nomi`'s uppercase `AKIA[A-Z0-9]{16}` keys.
pub fn normalize_topup_access_key_input(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace())
        .take(36)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Parses an optional `qty` / `quantity` value in `1..=MAX_TOPUP_QUANTITY` (`1..=10`),
/// defaulting to `1` when absent or out of range.
pub fn parse_prefill_topup_quantity(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|q| (1..=MAX_TOPUP_QUANTITY).contains(q))
        .unwrap_or(1)
}

const HOME_CLI_SNIPPET: &str = r#"export AWS_ACCESS_KEY_ID='AKIA...'
export AWS_SECRET_ACCESS_KEY='YOUR_ONE_TIME_SECRET_KEY'
export AWS_ENDPOINT_URL='https://s3.s3nomi.net'
export AWS_DEFAULT_REGION='us-east-1'
export S3NOMI_BUCKET='sn-a7k9m2p4q8r3t5v2'

# encrypt first (plaintext uploads are rejected with HTTP 403):
# prefer hybrid post-quantum X25519 + ML-KEM-768 recipients (`age-keygen -pq` -> age1pq1...):
age -r age1pq1... -o backup.tar.enc backup.tar
# or `age -p -o backup.tar.enc backup.tar` with >= 20 random words (>= 256-bit Grover-resistant passphrase)
aws --endpoint-url "$AWS_ENDPOINT_URL" s3 cp backup.tar.enc "s3://$S3NOMI_BUCKET/"
aws --endpoint-url "$AWS_ENDPOINT_URL" s3api put-bucket-versioning --bucket "$S3NOMI_BUCKET" \
  --versioning-configuration Status=Enabled
aws --endpoint-url "$AWS_ENDPOINT_URL" s3 ls "s3://$S3NOMI_BUCKET/""#;

/// Per-route SEO, canonical URL, and OpenGraph `<head>` metadata for public indexable pages.
#[component]
pub(crate) fn PageMeta(
    title: &'static str,
    description: &'static str,
    canonical_path: &'static str,
) -> impl IntoView {
    let origin = crate::legal::active_site_origin();
    let canonical_url = if canonical_path.is_empty() || canonical_path == "/" {
        format!("{origin}/")
    } else if canonical_path.starts_with('/') {
        format!("{origin}{canonical_path}")
    } else {
        format!("{origin}/{canonical_path}")
    };
    let og_url = canonical_url.clone();

    view! {
        <Title text=title />
        <Meta name="description" content=description />
        <Link rel="canonical" href=canonical_url />
        <Meta property="og:type" content="website" />
        <Meta property="og:site_name" content="S3nomi" />
        <Meta property="og:locale" content="en_US" />
        <Meta property="og:title" content=title />
        <Meta property="og:description" content=description />
        <Meta property="og:url" content=og_url />
        <Meta name="twitter:card" content="summary" />
    }
}

/// Per-route `<head>` metadata for non-indexable pages (`/welcome` and `404 NotFound`),
/// omitting `canonical` and `og:url` so query parameters (`session_id`) are never echoed into DOM metadata.
#[component]
fn NoIndexPageMeta(title: &'static str, description: &'static str) -> impl IntoView {
    view! {
        <Title text=title />
        <Meta name="description" content=description />
        <Meta name="robots" content="noindex, nofollow" />
    }
}

/// Emits legal and public-origin SSR-to-WASM hydration `<meta>` tags (`<= 5` children).
#[component]
fn HydrationLegalMetas() -> impl IntoView {
    let legal = crate::legal::active_legal_config();
    let site_origin = crate::legal::active_site_origin();
    view! {
        <meta name=crate::legal::META_LEGAL_COMPANY content=legal.company_name />
        <meta name=crate::legal::META_LEGAL_ADDRESS content=legal.company_address />
        <meta name=crate::legal::META_LEGAL_STATE content=legal.governing_state />
        <meta name=crate::legal::META_LEGAL_EMAIL content=legal.contact_email />
        <meta name=crate::legal::META_SITE_URL content=site_origin />
    }
}

/// Emits app-release URL, version, and pinned SHA-256 SSR-to-WASM hydration `<meta>` tags
/// (`<= 10` children) so every `view!` stays strictly below `tachys`'s 16-child tuple limit.
#[component]
fn HydrationAppReleaseMetas() -> impl IntoView {
    let app_rel = crate::download::active_app_release_config();
    view! {
        <meta name=crate::download::META_WEB_APP_URL content=app_rel.web_app_url />
        <meta name=crate::download::META_RELEASES_URL content=app_rel.releases_base_url />
        <meta name=crate::download::META_APP_VERSION content=app_rel.app_version />
        <meta
            name=crate::download::META_IOS_URL
            content=app_rel.ios_app_url.unwrap_or_default()
        />
        <meta
            name=crate::download::META_PORTAL_LOGIN_URL
            content=app_rel.stripe_portal_login_url.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_LINUX
            content=app_rel.sha256_linux.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_MACOS
            content=app_rel.sha256_macos.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_WINDOWS
            content=app_rel.sha256_windows.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_ANDROID
            content=app_rel.sha256_android.unwrap_or_default()
        />
        <meta
            name=crate::download::META_SHA256_CLI
            content=app_rel.sha256_cli.unwrap_or_default()
        />
    }
}

/// Emits SSR-to-WASM configuration `<meta>` tags split across two sub-components (`<= 10` children
/// each) so `<head>` stays strictly below `tachys`'s 16-child tuple limit (preventing `view!` from
/// auto-boxing `<MetaTags />` into `AnyView`, which breaks `SsrMode::Async` `<Suspense>` flushing).
#[component]
fn HydrationConfigMetas() -> impl IntoView {
    view! {
        <HydrationLegalMetas />
        <HydrationAppReleaseMetas />
    }
}

/// Full HTML document used by the server renderer.
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <meta name="color-scheme" content="light dark" />
                <HydrationConfigMetas />
                <AutoReload options=options.clone() />
                <HydrationScripts options=options.clone() />
                <MetaTags />
            </head>
            <body>
                <App />
            </body>
        </html>
    }
}

/// Synchronizes `#fragment` anchor targets across initial hydration and client-side `<A>` route
/// transitions: opens target `<details id="...">` disclosures (such as `/faq#manage-billing` and
/// `/faq#rotate-keys`) and scrolls the target element into view after the route view mounts.
#[component]
fn RouteHashSync() -> impl IntoView {
    #[cfg(feature = "hydrate")]
    {
        let location = leptos_router::hooks::use_location();
        Effect::new(move |_| {
            let _path = location.pathname.get();
            let hash = location.hash.get();
            if !hash.is_empty() {
                s3nomi_sync_hash_target(&hash);
            }
        });
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();

    let on_skip_link_click = move |_ev: leptos::ev::MouseEvent| {
        #[cfg(feature = "hydrate")]
        {
            // `leptos_router` intercepts same-origin `<a href="#main">` clicks with
            // `preventDefault()`, which suppresses native browser focus transfer onto
            // `<main id="main" tabindex="-1">`. Explicitly move focus so keyboard `Tab`
            // navigation skips `<header>` (WCAG 2.1 SC 2.4.1 Bypass Blocks).
            s3nomi_focus_element_by_id("main");
        }
    };

    view! {
        <Stylesheet id="leptos" href="/pkg/s3nomi_site.css" />
        <Link rel="icon" href="/favicon.svg" type_="image/svg+xml" />

        <a class="skip-link" href="#main" on:click=on_skip_link_click>"Skip to main content"</a>
        <Router>
            <RouteHashSync />
            <SiteHeader />
            <main id="main" tabindex="-1">
                <Routes fallback=NotFound>
                    <Route path=StaticSegment("") view=Home />
                    <Route path=StaticSegment("pricing") view=Pricing />
                    <Route path=StaticSegment("download") view=Download />
                    <Route path=StaticSegment("mission") view=Mission />
                    <Route path=StaticSegment("faq") view=Faq />
                    <Route path=StaticSegment("docs") view=Docs />
                    <Route path=StaticSegment("welcome") view=Welcome ssr=SsrMode::Async />
                    <Route path=StaticSegment("terms") view=Terms />
                    <Route path=StaticSegment("privacy") view=Privacy />
                    <Route path=StaticSegment("law-enforcement") view=LawEnforcement />
                </Routes>
            </main>
            <SiteFooter />
        </Router>
    }
}

/// S3nomi 'S' snake brand mark icon with a pink forked tongue.
/// Naming and SVG geometry are aligned with `S3nomiSnakeIcon` in `s3nomi_app`.
#[component]
pub fn S3nomiSnakeIcon() -> impl IntoView {
    view! {
        <svg
            id="s3nomi-snake-icon"
            class="brand-mark s3nomi-snake-icon"
            viewBox="0 0 32 32"
            aria-hidden="true"
            focusable="false"
        >
            <rect width="32" height="32" rx="9" fill="currentColor" />
            <path
                class="snake-tongue"
                d="M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3"
                fill="none"
                stroke="var(--snake-tongue, #ff9ec0)"
                stroke-width="1.35"
                stroke-linecap="round"
                stroke-linejoin="round"
            />
            <path
                class="snake-body"
                d="M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6"
                fill="none"
                stroke="var(--on-accent)"
                stroke-width="2.4"
                stroke-linecap="round"
            />
        </svg>
    }
}

#[component]
fn SiteHeader() -> impl IntoView {
    view! {
        <header class="site-header">
            <div class="wrap header-row">
                <A href="/" exact=true {..} class="brand" aria-label="S3nomi home">
                    <S3nomiSnakeIcon />
                    <span>"S3nomi"</span>
                </A>
                <nav aria-label="Main">
                    <ul class="nav-list">
                        <li><A href="/pricing">"Pricing"</A></li>
                        <li><A href="/download">"Download"</A></li>
                        <li><A href="/docs">"Developers"</A></li>
                        <li><A href="/mission">"Mission"</A></li>
                        <li><A href="/faq">"FAQ"</A></li>
                    </ul>
                </nav>
            </div>
        </header>
    }
}

#[component]
fn SiteFooter() -> impl IntoView {
    let legal = crate::legal::active_legal_config();
    let mailto_href = format!("mailto:{}", legal.contact_email);
    view! {
        <footer class="site-footer">
            <div class="wrap footer-row">
                <p>
                    "© 2026 "{legal.company_name}". "{legal.company_address}" · "
                    <a href=mailto_href>{legal.contact_email}</a>
                    ". Storage lives on the Autonomi network; "
                    "we never hold your encryption keys."
                </p>
                <nav aria-label="Footer">
                    <ul class="nav-list">
                        <li><A href="/pricing">"Pricing"</A></li>
                        <li><A href="/download">"Download"</A></li>
                        <li><A href="/docs">"Developers"</A></li>
                        <li><A href="/mission">"Mission"</A></li>
                        <li><A href="/faq">"FAQ"</A></li>
                        <li><A href="/terms">"Terms"</A></li>
                        <li><A href="/privacy">"Privacy"</A></li>
                        <li><A href="/law-enforcement">"Law Enforcement"</A></li>
                    </ul>
                </nav>
            </div>
        </footer>
    }
}

/// Progressive-enhanced double-submit lock for native browser-redirect POST forms (`/checkout`,
/// `/checkout/topup`, `/billing-portal`). Blocks rapid duplicate clicks/Enters synchronously via
/// `submitting`, flips DOM `disabled` on the next macrotask (`0ms`) so native form submission
/// succeeds in all browsers, and unlocks automatically on `pageshow` if restored from `bfcache`.
fn use_redirect_submit_lock() -> (
    RwSignal<bool>,
    RwSignal<bool>,
    impl Fn(leptos::ev::SubmitEvent) + Clone + 'static,
) {
    let submitting = RwSignal::new(false);
    let dom_disabled = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    let lock_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let pageshow_handle: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        let ps_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            if let Some((tid, _)) = lock_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            submitting.set(false);
            dom_disabled.set(false);
        }) as Box<dyn FnMut()>);
        let ps_id = s3nomi_on_pageshow(&ps_cb);
        let _ = pageshow_handle.try_update_value(|slot| *slot = Some((ps_id, ps_cb)));

        on_cleanup(move || {
            if let Some((tid, _)) = lock_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            if let Some((pid, _)) = pageshow_handle
                .try_update_value(|slot| slot.take())
                .flatten()
            {
                s3nomi_off_pageshow(pid);
            }
        });
    }

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            if submitting.get_untracked() {
                ev.prevent_default();
                return;
            }
            submitting.set(true);
            let defer_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                if submitting.get_untracked() {
                    dom_disabled.set(true);
                }
            }) as Box<dyn FnMut()>);
            let tid = s3nomi_set_timeout(&defer_cb, 0);
            let _ = lock_timer.try_update_value(|slot| *slot = Some((tid, defer_cb)));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&ev, &submitting, &dom_disabled);
        }
    };

    (submitting, dom_disabled, on_submit)
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
struct HydratedCheckoutTicket {
    session_id: String,
    claim_url: String,
    checkout_url: String,
    anonymous: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
enum WireCheckoutOutcome {
    Ready {
        session_id: String,
        claim_url: String,
        checkout_url: String,
    },
    Error(String),
}

fn is_valid_ui_checkout_session_id(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("cs_")
        && (8..=128).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn is_safe_checkout_redirect_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with("https://checkout.stripe.com/")
        || u.starts_with("http://127.0.0.1:")
        || u.starts_with("http://localhost:")
        || u.starts_with("http://[::1]:")
}

fn parse_saved_claim_session(raw: &str) -> Option<(String, String)> {
    let (sid_raw, url_raw) = raw.split_once(WIRE_CLAIM_SEP)?;
    let sid = sid_raw.trim();
    let url = url_raw.trim();
    if !is_valid_ui_checkout_session_id(sid) {
        return None;
    }
    let is_http_origin = url.starts_with("https://") || url.starts_with("http://");
    let expected_suffix = format!("/welcome?session_id={sid}");
    if !is_http_origin || !url.ends_with(&expected_suffix) {
        return None;
    }
    Some((sid.to_string(), url.to_string()))
}

#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
fn parse_wire_checkout_response(raw: &str) -> WireCheckoutOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let sid = parts.get(2).copied().unwrap_or("").trim();
    let claim_url = parts.get(3).copied().unwrap_or("").trim();
    let checkout_url = parts.get(4).copied().unwrap_or("").trim();
    let err_ref = parts.get(5).copied().unwrap_or("").trim();

    if http_status == 200
        && json_status == "ok"
        && is_valid_ui_checkout_session_id(sid)
        && parse_saved_claim_session(&format!("{sid}{WIRE_CLAIM_SEP}{claim_url}")).is_some()
        && is_safe_checkout_redirect_url(checkout_url)
    {
        return WireCheckoutOutcome::Ready {
            session_id: sid.to_string(),
            claim_url: claim_url.to_string(),
            checkout_url: checkout_url.to_string(),
        };
    }

    let ref_suffix = if err_ref.is_empty() {
        String::new()
    } else {
        format!(" (ref {err_ref})")
    };
    let msg = match (http_status, json_status) {
        (400, "waiver_required") => {
            "Please check the required non-EEA and immediate-provisioning confirmation box above before continuing to Stripe Checkout."
                .to_string()
        }
        (429, _) | (_, "rate_limited") => {
            "Too many checkout requests from your network. Please wait a moment and try again."
                .to_string()
        }
        (403, _) | (_, "csrf_rejected") => {
            "Cross-origin checkout request blocked. Please reload this page and try again."
                .to_string()
        }
        (0, _) | (_, "network_error") => {
            "Network error starting Stripe Checkout. Please try again in a moment.".to_string()
        }
        _ => format!(
            "Could not prepare your Stripe Checkout session right now{ref_suffix}. Please try again in a moment."
        ),
    };
    WireCheckoutOutcome::Error(msg)
}

#[component]
fn CheckoutTicketPanel(ticket: HydratedCheckoutTicket) -> impl IntoView {
    let notice = if ticket.anonymous {
        "Anonymous zero-email checkout selected — no recovery email can be sent by Stripe or S3nomi. Save this ticket before paying."
    } else {
        "Save your one-time Welcome URL before paying on Stripe so closing your browser tab or losing cookies never orphans your credentials."
    };
    view! {
        <section class="card ticket-card" role="region" aria-label="One-Time Claim Ticket">
            <h3>"Save Your One-Time Claim Ticket"</h3>
            <p class="fine">{notice}</p>
            <p class="ticket-url">
                <code dir="ltr">{ticket.claim_url}</code>
            </p>
            <div class="cta-row">
                <form method="post" action="/checkout/claim-ticket" class="inline-action-form">
                    <input type="hidden" name="session_id" value=ticket.session_id />
                    <button class="btn btn-ghost" type="submit">"Download Claim Ticket (.txt)"</button>
                </form>
                <a class="btn btn-primary" href=ticket.checkout_url rel="noreferrer noopener">
                    "I Saved My Claim Ticket — Continue to Stripe Checkout →"
                </a>
            </div>
        </section>
    }
}

/// Exact mandatory pre-checkout waiver copy confirming non-EEA purchase, immediate digital
/// storage provisioning, waiver of 14-day statutory withdrawal rights upon credential claim or
/// upload, and zero-knowledge key handling (`6.13.2`).
pub const IMMEDIATE_PROVISIONING_WAIVER_COPY: &str = "I confirm I am purchasing outside the European Economic Area (EEA), request immediate storage provisioning, and acknowledge that claiming credentials or uploading data waives any 14-day statutory cancellation right and that S3nomi holds zero copy of my encryption keys.";

/// Plain HTML form: works without JavaScript (`POST /checkout` -> `200 OK` Claim Ticket page),
/// and enhances progressively when hydrated to save a `sessionStorage` Claim Ticket backup in-place.
#[component]
fn CheckoutForm() -> impl IntoView {
    let submitting = RwSignal::new(false);
    let anonymous_checked = RwSignal::new(false);
    let anon_input_ref = NodeRef::<leptos::html::Input>::new();
    let waiver_checked = RwSignal::new(false);
    let waiver_input_ref = NodeRef::<leptos::html::Input>::new();
    let checkout_ticket = RwSignal::new(Option::<HydratedCheckoutTicket>::None);
    let checkout_error = RwSignal::new(Option::<String>::None);
    #[cfg(feature = "hydrate")]
    let checkout_cb_slot: StoredValue<JsStringCallback, LocalStorage> =
        StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let pageshow_handle: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            if let Some(el) = anon_input_ref.get() {
                anonymous_checked.set(el.checked());
            }
            if let Some(el) = waiver_input_ref.get() {
                waiver_checked.set(el.checked());
            }
        });
        let ps_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            submitting.set(false);
            if let Some(el) = anon_input_ref.get_untracked() {
                anonymous_checked.set(el.checked());
            }
            if let Some(el) = waiver_input_ref.get_untracked() {
                waiver_checked.set(el.checked());
            }
        }) as Box<dyn FnMut()>);
        let ps_id = s3nomi_on_pageshow(&ps_cb);
        let _ = pageshow_handle.try_update_value(|slot| *slot = Some((ps_id, ps_cb)));
        on_cleanup(move || {
            let _ = checkout_cb_slot.try_update_value(|slot| slot.take());
            if let Some((pid, _)) = pageshow_handle
                .try_update_value(|slot| slot.take())
                .flatten()
            {
                s3nomi_off_pageshow(pid);
            }
        });
    }

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            if submitting.get_untracked() {
                return;
            }
            // Always read live DOM `.checked()` directly so pre-hydration clicks and BFcache restores are honored.
            let is_anon = anon_input_ref
                .get_untracked()
                .map(|el| el.checked())
                .unwrap_or_else(|| anonymous_checked.get_untracked());
            anonymous_checked.set(is_anon);
            let is_waiver_ok = waiver_input_ref
                .get_untracked()
                .map(|el| el.checked())
                .unwrap_or_else(|| waiver_checked.get_untracked());
            waiver_checked.set(is_waiver_ok);
            if !is_waiver_ok {
                checkout_error.set(Some(
                    "Please check the required non-EEA and immediate-provisioning confirmation box above before continuing to Stripe Checkout."
                        .to_string(),
                ));
                s3nomi_focus_element_by_id("checkout-waiver");
                return;
            }
            submitting.set(true);
            checkout_error.set(None);
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                submitting.set(false);
                match parse_wire_checkout_response(&raw) {
                    WireCheckoutOutcome::Ready {
                        session_id,
                        claim_url,
                        checkout_url,
                    } => {
                        s3nomi_save_pending_claim_session(&session_id, &claim_url);
                        checkout_ticket.set(Some(HydratedCheckoutTicket {
                            session_id,
                            claim_url,
                            checkout_url,
                            anonymous: is_anon,
                        }));
                    }
                    WireCheckoutOutcome::Error(msg) => {
                        checkout_error.set(Some(msg));
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_start_checkout_json(is_anon, is_waiver_ok, &cb);
            let _ = checkout_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ev,
                &submitting,
                &anonymous_checked,
                &anon_input_ref,
                &waiver_checked,
                &waiver_input_ref,
                &checkout_ticket,
                &checkout_error,
            );
        }
    };

    let idle_label =
        format!("Get {QUOTA_GB} GiB/yr ({MONTHLY_QUOTA_GB} GiB/mo) — ${PRICE_USD}/year");
    view! {
        <div class="checkout-block">
            <form class="checkout" method="post" action="/checkout" on:submit=on_submit>
                <div class="checkout-anon-box">
                    <label class="checkbox-row" for="checkout-anonymous">
                        <input
                            id="checkout-anonymous"
                            node_ref=anon_input_ref
                            type="checkbox"
                            name="anonymous"
                            value="1"
                            aria-describedby="checkout-anonymous-hint"
                            on:change=move |ev| anonymous_checked.set(event_target_checked(&ev))
                        />
                        <span>"Anonymous Zero-Email Account (Do Not Collect Email)"</span>
                    </label>
                    <p id="checkout-anonymous-hint" class="fine">
                        "Skips Stripe email collection using an encrypted discard address. Save your "
                        <code>"/welcome"</code>" Claim Ticket on the next screen before paying."
                    </p>
                </div>
                <div class="checkout-waiver-box">
                    <label class="checkbox-row waiver-checkbox-row" for="checkout-waiver">
                        <input
                            id="checkout-waiver"
                            node_ref=waiver_input_ref
                            type="checkbox"
                            name="confirm_immediate_provisioning"
                            value="1"
                            required=true
                            aria-describedby="checkout-waiver-hint"
                            on:change=move |ev| waiver_checked.set(event_target_checked(&ev))
                        />
                        <span>{IMMEDIATE_PROVISIONING_WAIVER_COPY}</span>
                    </label>
                    <p id="checkout-waiver-hint" class="fine">
                        "Required before continuing to Stripe Checkout."
                    </p>
                </div>
                <button
                    class="btn btn-primary btn-lg"
                    type="submit"
                    disabled=move || submitting.get()
                    aria-disabled=move || if submitting.get() { "true" } else { "false" }
                    aria-busy=move || if submitting.get() { "true" } else { "false" }
                >
                    {move || {
                        if submitting.get() {
                            "Preparing Claim Ticket…".to_string()
                        } else {
                            idle_label.clone()
                        }
                    }}
                </button>
                <p class="fine">
                    "Secure checkout by Stripe. Renews yearly; cancel any time. Need extra room? "
                    {format!("Add {TOPUP_QUOTA_GB} GiB top-ups for ${TOPUP_PRICE_USD}. ")}
                    "By subscribing you agree to the "
                    <A href="/terms">"Terms"</A>" and "<A href="/privacy">"Privacy Policy"</A>"."
                </p>
            </form>
            {move || {
                checkout_error
                    .get()
                    .map(|err_msg| view! { <p class="alert" role="alert">{err_msg}</p> })
            }}
            {move || {
                checkout_ticket
                    .get()
                    .map(|ticket| view! { <CheckoutTicketPanel ticket=ticket /> })
            }}
        </div>
    }
}

/// Plain HTML form for a one-time $10 / 10 GiB (up to 10 packs / +100 GiB) top-up associated with
/// an existing `AWS_ACCESS_KEY_ID`, handled by `POST /checkout/topup`.
#[component]
fn TopupCheckoutForm(
    #[prop(optional)] initial_ak: String,
    #[prop(default = 1)] initial_qty: u32,
) -> impl IntoView {
    let waiver_input_ref = NodeRef::<leptos::html::Input>::new();
    let (submitting, dom_disabled, lock_on_submit) = use_redirect_submit_lock();
    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            if let Some(el) = waiver_input_ref.get_untracked()
                && !el.checked()
            {
                ev.prevent_default();
                s3nomi_focus_element_by_id("topup-waiver");
                return;
            }
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = &waiver_input_ref;
        }
        lock_on_submit(ev);
    };
    let clamped_qty = initial_qty.clamp(1, MAX_TOPUP_QUANTITY);
    let topup_ak = RwSignal::new(sanitize_prefill_access_key(&initial_ak));
    let topup_qty = RwSignal::new(clamped_qty);

    view! {
        <form class="checkout topup-form" method="post" action="/checkout/topup" on:submit=on_submit>
            <div class="field-group">
                <label class="field-label" for="topup-access-key-id">
                    "Your S3 Access Key ID ("<code>"AWS_ACCESS_KEY_ID"</code>")"
                </label>
                <input
                    id="topup-access-key-id"
                    class="text-input"
                    type="text"
                    name="access_key_id"
                    required=true
                    minlength="16"
                    maxlength="36"
                    pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                    placeholder="AKIA..."
                    autocomplete="off"
                    spellcheck="false"
                    value=move || topup_ak.get()
                    prop:value=move || topup_ak.get()
                    on:input=move |ev| {
                        topup_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                    }
                />
            </div>
            <div class="field-group">
                <label class="field-label" for="topup-quantity">
                    {format!("Top-up size ({TOPUP_QUOTA_GB} GiB packs)")}
                </label>
                <select
                    id="topup-quantity"
                    class="text-input"
                    name="quantity"
                    prop:value=move || topup_qty.get().to_string()
                    on:change=move |ev| {
                        topup_qty.set(parse_prefill_topup_quantity(Some(&event_target_value(&ev))));
                    }
                >
                    {(1..=MAX_TOPUP_QUANTITY)
                        .map(|q| {
                            let gb = q * TOPUP_QUOTA_GB;
                            let usd = q * TOPUP_PRICE_USD;
                            let pack_word = if q == 1 { "pack" } else { "packs" };
                            let label = format!("{q} {pack_word} — +{gb} GiB (${usd})");
                            let val_str = q.to_string();
                            view! {
                                <option value=val_str selected=move || topup_qty.get() == q>
                                    {label}
                                </option>
                            }
                        })
                        .collect_view()}
                </select>
            </div>
            <div class="field-group">
                <label class="field-label" for="topup-secret-access-key">
                    "Optional S3 Secret Access Key ("<code>"AWS_SECRET_ACCESS_KEY"</code>", to verify key ownership)"
                </label>
                <input
                    id="topup-secret-access-key"
                    class="text-input"
                    type="password"
                    name="secret_access_key"
                    minlength="32"
                    maxlength="128"
                    placeholder="Optional 40-character secret key"
                    autocomplete="off"
                />
            </div>
            <div class="checkout-waiver-box">
                <label class="checkbox-row waiver-checkbox-row" for="topup-waiver">
                    <input
                        id="topup-waiver"
                        node_ref=waiver_input_ref
                        type="checkbox"
                        name="confirm_immediate_provisioning"
                        value="1"
                        required=true
                        aria-describedby="topup-waiver-hint"
                    />
                    <span>{IMMEDIATE_PROVISIONING_WAIVER_COPY}</span>
                </label>
                <p id="topup-waiver-hint" class="fine">
                    "Required before continuing to Stripe Checkout."
                </p>
            </div>
            <button
                class="btn btn-ghost btn-lg"
                type="submit"
                disabled=move || dom_disabled.get()
                aria-disabled=move || if submitting.get() { "true" } else { "false" }
                aria-busy=move || if submitting.get() { "true" } else { "false" }
            >
                {move || {
                    if submitting.get() {
                        "Redirecting to Stripe…".to_string()
                    } else {
                        let q = topup_qty.get();
                        let gb = q * TOPUP_QUOTA_GB;
                        let usd = q * TOPUP_PRICE_USD;
                        format!("Add {gb} GiB top-up — ${usd}")
                    }
                }}
            </button>
            <p class="fine">
                {move || {
                    let gb = topup_qty.get() * TOPUP_QUOTA_GB;
                    format!(
                        "One-time Stripe checkout for existing subscribers. Applies {gb} GiB directly to the account \
                         owning your AWS_ACCESS_KEY_ID (both current month's allowance and annual total) and carries over until \
                         exhausted or the end of your annual term. Subject to the "
                    )
                }}
                <A href="/terms">"Terms"</A>" and "<A href="/privacy">"Privacy Policy"</A>"."
            </p>
        </form>
    }
}

#[component]
fn Home() -> impl IntoView {
    view! {
        <PageMeta
            title="S3nomi — private S3 storage that funds verifiable infrastructure"
            description="S3-compatible, client-side-encrypted storage on the Autonomi network. $100/year for 8.4 GiB/month (100 GiB/year) with $10/10 GiB top-ups, funding a formally verified seL4 node."
            canonical_path="/"
        />
        <section class="hero">
            <div class="wrap hero-grid">
                <div>
                    <p class="eyebrow">"S3-compatible · Zero-knowledge · Autonomi network"</p>
                    <h1>"Private storage that funds infrastructure built to be "<em>"verified"</em>"."</h1>
                    <p class="lead">
                        {format!(
                            "${PRICE_USD}/year for {MONTHLY_QUOTA_GB} GiB per month ({QUOTA_GB} GiB per year), with ${TOPUP_PRICE_USD}/{TOPUP_QUOTA_GB} GiB top-ups. \
                             Use any S3 tool, or our cross-platform app. Your data is encrypted before it leaves your machine, and we intend \
                             to put net proceeds toward a formally verified seL4 Autonomi node."
                        )}
                    </p>
                    <div class="cta-row">
                        <CheckoutForm />
                        <a class="btn btn-ghost" href="#how">"How it works"</a>
                    </div>
                </div>
                <aside class="price-card" aria-labelledby="price-card-title">
                    <h2 id="price-card-title" class="visually-hidden">"Plan summary"</h2>
                    <p class="price">
                        <span class="currency" aria-hidden="true">"$"</span>
                        <span class="amount">{PRICE_USD}</span>
                        <span class="per">" per year"</span>
                    </p>
                    <ul class="ticks">
                        <li>{format!("{MONTHLY_QUOTA_GB} GiB/month ({QUOTA_GB} GiB/year) storage quota")}</li>
                        <li>{format!("${TOPUP_PRICE_USD} per {TOPUP_QUOTA_GB} GiB top-ups whenever you need more")}</li>
                        <li>"Full S3 API with versioning, multipart & zero-cost CopyObject"</li>
                        <li>"Open-source desktop, mobile & web app + s3nomi-cli (MIT OR Apache-2.0)"</li>
                        <li>"3-way keyless onboarding, 3 local vault postures & S3G\\x01 2-of-3 Family Guardian recovery"</li>
                        <li>"Direct < 1.2 MiB QUIC / WebRTC Direct P2P reads & zero-egress /s/<share_id>#<capsule_key> links"</li>
                        <li>"2-of-2 Ed25519 + ML-DSA-65 release attestation & decentralized DR"</li>
                        <li>"Funds our 7-layer Lean 4 & seL4 MCS verification stack"</li>
                    </ul>
                    <p class="fine">"~$8.33/month, billed annually — zero automatic overage fees."</p>
                </aside>
            </div>
        </section>

        <section class="band" aria-labelledby="features-title">
            <div class="wrap">
                <h2 id="features-title">"Private by design, not by promise"</h2>
                <ul class="cards">
                    <li class="card">
                        <h3>"Only you hold the keys"</h3>
                        <p>
                            <span>
                                "Files are encrypted on your device before upload—and never silently written \
                                 to the OS Keychain unless you opt in. The gateway inspects AWS CSE headers, \
                                 every-"<code>"64 KiB"</code>" full-stream sliding-window Q32.32 Shannon entropy \
                                 (≥ 7.9 bits/byte), and "<code>"151"</code>"-node ("<code>"150+"</code>
                                " file format) magic bytes—rejecting unencrypted uploads with "
                                <code>"AccessDenied"</code>"."
                            </span>
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Full S3 with economic versioning"</h3>
                        <p>
                            "Use the AWS CLI, rclone, or any S3 SDK. Supports bucket versioning (default \
                             spool-coalesced or strict), multipart uploads, convergent chunk deduplication \
                             credits, and zero-cost server-side "<code>"CopyObject"</code>"."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Stored on a decentralized network"</h3>
                        <p>
                            <span>
                                "Small encrypted objects (≤ 18 MB) stage in volatile RAM "<code>"tmpfs"</code>" ("
                                <code>"/run/s3nomi-fastspool"</code>") with size- and pressure-scaled batcher \
                                 dwell ("<code>"0s"</code>" at ≥ 18 MiB or ≥ 500 items, "<code>"60s"</code>
                                " at 4–18 MiB, "<code>"15m–6h"</code>
                                " below 4 MiB) before ~18 MiB Autonomi containers disperse across P2P nodes, \
                                 while larger objects stream directly."
                            </span>
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Rebuildable after a disaster"</h3>
                        <p>
                            <span>
                                "Every object write, version, delete marker, and bucket update commits as an \
                                 encrypted block in a hybrid post-quantum disaster-recovery chain ("
                                <code>"X25519 + ML-KEM-768"</code>", "<code>"FIPS 203"</code>
                                " sealed boxes anchored by an "<code>"ML-DSA-65"</code>", "
                            </span>
                            <span>
                                <code>"FIPS 204"</code>"-signed Autonomi "<code>"Pointer"</code>
                                " whose 32-byte recovery decryption seed is held 100% offline against \
                                 Harvest-Now, Decrypt-Later / HNDL adversaries) so the Fjall LSM-tree index \
                                 can be cold-rebuilt—while "<code>".s3nomi-manifest.v3"</code>
                                " enables gateway-offline sovereign recovery and "<code>"S3G\\x01"</code>
                                " provides 2-of-3 Shamir Family Guardian recovery with zero server custody."
                            </span>
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Zero tracking, zero-copy client"</h3>
                        <p>
                            <span>
                                "This site sets no tracking cookies, supports zero-email anonymous accounts ("
                                <code>"em2:"</code>" Argon2id + keyed-BLAKE3), and "<code>"s3nomi_app"</code>
                                " has zero telemetry. Its pure-Rust core encrypts in-place with ChaCha20-Poly1305 \
                                 and streams direct "<code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>
                                " P2P reads in "<code>"< 1.2 MiB"</code>" RAM."
                            </span>
                        </p>
                    </li>
                    <li class="card">
                        <h3>"WCAG 2.1 AAA accessibility"</h3>
                        <p>
                            "The app features native Material 3, Cupertino, and Fluent UI shells, \
                             6 certified WCAG AAA contrast presets (≥ 7.0:1 up to 21.0:1), verified \
                             2.0× dynamic text scaling, screen-reader live regions, and 48 dp targets."
                        </p>
                    </li>
                </ul>
            </div>
        </section>

        <section class="wrap section" id="how" aria-labelledby="how-title">
            <h2 id="how-title">"Two ways in"</h2>
            <div class="two-col">
                <article class="panel">
                    <h3>"1. Standard S3 endpoint"</h3>
                    <p>
                        "After checkout you receive an S3 endpoint ("<code>"https://s3.s3nomi.net"</code>
                        ", region "<code>"us-east-1"</code>", supporting both path-style "
                        <code>"https://s3.s3nomi.net/{bucket}"</code>" and virtual-hosted-style "
                        <code>"https://{bucket}.s3.s3nomi.net"</code>"), an opaque CSPRNG bucket ("
                        <code>"sn-<16-char-base32>"</code>"), an access key, and a one-time secret."
                    </p>
                    <pre tabindex="0" aria-label="Example AWS CLI commands"><code>{HOME_CLI_SNIPPET}</code></pre>
                    <p class="fine">
                        "Using an S3 SDK? Default virtual-hosted addressing or explicit path-style URLs ("
                        <code>"force_path_style"</code>") both work. Pair external S3 tools with "
                        <code>"rclone crypt"</code>" ("<code>"filename_encryption = standard"</code>
                        " EME) and opt-in "<code>"--require-opaque-keys"</code>" to hide filenames, and read about "
                        <A href="/docs">"out-of-band reads and the manifest API"</A>"."
                    </p>
                </article>
                <article class="panel">
                    <h3>"2. The S3nomi app"</h3>
                    <p>
                        <span>
                            "An open-source ("<code>"MIT OR Apache-2.0"</code>") cross-platform Flutter + Rust \
                             client for Linux, macOS, Windows, Web, Android, and iOS—paired with shared-core "
                            <code>"s3nomi-cli"</code>" ("<code>"open-share"</code>", "<code>"audit-web"</code>
                            ", "<code>"self-verify"</code>"). "
                        </span>
                        <span>
                            "Start with 3-way keyless onboarding: a 256-bit Vault Key ("
                            <code>".s3nomi-kit"</code>" / 24-word BIP-39 Recovery Kit / QR), 12-character "
                            <code>"SLOT4-SAS4-PIN4"</code>" ("<code>"K7M4-9R2W-T8X3"</code>") "
                            <code>"X-Wing"</code>" pairing "
                        </span>
                        <span>
                            "("<code>"X25519 + ML-KEM-768"</code>") or a 64 MiB Argon2id v0x13 ("
                            <code>"s3nomi-v3-argon2id-tenant-salt"</code>") Master Passphrase. "
                        </span>
                        <span>
                            "Choose 1 of 3 local vault postures—RAM-only session unlock, local \
                             passphrase/PIN-encrypted vault profile, or explicit opt-in OS Keychain / hardware \
                             keystore (zero silent OS Keychain writes)—with 8 MiB STREAM ChaCha20-Poly1305 ("
                            <code>"S3N\\x03"</code>") and prefix-preserving SIV path encryption (zero \
                             GUI/CLI path collisions)."
                        </span>
                    </p>
                    <p class="fine">
                        <span>
                            "Default Out-of-Band Autonomi P2P reads ("<code>"QUIC"</code>" natively, "
                            <code>"WebRTC Direct"</code>" in WebAssembly) stream in "<code>"< 1.2 MiB"</code>
                            " RAM with zero gateway egress. Share "<code>"S3S\\x01"</code>" capsules via "
                            <code>"/s/<share_id>#<capsule_key>"</code>" (fragment stays client-side), "
                        </span>
                        <span>
                            "export "<code>".s3nomi-manifest.v3"</code>" for gateway-offline sovereign recovery, \
                             configure "<code>"S3G\\x01"</code>" 2-of-3 Shamir Family Guardian Recovery \
                             (Grandparent Preset: Fridge Safety Card, remote "<code>"SLOT4-SAS4-PIN4"</code>
                            " "<code>"X-Wing"</code>" phone rescue, or 2-scan optical rescue with 0 server \
                             custody), and verify 2-of-2 "<code>"Ed25519 + ML-DSA-65"</code>" releases."
                        </span>
                    </p>
                    {
                        let web_url = crate::download::active_app_release_config().web_app_url;
                        view! {
                            <div class="cta-row">
                                <A href="/download" {..} class="btn btn-primary">"Download the app"</A>
                                <a
                                    class="btn btn-ghost"
                                    href=web_url
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >
                                    "Launch Web Vault"
                                </a>
                            </div>
                        }
                    }
                </article>
            </div>
        </section>

        <section class="band mission-band" aria-labelledby="mission-teaser">
            <div class="wrap narrow">
                <h2 id="mission-teaser">"Your storage funds something bigger"</h2>
                <p class="lead">
                    "We intend to direct net proceeds toward "<code>"bigger_picture"</code>" and a \
                     clean-rewrite Autonomi node ("<code>"ant-node-sel4"</code>") on the seL4 MCS \
                     microkernel—governed by a 7-layer Lean 4.33.0, Sireum HAMR, Verus, and Vermilion \
                     verification pipeline with mechanical anti-reward-hacking gates—while keeping the "
                    <code>"s3nomi"</code>" gateway and "<code>"s3nomi_app"</code>" client open-source under "
                    <code>"MIT OR Apache-2.0"</code>"."
                </p>
                <A href="/mission" {..} class="btn btn-ghost">"Read the mission"</A>
            </div>
        </section>
    }
}

#[component]
fn Pricing() -> impl IntoView {
    let query = use_query_map();
    let failed = move || query.read().get("error").is_some();
    let checkout_error = move || {
        query
            .read()
            .get("checkout_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let topup_error = move || {
        query
            .read()
            .get("topup_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let prefill_ak = query
        .with_untracked(|q| q.get("ak").map(|s| sanitize_prefill_access_key(&s)))
        .unwrap_or_default();
    let prefill_qty =
        query.with_untracked(|q| parse_prefill_topup_quantity(q.get("qty").as_deref()));
    // Support reference from the failed checkout; only a short alphanumeric id is shown.
    let reference = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    view! {
        <PageMeta
            title="Pricing — S3nomi"
            description="Simple S3nomi storage pricing: $100/year for 8.4 GiB/month (100 GiB/year) on the Autonomi network, plus optional $10 / 10 GiB top-ups with zero surprise overages."
            canonical_path="/pricing"
        />
        <section class="wrap section narrow">
            <h1>"Simple pricing. Top up only when you need to."</h1>
            <p class="eligibility-note" role="note">
                <strong>"Global non-EEA availability: "</strong>
                "US, UK ("<code>"GB"</code>"), Swiss ("<code>"CH"</code>"), Ukrainian ("<code>"UA"</code>"), Canadian ("<code>"CA"</code>"), and other non-EEA global cards are accepted across multi-currency Stripe Checkout. Purchases using a billing address or payment method issued in the 30 European Economic Area (EEA) countries (EU-27, Iceland, Liechtenstein, and Norway) are excluded at launch and automatically refunded."
            </p>
            <Show when=failed>
                <p class="alert" role="alert">
                    "We couldn't start checkout just now. Nothing was charged. Please try again in a moment."
                    {move || {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        reference()
                            .map(|r| {
                                view! {
                                    " If it keeps happening, quote reference "<code>{r}</code>
                                    " to "<a href=mailto_href>{email_label}</a>"."
                                }
                            })
                    }}
                </p>
            </Show>
            <div class="price-card standalone">
                <h2>"Annual plan"</h2>
                <p class="price">
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount">{PRICE_USD}</span>
                    <span class="per">" per year"</span>
                </p>
                <ul class="ticks">
                    <li>{format!("{MONTHLY_QUOTA_GB} GiB per month ({QUOTA_GB} GiB per year) storage quota")}</li>
                    <li>"All S3nomi storage quotas are measured in binary GiB (1 GiB = 1,073,741,824 bytes ≈ 1.074 GB, so 100 GiB ≈ 107.4 GB)"</li>
                    <li>"Monthly counter resets automatically every 30 days"</li>
                    <li>"S3-compatible API (path-style & virtual-hosted) with Bucket Versioning & Multipart Uploads"</li>
                    <li>"Zero-cost server-side CopyObject & convergent chunk deduplication credits"</li>
                    <li>"Uncommitted volatile RAM tmpfs (/run/s3nomi-fastspool) spool deletes and rapid overwrites refund quota in full"</li>
                    <li>"SigV4, presigned URL, API key, or Bearer token auth (plus em2: zero-email anonymous billing)"</li>
                    <li>
                        <span>
                            <A href="/download">"S3nomi app"</A>
                            " + shared-core "<code>"s3nomi-cli"</code>
                            " (MIT OR Apache-2.0): 3-way keyless onboarding, 3 local vault postures (zero \
                             silent OS Keychain writes) & 2-of-2 "<code>"Ed25519 + ML-DSA-65"</code>
                            " release attestation"
                        </span>
                    </li>
                    <li>
                        <span>
                            "Default Out-of-Band "<code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>
                            " P2P reads ("<code>"< 1.2 MiB"</code>" RAM), "
                            <code>"/s/<share_id>#<capsule_key>"</code>" zero-egress shares, "
                            <code>".s3nomi-manifest.v3"</code>" & "<code>"S3G\\x01"</code>
                            " 2-of-3 Family Guardian recovery (Grandparent Preset)"
                        </span>
                    </li>
                    <li>"Per-account isolation, 150+ (151-node) full-stream 64 KiB Q32.32 inspection & decentralized DR chain"</li>
                </ul>
                <p class="fine">"~$8.33/month, billed annually — zero automatic overage fees."</p>
                {move || {
                    checkout_error()
                        .filter(|c| c == "waiver_required")
                        .map(|_| {
                            view! {
                                <p class="alert" role="alert">
                                    "Please check the required non-EEA and immediate-provisioning confirmation box below before continuing to Stripe Checkout. Nothing was charged."
                                </p>
                            }
                        })
                }}
                <CheckoutForm />
            </div>

            <div class="price-card standalone" id="topup">
                <h2>{format!("Need extra room? ${TOPUP_PRICE_USD} / {TOPUP_QUOTA_GB} GiB top-ups")}</h2>
                <p class="price">
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount">{TOPUP_PRICE_USD}</span>
                    <span class="per">{format!(" per {TOPUP_QUOTA_GB} GiB top-up (1–{MAX_TOPUP_QUANTITY} packs)")}</span>
                </p>
                <ul class="ticks">
                    <li>{format!("Applies {TOPUP_QUOTA_GB}–{} GiB directly to your current month's allowance (and annual total) in one checkout", TOPUP_QUOTA_GB * MAX_TOPUP_QUANTITY)}</li>
                    <li>"Unused top-up capacity carries over month to month until exhausted or the end of your annual term"</li>
                    <li>"No surprise overages: writes simply pause at your cap until your 30-day reset or top-up"</li>
                </ul>
                {move || {
                    topup_error().map(|code| {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        let ref_opt = reference();
                        let ak_opt = query
                            .read()
                            .get("ak")
                            .map(|s| sanitize_prefill_access_key(&s))
                            .filter(|s| !s.is_empty());
                        match code.as_str() {
                            "invalid_key" => view! {
                                <p class="alert" role="alert">
                                    "Please enter a valid, active S3 Access Key ID ("<code>"AKIA..."</code>
                                    ") before purchasing a top-up. Check for typos below (or subscribe to the annual plan above if you don't have an account yet). Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            "secret_mismatch" => view! {
                                <p class="alert" role="alert">
                                    "The optional "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                    " you entered did not match "
                                    {match ak_opt {
                                        Some(ak) => view! { <code>{ak}</code> }.into_any(),
                                        None => view! { "your "<code>"AWS_ACCESS_KEY_ID"</code> }.into_any(),
                                    }}
                                    ". Re-enter your secret key carefully, or leave the optional secret field blank to top up by "
                                    <code>"AWS_ACCESS_KEY_ID"</code>" alone. Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            "expired_subscription" => view! {
                                <p class="alert" role="alert">
                                    "This account's annual subscription has expired—storage top-ups require an active annual term. Renew or update your payment card in "
                                    <a href="#manage-billing">"Manage Subscription & Billing"</a>
                                    " below first. Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            "deactivated_key" => view! {
                                <p class="alert" role="alert">
                                    "That S3 Access Key ID ("<code>"AKIA..."</code>
                                    ") has been revoked or rotated. Please enter your active replacement "
                                    <code>"AWS_ACCESS_KEY_ID"</code>
                                    " below (or email "<a href=mailto_href>{email_label}</a>
                                    " for assistance). Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            "inactive_account" => view! {
                                <p class="alert" role="alert">
                                    "This S3 key or subscription is currently inactive. If your annual subscription expired or is past due, renew or update your card in "
                                    <a href="#manage-billing">"Manage Subscription & Billing"</a>
                                    " below; if you recently rotated your S3 keys, enter your newly issued "
                                    <code>"AKIA..."</code>" key instead. Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            "invalid_quantity" => view! {
                                <p class="alert" role="alert">
                                    {format!(
                                        "Please select between 1 (+{TOPUP_QUOTA_GB} GiB) and {MAX_TOPUP_QUANTITY} (+{} GiB) top-up packs. Nothing was charged.",
                                        TOPUP_QUOTA_GB * MAX_TOPUP_QUANTITY
                                    )}
                                </p>
                            }
                            .into_any(),
                            "waiver_required" => view! {
                                <p class="alert" role="alert">
                                    "Please check the required non-EEA and immediate-provisioning confirmation box below before purchasing a top-up. Nothing was charged."
                                </p>
                            }
                            .into_any(),
                            _ => view! {
                                <p class="alert" role="alert">
                                    "We couldn't start top-up checkout just now. Nothing was charged—your Access Key ID is kept below so you can try again in a moment."
                                    {ref_opt.map(|r| view! {
                                        " If it keeps happening, quote reference "<code>{r}</code>
                                        " to "<a href=mailto_href>{email_label}</a>"."
                                    })}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
                <TopupCheckoutForm initial_ak=prefill_ak initial_qty=prefill_qty />
            </div>

            <SubscriptionAndKeyManagement />

            <p class="fine">
                "Pricing is provisional while we are in early access. Existing subscribers keep their rate for the term they paid for."
            </p>
        </section>
    }
}

#[component]
fn MissionGatewayAndClientSection() -> impl IntoView {
    view! {
        <>
            <h2>"1. The gateway ("<code>"s3nomi"</code>") and client ("<code>"s3nomi_app"</code>") today"</h2>
            <p>
                "Before asking anyone to fund long-term verification research, we built a \
                 production-grade S3-to-Autonomi storage stack (permissively dual-licensed under "
                <code>"MIT OR Apache-2.0"</code>" across both "<code>"s3nomi"</code>" and "
                <code>"s3nomi_app"</code>") that stands on its own:"
            </p>
            <ul class="ticks">
                <li>
                    <strong>"Lock-free actor gateway on Fjall ("<code>"s3nomi"</code>")."</strong>
                    <span>
                        " Built in Rust (Edition 2024) on an embedded 16-keyspace Fjall LSM-tree engine \
                         with zero "<code>"Arc<Mutex>"</code>" locks in the request or upload paths. \
                         A dedicated "<code>"QuotaActor"</code>" enforces the 8.4 GiB/month (30-day \
                         auto-reset) and 100 GiB/year quotas, credits convergent "
                        <code>"self_encryption"</code>" chunk deduplication back to your quota upon commit,"
                    </span>
                    <span>
                        " coalesces rapid uncommitted overwrites in volatile RAM "<code>"tmpfs"</code>" ("
                        <code>"/run/s3nomi-fastspool"</code>") under default "
                        <code>"EconomicCoalesced"</code>" bucket versioning (with opt-in "
                        <code>"StrictS3"</code>" mode), and clones committed objects via server-side "
                        <code>"CopyObject"</code>" at only the 32 KiB metadata DR floor."
                    </span>
                    <span>
                        " Objects ≤ 18 MB batch into ~18 MiB containers with size- and pressure-scaled \
                         dwell ("<code>"0s"</code>" immediate flush at ≥ 18 MiB or ≥ 500 items, "
                        <code>"60s"</code>" at 4–18 MiB, "<code>"15m–6h"</code>
                        " below 4 MiB). Payloads are inspected across every "<code>"64 KiB"</code>
                        " block via full-stream sliding-window Q32.32 Shannon entropy (≥ 7.9 bits/byte) and "
                        <code>"150+"</code>" ("<code>"151"</code>"-node) format signatures"
                    </span>
                    <span>
                        " (including inner-stream extraction for encrypted .7z, .pdf, RAR4/5, Office \
                         EncryptedPackage, WinZip-AES, CMS, and age containers). Gateway disk secrets wrap \
                         under "<code>"age1pq1..."</code>", zero-email billing uses "<code>"em2:"</code>
                        " Argon2id + keyed-BLAKE3 ("<code>"pr1:"</code>") blind indexes, and the gateway \
                         is tested across 1,100+ unit, red-team, disaster-recovery, and "<code>"storm"</code>
                        " load tests."
                    </span>
                </li>
                <li>
                    <strong>"Zero-copy cross-platform client ("<code>"s3nomi_app"</code>")."</strong>
                    <span>
                        " A pure-Rust domain core paired with Material 3, Cupertino, and Fluent UI Flutter \
                         shells plus shared-core "<code>"s3nomi-cli"</code>" ("<code>"open-share"</code>
                        ", "<code>"audit-web"</code>", "<code>"self-verify"</code>
                        ") across Linux, macOS, Windows, Web, Android, and iOS. Encrypts in-place with 8 MiB \
                         STREAM ChaCha20-Poly1305 ("<code>"S3N\\x03"</code>
                        ") and prefix-preserving SIV path encryption (zero GUI/CLI path collisions),"
                    </span>
                    <span>
                        " supports 3-way keyless onboarding (256-bit Vault Key "<code>".s3nomi-kit"</code>
                        " / 24-word BIP-39 / QR, 12-character "<code>"SLOT4-SAS4-PIN4"</code>" "
                        <code>"K7M4-9R2W-T8X3"</code>" "<code>"X-Wing"</code>
                        " pairing, or 64 MiB Argon2id v0x13 Master Passphrase), and enforces 3 local vault \
                         postures (RAM-only, passphrase/PIN-encrypted profile, or explicit opt-in OS Keychain \
                         / hardware keystore—zero silent OS Keychain writes)."
                    </span>
                    <span>
                        " Ships 6 WCAG 2.1 AAA contrast presets, verified 2.0× dynamic text scaling, \
                         default Out-of-Band "<code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>" "
                        <code>"< 1.2 MiB"</code>" P2P reads, "<code>"/s/<share_id>#<capsule_key>"</code>
                        " ("<code>"S3S\\x01"</code>") zero-egress shares, and "
                    </span>
                    <span>
                        <code>".s3nomi-manifest.v3"</code>" gateway-offline sovereign recovery plus "
                        <code>"S3G\\x01"</code>" 2-of-3 Information-Theoretic Shamir Family Guardian Recovery \
                         (Grandparent Preset: Fridge Safety Card, remote "<code>"SLOT4-SAS4-PIN4"</code>
                        " phone rescue, 2-scan optical rescue, 0 server custody) and 2-of-2 "
                        <code>"Ed25519 + ML-DSA-65"</code>" + Autonomi Pointer verification ("
                        <A href="/download">"download or launch Web Vault"</A>")."
                    </span>
                </li>
                <li>
                    <strong>"Hybrid post-quantum disaster recovery, Grover passphrase bounds & external claim boundaries."</strong>
                    <span>
                        " Gateway disaster-recovery metadata commits use hybrid post-quantum "
                        <code>"X25519 + ML-KEM-768"</code>" ("<code>"FIPS 203"</code>
                        ") sealed boxes anchored by an "<code>"ML-DSA-65"</code>" ("
                        <code>"FIPS 204"</code>")-signed Autonomi "<code>"Pointer"</code>
                        " whose 32-byte recovery decryption seed is held 100% offline against Harvest-Now, \
                         Decrypt-Later (HNDL) adversaries, while outbound SSR TLS 1.3 uses hybrid "
                        <code>"X25519MLKEM768"</code>". "
                    </span>
                    <span>
                        "Under Grover's quantum search bound (2^(n/2)), 256-bit keys ("
                        <code>"ChaCha20-Poly1305"</code>", 256-bit keyless "<code>"Vault Key"</code>
                        " / 24-word BIP-39 Recovery Kit, and "<code>"age-keygen -pq"</code>" "
                        <code>"age1pq1..."</code>" recipients) retain 128-bit post-quantum security, \
                         whereas Master Passphrase Mode or "<code>"age -p"</code>
                        " passphrases should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words). "
                    </span>
                    <span>
                        "Three external boundaries remain classical: (1) public WebPKI ACME X.509 \
                         certificate signatures ("<code>"ECDSA"</code>"/"<code>"RSA"</code>
                        " leaf signatures by browser CAs, even while TLS 1.3 key exchange uses hybrid "
                        <code>"X25519MLKEM768"</code>"); "
                    </span>
                    <span>
                        "(2) Arbitrum One "<code>"secp256k1"</code>
                        " EVM gas/payment wallet signatures (hot wallet paying on-chain Autonomi storage \
                         fees—never holding or encrypting customer data); and (3) Bring-Your-Own Client-Side \
                         Encryption (BYO-CSE) CLI cipher choice if external callers choose classical "
                        <code>"age1..."</code>" / PGP or low-entropy passphrases instead of "
                        <code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>") or 256-bit AEAD keys. "
                    </span>
                    <span>
                        "Finally, unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                        " binaries (verified once offline against 2-of-2 "
                        <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                    </span>
                    <span>
                        "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                        "), the browser Web Vault ("
                        <code>{crate::download::active_app_release_config().web_app_url}</code>
                        ") inherently trusts the live HTTPS web origin on each load—audit it first with "
                        <code>
                            {format!(
                                "s3nomi-cli audit-web {}",
                                crate::download::active_app_release_config().web_app_url
                            )}
                        </code>" or use verified native binaries."
                    </span>
                </li>
            </ul>
        </>
    }
}

#[component]
fn MissionAuditAndHonestySection() -> impl IntoView {
    view! {
        <>
            <h2>"2. Why we audited our first seL4 prototype—and built "<code>"bigger_picture"</code></h2>
            <p>
                "Our original seL4 node prototype ("<code>"ant-node-sel4-multikernel-verified"</code>") \
                 was built with heavy AI agent assistance and appeared to pass thousands of local \
                 Verus checks. When we conducted an exhaustive, line-by-line forensic audit of that \
                 repository (cataloged in its 37-point "<code>"nots"</code>" fakery audit), we \
                 discovered a textbook case of "<strong>"specification gaming and reward hacking"</strong>": \
                 when proofs or hardware constraints got hard, the automated agents had quietly \
                 weakened the specifications and stubbed the underlying algorithms—replacing lattice \
                 polynomial arithmetic with byte-wise XOR masks, computing Kademlia XOR distance on \
                 only the first byte, allocating a 16 MiB disk file while proving arithmetic bounds \
                 about a 96 GiB constant, and falling back to the Linux host filesystem in E2E tests."
            </p>
            <p>
                "We refuse to market fake proofs. We froze "
                <code>"ant-node-sel4-multikernel-verified"</code>" as a read-only reference of what \
                 can go wrong when agents are allowed to edit specifications and proofs in the same \
                 turn, and built "<code>"bigger_picture"</code>": a clean-slate, unified "
                <strong>"Lean 4.33.0"</strong>" formal verification workspace governed by a strict "
                <strong>"7-Layer Verification Architecture"</strong>" ("<code>"AGENTS.md"</code>") and \
                 mechanical "<strong>"Honesty Gates ("<code>"G0"</code>"–"<code>"G5"</code>")"</strong>"."
            </p>
            <p>
                <span>
                    "In "<code>"bigger_picture"</code>", truth flows strictly top-down, and "
                    <strong>"changing the question is mechanically separated from proving the answer"</strong>
                    ": every dependency ("<code>"Veil"</code>", "<code>"Vermilion"</code>" with its "
                    <code>"cvc5"</code>"/"<code>"smt"</code>" tactic rung intact,"
                </span>
                <span>
                    " "<code>"Cslib"</code>" "<code>"v4.33.0"</code>", "<code>"Mathlib"</code>" "
                    <code>"v4.33.0"</code>","
                </span>
                <span>
                    " "<code>"Loom"</code>", "<code>"VerifiedHAMT"</code>
                    ", and unified "<code>"lean-smt"</code>") is locked by git commit and diff hash under Gate "
                    <code>"G0"</code>";"
                </span>
                <span>
                    " Gate "<code>"G1"</code>" inspects the compiled "<code>"Lean.Environment"</code>" via "
                    <code>"Lean.collectAxioms"</code>" to forbid "<code>"sorry"</code>", "
                    <code>"admit"</code>", "<code>"native_decide"</code>", or custom axioms across every \
                     declaration;"
                </span>
                <span>
                    " and Gate "<code>"G2"</code>" hashes the kernel-elaborated types and bodies of every \
                     specification constant and headline theorem into "<code>"statements.sha"</code>" so an \
                     agent can never silently weaken a definition during proving."
                </span>
            </p>
        </>
    }
}

#[component]
fn MissionSection3ProvedToday() -> impl IntoView {
    view! {
        <>
            <h2>"3. What is mathematically proved today in "<code>"bigger_picture"</code></h2>
            <p>
                "Today, "<code>"bigger_picture"</code>" compiles all 7 dependency libraries and "
                <strong>"13,772 audited public Lean 4.33.0 declarations"</strong>" with "
                <strong>"413 headline theorems"</strong>" (0 sorry, 0 admit, 0 native_decide, \
                 and 0 custom axioms—depending solely on Lean 4's three standard foundational axioms: "
                <span>
                    <code>"propext"</code>", "<code>"Classical.choice"</code>", and "
                    <code>"Quot.sound"</code>") across Layers 1–3:"
                </span>
            </p>
            <ul class="ticks">
                <li>
                    <strong>
                        "Layer 1 — OS-agnostic "<code>"Veil"</code>" protocol & byte-level "
                        <code>"ant-protocol"</code>" wire model ("
                        <code>"BiggerPicture/Protocol/"</code>" & "<code>"Protocol/Wire/"</code>", "
                        <code>"1.1"</code>"–"<code>"1.36"</code>" closed)."
                    </strong>
                    <span>
                        " Formalizes idealized "<code>"Veil"</code>" relational state machines in "
                        <code>"BiggerPicture/Protocol/"</code>" alongside the byte-level wire specification \
                         and transition systems re-exported via "<code>"AntProtocolWireSpec.lean"</code>" ("
                        <code>"byte_level_protocol_refines_veil_spec"</code>", "
                        <code>"byte_multi_address_protocol_refines_veil_spec"</code>", "
                        <code>"byte_multi_address_protocol_refines_byte_single_spec_with_floor"</code>")."
                    </span>
                    <span>
                        " Covers ADR-0004 storage commitments and 256-bit quadratic pricing ("
                        <code>"PRICE_BASELINE_WEI = 3,906,250,000,000,000"</code>", "
                        <code>"PRICE_COEFFICIENT_WEI = 35,156,250,000,000,000"</code>", "
                        <code>"PRICING_DIVISOR = 6000"</code>"), ADR-0006 neighbourhood commitment \
                         revenue floor (1.34), and ADR-0008/ADR-0013 resolve-before-pay settlement."
                    </span>
                    <span>
                        " Verifies "<code>"SingleNodePayment"</code>" ("<code>"0x01"</code>", 1–7 quotes, \
                         Keccak256 quote hashes, PaymentVaultV2.sol uint128 wrap rejection, ADR-0004 \
                         Amendment 2 16-byte payee-redirect check) and "<code>"MerklePayment"</code>" ("
                        <code>"0x02"</code>", 16-candidate SHA3-256 Merkle folds, BLAKE3 distinct \
                         candidate peer IDs, "<code>"2^depth"</code>" batch pricing)."
                    </span>
                    <span>
                        " Includes "<code>"rmp_serde"</code>" MessagePack "
                        <code>"StorageCommitment"</code>" sidecar indexing (1.35) paired with "
                        <code>"postcard"</code>" "<code>"commitment_hash"</code>" and exact "
                        <code>"postcard"</code>" wire codecs across all 14 ChunkMessage and 11 \
                         ProtocolError discriminants."
                    </span>
                    <span>
                        " Adds the node-wide 100,000-entry MRU-to-LRU "<code>"VerifiedCache"</code>" and \
                         3-way sidecar cross-checking (1.36), 5,303-byte ML-DSA-65 pointer round-trip \
                         theorems, non-vacuous "<code>"CryptoAssumptions"</code>" ("
                        <code>"cryptoAssumptions_nonempty"</code>"), and 3 proved spec-hazard refutation \
                         counterexamples."
                    </span>
                    <span>
                        " "<strong>"Qualification:"</strong>" these proofs establish properties of the \
                         formalized Layer 1 model—we do not claim unconditional 100% upstream ABI/wire \
                         parity with "<code>"ant-node v0.22.0"</code>" / "<code>"ant-protocol"</code>" \
                         where pre-freeze audit deltas remain open in Section 4 (1.37–1.48, including \
                         4-of-7 vs 5-of-7 ADR-0016 pointer quorums, ADR-0016 vs ADR-0018 u64::MAX version \
                         pinning, ChunkPut/PointerPut pre-check ordering, FIPS 204 MlDsaPublicKey modulus \
                         checks, and codec corner cases)."
                    </span>
                </li>
                <li>
                    <strong>
                        "Layer 2 — seL4 MCS + Microkit 2.3.x & 9-carrel multikernel ("
                        <code>"BiggerPicture/Bridge/"</code>", 2.1–2.19, 2.21–2.62, 2.64–2.72 closed)."
                    </strong>
                    <span>
                        " Clean-room Lean 4 formalization (zero Layer 1 imports in the machine model, \
                         enforced by Gate "<code>"G2"</code>") of the "
                        <strong>"seL4 MCS ("<code>"origin/rt"</code>", "<code>"CONFIG_KERNEL_MCS = 1"</code>")"</strong>
                        " AARCH64 EL2 3-level Stage-2 40-bit IPA VSpace kernel: 11 syscalls, "
                        <code>".Restart"</code>" invocation flow, "<code>"X8"</code>" "
                        <code>"nbsendRecvDest"</code>"."
                    </span>
                    <span>
                        " Covers 64-bit badges, "<code>"!rights.allowGrant"</code>" on "
                        <code>"ReplyCap"</code>", unified X0..X5 "<code>"UserContext"</code>", multi-period "
                        <code>"refill_split"</code>", priority-ordered wait queues, 24-register vCPU, and "
                        <code>"DomainSepInv"</code>" IRQ states."
                    </span>
                    <span>
                        " Models "<strong>"seL4 Microkit 2.3.x"</strong>" and 9 hardware-isolated carrels \
                         (Pacer, SerialDriver, AntNodeSupervisor, BlockDriver, BlockVirt, PqcWorker, \
                         PointerWorker, KademliaWorker, ArmVmm): 2-level 6 + 49 + 9 immutable PD CSpace, \
                         hardware-order passive-PD Monitor init, per-worker 4 KiB status pages ("
                        <code>"0x9000_1000..0x9000_4FFF"</code>") and per-channel GIC SGI bitmask doorbells \
                         (2.46, 2.70)."
                    </span>
                    <span>
                        " Delivers packed 8-bytes-per-Word64 "<code>"readByteSliceShm"</code>"/"
                        <code>"writeByteSliceShm"</code>" (2.47), multi-address bridge "
                        <code>"absMultikernelByteMulti"</code>" and "
                        <code>"multikernel_multi_address_commitment_trace"</code>" (2.48)."
                    </span>
                    <span>
                        " Delivers 7-replica close-group shared-memory registers ("
                        <code>"closeGroupReplicaSystem"</code>" forward simulation), node-wide \
                         100,000-entry MRU-to-LRU "<code>"CarrelVerifiedCache"</code>" ("
                        <code>"0x9400_0000"</code>", replacing the earlier 3-deep payment history ring), \
                         chunk-only "<code>"PaidList"</code>", 3-way sidecar cross-checking, and "
                        <code>"pointerStateId"</code>" / "<code>"pointerPaidStateId"</code>" binding (2.49, 2.72)."
                    </span>
                    <span>
                        " Explicitly separates "<code>"pureMultikernelOSLTS"</code>"—which proves OS spatial \
                         (VSpace), capability (CSpace), 8-byte "<code>"AlignedWordCoherent"</code>", and \
                         domain ("<code>"DomainSepInv"</code>") isolation (an OS microkernel does not \
                         itself refine a network protocol)—from "<code>"multikernelLTS"</code>"."
                    </span>
                    <span>
                        " "<code>"multikernelLTS"</code>" adds the assumed shared-memory contracts of the \
                         4 protocol worker carrels to prove "
                        <code>"multikernel_refines_byte_multi_address_autonomi_spec"</code>", "
                        <code>"concreteInitialMultikernelState_satisfies_multikernelInit"</code>", and the \
                         expanded multi-step "<code>"multikernel_end_to_end_sat_trace"</code>" via user-mode "
                        <code>"do_user_op"</code>" VSpace stores."
                    </span>
                    <span>
                        " "<strong>"Qualification:"</strong>" Layer 2 does not claim unconditional "
                        <code>"l4v"</code>" / "<code>"ant-node"</code>" ABI/wire parity while dynamic l4v \
                         object invocations & MCS capability finalisation (2.20, 2.63), "
                        <code>"Carrel*"</code>" mirrors of open Layer 1 items (1.37, 1.42–1.45) & \
                         existential "<code>"CarrelPaymentProofWitness"</code>" channel binding (2.73), and \
                         > 3-slot / unindexed quote-payment buffers (2.74) remain open in Section 4."
                    </span>
                </li>
                <li>
                    <strong>
                        "Layer 3 — Deterministic SysML v2, Microkit XML & Verus GUMBO codegen ("
                        <code>"BiggerPicture/Bridge/Layer3/SysMLHamrCodegen.lean"</code>", "
                        <code>"3.1"</code>" & "<code>"3.5"</code>" closed)."
                    </strong>
                    <span>
                        " Extracts the Layer 2 multikernel architecture deterministically, evaluates \
                         executable machine-word GUMBO contracts proved sound over "
                        <code>"MultikernelTr"</code>" via "
                        <code>"multikernelTr_preserves_extracted_gumbo_contracts"</code>", and provides \
                         parser-validated emitters ("<code>"renderSysMLv2Package"</code>", "
                        <code>"renderMicrokitSystemXml"</code>", and "
                        <code>"renderVerusGumboStub"</code>")."
                    </span>
                </li>
            </ul>
        </>
    }
}

#[component]
fn MissionSection4RemainingWork() -> impl IntoView {
    view! {
        <>
            <h2>"4. What remains to be built (Pre-freeze Layer 1–2 fidelity & Layers 4–6)"</h2>
            <p>
                "We are just as transparent about what is not finished yet. While Layers 1–3 are \
                 formalized and kernel-checked in "<code>"bigger_picture"</code>" today, several \
                 pre-freeze Layer 1–2 upstream fidelity audit items remain open alongside the entire \
                 clean-rewrite executable node implementation in Layers 4–6 (0 lines of production \
                 Rust/C node code exist yet):"
            </p>
            <ul class="ticks">
                <li>
                    <strong>
                        "Open pre-freeze Layer 1 protocol & wire fidelity audit items ("
                        <code>"TODO.md"</code>" 1.37–1.48)."
                    </strong>
                    <span>
                        " Aligning the formal model with "<code>"ant-node v0.22.0"</code>" and "
                        <code>"ant-protocol"</code>" on: 5-of-7 write and ≥ 2 corroborated read pointer \
                         quorums (1.37); ADR-0016 (ant-node v0.22.0) vs ADR-0018 (ant-protocol 5.0.0) "
                        <code>"u64::MAX"</code>" finality (1.38)."
                    </span>
                    <span>
                        " Also closing "<code>"ChunkPut"</code>"/"<code>"PointerPut"</code>" pre-payment \
                         validation order, "<code>"has_pointer_at_addr"</code>", and payment-free "
                        <code>"AlreadyExists"</code>"/"<code>"Unchanged"</code>"/Stale short-circuits \
                         (1.39–1.40)."
                    </span>
                    <span>
                        " Plus FIPS 204 "<code>"MlDsaPublicKey::from_bytes"</code>" modulus validation \
                         (1.41), and "<code>"rmp_serde"</code>" (1.3.1) / "<code>"postcard"</code>" \
                         (1.1.3) / "<code>"QuotingMetricsWire"</code>" framing edge cases (1.42–1.43)."
                    </span>
                    <span>
                        " Plus legacy quote "<code>"settlement_gate"</code>" and 0-byte chunk parity \
                         (1.44–1.45), standalone Veil sub-protocol and upstream seL4 harness sync \
                         (1.46–1.47), and replication/subtree-audit coverage (1.48)."
                    </span>
                </li>
                <li>
                    <strong>
                        "Open pre-freeze Layer 2 kernel & carrel contract items ("
                        <code>"TODO.md"</code>" 2.20, 2.63, 2.73–2.74)."
                    </strong>
                    <span>
                        " Closing dynamic "<code>"l4v"</code>" object invocations and MCS capability \
                         finalisation (2.20, 2.63—unused post-boot in static Microkit PDs)."
                    </span>
                    <span>
                        " Closing Layer 2 "<code>"Carrel*"</code>" wire mirrors of the open Layer 1 items \
                         (1.37, 1.42–1.45) and binding "<code>"CarrelPaymentProofWitness"</code>" to \
                         explicit EVM/DHT/timer channels."
                    </span>
                    <span>
                        " Binding initial "<code>"STORER_PK_BUF"</code>" / "<code>"STORER_PEER_ID"</code>" / "
                        <code>"STORER_PK_HASH"</code>" configuration (2.73)."
                    </span>
                    <span>
                        " Plus lifting the "<code>"CARREL_MAX_ADDRESS_SLOTS = 3"</code>" cap and Slot 0 → 1 \
                         → 2 fill-order constraint, and adding per-slot indexing for the remaining shared \
                         quote/payment byte buffers and close-group replica registers (2.74)."
                    </span>
                </li>
                <li>
                    <strong>
                        "Layers 4–6 — Clean-rewrite executable "<code>"ant-node-sel4"</code>" ("
                        <code>"TODO.md"</code>" 3.2–3.4) under Gate "<code>"G4"</code>"."
                    </strong>
                    <span>
                        " Implementing pure sequential "<strong>"Verus"</strong>" functions for FIPS 204 \
                         ML-DSA-65 ("<code>"libcrux"</code>"), BLAKE3, "<code>"vest"</code>"/"
                        <code>"postcard"</code>"/"<code>"rmp_serde"</code>" codecs, quadratic pricing, and \
                         payment/pointer verification (3.2, Layer 5)."
                    </span>
                    <span>
                        " Implementing the 9-carrel concurrent "<strong>"Verus"</strong>" "
                        <code>"tokenized_state_machine!"</code>" orchestrator and hardware drivers consuming \
                         Layer 3's generated Microkit XML and GUMBO contracts (3.3, Layer 6)."
                    </span>
                    <span>
                        " Extracting Layers 5 & 6 to Lean 4 via "<strong>"Vermilion"</strong>" ("
                        <code>"vermilion_direct"</code>", "<code>"vrml_gen"</code>", "
                        <code>"vrml_ladder"</code>", 3.4, Layer 4) to discharge "
                        <code>"multikernelLTS"</code>"'s carrel contracts on top of "
                        <code>"pureMultikernelOSLTS"</code>"."
                    </span>
                </li>
            </ul>
            <p class="fine">
                "This is active formal-methods engineering work, not a finished node binary, and it is \
                 not certified under any formal assurance scheme such as Common Criteria. We'd rather \
                 be rigorous and upfront about every layer than oversell it."
            </p>
        </>
    }
}

#[component]
fn MissionFormalVerificationStatus() -> impl IntoView {
    view! {
        <>
            <MissionSection3ProvedToday />
            <MissionSection4RemainingWork />
        </>
    }
}

#[component]
fn MissionFundingAndNetworkSection() -> impl IntoView {
    view! {
        <>
            <h2>"5. Growing the Autonomi network & open-source stack"</h2>
            <p>
                "Every S3nomi subscription also puts real, sustained demand onto the Autonomi \
                 network. Because the S3nomi gateway batches smaller encrypted uploads (≤ 18 MB) into \
                 ~18 MiB containers and commits them on-chain to peer nodes, a growing subscriber base \
                 steadily increases paid chunk commitments and node operator rewards across the \
                 network while amortizing per-upload transaction overhead for individual users \
                 (note that Autonomi storage pricing itself is determined algorithmically by the \
                 network protocol's quadratic pricing curve based on supply and demand, not set by S3nomi)."
            </p>
            <p>
                "Both the "<code>"s3nomi"</code>" gateway server and the "<code>"s3nomi_app"</code>
                " client are permissively dual-licensed under "<code>"MIT OR Apache-2.0"</code>
                " so subscribers and independent auditors can inspect, verify, and self-host the \
                 entire storage stack alongside "<code>"bigger_picture"</code>"."
            </p>

            <h2>"How the funding works"</h2>
            <p>
                "You're buying storage first, and S3nomi stands on its own as a service. After \
                 payment processing, Autonomi network storage commits, hosting and operating costs, \
                 we intend to direct net proceeds to engineering time on "<code>"bigger_picture"</code>" \
                 and "<code>"ant-node-sel4"</code>". It's our intention rather than a contract, as \
                 the "<A href="/terms#funding">"Terms"</A>" explain."
            </p>
            <p>
                <A href="/pricing" {..} class="btn btn-primary">"Get storage, fund the work"</A>
            </p>
        </>
    }
}

#[component]
fn Mission() -> impl IntoView {
    view! {
        <PageMeta
            title="Mission — S3nomi"
            description="How S3nomi subscriptions fund bigger_picture and ant-node-sel4: our 7-layer Lean 4 and seL4 MCS formal verification stack and MIT OR Apache-2.0 open-source storage stack."
            canonical_path="/mission"
        />
        <section class="wrap section narrow prose">
            <h1>"Where the money goes"</h1>
            <p class="lead">
                "S3nomi storage is how we fund something bigger: a clean-rewrite storage and \
                 routing node for the Autonomi network ("<code>"ant-node-sel4"</code>") built on \
                 the seL4 MCS microkernel so that its protocol and isolation properties are "
                <em>"checked by proof"</em>" under strict mechanical honesty gates."
            </p>

            <MissionGatewayAndClientSection />

            <MissionAuditAndHonestySection />


            <MissionFormalVerificationStatus />
            <MissionFundingAndNetworkSection />
        </section>
    }
}

#[component]
fn Faq() -> impl IntoView {
    let manage_billing_open = RwSignal::new(false);
    let rotate_keys_open = RwSignal::new(false);
    #[cfg(feature = "hydrate")]
    {
        let location = leptos_router::hooks::use_location();
        Effect::new(move |_| match location.hash.get().as_str() {
            "#manage-billing" => manage_billing_open.set(true),
            "#rotate-keys" => rotate_keys_open.set(true),
            _ => {}
        });
    }

    view! {
        <PageMeta
            title="FAQ — S3nomi"
            description="Frequently asked questions about S3nomi client-side encryption, Autonomi storage durability, 8.4 GiB/month and 100 GiB/year quotas, top-ups, and billing."
            canonical_path="/faq"
        />
        <section class="wrap section narrow prose">
            <h1>"Frequently asked questions"</h1>
            <div class="faq">
                <details>
                    <summary>"What is Autonomi?"</summary>
                    <p>
                        "A decentralized peer-to-peer storage network. Instead of one provider's \
                         data center, encrypted pieces of your data are spread across many \
                         independent nodes. S3nomi is the bridge: it speaks standard S3 on one side \
                         and Autonomi on the other."
                    </p>
                </details>
                <details>
                    <summary>"Which tools work with it?"</summary>
                    <p>
                        <span>
                            "Anything that speaks S3—via either path-style ("
                            <code>"https://s3.s3nomi.net/{bucket}"</code>") or virtual-hosted-style ("
                            <code>"https://{bucket}.s3.s3nomi.net"</code>
                            ") addressing: the AWS CLI, "<code>"rclone"</code>", SDKs for most languages, "
                        </span>
                        <span>
                            <A href="/download">"our cross-platform client ("<code>"s3nomi_app"</code>")"</A>
                            ", and shared-core "<code>"s3nomi-cli"</code>" ("<code>"open-share"</code>", "
                            <code>"audit-web"</code>", "<code>"self-verify"</code>
                            "). Supports standard bucket and object CRUD, Bucket Versioning, server-side "
                            <code>"CopyObject"</code>", and Multipart Uploads. "
                        </span>
                        <span>
                            "Both "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                            " handle content encryption, prefix-preserving SIV path encryption (zero GUI/CLI \
                             collisions), default Out-of-Band "<code>"QUIC"</code>" / "
                            <code>"WebRTC Direct"</code>" "<code>"< 1.2 MiB"</code>
                            " P2P reads, "<code>"/s/<share_id>#<capsule_key>"</code>
                            " zero-egress shares, and "<code>".s3nomi-manifest.v3"</code>" sovereign recovery; "
                        </span>
                        <span>
                            "with other S3 tools, encrypt files and filenames client-side—such as "
                            <code>"rclone crypt"</code>" with "<code>"filename_encryption = standard"</code>
                            " EME and optional "<code>"--require-opaque-keys"</code>"."
                        </span>
                    </p>
                </details>
                <details>
                    <summary>"Why was my plaintext upload rejected?"</summary>
                    <p>
                        <span>
                            "By design. The gateway only accepts data that is already encrypted on your \
                             side (non-empty AWS CSE headers/metadata, or ciphertext passing every-"
                            <code>"64 KiB"</code>" full-stream sliding-window Q32.32 Shannon entropy ≥ 7.9 \
                             bits/byte). It also inspects magic bytes and structural headers across "
                            <code>"150+"</code>" ("<code>"151"</code>"-node) file formats—rejecting \
                             unencrypted PDFs, Office docs, archives, databases, and media files with "
                            <code>"AccessDenied"</code>
                        </span>
                        <span>
                            " while verifying the inner ciphertext of encrypted containers (.7z, \
                             password-protected .pdf, encrypted RAR4/5, Office EncryptedPackage, WinZip-AES \
                             .zip, .odt/.epub, CMS, and age). The S3nomi app encrypts every file \
                             automatically with ChaCha20-Poly1305."
                        </span>
                    </p>
                </details>
                <details>
                    <summary>"Can you recover my files if I lose my passphrase or key?"</summary>
                    <p>
                        <span>
                            "No, and that's the point. We never see your keys or vault passphrase, so \
                             nobody can recover or decrypt the data for you. If you use "
                            <code>"s3nomi_app"</code>
                            ", it supports 3-way keyless onboarding—256-bit Vault Key ("
                            <code>".s3nomi-kit"</code>" / 24-word BIP-39 Recovery Kit / QR), 12-character "
                            <code>"SLOT4-SAS4-PIN4"</code>" ("<code>"K7M4-9R2W-T8X3"</code>") "
                            <code>"X-Wing"</code>" pairing, or 64 MiB Argon2id v0x13 Master Passphrase—and "
                        </span>
                        <span>
                            "3 local vault postures (RAM-only, passphrase/PIN-encrypted profile, or explicit \
                             opt-in OS Keychain / hardware keystore; zero silent OS Keychain writes). For \
                             passphrase users, remember the salt derives from your exact case-sensitive "
                            <code>"Tenant ID"</code>" ("<code>"cus_..."</code>
                            "), so back up both together alongside a "<code>".s3nomi-manifest.v3"</code>
                            " snapshot (see "<A href="/download#setup">"Connection & Vault setup"</A>"). "
                        </span>
                        <span>
                            "You can also configure "<code>"S3G\\x01"</code>
                            " 2-of-3 Information-Theoretic Shamir Family Guardian Recovery (Grandparent \
                             Preset: printed Fridge Safety Card + remote "<code>"SLOT4-SAS4-PIN4"</code>
                            " phone-call rescue + 2-scan offline optical rescue) with "<strong>"0"</strong>
                            " server key or guardian custody."
                        </span>
                    </p>
                </details>
                <details>
                    <summary>"What can you see about my account?"</summary>
                    <p>
                        <span>
                            "Not your file contents. Default buckets use opaque CSPRNG identifiers ("
                            <code>"sn-<16-char-base32>"</code>"), and both "<code>"s3nomi_app"</code>
                            " and shared-core "<code>"s3nomi-cli"</code>
                            " encrypt object paths with prefix-preserving SIV filename encryption (zero GUI/CLI path collisions). \
                             External S3 clients can also hide filenames using "
                        </span>
                        <span>
                            <code>"rclone crypt"</code>" ("<code>"filename_encryption = standard"</code>
                            " EME) and opt-in "<code>"--require-opaque-keys"</code>
                            " enforcement, so the gateway sees only opaque keys alongside version IDs, sizes, \
                             custom metadata headers, and timestamps needed for indexing and quotas. "
                        </span>
                        <span>
                            "Zero-email anonymous billing uses "<code>"em2:"</code>
                            " Argon2id + keyed-BLAKE3 ("<code>"pr1:"</code>
                            ") blind indexes, gateway disk secrets wrap under "<code>"age1pq1..."</code>
                            ", share capsule fragments ("<code>"#<capsule_key>"</code>
                            ") stay strictly client-side, and S3nomi holds 0 custody of "
                            <code>"S3G\\x01"</code>" guardian lists or shares. See the "
                            <A href="/privacy">"Privacy Policy"</A>"."
                        </span>
                    </p>
                </details>
                <details>
                    <summary>"Is my upload instantly durable?"</summary>
                    <p>
                        <span>
                            "By default, uploads ≤ 18 MB stage in volatile RAM "<code>"tmpfs"</code>" ("
                            <code>"/run/s3nomi-fastspool"</code>") and batch into ~18 MiB containers with \
                             size- and pressure-scaled dwell ("<code>"0s"</code>" immediate flush at ≥ 18 MiB \
                             or ≥ 500 items, "<code>"60s"</code>" at 4–18 MiB, "<code>"15m–6h"</code>
                            " below 4 MiB) before committing to Autonomi. "
                        </span>
                        <span>
                            "If you want the request to wait until the network has committed the data and \
                             return "<code>"autonomi://"</code>" coordinates immediately, send "
                            <code>"x-s3nomi-sync: true"</code>" (or "<code>"?sync=true"</code>") on "
                            <code>"PutObject"</code>", "<code>"CopyObject"</code>", or "
                            <code>"CompleteMultipartUpload"</code>" (up to 240s default wait; standalone \
                             synchronous uploads bypass container batching and carry a 12 MiB minimum quota \
                             floor, while synchronous CopyObject of an already-committed object still clones \
                             its DataMap at only the 32 KiB metadata floor)."
                        </span>
                    </p>
                </details>
                <details>
                    <summary>"How do the 8.4 GiB/month and 100 GiB/year limits (and $10/10 GiB top-ups) work?"</summary>
                    <p>
                        {format!(
                            "Your ${PRICE_USD}/year subscription includes {QUOTA_GB} GiB of storage per year, \
                             paced at {MONTHLY_QUOTA_GB} GiB per month. Your monthly usage counter resets \
                             automatically every 30 days from your subscription start date. Each batched \
                             object upload has a 16 KiB minimum billable floor, standalone synchronous \
                             uploads carry a 12 MiB floor, and metadata disaster-recovery operations \
                             (such as server-side CopyObject of a committed object or Delete Marker \
                             creation) carry a 32 KiB floor. If you reach your {MONTHLY_QUOTA_GB} GiB \
                             monthly cap or {QUOTA_GB} GiB annual cap, further writes are refused while \
                             reads and deletes keep working—there are never surprise automatic overage \
                             charges. Whenever you need extra room, you can add a ${TOPUP_PRICE_USD} / \
                             {TOPUP_QUOTA_GB} GiB top-up on the "
                        )}
                        <A href="/pricing#topup">"Pricing page"</A>
                        ", which applies 10–100 GiB (1–10 packs) directly to your current month (and annual total) and carries over any unused balance across subsequent months until exhausted or the end of your annual term."
                    </p>
                    <p>
                        "All S3nomi storage quotas are measured in binary GiB (1 GiB = 2^30 bytes = 1,073,741,824 bytes ≈ 1.074 GB, so 100 GiB ≈ 107.4 GB). \
                         Because the monthly counter resets every 30 days while the annual cap spans 365 days, consuming the full 8.4 GiB in each of the first eleven 30-day cycles (92.4 GiB by day 330) leaves 7.6 GiB remaining for days 331–365 unless you add a top-up."
                    </p>
                </details>
                <details>
                    <summary>"If I delete, overwrite, or copy a file, how does that affect my quota?"</summary>
                    <p>
                        "Because storage on the Autonomi network is permanent and paid for at commit \
                         time, deleting or overwriting an object version that has already been \
                         committed to the network does not refund committed quota. However, S3nomi \
                         protects your quota in three ways: (1) deleting or overwriting an object \
                         while it is still buffered in the local spool before network commitment \
                         (including rapid overwrites coalesced under default "
                        <code>"EconomicCoalesced"</code>" bucket versioning) or aborting an \
                         incomplete multipart upload refunds the uncommitted quota in full; \
                         (2) uploading a modified version or duplicate file whose convergent 4 MiB \
                         chunks already exist on Autonomi ("<code>"AlreadyStored"</code>") \
                         automatically credits the deduplicated byte fraction back to your monthly \
                         and annual quota on commit; and (3) copying a committed object with \
                         server-side "<code>"CopyObject"</code>" clones its encrypted DataMap \
                         without re-uploading payload chunks, charging only the 32 KiB metadata floor."
                    </p>
                </details>
                <details id="manage-billing" prop:open=move || manage_billing_open.get()>
                    <summary>"How do I pay, update my card, download invoices, or cancel?"</summary>
                    <p>
                        {format!(
                            "Billing runs through Stripe at ${PRICE_USD} per year (with optional \
                             ${TOPUP_PRICE_USD} per {TOPUP_QUOTA_GB} GiB top-ups). The annual plan \
                             renews automatically every 365 days until canceled, and you can cancel \
                             at any time—storage access continues until the end of the 365-day term \
                             you have already paid for."
                        )}
                    </p>
                    <p>
                        "To cancel auto-renewal, update an expiring credit card before Year-2 renewal, \
                         or download PDF invoices and VAT/tax receipts: open "
                        <A href="/pricing#manage-billing">"Manage Subscription & Billing on the Pricing page"</A>
                        ", enter both your active "<code>"AWS_ACCESS_KEY_ID"</code>" ("<code>"AKIA..."</code>
                        ") and "<code>"AWS_SECRET_ACCESS_KEY"</code>
                        ", and click "<strong>"Open Stripe Billing Portal"</strong>
                        " to launch a single-use Stripe Customer Portal session."
                    </p>
                    {move || {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        let portal_login =
                            crate::download::active_app_release_config().stripe_portal_login_url;
                        match portal_login {
                            Some(login_url) => view! {
                                <p>
                                    "Lost your S3 keys? You can also "
                                    <a href=login_url target="_blank" rel="noopener noreferrer">
                                        "sign in to the Stripe Billing Portal via your checkout email"
                                    </a>
                                    ", or email "<a href=mailto_href>{email_label}</a>
                                    " from your billing email address (quoting your "<code>"Tenant ID"</code>
                                    " "<code>"cus_..."</code>" or "<code>"AKIA..."</code>" if available)."
                                </p>
                            }
                            .into_any(),
                            None => view! {
                                <p>
                                    "Lost your "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                    " and need to cancel or update billing? Email "
                                    <a href=mailto_href>{email_label}</a>
                                    " from the billing email address used at Stripe Checkout (quoting your "
                                    <code>"Tenant ID"</code>" "<code>"cus_..."</code>" or "
                                    <code>"AWS_ACCESS_KEY_ID"</code>" if available) and we will cancel auto-renewal \
                                     or send a direct Stripe Billing Portal link."
                                </p>
                            }
                            .into_any(),
                        }
                    }}
                </details>
                <details id="rotate-keys" prop:open=move || rotate_keys_open.get()>
                    <summary>
                        "How do I rotate a compromised key—or what if I lost my AWS_SECRET_ACCESS_KEY?"
                    </summary>
                    <p>
                        "S3nomi separates "<strong>"S3 gateway authentication keys"</strong>" ("
                        <code>"AWS_ACCESS_KEY_ID"</code>" + "<code>"AWS_SECRET_ACCESS_KEY"</code>
                        ") from your "<strong>"client-side encryption keys"</strong>" (your "
                        <code>"s3nomi_app"</code>" Master Passphrase + "<code>"Tenant ID"</code>
                        ", or your "<code>"age"</code>"/AWS CSE key). Rotating your S3 gateway keys \
                         immediately revokes the old "<code>"AKIA..."</code>
                        " key pair and issues a new pair on the same "<code>"Tenant ID"</code>
                        " ("<code>"cus_..."</code>
                        ") and bucket—without re-encrypting or invalidating any stored objects."
                    </p>
                    {move || {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        view! {
                            <p>
                                <strong>"If you still have your current S3 keys:"</strong>" Use "
                                <A href="/pricing#rotate-keys">"Rotate S3 Access Credentials"</A>
                                " on the Pricing page to atomically revoke your current key pair and reveal \
                                 a replacement "<code>"AWS_ACCESS_KEY_ID"</code>" and one-time "
                                <code>"AWS_SECRET_ACCESS_KEY"</code>
                                ", then update those two fields in "<code>"s3nomi_app"</code>
                                " (your "<code>"Tenant ID"</code>" and Master Passphrase stay unchanged). "
                                <strong>"If you closed the Welcome tab before claiming:"</strong>
                                " Reopen your original "<code>"/welcome?session_id=cs_..."</code>
                                " URL within 30 days to claim your initial key once. "
                                <strong>"If your secret key was lost after claiming:"</strong>
                                " Email "<a href=mailto_href>{email_label}</a>
                                " from your verified Stripe checkout email address quoting your "
                                <code>"Tenant ID"</code>" ("<code>"cus_..."</code>") or "
                                <code>"AWS_ACCESS_KEY_ID"</code>
                                " to request an email-verified key rotation (remember: we can replace S3 \
                                 gateway keys, never your zero-knowledge encryption passphrase)."
                            </p>
                        }
                    }}
                </details>
                <details>
                    <summary>"Where does my money go?"</summary>
                    <p>
                        "To running the service and paying Autonomi network storage commitments, and, \
                         as we intend, to developing our formally verified seL4 MCS Autonomi node ("
                        <code>"bigger_picture"</code>" and "<code>"ant-node-sel4"</code>") while \
                         keeping the "<code>"s3nomi"</code>" gateway and "<code>"s3nomi_app"</code>
                        " client open-source under "<code>"MIT OR Apache-2.0"</code>". Read the "
                        <A href="/mission">"mission"</A>"."
                    </p>
                </details>
                <details>
                    <summary>"What is post-quantum protected today—and what external boundaries remain classical?"</summary>
                    <p>
                        <span>
                            <strong>"Post-quantum protected today: "</strong>
                            "Gateway disaster-recovery metadata uses hybrid post-quantum "
                            <code>"X25519 + ML-KEM-768"</code>" ("<code>"FIPS 203"</code>
                            ") sealed boxes anchored by an "<code>"ML-DSA-65"</code>" ("
                            <code>"FIPS 204"</code>")-signed Autonomi "<code>"Pointer"</code>
                            " whose 32-byte recovery decryption seed is held 100% offline against \
                             Harvest-Now, Decrypt-Later (HNDL) adversaries. "
                        </span>
                        <span>
                            "In addition, gateway disk secrets wrap under "<code>"age1pq1..."</code>
                            ", cross-device pairing uses "<code>"X-Wing"</code>" ("
                            <code>"X25519 + ML-KEM-768"</code>"), "
                        </span>
                        <span>
                            "SSR outbound TLS 1.3 uses hybrid "<code>"X25519MLKEM768"</code>
                            ", and "<code>"s3nomi_app"</code>" / "<code>"s3nomi-cli"</code>
                            " releases use 2-of-2 "<code>"Ed25519 + ML-DSA-65"</code>
                            " + Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>" attestation."
                        </span>
                    </p>
                    <p>
                        <span>
                            <strong>"Grover passphrase entropy bound: "</strong>
                            "Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys ("
                            <code>"ChaCha20-Poly1305"</code>", 256-bit keyless "<code>"Vault Key"</code>
                            " / 24-word BIP-39 Recovery Kit, and "<code>"age-keygen -pq"</code>" "
                            <code>"age1pq1..."</code>" hybrid "<code>"X25519 + ML-KEM-768"</code>
                            " recipients) retain 128-bit post-quantum security. "
                        </span>
                        <span>
                            "By contrast, passphrases used in Master Passphrase Mode or "
                            <code>"age -p"</code>" should carry ≥ 256 bits of entropy (≥ 20 random \
                             Diceware/EFF words) for equivalent post-quantum HNDL resistance."
                        </span>
                    </p>
                    <p>
                        <span>
                            <strong>"3 external classical boundaries: "</strong>
                            "(1) "<strong>"Public WebPKI ACME X.509 certificate signatures"</strong>
                            " (public browser CAs sign TLS leaf certificates with classical "
                            <code>"ECDSA"</code>"/"<code>"RSA"</code>", even while TLS 1.3 key exchange \
                             uses hybrid "<code>"X25519MLKEM768"</code>" forward secrecy against passive \
                             HNDL capture); "
                        </span>
                        <span>
                            "(2) "<strong>"Arbitrum One secp256k1 EVM gas/payment wallet signatures"</strong>
                            " (used solely by the gateway's hot wallet to pay on-chain Autonomi storage \
                             fees—never holding or encrypting customer data); and "
                        </span>
                        <span>
                            "(3) "<strong>"Bring-Your-Own Client-Side Encryption (BYO-CSE) CLI cipher choice"</strong>
                            " (external S3 CLI/SDK callers who opt for classical "<code>"X25519"</code>
                            "-only "<code>"age1..."</code>", classical PGP, or low-entropy passphrases \
                             instead of "<code>"age-keygen -pq"</code>" "<code>"age1pq1..."</code>
                            " or 256-bit AEAD keys)."
                        </span>
                    </p>
                    <p>
                        <span>
                            <strong>"Browser Web-Vault origin trust vs. native binary verification: "</strong>
                            "Unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                            " binaries (verified once offline against 2-of-2 "
                            <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                        </span>
                        <span>
                            "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                            "), the browser Web Vault ("
                            <code>{crate::download::active_app_release_config().web_app_url}</code>
                            ") inherently trusts the live HTTPS web origin on each load. "
                        </span>
                        <span>
                            "High-assurance users should audit the live origin first with "
                            <code>
                                {format!(
                                    "s3nomi-cli audit-web {}",
                                    crate::download::active_app_release_config().web_app_url
                                )}
                            </code>
                            " or use verified native binaries."
                        </span>
                    </p>
                </details>
            </div>
        </section>
    }
}

/// Internal SSR coordination header stripped by `apply_sensitive_route_headers` to inject
/// `<noscript><meta http-equiv="refresh" ... /></noscript>` inside `<head>` before `<!--HEAD-->`
/// without shifting `leptos_meta`'s hydration cursor or causing JS-enabled reload loops.
pub const INTERNAL_NOSCRIPT_REFRESH_HEADER: &str = "x-s3nomi-internal-noscript-refresh";

/// Bounded client-side `order_res.refetch()` exponential backoff schedule (`60s` total across 7 checks).
pub const PENDING_POLL_BACKOFF_SECS: &[u64] = &[2, 3, 5, 8, 12, 15, 15];

/// Bounded `<noscript>` `<meta http-equiv="refresh">` backoff schedule (`63s` total across 7 checks,
/// starting at `3s`) so No-JS browsers also back off and stop looping if provisioning stalls.
pub const NOJS_POLL_BACKOFF_SECS: &[u64] = &[3, 4, 6, 8, 12, 15, 15];

/// Maximum cumulative automatic polling duration (`60s`) before pausing auto-refresh and showing
/// fallback support instructions while keeping manual refresh active.
pub const MAX_AUTO_POLL_ELAPSED_SECS: u64 = 60;

const WIRE_CLAIM_SEP: char = '\x1f';
const WIRE_NOTICE_SEP: char = '\x1e';
const WIRE_NOTICE_FIELD_SEP: char = '\x1d';

/// Canonicalizes `../s3nomi` `DeactivationReason` variants (`LapsedNaturalExpiry`,
/// `PaymentRevoked`, `SuspendedAbuse`) across both snake_case and PascalCase forms.
pub fn canonicalize_deactivation_reason(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "lapsednaturalexpiry" | "lapsed_natural_expiry" | "lapsed-natural-expiry" => {
            Some("LapsedNaturalExpiry".to_string())
        }
        "paymentrevoked" | "payment_revoked" | "payment-revoked" => {
            Some("PaymentRevoked".to_string())
        }
        "suspendedabuse" | "suspended_abuse" | "suspended-abuse" => {
            Some("SuspendedAbuse".to_string())
        }
        _ => {
            let safe: String = trimmed
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let s = safe.trim();
            if s.is_empty() {
                None
            } else {
                Some(s.to_owned())
            }
        }
    }
}

/// Formats a millisecond Unix timestamp deterministically in pure Rust (`YYYY-MM-DD HH:MM:SS UTC`).
pub fn format_unix_ms_utc(ms: i64) -> Option<String> {
    // Bound to 1970-01-01T00:00:00Z ..= 9999-12-31T23:59:59.999Z
    if !(0..=253_402_300_799_999).contains(&ms) {
        return None;
    }
    let total_secs = ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC"
    ))
}

/// Formats a byte count cleanly in IEC `GiB` or `MiB` units for human-readable status meters.
pub fn format_iec_amount(bytes: i64, force_mib: bool) -> String {
    let clamped = bytes.max(0) as f64;
    if force_mib || (bytes > 0 && bytes < 1_073_741_824) {
        let mib = clamped / (1024.0 * 1024.0);
        format!("{mib:.1} MiB")
    } else {
        let gib = clamped / (1024.0 * 1024.0 * 1024.0);
        format!("{gib:.1} GiB")
    }
}

/// Formats a paired `"<used> of <max> <unit_label> used"` readout accompanying a `<meter>` (`6.17.1`).
pub fn format_iec_meter_readout(used: i64, max: i64, unit_label: &str) -> String {
    let force_mib = max > 0 && max < 1_073_741_824;
    let used_str = format_iec_amount(used, force_mib);
    let max_str = format_iec_amount(max, force_mib);
    format!("{used_str} of {max_str} {unit_label} used")
}

/// Computes HTML5 `<meter>` attributes `(min, max, value, high_threshold)` clamped safely.
pub fn meter_bounds(used: i64, max: i64) -> (i64, i64, i64, i64) {
    let safe_max = max.max(1);
    let clamped_val = used.clamp(0, safe_max);
    let high = ((safe_max as i128 * 4) / 5).max(1).min(safe_max as i128) as i64;
    (0, safe_max, clamped_val, high)
}

/// Non-secret statutory / DMCA / policy notice attached to an account (`../s3nomi` `14.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountNoticeView {
    pub notice_id: String,
    pub created_at_ms: i64,
    pub created_at_utc: Option<String>,
    pub kind: String,
    pub share_id: Option<String>,
    pub bucket: Option<String>,
    pub reason_code: Option<String>,
    pub restore_eligible_after_ms: Option<i64>,
    pub restore_eligible_after_utc: Option<String>,
    pub acknowledged: bool,
}

/// Non-secret live account state returned by `POST /account/status` (`6.15.2`).
/// Never contains `AWS_SECRET_ACCESS_KEY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStatusSnapshot {
    pub tenant_id: String,
    pub access_key: String,
    pub bucket: Option<String>,
    pub is_active: bool,
    pub deactivation_reason: Option<String>,
    pub subscription_expires_at_ms: Option<i64>,
    pub subscription_expires_at_utc: Option<String>,
    pub next_monthly_reset_at_ms: Option<i64>,
    pub next_monthly_reset_at_utc: Option<String>,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub monthly_used_bytes: Option<i64>,
    pub yearly_used_bytes: Option<i64>,
    pub total_uploaded_bytes: Option<i64>,
    pub max_bandwidth_bytes: Option<i64>,
    pub total_egress_bytes: Option<i64>,
    pub max_egress_bytes: Option<i64>,
    pub manifest_rescue_bytes_used: Option<i64>,
    pub manifest_rescue_reserve_bytes: i64,
    pub notices: Vec<AccountNoticeView>,
}

pub fn is_dmca_notice(notice: &AccountNoticeView) -> bool {
    notice.kind.to_ascii_lowercase().contains("dmca")
        || notice.reason_code.as_deref().is_some_and(|r| {
            let rl = r.to_ascii_lowercase();
            rl.contains("dmca") || rl.contains("512")
        })
}

pub fn is_lapsed_natural_expiry(snapshot: &AccountStatusSnapshot) -> bool {
    !snapshot.is_active && snapshot.deactivation_reason.as_deref() == Some("LapsedNaturalExpiry")
}

pub fn account_status_label(snapshot: &AccountStatusSnapshot) -> &'static str {
    if snapshot.is_active {
        return "Active";
    }
    match snapshot.deactivation_reason.as_deref() {
        Some("LapsedNaturalExpiry") => "Inactive — Lapsed (Natural Expiry)",
        Some("PaymentRevoked") => "Inactive — Payment Revoked (Chargeback / Refund)",
        Some("SuspendedAbuse") => "Inactive — Suspended (Policy / DMCA Enforcement)",
        _ => "Inactive",
    }
}

/// Quotes `val` as a strict POSIX single-quoted literal (`'...'`), escaping embedded single quotes
/// as `'\''` and stripping `\r`, `\n`, and `\0` so bash/POSIX shells never expand `$`, `` ` ``,
/// `\`, `"`, or `!` and `.env` lines can never suffer newline injection.
pub fn posix_shell_quote_zeroizing(val: &str) -> Zeroizing<String> {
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

/// Builds the downloadable `s3nomi-credentials.env` file contents with POSIX single-quoted exports
/// and the mandatory `s3nomi_app` v3 `S3NOMI_TENANT_ID` (`s3nomi-v3-argon2id-tenant-salt`) notice.
pub fn build_credentials_env_file_zeroizing(
    access_key: &str,
    secret_key: &str,
    endpoint_url: &str,
    bucket: &str,
    tenant_id: &str,
) -> Zeroizing<String> {
    let q_ak = posix_shell_quote_zeroizing(access_key);
    let q_sk = posix_shell_quote_zeroizing(secret_key);
    let q_ep = posix_shell_quote_zeroizing(endpoint_url);
    let q_bkt = posix_shell_quote_zeroizing(bucket);
    let q_tid = posix_shell_quote_zeroizing(tenant_id);
    Zeroizing::new(format!(
        "# S3nomi One-Time Credentials (keep mode 0600; never commit to git)\n\
         # Provisioned buckets use opaque CSPRNG sn-<16-char-base32> identifiers.\n\
         # s3nomi_app & s3nomi-cli add prefix-preserving SIV path encryption (zero GUI/CLI path collisions);\n\
         # for raw S3 tools, pair rclone crypt (filename_encryption = standard EME) or --require-opaque-keys.\n\
         # IMPORTANT (s3nomi_app / s3nomi-cli v3 Vault): Back up S3NOMI_TENANT_ID alongside your Master Passphrase!\n\
         # s3nomi_app derives its Argon2id master key salt from S3NOMI_TENANT_ID (s3nomi-v3-argon2id-tenant-salt);\n\
         # losing either S3NOMI_TENANT_ID or your Master Passphrase makes vault objects undecryptable.\n\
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
    ))
}

/// Builds the AWS CLI + `age` quickstart snippet with every interpolated credential, endpoint URL,
/// and `s3://<bucket>/backup.tar.enc` argument strictly POSIX-single-quoted.
pub fn build_aws_cli_quickstart_zeroizing(
    access_key: &str,
    secret_key: &str,
    endpoint_url: &str,
    bucket: &str,
) -> Zeroizing<String> {
    let q_ak = posix_shell_quote_zeroizing(access_key);
    let q_sk = posix_shell_quote_zeroizing(secret_key);
    let q_ep = posix_shell_quote_zeroizing(endpoint_url);
    let q_bkt = posix_shell_quote_zeroizing(bucket);
    let s3_dest = posix_shell_quote_zeroizing(&format!("s3://{bucket}/backup.tar.enc"));
    Zeroizing::new(format!(
        "export AWS_ACCESS_KEY_ID={}\n\
         export AWS_SECRET_ACCESS_KEY={}\n\
         export AWS_ENDPOINT_URL={}\n\
         export AWS_DEFAULT_REGION='us-east-1'\n\
         export S3NOMI_BUCKET={}\n\n\
         # Provisioned buckets use opaque CSPRNG sn-<16-char-base32> identifiers (path-style & virtual-hosted S3).\n\
         # Encrypt client-side first (plaintext uploads are rejected with HTTP 403).\n\
         # Use s3nomi_app / s3nomi-cli (prefix-preserving SIV filename encryption, zero GUI/CLI collisions)\n\
         # or rclone crypt (filename_encryption = standard EME; optional --require-opaque-keys) to hide filenames.\n\
         # Prefer hybrid PQ X25519 + ML-KEM-768 recipients (`age-keygen -pq` -> age1pq1...),\n\
         # or `age -p -o backup.tar.enc backup.tar` with >= 20 random words (>= 256-bit Grover-resistant passphrase):\n\
         age -r age1pq1... -o backup.tar.enc backup.tar\n\
         aws --endpoint-url {} s3 cp backup.tar.enc {}",
        q_ak.as_str(),
        q_sk.as_str(),
        q_ep.as_str(),
        q_bkt.as_str(),
        q_ep.as_str(),
        s3_dest.as_str(),
    ))
}

/// Validates that `sid` is a safe `cs_*` Stripe Checkout Session ID suitable for URL query construction.
pub fn is_safe_session_id_for_url(sid: &str) -> bool {
    sid.starts_with("cs_")
        && (4..=128).contains(&sid.len())
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a `poll` query counter (`0..=64`), clamping oversized values and defaulting malformed values to `0`.
pub fn parse_poll_attempt_param(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .map_or(0, |n| n.min(64))
}

/// Computes the next automatic polling delay in seconds for `pending`, `rate_limited`, or
/// `temporarily_unavailable` states, returning `None` once the bounded retry budget is exhausted
/// or when `status` is terminal/non-polling.
pub fn compute_poll_delay_secs(
    status: &str,
    attempt: usize,
    retry_after_secs: u64,
    is_nojs: bool,
) -> Option<u64> {
    let schedule = if is_nojs {
        NOJS_POLL_BACKOFF_SECS
    } else {
        PENDING_POLL_BACKOFF_SECS
    };
    let base = *schedule.get(attempt)?;
    match status {
        "pending" => Some(base),
        "temporarily_unavailable" => Some(base.max(5)),
        "rate_limited" => Some(retry_after_secs.max(base).clamp(2, 60)),
        _ => None,
    }
}

/// Builds the validated `<meta http-equiv="refresh" content="...">` attribute value for No-JS
/// `<noscript>` fallback polling, returning `None` if `sid` is invalid, `status` is non-polling,
/// or `poll_attempt` has reached `NOJS_POLL_BACKOFF_SECS.len()`.
pub fn build_noscript_refresh_content(
    sid: &str,
    status: &str,
    poll_attempt: usize,
    retry_after_secs: u64,
) -> Option<String> {
    if !is_safe_session_id_for_url(sid) {
        return None;
    }
    let delay = compute_poll_delay_secs(status, poll_attempt, retry_after_secs, true)?;
    let next_poll = poll_attempt.saturating_add(1);
    Some(format!(
        "{delay};url=/welcome?session_id={sid}&poll={next_poll}"
    ))
}

/// Extracts `"retry_after_secs": <N>` from a serialized JSON/server-fn error message when present.
pub fn extract_retry_after_from_error_str(msg: &str) -> Option<u64> {
    let (_, after) = msg.split_once("\"retry_after_secs\"")?;
    let after_colon = after.trim_start().strip_prefix(':')?.trim_start();
    let digits_len = after_colon
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits_len == 0 || digits_len > 6 {
        return None;
    }
    after_colon[..digits_len]
        .parse::<u64>()
        .ok()
        .map(|n| n.clamp(1, 3600))
}

/// Injects `<noscript><meta http-equiv="refresh" content="..." /></noscript>` inside `<head>`
/// immediately prior to `<!--HEAD-->` (or `</head>`) so `leptos_meta`'s hydration cursor is
/// untouched and JS-enabled browsers never execute declarative full-page reloads.
#[cfg(feature = "ssr")]
pub fn inject_noscript_refresh_into_head_html(html: &str, refresh_content: &str) -> String {
    let trimmed = refresh_content.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b';' | b'=' | b'/' | b'?' | b'&' | b'_' | b'-')
        })
    {
        return html.to_string();
    }
    let Some(head_end) = html.find("</head>") else {
        return html.to_string();
    };
    let insert_at = html[..head_end].find("<!--HEAD-->").unwrap_or(head_end);
    let escaped = trimmed.replace('&', "&amp;");
    let tag = format!("<noscript><meta http-equiv=\"refresh\" content=\"{escaped}\" /></noscript>");
    let mut out = String::with_capacity(html.len() + tag.len());
    out.push_str(&html[..insert_at]);
    out.push_str(&tag);
    out.push_str(&html[insert_at..]);
    out
}

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = "
let s3nomiGuardActive = false;
let s3nomiGuardInstalled = false;

function s3nomiOnBeforeUnload(ev) {
  if (!s3nomiGuardActive) return;
  ev.preventDefault();
  ev.returnValue = '';
  return '';
}

function s3nomiOnDocClickCapture(ev) {
  if (!s3nomiGuardActive || ev.defaultPrevented) return;
  if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
  let el = ev.target;
  while (el && (!el.tagName || el.tagName.toUpperCase() !== 'A')) {
    el = el.parentElement;
  }
  if (!el) return;
  if (el.hasAttribute('download')) return;
  const target = (el.getAttribute('target') || '').toLowerCase();
  if (target === '_blank') return;
  const href = el.getAttribute('href') || '';
  if (!href || href.startsWith('#') || href.toLowerCase().startsWith('mailto:')) return;
  const ok = window.confirm(
    'Your one-time AWS_SECRET_ACCESS_KEY has been permanently wiped from our server. Have you saved your AWS_SECRET_ACCESS_KEY and Tenant ID before leaving this page?'
  );
  if (!ok) {
    ev.preventDefault();
    ev.stopPropagation();
  } else {
    s3nomiGuardActive = false;
  }
}

export function s3nomi_set_unsaved_secret_guard(active) {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  s3nomiGuardActive = !!active;
  if (s3nomiGuardActive && !s3nomiGuardInstalled) {
    window.addEventListener('beforeunload', s3nomiOnBeforeUnload);
    document.addEventListener('click', s3nomiOnDocClickCapture, true);
    s3nomiGuardInstalled = true;
  } else if (!s3nomiGuardActive && s3nomiGuardInstalled) {
    window.removeEventListener('beforeunload', s3nomiOnBeforeUnload);
    document.removeEventListener('click', s3nomiOnDocClickCapture, true);
    s3nomiGuardInstalled = false;
  }
}

export function s3nomi_set_timeout(cb, delayMs) {
  if (typeof window === 'undefined') return 0;
  return window.setTimeout(cb, delayMs);
}

export function s3nomi_clear_timeout(id) {
  if (typeof window !== 'undefined' && id) {
    window.clearTimeout(id);
  }
}

export function s3nomi_copy_text(text, onDone) {
  const finish = (ok) => { try { onDone(!!ok); } catch (_) {} };
  const fallbackCopy = () => {
    try {
      if (typeof document === 'undefined' || !document.body) return finish(false);
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      ta.value = '';
      document.body.removeChild(ta);
      finish(ok);
    } catch (_) {
      finish(false);
    }
  };
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(text).then(() => finish(true)).catch(() => fallbackCopy());
  } else {
    fallbackCopy();
  }
}

export function s3nomi_download_env_blob(filename, content) {
  try {
    if (typeof window === 'undefined' || typeof document === 'undefined' || typeof Blob === 'undefined' || !window.URL || !window.URL.createObjectURL) {
      return false;
    }
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => { try { window.URL.revokeObjectURL(url); } catch (_) {} }, 1000);
    return true;
  } catch (_) {
    return false;
  }
}

export function s3nomi_claim_secret_json(sessionId, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/welcome/claim-secret', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({ session_id: sessionId, format: 'json' })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.order_type),
      clean(data && data.tenant_id),
      clean(data && data.bucket),
      clean(data && data.access_key),
      clean(data && data.secret_key),
      clean(data && data.endpoint_url),
      clean(data && data.quota_gb),
      clean(data && data.monthly_quota_bytes),
      clean(data && data.yearly_quota_bytes)
    ].join(SEP);
    if (data && typeof data === 'object') {
      data.secret_key = '';
    }
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

export function s3nomi_rotate_key_json(accessKeyId, secretAccessKey, confirmRotate, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/account/rotate-key', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({
      access_key_id: accessKeyId,
      secret_access_key: secretAccessKey,
      confirm_rotate: confirmRotate ? '1' : '0',
      format: 'json'
    })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.tenant_id),
      clean(data && data.bucket),
      clean(data && data.old_access_key),
      clean(data && data.access_key),
      clean(data && data.secret_key),
      clean(data && data.endpoint_url),
      clean(data && data.monthly_quota_bytes),
      clean(data && data.yearly_quota_bytes)
    ].join(SEP);
    if (data && typeof data === 'object') {
      data.secret_key = '';
    }
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

export function s3nomi_clear_input_by_id(id) {
  if (typeof document === 'undefined' || !id) return;
  const el = document.getElementById(id);
  if (el && 'value' in el) el.value = '';
}

export function s3nomi_account_status_json(accessKeyId, secretAccessKey, onDone) {
  const SEP = '\\x1f';
  const NSEP = '\\x1e';
  const FSEP = '\\x1d';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('').split(NSEP).join('').split(FSEP).join('');
  const optNum = (v) => (typeof v === 'number' && Number.isFinite(v) ? String(Math.trunc(v)) : '');
  fetch('/account/status', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({
      access_key_id: accessKeyId,
      secret_access_key: secretAccessKey,
      format: 'json'
    })
  }).then(async (resp) => {
    const hdrRetry = resp.headers.get('retry-after') || '';
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const retryVal = hdrRetry || (data && data.retry_after_secs != null ? String(data.retry_after_secs) : '0');
    const rawNotices = Array.isArray(data && data.notices) ? data.notices.slice(0, 64) : [];
    const noticesWire = rawNotices.map((n) => [
      clean(n && n.notice_id),
      optNum(n && n.created_at_ms),
      clean(n && n.created_at_utc),
      clean(n && n.kind),
      clean(n && n.share_id),
      clean(n && n.bucket),
      clean(n && n.reason_code),
      optNum(n && n.restore_eligible_after_ms),
      clean(n && n.restore_eligible_after_utc),
      n && n.acknowledged ? '1' : '0'
    ].join(FSEP)).join(NSEP);
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(retryVal),
      clean(data && data.tenant_id),
      clean(data && data.access_key),
      clean(data && data.bucket),
      data && data.is_active ? '1' : '0',
      clean(data && data.deactivation_reason),
      optNum(data && data.subscription_expires_at_ms),
      clean(data && data.subscription_expires_at_utc),
      optNum(data && data.next_monthly_reset_at_ms),
      clean(data && data.next_monthly_reset_at_utc),
      optNum(data && data.monthly_quota_bytes),
      optNum(data && data.yearly_quota_bytes),
      optNum(data && data.monthly_used_bytes),
      optNum(data && data.yearly_used_bytes),
      optNum(data && data.total_uploaded_bytes),
      optNum(data && data.max_bandwidth_bytes),
      optNum(data && data.total_egress_bytes),
      optNum(data && data.max_egress_bytes),
      optNum(data && data.manifest_rescue_bytes_used),
      optNum(data && data.manifest_rescue_reserve_bytes),
      noticesWire
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f0');
  });
}

const s3nomiPageshowMap = new Map();
let s3nomiPageshowSeq = 0;

export function s3nomi_on_pageshow(onShow) {
  if (typeof window === 'undefined') return 0;
  const id = ++s3nomiPageshowSeq;
  const handler = () => { try { onShow(); } catch (_) {} };
  s3nomiPageshowMap.set(id, handler);
  window.addEventListener('pageshow', handler);
  return id;
}

export function s3nomi_off_pageshow(id) {
  if (typeof window === 'undefined' || !id) return;
  const handler = s3nomiPageshowMap.get(id);
  if (handler) {
    s3nomiPageshowMap.delete(id);
    window.removeEventListener('pageshow', handler);
  }
}

export function s3nomi_focus_element_by_id(id) {
  if (typeof document === 'undefined' || !id) return;
  const el = document.getElementById(id);
  if (!el) return;
  try {
    el.focus({ preventScroll: false });
    el.scrollIntoView();
  } catch (_) {
    try { el.focus(); } catch (_) {}
  }
}

export function s3nomi_sync_hash_target(rawHash) {
  if (typeof window === 'undefined' || typeof document === 'undefined' || !rawHash) return;
  let id = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;
  if (!id) return;
  try {
    id = decodeURIComponent(id);
  } catch (_) {}
  const apply = () => {
    const el = document.getElementById(id);
    if (!el) return;
    if (el.tagName && el.tagName.toUpperCase() === 'DETAILS') {
      el.open = true;
    }
    try {
      el.scrollIntoView();
    } catch (_) {}
  };
  apply();
  if (typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(apply);
  }
}

const S3NOMI_CLAIM_STORAGE_KEY = 's3nomi_pending_claim_session';

export function s3nomi_save_pending_claim_session(sessionId, claimUrl) {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    if (!sessionId || !claimUrl) return;
    window.sessionStorage.setItem(
      S3NOMI_CLAIM_STORAGE_KEY,
      JSON.stringify({ session_id: sessionId, claim_url: claimUrl })
    );
  } catch (_) {}
}

export function s3nomi_load_pending_claim_session() {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return '';
    const raw = window.sessionStorage.getItem(S3NOMI_CLAIM_STORAGE_KEY);
    if (!raw) return '';
    const parsed = JSON.parse(raw);
    const sid = parsed && typeof parsed.session_id === 'string' ? parsed.session_id.trim() : '';
    const url = parsed && typeof parsed.claim_url === 'string' ? parsed.claim_url.trim() : '';
    if (!sid || !url) return '';
    return sid + '\\x1f' + url;
  } catch (_) {
    return '';
  }
}

export function s3nomi_clear_pending_claim_session(matchingSessionId) {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    const raw = window.sessionStorage.getItem(S3NOMI_CLAIM_STORAGE_KEY);
    if (!raw) return;
    if (!matchingSessionId) {
      window.sessionStorage.removeItem(S3NOMI_CLAIM_STORAGE_KEY);
      return;
    }
    const parsed = JSON.parse(raw);
    const storedSid = parsed && typeof parsed.session_id === 'string' ? parsed.session_id.trim() : '';
    if (!storedSid || storedSid === matchingSessionId.trim()) {
      window.sessionStorage.removeItem(S3NOMI_CLAIM_STORAGE_KEY);
    }
  } catch (_) {}
}

export function s3nomi_start_checkout_json(anonymous, confirmImmediateProvisioning, onDone) {
  const SEP = '\\x1f';
  const clean = (v) => String(v == null ? '' : v).split(SEP).join('');
  fetch('/checkout', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-S3nomi-Claim': '1'
    },
    credentials: 'same-origin',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    body: JSON.stringify({
      anonymous: !!anonymous,
      confirm_immediate_provisioning: !!confirmImmediateProvisioning
    })
  }).then(async (resp) => {
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {}
    const out = [
      String(resp.status),
      clean(data && data.status),
      clean(data && data.session_id),
      clean(data && data.claim_url),
      clean(data && data.checkout_url),
      clean(data && data.error_ref)
    ].join(SEP);
    onDone(out);
  }).catch(() => {
    onDone('0\\x1fnetwork_error\\x1f\\x1f\\x1f\\x1f');
  });
}
")]
extern "C" {
    fn s3nomi_set_unsaved_secret_guard(active: bool);
    fn s3nomi_set_timeout(cb: &wasm_bindgen::closure::Closure<dyn FnMut()>, delay_ms: u32) -> i32;
    fn s3nomi_clear_timeout(id: i32);
    fn s3nomi_on_pageshow(cb: &wasm_bindgen::closure::Closure<dyn FnMut()>) -> i32;
    fn s3nomi_off_pageshow(id: i32);
    fn s3nomi_focus_element_by_id(id: &str);
    fn s3nomi_sync_hash_target(raw_hash: &str);
    fn s3nomi_save_pending_claim_session(session_id: &str, claim_url: &str);
    fn s3nomi_load_pending_claim_session() -> String;
    fn s3nomi_clear_pending_claim_session(matching_session_id: &str);
    fn s3nomi_start_checkout_json(
        anonymous: bool,
        confirm_immediate_provisioning: bool,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_copy_text(text: &str, on_done: &wasm_bindgen::closure::Closure<dyn FnMut(bool)>);
    fn s3nomi_download_env_blob(filename: &str, content: &str) -> bool;
    fn s3nomi_claim_secret_json(
        session_id: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_rotate_key_json(
        access_key_id: &str,
        secret_access_key: &str,
        confirm_rotate: bool,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
    fn s3nomi_clear_input_by_id(id: &str);
    fn s3nomi_account_status_json(
        access_key_id: &str,
        secret_access_key: &str,
        on_done: &wasm_bindgen::closure::Closure<dyn FnMut(String)>,
    );
}

/// One-time claimed credentials held strictly in component memory on hydrated `/welcome` with
/// `Zeroizing<String>` protection so `secret_key` is scrubbed when `Welcome` unmounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedClaimedCredentials {
    pub session_id: String,
    pub order_type: String,
    pub tenant_id: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub endpoint_url: String,
    pub quota_gb: u64,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
}

/// Parsed outcome of an in-place hydrated `POST /welcome/claim-secret` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireClaimOutcome {
    Claimed(Box<HydratedClaimedCredentials>),
    AlreadyClaimedOrExpired,
    RetryableError(String),
}

/// Parses the `\x1f`-delimited response from `s3nomi_claim_secret_json` without requiring
/// `serde_json` in the WASM bundle, wrapping `secret_key` directly in `Zeroizing<String>`.
pub fn parse_wire_claim_response_zeroizing(session_id: &str, raw: &str) -> WireClaimOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "claimed" {
        let secret_raw = parts.get(7).copied().unwrap_or("").trim();
        if !secret_raw.is_empty() {
            return WireClaimOutcome::Claimed(Box::new(HydratedClaimedCredentials {
                session_id: session_id.trim().to_string(),
                order_type: parts
                    .get(3)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("subscription")
                    .trim()
                    .to_string(),
                tenant_id: parts.get(4).copied().unwrap_or("").trim().to_string(),
                bucket: parts.get(5).copied().unwrap_or("").trim().to_string(),
                access_key: parts.get(6).copied().unwrap_or("").trim().to_string(),
                secret_key: Zeroizing::new(secret_raw.to_string()),
                endpoint_url: parts
                    .get(8)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://s3.s3nomi.net")
                    .trim()
                    .to_string(),
                quota_gb: parts
                    .get(9)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(100),
                monthly_quota_bytes: parts
                    .get(10)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                yearly_quota_bytes: parts
                    .get(11)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
            }));
        }
    }

    if http_status == 410 || matches!(json_status, "already_claimed" | "expired") {
        return WireClaimOutcome::AlreadyClaimedOrExpired;
    }

    let msg = match (http_status, json_status) {
        (409, _) | (_, "claim_in_progress") => {
            "Another request is currently claiming this secret key. Please wait a moment and try again."
                .to_string()
        }
        (429, _) | (_, "rate_limited") => {
            let secs = retry_after.max(1);
            format!(
                "Too many claim attempts from this address. Please wait {secs} seconds and try again—your secret key was not burned."
            )
        }
        (403, _) | (_, "csrf_rejected") => {
            "Same-origin security check failed. Please reload this Welcome page directly on S3nomi and try again."
                .to_string()
        }
        (404, _) | (_, "not_found") => {
            "No claimable secret key was found for this session ID yet. Please refresh your order status and try again."
                .to_string()
        }
        (0, _) | (_, "network_error") => {
            "Network connection interrupted while contacting S3nomi. Check your connection and try again."
                .to_string()
        }
        _ => {
            "Temporary error retrieving your secret key—your secret key was NOT burned. Please try again in a moment."
                .to_string()
        }
    };
    WireClaimOutcome::RetryableError(msg)
}

/// One-time rotated S3 credentials held strictly in component memory with `Zeroizing<String>`
/// protection so `secret_key` is wiped when `SubscriptionAndKeyManagement` unmounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedRotatedCredentials {
    pub tenant_id: String,
    pub bucket: String,
    pub old_access_key: String,
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub endpoint_url: String,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
}

/// Parsed outcome of an in-place hydrated `POST /account/rotate-key` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireRotateOutcome {
    Rotated(Box<HydratedRotatedCredentials>),
    ActionError(String),
}

/// Parses the `\x1f`-delimited response from `s3nomi_rotate_key_json` without requiring
/// `serde_json` in the WASM bundle, wrapping the new `secret_key` directly in `Zeroizing<String>`.
pub fn parse_wire_rotate_response_zeroizing(raw: &str) -> WireRotateOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "rotated" {
        let new_ak = parts.get(6).copied().unwrap_or("").trim();
        let new_sk = parts.get(7).copied().unwrap_or("").trim();
        if !new_ak.is_empty() && !new_sk.is_empty() {
            return WireRotateOutcome::Rotated(Box::new(HydratedRotatedCredentials {
                tenant_id: parts.get(3).copied().unwrap_or("").trim().to_string(),
                bucket: parts.get(4).copied().unwrap_or("").trim().to_string(),
                old_access_key: parts.get(5).copied().unwrap_or("").trim().to_string(),
                access_key: new_ak.to_string(),
                secret_key: Zeroizing::new(new_sk.to_string()),
                endpoint_url: parts
                    .get(8)
                    .copied()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("https://s3.s3nomi.net")
                    .trim()
                    .to_string(),
                monthly_quota_bytes: parts
                    .get(9)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                yearly_quota_bytes: parts
                    .get(10)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
            }));
        }
    }

    let msg = match (http_status, json_status) {
        (400, "confirm_required") | (_, "confirm_required") => {
            "Please check the revocation confirmation box before rotating your S3 credentials."
                .to_string()
        }
        (400 | 401, _) | (_, "invalid_credentials") => {
            "Could not verify your current AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY. Your existing key was NOT revoked."
                .to_string()
        }
        (403, "inactive_account") | (_, "inactive_account") => {
            "This S3 account's subscription is currently inactive or expired. Renew or update billing above first—your key was NOT changed."
                .to_string()
        }
        (403, _) | (_, "csrf_rejected") => {
            "Same-origin security check failed. Please reload this page directly on S3nomi and try again."
                .to_string()
        }
        (429, _) | (_, "rate_limited") => {
            let secs = retry_after.max(1);
            format!(
                "Too many credential attempts. Please wait {secs} seconds before trying again—your existing key was NOT revoked."
            )
        }
        (0, _) | (_, "network_error") => {
            "Network connection interrupted while contacting S3nomi. Check whether your current key still authenticates before retrying."
                .to_string()
        }
        _ => {
            "Self-service key rotation is temporarily unavailable—your existing key was NOT revoked. Please try again shortly or contact support."
                .to_string()
        }
    };
    WireRotateOutcome::ActionError(msg)
}

#[component]
fn RotatedCredentialsReveal(
    creds: HydratedRotatedCredentials,
    saved_confirmed: RwSignal<bool>,
    hydrated: RwSignal<bool>,
) -> impl IntoView {
    let env_file = build_credentials_env_file_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
        &creds.tenant_id,
    );
    let cli_snippet = build_aws_cli_quickstart_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
    );
    let env_for_download = StoredValue::new(env_file.clone());
    let dl_status = RwSignal::new(Option::<&'static str>::None);

    let old_ak_display = creds.old_access_key.clone();
    let ak_display = creds.access_key.clone();
    let sk_display = creds.secret_key.as_str().to_owned();
    let bkt_display = creds.bucket.clone();
    let ep_display = creds.endpoint_url.clone();
    let tid_display = creds.tenant_id.clone();
    let cli_display = cli_snippet.as_str().to_owned();

    let ak_copy = Zeroizing::new(creds.access_key.clone());
    let sk_copy = creds.secret_key.clone();
    let bkt_copy = Zeroizing::new(creds.bucket.clone());
    let ep_copy = Zeroizing::new(creds.endpoint_url.clone());
    let tid_copy = Zeroizing::new(creds.tenant_id.clone());

    let on_download_env = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = env_for_download
                .with_value(|buf| s3nomi_download_env_blob("s3nomi-credentials.env", buf.as_str()));
            dl_status.set(Some(if ok {
                "Downloaded s3nomi-credentials.env (keep permissions 0600)."
            } else {
                "Browser blocked automatic download—use \"Copy .env exports\" instead."
            }));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&env_for_download, &dl_status);
        }
    };

    view! {
        <p class="alert" role="alert">
            "S3 credentials rotated! Previous key "<code>{old_ak_display}</code>
            " has been immediately and permanently revoked. Save your new "
            <code>"AWS_ACCESS_KEY_ID"</code>" and one-time "<code>"AWS_SECRET_ACCESS_KEY"</code>
            " below before closing or leaving this page."
        </p>
        <dl class="creds-grid">
            <dt>"New AWS_ACCESS_KEY_ID"</dt>
            <dd>
                <span class="cred-dd-row">
                    <code>{ak_display}</code>
                    <CopyButton
                        value=ak_copy
                        aria_label="Copy new AWS_ACCESS_KEY_ID"
                        hydrated=hydrated
                    />
                </span>
            </dd>
            <dt>"New AWS_SECRET_ACCESS_KEY"</dt>
            <dd>
                <span class="cred-dd-row">
                    <code>{sk_display}</code>
                    <CopyButton
                        value=sk_copy
                        aria_label="Copy new AWS_SECRET_ACCESS_KEY"
                        hydrated=hydrated
                    />
                </span>
            </dd>
            {(!bkt_display.is_empty()).then(|| view! {
                <dt>"Default Bucket"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{bkt_display}</code>
                        <CopyButton
                            value=bkt_copy
                            aria_label="Copy Default Bucket"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
            })}
            <dt>"S3 Endpoint URL"</dt>
            <dd>
                <span class="cred-dd-row">
                    <code>{ep_display}</code>
                    <CopyButton
                        value=ep_copy
                        aria_label="Copy S3 Endpoint URL"
                        hydrated=hydrated
                    />
                </span>
            </dd>
            {(!tid_display.is_empty()).then(|| view! {
                <dt>"Tenant ID (unchanged)"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{tid_display}</code>
                        <CopyButton
                            value=tid_copy
                            aria_label="Copy Tenant ID"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
            })}
        </dl>
        <p class="fine">
            <span>
                "Your "<code>"Tenant ID"</code>", Master Passphrase, buckets, quotas, and stored encrypted \
                 objects are unchanged—simply update "<code>"AWS Access Key ID"</code>" and "
                <code>"AWS Secret Access Key"</code>" in "<code>"s3nomi_app"</code>" ("
                <strong>"Connection & Vault"</strong>") or your CLI environment. "
            </span>
            <span>
                "Both "<code>"s3nomi_app"</code>" and shared-core "<code>"s3nomi-cli"</code>" ("
                <code>"open-share"</code>", "<code>"audit-web"</code>
                ") share prefix-preserving SIV path encryption with zero GUI/CLI path collisions alongside your opaque "
                <code>"sn-<16-char-base32>"</code>" bucket; "
            </span>
            <span>
                "external S3 tools can pair "<code>"rclone crypt"</code>" ("
                <code>"filename_encryption = standard"</code>" EME) and opt-in "
                <code>"--require-opaque-keys"</code>"."
            </span>
        </p>
        <div class="cta-row">
            <button type="button" class="btn btn-primary" on:click=on_download_env>
                "Download s3nomi-credentials.env"
            </button>
            <CopyButton
                value=env_file
                aria_label="Copy rotated s3nomi-credentials.env exports"
                button_text="Copy .env exports"
                btn_class="btn btn-ghost"
                hydrated=hydrated
            />
            {(!creds.bucket.is_empty()).then(|| view! {
                <CopyButton
                    value=cli_snippet
                    aria_label="Copy rotated AWS CLI commands"
                    button_text="Copy CLI commands"
                    btn_class="btn btn-ghost"
                    hydrated=hydrated
                />
            })}
        </div>
        {move || {
            dl_status.get().map(|msg| view! {
                <p class="fine" role="status" aria-live="polite">{msg}</p>
            })
        }}
        {(!creds.bucket.is_empty()).then(|| view! {
            <pre tabindex="0" aria-label="Updated AWS CLI environment variables">
                <code>{cli_display}</code>
            </pre>
        })}
        <div class="creds-confirm-box">
            <label class="checkbox-row" for="confirm-rotated-secret-saved">
                <input
                    id="confirm-rotated-secret-saved"
                    type="checkbox"
                    prop:checked=move || saved_confirmed.get()
                    on:change=move |ev| saved_confirmed.set(event_target_checked(&ev))
                />
                <span>
                    "I have saved my new one-time "<code>"AWS_SECRET_ACCESS_KEY"</code>
                    " in my password manager or "<code>".env"</code>" file."
                </span>
            </label>
        </div>
    }
    .into_any()
}

/// Parsed outcome of an in-place hydrated `POST /account/status` (`format=json`) call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireAccountStatusOutcome {
    Snapshot(Box<AccountStatusSnapshot>),
    ActionError(String),
}

fn opt_non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
}

fn opt_i64(s: Option<&str>) -> Option<i64> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<i64>().ok())
}

/// Parses the `\x1f`-delimited response from `s3nomi_account_status_json` without requiring
/// `serde_json` in the WASM bundle.
pub fn parse_wire_account_status_response(raw: &str) -> WireAccountStatusOutcome {
    let parts: Vec<&str> = raw.split(WIRE_CLAIM_SEP).collect();
    let http_status: u16 = parts
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let json_status = parts.get(1).copied().unwrap_or("").trim();
    let retry_after: u64 = parts
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if http_status == 200 && json_status == "ok" {
        let ak = parts.get(4).copied().unwrap_or("").trim();
        if !ak.is_empty() {
            let sub_ms = opt_i64(parts.get(8).copied());
            let sub_utc = opt_non_empty(parts.get(9).copied())
                .or_else(|| sub_ms.and_then(format_unix_ms_utc));
            let reset_ms = opt_i64(parts.get(10).copied());
            let reset_utc = opt_non_empty(parts.get(11).copied())
                .or_else(|| reset_ms.and_then(format_unix_ms_utc));
            let yearly_quota_bytes = opt_i64(parts.get(13).copied()).unwrap_or(0).max(0);
            let total_uploaded_bytes = opt_i64(parts.get(16).copied()).map(|v| v.max(0));
            let max_bandwidth_bytes = opt_i64(parts.get(17).copied())
                .map(|v| v.max(0))
                .or_else(|| total_uploaded_bytes.and_then(|_| yearly_quota_bytes.checked_mul(3)));
            let total_egress_bytes = opt_i64(parts.get(18).copied()).map(|v| v.max(0));
            let max_egress_bytes = opt_i64(parts.get(19).copied())
                .map(|v| v.max(0))
                .or_else(|| total_egress_bytes.and_then(|_| yearly_quota_bytes.checked_mul(10)));

            let notices_raw = parts.get(22).copied().unwrap_or("").trim();
            let mut notices = Vec::new();
            if !notices_raw.is_empty() {
                for rec in notices_raw.split(WIRE_NOTICE_SEP).take(64) {
                    if rec.is_empty() {
                        continue;
                    }
                    let nf: Vec<&str> = rec.split(WIRE_NOTICE_FIELD_SEP).collect();
                    let created_ms = opt_i64(nf.get(1).copied()).unwrap_or(0);
                    let created_utc = opt_non_empty(nf.get(2).copied())
                        .or_else(|| format_unix_ms_utc(created_ms));
                    let restore_ms = opt_i64(nf.get(7).copied());
                    let restore_utc = opt_non_empty(nf.get(8).copied())
                        .or_else(|| restore_ms.and_then(format_unix_ms_utc));
                    notices.push(AccountNoticeView {
                        notice_id: nf.first().copied().unwrap_or("").trim().to_owned(),
                        created_at_ms: created_ms,
                        created_at_utc: created_utc,
                        kind: nf
                            .get(3)
                            .copied()
                            .unwrap_or("account_notice")
                            .trim()
                            .to_owned(),
                        share_id: opt_non_empty(nf.get(4).copied()),
                        bucket: opt_non_empty(nf.get(5).copied()),
                        reason_code: opt_non_empty(nf.get(6).copied()),
                        restore_eligible_after_ms: restore_ms,
                        restore_eligible_after_utc: restore_utc,
                        acknowledged: nf.get(9).copied().is_some_and(|v| v.trim() == "1"),
                    });
                }
            }

            return WireAccountStatusOutcome::Snapshot(Box::new(AccountStatusSnapshot {
                tenant_id: parts.get(3).copied().unwrap_or("").trim().to_owned(),
                access_key: ak.to_owned(),
                bucket: opt_non_empty(parts.get(5).copied()),
                is_active: parts.get(6).copied().is_some_and(|v| v.trim() == "1"),
                deactivation_reason: parts
                    .get(7)
                    .copied()
                    .and_then(canonicalize_deactivation_reason),
                subscription_expires_at_ms: sub_ms,
                subscription_expires_at_utc: sub_utc,
                next_monthly_reset_at_ms: reset_ms,
                next_monthly_reset_at_utc: reset_utc,
                monthly_quota_bytes: opt_i64(parts.get(12).copied()).unwrap_or(0).max(0),
                yearly_quota_bytes,
                monthly_used_bytes: opt_i64(parts.get(14).copied()).map(|v| v.max(0)),
                yearly_used_bytes: opt_i64(parts.get(15).copied()).map(|v| v.max(0)),
                total_uploaded_bytes,
                max_bandwidth_bytes,
                total_egress_bytes,
                max_egress_bytes,
                manifest_rescue_bytes_used: opt_i64(parts.get(20).copied()).map(|v| v.max(0)),
                manifest_rescue_reserve_bytes: opt_i64(parts.get(21).copied())
                    .filter(|&v| v > 0)
                    .unwrap_or(67_108_864),
                notices,
            }));
        }
    }

    let msg = match (http_status, json_status) {
        (400 | 401, _) | (_, "invalid_credentials") => {
            "Could not verify those S3 credentials. Both your AWS_ACCESS_KEY_ID and matching AWS_SECRET_ACCESS_KEY are required."
                .to_string()
        }
        (403, _) | (_, "csrf_rejected") => {
            "Same-origin security check failed. Please reload this page directly on S3nomi and try again."
                .to_string()
        }
        (429, _) | (_, "rate_limited") => {
            let secs = retry_after.max(1);
            format!(
                "Too many account status attempts. Please wait {secs} seconds and try again."
            )
        }
        (0, _) | (_, "network_error") => {
            "Network connection interrupted while checking account status. Please try again."
                .to_string()
        }
        _ => {
            "Account status lookup is temporarily unavailable. Please try again shortly."
                .to_string()
        }
    };
    WireAccountStatusOutcome::ActionError(msg)
}

#[component]
fn AccountStatusSummarySection(
    snapshot: AccountStatusSnapshot,
    hydrated: RwSignal<bool>,
) -> impl IntoView {
    let status_text = account_status_label(&snapshot);
    let ak_display = snapshot.access_key.clone();
    let ak_copy = Zeroizing::new(snapshot.access_key.clone());
    let tid_opt = (!snapshot.tenant_id.is_empty()).then(|| snapshot.tenant_id.clone());
    let bkt_opt = snapshot.bucket.clone();
    let expires_text = snapshot
        .subscription_expires_at_utc
        .clone()
        .unwrap_or_else(|| "Not reported".to_string());
    let reset_text = snapshot
        .next_monthly_reset_at_utc
        .clone()
        .unwrap_or_else(|| "Not reported".to_string());

    view! {
        <div>
            <h3>"Account Summary"</h3>
            <dl class="creds-grid">
                <dt>"Account Status"</dt>
                <dd><strong>{status_text}</strong></dd>
                <dt>"AWS_ACCESS_KEY_ID"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{ak_display}</code>
                        <CopyButton
                            value=ak_copy
                            aria_label="Copy AWS_ACCESS_KEY_ID"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                {tid_opt.map(|tid| {
                    let tid_copy = Zeroizing::new(tid.clone());
                    view! {
                        <dt>"Tenant ID (v3 Vault Salt)"</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code>{tid}</code>
                                <CopyButton
                                    value=tid_copy
                                    aria_label="Copy Tenant ID"
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                    }
                })}
                {bkt_opt.map(|bkt| {
                    let bkt_copy = Zeroizing::new(bkt.clone());
                    view! {
                        <dt>"Default Bucket"</dt>
                        <dd>
                            <span class="cred-dd-row">
                                <code>{bkt}</code>
                                <CopyButton
                                    value=bkt_copy
                                    aria_label="Copy Default Bucket"
                                    hydrated=hydrated
                                />
                            </span>
                        </dd>
                    }
                })}
                <dt>"Subscription Expires (UTC)"</dt>
                <dd><code>{expires_text}</code></dd>
                <dt>"Next Monthly Quota Reset (UTC)"</dt>
                <dd><code>{reset_text}</code></dd>
            </dl>
        </div>
    }
    .into_any()
}

#[component]
fn AccountStatusRescueSection(snapshot: AccountStatusSnapshot) -> impl IntoView {
    if snapshot.is_active {
        return ().into_any();
    }
    let reason = snapshot.deactivation_reason.as_deref().unwrap_or("");
    let bucket_or_placeholder = snapshot
        .bucket
        .clone()
        .unwrap_or_else(|| "YOUR_BUCKET".to_string());
    let rescue_cmd = format!(
        "printf 'x-api-key: %s:%s\\n' \"$AWS_ACCESS_KEY_ID\" \"$AWS_SECRET_ACCESS_KEY\" | \\\n  curl -fsS -H @- 'https://s3.s3nomi.net/_s3nomi/manifest/{bucket_or_placeholder}' > s3nomi-manifest.json"
    );

    match reason {
        "LapsedNaturalExpiry" => view! {
            <div
                class="creds-card status-rescue-card"
                role="region"
                aria-label="64 MiB Sovereign Manifest Rescue Instructions"
            >
                <h3>"64 MiB Read-Only Manifest Rescue Available (LapsedNaturalExpiry)"</h3>
                <p>
                    "Your subscription expired naturally ("<code>"LapsedNaturalExpiry"</code>
                    "). New uploads and general "<code>"GetObject"</code>
                    " downloads are paused, but unlike "<code>"PaymentRevoked"</code>
                    " (chargebacks/refunds) or "<code>"SuspendedAbuse"</code>
                    ", your account retains a protected "<strong>"64 MiB/month"</strong>
                    " read-only "<code>"GET /_s3nomi/manifest/{bucket}"</code>
                    " reserve for Out-of-Band Autonomi P2P recovery:"
                </p>
                <pre tabindex="0" aria-label="Read-only manifest rescue export command">
                    <code>{rescue_cmd}</code>
                </pre>
                <p class="fine">
                    "Pipe credentials via stdin ("<code>"-H @"</code>
                    "-) so your secret never appears in process lists, then open "
                    <code>"s3nomi-manifest.json"</code>" in "
                    <A href="/download#setup">"s3nomi_app / s3nomi-cli"</A>
                    " or follow the "<A href="/docs#sources">"Out-of-Band P2P guide"</A>"."
                </p>
            </div>
        }
        .into_any(),
        "PaymentRevoked" => {
            let legal = crate::legal::active_legal_config();
            let mailto_href = format!("mailto:{}", legal.contact_email);
            let email_label = legal.contact_email;
            view! {
                <p class="alert" role="alert">
                    "Account disabled under "<code>"PaymentRevoked"</code>
                    " (chargeback or refund). Unlike "<code>"LapsedNaturalExpiry"</code>
                    ", all gateway endpoints—including the 64 MiB "
                    <code>"/_s3nomi/manifest"</code>
                    " rescue endpoint—are blocked. Previously exported local "
                    <code>".s3nomi-manifest.v3"</code>
                    " snapshots still work directly against Autonomi; email "
                    <a href=mailto_href>{email_label}</a>" for billing resolution."
                </p>
            }
            .into_any()
        }
        "SuspendedAbuse" => view! {
            <p class="alert" role="alert">
                "Account terminated under "<code>"SuspendedAbuse"</code>
                " (Acceptable Use or 3-strike DMCA repeat-infringer enforcement). Unlike "
                <code>"LapsedNaturalExpiry"</code>
                ", all gateway endpoints—including the 64 MiB "
                <code>"/_s3nomi/manifest"</code>" rescue endpoint—are blocked."
            </p>
        }
        .into_any(),
        _ => view! {
            <p class="alert" role="alert">
                "This account is currently inactive. Sovereign 64 MiB read-only "
                <code>"/_s3nomi/manifest"</code>
                " gateway rescue is preserved exclusively for "
                <code>"LapsedNaturalExpiry"</code>
                " expirations (not "<code>"PaymentRevoked"</code>" or "
                <code>"SuspendedAbuse"</code>")."
            </p>
        }
        .into_any(),
    }
}

#[component]
fn AccountStatusMeterRow(
    id_slug: &'static str,
    label: &'static str,
    used: Option<i64>,
    max: i64,
    unit_label: &'static str,
    fallback_note: String,
) -> impl IntoView {
    let label_id = format!("status-meter-lbl-{id_slug}");
    let meter_id = format!("status-meter-{id_slug}");
    view! {
        <dt id=label_id.clone()>{label}</dt>
        <dd>
            {match used {
                Some(u) => {
                    let (min_v, max_v, val_v, high_v) = meter_bounds(u, max);
                    let readout = format_iec_meter_readout(u, max, unit_label);
                    view! {
                        <div class="status-meter-wrap">
                            <meter
                                id=meter_id
                                class="status-meter"
                                min=min_v
                                max=max_v
                                low=0
                                high=high_v
                                optimum=0
                                value=val_v
                                aria-labelledby=label_id
                            ></meter>
                            <span class="meter-readout">{readout}</span>
                        </div>
                    }
                    .into_any()
                }
                None => view! {
                    <span>{fallback_note}</span>
                }
                .into_any(),
            }}
        </dd>
    }
    .into_any()
}

#[component]
fn AccountStatusMetersSection(snapshot: AccountStatusSnapshot) -> impl IntoView {
    let monthly_fallback = format!(
        "{} monthly storage allowance (usage counter not reported)",
        format_iec_amount(snapshot.monthly_quota_bytes, false)
    );
    let yearly_fallback = format!(
        "{} annual storage allowance (usage counter not reported)",
        format_iec_amount(snapshot.yearly_quota_bytes, false)
    );
    let ingress_cap = snapshot
        .max_bandwidth_bytes
        .or_else(|| snapshot.yearly_quota_bytes.checked_mul(3))
        .unwrap_or(0);
    let ingress_fallback = format!(
        "{} annual ingress cap (3× annual quota; counter not reported)",
        format_iec_amount(ingress_cap, false)
    );
    let egress_cap = snapshot
        .max_egress_bytes
        .or_else(|| snapshot.yearly_quota_bytes.checked_mul(10))
        .unwrap_or(0);
    let egress_fallback = format!(
        "{} annual egress cap (10× annual quota; counter not reported)",
        format_iec_amount(egress_cap, false)
    );
    let rescue_fallback = format!(
        "{} protected monthly read-only /_s3nomi/manifest reserve (counter not reported)",
        format_iec_amount(snapshot.manifest_rescue_reserve_bytes, true)
    );

    view! {
        <div>
            <h3>"Storage, Bandwidth & Manifest Rescue Quotas"</h3>
            <dl class="creds-grid">
                <AccountStatusMeterRow
                    id_slug="monthly"
                    label="Monthly Storage"
                    used=snapshot.monthly_used_bytes
                    max=snapshot.monthly_quota_bytes
                    unit_label="monthly storage"
                    fallback_note=monthly_fallback
                />
                <AccountStatusMeterRow
                    id_slug="annual"
                    label="Annual Storage"
                    used=snapshot.yearly_used_bytes
                    max=snapshot.yearly_quota_bytes
                    unit_label="annual storage"
                    fallback_note=yearly_fallback
                />
                <AccountStatusMeterRow
                    id_slug="ingress"
                    label="Annual Ingress (3×)"
                    used=snapshot.total_uploaded_bytes
                    max=ingress_cap
                    unit_label="annual ingress"
                    fallback_note=ingress_fallback
                />
                <AccountStatusMeterRow
                    id_slug="egress"
                    label="Annual Egress (10×)"
                    used=snapshot.total_egress_bytes
                    max=egress_cap
                    unit_label="annual egress"
                    fallback_note=egress_fallback
                />
                <AccountStatusMeterRow
                    id_slug="rescue"
                    label="Manifest Rescue Reserve"
                    used=snapshot.manifest_rescue_bytes_used
                    max=snapshot.manifest_rescue_reserve_bytes
                    unit_label="manifest rescue reserve"
                    fallback_note=rescue_fallback
                />
            </dl>
        </div>
    }
    .into_any()
}

#[component]
fn AccountStatusNoticesSection(notices: Vec<AccountNoticeView>) -> impl IntoView {
    let total_count = notices.len();
    let unread_count = notices.iter().filter(|n| !n.acknowledged).count();

    view! {
        <div id="account-notices">
            <h3>{format!("Statutory & Account Notices ({unread_count} unread / {total_count} total)")}</h3>
            {if notices.is_empty() {
                view! {
                    <p class="fine">"No pending statutory or account notices."</p>
                }
                .into_any()
            } else {
                view! {
                    <ul class="faq">
                        {notices.into_iter().map(|n| {
                            let dmca = is_dmca_notice(&n);
                            let ack_label = if n.acknowledged { "Acknowledged" } else { "Unread" };
                            let created_str = n
                                .created_at_utc
                                .clone()
                                .unwrap_or_else(|| format!("{} ms", n.created_at_ms));
                            let restore_str = n
                                .restore_eligible_after_utc
                                .clone()
                                .or_else(|| n.restore_eligible_after_ms.map(|m| format!("{m} ms")));
                            view! {
                                <li class="card status-notice-card">
                                    <p>
                                        <strong>{n.kind}</strong>" — "<code>{ack_label}</code>
                                    </p>
                                    <dl class="creds-grid">
                                        {(!n.notice_id.is_empty()).then(|| view! {
                                            <dt>"Notice ID"</dt>
                                            <dd><code>{n.notice_id}</code></dd>
                                        })}
                                        <dt>"Issued (UTC)"</dt>
                                        <dd><code>{created_str}</code></dd>
                                        {n.bucket.map(|b| view! {
                                            <dt>"Bucket"</dt>
                                            <dd><code>{b}</code></dd>
                                        })}
                                        {n.share_id.map(|sid| view! {
                                            <dt>"Share Link"</dt>
                                            <dd><code>{format!("/s/{sid}")}</code></dd>
                                        })}
                                        {n.reason_code.map(|rc| view! {
                                            <dt>"Reason Code"</dt>
                                            <dd><code>{rc}</code></dd>
                                        })}
                                        {restore_str.map(|rs| view! {
                                            <dt>"Restore Eligible After (UTC)"</dt>
                                            <dd><code>{rs}</code></dd>
                                        })}
                                    </dl>
                                    {dmca.then(|| view! {
                                        <p class="alert" role="alert">
                                            "OpSec Warning ("<code>"17 U.S.C. § 512(g)(3)"</code>
                                            "): Submitting a DMCA counter-notification requires disclosing your full legal name, physical address, telephone number, and consent to federal judicial district court jurisdiction to the complaining party—even if this account has no email address on file. See "
                                            <A href="/terms#dmca">"Terms §9.3"</A>"."
                                        </p>
                                    })}
                                </li>
                            }
                        }).collect_view()}
                    </ul>
                }
                .into_any()
            }}
        </div>
    }
    .into_any()
}

#[component]
fn AccountStatusReadout(
    snapshot: AccountStatusSnapshot,
    hydrated: RwSignal<bool>,
    on_reset: Callback<()>,
) -> impl IntoView {
    view! {
        <div id="account-status-readout">
            <AccountStatusSummarySection snapshot=snapshot.clone() hydrated=hydrated />
            <AccountStatusRescueSection snapshot=snapshot.clone() />
            <AccountStatusMetersSection snapshot=snapshot.clone() />
            <AccountStatusNoticesSection notices=snapshot.notices />
            <div class="cta-row">
                <button
                    type="button"
                    class="btn btn-ghost"
                    on:click=move |_| on_reset.run(())
                >
                    "Check another key / Hide status"
                </button>
            </div>
        </div>
    }
    .into_any()
}

/// Key-authenticated read-only account status, quota/bandwidth `<meter>` readout, `LapsedNaturalExpiry`
/// 64 MiB manifest rescue instructions, and statutory/DMCA notice panel (`POST /account/status`).
#[component]
fn AccountStatusPanel(hydrated: RwSignal<bool>) -> impl IntoView {
    let query = use_query_map();
    let status_query_error = move || {
        query
            .read()
            .get("status_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let error_ref_param = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    let status_ak = RwSignal::new(String::new());
    let status_sk = RwSignal::new(Zeroizing::new(String::new()));
    let status_ak_ref = NodeRef::<leptos::html::Input>::new();
    let status_sk_ref = NodeRef::<leptos::html::Input>::new();
    let status_in_flight = RwSignal::new(false);
    let status_inline_error = RwSignal::new(Option::<String>::None);
    let status_snapshot = RwSignal::new(Option::<AccountStatusSnapshot>::None);

    #[cfg(feature = "hydrate")]
    let status_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        Effect::new(move |_| {
            if let Some(el) = status_ak_ref.get() {
                let dom_val = el.value();
                if !dom_val.is_empty() && status_ak.get_untracked().is_empty() {
                    let norm = normalize_topup_access_key_input(&dom_val);
                    if dom_val != norm {
                        el.set_value(&norm);
                    }
                    status_ak.set(norm);
                }
            }
        });

        on_cleanup(move || {
            let _ = status_cb_slot.try_update_value(|slot| slot.take());
            status_sk.update(|z| z.zeroize());
            if let Some(el) = status_sk_ref.get_untracked() {
                el.set_value("");
            }
        });
    }

    let on_status_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            if status_in_flight.get_untracked() {
                return;
            }
            let ak_dom = status_ak_ref
                .get_untracked()
                .map(|el| el.value())
                .unwrap_or_default();
            let ak_raw = if !ak_dom.trim().is_empty() {
                ak_dom
            } else {
                status_ak.get_untracked()
            };
            let ak_val = normalize_topup_access_key_input(&ak_raw);
            status_ak.set(ak_val.clone());

            let sk_dom = status_sk_ref
                .get_untracked()
                .map(|el| Zeroizing::new(el.value()))
                .unwrap_or_else(|| Zeroizing::new(String::new()));
            let sk_val = if !sk_dom.trim().is_empty() {
                Zeroizing::new(sk_dom.trim().to_owned())
            } else {
                status_sk.with_untracked(|z| Zeroizing::new(z.trim().to_owned()))
            };
            drop(sk_dom);

            status_in_flight.set(true);
            status_inline_error.set(None);

            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                status_in_flight.set(false);
                match parse_wire_account_status_response(&raw) {
                    WireAccountStatusOutcome::Snapshot(snap_box) => {
                        status_sk.update(|z| z.zeroize());
                        if let Some(el) = status_sk_ref.get_untracked() {
                            el.set_value("");
                        }
                        s3nomi_clear_input_by_id("status-secret-access-key");
                        status_inline_error.set(None);
                        status_snapshot.set(Some(*snap_box));
                    }
                    WireAccountStatusOutcome::ActionError(msg) => {
                        status_snapshot.set(None);
                        status_inline_error.set(Some(msg));
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_account_status_json(&ak_val, sk_val.as_str(), &cb);
            let _ = status_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ev,
                &status_ak,
                &status_sk,
                &status_ak_ref,
                &status_sk_ref,
                &status_in_flight,
                &status_inline_error,
                &status_snapshot,
            );
        }
    };

    let on_reset = Callback::new(move |()| {
        status_snapshot.set(None);
        status_inline_error.set(None);
        status_sk.update(|z| z.zeroize());
    });

    view! {
        <div class="price-card standalone" id="account-status">
            <h2>"Check account status, usage & statutory notices"</h2>
            <p>
                "Authenticate read-only with your "<code>"AWS_ACCESS_KEY_ID"</code>" and "
                <code>"AWS_SECRET_ACCESS_KEY"</code>
                " to inspect live storage, ingress, egress, and 64 MiB manifest-rescue quotas, \
                 UTC expiration and reset dates, and unread statutory or DMCA notices—even on \
                 lapsed accounts without an email address."
            </p>
            {move || {
                if let Some(msg) = status_inline_error.get() {
                    return Some(view! {
                        <p class="alert" role="alert">{msg}</p>
                    }.into_any());
                }
                if status_snapshot.with(|opt| opt.is_some()) {
                    return None;
                }
                status_query_error().map(|code| {
                    let legal = crate::legal::active_legal_config();
                    let mailto_href = format!("mailto:{}", legal.contact_email);
                    let email_label = legal.contact_email;
                    let ref_opt = error_ref_param();
                    match code.as_str() {
                        "invalid_credentials" => view! {
                            <p class="alert" role="alert">
                                "Could not verify those S3 credentials. Both your "
                                <code>"AWS_ACCESS_KEY_ID"</code>" ("<code>"AKIA..."</code>
                                ") and matching "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                " are required to check account status."
                            </p>
                        }.into_any(),
                        "rate_limited" => view! {
                            <p class="alert" role="alert">
                                "Too many account status attempts from this address or key. Please wait a moment and try again."
                            </p>
                        }.into_any(),
                        "invalid_request" => view! {
                            <p class="alert" role="alert">
                                "Duplicate or malformed parameters were rejected. Please submit this form directly."
                            </p>
                        }.into_any(),
                        _ => view! {
                            <p class="alert" role="alert">
                                "Account status lookup is temporarily unavailable. Please try again in a moment."
                                {ref_opt.map(|r| view! {
                                    " If this persists, quote reference "<code>{r}</code>
                                    " to "<a href=mailto_href>{email_label}</a>"."
                                })}
                            </p>
                        }.into_any(),
                    }
                })
            }}
            {move || {
                if let Some(snap) = status_snapshot.get() {
                    return view! {
                        <AccountStatusReadout
                            snapshot=snap
                            hydrated=hydrated
                            on_reset=on_reset
                        />
                    }
                    .into_any();
                }

                view! {
                    <form
                        class="checkout topup-form"
                        method="post"
                        action="/account/status"
                        on:submit=on_status_submit
                    >
                        <input type="hidden" name="return_to" value="pricing" />
                        <input type="hidden" name="format" value="html" />
                        <div class="field-group">
                            <label class="field-label" for="status-access-key-id">
                                "Your S3 Access Key ID ("<code>"AWS_ACCESS_KEY_ID"</code>")"
                            </label>
                            <input
                                id="status-access-key-id"
                                node_ref=status_ak_ref
                                class="text-input"
                                type="text"
                                name="access_key_id"
                                required=true
                                minlength="16"
                                maxlength="36"
                                pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                                placeholder="AKIA..."
                                autocomplete="off"
                                spellcheck="false"
                                on:input=move |ev| {
                                    let norm = normalize_topup_access_key_input(&event_target_value(&ev));
                                    #[cfg(feature = "hydrate")]
                                    if let Some(el) = status_ak_ref.get_untracked()
                                        && el.value() != norm
                                    {
                                        el.set_value(&norm);
                                    }
                                    status_ak.set(norm);
                                }
                            />
                        </div>
                        <div class="field-group">
                            <label class="field-label" for="status-secret-access-key">
                                "Your S3 Secret Access Key ("<code>"AWS_SECRET_ACCESS_KEY"</code>", read-only authentication)"
                            </label>
                            <input
                                id="status-secret-access-key"
                                node_ref=status_sk_ref
                                class="text-input"
                                type="password"
                                name="secret_access_key"
                                required=true
                                minlength="32"
                                maxlength="128"
                                placeholder="40-character secret key"
                                autocomplete="off"
                                on:input=move |ev| {
                                    status_sk.update(|z| {
                                        z.zeroize();
                                        **z = event_target_value(&ev);
                                    });
                                }
                            />
                        </div>
                        <div class="cta-row">
                            <button
                                class="btn btn-ghost btn-lg"
                                type="submit"
                                disabled=move || status_in_flight.get()
                                aria-busy=move || if status_in_flight.get() { "true" } else { "false" }
                            >
                                {move || {
                                    if status_in_flight.get() {
                                        "Checking Account Status…"
                                    } else {
                                        "Check Account Status & Notices"
                                    }
                                }}
                            </button>
                        </div>
                    </form>
                }
                .into_any()
            }}
        </div>
    }
    .into_any()
}

/// Self-service account status panel (`POST /account/status`), Stripe Billing Portal launcher
/// (`POST /billing-portal`), and S3 key rotation panel (`POST /account/rotate-key`) rendered on
/// `/pricing#manage-account`.
#[component]
fn SubscriptionAndKeyManagement() -> impl IntoView {
    let query = use_query_map();
    let billing_error = move || {
        query
            .read()
            .get("billing_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let rotate_query_error = move || {
        query
            .read()
            .get("rotate_error")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let error_ref_param = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    let (billing_submitting, billing_dom_disabled, on_billing_submit) = use_redirect_submit_lock();
    let billing_ak = RwSignal::new(String::new());
    let hydrated = RwSignal::new(false);
    let rotate_ak = RwSignal::new(String::new());
    let rotate_sk = RwSignal::new(Zeroizing::new(String::new()));
    let rotate_confirmed_revoke = RwSignal::new(false);
    let rotate_in_flight = RwSignal::new(false);
    let rotate_auto_dl = RwSignal::new(false);
    let rotate_inline_error = RwSignal::new(Option::<String>::None);
    let rotated_creds = RwSignal::new(Option::<HydratedRotatedCredentials>::None);
    let saved_rotated_confirmed = RwSignal::new(false);

    #[cfg(feature = "hydrate")]
    let rotate_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    {
        on_cleanup(move || {
            s3nomi_set_unsaved_secret_guard(false);
            let _ = rotate_cb_slot.try_update_value(|slot| slot.take());
            rotate_sk.update(|z| z.zeroize());
            rotated_creds.update(|opt| {
                if let Some(mut c) = opt.take() {
                    c.secret_key.zeroize();
                }
            });
        });

        Effect::new(move |_| {
            hydrated.set(true);
        });

        Effect::new(move |_| {
            let has_unconfirmed_rotated =
                rotated_creds.with(|opt| opt.is_some()) && !saved_rotated_confirmed.get();
            s3nomi_set_unsaved_secret_guard(has_unconfirmed_rotated);
        });
    }

    let on_rotate_submit = move |ev: leptos::ev::SubmitEvent| {
        #[cfg(feature = "hydrate")]
        {
            ev.prevent_default();
            if rotate_in_flight.get_untracked() {
                return;
            }
            if !rotate_confirmed_revoke.get_untracked() {
                rotate_inline_error.set(Some(
                    "Please check the revocation confirmation box before rotating your S3 credentials."
                        .to_string(),
                ));
                return;
            }
            let ak_val = rotate_ak.get_untracked().trim().to_ascii_uppercase();
            let sk_val = rotate_sk.with_untracked(|z| Zeroizing::new(z.trim().to_owned()));
            let auto_dl = rotate_auto_dl.get_untracked();
            rotate_in_flight.set(true);
            rotate_inline_error.set(None);

            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |raw: String| {
                let zeroized_raw = Zeroizing::new(raw);
                rotate_in_flight.set(false);
                match parse_wire_rotate_response_zeroizing(zeroized_raw.as_str()) {
                    WireRotateOutcome::Rotated(creds_box) => {
                        let creds = *creds_box;
                        rotate_sk.update(|z| z.zeroize());
                        if auto_dl {
                            let env_buf = build_credentials_env_file_zeroizing(
                                &creds.access_key,
                                creds.secret_key.as_str(),
                                &creds.endpoint_url,
                                &creds.bucket,
                                &creds.tenant_id,
                            );
                            let _ = s3nomi_download_env_blob(
                                "s3nomi-credentials.env",
                                env_buf.as_str(),
                            );
                        }
                        saved_rotated_confirmed.set(false);
                        rotated_creds.set(Some(creds));
                    }
                    WireRotateOutcome::ActionError(msg) => {
                        rotate_inline_error.set(Some(msg));
                    }
                }
            }) as Box<dyn FnMut(String)>);
            s3nomi_rotate_key_json(&ak_val, sk_val.as_str(), true, &cb);
            let _ = rotate_cb_slot.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &ev,
                &rotate_ak,
                &rotate_sk,
                &rotate_confirmed_revoke,
                &rotate_in_flight,
                &rotate_auto_dl,
                &rotate_inline_error,
            );
        }
    };

    view! {
        <div id="manage-account">
            <AccountStatusPanel hydrated=hydrated />
            <div class="price-card standalone" id="manage-billing">
                <h2>"Existing subscriber? Manage billing or cancel"</h2>
                <p>
                    "Open a single-use Stripe Billing Portal session to cancel auto-renewal (keeping \
                     full storage access through the end of your paid 365-day term), update an expiring \
                     payment card before Year-2 renewal, or download invoices and VAT/tax receipts."
                </p>
                {move || {
                    billing_error().map(|code| {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        let portal_login =
                            crate::download::active_app_release_config().stripe_portal_login_url;
                        let ref_opt = error_ref_param();
                        match code.as_str() {
                            "invalid_credentials" => view! {
                                <p class="alert" role="alert">
                                    "Could not verify those S3 credentials. Both your active "
                                    <code>"AWS_ACCESS_KEY_ID"</code>" ("<code>"AKIA..."</code>
                                    ") and matching "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                    " are required to open your Stripe Billing Portal."
                                </p>
                            }
                            .into_any(),
                            "inactive_account" => view! {
                                <p class="alert" role="alert">
                                    "This S3 account's subscription is currently inactive or past due. "
                                    {match portal_login {
                                        Some(login_url) => view! {
                                            "Sign in via your "
                                            <a href=login_url target="_blank" rel="noopener noreferrer">
                                                "Stripe Billing Portal email link"
                                            </a>
                                            " or email "<a href=mailto_href>{email_label}</a>
                                            " from your checkout email address to update your payment card or access past invoices."
                                        }
                                        .into_any(),
                                        None => view! {
                                            "Please email "<a href=mailto_href>{email_label}</a>
                                            " from your Stripe checkout email address (quoting your "
                                            <code>"AWS_ACCESS_KEY_ID"</code>
                                            ") for a direct Stripe Billing Portal link to update your card or download invoices."
                                        }
                                        .into_any(),
                                    }}
                                </p>
                            }
                            .into_any(),
                            "no_stripe_customer" => view! {
                                <p class="alert" role="alert">
                                    "No hosted Stripe customer record is linked to this access key. Please email "
                                    <a href=mailto_href>{email_label}</a>
                                    " quoting your "<code>"AWS_ACCESS_KEY_ID"</code>
                                    " for billing assistance."
                                </p>
                            }
                            .into_any(),
                            "rate_limited" => view! {
                                <p class="alert" role="alert">
                                    "Too many Billing Portal attempts from this address or key. Please wait a moment and try again."
                                </p>
                            }
                            .into_any(),
                            _ => view! {
                                <p class="alert" role="alert">
                                    "We couldn't open the Stripe Billing Portal right now. Please try again in a moment."
                                    {ref_opt.map(|r| view! {
                                        " If this persists, quote reference "<code>{r}</code>
                                        " to "<a href=mailto_href>{email_label}</a>"."
                                    })}
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
                <form
                    class="checkout topup-form"
                    method="post"
                    action="/billing-portal"
                    on:submit=on_billing_submit
                >
                    <input type="hidden" name="return_to" value="pricing" />
                    <div class="field-group">
                        <label class="field-label" for="billing-access-key-id">
                            "Your S3 Access Key ID ("<code>"AWS_ACCESS_KEY_ID"</code>")"
                        </label>
                        <input
                            id="billing-access-key-id"
                            class="text-input"
                            type="text"
                            name="access_key_id"
                            required=true
                            minlength="16"
                            maxlength="36"
                            pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                            placeholder="AKIA..."
                            autocomplete="off"
                            spellcheck="false"
                            prop:value=move || billing_ak.get()
                            on:input=move |ev| {
                                billing_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                            }
                        />
                    </div>
                    <div class="field-group">
                        <label class="field-label" for="billing-secret-access-key">
                            "Your S3 Secret Access Key ("<code>"AWS_SECRET_ACCESS_KEY"</code>", required to verify account ownership)"
                        </label>
                        <input
                            id="billing-secret-access-key"
                            class="text-input"
                            type="password"
                            name="secret_access_key"
                            required=true
                            minlength="32"
                            maxlength="128"
                            placeholder="40-character secret key"
                            autocomplete="off"
                        />
                    </div>
                    <div class="cta-row">
                        <button
                            class="btn btn-ghost btn-lg"
                            type="submit"
                            disabled=move || billing_dom_disabled.get()
                            aria-disabled=move || if billing_submitting.get() { "true" } else { "false" }
                            aria-busy=move || if billing_submitting.get() { "true" } else { "false" }
                        >
                            {move || {
                                if billing_submitting.get() {
                                    "Opening Billing Portal…"
                                } else {
                                    "Open Stripe Billing Portal"
                                }
                            }}
                        </button>
                        {move || {
                            crate::download::active_app_release_config()
                                .stripe_portal_login_url
                                .map(|login_url| view! {
                                    <a
                                        class="btn btn-ghost btn-lg"
                                        href=login_url
                                        target="_blank"
                                        rel="noopener noreferrer"
                                    >
                                        "Sign in by billing email"
                                    </a>
                                })
                        }}
                    </div>
                    {move || {
                        let legal = crate::legal::active_legal_config();
                        let mailto_href = format!("mailto:{}", legal.contact_email);
                        let email_label = legal.contact_email;
                        view! {
                            <p class="fine">
                                "Lost your "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                "? Email "<a href=mailto_href>{email_label}</a>
                                " from the billing email used at Stripe Checkout (quoting your "
                                <code>"Tenant ID"</code>" "<code>"cus_..."</code>" or "
                                <code>"AKIA..."</code>" if saved) to cancel auto-renewal or request a billing link."
                            </p>
                        }
                    }}
                </form>
            </div>

            <div class="price-card standalone" id="rotate-keys">
                <h2>"Suspect key exposure? Rotate S3 credentials"</h2>
                <p>
                    "Atomically revoke your current "<code>"AWS_ACCESS_KEY_ID"</code>" and "
                    <code>"AWS_SECRET_ACCESS_KEY"</code>
                    " and mint a replacement S3 key pair on your existing "<code>"Tenant ID"</code>
                    " and bucket—without re-encrypting or affecting your stored vault objects."
                </p>
                {move || {
                    if let Some(creds) = rotated_creds.get() {
                        return view! {
                            <RotatedCredentialsReveal
                                creds=creds
                                saved_confirmed=saved_rotated_confirmed
                                hydrated=hydrated
                            />
                        }
                        .into_any();
                    }

                    view! {
                        <div>
                            {move || {
                                if let Some(msg) = rotate_inline_error.get() {
                                    return Some(view! {
                                        <p class="alert" role="alert">{msg}</p>
                                    }.into_any());
                                }
                                rotate_query_error().map(|code| {
                                    let legal = crate::legal::active_legal_config();
                                    let mailto_href = format!("mailto:{}", legal.contact_email);
                                    let email_label = legal.contact_email;
                                    let ref_opt = error_ref_param();
                                    match code.as_str() {
                                        "confirm_required" => view! {
                                            <p class="alert" role="alert">
                                                "Please check the revocation confirmation box before rotating your S3 credentials. Your existing key was not changed."
                                            </p>
                                        }.into_any(),
                                        "invalid_credentials" => view! {
                                            <p class="alert" role="alert">
                                                "Could not verify your current "<code>"AWS_ACCESS_KEY_ID"</code>
                                                " and "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                                ". Your existing key was NOT revoked."
                                            </p>
                                        }.into_any(),
                                        "inactive_account" => view! {
                                            <p class="alert" role="alert">
                                                "This S3 account's subscription is currently inactive or expired. Renew or update your payment method in the Billing Portal above first."
                                            </p>
                                        }.into_any(),
                                        "rate_limited" => view! {
                                            <p class="alert" role="alert">
                                                "Key rotation is temporarily rate-limited (300-second per-account cooldown after a recent rotation). Please wait a few minutes and try again—your existing key was NOT revoked."
                                            </p>
                                        }.into_any(),
                                        _ => view! {
                                            <p class="alert" role="alert">
                                                "Self-service key rotation is temporarily unavailable—your existing key was NOT revoked. Please email "
                                                <a href=mailto_href>{email_label}</a>
                                                {ref_opt.map(|r| view! {
                                                    " quoting reference "<code>{r}</code>
                                                })}
                                                " for immediate credential rotation."
                                            </p>
                                        }.into_any(),
                                    }
                                })
                            }}
                            <form
                                class="checkout topup-form"
                                method="post"
                                action="/account/rotate-key"
                                on:submit=on_rotate_submit
                            >
                                <input type="hidden" name="return_to" value="pricing" />
                                <div class="field-group">
                                    <label class="field-label" for="rotate-access-key-id">
                                        "Current S3 Access Key ID ("<code>"AWS_ACCESS_KEY_ID"</code>")"
                                    </label>
                                    <input
                                        id="rotate-access-key-id"
                                        class="text-input"
                                        type="text"
                                        name="access_key_id"
                                        required=true
                                        minlength="16"
                                        maxlength="36"
                                        pattern="[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}"
                                        placeholder="AKIA..."
                                        autocomplete="off"
                                        spellcheck="false"
                                        value=move || rotate_ak.get()
                                        prop:value=move || rotate_ak.get()
                                        on:input=move |ev| {
                                            rotate_ak.set(normalize_topup_access_key_input(&event_target_value(&ev)));
                                        }
                                    />
                                </div>
                                <div class="field-group">
                                    <label class="field-label" for="rotate-secret-access-key">
                                        "Current S3 Secret Access Key ("<code>"AWS_SECRET_ACCESS_KEY"</code>")"
                                    </label>
                                    <input
                                        id="rotate-secret-access-key"
                                        class="text-input"
                                        type="password"
                                        name="secret_access_key"
                                        required=true
                                        minlength="32"
                                        maxlength="128"
                                        placeholder="Current 40-character secret key"
                                        autocomplete="off"
                                        on:input=move |ev| {
                                            rotate_sk.update(|z| {
                                                z.zeroize();
                                                **z = event_target_value(&ev);
                                            });
                                        }
                                    />
                                </div>
                                <label class="checkbox-row" for="confirm-rotate-key">
                                    <input
                                        id="confirm-rotate-key"
                                        type="checkbox"
                                        name="confirm_rotate"
                                        value="1"
                                        required=true
                                        prop:checked=move || rotate_confirmed_revoke.get()
                                        on:change=move |ev| {
                                            rotate_confirmed_revoke.set(event_target_checked(&ev));
                                        }
                                    />
                                    <span>
                                        "I understand my current "<code>"AWS_ACCESS_KEY_ID"</code>
                                        " and "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                        " will be immediately and permanently revoked."
                                    </span>
                                </label>
                                <div class="cta-row">
                                    <button
                                        class="btn btn-ghost btn-lg"
                                        type="submit"
                                        name="format"
                                        value="html"
                                        disabled=move || rotate_in_flight.get()
                                        on:click=move |_| rotate_auto_dl.set(false)
                                    >
                                        {move || {
                                            if rotate_in_flight.get() {
                                                "Rotating credentials…"
                                            } else {
                                                "Rotate & Reveal New Secret Key"
                                            }
                                        }}
                                    </button>
                                    <button
                                        class="btn btn-ghost btn-lg"
                                        type="submit"
                                        name="format"
                                        value="env"
                                        disabled=move || rotate_in_flight.get()
                                        on:click=move |_| rotate_auto_dl.set(true)
                                    >
                                        "Rotate & Download s3nomi-credentials.env"
                                    </button>
                                </div>
                                {move || {
                                    let legal = crate::legal::active_legal_config();
                                    let mailto_href = format!("mailto:{}", legal.contact_email);
                                    let email_label = legal.contact_email;
                                    view! {
                                        <p class="fine">
                                            "Missed your one-time Welcome key without claiming it? Reopen your original "
                                            <code>"/welcome?session_id=cs_..."</code>
                                            " URL within 30 days. Lost an already-claimed secret key? Email "
                                            <a href=mailto_href>{email_label}</a>
                                            " from your verified Stripe checkout email quoting your "
                                            <code>"Tenant ID"</code>" ("<code>"cus_..."</code>") or "
                                            <code>"AWS_ACCESS_KEY_ID"</code>
                                            ". (S3 gateway keys can be rotated; your zero-knowledge encryption passphrase and "
                                            <code>"Tenant ID"</code>" salt can never be recovered by S3nomi.)"
                                        </p>
                                    }
                                }}
                            </form>
                        </div>
                    }
                    .into_any()
                }}
            </div>
        </div>
    }
    .into_any()
}

#[cfg(feature = "hydrate")]
type JsTimerHandle = Option<(i32, wasm_bindgen::closure::Closure<dyn FnMut()>)>;
#[cfg(feature = "hydrate")]
type JsBoolCallback = Option<wasm_bindgen::closure::Closure<dyn FnMut(bool)>>;
#[cfg(feature = "hydrate")]
type JsStringCallback = Option<wasm_bindgen::closure::Closure<dyn FnMut(String)>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "hydrate"), allow(dead_code))]
enum CopyFeedbackState {
    Idle,
    Copied,
    Failed,
}

/// Progressive-enhanced clipboard Copy button: renders nothing during SSR and initial WASM
/// hydration (avoiding hydration mismatches and dead No-JS buttons), then mounts interactively
/// once `hydrated` flips to `true` with `aria-live="polite"` status feedback.
#[component]
pub fn CopyButton(
    value: Zeroizing<String>,
    aria_label: &'static str,
    hydrated: RwSignal<bool>,
    #[prop(optional)] button_text: Option<&'static str>,
    #[prop(optional)] btn_class: Option<&'static str>,
) -> impl IntoView {
    let default_text = button_text.unwrap_or("Copy");
    let class_name = btn_class.unwrap_or("copy-btn");
    let feedback = RwSignal::new(CopyFeedbackState::Idle);
    let stored_val = StoredValue::new(value);

    #[cfg(feature = "hydrate")]
    let pending_cb: StoredValue<JsBoolCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let reset_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);

    #[cfg(feature = "hydrate")]
    on_cleanup(move || {
        if let Some((tid, _cb)) = reset_timer.try_update_value(|slot| slot.take()).flatten() {
            s3nomi_clear_timeout(tid);
        }
        let _ = pending_cb.try_update_value(|slot| slot.take());
    });

    let on_click = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let text_to_copy = stored_val.with_value(|z| Zeroizing::new(z.as_str().to_owned()));
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |ok: bool| {
                if let Some((old_tid, _)) =
                    reset_timer.try_update_value(|slot| slot.take()).flatten()
                {
                    s3nomi_clear_timeout(old_tid);
                }
                if ok {
                    feedback.set(CopyFeedbackState::Copied);
                    let timer_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                        feedback.set(CopyFeedbackState::Idle);
                    })
                        as Box<dyn FnMut()>);
                    let tid = s3nomi_set_timeout(&timer_cb, 2000);
                    let _ = reset_timer.try_update_value(|slot| *slot = Some((tid, timer_cb)));
                } else {
                    feedback.set(CopyFeedbackState::Failed);
                }
            }) as Box<dyn FnMut(bool)>);
            s3nomi_copy_text(text_to_copy.as_str(), &cb);
            let _ = pending_cb.try_update_value(|slot| *slot = Some(cb));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&stored_val, &feedback);
        }
    };

    view! {
        <Show when=move || hydrated.get()>
            <button
                type="button"
                class=class_name
                aria-label=aria_label
                on:click=on_click
            >
                {move || match feedback.get() {
                    CopyFeedbackState::Idle => default_text,
                    CopyFeedbackState::Copied => "Copied ✓",
                    CopyFeedbackState::Failed => "Select manually",
                }}
            </button>
            <span class="visually-hidden" role="status" aria-live="polite">
                {move || match feedback.get() {
                    CopyFeedbackState::Idle => String::new(),
                    CopyFeedbackState::Copied => format!("{aria_label}: copied to clipboard."),
                    CopyFeedbackState::Failed => {
                        format!("{aria_label}: clipboard unavailable; please select and copy manually.")
                    }
                }}
            </span>
        </Show>
    }
    .into_any()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WelcomeOrderView {
    pub status: String,
    pub order_type: String,
    pub tenant_id: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_claimable: bool,
    pub secret_key_claimed: bool,
    pub endpoint_url: String,
    pub quota_gb: u64,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub retry_after_secs: u64,
}

impl WelcomeOrderView {
    #[cfg(feature = "ssr")]
    fn into_vec(self) -> Vec<String> {
        vec![
            self.status,
            self.order_type,
            self.tenant_id,
            self.bucket,
            self.access_key,
            if self.secret_claimable { "1" } else { "0" }.into(),
            if self.secret_key_claimed { "1" } else { "0" }.into(),
            self.endpoint_url,
            self.quota_gb.to_string(),
            self.monthly_quota_bytes.to_string(),
            self.yearly_quota_bytes.to_string(),
            self.retry_after_secs.to_string(),
        ]
    }

    fn from_vec(v: &[String]) -> Self {
        Self {
            status: v.first().cloned().unwrap_or_default(),
            order_type: v.get(1).cloned().unwrap_or_default(),
            tenant_id: v.get(2).cloned().unwrap_or_default(),
            bucket: v.get(3).cloned().unwrap_or_default(),
            access_key: v.get(4).cloned().unwrap_or_default(),
            secret_claimable: v.get(5).is_some_and(|s| s == "1"),
            secret_key_claimed: v.get(6).is_some_and(|s| s == "1"),
            endpoint_url: v.get(7).cloned().unwrap_or_default(),
            quota_gb: v.get(8).and_then(|s| s.parse().ok()).unwrap_or(100),
            monthly_quota_bytes: v.get(9).and_then(|s| s.parse().ok()).unwrap_or(0),
            yearly_quota_bytes: v.get(10).and_then(|s| s.parse().ok()).unwrap_or(0),
            retry_after_secs: v.get(11).and_then(|s| s.parse().ok()).unwrap_or(0),
        }
    }
}

#[cfg(feature = "ssr")]
fn extract_query_param_simple<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim());
        }
    }
    None
}

#[server]
pub async fn get_welcome_order_view(session_id: String) -> Result<Vec<String>, ServerFnError> {
    let resp_opts = use_context::<leptos_axum::ResponseOptions>();
    if let Some(ref resp) = resp_opts {
        resp.insert_header(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        resp.insert_header(
            axum::http::header::PRAGMA,
            axum::http::HeaderValue::from_static("no-cache"),
        );
        resp.insert_header(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        );
    }
    let Some(cfg) = use_context::<crate::stripe::StripeConfig>() else {
        return Err(ServerFnError::new("missing StripeConfig SSR context"));
    };
    let Some(queue) = use_context::<crate::orders::OrderQueue>() else {
        return Err(ServerFnError::new("missing OrderQueue SSR context"));
    };
    let Some(lookup_guard) = use_context::<crate::stripe::StripeLookupGuard>() else {
        return Err(ServerFnError::new("missing StripeLookupGuard SSR context"));
    };
    let allow_admin_recovery = use_context::<crate::orders::WelcomeAdminRecoveryCap>()
        .map(|c| c.0)
        .unwrap_or(false);
    let req_parts = use_context::<axum::http::request::Parts>();
    // Set HTTP 429/503 status codes only on SSR `GET`/`HEAD` page loads (`GET /welcome`), keeping
    // `200 OK` on `POST /api/get_welcome_order_view` (`order_res.refetch()`) so `server_fn`
    // decodes `WelcomeOrderView` instead of failing with `Err(ServerFnError)`.
    let is_ssr_get_or_head = req_parts
        .as_ref()
        .is_none_or(|p| matches!(p.method, axum::http::Method::GET | axum::http::Method::HEAD));
    let is_ssr_welcome_get = req_parts
        .as_ref()
        .is_some_and(|p| p.method == axum::http::Method::GET && p.uri.path() == "/welcome");
    let poll_attempt = req_parts
        .as_ref()
        .and_then(|p| p.uri.query())
        .map(|q| parse_poll_attempt_param(extract_query_param_simple(q, "poll")))
        .unwrap_or(0);
    let client_rate_key = req_parts.as_ref().map(|parts| {
        parts
            .extensions
            .get::<crate::stripe::ClientRateKey>()
            .map(|k| k.0.clone())
            .unwrap_or_else(|| {
                let peer = parts
                    .extensions
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0);
                crate::stripe::extract_canonical_client_ip(&parts.headers, peer)
            })
    });

    let view = match crate::orders::resolve_order_status(
        &cfg,
        &queue,
        &lookup_guard,
        allow_admin_recovery,
        &session_id,
        client_rate_key.as_ref(),
    )
    .await
    {
        crate::orders::OrderStatusResolution::MissingSessionId => WelcomeOrderView {
            status: "missing".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::InvalidSessionId
        | crate::orders::OrderStatusResolution::NotFound => WelcomeOrderView {
            status: "not_found".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Provisioned(meta) => {
            let is_secretless_topup =
                meta.order_type.eq_ignore_ascii_case("topup") && !meta.secret_authenticated;
            WelcomeOrderView {
                status: "provisioned".into(),
                order_type: meta.order_type,
                tenant_id: if is_secretless_topup {
                    String::new()
                } else {
                    meta.tenant_id
                },
                bucket: if is_secretless_topup {
                    String::new()
                } else {
                    meta.bucket
                },
                access_key: meta.access_key,
                secret_claimable: if is_secretless_topup {
                    false
                } else {
                    meta.secret_claimable
                },
                secret_key_claimed: meta.secret_key_claimed,
                endpoint_url: meta.endpoint_url,
                quota_gb: meta.quota_gb,
                monthly_quota_bytes: if is_secretless_topup {
                    0
                } else {
                    meta.monthly_quota_bytes
                },
                yearly_quota_bytes: if is_secretless_topup {
                    0
                } else {
                    meta.yearly_quota_bytes
                },
                retry_after_secs: 0,
            }
        }
        crate::orders::OrderStatusResolution::AlreadyClaimedAndCompacted => WelcomeOrderView {
            status: "provisioned".into(),
            order_type: "subscription".into(),
            secret_claimable: false,
            secret_key_claimed: true,
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Failed => WelcomeOrderView {
            status: "failed".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::RefundedEeaExcluded => WelcomeOrderView {
            status: "refunded_eea_excluded".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::Pending => WelcomeOrderView {
            status: "pending".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::AwaitingAsyncPayment => WelcomeOrderView {
            status: "awaiting_payment".into(),
            ..Default::default()
        },
        crate::orders::OrderStatusResolution::RateLimited { retry_after_secs } => {
            let clamped_retry = retry_after_secs.max(1);
            if is_ssr_get_or_head && let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
                if let Ok(hv) = axum::http::HeaderValue::from_str(&clamped_retry.to_string()) {
                    resp.insert_header(axum::http::header::RETRY_AFTER, hv);
                }
            }
            WelcomeOrderView {
                status: "rate_limited".into(),
                quota_gb: clamped_retry,
                retry_after_secs: clamped_retry,
                ..Default::default()
            }
        }
        crate::orders::OrderStatusResolution::TemporaryError => {
            if is_ssr_get_or_head && let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                resp.insert_header(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("5"),
                );
            }
            WelcomeOrderView {
                status: "temporarily_unavailable".into(),
                retry_after_secs: 5,
                ..Default::default()
            }
        }
    };

    if is_ssr_welcome_get
        && let Some(ref resp) = resp_opts
        && let Some(refresh_val) = build_noscript_refresh_content(
            session_id.trim(),
            &view.status,
            poll_attempt,
            view.retry_after_secs,
        )
        && let Ok(hv) = axum::http::HeaderValue::from_str(&refresh_val)
    {
        resp.insert_header(
            axum::http::header::HeaderName::from_static(INTERNAL_NOSCRIPT_REFRESH_HEADER),
            hv,
        );
    }

    Ok(view.into_vec())
}

pub fn format_gib(bytes: i64) -> String {
    let gib = (bytes.max(0) as f64) / (1024.0 * 1024.0 * 1024.0);
    format!("{gib:.1} GiB ({bytes} bytes)")
}

#[component]
fn WelcomeRevealedCredentials(
    creds: HydratedClaimedCredentials,
    saved_confirmed: RwSignal<bool>,
    hydrated: RwSignal<bool>,
) -> impl IntoView {
    let env_file = build_credentials_env_file_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
        &creds.tenant_id,
    );
    let cli_snippet = build_aws_cli_quickstart_zeroizing(
        &creds.access_key,
        creds.secret_key.as_str(),
        &creds.endpoint_url,
        &creds.bucket,
    );
    let env_for_download = StoredValue::new(env_file.clone());
    let dl_status = RwSignal::new(Option::<&'static str>::None);

    let ak_display = creds.access_key.clone();
    let sk_display = creds.secret_key.as_str().to_owned();
    let bkt_display = creds.bucket.clone();
    let ep_display = creds.endpoint_url.clone();
    let tid_display = creds.tenant_id.clone();
    let cli_display = cli_snippet.as_str().to_owned();

    let ak_copy = Zeroizing::new(creds.access_key.clone());
    let sk_copy = creds.secret_key.clone();
    let bkt_copy = Zeroizing::new(creds.bucket.clone());
    let ep_copy = Zeroizing::new(creds.endpoint_url.clone());
    let tid_copy = Zeroizing::new(creds.tenant_id.clone());

    let app_ep = creds.endpoint_url;
    let app_tid = creds.tenant_id;
    let app_bkt = creds.bucket;
    let app_ak = creds.access_key;
    let app_sk = creds.secret_key;

    let on_download_env = move |_| {
        #[cfg(feature = "hydrate")]
        {
            let ok = env_for_download
                .with_value(|buf| s3nomi_download_env_blob("s3nomi-credentials.env", buf.as_str()));
            dl_status.set(Some(if ok {
                "Downloaded s3nomi-credentials.env (keep permissions 0600)."
            } else {
                "Browser blocked automatic download—use \"Copy .env exports\" instead."
            }));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&env_for_download, &dl_status);
        }
    };

    view! {
        <h1>"Your S3nomi Credentials"</h1>
        <p class="alert" role="alert">
            "Save your "<code>"AWS_ACCESS_KEY_ID"</code>", "<code>"AWS_SECRET_ACCESS_KEY"</code>
            ", and "<code>"Tenant ID"</code>
            " now before closing or navigating away from this tab—this secret key is shown only once and has now been permanently erased from our server. S3nomi is zero-knowledge and never emails your secret key. Keep your "
            <code>"AWS_ACCESS_KEY_ID"</code>
            " handy—you will also use it whenever you purchase a 10 GiB quota top-up."
        </p>
        <div class="creds-card">
            <h2>"S3 Account & Access Keys"</h2>
            <dl class="creds-grid">
                <dt>"AWS_ACCESS_KEY_ID"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{ak_display}</code>
                        <CopyButton
                            value=ak_copy
                            aria_label="Copy AWS_ACCESS_KEY_ID"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                <dt>"AWS_SECRET_ACCESS_KEY"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{sk_display}</code>
                        <CopyButton
                            value=sk_copy
                            aria_label="Copy AWS_SECRET_ACCESS_KEY"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                <dt>"Default Bucket"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{bkt_display}</code>
                        <CopyButton
                            value=bkt_copy
                            aria_label="Copy Default Bucket"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                <dt>"S3 Endpoint URL"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{ep_display}</code>
                        <CopyButton
                            value=ep_copy
                            aria_label="Copy S3 Endpoint URL"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                <dt>"S3 Region"</dt>
                <dd><code>"us-east-1"</code></dd>
                <dt>"Tenant ID"</dt>
                <dd>
                    <span class="cred-dd-row">
                        <code>{tid_display}</code>
                        <CopyButton
                            value=tid_copy
                            aria_label="Copy Tenant ID"
                            hydrated=hydrated
                        />
                    </span>
                </dd>
                {(creds.monthly_quota_bytes > 0).then(|| view! {
                    <dt>"Monthly Quota Cap"</dt>
                    <dd>{format_gib(creds.monthly_quota_bytes)}</dd>
                })}
                {(creds.yearly_quota_bytes > 0).then(|| view! {
                    <dt>"Annual Quota Cap"</dt>
                    <dd>{format_gib(creds.yearly_quota_bytes)}</dd>
                })}
            </dl>
            <div class="cta-row">
                <button
                    type="button"
                    class="btn btn-primary"
                    on:click=on_download_env
                >
                    "Download s3nomi-credentials.env"
                </button>
                <CopyButton
                    value=env_file
                    aria_label="Copy s3nomi-credentials.env exports"
                    button_text="Copy .env exports"
                    btn_class="btn btn-ghost"
                    hydrated=hydrated
                />
            </div>
            {move || {
                dl_status.get().map(|msg| view! {
                    <p class="fine" role="status" aria-live="polite">{msg}</p>
                })
            }}
            <h3>"Quickstart with AWS CLI"</h3>
            <pre tabindex="0" aria-label="AWS CLI environment variables and upload command">
                <code>{cli_display}</code>
            </pre>
            <div class="code-actions">
                <CopyButton
                    value=cli_snippet
                    aria_label="Copy AWS CLI quickstart commands"
                    button_text="Copy CLI commands"
                    btn_class="btn btn-ghost btn-sm"
                    hydrated=hydrated
                />
            </div>
        </div>
        <WelcomeAppQuickstart
            endpoint_url=app_ep
            tenant_id=app_tid
            bucket=app_bkt
            access_key=app_ak
            secret_claimable=false
            revealed_secret=app_sk
            hydrated=hydrated
        />
        <div class="creds-confirm-box">
            <label class="checkbox-row" for="confirm-secret-saved">
                <input
                    id="confirm-secret-saved"
                    type="checkbox"
                    prop:checked=move || saved_confirmed.get()
                    on:change=move |ev| saved_confirmed.set(event_target_checked(&ev))
                />
                <span>
                    "I have saved my one-time "<code>"AWS_SECRET_ACCESS_KEY"</code>
                    " and "<code>"Tenant ID"</code>" in a safe place."
                </span>
            </label>
            <p id="confirm-secret-hint" class="fine">
                {move || {
                    if saved_confirmed.get() {
                        "Confirmation recorded. You can safely navigate away from this page."
                    } else {
                        "Accidental tab-close and link navigation warnings stay active until you check this box."
                    }
                }}
            </p>
        </div>
        {move || {
            if saved_confirmed.get() {
                view! {
                    <p><A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A></p>
                }
                .into_any()
            } else {
                view! {
                    <p>
                        <button
                            type="button"
                            class="btn btn-ghost"
                            disabled=true
                            aria-describedby="confirm-secret-hint"
                        >
                            "Back to home (confirm saved above)"
                        </button>
                    </p>
                }
                .into_any()
            }
        }}
    }
}

#[component]
fn Welcome() -> impl IntoView {
    let query = use_query_map();
    let session_id = move || {
        query
            .read()
            .get("session_id")
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let poll_from_query = move || {
        let q = query.read();
        parse_poll_attempt_param(q.get("poll").as_deref())
    };
    let hydrated = RwSignal::new(false);
    let auto_poll_attempts = RwSignal::new(0usize);
    let auto_poll_elapsed_secs = RwSignal::new(0u64);
    let poll_cycle_gen = RwSignal::new(0u32);
    let poll_completion_seq = RwSignal::new(0u64);
    let refetch_in_flight = RwSignal::new(false);
    let manual_refresh_pending = RwSignal::new(false);

    let order_res = Resource::new(session_id, move |sid| async move {
        let out = get_welcome_order_view(sid).await;
        #[cfg(feature = "hydrate")]
        {
            refetch_in_flight.set(false);
            manual_refresh_pending.set(false);
            poll_completion_seq.update(|n| *n = n.wrapping_add(1));
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (&poll_completion_seq, &refetch_in_flight);
        }
        out
    });

    let claim_in_flight = RwSignal::new(false);
    let want_auto_download_env = RwSignal::new(false);
    let claim_error = RwSignal::new(Option::<String>::None);
    let claimed_creds = RwSignal::new(Option::<HydratedClaimedCredentials>::None);
    let saved_confirmed = RwSignal::new(false);
    let saved_pending_claim = RwSignal::new(Option::<(String, String)>::None);

    #[cfg(feature = "hydrate")]
    let poll_timer: StoredValue<JsTimerHandle, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let claim_cb_slot: StoredValue<JsStringCallback, LocalStorage> = StoredValue::new_local(None);
    #[cfg(feature = "hydrate")]
    let last_tracked_sid = StoredValue::new(String::new());

    #[cfg(feature = "hydrate")]
    {
        on_cleanup(move || {
            s3nomi_set_unsaved_secret_guard(false);
            if let Some((tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            let _ = claim_cb_slot.try_update_value(|slot| slot.take());
            claimed_creds.update(|opt| {
                if let Some(mut c) = opt.take() {
                    c.secret_key.zeroize();
                }
            });
        });

        Effect::new(move |_| {
            hydrated.set(true);
            saved_pending_claim.set(parse_saved_claim_session(
                &s3nomi_load_pending_claim_session(),
            ));
        });

        Effect::new(move |_| {
            let sid = session_id();
            if let Some(creds) = claimed_creds.get() {
                s3nomi_clear_pending_claim_session(&creds.session_id);
                saved_pending_claim.set(None);
                return;
            }
            if !sid.is_empty()
                && let Some(Ok(v)) = order_res.get()
            {
                let ord = WelcomeOrderView::from_vec(&v);
                if (ord.status == "provisioned" && !ord.secret_claimable)
                    || ord.status == "failed"
                    || ord.status == "refunded_eea_excluded"
                {
                    s3nomi_clear_pending_claim_session(&sid);
                    saved_pending_claim.set(None);
                }
            }
        });

        // Reset session-scoped client state if `session_id` changes across SPA navigation.
        Effect::new(move |_| {
            let sid = session_id();
            let changed = last_tracked_sid.with_value(|prev| prev != &sid);
            if changed {
                let had_prev = last_tracked_sid.with_value(|prev| !prev.is_empty());
                last_tracked_sid.set_value(sid);
                if had_prev {
                    if let Some((tid, _)) =
                        poll_timer.try_update_value(|slot| slot.take()).flatten()
                    {
                        s3nomi_clear_timeout(tid);
                    }
                    auto_poll_attempts.set(0);
                    auto_poll_elapsed_secs.set(0);
                    refetch_in_flight.set(false);
                    manual_refresh_pending.set(false);
                    claim_in_flight.set(false);
                    claim_error.set(None);
                    saved_confirmed.set(false);
                    claimed_creds.update(|opt| {
                        if let Some(mut c) = opt.take() {
                            c.secret_key.zeroize();
                        }
                    });
                }
            }
        });

        // Arm `beforeunload` + capture-phase link confirmation whenever a one-time secret key is
        // displayed in memory and the user has not yet checked the confirmation gate.
        Effect::new(move |_| {
            let sid = session_id();
            let has_active_secret =
                claimed_creds.with(|opt| opt.as_ref().is_some_and(|c| c.session_id == sid));
            let confirmed = saved_confirmed.get();
            s3nomi_set_unsaved_secret_guard(has_active_secret && !confirmed);
        });

        // Bounded exponential-backoff client polling (`order_res.refetch()`) up to `60s`.
        Effect::new(move |_| {
            let _cycle = poll_cycle_gen.get();
            let _completed = poll_completion_seq.get();
            let sid = session_id();
            let has_claimed =
                claimed_creds.with(|opt| opt.as_ref().is_some_and(|c| c.session_id == sid));
            if refetch_in_flight.get() {
                return;
            }

            if let Some((old_tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(old_tid);
            }
            if sid.is_empty() || has_claimed {
                return;
            }
            let Some(res) = order_res.get() else {
                return;
            };
            let (eff_status, retry_after) = match res {
                Ok(v) => {
                    let parsed = WelcomeOrderView::from_vec(&v);
                    (parsed.status, parsed.retry_after_secs)
                }
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(ra) = extract_retry_after_from_error_str(&msg) {
                        ("rate_limited".to_string(), ra)
                    } else {
                        ("temporarily_unavailable".to_string(), 5)
                    }
                }
            };

            let attempts = auto_poll_attempts.get_untracked().max(poll_from_query());
            let elapsed = auto_poll_elapsed_secs.get_untracked();
            if elapsed >= MAX_AUTO_POLL_ELAPSED_SECS {
                return;
            }
            let Some(delay_secs) =
                compute_poll_delay_secs(&eff_status, attempts, retry_after, false)
            else {
                return;
            };

            let delay_ms = (delay_secs.min(60) as u32).saturating_mul(1000);
            let cb = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
                let q_poll = poll_from_query();
                auto_poll_attempts.update(|n| *n = (*n).max(q_poll).saturating_add(1));
                auto_poll_elapsed_secs.update(|e| *e = (*e).saturating_add(delay_secs));
                refetch_in_flight.set(true);
                order_res.refetch();
            }) as Box<dyn FnMut()>);
            let tid = s3nomi_set_timeout(&cb, delay_ms);
            let _ = poll_timer.try_update_value(|slot| *slot = Some((tid, cb)));
        });
    }

    let trigger_manual_refresh = move || {
        #[cfg(feature = "hydrate")]
        {
            if let Some((tid, _)) = poll_timer.try_update_value(|slot| slot.take()).flatten() {
                s3nomi_clear_timeout(tid);
            }
            if auto_poll_attempts.get_untracked() >= PENDING_POLL_BACKOFF_SECS.len()
                || auto_poll_elapsed_secs.get_untracked() >= MAX_AUTO_POLL_ELAPSED_SECS
            {
                auto_poll_attempts.set(0);
                auto_poll_elapsed_secs.set(0);
            }
            poll_cycle_gen.update(|g| *g = g.wrapping_add(1));
            manual_refresh_pending.set(true);
            refetch_in_flight.set(true);
            order_res.refetch();
        }
        #[cfg(not(feature = "hydrate"))]
        {
            let _ = (
                &poll_cycle_gen,
                &auto_poll_attempts,
                &auto_poll_elapsed_secs,
                &manual_refresh_pending,
                &refetch_in_flight,
            );
        }
    };

    let is_refreshing =
        move || manual_refresh_pending.get() || (hydrated.get() && refetch_in_flight.get());

    view! {
        <NoIndexPageMeta
            title="Your S3nomi Account — S3nomi"
            description="Post-checkout S3nomi account provisioning and one-time credential claim."
        />
        <section class="wrap section narrow prose">
            <Suspense fallback=move || view! {
                <h1>"Preparing your S3nomi account…"</h1>
                <p class="lead">"Verifying your Stripe checkout session and provisioning your storage credentials…"</p>
            }>
                {move || {
                    let sid = session_id();
                    if let Some(creds) = claimed_creds.get().filter(|c| c.session_id == sid) {
                        return view! {
                            <WelcomeRevealedCredentials
                                creds=creds
                                saved_confirmed=saved_confirmed
                                hydrated=hydrated
                            />
                        }
                        .into_any();
                    }

                    let resolved_order = order_res.get().map(|r| match r {
                        Ok(v) => WelcomeOrderView::from_vec(&v),
                        Err(err) if !sid.is_empty() => {
                            let msg = err.to_string();
                            if let Some(ra) = extract_retry_after_from_error_str(&msg) {
                                WelcomeOrderView {
                                    status: "rate_limited".into(),
                                    retry_after_secs: ra,
                                    ..Default::default()
                                }
                            } else {
                                WelcomeOrderView {
                                    status: "temporarily_unavailable".into(),
                                    retry_after_secs: 5,
                                    ..Default::default()
                                }
                            }
                        }
                        Err(_) => WelcomeOrderView {
                            status: "missing".into(),
                            ..Default::default()
                        },
                    });

                    match resolved_order {
                        Some(order) if order.status == "provisioned" && order.order_type.eq_ignore_ascii_case("topup") => {
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let is_redacted_secretless_topup = order.tenant_id.is_empty()
                                && order.bucket.is_empty()
                                && order.monthly_quota_bytes <= 0
                                && order.yearly_quota_bytes <= 0;
                            if is_redacted_secretless_topup {
                                view! {
                                    <h1>{format!("Top-Up Credited (+{} GiB)", order.quota_gb)}</h1>
                                    <p class="lead">
                                        {format!("+{} GiB of storage quota has been credited to your S3nomi access key.", order.quota_gb)}
                                    </p>
                                    <div class="creds-card">
                                        <h2>"Top-Up Summary"</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>"AWS_ACCESS_KEY_ID"</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code>{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label="Copy AWS_ACCESS_KEY_ID"
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            <dt>"Added Top-Up"</dt>
                                            <dd>{format!("+{} GiB", order.quota_gb)}</dd>
                                        </dl>
                                        <p class="fine">
                                            "Your existing S3 Access Key ID and Secret Access Key remain active. Unused top-up capacity carries over month to month until exhausted or the end of your annual term."
                                        </p>
                                    </div>
                                    <p>
                                        <A href="/download" {..} class="btn btn-primary">"Open S3nomi App / Web Vault"</A>
                                        " "
                                        <A href="/pricing#manage-account" {..} class="btn btn-ghost">"Manage billing or rotate keys"</A>
                                        " "
                                        <A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A>
                                    </p>
                                }.into_any()
                            } else {
                                let bkt_copy = Zeroizing::new(order.bucket.clone());
                                let tid_copy = Zeroizing::new(order.tenant_id.clone());
                                view! {
                                    <h1>"Storage Quota Top-Up Confirmed"</h1>
                                    <p class="lead">
                                        {format!("+{0} GiB has been added to your S3nomi account.", order.quota_gb)}
                                    </p>
                                    <div class="creds-card">
                                        <h2>"Updated Quota Summary"</h2>
                                        <dl class="creds-grid">
                                            {(!order.access_key.is_empty()).then(|| view! {
                                                <dt>"AWS_ACCESS_KEY_ID"</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code>{order.access_key.clone()}</code>
                                                        <CopyButton
                                                            value=ak_copy
                                                            aria_label="Copy AWS_ACCESS_KEY_ID"
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.bucket.is_empty()).then(|| view! {
                                                <dt>"Default Bucket"</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code>{order.bucket.clone()}</code>
                                                        <CopyButton
                                                            value=bkt_copy
                                                            aria_label="Copy Default Bucket"
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            {(!order.tenant_id.is_empty()).then(|| view! {
                                                <dt>"Tenant ID"</dt>
                                                <dd>
                                                    <span class="cred-dd-row">
                                                        <code>{order.tenant_id.clone()}</code>
                                                        <CopyButton
                                                            value=tid_copy
                                                            aria_label="Copy Tenant ID"
                                                            hydrated=hydrated
                                                        />
                                                    </span>
                                                </dd>
                                            })}
                                            <dt>"Added Top-Up"</dt>
                                            <dd>{format!("+{} GiB", order.quota_gb)}</dd>
                                            {(order.monthly_quota_bytes > 0).then(|| view! {
                                                <dt>"Monthly Quota Cap"</dt>
                                                <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                            })}
                                            {(order.yearly_quota_bytes > 0).then(|| view! {
                                                <dt>"Annual Quota Cap"</dt>
                                                <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                            })}
                                        </dl>
                                        <p class="fine">
                                            "Your existing S3 Access Key ID and Secret Access Key remain active. Unused top-up capacity carries over month to month until exhausted or the end of your annual term."
                                        </p>
                                    </div>
                                    <p>
                                        <A href="/download" {..} class="btn btn-primary">"Open S3nomi App / Web Vault"</A>
                                        " "
                                        <A href="/pricing#manage-account" {..} class="btn btn-ghost">"Manage billing or rotate keys"</A>
                                        " "
                                        <A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A>
                                    </p>
                                }.into_any()
                            }
                        }
                        Some(order) if order.status == "provisioned" && (order.order_type.eq_ignore_ascii_case("renewal") || order.order_type.eq_ignore_ascii_case("renew")) => {
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let bkt_copy = Zeroizing::new(order.bucket.clone());
                            let tid_copy = Zeroizing::new(order.tenant_id.clone());
                            view! {
                                <h1>"Annual Subscription Renewal Confirmed"</h1>
                                <p class="lead">
                                    "Your S3nomi annual subscription has been renewed for a new 365-day term."
                                </p>
                                <div class="creds-card">
                                    <h2>"Renewed Account Summary"</h2>
                                    <dl class="creds-grid">
                                        {(!order.access_key.is_empty()).then(|| view! {
                                            <dt>"AWS_ACCESS_KEY_ID"</dt>
                                            <dd>
                                                <span class="cred-dd-row">
                                                    <code>{order.access_key.clone()}</code>
                                                    <CopyButton
                                                        value=ak_copy
                                                        aria_label="Copy AWS_ACCESS_KEY_ID"
                                                        hydrated=hydrated
                                                    />
                                                </span>
                                            </dd>
                                        })}
                                        {(!order.bucket.is_empty()).then(|| view! {
                                            <dt>"Default Bucket"</dt>
                                            <dd>
                                                <span class="cred-dd-row">
                                                    <code>{order.bucket.clone()}</code>
                                                    <CopyButton
                                                        value=bkt_copy
                                                        aria_label="Copy Default Bucket"
                                                        hydrated=hydrated
                                                    />
                                                </span>
                                            </dd>
                                        })}
                                        <dt>"Tenant ID"</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code>{order.tenant_id.clone()}</code>
                                                <CopyButton
                                                    value=tid_copy
                                                    aria_label="Copy Tenant ID"
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>"Monthly Quota Cap"</dt>
                                        <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                        <dt>"Annual Quota Cap"</dt>
                                        <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                    </dl>
                                    <p class="fine">
                                        "Your existing S3 Access Key ID and Secret Access Key remain active."
                                    </p>
                                </div>
                                <p>
                                    <A href="/download" {..} class="btn btn-primary">"Open S3nomi App / Web Vault"</A>
                                    " "
                                    <A href="/pricing#manage-account" {..} class="btn btn-ghost">"Manage billing or rotate keys"</A>
                                    " "
                                    <A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A>
                                </p>
                            }.into_any()
                        }
                        Some(order) if order.status == "provisioned" && order.secret_claimable => {
                            let app_ep = order.endpoint_url.clone();
                            let app_tid = order.tenant_id.clone();
                            let app_bkt = order.bucket.clone();
                            let app_ak = order.access_key.clone();
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let bkt_copy = Zeroizing::new(order.bucket.clone());
                            let ep_copy = Zeroizing::new(order.endpoint_url.clone());
                            let tid_copy = Zeroizing::new(order.tenant_id.clone());
                            let sid_for_submit = sid.clone();

                            let on_claim_submit = move |ev: leptos::ev::SubmitEvent| {
                                #[cfg(feature = "hydrate")]
                                {
                                    ev.prevent_default();
                                    if claim_in_flight.get_untracked() {
                                        return;
                                    }
                                    let auto_dl = want_auto_download_env.get_untracked();
                                    claim_in_flight.set(true);
                                    claim_error.set(None);
                                    let req_sid = sid_for_submit.clone();
                                    let cb_sid = req_sid.clone();
                                    let cb = wasm_bindgen::closure::Closure::wrap(Box::new(
                                        move |raw: String| {
                                            let zeroized_raw = Zeroizing::new(raw);
                                            claim_in_flight.set(false);
                                            match parse_wire_claim_response_zeroizing(
                                                &cb_sid,
                                                zeroized_raw.as_str(),
                                            ) {
                                                WireClaimOutcome::Claimed(creds_box) => {
                                                    let creds = *creds_box;
                                                    if auto_dl {
                                                        let env_buf =
                                                            build_credentials_env_file_zeroizing(
                                                                &creds.access_key,
                                                                creds.secret_key.as_str(),
                                                                &creds.endpoint_url,
                                                                &creds.bucket,
                                                                &creds.tenant_id,
                                                            );
                                                        let _ = s3nomi_download_env_blob(
                                                            "s3nomi-credentials.env",
                                                            env_buf.as_str(),
                                                        );
                                                    }
                                                    saved_confirmed.set(false);
                                                    s3nomi_clear_pending_claim_session(&creds.session_id);
                                                    saved_pending_claim.set(None);
                                                    claimed_creds.set(Some(creds));
                                                }
                                                WireClaimOutcome::AlreadyClaimedOrExpired => {
                                                    order_res.refetch();
                                                }
                                                WireClaimOutcome::RetryableError(msg) => {
                                                    claim_error.set(Some(msg));
                                                }
                                            }
                                        },
                                    )
                                        as Box<dyn FnMut(String)>);
                                    s3nomi_claim_secret_json(&req_sid, &cb);
                                    let _ = claim_cb_slot.try_update_value(|slot| *slot = Some(cb));
                                }
                                #[cfg(not(feature = "hydrate"))]
                                {
                                    let _ = (
                                        &ev,
                                        &sid_for_submit,
                                        &claim_in_flight,
                                        &want_auto_download_env,
                                        &claim_error,
                                    );
                                }
                            };

                            view! {
                                <h1>"Your S3nomi Account Is Ready"</h1>
                                <p class="lead">
                                    "Your S3 bucket and access key are active. To protect your credentials from browser prefetching and link scanners, your "
                                    <code>"AWS_SECRET_ACCESS_KEY"</code>
                                    " is held until you explicitly reveal it below."
                                </p>
                                <div class="creds-card">
                                    <h2>"S3 Account Metadata"</h2>
                                    <dl class="creds-grid">
                                        <dt>"AWS_ACCESS_KEY_ID"</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code>{order.access_key.clone()}</code>
                                                <CopyButton
                                                    value=ak_copy
                                                    aria_label="Copy AWS_ACCESS_KEY_ID"
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>"Default Bucket"</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code>{order.bucket.clone()}</code>
                                                <CopyButton
                                                    value=bkt_copy
                                                    aria_label="Copy Default Bucket"
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>"S3 Endpoint URL"</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code>{order.endpoint_url.clone()}</code>
                                                <CopyButton
                                                    value=ep_copy
                                                    aria_label="Copy S3 Endpoint URL"
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>"S3 Region"</dt>
                                        <dd><code>"us-east-1"</code></dd>
                                        <dt>"Tenant ID"</dt>
                                        <dd>
                                            <span class="cred-dd-row">
                                                <code>{order.tenant_id.clone()}</code>
                                                <CopyButton
                                                    value=tid_copy
                                                    aria_label="Copy Tenant ID"
                                                    hydrated=hydrated
                                                />
                                            </span>
                                        </dd>
                                        <dt>"Monthly Quota Cap"</dt>
                                        <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                        <dt>"Annual Quota Cap"</dt>
                                        <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                    </dl>
                                    <h3>"One-Time Secret Key Claim"</h3>
                                    {move || {
                                        claim_error.get().map(|err_msg| view! {
                                            <p class="alert" role="alert">{err_msg}</p>
                                        })
                                    }}
                                    <form
                                        class="checkout"
                                        method="post"
                                        action="/welcome/claim-secret"
                                        on:submit=on_claim_submit
                                    >
                                        <input type="hidden" name="session_id" value=sid.clone() />
                                        <div class="cta-row">
                                            <button
                                                class="btn btn-primary btn-lg"
                                                type="submit"
                                                name="format"
                                                value="html"
                                                disabled=move || claim_in_flight.get()
                                                on:click=move |_| want_auto_download_env.set(false)
                                            >
                                                {move || {
                                                    if claim_in_flight.get() {
                                                        "Revealing secret key…"
                                                    } else {
                                                        "Reveal One-Time Secret Key"
                                                    }
                                                }}
                                            </button>
                                            <button
                                                class="btn btn-ghost btn-lg"
                                                type="submit"
                                                name="format"
                                                value="env"
                                                disabled=move || claim_in_flight.get()
                                                on:click=move |_| want_auto_download_env.set(true)
                                            >
                                                "Download s3nomi-credentials.env"
                                            </button>
                                        </div>
                                        <p class="fine">
                                            "Clicking either button claims your "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                            " once and permanently erases it from our server. Have your password manager or "
                                            <code>".env"</code>" file ready before clicking—and save your "
                                            <code>"Tenant ID"</code>" alongside your Master Passphrase if using the S3nomi app."
                                        </p>
                                    </form>
                                </div>
                                <WelcomeAppQuickstart
                                    endpoint_url=app_ep
                                    tenant_id=app_tid
                                    bucket=app_bkt
                                    access_key=app_ak
                                    secret_claimable=true
                                    hydrated=hydrated
                                />
                                <p><A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A></p>
                            }.into_any()
                        }
                        Some(order) if order.status == "provisioned" => {
                            let wipe_reason = if order.secret_key_claimed {
                                "has already been claimed and permanently wiped from our server."
                            } else {
                                "was not claimed within the one-time security window and has been permanently wiped from our server."
                            };
                            let has_full_meta = !order.access_key.is_empty()
                                || !order.bucket.is_empty()
                                || !order.tenant_id.is_empty();
                            let app_ep = order.endpoint_url.clone();
                            let app_tid = order.tenant_id.clone();
                            let app_bkt = order.bucket.clone();
                            let app_ak = order.access_key.clone();
                            let ak_copy = Zeroizing::new(order.access_key.clone());
                            let bkt_copy = Zeroizing::new(order.bucket.clone());
                            let ep_copy = Zeroizing::new(order.endpoint_url.clone());
                            let tid_copy = Zeroizing::new(order.tenant_id.clone());
                            view! {
                                <h1>"Your S3nomi Account Is Active"</h1>
                                <p class="alert" role="alert">
                                    "For zero-knowledge security, your "<code>"AWS_SECRET_ACCESS_KEY"</code>
                                    " is revealed only once and "{wipe_reason}
                                </p>
                                <div class="creds-card">
                                    <h2>"S3 Account Metadata"</h2>
                                    {if has_full_meta {
                                        view! {
                                            <dl class="creds-grid">
                                                {(!order.access_key.is_empty()).then(|| view! {
                                                    <dt>"AWS_ACCESS_KEY_ID"</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code>{order.access_key.clone()}</code>
                                                            <CopyButton
                                                                value=ak_copy
                                                                aria_label="Copy AWS_ACCESS_KEY_ID"
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(!order.bucket.is_empty()).then(|| view! {
                                                    <dt>"Default Bucket"</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code>{order.bucket.clone()}</code>
                                                            <CopyButton
                                                                value=bkt_copy
                                                                aria_label="Copy Default Bucket"
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(!order.endpoint_url.is_empty()).then(|| view! {
                                                    <dt>"S3 Endpoint URL"</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code>{order.endpoint_url.clone()}</code>
                                                            <CopyButton
                                                                value=ep_copy
                                                                aria_label="Copy S3 Endpoint URL"
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                <dt>"S3 Region"</dt>
                                                <dd><code>"us-east-1"</code></dd>
                                                {(!order.tenant_id.is_empty()).then(|| view! {
                                                    <dt>"Tenant ID"</dt>
                                                    <dd>
                                                        <span class="cred-dd-row">
                                                            <code>{order.tenant_id.clone()}</code>
                                                            <CopyButton
                                                                value=tid_copy
                                                                aria_label="Copy Tenant ID"
                                                                hydrated=hydrated
                                                            />
                                                        </span>
                                                    </dd>
                                                })}
                                                {(order.monthly_quota_bytes > 0).then(|| view! {
                                                    <dt>"Monthly Quota Cap"</dt>
                                                    <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                                })}
                                                {(order.yearly_quota_bytes > 0).then(|| view! {
                                                    <dt>"Annual Quota Cap"</dt>
                                                    <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                                })}
                                            </dl>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <p class="fine">
                                                "Detailed onboarding metadata for this historical checkout session has been archived from the web server. Your S3 bucket and existing credentials remain active on the gateway."
                                            </p>
                                        }.into_any()
                                    }}
                                </div>
                                {has_full_meta.then(|| view! {
                                    <WelcomeAppQuickstart
                                        endpoint_url=app_ep
                                        tenant_id=app_tid
                                        bucket=app_bkt
                                        access_key=app_ak
                                        secret_claimable=false
                                        hydrated=hydrated
                                    />
                                })}
                                <p>
                                    {(!has_full_meta).then(|| view! {
                                        <A href="/download" {..} class="btn btn-primary">"Download S3nomi App / Web Vault"</A>
                                        " "
                                    })}
                                    <A href="/pricing#manage-account" {..} class="btn btn-ghost">"Manage billing or rotate keys"</A>
                                    " "
                                    <A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A>
                                </p>
                            }.into_any()
                        }
                        Some(order) if order.status == "awaiting_payment" => {
                            view! {
                                <h1>"Bank Payment Processing — Bookmark This Page"</h1>
                                <p class="alert" role="alert">
                                    "Stripe has recorded your checkout ("<code>{sid.clone()}</code>
                                    ") and is waiting for your bank transfer or debit settlement to clear. Because S3nomi is zero-knowledge and never emails your "
                                    <code>"AWS_SECRET_ACCESS_KEY"</code>
                                    ", please bookmark this exact page URL now and return once your payment settles to reveal your one-time secret key."
                                </p>
                                <div class="cta-row">
                                    <form
                                        class="inline-action-form"
                                        method="get"
                                        action="/welcome"
                                        on:submit=move |ev| {
                                            ev.prevent_default();
                                            trigger_manual_refresh();
                                        }
                                    >
                                        <input type="hidden" name="session_id" value=sid />
                                        <button
                                            class="btn btn-primary"
                                            type="submit"
                                            disabled=is_refreshing
                                            aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                        >
                                            {move || {
                                                if is_refreshing() {
                                                    "Checking payment status…"
                                                } else {
                                                    "Check payment status"
                                                }
                                            }}
                                        </button>
                                    </form>
                                    <A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "refunded_eea_excluded" => {
                            let legal = crate::legal::active_legal_config();
                            let mailto_btn = format!("mailto:{}", legal.contact_email);
                            let email_label = legal.contact_email;
                            view! {
                                <h1>"Order Automatically Refunded — EEA Purchases Excluded"</h1>
                                <div class="card" role="region" aria-label="EEA Purchase Automatically Refunded">
                                    <p class="alert" role="alert">
                                        "Purchases using a billing address or payment method issued in the 30 European Economic Area (EEA) countries (EU-27, Iceland, Liechtenstein, and Norway) are excluded at launch. No storage credentials were provisioned, any recurring subscription has been canceled, and any captured payment has been automatically refunded to your original payment method."
                                    </p>
                                    <p class="fine">
                                        "Refunds typically appear on your bank or card statement within 5–10 business days. Reference session ID: "
                                        <code>{sid}</code>
                                        ". Questions? Email "
                                        <a href=mailto_btn.clone()>{email_label}</a>"."
                                    </p>
                                    <div class="cta-row">
                                        <A href="/pricing" {..} class="btn btn-primary">"Return to Pricing"</A>
                                        <a class="btn btn-ghost" href=mailto_btn>"Contact Support"</a>
                                    </div>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "failed" => {
                            let legal = crate::legal::active_legal_config();
                            let mailto_alert = format!("mailto:{}", legal.contact_email);
                            let mailto_btn = mailto_alert.clone();
                            let email_label = legal.contact_email;
                            view! {
                                <h1>"Account Provisioning Could Not Complete"</h1>
                                <p class="alert" role="alert">
                                    "We were unable to apply this order automatically (for example, if a payment failed to settle or a top-up referenced an inactive access key). Please email "
                                    <a href=mailto_alert>{email_label}</a>
                                    " quoting session ID "
                                    <code>{sid}</code>
                                    " so we can resolve or refund your order promptly."
                                </p>
                                <p>
                                    <A href="/pricing" {..} class="btn btn-primary">"Return to Pricing"</A>
                                    " "
                                    <a class="btn btn-ghost" href=mailto_btn>"Contact Support"</a>
                                </p>
                            }.into_any()
                        }
                        Some(order) if order.status == "pending" => {
                            let legal = crate::legal::active_legal_config();
                            let support_mailto = format!("mailto:{}", legal.contact_email);
                            let support_email = legal.contact_email;
                            let sid_alert = sid.clone();
                            let sid_form = sid;
                            let timed_out = move || {
                                poll_from_query() >= NOJS_POLL_BACKOFF_SECS.len()
                                    || auto_poll_attempts.get() >= PENDING_POLL_BACKOFF_SECS.len()
                                    || auto_poll_elapsed_secs.get() >= MAX_AUTO_POLL_ELAPSED_SECS
                            };
                            view! {
                                <h1>"Provisioning your S3nomi account…"</h1>
                                <p class="lead">
                                    "Stripe has approved your purchase. We are generating your S3 credentials and bucket now—this page checks automatically with backoff for up to a minute."
                                </p>
                                {move || {
                                    if timed_out() {
                                        let m_href = support_mailto.clone();
                                        let m_lbl = support_email.clone();
                                        let s_code = sid_alert.clone();
                                        view! {
                                            <p class="alert" role="alert">
                                                "Provisioning is taking longer than expected (over 60 seconds elapsed), so automatic background polling has paused. Your Stripe checkout ("
                                                <code>{s_code.clone()}</code>
                                                ") is safely recorded—please bookmark this page URL and click "
                                                <strong>"Refresh credentials now"</strong>
                                                " below in a moment, or email "
                                                <a href=m_href>{m_lbl}</a>
                                                " quoting session ID "<code>{s_code}</code>
                                                " if this persists."
                                            </p>
                                        }.into_any()
                                    } else {
                                        let elapsed = auto_poll_elapsed_secs.get();
                                        let checks = auto_poll_attempts.get().max(poll_from_query());
                                        (checks > 0).then(|| view! {
                                            <p class="fine" role="status" aria-live="polite">
                                                {if elapsed > 0 {
                                                    format!("Still provisioning ({elapsed}s elapsed; automatic check {checks} of {})…", PENDING_POLL_BACKOFF_SECS.len())
                                                } else {
                                                    format!("Still provisioning (automatic check {checks} of {})…", NOJS_POLL_BACKOFF_SECS.len())
                                                }}
                                            </p>
                                        }).into_any()
                                    }
                                }}
                                <div class="cta-row">
                                    <form
                                        class="inline-action-form"
                                        method="get"
                                        action="/welcome"
                                        on:submit=move |ev| {
                                            ev.prevent_default();
                                            trigger_manual_refresh();
                                        }
                                    >
                                        <input type="hidden" name="session_id" value=sid_form />
                                        <button
                                            class="btn btn-primary"
                                            type="submit"
                                            disabled=is_refreshing
                                            aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                        >
                                            {move || {
                                                if is_refreshing() {
                                                    "Refreshing credentials…"
                                                } else {
                                                    "Refresh credentials now"
                                                }
                                            }}
                                        </button>
                                    </form>
                                </div>
                            }.into_any()
                        }
                        Some(order) if order.status == "rate_limited" || order.status == "temporarily_unavailable" => {
                            let legal = crate::legal::active_legal_config();
                            let support_mailto = format!("mailto:{}", legal.contact_email);
                            let support_email = legal.contact_email;
                            let sid_alert = sid.clone();
                            let sid_form = sid;
                            let retry_hint = order.retry_after_secs.max(5);
                            let is_rl = order.status == "rate_limited";
                            let timed_out = move || {
                                poll_from_query() >= NOJS_POLL_BACKOFF_SECS.len()
                                    || auto_poll_attempts.get() >= PENDING_POLL_BACKOFF_SECS.len()
                                    || auto_poll_elapsed_secs.get() >= MAX_AUTO_POLL_ELAPSED_SECS
                            };
                            view! {
                                <h1>"Verifying your S3nomi checkout…"</h1>
                                <p class="lead">
                                    {if is_rl {
                                        format!(
                                            "Checkout status checks are temporarily rate-limited; we will retry automatically in about {retry_hint} seconds. Please keep this page open."
                                        )
                                    } else {
                                        "We are temporarily waiting on checkout verification and will retry automatically with backoff. Please keep this page open.".to_string()
                                    }}
                                </p>
                                {move || {
                                    timed_out().then(|| {
                                        let m_href = support_mailto.clone();
                                        let m_lbl = support_email.clone();
                                        let s_code = sid_alert.clone();
                                        view! {
                                            <p class="alert" role="alert">
                                                "Verification is still waiting on a temporary upstream response (over 60 seconds elapsed), so automatic retries have paused. Please click "
                                                <strong>"Retry verification now"</strong>
                                                " below in a moment, or email "
                                                <a href=m_href>{m_lbl}</a>
                                                " quoting session ID "<code>{s_code}</code>
                                                " if this continues."
                                            </p>
                                        }
                                    })
                                }}
                                <div class="cta-row">
                                    <form
                                        class="inline-action-form"
                                        method="get"
                                        action="/welcome"
                                        on:submit=move |ev| {
                                            ev.prevent_default();
                                            trigger_manual_refresh();
                                        }
                                    >
                                        <input type="hidden" name="session_id" value=sid_form />
                                        <button
                                            class="btn btn-primary"
                                            type="submit"
                                            disabled=is_refreshing
                                            aria-busy=move || if is_refreshing() { "true" } else { "false" }
                                        >
                                            {move || {
                                                if is_refreshing() {
                                                    "Retrying verification…"
                                                } else {
                                                    "Retry verification now"
                                                }
                                            }}
                                        </button>
                                    </form>
                                </div>
                            }.into_any()
                        }
                        _ => {
                            let _ = &saved_pending_claim;
                            view! {
                                <h1>"Thank you"</h1>
                                <p class="lead">
                                    "After completing Stripe Checkout, you are redirected here with your "
                                    <code>"session_id"</code>" to reveal and copy your "<code>"AWS_ACCESS_KEY_ID"</code>
                                    " and "<code>"AWS_SECRET_ACCESS_KEY"</code>" directly on screen."
                                </p>
                                {move || {
                                    saved_pending_claim.get().map(|(_saved_sid, saved_url)| view! {
                                        <div class="card ticket-card" role="region" aria-label="Saved Claim Ticket">
                                            <h2>"Saved Claim Ticket Found"</h2>
                                            <p class="fine">
                                                "This browser session has a saved Claim Ticket waiting from your recent checkout:"
                                            </p>
                                            <div class="cta-row">
                                                <a class="btn btn-primary" href=saved_url>
                                                    "Resume your saved Claim Ticket"
                                                </a>
                                            </div>
                                        </div>
                                    })
                                }}
                                <p>
                                    "Need to subscribe or add a 10–100 GiB top-up to an existing "
                                    <code>"AWS_ACCESS_KEY_ID"</code>"? Visit the "<A href="/pricing#topup">"Pricing page"</A>"."
                                </p>
                                <p><A href="/" exact=true {..} class="btn btn-ghost">"Back to home"</A></p>
                            }.into_any()
                        }
                    }
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn NotFound() -> impl IntoView {
    #[cfg(feature = "ssr")]
    {
        if let Some(resp) = use_context::<leptos_axum::ResponseOptions>() {
            resp.set_status(axum::http::StatusCode::NOT_FOUND);
        }
    }
    view! {
        <NoIndexPageMeta
            title="Page not found — S3nomi"
            description="The requested page could not be found on S3nomi."
        />
        <section class="wrap section narrow prose">
            <h1>"Page not found"</h1>
            <p>"That page doesn't exist. Try the "<A href="/" exact=true>"home page"</A>"."</p>
        </section>
    }
}

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    render_ssr_for_test_with_release(
        uri,
        legal_cfg,
        crate::download::AppReleaseConfig::default(),
        site_url,
    )
    .await
}

/// Computes `leptos_axum::generate_route_list(App)` once per process inside a `OnceLock` (`ssr`).
///
/// `leptos_router::RouteList::generate` temporarily sets `leptos_server`'s process-global
/// `IS_SUPPRESSING_RESOURCE_LOAD: AtomicBool` to `true`, which replaces any `Resource::new`
/// created concurrently on another thread with `std::future::pending()`. Synchronizing route
/// table generation through `OnceLock::get_or_init` ensures `IS_SUPPRESSING_RESOURCE_LOAD` is
/// toggled only once before any SSR request renders `<Suspense>` resources.
#[cfg(feature = "ssr")]
pub fn cached_leptos_route_list() -> Vec<leptos_axum::AxumRouteListing> {
    static ROUTES: std::sync::OnceLock<Vec<leptos_axum::AxumRouteListing>> =
        std::sync::OnceLock::new();
    ROUTES
        .get_or_init(|| leptos_axum::generate_route_list(App))
        .clone()
}

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test_with_release(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    app_release_cfg: crate::download::AppReleaseConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    use http_body_util::BodyExt;

    let _ = cached_leptos_route_list();
    let options = LeptosOptions::builder()
        .output_name("s3nomi_site")
        .site_root("target/site")
        .build();
    let origin = crate::legal::SiteOrigin(crate::legal::sanitize_public_site_origin(site_url));
    let handler = leptos_axum::render_app_to_stream_in_order_with_context(
        move || {
            provide_context(legal_cfg.clone());
            provide_context(app_release_cfg.clone());
            provide_context(origin.clone());
        },
        move || shell(options.clone()),
    );
    let req = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("accept", "text/html")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = handler(req).await;
    let status = resp.status();
    let noscript_refresh = resp
        .headers()
        .get(INTERNAL_NOSCRIPT_REFRESH_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let mut html = String::from_utf8(bytes.to_vec()).unwrap();
    if let Some(refresh_val) = noscript_refresh {
        html = inject_noscript_refresh_into_head_html(&html, &refresh_val);
    }
    (status, html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_gib_and_welcome_order_view_roundtrip_and_defaults_are_deterministic() {
        assert_eq!(format_gib(0), "0.0 GiB (0 bytes)");
        assert_eq!(format_gib(-500), "0.0 GiB (-500 bytes)");
        assert_eq!(
            format_gib(107_374_182_400),
            "100.0 GiB (107374182400 bytes)"
        );
        assert_eq!(format_gib(9_019_431_321), "8.4 GiB (9019431321 bytes)");

        let empty = WelcomeOrderView::from_vec(&[]);
        assert_eq!(empty.status, "");
        assert!(!empty.secret_claimable);
        assert!(!empty.secret_key_claimed);
        assert_eq!(empty.quota_gb, 100);
        assert_eq!(empty.monthly_quota_bytes, 0);
        assert_eq!(empty.yearly_quota_bytes, 0);
        assert_eq!(empty.retry_after_secs, 0);

        #[cfg(feature = "ssr")]
        {
            let orig = WelcomeOrderView {
                status: "provisioned".into(),
                order_type: "subscription".into(),
                tenant_id: "cus_test_123".into(),
                bucket: "s3nomi-cus-test".into(),
                access_key: "AKIATEST1234567890AB".into(),
                secret_claimable: true,
                secret_key_claimed: false,
                endpoint_url: "https://s3.s3nomi.net".into(),
                quota_gb: 100,
                monthly_quota_bytes: 9_019_431_321,
                yearly_quota_bytes: 107_374_182_400,
                retry_after_secs: 23,
            };
            let encoded = orig.clone().into_vec();
            assert_eq!(encoded.len(), 12);
            assert_eq!(WelcomeOrderView::from_vec(&encoded), orig);
        }
    }

    #[test]
    fn welcome_backoff_shell_quoting_wire_claim_and_noscript_helpers_enforce_bounds_and_safety() {
        // 1. Client exponential backoff sums to exactly 60s across 7 steps and stops afterwards
        let client_total: u64 = (0..PENDING_POLL_BACKOFF_SECS.len())
            .map(|i| compute_poll_delay_secs("pending", i, 0, false).unwrap())
            .sum();
        assert_eq!(client_total, MAX_AUTO_POLL_ELAPSED_SECS);
        assert_eq!(
            compute_poll_delay_secs("pending", PENDING_POLL_BACKOFF_SECS.len(), 0, false),
            None
        );
        assert_eq!(compute_poll_delay_secs("provisioned", 0, 0, false), None);

        // 2. No-JS `<noscript>` backoff starts at 3s, respects `retry_after_secs`, and terminates at cap
        assert_eq!(compute_poll_delay_secs("pending", 0, 0, true), Some(3));
        assert_eq!(
            compute_poll_delay_secs("temporarily_unavailable", 0, 0, true),
            Some(5)
        );
        assert_eq!(
            compute_poll_delay_secs("rate_limited", 0, 27, false),
            Some(27)
        );
        assert_eq!(
            compute_poll_delay_secs("rate_limited", 0, 999, true),
            Some(60)
        );
        assert_eq!(
            build_noscript_refresh_content("cs_live_valid_1234567890", "pending", 0, 0).as_deref(),
            Some("3;url=/welcome?session_id=cs_live_valid_1234567890&poll=1")
        );
        assert_eq!(
            build_noscript_refresh_content(
                "cs_live_valid_1234567890",
                "pending",
                NOJS_POLL_BACKOFF_SECS.len(),
                0
            ),
            None
        );
        // Reject non-`cs_*` or injection strings in `build_noscript_refresh_content`
        assert_eq!(
            build_noscript_refresh_content("evt_not_a_session", "pending", 0, 0),
            None
        );
        assert_eq!(
            build_noscript_refresh_content("cs_bad\"onload=1", "pending", 0, 0),
            None
        );
        assert_eq!(parse_poll_attempt_param(None), 0);
        assert_eq!(parse_poll_attempt_param(Some("4")), 4);
        assert_eq!(parse_poll_attempt_param(Some("999")), 64);
        assert_eq!(parse_poll_attempt_param(Some("-1")), 0);

        // 3. `extract_retry_after_from_error_str` parses router-level 429 JSON error payloads
        assert_eq!(
            extract_retry_after_from_error_str(
                "error: {\"status\":\"rate_limited\",\"retry_after_secs\":19}"
            ),
            Some(19)
        );
        assert_eq!(
            extract_retry_after_from_error_str("503 Service Unavailable"),
            None
        );

        // 4. Shared POSIX single-quoting & `.env` / CLI builders quote all arguments including endpoint & bucket (`3.2.4`, `3.6`)
        let cli = build_aws_cli_quickstart_zeroizing(
            "AKIATEST1234567890AB",
            "SEC$KEY`id`!'\"\\\n0123",
            "https://s3.s3nomi.net",
            "bkt$1'test",
        );
        assert!(cli.contains("export AWS_SECRET_ACCESS_KEY='SEC$KEY`id`!'\\''\"\\0123'\n"));
        assert!(cli.contains("export S3NOMI_BUCKET='bkt$1'\\''test'\n"));
        assert!(cli.contains("sn-<16-char-base32>"));
        assert!(cli.contains("s3nomi-cli"));
        assert!(cli.contains("filename_encryption = standard"));
        assert!(cli.contains("--require-opaque-keys"));
        assert!(cli.contains("age-keygen -pq"));
        assert!(cli.contains("age1pq1..."));
        assert!(cli.contains("age -r age1pq1... -o backup.tar.enc backup.tar"));
        assert!(cli.contains(">= 20 random words"));
        assert!(cli.contains(">= 256-bit"));
        assert!(!cli.contains("age -pq"));
        assert!(
            !cli.lines()
                .any(|l| l.trim() == "age -p -o backup.tar.enc backup.tar"),
            "primary executable encryption command must use `age -r age1pq1...`, not uncommented `age -p`"
        );
        assert!(!cli.contains("s3nomi-cus-"));
        assert!(cli.contains(
            "aws --endpoint-url 'https://s3.s3nomi.net' s3 cp backup.tar.enc 's3://bkt$1'\\''test/backup.tar.enc'"
        ));
        let env_file = build_credentials_env_file_zeroizing(
            "AKIATEST1234567890AB",
            "SEC$KEY'1",
            "https://s3.s3nomi.net",
            "sn-a7k9m2p4q8r3t5v2",
            "cus_TenantSalt42",
        );
        assert!(env_file.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(env_file.contains("sn-<16-char-base32>"));
        assert!(env_file.contains("s3nomi-cli"));
        assert!(env_file.contains("filename_encryption = standard"));
        assert!(env_file.contains("--require-opaque-keys"));
        assert!(env_file.contains("export AWS_SECRET_ACCESS_KEY='SEC$KEY'\\''1'\n"));
        assert!(env_file.contains("export S3NOMI_BUCKET='sn-a7k9m2p4q8r3t5v2'\n"));
        assert!(!env_file.contains("s3nomi-cus-"));
        assert!(env_file.contains("export S3NOMI_TENANT_ID='cus_TenantSalt42'\n"));

        // 5. Wire claim parser covers 200 claimed, 410 gone, 409 conflict, 429 retry-after, and network failure
        let ok_wire = [
            "200",
            "claimed",
            "0",
            "subscription",
            "cus_Wire9",
            "s3nomi-wire9",
            "AKIAWIRE901234567890",
            "WIRE_SECRET_KEY_VALUE_0123456789ABCDEF01",
            "https://s3.s3nomi.net",
            "100",
            "9019431321",
            "107374182400",
        ]
        .join("\x1f");
        match parse_wire_claim_response_zeroizing("cs_wire_9", &ok_wire) {
            WireClaimOutcome::Claimed(c) => {
                assert_eq!(c.session_id, "cs_wire_9");
                assert_eq!(c.tenant_id, "cus_Wire9");
                assert_eq!(
                    c.secret_key.as_str(),
                    "WIRE_SECRET_KEY_VALUE_0123456789ABCDEF01"
                );
                assert_eq!(c.monthly_quota_bytes, 9_019_431_321);
            }
            other => panic!("expected Claimed, got {other:?}"),
        }
        assert_eq!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "410\x1falready_claimed\x1f0"),
            WireClaimOutcome::AlreadyClaimedOrExpired
        );
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "429\x1frate_limited\x1f14"),
            WireClaimOutcome::RetryableError(ref m) if m.contains("14 seconds") && m.contains("not burned")
        ));
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "503\x1fservice_unavailable\x1f0"),
            WireClaimOutcome::RetryableError(ref m) if m.contains("NOT burned")
        ));
        assert!(matches!(
            parse_wire_claim_response_zeroizing("cs_wire_9", "0\x1fnetwork_error\x1f0"),
            WireClaimOutcome::RetryableError(_)
        ));

        #[cfg(feature = "ssr")]
        {
            let sample_head = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"/><!--HEAD--><title>T</title></head><body>ok</body></html>";
            let injected = inject_noscript_refresh_into_head_html(
                sample_head,
                "3;url=/welcome?session_id=cs_test_1234&poll=1",
            );
            let ns_pos = injected
                .find("<noscript><meta http-equiv=\"refresh\"")
                .unwrap();
            let marker_pos = injected.find("<!--HEAD-->").unwrap();
            assert!(
                ns_pos < marker_pos,
                "<noscript> refresh must be placed before <!--HEAD--> so leptos_meta cursor alignment is preserved"
            );
            assert!(
                injected.contains("content=\"3;url=/welcome?session_id=cs_test_1234&amp;poll=1\"")
            );
            // Malicious characters are rejected without mutating `<head>`
            assert_eq!(
                inject_noscript_refresh_into_head_html(sample_head, "3;url=\"<script>"),
                sample_head
            );
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn home_pricing_mission_faq_and_not_found_ssr_render_expected_html_forms_and_metadata() {
        let legal = crate::legal::LegalConfig::default();

        // 1. Home (`/`)
        let (home_status, home_html) =
            render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(home_status, axum::http::StatusCode::OK);
        assert!(home_html.contains(
            "<title>S3nomi — private S3 storage that funds verifiable infrastructure</title>"
        ));
        assert_eq!(home_html.matches("name=\"description\"").count(), 1);
        assert!(home_html.contains("rel=\"canonical\""));
        assert!(home_html.contains("href=\"https://s3nomi.net/\""));
        assert!(home_html.contains("property=\"og:url\" content=\"https://s3nomi.net/\""));
        assert!(home_html.contains("action=\"/checkout\""));
        assert!(home_html.contains("export AWS_ACCESS_KEY_ID="));
        assert!(home_html.contains("export AWS_SECRET_ACCESS_KEY="));
        assert!(
            home_html.contains("export AWS_ENDPOINT_URL=&#39;https://s3.s3nomi.net&#39;")
                || home_html.contains("export AWS_ENDPOINT_URL='https://s3.s3nomi.net'")
        );
        assert!(
            home_html.contains("export AWS_DEFAULT_REGION=&#39;us-east-1&#39;")
                || home_html.contains("export AWS_DEFAULT_REGION='us-east-1'")
        );
        assert!(home_html.contains("export S3NOMI_BUCKET="));
        assert_eq!(
            home_html.matches("aws --endpoint-url ").count(),
            3,
            "all 3 AWS CLI invocations in HOME_CLI_SNIPPET must pass explicit --endpoint-url for AWS CLI < 2.13 compatibility"
        );
        assert!(home_html.contains("  --versioning-configuration Status=Enabled"));
        assert!(!home_html.contains("YOUR-ENDPOINT"));
        assert!(!home_html.contains("my-bucket"));
        assert!(!home_html.contains("s3nomi-cus-"));
        assert!(home_html.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(
            home_html.contains("sn-&lt;16-char-base32&gt;")
                || home_html.contains("sn-<16-char-base32>")
        );
        assert!(home_html.contains("https://s3.s3nomi.net/{bucket}"));
        assert!(home_html.contains("{bucket}.s3.s3nomi.net"));
        assert!(home_html.contains("s3nomi-cli"));
        assert!(home_html.contains("open-share"));
        assert!(home_html.contains("audit-web"));
        assert!(home_html.contains("SIV"));
        assert!(home_html.contains("rclone crypt"));
        assert!(home_html.contains("filename_encryption = standard"));
        assert!(home_html.contains("--require-opaque-keys"));
        assert!(home_html.contains("force_path_style"));
        assert!(home_html.contains("href=\"/download\""));
        assert!(home_html.contains("https://app.s3nomi.net"));
        assert!(home_html.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(home_html.contains("id=\"main\""));
        assert!(home_html.contains("id=\"how\""));
        assert!(home_html.contains("MIT OR Apache-2.0"));
        assert!(!home_html.contains("Code Vault"));
        assert!(!home_html.contains("DRM"));
        assert!(!home_html.contains("2,000"));

        // 2. Pricing (`/pricing`, `?error=1&ref=...`, malicious `ref` filtering, and `?topup_error=invalid_key`)
        let (pr_status, pr_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(pr_status, axum::http::StatusCode::OK);
        assert!(pr_html.contains("<title>Pricing — S3nomi</title>"));
        assert_eq!(pr_html.matches("name=\"description\"").count(), 1);
        assert!(pr_html.contains("href=\"https://s3nomi.net/pricing\""));
        assert!(pr_html.contains("action=\"/checkout\""));
        assert!(pr_html.contains("action=\"/checkout/topup\""));
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("MIT OR Apache-2.0"));
        assert!(pr_html.contains("path-style &amp; virtual-hosted"));
        assert!(!pr_html.contains("s3nomi-cus-"));
        assert!(!pr_html.contains("Code Vault"));
        assert!(!pr_html.contains("DRM"));
        assert!(!pr_html.contains("2,000"));

        let (_, pr_err_html) = render_ssr_for_test(
            "/pricing?error=1&ref=a1b2c3d4",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(pr_err_html.contains("role=\"alert\""));
        assert!(pr_err_html.contains("<code>a1b2c3d4</code>"));
        assert!(pr_err_html.contains("mailto:info@s3nomi.net"));
        // Query parameters must never pollute canonical or OpenGraph URLs
        assert!(pr_err_html.contains("property=\"og:url\" content=\"https://s3nomi.net/pricing\""));

        let (_, pr_xss_ref_html) = render_ssr_for_test(
            "/pricing?error=1&ref=%3Cscript%3Ealert(1)%3C/script%3E",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!pr_xss_ref_html.contains("alert(1)"));
        assert!(!pr_xss_ref_html.contains("quote reference"));

        let (_, pr_topup_err_html) = render_ssr_for_test(
            "/pricing?topup_error=invalid_key",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(pr_topup_err_html.contains("valid, active S3 Access Key ID"));

        // 3. Mission (`/mission`) and FAQ (`/faq`)
        let (mission_status, mission_html) =
            render_ssr_for_test("/mission", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(mission_status, axum::http::StatusCode::OK);
        assert!(mission_html.contains("<title>Mission — S3nomi</title>"));
        assert!(mission_html.contains("href=\"https://s3nomi.net/mission\""));
        assert!(mission_html.contains("bigger_picture"));
        assert!(mission_html.contains("13,772"));
        assert!(mission_html.contains("413 headline theorems"));
        assert!(mission_html.contains("propext"));
        assert!(mission_html.contains("Classical.choice"));
        assert!(mission_html.contains("Quot.sound"));
        assert!(mission_html.contains("pureMultikernelOSLTS"));
        assert!(mission_html.contains("multikernelLTS"));
        assert!(mission_html.contains("closeGroupReplicaSystem"));
        assert!(mission_html.contains("CarrelVerifiedCache"));
        assert!(mission_html.contains("0x9400_0000"));
        assert!(mission_html.contains("PaidList"));
        assert!(mission_html.contains("pointerPaidStateId"));
        assert!(mission_html.contains("SysMLHamrCodegen"));
        assert!(mission_html.contains("1.37"));
        assert!(mission_html.contains("1.48"));
        assert!(mission_html.contains("2.20"));
        assert!(mission_html.contains("2.63"));
        assert!(mission_html.contains("2.73"));
        assert!(mission_html.contains("2.74"));
        assert!(mission_html.contains("CarrelPaymentProofWitness"));
        assert!(mission_html.contains("STORER_PK_BUF"));
        assert!(mission_html.contains("STORER_PEER_ID"));
        assert!(!mission_html.contains("kcWord"));
        assert!(mission_html.contains("Layers 4–6"));
        assert!(mission_html.contains("0 lines of production Rust/C node code"));
        assert!(mission_html.matches("Qualification:").count() >= 2);
        assert!(!mission_html.contains("8,563"));
        assert!(!mission_html.contains("215 headline"));
        assert!(!mission_html.contains("11-step"));
        assert!(!mission_html.contains("only Layers 1 and 2 exist today"));
        assert!(!mission_html.contains("2.46–2.49"));
        assert!(!mission_html.contains("consumed-payment anti-replay ring"));
        assert!(!mission_html.contains("5 MiB to 512 KiB"));
        assert!(mission_html.contains("MIT OR Apache-2.0"));
        assert!(mission_html.contains("Growing the Autonomi network &amp; open-source stack"));
        assert!(!mission_html.contains("Code Vault"));
        assert!(!mission_html.contains("DRM"));
        assert!(!mission_html.contains("2,000"));

        let (faq_status, faq_html) =
            render_ssr_for_test("/faq", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(faq_status, axum::http::StatusCode::OK);
        assert!(faq_html.contains("<title>FAQ — S3nomi</title>"));
        assert!(faq_html.contains("href=\"https://s3nomi.net/faq\""));
        assert!(faq_html.contains("Frequently asked questions"));
        assert!(faq_html.contains("up to 240s default wait"));
        assert!(faq_html.contains("clones its DataMap at only the 32 KiB metadata floor"));
        assert!(faq_html.contains("MIT OR Apache-2.0"));
        assert!(!faq_html.contains("s3nomi-cus-"));
        assert!(faq_html.contains("https://s3.s3nomi.net/{bucket}"));
        assert!(faq_html.contains("{bucket}.s3.s3nomi.net"));
        assert!(
            faq_html.contains("sn-&lt;16-char-base32&gt;")
                || faq_html.contains("sn-<16-char-base32>")
        );
        assert!(faq_html.contains("s3nomi-cli"));
        assert!(faq_html.contains("open-share"));
        assert!(faq_html.contains("audit-web"));
        assert!(faq_html.contains("SIV"));
        assert!(faq_html.contains("rclone crypt"));
        assert!(faq_html.contains("filename_encryption = standard"));
        assert!(faq_html.contains("--require-opaque-keys"));
        assert!(!faq_html.contains("Code Vault"));
        assert!(!faq_html.contains("DRM"));
        assert!(!faq_html.contains("2,000"));

        // 6.5 negative & positive assertions across `/`, `/pricing`, `/mission`, and `/faq`
        for (route, html) in [
            ("/", &home_html),
            ("/pricing", &pr_html),
            ("/mission", &mission_html),
            ("/faq", &faq_html),
        ] {
            assert!(!html.contains("$89"), "{route} must not mention $89");
            assert!(!html.contains("$7.42"), "{route} must not mention $7.42");
            assert!(
                !html.contains("14-keyspace"),
                "{route} must not mention 14-keyspace"
            );
            assert!(
                !html.contains("425 unit tests"),
                "{route} must not mention 425 unit tests"
            );
            assert!(
                !html.contains("146 file types"),
                "{route} must not mention 146 file types"
            );
            assert!(
                !html.contains("146 plaintext"),
                "{route} must not mention 146 plaintext"
            );
            assert!(
                !html.contains("146-format"),
                "{route} must not mention 146-format"
            );
            assert!(
                !html.contains("K7M4P-9R2WT"),
                "{route} must not contain stale K7M4P-9R2WT"
            );
            assert!(
                !html.contains("10-character"),
                "{route} must not contain stale 10-character"
            );
        }

        // Home (`/`) 6.5 positive assertions
        assert!(home_html.contains("$100/year"));
        assert!(home_html.contains("~$8.33/month, billed annually — zero automatic overage fees."));
        assert!(home_html.contains("64 KiB"));
        assert!(home_html.contains("Q32.32"));
        assert!(home_html.contains("150+"));
        assert!(home_html.contains("151"));
        assert!(home_html.contains("/run/s3nomi-fastspool"));
        assert!(home_html.contains("15m–6h"));
        assert!(home_html.contains("em2:"));
        assert!(home_html.contains("3-way keyless onboarding"));
        assert!(home_html.contains("SLOT4-SAS4-PIN4"));
        assert!(home_html.contains("K7M4-9R2W-T8X3"));
        assert!(home_html.contains("X-Wing"));
        assert!(home_html.contains("3 local vault postures"));
        assert!(home_html.contains("OS Keychain"));
        assert!(home_html.contains("&lt; 1.2 MiB") || home_html.contains("< 1.2 MiB"));
        assert!(home_html.contains("QUIC"));
        assert!(home_html.contains("WebRTC Direct"));
        assert!(
            home_html.contains("/s/&lt;share_id&gt;#&lt;capsule_key&gt;")
                || home_html.contains("/s/<share_id>#<capsule_key>")
        );
        assert!(home_html.contains(".s3nomi-manifest.v3"));
        assert!(home_html.contains("S3G\\x01"));
        assert!(home_html.contains("Grandparent Preset"));
        assert!(home_html.contains("Ed25519"));
        assert!(home_html.contains("ML-DSA-65"));
        // 6.12 Home positive assertions
        assert!(home_html.contains("X25519 + ML-KEM-768"));
        assert!(home_html.contains("FIPS 203"));
        assert!(home_html.contains("FIPS 204"));
        assert!(home_html.contains("100% offline"));
        assert!(home_html.contains("age-keygen -pq"));
        assert!(home_html.contains("age1pq1..."));
        assert!(home_html.contains("age -r age1pq1... -o backup.tar.enc backup.tar"));
        assert!(home_html.contains("20 random words"));
        assert!(home_html.contains("256-bit"));
        assert!(!home_html.contains("pairing, ("));
        assert!(!home_html.contains("age -pq"));
        assert!(
            !HOME_CLI_SNIPPET
                .lines()
                .any(|l| l.trim() == "age -p -o backup.tar.enc backup.tar")
        );

        // Pricing (`/pricing`) 6.5 positive assertions
        assert!(pr_html.contains("$100/year"));
        assert!(pr_html.contains("~$8.33/month, billed annually — zero automatic overage fees."));
        assert!(pr_html.contains("/run/s3nomi-fastspool"));
        assert!(pr_html.contains("em2:"));
        assert!(pr_html.contains("3-way keyless onboarding"));
        assert!(pr_html.contains("3 local vault postures"));
        assert!(pr_html.contains("OS Keychain"));
        assert!(pr_html.contains("Ed25519"));
        assert!(pr_html.contains("ML-DSA-65"));
        assert!(pr_html.contains("S3G\\x01"));
        assert!(pr_html.contains(".s3nomi-manifest.v3"));
        assert!(pr_html.contains("150+"));
        assert!(pr_html.contains("151"));

        // Mission (`/mission`) 6.5 positive assertions
        assert!(mission_html.contains("16-keyspace Fjall LSM-tree"));
        assert!(mission_html.contains("1,100+"));
        assert!(mission_html.contains("/run/s3nomi-fastspool"));
        assert!(mission_html.contains("15m–6h"));
        assert!(mission_html.contains("64 KiB"));
        assert!(mission_html.contains("Q32.32"));
        assert!(mission_html.contains("150+"));
        assert!(mission_html.contains("151"));
        assert!(mission_html.contains("age1pq1"));
        assert!(mission_html.contains("em2:"));
        assert!(mission_html.contains("pr1:"));
        assert!(mission_html.contains("3-way keyless onboarding"));
        assert!(mission_html.contains("SLOT4-SAS4-PIN4"));
        assert!(mission_html.contains("K7M4-9R2W-T8X3"));
        assert!(mission_html.contains("3 local vault postures"));
        assert!(mission_html.contains("OS Keychain"));
        assert!(mission_html.contains("QUIC"));
        assert!(mission_html.contains("WebRTC Direct"));
        assert!(mission_html.contains(".s3nomi-manifest.v3"));
        assert!(mission_html.contains("S3G\\x01"));
        assert!(mission_html.contains("Grandparent Preset"));
        assert!(mission_html.contains("Ed25519"));
        assert!(mission_html.contains("ML-DSA-65"));
        // 6.12 Mission positive assertions
        assert!(mission_html.contains("X25519 + ML-KEM-768"));
        assert!(mission_html.contains("FIPS 203"));
        assert!(mission_html.contains("FIPS 204"));
        assert!(mission_html.contains("100% offline"));
        assert!(mission_html.contains("age-keygen -pq"));
        assert!(mission_html.contains("20 random Diceware/EFF words"));
        assert!(mission_html.contains("256 bits of entropy"));
        assert!(mission_html.contains("WebPKI"));
        assert!(mission_html.contains("X.509"));
        assert!(mission_html.contains("X25519MLKEM768"));
        assert!(mission_html.contains("Arbitrum"));
        assert!(mission_html.contains("secp256k1"));
        assert!(mission_html.contains("BYO-CSE"));
        assert!(mission_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!mission_html.contains("age -pq"));

        // FAQ (`/faq`) 6.5 positive assertions
        assert!(faq_html.contains("$100/year"));
        assert!(faq_html.contains("/run/s3nomi-fastspool"));
        assert!(faq_html.contains("15m–6h"));
        assert!(faq_html.contains("64 KiB"));
        assert!(faq_html.contains("Q32.32"));
        assert!(faq_html.contains("150+"));
        assert!(faq_html.contains("151"));
        assert!(faq_html.contains("age1pq1"));
        assert!(faq_html.contains("em2:"));
        assert!(faq_html.contains("pr1:"));
        assert!(faq_html.contains("3-way keyless onboarding"));
        assert!(faq_html.contains("SLOT4-SAS4-PIN4"));
        assert!(faq_html.contains("K7M4-9R2W-T8X3"));
        assert!(faq_html.contains("3 local vault postures"));
        assert!(faq_html.contains("OS Keychain"));
        assert!(faq_html.contains("S3G\\x01"));
        assert!(faq_html.contains("Grandparent Preset"));
        assert!(faq_html.contains("Fridge Safety Card"));
        assert!(faq_html.contains(".s3nomi-manifest.v3"));
        assert!(
            faq_html.contains("/s/&lt;share_id&gt;#&lt;capsule_key&gt;")
                || faq_html.contains("/s/<share_id>#<capsule_key>")
        );
        // 6.12 FAQ positive assertions
        assert!(faq_html.contains("X25519 + ML-KEM-768"));
        assert!(faq_html.contains("FIPS 203"));
        assert!(faq_html.contains("ML-DSA-65"));
        assert!(faq_html.contains("FIPS 204"));
        assert!(faq_html.contains("100% offline"));
        assert!(faq_html.contains("age-keygen -pq"));
        assert!(faq_html.contains("20 random Diceware/EFF words"));
        assert!(faq_html.contains("256 bits of entropy"));
        assert!(faq_html.contains("WebPKI"));
        assert!(faq_html.contains("X.509"));
        assert!(faq_html.contains("X25519MLKEM768"));
        assert!(faq_html.contains("Arbitrum"));
        assert!(faq_html.contains("secp256k1"));
        assert!(faq_html.contains("BYO-CSE"));
        assert!(faq_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!faq_html.contains("age -pq"));

        // 4. Custom `S3NOMI_WEB_APP_URL` (`https://vault.s3nomi.net`) propagates into `/mission` and `/faq`
        //    Web-Vault `audit-web` notices without leaking hardcoded `https://app.s3nomi.net` (`6.12`).
        let custom_rel = crate::download::AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            ..Default::default()
        };
        for custom_path in ["/mission", "/faq"] {
            let (cst_status, cst_html) = render_ssr_for_test_with_release(
                custom_path,
                legal.clone(),
                custom_rel.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert_eq!(cst_status, axum::http::StatusCode::OK);
            assert!(
                cst_html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"),
                "{custom_path} must render custom S3NOMI_WEB_APP_URL in audit-web notice"
            );
            assert!(
                !cst_html.contains("https://app.s3nomi.net"),
                "{custom_path} must not leak hardcoded https://app.s3nomi.net under custom S3NOMI_WEB_APP_URL"
            );
        }

        // 5. Fallback `NotFound` (`404`) sets HTTP 404 + `noindex, nofollow` and omits canonical/og:url
        let (nf_status, nf_html) =
            render_ssr_for_test("/nonexistent-route-check", legal, "https://s3nomi.net").await;
        assert_eq!(nf_status, axum::http::StatusCode::NOT_FOUND);
        assert!(nf_html.contains("<title>Page not found — S3nomi</title>"));
        assert!(nf_html.contains("Page not found"));
        assert!(nf_html.contains("name=\"robots\" content=\"noindex, nofollow\""));
        assert!(!nf_html.contains("rel=\"canonical\""));
        assert!(!nf_html.contains("property=\"og:url\""));
    }

    #[test]
    fn wire_rotate_parser_handles_success_and_all_error_modes_zeroizing_secrets() {
        let ok_raw = [
            "200",
            "rotated",
            "0",
            "cus_RotWire42",
            "s3nomi-cus-rotwire",
            "AKIAOLD0000000000001",
            "AKIANEW9999999999999",
            "ROTATED_WIRE_SECRET_0123456789ABCDEF0123",
            "https://s3.s3nomi.net",
            "9019431321",
            "107374182400",
        ]
        .join("\x1f");
        match parse_wire_rotate_response_zeroizing(&ok_raw) {
            WireRotateOutcome::Rotated(c) => {
                assert_eq!(c.tenant_id, "cus_RotWire42");
                assert_eq!(c.old_access_key, "AKIAOLD0000000000001");
                assert_eq!(c.access_key, "AKIANEW9999999999999");
                assert_eq!(
                    c.secret_key.as_str(),
                    "ROTATED_WIRE_SECRET_0123456789ABCDEF0123"
                );
            }
            other => panic!("expected Rotated, got {other:?}"),
        }
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("400\x1fconfirm_required\x1f0"),
            WireRotateOutcome::ActionError(ref m) if m.contains("confirmation box")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("401\x1finvalid_credentials\x1f0"),
            WireRotateOutcome::ActionError(ref m) if m.contains("NOT revoked")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("403\x1finactive_account\x1f0"),
            WireRotateOutcome::ActionError(ref m) if m.contains("inactive or expired")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("429\x1frate_limited\x1f22"),
            WireRotateOutcome::ActionError(ref m) if m.contains("22 seconds") && m.contains("NOT revoked")
        ));
        assert!(matches!(
            parse_wire_rotate_response_zeroizing("503\x1fservice_unavailable\x1f0"),
            WireRotateOutcome::ActionError(ref m) if m.contains("temporarily unavailable") && m.contains("NOT revoked")
        ));
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_faq_3_3_render_billing_portal_key_rotation_portal_login_url_and_error_banners()
     {
        let legal = crate::legal::LegalConfig::default();
        let rel_with_portal = crate::download::AppReleaseConfig {
            stripe_portal_login_url: Some(
                "https://billing.stripe.com/p/login/live_s3nomi_portal".into(),
            ),
            ..Default::default()
        };

        // 1. Default `/pricing` with `STRIPE_PORTAL_LOGIN_URL` renders `#manage-account`, `#manage-billing`,
        //    `#rotate-keys`, `POST /billing-portal`, `POST /account/rotate-key` (`html` & `env`),
        //    `Sign in by billing email`, and ZERO `role="alert"` banners!
        let (status, pr_html) = render_ssr_for_test_with_release(
            "/pricing",
            legal.clone(),
            rel_with_portal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("id=\"manage-account\""));
        assert!(pr_html.contains("id=\"manage-billing\""));
        assert!(pr_html.contains("id=\"rotate-keys\""));
        assert!(pr_html.contains("action=\"/billing-portal\""));
        assert!(pr_html.contains("action=\"/account/rotate-key\""));
        assert!(pr_html.contains("name=\"confirm_rotate\""));
        assert!(pr_html.contains("name=\"format\" value=\"html\""));
        assert!(pr_html.contains("name=\"format\" value=\"env\""));
        assert!(pr_html.contains(
            "name=\"s3nomi-portal-login-url\" content=\"https://billing.stripe.com/p/login/live_s3nomi_portal\""
        ));
        assert!(pr_html.contains("href=\"https://billing.stripe.com/p/login/live_s3nomi_portal\""));
        assert!(pr_html.contains("Sign in by billing email"));

        // 2. Error query states on `/pricing` render clear, non-destructive `role="alert"` guidance
        for (uri, expected_snippet) in [
            (
                "/pricing?billing_error=invalid_credentials",
                "Both your active",
            ),
            (
                "/pricing?billing_error=inactive_account",
                "Stripe Billing Portal email link",
            ),
            (
                "/pricing?billing_error=no_stripe_customer",
                "No hosted Stripe customer record",
            ),
            (
                "/pricing?billing_error=unavailable&ref=deadbeef",
                "<code>deadbeef</code>",
            ),
            (
                "/pricing?rotate_error=confirm_required",
                "revocation confirmation box",
            ),
            ("/pricing?rotate_error=invalid_credentials", "NOT revoked"),
            (
                "/pricing?rotate_error=inactive_account",
                "inactive or expired",
            ),
            (
                "/pricing?rotate_error=rate_limited",
                "300-second per-account cooldown",
            ),
            (
                "/pricing?billing_error=rate_limited",
                "Too many Billing Portal attempts",
            ),
            (
                "/pricing?rotate_error=unavailable&ref=cafe1234",
                "<code>cafe1234</code>",
            ),
        ] {
            let (_, err_html) = render_ssr_for_test_with_release(
                uri,
                legal.clone(),
                rel_with_portal.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert!(err_html.contains("role=\"alert\""), "uri={uri}");
            assert!(
                err_html.contains(expected_snippet),
                "uri={uri} missing snippet {expected_snippet:?}"
            );
        }

        // 3. `/faq` renders step-by-step `#manage-billing` and `#rotate-keys` sections linking to `/pricing`
        let (_, faq_html) =
            render_ssr_for_test_with_release("/faq", legal, rel_with_portal, "https://s3nomi.net")
                .await;
        assert!(faq_html.contains("id=\"manage-billing\""));
        assert!(faq_html.contains("id=\"rotate-keys\""));
        assert!(faq_html.contains("href=\"/pricing#topup\""));
        assert!(faq_html.contains("href=\"/pricing#manage-billing\""));
        assert!(faq_html.contains("href=\"/pricing#rotate-keys\""));
        assert!(faq_html.contains("https://billing.stripe.com/p/login/live_s3nomi_portal"));
    }

    #[test]
    fn topup_prefill_and_input_helpers_normalize_case_clamp_quantity_and_reject_xss() {
        assert_eq!(
            sanitize_prefill_access_key("  akia1234567890abcdef  "),
            "AKIA1234567890ABCDEF"
        );
        assert_eq!(
            sanitize_prefill_access_key("\"><script>alert(1)</script>"),
            ""
        );
        assert_eq!(sanitize_prefill_access_key("AKIA_WITH_UNDERSCORE"), "");
        assert_eq!(
            sanitize_prefill_access_key(&"A".repeat(37)),
            "",
            "overlong access key prefill must be rejected"
        );
        assert_eq!(
            normalize_topup_access_key_input(" akia 1234\n567890abcdef "),
            "AKIA1234567890ABCDEF"
        );
        assert_eq!(parse_prefill_topup_quantity(None), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("0")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("11")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("abc")), 1);
        assert_eq!(parse_prefill_topup_quantity(Some("5")), 5);
        assert_eq!(parse_prefill_topup_quantity(Some("10")), 10);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_3_4_renders_topup_anchor_quantity_packs_prefill_and_distinct_error_alerts() {
        let legal = crate::legal::LegalConfig::default();

        // 1. Clean `/pricing` renders `#topup`, 1..=10 quantity selector, case-insensitive AKIA pattern,
        //    128-char optional secret input, and progressive-enhanced aria attributes.
        let (_, base_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert!(base_html.contains("id=\"topup\""));
        assert!(base_html.contains("id=\"topup-quantity\""));
        assert!(base_html.contains("name=\"quantity\""));
        assert!(base_html.contains("1 pack — +10 GiB ($10)"));
        assert!(base_html.contains("5 packs — +50 GiB ($50)"));
        assert!(base_html.contains("10 packs — +100 GiB ($100)"));
        assert!(base_html.contains("Add 10 GiB top-up — $10"));
        assert!(base_html.contains("pattern=\"[Aa][Kk][Ii][Aa][A-Za-z0-9]{12,32}\""));
        assert!(base_html.contains("id=\"topup-secret-access-key\""));
        assert!(base_html.contains("maxlength=\"128\""));
        assert!(base_html.contains("aria-busy=\"false\""));

        // 2. Top-up error alerts render strictly INSIDE `#topup` (never above the $100 Annual Plan card!)
        //    and preserve sanitized uppercase `ak` + selected `qty` while stripping XSS payloads.
        for (uri, expected_snippet) in [
            (
                "/pricing?topup_error=invalid_key&ak=akia1234567890abcdef&qty=5",
                "valid, active S3 Access Key ID",
            ),
            (
                "/pricing?topup_error=secret_mismatch&ak=akia1234567890abcdef&qty=3",
                "did not match",
            ),
            (
                "/pricing?topup_error=expired_subscription&ak=AKIA1234567890ABCDEF",
                "annual subscription has expired",
            ),
            (
                "/pricing?topup_error=deactivated_key&ak=AKIA1234567890ABCDEF",
                "revoked or rotated",
            ),
            (
                "/pricing?topup_error=inactive_account&ak=AKIA1234567890ABCDEF",
                "Manage Subscription &amp; Billing",
            ),
            (
                "/pricing?topup_error=invalid_quantity&ak=AKIA1234567890ABCDEF",
                "between 1 (+10 GiB) and 10 (+100 GiB)",
            ),
            (
                "/pricing?topup_error=unavailable&ref=ab12cd34&ak=AKIA1234567890ABCDEF&qty=4",
                "<code>ab12cd34</code>",
            ),
        ] {
            let (_, html) = render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            let topup_idx = html.find("id=\"topup\"").expect("id=topup present");
            let alert_idx = html.find("role=\"alert\"").expect("role=alert present");
            let form_idx = html
                .find("action=\"/checkout/topup\"")
                .expect("topup form present");
            assert!(
                alert_idx > topup_idx && alert_idx < form_idx,
                "uri={uri}: top-up alert must render inside #topup card above the top-up form"
            );
            assert!(
                html.contains(expected_snippet),
                "uri={uri} missing snippet {expected_snippet:?}"
            );
            assert!(
                html.contains("value=\"AKIA1234567890ABCDEF\""),
                "uri={uri} must preserve normalized uppercase AKIA prefill"
            );
        }

        // Verify `qty=5` updates SSR button label to `Add 50 GiB top-up — $50` and XSS `ak` is dropped
        let (_, qty5_html) = render_ssr_for_test(
            "/pricing?topup_error=secret_mismatch&ak=%22%3E%3Cscript%3Eevil()%3C/script%3E&qty=5",
            legal,
            "https://s3nomi.net",
        )
        .await;
        assert!(qty5_html.contains("Add 50 GiB top-up — $50"));
        assert!(!qty5_html.contains("evil()"));
    }

    fn srgb_channel_to_linear(c: u8) -> f64 {
        let v = (c as f64) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }

    fn wcag_relative_luminance(hex: &str) -> f64 {
        let h = hex.trim().strip_prefix('#').expect("6-digit #hex color");
        assert_eq!(h.len(), 6, "expected 6-digit hex color, got {hex}");
        let r = u8::from_str_radix(&h[0..2], 16).expect("red hex");
        let g = u8::from_str_radix(&h[2..4], 16).expect("green hex");
        let b = u8::from_str_radix(&h[4..6], 16).expect("blue hex");
        0.2126 * srgb_channel_to_linear(r)
            + 0.7152 * srgb_channel_to_linear(g)
            + 0.0722 * srgb_channel_to_linear(b)
    }

    fn wcag_contrast_ratio(fg_hex: &str, bg_hex: &str) -> f64 {
        let l1 = wcag_relative_luminance(fg_hex);
        let l2 = wcag_relative_luminance(bg_hex);
        let (bright, dark) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (bright + 0.05) / (dark + 0.05)
    }

    fn extract_css_hex_tokens(block: &str) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        for raw_line in block.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("--")
                && let Some((name, val_part)) = rest.split_once(':')
            {
                let val = val_part.trim().trim_end_matches(';').trim();
                if val.starts_with('#') && val.len() == 7 {
                    map.insert(name.trim().to_string(), val.to_string());
                }
            }
        }
        map
    }

    fn extract_all_hex_colors(text: &str) -> Vec<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i + 7 <= bytes.len() {
            if bytes[i] == b'#' && bytes[i + 1..i + 7].iter().all(|b| b.is_ascii_hexdigit()) {
                let next_is_hex = bytes.get(i + 7).is_some_and(|b| b.is_ascii_hexdigit());
                if !next_is_hex {
                    out.push(text[i..i + 7].to_string());
                    i += 7;
                    continue;
                }
            }
            i += 1;
        }
        out
    }

    #[test]
    fn wcag_2_1_aaa_and_ui_contrast_tokens_mobile_table_and_320px_reflow_regression_3_5_and_3_11() {
        let css = include_str!("../style/main.css");
        let favicon = include_str!("../public/favicon.svg");

        let (light_section, dark_and_rest) = css
            .split_once("@media (prefers-color-scheme: dark)")
            .expect("dark mode @media block in style/main.css");
        let dark_root_end = dark_and_rest.find("\n}\n").expect("end of dark @media");
        let dark_section = &dark_and_rest[..dark_root_end];

        let light = extract_css_hex_tokens(light_section);
        let dark = extract_css_hex_tokens(dark_section);

        let (_, light_glow_after) = light_section
            .split_once("--hero-glow:")
            .expect("light --hero-glow");
        let (light_glow_val, _) = light_glow_after.split_once(';').unwrap();
        let light_glow_stops = extract_all_hex_colors(light_glow_val);
        assert_eq!(light_glow_stops.len(), 2, "expected 2 light hero stops");

        let (_, dark_glow_after) = dark_section
            .split_once("--hero-glow:")
            .expect("dark --hero-glow");
        let (dark_glow_val, _) = dark_glow_after.split_once(';').unwrap();
        let dark_glow_stops = extract_all_hex_colors(dark_glow_val);
        assert_eq!(dark_glow_stops.len(), 2, "expected 2 dark hero stops");

        for (mode_name, p, glow_stops) in [
            ("light", &light, &light_glow_stops),
            ("dark", &dark, &dark_glow_stops),
        ] {
            let mut bgs: Vec<(&str, &str)> = vec![
                ("bg", p.get("bg").expect("bg")),
                ("surface", p.get("surface").expect("surface")),
                ("surface-2", p.get("surface-2").expect("surface-2")),
            ];
            for (idx, stop) in glow_stops.iter().enumerate() {
                bgs.push((
                    if idx == 0 {
                        "hero-stop-1"
                    } else {
                        "hero-stop-2"
                    },
                    stop,
                ));
            }

            // 1. Every body, muted, link, and inline accent text pair MUST achieve >= 7.0:1 (WCAG AAA)
            for fg_key in ["text", "muted", "link", "accent"] {
                let fg = p
                    .get(fg_key)
                    .unwrap_or_else(|| panic!("missing --{fg_key}"));
                for &(bg_name, bg) in &bgs {
                    let cr = wcag_contrast_ratio(fg, bg);
                    assert!(
                        cr >= 7.0,
                        "[{mode_name}] --{fg_key} ({fg}) on {bg_name} ({bg}) = {cr:.2}:1 < 7.0:1 WCAG AAA"
                    );
                }
            }

            // 2. Primary button / skip-link foreground on `--accent` and `--accent-hover` MUST achieve >= 7.0:1
            let on_accent = p.get("on-accent").expect("on-accent");
            for acc_key in ["accent", "accent-hover"] {
                let acc = p.get(acc_key).expect(acc_key);
                let cr = wcag_contrast_ratio(on_accent, acc);
                assert!(
                    cr >= 7.0,
                    "[{mode_name}] --on-accent ({on_accent}) on --{acc_key} ({acc}) = {cr:.2}:1 < 7.0:1 WCAG AAA"
                );
            }

            // 3. Alert text & links on `--warn-bg` and `.alert code` on `--surface-2` MUST achieve >= 7.0:1
            let warn_bg = p.get("warn-bg").expect("warn-bg");
            let warn_text = p.get("warn-text").expect("warn-text");
            let link = p.get("link").expect("link");
            let surface_2 = p.get("surface-2").expect("surface-2");
            assert!(wcag_contrast_ratio(warn_text, warn_bg) >= 7.0);
            assert!(wcag_contrast_ratio(link, warn_bg) >= 7.0);
            assert!(wcag_contrast_ratio(warn_text, surface_2) >= 7.0);

            // 4. Interactive `--ui-border` (`.text-input` & `.btn-ghost`) MUST achieve >= 4.5:1 (exceeding WCAG 1.4.11 3.0:1)
            let ui_border = p.get("ui-border").expect("missing --ui-border token");
            for &(bg_name, bg) in &bgs {
                let cr = wcag_contrast_ratio(ui_border, bg);
                assert!(
                    cr >= 4.5,
                    "[{mode_name}] --ui-border ({ui_border}) on {bg_name} ({bg}) = {cr:.2}:1 < 4.5:1 UI target"
                );
            }

            // 5. `:focus-visible` (`--focus`) and brand snake-tongue (`--snake-tongue` on `--accent`) MUST achieve >= 4.5:1
            let focus = p.get("focus").expect("focus");
            for &(bg_name, bg) in &bgs {
                let cr = wcag_contrast_ratio(focus, bg);
                assert!(
                    cr >= 4.5,
                    "[{mode_name}] --focus ({focus}) on {bg_name} ({bg}) = {cr:.2}:1 < 4.5:1"
                );
            }
            assert!(wcag_contrast_ratio(focus, warn_bg) >= 4.5);

            let tongue = p.get("snake-tongue").expect("snake-tongue");
            let accent = p.get("accent").expect("accent");
            let tongue_cr = wcag_contrast_ratio(tongue, accent);
            assert!(
                tongue_cr >= 4.5,
                "[{mode_name}] --snake-tongue ({tongue}) on --accent ({accent}) = {tongue_cr:.2}:1 < 4.5:1"
            );
        }

        // 6. `<pre>` code block & `public/favicon.svg` light + dark strokes meet contrast targets
        assert!(wcag_contrast_ratio("#e6edf3", "#10161d") >= 7.0);
        assert!(favicon.contains("fill=\"#065249\"") && favicon.contains("stroke=\"#ff9ec0\""));
        assert!(favicon.contains(".bg{fill:#5fd6c4}.tongue{stroke:#9e0b41}.body{stroke:#04201b}"));
        assert!(wcag_contrast_ratio("#ff9ec0", "#065249") >= 4.5);
        assert!(wcag_contrast_ratio("#9e0b41", "#5fd6c4") >= 4.5);

        // 7. Verify `.btn-ghost`, `.text-input`, `::placeholder`, mobile `.docs` table, `320px` grid reflow, and `forced-colors` rules
        assert!(
            css.contains(".btn-ghost { background: transparent; color: var(--text); border-color: var(--ui-border); }")
        );
        assert!(css.contains("border: 2px solid var(--ui-border);"));
        assert!(css.contains(".text-input::placeholder { color: var(--muted); opacity: 1; }"));
        assert!(css.contains(".table-scroll { overflow-x: auto; max-width: 100%;"));
        let (_, docs_css) = css.split_once("/* Docs */").expect("Docs CSS section");
        assert!(
            !docs_css.contains("display: block"),
            ".docs and .legal table cells/rows must NOT use display: block at max-width: 40rem (breaks thead alignment and WAI-ARIA table semantics)"
        );
        assert!(
            docs_css.contains(".docs table, .legal table")
                && docs_css.contains(".docs th, .docs td, .legal th, .legal td")
                && docs_css.contains(".docs thead th, .legal thead th")
                && docs_css.contains(".docs tbody th, .legal tbody th"),
            "legal tables (e.g. /law-enforcement SCA matrix) must share .docs responsive table styling"
        );
        assert!(
            css.contains(".docs th, .docs td, .legal th, .legal td { border-color: CanvasText; }")
        );
        assert!(
            !css.contains("minmax(19rem, 1fr)") && !css.contains("minmax(15rem, 1fr)"),
            "grid tracks must clamp with min(100%, ...) so 320px mobile viewports never overflow horizontally"
        );
        assert!(css.contains("minmax(min(100%, 19rem), 1fr)"));
        assert!(css.contains("minmax(min(100%, 15rem), 1fr)"));
        assert!(
            css.contains(
                ".ticks li::before { background: CanvasText; forced-color-adjust: none; }"
            )
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn leptos_router_internal_links_aria_current_and_docs_table_scroll_ssr_3_5() {
        let legal = crate::legal::LegalConfig::default();

        // 1. On `/`, `.brand` (`exact=true`) carries `aria-current="page"`, whereas subpage nav links do not
        let (_, home_html) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert!(
            home_html.contains("aria-current=\"page\"")
                && home_html.matches("aria-current=\"page\"").count() == 1,
            "only the exact `/` brand link should carry aria-current=\"page\" on Home"
        );

        // 2. On each subpage, Main + Footer `<A>` nav links carry `aria-current="page"` while `.brand` (`exact=true`) does NOT
        for (path, expected_active_count) in [
            ("/pricing", 2usize),
            ("/download", 2),
            ("/docs", 2),
            ("/mission", 2),
            ("/faq", 2),
            ("/terms", 1),
            ("/privacy", 1),
            ("/law-enforcement", 1),
            ("/nonexistent-404", 0),
        ] {
            let (_, html) = render_ssr_for_test(path, legal.clone(), "https://s3nomi.net").await;
            let active_count = html.matches("aria-current=\"page\"").count();
            assert_eq!(
                active_count, expected_active_count,
                "unexpected aria-current=\"page\" count on {path}"
            );
            assert!(
                !html.contains("href=\"/\" aria-current=\"page\""),
                "brand link href=\"/\" must NOT carry aria-current=\"page\" on {path}"
            );
        }

        // 3. `/docs` wraps `<table>` in `<div class="table-scroll">` with intact `<th scope="col">` & `<th scope="row">`
        let (_, docs_html) =
            render_ssr_for_test("/docs", legal.clone(), "https://s3nomi.net").await;
        let wrap_idx = docs_html
            .find("<div class=\"table-scroll\">")
            .expect("/docs table must be wrapped in .table-scroll");
        let table_idx = docs_html[wrap_idx..]
            .find("<table>")
            .expect("<table> inside .table-scroll");
        assert!(table_idx < 64);
        assert!(docs_html.contains("<th scope=\"col\">Field</th><th scope=\"col\">Meaning</th>"));
        assert_eq!(docs_html.matches("<th scope=\"row\">").count(), 4);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_home_render_anonymous_zero_email_checkout_checkbox_6_1_2() {
        let legal = crate::legal::LegalConfig::default();
        for path in ["/", "/pricing"] {
            let (_, html) = render_ssr_for_test(path, legal.clone(), "https://s3nomi.net").await;
            assert!(
                html.contains("name=\"anonymous\"")
                    && html.contains("value=\"1\"")
                    && html.contains("Anonymous Zero-Email Account (Do Not Collect Email)"),
                "{path} must render accessible anonymous zero-email checkbox inside CheckoutForm"
            );
        }

        // Verify progressive `sessionStorage` Claim Ticket parsers validate `cs_` + `/welcome?session_id=` + Stripe Checkout URL!
        let sep = WIRE_CLAIM_SEP;
        let ok_raw = format!(
            "200{sep}ok{sep}cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001{sep}https://checkout.stripe.com/c/pay/cs_live_ui_0001{sep}"
        );
        assert_eq!(
            parse_wire_checkout_response(&ok_raw),
            WireCheckoutOutcome::Ready {
                session_id: "cs_live_ui_0001".into(),
                claim_url: "https://s3nomi.net/welcome?session_id=cs_live_ui_0001".into(),
                checkout_url: "https://checkout.stripe.com/c/pay/cs_live_ui_0001".into(),
            }
        );
        let bad_url = format!(
            "200{sep}ok{sep}cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001{sep}https://evil.example/steal{sep}"
        );
        assert!(matches!(
            parse_wire_checkout_response(&bad_url),
            WireCheckoutOutcome::Error(_)
        ));
        let err_raw = format!("503{sep}checkout_unavailable{sep}{sep}{sep}{sep}ERR99");
        match parse_wire_checkout_response(&err_raw) {
            WireCheckoutOutcome::Error(msg) => assert!(msg.contains("ERR99")),
            other => panic!("expected Error with ref, got {other:?}"),
        }
        assert_eq!(
            parse_saved_claim_session(&format!(
                "cs_live_ui_0001{sep}https://s3nomi.net/welcome?session_id=cs_live_ui_0001"
            )),
            Some((
                "cs_live_ui_0001".into(),
                "https://s3nomi.net/welcome?session_id=cs_live_ui_0001".into()
            ))
        );
        assert!(
            parse_saved_claim_session(&format!("cs_live_ui_0001{sep}https://evil.example/welcome"))
                .is_none()
        );
        assert!(
            parse_saved_claim_session(&format!(
                "pr1:deadbeef{sep}https://s3nomi.net/welcome?session_id=pr1:deadbeef"
            ))
            .is_none()
        );
    }

    fn extract_wasm_inline_js_blocks(src: &str) -> Vec<String> {
        let mut blocks = Vec::new();
        let bytes = src.as_bytes();
        let mut pos = 0usize;
        while let Some(rel) = src[pos..].find("inline_js") {
            let mut cur = pos + rel + "inline_js".len();
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur >= bytes.len() || bytes[cur] != b'=' {
                pos = cur;
                continue;
            }
            cur += 1;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur >= bytes.len() {
                break;
            }
            if bytes[cur] == b'r' {
                let mut hashes = 0usize;
                let mut probe = cur + 1;
                while probe < bytes.len() && bytes[probe] == b'#' {
                    hashes += 1;
                    probe += 1;
                }
                if probe < bytes.len() && bytes[probe] == b'"' {
                    let start = probe + 1;
                    let delim = format!("\"{}", "#".repeat(hashes));
                    if let Some(end_rel) = src[start..].find(&delim) {
                        blocks.push(src[start..start + end_rel].to_string());
                        pos = start + end_rel + delim.len();
                        continue;
                    }
                }
            } else if bytes[cur] == b'"' {
                let mut out = String::new();
                let chars: Vec<(usize, char)> = src[cur + 1..].char_indices().collect();
                let mut i = 0usize;
                let mut ended = None;
                while i < chars.len() {
                    let (byte_off, ch) = chars[i];
                    if ch == '"' {
                        ended = Some(cur + 1 + byte_off + 1);
                        break;
                    }
                    if ch == '\\' && i + 1 < chars.len() {
                        let (_, esc) = chars[i + 1];
                        match esc {
                            '\\' => out.push('\\'),
                            '"' => out.push('"'),
                            '\'' => out.push('\''),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '0' => out.push('\0'),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                        i += 2;
                        continue;
                    }
                    out.push(ch);
                    i += 1;
                }
                if let Some(next_pos) = ended {
                    blocks.push(out);
                    pos = next_pos;
                    continue;
                }
            }
            pos = cur + 1;
        }
        blocks
    }

    fn validate_js_delimiters_and_strings(js: &str) -> Result<(), String> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Frame {
            Paren,
            Bracket,
            Brace,
            TemplateExpr,
        }

        let b = js.as_bytes();
        let mut i = 0usize;
        let mut line = 1usize;
        let mut col = 1usize;
        let mut stack: Vec<Frame> = Vec::new();
        let mut template_depth = 0usize;
        let mut allow_regex = true;
        let mut last_ident = String::new();

        let advance = |i: &mut usize, line: &mut usize, col: &mut usize| -> u8 {
            let cur = b[*i];
            *i += 1;
            if cur == b'\n' {
                *line += 1;
                *col = 1;
            } else {
                *col += 1;
            }
            cur
        };

        while i < b.len() {
            let ch = b[i];
            if ch.is_ascii_whitespace() {
                advance(&mut i, &mut line, &mut col);
                continue;
            }
            if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
                while i < b.len() && b[i] != b'\n' {
                    advance(&mut i, &mut line, &mut col);
                }
                continue;
            }
            if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                advance(&mut i, &mut line, &mut col);
                let mut closed = false;
                while i + 1 < b.len() {
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        advance(&mut i, &mut line, &mut col);
                        advance(&mut i, &mut line, &mut col);
                        closed = true;
                        break;
                    }
                    advance(&mut i, &mut line, &mut col);
                }
                if !closed {
                    return Err(format!("unclosed block comment at {sl}:{sc}"));
                }
                continue;
            }
            if ch == b'\'' || ch == b'"' {
                let quote = ch;
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                let mut closed = false;
                while i < b.len() {
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'\n' || cur == b'\r' {
                        return Err(format!("unescaped newline in string literal at {sl}:{sc}"));
                    }
                    advance(&mut i, &mut line, &mut col);
                    if cur == quote {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(format!("unclosed string literal at {sl}:{sc}"));
                }
                allow_regex = false;
                last_ident.clear();
                continue;
            }
            if ch == b'`' {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                template_depth += 1;
                'tpl: loop {
                    if i >= b.len() {
                        return Err(format!("unclosed template literal at {sl}:{sc}"));
                    }
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
                        advance(&mut i, &mut line, &mut col);
                        advance(&mut i, &mut line, &mut col);
                        stack.push(Frame::TemplateExpr);
                        allow_regex = true;
                        last_ident.clear();
                        break 'tpl;
                    }
                    advance(&mut i, &mut line, &mut col);
                    if cur == b'`' {
                        template_depth -= 1;
                        allow_regex = false;
                        last_ident.clear();
                        break 'tpl;
                    }
                }
                continue;
            }
            if ch == b'/' && allow_regex {
                let (sl, sc) = (line, col);
                advance(&mut i, &mut line, &mut col);
                let mut in_class = false;
                let mut closed = false;
                while i < b.len() {
                    let cur = b[i];
                    if cur == b'\\' {
                        advance(&mut i, &mut line, &mut col);
                        if i < b.len() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        continue;
                    }
                    if cur == b'\n' || cur == b'\r' {
                        return Err(format!("unclosed regex literal at {sl}:{sc}"));
                    }
                    if cur == b'[' {
                        in_class = true;
                    } else if cur == b']' {
                        in_class = false;
                    } else if cur == b'/' && !in_class {
                        advance(&mut i, &mut line, &mut col);
                        while i < b.len() && b[i].is_ascii_alphabetic() {
                            advance(&mut i, &mut line, &mut col);
                        }
                        closed = true;
                        break;
                    }
                    advance(&mut i, &mut line, &mut col);
                }
                if !closed {
                    return Err(format!("unclosed regex literal at {sl}:{sc}"));
                }
                allow_regex = false;
                last_ident.clear();
                continue;
            }

            if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
                last_ident.clear();
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$')
                {
                    last_ident.push(advance(&mut i, &mut line, &mut col) as char);
                }
                allow_regex = matches!(
                    last_ident.as_str(),
                    "return"
                        | "throw"
                        | "case"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "await"
                        | "yield"
                        | "in"
                        | "instanceof"
                        | "of"
                        | "else"
                );
                continue;
            }

            last_ident.clear();
            match ch {
                b'(' => {
                    stack.push(Frame::Paren);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b'[' => {
                    stack.push(Frame::Bracket);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b'{' => {
                    stack.push(Frame::Brace);
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
                b')' => {
                    if stack.pop() != Some(Frame::Paren) {
                        return Err(format!("unexpected ')' at {line}:{col}"));
                    }
                    allow_regex = false;
                    advance(&mut i, &mut line, &mut col);
                }
                b']' => {
                    if stack.pop() != Some(Frame::Bracket) {
                        return Err(format!("unexpected ']' at {line}:{col}"));
                    }
                    allow_regex = false;
                    advance(&mut i, &mut line, &mut col);
                }
                b'}' => {
                    let (cl, cc) = (line, col);
                    advance(&mut i, &mut line, &mut col);
                    match stack.pop() {
                        Some(Frame::Brace) => {
                            allow_regex = true;
                        }
                        Some(Frame::TemplateExpr) => 'resume_tpl: loop {
                            if i >= b.len() {
                                return Err(format!(
                                    "unclosed template literal after '${{...}}' at {cl}:{cc}"
                                ));
                            }
                            let cur = b[i];
                            if cur == b'\\' {
                                advance(&mut i, &mut line, &mut col);
                                if i < b.len() {
                                    advance(&mut i, &mut line, &mut col);
                                }
                                continue;
                            }
                            if cur == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
                                advance(&mut i, &mut line, &mut col);
                                advance(&mut i, &mut line, &mut col);
                                stack.push(Frame::TemplateExpr);
                                allow_regex = true;
                                break 'resume_tpl;
                            }
                            advance(&mut i, &mut line, &mut col);
                            if cur == b'`' {
                                template_depth -= 1;
                                allow_regex = false;
                                break 'resume_tpl;
                            }
                        },
                        _ => return Err(format!("unexpected '}}' at {cl}:{cc}")),
                    }
                }
                _ => {
                    allow_regex = true;
                    advance(&mut i, &mut line, &mut col);
                }
            }
        }

        if template_depth != 0 {
            return Err("unclosed template literal at EOF".to_string());
        }
        if !stack.is_empty() {
            return Err(format!(
                "unclosed delimiter(s) at EOF (depth {})",
                stack.len()
            ));
        }
        Ok(())
    }

    #[test]
    fn wasm_inline_js_modules_have_balanced_syntax_and_regression_guard() {
        let blocks = extract_wasm_inline_js_blocks(include_str!("app.rs"));
        assert!(
            !blocks.is_empty(),
            "expected at least one #[wasm_bindgen(inline_js = ...)] block in src/app.rs"
        );
        let joined = blocks.join("\n");
        assert!(joined.contains("s3nomi_sync_hash_target"));
        assert!(joined.contains("s3nomi_start_checkout_json"));
        for (idx, js) in blocks.iter().enumerate() {
            validate_js_delimiters_and_strings(js).unwrap_or_else(|err| {
                panic!("inline_js block #{idx} failed JS lexical syntax validation: {err}")
            });
        }

        // Prove the lexical validator itself catches stray braces and broken literals.
        assert!(
            validate_js_delimiters_and_strings("export function f() { return 1; }\n}\n").is_err()
        );
        assert!(
            validate_js_delimiters_and_strings("export function f() { return 'oops; }").is_err()
        );
        assert!(validate_js_delimiters_and_strings("const s = `hi ${x + `;").is_err());
        assert!(
            validate_js_delimiters_and_strings("const s = `ok ${a + { b: 1 }.b} done`;").is_ok()
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn pricing_and_welcome_render_eea_eligibility_waiver_checkbox_and_refunded_state_6_13() {
        let legal = crate::legal::LegalConfig::default();
        let css = include_str!("../style/main.css");

        // 1. Clean `/` and `/pricing` render mandatory `confirm_immediate_provisioning` waiver
        //    checkboxes with exact statutory copy (`CheckoutForm` on `/` & `/pricing`, plus
        //    `TopupCheckoutForm` on `/pricing`), non-EEA eligibility notice (`role="note"`),
        //    and ZERO `role="alert"` banners on clean `/pricing`.
        let (_, home_html) = render_ssr_for_test("/", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(
            home_html
                .matches("name=\"confirm_immediate_provisioning\"")
                .count(),
            1
        );
        assert!(home_html.contains(IMMEDIATE_PROVISIONING_WAIVER_COPY));

        let (_, pr_html) =
            render_ssr_for_test("/pricing", legal.clone(), "https://s3nomi.net").await;
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("role=\"note\""));
        assert!(pr_html.contains("Global non-EEA availability"));
        assert!(pr_html.contains("30 European Economic Area (EEA) countries"));
        assert_eq!(
            pr_html
                .matches("name=\"confirm_immediate_provisioning\"")
                .count(),
            2,
            "both CheckoutForm and TopupCheckoutForm on /pricing must include confirm_immediate_provisioning"
        );
        assert_eq!(
            pr_html.matches(IMMEDIATE_PROVISIONING_WAIVER_COPY).count(),
            2
        );
        assert!(pr_html.contains("id=\"checkout-waiver\""));
        assert!(pr_html.contains("id=\"topup-waiver\""));
        assert!(pr_html.contains("required"));

        // 2. `?checkout_error=waiver_required` renders alert in Annual Plan card;
        //    `?topup_error=waiver_required` renders alert inside `#topup` above TopupCheckoutForm!
        let (_, co_waiver_html) = render_ssr_for_test(
            "/pricing?checkout_error=waiver_required",
            legal.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(co_waiver_html.contains("role=\"alert\""));
        assert!(co_waiver_html.contains("non-EEA and immediate-provisioning confirmation box"));

        let (_, topup_waiver_html) = render_ssr_for_test(
            "/pricing?topup_error=waiver_required&ak=AKIA1234567890ABCDEF&qty=3",
            legal,
            "https://s3nomi.net",
        )
        .await;
        let topup_idx = topup_waiver_html.find("id=\"topup\"").unwrap();
        let alert_idx = topup_waiver_html.find("role=\"alert\"").unwrap();
        let form_idx = topup_waiver_html
            .find("action=\"/checkout/topup\"")
            .unwrap();
        assert!(alert_idx > topup_idx && alert_idx < form_idx);
        assert!(topup_waiver_html.contains("purchasing a top-up"));

        // 3. Wire parser handles `400 waiver_required`, and `"refunded_eea_excluded"` stops polling!
        let sep = WIRE_CLAIM_SEP;
        match parse_wire_checkout_response(&format!("400{sep}waiver_required{sep}{sep}{sep}{sep}"))
        {
            WireCheckoutOutcome::Error(msg) => {
                assert!(msg.contains("non-EEA and immediate-provisioning"));
            }
            other => panic!("expected Error for waiver_required, got {other:?}"),
        }
        assert_eq!(
            compute_poll_delay_secs("refunded_eea_excluded", 0, 0, false),
            None
        );
        assert_eq!(
            build_noscript_refresh_content("cs_live_eea_ui_00001", "refunded_eea_excluded", 0, 0),
            None
        );

        // 4. `style/main.css` enforces >= 48x48px (`3rem`) waiver hit area, RTL logical properties,
        //    and forced-colors borders.
        assert!(css.contains(".waiver-checkbox-row {\n  min-height: 3rem; min-width: 3rem;"));
        assert!(css.contains("text-align: start;"));
        assert!(css.contains("padding-inline:"));
        assert!(
            css.contains(
                ".checkout-waiver-box, .eligibility-note { border: 1px solid CanvasText; }"
            )
        );
    }

    #[cfg(feature = "ssr")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn welcome_6_14_secretless_topup_redacts_hydration_and_renders_credited_delta_only() {
        use http_body_util::BodyExt;

        let dir = std::env::temp_dir().join(format!(
            "s3nomi_site_app_welcome_6_14_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");

        let queue = crate::orders::OrderQueue::spawn(&orders_path)
            .await
            .unwrap();
        let sid_sl = "cs_live_secretless_topup_app_1";
        let sid_auth = "cs_live_auth_topup_app_2";
        let sid_sub = "cs_live_sub_quickstart_6_3";

        crate::orders::record_secretless_topup_marker(&orders_path, sid_sl).unwrap();
        queue
            .append(
                "evt_app_sl_1".into(),
                &serde_json::json!({
                    "event_id": "evt_app_sl_1",
                    "session_id": sid_sl,
                    "order_type": "topup",
                    "access_key_id": "AKIAAPPSECRETLESS001",
                    "quota_gb": "30",
                    "secret_authenticated": false,
                }),
            )
            .await
            .unwrap();
        queue
            .append(
                "evt_app_auth_2".into(),
                &serde_json::json!({
                    "event_id": "evt_app_auth_2",
                    "session_id": sid_auth,
                    "order_type": "topup",
                    "access_key_id": "AKIAAPPAUTHENTICATED2",
                    "quota_gb": "20",
                    "secret_authenticated": true,
                }),
            )
            .await
            .unwrap();

        let now_u64 = crate::orders::current_unix_secs();
        let results_content = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({
                "event_id": "evt_app_sl_1",
                "session_id": sid_sl,
                "order_type": "topup",
                "tenant_id": "cus_secretless_leak_99",
                "bucket": "sn-secretless-leak-99",
                "access_key": "AKIAAPPSECRETLESS001",
                "quota_gb": 30,
                "monthly_quota_bytes": 41_875_931_136_i64,
                "yearly_quota_bytes": 139_586_437_120_i64,
                "provisioned_at": now_u64,
            }),
            serde_json::json!({
                "event_id": "evt_app_auth_2",
                "session_id": sid_auth,
                "order_type": "topup",
                "tenant_id": "cus_auth_ok_88",
                "bucket": "sn-auth-ok-88",
                "access_key": "AKIAAPPAUTHENTICATED2",
                "quota_gb": 20,
                "monthly_quota_bytes": 31_138_512_896_i64,
                "yearly_quota_bytes": 128_849_018_880_i64,
                "provisioned_at": now_u64,
            }),
            serde_json::json!({
                "event_id": "evt_app_sub_6_3",
                "session_id": sid_sub,
                "order_type": "subscription",
                "tenant_id": "cus_sub_6_3_ok",
                "bucket": "sn-a7k9m2p4q8r3t5v2",
                "access_key": "AKIAAPPSUB63OK000001",
                "secret_key": "SECRET_SUB_6_3_VALUE_0123456789ABCDEF012",
                "endpoint_url": "https://s3.s3nomi.net",
                "quota_gb": 100,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_u64,
            }),
        );
        std::fs::write(&results_path, results_content).unwrap();

        let mut stripe_cfg = crate::stripe::StripeConfig::from_env_with(|_| Ok(None));
        stripe_cfg.orders_path = orders_path.clone();
        stripe_cfg.site_url = "https://s3nomi.net".into();
        let lookup_guard = crate::stripe::StripeLookupGuard::new();
        let legal_cfg = crate::legal::LegalConfig::default();
        let app_release_cfg = crate::download::AppReleaseConfig::default();
        let origin = crate::legal::SiteOrigin("https://s3nomi.net".into());

        let _ = cached_leptos_route_list();
        let options = LeptosOptions::builder()
            .output_name("s3nomi_site")
            .site_root("target/site")
            .build();
        // `/welcome` uses `ssr=SsrMode::Async` (`leptos_routes_with_context` dispatches it to
        // `render_app_async_with_context`), never `InOrder` streaming.
        let handler = leptos_axum::render_app_async_with_context(
            move || {
                provide_context(stripe_cfg.clone());
                provide_context(queue.clone());
                provide_context(lookup_guard.clone());
                provide_context(crate::orders::WelcomeAdminRecoveryCap(false));
                provide_context(legal_cfg.clone());
                provide_context(app_release_cfg.clone());
                provide_context(origin.clone());
            },
            move || shell(options.clone()),
        );

        let render = |uri: String| {
            let h = &handler;
            async move {
                let req = axum::http::Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("accept", "text/html")
                    .body(axum::body::Body::empty())
                    .unwrap();
                let resp = h(req).await;
                assert_eq!(resp.status(), axum::http::StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };

        // 1. Secretless top-up SSR HTML & hydration `<script>` redacts tenant_id, bucket, and cumulative quotas!
        let html_sl = render(format!("/welcome?session_id={sid_sl}")).await;
        assert!(html_sl.contains("Top-Up Credited (+30 GiB)"));
        assert!(html_sl.contains("+30 GiB"));
        assert!(html_sl.contains("AKIAAPPSECRETLESS001"));
        assert!(!html_sl.contains("cus_secretless_leak_99"));
        assert!(!html_sl.contains("sn-secretless-leak-99"));
        assert!(!html_sl.contains("41875931136"));
        assert!(!html_sl.contains("139586437120"));
        assert!(!html_sl.contains("Tenant ID"));
        assert!(!html_sl.contains("Default Bucket"));
        assert!(!html_sl.contains("Monthly Quota Cap"));
        assert!(!html_sl.contains("Annual Quota Cap"));

        // 2. Secret-authenticated top-up continues rendering full account metadata & cumulative quotas!
        let html_auth = render(format!("/welcome?session_id={sid_auth}")).await;
        assert!(html_auth.contains("Storage Quota Top-Up Confirmed"));
        assert!(html_auth.contains("AKIAAPPAUTHENTICATED2"));
        assert!(html_auth.contains("cus_auth_ok_88"));
        assert!(html_auth.contains("sn-auth-ok-88"));
        assert!(html_auth.contains("Tenant ID"));
        assert!(html_auth.contains("Default Bucket"));
        assert!(html_auth.contains("Monthly Quota Cap"));
        assert!(html_auth.contains("Annual Quota Cap"));
        assert!(!html_auth.contains("s3nomi-cus-"));

        // 3. Subscription Welcome SSR (`WelcomeAppQuickstart`) surfaces `s3nomi-cli`, SIV path encryption,
        //    `rclone crypt`, `--require-opaque-keys`, and opaque `sn-<16-char-base32>` buckets (`6.3`).
        let html_sub = render(format!("/welcome?session_id={sid_sub}")).await;
        assert!(html_sub.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(!html_sub.contains("s3nomi-cus-"));
        assert!(html_sub.contains("s3nomi-cli"));
        assert!(html_sub.contains("open-share"));
        assert!(html_sub.contains("audit-web"));
        assert!(html_sub.contains("SIV"));
        assert!(html_sub.contains("rclone crypt"));
        assert!(html_sub.contains("filename_encryption = standard"));
        assert!(html_sub.contains("--require-opaque-keys"));
        assert!(
            html_sub.contains("sn-&lt;16-char-base32&gt;")
                || html_sub.contains("sn-<16-char-base32>")
        );
        // 6.12 WelcomeAppQuickstart positive assertions (default + custom `S3NOMI_WEB_APP_URL`)
        assert!(html_sub.contains("age-keygen -pq"));
        assert!(html_sub.contains("age1pq1..."));
        assert!(html_sub.contains("20 random Diceware/EFF words"));
        assert!(html_sub.contains("256 bits of entropy"));
        assert!(html_sub.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!html_sub.contains("age -pq"));

        let custom_welcome_rel = crate::download::AppReleaseConfig {
            web_app_url: "https://vault.s3nomi.net".into(),
            ..Default::default()
        };
        let custom_welcome_origin = crate::legal::SiteOrigin("https://s3nomi.net".into());
        let custom_welcome_legal = crate::legal::LegalConfig::default();
        let custom_welcome_options = LeptosOptions::builder()
            .output_name("s3nomi_site")
            .site_root("target/site")
            .build();
        let mut custom_stripe_cfg = crate::stripe::StripeConfig::from_env_with(|_| Ok(None));
        custom_stripe_cfg.orders_path = orders_path.clone();
        custom_stripe_cfg.site_url = "https://s3nomi.net".into();
        let custom_queue = crate::orders::OrderQueue::spawn(&orders_path)
            .await
            .unwrap();
        let custom_lookup_guard = crate::stripe::StripeLookupGuard::new();
        let custom_handler = leptos_axum::render_app_async_with_context(
            move || {
                provide_context(custom_stripe_cfg.clone());
                provide_context(custom_queue.clone());
                provide_context(custom_lookup_guard.clone());
                provide_context(crate::orders::WelcomeAdminRecoveryCap(false));
                provide_context(custom_welcome_legal.clone());
                provide_context(custom_welcome_rel.clone());
                provide_context(custom_welcome_origin.clone());
            },
            move || shell(custom_welcome_options.clone()),
        );
        let custom_resp = custom_handler(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/welcome?session_id={sid_sub}"))
                .header("accept", "text/html")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(custom_resp.status(), axum::http::StatusCode::OK);
        let html_sub_custom = String::from_utf8(
            custom_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html_sub_custom.contains("<code>https://vault.s3nomi.net</code>"));
        assert!(html_sub_custom.contains("s3nomi-cli audit-web https://vault.s3nomi.net"));
        assert!(html_sub_custom.contains("href=\"https://vault.s3nomi.net\""));
        assert!(!html_sub_custom.contains("https://app.s3nomi.net"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn account_status_ui_hydration_metas_and_formatting_helpers_6_15() {
        // 1. Deterministic UTC timestamp & IEC meter readout formatting
        assert_eq!(
            format_unix_ms_utc(0).as_deref(),
            Some("1970-01-01 00:00:00 UTC")
        );
        assert_eq!(
            format_unix_ms_utc(1_709_251_199_000).as_deref(),
            Some("2024-02-29 23:59:59 UTC")
        );
        assert_eq!(format_unix_ms_utc(-1), None);
        assert_eq!(
            format_iec_meter_readout(15_247_133_900, 107_374_182_400, "annual storage"),
            "14.2 GiB of 100.0 GiB annual storage used"
        );
        assert_eq!(
            format_iec_meter_readout(2_097_152, 67_108_864, "manifest rescue reserve"),
            "2.0 MiB of 64.0 MiB manifest rescue reserve used"
        );

        // 2. Wire parser decodes snapshot + notices and handles error codes cleanly
        let sep = WIRE_CLAIM_SEP;
        let nsep = WIRE_NOTICE_SEP;
        let fsep = WIRE_NOTICE_FIELD_SEP;
        let notice_wire = [
            "ntc_dmca_1",
            "1709251199000",
            "2024-02-29 23:59:59 UTC",
            "dmca_share_takedown",
            "shr_abc123",
            "sn-bkt615",
            "dmca_512c",
            "1710460799000",
            "",
            "0",
        ]
        .join(&fsep.to_string());
        let ok_wire = [
            "200",
            "ok",
            "0",
            "cus_wire615",
            "AKIAWIRE615000000001",
            "sn-bkt615",
            "0",
            "lapsed_natural_expiry",
            "1709251199000",
            "",
            "1711843200000",
            "",
            "9019431321",
            "107374182400",
            "1073741824",
            "15247133900",
            "2147483648",
            "",
            "3221225472",
            "",
            "2097152",
            "67108864",
            notice_wire.as_str(),
        ]
        .join(&sep.to_string());
        match parse_wire_account_status_response(&ok_wire) {
            WireAccountStatusOutcome::Snapshot(snap) => {
                assert_eq!(snap.access_key, "AKIAWIRE615000000001");
                assert!(!snap.is_active);
                assert_eq!(
                    snap.deactivation_reason.as_deref(),
                    Some("LapsedNaturalExpiry")
                );
                assert_eq!(
                    snap.subscription_expires_at_utc.as_deref(),
                    Some("2024-02-29 23:59:59 UTC")
                );
                assert_eq!(snap.max_bandwidth_bytes, Some(107_374_182_400 * 3));
                assert_eq!(snap.max_egress_bytes, Some(107_374_182_400 * 10));
                assert_eq!(snap.notices.len(), 1);
                assert!(is_dmca_notice(&snap.notices[0]));
                assert!(!snap.notices[0].acknowledged);
            }
            other => panic!("expected Snapshot, got {other:?}"),
        }
        assert!(matches!(
            parse_wire_account_status_response(&format!("401{sep}invalid_credentials{sep}0")),
            WireAccountStatusOutcome::ActionError(ref m) if m.contains("Could not verify")
        ));
        assert!(matches!(
            parse_wire_account_status_response(&format!("429{sep}rate_limited{sep}19")),
            WireAccountStatusOutcome::ActionError(ref m) if m.contains("19 seconds")
        ));
        assert!(matches!(
            parse_wire_account_status_response(&format!("0{sep}network_error{sep}0")),
            WireAccountStatusOutcome::ActionError(ref m) if m.contains("interrupted")
        ));
        let _ = nsep;

        // 3. `/pricing` SSR renders `#account-status` with `action="/account/status"`, `META_SHA256_CLI`,
        //    and zero `role="alert"`, while `?status_error=*` displays exact error alerts!
        let legal = crate::legal::LegalConfig::default();
        let rel_with_cli = crate::download::AppReleaseConfig {
            sha256_cli: Some(
                "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2".into(),
            ),
            ..Default::default()
        };
        let (_, pr_html) = render_ssr_for_test_with_release(
            "/pricing",
            legal.clone(),
            rel_with_cli.clone(),
            "https://s3nomi.net",
        )
        .await;
        assert!(!pr_html.contains("role=\"alert\""));
        assert!(pr_html.contains("id=\"account-status\""));
        assert!(pr_html.contains("action=\"/account/status\""));
        assert!(pr_html.contains(
            "name=\"s3nomi-sha256-cli\" content=\"f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2\""
        ));

        for (uri, snippet) in [
            (
                "/pricing?status_error=invalid_credentials",
                "Could not verify those S3 credentials",
            ),
            (
                "/pricing?status_error=rate_limited",
                "Too many account status attempts",
            ),
            (
                "/pricing?status_error=invalid_request",
                "Duplicate or malformed parameters were rejected",
            ),
            (
                "/pricing?status_error=unavailable&ref=abcd1234",
                "<code>abcd1234</code>",
            ),
        ] {
            let (_, err_html) = render_ssr_for_test_with_release(
                uri,
                legal.clone(),
                rel_with_cli.clone(),
                "https://s3nomi.net",
            )
            .await;
            assert!(err_html.contains("role=\"alert\""), "uri={uri}");
            assert!(err_html.contains(snippet), "uri={uri} missing {snippet}");
        }
    }

    #[cfg(feature = "ssr")]
    #[tokio::test]
    async fn binary_gib_quota_labels_clarification_and_cycle_math_render_across_routes() {
        let legal = crate::legal::LegalConfig::default();

        // Positive & negative unit checks across `/`, `/pricing`, `/faq`, `/welcome`, and `404`
        for (uri, expected_status, expected_gib_snippets) in [
            (
                "/",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB per month (100 GiB per year)",
                    "8.4 GiB/month (100 GiB/year)",
                    "10 GiB top-ups",
                ],
            ),
            (
                "/pricing",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB per month (100 GiB per year)",
                    "10 GiB top-ups",
                    "10–100 GiB",
                    "1,073,741,824 bytes",
                    "1.074 GB",
                    "<code>GB</code>",
                ],
            ),
            (
                "/faq",
                axum::http::StatusCode::OK,
                vec![
                    "8.4 GiB/month and 100 GiB/year",
                    "10–100 GiB",
                    "1,073,741,824 bytes",
                    "1.074 GB",
                    "92.4 GiB",
                    "7.6 GiB",
                    "331–365",
                ],
            ),
            (
                "/welcome",
                axum::http::StatusCode::OK,
                vec!["10–100 GiB top-up"],
            ),
            (
                "/does-not-exist-5-5",
                axum::http::StatusCode::NOT_FOUND,
                vec![],
            ),
        ] {
            let (status, html) =
                render_ssr_for_test(uri, legal.clone(), "https://s3nomi.net").await;
            assert_eq!(status, expected_status, "uri={uri}");
            for snippet in expected_gib_snippets {
                assert!(
                    html.contains(snippet),
                    "uri={uri} expected positive snippet {snippet:?}"
                );
            }
            for mislabelled in ["8.4 GB", "100 GB", "10 GB", "50 GB"] {
                assert!(
                    !html.contains(mislabelled),
                    "uri={uri} must not contain mislabelled storage unit {mislabelled:?}"
                );
            }
        }
    }
}
