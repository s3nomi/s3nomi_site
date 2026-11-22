use crate::docs::Docs;
use crate::download::{Download, WelcomeAppQuickstart};
use crate::legal::{Privacy, Terms};
use leptos::prelude::*;
use leptos_meta::{Link, Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    SsrMode, StaticSegment,
    components::{A, Route, Router, Routes},
    hooks::use_query_map,
};

pub const PRICE_USD: u32 = 89;
pub const QUOTA_GB: u32 = 100;
pub const MONTHLY_QUOTA_GB: &str = "8.4";
pub const TOPUP_PRICE_USD: u32 = 10;
pub const TOPUP_QUOTA_GB: u32 = 10;

const HOME_CLI_SNIPPET: &str = r#"export AWS_ENDPOINT_URL="https://YOUR-ENDPOINT"
# encrypt first: the gateway rejects plaintext
age -p -o backup.tar.enc backup.tar
aws s3 cp backup.tar.enc s3://my-bucket/
aws s3api put-bucket-versioning --bucket my-bucket \
  --versioning-configuration Status=Enabled
aws s3 ls s3://my-bucket/"#;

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

/// Emits SSR-to-WASM configuration `<meta>` tags as a single grouped view node so `<head>` stays
/// strictly below `tachys`'s 16-child tuple limit (preventing `view!` from auto-boxing `<MetaTags />`
/// into `AnyView`, which breaks `SsrMode::Async` `<Suspense>` stream flushing on `/welcome`).
#[component]
fn HydrationConfigMetas() -> impl IntoView {
    let legal = crate::legal::active_legal_config();
    let site_origin = crate::legal::active_site_origin();
    let app_rel = crate::download::active_app_release_config();
    view! {
        <meta name=crate::legal::META_LEGAL_COMPANY content=legal.company_name />
        <meta name=crate::legal::META_LEGAL_ADDRESS content=legal.company_address />
        <meta name=crate::legal::META_LEGAL_STATE content=legal.governing_state />
        <meta name=crate::legal::META_LEGAL_EMAIL content=legal.contact_email />
        <meta name=crate::legal::META_SITE_URL content=site_origin />
        <meta name=crate::download::META_WEB_APP_URL content=app_rel.web_app_url />
        <meta name=crate::download::META_RELEASES_URL content=app_rel.releases_base_url />
        <meta name=crate::download::META_APP_VERSION content=app_rel.app_version />
        <meta
            name=crate::download::META_IOS_URL
            content=app_rel.ios_app_url.unwrap_or_default()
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

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();

    view! {
        <Stylesheet id="leptos" href="/pkg/s3nomi_site.css" />
        <Link rel="icon" href="/favicon.svg" type_="image/svg+xml" />

        <a class="skip-link" href="#main">"Skip to main content"</a>
        <Router>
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
                stroke="var(--snake-tongue, #ff6b9d)"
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
                <a class="brand" href="/" aria-label="S3nomi home">
                    <S3nomiSnakeIcon />
                    <span>"S3nomi"</span>
                </a>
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
                    </ul>
                </nav>
            </div>
        </footer>
    }
}

/// Plain HTML form: works without JavaScript, handled by `POST /checkout`.
#[component]
fn CheckoutForm(#[prop(optional)] id_suffix: &'static str) -> impl IntoView {
    let _ = id_suffix;
    view! {
        <form class="checkout" method="post" action="/checkout">
            <button class="btn btn-primary btn-lg" type="submit">
                {format!("Get {QUOTA_GB} GB/yr ({MONTHLY_QUOTA_GB} GB/mo) — ${PRICE_USD}/year")}
            </button>
            <p class="fine">
                "Secure checkout by Stripe. Renews yearly; cancel any time. Need extra room? "
                {format!("Add {TOPUP_QUOTA_GB} GB top-ups for ${TOPUP_PRICE_USD}. ")}
                "By subscribing you agree to the "
                <a href="/terms">"Terms"</a>" and "<a href="/privacy">"Privacy Policy"</a>"."
            </p>
        </form>
    }
}

/// Plain HTML form for a one-time $10 / 10 GB top-up associated with an existing `AWS_ACCESS_KEY_ID`,
/// handled by `POST /checkout/topup`.
#[component]
fn TopupCheckoutForm() -> impl IntoView {
    view! {
        <form class="checkout topup-form" method="post" action="/checkout/topup">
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
                    pattern="AKIA[A-Za-z0-9]{12,32}"
                    placeholder="AKIA..."
                    autocomplete="off"
                    spellcheck="false"
                />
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
                    maxlength="64"
                    placeholder="Optional 40-character secret key"
                    autocomplete="off"
                />
            </div>
            <button class="btn btn-ghost btn-lg" type="submit">
                {format!("Add {TOPUP_QUOTA_GB} GB top-up — ${TOPUP_PRICE_USD}")}
            </button>
            <p class="fine">
                {format!(
                    "One-time Stripe checkout for existing subscribers. Applies {TOPUP_QUOTA_GB} GB directly to the account \
                     owning your AWS_ACCESS_KEY_ID (both current month's allowance and annual total) and carries over until \
                     exhausted or the end of your annual term. Subject to the "
                )}
                <a href="/terms">"Terms"</a>" and "<a href="/privacy">"Privacy Policy"</a>"."
            </p>
        </form>
    }
}

#[component]
fn Home() -> impl IntoView {
    view! {
        <PageMeta
            title="S3nomi — private S3 storage that funds verifiable infrastructure"
            description="S3-compatible, client-side-encrypted storage on the Autonomi network. $89/year for 8.4 GB/month (100 GB/year) with $10/10 GB top-ups, funding a formally verified seL4 node."
            canonical_path="/"
        />
        <section class="hero">
            <div class="wrap hero-grid">
                <div>
                    <p class="eyebrow">"S3-compatible · Zero-knowledge · Autonomi network"</p>
                    <h1>"Private storage that funds infrastructure built to be "<em>"verified"</em>"."</h1>
                    <p class="lead">
                        {format!(
                            "${PRICE_USD}/year for {MONTHLY_QUOTA_GB} GB per month ({QUOTA_GB} GB per year), with ${TOPUP_PRICE_USD}/{TOPUP_QUOTA_GB} GB top-ups. \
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
                        <li>{format!("{MONTHLY_QUOTA_GB} GB/month ({QUOTA_GB} GB/year) storage quota")}</li>
                        <li>{format!("${TOPUP_PRICE_USD} per {TOPUP_QUOTA_GB} GB top-ups whenever you need more")}</li>
                        <li>"Full S3 API with versioning, multipart & zero-cost CopyObject"</li>
                        <li>"Desktop, mobile & web app with built-in Code Vault"</li>
                        <li>"Decentralized disaster recovery from the network"</li>
                        <li>"Funds our 7-layer Lean 4 & seL4 MCS verification stack"</li>
                    </ul>
                    <p class="fine">"About $7.42 a month, billed annually. No automatic overage fees."</p>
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
                            "Files are encrypted on your device before upload. The gateway inspects \
                             AWS CSE headers, Shannon entropy (≥ 7.9 bits/byte), and magic bytes across \
                             146 file types—rejecting unencrypted uploads with "<code>"AccessDenied"</code>"."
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
                            "Small encrypted objects (≤ 18 MB) are packed into ~18 MiB containers and \
                             dispersed across the Autonomi peer-to-peer network, while larger objects \
                             stream directly without sitting in one company's data center."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Rebuildable after a disaster"</h3>
                        <p>
                            "Every object write, version, delete marker, and bucket update is committed \
                             as an encrypted, authenticated block in an on-network recovery chain so the \
                             entire Fjall LSM-tree index can be cold-rebuilt if our servers are lost."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Zero tracking, zero-copy client"</h3>
                        <p>
                            "This site sets no tracking cookies, and "<code>"s3nomi_app"</code>" has zero \
                             analytics or telemetry. Its pure-Rust core encrypts files in-place with \
                             ChaCha20-Poly1305 and streams straight from disk without Dart heap copies."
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
                    <p>"After checkout you receive an endpoint, an access key and a secret."</p>
                    <pre tabindex="0" aria-label="Example AWS CLI commands"><code>{HOME_CLI_SNIPPET}</code></pre>
                    <p class="fine">
                        "Building on S3nomi? Read about "<a href="/docs">"out-of-band reads and the manifest API"</a>"."
                    </p>
                </article>
                <article class="panel">
                    <h3>"2. The S3nomi app"</h3>
                    <p>
                        "A cross-platform Flutter + Rust client for Linux, macOS, Windows, Web, Android, \
                         and iOS. It derives 256-bit keys from your passphrase and "<code>"Tenant ID"</code>
                        " via 64 MiB Argon2id v0x13 ("<code>"s3nomi-v3-argon2id-tenant-salt"</code>
                        ") and per-object keyed BLAKE3 subkeys, encrypts in-place with 8 MiB STREAM \
                         ChaCha20-Poly1305 ("<code>"S3N\\x03"</code>
                        "), and runs recursive folder transfers on background isolates."
                    </p>
                    <p class="fine">
                        "Switch between fast spooled uploads and synchronous Autonomi commits, and \
                         inspect the gateway's source code inside the built-in pixel-streaming DRM Code Vault."
                    </p>
                    {
                        let web_url = crate::download::active_app_release_config().web_app_url;
                        view! {
                            <div class="cta-row">
                                <a class="btn btn-primary" href="/download">"Download the app"</a>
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
                     verification pipeline with mechanical anti-reward-hacking gates—and to open-source \
                     the "<code>"s3nomi"</code>" gateway at 2,000 subscribers."
                </p>
                <a class="btn btn-ghost" href="/mission">"Read the mission"</a>
            </div>
        </section>
    }
}

#[component]
fn Pricing() -> impl IntoView {
    let query = use_query_map();
    let failed = move || query.read().get("error").is_some();
    let invalid_topup_key = move || {
        query
            .read()
            .get("topup_error")
            .is_some_and(|v| v == "invalid_key")
    };
    // Support reference from the failed checkout; only a short alphanumeric id is shown.
    let reference = move || {
        query.read().get("ref").filter(|r| {
            !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };

    view! {
        <PageMeta
            title="Pricing — S3nomi"
            description="Simple S3nomi storage pricing: $89/year for 8.4 GB/month (100 GB/year) on the Autonomi network, plus optional $10 / 10 GB top-ups with zero surprise overages."
            canonical_path="/pricing"
        />
        <section class="wrap section narrow">
            <h1>"Simple pricing. Top up only when you need to."</h1>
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
            <Show when=invalid_topup_key>
                <p class="alert" role="alert">
                    "Please enter a valid, active S3 Access Key ID ("<code>"AKIA..."</code>") before purchasing a top-up. Nothing was charged."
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
                    <li>{format!("{MONTHLY_QUOTA_GB} GB per month ({QUOTA_GB} GB per year) storage quota")}</li>
                    <li>"Monthly counter resets automatically every 30 days"</li>
                    <li>"S3-compatible API (path-style) with Bucket Versioning & Multipart Uploads"</li>
                    <li>"Zero-cost server-side CopyObject & convergent chunk deduplication credits"</li>
                    <li>"Uncommitted local spool deletes and rapid overwrites refund quota in full"</li>
                    <li>"SigV4, presigned URL, API key, or Bearer token authentication"</li>
                    <li>
                        <a href="/download">"S3nomi app"</a>
                        " for Linux, macOS, Windows, Web, Android & iOS (with Code Vault)"
                    </li>
                    <li>"Per-account isolation, token-bucket rate limiting & decentralized DR chain"</li>
                </ul>
                <CheckoutForm />
            </div>

            <div class="price-card standalone">
                <h2>{format!("Need extra room? ${TOPUP_PRICE_USD} / {TOPUP_QUOTA_GB} GB top-ups")}</h2>
                <p class="price">
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount">{TOPUP_PRICE_USD}</span>
                    <span class="per">{format!(" per {TOPUP_QUOTA_GB} GB top-up")}</span>
                </p>
                <ul class="ticks">
                    <li>{format!("Applies {TOPUP_QUOTA_GB} GB directly to your current month's allowance (and annual total)")}</li>
                    <li>"Unused top-up capacity carries over month to month until exhausted or the end of your annual term"</li>
                    <li>"No surprise overages: writes simply pause at your cap until your 30-day reset or top-up"</li>
                </ul>
                <TopupCheckoutForm />
            </div>

            <p class="fine">
                "Pricing is provisional while we are in early access. Existing subscribers keep their rate for the term they paid for."
            </p>
        </section>
    }
}

#[component]
fn Mission() -> impl IntoView {
    view! {
        <PageMeta
            title="Mission — S3nomi"
            description="How S3nomi subscriptions fund bigger_picture and ant-node-sel4: our 7-layer Lean 4 and seL4 MCS formal verification stack and 2,000-subscriber open-source goal."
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

            <h2>"1. The gateway ("<code>"s3nomi"</code>") and client ("<code>"s3nomi_app"</code>") today"</h2>
            <p>
                "Before asking anyone to fund long-term verification research, we built a \
                 production-grade S3-to-Autonomi storage stack that stands on its own:"
            </p>
            <ul class="ticks">
                <li>
                    <strong>"Lock-free actor gateway on Fjall ("<code>"s3nomi"</code>")."</strong>
                    " Built in Rust (Edition 2024) on an embedded 14-keyspace Fjall LSM-tree engine \
                     with zero "<code>"Arc<Mutex>"</code>" locks in the request or upload paths. \
                     A dedicated "<code>"QuotaActor"</code>" enforces the 8.4 GiB/month (30-day \
                     auto-reset) and 100 GiB/year quotas, credits convergent "<code>"self_encryption"</code>" \
                     chunk deduplication back to your quota upon commit, coalesces rapid uncommitted \
                     overwrites in the local NVMe spool under default "<code>"EconomicCoalesced"</code>" \
                     bucket versioning (with opt-in "<code>"StrictS3"</code>" mode), clones committed \
                     objects via server-side "<code>"CopyObject"</code>" at only the 32 KiB metadata DR \
                     floor, and batches objects ≤ 18 MB into ~18 MiB containers. Payloads are inspected \
                     for AWS CSE headers, Shannon entropy (≥ 7.9 bits/byte), and 146 plaintext MIME \
                     signatures (including inner-stream extraction for encrypted "<code>".7z"</code>", "
                    <code>".pdf"</code>", RAR4/5, Office "<code>"EncryptedPackage"</code>", WinZip-AES, \
                     CMS, and "<code>"age"</code>" containers). Tested across 425 unit tests with >95.7% \
                     branch coverage plus red-team, disaster-recovery, and "<code>"storm"</code>" load suites."
                </li>
                <li>
                    <strong>"Zero-copy cross-platform client ("<code>"s3nomi_app"</code>")."</strong>
                    " A pure-Rust domain core paired with native Material 3, Cupertino, and Fluent UI \
                     Flutter shells across Linux, macOS, Windows, Web, Android, and iOS. Files are \
                     encrypted in-place with 8 MiB STREAM ChaCha20-Poly1305 ("<code>"S3N\\x03"</code>
                    ") using 64 MiB tenant-salted Argon2id v0x13 master keys and per-object keyed BLAKE3 \
                     subkeys, then streamed straight from disk to S3 without copying file bytes through \
                     the Dart VM heap. It ships with 6 WCAG 2.1 AAA contrast presets (≥ 7.0:1 up to \
                     21.0:1), verified 2.0× dynamic text scaling, background-isolate recursive folder \
                     transfers, and a pixel-streaming DRM Code Vault ("
                    <a href="/download">"download or launch Web Vault"</a>")."
                </li>
            </ul>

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
                "In "<code>"bigger_picture"</code>", truth flows strictly top-down, and "
                <strong>"changing the question is mechanically separated from proving the answer"</strong>": \
                 every dependency ("<code>"Veil"</code>", "<code>"Vermilion"</code>" with its "
                <code>"cvc5"</code>"/"<code>"smt"</code>" tactic rung intact, "<code>"Cslib"</code>" "
                <code>"v4.33.0"</code>", "<code>"Mathlib"</code>" "<code>"v4.33.0"</code>", "
                <code>"Loom"</code>", "<code>"VerifiedHAMT"</code>", and unified "<code>"lean-smt"</code>") \
                 is locked by git commit and diff hash under Gate "<code>"G0"</code>"; Gate "
                <code>"G1"</code>" inspects the compiled "<code>"Lean.Environment"</code>" via "
                <code>"Lean.collectAxioms"</code>" to forbid "<code>"sorry"</code>", "<code>"admit"</code>", "
                <code>"native_decide"</code>", or custom axioms across every declaration; and Gate "
                <code>"G2"</code>" hashes the kernel-elaborated types and bodies of every specification \
                constant and headline theorem into "<code>"statements.sha"</code>" so an agent can \
                never silently weaken a definition during proving."
            </p>

            <h2>"3. What is mathematically proved today in "<code>"bigger_picture"</code></h2>
            <p>
                "Today, "<code>"bigger_picture"</code>" compiles all 7 dependency libraries and "
                <strong>"8,563 kernel-checked declarations"</strong>" with "
                <strong>"215 headline theorems"</strong>" depending solely on Lean 4's three standard \
                 foundational axioms ("<code>"propext"</code>", "<code>"Classical.choice"</code>", "
                <code>"Quot.sound"</code>"):"
            </p>
            <ul class="ticks">
                <li>
                    <strong>"Layer 1 — OS-agnostic "<code>"Veil"</code>" protocol & byte-level "<code>"ant-protocol"</code>" wire specification ("<code>"BiggerPicture/Protocol/"</code>")."</strong>
                    " Formalizes the 4-phase Autonomi protocol ("<code>"AutonomiNetworkSpec"</code>", "
                    <code>"PointerProtocol"</code>", "<code>"ChunkAndQuoteProtocol"</code>", "
                    <code>"WorkerRpcAndPaymentProtocol"</code>", "<code>"VeilRefinement"</code>") and \
                     its byte-level wire representation ("<code>"AntProtocolWireSpec.lean"</code>") \
                     aligned with "<code>"ant-protocol"</code>" and "<code>"evmlib-0.10.0"</code>": \
                     ADR-0004 storage commitments and 256-bit quadratic pricing ("
                    <code>"PRICE_BASELINE_WEI = 3,906,250,000,000,000"</code>", "
                    <code>"PRICE_COEFFICIENT_WEI = 35,156,250,000,000,000"</code>", "
                    <code>"PRICING_DIVISOR = 6000"</code>"), baseline quotes, ADR-0008/ADR-0013 \
                     resolve-before-pay settlement, 3× tie-aware 7-quote median "
                    <code>"SingleNodePayment"</code>" and 16-candidate "<code>"MerklePayment"</code>" \
                     verification (SHA3-256 Merkle branch folds, Keccak256 quote hashes, little-endian \
                     signable bytes, and "<code>"2^depth"</code>" batch pricing), per-write "
                    <code>"paymentVerified"</code>" reset and "<code>"expectedStateId"</code>" binding, \
                     ADR-0016/ADR-0018 mutable-pointer CRDT convergence ("
                    <code>"FINAL_COUNTER = u64::MAX"</code>" immutability, "<code>"Reverse"</code>" \
                     33-byte target tie-breaking, and 7-replica close-group equivocating final-state \
                     fork retention), multi-address storage maps ("<code>"XorName ↦ RecordState"</code>" \
                     binding "<code>"committedKeyCount"</code>" to actual stored record cardinality), \
                     canonical "<code>"postcard"</code>" ULEB128 varint codecs ("
                    <code>"StorageCommitment"</code>", all 14 "<code>"ChunkMessage"</code>" discriminants, \
                     and all 11 "<code>"ProtocolError"</code>" discriminants), full "
                    <code>"rmp_serde"</code>" MessagePack AST codecs for payment proofs, 5,303-byte \
                     ML-DSA-65 pointer round-trip theorems, and forward simulations ("
                    <code>"byte_level_protocol_refines_veil_spec"</code>", "
                    <code>"byte_multi_address_protocol_refines_veil_spec"</code>") plus 3 proved \
                     spec-hazard refutation counterexamples."
                </li>
                <li>
                    <strong>"Layer 2 — Mixed-Criticality Multikernel Microkit & seL4 MCS ("<code>"AARCH64"</code>") specification ("<code>"BiggerPicture/Bridge/"</code>")."</strong>
                    " Modeled in "<code>"Cslib.LTS"</code>" ("<code>"L4vTypes.lean"</code>", "
                    <code>"L4vOperations.lean"</code>", "<code>"L4vMultikernelModel.lean"</code>", "
                    <code>"L4vMultikernelLTS.lean"</code>") with zero Layer 1 imports in the machine \
                     model (enforced by Gate "<code>"G2"</code>"). Formalizes the "
                    <strong>"seL4 MCS ("<code>"origin/rt"</code>", "<code>"CONFIG_KERNEL_MCS = 1"</code>")"</strong>" \
                     kernel (first-class "<code>"SchedContext"</code>" sliding-window sporadic/periodic \
                     refills, budget accounting, release queues, "<code>"SchedContext"</code>" call-stack \
                     donation, first-class "<code>"Reply"</code>" objects, 5-slot TCB layout with direct \
                     "<code>"faultHandler"</code>" and "<code>"timeoutHandler"</code>" capabilities, all \
                     11 MCS syscalls including "<code>"SysNBSendRecv"</code>" and "<code>"SysReplyRecv"</code>", \
                     and 4-level recursive AARCH64 "<code>"pt_walk_lookup"</code>" VSpace translation) \
                     together with "<strong>"seL4 Microkit 2.3.x + Multikernel"</strong>" (Monitor and \
                     512-slot Protection Domain CSpace geometry, passive-PD "
                    <code>"seL4_SchedContext_Bind"</code>" initialization, "<code>"libmicrokit"</code>" \
                     deferred signal coalescing, "<code>"noGrantOnEndpointsAndReplies"</code>" proving \
                     unconditional static CSpace capability immutability across all IPC, 9 hardware-isolated \
                     carrels across "<code>"Pacer"</code>", "<code>"SerialDriver"</code>", "
                    <code>"AntNodeSupervisor"</code>", "<code>"BlockDriver"</code>", "
                    <code>"BlockVirt"</code>", "<code>"PqcWorker"</code>", "<code>"PointerWorker"</code>", "
                    <code>"KademliaWorker"</code>", and "<code>"ArmVmm"</code>", 4 KiB cross-core GIC SGI \
                     doorbell page propagation, and 256-bit "<code>"Word256"</code>" + byte-slice shared \
                     memory). Clearly separates the unconstrained OS kernel ("
                    <code>"pureMultikernelOSLTS"</code>", preserving "<code>"DomainSepInv"</code>", \
                     VSpace isolation, and 8-byte "<code>"AlignedWordCoherent"</code>") from the \
                     carrel-contract transition system ("<code>"multikernelLTS"</code>"), proving forward \
                     simulations into both Layer 1 ("<code>"multikernel_refines_autonomi_veil_spec"</code>" \
                     and "<code>"multikernel_refines_byte_level_autonomi_spec"</code>"), a concrete \
                     initial multikernel state witness ("
                    <code>"concreteInitialMultikernelState_satisfies_multikernelInit"</code>"), and an \
                     11-step end-to-end execution trace theorem ("
                    <code>"multikernel_end_to_end_sat_trace"</code>") across all 4 protocol worker \
                     carrels via real user-mode VSpace stores ("<code>"do_user_op"</code>")."
                </li>
            </ul>

            <h2>"4. What remains to be built (Layers 2–6)"</h2>
            <p>
                "We are just as transparent about what is not finished yet. In "
                <code>"bigger_picture"</code>", only Layers 1 and 2 exist today; the clean-rewrite "
                <code>"ant-node-sel4"</code>" implementation in Layers 3–6 is the active engineering \
                 work your subscription helps fund:"
            </p>
            <ul class="ticks">
                <li>
                    <strong>"Pre-freeze Layer 2 shared-memory fidelity items ("<code>"TODO.md"</code>" 2.46–2.49 & 2.20)."</strong>
                    " Splitting the shared status page ("<code>"0x9000_0000"</code>") into per-worker \
                     writable status pages ("<code>"isPqcWorkerShmPAddr"</code>", etc.) rather than \
                     global "<code>"syncCarrelProtocolPage"</code>" broadcast, switching "
                    <code>"readByteSliceShm"</code>"/"<code>"writeByteSliceShm"</code>" from an \
                     8-byte-per-byte stride ("<code>"base + 8 * i"</code>") to packed 8-bytes-per-"
                    <code>"Word64"</code>" matching contiguous Rust DMA slices, bridging Layer 2 to the \
                     multi-address storage map ("<code>"byteMultiAddressSystem"</code>"), and tracking \
                     a persistent spent-quote anti-replay set in shared memory."
                </li>
                <li>
                    <strong>"Layers 3–6 — Clean-rewrite "<code>"ant-node-sel4"</code>" under Gate "<code>"G4"</code>"."</strong>
                    " Extracting "<code>".sysml"</code>" architecture definitions from Layer 2 into "
                    <strong>"Sireum HAMR"</strong>" to auto-generate "<code>"microkit.system"</code>" XML \
                     and Rust component stubs with GUMBO contracts (Layer 3); implementing pure sequential "
                    <strong>"Verus"</strong>" functions for full NIST FIPS 204 ML-DSA-65 ("
                    <code>"libcrux"</code>"), BLAKE3 ("<code>"hash"</code>" and "<code>"derive_key"</code>"), \
                     "<code>"vest"</code>"/"<code>"postcard"</code>"/"<code>"rmp_serde"</code>" wire \
                     codecs, quadratic pricing, and pointer ordering (Layer 5); implementing the 9-carrel "
                    <strong>"Verus"</strong>" "<code>"tokenized_state_machine!"</code>" orchestrator and \
                     real hardware drivers (Layer 6); and extracting Layers 5 & 6 to Lean 4 via "
                    <strong>"Vermilion"</strong>" ("<code>"vermilion_direct"</code>" + "
                    <code>"vrml_gen"</code>" + "<code>"vrml_ladder"</code>", Layer 4) to discharge the \
                     6 "<code>".protocolStep"</code>" shared-memory contracts on top of "
                    <code>"pureMultikernelOSLTS"</code>"."
                </li>
            </ul>
            <p class="fine">
                "This is active formal-methods engineering work, not a finished node binary, and it is \
                 not certified under any formal assurance scheme such as Common Criteria. We'd rather \
                 be rigorous and upfront about every layer than oversell it."
            </p>

            <h2>"5. Growing the Autonomi network (and our 2,000-subscriber open-source goal)"</h2>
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
                "Today, subscribers can inspect all 42 "<code>"s3nomi"</code>" gateway source, test, \
                 and benchmark files directly inside "<code>"s3nomi_app"</code>"'s built-in Code Vault. \
                 Once S3nomi reaches "<strong>"2,000 active paying subscribers"</strong>", we intend \
                 to release the full "<code>"s3nomi"</code>" gateway server source code under a \
                 permissive open-source license ("<code>"MIT OR Apache-2.0"</code>") so anyone can \
                 self-host the entire stack alongside the verified seL4 node."
            </p>

            <h2>"How the funding works"</h2>
            <p>
                "You're buying storage first, and S3nomi stands on its own as a service. After \
                 payment processing, Autonomi network storage commits, hosting and operating costs, \
                 we intend to direct net proceeds to engineering time on "<code>"bigger_picture"</code>" \
                 and "<code>"ant-node-sel4"</code>". It's our intention rather than a contract, as \
                 the "<a href="/terms#funding">"Terms"</a>" explain."
            </p>
            <p>
                <a class="btn btn-primary" href="/pricing">"Get storage, fund the work"</a>
            </p>
        </section>
    }
}

#[component]
fn Faq() -> impl IntoView {
    view! {
        <PageMeta
            title="FAQ — S3nomi"
            description="Frequently asked questions about S3nomi client-side encryption, Autonomi storage durability, 8.4 GB/month and 100 GB/year quotas, top-ups, and billing."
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
                        "Anything that speaks S3: the AWS CLI, rclone, SDKs for most languages, and "
                        <a href="/download">"our cross-platform client ("<code>"s3nomi_app"</code>")"</a>
                        " for Linux, macOS, Windows, Web, Android, and iOS. Supports standard bucket and \
                         object CRUD, Bucket Versioning, server-side "<code>"CopyObject"</code>
                        ", and Multipart Uploads. The app handles encryption for you; with other S3 tools, \
                         you encrypt files on your side before uploading."
                    </p>
                </details>
                <details>
                    <summary>"Why was my plaintext upload rejected?"</summary>
                    <p>
                        "By design. The gateway only accepts data that is already encrypted on your \
                         side (non-empty AWS client-side encryption headers/metadata, or ciphertext \
                         with Shannon entropy ≥ 7.9 bits/byte). It also inspects magic bytes and \
                         structural headers across 146 file types—rejecting unencrypted PDFs, Office \
                         docs, archives, databases, and media files with "<code>"AccessDenied"</code>" \
                         while verifying the inner ciphertext of encrypted containers ("<code>".7z"</code>", \
                         password-protected "<code>".pdf"</code>", encrypted RAR4/5, Office "
                        <code>"EncryptedPackage"</code>", WinZip-AES "<code>".zip"</code>", "
                        <code>".odt"</code>"/"<code>".epub"</code>", CMS, and "<code>"age"</code>"). \
                         The S3nomi app encrypts every file automatically with ChaCha20-Poly1305."
                    </p>
                </details>
                <details>
                    <summary>"Can you recover my files if I lose my passphrase or key?"</summary>
                    <p>
                        "No, and that's the point. We never see your keys or vault passphrase, so \
                         nobody can recover or decrypt the data for you. If you use "
                        <code>"s3nomi_app"</code>
                        ", remember that its v3 vault derives your Argon2id master key salt from your \
                         exact case-sensitive "<code>"Tenant ID"</code>" ("<code>"cus_..."</code>
                        "), so back up both your "<code>"Tenant ID"</code>
                        " and your Master Passphrase together (see "
                        <a href="/download#setup">"Connection & Vault setup"</a>")."
                    </p>
                </details>
                <details>
                    <summary>"What can you see about my account?"</summary>
                    <p>
                        "Not your file contents. We do see bucket and object names, version IDs, \
                         sizes, custom metadata headers, and timestamps, because the gateway needs \
                         them to run your index and quotas. See the "
                        <a href="/privacy">"Privacy Policy"</a>" for details."
                    </p>
                </details>
                <details>
                    <summary>"Is my upload instantly durable?"</summary>
                    <p>
                        "By default, uploads are written to a local NVMe spool, batched into ~18 MiB \
                         containers (for files ≤ 18 MB), and committed to the Autonomi network in \
                         the background. If you want the request to wait until the network has \
                         committed the data and return "<code>"autonomi://"</code>" coordinates \
                         immediately, send "<code>"x-s3nomi-sync: true"</code>" (or "
                        <code>"?sync=true"</code>") on "<code>"PutObject"</code>", "
                        <code>"CopyObject"</code>", or "<code>"CompleteMultipartUpload"</code>" \
                         (note that standalone synchronous uploads bypass container batching and \
                         carry a 12 MiB minimum quota floor)."
                    </p>
                </details>
                <details>
                    <summary>"How do the 8.4 GB/month and 100 GB/year limits (and $10/10 GB top-ups) work?"</summary>
                    <p>
                        {format!(
                            "Your ${PRICE_USD}/year subscription includes {QUOTA_GB} GB of storage per year, \
                             paced at {MONTHLY_QUOTA_GB} GB per month. Your monthly usage counter resets \
                             automatically every 30 days from your subscription start date. Each batched \
                             object upload has a 16 KiB minimum billable floor, standalone synchronous \
                             uploads carry a 12 MiB floor, and metadata disaster-recovery operations \
                             (such as server-side CopyObject of a committed object or Delete Marker \
                             creation) carry a 32 KiB floor. If you reach your {MONTHLY_QUOTA_GB} GB \
                             monthly cap or {QUOTA_GB} GB annual cap, further writes are refused while \
                             reads and deletes keep working—there are never surprise automatic overage \
                             charges. Whenever you need extra room, you can add a ${TOPUP_PRICE_USD} / \
                             {TOPUP_QUOTA_GB} GB top-up on the "
                        )}
                        <a href="/pricing">"Pricing page"</a>
                        ", which applies 10 GB directly to your current month (and annual total) and carries over any unused balance across subsequent months until exhausted or the end of your annual term."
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
                <details>
                    <summary>"How do I pay and cancel?"</summary>
                    <p>
                        {format!(
                            "Billing runs through Stripe at ${PRICE_USD} per year (with optional \
                             ${TOPUP_PRICE_USD} per {TOPUP_QUOTA_GB} GB top-ups). The annual plan \
                             renews yearly, and you can cancel any time. Access continues until the \
                             end of the 365-day term you paid for."
                        )}
                    </p>
                </details>
                <details>
                    <summary>"Where does my money go?"</summary>
                    <p>
                        "To running the service and paying Autonomi network storage commitments, and, \
                         as we intend, to developing our formally verified seL4 MCS Autonomi node ("
                        <code>"bigger_picture"</code>" and "<code>"ant-node-sel4"</code>") and \
                         open-sourcing the "<code>"s3nomi"</code>" gateway at 2,000 subscribers. \
                         Read the "<a href="/mission">"mission"</a>"."
                    </p>
                </details>
            </div>
        </section>
    }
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
        }
    }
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
    let client_rate_key = use_context::<axum::http::request::Parts>().map(|parts| {
        parts
            .extensions
            .get::<crate::stripe::ClientRateKey>()
            .map(|k| k.0.clone())
            .unwrap_or_else(|| {
                let peer = parts
                    .extensions
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0);
                crate::stripe::extract_client_rate_key(&parts.headers, peer)
            })
    });

    let view = match crate::orders::resolve_order_status(
        &cfg,
        &queue,
        &lookup_guard,
        allow_admin_recovery,
        &session_id,
        client_rate_key.as_deref(),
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
        crate::orders::OrderStatusResolution::Provisioned(meta) => WelcomeOrderView {
            status: "provisioned".into(),
            order_type: meta.order_type,
            tenant_id: meta.tenant_id,
            bucket: meta.bucket,
            access_key: meta.access_key,
            secret_claimable: meta.secret_claimable,
            secret_key_claimed: meta.secret_key_claimed,
            endpoint_url: meta.endpoint_url,
            quota_gb: meta.quota_gb,
            monthly_quota_bytes: meta.monthly_quota_bytes,
            yearly_quota_bytes: meta.yearly_quota_bytes,
        },
        crate::orders::OrderStatusResolution::Failed => WelcomeOrderView {
            status: "failed".into(),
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
            if let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::TOO_MANY_REQUESTS);
                if let Ok(hv) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
                    resp.insert_header(axum::http::header::RETRY_AFTER, hv);
                }
            }
            WelcomeOrderView {
                status: "rate_limited".into(),
                quota_gb: retry_after_secs.max(1),
                ..Default::default()
            }
        }
        crate::orders::OrderStatusResolution::TemporaryError => {
            if let Some(ref resp) = resp_opts {
                resp.set_status(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                resp.insert_header(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("5"),
                );
            }
            WelcomeOrderView {
                status: "temporarily_unavailable".into(),
                ..Default::default()
            }
        }
    };
    Ok(view.into_vec())
}

pub fn format_gib(bytes: i64) -> String {
    let gib = (bytes.max(0) as f64) / (1024.0 * 1024.0 * 1024.0);
    format!("{gib:.1} GB ({bytes} bytes)")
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
    let order_res = Resource::new(session_id, |sid| async move {
        get_welcome_order_view(sid).await
    });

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
                    match order_res.get().map(|r| r.map(|v| WelcomeOrderView::from_vec(&v))) {
                        Some(Ok(order)) if order.status == "provisioned" && order.order_type.eq_ignore_ascii_case("topup") => {
                            view! {
                                <h1>"Storage Quota Top-Up Confirmed"</h1>
                                <p class="lead">
                                    {format!("+{0} GB has been added to your S3nomi account.", order.quota_gb)}
                                </p>
                                <div class="creds-card">
                                    <h2>"Updated Quota Summary"</h2>
                                    <dl class="creds-grid">
                                        {(!order.access_key.is_empty()).then(|| view! {
                                            <dt>"AWS_ACCESS_KEY_ID"</dt>
                                            <dd><code>{order.access_key.clone()}</code></dd>
                                        })}
                                        <dt>"Tenant ID"</dt>
                                        <dd><code>{order.tenant_id.clone()}</code></dd>
                                        <dt>"Added Top-Up"</dt>
                                        <dd>{format!("+{} GB", order.quota_gb)}</dd>
                                        <dt>"Monthly Quota Cap"</dt>
                                        <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                        <dt>"Annual Quota Cap"</dt>
                                        <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                    </dl>
                                    <p class="fine">
                                        "Your existing S3 Access Key ID and Secret Access Key remain active. Unused top-up capacity carries over month to month until exhausted or the end of your annual term."
                                    </p>
                                </div>
                                <p>
                                    <a class="btn btn-primary" href="/download">"Open S3nomi App / Web Vault"</a>
                                    " "
                                    <a class="btn btn-ghost" href="/">"Back to home"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "provisioned" && (order.order_type.eq_ignore_ascii_case("renewal") || order.order_type.eq_ignore_ascii_case("renew")) => {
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
                                            <dd><code>{order.access_key.clone()}</code></dd>
                                        })}
                                        {(!order.bucket.is_empty()).then(|| view! {
                                            <dt>"Default Bucket"</dt>
                                            <dd><code>{order.bucket.clone()}</code></dd>
                                        })}
                                        <dt>"Tenant ID"</dt>
                                        <dd><code>{order.tenant_id.clone()}</code></dd>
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
                                    <a class="btn btn-primary" href="/download">"Open S3nomi App / Web Vault"</a>
                                    " "
                                    <a class="btn btn-ghost" href="/">"Back to home"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "provisioned" && order.secret_claimable => {
                            let app_ep = order.endpoint_url.clone();
                            let app_tid = order.tenant_id.clone();
                            let app_bkt = order.bucket.clone();
                            let app_ak = order.access_key.clone();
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
                                        <dd><code>{order.access_key.clone()}</code></dd>
                                        <dt>"Default Bucket"</dt>
                                        <dd><code>{order.bucket.clone()}</code></dd>
                                        <dt>"S3 Endpoint URL"</dt>
                                        <dd><code>{order.endpoint_url.clone()}</code></dd>
                                        <dt>"S3 Region"</dt>
                                        <dd><code>"us-east-1"</code></dd>
                                        <dt>"Tenant ID"</dt>
                                        <dd><code>{order.tenant_id.clone()}</code></dd>
                                        <dt>"Monthly Quota Cap"</dt>
                                        <dd>{format_gib(order.monthly_quota_bytes)}</dd>
                                        <dt>"Annual Quota Cap"</dt>
                                        <dd>{format_gib(order.yearly_quota_bytes)}</dd>
                                    </dl>
                                    <h3>"One-Time Secret Key Claim"</h3>
                                    <form class="checkout" method="post" action="/welcome/claim-secret">
                                        <input type="hidden" name="session_id" value=sid.clone() />
                                        <input type="hidden" name="format" value="html" />
                                        <button class="btn btn-primary btn-lg" type="submit">
                                            "Reveal One-Time Secret Key"
                                        </button>
                                        <p class="fine">
                                            "Clicking this button displays your "<code>"AWS_SECRET_ACCESS_KEY"</code>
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
                                />
                                <p><a class="btn btn-ghost" href="/">"Back to home"</a></p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "provisioned" => {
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
                                                    <dd><code>{order.access_key.clone()}</code></dd>
                                                })}
                                                {(!order.bucket.is_empty()).then(|| view! {
                                                    <dt>"Default Bucket"</dt>
                                                    <dd><code>{order.bucket.clone()}</code></dd>
                                                })}
                                                {(!order.endpoint_url.is_empty()).then(|| view! {
                                                    <dt>"S3 Endpoint URL"</dt>
                                                    <dd><code>{order.endpoint_url.clone()}</code></dd>
                                                })}
                                                <dt>"S3 Region"</dt>
                                                <dd><code>"us-east-1"</code></dd>
                                                {(!order.tenant_id.is_empty()).then(|| view! {
                                                    <dt>"Tenant ID"</dt>
                                                    <dd><code>{order.tenant_id.clone()}</code></dd>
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
                                    />
                                })}
                                <p>
                                    {(!has_full_meta).then(|| view! {
                                        <a class="btn btn-primary" href="/download">"Download S3nomi App / Web Vault"</a>
                                        " "
                                    })}
                                    <a class="btn btn-ghost" href="/">"Back to home"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "awaiting_payment" => {
                            let refresh_href = format!("/welcome?session_id={sid}");
                            view! {
                                <h1>"Bank Payment Processing — Bookmark This Page"</h1>
                                <p class="alert" role="alert">
                                    "Stripe has recorded your checkout ("<code>{sid.clone()}</code>
                                    ") and is waiting for your bank transfer or debit settlement to clear. Because S3nomi is zero-knowledge and never emails your "
                                    <code>"AWS_SECRET_ACCESS_KEY"</code>
                                    ", please bookmark this exact page URL now and return once your payment settles to reveal your one-time secret key."
                                </p>
                                <p>
                                    <a class="btn btn-primary" href=refresh_href rel="external">"Check payment status"</a>
                                    " "
                                    <a class="btn btn-ghost" href="/">"Back to home"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "failed" => {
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
                                    <a class="btn btn-primary" href="/pricing">"Return to Pricing"</a>
                                    " "
                                    <a class="btn btn-ghost" href=mailto_btn>"Contact Support"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "pending" => {
                            let refresh_href = format!("/welcome?session_id={sid}");
                            view! {
                                <Meta http_equiv="refresh" content="2" />
                                <h1>"Provisioning your S3nomi account…"</h1>
                                <p class="lead">
                                    "Stripe has approved your purchase. We are generating your S3 credentials and bucket now—this page refreshes automatically every 2 seconds."
                                </p>
                                <p>
                                    <a class="btn btn-primary" href=refresh_href rel="external">"Refresh credentials now"</a>
                                </p>
                            }.into_any()
                        }
                        Some(Ok(order)) if order.status == "rate_limited" || order.status == "temporarily_unavailable" => {
                            let refresh_href = format!("/welcome?session_id={sid}");
                            view! {
                                <Meta http_equiv="refresh" content="5" />
                                <h1>"Verifying your S3nomi checkout…"</h1>
                                <p class="lead">
                                    "We are temporarily waiting on checkout verification and will retry automatically in a few seconds. Please keep this page open."
                                </p>
                                <p>
                                    <a class="btn btn-primary" href=refresh_href rel="external">"Retry verification now"</a>
                                </p>
                            }.into_any()
                        }
                        _ => {
                            view! {
                                <h1>"Thank you"</h1>
                                <p class="lead">
                                    "After completing Stripe Checkout, you are redirected here with your "
                                    <code>"session_id"</code>" to reveal and copy your "<code>"AWS_ACCESS_KEY_ID"</code>
                                    " and "<code>"AWS_SECRET_ACCESS_KEY"</code>" directly on screen."
                                </p>
                                <p>
                                    "Need to subscribe or add a 10 GB top-up to an existing "
                                    <code>"AWS_ACCESS_KEY_ID"</code>"? Visit the "<a href="/pricing">"Pricing page"</a>"."
                                </p>
                                <p><a class="btn btn-ghost" href="/">"Back to home"</a></p>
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
            <p>"That page doesn't exist. Try the "<a href="/">"home page"</a>"."</p>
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

#[cfg(all(test, feature = "ssr"))]
pub(crate) async fn render_ssr_for_test_with_release(
    uri: &str,
    legal_cfg: crate::legal::LegalConfig,
    app_release_cfg: crate::download::AppReleaseConfig,
    site_url: &str,
) -> (axum::http::StatusCode, String) {
    use http_body_util::BodyExt;

    let _ = leptos_axum::generate_route_list(App);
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_gib_and_welcome_order_view_roundtrip_and_defaults_are_deterministic() {
        assert_eq!(format_gib(0), "0.0 GB (0 bytes)");
        assert_eq!(format_gib(-500), "0.0 GB (-500 bytes)");
        assert_eq!(format_gib(107_374_182_400), "100.0 GB (107374182400 bytes)");
        assert_eq!(format_gib(9_019_431_321), "8.4 GB (9019431321 bytes)");

        let empty = WelcomeOrderView::from_vec(&[]);
        assert_eq!(empty.status, "");
        assert!(!empty.secret_claimable);
        assert!(!empty.secret_key_claimed);
        assert_eq!(empty.quota_gb, 100);
        assert_eq!(empty.monthly_quota_bytes, 0);
        assert_eq!(empty.yearly_quota_bytes, 0);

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
            };
            let encoded = orig.clone().into_vec();
            assert_eq!(encoded.len(), 11);
            assert_eq!(WelcomeOrderView::from_vec(&encoded), orig);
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
        assert!(home_html.contains("  --versioning-configuration Status=Enabled"));
        assert!(home_html.contains("href=\"/download\""));
        assert!(home_html.contains("https://app.s3nomi.net"));
        assert!(home_html.contains("s3nomi-v3-argon2id-tenant-salt"));
        assert!(home_html.contains("id=\"main\""));
        assert!(home_html.contains("id=\"how\""));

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
        assert!(mission_html.contains("2,000 active paying subscribers"));

        let (faq_status, faq_html) =
            render_ssr_for_test("/faq", legal.clone(), "https://s3nomi.net").await;
        assert_eq!(faq_status, axum::http::StatusCode::OK);
        assert!(faq_html.contains("<title>FAQ — S3nomi</title>"));
        assert!(faq_html.contains("href=\"https://s3nomi.net/faq\""));
        assert!(faq_html.contains("Frequently asked questions"));

        // 4. Fallback `NotFound` (`404`) sets HTTP 404 + `noindex, nofollow` and omits canonical/og:url
        let (nf_status, nf_html) =
            render_ssr_for_test("/nonexistent-route-check", legal, "https://s3nomi.net").await;
        assert_eq!(nf_status, axum::http::StatusCode::NOT_FOUND);
        assert!(nf_html.contains("<title>Page not found — S3nomi</title>"));
        assert!(nf_html.contains("Page not found"));
        assert!(nf_html.contains("name=\"robots\" content=\"noindex, nofollow\""));
        assert!(!nf_html.contains("rel=\"canonical\""));
        assert!(!nf_html.contains("property=\"og:url\""));
    }
}
