use crate::docs::Docs;
use crate::legal::{Privacy, Terms};
use leptos::prelude::*;
use leptos_meta::{Link, Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    StaticSegment,
    components::{A, Route, Router, Routes},
    hooks::use_query_map,
};

pub const PRICE_USD: u32 = 89;
pub const QUOTA_GB: u32 = 250;

/// Full HTML document used by the server renderer.
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <meta name="color-scheme" content="light dark" />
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
        <Meta
            name="description"
            content="S3-compatible, client-side-encrypted storage on the Autonomi network. 250 GB for $89 a year, and we intend to put net proceeds toward an seL4 node built to be formally verified."
        />
        <Title text="S3nomi — private S3 storage that funds verifiable infrastructure" />

        <a class="skip-link" href="#main">"Skip to main content"</a>
        <Router>
            <SiteHeader />
            <main id="main" tabindex="-1">
                <Routes fallback=NotFound>
                    <Route path=StaticSegment("") view=Home />
                    <Route path=StaticSegment("pricing") view=Pricing />
                    <Route path=StaticSegment("mission") view=Mission />
                    <Route path=StaticSegment("faq") view=Faq />
                    <Route path=StaticSegment("docs") view=Docs />
                    <Route path=StaticSegment("welcome") view=Welcome />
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
    view! {
        <footer class="site-footer">
            <div class="wrap footer-row">
                <p>
                    "© 2026 S3nomi. Storage lives on the Autonomi network; "
                    "we never hold your encryption keys."
                </p>
                <nav aria-label="Footer">
                    <ul class="nav-list">
                        <li><A href="/pricing">"Pricing"</A></li>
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
                {format!("Get {QUOTA_GB} GB — ${PRICE_USD}/year")}
            </button>
            <p class="fine">
                "Secure checkout by Stripe. Renews yearly; cancel any time. By subscribing you agree to the "
                <a href="/terms">"Terms"</a>" and "<a href="/privacy">"Privacy Policy"</a>"."
            </p>
        </form>
    }
}

#[component]
fn Home() -> impl IntoView {
    view! {
        <section class="hero">
            <div class="wrap hero-grid">
                <div>
                    <p class="eyebrow">"S3-compatible · Zero-knowledge · Autonomi network"</p>
                    <h1>"Private storage that funds infrastructure built to be "<em>"verified"</em>"."</h1>
                    <p class="lead">
                        {format!(
                            "{QUOTA_GB} GB of private storage for ${PRICE_USD} a year. Use any S3 tool, or our app. \
                             Your data is encrypted before it leaves your machine, and we intend to put what we earn toward \
                             an Autonomi node on the seL4 microkernel that is being built for formal verification."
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
                        <li>{format!("{QUOTA_GB} GB storage quota")}</li>
                        <li>"S3 API with SigV4 and API keys"</li>
                        <li>"Desktop and mobile app included"</li>
                        <li>"Disaster recovery from the network"</li>
                        <li>"Helps fund a verification-first seL4 node"</li>
                    </ul>
                    <p class="fine">"About $7.42 a month, billed annually."</p>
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
                            "Files are encrypted on your device before upload, and the gateway refuses \
                             anything that isn't. We can't read your data, and neither can the network \
                             that stores it."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Drop-in S3 compatibility"</h3>
                        <p>
                            "Use the AWS CLI, rclone, or any S3 SDK. Buckets, multipart uploads and \
                             listings work the way your tools expect."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Stored on a decentralized network"</h3>
                        <p>
                            "Your encrypted data is spread across the Autonomi peer-to-peer network \
                             instead of sitting in one company's data center."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Rebuildable after a disaster"</h3>
                        <p>
                            "Every change is recorded as an encrypted block on the network, so your \
                             index can be rebuilt even if our servers are lost."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"No tracking"</h3>
                        <p>
                            "The app has no analytics or telemetry, and this site sets no tracking \
                             cookies. It only talks to the endpoint you choose."
                        </p>
                    </li>
                    <li class="card">
                        <h3>"Built to be accessible"</h3>
                        <p>
                            "The app targets WCAG 2.1 AA, with key AAA criteria, and supports screen \
                             readers and large text on every platform."
                        </p>
                    </li>
                </ul>
            </div>
        </section>

        <section class="wrap section" id="how" aria-labelledby="how-title">
            <h2 id="how-title">"Two ways in"</h2>
            <div class="two-col">
                <article class="panel">
                    <h3>"1. S3 endpoint"</h3>
                    <p>"After checkout you receive an endpoint, an access key and a secret."</p>
                    <pre tabindex="0" aria-label="Example AWS CLI commands"><code>
"export AWS_ENDPOINT_URL=\"https://YOUR-ENDPOINT\"\n\
# encrypt first: the gateway rejects plaintext\n\
age -p -o backup.tar.enc backup.tar\n\
aws s3 cp backup.tar.enc s3://my-bucket/\n\
aws s3 ls s3://my-bucket/"
                    </code></pre>
                    <p class="fine">
                        "Building on S3nomi? Read about "<a href="/docs">"out-of-band reads"</a>"."
                    </p>
                </article>
                <article class="panel">
                    <h3>"2. The S3nomi app"</h3>
                    <p>
                        "A cross-platform client that encrypts every file with ChaCha20-Poly1305 \
                         on your device, then uploads straight from disk. No command line, no \
                         key juggling."
                    </p>
                    <p class="fine">
                        "Sign in with the same endpoint and keys you receive at checkout."
                    </p>
                </article>
            </div>
        </section>

        <section class="band mission-band" aria-labelledby="mission-teaser">
            <div class="wrap narrow">
                <h2 id="mission-teaser">"Your storage funds something bigger"</h2>
                <p class="lead">
                    "We intend to put net proceeds toward a minimal Autonomi node that runs on the \
                     seL4 microkernel, with the goal of machine-checked proofs about memory safety \
                     and crash safety. Infrastructure that aims to earn trust by being verifiable."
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
    // Support reference from the failed checkout; only a short alphanumeric id is shown.
    let reference = move || {
        query
            .read()
            .get("ref")
            .filter(|r| !r.is_empty() && r.len() <= 16 && r.chars().all(|c| c.is_ascii_alphanumeric()))
    };

    view! {
        <Title text="Pricing — S3nomi" />
        <section class="wrap section narrow">
            <h1>"One plan. No surprises."</h1>
            <Show when=failed>
                <p class="alert" role="alert">
                    "We couldn't start checkout just now. Nothing was charged. Please try again in a moment."
                    {move || {
                        reference()
                            .map(|r| {
                                view! {
                                    " If it keeps happening, quote reference "<code>{r}</code>" to support."
                                }
                            })
                    }}
                </p>
            </Show>
            <div class="price-card standalone">
                <p class="price">
                    <span class="currency" aria-hidden="true">"$"</span>
                    <span class="amount">{PRICE_USD}</span>
                    <span class="per">" per year"</span>
                </p>
                <ul class="ticks">
                    <li>{format!("{QUOTA_GB} GB storage quota per account")}</li>
                    <li>"S3-compatible API, path-style addressing"</li>
                    <li>"SigV4, API key, or bearer token authentication"</li>
                    <li>"S3nomi app for desktop, mobile and web"</li>
                    <li>"Per-account isolation and rate limiting"</li>
                </ul>
                <CheckoutForm />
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
        <Title text="Mission — S3nomi" />
        <section class="wrap section narrow prose">
            <h1>"Where the money goes"</h1>
            <p class="lead">
                "S3nomi storage is how we fund something bigger: a storage node for the Autonomi \
                 network built so that its most important properties can be "<em>"checked by proof"</em>", not just tested."
            </p>

            <h2>"The project"</h2>
            <p>
                "Our node, "<code>"ant-node-sel4-multikernel-verified"</code>", is a minimal Autonomi \
                 storage and routing appliance that runs on the seL4 microkernel. Instead of one \
                 large program, the node is split into nine hardware-isolated protection domains \
                 scheduled across an 11.5 ms frame: supervisor, UART telemetry, sDDF block \
                 virtualizer and driver, post-quantum subtree auditor, mutable-pointer and chunk \
                 storage worker, 256-bucket Kademlia DHT worker, and an ARM64 VMM guest for Arbitrum \
                 Sepolia EVM payment verification. The appliance accepts only authenticated "
                <code>"ant-node"</code>" UDP wire traffic—all interactive serial shells, HTTP servers \
                 and non-Autonomi protocols have been stripped out."
            </p>
            <p>
                "Across seven verification suites, 96.8% of the Rust codebase (5,159 Verus SMT proof \
                 items and 2,858 formal specifications, plus Sireum HAMR compositional system \
                 contracts) is checked with zero errors and zero "<code>"admit"</code>" or "
                <code>"assume"</code>" shortcuts. At the same time, we are transparent about what \
                 remains in the trusted computing base: seL4's own kernel proofs do not yet cover \
                 the ARM64 hypervisor + MCS domain-scheduled configuration together with the \
                 unverified "<code>"smoltcp"</code>" UDP/IP ring glue, and today the appliance runs \
                 in QEMU using virtual devices while drivers for physical hardware are still to be \
                 written."
            </p>

            <h2>"What is verified today (and what's next)"</h2>
            <ul class="ticks">
                <li>"Strict wire perimeter and memory safety. Incoming packets are restricted to Autonomi UDP frames (ANT1, RFC 5389 STUN, RFC 6347 DTLS and ant-quic NAT traversal) parsed with formally verified Vest combinators, and core algorithms are proved free of buffer overruns and arithmetic overflow in Verus."</li>
                <li>"Crash safety and content addressing. Chunk storage commits through dual checksummed PoWER index sectors and verifies payloads up to 4 MiB with a verified BLAKE3 Merkle tree. We test it by hard-killing QEMU mid-write and cold-booting; physical disks are not yet covered."</li>
                <li>"Replay and rollback resistance. ADR-0016 mutable-pointer convergence, a 256-bucket Kademlia XOR routing table, an RFC 6347 64-packet sliding DTLS replay window, and a 2-round HMAC-SHA256 Feistel EVM voucher cache reject stale or replayed updates."</li>
                <li>"Post-quantum and session cryptography. Verified "<code>"#![no_std]"</code>" implementations of FIPS 203 ML-KEM-768 (with IND-CCA2 Fujisaki-Okamoto implicit rejection), FIPS 204 ML-DSA-65 lattice NTT arithmetic, and Owl-specified FIPS 180-4 SHA-256, HMAC-SHA256, HKDF-SHA256 and Encrypt-then-HMAC AEAD."</li>
            </ul>
            <p class="fine">
                "This is active engineering work, not a finished product, and it is not certified \
                 under any formal assurance scheme such as Common Criteria. We'd rather be clear \
                 about that than oversell it."
            </p>

            <h2>"How the funding works"</h2>
            <p>
                "You're buying storage first, and S3nomi stands on its own as a service. After \
                 payment processing, hosting and operating costs, we intend to direct net proceeds to \
                 engineering time on the node: proofs, tests and real hardware drivers. It's our \
                 intention rather than a contract, as the "<a href="/terms#funding">"Terms"</a>" explain."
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
        <Title text="FAQ — S3nomi" />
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
                        "Anything that speaks S3: the AWS CLI, rclone, SDKs for most languages, and \
                         the S3nomi app. The app handles encryption for you. With other tools, \
                         you encrypt files first."
                    </p>
                </details>
                <details>
                    <summary>"Why was my plaintext upload rejected?"</summary>
                    <p>
                        "By design. The gateway only accepts data that is already encrypted on your \
                         side (AWS client-side encryption headers, or high-entropy data). That's \
                         what keeps your files unreadable to us. The S3nomi app does this \
                         automatically."
                    </p>
                </details>
                <details>
                    <summary>"Can you recover my files if I lose my passphrase or key?"</summary>
                    <p>
                        "No, and that's the point. We never see your keys, so nobody can recover \
                         the data for you. Keep a secure backup of your passphrase or key."
                    </p>
                </details>
                <details>
                    <summary>"What can you see about my account?"</summary>
                    <p>
                        "Not your file contents. We do see bucket and object names, sizes and \
                         timestamps, because the service needs them to work. See the "
                        <a href="/privacy">"Privacy Policy"</a>" for details."
                    </p>
                </details>
                <details>
                    <summary>"Is my upload instantly durable?"</summary>
                    <p>
                        "Uploads are buffered and then sent to the Autonomi network in the \
                         background. Send the "<code>"x-s3nomi-sync: true"</code>" header if you \
                         want the request to wait until the network has committed the data."
                    </p>
                </details>
                <details>
                    <summary>"If I delete a file, is it really gone?"</summary>
                    <p>
                        "It's removed from your account. Encrypted chunks may linger on the \
                         decentralized network, but without your keys they can't be read. \
                         Destroying your keys makes them permanently unreadable. Because storage on \
                         Autonomi is permanent and paid for on upload, deleting or replacing a \
                         committed object does not refund storage quota—quota is only returned if \
                         you delete or overwrite an object while it is still queued in the local \
                         spool before network commitment."
                    </p>
                </details>
                <details>
                    <summary>"What happens at 250 GB?"</summary>
                    <p>
                        "Further writes are refused, while reads and deletes keep working and \
                         there are no surprise overage charges. Note that deleting or replacing \
                         objects already committed to the Autonomi network does not free up quota \
                         (only deleting or replacing uncommitted uploads still in the local spool \
                         returns quota)."
                    </p>
                </details>
                <details>
                    <summary>"How do I pay and cancel?"</summary>
                    <p>
                        "Billing runs through Stripe at $89 per year. It renews annually, and you \
                         can cancel any time. Access continues until the end of the term you paid \
                         for."
                    </p>
                </details>
                <details>
                    <summary>"Where does my money go?"</summary>
                    <p>
                        "To running the service, and, as we intend, to developing an Autonomi node on seL4 \
                         that is being built for formal verification. Read the "<a href="/mission">"mission"</a>"."
                    </p>
                </details>
            </div>
        </section>
    }
}

#[component]
fn Welcome() -> impl IntoView {
    view! {
        <Title text="Thank you — S3nomi" />
        <section class="wrap section narrow prose">
            <h1>"Thank you"</h1>
            <p class="lead">
                "If your payment went through, Stripe has emailed you a receipt and we're \
                 preparing your account."
            </p>
            <p>
                "You'll receive your endpoint, access key and secret at the email you used at \
                 checkout. Reply to that message if anything looks off."
            </p>
            <p><a class="btn btn-ghost" href="/">"Back to home"</a></p>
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
        <Title text="Page not found — S3nomi" />
        <section class="wrap section narrow prose">
            <h1>"Page not found"</h1>
            <p>"That page doesn't exist. Try the "<a href="/">"home page"</a>"."</p>
        </section>
    }
}
