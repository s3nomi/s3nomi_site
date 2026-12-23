# s3nomi Site (`s3nomi_site`) — Accessibility Conformance Report (WCAG 2.1 Level AA & AAA / VPAT)

**Product Evaluated:** `s3nomi_site` (`https://s3nomi.net`, all 60 localized public, onboarding, pairing, documentation, and legal routes across `en`, `es`, `ar`, `zh`, `ru`, `hi`)  
**Standards Evaluated:** W3C Web Content Accessibility Guidelines (**WCAG 2.1 Level A, Level AA, and Level AAA**) | Revised Section 508 | EN 301 549  
**Accessibility Contact:** `info@s3nomi.net`  
**Companion Documents:** [COMPLIANCE.md](COMPLIANCE.md) | [SPECIFICATION.md](SPECIFICATION.md) | [CONTRIBUTING.md](CONTRIBUTING.md)

---

## 1. Executive Summary

`s3nomi_site` treats accessibility, multilingual parity, and progressive enhancement as core security and usability invariants rather than optional UI polish. Every page (`/`, `/pricing`, `/download`, `/docs`, `/mission`, `/faq`, `/welcome`, `/terms`, `/privacy`, `/law-enforcement`, `404`, and standalone credential-reveal responses) across all 6 supported locales (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`) is engineered to meet **WCAG 2.1 Level AAA** text, language (`SC 3.1.1` / `SC 3.1.2`), target size (`SC 2.5.5`), and optical QR contrast, **Level AA+** non-text UI border/icon contrast, **`320px` zero-overflow CSS reflow**, **Windows High Contrast (`forced-colors: active`)** compatibility, full keyboard & screen-reader operability, and **100% No-JS progressive enhancement** (`Tor Browser` / `NoScript`).

---

## 2. Verified Light & Dark Theme Contrast Token Matrix (`style/main.css`)

All color pairs in `style/main.css` are statically verified to exceed WCAG 2.1 **Level AAA (`>= 7.0:1`)** for body, muted, link, button, and alert text, and **Level AA+ (`>= 4.5:1`, exceeding `SC 1.4.11`'s `3.0:1` minimum)** for input borders, ghost-button outlines, placeholders, and brand SVG iconography:

| Semantic Token / Element | Light Theme Hex | Light Contrast | Dark Theme Hex (`prefers-color-scheme: dark`) | Dark Contrast | WCAG Target Met |
| :--- | :--- | :---: | :--- | :---: | :---: |
| **Primary Text (`--text` on `--bg`)** | `#14171c` on `#fbfaf6` | **`17.2 : 1`** | `#eef1f5` on `#0c1117` | **`16.7 : 1`** | **AAA** (`>= 7.0:1`) |
| **Primary Text (`--text` on `--surface`)** | `#14171c` on `#ffffff` | **`18.0 : 1`** | `#eef1f5` on `#131a22` | **`15.5 : 1`** | **AAA** (`>= 7.0:1`) |
| **Muted / Secondary Text (`--muted` on `--bg`)** | `#424954` on `#fbfaf6` | **`8.7 : 1`** | `#b4bcc8` on `#0c1117` | **`9.9 : 1`** | **AAA** (`>= 7.0:1`) |
| **Accent / Link Text (`--link` / `--accent` on `--bg`)** | `#065249` on `#fbfaf6` | **`8.7 : 1`** | `#7fe0d0` / `#5fd6c4` on `#0c1117` | **`12.2 : 1` / `10.7 : 1`** | **AAA** (`>= 7.0:1`) |
| **Primary Button (`--on-accent` on `--accent`)** | `#ffffff` on `#065249` | **`9.1 : 1`** | `#04201b` on `#5fd6c4` | **`9.7 : 1`** | **AAA** (`>= 7.0:1`) |
| **Warning Alert (`--warn-text` on `--warn-bg`)** | `#7a2a00` on `#fff0e6` | **`8.7 : 1`** | `#ffd2b3` on `#3a1c0c` | **`11.2 : 1`** | **AAA** (`>= 7.0:1`) |
| **Code Block (`pre` text on `#10161d`)** | `#e6edf3` on `#10161d` | **`15.4 : 1`** | `#e6edf3` on `#10161d` | **`15.4 : 1`** | **AAA** (`>= 7.0:1`) |
| **UI Input & Ghost Borders (`--ui-border` on `--bg`)** | `#625e55` on `#fbfaf6` | **`6.2 : 1`** | `#8692a4` on `#0c1117` | **`6.0 : 1`** | **AA+** (`>= 4.5:1`, `SC 1.4.11` requires `3:1`) |
| **Inline Pairing QR Code (`<svg role="img">`)** | `#000000` on `#ffffff` | **`21.0 : 1`** | `#000000` on `#ffffff` | **`21.0 : 1`** | **AAA Maximum** (`21.0:1`) |

---

## 3. `21:1` Single-Path SVG QR Codes, `<ol dir="ltr">` BIP-39 & `12-Character SLOT4-SAS4-PIN4` Pairing

Keyless onboarding (`/welcome`) and credential rotation (`/pricing#rotate-keys`) provide three equivalent, accessible credential-transfer modalities so blind, low-vision, motor-impaired, and camera-free users never hit an optical-only barrier:

1. **Mode A — `21:1` Pure-Rust Single-`<path>` Inline SVG QR (`s3nomi://claim/v1#...`):**
   - Rendered via `<QrPairingSvg>` (and string helper `render_accessible_single_path_svg_shell`) as a crisp, resolution-independent vector `<svg class="qr-svg" role="img" aria-labelledby="...">` collapsing all dark QR modules into a **single SVG `<path aria-hidden="true">`** inside an explicit 4-module `#ffffff` quiet zone (`21.0:1` `#000000` on `#ffffff` contrast regardless of OS light/dark theme or `400%` browser zoom), avoiding noisy multi-rect DOM trees in screen readers.
   - Gated behind a keyboard-operable `[ Show Pairing QR Code ]` button (`aria-expanded`) to prevent shoulder-surfing and zeroized on hide/unmount.
2. **Mode B1 — Screen-Reader & Keyboard-Friendly File, Token & `<ol dir="ltr" lang="en">` BIP-39 Export:**
   - 1-click `[ Download s3nomi-recovery-kit.s3nomi-kit ]` button, `[ Copy App Setup Token ]` (`s3nomi-kit-v1:...`) with polite confirmation, and a standard 24-word English BIP-39 recovery phrase rendered inside an explicit disclosure toggle (`aria-expanded`) as a native semantic ordered list `<ol class="bip39-list" role="list" dir="ltr" lang="en">` with inline word numbers `1..24` (never CSS-only `::before` counters, ensuring non-English TTS voices switch to English pronunciation and never speak secrets unprompted).
3. **Mode B2 — `12-Character SLOT4-SAS4-PIN4` Keyboard Cross-Device Pairing (`K7M4-9R2W-T8X3`):**
   - Uses unambiguous Crockford Base32 characters (`K7M4-9R2W-T8X3`, `4`-char `slot4` + `4`-char `pin4`-keyed `sas4` + `4`-char local `pin4`, normalizing `O/o -> 0` and `I/i/L/l -> 1` while rejecting confusable `U/u`), explicit `<label>` + `aria-describedby` instructions (`"12-character code from s3nomi App, hyphens optional"`), character-spaced screen-reader output (`format_pairing_code_for_screen_reader` emitting `K 7 M 4 — 9 R 2 W — T 8 X 3` so TTS never mispronounces segments as nonsense words), and a persistent `role="status" aria-live="polite"` announcer reporting lookup, SAS verification, `X-Wing` sealing completion, or mismatch abort.

---

## 4. Screen-Reader Semantics, Live Regions, Form Errors & Multilingual Parity (`SC 3.1.1`, `SC 3.1.2`, `SC 4.1.3`)

- **Cohesive Currency & Quota Readouts (`SC 1.3.1`, `SC 1.3.2`):** Fragmented price displays (`<p class="price">`) mark visual tokens `aria-hidden="true"` and pair them with a single localized `.visually-hidden` full-currency string (e.g., `"$100 USD per year"` and `"$10 USD per 10 GiB top-up (1 to 10 packs)"`), while `<meter class="status-meter">` elements carry explicit localized `aria-label` descriptions (`POST /account/status`).
- **SPA Route Announcement & Non-Stealing `#hash` Focus Handoff (`SC 2.4.3`, `SC 4.1.3`):** A persistent `#s3nomi-route-announcer` (`role="status" aria-live="polite" aria-atomic="true"`) announces client-side SPA navigations via localized `format_route_announced`, while `RouteHashSync` / `s3nomi_sync_hash_target` moves focus deterministically to `<main id="main" tabindex="-1">` or `#hash` targets (auto-opening `<details>` disclosures such as `/faq#manage-billing` or `/pricing#rotate-keys`) without stealing focus on initial page load or post-redirect form error recovery.
- **Throttled `/welcome` Live Announcements & Non-Interrupting Banners:** `/welcome` separates its visual elapsed-seconds timer (`aria-hidden="true"`) from a throttled `#welcome-status-announcer` (`role="status" aria-live="polite"`) that speaks only on state entry, `15s`/`30s`/`60s` milestones, and terminal state transitions. `role="alert"` (`aria-live="assertive"`) is reserved strictly for active validation/submission errors and the one-time burned-secret warning on reveal, while static informational banners (`already_claimed`, `/download` notes) use `role="note"` or `role="region"` with `aria-label` so `<h1>` is never interrupted on load.
- **Programmatic Form Error Binding & Secret Visibility Toggle (`SC 3.3.1`, `SC 3.3.3`):** Failing inputs and checkboxes across `CheckoutForm`, `TopupCheckoutForm` (with `#topup-quantity-live`), `AccountStatusPanel`, `billing-portal`, `rotate-key`, and `/welcome` claim forms bind `aria-invalid="true"` and `aria-describedby` pointing to the matching error alert/hint, with `SecretKeyToggleButton` providing a progressive hydrated `Show / Hide Secret Key` `<button type="button" aria-pressed="...">` (`type="password"` default, `Zeroizing` preserved).
- **6-Locale Multilingual & Dual-Detail Accessibility (`en`, `es`, `ar` [RTL], `zh`, `ru`, `hi`) — `SC 3.1.1` / `SC 3.1.2` / `SC 3.1.5`:** Every page emits exact `<html lang="..." dir="...">`, explicit `hreflang` alternates, native-script `<LanguageSwitcher />` endonyms (`English`, `Español`, `العربية`, `中文`, `Русский`, `हिन्दी`) with logical CSS (`margin-inline`, `padding-inline`, `text-align: start`), `dir="ltr" lang="en"` on technical `<code>` / `<pre tabindex="0" aria-label="...">` / `.bip39-list` blocks, zero tracking cookies, and a progressive-enhanced plain-language Abridged default view (`DetailMode::Simple`, including non-binding plain-language summary cards above `/terms`, `/privacy`, and `/law-enforcement`) paired with a `>= 48px` (`3rem`) `<DetailLevelToggle />` (`aria-pressed="true"|"false"` `<form method="get">`) and `<InlineAdvancedSwitch />` (`?view=advanced`, announced politely via `#s3nomi-route-announcer`).

---

## 5. `320px` Reflow, Touch Targets (`44px`), Keyboard Focus & Windows High Contrast (`forced-colors`)

- **Zero Horizontal Overflow at `320px` CSS Width (`400%` Zoom on `1280px` Desktop — `SC 1.4.4`, `SC 1.4.10`):**
  - Fluid typography (`clamp(...)`), `1.125rem/1.65` base body copy (`<= 65ch` measure), and intrinsic CSS Grid tracks (`repeat(auto-fit, minmax(min(100%, 15rem), 1fr))` and `minmax(min(100%, 19rem), 1fr)`) collapse multi-column cards cleanly to full-width single columns without clipping or horizontal page scrollbars.
  - `.creds-grid` collapses from `max-content 1fr` to a single stacked column below `40rem`, with `overflow-wrap: anywhere` on inline `<code>` and `<dd>` elements.
  - Wide reference tables on `/docs` and `/law-enforcement` wrap inside keyboard-scrollable `.table-scroll` containers (`tabindex="0" role="region" aria-labelledby="..."`).
- **Bypass Blocks, Distinct Landmarks & `>= 44px` Touch Targets (`SC 2.4.1`, `SC 2.4.7`, `SC 2.5.5` AAA):**
  - The first focusable element on every page is `<a class="skip-link" href="#main">` (localized in all 6 languages), paired with distinct localized `aria-label` attributes on Main, Footer, On-This-Page TOC, and Language Switcher `<nav>` landmarks.
  - `:focus-visible` renders a `3px solid var(--focus)` outline (`#1546c2` light / `#8fb2ff` dark) with `3px` `outline-offset`. Interactive controls—including `.nav-list a`, `.btn`, `.btn-sm`, `.copy-btn` (`min-height: 2.75rem; min-width: 2.75rem`), `summary`, and `.text-input`—enforce `>= 44px` (`2.75rem`–`3.5rem`) target sizes.
- **Reduced Motion (`SC 2.3.3` AAA) & Windows High Contrast (`@media (forced-colors: active)`):**
  - `@media (prefers-reduced-motion: reduce)` sets `scroll-behavior: auto` and disables all CSS transitions and animations (`transition: none !important; animation: none !important`).
  - `@media (forced-colors: active)` maps `.btn-primary`, `.btn-ghost`, `.copy-btn`, `.skip-link`, `.text-input`, `.ticks li::before`, `.card`, `.panel`, `.price-card`, `.creds-card`, `.toc`, `details`, `.checkout-waiver-box`, `.eligibility-note`, `.status-rescue-card`, `.status-notice-card`, `meter.status-meter`, and `.bip39-list li` explicitly to OS system tokens (`ButtonText`, `FieldText`, `CanvasText`).
- **Devnet Alpha Banner & Accessible Pre-Checkout Modal (`S3NOMI_DEVNET=true`):**
  - The global 6-locale "Alpha Test Mode Only" banner uses WCAG 2.1 AAA high-contrast tokens across light, dark, and `forced-colors` themes with `role="status"` / clear non-truncating reflow down to `320px`.
  - The pre-checkout Alpha Invitation & Disclaimer Modal uses `role="dialog" aria-modal="true"` with `aria-labelledby`/`aria-describedby`, keyboard focus management (focus moves into the dialog on open and returns to the trigger on close), `Escape`-key dismissal, and `>= 44px` action buttons for **Continue to Stripe Test Screen** vs **Skip Payment & Claim Test Account**. Stripe.js `Payment Element` embeds inside `.pe-mount` with a full-width borderless iframe and ignores non-blocking telemetry/style CSP pings so screen-reader and keyboard checkout flows remain uninterrupted.

---

## 6. 100% No-JS Progressive Enhancement (`Tor Browser` / `NoScript` Parity)

Every user journey works end-to-end when JavaScript and WebAssembly are completely disabled:
- **Deterministic Async SSR (`SsrMode::Async` on `/welcome`):** Never relies on client-side `<Suspense>` streaming `<script>` swaps; emits complete HTML and bounded `<noscript><meta http-equiv="refresh">` headers directly from the server.
- **Native HTML Form Submissions:** `POST /checkout` & `POST /checkout/pass` (with `confirm_immediate_provisioning=1` waiver and 100% zero-email Stripe.js `Payment Element` / No-JS Stripe Hosted Checkout Claim Ticket interstitial), `POST /checkout/claim-ticket`, `POST /checkout/topup`, `POST /checkout/renew`, `POST /billing-portal`, `POST /account/status`, `POST /welcome/claim-secret` (`format=html|env|kit`), and `POST /account/rotate-key` (`format=html|env|kit`) all work via standard `<form method="post">` submissions, including pure-HTML `<details class="confirm-leave-gate">` navigation confirmation gates on one-time credential screens and `target="_blank" rel="noopener noreferrer"` tab protection on standalone zero-JS language-switcher and navigation links (`build_standalone_lang_switcher_html`) when one-time revealed secrets are on screen (complementing `<LanguageSwitcher />`'s in-place `InMemoryLocaleOverride` switching in hydrated WASM).

---

## 7. WCAG 2.1 Conformance Summary Table (VPAT)

| WCAG 2.1 Criteria Group | Level | Conformance Status | Implementation Notes |
| :--- | :---: | :---: | :--- |
| **1.1.1 Non-text Content** | A | **Supports** | Decorative SVGs carry `aria-hidden="true"`; pairing QR SVG exposes `role="img"` + `aria-labelledby` with a single `<path aria-hidden="true">` alongside `.s3nomi-kit` / token / `SLOT4-SAS4-PIN4` alternatives. |
| **1.3.1–1.3.5 Info, Relationships, Sequence & Input Purpose** | A / AA | **Supports** | Semantic `<header>`, distinct `<nav aria-label>`, `<main id="main">`, `<article>`, `.visually-hidden` currency readouts, `<ol class="bip39-list" role="list" dir="ltr" lang="en">`, `<dl>`/`.creds-grid`, `<details>`/`<summary>`, `<label for="...">`, and `autocomplete="off"` on secret inputs. |
| **1.4.3 Contrast (Minimum) & 1.4.6 Contrast (Enhanced)** | AA / **AAA** | **Supports** | `>= 8.7:1` up to `18.0:1` across all text/button tokens in light & dark themes; `21.0:1` on inline SVG QR codes. |
| **1.4.4 Resize Text & 1.4.10 Reflow** | AA | **Supports** | Zero horizontal page overflow down to `320px` CSS width (`400%` zoom); keyboard-scrollable `.table-scroll` (`tabindex="0" role="region"`) on wide `/docs` and `/law-enforcement` tables. |
| **1.4.11 Non-text Contrast** | AA | **Supports** | `--ui-border` achieves `6.0:1`–`6.2:1` (`>= 4.5:1`); `forced-colors` maps system tokens cleanly across cards, buttons, meters, and BIP-39 lists. |
| **2.1.1–2.1.2 Keyboard & No Keyboard Trap** | A / **AAA** | **Supports** | 100% keyboard operable across all menus, forms, `<details>` disclosures, QR toggles, `.table-scroll` regions, copy buttons, secret-visibility toggles, and pairing inputs with zero focus traps. |
| **2.3.3 Animation from Interactions** | **AAA** | **Supports** | Zero auto-playing motion; `@media (prefers-reduced-motion: reduce)` disables all transitions and smooth scroll. |
| **2.4.1–2.4.7 Bypass Blocks, Titles, Focus Order, Headings & Focus Visible** | A / AA | **Supports** | Localized `.skip-link` to `#main`, unique `<title>` per route/locale (`PageMeta`), non-stealing `RouteHashSync` focus handoff, logical `h1 -> h2 -> h3` hierarchy, `aria-current="page"`, and `3px` `:focus-visible` outlines. |
| **2.5.5 Target Size** | **AAA** | **Supports** | Primary navigation links, form inputs, `<summary>` headers, `.btn`, `.btn-sm`, and `.copy-btn` enforce `>= 44px` (`2.75rem`–`3.5rem`) minimum target dimensions. |
| **3.1.1–3.1.2 Language of Page & Parts** | A / **AA / AAA** | **Supports** | Accurate `<html lang="..." dir="...">` (`rtl` for `ar`), `hreflang` alternates, native `<LanguageSwitcher />` endonyms with `lang`/`dir`, and `lang="en" dir="ltr"` on technical `<code>` / `<pre>` / `.bip39-list` blocks. |
| **3.3.1–3.3.4 Error Identification, Labels & Prevention** | A / AA | **Supports** | Scoped `aria-invalid="true"` + `aria-describedby` error alerts, `confirm_immediate_provisioning=1` checkout waiver, `confirm_rotate=1` checkbox gate, and `beforeunload` / `<details>` leave-confirmation on one-time credential reveal. |
| **4.1.2 Name, Role, Value & 4.1.3 Status Messages** | A / AA | **Supports** | Native HTML controls throughout; `#s3nomi-route-announcer`, throttled `/welcome` `#welcome-status-announcer`, `#topup-quantity-live`, `CopyButton`, and `/api/pair/*` status updates announce politely without stealing focus. |

---

## 8. Accessibility Feedback & Issue Reporting

If you encounter any accessibility barrier on `https://s3nomi.net`—with a screen reader, braille display, switch control, RTL layout, high-contrast theme, `400%` zoom, or No-JS browser—please email **`info@s3nomi.net`** with subject `ACCESSIBILITY: <description>`. We treat accessibility regressions with the same priority as functional bugs.
