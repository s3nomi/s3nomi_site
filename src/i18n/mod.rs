//! Zero-dependency compile-time 6-locale internationalization (`en, es, ar [RTL], zh, ru, hi`)
//! matching `s3nomi_app` terminology, endonyms, script directions, and zero-cookie privacy (`6.16`).
#![deny(unreachable_patterns)]

use leptos::prelude::*;

pub mod chrome;
pub mod docs;
pub mod download;
pub mod faq;
pub mod home;
pub mod legal;
pub mod mission;
pub mod pricing;
pub mod welcome;

#[cfg(test)]
mod tests;

/// `<head>` hydration `<meta>` tag name carrying the initial SSR `SiteLocale::code()`.
pub const META_SITE_LOCALE: &str = "s3nomi-locale";

/// Supported site locales aligned 1-for-1 with `s3nomi_app` (`app_{en,es,ar,zh,ru,hi}.arb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum SiteLocale {
    #[default]
    En,
    Es,
    Ar,
    Zh,
    Ru,
    Hi,
}

/// Canonical ordered roster of all 6 supported site locales.
pub const ALL_LOCALES: [SiteLocale; 6] = [
    SiteLocale::En,
    SiteLocale::Es,
    SiteLocale::Ar,
    SiteLocale::Zh,
    SiteLocale::Ru,
    SiteLocale::Hi,
];

/// Non-English prefix-routed locales (`StaticSegment("es" | "ar" | "zh" | "ru" | "hi")`).
pub const PREFIXED_LOCALES: [SiteLocale; 5] = [
    SiteLocale::Es,
    SiteLocale::Ar,
    SiteLocale::Zh,
    SiteLocale::Ru,
    SiteLocale::Hi,
];

impl SiteLocale {
    /// BCP-47 language subtag emitted on `<html lang="...">` and `hreflang="..."`.
    pub const fn code(self) -> &'static str {
        match self {
            SiteLocale::En => "en",
            SiteLocale::Es => "es",
            SiteLocale::Ar => "ar",
            SiteLocale::Zh => "zh",
            SiteLocale::Ru => "ru",
            SiteLocale::Hi => "hi",
        }
    }

    /// Native language endonym rendered in `<LanguageSwitcher />` (`WCAG 2.1 AAA SC 3.1.2`).
    pub const fn endonym(self) -> &'static str {
        match self {
            SiteLocale::En => "English",
            SiteLocale::Es => "Español",
            SiteLocale::Ar => "العربية",
            SiteLocale::Zh => "中文",
            SiteLocale::Ru => "Русский",
            SiteLocale::Hi => "हिन्दी",
        }
    }

    /// HTML script direction (`"rtl"` for Arabic, `"ltr"` for the other 5 locales).
    pub const fn dir(self) -> &'static str {
        match self {
            SiteLocale::En => "ltr",
            SiteLocale::Es => "ltr",
            SiteLocale::Ar => "rtl",
            SiteLocale::Zh => "ltr",
            SiteLocale::Ru => "ltr",
            SiteLocale::Hi => "ltr",
        }
    }

    pub const fn is_rtl(self) -> bool {
        match self {
            SiteLocale::En => false,
            SiteLocale::Es => false,
            SiteLocale::Ar => true,
            SiteLocale::Zh => false,
            SiteLocale::Ru => false,
            SiteLocale::Hi => false,
        }
    }

    /// Static URL path prefix (`""` for canonical English, `"/es"`, `"/ar"`, `"/zh"`, `"/ru"`, `"/hi"`).
    pub const fn path_prefix(self) -> &'static str {
        match self {
            SiteLocale::En => "",
            SiteLocale::Es => "/es",
            SiteLocale::Ar => "/ar",
            SiteLocale::Zh => "/zh",
            SiteLocale::Ru => "/ru",
            SiteLocale::Hi => "/hi",
        }
    }

    /// Route segment without leading slash (`None` for canonical unprefixed English).
    pub const fn route_segment(self) -> Option<&'static str> {
        match self {
            SiteLocale::En => None,
            SiteLocale::Es => Some("es"),
            SiteLocale::Ar => Some("ar"),
            SiteLocale::Zh => Some("zh"),
            SiteLocale::Ru => Some("ru"),
            SiteLocale::Hi => Some("hi"),
        }
    }

    /// OpenGraph `og:locale` value (`es_419` Americas/International Spanish for Non-EEA territoriality).
    pub const fn og_locale(self) -> &'static str {
        match self {
            SiteLocale::En => "en_US",
            SiteLocale::Es => "es_419",
            SiteLocale::Ar => "ar",
            SiteLocale::Zh => "zh_CN",
            SiteLocale::Ru => "ru_RU",
            SiteLocale::Hi => "hi_IN",
        }
    }

    /// Stripe Hosted Checkout & Billing Portal `locale` parameter (`"auto"` for `Ar` and `Hi`,
    /// which Stripe Hosted Checkout does not accept as raw `"ar"`/`"hi"` tags without HTTP 400;
    /// `"es-419"` for Americas/International Spanish).
    pub const fn stripe_locale(self) -> &'static str {
        match self {
            SiteLocale::En => "en",
            SiteLocale::Es => "es-419",
            SiteLocale::Ar => "auto",
            SiteLocale::Zh => "zh",
            SiteLocale::Ru => "ru",
            SiteLocale::Hi => "auto",
        }
    }

    /// Parses a BCP-47 language parameter (`?lang=` or hidden `name="lang"` form input).
    pub fn from_code(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("en") || t.eq_ignore_ascii_case("en-us") {
            Some(SiteLocale::En)
        } else if t.eq_ignore_ascii_case("es")
            || t.eq_ignore_ascii_case("es-419")
            || t.eq_ignore_ascii_case("es_419")
        {
            Some(SiteLocale::Es)
        } else if t.eq_ignore_ascii_case("ar") {
            Some(SiteLocale::Ar)
        } else if t.eq_ignore_ascii_case("zh")
            || t.eq_ignore_ascii_case("zh-cn")
            || t.eq_ignore_ascii_case("zh_cn")
            || t.eq_ignore_ascii_case("zh-hans")
        {
            Some(SiteLocale::Zh)
        } else if t.eq_ignore_ascii_case("ru") || t.eq_ignore_ascii_case("ru-ru") {
            Some(SiteLocale::Ru)
        } else if t.eq_ignore_ascii_case("hi") || t.eq_ignore_ascii_case("hi-in") {
            Some(SiteLocale::Hi)
        } else {
            None
        }
    }

    /// Converts an unprefixed (or already-prefixed) canonical internal path + optional `#fragment`
    /// into this locale's canonical route path (e.g. `Es.localize_path("/") == "/es"`,
    /// `Es.localize_path("/pricing#topup") == "/es/pricing#topup"`,
    /// `En.localize_path("/es/pricing") == "/pricing"`).
    pub fn localize_path(self, raw_path_and_hash: &str) -> String {
        let trimmed = raw_path_and_hash.trim();
        let (path_part, hash_opt) = match trimmed.split_once('#') {
            Some((p, h)) => (p, Some(h)),
            None => (trimmed, None),
        };
        let normalized_input = if path_part.is_empty() {
            "/"
        } else if path_part.starts_with('/') {
            path_part
        } else {
            return match hash_opt {
                Some(h) => format!("{}/{path_part}#{h}", self.path_prefix()),
                None => format!("{}/{path_part}", self.path_prefix()),
            };
        };
        let (base, _prev_loc) = strip_locale_prefix(normalized_input);
        let localized_base = match self.route_segment() {
            None => {
                if base.is_empty() || base == "/" {
                    "/".to_string()
                } else {
                    base.to_string()
                }
            }
            Some(seg) => {
                if base.is_empty() || base == "/" {
                    format!("/{seg}")
                } else {
                    format!("/{seg}{base}")
                }
            }
        };
        match hash_opt {
            Some(h) if !h.is_empty() => format!("{localized_base}#{h}"),
            Some(_) | None => localized_base,
        }
    }

    /// Builds a safe `<LanguageSwitcher />` `href` for `current_pathname` + optional raw query string,
    /// preserving strictly whitelisted, validated parameters (`?session_id=cs_...` on `/welcome`,
    /// sanitized `?ak=...&qty=...` on `/pricing`) and dropping any untrusted or error parameters.
    pub fn build_safe_switcher_href(
        self,
        current_pathname: &str,
        raw_query: Option<&str>,
    ) -> String {
        let (base_raw, _prev) = strip_locale_prefix(current_pathname);
        let base_trimmed = base_raw.trim_end_matches('/');
        let base = if base_trimmed.is_empty() {
            "/"
        } else if is_known_localizable_page(base_trimmed) {
            base_trimmed
        } else {
            base_raw
        };
        let localized = self.localize_path(base);
        let Some(q) = raw_query
            .map(|s| s.trim_start_matches('?').trim())
            .filter(|s| !s.is_empty())
        else {
            return localized;
        };

        if base == "/welcome" {
            if let Some(sid) = extract_raw_query_value(q, "session_id")
                && crate::app::is_safe_session_id_for_url(&sid)
            {
                return format!("{localized}?session_id={sid}");
            }
        } else if base == "/pricing" {
            let mut kept: Vec<String> = Vec::new();
            if let Some(raw_ak) = extract_raw_query_value(q, "ak") {
                let clean_ak = crate::app::sanitize_prefill_access_key(&raw_ak);
                if !clean_ak.is_empty() {
                    kept.push(format!("ak={clean_ak}"));
                }
            }
            if let Some(raw_qty) =
                extract_raw_query_value(q, "qty").or_else(|| extract_raw_query_value(q, "quantity"))
                && let Ok(parsed_q) = raw_qty.trim().parse::<u32>()
                && (1..=crate::app::MAX_TOPUP_QUANTITY).contains(&parsed_q)
            {
                kept.push(format!("qty={parsed_q}"));
            }
            if !kept.is_empty() {
                return format!("{localized}?{}", kept.join("&"));
            }
        }
        localized
    }
}

fn is_known_localizable_page(base: &str) -> bool {
    base == "/"
        || base == "/pricing"
        || base == "/download"
        || base == "/docs"
        || base == "/mission"
        || base == "/faq"
        || base == "/welcome"
        || base == "/terms"
        || base == "/privacy"
        || base == "/law-enforcement"
}

/// Strips an explicit `/(es|ar|zh|ru|hi)(/|$)` static prefix from `path`, returning
/// `(unprefixed_canonical_path, Some(locale))` or `(path, None)`.
pub fn strip_locale_prefix(path: &str) -> (&str, Option<SiteLocale>) {
    for loc in PREFIXED_LOCALES {
        let pfx = loc.path_prefix();
        if let Some(rest) = path.strip_prefix(pfx) {
            if rest.is_empty() || rest == "/" {
                return ("/", Some(loc));
            }
            if rest.starts_with('/') {
                return (rest, Some(loc));
            }
        }
    }
    (path, None)
}

/// Resolves `SiteLocale` deterministically from a request URI path and optional `?lang=` query
/// parameter (static path prefix wins first, then validated `?lang=`, defaulting to `SiteLocale::En`;
/// never inspects `Accept-Language` so SSR and WASM hydration never diverge).
pub fn resolve_locale_from_path_and_query(path: &str, raw_query: Option<&str>) -> SiteLocale {
    if let (_rest, Some(loc)) = strip_locale_prefix(path) {
        return loc;
    }
    if let Some(q) = raw_query
        && let Some(lang_val) = extract_raw_query_value(q, "lang")
        && let Some(loc) = SiteLocale::from_code(&lang_val)
    {
        return loc;
    }
    SiteLocale::En
}

pub fn extract_raw_query_value(raw_query: &str, key: &str) -> Option<String> {
    let q = raw_query.trim_start_matches('?');
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == key {
            let clean: String = v
                .chars()
                .take(160)
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// In-memory locale override used exclusively when a one-time burned `AWS_SECRET_ACCESS_KEY` is
/// currently revealed on screen (`WelcomeRevealedCredentials` or `RotatedCredentialsReveal`), so
/// clicking `<LanguageSwitcher />` translates the page in place without reloading or losing the secret.
#[derive(Clone, Copy)]
pub struct InMemoryLocaleOverride(pub RwSignal<Option<SiteLocale>>);

/// Tracks whether a one-time burned secret is currently mounted in the live DOM.
#[derive(Clone, Copy)]
pub struct OneTimeSecretLiveFlag(pub RwSignal<bool>);

#[cfg(feature = "hydrate")]
static HYDRATED_INITIAL_LOCALE: std::sync::OnceLock<SiteLocale> = std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
fn read_locale_from_dom_meta() -> SiteLocale {
    crate::legal::read_dom_meta_content(META_SITE_LOCALE)
        .and_then(|s| SiteLocale::from_code(&s))
        .unwrap_or(SiteLocale::En)
}

/// Synchronously caches `<meta name="s3nomi-locale">` before `hydrate_body(App)`.
#[cfg(feature = "hydrate")]
pub fn init_hydrated_locale_from_dom() {
    let _ = HYDRATED_INITIAL_LOCALE.get_or_init(read_locale_from_dom_meta);
}

/// Resolves the initial/shell `SiteLocale` outside `<Router>` (e.g. `shell(options)` `<html lang dir>`).
pub fn shell_locale() -> SiteLocale {
    if let Some(loc) = use_context::<SiteLocale>() {
        return loc;
    }
    #[cfg(feature = "hydrate")]
    {
        *HYDRATED_INITIAL_LOCALE.get_or_init(read_locale_from_dom_meta)
    }
    #[cfg(not(feature = "hydrate"))]
    {
        SiteLocale::En
    }
}

/// Resolves the reactive `SiteLocale` inside `<Router>` (and falls back cleanly to `shell_locale()`
/// when called outside `<Router>`), honoring in-memory one-time-secret language overrides first,
/// then the reactive router pathname prefix / `?lang=` search parameter.
pub fn active_locale() -> SiteLocale {
    #[cfg(any(not(feature = "ssr"), test))]
    {
        if let Some(ovr) = use_context::<InMemoryLocaleOverride>()
            && let Some(loc) = ovr.0.get()
        {
            return loc;
        }
    }
    #[cfg(feature = "ssr")]
    {
        if let Some(loc) = use_context::<SiteLocale>() {
            return loc;
        }
    }
    if let Some(location) = use_context::<leptos_router::location::Location>() {
        let pathname = location.pathname.get();
        if let (_rest, Some(loc)) = strip_locale_prefix(&pathname) {
            return loc;
        }
        let search = location.search.get();
        if !search.is_empty()
            && let Some(lang_val) = extract_raw_query_value(&search, "lang")
            && let Some(loc) = SiteLocale::from_code(&lang_val)
        {
            return loc;
        }
        return SiteLocale::En;
    }
    shell_locale()
}

/// Renders natural localized prose containing backtick-delimited technical tokens (e.g.
/// ``"... `S3N\\x03` ... `K7M4-9R2W-T8X3` ..."``) into inline text + `<code dir="ltr">...</code>`
/// nodes without hitting `tachys`'s 16-child tuple limit and enforcing RTL bidi isolation (`6.16.4`).
pub fn render_prose_with_ltr_code(text: &str) -> AnyView {
    let parts: Vec<AnyView> = text
        .split('`')
        .enumerate()
        .filter(|(_idx, seg)| !seg.is_empty())
        .map(|(idx, seg)| {
            let owned = seg.to_owned();
            if idx % 2 == 1 {
                view! { <code dir="ltr">{owned}</code> }.into_any()
            } else {
                owned.into_any()
            }
        })
        .collect();
    parts.collect_view().into_any()
}

/// Escapes plain text + backtick-delimited `<code dir="ltr">...</code>` spans into safe HTML for
/// standalone Zero-JS `StandaloneZeroJsHtml` responses (`src/main.rs`).
pub fn format_backtick_html_escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    for (idx, seg) in text.split('`').enumerate() {
        if seg.is_empty() {
            continue;
        }
        if idx % 2 == 1 {
            out.push_str("<code dir=\"ltr\">");
            push_html_escaped(&mut out, seg);
            out.push_str("</code>");
        } else {
            push_html_escaped(&mut out, seg);
        }
    }
    out
}

pub fn push_html_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        if ch == '&' {
            out.push_str("&amp;");
        } else if ch == '<' {
            out.push_str("&lt;");
        } else if ch == '>' {
            out.push_str("&gt;");
        } else if ch == '"' {
            out.push_str("&quot;");
        } else if ch == '\'' {
            out.push_str("&#x27;");
        } else {
            out.push(ch);
        }
    }
}
