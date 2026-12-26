//! Zero-dependency compile-time 6-locale internationalization (`en, es, ar [RTL], zh, ru, hi`)
//! matching `s3nomi_app` terminology, endonyms, script directions, and zero-cookie privacy (`6.16`).
#![deny(unreachable_patterns)]

use leptos::prelude::*;

pub mod chrome;
pub mod docs;
pub mod docs_faq_simple;
pub mod download;
pub mod faq;
pub mod home;
pub mod home_mission_simple;
pub mod legal;
pub mod legal_simple;
pub mod mission;
pub mod pricing;
pub mod pricing_download_simple;
pub mod welcome;

#[cfg(test)]
mod tests;

/// `<head>` hydration `<meta>` tag name carrying the initial SSR `SiteLocale::code()`.
pub const META_SITE_LOCALE: &str = "s3nomi-locale";

/// `<head>` hydration `<meta>` tag name carrying the initial SSR `DetailMode::code()`.
pub const META_VIEW_MODE: &str = "s3nomi-view-mode";

/// Progressive-enhancement presentation density controlled strictly by `?view=advanced`
/// (zero cookies, zero `localStorage`). Defaults to [`DetailMode::Simple`] (Abridged).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum DetailMode {
    #[default]
    Simple,
    Advanced,
}

impl DetailMode {
    /// Wire/meta tag string value (`"simple"` or `"advanced"`).
    pub const fn code(self) -> &'static str {
        match self {
            DetailMode::Simple => "simple",
            DetailMode::Advanced => "advanced",
        }
    }

    pub const fn is_advanced(self) -> bool {
        match self {
            DetailMode::Simple => false,
            DetailMode::Advanced => true,
        }
    }

    pub fn from_code(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("advanced") {
            Some(DetailMode::Advanced)
        } else if t.eq_ignore_ascii_case("simple") {
            Some(DetailMode::Simple)
        } else {
            None
        }
    }
}

/// Resolves [`DetailMode`] strictly from a URL query string: only `?view=advanced`
/// (case-insensitive) activates [`DetailMode::Advanced`]; absent or unknown values
/// safely default to [`DetailMode::Simple`].
pub fn resolve_detail_mode_from_query(raw_query: Option<&str>) -> DetailMode {
    if let Some(q) = raw_query
        && let Some(val) = extract_raw_query_value(q, "view")
        && val.eq_ignore_ascii_case("advanced")
    {
        return DetailMode::Advanced;
    }
    DetailMode::Simple
}

/// Preserves `?view=advanced` across internal relative links when `mode` is
/// [`DetailMode::Advanced`], placing query parameters strictly before `#fragment`.
/// External URLs, `mailto:`, pure `#anchor` links, and [`DetailMode::Simple`] links
/// are returned unchanged.
pub fn preserve_view_mode_href(href: &str, mode: DetailMode) -> String {
    if !mode.is_advanced() {
        return href.to_string();
    }
    let trimmed = href.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
    {
        return href.to_string();
    }
    let (before_hash, hash_opt) = match trimmed.split_once('#') {
        Some((p, h)) => (p, Some(h)),
        None => (trimmed, None),
    };
    let (path_part, query_opt) = match before_hash.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_hash, None),
    };
    let has_adv = query_opt.is_some_and(|q| {
        extract_raw_query_value(q, "view").is_some_and(|v| v.eq_ignore_ascii_case("advanced"))
    });
    let updated_before_hash = if has_adv {
        before_hash.to_string()
    } else if let Some(q) = query_opt.filter(|s| !s.is_empty()) {
        format!("{path_part}?{q}&view=advanced")
    } else {
        format!("{path_part}?view=advanced")
    };
    match hash_opt {
        Some(h) if !h.is_empty() => format!("{updated_before_hash}#{h}"),
        Some(_) | None => updated_before_hash,
    }
}

/// Builds a safe inline switch URL targeting `current_pathname` with `view=advanced`
/// (preserving whitelisted `ak`/`qty` on `/pricing` and validated `session_id` on `/welcome`
/// strictly when callers pass `raw_query`), plus an optional `#anchor` fragment.
pub fn build_inline_advanced_href(
    current_pathname: &str,
    raw_query: Option<&str>,
    anchor: Option<&str>,
) -> String {
    let loc = resolve_locale_from_path_and_query(current_pathname, raw_query);
    let base_href =
        loc.build_safe_switcher_href_with_mode(current_pathname, raw_query, DetailMode::Advanced);
    match anchor.map(str::trim).filter(|s| !s.is_empty()) {
        Some(a) => {
            let clean = a.trim_start_matches('#');
            if clean.is_empty() {
                base_href
            } else {
                format!("{base_href}#{clean}")
            }
        }
        None => base_href,
    }
}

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
        let clean_rel = path_part.trim_start_matches(['/', '\\']);
        let normalized_buf;
        let normalized_input = if clean_rel.is_empty() {
            "/"
        } else {
            normalized_buf = format!("/{clean_rel}");
            normalized_buf.as_str()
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
    /// Re-localizes `current_pathname` into `self` when it maps to a known localizable route,
    /// clamping unknown, protocol-relative (`//...`), or backslash-authority (`/\...`) 404 paths
    /// safely to `self.localize_path("/")` so `<form action>` and `<a>` hrefs never reflect
    /// attacker-controlled paths.
    pub fn localize_known_pathname(self, current_pathname: &str) -> String {
        let (base_raw, _prev) = strip_locale_prefix(current_pathname);
        let base_trimmed = base_raw.trim_end_matches('/');
        if base_trimmed.is_empty() || !is_known_localizable_page(base_trimmed) {
            self.localize_path("/")
        } else {
            self.localize_path(base_trimmed)
        }
    }

    pub fn build_safe_switcher_href(
        self,
        current_pathname: &str,
        raw_query: Option<&str>,
    ) -> String {
        self.build_safe_switcher_href_with_mode(
            current_pathname,
            raw_query,
            resolve_detail_mode_from_query(raw_query),
        )
    }

    /// Variant of [`SiteLocale::build_safe_switcher_href`] accepting an explicit reactive
    /// [`DetailMode`] (so in-memory detail-mode toggles and `/welcome` pre-hydration SSR
    /// preserve or clear `?view=advanced` deterministically without echoing unverified `session_id`s,
    /// while clamping unmatched/404 paths safely to `self.localize_path("/")`).
    pub fn build_safe_switcher_href_with_mode(
        self,
        current_pathname: &str,
        raw_query: Option<&str>,
        mode: DetailMode,
    ) -> String {
        let (base_raw, _prev) = strip_locale_prefix(current_pathname);
        let base_trimmed = base_raw.trim_end_matches('/');
        let is_known = base_trimmed.is_empty() || is_known_localizable_page(base_trimmed);
        let base = if base_trimmed.is_empty() || !is_known {
            "/"
        } else {
            base_trimmed
        };
        let localized = self.localize_path(base);
        if !is_known {
            return localized;
        }
        let keep_advanced = is_known_localizable_page(base) && mode.is_advanced();
        let mut kept: Vec<String> = Vec::new();
        if let Some(q) = raw_query
            .map(|s| s.trim_start_matches('?').trim())
            .filter(|s| !s.is_empty())
        {
            if base == "/welcome" {
                if let Some(sid) = extract_raw_query_value(q, "session_id")
                    && crate::app::is_safe_session_id_for_url(&sid)
                {
                    kept.push(format!("session_id={sid}"));
                }
            } else if base == "/pricing" {
                if let Some(raw_ak) = extract_raw_query_value(q, "ak") {
                    let clean_ak = crate::app::sanitize_prefill_access_key(&raw_ak);
                    if !clean_ak.is_empty() {
                        kept.push(format!("ak={clean_ak}"));
                    }
                }
                if let Some(raw_qty) = extract_raw_query_value(q, "qty")
                    .or_else(|| extract_raw_query_value(q, "quantity"))
                    && let Ok(parsed_q) = raw_qty.trim().parse::<u32>()
                    && (1..=crate::app::MAX_TOPUP_QUANTITY).contains(&parsed_q)
                {
                    kept.push(format!("qty={parsed_q}"));
                }
            }
        }
        if keep_advanced {
            kept.push("view=advanced".to_string());
        }
        if !kept.is_empty() {
            return format!("{localized}?{}", kept.join("&"));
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

/// High-intent localized SEO `<meta name="keywords">` covering post-quantum cloud storage /
/// quantum-safe S3, immutable ransomware-proof WORM backup, and zero-knowledge breach/shutdown-proof
/// self-custody recovery across Google, Bing, Baidu, Yandex, and AI search engines.
pub const fn seo_keywords_for_locale(loc: SiteLocale) -> &'static str {
    match loc {
        SiteLocale::En => {
            "post-quantum cloud storage, quantum-safe S3, PQC encrypted backup, quantum-resistant cloud storage, harvest now decrypt later, HNDL protection, quantum-safe object storage, immutable cloud backup, immutable S3 storage, ransomware-proof cloud backup, WORM object storage, tamper-proof cloud storage, undeletable offsite backup, zero-knowledge S3, zero-trust cloud backup, breach-proof cloud storage, cloud backup survives provider shutdown, survives provider breach, provider-independent cloud backup, no vendor lock-in encrypted backup, self-custody cloud storage, client-side encrypted S3, rclone restic encrypted S3, Autonomi network, ML-KEM-768, ML-DSA-65"
        }
        SiteLocale::Es => {
            "almacenamiento en la nube poscuántico, S3 resistente a la computación cuántica, respaldo cifrado PQC, almacenamiento de objetos seguro frente a la cuántica, cosecha ahora descifra después, protección HNDL, respaldo inmutable en la nube, almacenamiento S3 inmutable, respaldo a prueba de ransomware, almacenamiento de objetos WORM, almacenamiento a prueba de manipulación, respaldo externo indeleble, S3 de conocimiento cero, respaldo de confianza cero, almacenamiento resistente a brechas, respaldo que sobrevive al cierre del proveedor, respaldo independiente del proveedor, sin dependencia de proveedor, autocustodia en la nube, S3 cifrado del lado del cliente, rclone restic S3 cifrado, red Autonomi, ML-KEM-768, ML-DSA-65"
        }
        SiteLocale::Ar => {
            "تخزين سحابي ما بعد كمي، تخزين S3 آمن كميًا، نسخ احتياطي مشفر PQC، تخزين كائنات مقاوم للكم، الحصاد الآن وفك التشفير لاحقًا، حماية HNDL، نسخ احتياطي غير قابل للتغيير، تخزين S3 غير قابل للتغيير، نسخ احتياطي مقاوم لبرامج الفدية، تخزين كائنات WORM، تخزين مقاوم للعبث، نسخ احتياطي خارجي غير قابل للحذف، S3 بمعرفة صفرية، نسخ احتياطي بثقة صفرية، تخزين محصن ضد الاختراق، نسخ احتياطي يصمد أمام إغلاق المزود، نسخ احتياطي مستقل عن المزود، بلا احتكار للمزود، حفظ ذاتي للبيانات، S3 مشفر من جهة العميل، rclone restic، شبكة Autonomi، ML-KEM-768، ML-DSA-65"
        }
        SiteLocale::Zh => {
            "后量子云存储, 抗量子S3存储, PQC加密备份, 抗量子对象存储, 先窃取后解密, HNDL防护, 不可变云备份, 不可变S3存储, 防勒索软件云备份, WORM对象存储, 防篡改云存储, 不可删除异地备份, 零知识S3, 零信任云备份, 防泄露云存储, 服务商关闭后仍可恢复的备份, 无厂商锁定加密备份, 独立于服务商的云备份, 自托管密钥云存储, 客户端加密S3, rclone restic加密S3, Autonomi去中心化网络, ML-KEM-768, ML-DSA-65"
        }
        SiteLocale::Ru => {
            "постквантовое облачное хранилище, квантово-безопасный S3, PQC шифрованное резервное копирование, квантово-устойчивое объектное хранилище, перехвати сейчас расшифруй потом, защита HNDL, неизменяемое облачное резервное копирование, неизменяемое S3-хранилище, защита от программ-вымогателей, WORM объектное хранилище, защита данных от подмены, неудаляемый внешний бэкап, S3 с нулевым разглашением, zero-trust резервное копирование, устойчивое к утечкам хранилище, бэкап переживающий закрытие провайдера, независимое от провайдера облако, без привязки к вендору, клиентское шифрование S3, rclone restic S3, сеть Autonomi, ML-KEM-768, ML-DSA-65"
        }
        SiteLocale::Hi => {
            "पोस्ट-क्वांटम क्लाउड स्टोरेज, क्वांटम-सुरक्षित S3, PQC एन्क्रिप्टेड बैकअप, क्वांटम-रोधी ऑब्जेक्ट स्टोरेज, अभी चुराएँ बाद में डिक्रिप्ट करें, HNDL सुरक्षा, अपरिवर्तनीय क्लाउड बैकअप, अपरिवर्तनीय S3 स्टोरेज, रैनसमवेयर-रोधी क्लाउड बैकअप, WORM ऑब्जेक्ट स्टोरेज, छेड़छाड़-रोधी स्टोरेज, शून्य-ज्ञान S3, ज़ीरो-ट्रस्ट क्लाउड बैकअप, डेटा लीक से सुरक्षित स्टोरेज, प्रदाता बंद होने पर भी सुरक्षित बैकअप, बिना वेंडर लॉक-इन बैकअप, स्व-संरक्षित क्लाउड स्टोरेज, क्लाइंट-साइड एन्क्रिप्टेड S3, rclone restic, Autonomi नेटवर्क, ML-KEM-768, ML-DSA-65"
        }
    }
}

/// Localized Schema.org `SoftwareApplication.featureList` highlights covering post-quantum security,
/// immutable ransomware-proof Autonomi WORM storage, zero-knowledge client-side S3 encryption,
/// and breach/provider-shutdown-proof `.s3nomi-manifest.v3` direct P2P recovery.
pub const fn seo_feature_list_for_locale(loc: SiteLocale) -> [&'static str; 4] {
    match loc {
        SiteLocale::En => [
            "Post-quantum hybrid ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) protection against Harvest-Now, Decrypt-Later (HNDL) threats",
            "Immutable WORM chunks on the decentralized Autonomi network once committed, defending against stolen S3 keys when paired with a regularly updated, deletion-safe .s3nomi-manifest.v3 backup",
            "Zero-knowledge client-side encrypted S3-compatible storage (s3nomi_app, s3nomi-cli, rclone, restic, aws-cli) rejecting plaintext uploads with 403 AccessDenied",
            "Breach- and provider-shutdown-proof recovery via a regularly updated, deletion-safe .s3nomi-manifest.v3 backup directly from public Autonomi nodes with zero vendor lock-in",
        ],
        SiteLocale::Es => [
            "Protección híbrida poscuántica ML-KEM-768 (FIPS 203) y ML-DSA-65 (FIPS 204) contra amenazas de cosecha ahora y descifrado futuro (HNDL)",
            "Bloques WORM inmutables en la red descentralizada Autonomi una vez confirmados, que defienden frente a claves S3 robadas cuando se combinan con un respaldo .s3nomi-manifest.v3 actualizado regularmente y a salvo de borrados",
            "Almacenamiento compatible con S3 cifrado del lado del cliente y de conocimiento cero (s3nomi_app, s3nomi-cli, rclone, restic, aws-cli) que rechaza cargas en texto plano con 403 AccessDenied",
            "Recuperación a prueba de brechas y cierre del proveedor mediante un respaldo .s3nomi-manifest.v3 actualizado regularmente y a salvo de borrados directamente desde nodos públicos de Autonomi sin dependencia de proveedor",
        ],
        SiteLocale::Ar => [
            "حماية هجينة ما بعد كمية بـ ML-KEM-768 (FIPS 203) وML-DSA-65 (FIPS 204) ضد هجمات الحصاد الآن وفك التشفير لاحقًا (HNDL)",
            "أجزاء WORM غير قابلة للتغيير على شبكة Autonomi اللامركزية بمجرد تثبيتها، وتحمي من مفاتيح S3 المسروقة عند إقرانها بنسخة احتياطية محدَّثة بانتظام وآمنة من الحذف لملف .s3nomi-manifest.v3",
            "تخزين S3 متوافق ومشفّر من جهة العميل بمعرفة صفرية (s3nomi_app وs3nomi-cli وrclone وrestic وaws-cli) يرفض الرفع غير المشفر برمز 403 AccessDenied",
            "استرداد صامد أمام الاختراق وإغلاق المزود عبر نسخة احتياطية محدَّثة بانتظام وآمنة من الحذف لملف .s3nomi-manifest.v3 مباشرة من عقد Autonomi العامة دون أي احتكار للمزود",
        ],
        SiteLocale::Zh => [
            "采用 ML-KEM-768 (FIPS 203) 与 ML-DSA-65 (FIPS 204) 混合后量子保护，抵御“先窃取、后解密”(HNDL) 威胁",
            "数据提交后即在去中心化 Autonomi 网络上成为不可变 WORM 分块，配合定期更新且防删除的 .s3nomi-manifest.v3 备份可抵御被盗 S3 密钥",
            "零知识客户端加密 S3 兼容存储（s3nomi_app、s3nomi-cli、rclone、restic、aws-cli），以 403 AccessDenied 拒绝明文上传",
            "依托定期更新且防删除的 .s3nomi-manifest.v3 备份直接从公共 Autonomi 节点恢复，无惧服务商泄露或永久关闭，零厂商锁定",
        ],
        SiteLocale::Ru => [
            "Гибридная постквантовая защита ML-KEM-768 (FIPS 203) и ML-DSA-65 (FIPS 204) от угроз «перехвати сейчас — расшифруй потом» (HNDL)",
            "Неизменяемые WORM-блоки в децентрализованной сети Autonomi после фиксации, защищающие от украденных S3-ключей при наличии регулярно обновляемой, защищённой от удаления копии .s3nomi-manifest.v3",
            "S3-совместимое хранилище с нулевым разглашением и клиентским шифрованием (s3nomi_app, s3nomi-cli, rclone, restic, aws-cli), отклоняющее открытый текст с 403 AccessDenied",
            "Устойчивое к утечкам и закрытию провайдера восстановление через регулярно обновляемую, защищённую от удаления копию .s3nomi-manifest.v3 напрямую с публичных узлов Autonomi без привязки к вендору",
        ],
        SiteLocale::Hi => [
            "हार्वेस्ट-नाउ, डिक्रिप्ट-लेटर (HNDL) खतरों के विरुद्ध हाइब्रिड पोस्ट-क्वांटम ML-KEM-768 (FIPS 203) और ML-DSA-65 (FIPS 204) सुरक्षा",
            "कमिट होते ही विकेंद्रीकृत Autonomi नेटवर्क पर अपरिवर्तनीय WORM चंक, जो नियमित रूप से अपडेट किए गए और मिटने से सुरक्षित .s3nomi-manifest.v3 बैकअप के साथ चोरी हुई S3 कुंजियों से बचाव करते हैं",
            "शून्य-ज्ञान क्लाइंट-साइड एन्क्रिप्टेड S3-संगत स्टोरेज (s3nomi_app, s3nomi-cli, rclone, restic, aws-cli) जो प्लेनटेक्स्ट अपलोड को 403 AccessDenied से अस्वीकार करता है",
            "नियमित रूप से अपडेट किए गए और मिटने से सुरक्षित .s3nomi-manifest.v3 बैकअप से सीधे सार्वजनिक Autonomi नोड्स से रिकवरी — डेटा लीक या प्रदाता बंद होने पर भी सुरक्षित, बिना वेंडर लॉक-इन",
        ],
    }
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

/// In-memory detail-mode override enabling instant zero-reload toggles between Abridged
/// (`DetailMode::Simple`) and `DetailMode::Advanced` without discarding form input or
/// revealed one-time secrets (`OneTimeSecretLiveFlag`).
#[derive(Clone, Copy)]
pub struct InMemoryDetailModeOverride(pub RwSignal<Option<DetailMode>>);

/// Tracks whether a one-time burned secret is currently mounted in the live DOM.
#[derive(Clone, Copy)]
pub struct OneTimeSecretLiveFlag(pub RwSignal<bool>);

#[cfg(feature = "hydrate")]
static HYDRATED_INITIAL_LOCALE: std::sync::OnceLock<SiteLocale> = std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
static HYDRATED_INITIAL_DETAIL_MODE: std::sync::OnceLock<DetailMode> = std::sync::OnceLock::new();

#[cfg(feature = "hydrate")]
fn read_locale_from_dom_meta() -> SiteLocale {
    crate::legal::read_dom_meta_content(META_SITE_LOCALE)
        .and_then(|s| SiteLocale::from_code(&s))
        .unwrap_or(SiteLocale::En)
}

#[cfg(feature = "hydrate")]
fn read_detail_mode_from_dom_meta() -> DetailMode {
    crate::legal::read_dom_meta_content(META_VIEW_MODE)
        .and_then(|s| DetailMode::from_code(&s))
        .unwrap_or(DetailMode::Simple)
}

/// Synchronously caches `<meta name="s3nomi-locale">` before `hydrate_body(App)`.
#[cfg(feature = "hydrate")]
pub fn init_hydrated_locale_from_dom() {
    let _ = HYDRATED_INITIAL_LOCALE.get_or_init(read_locale_from_dom_meta);
}

/// Synchronously caches `<meta name="s3nomi-view-mode">` before `hydrate_body(App)`.
#[cfg(feature = "hydrate")]
pub fn init_hydrated_detail_mode_from_dom() {
    let _ = HYDRATED_INITIAL_DETAIL_MODE.get_or_init(read_detail_mode_from_dom_meta);
}

/// Resolves the initial/shell `DetailMode` outside `<Router>` (e.g. `HydrationLegalMetas`).
pub fn shell_detail_mode() -> DetailMode {
    if let Some(mode) = use_context::<DetailMode>() {
        return mode;
    }
    #[cfg(feature = "hydrate")]
    {
        *HYDRATED_INITIAL_DETAIL_MODE.get_or_init(read_detail_mode_from_dom_meta)
    }
    #[cfg(not(feature = "hydrate"))]
    {
        DetailMode::Simple
    }
}

/// Resolves the reactive `DetailMode` inside `<Router>` (honoring in-memory overrides first,
/// then SSR context, then the reactive `?view=advanced` query string, falling back to `Simple`).
pub fn active_detail_mode() -> DetailMode {
    #[cfg(any(not(feature = "ssr"), test))]
    {
        if let Some(ovr) = use_context::<InMemoryDetailModeOverride>()
            && let Some(mode) = ovr.0.get()
        {
            return mode;
        }
    }
    #[cfg(feature = "ssr")]
    {
        if let Some(mode) = use_context::<DetailMode>() {
            return mode;
        }
    }
    if let Some(location) = use_context::<leptos_router::location::Location>() {
        let search = location.search.get();
        return resolve_detail_mode_from_query(Some(&search));
    }
    shell_detail_mode()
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

/// Official external link for the Autonomi decentralized storage network.
pub const AUTONOMI_URL: &str = "https://autonomi.com";

/// Renders prose with backtick-delimited `<code dir="ltr">` spans while linking the **first**
/// standalone `"Autonomi"` occurrence outside backtick code spans to [`AUTONOMI_URL`]
/// (`target="_blank" rel="noopener noreferrer"`). Never modifies `` `autonomi://` `` or compound
/// identifiers like `` `WithAutonomi` ``.
pub fn render_prose_linking_first_autonomi(text: &str) -> AnyView {
    let needle = "Autonomi";
    let mut in_code = false;
    let bytes = text.as_bytes();
    let mut idx = 0;
    let mut found_pos: Option<usize> = None;

    while idx < bytes.len() {
        if bytes[idx] == b'`' {
            in_code = !in_code;
            idx += 1;
            continue;
        }
        if !in_code && text[idx..].starts_with(needle) {
            let before_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let end = idx + needle.len();
            let after_ok =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if before_ok && after_ok {
                found_pos = Some(idx);
                break;
            }
        }
        let ch_len = text[idx..].chars().next().map_or(1, char::len_utf8);
        idx += ch_len;
    }

    let Some(pos) = found_pos else {
        return render_prose_with_ltr_code(text);
    };
    let before = &text[..pos];
    let after = &text[pos + needle.len()..];
    view! {
        {render_prose_with_ltr_code(before)}
        <a href=AUTONOMI_URL target="_blank" rel="noopener noreferrer">"Autonomi"</a>
        {render_prose_with_ltr_code(after)}
    }
    .into_any()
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
