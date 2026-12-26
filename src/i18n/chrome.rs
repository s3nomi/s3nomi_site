use super::SiteLocale;

/// Localized navigation chrome, footer, 404, and rate-limit copy (`6.16`).
pub struct ChromeCopy {
    pub skip_to_main: &'static str,
    pub brand_home_aria: &'static str,
    pub nav_main_aria: &'static str,
    pub nav_menu_toggle_aria: &'static str,
    pub nav_menu_jump_to_links: &'static str,
    pub nav_footer_aria: &'static str,
    pub nav_on_this_page_aria: &'static str,
    pub nav_pricing: &'static str,
    pub nav_download: &'static str,
    pub nav_developers: &'static str,
    pub nav_mission: &'static str,
    pub nav_faq: &'static str,
    pub nav_github: &'static str,
    pub nav_github_aria: &'static str,
    pub nav_terms: &'static str,
    pub nav_privacy: &'static str,
    pub nav_law_enforcement: &'static str,
    pub lang_switcher_aria: &'static str,
    pub lang_menu_label: &'static str,
    pub view_mode_toggle_label: &'static str,
    pub view_mode_announced_advanced: &'static str,
    pub view_mode_announced_simple: &'static str,
    pub inline_simple_switch_label: &'static str,
    pub footer_storage_clause: &'static str,
    pub not_found_meta_title: &'static str,
    pub not_found_meta_desc: &'static str,
    pub not_found_eyebrow: &'static str,
    pub not_found_h1: &'static str,
    pub not_found_lead: &'static str,
    pub back_to_home: &'static str,
    pub view_pricing: &'static str,
    pub rate_limit_title: &'static str,
    pub rate_limit_h1: &'static str,
    pub alpha_banner_region_aria: &'static str,
    pub alpha_banner_badge: &'static str,
    pub alpha_banner_text: &'static str,
}

const EN: ChromeCopy = ChromeCopy {
    skip_to_main: "Skip to main content",
    brand_home_aria: "s3nomi home",
    nav_main_aria: "Main",
    nav_menu_toggle_aria: "Main menu",
    nav_menu_jump_to_links: "Jump to main menu",
    nav_footer_aria: "Footer",
    nav_on_this_page_aria: "On this page",
    nav_pricing: "Pricing",
    nav_download: "Download",
    nav_developers: "Developers",
    nav_mission: "Mission",
    nav_faq: "FAQ",
    nav_github: "GitHub",
    nav_github_aria: "s3nomi_app on GitHub (opens in a new tab)",
    nav_terms: "Terms",
    nav_privacy: "Privacy",
    nav_law_enforcement: "Law Enforcement",
    lang_switcher_aria: "Language",
    lang_menu_label: "Select language",
    view_mode_toggle_label: "Advanced",
    view_mode_announced_advanced: "Switched to Advanced technical view",
    view_mode_announced_simple: "Switched to standard summary view",
    inline_simple_switch_label: "← Less detail",
    footer_storage_clause: ". Storage lives on the Autonomi network; we never hold your encryption keys.",
    not_found_meta_title: "Page not found — s3nomi",
    not_found_meta_desc: "The requested page could not be found on s3nomi.",
    not_found_eyebrow: "404",
    not_found_h1: "Page not found",
    not_found_lead: "There is no page at this address. Check the URL for typos, or head back to the home page.",
    back_to_home: "Back to home",
    view_pricing: "View pricing",
    rate_limit_title: "Too Many Requests — s3nomi",
    rate_limit_h1: "Too Many Requests",
    alpha_banner_region_aria: "Alpha test mode notice",
    alpha_banner_badge: "ALPHA TEST MODE ONLY",
    alpha_banner_text: "Autonomi Devnet test environment — invitation required. Stored data is temporary and may be wiped at any time; test checkouts never charge real payment cards.",
};

const ES: ChromeCopy = ChromeCopy {
    skip_to_main: "Ir al contenido principal",
    brand_home_aria: "Inicio de s3nomi",
    nav_main_aria: "Navegación principal",
    nav_menu_toggle_aria: "Menú principal",
    nav_menu_jump_to_links: "Ir al menú principal",
    nav_footer_aria: "Pie de página",
    nav_on_this_page_aria: "En esta página",
    nav_pricing: "Precios",
    nav_download: "Descargar",
    nav_developers: "Desarrolladores",
    nav_mission: "Misión",
    nav_faq: "Preguntas frecuentes",
    nav_github: "GitHub",
    nav_github_aria: "s3nomi_app en GitHub (se abre en una pestaña nueva)",
    nav_terms: "Términos",
    nav_privacy: "Privacidad",
    nav_law_enforcement: "Autoridades",
    lang_switcher_aria: "Idioma",
    lang_menu_label: "Seleccionar idioma",
    view_mode_toggle_label: "Avanzado",
    view_mode_announced_advanced: "Cambiado a la vista técnica Avanzada",
    view_mode_announced_simple: "Cambiado a la vista de resumen estándar",
    inline_simple_switch_label: "← Menos detalles",
    footer_storage_clause: ". El almacenamiento reside en la red Autonomi; nunca guardamos tus claves de cifrado.",
    not_found_meta_title: "Página no encontrada — s3nomi",
    not_found_meta_desc: "No se pudo encontrar la página solicitada en s3nomi.",
    not_found_eyebrow: "404",
    not_found_h1: "Página no encontrada",
    not_found_lead: "No hay ninguna página en esta dirección. Revisa si la URL tiene errores o vuelve a la página de inicio.",
    back_to_home: "Volver al inicio",
    view_pricing: "Ver precios",
    rate_limit_title: "Demasiadas solicitudes — s3nomi",
    rate_limit_h1: "Demasiadas solicitudes",
    alpha_banner_region_aria: "Aviso de modo de prueba alfa",
    alpha_banner_badge: "SOLO MODO DE PRUEBA ALFA",
    alpha_banner_text: "Entorno de pruebas Autonomi Devnet — se requiere invitación. Los datos almacenados son temporales y pueden borrarse en cualquier momento; los pagos de prueba nunca cobran tarjetas reales.",
};

const AR: ChromeCopy = ChromeCopy {
    skip_to_main: "انتقل إلى المحتوى الرئيسي",
    brand_home_aria: "الصفحة الرئيسية لـ s3nomi",
    nav_main_aria: "التنقل الرئيسي",
    nav_menu_toggle_aria: "القائمة الرئيسية",
    nav_menu_jump_to_links: "الانتقال إلى القائمة الرئيسية",
    nav_footer_aria: "التذييل",
    nav_on_this_page_aria: "في هذه الصفحة",
    nav_pricing: "الأسعار",
    nav_download: "التنزيل",
    nav_developers: "المطورون",
    nav_mission: "الرسالة",
    nav_faq: "الأسئلة الشائعة",
    nav_github: "GitHub",
    nav_github_aria: "s3nomi_app على GitHub (يُفتح في تبويب جديد)",
    nav_terms: "الشروط",
    nav_privacy: "الخصوصية",
    nav_law_enforcement: "جهات إنفاذ القانون",
    lang_switcher_aria: "اللغة",
    lang_menu_label: "اختر اللغة",
    view_mode_toggle_label: "متقدم",
    view_mode_announced_advanced: "تم التبديل إلى العرض التقني المتقدم",
    view_mode_announced_simple: "تم التبديل إلى العرض الموجز القياسي",
    inline_simple_switch_label: "→ تفاصيل أقل",
    footer_storage_clause: ". يتم التخزين على شبكة Autonomi؛ نحن لا نحتفظ بمفاتيح التشفير الخاصة بك مطلقًا.",
    not_found_meta_title: "الصفحة غير موجودة — s3nomi",
    not_found_meta_desc: "تعذّر العثور على الصفحة المطلوبة على s3nomi.",
    not_found_eyebrow: "404",
    not_found_h1: "الصفحة غير موجودة",
    not_found_lead: "لا توجد صفحة على هذا العنوان. تحقّق من صحة الرابط أو عُد إلى الصفحة الرئيسية.",
    back_to_home: "العودة إلى الرئيسية",
    view_pricing: "عرض الأسعار",
    rate_limit_title: "طلبات كثيرة جدًا — s3nomi",
    rate_limit_h1: "طلبات كثيرة جدًا",
    alpha_banner_region_aria: "إشعار وضع الاختبار الأولي ألفا",
    alpha_banner_badge: "وضع اختبار ألفا فقط",
    alpha_banner_text: "بيئة اختبار Autonomi Devnet — تتطلب دعوة. البيانات المخزّنة مؤقتة وقد تُمسح في أي وقت؛ عمليات الدفع التجريبية لا تخصم أبدًا من البطاقات الحقيقية.",
};

const ZH: ChromeCopy = ChromeCopy {
    skip_to_main: "跳至主要内容",
    brand_home_aria: "s3nomi 首页",
    nav_main_aria: "主导航",
    nav_menu_toggle_aria: "主菜单",
    nav_menu_jump_to_links: "跳转到主菜单",
    nav_footer_aria: "页脚导航",
    nav_on_this_page_aria: "本页目录",
    nav_pricing: "定价",
    nav_download: "下载",
    nav_developers: "开发者",
    nav_mission: "使命",
    nav_faq: "常见问题",
    nav_github: "GitHub",
    nav_github_aria: "GitHub 上的 s3nomi_app（在新标签页中打开）",
    nav_terms: "条款",
    nav_privacy: "隐私",
    nav_law_enforcement: "执法协助",
    lang_switcher_aria: "语言",
    lang_menu_label: "选择语言",
    view_mode_toggle_label: "高级",
    view_mode_announced_advanced: "已切换到高级技术视图",
    view_mode_announced_simple: "已切换到标准摘要视图",
    inline_simple_switch_label: "← 较少细节",
    footer_storage_clause: "。数据存储在 Autonomi 网络上；我们绝不持有您的加密密钥。",
    not_found_meta_title: "页面未找到 — s3nomi",
    not_found_meta_desc: "在 s3nomi 上找不到所请求的页面。",
    not_found_eyebrow: "404",
    not_found_h1: "页面未找到",
    not_found_lead: "该地址不存在任何页面。请检查 URL 是否拼写有误，或返回首页。",
    back_to_home: "返回首页",
    view_pricing: "查看定价",
    rate_limit_title: "请求过多 — s3nomi",
    rate_limit_h1: "请求过多",
    alpha_banner_region_aria: "Alpha 测试模式通知",
    alpha_banner_badge: "仅限 ALPHA 测试模式",
    alpha_banner_text: "Autonomi Devnet 测试环境 — 需要邀请码。存储的数据为临时数据，随时可能被清除；测试结账绝不会向真实银行卡扣款。",
};

const RU: ChromeCopy = ChromeCopy {
    skip_to_main: "Перейти к основному содержимому",
    brand_home_aria: "Главная страница s3nomi",
    nav_main_aria: "Основная навигация",
    nav_menu_toggle_aria: "Главное меню",
    nav_menu_jump_to_links: "Перейти к главному меню",
    nav_footer_aria: "Нижняя навигация",
    nav_on_this_page_aria: "На этой странице",
    nav_pricing: "Тарифы",
    nav_download: "Скачать",
    nav_developers: "Разработчикам",
    nav_mission: "Миссия",
    nav_faq: "Вопросы и ответы",
    nav_github: "GitHub",
    nav_github_aria: "s3nomi_app на GitHub (откроется в новой вкладке)",
    nav_terms: "Условия",
    nav_privacy: "Конфиденциальность",
    nav_law_enforcement: "Правоохранительным органам",
    lang_switcher_aria: "Язык",
    lang_menu_label: "Выбрать язык",
    view_mode_toggle_label: "Подробно",
    view_mode_announced_advanced: "Включён подробный технический режим",
    view_mode_announced_simple: "Включён стандартный краткий режим",
    inline_simple_switch_label: "← Меньше подробностей",
    footer_storage_clause: ". Хранилище работает в сети Autonomi; мы никогда не храним ваши ключи шифрования.",
    not_found_meta_title: "Страница не найдена — s3nomi",
    not_found_meta_desc: "Запрошенная страница не найдена на s3nomi.",
    not_found_eyebrow: "404",
    not_found_h1: "Страница не найдена",
    not_found_lead: "По этому адресу нет страницы. Проверьте URL на опечатки или вернитесь на главную страницу.",
    back_to_home: "На главную",
    view_pricing: "Посмотреть тарифы",
    rate_limit_title: "Слишком много запросов — s3nomi",
    rate_limit_h1: "Слишком много запросов",
    alpha_banner_region_aria: "Уведомление о режиме альфа-тестирования",
    alpha_banner_badge: "ТОЛЬКО РЕЖИМ АЛЬФА-ТЕСТА",
    alpha_banner_text: "Тестовая среда Autonomi Devnet — требуется приглашение. Хранимые данные временные и могут быть удалены в любой момент; тестовые платежи никогда не списывают средства с реальных карт.",
};

const HI: ChromeCopy = ChromeCopy {
    skip_to_main: "मुख्य सामग्री पर जाएँ",
    brand_home_aria: "s3nomi होम",
    nav_main_aria: "मुख्य नेविगेशन",
    nav_menu_toggle_aria: "मुख्य मेनू",
    nav_menu_jump_to_links: "मुख्य मेनू पर जाएँ",
    nav_footer_aria: "फ़ुटर नेविगेशन",
    nav_on_this_page_aria: "इस पृष्ठ पर",
    nav_pricing: "मूल्य निर्धारण",
    nav_download: "डाउनलोड",
    nav_developers: "डेवलपर्स",
    nav_mission: "मिशन",
    nav_faq: "सामान्य प्रश्न",
    nav_github: "GitHub",
    nav_github_aria: "GitHub पर s3nomi_app (नई टैब में खुलता है)",
    nav_terms: "शर्तें",
    nav_privacy: "गोपनीयता",
    nav_law_enforcement: "कानून प्रवर्तन",
    lang_switcher_aria: "भाषा",
    lang_menu_label: "भाषा चुनें",
    view_mode_toggle_label: "उन्नत",
    view_mode_announced_advanced: "उन्नत तकनीकी दृश्य पर स्विच किया गया",
    view_mode_announced_simple: "मानक सारांश दृश्य पर स्विच किया गया",
    inline_simple_switch_label: "← कम विवरण",
    footer_storage_clause: "। भंडारण Autonomi नेटवर्क पर रहता है; हम आपकी एन्क्रिप्शन कुंजियाँ कभी नहीं रखते।",
    not_found_meta_title: "पृष्ठ नहीं मिला — s3nomi",
    not_found_meta_desc: "अनुरोधित पृष्ठ s3nomi पर नहीं मिला।",
    not_found_eyebrow: "404",
    not_found_h1: "पृष्ठ नहीं मिला",
    not_found_lead: "इस पते पर कोई पृष्ठ मौजूद नहीं है। URL में वर्तनी जाँचें, या होम पृष्ठ पर वापस जाएँ।",
    back_to_home: "होम पर वापस जाएँ",
    view_pricing: "मूल्य निर्धारण देखें",
    rate_limit_title: "बहुत अधिक अनुरोध — s3nomi",
    rate_limit_h1: "बहुत अधिक अनुरोध",
    alpha_banner_region_aria: "अल्फ़ा परीक्षण मोड सूचना",
    alpha_banner_badge: "केवल अल्फ़ा परीक्षण मोड",
    alpha_banner_text: "Autonomi Devnet परीक्षण वातावरण — निमंत्रण आवश्यक है। संग्रहीत डेटा अस्थायी है और किसी भी समय मिटाया जा सकता है; परीक्षण चेकआउट कभी भी वास्तविक कार्ड से शुल्क नहीं लेते।",
};

pub const fn chrome_copy(locale: SiteLocale) -> &'static ChromeCopy {
    match locale {
        SiteLocale::En => &EN,
        SiteLocale::Es => &ES,
        SiteLocale::Ar => &AR,
        SiteLocale::Zh => &ZH,
        SiteLocale::Ru => &RU,
        SiteLocale::Hi => &HI,
    }
}

pub fn format_rate_limit_body(locale: SiteLocale, retry_secs: u64) -> String {
    match locale {
        SiteLocale::En => {
            format!(
                "Too many requests from this address. Please wait {retry_secs} seconds and try again."
            )
        }
        SiteLocale::Es => {
            format!(
                "Demasiadas solicitudes desde esta dirección. Espera {retry_secs} segundos e inténtalo de nuevo."
            )
        }
        SiteLocale::Ar => {
            format!(
                "طلبات كثيرة جدًا من هذا العنوان. يُرجى الانتظار {retry_secs} ثانية ثم المحاولة مرة أخرى."
            )
        }
        SiteLocale::Zh => {
            format!("来自此地址的请求过多。请等待 {retry_secs} 秒后重试。")
        }
        SiteLocale::Ru => {
            format!(
                "Слишком много запросов с этого адреса. Пожалуйста, подождите {retry_secs} сек. и повторите попытку."
            )
        }
        SiteLocale::Hi => {
            format!(
                "इस पते से बहुत अधिक अनुरोध आए हैं। कृपया {retry_secs} सेकंड प्रतीक्षा करें और पुनः प्रयास करें।"
            )
        }
    }
}

/// Prefix/suffix split around `{page_title}` for `#s3nomi-route-announcer` (`6.17.2`).
pub const fn route_announced_parts(
    locale: SiteLocale,
) -> (Option<&'static str>, Option<&'static str>) {
    match locale {
        SiteLocale::En => (Some("Navigated to "), None),
        SiteLocale::Es => (Some("Navegado a "), None),
        SiteLocale::Ar => (Some("تم الانتقال إلى "), None),
        SiteLocale::Zh => (Some("已导航至 "), None),
        SiteLocale::Ru => (Some("Выполнен переход на страницу: "), None),
        SiteLocale::Hi => (None, Some(" पर नेविगेट किया गया")),
    }
}

/// Formats the localized SPA route-change announcement for `#s3nomi-route-announcer` (`6.17.2`).
pub fn format_route_announced(locale: SiteLocale, page_title: &str) -> String {
    let (prefix, suffix) = route_announced_parts(locale);
    let pre = prefix.unwrap_or_default();
    let suf = suffix.unwrap_or_default();
    format!("{pre}{page_title}{suf}")
}
