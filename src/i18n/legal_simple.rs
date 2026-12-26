//! 6-locale (`En`, `Es [es-419]`, `Ar [RTL]`, `Zh`, `Ru`, `Hi`) non-binding plain-language
//! summary cards shown at the top of `/terms`, `/privacy`, and `/law-enforcement` in Abridged view.
//!
//! Each summary clearly disclaims that it is provided strictly for convenience and that the full
//! legally binding text immediately follows below.

use super::SiteLocale;

/// Plain-language overview card rendered above the full binding legal document.
#[derive(Clone, Copy, Debug)]
pub struct LegalPlainSummaryCopy {
    pub badge: &'static str,
    pub heading: &'static str,
    pub disclaimer: &'static str,
    pub bullets: &'static [&'static str],
    pub adv_prompt: &'static str,
}

const TERMS_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Plain-language summary",
    heading: "Key points at a glance",
    disclaimer: "This summary is a non-binding plain-language overview for convenience only. The full, legally binding Terms of Service follow immediately below.",
    bullets: &[
        "Files lock on your device before upload (unencrypted uploads are rejected; other S3 tools must enable client-side encryption first). We never hold your passwords, vault keys, or 2-of-3 family recovery cards—losing them all makes files unrecoverable.",
        "Zero-email accounts, offered outside the European Economic Area (EEA). Access starts immediately; completing checkout waives statutory digital-content cooling-off/withdrawal rights where permitted.",
        "Pricing: $100/year (or non-renewing 1-year pass) for 8.4 GiB/month (100 GiB/year), non-renewing $40 6-month pass for 40 GiB, optional $10 / 10 GiB top-ups (unused balance rolls over until active term end). All purchases are final and non-refundable (except automatic EEA exclusion refunds or where required by law).",
        "You are buying storage first. After operating costs, we intend to fund verification research—not a donation, investment, or binding promise.",
        "Illegal content, malware, abuse, and HIPAA health records are forbidden. We act on valid copyright and abuse notices targeting specific accounts or items without decrypting files.",
    ],
    adv_prompt: "Want full technical & legal clauses? Switch to Advanced view or read the Terms below →",
};

const TERMS_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Puntos clave de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de los Términos del Servicio aparece justo debajo.",
    bullets: &[
        "Sus archivos se bloquean en su dispositivo antes de subirlos (las cargas sin cifrar se rechazan; con otras herramientas S3 debe activar primero el cifrado del lado del cliente). Nunca guardamos contraseñas, llaves ni tarjetas familiares 2 de 3: perderlas todas impide recuperarlos.",
        "Cuentas sin correo, solo fuera del Espacio Económico Europeo (EEE). El acceso empieza de inmediato; completar el pago renuncia a los derechos legales de desistimiento o reflexión sobre contenido digital donde lo permita la ley.",
        "Precios: $100/año (o pase de 1 año sin renovación) por 8.4 GiB/mes (100 GiB/año), pase de 6 meses sin renovación por $40 (40 GiB), recargas opcionales de $10 por 10 GiB (el saldo no usado se acumula hasta el fin del período activo). Todas las compras son definitivas y no reembolsables (salvo reembolsos automáticos por exclusión del EEE o exigencia legal).",
        "Primero compra almacenamiento. Tras costos operativos, buscamos financiar investigación de verificación — no es donación, inversión ni promesa vinculante.",
        "Se prohíben contenido ilegal, malware, abuso y datos médicos HIPAA. Atendemos avisos válidos de derechos de autor y abuso contra cuentas o elementos específicos sin descifrar archivos.",
    ],
    adv_prompt: "¿Desea las cláusulas completas? Cambie a la vista Avanzada o lea los Términos abajo →",
};

const TERMS_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "أهم النقاط في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لشروط الخدمة يرد مباشرة أدناه.",
    bullets: &[
        "تُقفل ملفاتك على جهازك قبل الرفع (تُرفض عمليات الرفع غير المشفّرة؛ ومع أدوات S3 الأخرى يجب تفعيل التشفير من جهة العميل أولًا). لا نحتفظ بكلمات مرورك أو مفاتيحك أو بطاقات الاسترداد العائلي 2 من 3 — فقدانها جميعًا يمنع الاسترجاع.",
        "حسابات دون بريد إلكتروني خارج المنطقة الاقتصادية الأوروبية (EEA). يبدأ الوصول فورًا؛ وإتمام الدفع يُسقط حقوق العدول أو الانسحاب القانونية للمحتوى الرقمي حيثما يجيز القانون ذلك.",
        "الأسعار: $100 سنويًا (أو بطاقة سنة غير متجددة) لـ 8.4 GiB شهريًا (100 GiB سنويًا)، وبطاقة 6 أشهر غير متجددة بـ $40 (40 GiB)، وإضافات اختيارية $10 لكل 10 GiB (يُرحَّل الرصيد غير المستخدم حتى نهاية المدة النشطة). جميع المشتريات نهائية وغير قابلة للاسترداد (باستثناء الاسترداد التلقائي لاستبعاد EEA أو حيثما يقتضي القانون).",
        "أنت تشتري تخزينًا أولًا. بعد التكاليف نعتزم تمويل أبحاث التحقق — وليس تبرعًا أو استثمارًا أو وعدًا ملزمًا.",
        "يُحظر المحتوى غير القانوني والبرمجيات الضارة وإساءة الاستخدام وسجلات HIPAA. نستجيب لإشعارات حقوق النشر وإساءة الاستخدام الصحيحة الموجّهة لحسابات أو عناصر محددة دون فك تشفير الملفات أبدًا.",
    ],
    adv_prompt: "هل تريد البنود الكاملة؟ انتقل إلى العرض المتقدم أو اقرأ الشروط أدناه ←",
};

const TERMS_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "核心要点一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《服务条款》紧随下方。",
    bullets: &[
        "文件在上传前于您的设备上锁定（未加密上传会被拒绝；使用其他 S3 工具时须先启用客户端加密）。我们不保存密码、密钥或 2-of-3 家庭恢复卡——全部丢失则无法恢复。",
        "无邮箱账户，仅面向欧洲经济区（EEA）以外提供。服务即时开通；完成结账即放弃适用的法定数字内容冷静期或撤回权。",
        "定价：$100/年（或不续费 1 年预付通行证）含 8.4 GiB/月（100 GiB/年），不续费 $40 的 6 个月通行证含 40 GiB，可选 $10/10 GiB 扩容包（未用余额结转至当前有效服务期结束）。所有购买均最终成交且不可退款（EEA 排除自动全额退款或法定要求除外）。",
        "您首先购买的是存储。扣除运营成本后，我们计划将净收益投入验证研究——并非捐赠、投资或约束性承诺。",
        "禁止违法内容、恶意软件、滥用及 HIPAA 医疗记录。我们按规定处理针对特定账户或对象的有效版权与滥用通知，从不解密文件。",
    ],
    adv_prompt: "想查看完整条款？切换到高级视图，或阅读下方完整条款 →",
};

const TERMS_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Главное в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Условий использования приведён сразу ниже.",
    bullets: &[
        "Файлы шифруются на вашем устройстве до отправки (незашифрованные загрузки отклоняются; в сторонних инструментах S3 сначала включите клиентское шифрование). Мы не храним пароли, ключи и семейные карточки 2 из 3 — потеря всех копий необратима.",
        "Аккаунты без почты, только вне Европейской экономической зоны (ЕЭЗ). Доступ открывается сразу; завершение оплаты означает отказ от законного периода охлаждения или отзыва для цифрового контента, где это допустимо.",
        "Тарифы: $100/год (или неавтопродлеваемый годовой пропуск) — 8.4 GiB/мес (100 GiB/год), неавтопродлеваемый 6-мес пропуск за $40 — 40 GiB, необязательные пакеты $10 за 10 GiB (неиспользованный остаток переносится до конца активного срока). Покупки окончательны и невозвратны (кроме автовозврата из-за исключения ЕЭЗ или требований закона).",
        "Прежде всего вы покупаете хранилище. После расходов мы намерены финансировать исследования верификации — не пожертвование, не инвестиция и не обязывающее обещание.",
        "Запрещены незаконные материалы, вредоносное ПО, злоупотребления и медданные HIPAA. Обоснованные жалобы на нарушение авторских прав и злоупотребления рассматриваются в отношении конкретных аккаунтов или объектов без расшифровки файлов.",
    ],
    adv_prompt: "Нужны полные положения? Переключитесь в расширенный режим или читайте Условия ниже →",
};

const TERMS_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "मुख्य बातें एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी सेवा की शर्तें ठीक नीचे दी गई हैं।",
    bullets: &[
        "फ़ाइलें अपलोड से पहले आपके डिवाइस पर लॉक होती हैं (बिना एन्क्रिप्शन के अपलोड अस्वीकार किए जाते हैं; अन्य S3 टूल्स के लिए पहले क्लाइंट-साइड एन्क्रिप्शन सक्षम करें)। हम पासवर्ड, कुंजियाँ या 2-ऑफ़-3 रिकवरी कार्ड नहीं रखते—सभी खो जाने पर फ़ाइलें वापस नहीं मिलेंगी।",
        "बिना ईमेल खाते, यूरोपीय आर्थिक क्षेत्र (EEA) के बाहर। सेवा तुरंत शुरू होती है; जहाँ कानून अनुमति दे, चेकआउट पूरा करने से डिजिटल सामग्री के वैधानिक कूलिंग-ऑफ़ या निकासी अधिकार समाप्त हो जाते हैं।",
        "कीमतें: $100/वर्ष (या बिना नवीनीकरण वाला 1-वर्षीय पास) में 8.4 GiB/माह (100 GiB/वर्ष), बिना नवीनीकरण वाला $40 का 6-माह पास (40 GiB), वैकल्पिक $10/10 GiB टॉप-अप (अप्रयुक्त शेष सक्रिय अवधि के अंत तक आगे जुड़ता रहता है)। सभी खरीद अंतिम और गैर-रिफ़ंडेबल हैं (EEA बहिष्करण पर स्वचालित रिफ़ंड या कानूनी बाध्यता को छोड़कर)।",
        "आप पहले स्टोरेज खरीद रहे हैं। खर्च के बाद शुद्ध आय सत्यापन शोध में लगाने का इरादा है—दान, निवेश या बाध्यकारी वादा नहीं।",
        "अवैध सामग्री, मैलवेयर, दुरुपयोग और HIPAA मेडिकल रिकॉर्ड वर्जित हैं। विशिष्ट खातों या वस्तुओं को लक्षित करने वाली वैध कॉपीराइट और दुरुपयोग सूचनाओं पर बिना डिक्रिप्ट किए कार्रवाई की जाती है।",
    ],
    adv_prompt: "पूर्ण कानूनी धाराएँ देखना चाहते हैं? उन्नत दृश्य पर जाएँ या नीचे शर्तें पढ़ें →",
};

pub const fn terms_plain_summary(locale: SiteLocale) -> &'static LegalPlainSummaryCopy {
    match locale {
        SiteLocale::En => &TERMS_SUMMARY_EN,
        SiteLocale::Es => &TERMS_SUMMARY_ES,
        SiteLocale::Ar => &TERMS_SUMMARY_AR,
        SiteLocale::Zh => &TERMS_SUMMARY_ZH,
        SiteLocale::Ru => &TERMS_SUMMARY_RU,
        SiteLocale::Hi => &TERMS_SUMMARY_HI,
    }
}

const PRIVACY_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Plain-language summary",
    heading: "Your privacy at a glance",
    disclaimer: "This summary is a non-binding plain-language overview for convenience only. The full, legally binding Privacy Policy follows immediately below.",
    bullets: &[
        "s3nomi stores zero customer emails, card numbers, or permanent IP logs. Stripe processes payments (and keeps any optional receipt email), logging your IP, device anti-fraud data (Stripe Radar), card details, and timestamp under Stripe's own Privacy Policy (correlating across Stripe's global network and subject to US legal process).",
        "Files—and by default in the s3nomi app, filenames—lock on your device before upload (plaintext is blocked automatically—HTTP 403).",
        "No permanent IP logs. Short logs stay in temporary memory without personal addresses; capacity checks use anonymous totals.",
        "We never receive, store, or index your passwords, vault keys, or 2-of-3 family recovery cards.",
        "No tracking cookies, ads, or analytics; Stripe loads only after you accept the Terms. If hiding your IP from Stripe matters, do NOT pay on raw home Wi-Fi or cellular: use a no-log VPN (Obscura VPN, Mullvad VPN, IVPN, or Proton VPN)—Tor often triggers blocks on prepaid cards (US exit for US gift cards; non-US domestic-only cards often fail cross-border charges to s3nomi LLC; never pick an EEA exit).",
    ],
    adv_prompt: "Want full log & network details? Switch to Advanced view or read the Policy below →",
};

const PRIVACY_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Su privacidad de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de la Política de Privacidad aparece justo debajo.",
    bullets: &[
        "s3nomi no guarda correos de clientes, tarjetas ni registros IP permanentes. Stripe procesa pagos (y conserva cualquier correo opcional de recibo), registrando su IP, datos antifraude (Stripe Radar), tarjeta y hora según la propia Política de Privacidad de Stripe (con correlación en la red global de Stripe y sujeto a procesos legales de EE. UU.).",
        "Sus archivos — y por defecto en la app también los nombres — se bloquean en su dispositivo antes de subirlos (el texto plano se bloquea automáticamente—HTTP 403).",
        "Sin registros IP permanentes. Registros breves viven en memoria temporal sin direcciones IP personales; la capacidad regional usa solo totales anónimos.",
        "Nunca recibimos, guardamos ni indexamos contraseñas, llaves ni tarjetas familiares 2 de 3.",
        "Sin cookies de rastreo, anuncios ni analítica; Stripe carga solo tras aceptar los Términos. Si le importa ocultar su IP a Stripe, NO pague desde su Wi-Fi doméstico o red celular real: use una VPN sin registros (Obscura VPN, Mullvad VPN, IVPN o Proton VPN); Tor suele bloquearse con tarjetas prepagadas (salida EE. UU. para tarjetas estadounidenses; tarjetas fuera de EE. UU. solo nacionales suelen fallar en cobros a s3nomi LLC; nunca elija salida del EEE).",
    ],
    adv_prompt: "¿Desea todos los detalles de registros y red? Cambie a la vista Avanzada o lea la Política abajo →",
};

const PRIVACY_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "خصوصيتك في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لسياسة الخصوصية يرد مباشرة أدناه.",
    bullets: &[
        "لا تخزّن s3nomi أي بريد للعملاء أو أرقام بطاقات أو سجلات IP دائمة. تعالج Stripe المدفوعات (وتحتفظ بأي بريد إيصال اختياري)، وتسجّل عنوان IP وبيانات مكافحة الاحتيال (Stripe Radar) وتفاصيل البطاقة والوقت وفق سياسة الخصوصية الخاصة بـ Stripe (مع الربط عبر شبكة Stripe العالمية وخضوعًا للإجراءات القانونية الأمريكية).",
        "تُقفل ملفاتك — وأسماؤها افتراضيًا في التطبيق — على جهازك قبل الرفع (يُحظر النص الصريح تلقائيًا—HTTP 403).",
        "دون سجلات IP دائمة. تبقى سجلات التشغيل في ذاكرة مؤقتة دون عناوين شخصية؛ والسعة الإقليمية تستخدم مجاميع مجهولة فقط.",
        "لا نستلم أو نخزن أو نفهرس كلمات مرورك أو مفاتيحك أو بطاقات الاسترداد 2 من 3.",
        "دون تتبع أو إعلانات أو تحليلات؛ تُحمَّل Stripe فقط بعد موافقتك على الشروط. إن كان إخفاء عنوان IP عن Stripe مهمًا، فلا تدفع عبر Wi-Fi المنزل أو الجوال مباشرةً: استخدم VPN بدون سجلات (Obscura VPN أو Mullvad VPN أو IVPN أو Proton VPN)؛ فغالبًا ما يُحظر Tor مع البطاقات مسبقة الدفع (مخرج أمريكي للبطاقات الأمريكية؛ البطاقات غير الأمريكية المحلية فقط تُرفض غالبًا لدى s3nomi LLC؛ ولا تختر مخرج EEA).",
    ],
    adv_prompt: "هل تريد تفاصيل السجلات والشبكة؟ انتقل إلى العرض المتقدم أو اقرأ السياسة أدناه ←",
};

const PRIVACY_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "隐私保护一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《隐私政策》紧随下方。",
    bullets: &[
        "s3nomi 服务器不保存客户邮箱、卡号或永久 IP 日志。Stripe 处理付款（并保留可选收据邮箱），依据 Stripe 自身的隐私政策记录您的 IP、设备反欺诈数据（Stripe Radar）、卡信息与时间戳（会在 Stripe 全球网络内关联，并受美国法律程序管辖）。",
        "文件（及应用中默认的文件名）在上传前于本地锁定（明文会被自动拦截——HTTP 403）。",
        "无永久 IP 日志。短期日志仅留临时内存且不含个人地址；区域容量仅用匿名汇总。",
        "我们从不接收、保存或索引您的密码、密钥或 2-of-3 家庭恢复卡。",
        "无追踪 Cookie、广告或分析；仅在您同意条款后加载 Stripe。若需向 Stripe 隐藏真实 IP，请勿使用家庭 Wi-Fi 或真实蜂窝网络直接付款：请用无日志 VPN（Obscura VPN、Mullvad VPN、IVPN 或 Proton VPN）——Tor 常在预付卡上触发拦截（美国礼品卡选美国出口；非美国本土卡向美国商户 s3nomi LLC 付款常被拒；切勿选 EEA 出口）。",
    ],
    adv_prompt: "想查看日志与网络细节？切换到高级视图，或阅读下方完整政策 →",
};

const PRIVACY_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Ваша приватность в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Политики конфиденциальности приведён сразу ниже.",
    bullets: &[
        "s3nomi не хранит email клиентов, номера карт и постоянные IP-логи. Stripe проводит платежи (и хранит необязательный email для чеков), записывая IP, антифрод-данные устройства (Stripe Radar), карту и время по собственной Политике конфиденциальности Stripe (с корреляцией в глобальной сети Stripe и с учётом законных запросов в США).",
        "Файлы (и по умолчанию в приложении имена) шифруются до отправки (открытый текст блокируется автоматически—HTTP 403).",
        "Без постоянных IP-журналов. Короткие логи остаются во временной памяти без личных IP-адресов; ёмкость регионов — анонимные счётчики.",
        "Мы не получаем, не храним и не индексируем пароли, ключи и семейные карточки 2 из 3.",
        "Без трекинг-cookie, рекламы и аналитики; Stripe грузится лишь после принятия Условий. Если важно скрыть IP от Stripe, НЕ платите через домашний Wi-Fi или мобильную сеть: включите VPN без логов (Obscura VPN, Mullvad VPN, IVPN или Proton VPN) — Tor часто блокируется на подарочных картах (для карт США — выход в США; локальные карты только для внутреннего рынка вне США часто отклоняются у s3nomi LLC; не выбирайте ЕЭЗ).",
    ],
    adv_prompt: "Нужны детали о журналах и сети? Переключитесь в расширенный режим или читайте Политику ниже →",
};

const PRIVACY_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "आपकी गोपनीयता एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी गोपनीयता नीति ठीक नीचे दी गई है।",
    bullets: &[
        "s3nomi ग्राहक ईमेल, कार्ड नंबर या स्थायी IP लॉग नहीं रखता। Stripe भुगतान प्रोसेस करता है (और वैकल्पिक रसीद ईमेल रखता है), और Stripe की अपनी गोपनीयता नीति के तहत IP, एंटी-फ़्रॉड डेटा (Stripe Radar), कार्ड विवरण व समय लॉग करता है (Stripe के वैश्विक नेटवर्क में सहसंबद्ध करते हुए और अमेरिकी कानूनी प्रक्रिया के अधीन)।",
        "फ़ाइलें (और ऐप में डिफ़ॉल्ट रूप से नाम भी) अपलोड से पहले डिवाइस पर लॉक होती हैं (प्लेनटेक्स्ट स्वतः अवरुद्ध होता है—HTTP 403)।",
        "कोई स्थायी IP लॉग नहीं। अल्पकालिक लॉग बिना व्यक्तिगत पतों के अस्थायी मेमोरी में रहते हैं; क्षेत्रीय क्षमता केवल गुमनाम योग है।",
        "हम कभी पासवर्ड, वॉल्ट कुंजियाँ या 2-ऑफ़-3 रिकवरी कार्ड नहीं लेते, रखते या अनुक्रमित करते।",
        "कोई ट्रैकिंग कुकी, विज्ञापन या एनालिटिक्स नहीं; Stripe केवल शर्तें स्वीकार करने के बाद लोड होता है। यदि Stripe से IP छिपाना ज़रूरी हो, तो घरेलू Wi-Fi या मोबाइल डेटा से सीधे भुगतान न करें: नो-लॉग VPN उपयोग करें (Obscura VPN, Mullvad VPN, IVPN, या Proton VPN)—Tor अक्सर प्रीपेड कार्ड पर ब्लॉक हो जाता है (अमेरिकी कार्ड हेतु यूएस एग्जिट; गैर-अमेरिकी घरेलू कार्ड s3nomi LLC पर अक्सर अस्वीकार होते हैं; EEA कभी न चुनें)।",
    ],
    adv_prompt: "लॉग और नेटवर्क विवरण चाहिए? उन्नत दृश्य पर जाएँ या नीचे नीति पढ़ें →",
};

pub const fn privacy_plain_summary(locale: SiteLocale) -> &'static LegalPlainSummaryCopy {
    match locale {
        SiteLocale::En => &PRIVACY_SUMMARY_EN,
        SiteLocale::Es => &PRIVACY_SUMMARY_ES,
        SiteLocale::Ar => &PRIVACY_SUMMARY_AR,
        SiteLocale::Zh => &PRIVACY_SUMMARY_ZH,
        SiteLocale::Ru => &PRIVACY_SUMMARY_RU,
        SiteLocale::Hi => &PRIVACY_SUMMARY_HI,
    }
}

const LE_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Plain-language summary",
    heading: "How legal requests work",
    disclaimer: "This summary is a non-binding plain-language overview for convenience only. The full, legally binding Law Enforcement Guidelines follow immediately below.",
    bullets: &[
        "We cannot decrypt files, hand over keys, or build backdoors—everything locks on your device before upload.",
        "Zero customer emails, zero permanent IP logs, zero 2-of-3 family cards. Requests must name an exact account, key, bucket, or payment reference.",
        "Under US law (s3nomi LLC, Washington), valid process is required: subpoena for basic info, court order for non-content records, probable-cause warrant for encrypted data.",
        "Preservation holds cover one exact account for up to 90 days (renewable up to 180 days total), then expire automatically if no valid legal order follows.",
        "Servers are hosted in Finland; seized disks hold only locked data. Unauthorized foreign demands and secret backdoor orders are rejected.",
    ],
    adv_prompt: "Want statutory citations? Switch to Advanced view or read the Guidelines below →",
};

const LE_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Cómo funcionan los requerimientos legales",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de las Directrices para Autoridades aparece justo debajo.",
    bullets: &[
        "No podemos descifrar archivos, entregar llaves ni crear puertas traseras: todo se bloquea en su dispositivo antes de subirlo.",
        "Cero correos, cero IP permanentes y cero tarjetas 2 de 3. Todo pedido debe indicar cuenta, llave, bucket o referencia de pago exacta.",
        "Bajo ley de EE. UU. (s3nomi LLC, Washington): citación para datos básicos, orden judicial para registros sin contenido u orden de registro con causa probable para datos cifrados.",
        "Las retenciones aplican a una cuenta exacta por hasta 90 días (renovables hasta 180 días en total) y expiran automáticamente si no sigue una orden legal válida.",
        "Servidores en Finlandia; discos incautados solo tienen datos cifrados. Rechazamos demandas extranjeras no autorizadas y puertas traseras secretas.",
    ],
    adv_prompt: "¿Desea citas legales exactas? Cambie a la vista Avanzada o lea las Directrices abajo →",
};

const LE_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "كيف تُعالَج الطلبات القانونية",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لإرشادات الجهات القانونية يرد مباشرة أدناه.",
    bullets: &[
        "لا يمكننا فك التشفير أو تسليم المفاتيح أو بناء أبواب خلفية — يُقفل كل شيء على جهازك قبل الرفع.",
        "صفر بريد، صفر سجلات IP دائمة، وصفر بطاقات 2 من 3. يجب تحديد حساب أو مفتاح أو حاوية أو مرجع دفع دقيق.",
        "وفق القانون الأمريكي (s3nomi LLC، واشنطن): استدعاء للأساسيات، أو أمر قضائي للسجلات غير المتعلقة بالمحتوى، أو مذكرة تفتيش بسبب مرجّح للبيانات المشفرة.",
        "طلبات الحفظ لحساب محدد فقط حتى 90 يومًا (قابلة للتجديد حتى 180 يومًا إجمالًا) وتنتهي تلقائيًا إذا لم يتبعها أمر قانوني صالح.",
        "الخوادم في فنلندا ولا تحتوي الأقراص إلا بيانات مقفلة. نرفض الطلبات الأجنبية غير المصرح بها والأبواب الخلفية السرية.",
    ],
    adv_prompt: "هل تريد النصوص القانونية؟ انتقل إلى العرض المتقدم أو اقرأ الإرشادات أدناه ←",
};

const LE_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "法律请求如何处理",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《执法指南》紧随下方。",
    bullets: &[
        "我们无法解密文件、交出密钥或植入后门——一切在上传前于您的设备锁定。",
        "零邮箱、零永久 IP 日志、零 2-of-3 家庭卡。请求须指定精确账户、密钥、存储桶或付款编号。",
        "依美国法律（s3nomi LLC，华盛顿州）：基础信息需传票，非内容记录需法院命令，加密数据需基于合理理由的搜查令。",
        "保全冻结仅针对精确账户，最长 90 天（可续期，累计上限 180 天），若后续无有效法律命令则自动失效。",
        "服务器位于芬兰；扣押硬盘仅含密文。拒绝未经授权的境外要求与秘密后门命令。",
    ],
    adv_prompt: "想查看法规条文？切换到高级视图，或阅读下方完整指南 →",
};

const LE_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Как обрабатываются законные запросы",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Руководства для правоохранительных органов приведён сразу ниже.",
    bullets: &[
        "Мы не расшифровываем файлы, не выдаём ключи и не строим бэкдоры — всё запирается на устройстве.",
        "Ноль email, ноль постоянных IP-логов, ноль карточек 2 из 3. Запрос обязан указать точный аккаунт, ключ, бакет или платёж.",
        "По праву США (s3nomi LLC, Вашингтон): повестка для базовых данных, приказ суда для несодержательных записей, ордер при наличии достаточных оснований для шифротекста.",
        "Сохранение данных действует на один аккаунт до 90 дней (с возможностью продления до 180 дней в сумме) и истекает автоматически, если не поступит законный приказ.",
        "Серверы в Финляндии; на дисках лишь зашифрованные данные. Несанкционированные иностранные требования и бэкдоры отклоняются.",
    ],
    adv_prompt: "Нужны ссылки на законы? Переключитесь в расширенный режим или читайте Руководство ниже →",
};

const LE_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "कानूनी अनुरोध कैसे काम करते हैं",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी कानून प्रवर्तन दिशानिर्देश ठीक नीचे दिए गए हैं।",
    bullets: &[
        "हम फ़ाइलें डिक्रिप्ट नहीं कर सकते, कुंजियाँ नहीं दे सकते और बैकडोर नहीं बनाते—सब आपके डिवाइस पर लॉक होता है।",
        "कोई ईमेल, स्थायी IP लॉग या 2-ऑफ़-3 कार्ड नहीं। अनुरोध में सटीक खाता, कुंजी, बकेट या भुगतान संदर्भ ज़रूरी है।",
        "अमेरिकी कानून (s3nomi LLC, वॉशिंगटन): मूल डेटा हेतु समन, गैर-सामग्री रिकॉर्ड हेतु न्यायालय आदेश, एन्क्रिप्टेड डेटा हेतु संभावित-कारण वारंट।",
        "संरक्षण होल्ड सटीक खाते पर अधिकतम 90 दिन (कुल 180 दिन तक नवीकरणीय) तक रहते हैं और यदि कोई वैध कानूनी आदेश न आए तो स्वतः समाप्त होते हैं।",
        "सर्वर फ़िनलैंड में हैं; ज़ब्त डिस्क में केवल लॉक डेटा मिलेगा। अनधिकृत विदेशी माँगें व गुप्त बैकडोर आदेश अस्वीकार किए जाते हैं।",
    ],
    adv_prompt: "सटीक कानूनी धाराएँ चाहिए? उन्नत दृश्य पर जाएँ या नीचे दिशानिर्देश पढ़ें →",
};

pub const fn law_enforcement_plain_summary(locale: SiteLocale) -> &'static LegalPlainSummaryCopy {
    match locale {
        SiteLocale::En => &LE_SUMMARY_EN,
        SiteLocale::Es => &LE_SUMMARY_ES,
        SiteLocale::Ar => &LE_SUMMARY_AR,
        SiteLocale::Zh => &LE_SUMMARY_ZH,
        SiteLocale::Ru => &LE_SUMMARY_RU,
        SiteLocale::Hi => &LE_SUMMARY_HI,
    }
}

const LIMITS_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Security boundaries & limits",
    heading: "What s3nomi + a VPN + prepaid cards or crypto does NOT protect against",
    disclaimer: "Like Tails and SecureDrop, we believe honest security means telling you clearly where technical protections stop before you rely on them:",
    bullets: &[
        "Compromised devices & cloud backups: Malware, malicious extensions, OS screen-capture/AI-recall, or cloud sync (iCloud, OneDrive, Google Drive) of Downloads (.s3nomi-kit) or 24-word screenshots defeat device-side encryption. Device compromise can also delete a local manifest, and stolen S3 keys can wipe your gateway index—keep an up-to-date .s3nomi-manifest.v3 backed up safe from deletion.",
        "Gift-card store CCTV & public blockchains: Cash gift cards still log store/time/register ID (CCTV, license-plate readers, un-VPN'd balance checks). Stripe Crypto (USDC) stays permanently on a public chain linked to KYC exchanges or direct un-VPN'd RPC calls.",
        "Stripe browser fingerprinting: A VPN hides your IP, not screen, WebGL/Canvas, timezone, or browser traits that link checkouts in one profile. Use a clean separate browser profile or VM matching your VPN timezone.",
        "Traffic correlation, VPN drops & P2P leaks: No-log or two-hop VPNs (Obscura VPN, Mullvad VPN, IVPN, Proton VPN) cannot stop nation-state correlation across ISP and Stripe/Finland, VPN drops without a kill-switch, or direct P2P (QUIC / WebRTC Direct) leaks.",
        "Account correlation, sizes & external CLI filenames: Reused keys link all activity (one leak without a VPN links your IP); sizes and timing stay visible; external S3 CLIs leak filenames unless you enable path encryption (rclone crypt).",
        "Metadata inside decrypted files: Storage encryption cannot strip EXIF GPS, PDF/Office authors, printer dots, or writing style after you decrypt and share a file.",
    ],
    adv_prompt: "Want full side-channel, POS/chain & P2P leak details? Switch to Advanced view →",
};

const LIMITS_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Límites y alcance de seguridad",
    heading: "Contra qué NO protege el conjunto s3nomi + VPN + tarjetas prepagadas o cripto",
    disclaimer: "Al igual que Tails y SecureDrop, creemos que la seguridad honesta consiste en explicar claramente dónde terminan las protecciones técnicas antes de confiar en ellas:",
    bullets: &[
        "Dispositivos comprometidos y nube del SO: Malware, extensiones maliciosas, captura/IA o sincronización (iCloud, OneDrive, Google Drive) de Descargas (.s3nomi-kit) o sus 24 palabras anulan la protección del cifrado local. Un equipo comprometido también puede borrar un manifiesto local, y las claves S3 robadas pueden borrar su índice de pasarela: mantenga un .s3nomi-manifest.v3 actualizado y respaldado a salvo de borrados.",
        "CCTV de tienda y blockchain pública: Las tarjetas en efectivo dejan tienda/hora/caja (CCTV, lectores de matrículas, saldo sin VPN). Stripe Crypto (USDC) queda para siempre en cadena pública rastreable hacia KYC o llamadas RPC directas sin VPN.",
        "Huella de navegador en Stripe: La VPN oculta su IP, no pantalla, WebGL/Canvas ni zona horaria; use un perfil limpio separado o VM con la zona horaria de su VPN.",
        "Correlación, caídas VPN y fugas P2P: Incluso Obscura VPN, Mullvad VPN, IVPN o Proton VPN no evitan vigilancia estatal ISP/Stripe/Finlandia, caídas sin kill-switch ni fugas P2P (QUIC / WebRTC Direct).",
        "Correlación de cuenta, tamaños y CLI externos: Reutilizar claves une toda actividad (una conexión sin VPN liga su IP); tamaños y tiempos se ven; CLI externos exponen nombres salvo usar rclone crypt.",
        "Metadatos tras descifrar: El cifrado no borra GPS EXIF, autor de PDF/Office, micropuntos ni estilo al descifrar y compartir.",
    ],
    adv_prompt: "¿Desea detalles sobre canales laterales y fugas P2P? Cambie a la vista Avanzada →",
};

const LIMITS_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "حدود الأمان ونطاق الحماية",
    heading: "ما الذي لا تحميك منه منظومة s3nomi مع VPN وبطاقات مسبقة الدفع أو العملات الرقمية",
    disclaimer: "مثل Tails وSecureDrop، نؤمن بأن الأمان الصادق يعني توضيح أين تتوقف الحماية التقنية بوضوح قبل الاعتماد عليها:",
    bullets: &[
        "الأجهزة المخترقة والنسخ السحابي: البرمجيات الضارة والإضافات الضارة وتصوير الشاشة/الذكاء الاصطناعي ومزامنة (iCloud/OneDrive/Google Drive) لملفات .s3nomi-kit أو كلماتك الـ24 تُبطل التشفير المحلي. كما يمكن لاختراق الجهاز حذف البيان المحلي، ويمكن لمفاتيح S3 المسروقة مسح فهرس البوابة — احتفظ بملف .s3nomi-manifest.v3 محدَّث بنسخة احتياطية آمنة من الحذف.",
        "كاميرات المتاجر والبلوكشين العام: البطاقات النقدية تترك المتجر والوقت ورقم الصندوق (CCTV، فحص الرصيد دون VPN). Stripe Crypto (USDC) يبقى دائمًا على سلسلة عامة مرتبطة بـ KYC أو نداءات RPC مباشرة دون VPN.",
        "بصمة المتصفح لدى Stripe: تخفي VPN الـ IP لا الشاشة وWebGL/Canvas والمنطقة الزمنية؛ استخدم ملف متصفح نظيفًا أو جهازًا افتراضيًا يطابق منطقة VPN.",
        "ربط الحركة وانقطاع VPN وتسرب P2P: حتى Obscura VPN وMullvad VPN وIVPN وProton VPN لا تمنع مراقبة ISP وStripe/فنلندا معًا، ولا الانقطاع دون kill-switch أو تجاوز QUIC / WebRTC Direct.",
        "ربط الحساب والأحجام وأسماء CLI: إعادة استخدام المفاتيح تربط النشاط (اتصال واحد دون VPN يكشف IP)؛ وتظهر الأحجام والتوقيت؛ وأدوات S3 الخارجية تكشف الأسماء دون rclone crypt.",
        "البيانات الوصفية بعد فك التشفير: التشفير لا يزيل GPS EXIF أو مؤلف PDF/Office أو نقاط الطابعة أو الأسلوب عند المشاركة.",
    ],
    adv_prompt: "هل تريد تفاصيل القنوات الجانبية وتسربات P2P؟ انتقل إلى العرض المتقدم ←",
};

const LIMITS_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "安全边界与局限",
    heading: "s3nomi + VPN + 预付卡或加密货币组合无法防备的风险",
    disclaimer: "如同 Tails 与 SecureDrop，我们认为诚实的安全意味着在您依赖保护之前，清楚说明技术防护的边界：",
    bullets: &[
        "设备中毒与系统云同步：恶意软件、恶意扩展、系统截屏/AI 回顾，或 iCloud / OneDrive / Google Drive 同步 .s3nomi-kit 或 24 词截图会瓦解本地加密。设备中毒也可删除本地清单，而被盗的 S3 密钥还可清空网关索引——请保有定期更新且防删除备份的 .s3nomi-manifest.v3。",
        "门店监控与公链追踪：现金礼品卡仍留门店/时间/收银台 ID（监控、车牌识别、无 VPN 查余额）。Stripe Crypto（USDC）永久记在公链，可追溯至 KYC 或直连未挂 VPN 的 RPC 调用。",
        "Stripe 浏览器指纹：VPN 隐藏 IP，不隐藏屏幕、WebGL/Canvas 与时区；请用独立纯净浏览器配置或时区一致的虚拟机。",
        "流量关联、断线与 P2P 泄漏：即使 Obscura VPN、Mullvad VPN、IVPN 或 Proton VPN 也无法抵御国家级同时监控 ISP 与 Stripe/芬兰，或无 kill-switch 断线与 QUIC / WebRTC Direct 绕过。",
        "账户关联、大小与外部 CLI 文件名：共用密钥会关联全部活动（一次未挂 VPN 即暴露 IP）；大小与时间仍可见；第三方 S3 CLI 需 rclone crypt 才隐藏文件名。",
        "解密后文件内部元数据：静态加密不会清除 EXIF GPS、PDF/Office 作者、打印机微点或写作风格。",
    ],
    adv_prompt: "想看侧信道、POS/链上追踪与 P2P 泄漏细节？切换到高级视图 →",
};

const LIMITS_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Границы и ограничения защиты",
    heading: "От чего НЕ защищает связка s3nomi + VPN + предоплаченные карты или крипто",
    disclaimer: "Как и Tails и SecureDrop, мы считаем, что честная безопасность означает прямо предупреждать, где заканчиваются технические меры защиты:",
    bullets: &[
        "Взломанные устройства и облако ОС: вредоносное ПО, вредоносные расширения, снимки экрана/ИИ или синхронизация (iCloud, OneDrive, Google Drive) файлов .s3nomi-kit и 24 слов обходят шифрование. Компрометация устройства также может удалить локальный манифест, а украденные ключи S3 — очистить индекс шлюза: храните актуальный .s3nomi-manifest.v3 в защищённом от удаления месте.",
        "Камеры и публичный блокчейн: подарочные карты, купленные за наличные, оставляют время и ID кассы/магазина (CCTV, проверка баланса без VPN). Stripe Crypto (USDC) навсегда виден в блокчейне (KYC-биржи, прямые RPC-вызовы без VPN).",
        "Отпечаток браузера Stripe: VPN скрывает IP, но не экран, WebGL/Canvas и часовой пояс; берите чистый отдельный профиль или ВМ с часовым поясом вашего VPN.",
        "Корреляция трафика, обрывы VPN и P2P: даже Obscura VPN, Mullvad VPN, IVPN и Proton VPN не спасут от слежки у ISP и Stripe/Финляндии, обрыва без kill-switch и утечки QUIC / WebRTC Direct.",
        "Связь аккаунта, размеры и имена в CLI: общие ключи связывают активность (один вход без VPN свяжет IP); видны размеры и время; внешние S3 CLI без rclone crypt раскрывают имена.",
        "Метаданные после расшифровки: шифрование не стирает GPS EXIF, автора PDF/Office, микроточки и стиль при отправке файла.",
    ],
    adv_prompt: "Нужны детали побочных каналов и утечек P2P? Переключитесь в расширенный режим →",
};

const LIMITS_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सुरक्षा सीमाएँ और अपवाद",
    heading: "s3nomi + VPN + प्रीपेड कार्ड या क्रिप्टो कॉम्बो किससे सुरक्षा नहीं देता",
    disclaimer: "Tails और SecureDrop की तरह हम मानते हैं कि ईमानदार सुरक्षा का अर्थ है पहले ही स्पष्ट बताना कि तकनीकी सुरक्षा कहाँ समाप्त होती है:",
    bullets: &[
        "संक्रमित डिवाइस व क्लाउड सिंक: मैलवेयर, दुर्भावनापूर्ण एक्सटेंशन, स्क्रीन-कैप्चर/AI या iCloud / OneDrive / Google Drive द्वारा .s3nomi-kit व 24 शब्दों का बैकअप स्थानीय एन्क्रिप्शन की सुरक्षा को निष्प्रभावी कर देता है। डिवाइस संक्रमित होने से स्थानीय मैनिफ़ेस्ट भी मिट सकता है, और चोरी हुई S3 कुंजियाँ आपका गेटवे इंडेक्स मिटा सकती हैं—अद्यतन .s3nomi-manifest.v3 को मिटने से सुरक्षित जगह पर बैकअप रखें।",
        "दुकान CCTV व सार्वजनिक ब्लॉकचेन: नकद कार्ड दुकान/समय/रजिस्टर ID छोड़ते हैं (CCTV, बिना-VPN बैलेंस जाँच)। Stripe Crypto (USDC) स्थायी रूप से सार्वजनिक ब्लॉकचेन पर रहता है (KYC या बिना-VPN सीधे RPC कॉल)।",
        "Stripe ब्राउज़र फ़िंगरप्रिंट: VPN IP छिपाता है, स्क्रीन/WebGL/Canvas/टाइमज़ोन नहीं; अलग साफ़ प्रोफ़ाइल या VPN टाइमज़ोन वाली VM उपयोग करें।",
        "ट्रैफ़िक सहसंबंध, ड्रॉप व P2P लीक: Obscura VPN, Mullvad VPN, IVPN, या Proton VPN भी ISP व Stripe/फ़िनलैंड पर एकसाथ निगरानी, बिना kill-switch ड्रॉप या QUIC / WebRTC Direct लीक नहीं रोक सकते।",
        "खाता सहसंबंध, आकार व बाहरी CLI नाम: एक कुंजी सभी सत्र जोड़ती है (एक बार बिना VPN भी IP जुड़ता है); आकार/समय दिखते हैं; बाहरी S3 CLI बिना rclone crypt नाम उजागर करते हैं।",
        "डिक्रिप्ट करने पर मेटाडेटा: स्टोरेज एन्क्रिप्शन EXIF GPS, PDF/Office लेखक, प्रिंटर डॉट या लेखन शैली नहीं हटाता।",
    ],
    adv_prompt: "साइड-चैनल, POS/ब्लॉकचेन और P2P लीक विवरण चाहिए? उन्नत दृश्य पर जाएँ →",
};

pub const fn limits_plain_summary(locale: SiteLocale) -> &'static LegalPlainSummaryCopy {
    match locale {
        SiteLocale::En => &LIMITS_SUMMARY_EN,
        SiteLocale::Es => &LIMITS_SUMMARY_ES,
        SiteLocale::Ar => &LIMITS_SUMMARY_AR,
        SiteLocale::Zh => &LIMITS_SUMMARY_ZH,
        SiteLocale::Ru => &LIMITS_SUMMARY_RU,
        SiteLocale::Hi => &LIMITS_SUMMARY_HI,
    }
}
