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
    pub bullets: [&'static str; 5],
    pub adv_prompt: &'static str,
}

const TERMS_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Plain-language summary",
    heading: "Key points at a glance",
    disclaimer: "This summary is a non-binding plain-language overview for convenience only. The full, legally binding Terms of Service follow immediately below.",
    bullets: [
        "Your files are locked on your own device before upload. We never hold your passwords, vault keys, or optional 2-of-3 family recovery cards — losing all of them means your files cannot be recovered.",
        "Accounts use no email address and are offered outside the European Economic Area (EEA). Because access starts right away, claiming your keys or uploading waives the 14-day cooling-off right.",
        "Simple pricing: $100/year (or a 1-year prepaid pass) covers 8.4 GiB/month (100 GiB/year), a $40 6-month starter pass covers 40 GiB, and optional $10 top-ups add 10 GiB. Full refunds apply within 14 days if under 1 GiB is stored (or nothing was claimed or uploaded).",
        "You are buying storage first. After operating costs, we intend to put net proceeds toward ongoing verification research — that is our goal, not a donation, investment, or binding promise.",
        "Illegal content, malware, abuse, and regulated medical records (such as HIPAA health data) are forbidden. We act on valid copyright and abuse notices targeting specific accounts or items without ever decrypting user files.",
    ],
    adv_prompt: "Want to inspect the full technical & legal clauses? Switch to Advanced view or read the full Terms below →",
};

const TERMS_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Puntos clave de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de los Términos del Servicio aparece justo debajo.",
    bullets: [
        "Tus archivos se bloquean en tu propio dispositivo antes de subirlos. Nunca guardamos tus contraseñas, llaves de bóveda ni tarjetas opcionales de recuperación familiar 2 de 3 — perderlas todas implica no poder recuperar tus archivos.",
        "Las cuentas no usan correo electrónico y se ofrecen fuera del Espacio Económico Europeo (EEE). Como el acceso comienza de inmediato, reclamar tus llaves o subir archivos renuncia al derecho de desistimiento de 14 días.",
        "Precios claros: $100/año (o pase prepagado de 1 año) cubre 8.4 GiB/mes (100 GiB/año), un pase inicial de 6 meses por $40 cubre 40 GiB y las recargas opcionales de $10 suman 10 GiB. Hay reembolso completo en 14 días si se almacenó menos de 1 GiB (o si no se reclamó ni subió nada).",
        "Primero compras almacenamiento. Tras los costos operativos, tenemos la intención de destinar los ingresos netos a investigación continua de verificación — es nuestra meta, no una donación, inversión ni promesa vinculante.",
        "Están prohibidos el contenido ilegal, malware, abusos y registros médicos regulados (como datos de salud HIPAA). Atendemos avisos válidos de derechos de autor o abuso sobre cuentas o elementos específicos sin descifrar nunca los archivos.",
    ],
    adv_prompt: "¿Quieres revisar las cláusulas técnicas y legales completas? Cambia a la vista Avanzada o lee los Términos completos abajo →",
};

const TERMS_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "أهم النقاط في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لشروط الخدمة يرد مباشرة أدناه.",
    bullets: [
        "تُقفل ملفاتك على جهازك قبل رفعها. لا نحتفظ أبدًا بكلمات مرورك أو مفاتيح خزنتك أو بطاقات استرداد العائلة الاختيارية 2 من 3 — وفقدانها جميعًا يعني تعذّر استرجاع ملفاتك.",
        "تعمل الحسابات دون بريد إلكتروني وتُقدّم خارج المنطقة الاقتصادية الأوروبية (EEA). ولأن الوصول يبدأ فورًا، فإن استلام مفاتيحك أو رفع الملفات يُعد تنازلًا عن فترة التراجع البالغة 14 يومًا.",
        "أسعار واضحة: 100 دولار سنويًا (أو بطاقة مسبقة الدفع لسنة) تشمل 8.4 GiB شهريًا (100 GiB سنويًا)، وبطاقة بداية 6 أشهر بـ 40 دولارًا تشمل 40 GiB، وإضافات اختيارية 10 دولارات لكل 10 GiB. يُتاح الاسترداد الكامل خلال 14 يومًا إذا كان المخزّن أقل من 1 GiB (أو لم يُستلم/يُرفع شيء).",
        "أنت تشتري مساحة تخزين أولًا. وبعد تغطية تكاليف التشغيل، نعتزم توجيه صافي العائدات إلى أبحاث التحقق المستمرة — وهذا هدفنا وليس تبرعًا أو استثمارًا أو التزامًا تعاقديًا.",
        "يُحظر المحتوى غير القانوني والبرمجيات الضارة وإساءة الاستخدام والسجلات الطبية المنظمة (مثل بيانات HIPAA الصحية). نستجيب لإشعارات حقوق النشر والإساءة الصحيحة الموجهة لحسابات أو عناصر محددة دون فك تشفير ملفات المستخدمين أبدًا.",
    ],
    adv_prompt: "هل تريد الاطلاع على البنود التقنية والقانونية الكاملة؟ انتقل إلى العرض المتقدم أو اقرأ الشروط الكاملة أدناه ←",
};

const TERMS_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "核心要点一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《服务条款》紧随下方。",
    bullets: [
        "文件在上传前会先在您自己的设备上锁定。我们从不保存您的密码、保险库密钥或可选的 2-of-3 家庭恢复卡——若全部丢失，文件将无法恢复。",
        "账户不使用电子邮箱，仅面向欧洲经济区（EEA）以外地区提供。由于服务会立即开通，领取密钥或上传文件即视为您放弃 14 天冷静期撤回权。",
        "定价清晰：每年 $100（或 1 年预付通行证）含每月 8.4 GiB（每年 100 GiB），$40 的 6 个月入门通行证含 40 GiB，可选 $10 扩容包增加 10 GiB。若 14 天内已存储空间不足 1 GiB（或未领取、未上传任何内容），可申请全额退款。",
        "您首先购买的是存储服务。扣除运营成本后，我们计划将净收益投入持续的验证研究——这是我们的目标，并非捐赠、投资或具有约束力的承诺。",
        "禁止存放违法内容、恶意软件、滥用内容以及受监管的医疗记录（例如 HIPAA 健康数据）。我们会按规定处理针对特定账户或对象的有效版权与滥用通知，且从不解密用户文件。",
    ],
    adv_prompt: "想查看完整的技术与法律条款？切换到高级视图，或继续阅读下方完整条款 →",
};

const TERMS_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Главное в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Условий использования приведён сразу ниже.",
    bullets: [
        "Файлы запираются на вашем устройстве до загрузки. Мы никогда не храним ваши пароли, ключи хранилища или необязательные семейные карточки восстановления 2 из 3 — при потере всех копий файлы невозможно восстановить.",
        "Аккаунты создаются без электронной почты и предлагаются за пределами Европейской экономической зоны (ЕЭЗ). Поскольку доступ открывается сразу, получение ключей или загрузка файлов означает отказ от 14-дневного периода охлаждения.",
        "Простые тарифы: $100/год (или предоплаченный пропуск на год) включает 8.4 GiB/мес (100 GiB/год), стартовый пропуск на 6 месяцев за $40 — 40 GiB, а необязательные пакеты по $10 добавляют 10 GiB. Полный возврат возможен в течение 14 дней, если сохранено менее 1 GiB (или ничего не получено и не загружено).",
        "Прежде всего вы покупаете хранилище. После оплаты расходов мы намерены направлять чистую выручку на исследования в области верификации — это наша цель, а не пожертвование, инвестиция или обязательство.",
        "Запрещены незаконные материалы, вредоносные программы, злоупотребления и регулируемые медицинские данные (например, HIPAA). Мы реагируем на законные жалобы о нарушении авторских прав и злоупотреблениях в отношении конкретных аккаунтов или объектов, никогда не расшифровывая файлы пользователей.",
    ],
    adv_prompt: "Хотите изучить все технические и юридические положения? Переключитесь в расширенный режим или читайте полные Условия ниже →",
};

const TERMS_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "मुख्य बातें एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी सेवा की शर्तें ठीक नीचे दी गई हैं।",
    bullets: [
        "आपकी फ़ाइलें अपलोड से पहले आपके अपने डिवाइस पर लॉक होती हैं। हम कभी आपके पासवर्ड, वॉल्ट कुंजियाँ या वैकल्पिक 2-ऑफ़-3 पारिवारिक रिकवरी कार्ड नहीं रखते — ये सभी खो जाने पर फ़ाइलें वापस नहीं पाई जा सकतीं।",
        "खातों में ईमेल पता नहीं लिया जाता और ये यूरोपीय आर्थिक क्षेत्र (EEA) के बाहर उपलब्ध हैं। सेवा तुरंत शुरू होती है, इसलिए कुंजी प्राप्त करने या फ़ाइल अपलोड करने से 14-दिन का प्रतीक्षा-अवधि अधिकार समाप्त हो जाता है।",
        "साफ़ कीमतें: $100/वर्ष (या 1-वर्ष का प्रीपेड पास) में 8.4 GiB/माह (100 GiB/वर्ष), $40 के 6-माह स्टार्टर पास में 40 GiB, और वैकल्पिक $10 टॉप-अप में 10 GiB मिलता है। यदि 14 दिनों के भीतर 1 GiB से कम डेटा सहेजा गया हो (या कुछ क्लेम/अपलोड न हुआ हो) तो पूरा रिफ़ंड मिलता है।",
        "आप सबसे पहले स्टोरेज खरीद रहे हैं। संचालन खर्च के बाद हम शुद्ध आय को निरंतर सत्यापन शोध में लगाने का इरादा रखते हैं — यह हमारा लक्ष्य है, दान, निवेश या बाध्यकारी वादा नहीं।",
        "अवैध सामग्री, मैलवेयर, दुरुपयोग और विनियमित चिकित्सा रिकॉर्ड (जैसे HIPAA स्वास्थ्य डेटा) वर्जित हैं। हम उपयोगकर्ता फ़ाइलों को डिक्रिप्ट किए बिना विशिष्ट खातों या वस्तुओं के खिलाफ़ वैध कॉपीराइट व दुरुपयोग सूचनाओं पर कार्रवाई करते हैं।",
    ],
    adv_prompt: "क्या आप पूर्ण तकनीकी और कानूनी धाराएँ देखना चाहते हैं? एडवांस्ड व्यू पर जाएँ या नीचे पूर्ण शर्तें पढ़ें →",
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
    bullets: [
        "Zero customer email addresses are stored on S3nomi servers. Card details and any optional receipt email you enter at checkout stay only with our payment processor, Stripe.",
        "Your files — and, by default in the S3nomi app, your file and folder names — are locked on your own device before upload, so we cannot read or browse them.",
        "We keep no permanent visitor IP address logs. Short-lived operational logs stay in temporary memory without personal addresses, and regional capacity checks use anonymous, privacy-padded totals only.",
        "We never receive, store, or index your passwords, vault keys, or optional 2-of-3 family recovery cards (or who holds them).",
        "This website uses no tracking cookies, ads, or analytics. Keep in mind that hosting networks (in Finland) and direct peer-to-peer downloads can still see network addresses, so privacy-sensitive users may want a VPN or Tor.",
    ],
    adv_prompt: "Want full details on logs, network boundaries, and data handling? Switch to Advanced view or read the full Policy below →",
};

const PRIVACY_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Tu privacidad de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de la Política de Privacidad aparece justo debajo.",
    bullets: [
        "Los servidores de S3nomi no guardan ningún correo electrónico de clientes. Los datos de la tarjeta y cualquier correo opcional para recibos que ingreses al pagar permanecen solo en nuestro procesador de pagos, Stripe.",
        "Tus archivos — y, por defecto en la app de S3nomi, los nombres de tus archivos y carpetas — se bloquean en tu propio dispositivo antes de subirlos, así que no podemos leerlos ni explorarlos.",
        "No guardamos registros permanentes de direcciones IP. Los registros operativos breves viven en memoria temporal sin direcciones personales, y la medición de capacidad regional usa únicamente totales anónimos con margen de privacidad.",
        "Nunca recibimos, guardamos ni indexamos tus contraseñas, llaves de bóveda ni tarjetas opcionales de recuperación familiar 2 de 3 (ni quién las conserva).",
        "Este sitio web no usa cookies de rastreo, anuncios ni analítica. Ten en cuenta que las redes de alojamiento (en Finlandia) y las descargas directas entre pares sí pueden ver direcciones de red; si necesitas mayor privacidad, considera usar una VPN o Tor.",
    ],
    adv_prompt: "¿Quieres todos los detalles sobre registros, límites de red y manejo de datos? Cambia a la vista Avanzada o lee la Política completa abajo →",
};

const PRIVACY_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "خصوصيتك في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لسياسة الخصوصية يرد مباشرة أدناه.",
    bullets: [
        "لا تحفظ خوادم S3nomi أي عناوين بريد إلكتروني للعملاء. تبقى بيانات البطاقة وأي بريد اختياري للإيصالات تدخله عند الدفع لدى معالج المدفوعات Stripe فقط.",
        "تُقفل ملفاتك — وأسماء ملفاتك ومجلداتك افتراضيًا في تطبيق S3nomi — على جهازك قبل الرفع، فلا يمكننا قراءتها أو تصفحها.",
        "لا نحتفظ بسجلات دائمة لعناوين IP للزوار. تبقى سجلات التشغيل القصيرة في ذاكرة مؤقتة دون عناوين شخصية، وتستخدم فحوصات السعة الإقليمية أعدادًا مجمعة ومجهولة فقط.",
        "لا نستلم أو نخزن أو نفهرس أبدًا كلمات مرورك أو مفاتيح خزنتك أو بطاقات استرداد العائلة الاختيارية 2 من 3 (ولا من يحملها).",
        "لا يستخدم هذا الموقع ملفات تتبع أو إعلانات أو تحليلات. تذكّر أن شبكات الاستضافة (في فنلندا) والتنزيلات المباشرة بين الأقران قد ترى عناوين الشبكة، لذا قد يفضّل المهتمون بالخصوصية العالية استخدام VPN أو Tor.",
    ],
    adv_prompt: "هل تريد التفاصيل الكاملة حول السجلات وحدود الشبكة ومعالجة البيانات؟ انتقل إلى العرض المتقدم أو اقرأ السياسة الكاملة أدناه ←",
};

const PRIVACY_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "隐私保护一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《隐私政策》紧随下方。",
    bullets: [
        "S3nomi 服务器不存储任何客户电子邮箱。银行卡信息以及您在结账时自愿填写的收据邮箱仅保存在我们的支付处理商 Stripe 处。",
        "您的文件——以及在 S3nomi 应用中默认情况下的文件和文件夹名称——都会在上传前于您自己的设备上锁定，因此我们无法阅读或浏览。",
        "我们不保留永久的访客 IP 地址日志。短期运行日志仅保存在不含个人地址的临时内存中，区域容量统计也只使用匿名的隐私保护汇总数值。",
        "我们从不接收、保存或索引您的密码、保险库密钥，也不记录可选的 2-of-3 家庭恢复卡或持卡人信息。",
        "本网站不使用追踪 Cookie、广告或分析脚本。请注意，托管网络（位于芬兰）及点对点直接下载仍可能看到网络地址；如对网络匿名性有较高要求，可考虑配合 VPN 或 Tor 使用。",
    ],
    adv_prompt: "想查看有关日志、网络边界与数据处理的完整细节？切换到高级视图，或阅读下方完整政策 →",
};

const PRIVACY_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Ваша приватность в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Политики конфиденциальности приведён сразу ниже.",
    bullets: [
        "На серверах S3nomi не хранится ни одного адреса электронной почты клиентов. Данные карты и необязательная почта для чеков, указанная при оплате, остаются только у платёжного сервиса Stripe.",
        "Ваши файлы — а в приложении S3nomi по умолчанию и названия файлов и папок — запираются на вашем устройстве до отправки, поэтому мы не можем их читать или просматривать.",
        "Мы не ведём постоянных журналов IP-адресов. Короткие рабочие журналы находятся во временной памяти без личных адресов, а оценка нагрузки по регионам использует только анонимные обобщённые счётчики.",
        "Мы никогда не получаем, не храним и не индексируем ваши пароли, ключи хранилища или необязательные семейные карточки восстановления 2 из 3 (как и сведения о том, у кого они хранятся).",
        "На сайте нет отслеживающих cookie, рекламы и аналитики. Учитывайте, что сети хостинга (в Финляндии) и прямая загрузка между узлами могут видеть сетевые адреса — при повышенных требованиях к приватности используйте VPN или Tor.",
    ],
    adv_prompt: "Нужны все детали о журналах, границах сети и обработке данных? Переключитесь в расширенный режим или читайте полную Политику ниже →",
};

const PRIVACY_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "आपकी गोपनीयता एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी गोपनीयता नीति ठीक नीचे दी गई है।",
    bullets: [
        "S3nomi सर्वर पर ग्राहकों का कोई भी ईमेल पता सहेजा नहीं जाता। कार्ड विवरण और चेकआउट पर दिया गया कोई भी वैकल्पिक रसीद ईमेल केवल हमारे भुगतान प्रोसेसर Stripe के पास रहता है।",
        "आपकी फ़ाइलें — और S3nomi ऐप में डिफ़ॉल्ट रूप से फ़ाइल व फ़ोल्डर के नाम भी — अपलोड से पहले आपके डिवाइस पर लॉक हो जाते हैं, इसलिए हम उन्हें पढ़ या देख नहीं सकते।",
        "हम स्थायी विज़िटर IP पते लॉग नहीं रखते। अल्पकालिक संचालन लॉग बिना व्यक्तिगत पतों के अस्थायी मेमोरी में रहते हैं, और क्षेत्रीय क्षमता गणना केवल गुमनाम, गोपनीयता-सुरक्षित योग का उपयोग करती है।",
        "हम कभी आपके पासवर्ड, वॉल्ट कुंजियाँ या वैकल्पिक 2-ऑफ़-3 पारिवारिक रिकवरी कार्ड (या उन्हें कौन रखता है) प्राप्त, संग्रहीत या अनुक्रमित नहीं करते।",
        "यह वेबसाइट कोई ट्रैकिंग कुकी, विज्ञापन या एनालिटिक्स उपयोग नहीं करती। ध्यान रखें कि होस्टिंग नेटवर्क (फ़िनलैंड में) और सीधे पीयर-टू-पीयर डाउनलोड को नेटवर्क पते दिख सकते हैं, इसलिए अधिक गोपनीयता चाहने वाले उपयोगकर्ता VPN या Tor इस्तेमाल कर सकते हैं।",
    ],
    adv_prompt: "लॉग, नेटवर्क सीमाओं और डेटा हैंडलिंग की पूरी जानकारी चाहिए? एडवांस्ड व्यू पर जाएँ या नीचे पूर्ण नीति पढ़ें →",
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
    bullets: [
        "We cannot decrypt your files, hand over your keys, or weaken protection. Every file is locked on your own device before upload, and we refuse requests to build backdoors.",
        "We hold zero customer email addresses, zero permanent IP logs, and zero 2-of-3 family recovery cards. Because we cannot search by email, IP address, or date range, a request must name an exact account, key, bucket, or payment reference.",
        "Under U.S. law (s3nomi LLC, Washington State), valid legal process is required: a subpoena for basic account details, a court order for non-content records, or a probable-cause warrant for stored encrypted data.",
        "Valid preservation holds apply only to an exact account for up to 90 days (renewable up to 180 days total) and expire automatically if no valid legal order follows.",
        "Physical servers are hosted in Finland and follow local rules for hardware access, though seized disks still contain only locked data. Direct unauthorized foreign demands and secret backdoor orders are rejected.",
    ],
    adv_prompt: "Want exact statutory citations and legal process rules? Switch to Advanced view or read the full Guidelines below →",
};

const LE_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Cómo funcionan los requerimientos legales",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de las Directrices para Autoridades aparece justo debajo.",
    bullets: [
        "No podemos descifrar tus archivos, entregar tus llaves ni debilitar la protección. Cada archivo se bloquea en tu propio dispositivo antes de subirlo y rechazamos cualquier solicitud de crear puertas traseras.",
        "No guardamos correos electrónicos de clientes, registros permanentes de IP ni tarjetas opcionales de recuperación familiar 2 de 3. Como no es posible buscar por correo, IP ni rango de fechas, todo requerimiento debe indicar una cuenta, llave, bucket o referencia de pago exacta.",
        "Bajo la ley de EE. UU. (s3nomi LLC, Estado de Washington), se exige un proceso legal válido: citación para datos básicos de cuenta, orden judicial para registros sin contenido u orden de registro con causa probable para datos cifrados almacenados.",
        "Las retenciones válidas de preservación aplican únicamente a una cuenta exacta por hasta 90 días (renovables hasta 180 días en total) y vencen automáticamente si no llega una orden válida.",
        "Los servidores físicos están alojados en Finlandia y siguen las reglas locales de acceso al hardware, aunque los discos incautados solo contienen datos bloqueados. Se rechazan demandas extranjeras directas sin autorización y órdenes de puertas traseras secretas.",
    ],
    adv_prompt: "¿Quieres las citas legales exactas y las reglas de proceso? Cambia a la vista Avanzada o lee las Directrices completas abajo →",
};

const LE_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "كيف تُعالَج الطلبات القانونية",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لإرشادات الجهات القانونية يرد مباشرة أدناه.",
    bullets: [
        "لا يمكننا فك تشفير ملفاتك أو تسليم مفاتيحك أو إضعاف الحماية. يُقفل كل ملف على جهازك قبل الرفع، ونرفض أي طلبات لإنشاء أبواب خلفية.",
        "لا نحتفظ بأي بريد إلكتروني للعملاء أو سجلات IP دائمة أو بطاقات استرداد عائلي 2 من 3. وبما أنه لا يمكن البحث بالبريد أو عنوان IP أو نطاق زمني، يجب أن يحدد الطلب حسابًا أو مفتاحًا أو حاوية أو مرجع دفع دقيقًا.",
        "بموجب القانون الأمريكي (s3nomi LLC، ولاية واشنطن)، يُشترط إجراء قانوني ساري: استدعاء للبيانات الأساسية للحساب، أو أمر قضائي للسجلات غير المتعلقة بالمحتوى، أو مذكرة تفتيش بسبب محتمل للبيانات المشفرة المخزّنة.",
        "تسري طلبات الحفظ المؤقتة الصحيحة على حساب محدد فقط لمدة تصل إلى 90 يومًا (قابلة للتجديد حتى 180 يومًا كحد أقصى) وتنتهي تلقائيًا إذا لم يتبعها أمر قانوني صالح.",
        "تُستضاف الخوادم المادية في فنلندا وتخضع للقوانين المحلية المتعلقة بالأجهزة، ومع ذلك تبقى الأقراص المصادَرة محتوية على بيانات مقفلة فقط. ونرفض الطلبات الأجنبية المباشرة غير المصرح بها وأوامر الأبواب الخلفية السرية.",
    ],
    adv_prompt: "هل تريد النصوص القانونية الدقيقة وقواعد الإجراءات؟ انتقل إلى العرض المتقدم أو اقرأ الإرشادات الكاملة أدناه ←",
};

const LE_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "法律请求如何处理",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《执法指南》紧随下方。",
    bullets: [
        "我们无法解密您的文件、交出您的密钥或削弱保护机制。每个文件在上传前都在您自己的设备上锁定，我们也拒绝任何植入后门的要求。",
        "我们不保存客户电子邮箱、永久 IP 日志或 2-of-3 家庭恢复卡。由于无法按邮箱、IP 地址或日期范围检索，请求必须指定精确的账户、密钥、存储桶或付款编号。",
        "依据美国法律（s3nomi LLC，华盛顿州），必须具备有效法律程序：传票用于基础账户信息，法院命令用于非内容记录，有合理依据的搜查令用于已存储的加密数据。",
        "有效的保全冻结仅针对精确账户，最长 90 天（可续期至总计 180 天），若后续未收到有效法律命令则自动过期。",
        "物理服务器托管在芬兰，受当地硬件执法规则约束，但即便扣押硬盘也只能获得已锁定的数据。我们拒绝未经授权的境外直接索取以及秘密后门命令。",
    ],
    adv_prompt: "想查看具体的法规条文与法定程序规则？切换到高级视图，或阅读下方完整指南 →",
};

const LE_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Как обрабатываются законные запросы",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Руководства для правоохранительных органов приведён сразу ниже.",
    bullets: [
        "Мы не можем расшифровать ваши файлы, передать ваши ключи или ослабить защиту. Каждый файл запирается на вашем устройстве до отправки, а требования встроить бэкдоры мы отклоняем.",
        "У нас нет адресов электронной почты клиентов, постоянных IP-журналов и семейных карточек восстановления 2 из 3. Поиск по почте, IP-адресу или датам невозможен, поэтому запрос должен указывать точный аккаунт, ключ, бакет или платёжную ссылку.",
        "По законодательству США (s3nomi LLC, штат Вашингтон) требуется надлежащая правовая процедура: повестка для базовых данных аккаунта, решение суда для записей без содержимого или ордер при наличии достаточных оснований для сохранённых зашифрованных данных.",
        "Законные запросы на временное сохранение данных действуют только для точного аккаунта до 90 дней (с продлением максимум до 180 дней) и истекают автоматически, если не поступает действительный приказ.",
        "Физические серверы расположены в Финляндии и подчиняются местным правилам доступа к оборудованию, однако даже на изъятых дисках находятся лишь запертые данные. Прямые несанкционированные иностранные требования и приказы о тайных бэкдорах отклоняются.",
    ],
    adv_prompt: "Нужны точные ссылки на законы и процедурные правила? Переключитесь в расширенный режим или читайте полное Руководство ниже →",
};

const LE_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "कानूनी अनुरोध कैसे काम करते हैं",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी कानून प्रवर्तन दिशानिर्देश ठीक नीचे दिए गए हैं।",
    bullets: [
        "हम आपकी फ़ाइलों को डिक्रिप्ट नहीं कर सकते, आपकी कुंजियाँ नहीं सौंप सकते और सुरक्षा कमज़ोर नहीं कर सकते। हर फ़ाइल अपलोड से पहले आपके डिवाइस पर लॉक होती है, और हम बैकडोर बनाने के अनुरोध ठुकरा देते हैं।",
        "हमारे पास ग्राहकों के ईमेल पते, स्थायी IP लॉग या 2-ऑफ़-3 पारिवारिक रिकवरी कार्ड नहीं होते। ईमेल, IP पते या तारीख़ सीमा से खोज संभव नहीं है, इसलिए अनुरोध में सटीक खाता, कुंजी, बकेट या भुगतान संदर्भ होना आवश्यक है।",
        "अमेरिकी कानून (s3nomi LLC, वॉशिंगटन राज्य) के तहत वैध कानूनी प्रक्रिया आवश्यक है: मूल खाता जानकारी के लिए समन, गैर-सामग्री रिकॉर्ड के लिए न्यायालय का आदेश, या संग्रहीत एन्क्रिप्टेड डेटा के लिए उचित आधार वाला वारंट।",
        "वैध डेटा संरक्षण अनुरोध केवल एक सटीक खाते पर अधिकतम 90 दिनों तक (कुल 180 दिनों तक नवीकरणीय) लागू रहते हैं और कोई वैध आदेश न आने पर अपने आप समाप्त हो जाते हैं।",
        "भौतिक सर्वर फ़िनलैंड में हैं और वहाँ के स्थानीय हार्डवेयर नियमों के अधीन हैं, फिर भी ज़ब्त किए गए डिस्क में केवल लॉक किया हुआ डेटा ही मिलता है। अनधिकृत सीधे विदेशी अनुरोध और गुप्त बैकडोर आदेश अस्वीकार किए जाते हैं।",
    ],
    adv_prompt: "सटीक कानूनी धाराएँ और प्रक्रिया नियम देखना चाहते हैं? एडवांस्ड व्यू पर जाएँ या नीचे पूर्ण दिशानिर्देश पढ़ें →",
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
