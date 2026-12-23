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
        "Your files are locked on your own device before upload. We never hold your passwords, vault keys, or optional 2-of-3 family recovery cards — losing all of them means your files cannot be recovered.",
        "Accounts use no email address and are offered outside the European Economic Area (EEA). Because access starts right away, completing checkout waives any statutory cooling-off, withdrawal, or refund right.",
        "Simple pricing: $100/year (or a 1-year prepaid pass) covers 8.4 GiB/month (100 GiB/year), a $40 6-month starter pass covers 40 GiB, and optional $10 top-ups add 10 GiB. All purchases are final and non-refundable upon checkout (except automatic EEA exclusion refunds or where required by law).",
        "You are buying storage first. After operating costs, we intend to put net proceeds toward ongoing verification research — that is our goal, not a donation, investment, or binding promise.",
        "Illegal content, malware, abuse, and regulated medical records (such as HIPAA health data) are forbidden. We act on valid copyright and abuse notices targeting specific accounts or items without ever decrypting user files.",
    ],
    adv_prompt: "Want to inspect the full technical & legal clauses? Switch to Advanced view or read the full Terms below →",
};

const TERMS_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Puntos clave de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de los Términos del Servicio aparece justo debajo.",
    bullets: &[
        "Tus archivos se bloquean en tu propio dispositivo antes de subirlos. Nunca guardamos tus contraseñas, llaves de bóveda ni tarjetas opcionales de recuperación familiar 2 de 3 — perderlas todas implica no poder recuperar tus archivos.",
        "Las cuentas no usan correo electrónico y se ofrecen fuera del Espacio Económico Europeo (EEE). Como el acceso comienza de inmediato, finalizar el pago renuncia a cualquier derecho legal de desistimiento, reflexión o reembolso.",
        "Precios claros: $100/año (o pase prepagado de 1 año) cubre 8.4 GiB/mes (100 GiB/año), un pase inicial de 6 meses por $40 cubre 40 GiB y las recargas opcionales de $10 suman 10 GiB. Todas las compras son definitivas y no reembolsables al finalizar el pago (salvo reembolsos automáticos por exclusión del EEE o cuando lo exija la ley).",
        "Primero compras almacenamiento. Tras los costos operativos, tenemos la intención de destinar los ingresos netos a investigación continua de verificación — es nuestra meta, no una donación, inversión ni promesa vinculante.",
        "Están prohibidos el contenido ilegal, malware, abusos y registros médicos regulados (como datos de salud HIPAA). Atendemos avisos válidos de derechos de autor o abuso sobre cuentas o elementos específicos sin descifrar nunca los archivos.",
    ],
    adv_prompt: "¿Quieres revisar las cláusulas técnicas y legales completas? Cambia a la vista Avanzada o lee los Términos completos abajo →",
};

const TERMS_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "أهم النقاط في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لشروط الخدمة يرد مباشرة أدناه.",
    bullets: &[
        "تُقفل ملفاتك على جهازك قبل رفعها. لا نحتفظ أبدًا بكلمات مرورك أو مفاتيح خزنتك أو بطاقات استرداد العائلة الاختيارية 2 من 3 — وفقدانها جميعًا يعني تعذّر استرجاع ملفاتك.",
        "تعمل الحسابات دون بريد إلكتروني وتُقدّم خارج المنطقة الاقتصادية الأوروبية (EEA). ولأن الوصول يبدأ فورًا، فإن إتمام الدفع يُعد تنازلًا عن أي حق قانوني في العدول أو الانسحاب أو الاسترداد.",
        "أسعار واضحة: 100 دولار سنويًا (أو بطاقة مسبقة الدفع لسنة) تشمل 8.4 GiB شهريًا (100 GiB سنويًا)، وبطاقة بداية 6 أشهر بـ 40 دولارًا تشمل 40 GiB، وإضافات اختيارية 10 دولارات لكل 10 GiB. جميع المشتريات نهائية وغير قابلة للاسترداد عند إتمام الدفع (باستثناء الاسترداد التلقائي لاستبعاد المنطقة الاقتصادية الأوروبية أو حيثما يقتضي القانون).",
        "أنت تشتري مساحة تخزين أولًا. وبعد تغطية تكاليف التشغيل، نعتزم توجيه صافي العائدات إلى أبحاث التحقق المستمرة — وهذا هدفنا وليس تبرعًا أو استثمارًا أو التزامًا تعاقديًا.",
        "يُحظر المحتوى غير القانوني والبرمجيات الضارة وإساءة الاستخدام والسجلات الطبية المنظمة (مثل بيانات HIPAA الصحية). نستجيب لإشعارات حقوق النشر والإساءة الصحيحة الموجهة لحسابات أو عناصر محددة دون فك تشفير ملفات المستخدمين أبدًا.",
    ],
    adv_prompt: "هل تريد الاطلاع على البنود التقنية والقانونية الكاملة؟ انتقل إلى العرض المتقدم أو اقرأ الشروط الكاملة أدناه ←",
};

const TERMS_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "核心要点一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《服务条款》紧随下方。",
    bullets: &[
        "文件在上传前会先在您自己的设备上锁定。我们从不保存您的密码、保险库密钥或可选的 2-of-3 家庭恢复卡——若全部丢失，文件将无法恢复。",
        "账户不使用电子邮箱，仅面向欧洲经济区（EEA）以外地区提供。由于服务会立即开通，完成结账即视为您放弃任何法定冷静期、撤回权或退款权。",
        "定价清晰：每年 $100（或 1 年预付通行证）含每月 8.4 GiB（每年 100 GiB），$40 的 6 个月入门通行证含 40 GiB，可选 $10 扩容包增加 10 GiB。所有购买在结账时均为最终成交且不可退款（EEA 排除自动退款或法律要求的情况除外）。",
        "您首先购买的是存储服务。扣除运营成本后，我们计划将净收益投入持续的验证研究——这是我们的目标，并非捐赠、投资或具有约束力的承诺。",
        "禁止存放违法内容、恶意软件、滥用内容以及受监管的医疗记录（例如 HIPAA 健康数据）。我们会按规定处理针对特定账户或对象的有效版权与滥用通知，且从不解密用户文件。",
    ],
    adv_prompt: "想查看完整的技术与法律条款？切换到高级视图，或继续阅读下方完整条款 →",
};

const TERMS_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Главное в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Условий использования приведён сразу ниже.",
    bullets: &[
        "Файлы запираются на вашем устройстве до загрузки. Мы никогда не храним ваши пароли, ключи хранилища или необязательные семейные карточки восстановления 2 из 3 — при потере всех копий файлы невозможно восстановить.",
        "Аккаунты создаются без электронной почты и предлагаются за пределами Европейской экономической зоны (ЕЭЗ). Поскольку доступ открывается сразу, оформление заказа означает отказ от любого законного периода охлаждения, права на отзыв или возврат.",
        "Простые тарифы: $100/год (или предоплаченный пропуск на год) включает 8.4 GiB/мес (100 GiB/год), стартовый пропуск на 6 месяцев за $40 — 40 GiB, а необязательные пакеты по $10 добавляют 10 GiB. Все покупки окончательны и не подлежат возврату при оформлении заказа (кроме автоматического возврата для ЕЭЗ или случаев, предусмотренных законом).",
        "Прежде всего вы покупаете хранилище. После оплаты расходов мы намерены направлять чистую выручку на исследования в области верификации — это наша цель, а не пожертвование, инвестиция или обязательство.",
        "Запрещены незаконные материалы, вредоносные программы, злоупотребления и регулируемые медицинские данные (например, HIPAA). Мы реагируем на законные жалобы о нарушении авторских прав и злоупотреблениях в отношении конкретных аккаунтов или объектов, никогда не расшифровывая файлы пользователей.",
    ],
    adv_prompt: "Хотите изучить все технические и юридические положения? Переключитесь в расширенный режим или читайте полные Условия ниже →",
};

const TERMS_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "मुख्य बातें एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी सेवा की शर्तें ठीक नीचे दी गई हैं।",
    bullets: &[
        "आपकी फ़ाइलें अपलोड से पहले आपके अपने डिवाइस पर लॉक होती हैं। हम कभी आपके पासवर्ड, वॉल्ट कुंजियाँ या वैकल्पिक 2-ऑफ़-3 पारिवारिक रिकवरी कार्ड नहीं रखते — ये सभी खो जाने पर फ़ाइलें वापस नहीं पाई जा सकतीं।",
        "खातों में ईमेल पता नहीं लिया जाता और ये यूरोपीय आर्थिक क्षेत्र (EEA) के बाहर उपलब्ध हैं। सेवा तुरंत शुरू होती है, इसलिए चेकआउट पूरा करने से किसी भी वैधानिक कूलिंग-ऑफ़, निकासी या रिफ़ंड अधिकार समाप्त हो जाता है।",
        "साफ़ कीमतें: $100/वर्ष (या 1-वर्ष का प्रीपेड पास) में 8.4 GiB/माह (100 GiB/वर्ष), $40 के 6-माह स्टार्टर पास में 40 GiB, और वैकल्पिक $10 टॉप-अप में 10 GiB मिलता है। चेकआउट पर सभी खरीद अंतिम और गैर-रिफ़ंडेबल हैं (स्वचालित EEA बहिष्करण रिफ़ंड या कानून द्वारा आवश्यक मामलों को छोड़कर)।",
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
    bullets: &[
        "Zero customer email addresses are stored on s3nomi servers. Card details and any optional receipt email stay only with Stripe — AND note that Stripe is NOT zero-IP: during payment, Stripe logs your IP address and anti-fraud device telemetry (Stripe Radar) under its own policy and US law.",
        "Your files — and, by default in the s3nomi app, your file and folder names — are locked on your own device before upload, so we cannot read or browse them.",
        "We keep no permanent visitor IP address logs. Short-lived operational logs stay in temporary memory without personal addresses, and regional capacity checks use anonymous, privacy-padded totals only.",
        "We never receive, store, or index your passwords, vault keys, or optional 2-of-3 family recovery cards (or who holds them).",
        "This website uses no tracking cookies, ads, or analytics and only loads Stripe after you accept the Terms to pay. Do NOT drop to raw home Wi-Fi or cellular to pay if hiding your IP from Stripe matters: use a no-log VPN like Obscura VPN, Mullvad VPN, IVPN, or Proton VPN (pick a US exit for US gift cards; non-US domestic-only gift cards often decline on cross-border charges to our US merchant, s3nomi LLC, and never pick an EEA exit).",
    ],
    adv_prompt: "Want full details on logs, network boundaries, and data handling? Switch to Advanced view or read the full Policy below →",
};

const PRIVACY_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Resumen en lenguaje sencillo",
    heading: "Tu privacidad de un vistazo",
    disclaimer: "Este resumen es una guía no vinculante en lenguaje sencillo solo para su comodidad. El texto completo y legalmente vinculante de la Política de Privacidad aparece justo debajo.",
    bullets: &[
        "Los servidores de s3nomi no guardan correos de clientes. Los datos de la tarjeta y el correo opcional permanecen solo en Stripe — y ten en cuenta que Stripe NO es de IP cero: durante el pago, Stripe registra tu dirección IP y telemetría antifraude del dispositivo (Stripe Radar) bajo su política y la ley de EE. UU.",
        "Tus archivos — y, por defecto en la app de s3nomi, los nombres de tus archivos y carpetas — se bloquean en tu propio dispositivo antes de subirlos, así que no podemos leerlos ni explorarlos.",
        "No guardamos registros permanentes de direcciones IP. Los registros operativos breves viven en memoria temporal sin direcciones personales, y la medición de capacidad regional usa únicamente totales anónimos con margen de privacidad.",
        "Nunca recibimos, guardamos ni indexamos tus contraseñas, llaves de bóveda ni tarjetas opcionales de recuperación familiar 2 de 3 (ni quién las conserva).",
        "Este sitio no usa cookies de rastreo, anuncios ni analítica, y solo carga Stripe tras aceptar los Términos. NO uses tu Wi-Fi doméstico o red celular real si te importa ocultar tu IP ante Stripe: usa una VPN sin registros como Obscura VPN, Mullvad VPN, IVPN o Proton VPN (salida en EE. UU. para tarjetas de regalo de EE. UU.; las tarjetas solo nacionales fuera de EE. UU. suelen rechazarse ante nuestro comercio estadounidense s3nomi LLC; nunca elijas salida en el EEE).",
    ],
    adv_prompt: "¿Quieres todos los detalles sobre registros, límites de red y manejo de datos? Cambia a la vista Avanzada o lee la Política completa abajo →",
};

const PRIVACY_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "ملخص بلغة مبسطة",
    heading: "خصوصيتك في لمحة",
    disclaimer: "هذا الملخص نظرة عامة مبسطة وغير ملزمة للتيسير فقط. النص الكامل والملزم قانونيًا لسياسة الخصوصية يرد مباشرة أدناه.",
    bullets: &[
        "لا تحفظ خوادم s3nomi أي عناوين بريد إلكتروني للعملاء. تبقى بيانات البطاقة وأي بريد اختياري لدى Stripe فقط — وانتبه إلى أن Stripe ليست خالية من IP: أثناء الدفع تسجّل Stripe عنوان IP الخاص بك وقياسات مكافحة الاحتيال للجهاز (Stripe Radar) وفق سياستها والقانون الأمريكي.",
        "تُقفل ملفاتك — وأسماء ملفاتك ومجلداتك افتراضيًا في تطبيق s3nomi — على جهازك قبل الرفع، فلا يمكننا قراءتها أو تصفحها.",
        "لا نحتفظ بسجلات دائمة لعناوين IP للزوار. تبقى سجلات التشغيل القصيرة في ذاكرة مؤقتة دون عناوين شخصية، وتستخدم فحوصات السعة الإقليمية أعدادًا مجمعة ومجهولة فقط.",
        "لا نستلم أو نخزن أو نفهرس أبدًا كلمات مرورك أو مفاتيح خزنتك أو بطاقات استرداد العائلة الاختيارية 2 من 3 (ولا من يحملها).",
        "لا يستخدم هذا الموقع ملفات تتبع أو إعلانات أو تحليلات ولا يحمّل Stripe إلا بعد قبول الشروط للدفع. لا تنتقل إلى شبكة Wi-Fi المنزلية أو بيانات الهاتف الحقيقية لإخفاء IP عن Stripe: استخدم VPN بدون سجلات مثل Obscura VPN أو Mullvad VPN أو IVPN أو Proton VPN (اختر مخرجاً أمريكياً لبطاقات الهدايا الأمريكية؛ غالباً ما تُرفض البطاقات المحلية فقط خارج أمريكا لدى التاجر الأمريكي s3nomi LLC، ولا تختر مخرج EEA).",
    ],
    adv_prompt: "هل تريد التفاصيل الكاملة حول السجلات وحدود الشبكة ومعالجة البيانات؟ انتقل إلى العرض المتقدم أو اقرأ السياسة الكاملة أدناه ←",
};

const PRIVACY_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "通俗摘要",
    heading: "隐私保护一览",
    disclaimer: "本摘要仅为方便阅读提供的非约束性通俗概览。具有法律约束力的完整《隐私政策》紧随下方。",
    bullets: &[
        "s3nomi 服务器不存储任何客户电子邮箱。银行卡信息及可选收据邮箱仅保存在 Stripe 处——但请注意 Stripe 并非零 IP：付款期间 Stripe 会依据自身政策及美国法律记录您的 IP 地址与设备反欺诈遥测（Stripe Radar）。",
        "您的文件——以及在 s3nomi 应用中默认情况下的文件和文件夹名称——都会在上传前于您自己的设备上锁定，因此我们无法阅读或浏览。",
        "我们不保留永久的访客 IP 地址日志。短期运行日志仅保存在不含个人地址的临时内存中，区域容量统计也只使用匿名的隐私保护汇总数值。",
        "我们从不接收、保存或索引您的密码、保险库密钥，也不记录可选的 2-of-3 家庭恢复卡或持卡人信息。",
        "本网站不使用追踪 Cookie、广告或分析脚本，仅在您同意条款开始付款时加载 Stripe。若需向 Stripe 隐藏真实 IP，请勿使用家庭 Wi-Fi 或蜂窝网络直接付款：请先连接无日志 VPN，如 Obscura VPN、Mullvad VPN、IVPN 或 Proton VPN（美国礼品卡请选择美国出口；非美国本土礼品卡在向美国商户 s3nomi LLC 跨境付款时常被拒；切勿选择 EEA 出口）。",
    ],
    adv_prompt: "想查看有关日志、网络边界与数据处理的完整细节？切换到高级视图，或阅读下方完整政策 →",
};

const PRIVACY_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Краткое изложение простым языком",
    heading: "Ваша приватность в двух словах",
    disclaimer: "Это краткое изложение носит исключительно ознакомительный и необязательный характер. Полный юридически обязательный текст Политики конфиденциальности приведён сразу ниже.",
    bullets: &[
        "На серверах s3nomi не хранится ни одного email клиентов. Данные карты и необязательная почта остаются только у Stripe — но учтите, что Stripe НЕ является сервисом без IP: при оплате Stripe записывает ваш IP-адрес и антифрод-телеметрию устройства (Stripe Radar) по своей политике и законам США.",
        "Ваши файлы — а в приложении s3nomi по умолчанию и названия файлов и папок — запираются на вашем устройстве до отправки, поэтому мы не можем их читать или просматривать.",
        "Мы не ведём постоянных журналов IP-адресов. Короткие рабочие журналы находятся во временной памяти без личных адресов, а оценка нагрузки по регионам использует только анонимные обобщённые счётчики.",
        "Мы никогда не получаем, не храним и не индексируем ваши пароли, ключи хранилища или необязательные семейные карточки восстановления 2 из 3 (как и сведения о том, у кого они хранятся).",
        "На сайте нет отслеживающих cookie, рекламы и аналитики, а Stripe загружается только после принятия Условий при оплате. НЕ переходите на домашний Wi-Fi или мобильную сеть, чтобы скрыть IP от Stripe: используйте VPN без логов — Obscura VPN, Mullvad VPN, IVPN или Proton VPN (для карт США нужен выход в США; локальные подарочные карты вне США часто отклоняются у американского мерчанта s3nomi LLC; не выбирайте выход ЕЭЗ).",
    ],
    adv_prompt: "Нужны все детали о журналах, границах сети и обработке данных? Переключитесь в расширенный режим или читайте полную Политику ниже →",
};

const PRIVACY_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सरल भाषा में सारांश",
    heading: "आपकी गोपनीयता एक नज़र में",
    disclaimer: "यह सारांश केवल सुविधा के लिए दिया गया एक गैर-बाध्यकारी सरल अवलोकन है। पूर्ण और कानूनी रूप से बाध्यकारी गोपनीयता नीति ठीक नीचे दी गई है।",
    bullets: &[
        "s3nomi सर्वर पर कोई भी ईमेल पता सहेजा नहीं जाता। कार्ड विवरण और वैकल्पिक रसीद ईमेल केवल Stripe के पास रहते हैं — पर ध्यान दें कि Stripe ज़ीरो-IP नहीं है: भुगतान के दौरान Stripe अपनी नीति और अमेरिकी कानून के तहत आपका IP पता व एंटी-फ्रॉड डिवाइस टेलीमेट्री (Stripe Radar) लॉग करता है।",
        "आपकी फ़ाइलें — और s3nomi ऐप में डिफ़ॉल्ट रूप से फ़ाइल व फ़ोल्डर के नाम भी — अपलोड से पहले आपके डिवाइस पर लॉक हो जाते हैं, इसलिए हम उन्हें पढ़ या देख नहीं सकते।",
        "हम स्थायी विज़िटर IP पते लॉग नहीं रखते। अल्पकालिक संचालन लॉग बिना व्यक्तिगत पतों के अस्थायी मेमोरी में रहते हैं, और क्षेत्रीय क्षमता गणना केवल गुमनाम, गोपनीयता-सुरक्षित योग का उपयोग करती है।",
        "हम कभी आपके पासवर्ड, वॉल्ट कुंजियाँ या वैकल्पिक 2-ऑफ़-3 पारिवारिक रिकवरी कार्ड (या उन्हें कौन रखता है) प्राप्त, संग्रहीत या अनुक्रमित नहीं करते।",
        "यह वेबसाइट कोई ट्रैकिंग कुकी, विज्ञापन या एनालिटिक्स उपयोग नहीं करती और केवल शर्तें स्वीकार करने के बाद Stripe लोड करती है। Stripe से अपना IP छिपाने के लिए घरेलू Wi-Fi या मोबाइल डेटा से भुगतान न करें: Obscura VPN, Mullvad VPN, IVPN, या Proton VPN जैसे नो-लॉग VPN उपयोग करें (अमेरिकी गिफ़्ट कार्ड के लिए यूएस एग्जिट चुनें; गैर-अमेरिकी घरेलू गिफ़्ट कार्ड हमारे अमेरिकी मर्चेंट s3nomi LLC पर अक्सर अस्वीकार होते हैं; EEA एग्जिट कभी न चुनें)।",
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
    bullets: &[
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
    bullets: &[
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
    bullets: &[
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
    bullets: &[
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
    bullets: &[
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
    bullets: &[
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

const LIMITS_SUMMARY_EN: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Security boundaries & limits",
    heading: "What s3nomi + a VPN + prepaid cards or crypto does NOT protect against",
    disclaimer: "Like Tails and SecureDrop, we believe honest security means telling you clearly where technical protections stop before you rely on them:",
    bullets: &[
        "Compromised devices, OS cloud backups & spyware: Encryption runs on your device. If your phone or computer has malware, malicious browser extensions, OS screen-capture/AI-recall features, or cloud sync (iCloud, OneDrive, Google Drive) backing up your Downloads folder (.s3nomi-kit) or screenshots of your 24 words, s3nomi cannot protect your files or keys.",
        "Cash gift-card store CCTV & receipt trails, or public Stripe crypto blockchain tracing: Buying a prepaid gift card with cash still leaves an activation timestamp and store/register ID with the card issuer (correlatable with store/parking-lot CCTV, license-plate readers, or checking the card balance online without a VPN). Paying via Stripe Crypto / stablecoins (USDC) records your wallet address and funding history permanently on a public blockchain, traceable to KYC exchanges or un-VPN'd wallet RPC calls.",
        "Stripe browser & device fingerprinting across profiles: A VPN hides your IP address from Stripe, not your browser fingerprint. When Stripe's payment script runs, it collects screen, graphics (WebGL/Canvas), timezone, and browser traits that can link an 'anonymous' checkout to everyday Stripe purchases in the same browser profile (use a separate clean browser profile or VM whose timezone matches your VPN exit).",
        "Global traffic correlation, VPN drops & direct P2P leaks: Even audited no-log or two-hop blind VPNs (Obscura VPN, Mullvad VPN, IVPN, Proton VPN) cannot defeat a nation-state adversary watching traffic enter your ISP and hit Stripe or our Finland servers at the same millisecond, nor protect you if your VPN disconnects without a firewall kill-switch or if direct P2P (QUIC / WebRTC Direct) bypasses the VPN tunnel.",
        "Account activity correlation, file sizes & external S3 CLI filenames: Using the same account keys links all uploads and downloads to one account (connecting even once without a VPN links your IP to that account); gateway indexes and network observers can still see approximate upload sizes and timing; and third-party S3 CLI tools (unlike s3nomi_app / s3nomi-cli) do not hide filenames or custom headers unless you enable client-side path encryption (rclone crypt).",
        "Metadata inside files you decrypt and share later: Encrypting a file for storage hides it at rest, but does not strip camera EXIF GPS tags, PDF/Office author names, printer microdots, or writing style if you later decrypt and send that file to someone else.",
    ],
    adv_prompt: "Want full technical details on side-channels, POS/chain tracing & P2P leaks? Switch to Advanced view →",
};

const LIMITS_SUMMARY_ES: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Límites y alcance de seguridad",
    heading: "Contra qué NO protege el conjunto s3nomi + VPN + tarjetas prepagadas o cripto",
    disclaimer: "Al igual que Tails y SecureDrop, creemos que la seguridad honesta consiste en explicar claramente dónde terminan las protecciones técnicas antes de confiar en ellas:",
    bullets: &[
        "Dispositivos comprometidos, copias en la nube del sistema y software espía: El cifrado ocurre en tu dispositivo. Si tu equipo tiene malware, extensiones maliciosas, funciones de captura/recuerdo con IA o sincronización en la nube (iCloud, OneDrive, Google Drive) respaldando tu carpeta Descargas (.s3nomi-kit) o capturas de tus 24 palabras, s3nomi no puede proteger tus archivos ni tus llaves.",
        "Cámaras CCTV y recibos al comprar tarjetas con efectivo, o rastreo en cadenas públicas con cripto: Una tarjeta prepagada comprada en efectivo deja hora de activación y caja/tienda ante el emisor (correlacionable con cámaras CCTV, lectores de matrículas o consultas de saldo sin VPN). Pagar con Stripe Crypto / monedas estables (USDC) deja tu billetera e historial para siempre en una cadena pública, rastreable hacia casas de cambio KYC o llamadas RPC sin VPN.",
        "Huella digital del navegador y dispositivo en Stripe entre perfiles: Una VPN oculta tu IP ante Stripe, no la huella de tu navegador. Al cargarse Stripe, recopila pantalla, WebGL/Canvas, zona horaria y rasgos del navegador que pueden vincular una compra 'anónima' con compras diarias en el mismo perfil (usa un perfil limpio separado o una máquina virtual con la misma zona horaria de la salida VPN).",
        "Correlación global de tráfico, caídas de VPN y fugas P2P directas: Incluso las VPN sin registros auditadas o de dos saltos (Obscura VPN, Mullvad VPN, IVPN, Proton VPN) no pueden vencer a un adversario estatal que observe el tráfico entrando a tu ISP y llegando a Stripe o a nuestros servidores en Finlandia al mismo tiempo, ni protegerte si cae la VPN sin kill-switch o si P2P directo (QUIC / WebRTC Direct) elude el túnel.",
        "Correlación de actividad de la cuenta, tamaños de archivo y nombres en CLI externos: Reutilizar tus claves vincula toda actividad a una cuenta (conectarte una sola vez sin VPN asocia tu IP a ella); se pueden observar tamaños aproximados y tiempos; y las herramientas S3 externas (a diferencia de s3nomi_app / s3nomi-cli) no ocultan nombres de archivo ni encabezados salvo que configures cifrado de rutas (rclone crypt).",
        "Metadatos dentro de los archivos que descifras y compartes después: Cifrar un archivo para almacenarlo no elimina coordenadas GPS EXIF de cámara, nombres de autor en PDF/Office, micropuntos de impresora ni estilo de redacción cuando luego lo descifras y envías a terceros.",
    ],
    adv_prompt: "¿Quieres los detalles técnicos completos sobre canales laterales, rastreo POS/blockchain y fugas P2P? Cambia a la vista Avanzada →",
};

const LIMITS_SUMMARY_AR: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "حدود الأمان ونطاق الحماية",
    heading: "ما الذي لا تحميك منه منظومة s3nomi مع VPN وبطاقات مسبقة الدفع أو العملات الرقمية",
    disclaimer: "مثل Tails وSecureDrop، نؤمن بأن الأمان الصادق يعني توضيح أين تتوقف الحماية التقنية بوضوح قبل الاعتماد عليها:",
    bullets: &[
        "الأجهزة المخترقة والنسخ الاحتياطي السحابي للنظام وبرامج التجسس: يجري التشفير على جهازك. إذا كان جهازك مصابًا ببرمجيات خبيثة أو إضافات متصفح ضارة أو ميزات تصوير الشاشة/الذكاء الاصطناعي أو مزامنة سحابية (iCloud أو OneDrive أو Google Drive) تنسخ مجلد التنزيلات (.s3nomi-kit) أو صور كلماتك الـ24، فلا تستطيع s3nomi حماية ملفاتك أو مفاتيحك.",
        "كاميرات المتاجر وإيصالات البطاقات النقدية، أو تتبّع البلوكشين في مدفوعات Stripe Crypto: شراء بطاقة هدايا نقدًا يترك وقت التفعيل ورقم المتجر والصندوق لدى المُصدر (يمكن ربطه بكاميرات المراقبة أو قارئات اللوحات أو فحص الرصيد دون VPN). الدفع عبر Stripe Crypto / USDC يسجّل عنوان محفظتك وتاريخها بشكل دائم على بلوكشين عام قابل للتتبع إلى منصات KYC أو طلبات RPC دون VPN.",
        "بصمة المتصفح والجهاز لدى Stripe عبر الملفات الشخصية: تخفي الـ VPN عنوان IP عن Stripe لا بصمة المتصفح. يجمع نص Stripe بيانات الشاشة وWebGL/Canvas والمنطقة الزمنية وخصائص المتصفح مما قد يربط عملية شراء «مجهولة» بمشترياتك اليومية في ملف المتصفح نفسه (استخدم ملف متصفح نظيفًا منفصلًا أو جهازًا افتراضيًا يطابق المنطقة الزمنية لمخرج VPN).",
        "ربط حركة المرور العالمي وانقطاع VPN وتسربات P2P المباشرة: حتى شبكات VPN الموثوقة أو ذات القفزتين (Obscura VPN وMullvad VPN وIVPN وProton VPN) لا تمنع خصمًا دوليًا يراقب خروج البيانات من مزودك ووصولها إلى Stripe أو خوادمنا في فنلندا في اللحظة نفسها، ولا تحميك عند انقطاع VPN دون قاطع اتصال (kill-switch) أو تجاوز P2P المباشر (QUIC / WebRTC Direct) للنفق.",
        "ربط نشاط الحساب وأحجام الملفات وأسماء ملفات أدوات S3 الخارجية: استخدام نفس مفاتيح الحساب يربط كل الرفع والتنزيل بحساب واحد (والاتصال مرة واحدة دون VPN يربط عنوان IP بالحساب)؛ وتظل الأحجام والتوقيتات التقريبية مرئية؛ وأدوات S3 الخارجية (بخلاف s3nomi_app وs3nomi-cli) لا تخفي أسماء الملفات ما لم تفعّل تشفير المسارات (rclone crypt).",
        "البيانات الوصفية داخل الملفات بعد فك تشفيرها ومشاركتها: التشفير يحمي الملف أثناء التخزين فقط، ولا يزيل إحداثيات GPS EXIF أو أسماء المؤلفين في PDF/Office أو نقاط الطابعة المجهرية أو أسلوب الكتابة عند فك التشفير وإرسال الملف لاحقًا.",
    ],
    adv_prompt: "هل تريد التفاصيل التقنية الكاملة حول القنوات الجانبية والتتبع المالي وتسربات P2P؟ انتقل إلى العرض المتقدم ←",
};

const LIMITS_SUMMARY_ZH: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "安全边界与局限",
    heading: "s3nomi + VPN + 预付卡或加密货币组合无法防备的风险",
    disclaimer: "如同 Tails 与 SecureDrop，我们认为诚实的安全意味着在您依赖保护之前，清楚说明技术防护的边界：",
    bullets: &[
        "设备中毒、系统云备份与间谍软件：加密发生在您的设备上。若电脑或手机感染恶意软件、恶意浏览器扩展、系统截屏/AI 回顾功能，或 iCloud / OneDrive / Google Drive 自动同步了“下载”文件夹（.s3nomi-kit）或 24 个助记词截图，s3nomi 无法保护您的文件或密钥。",
        "现金购卡的门店监控与小票，或 Stripe 加密货币的公链追踪：现金购买零售礼品卡仍会在发卡商处留下激活时间及门店/收银台编号（可与监控录像、车牌识别或未挂 VPN 查余额记录关联）。使用 Stripe Crypto / USDC 付款会将钱包地址与资金来源永久记录在公共区块链上，可被追踪至实名交易所或未挂 VPN 的 RPC 节点请求。",
        "Stripe 跨配置浏览器与设备指纹关联：VPN 向 Stripe 隐藏的是 IP，不是浏览器指纹。Stripe 脚本会采集屏幕、WebGL/Canvas、时区与浏览器特征，可能将“匿名”结账与您在同一浏览器配置下的日常 Stripe 消费关联（请使用独立的纯净浏览器配置或时区与 VPN 出口一致的虚拟机）。",
        "全局流量关联、VPN 断线与 P2P 直连泄漏：即使经过审计的无日志或双跳盲路由 VPN（Obscura VPN、Mullvad VPN、IVPN、Proton VPN），也无法抵御同时监控您的宽带出口与 Stripe 或芬兰服务器毫秒级流量的国家级对手，也无法防止无 kill-switch 断线或 QUIC / WebRTC Direct P2P 绕过隧道。",
        "账户活动关联、文件大小与外部 S3 工具文件名：共用同一套密钥会把所有上传下载关联到同一账户（哪怕仅一次未挂 VPN 连接也会将真实 IP 与该账户关联）；网关与网络观察者仍能看到大致大小与时间；且第三方 S3 CLI（不同于 s3nomi_app / s3nomi-cli）不会自动隐藏文件名或自定义头部，除非启用 rclone crypt 等路径加密。",
        "解密后分享的文件内部元数据：存储加密只保护静态数据，在您日后解密并发送文件时，不会清除照片 EXIF GPS、PDF/Office 作者名、打印机追踪微点或写作风格特征。",
    ],
    adv_prompt: "想了解侧信道、POS/链上追踪与 P2P 泄漏的完整技术说明？切换到高级视图 →",
};

const LIMITS_SUMMARY_RU: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "Границы и ограничения защиты",
    heading: "От чего НЕ защищает связка s3nomi + VPN + предоплаченные карты или крипто",
    disclaimer: "Как и Tails и SecureDrop, мы считаем, что честная безопасность означает прямо предупреждать, где заканчиваются технические меры защиты:",
    bullets: &[
        "Взломанные устройства, облачные бэкапы ОС и шпионское ПО: шифрование идёт на вашем устройстве. Если на компьютере или телефоне есть вредоносное ПО, опасные расширения браузера, функции снимков экрана / ИИ-запоминания ОС или автосинхронизация (iCloud, OneDrive, Google Drive) папки «Загрузки» (.s3nomi-kit) либо скриншотов 24 слов, s3nomi не сможет защитить файлы или ключи.",
        "Камеры в магазине и чеки при покупке карт за наличные или трассировка блокчейна Stripe Crypto: покупка подарочной карты за наличные всё равно оставляет у эмитента время активации и ID кассы/магазина (связывается с камерами видеонаблюдения, считывателями номеров или проверкой баланса без VPN). Оплата через Stripe Crypto / USDC навсегда записывает адрес кошелька и историю переводов в публичный блокчейн, отслеживаемый до KYC-бирж или RPC-запросов без VPN.",
        "Отпечаток браузера и устройства Stripe между профилями: VPN скрывает от Stripe ваш IP, но не отпечаток браузера. Скрипт Stripe собирает экран, WebGL/Canvas, часовой пояс и признаки браузера, которые могут связать «анонимную» покупку с обычными оплатами в том же профиле (используйте отдельный чистый профиль или ВМ с часовым поясом выхода VPN).",
        "Глобальная корреляция трафика, обрывы VPN и прямые утечки P2P: даже проверенные no-logs и двухэтапные VPN (Obscura VPN, Mullvad VPN, IVPN, Proton VPN) не спасут от государственного противника, видящего одновременный трафик у вашего провайдера и у Stripe/наших серверов в Финляндии, а также от обрыва VPN без kill-switch или обхода туннеля через прямой P2P (QUIC / WebRTC Direct).",
        "Корреляция активности аккаунта, размеры файлов и имена во внешних CLI: одни и те же ключи связывают все загрузки с одним аккаунтом (одно подключение без VPN свяжет с ним ваш IP); видны примерные объёмы и время; а внешние S3 CLI (в отличие от s3nomi_app / s3nomi-cli) не скрывают имена файлов без клиентского шифрования путей (rclone crypt).",
        "Метаданные внутри файлов после расшифровки и отправки: шифрование защищает при хранении, но не удаляет GPS EXIF с камеры, автора PDF/Office, микроточки принтера и стиль текста, если вы потом расшифруете и отправите файл другому человеку.",
    ],
    adv_prompt: "Нужны полные технические детали о побочных каналах, отслеживании POS/блокчейна и утечках P2P? Переключитесь в расширенный режим →",
};

const LIMITS_SUMMARY_HI: LegalPlainSummaryCopy = LegalPlainSummaryCopy {
    badge: "सुरक्षा सीमाएँ और अपवाद",
    heading: "s3nomi + VPN + प्रीपेड कार्ड या क्रिप्टो कॉम्बो किससे सुरक्षा नहीं देता",
    disclaimer: "Tails और SecureDrop की तरह हम मानते हैं कि ईमानदार सुरक्षा का अर्थ है पहले ही स्पष्ट बताना कि तकनीकी सुरक्षा कहाँ समाप्त होती है:",
    bullets: &[
        "संक्रमित डिवाइस, OS क्लाउड बैकअप और स्पाइवेयर: एन्क्रिप्शन आपके डिवाइस पर चलता है। यदि आपके फ़ोन या कंप्यूटर में मैलवेयर, दुर्भावनापूर्ण ब्राउज़र एक्सटेंशन, OS स्क्रीन-कैप्चर/AI-रिकॉल फ़ीचर, या Downloads फ़ोल्डर (.s3nomi-kit) व 24-शब्दों के स्क्रीनशॉट का क्लाउड बैकअप (iCloud, OneDrive, Google Drive) है, तो s3nomi आपकी फ़ाइलों या कुंजियों की रक्षा नहीं कर सकता।",
        "नकद गिफ़्ट कार्ड की दुकान CCTV व रसीद, या Stripe क्रिप्टो की सार्वजनिक ब्लॉकचेन ट्रेसिंग: नकद प्रीपेड गिफ़्ट कार्ड खरीदने पर भी जारीकर्ता के पास सक्रियण समय और दुकान/रजिस्टर ID रह जाता है (जो CCTV, नंबर-प्लेट रीडर या बिना VPN बैलेंस जाँच से जोड़ा जा सकता है)। Stripe Crypto / USDC भुगतान आपके वॉलेट पते और फ़ंडिंग इतिहास को सार्वजनिक ब्लॉकचेन पर स्थायी रूप से दर्ज करता है, जिसे KYC एक्सचेंज या बिना-VPN RPC कॉल से ट्रेस किया जा सकता है।",
        "विभिन्न प्रोफ़ाइल पर Stripe ब्राउज़र व डिवाइस फ़िंगरप्रिंटिंग: VPN Stripe से आपका IP छिपाता है, ब्राउज़र फ़िंगरप्रिंट नहीं। Stripe की स्क्रिप्ट स्क्रीन, WebGL/Canvas, टाइमज़ोन और ब्राउज़र संकेत एकत्र करती है जो उसी ब्राउज़र प्रोफ़ाइल में की गई सामान्य ख़रीदारी से आपकी 'गुमनाम' खरीद को जोड़ सकते हैं (अलग साफ़ ब्राउज़र प्रोफ़ाइल या VPN एग्जिट से मेल खाते टाइमज़ोन वाली VM उपयोग करें)।",
        "वैश्विक ट्रैफ़िक सहसंबंध, VPN ड्रॉप और प्रत्यक्ष P2P लीक: ऑडिटेड नो-लॉग या टू-हॉप ब्लाइंड VPN (Obscura VPN, Mullvad VPN, IVPN, Proton VPN) भी उस राष्ट्र-राज्य विरोधी को नहीं हरा सकते जो आपके ISP और Stripe या फ़िनलैंड सर्वर पर एक ही मिलीसेकंड में ट्रैफ़िक देखता हो, और न ही बिना kill-switch के VPN टूटने या प्रत्यक्ष P2P (QUIC / WebRTC Direct) द्वारा टनल बायपास होने से बचा सकते हैं।",
        "खाता गतिविधि सहसंबंध, फ़ाइल आकार और बाहरी S3 CLI फ़ाइलनाम: एक ही खाता कुंजी से सभी अपलोड/डाउनलोड जुड़ते हैं (एक बार भी बिना VPN जुड़ने से आपका IP खाते से जुड़ जाता है); लगभग आकार और समय दिखते रहते हैं; और तृतीय-पक्ष S3 CLI टूल (s3nomi_app / s3nomi-cli के विपरीत) फ़ाइलनाम नहीं छिपाते जब तक आप rclone crypt चालू न करें।",
        "डिक्रिप्ट करके साझा की गई फ़ाइलों के अंदर का मेटाडेटा: स्टोरेज एन्क्रिप्शन केवल रखे हुए डेटा को छिपाता है, लेकिन फ़ाइल को डिक्रिप्ट करके किसी को भेजने पर कैमरा EXIF GPS, PDF/Office लेखक का नाम, प्रिंटर माइक्रोडॉट या लेखन शैली को नहीं हटाता।",
    ],
    adv_prompt: "साइड-चैनल, POS/ब्लॉकचेन ट्रेसिंग और P2P लीक का पूरा तकनीकी विवरण चाहिए? एडवांस्ड व्यू पर जाएँ →",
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
