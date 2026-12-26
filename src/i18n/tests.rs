use super::*;

fn check_catalog_str(module: &str, loc: SiteLocale, field: &str, val: &str) {
    assert!(
        !val.trim().is_empty(),
        "{module} [{code}] field `{field}` must not be empty",
        code = loc.code()
    );
    assert_eq!(
        val.matches('`').count() % 2,
        0,
        "{module} [{code}] field `{field}` has unbalanced backticks: {val}",
        code = loc.code()
    );
    if loc == SiteLocale::Es {
        let lower = val.to_lowercase();
        assert!(
            !lower.contains("vosotros"),
            "{module} [es] field `{field}` must use Americas Spanish (not vosotros): {val}"
        );
        assert!(
            !lower.contains("ordenador"),
            "{module} [es] field `{field}` must use Americas Spanish (not ordenador): {val}"
        );
    }
}

#[test]
fn i18n_sources_zero_wildcard_matches_and_deny_unreachable() {
    let needle = concat!("_", " =>");
    let mod_src = include_str!("mod.rs");
    assert!(
        mod_src.contains("#![deny(unreachable_patterns)]"),
        "src/i18n/mod.rs must enforce #![deny(unreachable_patterns)]"
    );
    for (name, src) in [
        ("mod.rs", mod_src),
        ("chrome.rs", include_str!("chrome.rs")),
        ("home.rs", include_str!("home.rs")),
        ("pricing.rs", include_str!("pricing.rs")),
        ("welcome.rs", include_str!("welcome.rs")),
        ("download.rs", include_str!("download.rs")),
        ("docs.rs", include_str!("docs.rs")),
        ("docs_faq_simple.rs", include_str!("docs_faq_simple.rs")),
        ("mission.rs", include_str!("mission.rs")),
        (
            "home_mission_simple.rs",
            include_str!("home_mission_simple.rs"),
        ),
        ("faq.rs", include_str!("faq.rs")),
        ("legal.rs", include_str!("legal.rs")),
        ("legal_simple.rs", include_str!("legal_simple.rs")),
        (
            "pricing_download_simple.rs",
            include_str!("pricing_download_simple.rs"),
        ),
        ("tests.rs", include_str!("tests.rs")),
    ] {
        assert!(
            !src.contains(needle),
            "{name} contains forbidden catch-all wildcard"
        );
    }
}

#[test]
fn site_locale_metadata_routing_and_switcher_sanitization() {
    assert_eq!(ALL_LOCALES.len(), 6);
    assert_eq!(PREFIXED_LOCALES.len(), 5);

    for loc in ALL_LOCALES {
        match loc {
            SiteLocale::En => {
                assert_eq!(loc.code(), "en");
                assert_eq!(loc.endonym(), "English");
                assert_eq!(loc.dir(), "ltr");
                assert!(!loc.is_rtl());
                assert_eq!(loc.path_prefix(), "");
                assert_eq!(loc.route_segment(), None);
                assert_eq!(loc.og_locale(), "en_US");
                assert_eq!(loc.stripe_locale(), "en");
            }
            SiteLocale::Es => {
                assert_eq!(loc.code(), "es");
                assert_eq!(loc.endonym(), "Español");
                assert_eq!(loc.dir(), "ltr");
                assert!(!loc.is_rtl());
                assert_eq!(loc.path_prefix(), "/es");
                assert_eq!(loc.route_segment(), Some("es"));
                assert_eq!(loc.og_locale(), "es_419");
                assert_eq!(loc.stripe_locale(), "es-419");
            }
            SiteLocale::Ar => {
                assert_eq!(loc.code(), "ar");
                assert_eq!(loc.endonym(), "العربية");
                assert_eq!(loc.dir(), "rtl");
                assert!(loc.is_rtl());
                assert_eq!(loc.path_prefix(), "/ar");
                assert_eq!(loc.route_segment(), Some("ar"));
                assert_eq!(loc.og_locale(), "ar");
                assert_eq!(loc.stripe_locale(), "auto");
            }
            SiteLocale::Zh => {
                assert_eq!(loc.code(), "zh");
                assert_eq!(loc.endonym(), "中文");
                assert_eq!(loc.dir(), "ltr");
                assert!(!loc.is_rtl());
                assert_eq!(loc.path_prefix(), "/zh");
                assert_eq!(loc.route_segment(), Some("zh"));
                assert_eq!(loc.og_locale(), "zh_CN");
                assert_eq!(loc.stripe_locale(), "zh");
            }
            SiteLocale::Ru => {
                assert_eq!(loc.code(), "ru");
                assert_eq!(loc.endonym(), "Русский");
                assert_eq!(loc.dir(), "ltr");
                assert!(!loc.is_rtl());
                assert_eq!(loc.path_prefix(), "/ru");
                assert_eq!(loc.route_segment(), Some("ru"));
                assert_eq!(loc.og_locale(), "ru_RU");
                assert_eq!(loc.stripe_locale(), "ru");
            }
            SiteLocale::Hi => {
                assert_eq!(loc.code(), "hi");
                assert_eq!(loc.endonym(), "हिन्दी");
                assert_eq!(loc.dir(), "ltr");
                assert!(!loc.is_rtl());
                assert_eq!(loc.path_prefix(), "/hi");
                assert_eq!(loc.route_segment(), Some("hi"));
                assert_eq!(loc.og_locale(), "hi_IN");
                assert_eq!(loc.stripe_locale(), "auto");
            }
        }
        assert_eq!(SiteLocale::from_code(loc.code()), Some(loc));
    }

    assert_eq!(SiteLocale::from_code("es-419"), Some(SiteLocale::Es));
    assert_eq!(SiteLocale::from_code("zh-Hans"), Some(SiteLocale::Zh));
    assert_eq!(SiteLocale::from_code("hi-IN"), Some(SiteLocale::Hi));
    assert_eq!(SiteLocale::from_code("fr"), None);

    // `localize_path` & `strip_locale_prefix`
    assert_eq!(SiteLocale::En.localize_path("/"), "/");
    assert_eq!(SiteLocale::En.localize_path("/es/pricing"), "/pricing");
    assert_eq!(SiteLocale::Es.localize_path("/"), "/es");
    assert_eq!(
        SiteLocale::Ar.localize_path("/pricing#topup"),
        "/ar/pricing#topup"
    );
    assert_eq!(
        SiteLocale::Zh.localize_path("/es/docs#coords"),
        "/zh/docs#coords"
    );

    assert_eq!(strip_locale_prefix("/es"), ("/", Some(SiteLocale::Es)));
    assert_eq!(strip_locale_prefix("/ar/"), ("/", Some(SiteLocale::Ar)));
    assert_eq!(
        strip_locale_prefix("/hi/welcome"),
        ("/welcome", Some(SiteLocale::Hi))
    );
    // Lookalike prefixes must NOT be stripped.
    assert_eq!(strip_locale_prefix("/escape"), ("/escape", None));
    assert_eq!(strip_locale_prefix("/arduino"), ("/arduino", None));
    assert_eq!(strip_locale_prefix("/zhuang"), ("/zhuang", None));
    assert_eq!(strip_locale_prefix("/rust"), ("/rust", None));
    assert_eq!(strip_locale_prefix("/hindi"), ("/hindi", None));

    // `resolve_locale_from_path_and_query`: prefix beats `?lang=`
    assert_eq!(
        resolve_locale_from_path_and_query("/ar/pricing", Some("lang=es")),
        SiteLocale::Ar
    );
    assert_eq!(
        resolve_locale_from_path_and_query("/pricing", Some("lang=es-419")),
        SiteLocale::Es
    );
    assert_eq!(
        resolve_locale_from_path_and_query("/pricing", Some("lang=unknown")),
        SiteLocale::En
    );

    // `build_safe_switcher_href`: preserves valid `session_id` and sanitized `ak`/`qty`, drops XSS/arbitrary params
    assert_eq!(
        SiteLocale::Ar.build_safe_switcher_href(
            "/welcome",
            Some("session_id=cs_live_safe_12345&evil=<script>")
        ),
        "/ar/welcome?session_id=cs_live_safe_12345"
    );
    assert_eq!(
        SiteLocale::Zh.build_safe_switcher_href(
            "/ar/welcome",
            Some("session_id=javascript:alert(1)&foo=bar")
        ),
        "/zh/welcome"
    );
    assert_eq!(
        SiteLocale::Es.build_safe_switcher_href(
            "/pricing",
            Some("ak=AKIATEST234567234567&qty=4&checkout_error=waiver&xss=<svg>")
        ),
        "/es/pricing?ak=AKIATEST234567234567&qty=4"
    );
    assert_eq!(
        SiteLocale::Ru.build_safe_switcher_href("/es/pricing", Some("qty=999&ak=!!!")),
        "/ru/pricing"
    );

    let escaped = format_backtick_html_escaped("Use `S3N\\x03` & <tag>");
    assert_eq!(
        escaped,
        "Use <code dir=\"ltr\">S3N\\x03</code> &amp; &lt;tag&gt;"
    );
}

#[test]
fn all_six_locales_have_complete_non_empty_balanced_catalogs() {
    for loc in ALL_LOCALES {
        let ch = chrome::chrome_copy(loc);
        for (f, v) in [
            ("skip_to_main", ch.skip_to_main),
            ("brand_home_aria", ch.brand_home_aria),
            ("nav_main_aria", ch.nav_main_aria),
            ("nav_menu_toggle_aria", ch.nav_menu_toggle_aria),
            ("nav_menu_jump_to_links", ch.nav_menu_jump_to_links),
            ("nav_footer_aria", ch.nav_footer_aria),
            ("nav_on_this_page_aria", ch.nav_on_this_page_aria),
            ("nav_pricing", ch.nav_pricing),
            ("nav_download", ch.nav_download),
            ("nav_developers", ch.nav_developers),
            ("nav_mission", ch.nav_mission),
            ("nav_faq", ch.nav_faq),
            ("nav_github", ch.nav_github),
            ("nav_github_aria", ch.nav_github_aria),
            ("nav_terms", ch.nav_terms),
            ("nav_privacy", ch.nav_privacy),
            ("nav_law_enforcement", ch.nav_law_enforcement),
            ("lang_switcher_aria", ch.lang_switcher_aria),
            ("lang_menu_label", ch.lang_menu_label),
            ("inline_simple_switch_label", ch.inline_simple_switch_label),
            ("footer_storage_clause", ch.footer_storage_clause),
            ("not_found_meta_title", ch.not_found_meta_title),
            ("not_found_meta_desc", ch.not_found_meta_desc),
            ("not_found_eyebrow", ch.not_found_eyebrow),
            ("not_found_h1", ch.not_found_h1),
            ("not_found_lead", ch.not_found_lead),
            ("back_to_home", ch.back_to_home),
            ("view_pricing", ch.view_pricing),
            ("rate_limit_title", ch.rate_limit_title),
            ("rate_limit_h1", ch.rate_limit_h1),
        ] {
            check_catalog_str("chrome", loc, f, v);
        }
        check_catalog_str(
            "chrome",
            loc,
            "format_rate_limit_body",
            &chrome::format_rate_limit_body(loc, 5),
        );
        check_catalog_str(
            "chrome",
            loc,
            "format_route_announced",
            &chrome::format_route_announced(loc, "Pricing — s3nomi"),
        );

        let h = home::home_copy(loc);
        for (f, v) in [
            ("meta_title", h.meta_title),
            ("meta_description", h.meta_description),
            ("hero_eyebrow", h.hero_eyebrow),
            ("hero_h1_before_em", h.hero_h1_before_em),
            ("hero_h1_em", h.hero_h1_em),
            ("hero_h1_after_em", h.hero_h1_after_em),
            ("hero_lead_before_topups", h.hero_lead_before_topups),
            ("hero_lead_topups_link_label", h.hero_lead_topups_link_label),
            ("hero_lead_after_topups", h.hero_lead_after_topups),
            ("cta_how_it_works", h.cta_how_it_works),
            ("plan_summary_sr_h2", h.plan_summary_sr_h2),
            ("price_per_year", h.price_per_year),
            ("plan_fine_print", h.plan_fine_print),
            ("plan_other_plans_before", h.plan_other_plans_before),
            ("plan_other_plans_link_label", h.plan_other_plans_link_label),
            ("plan_other_plans_after", h.plan_other_plans_after),
            ("features_h2", h.features_h2),
            ("how_h2", h.how_h2),
            ("how_s3_h3", h.how_s3_h3),
            ("how_s3_body", h.how_s3_body),
            ("how_s3_pre_aria", h.how_s3_pre_aria),
            ("how_s3_fine_before_link", h.how_s3_fine_before_link),
            ("how_s3_docs_link_label", h.how_s3_docs_link_label),
            ("how_s3_fine_after_link", h.how_s3_fine_after_link),
            ("how_app_h3", h.how_app_h3),
            ("how_app_body", h.how_app_body),
            ("how_app_fine", h.how_app_fine),
            ("cta_download_app", h.cta_download_app),
            ("cta_launch_web_vault", h.cta_launch_web_vault),
            ("mission_h2", h.mission_h2),
            ("mission_body", h.mission_body),
            ("cta_read_mission", h.cta_read_mission),
        ] {
            check_catalog_str("home", loc, f, v);
        }
        for (i, t) in h.plan_ticks.iter().enumerate() {
            check_catalog_str("home", loc, &format!("plan_ticks[{i}]"), t);
        }
        for (i, (title, body)) in h.feature_cards.iter().enumerate() {
            check_catalog_str("home", loc, &format!("feature_cards[{i}].0"), title);
            check_catalog_str("home", loc, &format!("feature_cards[{i}].1"), body);
        }
        check_catalog_str(
            "home_helpers",
            loc,
            "format_price_sr_annual",
            &home::format_price_sr_annual(loc, 100),
        );

        let p = pricing::pricing_copy(loc);
        for (f, v) in [
            ("meta_title", p.meta_title),
            ("meta_description", p.meta_description),
            ("h1", p.h1),
            ("eea_note_strong", p.eea_note_strong),
            ("eea_note_body", p.eea_note_body),
            ("checkout_failed_msg", p.checkout_failed_msg),
            ("annual_h2", p.annual_h2),
            ("per_year", p.per_year),
            ("annual_app_link_label", p.annual_app_link_label),
            ("annual_app_after_link", p.annual_app_after_link),
            ("annual_fine_print", p.annual_fine_print),
            ("waiver_required_alert", p.waiver_required_alert),
            ("provisional_fine_print", p.provisional_fine_print),
            ("waiver_checkbox_label", p.waiver_checkbox_label),
            ("waiver_required_hint", p.waiver_required_hint),
            ("idle_submit_label", p.idle_submit_label),
            ("submitting_label", p.submitting_label),
            ("ticket_h2", p.ticket_h2),
            ("ticket_h1", p.ticket_h1),
            ("topup_h2", p.topup_h2),
            ("manage_h2", p.manage_h2),
            ("billing_h3", p.billing_h3),
            ("status_h3", p.status_h3),
            ("rotate_h3", p.rotate_h3),
            ("rotated_h1", p.rotated_h1),
            ("guard_page_title", p.guard_page_title),
            ("guard_waiver_h1", p.guard_waiver_h1),
            ("secret_show_btn", p.secret_show_btn),
            ("secret_hide_btn", p.secret_hide_btn),
            ("secret_show_aria", p.secret_show_aria),
            ("secret_hide_aria", p.secret_hide_aria),
            ("rotate_download_kit_btn", p.rotate_download_kit_btn),
            ("rotated_kit_h3", p.rotated_kit_h3),
            ("rotated_kit_body", p.rotated_kit_body),
            ("rotated_download_kit_btn", p.rotated_download_kit_btn),
            ("rotated_copy_token_btn", p.rotated_copy_token_btn),
            ("rotated_copy_token_aria", p.rotated_copy_token_aria),
            ("rotated_show_qr_btn", p.rotated_show_qr_btn),
            ("rotated_hide_qr_btn", p.rotated_hide_qr_btn),
            ("rotated_qr_title", p.rotated_qr_title),
            ("rotated_qr_caption", p.rotated_qr_caption),
            ("rotated_kit_dl_ok", p.rotated_kit_dl_ok),
            ("rotated_kit_dl_blocked", p.rotated_kit_dl_blocked),
            ("rotated_kit_pre_aria", p.rotated_kit_pre_aria),
            ("rotated_unchanged_note", p.rotated_unchanged_note),
            ("beta_paused_banner_strong", p.beta_paused_banner_strong),
            ("beta_paused_banner_body", p.beta_paused_banner_body),
            ("beta_paused_submit_label", p.beta_paused_submit_label),
            ("beta_invite_label", p.beta_invite_label),
            ("beta_invite_placeholder", p.beta_invite_placeholder),
            ("beta_invite_hint", p.beta_invite_hint),
            (
                "beta_invite_request_before_email",
                p.beta_invite_request_before_email,
            ),
            (
                "beta_invite_request_after_email",
                p.beta_invite_request_after_email,
            ),
            (
                "checkout_error_invalid_invite",
                p.checkout_error_invalid_invite,
            ),
            ("checkout_error_paused", p.checkout_error_paused),
            ("guard_paused_checkout_h1", p.guard_paused_checkout_h1),
            ("guard_invalid_invite_h1", p.guard_invalid_invite_h1),
        ] {
            check_catalog_str("pricing", loc, f, v);
        }
        let am = pricing::alpha_invite_modal_copy(loc);
        for (f, v) in [
            ("dialog_title", am.dialog_title),
            ("dialog_lead", am.dialog_lead),
            (
                "disclaimer_temp_storage_strong",
                am.disclaimer_temp_storage_strong,
            ),
            (
                "disclaimer_temp_storage_body",
                am.disclaimer_temp_storage_body,
            ),
            (
                "disclaimer_no_charge_strong",
                am.disclaimer_no_charge_strong,
            ),
            ("disclaimer_no_charge_body", am.disclaimer_no_charge_body),
            (
                "disclaimer_full_claim_strong",
                am.disclaimer_full_claim_strong,
            ),
            ("disclaimer_full_claim_body", am.disclaimer_full_claim_body),
            ("invite_label", am.invite_label),
            ("invite_placeholder", am.invite_placeholder),
            ("invite_hint", am.invite_hint),
            (
                "request_invite_before_email",
                am.request_invite_before_email,
            ),
            ("request_invite_after_email", am.request_invite_after_email),
            ("err_invite_empty", am.err_invite_empty),
            ("err_skip_forbidden", am.err_skip_forbidden),
            ("continue_stripe_btn", am.continue_stripe_btn),
            ("continue_stripe_busy_btn", am.continue_stripe_busy_btn),
            ("skip_stripe_btn", am.skip_stripe_btn),
            ("skip_stripe_busy_btn", am.skip_stripe_busy_btn),
            ("cancel_btn", am.cancel_btn),
            ("sandbox_card_hint_strong", am.sandbox_card_hint_strong),
            ("sandbox_card_hint_body", am.sandbox_card_hint_body),
            ("noscript_disclaimer", am.noscript_disclaimer),
        ] {
            check_catalog_str("alpha_invite_modal", loc, f, v);
        }
        for (i, t) in p.annual_ticks_before_app.iter().enumerate() {
            check_catalog_str("pricing", loc, &format!("annual_ticks_before_app[{i}]"), t);
        }
        for (i, t) in p.annual_ticks_after_app.iter().enumerate() {
            check_catalog_str("pricing", loc, &format!("annual_ticks_after_app[{i}]"), t);
        }
        for (i, t) in p.topup_ticks.iter().enumerate() {
            check_catalog_str("pricing", loc, &format!("topup_ticks[{i}]"), t);
        }
        for helper_val in [
            pricing::format_annual_submit_label(loc, 100, "8.4", 100),
            pricing::format_checkout_fine_before_terms(loc, 10, 10),
            pricing::format_checkout_error_unavailable(loc, "ref123"),
            pricing::format_topup_h2(loc, 10, 10),
            pricing::format_topup_per_pack(loc, 10, 10),
            pricing::format_topup_qty_label(loc, 10),
            pricing::format_topup_pack_option(loc, 2, 20, 20),
            pricing::format_topup_submit_label(loc, 10, 10),
            pricing::format_topup_fine(loc, 10),
            pricing::format_topup_invalid_qty(loc, 10, 100, 10),
            pricing::format_topup_secret_mismatch(loc, Some("AKIATEST234567234567")),
            pricing::account_status_state_label(loc, true, None).to_string(),
            pricing::account_status_state_label(loc, false, Some("LapsedNaturalExpiry"))
                .to_string(),
            pricing::format_meter_readout_localized(loc, "50.0 GiB", "100.0 GiB", "annual"),
            pricing::format_meter_fallback_localized(loc, "64.0 MiB", "rescue"),
            pricing::format_notices_heading(loc, 1, 2),
            pricing::format_status_rate_limited_secs(loc, 12),
            pricing::format_rotate_rate_limited_secs(loc, 12),
            pricing::format_rotated_alert(loc, "AKIAOLD"),
            pricing::format_rotated_app_note(loc, "cus_123", "AKIANEW"),
            pricing::format_guard_rate_checkout_msg(loc, 5),
            pricing::format_guard_rate_ticket_msg(loc, 5),
            pricing::format_guard_rate_topup_pre_msg(loc, 5),
            pricing::format_guard_rate_topup_target_msg(loc, 5),
            pricing::format_guard_rate_topup_global_msg(loc, 5),
            pricing::format_guard_rate_billing_pre_msg(loc, 5),
            pricing::format_guard_rate_billing_target_msg(loc, 5),
            pricing::format_guard_rate_rotate_pre_msg(loc, 5),
            pricing::format_guard_rate_rotate_no_revoke_msg(loc, 5),
            pricing::format_guard_rate_status_target_msg(loc, 5),
            pricing::format_claim_ticket_txt(loc, "cs_test", "https://s3nomi.net/welcome"),
            pricing::format_annual_price_sr(loc, 100),
            pricing::format_topup_price_sr(loc, 10, 10, 10),
            pricing::format_topup_live_summary(loc, 2, 20, 20),
        ] {
            check_catalog_str("pricing_helpers", loc, "helper", &helper_val);
        }

        let w = welcome::welcome_copy(loc);
        for (f, v) in [
            ("meta_title", w.meta_title),
            ("meta_description", w.meta_description),
            ("suspense_h1", w.suspense_h1),
            ("missing_h1", w.missing_h1),
            ("missing_lead", w.missing_lead),
            ("pending_h1", w.pending_h1),
            ("verifying_h1", w.verifying_h1),
            ("awaiting_h1", w.awaiting_h1),
            ("eea_h1", w.eea_h1),
            ("prepaid_cap_h1", w.prepaid_cap_h1),
            ("failed_h1", w.failed_h1),
            ("not_found_h1", w.not_found_h1),
            ("topup_confirmed_h1", w.topup_confirmed_h1),
            ("renewal_h1", w.renewal_h1),
            ("preclaim_h1", w.preclaim_h1),
            ("active_h1", w.active_h1),
            ("revealed_h1", w.revealed_h1),
            ("revealed_alert", w.revealed_alert),
            ("app_quickstart_h2", w.app_quickstart_h2),
            ("claim_err_page_title", w.claim_err_page_title),
            (
                "claim_err_already_claimed_h1",
                w.claim_err_already_claimed_h1,
            ),
            ("claim_err_expired_h1", w.claim_err_expired_h1),
            ("download_kit_btn", w.download_kit_btn),
            ("preclaim_zerojs_kit_note", w.preclaim_zerojs_kit_note),
            ("kit_h2", w.kit_h2),
            ("kit_mode_legend", w.kit_mode_legend),
            ("kit_mode_claim_label", w.kit_mode_claim_label),
            ("kit_mode_claim_hint", w.kit_mode_claim_hint),
            ("kit_mode_conn_label", w.kit_mode_conn_label),
            ("kit_mode_conn_hint", w.kit_mode_conn_hint),
            ("kit_pm_legend", w.kit_pm_legend),
            ("kit_pm_siv_label", w.kit_pm_siv_label),
            ("kit_pm_cleartext_label", w.kit_pm_cleartext_label),
            ("kit_conn_no_vk_warning", w.kit_conn_no_vk_warning),
            ("kit_download_recovery_btn", w.kit_download_recovery_btn),
            ("kit_download_conn_btn", w.kit_download_conn_btn),
            ("kit_copy_token_btn", w.kit_copy_token_btn),
            ("kit_copy_token_aria", w.kit_copy_token_aria),
            ("kit_show_qr_btn", w.kit_show_qr_btn),
            ("kit_hide_qr_btn", w.kit_hide_qr_btn),
            ("kit_qr_title", w.kit_qr_title),
            ("kit_qr_caption", w.kit_qr_caption),
            ("kit_show_bip39_btn", w.kit_show_bip39_btn),
            ("kit_hide_bip39_btn", w.kit_hide_bip39_btn),
            ("kit_copy_bip39_btn", w.kit_copy_bip39_btn),
            ("kit_copy_bip39_aria", w.kit_copy_bip39_aria),
            ("kit_bip39_heading", w.kit_bip39_heading),
            ("kit_dl_ok_msg", w.kit_dl_ok_msg),
            ("kit_dl_blocked_msg", w.kit_dl_blocked_msg),
            ("kit_safety_net_callout", w.kit_safety_net_callout),
            ("kit_zerojs_conn_h2", w.kit_zerojs_conn_h2),
            ("kit_zerojs_conn_pre_aria", w.kit_zerojs_conn_pre_aria),
            ("kit_either_or_note", w.kit_either_or_note),
            ("kit_section_a_h3", w.kit_section_a_h3),
            ("kit_section_b_h3", w.kit_section_b_h3),
            ("kit_recovery_disk_warning", w.kit_recovery_disk_warning),
            ("kit_recovery_dl_ok_msg", w.kit_recovery_dl_ok_msg),
            ("kit_recovery_dl_blocked_msg", w.kit_recovery_dl_blocked_msg),
            ("pair_h3", w.pair_h3),
            ("pair_lead", w.pair_lead),
            ("pair_code_label", w.pair_code_label),
            ("pair_code_hint", w.pair_code_hint),
            ("pair_sr_readout_prefix", w.pair_sr_readout_prefix),
            ("pair_submit_btn", w.pair_submit_btn),
            ("pair_submitting_btn", w.pair_submitting_btn),
            ("pair_status_lookup", w.pair_status_lookup),
            ("pair_status_sealing", w.pair_status_sealing),
            ("pair_status_done", w.pair_status_done),
            ("pair_err_invalid_code", w.pair_err_invalid_code),
            ("pair_err_sas_mismatch", w.pair_err_sas_mismatch),
            ("pair_err_slot_unavailable", w.pair_err_slot_unavailable),
            ("pair_err_network", w.pair_err_network),
            ("pair_err_csrf", w.pair_err_csrf),
            ("pair_err_kit_unavailable", w.pair_err_kit_unavailable),
        ] {
            check_catalog_str("welcome", loc, f, v);
        }
        for helper_val in [
            welcome::format_gib_localized(loc, 107_374_182_400),
            welcome::format_poll_elapsed(loc, 12),
            welcome::format_poll_progress(loc, 12, 3, 12),
            welcome::format_poll_progress(loc, 0, 1, 12),
            welcome::format_rate_limited_lead(loc, 10),
            welcome::format_topup_added_lead(loc, 20),
            welcome::format_secretless_topup_h1(loc, 20),
            welcome::format_secretless_topup_lead(loc, 20),
            welcome::format_added_topup_value(loc, 20),
            welcome::format_claim_err_rate_limited(loc, 15),
            welcome::format_claim_err_zerojs_rate_limited(loc, 15),
            welcome::format_app_quickstart_salt_warning(loc, "cus_Test123"),
            welcome::format_app_quickstart_grover_note(loc, "https://app.s3nomi.net"),
            welcome::format_welcome_poll_milestone(loc, welcome::WelcomePollMilestone::Entry)
                .to_string(),
            welcome::format_welcome_poll_milestone(loc, welcome::WelcomePollMilestone::Elapsed15s)
                .to_string(),
            welcome::format_welcome_poll_milestone(loc, welcome::WelcomePollMilestone::Elapsed30s)
                .to_string(),
            welcome::format_welcome_poll_milestone(
                loc,
                welcome::WelcomePollMilestone::ReadyToReveal,
            )
            .to_string(),
            welcome::format_welcome_poll_milestone(
                loc,
                welcome::WelcomePollMilestone::AwaitingPayment,
            )
            .to_string(),
            welcome::format_welcome_poll_milestone(loc, welcome::WelcomePollMilestone::Paused60s)
                .to_string(),
            welcome::format_kit_bip39_meta_reminder(loc, "cus_Test123", "sn-bucket-123"),
            welcome::format_pair_rate_limited(loc, 12),
        ] {
            check_catalog_str("welcome_helpers", loc, "helper", &helper_val);
        }

        let dl = download::download_copy(loc);
        for (f, v) in [
            ("copy_default", dl.copy_default),
            ("h2", dl.h2),
            ("meta_title", dl.meta_title),
            ("meta_description", dl.meta_description),
            ("h1_before_em", dl.h1_before_em),
            ("h1_em", dl.h1_em),
            ("h1_after_em", dl.h1_after_em),
            ("lead", dl.lead),
            ("cta_verify_pq", dl.cta_verify_pq),
            ("cta_setup", dl.cta_setup),
            ("cta_github", dl.cta_github),
            ("dt_github", dl.dt_github),
            ("linux_h3", dl.linux_h3),
            ("linux_desc", dl.linux_desc),
            ("linux_btn", dl.linux_btn),
            ("macos_h3", dl.macos_h3),
            ("windows_h3", dl.windows_h3),
            ("windows_desc", dl.windows_desc),
            ("windows_btn", dl.windows_btn),
            ("web_h3", dl.web_h3),
            ("android_h3", dl.android_h3),
            ("android_desc", dl.android_desc),
            ("ios_h3", dl.ios_h3),
            ("ios_desc", dl.ios_desc),
            ("verify_h2", dl.verify_h2),
            ("setup_h2", dl.setup_h2),
            ("backup_rule_alert", dl.backup_rule_alert),
            ("connect_note", dl.connect_note),
            ("onboarding_postures_note", dl.onboarding_postures_note),
            ("p2p_guardian_note", dl.p2p_guardian_note),
            ("third_party_tools_note", dl.third_party_tools_note),
            ("family_safety_callout", dl.family_safety_callout),
        ] {
            check_catalog_str("download", loc, f, v);
        }
        for (i, s) in dl.setup_steps.iter().enumerate() {
            check_catalog_str("download", loc, &format!("setup_steps[{i}]"), s);
        }
        for helper_val in [
            download::format_eyebrow(loc, "1.0.0"),
            download::format_platforms_h2(loc, "1.0.0"),
            download::format_web_vault_trust_notice(loc, "https://app.s3nomi.net"),
        ] {
            check_catalog_str("download_helpers", loc, "helper", &helper_val);
        }

        let d = docs::docs_copy(loc);
        for (f, v) in [
            ("meta_title", d.meta_title),
            ("meta_description", d.meta_description),
            ("eyebrow", d.eyebrow),
            ("h1", d.h1),
            ("lead", d.lead),
            ("why_h2", d.why_h2),
            ("why_body", d.why_body),
            ("coords_h2", d.coords_h2),
            ("coord_datamap_desc", d.coord_datamap_desc),
            ("coord_batch_offset_desc", d.coord_batch_offset_desc),
            ("coord_file_length_desc", d.coord_file_length_desc),
            ("coord_standalone_desc", d.coord_standalone_desc),
            ("sources_h2", d.sources_h2),
            ("s1_body", d.s1_body),
            ("s2_body", d.s2_body),
            ("s3_intro", d.s3_intro),
            ("s3_pagination_body", d.s3_pagination_body),
            (
                "s3_egress_and_64mib_rescue_body",
                d.s3_egress_and_64mib_rescue_body,
            ),
            ("read_h2", d.read_h2),
            ("notices_h2", d.notices_h2),
            ("code_notices_aria", d.code_notices_aria),
            ("notes_h2", d.notes_h2),
            ("security_h2", d.security_h2),
            ("security_datamap_body", d.security_datamap_body),
            ("security_faq_link_label", d.security_faq_link_label),
        ] {
            check_catalog_str("docs", loc, f, v);
        }
        for (i, s) in d.read_steps.iter().enumerate() {
            check_catalog_str("docs", loc, &format!("read_steps[{i}]"), s);
        }
        for (i, (k, v)) in d.gotchas.iter().enumerate() {
            check_catalog_str("docs", loc, &format!("gotchas[{i}].0"), k);
            check_catalog_str("docs", loc, &format!("gotchas[{i}].1"), v);
        }

        let m = mission::mission_copy(loc);
        for (f, v) in [
            ("meta_title", m.meta_title),
            ("meta_description", m.meta_description),
            ("eyebrow", m.eyebrow),
            ("h1", m.h1),
            ("lead", m.lead),
            ("toc_aria_label", m.toc_aria_label),
            ("toc_today", m.toc_today),
            ("toc_audit", m.toc_audit),
            ("toc_proved", m.toc_proved),
            ("toc_remaining", m.toc_remaining),
            ("toc_funding", m.toc_funding),
            ("s1_h2", m.s1_h2),
            ("s1_gateway_bullet", m.s1_gateway_bullet),
            ("s1_pq_and_boundaries_bullet", m.s1_pq_and_boundaries_bullet),
            ("s2_h2", m.s2_h2),
            ("s2_audit_body", m.s2_audit_body),
            ("s2_honesty_note", m.s2_honesty_note),
            ("s3_h2", m.s3_h2),
            ("s3_intro", m.s3_intro),
            ("s4_h2", m.s4_h2),
            ("s4_intro", m.s4_intro),
            ("s5_h2", m.s5_h2),
            ("s5_funding_h2", m.s5_funding_h2),
        ] {
            check_catalog_str("mission", loc, f, v);
        }
        for (i, l) in m.s2_layers.iter().enumerate() {
            check_catalog_str("mission", loc, &format!("s2_layers[{i}]"), l);
        }
        for (i, s) in m.s3_completed_items.iter().enumerate() {
            check_catalog_str("mission", loc, &format!("s3_completed_items[{i}]"), s);
        }
        for (i, s) in m.s4_open_items.iter().enumerate() {
            check_catalog_str("mission", loc, &format!("s4_open_items[{i}]"), s);
        }
        check_catalog_str(
            "mission_helpers",
            loc,
            "format_mission_web_vault_clause",
            &mission::format_mission_web_vault_clause(loc, "https://app.s3nomi.net"),
        );

        let f = faq::faq_copy(loc);
        for (fld, v) in [
            ("meta_title", f.meta_title),
            ("meta_description", f.meta_description),
            ("h1", f.h1),
            ("q1_autonomi_q", f.q1_autonomi_q),
            ("q1_autonomi_a", f.q1_autonomi_a),
            ("q3_plaintext_q", f.q3_plaintext_q),
            ("q3_plaintext_a", f.q3_plaintext_a),
            ("q4_recover_p2_guardian_s3g", f.q4_recover_p2_guardian_s3g),
            (
                "q7_quotas_p2_binary_gib_and_cycle_math",
                f.q7_quotas_p2_binary_gib_and_cycle_math,
            ),
            ("q12_pq_q", f.q12_pq_q),
            ("q12_pq_protected_p1", f.q12_pq_protected_p1),
            ("q12_pq_grover_p2", f.q12_pq_grover_p2),
            ("q12_pq_boundaries_p3", f.q12_pq_boundaries_p3),
            ("q14_breach_immutable_q", f.q14_breach_immutable_q),
            ("q14_breach_immutable_a", f.q14_breach_immutable_a),
        ] {
            check_catalog_str("faq", loc, fld, v);
        }
        check_catalog_str(
            "faq_helpers",
            loc,
            "format_faq_web_vault_paragraph",
            &faq::format_faq_web_vault_paragraph(loc, "https://app.s3nomi.net"),
        );

        let lp = legal::legal_precedence_notice(loc);
        check_catalog_str("legal_precedence", loc, "strong_prefix", lp.strong_prefix);
        check_catalog_str("legal_precedence", loc, "before_link", lp.before_link);
        check_catalog_str(
            "legal_precedence",
            loc,
            "english_link_label",
            lp.english_link_label,
        );
        check_catalog_str("legal_precedence", loc, "after_link", lp.after_link);

        let t = legal::terms_copy(loc);
        check_catalog_str("terms", loc, "meta_title", t.meta_title);
        check_catalog_str("terms", loc, "h1", t.h1);
        check_catalog_str("terms", loc, "s1_p", t.s1_p);
        check_catalog_str("terms", loc, "c2_1", t.c2_1);
        check_catalog_str("terms", loc, "c5_3", t.c5_3);
        check_catalog_str("terms", loc, "c9_3_warning", t.c9_3_warning);
        for (i, (id, lbl)) in t.toc_items.iter().enumerate() {
            check_catalog_str("terms", loc, &format!("toc[{i}].0"), id);
            check_catalog_str("terms", loc, &format!("toc[{i}].1"), lbl);
        }
        check_catalog_str(
            "terms_helpers",
            loc,
            "format_terms_web_vault_clause",
            &legal::format_terms_web_vault_clause(loc, "https://app.s3nomi.net"),
        );
        check_catalog_str(
            "terms_helpers",
            loc,
            "format_terms_topup_price",
            &legal::format_terms_topup_price(loc, 10),
        );

        let pr = legal::privacy_copy(loc);
        check_catalog_str("privacy", loc, "meta_title", pr.meta_title);
        check_catalog_str("privacy", loc, "h1", pr.h1);
        check_catalog_str("privacy", loc, "s3_p", pr.s3_p);
        check_catalog_str("privacy", loc, "s4_alert_body", pr.s4_alert_body);
        for (i, (k, v)) in pr.s1_bullets.iter().enumerate() {
            check_catalog_str("privacy", loc, &format!("s1_bullets[{i}].0"), k);
            check_catalog_str("privacy", loc, &format!("s1_bullets[{i}].1"), v);
        }
        for (i, (k, v)) in pr.s2_bullets.iter().enumerate() {
            check_catalog_str("privacy", loc, &format!("s2_bullets[{i}].0"), k);
            check_catalog_str("privacy", loc, &format!("s2_bullets[{i}].1"), v);
        }
        check_catalog_str(
            "privacy_helpers",
            loc,
            "format_privacy_web_vault_bullet",
            &legal::format_privacy_web_vault_bullet(loc, "https://app.s3nomi.net"),
        );

        let le = legal::law_enforcement_copy(loc);
        check_catalog_str("law_enforcement", loc, "meta_title", le.meta_title);
        check_catalog_str("law_enforcement", loc, "h1", le.h1);
        check_catalog_str("law_enforcement", loc, "s2_p", le.s2_p);
        check_catalog_str("law_enforcement", loc, "s7_p", le.s7_p);
        check_catalog_str("law_enforcement", loc, "s8_p", le.s8_p);
        for (i, (a, b, c)) in le.sca_rows.iter().enumerate() {
            check_catalog_str("law_enforcement", loc, &format!("sca_rows[{i}].0"), a);
            check_catalog_str("law_enforcement", loc, &format!("sca_rows[{i}].1"), b);
            check_catalog_str("law_enforcement", loc, &format!("sca_rows[{i}].2"), c);
        }
    }
}

fn scan_rust_string_literals(src: &str) -> Vec<(usize, String)> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br#"..."#
        let raw_start = if b == b'r' {
            Some(i + 1)
        } else if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let prev_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_ident {
                let mut hashes = 0usize;
                while j < n && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    let start_line = line;
                    j += 1;
                    let content_start = j;
                    while j < n {
                        if bytes[j] == b'\n' {
                            line += 1;
                        }
                        if bytes[j] == b'"' {
                            let mut k = 0usize;
                            while k < hashes && j + 1 + k < n && bytes[j + 1 + k] == b'#' {
                                k += 1;
                            }
                            if k == hashes {
                                out.push((start_line, src[content_start..j].to_string()));
                                i = j + 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if j < n {
                        continue;
                    }
                }
            }
        }
        // Char literal `'x'`, `'\''`, `'\"'`, etc. (avoid `'static` lifetimes)
        if b == b'\'' {
            if i + 2 < n && bytes[i + 1] == b'\\' {
                i += 3;
                while i < n && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < n && bytes[i] == b'\'' {
                    i += 1;
                }
                continue;
            }
            if i + 2 < n && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        // Normal string literal
        if b == b'"' {
            let start_line = line;
            let content_start = i + 1;
            let mut j = content_start;
            while j < n {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if bytes[j] == b'\\' {
                    if j + 1 < n && bytes[j + 1] == b'\n' {
                        line += 1;
                    }
                    j = (j + 2).min(n);
                    continue;
                }
                if bytes[j] == b'"' {
                    out.push((start_line, src[content_start..j].to_string()));
                    i = j + 1;
                    break;
                }
                j += 1;
            }
            if j >= n {
                i = n;
            }
            continue;
        }
        i += 1;
    }
    out
}

#[test]
fn exhaustive_all_i18n_catalog_string_literals_non_empty_and_balanced() {
    for (module, src) in [
        ("chrome.rs", include_str!("chrome.rs")),
        ("home.rs", include_str!("home.rs")),
        ("pricing.rs", include_str!("pricing.rs")),
        ("download.rs", include_str!("download.rs")),
        ("docs.rs", include_str!("docs.rs")),
        ("docs_faq_simple.rs", include_str!("docs_faq_simple.rs")),
        ("mission.rs", include_str!("mission.rs")),
        (
            "home_mission_simple.rs",
            include_str!("home_mission_simple.rs"),
        ),
        ("faq.rs", include_str!("faq.rs")),
        ("welcome.rs", include_str!("welcome.rs")),
        ("legal.rs", include_str!("legal.rs")),
        ("legal_simple.rs", include_str!("legal_simple.rs")),
        (
            "pricing_download_simple.rs",
            include_str!("pricing_download_simple.rs"),
        ),
    ] {
        let literals = scan_rust_string_literals(src);
        assert!(
            !literals.is_empty(),
            "{module} should contain catalog string literals"
        );
        for (line, lit) in literals {
            assert!(
                !lit.is_empty() && !lit.trim().is_empty(),
                "{module}:{line} string literal must not be empty or whitespace-only: {lit:?}"
            );
            assert_eq!(
                lit.matches('`').count() % 2,
                0,
                "{module}:{line} string literal has unbalanced backticks: {lit:?}"
            );
        }
    }
}

#[test]
fn download_and_home_terminology_harmonized_with_s3nomi_app() {
    assert_eq!(
        download::download_copy(SiteLocale::Es).dt_tenant,
        "ID de Inquilino (`Tenant ID`)"
    );
    assert_eq!(
        download::download_copy(SiteLocale::Ar).dt_tenant,
        "معرّف المستأجر (`Tenant ID`)"
    );
    assert_eq!(
        download::download_copy(SiteLocale::Zh).dt_tenant,
        "租户 ID（`Tenant ID`）"
    );
    assert_eq!(
        download::download_copy(SiteLocale::Ru).dt_tenant,
        "ID тенанта (`Tenant ID`)"
    );
    assert_eq!(
        download::download_copy(SiteLocale::Hi).dt_tenant,
        "टेनेंट आईडी (`Tenant ID`)"
    );

    let zh_home = home::home_copy(SiteLocale::Zh);
    assert!(zh_home.plan_ticks.iter().any(|t| t.contains("家庭守护者")));
    assert!(!zh_home.plan_ticks.iter().any(|t| t.contains("家庭守护人")));
    assert!(
        zh_home
            .feature_cards
            .iter()
            .all(|(_, b)| !b.contains("家庭守护人"))
    );
    assert!(!zh_home.how_app_fine.contains("家庭守护人"));
    assert!(zh_home.how_app_fine.contains("家庭守护者"));

    for (module, src) in [
        ("chrome.rs", include_str!("chrome.rs")),
        ("home.rs", include_str!("home.rs")),
        ("pricing.rs", include_str!("pricing.rs")),
        ("download.rs", include_str!("download.rs")),
        ("docs.rs", include_str!("docs.rs")),
        ("docs_faq_simple.rs", include_str!("docs_faq_simple.rs")),
        ("mission.rs", include_str!("mission.rs")),
        (
            "home_mission_simple.rs",
            include_str!("home_mission_simple.rs"),
        ),
        ("faq.rs", include_str!("faq.rs")),
        ("welcome.rs", include_str!("welcome.rs")),
        ("legal.rs", include_str!("legal.rs")),
        ("legal_simple.rs", include_str!("legal_simple.rs")),
        (
            "pricing_download_simple.rs",
            include_str!("pricing_download_simple.rs"),
        ),
    ] {
        assert!(
            !src.contains("守护人"),
            "{module} must use 守护者 / 家庭守护者 instead of 守护人"
        );
        assert!(
            !src.contains("保管库"),
            "{module} must use 保险库 instead of 保管库"
        );
        assert!(
            !src.to_lowercase().contains("frase de paso"),
            "{module} must use Frase de Contraseña instead of frase de paso"
        );
        assert!(
            !src.contains("حراس العائلة"),
            "{module} must use وصيّ العائلة instead of حراس العائلة"
        );
    }
}

#[test]
fn main_css_uses_logical_properties_and_rtl_bidi_protection() {
    let css = include_str!("../../style/main.css");
    for forbidden in [
        "padding-left",
        "padding-right",
        "margin-left",
        "margin-right",
        "text-align: left",
        "text-align: right",
        "left:",
        "right:",
    ] {
        assert!(
            !css.contains(forbidden),
            "style/main.css must use CSS logical properties instead of `{forbidden}`"
        );
    }
    for required in [
        "inset-inline-start:",
        "inset-inline-end:",
        "padding-inline-start:",
        "margin-inline-start:",
        "text-align: start",
        "direction: ltr;",
        "unicode-bidi: isolate;",
        ":lang(ar)",
        "line-height: 1.32;",
    ] {
        assert!(
            css.contains(required),
            "style/main.css missing expected RTL/logical/script rule `{required}`"
        );
    }
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_six_locale_meta_switcher_aria_and_legal_precedence_callout() {
    use crate::app::render_ssr_for_test;
    use crate::legal::LegalConfig;

    let legal = LegalConfig::default();
    let origin = "https://s3nomi.net";

    // 1. Home page across all 6 locales: `<html lang dir>`, `<meta name="s3nomi-locale">`,
    //    `canonical`, `og:locale`, 7 `hreflang` links, `<LanguageSwitcher />` `lang`/`dir`/`hreflang`,
    //    and zero `aria-current="page"` pollution on switcher links.
    for loc in ALL_LOCALES {
        let path = loc.localize_path("/");
        let (status, html) = render_ssr_for_test(&path, legal.clone(), origin).await;
        assert_eq!(status, axum::http::StatusCode::OK, "path={path}");
        assert!(
            html.contains(&format!(
                "<html lang=\"{}\" dir=\"{}\">",
                loc.code(),
                loc.dir()
            )),
            "missing <html lang=\"{}\" dir=\"{}\"> on {path}",
            loc.code(),
            loc.dir()
        );
        assert!(
            html.contains(&format!(
                "name=\"s3nomi-locale\" content=\"{}\"",
                loc.code()
            )),
            "missing s3nomi-locale meta on {path}"
        );
        let expected_canonical = format!("{origin}{path}");
        assert!(
            html.split("<link ")
                .skip(1)
                .filter_map(|s| s.split('>').next())
                .any(|attrs| attrs.contains("rel=\"canonical\"")
                    && attrs.contains(&format!("href=\"{expected_canonical}\""))),
            "missing canonical {expected_canonical} on {path}"
        );
        assert!(
            html.contains(&format!(
                "property=\"og:locale\" content=\"{}\"",
                loc.og_locale()
            )),
            "missing og:locale on {path}"
        );
        for alt in ALL_LOCALES {
            let alt_href = format!("{origin}{}", alt.localize_path("/"));
            assert!(
                html.split("<link ")
                    .skip(1)
                    .filter_map(|s| s.split('>').next())
                    .any(|attrs| attrs.contains("rel=\"alternate\"")
                        && attrs.contains(&format!("hreflang=\"{}\"", alt.code()))
                        && attrs.contains(&format!("href=\"{alt_href}\""))),
                "missing hreflang={} on {path}",
                alt.code()
            );
            assert!(
                html.contains(&format!(
                    "lang=\"{}\" dir=\"{}\" hreflang=\"{}\" data-s3nomi-lang-switch=\"1\"",
                    alt.code(),
                    alt.dir(),
                    alt.code()
                )),
                "missing LanguageSwitcher WCAG 3.1.2 attrs for {} on {path}",
                alt.code()
            );
        }
        assert!(
            html.split("<link ")
                .skip(1)
                .filter_map(|s| s.split('>').next())
                .any(|attrs| attrs.contains("rel=\"alternate\"")
                    && attrs.contains("hreflang=\"x-default\"")
                    && attrs.contains(&format!("href=\"{origin}/\""))),
            "missing hreflang=x-default on {path}"
        );
        // Header + footer switchers each mark the active locale with `aria-current="true"` (`2` total),
        // and never inject `aria-current="page"` (which stays `1` on the `.brand` home link).
        assert_eq!(
            html.matches("aria-current=\"true\"").count(),
            2,
            "expected exactly 2 aria-current=\"true\" switcher items on {path}"
        );
        assert_eq!(
            html.matches("aria-current=\"page\"").count(),
            1,
            "home route {path} must have exactly 1 aria-current=\"page\" (.brand) and no switcher pollution"
        );
    }

    // 2. `/pricing` across locales keeps `2` `aria-current="page"` (header + footer nav) alongside `2` `aria-current="true"`
    let (ar_pr_status, ar_pr_html) =
        render_ssr_for_test("/ar/pricing", legal.clone(), origin).await;
    assert_eq!(ar_pr_status, axum::http::StatusCode::OK);
    assert!(ar_pr_html.contains("<html lang=\"ar\" dir=\"rtl\">"));
    assert_eq!(ar_pr_html.matches("aria-current=\"page\"").count(), 2);
    assert_eq!(ar_pr_html.matches("aria-current=\"true\"").count(), 2);

    // 3. Legal Precedence Callout is present on all 5 non-English locales for `/terms`, `/privacy`,
    //    and `/law-enforcement`, and absent on English!
    for base_legal in ["/terms", "/privacy", "/law-enforcement"] {
        let (en_st, en_html) = render_ssr_for_test(base_legal, legal.clone(), origin).await;
        assert_eq!(en_st, axum::http::StatusCode::OK);
        assert!(
            !en_html.contains("legal-precedence-note"),
            "English {base_legal} must NOT render LegalPrecedenceCallout"
        );
        for loc in PREFIXED_LOCALES {
            let loc_path = loc.localize_path(base_legal);
            let (st, html) = render_ssr_for_test(&loc_path, legal.clone(), origin).await;
            assert_eq!(st, axum::http::StatusCode::OK, "path={loc_path}");
            assert!(
                html.contains("class=\"legal-precedence-note eligibility-note\""),
                "non-English {loc_path} missing LegalPrecedenceCallout"
            );
            assert!(
                html.contains(&format!(
                    "href=\"{base_legal}\" lang=\"en\" dir=\"ltr\" hreflang=\"en\""
                )),
                "non-English {loc_path} LegalPrecedenceCallout missing English link to {base_legal}"
            );
        }
    }

    // 4. Q10 on `/faq?view=advanced` and `/es/faq?view=advanced` renders Paragraph 1 before Paragraph 2 without duplicating
    //    the unclaimed-Welcome-tab instruction.
    for (faq_path, p1_marker, p2_marker) in [
        (
            "/faq?view=advanced",
            "Rotate S3 Access Credentials",
            "reopen your saved",
        ),
        (
            "/es/faq?view=advanced",
            "Rotar credenciales de acceso S3",
            "vuelva a abrir su URL guardada del Ticket de Reclamo",
        ),
    ] {
        let (faq_st, faq_html) = render_ssr_for_test(faq_path, legal.clone(), origin).await;
        assert_eq!(faq_st, axum::http::StatusCode::OK, "path={faq_path}");
        // Strip `<script type="application/ld+json">...</script>` so duplicate checks inspect the visible DOM.
        let mut faq_visible = String::with_capacity(faq_html.len());
        let mut scan = faq_html.as_str();
        while let Some(idx) = scan.find("<script type=\"application/ld+json\"") {
            faq_visible.push_str(&scan[..idx]);
            match scan[idx..].find("</script>") {
                Some(end) => scan = &scan[idx + end + "</script>".len()..],
                None => {
                    scan = "";
                    break;
                }
            }
        }
        faq_visible.push_str(scan);
        let p1_pos = faq_visible
            .find(p1_marker)
            .unwrap_or_else(|| panic!("{faq_path} missing Q10 Paragraph 1 marker {p1_marker:?}"));
        let p2_pos = faq_visible
            .find(p2_marker)
            .unwrap_or_else(|| panic!("{faq_path} missing Q10 Paragraph 2 marker {p2_marker:?}"));
        assert!(
            p1_pos < p2_pos,
            "{faq_path} Q10 Paragraph 1 ({p1_pos}) must render before Paragraph 2 ({p2_pos})"
        );
        assert_eq!(
            faq_visible.matches(p2_marker).count(),
            1,
            "{faq_path} Q10 must not duplicate unclaimed-Welcome-tab instruction {p2_marker:?}"
        );
    }
}

#[test]
fn all_six_locales_enforce_zero_email_copy_and_retire_em2_email_index_claims() {
    let em2_needle = concat!("em", "2:");
    let em1_needle = concat!("em", "1:");

    for (name, src) in [
        ("mod.rs", include_str!("mod.rs")),
        ("chrome.rs", include_str!("chrome.rs")),
        ("home.rs", include_str!("home.rs")),
        ("pricing.rs", include_str!("pricing.rs")),
        ("welcome.rs", include_str!("welcome.rs")),
        ("download.rs", include_str!("download.rs")),
        ("docs.rs", include_str!("docs.rs")),
        ("docs_faq_simple.rs", include_str!("docs_faq_simple.rs")),
        ("mission.rs", include_str!("mission.rs")),
        (
            "home_mission_simple.rs",
            include_str!("home_mission_simple.rs"),
        ),
        ("faq.rs", include_str!("faq.rs")),
        ("legal.rs", include_str!("legal.rs")),
        ("legal_simple.rs", include_str!("legal_simple.rs")),
        (
            "pricing_download_simple.rs",
            include_str!("pricing_download_simple.rs"),
        ),
        ("tests.rs", include_str!("tests.rs")),
    ] {
        assert!(
            !src.contains(em2_needle),
            "{name} must not contain retired `{em2_needle}` email-index claims"
        );
        assert!(
            !src.contains(em1_needle),
            "{name} must not contain retired `{em1_needle}` email-index claims"
        );
    }

    for loc in ALL_LOCALES {
        let code = loc.code();

        let p = pricing::pricing_copy(loc);
        assert!(
            !p.ticket_lead_standard.trim().is_empty()
                && !p.ticket_lead_standard.contains("@no-email.s3nomi.net"),
            "[{code}] ticket_lead_standard must explain zero-email claim ticket without @no-email.s3nomi.net"
        );
        let ticket_txt = pricing::format_claim_ticket_txt(
            loc,
            "cs_test_12345678",
            "https://s3nomi.net/welcome?session_id=cs_test_12345678",
        );
        assert!(
            !ticket_txt.contains("@no-email.s3nomi.net") && !ticket_txt.contains("anonymous"),
            "[{code}] format_claim_ticket_txt must not mention @no-email.s3nomi.net or anonymous workaround"
        );
        assert!(
            p.annual_ticks_before_app
                .iter()
                .any(|t| t.contains("pr1:") && !t.contains("email: null")),
            "[{code}] pricing annual_ticks_before_app must reference pr1: without stale email: null"
        );
        for (field_name, txt) in [
            (
                "pricing.billing_zero_email_notice",
                p.billing_zero_email_notice,
            ),
            ("pricing.billing_err_inactive", p.billing_err_inactive),
            ("pricing.rotate_zero_email_fine", p.rotate_zero_email_fine),
        ] {
            assert!(
                !txt.trim().is_empty()
                    && !txt.contains("checkout email")
                    && !txt.contains("billing email")
                    && !txt.contains("email-verified"),
                "[{code}] {field_name} must state zero-email policy without promising email-based recovery"
            );
        }

        let h = home::home_copy(loc);
        let m = mission::mission_copy(loc);
        let fq = faq::faq_copy(loc);
        let tm = legal::terms_copy(loc);
        for (field_name, txt) in [
            ("home.mission_body", h.mission_body),
            ("mission.meta_description", m.meta_description),
            ("mission.s1_intro", m.s1_intro),
            ("mission.s5_h2", m.s5_h2),
            (
                "mission.s5_open_source_and_network_body",
                m.s5_open_source_and_network_body,
            ),
            (
                "faq.q11_open_source_before_mission",
                fq.q11_open_source_before_mission,
            ),
            ("terms.s6_p", tm.s6_p),
        ] {
            assert!(
                txt.contains("NDA"),
                "[{code}] {field_name} must disclose NDA auditability for s3nomi server"
            );
        }

        for (field_name, txt) in [
            ("faq.q9_zero_email_keys_note", fq.q9_zero_email_keys_note),
            ("faq.q10_rotate_p2_zero_email", fq.q10_rotate_p2_zero_email),
        ] {
            assert!(
                !txt.trim().is_empty()
                    && !txt.contains("checkout email")
                    && !txt.contains("billing email")
                    && !txt.contains("email-verified"),
                "[{code}] {field_name} must state zero-email policy without promising email-based recovery"
            );
        }

        let priv_copy = legal::privacy_copy(loc);
        assert!(
            priv_copy.meta_description.contains("pr1:")
                && priv_copy.meta_description.contains("Stripe.js")
                && !priv_copy.meta_description.contains(em2_needle)
                && !priv_copy.meta_description.contains(em1_needle),
            "[{code}] privacy meta_description must retain pr1:, Stripe.js, and retire {em2_needle}/{em1_needle}"
        );
        assert!(
            priv_copy.s1_bullets[0].1.contains("Stripe.js")
                && !priv_copy.s1_bullets[0].1.contains("@no-email.s3nomi.net")
                && !priv_copy.s1_bullets[0].1.contains(em2_needle),
            "[{code}] privacy s1_bullets[0] must explain Stripe.js zero-email checkout without @no-email.s3nomi.net"
        );
        assert!(
            priv_copy.s1_bullets[1].1.contains("pr1:")
                && !priv_copy.s1_bullets[1].1.contains(em2_needle),
            "[{code}] privacy s1_bullets[1] must retain pr1: without {em2_needle}"
        );

        let le_copy = legal::law_enforcement_copy(loc);
        assert!(
            le_copy.s2_p.contains("pr1:")
                && le_copy.s2_p.contains("tenant_id")
                && le_copy.s2_p.contains("access_key")
                && le_copy.s2_p.contains("bucket")
                && !le_copy.s2_p.contains(em2_needle)
                && !le_copy.s2_p.contains(em1_needle),
            "[{code}] law_enforcement s2_p must retain pr1: selector and retire {em2_needle}/{em1_needle}"
        );

        let terms_copy = legal::terms_copy(loc);
        assert!(
            !terms_copy.c4_1_after_link.contains("email if provided")
                && !terms_copy.s12_after_link.contains("emailing you"),
            "[{code}] terms must not claim s3nomi emails subscribers"
        );

        let h = home::home_copy(loc);
        assert!(
            h.feature_cards
                .iter()
                .any(|(_, body)| body.contains("pr1:") && !body.contains(em2_needle)),
            "[{code}] home feature_cards must reference pr1: without {em2_needle}"
        );

        let m = mission::mission_copy(loc);
        assert!(
            m.s1_gateway_bullet.contains("pr1:") && !m.s1_gateway_bullet.contains(em2_needle),
            "[{code}] mission s1_gateway_bullet must retain pr1: without {em2_needle}"
        );

        let f = faq::faq_copy(loc);
        assert!(
            f.q5_visibility_before_privacy.contains("pr1:")
                && !f.q5_visibility_before_privacy.contains(em2_needle),
            "[{code}] faq q5 must retain pr1: without {em2_needle}"
        );
    }
}

#[test]
fn all_six_locales_disclose_differentially_private_macro_zone_capacity_planning() {
    let em2_needle = concat!("em2", ":");
    let em1_needle = concat!("em1", ":");
    let required_tokens = [
        "/24",
        "/48",
        "< 100 ns",
        "NA-East",
        "HyperLogLog",
        "ε = 1.0",
        "s3nomi.db",
    ];

    for loc in ALL_LOCALES {
        let code = loc.code();
        let priv_copy = legal::privacy_copy(loc);
        let priv_s2 = priv_copy
            .s2_bullets
            .iter()
            .map(|(head, body)| format!("{head}{body}"))
            .collect::<Vec<_>>()
            .join("\n");

        for token in required_tokens {
            assert!(
                priv_s2.contains(token),
                "[{code}] privacy s2_bullets must disclose `{token}`"
            );
        }
        assert!(
            !priv_s2.contains(em2_needle) && !priv_s2.contains(em1_needle),
            "[{code}] privacy s2_bullets must not contain {em2_needle}/{em1_needle}"
        );

        let le_copy = legal::law_enforcement_copy(loc);
        for token in required_tokens {
            assert!(
                le_copy.s6_p.contains(token),
                "[{code}] law_enforcement s6_p must disclose `{token}`"
            );
        }
        assert!(
            !le_copy.s6_p.contains(em2_needle) && !le_copy.s6_p.contains(em1_needle),
            "[{code}] law_enforcement s6_p must not contain {em2_needle}/{em1_needle}"
        );
    }
}

#[test]
fn all_six_locales_enforce_zero_link_sharing_advertising_and_statutory_dmca_contacts() {
    let required_terms_dmca_tokens = [
        "dmca@s3nomi.net",
        "dmca.copyright.gov",
        "stop@s3nomi.net",
        "/_s3nomi/notices",
    ];
    let forbidden_share_tokens = [
        "s3nomi.link",
        "app.s3nomi.net/s/",
        "/_s3nomi/shares",
        "sealed_issuer_box",
        "seal_box_hybrid_pq",
        "S3S\\x01",
        "open-share",
        "share_cap",
        "s3nomi_oob_wasm",
        "/s/<share_id>",
    ];

    for loc in ALL_LOCALES {
        let code = loc.code();
        let t = legal::terms_copy(loc);
        let terms_all = [
            t.c3_1,
            t.c3_4,
            t.c4_1_before_link,
            t.c4_2_after_link,
            t.c4_5,
            t.c5_2,
            t.s8_responsibility,
            t.c9_1,
            t.c9_2_after_email,
            t.c9_3_body,
            t.c9_4_strong,
            t.c9_4_body,
        ]
        .join("\n");

        for token in required_terms_dmca_tokens {
            assert!(
                terms_all.contains(token),
                "[{code}] terms must disclose statutory DMCA/AUP contact `{token}`"
            );
        }
        assert!(
            terms_all.contains("/pricing#renew-pass") && terms_all.contains("revoke_renewal"),
            "[{code}] terms must disclose pass renewal and revoke_renewal"
        );

        let p = legal::privacy_copy(loc);
        let priv_all = [p.s3_p, p.s4_alert_body].join("\n");

        let le = legal::law_enforcement_copy(loc);
        let le_all = [le.s3_holds_body, le.s8_p].join("\n");

        let d = docs::docs_copy(loc);

        for (page, text) in [
            ("terms", terms_all.as_str()),
            ("privacy", priv_all.as_str()),
            ("law_enforcement", le_all.as_str()),
            ("docs.coord_standalone_desc", d.coord_standalone_desc),
        ] {
            for bad in forbidden_share_tokens {
                assert!(
                    !text.contains(bad),
                    "[{code}] {page} must not advertise or reference link-sharing token `{bad}`"
                );
            }
        }
    }
}

#[test]
fn all_six_locales_cover_beta_checkout_gates_and_path_style_s3_cli_flags() {
    let required_path_style_flags = [
        "aws configure set default.s3.addressing_style path",
        "force_path_style = true",
        "-o s3.bucket-lookup=path",
    ];

    for loc in ALL_LOCALES {
        let code = loc.code();
        let p = pricing::pricing_copy(loc);
        for (field, val) in [
            ("beta_paused_banner_strong", p.beta_paused_banner_strong),
            ("beta_paused_banner_body", p.beta_paused_banner_body),
            ("beta_paused_submit_label", p.beta_paused_submit_label),
            ("beta_invite_label", p.beta_invite_label),
            ("beta_invite_placeholder", p.beta_invite_placeholder),
            ("beta_invite_hint", p.beta_invite_hint),
            (
                "beta_invite_request_before_email",
                p.beta_invite_request_before_email,
            ),
            (
                "beta_invite_request_after_email",
                p.beta_invite_request_after_email,
            ),
            (
                "checkout_error_invalid_invite",
                p.checkout_error_invalid_invite,
            ),
            ("checkout_error_paused", p.checkout_error_paused),
            ("guard_paused_checkout_h1", p.guard_paused_checkout_h1),
            ("guard_invalid_invite_h1", p.guard_invalid_invite_h1),
        ] {
            check_catalog_str("pricing", loc, field, val);
        }

        let d = docs::docs_copy(loc);
        let h = home::home_copy(loc);
        for (surface, val) in [
            ("docs.gotchas[0]", d.gotchas[0].1),
            ("pricing.rotated_unchanged_note", p.rotated_unchanged_note),
            ("home.how_s3_fine_before_link", h.how_s3_fine_before_link),
        ] {
            check_catalog_str("path_style_s3_cli", loc, surface, val);
            for flag in required_path_style_flags {
                assert!(
                    val.contains(flag),
                    "[{code}] {surface} must document explicit path-style flag `{flag}`"
                );
            }
        }
    }
}

#[test]
fn all_six_locales_use_hosted_path_style_s3_urls_without_virtual_hosted_claims() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let h = home::home_copy(loc);
        let f = faq::faq_copy(loc);
        let d = docs::docs_copy(loc);
        let p = pricing::pricing_copy(loc);
        let w = welcome::welcome_copy(loc);

        for (surface, val) in [
            ("home.how_s3_body", h.how_s3_body),
            ("faq.q2_tools_before_link", f.q2_tools_before_link),
            ("docs.gotchas[0].0", d.gotchas[0].0),
            ("docs.gotchas[0].1", d.gotchas[0].1),
            (
                "pricing.annual_ticks_before_app[3]",
                p.annual_ticks_before_app[3],
            ),
        ] {
            assert!(
                !val.contains("https://{bucket}.s3.s3nomi.net"),
                "[{code}] {surface} must not advertise hosted https://{{bucket}}.s3.s3nomi.net"
            );
        }

        for (field, val) in [
            ("renew_err_waiver_required", p.renew_err_waiver_required),
            (
                "renew_err_invalid_credentials",
                p.renew_err_invalid_credentials,
            ),
            ("renew_err_rate_limited", p.renew_err_rate_limited),
            ("renew_err_unavailable", p.renew_err_unavailable),
            ("guard_renew_auth_h1", p.guard_renew_auth_h1),
            ("guard_topup_cap_h1", p.guard_topup_cap_h1),
            ("billing_err_no_customer", p.billing_err_no_customer),
            (
                "billing_err_no_customer_status_link",
                p.billing_err_no_customer_status_link,
            ),
            (
                "billing_err_no_customer_renew_link",
                p.billing_err_no_customer_renew_link,
            ),
            (
                "billing_err_no_customer_topup_link",
                p.billing_err_no_customer_topup_link,
            ),
        ] {
            check_catalog_str("pricing_renew_and_portal", loc, field, val);
        }

        for (field, val) in [
            ("renewal_h1_secretless", w.renewal_h1_secretless),
            ("renewal_lead_secretless", w.renewal_lead_secretless),
            ("renewal_h2_secretless", w.renewal_h2_secretless),
            ("renewal_duration_label", w.renewal_duration_label),
        ] {
            check_catalog_str("welcome_secretless_renewal", loc, field, val);
        }
    }
}

#[test]
fn download_copy_uses_canonical_bundle_id_and_binary_formats_across_all_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let dl = download::download_copy(loc);
        let ch = chrome::chrome_copy(loc);
        assert_eq!(ch.nav_github, "GitHub", "[{code}] nav_github");
        assert!(
            ch.nav_github_aria.contains("s3nomi_app"),
            "[{code}] nav_github_aria must mention s3nomi_app"
        );
        assert!(
            dl.linux_btn.contains(".AppImage"),
            "[{code}] linux_btn must advertise .AppImage"
        );
        assert!(
            dl.linux_desc.contains("AppImage"),
            "[{code}] linux_desc must describe AppImage"
        );
        assert!(
            dl.windows_btn.contains(".exe"),
            "[{code}] windows_btn must advertise .exe"
        );
        assert!(
            dl.windows_desc.contains(".exe"),
            "[{code}] windows_desc must describe portable single-file .exe"
        );
        assert!(
            dl.android_desc.contains("com.s3nomi.app")
                && !dl.android_desc.contains("com.autonomi.s3nomi"),
            "[{code}] android_desc must use com.s3nomi.app"
        );
        assert!(
            dl.ios_desc.contains("com.s3nomi.app") && !dl.ios_desc.contains("com.autonomi.s3nomi"),
            "[{code}] ios_desc must use com.s3nomi.app"
        );
        assert!(
            dl.cta_github.contains("GitHub"),
            "[{code}] cta_github must mention GitHub"
        );
        assert!(
            dl.dt_github.contains("GitHub"),
            "[{code}] dt_github must mention GitHub"
        );
    }
}

#[test]
fn detail_mode_query_parsing_href_preservation_and_inline_switch_urls_are_safe() {
    assert_eq!(resolve_detail_mode_from_query(None), DetailMode::Simple);
    assert_eq!(resolve_detail_mode_from_query(Some("")), DetailMode::Simple);
    assert_eq!(
        resolve_detail_mode_from_query(Some("view=simple")),
        DetailMode::Simple
    );
    assert_eq!(
        resolve_detail_mode_from_query(Some("view=unknown")),
        DetailMode::Simple
    );
    assert_eq!(
        resolve_detail_mode_from_query(Some("view=advanced")),
        DetailMode::Advanced
    );
    assert_eq!(
        resolve_detail_mode_from_query(Some("ak=AKIATEST1234567890&view=ADVANCED")),
        DetailMode::Advanced
    );
    assert_eq!(
        DetailMode::from_code("advanced"),
        Some(DetailMode::Advanced)
    );
    assert_eq!(DetailMode::from_code("SIMPLE"), Some(DetailMode::Simple));
    assert_eq!(DetailMode::from_code("other"), None);

    // Simple mode leaves all internal and external links untouched.
    assert_eq!(
        preserve_view_mode_href("/es/docs#coords", DetailMode::Simple),
        "/es/docs#coords"
    );

    // Advanced mode inserts `view=advanced` strictly before `#fragment`, is idempotent,
    // and never mutates external URLs, `mailto:`, or in-page `#anchor` links.
    assert_eq!(
        preserve_view_mode_href("/es/docs#coords", DetailMode::Advanced),
        "/es/docs?view=advanced#coords"
    );
    assert_eq!(
        preserve_view_mode_href("/pricing?ak=AKIATEST12345678#topup", DetailMode::Advanced),
        "/pricing?ak=AKIATEST12345678&view=advanced#topup"
    );
    assert_eq!(
        preserve_view_mode_href("/pricing?view=advanced#topup", DetailMode::Advanced),
        "/pricing?view=advanced#topup"
    );
    assert_eq!(
        preserve_view_mode_href("#coords", DetailMode::Advanced),
        "#coords"
    );
    assert_eq!(
        preserve_view_mode_href("https://app.s3nomi.net", DetailMode::Advanced),
        "https://app.s3nomi.net"
    );
    assert_eq!(
        preserve_view_mode_href("mailto:info@s3nomi.net", DetailMode::Advanced),
        "mailto:info@s3nomi.net"
    );

    // `build_inline_advanced_href` preserves whitelisted params only and strips attacker/error params.
    assert_eq!(
        build_inline_advanced_href(
            "/ar/pricing",
            Some("ak=akia1234567890abcdef&qty=3&topup_error=invalid_key&evil=1"),
            Some("plans"),
        ),
        "/ar/pricing?ak=AKIA1234567890ABCDEF&qty=3&view=advanced#plans"
    );
    assert_eq!(
        build_inline_advanced_href(
            "/zh/welcome",
            Some("session_id=cs_live_1234567890abcdef&poll=4"),
            Some("#app-quickstart"),
        ),
        "/zh/welcome?session_id=cs_live_1234567890abcdef&view=advanced#app-quickstart"
    );

    // `build_safe_switcher_href_with_mode` clears stale `view=advanced` when toggled back to Simple
    // and adds `view=advanced` when toggled to Advanced (even when `raw_query` is `None`).
    assert_eq!(
        SiteLocale::Es.build_safe_switcher_href_with_mode(
            "/docs",
            Some("view=advanced"),
            DetailMode::Simple,
        ),
        "/es/docs"
    );
    assert_eq!(
        SiteLocale::Ru.build_safe_switcher_href_with_mode("/welcome", None, DetailMode::Advanced,),
        "/ru/welcome?view=advanced"
    );

    // Open-redirect & cross-origin `<form action>` defense on unmatched 404 / protocol-relative /
    // WHATWG backslash-authority paths (`//evil.com`, `/\evil.com`, `//checkout.stripe.com/...`).
    for hostile_path in [
        "//evil.com/phish",
        "/\\evil.com/phish",
        "//checkout.stripe.com/c/pay/cs_live_attacker",
        "/es//evil.com/phish",
        "/nonexistent-404-scanner-probe",
    ] {
        assert_eq!(
            SiteLocale::En.localize_known_pathname(hostile_path),
            "/",
            "En.localize_known_pathname must clamp {hostile_path:?} to /"
        );
        assert_eq!(
            SiteLocale::Es.localize_known_pathname(hostile_path),
            "/es",
            "Es.localize_known_pathname must clamp {hostile_path:?} to /es"
        );
        assert_eq!(
            SiteLocale::En.build_safe_switcher_href_with_mode(
                hostile_path,
                Some("view=advanced"),
                DetailMode::Advanced,
            ),
            "/",
            "En.build_safe_switcher_href_with_mode must clamp {hostile_path:?} to /"
        );
        assert_eq!(
            SiteLocale::Ar.build_safe_switcher_href_with_mode(
                hostile_path,
                Some("view=advanced"),
                DetailMode::Advanced,
            ),
            "/ar",
            "Ar.build_safe_switcher_href_with_mode must clamp {hostile_path:?} to /ar"
        );
        let expected_clamped =
            resolve_locale_from_path_and_query(hostile_path, None).localize_path("/");
        assert_eq!(
            build_inline_advanced_href(hostile_path, None, None),
            expected_clamped,
            "build_inline_advanced_href must clamp {hostile_path:?} to {expected_clamped}"
        );
    }
    assert_eq!(
        preserve_view_mode_href("//evil.com/phish", DetailMode::Advanced),
        "//evil.com/phish"
    );
    assert_eq!(
        preserve_view_mode_href("/\\evil.com/phish", DetailMode::Advanced),
        "/\\evil.com/phish"
    );
    assert_eq!(
        SiteLocale::En.localize_path("//evil.com/phish"),
        "/evil.com/phish"
    );
    assert_eq!(
        SiteLocale::En.localize_path("/\\evil.com/phish"),
        "/evil.com/phish"
    );
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_six_locale_abridged_default_and_advanced_toggle_parity() {
    let legal = crate::legal::LegalConfig::default();
    let origin = "https://s3nomi.net";

    for loc in ALL_LOCALES {
        let ch = chrome::chrome_copy(loc);

        // 1. Content pages default to Abridged (`s3nomi-view-mode=simple`, `aria-pressed="false"`,
        //    zero `<pre>` blocks on `/`, `/download`, `/docs`, `/mission`, `/faq`) and switch to
        //    Advanced on `?view=advanced` (`s3nomi-view-mode=advanced`, `aria-pressed="true"`).
        for base in ["/", "/download", "/docs", "/mission", "/faq"] {
            let simple_uri = loc.localize_path(base);
            let (st_s, html_s) =
                crate::app::render_ssr_for_test(&simple_uri, legal.clone(), origin).await;
            assert_eq!(st_s, axum::http::StatusCode::OK, "uri={simple_uri}");
            assert!(
                html_s.contains("name=\"s3nomi-view-mode\" content=\"simple\""),
                "missing simple view meta on {simple_uri}"
            );
            assert_eq!(
                html_s.matches("aria-pressed=\"false\"").count(),
                2,
                "header + footer DetailLevelToggle must render aria-pressed=false on {simple_uri}"
            );
            assert!(
                html_s.contains("name=\"view\" value=\"advanced\""),
                "Simple DetailLevelToggle form must carry hidden view=advanced input on {simple_uri}"
            );
            assert!(
                html_s.contains(ch.view_mode_toggle_label),
                "missing localized toggle label on {simple_uri}"
            );
            assert_eq!(
                html_s.matches("<pre").count(),
                0,
                "Abridged {simple_uri} must render zero <pre> code blocks"
            );
            for mislabelled in ["8.4 GB", "100 GB", "10 GB", "50 GB"] {
                assert!(
                    !html_s.contains(mislabelled),
                    "Abridged {simple_uri} must not contain decimal-mislabelled {mislabelled:?}"
                );
            }

            let adv_uri = format!("{simple_uri}?view=advanced");
            let (st_a, html_a) =
                crate::app::render_ssr_for_test(&adv_uri, legal.clone(), origin).await;
            assert_eq!(st_a, axum::http::StatusCode::OK, "uri={adv_uri}");
            assert!(
                html_a.contains("name=\"s3nomi-view-mode\" content=\"advanced\""),
                "missing advanced view meta on {adv_uri}"
            );
            assert_eq!(
                html_a.matches("aria-pressed=\"true\"").count(),
                2,
                "header + footer DetailLevelToggle must render aria-pressed=true on {adv_uri}"
            );
            assert!(
                !html_a.contains("name=\"view\" value=\"advanced\""),
                "Advanced DetailLevelToggle form must omit view=advanced input so submit returns to Simple on {adv_uri}"
            );
            assert!(
                !html_a.contains("data-s3nomi-view-switch=\"1\""),
                "Advanced {adv_uri} must not render InlineAdvancedSwitch prompts"
            );
            if base == "/" {
                let hs = home_mission_simple::home_simple_copy(loc);
                let h = home::home_copy(loc);
                let pricing_simple_href = format!("href=\"{}\"", loc.localize_path("/pricing"));
                let pricing_adv_href =
                    format!("href=\"{}?view=advanced\"", loc.localize_path("/pricing"));
                assert!(
                    html_s.contains("class=\"fine other-plans-note\"")
                        && html_s.contains(&pricing_simple_href)
                        && html_s.contains(&hs.plan_other_plans_link_label.replace('&', "&amp;")),
                    "Simple {simple_uri} must mention other plans with localized /pricing link"
                );
                assert!(
                    html_a.contains("class=\"fine other-plans-note\"")
                        && html_a.contains(&pricing_adv_href)
                        && html_a.contains(&h.plan_other_plans_link_label.replace('&', "&amp;")),
                    "Advanced {adv_uri} must mention other plans with localized /pricing?view=advanced link"
                );
            }
        }

        // 2. Legal pages (`/terms`, `/privacy`, `/law-enforcement`) prepend `<LegalPlainSummaryCard />`
        //    above the full binding legal document in Abridged mode and omit the summary card in Advanced mode.
        for (base_legal, summary) in [
            ("/terms", legal_simple::terms_plain_summary(loc)),
            ("/privacy", legal_simple::privacy_plain_summary(loc)),
            (
                "/law-enforcement",
                legal_simple::law_enforcement_plain_summary(loc),
            ),
        ] {
            let simple_uri = loc.localize_path(base_legal);
            let (st_s, html_s) =
                crate::app::render_ssr_for_test(&simple_uri, legal.clone(), origin).await;
            assert_eq!(st_s, axum::http::StatusCode::OK, "uri={simple_uri}");
            assert!(
                html_s.contains("class=\"panel legal-summary-panel\"")
                    && html_s.contains(summary.heading)
                    && html_s.contains("class=\"toc\""),
                "Abridged {simple_uri} must render LegalPlainSummaryCard above full legal TOC/clauses"
            );

            let adv_uri = format!("{simple_uri}?view=advanced");
            let (st_a, html_a) =
                crate::app::render_ssr_for_test(&adv_uri, legal.clone(), origin).await;
            assert_eq!(st_a, axum::http::StatusCode::OK, "uri={adv_uri}");
            assert!(
                !html_a.contains("legal-summary-panel") && html_a.contains("class=\"toc\""),
                "Advanced {adv_uri} must omit LegalPlainSummaryCard while keeping full binding legal text"
            );
            if loc != SiteLocale::En {
                assert!(
                    html_a.contains(&format!(
                        "href=\"{base_legal}?view=advanced\" lang=\"en\" dir=\"ltr\" hreflang=\"en\""
                    )),
                    "Advanced non-English {adv_uri} LegalPrecedenceCallout must preserve ?view=advanced"
                );
            }
        }
    }

    // 3. Unmatched 404 paths starting with `//` or `%5C` (`/\`) must render `404 Not Found` with
    //    header/footer `<DetailLevelToggle />` (`action="/"`) and `<LanguageSwitcher />` (`href="/"`)
    //    clamped strictly to internal root paths—never reflecting protocol-relative external hosts.
    for hostile_uri in [
        "//evil.com/phish",
        "//checkout.stripe.com/c/pay/cs_live_attacker",
        "/%5Cevil.com/phish",
    ] {
        let (st_404, html_404) =
            crate::app::render_ssr_for_test(hostile_uri, legal.clone(), origin).await;
        assert_eq!(
            st_404,
            axum::http::StatusCode::NOT_FOUND,
            "uri={hostile_uri}"
        );
        assert!(
            !html_404.contains("evil.com") && !html_404.contains("cs_live_attacker"),
            "404 SSR HTML for {hostile_uri} must never reflect attacker host/path into switcher href or form action"
        );
        assert!(
            html_404.contains("action=\"/\" class=\"view-mode-form\"")
                || html_404.contains("class=\"view-mode-form\" action=\"/\""),
            "404 DetailLevelToggle form must clamp action to / on {hostile_uri}"
        );
    }
}

#[test]
fn all_six_locales_seo_keywords_and_feature_lists_cover_three_pillars() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let kw = seo_keywords_for_locale(loc);
        check_catalog_str("mod", loc, "seo_keywords_for_locale", kw);
        assert!(
            !kw.contains("守护人")
                && !kw.contains("保管库")
                && !kw.to_lowercase().contains("frase de paso")
                && !kw.contains("حراس العائلة"),
            "[{code}] seo_keywords_for_locale violates localized terminology rules"
        );
        for required_kw in [
            "ML-KEM-768",
            "ML-DSA-65",
            "WORM",
            "HNDL",
            "Autonomi",
            "rclone",
            "restic",
        ] {
            assert!(
                kw.contains(required_kw),
                "[{code}] seo_keywords_for_locale missing `{required_kw}`"
            );
        }

        let feats = seo_feature_list_for_locale(loc);
        assert_eq!(
            feats.len(),
            4,
            "[{code}] expected 4 Schema.org featureList entries"
        );
        for (idx, feat) in feats.iter().enumerate() {
            check_catalog_str(
                "mod",
                loc,
                &format!("seo_feature_list_for_locale[{idx}]"),
                feat,
            );
            assert!(
                !feat.contains("守护人")
                    && !feat.contains("保管库")
                    && !feat.to_lowercase().contains("frase de paso")
                    && !feat.contains("حراس العائلة"),
                "[{code}] seo_feature_list_for_locale[{idx}] violates localized terminology rules"
            );
        }
        let feats_joined = feats.join(" ");
        for required_feat in [
            "ML-KEM-768",
            "ML-DSA-65",
            "HNDL",
            "WORM",
            "403 AccessDenied",
            ".s3nomi-manifest.v3",
            "Autonomi",
        ] {
            assert!(
                feats_joined.contains(required_feat),
                "[{code}] seo_feature_list_for_locale missing `{required_feat}`"
            );
        }

        let fs = docs_faq_simple::faq_simple_copy(loc);
        assert_eq!(
            fs.items.len(),
            14,
            "[{code}] faq_simple_copy must contain 14 entries"
        );
        assert_eq!(
            fs.items[13].anchor_id,
            Some("immutable-breach-survival"),
            "[{code}] 14th simple FAQ item must carry #immutable-breach-survival anchor"
        );
        check_catalog_str(
            "docs_faq_simple",
            loc,
            "items[13].question",
            fs.items[13].question,
        );
        check_catalog_str(
            "docs_faq_simple",
            loc,
            "items[13].answer",
            fs.items[13].answer,
        );

        let hs = home_mission_simple::home_simple_copy(loc);
        let h = home::home_copy(loc);
        for (surface, text) in [
            ("home_simple.meta_description", hs.meta_description),
            ("home.meta_description", h.meta_description),
            (
                "pricing_simple.meta_description",
                pricing_download_simple::pricing_simple_copy(loc).meta_description,
            ),
            (
                "pricing.meta_description",
                pricing::pricing_copy(loc).meta_description,
            ),
            (
                "docs_simple.meta_description",
                docs_faq_simple::docs_simple_copy(loc).meta_description,
            ),
            (
                "docs.meta_description",
                docs::docs_copy(loc).meta_description,
            ),
            (
                "faq_simple.meta_description",
                docs_faq_simple::faq_simple_copy(loc).meta_description,
            ),
            ("faq.meta_description", faq::faq_copy(loc).meta_description),
            (
                "download_simple.meta_description",
                pricing_download_simple::download_simple_copy(loc).meta_description,
            ),
        ] {
            assert!(
                !text.contains('`'),
                "[{code}] {surface} is emitted inside HTML meta attribute and must not contain raw backticks"
            );
        }
        for gib_surface in [hs.meta_description, h.meta_description] {
            assert!(
                gib_surface.contains("8.4 GiB") && gib_surface.contains("100 GiB"),
                "[{code}] home meta_description must preserve binary 8.4 GiB and 100 GiB quota clarity"
            );
        }
    }
}

#[test]
fn invitation_request_email_copy_is_non_empty_balanced_and_zero_email_safe_across_all_locales() {
    let forbidden_phrases = [
        "checkout email",
        "billing email",
        "email-verified",
        "@no-email.s3nomi.net",
    ];
    for loc in ALL_LOCALES {
        let code = loc.code();
        let p = pricing::pricing_copy(loc);
        let am = pricing::alpha_invite_modal_copy(loc);
        for (surface, field, val) in [
            (
                "pricing",
                "beta_invite_request_before_email",
                p.beta_invite_request_before_email,
            ),
            (
                "pricing",
                "beta_invite_request_after_email",
                p.beta_invite_request_after_email,
            ),
            (
                "alpha_invite_modal",
                "request_invite_before_email",
                am.request_invite_before_email,
            ),
            (
                "alpha_invite_modal",
                "request_invite_after_email",
                am.request_invite_after_email,
            ),
        ] {
            check_catalog_str(surface, loc, field, val);
            assert_eq!(
                val.matches('(').count(),
                val.matches(')').count(),
                "[{code}] {surface}.{field} has unbalanced parentheses: {val:?}"
            );
            assert_eq!(
                val.matches('[').count(),
                val.matches(']').count(),
                "[{code}] {surface}.{field} has unbalanced brackets: {val:?}"
            );
            assert_eq!(
                val.matches('"').count() % 2,
                0,
                "[{code}] {surface}.{field} has unbalanced quotes: {val:?}"
            );
            let lower = val.to_ascii_lowercase();
            for phrase in forbidden_phrases {
                assert!(
                    !lower.contains(phrase),
                    "[{code}] {surface}.{field} must not contain forbidden phrase {phrase:?}: {val:?}"
                );
            }
        }
    }
}

#[test]
fn home_hero_lead_topups_fields_are_non_empty_balanced_and_preserve_autonomi() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let hs = home_mission_simple::home_simple_copy(loc);
        let h = home::home_copy(loc);
        for (surface, before, label, after) in [
            (
                "home_simple",
                hs.hero_lead_before_topups,
                hs.hero_lead_topups_link_label,
                hs.hero_lead_after_topups,
            ),
            (
                "home",
                h.hero_lead_before_topups,
                h.hero_lead_topups_link_label,
                h.hero_lead_after_topups,
            ),
        ] {
            for (field, val) in [
                ("hero_lead_before_topups", before),
                ("hero_lead_topups_link_label", label),
                ("hero_lead_after_topups", after),
            ] {
                check_catalog_str(surface, loc, field, val);
                assert_eq!(
                    val.matches('(').count(),
                    val.matches(')').count(),
                    "[{code}] {surface}.{field} has unbalanced ASCII parentheses: {val:?}"
                );
                assert_eq!(
                    val.matches('（').count(),
                    val.matches('）').count(),
                    "[{code}] {surface}.{field} has unbalanced fullwidth parentheses: {val:?}"
                );
                assert_eq!(
                    val.matches('[').count(),
                    val.matches(']').count(),
                    "[{code}] {surface}.{field} has unbalanced brackets: {val:?}"
                );
                assert_eq!(
                    val.matches('"').count() % 2,
                    0,
                    "[{code}] {surface}.{field} has unbalanced quotes: {val:?}"
                );
            }
            assert_eq!(
                label,
                label.trim(),
                "[{code}] {surface}.hero_lead_topups_link_label must not have leading/trailing whitespace: {label:?}"
            );
            assert!(
                before.contains("Autonomi") || after.contains("Autonomi"),
                "[{code}] {surface} hero lead must retain standalone Autonomi token for auto-linking"
            );
        }
    }
}

#[test]
fn inline_simple_switch_href_strips_view_advanced_preserves_whitelisted_params_and_clamps_hostile_paths()
 {
    assert_eq!(
        crate::app::build_inline_simple_href(
            "/ar/pricing",
            Some("ak=akia1234567890abcdef&qty=3&view=advanced&topup_error=invalid_key&evil=1"),
            Some("manage-account"),
        ),
        "/ar/pricing?ak=AKIA1234567890ABCDEF&qty=3#manage-account"
    );
    assert_eq!(
        crate::app::build_inline_simple_href(
            "/zh/welcome",
            Some("session_id=cs_live_1234567890abcdef&view=advanced&poll=4"),
            Some("#app-quickstart"),
        ),
        "/zh/welcome?session_id=cs_live_1234567890abcdef#app-quickstart"
    );
    assert_eq!(
        crate::app::build_inline_simple_href("/es/docs", Some("view=advanced"), Some("coords")),
        "/es/docs#coords"
    );
    assert_eq!(
        crate::app::build_inline_simple_href("/terms", Some("view=advanced"), None),
        "/terms"
    );
    for hostile_path in [
        "//evil.com/phish",
        "/\\evil.com/phish",
        "//checkout.stripe.com/c/pay/cs_live_attacker",
        "/es//evil.com/phish",
    ] {
        let expected = resolve_locale_from_path_and_query(hostile_path, None).localize_path("/");
        assert_eq!(
            crate::app::build_inline_simple_href(hostile_path, Some("view=advanced"), None),
            expected,
            "build_inline_simple_href must clamp {hostile_path:?} to {expected}"
        );
    }
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn inline_simple_switch_mirrors_advanced_views_across_all_locales_and_omits_from_simple_views()
 {
    let legal = crate::legal::LegalConfig::default();
    let origin = "https://s3nomi.net";
    let expected_labels = [
        (SiteLocale::En, "← Less detail"),
        (SiteLocale::Es, "← Menos detalles"),
        (SiteLocale::Ar, "→ تفاصيل أقل"),
        (SiteLocale::Zh, "← 较少细节"),
        (SiteLocale::Ru, "← Меньше подробностей"),
        (SiteLocale::Hi, "← कम विवरण"),
    ];
    let routes_with_anchors: &[(&str, &[&str])] = &[
        ("/", &["#features-title", "#how", "#mission-teaser"]),
        (
            "/pricing",
            &["#account-status", "#manage-account", "#rotate-keys"],
        ),
        ("/download", &["#verify", "#setup"]),
        (
            "/docs",
            &["#coords", "#sources", "#read", "#notes", "#security"],
        ),
        (
            "/mission",
            &["#today", "#audit", "#proved", "#remaining", "#funding"],
        ),
        ("/faq", &["#rotate-keys", "#immutable-breach-survival"]),
        ("/terms", &[]),
        ("/privacy", &[]),
        ("/law-enforcement", &[]),
    ];

    for (loc, expected_label) in expected_labels {
        let ch = chrome::chrome_copy(loc);
        assert_eq!(
            ch.inline_simple_switch_label,
            expected_label,
            "[{}] inline_simple_switch_label mismatch",
            loc.code()
        );
        for (base, anchors) in routes_with_anchors {
            let simple_uri = loc.localize_path(base);
            let (st_s, html_s) =
                crate::app::render_ssr_for_test(&simple_uri, legal.clone(), origin).await;
            assert_eq!(st_s, axum::http::StatusCode::OK, "uri={simple_uri}");
            assert!(
                html_s.contains("data-s3nomi-view-switch=\"1\""),
                "Simple {simple_uri} must render InlineAdvancedSwitch"
            );
            assert!(
                !html_s.contains("data-s3nomi-simple-switch=\"1\"")
                    && !html_s.contains("simple-prompt-row"),
                "Simple {simple_uri} must not render InlineSimpleSwitch"
            );

            let adv_uri = format!("{simple_uri}?view=advanced");
            let (st_a, html_a) =
                crate::app::render_ssr_for_test(&adv_uri, legal.clone(), origin).await;
            assert_eq!(st_a, axum::http::StatusCode::OK, "uri={adv_uri}");
            assert!(
                !html_a.contains("data-s3nomi-view-switch=\"1\""),
                "Advanced {adv_uri} must not render InlineAdvancedSwitch"
            );
            assert!(
                html_a.contains("data-s3nomi-simple-switch=\"1\"")
                    && html_a.contains("simple-prompt-row")
                    && html_a.contains(ch.inline_simple_switch_label),
                "Advanced {adv_uri} must render InlineSimpleSwitch with localized label {expected_label:?}"
            );
            let mut simple_switch_hrefs = Vec::new();
            for chunk in html_a.split("<a ").skip(1) {
                let tag = chunk.split('>').next().unwrap_or("");
                if tag.contains("data-s3nomi-simple-switch=\"1\"") {
                    let href_val = tag
                        .split("href=\"")
                        .nth(1)
                        .and_then(|s| s.split('"').next())
                        .unwrap_or("");
                    assert!(
                        !href_val.is_empty() && !href_val.contains("view=advanced"),
                        "InlineSimpleSwitch on {adv_uri} must have clean Simple href without view=advanced, got {href_val:?}"
                    );
                    assert!(
                        href_val == simple_uri || href_val.starts_with(&format!("{simple_uri}#")),
                        "InlineSimpleSwitch on {adv_uri} must target {simple_uri} or a fragment on it, got {href_val:?}"
                    );
                    simple_switch_hrefs.push(href_val.to_owned());
                }
            }
            assert!(
                !simple_switch_hrefs.is_empty(),
                "Advanced {adv_uri} must contain at least one InlineSimpleSwitch <a> tag"
            );
            for anchor in *anchors {
                let expected_href = format!("{simple_uri}{anchor}");
                assert!(
                    simple_switch_hrefs.contains(&expected_href),
                    "Advanced {adv_uri} must render InlineSimpleSwitch targeting {expected_href}, found {simple_switch_hrefs:?}"
                );
            }
        }
    }
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn welcome_app_quickstart_renders_inline_simple_and_advanced_switches_across_locales() {
    let legal = crate::legal::LegalConfig::default();
    let origin = "https://s3nomi.net";
    let sid = "cs_live_1234567890abcdef";

    for loc in ALL_LOCALES {
        let code = loc.code();
        let ch = chrome::chrome_copy(loc);
        let ws = pricing_download_simple::welcome_simple_copy(loc);

        let simple_owner = Owner::new_root(None);
        let simple_html = simple_owner.with(|| {
            let hydrated = RwSignal::new(false);
            provide_context(loc);
            provide_context(DetailMode::Simple);
            view! {
                <crate::download::WelcomeAppQuickstart
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_quickstart_test".to_string()
                    bucket="sn-quickstart-test".to_string()
                    access_key="AKIAQUICKSTART000001".to_string()
                    secret_claimable=true
                    hydrated=hydrated
                />
            }
            .to_html()
        });
        assert!(
            !simple_html.contains("data-s3nomi-simple-switch=\"1\"")
                && !simple_html.contains("simple-prompt-row"),
            "[{code}] Simple WelcomeAppQuickstart must omit InlineSimpleSwitch"
        );
        let simple_switch_tag = simple_html
            .split("<a ")
            .skip(1)
            .filter_map(|s| s.split('>').next())
            .find(|attrs| attrs.contains("data-s3nomi-view-switch=\"1\""))
            .unwrap_or_else(|| {
                panic!("[{code}] Simple WelcomeAppQuickstart must render InlineAdvancedSwitch")
            });
        assert!(
            simple_switch_tag.contains("view=advanced#app-quickstart")
                && simple_html.contains(ws.adv_prompt_quickstart),
            "[{code}] Simple WelcomeAppQuickstart InlineAdvancedSwitch must target #app-quickstart with localized label (tag={simple_switch_tag})"
        );

        let adv_owner = Owner::new_root(None);
        let adv_html = adv_owner.with(|| {
            let hydrated = RwSignal::new(false);
            provide_context(loc);
            provide_context(DetailMode::Advanced);
            view! {
                <crate::download::WelcomeAppQuickstart
                    endpoint_url="https://s3.s3nomi.net".to_string()
                    tenant_id="cus_quickstart_test".to_string()
                    bucket="sn-quickstart-test".to_string()
                    access_key="AKIAQUICKSTART000001".to_string()
                    secret_claimable=true
                    hydrated=hydrated
                />
            }
            .to_html()
        });
        assert!(
            !adv_html.contains("data-s3nomi-view-switch=\"1\""),
            "[{code}] Advanced WelcomeAppQuickstart must omit InlineAdvancedSwitch"
        );
        let adv_switch_tag = adv_html
            .split("<a ")
            .skip(1)
            .filter_map(|s| s.split('>').next())
            .find(|attrs| attrs.contains("data-s3nomi-simple-switch=\"1\""))
            .unwrap_or_else(|| {
                panic!("[{code}] Advanced WelcomeAppQuickstart must render InlineSimpleSwitch")
            });
        assert!(
            adv_switch_tag.contains("#app-quickstart")
                && !adv_switch_tag.contains("view=advanced")
                && adv_html.contains(ch.inline_simple_switch_label),
            "[{code}] Advanced WelcomeAppQuickstart InlineSimpleSwitch must target #app-quickstart without view=advanced (tag={adv_switch_tag})"
        );

        let welcome_adv_uri = format!(
            "{}?session_id={sid}&view=advanced",
            loc.localize_path("/welcome")
        );
        let (st, ssr_html) =
            crate::app::render_ssr_for_test(&welcome_adv_uri, legal.clone(), origin).await;
        assert_eq!(
            st,
            axum::http::StatusCode::OK,
            "[{code}] uri={welcome_adv_uri}"
        );
        for chunk in ssr_html.split("<a ").skip(1) {
            let tag = chunk.split('>').next().unwrap_or("");
            if tag.contains("data-s3nomi-simple-switch=\"1\"")
                || tag.contains("data-s3nomi-view-switch=\"1\"")
            {
                assert!(
                    !tag.contains(sid),
                    "[{code}] pre-hydration SSR inline switch on {welcome_adv_uri} must not reflect raw session_id (tag={tag})"
                );
            }
        }
        assert!(
            !simple_html.contains(sid) && !adv_html.contains(sid),
            "[{code}] WelcomeAppQuickstart without hydrated query must not reflect raw session_id"
        );
    }
}

#[test]
fn stolen_s3_key_defense_claims_require_regularly_updated_deletion_safe_manifest_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let (update_terms, export_terms, deletion_safe_terms, plain_manifest_term): (
            &[&str],
            &[&str],
            &[&str],
            &str,
        ) = match loc {
            SiteLocale::En => (
                &["regularly updat", "update it regularly", "up-to-date"],
                &["regularly after committed writes", "regularly after writes"],
                &["safe from deletion", "deletion-safe"],
                "Recovery Manifest",
            ),
            SiteLocale::Es => (
                &["actualiz", "actualíz", "regularmente"],
                &["regularmente"],
                &["a salvo de borrados"],
                "Manifiesto de Recuperación",
            ),
            SiteLocale::Ar => (
                &["بانتظام", "محدَّث"],
                &["بانتظام"],
                &["آمنة من الحذف", "آمن من الحذف", "آمنًا من الحذف"],
                "بيان الاسترداد",
            ),
            SiteLocale::Zh => (
                &["定期更新", "定期导出", "最新"],
                &["定期导出"],
                &["防删除", "防止删除"],
                "恢复清单",
            ),
            SiteLocale::Ru => (
                &["регулярно обнов", "актуальный"],
                &["регулярно экспортируйте"],
                &["защищённ", "безопасно от удаления"],
                "манифест",
            ),
            SiteLocale::Hi => (
                &["नियमित रूप से अपडेट", "अद्यतन"],
                &["नियमित रूप से"],
                &["मिटने से सुरक्षित"],
                "रिकवरी मैनिफ़ेस्ट",
            ),
        };
        let contains_any = |text: &str, terms: &[&str]| {
            let lower = text.to_lowercase();
            terms.iter().any(|t| lower.contains(&t.to_lowercase()))
        };

        let hs = home_mission_simple::home_simple_copy(loc);
        for (field, text) in [
            ("feature_cards[3].1", hs.feature_cards[3].1),
            ("feature_cards[5].1", hs.feature_cards[5].1),
        ] {
            check_catalog_str("home_mission_simple", loc, field, text);
            assert!(
                text.to_lowercase()
                    .contains(&plain_manifest_term.to_lowercase())
                    && contains_any(text, update_terms)
                    && contains_any(text, deletion_safe_terms),
                "[{code}] home_mission_simple.{field} must require regularly updated, deletion-safe Recovery Manifest: {text}"
            );
        }

        let h = home::home_copy(loc);
        for (field, text) in [
            ("feature_cards[2].1", h.feature_cards[2].1),
            ("feature_cards[3].1", h.feature_cards[3].1),
            ("how_app_fine", h.how_app_fine),
        ] {
            check_catalog_str("home", loc, field, text);
            assert!(
                text.contains(".s3nomi-manifest.v3")
                    && contains_any(text, update_terms)
                    && contains_any(text, deletion_safe_terms),
                "[{code}] home.{field} must require regularly updated, deletion-safe .s3nomi-manifest.v3: {text}"
            );
        }
        assert!(
            h.feature_cards[2].1.contains("≤ 18 MiB") && !h.feature_cards[2].1.contains("18 MB"),
            "[{code}] home.feature_cards[2].1 must use binary MiB unit"
        );

        let ds = docs_faq_simple::docs_simple_copy(loc);
        check_catalog_str("docs_faq_simple", loc, "s3_body", ds.s3_body);
        assert!(
            contains_any(ds.s3_body, update_terms) && contains_any(ds.s3_body, deletion_safe_terms),
            "[{code}] docs_simple.s3_body must require regularly updated, deletion-safe manifest backup: {}",
            ds.s3_body
        );

        let d = docs::docs_copy(loc);
        check_catalog_str(
            "docs",
            loc,
            "s3_egress_and_64mib_rescue_body",
            d.s3_egress_and_64mib_rescue_body,
        );
        assert!(
            d.s3_egress_and_64mib_rescue_body
                .contains(".s3nomi-manifest.v3")
                && contains_any(d.s3_egress_and_64mib_rescue_body, export_terms)
                && contains_any(d.s3_egress_and_64mib_rescue_body, deletion_safe_terms),
            "[{code}] docs.s3_egress_and_64mib_rescue_body must require regularly updated, deletion-safe .s3nomi-manifest.v3"
        );

        let fs = docs_faq_simple::faq_simple_copy(loc);
        let q14_simple = fs
            .items
            .iter()
            .find(|item| item.anchor_id == Some("immutable-breach-survival"))
            .unwrap_or_else(|| panic!("[{code}] missing #immutable-breach-survival in faq_simple"));
        check_catalog_str("docs_faq_simple", loc, "q14.answer", q14_simple.answer);
        assert!(
            q14_simple
                .answer
                .to_lowercase()
                .contains(&plain_manifest_term.to_lowercase())
                && contains_any(q14_simple.answer, update_terms)
                && contains_any(q14_simple.answer, deletion_safe_terms),
            "[{code}] faq_simple #immutable-breach-survival must require regularly updated, deletion-safe Recovery Manifest: {}",
            q14_simple.answer
        );

        let f = faq::faq_copy(loc);
        for (field, text) in [
            (
                "q4_recover_p1_before_setup_link",
                f.q4_recover_p1_before_setup_link,
            ),
            ("q14_breach_immutable_a", f.q14_breach_immutable_a),
        ] {
            check_catalog_str("faq", loc, field, text);
            assert!(
                text.contains(".s3nomi-manifest.v3")
                    && contains_any(text, update_terms)
                    && contains_any(text, deletion_safe_terms),
                "[{code}] faq.{field} must require regularly updated, deletion-safe .s3nomi-manifest.v3"
            );
        }

        let dl = download::download_copy(loc);
        check_catalog_str("download", loc, "p2p_guardian_note", dl.p2p_guardian_note);
        assert!(
            dl.p2p_guardian_note.contains(".s3nomi-manifest.v3")
                && contains_any(dl.p2p_guardian_note, update_terms)
                && contains_any(dl.p2p_guardian_note, deletion_safe_terms),
            "[{code}] download.p2p_guardian_note must require regularly updated, deletion-safe .s3nomi-manifest.v3"
        );

        let limits = legal_simple::limits_plain_summary(loc);
        check_catalog_str("legal_simple", loc, "limits.bullets[0]", limits.bullets[0]);
        assert!(
            limits.bullets[0].contains(".s3nomi-manifest.v3")
                && contains_any(limits.bullets[0], update_terms)
                && contains_any(limits.bullets[0], deletion_safe_terms),
            "[{code}] limits_plain_summary.bullets[0] must require up-to-date, deletion-safe .s3nomi-manifest.v3"
        );

        let terms = legal::terms_copy(loc);
        check_catalog_str(
            "legal",
            loc,
            "c5_4_before_web_vault",
            terms.c5_4_before_web_vault,
        );
        assert!(
            terms.c5_4_before_web_vault.contains(".s3nomi-manifest.v3")
                && contains_any(terms.c5_4_before_web_vault, update_terms)
                && contains_any(terms.c5_4_before_web_vault, deletion_safe_terms),
            "[{code}] legal.c5_4_before_web_vault must require regularly updated, deletion-safe .s3nomi-manifest.v3"
        );

        let seo_feats = seo_feature_list_for_locale(loc);
        for (idx, feat) in [(1usize, seo_feats[1]), (3usize, seo_feats[3])] {
            check_catalog_str("mod", loc, &format!("seo_feature_list[{idx}]"), feat);
            assert!(
                feat.contains(".s3nomi-manifest.v3")
                    && !feat.contains('`')
                    && contains_any(feat, update_terms)
                    && contains_any(feat, deletion_safe_terms),
                "[{code}] seo_feature_list[{idx}] must require regularly updated, deletion-safe .s3nomi-manifest.v3 without backticks: {feat}"
            );
        }
    }
}

#[test]
fn reveal_secret_button_label_matches_quickstart_instructions_across_all_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let expected_btn = welcome::welcome_copy(loc).reveal_secret_btn;
        let dl_msg = download::download_copy(loc).sk_click_reveal_msg;
        let simple_msg = pricing_download_simple::welcome_simple_copy(loc).sk_click_reveal_msg;

        check_catalog_str("welcome", loc, "reveal_secret_btn", expected_btn);
        check_catalog_str("download", loc, "sk_click_reveal_msg", dl_msg);
        check_catalog_str(
            "pricing_download_simple",
            loc,
            "welcome_simple_copy.sk_click_reveal_msg",
            simple_msg,
        );

        assert!(
            dl_msg.contains(expected_btn),
            "[{code}] download.sk_click_reveal_msg must quote welcome.reveal_secret_btn verbatim ({expected_btn:?}): {dl_msg:?}"
        );
        assert!(
            simple_msg.contains(expected_btn),
            "[{code}] welcome_simple_copy.sk_click_reveal_msg must quote welcome.reveal_secret_btn verbatim ({expected_btn:?}): {simple_msg:?}"
        );
    }
}

#[test]
fn pluralization_helpers_handle_singular_dual_paucal_and_teen_boundaries_across_locales() {
    for (secs, expected) in [
        (1, "секунду"),
        (2, "секунды"),
        (4, "секунды"),
        (5, "секунд"),
        (11, "секунд"),
        (12, "секунд"),
        (14, "секунд"),
        (21, "секунду"),
        (22, "секунды"),
        (25, "секунд"),
    ] {
        assert_eq!(
            pricing::ru_seconds_word(secs),
            expected,
            "ru_seconds_word({secs}) mismatch"
        );
    }

    for (n, dual_acc, expected) in [
        (0, false, "0 حزم"),
        (0, true, "0 حزم"),
        (1, false, "حزمة واحدة"),
        (1, true, "حزمة واحدة"),
        (2, false, "حزمتان"),
        (2, true, "حزمتين"),
        (3, false, "3 حزم"),
        (3, true, "3 حزم"),
        (10, false, "10 حزم"),
        (10, true, "10 حزم"),
        (11, false, "11 حزمة"),
        (11, true, "11 حزمة"),
        (100, false, "100 حزمة"),
        (100, true, "100 حزمة"),
        (102, false, "102 حزمة"),
        (102, true, "102 حزمة"),
        (103, false, "103 حزم"),
        (103, true, "103 حزم"),
    ] {
        assert_eq!(
            pricing::ar_pack_phrase(n, dual_acc),
            expected,
            "ar_pack_phrase({n}, {dual_acc}) mismatch"
        );
    }

    for (usd, expected_short, expected_full) in [
        (0, "0 دولار", "0 دولار أمريكي"),
        (1, "دولار واحد", "دولار أمريكي واحد"),
        (2, "دولاران", "دولاران أمريكيان"),
        (10, "10 دولارات", "10 دولارات أمريكية"),
        (20, "20 دولارًا", "20 دولارًا أمريكيًا"),
        (100, "100 دولار", "100 دولار أمريكي"),
        (103, "103 دولارات", "103 دولارات أمريكية"),
    ] {
        let short_phrase = pricing::ar_usd_short_phrase(usd);
        let full_phrase = pricing::ar_usd_full_phrase(usd);
        assert_eq!(short_phrase, expected_short, "ar_usd_short_phrase({usd})");
        assert_eq!(full_phrase, expected_full, "ar_usd_full_phrase({usd})");
        assert!(!short_phrase.contains("1 دولار"));
        assert!(!short_phrase.contains("2 دولاران"));
        assert!(!full_phrase.contains("1 دولار"));
        assert!(!full_phrase.contains("2 دولاران"));
    }

    for loc in ALL_LOCALES {
        let code = loc.code();
        for (max_packs, max_gib, requested_packs) in [
            (1u64, 10u64, 2u32),
            (2, 20, 3),
            (4, 40, 5),
            (11, 110, 12),
            (21, 210, 22),
        ] {
            let msg = pricing::format_guard_topup_cap_msg(loc, max_packs, max_gib, requested_packs);
            check_catalog_str("pricing", loc, "format_guard_topup_cap_msg", &msg);
            assert!(
                msg.contains(&format!("{max_gib} GiB")),
                "[{code}] cap message must include {max_gib} GiB: {msg}"
            );
            match loc {
                SiteLocale::En => match (max_packs, requested_packs) {
                    (1, 2) => {
                        assert!(
                            msg.contains("2 top-up packs") && msg.contains("up to 1 pack (10 GiB)")
                        );
                    }
                    (2, 3) => {
                        assert!(
                            msg.contains("3 top-up packs")
                                && msg.contains("up to 2 packs (20 GiB)")
                        );
                    }
                    (4, 5) => {
                        assert!(
                            msg.contains("5 top-up packs")
                                && msg.contains("up to 4 packs (40 GiB)")
                        );
                    }
                    (11, 12) => {
                        assert!(
                            msg.contains("12 top-up packs")
                                && msg.contains("up to 11 packs (110 GiB)")
                        );
                    }
                    (21, 22) => {
                        assert!(
                            msg.contains("22 top-up packs")
                                && msg.contains("up to 21 packs (210 GiB)")
                        );
                    }
                    (m, r) => panic!("unexpected EN boundary ({m}, {r})"),
                },
                SiteLocale::Es => match (max_packs, requested_packs) {
                    (1, 2) => {
                        assert!(
                            msg.contains("2 paquetes de recarga")
                                && msg.contains("hasta 1 paquete (10 GiB)")
                        );
                    }
                    (2, 3) => {
                        assert!(
                            msg.contains("3 paquetes de recarga")
                                && msg.contains("hasta 2 paquetes (20 GiB)")
                        );
                    }
                    (4, 5) => {
                        assert!(
                            msg.contains("5 paquetes de recarga")
                                && msg.contains("hasta 4 paquetes (40 GiB)")
                        );
                    }
                    (11, 12) => {
                        assert!(
                            msg.contains("12 paquetes de recarga")
                                && msg.contains("hasta 11 paquetes (110 GiB)")
                        );
                    }
                    (21, 22) => {
                        assert!(
                            msg.contains("22 paquetes de recarga")
                                && msg.contains("hasta 21 paquetes (210 GiB)")
                        );
                    }
                    (m, r) => panic!("unexpected ES boundary ({m}, {r})"),
                },
                SiteLocale::Ar => match (max_packs, requested_packs) {
                    (1, 2) => {
                        assert!(msg.contains("حزمتين") && msg.contains("حزمة واحدة (10 GiB)"));
                    }
                    (2, 3) => {
                        assert!(msg.contains("3 حزم") && msg.contains("حزمتين (20 GiB)"));
                    }
                    (4, 5) => {
                        assert!(msg.contains("5 حزم") && msg.contains("4 حزم (40 GiB)"));
                    }
                    (11, 12) => {
                        assert!(msg.contains("12 حزمة") && msg.contains("11 حزمة (110 GiB)"));
                    }
                    (21, 22) => {
                        assert!(msg.contains("22 حزمة") && msg.contains("21 حزمة (210 GiB)"));
                    }
                    (m, r) => panic!("unexpected AR boundary ({m}, {r})"),
                },
                SiteLocale::Zh => {
                    assert!(
                        msg.contains(&format!("{requested_packs} 份扩容包"))
                            && msg.contains(&format!("{max_packs} 份（{max_gib} GiB）"))
                    );
                }
                SiteLocale::Ru => match (max_packs, requested_packs) {
                    (1, 2) => {
                        assert!(
                            msg.contains("2 пакета пополнения")
                                && msg.contains("не более 1 пакета (10 GiB)")
                        );
                    }
                    (2, 3) => {
                        assert!(
                            msg.contains("3 пакета пополнения")
                                && msg.contains("не более 2 пакетов (20 GiB)")
                        );
                    }
                    (4, 5) => {
                        assert!(
                            msg.contains("5 пакетов пополнения")
                                && msg.contains("не более 4 пакетов (40 GiB)")
                        );
                    }
                    (11, 12) => {
                        assert!(
                            msg.contains("12 пакетов пополнения")
                                && msg.contains("не более 11 пакетов (110 GiB)")
                        );
                    }
                    (21, 22) => {
                        assert!(
                            msg.contains("22 пакета пополнения")
                                && msg.contains("не более 21 пакета (210 GiB)")
                        );
                    }
                    (m, r) => panic!("unexpected RU boundary ({m}, {r})"),
                },
                SiteLocale::Hi => {
                    assert!(
                        msg.contains(&format!("{requested_packs} टॉप-अप पैक"))
                            && msg.contains(&format!("{max_packs} पैक ({max_gib} GiB)"))
                    );
                }
            }
        }
    }
}

#[test]
fn faq_and_legal_summaries_preserve_binary_mib_stripe_policy_and_terms_disclaimers_across_locales()
{
    for loc in ALL_LOCALES {
        let code = loc.code();
        let fq = faq::faq_copy(loc);
        check_catalog_str("faq", loc, "q6_durable_a", fq.q6_durable_a);
        assert!(
            fq.q6_durable_a.contains("18 MiB") && !fq.q6_durable_a.contains("18 MB"),
            "[{code}] faq.q6_durable_a must use binary 18 MiB (never 18 MB): {}",
            fq.q6_durable_a
        );

        check_catalog_str("faq", loc, "q13_giftcard_tor_a", fq.q13_giftcard_tor_a);
        assert!(
            fq.q13_giftcard_tor_a.contains("Stripe"),
            "[{code}] faq.q13_giftcard_tor_a must mention Stripe"
        );

        let priv_bullet = legal::privacy_copy(loc).s5_bullets[2];
        check_catalog_str("legal", loc, "privacy.s5_bullets[2]", priv_bullet);
        assert!(
            priv_bullet.contains("Stripe"),
            "[{code}] legal.privacy_copy.s5_bullets[2] must mention Stripe"
        );

        let terms_summary = legal_simple::terms_plain_summary(loc);
        assert_eq!(
            terms_summary.bullets.len(),
            5,
            "[{code}] legal_simple.terms_plain_summary.bullets must have 5 entries"
        );
        for (idx, bullet) in terms_summary.bullets.iter().enumerate() {
            check_catalog_str(
                "legal_simple",
                loc,
                &format!("terms_plain_summary.bullets[{idx}]"),
                bullet,
            );
        }
    }
}

#[test]
fn recovery_disk_warning_explicitly_identifies_the_file_across_all_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let warning = welcome::welcome_copy(loc).kit_recovery_disk_warning;
        check_catalog_str("welcome", loc, "kit_recovery_disk_warning", warning);
        let expected = match loc {
            SiteLocale::En => "with this file",
            SiteLocale::Es => "con este archivo",
            SiteLocale::Ar => "هذا الملف",
            SiteLocale::Zh => "此文件",
            SiteLocale::Ru => "с этим файлом",
            SiteLocale::Hi => "इस फ़ाइल",
        };
        assert!(
            warning.contains(expected),
            "[{code}] kit_recovery_disk_warning must explicitly reference the file ({expected:?}): {warning}"
        );
        if loc == SiteLocale::Zh {
            assert!(
                warning.contains("解锁您的保险库"),
                "[{code}] kit_recovery_disk_warning must state what the file unlocks: {warning}"
            );
        }
    }
}

#[test]
fn keyless_onboarding_terminology_is_canonical_across_all_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let (canonical, forbidden): (&str, &[&str]) = match loc {
            SiteLocale::En => ("keyless", &[]),
            SiteLocale::Es => ("sin claves", &["sin llaves", "Modo sin clave "]),
            SiteLocale::Ar => ("بلا مفاتيح", &["بدون مفاتيح", "بلا مفتاح"]),
            SiteLocale::Zh => ("无密钥", &["无口令高安全模式"]),
            SiteLocale::Ru => (
                "без ключей",
                &[
                    "способа подключения без ключа",
                    "с беспарольной привязкой",
                    "Беспарольный режим повышенной защиты",
                    "без ручного ввода длинных ключей",
                ],
            ),
            SiteLocale::Hi => ("कीलेस", &["बिना-कुंजी"]),
        };

        let h = home::home_copy(loc);
        let p = pricing::pricing_copy(loc);
        let dl = download::download_copy(loc);
        let m = mission::mission_copy(loc);
        let f = faq::faq_copy(loc);
        let w = welcome::welcome_copy(loc);

        for (surface, field, text) in [
            ("home", "plan_ticks[4]", h.plan_ticks[4]),
            ("home", "how_app_body", h.how_app_body),
            ("pricing", "annual_app_after_link", p.annual_app_after_link),
            ("download", "lead", dl.lead),
            (
                "download",
                "onboarding_postures_note",
                dl.onboarding_postures_note,
            ),
            ("mission", "s1_client_before_link", m.s1_client_before_link),
            (
                "faq",
                "q4_recover_p1_before_setup_link",
                f.q4_recover_p1_before_setup_link,
            ),
            ("welcome", "kit_mode_claim_label", w.kit_mode_claim_label),
        ] {
            check_catalog_str(surface, loc, field, text);
            assert!(
                text.to_lowercase().contains(&canonical.to_lowercase()),
                "[{code}] {surface}.{field} must use canonical keyless phrase {canonical:?}: {text}"
            );
            for bad in forbidden {
                assert!(
                    !text.contains(bad),
                    "[{code}] {surface}.{field} must not contain non-canonical keyless phrase {bad:?}: {text}"
                );
            }
        }
    }
}

#[test]
fn faq_simple_post_quantum_answer_requires_randomness_for_keys_and_passphrases() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let answer = docs_faq_simple::faq_simple_copy(loc).items[11].answer;
        check_catalog_str("docs_faq_simple", loc, "items[11].answer", answer);
        let needle = match loc {
            SiteLocale::En => "random",
            SiteLocale::Es => "aleatori",
            SiteLocale::Ar => "عشوائي",
            SiteLocale::Zh => "随机",
            SiteLocale::Ru => "случайн",
            SiteLocale::Hi => "यादृच्छिक",
        };
        let count = answer.to_lowercase().matches(needle).count();
        assert!(
            count >= 2,
            "[{code}] faq_simple Q12 must qualify both 256-bit keys and passphrase with randomness ({needle:?}, count={count}): {answer}"
        );
    }
}

#[test]
fn stripe_privacy_policy_and_global_network_correlation_appear_in_simple_summaries() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let (policy_term, network_term) = match loc {
            SiteLocale::En => ("Stripe's own Privacy Policy", "Stripe's global network"),
            SiteLocale::Es => ("Política de Privacidad de Stripe", "red global de Stripe"),
            SiteLocale::Ar => ("سياسة الخصوصية الخاصة بـ Stripe", "شبكة Stripe العالمية"),
            SiteLocale::Zh => ("Stripe 自身的隐私政策", "Stripe 全球网络"),
            SiteLocale::Ru => (
                "Политике конфиденциальности Stripe",
                "глобальной сети Stripe",
            ),
            SiteLocale::Hi => ("Stripe की अपनी गोपनीयता नीति", "Stripe के वैश्विक नेटवर्क"),
        };
        let q13 = docs_faq_simple::faq_simple_copy(loc).items[12].answer;
        let priv0 = legal_simple::privacy_plain_summary(loc).bullets[0];
        for (surface, field, text) in [
            ("docs_faq_simple", "items[12].answer", q13),
            ("legal_simple", "privacy_plain_summary.bullets[0]", priv0),
        ] {
            check_catalog_str(surface, loc, field, text);
            assert!(
                text.contains(policy_term) && text.contains(network_term),
                "[{code}] {surface}.{field} must cite {policy_term:?} and {network_term:?}: {text}"
            );
        }
        if loc == SiteLocale::En {
            let q9_note = docs_faq_simple::faq_simple_copy(loc).items[8]
                .answer_note
                .expect("EN Q9 answer_note must exist");
            assert!(
                q9_note.contains("s3nomi stores zero customer email addresses"),
                "[en] faq_simple Q9 note must preserve verbatim zero-email statement"
            );
        }
    }
}

#[test]
fn welcome_claim_note_does_not_assume_only_two_submit_buttons_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let note = welcome::welcome_copy(loc).one_time_secret_ready_note;
        check_catalog_str("welcome", loc, "one_time_secret_ready_note", note);
        assert!(
            !note.to_lowercase().contains("either button") && !note.contains("الزرين"),
            "[{code}] welcome.one_time_secret_ready_note must cover all three claim buttons: {note}"
        );
    }
}

#[test]
fn pricing_simple_topup_first_tick_discloses_velocity_and_gift_card_caps_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let tick = pricing_download_simple::pricing_simple_copy(loc).topup_ticks[0];
        check_catalog_str("pricing_download_simple", loc, "topup_ticks[0]", tick);
        for required in ["40 GiB", "90", "20 GiB", "$20"] {
            assert!(
                tick.contains(required),
                "[{code}] pricing_simple.topup_ticks[0] missing {required:?}: {tick}"
            );
        }
    }
}

#[test]
fn alpha_invite_modal_full_claim_flow_body_includes_sandbox_test_card_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let body = pricing::alpha_invite_modal_copy(loc).disclaimer_full_claim_body;
        check_catalog_str("pricing", loc, "disclaimer_full_claim_body", body);
        assert!(
            body.contains("4242 4242 4242 4242"),
            "[{code}] alpha_invite_modal.disclaimer_full_claim_body missing Stripe test card: {body}"
        );
    }
}

#[test]
fn topup_fine_print_composition_is_non_empty_and_balanced_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let p = pricing::pricing_copy(loc);
        let fine = pricing::format_topup_fine(loc, 20);
        let composed = format!(
            "{fine}{}{}{}{}",
            p.terms_label, p.fine_and, p.privacy_label, p.fine_after_privacy
        );
        check_catalog_str(
            "pricing",
            loc,
            "format_topup_fine(20)+legal_links",
            &composed,
        );
        assert!(
            composed.contains("20 GiB")
                && composed.contains(p.terms_label)
                && composed.contains(p.privacy_label)
                && !p.fine_and.is_empty()
                && !p.fine_after_privacy.is_empty(),
            "[{code}] composed top-up fine print incomplete: {composed}"
        );
    }
}

#[test]
fn docs_simple_rescue_note_distinguishes_active_monthly_and_expired_bounded_access() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let (monthly_term, expiry_term) = match loc {
            SiteLocale::En => ("64 MiB/month", "naturally"),
            SiteLocale::Es => ("64 MiB/mes", "naturalmente"),
            SiteLocale::Ar => ("64 MiB/شهر", "طبيعيًا"),
            SiteLocale::Zh => ("每月 64 MiB", "自然"),
            SiteLocale::Ru => ("64 MiB/мес", "естественном"),
            SiteLocale::Hi => ("64 MiB/माह", "सामान्य रूप से"),
        };
        let note = docs_faq_simple::docs_simple_copy(loc).s3_rescue_note;
        check_catalog_str("docs_faq_simple", loc, "s3_rescue_note", note);
        assert!(
            note.contains(monthly_term) && note.contains(expiry_term) && note.contains("64 MiB"),
            "[{code}] docs_simple.s3_rescue_note must separate active monthly quota from naturally expired bounded access: {note}"
        );
    }
}

#[test]
fn recovery_manifest_guidance_warns_about_compromised_device_deletion_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let (device_terms, queue_terms): (&[&str], &[&str]) = match loc {
            SiteLocale::En => (
                &["device compromise can delete a local manifest"],
                &["queued uploads aren't permanent"],
            ),
            SiteLocale::Es => (
                &["dispositivo comprometido puede borrar un manifiesto local"],
                &["brevemente en cola aún no son permanentes"],
            ),
            SiteLocale::Ar => (&["اختراق الجهاز"], &["ليست دائمة بعد"]),
            SiteLocale::Zh => (
                &[
                    "设备遭入侵可能删除本地清单",
                    "设备遭入侵也可能删除留在受感染机器上的本地清单",
                ],
                &["短暂排队中的上传尚未永久保存"],
            ),
            SiteLocale::Ru => (
                &["компрометация устройства может удалить локальный манифест"],
                &["ещё не стали постоянными"],
            ),
            SiteLocale::Hi => (&["डिवाइस के समझौताग्रस्त होने"], &["अभी स्थायी नहीं हैं"]),
        };
        let contains_any = |text: &str, terms: &[&str]| {
            let lower = text.to_lowercase();
            terms.iter().any(|t| lower.contains(&t.to_lowercase()))
        };

        let faq_q14 = faq::faq_copy(loc).q14_breach_immutable_a;
        let docs_rescue = docs::docs_copy(loc).s3_egress_and_64mib_rescue_body;
        let docs_simple_s3 = docs_faq_simple::docs_simple_copy(loc).s3_body;
        for (surface, field, text) in [
            ("faq", "q14_breach_immutable_a", faq_q14),
            ("docs", "s3_egress_and_64mib_rescue_body", docs_rescue),
            ("docs_faq_simple", "s3_body", docs_simple_s3),
        ] {
            check_catalog_str(surface, loc, field, text);
            assert!(
                contains_any(text, device_terms),
                "[{code}] {surface}.{field} must warn that device compromise can delete a local manifest: {text}"
            );
        }
        assert!(
            contains_any(docs_simple_s3, queue_terms),
            "[{code}] docs_faq_simple.s3_body must note queued uploads are not yet permanent: {docs_simple_s3}"
        );
    }
}

#[test]
fn zh_docs_simple_notices_suffix_and_hi_q10_claim_window_stay_accurate() {
    let zh_after = docs_faq_simple::docs_simple_copy(SiteLocale::Zh).notices_after_link;
    check_catalog_str(
        "docs_faq_simple",
        SiteLocale::Zh,
        "notices_after_link",
        zh_after,
    );
    assert_eq!(zh_after, "查看这些通知。");

    let hi_note = docs_faq_simple::faq_simple_copy(SiteLocale::Hi).items[9]
        .answer_note
        .expect("HI Q10 answer_note must exist");
    check_catalog_str(
        "docs_faq_simple",
        SiteLocale::Hi,
        "items[9].answer_note",
        hi_note,
    );
    assert!(
        hi_note.contains("30 दिनों के भीतर एक बार") && !hi_note.contains("30 दिन में एक बार"),
        "[hi] faq_simple Q10 note must say once within 30 days: {hi_note}"
    );
}

#[test]
fn mission_copy_reflects_current_bigger_picture_architecture_and_parity_targets_across_locales() {
    for loc in ALL_LOCALES {
        let code = loc.code();
        let ms = home_mission_simple::mission_simple_copy(loc);
        let simple_all = [
            ms.meta_title,
            ms.meta_description,
            ms.eyebrow,
            ms.h1,
            ms.lead,
            ms.toc_aria_label,
            ms.toc_today,
            ms.toc_audit,
            ms.toc_proved,
            ms.toc_remaining,
            ms.toc_funding,
            ms.s1_h2,
            ms.s1_intro,
            ms.s1_bullets[0],
            ms.s1_bullets[1],
            ms.s1_bullets[2],
            ms.s1_download_link_label,
            ms.adv_prompt_today,
            ms.s2_h2,
            ms.s2_body,
            ms.s2_note,
            ms.adv_prompt_audit,
            ms.s3_h2,
            ms.s3_intro,
            ms.s3_bullets[0],
            ms.s3_bullets[1],
            ms.s3_bullets[2],
            ms.adv_prompt_proved,
            ms.s4_h2,
            ms.s4_intro,
            ms.s4_bullets[0],
            ms.s4_bullets[1],
            ms.s4_bullets[2],
            ms.adv_prompt_remaining,
            ms.s5_h2,
            ms.s5_body,
            ms.s5_funding_h2,
            ms.s5_funding_before_terms,
            ms.s5_terms_link_label,
            ms.s5_funding_after_terms,
            ms.adv_prompt_funding,
            ms.cta_subscribe_pricing,
        ]
        .join("\n");

        for required in ["55", "42", "433"] {
            assert!(
                simple_all.contains(required),
                "[{code}] mission_simple_copy must contain {required:?}"
            );
        }
        for forbidden in [
            "37-point",
            "37 puntos",
            "37 نقطة",
            "37 项",
            "37-пункт",
            "37-बिंदु",
            "v0.22.0",
            "pureMultikernelOSLTS",
            "413",
            "CI",
            "`",
        ] {
            assert!(
                !simple_all.contains(forbidden),
                "[{code}] mission_simple_copy must not contain {forbidden:?}"
            );
        }

        let m = mission::mission_copy(loc);
        assert!(
            !m.meta_description.contains('`'),
            "[{code}] mission.meta_description must not contain raw backticks"
        );
        let mut adv_parts = vec![
            m.meta_title,
            m.meta_description,
            m.eyebrow,
            m.h1,
            m.lead,
            m.toc_aria_label,
            m.toc_today,
            m.toc_audit,
            m.toc_proved,
            m.toc_remaining,
            m.toc_funding,
            m.s1_h2,
            m.s1_intro,
            m.s1_gateway_bullet,
            m.s1_client_before_link,
            m.s1_download_link_label,
            m.s1_client_after_link,
            m.s1_pq_and_boundaries_bullet,
            m.s2_h2,
            m.s2_audit_body,
            m.s2_honesty_note,
            m.s3_h2,
            m.s3_intro,
            m.s4_h2,
            m.s4_intro,
            m.s5_h2,
            m.s5_open_source_and_network_body,
            m.s5_funding_h2,
            m.s5_funding_disclaimer_before_terms,
            m.s5_terms_link_label,
            m.s5_funding_disclaimer_after_terms,
            m.cta_subscribe_pricing,
        ];
        adv_parts.extend_from_slice(&m.s2_layers);
        adv_parts.extend_from_slice(&m.s3_completed_items);
        adv_parts.extend_from_slice(&m.s4_open_items);
        let adv_all = adv_parts.join("\n");

        for required in [
            "55",
            "af03080",
            "42",
            "156,726",
            "16,112",
            "433",
            "15",
            "ant-protocol v6.0.0",
            "ant-node v0.24.0+",
            "seL4-17.0.0",
            "Microkit 2.4.0",
            "rust-sel4 v6.0.0",
            "vest_lib v0.2.4",
            "libcrux v0.0.9",
            "BLAKE3",
            "Vermilion",
            "SysML v2",
            "HAMR GUMBO",
            "GitHub Actions CI",
        ] {
            assert!(
                adv_all.contains(required),
                "[{code}] mission_copy must contain {required:?}"
            );
        }
        for forbidden in [
            "37-point",
            "37 puntos",
            "37 نقطة",
            "37 项",
            "37-пункт",
            "37-बिंदु",
            "v0.22.0",
            "314b1aa",
            "124,319",
            "13,772",
            "413",
            "1.48",
            "2.20",
            "2.63",
            "3.2",
            "3.3",
            "3.4",
            "4.8",
            "4.14",
            "4.15",
            "1.37",
            "2.74",
            "closed items",
            "elementos cerrados",
            "بندًا مغلقًا",
            "بندان مغلقان",
            "项已完成",
            "закрытых пунктов",
            "закрытых пункта",
            "पूर्ण मदें",
            "5-cone",
            "submodule import DAG",
            "split into a parallel proof leaf",
            "ShmDecodingAndSingleStep",
            "g2_g3_check.sh",
            "check_cone.sh",
            "L4vMultikernelLTS.lean",
            "scripts/gates/run_all.sh",
            "cone5",
            "17 ",
            "17 条",
            "17 `.protocolStep`",
        ] {
            assert!(
                !adv_all.contains(forbidden),
                "[{code}] mission_copy must not contain {forbidden:?}"
            );
        }
        assert!(
            m.s3_completed_items[0].contains(">= 4"),
            "[{code}] mission.s3_completed_items[0] must state >= 4 honest majority: {}",
            m.s3_completed_items[0]
        );
        assert!(
            !m.s3_completed_items[0].contains("ونزاهة `< 4`"),
            "[{code}] mission.s3_completed_items[0] must not invert Byzantine threshold to < 4 honest: {}",
            m.s3_completed_items[0]
        );
        assert!(
            m.s3_completed_items[0].contains("ADR-0016")
                && m.s3_completed_items[0].contains("ADR-0018")
                && m.s3_completed_items[0].contains("ADR-0030")
                && m.s3_completed_items[0].contains("ADR-0013")
                && m.s3_completed_items[0].contains("MlDsaPublicKey::from_bytes")
                && m.s3_completed_items[0].contains("ant_merkle")
                && !m.s3_completed_items[0].contains("payment verifiers over salted"),
            "[{code}] mission.s3_completed_items[0] must cite proved Layer 1 parity items and scope ant_merkle to Merkle (0x02): {}",
            m.s3_completed_items[0]
        );
        assert!(
            m.s2_honesty_note.contains("Lean.collectAxioms")
                && m.s2_honesty_note.contains("unsafe")
                && m.s2_honesty_note.contains("statements.sha")
                && m.s2_honesty_note.contains("GitHub Actions CI")
                && !m.s2_honesty_note.contains("theorem and definition types"),
            "[{code}] mission.s2_honesty_note must accurately describe G1 source scan + collectAxioms, G2 statements.sha (types + definition values + inductive/constructor signatures), and CI: {}",
            m.s2_honesty_note
        );
        assert!(
            !m.s2_layers[1].contains("9 worker carrels")
                && m.s2_layers[1].contains("pureMultikernelOSLTS")
                && m.s2_layers[1].contains("multikernelLTS"),
            "[{code}] mission.s2_layers[1] must clarify 10 PDs / 9 carrels and pureMultikernelOSLTS vs multikernelLTS placement: {}",
            m.s2_layers[1]
        );
        assert!(
            m.s3_completed_items[1].contains("15")
                && m.s3_completed_items[1].contains("21")
                && m.s3_completed_items[1].contains("8")
                && m.s3_completed_items[1].contains("CarrelVerifiedCache"),
            "[{code}] mission.s3_completed_items[1] must describe 1 anchored + 8 dynamic slots, 15 .protocolStep contracts / 21 MultikernelTr transitions, and CarrelVerifiedCache: {}",
            m.s3_completed_items[1]
        );
        assert!(
            m.s3_completed_items[2].contains("11")
                && m.s3_completed_items[2].contains("9")
                && m.s3_completed_items[2].contains("PROVENANCE.md"),
            "[{code}] mission.s3_completed_items[2] must describe Layer 3 deterministic export package: {}",
            m.s3_completed_items[2]
        );
        assert!(
            !ms.s4_bullets[0].contains("CI"),
            "[{code}] mission_simple.s4_bullets[0] must avoid CI jargon: {}",
            ms.s4_bullets[0]
        );
        assert!(
            !m.s3_completed_items[0].contains("غير المؤرّخ"),
            "[{code}] mission.s3_completed_items[0] must not mistranslate unversioned as undated: {}",
            m.s3_completed_items[0]
        );
        if loc == SiteLocale::Ar {
            assert!(
                m.s3_completed_items[1].contains("سجل `HCR_EL2` ذي 64 بت")
                    && m.s3_completed_items[1].contains("فتحة واحدة مُرساة")
                    && !m.s3_completed_items[1].contains("فتحة `1`")
                    && m.s2_honesty_note.contains("الستة")
                    && !m.s2_honesty_note.contains("المقفلة الستة")
                    && m.s3_intro.contains("المقفلة الست")
                    && !m.s3_intro.contains("الستة")
                    && m.s2_layers[0].contains("معزول عن استيرادات نظام التشغيل والطبقة 3")
                    && !m.s2_honesty_note.contains("الـ`6`")
                    && !m.s3_intro.contains("الـ`6`")
                    && m.s3_completed_items[0].contains("دون رقم إصدار")
                    && m.s3_completed_items[0].contains("الضغط العكسي عند انشغال الجلب")
                    && m.s3_completed_items[2].contains("11 واصفًا")
                    && m.s3_completed_items[2].contains("المُحاذاة")
                    && m.s3_completed_items[2].contains("(`0` أسطر)")
                    && m.s4_open_items[0].contains("بأغلفة معالجة ومشغّلات عتاد"),
                "[ar] mission copy must use genitive ذي, فتحة واحدة مُرساة, الستة for masculine repos without redundant المقفلة, الست for feminine libraries, دون رقم إصدار for unversioned, الضغط العكسي عند انشغال الجلب, 11 واصفًا, المُحاذاة, plural أسطر, أغلفة, and complete معزول clause"
            );
        }
        if loc == SiteLocale::Ru {
            assert!(
                !m.s3_completed_items[2].contains("типажей")
                    && m.s3_completed_items[2].contains("трейтов")
                    && m.s3_completed_items[0]
                        .contains("обход шлюза расчётов неверсионированными котировками")
                    && m.s3_completed_items[0].contains("занятости выборки")
                    && m.s3_completed_items[1]
                        .contains("к конкретному свидетельству загрузки по умолчанию")
                    && ms.s4_bullets[1].matches('—').count() <= 1,
                "[ru] mission copy must use трейтов, accurate ADR-0013 settlement-gate bypass case, fetch-busy backpressure, dative к свидетельству загрузки, and at most one em-dash in mission_simple.s4_bullets[1]"
            );
        }

        let hb = home::home_copy(loc).mission_body;
        assert!(
            hb.contains("SysML v2 / HAMR GUMBO") && !hb.contains("Sireum HAMR"),
            "[{code}] home.mission_body must reference SysML v2 / HAMR GUMBO instead of Sireum HAMR: {hb}"
        );
        if loc == SiteLocale::Es {
            assert!(
                !simple_all.to_lowercase().contains("frase de paso")
                    && !adv_all.to_lowercase().contains("frase de paso")
                    && !adv_all.contains("Calificación:")
                    && m.s3_completed_items
                        .iter()
                        .all(|s| s.contains("Aclaración:")),
                "[es] mission copy must not use frase de paso or Calificación:, and must use Aclaración:"
            );
        }
        if loc == SiteLocale::Zh {
            for forbidden_zh in ["守护人", "保管库"] {
                assert!(
                    !simple_all.contains(forbidden_zh) && !adv_all.contains(forbidden_zh),
                    "[zh] mission copy must not use {forbidden_zh:?}"
                );
            }
        }
    }
}
