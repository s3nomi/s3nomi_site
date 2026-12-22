#![recursion_limit = "256"]

pub mod app;
pub mod docs;
pub mod download;
pub mod i18n;
pub mod legal;
pub mod vault_kit;

#[cfg(feature = "ssr")]
pub mod orders;

#[cfg(feature = "ssr")]
pub mod stripe;

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    use app::App;
    console_error_panic_hook::set_once();
    i18n::init_hydrated_locale_from_dom();
    i18n::init_hydrated_detail_mode_from_dom();
    legal::init_hydrated_legal_config_from_dom();
    download::init_hydrated_app_release_config_from_dom();
    leptos::mount::hydrate_body(App);
}
