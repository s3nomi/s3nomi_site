pub mod app;
pub mod docs;
pub mod legal;

#[cfg(feature = "ssr")]
pub mod orders;

#[cfg(feature = "ssr")]
pub mod stripe;

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    use app::App;
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(App);
}
