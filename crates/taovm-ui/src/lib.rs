// @author kongweiguang

//! TaoVM workbench UI.
//!
//! The crate owns presentation and window-local interaction. Platform startup,
//! window bounds, data-root resolution and dependency assembly stay in
//! `taovm-desktop`/`taovm-manager`. The view talks to the application backend
//! contract only; it never opens SQLite or the filesystem itself.

#![forbid(unsafe_code)]

pub mod actions;
pub mod appearance;
pub mod components;
pub mod desktop;
pub mod error;
pub mod model;
pub mod settings;
pub mod shortcuts;
pub mod titlebar;
mod window_images;
pub mod wizard;
pub mod workbench;

pub use appearance::AppearancePreference;
pub use settings::{SettingsSection, SettingsView};
pub use wizard::WizardView;
pub use workbench::Workbench;

/// Product name shared by window titles, title bars and About.
pub const PRODUCT_NAME: &str = "TaoVM";

/// Durable one-line product description shared by the About dialog and settings.
/// It deliberately avoids enumerating capabilities so it cannot drift into a
/// stale implemented/not-ready status list as subsystems change.
pub const PRODUCT_SUMMARY: &str = "TaoVM 是一个本地优先的虚拟机工作台。";
