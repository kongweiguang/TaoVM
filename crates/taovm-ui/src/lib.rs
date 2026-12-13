// @author kongweiguang

//! TaoVM workbench UI shell.
//!
//! The crate owns presentation and window-local interaction. Platform startup,
//! window bounds and keybinding registration stay in `taovm-desktop`.

#![forbid(unsafe_code)]

pub mod actions;
pub mod appearance;
pub mod shortcuts;
pub mod workbench;

pub use appearance::AppearancePreference;
pub use workbench::Workbench;

/// Product name shared by the window title, title bar and about panel.
pub const PRODUCT_NAME: &str = "TaoVM";
