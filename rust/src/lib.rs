//! ThoughtSlayer library crate.
//!
//! All modules live here (rather than under `main.rs`) so they are unit-testable
//! with `cargo test`. The binary (`main.rs`) embeds a `requireAdministrator`
//! manifest that would otherwise make the test harness fail to launch unelevated
//! (os error 740); keeping the logic in a library target — which never receives
//! that manifest — lets the tests run normally. See `build.rs` and `main.rs`.

pub mod app;
pub mod core;
pub mod ui;
pub mod utils;
