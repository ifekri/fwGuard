//! Unprivileged, 100% Rust SSR web management console (`fwguard-web`).
//!
//! Architecture & security properties (`docs/12-WEB-UI.md`):
//! - Loopback-only default bind (`127.0.0.1:8448`).
//! - Zero Node.js, zero inline scripts (`CSP: script-src 'none'` on all pages except
//!   `/logs`, which loads an embedded zero-dependency SSE updater under `script-src 'self'`),
//!   and zero emojis.
//! - Design tokens in `assets/global.css` using `oklch` values and CSS Logical Properties.
//! - Pure-Rust Mozilla Fluent (`.ftl`) message catalog (`en`), with
//!   `<span dir="ltr" class="bidi-isolate mono">` isolation for technical tokens.

pub mod auth;
pub mod backend;
pub mod charts;
pub mod config;
pub mod flags;
pub mod geoip;
pub mod i18n;
pub mod icons;
pub mod pages;
pub mod routes;
pub mod templates;
pub mod tls;
pub mod ui;

pub use auth::AuthStore;
pub use backend::{PreviewBackend, UnixDaemonBackend, WebBackend};
pub use config::WebConfig;
pub use i18n::{I18n, Locale};
pub use routes::{build_router, WebState, GLOBAL_CSS};
