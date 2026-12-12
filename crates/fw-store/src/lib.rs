//! Durable FWGuard state: schema migrations, policy revisions, append-only audit
//! and typed settings.
//!
//! The crate owns SQLite access and nothing else. It performs no firewall work,
//! spawns no process and never renders operator text into SQL.

pub mod audit;
pub mod detector;
pub mod migrations;
pub mod revision;
pub mod settings;
pub mod store;

pub use audit::{AuditEvent, AuditRecord, Outcome};
pub use detector::{StoredBan, StoredSecurityEvent};
pub use migrations::{migrate, Migration, MigrationReport, MIGRATIONS, SCHEMA_VERSION};
pub use revision::{allowed_transition, Head, RevisionRecord};
pub use settings::{validate_key, SettingRecord, MAX_KEY_BYTES};
pub use store::{Store, MAX_AUDIT_PAGE};
