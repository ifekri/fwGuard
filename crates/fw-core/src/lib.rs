//! Shared FWGuard primitives: stable errors, identifiers, typed addresses, ports,
//! domain enums, redaction and hashing.
//!
//! The crate is deliberately free of host access, subprocess execution and
//! network I/O so that every rule here can be tested deterministically.

pub mod addr;
pub mod clock;
pub mod domain;
pub mod error;
pub mod hash;
pub mod ids;
pub mod ports;
pub mod redact;
pub mod updater;

pub use addr::{AddressFamily, IpNetValue, IpRange};
pub use clock::{Clock, FixedClock, SystemClock};
pub use domain::{
    Action, ActorId, AddressSelection, Direction, EntrySource, IpEntryAction, PolicyMode,
    PriorityTier, Protocol, RevisionStatus,
};
pub use error::{ErrorCode, FwError, Result};
pub use ids::{EntryId, PolicyRevisionId, RuleId, TransactionId};
pub use ports::{PortRange, PortSet};
pub use redact::RedactedString;
