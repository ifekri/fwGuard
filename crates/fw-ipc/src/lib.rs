//! Versioned local IPC contracts: envelopes, framing, authorization and
//! idempotency.
//!
//! The crate defines the wire contract and its validation only. It opens no
//! socket and holds no privilege, which keeps the Phase 0/1 increment free of
//! privileged code while still pinning the protocol the daemon will implement.

pub mod auth;
pub mod envelope;
pub mod frame;
pub mod idempotency;
pub mod method;

pub use auth::{authorize, AuthPolicy, PeerCredentials, Role};
pub use envelope::{ErrorBody, RequestEnvelope, ResponseEnvelope, API_VERSION, MAX_METHOD_BYTES};
pub use frame::{
    decode_frame, encode_frame, read_frame, write_frame, LENGTH_PREFIX_BYTES, MAX_MESSAGE_BYTES,
};
pub use idempotency::{payload_hash, IdempotencyCache, IdempotencyDecision, DEFAULT_CAPACITY};
pub use method::Method;
