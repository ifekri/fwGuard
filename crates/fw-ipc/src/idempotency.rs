//! Bounded idempotency cache for write requests.
//!
//! A repeated `request_id` with the same payload returns the recorded response.
//! A repeated identifier with a different payload is an error, never a silent
//! second mutation. The cache is bounded and evicts oldest entries first.

use std::collections::{HashMap, VecDeque};

use fw_core::error::{ErrorCode, FwError};
use fw_core::hash::sha256_json;
use serde::Serialize;
use uuid::Uuid;

/// Default number of remembered requests.
pub const DEFAULT_CAPACITY: usize = 1024;

/// Result of checking a request identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// The identifier is new; run the operation and remember the response.
    Fresh,
    /// The identifier was seen with the same payload; return this response.
    Replay(Vec<u8>),
}

/// One remembered request.
#[derive(Debug, Clone)]
struct Entry {
    payload_hash: String,
    response: Vec<u8>,
}

/// Bounded request/response memory.
#[derive(Debug)]
pub struct IdempotencyCache {
    capacity: usize,
    entries: HashMap<Uuid, Entry>,
    order: VecDeque<Uuid>,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl IdempotencyCache {
    /// Create a cache with a fixed capacity, at least one.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Number of remembered requests.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Check a request identifier against the cache.
    pub fn check(
        &self,
        request_id: Uuid,
        payload_hash: &str,
    ) -> Result<IdempotencyDecision, FwError> {
        match self.entries.get(&request_id) {
            None => Ok(IdempotencyDecision::Fresh),
            Some(entry) if entry.payload_hash == payload_hash => {
                Ok(IdempotencyDecision::Replay(entry.response.clone()))
            }
            Some(_) => Err(FwError::new(
                ErrorCode::IdempotencyConflict,
                "the request identifier was reused with a different payload",
            )
            .with_detail("request_id", request_id.to_string())),
        }
    }

    /// Remember a completed response, refusing to silently overwrite an existing
    /// entry recorded for a different payload hash.
    pub fn record(
        &mut self,
        request_id: Uuid,
        payload_hash: String,
        response: Vec<u8>,
    ) -> Result<(), FwError> {
        if let Some(existing) = self.entries.get_mut(&request_id) {
            if existing.payload_hash != payload_hash {
                return Err(FwError::new(
                    ErrorCode::IdempotencyConflict,
                    "the request identifier was reused with a different payload",
                )
                .with_detail("request_id", request_id.to_string()));
            }
            existing.response = response;
            return Ok(());
        }
        while self.entries.len() >= self.capacity {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(request_id);
        self.entries.insert(
            request_id,
            Entry {
                payload_hash,
                response,
            },
        );
        Ok(())
    }

    /// Remember a completed response when the caller has already checked
    /// idempotency. Silently ignores conflicting overwrites to preserve safety.
    pub fn remember(&mut self, request_id: Uuid, payload_hash: String, response: Vec<u8>) {
        let _ = self.record(request_id, payload_hash, response);
    }
}

/// Hash a serializable payload for idempotency comparison.
pub fn payload_hash<T: Serialize>(value: &T) -> Result<String, FwError> {
    sha256_json(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(text: &str) -> String {
        sha256_json(&text).expect("hash")
    }

    #[test]
    fn first_request_is_fresh() {
        let cache = IdempotencyCache::new(4);
        let decision = cache
            .check(Uuid::new_v4(), &digest("payload"))
            .expect("check");
        assert_eq!(decision, IdempotencyDecision::Fresh);
    }

    #[test]
    fn same_payload_replays_response() {
        let mut cache = IdempotencyCache::new(4);
        let id = Uuid::new_v4();
        let hash = digest("payload");
        cache.remember(id, hash.clone(), b"response".to_vec());
        let decision = cache.check(id, &hash).expect("check");
        assert_eq!(decision, IdempotencyDecision::Replay(b"response".to_vec()));
    }

    #[test]
    fn different_payload_is_a_conflict() {
        let mut cache = IdempotencyCache::new(4);
        let id = Uuid::new_v4();
        cache.remember(id, digest("first"), b"response".to_vec());
        let error = cache.check(id, &digest("second")).expect_err("conflict");
        assert_eq!(error.code(), ErrorCode::IdempotencyConflict);
        let write_err = cache
            .record(id, digest("second"), b"tampered".to_vec())
            .expect_err("must refuse overwrite");
        assert_eq!(write_err.code(), ErrorCode::IdempotencyConflict);
        assert_eq!(
            cache.check(id, &digest("first")).expect("unchanged"),
            IdempotencyDecision::Replay(b"response".to_vec())
        );
    }

    #[test]
    fn capacity_evicts_oldest() {
        let mut cache = IdempotencyCache::new(2);
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let third = Uuid::new_v4();
        cache.remember(first, digest("1"), vec![]);
        cache.remember(second, digest("2"), vec![]);
        cache.remember(third, digest("3"), vec![]);
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.check(first, &digest("1")).expect("check"),
            IdempotencyDecision::Fresh
        );
    }

    #[test]
    fn zero_capacity_is_treated_as_one() {
        let mut cache = IdempotencyCache::new(0);
        let id = Uuid::new_v4();
        cache.remember(id, digest("1"), vec![]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn payload_hash_is_stable_and_distinct() {
        assert_eq!(
            payload_hash(&"a").expect("a"),
            payload_hash(&"a").expect("a")
        );
        assert_ne!(
            payload_hash(&"a").expect("a"),
            payload_hash(&"b").expect("b")
        );
    }
}
