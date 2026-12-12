//! Stable content hashing for canonical policy and artifacts.

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, FwError};

/// SHA-256 of raw bytes as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// SHA-256 of a JSON-serializable value.
///
/// Callers must pass a type with a stable field order; the policy crate uses
/// fixed structs and canonical ordering for that reason.
pub fn sha256_json<T: Serialize>(value: &T) -> Result<String, FwError> {
    let bytes = serde_json::to_vec(value).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "canonical JSON serialization failed",
        )
    })?;
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_empty_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn is_lowercase_hex_of_64_chars() {
        let digest = sha256_hex(b"fwguard");
        assert_eq!(digest.len(), 64);
        assert!(digest
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    }

    #[test]
    fn json_hash_is_stable_for_same_struct() {
        #[derive(Serialize)]
        struct Value {
            a: u32,
            b: &'static str,
        }
        let first = sha256_json(&Value { a: 1, b: "x" }).expect("hash");
        let second = sha256_json(&Value { a: 1, b: "x" }).expect("hash");
        assert_eq!(first, second);
    }
}
