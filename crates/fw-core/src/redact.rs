//! Bounded, control-character-safe strings for operator-facing text.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Maximum bytes retained for a policy comment.
pub const MAX_COMMENT_BYTES: usize = 256;

/// A string that has been stripped of control characters and length-bounded.
///
/// This is a presentation and storage safeguard, not the escaping layer used by
/// the nftables compiler. The compiler still validates and quotes every value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedString(String);

impl RedactedString {
    /// Sanitize untrusted text.
    pub fn new(value: &str, max_bytes: usize) -> Self {
        let mut out = String::with_capacity(value.len().min(max_bytes));
        for ch in value.chars() {
            let replacement = if ch.is_control() { '\u{FFFD}' } else { ch };
            if out.len() + replacement.len_utf8() > max_bytes {
                break;
            }
            out.push(replacement);
        }
        Self(out)
    }

    /// Sanitize a policy comment with the default bound.
    pub fn comment(value: &str) -> Self {
        Self::new(value, MAX_COMMENT_BYTES)
    }

    /// Borrow the sanitized text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the value is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of bytes retained.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Display for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_control_characters() {
        let redacted = RedactedString::new("a\nb\tc\u{1b}[31m", 64);
        assert!(!redacted.as_str().chars().any(char::is_control));
        assert!(redacted.as_str().contains('\u{FFFD}'));
    }

    #[test]
    fn truncates_on_char_boundary() {
        let redacted = RedactedString::new("café — über", 7);
        assert!(redacted.len() <= 7);
        assert!(redacted.as_str().is_char_boundary(redacted.len()));
    }

    #[test]
    fn comment_bound_is_enforced() {
        let redacted = RedactedString::comment(&"a".repeat(MAX_COMMENT_BYTES + 100));
        assert_eq!(redacted.len(), MAX_COMMENT_BYTES);
    }

    #[test]
    fn keeps_ordinary_unicode() {
        let redacted = RedactedString::comment("web server 443 — primary");
        assert_eq!(redacted.as_str(), "web server 443 — primary");
    }

    #[test]
    fn empty_is_supported() {
        let redacted = RedactedString::comment("");
        assert!(redacted.is_empty());
    }

    #[test]
    fn control_character_replacement_never_exceeds_max_bytes() {
        let redacted = RedactedString::new("abcd\n", 5);
        assert!(redacted.len() <= 5, "len was {}", redacted.len());
        assert_eq!(redacted.as_str(), "abcd");

        let exact = RedactedString::new("ab\n", 5);
        assert_eq!(exact.len(), 5);
        assert_eq!(exact.as_str(), "ab\u{FFFD}");
    }
}
