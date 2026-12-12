//! Escaping for the only operator text that reaches nft syntax: rule comments.
//!
//! Everything else in the generated file is built from typed values with a
//! closed grammar. Comments are still escaped defensively, because a policy file
//! is untrusted input and a comment is the one free-text field.

/// Maximum bytes of a composed nft rule comment.
///
/// The kernel stores rule userdata in a bounded buffer; staying well below the
/// limit keeps a long operator comment from making the whole batch fail.
pub const MAX_NFT_COMMENT_BYTES: usize = 192;

/// Sanitize a string for safe inclusion inside a double-quoted nft comment.
///
/// The nftables lexer does not support `\"` escaping inside double-quoted
/// strings: a literal `"` always terminates the token and can inject raw
/// syntax. Double quotes are therefore replaced with single quotes, backslashes
/// are replaced with slashes, whitespace control characters become spaces, and
/// all other control characters are dropped.
#[must_use]
pub fn escape_nft_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push('\''),
            '\\' => out.push('/'),
            '\n' | '\r' | '\t' => out.push(' '),
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }
    out
}

/// Sanitize and truncate on a UTF-8 character boundary.
#[must_use]
pub fn escape_and_bound(value: &str, max_bytes: usize) -> String {
    let escaped = escape_nft_string(value);
    if escaped.len() <= max_bytes {
        return escaped;
    }
    let mut out = String::with_capacity(max_bytes);
    for ch in escaped.chars() {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralizes_quotes_and_backslashes() {
        let safe = escape_nft_string(r#"a"b\c"#);
        assert_eq!(safe, "a'b/c");
        assert!(!safe.contains('"'));
        assert!(!safe.contains('\\'));
    }

    #[test]
    fn newlines_become_spaces() {
        assert_eq!(escape_nft_string("a\nb"), "a b");
    }

    #[test]
    fn control_characters_are_dropped() {
        assert_eq!(escape_nft_string("a\u{1b}b"), "ab");
    }

    #[test]
    fn truncation_keeps_valid_utf8() {
        let bounded = escape_and_bound("café — über", 7);
        assert!(bounded.len() <= 7);
        assert!(bounded.as_str().is_char_boundary(bounded.len()));
    }

    #[test]
    fn truncation_never_leaves_unescaped_quote_or_backslash() {
        for max in [1, 2, 9, 10, 11, 191, 192] {
            let bounded = escape_and_bound(&"a\"\\".repeat(100), max);
            assert!(bounded.len() <= max);
            assert!(!bounded.contains('"'));
            assert!(!bounded.contains('\\'));
        }
    }
}
