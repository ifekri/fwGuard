//! Linear-time, ReDoS-free OpenSSH log parser (`docs/08-DETECTION.md`).
//!
//! Security properties:
//! - **No regular expressions:** all parsing is linear `O(n)` slice scanning,
//!   eliminating catastrophic backtracking / ReDoS on hostile log input.
//! - **Process provenance:** accepts only `sshd`, `sshd-session`, or `sshd-auth`
//!   prefixes; ignores `systemd`, `sudo`, `logger`, and secondary `pam_unix` lines.
//! - **Anti-spoofing:** extracts the authoritative trailing `from <ip> port <p>`
//!   (or `<ip> port <p>` for preauth disconnects) from the right, so crafted
//!   usernames containing fake IP literals cannot frame innocent hosts.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use fw_core::addr::parse_ip;
use fw_core::redact::RedactedString;
use uuid::Uuid;

use crate::event::{AuthOutcome, Confidence, SecurityEvent};

/// Stable parser identifier for OpenSSH events.
pub const OPENSSH_PARSER_ID: &str = "openssh";
/// Maximum line length accepted by the parser.
pub const MAX_PARSE_LINE_BYTES: usize = 4096;
/// Maximum retained username hint length.
pub const MAX_ACCOUNT_HINT_BYTES: usize = 64;

const ALLOWED_PROCS: &[&str] = &["sshd", "sshd-session", "sshd-auth"];

/// Parse one OpenSSH log line into a normalized [`SecurityEvent`].
///
/// Returns `None` for benign/unrelated lines (e.g. `Server listening`, normal
/// disconnects, non-sshd daemons, `pam_unix` secondary lines, or malformed lines).
pub fn parse_openssh_line(
    line: &str,
    origin_source: &str,
    ingested_at_utc: DateTime<Utc>,
) -> Option<SecurityEvent> {
    if line.is_empty() || line.len() > MAX_PARSE_LINE_BYTES {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (occurred_at_utc, rest) = extract_timestamp(trimmed, ingested_at_utc);
    let message = extract_sshd_message(rest)?;

    // Ignore secondary PAM lines to avoid double-counting against sshd's own messages.
    if message.starts_with("pam_unix(") || message.starts_with("PAM ") {
        return None;
    }

    let parsed = parse_message(message)?;
    let fingerprint = format!(
        "sshd:{}:{}:{}",
        parsed.source_ip,
        parsed.remote_port.unwrap_or(0),
        occurred_at_utc.timestamp()
    );

    Some(SecurityEvent {
        event_id: Uuid::new_v4(),
        service: "sshd".to_owned(),
        parser_id: OPENSSH_PARSER_ID.to_owned(),
        origin_source: origin_source.to_owned(),
        occurred_at_utc,
        ingested_at_utc,
        source_ip: parsed.source_ip,
        remote_port: parsed.remote_port,
        account_hint: parsed
            .account
            .filter(|name| !name.is_empty())
            .map(|name| RedactedString::new(name, MAX_ACCOUNT_HINT_BYTES)),
        outcome: parsed.outcome,
        confidence: parsed.confidence,
        fingerprint,
    })
}

struct ParsedMessage<'a> {
    outcome: AuthOutcome,
    confidence: Confidence,
    source_ip: IpAddr,
    remote_port: Option<u16>,
    account: Option<&'a str>,
}

fn parse_message(msg: &str) -> Option<ParsedMessage<'_>> {
    if let Some(rest) = msg.strip_prefix("Failed password for ") {
        let (account, ip, port) = parse_user_from_ip_port(rest)?;
        return Some(ParsedMessage {
            outcome: AuthOutcome::FailedPassword,
            confidence: Confidence::High,
            source_ip: ip,
            remote_port: Some(port),
            account: Some(account),
        });
    }

    if let Some(rest) = msg.strip_prefix("Failed publickey for ") {
        let (account, ip, port) = parse_user_from_ip_port(rest)?;
        return Some(ParsedMessage {
            outcome: AuthOutcome::FailedPublicKey,
            confidence: Confidence::High,
            source_ip: ip,
            remote_port: Some(port),
            account: Some(account),
        });
    }

    if let Some(rest) = msg.strip_prefix("Invalid user ") {
        let (account, ip, port) = parse_user_from_ip_port(rest)?;
        return Some(ParsedMessage {
            outcome: AuthOutcome::InvalidUser,
            confidence: Confidence::High,
            source_ip: ip,
            remote_port: Some(port),
            account: Some(account),
        });
    }

    if let Some(rest) = msg.strip_prefix("error: maximum authentication attempts exceeded for ") {
        let (account, ip, port) = parse_user_from_ip_port(rest)?;
        return Some(ParsedMessage {
            outcome: AuthOutcome::MaxAuthAttempts,
            confidence: Confidence::High,
            source_ip: ip,
            remote_port: Some(port),
            account: Some(account),
        });
    }

    if let Some(rest) = msg
        .strip_prefix("Disconnecting authenticating user ")
        .or_else(|| msg.strip_prefix("Disconnecting invalid user "))
    {
        if rest.contains("Too many authentication failures") {
            let (account, ip, port) = parse_user_space_ip_port(rest)?;
            return Some(ParsedMessage {
                outcome: AuthOutcome::MaxAuthAttempts,
                confidence: Confidence::High,
                source_ip: ip,
                remote_port: Some(port),
                account: Some(account),
            });
        }
        return None;
    }

    if let Some(rest) = msg
        .strip_prefix("Connection closed by authenticating user ")
        .or_else(|| msg.strip_prefix("Connection closed by invalid user "))
    {
        if rest.contains("[preauth]") {
            let (account, ip, port) = parse_user_space_ip_port(rest)?;
            return Some(ParsedMessage {
                outcome: AuthOutcome::PreAuthDisconnect,
                confidence: Confidence::Medium,
                source_ip: ip,
                remote_port: Some(port),
                account: Some(account),
            });
        }
        return None;
    }

    if let Some(rest) = msg
        .strip_prefix("Accepted publickey for ")
        .or_else(|| msg.strip_prefix("Accepted password for "))
        .or_else(|| msg.strip_prefix("Accepted keyboard-interactive/pam for "))
    {
        let (account, ip, port) = parse_user_from_ip_port(rest)?;
        return Some(ParsedMessage {
            outcome: AuthOutcome::Accepted,
            confidence: Confidence::High,
            source_ip: ip,
            remote_port: Some(port),
            account: Some(account),
        });
    }

    None
}

/// Extract `(username, ip, port)` from `<[invalid user ]user> from <ip> port <p>...`
/// scanning from the RIGHT so spoofed `" from ... port ..."` inside usernames
/// cannot override the authoritative remote peer written by `sshd`.
fn parse_user_from_ip_port(text: &str) -> Option<(&str, IpAddr, u16)> {
    let port_pos = text.rfind(" port ")?;
    let after_port = &text[port_pos + 6..];
    let port = parse_leading_port(after_port)?;

    let before_port = &text[..port_pos];
    let from_pos = before_port.rfind(" from ")?;
    let ip_token = before_port[from_pos + 6..].trim();
    let ip = parse_ip(ip_token).ok()?;

    let user_part = before_port[..from_pos].trim();
    let account = user_part
        .strip_prefix("invalid user ")
        .unwrap_or(user_part)
        .trim();
    Some((account, ip, port))
}

/// Extract `(username, ip, port)` from `<user> <ip> port <p>...` (used by
/// `Connection closed by authenticating user` and `Disconnecting authenticating user`).
fn parse_user_space_ip_port(text: &str) -> Option<(&str, IpAddr, u16)> {
    let port_pos = text.rfind(" port ")?;
    let after_port = &text[port_pos + 6..];
    let port = parse_leading_port(after_port)?;

    let before_port = text[..port_pos].trim_end();
    let space_pos = before_port.rfind(' ')?;
    let ip_token = before_port[space_pos + 1..].trim();
    let ip = parse_ip(ip_token).ok()?;

    let account = before_port[..space_pos].trim();
    Some((account, ip, port))
}

fn parse_leading_port(text: &str) -> Option<u16> {
    let digits: String = text
        .trim_start()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    let port: u16 = digits.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

/// Extract an optional RFC 3339 / ISO-8601 prefix (journalctl `short-iso` and
/// modern rsyslog `/var/log/auth.log`), falling back to `ingested_at_utc`.
fn extract_timestamp(line: &str, fallback: DateTime<Utc>) -> (DateTime<Utc>, &str) {
    if let Some((first, rest)) = line.split_once(' ') {
        if first.len() >= 20 && first.contains('T') {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(first) {
                return (parsed.to_utc(), rest.trim_start());
            }
        }
    }
    (fallback, line)
}

/// Verify the syslog/journald unit prefix is an allowed OpenSSH daemon and
/// return the message text after `<proc>[<pid>]: `.
fn extract_sshd_message(line: &str) -> Option<&str> {
    let colon_pos = line.find(": ")?;
    let header = &line[..colon_pos];
    let message = line[colon_pos + 2..].trim();
    if message.is_empty() {
        return None;
    }
    let proc_token = header.split_whitespace().last()?;
    let proc_name = proc_token
        .split_once('[')
        .map(|(name, _)| name)
        .unwrap_or(proc_token);
    if ALLOWED_PROCS.contains(&proc_name) {
        Some(message)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
            .single()
            .unwrap()
    }

    #[test]
    fn parses_ubuntu_24_04_failed_password_and_invalid_user() {
        let line = "2026-12-11T12:01:02+00:00 srv2253247 sshd[780300]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2";
        let ev = parse_openssh_line(line, "journald", now()).expect("event");
        assert_eq!(ev.outcome, AuthOutcome::FailedPassword);
        assert_eq!(ev.source_ip.to_string(), "203.0.113.45");
        assert_eq!(ev.remote_port, Some(51234));
        assert_eq!(ev.account_hint.as_ref().map(|s| s.as_str()), Some("admin"));
        assert_eq!(ev.confidence, Confidence::High);

        let invalid = "2026-12-11T12:01:02+00:00 srv2253247 sshd-session[780300]: Invalid user admin from 203.0.113.45 port 51234";
        let ev2 = parse_openssh_line(invalid, "journald", now()).expect("invalid");
        assert_eq!(ev2.outcome, AuthOutcome::InvalidUser);
        // Same IP + port + second bucket => identical fingerprint for deduplication!
        assert_eq!(ev.fingerprint, ev2.fingerprint);
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_and_parses_native_ipv6() {
        let mapped = "2026-12-11T12:01:02+00:00 host sshd[10]: Failed password for root from ::ffff:198.51.100.7 port 44444 ssh2";
        let ev = parse_openssh_line(mapped, "journald", now()).expect("mapped");
        assert_eq!(ev.source_ip.to_string(), "198.51.100.7");

        let v6 = "2026-12-11T12:01:02+00:00 host sshd[10]: Failed publickey for root from 2001:db8:bad::9 port 44445 ssh2";
        let ev6 = parse_openssh_line(v6, "journald", now()).expect("v6");
        assert_eq!(ev6.source_ip.to_string(), "2001:db8:bad::9");
        assert_eq!(ev6.outcome, AuthOutcome::FailedPublicKey);
    }

    #[test]
    fn adversarial_spoofed_ip_in_username_cannot_frame_victim() {
        let line = "2026-12-11T12:02:00+00:00 host sshd[42]: Failed password for invalid user root from 8.8.8.8 port 9999 from 203.0.113.77 port 54321 ssh2";
        let ev = parse_openssh_line(line, "journald", now()).expect("parsed");
        assert_eq!(ev.source_ip.to_string(), "203.0.113.77");
        assert_eq!(ev.remote_port, Some(54321));
    }

    #[test]
    fn non_sshd_process_spoofing_is_rejected() {
        let spoof = "2026-12-11T12:02:00+00:00 host logger[999]: Failed password for root from 203.0.113.9 port 12345 ssh2";
        assert!(parse_openssh_line(spoof, "journald", now()).is_none());
    }

    #[test]
    fn benign_ubuntu_lines_are_ignored_or_informational() {
        let normal_close = "2026-12-11T12:21:31+00:00 srv2253247 sshd[779619]: Connection closed by 198.51.100.42 port 53426";
        assert!(parse_openssh_line(normal_close, "journald", now()).is_none());

        let pam = "2026-12-11T12:21:32+00:00 srv2253247 sshd[779620]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.9";
        assert!(parse_openssh_line(pam, "journald", now()).is_none());

        let accepted = "2026-12-11T12:24:37+00:00 srv2253247 sshd[780300]: Accepted publickey for mmdrza from 198.51.100.42 port 62533 ssh2: ED25519 SHA256:abc";
        let ev = parse_openssh_line(accepted, "journald", now()).expect("accepted");
        assert_eq!(ev.outcome, AuthOutcome::Accepted);
        assert!(!ev.outcome.is_failure());
    }

    #[test]
    fn preauth_disconnect_and_max_attempts_are_detected() {
        let preauth = "2026-12-11T12:05:00+00:00 host sshd[55]: Connection closed by authenticating user root 203.0.113.88 port 60001 [preauth]";
        let ev = parse_openssh_line(preauth, "journald", now()).expect("preauth");
        assert_eq!(ev.outcome, AuthOutcome::PreAuthDisconnect);
        assert_eq!(ev.source_ip.to_string(), "203.0.113.88");

        let disc = "2026-12-11T12:05:01+00:00 host sshd[55]: Disconnecting authenticating user root 203.0.113.88 port 60002: Too many authentication failures [preauth]";
        let ev2 = parse_openssh_line(disc, "journald", now()).expect("disc");
        assert_eq!(ev2.outcome, AuthOutcome::MaxAuthAttempts);
        assert_eq!(ev2.source_ip.to_string(), "203.0.113.88");
    }

    #[test]
    fn oversized_and_malformed_lines_never_panic() {
        let huge = "a".repeat(MAX_PARSE_LINE_BYTES + 100);
        assert!(parse_openssh_line(&huge, "fixture", now()).is_none());
        for bad in [
            "",
            "   ",
            "sshd[1]: Failed password for root from not-an-ip port 22 ssh2",
            "sshd[1]: Failed password for root from 203.0.113.1 port 0 ssh2",
            "sshd[1]: Failed password for root from fe80::1%eth0 port 22 ssh2",
        ] {
            assert!(parse_openssh_line(bad, "fixture", now()).is_none());
        }
    }
}
