//! Parser for `ss -H -tulpn` and `ss -H -tnp` output.

use fw_core::error::{ErrorCode, FwError};
use serde::{Deserialize, Serialize};

/// Address family reported by a socket line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
    /// Wildcard, family not stated by `ss`.
    Any,
}

/// Parsed endpoint text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEndpoint {
    /// Address text as shown by `ss`, with brackets and zone suffix removed.
    pub address: String,
    /// Port, when present.
    pub port: Option<u16>,
    /// Address family.
    pub family: SocketFamily,
    /// IPv6 zone/scope suffix, when present.
    pub scope: Option<String>,
}

/// Process identity attached to a socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketProcess {
    /// Executable name.
    pub name: String,
    /// Process ID, when stated.
    pub pid: Option<u32>,
}

/// One parsed socket line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEntry {
    /// `tcp` or `udp`.
    pub netid: String,
    /// Socket state such as `LISTEN` or `ESTAB`.
    pub state: String,
    /// Local endpoint.
    pub local: SocketEndpoint,
    /// Peer endpoint.
    pub peer: SocketEndpoint,
    /// Process, when `-p` supplied it and the caller had permission.
    pub process: Option<SocketProcess>,
}

impl SocketEntry {
    /// Whether this is a listening socket.
    pub fn is_listening(&self) -> bool {
        self.state == "LISTEN" || self.state == "UNCONN"
    }

    /// Whether the attached process name looks like OpenSSH.
    pub fn is_sshd(&self) -> bool {
        self.process
            .as_ref()
            .map(|process| process.name.contains("sshd"))
            .unwrap_or(false)
    }
}

/// Parse `ss` output (both `ss -H -tulpn` with a `Netid` column and `ss -H -tnp`
/// without a `Netid` column). Malformed lines are skipped, never fatal.
pub fn parse_ss(text: &str) -> Vec<SocketEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Netid") || line.starts_with("State") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let first = tokens[0].to_ascii_lowercase();
        let (netid, state, local_idx, peer_idx, proc_idx) = if first == "tcp" || first == "udp" {
            if tokens.len() < 6 {
                continue;
            }
            (first, tokens[1].to_ascii_uppercase(), 4, 5, 6)
        } else if is_socket_state(tokens[0]) {
            if tokens.len() < 5 {
                continue;
            }
            let state = tokens[0].to_ascii_uppercase();
            let netid = if state == "UNCONN" {
                "udp".to_owned()
            } else {
                "tcp".to_owned()
            };
            (netid, state, 3, 4, 5)
        } else {
            continue;
        };
        let Some(local) = parse_endpoint(tokens[local_idx]) else {
            continue;
        };
        let Some(peer) = parse_endpoint(tokens[peer_idx]) else {
            continue;
        };
        let process = if tokens.len() > proc_idx {
            parse_process(tokens[proc_idx]).or_else(|| parse_process(&tokens[proc_idx..].join(" ")))
        } else {
            None
        };
        entries.push(SocketEntry {
            netid,
            state,
            local,
            peer,
            process,
        });
    }
    entries
}

fn is_socket_state(token: &str) -> bool {
    matches!(
        token.to_ascii_uppercase().as_str(),
        "ESTAB"
            | "LISTEN"
            | "UNCONN"
            | "SYN-SENT"
            | "SYN-RECV"
            | "FIN-WAIT-1"
            | "FIN-WAIT-2"
            | "TIME-WAIT"
            | "CLOSE-WAIT"
            | "LAST-ACK"
            | "CLOSING"
            | "CLOSE"
    )
}

/// Parse one `address:port` endpoint.
pub fn parse_endpoint(value: &str) -> Option<SocketEndpoint> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (address_part, port_part) = value.rsplit_once(':')?;
    let port = if port_part == "*" {
        None
    } else {
        Some(port_part.parse::<u16>().ok()?)
    };
    let address_part = address_part.trim();
    let address_part = address_part
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(address_part);
    let (address, scope) = match address_part.split_once('%') {
        Some((address, scope)) => (address, Some(scope.to_owned())),
        None => (address_part, None),
    };
    if address.is_empty() {
        return None;
    }
    let family = if address == "*" {
        SocketFamily::Any
    } else if address.contains(':') {
        SocketFamily::V6
    } else if address.contains('.') {
        SocketFamily::V4
    } else {
        SocketFamily::Any
    };
    Some(SocketEndpoint {
        address: address.to_owned(),
        port,
        family,
        scope,
    })
}

fn parse_process(value: &str) -> Option<SocketProcess> {
    let marker = value.find("((\"")?;
    let rest = &value[marker + 3..];
    let end = rest.find('"')?;
    let name = &rest[..end];
    if name.is_empty() {
        return None;
    }
    let after_name = &rest[end..];
    let pid = after_name.split("pid=").nth(1).and_then(|tail| {
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    Some(SocketProcess {
        name: name.to_owned(),
        pid,
    })
}

/// Validate a listener port parsed from a probe.
pub fn validate_port(port: Option<u16>) -> Result<u16, FwError> {
    port.ok_or_else(|| FwError::new(ErrorCode::InvalidArgument, "socket port is missing"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTENERS: &str = r#"
tcp   LISTEN 0      4096         0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      4096            [::]:2222           [::]:*    users:(("sshd",pid=812,fd=4))
udp   UNCONN 0      0            127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=611,fd=13))
tcp   LISTEN 0      511          127.0.0.1:631       0.0.0.0:*
"#;

    #[test]
    fn parses_ipv4_and_ipv6_listeners() {
        let entries = parse_ss(LISTENERS);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].local.address, "0.0.0.0");
        assert_eq!(entries[0].local.port, Some(22));
        assert_eq!(entries[0].local.family, SocketFamily::V4);
        assert_eq!(entries[1].local.address, "::");
        assert_eq!(entries[1].local.port, Some(2222));
        assert_eq!(entries[1].local.family, SocketFamily::V6);
        assert!(entries[1].is_sshd());
    }

    #[test]
    fn parses_udp_and_zone_scope() {
        let entries = parse_ss(LISTENERS);
        let udp = entries
            .iter()
            .find(|entry| entry.netid == "udp")
            .expect("udp");
        assert_eq!(udp.local.address, "127.0.0.53");
        assert_eq!(udp.local.scope.as_deref(), Some("lo"));
        assert_eq!(udp.local.port, Some(53));
    }

    #[test]
    fn missing_process_is_not_fatal() {
        let entries = parse_ss(LISTENERS);
        let last = entries.last().expect("entry");
        assert!(last.process.is_none());
        assert!(!last.is_sshd());
    }

    #[test]
    fn established_session_is_parsed() {
        let text = r#"tcp   ESTAB  0      0      192.0.2.10:2222    203.0.113.42:51000    users:(("sshd",pid=900,fd=5))"#;
        let entries = parse_ss(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].state, "ESTAB");
        assert_eq!(entries[0].peer.address, "203.0.113.42");
        assert_eq!(entries[0].peer.port, Some(51000));
    }

    #[test]
    fn malformed_lines_are_skipped() {
        assert!(parse_ss("garbage\n\ntcp LISTEN\n").is_empty());
    }

    #[test]
    fn endpoint_without_port_is_rejected() {
        assert!(parse_endpoint("0.0.0.0").is_none());
    }

    #[test]
    fn wildcard_family_is_any() {
        let endpoint = parse_endpoint("*:22").expect("endpoint");
        assert_eq!(endpoint.family, SocketFamily::Any);
        assert_eq!(endpoint.port, Some(22));
    }

    #[test]
    fn parses_real_linux_ss_tnp_without_netid_column() {
        let text = r#"ESTAB 0      1500   2.25.126.79:9631 213.134.12.26:62533 users:(("sshd",pid=780387,fd=4),("sshd",pid=780300,fd=4))
ESTAB 0      564    2.25.126.79:9631 213.134.12.26:62534
"#;
        let entries = parse_ss(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].netid, "tcp");
        assert_eq!(entries[0].state, "ESTAB");
        assert_eq!(entries[0].local.port, Some(9631));
        assert_eq!(entries[0].peer.address, "213.134.12.26");
        assert_eq!(entries[0].peer.port, Some(62533));
        assert!(entries[0].is_sshd());
        assert!(entries[1].process.is_none());
    }

    #[test]
    fn five_token_line_with_netid_does_not_panic() {
        assert!(parse_ss("tcp LISTEN 0 0 0.0.0.0:22\n").is_empty());
    }
}
