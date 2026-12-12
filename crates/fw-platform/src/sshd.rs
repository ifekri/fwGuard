//! Parser for advisory `sshd -T` output.

use std::collections::BTreeSet;

use fw_core::error::{ErrorCode, FwError};
use serde::{Deserialize, Serialize};

/// Effective SSH listener configuration reported by `sshd -T`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshdConfig {
    /// Configured ports. Empty means the daemon default was not stated.
    pub ports: BTreeSet<u16>,
    /// Configured listen addresses.
    pub listen_addresses: Vec<String>,
}

impl SshdConfig {
    /// Whether any listener information was obtained.
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty() && self.listen_addresses.is_empty()
    }
}

/// Parse `sshd -T` output. Unknown keys are ignored.
pub fn parse_sshd_t(text: &str) -> Result<SshdConfig, FwError> {
    let mut config = SshdConfig::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        match key {
            "port" => {
                let Some(value) = parts.next() else {
                    continue;
                };
                let port: u16 = value.parse().map_err(|_| {
                    FwError::new(ErrorCode::InvalidArgument, "sshd reported an invalid port")
                })?;
                if port == 0 {
                    return Err(FwError::new(
                        ErrorCode::InvalidArgument,
                        "sshd reported port zero",
                    ));
                }
                config.ports.insert(port);
            }
            "listenaddress" => {
                let Some(value) = parts.next() else {
                    continue;
                };
                if value.len() > 64 || value.chars().any(char::is_control) {
                    return Err(FwError::new(
                        ErrorCode::InvalidArgument,
                        "sshd listen address is invalid",
                    ));
                }
                config.listen_addresses.push(value.to_owned());
            }
            _ => {}
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nonstandard_port_and_dual_stack_addresses() {
        let config = parse_sshd_t(
            "port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\npermitrootlogin no\n",
        )
        .expect("parse");
        assert!(config.ports.contains(&2222));
        assert_eq!(config.listen_addresses.len(), 2);
        assert!(!config.is_empty());
    }

    #[test]
    fn empty_output_is_empty_config() {
        let config = parse_sshd_t("").expect("parse");
        assert!(config.is_empty());
    }

    #[test]
    fn invalid_port_is_rejected() {
        assert!(parse_sshd_t("port not-a-port\n").is_err());
        assert!(parse_sshd_t("port 0\n").is_err());
    }

    #[test]
    fn control_characters_in_address_are_rejected() {
        assert!(parse_sshd_t("listenaddress bad\u{1b}value\n").is_err());
    }

    #[test]
    fn multiple_ports_are_collected() {
        let config = parse_sshd_t("port 22\nport 2222\n").expect("parse");
        assert_eq!(config.ports.len(), 2);
    }
}
