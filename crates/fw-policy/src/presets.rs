//! Curated, beginner-friendly server firewall presets.
//!
//! Each preset produces a deterministic, validated [`PolicyDocument`] tailored
//! to the host's discovered SSH ports and active management peers so an operator
//! can defend a newly provisioned server immediately without risking SSH lockout.

use fw_core::addr::IpNetValue;
use fw_core::domain::{
    Action, AddressSelection, Direction, EntrySource, IpEntryAction, PolicyMode, PriorityTier,
    Protocol,
};
use fw_core::error::FwError;
use fw_core::ids::{EntryId, RuleId};
use fw_core::ports::{PortRange, PortSet};
use fw_core::redact::RedactedString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    DefaultInput, EntryScope, IpEntry, PolicyDocument, PolicyRule, POLICY_SCHEMA_VERSION,
};

/// Built-in server protection profile identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresetId {
    /// Read-only inspection without changing kernel filtering.
    Observe,
    /// Hardened SSH-only host: drops all other unsolicited inbound traffic.
    SshShield,
    /// Standard web server: SSH plus HTTP (80), HTTPS (443 TCP) and HTTP/3 (443 UDP).
    WebServer,
    /// Strict TLS-only API/web server: SSH plus HTTPS (443 TCP).
    WebTlsOnly,
    /// Mail and web host: SSH, HTTP/HTTPS, SMTP/Submission and IMAPS.
    MailServer,
}

impl PresetId {
    /// All built-in presets in recommended onboarding order.
    pub const ALL: [PresetId; 5] = [
        PresetId::Observe,
        PresetId::SshShield,
        PresetId::WebServer,
        PresetId::WebTlsOnly,
        PresetId::MailServer,
    ];

    /// Stable CLI/API identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::SshShield => "ssh-shield",
            Self::WebServer => "web-server",
            Self::WebTlsOnly => "web-tls-only",
            Self::MailServer => "mail-server",
        }
    }

    /// Parse a preset identifier case-insensitively.
    pub fn parse(value: &str) -> Result<Self, FwError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "observe" => Ok(Self::Observe),
            "ssh-shield" | "ssh-only" | "ssh" => Ok(Self::SshShield),
            "web-server" | "web" => Ok(Self::WebServer),
            "web-tls-only" | "https-only" | "tls" => Ok(Self::WebTlsOnly),
            "mail-server" | "mail" => Ok(Self::MailServer),
            _ => Err(FwError::invalid(
                "preset",
                "expected observe, ssh-shield, web-server, web-tls-only or mail-server",
            )),
        }
    }

    /// Structured metadata for CLI, TUI and Web UI presentation.
    pub const fn metadata(self) -> PresetMetadata {
        match self {
            Self::Observe => PresetMetadata {
                id: Self::Observe,
                name: "Observe Only",
                summary: "Inspect host traffic, listeners and threats without altering firewall rules.",
                intended_for: "First-time audit or hosts with an existing firewall manager.",
                default_input: DefaultInput::PreserveExisting,
                icon: "eye",
            },
            Self::SshShield => PresetMetadata {
                id: Self::SshShield,
                name: "SSH Shield",
                summary: "Blocks all unsolicited inbound ports except your verified SSH port and active management path.",
                intended_for: "Fresh VPS, bastion hosts, database nodes and internal servers.",
                default_input: DefaultInput::Drop,
                icon: "shield",
            },
            Self::WebServer => PresetMetadata {
                id: Self::WebServer,
                name: "Web Server",
                summary: "Protects SSH and exposes only HTTP (80), HTTPS (443) and HTTP/3 (443/udp); drops everything else.",
                intended_for: "Nginx, Caddy, Apache, reverse proxies and public web apps.",
                default_input: DefaultInput::Drop,
                icon: "globe",
            },
            Self::WebTlsOnly => PresetMetadata {
                id: Self::WebTlsOnly,
                name: "Strict HTTPS / API",
                summary: "Protects SSH and exposes only HTTPS (443/tcp); blocks cleartext HTTP and all other ports.",
                intended_for: "TLS-terminated APIs, microservices and hardened web endpoints.",
                default_input: DefaultInput::Drop,
                icon: "lock",
            },
            Self::MailServer => PresetMetadata {
                id: Self::MailServer,
                name: "Mail & Web Server",
                summary: "Protects SSH and exposes HTTP/HTTPS plus SMTP (25), SMTPS (465), Submission (587) and IMAPS (993).",
                intended_for: "Self-hosted mail servers (Postfix/Dovecot) with webmail or ACME.",
                default_input: DefaultInput::Drop,
                icon: "mail",
            },
        }
    }
}

/// Presentation metadata for one built-in preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetMetadata {
    /// Machine identifier.
    pub id: PresetId,
    /// Human-readable title.
    pub name: &'static str,
    /// One-sentence explanation of what the preset does.
    pub summary: &'static str,
    /// Recommended server roles.
    pub intended_for: &'static str,
    /// Resulting chain default input policy.
    pub default_input: DefaultInput,
    /// Semantic vector icon identifier (never an emoji).
    pub icon: &'static str,
}

/// Host-specific inputs used to materialize a preset safely.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresetContext {
    /// Verified SSH listener ports discovered from the host (defaults to `[22]` when empty).
    pub ssh_ports: Vec<u16>,
    /// Active SSH peer addresses or emergency admin networks to mark protected.
    pub protected_peers: Vec<IpNetValue>,
    /// When true, SSH is allowed ONLY from `protected_peers` (requires non-empty `protected_peers`).
    pub restrict_ssh_to_protected_peers: bool,
    /// Non-loopback TCP ports bound by `fwguard-web` so enforcing profiles keep the Web UI reachable.
    pub web_console_ports: Vec<u16>,
}

impl PresetContext {
    fn effective_ssh_ports(&self) -> Result<PortSet, FwError> {
        let mut ports = self.ssh_ports.clone();
        if ports.is_empty() {
            ports.push(22);
        }
        let mut ranges = Vec::with_capacity(ports.len());
        for port in ports {
            ranges.push(PortRange::new(port, port)?);
        }
        PortSet::from_ranges(ranges)
    }
}

/// Build a canonical, validated [`PolicyDocument`] for the chosen preset.
pub fn build_preset(id: PresetId, ctx: &PresetContext) -> Result<PolicyDocument, FwError> {
    if ctx.restrict_ssh_to_protected_peers && ctx.protected_peers.is_empty() {
        return Err(FwError::invalid(
            "protected_peers",
            "restricting SSH to protected peers requires at least one known management address",
        ));
    }

    if id == PresetId::Observe {
        return Ok(PolicyDocument {
            schema_version: POLICY_SCHEMA_VERSION,
            mode: PolicyMode::Observe,
            default_input: DefaultInput::PreserveExisting,
            rules: Vec::new(),
            ip_entries: Vec::new(),
        });
    }

    let ssh_ports = ctx.effective_ssh_ports()?;
    let mut rules = Vec::new();
    let mut ip_entries = Vec::new();

    // Active management peers always receive a protected management exception so
    // an admin cannot be locked out by automatic bans or explicit denies.
    if !ctx.protected_peers.is_empty() {
        let mut peers = ctx.protected_peers.clone();
        peers.sort();
        peers.dedup();
        rules.push(PolicyRule {
            id: preset_rule_id(id, "protected-ssh-peers"),
            enabled: true,
            direction: Direction::Input,
            family: AddressSelection::Both,
            interface: None,
            src: peers.clone(),
            dst: Vec::new(),
            protocol: Protocol::Tcp,
            dst_ports: ssh_ports.clone(),
            src_ports: PortSet::default(),
            action: Action::Accept,
            priority: PriorityTier::ProtectedManagement,
            comment: RedactedString::comment("protected active SSH management peer"),
            protected: true,
        });
        for peer in peers {
            ip_entries.push(IpEntry {
                id: preset_entry_id(id, &peer.canonical()),
                network: peer,
                action: IpEntryAction::Ignore,
                scope: EntryScope::Input,
                source: EntrySource::Manual,
                source_reference: Some(format!("preset:{}", id.as_str())),
                reason: RedactedString::comment("protected management peer exempt from auto-ban"),
                expires_at_utc: None,
                protected: true,
            });
        }
    }

    if !ctx.restrict_ssh_to_protected_peers {
        rules.push(PolicyRule {
            id: preset_rule_id(id, "ssh-access"),
            enabled: true,
            direction: Direction::Input,
            family: AddressSelection::Both,
            interface: None,
            src: Vec::new(),
            dst: Vec::new(),
            protocol: Protocol::Tcp,
            dst_ports: ssh_ports,
            src_ports: PortSet::default(),
            action: Action::Accept,
            priority: PriorityTier::ServiceAllow,
            comment: RedactedString::comment("SSH remote administration"),
            protected: false,
        });
    }

    match id {
        PresetId::Observe | PresetId::SshShield => {}
        PresetId::WebServer => {
            rules.push(service_tcp_rule(
                id,
                "web-http-https",
                "80,443",
                "HTTP and HTTPS web traffic",
            )?);
            rules.push(service_udp_rule(
                id,
                "web-http3",
                "443",
                "HTTP/3 QUIC web traffic",
            )?);
        }
        PresetId::WebTlsOnly => {
            rules.push(service_tcp_rule(
                id,
                "web-https-only",
                "443",
                "Strict HTTPS TLS traffic",
            )?);
        }
        PresetId::MailServer => {
            rules.push(service_tcp_rule(
                id,
                "mail-web",
                "80,443",
                "Webmail and ACME HTTP/HTTPS",
            )?);
            rules.push(service_tcp_rule(
                id,
                "mail-smtp-imap",
                "25,465,587,993",
                "SMTP, SMTPS, Submission and IMAPS",
            )?);
        }
    }

    if !ctx.web_console_ports.is_empty() {
        let mut web_ports = ctx.web_console_ports.clone();
        web_ports.retain(|p| *p > 0);
        web_ports.sort_unstable();
        web_ports.dedup();
        if !web_ports.is_empty() {
            let mut ranges = Vec::with_capacity(web_ports.len());
            for port in web_ports {
                ranges.push(PortRange::new(port, port)?);
            }
            rules.push(PolicyRule {
                id: preset_rule_id(id, "web-console"),
                enabled: true,
                direction: Direction::Input,
                family: AddressSelection::Both,
                interface: None,
                src: Vec::new(),
                dst: Vec::new(),
                protocol: Protocol::Tcp,
                dst_ports: PortSet::from_ranges(ranges)?,
                src_ports: PortSet::default(),
                action: Action::Accept,
                priority: PriorityTier::ProtectedManagement,
                comment: RedactedString::comment("FWGuard HTTPS Web Console"),
                protected: true,
            });
        }
    }

    let doc = PolicyDocument {
        schema_version: POLICY_SCHEMA_VERSION,
        mode: PolicyMode::Enforcing,
        default_input: DefaultInput::Drop,
        rules,
        ip_entries,
    };
    doc.validate_phase1()?;
    Ok(doc.canonicalized())
}

fn service_tcp_rule(
    preset: PresetId,
    slug: &str,
    ports: &str,
    comment: &str,
) -> Result<PolicyRule, FwError> {
    Ok(PolicyRule {
        id: preset_rule_id(preset, slug),
        enabled: true,
        direction: Direction::Input,
        family: AddressSelection::Both,
        interface: None,
        src: Vec::new(),
        dst: Vec::new(),
        protocol: Protocol::Tcp,
        dst_ports: PortSet::parse_list(ports)?,
        src_ports: PortSet::default(),
        action: Action::Accept,
        priority: PriorityTier::ServiceAllow,
        comment: RedactedString::comment(comment),
        protected: false,
    })
}

fn service_udp_rule(
    preset: PresetId,
    slug: &str,
    ports: &str,
    comment: &str,
) -> Result<PolicyRule, FwError> {
    Ok(PolicyRule {
        id: preset_rule_id(preset, slug),
        enabled: true,
        direction: Direction::Input,
        family: AddressSelection::Both,
        interface: None,
        src: Vec::new(),
        dst: Vec::new(),
        protocol: Protocol::Udp,
        dst_ports: PortSet::parse_list(ports)?,
        src_ports: PortSet::default(),
        action: Action::Accept,
        priority: PriorityTier::ServiceAllow,
        comment: RedactedString::comment(comment),
        protected: false,
    })
}

fn preset_rule_id(preset: PresetId, slug: &str) -> RuleId {
    let key = format!("fwguard:preset:{}:rule:{slug}", preset.as_str());
    RuleId::from_uuid(Uuid::new_v5(&Uuid::NAMESPACE_OID, key.as_bytes()))
}

fn preset_entry_id(preset: PresetId, slug: &str) -> EntryId {
    let key = format!("fwguard:preset:{}:entry:{slug}", preset.as_str());
    EntryId::from_uuid(Uuid::new_v5(&Uuid::NAMESPACE_OID, key.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_core::addr::parse_cidr;

    #[test]
    fn every_preset_builds_deterministically() {
        let ctx = PresetContext {
            ssh_ports: vec![9631],
            protected_peers: vec![parse_cidr("213.134.12.26").expect("ip")],
            restrict_ssh_to_protected_peers: false,
            ..PresetContext::default()
        };
        for id in PresetId::ALL {
            let first = build_preset(id, &ctx).expect("first");
            let second = build_preset(id, &ctx).expect("second");
            assert_eq!(first, second);
            assert_eq!(
                first.content_hash().expect("h1"),
                second.content_hash().expect("h2")
            );
        }
    }

    #[test]
    fn ssh_shield_uses_nonstandard_port_and_protects_peer() {
        let ctx = PresetContext {
            ssh_ports: vec![9631],
            protected_peers: vec![parse_cidr("213.134.12.26").expect("ip")],
            restrict_ssh_to_protected_peers: false,
            ..PresetContext::default()
        };
        let doc = build_preset(PresetId::SshShield, &ctx).expect("build");
        assert_eq!(doc.default_input, DefaultInput::Drop);
        assert!(doc
            .rules
            .iter()
            .any(|rule| rule.protected && rule.dst_ports.contains(9631)));
        assert!(doc
            .ip_entries
            .iter()
            .any(|entry| entry.protected && entry.action == IpEntryAction::Ignore));
    }

    #[test]
    fn restricting_ssh_without_peers_fails_closed() {
        let ctx = PresetContext {
            ssh_ports: vec![22],
            protected_peers: vec![],
            restrict_ssh_to_protected_peers: true,
            ..PresetContext::default()
        };
        assert!(build_preset(PresetId::SshShield, &ctx).is_err());
    }

    #[test]
    fn web_server_exposes_80_and_443_tcp_and_443_udp() {
        let doc = build_preset(PresetId::WebServer, &PresetContext::default()).expect("web");
        assert!(doc.rules.iter().any(|r| r.protocol == Protocol::Tcp
            && r.dst_ports.contains(80)
            && r.dst_ports.contains(443)));
        assert!(doc
            .rules
            .iter()
            .any(|r| r.protocol == Protocol::Udp && r.dst_ports.contains(443)));
    }

    #[test]
    fn enforcing_presets_preserve_active_public_web_console_port() {
        let ctx = PresetContext {
            ssh_ports: vec![9631],
            web_console_ports: vec![8448],
            ..PresetContext::default()
        };
        let doc = build_preset(PresetId::SshShield, &ctx).expect("ssh shield with web");
        assert!(doc
            .rules
            .iter()
            .any(|r| { r.protocol == Protocol::Tcp && r.dst_ports.contains(8448) && r.protected }));
    }
}
