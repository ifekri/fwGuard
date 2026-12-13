//! Read-only host discovery.
//!
//! The function performs only reads and read-only command probes. It never
//! builds an apply command, writes a file, or changes a firewall object.

use std::path::Path;

use fw_core::error::FwError;
use serde::{Deserialize, Serialize};

use crate::capability::{classify, CapabilityReport, ClassificationInput};
use crate::firewall::FirewallInventory;
use crate::interfaces::{merge_interface_names, parse_ip_addr, parse_proc_net_dev, InterfaceInfo};
use crate::nft_ruleset::parse_nft_json;
use crate::os_release::{parse_os_release, DistroFamily, OsRelease};
use crate::probe::ProbeSource;
use crate::runner::{CommandOutput, CommandRunner};
use crate::ss::{parse_ss, SocketFamily};
use crate::sshd::{parse_sshd_t, SshdConfig};

/// Candidate absolute paths for the nft executable.
pub const NFT_PATHS: &[&str] = &["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"];
/// Candidate absolute paths for ufw.
pub const UFW_PATHS: &[&str] = &["/usr/sbin/ufw", "/usr/bin/ufw"];
/// Candidate absolute paths for ip.
pub const IP_PATHS: &[&str] = &["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip"];
/// Candidate absolute paths for ss.
pub const SS_PATHS: &[&str] = &["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss"];
/// Candidate absolute paths for sshd.
pub const SSHD_PATHS: &[&str] = &["/usr/sbin/sshd", "/usr/bin/sshd"];
/// Candidate absolute paths for systemctl.
pub const SYSTEMCTL_PATHS: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
/// Candidate absolute paths for iptables.
pub const IPTABLES_PATHS: &[&str] = &["/usr/sbin/iptables", "/usr/bin/iptables", "/sbin/iptables"];

/// nftables availability and version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftInfo {
    /// Whether an nft executable was located.
    pub present: bool,
    /// Absolute path used for probes.
    pub path: Option<String>,
    /// Parsed version string.
    pub version: Option<String>,
}

/// One listening endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// `tcp` or `udp`.
    pub netid: String,
    /// Bind address text.
    pub address: String,
    /// Bind port.
    pub port: u16,
    /// Address family.
    pub family: SocketFamily,
    /// Process name, when evidence exists.
    pub process: Option<String>,
    /// Process ID, when evidence exists.
    pub pid: Option<u32>,
}

/// One established SSH session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSession {
    /// Local address.
    pub local_address: String,
    /// Local port.
    pub local_port: u16,
    /// Remote peer address.
    pub peer_address: String,
    /// Remote peer port.
    pub peer_port: u16,
}

/// Where SSH listener information came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshEvidence {
    /// Effective `sshd -T` output.
    SshdT,
    /// Inference from listening sockets owned by sshd.
    ListenerInference,
    /// No SSH evidence.
    None,
}

/// SSH configuration and sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshInfo {
    /// Effective listener configuration.
    pub config: SshdConfig,
    /// Established sessions.
    pub sessions: Vec<SshSession>,
    /// Evidence source for the listener configuration.
    pub evidence: SshEvidence,
}

/// Complete read-only host report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Generation time supplied by the caller.
    pub generated_at_utc: String,
    /// Parsed OS identity.
    pub os: OsRelease,
    /// Distro family.
    pub distro_family: DistroFamily,
    /// Kernel release.
    pub kernel: String,
    /// Host architecture.
    pub architecture: String,
    /// Whether container markers were found.
    pub container: bool,
    /// nftables availability.
    pub nft: NftInfo,
    /// Firewall ownership.
    pub firewall: FirewallInventory,
    /// Interfaces and addresses.
    pub interfaces: Vec<InterfaceInfo>,
    /// Listening endpoints.
    pub listeners: Vec<Listener>,
    /// SSH evidence.
    pub ssh: SshInfo,
    /// Capability classification.
    pub capability: CapabilityReport,
}

/// Inputs for one discovery run.
pub struct DiscoveryContext<'a> {
    /// Command runner.
    pub runner: &'a dyn CommandRunner,
    /// Read-only file source.
    pub probe: &'a dyn ProbeSource,
    /// Caller-supplied RFC 3339 UTC timestamp.
    pub generated_at_utc: &'a str,
}

/// Run read-only discovery. Missing probes degrade the report; they never mutate.
pub fn discover(context: &DiscoveryContext<'_>) -> Result<HostReport, FwError> {
    let os = read_first(context.probe, &["/etc/os-release", "/usr/lib/os-release"])
        .and_then(|text| parse_os_release(&text).ok())
        .unwrap_or_else(OsRelease::unknown);

    let kernel = read_first(context.probe, &["/proc/sys/kernel/osrelease"])
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            run_first_success(context.runner, &["/usr/bin/uname", "/bin/uname"], &["-r"])
                .map(|output| output.stdout.trim().to_owned())
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());

    let architecture =
        run_first_success(context.runner, &["/usr/bin/uname", "/bin/uname"], &["-m"])
            .map(|output| output.stdout.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_owned());

    let container = detect_container(context.probe);

    let (nft, ruleset_text, ruleset_probe_failed) = discover_nft(context);
    let mut firewall = ruleset_text
        .as_deref()
        .and_then(|text| parse_nft_json(text).ok())
        .map(|ruleset| FirewallInventory::from_ruleset(&ruleset))
        .unwrap_or_default();

    if let Some(output) = run_first_any(context.runner, UFW_PATHS, &["status"]) {
        if output.success() {
            firewall.apply_ufw(&output.stdout);
        }
    }
    let ufw_service = run_first_any(context.runner, SYSTEMCTL_PATHS, &["is-active", "ufw"])
        .map(|output| output.stdout.trim() == "active")
        .unwrap_or(false);
    firewall.apply_ufw_service(ufw_service);
    let firewalld = run_first_any(context.runner, SYSTEMCTL_PATHS, &["is-active", "firewalld"])
        .map(|output| output.stdout.trim() == "active")
        .unwrap_or(false);
    firewall.apply_firewalld(firewalld);
    let nftables_service =
        run_first_any(context.runner, SYSTEMCTL_PATHS, &["is-active", "nftables"])
            .map(|output| output.stdout.trim() == "active")
            .unwrap_or(false);
    firewall.apply_nftables_service(nftables_service);
    let nftables_boot_enabled = if nftables_service {
        Some(true)
    } else {
        run_first_any(context.runner, SYSTEMCTL_PATHS, &["is-enabled", "nftables"]).map(|output| {
            let state = output.stdout.trim();
            matches!(state, "enabled" | "enabled-runtime" | "linked")
        })
    };
    if let Some(output) = run_first_any(context.runner, IPTABLES_PATHS, &["-S"]) {
        if output.success() {
            firewall.apply_iptables(&output.stdout);
        }
    }
    firewall.detect_boot_loaders_with_nftables_enabled(context.probe, nftables_boot_enabled);

    let interfaces = discover_interfaces(context);
    let listeners = discover_listeners(context);
    let ssh = discover_ssh(context, &listeners);

    let capability = classify(&ClassificationInput {
        os: os.clone(),
        nft_present: nft.present,
        nft_version_parsed: nft.version.is_some(),
        nft_ruleset_probe_failed: ruleset_probe_failed,
        container,
        firewall: firewall.clone(),
        architecture: architecture.clone(),
    });

    Ok(HostReport {
        schema_version: 1,
        generated_at_utc: context.generated_at_utc.to_owned(),
        distro_family: os.family(),
        os,
        kernel,
        architecture,
        container,
        nft,
        firewall,
        interfaces,
        listeners,
        ssh,
        capability,
    })
}

fn discover_nft(context: &DiscoveryContext<'_>) -> (NftInfo, Option<String>, bool) {
    for path in NFT_PATHS {
        let Ok(output) = context.runner.run(Path::new(path), &["--version"]) else {
            continue;
        };
        if !output.success() {
            continue;
        }
        let version = parse_nft_version(&output.stdout);
        let (ruleset, probe_failed) = match context
            .runner
            .run(Path::new(path), &["-j", "list", "ruleset"])
        {
            Ok(out) if out.success() => (Some(out.stdout), false),
            Ok(_) => (None, true),
            Err(_) => (None, false),
        };
        return (
            NftInfo {
                present: true,
                path: Some((*path).to_owned()),
                version,
            },
            ruleset,
            probe_failed,
        );
    }
    (
        NftInfo {
            present: false,
            path: None,
            version: None,
        },
        None,
        false,
    )
}

fn discover_interfaces(context: &DiscoveryContext<'_>) -> Vec<InterfaceInfo> {
    let mut interfaces = run_first_success(context.runner, IP_PATHS, &["-o", "addr", "show"])
        .map(|output| parse_ip_addr(&output.stdout))
        .unwrap_or_default();
    let names = read_first(context.probe, &["/proc/net/dev"])
        .map(|text| parse_proc_net_dev(&text))
        .unwrap_or_default();
    interfaces = merge_interface_names(names, interfaces);
    interfaces
}

fn discover_listeners(context: &DiscoveryContext<'_>) -> Vec<Listener> {
    let Some(output) = run_first_success(context.runner, SS_PATHS, &["-H", "-tulpn"]) else {
        return Vec::new();
    };
    parse_ss(&output.stdout)
        .into_iter()
        .filter(|entry| entry.is_listening())
        .filter_map(|entry| {
            let port = entry.local.port?;
            Some(Listener {
                netid: entry.netid,
                address: entry.local.address,
                port,
                family: entry.local.family,
                process: entry.process.as_ref().map(|process| process.name.clone()),
                pid: entry.process.as_ref().and_then(|process| process.pid),
            })
        })
        .collect()
}

fn discover_ssh(context: &DiscoveryContext<'_>, listeners: &[Listener]) -> SshInfo {
    let sessions = run_first_success(context.runner, SS_PATHS, &["-H", "-tnp"])
        .map(|output| {
            parse_ss(&output.stdout)
                .into_iter()
                .filter(|entry| entry.state == "ESTAB" && entry.is_sshd())
                .filter_map(|entry| {
                    Some(SshSession {
                        local_address: entry.local.address,
                        local_port: entry.local.port?,
                        peer_address: entry.peer.address,
                        peer_port: entry.peer.port?,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if let Some(output) = run_first_success(context.runner, SSHD_PATHS, &["-T"]) {
        if let Ok(config) = parse_sshd_t(&output.stdout) {
            if !config.is_empty() {
                return SshInfo {
                    config,
                    sessions,
                    evidence: SshEvidence::SshdT,
                };
            }
        }
    }

    let ssh_listeners = listeners
        .iter()
        .filter(|listener| {
            listener
                .process
                .as_ref()
                .map(|process| process.contains("sshd"))
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    if ssh_listeners.is_empty() {
        return SshInfo {
            config: SshdConfig::default(),
            sessions,
            evidence: SshEvidence::None,
        };
    }
    let mut config = SshdConfig::default();
    for listener in ssh_listeners {
        config.ports.insert(listener.port);
        config
            .listen_addresses
            .push(format!("{}:{}", listener.address, listener.port));
    }
    SshInfo {
        config,
        sessions,
        evidence: SshEvidence::ListenerInference,
    }
}

fn detect_container(probe: &dyn ProbeSource) -> bool {
    if probe.exists(Path::new("/.dockerenv")) || probe.exists(Path::new("/run/.containerenv")) {
        return true;
    }
    let Some(cgroup) = read_first(probe, &["/proc/1/cgroup"]) else {
        return false;
    };
    let lower = cgroup.to_ascii_lowercase();
    ["docker", "lxc", "kubepods", "containerd", "podman"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn read_first(probe: &dyn ProbeSource, paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .find_map(|path| probe.read_file(Path::new(path)).ok())
}

fn run_first_success(
    runner: &dyn CommandRunner,
    programs: &[&str],
    args: &[&str],
) -> Option<CommandOutput> {
    for program in programs {
        if let Ok(output) = runner.run(Path::new(program), args) {
            if output.success() {
                return Some(output);
            }
        }
    }
    None
}

fn run_first_any(
    runner: &dyn CommandRunner,
    programs: &[&str],
    args: &[&str],
) -> Option<CommandOutput> {
    for program in programs {
        if let Ok(output) = runner.run(Path::new(program), args) {
            return Some(output);
        }
    }
    None
}

/// Return SSH daemon listener ports discovered from the host, defaulting to `[22]` if absent.
pub fn detected_ssh_ports(report: &HostReport) -> Vec<u16> {
    let mut ports: Vec<u16> = report
        .ssh
        .config
        .ports
        .iter()
        .copied()
        .filter(|p| *p > 0)
        .collect();
    if ports.is_empty() {
        ports.push(22);
    }
    ports
}

/// Return sorted non-loopback TCP ports currently bound by `fwguard-web`.
pub fn public_web_console_ports(report: &HostReport) -> Vec<u16> {
    let mut ports = Vec::new();
    for listener in &report.listeners {
        if listener.netid != "tcp" || listener.port == 0 {
            continue;
        }
        if listener.process.as_deref() != Some("fwguard-web") {
            continue;
        }
        let is_loopback = listener
            .address
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or_else(|_| listener.address == "localhost");
        if !is_loopback {
            ports.push(listener.port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Parse an `nft --version` string without assuming an exact release.
pub fn parse_nft_version(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let Some(rest) = token.strip_prefix('v') else {
            continue;
        };
        if rest.starts_with(|ch: char| ch.is_ascii_digit())
            && rest.contains('.')
            && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        {
            return Some(rest.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nft_version() {
        assert_eq!(
            parse_nft_version("nftables v1.0.2 (Lester Gooch)"),
            Some("1.0.2".to_owned())
        );
        assert_eq!(parse_nft_version("no version here"), None);
    }

    #[test]
    fn container_markers_are_detected() {
        use crate::testing::FakeProbeSource;
        let probe = FakeProbeSource::new().with_file("/proc/1/cgroup", "0::/docker/abc\n");
        assert!(detect_container(&probe));
        let clean = FakeProbeSource::new().with_file("/proc/1/cgroup", "0::/init.scope\n");
        assert!(!detect_container(&clean));
    }
}
