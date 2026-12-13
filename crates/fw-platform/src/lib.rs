//! Read-only Linux host discovery for FWGuard.
//!
//! This crate answers "what is true about this host?" without mutating it. It
//! contains no apply path, no privilege escalation and no daemon socket.

pub mod capability;
pub mod discovery;
pub mod firewall;
pub mod interfaces;
pub mod nft_ruleset;
pub mod os_release;
pub mod probe;
pub mod runner;
pub mod ss;
pub mod sshd;
pub mod testing;
pub mod web_endpoint;

pub use capability::{
    classify, CapabilityReport, ClassificationInput, PlatformTier, Reason, ReasonCode,
    ReasonSeverity, SupportState,
};
pub use discovery::{
    detected_ssh_ports, discover, public_web_console_ports, DiscoveryContext, HostReport, Listener,
    NftInfo, SshEvidence, SshInfo, SshSession,
};
pub use firewall::{ChainRef, FirewallInventory, FirewallOwner, OwnerKind};
pub use interfaces::{
    format_url_host, is_virtual_bridge_or_loopback_iface, rank_reachable_host_ips,
    InterfaceAddress, InterfaceInfo,
};
pub use nft_ruleset::{NftChain, NftRuleset, NftTable, MANAGED_TABLE_PREFIX};
pub use os_release::{parse_os_release, DistroFamily, OsRelease};
pub use probe::{ProbeSource, RealProbeSource};
pub use runner::{CommandOutput, CommandRunner, RealCommandRunner};
pub use ss::{parse_ss, SocketEndpoint, SocketEntry, SocketFamily, SocketProcess};
pub use sshd::{parse_sshd_t, SshdConfig};
pub use web_endpoint::{
    build_web_access_urls, inspect_web_service_binding, parse_web_service_unit, WebAccessUrls,
    WebConsoleBinding, DEFAULT_WEB_PORT,
};
