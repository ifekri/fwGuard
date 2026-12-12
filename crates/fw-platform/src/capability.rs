//! Host support classification with explicit reason codes.
//!
//! The verdict is conservative: missing evidence never becomes "supported".
//! Tier A means a validated release cell; Tier B means a declared target that
//! still needs matrix evidence. Phase 0/1 makes no Tier A claim.

use serde::{Deserialize, Serialize};

use crate::firewall::FirewallInventory;
use crate::os_release::{DistroFamily, OsRelease};

/// User-visible support state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportState {
    /// Read-write operation may be considered after later-phase preflight.
    Supported,
    /// Inspection and planning only.
    ObserveOnly,
    /// A specific active owner may invalidate semantics.
    Conflict,
    /// Filtering may work but a subsystem is limited.
    Degraded,
    /// A mandatory host capability is missing.
    Unsupported,
}

/// Compatibility evidence tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformTier {
    /// Validated release cell.
    TierA,
    /// Declared target that still needs matrix evidence.
    TierB,
    /// No declared support.
    Unverified,
}

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasonSeverity {
    /// Informational.
    Info,
    /// Operator attention recommended.
    Warning,
    /// Blocks the claimed operation.
    Critical,
}

/// Stable reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    /// Host is within a declared target family.
    Supported,
    /// Read-only inspection is possible.
    ObserveOnly,
    /// Another active owner exists.
    IncompatibleOwner,
    /// A boot-time loader may rewrite or flush rules.
    UnknownLayout,
    /// Container markers were detected.
    ContainerUnsupported,
    /// The nft executable or version is missing.
    MissingNft,
    /// The distribution is not a declared target.
    UnsupportedDistro,
    /// The architecture is not a declared target.
    UnsupportedArchitecture,
    /// The platform tier still needs matrix evidence.
    UnverifiedPlatform,
}

impl ReasonCode {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "SUPPORTED",
            Self::ObserveOnly => "OBSERVE_ONLY",
            Self::IncompatibleOwner => "INCOMPATIBLE_OWNER",
            Self::UnknownLayout => "UNKNOWN_LAYOUT",
            Self::ContainerUnsupported => "CONTAINER_UNSUPPORTED",
            Self::MissingNft => "MISSING_NFT",
            Self::UnsupportedDistro => "UNSUPPORTED_DISTRO",
            Self::UnsupportedArchitecture => "UNSUPPORTED_ARCHITECTURE",
            Self::UnverifiedPlatform => "UNVERIFIED_PLATFORM",
        }
    }
}

/// One human-readable finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    /// Stable code.
    pub code: ReasonCode,
    /// Severity.
    pub severity: ReasonSeverity,
    /// Plain-language message.
    pub message: String,
    /// Optional safe remediation hint.
    pub remediation: Option<String>,
}

/// Classification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    /// Overall support state.
    pub state: SupportState,
    /// Compatibility tier.
    pub tier: PlatformTier,
    /// Findings in display order.
    pub reasons: Vec<Reason>,
}

impl CapabilityReport {
    /// Whether the report blocks any future enforcement claim.
    pub fn blocks_enforcement(&self) -> bool {
        !matches!(self.state, SupportState::Supported)
    }
}

/// Evidence supplied to classification.
#[derive(Debug, Clone)]
pub struct ClassificationInput {
    /// Parsed operating-system identity.
    pub os: OsRelease,
    /// Whether an nft executable was located.
    pub nft_present: bool,
    /// Whether the nft version string was parsed.
    pub nft_version_parsed: bool,
    /// Whether `nft -j list ruleset` ran and failed (e.g. insufficient privileges).
    pub nft_ruleset_probe_failed: bool,
    /// Whether container markers were detected.
    pub container: bool,
    /// Discovered firewall ownership.
    pub firewall: FirewallInventory,
    /// Host architecture token.
    pub architecture: String,
}

/// Classify the host conservatively.
pub fn classify(input: &ClassificationInput) -> CapabilityReport {
    let family = input.os.family();
    let tier = platform_tier(&input.os);
    let mut reasons = Vec::new();
    let mut state = SupportState::Supported;

    if !family.is_target() {
        state = SupportState::Unsupported;
        reasons.push(Reason {
            code: ReasonCode::UnsupportedDistro,
            severity: ReasonSeverity::Critical,
            message: format!(
                "Distribution '{}' is not a declared Debian or Ubuntu target.",
                input.os.id
            ),
            remediation: Some(
                "Use a supported Debian or Ubuntu release; read-only inspection may still be attempted."
                    .to_owned(),
            ),
        });
    }

    if input.container {
        state = SupportState::Unsupported;
        reasons.push(Reason {
            code: ReasonCode::ContainerUnsupported,
            severity: ReasonSeverity::Critical,
            message: "Container markers were detected; host firewall ownership is not available."
                .to_owned(),
            remediation: Some(
                "Run FWGuard on the host, not inside a container without host netfilter access."
                    .to_owned(),
            ),
        });
    }

    if !matches!(input.architecture.as_str(), "x86_64" | "aarch64") {
        state = SupportState::Unsupported;
        reasons.push(Reason {
            code: ReasonCode::UnsupportedArchitecture,
            severity: ReasonSeverity::Critical,
            message: format!(
                "Architecture '{}' is not a declared x86_64 or aarch64 target.",
                input.architecture
            ),
            remediation: Some(
                "Use a declared architecture or report a compatibility request.".to_owned(),
            ),
        });
    }

    if !input.nft_present {
        state = SupportState::Unsupported;
        reasons.push(Reason {
            code: ReasonCode::MissingNft,
            severity: ReasonSeverity::Critical,
            message: "The nftables executable was not found at a verified path.".to_owned(),
            remediation: Some(
                "Install the distribution nftables package and re-run doctor.".to_owned(),
            ),
        });
    }

    if state == SupportState::Supported && input.firewall.conflicting_owner_count() > 0 {
        state = SupportState::ObserveOnly;
        let owners = input
            .firewall
            .owners
            .iter()
            .filter(|owner| owner.active && !owner.managed)
            .map(|owner| owner.id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        reasons.push(Reason {
            code: ReasonCode::IncompatibleOwner,
            severity: ReasonSeverity::Critical,
            message: format!("Another active firewall owner was detected: {owners}."),
            remediation: Some(
                "Keep the current owner or perform a supervised, host-specific migration in a test VM."
                    .to_owned(),
            ),
        });
    }

    if state == SupportState::Supported && input.firewall.boot_loader_conflict() {
        state = SupportState::ObserveOnly;
        reasons.push(Reason {
            code: ReasonCode::UnknownLayout,
            severity: ReasonSeverity::Critical,
            message: format!(
                "A boot-time loader may rewrite the ruleset: {}.",
                input.firewall.boot_loaders.join(", ")
            ),
            remediation: Some(
                "Resolve boot-time ownership before enabling enforcement; do not disable another loader blindly."
                    .to_owned(),
            ),
        });
    }

    if state == SupportState::Supported && !input.nft_version_parsed {
        state = SupportState::ObserveOnly;
        reasons.push(Reason {
            code: ReasonCode::UnknownLayout,
            severity: ReasonSeverity::Warning,
            message: "The nftables version could not be verified.".to_owned(),
            remediation: Some(
                "Check `nft --version` and the distribution package state.".to_owned(),
            ),
        });
    }

    if state == SupportState::Supported && input.nft_ruleset_probe_failed {
        state = SupportState::ObserveOnly;
        reasons.push(Reason {
            code: ReasonCode::UnknownLayout,
            severity: ReasonSeverity::Warning,
            message: "The active nftables ruleset could not be inspected (likely insufficient privileges)."
                .to_owned(),
            remediation: Some(
                "Re-run as root or with CAP_NET_ADMIN so active firewall owners can be verified."
                    .to_owned(),
            ),
        });
    }

    if tier != PlatformTier::TierA {
        reasons.push(Reason {
            code: ReasonCode::UnverifiedPlatform,
            severity: ReasonSeverity::Warning,
            message: format!(
                "{} {} is {:?}, not a validated Tier A cell.",
                input.os.pretty_name, input.os.version_id, tier
            ),
            remediation: Some(
                "Do not treat this host as a verified release platform until matrix evidence exists."
                    .to_owned(),
            ),
        });
    }

    reasons.push(Reason {
        code: if state == SupportState::Supported {
            ReasonCode::Supported
        } else {
            ReasonCode::ObserveOnly
        },
        severity: if state == SupportState::Supported {
            ReasonSeverity::Info
        } else {
            ReasonSeverity::Warning
        },
        message: match state {
            SupportState::Supported => "Read-only discovery is supported on this host.".to_owned(),
            _ => "Host is limited to read-only discovery.".to_owned(),
        },
        remediation: None,
    });

    CapabilityReport {
        state,
        tier,
        reasons,
    }
}

/// Map a release to its evidence tier.
pub fn platform_tier(os: &OsRelease) -> PlatformTier {
    match (os.family(), os.version_id.as_str()) {
        (DistroFamily::Ubuntu, "24.04")
        | (DistroFamily::Debian, "12")
        | (DistroFamily::Debian, "13") => PlatformTier::TierA,
        (DistroFamily::Ubuntu, "22.04") | (DistroFamily::Ubuntu, "26.04") => PlatformTier::TierB,
        _ => PlatformTier::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_release::parse_os_release;

    fn input(os: &str, version: &str) -> ClassificationInput {
        let text = format!("ID={os}\nVERSION_ID={version}\nPRETTY_NAME=\"{os} {version}\"\n");
        ClassificationInput {
            os: parse_os_release(&text).expect("os"),
            nft_present: true,
            nft_version_parsed: true,
            nft_ruleset_probe_failed: false,
            container: false,
            firewall: FirewallInventory::default(),
            architecture: "x86_64".to_owned(),
        }
    }

    #[test]
    fn supported_tier_a_ubuntu() {
        let report = classify(&input("ubuntu", "24.04"));
        assert_eq!(report.state, SupportState::Supported);
        assert_eq!(report.tier, PlatformTier::TierA);
        assert!(!report.blocks_enforcement());
    }

    #[test]
    fn ubuntu_22_04_is_tier_b_but_read_only_supported() {
        let report = classify(&input("ubuntu", "22.04"));
        assert_eq!(report.state, SupportState::Supported);
        assert_eq!(report.tier, PlatformTier::TierB);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::UnverifiedPlatform));
    }

    #[test]
    fn unknown_distro_is_unsupported() {
        let report = classify(&input("alpine", "3.20"));
        assert_eq!(report.state, SupportState::Unsupported);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::UnsupportedDistro));
    }

    #[test]
    fn container_is_unsupported() {
        let mut evidence = input("ubuntu", "24.04");
        evidence.container = true;
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::Unsupported);
    }

    #[test]
    fn missing_nft_is_unsupported() {
        let mut evidence = input("debian", "12");
        evidence.nft_present = false;
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::Unsupported);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::MissingNft));
    }

    #[test]
    fn conflicting_owner_is_observe_only() {
        let mut evidence = input("debian", "12");
        evidence.firewall.apply_ufw("Status: active\n");
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::ObserveOnly);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::IncompatibleOwner));
    }

    #[test]
    fn boot_loader_is_observe_only() {
        let mut evidence = input("debian", "12");
        evidence
            .firewall
            .boot_loaders
            .push("/etc/nftables.conf".to_owned());
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::ObserveOnly);
    }

    #[test]
    fn unsupported_architecture_is_rejected() {
        let mut evidence = input("debian", "12");
        evidence.architecture = "riscv64".to_owned();
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::Unsupported);
    }

    #[test]
    fn unparsed_version_downgrades_to_observe_only() {
        let mut evidence = input("debian", "13");
        evidence.nft_version_parsed = false;
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::ObserveOnly);
    }

    #[test]
    fn failed_ruleset_probe_downgrades_to_observe_only() {
        let mut evidence = input("ubuntu", "24.04");
        evidence.nft_ruleset_probe_failed = true;
        let report = classify(&evidence);
        assert_eq!(report.state, SupportState::ObserveOnly);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::UnknownLayout));
    }
}
