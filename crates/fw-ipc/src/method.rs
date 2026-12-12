//! Closed method catalog and required privilege per method.

use fw_core::error::{ErrorCode, FwError};

use crate::auth::Role;

/// Methods this build knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// Read host and policy status.
    SystemStatus,
    /// Run read-only compatibility checks.
    SystemDoctor,
    /// List listeners and interfaces.
    SystemListeners,
    /// Read the desired policy.
    PolicyGet,
    /// Diff a candidate against a base revision.
    PolicyDiff,
    /// Validate a candidate without mutating the kernel.
    PolicyValidate,
    /// Apply a candidate inside an armed transaction.
    PolicyApply,
    /// Confirm a pending transaction.
    PolicyConfirm,
    /// Roll a transaction back.
    PolicyRollback,
    /// Materialize and apply a curated protection preset inside an armed transaction.
    ProfileApply,
    /// Search typed rules.
    RulesSearch,
    /// Explain a packet tuple.
    RulesExplain,
    /// List IP entries.
    IpList,
    /// Mutate an IP entry.
    IpMutate,
    /// Read detector status.
    DetectorsStatus,
    /// Query events.
    EventsQuery,
    /// Query live inbound firewall, connection, and auth traffic logs.
    TrafficLogs,
    /// Refresh a feed.
    FeedsRefresh,
    /// Validate a proposed configuration.
    ConfigValidate,
    /// Query the audit log.
    AuditQuery,
    /// Inspect auto-update configuration and status.
    UpdateStatus,
    /// Enable, disable, or configure automatic updates.
    UpdateConfigure,
}

impl Method {
    /// Every known method.
    pub const ALL: [Method; 22] = [
        Method::SystemStatus,
        Method::SystemDoctor,
        Method::SystemListeners,
        Method::PolicyGet,
        Method::PolicyDiff,
        Method::PolicyValidate,
        Method::PolicyApply,
        Method::PolicyConfirm,
        Method::PolicyRollback,
        Method::ProfileApply,
        Method::RulesSearch,
        Method::RulesExplain,
        Method::IpList,
        Method::IpMutate,
        Method::DetectorsStatus,
        Method::EventsQuery,
        Method::TrafficLogs,
        Method::FeedsRefresh,
        Method::ConfigValidate,
        Method::AuditQuery,
        Method::UpdateStatus,
        Method::UpdateConfigure,
    ];

    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemStatus => "system.status",
            Self::SystemDoctor => "system.doctor",
            Self::SystemListeners => "system.listeners",
            Self::PolicyGet => "policy.get",
            Self::PolicyDiff => "policy.diff",
            Self::PolicyValidate => "policy.validate",
            Self::PolicyApply => "policy.apply",
            Self::PolicyConfirm => "policy.confirm",
            Self::PolicyRollback => "policy.rollback",
            Self::ProfileApply => "profile.apply",
            Self::RulesSearch => "rules.search",
            Self::RulesExplain => "rules.explain",
            Self::IpList => "ip.list",
            Self::IpMutate => "ip.mutate",
            Self::DetectorsStatus => "detectors.status",
            Self::EventsQuery => "events.query",
            Self::TrafficLogs => "traffic.logs",
            Self::FeedsRefresh => "feeds.refresh",
            Self::ConfigValidate => "config.validate",
            Self::AuditQuery => "audit.query",
            Self::UpdateStatus => "update.status",
            Self::UpdateConfigure => "update.configure",
        }
    }

    /// Parse a wire name.
    pub fn parse(value: &str) -> Result<Self, FwError> {
        Self::ALL
            .into_iter()
            .find(|method| method.as_str() == value)
            .ok_or_else(|| {
                FwError::new(ErrorCode::NotFound, "the requested method does not exist")
                    .with_detail("method", value.chars().take(64).collect::<String>())
            })
    }

    /// Minimum role required to call the method.
    pub const fn required_role(self) -> Role {
        match self {
            Self::SystemStatus
            | Self::SystemDoctor
            | Self::SystemListeners
            | Self::PolicyGet
            | Self::PolicyDiff
            | Self::RulesSearch
            | Self::RulesExplain
            | Self::IpList
            | Self::DetectorsStatus
            | Self::EventsQuery
            | Self::TrafficLogs
            | Self::UpdateStatus => Role::Viewer,
            Self::PolicyValidate | Self::IpMutate => Role::Operator,
            Self::PolicyApply
            | Self::PolicyConfirm
            | Self::ProfileApply
            | Self::FeedsRefresh
            | Self::ConfigValidate
            | Self::UpdateConfigure => Role::Admin,
            Self::PolicyRollback | Self::AuditQuery => Role::RecoveryAdmin,
        }
    }

    /// Whether the method may change durable state.
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::PolicyApply
                | Self::PolicyConfirm
                | Self::PolicyRollback
                | Self::ProfileApply
                | Self::IpMutate
                | Self::FeedsRefresh
                | Self::UpdateConfigure
        )
    }

    /// Whether this build actually serves the method.
    ///
    /// Methods outside the implemented daemon surface remain recognized so the
    /// wire contract is stable, returning `FEATURE_NOT_AVAILABLE`.
    pub const fn is_available(self) -> bool {
        !matches!(self, Self::FeedsRefresh | Self::ConfigValidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_round_trips_through_its_wire_name() {
        for method in Method::ALL {
            assert_eq!(Method::parse(method.as_str()).expect("parse"), method);
        }
    }

    #[test]
    fn wire_names_are_unique_and_dotted() {
        let mut seen = std::collections::BTreeSet::new();
        for method in Method::ALL {
            assert!(method.as_str().contains('.'), "{}", method.as_str());
            assert!(
                seen.insert(method.as_str()),
                "duplicate {}",
                method.as_str()
            );
        }
    }

    #[test]
    fn unknown_method_is_not_found() {
        let error = Method::parse("system.reboot").expect_err("unknown");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn writes_require_at_least_operator() {
        assert!(Method::PolicyValidate.required_role() >= Role::Operator);
        assert!(Method::PolicyApply.required_role() >= Role::Admin);
        assert_eq!(Method::PolicyRollback.required_role(), Role::RecoveryAdmin);
        assert_eq!(Method::SystemStatus.required_role(), Role::Viewer);
    }

    #[test]
    fn unimplemented_p1_methods_report_not_available() {
        assert!(!Method::FeedsRefresh.is_available());
        assert!(!Method::ConfigValidate.is_available());
        assert!(Method::PolicyApply.is_available());
        assert!(Method::ProfileApply.is_available());
        assert!(Method::DetectorsStatus.is_available());
    }
}
