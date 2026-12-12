//! Peer identity, role mapping and per-method authorization.
//!
//! Identity comes from kernel socket credentials. Nothing in this module reads a
//! role, user name or group out of request JSON, so a client cannot assert its own
//! privilege.

use fw_core::error::{ErrorCode, FwError};
use serde::{Deserialize, Serialize};

use crate::method::Method;

/// Granted privilege level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read-only visibility.
    Viewer,
    /// May validate and stage changes.
    Operator,
    /// May apply, confirm and reconfigure.
    Admin,
    /// May restore previous accepted state and read the full audit log.
    RecoveryAdmin,
}

impl Role {
    /// Numeric rank used for comparisons.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Viewer => 0,
            Self::Operator => 1,
            Self::Admin => 2,
            Self::RecoveryAdmin => 3,
        }
    }

    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
            Self::RecoveryAdmin => "recovery_admin",
        }
    }
}

/// Credentials reported by the kernel for one peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCredentials {
    /// Effective user identifier.
    pub uid: u32,
    /// Effective group identifier.
    pub gid: u32,
    /// Supplementary groups, when the caller supplied them.
    pub groups: Vec<u32>,
}

impl PeerCredentials {
    /// Build credentials for a process.
    pub fn new(uid: u32, gid: u32, groups: Vec<u32>) -> Self {
        Self { uid, gid, groups }
    }

    /// Whether the peer belongs to `group`.
    pub fn in_group(&self, group: u32) -> bool {
        self.gid == group || self.groups.contains(&group)
    }
}

/// Mapping from operating-system identity to application role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicy {
    /// Group whose members are administrators.
    pub admin_gid: Option<u32>,
    /// Group whose members may validate and stage changes.
    pub operator_gid: Option<u32>,
    /// Whether an unprivileged local peer may read.
    pub allow_local_read: bool,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            admin_gid: None,
            operator_gid: None,
            allow_local_read: true,
        }
    }
}

impl AuthPolicy {
    /// Effective role of a peer.
    pub fn role_of(&self, credentials: &PeerCredentials) -> Role {
        if credentials.uid == 0 {
            return Role::RecoveryAdmin;
        }
        if let Some(group) = self.admin_gid {
            if credentials.in_group(group) {
                return Role::Admin;
            }
        }
        if let Some(group) = self.operator_gid {
            if credentials.in_group(group) {
                return Role::Operator;
            }
        }
        Role::Viewer
    }
}

/// Authorize one method call.
///
/// Authentication is checked before availability so an unauthenticated caller
/// cannot probe which methods this build serves.
pub fn authorize(
    policy: &AuthPolicy,
    credentials: Option<&PeerCredentials>,
    method: Method,
) -> Result<Role, FwError> {
    let Some(credentials) = credentials else {
        return Err(FwError::new(
            ErrorCode::AuthRequired,
            "peer credentials are required for this method",
        ));
    };
    let role = policy.role_of(credentials);
    if !method.is_available() {
        return Err(FwError::new(
            ErrorCode::FeatureNotAvailable,
            "the method is not available in this build",
        )
        .with_detail("method", method.as_str()));
    }
    if role.rank() < method.required_role().rank() {
        return Err(FwError::new(
            ErrorCode::Forbidden,
            "the authenticated peer is not permitted to call this method",
        )
        .with_detail("method", method.as_str())
        .with_detail("granted", role.as_str()));
    }
    if role == Role::Viewer && !policy.allow_local_read {
        return Err(FwError::new(
            ErrorCode::Forbidden,
            "unprivileged local reads are disabled",
        ));
    }
    Ok(role)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> AuthPolicy {
        AuthPolicy {
            admin_gid: Some(1000),
            operator_gid: Some(1001),
            allow_local_read: true,
        }
    }

    #[test]
    fn root_is_recovery_admin() {
        let credentials = PeerCredentials::new(0, 0, vec![]);
        assert_eq!(policy().role_of(&credentials), Role::RecoveryAdmin);
    }

    #[test]
    fn group_membership_maps_to_role() {
        let admin = PeerCredentials::new(1005, 1000, vec![]);
        let operator = PeerCredentials::new(1006, 1001, vec![]);
        let viewer = PeerCredentials::new(1007, 1002, vec![]);
        assert_eq!(policy().role_of(&admin), Role::Admin);
        assert_eq!(policy().role_of(&operator), Role::Operator);
        assert_eq!(policy().role_of(&viewer), Role::Viewer);
    }

    #[test]
    fn supplementary_groups_count() {
        let credentials = PeerCredentials::new(1005, 50, vec![1000]);
        assert_eq!(policy().role_of(&credentials), Role::Admin);
    }

    #[test]
    fn missing_credentials_are_auth_required() {
        let error = authorize(&policy(), None, Method::SystemStatus).expect_err("must fail");
        assert_eq!(error.code(), ErrorCode::AuthRequired);
    }

    #[test]
    fn viewer_cannot_validate() {
        let viewer = PeerCredentials::new(1007, 1002, vec![]);
        let error =
            authorize(&policy(), Some(&viewer), Method::PolicyValidate).expect_err("denied");
        assert_eq!(error.code(), ErrorCode::Forbidden);
    }

    #[test]
    fn admin_cannot_read_audit_log() {
        let admin = PeerCredentials::new(1005, 1000, vec![]);
        let error = authorize(&policy(), Some(&admin), Method::AuditQuery).expect_err("denied");
        assert_eq!(error.code(), ErrorCode::Forbidden);
    }

    #[test]
    fn root_can_read_audit_log() {
        let root = PeerCredentials::new(0, 0, vec![]);
        assert_eq!(
            authorize(&policy(), Some(&root), Method::AuditQuery).expect("allowed"),
            Role::RecoveryAdmin
        );
    }

    #[test]
    fn unavailable_write_is_reported_as_not_available() {
        let root = PeerCredentials::new(0, 0, vec![]);
        let error =
            authorize(&policy(), Some(&root), Method::FeedsRefresh).expect_err("unavailable");
        assert_eq!(error.code(), ErrorCode::FeatureNotAvailable);
    }

    #[test]
    fn disabled_local_read_is_forbidden() {
        let mut restricted = policy();
        restricted.allow_local_read = false;
        let viewer = PeerCredentials::new(1007, 1002, vec![]);
        let error =
            authorize(&restricted, Some(&viewer), Method::SystemStatus).expect_err("denied");
        assert_eq!(error.code(), ErrorCode::Forbidden);
    }

    #[test]
    fn role_rank_is_ordered() {
        assert!(Role::Viewer < Role::Operator);
        assert!(Role::Operator < Role::Admin);
        assert!(Role::Admin < Role::RecoveryAdmin);
    }
}
