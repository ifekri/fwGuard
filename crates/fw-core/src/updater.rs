//! Pure SemVer parser and validated auto-updater configuration types.
//!
//! Shared across `fw-installer`, `fw-daemon`, `fw-cli`, and `fw-web` without
//! introducing network or filesystem dependencies into `fw-core`.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::FwError;

/// Canonical GitHub repository (`owner/repo`) hosting FWGuard releases.
pub const DEFAULT_GITHUB_REPO: &str = "ifekri/fwGuard";
/// Default background update check interval in hours.
pub const DEFAULT_CHECK_INTERVAL_HOURS: u32 = 6;
/// Minimum allowed background check interval in hours.
pub const MIN_CHECK_INTERVAL_HOURS: u32 = 1;
/// Maximum allowed background check interval in hours (7 days).
pub const MAX_CHECK_INTERVAL_HOURS: u32 = 168;

/// Parsed Semantic Version (`MAJOR.MINOR.PATCH[-PRERELEASE]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Parse a SemVer string with optional leading `'v'` or `'V'`.
    pub fn parse(raw: &str) -> Result<Self, FwError> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let core_and_pre = without_v.split('+').next().unwrap_or(without_v);
        let (core, prerelease) = match core_and_pre.split_once('-') {
            Some((c, pre)) => {
                if pre.is_empty()
                    || !pre
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return Err(FwError::invalid(
                        "version",
                        "prerelease label must contain ASCII alphanumerics, dots or hyphens",
                    ));
                }
                (c, Some(pre.to_owned()))
            }
            None => (core_and_pre, None),
        };
        let mut parts = core.split('.');
        let major = parse_num_part(parts.next(), "major")?;
        let minor = parse_num_part(parts.next(), "minor")?;
        let patch = parse_num_part(parts.next(), "patch")?;
        if parts.next().is_some() {
            return Err(FwError::invalid(
                "version",
                "version must follow MAJOR.MINOR.PATCH[-prerelease]",
            ));
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Running workspace version compiled into FWGuard binaries.
    pub fn running() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self {
            major: 0,
            minor: 1,
            patch: 0,
            prerelease: None,
        })
    }
}

fn parse_num_part(part: Option<&str>, label: &str) -> Result<u64, FwError> {
    let raw =
        part.ok_or_else(|| FwError::invalid("version", format!("missing {label} component")))?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FwError::invalid(
            "version",
            format!("invalid numeric {label} component"),
        ));
    }
    raw.parse::<u64>()
        .map_err(|_| FwError::invalid("version", format!("overflow in {label} component")))
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.prerelease {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| {
                compare_prerelease(self.prerelease.as_deref(), other.prerelease.as_deref())
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for SemVer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(xa), Some(xb)) => {
                        let ord = match (xa.parse::<u64>(), xb.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => xa.cmp(xb),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Persistent auto-updater configuration shared by host config and daemon store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterConfig {
    pub schema_version: u32,
    pub auto_update_enabled: bool,
    pub repository: String,
    pub allow_prerelease: bool,
    pub check_interval_hours: u32,
    pub last_checked_utc: Option<String>,
    pub last_known_version: Option<String>,
    pub last_updated_utc: Option<String>,
    pub last_result: Option<String>,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            auto_update_enabled: false,
            repository: DEFAULT_GITHUB_REPO.to_owned(),
            allow_prerelease: false,
            check_interval_hours: DEFAULT_CHECK_INTERVAL_HOURS,
            last_checked_utc: None,
            last_known_version: None,
            last_updated_utc: None,
            last_result: None,
        }
    }
}

impl UpdaterConfig {
    /// Validate and normalize fields before persisting or returning across IPC.
    pub fn normalize(&mut self) -> Result<(), FwError> {
        self.repository = validate_repo_slug(&self.repository)?;
        self.check_interval_hours = self
            .check_interval_hours
            .clamp(MIN_CHECK_INTERVAL_HOURS, MAX_CHECK_INTERVAL_HOURS);
        if self.schema_version == 0 {
            self.schema_version = 1;
        }
        if let Some(res) = &mut self.last_result {
            *res = sanitize_summary(res);
        }
        Ok(())
    }
}

/// Validate a GitHub repository slug (`owner/repo`).
pub fn validate_repo_slug(repo: &str) -> Result<String, FwError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(FwError::invalid(
            "repository",
            "repository must follow `owner/repo` syntax",
        ));
    };
    if !is_valid_github_segment(owner) || !is_valid_github_segment(name) {
        return Err(FwError::invalid(
            "repository",
            "repository owner and name may contain only ASCII alphanumerics, `.`, `_`, or `-`",
        ));
    }
    Ok(format!("{owner}/{name}"))
}

fn is_valid_github_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 100
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Strip control characters and clamp summary length for safe log/UI rendering.
pub fn sanitize_summary(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(256)
        .collect::<String>()
        .trim()
        .to_owned()
}
