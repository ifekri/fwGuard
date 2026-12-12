//! Persistent web console security configuration (secret 8-char login path).
//!
//! Security properties:
//! - Every installation generates a unique cryptographically random 8-character
//!   alphanumeric login slug (`[A-Za-z0-9]{8}`, ~218 trillion combinations).
//! - Unauthenticated requests to `/`, `/login`, or any unknown path receive
//!   `404 Not Found` without leaking the secret login URL.
//! - The administrator can inspect, customize (exact 8 chars), or regenerate
//!   the login path live from Panel Settings (`/settings`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use fw_core::error::{ErrorCode, FwError};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Exact required length of the secret admin login path segment.
pub const LOGIN_SLUG_LEN: usize = 8;

const SLUG_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Static 8-character application paths that must never be used as a login slug.
const RESERVED_SLUGS: &[&str] = &["profiles", "recovery", "settings", "security", "sessions"];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedWebConfig {
    login_slug: String,
}

/// Thread-safe, persistently backed web panel configuration.
pub struct WebConfig {
    path: Option<PathBuf>,
    login_slug: RwLock<String>,
}

impl WebConfig {
    /// Create an in-memory config with a fresh random 8-char login slug (for tests/preview).
    pub fn new_ephemeral() -> Self {
        Self {
            path: None,
            login_slug: RwLock::new(generate_login_slug()),
        }
    }

    /// Create an in-memory config with a specific validated 8-char slug (for deterministic tests).
    pub fn with_slug_ephemeral(slug: &str) -> Result<Self, FwError> {
        validate_login_slug(slug)?;
        Ok(Self {
            path: None,
            login_slug: RwLock::new(slug.to_owned()),
        })
    }

    /// Load config from `path`, or auto-generate & persist a fresh 8-char login slug if absent.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), FwError> {
        if path.exists() {
            let meta = fs::symlink_metadata(path).map_err(|_| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "could not inspect web config file",
                )
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "web config file must be a regular file, not a symlink",
                ));
            }
            let bytes = fs::read(path).map_err(|_| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "could not read web config file",
                )
            })?;
            let parsed: PersistedWebConfig = serde_json::from_slice(&bytes).map_err(|_| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "web config JSON is malformed",
                )
            })?;
            validate_login_slug(&parsed.login_slug)?;
            return Ok((
                Self {
                    path: Some(path.to_path_buf()),
                    login_slug: RwLock::new(parsed.login_slug),
                },
                false,
            ));
        }

        let slug = generate_login_slug();
        let cfg = Self {
            path: Some(path.to_path_buf()),
            login_slug: RwLock::new(slug),
        };
        cfg.persist()?;
        Ok((cfg, true))
    }

    /// Current 8-character secret login slug.
    pub fn login_slug(&self) -> String {
        self.login_slug.read().unwrap().clone()
    }

    /// Constant-time comparison against the active 8-character secret login slug.
    pub fn matches_login_slug(&self, candidate: &str) -> bool {
        let current = self.login_slug.read().unwrap();
        let expected = current.as_bytes();
        let actual = candidate.as_bytes();
        if expected.len() != actual.len() {
            return false;
        }
        bool::from(expected.ct_eq(actual))
    }

    /// Update the secret login slug live and persist atomically to disk.
    pub fn set_login_slug(&self, new_slug: &str) -> Result<String, FwError> {
        let trimmed = new_slug.trim();
        validate_login_slug(trimmed)?;
        {
            let mut guard = self.login_slug.write().unwrap();
            *guard = trimmed.to_owned();
        }
        self.persist()?;
        Ok(trimmed.to_owned())
    }

    /// Generate and persist a brand-new random 8-character secret login slug.
    pub fn rotate_login_slug(&self) -> Result<String, FwError> {
        let fresh = generate_login_slug();
        self.set_login_slug(&fresh)
    }

    fn persist(&self) -> Result<(), FwError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|_| {
                    FwError::new(
                        ErrorCode::StorageUnavailable,
                        "could not create web config directory",
                    )
                })?;
            }
        }
        let payload = PersistedWebConfig {
            login_slug: self.login_slug(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|_| FwError::new(ErrorCode::InternalError, "failed to encode web config"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not write web config file",
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not atomically replace web config file",
            )
        })?;
        Ok(())
    }
}

/// Validate that a login slug is strictly 8 ASCII alphanumeric characters and non-reserved.
pub fn validate_login_slug(slug: &str) -> Result<(), FwError> {
    if slug.len() != LOGIN_SLUG_LEN || !slug.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(FwError::invalid(
            "login_slug",
            "login path must be exactly 8 ASCII letters and digits (e.g. aBtF50bv)",
        ));
    }
    let lower = slug.to_ascii_lowercase();
    if RESERVED_SLUGS.contains(&lower.as_str()) {
        return Err(FwError::invalid(
            "login_slug",
            "login path conflicts with a reserved panel route",
        ));
    }
    Ok(())
}

/// Generate a cryptographically random 8-character `[A-Za-z0-9]` login slug
/// using rejection sampling (zero modulo bias).
pub fn generate_login_slug() -> String {
    loop {
        let mut out = String::with_capacity(LOGIN_SLUG_LEN);
        let mut buf = [0u8; 32];
        // Largest multiple of 62 <= 255 is 248 (4 * 62).
        while out.len() < LOGIN_SLUG_LEN {
            OsRng.fill_bytes(&mut buf);
            for &b in &buf {
                if b < 248 {
                    let idx = (b % 62) as usize;
                    out.push(SLUG_ALPHABET[idx] as char);
                    if out.len() == LOGIN_SLUG_LEN {
                        break;
                    }
                }
            }
        }
        if validate_login_slug(&out).is_ok() {
            return out;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_slug_is_always_8_alphanumeric_chars() {
        for _ in 0..32 {
            let slug = generate_login_slug();
            assert_eq!(slug.len(), 8);
            assert!(slug.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert!(validate_login_slug(&slug).is_ok());
        }
    }

    #[test]
    fn rejects_wrong_length_symbols_and_reserved_words() {
        assert!(validate_login_slug("abc1234").is_err());
        assert!(validate_login_slug("abc123456").is_err());
        assert!(validate_login_slug("aBtF-0bv").is_err());
        assert!(validate_login_slug("settings").is_err());
        assert!(validate_login_slug("Profiles").is_err());
        assert!(validate_login_slug("aBtF50bv").is_ok());
    }
}
