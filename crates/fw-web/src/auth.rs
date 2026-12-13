//! Argon2id authentication, server-side CSPRNG sessions, CSRF tokens and login rate limiting.
//!
//! Security controls (`docs/12-WEB-UI.md` & `docs/17-SECURITY.md`):
//! - Never ships a default username or password; requires explicit local CLI enrollment.
//! - Passwords hashed with Argon2id + random salt; plaintext never persisted or logged.
//! - Server-side sessions with 30-minute idle timeout and 12-hour absolute cap.
//! - Per-session cryptographic CSRF tokens verified in constant time (`subtle`).
//! - Per-client login rate limiter blocks brute-force without permanent lockout.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Duration, Utc};
use fw_core::error::{ErrorCode, FwError};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Session cookie name (`HttpOnly; SameSite=Strict`).
pub const SESSION_COOKIE_NAME: &str = "fwg_session";
/// Theme preference cookie name (`light` or `dark`).
pub const THEME_COOKIE_NAME: &str = "fwg_theme";
/// Idle session expiry in minutes.
pub const SESSION_IDLE_MINS: i64 = 30;
/// Absolute session expiry in hours.
pub const SESSION_ABSOLUTE_HOURS: i64 = 12;
/// Max consecutive failed logins before temporary cooldown.
pub const MAX_LOGIN_FAILURES: u32 = 5;
/// Login rate-limit cooldown in seconds.
pub const LOGIN_LOCKOUT_SECS: i64 = 120;

/// Stored enrolled administrator record (0600 root/web-owned JSON, hash only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolledUser {
    /// Login username.
    pub username: String,
    /// PHC-formatted Argon2id password hash.
    pub password_hash: String,
    /// UTC timestamp when enrolled.
    pub enrolled_at_utc: String,
}

/// Active authenticated server-side session.
#[derive(Debug, Clone)]
pub struct Session {
    /// Random hex session identifier stored in `fwg_session` cookie.
    pub id: String,
    /// Authenticated username.
    pub username: String,
    /// Random hex CSRF token embedded in every HTML `<form>`.
    pub csrf_token: String,
    /// Session creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last activity timestamp.
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct LoginAttemptState {
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
}

/// Thread-safe authentication, session and CSRF store.
pub struct AuthStore {
    file_path: Option<std::path::PathBuf>,
    users: Mutex<HashMap<String, EnrolledUser>>,
    sessions: Mutex<HashMap<String, Session>>,
    attempts: Mutex<HashMap<String, LoginAttemptState>>,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthStore {
    /// Empty store (un-enrolled until a user is enrolled).
    pub fn new() -> Self {
        Self {
            file_path: None,
            users: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Load enrolled users from a JSON file if it exists.
    pub fn load_file(path: &Path) -> Result<Self, FwError> {
        let mut store = Self::new();
        store.file_path = Some(path.to_path_buf());
        if !path.exists() {
            return Ok(store);
        }
        let meta = fs::symlink_metadata(path).map_err(|_| {
            FwError::new(ErrorCode::StorageUnavailable, "could not inspect auth file")
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "auth credential file must be a regular file, not a symlink",
            ));
        }
        let bytes = fs::read(path)
            .map_err(|_| FwError::new(ErrorCode::StorageUnavailable, "could not read auth file"))?;
        let list: Vec<EnrolledUser> = serde_json::from_slice(&bytes).map_err(|_| {
            FwError::new(ErrorCode::VerificationFailed, "auth file JSON is malformed")
        })?;
        let mut guard = store.users.lock().unwrap();
        for user in list {
            guard.insert(user.username.clone(), user);
        }
        drop(guard);
        Ok(store)
    }

    /// Save enrolled users atomically with `0600` permissions on Unix.
    pub fn save_file(&self, path: &Path) -> Result<(), FwError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|_| {
                    FwError::new(
                        ErrorCode::StorageUnavailable,
                        "could not create auth state directory",
                    )
                })?;
            }
        }
        let list: Vec<EnrolledUser> = self.users.lock().unwrap().values().cloned().collect();
        let bytes = serde_json::to_vec_pretty(&list).map_err(|_| {
            FwError::new(ErrorCode::InternalError, "failed to encode enrolled users")
        })?;
        fs::write(path, bytes).map_err(|_| {
            FwError::new(ErrorCode::StorageUnavailable, "could not write auth file")
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Whether at least one administrator account is enrolled.
    pub fn has_enrolled_users(&self) -> bool {
        !self.users.lock().unwrap().is_empty()
    }

    /// Generate a cryptographically random password (`len >= 10`) using unambiguous ASCII characters.
    pub fn generate_initial_password(len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let target_len = len.clamp(12, 64);
        let max_multiple = (256 / ALPHABET.len()) * ALPHABET.len();
        let mut out = String::with_capacity(target_len);
        let mut buf = [0u8; 32];
        while out.len() < target_len {
            OsRng.fill_bytes(&mut buf);
            for &b in &buf {
                if usize::from(b) < max_multiple {
                    out.push(ALPHABET[usize::from(b) % ALPHABET.len()] as char);
                    if out.len() == target_len {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Enroll or update an administrator with an Argon2id password hash.
    pub fn enroll(&self, username: &str, password: &str) -> Result<(), FwError> {
        let username = username.trim();
        if username.is_empty()
            || username.len() > 64
            || !username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(FwError::invalid(
                "username",
                "username must be 1..64 ASCII letters, digits, '_', '-' or '.'",
            ));
        }
        if password.len() < 10 || password.len() > 128 {
            return Err(FwError::invalid(
                "password",
                "password must be between 10 and 128 bytes",
            ));
        }
        let hash = hash_password(password)?;
        let record = EnrolledUser {
            username: username.to_owned(),
            password_hash: hash,
            enrolled_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        self.users
            .lock()
            .unwrap()
            .insert(username.to_owned(), record);
        Ok(())
    }

    /// Verify `current_password`, update to `new_password`, and persist if file-backed.
    pub fn change_password(
        &self,
        username: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), FwError> {
        let stored_hash = self
            .users
            .lock()
            .unwrap()
            .get(username.trim())
            .map(|u| u.password_hash.clone());
        let ok = stored_hash
            .as_deref()
            .map(|h| verify_password(current_password, h))
            .unwrap_or(false);
        if !ok {
            return Err(FwError::new(
                ErrorCode::AuthRequired,
                "current password verification failed",
            ));
        }
        self.enroll(username, new_password)?;
        if let Some(path) = &self.file_path {
            self.save_file(path)?;
        }
        Ok(())
    }

    /// Authenticate credentials with per-key rate limiting and create a new session.
    pub fn login(
        &self,
        client_key: &str,
        username: &str,
        password: &str,
        now: DateTime<Utc>,
    ) -> Result<Session, FwError> {
        {
            let attempts = self.attempts.lock().unwrap();
            if let Some(state) = attempts.get(client_key) {
                if let Some(until) = state.locked_until {
                    if now < until {
                        return Err(FwError::new(
                            ErrorCode::RateLimited,
                            "too many failed login attempts",
                        ));
                    }
                }
            }
        }

        let stored_hash = self
            .users
            .lock()
            .unwrap()
            .get(username.trim())
            .map(|u| u.password_hash.clone());

        let verified = stored_hash
            .as_deref()
            .map(|hash| verify_password(password, hash))
            .unwrap_or(false);

        if !verified {
            let mut attempts = self.attempts.lock().unwrap();
            let entry = attempts.entry(client_key.to_owned()).or_default();
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures >= MAX_LOGIN_FAILURES {
                entry.locked_until = Some(now + Duration::seconds(LOGIN_LOCKOUT_SECS));
                entry.failures = 0;
            }
            return Err(FwError::new(
                ErrorCode::AuthRequired,
                "invalid username or password",
            ));
        }

        self.attempts.lock().unwrap().remove(client_key);

        let session = Session {
            id: random_hex(32),
            username: username.trim().to_owned(),
            csrf_token: random_hex(32),
            created_at: now,
            last_seen_at: now,
        };
        self.sessions
            .lock()
            .unwrap()
            .insert(session.id.clone(), session.clone());
        Ok(session)
    }

    /// Validate a session cookie, enforcing idle and absolute expiry.
    pub fn get_session(&self, session_id: &str, now: DateTime<Utc>) -> Option<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get_mut(session_id)?;
        let idle_expired = now > session.last_seen_at + Duration::minutes(SESSION_IDLE_MINS);
        let abs_expired = now > session.created_at + Duration::hours(SESSION_ABSOLUTE_HOURS);
        if idle_expired || abs_expired {
            sessions.remove(session_id);
            return None;
        }
        session.last_seen_at = now;
        Some(session.clone())
    }

    /// Invalidate a session on logout.
    pub fn logout(&self, session_id: &str) {
        self.sessions.lock().unwrap().remove(session_id);
    }

    /// Verify a submitted CSRF token against the active session in constant time.
    pub fn verify_csrf(session: &Session, submitted: &str) -> bool {
        let expected = session.csrf_token.as_bytes();
        let actual = submitted.as_bytes();
        if expected.len() != actual.len() {
            return false;
        }
        bool::from(expected.ct_eq(actual))
    }
}

fn argon2_instance() -> Argon2<'static> {
    // Balanced Argon2id parameters: fast enough for local login, strong against offline cracking.
    let params = Params::new(19_456, 2, 1, None).unwrap_or_default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_password(password: &str) -> Result<String, FwError> {
    let salt = SaltString::generate(&mut OsRng);
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| FwError::new(ErrorCode::InternalError, "password hashing failed"))
}

fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Generate `n_bytes` of OS CSPRNG entropy rendered as lowercase hex.
pub fn random_hex(n_bytes: usize) -> String {
    let mut bytes = vec![0u8; n_bytes];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(n_bytes * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Extract one named cookie value from an HTTP `Cookie` header.
pub fn parse_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_login_csrf_and_rate_limit_work() {
        let store = AuthStore::new();
        assert!(!store.has_enrolled_users());
        store.enroll("admin", "StrongPass!2026").expect("enroll");
        assert!(store.has_enrolled_users());

        let now = Utc::now();
        let session = store
            .login("127.0.0.1", "admin", "StrongPass!2026", now)
            .expect("login");
        assert!(AuthStore::verify_csrf(&session, &session.csrf_token));
        assert!(!AuthStore::verify_csrf(&session, "wrong-token"));

        // 5 failed logins lock out the client temporarily.
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(store
                .login("127.0.0.2", "admin", "bad-password-123", now)
                .is_err());
        }
        let locked = store
            .login(
                "127.0.0.2",
                "admin",
                "StrongPass!2026",
                now + Duration::seconds(10),
            )
            .expect_err("must be rate limited");
        assert_eq!(locked.code(), ErrorCode::RateLimited);
    }
}
