//! Pure-Rust self-signed & custom TLS certificate management for `fwguard-web`.
//!
//! Ensures direct browser access (`https://<server-ip>:8448`) is encrypted
//! end-to-end with TLS 1.3 out of the box, with `0600` private key permissions
//! and zero OpenSSL runtime dependencies.

use std::fs;
use std::path::{Path, PathBuf};

use fw_core::error::{ErrorCode, FwError};

/// Paths to the PEM certificate and private key pair.
#[derive(Debug, Clone)]
pub struct TlsMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Ensure a valid self-signed TLS certificate & private key exist under `tls_dir`.
///
/// Reuses existing files if present; otherwise generates a fresh ECDSA certificate
/// valid for `localhost`, `127.0.0.1`, `::1`, plus every user-supplied SAN
/// (public IP or hostname).
pub fn ensure_auto_tls(tls_dir: &Path, extra_sans: &[String]) -> Result<TlsMaterial, FwError> {
    ensure_auto_tls_with_status(tls_dir, extra_sans).map(|(mat, _)| mat)
}

/// Same as [`ensure_auto_tls`], also returning `true` if a new certificate pair was created.
pub fn ensure_auto_tls_with_status(
    tls_dir: &Path,
    extra_sans: &[String],
) -> Result<(TlsMaterial, bool), FwError> {
    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");

    if cert_path.exists() && key_path.exists() {
        return Ok((
            TlsMaterial {
                cert_path,
                key_path,
            },
            false,
        ));
    }

    fs::create_dir_all(tls_dir).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "failed to create TLS directory",
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tls_dir, fs::Permissions::from_mode(0o700));
    }

    let mut sans = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    for san in extra_sans {
        let trimmed = san.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_owned());
        }
    }

    let certified = rcgen::generate_simple_self_signed(sans).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "failed to generate self-signed TLS certificate",
        )
    })?;

    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    fs::write(&cert_path, cert_pem).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "failed to write TLS certificate file",
        )
    })?;
    fs::write(&key_path, key_pem).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "failed to write TLS private key file",
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }

    Ok((
        TlsMaterial {
            cert_path,
            key_path,
        },
        true,
    ))
}
