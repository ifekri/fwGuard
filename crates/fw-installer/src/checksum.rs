//! `SHA256SUMS` manifest parser and cryptographic binary verifier.

use std::collections::BTreeMap;
use std::path::Path;

use fw_core::error::{ErrorCode, FwError};
use fw_core::hash::sha256_hex;

/// Maximum accepted `SHA256SUMS` manifest size (1 MiB).
pub const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;

/// Parsed SHA-256 manifest mapping file basename -> lowercase 64-char hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumManifest {
    entries: BTreeMap<String, String>,
}

impl ChecksumManifest {
    /// Parse a standard GNU `sha256sum` text manifest (`<hex>  <path>` or `<hex> *<path>`).
    pub fn parse(text: &str) -> Result<Self, FwError> {
        let mut entries = BTreeMap::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (digest_raw, name_raw) = line.split_once(char::is_whitespace).ok_or_else(|| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "malformed line in SHA256SUMS manifest",
                )
                .with_detail("line", (idx + 1).to_string())
            })?;
            let digest = digest_raw.trim().to_ascii_lowercase();
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "invalid SHA-256 digest in SHA256SUMS manifest",
                )
                .with_detail("line", (idx + 1).to_string()));
            }
            let cleaned = name_raw.trim().trim_start_matches('*');
            let basename = Path::new(cleaned)
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    FwError::new(
                        ErrorCode::VerificationFailed,
                        "invalid artifact path in SHA256SUMS manifest",
                    )
                    .with_detail("line", (idx + 1).to_string())
                })?;
            if entries.insert(basename.to_owned(), digest).is_some() {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "duplicate artifact entry in SHA256SUMS manifest",
                )
                .with_detail("artifact", basename.to_owned()));
            }
        }
        if entries.is_empty() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "SHA256SUMS manifest contains no checksum entries",
            ));
        }
        Ok(Self { entries })
    }

    /// Load and parse a `SHA256SUMS` file safely (rejecting symlinks and oversized files).
    pub fn load(path: &Path) -> Result<Self, FwError> {
        let bytes = crate::paths::read_verified_regular_file(path, MAX_CHECKSUMS_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "SHA256SUMS manifest must be valid UTF-8",
            )
        })?;
        Self::parse(&text)
    }

    /// Verify that `actual_bytes` for `artifact_name` exactly match the manifest digest.
    pub fn verify_bytes(
        &self,
        artifact_name: &str,
        actual_bytes: &[u8],
    ) -> Result<String, FwError> {
        let expected = self.entries.get(artifact_name).ok_or_else(|| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "artifact missing from SHA256SUMS manifest",
            )
            .with_detail("artifact", artifact_name.to_owned())
        })?;
        let actual = sha256_hex(actual_bytes);
        if &actual != expected {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "SHA-256 checksum mismatch for installation binary",
            )
            .with_detail("artifact", artifact_name.to_owned())
            .with_detail("expected", expected.clone())
            .with_detail("actual", actual));
        }
        Ok(actual)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gnu_and_binary_mode_checksum_lines() {
        let content = format!(
            "# release checksums\n{}  ./fwguard\n{} *fwguardd\n",
            sha256_hex(b"cli-bytes"),
            sha256_hex(b"daemon-bytes")
        );
        let manifest = ChecksumManifest::parse(&content).expect("parse");
        assert!(manifest.verify_bytes("fwguard", b"cli-bytes").is_ok());
        assert!(manifest.verify_bytes("fwguardd", b"daemon-bytes").is_ok());
    }

    #[test]
    fn rejects_mismatched_and_missing_artifacts() {
        let content = format!("{}  fwguard\n", sha256_hex(b"good"));
        let manifest = ChecksumManifest::parse(&content).expect("parse");
        let err = manifest
            .verify_bytes("fwguard", b"tampered")
            .expect_err("mismatch");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        let missing = manifest
            .verify_bytes("fwguardd", b"anything")
            .expect_err("missing");
        assert_eq!(missing.code(), ErrorCode::VerificationFailed);
    }

    #[test]
    fn rejects_duplicate_or_malformed_lines() {
        assert!(ChecksumManifest::parse("not-a-hex-digest  fwguard\n").is_err());
        let dup = format!("{0}  fwguard\n{0}  ./fwguard\n", sha256_hex(b"x"));
        assert!(ChecksumManifest::parse(&dup).is_err());
    }
}
