//! Pure-Rust self-updater, GitHub Releases client, and auto-update toggle control.
//!
//! Safety invariants (`docs/18-INSTALL-UPDATE.md`, `docs/17-SECURITY.md`):
//! - Enforces HTTPS-only downloads constrained to an explicit GitHub host allowlist
//!   and strips credentials across redirects.
//! - Verifies top-level `SHA256SUMS` digests BEFORE decompressing archives, and
//!   rejects symlinks, hardlinks, device nodes, or path traversal inside tarballs.
//! - Refuses upgrades while a firewall recovery transaction is awaiting confirmation.
//! - Snapshots installed binaries and systemd units before replacement and rolls
//!   them back atomically if `fwguardd.service` fails post-update health checks.
//! - Respects explicit ON/OFF auto-update toggle (`auto_update_enabled` +
//!   `fwguard-updater.timer`), defaulting `fwguard-web.service` state unchanged.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::SecondsFormat;
use flate2::read::GzDecoder;
use fw_core::error::{ErrorCode, FwError};
pub use fw_core::updater::{
    sanitize_summary, validate_repo_slug, SemVer, UpdaterConfig, DEFAULT_CHECK_INTERVAL_HOURS,
    DEFAULT_GITHUB_REPO, MAX_CHECK_INTERVAL_HOURS, MIN_CHECK_INTERVAL_HOURS,
};
use fw_platform::discovery::SYSTEMCTL_PATHS;
use fw_platform::runner::CommandRunner;
use fw_recovery::manifest::load_manifest;
use serde::{Deserialize, Serialize};
use tar::{Archive, EntryType};

use crate::checksum::{ChecksumManifest, MAX_CHECKSUMS_BYTES};
use crate::install::{InstallContext, MAX_BINARY_BYTES};
use crate::paths::{
    ensure_real_dir, read_verified_regular_file, write_atomic_with_mode, InstallPaths,
};

/// Systemd timer unit driving periodic automatic updates.
pub const UPDATER_TIMER_UNIT: &str = "fwguard-updater.timer";
/// Systemd oneshot service executed by [`UPDATER_TIMER_UNIT`].
pub const UPDATER_SERVICE_UNIT: &str = "fwguard-updater.service";

/// Maximum accepted GitHub API JSON payload size (1 MiB).
pub const MAX_JSON_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum accepted release archive download size (256 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum total decompressed tar stream size (512 MiB; mitigates gzip bombs).
pub const MAX_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum single systemd unit file size accepted from a release tarball.
pub const MAX_UNIT_FILE_BYTES: usize = 64 * 1024;
/// Maximum size for optional local GitHub token file.
pub const MAX_TOKEN_FILE_BYTES: usize = 512;

const MAX_HTTP_REDIRECTS: usize = 5;
const EXPECTED_BINARY_NAMES: [&str; 4] = ["fwguard", "fwguardd", "fwguard-recovery", "fwguard-web"];

/// Load updater config from `paths`, returning `(config, existed_on_disk)`.
pub fn load_updater_config(paths: &InstallPaths) -> Result<(UpdaterConfig, bool), FwError> {
    let cfg_path = paths.updater_config_file();
    match fs::symlink_metadata(&cfg_path) {
        Ok(_) => {
            let bytes = read_verified_regular_file(&cfg_path, MAX_JSON_RESPONSE_BYTES)?;
            let mut parsed: UpdaterConfig = serde_json::from_slice(&bytes).map_err(|_| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "updater configuration JSON is malformed",
                )
            })?;
            parsed.normalize()?;
            Ok((parsed, true))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok((UpdaterConfig::default(), false))
        }
        Err(_) => Err(FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect updater configuration file",
        )),
    }
}

/// Persist configuration atomically with `0644` permissions inside `etc_dir`.
pub fn save_updater_config(paths: &InstallPaths, cfg: &UpdaterConfig) -> Result<(), FwError> {
    let mut normalized = cfg.clone();
    normalized.normalize()?;
    ensure_real_dir(&paths.etc_dir, 0o750)?;
    let bytes = serde_json::to_vec_pretty(&normalized).map_err(|_| {
        FwError::new(
            ErrorCode::InternalError,
            "failed to encode updater configuration",
        )
    })?;
    write_atomic_with_mode(&paths.updater_config_file(), &bytes, 0o644)
}

/// Verify that a release download URL is strictly HTTPS targeting an allowlisted GitHub host.
pub fn validate_release_url(url: &str) -> Result<(), FwError> {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(char::is_control)
        || url.contains(char::is_whitespace)
    {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "release URL contains invalid characters or length",
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "updater only allows HTTPS release URLs",
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "release URL authority is missing or contains embedded credentials",
        ));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = host == "api.github.com"
        || host == "github.com"
        || is_allowed_subdomain(&host, ".github.com")
        || is_allowed_subdomain(&host, ".githubusercontent.com");
    if !allowed {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "release URL host is outside the allowlisted GitHub domains",
        )
        .with_detail("host", host));
    }
    Ok(())
}

fn is_allowed_subdomain(host: &str, suffix: &str) -> bool {
    let Some(prefix) = host.strip_suffix(suffix) else {
        return false;
    };
    !prefix.is_empty()
        && !prefix.starts_with('.')
        && !prefix.ends_with('.')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Normalize host CPU architecture (`uname -m` or `std::env::consts::ARCH`) to release naming.
pub fn canonical_release_arch(raw: &str) -> Result<&'static str, FwError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => Ok("x86_64"),
        "aarch64" | "arm64" => Ok("aarch64"),
        other => Err(FwError::new(
            ErrorCode::UnsupportedOs,
            "automatic release binaries are published for x86_64 and aarch64 Linux only",
        )
        .with_detail("arch", other.to_owned())),
    }
}

/// Metadata describing one published release and its architecture-matched tarball + checksums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRelease {
    pub tag_name: String,
    pub version: SemVer,
    pub prerelease: bool,
    pub html_url: String,
    pub published_at: Option<String>,
    pub tarball_name: String,
    pub tarball_url: String,
    pub checksums_url: String,
}

/// Injectable release client enabling deterministic offline tests of all update workflows.
pub trait ReleaseClient {
    fn fetch_latest_release(
        &self,
        repo: &str,
        allow_prerelease: bool,
        target_arch: &str,
    ) -> Result<RemoteRelease, FwError>;

    fn fetch_release_by_tag(
        &self,
        repo: &str,
        tag: &str,
        target_arch: &str,
    ) -> Result<RemoteRelease, FwError>;

    fn download_text(&self, url: &str, max_bytes: usize) -> Result<String, FwError>;
    fn download_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, FwError>;
}

/// Production HTTPS GitHub Releases client powered by `ureq` + `rustls` (`ring`).
pub struct GitHubReleaseClient {
    agent: ureq::Agent,
    api_token: Option<String>,
}

impl GitHubReleaseClient {
    /// Construct a hardened HTTPS client reading an optional bearer token from
    /// `FWGUARD_GITHUB_TOKEN` or `paths.github_token_file()` (if present).
    pub fn new(paths: &InstallPaths) -> Result<Self, FwError> {
        let tls_config = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(ring_crypto_provider())
            .build();
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(tls_config)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(120)))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let api_token = read_optional_token(paths);
        Ok(Self { agent, api_token })
    }

    fn fetch_checked_bytes(
        &self,
        initial_url: &str,
        accept: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, FwError> {
        let mut current = initial_url.to_owned();
        let user_agent = format!("fwguard/{}", env!("CARGO_PKG_VERSION"));

        for _hop in 0..=MAX_HTTP_REDIRECTS {
            validate_release_url(&current)?;
            let mut req = self
                .agent
                .get(&current)
                .header("User-Agent", &user_agent)
                .header("Accept", accept)
                .header("Accept-Encoding", "identity");

            // Never leak bearer tokens across redirects to third-party CDN buckets.
            if current.starts_with("https://api.github.com/") {
                req = req.header("X-GitHub-Api-Version", "2022-11-28");
                if let Some(tok) = &self.api_token {
                    req = req.header("Authorization", &format!("Bearer {tok}"));
                }
            }

            let mut resp = req.call().map_err(|err| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "failed to query GitHub release endpoint",
                )
                .with_detail("error", sanitize_summary(&err.to_string()))
            })?;

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let location = resp
                    .headers()
                    .get(ureq::http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        FwError::new(
                            ErrorCode::VerificationFailed,
                            "redirect response missing Location header",
                        )
                    })?;
                validate_release_url(&location)?;
                current = location;
                continue;
            }

            if status == 404 {
                return Err(FwError::new(
                    ErrorCode::NotFound,
                    "release or asset was not found on GitHub",
                ));
            }
            if status == 401 || status == 403 {
                return Err(FwError::new(
                    ErrorCode::AuthRequired,
                    "GitHub rejected the release request (rate limit or private repository authentication)",
                )
                .with_detail("status", status.to_string()));
            }
            if !(200..300).contains(&status) {
                return Err(FwError::new(
                    ErrorCode::StorageUnavailable,
                    "GitHub release endpoint returned an unexpected status",
                )
                .with_detail("status", status.to_string()));
            }

            return resp
                .body_mut()
                .with_config()
                .limit(max_bytes as u64)
                .read_to_vec()
                .map_err(|err| {
                    FwError::new(
                        ErrorCode::MessageTooLarge,
                        "failed reading release payload or payload exceeded size budget",
                    )
                    .with_detail("error", sanitize_summary(&err.to_string()))
                });
        }

        Err(FwError::new(
            ErrorCode::VerificationFailed,
            "exceeded maximum allowed HTTPS redirects",
        ))
    }
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn read_optional_token(paths: &InstallPaths) -> Option<String> {
    if let Ok(env_tok) = std::env::var("FWGUARD_GITHUB_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_FILE_BYTES
            && !trimmed.chars().any(char::is_control)
        {
            return Some(trimmed.to_owned());
        }
    }
    let token_path = paths.github_token_file();
    let bytes = read_verified_regular_file(&token_path, MAX_TOKEN_FILE_BYTES).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseJson {
    tag_name: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    html_url: String,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAssetJson>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetJson {
    name: String,
    browser_download_url: String,
}

impl ReleaseClient for GitHubReleaseClient {
    fn fetch_latest_release(
        &self,
        repo: &str,
        allow_prerelease: bool,
        target_arch: &str,
    ) -> Result<RemoteRelease, FwError> {
        let slug = validate_repo_slug(repo)?;
        let arch = canonical_release_arch(target_arch)?;
        if !allow_prerelease {
            let url = format!("https://api.github.com/repos/{slug}/releases/latest");
            let raw = self.fetch_checked_bytes(
                &url,
                "application/vnd.github+json",
                MAX_JSON_RESPONSE_BYTES,
            )?;
            let parsed: GitHubReleaseJson = serde_json::from_slice(&raw).map_err(|_| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "malformed GitHub latest release response",
                )
            })?;
            return parse_github_release(parsed, arch);
        }

        let url = format!("https://api.github.com/repos/{slug}/releases?per_page=15");
        let raw =
            self.fetch_checked_bytes(&url, "application/vnd.github+json", MAX_JSON_RESPONSE_BYTES)?;
        let list: Vec<GitHubReleaseJson> = serde_json::from_slice(&raw).map_err(|_| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "malformed GitHub releases list response",
            )
        })?;

        let mut best: Option<RemoteRelease> = None;
        for item in list {
            if item.draft {
                continue;
            }
            if let Ok(candidate) = parse_github_release(item, arch) {
                if best
                    .as_ref()
                    .map(|b| candidate.version > b.version)
                    .unwrap_or(true)
                {
                    best = Some(candidate);
                }
            }
        }
        best.ok_or_else(|| {
            FwError::new(
                ErrorCode::NotFound,
                "no published non-draft release matched this host architecture",
            )
            .with_detail("arch", arch.to_owned())
        })
    }

    fn fetch_release_by_tag(
        &self,
        repo: &str,
        tag: &str,
        target_arch: &str,
    ) -> Result<RemoteRelease, FwError> {
        let slug = validate_repo_slug(repo)?;
        let arch = canonical_release_arch(target_arch)?;
        let clean_tag = validate_tag_name(tag)?;
        let url = format!("https://api.github.com/repos/{slug}/releases/tags/{clean_tag}");
        let raw =
            self.fetch_checked_bytes(&url, "application/vnd.github+json", MAX_JSON_RESPONSE_BYTES)?;
        let parsed: GitHubReleaseJson = serde_json::from_slice(&raw).map_err(|_| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "malformed GitHub tagged release response",
            )
        })?;
        parse_github_release(parsed, arch)
    }

    fn download_text(&self, url: &str, max_bytes: usize) -> Result<String, FwError> {
        let bytes = self.download_bytes(url, max_bytes)?;
        String::from_utf8(bytes).map_err(|_| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "downloaded manifest is not valid UTF-8",
            )
        })
    }

    fn download_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, FwError> {
        self.fetch_checked_bytes(url, "application/octet-stream", max_bytes)
    }
}

fn validate_tag_name(tag: &str) -> Result<String, FwError> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(FwError::invalid(
            "version",
            "release tag may contain only ASCII alphanumerics, `.`, `-`, or `_`",
        ));
    }
    let normalized = if trimmed.starts_with('v') || trimmed.starts_with('V') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    };
    let _ = SemVer::parse(&normalized)?;
    Ok(normalized)
}

fn parse_github_release(raw: GitHubReleaseJson, arch: &str) -> Result<RemoteRelease, FwError> {
    if raw.draft {
        return Err(FwError::new(
            ErrorCode::NotFound,
            "refusing draft GitHub release",
        ));
    }
    let version = SemVer::parse(&raw.tag_name)?;
    let expected_tarball = format!("fwguard-linux-{arch}.tar.gz");
    let tarball = raw
        .assets
        .iter()
        .find(|a| a.name == expected_tarball)
        .ok_or_else(|| {
            FwError::new(
                ErrorCode::NotFound,
                "release does not contain an archive for this host architecture",
            )
            .with_detail("expected_asset", expected_tarball.clone())
        })?;
    let sums = raw
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS")
        .ok_or_else(|| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "release is missing required SHA256SUMS manifest; refusing unverified download",
            )
        })?;

    validate_release_url(&tarball.browser_download_url)?;
    validate_release_url(&sums.browser_download_url)?;
    if !raw.html_url.is_empty() {
        validate_release_url(&raw.html_url)?;
    }

    Ok(RemoteRelease {
        tag_name: raw.tag_name,
        version,
        prerelease: raw.prerelease,
        html_url: raw.html_url,
        published_at: raw.published_at,
        tarball_name: expected_tarball,
        tarball_url: tarball.browser_download_url.clone(),
        checksums_url: sums.browser_download_url.clone(),
    })
}

/// Extracted and cryptographically verified payload from a release `.tar.gz`.
#[derive(Debug, Clone)]
pub struct ExtractedRelease {
    pub archive_sha256: String,
    pub binaries: BTreeMap<String, Vec<u8>>,
    pub systemd_units: BTreeMap<String, Vec<u8>>,
}

/// Verify `archive_bytes` against `checksums_text` (`SHA256SUMS`), stream-decompress
/// with strict size caps, reject unsafe tar entry types/paths, and verify inner checksums.
pub fn verify_and_extract_tarball(
    archive_bytes: &[u8],
    checksums_text: &str,
    archive_name: &str,
) -> Result<ExtractedRelease, FwError> {
    if archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "release archive exceeds maximum allowed byte budget",
        ));
    }

    let manifest = ChecksumManifest::parse(checksums_text)?;
    let archive_sha256 = manifest.verify_bytes(archive_name, archive_bytes)?;

    let decoder = GzDecoder::new(archive_bytes);
    let limited = decoder.take(MAX_DECOMPRESSED_BYTES + 1);
    let mut archive = Archive::new(limited);

    let mut binaries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut systemd_units: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut inner_sums: Option<String> = None;

    let entries = archive.entries().map_err(|_| {
        FwError::new(
            ErrorCode::VerificationFailed,
            "corrupt gzip/tar stream in release archive",
        )
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|_| {
            FwError::new(
                ErrorCode::VerificationFailed,
                "malformed tar entry in release archive",
            )
        })?;
        let entry_type = entry.header().entry_type();
        if entry_type == EntryType::Directory {
            continue;
        }
        if entry_type != EntryType::Regular {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "release archive contains forbidden symlink, hardlink, or special file entry",
            ));
        }

        let entry_path = entry
            .path()
            .map_err(|_| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "release archive contains non-UTF-8 or invalid path",
                )
            })?
            .into_owned();

        let rel_components = sanitize_tar_components(&entry_path)?;
        if rel_components.is_empty() {
            continue;
        }

        // Expect top-level directory `fwguard-linux-<arch>/...` or direct layout.
        let inner: Vec<String> =
            if rel_components.len() >= 2 && rel_components[0].starts_with("fwguard-linux-") {
                rel_components[1..].to_vec()
            } else {
                rel_components
            };

        if inner.len() == 1 {
            let name = &inner[0];
            if EXPECTED_BINARY_NAMES.contains(&name.as_str()) {
                let bytes = read_bounded_tar_entry(&mut entry, MAX_BINARY_BYTES)?;
                binaries.insert(name.clone(), bytes);
            } else if name == "SHA256SUMS" {
                let bytes = read_bounded_tar_entry(&mut entry, MAX_CHECKSUMS_BYTES)?;
                let text = String::from_utf8(bytes).map_err(|_| {
                    FwError::new(
                        ErrorCode::VerificationFailed,
                        "inner SHA256SUMS inside archive is not valid UTF-8",
                    )
                })?;
                inner_sums = Some(text);
            }
        } else if inner.len() == 2 && inner[0] == "systemd" {
            let unit_name = &inner[1];
            if is_valid_systemd_unit_name(unit_name) {
                let bytes = read_bounded_tar_entry(&mut entry, MAX_UNIT_FILE_BYTES)?;
                systemd_units.insert(unit_name.clone(), bytes);
            }
        }
    }

    for required in EXPECTED_BINARY_NAMES {
        if !binaries.contains_key(required) {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "release archive is missing a required FWGuard binary",
            )
            .with_detail("binary", required.to_owned()));
        }
    }

    if let Some(text) = inner_sums {
        let inner_manifest = ChecksumManifest::parse(&text)?;
        for required in EXPECTED_BINARY_NAMES {
            let bytes = &binaries[required];
            inner_manifest.verify_bytes(required, bytes)?;
        }
    }

    Ok(ExtractedRelease {
        archive_sha256,
        binaries,
        systemd_units,
    })
}

fn sanitize_tar_components(path: &Path) -> Result<Vec<String>, FwError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    FwError::new(
                        ErrorCode::VerificationFailed,
                        "tar entry path is not valid UTF-8",
                    )
                })?;
                if s.contains('\\') || s.contains('\0') {
                    return Err(FwError::new(
                        ErrorCode::VerificationFailed,
                        "tar entry path contains forbidden characters",
                    ));
                }
                parts.push(s.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FwError::new(
                    ErrorCode::VerificationFailed,
                    "tar entry attempts path traversal outside staging root",
                ));
            }
        }
    }
    Ok(parts)
}

fn read_bounded_tar_entry<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, FwError> {
    let mut buf = Vec::new();
    let mut capped = reader.take((max_bytes as u64) + 1);
    capped.read_to_end(&mut buf).map_err(|_| {
        FwError::new(
            ErrorCode::VerificationFailed,
            "failed reading file payload from release archive",
        )
    })?;
    if buf.len() > max_bytes {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "tar entry exceeds maximum allowed file size",
        ));
    }
    Ok(buf)
}

fn is_valid_systemd_unit_name(name: &str) -> bool {
    (name.ends_with(".service") || name.ends_with(".timer"))
        && name.len() <= 64
        && name.starts_with("fwguard")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Summary of auto-update configuration and systemd timer state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatusReport {
    pub current_version: String,
    pub auto_update_enabled: bool,
    pub config_exists: bool,
    pub repository: String,
    pub allow_prerelease: bool,
    pub check_interval_hours: u32,
    pub timer_unit: String,
    pub timer_state: String,
    pub last_checked_utc: Option<String>,
    pub last_known_version: Option<String>,
    pub last_updated_utc: Option<String>,
    pub last_result: Option<String>,
}

/// Result returned when checking GitHub Releases for a newer version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckReport {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub prerelease: bool,
    pub auto_update_enabled: bool,
    pub repository: String,
    pub release_url: String,
    pub checked_at_utc: String,
}

/// Options controlling `fwguard update apply`.
#[derive(Debug, Clone)]
pub struct UpdateApplyOptions {
    pub paths: InstallPaths,
    /// True when invoked from background timer (`--auto`): exits cleanly if disabled.
    pub auto_triggered: bool,
    /// Optional explicit version tag (defaults to latest release).
    pub target_version: Option<String>,
    /// Override `allow_prerelease` from config when `Some`.
    pub allow_prerelease: Option<bool>,
    /// Reinstall even if remote version equals current version.
    pub force: bool,
    /// Dry-run preview without modifying binaries or restarting services.
    pub plan: bool,
    /// Restart systemd units (`false` when staging under `--root`).
    pub manage_services: bool,
}

/// Outcome returned by [`apply_update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyReport {
    pub dry_run: bool,
    pub updated: bool,
    pub skipped_reason: Option<String>,
    pub current_version: String,
    pub target_version: Option<String>,
    pub auto_update_enabled: bool,
    pub archive_sha256: Option<String>,
    pub checksums_verified: bool,
    pub services_restarted: Vec<String>,
    pub firewall_rules_modified: bool,
    pub rolled_back: bool,
}

/// Inspect auto-updater settings and live systemd timer status without mutating state.
pub fn get_update_status(
    runner: &dyn CommandRunner,
    paths: &InstallPaths,
) -> Result<UpdateStatusReport, FwError> {
    let (cfg, existed) = load_updater_config(paths)?;
    let timer_state = probe_updater_timer_state(runner, paths);
    Ok(UpdateStatusReport {
        current_version: SemVer::running().to_string(),
        auto_update_enabled: cfg.auto_update_enabled,
        config_exists: existed,
        repository: cfg.repository,
        allow_prerelease: cfg.allow_prerelease,
        check_interval_hours: cfg.check_interval_hours,
        timer_unit: UPDATER_TIMER_UNIT.to_owned(),
        timer_state,
        last_checked_utc: cfg.last_checked_utc,
        last_known_version: cfg.last_known_version,
        last_updated_utc: cfg.last_updated_utc,
        last_result: cfg.last_result,
    })
}

/// Enable or disable automatic updates persistently and toggle `fwguard-updater.timer`.
pub fn set_auto_update(
    ctx: &InstallContext<'_>,
    paths: &InstallPaths,
    enabled: bool,
    repository_override: Option<&str>,
    interval_hours: Option<u32>,
    manage_timer: bool,
) -> Result<UpdateStatusReport, FwError> {
    if paths.is_system_default() && !ctx.is_linux {
        return Err(FwError::new(
            ErrorCode::UnsupportedOs,
            "system-wide auto-update configuration is supported on Linux hosts only (use --root for staging)",
        ));
    }
    if paths.is_system_default() && !ctx.is_root {
        return Err(FwError::new(
            ErrorCode::AuthRequired,
            "root privileges are required to change auto-update settings; rerun with sudo",
        ));
    }

    let (mut cfg, _) = load_updater_config(paths)?;
    cfg.auto_update_enabled = enabled;
    if let Some(repo) = repository_override {
        cfg.repository = validate_repo_slug(repo)?;
    }
    if let Some(hours) = interval_hours {
        cfg.check_interval_hours = hours;
    }
    cfg.last_result = Some(if enabled {
        "auto-update enabled by administrator".to_owned()
    } else {
        "auto-update disabled by administrator".to_owned()
    });
    save_updater_config(paths, &cfg)?;

    #[cfg(unix)]
    if paths.is_system_default() {
        apply_etc_group_ownership(paths);
    }

    if manage_timer && paths.is_system_default() {
        sync_updater_timer(ctx.runner, enabled)?;
    }

    get_update_status(ctx.runner, paths)
}

/// Query GitHub Releases for the latest release compatible with this host architecture.
pub fn check_for_update(
    ctx: &InstallContext<'_>,
    paths: &InstallPaths,
    client: &dyn ReleaseClient,
    prerelease_override: Option<bool>,
    persist_metadata: bool,
) -> Result<UpdateCheckReport, FwError> {
    let (mut cfg, _) = load_updater_config(paths)?;
    let current = SemVer::running();
    let allow_pre = prerelease_override.unwrap_or(cfg.allow_prerelease);
    let arch = canonical_release_arch(std::env::consts::ARCH)?;
    let remote = client.fetch_latest_release(&cfg.repository, allow_pre, arch)?;
    let checked_at = ctx.now_utc.to_rfc3339_opts(SecondsFormat::Secs, true);
    let update_available = remote.version > current;

    if persist_metadata {
        cfg.last_checked_utc = Some(checked_at.clone());
        cfg.last_known_version = Some(remote.version.to_string());
        cfg.last_result = Some(if update_available {
            format!("update {} available", remote.version)
        } else {
            format!("up to date ({current})")
        });
        save_updater_config(paths, &cfg)?;
    }

    Ok(UpdateCheckReport {
        current_version: current.to_string(),
        latest_version: remote.version.to_string(),
        latest_tag: remote.tag_name,
        update_available,
        prerelease: remote.prerelease,
        auto_update_enabled: cfg.auto_update_enabled,
        repository: cfg.repository,
        release_url: remote.html_url,
        checked_at_utc: checked_at,
    })
}

/// Download, SHA-256 verify, atomically stage, and apply an upgrade with automatic rollback.
pub fn apply_update(
    ctx: &InstallContext<'_>,
    opts: &UpdateApplyOptions,
    client: &dyn ReleaseClient,
) -> Result<UpdateApplyReport, FwError> {
    let (mut cfg, _) = load_updater_config(&opts.paths)?;
    let current = SemVer::running();

    if opts.auto_triggered && !cfg.auto_update_enabled {
        return Ok(UpdateApplyReport {
            dry_run: opts.plan,
            updated: false,
            skipped_reason: Some("auto_update_disabled".to_owned()),
            current_version: current.to_string(),
            target_version: None,
            auto_update_enabled: false,
            archive_sha256: None,
            checksums_verified: false,
            services_restarted: Vec::new(),
            firewall_rules_modified: false,
            rolled_back: false,
        });
    }

    if !opts.plan && opts.paths.is_system_default() {
        if !ctx.is_linux {
            return Err(FwError::new(
                ErrorCode::UnsupportedOs,
                "system-wide binary updates are supported on Linux hosts only (use --plan or --root)",
            ));
        }
        if !ctx.is_root {
            return Err(FwError::new(
                ErrorCode::AuthRequired,
                "root privileges are required to update FWGuard; rerun with sudo",
            ));
        }
    }

    // Refuse update while an unconfirmed firewall transaction is waiting for confirmation.
    if opts.paths.recovery_dir.exists() {
        if let Some(manifest) = load_manifest(&opts.paths.recovery_dir)? {
            if manifest.state.is_active_lock() {
                return Err(FwError::new(
                    ErrorCode::StaleRevision,
                    "cannot update FWGuard while a recovery transaction is awaiting confirmation; run `fwguard policy confirm` or `fwguard policy rollback` first",
                ));
            }
        }
    }

    let arch = canonical_release_arch(std::env::consts::ARCH)?;
    let allow_pre = opts.allow_prerelease.unwrap_or(cfg.allow_prerelease);
    let remote = match opts.target_version.as_deref() {
        Some(tag) => client.fetch_release_by_tag(&cfg.repository, tag, arch)?,
        None => client.fetch_latest_release(&cfg.repository, allow_pre, arch)?,
    };

    let checked_at = ctx.now_utc.to_rfc3339_opts(SecondsFormat::Secs, true);
    if !opts.force && remote.version <= current {
        if !opts.plan && opts.paths.etc_dir.exists() {
            cfg.last_checked_utc = Some(checked_at);
            cfg.last_known_version = Some(remote.version.to_string());
            cfg.last_result = Some(format!("up to date ({current})"));
            let _ = save_updater_config(&opts.paths, &cfg);
        }
        return Ok(UpdateApplyReport {
            dry_run: opts.plan,
            updated: false,
            skipped_reason: Some("already_up_to_date".to_owned()),
            current_version: current.to_string(),
            target_version: Some(remote.version.to_string()),
            auto_update_enabled: cfg.auto_update_enabled,
            archive_sha256: None,
            checksums_verified: false,
            services_restarted: Vec::new(),
            firewall_rules_modified: false,
            rolled_back: false,
        });
    }

    if opts.plan {
        return Ok(UpdateApplyReport {
            dry_run: true,
            updated: false,
            skipped_reason: None,
            current_version: current.to_string(),
            target_version: Some(remote.version.to_string()),
            auto_update_enabled: cfg.auto_update_enabled,
            archive_sha256: None,
            checksums_verified: true,
            services_restarted: Vec::new(),
            firewall_rules_modified: false,
            rolled_back: false,
        });
    }

    // Download SHA256SUMS + release tarball and verify before modifying any host file.
    let checksums_text = client.download_text(&remote.checksums_url, MAX_CHECKSUMS_BYTES)?;
    let archive_bytes = client.download_bytes(&remote.tarball_url, MAX_ARCHIVE_BYTES)?;
    let extracted =
        verify_and_extract_tarball(&archive_bytes, &checksums_text, &remote.tarball_name)?;

    ensure_real_dir(&opts.paths.bin_dir, 0o755)?;
    ensure_real_dir(&opts.paths.libexec_dir, 0o755)?;
    ensure_real_dir(&opts.paths.systemd_dir, 0o755)?;

    let backup = snapshot_existing_targets(&opts.paths, &extracted)?;

    let write_res = install_extracted_targets(&opts.paths, &extracted);
    if let Err(err) = write_res {
        let _ = restore_snapshot(&backup);
        return Err(err);
    }

    let mut restarted = Vec::new();
    if opts.manage_services && opts.paths.is_system_default() {
        match restart_services_safely(ctx.runner, cfg.auto_update_enabled) {
            Ok(list) => restarted = list,
            Err(err) => {
                let _ = restore_snapshot(&backup);
                let _ = run_systemctl(ctx.runner, &["daemon-reload"]);
                let _ = run_systemctl(ctx.runner, &["restart", "fwguardd.service"]);
                cfg.last_checked_utc = Some(checked_at);
                cfg.last_known_version = Some(remote.version.to_string());
                cfg.last_result = Some(format!(
                    "update to {} failed health check and rolled back",
                    remote.version
                ));
                let _ = save_updater_config(&opts.paths, &cfg);
                return Err(err.with_detail("rolled_back", "true"));
            }
        }
    }

    cfg.last_checked_utc = Some(checked_at.clone());
    cfg.last_known_version = Some(remote.version.to_string());
    cfg.last_updated_utc = Some(checked_at);
    cfg.last_result = Some(format!("updated to {}", remote.version));
    save_updater_config(&opts.paths, &cfg)?;

    Ok(UpdateApplyReport {
        dry_run: false,
        updated: true,
        skipped_reason: None,
        current_version: current.to_string(),
        target_version: Some(remote.version.to_string()),
        auto_update_enabled: cfg.auto_update_enabled,
        archive_sha256: Some(extracted.archive_sha256),
        checksums_verified: true,
        services_restarted: restarted,
        firewall_rules_modified: false,
        rolled_back: false,
    })
}

struct TargetBackup {
    files: Vec<(PathBuf, Option<Vec<u8>>, u32)>,
}

fn target_destination(paths: &InstallPaths, name: &str) -> PathBuf {
    if name == "fwguard" {
        paths.bin_dir.join(name)
    } else {
        paths.libexec_dir.join(name)
    }
}

fn snapshot_existing_targets(
    paths: &InstallPaths,
    extracted: &ExtractedRelease,
) -> Result<TargetBackup, FwError> {
    let mut files = Vec::new();
    for name in extracted.binaries.keys() {
        let dest = target_destination(paths, name);
        let prev = read_optional_regular(&dest, MAX_BINARY_BYTES)?;
        files.push((dest, prev, 0o755));
    }
    for unit_name in extracted.systemd_units.keys() {
        let dest = paths.systemd_dir.join(unit_name);
        let prev = read_optional_regular(&dest, MAX_UNIT_FILE_BYTES)?;
        files.push((dest, prev, 0o644));
    }
    Ok(TargetBackup { files })
}

fn read_optional_regular(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, FwError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_verified_regular_file(path, max_bytes)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect existing installation artifact before upgrade",
        )
        .with_detail("path", path.display().to_string())),
    }
}

fn install_extracted_targets(
    paths: &InstallPaths,
    extracted: &ExtractedRelease,
) -> Result<(), FwError> {
    for (name, bytes) in &extracted.binaries {
        let dest = target_destination(paths, name);
        write_atomic_with_mode(&dest, bytes, 0o755)?;
    }
    for (unit_name, bytes) in &extracted.systemd_units {
        let dest = paths.systemd_dir.join(unit_name);
        write_atomic_with_mode(&dest, bytes, 0o644)?;
    }
    Ok(())
}

fn restore_snapshot(backup: &TargetBackup) -> Result<(), FwError> {
    for (path, prev_bytes, mode) in &backup.files {
        match prev_bytes {
            Some(bytes) => {
                write_atomic_with_mode(path, bytes, *mode)?;
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(())
}

fn restart_services_safely(
    runner: &dyn CommandRunner,
    auto_update_enabled: bool,
) -> Result<Vec<String>, FwError> {
    let mut restarted = Vec::new();
    let web_was_active = is_unit_active(runner, "fwguard-web.service");

    run_systemctl(runner, &["daemon-reload"])?;
    run_systemctl(runner, &["enable", "--now", "fwguard-recovery.timer"])?;
    run_systemctl(runner, &["restart", "fwguardd.service"])?;
    if !is_unit_active(runner, "fwguardd.service") {
        return Err(FwError::new(
            ErrorCode::ApplyFailed,
            "fwguardd.service failed health verification after update; restored previous version",
        ));
    }
    restarted.push("fwguardd.service".to_owned());
    restarted.push("fwguard-recovery.timer".to_owned());

    if web_was_active {
        run_systemctl(runner, &["restart", "fwguard-web.service"])?;
        restarted.push("fwguard-web.service".to_owned());
    }

    sync_updater_timer(runner, auto_update_enabled)?;
    Ok(restarted)
}

/// Synchronize `fwguard-updater.timer` enabled/active state with `enabled`.
pub fn sync_updater_timer(runner: &dyn CommandRunner, enabled: bool) -> Result<(), FwError> {
    if enabled {
        run_systemctl(runner, &["enable", "--now", UPDATER_TIMER_UNIT])
    } else {
        // Disabling an already-disabled unit succeeds or prints inactive; never fail hard on stop of absent unit.
        let mut last_err = None;
        for prog in SYSTEMCTL_PATHS {
            match runner.run(Path::new(prog), &["disable", "--now", UPDATER_TIMER_UNIT]) {
                Ok(_) => return Ok(()),
                Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            FwError::new(ErrorCode::UnsupportedCapability, "systemctl is unavailable")
        }))
    }
}

fn probe_updater_timer_state(runner: &dyn CommandRunner, paths: &InstallPaths) -> String {
    if !paths.is_system_default() {
        return "staged".to_owned();
    }
    for prog in SYSTEMCTL_PATHS {
        match runner.run(Path::new(prog), &["is-active", UPDATER_TIMER_UNIT]) {
            Ok(out) => {
                let s = out.stdout.trim();
                if !s.is_empty() {
                    return s.to_owned();
                }
                return if out.success() {
                    "active".to_owned()
                } else {
                    "inactive".to_owned()
                };
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => continue,
            Err(_) => break,
        }
    }
    "unavailable".to_owned()
}

fn is_unit_active(runner: &dyn CommandRunner, unit: &str) -> bool {
    for prog in SYSTEMCTL_PATHS {
        match runner.run(Path::new(prog), &["is-active", unit]) {
            Ok(out) => return out.success(),
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => continue,
            Err(_) => return false,
        }
    }
    false
}

fn run_systemctl(runner: &dyn CommandRunner, args: &[&str]) -> Result<(), FwError> {
    let mut last_err = None;
    for prog in SYSTEMCTL_PATHS {
        match runner.run(Path::new(prog), args) {
            Ok(out) if out.success() => return Ok(()),
            Ok(out) => {
                let mut err = FwError::new(
                    ErrorCode::ApplyFailed,
                    format!("systemctl {} failed", args.join(" ")),
                );
                if !out.stderr.trim().is_empty() {
                    err = err.with_detail("stderr", sanitize_summary(out.stderr.trim()));
                }
                return Err(err);
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FwError::new(ErrorCode::UnsupportedCapability, "systemctl is unavailable")
    }))
}

#[cfg(unix)]
fn apply_etc_group_ownership(paths: &InstallPaths) {
    let fwguard_gid = std::fs::read_to_string("/etc/group").ok().and_then(|txt| {
        txt.lines().find_map(|line| {
            let mut parts = line.split(':');
            if parts.next() == Some("fwguard") {
                parts.nth(1)?.trim().parse::<u32>().ok()
            } else {
                None
            }
        })
    });
    if let Some(gid) = fwguard_gid {
        let _ = std::os::unix::fs::chown(&paths.etc_dir, Some(0), Some(gid));
        let _ = std::os::unix::fs::chown(paths.updater_config_file(), Some(0), Some(gid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use fw_core::hash::sha256_hex;
    use fw_core::ids::{PolicyRevisionId, TransactionId};
    use fw_platform::probe::FixtureProbeSource;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};
    use fw_recovery::manifest::{
        save_manifest, PreviousTableState, RecoveryManifest, TransactionState,
        MANIFEST_SCHEMA_VERSION,
    };
    use std::cell::RefCell;
    use tar::Header;

    struct MockReleaseClient {
        release: RemoteRelease,
        checksums_text: String,
        tarball_bytes: Vec<u8>,
        requests: RefCell<Vec<String>>,
    }

    impl ReleaseClient for MockReleaseClient {
        fn fetch_latest_release(
            &self,
            repo: &str,
            _allow_prerelease: bool,
            _target_arch: &str,
        ) -> Result<RemoteRelease, FwError> {
            self.requests.borrow_mut().push(format!("latest:{repo}"));
            Ok(self.release.clone())
        }

        fn fetch_release_by_tag(
            &self,
            repo: &str,
            tag: &str,
            _target_arch: &str,
        ) -> Result<RemoteRelease, FwError> {
            self.requests.borrow_mut().push(format!("tag:{repo}:{tag}"));
            Ok(self.release.clone())
        }

        fn download_text(&self, url: &str, _max_bytes: usize) -> Result<String, FwError> {
            self.requests.borrow_mut().push(format!("text:{url}"));
            Ok(self.checksums_text.clone())
        }

        fn download_bytes(&self, url: &str, _max_bytes: usize) -> Result<Vec<u8>, FwError> {
            self.requests.borrow_mut().push(format!("bytes:{url}"));
            Ok(self.tarball_bytes.clone())
        }
    }

    fn build_tar_gz(tag: &str, include_symlink: bool) -> (Vec<u8>, String) {
        let mut tar_buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut tar_buf, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let arch = canonical_release_arch(std::env::consts::ARCH).unwrap();
            let prefix = format!("fwguard-linux-{arch}");
            let mut inner_sums = String::new();

            for name in EXPECTED_BINARY_NAMES {
                let data = format!("new-{tag}-{name}").into_bytes();
                inner_sums.push_str(&format!("{}  {name}\n", sha256_hex(&data)));
                append_regular(&mut builder, &format!("{prefix}/{name}"), &data, 0o755);
            }
            append_regular(
                &mut builder,
                &format!("{prefix}/SHA256SUMS"),
                inner_sums.as_bytes(),
                0o644,
            );
            append_regular(
                &mut builder,
                &format!("{prefix}/systemd/fwguardd.service"),
                format!("[Unit]\nDescription=fwguardd {tag}\n").as_bytes(),
                0o644,
            );
            append_regular(
                &mut builder,
                &format!("{prefix}/systemd/fwguard-updater.timer"),
                b"[Timer]\nOnUnitActiveSec=6h\n",
                0o644,
            );
            if include_symlink {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Symlink);
                hdr.set_size(0);
                hdr.set_mode(0o777);
                builder
                    .append_link(&mut hdr, format!("{prefix}/evil-link"), "/etc/passwd")
                    .unwrap();
            }
            let enc = builder.into_inner().unwrap();
            enc.finish().unwrap();
        }

        let arch = canonical_release_arch(std::env::consts::ARCH).unwrap();
        let asset_name = format!("fwguard-linux-{arch}.tar.gz");
        let outer_sums = format!("{}  {asset_name}\n", sha256_hex(&tar_buf));
        (tar_buf, outer_sums)
    }

    fn append_regular(
        builder: &mut tar::Builder<GzEncoder<&mut Vec<u8>>>,
        path: &str,
        data: &[u8],
        mode: u32,
    ) {
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn mock_release(version: &str) -> RemoteRelease {
        let arch = canonical_release_arch(std::env::consts::ARCH).unwrap();
        let tarball_name = format!("fwguard-linux-{arch}.tar.gz");
        RemoteRelease {
            tag_name: format!("v{version}"),
            version: SemVer::parse(version).unwrap(),
            prerelease: false,
            html_url: format!("https://github.com/ifekri/fwGuard/releases/tag/v{version}"),
            published_at: Some("2026-12-13T00:00:00Z".to_owned()),
            tarball_name: tarball_name.clone(),
            tarball_url: format!(
                "https://github.com/ifekri/fwGuard/releases/download/v{version}/{tarball_name}"
            ),
            checksums_url: format!(
                "https://github.com/ifekri/fwGuard/releases/download/v{version}/SHA256SUMS"
            ),
        }
    }

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(2026, 12, 13, 0, 0, 0)
            .single()
            .unwrap()
    }

    fn temp_root(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fwguard-upd-{tag}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn semver_ordering_matches_semver_spec() {
        let v010 = SemVer::parse("v0.1.0").unwrap();
        let v020_alpha = SemVer::parse("0.2.0-alpha").unwrap();
        let v020_beta = SemVer::parse("0.2.0-beta.2").unwrap();
        let v020 = SemVer::parse("0.2.0").unwrap();
        assert!(v010 < v020_alpha);
        assert!(v020_alpha < v020_beta);
        assert!(v020_beta < v020);
        assert!(SemVer::parse("0.1.0-bad!").is_err());
    }

    #[test]
    fn url_allowlist_blocks_http_credentials_and_foreign_hosts() {
        assert!(validate_release_url(
            "https://api.github.com/repos/ifekri/fwGuard/releases/latest"
        )
        .is_ok());
        assert!(validate_release_url("https://objects.githubusercontent.com/file.tar.gz").is_ok());
        assert!(validate_release_url("http://github.com/ifekri/fwGuard").is_err());
        assert!(validate_release_url("https://user:pass@github.com/file").is_err());
        assert!(validate_release_url("https://evil-github.com/payload.tar.gz").is_err());
    }

    #[test]
    fn tarball_verifier_extracts_verified_release_and_rejects_symlinks_and_tampering() {
        let (good_tar, good_sums) = build_tar_gz("0.2.0", false);
        let arch = canonical_release_arch(std::env::consts::ARCH).unwrap();
        let archive_name = format!("fwguard-linux-{arch}.tar.gz");
        let extracted =
            verify_and_extract_tarball(&good_tar, &good_sums, &archive_name).expect("valid");
        assert_eq!(extracted.binaries.len(), 4);
        assert!(extracted.systemd_units.contains_key("fwguardd.service"));

        // Tampered archive fails outer SHA256SUMS before decompression.
        let mut tampered = good_tar.clone();
        tampered[0] ^= 0xff;
        let err = verify_and_extract_tarball(&tampered, &good_sums, &archive_name)
            .expect_err("checksum fail");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        // Tarball with symlink fails verification.
        let (sym_tar, sym_sums) = build_tar_gz("0.2.0", true);
        let sym_err = verify_and_extract_tarball(&sym_tar, &sym_sums, &archive_name)
            .expect_err("symlink fail");
        assert_eq!(sym_err.code(), ErrorCode::VerificationFailed);
    }

    #[test]
    fn toggle_auto_update_persists_state_and_skips_auto_apply_when_off() {
        let root = temp_root("toggle");
        let paths = InstallPaths::under_root(&root);
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04"),
        );
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: true,
        };

        // Turn ON
        let st_on = set_auto_update(&ctx, &paths, true, None, Some(12), false).expect("enable");
        assert!(st_on.auto_update_enabled);
        assert_eq!(st_on.check_interval_hours, 12);

        // Turn OFF
        let st_off = set_auto_update(&ctx, &paths, false, None, None, false).expect("disable");
        assert!(!st_off.auto_update_enabled);

        // Auto-triggered update exits cleanly without touching ReleaseClient!
        let (tar_bytes, sums_text) = build_tar_gz("0.9.0", false);
        let client = MockReleaseClient {
            release: mock_release("0.9.0"),
            checksums_text: sums_text,
            tarball_bytes: tar_bytes,
            requests: RefCell::new(Vec::new()),
        };
        let report = apply_update(
            &ctx,
            &UpdateApplyOptions {
                paths: paths.clone(),
                auto_triggered: true,
                target_version: None,
                allow_prerelease: None,
                force: false,
                plan: false,
                manage_services: false,
            },
            &client,
        )
        .expect("auto skipped cleanly");
        assert!(!report.updated);
        assert_eq!(
            report.skipped_reason.as_deref(),
            Some("auto_update_disabled")
        );
        assert!(client.requests.borrow().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_update_refuses_while_recovery_pending_and_applies_verified_upgrade() {
        let root = temp_root("apply");
        let paths = InstallPaths::under_root(&root);
        ensure_real_dir(&paths.bin_dir, 0o755).unwrap();
        ensure_real_dir(&paths.libexec_dir, 0o755).unwrap();
        ensure_real_dir(&paths.recovery_dir, 0o700).unwrap();
        ensure_real_dir(&paths.etc_dir, 0o750).unwrap();
        ensure_real_dir(&paths.systemd_dir, 0o755).unwrap();
        for name in EXPECTED_BINARY_NAMES {
            write_atomic_with_mode(&target_destination(&paths, name), b"old-binary", 0o755)
                .unwrap();
        }

        let cfg = UpdaterConfig {
            auto_update_enabled: true,
            ..UpdaterConfig::default()
        };
        save_updater_config(&paths, &cfg).unwrap();

        let (tar_bytes, sums_text) = build_tar_gz("9.9.0", false);
        let client = MockReleaseClient {
            release: mock_release("9.9.0"),
            checksums_text: sums_text,
            tarball_bytes: tar_bytes,
            requests: RefCell::new(Vec::new()),
        };

        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04"),
        );
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: true,
        };

        // Arm pending recovery transaction -> update must refuse!
        let mut manifest = RecoveryManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            transaction_id: TransactionId::from_uuid(uuid::Uuid::new_v4()),
            expected_policy_revision: PolicyRevisionId::new(2),
            previous_state: PreviousTableState::Absent,
            candidate_artifact_file: "candidate.nft".to_owned(),
            candidate_artifact_sha256: sha256_hex(b"cand"),
            created_at_utc: "2026-12-13T00:00:00Z".to_owned(),
            deadline_utc: "2026-12-13T00:02:00Z".to_owned(),
            source_boot_id: "boot-1".to_owned(),
            generation: 1,
            operator_session_hint: None,
            state: TransactionState::AppliedPending,
        };
        save_manifest(&paths.recovery_dir, &manifest).unwrap();

        let blocked = apply_update(
            &ctx,
            &UpdateApplyOptions {
                paths: paths.clone(),
                auto_triggered: true,
                target_version: None,
                allow_prerelease: None,
                force: false,
                plan: false,
                manage_services: false,
            },
            &client,
        )
        .expect_err("must refuse during pending recovery");
        assert_eq!(blocked.code(), ErrorCode::StaleRevision);

        // Confirm recovery -> update proceeds atomically and preserves auto_update_enabled.
        manifest.state = TransactionState::Confirmed;
        save_manifest(&paths.recovery_dir, &manifest).unwrap();

        let applied = apply_update(
            &ctx,
            &UpdateApplyOptions {
                paths: paths.clone(),
                auto_triggered: true,
                target_version: None,
                allow_prerelease: None,
                force: false,
                plan: false,
                manage_services: false,
            },
            &client,
        )
        .expect("apply upgrade");
        assert!(applied.updated);
        assert!(applied.checksums_verified);
        assert!(!applied.firewall_rules_modified);
        assert_eq!(applied.target_version.as_deref(), Some("9.9.0"));
        assert_eq!(
            fs::read(paths.bin_dir.join("fwguard")).unwrap(),
            b"new-9.9.0-fwguard"
        );
        assert!(paths.systemd_dir.join("fwguard-updater.timer").is_file());

        let (reloaded, _) = load_updater_config(&paths).unwrap();
        assert!(reloaded.auto_update_enabled);
        assert_eq!(reloaded.last_known_version.as_deref(), Some("9.9.0"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_services_rolls_back_on_failed_daemon_health() {
        let root = temp_root("rollback");
        let paths = InstallPaths::under_root(&root);
        ensure_real_dir(&paths.bin_dir, 0o755).unwrap();
        ensure_real_dir(&paths.libexec_dir, 0o755).unwrap();
        ensure_real_dir(&paths.systemd_dir, 0o755).unwrap();

        let (tar_bytes, sums_text) = build_tar_gz("9.9.0", false);
        let arch = canonical_release_arch(std::env::consts::ARCH).unwrap();
        let extracted = verify_and_extract_tarball(
            &tar_bytes,
            &sums_text,
            &format!("fwguard-linux-{arch}.tar.gz"),
        )
        .unwrap();

        write_atomic_with_mode(&paths.bin_dir.join("fwguard"), b"old-fwguard", 0o755).unwrap();
        let backup = snapshot_existing_targets(&paths, &extracted).unwrap();
        install_extracted_targets(&paths, &extracted).unwrap();
        assert_eq!(
            fs::read(paths.bin_dir.join("fwguard")).unwrap(),
            b"new-9.9.0-fwguard"
        );

        let runner = FakeCommandRunner::new();
        runner.on("/usr/bin/systemctl daemon-reload", FakeResponse::ok(""));
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-recovery.timer",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl restart fwguardd.service",
            FakeResponse::ok(""),
        );
        // Simulate fwguardd failing health check (`is-active` returns exit 3)
        runner.on(
            "/usr/bin/systemctl is-active fwguardd.service",
            FakeResponse::fail(3, "failed"),
        );

        let err = restart_services_safely(&runner, true).expect_err("must fail");
        assert_eq!(err.code(), ErrorCode::ApplyFailed);
        restore_snapshot(&backup).unwrap();
        assert_eq!(
            fs::read(paths.bin_dir.join("fwguard")).unwrap(),
            b"old-fwguard"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
