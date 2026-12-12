//! Canonical OS-owned filesystem paths and safe atomic file operations.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fw_core::error::{ErrorCode, FwError};
use fw_core::updater::sanitize_summary;
use fw_platform::discovery::SYSTEMCTL_PATHS;
use fw_platform::runner::CommandRunner;
use fw_recovery::manifest::load_manifest;
use uuid::Uuid;

/// System and staging paths managed by `fwguard install` / `fwguard uninstall`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPaths {
    /// Optional staging root (`None` for real host `/` paths).
    pub root_prefix: Option<PathBuf>,
    /// CLI binary directory (`/usr/bin`).
    pub bin_dir: PathBuf,
    /// Daemon/recovery/web binary directory (`/usr/lib/fwguard`).
    pub libexec_dir: PathBuf,
    /// Operator configuration directory (`/etc/fwguard`).
    pub etc_dir: PathBuf,
    /// Persistent state directory (`/var/lib/fwguard`).
    pub state_dir: PathBuf,
    /// Independent recovery directory (`/var/lib/fwguard/recovery`).
    pub recovery_dir: PathBuf,
    /// Unprivileged web console state directory (`/var/lib/fwguard-web`).
    pub web_state_dir: PathBuf,
    /// Systemd unit directory (`/etc/systemd/system`).
    pub systemd_dir: PathBuf,
}

impl InstallPaths {
    /// Production Linux FHS paths from `docs/18-INSTALL-UPDATE.md`.
    pub fn system_default() -> Self {
        Self {
            root_prefix: None,
            bin_dir: PathBuf::from("/usr/bin"),
            libexec_dir: PathBuf::from("/usr/lib/fwguard"),
            etc_dir: PathBuf::from("/etc/fwguard"),
            state_dir: PathBuf::from("/var/lib/fwguard"),
            recovery_dir: PathBuf::from("/var/lib/fwguard/recovery"),
            web_state_dir: PathBuf::from("/var/lib/fwguard-web"),
            systemd_dir: PathBuf::from("/etc/systemd/system"),
        }
    }

    /// Stage installation under an arbitrary root directory (for dry-run/rootless testing).
    pub fn under_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let state_dir = root.join("var/lib/fwguard");
        Self {
            recovery_dir: state_dir.join("recovery"),
            bin_dir: root.join("usr/bin"),
            libexec_dir: root.join("usr/lib/fwguard"),
            etc_dir: root.join("etc/fwguard"),
            state_dir,
            web_state_dir: root.join("var/lib/fwguard-web"),
            systemd_dir: root.join("etc/systemd/system"),
            root_prefix: Some(root),
        }
    }

    /// Whether these paths target the live host filesystem (`/usr/...`, `/etc/...`).
    pub fn is_system_default(&self) -> bool {
        self.root_prefix.is_none()
    }

    /// Persistent auto-updater configuration path (`/etc/fwguard/updater.json`).
    pub fn updater_config_file(&self) -> PathBuf {
        self.etc_dir.join("updater.json")
    }

    /// Optional GitHub API bearer token file (`0600`) for private repositories/forks.
    pub fn github_token_file(&self) -> PathBuf {
        self.etc_dir.join("github-token")
    }
}

/// Ensure `path` is a real non-symlink directory, creating it if absent and applying `mode` on Unix.
pub fn ensure_real_dir(path: &Path, _mode: u32) -> Result<(), FwError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "target directory path is a symlink or non-directory file",
            )
            .with_detail("path", path.display().to_string()));
        }
    } else {
        fs::create_dir_all(path).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not create target directory",
            )
            .with_detail("path", path.display().to_string())
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(_mode)).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not set directory permissions",
            )
            .with_detail("path", path.display().to_string())
        })?;
    }
    Ok(())
}

/// Refuse to operate on a path that already exists as a symlink.
pub fn reject_symlink(path: &Path) -> Result<(), FwError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to write over an existing symbolic link",
            )
            .with_detail("path", path.display().to_string()));
        }
    }
    Ok(())
}

/// Verify `path` is an existing regular non-symlink file and read its bytes (bounded).
pub fn read_verified_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, FwError> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        FwError::new(ErrorCode::NotFound, "required source file is missing")
            .with_detail("path", path.display().to_string())
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FwError::new(
            ErrorCode::VerificationFailed,
            "source artifact must be a regular file, not a symlink",
        )
        .with_detail("path", path.display().to_string()));
    }
    if meta.len() as usize > max_bytes {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "source artifact exceeds maximum allowed installer size",
        )
        .with_detail("path", path.display().to_string()));
    }
    fs::read(path).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "failed to read source artifact",
        )
        .with_detail("path", path.display().to_string())
    })
}

/// Write `bytes` atomically (`tmp -> sync_all -> chmod -> rename`) into `dest`.
pub fn write_atomic_with_mode(dest: &Path, bytes: &[u8], _mode: u32) -> Result<(), FwError> {
    let parent = dest
        .parent()
        .ok_or_else(|| FwError::invalid("dest", "destination path must have a parent directory"))?;
    reject_symlink(dest)?;

    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(_mode);
        }
        let mut file = opts.open(&tmp_path).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not create temporary installation file",
            )
            .with_detail("path", tmp_path.display().to_string())
        })?;
        file.write_all(bytes).map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            FwError::new(
                ErrorCode::StorageUnavailable,
                "failed while writing installation file",
            )
        })?;
        file.sync_all().map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            FwError::new(
                ErrorCode::StorageUnavailable,
                "failed while syncing installation file",
            )
        })?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(_mode)).map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            FwError::new(
                ErrorCode::StorageUnavailable,
                "failed to set mode on installation file",
            )
        })?;
    }

    fs::rename(&tmp_path, dest).map_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        FwError::new(
            ErrorCode::StorageUnavailable,
            "failed to atomically replace installation target",
        )
        .with_detail("path", dest.display().to_string())
    })?;
    Ok(())
}

/// Read an existing regular non-symlink file up to `max_bytes`, returning `None` if absent.
pub(crate) fn read_optional_regular_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, FwError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_verified_regular_file(path, max_bytes)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(FwError::new(
            ErrorCode::StorageUnavailable,
            "could not inspect existing installation artifact",
        )
        .with_detail("path", path.display().to_string())),
    }
}

/// Snapshot of pre-existing regular files to support atomic rollback on service failure.
pub(crate) struct TargetBackup {
    files: Vec<(PathBuf, Option<Vec<u8>>, u32)>,
}

impl TargetBackup {
    pub(crate) fn capture(targets: &[(PathBuf, usize, u32)]) -> Result<Self, FwError> {
        let mut files = Vec::with_capacity(targets.len());
        for (path, max_bytes, mode) in targets {
            let prev = read_optional_regular_file(path, *max_bytes)?;
            files.push((path.clone(), prev, *mode));
        }
        Ok(Self { files })
    }

    pub(crate) fn restore(&self) -> Result<(), FwError> {
        for (path, prev_bytes, mode) in &self.files {
            match prev_bytes {
                Some(bytes) => write_atomic_with_mode(path, bytes, *mode)?,
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Ok(())
    }
}

/// Whether an independent recovery transaction is currently awaiting confirmation or restoring.
pub(crate) fn has_pending_recovery_lock(recovery_dir: &Path) -> Result<bool, FwError> {
    if !recovery_dir.exists() {
        return Ok(false);
    }
    Ok(load_manifest(recovery_dir)?
        .map(|m| m.state.is_active_lock())
        .unwrap_or(false))
}

/// Refuse `action` (install, update, uninstall) while an unconfirmed recovery lock is active.
pub(crate) fn ensure_no_pending_recovery_lock(
    recovery_dir: &Path,
    action: &str,
) -> Result<(), FwError> {
    if has_pending_recovery_lock(recovery_dir)? {
        return Err(FwError::new(
            ErrorCode::StaleRevision,
            format!(
                "cannot {action} FWGuard while a recovery transaction is awaiting confirmation; run `fwguard policy confirm` or `fwguard policy rollback` first"
            ),
        ));
    }
    Ok(())
}

/// Check whether a systemd unit is currently active (`systemctl is-active <unit>` exits 0).
pub(crate) fn is_unit_active(runner: &dyn CommandRunner, unit: &str) -> bool {
    for prog in SYSTEMCTL_PATHS {
        match runner.run(Path::new(prog), &["is-active", unit]) {
            Ok(out) => return out.success(),
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => continue,
            Err(_) => return false,
        }
    }
    false
}

/// Run a `systemctl` command using the first available candidate binary path.
pub(crate) fn run_systemctl(runner: &dyn CommandRunner, args: &[&str]) -> Result<(), FwError> {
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
