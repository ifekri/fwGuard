//! Safe Rust installer (`fwguard install`) with preflight checks, atomic binary
//! staging, SHA-256 verification, and non-enforcing systemd startup.

use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use fw_core::error::{ErrorCode, FwError};
use fw_core::hash::sha256_hex;
use fw_platform::capability::SupportState;
use fw_platform::discovery::{discover, DiscoveryContext, HostReport};
use fw_platform::probe::ProbeSource;
use fw_platform::runner::CommandRunner;
use serde::{Deserialize, Serialize};

use crate::checksum::ChecksumManifest;
use crate::paths::{
    ensure_no_pending_recovery_lock, ensure_real_dir, has_pending_recovery_lock, is_unit_active,
    read_verified_regular_file, run_systemctl, write_atomic_with_mode, InstallPaths, TargetBackup,
};
use crate::update::MAX_UNIT_FILE_BYTES;

/// Maximum binary size accepted by the installer (128 MiB per executable).
pub const MAX_BINARY_BYTES: usize = 128 * 1024 * 1024;

const GETENT_PATHS: &[&str] = &["/usr/bin/getent", "/bin/getent"];
const GROUPADD_PATHS: &[&str] = &["/usr/sbin/groupadd", "/sbin/groupadd"];
const USERADD_PATHS: &[&str] = &["/usr/sbin/useradd", "/sbin/useradd"];

/// Embedded declarative systemd units (`packaging/systemd/*`).
pub const UNIT_FWGUARDD: &str = include_str!("../../../packaging/systemd/fwguardd.service");
pub const UNIT_RECOVERY_SERVICE: &str =
    include_str!("../../../packaging/systemd/fwguard-recovery.service");
pub const UNIT_RECOVERY_TIMER: &str =
    include_str!("../../../packaging/systemd/fwguard-recovery.timer");
pub const UNIT_WEB: &str = include_str!("../../../packaging/systemd/fwguard-web.service");
pub const UNIT_UPDATER_SERVICE: &str =
    include_str!("../../../packaging/systemd/fwguard-updater.service");
pub const UNIT_UPDATER_TIMER: &str =
    include_str!("../../../packaging/systemd/fwguard-updater.timer");

const SYSTEMD_UNITS: &[(&str, &str)] = &[
    ("fwguardd.service", UNIT_FWGUARDD),
    ("fwguard-recovery.service", UNIT_RECOVERY_SERVICE),
    ("fwguard-recovery.timer", UNIT_RECOVERY_TIMER),
    ("fwguard-web.service", UNIT_WEB),
    ("fwguard-updater.service", UNIT_UPDATER_SERVICE),
    ("fwguard-updater.timer", UNIT_UPDATER_TIMER),
];

/// Binary destination slot inside [`InstallPaths`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetSlot {
    Bin,
    Libexec,
}

const REQUIRED_BINARIES: &[(&str, TargetSlot)] = &[
    ("fwguard", TargetSlot::Bin),
    ("fwguardd", TargetSlot::Libexec),
    ("fwguard-recovery", TargetSlot::Libexec),
    ("fwguard-web", TargetSlot::Libexec),
];

/// Injectable host dependencies for installation planning & execution.
pub struct InstallContext<'a> {
    pub runner: &'a dyn CommandRunner,
    pub probe: &'a dyn ProbeSource,
    pub now_utc: DateTime<Utc>,
    pub is_linux: bool,
    pub is_root: bool,
}

/// Installation options supplied by the operator.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Directory containing compiled `fwguard`, `fwguardd`, `fwguard-recovery`, `fwguard-web`.
    pub from_dir: PathBuf,
    /// Optional `SHA256SUMS` file verified before any binary is installed.
    pub checksums_file: Option<PathBuf>,
    /// Target filesystem paths (`InstallPaths::system_default()` in production).
    pub paths: InstallPaths,
    /// Read-only dry-run plan without touching the filesystem or systemd.
    pub plan: bool,
    /// Provision system group `fwguard` and unprivileged user `fwguard-web`.
    pub manage_system_accounts: bool,
    /// Enable and start `fwguard-recovery.timer` and `fwguardd.service` (observe mode).
    pub start_services: bool,
    /// Configure automatic updates (`None` preserves existing config or defaults to `true` on fresh install).
    pub auto_update: Option<bool>,
}

/// Verified binary staging record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedArtifact {
    pub name: String,
    pub source_path: String,
    pub destination_path: String,
    pub sha256: String,
    pub size_bytes: usize,
}

/// Result returned by [`plan_install`] or [`execute_install`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    pub dry_run: bool,
    pub mode: String,
    pub firewall_rules_modified: bool,
    pub capability_state: SupportState,
    pub checksums_verified: bool,
    pub services_started: bool,
    pub services_restarted: Vec<String>,
    pub web_service_enabled: bool,
    pub auto_update_enabled: bool,
    pub artifacts: Vec<StagedArtifact>,
    pub systemd_units: Vec<String>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
}

struct PreparedArtifact {
    meta: StagedArtifact,
    dest: PathBuf,
    bytes: Vec<u8>,
}

/// Compute a non-destructive installation plan without modifying the host.
pub fn plan_install(
    ctx: &InstallContext<'_>,
    opts: &InstallOptions,
) -> Result<InstallReport, FwError> {
    let ts = ctx.now_utc.to_rfc3339_opts(SecondsFormat::Secs, true);
    let host = discover(&DiscoveryContext {
        runner: ctx.runner,
        probe: ctx.probe,
        generated_at_utc: &ts,
    })?;
    let auto_update_enabled = resolve_install_auto_update(&opts.paths, opts.auto_update)?;
    let pending_recovery = has_pending_recovery_lock(&opts.paths.recovery_dir)?;
    let (prepared, checksums_verified) = stage_and_verify(opts)?;
    build_report(
        opts,
        &host,
        &prepared,
        checksums_verified,
        true,
        false,
        Vec::new(),
        auto_update_enabled,
        pending_recovery,
    )
}

/// Execute installation safely: preflight -> verify SHA-256 -> atomic stage ->
/// provision users/dirs -> install systemd units -> start daemon in `observe` mode.
pub fn execute_install(
    ctx: &InstallContext<'_>,
    opts: &InstallOptions,
) -> Result<InstallReport, FwError> {
    if opts.plan {
        return plan_install(ctx, opts);
    }

    if opts.paths.is_system_default() && !ctx.is_linux {
        return Err(FwError::new(
            ErrorCode::UnsupportedOs,
            "system-wide FWGuard installation is supported on Linux hosts only (use --plan or --root for staging)",
        ));
    }
    if opts.paths.is_system_default() && !ctx.is_root {
        return Err(FwError::new(
            ErrorCode::AuthRequired,
            "root privileges are required for system installation; rerun with sudo",
        ));
    }

    let ts = ctx.now_utc.to_rfc3339_opts(SecondsFormat::Secs, true);
    let host = discover(&DiscoveryContext {
        runner: ctx.runner,
        probe: ctx.probe,
        generated_at_utc: &ts,
    })?;

    if host.capability.state == SupportState::Unsupported {
        let reason_summary = host
            .capability
            .reasons
            .iter()
            .map(|r| format!("{}: {}", r.code.as_str(), r.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(FwError::new(
            ErrorCode::UnsupportedOs,
            "host failed compatibility preflight; refusing installation",
        )
        .with_detail("findings", reason_summary));
    }

    // Refuse installation/upgrade while a firewall recovery transaction awaits confirmation.
    ensure_no_pending_recovery_lock(&opts.paths.recovery_dir, "install or upgrade")?;

    // Verify all source binaries and optional SHA256SUMS BEFORE modifying any system path.
    let (prepared, checksums_verified) = stage_and_verify(opts)?;

    if opts.manage_system_accounts && opts.paths.is_system_default() {
        ensure_system_accounts(ctx.runner, &opts.paths.web_state_dir)?;
    }

    ensure_real_dir(&opts.paths.bin_dir, 0o755)?;
    ensure_real_dir(&opts.paths.libexec_dir, 0o755)?;
    ensure_real_dir(&opts.paths.etc_dir, 0o750)?;
    ensure_real_dir(&opts.paths.state_dir, 0o700)?;
    ensure_real_dir(&opts.paths.recovery_dir, 0o700)?;
    ensure_real_dir(&opts.paths.web_state_dir, 0o700)?;
    ensure_real_dir(&opts.paths.systemd_dir, 0o755)?;

    let mut backup_specs: Vec<(PathBuf, usize, u32)> = prepared
        .iter()
        .map(|p| (p.dest.clone(), MAX_BINARY_BYTES, 0o755))
        .collect();
    for (unit_name, _) in SYSTEMD_UNITS {
        backup_specs.push((
            opts.paths.systemd_dir.join(unit_name),
            MAX_UNIT_FILE_BYTES,
            0o644,
        ));
    }
    let backup = TargetBackup::capture(&backup_specs)?;

    let (mut updater_cfg, existed_updater) = crate::update::load_updater_config(&opts.paths)?;
    let auto_update_enabled = resolve_install_auto_update(&opts.paths, opts.auto_update)?;
    updater_cfg.auto_update_enabled = auto_update_enabled;

    for item in &prepared {
        if let Err(err) = write_atomic_with_mode(&item.dest, &item.bytes, 0o755) {
            let _ = backup.restore();
            return Err(err);
        }
    }

    for (unit_name, unit_contents) in SYSTEMD_UNITS {
        let unit_dest = opts.paths.systemd_dir.join(unit_name);
        if let Err(err) = write_atomic_with_mode(&unit_dest, unit_contents.as_bytes(), 0o644) {
            let _ = backup.restore();
            return Err(err);
        }
    }

    crate::update::save_updater_config(&opts.paths, &updater_cfg)?;

    #[cfg(unix)]
    if opts.manage_system_accounts && opts.paths.is_system_default() {
        apply_unix_ownership(&opts.paths.etc_dir, &opts.paths.web_state_dir);
        let fwguard_gid = lookup_etc_id("/etc/group", "fwguard", 2);
        if let Some(gid) = fwguard_gid {
            let _ = std::os::unix::fs::chown(opts.paths.updater_config_file(), Some(0), Some(gid));
        }
    }

    let (services_started, services_restarted) = if opts.start_services {
        match start_or_upgrade_services(ctx.runner, auto_update_enabled, existed_updater) {
            Ok(restarted) => (true, restarted),
            Err(err) => {
                let _ = backup.restore();
                let _ = run_systemctl(ctx.runner, &["daemon-reload"]);
                let _ = run_systemctl(ctx.runner, &["restart", "fwguardd.service"]);
                return Err(err.with_detail("rolled_back", "true"));
            }
        }
    } else {
        (false, Vec::new())
    };

    build_report(
        opts,
        &host,
        &prepared,
        checksums_verified,
        false,
        services_started,
        services_restarted,
        auto_update_enabled,
        false,
    )
}

fn resolve_install_auto_update(
    paths: &InstallPaths,
    requested: Option<bool>,
) -> Result<bool, FwError> {
    if let Some(flag) = requested {
        return Ok(flag);
    }
    let (existing, existed) = crate::update::load_updater_config(paths)?;
    Ok(if existed {
        existing.auto_update_enabled
    } else {
        true
    })
}

fn stage_and_verify(opts: &InstallOptions) -> Result<(Vec<PreparedArtifact>, bool), FwError> {
    let manifest = match opts.checksums_file.as_deref() {
        Some(path) => Some(ChecksumManifest::load(path)?),
        None => None,
    };

    let mut out = Vec::with_capacity(REQUIRED_BINARIES.len());
    for &(name, slot) in REQUIRED_BINARIES {
        let src = opts.from_dir.join(name);
        let bytes = read_verified_regular_file(&src, MAX_BINARY_BYTES)?;
        let digest = match &manifest {
            Some(m) => m.verify_bytes(name, &bytes)?,
            None => sha256_hex(&bytes),
        };
        let dest = match slot {
            TargetSlot::Bin => opts.paths.bin_dir.join(name),
            TargetSlot::Libexec => opts.paths.libexec_dir.join(name),
        };
        let meta = StagedArtifact {
            name: name.to_owned(),
            source_path: src.display().to_string(),
            destination_path: dest.display().to_string(),
            sha256: digest,
            size_bytes: bytes.len(),
        };
        out.push(PreparedArtifact { meta, dest, bytes });
    }

    Ok((out, manifest.is_some()))
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    opts: &InstallOptions,
    host: &HostReport,
    prepared: &[PreparedArtifact],
    checksums_verified: bool,
    dry_run: bool,
    services_started: bool,
    services_restarted: Vec<String>,
    auto_update_enabled: bool,
    pending_recovery: bool,
) -> Result<InstallReport, FwError> {
    let mut warnings = Vec::new();
    if pending_recovery {
        warnings.push(
            "active unconfirmed recovery transaction detected; install/upgrade will be refused until confirmed or rolled back".to_owned(),
        );
    }
    for reason in &host.capability.reasons {
        warnings.push(format!("{}: {}", reason.code.as_str(), reason.message));
    }
    if !checksums_verified {
        warnings.push(
            "no SHA256SUMS manifest was supplied; binaries were hashed locally without external signature verification".to_owned(),
        );
    }

    let mut next_steps = vec![
        "sudo fwguard doctor".to_owned(),
        "sudo fwguard status".to_owned(),
        "sudo fwguard profile preview ssh-shield".to_owned(),
        "sudo fwguard profile apply ssh-shield --window 90".to_owned(),
    ];
    if !opts.start_services {
        next_steps.insert(
            0,
            "sudo systemctl daemon-reload && sudo systemctl enable --now fwguard-recovery.timer fwguardd.service".to_owned(),
        );
    }

    Ok(InstallReport {
        dry_run,
        mode: "observe".to_owned(),
        firewall_rules_modified: false,
        capability_state: host.capability.state,
        checksums_verified,
        services_started,
        services_restarted,
        web_service_enabled: false,
        auto_update_enabled,
        artifacts: prepared.iter().map(|p| p.meta.clone()).collect(),
        systemd_units: SYSTEMD_UNITS
            .iter()
            .map(|(name, _)| opts.paths.systemd_dir.join(name).display().to_string())
            .collect(),
        warnings,
        next_steps,
    })
}

fn ensure_system_accounts(runner: &dyn CommandRunner, web_home: &Path) -> Result<(), FwError> {
    if !entry_exists(runner, "group", "fwguard")? {
        run_first_available(runner, GROUPADD_PATHS, &["--system", "fwguard"])?;
    }
    if !entry_exists(runner, "passwd", "fwguard-web")? {
        let home = web_home.display().to_string();
        run_first_available(
            runner,
            USERADD_PATHS,
            &[
                "--system",
                "--gid",
                "fwguard",
                "--home-dir",
                &home,
                "--shell",
                "/usr/sbin/nologin",
                "fwguard-web",
            ],
        )?;
    }
    Ok(())
}

fn entry_exists(runner: &dyn CommandRunner, db: &str, name: &str) -> Result<bool, FwError> {
    let mut last_err = None;
    for prog in GETENT_PATHS {
        match runner.run(Path::new(prog), &[db, name]) {
            Ok(out) => return Ok(out.success()),
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FwError::new(
            ErrorCode::UnsupportedCapability,
            "getent is unavailable to inspect system accounts",
        )
    }))
}

fn start_or_upgrade_services(
    runner: &dyn CommandRunner,
    auto_update_enabled: bool,
    had_existing_updater_config: bool,
) -> Result<Vec<String>, FwError> {
    let daemon_was_active = is_unit_active(runner, "fwguardd.service");
    let web_was_active = is_unit_active(runner, "fwguard-web.service");
    let mut restarted = Vec::new();

    run_systemctl(runner, &["daemon-reload"])?;
    run_systemctl(runner, &["enable", "--now", "fwguard-recovery.timer"])?;

    if daemon_was_active {
        run_systemctl(runner, &["enable", "fwguardd.service"])?;
        run_systemctl(runner, &["restart", "fwguardd.service"])?;
        if !is_unit_active(runner, "fwguardd.service") {
            return Err(FwError::new(
                ErrorCode::ApplyFailed,
                "fwguardd.service failed health verification after upgrade; restored previous binaries",
            ));
        }
        restarted.push("fwguardd.service".to_owned());
    } else {
        run_systemctl(runner, &["enable", "--now", "fwguardd.service"])?;
    }

    if web_was_active {
        run_systemctl(runner, &["restart", "fwguard-web.service"])?;
        restarted.push("fwguard-web.service".to_owned());
    }

    if auto_update_enabled || had_existing_updater_config {
        crate::update::sync_updater_timer(runner, auto_update_enabled)?;
    }
    Ok(restarted)
}

fn run_first_available(
    runner: &dyn CommandRunner,
    candidates: &[&str],
    args: &[&str],
) -> Result<(), FwError> {
    let mut last_err = None;
    for prog in candidates {
        match runner.run(Path::new(prog), args) {
            Ok(out) if out.success() => return Ok(()),
            Ok(out) => {
                let mut err = FwError::new(
                    ErrorCode::ApplyFailed,
                    format!("command `{prog}` failed during installation"),
                );
                if !out.stderr.trim().is_empty() {
                    err = err.with_detail(
                        "stderr",
                        out.stderr.trim().chars().take(512).collect::<String>(),
                    );
                }
                return Err(err);
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FwError::new(
            ErrorCode::UnsupportedCapability,
            "required system utility is unavailable",
        )
    }))
}

#[cfg(unix)]
fn apply_unix_ownership(etc_dir: &Path, web_state_dir: &Path) {
    let fwguard_gid = lookup_etc_id("/etc/group", "fwguard", 2);
    let web_uid = lookup_etc_id("/etc/passwd", "fwguard-web", 2);
    if let Some(gid) = fwguard_gid {
        let _ = std::os::unix::fs::chown(etc_dir, Some(0), Some(gid));
    }
    if let (Some(uid), Some(gid)) = (web_uid, fwguard_gid) {
        let _ = std::os::unix::fs::chown(web_state_dir, Some(uid), Some(gid));
    }
}

#[cfg(unix)]
fn lookup_etc_id(path: &str, name: &str, field_idx: usize) -> Option<u32> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(name) {
            return parts.nth(field_idx - 1)?.trim().parse::<u32>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use fw_platform::probe::FixtureProbeSource;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};

    fn fixture_ubuntu_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fwguard-inst-{tag}-{}", uuid::Uuid::new_v4()))
    }

    fn populate_source_binaries(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        for &(name, _) in REQUIRED_BINARIES {
            std::fs::write(dir.join(name), format!("binary-{name}")).unwrap();
        }
    }

    fn supported_runner() -> FakeCommandRunner {
        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/sbin/nft --version",
            FakeResponse::ok("nftables v1.0.9\n"),
        );
        runner.on("/usr/bin/uname -m", FakeResponse::ok("x86_64\n"));
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            FakeResponse::ok(r#"{"nftables":[]}"#),
        );
        runner
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0)
            .single()
            .unwrap()
    }

    #[test]
    fn plan_install_verifies_checksums_and_mutates_nothing() {
        let root = temp_dir("plan");
        let src = root.join("src");
        let target = root.join("target");
        populate_source_binaries(&src);

        let manifest_text = REQUIRED_BINARIES
            .iter()
            .map(|(n, _)| format!("{}  {n}", sha256_hex(format!("binary-{n}").as_bytes())))
            .collect::<Vec<_>>()
            .join("\n");
        let sums = root.join("SHA256SUMS");
        std::fs::write(&sums, manifest_text).unwrap();

        let runner = supported_runner();
        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: false,
        };
        let report = plan_install(
            &ctx,
            &InstallOptions {
                from_dir: src,
                checksums_file: Some(sums),
                paths: InstallPaths::under_root(&target),
                plan: true,
                manage_system_accounts: false,
                start_services: false,
                auto_update: None,
            },
        )
        .expect("plan");

        assert!(report.dry_run);
        assert!(report.checksums_verified);
        assert!(!report.firewall_rules_modified);
        assert!(report.auto_update_enabled);
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tampered_binary_fails_checksum_verification_before_writes() {
        let root = temp_dir("tamper");
        let src = root.join("src");
        let target = root.join("target");
        populate_source_binaries(&src);

        let sums = root.join("SHA256SUMS");
        let manifest_text = REQUIRED_BINARIES
            .iter()
            .map(|(n, _)| {
                let owned = format!("binary-{n}");
                let bytes = if *n == "fwguardd" {
                    b"expected-other"
                } else {
                    owned.as_bytes()
                };
                format!("{}  {n}", sha256_hex(bytes))
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&sums, manifest_text).unwrap();

        let runner = supported_runner();
        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: true,
        };
        let err = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src,
                checksums_file: Some(sums),
                paths: InstallPaths::under_root(&target),
                plan: false,
                manage_system_accounts: false,
                start_services: false,
                auto_update: None,
            },
        )
        .expect_err("must reject tampered binary");
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_install_stages_binaries_units_and_starts_observe_services() {
        let root = temp_dir("exec");
        let src = root.join("src");
        let target = root.join("target");
        populate_source_binaries(&src);

        let runner = supported_runner();
        runner.on("/usr/bin/systemctl daemon-reload", FakeResponse::ok(""));
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-recovery.timer",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl enable --now fwguardd.service",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-updater.timer",
            FakeResponse::ok(""),
        );

        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: true,
        };
        let paths = InstallPaths::under_root(&target);
        let report = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src.clone(),
                checksums_file: None,
                paths: paths.clone(),
                plan: false,
                manage_system_accounts: false,
                start_services: true,
                auto_update: None,
            },
        )
        .expect("install");

        assert!(!report.dry_run);
        assert!(report.services_started);
        assert!(!report.web_service_enabled);
        assert!(report.auto_update_enabled);
        assert!(!report.firewall_rules_modified);
        assert!(paths.bin_dir.join("fwguard").is_file());
        assert!(paths.libexec_dir.join("fwguardd").is_file());
        assert!(paths.libexec_dir.join("fwguard-recovery").is_file());
        assert!(paths.libexec_dir.join("fwguard-web").is_file());
        assert!(paths.systemd_dir.join("fwguardd.service").is_file());
        assert!(paths.systemd_dir.join("fwguard-recovery.timer").is_file());
        assert!(paths.systemd_dir.join("fwguard-updater.timer").is_file());
        assert!(paths.systemd_dir.join("fwguard-updater.service").is_file());
        assert!(paths.updater_config_file().is_file());
        assert!(paths.recovery_dir.is_dir());

        // Verify `--no-auto-update` explicitly disables auto-update cleanly.
        let report_off = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src,
                checksums_file: None,
                paths: paths.clone(),
                plan: false,
                manage_system_accounts: false,
                start_services: false,
                auto_update: Some(false),
            },
        )
        .expect("install opt-out");
        assert!(!report_off.auto_update_enabled);
        let (persisted, _) = crate::update::load_updater_config(&paths).unwrap();
        assert!(!persisted.auto_update_enabled);

        // Verify no mutating `nft -f` or `flush` happened during install!
        assert!(runner
            .calls()
            .iter()
            .all(|c| !c.contains("nft -f") && !c.contains("flush")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn non_root_system_install_is_rejected() {
        let root = temp_dir("nonroot");
        let src = root.join("src");
        populate_source_binaries(&src);

        let runner = supported_runner();
        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: false,
        };
        let err = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src,
                checksums_file: None,
                paths: InstallPaths::system_default(),
                plan: false,
                manage_system_accounts: true,
                start_services: true,
                auto_update: None,
            },
        )
        .expect_err("non-root must fail");
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn install_blocks_pending_recovery_and_restarts_existing_active_services() {
        use fw_core::ids::{PolicyRevisionId, TransactionId};
        use fw_recovery::manifest::{
            save_manifest, PreviousTableState, RecoveryManifest, TransactionState,
            MANIFEST_SCHEMA_VERSION,
        };

        let root = temp_dir("upgrade");
        let src = root.join("src");
        let target = root.join("target");
        populate_source_binaries(&src);

        let paths = InstallPaths::under_root(&target);
        ensure_real_dir(&paths.bin_dir, 0o755).unwrap();
        ensure_real_dir(&paths.libexec_dir, 0o755).unwrap();
        ensure_real_dir(&paths.recovery_dir, 0o700).unwrap();
        write_atomic_with_mode(&paths.bin_dir.join("fwguard"), b"old-cli", 0o755).unwrap();

        let mut manifest = RecoveryManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            transaction_id: TransactionId::from_uuid(uuid::Uuid::new_v4()),
            expected_policy_revision: PolicyRevisionId::new(1),
            previous_state: PreviousTableState::Absent,
            candidate_artifact_file: "candidate.nft".to_owned(),
            candidate_artifact_sha256: sha256_hex(b"cand"),
            created_at_utc: "2026-12-12T12:00:00Z".to_owned(),
            deadline_utc: "2026-12-12T12:01:30Z".to_owned(),
            source_boot_id: "boot-1".to_owned(),
            generation: 1,
            operator_session_hint: None,
            state: TransactionState::AppliedPending,
        };
        save_manifest(&paths.recovery_dir, &manifest).unwrap();

        let runner = supported_runner();
        runner.on(
            "/usr/bin/systemctl is-active fwguardd.service",
            FakeResponse::ok("active\n"),
        );
        runner.on(
            "/usr/bin/systemctl is-active fwguard-web.service",
            FakeResponse::ok("active\n"),
        );
        runner.on("/usr/bin/systemctl daemon-reload", FakeResponse::ok(""));
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-recovery.timer",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl enable fwguardd.service",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl restart fwguardd.service",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl restart fwguard-web.service",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-updater.timer",
            FakeResponse::ok(""),
        );

        let probe = FixtureProbeSource::new(fixture_ubuntu_dir());
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: now(),
            is_linux: true,
            is_root: true,
        };

        // 1) Refuses upgrade while recovery lock is pending without overwriting old binary.
        let blocked = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src.clone(),
                checksums_file: None,
                paths: paths.clone(),
                plan: false,
                manage_system_accounts: false,
                start_services: true,
                auto_update: None,
            },
        )
        .expect_err("must block install during pending recovery");
        assert_eq!(blocked.code(), ErrorCode::StaleRevision);
        assert_eq!(
            std::fs::read(paths.bin_dir.join("fwguard")).unwrap(),
            b"old-cli"
        );

        // 2) Once confirmed, replaces binaries cleanly and restarts active daemon + web services.
        manifest.state = TransactionState::Confirmed;
        save_manifest(&paths.recovery_dir, &manifest).unwrap();

        let report = execute_install(
            &ctx,
            &InstallOptions {
                from_dir: src,
                checksums_file: None,
                paths: paths.clone(),
                plan: false,
                manage_system_accounts: false,
                start_services: true,
                auto_update: None,
            },
        )
        .expect("upgrade install");
        assert!(report.auto_update_enabled);
        assert_eq!(
            report.services_restarted,
            vec![
                "fwguardd.service".to_owned(),
                "fwguard-web.service".to_owned()
            ]
        );
        assert_eq!(
            std::fs::read(paths.bin_dir.join("fwguard")).unwrap(),
            b"binary-fwguard"
        );
        assert!(runner
            .calls()
            .iter()
            .any(|c| c.contains("restart fwguardd.service")));
        assert!(runner
            .calls()
            .iter()
            .any(|c| c.contains("restart fwguard-web.service")));
        assert!(runner
            .calls()
            .iter()
            .any(|c| c.contains("enable --now fwguard-updater.timer")));

        // 3) Check rollback when restarted daemon fails health probe.
        let bad_runner = supported_runner();
        bad_runner.on(
            "/usr/bin/systemctl is-active fwguardd.service",
            FakeResponse::ok("active\n"),
        );
        bad_runner.on(
            "/usr/bin/systemctl is-active fwguard-web.service",
            FakeResponse::fail(3, "inactive"),
        );
        bad_runner.on("/usr/bin/systemctl daemon-reload", FakeResponse::ok(""));
        bad_runner.on(
            "/usr/bin/systemctl enable --now fwguard-recovery.timer",
            FakeResponse::ok(""),
        );
        bad_runner.on(
            "/usr/bin/systemctl enable fwguardd.service",
            FakeResponse::ok(""),
        );
        // Simulate restart returning non-zero -> triggers rollback of staged binaries!
        bad_runner.on(
            "/usr/bin/systemctl restart fwguardd.service",
            FakeResponse::fail(1, "failed to start"),
        );
        let rollback_res = start_or_upgrade_services(&bad_runner, true, false);
        assert!(rollback_res.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
