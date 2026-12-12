//! Safe Rust uninstaller (`fwguard uninstall`) following `docs/18-INSTALL-UPDATE.md`.
//!
//! Guarantees:
//! - Refuses removal while an unconfirmed pending recovery transaction exists.
//! - Never runs `nft flush ruleset`; `--remove-managed-rules` removes ONLY
//!   `table inet fwguard_filter` when present.
//! - Retains state/audit directories unless `--purge-data` is passed explicitly.

use std::fs;
use std::path::Path;

use fw_core::error::{ErrorCode, FwError};
use fw_nft::names::{TABLE, TABLE_FAMILY};
use fw_platform::discovery::{NFT_PATHS, SYSTEMCTL_PATHS};
use fw_platform::nft_ruleset::{parse_nft_json, MANAGED_TABLE_PREFIX};
use fw_platform::runner::CommandRunner;
use fw_recovery::manifest::load_manifest;
use serde::{Deserialize, Serialize};

use crate::install::InstallContext;
use crate::paths::InstallPaths;

const USERDEL_PATHS: &[&str] = &["/usr/sbin/userdel", "/sbin/userdel"];
const GROUPDEL_PATHS: &[&str] = &["/usr/sbin/groupdel", "/sbin/groupdel"];

/// Explicit operator decision regarding any active `table inet fwguard_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallPolicyAction {
    /// Leave existing kernel rules intact when stopping services.
    KeepPolicy,
    /// Remove ONLY `table inet fwguard_filter` cleanly (never flushes foreign rules).
    RemoveManagedRules,
}

/// Options controlling `fwguard uninstall`.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    pub paths: InstallPaths,
    pub plan: bool,
    pub policy_action: Option<UninstallPolicyAction>,
    pub purge_data: bool,
    pub manage_services: bool,
    pub manage_system_accounts: bool,
}

/// Structured summary returned by [`plan_uninstall`] and [`execute_uninstall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub dry_run: bool,
    pub managed_table_present: bool,
    pub pending_transaction_active: bool,
    pub policy_action: Option<UninstallPolicyAction>,
    pub managed_table_removed: bool,
    pub data_purged: bool,
    pub warnings: Vec<String>,
    pub removed_paths: Vec<String>,
}

/// Preview uninstallation safely without modifying services, files, or netfilter.
pub fn plan_uninstall(
    ctx: &InstallContext<'_>,
    opts: &UninstallOptions,
) -> Result<UninstallReport, FwError> {
    let pending = has_pending_transaction(&opts.paths.recovery_dir)?;
    let managed_present = is_managed_table_present(ctx.runner);
    let mut warnings = Vec::new();
    if pending {
        warnings.push(
            "active unconfirmed recovery transaction detected; uninstall will be refused until confirmed or rolled back".to_owned(),
        );
    }
    if managed_present && opts.policy_action == Some(UninstallPolicyAction::RemoveManagedRules) {
        warnings.push(
            "removing table inet fwguard_filter will stop FWGuard host packet filtering and may expose listening ports".to_owned(),
        );
    }
    Ok(UninstallReport {
        dry_run: true,
        managed_table_present: managed_present,
        pending_transaction_active: pending,
        policy_action: opts.policy_action,
        managed_table_removed: false,
        data_purged: false,
        warnings,
        removed_paths: candidate_paths(&opts.paths, opts.purge_data),
    })
}

/// Execute uninstallation safely under recovery and no-flush invariants.
pub fn execute_uninstall(
    ctx: &InstallContext<'_>,
    opts: &UninstallOptions,
) -> Result<UninstallReport, FwError> {
    if opts.plan {
        return plan_uninstall(ctx, opts);
    }
    let Some(policy_action) = opts.policy_action else {
        return Err(FwError::invalid(
            "policy_action",
            "explicitly choose --keep-policy or --remove-managed-rules (or pass --plan to preview)",
        ));
    };

    if opts.paths.is_system_default() && !ctx.is_linux {
        return Err(FwError::new(
            ErrorCode::UnsupportedOs,
            "system-wide FWGuard uninstallation is supported on Linux hosts only",
        ));
    }
    if opts.paths.is_system_default() && !ctx.is_root {
        return Err(FwError::new(
            ErrorCode::AuthRequired,
            "root privileges are required for system uninstallation; rerun with sudo",
        ));
    }

    if has_pending_transaction(&opts.paths.recovery_dir)? {
        return Err(FwError::new(
            ErrorCode::StaleRevision,
            "cannot uninstall while a recovery transaction is awaiting confirmation; run `fwguard policy confirm` or `fwguard policy rollback` first",
        ));
    }

    let managed_present = is_managed_table_present(ctx.runner);

    if opts.manage_services {
        best_effort_systemctl(ctx.runner, &["disable", "--now", "fwguard-updater.timer"]);
        best_effort_systemctl(ctx.runner, &["disable", "--now", "fwguard-web.service"]);
        best_effort_systemctl(ctx.runner, &["disable", "--now", "fwguardd.service"]);
    }

    let mut managed_removed = false;
    if policy_action == UninstallPolicyAction::RemoveManagedRules && managed_present {
        delete_managed_table_only(ctx.runner)?;
        managed_removed = true;
    }

    // Remove recovery watchdog AFTER firewall table transition completes (`docs/18-INSTALL-UPDATE.md`).
    if opts.manage_services {
        best_effort_systemctl(ctx.runner, &["disable", "--now", "fwguard-recovery.timer"]);
    }

    let mut removed = Vec::new();
    for unit in [
        "fwguard-updater.service",
        "fwguard-updater.timer",
        "fwguard-web.service",
        "fwguardd.service",
        "fwguard-recovery.service",
        "fwguard-recovery.timer",
    ] {
        let p = opts.paths.systemd_dir.join(unit);
        if remove_regular_if_exists(&p)? {
            removed.push(p.display().to_string());
        }
    }
    if opts.manage_services {
        best_effort_systemctl(ctx.runner, &["daemon-reload"]);
    }

    let cli_bin = opts.paths.bin_dir.join("fwguard");
    if remove_regular_if_exists(&cli_bin)? {
        removed.push(cli_bin.display().to_string());
    }
    for bin in ["fwguardd", "fwguard-recovery", "fwguard-web"] {
        let p = opts.paths.libexec_dir.join(bin);
        if remove_regular_if_exists(&p)? {
            removed.push(p.display().to_string());
        }
    }
    let _ = fs::remove_dir(&opts.paths.libexec_dir);

    if opts.purge_data {
        for dir in [
            &opts.paths.recovery_dir,
            &opts.paths.state_dir,
            &opts.paths.web_state_dir,
            &opts.paths.etc_dir,
        ] {
            if dir.exists() {
                fs::remove_dir_all(dir).map_err(|_| {
                    FwError::new(
                        ErrorCode::StorageUnavailable,
                        "failed to remove FWGuard data directory",
                    )
                    .with_detail("path", dir.display().to_string())
                })?;
                removed.push(dir.display().to_string());
            }
        }
        if opts.manage_system_accounts && opts.paths.is_system_default() {
            best_effort_first(ctx.runner, USERDEL_PATHS, &["fwguard-web"]);
            best_effort_first(ctx.runner, GROUPDEL_PATHS, &["fwguard"]);
        }
    }

    Ok(UninstallReport {
        dry_run: false,
        managed_table_present: managed_present,
        pending_transaction_active: false,
        policy_action: Some(policy_action),
        managed_table_removed: managed_removed,
        data_purged: opts.purge_data,
        warnings: Vec::new(),
        removed_paths: removed,
    })
}

fn has_pending_transaction(recovery_dir: &Path) -> Result<bool, FwError> {
    if !recovery_dir.exists() {
        return Ok(false);
    }
    Ok(load_manifest(recovery_dir)?
        .map(|m| m.state.is_active_lock())
        .unwrap_or(false))
}

fn is_managed_table_present(runner: &dyn CommandRunner) -> bool {
    for nft in NFT_PATHS {
        if let Ok(out) = runner.run(Path::new(nft), &["-j", "list", "ruleset"]) {
            if out.success() {
                if let Ok(parsed) = parse_nft_json(&out.stdout) {
                    return parsed.managed_table_present(MANAGED_TABLE_PREFIX);
                }
            }
        }
    }
    false
}

fn delete_managed_table_only(runner: &dyn CommandRunner) -> Result<(), FwError> {
    let mut last_err = None;
    for nft in NFT_PATHS {
        match runner.run(Path::new(nft), &["delete", "table", TABLE_FAMILY, TABLE]) {
            Ok(out) if out.success() => return Ok(()),
            Ok(out) => {
                return Err(FwError::new(
                    ErrorCode::ApplyFailed,
                    "failed to delete managed nftables table",
                )
                .with_detail(
                    "stderr",
                    out.stderr.trim().chars().take(512).collect::<String>(),
                ));
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FwError::new(ErrorCode::UnsupportedCapability, "nft binary unavailable")
    }))
}

fn best_effort_systemctl(runner: &dyn CommandRunner, args: &[&str]) {
    best_effort_first(runner, SYSTEMCTL_PATHS, args);
}

fn best_effort_first(runner: &dyn CommandRunner, programs: &[&str], args: &[&str]) {
    for p in programs {
        if runner.run(Path::new(p), args).is_ok() {
            return;
        }
    }
}

fn remove_regular_if_exists(path: &Path) -> Result<bool, FwError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to remove symlink during uninstall",
            )
            .with_detail("path", path.display().to_string()));
        }
        fs::remove_file(path).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not remove installed file",
            )
            .with_detail("path", path.display().to_string())
        })?;
        return Ok(true);
    }
    Ok(false)
}

fn candidate_paths(paths: &InstallPaths, purge_data: bool) -> Vec<String> {
    let mut out = vec![
        paths.bin_dir.join("fwguard").display().to_string(),
        paths.libexec_dir.join("fwguardd").display().to_string(),
        paths
            .libexec_dir
            .join("fwguard-recovery")
            .display()
            .to_string(),
        paths.libexec_dir.join("fwguard-web").display().to_string(),
        paths
            .systemd_dir
            .join("fwguardd.service")
            .display()
            .to_string(),
        paths
            .systemd_dir
            .join("fwguard-recovery.service")
            .display()
            .to_string(),
        paths
            .systemd_dir
            .join("fwguard-recovery.timer")
            .display()
            .to_string(),
        paths
            .systemd_dir
            .join("fwguard-web.service")
            .display()
            .to_string(),
    ];
    if purge_data {
        out.push(paths.state_dir.display().to_string());
        out.push(paths.web_state_dir.display().to_string());
        out.push(paths.etc_dir.display().to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use fw_core::ids::{PolicyRevisionId, TransactionId};
    use fw_platform::probe::FixtureProbeSource;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};
    use fw_recovery::manifest::{
        save_manifest, PreviousTableState, RecoveryManifest, TransactionState,
        MANIFEST_SCHEMA_VERSION,
    };
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fwguard-uninst-{tag}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn uninstall_refuses_when_pending_transaction_is_active() {
        let root = temp_dir("pending");
        let paths = InstallPaths::under_root(&root);
        std::fs::create_dir_all(&paths.recovery_dir).unwrap();
        let manifest = RecoveryManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            transaction_id: TransactionId::new(),
            expected_policy_revision: PolicyRevisionId::new(1),
            previous_state: PreviousTableState::Absent,
            candidate_artifact_file: "candidate.nft".to_owned(),
            candidate_artifact_sha256: "a".repeat(64),
            created_at_utc: "2026-12-12T12:00:00Z".to_owned(),
            deadline_utc: "2026-12-12T12:01:30Z".to_owned(),
            source_boot_id: "boot-1".to_owned(),
            generation: 1,
            operator_session_hint: None,
            state: TransactionState::AppliedPending,
        };
        save_manifest(&paths.recovery_dir, &manifest).unwrap();

        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04"),
        );
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: Utc
                .with_ymd_and_hms(2026, 12, 12, 12, 0, 10)
                .single()
                .unwrap(),
            is_linux: true,
            is_root: true,
        };
        let err = execute_uninstall(
            &ctx,
            &UninstallOptions {
                paths,
                plan: false,
                policy_action: Some(UninstallPolicyAction::KeepPolicy),
                purge_data: false,
                manage_services: false,
                manage_system_accounts: false,
            },
        )
        .expect_err("must block uninstall during pending transaction");
        assert_eq!(err.code(), ErrorCode::StaleRevision);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_remove_managed_rules_deletes_only_owned_table_and_retains_data_by_default() {
        let root = temp_dir("remove");
        let paths = InstallPaths::under_root(&root);
        std::fs::create_dir_all(&paths.bin_dir).unwrap();
        std::fs::create_dir_all(&paths.libexec_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::create_dir_all(&paths.systemd_dir).unwrap();
        std::fs::write(paths.bin_dir.join("fwguard"), b"cli").unwrap();
        std::fs::write(paths.state_dir.join("state.db"), b"db").unwrap();

        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            FakeResponse::ok(
                r#"{"nftables":[{"table":{"family":"inet","name":"fwguard_filter"}}]}"#,
            ),
        );
        runner.on(
            "/usr/sbin/nft delete table inet fwguard_filter",
            FakeResponse::ok(""),
        );
        let probe = FixtureProbeSource::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hosts/ubuntu-24.04"),
        );
        let ctx = InstallContext {
            runner: &runner,
            probe: &probe,
            now_utc: Utc
                .with_ymd_and_hms(2026, 12, 12, 12, 0, 10)
                .single()
                .unwrap(),
            is_linux: true,
            is_root: true,
        };
        let report = execute_uninstall(
            &ctx,
            &UninstallOptions {
                paths: paths.clone(),
                plan: false,
                policy_action: Some(UninstallPolicyAction::RemoveManagedRules),
                purge_data: false,
                manage_services: false,
                manage_system_accounts: false,
            },
        )
        .expect("uninstall");

        assert!(report.managed_table_removed);
        assert!(!report.data_purged);
        assert!(!paths.bin_dir.join("fwguard").exists());
        assert!(paths.state_dir.join("state.db").exists());
        assert!(runner.calls().iter().all(|c| !c.contains("flush ruleset")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
