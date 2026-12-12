//! Two-phase atomic apply, confirmation, and independent rollback engine.
//!
//! Enforces the safety contract from `docs/07-RECOVERY.md`:
//! 1. Candidate is validated with `nft -c -f` before arming.
//! 2. Durable manifest + SHA-256 verified artifacts are fsynced atomically.
//! 3. Independent systemd recovery timer is armed BEFORE any `nft -f` apply.
//! 4. After `nft -f`, kernel readback verifies the managed table and ensures
//!    foreign tables were untouched; mismatch triggers immediate rollback.
//! 5. Unconfirmed changes automatically roll back when the deadline expires,
//!    the host reboots, or the clock jumps backward.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use fw_core::error::{ErrorCode, FwError};
use fw_core::hash::sha256_hex;
use fw_core::ids::{PolicyRevisionId, TransactionId};
use fw_nft::names::{TABLE, TABLE_FAMILY};
use fw_nft::validate::validate_check_only;
use fw_platform::discovery::{NFT_PATHS, SYSTEMCTL_PATHS};
use fw_platform::nft_ruleset::{parse_nft_json, MANAGED_TABLE_PREFIX};
use fw_platform::runner::CommandRunner;
use serde::{Deserialize, Serialize};

use crate::manifest::{
    ensure_secure_dir, format_utc, load_manifest, read_verified_artifact, save_manifest,
    validate_confirm_window, write_atomic_file, PreviousTableState, RecoveryManifest,
    TransactionState,
};

const PREVIOUS_ARTIFACT_FILE: &str = "last-good.nft";
const CANDIDATE_ARTIFACT_FILE: &str = "candidate.nft";
const DELETE_MANAGED_FILE: &str = "rollback-delete-managed.nft";
const RECOVERY_TIMER_UNIT: &str = "fwguard-recovery.timer";

/// Injectable controller for the independent rollback timer (`systemd` in production).
pub trait TimerController: Send + Sync {
    /// Arm the independent recovery timer and verify it is active.
    fn arm(&self, transaction_id: TransactionId, deadline_utc: &str) -> Result<(), FwError>;
    /// Disarm the independent recovery timer after explicit confirmation or clean rollback.
    fn disarm(&self, transaction_id: TransactionId) -> Result<(), FwError>;
}

/// Real Linux `systemd` timer controller (`systemctl start/is-active/stop fwguard-recovery.timer`).
pub struct SystemdTimerController<'a> {
    runner: &'a dyn CommandRunner,
}

impl<'a> SystemdTimerController<'a> {
    /// Wrap a command runner to manage `fwguard-recovery.timer`.
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }
}

impl TimerController for SystemdTimerController<'_> {
    fn arm(&self, _transaction_id: TransactionId, _deadline_utc: &str) -> Result<(), FwError> {
        let mut last_err = None;
        for systemctl in SYSTEMCTL_PATHS {
            match self
                .runner
                .run(Path::new(systemctl), &["start", RECOVERY_TIMER_UNIT])
            {
                Ok(out) if out.success() => {
                    let active = self
                        .runner
                        .run(Path::new(systemctl), &["is-active", RECOVERY_TIMER_UNIT])?;
                    if active.success() && active.stdout.trim() == "active" {
                        return Ok(());
                    }
                    return Err(FwError::new(
                        ErrorCode::RecoveryNotArmed,
                        "fwguard-recovery.timer is not active after start",
                    ));
                }
                Ok(_) => {
                    return Err(FwError::new(
                        ErrorCode::RecoveryNotArmed,
                        "failed to start independent fwguard-recovery.timer",
                    ));
                }
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            FwError::new(
                ErrorCode::RecoveryNotArmed,
                "systemctl is unavailable; independent recovery timer cannot be armed",
            )
        }))
    }

    fn disarm(&self, _transaction_id: TransactionId) -> Result<(), FwError> {
        for systemctl in SYSTEMCTL_PATHS {
            if let Ok(out) = self
                .runner
                .run(Path::new(systemctl), &["stop", RECOVERY_TIMER_UNIT])
            {
                if out.success() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// Inputs required to execute one guarded two-phase policy apply.
#[derive(Debug, Clone)]
pub struct ApplyRequest {
    /// Target policy revision.
    pub revision: PolicyRevisionId,
    /// Compiled nftables batch text for the candidate policy.
    pub candidate_nft: String,
    /// Previously accepted managed nftables batch, or `None` on first install.
    pub previous_accepted_nft: Option<String>,
    /// Confirmation window in seconds (`60..=300`, default `90`).
    pub confirm_window_secs: u64,
    /// Current UTC timestamp.
    pub now_utc: DateTime<Utc>,
    /// Current host boot ID (e.g. `/proc/sys/kernel/random/boot_id`).
    pub boot_id: String,
    /// Optional operator SSH session hint for audit/operator visibility.
    pub operator_session_hint: Option<String>,
}

/// Result returned when a candidate is applied and awaiting confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    /// Transaction identifier required for `confirm`.
    pub transaction_id: TransactionId,
    /// Monotonic manifest generation.
    pub generation: u64,
    /// Candidate artifact SHA-256 (required for correlated confirmation).
    pub candidate_sha256: String,
    /// UTC confirmation deadline.
    pub deadline_utc: String,
}

/// Outcome of a rollback check or forced rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RollbackOutcome {
    /// No active unconfirmed transaction exists.
    NoPendingTransaction,
    /// A transaction is still within its confirmation window.
    StillPending {
        transaction_id: TransactionId,
        deadline_utc: String,
    },
    /// Rollback executed and restored the prior managed state.
    Restored {
        transaction_id: TransactionId,
        reason: String,
    },
}

/// Two-phase transaction and independent recovery executor.
pub struct RecoveryEngine<'a> {
    dir: PathBuf,
    runner: &'a dyn CommandRunner,
    timer: &'a dyn TimerController,
}

impl<'a> RecoveryEngine<'a> {
    /// Construct an engine rooted at `dir`.
    pub fn new(
        dir: impl Into<PathBuf>,
        runner: &'a dyn CommandRunner,
        timer: &'a dyn TimerController,
    ) -> Self {
        Self {
            dir: dir.into(),
            runner,
            timer,
        }
    }

    /// Inspect the current durable recovery manifest, if any.
    pub fn status(&self) -> Result<Option<RecoveryManifest>, FwError> {
        load_manifest(&self.dir)
    }

    /// Execute the full guarded apply protocol:
    /// validate (`nft -c`) -> snapshot -> arm recovery -> apply (`nft -f`) -> readback verify.
    pub fn arm_and_apply(&self, req: &ApplyRequest) -> Result<ApplyResult, FwError> {
        validate_confirm_window(req.confirm_window_secs)?;
        ensure_secure_dir(&self.dir)?;

        let next_generation = match load_manifest(&self.dir)? {
            Some(existing) if existing.state.is_active_lock() => {
                return Err(FwError::new(
                    ErrorCode::StaleRevision,
                    "another policy transaction is already armed or awaiting confirmation",
                )
                .with_detail("transaction_id", existing.transaction_id.to_string()));
            }
            Some(existing) => existing.generation.saturating_add(1),
            None => 1,
        };

        // Snapshot foreign tables before mutation to prove we never touch them.
        let foreign_before = self.snapshot_foreign_tables();

        // Stage candidate artifact and run `nft -c -f` check-only validation first.
        let candidate_bytes = req.candidate_nft.as_bytes();
        let candidate_sha256 = sha256_hex(candidate_bytes);
        let candidate_path =
            write_atomic_file(&self.dir, CANDIDATE_ARTIFACT_FILE, candidate_bytes)?;
        validate_check_only(self.runner, &candidate_path)?;

        let previous_state = match req.previous_accepted_nft.as_deref() {
            Some(prev_nft) => {
                let prev_bytes = prev_nft.as_bytes();
                let prev_sha = sha256_hex(prev_bytes);
                write_atomic_file(&self.dir, PREVIOUS_ARTIFACT_FILE, prev_bytes)?;
                PreviousTableState::Snapshot {
                    artifact_file: PREVIOUS_ARTIFACT_FILE.to_owned(),
                    sha256: prev_sha,
                }
            }
            None => PreviousTableState::Absent,
        };

        let transaction_id = TransactionId::new();
        let deadline = req.now_utc + Duration::seconds(req.confirm_window_secs as i64);
        let deadline_utc = format_utc(deadline);

        let mut manifest = RecoveryManifest {
            schema_version: crate::manifest::MANIFEST_SCHEMA_VERSION,
            transaction_id,
            expected_policy_revision: req.revision,
            previous_state,
            candidate_artifact_file: CANDIDATE_ARTIFACT_FILE.to_owned(),
            candidate_artifact_sha256: candidate_sha256.clone(),
            created_at_utc: format_utc(req.now_utc),
            deadline_utc: deadline_utc.clone(),
            source_boot_id: req.boot_id.clone(),
            generation: next_generation,
            operator_session_hint: req.operator_session_hint.clone(),
            state: TransactionState::Armed,
        };
        save_manifest(&self.dir, &manifest)?;

        // Mandatory safety gate: arm independent timer BEFORE any `nft -f` mutation.
        if let Err(err) = self.timer.arm(transaction_id, &deadline_utc) {
            let _ = manifest.transition(TransactionState::Failed);
            let _ = save_manifest(&self.dir, &manifest);
            return Err(FwError::new(
                ErrorCode::RecoveryNotArmed,
                format!("independent recovery could not be armed: {}", err.message()),
            ));
        }

        // Apply candidate atomically using `nft -f`.
        if let Err(apply_err) = self.run_nft_apply(&candidate_path) {
            let _ = self.execute_rollback(&mut manifest, "apply_failed");
            return Err(apply_err);
        }

        // Read back active nftables ruleset to verify managed table exists and
        // foreign tables remain untouched.
        if let Err(verify_err) = self.verify_readback(&foreign_before) {
            let _ = self.execute_rollback(&mut manifest, "readback_verification_failed");
            return Err(verify_err);
        }

        manifest.transition(TransactionState::AppliedPending)?;
        save_manifest(&self.dir, &manifest)?;

        Ok(ApplyResult {
            transaction_id,
            generation: next_generation,
            candidate_sha256,
            deadline_utc,
        })
    }

    /// Explicitly confirm an active pending transaction before its deadline.
    pub fn confirm(
        &self,
        transaction_id: TransactionId,
        expected_candidate_sha256: &str,
        now_utc: DateTime<Utc>,
    ) -> Result<RecoveryManifest, FwError> {
        let mut manifest = load_manifest(&self.dir)?.ok_or_else(|| {
            FwError::new(
                ErrorCode::NotFound,
                "no pending recovery transaction exists",
            )
        })?;
        if manifest.transaction_id != transaction_id {
            return Err(FwError::new(
                ErrorCode::StaleRevision,
                "confirmation transaction_id does not match the active pending transaction",
            ));
        }
        if manifest.candidate_artifact_sha256 != expected_candidate_sha256 {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "confirmation hash does not match the applied candidate artifact",
            ));
        }
        if manifest.state != TransactionState::AppliedPending {
            return Err(FwError::new(
                ErrorCode::TransactionExpired,
                "transaction is no longer awaiting confirmation",
            ));
        }
        let deadline = DateTime::parse_from_rfc3339(&manifest.deadline_utc)
            .map(|dt| dt.to_utc())
            .map_err(|_| {
                FwError::new(
                    ErrorCode::VerificationFailed,
                    "manifest deadline timestamp is corrupt",
                )
            })?;
        if now_utc > deadline {
            return Err(FwError::new(
                ErrorCode::TransactionExpired,
                "confirmation deadline has already passed; rollback is required",
            ));
        }
        manifest.transition(TransactionState::Confirmed)?;
        save_manifest(&self.dir, &manifest)?;
        let _ = self.timer.disarm(transaction_id);
        Ok(manifest)
    }

    /// Check whether rollback is due (expired deadline, boot ID changed, or clock jump)
    /// and execute it idempotently if needed.
    pub fn rollback_if_due(
        &self,
        now_utc: DateTime<Utc>,
        current_boot_id: &str,
    ) -> Result<RollbackOutcome, FwError> {
        let Some(mut manifest) = load_manifest(&self.dir)? else {
            return Ok(RollbackOutcome::NoPendingTransaction);
        };
        if !manifest.state.is_rollback_eligible() {
            return Ok(RollbackOutcome::NoPendingTransaction);
        }
        let Some(reason) = manifest.rollback_reason(now_utc, current_boot_id)? else {
            return Ok(RollbackOutcome::StillPending {
                transaction_id: manifest.transaction_id,
                deadline_utc: manifest.deadline_utc,
            });
        };
        self.execute_rollback(&mut manifest, reason)?;
        Ok(RollbackOutcome::Restored {
            transaction_id: manifest.transaction_id,
            reason: reason.to_owned(),
        })
    }

    /// Force an immediate rollback of any active or armed transaction.
    pub fn rollback_now(&self, reason: &str) -> Result<RollbackOutcome, FwError> {
        let Some(mut manifest) = load_manifest(&self.dir)? else {
            return Ok(RollbackOutcome::NoPendingTransaction);
        };
        if !manifest.state.is_rollback_eligible() {
            return Ok(RollbackOutcome::NoPendingTransaction);
        }
        self.execute_rollback(&mut manifest, reason)?;
        Ok(RollbackOutcome::Restored {
            transaction_id: manifest.transaction_id,
            reason: reason.to_owned(),
        })
    }

    fn execute_rollback(
        &self,
        manifest: &mut RecoveryManifest,
        _reason: &str,
    ) -> Result<(), FwError> {
        if manifest.state != TransactionState::Restoring {
            manifest.transition(TransactionState::Restoring)?;
            save_manifest(&self.dir, manifest)?;
        }

        let restore_result = match &manifest.previous_state {
            PreviousTableState::Absent => {
                // First-install rollback: remove ONLY the owned table, never flush ruleset!
                let delete_batch = format!(
                    "# FWGuard independent rollback: remove only managed table\ndelete table {TABLE_FAMILY} {TABLE}\n"
                );
                let path =
                    write_atomic_file(&self.dir, DELETE_MANAGED_FILE, delete_batch.as_bytes())?;
                self.run_nft_apply(&path)
            }
            PreviousTableState::Snapshot {
                artifact_file,
                sha256,
            } => {
                let (path, _bytes) = read_verified_artifact(&self.dir, artifact_file, sha256)?;
                self.run_nft_apply(&path)
            }
        };

        match restore_result {
            Ok(()) => {
                manifest.transition(TransactionState::Restored)?;
                save_manifest(&self.dir, manifest)?;
                let _ = self.timer.disarm(manifest.transaction_id);
                Ok(())
            }
            Err(err) => {
                let _ = manifest.transition(TransactionState::Failed);
                let _ = save_manifest(&self.dir, manifest);
                Err(err)
            }
        }
    }

    fn run_nft_apply(&self, batch_path: &Path) -> Result<(), FwError> {
        let path_str = batch_path.display().to_string();
        let mut last_missing = None;
        for program in NFT_PATHS {
            match self.runner.run(Path::new(program), &["-f", &path_str]) {
                Ok(out) if out.success() => return Ok(()),
                Ok(out) => {
                    let mut err = FwError::new(
                        ErrorCode::ApplyFailed,
                        "nft atomic apply rejected the batch",
                    )
                    .with_detail("program", (*program).to_owned());
                    let stderr = out.stderr.trim();
                    if !stderr.is_empty() {
                        err =
                            err.with_detail("stderr", stderr.chars().take(512).collect::<String>());
                    }
                    return Err(err);
                }
                Err(err) if err.code() == ErrorCode::UnsupportedCapability => {
                    last_missing = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_missing.unwrap_or_else(|| {
            FwError::new(ErrorCode::UnsupportedCapability, "nft binary unavailable")
        }))
    }

    fn snapshot_foreign_tables(&self) -> Option<BTreeSet<String>> {
        for program in NFT_PATHS {
            if let Ok(out) = self
                .runner
                .run(Path::new(program), &["-j", "list", "ruleset"])
            {
                if out.success() {
                    if let Ok(ruleset) = parse_nft_json(&out.stdout) {
                        return Some(
                            ruleset
                                .foreign_tables(MANAGED_TABLE_PREFIX)
                                .into_iter()
                                .map(|t| format!("{}:{}", t.family, t.name))
                                .collect(),
                        );
                    }
                }
            }
        }
        None
    }

    fn verify_readback(&self, foreign_before: &Option<BTreeSet<String>>) -> Result<(), FwError> {
        for program in NFT_PATHS {
            match self
                .runner
                .run(Path::new(program), &["-j", "list", "ruleset"])
            {
                Ok(out) if out.success() => {
                    let ruleset = parse_nft_json(&out.stdout).map_err(|_| {
                        FwError::new(
                            ErrorCode::VerificationFailed,
                            "could not parse nftables readback JSON",
                        )
                    })?;
                    if !ruleset.managed_table_present(MANAGED_TABLE_PREFIX) {
                        return Err(FwError::new(
                            ErrorCode::VerificationFailed,
                            "managed table missing after atomic apply",
                        ));
                    }
                    if let Some(before) = foreign_before {
                        let after: BTreeSet<String> = ruleset
                            .foreign_tables(MANAGED_TABLE_PREFIX)
                            .into_iter()
                            .map(|t| format!("{}:{}", t.family, t.name))
                            .collect();
                        if &after != before {
                            return Err(FwError::new(
                                ErrorCode::VerificationFailed,
                                "foreign nftables tables changed unexpectedly during apply",
                            ));
                        }
                    }
                    return Ok(());
                }
                Ok(_) => {
                    return Err(FwError::new(
                        ErrorCode::VerificationFailed,
                        "nft readback command exited non-zero",
                    ));
                }
                Err(err) if err.code() == ErrorCode::UnsupportedCapability => continue,
                Err(err) => return Err(err),
            }
        }
        Err(FwError::new(
            ErrorCode::VerificationFailed,
            "could not read back kernel ruleset after apply",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeTimer {
        fail_arm: bool,
        armed: AtomicBool,
        disarmed: AtomicBool,
    }

    impl FakeTimer {
        fn ok() -> Self {
            Self {
                fail_arm: false,
                armed: AtomicBool::new(false),
                disarmed: AtomicBool::new(false),
            }
        }

        fn failing() -> Self {
            Self {
                fail_arm: true,
                armed: AtomicBool::new(false),
                disarmed: AtomicBool::new(false),
            }
        }
    }

    impl TimerController for FakeTimer {
        fn arm(&self, _id: TransactionId, _deadline: &str) -> Result<(), FwError> {
            if self.fail_arm {
                return Err(FwError::new(
                    ErrorCode::RecoveryNotArmed,
                    "simulated timer arm failure",
                ));
            }
            self.armed.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn disarm(&self, _id: TransactionId) -> Result<(), FwError> {
            self.disarmed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fwguard-eng-{tag}-{}", uuid::Uuid::new_v4()))
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
            .single()
            .unwrap()
    }

    fn managed_ruleset_json() -> &'static str {
        r#"{"nftables":[{"table":{"family":"inet","name":"fwguard_filter"}}]}"#
    }

    fn register_happy_nft(runner: &FakeCommandRunner, dir: &Path) {
        let cand = dir.join(CANDIDATE_ARTIFACT_FILE).display().to_string();
        let prev = dir.join(PREVIOUS_ARTIFACT_FILE).display().to_string();
        let del = dir.join(DELETE_MANAGED_FILE).display().to_string();
        runner.on(format!("/usr/sbin/nft -c -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {prev}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {del}"), FakeResponse::ok(""));
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            FakeResponse::ok(managed_ruleset_json()),
        );
    }

    #[test]
    fn apply_then_confirm_promotes_and_disarms_timer() {
        let dir = temp_dir("confirm");
        let runner = FakeCommandRunner::new();
        register_happy_nft(&runner, &dir);
        let timer = FakeTimer::ok();
        let engine = RecoveryEngine::new(&dir, &runner, &timer);

        let res = engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(1),
                candidate_nft: "table inet fwguard_filter {}\n".to_owned(),
                previous_accepted_nft: None,
                confirm_window_secs: 90,
                now_utc: now(),
                boot_id: "boot-1".to_owned(),
                operator_session_hint: Some("213.134.12.26".to_owned()),
            })
            .expect("apply");
        assert!(timer.armed.load(Ordering::SeqCst));

        // Wrong hash must fail confirmation.
        assert!(engine
            .confirm(
                res.transaction_id,
                &"0".repeat(64),
                now() + Duration::seconds(10)
            )
            .is_err());

        let confirmed = engine
            .confirm(
                res.transaction_id,
                &res.candidate_sha256,
                now() + Duration::seconds(20),
            )
            .expect("confirm");
        assert_eq!(confirmed.state, TransactionState::Confirmed);
        assert!(timer.disarmed.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arm_failure_blocks_apply_completely() {
        let dir = temp_dir("armfail");
        let runner = FakeCommandRunner::new();
        register_happy_nft(&runner, &dir);
        let timer = FakeTimer::failing();
        let engine = RecoveryEngine::new(&dir, &runner, &timer);

        let err = engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(1),
                candidate_nft: "table inet fwguard_filter {}\n".to_owned(),
                previous_accepted_nft: None,
                confirm_window_secs: 90,
                now_utc: now(),
                boot_id: "boot-1".to_owned(),
                operator_session_hint: None,
            })
            .expect_err("must refuse apply when recovery is not armed");
        assert_eq!(err.code(), ErrorCode::RecoveryNotArmed);
        assert!(
            runner
                .calls()
                .iter()
                .all(|call| !call.contains(" -f ") || call.contains(" -c -f ")),
            "nft -f must NEVER run if recovery arming failed: {:?}",
            runner.calls()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_rolls_back_first_install_by_deleting_only_managed_table() {
        let dir = temp_dir("timeout");
        let runner = FakeCommandRunner::new();
        register_happy_nft(&runner, &dir);
        let timer = FakeTimer::ok();
        let engine = RecoveryEngine::new(&dir, &runner, &timer);

        let res = engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(1),
                candidate_nft: "table inet fwguard_filter {}\n".to_owned(),
                previous_accepted_nft: None,
                confirm_window_secs: 60,
                now_utc: now(),
                boot_id: "boot-1".to_owned(),
                operator_session_hint: None,
            })
            .expect("apply");

        // Still within window -> no rollback yet.
        assert_eq!(
            engine
                .rollback_if_due(now() + Duration::seconds(30), "boot-1")
                .expect("check"),
            RollbackOutcome::StillPending {
                transaction_id: res.transaction_id,
                deadline_utc: res.deadline_utc.clone(),
            }
        );

        // Past deadline -> independent rollback fires and deletes ONLY fwguard_filter!
        let outcome = engine
            .rollback_if_due(now() + Duration::seconds(61), "boot-1")
            .expect("rollback");
        assert!(matches!(outcome, RollbackOutcome::Restored { .. }));

        let delete_text =
            std::fs::read_to_string(dir.join(DELETE_MANAGED_FILE)).expect("delete file");
        assert!(delete_text.contains("delete table inet fwguard_filter"));
        assert!(!delete_text.contains("flush"));

        // Repeated rollback call is idempotent.
        assert_eq!(
            engine
                .rollback_if_due(now() + Duration::seconds(120), "boot-1")
                .expect("idempotent"),
            RollbackOutcome::NoPendingTransaction
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reboot_with_pending_transaction_restores_previous_snapshot() {
        let dir = temp_dir("reboot");
        let runner = FakeCommandRunner::new();
        register_happy_nft(&runner, &dir);
        let timer = FakeTimer::ok();
        let engine = RecoveryEngine::new(&dir, &runner, &timer);

        engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(2),
                candidate_nft: "table inet fwguard_filter { # v2 }\n".to_owned(),
                previous_accepted_nft: Some("table inet fwguard_filter { # v1 }\n".to_owned()),
                confirm_window_secs: 90,
                now_utc: now(),
                boot_id: "boot-before".to_owned(),
                operator_session_hint: None,
            })
            .expect("apply");

        let outcome = engine
            .rollback_if_due(now() + Duration::seconds(15), "boot-after-reboot")
            .expect("reboot rollback");
        assert!(matches!(
            outcome,
            RollbackOutcome::Restored { ref reason, .. }
                if reason == "boot_id_changed_with_unconfirmed_transaction"
        ));
        let prev_path = dir.join(PREVIOUS_ARTIFACT_FILE).display().to_string();
        assert!(runner
            .calls()
            .iter()
            .any(|call| call == &format!("/usr/sbin/nft -f {prev_path}")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_apply_while_pending_is_rejected() {
        let dir = temp_dir("concurrent");
        let runner = FakeCommandRunner::new();
        register_happy_nft(&runner, &dir);
        let timer = FakeTimer::ok();
        let engine = RecoveryEngine::new(&dir, &runner, &timer);

        engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(1),
                candidate_nft: "table inet fwguard_filter {}\n".to_owned(),
                previous_accepted_nft: None,
                confirm_window_secs: 90,
                now_utc: now(),
                boot_id: "boot-1".to_owned(),
                operator_session_hint: None,
            })
            .expect("first apply");

        let err = engine
            .arm_and_apply(&ApplyRequest {
                revision: PolicyRevisionId::new(2),
                candidate_nft: "table inet fwguard_filter {}\n".to_owned(),
                previous_accepted_nft: None,
                confirm_window_secs: 90,
                now_utc: now(),
                boot_id: "boot-1".to_owned(),
                operator_session_hint: None,
            })
            .expect_err("second concurrent apply must be rejected");
        assert_eq!(err.code(), ErrorCode::StaleRevision);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
