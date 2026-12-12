//! Standalone independent recovery binary (`fwguard-recovery`).
//!
//! Invoked by `fwguard-recovery.timer` or directly from a local root rescue
//! console. Has zero dependency on the main daemon, SQLite or network access.

use std::path::PathBuf;
use std::process::ExitCode;

use chrono::Utc;
use clap::{Parser, Subcommand};
use fw_core::error::FwError;
use fw_platform::runner::RealCommandRunner;
use fw_recovery::{RecoveryEngine, RollbackOutcome, SystemdTimerController};

const DEFAULT_RECOVERY_DIR: &str = "/var/lib/fwguard/recovery";

#[derive(Debug, Parser)]
#[command(
    name = "fwguard-recovery",
    version,
    about = "Independent firewall rollback watchdog for FWGuard"
)]
struct Cli {
    /// Recovery state directory containing recovery-manifest.json and artifacts.
    #[arg(long, default_value = DEFAULT_RECOVERY_DIR, global = true)]
    dir: PathBuf,

    /// Emit machine-readable JSON.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check deadline, boot ID and clock skew; roll back automatically if due.
    Check,
    /// Immediately restore the last accepted managed policy (break-glass).
    Rollback {
        /// Reason recorded in the rollback output.
        #[arg(long, default_value = "manual_emergency_rollback")]
        reason: String,
    },
    /// Show the current recovery manifest state without making any changes.
    Status,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "fwguard-recovery: {}: {}",
                error.code().as_str(),
                error.message()
            );
            ExitCode::from(error.exit_code())
        }
    }
}

fn run(cli: &Cli) -> Result<String, FwError> {
    let runner = RealCommandRunner;
    let timer = SystemdTimerController::new(&runner);
    let engine = RecoveryEngine::new(&cli.dir, &runner, &timer);
    let now = Utc::now();
    let boot_id = read_boot_id();

    match &cli.command {
        Command::Check => {
            let outcome = engine.rollback_if_due(now, &boot_id)?;
            render_outcome(&outcome, cli.json)
        }
        Command::Rollback { reason } => {
            let outcome = engine.rollback_now(reason)?;
            render_outcome(&outcome, cli.json)
        }
        Command::Status => {
            let status = engine.status()?;
            if cli.json {
                let text =
                    serde_json::to_string_pretty(&status).unwrap_or_else(|_| "null".to_owned());
                Ok(format!("{text}\n"))
            } else {
                match status {
                    None => Ok("recovery: idle (no manifest)\n".to_owned()),
                    Some(manifest) => Ok(format!(
                        "recovery: {:?}\n  transaction: {}\n  revision: {}\n  deadline_utc: {}\n  generation: {}\n",
                        manifest.state,
                        manifest.transaction_id,
                        manifest.expected_policy_revision,
                        manifest.deadline_utc,
                        manifest.generation
                    )),
                }
            }
        }
    }
}

fn render_outcome(outcome: &RollbackOutcome, json: bool) -> Result<String, FwError> {
    if json {
        let text = serde_json::to_string_pretty(outcome).unwrap_or_else(|_| "{}".to_owned());
        return Ok(format!("{text}\n"));
    }
    Ok(match outcome {
        RollbackOutcome::NoPendingTransaction => "recovery: no pending transaction\n".to_owned(),
        RollbackOutcome::StillPending {
            transaction_id,
            deadline_utc,
        } => format!(
            "recovery: pending confirmation (transaction={transaction_id}, deadline={deadline_utc})\n"
        ),
        RollbackOutcome::Restored {
            transaction_id,
            reason,
        } => format!("recovery: restored (transaction={transaction_id}, reason={reason})\n"),
    })
}

fn read_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-boot".to_owned())
}
