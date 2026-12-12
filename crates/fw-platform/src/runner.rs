//! Read-only subprocess execution boundary.
//!
//! Every host command goes through this trait so tests can inject recorded
//! output. The Phase 0/1 implementation never constructs an `nft -f` apply
//! command; only `nft -c` validation and read-only probes are allowed.

use std::path::Path;
use std::process::Command;

use fw_core::error::{ErrorCode, FwError};

/// Maximum captured stdout/stderr accepted from one probe.
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// Preferred absolute path of the nftables executable.
///
/// The compiler and the check-only validator both name this path explicitly so
/// that `PATH` lookup can never substitute a different binary.
pub const NFT_PROGRAM: &str = "/usr/sbin/nft";

/// Captured result of one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit status, or `None` when the process was terminated by a signal.
    pub status: Option<i32>,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
}

impl CommandOutput {
    /// Whether the command exited successfully.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Injectable command execution boundary.
pub trait CommandRunner: Send + Sync {
    /// Run an absolute program with a fixed argument array.
    fn run(&self, program: &Path, args: &[&str]) -> Result<CommandOutput, FwError>;
}

/// Real process runner with a cleared environment and fixed locale.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(&self, program: &Path, args: &[&str]) -> Result<CommandOutput, FwError> {
        let output = Command::new(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
            .map_err(|_| {
                FwError::new(
                    ErrorCode::UnsupportedCapability,
                    "required host command is unavailable",
                )
                .with_detail("program", program.display().to_string())
            })?;
        if output.stdout.len() > MAX_COMMAND_OUTPUT_BYTES
            || output.stderr.len() > MAX_COMMAND_OUTPUT_BYTES
        {
            return Err(FwError::new(
                ErrorCode::MessageTooLarge,
                "command output exceeded the safety limit",
            ));
        }
        Ok(CommandOutput {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
