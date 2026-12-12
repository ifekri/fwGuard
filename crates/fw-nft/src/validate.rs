//! Check-only validation of a compiled batch file.
//!
//! Phase 1 deliberately provides **no** apply path. The only command this crate
//! can build against a real host is `nft -c -f <file>`, which parses the batch
//! and validates it against current kernel state without committing anything.

use std::path::Path;

use fw_core::error::{ErrorCode, FwError};
use fw_platform::discovery::NFT_PATHS;
use fw_platform::runner::{CommandRunner, NFT_PROGRAM};
use serde::{Deserialize, Serialize};

/// A command that will be run, rendered as data rather than a shell string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationPlan {
    /// Absolute program path.
    pub program: String,
    /// Argument vector, never a shell fragment.
    pub args: Vec<String>,
}

impl ValidationPlan {
    /// Render the plan for display without shell quoting ambiguity.
    pub fn display(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Whether the plan is check-only (`-c`) and never an apply (`-f` alone).
    pub fn is_check_only(&self) -> bool {
        self.args.iter().any(|arg| arg == "-c") && self.args.iter().any(|arg| arg == "-f")
    }
}

/// Build the check-only validation plan for a batch file using the preferred nft path.
pub fn check_only_plan(path: &Path) -> ValidationPlan {
    check_only_plan_with_program(NFT_PROGRAM, path)
}

/// Build the check-only validation plan for a batch file using an explicit nft path.
pub fn check_only_plan_with_program(program: &str, path: &Path) -> ValidationPlan {
    ValidationPlan {
        program: program.to_owned(),
        args: vec!["-c".to_owned(), "-f".to_owned(), path.display().to_string()],
    }
}

/// Run `nft -c -f` through an injected runner, trying the verified absolute nft paths.
///
/// A non-zero exit is a validation failure and must stop the transaction. The
/// runner is injected so tests never touch a real kernel.
pub fn validate_check_only(runner: &dyn CommandRunner, path: &Path) -> Result<(), FwError> {
    let mut last_missing: Option<FwError> = None;
    for program in NFT_PATHS {
        let plan = check_only_plan_with_program(program, path);
        let args = plan.args.iter().map(String::as_str).collect::<Vec<_>>();
        match runner.run(Path::new(&plan.program), &args) {
            Ok(output) => {
                if output.success() {
                    return Ok(());
                }
                let mut error = FwError::new(
                    ErrorCode::VerificationFailed,
                    "nft check-only validation rejected the compiled batch",
                )
                .with_detail("program", plan.program);
                let stderr = output.stderr.trim();
                if !stderr.is_empty() {
                    error =
                        error.with_detail("stderr", stderr.chars().take(512).collect::<String>());
                }
                return Err(error);
            }
            Err(error) if error.code() == ErrorCode::UnsupportedCapability => {
                last_missing = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_missing.unwrap_or_else(|| {
        FwError::new(
            ErrorCode::UnsupportedCapability,
            "required host command is unavailable",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_platform::testing::{FakeCommandRunner, FakeResponse};

    #[test]
    fn plan_is_check_only() {
        let plan = check_only_plan(Path::new("/tmp/fwguard.nft"));
        assert!(plan.is_check_only());
        assert_eq!(plan.program, NFT_PROGRAM);
        assert_eq!(plan.args, vec!["-c", "-f", "/tmp/fwguard.nft"]);
        assert!(!plan.args.iter().any(|arg| arg == "--apply"));
    }

    #[test]
    fn successful_check_returns_ok() {
        let runner = FakeCommandRunner::new();
        runner.on("/usr/sbin/nft -c -f /tmp/fwguard.nft", FakeResponse::ok(""));
        assert!(validate_check_only(&runner, Path::new("/tmp/fwguard.nft")).is_ok());
    }

    #[test]
    fn failed_check_is_a_verification_error() {
        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/sbin/nft -c -f /tmp/fwguard.nft",
            FakeResponse::fail(1, "Error: syntax error"),
        );
        let error =
            validate_check_only(&runner, Path::new("/tmp/fwguard.nft")).expect_err("must fail");
        assert_eq!(error.code(), ErrorCode::VerificationFailed);
        assert!(error.details().get("stderr").is_some());
    }

    #[test]
    fn missing_nft_is_a_capability_error() {
        let runner = FakeCommandRunner::new();
        let error =
            validate_check_only(&runner, Path::new("/tmp/fwguard.nft")).expect_err("must fail");
        assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    }

    #[test]
    fn plan_display_has_no_shell_metacharacters_introduced() {
        let plan = check_only_plan(Path::new("/tmp/fwguard.nft"));
        assert!(!plan.display().contains(';'));
        assert!(!plan.display().contains('&'));
        assert!(!plan.display().contains('|'));
    }
}
