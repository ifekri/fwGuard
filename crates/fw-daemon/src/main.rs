//! `fwguardd` — privileged single-writer firewall daemon binary.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use fw_core::clock::SystemClock;
use fw_core::error::FwError;
use fw_daemon::{DaemonConfig, DaemonContext, DaemonState, DEFAULT_SOCKET_PATH};
use fw_detectors::SensitivityProfile;
use fw_platform::probe::RealProbeSource;
use fw_platform::runner::RealCommandRunner;
use fw_recovery::SystemdTimerController;
use fw_store::Store;

const DEFAULT_DB_PATH: &str = "/var/lib/fwguard/state.db";
const DEFAULT_RECOVERY_DIR: &str = "/var/lib/fwguard/recovery";

#[derive(Debug, Parser)]
#[command(
    name = "fwguardd",
    version,
    about = "Privileged single-writer firewall & SSH defense daemon for FWGuard"
)]
struct Cli {
    /// Unix socket path for authenticated local IPC.
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Hardened SQLite database path.
    #[arg(long, default_value = DEFAULT_DB_PATH)]
    db: PathBuf,

    /// Independent recovery directory.
    #[arg(long, default_value = DEFAULT_RECOVERY_DIR)]
    recovery_dir: PathBuf,

    /// SSH Shield detector sensitivity: relaxed, balanced (default), or strict.
    #[arg(long, default_value = "balanced")]
    sensitivity: String,

    /// Optional admin group GID granted Admin role over the Unix socket.
    #[arg(long)]
    admin_gid: Option<u32>,

    /// Optional admin group name resolved from /etc/group (used if --admin-gid is not set).
    #[arg(long)]
    admin_group: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("fwguardd: {}: {}", err.code().as_str(), err.message());
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(cli: &Cli) -> Result<(), FwError> {
    let sensitivity = match cli.sensitivity.trim().to_ascii_lowercase().as_str() {
        "relaxed" => SensitivityProfile::Relaxed,
        "balanced" => SensitivityProfile::Balanced,
        "strict" => SensitivityProfile::Strict,
        _ => {
            return Err(FwError::invalid(
                "sensitivity",
                "expected relaxed, balanced or strict",
            ))
        }
    };

    let store = Store::open_hardened(&cli.db)?;
    let mut config = DaemonConfig {
        recovery_dir: cli.recovery_dir.clone(),
        boot_id: read_boot_id(),
        detector: sensitivity.config(),
        updater_config_path: Some(PathBuf::from("/etc/fwguard/updater.json")),
        manage_updater_timer: cfg!(target_os = "linux"),
        ..DaemonConfig::default()
    };
    config.auth_policy.admin_gid = match (cli.admin_gid, cli.admin_group.as_deref()) {
        (Some(gid), _) => Some(gid),
        (None, Some(name)) => Some(resolve_group_gid(name)?),
        (None, None) => None,
    };

    let state = DaemonState::new(store, config)?;
    let runner = RealCommandRunner;
    let probe = RealProbeSource;
    let timer = SystemdTimerController::new(&runner);
    let clock = SystemClock;
    let _ctx = DaemonContext {
        runner: &runner,
        probe: &probe,
        timer: &timer,
        clock: &clock,
    };

    #[cfg(unix)]
    {
        use fw_detectors::{JournaldSource, LogCursor, LogSource};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let initial_cursor = state
            .detector_cursor("journald")
            .and_then(|raw| serde_json::from_str::<LogCursor>(&raw).ok())
            .and_then(|c| match c {
                LogCursor::Journald { cursor } => Some(cursor),
                LogCursor::File { .. } => None,
            });
        let shared = Arc::new(Mutex::new(state));
        let shutdown = Arc::new(AtomicBool::new(false));

        let bg_state = Arc::clone(&shared);
        let bg_shutdown = Arc::clone(&shutdown);
        let _detector_handle = std::thread::spawn(move || {
            let bg_runner = RealCommandRunner;
            let bg_probe = RealProbeSource;
            let bg_timer = SystemdTimerController::new(&bg_runner);
            let bg_clock = SystemClock;
            let bg_ctx = DaemonContext {
                runner: &bg_runner,
                probe: &bg_probe,
                timer: &bg_timer,
                clock: &bg_clock,
            };
            let mut source = JournaldSource::new(&bg_runner, initial_cursor);
            while !bg_shutdown.load(Ordering::Relaxed) {
                if let Ok(batch) = source.poll(256) {
                    if !batch.records.is_empty() || batch.next_cursor.is_some() {
                        if let Ok(mut guard) = bg_state.lock() {
                            let _ = guard.ingest_detector_batch(&bg_ctx, "journald", &batch);
                        }
                    }
                }
                for _ in 0..50 {
                    if bg_shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });

        fw_daemon::server::serve_unix_socket(&cli.socket, &shared, &_ctx, &shutdown)
    }

    #[cfg(not(unix))]
    {
        let _ = state;
        Err(FwError::new(
            fw_core::error::ErrorCode::UnsupportedOs,
            "fwguardd runs on Linux hosts only",
        ))
    }
}

fn read_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-boot".to_owned())
}

fn resolve_group_gid(group_name: &str) -> Result<u32, FwError> {
    let text = std::fs::read_to_string("/etc/group").map_err(|_| {
        FwError::new(
            fw_core::error::ErrorCode::StorageUnavailable,
            "failed to read /etc/group to resolve --admin-group",
        )
    })?;
    for line in text.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else { continue };
        let _passwd = parts.next();
        let Some(gid_str) = parts.next() else {
            continue;
        };
        if name == group_name {
            return gid_str
                .trim()
                .parse::<u32>()
                .map_err(|_| FwError::invalid("admin_group", "invalid numeric GID in /etc/group"));
        }
    }
    Err(FwError::new(
        fw_core::error::ErrorCode::NotFound,
        format!("group `{group_name}` not found in /etc/group"),
    ))
}
