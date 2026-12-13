//! `fwguard` entry point: argument parsing, dispatch and exit-code mapping.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fw_cli::commands;
use fw_core::error::FwError;
use fw_platform::probe::RealProbeSource;
use fw_platform::runner::RealCommandRunner;

#[derive(Debug, Parser)]
#[command(
    name = "fwguard",
    version,
    about = "Safe Linux server firewall and SSH defense CLI",
    long_about = "FWGuard inspects the host, validates and compiles deterministic nftables \
                  batches, previews curated protection profiles, and administers fwguardd \
                  under independent rollback protection."
)]
struct Cli {
    /// Emit machine-readable JSON instead of human text.
    #[arg(long, global = true)]
    json: bool,

    /// Path to the local fwguardd Unix socket for daemon commands.
    #[arg(long, global = true, default_value = fw_daemon::DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show a read-only host and policy summary.
    Status,
    /// Report compatibility findings and their reasons.
    Doctor,
    /// Preview the initial setup without changing anything.
    Setup {
        /// Preview the read-only observe profile.
        #[arg(long)]
        observe: bool,
    },
    /// Policy validation, compilation, explanation, diff and guarded apply/confirm/rollback.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Inspect, preview and apply built-in curated server protection profiles.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Manage IP allow/block/ignore entries and temporary bans via fwguardd.
    Ip {
        #[command(subcommand)]
        command: IpCommand,
    },
    /// Inspect SSH brute-force detector status and redacted security events.
    Detectors {
        #[command(subcommand)]
        command: DetectorCommand,
    },
    /// Query the append-only audit log from fwguardd (requires root).
    Audit {
        /// Maximum entries to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Install FWGuard binaries, hardened directories, and systemd units (observe mode).
    Install {
        /// Directory containing compiled binaries (`fwguard`, `fwguardd`, `fwguard-recovery`, `fwguard-web`).
        #[arg(long)]
        from_dir: Option<PathBuf>,
        /// Optional SHA256SUMS manifest verified before staging binaries.
        #[arg(long)]
        checksums: Option<PathBuf>,
        /// Optional staging root prefix (e.g. for container images or dry-run tests).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Preview installation actions without modifying files or starting services.
        #[arg(long)]
        plan: bool,
        /// Install files without enabling or starting systemd services.
        #[arg(long)]
        no_start: bool,
        /// Explicitly enable automatic background updates (default on fresh install).
        #[arg(long, conflicts_with = "no_auto_update")]
        auto_update: bool,
        /// Disable automatic background updates during installation.
        #[arg(long, conflicts_with = "auto_update")]
        no_auto_update: bool,
        /// Restrict the Web Console strictly to 127.0.0.1:8448 (SSH tunnel only).
        #[arg(long, conflicts_with = "no_web")]
        web_loopback: bool,
        /// Do not provision or enable fwguard-web during installation.
        #[arg(long, conflicts_with = "web_loopback")]
        no_web: bool,
    },
    /// Safely uninstall FWGuard (refuses removal during pending recovery transactions).
    Uninstall {
        /// Preview removal plan without modifying files, services, or netfilter.
        #[arg(long)]
        plan: bool,
        /// Keep active firewall rules intact while stopping FWGuard services.
        #[arg(long, conflicts_with = "remove_managed_rules")]
        keep_policy: bool,
        /// Remove ONLY `table inet fwguard_filter` cleanly (never flushes foreign tables).
        #[arg(long, conflicts_with = "keep_policy")]
        remove_managed_rules: bool,
        /// Also delete /var/lib/fwguard, /var/lib/fwguard-web, /etc/fwguard, and service accounts.
        #[arg(long)]
        purge_data: bool,
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Check, apply, and enable/disable automatic updates from GitHub Releases.
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Inspect or initialize the FWGuard HTTPS Web Console URL and credentials.
    Web {
        #[command(subcommand)]
        command: WebCommand,
    },
}

#[derive(Debug, Subcommand)]
enum WebCommand {
    /// Print the host-specific clickable Web Console URL and SSH tunnel command.
    Url {
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Provision secret 8-char login path, TLS certificate, and initial admin if absent.
    Setup {
        /// Skip auto-generating self-signed TLS files (for loopback-only configs).
        #[arg(long)]
        skip_tls: bool,
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateCommand {
    /// Show running version, ON/OFF auto-update toggle state, and timer status.
    Status {
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Enable automatic background updates and start fwguard-updater.timer.
    Enable {
        /// Optional GitHub repository slug (`owner/repo`).
        #[arg(long)]
        repo: Option<String>,
        /// Periodic check interval in hours (1..=168).
        #[arg(long)]
        interval_hours: Option<u32>,
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Disable automatic background updates and stop fwguard-updater.timer.
    Disable {
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Query GitHub Releases for a newer verified release.
    Check {
        /// Include pre-release builds when selecting latest release.
        #[arg(long)]
        prerelease: bool,
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Download, SHA-256 verify, and apply a release update (rolls back if daemon fails).
    Apply {
        /// Exit cleanly without network requests when auto-update is turned OFF.
        #[arg(long)]
        auto: bool,
        /// Specific target release tag (e.g. v0.2.0) instead of latest.
        #[arg(long)]
        version: Option<String>,
        /// Include pre-release builds when selecting latest release.
        #[arg(long)]
        prerelease: bool,
        /// Reinstall even when the target release matches the running version.
        #[arg(long)]
        force: bool,
        /// Preview update eligibility and target version without modifying host binaries.
        #[arg(long)]
        plan: bool,
        /// Optional staging root prefix matching `--root` passed to install.
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// List available protection profiles.
    List,
    /// Preview a profile tailored to this host's discovered SSH ports and peers.
    Preview {
        /// Profile ID: observe, ssh-shield, web-server, web-tls-only or mail-server.
        name: String,
        /// Restrict SSH exclusively to currently detected active management peers.
        #[arg(long)]
        restrict_ssh_to_peers: bool,
    },
    /// Apply a profile via fwguardd with mandatory independent rollback timer.
    Apply {
        /// Profile ID: observe, ssh-shield, web-server, web-tls-only or mail-server.
        name: String,
        /// Restrict SSH exclusively to currently detected active management peers.
        #[arg(long)]
        restrict_ssh_to_peers: bool,
        /// Confirmation window in seconds (60..=300, default 90).
        #[arg(long, default_value_t = 90)]
        window: u64,
        /// Optimistic expected current policy revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum IpCommand {
    /// List configured IP entries and active temporary bans.
    List,
    /// Add an allowed IP or CIDR.
    Allow {
        address: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Block an IP or CIDR (permanently or with --ttl seconds).
    Block {
        address: String,
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Exempt an IP or CIDR from automatic SSH detection (not a packet-filter accept).
    Ignore {
        address: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Remove an IP/CIDR entry and revoke any active detector bans for it.
    Unblock {
        address: String,
        #[arg(long)]
        expected_revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum DetectorCommand {
    /// Show SSH detector profile, metrics and active ban count.
    Status,
    /// Show recent redacted security events.
    Events {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse, validate and canonicalize a policy file.
    Validate {
        /// Path to the policy TOML file.
        file: PathBuf,
    },
    /// Compile a policy file into an nftables batch.
    Compile {
        /// Path to the policy TOML file.
        file: PathBuf,
        /// Write the batch to this path instead of standard output.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Generate a replacement plan for an existing managed table.
        #[arg(long)]
        table_present: bool,
        /// Run `nft -c -f` against the written batch. Requires root and --output.
        #[arg(long)]
        check: bool,
    },
    /// Explain the managed decision for one flow.
    Explain {
        /// Path to the policy TOML file.
        file: PathBuf,
        /// Source address.
        #[arg(long)]
        src: String,
        /// Destination address.
        #[arg(long)]
        dst: String,
        /// Destination port.
        #[arg(long)]
        port: Option<u16>,
        /// Protocol: tcp, udp, icmp, icmpv6 or any.
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// Direction: in, out or forward.
        #[arg(long, default_value = "in")]
        direction: String,
        /// Interface name, when known.
        #[arg(long)]
        iface: Option<String>,
    },
    /// Show the semantic difference between two policy files.
    Diff {
        /// Base policy file.
        base: PathBuf,
        /// Candidate policy file.
        next: PathBuf,
    },
    /// Apply a policy file via fwguardd under mandatory independent rollback.
    Apply {
        /// Path to the policy TOML file.
        file: PathBuf,
        /// Confirmation window in seconds (60..=300, default 90).
        #[arg(long, default_value_t = 90)]
        window: u64,
        /// Optimistic expected current policy revision.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Confirm an active pending transaction and promote it to accepted head.
    Confirm {
        /// Transaction UUID returned by apply.
        transaction_id: String,
        /// Candidate SHA-256 returned by apply.
        #[arg(long)]
        hash: String,
    },
    /// Immediately roll back an active pending transaction.
    Rollback,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(output) => {
            print!("{}", output.text);
            if !output.notes.is_empty() {
                eprint!("{}", output.notes);
            }
            ExitCode::from(output.exit_code)
        }
        Err(error) => {
            report_error(&error, cli.json);
            ExitCode::from(error.exit_code())
        }
    }
}

fn run(cli: &Cli) -> Result<commands::CommandOutput, FwError> {
    let runner = RealCommandRunner;
    let probe = RealProbeSource;
    let transport = commands::UnixIpcTransport::new(&cli.socket);
    let now = chrono::Utc::now();

    match &cli.command {
        Command::Status => commands::status_with_daemon(&transport, &runner, &probe, cli.json, now),
        Command::Doctor => commands::doctor(&runner, &probe, cli.json, now),
        Command::Setup { observe } => {
            if !observe {
                return Err(FwError::new(
                    fw_core::error::ErrorCode::FeatureNotAvailable,
                    "only the read-only observe preview is available in this build; pass --observe",
                ));
            }
            commands::setup_preview(&runner, &probe, cli.json, now)
        }
        Command::Policy { command } => match command {
            PolicyCommand::Validate { file } => commands::policy_validate(file, cli.json),
            PolicyCommand::Compile {
                file,
                output,
                table_present,
                check,
            } => commands::policy_compile(
                &runner,
                file,
                output.as_deref(),
                *table_present,
                *check,
                cli.json,
            ),
            PolicyCommand::Explain {
                file,
                src,
                dst,
                port,
                proto,
                direction,
                iface,
            } => commands::policy_explain(
                file,
                src,
                dst,
                *port,
                proto,
                direction,
                iface.as_deref(),
                cli.json,
            ),
            PolicyCommand::Diff { base, next } => commands::policy_diff(base, next, cli.json),
            PolicyCommand::Apply {
                file,
                window,
                expected_revision,
            } => commands::policy_apply(&transport, file, *window, *expected_revision, cli.json),
            PolicyCommand::Confirm {
                transaction_id,
                hash,
            } => commands::policy_confirm(&transport, transaction_id, hash, cli.json),
            PolicyCommand::Rollback => commands::policy_rollback(&transport, cli.json),
        },
        Command::Profile { command } => match command {
            ProfileCommand::List => commands::profile_list(cli.json),
            ProfileCommand::Preview {
                name,
                restrict_ssh_to_peers,
            } => commands::profile_preview(
                &runner,
                &probe,
                name,
                *restrict_ssh_to_peers,
                cli.json,
                now,
            ),
            ProfileCommand::Apply {
                name,
                restrict_ssh_to_peers,
                window,
                expected_revision,
            } => commands::profile_apply(
                &transport,
                name,
                *restrict_ssh_to_peers,
                *window,
                *expected_revision,
                cli.json,
            ),
        },
        Command::Ip { command } => match command {
            IpCommand::List => commands::ip_list(&transport, cli.json),
            IpCommand::Allow {
                address,
                reason,
                expected_revision,
            } => commands::ip_mutate(
                &transport,
                "add",
                address,
                Some("allow"),
                None,
                reason.as_deref(),
                *expected_revision,
                cli.json,
            ),
            IpCommand::Block {
                address,
                ttl,
                reason,
                expected_revision,
            } => commands::ip_mutate(
                &transport,
                "add",
                address,
                Some("block"),
                *ttl,
                reason.as_deref(),
                *expected_revision,
                cli.json,
            ),
            IpCommand::Ignore {
                address,
                reason,
                expected_revision,
            } => commands::ip_mutate(
                &transport,
                "add",
                address,
                Some("ignore"),
                None,
                reason.as_deref(),
                *expected_revision,
                cli.json,
            ),
            IpCommand::Unblock {
                address,
                expected_revision,
            } => commands::ip_mutate(
                &transport,
                "unblock",
                address,
                None,
                None,
                None,
                *expected_revision,
                cli.json,
            ),
        },
        Command::Detectors { command } => match command {
            DetectorCommand::Status => commands::detectors_status(&transport, cli.json),
            DetectorCommand::Events { limit } => {
                commands::detectors_events(&transport, *limit, cli.json)
            }
        },
        Command::Audit { limit } => commands::audit_query(&transport, *limit, cli.json),
        Command::Install {
            from_dir,
            checksums,
            root,
            plan,
            no_start,
            auto_update,
            no_auto_update,
            web_loopback,
            no_web,
        } => {
            let auto_opt = if *auto_update {
                Some(true)
            } else if *no_auto_update {
                Some(false)
            } else {
                None
            };
            commands::install_host(
                &runner,
                &probe,
                from_dir.as_deref(),
                checksums.as_deref(),
                root.as_deref(),
                *plan,
                *no_start,
                auto_opt,
                !*no_web,
                *web_loopback,
                cli.json,
                now,
            )
        }
        Command::Uninstall {
            plan,
            keep_policy,
            remove_managed_rules,
            purge_data,
            root,
        } => commands::uninstall_host(
            &runner,
            &probe,
            root.as_deref(),
            *plan,
            *keep_policy,
            *remove_managed_rules,
            *purge_data,
            cli.json,
            now,
        ),
        Command::Update { command } => match command {
            UpdateCommand::Status { root } => {
                commands::update_status(&transport, &runner, root.as_deref(), cli.json)
            }
            UpdateCommand::Enable {
                repo,
                interval_hours,
                root,
            } => commands::update_set_enabled(
                &transport,
                &runner,
                &probe,
                root.as_deref(),
                true,
                repo.as_deref(),
                *interval_hours,
                cli.json,
                now,
            ),
            UpdateCommand::Disable { root } => commands::update_set_enabled(
                &transport,
                &runner,
                &probe,
                root.as_deref(),
                false,
                None,
                None,
                cli.json,
                now,
            ),
            UpdateCommand::Check { prerelease, root } => {
                commands::update_check(&runner, &probe, root.as_deref(), *prerelease, cli.json, now)
            }
            UpdateCommand::Apply {
                auto,
                version,
                prerelease,
                force,
                plan,
                root,
            } => commands::update_apply(
                &runner,
                &probe,
                root.as_deref(),
                *auto,
                version.as_deref(),
                *prerelease,
                *force,
                *plan,
                cli.json,
                now,
            ),
        },
        Command::Web { command } => match command {
            WebCommand::Url { root } => {
                commands::web_url(&runner, &probe, root.as_deref(), cli.json, now)
            }
            WebCommand::Setup { skip_tls, root } => {
                commands::web_setup(&runner, &probe, root.as_deref(), *skip_tls, cli.json, now)
            }
        },
    }
}

fn report_error(error: &FwError, json: bool) {
    if json {
        let payload = serde_json::json!({
            "schema_version": 1,
            "ok": false,
            "data": serde_json::Value::Null,
            "error": {
                "code": error.code().as_str(),
                "message": error.message(),
                "details": error.details(),
            },
            "request_id": uuid::Uuid::new_v4().to_string(),
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
        );
        return;
    }
    eprintln!("fwguard: {}: {}", error.code().as_str(), error.message());
    for (key, value) in error.details() {
        eprintln!("  {key}: {value}");
    }
}
