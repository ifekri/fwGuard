//! Command implementations for the `fwguard` CLI.
//!
//! Discovery, validation, compilation, explanation, diff and preview commands run
//! locally without touching kernel firewall state. Policy mutation, profile apply,
//! IP access lists, detector inspection and audit queries communicate over local
//! authenticated Unix-socket IPC with privileged `fwguardd`.

use std::path::Path;

use chrono::{DateTime, Utc};
use fw_core::addr::{parse_ip, AddressFamily};
use fw_core::domain::{Direction, Protocol};
use fw_core::error::{ErrorCode, FwError};
use fw_installer::{
    apply_update, check_for_update, execute_install, execute_uninstall, get_update_status,
    inspect_web_access_report, run_web_setup_and_report, set_auto_update, GitHubReleaseClient,
    InstallContext, InstallOptions, InstallPaths, ReleaseClient, UninstallOptions,
    UninstallPolicyAction, UpdateApplyOptions, UpdateStatusReport, WebAccessReport,
};
use fw_ipc::envelope::{RequestEnvelope, ResponseEnvelope};
use fw_ipc::method::Method;
use fw_nft::compile::{compile_checked, CompileInput, CompiledPolicy, TableState};
use fw_nft::validate::validate_check_only;
use fw_platform::discovery::{discover, DiscoveryContext, HostReport};
use fw_platform::probe::ProbeSource;
use fw_platform::runner::CommandRunner;
use fw_policy::canonical::direction_rank;
use fw_policy::decide::PacketQuery;
use fw_policy::model::PolicyDocument;
use fw_policy::presets::{build_preset, PresetContext, PresetId};
use serde_json::json;

/// Maximum policy file size accepted from disk.
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

/// Result of one command: text for standard output plus the process exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Text to print on standard output.
    pub text: String,
    /// Operator notes to print on standard error.
    pub notes: String,
    /// Process exit code.
    pub exit_code: u8,
}

impl CommandOutput {
    fn ok(text: String) -> Self {
        Self {
            text,
            notes: String::new(),
            exit_code: 0,
        }
    }

    fn with_notes(mut self, notes: String) -> Self {
        self.notes = notes;
        self
    }
}

/// Read and validate a policy file from disk.
pub fn load_policy(path: &Path) -> Result<PolicyDocument, FwError> {
    let metadata = std::fs::metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => {
            FwError::new(ErrorCode::NotFound, "policy file is unavailable")
                .with_detail("path", path.display().to_string())
        }
        std::io::ErrorKind::PermissionDenied => {
            FwError::new(ErrorCode::Forbidden, "policy file could not be read")
                .with_detail("path", path.display().to_string())
        }
        _ => FwError::new(
            ErrorCode::StorageUnavailable,
            "policy file could not be inspected",
        )
        .with_detail("path", path.display().to_string()),
    })?;
    if metadata.len() > MAX_POLICY_FILE_BYTES {
        return Err(FwError::new(
            ErrorCode::MessageTooLarge,
            "policy file exceeds the one megabyte limit",
        ));
    }
    let bytes = std::fs::read(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::PermissionDenied => {
            FwError::new(ErrorCode::Forbidden, "policy file could not be read")
                .with_detail("path", path.display().to_string())
        }
        _ => FwError::new(
            ErrorCode::StorageUnavailable,
            "policy file could not be read",
        )
        .with_detail("path", path.display().to_string()),
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        FwError::new(ErrorCode::InvalidArgument, "policy file is not valid UTF-8")
            .with_detail("path", path.display().to_string())
    })?;
    PolicyDocument::from_toml(&text)
}

/// `fwguard status`: query live `fwguardd` state when available, falling back to
/// a local read-only host probe when the daemon socket is unavailable.
pub fn status_with_daemon(
    transport: &dyn IpcTransport,
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    match call_daemon(transport, Method::SystemStatus, None, json!({})) {
        Ok(data) => {
            if json_out {
                return Ok(CommandOutput::ok(render_json(&data)?));
            }
            let mode = data["mode"].as_str().unwrap_or("observe");
            let rev = data["revision"].as_u64().unwrap_or(0);
            let rules = data["rules_count"].as_u64().unwrap_or(0);
            let ip_entries = data["ip_entries_count"].as_u64().unwrap_or(0);
            let active_bans = data["active_bans_count"].as_u64().unwrap_or(0);
            let detector_profile = data["detector_profile"].as_str().unwrap_or("balanced");
            let recovery_state = data["recovery"]["state"].as_str().unwrap_or("idle");
            let os_name = data["host"]["os"]["pretty_name"]
                .as_str()
                .unwrap_or("unknown");
            let kernel = data["host"]["kernel"].as_str().unwrap_or("unknown");
            let cap_state = data["host"]["capability"]["state"]
                .as_str()
                .unwrap_or("unknown");

            let mut text = String::new();
            text.push_str(&format!(
                "FWGuard {} — connected to fwguardd\n",
                env!("CARGO_PKG_VERSION")
            ));
            text.push_str(&format!("mode: {mode}\n"));
            text.push_str(&format!("revision: {rev}\n"));
            text.push_str(&format!(
                "rules: {rules} (ip_entries: {ip_entries}, active_bans: {active_bans})\n"
            ));
            text.push_str(&format!("ssh detector: {detector_profile}\n"));
            text.push_str(&format!("recovery: {recovery_state}\n"));
            text.push_str(&format!(
                "host: {os_name} (kernel {kernel}, capability {cap_state})\n"
            ));
            append_status_web_line(&mut text, runner, probe, now);
            Ok(CommandOutput::ok(text))
        }
        Err(err)
            if matches!(
                err.code(),
                ErrorCode::StorageUnavailable | ErrorCode::UnsupportedCapability
            ) =>
        {
            status(runner, probe, json_out, now)
        }
        Err(err) => Err(err),
    }
}

/// `fwguard status` (offline fallback): read-only host and capability probe.
pub fn status(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    json: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let report = discover_host(runner, probe, now)?;
    let host_supported =
        report.capability.state == fw_platform::capability::SupportState::Supported;
    if json {
        let payload = json!({
            "schema_version": 1,
            "mode": "observe",
            "daemon_connected": false,
            "host_supported": host_supported,
            "host": report,
        });
        return Ok(CommandOutput::ok(render_json(&payload)?));
    }

    let mut text = String::new();
    text.push_str(&format!(
        "FWGuard {} — local host probe (fwguardd not connected)\n",
        env!("CARGO_PKG_VERSION")
    ));
    text.push_str("mode: observe (connect to fwguardd or run `fwguard doctor` for details)\n");
    text.push_str(&format!(
        "host: {} {}\n",
        report.os.pretty_name, report.os.version_id
    ));
    text.push_str(&format!("kernel: {}\n", report.kernel));
    text.push_str(&format!("architecture: {}\n", report.architecture));
    text.push_str(&format!(
        "nftables: {}\n",
        report
            .nft
            .version
            .as_deref()
            .map(|version| format!("v{version}"))
            .unwrap_or_else(|| "not found".to_owned())
    ));
    text.push_str(&format!(
        "capability: {:?} ({:?})\n",
        report.capability.state, report.capability.tier
    ));
    text.push_str(&format!(
        "firewall owners: {}\n",
        if report.firewall.owners.is_empty() {
            "none detected".to_owned()
        } else {
            report
                .firewall
                .owners
                .iter()
                .map(|owner| owner.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    text.push_str(&format!(
        "interfaces: {}\n",
        if report.interfaces.is_empty() {
            "none detected".to_owned()
        } else {
            report
                .interfaces
                .iter()
                .map(|interface| interface.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    text.push_str(&format!("listeners: {}\n", report.listeners.len()));
    text.push_str(&format!(
        "ssh evidence: {:?} ({} session(s))\n",
        report.ssh.evidence,
        report.ssh.sessions.len()
    ));
    append_status_web_line(&mut text, runner, probe, now);
    Ok(CommandOutput::ok(text))
}

/// `fwguard doctor`: structured compatibility findings.
pub fn doctor(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    json: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let report = discover_host(runner, probe, now)?;
    let exit_code = match report.capability.state {
        fw_platform::capability::SupportState::Supported => 0,
        fw_platform::capability::SupportState::ObserveOnly
        | fw_platform::capability::SupportState::Degraded => 0,
        fw_platform::capability::SupportState::Conflict
        | fw_platform::capability::SupportState::Unsupported => 4,
    };

    if json {
        let payload = json!({
            "schema_version": 1,
            "state": report.capability.state,
            "tier": report.capability.tier,
            "reasons": report.capability.reasons,
            "firewall_owners": report.firewall.owners,
            "boot_loaders": report.firewall.boot_loaders,
        });
        return Ok(CommandOutput {
            text: render_json(&payload)?,
            notes: String::new(),
            exit_code,
        });
    }

    let mut text = String::new();
    text.push_str(&format!(
        "state: {:?}\ntier: {:?}\n\n",
        report.capability.state, report.capability.tier
    ));
    for reason in &report.capability.reasons {
        text.push_str(&format!(
            "[{:?}] {} — {}\n",
            reason.severity,
            reason.code.as_str(),
            reason.message
        ));
        if let Some(remediation) = reason.remediation.as_deref() {
            text.push_str(&format!("    fix: {remediation}\n"));
        }
    }
    Ok(CommandOutput {
        text,
        notes: String::new(),
        exit_code,
    })
}

/// `fwguard setup --observe`: non-destructive preview of the initial setup.
///
/// The preview describes exactly what an installation would plan while changing
/// nothing. It is the Phase 1 form of `T015`: an operator sees the inventory, the
/// selected mode and every uncertainty before any privileged action exists.
pub fn setup_preview(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    json: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let report = discover_host(runner, probe, now)?;
    let owners = report
        .firewall
        .owners
        .iter()
        .map(|owner| owner.id.as_str().to_owned())
        .collect::<Vec<_>>();
    let findings = report
        .capability
        .reasons
        .iter()
        .map(|reason| format!("{}: {}", reason.code.as_str(), reason.message))
        .collect::<Vec<_>>();

    if json {
        let payload = json!({
            "mode": "observe",
            "enforcement_enabled": false,
            "changes_applied": false,
            "would_modify_firewall": false,
            "planned_input_policy": "preserve_existing",
            "detected_owners": owners,
            "capability_state": report.capability.state,
            "capability_tier": report.capability.tier,
            "findings": findings,
            "host": report,
        });
        return Ok(CommandOutput::ok(render_json(&payload)?));
    }

    let mut text = String::new();
    text.push_str("setup preview (read-only)\n");
    text.push_str("  mode: observe\n");
    text.push_str("  enforcement: disabled\n");
    text.push_str("  input policy: preserve_existing (no managed chain installed)\n");
    text.push_str(&format!(
        "  capability: {:?} ({:?})\n",
        report.capability.state, report.capability.tier
    ));
    text.push_str(&format!(
        "  detected owners: {}\n",
        if owners.is_empty() {
            "none".to_owned()
        } else {
            owners.join(", ")
        }
    ));
    if findings.is_empty() {
        text.push_str("  findings: none\n");
    } else {
        text.push_str("  findings:\n");
        for finding in &findings {
            text.push_str(&format!("    - {finding}\n"));
        }
    }
    text.push_str("no changes applied: preview is read-only; use `fwguard profile apply` via fwguardd for guarded enforcement\n");
    Ok(CommandOutput::ok(text))
}

/// `fwguard profile list`: list built-in curated server protection profiles.
pub fn profile_list(json: bool) -> Result<CommandOutput, FwError> {
    let presets = PresetId::ALL
        .iter()
        .map(|id| id.metadata())
        .collect::<Vec<_>>();
    if json {
        return Ok(CommandOutput::ok(render_json(&presets)?));
    }
    let mut text = String::new();
    for preset in presets {
        text.push_str(&format!(
            "{:<14} {} — {}\n",
            preset.id.as_str(),
            preset.name,
            preset.summary
        ));
    }
    Ok(CommandOutput::ok(text))
}

/// `fwguard profile preview <preset>`: preview a curated preset tailored to
/// discovered host SSH listeners and active management peers (read-only).
pub fn profile_preview(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    preset_name: &str,
    restrict_ssh_to_peers: bool,
    json: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let preset_id = PresetId::parse(preset_name)?;
    let report = discover_host(runner, probe, now)?;
    let ssh_ports: Vec<u16> = report.ssh.config.ports.iter().copied().collect();
    let mut protected_peers = Vec::new();
    for session in &report.ssh.sessions {
        if let Ok(ip) = parse_ip(&session.peer_address) {
            protected_peers.push(fw_core::addr::IpNetValue::host(ip));
        }
    }
    let web_console_ports = fw_platform::public_web_console_ports(&report);
    let ctx = PresetContext {
        ssh_ports: ssh_ports.clone(),
        protected_peers: protected_peers.clone(),
        restrict_ssh_to_protected_peers: restrict_ssh_to_peers,
        web_console_ports,
    };
    let document = build_preset(preset_id, &ctx)?;
    let compiled = compile_checked(CompileInput {
        policy: &document,
        table_state: if report.firewall.managed_table_present {
            TableState::Present
        } else {
            TableState::Absent
        },
    })?;
    let meta = preset_id.metadata();
    if json {
        let payload = json!({
            "preset": meta,
            "changes_applied": false,
            "ssh_ports_discovered": ssh_ports,
            "protected_peers": protected_peers.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            "policy_hash": compiled.policy_hash,
            "rule_count": compiled.rule_count,
            "warnings": compiled.warnings,
            "nft_preview": compiled.text,
        });
        return Ok(CommandOutput::ok(render_json(&payload)?));
    }
    let mut text = String::new();
    text.push_str(&format!(
        "profile preview: {} ({}) [read-only]\n",
        meta.name,
        meta.id.as_str()
    ));
    text.push_str(&format!("  summary: {}\n", meta.summary));
    text.push_str(&format!("  default_input: {:?}\n", meta.default_input));
    text.push_str(&format!(
        "  ssh ports: {}\n",
        if ssh_ports.is_empty() {
            "22 (fallback; no live sshd evidence)".to_owned()
        } else {
            ssh_ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    text.push_str(&format!(
        "  protected peers: {}\n",
        if protected_peers.is_empty() {
            "none detected".to_owned()
        } else {
            protected_peers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    text.push_str(&format!("  policy_hash: {}\n\n", compiled.policy_hash));
    text.push_str(&compiled.text);
    Ok(CommandOutput::ok(text).with_notes(render_warnings(&compiled)))
}

/// `fwguard policy validate`: parse, canonicalize and report.
pub fn policy_validate(path: &Path, json: bool) -> Result<CommandOutput, FwError> {
    let document = load_policy(path)?;
    document.validate_phase1()?;
    let hash = document.content_hash()?;
    if json {
        let payload = json!({
            "schema_version": document.schema_version,
            "mode": document.mode,
            "default_input": document.default_input,
            "rules": document.rules.len(),
            "ip_entries": document.ip_entries.len(),
            "content_hash": hash,
        });
        return Ok(CommandOutput::ok(render_json(&payload)?));
    }
    Ok(CommandOutput::ok(format!(
        "valid policy\n  schema: {}\n  mode: {:?}\n  default_input: {:?}\n  rules: {}\n  ip_entries: {}\n  content_hash: {}\n",
        document.schema_version,
        document.mode,
        document.default_input,
        document.rules.len(),
        document.ip_entries.len(),
        hash
    )))
}

/// `fwguard policy compile`: emit the deterministic nft batch file.
pub fn policy_compile(
    runner: &dyn CommandRunner,
    path: &Path,
    output: Option<&Path>,
    table_present: bool,
    check: bool,
    json: bool,
) -> Result<CommandOutput, FwError> {
    let document = load_policy(path)?;
    let compiled = compile_checked(CompileInput {
        policy: &document,
        table_state: if table_present {
            TableState::Present
        } else {
            TableState::Absent
        },
    })?;

    if let Some(output) = output {
        std::fs::write(output, compiled.text.as_bytes()).map_err(|_| {
            FwError::new(
                ErrorCode::StorageUnavailable,
                "could not write the compiled batch",
            )
            .with_detail("path", output.display().to_string())
        })?;
    }

    if check {
        if let Some(output) = output {
            validate_check_only(runner, output)?;
        } else {
            return Err(FwError::new(
                ErrorCode::InvalidArgument,
                "--check requires --output so the batch exists on disk",
            ));
        }
    }

    if json {
        let payload = json!({
            "policy_hash": compiled.policy_hash,
            "table_state": compiled.table_state,
            "rule_count": compiled.rule_count,
            "warnings": compiled.warnings,
            "written_to": output.map(|path| path.display().to_string()),
            "text": compiled.text,
        });
        return Ok(CommandOutput::ok(render_json(&payload)?));
    }

    let notes = render_warnings(&compiled);
    Ok(CommandOutput::ok(compiled.text).with_notes(notes))
}

/// `fwguard policy explain`: evaluate one flow against the managed policy.
#[allow(clippy::too_many_arguments)]
pub fn policy_explain(
    path: &Path,
    src: &str,
    dst: &str,
    port: Option<u16>,
    protocol: &str,
    direction: &str,
    interface: Option<&str>,
    json: bool,
) -> Result<CommandOutput, FwError> {
    let document = load_policy(path)?;
    let src = parse_ip(src)?;
    let dst = parse_ip(dst)?;
    if AddressFamily::of(src) != AddressFamily::of(dst) {
        return Err(FwError::invalid(
            "dst",
            "source and destination must belong to the same address family",
        ));
    }
    let protocol = parse_protocol(protocol)?;
    let direction = parse_direction(direction)?;
    let query = PacketQuery {
        direction,
        family: AddressFamily::of(src),
        interface: interface.map(str::to_owned),
        src,
        dst,
        protocol,
        dst_port: port,
        src_port: None,
    };
    let explanation = document.explain(&query)?;
    if json {
        return Ok(CommandOutput::ok(render_json(&explanation)?));
    }
    let mut text = String::new();
    text.push_str(&format!("decision: {}\n", explanation.verdict_token()));
    text.push_str(&format!(
        "tier: {}\n",
        explanation
            .tier
            .map(|tier| tier.as_str().to_owned())
            .unwrap_or_else(|| "-".to_owned())
    ));
    text.push_str(&format!(
        "matched_rule: {}\n",
        explanation
            .matched_rule
            .map(|id| id.to_string())
            .unwrap_or_else(|| "-".to_owned())
    ));
    if let Some(entry_id) = explanation.matched_entry {
        text.push_str(&format!("matched_entry: {entry_id}\n"));
    }
    text.push_str("trace:\n");
    for entry in &explanation.trace {
        text.push_str(&format!(
            "  {} [{}] {} ({})\n",
            entry.rule_id,
            entry.priority.as_str(),
            entry.action.as_str(),
            entry.reason.as_str()
        ));
    }
    if !explanation.source_entries.is_empty() {
        text.push_str("ip_entries:\n");
        for entry in &explanation.source_entries {
            text.push_str(&format!(
                "  {} {:?} {:?}\n",
                entry.entry_id, entry.action, entry.source
            ));
        }
    }
    text.push_str("note: model-based explanation, not a packet-path test\n");
    Ok(CommandOutput::ok(text))
}

/// `fwguard policy diff`: semantic difference between two revisions.
pub fn policy_diff(base: &Path, next: &Path, json: bool) -> Result<CommandOutput, FwError> {
    let base = load_policy(base)?;
    let next = load_policy(next)?;
    let diff = base.diff(&next);
    if json {
        return Ok(CommandOutput::ok(render_json(&diff)?));
    }
    if diff.is_empty() {
        return Ok(CommandOutput::ok("no semantic changes\n".to_owned()));
    }
    let mut text = String::new();
    for id in &diff.added_rules {
        text.push_str(&format!("+ rule {id}\n"));
    }
    for id in &diff.removed_rules {
        text.push_str(&format!("- rule {id}\n"));
    }
    for change in &diff.changed_rules {
        text.push_str(&format!("~ rule {}\n", change.id));
        for field in &change.changes {
            text.push_str(&format!(
                "    {}: {} -> {}\n",
                field.field, field.before, field.after
            ));
        }
    }
    for id in &diff.added_entries {
        text.push_str(&format!("+ entry {id}\n"));
    }
    for id in &diff.removed_entries {
        text.push_str(&format!("- entry {id}\n"));
    }
    for change in &diff.changed_entries {
        text.push_str(&format!("~ entry {}\n", change.id));
        for field in &change.changes {
            text.push_str(&format!(
                "    {}: {} -> {}\n",
                field.field, field.before, field.after
            ));
        }
    }
    if let Some((before, after)) = diff.default_input_changed {
        text.push_str(&format!("~ default_input: {before:?} -> {after:?}\n"));
    }
    if let Some((before, after)) = &diff.mode_changed {
        text.push_str(&format!("~ mode: {before} -> {after}\n"));
    }
    Ok(CommandOutput::ok(text))
}

fn discover_host(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    now: DateTime<Utc>,
) -> Result<HostReport, FwError> {
    let timestamp = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    discover(&DiscoveryContext {
        runner,
        probe,
        generated_at_utc: &timestamp,
    })
}

/// Render a successful response in the stable CLI JSON envelope.
///
/// The envelope is documented in `docs/11-CLI-TUI.md`: every JSON output carries
/// `schema_version`, `ok`, `data`, `error` and `request_id`, so a consumer can
/// parse one shape regardless of the subcommand.
fn render_json<T: serde::Serialize>(data: &T) -> Result<String, FwError> {
    let envelope = json!({
        "schema_version": 1,
        "ok": true,
        "data": data,
        "error": serde_json::Value::Null,
        "request_id": uuid::Uuid::new_v4().to_string(),
    });
    let mut text = serde_json::to_string_pretty(&envelope)
        .map_err(|_| FwError::new(ErrorCode::InternalError, "could not render JSON output"))?;
    text.push('\n');
    Ok(text)
}

fn render_warnings(compiled: &CompiledPolicy) -> String {
    if compiled.warnings.is_empty() {
        return String::new();
    }
    let mut text = String::new();
    for warning in &compiled.warnings {
        text.push_str(&format!(
            "warning: {}: {}\n",
            warning.code.as_str(),
            warning.message
        ));
    }
    text
}

fn parse_protocol(value: &str) -> Result<Protocol, FwError> {
    match value.to_ascii_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "icmpv6" => Ok(Protocol::Icmpv6),
        "any" => Ok(Protocol::Any),
        _ => Err(FwError::invalid(
            "proto",
            "expected tcp, udp, icmp, icmpv6 or any",
        )),
    }
}

fn parse_direction(value: &str) -> Result<Direction, FwError> {
    match value.to_ascii_lowercase().as_str() {
        "in" | "input" => Ok(Direction::Input),
        "out" | "output" => Ok(Direction::Output),
        "forward" => Ok(Direction::Forward),
        _ => Err(FwError::invalid("direction", "expected in, out or forward")),
    }
}

/// Injectable local IPC transport for daemon-backed CLI commands.
pub trait IpcTransport {
    /// Send one framed request envelope to `fwguardd` and return its response.
    fn send(&self, request: &RequestEnvelope) -> Result<ResponseEnvelope, FwError>;
}

/// Real local Unix-socket IPC transport connecting to `fwguardd`.
pub struct UnixIpcTransport {
    socket_path: std::path::PathBuf,
}

impl UnixIpcTransport {
    /// Target the given Unix socket path.
    pub fn new(socket_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

impl IpcTransport for UnixIpcTransport {
    fn send(&self, request: &RequestEnvelope) -> Result<ResponseEnvelope, FwError> {
        fw_daemon::server::send_unix_request(&self.socket_path, request)
    }
}

fn call_daemon(
    transport: &dyn IpcTransport,
    method: Method,
    expected_revision: Option<u64>,
    params: serde_json::Value,
) -> Result<serde_json::Value, FwError> {
    let mut req = RequestEnvelope::new(method, params);
    req.expected_revision = expected_revision;
    let resp = transport.send(&req)?;
    if resp.ok {
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    } else if let Some(err) = resp.error {
        Err(err.to_error())
    } else {
        Err(FwError::new(
            ErrorCode::InternalError,
            "daemon returned a malformed error response",
        ))
    }
}

/// `fwguard policy apply`: submit a validated policy file to `fwguardd` under independent rollback.
pub fn policy_apply(
    transport: &dyn IpcTransport,
    path: &Path,
    confirm_window_secs: u64,
    expected_revision: Option<u64>,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    // Validate locally first before sending over IPC (fail closed).
    let document = load_policy(path)?;
    document.validate_phase1()?;
    let data = call_daemon(
        transport,
        Method::PolicyApply,
        expected_revision,
        json!({
            "policy": document,
            "confirm_window_secs": confirm_window_secs,
        }),
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "applied pending confirmation\n  revision: {}\n  transaction_id: {}\n  candidate_sha256: {}\n  deadline_utc: {}\nnext: fwguard policy confirm {} --hash {}\n",
        data["revision"],
        data["transaction_id"].as_str().unwrap_or("-"),
        data["candidate_sha256"].as_str().unwrap_or("-"),
        data["deadline_utc"].as_str().unwrap_or("-"),
        data["transaction_id"].as_str().unwrap_or("<tx-id>"),
        data["candidate_sha256"].as_str().unwrap_or("<sha256>"),
    )))
}

/// `fwguard policy confirm`: confirm an active pending transaction and disarm rollback timer.
pub fn policy_confirm(
    transport: &dyn IpcTransport,
    transaction_id: &str,
    candidate_sha256: &str,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let data = call_daemon(
        transport,
        Method::PolicyConfirm,
        None,
        json!({
            "transaction_id": transaction_id,
            "candidate_sha256": candidate_sha256,
        }),
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "confirmed\n  revision: {}\n  transaction_id: {}\n  confirmed_at_utc: {}\n",
        data["revision"],
        data["transaction_id"].as_str().unwrap_or("-"),
        data["confirmed_at_utc"].as_str().unwrap_or("-"),
    )))
}

/// `fwguard policy rollback`: immediately roll back an active pending transaction.
pub fn policy_rollback(
    transport: &dyn IpcTransport,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let data = call_daemon(transport, Method::PolicyRollback, None, json!({}))?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "rolled back\n  revision: {}\n",
        data["revision"]
    )))
}

/// `fwguard profile apply`: materialize and apply a curated preset under 90s rollback.
pub fn profile_apply(
    transport: &dyn IpcTransport,
    preset_name: &str,
    restrict_ssh_to_peers: bool,
    confirm_window_secs: u64,
    expected_revision: Option<u64>,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let preset_id = PresetId::parse(preset_name)?;
    let data = call_daemon(
        transport,
        Method::ProfileApply,
        expected_revision,
        json!({
            "preset": preset_id.as_str(),
            "restrict_ssh_to_peers": restrict_ssh_to_peers,
            "confirm_window_secs": confirm_window_secs,
        }),
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "profile '{}' applied pending confirmation\n  revision: {}\n  transaction_id: {}\n  candidate_sha256: {}\n  deadline_utc: {}\nnext: fwguard policy confirm {} --hash {}\n",
        preset_id.as_str(),
        data["revision"],
        data["transaction_id"].as_str().unwrap_or("-"),
        data["candidate_sha256"].as_str().unwrap_or("-"),
        data["deadline_utc"].as_str().unwrap_or("-"),
        data["transaction_id"].as_str().unwrap_or("<tx-id>"),
        data["candidate_sha256"].as_str().unwrap_or("<sha256>"),
    )))
}

/// `fwguard ip list`: list policy IP entries and active temporary bans from `fwguardd`.
pub fn ip_list(transport: &dyn IpcTransport, json_out: bool) -> Result<CommandOutput, FwError> {
    let data = call_daemon(transport, Method::IpList, None, json!({}))?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    let entries = data["ip_entries"].as_array().map(Vec::len).unwrap_or(0);
    let bans = data["active_bans"].as_array().map(Vec::len).unwrap_or(0);
    Ok(CommandOutput::ok(format!(
        "revision: {}\nip_entries: {}\nactive_bans: {}\n",
        data["revision"], entries, bans
    )))
}

/// `fwguard ip allow|block|ignore|unblock`: mutate IP access entries via `fwguardd`.
#[allow(clippy::too_many_arguments)]
pub fn ip_mutate(
    transport: &dyn IpcTransport,
    op: &str,
    address: &str,
    action: Option<&str>,
    ttl_seconds: Option<u64>,
    reason: Option<&str>,
    expected_revision: Option<u64>,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    // Validate address locally before IPC call.
    let _ = fw_core::addr::parse_cidr(address)?;
    let data = call_daemon(
        transport,
        Method::IpMutate,
        expected_revision,
        json!({
            "op": op,
            "address": address,
            "action": action,
            "ttl_seconds": ttl_seconds,
            "reason": reason,
        }),
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "ip mutation: {}\n  revision: {}\n",
        data["status"].as_str().unwrap_or("ok"),
        data["revision"]
    )))
}

/// `fwguard detectors status`: inspect SSH Shield detector config, metrics and active bans.
pub fn detectors_status(
    transport: &dyn IpcTransport,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let data = call_daemon(transport, Method::DetectorsStatus, None, json!({}))?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    Ok(CommandOutput::ok(format!(
        "ssh detector\n  profile: {}\n  lines_scanned: {}\n  proposals_emitted: {}\n  active_bans: {}\n",
        data["config"]["profile"].as_str().unwrap_or("balanced"),
        data["metrics"]["lines_scanned"],
        data["metrics"]["proposals_emitted"],
        data["active_bans"].as_array().map(Vec::len).unwrap_or(0),
    )))
}

/// `fwguard detectors events`: inspect recent redacted security events.
pub fn detectors_events(
    transport: &dyn IpcTransport,
    limit: usize,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let data = call_daemon(
        transport,
        Method::EventsQuery,
        None,
        json!({"limit": limit}),
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    let count = data["events"].as_array().map(Vec::len).unwrap_or(0);
    Ok(CommandOutput::ok(format!("security_events: {count}\n")))
}

/// `fwguard audit`: query the append-only audit log from `fwguardd` (requires RecoveryAdmin).
pub fn audit_query(
    transport: &dyn IpcTransport,
    limit: usize,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let data = call_daemon(transport, Method::AuditQuery, None, json!({"limit": limit}))?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&data)?));
    }
    let count = data["audit"].as_array().map(Vec::len).unwrap_or(0);
    Ok(CommandOutput::ok(format!("audit_records: {count}\n")))
}

/// `fwguard install`: stage FWGuard binaries, hardened dirs, and systemd units in observe mode.
#[allow(clippy::too_many_arguments)]
pub fn install_host(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    from_dir: Option<&Path>,
    checksums: Option<&Path>,
    root: Option<&Path>,
    plan: bool,
    no_start: bool,
    auto_update: Option<bool>,
    enable_web_console: bool,
    web_loopback_only: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let resolved_from = match from_dir {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or_else(|| {
                FwError::invalid(
                    "from_dir",
                    "could not determine current executable directory; pass --from-dir <DIR>",
                )
            })?,
    };
    let auto_checksums = if checksums.is_none() {
        let candidate = resolved_from.join("SHA256SUMS");
        candidate.is_file().then_some(candidate)
    } else {
        None
    };
    let paths = match root {
        Some(r) => InstallPaths::under_root(r),
        None => InstallPaths::system_default(),
    };
    let is_staging = !paths.is_system_default();
    let ctx = InstallContext {
        runner,
        probe,
        now_utc: now,
        is_linux: cfg!(target_os = "linux"),
        is_root: current_euid_is_root(),
    };
    let opts = InstallOptions {
        from_dir: resolved_from,
        checksums_file: checksums.map(Path::to_path_buf).or(auto_checksums),
        paths,
        plan,
        manage_system_accounts: !is_staging,
        start_services: !no_start && !is_staging,
        auto_update,
        enable_web_console,
        web_loopback_only,
    };
    let report = execute_install(&ctx, &opts)?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }

    let mut text = String::new();
    text.push_str(if report.dry_run {
        "FWGuard installation plan (dry-run — no changes made)\n"
    } else {
        "FWGuard installed successfully (observe mode — no firewall rules changed)\n"
    });
    text.push_str(&format!("  capability: {:?}\n", report.capability_state));
    text.push_str(&format!(
        "  checksums verified: {}\n",
        report.checksums_verified
    ));
    text.push_str(&format!(
        "  services started: {}\n",
        report.services_started
    ));
    text.push_str(&format!(
        "  web console enabled: {}\n",
        report.web_service_enabled
    ));
    text.push_str(&format!(
        "  auto-update enabled: {}\n",
        report.auto_update_enabled
    ));
    if !report.services_restarted.is_empty() {
        text.push_str(&format!(
            "  services restarted: {}\n",
            report.services_restarted.join(", ")
        ));
    }
    text.push_str("  binaries:\n");
    for art in &report.artifacts {
        text.push_str(&format!(
            "    - {} -> {} ({} bytes, sha256 {}..)\n",
            art.name,
            art.destination_path,
            art.size_bytes,
            &art.sha256[..12]
        ));
    }
    if !report.warnings.is_empty() {
        text.push_str("  notes:\n");
        for w in &report.warnings {
            text.push_str(&format!("    - {w}\n"));
        }
    }
    if report.web_console.enabled {
        text.push('\n');
        append_web_console_block(&mut text, &report.web_console);
    }
    text.push_str("  next steps:\n");
    for step in &report.next_steps {
        text.push_str(&format!("    {step}\n"));
    }
    Ok(CommandOutput::ok(text))
}

/// `fwguard web url`: show the host-specific clickable Web Console URL and SSH tunnel command.
pub fn web_url(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let paths = match root {
        Some(r) => InstallPaths::under_root(r),
        None => InstallPaths::system_default(),
    };
    let report = inspect_web_access_report(runner, probe, &paths, now)?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }
    let mut text = String::new();
    append_web_console_block(&mut text, &report);
    Ok(CommandOutput::ok(text))
}

/// `fwguard web setup`: ensure secret slug, initial CSPRNG admin, and TLS cert exist cleanly.
pub fn web_setup(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    skip_tls: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let paths = match root {
        Some(r) => InstallPaths::under_root(r),
        None => InstallPaths::system_default(),
    };
    let report = run_web_setup_and_report(runner, probe, &paths, skip_tls, now)?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }
    let mut text = String::new();
    append_web_console_block(&mut text, &report);
    Ok(CommandOutput::ok(text))
}

fn append_status_web_line(
    text: &mut String,
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    now: DateTime<Utc>,
) {
    let paths = InstallPaths::system_default();
    if let Ok(web) = inspect_web_access_report(runner, probe, &paths, now) {
        if let Some(url) = web.primary_url {
            if web.login_slug.is_some() {
                text.push_str(&format!("web console: {url}\n"));
            } else if web.enabled {
                text.push_str(&format!(
                    "web console: active ({}://{}:{} — run `sudo fwguard web url` for secret login path)\n",
                    web.scheme,
                    web.bind_address.split(':').next().unwrap_or("127.0.0.1"),
                    web.port
                ));
            }
        }
    }
}

fn append_web_console_block(text: &mut String, web: &WebAccessReport) {
    if !web.enabled {
        text.push_str("Web Console: disabled\n");
        return;
    }
    let mode_label = if web.public_bind {
        "HTTPS TLS 1.3"
    } else {
        "Loopback-only (SSH tunnel)"
    };
    text.push_str(&format!(
        "Web Console ({mode_label} on {}):\n",
        web.bind_address
    ));
    if let Some(url) = &web.primary_url {
        text.push_str(&format!("  Login URL:      {url}\n"));
    }
    for alt in &web.alternate_urls {
        text.push_str(&format!("  Alternate URL:  {alt}\n"));
    }
    if let Some(tunnel) = &web.ssh_tunnel_command {
        text.push_str(&format!("  SSH Tunnel:     {tunnel}\n"));
    }
    if let Some(slug) = &web.login_slug {
        text.push_str(&format!(
            "  Login Path:     /{slug}  (8-char secret path)\n"
        ));
    }
    if let (Some(user), Some(pass)) = (&web.initial_username, &web.initial_password) {
        text.push_str(&format!("  Admin User:     {user}\n"));
        text.push_str(&format!(
            "  Initial Pass:   {pass}  (shown once — change in Panel Settings after sign-in)\n"
        ));
    } else if web.login_slug.is_some() {
        text.push_str("  Admin User:     existing enrolled credentials preserved\n");
    }
    if web.public_bind {
        text.push_str(
            "  Note:           Accept the self-signed TLS certificate warning on first visit.\n",
        );
    }
}

/// `fwguard uninstall`: safely stop services and optionally remove `table inet fwguard_filter`.
#[allow(clippy::too_many_arguments)]
pub fn uninstall_host(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    plan: bool,
    keep_policy: bool,
    remove_managed_rules: bool,
    purge_data: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let policy_action = if remove_managed_rules {
        Some(UninstallPolicyAction::RemoveManagedRules)
    } else if keep_policy {
        Some(UninstallPolicyAction::KeepPolicy)
    } else {
        None
    };
    let paths = match root {
        Some(r) => InstallPaths::under_root(r),
        None => InstallPaths::system_default(),
    };
    let is_staging = !paths.is_system_default();
    let ctx = InstallContext {
        runner,
        probe,
        now_utc: now,
        is_linux: cfg!(target_os = "linux"),
        is_root: current_euid_is_root(),
    };
    let opts = UninstallOptions {
        paths,
        plan,
        policy_action,
        purge_data,
        manage_services: !is_staging,
        manage_system_accounts: !is_staging,
    };
    let report = execute_uninstall(&ctx, &opts)?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }

    let mut text = String::new();
    text.push_str(if report.dry_run {
        "FWGuard uninstall plan (dry-run — no changes made)\n"
    } else {
        "FWGuard uninstalled\n"
    });
    text.push_str(&format!(
        "  managed nft table present: {}\n",
        report.managed_table_present
    ));
    text.push_str(&format!(
        "  managed nft table removed: {}\n",
        report.managed_table_removed
    ));
    text.push_str(&format!("  data purged: {}\n", report.data_purged));
    for w in &report.warnings {
        text.push_str(&format!("  warning: {w}\n"));
    }
    Ok(CommandOutput::ok(text))
}

fn resolve_paths(root: Option<&Path>) -> InstallPaths {
    match root {
        Some(r) => InstallPaths::under_root(r),
        None => InstallPaths::system_default(),
    }
}

/// `fwguard update status`: show running version, ON/OFF auto-update toggle, and timer status.
pub fn update_status(
    transport: &dyn IpcTransport,
    runner: &dyn CommandRunner,
    root: Option<&Path>,
    json_out: bool,
) -> Result<CommandOutput, FwError> {
    let report: UpdateStatusReport = if root.is_none() {
        let req = RequestEnvelope::new(Method::UpdateStatus, json!({}));
        match transport.send(&req) {
            Ok(resp) if resp.ok => {
                if let Some(val) = resp.result {
                    serde_json::from_value(val).unwrap_or_else(|_| {
                        get_update_status(runner, &InstallPaths::system_default()).unwrap()
                    })
                } else {
                    get_update_status(runner, &InstallPaths::system_default())?
                }
            }
            _ => get_update_status(runner, &InstallPaths::system_default())?,
        }
    } else {
        get_update_status(runner, &resolve_paths(root))?
    };

    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }
    Ok(CommandOutput::ok(format_update_status(&report)))
}

fn format_update_status(report: &UpdateStatusReport) -> String {
    let toggle = if report.auto_update_enabled {
        "ON (enabled)"
    } else {
        "OFF (disabled)"
    };
    let mut text = String::new();
    text.push_str(&format!("FWGuard Updater ({})\n", report.current_version));
    text.push_str(&format!("  auto-update: {toggle}\n"));
    text.push_str(&format!("  repository: {}\n", report.repository));
    text.push_str(&format!(
        "  check interval: every {}h\n",
        report.check_interval_hours
    ));
    text.push_str(&format!(
        "  systemd timer ({}): {}\n",
        report.timer_unit, report.timer_state
    ));
    if let Some(ts) = &report.last_checked_utc {
        text.push_str(&format!("  last checked: {ts}\n"));
    }
    if let Some(ver) = &report.last_known_version {
        text.push_str(&format!("  latest known version: {ver}\n"));
    }
    if let Some(ts) = &report.last_updated_utc {
        text.push_str(&format!("  last updated: {ts}\n"));
    }
    if let Some(res) = &report.last_result {
        text.push_str(&format!("  last result: {res}\n"));
    }
    text
}

/// `fwguard update enable` / `disable`: toggle automatic updates ON or OFF persistently.
#[allow(clippy::too_many_arguments)]
pub fn update_set_enabled(
    transport: &dyn IpcTransport,
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    enabled: bool,
    repo: Option<&str>,
    interval_hours: Option<u32>,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let paths = resolve_paths(root);
    let is_staging = !paths.is_system_default();

    // When non-root tries to toggle live system settings, try authenticated fwguardd IPC first.
    if !is_staging && !current_euid_is_root() {
        let mut params = json!({ "auto_update_enabled": enabled });
        if let Some(r) = repo {
            params["repository"] = json!(r);
        }
        if let Some(h) = interval_hours {
            params["check_interval_hours"] = json!(h);
        }
        let req = RequestEnvelope::new(Method::UpdateConfigure, params);
        if let Ok(resp) = transport.send(&req) {
            if resp.ok {
                if let Some(val) = resp.result {
                    let report: UpdateStatusReport = serde_json::from_value(val).map_err(|_| {
                        FwError::new(
                            ErrorCode::InternalError,
                            "malformed update status from daemon",
                        )
                    })?;
                    if json_out {
                        return Ok(CommandOutput::ok(render_json(&report)?));
                    }
                    return Ok(CommandOutput::ok(format_update_status(&report)));
                }
            } else if let Some(err) = resp.error {
                return Err(err.to_error());
            }
        }
    }

    let ctx = InstallContext {
        runner,
        probe,
        now_utc: now,
        is_linux: cfg!(target_os = "linux"),
        is_root: current_euid_is_root(),
    };
    let report = set_auto_update(&ctx, &paths, enabled, repo, interval_hours, !is_staging)?;

    // Best-effort sync to live fwguardd SQLite setting/audit log when running on host.
    if !is_staging {
        let mut params = json!({ "auto_update_enabled": enabled });
        if let Some(r) = repo {
            params["repository"] = json!(r);
        }
        if let Some(h) = interval_hours {
            params["check_interval_hours"] = json!(h);
        }
        let _ = transport.send(&RequestEnvelope::new(Method::UpdateConfigure, params));
    }

    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }
    Ok(CommandOutput::ok(format_update_status(&report)))
}

/// `fwguard update check`: query GitHub Releases for a newer signed/checksummed build.
pub fn update_check(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    prerelease: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let paths = resolve_paths(root);
    let client = GitHubReleaseClient::new(&paths)?;
    update_check_with_client(runner, probe, &paths, &client, prerelease, json_out, now)
}

/// Testable implementation of `fwguard update check` accepting any [`ReleaseClient`].
pub fn update_check_with_client(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    paths: &InstallPaths,
    client: &dyn ReleaseClient,
    prerelease: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let ctx = InstallContext {
        runner,
        probe,
        now_utc: now,
        is_linux: cfg!(target_os = "linux"),
        is_root: current_euid_is_root(),
    };
    let persist = !paths.is_system_default() || current_euid_is_root();
    let pre_opt = if prerelease { Some(true) } else { None };
    let report = check_for_update(&ctx, paths, client, pre_opt, persist)?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }
    let mut text = String::new();
    text.push_str(&format!("current version: {}\n", report.current_version));
    text.push_str(&format!(
        "latest version: {} ({})\n",
        report.latest_version, report.latest_tag
    ));
    text.push_str(&format!("update available: {}\n", report.update_available));
    text.push_str(&format!(
        "auto-update: {}\n",
        if report.auto_update_enabled {
            "ON"
        } else {
            "OFF"
        }
    ));
    text.push_str(&format!("release url: {}\n", report.release_url));
    Ok(CommandOutput::ok(text))
}

/// `fwguard update apply`: verify SHA-256 checksums and upgrade FWGuard binaries safely.
#[allow(clippy::too_many_arguments)]
pub fn update_apply(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    root: Option<&Path>,
    auto_triggered: bool,
    version: Option<&str>,
    prerelease: bool,
    force: bool,
    plan: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let paths = resolve_paths(root);
    let client = GitHubReleaseClient::new(&paths)?;
    update_apply_with_client(
        runner,
        probe,
        &paths,
        &client,
        auto_triggered,
        version,
        prerelease,
        force,
        plan,
        json_out,
        now,
    )
}

/// Testable implementation of `fwguard update apply` accepting any [`ReleaseClient`].
#[allow(clippy::too_many_arguments)]
pub fn update_apply_with_client(
    runner: &dyn CommandRunner,
    probe: &dyn ProbeSource,
    paths: &InstallPaths,
    client: &dyn ReleaseClient,
    auto_triggered: bool,
    version: Option<&str>,
    prerelease: bool,
    force: bool,
    plan: bool,
    json_out: bool,
    now: DateTime<Utc>,
) -> Result<CommandOutput, FwError> {
    let is_staging = !paths.is_system_default();
    let ctx = InstallContext {
        runner,
        probe,
        now_utc: now,
        is_linux: cfg!(target_os = "linux"),
        is_root: current_euid_is_root(),
    };
    let report = apply_update(
        &ctx,
        &UpdateApplyOptions {
            paths: paths.clone(),
            auto_triggered,
            target_version: version.map(str::to_owned),
            allow_prerelease: if prerelease { Some(true) } else { None },
            force,
            plan,
            manage_services: !is_staging,
        },
        client,
    )?;
    if json_out {
        return Ok(CommandOutput::ok(render_json(&report)?));
    }

    let mut text = String::new();
    if let Some(reason) = &report.skipped_reason {
        text.push_str(&format!(
            "FWGuard update skipped ({reason}); current version {}\n",
            report.current_version
        ));
        return Ok(CommandOutput::ok(text));
    }
    if report.dry_run {
        text.push_str(&format!(
            "FWGuard update plan (dry-run): {} -> {}\n",
            report.current_version,
            report.target_version.as_deref().unwrap_or("unknown")
        ));
        return Ok(CommandOutput::ok(text));
    }
    text.push_str(&format!(
        "FWGuard updated cleanly: {} -> {}\n",
        report.current_version,
        report.target_version.as_deref().unwrap_or("unknown")
    ));
    if let Some(sha) = &report.archive_sha256 {
        text.push_str(&format!("  archive sha256: {sha}\n"));
    }
    text.push_str(&format!(
        "  auto-update enabled: {}\n",
        report.auto_update_enabled
    ));
    if !report.services_restarted.is_empty() {
        text.push_str(&format!(
            "  services restarted: {}\n",
            report.services_restarted.join(", ")
        ));
    }
    Ok(CommandOutput::ok(text))
}

fn current_euid_is_root() -> bool {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|line| {
                    let rest = line.strip_prefix("Uid:")?;
                    let euid = rest.split_whitespace().nth(1)?;
                    Some(euid == "0")
                })
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Order helper used by tests that assert direction stability.
pub fn direction_sort_key(direction: Direction) -> u8 {
    direction_rank(direction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_platform::probe::FixtureProbeSource;
    use fw_platform::testing::FakeCommandRunner;
    use std::path::PathBuf;

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
    }

    fn now() -> DateTime<Utc> {
        chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 1, 12, 0, 0)
            .single()
            .expect("time")
    }

    #[test]
    fn status_renders_from_a_fixture_host() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let output = status(&runner, &probe, false, now()).expect("status");
        assert_eq!(output.exit_code, 0);
        assert!(output.text.contains("Ubuntu 24.04"));
    }

    #[test]
    fn status_json_is_parseable() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let output = status(&runner, &probe, true, now()).expect("status");
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(value["ok"], true);
        assert_eq!(value["data"]["mode"], "observe");
        assert_eq!(value["data"]["daemon_connected"], false);
        assert_eq!(value["data"]["host_supported"], false);

        runner.on(
            "/usr/sbin/nft --version",
            fw_platform::testing::FakeResponse::ok("nftables v1.0.9\n"),
        );
        runner.on(
            "/usr/bin/uname -m",
            fw_platform::testing::FakeResponse::ok("x86_64\n"),
        );
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            fw_platform::testing::FakeResponse::ok(r#"{"nftables":[]}"#),
        );
        let ready = status(&runner, &probe, true, now()).expect("status with nft");
        let ready_json: serde_json::Value = serde_json::from_str(&ready.text).expect("json");
        assert_eq!(ready_json["data"]["host_supported"], true);
    }

    struct StubTransport(ResponseEnvelope);
    impl IpcTransport for StubTransport {
        fn send(&self, _request: &RequestEnvelope) -> Result<ResponseEnvelope, FwError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn status_with_daemon_renders_live_daemon_state() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let transport = StubTransport(ResponseEnvelope::success(
            uuid::Uuid::new_v4(),
            json!({
                "mode": "enforcing",
                "revision": 3,
                "rules_count": 4,
                "ip_entries_count": 2,
                "active_bans_count": 1,
                "detector_profile": "balanced",
                "recovery": { "state": "confirmed" },
                "host": {
                    "os": { "pretty_name": "Ubuntu 24.04 LTS" },
                    "kernel": "6.8.0",
                    "capability": { "state": "supported" }
                }
            }),
        ));
        let out =
            status_with_daemon(&transport, &runner, &probe, false, now()).expect("live status");
        assert!(out.text.contains("connected to fwguardd"));
        assert!(out.text.contains("mode: enforcing"));
        assert!(out.text.contains("revision: 3"));
    }

    #[test]
    fn doctor_reports_unsupported_for_an_unknown_host() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/unknown"));
        let output = doctor(&runner, &probe, false, now()).expect("doctor");
        assert_eq!(output.exit_code, 4);
    }

    #[test]
    fn setup_preview_changes_nothing() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let output = setup_preview(&runner, &probe, false, now()).expect("preview");
        assert_eq!(output.exit_code, 0);
        assert!(output.text.contains("mode: observe"));
        assert!(output.text.contains("no changes applied"));
        let calls = runner.calls();
        assert!(
            calls
                .iter()
                .all(|call| !call.contains(" -f") && !call.contains("flush")),
            "setup preview must not run a mutating nft command: {calls:?}"
        );
    }

    #[test]
    fn setup_preview_json_uses_the_stable_envelope() {
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let output = setup_preview(&runner, &probe, true, now()).expect("preview");
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(value["ok"], true);
        assert_eq!(value["data"]["changes_applied"], false);
        assert_eq!(value["data"]["would_modify_firewall"], false);
    }

    #[test]
    fn policy_validate_reports_a_hash() {
        let path = fixtures().join("policies/dual-stack.toml");
        let output = policy_validate(&path, true).expect("validate");
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert_eq!(
            value["data"]["content_hash"].as_str().map(str::len),
            Some(64)
        );
    }

    #[test]
    fn policy_compile_is_stable_across_invocations() {
        let runner = FakeCommandRunner::new();
        let path = fixtures().join("policies/dual-stack.toml");
        let first = policy_compile(&runner, &path, None, false, false, false).expect("first");
        let second = policy_compile(&runner, &path, None, false, false, false).expect("second");
        assert_eq!(first.text, second.text);
        assert!(first.text.contains("table inet fwguard_filter"));
    }

    #[test]
    fn policy_explain_matches_protected_management() {
        let path = fixtures().join("policies/dual-stack.toml");
        let output = policy_explain(
            &path,
            "192.0.2.50",
            "192.0.2.10",
            Some(22),
            "tcp",
            "in",
            Some("eth0"),
            false,
        )
        .expect("explain");
        assert!(output.text.contains("decision: accept"));
        assert!(output.text.contains("protected_management"));
    }

    #[test]
    fn explicit_admin_deny_beats_service_allow() {
        let path = fixtures().join("policies/dual-stack.toml");
        let output = policy_explain(
            &path,
            "203.0.113.42",
            "192.0.2.10",
            Some(22),
            "tcp",
            "in",
            None,
            false,
        )
        .expect("explain");
        assert!(output.text.contains("decision: drop"));
        assert!(output.text.contains("admin_deny"));
    }

    #[test]
    fn policy_explain_json_contains_trace() {
        let path = fixtures().join("policies/dual-stack.toml");
        let output = policy_explain(
            &path,
            "198.51.100.9",
            "192.0.2.10",
            Some(443),
            "tcp",
            "in",
            None,
            true,
        )
        .expect("explain");
        let value: serde_json::Value = serde_json::from_str(&output.text).expect("json");
        assert!(value["data"]["trace"].is_array());
    }

    #[test]
    fn missing_policy_file_is_not_found() {
        let error = load_policy(Path::new("does-not-exist.toml")).expect_err("missing");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn policy_diff_reports_no_changes_for_identical_files() {
        let path = fixtures().join("policies/dual-stack.toml");
        let output = policy_diff(&path, &path, false).expect("diff");
        assert!(output.text.contains("no semantic changes"));
    }

    #[test]
    fn policy_diff_renders_mode_and_entry_changes() {
        let temp_dir = std::env::temp_dir().join(format!("fwguard-diff-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).expect("mkdir");
        let base_path = temp_dir.join("base.toml");
        let next_path = temp_dir.join("next.toml");
        let base = r#"
schema_version = 1
mode = "observe"
[[ip_entries]]
id = "55555555-5555-4555-8555-555555555555"
address = "198.51.100.0/24"
action = "allow"
"#;
        let next = r#"
schema_version = 1
mode = "enforcing"
[[ip_entries]]
id = "55555555-5555-4555-8555-555555555555"
address = "198.51.100.0/24"
action = "block"
"#;
        std::fs::write(&base_path, base).expect("write base");
        std::fs::write(&next_path, next).expect("write next");
        let output = policy_diff(&base_path, &next_path, false).expect("diff");
        let _ = std::fs::remove_dir_all(&temp_dir);
        assert!(output.text.contains("~ mode: observe -> enforcing"));
        assert!(output
            .text
            .contains("~ entry 55555555-5555-4555-8555-555555555555"));
        assert!(output.text.contains("action: allow -> block"));
    }

    #[test]
    fn direction_sort_key_is_stable() {
        assert!(direction_sort_key(Direction::Input) < direction_sort_key(Direction::Output));
    }

    #[test]
    fn install_host_plan_succeeds_from_staged_binaries() {
        let dir = std::env::temp_dir().join(format!("fwguard-cli-inst-{}", uuid::Uuid::new_v4()));
        let src = dir.join("bins");
        let root = dir.join("root");
        std::fs::create_dir_all(&src).unwrap();
        for name in ["fwguard", "fwguardd", "fwguard-recovery", "fwguard-web"] {
            std::fs::write(src.join(name), format!("bin-{name}")).unwrap();
        }
        let runner = FakeCommandRunner::new();
        runner.on(
            "/usr/sbin/nft --version",
            fw_platform::testing::FakeResponse::ok("nftables v1.0.9\n"),
        );
        runner.on(
            "/usr/bin/uname -m",
            fw_platform::testing::FakeResponse::ok("x86_64\n"),
        );
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            fw_platform::testing::FakeResponse::ok(r#"{"nftables":[]}"#),
        );
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let out = install_host(
            &runner,
            &probe,
            Some(&src),
            None,
            Some(&root),
            true,
            false,
            Some(false),
            true,
            false,
            true,
            now(),
        )
        .expect("install plan");
        let val: serde_json::Value = serde_json::from_str(&out.text).expect("json");
        assert_eq!(val["data"]["dry_run"], true);
        assert_eq!(val["data"]["auto_update_enabled"], false);
        assert_eq!(val["data"]["firewall_rules_modified"], false);
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_update_enable_disable_round_trips_under_staging_root() {
        let dir = std::env::temp_dir().join(format!("fwguard-cli-upd-{}", uuid::Uuid::new_v4()));
        let root = dir.join("root");
        let runner = FakeCommandRunner::new();
        let probe = FixtureProbeSource::new(fixtures().join("hosts/ubuntu-24.04"));
        let offline = StubTransport(ResponseEnvelope::failure(
            uuid::Uuid::new_v4(),
            &FwError::new(ErrorCode::StorageUnavailable, "offline"),
        ));

        let on_out = update_set_enabled(
            &offline,
            &runner,
            &probe,
            Some(&root),
            true,
            None,
            Some(12),
            true,
            now(),
        )
        .expect("enable");
        let on_json: serde_json::Value = serde_json::from_str(&on_out.text).unwrap();
        assert_eq!(on_json["data"]["auto_update_enabled"], true);
        assert_eq!(on_json["data"]["check_interval_hours"], 12);

        let off_out = update_set_enabled(
            &offline,
            &runner,
            &probe,
            Some(&root),
            false,
            None,
            None,
            true,
            now(),
        )
        .expect("disable");
        let off_json: serde_json::Value = serde_json::from_str(&off_out.text).unwrap();
        assert_eq!(off_json["data"]["auto_update_enabled"], false);

        let status_out = update_status(&offline, &runner, Some(&root), false).expect("status");
        assert!(status_out.text.contains("auto-update: OFF (disabled)"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
