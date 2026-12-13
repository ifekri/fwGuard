//! Single-writer daemon state machine and RPC dispatcher.
//!
//! Every write is serialized, revision-gated, idempotent, audited in SQLite
//! and guarded by independent rollback via [`fw_recovery::RecoveryEngine`].

use std::path::PathBuf;

use chrono::{Duration, SecondsFormat};
use fw_core::addr::{parse_cidr, parse_ip, AddressFamily, IpNetValue};
use fw_core::clock::Clock;
use fw_core::domain::{
    ActorId, Direction, EntrySource, IpEntryAction, PolicyMode, Protocol, RevisionStatus,
};
use fw_core::error::{ErrorCode, FwError};
use fw_core::ids::{EntryId, PolicyRevisionId, TransactionId};
use fw_core::redact::RedactedString;
use fw_core::updater::{validate_repo_slug, SemVer, UpdaterConfig};
use fw_detectors::{
    proposal_to_ip_entry, DetectorConfig, DetectorDecision, ExemptionSet, LogBatch, SshDetector,
};
use fw_ipc::auth::{authorize, AuthPolicy, PeerCredentials};
use fw_ipc::envelope::{RequestEnvelope, ResponseEnvelope};
use fw_ipc::idempotency::{payload_hash, IdempotencyCache, IdempotencyDecision};
use fw_ipc::method::Method;
use fw_nft::compile::{
    compile_checked, compile_timed, CompileInput, TableState, TimedCompileInput,
};
use fw_platform::capability::SupportState;
use fw_platform::discovery::{discover, DiscoveryContext, HostReport};
use fw_platform::probe::ProbeSource;
use fw_platform::runner::CommandRunner;
use fw_policy::decide::PacketQuery;
use fw_policy::model::{DefaultInput, EntryScope, IpEntry, PolicyDocument, POLICY_SCHEMA_VERSION};
use fw_policy::presets::{build_preset, PresetContext, PresetId};
use fw_recovery::{ApplyRequest, RecoveryEngine, TimerController, DEFAULT_CONFIRM_WINDOW_SECS};
use fw_store::{AuditEvent, Outcome, RevisionRecord, Store, StoredBan, StoredSecurityEvent};
use serde_json::{json, Value};
use uuid::Uuid;

/// Runtime configuration for [`DaemonState`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directory storing durable recovery manifests and verified `.nft` artifacts.
    pub recovery_dir: PathBuf,
    /// Host boot identifier (`/proc/sys/kernel/random/boot_id`).
    pub boot_id: String,
    /// Peer-credential role mapping.
    pub auth_policy: AuthPolicy,
    /// Default confirmation window in seconds (`60..=300`).
    pub default_confirm_window_secs: u64,
    /// Discovery and detector configuration.
    pub detector: DetectorConfig,
    /// Optional host auto-updater config path (`/etc/fwguard/updater.json`).
    pub updater_config_path: Option<PathBuf>,
    /// Whether `update.configure` manages the `fwguard-updater.timer` systemd unit.
    pub manage_updater_timer: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            recovery_dir: PathBuf::from("/var/lib/fwguard/recovery"),
            boot_id: "unknown-boot".to_owned(),
            auth_policy: AuthPolicy::default(),
            default_confirm_window_secs: DEFAULT_CONFIRM_WINDOW_SECS,
            detector: DetectorConfig::default(),
            updater_config_path: None,
            manage_updater_timer: false,
        }
    }
}

/// Injectable external host dependencies for one daemon call.
pub struct DaemonContext<'a> {
    /// Subprocess runner (`RealCommandRunner` in production, `FakeCommandRunner` in tests).
    pub runner: &'a dyn CommandRunner,
    /// Read-only host file source.
    pub probe: &'a dyn ProbeSource,
    /// Independent recovery timer controller.
    pub timer: &'a dyn TimerController,
    /// Injectable UTC clock.
    pub clock: &'a dyn Clock,
}

/// Authoritative single-writer state owned by `fwguardd`.
pub struct DaemonState {
    store: Store,
    detector: SshDetector,
    idempotency: IdempotencyCache,
    config: DaemonConfig,
    current_policy: PolicyDocument,
    current_revision: PolicyRevisionId,
    pending_revision: Option<PolicyRevisionId>,
    pending_policy: Option<PolicyDocument>,
    pending_nft: Option<String>,
    previous_accepted_nft: Option<String>,
}

impl DaemonState {
    /// Initialize daemon state from an opened SQLite [`Store`], restoring the
    /// last accepted policy head if present.
    pub fn new(store: Store, config: DaemonConfig) -> Result<Self, FwError> {
        let mut current_policy = PolicyDocument {
            schema_version: POLICY_SCHEMA_VERSION,
            mode: PolicyMode::Observe,
            default_input: DefaultInput::PreserveExisting,
            rules: Vec::new(),
            ip_entries: Vec::new(),
        };
        let mut current_revision = PolicyRevisionId::new(0);
        let mut previous_accepted_nft = None;

        if let Some(head) = store.head()? {
            if let Some(record) = store.get_revision(head.revision)? {
                if let Ok(doc) = serde_json::from_str::<PolicyDocument>(&record.document_json) {
                    if let Ok(compiled) = compile_checked(CompileInput {
                        policy: &doc,
                        table_state: TableState::Absent,
                    }) {
                        previous_accepted_nft = Some(compiled.text);
                    }
                    current_policy = doc;
                    current_revision = head.revision;
                }
            }
        }

        let exemptions = build_exemptions(&current_policy, &[]);
        let detector = SshDetector::new(config.detector, exemptions);

        Ok(Self {
            store,
            detector,
            idempotency: IdempotencyCache::default(),
            config,
            current_policy,
            current_revision,
            pending_revision: None,
            pending_policy: None,
            pending_nft: None,
            previous_accepted_nft,
        })
    }

    /// Borrow the active policy document.
    pub fn current_policy(&self) -> &PolicyDocument {
        &self.current_policy
    }

    /// Current accepted revision identifier (`0` before first accepted revision).
    pub const fn current_revision(&self) -> PolicyRevisionId {
        self.current_revision
    }

    /// Borrow the underlying store for read-only inspection in tests.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Dispatch one framed IPC request using kernel-derived peer credentials.
    pub fn handle_request(
        &mut self,
        ctx: &DaemonContext<'_>,
        credentials: Option<&PeerCredentials>,
        req: &RequestEnvelope,
    ) -> ResponseEnvelope {
        let method = match req.validate() {
            Ok(method) => method,
            Err(error) => return ResponseEnvelope::failure(req.request_id, &error),
        };

        let role = match authorize(&self.config.auth_policy, credentials, method) {
            Ok(role) => role,
            Err(error) => {
                let actor = credentials
                    .map(actor_from_creds)
                    .unwrap_or_else(|| ActorId::new("unauthenticated").unwrap_or_default());
                let _ = self.record_audit(
                    ctx.clock,
                    &actor,
                    Some(req.request_id),
                    method.as_str(),
                    None,
                    None,
                    vec![],
                    Outcome::Refused,
                    Some(error.code().as_str()),
                    None,
                );
                return ResponseEnvelope::failure(req.request_id, &error);
            }
        };

        let actor = credentials.map(actor_from_creds).unwrap_or_default();

        // Enforce idempotency cache on write methods.
        let write_hash = if method.is_write() {
            let hash_input = json!({
                "method": req.method,
                "expected_revision": req.expected_revision,
                "params": req.params,
            });
            match payload_hash(&hash_input) {
                Ok(digest) => match self.idempotency.check(req.request_id, &digest) {
                    Ok(IdempotencyDecision::Replay(bytes)) => {
                        if let Ok(cached) = serde_json::from_slice::<ResponseEnvelope>(&bytes) {
                            return cached;
                        }
                        Some(digest)
                    }
                    Ok(IdempotencyDecision::Fresh) => Some(digest),
                    Err(conflict) => return ResponseEnvelope::failure(req.request_id, &conflict),
                },
                Err(error) => return ResponseEnvelope::failure(req.request_id, &error),
            }
        } else {
            None
        };

        let result = match method {
            Method::SystemStatus => self.handle_system_status(ctx),
            Method::SystemDoctor => self.handle_system_doctor(ctx),
            Method::SystemListeners => self.handle_system_listeners(ctx),
            Method::PolicyGet => self.handle_policy_get(),
            Method::PolicyDiff => self.handle_policy_diff(&req.params),
            Method::PolicyValidate => self.handle_policy_validate(&req.params),
            Method::PolicyApply => self.handle_policy_apply(
                ctx,
                &actor,
                req.request_id,
                req.expected_revision,
                &req.params,
            ),
            Method::PolicyConfirm => {
                self.handle_policy_confirm(ctx, &actor, req.request_id, &req.params)
            }
            Method::PolicyRollback => self.handle_policy_rollback(ctx, &actor, req.request_id),
            Method::ProfileApply => self.handle_profile_apply(
                ctx,
                &actor,
                req.request_id,
                req.expected_revision,
                &req.params,
            ),
            Method::RulesSearch => self.handle_rules_search(&req.params),
            Method::RulesExplain => self.handle_rules_explain(ctx, &req.params),
            Method::IpList => self.handle_ip_list(),
            Method::IpMutate => self.handle_ip_mutate(
                ctx,
                &actor,
                req.request_id,
                req.expected_revision,
                &req.params,
            ),
            Method::DetectorsStatus => self.handle_detectors_status(),
            Method::EventsQuery => self.handle_events_query(&req.params),
            Method::TrafficLogs => self.handle_traffic_logs(ctx, &req.params),
            Method::AuditQuery => self.handle_audit_query(&req.params),
            Method::UpdateStatus => self.handle_update_status(ctx),
            Method::UpdateConfigure => {
                self.handle_update_configure(ctx, &actor, req.request_id, &req.params)
            }
            Method::FeedsRefresh | Method::ConfigValidate => Err(FwError::new(
                ErrorCode::FeatureNotAvailable,
                "method is reserved for a later phase",
            )
            .with_detail("role", role.as_str())),
        };

        let response = match result {
            Ok(payload) => ResponseEnvelope::success(req.request_id, payload),
            Err(error) => {
                if method.is_write() {
                    let _ = self.record_audit(
                        ctx.clock,
                        &actor,
                        Some(req.request_id),
                        method.as_str(),
                        Some(self.current_revision),
                        None,
                        vec![],
                        Outcome::Failed,
                        Some(error.code().as_str()),
                        None,
                    );
                }
                ResponseEnvelope::failure(req.request_id, &error)
            }
        };

        if let Some(digest) = write_hash {
            if let Ok(encoded) = serde_json::to_vec(&response) {
                let _ = self.idempotency.record(req.request_id, digest, encoded);
            }
        }
        response
    }

    /// Process a polled log batch through the SSH detector, persisting cursor,
    /// security events, active bans and expiring stale bans.
    pub fn ingest_detector_batch(
        &mut self,
        ctx: &DaemonContext<'_>,
        source_id: &str,
        batch: &LogBatch,
    ) -> Result<Vec<StoredBan>, FwError> {
        let now = ctx.clock.now_utc();
        let now_str = rfc3339(now);
        let _ = self.store.expire_bans_before(&now_str)?;

        // Refresh protected peers from live SSH sessions before evaluating failures.
        if let Ok(host) = discover_now(ctx) {
            let live_peers = extract_ssh_peers(&host);
            self.detector
                .set_exemptions(build_exemptions(&self.current_policy, &live_peers));
        }

        let mut new_bans = Vec::new();
        for record in &batch.records {
            if let Some((event, decision)) =
                self.detector
                    .ingest_line(&record.line, &record.origin_source, now)
            {
                let decision_code = match &decision {
                    DetectorDecision::Informational => "informational",
                    DetectorDecision::Duplicate => "duplicate",
                    DetectorDecision::Exempted { .. } => "exempted",
                    DetectorDecision::Counted { .. } => "counted",
                    DetectorDecision::ProposedBan(_) => "proposed_ban",
                    DetectorDecision::Cooldown { .. } => "cooldown",
                };
                let _ = self.store.insert_security_event(&StoredSecurityEvent {
                    id: 0,
                    event_id: event.event_id.to_string(),
                    occurred_at_utc: rfc3339(event.occurred_at_utc),
                    service: event.service.clone(),
                    parser_id: event.parser_id.clone(),
                    source_ip: event.source_ip.to_string(),
                    remote_port: event.remote_port,
                    account_hint: event.account_hint.as_ref().map(|h| h.as_str().to_owned()),
                    outcome: event.outcome.as_str().to_owned(),
                    confidence: match event.confidence {
                        fw_detectors::Confidence::Low => "low".to_owned(),
                        fw_detectors::Confidence::Medium => "medium".to_owned(),
                        fw_detectors::Confidence::High => "high".to_owned(),
                    },
                    decision: decision_code.to_owned(),
                });

                if let DetectorDecision::ProposedBan(proposal) = decision {
                    let stored_ban = StoredBan {
                        id: 0,
                        proposal_id: proposal.proposal_id.to_string(),
                        source_ip: proposal.source_ip.to_string(),
                        reason_code: proposal.reason_code.as_str().to_owned(),
                        failure_count: proposal.failure_count,
                        offense_level: proposal.offense_level,
                        ban_seconds: proposal.ban_seconds,
                        created_at_utc: rfc3339(proposal.proposed_at_utc),
                        expires_at_utc: rfc3339(proposal.expires_at_utc),
                        status: "active".to_owned(),
                    };
                    self.store.insert_ban(&stored_ban)?;
                    let entry = proposal_to_ip_entry(&proposal);
                    self.current_policy.ip_entries.push(entry);
                    let detector_actor = ActorId::new("detector:openssh")?;
                    self.record_audit(
                        ctx.clock,
                        &detector_actor,
                        None,
                        "detector.ban",
                        Some(self.current_revision),
                        Some(self.current_revision),
                        vec![proposal.proposal_id.to_string()],
                        Outcome::Success,
                        None,
                        Some(proposal.reason_code.as_str()),
                    )?;
                    new_bans.push(stored_ban);
                }
            }
        }

        if let Some(cursor) = &batch.next_cursor {
            if let Ok(json_str) = serde_json::to_string(cursor) {
                self.store
                    .put_detector_cursor(source_id, &json_str, &now_str)?;
            }
        }

        Ok(new_bans)
    }

    /// Update SSH detector sensitivity configuration cleanly.
    pub fn set_detector_config(&mut self, config: DetectorConfig) {
        self.detector.set_config(config);
    }

    /// Retrieve persisted detector cursor JSON for a log source, if any.
    pub fn detector_cursor(&self, source_id: &str) -> Option<String> {
        self.store.get_detector_cursor(source_id).ok().flatten()
    }

    fn handle_system_status(&self, ctx: &DaemonContext<'_>) -> Result<Value, FwError> {
        let host = discover_now(ctx)?;
        let recovery = self.recovery_engine(ctx).status()?;
        let active_bans = self.store.list_active_bans(100)?;
        Ok(json!({
            "mode": self.current_policy.mode,
            "default_input": self.current_policy.default_input,
            "revision": self.current_revision.get(),
            "rules_count": self.current_policy.rules.len(),
            "ip_entries_count": self.current_policy.ip_entries.len(),
            "active_bans_count": active_bans.len(),
            "detector_metrics": self.detector.metrics(),
            "detector_profile": self.detector.config().profile,
            "recovery": recovery,
            "host": host,
        }))
    }

    fn handle_system_doctor(&self, ctx: &DaemonContext<'_>) -> Result<Value, FwError> {
        let host = discover_now(ctx)?;
        serde_json::to_value(&host)
            .map_err(|_| FwError::new(ErrorCode::InternalError, "failed to serialize host report"))
    }

    fn handle_system_listeners(&self, ctx: &DaemonContext<'_>) -> Result<Value, FwError> {
        let host = discover_now(ctx)?;
        Ok(json!({
            "interfaces": host.interfaces,
            "listeners": host.listeners,
            "ssh": host.ssh,
            "firewall_owners": host.firewall.owners,
        }))
    }

    fn handle_policy_get(&self) -> Result<Value, FwError> {
        let hash = self.current_policy.content_hash()?;
        Ok(json!({
            "revision": self.current_revision.get(),
            "content_hash": hash,
            "policy": self.current_policy,
        }))
    }

    fn handle_policy_diff(&self, params: &Value) -> Result<Value, FwError> {
        let candidate = parse_candidate_policy(params)?;
        let diff = self.current_policy.diff(&candidate);
        Ok(json!({
            "base_revision": self.current_revision.get(),
            "base_hash": self.current_policy.content_hash()?,
            "candidate_hash": candidate.content_hash()?,
            "diff": diff,
        }))
    }

    fn handle_policy_validate(&self, params: &Value) -> Result<Value, FwError> {
        let candidate = parse_candidate_policy(params)?;
        candidate.validate_phase1()?;
        let compiled = compile_checked(CompileInput {
            policy: &candidate,
            table_state: TableState::Absent,
        })?;
        Ok(json!({
            "valid": true,
            "policy_hash": compiled.policy_hash,
            "rule_count": compiled.rule_count,
            "warnings": compiled.warnings,
        }))
    }

    fn handle_policy_apply(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        expected_revision: Option<u64>,
        params: &Value,
    ) -> Result<Value, FwError> {
        let candidate = parse_candidate_policy(params)?;
        let window_secs = params
            .get("confirm_window_secs")
            .and_then(Value::as_u64)
            .unwrap_or(self.config.default_confirm_window_secs);
        self.apply_document(
            ctx,
            actor,
            request_id,
            expected_revision,
            candidate,
            window_secs,
            "policy.apply",
        )
    }

    fn handle_profile_apply(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        expected_revision: Option<u64>,
        params: &Value,
    ) -> Result<Value, FwError> {
        let preset_name = params
            .get("preset")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("preset", "preset identifier is required"))?;
        let preset_id = PresetId::parse(preset_name)?;
        let restrict = params
            .get("restrict_ssh_to_peers")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let window_secs = params
            .get("confirm_window_secs")
            .and_then(Value::as_u64)
            .unwrap_or(self.config.default_confirm_window_secs);

        let host = discover_now(ctx)?;
        let ssh_ports: Vec<u16> = host.ssh.config.ports.iter().copied().collect();
        let protected_peers = extract_ssh_peers(&host);
        let web_console_ports = fw_platform::public_web_console_ports(&host);
        let candidate = build_preset(
            preset_id,
            &PresetContext {
                ssh_ports,
                protected_peers,
                restrict_ssh_to_protected_peers: restrict,
                web_console_ports,
            },
        )?;
        self.apply_document(
            ctx,
            actor,
            request_id,
            expected_revision,
            candidate,
            window_secs,
            "profile.apply",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_document(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        expected_revision: Option<u64>,
        candidate: PolicyDocument,
        confirm_window_secs: u64,
        audit_method: &str,
    ) -> Result<Value, FwError> {
        if let Some(expected) = expected_revision {
            if expected != self.current_revision.get() {
                return Err(FwError::new(
                    ErrorCode::StaleRevision,
                    "expected_revision does not match current head revision",
                )
                .with_detail("stored", self.current_revision.get().to_string())
                .with_detail("expected", expected.to_string()));
            }
        }

        candidate.validate_phase1()?;

        let host = discover_now(ctx)?;
        if candidate.default_input != DefaultInput::PreserveExisting {
            if host.firewall.conflicting_owner_count() > 0 {
                return Err(FwError::new(
                    ErrorCode::ExternalFirewallOwnerActive,
                    "refusing enforcement while another active firewall owner is present",
                ));
            }
            if host.capability.state == SupportState::Unsupported {
                return Err(FwError::new(
                    ErrorCode::UnsupportedOs,
                    "host is classified as unsupported for firewall enforcement",
                ));
            }
        }

        let now = ctx.clock.now_utc();
        let now_str = rfc3339(now);
        let table_state =
            if host.firewall.managed_table_present || self.previous_accepted_nft.is_some() {
                TableState::Present
            } else {
                TableState::Absent
            };
        let compiled = compile_timed(TimedCompileInput {
            policy: &candidate,
            table_state,
            now_utc: now,
        })?;

        let next_rev = self
            .store
            .latest_revision()?
            .map(|r| r.revision.next())
            .unwrap_or_else(|| PolicyRevisionId::new(1));
        let parent = if self.current_revision.get() > 0 {
            Some(self.current_revision)
        } else {
            None
        };

        let operator_hint = host
            .ssh
            .sessions
            .first()
            .map(|s| format!("{} -> :{}", s.peer_address, s.local_port));

        let engine = self.recovery_engine(ctx);
        let apply_res = engine.arm_and_apply(&ApplyRequest {
            revision: next_rev,
            candidate_nft: compiled.text.clone(),
            previous_accepted_nft: self.previous_accepted_nft.clone(),
            confirm_window_secs,
            now_utc: now,
            boot_id: self.config.boot_id.clone(),
            operator_session_hint: operator_hint,
        })?;

        let record = RevisionRecord {
            revision: next_rev,
            parent,
            schema_version: candidate.schema_version,
            mode: candidate.mode,
            status: RevisionStatus::Pending,
            content_hash: compiled.policy_hash.clone(),
            document_json: candidate.canonical_json()?,
            created_at_utc: now_str,
            created_by: actor.clone(),
            confirmed_at_utc: None,
            apply_transaction_id: Some(apply_res.transaction_id),
        };
        self.store.insert_revision(&record)?;
        self.record_audit(
            ctx.clock,
            actor,
            Some(request_id),
            audit_method,
            parent,
            Some(next_rev),
            vec![apply_res.transaction_id.to_string()],
            Outcome::Success,
            None,
            Some("applied_pending"),
        )?;

        self.pending_revision = Some(next_rev);
        self.pending_policy = Some(candidate);
        self.pending_nft = Some(compiled.text);

        Ok(json!({
            "status": "applied_pending",
            "revision": next_rev.get(),
            "transaction_id": apply_res.transaction_id,
            "candidate_sha256": apply_res.candidate_sha256,
            "deadline_utc": apply_res.deadline_utc,
            "warnings": compiled.warnings,
        }))
    }

    fn handle_policy_confirm(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        params: &Value,
    ) -> Result<Value, FwError> {
        let tx_str = params
            .get("transaction_id")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("transaction_id", "transaction_id is required"))?;
        let tx_id: TransactionId = tx_str.parse()?;
        let candidate_sha256 = params
            .get("candidate_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("candidate_sha256", "candidate_sha256 is required"))?;

        let now = ctx.clock.now_utc();
        let now_str = rfc3339(now);
        let confirmed = self
            .recovery_engine(ctx)
            .confirm(tx_id, candidate_sha256, now)?;

        let rev = self
            .pending_revision
            .unwrap_or(confirmed.expected_policy_revision);
        self.store
            .transition(rev, RevisionStatus::Accepted, Some(&now_str))?;
        self.store.advance_head(rev, &now_str)?;

        let prior = self.current_revision;
        self.current_revision = rev;
        if let Some(policy) = self.pending_policy.take() {
            self.current_policy = policy;
        }
        if let Some(nft) = self.pending_nft.take() {
            self.previous_accepted_nft = Some(nft);
        }
        self.pending_revision = None;

        self.record_audit(
            ctx.clock,
            actor,
            Some(request_id),
            "policy.confirm",
            Some(prior),
            Some(rev),
            vec![tx_id.to_string()],
            Outcome::Success,
            None,
            Some("confirmed"),
        )?;

        Ok(json!({
            "status": "confirmed",
            "revision": rev.get(),
            "transaction_id": tx_id,
            "confirmed_at_utc": now_str,
        }))
    }

    fn handle_policy_rollback(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
    ) -> Result<Value, FwError> {
        let outcome = self
            .recovery_engine(ctx)
            .rollback_now("operator_requested_rollback")?;
        if let Some(pending) = self.pending_revision.take() {
            let _ = self
                .store
                .transition(pending, RevisionStatus::Restored, None);
        }
        self.pending_policy = None;
        self.pending_nft = None;

        self.record_audit(
            ctx.clock,
            actor,
            Some(request_id),
            "policy.rollback",
            Some(self.current_revision),
            Some(self.current_revision),
            vec![],
            Outcome::Success,
            None,
            Some("restored"),
        )?;

        Ok(json!({
            "status": "restored",
            "revision": self.current_revision.get(),
            "outcome": outcome,
        }))
    }

    fn handle_rules_search(&self, params: &Value) -> Result<Value, FwError> {
        let port_filter = params
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let rules: Vec<_> = self
            .current_policy
            .decision_order()
            .into_iter()
            .filter(|rule| match port_filter {
                Some(port) => rule.dst_ports.contains(port),
                None => true,
            })
            .cloned()
            .collect();
        Ok(json!({
            "revision": self.current_revision.get(),
            "rules": rules,
        }))
    }

    fn handle_rules_explain(
        &self,
        ctx: &DaemonContext<'_>,
        params: &Value,
    ) -> Result<Value, FwError> {
        let src_s = params
            .get("src")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("src", "src address is required"))?;
        let dst_s = params
            .get("dst")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("dst", "dst address is required"))?;
        let src = parse_ip(src_s)?;
        let dst = parse_ip(dst_s)?;
        if AddressFamily::of(src) != AddressFamily::of(dst) {
            return Err(FwError::invalid(
                "dst",
                "source and destination must belong to the same address family",
            ));
        }
        let protocol = match params
            .get("proto")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase()
            .as_str()
        {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            "icmp" => Protocol::Icmp,
            "icmpv6" => Protocol::Icmpv6,
            "any" => Protocol::Any,
            _ => return Err(FwError::invalid("proto", "unknown protocol")),
        };
        let direction = match params
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("in")
            .to_ascii_lowercase()
            .as_str()
        {
            "in" | "input" => Direction::Input,
            "out" | "output" => Direction::Output,
            "forward" => Direction::Forward,
            _ => return Err(FwError::invalid("direction", "unknown direction")),
        };
        let dst_port = params
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let interface = params
            .get("iface")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let explanation = self.current_policy.explain(&PacketQuery {
            direction,
            family: AddressFamily::of(src),
            interface,
            src,
            dst,
            protocol,
            dst_port,
            src_port: None,
        })?;

        let host = discover_now(ctx).ok();
        let external_owners: Vec<String> = host
            .as_ref()
            .map(|h| {
                h.firewall
                    .owners
                    .iter()
                    .filter(|o| o.active && !o.managed)
                    .map(|o| o.id.clone())
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "revision": self.current_revision.get(),
            "explanation": explanation,
            "external_owners": external_owners,
            "effective_certainty": if external_owners.is_empty() { "managed_only" } else { "not_verifiably_effective" },
        }))
    }

    fn handle_ip_list(&self) -> Result<Value, FwError> {
        let active_bans = self.store.list_active_bans(200)?;
        Ok(json!({
            "revision": self.current_revision.get(),
            "ip_entries": self.current_policy.ip_entries,
            "active_bans": active_bans,
        }))
    }

    fn handle_ip_mutate(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        expected_revision: Option<u64>,
        params: &Value,
    ) -> Result<Value, FwError> {
        if let Some(expected) = expected_revision {
            if expected != self.current_revision.get() {
                return Err(FwError::new(
                    ErrorCode::StaleRevision,
                    "expected_revision does not match current head revision",
                ));
            }
        }
        let op = params
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("op", "expected add or remove"))?;
        let address = params
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| FwError::invalid("address", "address or CIDR is required"))?;
        let network = parse_cidr(address)?;

        let mut next_policy = self.current_policy.clone();
        match op {
            "add" => {
                let action = match params
                    .get("action")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FwError::invalid("action", "expected allow, block or ignore"))?
                {
                    "allow" => IpEntryAction::Allow,
                    "block" | "deny" => IpEntryAction::Block,
                    "ignore" => IpEntryAction::Ignore,
                    _ => {
                        return Err(FwError::invalid(
                            "action",
                            "expected allow, block or ignore",
                        ))
                    }
                };
                let ttl_secs = params.get("ttl_seconds").and_then(Value::as_u64);
                let expires_at_utc = ttl_secs.map(|s| {
                    rfc3339(ctx.clock.now_utc() + Duration::seconds(s.min(30 * 86_400) as i64))
                });
                let reason = params
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("manual");
                let entry_id = EntryId::new();
                next_policy.ip_entries.push(IpEntry {
                    id: entry_id,
                    network,
                    action,
                    scope: EntryScope::Input,
                    source: EntrySource::Manual,
                    source_reference: Some("manual".to_owned()),
                    reason: RedactedString::comment(reason),
                    expires_at_utc,
                    protected: false,
                });
            }
            "remove" | "unblock" => {
                next_policy.ip_entries.retain(|e| e.network != network);
                let _ = self
                    .store
                    .revoke_bans_for_ip(&network.network().to_string());
            }
            _ => return Err(FwError::invalid("op", "expected add, remove or unblock")),
        }

        // In observe mode update draft state + audit directly; in enforcing mode
        // run the full recovery-armed apply transaction.
        if next_policy.default_input == DefaultInput::PreserveExisting {
            let now_str = rfc3339(ctx.clock.now_utc());
            let next_rev = self
                .store
                .latest_revision()?
                .map(|r| r.revision.next())
                .unwrap_or_else(|| PolicyRevisionId::new(1));
            let parent = if self.current_revision.get() > 0 {
                Some(self.current_revision)
            } else {
                None
            };
            self.store.insert_revision(&RevisionRecord {
                revision: next_rev,
                parent,
                schema_version: next_policy.schema_version,
                mode: next_policy.mode,
                status: RevisionStatus::Accepted,
                content_hash: next_policy.content_hash()?,
                document_json: next_policy.canonical_json()?,
                created_at_utc: now_str.clone(),
                created_by: actor.clone(),
                confirmed_at_utc: Some(now_str.clone()),
                apply_transaction_id: None,
            })?;
            self.store.advance_head(next_rev, &now_str)?;
            self.current_policy = next_policy;
            self.current_revision = next_rev;
            self.record_audit(
                ctx.clock,
                actor,
                Some(request_id),
                "ip.mutate",
                parent,
                Some(next_rev),
                vec![network.canonical()],
                Outcome::Success,
                None,
                Some(op),
            )?;
            return Ok(json!({
                "status": "accepted_observe",
                "revision": next_rev.get(),
                "network": network.canonical(),
            }));
        }

        self.apply_document(
            ctx,
            actor,
            request_id,
            expected_revision,
            next_policy,
            self.config.default_confirm_window_secs,
            "ip.mutate",
        )
    }

    fn handle_detectors_status(&self) -> Result<Value, FwError> {
        let active_bans = self.store.list_active_bans(100)?;
        Ok(json!({
            "config": self.detector.config(),
            "metrics": self.detector.metrics(),
            "active_bans": active_bans,
        }))
    }

    fn handle_events_query(&self, params: &Value) -> Result<Value, FwError> {
        let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let events = self.store.recent_security_events(limit)?;
        let active_bans = self.store.list_active_bans(limit)?;
        Ok(json!({
            "events": events,
            "active_bans": active_bans,
        }))
    }

    fn handle_traffic_logs(
        &self,
        ctx: &DaemonContext<'_>,
        params: &Value,
    ) -> Result<Value, FwError> {
        let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(150) as usize;
        let ssh_events = self.store.recent_security_events(limit.min(200))?;
        let entries = crate::traffic::collect_live_traffic(
            ctx.runner,
            &ssh_events,
            ctx.clock.now_utc(),
            limit,
        );
        Ok(json!({
            "entries": entries,
            "total": entries.len(),
        }))
    }

    fn handle_audit_query(&self, params: &Value) -> Result<Value, FwError> {
        let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let records = self.store.recent_audit(limit)?;
        Ok(json!({
            "audit": records,
        }))
    }

    fn load_updater_config(&self) -> Result<(UpdaterConfig, bool), FwError> {
        if let Some(path) = self.config.updater_config_path.as_deref() {
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(FwError::new(
                            ErrorCode::VerificationFailed,
                            "updater config path must be a regular non-symlink file",
                        ));
                    }
                    if meta.len() > 1024 * 1024 {
                        return Err(FwError::new(
                            ErrorCode::MessageTooLarge,
                            "updater config file exceeds maximum size",
                        ));
                    }
                    let bytes = std::fs::read(path).map_err(|_| {
                        FwError::new(
                            ErrorCode::StorageUnavailable,
                            "could not read updater config file",
                        )
                    })?;
                    let mut cfg: UpdaterConfig = serde_json::from_slice(&bytes).map_err(|_| {
                        FwError::new(
                            ErrorCode::VerificationFailed,
                            "updater config file contains invalid JSON",
                        )
                    })?;
                    cfg.normalize()?;
                    return Ok((cfg, true));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(FwError::new(
                        ErrorCode::StorageUnavailable,
                        "could not inspect updater config file",
                    ));
                }
            }
        }
        if let Some(record) = self.store.get_setting("updater.config")? {
            if let Ok(mut cfg) = serde_json::from_str::<UpdaterConfig>(&record.value_json) {
                cfg.normalize()?;
                return Ok((cfg, true));
            }
        }
        Ok((UpdaterConfig::default(), false))
    }

    fn handle_update_status(&self, ctx: &DaemonContext<'_>) -> Result<Value, FwError> {
        let (cfg, existed) = self.load_updater_config()?;
        let timer_state = if self.config.manage_updater_timer {
            probe_updater_timer_state(ctx.runner)
        } else if cfg.auto_update_enabled {
            "enabled".to_owned()
        } else {
            "disabled".to_owned()
        };
        Ok(json!({
            "current_version": SemVer::running().to_string(),
            "auto_update_enabled": cfg.auto_update_enabled,
            "config_exists": existed,
            "repository": cfg.repository,
            "allow_prerelease": cfg.allow_prerelease,
            "check_interval_hours": cfg.check_interval_hours,
            "timer_unit": "fwguard-updater.timer",
            "timer_state": timer_state,
            "last_checked_utc": cfg.last_checked_utc,
            "last_known_version": cfg.last_known_version,
            "last_updated_utc": cfg.last_updated_utc,
            "last_result": cfg.last_result,
        }))
    }

    fn handle_update_configure(
        &mut self,
        ctx: &DaemonContext<'_>,
        actor: &ActorId,
        request_id: Uuid,
        params: &Value,
    ) -> Result<Value, FwError> {
        let enabled = params
            .get("auto_update_enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                FwError::invalid(
                    "auto_update_enabled",
                    "auto_update_enabled boolean is required",
                )
            })?;

        let (mut cfg, _) = self.load_updater_config()?;
        cfg.auto_update_enabled = enabled;
        if let Some(repo) = params.get("repository").and_then(Value::as_str) {
            cfg.repository = validate_repo_slug(repo)?;
        }
        if let Some(allow_pre) = params.get("allow_prerelease").and_then(Value::as_bool) {
            cfg.allow_prerelease = allow_pre;
        }
        if let Some(hours) = params.get("check_interval_hours").and_then(Value::as_u64) {
            cfg.check_interval_hours = u32::try_from(hours).unwrap_or(u32::MAX);
        }
        cfg.last_result = Some(if enabled {
            "auto-update enabled via administrator setting".to_owned()
        } else {
            "auto-update disabled via administrator setting".to_owned()
        });
        cfg.normalize()?;

        let now_str = rfc3339(ctx.clock.now_utc());
        let encoded = serde_json::to_string(&cfg).map_err(|_| {
            FwError::new(ErrorCode::InternalError, "failed to encode updater config")
        })?;
        self.store
            .put_setting("updater.config", &encoded, &now_str)?;

        if let Some(path) = self.config.updater_config_path.as_deref() {
            write_updater_config_atomic(path, &cfg)?;
        }
        if self.config.manage_updater_timer {
            toggle_updater_timer(ctx.runner, enabled)?;
        }

        self.record_audit(
            ctx.clock,
            actor,
            Some(request_id),
            "update.configure",
            Some(self.current_revision),
            None,
            vec![format!("auto_update={enabled}")],
            Outcome::Success,
            None,
            Some(if enabled { "enabled" } else { "disabled" }),
        )?;

        self.handle_update_status(ctx)
    }

    fn recovery_engine<'a>(&self, ctx: &'a DaemonContext<'a>) -> RecoveryEngine<'a> {
        RecoveryEngine::new(&self.config.recovery_dir, ctx.runner, ctx.timer)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        clock: &dyn Clock,
        actor: &ActorId,
        request_id: Option<Uuid>,
        method: &str,
        prior_revision: Option<PolicyRevisionId>,
        new_revision: Option<PolicyRevisionId>,
        object_ids: Vec<String>,
        outcome: Outcome,
        failure_code: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), FwError> {
        self.store.append_audit(&AuditEvent {
            at_utc: rfc3339(clock.now_utc()),
            actor: actor.clone(),
            request_id: request_id.map(|id| id.to_string()),
            method: method.to_owned(),
            prior_revision,
            new_revision,
            object_ids,
            outcome,
            failure_code: failure_code.map(str::to_owned),
            detail: detail.map(str::to_owned),
        })?;
        Ok(())
    }
}

fn discover_now(ctx: &DaemonContext<'_>) -> Result<HostReport, FwError> {
    let ts = rfc3339(ctx.clock.now_utc());
    discover(&DiscoveryContext {
        runner: ctx.runner,
        probe: ctx.probe,
        generated_at_utc: &ts,
    })
}

fn parse_candidate_policy(params: &Value) -> Result<PolicyDocument, FwError> {
    if let Some(toml_text) = params.get("policy_toml").and_then(Value::as_str) {
        return PolicyDocument::from_toml(toml_text);
    }
    if let Some(policy_val) = params.get("policy") {
        let doc: PolicyDocument = serde_json::from_value(policy_val.clone())
            .map_err(|_| FwError::invalid("policy", "candidate policy object is malformed"))?;
        return Ok(doc);
    }
    Err(FwError::invalid(
        "policy",
        "expected policy_toml or typed policy object",
    ))
}

fn extract_ssh_peers(host: &HostReport) -> Vec<IpNetValue> {
    let mut out = Vec::new();
    for session in &host.ssh.sessions {
        if let Ok(ip) = parse_ip(&session.peer_address) {
            out.push(IpNetValue::host(ip));
        }
    }
    out
}

fn build_exemptions(policy: &PolicyDocument, live_peers: &[IpNetValue]) -> ExemptionSet {
    let mut protected_peers = live_peers.to_vec();
    let mut ignore_entries = Vec::new();
    for entry in &policy.ip_entries {
        if entry.protected {
            protected_peers.push(entry.network);
        }
        if entry.action == IpEntryAction::Ignore {
            ignore_entries.push(entry.network);
        }
    }
    ExemptionSet {
        protected_peers,
        ignore_entries,
    }
}

fn actor_from_creds(creds: &PeerCredentials) -> ActorId {
    ActorId::new(format!("uid:{}", creds.uid)).unwrap_or_default()
}

fn rfc3339(dt: chrono::DateTime<chrono::Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn write_updater_config_atomic(path: &std::path::Path, cfg: &UpdaterConfig) -> Result<(), FwError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FwError::new(
                ErrorCode::VerificationFailed,
                "refusing to write updater config over a symlink",
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|_| {
                FwError::new(
                    ErrorCode::StorageUnavailable,
                    "could not create updater config directory",
                )
            })?;
        }
    }
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|_| FwError::new(ErrorCode::InternalError, "failed to encode updater config"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes).map_err(|_| {
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not write temporary updater config file",
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    std::fs::rename(&tmp, path).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        FwError::new(
            ErrorCode::StorageUnavailable,
            "could not atomically replace updater config file",
        )
    })?;
    Ok(())
}

fn probe_updater_timer_state(runner: &dyn CommandRunner) -> String {
    for prog in fw_platform::discovery::SYSTEMCTL_PATHS {
        match runner.run(
            std::path::Path::new(prog),
            &["is-active", "fwguard-updater.timer"],
        ) {
            Ok(out) => {
                let s = out.stdout.trim();
                if !s.is_empty() {
                    return s.to_owned();
                }
                return if out.success() {
                    "active".to_owned()
                } else {
                    "inactive".to_owned()
                };
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => continue,
            Err(_) => break,
        }
    }
    "unavailable".to_owned()
}

fn toggle_updater_timer(runner: &dyn CommandRunner, enabled: bool) -> Result<(), FwError> {
    let args: &[&str] = if enabled {
        &["enable", "--now", "fwguard-updater.timer"]
    } else {
        &["disable", "--now", "fwguard-updater.timer"]
    };
    let mut last_err = None;
    for prog in fw_platform::discovery::SYSTEMCTL_PATHS {
        match runner.run(std::path::Path::new(prog), args) {
            Ok(out) => {
                if !enabled || out.success() {
                    return Ok(());
                }
                return Err(FwError::new(
                    ErrorCode::ApplyFailed,
                    "failed to toggle fwguard-updater.timer via systemctl",
                ));
            }
            Err(err) if err.code() == ErrorCode::UnsupportedCapability => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FwError::new(ErrorCode::UnsupportedCapability, "systemctl is unavailable")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use fw_core::clock::FixedClock;
    use fw_detectors::RawLogRecord;
    use fw_platform::testing::{FakeCommandRunner, FakeProbeSource, FakeResponse};

    struct OkTimer;
    impl TimerController for OkTimer {
        fn arm(&self, _: TransactionId, _: &str) -> Result<(), FwError> {
            Ok(())
        }
        fn disarm(&self, _: TransactionId) -> Result<(), FwError> {
            Ok(())
        }
    }

    fn test_env(
        tag: &str,
    ) -> (
        DaemonState,
        FakeCommandRunner,
        FakeProbeSource,
        FixedClock,
        PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!("fwguard-daemon-{tag}-{}", Uuid::new_v4()));
        let store = Store::open_in_memory().expect("store");
        let config = DaemonConfig {
            recovery_dir: dir.clone(),
            boot_id: "boot-test-1".to_owned(),
            ..DaemonConfig::default()
        };
        let state = DaemonState::new(store, config).expect("state");

        let probe = FakeProbeSource::new()
            .with_file(
                "/etc/os-release",
                "PRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
            )
            .with_file("/proc/sys/kernel/osrelease", "6.8.0-generic\n")
            .with_file("/proc/1/cgroup", "0::/init.scope\n");

        let runner = FakeCommandRunner::new();
        let cand = dir.join("candidate.nft").display().to_string();
        let del = dir
            .join("rollback-delete-managed.nft")
            .display()
            .to_string();
        runner.on(
            "/usr/sbin/nft --version",
            FakeResponse::ok("nftables v1.0.9\n"),
        );
        runner.on("/usr/bin/uname -m", FakeResponse::ok("x86_64\n"));
        runner.on(
            "/usr/sbin/sshd -T",
            FakeResponse::ok("port 9631\nlistenaddress 0.0.0.0:9631\n"),
        );
        runner.on(
            "/usr/bin/ss -H -tnp",
            FakeResponse::ok(
                "ESTAB 0 0 10.0.0.5:9631 213.134.12.26:55555 users:((\"sshd\",pid=1,fd=4))\n",
            ),
        );
        runner.on(format!("/usr/sbin/nft -c -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {cand}"), FakeResponse::ok(""));
        runner.on(format!("/usr/sbin/nft -f {del}"), FakeResponse::ok(""));
        runner.on(
            "/usr/sbin/nft -j list ruleset",
            FakeResponse::ok(
                r#"{"nftables":[{"table":{"family":"inet","name":"fwguard_filter"}}]}"#,
            ),
        );

        let clock = FixedClock::new(
            Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
                .single()
                .unwrap(),
        );
        (state, runner, probe, clock, dir)
    }

    #[test]
    fn unauthorized_viewer_cannot_apply_profile() {
        let (mut state, runner, probe, clock, dir) = test_env("unauth");
        let timer = OkTimer;
        let ctx = DaemonContext {
            runner: &runner,
            probe: &probe,
            timer: &timer,
            clock: &clock,
        };
        let viewer = PeerCredentials::new(1000, 1000, vec![]);
        let req = RequestEnvelope::new(Method::ProfileApply, json!({"preset": "ssh-shield"}));
        let resp = state.handle_request(&ctx, Some(&viewer), &req);
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, "FORBIDDEN");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_profile_apply_confirm_and_idempotency_work_end_to_end() {
        let (mut state, runner, probe, clock, dir) = test_env("apply");
        let timer = OkTimer;
        let ctx = DaemonContext {
            runner: &runner,
            probe: &probe,
            timer: &timer,
            clock: &clock,
        };
        let root = PeerCredentials::new(0, 0, vec![]);

        let mut apply_req = RequestEnvelope::new(
            Method::ProfileApply,
            json!({"preset": "ssh-shield", "confirm_window_secs": 90}),
        );
        apply_req.expected_revision = Some(0);
        let resp = state.handle_request(&ctx, Some(&root), &apply_req);
        assert!(resp.ok, "apply failed: {resp:?}");
        let res = resp.result.clone().unwrap();
        let tx_id = res["transaction_id"].as_str().unwrap().to_owned();
        let sha = res["candidate_sha256"].as_str().unwrap().to_owned();

        // Identical request_id + payload replays cached response.
        let replay = state.handle_request(&ctx, Some(&root), &apply_req);
        assert_eq!(replay, resp);

        // Same request_id with different payload is rejected as IDEMPOTENCY_CONFLICT.
        let mut conflicting = apply_req.clone();
        conflicting.params = json!({"preset": "web-server"});
        let conflict_resp = state.handle_request(&ctx, Some(&root), &conflicting);
        assert!(!conflict_resp.ok);
        assert_eq!(conflict_resp.error.unwrap().code, "IDEMPOTENCY_CONFLICT");

        // Confirm promotes head to revision 1.
        let confirm_req = RequestEnvelope::new(
            Method::PolicyConfirm,
            json!({"transaction_id": tx_id, "candidate_sha256": sha}),
        );
        let confirm_resp = state.handle_request(&ctx, Some(&root), &confirm_req);
        assert!(confirm_resp.ok, "confirm failed: {confirm_resp:?}");
        assert_eq!(state.current_revision(), PolicyRevisionId::new(1));
        assert_eq!(state.current_policy().default_input, DefaultInput::Drop);
        assert!(state.store().audit_count().unwrap() >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_ufw_blocks_enforcing_apply() {
        let (mut state, runner, probe, clock, dir) = test_env("ufw");
        runner.on("/usr/sbin/ufw status", FakeResponse::ok("Status: active\n"));
        let timer = OkTimer;
        let ctx = DaemonContext {
            runner: &runner,
            probe: &probe,
            timer: &timer,
            clock: &clock,
        };
        let root = PeerCredentials::new(0, 0, vec![]);
        let req = RequestEnvelope::new(Method::ProfileApply, json!({"preset": "web-server"}));
        let resp = state.handle_request(&ctx, Some(&root), &req);
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, "EXTERNAL_FIREWALL_OWNER_ACTIVE");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detector_batch_persists_events_and_bans() {
        let (mut state, runner, probe, clock, dir) = test_env("det");
        let timer = OkTimer;
        let ctx = DaemonContext {
            runner: &runner,
            probe: &probe,
            timer: &timer,
            clock: &clock,
        };
        let mut records = Vec::new();
        for i in 0..5u16 {
            records.push(RawLogRecord {
                origin_source: "journald".to_owned(),
                line: format!(
                    "2026-12-11T12:00:0{i}+00:00 srv sshd[1]: Failed password for root from 203.0.113.99 port {} ssh2",
                    50000 + i
                ),
            });
        }
        let bans = state
            .ingest_detector_batch(
                &ctx,
                "journald",
                &LogBatch {
                    records,
                    next_cursor: None,
                    gap_detected: false,
                },
            )
            .expect("ingest");
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].source_ip, "203.0.113.99");
        assert_eq!(state.store().list_active_bans(10).unwrap().len(), 1);
        assert_eq!(state.store().recent_security_events(10).unwrap().len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_can_toggle_auto_update_and_viewer_is_rejected() {
        let (mut state, runner, probe, clock, dir) = test_env("upd");
        let cfg_file = dir.join("updater.json");
        state.config.updater_config_path = Some(cfg_file.clone());
        state.config.manage_updater_timer = true;
        runner.on(
            "/usr/bin/systemctl enable --now fwguard-updater.timer",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl disable --now fwguard-updater.timer",
            FakeResponse::ok(""),
        );
        runner.on(
            "/usr/bin/systemctl is-active fwguard-updater.timer",
            FakeResponse::ok("active\n"),
        );

        let timer = OkTimer;
        let ctx = DaemonContext {
            runner: &runner,
            probe: &probe,
            timer: &timer,
            clock: &clock,
        };
        let viewer = PeerCredentials::new(1000, 1000, vec![]);
        let admin = PeerCredentials::new(0, 0, vec![]);

        // Viewer cannot toggle auto-update.
        let denied = state.handle_request(
            &ctx,
            Some(&viewer),
            &RequestEnvelope::new(
                Method::UpdateConfigure,
                json!({"auto_update_enabled": true}),
            ),
        );
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, "FORBIDDEN");

        // Admin enables auto-update -> persisted to disk & SQLite, systemd timer started.
        let on_resp = state.handle_request(
            &ctx,
            Some(&admin),
            &RequestEnvelope::new(
                Method::UpdateConfigure,
                json!({"auto_update_enabled": true}),
            ),
        );
        assert!(on_resp.ok, "enable failed: {on_resp:?}");
        assert_eq!(
            on_resp.result.as_ref().unwrap()["auto_update_enabled"],
            true
        );
        assert!(cfg_file.is_file());

        // Admin disables auto-update.
        let off_resp = state.handle_request(
            &ctx,
            Some(&admin),
            &RequestEnvelope::new(
                Method::UpdateConfigure,
                json!({"auto_update_enabled": false}),
            ),
        );
        assert!(off_resp.ok, "disable failed: {off_resp:?}");
        assert_eq!(off_resp.result.unwrap()["auto_update_enabled"], false);
        assert!(runner
            .calls()
            .iter()
            .any(|c| c.contains("enable --now fwguard-updater.timer")));
        assert!(runner
            .calls()
            .iter()
            .any(|c| c.contains("disable --now fwguard-updater.timer")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
