//! Memory-bounded sliding window, deduplication, repeat escalation and exemptions.
//!
//! Default profile is [`SensitivityProfile::Balanced`]: 5 distinct SSH failures
//! inside 5 minutes trigger a 15-minute temporary ban, escalating on repeat
//! offenses within 24 hours (15m -> 1h -> 4h -> 24h cap).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use fw_core::addr::{normalize_mapped, IpNetValue};
use fw_core::domain::{EntrySource, IpEntryAction};
use fw_core::ids::EntryId;
use fw_core::redact::RedactedString;
use fw_policy::model::{EntryScope, IpEntry};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::event::{
    AuthOutcome, BlockProposal, BlockReasonCode, Confidence, DetectorDecision, DetectorMetrics,
    ExemptionReasonCode, SecurityEvent,
};
use crate::ssh::{parse_openssh_line, OPENSSH_PARSER_ID};

/// Maximum distinct source IPs retained concurrently in the sliding window.
pub const MAX_TRACKED_IPS: usize = 10_000;
/// Maximum recent deduplication fingerprints retained.
pub const MAX_DEDUP_ENTRIES: usize = 16_384;

/// Curated beginner-friendly detector sensitivity presets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityProfile {
    /// Conservative threshold for shared/noisy offices: 8 failures / 5m -> 10m ban.
    Relaxed,
    /// Recommended default for public VPS servers: 5 failures / 5m -> 15m ban.
    #[default]
    Balanced,
    /// Aggressive defense for high-value servers: 3 failures / 5m -> 30m ban.
    Strict,
}

impl SensitivityProfile {
    /// Stable machine token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::Balanced => "balanced",
            Self::Strict => "strict",
        }
    }

    /// Materialize default thresholds for this sensitivity profile.
    pub const fn config(self) -> DetectorConfig {
        match self {
            Self::Relaxed => DetectorConfig {
                enabled: true,
                profile: Self::Relaxed,
                max_failures: 8,
                window_seconds: 300,
                ban_seconds: 600,
                max_ban_seconds: 14_400,
                cooldown_seconds: 60,
                repeat_window_seconds: 86_400,
            },
            Self::Balanced => DetectorConfig {
                enabled: true,
                profile: Self::Balanced,
                max_failures: 5,
                window_seconds: 300,
                ban_seconds: 900,
                max_ban_seconds: 86_400,
                cooldown_seconds: 60,
                repeat_window_seconds: 86_400,
            },
            Self::Strict => DetectorConfig {
                enabled: true,
                profile: Self::Strict,
                max_failures: 3,
                window_seconds: 300,
                ban_seconds: 1_800,
                max_ban_seconds: 86_400,
                cooldown_seconds: 60,
                repeat_window_seconds: 86_400,
            },
        }
    }
}

/// Typed detector threshold configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorConfig {
    /// Whether this detector actively proposes temporary bans.
    pub enabled: bool,
    /// Active preset identifier.
    pub profile: SensitivityProfile,
    /// Minimum distinct failures inside `window_seconds` before proposing a ban.
    pub max_failures: u32,
    /// Sliding observation window in seconds.
    pub window_seconds: u64,
    /// Base temporary ban duration in seconds for first offense.
    pub ban_seconds: u64,
    /// Upper bound on escalated temporary ban duration in seconds.
    pub max_ban_seconds: u64,
    /// Post-proposal cooldown to suppress duplicate ban proposals for the same IP.
    pub cooldown_seconds: u64,
    /// Lookback period for counting repeat offenses.
    pub repeat_window_seconds: u64,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        SensitivityProfile::Balanced.config()
    }
}

/// Protected and ignored address sets exempt from automatic banning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExemptionSet {
    /// Active SSH management peers and configured emergency admin CIDRs.
    pub protected_peers: Vec<IpNetValue>,
    /// Explicit policy `ignore` entries (exempt from detector, NOT packet-filter allow).
    pub ignore_entries: Vec<IpNetValue>,
}

impl ExemptionSet {
    /// Check whether `ip` must be exempted from automatic blocking.
    pub fn check(&self, ip: IpAddr) -> Option<ExemptionReasonCode> {
        let ip = normalize_mapped(ip);
        if ip.is_loopback() {
            return Some(ExemptionReasonCode::Loopback);
        }
        if self.protected_peers.iter().any(|net| net.contains(ip)) {
            return Some(ExemptionReasonCode::ProtectedManagementPeer);
        }
        if self.ignore_entries.iter().any(|net| net.contains(ip)) {
            return Some(ExemptionReasonCode::PolicyIgnoreEntry);
        }
        None
    }
}

#[derive(Debug, Clone)]
struct IpWindowState {
    failures: VecDeque<(DateTime<Utc>, AuthOutcome)>,
    offense_count: u32,
    last_offense_at: Option<DateTime<Utc>>,
    cooldown_until: Option<DateTime<Utc>>,
    last_seen_at: DateTime<Utc>,
}

/// Stateful, memory-bounded SSH brute-force detector.
#[derive(Debug)]
pub struct SshDetector {
    config: DetectorConfig,
    exemptions: ExemptionSet,
    tracked: HashMap<IpAddr, IpWindowState>,
    dedup_set: HashSet<String>,
    dedup_order: VecDeque<String>,
    metrics: DetectorMetrics,
}

impl SshDetector {
    /// Create a detector with the given configuration and exemption sets.
    pub fn new(config: DetectorConfig, exemptions: ExemptionSet) -> Self {
        Self {
            config,
            exemptions,
            tracked: HashMap::new(),
            dedup_set: HashSet::new(),
            dedup_order: VecDeque::new(),
            metrics: DetectorMetrics::default(),
        }
    }

    /// Borrow current detector configuration.
    pub const fn config(&self) -> &DetectorConfig {
        &self.config
    }

    /// Update detector configuration cleanly without clearing repeat history.
    pub fn set_config(&mut self, config: DetectorConfig) {
        self.config = config;
    }

    /// Replace the active exemption sets (e.g. when SSH sessions or policy change).
    pub fn set_exemptions(&mut self, exemptions: ExemptionSet) {
        self.exemptions = exemptions;
    }

    /// Borrow current explainability/health metrics.
    pub fn metrics(&self) -> DetectorMetrics {
        let mut snapshot = self.metrics.clone();
        snapshot.tracked_ips = self.tracked.len();
        snapshot
    }

    /// Parse and process one raw log line in one call.
    pub fn ingest_line(
        &mut self,
        line: &str,
        origin_source: &str,
        now_utc: DateTime<Utc>,
    ) -> Option<(SecurityEvent, DetectorDecision)> {
        self.metrics.lines_scanned = self.metrics.lines_scanned.saturating_add(1);
        let Some(event) = parse_openssh_line(line, origin_source, now_utc) else {
            self.metrics.lines_ignored = self.metrics.lines_ignored.saturating_add(1);
            return None;
        };
        self.metrics.events_matched = self.metrics.events_matched.saturating_add(1);
        let decision = self.process_event(&event, now_utc);
        Some((event, decision))
    }

    /// Process a normalized [`SecurityEvent`] through deduplication, exemptions
    /// and the sliding-window threshold engine.
    pub fn process_event(
        &mut self,
        event: &SecurityEvent,
        now_utc: DateTime<Utc>,
    ) -> DetectorDecision {
        if !self.config.enabled
            || !event.outcome.is_failure()
            || event.confidence < Confidence::Medium
        {
            return DetectorDecision::Informational;
        }

        // Deduplicate PAM/sshd multi-line logging of one login attempt.
        if !self.record_fingerprint(&event.fingerprint) {
            self.metrics.duplicates_dropped = self.metrics.duplicates_dropped.saturating_add(1);
            return DetectorDecision::Duplicate;
        }

        let source_ip = normalize_mapped(event.source_ip);

        // Mandatory safety check: protected management peers, loopback and ignore
        // entries can NEVER be auto-banned.
        if let Some(reason) = self.exemptions.check(source_ip) {
            self.metrics.exempted_events = self.metrics.exempted_events.saturating_add(1);
            return DetectorDecision::Exempted { source_ip, reason };
        }

        self.ensure_capacity_for(source_ip);

        let window_cutoff = now_utc - Duration::seconds(self.config.window_seconds as i64);
        let repeat_cutoff = now_utc - Duration::seconds(self.config.repeat_window_seconds as i64);

        let entry = self
            .tracked
            .entry(source_ip)
            .or_insert_with(|| IpWindowState {
                failures: VecDeque::new(),
                offense_count: 0,
                last_offense_at: None,
                cooldown_until: None,
                last_seen_at: now_utc,
            });

        entry.last_seen_at = now_utc;

        // Suppress repeated proposals during cooldown.
        if let Some(until) = entry.cooldown_until {
            if now_utc < until {
                return DetectorDecision::Cooldown {
                    source_ip,
                    cooldown_until_utc: until,
                };
            }
        }

        // Reset repeat-offense level if the previous offense aged out.
        if let Some(last_offense) = entry.last_offense_at {
            if last_offense < repeat_cutoff {
                entry.offense_count = 0;
            }
        }

        // Evict stale failures outside the sliding window.
        while let Some((ts, _)) = entry.failures.front() {
            if *ts < window_cutoff {
                entry.failures.pop_front();
            } else {
                break;
            }
        }

        let event_time = if event.occurred_at_utc > now_utc {
            now_utc
        } else {
            event.occurred_at_utc
        };
        if event_time >= window_cutoff {
            entry.failures.push_back((event_time, event.outcome));
        }

        let count = entry.failures.len() as u32;
        if count < self.config.max_failures {
            return DetectorDecision::Counted {
                source_ip,
                failures_in_window: count,
                threshold: self.config.max_failures,
            };
        }

        // Threshold reached -> compute escalated temporary ban duration.
        let invalid_only = entry
            .failures
            .iter()
            .all(|(_, outcome)| *outcome == AuthOutcome::InvalidUser);
        entry.offense_count = entry.offense_count.saturating_add(1);
        let offense_level = entry.offense_count;
        let ban_seconds = escalated_ban_seconds(
            self.config.ban_seconds,
            self.config.max_ban_seconds,
            offense_level,
        );
        let reason_code = if offense_level > 1 {
            BlockReasonCode::SshRepeatOffender
        } else if invalid_only {
            BlockReasonCode::SshInvalidUserFlood
        } else {
            BlockReasonCode::SshBruteForce
        };

        entry.failures.clear();
        entry.last_offense_at = Some(now_utc);
        entry.cooldown_until =
            Some(now_utc + Duration::seconds(self.config.cooldown_seconds as i64));

        let proposal = BlockProposal {
            proposal_id: Uuid::new_v4(),
            parser_id: OPENSSH_PARSER_ID.to_owned(),
            source_ip,
            reason_code,
            failure_count: count,
            window_seconds: self.config.window_seconds,
            ban_seconds,
            offense_level,
            confidence: event.confidence,
            proposed_at_utc: now_utc,
            expires_at_utc: now_utc + Duration::seconds(ban_seconds as i64),
        };
        self.metrics.proposals_emitted = self.metrics.proposals_emitted.saturating_add(1);
        DetectorDecision::ProposedBan(proposal)
    }

    fn record_fingerprint(&mut self, fingerprint: &str) -> bool {
        if self.dedup_set.contains(fingerprint) {
            return false;
        }
        while self.dedup_set.len() >= MAX_DEDUP_ENTRIES {
            if let Some(oldest) = self.dedup_order.pop_front() {
                self.dedup_set.remove(&oldest);
            } else {
                break;
            }
        }
        let owned = fingerprint.to_owned();
        self.dedup_set.insert(owned.clone());
        self.dedup_order.push_back(owned);
        true
    }

    fn ensure_capacity_for(&mut self, ip: IpAddr) {
        if self.tracked.contains_key(&ip) || self.tracked.len() < MAX_TRACKED_IPS {
            return;
        }
        if let Some(oldest_ip) = self
            .tracked
            .iter()
            .min_by_key(|(_, state)| state.last_seen_at)
            .map(|(addr, _)| *addr)
        {
            self.tracked.remove(&oldest_ip);
        }
    }
}

/// Escalate ban duration conservatively on repeat offenses: `1x -> 4x -> 16x -> cap`.
fn escalated_ban_seconds(base: u64, cap: u64, offense_level: u32) -> u64 {
    let shift = offense_level.saturating_sub(1).min(4) * 2;
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    base.saturating_mul(multiplier).min(cap)
}

/// Convert a typed [`BlockProposal`] into a language-agnostic [`IpEntry`]
/// ready to be merged into a [`fw_policy::PolicyDocument`] and compiled into
/// `fwg_temp4`/`fwg_temp6` kernel timeout sets.
pub fn proposal_to_ip_entry(proposal: &BlockProposal) -> IpEntry {
    let id_key = format!(
        "fwguard:detector:{}:{}:{}",
        proposal.parser_id, proposal.source_ip, proposal.proposal_id
    );
    IpEntry {
        id: EntryId::from_uuid(Uuid::new_v5(&Uuid::NAMESPACE_OID, id_key.as_bytes())),
        network: IpNetValue::host(proposal.source_ip),
        action: IpEntryAction::Block,
        scope: EntryScope::Input,
        source: EntrySource::Detector,
        source_reference: Some(format!("detector:{}", proposal.parser_id)),
        reason: RedactedString::comment(proposal.reason_code.as_str()),
        expires_at_utc: Some(
            proposal
                .expires_at_utc
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        protected: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use fw_core::addr::parse_cidr;
    use fw_nft::compile::{compile_timed, TableState, TimedCompileInput};
    use fw_policy::presets::{build_preset, PresetContext, PresetId};

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
            .single()
            .unwrap()
    }

    fn failed_line(ip: &str, port: u16, ts: DateTime<Utc>) -> String {
        format!(
            "{} srv sshd[100]: Failed password for root from {ip} port {port} ssh2",
            ts.to_rfc3339_opts(SecondsFormat::Secs, true)
        )
    }

    #[test]
    fn balanced_profile_bans_on_fifth_failure_and_escalates_on_repeat() {
        let mut detector = SshDetector::new(DetectorConfig::default(), ExemptionSet::default());
        assert_eq!(detector.config().profile, SensitivityProfile::Balanced);
        assert_eq!(detector.config().max_failures, 5);
        assert_eq!(detector.config().ban_seconds, 900);

        // First 4 failures -> Counted, no ban yet.
        for i in 0..4u16 {
            let ts = t0() + Duration::seconds(i64::from(i) * 5);
            let (_, decision) = detector
                .ingest_line(&failed_line("203.0.113.50", 50000 + i, ts), "journald", ts)
                .expect("matched");
            assert!(matches!(
                decision,
                DetectorDecision::Counted {
                    failures_in_window,
                    threshold: 5,
                    ..
                } if failures_in_window == u32::from(i) + 1
            ));
        }

        // 5th failure -> ProposedBan for 900s (15m).
        let ts5 = t0() + Duration::seconds(25);
        let (_, decision) = detector
            .ingest_line(&failed_line("203.0.113.50", 50005, ts5), "journald", ts5)
            .expect("matched");
        let proposal = match decision {
            DetectorDecision::ProposedBan(p) => p,
            other => panic!("expected ProposedBan, got {other:?}"),
        };
        assert_eq!(proposal.ban_seconds, 900);
        assert_eq!(proposal.offense_level, 1);
        assert_eq!(proposal.reason_code, BlockReasonCode::SshBruteForce);

        // Immediate extra failure during 60s cooldown -> Cooldown (suppressed).
        let ts6 = ts5 + Duration::seconds(10);
        let (_, cd) = detector
            .ingest_line(&failed_line("203.0.113.50", 50006, ts6), "journald", ts6)
            .expect("matched");
        assert!(matches!(cd, DetectorDecision::Cooldown { .. }));

        // Second wave after cooldown -> escalates to 3600s (1h) as SshRepeatOffender!
        let wave2_start = ts5 + Duration::seconds(120);
        let mut second_proposal = None;
        for i in 0..5u16 {
            let ts = wave2_start + Duration::seconds(i64::from(i) * 5);
            let (_, d) = detector
                .ingest_line(&failed_line("203.0.113.50", 51000 + i, ts), "journald", ts)
                .expect("matched");
            if let DetectorDecision::ProposedBan(p) = d {
                second_proposal = Some(p);
            }
        }
        let p2 = second_proposal.expect("second offense proposal");
        assert_eq!(p2.offense_level, 2);
        assert_eq!(p2.ban_seconds, 3600);
        assert_eq!(p2.reason_code, BlockReasonCode::SshRepeatOffender);
    }

    #[test]
    fn protected_management_peer_loopback_and_ignore_are_never_banned() {
        let exemptions = ExemptionSet {
            protected_peers: vec![parse_cidr("213.134.12.26").expect("admin")],
            ignore_entries: vec![parse_cidr("192.0.2.0/24").expect("office")],
        };
        let mut detector = SshDetector::new(SensitivityProfile::Strict.config(), exemptions);

        for (ip, expected) in [
            ("127.0.0.1", ExemptionReasonCode::Loopback),
            ("::1", ExemptionReasonCode::Loopback),
            (
                "213.134.12.26",
                ExemptionReasonCode::ProtectedManagementPeer,
            ),
            ("192.0.2.44", ExemptionReasonCode::PolicyIgnoreEntry),
        ] {
            for i in 0..10u16 {
                let ts = t0() + Duration::seconds(i64::from(i) * 2);
                let (_, decision) = detector
                    .ingest_line(&failed_line(ip, 40000 + i, ts), "journald", ts)
                    .expect("matched");
                assert_eq!(
                    decision,
                    DetectorDecision::Exempted {
                        source_ip: ip.parse().unwrap(),
                        reason: expected,
                    }
                );
            }
        }
        assert_eq!(detector.metrics().proposals_emitted, 0);
    }

    #[test]
    fn duplicate_invalid_user_and_failed_password_counts_once() {
        let mut detector =
            SshDetector::new(SensitivityProfile::Strict.config(), ExemptionSet::default());
        let ts = t0();
        let l1 = format!(
            "{} srv sshd[1]: Invalid user ghost from 203.0.113.90 port 55555",
            ts.to_rfc3339_opts(SecondsFormat::Secs, true)
        );
        let l2 = format!(
            "{} srv sshd[1]: Failed password for invalid user ghost from 203.0.113.90 port 55555 ssh2",
            ts.to_rfc3339_opts(SecondsFormat::Secs, true)
        );
        let (_, d1) = detector.ingest_line(&l1, "journald", ts).unwrap();
        let (_, d2) = detector.ingest_line(&l2, "journald", ts).unwrap();
        assert!(matches!(
            d1,
            DetectorDecision::Counted {
                failures_in_window: 1,
                ..
            }
        ));
        assert_eq!(d2, DetectorDecision::Duplicate);
        assert_eq!(detector.metrics().duplicates_dropped, 1);
    }

    #[test]
    fn proposal_converts_cleanly_into_timed_nft_temp_set() {
        let mut detector =
            SshDetector::new(SensitivityProfile::Strict.config(), ExemptionSet::default());
        let mut proposal = None;
        for i in 0..3u16 {
            let ts = t0() + Duration::seconds(i64::from(i) * 2);
            if let Some((_, DetectorDecision::ProposedBan(p))) =
                detector.ingest_line(&failed_line("203.0.113.66", 45000 + i, ts), "journald", ts)
            {
                proposal = Some(p);
            }
        }
        let proposal = proposal.expect("proposal");
        let entry = proposal_to_ip_entry(&proposal);
        assert_eq!(entry.reason.as_str(), "ssh_brute_force");

        let mut doc = build_preset(
            PresetId::SshShield,
            &PresetContext {
                ssh_ports: vec![9631],
                protected_peers: vec![parse_cidr("213.134.12.26").unwrap()],
                restrict_ssh_to_protected_peers: false,
                ..PresetContext::default()
            },
        )
        .expect("preset");
        doc.ip_entries.push(entry);

        let compiled = compile_timed(TimedCompileInput {
            policy: &doc,
            table_state: TableState::Absent,
            now_utc: t0() + Duration::seconds(10),
        })
        .expect("compile_timed");
        assert!(compiled.text.contains("203.0.113.66 timeout 1794s"));
        assert!(compiled.text.contains("ip saddr @fwg_temp4 counter drop"));
    }
}
