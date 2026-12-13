//! End-to-end OpenSSH attack-wave detection, exemption, memory-bound and nft compilation tests.

use chrono::{Duration, SecondsFormat, TimeZone, Utc};
use fw_core::addr::parse_cidr;
use fw_detectors::{
    proposal_to_ip_entry, BlockReasonCode, DetectorConfig, DetectorDecision, ExemptionReasonCode,
    ExemptionSet, FixtureLogSource, LogSource, SshDetector, MAX_TRACKED_IPS,
};
use fw_nft::compile::{compile_timed, TableState, TimedCompileInput};
use fw_policy::presets::{build_preset, PresetContext, PresetId};

fn t0() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 11, 12, 0, 0)
        .single()
        .unwrap()
}

fn fmt(ts: chrono::DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[test]
fn simulates_real_4_minute_vps_attack_wave_and_compiles_timed_nft_sets() {
    let mut lines = Vec::new();
    let base = t0();

    // 1) IPv4 brute-force bot (5 attempts + PAM duplicate lines)
    for i in 0..5u16 {
        let ts = fmt(base + Duration::seconds(i64::from(i) * 10));
        lines.push(format!(
            "{ts} srv2253247 sshd[100]: Invalid user root from 203.0.113.10 port {}",
            51000 + i
        ));
        // Duplicate same second + port (should count once!)
        lines.push(format!(
            "{ts} srv2253247 sshd[100]: Failed password for invalid user root from 203.0.113.10 port {} ssh2",
            51000 + i
        ));
        lines.push(format!(
            "{ts} srv2253247 sshd[100]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.10"
        ));
    }

    // 2) IPv6 invalid-user flood bot (5 attempts)
    for i in 0..5u16 {
        let ts = fmt(base + Duration::seconds(60 + i64::from(i) * 5));
        lines.push(format!(
            "{ts} srv2253247 sshd-session[200]: Invalid user ubuntu from 2001:db8:bad::77 port {}",
            52000 + i
        ));
    }

    // 3) Admin mistypes password 6 times from active management IP -> MUST BE EXEMPTED!
    for i in 0..6u16 {
        let ts = fmt(base + Duration::seconds(100 + i64::from(i) * 3));
        lines.push(format!(
            "{ts} srv2253247 sshd[300]: Failed password for mmdrza from 213.134.12.26 port {} ssh2",
            53000 + i
        ));
    }

    // 4) Benign Ubuntu 24.04 lines (accepted login + normal close)
    lines.push(format!(
        "{} srv2253247 sshd[301]: Accepted publickey for mmdrza from 213.134.12.26 port 62533 ssh2",
        fmt(base + Duration::seconds(130))
    ));
    lines.push(format!(
        "{} srv2253247 sshd[302]: Connection closed by 198.51.100.42 port 53426",
        fmt(base + Duration::seconds(131))
    ));

    let mut source = FixtureLogSource::new(lines);
    let batch = source.poll(200).expect("poll");

    let exemptions = ExemptionSet {
        protected_peers: vec![parse_cidr("213.134.12.26").expect("admin")],
        ignore_entries: Vec::new(),
    };
    let mut detector = SshDetector::new(DetectorConfig::default(), exemptions);

    let now = base + Duration::seconds(140);
    let mut proposals = Vec::new();
    let mut admin_exemptions = 0usize;

    for record in &batch.records {
        if let Some((_, decision)) = detector.ingest_line(&record.line, &record.origin_source, now)
        {
            match decision {
                DetectorDecision::ProposedBan(p) => proposals.push(p),
                DetectorDecision::Exempted {
                    reason: ExemptionReasonCode::ProtectedManagementPeer,
                    ..
                } => admin_exemptions += 1,
                _ => {}
            }
        }
    }

    assert_eq!(
        proposals.len(),
        2,
        "expected exactly 1 IPv4 + 1 IPv6 proposal"
    );
    assert_eq!(admin_exemptions, 6);
    assert_eq!(detector.metrics().duplicates_dropped, 5);

    // Every emitted proposal uses a pure snake_case language-agnostic code.
    for p in &proposals {
        assert!(!p.reason_code.as_str().contains(' '));
        assert!(p
            .reason_code
            .as_str()
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_'));
    }
    assert!(proposals
        .iter()
        .any(|p| p.source_ip.to_string() == "203.0.113.10"
            && p.reason_code == BlockReasonCode::SshInvalidUserFlood));
    assert!(proposals
        .iter()
        .any(|p| p.source_ip.to_string() == "2001:db8:bad::77"
            && p.reason_code == BlockReasonCode::SshInvalidUserFlood));

    // Merge proposals into ssh-shield preset and compile timed nftables batch.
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
    for p in &proposals {
        doc.ip_entries.push(proposal_to_ip_entry(p));
    }

    let compiled = compile_timed(TimedCompileInput {
        policy: &doc,
        table_state: TableState::Absent,
        now_utc: now,
    })
    .expect("compile_timed");
    assert!(compiled.text.contains("203.0.113.10 timeout 900s"));
    assert!(compiled.text.contains("2001:db8:bad::77 timeout 900s"));
    assert!(compiled.text.contains("ip saddr @fwg_temp4 counter drop"));
    assert!(compiled.text.contains("ip6 saddr @fwg_temp6 counter drop"));
    assert!(!compiled.text.contains("213.134.12.26 timeout"));
}

#[test]
fn sliding_window_memory_remains_strictly_bounded_under_ip_flood() {
    let mut detector = SshDetector::new(DetectorConfig::default(), ExemptionSet::default());
    let base = t0();
    for i in 0..(MAX_TRACKED_IPS + 25) {
        let a = ((i >> 16) & 0xff) as u8;
        let b = ((i >> 8) & 0xff) as u8;
        let c = (i & 0xff) as u8;
        let ts = base + Duration::milliseconds(i as i64);
        let line = format!(
            "{} srv sshd[1]: Failed password for root from 10.{a}.{b}.{c} port 40000 ssh2",
            fmt(ts)
        );
        let _ = detector.ingest_line(&line, "fixture", ts);
    }
    assert!(
        detector.metrics().tracked_ips <= MAX_TRACKED_IPS,
        "tracked IPs exceeded cap: {}",
        detector.metrics().tracked_ips
    );
}
