//! Live inbound traffic, kernel firewall packet log, and active connection collector.
//!
//! Combines three read-only Linux telemetry sources without mutating host firewalls:
//! 1. Kernel netfilter/UFW/FWGuard packet logs (`journalctl -k -o short-iso`).
//! 2. Active remote network connections (`ss -H -tnp`).
//! 3. Persisted OpenSSH intrusion events from SQLite (`security_event`).

use std::path::Path;

use chrono::{DateTime, Utc};
use fw_core::clock::rfc3339;
use fw_platform::discovery::SS_PATHS;
use fw_platform::runner::CommandRunner;
use fw_platform::ss::parse_ss;
use fw_store::detector::StoredSecurityEvent;
use serde::{Deserialize, Serialize};

const JOURNALCTL_PATHS: &[&str] = &["/usr/bin/journalctl", "/bin/journalctl"];

/// One structured live traffic log record returned over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficEntry {
    /// RFC 3339 UTC timestamp.
    pub at_utc: String,
    /// Remote source IPv4 or IPv6 address.
    pub source_ip: String,
    /// Remote source port, when available.
    pub source_port: Option<u16>,
    /// Local destination IP address, when available.
    pub dest_ip: Option<String>,
    /// Local destination port, when available.
    pub dest_port: Option<u16>,
    /// Transport protocol (`TCP`, `UDP`, `ICMP`, `ICMPV6`).
    pub protocol: String,
    /// Network interface (e.g. `eth0`), when available.
    pub interface: Option<String>,
    /// Machine-readable verdict (`blocked`, `allowed`, `active`, `auth_fail`, `auth_ok`).
    pub verdict: String,
    /// Origin telemetry layer (`kernel_fw`, `live_socket`, `ssh_shield`).
    pub source_layer: String,
    /// Concise technical detail (TCP flags, process name, or account hint).
    pub detail: String,
}

/// Collect unified live traffic logs from kernel firewall logs, active sockets,
/// and persisted SSH Shield events, sorted newest-first.
pub fn collect_live_traffic(
    runner: &dyn CommandRunner,
    ssh_events: &[StoredSecurityEvent],
    now: DateTime<Utc>,
    limit: usize,
) -> Vec<TrafficEntry> {
    let cap = limit.clamp(10, 500);
    let mut entries = Vec::with_capacity(cap);

    // 1) Kernel firewall packet logs (`journalctl -k -o short-iso`)
    // Reverse parsed lines before timestamp sorting so equal-second packets
    // preserve newest-first order (journalctl prints oldest-to-newest).
    let k_arg = (cap * 2).min(1000).to_string();
    for program in JOURNALCTL_PATHS {
        if let Ok(out) = runner.run(
            Path::new(program),
            &["-k", "--no-pager", "-o", "short-iso", "-n", &k_arg],
        ) {
            if out.success() {
                let mut kernel_entries: Vec<TrafficEntry> = out
                    .stdout
                    .lines()
                    .filter_map(parse_kernel_fw_line)
                    .collect();
                kernel_entries.reverse();
                entries.extend(kernel_entries);
                break;
            }
        }
    }

    // 2) Active remote TCP connections (`ss -H -tnp`)
    let now_iso = rfc3339(now);
    for program in SS_PATHS {
        if let Ok(out) = runner.run(Path::new(program), &["-H", "-tnp"]) {
            if out.success() {
                for sock in parse_ss(&out.stdout) {
                    if sock.state != "ESTAB" && sock.state != "SYN-RECV" {
                        continue;
                    }
                    let peer_ip = sock.peer.address.trim();
                    if peer_ip.is_empty()
                        || peer_ip == "127.0.0.1"
                        || peer_ip == "::1"
                        || peer_ip == "*"
                    {
                        continue;
                    }
                    let proc_name = sock
                        .process
                        .as_ref()
                        .map(|p| p.name.as_str())
                        .unwrap_or("socket");
                    entries.push(TrafficEntry {
                        at_utc: now_iso.clone(),
                        source_ip: peer_ip.to_owned(),
                        source_port: sock.peer.port,
                        dest_ip: Some(sock.local.address),
                        dest_port: sock.local.port,
                        protocol: "TCP".to_owned(),
                        interface: None,
                        verdict: "active".to_owned(),
                        source_layer: "live_socket".to_owned(),
                        detail: format!("{} ({})", proc_name, sock.state),
                    });
                }
                break;
            }
        }
    }

    // 3) Persisted SSH Shield auth events
    for ev in ssh_events.iter().take(cap) {
        let verdict = if ev.outcome == "accepted_auth" {
            "auth_ok"
        } else if ev.decision == "proposed_ban" {
            "blocked"
        } else {
            "auth_fail"
        };
        let detail = match &ev.account_hint {
            Some(user) if !user.is_empty() => format!("{} (user={})", ev.outcome, user),
            _ => ev.outcome.clone(),
        };
        entries.push(TrafficEntry {
            at_utc: ev.occurred_at_utc.clone(),
            source_ip: ev.source_ip.clone(),
            source_port: ev.remote_port,
            dest_ip: None,
            dest_port: None,
            protocol: "TCP".to_owned(),
            interface: None,
            verdict: verdict.to_owned(),
            source_layer: "ssh_shield".to_owned(),
            detail,
        });
    }

    entries.sort_by(|a, b| b.at_utc.cmp(&a.at_utc));
    entries.truncate(cap);
    entries
}

/// Parse one Linux kernel netfilter/UFW/FWGuard log line (`O(n)`, zero regex).
///
/// Supports `journalctl -k -o short-iso` lines such as:
/// `2026-12-11T16:13:44+00:00 host kernel: [UFW BLOCK] IN=eth0 OUT= ... SRC=194.88.98.106 DST=2.25.126.79 ... PROTO=TCP SPT=53448 DPT=65247 ... SYN`
pub fn parse_kernel_fw_line(line: &str) -> Option<TrafficEntry> {
    let line = line.trim();
    if line.is_empty() || !line.contains("SRC=") || !line.contains("PROTO=") {
        return None;
    }

    let mut tokens = line.split_whitespace();
    let ts_raw = tokens.next()?;
    let at_utc = normalize_iso_timestamp(ts_raw)?;

    let upper = line.to_ascii_uppercase();
    let verdict = if upper.contains("BLOCK") || upper.contains("DROP") || upper.contains("REJECT") {
        "blocked"
    } else if upper.contains("ALLOW") || upper.contains("ACCEPT") {
        "allowed"
    } else {
        "blocked"
    };

    let mut iface: Option<String> = None;
    let mut src_ip: Option<String> = None;
    let mut dst_ip: Option<String> = None;
    let mut proto: Option<String> = None;
    let mut spt: Option<u16> = None;
    let mut dpt: Option<u16> = None;
    let mut flags: Vec<&str> = Vec::new();
    let mut ttl: Option<&str> = None;

    for tok in tokens {
        if let Some(v) = tok.strip_prefix("IN=") {
            if !v.is_empty() {
                iface = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("SRC=") {
            if !v.is_empty() {
                src_ip = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("DST=") {
            if !v.is_empty() {
                dst_ip = Some(v.to_owned());
            }
        } else if let Some(v) = tok.strip_prefix("PROTO=") {
            if !v.is_empty() {
                proto = Some(v.to_ascii_uppercase());
            }
        } else if let Some(v) = tok.strip_prefix("SPT=") {
            spt = v.parse::<u16>().ok();
        } else if let Some(v) = tok.strip_prefix("DPT=") {
            dpt = v.parse::<u16>().ok();
        } else if let Some(v) = tok.strip_prefix("TTL=") {
            ttl = Some(v);
        } else if matches!(tok, "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG") {
            flags.push(tok);
        }
    }

    let source_ip = src_ip?;
    let protocol = proto.unwrap_or_else(|| "IP".to_owned());

    let mut detail_parts = Vec::new();
    if upper.contains("[UFW ") {
        detail_parts.push("UFW".to_owned());
    } else if upper.contains("FWGUARD") {
        detail_parts.push("FWGuard".to_owned());
    }
    if let Some(ref i) = iface {
        detail_parts.push(format!("IN={i}"));
    }
    if !flags.is_empty() {
        detail_parts.push(flags.join(","));
    }
    if let Some(t) = ttl {
        detail_parts.push(format!("TTL={t}"));
    }

    Some(TrafficEntry {
        at_utc,
        source_ip,
        source_port: spt,
        dest_ip: dst_ip,
        dest_port: dpt,
        protocol,
        interface: iface,
        verdict: verdict.to_owned(),
        source_layer: "kernel_fw".to_owned(),
        detail: detail_parts.join(" · "),
    })
}

fn normalize_iso_timestamp(raw: &str) -> Option<String> {
    let dt = DateTime::parse_from_rfc3339(raw).ok()?;
    Some(rfc3339(dt.with_timezone(&Utc)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_ubuntu_ufw_block_line() {
        let line = "2026-12-11T16:13:44+00:00 srv2253247 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=12:e8 SRC=194.88.98.106 DST=2.25.126.79 LEN=40 TOS=0x08 TTL=51 ID=0 PROTO=TCP SPT=53448 DPT=65247 WINDOW=65535 RES=0x00 SYN URGP=0";
        let entry = parse_kernel_fw_line(line).expect("parsed");
        assert_eq!(entry.at_utc, "2026-12-11T16:13:44Z");
        assert_eq!(entry.source_ip, "194.88.98.106");
        assert_eq!(entry.source_port, Some(53448));
        assert_eq!(entry.dest_ip.as_deref(), Some("2.25.126.79"));
        assert_eq!(entry.dest_port, Some(65247));
        assert_eq!(entry.protocol, "TCP");
        assert_eq!(entry.interface.as_deref(), Some("eth0"));
        assert_eq!(entry.verdict, "blocked");
        assert_eq!(entry.source_layer, "kernel_fw");
        assert!(entry.detail.contains("SYN"));
    }

    #[test]
    fn ignores_non_firewall_kernel_lines() {
        assert!(
            parse_kernel_fw_line("2026-12-11T16:13:44+00:00 srv kernel: eth0: link up").is_none()
        );
    }

    #[test]
    fn sorts_newest_first_including_same_second_kernel_lines() {
        use fw_platform::runner::{CommandOutput, CommandRunner};
        struct FakeRunner;
        impl CommandRunner for FakeRunner {
            fn run(&self, program: &Path, _args: &[&str]) -> fw_core::error::Result<CommandOutput> {
                let name = program.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name == "journalctl" {
                    Ok(CommandOutput {
                        status: Some(0),
                        stdout: concat!(
                            "2026-12-11T16:13:44+00:00 srv kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.1 DST=2.25.126.79 PROTO=TCP DPT=22 SYN\n",
                            "2026-12-11T16:13:44+00:00 srv kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.2 DST=2.25.126.79 PROTO=TCP DPT=443 SYN\n",
                            "2026-12-11T16:13:45+00:00 srv kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.3 DST=2.25.126.79 PROTO=TCP DPT=80 SYN\n",
                        ).to_owned(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(CommandOutput {
                        status: Some(0),
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            }
        }
        let entries = collect_live_traffic(&FakeRunner, &[], Utc::now(), 50);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].source_ip, "198.51.100.3");
        assert_eq!(entries[1].source_ip, "198.51.100.2");
        assert_eq!(entries[2].source_ip, "198.51.100.1");
    }
}
