# Login-Failure and Intrusion Detection Engine

## Pipeline

```text
bounded log sources -> normalized events -> parser registry -> deduplication
 -> per-key sliding window -> exemptions + risk decisions -> policy request
 -> transaction/audit -> optional alerts and retention
```

Log ingestion cannot directly run shell commands. The detector emits typed `BlockProposal` objects consumed by the same policy authority as manual rules. Defaults favor temporary bans with conservative thresholds and no permanent auto-ban without explicit escalation policy.

## Source adapters

- `journald`: source units and fields, native cursor support, boot ID; capture valid monotonic/real timestamps.
- File tailer: root-configured allowlisted paths (`/var/log/auth.log`, `/var/log/secure` where relevant, Nginx/Apache/mail paths), inode+offset, reopen on rotation, truncation detection, bounded line length and encoding safety.
- Configured custom file: opt-in, resolved through realpath/strict path allowlist; refuse symlinks into sensitive or arbitrary paths.
- Systemd services: auto-detect installed service names and log availability; do not assume a service exists because its port is open.
- On restart resume from stored cursor. Detect gaps, emit `LOG_GAP`, and avoid re-banning from historic data without a configured replay mode.

## Normalized event

```text
SecurityEvent {
  event_id, origin_source, boot_id, cursor_or_inode_offset,
  occurred_at_utc, ingested_at_utc, service, outcome,
  source_ip: Option<IpAddr>, account_hint: Option<RedactedString>,
  remote_port: Option<u16>, evidence_kind,
  parser_id, confidence: high | medium | low,
  fingerprint, metadata: BoundedMap
}
```

Drop/instrument malformed events, never panic. Strip IPv4-mapped IPv6 prefix consistently, validate NAT/proxy handling, redact usernames where configured and never log passwords/authorization headers. Do not treat arbitrary IP literals in a log message as authoritative source addresses.

## Initial detectors

| ID | Input | Trigger | Default response |
|---|---|---|---|
| SSH-FAIL | OpenSSH journal/auth logs | Repeated proven failed password, publickey or PAM auth for one source within a window | Temporary inbound block, configurable e.g. 10–30 minutes. |
| SSH-INVALID | OpenSSH journal/auth logs | Repeated invalid-user attempts after dedup | Temporary inbound block. |
| SSH-SUCCESS | OpenSSH journal | Successful authentication | Informational event; optional notify, never automatic block. |
| FTP-FAIL | Supported FTP daemon logs | Threshold per source/identity | P1 temporary ban. |
| MAIL-AUTH | Dovecot/Postfix/Exim/Courier logs | Threshold by source and service | P1 temporary ban. |
| WEB-AUTH | Nginx/Apache application patterns | Explicit failed-login events or selected HTTP status thresholds | P1 conservative temporary ban; do not block on benign 404 by default. |
| WAF-HIT | ModSecurity events | Reliable rule ID and client identity | P1 alert; optional ban only if configured. |
| DIST-ATTACK | Event aggregator | Distinct source IPs attacking one identity/service over bounded time | P1 alert, not automatic broad subnet block by default. |
| PORT-SCAN | Verified nft/conntrack counters | Many distinct destination ports in interval | P1/P2 alert+optional time-bounded ban. |

## Threshold model

Each detector has `enabled`, `window_seconds`, `max_failures`, `cooldown_seconds`, `ban_seconds`, `max_ban_seconds`, `repeat_escalation`, `source_filter`, `exemption_sets`, and `alert_policy`. Example: 6 SSH failures within 5 minutes -> 15-minute inbound ban; second offense during 24-hour repeat window -> 1-hour ban, capped at 24 hours. These are profile defaults to tune, not universally safe thresholds. Emergency source exceptions always apply.

Use memory-bounded sliding windows keyed by `(service, source_ip[, account])`; evict expired keys; maintain dedup fingerprint from source+cursor+parser event; rate-limit decisions globally so log floods do not exhaust the CPU or database. Clock handling must use log source monotonic data when possible, and UTC only for display/persistence. Clear expired counters safely on reboot.

## Permanent / subnet blocking

Permanent bans require either explicit administrator action or a separately approved, narrowly defined policy with elevated thresholds and audit. Never automatically broaden an individual IP ban to a /24 or /64 based solely on several events; false positives can block legitimate users, carrier NAT and enterprise egress. Any subnet escalation is an explicitly approved P2 feature with an exclusion list and rollback.

## Custom detection format (P2)

Use a **declarative**, versioned parser schema: source selector, bounded safe regex, named `ip` capture, outcome, service, threshold and allowed response type. Compile on load, reject high-cost/unbounded patterns and catastrophic expression features; use regex crate with limits. No executable custom script hooks by default, no arbitrary local shell commands. Include test-only `fwguard detector test <file> --fixture <path>` that shows matches, confidence and proposed decisions without firewall mutation.

## False-positive controls

- Protected management peers and loopback cannot be automatically banned.
- IPs in explicit trusted/ignore entries are never automatically banned; log reason `EXEMPTED`.
- Ignore local health checks and trusted reverse proxies **only with a proven proxy chain**, not an untrusted `X-Forwarded-For` header.
- Count one login attempt once, not once per journal/PAM message.
- Explain metrics per parser: scanned lines, matched, rejected, duplicates, event age, ban count and parser failures.
- Detector fault disables only that detector and creates a health event; filtering remains stable.

## Verification

Ship fixture corpora with positive, negative and adversarial logs for each supported service. Include Unicode, IPv4-mapped IPv6, quoted usernames, synthetic headers, long lines, missing IP, time skew, journal replay and rotation. Parser test coverage must include both correct triggers and expected non-triggers.
