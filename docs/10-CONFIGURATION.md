# Configuration, Storage and Migration Contract

## Configuration layers

1. **Immutable compiled defaults**: minimum safe settings, versioned with binary.
2. **System configuration** `/etc/fwguard/config.toml`: operator-edited settings, strict schema.
3. **Policy files** `/etc/fwguard/policy.d/*.toml`: optional human-reviewed static rules; deterministic order by filename + rule UUID.
4. **SQLite desired state** `/var/lib/fwguard/state.db`: authoritative committed revisions and dynamic decisions.
5. **Ephemeral runtime state** under `/run/fwguard`: deadlines, sockets and generated check batches.

Environment variables may specify harmless read-only options for local CLI testing, but must not silently override installed security policy, administrator credentials or secrets. Treat any file change as a proposed revision; never apply unvalidated manual edits automatically.

## Example typed config (illustrative, not an unrestricted parser)

```toml
schema_version = 1
mode = "observe"

[system]
log_level = "info"
state_path = "/var/lib/fwguard/state.db"

[firewall]
backend = "nftables"
ipv4 = true
ipv6 = true
manage_input = true
manage_output = false
manage_forward = false
selected_interfaces = []
default_input = "preserve_existing"
default_output = "accept"

[recovery]
required = true
confirmation_timeout_seconds = 90

[detectors.ssh]
enabled = true
window_seconds = 300
max_failures = 6
ban_seconds = 900
max_ban_seconds = 86400

[web]
enabled = false
bind = ["127.0.0.1:9765", "[::1]:9765"]

[feeds]
enabled = false

[notifications]
enabled = false
```

`selected_interfaces = []` in observe mode means auto-discovery for display only, **not implicit all-interface enforcement**. On enable, an interface scope and input policy must be selected or explicitly accepted by user. `preserve_existing` means no enforcement chain is installed or activated.

## Config validation rules

- Schema version mandatory and supported; unknown security-sensitive fields are rejected, not ignored.
- Enforce a strict enum for mode and policy, numeric lower/upper bounds, sane unit conversion, nonzero thresholds and Unicode control-character restrictions.
- Authentication/log file paths are allowlisted and symlink-safe. Network feed URLs are HTTPS and SSRF-guarded.
- UI port must not collide with other listeners; no unauthenticated public bind. TLS requirements differ for loopback SSH tunnel and private network bind.
- Rule/comment limits: bounded bytes per field; imports have maximum count and atomic rejects for malformed rows unless `--skip-invalid` is explicitly used in dry-run mode.
- File permissions checked at startup; secrets in `/etc/fwguard/credentials/` are 0600 and parent 0700. Avoid writing secrets in general config file.
- On validation error, show exact path (`detectors.ssh.max_failures`) and expected range, without echoing secrets.

## SQLite data model

Use SQLite with foreign keys, WAL where filesystem is appropriate, bounded connection count, prepared statements and migrations. Define migrations in Rust. Essential tables:

- `schema_migrations(version, applied_at, checksum)`
- `policy_revisions(id, parent_id, status, content_hash, canonical_json, created_at, actor_id, confirmed_at)`
- `rules(id, revision_id, direction, family, protocol, selector_json, action, priority, enabled, created_at)`
- `ip_entries(id, address_or_cidr, action, source_type, source_id, reason, created_at, expires_at, protected)`
- `feed_sources(id, source, enabled, config_json, last_attempt, last_success, version, error_code)`
- `feed_membership(feed_id, address_or_cidr, imported_at)`
- `detector_state(detector, key_digest, window_start, count, last_seen, status)`
- `security_events(id, timestamp, service, source_ip, evidence_hash, outcome, parser_id, metadata_json)`
- `audit_events(id, timestamp, actor, action, object_id, revision_before, revision_after, result, request_id, redacted_details)`
- `notifications(id, template_id, destination_ref, payload_digest, next_attempt, attempts, status)`
- `source_cursors(source_id, boot_id, cursor_or_inode, offset, last_seen)`
- `system_samples(timestamp, cpu, memory, disk, network, conntrack)` (bounded/optional)

Do not store secret tokens in these tables without proven encryption/key management. Avoid storing raw log lines by default; use evidence hashes and bounded sanitized snippets.

## Migration and backup policy

- Back up config, last-accepted compiled policy, manifest and database before a schema upgrade. Hash and verify before touching active state.
- Migrate with explicit version transitions, tests against old DB fixtures and transaction-level rollback. Recovery executable must be backward-compatible with the stored recovery manifest during a package upgrade.
- Warn if database is on an unsafe network filesystem. If storage health is degraded, accept read-only inspection but reject mutation lacking durable recovery.
- Import legacy settings only through explicitly tested typed adapters; never execute imported scripts or blindly reuse numeric options with different meanings.

## Retention defaults (operator-adjustable)

Security events: 30 days; audit events: at least 90 days where storage permits; time-series samples: 7 days high resolution and 30 days aggregate; detector counters: until expiration; stale feeds: keep last-good plus bounded prior snapshot; rotated backups: 5 recent accepted revisions unless pinned. All cleanup uses policy and audit rules; security incident records can be exported before deletion.

## State restoration semantics

Accepted policy revision is authoritative desired state; kernel state is authoritative for actual filter operation. On restart, compare. If a mismatch occurs, report `POLICY_DRIFT`, respect ownership and recover only according to safe policy with approved rollback still possible. An `EXPIRED` IP entry is removed idempotently from both DB and kernel state.
