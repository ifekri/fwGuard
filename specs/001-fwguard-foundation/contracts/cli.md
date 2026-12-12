# Contract: CLI Surface (Phase 0/1)

**Scope**: the read-only `fwguard` commands delivered by this feature. Every command is implemented in Rust and every host interaction goes through an injectable runner.

## Binary and global flags

```text
fwguard [--json] [--no-color] [--verbose] <command>
```

- `--json`: emit the stable envelope below on stdout; diagnostics go to stderr.
- `--no-color` and `NO_COLOR`: disable ANSI styling.
- `--verbose`: add provenance to human output; never expose raw subprocess stderr.

## Commands in this feature

```text
fwguard doctor [--json] [--verbose]
fwguard status [--json]
fwguard setup --observe [--json] [--dry-run]
fwguard policy validate --file <path> [--json]
fwguard policy compile --file <path> [--output <path>] [--check] [--table-present] [--json]
fwguard policy diff --file <path> --base <path> [--json]
fwguard policy explain --src <ip> --dst <ip> --port <n> --proto tcp|udp --direction in|out [--iface <if>] [--file <path>] [--json]
```

Commands that exist in `docs/11-CLI-TUI.md` but belong to later phases (`policy apply|confirm|rollback`, `rule`, `ip`, `service`, `feed`, `profile`, `emergency`, `tui`) must return `FEATURE_NOT_AVAILABLE` with the phase and reason, or be absent. They must never fake success.

## JSON envelope

```json
{
  "schema_version": 1,
  "ok": true,
  "data": {},
  "error": null,
  "request_id": "6b94c79e-5a6d-4fd0-8fba-518f791dfe5d"
}
```

On failure: `ok=false`, `data=null`, `error={code, message, details}`. `details` is a redacted object: field paths, reason codes, and safe remediation only.

## Per-command data fields

### `doctor`

```json
{
  "verdict": "supported|observe_only|unsupported",
  "tier": "TierA|TierB|TierC|Unverified",
  "release": {"family": "ubuntu", "version_id": "24.04", "architecture": "x86_64"},
  "kernel": "...",
  "nft": {"present": true, "version": "...", "probe_mode": "heuristic"},
  "container": false,
  "firewall_owners": [{"id": "ufw", "active": true, "coexistence": "limits_semantics"}],
  "reasons": [{"code": "UNVERIFIED_PLATFORM", "severity": "warning", "message": "..."}],
  "captured_at": "2026-12-01T00:00:00Z"
}
```

### `status`

```json
{"mode": "observe", "verdict": "supported", "listeners": 3, "ssh_listeners": 2, "captured_at": "..."}
```

### `setup --observe`

Returns the preview only: `{"apply_requested": false, "commands": [], "next_steps": [...]}`. It must prove that no `nft -f`, `flush`, `add`, or `delete` was issued.

### `policy validate`

```json
{"schema_version": 1, "mode": "observe", "default_input": "preserve_existing",
 "rules": 2, "ip_entries": 0, "content_hash": "<64 hex>"}
```

### `policy compile`

```json
{"policy_hash": "<64 hex>", "table_state": "absent|present", "rule_count": 2,
 "warnings": [{"code": "ENTRY_EXPIRY_NOT_ENFORCED", "message": "..."}],
 "written_to": "/run/fwguard/candidate.nft", "text": "..."}
```

`--check` requires `--output`; it runs `nft -c -f <output>` through the runner and never an apply command. Without `--check`, no `nft` invocation occurs.

### `policy diff`

```json
{"base_hash": "...", "candidate_hash": "...",
 "added": [{"id": "..."}], "removed": [{"id": "..."}], "changed": [{"id": "...", "fields": ["..."], "warnings": []}]}
```

### `policy explain`

```json
{"tuple": {"src": "...", "dst": "...", "port": 22, "protocol": "tcp", "direction": "in"},
 "revision": "...", "steps": [{"tier": "protected_management", "rule_id": "...", "action": "accept"}],
 "precedence": "protected", "verdict": "accept", "effective": false,
 "external_owner": {"owner": "ufw", "caveat": "not verifiably effective"}}
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, or dry-run preview computed |
| `2` | Input/config validation error |
| `3` | Missing privilege or authorization |
| `4` | Unsupported host or external manager conflict |
| `5` | Recoverable operation failure / no connectivity |
| `6` | Stale revision or transaction conflict |
| `7` | Recovery not armed or critical safety gate failure |
| `8` | Feature unavailable on this platform/release |
| `9` | Internal bug or invariant breach |

## Error codes

`INVALID_ARGUMENT`, `AUTH_REQUIRED`, `FORBIDDEN`, `UNSUPPORTED_OS`, `UNSUPPORTED_CAPABILITY`, `EXTERNAL_FIREWALL_OWNER_ACTIVE`, `POLICY_CONFLICT`, `STALE_REVISION`, `RECOVERY_NOT_ARMED`, `APPLY_FAILED`, `VERIFICATION_FAILED`, `TRANSACTION_EXPIRED`, `TIMEOUT`, `RATE_LIMITED`, `STORAGE_UNAVAILABLE`, `FEATURE_NOT_AVAILABLE`, `INTERNAL_ERROR`.

Mapping is one-to-one and owned by `fw-core`; no command invents an exit code.

## Guarantees

- No command in this feature mutates host state.
- `--json` output is stable across equivalent inputs; ordering is deterministic.
- Human output never prints secrets, raw subprocess stderr, or untrusted text unescaped.
- A failed command exits non-zero and prints a single stable error code.
