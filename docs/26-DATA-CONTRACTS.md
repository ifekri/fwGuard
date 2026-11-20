# Canonical Data Contracts and State Transitions

## Canonical representation rules

- Stable UUID for each rule, entry, incident, policy revision, and transaction.
- IPv4/IPv6 stored in normalized binary/address-family-aware form or canonical strings derived from typed `IpAddr`/`IpNet`. Do not use free-form IP strings as primary unique identity.
- All external timestamps UTC RFC 3339; TTL persistence stores expiration UTC plus source boot/time information, and runtime uses monotonic timers when possible. Reconciliation is conservative across clock changes/reboots.
- Every mutation stores `actor`, `request_id`, `reason`, `created_at`, and expected policy revision. Automatic actors identify detector and parser version.
- No user input may become a shell command, raw nft expression, SQL source text, filesystem path outside allowlist or untrusted HTML.

## `PolicyRevision`

```text
id: integer monotonic or UUID
parent_revision: optional revision ID
schema_version: positive integer
mode: observe | enforcing
status: draft | validated | pending | accepted | rejected | restored
canonical_policy_hash: SHA-256
created_at_utc: timestamp
created_by: actor ID
confirmed_at_utc: optional timestamp
apply_transaction_id: optional UUID
```

Only one `pending` transaction may exist at a time. The `accepted` head is advanced only after successful confirmation. A reverted candidate stays in audit history as `restored` and never becomes current accepted head.

## `IpEntry`

```text
id: UUID
address: IpAddr/IpNet
family: v4 | v6
action: allow | block | ignore
scope: input | output | both
source: manual | detector | feed | cluster | recovery
source_reference: optional stable ID
reason: bounded UTF-8
created_at_utc: timestamp
expires_at_utc: optional timestamp
protected: boolean
status: active | expired | revoked | rejected
```

`ignore` means detector exemption and is not a packet-filter ACCEPT. `protected` is for narrowly scoped management safety exceptions and is not universally accessible. If the same IP appears in multiple feeds, membership is many-to-many and removing one feed does not revoke another still-valid reason to block.

## `BlockProposal`

```text
proposal_id: UUID
source_ip: valid IpAddr
service: known bounded identifier
trigger: detector ID
failure_count: nonnegative integer
window_seconds: positive integer
proposed_duration_seconds: bounded integer
evidence_event_ids: bounded list
confidence: high | medium | low
exemptions_checked: array of decision codes
```

A proposal is not effective until policy authority accepts it and kernel readback succeeds. A refusal is an auditable decision with no mutation.

## `RecoveryTransaction`

```text
id: UUID
base_accepted_revision: revision ID
candidate_revision: revision ID
prepared_hash: SHA-256
previous_artifact_hash: SHA-256
armed_at_utc: timestamp
expires_at_utc: timestamp
state: validated | armed | applied_pending | confirmed | restoring | restored | failed
recovery_job_identity: stable ID
```

Allowed transitions follow `07-RECOVERY.md`. Every transition must be atomic and leave a replayable audit record. `confirmed` is impossible from `validated` or `armed` without `applied_pending` verification.

## `ExternalFeed`

```text
id: UUID
name: bounded identifier
source_url: validated HTTPS URL
max_download_bytes: positive bounded integer
max_entries: positive bounded integer
refresh_interval_seconds: bounded integer
last_attempt_utc: optional timestamp
last_success_utc: optional timestamp
last_good_hash: optional SHA-256
last_good_count: integer
state: disabled | healthy | stale | error | quarantined
```

Feed key material is a secure credential reference, not part of the URL persisted in plaintext when headers are supported. Downloaded content is untrusted input and cannot become executable configuration.

## `SecurityEvent` and audit

Security event: ID, UTC time, source identifier, parser ID, redacted account hint, validated source IP optional, detector ID, confidence, evidence hash and action result.  
Audit event: ID, UTC time, authenticated actor, request ID, method, prior/new revision, object IDs, outcome and failure code; append-only at API layer with privileged retention policy.

## State consistency invariants

1. A `confirmed` transaction references a verified applied candidate hash.
2. An auto-ban has validated evidence and passed exemptions.
3. An `expired` entry is not present in the effective managed kernel set after reconciliation.
4. Applying/removing a feed cannot erase an independent manual entry.
5. Changing interface scope requires a guarded transaction.
6. Every owned nft object is reconstructable from accepted policy plus active dynamic entries.
7. Foreign kernel tables are never included in writable state owned by this application.
8. A pending recovery manifest cannot be dropped merely because the database is temporarily unavailable.
