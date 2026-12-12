# Data Model: FWGuard Foundation and Read-Only Discovery

**Date**: 2026-12-01 | **Plan**: [plan.md](./plan.md) | **Spec**: [spec.md](./spec.md)

This model is the Phase 0/1 design. It is expressed as typed Rust values and SQLite rows; no free-form string carries identity or policy semantics. All timestamps are UTC RFC 3339; all hashes are SHA-256 lowercase hex.

---

## 1. Platform and discovery entities

### `ReleaseEvidence`

Describes the operating system release and the strength of evidence for it.

| Field | Type | Rules |
|---|---|---|
| `family` | `Debian \| Ubuntu \| CentOsStream \| AlmaLinux \| RockyLinux \| Rhel \| Unknown` | Derived from `ID` and transitive `ID_LIKE`; `Unknown` never becomes supported |
| `id` | string | Lowercase token from `/etc/os-release` |
| `version_id` | string | Required for a declared family; missing → `unverified` reason |
| `codename` | optional string | Advisory only; never used for classification |
| `pretty_name` | string | Display only, sanitized (no control characters) |
| `tier` | `TierA \| TierB \| TierC \| Unverified` | Tier A: Ubuntu 24.04, Debian 12/13; Tier B: Ubuntu 22.04/26.04; Tier C: RHEL-family detect-only; otherwise Unverified |
| `eol` | bool | EOL releases are `unsupported` with `EOL_RELEASE` |
| `evidence` | `{path, captured_at}` | Read-only probe provenance |

**Validation**: `family = Unknown` or `version_id` missing → `unsupported`. A declared but uncertified release is `observe_only` with `UNVERIFIED_PLATFORM`. No family is inferred from the kernel string alone.

### `HostCapabilityRecord`

| Field | Type | Rules |
|---|---|---|
| `release` | `ReleaseEvidence` | Required |
| `architecture` | `x86_64 \| aarch64 \| other` | Only `x86_64`/`aarch64` can be `supported` |
| `kernel` | string | Non-empty; redacted |
| `nft` | `NftCapability` | See below |
| `container` | `ContainerEvidence` | Markers: `/proc/1/cgroup`, `/.dockerenv`, `container=` |
| `systemd` | bool | Missing → `observe_only` at best |
| `euid` | integer | Recorded for privilege context; never used to grant identity |
| `netns` | string | Network-namespace identity |
| `verdict` | `SupportState` | `supported \| observe_only \| unsupported` in Phase 0/1 |
| `tier` | `PlatformTier` | Copied from `ReleaseEvidence` |
| `reasons` | `[Reason]` | Ordered, deduplicated, stable codes |
| `captured_at` | timestamp | Evidence time, not wall-clock of display |

**Verdict precedence** (first match wins, all matching reasons recorded):

1. `unsupported` — unknown/EOL family, unsupported architecture, container without host netfilter, missing `nft`, or missing mandatory kernel feature.
2. `observe_only` — active foreign owner, unknown boot loader, unparsed `nft` version, missing systemd, or uncertified release.
3. `supported` — clean Tier A/B host with parsed evidence. Tier B always carries `UNVERIFIED_PLATFORM`.

`conflict` and `degraded` are not emitted in Phase 0/1 (clarification 2026-12-01, map C-15).

### `NftCapability`

| Field | Type | Rules |
|---|---|---|
| `present` | bool | Verified absolute path only |
| `path` | optional string | Allowlisted absolute path |
| `version` | optional string | Parsed from `nft --version` |
| `version_parsed` | bool | False → `observe_only` reason |
| `features` | map<string, `yes \| no \| unknown`> | Probe result; `unknown` never treated as `yes` |
| `probe_mode` | `isolated_netns \| heuristic \| none` | Provenance of `features` |

### `FirewallOwnerRecord`

| Field | Type | Rules |
|---|---|---|
| `id` | stable ID | `ufw`, `firewalld`, `iptables-nft`, `netfilter-persistent`, `systemd-nftables`, `foreign-nft`, `unknown` |
| `active` | bool | Evidence-backed |
| `managed` | bool | True only for FWGuard's own namespaced table |
| `hooks` | `[Hook]` | `{family, chain, hook, priority}` |
| `tables` | `[string]` | Names only; never mutated |
| `loader` | optional string | Boot-time loader path |
| `coexistence` | `coexists \| limits_semantics \| unknown` | Drives the explain caveat |
| `evidence` | `{source, captured_at}` | Read-only provenance |

**Invariant**: detection never issues `flush`, `delete`, `add`, or `-f`. A foreign owner is reported and never modified.

### `ListenerRecord`

| Field | Type | Rules |
|---|---|---|
| `family` | `ipv4 \| ipv6` | Exactly one |
| `protocol` | `tcp \| udp` | Enum |
| `address` | `AddressValue` | Normalized |
| `port` | u16 | `1..=65535`; reject `0` |
| `interface` | optional string | Validated identifier, not a path |
| `process` | optional `{pid, name}` | Evidence where available |
| `ssh` | bool | Derived from the real listener, never port 22 |
| `source` | `proc_net \| ss \| netlink \| fixture` | Provenance |

### `ProtectedManagementSource`

| Field | Type | Rules |
|---|---|---|
| `address` | `AddressValue` | Established SSH peer or configured emergency source |
| `family` | `ipv4 \| ipv6` | Exactly one |
| `interface` | optional string | From session evidence |
| `port` | optional u16 | Management port |
| `origin` | `live_ssh \| emergency_config \| policy_rule` | Never `request_json` |
| `evidence` | `{source, captured_at}` | Read-only |
| `expires_at` | optional timestamp | Setup-scoped TTL only; Phase 0/1 explain does not expire it |

**Invariant**: a protected source outranks explicit admin deny and automatic ban within the owned chains (C-16, ADR 0002).

---

## 2. Address and policy entities

### `AddressValue`

A tagged union, never a free-form string:

- `Host { addr: IpAddr }` — normalized; IPv4-mapped IPv6 becomes IPv4 only when the prefix is `/96` or more.
- `Cidr { net: IpNet }` — host bits zeroed; prefix within family bounds.
- `Range { start, end }` — same family, `start <= end`, normalized to the smallest exact disjoint CIDR set for compilation.
- `PortRange { start: u16, end: u16 }` — `1..=65535`, `start <= end`.

**Validation**: reject `0`, `65536`, reversed ranges, mixed-family ranges, oversized prefixes, and ambiguous mapped forms with `INVALID_ARGUMENT` plus a field path.

### `PolicyRule`

| Field | Type | Rules |
|---|---|---|
| `id` | UUID | Stable, client-visible |
| `direction` | `input \| output \| forward` | Phase 1 accepts `input` only; others → `FEATURE_NOT_AVAILABLE` |
| `family` | `ipv4 \| ipv6 \| both` | `both` compiles family-correct output |
| `interface` | optional string | Validated identifier or hotplug marker |
| `source` / `destination` | optional `AddressValue` | Same-family check |
| `protocol` | `tcp \| udp \| icmp \| icmpv6 \| any` | Port combination validated |
| `ports` | optional `PortRange` or list | Only with `tcp`/`udp` |
| `action` | `accept \| drop \| reject` | Enum |
| `priority` | `PriorityTier` | `protected_management`, `admin_deny`, `high_trust_allow`, `temp_ban`, `intelligence`, `service_allow`, `default` |
| `protected` | bool | Must use `protected_management` tier |
| `comment` | optional string | Bounded bytes; control characters rejected; escaped on render |
| `enabled` | bool | Default true |
| `actor` | string | From authenticated context, not request text |
| `created_at` | timestamp | UTC |

### `PolicyRevision`

| Field | Type | Rules |
|---|---|---|
| `revision` | monotonic integer or UUID | Stable |
| `parent_revision` | optional ref | Must exist and be `accepted`/`restored` |
| `schema_version` | u32 | `>= 1`; unsupported → reject |
| `mode` | `observe \| enforcing` | Persisted revisions only (C-13) |
| `status` | `draft \| validated \| pending \| accepted \| rejected \| restored` | Transition table below |
| `content_hash` | SHA-256 | Canonical content only |
| `canonical_json` | canonical JSON | Deterministic key order |
| `created_at` | timestamp | UTC |
| `actor` | string | Authenticated actor |
| `confirmed_at` | optional timestamp | Required for `accepted` |

**Transitions**:

```text
draft ──validate──> validated ──stage──> pending ──confirm──> accepted
  │                     │                    │
  └──reject──> rejected └──reject──> rejected └──timeout/rollback──> restored
accepted ──restore──> restored
```

Phase 0/1 only produces `draft` and `validated`; `pending`/`accepted`/`restored` are Phase 2+. A hash change after validation invalidates the revision.

### `DecisionTrace`

| Field | Type | Rules |
|---|---|---|
| `tuple` | `{src, dst, port, protocol, direction, interface}` | Normalized |
| `revision` | ref | Revision used |
| `steps` | `[TraceStep]` | Ordered: protected, admin deny, high-trust allow, temp ban, intelligence, service allow, default |
| `precedence` | `protected \| deny_wins \| allow \| default` | Named in the trace |
| `verdict` | `accept \| drop \| reject \| default_accept \| default_drop` | Managed verdict only |
| `external_owner` | optional `{owner, caveat}` | Required when an owner is active |
| `effective` | bool | False whenever an external owner can override/precede |

**Invariant**: `verdict = accept` never implies end-to-end reachability when `external_owner` is present (SC-005).

---

## 3. Durable state entities

### `AuditEvent`

| Field | Type | Rules |
|---|---|---|
| `id` | UUID | Stable |
| `timestamp` | timestamp | UTC |
| `actor` | string | Credential-derived |
| `action` | string | Stable verb |
| `object_id` | optional string | Rule/revision/transaction |
| `revision_before` / `revision_after` | optional hash | SHA-256 |
| `result` | `ok \| denied \| failed \| rejected` | Enum |
| `request_id` | UUID | Idempotency correlation |
| `details` | redacted JSON | No secrets, no raw stderr |

### `SchemaMigration`

| Field | Type | Rules |
|---|---|---|
| `version` | u32 | Monotonic |
| `checksum` | SHA-256 | Must match the compiled migration |
| `applied_at` | timestamp | UTC |
| `duration_ms` | u64 | Bounded |

**Invariant**: a failed step rolls back the whole transaction; the store remains at the previous version (FR-012).

### Storage layout

| Path | Mode | Owner | Purpose |
|---|---|---|---|
| `/var/lib/fwguard/` | `0700` | root | State root |
| `/var/lib/fwguard/state.db` | `0600` | root | SQLite database |
| `/etc/fwguard/` | `0700` | root | Configuration root |
| `/etc/fwguard/config.toml` | `0600` | root | Typed config |
| `/etc/fwguard/credentials/` | `0700` | root | Future secrets (Phase 3+) |
| `/run/fwguard/` | `0700` | root | Ephemeral generated batches |

**Rules**: reject symlinks, non-regular files, paths outside the allowlist, and network filesystems. Tests use an isolated `tempfile` root and never touch `/var/lib/fwguard`.

---

## 4. Compatibility and process entities

### `CompatibilityEvidence`

| Field | Type | Rules |
|---|---|---|
| `family` / `release` / `architecture` | string | One row per cell |
| `kernel` / `nft_version` | string | Observed |
| `tier` | `TierA \| TierB \| TierC` | Matches `ReleaseEvidence` |
| `status` | `verified \| unverified \| failed` | Only `verified` may be advertised |
| `gates` | map<string, `pass \| fail \| not_run`> | Per gate |
| `run_url` / `commit` / `date` | string | Required for `verified` |
| `reason_code` | optional string | Required for non-verified |

### `PullRequestGate` (process, not runtime state)

| Field | Type | Rules |
|---|---|---|
| `required_checks` | `[string]` | `format`, `lint`, `unit`, `build`, `doc`, `deny`, `msrv` |
| `branch` | `main` | Protected, no force push |
| `review_required` | bool | At least one owner approval |
| `linear_history` | bool | Squash or rebase only |
| `template_fields` | `[string]` | Requirement IDs, files, tests, risk, rollback, limitations |

**Invariant**: a red required check blocks merge; disabling a check is itself a change that must pass review.

---

## 5. Relationships

```text
HostCapabilityRecord 1──1 ReleaseEvidence
HostCapabilityRecord 1──* FirewallOwnerRecord
HostCapabilityRecord 1──* ListenerRecord
ListenerRecord (ssh) 1──* ProtectedManagementSource
ProtectedManagementSource *──1 DecisionTrace (input)
PolicyRule *──1 PolicyRevision
PolicyRevision 1──1 DecisionTrace (revision used)
PolicyRevision 1──* AuditEvent (object_id)
SchemaMigration *──1 Store
CompatibilityEvidence *──1 ReleaseEvidence (cell)
```

## 6. Invariants carried from the spec

1. An address belongs to exactly one family; `both` is a rule scope, never a value.
2. Canonical content and hash are order-independent for equivalent input.
3. No user text becomes nft syntax, SQL source, a filesystem path, or a shell fragment.
4. Phase 0/1 creates no kernel object and issues no apply command.
5. A protected management source outranks explicit admin deny within owned chains.
6. An external owner always produces an effectiveness caveat.
7. A failed migration leaves no partial schema.
8. A protected source is never derived from request JSON.
