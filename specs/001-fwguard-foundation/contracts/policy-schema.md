# Contract: Typed Policy Schema v1

**Scope**: the TOML policy file parsed by `fw-policy` and compiled by `fw-nft`. The schema is strict: unknown security-sensitive keys are rejected.

## Top level

| Key | Type | Rules |
|---|---|---|
| `schema_version` | integer | Must be `1`; other values → `INVALID_ARGUMENT` |
| `mode` | `observe \| enforcing` | Persisted policy revisions only |
| `default_input` | `preserve_existing \| accept \| drop` | Phase 1 default is `preserve_existing` |
| `rules` | array of `Rule` | Optional; deterministic order by tier then UUID |
| `ip_entries` | array of `IpEntry` | Optional; Phase 1 stores them but compiles no timeouts |

`[system]`, `[firewall]`, `[recovery]`, `[detectors.*]`, `[web]`, `[feeds]`, `[notifications]` follow `docs/10-CONFIGURATION.md`; `mode` lives at `[system].mode` in operator config (map C-01). This policy file carries only the fields listed here.

## `Rule`

| Field | Type | Rules |
|---|---|---|
| `id` | UUID string | Required, stable |
| `direction` | `input \| output \| forward` | Phase 1 accepts `input`; others → `FEATURE_NOT_AVAILABLE` |
| `family` | `ipv4 \| ipv6 \| both` | `both` compiles two family-correct rules |
| `interface` | optional string | `[A-Za-z0-9_.:-]{1,15}` or a declared hotplug marker |
| `source` | optional address/CIDR/range | Same family as `family` |
| `destination` | optional address/CIDR/range | Same family as `family` |
| `protocol` | `tcp \| udp \| icmp \| icmpv6 \| any` | Ports only with `tcp`/`udp` |
| `ports` | optional string `"start-end"` or integer | `1..=65535`, `start <= end` |
| `action` | `accept \| drop \| reject` | Enum |
| `priority` | tier name | See below |
| `protected` | boolean | Must use `protected_management` |
| `comment` | optional string | ≤ 256 bytes; no control characters |
| `enabled` | boolean | Default `true` |

### Priority tiers

```text
protected_management   # protected SSH/emergency source
admin_deny             # explicit administrator deny
high_trust_allow       # configured allowlist
temp_ban               # temporary ban
intelligence           # feeds, GeoIP, ASN (later)
service_allow          # service/port allow
default                # chain default
```

Evaluation order is protected → admin deny → high-trust allow → temp ban → intelligence → service allow → default. Deny wins over ordinary allow within a tier pair (ADR 0002). The trace names the precedence decision.

## `IpEntry`

| Field | Type | Rules |
|---|---|---|
| `id` | UUID string | Required |
| `address` | address/CIDR | Normalized to one family |
| `action` | `allow \| deny \| ignore` | Enum |
| `protected` | boolean | Protected entries outrank denies |
| `reason` | optional string | ≤ 256 bytes, sanitized |
| `expires_at` | optional RFC 3339 timestamp | Phase 1 parses it and emits `ENTRY_EXPIRY_NOT_ENFORCED` |

## Validation

1. `schema_version == 1`; otherwise reject.
2. Every enum is exact-match; unknown values reject with a field path.
3. Addresses, CIDRs, ranges, and ports are parsed by `fw-core`; malformed values reject with `INVALID_ARGUMENT` and `details.field`.
4. `family` and address family must agree; `both` requires both sides to be family-neutral or dual.
5. `protected = true` requires `priority = protected_management`.
6. Duplicate `id` values reject.
7. `comment`/`reason` are UTF-8, bounded, and control-character-free; they are escaped when rendered into nft.
8. `forward`/`output` rules reject with `FEATURE_NOT_AVAILABLE` in Phase 1.

## Canonicalization and hash

- Rules sort by `(priority_rank, id)`; IP entries by `(action_rank, address_bytes, id)`.
- Addresses use canonical textual form; ranges expand to the smallest exact disjoint CIDR set.
- Optional absent fields are omitted, not emitted as `null`.
- The hash is SHA-256 over canonical JSON with sorted keys and no whitespace.
- Two equivalent inputs in different order MUST produce identical canonical JSON and hash (SC-003).

## Example

```toml
schema_version = 1
mode = "observe"
default_input = "preserve_existing"

[[rules]]
id = "3f2b8c1e-0d4a-4f6b-9c7e-1a2b3c4d5e6f"
direction = "input"
family = "both"
protocol = "tcp"
ports = "22-22"
action = "accept"
priority = "protected_management"
protected = true
comment = "management SSH"

[[rules]]
id = "8a1d2e3f-4b5c-6d7e-8f90-1a2b3c4d5e6f"
direction = "input"
family = "ipv4"
source = "203.0.113.0/24"
protocol = "tcp"
ports = "443"
action = "accept"
priority = "service_allow"
```

## Rejection guarantees

- No partially parsed document reaches the compiler.
- No user string becomes a table, chain, set, executable, or shell fragment.
- Error messages name the field path and expected range without echoing secrets.
