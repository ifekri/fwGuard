# Contract: Local IPC (Phase 0/1)

**Scope**: the versioned local request/response protocol and the read-only method subset delivered by this feature. The daemon and mutating methods arrive in later phases.

## Transport

- Unix-domain socket, length-delimited frames, JSON payload.
- Maximum request: 1 MiB; maximum response: 4 MiB; oversized frames are rejected before parsing.
- One request per frame; no pipelining in Phase 0/1.
- The socket path is allowlisted and created `0600` inside a `0700` directory.

## Envelope

Request:

```json
{
  "api_version": 1,
  "request_id": "6b94c79e-5a6d-4fd0-8fba-518f791dfe5d",
  "method": "policy.validate",
  "expected_revision": 12,
  "params": {}
}
```

Response:

```json
{
  "api_version": 1,
  "request_id": "6b94c79e-5a6d-4fd0-8fba-518f791dfe5d",
  "ok": true,
  "result": {},
  "error": null
}
```

Rules:

- `api_version` must equal the supported version; a mismatch returns `FEATURE_NOT_AVAILABLE` with the supported version.
- `request_id` is a UUID and is the idempotency key for writes (later phases).
- `expected_revision` is mandatory on writes and ignored on reads.
- Unknown top-level fields are rejected, not ignored.

## Identity and authorization

- Identity comes from `SO_PEERCRED` (PID, UID, GID), never from request fields.
- Phase 0/1 methods are read-only and available to any local caller that passes peer-credential validation.
- Mutating methods return `FEATURE_NOT_AVAILABLE` until their phase; if a method exists but is unauthorized, return `FORBIDDEN`.
- Root and an explicitly allowed admin group may perform writes in later phases; group membership alone never grants web authority.

## Methods in this feature

| Method | Role | Input | Result |
|---|---|---|---|
| `system.status` | viewer | none | Mode, verdict, unit health placeholder, capabilities |
| `system.doctor` | viewer | `{deep: bool}` | Structured findings and reasons |
| `system.listeners` | viewer | optional filters | Listeners with provenance |
| `policy.get` | viewer | optional revision | Canonical policy and metadata |
| `policy.diff` | viewer | candidate + base revision | Semantic changes and warnings |
| `policy.validate` | operator | candidate + expected revision | Validation result; no kernel change |
| `rules.explain` | viewer | packet tuple + optional protected set | Decision trace and external-owner caveat |
| `audit.query` | admin | bounded filters | Redacted audit events |

Methods from `docs/13-API.md` that mutate (`policy.apply`, `policy.confirm`, `policy.rollback`, `ip.mutate`, `feeds.refresh`) return `FEATURE_NOT_AVAILABLE` with the owning phase.

## Limits

- Maximum request bytes: 1 MiB.
- Maximum batch entries per request: 10,000 (later phases).
- Pagination page size: default 100, maximum 1,000.
- Per-actor rate limit: recorded, enforced with the daemon.
- Cancellation and timeouts are defined but only the request timeout is active in Phase 0/1.

## Idempotency

- A write request stores `(request_id, payload_hash)`.
- Replay with the same payload returns the original result.
- Replay with a different payload returns `POLICY_CONFLICT` (or `STALE_REVISION` when the revision moved).
- Phase 0/1 has no writes; the mechanism is defined and unit-tested so later phases inherit it.

## Errors

Same stable taxonomy as `contracts/cli.md`. Error objects include `code`, redacted `message`, `details`, and the `request_id`. Raw SQL, file paths outside the allowlist, and subprocess stderr are never returned to unprivileged callers.
