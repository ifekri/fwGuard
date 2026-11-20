# IPC and API Contracts

## Design principle

The daemon exposes a versioned local Unix-domain socket protocol for CLI/TUI and optional web backend. The socket is not a direct raw command execution service. Request metadata includes `request_id` for idempotency, `api_version`, authenticated OS peer identity and `expected_revision` on writes. Prefer JSON over Unix socket for initial interoperability and testing; enforce a strict message size limit and length-delimited frames.

## Authorization model

- Peer identity comes from kernel Unix socket credential mechanisms (`SO_PEERCRED` on Linux), never from request JSON fields.
- Root and explicitly allowed admin group may perform writes based on policy; group membership alone does **not** grant unrestricted remote Web UI authority.
- Web backend must present a short-lived, scoped, replay-resistant delegation token bound to authenticated web session and exact method; daemon independently verifies scopes and socket peer.
- Read permissions are tiered: public service status, local privileged logs, admin secrets. No method returns plaintext provider secrets.

## Representative method set

| Method | Role | Input | Output / side effect |
|---|---|---|---|
| `system.status` | viewer | none | Host policy mode, unit health, capabilities and pending recovery. |
| `system.doctor` | viewer | `{ deep: bool }` | Read-only structured compatibility findings. |
| `system.listeners` | viewer | filters | Listeners and interfaces with discovery provenance. |
| `policy.get` | viewer | revision optional | Canonical typed desired policy and metadata. |
| `policy.diff` | viewer/operator | desired policy / base revision | Machine semantic changes and warnings. |
| `policy.validate` | operator | candidate and expected revision | Validation result; does not mutate kernel. |
| `policy.apply` | admin | candidate, expected revision, confirmation timeout | Recovery-armed transaction ID and deadline; may mutate owned nft objects. |
| `policy.confirm` | admin | transaction ID + candidate hash | Accepted revision, closes recovery timer. |
| `policy.rollback` | recovery-admin | transaction ID | Restores previous accepted owned state. |
| `rules.search` | viewer | query | Paginated typed rule results and annotations. |
| `rules.explain` | viewer | packet tuple | Managed decision trace and external-owner limitations. |
| `ip.list` | viewer | filter/pagination | Entries, source, TTL, reason. |
| `ip.mutate` | operator/admin | action, CIDR, TTL, reason, expected revision | Typed policy transaction result. |
| `detectors.status` | viewer | filters | Detector health and counters. |
| `events.query` | viewer | bounded filters/cursor | Paginated redacted event data. |
| `feeds.refresh` | admin | feed ID | Async job ID; no direct kernel change before validation. |
| `config.validate` | admin | proposed config | Errors, warnings and revision diff. |
| `audit.query` | admin | bounded filters | Change history and recovery evidence. |

## RPC envelope

Request example:

```json
{
  "api_version": 1,
  "request_id": "6b94c79e-5a6d-4fd0-8fba-518f791dfe5d",
  "method": "policy.validate",
  "expected_revision": 12,
  "params": { "candidate_id": "draft-1" }
}
```

Response example:

```json
{
  "api_version": 1,
  "request_id": "6b94c79e-5a6d-4fd0-8fba-518f791dfe5d",
  "ok": false,
  "result": null,
  "error": {
    "code": "EXTERNAL_FIREWALL_OWNER_ACTIVE",
    "message": "Another active firewall manager may override this policy.",
    "details": { "recommended_action": "Run fwguard doctor --verbose" }
  }
}
```

Do not accept arbitrary `candidate_id` from client file path without server-side authorization: server owns drafts by UUID and associates them with authenticated actor and expected revision. The example identifier is conceptual.

## P1 HTTP admin API (optional)

Only expose HTTP read/write API through the authenticated web process or an explicitly configured private interface. Suggested routes: `GET /api/v1/status`, `GET /api/v1/rules`, `POST /api/v1/policies/validate`, `POST /api/v1/policies/apply`, `POST /api/v1/transactions/{id}/confirm`, `POST /api/v1/transactions/{id}/rollback`, `GET /api/v1/events`, `GET /api/v1/feeds`. Use anti-CSRF for cookie auth and separate auth design if external bearer tokens are ever supported; never accept an external token as equivalent to root privileges by default.

## Error taxonomy

`INVALID_ARGUMENT`, `AUTH_REQUIRED`, `FORBIDDEN`, `UNSUPPORTED_OS`, `UNSUPPORTED_CAPABILITY`, `EXTERNAL_FIREWALL_OWNER_ACTIVE`, `POLICY_CONFLICT`, `STALE_REVISION`, `RECOVERY_NOT_ARMED`, `APPLY_FAILED`, `VERIFICATION_FAILED`, `TRANSACTION_EXPIRED`, `TIMEOUT`, `RATE_LIMITED`, `STORAGE_UNAVAILABLE`, `FEATURE_NOT_AVAILABLE`, `INTERNAL_ERROR`.

Each error includes stable code, human text, request ID and safe remediation. Do not send raw subprocess stderr to unprivileged users when it contains file paths, secrets or internal diagnostics.

## Limits and abuse protections

- Maximum request bytes, batch IP count, pagination page size, concurrent jobs and per-actor rate limits.
- Request cancellation and timeout; no mutation background job without persisted owner, state and audit.
- Idempotency key on write request; replay with different payload rejected.
- Streaming endpoint backpressure and session timeout.
- API protocol compatibility tests across adjacent versions.
