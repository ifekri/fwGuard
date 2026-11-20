# Security Architecture, Threat Model and Hardening

## Security objectives

Protect host access paths, enforce typed firewall policy, detect credential attacks, preserve forensic decision records and prevent the administration interface from turning into root remote execution. System compromise remains possible via other attack surfaces; do not present this software as complete host security.

## Threat actors and surfaces

| Surface | Threat | Required defense |
|---|---|---|
| Admin IPC | Unprivileged local user attempts root policy write | Unix peer creds, permission checks, scoped RPC, immutable method allowlist. |
| Web UI | Password brute force, CSRF, XSS, session theft, auth bypass | MFA, Argon2id, secure session cookies, strict CSP, CSRF tokens, audit, rate limits. |
| Feed URL | SSRF, malicious TLS endpoint, oversized data, zip bomb | HTTPS verify, public-IP-only fetch by default, redirect limits, byte/decompression caps, parser boundaries. |
| Imported IPs | Command injection, pathological CIDR/ranges, memory exhaustion | Typed parsing, bounded lengths, no shell, normalized sets and quotas. |
| Log inputs | Malicious application logs, parser ReDoS, spoofed IP | Trusted source provenance, bounded regex, defensive decoding and IP authority checks. |
| Ruleset apply | Remote lockout, foreign chain damage, partial state | Ownership checks, atomic apply, independent rollback, confirmation. |
| Package upgrade | Compromised artifact, wrong migrations, signed repository misuse | Package signatures, pinned dependencies, backout and compatibility tests. |
| Background tasks | Flood of alerts/download retries | Bounded task queues, timeouts, backpressure, rate-limited outputs. |
| Cluster control | Stolen controller token or replay | mTLS identity, least privilege, sequence validation and per-node guard. |
| Disk / local user | Tamper with policy or rollback artifact | Root ownership, no-follow secure open, hashes, atomic fsync, append/audit strategy. |

## Linux privilege separation

- `fwguardd` is root only where CAP_NET_ADMIN and state-writing require it; explore capability minimization, but do not make a claim that CAP_NET_ADMIN alone is sufficient for every operation without tests.
- `fwguard-web` runs unprivileged (`DynamicUser` or dedicated user with validated persistent store model); never has direct nft access.
- Recovery binary has narrow root permissions and independent unit; no network access required for rollback.
- Harden service units with `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`, `ProtectHome`, `RestrictAddressFamilies`, `ReadWritePaths`, `CapabilityBoundingSet` when compatible with required features; each flag tested on all target distros. `ProtectKernelTunables` where appropriate.
- Unix socket ownership e.g. `/run/fwguard/control.sock` mode `0660` and a deliberate group, with final authorization relying on credentials and method scopes. Avoid granting a general firewall edit group unnecessarily.
- Execute only absolute, pinned executables with argument arrays, controlled environment and cleared sensitive variables. No `sh -c` / arbitrary scripts.

## Supply-chain and deployment security

Use signed release manifests and checksums, reproducible or provenance-attested builds, `cargo audit`, license checks, SBOM and dependency policy. No `curl ... | sh` as the recommended installation path. Rust installer must verify package signature/hash and cannot silently bypass OS verification. Automatic upgrades optional, conservative and rollbackable.

## Secrets management

Secrets belong to root-controlled credential files, systemd credentials or a proven secure local secret store. No tokens in CLI output, query params, world-readable config, incident exports or verbose error messages. Provide rotation/update command; avoid environment logging. Password reset requires local root and forced session invalidation.

## Audit integrity

Track request ID, kernel peer UID, delegated web role, policy revision, object IDs and before/after hash. Audit errors are security-relevant: if audit record cannot be durably recorded, **policy change is rejected** unless a documented emergency local rollback is needed. Prevent unauthenticated log deletion and mass redaction by clients. Consider chained event hashes for tamper detection, but do not claim cryptographic non-repudiation without appropriate protected keys/external storage.

## Defensive defaults

- `observe` on first install; private admin console disabled.
- IPv6 support on; no simplistic disable IPv6 recommendation.
- SSH lockout protection mandatory before restrictive changes.
- Auto-bans temporary and threshold-based; no auto-ban on a single untrusted log event.
- Remote API and cloud-edge write integration disabled by default.
- No permanent subnet/country blocks without preview and approval.
- No automatic process killing, credential changes or service shutdown on detection.

## Security verification gate

Before GA, run focused audit of privilege boundary, nft compiler, rollback, parsing and web auth. Include fuzz/property tests for IP parsing, policy normalization, log regex boundaries, IPC codec and feed decompression. Test as non-root, root, compromised web service and malformed local IPC clients.
