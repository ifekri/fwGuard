# Rust System Architecture

## Execution and trust boundaries

```text
                 +------------------------------+
                 | User terminal: fwguard CLI/TUI|
                 +---------------+--------------+
                                 | Unix domain socket
                                 | authenticated SO_PEERCRED
                                 v
 +------------------+   +-------------------------------+    +-------------------+
 | Optional Web UI  |-->| Privileged fwguardd service    |--->| native nft utility|
 | unprivileged     |   | IPC authority + policy owner  |    | atomic batches    |
 | Rust HTTPS/SSR   |   | single writer + audit         |    +-------------------+
 +------------------+   +---+------------+--------------+
                            |            |
                +-----------+            +-------------------+
                v                                            v
          SQLite state                             Read-only log ingestion
          safe revisions                           detector and health jobs
                ^                                            |
                |           independent recovery             v
                +---------- fwguard-recovery <------- audit/alerts
                           systemd timer/service
```

No HTTP request invokes `nft` directly. No web process runs as root. The daemon must not accept arbitrary command lines, arbitrary file paths or raw nft programs from clients. Operators edit typed policy objects; a compiler produces nftables commands.

## Rust workspace layout (proposed, may be refined with ADR)

```text
Cargo.toml
Cargo.lock
rust-toolchain.toml
crates/
  fw-core/           # typed domain objects, policy decisions, validation
  fw-platform/       # distro/kernel/service discovery, capability probes
  fw-policy/         # policy normalization, precedence, semantic diff
  fw-nft/            # nftables compiler, apply, inspect, reconcile
  fw-store/          # SQLite migrations, audit, revisions, TTL persistence
  fw-detectors/      # log sources, parser fixtures, decision thresholds
  fw-intelligence/   # feed ingestion, GeoIP, ASN, dynamic DNS
  fw-monitor/        # health/stats, integrity and process observers
  fw-notify/         # alert queue and notification adapters
  fw-ipc/            # versioned Unix socket protocol and authorizer
  fw-daemon/         # privileged server and task scheduler
  fw-cli/            # clap CLI + ratatui interactive TUI
  fw-recovery/       # independent rollback executable
  fw-web/            # optional Rust web server and Rust browser UI
  fw-installer/      # Rust install/upgrade/restore logic
  fw-testkit/        # isolated fixtures, fake command runner and clock
packaging/
  debian/
  systemd/
  apparmor/
  examples/
fixtures/
tests/
docs/
```

## Dependencies and implementation guidance

- Rust stable toolchain pinned to a tested version; minimum supported compiler recorded in CI.
- `clap` for command language, `serde` and `toml`/`serde_json` for typed configuration, `thiserror` for domain errors, `tracing` for structured diagnostics, `tokio` where async tasks help.
- `ipnet`/`std::net` for address semantics; `rusqlite` in serialized writer mode for local state; `chrono` or `time` for UTC presentation, monotonic `Instant` for runtime leases.
- `nix` or `rustix` for Unix peer credentials and privilege boundaries; `notify` for targeted file changes; bounded-regex engine for log patterns.
- TUI via `ratatui`/`crossterm`; Rust server HTTP via `axum` or equivalent. Use a Rust UI framework (e.g. Leptos) for client interactivity if needed; use no handwritten application JavaScript.
- Keep the `nft` CLI as a controlled, argument-array subprocess initially; typed compiler emits bounded ephemeral policy files. Direct netlink is an optional optimization and must retain the same semantics and audit.
- Concrete library versions and feature flags must be verified at implementation time rather than blindly frozen from this document.

## Responsibilities

### `fwguardd` (root)

Only writer of policy, database and protected configuration. Owns `/run/fwguard/control.sock` with restricted permissions. Performs capability checks, policy compile/validate/apply, reconciliation, event decisions and audit. Separates asynchronous unprivileged workload where feasible. Limit subprocess execution to pinned absolute executables and fixed argument templates; no shell interpolation.

### `fwguard` CLI/TUI (user)

Displays policy and health, collects typed edits, requests transaction begin/confirm/rollback via IPC. A root caller may mutate; non-root caller may view only data permitted by explicit authorization. When run through `sudo`, preserve original SSH/session hints as advisory metadata but do not assume it proves remote origin.

### `fwguard-web` (unprivileged, P1)

Serves local/private browser UI and calls daemon via tightly scoped Unix socket methods. Admin authentication and authorization live here **and are rechecked** at the daemon. Bind to 127.0.0.1 and `::1` by default, no public listen socket or default password. HTTP service must never be the sole access path for rollback.

### `fwguard-recovery` (root)

Separate executable under independent systemd timer/service. Reads signed/permission-protected recovery record, verifies transaction ID/deadline/state, restores previous accepted owned ruleset if unconfirmed, and records evidence. Must operate if `fwguardd` is dead or state DB is temporarily unavailable. Recovery state stored outside the main database with atomic write+fsync semantics.

## Concurrency model

- Single serialized mutation queue for rules and policy revisions; optimistic `expected_revision` for clients.
- Separate bounded task pools for log ingestion, download, notifications and stats. No network call while holding firewall mutation lock.
- All background tasks have cancellation, deadlines, work budgets, rate limits and health counters.
- Local DB stores desired/accepted policies and event metadata. Kernel is authoritative about effective nft state and is reconciled, not guessed.
- Startup checks kernel drift. On drift, report it; automatically reapply only within owned tables and only if configured and safe.

## State directories

- `/etc/fwguard/config.toml`: root-owned, 0640 or tighter; non-secret operator settings.
- `/etc/fwguard/policy.d/`: root-owned profiles and explicit rules, validated before use.
- `/var/lib/fwguard/state.db`: root-owned SQLite and migrations.
- `/var/lib/fwguard/recovery/`: durable rollback manifest and last accepted compiled policy.
- `/var/cache/fwguard/feeds/`: bounded data feeds and signed metadata.
- `/run/fwguard/`: Unix sockets, locks and temporary check files with secure permissions.
- Logs in journald with optional minimal log file export; no credentials or full access tokens.

## Protocol evolution

IPC uses explicit `api_version`, typed request/response and stable error codes. Breaking changes require version negotiation and tests for upgrade/downgrade. Network-facing interfaces must never expose raw policy compiler primitives.
