# Contract: Hardened SQLite Storage

**Scope**: how `fw-store` opens, validates, migrates, and protects the host database.

## Allowlisted roots

| Context | Root | Notes |
|---|---|---|
| Production | `/var/lib/fwguard` | Fixed; no environment override in an installed build |
| Test | `tempfile::TempDir` | Isolated per test; never `/var/lib/fwguard` |
| Ephemeral batches | `/run/fwguard` | Generated nft files only |
| Configuration | `/etc/fwguard` | TOML and future credentials |

Any other path is rejected with `INVALID_ARGUMENT`. No CLI flag or environment variable may redirect the production root.

## Open algorithm

1. Reject a path containing a symlink component (`symlink_metadata` on each ancestor).
2. Reject a non-regular database file or a hard link with an unexpected link count.
3. Create the directory `0700` if absent; assert owner `UID 0` in production.
4. Create the database `0600`; assert the mode before opening.
5. Refuse a filesystem reported as network-backed (`statfs` type allowlist on Linux).
6. Open with `rusqlite` and apply PRAGMAs.
7. Run migrations inside a single transaction; verify each checksum.

## PRAGMAs

```text
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA trusted_schema = OFF;
```

Connection count is bounded (single writer; readers pooled with a fixed cap). No SQL is built from user text; all statements are prepared with bound parameters.

## Schema v1

| Table | Purpose | Key invariants |
|---|---|---|
| `schema_migrations(version, checksum, applied_at, duration_ms)` | Applied migrations | Monotonic; checksum matches compiled migration |
| `policy_revisions(...)` | Revisions and lineage | Parent must exist; one `accepted` head per lineage |
| `rules(...)` | Typed rules per revision | `revision_id` foreign key; stable `id` |
| `ip_entries(...)` | Address entries | One family per row; `expires_at` optional |
| `audit_events(...)` | Append-only audit | No update/delete via the repository |
| `settings(...)` | Typed settings | Allowlisted keys only |

Later-phase tables (`feed_sources`, `feed_membership`, `detector_state`, `security_events`, `notifications`, `source_cursors`, `system_samples`) are defined in `docs/10-CONFIGURATION.md` and added with their phase.

## Migration contract

- Each migration is a Rust value with `version`, `checksum`, and an ordered statement list.
- A migration runs in one transaction; any failure rolls back the whole step, leaving the previous version (FR-012, invariant 9).
- A checksum mismatch aborts with `STORAGE_UNAVAILABLE` and never "repairs" silently.
- Before a schema upgrade, back up config, manifest, and database; verify the backup hash before touching active state.
- A corrupt or unreadable database permits read-only diagnosis from fixtures/artifacts but refuses mutation (`AC-015`).
- A read-only or full filesystem still allows read-only diagnosis; mutations return `STORAGE_UNAVAILABLE`.

## Error handling

- All `rusqlite` errors map to `STORAGE_UNAVAILABLE` without exposing SQL text, file paths outside the allowlist, or schema internals.
- Audit write failure blocks a mutation in later phases; the mechanism is defined now.
- No secret is stored in any table without proven encryption and key management; Phase 1 stores none.

## Test obligations

| Test | Layer |
|---|---|
| Fresh migrate reaches the current version; second run is a no-op | unit/integration |
| Forced failing step leaves the previous version and no partial schema | integration |
| Symlink ancestor rejected | `cfg(unix)` integration |
| `0700` directory / `0600` file enforced | `cfg(unix)` integration |
| Non-regular file rejected | integration |
| Checksum mismatch aborts | integration |
| Corrupt database refuses mutation, read-only path still works | integration |
| Network filesystem refused | `cfg(target_os = "linux")` integration |
| Concurrent writer respects `busy_timeout` | integration |

Windows runs the non-permission tests against a `tempfile` root; Unix-only tests are gated.
