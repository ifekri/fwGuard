# ADR 0001 — Phase 0/1 Workspace Subset

**Status:** Accepted
**Date:** 2026-12-01

## Context

`docs/03-ARCHITECTURE.md` proposes a full crate set including the privileged daemon, independent recovery binary, web server, installer, detectors, intelligence, monitor, and notification modules. `docs/20-IMPLEMENTATION-PLAN.md` requires Phase 0 and Phase 1 to be read-only and to avoid host mutation.

Creating empty mutating crates early would invite accidental privilege or subprocess code before recovery exists. The architecture document explicitly allows refinement with an ADR.

## Decision

Create only the crates required by Phase 0 and Phase 1:

- `fw-core`, `fw-policy`, `fw-platform`, `fw-nft`, `fw-store`, `fw-ipc`, `fw-cli`, `fw-testkit`.

Defer `fw-daemon`, `fw-recovery`, `fw-web`, `fw-installer`, `fw-detectors`, `fw-intelligence`, `fw-monitor`, and `fw-notify` to their phase. The CLI is read-only in this increment and must not open a listening socket.

## Consequences

- The workspace builds and tests without root, without systemd, and without `nft` apply.
- No privileged binary or socket exists before independent recovery is implemented.
- Phase 2 adds `fw-recovery` and the mutating daemon with its own ADR and gate.

## Testing

`cargo test --workspace` must pass with no network and no elevated privilege. A test asserts that the Phase 0/1 command surface contains no apply, flush, or install command.

## Rollback

Revert this ADR and add crates only when the corresponding phase gate is approved. Adding a crate is additive and does not alter existing crate APIs.
