# Implementation Plan: FWGuard Foundation and Read-Only Discovery

**Branch**: `001-fwguard-foundation` | **Date**: 2026-12-01 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/001-fwguard-foundation/spec.md`, plus the operator direction recorded on 2026-12-01 (multi-distro coverage, pull-request-only delivery, engineered CI, hardened SQLite storage).

## Summary

Deliver Phase 0 and Phase 1 of FWGuard as a Rust-only Cargo workspace: typed domain model, deterministic validation, read-only host and firewall-owner discovery, a namespaced nftables compiler, opt-in check-only validation, semantic diff, policy explanation, durable SQLite state, and a versioned local IPC contract. The increment performs **no host mutation** and does not install, enable, or apply firewall policy.

The 2026-12-01 direction adds four cross-cutting constraints without changing the read-only boundary:

1. **Platform abstraction** for Debian, Ubuntu, and the RHEL family (CentOS Stream, AlmaLinux, Rocky Linux) on `x86_64`/`aarch64`, with honest evidence tiers; enforcement certification stays in later phases.
2. **Pull-request-only delivery** with required, real CI checks that block merge and cannot be bypassed.
3. **A layered test system** (unit, property, golden, integration, isolated netns, compatibility) that is deterministic and offline by default.
4. **Hardened SQLite storage** at an allowlisted path with strict ownership, permissions, and symlink-safe handling.

The "no other tools needed" product goal is the Phase 2–6 roadmap (`docs/20-IMPLEMENTATION-PLAN.md`); this feature delivers the foundation that makes it safe, not the enforcement surface itself.

## Technical Context

**Language/Version**: Rust 2021, pinned toolchain `1.99.0` (`rust-toolchain.toml`); declared MSRV `1.85` in `Cargo.toml` with a dedicated MSRV CI job. MSRV/toolchain reconciliation is recorded as R1 in [research.md](./research.md).

**Primary Dependencies**: `clap` 4.5 (CLI), `serde` 1 + `serde_json` 1 (contracts), `toml` 0.8 (policy/config), `rusqlite` 0.32 with `bundled` SQLite, `sha2` 0.10 (hashes), `thiserror` 2 (errors), `uuid` 1 (stable IDs), `chrono` 0.4 (UTC), `tracing` 0.1 + `tracing-subscriber` 0.3 (diagnostics). Dev-only additions: `proptest` (property tests), `tempfile` (store isolation), `insta` (snapshot review). Every version is locked in `Cargo.lock`.

**Storage**: One SQLite database per host at `/var/lib/fwguard/state.db` (`0600`, directory `0700`, owner `UID 0`); `journal_mode=WAL`, `foreign_keys=ON`, bounded `busy_timeout`, limited connection count, prepared statements. Checksummed forward migrations with transactional rollback; backup and hash verification before upgrade. Configuration at `/etc/fwguard/config.toml` (`0600`, directory `0700`), ephemeral generated batches under `/run/fwguard`. Tests use an isolated temporary root, never a host path.

**Testing**: `cargo test --workspace --all-features --locked` offline; property tests for parsers and canonicalization; golden fixtures for nft output and policy hashes; fixture-driven discovery with a fake `CommandRunner`; an opt-in isolated `unshare -n nft -c` job; a staged container/VM compatibility matrix. No normal test requires root or network.

**Target Platform**: Linux `x86_64` and `aarch64`. Tier A candidates: Ubuntu 24.04, Debian 12/13. Tier B: Ubuntu 22.04/26.04. RHEL family (CentOS Stream 9/10, AlmaLinux 9/10, Rocky Linux 9/10): **detect-only Tier C** until certified. Windows compiles and runs the offline suite only; it is never a runtime target.

**Project Type**: Multi-crate Rust workspace plus a single `fwguard` CLI binary; library crates only, no daemon or mutating component in this phase.

**Performance Goals**: local `status`/`doctor` p95 < 300 ms on the reference VM; compile 10k rules < 1 s; migration < 500 ms; bounded memory on untrusted input. Targets are measured and published, never assumed (NFR-006, C-14).

**Constraints**: zero host mutation; `nft` only through an injectable runner and only in `-c` mode; no network in normal tests; no user text into nft, SQL, shell, or filesystem paths; pull-request-only merge; Rust-only application logic.

**Scale/Scope**: one host per install; 8 crates; eventual 100k combined IPv4/IPv6 entries stored in sets rather than per-entry rules; Phase 0/1 remains read-only.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

`.specify/memory/constitution.md` is still the unfilled project template: it defines no principles, version, or ratification date. It therefore cannot supply enforceable gates. This is recorded as a **WARNING**, not a silent pass; ratifying the constitution is a recommended follow-up. The effective gates for this plan are the binding operator rules in `AGENTS.md`, `docs/00-AGENT-INSTRUCTIONS.md`, and the feature spec.

| Gate | Source | Status |
|---|---|---|
| G-A No host mutation in Phase 0/1 | spec FR-015, map invariant 1 | PASS |
| G-B Rust-only application logic | `AGENTS.md`, spec assumption | PASS |
| G-C Deterministic offline tests | FR-017/FR-020, NFR-017 | PASS |
| G-D Pull-request-only + required CI | FR-019, NFR-015 | PASS |
| G-E Hardened SQLite path/permissions | FR-021, NFR-003/010/011 | PASS |
| G-F Honest platform claims | FR-018, `docs/05`, map C-05 | PASS (RHEL family detect-only) |
| G-G No user text into syntax | FR-007/FR-016, map invariant 3 | PASS |

No gate violation requires justification. The only scope expansion (RHEL-family detection) is bounded to detection and evidence, with enforcement explicitly withheld.

**Post-design re-check**: the Phase 1 artifacts keep every gate. The compiler contract has no apply path, the IPC contract exposes read-only methods, the storage contract allows only the installed path or an isolated test root, and the CI contract makes a red pipeline unmergeable. See [research.md](./research.md), [data-model.md](./data-model.md), and [contracts/](./contracts/).

## Project Structure

### Documentation (this feature)

```text
specs/001-fwguard-foundation/
├── plan.md              # This file
├── research.md          # Phase 0 decisions
├── data-model.md        # Phase 1 entities and rules
├── quickstart.md        # Phase 1 validation guide
├── contracts/
│   ├── cli.md           # command surface, JSON envelope, exit codes
│   ├── ipc.md           # local request envelope and read-only methods
│   ├── policy-schema.md # typed TOML policy schema v1
│   ├── nft-output.md    # managed names, grammar, escaping, no apply
│   ├── compatibility.md # capability verdicts and compatibility.json
│   ├── storage.md       # path allowlist, permissions, migrations
│   └── ci-gate.md       # required checks and PR-only governance
├── checklists/
│   └── requirements.md
└── tasks.md             # created later by /speckit.tasks
```

### Source Code (repository root)

```text
crates/
├── fw-core/       # errors, IDs, address/port/domain parsing, redaction, hashing, clock
├── fw-policy/     # typed policy, canonicalization, precedence, diff, explain
├── fw-platform/   # probes, OS/capability, distro adapters, firewall owners, listeners/SSH
├── fw-nft/        # managed names, deterministic compiler, check-only validation plan
├── fw-store/      # SQLite schema, hardened open, migrations, revision/audit repositories
├── fw-ipc/        # versioned envelopes, framing, peer identity, authorization, idempotency
├── fw-cli/        # read-only command surface and JSON output
└── fw-testkit/    # fake runner/probe source, fixture loader, fixed clock, temp roots

fixtures/
├── hosts/         # ubuntu-24.04, ubuntu-22.04, debian-12, debian-13,
│                  # centos-stream-9, almalinux-9, rocky-9, unknown
├── policies/      # valid, invalid and order-variant candidates
└── nft/           # golden compiled output

.github/
├── workflows/ci.yml
├── pull_request_template.md
└── CODEOWNERS
```

**Structure Decision**: Keep the eight-crate workspace already delivered by T000–T015. Extend `fw-platform` with a distro-adapter module rather than adding a new crate; the abstraction is small and belongs with capability detection. `fw-store` gains a hardened-open module. CI and governance files stay declarative. No new application crate is introduced for this feature.

## Phases and Workstreams

### Phase 0 (research) outputs

- [research.md](./research.md) resolves MSRV, multi-distro strategy, CI gating, SQLite hardening, PR-only governance, and nft capability probing. No `NEEDS CLARIFICATION` remains.

### Phase 1 (design) outputs

- [data-model.md](./data-model.md): entities, fields, validation rules, state transitions, relationships.
- [contracts/](./contracts/): CLI, IPC, policy schema, nft output, compatibility, storage, CI gate.
- [quickstart.md](./quickstart.md): end-to-end validation scenarios with expected outcomes.

### Implementation sequence (feeds `/speckit.tasks`)

1. **Platform abstraction (FR-018)**: add `DistroFamily::{Rhel, CentOsStream, Alma, Rocky}` and `RhelVersion` evidence; extend `os_release` parsing for `ID_LIKE="rhel fedora"`; add fixtures and classification tests. No apply claim.
2. **Protected management (FR-010, C-16)**: derive protected sources from discovered SSH peers and configured emergency sources; feed them into the explain engine ahead of policy rules; add fixture-driven tests.
3. **CI gate (FR-019/FR-020)**: expand `ci.yml` with format, lint, test, build, doc, dependency audit, MSRV, and opt-in netns jobs; add PR template and CODEOWNERS; document branch protection.
4. **Storage hardening (FR-021)**: allowlisted path, `0700`/`0600`, symlink and non-regular-file rejection, WAL/foreign-keys/busy-timeout, checksummed migrations, backup-before-upgrade, unsafe-filesystem refusal.
5. **Compatibility evidence (FR-018, SC-009)**: `compatibility.json` schema and fixture matrix; no unverified cell shown as supported.
6. **Test layering (FR-020, SC-012)**: add property tests for ranges/canonicalization, golden nft snapshots, and an isolated netns job.

## Complexity Tracking

> Filled because the operator direction adds scope beyond the original Debian/Ubuntu-only assumption.

| Addition | Why Needed | Simpler Alternative Rejected Because |
|---|---|---|
| RHEL-family distro adapters and fixtures | Operator requires CentOS/Alma coverage; architecture must not preclude it | Debian/Ubuntu-only would require a breaking refactor later and contradicts FR-018 |
| Separate CI netns job | Real `nft -c` evidence is the only way to catch syntax/feature regressions | Compiler unit tests alone cannot prove kernel acceptance |
| Hardened storage module | Host state is security-sensitive and attacker-adjacent | Plain `Connection::open` leaves symlink, permission, and path-traversal risk |

## Verification Commands

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --release --locked
cargo doc --workspace --no-deps
cargo deny check          # added with the CI task
cargo +1.85.0 check --workspace   # MSRV job
```

Optional, isolated, opt-in evidence (never default, never on the Windows host):

```text
sudo unshare -n nft -c -f fixtures/nft/dual-stack.nft
```

## Risks and Mitigations

| Risk | Mitigation |
|---|---|
| RHEL-family detection guesses wrong (EOL CentOS Linux vs Stream) | Refuse unknown/EOL with reason codes; require version evidence; no apply claim |
| CI netns job is flaky or privileged | Run it as a separate opt-in job; keep the required suite offline and unprivileged |
| MSRV drifts from pinned toolchain | Dedicated `1.85.0` job; bump MSRV only with a recorded decision |
| Storage hardening breaks tests on Windows | Tests use `tempfile` roots; permission assertions are `cfg(unix)` |
| PR-only rule bypassed by admins | Branch protection + CODEOWNERS + documented revocation procedure |
