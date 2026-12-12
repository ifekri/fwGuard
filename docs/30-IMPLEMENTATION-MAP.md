# Implementation Map — Phase 0 and Phase 1

**Status:** Active plan for the first two phases only.
**Date:** 2026-12-01
**Governing documents:** `docs/00-AGENT-INSTRUCTIONS.md`, `docs/20-IMPLEMENTATION-PLAN.md`, `docs/28-TRACEABILITY.md`.
**Feature specification:** `specs/001-fwguard-foundation/spec.md`.

This map is the bounded plan required by `docs/00-AGENT-INSTRUCTIONS.md` §4. It states what will be built, which invariants apply, which tests prove it, and how conflicts between specification files are resolved before code is written.

## 1. Scope and non-goals

### In scope

| Task | Deliverable | Owning crate(s) |
|---|---|---|
| T000 | Cargo workspace, pinned toolchain, lockfile, CI, ADRs | workspace, `.github/`, `docs/adr/` |
| T001 | Stable error codes, exit-code mapping, structured redacted diagnostics | `fw-core` |
| T002 | Typed IPv4/IPv6 address, CIDR, range and port parsers | `fw-core` |
| T003 | Typed policy model, revision lineage, priority tiers, canonicalization | `fw-policy` |
| T004 | OS/capability discovery interface with injectable command and probe sources | `fw-platform` |
| T005 | SQLite schema and Rust migrations | `fw-store` |
| T006 | Typed IPC envelopes, size limits, peer-credential authorization, idempotency | `fw-ipc` |
| T007 | Read-only `fwguard status`, `fwguard doctor`, `--json` | `fw-cli` |
| T010 | Listener, interface and SSH session inventory | `fw-platform` |
| T011 | Active firewall ownership and boot-loader detection | `fw-platform` |
| T012 | Canonical nftables compiler with managed names | `fw-nft` |
| T013 | Check-only `nft -c` validation and semantic diff | `fw-nft`, `fw-policy` |
| T014 | Policy explain engine with external-chain caveats | `fw-policy` |
| T015 | Observe-mode and non-destructive setup preview | `fw-cli`, `fw-policy` |

### Explicit non-goals

- No `nft -f`, no table creation, no rule mutation, no recovery arming, no package installation.
- No daemon listening socket, no web UI, no detectors, no feeds, no notifications, no clustering.
- No claim that any P0 feature is `verified`. Phase 0/1 can only move a feature to `in_progress`.
- No Tier A platform claim. The designated test environment is Ubuntu 22.04 (Tier B).

## 2. Workspace and crate boundaries

```text
crates/
  fw-core/      stable errors, IDs, address/port parsing, redaction, hashing
  fw-policy/    typed policy, canonicalization, precedence, diff, explain
  fw-platform/  probe abstraction, OS/capability, firewall owners, listeners/SSH
  fw-nft/       managed names, deterministic compiler, check-only validation plan
  fw-store/     SQLite schema, forward/backward migrations, revision/audit repository
  fw-ipc/       versioned envelopes, framing, peer identity, authorization, idempotency
  fw-cli/       read-only command surface and JSON output
  fw-testkit/   fake runner/probe source, fixture loader, fixed clock
fixtures/
  hosts/        recorded host evidence for supported/conflict/container/unknown
  policies/     valid and invalid typed policy candidates
  nft/          golden compiler output
```

`fw-daemon`, `fw-recovery`, `fw-web`, `fw-installer`, `fw-detectors`, `fw-intelligence`, `fw-monitor` and `fw-notify` are intentionally absent until their phase. See `docs/adr/0001-phase0-phase1-workspace-subset.md`.

## 3. Invariants for this increment

1. **No host mutation.** The only host interactions are read-only probes and `nft -c` check-only validation. A fake runner is used in every deterministic test.
2. **Determinism.** Canonical policy content, canonical hash and compiled output are byte-stable for the same input, and equivalent input order produces the same result.
3. **No user text becomes syntax.** Comments, interface names, and object names are validated; user input never selects a table, chain, set, executable, or shell fragment.
4. **Family correctness.** An address belongs to exactly one family; `Both` compiles family-correct rules instead of mixing syntax.
5. **Fail closed on input.** Invalid or ambiguous input is rejected before a candidate can be compiled or validated.
6. **Deny precedence is explicit.** Protected management exception outranks explicit admin deny, which outranks ordinary allow; every decision emits a trace.
7. **External ownership is disclosed.** A managed ACCEPT is never presented as end-to-end reachability when another firewall owner is active.
8. **Authorization is credential-derived.** Request fields never establish identity; unauthorized mutation and conflicting idempotent replay are rejected.
9. **Durability is transactional.** A failed migration leaves the store at its previous version.
10. **Honest status.** Unimplemented or unverified behavior is labelled, never stubbed as success.

## 4. Specification conflict register and resolutions

`docs/00-AGENT-INSTRUCTIONS.md` §3 precedence is applied: safety/access restoration, then policy semantics, then data/IPC consistency, then behavior specs, then phase sequencing, then UX.

| ID | Conflict | Resolution |
|---|---|---|
| C-01 | `docs/29-SETTING-CATALOG.md` nests `mode` under `[system]`; the example in `docs/10-CONFIGURATION.md` shows a top-level `mode`. | Canonical location is `[system].mode`. A legacy top-level key is not accepted in strict mode; a future migration may translate it explicitly. |
| C-02 | `docs/07-RECOVERY.md` describes a 60–120 s window; `docs/29-SETTING-CATALOG.md` allows 60–300 s with default 90. | Canonical supported range is 60–300 s, default 90. The narrower range is an initial tested band, not the schema limit. Phase 2 concern; recorded here to prevent a later silent change. |
| C-03 | `docs/06-POLICY-ENGINE.md` lists high-trust allow (tier 3) before explicit admin deny (tier 4), while `docs/29-SETTING-CATALOG.md` defaults `manual_deny_precedence = deny_wins` and the note requires deterministic explicit-deny handling. | Evaluation order is: protected management exception, explicit admin deny, high-trust allow, temporary ban, intelligence, service allow, default. Rendering may show tiers in numeric order, but the decision algorithm applies deny-wins. The trace names the precedence decision. |
| C-04 | `docs/07-RECOVERY.md` manifest states (`armed`, `confirmed`, `restored`, `failed`) differ from `docs/26-DATA-CONTRACTS.md` transaction states (`validated`, `armed`, `applied_pending`, `confirmed`, `restoring`, `restored`, `failed`). | Canonical Phase 2 state machine is the union with explicit transitions; `applied_pending` and `restoring` are required intermediate states. Not implemented in Phase 0/1. |
| C-05 | `docs/05-COMPATIBILITY.md` makes Ubuntu 24.04 Tier A mandatory, but the designated test environment is Ubuntu 22.04 Tier B. | No Tier A support claim is made in this increment. Compatibility output must state the evidence source and mark Tier A cells `unverified`. |
| C-06 | `docs/02-FEATURE-CATALOG.md` lists `MGT-012` diagnostics as P1, while `T007` in Phase 0 requires a read-only `doctor`. | Phase 0/1 delivers a read-only diagnostic subset. `MGT-012` remains `in_progress`, not `verified`, until the P1 doctor coverage and platform matrix exist. |
| C-07 | `docs/04-REQUIREMENTS.md` makes listener inventory P0 (`FR-003`), but `T010` places it in Phase 1. | Phase sequencing governs implementation order. `FR-003` is not claimed verified until T010 tests pass; the spec records this dependency. |
| C-08 | `docs/11-CLI-TUI.md` defines process exit codes 0 and 2–9; `docs/13-API.md` defines a stable error-code taxonomy. | One mapping table in `fw-core`: every error code maps to exactly one exit code. CLI output uses the API taxonomy and the documented exit code. |
| C-09 | `docs/03-ARCHITECTURE.md` proposes the full crate set, but Phase 0/1 must not create privileged or mutating components. | Only the Phase 0/1 subset is created. Deferred crates are documented in ADR 0001 and added when their phase starts. |
| C-10 | `docs/10-CONFIGURATION.md` example includes `[firewall].manage_input`; `docs/29-SETTING-CATALOG.md` does not list it. | `manage_input` is retained as a typed boolean for Phase 3 configuration; Phase 0/1 does not read operator config files. |
| C-11 | `docs/06-POLICY-ENGINE.md` requires recovery to be armed before mutation, while Phase 1 only validates. | Phase 1 has no mutation, so arming is not applicable. The compiler returns a validation plan, never an apply plan. Phase 2 owns arming. |
| C-12 | `docs/19-TEST-STRATEGY.md` requires isolated `nft` integration tests, but Gate G0 requires ordinary tests to run unprivileged and untouched. | Normal `cargo test` uses fixtures and a fake runner only. `nft -c` in a disposable network namespace is a separate, opt-in evidence step and never part of the default suite. |
| C-13 | `docs/29-SETTING-CATALOG.md` `[system].mode` allows `maintenance`; `docs/26-DATA-CONTRACTS.md` revision mode allows only `observe` and `enforcing`. | Runtime/system mode may be `observe`, `enforcing`, or `maintenance`; a persisted policy revision may only be `observe` or `enforcing`. |
| C-14 | `docs/04-REQUIREMENTS.md` `NFR-006` sets a p95 latency target, but no benchmark environment exists in Phase 1. | No latency claim is made. A benchmark harness is deferred; the status matrix records `unmeasured`. |
| C-15 | The feature spec listed `conflict` and `degraded` among Phase 0/1 discovery verdicts; `docs/05-COMPATIBILITY.md` defines `conflict` as an owner that may invalidate semantics and `degraded` as a limited runtime subsystem, and directs active owners to `OBSERVE_ONLY`. | Phase 0/1 emits only `supported`, `observe_only`, and `unsupported`. An active foreign owner is `observe_only` with `INCOMPATIBLE_OWNER` (or `UNKNOWN_LAYOUT`). `conflict` and `degraded` stay in the taxonomy for later phases. Confirmed by clarification 2026-12-01. |
| C-16 | The feature spec referenced a "protected management source" without defining its origin; `docs/06-POLICY-ENGINE.md` makes the active SSH path and configured emergency sources the protected exception, while the typed model also allows policy-authored `protected` rules. | Protected management is derived from live discovery evidence (established SSH peer plus configured emergency sources) and passed to explain as top precedence; policy-authored `protected = true` rules are additive, not the only source. Confirmed by clarification 2026-12-01. |
| C-17 | `docs/05-COMPATIBILITY.md` limited the target matrix to Debian/Ubuntu; the operator direction of 2026-12-01 requires CentOS Stream, AlmaLinux, and Rocky Linux. | Add RHEL-family detection as Tier C (detect-only) in Phase 0/1 and refuse EOL CentOS Linux 8. Never claim apply. RPM packaging, SELinux policy, and firewalld certification move to a later compatibility phase with their own evidence. `docs/05` now lists the rows explicitly. |

## 5. Verification commands

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

Optional, isolated, opt-in evidence on Linux (never default, never on a production host):

```text
sudo unshare -n nft -c -f fixtures/nft/dual-stack.nft
```

## 6. Phase gates

- **G0:** all normal tests run unprivileged, use fixtures, and cannot touch host rules; no netfilter subprocess is enabled by default.
- **G1:** dry-run works on the designated Tier B host; foreign owners are untouched; every uncertainty is surfaced. Tier A remains unverified.

## 7. Status reporting rule

After each task, report: requirement IDs, exact files changed, commands run, observed results, limitations, and the next task. A task is `done` only when its own tests pass. A feature is `verified` only when the acceptance scenario in `docs/21-ACCEPTANCE.md` passes on a declared platform; that cannot happen in Phase 0/1.
