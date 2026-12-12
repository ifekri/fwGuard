# Research: FWGuard Foundation and Read-Only Discovery

**Date**: 2026-12-01 | **Plan**: [plan.md](./plan.md) | **Spec**: [spec.md](./spec.md)

Phase 0 research resolves every unknown in the plan's Technical Context. Each entry records the decision, the rationale, and the alternatives considered. No `NEEDS CLARIFICATION` remains.

---

## R1. Rust toolchain and MSRV

- **Decision**: Keep the development and CI toolchain pinned at `1.99.0` (`rust-toolchain.toml`) and declare MSRV `1.85` in `Cargo.toml`. Add a required `msrv` CI job that runs `cargo +1.85.0 check --workspace --all-features --locked`. If any dependency cannot compile on `1.85`, bump the declared MSRV in the same pull request with a recorded reason; never silently raise the floor.
- **Rationale**: The repository already pins `1.99.0` and declares `1.85`. The mismatch is only a problem if it is untested. A dedicated MSRV job turns the declaration into evidence and matches the Tier B requirement to test the older toolchain.
- **Alternatives considered**: (a) Delete the MSRV declaration — rejected, it hides a real compatibility target. (b) Pin everything to `1.85` — rejected, it forfeits current compiler diagnostics and is not what the operator installed. (c) Ignore the mismatch — rejected, it violates NFR-014/NFR-015 evidence discipline.

## R2. Multi-distro platform strategy (Debian, Ubuntu, RHEL family)

- **Decision**: Introduce a `DistroFamily` enum covering `Debian`, `Ubuntu`, `CentOsStream`, `AlmaLinux`, `RockyLinux`, and `Rhel`, with a separate `ReleaseEvidence` record (version, codename, `ID_LIKE`, EOL status, tier). Parse `ID_LIKE` transitively (`rhel fedora`, `centos rhel fedora`). Classification emits `supported`, `observe_only`, or `unsupported` exactly as clarified; the RHEL family is **detect-only (Tier C)** in Phase 0/1 — it can be diagnosed, never apply-certified.
- **Rationale**: CentOS Linux 8 is EOL and CentOS Stream is a rolling preview; AlmaLinux and Rocky Linux track RHEL minor versions. Treating them as one "CentOS" bucket would produce false support claims. A family enum plus explicit release evidence lets `doctor` explain exactly what is and is not verified.
- **Alternatives considered**: (a) Add only a boolean `is_rhel` — rejected, it cannot distinguish Stream from EOL CentOS or Alma/Rocky. (b) Claim RHEL support immediately — rejected, it violates FR-018/SC-009 and the honesty invariant. (c) Shell out to `rpm`/`dnf` for detection — rejected for Phase 0/1; `/etc/os-release` is read-only and sufficient for classification.
- **Consequences**: `fw-platform::os_release` gains family detection and tests; `capability.rs` gains RHEL-family reason codes; fixtures add `centos-stream-9`, `almalinux-9`, `rocky-9`. Packaging (RPM), SELinux policy, and `firewalld` coexistence certification are later phases and are recorded as such.

## R3. nftables capability probing across distributions

- **Decision**: Probe `nft --version` and a fixed set of feature expressions in an isolated network namespace when privileged evidence is available; otherwise use version-and-distribution heuristics and mark unproven features `unknown`. Never infer a feature from the distro name alone. Phase 0/1 records the probe plan but does not execute `nft -f`.
- **Rationale**: RHEL 8/9, Debian 12/13, and Ubuntu 22.04/24.04 ship different nftables/kernel combinations; set timeouts, interval sets, and `comment` placement vary. A probe with an explicit `unknown` state prevents silent incompatibility.
- **Alternatives considered**: (a) Assume the newest syntax everywhere — rejected, old kernels reject it. (b) Parse package versions only — rejected, backports and custom kernels diverge. (c) Require a privileged probe for every run — rejected, it breaks the offline/unprivileged default.
- **Consequences**: `fw-nft::validate` keeps the check-only plan; the CI netns job is the only place a real probe runs.

## R4. CI gating and required checks

- **Decision**: One `ci.yml` with independent jobs: `format`, `lint`, `unit`, `build`, `doc`, `deny`, `msrv`, and `netns` (opt-in/privileged). `format`, `lint`, `unit`, `build`, `doc`, `deny`, and `msrv` are required for merge; `netns` runs on a schedule and on changes to `fw-nft`, `fixtures/nft`, or the compiler. Add concurrency cancellation, `--locked` everywhere, and a pinned toolchain action. No job may use `continue-on-error` for a required check.
- **Rationale**: The operator requires real, principled tests and a rebuild after failure. Independent jobs fail fast and make the failing layer obvious; `--locked` prevents dependency drift; concurrency avoids wasted runs.
- **Alternatives considered**: (a) One monolithic job — rejected, slow and opaque. (b) Allow `continue-on-error` on lint — rejected, it defeats the gate. (c) Run the privileged netns job on every PR — rejected, it is slow and needs elevated capabilities.
- **Consequences**: Branch protection lists the required job names; a red required job blocks merge. The `netns` job is advisory-but-required for compiler changes and recorded as evidence, not as a substitute for unit tests.

## R5. Test layering, determinism, and property testing

- **Decision**: Six layers: unit (pure functions), property (`proptest` for address ranges, canonicalization, and parse-without-panic), golden (nft output and policy hashes), integration (crate boundaries with fixtures), isolated network (`unshare -n` + `nft -c`), and compatibility (container/VM matrix). The normal suite is layers 1–4 only, offline and unprivileged. Every safety claim links to a test name and a layer.
- **Rationale**: "Real and principled" means the test proves the property, not that a command returned zero. Property tests cover the infinite input space that example tests miss; golden files catch byte drift; the isolated layer proves kernel acceptance.
- **Alternatives considered**: (a) Example tests only — rejected, weak coverage of range/canonicalization edges. (b) Fuzz-only — rejected, slow and non-deterministic for normal CI; `cargo-fuzz` can be added later as a nightly job. (c) Coverage-percentage gate — rejected, coverage is not safety evidence (docs/19).
- **Consequences**: Add `proptest`, `tempfile`, and `insta` as dev-dependencies with locked versions; keep test data in `fixtures/`.

## R6. Hardened SQLite storage and path policy

- **Decision**: Allow exactly two roots: the installed path `/var/lib/fwguard` (production) and a caller-supplied `tempfile` root (tests). Reject any other path, any symlink component, any non-regular database file, and any path on a network filesystem. Create the directory `0700` (owner `UID 0` in production), the database `0600`, and open with `O_NOFOLLOW` semantics via `std::fs` checks before `rusqlite::Connection::open`. Apply `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=FULL`, and a bounded connection count. Migrations carry a SHA-256 checksum; a mismatch aborts. Back up config, manifest, and database before a schema upgrade; verify the hash before touching active state.
- **Rationale**: The state file controls firewall policy and audit history. Path traversal, symlink swaps, and permissive modes are realistic local attacks. SQLite is the operator's explicit choice and is already the schema owner in `fw-store`.
- **Alternatives considered**: (a) `Connection::open(path)` with caller trust — rejected, the current implementation and a symlink are enough to redirect writes. (b) A custom file format — rejected, SQLite gives transactions, WAL, and tooling. (c) Encryption at rest in Phase 1 — deferred; it needs key management that does not exist yet, and secrets are explicitly out of scope for the store.
- **Consequences**: `fw-store::store` gains a `StorageRoot`/`open_hardened` API and Unix permission tests; Windows tests skip permission assertions and use the temp root. Corruption handling returns `STORAGE_UNAVAILABLE` without leaking SQL.

## R7. Pull-request-only governance and feature intake

- **Decision**: Protect `main`: no direct pushes, no force pushes, required review, required status checks, and linear history. Every change — code, docs, fixtures, workflow — arrives as a pull request using `.github/pull_request_template.md`, which asks for feature/requirement IDs, files changed, tests run with results, risk, rollback, and limitations. New features additionally require an approved spec under `specs/` before implementation. CODEOWNERS requires owner review for `fw-nft`, `fw-store`, `fw-ipc`, `.github/`, and `docs/adr/`.
- **Rationale**: The operator's answer to the intake question was "pull/merge request only." A template plus branch protection turns that into an enforceable process rather than a convention.
- **Alternatives considered**: (a) Direct commits with post-hoc review — rejected, it defeats the gate. (b) A separate paid-request workflow — rejected by the operator's answer. (c) No template — rejected, it produces unverifiable claims.
- **Consequences**: Document the exact required check names; add a short `CONTRIBUTING` note pointing at the template and the spec-first rule.

## R8. Compatibility evidence format

- **Decision**: Generate `compatibility.json` with one row per `(family, release, architecture, kernel, nft_version, gate)` and fields `tier`, `status` (`verified` | `unverified` | `failed`), `run_url`, `commit`, `date`, and `reason_code`. Only `verified` rows may appear in user-facing support claims; `unverified` rows are shown as such with the missing evidence named.
- **Rationale**: docs/05 requires machine-readable evidence and forbids fabricated badges. A fixed schema lets CI, `doctor`, and the future UI consume the same truth.
- **Alternatives considered**: (a) A Markdown table only — rejected, it cannot be gated in CI. (b) A free-form JSON blob — rejected, it drifts. (c) Claim Tier A for all Debian/Ubuntu — rejected by C-05.
- **Consequences**: Add the schema to `contracts/compatibility.md`; the CI job writes the artifact and fails if a `verified` row lacks a run URL.

## R9. Protected management derivation

- **Decision**: `fw-platform` exposes discovered management evidence: established SSH session peers (source address, interface, port, family) and configured emergency sources from typed config. `fw-policy::explain` accepts a `ProtectedSet` and evaluates it ahead of explicit admin deny and ordinary allow. Policy-authored `protected = true` rules remain additive. Evidence is timestamped and never taken from request JSON.
- **Rationale**: The clarified FR-010 and C-16 require live derivation; an operator who declares a deny that would cut the current SSH path must still see protection survive within the owned chains in Phase 0/1.
- **Alternatives considered**: (a) Policy-authored only — rejected by the clarification. (b) Trust a client-supplied peer — rejected, it violates the credential-derived identity rule. (c) Auto-apply the protected set to the kernel — rejected, Phase 0/1 has no apply path.
- **Consequences**: Extend the discovery report and the explain input; add fixtures for "SSH peer present", "no peer evidence", and "policy deny overlaps peer".

## R10. Packaging and OS certification staging

- **Decision**: Phase 0/1 delivers source, fixtures, and CI. Debian packaging and systemd units are Phase 3 (T036); RPM packaging, SELinux policy, and `firewalld` coexistence are a later compatibility phase with their own gates. No package artifact or support badge is produced now.
- **Rationale**: The operator wants "install and it just works," but a premature package would imply verification that does not exist and could damage a host. The phase model already sequences packaging after safe apply.
- **Alternatives considered**: (a) Ship a `.deb` now — rejected, there is no apply path or recovery yet. (b) Ship a universal install script — rejected, it hides distro differences and violates the no-script-execution rule.
- **Consequences**: Document the packaging plan in the roadmap; keep `docs/05` as the authoritative matrix and add RHEL rows only when evidence exists.
