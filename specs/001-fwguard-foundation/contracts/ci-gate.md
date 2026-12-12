# Contract: Pull-Request Gate and CI

**Scope**: the delivery rule chosen on 2026-12-01 — every change arrives as a reviewed pull/merge request, and merge is blocked until real automated checks pass.

## Branch and merge policy

- `main` is protected: no direct pushes, no force pushes, no deletions.
- Every change — code, docs, fixtures, workflows — goes through a pull request.
- At least one owner approval is required; `CODEOWNERS` review is required for `fw-nft/`, `fw-store/`, `fw-ipc/`, `.github/`, and `docs/adr/`.
- History is linear (squash or rebase); merge commits are disabled.
- A red required check blocks merge. Disabling, renaming, or weakening a required check is itself a reviewed change.

## Workflow jobs

| Job | Tool | Required | Notes |
|---|---|---|---|
| `format` | `cargo fmt --all -- --check` | Yes | |
| `lint` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Yes | No `continue-on-error` |
| `unit` | `cargo test --workspace --all-features --locked` | Yes | Offline, unprivileged; no network |
| `build` | `cargo build --workspace --release --locked` | Yes | |
| `doc` | `cargo doc --workspace --no-deps` + doctests | Yes | |
| `deny` | `cargo deny check` (advisories, licenses, bans, sources) | Yes | Locked dependency policy |
| `msrv` | `cargo +1.85.0 check --workspace --all-features --locked` | Yes | Turns the declared MSRV into evidence |
| `netns` | `sudo unshare -n nft -c -f fixtures/nft/dual-stack.nft` | Conditional | Runs on `fw-nft/`, `fixtures/nft/`, or workflow changes; not on a developer host |

## Triggers and concurrency

```yaml
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
```

- The toolchain is pinned (`1.99.0`); `--locked` is used everywhere.
- Dependency caches key on `Cargo.lock`.
- The `netns` job runs only where elevated isolation is available and never on a non-disposable host.

## Failure and rebuild policy

- A failing required job blocks merge; the author fixes the cause and pushes again, which re-runs the full pipeline.
- Re-running a job without a code change is allowed only for infrastructure flakiness and must be visible in the run history.
- Deleting or skipping a test to make the pipeline green is prohibited; a genuine unsupported case is recorded as an explicit `unsupported` path with a test.
- The pipeline must stay offline and unprivileged except for the isolated `netns` job.

## Pull-request template fields

Every pull request states:

1. Feature and requirement IDs (`FR-*`, `AC-*`, task ID, map entry).
2. Exact files and crates changed.
3. Commands run and observed results (not "tests pass").
4. Risk and blast radius; whether any host interaction is read-only.
5. Rollback or revert plan.
6. Limitations and unverified platforms.
7. Confirmation that no required check was bypassed.

## Evidence

- CI publishes the run URL, commit SHA, toolchain version, and `compatibility.json` artifact.
- A support claim is valid only for a `verified` cell with a run URL (`contracts/compatibility.md`).
- A red or missing cell is reported as `unverified`, never omitted.

## Feature intake

- A new feature starts as a spec under `specs/` and a corresponding task list; implementation lands only through pull requests that reference it.
- No feature is `verified` without its acceptance scenario and test evidence.
- The baseline commit is the initial Phase 0/1 delivery; all later additions follow this contract.

## Exceptions

- Emergency security fix: a pull request is still required; the review may be expedited, and the required checks still run.
- Infrastructure outage: merge may be delayed, never bypassed. If a check cannot run, the change is `unverified` and cannot ship a support claim.
