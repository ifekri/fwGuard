# Quickstart: Validate the Foundation and Read-Only Discovery

**Purpose**: prove the feature works end to end without mutating a host. Commands run from the repository root. Expected results are observable, not asserted by prose.

## Prerequisites

- Rust toolchain `1.99.0` (pinned by `rust-toolchain.toml`) and `rustfmt`/`clippy`.
- A Rust `1.85.0` toolchain for the MSRV check (`rustup toolchain install 1.85.0`).
- Linux or WSL for runtime probes. Windows can run the offline suite but not host discovery.
- Optional: `nft` 1.0.x and `unshare` for the isolated check-only evidence step.
- No root, no network, and no live firewall access are needed for the normal suite.

## 1. Workspace gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --release --locked
cargo doc --workspace --no-deps
cargo +1.85.0 check --workspace --all-features --locked
```

**Expected**: every command exits `0`; the test summary reports zero failures; no network access is attempted.

## 2. Read-only discovery on fixtures

The fixture tests are the deterministic entry point:

```bash
cargo test -p fw-platform --test discovery_snapshot -- --nocapture
```

Scenarios and expected verdicts:

| Fixture | Expected verdict | Key assertion |
|---|---|---|
| `fixtures/hosts/ubuntu-24.04` | `supported`, `TierA` | Dual-stack SSH listeners, owner reported |
| `fixtures/hosts/ubuntu-22.04` | `supported`, `TierB` | `UNVERIFIED_PLATFORM` warning |
| `fixtures/hosts/debian-12` | `supported`, `TierA` | No false owner |
| `fixtures/hosts/debian-13` | `supported`, `TierA` | nft parsed |
| `fixtures/hosts/centos-stream-9` | `observe_only`, `TierC` | RHEL family detected, no apply claim |
| `fixtures/hosts/almalinux-9` | `observe_only`, `TierC` | `ID_LIKE` resolved |
| `fixtures/hosts/rocky-9` | `observe_only`, `TierC` | `ID_LIKE` resolved |
| UFW active | `observe_only` | `INCOMPATIBLE_OWNER`, no manager modified |
| Container markers | `unsupported` | `CONTAINER_UNSUPPORTED` |
| Unknown distro | `unsupported` | `UNSUPPORTED_DISTRO` |

Also assert that the recorded runner never saw `-f`, `flush`, `add`, or `delete`.

## 3. CLI diagnosis with JSON

```bash
cargo run -p fw-cli -- doctor --json
cargo run -p fw-cli -- status --json
cargo run -p fw-cli -- setup --observe --json
```

**Expected**: JSON matches the envelope in `contracts/cli.md`; `setup --observe` reports `apply_requested=false` and an empty `commands` list. On a non-Linux host, expect an explicit `UNSUPPORTED_OS`/observe-only result rather than a panic.

## 4. Policy validation and determinism

```bash
cargo run -p fw-cli -- policy validate --file fixtures/policies/dual-stack.toml --json
cargo run -p fw-cli -- policy compile --file fixtures/policies/dual-stack.toml --json
```

**Expected**:

- `validate` returns a 64-hex `content_hash`.
- Compiling twice produces byte-identical `text`.
- Reordering independent rules does not change the hash.
- The output uses only `fwguard_filter`/`fwg_*` names and family-correct sets.
- `default_input = preserve_existing` emits an unhooked chain.

## 5. Explain a decision

```bash
cargo run -p fw-cli -- policy explain \
  --file fixtures/policies/dual-stack.toml \
  --src 203.0.113.10 --dst 192.0.2.1 --port 22 --proto tcp --direction in --json
```

**Expected**:

- An explicit deny overlapping an ordinary allow names both rules and picks deny.
- A protected management source derived from the active SSH peer survives a policy deny.
- When the SSH peer is unavailable, the result falls back to configured emergency sources and states the missing evidence.
- With an external owner active, `effective=false` and the caveat names the owner.

## 6. Storage hardening (Linux)

Use a temporary root from the test suite; never point at `/var/lib/fwguard` during development.

```bash
cargo test -p fw-store -- --nocapture
```

**Expected**:

- Fresh migrations reach the current version; a second run is a no-op.
- A forced failing step leaves the previous version with no partial schema.
- A symlink ancestor and a non-regular file are rejected.
- The directory is `0700` and the database `0600` in the test root.
- A checksum mismatch aborts with `STORAGE_UNAVAILABLE` and no SQL text leaks.

## 7. Compatibility evidence

```bash
cargo test -p fw-platform compatibility
cat target/compatibility/compatibility.json
```

**Expected**: one row per tested cell; every `verified` row has `run_url` and `commit`; RHEL-family rows are `TierC`/`unverified` with `UNVERIFIED_PLATFORM`. No Tier A cell is `verified` without a run.

## 8. Isolated netns evidence (opt-in)

Only on a disposable Linux environment, never on the Windows host:

```bash
sudo unshare -n nft -c -f fixtures/nft/dual-stack.nft
```

**Expected**: exit `0`. This proves the golden batch parses against the kernel, not that it was applied. It is not part of the normal suite.

## 9. Pull-request gate

1. Create a branch and open a pull request against `main`.
2. Fill every field in `.github/pull_request_template.md`.
3. Wait for `format`, `lint`, `unit`, `build`, `doc`, `deny`, and `msrv`.
4. Break a test intentionally and confirm the pipeline blocks merge.
5. Restore the test, push, and confirm the pipeline turns green.

**Expected**: a red required check blocks merge; a green pipeline plus owner approval is the only merge path. The `netns` job runs when compiler or fixture files change.

## 10. Done criteria

| Criterion | Evidence |
|---|---|
| Builds, formats, lints, tests offline | Section 1 output |
| Discovery classifies all fixtures correctly | Section 2 test names |
| No mutation command issued | Section 2 runner assertions |
| Compiler is byte-deterministic | Section 4 diff and hash |
| Explain carries protected and owner caveats | Section 5 output |
| Storage is path- and permission-hardened | Section 6 tests |
| Compatibility claims are evidence-backed | Section 7 JSON |
| `nft -c` accepts the golden batch | Section 8 exit code |
| Merge requires green required checks | Section 9 observation |

## Current baseline note

At the date of this plan, the delivered code covers Sections 1, 2 (Debian/Ubuntu fixtures), 3, 4, 5 (policy-authored protection only), and 8. Sections 2 (RHEL fixtures), 5 (live-SSH derivation), 6 (hardened open), 7 (`compatibility.json`), and 9 (expanded CI) are the implementation tasks generated from this plan. A section is not "done" until its command passes.
