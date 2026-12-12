# Contributing to FWGuard

Thank you for your interest in contributing to FWGuard! This repository follows strict safety and code-quality standards because firewall bugs can lock operators out of remote servers.

## Ground Rules

1. **English only:** All code, comments, documentation, commit messages, PR descriptions, and UI strings must be written in clear English.
2. **Rust-only application logic:** All executables, libraries, tests, HTTP handlers, and packaging helpers are implemented in Rust (`rust-toolchain.toml` pins `1.99.0`, `edition = "2021"`). Do not introduce Python, Node.js, Go, or shell application scripts. Declarative `systemd` unit files, packaging metadata, CSS, and test fixtures are allowed.
3. **Never touch host firewalls in default tests:** Ordinary `cargo test` runs must remain unprivileged and offline. All host probes, `nft` commands, log sources, and timers must go through injectable traits (`CommandRunner`, `ProbeSource`, `TimerController`, `LogSource`, `Clock`) with deterministic fixtures or fakes.
4. **Be honest about verification status:** Never mark a feature `verified` in [docs/28-TRACEABILITY.md](docs/28-TRACEABILITY.md) without real Linux VM / network-namespace acceptance evidence.
5. **Preserve foreign firewall ownership:** Never invoke `nft flush ruleset` or modify non-FWGuard tables/chains.

## Repository Structure

```text
crates/
  fw-core/       Stable error codes, typed IPv4/IPv6/CIDR/port parsers, hashing, redaction
  fw-policy/     Typed policy document, canonical ordering, deny-wins explain, diff, presets
  fw-platform/   Read-only host OS, kernel, capability, interface, listener, and SSH discovery
  fw-nft/        Deterministic namespaced nftables compiler and `nft -c` validation plan
  fw-recovery/   Two-phase apply/confirm/rollback state machine and `fwguard-recovery` binary
  fw-detectors/  Bounded OpenSSH log ingestion, deduplication, and sliding-window ban engine
  fw-store/      Hardened SQLite migrations, revisions, audit log, and detector persistence
  fw-ipc/        Length-prefixed JSON envelopes, SO_PEERCRED role auth, idempotency cache
  fw-daemon/     Privileged single-writer `fwguardd` daemon, Unix IPC server, traffic collector
  fw-web/        Unprivileged Axum SSR web console (`fwguard-web`) with TLS 1.3 and Fluent i18n
  fw-cli/        `fwguard` CLI binary for local discovery, installation, and daemon administration
  fw-installer/  Pure-Rust safe installation, SHA-256 verification, and uninstallation logic
  fw-testkit/    Shared deterministic test fakes, fixtures, and fixed clocks
packaging/
  systemd/       Hardened systemd service and timer units
fixtures/        Deterministic host evidence, policy TOML, and golden `.nft` outputs
docs/            Guides, ADRs, and authoritative design specification pack
```

## Development Workflow

### Prerequisites

- Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`rustup` automatically selects `1.99.0` with `rustfmt` and `clippy`).
- For optional Linux `nft -c` verification in an isolated network namespace: Linux with `nftables` (`nft`) and `unshare`.

### Required Checks Before Opening a PR

Run the full CI check suite from the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --release
```

Every change should include:
- Unit tests covering happy paths and edge cases
- Negative / failure-mode tests for safety-critical validation, recovery, or authorization paths
- Documentation updates if CLI flags, IPC methods, config keys, or support guarantees change

### Commit and PR Guidelines

- Keep pull requests focused on a single vertical slice or bug fix.
- Use Conventional Commits style (`feat(nft): ...`, `fix(recovery): ...`, `docs(guides): ...`, `test(web): ...`).
- Read [docs/00-AGENT-INSTRUCTIONS.md](docs/00-AGENT-INSTRUCTIONS.md) and [docs/27-DELIVERY-STANDARDS.md](docs/27-DELIVERY-STANDARDS.md) for architecture and safety precedence rules.

### Automated Release Publishing After PR Approval

FWGuard automates release builds whenever a Pull Request with a version bump is approved and merged into `main`:
1. Use the [Prepare Release PR workflow](.github/workflows/prepare-release-pr.yml) (`workflow_dispatch` -> choose `patch`, `minor`, or `major`) or manually update `[workspace.package].version` in `Cargo.toml` on a PR branch.
2. GitHub CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) validates formatting, clippy, docs, tests, and release builds; [`.github/CODEOWNERS`](.github/CODEOWNERS) routes PR approval to maintainers.
3. Once approved and merged into `main`, [`.github/workflows/release.yml`](.github/workflows/release.yml) automatically builds `x86_64` and `aarch64` `.tar.gz` and `.deb` packages, generates `SHA256SUMS` and build provenance attestations, and publishes the GitHub Release `vX.Y.Z` consumed by `fwguard-updater.timer`. (Commits on `main` without a version bump or marked `[skip release]` skip publishing.)

## License

By contributing, you agree that your contributions will be dual-licensed under the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at the user's option.
