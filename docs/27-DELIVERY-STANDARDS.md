# Repository Quality, Documentation and Delivery Standards

## Engineering conventions

- Follow Rust API design, Rustfmt, Clippy and small crate boundaries. Public modules require rationale and documented invariants.
- Avoid `unwrap`/`expect` in production paths exposed to malformed input or host failures. Use typed errors with contexts; a panic cannot be an acceptable validation response.
- Avoid unsafe Rust. Any unavoidable `unsafe` must be minimized, audited, justified in an ADR and covered with targeted tests.
- Validate bytes/paths and all external commands; never call a shell with interpolated arguments or accept raw nft program strings from API.
- Prefer stable, deterministic output; keep platform-specific detection behind interfaces that can be simulated without root.
- Provide cancellation/timeouts and work-budget accounting for each network/log/notification task.
- No unbounded in-memory logs, feeds or packet-level event queues.

## Required root files as implementation grows

```text
Cargo.toml
Cargo.lock
rust-toolchain.toml
README.md
LICENSE
SECURITY.md
CONTRIBUTING.md
CHANGELOG.md
.github/workflows/ci.yml
crates/
packaging/debian/
packaging/systemd/
packaging/examples/
tests/
fixtures/
docs/
```

`LICENSE` must be chosen by project owner before public release; do not copy third-party source licenses incorrectly or imply code provenance. Generated artifacts and vendor assets require explicit license review.

## Architecture Decision Records

Create `docs/adr/` and record decisions for: nftables backend and no-touch policy; recovery design; firewall ownership conflicts; local IPC vs HTTP privileges; SQLite storage; policy precedence; dynamic feed trust; web authentication; official distro compatibility; optional clustering. ADR format: context, options, decision, consequences, testing and rollback.

## Documentation expectations

- Novice install guide (observe first), supported OS matrix and prerequisites.
- CLI reference generated from code; API schema generated from typed server methods.
- Security model with threat/limitations, emergency rollback and recovery diagrams.
- Examples for IPv4/IPv6, nonstandard SSH, web server, container ports and network source restrictions.
- Upgrade/migration guide and tested uninstall plan.
- Compatibility evidence page with actual CI outputs; avoid promises of every kernel/host.
- Changelog entries for observable behavior changes, security fixes and breaking schema revisions.

## Release artifact policy

- Produce release `.deb` files for each verified distro/arch; cross-compilation alone is not compatibility evidence.
- Record compiler/toolchain, commit SHA, dependency lockfile, build flags, SBOM and artifact checksums.
- Sign release metadata and packages where appropriate, verify install origin and publish a trusted update path.
- CI publishes only after mandatory tests and security gate; failed or missing kernel/VM tests block related platform GA.
- Public security advisories must specify affected versions, fix and workaround. Provide private disclosure method.

## Delivery checklist per milestone

1. Rust implementation present and builds from clean clone.
2. Required unit/negative/fault-injection tests run and outputs recorded.
3. Existing supported-OS test matrix still passes.
4. No uncontrolled change to foreign firewall or management connectivity.
5. Updated config/schema/API CLI documentation and migration notes.
6. New features clearly marked with status and P0/P1/P2 tier.
7. Security and resource impacts recorded; rollback path remains functional.
8. User-facing messages explain actual outcome and next action.

## Final product acceptance boundary

A polished dashboard cannot compensate for unverified packet semantics or missing out-of-band recovery. Release claims must be tied to concrete tests and supported environments. The product must be safe to install in observe mode long before it is safe to enable enforcement on arbitrary VPS configurations.
