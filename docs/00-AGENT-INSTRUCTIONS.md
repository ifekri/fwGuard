# Coding Agent Contract

## 1. Mission

Build an independently designed, security-conscious, easy-to-operate **Linux server firewall and intrusion-monitoring application**, written in Rust. The first target is Ubuntu Server and Debian. Prefer correct, reviewable safety properties over feature count and cleverness.

## 2. Absolute instructions

1. **Use Rust for application code:** all binaries, daemons, libraries, installer logic, HTTP service, browser UI implementation, automation logic and test harnesses. No application logic in Python, Perl, Go, PHP, Bash, JavaScript or TypeScript. Declarative packaging files, systemd unit files, test fixtures and CSS are allowed. Browser UI may use Rust-generated WebAssembly; never require a Node.js runtime on the target server.
2. **Do not reuse or translate any external implementation.** Implement from the behavior contracts in this package. External library dependencies must pass provenance and license review.
3. **Respect phase gates.** Implement P0 before P1, and P1 before risky P2. Phase status must reflect tests actually passed.
4. **Preserve host access and host ownership.** Never execute `nft flush ruleset`, reset the entire netfilter configuration, alter another tool's tables, change SSH server configuration or disable another firewall automatically.
5. **Fail closed for administration, fail safely for deployment.** Invalid inputs are rejected before any mutation. Missing safety guarantees stop rule application. First install must not silently change default DROP policy.
6. **No false claims.** Simulated diagnostics, unavailable adapters, partially implemented detectors and unsupported network topologies must be visibly identified.
7. **No network access in deterministic tests.** All feeds, notifications, GeoIP and remote agents use local fixtures/mocks. Real integration tests run only in isolated VMs or network namespaces with explicit opt-in.
8. **Deterministic Rust build:** pinned toolchain in `rust-toolchain.toml`, committed `Cargo.lock`, no floating Git dependencies, CI on reproducible inputs.
9. **No secrets in source or logs.** Use 0600 root-owned files or a controlled system credential store; avoid plaintext tokens in command arguments, URL query strings and process environments when avoidable.
10. **No hidden privilege escalation.** Privileged actions are in a narrow root service with authenticated local IPC. Other services run unprivileged and cannot execute arbitrary shell commands.
11. **Always validate and explain.** Every CLI/API error returns a stable error code, human message and remediation where safe.
12. **Review every conflicting requirement** against the invariant hierarchy below; do not silently pick a convenient shortcut.

## 3. Precedence

1. System safety and access restoration (`07-RECOVERY`, `17-SECURITY`).
2. Policy semantics and compatibility (`05-COMPATIBILITY`, `06-POLICY-ENGINE`).
3. Data/IPC consistency (`10-CONFIGURATION`, `13-API`, `26-DATA-CONTRACTS`).
4. Behavior specifications (`04-REQUIREMENTS` and module documents).
5. Stage sequencing (`20-IMPLEMENTATION-PLAN`).
6. UX choices and operator convenience.

## 4. Workflow per phase

- Read all cross-referenced requirements before changing source.
- Produce a bounded phase plan with affected crates, invariants, tests, and verification commands.
- Write the minimal implementation that satisfies the phase, accompanied by unit, integration and negative tests.
- Run `cargo fmt --all -- --check`, strict `cargo clippy`, `cargo test --workspace`, and relevant isolated-system tests.
- Report passing/failing tests, unimplemented items and residual risks. Commit only after tests pass.
- Do not ask the user to approve routine implementation details already resolved here. Escalate only safety-critical ambiguities.

## 5. Definition of done for any task

A task is done only with: executable Rust implementation, input validation, structured error handling, actionable operator output, deterministic test coverage, updated documentation, and evidence that affected safety invariants still pass.

## 6. Design boundaries

- Host firewall, not an upstream volumetric DDoS scrubbing service.
- Monitor and react to threats, but do not promise malware detection or automatic vulnerability remediation.
- Optional web console is not a justification to expose a root-equivalent service publicly.
- A recognized feature is not automatically safe on every host. Gate it by detected platform capability.
- Do not silently make the product a router/NAT appliance. Forwarding and NAT belong to an explicitly separate P2 mode.
