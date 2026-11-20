# Implementation Plan, Work Breakdown and Release Gates

**Approach:** small vertical Rust increments, with compile/test before advancing. Do not attempt all feature modules in one code generation step. The plan is ordered by safety dependencies rather than UI convenience.

## Phase 0 — Foundation and invariants

**Goal:** repository builds, basic domain model exists; absolutely no host mutation.

| Task | Deliverable | Test |
|---|---|---|
| T000 | Cargo workspace with agreed crates, pin toolchain, lockfile and CI | `cargo build --workspace`, format, clippy and unit test. |
| T001 | Stable error codes + structured tracing framework | Verify JSON errors and redaction. |
| T002 | Typed IPv4/IPv6/address-range parsers | Unit+property tests, boundary cases. |
| T003 | Typed policy model with revisions/priority | Deterministic normalization and conflict fixture. |
| T004 | OS and capability discovery interface with mocked command runner | Snapshot tests for supported/conflict/unknown hosts. |
| T005 | SQLite schema and Rust migrations | Migration/up/down compatibility fixtures, rollback. |
| T006 | Typed IPC envelopes + Unix peer credential validator | Unauthorized mutation denied. |
| T007 | Read-only `fwguard status`, `doctor`, `--json` | No mutations, stable output snapshots. |

**Gate G0:** All ordinary tests run unprivileged and cannot touch host rules. No netfilter subprocess enabled by default.

## Phase 1 — Read-only discovery and policy compiler

| Task | Deliverable | Test |
|---|---|---|
| T010 | Linux listener/interface/SSH session inventory | Nonstandard SSH and dual stack fixtures. |
| T011 | Active firewall ownership detection | UFW, firewalld, iptables-nft and foreign nft tests. |
| T012 | Canonical nftables compiler with isolated managed names | Golden output for IPv4+IPv6. |
| T013 | `nft -c` validation and semantic diff | Invalid candidate rejected without mutation. |
| T014 | Policy explain engine with external-chain caveats | Decision table fixtures. |
| T015 | Observe mode and non-destructive setup preview | Install smoke ensures no policy changes. |

**Gate G1:** Full dry-run works on Tier A OS. Other firewall owners remain untouched; every risky uncertainty is surfaced.

## Phase 2 — Independent recovery and safe policy application

| Task | Deliverable | Test |
|---|---|---|
| T020 | Durable manifest with sha/owner/path validation | Corruption, power-loss simulation, restart. |
| T021 | Rust recovery binary and standalone systemd timer/service | Kill daemon recovery VM test. |
| T022 | Single-writer atomic nft apply + readback verification | Simulated check/apply/readback failure. |
| T023 | Two-phase apply/confirm/rollback with revision lock | Complete state-machine tests. |
| T024 | Protected SSH path/guarded onboarding | Live SSH nonstandard port rollback VM. |
| T025 | Boot restore and ownership reconciliation | Reboot before/after confirmation. |
| T026 | Emergency CLI for local root console | Simulated no-DB recovery. |

**Gate G2:** **Zero unexpected permanent lockouts across VM fault matrix.** No active service deployment beyond disposable test VM until gate passes.

## Phase 3 — Core firewall administration and usability

| Task | Deliverable | Test |
|---|---|---|
| T030 | Allow/deny/ignore IP sets + CIDR handling | Overlap/precedence and kernel packet probes. |
| T031 | Temp entries + timeouts + reboot reconciliation | Expiry tests incl. dual stack. |
| T032 | TCP/UDP port and interface rules | Packet matrix test. |
| T033 | CLI rule CRUD, export, history and diff | CLI snapshots + transaction tests. |
| T034 | Ratatui onboarding + rule/IP screens + audit | PTY keyboard and terminal recovery tests. |
| T035 | Profile `observe`, `ssh-only`, `web`, `custom` | Safe and unsafe change preview tests. |
| T036 | Signed Debian packaging and systemd hardening | Fresh install/reinstall/reboot matrix. |

**Gate G3:** P0 firewall management is operational on Tier A platforms, with monitored rollback and confirmed policy persistence.

## Phase 4 — SSH detection and v1 operational readiness

| Task | Deliverable | Test |
|---|---|---|
| T040 | Journald reader + file tailer with durable cursor | Rotation/replay/gap/failure fixtures. |
| T041 | OpenSSH parsers and provenance | Positive+negative adversarial cases. |
| T042 | Threshold engine and protected source exemptions | Dedup, sliding window, repeat offense. |
| T043 | Ban proposal queue integrated with typed policy | Multiple concurrent events and expiry. |
| T044 | Structured audit/health and doctor coverage | Correlation and source evidence tests. |
| T045 | Installation/update/uninstall guides and scripts-free release | Package matrix and failure injection. |
| T046 | End-to-end first-install & recovery demo | Disposable VPS-like VM proof. |

**Gate G4 — v1 candidate:** All P0 FRs tested; no false P1 feature status; manual security review of IPC/compiler/recovery. Support claims limited to verified OS/architecture cells.

## Phase 5 — Main security extensions (P1)

| Task | Deliverable | Test |
|---|---|---|
| T050 | FTP/mail/web/WAF detector profiles | Service-specific log corpus. |
| T051 | Threat feeds + safe HTTP/ZIP/parser/cache | Malformed/oversized/SSRF fixtures. |
| T052 | GeoIP and ASN local database adapters | Snapshot staleness and dual stack lookup. |
| T053 | Dynamic DNS trusted-management support | DNS poisoning/TTL/last-good behavior. |
| T054 | Resource metrics and alerts | Time-series retention and notification retry. |
| T055 | Optional Rust browser console with RBAC/MFA | Web security suite and IPC boundaries. |
| T056 | Docker/VPN detection and accurate warnings | Published-container-port tests. |
| T057 | Reverse proxy client IP provenance + cloud adapter | Proxy forgery tests and sandbox provider. |
| T058 | Preset backups and scheduled reports | Diff/restore/data consistency. |
| T059 | P1 SYN/UDP rate control, connection/port scanning controls | Kernel feature probes, legitimate-load/false-positive packet probes. |

**Gate G5:** Each P1 feature enters a release only with isolated tests and opt-in default as specified.

## Phase 6 — Optional advanced capabilities (P2)

T060: cluster coordinator/agents with mTLS and per-node recovery.  
T061: file integrity and process/user anomaly monitors, alert-only baseline.  
T062: advanced distributed scanning correlation and explicit subnet escalation.  
T063: explicit forward/NAT plus container bridge support.  
T064: secure single-packet authorization/port knocking.  
T065: messenger/blocked-access UX at application layer.  
T066: reporting, hosting panel adapters and external reputation submissions.  
T067: adversarial audit and performance tuning at large scale.  
T068: bounded declarative service parser framework and safe custom detectors.  
T069: optional mail relay, queue and privilege-event monitors with synthetic fixtures.

**Gate G6:** Each advanced feature independently gated by threat model, tests and compatibility evidence; none weakens P0 recovery guarantees.

## Task execution template for coding model

For each task produce: `requirements satisfied`, `files/crates changed`, `implementation notes`, `commands run`, `test result evidence`, `risk assessment`, `open issues` and `next task`. If a task cannot be implemented correctly due to unavailable OS facilities, deliver tested explicit `unsupported` path and identify missing capabilities rather than fake behavior.
