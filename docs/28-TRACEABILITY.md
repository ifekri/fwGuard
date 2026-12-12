# Feature-to-Task Traceability and Verification Matrix

The IDs below come from the independent product feature catalog. This is a planning/verification index, **not a claim that any feature is implemented**. Every row begins with status `planned`. Change it only after the relevant test evidence and operator documentation exist. Each task in the mapping is defined in `20-IMPLEMENTATION-PLAN.md`; a range such as `T020–T025` covers prerequisite subtasks.

The acceptance reference for each P0 feature must include one or more mandatory `AC-*` scenarios from `21-ACCEPTANCE.md` and relevant `FR-*` requirements in `04-REQUIREMENTS.md`. For P1 and P2, define feature-specific acceptance tests before changing status.

| Feature ID | Priority | Description | Task(s) | Release evidence gate | Status |
|---|---|---|---|---|---|
| `FW-001` | P0 | Stateful IPv4/IPv6 host filter | `T012,T032` | G4 + relevant P0 AC | `planned` |
| `FW-002` | P0 | Inbound port policy | `T032` | G4 + relevant P0 AC | `planned` |
| `FW-003` | P0 | Outbound visibility | `T007` | G4 + relevant P0 AC | `planned` |
| `FW-004` | P1 | Outbound restrictions | `T032` | G5 + module acceptance | `planned` |
| `FW-005` | P0 | Permanent allow/deny | `T030` | G4 + relevant P0 AC | `planned` |
| `FW-006` | P0 | Temporary allow/deny | `T031` | G4 + relevant P0 AC | `planned` |
| `FW-007` | P0 | Rule search and precedence | `T014` | G4 + relevant P0 AC | `planned` |
| `FW-008` | P0 | Per-interface policy | `T010` | G4 + relevant P0 AC | `planned` |
| `FW-009` | P0 | Safe preview and rollback | `T020-T025` | G4 + relevant P0 AC | `planned` |
| `FW-010` | P0 | Defaults and presets | `T035` | G4 + relevant P0 AC | `planned` |
| `FW-011` | P1 | Advanced packet controls | `T059` | G5 + module acceptance | `planned` |
| `FW-012` | P1 | Port scan behavior | `T059` | G5 + module acceptance | `planned` |
| `FW-013` | P1 | Bogon rules | `T051` | G5 + module acceptance | `planned` |
| `FW-014` | P1 | Controlled ICMP | `T032` | G5 + module acceptance | `planned` |
| `FW-015` | P1 | Large address sets | `T051` | G5 + module acceptance | `planned` |
| `FW-016` | P1 | SSH trusted source profiles | `T035` | G5 + module acceptance | `planned` |
| `FW-017` | P2 | Port knocking / SPA | `T064` | G6 + module acceptance | `planned` |
| `FW-018` | P2 | Router/forwarding/NAT mode | `T063` | G6 + module acceptance | `planned` |
| `FW-019` | P2 | Block explanation page | `T065` | G6 + module acceptance | `planned` |
| `FW-020` | P1 | Rule templates | `T035` | G5 + module acceptance | `planned` |
| `DET-001` | P0 | OpenSSH failures | `T041` | G4 + relevant P0 AC | `planned` |
| `DET-002` | P0 | Automatic temporary bans | `T042` | G4 + relevant P0 AC | `planned` |
| `DET-003` | P1 | FTP authentication | `T050` | G5 + module acceptance | `planned` |
| `DET-004` | P1 | Mail authentication | `T050` | G5 + module acceptance | `planned` |
| `DET-005` | P1 | HTTP server login/error | `T050` | G5 + module acceptance | `planned` |
| `DET-006` | P1 | WAF events | `T050` | G5 + module acceptance | `planned` |
| `DET-007` | P1 | Distributed pattern on one host | `T050` | G5 + module acceptance | `planned` |
| `DET-008` | P1 | Port/connection floods | `T059` | G5 + module acceptance | `planned` |
| `DET-009` | P1 | Failed-login escalation | `T042` | G5 + module acceptance | `planned` |
| `DET-010` | P2 | User-defined detectors | `T068` | G6 + module acceptance | `planned` |
| `DET-011` | P2 | Multi-host correlated attacks | `T060` | G6 + module acceptance | `planned` |
| `DET-012` | P1 | Proxy-aware identity | `T057` | G5 + module acceptance | `planned` |
| `DET-013` | P2 | Mail-sending abuse | `T069` | G6 + module acceptance | `planned` |
| `DET-014` | P2 | Login success / privilege events | `T069` | G6 + module acceptance | `planned` |
| `INT-001` | P1 | Threat feed fetch | `T051` | G5 + module acceptance | `planned` |
| `INT-002` | P1 | Import/export | `T051` | G5 + module acceptance | `planned` |
| `INT-003` | P1 | GeoIP country | `T052` | G5 + module acceptance | `planned` |
| `INT-004` | P1 | ASN | `T052` | G5 + module acceptance | `planned` |
| `INT-005` | P1 | Dynamic DNS | `T053` | G5 + module acceptance | `planned` |
| `INT-006` | P1 | Abuse reputation | `T057` | G5 + module acceptance | `planned` |
| `INT-007` | P1 | IP lookup | `T052` | G5 + module acceptance | `planned` |
| `INT-008` | P1 | CIDR aggregation | `T002,T051` | G5 + module acceptance | `planned` |
| `INT-009` | P2 | Provider reputation scoring | `T057` | G6 + module acceptance | `planned` |
| `MON-001` | P0 | Security event log | `T044` | G4 + relevant P0 AC | `planned` |
| `MON-002` | P0 | Service + firewall health | `T044` | G4 + relevant P0 AC | `planned` |
| `MON-003` | P1 | Host performance | `T054` | G5 + module acceptance | `planned` |
| `MON-004` | P1 | Notifications | `T054` | G5 + module acceptance | `planned` |
| `MON-005` | P1 | Log viewer | `T055` | G5 + module acceptance | `planned` |
| `MON-006` | P2 | File integrity | `T061` | G6 + module acceptance | `planned` |
| `MON-007` | P2 | Process anomaly | `T061` | G6 + module acceptance | `planned` |
| `MON-008` | P2 | User/account change | `T061` | G6 + module acceptance | `planned` |
| `MON-009` | P2 | Resource overload | `T061` | G6 + module acceptance | `planned` |
| `MON-010` | P2 | Mail queue/relay | `T069` | G6 + module acceptance | `planned` |
| `MON-011` | P2 | File and directory watcher | `T061` | G6 + module acceptance | `planned` |
| `MON-012` | P1 | Configuration profiles | `T058` | G5 + module acceptance | `planned` |
| `MON-013` | P1 | Statistics dashboard | `T054` | G5 + module acceptance | `planned` |
| `MON-014` | P1 | Policy drift detection | `T025` | G5 + module acceptance | `planned` |
| `MON-015` | P2 | Incident exports | `T066` | G6 + module acceptance | `planned` |
| `MGT-001` | P0 | Rust CLI | `T033` | G4 + relevant P0 AC | `planned` |
| `MGT-002` | P0 | Rust TUI | `T034` | G4 + relevant P0 AC | `planned` |
| `MGT-003` | P1 | Rust web console | `T055` | G5 + module acceptance | `planned` |
| `MGT-004` | P0 | OS detection / packaging | `T036` | G4 + relevant P0 AC | `planned` |
| `MGT-005` | P0 | Upgrade/uninstall | `T045` | G4 + relevant P0 AC | `planned` |
| `MGT-006` | P1 | Profiles and backups | `T058` | G5 + module acceptance | `planned` |
| `MGT-007` | P1 | HTTP API | `T006,T055` | G5 + module acceptance | `planned` |
| `MGT-008` | P1 | Proxy and container awareness | `T056` | G5 + module acceptance | `planned` |
| `MGT-009` | P1 | Cloud edge adapter | `T057` | G5 + module acceptance | `planned` |
| `MGT-010` | P2 | Cluster operations | `T060` | G6 + module acceptance | `planned` |
| `MGT-011` | P2 | Hosting panel integration | `T066` | G6 + module acceptance | `planned` |
| `MGT-012` | P1 | Diagnostics / doctor | `T007` | G5 + module acceptance | `planned` |
| `MGT-013` | P1 | Scheduled reports | `T058` | G5 + module acceptance | `planned` |
| `MGT-014` | P2 | Public IP reputation submission | `T066` | G6 + module acceptance | `planned` |

## Phase 0/1 implementation evidence (T000–T015)

The feature rows above stay `planned`: a feature is `verified` only after its
acceptance scenarios run on a declared supported platform. The table below
records what the current Rust workspace actually implements and how it is
tested. It is deliberately narrower than the feature catalog.

| Task | Status | Crate(s) | Evidence | Not yet covered |
|---|---|---|---|---|
| T000 | implemented | workspace | `cargo build --workspace`, `cargo fmt --check`, `cargo clippy -D warnings` | release packaging |
| T001 | implemented | `fw-core` | `cargo test -p fw-core` (error/exit mapping, redaction) | tracing exporter |
| T002 | implemented | `fw-core` | `cargo test -p fw-core` (address/port boundaries) | property-test harness |
| T003 | implemented | `fw-policy` | `cargo test -p fw-policy` (canonical order, diff, explain) | TUI editors |
| T004 | implemented | `fw-platform` | `cargo test -p fw-platform` + `tests/discovery_snapshot.rs` | live matrix hosts |
| T005 | implemented | `fw-store` | `cargo test -p fw-store` (migrations, revisions, audit) | down-migration fixtures |
| T006 | implemented | `fw-ipc` | `cargo test -p fw-ipc` (framing, auth, idempotency) | live socket daemon |
| T007 | implemented | `fw-cli` | `cargo test -p fw-cli`; `fwguard status/doctor --json` | snapshot files per host |
| T010 | implemented | `fw-platform` | listener/interface/sshd unit tests + snapshot suite | nonstandard live SSH host |
| T011 | implemented | `fw-platform` | UFW/firewalld/iptables/foreign-nft tests + snapshot suite | live firewalld host |
| T012 | implemented | `fw-nft` | golden `fixtures/nft/dual-stack.nft` | larger rule corpus |
| T013 | implemented | `fw-nft` | `nft -c -f` in isolated netns, exit 0 | automated CI netns job |
| T014 | implemented | `fw-policy`/`fw-cli` | decision-order tests + `policy explain` | packet-path verification |
| T015 | implemented (observe) | `fw-cli` | `setup --observe` asserts zero mutating calls | enforcement preview |

### Gate notes

- **G0:** workspace builds, is formatted, passes clippy with `-D warnings`, and
  all unit tests pass on Windows with Rust 1.99.0 MSVC.
- **G1:** read-only discovery, policy compilation, golden output and isolated
  `nft -c` validation pass. No Tier A enforcement claim is made: the netns check
  ran on Ubuntu 22.04 / nftables 1.0.2 (Tier B) and no host firewall was touched.
- The repository `HEAD` is the first green commit; per-task commits before it
  are review slices and may not build in isolation.

### Planned by the 2026-12-01 plan (not implemented, not verified)

| Item | Requirement | Planned artifact | Status |
|---|---|---|---|
| RHEL-family detection (CentOS Stream, AlmaLinux, Rocky) | FR-018 | `fw-platform` distro adapters + host fixtures | `planned` |
| Pull-request-only gate with required checks | FR-019 | `.github/workflows/ci.yml`, PR template, CODEOWNERS | `planned` |
| Layered tests (property/golden/netns/compat) | FR-020 | dev-dependencies + CI jobs | `planned` |
| Hardened SQLite open/path/permissions | FR-021 | `fw-store` hardened-open module + Unix tests | `planned` |
| Live protected-management derivation | FR-010 / C-16 | `fw-platform` discovery → `fw-policy` explain | `planned` |

### Subsequent implementation progress (Phase 2–4 and Web Console)

Additional crates (`fw-recovery`, `fw-detectors`, `fw-daemon`, `fw-web`), curated presets (`fw-policy::presets`), detector persistence (`fw-store`), daemon-backed CLI commands (`fw-cli`), and systemd unit files (`packaging/systemd/`) have been implemented and pass unit and integration tests using `FakeCommandRunner`, `FixtureProbeSource`, `PreviewBackend`, and in-memory SQLite.

**Honest status boundary:** Because end-to-end packet filtering, live `nft -f` execution, and systemd watchdog failover have **not yet been executed on live Ubuntu 24.04 / Debian 12–13 VMs**, all catalog rows (`FW-*`, `DET-*`, `INT-*`, `MON-*`, `MGT-*`) remain `planned` / `in_progress` rather than `verified`.

| Subsystem | Crate(s) | Implemented capabilities | Verification status | Open gaps before `verified` |
|---|---|---|---|---|
| Independent recovery & rollback | `fw-recovery` | Manifest integrity, `60–300s` window, `nft -c`/`nft -f`/readback verify, boot-ID & clock-jump rollback, `fwguard-recovery` binary | Unit tested with `FakeCommandRunner` & `FakeTimer` | Live VM `systemd` timer + daemon-kill acceptance (`AC-008`, `AC-009`) |
| Single-writer daemon & IPC | `fw-daemon` | `SO_PEERCRED` auth, revision lock, idempotency, SQLite audit, `profile`/`policy`/`ip`/`detectors`/`audit` RPCs | Unit tested in-process | Live Linux Unix-socket & `nft -f` integration (`AC-010`, `AC-014`) |
| OpenSSH intrusion detector | `fw-detectors` | Bounded `journald` & allowlisted file tailers, linear-time parser, deduplication, sliding window, protected-peer exemptions | Unit + synthetic attack wave tests | Live `journald` + immediate kernel `nft` set sync on ban (`AC-012`) |
| Curated profiles & CLI | `fw-policy`, `fw-cli` | `observe`, `ssh-shield`, `web-server`, `web-tls-only`, `mail-server`; `profile`/`policy`/`ip`/`detectors`/`audit` subcommands | Unit tested with stub transport/fixtures | Ratatui TUI (`T034`), live daemon CLI integration |
| Optional Web Console | `fw-web` | SSR Axum server, Argon2id auth, 8-char stealth login slug, CSRF, rate limit, TLS 1.3 (`rustls`/`rcgen`), `/logs` SSE stream | Integration tested with `PreviewBackend` | TOTP/WebAuthn MFA, live `fwguardd` socket test |
| Packaging & installer | `fw-installer`, `packaging/systemd/`, `.github/workflows/release.yml` | Pure-Rust `fwguard install`/`uninstall` with SHA-256 verification, hardened systemd units, `.deb` & tarball release workflow | Unit tested with staged temp roots & `FakeCommandRunner` | Live Debian/Ubuntu VM install/reinstall/upgrade/uninstall matrix (`AC-016`) |

## Verification workflow

1. An implementation task references all affected feature IDs and requirements.
2. Add deterministic unit tests and isolated OS/network tests, including one negative case for safety-critical behavior.
3. Run the mandatory phase gate and record actual passing commands, environment and artifact SHA.
4. Update feature status to `verified` only if the function operates on at least one declared supported platform.
5. Before public release, reconcile this matrix against CLI help, API routes, TUI/Web navigation and docs so unavailable features are not presented as available.

## Compatibility caveat

A feature verified on one distro/kernel is not automatically supported on every target. Matrix evidence in `05-COMPATIBILITY.md` and `19-TEST-STRATEGY.md` governs claims per platform. An experimental feature remains unavailable by default where kernel/owner safety is uncertain.
