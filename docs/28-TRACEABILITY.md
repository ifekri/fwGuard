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

## Verification workflow

1. An implementation task references all affected feature IDs and requirements.
2. Add deterministic unit tests and isolated OS/network tests, including one negative case for safety-critical behavior.
3. Run the mandatory phase gate and record actual passing commands, environment and artifact SHA.
4. Update feature status to `verified` only if the function operates on at least one declared supported platform.
5. Before public release, reconcile this matrix against CLI help, API routes, TUI/Web navigation and docs so unavailable features are not presented as available.

## Compatibility caveat

A feature verified on one distro/kernel is not automatically supported on every target. Matrix evidence in `05-COMPATIBILITY.md` and `19-TEST-STRATEGY.md` governs claims per platform. An experimental feature remains unavailable by default where kernel/owner safety is uncertain.
