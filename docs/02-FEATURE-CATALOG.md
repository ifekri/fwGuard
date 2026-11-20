# Full Feature Catalog

All feature IDs are stable. `P0` means first release; `P1` mainstream extension; `P2` optional/advanced. **No feature can be advertised as available until its acceptance tests pass.** A feature may be hidden, disabled with a reason, or explicitly marked experimental depending on OS support.

## Firewall and rule management

| ID | Priority | Capability | Behavioral contract |
|---|---|---|---|
| FW-001 | P0 | Stateful IPv4/IPv6 host filter | Connection state awareness, full IPv6 coverage, explicit local/loopback and ICMPv6 policy. |
| FW-002 | P0 | Inbound port policy | TCP/UDP single port/range, source CIDR, interface, action and comment. |
| FW-003 | P0 | Outbound visibility | Report active policy and listeners; outbound default remains ACCEPT for safe initial setup. |
| FW-004 | P1 | Outbound restrictions | Destination/port/account restrictions where kernel feature support is tested. |
| FW-005 | P0 | Permanent allow/deny | IPv4/IPv6, CIDR, textual reason, source, audit trail and efficient sets. |
| FW-006 | P0 | Temporary allow/deny | Explicit TTL, expiration, direction, comment, reboot-safe reconciliation. |
| FW-007 | P0 | Rule search and precedence | Explain the effective decision and ambiguities with other owners. |
| FW-008 | P0 | Per-interface policy | Enumerate NICs, exclude virtual interfaces by operator selection, warn on DHCP/renaming. |
| FW-009 | P0 | Safe preview and rollback | Validate, diff, apply, confirm, undo independent of daemon. |
| FW-010 | P0 | Defaults and presets | Observe, web server, SSH-only, custom; never silently turn on default DROP. |
| FW-011 | P1 | Advanced packet controls | SYN rate limiting, UDP rate limiting, connection count and new-connection throttle. |
| FW-012 | P1 | Port scan behavior | Threshold-based detection with trustworthy kernel/user-space evidence; false-positive tuning. |
| FW-013 | P1 | Bogon rules | Optional sourced networks with exceptions and logging limits. |
| FW-014 | P1 | Controlled ICMP | Ping allowance and rates, essential ICMPv6 never accidentally blocked. |
| FW-015 | P1 | Large address sets | Bounded memory/element count and performant dynamic nft sets. |
| FW-016 | P1 | SSH trusted source profiles | Restrict SSH to known management CIDRs, with lockout guard. |
| FW-017 | P2 | Port knocking / SPA | Optional single-packet authentication or knocking, disabled by default, packet proof and replay defense. |
| FW-018 | P2 | Router/forwarding/NAT mode | Explicitly separate routing model, container and VPN integration tests. |
| FW-019 | P2 | Block explanation page | Optional web-level notice only; avoid treating arbitrary packet drops as HTTP requests. |
| FW-020 | P1 | Rule templates | Named service presets for web, mail, DNS and common applications; verified against active ports. |

## Intrusion and authentication detections

| ID | Priority | Capability | Behavioral contract |
|---|---|---|---|
| DET-001 | P0 | OpenSSH failures | Debian/Ubuntu auth logs and journald with parser fixtures. |
| DET-002 | P0 | Automatic temporary bans | Sliding window, repeated offense escalation, global allow/ignore checks. |
| DET-003 | P1 | FTP authentication | Support vsftpd, ProFTPD, Pure-FTPd via independent profiles. |
| DET-004 | P1 | Mail authentication | Dovecot, Postfix SASL, Exim, Courier where installed and logs available. |
| DET-005 | P1 | HTTP server login/error | Nginx/Apache 401/403/404 and log-specific risk scoring. |
| DET-006 | P1 | WAF events | ModSecurity JSON and supported audit logs; strict provenance. |
| DET-007 | P1 | Distributed pattern on one host | Per-target-user failures from distinct IPs, sliding window. |
| DET-008 | P1 | Port/connection floods | Kernel counters and conntrack only where supported. |
| DET-009 | P1 | Failed-login escalation | Repeat offenses and clear expiration; hard max on auto-ban duration. |
| DET-010 | P2 | User-defined detectors | Bounded, sandboxed declarative pattern definitions; no arbitrary Rust code loading. |
| DET-011 | P2 | Multi-host correlated attacks | Secure event sharing with bounded trust and clock-skew handling. |
| DET-012 | P1 | Proxy-aware identity | Trust forwarded IP only from explicitly verified ingress proxy peers. |
| DET-013 | P2 | Mail-sending abuse | Relay / excessive submission patterns from supported mail logs. |
| DET-014 | P2 | Login success / privilege events | SSH success, sudo, su and console monitoring without access to credentials. |

## Intelligence and network identity

| ID | Priority | Capability | Behavioral contract |
|---|---|---|---|
| INT-001 | P1 | Threat feed fetch | HTTPS, timeout, size cap, strong parser and feed health. |
| INT-002 | P1 | Import/export | Plain IP/CIDR, normalized ranges and JSON with preview, dry-run, duplicates report. |
| INT-003 | P1 | GeoIP country | Country lookup, optional per-country allow/deny with database age and limits visible. |
| INT-004 | P1 | ASN | Optional ASN search, block or allow, data snapshot version and explanations. |
| INT-005 | P1 | Dynamic DNS | Periodic DNS resolution, verify and update only explicit host mappings. |
| INT-006 | P1 | Abuse reputation | Optional provider adapter with opt-in API key and audit. |
| INT-007 | P1 | IP lookup | Reverse DNS, public ASN/country info and local history; mark unverified claims. |
| INT-008 | P1 | CIDR aggregation | Normalize intervals, reject malformed ranges, preserve reason attribution. |
| INT-009 | P2 | Provider reputation scoring | Configurable policy inputs with explainability; cannot be the sole reason to block protected IPs. |

## Host monitoring and response

| ID | Priority | Capability | Behavioral contract |
|---|---|---|---|
| MON-001 | P0 | Security event log | Structured decision history and effective ban trace. |
| MON-002 | P0 | Service + firewall health | Running units, nft table presence, drift/rollback status. |
| MON-003 | P1 | Host performance | Load, CPU, RAM, disk, network, aggregate conntrack count. |
| MON-004 | P1 | Notifications | SMTP and webhook, retry queue, grouping, deduplication, safe templates. |
| MON-005 | P1 | Log viewer | Bounded log search, redaction and restricted file allowlist. |
| MON-006 | P2 | File integrity | Baseline comparison for configured files/directories, safe hashing and watch limits. |
| MON-007 | P2 | Process anomaly | Resource thresholds, deleted executable, suspicious start path; alert-only default. |
| MON-008 | P2 | User/account change | Monitor account creation, groups, shells and privileged changes. |
| MON-009 | P2 | Resource overload | Fork/process/load thresholds; optional action requires explicit acknowledgement. |
| MON-010 | P2 | Mail queue/relay | Queue volume, relaying, sending spikes where relevant services exist. |
| MON-011 | P2 | File and directory watcher | Intrusion-relevant path monitoring and noise control. |
| MON-012 | P1 | Configuration profiles | Low/medium/high operator-selectable profiles with diff and rollback. |
| MON-013 | P1 | Statistics dashboard | Time-series charts with bounded retention. |
| MON-014 | P1 | Policy drift detection | Detect external changes and explain ownership conflicts, never auto-clobber foreign tables. |
| MON-015 | P2 | Incident exports | Event bundles with redaction, integrity hash and retention rules. |

## Management, integrations, distribution

| ID | Priority | Capability | Behavioral contract |
|---|---|---|---|
| MGT-001 | P0 | Rust CLI | Stable commands, JSON output, interactive onboarding and help. |
| MGT-002 | P0 | Rust TUI | Safe inspection, settings, bans, rules and test-apply workflow. |
| MGT-003 | P1 | Rust web console | Private-by-default, role-gated, authenticated and auditable. |
| MGT-004 | P0 | OS detection / packaging | Real Ubuntu/Debian compatibility matrix, Debian packages and systemd units. |
| MGT-005 | P0 | Upgrade/uninstall | Idempotent, rollback-capable and ownership preserving. |
| MGT-006 | P1 | Profiles and backups | Config revision, diff, backup/restore, provenance of changes. |
| MGT-007 | P1 | HTTP API | Restricted local IPC and optional admin API with schema and RBAC. |
| MGT-008 | P1 | Proxy and container awareness | Diagnose Docker/Podman/VPN bridge, Nginx/Traefik and IP forwarding. |
| MGT-009 | P1 | Cloud edge adapter | Optional explicit-sync block rules, dry-run, fine-grained token scopes. |
| MGT-010 | P2 | Cluster operations | mTLS, signed commands, per-node safety, staged rollout and quorum reporting. |
| MGT-011 | P2 | Hosting panel integration | Supported adapters only; do not presume all panels expose identical capabilities. |
| MGT-012 | P1 | Diagnostics / doctor | Self-check and incompatibility explanations; no automatic destructive fixes. |
| MGT-013 | P1 | Scheduled reports | Summary of attacks, bans, stale feeds and service status. |
| MGT-014 | P2 | Public IP reputation submission | Explicit consent, sanitized payload and provider limits. |

## Completeness rule

All catalog entries must have an implementation task, declared preconditions, tests, operator documentation, current status (`planned`, `in_progress`, `verified`, `unsupported`), and a link to a requirement ID before they can be considered delivered.
