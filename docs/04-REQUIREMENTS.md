# Functional and Non-Functional Requirements

Requirements are testable statements. Each shall have verification evidence in CI or the supported VM matrix. Feature references use IDs from `02-FEATURE-CATALOG.md`.

## Functional requirements

| ID | Priority | Requirement | Verification oracle |
|---|---|---|---|
| FR-001 | P0 | Detect Debian/Ubuntu identity and release from `/etc/os-release`, architecture, kernel/nft capabilities and active firewall owners. | Fixture matrix + host probe tests. |
| FR-002 | P0 | Refuse apply when mandatory capabilities are missing, conflict mode is ambiguous, or recovery cannot be armed. | Simulate missing nft, firewall conflict, read-only disk, missing systemd. |
| FR-003 | P0 | Enumerate listening TCP/UDP ports, addresses, interfaces, SSH listener(s) and known remote connection without assuming port 22. | SSH on nonstandard IPv4/IPv6 port VM test. |
| FR-004 | P0 | Compile rules from typed policy into a namespaced nftables table without modifying foreign tables. | Compare before/after foreign rule snapshots. |
| FR-005 | P0 | Validate full candidate ruleset before atomic apply and never leave a partially applied revision. | Invalid nft syntax, missing feature and failed batch injection. |
| FR-006 | P0 | Provide persistent and temporary IPv4/IPv6 IP/CIDR allow, deny and ignore entries with reason, actor and expiry. | CRUD, overlap, reboot, timeout and precedence tests. |
| FR-007 | P0 | Filter inbound TCP/UDP ports/ranges based on selected interfaces/source networks, with deterministic precedence. | Packet probes across source/destination/interface combinations. |
| FR-008 | P0 | Always preserve essential loopback, established/related and IPv6 neighbor discovery/path-MTU semantics. | IPv4 + IPv6 network namespace tests. |
| FR-009 | P0 | Default outbound policy is permit, not a silent deny. | Verify DNS, apt, time sync and outgoing SSH under baseline. |
| FR-010 | P0 | Every material policy mutation supports `check`, `diff`, `apply`, `confirm`, `rollback`. | Staged transaction tests and runbook. |
| FR-011 | P0 | Restore last accepted policy after pending confirmation times out, independent of daemon process. | Crash, kill -9 and stop service after apply. |
| FR-012 | P0 | Persist and reload committed policy over normal reboot without briefly publishing an incomplete policy. | Reboot and restart test, no orphan rules. |
| FR-013 | P0 | Detect repeated SSH failures with validated source IPs and counted events, without mistaking duplicates for new attempts. | Parser and replay fixtures with journald/log-file rotation. |
| FR-014 | P0 | Apply automatic bans only after whitelist/protected-IP precedence and rate/TTL boundaries. | Protected IP and expired-ban tests. |
| FR-015 | P0 | Show effective health, policy revision, ban list, reason, source and changes in machine/human readable formats. | Snapshot CLI output and JSON contract tests. |
| FR-016 | P0 | Implement a usable interactive console and initial policy wizard without mandatory Web UI. | PTY/TUI interaction tests. |
| FR-017 | P0 | Record actor, action, before/after hash, transaction ID and result for all policy mutations. | Audit state and failure injection tests. |
| FR-018 | P0 | Support reversible Debian-package upgrade and safe, confirmed removal. | Package install/reinstall/upgrade/uninstall VM matrix. |
| FR-019 | P1 | Register per-service log parsers for installed FTP, web, mail and WAF services with no assumed log format. | Service-specific fixture corpora. |
| FR-020 | P1 | Refresh large IP feeds with bounded import, hold-last-good, explain source provenance and exclusions. | HTTP fixture server + malformed feed tests. |
| FR-021 | P1 | Apply GeoIP/ASN rules using local snapshot and show database version/staleness. | Offline lookup fixtures and update simulation. |
| FR-022 | P1 | Support email/webhook alerts with retry, redaction, idempotency and configurable noise limits. | Fake SMTP/webhook service and failure tests. |
| FR-023 | P1 | Offer private authenticated web administration with RBAC and CSRF protection. | Auth/session/RBAC/CSRF tests; network exposure check. |
| FR-024 | P1 | Maintain security, network and system health metrics with bounded retention. | Time-series retention + load tests. |
| FR-025 | P1 | Support safe low/medium/high profiles and backup/restore, all via same transaction engine. | Profile diff/revert tests. |
| FR-026 | P1 | Diagnose coexistence risks for UFW, firewalld, Docker/Podman, VPNs and independent nft writers. | Dedicated coexistence matrix. |
| FR-027 | P2 | Support authorized multi-node policy coordination, including per-node recovery. | Network-partition and staged deployment VMs. |
| FR-028 | P2 | Support optional advanced monitors with limited permissions and alert-only defaults. | Synthetic event + low-privilege tests. |

## Non-functional requirements

| ID | Requirement | Target / measurable gate |
|---|---|---|
| NFR-001 | Safe default | New installation is read-only observe mode until operator confirms policy transition. |
| NFR-002 | No global damage | 0 mutations of external nftables tables/chains and 0 silent changes to other firewalls. |
| NFR-003 | Durability | A committed revision survives process restart and reboot; incomplete commits are reconciled or restored. |
| NFR-004 | Auditability | Every write attempt and recovery outcome has an ID, UTC timestamp and source; sensitive data is redacted. |
| NFR-005 | Performance | Baseline daemon RSS goal < 100 MiB on a 1 GiB VPS; threshold is a release target, not an unmeasured promise. |
| NFR-006 | Responsiveness | Local CLI status target p95 < 300 ms on reference VM when not awaiting network. |
| NFR-007 | Scale | Tested at 100,000 IPv4 + IPv6 feed entries combined without a linear number of standalone rules. |
| NFR-008 | Reliability | Restart and reconnect do not double-count log events or duplicate netfilter objects. |
| NFR-009 | Fault tolerance | Feed errors, SMTP outage or Web UI crash never stop packet filtering or the recovery unit. |
| NFR-010 | Security | Admin protocol requires real OS identity; web never runs root; secrets and keys are protected and rotated. |
| NFR-011 | Config integrity | Unknown keys rejected in strict mode, malformed inputs never partially commit. |
| NFR-012 | Accessibility | CLI screen reader-friendly text mode, TUI keyboard-only; web functional on desktop/mobile and with accessible labels. |
| NFR-013 | Localization readiness | User-facing strings are separated from logic; initial English UI with translation-ready message IDs. |
| NFR-014 | Compatibility | Explicit tested OS/kernel matrix; unsupported system clearly refused rather than guessed. |
| NFR-015 | Supply-chain security | Locked Rust dependencies, security advisories scan, SBOM, verifiable packages, least privilege in CI. |
| NFR-016 | Operational recovery | No root browser needed; serial/console and local CLI restoration path documented. |
| NFR-017 | Testing | All non-network algorithms have deterministic tests, external network actions mocked in normal CI. |
| NFR-018 | Observability | Stable event codes; user can distinguish blocked packets, blocked IPs, failed downloads, unhealthy daemon, and rollback. |

## Edge cases required by design

- Admin connects via SSH on port 2222 and a non-default interface/IP; no assumption that active listener configuration equals the working remote path.
- IPv4-only, IPv6-only and dual-stack systems with DHCP address change and IPv6 privacy addresses.
- Interface rename/hotplug, bond/bridge/VLAN, container bridges, multiple default routes and IPv6 link-local networks.
- Stale local DNS cache, NTP jump, suspend/resume, journal vacuum, truncation/rotation and malformed log lines.
- Allowlist overlap with GeoIP deny, threat feed and auto-ban; a protected admin source must win within owned chains.
- A shell loses connectivity immediately after a committed rule batch; independent timer restores it.
- Another firewall manager has a restrictive chain whose DROP cannot be overridden by this application's ACCEPT.
- Web UI is not installed, daemon is offline, local storage is full, root filesystem is read-only, nft check passes but apply fails.
- Package upgrade migrates DB but fails to start, requiring package-level and policy-level recovery.

## Assumption policy

Unsupported assumptions become explicit requirements to investigate, not guessed implementation. A clear error and `doctor` finding are preferable to silent success.
