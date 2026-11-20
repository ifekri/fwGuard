# Product Scope and User Journeys

## Vision

Make a Debian/Ubuntu server harder to compromise **without requiring the administrator to understand nftables syntax**. Offer a fast safe setup, explicit rule lifecycle, useful detection, clear explanations and simple rollback. A new user should be able to protect SSH and open only known application ports while retaining access to the system.

## Primary personas

- **Solo VPS operator:** one remote SSH session, no control panel, wants a safe wizard, block lists and understandable logs.
- **Web-hosting administrator:** manages Nginx/Apache, databases, mail, reverse proxy, containers; needs visible precedence, whitelists, alerts and compatibility.
- **Fleet operator:** multiple Debian/Ubuntu servers; needs identical policy bundles, signed synchronization, audit and emergency host isolation controls.
- **Security operator:** searches source addresses, tests policy outcomes and exports incident evidence without running unsafe commands.

## Critical user journeys

### J01: Safe onboarding

Install package -> `fwguard doctor` -> inspect running firewall managers, addresses, active SSH ports, listeners, network interfaces, IPv6 and Docker/VPN -> choose `observe` or an explicitly previewed profile -> prepare a proposed ruleset -> validate with nftables -> record last-good policy -> arm independent recovery -> apply with a confirmation token -> operator confirms access -> enable on-boot persistence. A failed stage must explain why it cannot continue.

### J02: Block an attacker

`fwguard ip block 203.0.113.10 --duration 1h --reason "repeated login failures"` -> validate and normalize address -> check protection tiers -> atomically mutate owned set -> emit audit event -> show expiration and affected traffic direction. The documentation uses RFC 5737 documentation addresses in examples only.

### J03: Open an application port

`fwguard rule add --direction in --protocol tcp --port 443 --action allow --comment web` -> verify ordering and existing conflicts -> preview effects on IPv4/IPv6 -> apply transaction -> confirm persisted rules. If the rule is ineffective because another firewall chain drops traffic, report **not verifiably effective** rather than success.

### J04: Interpret a login attack

Read authoritative SSH logs -> parse source IP and service with provenance -> aggregate failures by a bounded sliding window -> match a configured threshold -> allowlist/protection check -> temporarily ban offending source -> show reason, counts, affected service, evidence and decision in CLI and UI -> expire according to monotonic-safe state.

### J05: Recover from a mistake

A rule change closes administrative access -> an independently active recovery unit restores the last accepted policy at deadline -> restoration is logged -> operator inspects and retries. Recovery works even if the primary daemon crashes or the web interface is unavailable.

### J06: Large threat feeds

Configure HTTPS data source -> fetch with limits and conditional requests -> parse candidate IP/CIDR entries -> validate and normalize -> exclude management networks and protected ranges -> calculate add/remove diff -> stage nft sets -> promote only after verification -> retain last-good feed on failure and show staleness.

### J07: Web interface administration

Access optional web console only through localhost/private channel by default -> authenticate with secure session and optional MFA -> view health and effective policy -> prepare changes -> submit via restricted local IPC -> provide explicit safety confirmation for network-changing actions -> see audit evidence.

## v1 release boundary (P0)

- Rust CLI and root-managed background service; local authenticated IPC.
- Safe installation, active-backend detection, capabilities and conflict diagnostics.
- IPv4/IPv6 host INPUT firewall for selected interfaces; established/related and essential ICMPv6 support; safe OUTPUT default.
- Permanent and temporary allow/deny IP/CIDR sets; TCP/UDP port rules; precedence, comments, search, list, remove, export.
- Atomic native nftables apply, revisioning, explicit status, rollback and independent timeout recovery.
- SSH auth failure detection (journald and log-file adapters), threshold/cooldown, visible ban rationale.
- Structured logs/audit, basic system health, release packages, tests on Ubuntu and Debian.
- A user-friendly interactive CLI setup wizard and TUI built in Rust.

## Later scope

P1: HTTP/FTP/mail detectors, reputation lists, country/ASN controls, richer resource monitoring, email/webhook notifications, optional private web console, application profiles and DDNS. P2: multi-host cluster, dynamic cloud edge actions, custom detector plugins, port knocking, protected blocking landing page, advanced account/file/process monitors and complex containers/NAT support.

## Out of scope unless separately commissioned

Full host EDR, malware removal, vulnerability scanning engine, upstream DDoS scrubbing, generic VPN management, browser-based root shell, automatic edits to `sshd_config`, generic package manager, router/firewall distro, unattended deployment on unknown control panels.
