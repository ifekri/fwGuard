# Advanced Security Module Specifications (P1/P2)

This document covers the less common but important categories. They are **optional, independently gated modules**, not justification to weaken the host firewall core.

## A. Port scan detection and connection limits (P1)

### Objectives

- Distinguish an unusual number of distinct destination ports scanned by one source from a legitimate client opening several connections.
- Limit per-source new connection rate or total active connections where trustworthy kernel counters/meters are available.
- Maintain bounded state, avoid TCP retransmission overcount and support IPv4/IPv6.

### Configuration

`observation_window`, `unique_destination_ports_threshold`, `source_exemptions`, `ban_duration`, `max_tracked_sources`, `max_monitored_ports`, `alert_only`, `protocol`, `interface_scope`. Differentiate known scan behavior from application load balancers and shared NAT peers.

### Safety

Favor alert-only default. Excessive traffic can be upstream of the VPS; don't claim this tool prevents volumetric DDoS or consumes no CPU during packet storms. Disable feature on kernels lacking verified functionality; never simulate enforcement with a fake counter.

## B. SYN/UDP flood rate control (P1)

Use verified nftables meters/limit expressions and connection tracking. Scope per service/port, allow bursts and rate limits, and observe packet counters; configure exceptions for DNS, HTTP/3, VPN and gaming UDP services. `drop` actions must explain expected collateral damage. Include tests of legitimate bursty traffic and distributed sources. Do not silently apply one global rate limit to every port.

## C. Outbound SMTP abuse control (P2)

Goal: restrict unexpected outbound SMTP connections from compromised application users while keeping system relay functional. Detect installed MTA, local vs remote SMTP targets and use tested UID/GID/cgroup matching where supported. Permit operator-selected mail agent and local delivery, reject unknown owner semantics. Optional redirection of outbound SMTP requires separate routing/NAT review and is not enabled in v1. No automatic process termination based on mail rate alone.

## D. Account and privilege monitoring (P2)

Monitor root/sudo/su login events, user/group creation, account changes, unexpected UID 0 creation, shell changes and privileged access. Read authorized source files/units with minimal access and meaningful diff. For `/etc/passwd`, `/etc/shadow`, `/etc/group`, compare metadata and protected hashes without logging passwords, password hashes or full secret files. Critical events generate alerts; never silently disable a user account or change passwords.

## E. Process monitoring (P2)

Observe process count per UID, resident memory, CPU time, deleted executables, unexpected executable from world-writable paths and fork spikes. Establish baseline and validated exemptions. `kill` is disabled by default and requires a separate elevated, targeted policy with PID identity/reuse defense, allowlist and detailed audit. The general firewall manager is not a full anti-malware engine.

## F. File integrity and watch lists (P2)

Detect changes to operator-selected high-value files such as SSH daemon settings, sudo rules, systemd service definitions and sensitive web application configuration. Follow safe symlink policy, avoid traversing `/proc`, `/sys`, mounted container volumes or massive trees by default. Compare size, mtime and cryptographic hash with bounded CPU budgets. Alert on new/modified/deleted events, dedup bursts and maintain a versioned baseline. The watch component does not block or delete a changed file.

## G. System overload and resource anomalies (P2)

Thresholds for load average, memory, disk space, mail queue, runaway processes and unusually high network usage. Provide hysteresis and cooldown, not only one threshold sample; high load alone cannot identify an attacker. Alert and recommend actions; any automatic service restart or process kill must be explicitly configured and is outside core behavior.

## H. Port knocking / single packet authorization (P2)

Preferred long-term design: cryptographic single-packet authorization with nonce/replay protection, limited clock skew, authenticated sender and short TTL opening, tested with IPv6 and NAT. Traditional multi-port knocking may be implemented only as deliberately labeled weaker compatibility mode. Management lockout recovery is still required; hidden SSH port is not equivalent to strong authentication. Never ship a static shared secret in the binary.

## I. Restricted service banners and blocked-user pages (P2)

A packet-layer firewall cannot display an HTML page to arbitrary dropped IP traffic. The optional notification/messenger feature may work **only with an explicitly supported HTTP reverse-proxy integration** or dedicated web service bound to a selected port. It must not transparently hijack HTTPS/TLS connections, intercept unrelated protocols or pretend a blocked UDP connection can receive a browser page. Throttle messages and sanitize all content.

## J. System checks and policy health audit (P1/P2)

Read-only checks for: active SSH root login policy (recommendation only), listening services on public interfaces, exposed databases, stale firewall ownership, missing journald/rsyslog inputs, world-readable credentials, unauthorized admin UI binding, outdated package metadata and unprotected IPv6 access. Findings cite observed evidence and recommended manual action, not automatic invasive repair.

## K. Scheduled log scan and summaries (P1)

Operator-selected log sources and redaction patterns, scheduled summary of relevant new events since checkpoint, no resending entire logs on each restart. Explicit file glob caps and scan budgets. Exclude noisy benign patterns via safe regex. Scheduler cannot block packet filtering, and log collection must not leak credentials through notification templates.

## L. DNS and RBL checks (P2)

Provide optional IP/domain blacklist/reputation lookups and mail domain RBL diagnostics as **informational** results with provider provenance, request quotas and timeouts. Do not automatically block a domain because one external lookup says it is listed. Strictly separate IP/CIDR firewall input from DNS names and RBL outcomes.

## M. Dynamic management and provider edge exceptions (P1/P2)

Maintain dynamic trusted IP access sourced from one explicitly controlled DNS name and verified provider proxy ranges. Provide age/version reporting and fall back to last-good data. Provider proxy CIDRs can be temporarily trusted for HTTP origin traffic but must not gain unrestricted SSH or admin UI access. Config must distinguish `trust_as_proxy` from `allow_to_manage`.

## N. Remote sharing and global policies (P2)

Global allow/deny/ignore and cluster shared configuration are signed policy bundles with per-node exceptions, TTL and rollout status. No public unauthenticated listener, shared plaintext passphrase or silent propagation of local automatic bans to every server.

## O. Alert/action templates (P1/P2)

Use typed templates and known placeholders (event kind, UTC time, source IP, service, action, duration, dashboard link). No arbitrary shell invocation from templates. Local operator can add notification destinations without granting root policy privileges. Run tests for HTML escaping, header injection and accidental secret exposure.

## P. HTTP status anomaly detectors (P1)

Configurable 401/403 login failure thresholds and 404 scan heuristics. High volumes of 404 from crawlers, caches or a shared proxy are not automatically malicious. Evidence must include trusted source and requested endpoint class; alert-only default for generic HTTP errors.

## Q. Source/network escalation (P2)

Any network block larger than the original source (e.g. /24 or IPv6 /64) is a separate human-reviewed action. Provide expected affected address count, known management and trusted-source overlaps, current activity, and forced recovery guard. Automatic subnet-wide bans are off by default.

## R. Optional custom service parsers (P2)

Provide declarative source paths and safe pattern syntax with maximum line size, max regex program size, source-IP capture, service name and bounded threshold settings. Administrator must test fixture matches before enabling. Plugins cannot load native shared libraries, execute arbitrary commands or bypass allowlist checks.
