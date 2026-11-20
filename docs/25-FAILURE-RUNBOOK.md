# Failure Modes, Runbooks and Operator Recovery

## Core safety rule

Before changing firewall rules on a remote server, ensure a working alternate console or provider rescue mechanism is available, **and** ensure independent rollback is armed. A VPS firewall may also be affected by cloud security groups, which this program cannot reverse.

## S01 — SSH connection lost after applying policy

1. Do not repeatedly run unknown firewall commands from another server; new inbound SSH may be denied.
2. If apply is unconfirmed, allow the independent timer to restore prior owned policy automatically. Do not presume it works until monitoring confirms.
3. Use provider serial/VNC/rescue console if available. Inspect `systemctl status fwguard-recovery.timer fwguard-recovery.service` and `journalctl -u fwguard-recovery.service`.
4. Run `sudo fwguard emergency status`, then `sudo fwguard emergency restore-last-good` from verified local root console if needed.
5. Check owner conflicts, IPv6 behavior, actual SSH port, interface role and cloud provider rules. Build corrected candidate and re-test on a safe console.

## S02 — Another firewall manager is active

`fwguard doctor --verbose` shows owner/hook conflict. Keep observe mode. Do not disable UFW/firewalld blindly, do not call `nft flush ruleset`, and do not interpret local ACCEPT as proof of public reachability. Plan a supervised host-specific migration with backup and out-of-band access.

## S03 — Pending rollback timer not armed

Block policy apply and show `RECOVERY_NOT_ARMED`. Check systemd, writable recovery directory, permissions, timer unit installation, and read-only filesystem. Restore timer health before retrying. If systemd is absent, enforcement mode is unsupported in initial releases.

## S04 — Daemon crashes or does not start

Packet filtering may remain active in kernel; do not claim firewall stopped. Inspect `systemctl status fwguardd.service`, `journalctl -u fwguardd.service`, `fwguard emergency status` and read-only nft table listing. Independent rollback unit still operates. Avoid deleting state.db as a first troubleshooting step; preserve audit and recovery artifacts.

## S05 — nftables apply or syntax error

The candidate should fail at `nft -c` with no mutation. If `nft -f` fails after check, inspect capability mismatch, object conflict, kernel messages and current managed hash. Preserve previous accepted policy, verify no foreign table changes, and correct the typed policy. Do not run arbitrary raw nft commands from downloaded snippets.

## S06 — Feed provider unavailable or corrupt

Existing verified feed remains in force. Inspect `fwguard feed status`, staleness, size cap, TLS certificate, DNS and provider quota. Run feed dry-run against a known fixture. Never disable accepted input chain simply because one feed cannot refresh.

## S07 — Storage full / read-only filesystem

Reject new policy changes unless recovery manifests are durable; continue existing in-kernel rules and read-only status if possible. Inspect disk space and database errors; clear only documented cache/old logs via supported cleanup, not last-good or recovery files. Preserve security audit when possible.

## S08 — Misleading IP identity behind reverse proxy

Firewall sees proxy peer unless proxy/app integration proves real client identity. If multiple users are accidentally banned, inspect actual peer, trusted-proxy CIDR config, forwarded header chain and WAF event source. Disable risky automatic web bans pending diagnosis; do not block shared proxy CIDRs globally without evidence.

## S09 — IPv6 path broken

Inspect whether IPv6 is active, ICMPv6 neighbor discovery/router advertisement and active SSH IPv6 listener. Confirm interface policy and family-correct sets. Do not resolve by globally disabling IPv6. Test in isolated namespace or via console with recovery before pushing fix.

## S10 — Docker published port still reachable

A host INPUT rule may not control forwarded container traffic. Inspect Docker/Podman managed chains and published port NAT/forwarding. Report `not covered` and advise appropriate cloud, container or tested forward-chain policy rather than claiming the host is secure.

## S11 — Package upgrade failed

Capture dpkg state, last-good revision and recovery manifest version. Do not delete entire `/var/lib/fwguard`. Restore previous signed package and DB snapshot through approved rollback, ensuring independent recovery still operates. Read-only inspect before re-enabling new features.

## S12 — Suspected web administration compromise

Use local console to disable only `fwguard-web`, revoke admin sessions/tokens, rotate credentials, inspect audit and policy changes, and reconcile kernel state with accepted revision. Never delete evidence automatically; local firewall can remain active independently of web UI.

## Diagnostic command reference

```text
sudo fwguard status --json
sudo fwguard doctor --verbose
sudo fwguard policy history
sudo fwguard emergency status
sudo fwguard emergency restore-last-good
systemctl status fwguardd.service
systemctl status fwguard-recovery.timer
systemctl status fwguard-recovery.service
journalctl -u fwguardd.service --since "1 hour ago"
journalctl -u fwguard-recovery.service --since "1 hour ago"
sudo nft -j list table inet fwguard_filter
```

The commands above are for operational use **after** implementation; on unsupported hosts, `fwguard` must fail safely with helpful diagnostics. A read-only `nft list` is safer than manual manipulation. Always include current revision, timestamps, error codes and kernel owner metadata when filing a bug.
