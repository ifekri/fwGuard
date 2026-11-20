# Installation, Service Lifecycle, Updates and Uninstallation

## Distribution strategy

Ship signed `.deb` packages for each verified Ubuntu/Debian release and architecture, containing Rust-compiled binaries, systemd service/timer units, man pages, sample configuration, shell completions (generated, not logic), and controlled packaging metadata. The primary installation flow uses apt with a verified package/repository; optional Rust installer may be delivered as a signed binary with package checks. No blind privileged remote script pipes.

## OS-owned package paths

| Path | Owner | Purpose |
|---|---|---|
| `/usr/bin/fwguard` | root | CLI + TUI |
| `/usr/lib/fwguard/fwguardd` | root | privileged daemon |
| `/usr/lib/fwguard/fwguard-recovery` | root | recovery executable |
| `/usr/lib/fwguard/fwguard-web` | root | optional unprivileged web server |
| `/etc/fwguard/` | root | operator configuration and policy |
| `/var/lib/fwguard/` | root | durable policy revisions, database and last-good artifacts |
| `/var/cache/fwguard/` | daemon-owned/controlled | downloaded feed cache |
| `/run/fwguard/` | systemd/runtime | sockets and ephemeral state |
| `/usr/lib/systemd/system/fwguardd.service` | package | service definition |
| `/usr/lib/systemd/system/fwguard-recovery.service` | package | independent rollback action |
| `/usr/lib/systemd/system/fwguard-recovery.timer` | package | independent rollback scheduler |
| `/usr/lib/systemd/system/fwguard-web.service` | package | optional web UI |

Use distro-approved unit directories as appropriate; do not assume one path works on every release. Dynamic generated rules must not be committed as static generic `/etc/nftables.conf` with a global flush.

## Installation protocol

1. Verify package signature, distro/kernel/architecture prerequisites and available disk.
2. Install binaries and systemd units. Provision secure ownership, create initial DB, generate config in observe mode, and register journal/daemon health.
3. **Do not apply restrictive firewall rules during package post-install.** Upgrade/reinstall also may not rewrite active rules without preserving approved revision.
4. Start daemon in observe mode and run read-only doctor. Offer an explicit `fwguard setup` guided conversion into enforcing mode.
5. Build draft policy from actual services/listeners and operator selections; require safe apply and confirmation through recovery subsystem.
6. Enable on-boot restoration only after a revision is confirmed and boot-time ownership conflicts have been checked.
7. Write post-install summary including compatibility, current status, next steps and emergency recovery command.

## Systemd unit security and ordering

- Daemon starts after local filesystems and necessary sockets; it must not assume full network online for restoring local rules.
- Restore service applies only last accepted policy and must not execute unvalidated network downloads.
- Recovery timer has persistence/boot handling sufficient to recover pending transactions even if server rebooted or daemon is unavailable.
- Web UI has hardening and does not run root; disable by default.
- Services log to journald, set bounded restart strategy, and expose readiness only after actual health checks.
- Test order with `nftables.service`, UFW, netfilter-persistent and container runtimes; if conflict is unresolved, refuse enforcement.

## Updating

- `fwguard update check` reports available signed release metadata; actual upgrade should prefer apt package workflow.
- Before upgrade: `doctor`, check active pending transaction (reject until settled), checkpoint DB + configuration and last accepted policy, validate new binary compatibility and rollback manifest version.
- Upgrade daemon binaries without inadvertently erasing active firewall rules. Restore/reconcile only owned state once after service starts.
- Apply DB migrations transactionally with a rollback or forward-fix recovery path; preserve previous executable and config if practical. Never mix a new policy format with an old recovery executable unless specifically tested.
- If upgrade fails, keep active packet filtering stable and show precise recovery steps via console/systemd. Do not auto-disable protection to make upgrade succeed.

## Uninstallation

Provide interactive `fwguard uninstall --plan`, `fwguard uninstall --remove-managed-rules`, and `fwguard uninstall --keep-policy` via Rust installer/package operations. Preflight must show whether removing owned firewall tables will expose ports. Reject removal while a pending transaction exists unless invoked from verified local rescue workflow. Remove only owned nft tables after explicit confirmation, never other tools' tables/chains and never `flush ruleset`. Optional keep-data/erase-data modes must be explained; default is retain config/audit backup. Remove web sessions and services, but retain recovery tooling until the transition has completed.

## Package CI acceptance

- Build and lint for each architecture, install in fresh OS VM.
- Test package install/reinstall/upgrade/remove and interrupted dpkg transaction.
- Confirm `nft`/systemd dependency capabilities and service status.
- Confirm no default public TCP listener and no firewall rule changes during installation.
- Test both absent/active external firewall managers.
- Reboot before and after policy confirmation; test recovery from incomplete update.

## Operator guides required at release

Quickstart for novice, advanced policy guide, reverse-proxy/container caveats, IPv6 guide, troubleshooting, API/CLI reference, safe rollback, VM rescue-console procedure, upgrade/changelog and security disclosure instructions.
