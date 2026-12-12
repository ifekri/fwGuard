# Linux Distribution Compatibility and Capability Detection

## Supported release policy

Support is established by verified package, systemd, kernel and nftables behavior, **not by a broad claim that every version works**.

| Distribution | Initial validation tier | Notes |
|---|---|---|
| Ubuntu Server 24.04 LTS | Tier A / mandatory | Primary target for initial release and automated VM tests. |
| Debian 12 | Tier A / mandatory | Primary Debian baseline. |
| Debian 13 | Tier A / mandatory | Test with its shipped default kernel and nftables. |
| Ubuntu Server 22.04 LTS | Tier B / required before GA | Test older nftables/kernel features and Rust toolchain minimum. |
| Ubuntu Server 26.04 LTS | Tier B / required before GA if generally available in package infrastructure | Verify current release packages and security behavior; never assume API parity. |
| CentOS Stream 9 / 10 | Tier C / detect-only | RHEL-family detection and reason codes only; no packet-filter apply claim. SELinux and firewalld certification later. |
| AlmaLinux 9 / 10 | Tier C / detect-only | RHEL-compatible detection only; no apply claim until RPM packaging and SELinux/firewalld tests exist. |
| Rocky Linux 9 / 10 | Tier C / detect-only | RHEL-compatible detection only; no apply claim until certification exists. |
| CentOS Linux 8 (EOL) | Unsupported | End-of-life release; refuse enforcement and report `EOL_RELEASE`. |
| Other Debian/Ubuntu or derivatives | Unsupported until qualified | `doctor` may work; packet-filter apply must require explicit support certification. |

RHEL-family releases are a first-class **detection** target from 2026-12-01 (operator direction) but remain Tier C until package, systemd, SELinux, and firewalld evidence exists. Detection never implies enforcement.

Target `x86_64` and `aarch64`; no claim about other architectures until package and integration tests exist. Minimal VPS must have Linux netfilter, systemd and a supported kernel. Containers without CAP_NET_ADMIN and systemd cannot manage the host firewall; report unsupported. Use architecture-neutral policy logic.

## Discovery probes

1. Read `/etc/os-release`, `/proc/sys/kernel/osrelease`, systemd availability, euid, network namespace identity and container markers.
2. Locate `nft` at a verified absolute path, inspect `nft --version`, compile feature probes in an **isolated** netns rather than changing the host; where isolated probes are unavailable, use safe read-only heuristics and refuse unknown features.
3. List nft ruleset and identify all owners/hook base chains, hook priorities, iptables-nft compatibility state, UFW status, firewalld status, `netfilter-persistent`, systemd nftables service and known provisioning agents.
4. Inspect `/proc/net` or netlink for addresses, routes, listeners, container interfaces, SSH connections and systemd sockets. Run `sshd -T` only as an advisory configuration check, with bounded execution.
5. Check disk capacity, `/var/lib/fwguard` writability, systemd timer availability, log source access, time synchronization, and recovery executable integrity.
6. Build capability record with precise reason codes: `SUPPORTED`, `OBSERVE_ONLY`, `INCOMPATIBLE_OWNER`, `MISSING_KERNEL_FEATURE`, `CONTAINER_UNSUPPORTED`, `UNKNOWN_LAYOUT`.

## Firewall-manager coexistence policy

**One authoritative host firewall owner is strongly preferred.** If UFW, firewalld, an unknown nft ruleset manager, or a conflicting iptables-nft workflow is active, default to `OBSERVE_ONLY` and show a safe migration plan. Never disable/flush another manager. A manual override is not sufficient by itself: a coexistence adapter must prove that both managers' actions and hook priorities are compatible through integration tests. Accept verdicts in one base chain cannot guarantee passage through independent restrictive chains; show this limitation in rule explanations.

When operator explicitly chooses supported migration: take full read-only inventory and backup of foreign configuration, preview conflicts, require out-of-band console/SSH rescue path and a documented host-specific reversible migration. The v1 release can reject such migrations rather than performing unsafe ones.

## Docker, Podman, Kubernetes, VPN and other network writers

- Detect Docker/Podman bridges, published ports, DOCKER-USER chains and forward/NAT rules. Host input policy is not equivalent to container-published-port filtering. Do **not** claim Docker traffic is protected unless a dedicated forwarding path is tested.
- Detect WireGuard, OpenVPN, Tailscale and tun/tap interfaces, and avoid breaking tunnel management or connected-peer paths during baseline setup.
- Detect Kubernetes/container orchestration and return `OBSERVE_ONLY` for unsupported forwarded traffic topologies.
- Exclude unknown user-defined bridges and firewall-mark routing from automatic assumptions.
- Preserve IPv6 router advertisements, neighbor discovery and local DHCP client traffic where relevant.
- Distinguish network interfaces managed by cloud provider agents and do not replace provider firewall controls.

## Boot-time ownership

Using a namespaced nft table does not alone make boot ordering safe: `/etc/nftables.conf` or another loader may flush the ruleset. Detect and report such loaders. Install a systemd `fwguard-restore.service` ordered after the relevant network-filter loader where compatible; verify at boot that owned tables are present. Refuse to enable persistent enforcement if another boot-time service is known to erase or rewrite the owned table without a supported coordination mechanism.

## Support states exposed to users

- `supported`: read-write operation after preflight.
- `observe_only`: can inspect and provide change plans, cannot apply.
- `conflict`: a specific active owner may invalidate semantics.
- `degraded`: filtering still active, but detection/feed/notification/recovery subsystem limited.
- `unsupported`: missing mandatory host capability; provide reason and version details.

## Compatibility evidence

Maintain test results in machine-readable `compatibility.json` generated by CI: distro version, kernel version, nftables version, architecture, capability bits, test run link, date and failing gates. UI presents only **verified** compatibility. No fabricated support badge.
