# Security Policy

## Supported Versions

FWGuard is currently in **pre-release (`0.1.0-alpha`)**. No version is recommended for unattended production enforcement until live Linux VM acceptance tests pass.

| Version | Status | Security Fixes |
|---|---|---|
| `0.1.x` (`main`) | Pre-release / Alpha | Best-effort on `main` |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

To report a suspected vulnerability privately:

1. **GitHub Security Advisories (preferred):** [Open a private advisory](https://github.com/ifekri/FWGuard/security/advisories/new)
2. **Email:** `ifekri@icloud.com` with subject `[FWGuard Security] <short summary>`

Please include:

- Affected component (`fwguardd`, `fwguard-recovery`, `fwguard-web`, `fw-nft`, `fw-ipc`, `fw-detectors`, etc.)
- Steps to reproduce or minimal proof of concept
- Expected vs. actual security boundary behavior
- Impact assessment (e.g. lockout, privilege escalation, auth bypass, nftables injection)

### Response Targets

- **Initial acknowledgment:** within 48 hours
- **Triage & severity confirmation:** within 5 business days
- **Fix & coordinated disclosure:** prioritized by severity; we ask reporters to allow reasonable time for patching before public disclosure.

## Security Boundaries & Design Principles

- **Privilege separation:** Only `fwguardd` (daemon) and `fwguard-recovery` (watchdog) require elevated privileges (`CAP_NET_ADMIN` / root). `fwguard-web` runs unprivileged and communicates exclusively over `/run/fwguard/control.sock`, authenticated by kernel `SO_PEERCRED`.
- **No-touch foreign firewall invariant:** FWGuard only manages `table inet fwguard_filter` and never runs `nft flush ruleset` or alters UFW, firewalld, or Docker chains.
- **Independent rollback:** Every enforcing policy change arms `fwguard-recovery.timer` before executing `nft -f`. Unconfirmed changes revert automatically after the confirmation window (60–300 seconds, default 90s), on reboot, or on backward clock jump.
- **Web Console posture:** Disabled by default; binds strictly to `127.0.0.1:8448` unless an operator explicitly passes `--allow-public-bind` with TLS 1.3 (`--tls-auto` or `--tls-cert`/`--tls-key`). No default credentials ship with the software.

For threat model details, see [docs/17-SECURITY.md](docs/17-SECURITY.md).
