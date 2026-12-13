# Changelog

All notable changes to FWGuard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-13

### Added & Improved
- **Turnkey Web Console provisioning & host-specific clickable URL (`fwguard install`, `.deb postinst`, `fwguard web url|setup`, `fwguard-web enroll`):** Automatically provisions the random 8-character stealth login path, generates a CSPRNG 16-character initial admin password (hashed with Argon2id; preserved on upgrades), creates an ECDSA TLS 1.3 certificate with discovered host IP/hostname SANs, starts `fwguard-web.service` on `0.0.0.0:8448`, and prints the exact clickable `https://<SERVER_IP>:8448/<slug>` URL in the terminal. Pass `--web-loopback` or `--no-web` during install if preferred.
- **Public Web Console port protection in enforcing profiles:** Enforcing presets (`ssh-shield`, `web-server`, `web-tls-only`, `mail-server`) preserve active non-loopback `fwguard-web` TCP ports (e.g., `8448`) so applying profiles from the Web UI cannot sever the operator's active browser session.
- **Safer upgrades & rootless `--plan`:** Non-root `fwguard install --plan` tolerates protected `/etc/fwguard` and `/var/lib/fwguard/recovery` directories gracefully, and `fwguard install`/`.deb postinst` automatically cleans up legacy `/usr/local/bin/fwguard -> /usr/lib/fwguard/fwguard` symlinks shadowing `/usr/bin/fwguard`.

## [0.1.1] - 2026-12-13

### Fixed & Improved
- **`fwguard install` safe in-place upgrade over older installations:** Checks for active unconfirmed recovery transactions before modifying binaries or unit files, snapshots existing binaries/units for automatic rollback if service restart fails, and automatically restarts already-running `fwguardd.service` (and `fwguard-web.service` when active) while enabling or syncing `fwguard-updater.timer`.
- **Debian `.deb` maintainer scripts (`preinst` / `postinst`):** Refuses package upgrades while a recovery confirmation lock is active (`armed` / `applied_pending` / `restoring`), and safely restarts active `fwguardd.service` and `fwguard-web.service` instances on upgrade without altering firewall rules or existing `/etc/fwguard/updater.json` toggles.

## [0.1.0] - 2026-12-12

### Added
- **Multi-crate Rust workspace** (`13` crates) implementing core firewall primitives, policy engine, host discovery, nftables compiler, independent recovery, SSH detector, SQLite storage, Unix IPC, daemon, SSR web console, and pure-Rust installer.
- **Privileged single-writer daemon (`fwguardd`)** in `fw-daemon` with Linux `SO_PEERCRED` peer-credential authorization, optimistic revision locking, idempotency cache, and append-only SQLite audit log.
- **Independent rollback engine (`fwguard-recovery`)** in `fw-recovery` supporting two-phase `Armed -> AppliedPending -> Confirmed / Restored` transitions, SHA-256 verified artifacts, readback verification, boot-ID change detection, backward clock-skew protection, and `systemd` timer integration.
- **OpenSSH intrusion detector** in `fw-detectors` with bounded `journald` and symlink-safe file tailers, linear-time ReDoS-safe log parsing, sliding-window deduplication, repeat-offender escalation, and protected management peer exemptions.
- **Curated protection profiles** in `fw-policy`: `observe`, `ssh-shield`, `web-server`, `web-tls-only`, and `mail-server`, automatically preserving discovered non-standard SSH ports and active SSH client peers.
- **Unprivileged Rust SSR Web Console (`fwguard-web`)** with Argon2id local admin enrollment, 8-character stealth login slug, constant-time CSRF protection, login rate limiting, optional TLS 1.3 (`rustls` + `rcgen`), offline GeoIP country lookup, and SSE live traffic stream on `/logs`.
- **Systemd hardening units** under `packaging/systemd/` (`fwguardd.service`, `fwguard-recovery.service`, `fwguard-recovery.timer`, `fwguard-web.service`, `fwguard-updater.service`, `fwguard-updater.timer`).
- **Pure-Rust installer, self-updater, and PR-to-Release pipeline** via `fw-installer` (`fwguard install`, `fwguard uninstall`, `fwguard update check|apply|enable|disable|status`), HTTPS GitHub host allowlist + dual-layer `SHA256SUMS` verification + automatic rollback on daemon restart failure, Web UI `/settings` Auto-Update ON/OFF toggle, and [`.github/workflows/release.yml`](.github/workflows/release.yml) + [`.github/workflows/prepare-release-pr.yml`](.github/workflows/prepare-release-pr.yml).
- **Repository documentation and community files**: English `README.md`, operator guides under `docs/guides/`, `LICENSE-MIT`, `LICENSE-APACHE`, `SECURITY.md`, `CONTRIBUTING.md`, and GitHub templates.

### Changed
- Standardized `fwguard-web.service` to bind strictly to loopback (`127.0.0.1:8448`) by default, matching the security model.
- Aligned `fwguard-recovery.service` binary path to `/usr/lib/fwguard/fwguard-recovery`.
- Updated `fwguard status` to query `fwguardd` over Unix IPC when available and cleanly fall back to local host discovery offline.
- Made the repository and Web UI 100% English by removing non-English localization files and unrelated AI prompt/reference artifacts.

### Known Limitations (Pre-Release `0.1.0-alpha`)
- End-to-end live Linux VM acceptance tests (`Ubuntu 24.04`, `Debian 12/13`) with live `nft -f` and `systemd` timer failover have not yet been executed; current test coverage uses deterministic mocks/fixtures and in-memory SQLite.
- Automatic bans triggered by `fw-detectors` in `fwguardd` are currently persisted to SQLite and in-memory policy state; automatic live `nft` set synchronization on each detector ban is not yet wired.
- Ratatui TUI (`MGT-002`), TOTP/WebAuthn MFA for the Web Console, and Cloudflare-parity L3/L4 rate limiting, GeoIP/ASN policy enforcement, and L7 HTTP WAF/caching remain planned (see `docs/guides/cloudflare-roadmap.md`).
