<p align="center">
  <img src="assets/logo-color.svg" alt="FWGuard Logo" width="84" height="84">
</p>

# FWGuard

**A security-first Linux server firewall, OpenSSH intrusion defense daemon, and independent lockout-recovery system written in pure Rust.**

**Website & Quick Install:** [ifekri.github.io/fwGuard](https://ifekri.github.io/fwGuard/)

> **Project Status: `0.1.5-alpha` (Pre-Release)**  
> The workspace (`13` Rust crates) builds in release mode and passes its deterministic mocked/in-memory test suite. However, **end-to-end live Linux VM acceptance tests (`nft -f`, `systemd`, real packet probes) have not yet been executed.** Do not deploy unattended onto production servers before running your own VM verification.

---

## Key Capabilities & Engineering Principles

- **100% Rust Application Logic:** CLI (`fwguard`), single-writer daemon (`fwguardd`), independent watchdog (`fwguard-recovery`), and SSR web console (`fwguard-web`) are written in Rust with zero Node.js, Python, or shell runtime logic.
- **Non-Destructive `nftables` Ownership:** Compiles deterministic rules strictly inside `table inet fwguard_filter`. Never executes `nft flush ruleset` and never modifies UFW, `firewalld`, Docker, or third-party tables.
- **Independent Lockout Prevention (`60–300s` Watchdog):** Every enforcing change validates with `nft -c -f`, writes SHA-256 verified artifacts, and arms `fwguard-recovery.timer` *before* touching the kernel. Unconfirmed changes automatically roll back on timeout, reboot (`boot_id` change), or backward clock jump—even if `fwguardd` crashes.
- **Active SSH Protection & Curated Profiles:** Discovers actual `sshd` ports (including non-standard ports) and active SSH management peers, with ready-to-preview presets (`observe`, `ssh-shield`, `web-server`, `web-tls-only`, `mail-server`) and ADR-0002 explicit-deny-wins precedence.
- **Privilege-Separated Architecture:**
  - `fwguardd` runs privileged (`CAP_NET_ADMIN`) behind a local Unix socket (`/run/fwguard/control.sock`) authenticated via Linux kernel `SO_PEERCRED`.
  - `fwguard-recovery` runs independently with zero dependency on `fwguardd`, SQLite, or networking.
  - `fwguard-web` runs unprivileged (`fwguard-web` user), defaults strictly to loopback (`127.0.0.1:8448`), enforces Argon2id auth, an 8-character stealth login slug, constant-time CSRF tokens, and optional Rustls TLS 1.3.
- **OpenSSH Intrusion Defense:** Bounded `journald` and symlink-safe file tailers with linear-time parsing, deduplication, sliding-window thresholds, repeat-offender escalation, and automatic exemption for active SSH management peers.
- **Verified Self-Updates & ON/OFF Toggle:** Optional pure-Rust auto-updater (`fwguard update`, `fwguard-updater.timer`, and Web UI `/settings` switch) enforcing HTTPS allowlists, dual-layer `SHA256SUMS` verification, recovery-lock checks, and automatic rollback if `fwguardd` health fails.

---

## Architecture Overview

```text
  [ fwguard CLI ] ──────┐
                        ├──▶ Unix Socket (/run/fwguard/control.sock, SO_PEERCRED)
  [ fwguard-web ] ──────┘          │
  (unprivileged SSR,               ▼
   127.0.0.1:8448)          [ fwguardd ] (single-writer root daemon)
                              ├──▶ SQLite (revisions, audit log, detector state)
                              ├──▶ nft -c / nft -f (table inet fwguard_filter)
                              └──▶ Arms manifest + systemd timer BEFORE apply
                                         │
                                         ▼
                            [ fwguard-recovery ] (independent watchdog)
                              └──▶ Restores last-good.nft if unconfirmed
```

### Workspace Crates

| Crate | Purpose |
|---|---|
| [`fw-core`](crates/fw-core) | Stable error/exit-code taxonomy, typed IPv4/IPv6/CIDR/port parsers, SHA-256 hashing, control-char redaction |
| [`fw-policy`](crates/fw-policy) | Typed policy TOML model, canonical ordering, `deny_wins` explain engine, semantic diff, curated presets |
| [`fw-platform`](crates/fw-platform) | Read-only OS/kernel discovery, interface/listener/SSH inventory, UFW/firewalld/iptables ownership probes |
| [`fw-nft`](crates/fw-nft) | Deterministic namespaced `nftables` compiler (`table inet fwguard_filter`) and `nft -c` validation plans |
| [`fw-recovery`](crates/fw-recovery) | Two-phase transaction state machine, SHA-256 recovery manifest, standalone `fwguard-recovery` binary |
| [`fw-detectors`](crates/fw-detectors) | Bounded `journald`/file log sources, ReDoS-safe OpenSSH parser, sliding-window threshold engine |
| [`fw-store`](crates/fw-store) | Hardened SQLite open, transactional schema migrations, policy revisions, append-only audit log |
| [`fw-ipc`](crates/fw-ipc) | Length-prefixed JSON envelopes, `SO_PEERCRED` role authorization, idempotency cache |
| [`fw-daemon`](crates/fw-daemon) | Privileged single-writer `fwguardd` daemon, Unix socket server, live kernel/SSH traffic collector |
| [`fw-web`](crates/fw-web) | Unprivileged Axum SSR web console (`fwguard-web`), Argon2id auth, stealth slug, TLS 1.3, SSE `/logs` |
| [`fw-cli`](crates/fw-cli) | `fwguard` CLI binary for local inspection, installation, and daemon administration |
| [`fw-installer`](crates/fw-installer) | Pure-Rust safe installer/uninstaller with SHA-256 verification and observe-mode systemd setup |
| [`fw-testkit`](crates/fw-testkit) | Shared deterministic test fakes, host fixtures, and fixed clocks |

---

## Quick Start

### 1. Fast One-Line Install (Verified Checksum -> Rust Installer)

FWGuard keeps **100% of installation, systemd setup, web provisioning, and firewall logic inside compiled Rust binaries (`fwguard install` / `fwguard-web`)** ([`docs/17-SECURITY.md`](docs/17-SECURITY.md), [`docs/18-INSTALL-UPDATE.md`](docs/18-INSTALL-UPDATE.md)). Running the verified one-liner downloads `SHA256SUMS` + the matching `x86_64`/`aarch64` archive over HTTPS, verifies digests, provisions TLS 1.3 + a random 8-character stealth login path + CSPRNG initial admin credentials (preserving existing accounts on upgrade), and prints a **direct clickable Web Console URL** (`https://<SERVER_IP>:8448/<random-slug>`) in your terminal:

```bash
curl -fsSL https://ifekri.github.io/fwguard.sh | sh
```

Manage rules, profiles, IPs, live logs, SSH intrusion defense, recovery, and auto-update settings straight from the Web Console—or query the active URL anytime with `sudo fwguard web url`.

Useful options (append after `sh -s --`):

```bash
# Dry-run preflight without modifying the host
curl -fsSL https://ifekri.github.io/fwguard.sh | sh -s -- --plan

# Install with automatic updates turned OFF (toggle anytime via `fwguard update enable|disable`)
curl -fsSL https://ifekri.github.io/fwguard.sh | sh -s -- --no-auto-update

# Install the SHA256SUMS-verified Debian / Ubuntu .deb package instead
curl -fsSL https://ifekri.github.io/fwguard.sh | sh -s -- --deb
```
*(Mirror on the project site: `https://ifekri.github.io/fwGuard/install.sh`.)*

**Manual zero-bootstrap release install (or build from source):**

```bash
# Option A: Debian / Ubuntu .deb package (checksum-verified manually)
curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/fwguard_0.1.2_amd64.deb \
  && curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/SHA256SUMS \
  && sha256sum --ignore-missing -c SHA256SUMS \
  && sudo apt-get install -y ./fwguard_0.1.2_amd64.deb

# Option B: Verified binary archive + pure-Rust `fwguard install`
curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/fwguard-linux-x86_64.tar.gz \
  && curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/SHA256SUMS \
  && sha256sum --ignore-missing -c SHA256SUMS \
  && tar -xzf fwguard-linux-x86_64.tar.gz \
  && sudo ./fwguard-linux-x86_64/fwguard install

# Option C: Build and install directly from source (add `--plan` first to dry-run)
git clone https://github.com/ifekri/fwGuard.git && cd fwGuard && cargo build --workspace --release && sudo ./target/release/fwguard install
```

### 2. Build and Test Locally

```bash
git clone https://github.com/ifekri/FWGuard.git
cd FWGuard

# Run the deterministic workspace test suite (no root, no host changes)
cargo test --workspace --all-features

# Build release binaries
cargo build --workspace --release
```

### 3. Try Read-Only Host Discovery & Policy Compilation

```bash
# Inspect local host OS, kernel, nftables, SSH listeners, and active firewall owners
./target/release/fwguard doctor

# Preview observe-mode onboarding without touching anything
./target/release/fwguard setup --observe

# Validate and compile a dual-stack policy fixture
./target/release/fwguard policy validate fixtures/policies/dual-stack.toml
./target/release/fwguard policy compile fixtures/policies/dual-stack.toml
./target/release/fwguard policy explain fixtures/policies/dual-stack.toml \
  --src 203.0.113.42 --dst 192.0.2.10 --port 22 --proto tcp --direction in
```

### 4. Preview the Web Console (No Root Required)

```bash
printf '%s\n' 'CorrectHorseBattery99!' | ./target/release/fwguard-web \
  --auth-file /tmp/fwg-users.json \
  --config-file /tmp/fwg-config.json \
  enroll --username admin --password-stdin

./target/release/fwguard-web \
  --auth-file /tmp/fwg-users.json \
  --config-file /tmp/fwg-config.json \
  serve --bind 127.0.0.1:8448 \
  --preview-fixtures fixtures/hosts/ubuntu-24.04
```

Open the printed 8-character secret login URL (`http://127.0.0.1:8448/<slug>`) in your browser.

For full production/VM installation with `systemd` units, see the [Installation Guide](docs/guides/installation.md).

---

## Documentation & Guides

### Operator Guides
- **[Installation & System Setup](docs/guides/installation.md)** — Building, users/permissions, systemd units, coexistence checks, and uninstalling cleanly
- **[Quickstart & CLI Reference](docs/guides/quickstart-and-cli.md)** — Full command reference, presets, TOML policy format, JSON envelopes, and exit codes
- **[Web Console Guide](docs/guides/web-console.md)** — Admin enrollment, stealth 8-char slug, SSH tunnel vs. TLS 1.3 public bind, offline GeoIP DB
- **[Recovery & Lockout Prevention](docs/guides/recovery-and-safety.md)** — Two-phase apply/confirm, watchdog timer, break-glass rescue console, container caveats
- **[Cloudflare-Style Security Roadmap](docs/guides/cloudflare-roadmap.md)** — Mapping L3/L4 rate limits, GeoIP/ASN, Origin Shield, and L7 HTTP WAF/caching onto FWGuard

### Engineering Specifications & Decisions
- **[Agent & Safety Contract](docs/00-AGENT-INSTRUCTIONS.md)** — Binding safety invariants and Rust-only development rules
- **[Traceability & Evidence Matrix](docs/28-TRACEABILITY.md)** — Feature status (`planned` / `implemented` vs. `verified`)
- **[Architecture Decision Records](docs/adr/)** — [Phase 0/1 Subset](docs/adr/0001-phase0-phase1-workspace-subset.md) and [Explicit Deny Precedence](docs/adr/0002-explicit-deny-precedence.md)
- **[Complete Specification Pack (`docs/01`–`docs/30`)](docs/20-IMPLEMENTATION-PLAN.md)** — Detailed architecture, policy semantics, security threat model, and acceptance criteria

---

## Honest Feature Status & Current Gaps

Per [docs/27-DELIVERY-STANDARDS.md](docs/27-DELIVERY-STANDARDS.md), FWGuard distinguishes **implemented and mock-tested code** from **VM-verified features**:

- **Implemented & mock/fixture-tested:** Read-only discovery, canonical `nftables` compiler, semantic diff & explain, two-phase recovery engine (`fwguard-recovery`), single-writer daemon & Unix IPC (`fwguardd`), OpenSSH brute-force threshold detector, curated presets, CLI, and SSR Web Console (`fwguard-web`).
- **Known gaps in `0.1.2-alpha`:**
  - Live Linux VM acceptance testing (`Ubuntu 24.04`, `Debian 12/13` with real `nft -f` and `systemd` timer failover) remains pending.
  - Automatic bans detected by `fw-detectors` are persisted in SQLite and in-memory daemon policy state; automatic live `nft` set updates on each ban are not yet wired into the detector loop.
  - Interactive Ratatui TUI (`MGT-002`), TOTP/WebAuthn MFA for the Web Console, and Cloudflare-style L3/L4 rate-limiting, GeoIP/ASN policy rules, threat feeds, and L7 HTTP WAF/caching are planned (see the [Cloudflare-Style Security Roadmap](docs/guides/cloudflare-roadmap.md)).

---

## Security & Contributing

- **Security vulnerabilities:** Do **not** open a public issue. Report privately via [GitHub Security Advisories](https://github.com/ifekri/FWGuard/security/advisories/new) or email `ifekri@icloud.com`. See [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace conventions, test invariants, and PR requirements.
- **Changelog:** See [CHANGELOG.md](CHANGELOG.md).

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
