# Installation & System Setup Guide

**Project Website:** [https://ifekri.github.io/fwGuard/](https://ifekri.github.io/fwGuard/)

> **Pre-release notice (`0.1.1-alpha`):** FWGuard starts strictly in **observe mode** on installation and never applies restrictive firewall rules automatically. Always test on a non-production Linux host or VM (`Ubuntu 22.04/24.04 LTS` or `Debian 12/13`) before enabling enforcement.

---

## 0. Fast One-Line Install (Verified Bootstrap -> Pure-Rust `fwguard install`)

FWGuard keeps all host inspection, file staging, systemd unit installation, and update configuration inside the compiled Rust binary `fwguard install` ([docs/17-SECURITY.md](../17-SECURITY.md), [docs/18-INSTALL-UPDATE.md](../18-INSTALL-UPDATE.md)) and never executes remote firewall logic in shell.

### Option A: Verified Short Bootstrapper (Recommended for Quick Setup)

The bootstrap script at [https://ifekri.github.io/fwguard.sh](https://ifekri.github.io/fwguard.sh) (mirror: [https://ifekri.github.io/fwGuard/install.sh](https://ifekri.github.io/fwGuard/install.sh)) downloads `SHA256SUMS` + the matching `x86_64`/`aarch64` release archive over HTTPS, verifies the archive SHA-256 digest before extracting, and invokes `fwguard install` (which re-verifies every binary against `SHA256SUMS` in Rust):

```bash
curl -fsSL https://ifekri.github.io/fwguard.sh | sh
```

Common flags passed via `sh -s --`:
- `--plan`: Preview every action without modifying the host.
- `--no-auto-update`: Disable `fwguard-updater.timer` on installation.
- `--deb`: Download and verify the `amd64`/`arm64` `.deb` package instead and install via `apt-get`.
- `--version v0.1.1`: Pin a specific release tag instead of `latest`.

### Option B: One-Line Build & Install from Source

```bash
git clone https://github.com/ifekri/fwGuard.git && cd fwGuard && cargo build --workspace --release && sudo ./target/release/fwguard install
```

Preview the exact actions first with zero changes:

```bash
./target/release/fwguard install --plan
```

### Option C: Manual Checksum-Verified Release Install

Tagging a release (`v*`) triggers [`.github/workflows/release.yml`](../../.github/workflows/release.yml) to publish `SHA256SUMS`, `.deb` packages (`amd64` / `arm64`), and `.tar.gz` bundles (`x86_64` / `aarch64`):

**Debian / Ubuntu `.deb` (`amd64` example):**
```bash
curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/fwguard_0.1.1_amd64.deb \
  && curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/SHA256SUMS \
  && sha256sum --ignore-missing -c SHA256SUMS \
  && sudo apt-get install -y ./fwguard_0.1.1_amd64.deb
```

**Release Tarball + Rust Self-Installer (`x86_64` example):**
```bash
curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/fwguard-linux-x86_64.tar.gz \
  && curl -fsSLO https://github.com/ifekri/fwGuard/releases/latest/download/SHA256SUMS \
  && sha256sum --ignore-missing -c SHA256SUMS \
  && tar -xzf fwguard-linux-x86_64.tar.gz \
  && sudo ./fwguard-linux-x86_64/fwguard install
```
*(When `SHA256SUMS` is present alongside the extracted binaries, `fwguard install` verifies every binary's SHA-256 digest in Rust again before copying. If an older FWGuard installation is already running, `fwguard install` and `.deb` upgrades refuse mid-transaction edits while recovery is armed, preserve existing rules/config, and cleanly restart active `fwguardd` / `fwguard-web` services.)*

---

## 1. Prerequisites

### Host Requirements
- **Operating System:** Linux with `nftables` (`nft`), `systemd`, and `iproute2` (`ss`, `ip`).
  - Target platforms: Ubuntu Server 24.04 LTS, Debian 12 / 13 (Tier A targets; live VM acceptance pending), Ubuntu Server 22.04 LTS (Tier B).
  - Detection-only (Tier C, enforcement refused): CentOS Stream 9/10, AlmaLinux 9/10, Rocky Linux 9/10.
- **Architecture:** `x86_64` or `aarch64`.
- **Build Toolchain:** Rust `1.99.0` (automatically selected via `rust-toolchain.toml` when using `rustup`), plus a C linker (`build-essential`, `pkg-config`).
- **No Node.js required:** The CLI, daemon, recovery watchdog, and SSR web console compile to native static-friendly Rust binaries.

Install OS dependencies on Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config nftables iproute2 openssh-server
```

Install Rust via [rustup.rs](https://rustup.rs) if not already installed:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

---

## 2. Build from Source

Clone the repository and compile all binaries in release mode:

```bash
git clone https://github.com/ifekri/FWGuard.git
cd FWGuard
cargo build --workspace --release
```

This produces four binaries in `target/release/`:

| Binary | Crate | Purpose | Privilege |
|---|---|---|---|
| `fwguard` | `fw-cli` | Operator CLI for diagnostics, preview, policy compile, and daemon admin | Unprivileged for local probes; `root` or `fwguard` group for daemon writes |
| `fwguardd` | `fw-daemon` | Single-writer daemon managing SQLite revisions, audit log, SSH detector, and `nft` apply | `root` (`CAP_NET_ADMIN`) |
| `fwguard-recovery` | `fw-recovery` | Independent timed rollback watchdog and local rescue tool | `root` (`CAP_NET_ADMIN`) |
| `fwguard-web` | `fw-web` | Optional SSR web console communicating over Unix socket | Unprivileged `fwguard-web` user |

---

## 3. Non-Destructive Local Preview (No Root Required)

Before installing anything system-wide, you can run diagnostics or preview the web console safely:

```bash
# Check host compatibility read-only (never alters netfilter)
./target/release/fwguard doctor
./target/release/fwguard setup --observe

# Preview the Web Console locally using repository host fixtures (no root, no nft calls)
./target/release/fwguard-web \
  --auth-file /tmp/fwguard-preview-users.json \
  --config-file /tmp/fwguard-preview-config.json \
  enroll --username admin --password-stdin

./target/release/fwguard-web \
  --auth-file /tmp/fwguard-preview-users.json \
  --config-file /tmp/fwguard-preview-config.json \
  serve --bind 127.0.0.1:8448 \
  --preview-fixtures fixtures/hosts/ubuntu-24.04
```

Then open the printed secret 8-character URL (`http://127.0.0.1:8448/<slug>`) in your local browser.

---

## 4. Automated vs. Manual System-Wide Installation (Linux Server / Test VM)

### 4.1 Recommended: Pure-Rust `fwguard install`

After building (`cargo build --workspace --release`) or extracting a verified release archive, run:

```bash
# Preview compatibility, binary hashes, target paths, and systemd units without writing anything
./target/release/fwguard install --plan

# Perform atomic installation in observe mode (creates fwguard/fwguard-web accounts,
# directories, installs binaries and systemd units, starts recovery timer + fwguardd)
sudo ./target/release/fwguard install
```

Useful flags:
- `--from-dir <DIR>` — Directory containing `fwguard`, `fwguardd`, `fwguard-recovery`, `fwguard-web` (defaults to the directory of the running `fwguard` binary).
- `--checksums <PATH>` — Explicit `SHA256SUMS` manifest to verify before staging (auto-detected if `SHA256SUMS` sits next to the binaries).
- `--auto-update` / `--no-auto-update` — Enable (default on fresh install) or disable periodic verified background updates (`fwguard-updater.timer`).
- `--no-start` — Stage files and systemd units without running `systemctl enable --now`.
- `--root <DIR>` — Stage into an alternate root directory (for packaging or image builds).

### 4.2 Manual Equivalent (Reference)

If you prefer executing each step manually:

Create the unprivileged `fwguard` group (for socket access) and `fwguard-web` service account:

```bash
sudo groupadd --system fwguard
sudo useradd --system --gid fwguard --home-dir /var/lib/fwguard-web \
  --shell /usr/sbin/nologin fwguard-web
```

Create state and configuration directories with strict permissions:

```bash
sudo install -d -m 0750 -o root -g fwguard /etc/fwguard
sudo install -d -m 0700 -o root -g root /var/lib/fwguard
sudo install -d -m 0700 -o root -g root /var/lib/fwguard/recovery
sudo install -d -m 0700 -o fwguard-web -g fwguard /var/lib/fwguard-web
```

### 4.2 Install Binaries & Systemd Units

Install the release binaries to the standard FHS locations expected by the systemd units:

```bash
sudo install -m 0755 -o root -g root target/release/fwguard /usr/bin/fwguard
sudo install -d -m 0755 -o root -g root /usr/lib/fwguard
sudo install -m 0755 -o root -g root target/release/fwguardd /usr/lib/fwguard/fwguardd
sudo install -m 0755 -o root -g root target/release/fwguard-recovery /usr/lib/fwguard/fwguard-recovery
sudo install -m 0755 -o root -g root target/release/fwguard-web /usr/lib/fwguard/fwguard-web
```

Install the hardened systemd unit files from [packaging/systemd/](../../packaging/systemd/):

```bash
sudo install -m 0644 packaging/systemd/fwguardd.service /etc/systemd/system/fwguardd.service
sudo install -m 0644 packaging/systemd/fwguard-recovery.service /etc/systemd/system/fwguard-recovery.service
sudo install -m 0644 packaging/systemd/fwguard-recovery.timer /etc/systemd/system/fwguard-recovery.timer
sudo install -m 0644 packaging/systemd/fwguard-web.service /etc/systemd/system/fwguard-web.service

sudo systemctl daemon-reload
```

### 4.3 Enable Core Daemon & Watchdog

Start and enable the daemon and independent recovery timer (`fwguardd` starts in **observe mode** and makes **zero** kernel firewall changes until you apply a policy):

```bash
sudo systemctl enable --now fwguard-recovery.timer
sudo systemctl enable --now fwguardd.service
```

Verify everything is healthy:

```bash
sudo systemctl status fwguardd.service fwguard-recovery.timer
sudo fwguard doctor
sudo fwguard status
```

> **Important:** `fwguard-web.service` is intentionally **disabled by default**. See the [Web Console Guide](web-console.md) before enabling browser access.

---

## 4.4 Automatic Updates & On/Off Control

FWGuard includes a pure-Rust self-updater (`fw-installer`) driven by `fwguard-updater.timer` and `fwguard-updater.service`:

- **Cryptographic & path safety:** Downloads strictly over HTTPS from allowlisted GitHub domains, verifies top-level `SHA256SUMS` before decompressing, rejects symlinks/path traversal in tarballs, refuses updates while a recovery transaction is awaiting confirmation, and automatically restores previous binaries/units if `fwguardd.service` fails health checks.
- **Preserves panel & firewall state:** Keeps existing policy revisions, rules, and `fwguard-web.service` state (only restarting the web UI if it was already running).

Control auto-updates from the CLI at any time:

```bash
# Show running version, ON/OFF status, timer health, and last check result
sudo fwguard update status

# Turn automatic updates ON or OFF persistently
sudo fwguard update enable
sudo fwguard update disable

# Check for a newer verified release or apply immediately
sudo fwguard update check
sudo fwguard update apply
```

You can also switch Automatic Updates **ON / OFF** from the **Panel Settings** (`/settings`) page in the Web Console.

---

## 5. Checking Foreign Firewalls Before Enforcement

FWGuard **never disables** UFW, `firewalld`, or existing `iptables-nft`/`nftables` rules automatically. If another firewall owner is active, `fwguard doctor` reports `OBSERVE_ONLY` and `fwguardd` refuses to apply enforcing (`Drop`) policies.

To verify coexistence on your host:

```bash
sudo fwguard doctor --json
```

If `ufw` or `firewalld` is running on a host where you intend FWGuard to be the sole firewall manager, audit your existing open ports first (`ss -H -tulpn`), intentionally migrate rules into a FWGuard policy or profile, preview the compiled ruleset (`fwguard profile preview ssh-shield`), and only then manually disable the prior firewall manager.

---

## 6. Uninstalling Safely

### Recommended: Pure-Rust `fwguard uninstall`

`fwguard uninstall` checks for active pending recovery transactions (refusing removal mid-transition), never executes `nft flush ruleset`, and retains audit/state data unless `--purge-data` is specified:

```bash
# 1) Preview uninstall plan and check whether table inet fwguard_filter is loaded
sudo fwguard uninstall --plan

# 2) Stop services and remove ONLY table inet fwguard_filter (retains /var/lib/fwguard & /etc/fwguard)
sudo fwguard uninstall --remove-managed-rules

# Or keep active firewall rules intact while stopping FWGuard services:
sudo fwguard uninstall --keep-policy

# Add --purge-data to also delete /var/lib/fwguard, /var/lib/fwguard-web, /etc/fwguard, and accounts:
sudo fwguard uninstall --remove-managed-rules --purge-data
```

### Manual Uninstall (Reference)

#### Step 1: Stop Services & Remove Managed Table (if Enforcing)

Check whether `table inet fwguard_filter` is currently loaded:

```bash
sudo nft list table inet fwguard_filter
```

If you were enforcing a policy and want to remove **only** FWGuard's managed table (never run `nft flush ruleset` if other tools or Docker are present):

```bash
sudo nft delete table inet fwguard_filter
```

Stop and disable the systemd units:

```bash
sudo systemctl disable --now fwguard-web.service 2>/dev/null || true
sudo systemctl disable --now fwguardd.service 2>/dev/null || true
sudo systemctl disable --now fwguard-recovery.timer 2>/dev/null || true
```

### Step 2: Remove Unit Files & Binaries

```bash
sudo rm -f /etc/systemd/system/fwguardd.service \
           /etc/systemd/system/fwguard-recovery.service \
           /etc/systemd/system/fwguard-recovery.timer \
           /etc/systemd/system/fwguard-web.service
sudo systemctl daemon-reload

sudo rm -f /usr/bin/fwguard
sudo rm -rf /usr/lib/fwguard
```

### Step 3: Remove State & Users (Optional)

Back up `/var/lib/fwguard/state.db` or `/etc/fwguard/` if you wish to keep audit logs before deleting state:

```bash
sudo rm -rf /var/lib/fwguard /var/lib/fwguard-web /etc/fwguard /run/fwguard
sudo userdel fwguard-web 2>/dev/null || true
sudo groupdel fwguard 2>/dev/null || true
```
