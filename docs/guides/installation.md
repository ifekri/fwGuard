# Installation & System Setup Guide

> **Pre-release notice (`0.1.0-alpha`):** FWGuard does not yet publish signed `.deb` packages. Follow this guide to build from source on a Linux server or test VM (`Ubuntu 22.04/24.04 LTS` or `Debian 12/13`). Always begin in **observe mode** and test on a non-production host or VM before enabling enforcement.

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

## 4. System-Wide Installation (Linux Server / Test VM)

### 4.1 Create Dedicated System Users & Directories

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

## 5. Checking Foreign Firewalls Before Enforcement

FWGuard **never disables** UFW, `firewalld`, or existing `iptables-nft`/`nftables` rules automatically. If another firewall owner is active, `fwguard doctor` reports `OBSERVE_ONLY` and `fwguardd` refuses to apply enforcing (`Drop`) policies.

To verify coexistence on your host:

```bash
sudo fwguard doctor --json
```

If `ufw` or `firewalld` is running on a host where you intend FWGuard to be the sole firewall manager, audit your existing open ports first (`ss -H -tulpn`), intentionally migrate rules into a FWGuard policy or profile, preview the compiled ruleset (`fwguard profile preview ssh-shield`), and only then manually disable the prior firewall manager.

---

## 6. Uninstalling Safely

### Step 1: Stop Services & Remove Managed Table (if Enforcing)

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
