# Recovery, Watchdog & Lockout Prevention Guide

Preventing permanent remote SSH lockout is the highest-priority invariant in FWGuard (`docs/07-RECOVERY.md`). Every enforcing mutation runs through an independent two-phase transaction managed by `fw-recovery` and `fwguard-recovery`.

---

## 1. How Lockout Prevention Works

### 1.1 Pre-Apply Safety Checks
Before any `nft -f` execution happens:
1. **Host Discovery & Ownership Gate:** `fwguardd` inspects `/etc/os-release`, `nft --version`, interfaces, listening sockets (`ss -H -tulpn`), established SSH sessions (`ss -H -tnp`), `sshd -T`, and active foreign firewall owners (`ufw`, `firewalld`, `iptables-nft`, foreign `nft` tables). Enforcing policies (`Drop`) are **refused** if another firewall owner is active or the host is `Unsupported`.
2. **Protected Management Derivation:** Curated presets automatically include your discovered SSH listener port(s) and active SSH peer IP(s) in `PriorityTier::ProtectedManagement`, which outranks explicit administrator denies (`admin_deny`) and temporary bans (`temporary_ban`).
3. **Syntax Check (`nft -c -f`):** The compiled deterministic batch for `table inet fwguard_filter` is written atomically (`0600`) and checked with `nft -c -f` before any state changes.

### 1.2 Two-Phase Apply & Independent Watchdog
When you run `fwguard policy apply`, `fwguard profile apply`, or apply via the Web Console:

```text
  Validated ──▶ Armed ──▶ AppliedPending ──(confirm before deadline)──▶ Confirmed
                  │              │
                  │              └──(timeout / reboot / clock jump / rollback)──▶ Restoring ──▶ Restored
                  └──(timer arm failed: abort BEFORE any nft -f)──▶ Failed
```

1. **Snapshot:** `fwguardd` saves the previous accepted `last-good.nft` (or records `PreviousTableState::Absent` on first install) and snapshots all foreign `nftables` table names.
2. **Manifest Persist:** `/var/lib/fwguard/recovery/recovery-manifest.json` is written atomically (`tmp -> fsync -> rename`) with SHA-256 checksums, `source_boot_id`, monotonic `generation`, and UTC `deadline_utc` (`60..=300` seconds, default `90s`).
3. **Arm Independent Watchdog FIRST:** `fwguardd` starts `fwguard-recovery.timer` and verifies `systemctl is-active fwguard-recovery.timer` returns `active`. **If arming fails, `nft -f` is never executed.**
4. **Atomic Apply & Readback Verification:** `fwguardd` executes `nft -f <candidate.nft>` and immediately runs `nft -j list ruleset` to verify:
   - `table inet fwguard_filter` exists.
   - All foreign `nftables` tables observed prior to apply are untouched.
   If readback verification fails, rollback runs immediately.
5. **Confirmation or Automatic Restore:**
   - **Happy path:** Operator runs `fwguard policy confirm <tx-id> --hash <sha256>` (or clicks **Confirm Access** in the Web UI). The manifest transitions to `Confirmed` and `fwguard-recovery.timer` is disarmed.
   - **Lockout path:** `fwguard-recovery.timer` fires `fwguard-recovery --dir /var/lib/fwguard/recovery check` every 15 seconds (and 10 seconds after boot). Even if `fwguardd` or `fwguard-web` crashes or is killed, `fwguard-recovery` independently restores `last-good.nft` (or deletes **only** `table inet fwguard_filter` on first install) whenever:
     - `now_utc >= deadline_utc`, OR
     - `/proc/sys/kernel/random/boot_id` changed while unconfirmed (host rebooted), OR
     - System clock jumped backward by more than `60` seconds during the pending window.

---

## 2. Manual & Break-Glass Recovery Commands

### Inspect Recovery State
```bash
sudo /usr/lib/fwguard/fwguard-recovery --dir /var/lib/fwguard/recovery status
sudo /usr/lib/fwguard/fwguard-recovery --dir /var/lib/fwguard/recovery status --json
```

### Force Immediate Rollback via Daemon
```bash
sudo fwguard policy rollback
```

### Break-Glass Recovery via Local Rescue Console (Daemon Down or DB Corrupt)
`fwguard-recovery` has **zero dependency** on `fwguardd`, SQLite, or networking. From a VPS provider's serial/VNC rescue console:

```bash
sudo /usr/lib/fwguard/fwguard-recovery --dir /var/lib/fwguard/recovery rollback \
  --reason "local_console_emergency"
```

### Inspect Only FWGuard's Managed Table
If needed during manual triage, inspect or remove **only** FWGuard's owned table without disturbing Docker, UFW, or system networking:

```bash
sudo nft list table inet fwguard_filter
# Emergency removal of FWGuard rules only:
sudo nft delete table inet fwguard_filter
```

Never run `nft flush ruleset` on a multi-service host unless you intentionally want to wipe all netfilter tables (including container/VPN rules).

---

## 3. Foreign Firewall Coexistence & Container Caveats

- **UFW / firewalld / iptables-nft:** FWGuard detects active foreign owners and refuses `DefaultInput::Drop` enforcement (`EXTERNAL_FIREWALL_OWNER_ACTIVE`). In observe mode, `fwguard policy explain` marks decisions with external-owner caveats because another base chain can still drop or accept traffic before or after `fwguard_filter`.
- **Docker / Podman:** Container runtimes route published container ports through `PREROUTING` / `FORWARD` / `DOCKER-USER` NAT chains. Protecting the host `INPUT` chain alone does **not** filter container-published ports; dedicated forwarding/container policy support is deferred to P2.
