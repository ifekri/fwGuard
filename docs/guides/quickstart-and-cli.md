# Quickstart & CLI Reference

This guide walks through a safe first-time workflow with `fwguard` and documents every available CLI command, option, JSON envelope, and TOML policy field.

---

## 1. Recommended First-Time Workflow (Observe -> Preview -> Guarded Apply -> Confirm)

1. **Inspect the host safely (no mutations):**
   ```bash
   sudo fwguard doctor
   sudo fwguard status
   sudo fwguard setup --observe
   ```
   Confirm:
   - Your Linux distro, kernel, and `nftables` version are detected.
   - Your actual SSH port(s) (including non-standard ports like `2222` or `9631`) and active SSH client peer IP appear in the discovery output.
   - No conflicting firewall owner (`ufw`, `firewalld`, foreign `nft` drop chains) is blocking enforcement.

2. **List and preview curated protection profiles:**
   ```bash
   fwguard profile list
   sudo fwguard profile preview ssh-shield
   ```
   Review the generated `table inet fwguard_filter` nftables batch and verify your SSH port and management IP are protected.

3. **Apply under the independent 90-second rollback watchdog:**
   ```bash
   sudo fwguard profile apply ssh-shield --window 90
   ```
   The daemon prints a `transaction_id`, `candidate_sha256`, and UTC `deadline_utc`.

4. **Test SSH connectivity in a second terminal, then confirm:**
   ```bash
   sudo fwguard policy confirm <TRANSACTION_ID> --hash <CANDIDATE_SHA256>
   ```
   If you lose access and do not confirm before `deadline_utc`, `fwguard-recovery.timer` automatically restores your prior firewall state.

---

## 2. Global Flags

| Flag | Default | Description |
|---|---|---|
| `--json` | `false` | Emit machine-readable JSON using the standard CLI envelope |
| `--socket <PATH>` | `/run/fwguard/control.sock` | Unix domain socket path for `fwguardd` IPC commands |
| `-h`, `--help` | — | Print help information |
| `-V`, `--version` | — | Print CLI version |

---

## 3. Command Reference

### Host Diagnostics, Setup & Installation

| Command | Requires Daemon | Description |
|---|---|---|
| `fwguard status` | Optional | Queries live `fwguardd` status when connected; falls back to local read-only host probe when offline |
| `fwguard doctor` | No | Runs read-only OS, kernel, `nft`, interface, SSH, and foreign-firewall ownership diagnostics |
| `fwguard setup --observe` | No | Previews initial observe-mode inventory and findings without applying any change |
| `fwguard install [--plan]` | No | Pure-Rust installer: checks compatibility, verifies `SHA256SUMS`, stages binaries/units, starts `fwguardd` in `observe` mode |
| `fwguard uninstall [--plan]` | No | Safely stops services, optionally deletes only `table inet fwguard_filter` (`--remove-managed-rules`), and retains data unless `--purge-data` |

### Curated Profiles (`fwguard profile`)

Built-in presets automatically adapt to the host's discovered `sshd` ports and active SSH peer addresses:

| Preset ID | Summary | Default Input Policy |
|---|---|---|
| `observe` | Inspect traffic and listeners without altering kernel filtering | `preserve_existing` |
| `ssh-shield` | Protects discovered SSH port(s) and active management peers; drops other unsolicited inbound traffic | `drop` |
| `web-server` | Protects SSH plus HTTP (`80/tcp`), HTTPS (`443/tcp`), and HTTP/3 (`443/udp`) | `drop` |
| `web-tls-only` | Protects SSH plus HTTPS (`443/tcp`) only; drops cleartext HTTP and all other inbound ports | `drop` |
| `mail-server` | Protects SSH plus HTTP/HTTPS (`80, 443`) and SMTP/Submission/IMAPS (`25, 465, 587, 993`) | `drop` |

```bash
# List all built-in presets
fwguard profile list

# Preview generated nftables rules without changing anything
sudo fwguard profile preview web-server

# Preview restricting SSH exclusively to currently connected SSH peer IP(s)
sudo fwguard profile preview ssh-shield --restrict-ssh-to-peers

# Apply via fwguardd under a 120s confirmation window (60..=300)
sudo fwguard profile apply web-server --window 120 --expected-revision 0
```

### Policy File Lifecycle (`fwguard policy`)

```bash
# Parse, validate, and compute canonical SHA-256 hash
fwguard policy validate fixtures/policies/dual-stack.toml

# Compile deterministic nftables batch to stdout or file
fwguard policy compile fixtures/policies/dual-stack.toml --output /tmp/candidate.nft

# Compile replacement batch when `table inet fwguard_filter` already exists
fwguard policy compile fixtures/policies/dual-stack.toml --table-present

# Compile and syntax-check using `nft -c -f` (requires root and --output)
sudo fwguard policy compile fixtures/policies/dual-stack.toml --output /tmp/candidate.nft --check

# Explain packet decision with priority precedence trace
fwguard policy explain fixtures/policies/dual-stack.toml \
  --src 203.0.113.42 --dst 192.0.2.10 --port 22 --proto tcp --direction in --iface eth0

# Show semantic diff between two policy TOML files
fwguard policy diff base.toml next.toml

# Guarded apply -> confirm / rollback via fwguardd
sudo fwguard policy apply policy.toml --window 90 --expected-revision 1
sudo fwguard policy confirm <TRANSACTION_ID> --hash <CANDIDATE_SHA256>
sudo fwguard policy rollback
```

### IP Access & Bans (`fwguard ip`)

All IP mutations go through `fwguardd` and validate CIDRs locally before sending IPC frames:

```bash
# List policy IP entries and active temporary bans
sudo fwguard ip list

# Allow an IP or CIDR permanently
sudo fwguard ip allow 198.51.100.10 --reason "office bastion"

# Block an IP or CIDR permanently
sudo fwguard ip block 203.0.113.50 --reason "manual block"

# Block temporarily with TTL in seconds (clamped up to 30 days)
sudo fwguard ip block 203.0.113.50 --ttl 3600 --reason "ssh probe"

# Exempt an IP/CIDR from automatic SSH detection (does NOT open ports)
sudo fwguard ip ignore 198.51.100.0/24 --reason "monitoring scanner"

# Remove IP entry and revoke active detector bans for that address
sudo fwguard ip unblock 203.0.113.50
```

### SSH Intrusion Detector & Audit (`fwguard detectors`, `fwguard audit`)

```bash
# Show SSH Shield sensitivity profile, scanned lines, proposals, and active ban count
sudo fwguard detectors status

# Show recent redacted security events (default limit: 50)
sudo fwguard detectors events --limit 100

# Query append-only audit log (requires root / RecoveryAdmin role)
sudo fwguard audit --limit 50
```

---

## 4. Authoring a Policy TOML File

See [fixtures/policies/dual-stack.toml](../../fixtures/policies/dual-stack.toml) for a complete working example.

```toml
schema_version = 1
mode = "enforcing"      # "observe" or "enforcing"
default_input = "drop"  # "preserve_existing", "accept", or "drop"

[[rules]]
id = "11111111-1111-4111-8111-111111111111"
direction = "in"                  # "in", "out", or "forward" (compiler emits input only today)
family = "both"                   # "v4", "v6", or "both"
src = "192.0.2.0/24"              # single IP, CIDR, or inclusive range (e.g. "192.0.2.1-192.0.2.20")
protocol = "tcp"                  # "tcp", "udp", "icmp", "icmpv6", or "any"
dst_ports = "22"                  # single port, comma list, or range (e.g. "80,443,8000-8080")
action = "allow"                  # "allow" ("accept"), "deny" ("drop"), "reject", or "log_then_drop"
priority = "protected_management" # kernel_essential | protected_management | admin_deny | high_trust_allow | temporary_ban | intelligence | service_allow | default
protected = true
comment = "ssh management path"

[[ip_entries]]
id = "55555555-5555-4555-8555-555555555555"
address = "198.51.100.0/24"
action = "block"                  # "allow", "block" ("deny"), or "ignore"
reason = "repeated authentication failures"
```

### Precedence Order (ADR 0002)
1. `kernel_essential` (loopback, `ct state established,related`, essential ICMPv6)
2. `protected_management` (active SSH path & emergency management exceptions)
3. `admin_deny` (**explicit administrator deny beats ordinary allow**)
4. `high_trust_allow`
5. `temporary_ban` (`fwg_temp4` / `fwg_temp6` timed sets)
6. `intelligence` (reserved for feeds / GeoIP / ASN)
7. `service_allow`
8. `default` / chain policy (`preserve_existing`, `accept`, or `drop`)

---

## 5. JSON Output & Process Exit Codes

With `--json`, every command emits one consistent JSON envelope:

```json
{
  "schema_version": 1,
  "ok": true,
  "data": { ... },
  "error": null,
  "request_id": "..."
}
```

| Exit Code | Meaning | Error Codes |
|---|---|---|
| `0` | Success (including `Supported`, `ObserveOnly`, `Degraded` on `doctor`) | — |
| `2` | Invalid argument, policy conflict, object not found, message too large | `INVALID_ARGUMENT`, `POLICY_CONFLICT`, `NOT_FOUND`, `MESSAGE_TOO_LARGE` |
| `3` | Authentication required or forbidden | `AUTH_REQUIRED`, `FORBIDDEN` |
| `4` | Unsupported OS, missing capability, or conflicting firewall owner | `UNSUPPORTED_OS`, `UNSUPPORTED_CAPABILITY`, `EXTERNAL_FIREWALL_OWNER_ACTIVE` |
| `5` | Apply/readback failure, timeout, rate limit, storage unavailable | `APPLY_FAILED`, `VERIFICATION_FAILED`, `TIMEOUT`, `RATE_LIMITED`, `STORAGE_UNAVAILABLE` |
| `6` | Optimistic revision mismatch, expired transaction, idempotency conflict | `STALE_REVISION`, `TRANSACTION_EXPIRED`, `IDEMPOTENCY_CONFLICT` |
| `7` | Independent recovery timer could not be armed | `RECOVERY_NOT_ARMED` |
| `8` | Feature or API version not available | `FEATURE_NOT_AVAILABLE`, `UNSUPPORTED_API_VERSION` |
| `9` | Internal invariant failure | `INTERNAL_ERROR` |
