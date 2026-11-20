# Firewall Policy Engine and nftables Semantics

## Primary design choice

Use **native nftables** on Linux via strictly controlled `nft` subprocess execution. Use `table inet fwguard_filter` for host input policy and owned dynamic sets. Optional explicitly tested routing/NAT functionality must use separate named tables. Never globally flush the ruleset or mutate a foreign table. Do not pretend iptables and nftables use independent security policies on all supported systems.

## Typed rule model

```text
PolicyRule {
  id: UUID, enabled: bool,
  direction: Input | Output | Forward,
  family: V4 | V6 | Both,
  interface: optional validated interface name,
  src: optional IP/CIDR or managed-set reference,
  dst: optional IP/CIDR or managed-set reference,
  protocol: Tcp | Udp | Icmp | Icmpv6 | Any,
  dst_ports: validated bounded list of inclusive ranges,
  src_ports: optional bounded ranges,
  action: Accept | Drop | Reject | LogThenDrop,
  priority: named policy tier and stable order,
  comment: bounded safe UTF-8, owner and created_at,
  changed_at, actor, tags
}
```

An IP address belongs to exactly one family. For `Both`, compile family-correct rules rather than accidentally mixing IPv4/IPv6 syntax. Validate ports 1..65535, inclusive range start <= end, valid protocol/port combination, a concrete interface from the inventory or a clearly marked hotplug policy. All human-facing mutation paths use the same validation routines. Range imports produce normalized disjoint CIDRs, not an arbitrary address string injected into nft syntax.

## Policy order within owned input chain

1. Kernel/session essentials: loopback, established/related, ICMPv6 neighbor discovery/router advertisements as appropriate to link role and interface; invalid packets handled by defined policy.
2. Explicit protected management exception for the active SSH path and configured emergency sources, scoped to necessary TCP port/interface and with a limited TTL during setup.
3. Configured high-trust allow rules scoped by protocol/destination; `allowlist` is **not** an unconditional bypass of kernel integrity protections.
4. Explicit administrator denies; operator override requires admin action and a recorded intent, even if overlapping an allow.
5. High-confidence temporary bans and detector bans, subject to protected management exceptions.
6. Threat-intelligence, country/ASN and application-specific rules; allow exceptions must be explicit and visible.
7. Service/port allow rules and configured rate-limits.
8. Chain default policy, established only when protected access and recovery conditions are satisfied.

**Note:** Resolve overlapping admin allow/deny as a deterministic explicit `policy_override` ordering decision; initial conservative default is explicit deny wins over ordinary allow, while protected emergency access survives until recovery confirmation. Never allow ambiguous silent precedence. Always render a decision trace.

## Explicit host packet paths

- `input`: mandatory P0. Only interfaces selected by operator; host services.
- `output`: read-only visibility P0; configurable filtering P1 with safe DNS/apt/time/monitoring preflight.
- `forward`: excluded in P0. Do not infer forwarding semantics from host input. P2 may add carefully scoped forward chains and NAT.
- `prerouting/postrouting`: unused in P0. Prevent users from adding raw rules to arbitrary hooks.

## Managed nft objects

Use dedicated table/chain/set names under a stable prefix (e.g. `fwguard_filter`, `fwg_input`, `fwg_allow4`, `fwg_allow6`, `fwg_deny4`, `fwg_deny6`, `fwg_temp4`, `fwg_temp6`, named feed sets). Enforce bounded nft identifier length and allowed characters. Preserve object ownership metadata in database and a table-level comment or metadata where supported. Kernel-object names must not depend on user-provided untrusted strings.

- Use interval-compatible sets when the supported kernel allows; validate CIDR ranges and element type.
- For temporary blocks prefer nft set timeouts only when verified by platform probes, plus DB persistence/reconciliation.
- Use `counter` where available, but never equate packet hits with distinct attack attempts.
- Log with prefix and strict rate limits; avoid per-packet audit DB writes.
- Do not call `nft` per address for large feeds; stage bounded batches or atomic set replacement.

## Transaction compilation protocol

1. Load committed typed policy revision `N` and candidate `N+1`; reject stale `expected_revision`.
2. Merge static administrator rules, time-bounded manual entries, detector bans, sources and active recovery exceptions into one canonical desired model.
3. Normalize/deduplicate without losing provenance; report semantic conflicts, inactive rules and intended default behavior.
4. Generate deterministic, escaping-safe nft batch file under a secure root-only directory, with no shell interpolation and no uncontrolled text fragments.
5. Validate using `nft -c -f <path>` against actual host state for the correct *existing/new table* branch. Treat syntax/check failure as a stopped transaction.
6. Snapshot accepted compiled policy and transaction metadata. Arm independent recovery and verify its active status **before** mutation.
7. Apply one `nft -f <path>` transaction that changes only managed objects. Construct existing-table replacement deliberately: `flush table` does not erase existing sets; do not accidentally duplicate set definitions. Where necessary, delete and recreate only owned table in one transaction after verification of names/ownership. Use a separate initial-create plan when table does not exist.
8. Re-read the kernel's owned table via `nft -j` and verify hash-equivalent semantic structure. Preserve foreign table snapshot for no-touch assertion. If state does not match desired after apply, immediately initiate rollback while recovery remains armed.
9. Mark transaction `awaiting_confirmation`; commit to accepted state only after explicit confirmation. Emit audit entry.
10. Reconcile external drift periodically; never auto-overwrite foreign state.

## Safety constraints

- `nft -c` is not a remote connectivity test. Check the active SSH path and require timed rollback.
- A separate nft base chain may DROP traffic after this application's ACCEPT; the UI can only claim effective behavior with justified evidence and must label unresolved chains.
- Do not blindly flush a table and assume named sets, counters or policies are reset; compiler must explicitly manage the complete owned object lifecycle.
- A DROP from this application can be effective even when other chains ACCEPT, making coexistence especially dangerous.
- The default `output` policy must not change on first install. Avoid disabling DNS, DHCP, NTP, IPv6 ND, package mirrors or metrics services without explicit requirements.
- Test relevant conntrack states and protocol exceptions; never disable IPv6 as a security shortcut.

## Policy explanation operation

`fwguard explain --src 203.0.113.10 --dst 198.51.100.4 --port 22 --proto tcp --direction in --iface eth0` returns: matched rule IDs in order, whether address is in a set/GeoIP source, final decision within managed policy, relevant external owner warnings, revision, approximate effective/unknown status, and whether trace required admin credentials. This is a **model-based explanation**, not a substitute for a real packet path test.

## Invariants

- Rule generation is deterministic for the same canonical policy and discovered capabilities.
- Reapplying the same accepted revision is idempotent.
- No source string can become raw command syntax.
- Applying a new policy never temporarily removes independent recovery protection.
- After `commit`, actual managed kernel policy corresponds to the accepted revision or system reports explicit degraded/drift.
- A failed apply leaves either the previously accepted policy or an active scheduled rollback; it can never be reported successful by mistake.
