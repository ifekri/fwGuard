# Test Strategy, Invariants and Continuous Integration

## Testing pyramid

### Tier 1: Unit tests (every commit)

- Address parser IPv4/IPv6, CIDR, inclusive range conversion, dedupe and overlap.
- Rule schema, protocol/port validation, source/destination and interface handling.
- Rule ordering, explicit deny/allow resolution, protected management priority and policy explanation trace.
- Deterministic nft compiler text serialization (golden files) and stable hashes.
- Detection parser positive/negative fixtures, journal cursor dedup and time windows.
- Config parsing, schema version errors, migration fixtures, DB transactions, expired entries.
- Feed parsing (valid/invalid), decompression/byte caps, abnormal delta safeguards.
- IPC encoding, authorization methods, version negotiation and idempotency.
- Notification queue retry, dedup, redaction and no-block-on-send.
- Recovery state-machine transition matrix and manifest validity.

### Tier 2: Property/fuzz tests

- Parse arbitrary UTF-8/binary-ish log bytes without panic, unbounded allocations or wrongly trusting arbitrary IP tokens.
- Any valid IP range serializes to CIDRs whose union equals range; no address omitted/added.
- Compiler normalizes equivalent input policies to identical output.
- Reordering independent IP entries does not change semantic decision.
- Transaction state cannot become `ACCEPTED` without explicit confirmation and observed applied candidate hash.
- Unauthenticated IPC bytes cannot invoke privileged methods.

### Tier 3: Isolated nft integration tests

Use privileged CI runner / VM or network namespaces (never production host) with veth pair and controlled packet generators. Tests create their own ephemeral namespace and clean up only what they own. Verify:

- IPv4/IPv6 inbound traffic to allowed/denied TCP/UDP ports.
- Return traffic for established/related connections.
- ICMPv6 path-MTU, neighbor discovery and link-local behavior.
- Interface-specific matching and source-CIDR matching.
- Temporary set timeout and reboot/reconcile simulation.
- Dynamic feed update, large sets and no rule duplication.
- Foreign table preservation and conflict detection.
- Atomic check/apply failure (unsupported kernel feature, bad syntax, missing table).

### Tier 4: Full OS virtual-machine tests

| Case | Ubuntu 24.04 | Debian 12 | Debian 13 | Ubuntu 22.04 | Ubuntu 26.04 |
|---|---|---|---|---|---|
| Fresh install does not change active firewall | Must | Must | Must | Must before GA | Must before GA if available |
| `doctor` + observe mode | Must | Must | Must | Must before GA | Must before GA if available |
| SSH nonstandard port and IPv6 path | Must | Must | Must | Must before GA | Must before GA if available |
| Two-phase apply, confirm, timeout recovery | Must | Must | Must | Must before GA | Must before GA if available |
| Kill daemon after apply, restore access | Must | Must | Must | Must before GA | Must before GA if available |
| Reboot with pending transaction | Must | Must | Must | Must before GA | Must before GA if available |
| Active UFW/firewalld conflict detection | Must | Must | Must | Must before GA | Must before GA if available |
| Package update/uninstall idempotency | Must | Must | Must | Must before GA | Must before GA if available |

Add architecture matrix x86_64 + aarch64; if CI cannot provision some cells, mark **unverified** and withhold platform GA claim. Run Docker/VPN cases where listed P1/P2 feature is advertised.

## Fault injection matrix

| Failure | Expected behavior |
|---|---|
| DNS unavailable during feed refresh | Retain last-good feed and active policy, mark feed stale. |
| SSD full before policy apply | Reject before mutation if durable manifest cannot be written. |
| Daemon killed after nft apply | Independent timer rolls back automatically. |
| Invalid nft script | `nft -c` rejects and kernel state remains unchanged. |
| nft apply succeeds, verification fails | Immediate rollback / scheduled recovery; not reported success. |
| Log rotation + restart | Cursor handling avoids duplicate ban; gap is explicit. |
| UI service compromised | No raw root shell; daemon authorizes every sensitive method. |
| Other firewall manager active | Observe-only, no silent disable or ownership takeover. |
| Network flap during confirm window | Timer remains armed; expires unless confirmed. |
| Reboot mid-transaction | Recovery reconciles and restores last-good. |
| Time jump or invalid clock | Recovery conservative, no stale manifest silent acceptance. |
| Corrupt DB and intact recovery files | Recovery remains usable; normal mutations halt. |
| Extreme feed size / malicious ZIP | Rejected within fixed CPU/memory/file limits. |
| Concurrent CLI/Web edits | Revision conflict, one writer, auditable. |

## CI pipeline stages

1. `format`: rustfmt and documentation consistency.
2. `lint`: clippy with warnings treated as errors for application crates; deny unsafe exceptions without review.
3. `unit`: workspace unit tests, doctests and golden fixtures, no network.
4. `security`: dependency vulnerability/license scan, secrets scan, SBOM/provenance.
5. `integration-nft`: isolated privileged environment; never run on a non-disposable host.
6. `vm-compat`: matrix boot, networking, recovery, package install and smoke.
7. `package`: release artifact verification with checksums/signatures, architecture matrix.
8. `release-gate`: aggregate pass/fail with missing matrix cells explicitly unverified.

## Coverage philosophy

Coverage percentage is not sufficient. Each critical invariant needs at least one normal and one adversarial test. Safety-critical acceptance is based on **observable behavior**, not static claims, screenshots or simulated commands. Security claims must match exactly the tested configurations.
