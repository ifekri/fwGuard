# Contract: nftables Output (Phase 0/1)

**Scope**: the deterministic text emitted by `fw-nft::compile` and the only host interaction allowed: `nft -c -f` through an injectable runner.

## Managed namespace

Fixed, application-owned names; user input never selects or alters them.

| Object | Name | Family |
|---|---|---|
| Table | `fwguard_filter` | `inet` (single table for both families) |
| Input chain | `fwg_input` | `inet` |
| Allow set v4 | `fwg_allow4` | `ipv4_addr` |
| Allow set v6 | `fwg_allow6` | `ipv6_addr` |
| Deny set v4 | `fwg_deny4` | `ipv4_addr` |
| Deny set v6 | `fwg_deny6` | `ipv6_addr` |
| Temp set v4 | `fwg_temp4` | `ipv4_addr` |
| Temp set v6 | `fwg_temp6` | `ipv6_addr` |

Names are constants in code; a rule comment or interface name cannot become an identifier. Identifiers are bounded to the nftables length and character set.

## Emission rules

1. Header comment includes `compiled by fwguard`, schema version, and policy hash — never a timestamp.
2. `table inet fwguard_filter { ... }` is emitted only when the table is absent; when present, emit `add`/`replace` for managed objects only.
3. IPv4 and IPv6 use family-specific sets and matches; `both` emits two rules.
4. Rule order is the canonical policy order; the default verdict is explicit.
5. `comment` always follows the verdict: `counter accept comment "..."` (never `accept comment ... counter`).
6. Comments are escaped: backslash, double quote, and control characters are rejected or escaped; a comment cannot close the string.
7. Interface names are validated identifiers; they are not quoted user paths.
8. No `flush ruleset`, no `flush table` for a foreign table, no `delete table` for a foreign table, no raw expression from user input.
9. `default_input = preserve_existing` emits a regular chain with no hook; it cannot filter until a later phase hooks it.
10. Expiring IP entries produce a warning `ENTRY_EXPIRY_NOT_ENFORCED`; Phase 1 does not emit per-element timeouts.

## Validation plan (check-only)

```text
ValidationPlan { command: ["<verified nft path>", "-c", "-f", "<bounded path>"], check_only: true }
```

- The path is inside the allowlisted ephemeral directory (`/run/fwguard` in production, a temp root in tests).
- The runner is injected; no code path invokes a shell.
- `-c` is the only permitted mode. Any `-f` without `-c`, any `flush`, `add`, or `delete` on a live host is outside this contract.
- On non-zero exit, return `INVALID_ARGUMENT` with a redacted reason; never forward raw stderr to an unprivileged caller.
- `nft -c` is opt-in (`policy compile --check`) and never part of the normal test suite.

## Determinism

- The same canonical policy compiles to byte-identical output (SC-003).
- No timestamps, random IDs, hash-map iteration order, or environment-dependent paths appear in the output.
- A golden file in `fixtures/nft/` is the source of truth; a diff fails the test.

## Golden fixture

`fixtures/nft/dual-stack.nft` covers:

- dual-stack table and sets,
- a protected management rule,
- an IPv4 service allow,
- an IPv6 admin deny,
- escaped comment text,
- an unhooked `preserve_existing` chain.

The isolated evidence command is:

```text
sudo unshare -n nft -c -f fixtures/nft/dual-stack.nft
```

## Prohibited output

- Any object outside `fwguard_filter` and the `fwg_*` namespace.
- Any `flush` of a foreign table or the global ruleset.
- Any hook on `output`/`forward`/`prerouting`/`postrouting` in Phase 1.
- Any user-supplied string used as a table, chain, set, verdict, or path.
