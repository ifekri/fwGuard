# End-to-End Operator Flows and CLI Examples

The following examples describe **required behavior**, not commands executed on a real machine. Addresses are illustrative documentation ranges. Error and safety paths are as important as happy paths.

## Flow A — New single-server operator

**Preconditions:** Supported Ubuntu/Debian, SSH access, root/sudo permissions, no conflicting active firewall manager, local systemd. Admin may have custom SSH port.

```text
$ sudo fwguard doctor
Compatibility: supported
Mode: observe
SSH listeners: 0.0.0.0:2222, [::]:2222
Active SSH peer: 203.0.113.42 -> 198.51.100.20:2222
Firewall owners: none conflicting
Recovery unit: installed and healthy
Suggested next step: fwguard setup

$ sudo fwguard setup --profile web
Detected management port: 2222/tcp
Proposed inbound allow: 2222/tcp (management), 80/tcp, 443/tcp
IPv4/IPv6: enabled
External chain conflicts: none detected
Mode remains observe until confirmed.

$ sudo fwguard policy apply --file /etc/fwguard/policy.d/web.toml
Candidate validated. Independent recovery armed for 90s.
Transaction: 7f5b198e-9cb5-4d72-9828-6d0f4ef9d46d
Reconnect or verify active SSH, then confirm.

$ sudo fwguard policy confirm 7f5b198e-9cb5-4d72-9828-6d0f4ef9d46d
Confirmed. Accepted revision: 1.
```

**Failure branch:** If operator does not confirm, the timer restores previous owned policy; CLI reports `rolled_back` and unchanged accepted revision.

## Flow B — Restrict SSH to a known subnet

```text
$ sudo fwguard rule add --direction in --protocol tcp --port 2222 \
  --src 203.0.113.0/28 --action allow --comment "office management"
Draft generated. This may deny SSH from your current source.

$ sudo fwguard policy diff
[+] Allow SSH 2222/tcp from 203.0.113.0/28
[-] Broad SSH 2222/tcp permit from 0.0.0.0/0 and ::/0
WARNING: current SSH source 198.51.100.77 is outside new allowed range.
SAFE APPLY REFUSED: no verified recovery access path.
```

The operator may change policy or use a proven out-of-band console, but cannot force ordinary remote apply without recovery.

## Flow C — Manual ban and undo

```text
$ sudo fwguard ip block 203.0.113.10 --duration 1h --reason "repeated failed SSH login"
Validated: 203.0.113.10/32; incoming traffic only.
Blocked until: 2026-11-18T14:00:00Z
Entry ID: 4d9d8b5a-54c0-4b30-8968-e0d52023d97a
Source: operator

$ fwguard ip lookup 203.0.113.10
Status: temporarily blocked
Source: operator
Reason: repeated failed SSH login
Remaining: <computed from stored expiry>

$ sudo fwguard ip unblock 203.0.113.10
Entry removed; audit event recorded.
```

Automatic bans must not be permitted on protected management sources; operator-initiated denies that affect current SSH require normal guarded transaction.

## Flow D — Bulk CIDR range import

```text
$ sudo fwguard ip import addresses.txt --format txt --dry-run
Rows read: 1000
Valid unique entries: 962
Duplicates: 20
Invalid rows: 18
Conflicts with protected management: 2
Action: NO CHANGES APPLIED
```

Commit path must show each invalid line or bounded report, normalized CIDRs, changed effective policy and safety guard before applying. Ranges such as `203.0.113.4-203.0.113.28` become the smallest exact CIDR cover, not a blanket /24.

## Flow E — Detection-triggered ban

1. Authentic OpenSSH journal record observed; parser identifies one validated remote IP.
2. Sliding window reaches configured threshold; dedup excludes duplicate PAM line.
3. Protected management and ignore list checked; decision `BAN_PROPOSED`.
4. Daemon inserts a time-bounded inbound entry into managed nft set.
5. Audit links event IDs, parser, reason, policy and expiration; alert delivery is asynchronous.
6. On expiration, kernel set timeout and DB reconciliation agree; `EXPIRED` entry retained in historical audit only.

**Counterexample:** Forged Nginx `X-Forwarded-For` header or log line containing `src=127.0.0.1` is never enough to ban a claimed remote source without verified provenance.

## Flow F — Existing firewall manager conflict

```text
$ sudo fwguard doctor
Compatibility: observe_only
Conflict: UFW is active and owns host filtering hooks.
Action taken: none
Suggested: keep current firewall as owner, or perform a manually supervised migration in a test VM.
```

Must not print `Firewall is protected` merely because the package installed.

## Flow G — Threat feed outage

Prior verified feed imported. Next download times out. New feed is **not** applied, prior set remains, `FEED_STALE` event records age and retry policy. Operator sees both last-good and last-attempt times. Feed refresh cannot disrupt SSH or an unrelated table.

## Flow H — Emergency local console recovery

```text
$ sudo fwguard emergency status
Recovery: pending
Transaction: 7f5b198e-9cb5-4d72-9828-6d0f4ef9d46d
Last accepted revision: 12

$ sudo fwguard emergency restore-last-good
Target owned table: inet fwguard_filter
Foreign tables: untouched
Recovery complete. Review system logs before reapplying.
```

This command requires verified local root authority and may expose previously denied ports if the accepted policy was less restrictive. It never flushes the entire ruleset.

## Flow I — Policy failure after nft apply

`nft -f` returns 0, readback differs from expected compiled hash. Daemon writes `VERIFICATION_FAILED`, leaves recovery armed, attempts immediate rollback and reports *failed* even if rollback succeeded. This is never interpreted as a successful commit.
