# Acceptance Criteria and Release Decision

## Mandatory P0 acceptance scenarios

| ID | Pass condition |
|---|---|
| AC-001 | On fresh Ubuntu 24.04 and Debian 12/13, installation starts observe mode and changes **zero** existing netfilter rules. |
| AC-002 | `doctor` correctly reports distro/kernel, IPv4/IPv6, interfaces, SSH listeners and active firewall ownership; unsupported hosts are clearly rejected. |
| AC-003 | With UFW or another conflicting manager active, enforcement does not begin silently and no foreign manager is disabled. |
| AC-004 | `fwguard policy validate` rejects malformed ports/IP/ranges and unsupported features without kernel mutation. |
| AC-005 | A valid inbound TCP port allow and deny function under actual IPv4/IPv6 packet probes in isolated VM. |
| AC-006 | Default outbound connectivity is unchanged by v1 initial setup. |
| AC-007 | Active SSH on nonstandard port/IP is preserved while candidate policy awaits confirmation. |
| AC-008 | An unconfirmed restrictive apply is rolled back by **independent** timer when daemon is killed immediately after apply. |
| AC-009 | Confirmed policy persists after reboot and is semantically equal to the committed revision. |
| AC-010 | Apply never globally flushes nft rules or changes unrelated tables/chains. |
| AC-011 | Permanent and temporary IPv4/IPv6 blocks have correct precedence, TTL and visible provenance. |
| AC-012 | Auto-ban cannot block protected management IP and does not count one OpenSSH attempt multiple times. |
| AC-013 | CLI/TUI display actual policy revision, active bans, remaining TTL, audit and recovery state; terminal restored after error. |
| AC-014 | Local IPC denies unauthorized user access to all write methods and rejects raw shell/nft injection. |
| AC-015 | Database corruption prevents unsafe mutations but still permits independent recovery from valid last-good artifact. |
| AC-016 | Package install/update/uninstall is idempotent and has a tested path to recover from interruption. |
| AC-017 | All mandatory CI tests pass, and compatibility claims name only verified distro/arch configurations. |
| AC-018 | Every P0 feature in catalog has implementation status `verified`, requirements mapping, tests and operator docs. |

## Feature-specific P1 acceptance examples

- Feeds: malicious ZIP and private-network SSRF targets rejected; last-good list survives provider outage; 100,000 combined addresses tested within target resource budget.
- GeoIP: country/ASN decision depends on a local source/version and works for IPv4 and IPv6; stale DB labeled.
- Web: a non-root web process cannot execute raw nft or read credentials; CSRF, MFA, session invalidation and RBAC tests pass.
- Mail/web detectors: forged forwarded client header cannot cause an unrelated IP to be network-blocked.
- Docker: container-published ports are not inaccurately shown as secured by host INPUT; unsupported forwarding mode is declared.
- Notifications: 1,000 similar alerts coalesce without interrupting packet filtering, with bounded queue and retention.

## Reliability and performance gates

Metrics are measured and published per reference VM, not assumed. Set baseline test hosts (e.g. 1 vCPU/1 GiB RAM, 2 vCPU/2 GiB RAM), 100k feed entries, repeated apply cycles, overnight log ingest and tens of thousands of synthetic auth events. Capture cold-start time, peak RSS, p95 local CLI response, nft apply time, packet throughput penalty and restart behavior. A target missed must be explicitly reported and dispositioned before GA.

## Release decision template

```text
Release candidate: <version>
Commit / artifact SHA: <hash>
OS/arch verified: <matrix>
P0 status: all verified / blocked
Test suites: list exact passing and failing commands
Independent recovery: pass / fail (include VM trace)
Security review: pass / fail (open findings)
Unresolved compatibility issues: explicit list
Declared limitations: explicit list
Decision: GO only if all mandatory gates pass; otherwise NO-GO
```

No release should be labeled production ready solely because `cargo build` succeeds or the UI looks complete. Working packet-filter safety and restoration evidence are essential.
