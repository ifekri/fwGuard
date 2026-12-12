# Contract: Compatibility Verdicts and Evidence

**Scope**: how `fw-platform` classifies a host, which reason codes it emits, and the machine-readable evidence CI publishes.

## Support states (Phase 0/1)

| State | Meaning | Emitted? |
|---|---|---|
| `supported` | Declared target with parsed evidence; read-only discovery is trusted | Yes |
| `observe_only` | Inspect and plan only; an owner, missing evidence, or uncertified release limits trust | Yes |
| `unsupported` | A mandatory capability is missing; remediation is required | Yes |
| `conflict` | A specific owner provably invalidates semantics | Not in Phase 0/1 (reserved) |
| `degraded` | Filtering active but a runtime subsystem is limited | Not in Phase 0/1 (reserved) |

Clarified 2026-12-01; see spec Clarifications and map C-15.

## Evidence tiers

| Tier | Definition | Phase 0/1 |
|---|---|---|
| `TierA` | Validated release cell with package/systemd/kernel/nftables evidence | Claim withheld until matrix evidence exists |
| `TierB` | Declared target that still needs matrix evidence | `supported` + `UNVERIFIED_PLATFORM` |
| `TierC` | Detect-only family; no apply claim | RHEL family (CentOS Stream, AlmaLinux, Rocky Linux) |
| `Unverified` | No declared support | `observe_only` at best |

Tier A candidates by policy: Ubuntu 24.04, Debian 12, Debian 13. Tier B: Ubuntu 22.04, Ubuntu 26.04. Tier C: RHEL-family releases with parsed version evidence.

## Reason codes

| Code | Severity | Trigger |
|---|---|---|
| `SUPPORTED` | info | Clean declared host |
| `OBSERVE_ONLY` | warning | Any limitation that permits inspection only |
| `INCOMPATIBLE_OWNER` | critical | Active UFW/firewalld/foreign nft owner |
| `UNKNOWN_LAYOUT` | critical/warning | Unparsed nft version or unknown boot loader |
| `CONTAINER_UNSUPPORTED` | critical | Container markers without host netfilter |
| `MISSING_NFT` | critical | `nft` absent at a verified path |
| `UNSUPPORTED_DISTRO` | critical | Unknown family |
| `UNSUPPORTED_ARCHITECTURE` | critical | Not `x86_64`/`aarch64` |
| `UNVERIFIED_PLATFORM` | warning | Tier B/C or missing matrix evidence |
| `EOL_RELEASE` | critical | End-of-life release |

## Classification algorithm

1. Probe `/etc/os-release`, kernel, architecture, systemd, container markers, `nft`, ruleset owners, boot loaders.
2. Parse `ID` and transitive `ID_LIKE` into `DistroFamily`.
3. Determine `tier` from the release table; unknown/EOL → `unsupported`.
4. Apply the verdict precedence from `data-model.md`.
5. Emit every matching reason, ordered by severity (critical, warning, info), deduplicated.
6. Record `captured_at` from the probe, never from a later display.

## `compatibility.json`

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-01T00:00:00Z",
  "commit": "<sha>",
  "cells": [
    {
      "family": "ubuntu",
      "release": "24.04",
      "architecture": "x86_64",
      "kernel": "6.8.0",
      "nft_version": "1.0.9",
      "tier": "TierA",
      "status": "verified",
      "gates": {"doctor": "pass", "compile": "pass", "netns_check": "pass"},
      "run_url": "https://github.com/<owner>/<repo>/actions/runs/<id>",
      "reason_code": null
    },
    {
      "family": "almalinux",
      "release": "9",
      "architecture": "x86_64",
      "tier": "TierC",
      "status": "unverified",
      "gates": {"detection": "pass", "enforcement": "not_run"},
      "run_url": null,
      "reason_code": "UNVERIFIED_PLATFORM"
    }
  ]
}
```

## Evidence rules

- A `verified` cell requires `run_url`, `commit`, and `date`.
- A missing matrix cell is `unverified`, never silently omitted.
- The UI and CLI present only `verified` cells as supported; `TierC` cells are labelled detect-only.
- CI fails if a `verified` cell lacks its evidence or if a Tier A cell is claimed without a run.
- No fabricated badge, no "all distributions supported" claim.

## RHEL-family staging

- Detection and reason codes: this feature.
- `firewalld` and SELinux coexistence analysis: detect-only now, certified later.
- RPM packaging, SELinux policy, and enforcement certification: later phases with their own gates.
- CentOS Linux 8 (EOL) is `unsupported`; CentOS Stream is `TierC`, not interchangeable with AlmaLinux/Rocky.
