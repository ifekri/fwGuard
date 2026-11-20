# Lockout Prevention, Confirmation and Independent Rollback

**This is the highest-risk subsystem and a P0 release blocker.** A packet-filter package that can unexpectedly lock an operator out of a remote VPS without recovery is not production-ready.

## Two-phase policy lifecycle

```text
DRAFT -> VALIDATED -> RECOVERY_ARMED -> APPLIED_PENDING
                            |                 |
                            |                 +-> CONFIRMED -> ACCEPTED
                            |                 +-> TIMEOUT / ERROR -> ROLLING_BACK -> RESTORED
                            +-> ARM_FAILED -> REJECTED
```

All transitions are serialized, revision-gated, audited and persisted. `CONFIRMED` means the user explicitly acknowledges that **their remote management connection still works**; it does not assert total network connectivity. UI/API request IDs are idempotent.

## Bootstrapping a first install

1. Install binaries and systemd units, create user/groups, allocate state with secure permissions; **no enforcement change yet**.
2. Run `fwguard doctor`. Determine current SSH listener(s), current SSH peer and local management path if possible, interfaces, IPv4/IPv6 routes, firewall owners and resolver availability. A remote path that cannot be established automatically requires operator input and an out-of-band rescue recommendation.
3. Offer `observe` by default and allow user to build previewed policy (examples: SSH-only, SSH+HTTPS, web, custom). Warn that opening a port on the host does not override another firewall's denial.
4. Prepare time-limited **scoped** access rule for active management session before restrictive policy; emergency entry persists through pending transaction and is explicitly removed only after confirmed safe revision.
5. Persist last accepted ruleset or conservative previously verified owned-table absence state with local fsync + atomic rename. Save a manifest including UID, hash, boot ID, policy revision and restore algorithm version.
6. Arm **independent** systemd rollback timer/service and verify the timer exists. A crash of `fwguardd` must not cancel the timer.
7. Apply candidate transaction atomically. Display confirmation transaction ID and default 60–120 second window configurable within tested min/max.
8. Require command `fwguard apply confirm <transaction-id>` from a currently working shell (or secured Web UI) before deadline; show countdown in TUI.
9. Only after confirmation promote new state to accepted and disable only that recovery job. Boot persistence is now eligible to enable.

## Why independent recovery is mandatory

A daemon watchdog alone is insufficient: the daemon can be killed, deadlocked or crash. Implement a **systemd managed recovery service and timer**, not a thread inside the main service. Recovery binary must function with only its durable manifest + last-good artifact, avoiding dependency on primary DB migrations, live DNS, Web UI or outbound network.

## Recovery manifest

```text
RecoveryManifest {
  transaction_id, expected_policy_revision,
  previous_artifact_path, previous_artifact_sha256,
  candidate_artifact_sha256, created_at_utc, deadline_utc,
  source_boot_id, generation, operator_session_hint,
  state: armed | confirmed | restored | failed
}
```

Use safe file ownership, open with no-follow semantics, verify a bounded canonical path and hash, write via temporary file + `fsync` + rename + parent fsync. Protect against stale generation replay and time rollback. Repeated recovery invocations are idempotent. If recovery record is corrupt, do not run an arbitrary file: report emergency status and preserve current state for console investigation.

## Rollback behavior

- Check transaction ID, generation and existing accepted state. No-op if already confirmed/restored.
- Re-check current owned table identity, and never modify unrelated tables.
- Restore **last accepted managed policy** atomically. For first-install state where owned table did not previously exist, remove **only** the owned table (after verification), leaving all other netfilter owners intact.
- Log outcome in journal and append durable recovery record. If restore fails, run limited retries with backoff; report critical unit failure requiring provider console recovery. Never replace unrelated firewall state.
- Recovery should be triggered on timeout, failed verification, daemon crash during apply, power interruption and aborted upgrade. On reboot with pending transaction, recovery unit must reconcile before restrictive persistence is treated as trusted.

## Confirmation security

Confirmation request requires local authenticated credentials (root Unix peer, or an authenticated admin session with a dedicated policy-confirm permission). Correlate it to exact transaction and candidate hash, prevent cross-transaction confirmation and stale token replay. A web browser must show the risk prominently; a button click is not evidence of remote access, so allow confirmation but don't claim connectivity testing succeeded.

## Rollback testing scenarios

- Kill daemon immediately after `nft -f`, before DB commit.
- Kill daemon while timer is armed but before apply.
- Unplug simulated management NIC or configure wrong port; assert prior access restored by timer.
- Crash recovery process halfway through; ensure retry idempotency.
- Reboot with armed manifest; verify previous accepted policy recovered.
- Fill disk during stage, change permissions on recovery directory, corrupt DB; transaction must not proceed unless recovery is provably armed.
- Race two users editing same revision; second is rejected with conflict, never overwrite a pending recovery.
- System clock jumps backward/forward; manifest state and deadline logic remain conservative and explicit.

## Break-glass operation

Provide `fwguard emergency status`, `fwguard emergency rollback --transaction <id>`, `fwguard emergency restore-last-good`, and `fwguard emergency disable-managed-policy` for **local root console**. Destructive disabling requires interactive confirmation; command acts only on this application's owned tables and alerts about the resulting exposure. Provide `systemctl status fwguard-recovery*` diagnostics and rescue-console instructions in `25-FAILURE-RUNBOOK.md`.

## Non-negotiable restrictions

Never implement a zero-recovery `--force` bypass in standard remote workflow. If an explicit local-only break-glass bypass ever exists, it requires direct console/TTY verification and a security ADR. Do not infer safe exposure from a simple TCP probe. Never erase external rules or reboot the server in an attempt to recover SSH.
