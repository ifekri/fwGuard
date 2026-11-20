# Multi-Server Coordination (P2)

## Objective and isolation

Allow operators to coordinate common policies across multiple hosts **without making one controller failure an immediate SSH lockout across a fleet**. Every node remains the final authority on its own recovery and host-specific protected management paths.

## Architecture

- Each node runs the normal privileged `fwguardd` and independent local recovery service.
- Optional coordinator service runs Rust and uses mutual TLS with distinct node/client identities and explicit issuance/rotation.
- Coordinator sends signed, revisioned **desired policy intents**, not raw nft commands. Node validates capability, local exceptions and safety before applying.
- Policy bundles include schema version, stable ID, hash, issue time, expiry, sender identity and allowed scope.
- Cluster event exchange is bounded, privacy-conscious and distinguishes observations from enforceable bans.

## Operations

`cluster join`, `cluster leave`, `nodes`, `health`, `policy preview`, `policy rollout`, `rollout status`, `rollout rollback`, `shared ban preview`, `shared allow preview`. No cluster-wide arbitrary script execution.

## Staged rollout

1. Operator creates bundle against declared target group.
2. Coordinator sends **dry-run preview** to all reachable nodes and collects capability and conflict results.
3. Canary node applies with independent confirmation timer; require explicit confirmation.
4. Move in small batches with health checks and a rollback plan per node.
5. Any node failure stops promotion; already applied nodes retain last accepted host policy or individually roll back.
6. A lost coordinator must not force local daemon to stop filtering or remove local emergency rules.

## Shared block semantics

A manual globally shared ban is a separate operation from a local auto-ban. Autodetected events can feed correlation but should not become automatic globally permanent bans by default. Attach TTL, originating node, confidence, evidence digest, policy scope, duplicate suppression and exemption evaluation at each target. Preserve privacy in shared logs.

## Cluster security

Node identity is pinned, certificates rotated, requests have nonce/sequence/revision against replay, clock skew bounded and audit entries signed where practical. Allowlist coordinator network access and use secure enrollment. No long-lived symmetric group key shared across every host. Revocation takes effect even if one node has been offline; stale policies expire or remain local based on explicit durable policy.

## Acceptance tests

- Offline nodes, split-brain and coordinator crash.
- One node with an active SSH session on nonstandard interface.
- Different distro/kernel nft capabilities within same rollout.
- Certificate expiry/revocation and replayed signed request.
- Simultaneous local rule edit and coordinator update -> revision conflict, never silent overwrite.
- Recovery timer fires on canary while control network is down.
