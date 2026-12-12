# ADR 0002 — Explicit Deny Precedence Inside Managed Chains

**Status:** Accepted
**Date:** 2026-12-01

## Context

`docs/06-POLICY-ENGINE.md` presents an ordered policy list in which high-trust allow rules (tier 3) precede explicit administrator denies (tier 4). The same document requires deterministic resolution of overlapping allow/deny and states that the initial conservative default is that an explicit deny wins over an ordinary allow, while a protected emergency access rule survives until recovery confirmation. `docs/29-SETTING-CATALOG.md` defaults `manual_deny_precedence` to `deny_wins`.

A literal tier-by-tier first-match evaluation would let an ordinary allow win before the deny is considered, contradicting the stated conservative default.

## Decision

The decision engine evaluates in this order:

1. Kernel/session essentials (loopback, established/related, required ICMPv6).
2. Protected management exception.
3. Explicit administrator deny.
4. High-trust allow.
5. Temporary or detector ban.
6. Intelligence-derived rule.
7. Service/port allow.
8. Chain default.

The numeric tiers remain available for display and for stable rendering order, but the decision order above governs. Every explanation records the precedence decision and the matched rule identifiers.

## Consequences

- `deny_wins` is true by construction for ordinary allow/deny overlap.
- A protected management source is not blocked by an automatic ban or an ordinary deny.
- Changing this order requires a new ADR, new decision-table fixtures, and a policy revision.

## Testing

Decision-table tests cover: allow only, deny only, allow plus overlapping deny, protected source plus deny, temporary ban plus protected source, and family/interface mismatches. The trace must name the winning rule and the precedence reason.

## Rollback

Revert to the literal tier order only with a documented operator-visible setting and a migration; do not change it silently.
