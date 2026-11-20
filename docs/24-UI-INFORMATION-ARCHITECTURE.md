# Console Information Architecture and Interaction Contracts

## Shared conceptual navigation

The CLI, terminal UI and optional Web console expose the same objects and terminology: **System, Firewall Rules, IP Access, Detections, Threat Feeds, Connections, Activity, Alerts, Settings, Recovery**. A feature not yet installed is absent or labeled disabled with a specific reason; never show a fake control that silently succeeds.

## Dashboard layout

```text
FWGuard  | MODE: ENFORCING | Revision: 42 | Recovery: READY
Host: Debian 13 | IPv4 + IPv6 | nft: healthy | SSH: 2222/tcp protected
---------------------------------------------------------------------
Active blocks     New detections (24h)    Last policy change    Feeds stale
     83                 126                 18:05 UTC               0
---------------------------------------------------------------------
Recent events                                  Health checks
15:23 SSH threshold, 203.0.113.10, 15m ban  [OK] Policy hash matches
15:22 Rejected inbound 8443/tcp            [OK] Recovery service
14:10 Feed updated, 5,213 entries           [!] Container path unverified
---------------------------------------------------------------------
Actions: [Add rule] [Block IP] [Inspect policy] [Doctor]
```

All numbers above are fictional samples and must never be rendered as real monitoring data. Dashboard shows `no data` rather than an invented value.

## Rules page

Columns: enabled, priority tier, action, direction, family, interface, source, destination, protocol, ports, hits (if measured), name/comment, source, revision. Filters and search by port, CIDR, interface and identifier. Detail drawer shows canonical rule, audit history, conflicts, explain trace and preview of related dynamic set membership.

Rule editor fields are typed and contextual: selecting UDP shows port input; selecting ICMP disables unrelated TCP port controls. Input label explains ranges inclusive, IPv4/IPv6 consistency and direction. Only validated drafts can be applied.

## Address access page

Tabs: `Allowed`, `Blocked`, `Ignored`, `Temporary`, `Expired` and `Sources`. Display address/CIDR, family, origin (`manual`, `detector`, `feed`, `cluster`), reason, first seen, last seen, TTL and priority. Explicitly distinguish **ignored by detector** from **allowed through packet filter**. Provide direct lookup and bulk preview. Mass deletion requires review of exact count and impacts.

## Detections page

Per-detector status (`running`, `disabled`, `unsupported`, `degraded`), source, event rate, threshold, current temporary blocks, parser health and last parsing error. Configuration shows timeframe and false-positive warnings. For events, display raw log evidence only when authorized and sanitized; otherwise show event hash and source metadata. Operator can unban, add ignore rule or file a note.

## Network exposure page

Two separate tables: `Host listeners` and `Container/forwarding exposure`. Columns: local bind address, protocol, port, service/process identity where available, public/private, owner, policy decision certainty and diagnostic note. A port listening does not prove it is accessible externally; label `external probe not performed`.

## Policies and recovery page

Show versioned policy revisions, commit actor, descriptive change, diff, hash and restore eligibility. Pending apply dominates the UI: exact confirmation deadline, active management path, actions `Confirm access` / `Rollback now`. If recovery unit health is red/unknown, disable new restrictive applies and explain remediation. Emergency actions appear only with privilege and strong confirmation.

## Activity and alerts page

Filterable events with severity, UTC timestamp, event ID, service, source IP, action, policy rule and alert delivery status. Support search and CSV/JSON export, bounded memory and pagination. Alert settings show test delivery and last failure without credential disclosure.

## Settings page

Groups: `Host and interface scope`, `Inbound/outbound defaults`, `Detectors`, `Feeds`, `GeoIP/ASN`, `Notifications`, `Web accounts and sessions`, `Profiles`, `Data retention`, `Updates`, `Recovery`. Every dangerous setting shows its default, potential effect and gated apply workflow. Advanced settings remain separate from novice setup.

## Design and accessibility

- Avoid visually noisy dashboards. Use compact, structured rows, restrained accent colors, max 4px corner radii and aligned numeric columns.
- Require clear text for each status (do not convey severity only with color).
- Keyboard navigation: focus order, escape/back, tab sequence, visible focus, command hints. TUI must recover terminal state on interruption.
- Text size comfortable on 1366px desktop and narrow phone width; tables switch to clear stacked details on small screens rather than hiding safety fields.
- No animation on pending rollback that blocks user input. Recovery countdown uses actual daemon state and UTC deadline, not browser-local guessed countdown alone.
- Support localization via message IDs; ship English initially, translation-ready and RTL-safe address/port display for later Persian UI.

## Operator feedback contract

Every action returns one of: `draft created`, `validated`, `applied pending confirmation`, `confirmed`, `rolled back`, `rejected`, `degraded`. Messages include object ID and next safe action. Never show `success` for an HTTP 200 that merely queued an operation.
