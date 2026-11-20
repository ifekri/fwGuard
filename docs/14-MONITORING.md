# Monitoring, Events, Alerts and Diagnostics

## Event categories

- `POLICY_*`: validated, applied, confirmed, rolled_back, drift, conflict.
- `DETECTION_*`: login failure, threshold, exemption, automatic ban, expiry.
- `FEED_*`: download succeeded/failed, stale, unexpectedly large, parser failure.
- `SYSTEM_*`: service started/stopped, high load, disk pressure, kernel capability lost.
- `SECURITY_*`: unauthorized admin attempt, suspicious local privilege change, audit integrity failure.
- `NOTIFY_*`: queued, delivered, retrying, expired/deadletter.

All events have timestamp in UTC, stable code, severity, source component, request/correlation ID and bounded redacted context. Ensure audit reflects what happened, not what UI guessed.

## System metrics

Collect CPU load/utilization, memory/swap, disk usage/IO, network bytes, packet/counter rates, conntrack entries and daemon CPU/memory with `sysinfo` or `/proc` adapters as validated. Sampling interval defaults to 60s and is configurable. Data cannot block nft apply; on resource pressure reduce retention/sampling instead of creating unbounded queues. Metrics are descriptive, not evidence of attacks by themselves.

## Firewall / detector telemetry

- Managed table present, policy revision and last apply hash.
- Active allow/deny/temp entries per IPv4/IPv6, feed element count, time until expiry.
- Packet counters/drop rates as available; distinguish approximate from exact counts.
- Events parsed per detector, false-positive unblocks, ban triggers, ignored protected events.
- Log lag per source, journal cursor age, data loss/gap markers and parser errors.
- Pending recovery transaction, deadline, watchdog health and last success.

## Alert channels (P1)

- SMTP with authenticated TLS and controlled From/To, credentials in secure store.
- HTTPS webhook to operator-approved destinations with signing/HMAC where supported; SSRF/redirect protections and rate limits.
- Local journald and CLI status always available without external provider.
- Optional digest schedule with 1h/24h summaries, grouping by event type and source.

Classify severity: `info`, `notice`, `warning`, `critical`. Critical: recovery mechanism failed, policy vanished unexpectedly, persistent foreign firewall conflict, repeated admin auth abuse, unsafe state after failed rollback. Do not send one email per rejected packet; aggregate and deduplicate.

## Notification delivery

Queue records in SQLite with retry counter and exponential backoff + jitter. Emit one idempotent notification for one incident scope and time window. Set finite max retries and deadletter state. Never block a firewall operation waiting for email. A missing SMTP server is `DEGRADED_NOTIFY`, not general firewall failure.

## Log viewer and reports

- Allow list of readable log sources, redaction of tokens, PII and credentials, read-only pagination.
- Search by event code, IP/CIDR, service, time, action, transaction or rule ID.
- Bounded log lines and result counts; avoid regex denial of service and binary file traversal.
- Charts: 1h, 24h, 7d, 30d with explicit resolution, no fictitious historical values.
- Export incident JSON/CSV with integrity hash and redaction level, labeled by creation time.

## Diagnostics

`fwguard doctor --verbose` checks installed units, nft ownership, stale recovery manifest, protected SSH path, D-Bus/systemd status, network services, source log permissions and version/provenance. Doctor is strictly read-only by default and produces a recommended action list; `doctor --fix` must not be included until every fix is typed, reviewable and rollbackable.

## Monitoring retention and privacy

Configurable retention; store only necessary source IP and event hints; never collect complete terminal commands, shell history, password contents or arbitrary HTTP request bodies. Generate privacy documentation and permit operator to disable collection categories safely.
