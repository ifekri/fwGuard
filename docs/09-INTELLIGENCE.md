# IP Reputation, Feeds, GeoIP, ASN and Dynamic DNS

## Threat feed lifecycle (P1)

1. Operator opts in to a feed; the UI displays its provider, purpose, licensing/terms, update interval, count/size caps and whether it might block good traffic.
2. Fetch over validated HTTPS with TLS verification, bound redirects to permitted hosts, reject `file://` and local/private SSRF targets; use timeout, max bytes, decompression ratio limit and conditional `ETag`/`If-Modified-Since`.
3. Parse supported plain line-based IPv4/IPv6 and CIDR formats plus a documented JSON schema; reject control characters, illegal ranges and excessive prefix widths. Archive/ZIP ingestion only with explicit safe single-file limits, no path traversal or zip bombs.
4. Deduplicate, normalize CIDRs and assign source feed/age/score metadata. Filter known protected ranges, local interface networks and explicit exclusions, recording removed items.
5. Stage a canonical diff: additions, removals, retained and manually overridden entries. Enforce feed limits and total memory budget. If a feed changes abnormally (e.g. >25% new addresses), require approval or quarantine according to policy.
6. Compile/load into dedicated versioned nft sets with bounded atomic promotion; never invalidate last-good feed because remote provider times out or returns garbage.
7. Record last success, last attempt, HTTP status category, number of elements, hash, TTL, license metadata and next retry. Alert on repeated failures and staleness.

### Supported feed types

- Malicious infrastructure IP/CIDR lists.
- Bogon/reserved/never-route lists with explicit context; do not block all private networks if host uses private subnet/VPN.
- Tor exit nodes as a **separate optional category**, not automatically classified as attacks.
- Provider-reputation scores with configurable threshold and documented confidence.
- Curated administrator static lists, imported from local files.

### Safety rules

Disable third-party feeds by default; opt-in requires acknowledging false positives. Do not fetch provider secrets as query parameters where the API offers headers. Never automatically override a configured emergency management allowlist. Feed priority is below explicit administrator decisions, and own database provides source attribution for every blocked address. Merging multiple sources must preserve multiple attribution records.

## GeoIP and ASN controls (P1)

- Choose an approved locally downloaded IP-to-country/ASN database with explicit licensing and redistribution restrictions. Never bundle paid/proprietary data without permission.
- Store database source, edition, build date, last refresh and file hash. Reject corrupt/stale databases or display degraded state. Offline lookup must work after installation.
- Support `lookup IP`, `allow/deny country`, `allow/deny ASN`, and `country/ASN plus service port` filters **only if efficient nft set compilation is available**.
- Generate network sets offline, enforce memory limits, show count, update date and estimated overlap with allowed management peers. Use both IPv4 and IPv6.
- Inform operator that geolocation is approximate; a country block is not a reliable identity or attack indicator.
- Never use reverse DNS hostname suffix as proof of country/ASN.

## Dynamic DNS trusted source (P1)

Use case: operator's home public IP changes but should retain SSH access. Store explicit FQDN and exact desired privileges (e.g. inbound TCP SSH from current A/AAAA), bounded TTL and last-good resolved addresses. Resolve through system DNS; optionally DNSSEC validation if trusted resolver supports it, but do not claim DNSSEC merely by setting a flag. Reject unexpected private/reserved answers unless the operator deliberately configured internal VPN DNS. Avoid blindly granting a hostile new address if a hostname is hijacked; default to notifying before sensitive management access expansion or require an additional authenticated factor.

## Bulk import/export

- Accept line-delimited IP/CIDR, bracketed IPv6, RFC-style start-end range and JSON. Support comments and optional reason fields, with strict schema and bounded file size.
- Normalize inclusive range to minimal CIDRs using pure Rust and unit tests for 0.0.0.0, 255.255.255.255, IPv6 ::/0 and off-by-one endpoints.
- `import --dry-run` returns accepted/invalid/duplicate/conflicting counts and sample warnings. `--commit` uses the standard recovery transaction.
- `export --format txt|json` emits stable sorted list, with sensitive comments redacted as needed. Import/export must be deterministic.

## IP lookup

A single lookup aggregates local policies, active temporary bans, feed origin, ASN, country, DNS, recent security events and effective decision trace. Network lookups have explicit `--online` flag; offline display is default. Show age and source of every derived fact, not certainty unsupported by data.

## Provider adapters

Each external API adapter must have scoped token storage, explicit enablement, rate limit, timeout, opt-out and provider-specific error classification. Abuse reporting and Cloud edge writes are separate optional actions, not silent side effects of an automatic local ban.
