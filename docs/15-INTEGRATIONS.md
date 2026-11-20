# Containers, Proxies and External Integrations

## Core rule

An external application's networking must not be broken by hidden assumptions. Integrations start as **detectors and planners**, not privileged rewrites of other owners' firewall state. Each adapter has capability detection, minimal scopes, preview/dry-run, rollback and release gate.

## Container-aware operation

### Docker and Podman (P1 diagnostic, P2 advanced forwarding)

- Detect container runtime, bridges, address pools, published ports, IPv4/IPv6 forwarding and relevant nft/iptables-nft rules.
- Warn when published ports may bypass a host INPUT policy due to forwarding/NAT path.
- Display effective exposures separately: `host listening ports`, `container published ports`, `forwarded traffic`, `not verified`.
- Initial support must not edit runtime-managed DOCKER/Podman chains, delete bridge/NAT rules, or disable IP forwarding.
- A future forwarding adapter must be separately validated against container start/stop, dynamic networks, IPv6, rootless runtime, restart and source address translation.

### Reverse proxies

Nginx, Apache and Traefik can front services. Native firewall sees the TCP peer (often a proxy) rather than client IP. For HTTP-derived events, trust client addresses only if the connecting peer matches **explicitly configured trusted proxy CIDRs**. Parse proxy headers with a strict chain and documented hop count; never trust arbitrary `X-Forwarded-For` directly from public clients. Cloud edge ranges need freshness and provenance checks. Separate app-level bans from network-level bans to avoid blocking a shared reverse-proxy IP.

### VPNs

WireGuard, OpenVPN and overlay VPNs may carry management traffic. Probe tunnel interfaces and routing; do not disable or override them. Operator can designate management network and SSH path. For a VPN-only admin profile, require working access and out-of-band rollback before closing public SSH.

## Cloud edge provider (P1/P2)

Optional adapter can list, stage and explicitly sync selected deny/challenge/allow actions. Constraints:

- Operator-configured credential with minimal scope and secure storage.
- No automatic account-wide rule changes on local detector ban unless explicitly enabled and tested.
- `preview` reveals provider account/zone, action, propagation delay, rate limit and cost/plan restrictions.
- Distinguish provider-side result from local nft enforcement; remote action may be eventually consistent.
- Cache provider IDs for reversible deletion; do not remove rules not owned by this application.
- Maintain separate scopes per zone/site; never extrapolate a local host CIDR ban across every domain without authorization.

## Identity / panel integration (P2)

Possible supported environments: a generic host without any panel, plus dedicated adapters for Webmin and selected hosting panels when their authentication and extension contracts are documented. The core app must not require a panel. No generic root CGI or unaudited privilege bridge. Integrations cannot bypass daemon policy checks.

## Reputation-provider integration (P1)

Enable selected reputation lookup and optional report submission with explicit consent, quotas and rate limits. Unavailable external service does not block local firewalls. Never treat provider report confidence as conclusive identity proof. Store request/response summaries without exposing credentials or external user's personal data.

## Service discovery profiles (P1)

Presets must be hints, not blind open-port lists. `web-server`: identify ports currently exposed by Nginx/Apache and ask which listeners to make public. `mail-server`: offer SMTP/Submission/IMAP/POP variants only when service discovery supports it. `database`: discourage public database exposure and recommend private CIDR restriction. `ssh`: preserve observed actual port and source. `dns`: differentiate authoritative, recursive and local-only service.

## Disabled-by-default advanced hooks

For future pre/post extension points, accept only signed/administrator-approved declarative policy bundles. Never execute arbitrary downloaded shell hooks at firewall startup. If custom external hooks become necessary, require separate isolated process policy, timeouts, permissions, audit and a security design review.
