# Cloudflare-Style Firewall Rules, Rate Limiting & Caching Roadmap

This document explains how Cloudflare-style security features—Security Rules, Rate Limiting, GeoIP/ASN/Threat Intelligence, Origin Protection, and Caching—map onto FWGuard's architecture honestly, clearly separating what works today from what is planned.

---

## 1. Architectural Boundary: L3/L4 Host Firewall vs. L7 HTTP Proxy

Cloudflare operates as an **L7 HTTPS reverse proxy and CDN edge**, inspecting decrypted HTTP requests (method, URI path, query string, headers, cookies, User-Agent) and caching HTTP responses.

FWGuard currently operates as a **host-level Linux `nftables` firewall + SSH log intrusion detector**:
- **What `nftables` can enforce directly (L3/L4):** IP/CIDR allow and deny, IPv4/IPv6 port/protocol filtering, interface scoping, per-source packet/connection rate limits (`meter` / `limit rate` / `ct count`), SYN/UDP flood controls, and large interval sets populated from GeoIP, ASN, or threat feeds.
- **What `nftables` CANNOT enforce alone (L7):** URI path matching, HTTP header/User-Agent rules, HTTP 429 request-rate limiting, JavaScript/Turnstile challenges, and HTTP response caching require terminating or inspecting HTTP/TLS at Layer 7.

FWGuard strictly obeys the no-false-claims invariant ([docs/00-AGENT-INSTRUCTIONS.md](../00-AGENT-INSTRUCTIONS.md)): L7 WAF or caching will never be simulated inside `nftables` rules.

---

## 2. Capability Matrix (Current vs. Planned)

| Capability | Layer | Current Status (`0.1.0-alpha`) | Planned Architecture |
|---|---|---|---|
| Typed L3/L4 rules, dual-stack IPv4/IPv6, priority precedence, allow/deny/log | L3/L4 | **Implemented** (`fw-policy`, `fw-nft`) | Extend to `output` and isolated P2 `forward` chains |
| Curated server presets (`ssh-shield`, `web-server`, `web-tls-only`, `mail-server`) | L3/L4 | **Implemented** (`fw-policy::presets`) | Add `cloudflare-origin` preset restricting 80/443 to edge CIDRs |
| OpenSSH brute-force sliding-window detector | Log / L4 | **Implemented** (`fw-detectors`, `fw-daemon`) | Wire automatic incremental `nft` set sync on each ban |
| GeoIP country lookup (offline TSV + fallback table) | Telemetry | **Implemented in Web UI `/logs`** (`fw-web/src/geoip.rs`) | Move GeoIP/ASN lookup to shared intelligence crate + `nft` sets |
| Per-IP connection/packet rate limits & SYN/UDP flood meters | L3/L4 | **Planned (P1)** (`T059`) | Typed rate-limit rules compiling to `nft` `meter` & `limit` expressions |
| Port-scan threshold detection | L3/L4 | **Planned (P1)** (`T059`) | Bounded connection tracker + alert-only default |
| Threat feeds (HTTPS fetch, SSRF/zip-bomb safe, CIDR coalescing) | L3/L4 | **Planned (P1)** (`T051`) | Scheduled atomic `fwg_intel4` / `fwg_intel6` set swaps |
| GeoIP Country & ASN blocking/allow rules | L3/L4 | **Planned (P1)** (`T052`) | Offline MMDB/TSV reader feeding typed policy sets with staleness badge |
| Cloudflare Origin Lockdown & Edge API sync | L3/L4 + API | **Planned (P1/P2)** (`T057`) | Signed/verified Cloudflare IP range feed + previewed API sync |
| HTTP Security Rules (WAF), HTTP Rate Limit (429), Response Cache | L7 HTTP | **Future L7 Proxy / Integration** | Either optional Rust L7 reverse proxy crate (`hyper`/`rustls`) or typed Nginx/Caddy adapter |

---

## 3. Planned L3/L4 Cloudflare-Like Features in `fw-policy` & `fw-nft`

### 3.1 Typed Rate-Limiting & Flood Protection (`P1` / `T059`)
- Add typed rate-limit rules (`rate_per_second`, `burst`, `concurrent_conn_limit`, `window_secs`, `scope: per_src_ip | global`) per service/port rather than unsafe global limits.
- Compile safely to `nftables` `limit rate` / dynamic `meter` expressions (`ct state new`) with explicit exclusions for loopback, established sessions, DNS, HTTP/3, and protected management peers.
- Preserve two-phase recovery protection so misconfigured tight rate limits on administrative traffic still roll back automatically.

### 3.2 Country (GeoIP), ASN & Reputation Sets (`P1` / `T051`, `T052`)
- Promote offline GeoIP/ASN range parsing (currently used for Web Console display in [geoip.rs](../../crates/fw-web/src/geoip.rs)) into an intelligence engine that builds coalesced IPv4/IPv6 CIDR interval sets (`fwg_intel4`, `fwg_intel6`).
- Enforce explicit precedence: `ProtectedManagement` -> `AdminAllow` / `AdminDeny` -> `TemporaryBan` -> `Intelligence (GeoIP/ASN/Feed)` -> `ServiceAllow`.
- Mark stale feeds visibly and retain the last-good list on fetch errors, blocking SSRF private/link-local targets on feed URLs ([docs/09-INTELLIGENCE.md](../09-INTELLIGENCE.md), [docs/17-SECURITY.md](../17-SECURITY.md)).

### 3.3 Cloudflare Origin Shield & Reverse-Proxy Awareness (`P1` / `T057`)
When a server sits behind Cloudflare:
- **Origin Lockdown:** Attackers often bypass Cloudflare by hitting the origin VPS IP directly on ports `80`/`443`. A dedicated `cloudflare-origin` policy template restricts `80/443` exclusively to verified Cloudflare IPv4/IPv6 edge ranges while keeping SSH protected separately (`allow_to_manage` vs `trust_as_proxy` remain strictly separated so proxy edges cannot SSH into the server).
- **Trusted Proxy Provenance:** HTTP abuse detectors only parse `CF-Connecting-IP` / `X-Forwarded-For` when the TCP peer belongs to explicitly configured trusted proxy CIDRs, preventing header spoofing from banning innocent third parties ([docs/15-INTEGRATIONS.md](../15-INTEGRATIONS.md)).
- **Optional Cloudflare Edge Sync:** A scoped, preview-first API adapter (`--dry-run` mandatory before remote writes) to mirror high-confidence blocks or challenge actions to a Cloudflare zone without ever pushing blanket local blocks globally without consent.

---

## 4. Path to Full L7 WAF, HTTP Rate Limiting & Caching

To provide true Cloudflare-parity HTTP security rules (URI/header/cookie/User-Agent rules), HTTP-level rate limiting, and reverse-proxy caching:

1. **Option A — Optional Rust L7 Edge/WAF Sidecar (`fwguard-proxy`):**
   An unprivileged Rust HTTP/HTTPS reverse proxy sitting in front of Nginx/Caddy/app upstreams (`80`/`443` -> `127.0.0.1:<app-port>`), evaluating typed expression rules (`uri.path`, `http.request.method`, `http.user_agent`, `ip.src.country`, `ip.src.asnum`), sliding-window HTTP rate limits (`429 Too Many Requests`), and bounded in-memory/disk HTTP response caching (`Cache-Control` / cache rules).
2. **Option B — Typed Reverse-Proxy Adapters:**
   Generating validated declarative configuration snippets for existing Nginx or Caddy servers (e.g., `limit_req_zone`, `proxy_cache`, trusted `set_real_ip_from`, and structured WAF/status rules) alongside `fwguardd`'s `nftables` host protection.

For the full detailed specifications, see [docs/09-INTELLIGENCE.md](../09-INTELLIGENCE.md), [docs/15-INTEGRATIONS.md](../15-INTEGRATIONS.md), and [docs/23-ADVANCED-MODULES.md](../23-ADVANCED-MODULES.md).
