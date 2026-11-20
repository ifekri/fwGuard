# Settings Catalog: Typed Names, Ranges and Operational Effects

**Intent:** Provide a coherent schema designed for Rust rather than a flat list of loosely typed flags. Public config key names below are proposed stable identifiers; each group is a nested TOML table. Future keys require schema migration, input validation and docs. No setting may allow raw kernel commands or scripts.

## `[system]`

| Setting | Type/default | Validation / effect |
|---|---|---|
| `mode` | enum `observe` | `observe`, `enforcing`, `maintenance`; first install observe. |
| `log_level` | enum `info` | `trace`, `debug`, `info`, `warn`, `error`; no secrets in trace. |
| `locale` | locale ID `en` | UI translations optional; invariant storage remains language-neutral. |
| `update_channel` | enum `stable` | Stable-only default; signed metadata mandatory. |
| `allow_unverified_platform` | bool `false` | Must never enable firewall writes; diagnostic mode only. |

## `[firewall]`

| Setting | Type/default | Validation / effect |
|---|---|---|
| `backend` | enum `nftables` | Fixed P0 backend; different implementations need ADR. |
| `ipv4`, `ipv6` | bool `true` | Disabling one family requires explicit explanation and path impact validation. |
| `selected_interfaces` | array `[]` | Explicitly chosen for enforcement, read-only discovery otherwise. |
| `default_input` | enum `preserve_existing` | `accept`, `drop` only with guarded transaction and selected scope. |
| `default_output` | enum `accept` | Deny supported only after P1 hardening and preflight. |
| `manage_forward` | bool `false` | P2; cannot enable without supported forwarding profile. |
| `invalid_packet_policy` | enum `drop_and_rate_log` | Must not impair essential kernel control traffic. |
| `rate_log_per_second` | integer `5` | 0..100; cap logs and avoid flood. |
| `rate_log_burst` | integer `20` | 1..1000. |
| `manage_loopback` | enum `always_allow` | Immutable kernel essential. |
| `ssh_rescue_exception` | bool `true` | Required for restrictive P0 remote apply. |

## `[recovery]`

| Setting | Type/default | Validation / effect |
|---|---|---|
| `required` | bool `true` | Cannot disable in normal remote enforcement mode. |
| `confirmation_timeout_seconds` | integer `90` | Supported 60..300 initial default; lease correlated to transaction. |
| `last_good_limit` | integer `5` | 2..50; never remove artifact backing pending transaction. |
| `require_console_acknowledgement` | bool `true` | If safety classification demands out-of-band rescue. |
| `boot_recovery_enabled` | bool `true` | Mandatory when enforcement is enabled. |

## `[access]`

| Setting | Type/default | Validation / effect |
|---|---|---|
| `admin_protected_networks` | list `[]` | Scoped to configured SSH port/interfaces; no universal allow. |
| `manual_ban_default_seconds` | integer `3600` | 60..2_592_000. |
| `manual_allow_default_seconds` | optional none | Explicit temporary mode. |
| `max_manual_entries` | integer `10000` | Enforce bounded data and pressure warnings. |
| `auto_ban_can_override_manual_allow` | bool `false` | Explicit management sources remain protected. |
| `manual_deny_precedence` | enum `deny_wins` | Explain overlap with ordinary allow; emergency exception higher priority. |

## `[detectors.ssh]` and per-service detectors

| Setting | Type/default | Validation / effect |
|---|---|---|
| `enabled` | bool `true` for SSH | Other service detectors opt-in after P1 discovery. |
| `window_seconds` | integer `300` | 10..86400. |
| `max_failures` | integer `6` | 2..10000; one reliable auth failure counted once. |
| `ban_seconds` | integer `900` | 60..604800; capped by max. |
| `max_ban_seconds` | integer `86400` | Must exceed base ban. |
| `repeat_window_seconds` | integer `86400` | 60..604800; offender escalation optional. |
| `repeat_multiplier` | integer `2` | 1..16, capped; no unbounded permanent ban. |
| `alert_on_ban` | bool `true` | Goes to queue, not synchronous delivery. |
| `auto_permanent_ban` | bool `false` | Advanced explicitly approved policy only. |

## `[detection.network]` (P1)

| Setting | Type/default | Validation / effect |
|---|---|---|
| `syn_rate_enabled` | bool `false` | Explicit per-service proof and kernel feature probe. |
| `syn_rate_per_second` | positive integer | Per service, not global hidden throttle. |
| `udp_flood_enabled` | bool `false` | UDP-only selected interface/port scope. |
| `port_scan_enabled` | bool `false` | Alert-only default on enable. |
| `port_scan_unique_ports` | positive integer | Distinct dports in bounded interval. |
| `connection_limit` | optional positive integer | False-positive warnings for HTTP/2, NAT, IMAP etc. |

## `[feeds]` and `[[feeds.sources]]` (P1)

| Setting | Type/default | Validation / effect |
|---|---|---|
| `enabled` | bool `false` | No background fetch until opt-in. |
| `source_url` | validated HTTPS URL | SSRF protection, redirects and host validation. |
| `refresh_interval_seconds` | integer `86400` | 3600..604800. |
| `max_entries` | integer `100000` | Controlled by memory budget. |
| `max_download_bytes` | integer `10485760` | 1024..104857600; compressed/uncompressed caps separate. |
| `max_change_fraction` | float `0.25` | 0..1; quarantine anomalous updates. |
| `retain_last_good` | bool `true` | Required for resilience. |
| `allow_private_addresses` | bool `false` | Exceptions need local network justification. |

## `[geoip]` (P1)

`enabled=false`, `provider` restricted enum, `database_path` root-owned validated local path, `refresh_days=7`, `allow_countries=[]`, `deny_countries=[]`, `deny_asns=[]`, `max_age_days=45`, `service_scopes=[]`. Country code uses validated ISO 3166-1 alpha-2 format, ASN numeric positive. Database provider licensing and staleness are mandatory before activation.

## `[dyndns]` (P1)

`enabled=false`, `hostnames=[]`, `refresh_seconds=300`, `allowed_port_scopes=[]`, `change_requires_confirmation=true`, `resolve_both_families=true`, `max_records_per_name=16`. Resolved addresses cannot receive broad unrestricted administrative privileges by accident.

## `[notifications]` (P1)

`enabled=false`, `channels=[]`, `smtp_server`, `smtp_port`, `smtp_tls_mode`, `credentials_ref`, `email_from`, `email_to=[]`, `webhook_urls=[]`, `max_attempts=5`, `digest_interval`, `group_window_seconds=300`, `max_events_per_hour=100`, `include_sensitive_details=false`. Credentials always refer to protected secret storage, not embedded password fields.

## `[web]` (P1)

`enabled=false`, `bind=["127.0.0.1:9765","[::1]:9765"]`, `require_mfa_for_remote=true`, `session_idle_minutes=20`, `session_absolute_hours=8`, `login_attempts_per_window=5`, `login_window_minutes=15`, `tls_cert_ref`, `tls_key_ref`, `trusted_reverse_proxy_cidrs=[]`. Public bind rejected without explicit TLS/auth/security preflight.

## `[monitoring]` (P1/P2)

`enabled=true`, `sample_seconds=60`, `stats_retention_days=30`, `event_retention_days=30`, `audit_retention_days=90`, `high_load_alert`, `free_disk_alert`, `process_tracking_enabled=false`, `file_integrity_enabled=false`, `account_monitor_enabled=false`, `logscan_enabled=false`. No automatic kill or file deletion triggered by these fields.

## `[cluster]` (P2)

`enabled=false`, `node_id`, `controller_endpoints=[]`, `mtls_identity_ref`, `accepted_policy_scopes=[]`, `allow_shared_bans=false`, `canary_required=true`, `max_clock_skew_seconds=120`, `max_offline_policy_age_seconds`. No default external listener.

## `[integrations]` (P1/P2)

`docker_discovery=true`, `podman_discovery=true`, `vpn_discovery=true`, `cloud_edge_enabled=false`, `cloud_credential_ref`, `proxy_trusted_cidrs=[]`, `provider_sync_mode=manual`, `custom_parser_enabled=false`. Runtime discovery never implicitly authorizes modifying third-party tables or cloud firewall rules.

## General schema rules

Every setting needs a serde type, default, validation, description, risk level, whether a restart or staged guarded apply is needed, minimum supported phase and platform capability. Generate CLI documentation and form validation from the same Rust schema where practical. Changing settings with network effect must use `policy.diff` and recovery rather than a direct file write followed by uncontrolled daemon restart.
