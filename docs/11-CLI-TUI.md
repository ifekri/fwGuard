# Command Line and Terminal User Experience

## Command identity

Single stable executable: `fwguard`. All application behavior in Rust. `fwguardd` handles privileged mutations. The CLI prints short human-friendly output by default; `--json` returns stable versioned machine-readable output; `--no-color` and `NO_COLOR` are respected. Human commands support `--dry-run` for any mutating operation that can be previewed.

## Core command grammar

```text
fwguard --help | --version
fwguard doctor [--json] [--verbose]
fwguard status [--json]
fwguard setup [--observe | --profile ssh-only|web|custom]
fwguard tui
fwguard service status | start | stop | restart
fwguard policy list | show | diff | check | export | validate
fwguard policy apply --file <typed-policy-file> --confirm-timeout 90
fwguard policy confirm <transaction-id>
fwguard policy rollback <transaction-id>
fwguard policy history | restore <revision-id>
fwguard policy explain --src <ip> --dst <ip> --port <n> --proto tcp|udp --direction in|out [--iface <if>]
fwguard rule list | add | update <uuid> | remove <uuid> | enable <uuid> | disable <uuid>
fwguard ip allow <ip-or-cidr> [--reason <text>] [--duration 1h]
fwguard ip block <ip-or-cidr> [--reason <text>] [--duration 15m]
fwguard ip unblock <ip-or-cidr>
fwguard ip ignore <ip-or-cidr> [--reason <text>]
fwguard ip unignore <ip-or-cidr>
fwguard ip list [--action allow|block|ignore] [--active] [--json]
fwguard ip lookup <ip> [--online]
fwguard ip import <file> --format txt|json [--dry-run]
fwguard ip export --format txt|json
fwguard detector list | status | test | enable | disable
fwguard events list [--since <timestamp>] [--service <name>] [--source <ip>] [--json]
fwguard feed list | add | remove | refresh | status
fwguard profile list | preview | apply | backup | restore
fwguard logs tail | search
fwguard alert test | status
fwguard emergency status | rollback | restore-last-good | disable-managed-policy
fwguard update check
fwguard config check | show | diff
```

Some `feed`, `profile` and `alert` commands are P1; unavailable commands must say `FEATURE_NOT_AVAILABLE` with reason and release state, or remain absent until delivered. Do not stub success.

## Behavior and exit codes

- `0`: completed successfully; for dry run, preview successfully computed.
- `2`: input/config validation error.
- `3`: missing privilege/authorization.
- `4`: unsupported host or external manager conflict.
- `5`: recoverable operation failure / no network connectivity.
- `6`: stale revision or transaction conflict.
- `7`: recovery not armed or critical safety gate failure.
- `8`: feature unavailable on this platform/release.
- `9`: internal bug or invariant breach (always diagnostic event).

All JSON uses stable structure `{ "schema_version": 1, "ok": bool, "data": object|null, "error": { "code": string, "message": string, "details": object }|null, "request_id": string }`.

## CLI usability details

- Explain each action in plain words: `BLOCKED incoming TCP port 443 on eth0 from 203.0.113.10 for 1 hour`.
- Confirmation shows a concise diff, highest-risk changes, active SSH session path, clock countdown and exact rollback policy.
- No invisible background mutation: show `transaction-id`, state and affected rules.
- Support `--yes` for harmless local configuration only; network access changing policy still requires timed confirmation protocol.
- Generate shell completions and manual pages from Rust command metadata.
- No raw `iptables`/`nft` arguments forwarded from user command; typed methods only.

## TUI screens (P0)

- **Home:** policy mode, daemon/recovery health, active SSH protection, active bans, last policy commit, warnings.
- **Rules:** sortable/filterable list, add/edit/remove with typed validation, staged diff, apply confirmation countdown.
- **Addresses:** allowed/blocked/ignored, TTL, reason, origin, action, bulk preview.
- **Detections:** SSH parser status, recent failures, bans and reasons.
- **Connections:** listeners, interfaces, IPv4/IPv6 addresses and known other firewall owners.
- **System:** compatibility doctor, backups, services, updates and diagnostics.
- **Audit:** changes with actor/time/revision, failed attempts, automatic actions and rollback events.

TUI uses `ratatui` with conservative terminal handling: terminal state always restored on panic/signal; `Esc` backs out without committing; no inaccessible modal; key hints at bottom; adaptive minimum terminal size; no mandatory mouse or color. Direct remote SSH terminal use is supported. If interactive terminal is absent, return helpful error and suggest normal CLI.

## Interactive safe setup flow

1. Read-only inventory and compatibility results.
2. Select observe vs enforcement and profile; show all listener details.
3. Confirm management paths and rescue-console access.
4. Display generated rules and implications for IPv4/IPv6 and containers.
5. Arm recovery; require explicit operator `Apply`.
6. Show countdown and verification checklist; confirm transaction or allow auto-rollback.
7. Print next commands and `doctor` findings.

Example outputs and command contracts are further described in `22-FLOWS.md`.
