# Instructions for AI Coding Agents

Read `docs/00-AGENT-INSTRUCTIONS.md` first, then `README.md` and every specification file in its listed order. These documents are the authoritative project requirements. Start with Phase 0 in `docs/20-IMPLEMENTATION-PLAN.md` and use `docs/28-TRACEABILITY.md` to connect feature IDs to implementation tasks and tests.

Do not jump directly into implementing advanced features or a public Web UI. Prioritize a safe Rust-only foundation, host detection, typed policy model, namespaced nftables compiler, and **independent rollback**. A buildable UI without functioning and tested recovery is not a deployable firewall.

Before any write to nftables on a real host, require explicit owner permission, execute preflight checks and arm recovery; never run destructive firewall operations on the development machine by default. Use disposable Linux network namespaces and virtual machines for real packet-filter tests. Never infer that acceptance in a managed table overrides an independent firewall manager's drop rule.

For every task report the relevant feature and requirement IDs, exact files changed, tests run, results, limitations and next planned task. New features are not `verified` until relevant acceptance scenarios pass. Keep all executable application logic in Rust.
