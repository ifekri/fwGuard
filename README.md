# FWGuard — Implementation Specification Pack

**Status:** Normative design baseline; implementation has not started.  
**Primary language:** Rust (100% of application, daemon, UI server, recovery, installation and test-harness logic).  
**Target:** Ubuntu Server and Debian on supported Linux kernels.  
**Working name:** `fwguard`; this is an internal placeholder and is deliberately easy to rename.  
**Principle:** A secure, accessible, self-hosted firewall manager for servers, not a marketing claim of complete server security.

## What to give the coding agent

Provide **this entire directory**, including all Markdown files, as the project's requirements. Start the coding agent with `docs/00-AGENT-INSTRUCTIONS.md`; it should then read the files in the order specified below. The specifications deliberately separate **required v1 behavior** from **later capabilities**, even though the feature catalog covers the complete product vision.

## Reading and implementation order

| Order | File | Purpose |
|---|---|---|
| 1 | `docs/00-AGENT-INSTRUCTIONS.md` | Non-negotiable rules for the coding model |
| 2 | `docs/01-PRODUCT-SCOPE.md` | Vision, user journeys, v1 definition |
| 3 | `docs/02-FEATURE-CATALOG.md` | Complete feature inventory and phase mapping |
| 4 | `docs/03-ARCHITECTURE.md` | Rust workspace, processes, trust boundaries |
| 5 | `docs/04-REQUIREMENTS.md` | Functional and non-functional requirements |
| 6 | `docs/05-COMPATIBILITY.md` | OS, kernel, hardware, installed-software matrix |
| 7 | `docs/06-POLICY-ENGINE.md` | Policy data model, nftables compilation and reconciliation |
| 8 | `docs/07-RECOVERY.md` | Preventing lockout; rollback, watchdog, installation safety |
| 9 | `docs/08-DETECTION.md` | Login and behavioral threat detection |
| 10 | `docs/09-INTELLIGENCE.md` | Reputation lists, country, ASN, dynamic DNS |
| 11 | `docs/10-CONFIGURATION.md` | Config schema, validation, files and migrations |
| 12 | `docs/11-CLI-TUI.md` | Operator command language, terminal interface |
| 13 | `docs/12-WEB-UI.md` | Optional Rust-powered administration dashboard |
| 14 | `docs/13-API.md` | Local service protocol and endpoint contracts |
| 15 | `docs/14-MONITORING.md` | Logs, security alerts, resources, diagnostics |
| 16 | `docs/15-INTEGRATIONS.md` | Containers, cloud edge, proxies, service adapters |
| 17 | `docs/16-CLUSTER.md` | Multi-host synchronization and safety |
| 18 | `docs/17-SECURITY.md` | Security model and hardening controls |
| 19 | `docs/18-INSTALL-UPDATE.md` | Packages, service management, update and removal |
| 20 | `docs/19-TEST-STRATEGY.md` | Tests, fault injection, CI matrix |
| 21 | `docs/20-IMPLEMENTATION-PLAN.md` | Sequenced tasks and stage gates |
| 22 | `docs/21-ACCEPTANCE.md` | Product-level pass/fail criteria |
| 23 | `docs/22-FLOWS.md` | End-to-end workflows and examples |
| 24 | `docs/23-ADVANCED-MODULES.md` | Detailed advanced capability specifications |
| 25 | `docs/24-UI-INFORMATION-ARCHITECTURE.md` | Detailed CLI/TUI/Web page navigation |
| 26 | `docs/25-FAILURE-RUNBOOK.md` | Operations and break-glass recovery |
| 27 | `docs/26-DATA-CONTRACTS.md` | Canonical entities and state transitions |
| 28 | `docs/27-DELIVERY-STANDARDS.md` | Code quality, supply chain and documentation |
| 29 | `docs/28-TRACEABILITY.md` | Feature-to-task verification matrix |
| 30 | `docs/29-SETTING-CATALOG.md` | Complete typed configuration categories and defaults |
| 31 | `AGENTS.md` | Automatic coding-agent entrypoint instructions |
| 32 | `START-HERE.fa.md` | Persian instructions for the project owner |

## Priority legend

- **P0:** Mandatory foundation for first deployable release. No claims of deployment readiness before P0 safety gates pass.
- **P1:** Mainstream security functionality that should follow the foundation.
- **P2:** Advanced functionality requiring isolation, extra compatibility testing or optional dependencies.

**Do not** implement every P2 feature in the initial release. Document and test unimplemented functionality honestly; never present a planned feature as working.

## Platform contract

The v1 backend is native `nftables` and a server-focused host firewall. The program must not assume that all Linux distributions or all installed firewalls can safely coexist. Detect capabilities, distinguish supported/coexistence/unsupported states and fail safely. Use a native Debian package and Rust-based installer. The CLI must be sufficient to administer a server without a browser.

## Security-critical rule

**Never apply a change that could disrupt remote administration without independent timed rollback and explicit acknowledgement.** Preserve externally managed rules. No global ruleset flush, default global service shutdown, automatic cloud API writes, or unverified scripts fetched from the Internet.
