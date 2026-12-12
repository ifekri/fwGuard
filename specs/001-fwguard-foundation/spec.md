# Feature Specification: FWGuard Foundation and Read-Only Discovery

**Feature Branch**: `001-fwguard-foundation`

**Created**: 2026-12-01

**Status**: Draft

**Input**: User description: "Read every Markdown file in this specification pack. Treat P0 requirements and safety invariants as binding. Implement only the current phase in the implementation plan. Build a Rust-only Cargo workspace. Write real, deterministic tests alongside each change. Do not claim a feature is complete without passing its acceptance criteria. First produce an implementation map, identify conflicts across specs, and implement Phase 0 and Phase 1 in small reviewable commits. Never run destructive firewall commands on my host without my explicit instruction."

## Scope

This feature covers **Phase 0 (foundation and invariants)** and **Phase 1 (read-only discovery and policy compiler)** of `docs/20-IMPLEMENTATION-PLAN.md` only. It establishes a buildable Rust workspace, the typed domain model, deterministic validation, host and firewall-owner discovery, a namespaced nftables compiler, candidate validation, and a read-only policy explanation path. It deliberately performs **no host mutation** and does not install, enable, or apply firewall policy.

Out of scope for this feature: recovery arming and rollback execution (Phase 2), rule CRUD and packet enforcement (Phase 3), SSH detection (Phase 4), web console, feeds, GeoIP, notifications, clustering, and every P1/P2 module.

### Product direction added 2026-12-01

The operator requires one modern firewall that replaces separate tools for server security, covers the major Debian/Ubuntu and RHEL-family platforms, and ships secure defaults. This feature remains Phase 0/1 and read-only, but its architecture must not preclude that direction:

- Platform abstraction and detection must cover Debian, Ubuntu, CentOS Stream, AlmaLinux, and Rocky Linux on `x86_64` and `aarch64`, with unsupported or EOL releases refused explicitly.
- Full enforcement, package formats (deb/rpm), SELinux policy, and per-family certification remain later phases; no apply claim is made for any family in this feature.
- Every change after the baseline commit goes through a reviewed pull request with required automated checks; direct pushes to `main` are blocked.
- Host state is stored in SQLite at a strictly allowlisted path with hardened ownership, permissions, and symlink-safe handling.

## Clarifications

### Session 2026-12-01

- Q: When an otherwise supported host has an active foreign firewall owner (UFW, firewalld, or a foreign nft table), which verdict should Phase 1 report? → A: `observe_only`, with the owner limitation carried as a reason code. `conflict` remains a defined taxonomy entry but is not emitted in Phase 0/1.
- Q: Is `degraded` a valid discovery verdict in Phase 0/1? → A: No. `degraded` describes runtime subsystem limits and is reserved for later phases; Phase 0/1 emits only `supported`, `observe_only`, and `unsupported`.
- Q: What verdict should a declared Tier B host (for example the designated Ubuntu 22.04 WSL environment) receive in Phase 1? → A: `supported`, with the evidence tier recorded as `TierB` and an explicit unverified-platform warning.
- Q: What is the required role of `nft -c` in Phase 1? → A: Opt-in only. The default validate and compile paths run offline; `nft -c` runs only through an explicit check flag and is never part of the normal test suite.
- Q: What defines the protected management source that survives denies in the explain trace? → A: It is derived from live evidence — the active SSH peer plus configured emergency sources — not only from policy-declared `protected` rules.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Trustworthy read-only host diagnosis (Priority: P1)

A server operator installs the tool, runs a diagnosis command, and receives a clear report of the host identity, kernel and nftables capabilities, interfaces, listeners, the real SSH listener (including non-standard ports), and any other active firewall owner. The report distinguishes supported, observe-only, and unsupported hosts in Phase 0/1, with conflict and degraded reserved for later phases, and never changes host state.

**Why this priority**: Every later safety decision depends on knowing the host truth. Without this, the product cannot refuse unsafe work correctly.

**Independent Test**: Run the diagnosis against recorded host fixtures for a supported host, a UFW-owned host, a container host, and an unknown host; verify each classification, the reported SSH listener, and that no mutation command is executed.

**Acceptance Scenarios**:

1. **Given** a supported Debian/Ubuntu host fixture with SSH on a non-standard IPv4 and IPv6 port, **When** diagnosis runs, **Then** the report names both SSH listeners, the active firewall owner, IPv4/IPv6 state, and the supported verdict.
2. **Given** a host where UFW is active, **When** diagnosis runs, **Then** the verdict is `observe_only` with an explicit owner reason and no other manager is disabled or modified.
3. **Given** a host missing a mandatory capability or running inside an unsupported container, **When** diagnosis runs, **Then** the verdict is unsupported with a reason code and a remediation hint.
4. **Given** any diagnosis invocation, **When** it completes, **Then** zero write or apply operations have been requested from the host.

---

### User Story 2 - Deterministic typed validation of addresses, ports, and policy (Priority: P1)

An operator or a future automation client submits addresses, CIDR ranges, port ranges, and rule drafts. The system normalizes them into canonical typed values, rejects malformed or out-of-range input with a stable error code and a precise field path, and never lets user text become command syntax.

**Why this priority**: Invalid input must be stopped before any kernel mutation, and the same validation must be reused by every future interface.

**Independent Test**: Feed a corpus of valid and invalid IPv4/IPv6 addresses, CIDR blocks, inclusive address ranges, and port ranges through the validation layer and assert canonical output, stable rejection codes, and no panics.

**Acceptance Scenarios**:

1. **Given** an inclusive address range, **When** it is normalized, **Then** it becomes the smallest exact set of disjoint CIDR blocks whose union equals the range.
2. **Given** a port of `0`, `65536`, or a reversed range, **When** it is validated, **Then** it is rejected with `INVALID_ARGUMENT` and a field path.
3. **Given** an IPv4-mapped IPv6 address, **When** it is parsed, **Then** it is normalized consistently and attributed to exactly one address family.
4. **Given** two equivalent rule sets in different input order, **When** they are canonicalized, **Then** they produce identical canonical content and hash.

---

### User Story 3 - Reviewable candidate policy without touching the kernel (Priority: P2)

An operator builds a candidate policy and asks the system to compile it. The system produces a deterministic, namespaced nftables program that only references objects owned by this application, can validate it in an explicit check-only step, shows a semantic difference from the previous accepted revision, and reports exactly what would change. Nothing is applied.

**Why this priority**: A safe apply path in Phase 2 is impossible without a deterministic, inspectable compiler and a validation step that cannot mutate the host.

**Independent Test**: Compile a dual-stack fixture policy twice; assert byte-identical output, the expected managed table and set names, correct family separation, and that the explicit check step, when requested, uses a bounded ephemeral file path and never an apply command.

**Acceptance Scenarios**:

1. **Given** a dual-stack candidate, **When** it is compiled, **Then** IPv4 and IPv6 rules are emitted into family-correct managed sets and chains.
2. **Given** a candidate containing hostile comment text, **When** it is compiled, **Then** the text is escaped or rejected and cannot become raw nftables syntax.
3. **Given** an invalid candidate, **When** validation runs, **Then** the candidate is rejected before any apply command exists and the previous accepted revision is untouched.
4. **Given** an existing accepted revision, **When** a new candidate is compiled and diffed, **Then** the semantic diff lists added, removed, and changed rules with stable identifiers.

---

### User Story 4 - Explain a decision and its limits (Priority: P2)

An operator asks why a specific packet tuple would be allowed or denied. The system returns the matched managed rules in order, the final managed decision, the revision used, and explicit warnings about any external firewall owner whose chains could override or precede the managed result.

**Why this priority**: Operators must never be told "protected" when an independent firewall chain can still drop or accept the traffic.

**Independent Test**: Run the explain operation against decision-table fixtures including an allow, an explicit deny overlapping an allow, a protected management source, and an external-owner caveat; assert the trace order and the caveat text.

**Acceptance Scenarios**:

1. **Given** an explicit deny that overlaps an ordinary allow, **When** the tuple is explained, **Then** the deny wins and the trace names both rules and the precedence decision.
2. **Given** a protected management source derived from the active SSH peer or a configured emergency source, **When** the tuple is explained, **Then** the protected exception is shown as surviving within the owned chains even when a policy deny overlaps it.
3. **Given** an active external firewall owner, **When** the tuple is explained, **Then** the result includes an explicit "not verifiably effective" caveat naming the owner.
4. **Given** an unknown or unmanaged tuple, **When** it is explained, **Then** the result states the managed default and does not claim end-to-end reachability.

---

### User Story 5 - Durable state foundation and authenticated local protocol (Priority: P3)

The system persists policy revisions and audit metadata in a local store with versioned migrations, and defines a versioned local request envelope whose identity comes from operating-system peer credentials rather than request fields. Unauthorized callers cannot invoke mutation methods, and replayed writes with a different payload are rejected.

**Why this priority**: The later privileged service must have a consistent state and authorization foundation, but this foundation is only useful once discovery and compilation exist.

**Independent Test**: Apply migrations forward on a temporary store and force a failing step; assert atomic rollback to the previous version; round-trip request envelopes; attempt an unauthorized mutation and a conflicting idempotency replay; assert denial and rejection without side effects.

**Acceptance Scenarios**:

1. **Given** an empty store, **When** migrations run, **Then** the schema reaches the current version and a second run is a no-op.
2. **Given** a failed migration step, **When** it is rolled back, **Then** the store remains at the previous version with no partial schema.
3. **Given** an unprivileged peer identity, **When** a mutation method is requested, **Then** the request is denied with a stable authorization error.
4. **Given** a repeated request identifier with a different payload, **When** it is replayed, **Then** it is rejected as a conflict.

---

### Edge Cases

- SSH is active on a non-standard port and a non-default interface; the report must not assume port 22 or the interface named in a config file.
- IPv4-only, IPv6-only, and dual-stack hosts, including privacy addresses and link-local networks.
- Another firewall manager is active and owns base chains; the product must report the owner limitation as `observe_only` with a reason code and must not disable or flush it.
- The active SSH peer cannot be determined from live evidence; protection must fall back to configured emergency sources, and the report must state which evidence was unavailable.
- `nft` is absent, is not at a verified path, or reports an unexpected version; the verdict must be unsupported or observe-only with a reason.
- A candidate contains control characters, very long comments, duplicate rules, or rules that reference an unknown interface.
- The host clock moves backward between two discovery runs; the report must not present stale data as current.
- The store is read-only or full; read-only diagnosis must still work and mutations must be refused.
- A local client sends malformed, oversized, or version-mismatched request bytes; the request must be rejected without panic.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST identify the operating system and release, architecture, kernel version, and nftables capability state from host evidence, and MUST classify the host as supported, observe-only, conflict, degraded, or unsupported with a precise reason code and the release's evidence tier. In Phase 0/1 the emitted verdicts are `supported`, `observe_only`, and `unsupported`; `conflict` and `degraded` are reserved for later phases. (Traces to `FR-001`, `FR-002`, `AC-002`, `AC-003`.)
- **FR-002**: The system MUST enumerate listening TCP/UDP ports, bind addresses, network interfaces, SSH listeners, and the known remote management connection without assuming a default SSH port. (Traces to `FR-003`, `AC-002`, `AC-007`.)
- **FR-003**: The system MUST detect active firewall ownership and boot-time loaders, including UFW, firewalld, iptables-nft workflows, and foreign nftables tables, and MUST report coexistence limitations without modifying them. (Traces to `FR-002`, `AC-003`, `NFR-002`.)
- **FR-004**: The system MUST parse and normalize IPv4 and IPv6 addresses, CIDR blocks, inclusive address ranges, and port ranges into canonical typed values, and MUST reject malformed, out-of-range, or family-ambiguous input with a stable error code and field path. (Traces to `T002`, `INT-008`, `AC-004`.)
- **FR-005**: The system MUST provide a typed policy model with stable identifiers, revision lineage, priority tiers, direction, address family, protocol, ports, interfaces, actions, comments, actor, and timestamps. (Traces to `T003`, `FW-002`, `FR-007`.)
- **FR-006**: The system MUST canonicalize equivalent policy input to identical content and hash, and MUST resolve overlapping allow/deny precedence deterministically with an explicit decision trace. (Traces to `T003`, `T014`, `FW-007`, `AC-011`.)
- **FR-007**: The system MUST compile a candidate policy into a deterministic nftables program that references only managed table, chain, and set names, keeps IPv4 and IPv6 family-correct, and escapes or rejects any user text that could become syntax. (Traces to `FR-004`, `FW-001`, `AC-010`.)
- **FR-008**: The system MUST support check-only validation of a compiled candidate against the host state through an explicit opt-in step, MUST never request an apply operation, and MUST reject an invalid candidate without changing any managed or foreign state. The default validate and compile paths MUST run offline and MUST NOT invoke `nft`. (Traces to `FR-005`, `AC-004`, `AC-010`.)
- **FR-009**: The system MUST compute a semantic difference between a candidate and a base revision that lists additions, removals, and changes with stable identifiers and warnings. (Traces to `FR-010`, `FW-009`.)
- **FR-010**: The system MUST explain a packet tuple using the managed decision order, treat the live active SSH peer and configured emergency sources as protected management, name matched rule identifiers, state the final managed decision and revision, and explicitly disclose any external-owner limitation. (Traces to `FR-015`, `FW-007`.)
- **FR-011**: The system MUST provide read-only status and diagnosis commands with human-readable and stable machine-readable output, including a stable schema version and error envelope. (Traces to `T007`, `FR-015`, `AC-013`.)
- **FR-012**: The system MUST persist policy revisions, rules, IP entries, audit events, and schema migrations in a local durable store with forward schema migrations and transactional rollback of a failed migration step, never leaving a partial schema. (Traces to `T005`, `FR-017`, `NFR-003`.)
- **FR-013**: The system MUST define a versioned local request envelope with bounded message size, request identity for idempotency, expected revision on writes, and a stable error taxonomy; identity MUST come from operating-system peer credentials, not request fields. (Traces to `T006`, `FR-017`, `AC-014`.)
- **FR-014**: The system MUST deny mutation methods to unauthorized peer identities and MUST reject a replayed request identifier that carries a different payload. (Traces to `T006`, `AC-014`, `NFR-010`.)
- **FR-015**: The system MUST execute no host-mutating command during Phase 0 or Phase 1, and every host interaction MUST be a read-only probe or a check-only validation executed through an injectable command runner. (Traces to `T004`, `T013`, `AC-001`, `G0`, `G1`.)
- **FR-016**: The system MUST emit structured, redacted diagnostics with stable event and error codes, and MUST NOT expose secrets, raw subprocess output, or untrusted text to unprivileged callers. (Traces to `T001`, `NFR-004`, `NFR-018`.)
- **FR-017**: The system MUST provide deterministic, offline tests for every implemented behavior, using recorded fixtures and a fake command runner, and MUST NOT require network access or a real firewall mutation to pass the normal test suite. (Traces to `NFR-017`, `Tier 1`, `G0`.)
- **FR-018**: The system MUST detect and classify Debian, Ubuntu, CentOS Stream, AlmaLinux, and Rocky Linux releases, including derivative `ID_LIKE` relationships, and MUST record an evidence tier and distinct reason code for every family; an unknown, EOL, or uncertified release MUST be refused explicitly rather than guessed. Phase 0/1 makes no apply claim for any family. (Traces to `FR-001`, `NFR-014`, `AC-002`.)
- **FR-019**: The repository MUST enforce a pull-request-only change process: `main` is protected, every change arrives through a reviewed pull request, and merge is blocked unless all required continuous-integration checks pass. A failing check MUST be fixed and the pipeline re-run; bypassing or disabling a check is prohibited. (Traces to `NFR-015`, `NFR-017`, `AC-017`.)
- **FR-020**: The test system MUST provide distinct unit, property, golden, integration, isolated-network, and compatibility layers with deterministic fixtures and an injectable command runner; the normal suite MUST run offline and unprivileged, and every safety claim MUST map to an executed test. (Traces to `NFR-017`, `AC-017`.)
- **FR-021**: The system MUST store host state in a local transactional database under an allowlisted absolute path, with owner `UID 0`, `0700` directories, `0600` database files, symlink and non-regular-file rejection, foreign-key enforcement, bounded connections, checksummed migrations, pre-upgrade backup, and refusal of unsafe or network filesystems. Tests use an isolated temporary root and never a host path. (Traces to `NFR-003`, `NFR-010`, `NFR-011`, `AC-015`.)

### Key Entities

- **Host Capability Record**: The observed operating system, release, architecture, kernel, nftables capability, container status, evidence tier, and support verdict with reason codes and evidence timestamps.
- **Firewall Owner Record**: An identified active firewall manager or foreign nftables owner, its hooks or tables, its detected state, and the coexistence verdict.
- **Listener Record**: A local listening endpoint with address family, protocol, port, bind address, interface association, and the owning process or service where evidence exists.
- **Address Value**: A canonical IPv4 or IPv6 address, CIDR block, or normalized range with exactly one family.
- **Policy Rule**: A typed, identified rule with direction, family, interface, source, destination, protocol, ports, action, priority tier, comment, actor, and revision linkage.
- **Policy Revision**: A versioned candidate or accepted policy state with parent lineage, status, canonical content hash, actor, and timestamps.
- **Protected Management Source**: A currently active management path derived from live evidence — the source addresses of established SSH sessions and any configured emergency sources — that outranks explicit denies and automatic bans within the owned chains.
- **Decision Trace**: The ordered evaluation result for a packet tuple, including matched rules, protected-management evidence, precedence decision, final managed verdict, revision, and external-owner caveats.
- **Audit Event**: An append-only record of an attempted or completed action with actor, request identity, object identifiers, before/after hash, outcome, and redacted context.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On every recorded supported-host fixture, a single diagnosis run reports the operating system, architecture, kernel, IPv4/IPv6 state, all listeners, both SSH listeners when dual-stack, and the active firewall owner, with zero mutation operations requested.
- **SC-002**: Across the full invalid-input corpus, 100% of malformed addresses, CIDR blocks, ranges, and ports are rejected with a stable code and field path, with zero panics.
- **SC-003**: Compiling the same canonical policy twice produces byte-identical output, and two equivalent policies in different input order produce the same content hash.
- **SC-004**: When check-only validation is requested, the system issues only a `nft -c` check and never an apply operation; the default offline validate and compile paths issue no `nft` invocation at all, and a deliberately invalid candidate is rejected with the previous revision unchanged.
- **SC-005**: Every explain result for a host with a known external firewall owner includes an explicit effectiveness caveat, and no result claims end-to-end reachability.
- **SC-006**: Unauthorized mutation requests and conflicting idempotency replays are rejected 100% of the time in the deterministic test suite, with no side effects.
- **SC-007**: The complete workspace builds, formats, lints, and passes its test suite offline on a clean checkout, and the normal test suite requires no root privilege and no network access.
- **SC-008**: Every Phase 0 and Phase 1 task listed in the implementation map has a corresponding requirement reference, implementation artifact, and passing test evidence before its status is reported as complete.
- **SC-009**: Every compatibility row names its evidence tier and test run; CentOS Stream, AlmaLinux, and Rocky Linux are detected on fixtures, and no unverified family is presented as supported for enforcement.
- **SC-010**: A change cannot merge to `main` unless the required CI jobs (format, lint, test, build, dependency audit, documentation) pass; a red pipeline blocks merge and must be rebuilt.
- **SC-011**: Storage tests prove path allowlisting, `0700`/`0600` enforcement, symlink and non-regular-file rejection, migration atomicity, and refusal to mutate on corruption or unsafe filesystems.
- **SC-012**: The property, golden, isolated-network, and compatibility layers each report a reproducible pass/fail result, and the normal suite completes offline without root.

## Assumptions

- The product is a Linux host firewall manager for Debian and Ubuntu; the Windows development workspace only hosts source code and builds, while runtime behavior is tested in an isolated Linux environment.
- Phase 0 and Phase 1 are read-only: no enforcement, no recovery arming, no package installation, and no `nft` apply command is executed by this feature. `nft -c` is an explicit opt-in evidence step, not part of the default path or the normal test suite.
- The designated Linux test environment is a disposable Ubuntu 22.04 system inside WSL. It is Tier B, so it reports `supported` with an unverified-platform warning, and Tier A claims (Ubuntu 24.04, Debian 12/13) remain unverified until separate evidence exists.
- Phase 0/1 emits only the `supported`, `observe_only`, and `unsupported` verdicts. `conflict` and `degraded` describe later-phase runtime conditions: an active owner that provably invalidates semantics, and a limited detection, feed, notification, or recovery subsystem.
- Protected management is derived from live evidence (the active SSH peer and configured emergency sources) and is never inferred from an unauthenticated request field or a policy file alone.
- All application logic is Rust. Declarative service, packaging, fixture, and CSS files are not application logic.
- A single authoritative firewall owner is preferred; a conflicting owner results in observe-only behavior, never automatic takeover.
- Where the specification pack is internally inconsistent, the precedence order in `docs/00-AGENT-INSTRUCTIONS.md` governs, and the resolution is recorded in the implementation map before code is written.
- Exact third-party crate versions are chosen at implementation time and locked in `Cargo.lock`; no floating Git dependency is used.
- RHEL-family support is staged: detection, reason codes, and compatibility evidence now; enforcement, RPM packaging, SELinux policy, and certification in later phases.
- The baseline commit is the initial Phase 0/1 delivery; every later change is a reviewed pull request, including documentation and fixture updates.
- The embedded database engine is SQLite, as instructed by the operator; no other storage engine is introduced without a recorded decision.
