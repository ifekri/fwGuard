-- FWGuard schema version 1.
-- All timestamps are RFC 3339 UTC strings supplied by the caller.
-- All identifiers are integers or UUID text; no operator input is ever
-- interpolated into SQL, only bound as a parameter.

CREATE TABLE policy_revision (
    revision INTEGER PRIMARY KEY CHECK (revision >= 1),
    parent_revision INTEGER REFERENCES policy_revision(revision),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'enforcing')),
    status TEXT NOT NULL CHECK (
        status IN ('draft', 'validated', 'pending', 'accepted', 'rejected', 'restored')
    ),
    canonical_policy_hash TEXT NOT NULL CHECK (length(canonical_policy_hash) = 64),
    document_json TEXT NOT NULL CHECK (length(document_json) > 0),
    created_at_utc TEXT NOT NULL CHECK (length(created_at_utc) > 0),
    created_by TEXT NOT NULL CHECK (length(created_by) > 0),
    confirmed_at_utc TEXT,
    apply_transaction_id TEXT
);

CREATE INDEX policy_revision_status ON policy_revision(status);

-- Exactly one accepted head row. The CHECK makes a second head impossible.
CREATE TABLE policy_head (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL REFERENCES policy_revision(revision),
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE audit_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_utc TEXT NOT NULL CHECK (length(at_utc) > 0),
    actor TEXT NOT NULL CHECK (length(actor) > 0),
    request_id TEXT,
    method TEXT NOT NULL CHECK (length(method) > 0),
    prior_revision INTEGER,
    new_revision INTEGER,
    object_ids TEXT,
    outcome TEXT NOT NULL CHECK (length(outcome) > 0),
    failure_code TEXT,
    detail_json TEXT
);

CREATE INDEX audit_event_at ON audit_event(at_utc);
CREATE INDEX audit_event_actor ON audit_event(actor);

CREATE TABLE setting (
    key TEXT PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 128),
    value_json TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

-- Exactly one pending transaction may exist at a time (docs/26-DATA-CONTRACTS.md).
CREATE UNIQUE INDEX policy_revision_single_pending
    ON policy_revision(status)
    WHERE status = 'pending';
