-- FWGuard schema version 2: detector cursors, bounded redacted security events,
-- and active/historical temporary bans. All columns store language-agnostic
-- machine tokens and typed timestamps only.

CREATE TABLE detector_cursor (
    source_id TEXT PRIMARY KEY CHECK (length(source_id) BETWEEN 1 AND 128),
    cursor_json TEXT NOT NULL CHECK (length(cursor_json) > 0),
    updated_at_utc TEXT NOT NULL CHECK (length(updated_at_utc) > 0)
);

CREATE TABLE security_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE CHECK (length(event_id) = 36),
    occurred_at_utc TEXT NOT NULL CHECK (length(occurred_at_utc) > 0),
    service TEXT NOT NULL CHECK (length(service) BETWEEN 1 AND 64),
    parser_id TEXT NOT NULL CHECK (length(parser_id) BETWEEN 1 AND 64),
    source_ip TEXT NOT NULL CHECK (length(source_ip) BETWEEN 2 AND 64),
    remote_port INTEGER,
    account_hint TEXT,
    outcome TEXT NOT NULL CHECK (length(outcome) BETWEEN 1 AND 64),
    confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    decision TEXT NOT NULL CHECK (length(decision) BETWEEN 1 AND 64)
);

CREATE INDEX security_event_occurred ON security_event(occurred_at_utc);
CREATE INDEX security_event_ip ON security_event(source_ip);

CREATE TABLE active_ban (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id TEXT NOT NULL UNIQUE CHECK (length(proposal_id) = 36),
    source_ip TEXT NOT NULL CHECK (length(source_ip) BETWEEN 2 AND 64),
    reason_code TEXT NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 64),
    failure_count INTEGER NOT NULL CHECK (failure_count >= 1),
    offense_level INTEGER NOT NULL CHECK (offense_level >= 1),
    ban_seconds INTEGER NOT NULL CHECK (ban_seconds >= 1),
    created_at_utc TEXT NOT NULL CHECK (length(created_at_utc) > 0),
    expires_at_utc TEXT NOT NULL CHECK (length(expires_at_utc) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'revoked'))
);

CREATE INDEX active_ban_status_expires ON active_ban(status, expires_at_utc);
CREATE INDEX active_ban_ip ON active_ban(source_ip);
