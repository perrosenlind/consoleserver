-- 0001_init: M0/M1 core schema plus simple document tables for later
-- milestones. Portable SQL (SQLite + PostgreSQL): TEXT ids (ULID), TEXT JSON,
-- INTEGER 0/1 booleans, TEXT fixed-width UTC timestamps.
-- Each statement ends with ';' at end of line.

CREATE TABLE devices (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    inventory   TEXT NOT NULL DEFAULT '{}',
    labels      TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE device_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE device_group_members (
    group_id    TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
);
CREATE INDEX idx_device_group_members_device ON device_group_members (device_id);

CREATE TABLE adapters (
    id                 TEXT PRIMARY KEY,
    name               TEXT UNIQUE,
    identity_key       TEXT NOT NULL UNIQUE,
    vendor_id          TEXT NOT NULL DEFAULT '',
    product_id         TEXT NOT NULL DEFAULT '',
    serial_number      TEXT NOT NULL DEFAULT '',
    manufacturer       TEXT NOT NULL DEFAULT '',
    product            TEXT NOT NULL DEFAULT '',
    usb_interface      INTEGER NOT NULL DEFAULT 0,
    usb_path           TEXT NOT NULL DEFAULT '',
    driver             TEXT NOT NULL DEFAULT '',
    configured         INTEGER NOT NULL DEFAULT 0,
    state              TEXT NOT NULL DEFAULT 'absent',
    dev_node           TEXT NOT NULL DEFAULT '',
    settings           TEXT NOT NULL DEFAULT '{}',
    background_logging INTEGER NOT NULL DEFAULT 0,
    device_id          TEXT REFERENCES devices(id) ON DELETE SET NULL,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    reconnect_count    INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);
CREATE INDEX idx_adapters_device ON adapters (device_id);

CREATE TABLE sessions_meta (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL,
    title       TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL,
    tx_mode     TEXT NOT NULL,
    logging     INTEGER NOT NULL DEFAULT 0,
    body        TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    closed_at   TEXT,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_sessions_meta_target ON sessions_meta (target, created_at);
CREATE INDEX idx_sessions_meta_created ON sessions_meta (created_at);

CREATE TABLE bookmarks (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    adapter_id  TEXT,
    ts          TEXT NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL
);
CREATE INDEX idx_bookmarks_session ON bookmarks (session_id, ts);
CREATE INDEX idx_bookmarks_adapter ON bookmarks (adapter_id, ts);

CREATE TABLE events (
    id          TEXT PRIMARY KEY,
    ts          TEXT NOT NULL,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    type        TEXT NOT NULL,
    message     TEXT NOT NULL DEFAULT '',
    session_id  TEXT,
    adapter_id  TEXT,
    device_id   TEXT,
    source      TEXT,
    data        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_events_ts ON events (ts);
CREATE INDEX idx_events_category ON events (category, id);

CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- Document tables: (id, name, JSON body, enabled, timestamps). Profiles hold
-- secret references only (enforced by the repository), never secret values.

CREATE TABLE ssh_profiles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_ssh_profiles_name ON ssh_profiles (name);

CREATE TABLE telnet_profiles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_telnet_profiles_name ON telnet_profiles (name);

CREATE TABLE workspaces (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_workspaces_name ON workspaces (name);

CREATE TABLE risk_rules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_risk_rules_name ON risk_rules (name);

CREATE TABLE redaction_rules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_redaction_rules_name ON redaction_rules (name);

CREATE TABLE approvals (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_approvals_name ON approvals (name);

CREATE TABLE macros (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_macros_name ON macros (name);

CREATE TABLE workflows (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_workflows_name ON workflows (name);

CREATE TABLE workflow_runs (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_workflow_runs_name ON workflow_runs (name);

CREATE TABLE schedules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_schedules_name ON schedules (name);

CREATE TABLE triggers (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_triggers_name ON triggers (name);

CREATE TABLE scripts (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_scripts_name ON scripts (name);

CREATE TABLE notification_targets (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_notification_targets_name ON notification_targets (name);

CREATE TABLE plugins (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_plugins_name ON plugins (name);

CREATE TABLE maintenance_windows (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_maintenance_windows_name ON maintenance_windows (name);
