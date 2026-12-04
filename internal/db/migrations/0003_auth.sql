-- 0003_auth: users, web sessions, API tokens and passkeys (ADR-028).
-- Portable SQL (sqlite and postgres): binary values are base64url TEXT,
-- booleans INTEGER 0/1, timestamps fixed-width UTC TEXT (db.EncodeTime).
-- auth_sessions is runtime state and never part of a backup.

CREATE TABLE users (
    id                    TEXT PRIMARY KEY,
    username              TEXT NOT NULL UNIQUE,
    display_name          TEXT NOT NULL DEFAULT '',
    role                  TEXT NOT NULL,
    provider              TEXT NOT NULL DEFAULT 'local',
    external_id           TEXT NOT NULL,
    password_hash         TEXT,
    webauthn_handle       TEXT NOT NULL UNIQUE,
    must_change_password  INTEGER NOT NULL DEFAULT 0,
    disabled              INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL,
    last_login_at         TEXT NOT NULL DEFAULT '',
    UNIQUE (provider, external_id)
);

CREATE TABLE auth_sessions (
    id                          TEXT PRIMARY KEY,
    token_hash                  TEXT NOT NULL UNIQUE,
    user_id                     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    auth_method                 TEXT NOT NULL,
    passkey_enrollment_required INTEGER NOT NULL DEFAULT 0,
    remote                      TEXT NOT NULL DEFAULT '',
    user_agent                  TEXT NOT NULL DEFAULT '',
    created_at                  TEXT NOT NULL,
    last_seen_at                TEXT NOT NULL,
    fresh_at                    TEXT NOT NULL,
    expires_at                  TEXT NOT NULL
);
CREATE INDEX idx_auth_sessions_user ON auth_sessions (user_id, created_at);

CREATE TABLE auth_tokens (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL,
    secret_hash   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL DEFAULT '',
    last_used_at  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_auth_tokens_user ON auth_tokens (user_id, created_at);

CREATE TABLE auth_passkeys (
    id                TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id     TEXT NOT NULL UNIQUE,
    public_key        TEXT NOT NULL,
    sign_count        BIGINT NOT NULL DEFAULT 0,
    aaguid            TEXT NOT NULL DEFAULT '',
    transports        TEXT NOT NULL DEFAULT '[]',
    user_verified     INTEGER NOT NULL DEFAULT 0,
    backup_eligible   INTEGER NOT NULL DEFAULT 0,
    backup_state      INTEGER NOT NULL DEFAULT 0,
    attestation_type  TEXT NOT NULL DEFAULT '',
    attestation_fmt   TEXT NOT NULL DEFAULT '',
    name              TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    last_used_at      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_auth_passkeys_user ON auth_passkeys (user_id, created_at);
