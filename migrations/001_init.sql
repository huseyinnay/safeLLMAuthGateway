-- safeLLMAuthGateway initial schema (users, auth_sessions, admin_audit_logs)
-- Stores password hashes (PBKDF2-HMAC-SHA256) and SHA-256 session token hashes only.
-- Prompt and memory plaintexts are NEVER stored or logged in auth_db.

CREATE TABLE IF NOT EXISTS users (
    id            TEXT        PRIMARY KEY,
    username      TEXT        NOT NULL UNIQUE,
    display_name  TEXT        NOT NULL,
    password_hash TEXT        NOT NULL,
    role          TEXT        NOT NULL CHECK (role IN ('user', 'admin')),
    is_active     BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_role_created
    ON users (role, created_at DESC);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id           TEXT        PRIMARY KEY,
    user_id      TEXT        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT        NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user
    ON auth_sessions (user_id);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires
    ON auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id             BIGSERIAL   PRIMARY KEY,
    admin_user_id  TEXT        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_user_id TEXT        NOT NULL,
    action         TEXT        NOT NULL,
    resource_id    TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created
    ON admin_audit_logs (created_at DESC, id DESC);
