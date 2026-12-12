-- unbihex-panel schema, stage 1: settings, admins, their sessions and the audit log.
-- Times are unix seconds (INTEGER), traffic is bytes (INTEGER).

CREATE TABLE settings (
    key TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL            -- JSON
);

CREATE TABLE admins (
    id INTEGER NOT NULL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,   -- bcrypt (Marzban's hashes import as they are)
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
    disabled INTEGER NOT NULL DEFAULT 0,
    totp_secret TEXT,              -- base32; set up but not yet enabled while totp_enabled = 0
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    max_users INTEGER,             -- quota of a reseller; NULL: no limit
    max_traffic INTEGER,           -- bytes over all its users; NULL: no limit
    telegram_id INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL
);

CREATE TABLE sessions (
    id TEXT NOT NULL PRIMARY KEY,  -- uuid, the `sid` of access tokens
    admin_id INTEGER NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    refresh_hash TEXT NOT NULL,    -- hex SHA-256 of the current refresh token
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX ix_sessions_admin ON sessions (admin_id);

CREATE TABLE audit_log (
    id INTEGER NOT NULL PRIMARY KEY,
    at INTEGER NOT NULL,
    admin_id INTEGER,              -- NULL: the system (jobs, bootstrap)
    admin_username TEXT,
    action TEXT NOT NULL,          -- e.g. 'admin.create', 'auth.login'
    target TEXT,                   -- e.g. 'admin:5'
    details TEXT,                  -- JSON
    ip TEXT
);
CREATE INDEX ix_audit_at ON audit_log (at);
