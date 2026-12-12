-- Stage 4: subscription links, devices, portal sessions, users' Telegram accounts.

ALTER TABLE users ADD COLUMN telegram_id INTEGER;
CREATE UNIQUE INDEX users_telegram ON users (telegram_id) WHERE telegram_id IS NOT NULL;

CREATE TABLE subscriptions (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,    -- kept as is: the link is shown again in the portal
    created_at INTEGER NOT NULL,
    revoked_at INTEGER,
    last_used_at INTEGER,
    last_user_agent TEXT
);
CREATE INDEX subscriptions_user ON subscriptions (user_id);

CREATE TABLE devices (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    hwid TEXT NOT NULL,
    os TEXT,
    os_version TEXT,
    model TEXT,
    app_version TEXT,
    user_agent TEXT,
    ip TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (user_id, hwid)
);

CREATE TABLE portal_sessions (
    id TEXT NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    secret_hash TEXT NOT NULL,     -- hex SHA-256 of the secret half of the bearer token
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX portal_sessions_user ON portal_sessions (user_id);

INSERT INTO id_seq (name, next) VALUES ('subscriptions', 1), ('devices', 1);
