-- Stage 3: inbounds of the core, hosts, and outbox consumers.

CREATE TABLE inbounds (
    id INTEGER NOT NULL PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    listen TEXT NOT NULL,
    port INTEGER NOT NULL,
    security TEXT NOT NULL CHECK (security IN ('reality', 'tls')),
    reality_dest TEXT,
    reality_server_names TEXT,     -- JSON array
    reality_private_key TEXT,
    reality_public_key TEXT,
    reality_short_ids TEXT,        -- JSON array
    tls_certificate_file TEXT,
    tls_key_file TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE hosts (
    id INTEGER NOT NULL PRIMARY KEY,
    inbound_id INTEGER NOT NULL REFERENCES inbounds (id) ON DELETE CASCADE,
    remark TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER,                  -- NULL: the inbound's port
    sni TEXT,
    fingerprint TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX hosts_inbound ON hosts (inbound_id);

INSERT INTO id_seq (name, next) VALUES ('inbounds', 1), ('hosts', 1);

-- The user an event is about (the core sync reads only these).
ALTER TABLE outbox ADD COLUMN user_id INTEGER;

-- How far each consumer read the outbox.
CREATE TABLE outbox_cursors (
    consumer TEXT NOT NULL PRIMARY KEY,
    last_id INTEGER NOT NULL
);
