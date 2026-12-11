-- Stage 7: remote nodes.

CREATE TABLE nodes (
    id INTEGER NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    api_port INTEGER NOT NULL,
    cert_sha256 TEXT NOT NULL,     -- pinned certificate of the node
    usage_permille INTEGER NOT NULL DEFAULT 1000,
    inbounds TEXT NOT NULL DEFAULT '[]',   -- JSON list of inbound ids the node runs
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_seq INTEGER NOT NULL DEFAULT 0,   -- the last traffic batch taken from the node
    health_connected INTEGER,              -- NULL: never checked
    health_error TEXT,
    health_checked_at INTEGER,
    health_seen_at INTEGER,
    health_info TEXT                       -- JSON: version, uptime, cpu, memory, network
);

INSERT INTO id_seq (name, next) VALUES ('nodes', 1);
