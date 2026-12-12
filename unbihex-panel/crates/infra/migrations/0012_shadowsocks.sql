-- Shadowsocks 2022 and VMess inbounds: a security and protocols the CHECKs of inbounds did not allow,
-- and the server key. SQLite cannot change a CHECK, so the table is rebuilt. Migrations run in
-- a transaction with foreign keys on, where dropping inbounds deletes its hosts by cascade:
-- the hosts are kept aside and put back.
CREATE TABLE hosts_keep AS SELECT * FROM hosts;
CREATE TABLE inbounds_new (
    id INTEGER NOT NULL PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    listen TEXT NOT NULL,
    port INTEGER NOT NULL,
    security TEXT NOT NULL CHECK (security IN ('reality', 'tls', 'shadowsocks')),
    reality_dest TEXT,
    reality_server_names TEXT,
    reality_private_key TEXT,
    reality_public_key TEXT,
    reality_short_ids TEXT,
    tls_certificate_file TEXT,
    tls_key_file TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'vless' CHECK (protocol IN ('vless', 'trojan', 'shadowsocks', 'vmess')),
    ss_server_key TEXT
);
INSERT INTO inbounds_new (id, tag, listen, port, security, reality_dest, reality_server_names, reality_private_key,
    reality_public_key, reality_short_ids, tls_certificate_file, tls_key_file, enabled, created_at, updated_at, protocol)
SELECT id, tag, listen, port, security, reality_dest, reality_server_names, reality_private_key,
    reality_public_key, reality_short_ids, tls_certificate_file, tls_key_file, enabled, created_at, updated_at, protocol
FROM inbounds;
DROP TABLE inbounds;
ALTER TABLE inbounds_new RENAME TO inbounds;
INSERT INTO hosts SELECT * FROM hosts_keep;
DROP TABLE hosts_keep;
