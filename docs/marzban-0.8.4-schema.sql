-- Reference: the schema of Marzban 0.8.4 (app/db/models.py after all its Alembic migrations),
-- for the importer of stage 8. The panel itself has its own schema (crates/panel/migrations).
-- Enum columns hold the Python enum NAME, as SQLAlchemy stores them (e.g. proxies.type 'VLESS').
-- Datetimes are naive UTC text ('YYYY-MM-DD HH:MM:SS.ffffff').

CREATE TABLE IF NOT EXISTS admins (
    id INTEGER NOT NULL PRIMARY KEY,
    username VARCHAR(34),
    hashed_password VARCHAR(128),
    created_at DATETIME,
    is_sudo BOOLEAN,
    password_reset_at DATETIME,
    telegram_id BIGINT,
    discord_webhook VARCHAR(1024),
    users_usage BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_admins_username ON admins (username);

CREATE TABLE IF NOT EXISTS admin_usage_logs (
    id INTEGER NOT NULL PRIMARY KEY,
    admin_id INTEGER REFERENCES admins (id),
    used_traffic_at_reset BIGINT NOT NULL,
    reset_at DATETIME
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER NOT NULL PRIMARY KEY,
    username VARCHAR(34) COLLATE NOCASE,
    status VARCHAR(8) NOT NULL DEFAULT 'active',
    used_traffic BIGINT DEFAULT 0,
    data_limit BIGINT,
    data_limit_reset_strategy VARCHAR(8) NOT NULL DEFAULT 'no_reset',
    expire INTEGER,
    admin_id INTEGER REFERENCES admins (id),
    sub_revoked_at DATETIME,
    sub_updated_at DATETIME,
    sub_last_user_agent VARCHAR(512),
    created_at DATETIME,
    note VARCHAR(500),
    online_at DATETIME,
    on_hold_expire_duration BIGINT,
    on_hold_timeout DATETIME,
    auto_delete_in_days INTEGER,
    edit_at DATETIME,
    last_status_change DATETIME
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username);

CREATE TABLE IF NOT EXISTS next_plans (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id),
    data_limit BIGINT NOT NULL,
    expire INTEGER,
    add_remaining_traffic BOOLEAN NOT NULL DEFAULT 0,
    fire_on_either BOOLEAN NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS inbounds (
    id INTEGER NOT NULL PRIMARY KEY,
    tag VARCHAR(256) NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_inbounds_tag ON inbounds (tag);

CREATE TABLE IF NOT EXISTS user_templates (
    id INTEGER NOT NULL PRIMARY KEY,
    name VARCHAR(64) NOT NULL UNIQUE,
    data_limit BIGINT,
    expire_duration BIGINT,
    username_prefix VARCHAR(20),
    username_suffix VARCHAR(20)
);

CREATE TABLE IF NOT EXISTS user_usage_logs (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER REFERENCES users (id),
    used_traffic_at_reset BIGINT NOT NULL,
    reset_at DATETIME
);

CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER REFERENCES users (id),
    type VARCHAR(11) NOT NULL,
    settings JSON NOT NULL
);

CREATE TABLE IF NOT EXISTS exclude_inbounds_association (
    proxy_id INTEGER REFERENCES proxies (id),
    inbound_tag VARCHAR(256) REFERENCES inbounds (tag)
);

CREATE TABLE IF NOT EXISTS template_inbounds_association (
    user_template_id INTEGER REFERENCES user_templates (id),
    inbound_tag VARCHAR(256) REFERENCES inbounds (tag)
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER NOT NULL PRIMARY KEY,
    remark VARCHAR(256) NOT NULL,
    address VARCHAR(256) NOT NULL,
    port INTEGER,
    path VARCHAR(256),
    sni VARCHAR(1000),
    host VARCHAR(1000),
    security VARCHAR(15) NOT NULL DEFAULT 'inbound_default',
    alpn VARCHAR(14) NOT NULL DEFAULT 'none',
    fingerprint VARCHAR(10) NOT NULL DEFAULT 'none',
    inbound_tag VARCHAR(256) NOT NULL REFERENCES inbounds (tag),
    allowinsecure BOOLEAN,
    is_disabled BOOLEAN DEFAULT 0,
    mux_enable BOOLEAN NOT NULL DEFAULT 0,
    fragment_setting VARCHAR(100),
    noise_setting VARCHAR(2000),
    random_user_agent BOOLEAN NOT NULL DEFAULT 0,
    use_sni_as_host BOOLEAN NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS system (
    id INTEGER NOT NULL PRIMARY KEY,
    uplink BIGINT DEFAULT 0,
    downlink BIGINT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS jwt (
    id INTEGER NOT NULL PRIMARY KEY,
    secret_key VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS tls (
    id INTEGER NOT NULL PRIMARY KEY,
    key VARCHAR(4096) NOT NULL,
    certificate VARCHAR(2048) NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER NOT NULL PRIMARY KEY,
    name VARCHAR(256) COLLATE NOCASE UNIQUE,
    address VARCHAR(256) NOT NULL,
    port INTEGER NOT NULL,
    api_port INTEGER NOT NULL,
    xray_version VARCHAR(32),
    status VARCHAR(10) NOT NULL DEFAULT 'connecting',
    last_status_change DATETIME,
    message VARCHAR(1024),
    created_at DATETIME,
    uplink BIGINT DEFAULT 0,
    downlink BIGINT DEFAULT 0,
    usage_coefficient FLOAT NOT NULL DEFAULT 1.0
);

CREATE TABLE IF NOT EXISTS node_user_usages (
    id INTEGER NOT NULL PRIMARY KEY,
    created_at DATETIME NOT NULL,
    user_id INTEGER REFERENCES users (id),
    node_id INTEGER REFERENCES nodes (id),
    used_traffic BIGINT DEFAULT 0,
    UNIQUE (created_at, user_id, node_id)
);

CREATE TABLE IF NOT EXISTS node_usages (
    id INTEGER NOT NULL PRIMARY KEY,
    created_at DATETIME NOT NULL,
    node_id INTEGER REFERENCES nodes (id),
    uplink BIGINT DEFAULT 0,
    downlink BIGINT DEFAULT 0,
    UNIQUE (created_at, node_id)
);

CREATE TABLE IF NOT EXISTS notification_reminders (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER REFERENCES users (id),
    type VARCHAR(15) NOT NULL,
    threshold INTEGER,
    expires_at DATETIME,
    created_at DATETIME
);
