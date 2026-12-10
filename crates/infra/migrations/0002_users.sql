-- Stage 2: plans, users, their protocol credentials and plan queues.
-- Times are unix seconds, traffic is bytes, durations are seconds unless named *_days.

CREATE TABLE plans (
    id INTEGER NOT NULL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    data_limit INTEGER,            -- NULL: unlimited
    duration_days INTEGER,         -- NULL: never expires
    reset_strategy TEXT NOT NULL DEFAULT 'no_reset'
        CHECK (reset_strategy IN ('no_reset', 'day', 'week', 'month', 'year')),
    device_limit INTEGER,
    ip_limit INTEGER,
    note TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Plans a reseller may use; an admin without rows may use every plan.
CREATE TABLE admin_plans (
    admin_id INTEGER NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    plan_id INTEGER NOT NULL REFERENCES plans (id) ON DELETE CASCADE,
    PRIMARY KEY (admin_id, plan_id)
);

CREATE TABLE users (
    id INTEGER NOT NULL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    owner_id INTEGER REFERENCES admins (id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'limited', 'expired', 'on_hold')),
    plan_id INTEGER REFERENCES plans (id) ON DELETE SET NULL,
    data_limit INTEGER,            -- NULL: unlimited
    reset_strategy TEXT NOT NULL DEFAULT 'no_reset'
        CHECK (reset_strategy IN ('no_reset', 'day', 'week', 'month', 'year')),
    expire_at INTEGER,             -- NULL: never
    on_hold_duration INTEGER,      -- on_hold: seconds of validity counted from the start
    on_hold_until INTEGER,         -- on_hold: starts by itself at this time if still waiting
    device_limit INTEGER,
    ip_limit INTEGER,
    note TEXT,
    used_traffic INTEGER NOT NULL DEFAULT 0,      -- since the last reset
    lifetime_traffic INTEGER NOT NULL DEFAULT 0,
    traffic_reset_at INTEGER NOT NULL,            -- last reset (creation at first)
    online_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX users_owner ON users (owner_id);
CREATE INDEX users_status ON users (status);
CREATE INDEX users_expire ON users (expire_at);

-- One row per protocol; revoking replaces the rows.
CREATE TABLE user_credentials (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (protocol IN ('vless', 'vmess', 'trojan', 'shadowsocks')),
    secret TEXT NOT NULL,          -- uuid (vless, vmess), password (trojan), base64 key (shadowsocks)
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, protocol)
);
CREATE UNIQUE INDEX user_credentials_secret ON user_credentials (protocol, secret);

-- Plans applied one after another when the current one runs out.
CREATE TABLE user_plans (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    plan_id INTEGER NOT NULL REFERENCES plans (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    carry_over INTEGER NOT NULL DEFAULT 0,        -- add the unused traffic of the old plan
    created_at INTEGER NOT NULL
);
CREATE INDEX user_plans_user ON user_plans (user_id, position);
