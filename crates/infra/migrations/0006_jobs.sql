-- Stage 5: scheduled resets, auto-delete, reminders, daily usage.

ALTER TABLE users ADD COLUMN auto_delete_days INTEGER;            -- NULL: never
ALTER TABLE users ADD COLUMN status_at INTEGER NOT NULL DEFAULT 0; -- when the status last changed
ALTER TABLE users ADD COLUMN next_reset_at INTEGER;               -- derived: the next scheduled reset
ALTER TABLE users ADD COLUMN delete_at INTEGER;                   -- derived: when auto-delete is due
UPDATE users SET status_at = updated_at;
CREATE INDEX users_next_reset ON users (next_reset_at) WHERE next_reset_at IS NOT NULL;
CREATE INDEX users_delete ON users (delete_at) WHERE delete_at IS NOT NULL;

-- Reminders sent whose condition still holds; the user aggregate keeps them.
CREATE TABLE user_reminders (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('usage', 'expiry')),
    threshold INTEGER NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind)
);

-- Traffic per user and UTC day (day = unix seconds / 86400). Kept after a user is deleted, so
-- panel totals stay right; node 0 is the local core.
CREATE TABLE usage_daily (
    user_id INTEGER NOT NULL,
    node_id INTEGER NOT NULL DEFAULT 0,
    day INTEGER NOT NULL,
    up INTEGER NOT NULL DEFAULT 0,
    down INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, node_id, day)
);
CREATE INDEX usage_daily_day ON usage_daily (day);
