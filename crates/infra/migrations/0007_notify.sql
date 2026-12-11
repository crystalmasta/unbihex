-- Stage 6: webhooks and deliveries of notifications.

CREATE TABLE webhooks (
    id INTEGER NOT NULL PRIMARY KEY,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,          -- signs the body (HMAC-SHA256); shown to owners
    events TEXT NOT NULL,          -- JSON list of kinds or prefixes ending with '.'; empty: every event
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- One message to one place; retried with growing pauses until it goes or gives up.
CREATE TABLE deliveries (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    outbox_id INTEGER NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('webhook', 'telegram', 'discord')),
    target TEXT NOT NULL,          -- URL or Telegram chat id
    webhook_id INTEGER REFERENCES webhooks (id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    done_at INTEGER,               -- NULL: still to send
    ok INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX deliveries_due ON deliveries (next_at) WHERE done_at IS NULL;

INSERT INTO id_seq (name, next) VALUES ('webhooks', 1);

-- Notifications start from now: the history already in the outbox is not sent.
INSERT INTO outbox_cursors (consumer, last_id) SELECT 'notify', COALESCE(MAX(id), 0) FROM outbox;
