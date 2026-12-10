-- Stage 2.5: ids handed out before an aggregate is saved, and the outbox of domain events.

CREATE TABLE id_seq (
    name TEXT NOT NULL PRIMARY KEY,
    next INTEGER NOT NULL
);
INSERT INTO id_seq (name, next) SELECT 'admins', COALESCE(MAX(id), 0) + 1 FROM admins;
INSERT INTO id_seq (name, next) SELECT 'plans', COALESCE(MAX(id), 0) + 1 FROM plans;
INSERT INTO id_seq (name, next) SELECT 'users', COALESCE(MAX(id), 0) + 1 FROM users;
INSERT INTO id_seq (name, next) SELECT 'user_plans', COALESCE(MAX(id), 0) + 1 FROM user_plans;

-- Every domain event, for the core sync (stage 3) and notifications (stage 6).
CREATE TABLE outbox (
    id INTEGER NOT NULL PRIMARY KEY,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,         -- JSON
    published_at INTEGER
);
CREATE INDEX outbox_unpublished ON outbox (published_at, id);
