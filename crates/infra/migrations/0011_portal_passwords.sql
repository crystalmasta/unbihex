-- Users may log into the portal with a password (bcrypt), when the owner allows it.
CREATE TABLE portal_passwords (
    user_id INTEGER NOT NULL PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
