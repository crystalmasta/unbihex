-- Stage 8: users imported from Marzban may use their Marzban subscription links until a
-- link is reissued here.
CREATE TABLE marzban_users (
    user_id INTEGER NOT NULL PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    sub_revoked_at INTEGER         -- Marzban links made before this were revoked there
);
