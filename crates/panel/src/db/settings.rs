//! Key-value settings (JSON values).

use sqlx::SqlitePool;

/// The value of `key`, if set.
pub async fn get(db: &SqlitePool, key: &str) -> sqlx::Result<Option<serde_json::Value>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?").bind(key).fetch_optional(db).await?;
    Ok(row.and_then(|(v,)| serde_json::from_str(&v).ok()))
}

/// Sets `key`, replacing any value.
pub async fn set(db: &SqlitePool, key: &str, value: &serde_json::Value) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value.to_string())
        .execute(db)
        .await?;
    Ok(())
}

/// The access-token key: made on first use (32 random bytes, hex) and kept.
pub async fn jwt_secret(db: &SqlitePool) -> anyhow::Result<String> {
    if let Some(serde_json::Value::String(s)) = get(db, "jwt_secret").await? {
        return Ok(s);
    }
    let key: String = (0..32).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    set(db, "jwt_secret", &serde_json::Value::String(key.clone())).await?;
    Ok(key)
}
