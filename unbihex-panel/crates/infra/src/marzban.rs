//! Reads a Marzban 0.8.x SQLite database (read-only) for the importer. Datetimes there are
//! naive UTC text (`YYYY-MM-DD HH:MM:SS[.ffffff]`); enums are stored by their names.

use std::collections::HashMap;
use std::str::FromStr;

use anyhow::{Context, Result};
use chrono::NaiveDateTime;
use panel_app::marzban::{MarzbanDump, MzAdmin, MzNextPlan, MzTemplate, MzUser};
use panel_kernel::UnixTime;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

/// A Marzban datetime as unix seconds; `None` when empty or not a datetime.
fn mz_time(s: Option<String>) -> Option<UnixTime> {
    let s = s?;
    let s = s.trim();
    let t = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").or_else(|_| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")).ok()?;
    Some(UnixTime(t.and_utc().timestamp()))
}

#[derive(sqlx::FromRow)]
struct AdminRow {
    id: i64,
    username: Option<String>,
    hashed_password: Option<String>,
    is_sudo: Option<bool>,
    telegram_id: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct UserRow {
    id: i64,
    username: Option<String>,
    status: String,
    used_traffic: Option<i64>,
    data_limit: Option<i64>,
    data_limit_reset_strategy: String,
    expire: Option<i64>,
    admin_id: Option<i64>,
    note: Option<String>,
    online_at: Option<String>,
    on_hold_expire_duration: Option<i64>,
    on_hold_timeout: Option<String>,
    auto_delete_in_days: Option<i64>,
    created_at: Option<String>,
    last_status_change: Option<String>,
    sub_revoked_at: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ProxyRow {
    user_id: i64,
    #[sqlx(rename = "type")]
    kind: String,
    settings: String,
}

#[derive(sqlx::FromRow)]
struct NextPlanRow {
    user_id: i64,
    data_limit: i64,
    expire: Option<i64>,
    add_remaining_traffic: bool,
}

#[derive(sqlx::FromRow)]
struct TemplateRow {
    name: String,
    data_limit: Option<i64>,
    expire_duration: Option<i64>,
}

async fn has_table(pool: &SqlitePool, name: &str) -> Result<bool> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_one(pool).await?;
    Ok(n > 0)
}

/// `SELECT id, username, hashed_password, is_sudo, telegram_id FROM admins ORDER BY id` as `AdminRow`.
async fn admin_rows(pool: &SqlitePool) -> Result<Vec<AdminRow>> {
    Ok(sqlx::query_as::<_, AdminRow>("SELECT id, username, hashed_password, is_sudo, telegram_id FROM admins ORDER BY id").fetch_all(pool).await?)
}

/// `SELECT id, username, status, used_traffic, data_limit, data_limit_reset_strategy, expire, admin_id, note,
/// online_at, on_hold_expire_duration, on_hold_timeout, auto_delete_in_days, created_at, last_status_change,
/// sub_revoked_at FROM users ORDER BY id` as `UserRow`.
async fn user_rows(pool: &SqlitePool) -> Result<Vec<UserRow>> {
    Ok(sqlx::query_as::<_, UserRow>(
        "SELECT id, username, status, used_traffic, data_limit, data_limit_reset_strategy, expire, admin_id, note, \
         online_at, on_hold_expire_duration, on_hold_timeout, auto_delete_in_days, created_at, last_status_change, \
         sub_revoked_at FROM users ORDER BY id",
    )
    .fetch_all(pool)
    .await?)
}

/// `SELECT user_id, COALESCE(SUM(used_traffic_at_reset), 0) FROM user_usage_logs WHERE user_id IS NOT NULL GROUP BY user_id`
/// as `(i64, i64)` with `query_as`.
async fn reset_sums(pool: &SqlitePool) -> Result<Vec<(i64, i64)>> {
    Ok(sqlx::query_as::<_, (i64, i64)>(
        "SELECT user_id, COALESCE(SUM(used_traffic_at_reset), 0) FROM user_usage_logs WHERE user_id IS NOT NULL GROUP BY user_id"
    ).fetch_all(pool).await?)
}

/// `SELECT user_id, type, settings FROM proxies WHERE user_id IS NOT NULL ORDER BY id` as `ProxyRow`.
async fn proxy_rows(pool: &SqlitePool) -> Result<Vec<ProxyRow>> {
    Ok(sqlx::query_as::<_, ProxyRow>("SELECT user_id, type, settings FROM proxies WHERE user_id IS NOT NULL ORDER BY id").fetch_all(pool).await?)
}

/// `SELECT user_id, data_limit, expire, add_remaining_traffic FROM next_plans ORDER BY id` as `NextPlanRow`.
async fn next_plan_rows(pool: &SqlitePool) -> Result<Vec<NextPlanRow>> {
    Ok(sqlx::query_as::<_, NextPlanRow>("SELECT user_id, data_limit, expire, add_remaining_traffic FROM next_plans ORDER BY id").fetch_all(pool).await?)
}

/// `SELECT name, data_limit, expire_duration FROM user_templates ORDER BY id` as `TemplateRow`.
async fn template_rows(pool: &SqlitePool) -> Result<Vec<TemplateRow>> {
    Ok(sqlx::query_as::<_, TemplateRow>("SELECT name, data_limit, expire_duration FROM user_templates ORDER BY id").fetch_all(pool).await?)
}

/// Everything the importer takes from the database at `path`, opened read-only.
pub async fn read_marzban(path: &str) -> Result<MarzbanDump> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{path}"))?.read_only(true);
    let pool = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await.with_context(|| format!("open {path}"))?;
    if !has_table(&pool, "users").await? || !has_table(&pool, "admins").await? {
        anyhow::bail!("{path} is not a Marzban database");
    }

    let admins = admin_rows(&pool)
        .await?
        .into_iter()
        .filter_map(|a| {
            Some(MzAdmin { id: a.id, username: a.username?, hashed_password: a.hashed_password.unwrap_or_default(), is_sudo: a.is_sudo.unwrap_or(false), telegram_id: a.telegram_id })
        })
        .collect();

    let mut proxies: HashMap<i64, Vec<(String, serde_json::Value)>> = HashMap::new();
    for p in proxy_rows(&pool).await? {
        let settings = serde_json::from_str(&p.settings).unwrap_or(serde_json::Value::Null);
        proxies.entry(p.user_id).or_default().push((p.kind, settings));
    }
    let resets: HashMap<i64, i64> = reset_sums(&pool).await?.into_iter().collect();
    let mut next: HashMap<i64, MzNextPlan> = HashMap::new();
    if has_table(&pool, "next_plans").await? {
        for n in next_plan_rows(&pool).await? {
            next.insert(n.user_id, MzNextPlan { data_limit: n.data_limit, expire: n.expire, add_remaining_traffic: n.add_remaining_traffic });
        }
    }

    let users = user_rows(&pool)
        .await?
        .into_iter()
        .filter_map(|u| {
            Some(MzUser {
                id: u.id,
                username: u.username?,
                status: u.status.to_ascii_lowercase(),
                used_traffic: u.used_traffic.unwrap_or(0),
                reset_traffic: resets.get(&u.id).copied().unwrap_or(0),
                data_limit: u.data_limit,
                reset_strategy: u.data_limit_reset_strategy.to_ascii_lowercase(),
                expire: u.expire,
                admin_id: u.admin_id,
                note: u.note,
                online_at: mz_time(u.online_at),
                on_hold_expire_duration: u.on_hold_expire_duration,
                on_hold_timeout: mz_time(u.on_hold_timeout),
                auto_delete_in_days: u.auto_delete_in_days,
                created_at: mz_time(u.created_at),
                last_status_change: mz_time(u.last_status_change),
                sub_revoked_at: mz_time(u.sub_revoked_at),
                proxies: proxies.remove(&u.id).unwrap_or_default(),
                next_plan: next.remove(&u.id),
            })
        })
        .collect();

    let templates = if has_table(&pool, "user_templates").await? {
        template_rows(&pool).await?.into_iter().map(|t| MzTemplate { name: t.name, data_limit: t.data_limit, expire_duration: t.expire_duration }).collect()
    } else {
        Vec::new()
    };
    let jwt_secret = if has_table(&pool, "jwt").await? {
        sqlx::query_scalar::<_, String>("SELECT secret_key FROM jwt ORDER BY id LIMIT 1").fetch_optional(&pool).await?
    } else {
        None
    };
    pool.close().await;
    Ok(MarzbanDump { admins, users, templates, jwt_secret })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marzban_times_are_utc_text() {
        assert_eq!(mz_time(Some("2024-02-29 12:00:00".into())), Some(UnixTime(1_709_208_000)));
        assert_eq!(mz_time(Some("2024-02-29 12:00:00.123456".into())), Some(UnixTime(1_709_208_000)));
        assert_eq!(mz_time(Some("2024-02-29T12:00:00".into())), Some(UnixTime(1_709_208_000)));
        assert_eq!(mz_time(Some("garbage".into())), None);
        assert_eq!(mz_time(None), None);
    }
}
