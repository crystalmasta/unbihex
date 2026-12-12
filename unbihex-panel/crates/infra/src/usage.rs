//! Daily traffic history on SQLite (`usage_daily`).

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::{DailyUsage, UsageRepo};
use panel_kernel::{AdminId, UserId};
use sqlx::SqlitePool;

pub struct SqliteUsage(pub SqlitePool);

#[derive(sqlx::FromRow)]
struct DayRow {
    day: i64,
    up: i64,
    down: i64,
}

fn to_daily(r: DayRow) -> DailyUsage {
    DailyUsage { day: r.day, up: u64::try_from(r.up).unwrap_or(0), down: u64::try_from(r.down).unwrap_or(0) }
}

/// A byte count as SQLite stores it (never above `i64::MAX`).
fn to_db(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[async_trait]
impl UsageRepo for SqliteUsage {
    async fn add(&self, node: i64, day: i64, items: &[(UserId, u64, u64)]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        for (user, up, down) in items {
            sqlx::query("INSERT INTO usage_daily (user_id, node_id, day, up, down) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, node_id, day) DO UPDATE SET up = up + excluded.up, down = down + excluded.down")
                .bind(user.0)
                .bind(node)
                .bind(day)
                .bind(to_db(*up))
                .bind(to_db(*down))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn user_daily(&self, user: UserId, from: i64, to: i64) -> Result<Vec<DailyUsage>> {
        let rows = sqlx::query_as::<_, DayRow>("SELECT day, SUM(up) AS up, SUM(down) AS down FROM usage_daily WHERE user_id = ? AND day >= ? AND day <= ? GROUP BY day ORDER BY day")
            .bind(user.0)
            .bind(from)
            .bind(to)
            .fetch_all(&self.0)
            .await?;
        Ok(rows.into_iter().map(to_daily).collect())
    }

    async fn total_daily(&self, owner: Option<AdminId>, from: i64, to: i64) -> Result<Vec<DailyUsage>> {
        let rows = sqlx::query_as::<_, DayRow>("SELECT day, SUM(up) AS up, SUM(down) AS down FROM usage_daily WHERE day >= ?1 AND day <= ?2 AND (?3 IS NULL OR user_id IN (SELECT id FROM users WHERE owner_id = ?3)) GROUP BY day ORDER BY day")
            .bind(from)
            .bind(to)
            .bind(owner.map(|a| a.0))
            .fetch_all(&self.0)
            .await?;
        Ok(rows.into_iter().map(to_daily).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn repo() -> SqliteUsage {
        SqliteUsage(crate::memory().await.unwrap())
    }

    #[tokio::test]
    async fn adds_up_per_day_and_sums() {
        let r = repo().await;
        r.add(0, 10, &[(UserId(1), 100, 1000), (UserId(2), 5, 50)]).await.unwrap();
        r.add(3, 10, &[(UserId(1), 1, 10)]).await.unwrap();
        r.add(0, 12, &[(UserId(1), 7, 70)]).await.unwrap();
        assert_eq!(
            r.user_daily(UserId(1), 0, 100).await.unwrap(),
            vec![DailyUsage { day: 10, up: 101, down: 1010 }, DailyUsage { day: 12, up: 7, down: 70 }]
        );
        assert_eq!(r.user_daily(UserId(1), 11, 12).await.unwrap(), vec![DailyUsage { day: 12, up: 7, down: 70 }]);
        assert_eq!(
            r.total_daily(None, 0, 100).await.unwrap(),
            vec![DailyUsage { day: 10, up: 106, down: 1060 }, DailyUsage { day: 12, up: 7, down: 70 }]
        );
        assert!(r.user_daily(UserId(3), 0, 100).await.unwrap().is_empty());
    }
}
