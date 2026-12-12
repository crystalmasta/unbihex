//! Infrastructure: the ports of `panel-app` on SQLite (WAL), bcrypt, HS256 JWT, the system
//! clock and the OS random source. Repositories store an aggregate together with its event
//! envelopes (audit log and outbox) in one transaction.

mod access;
mod admins;
mod audit;
mod deliveries;
mod hosts;
mod inbounds;
mod keys;
mod legacy;
mod marzban;
mod metrics;
mod nodes;
mod outbox;
mod plans;
mod sessions;
mod settings;
mod sender;
mod usage;
mod users;
mod webhooks;

use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use panel_app::events::{Envelope, audit_record};
use panel_app::ports::{AccessClaims, PasswordHasher, TokenService};
use panel_iam::{PasswordHash, PlainPassword, Role};
use panel_kernel::{AdminId, Clock, Random, UnixTime};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{SqliteConnection, SqlitePool};

pub use access::SqliteAccess;
pub use admins::SqliteAdmins;
pub use audit::SqliteAudit;
pub use deliveries::SqliteDeliveries;
pub use hosts::SqliteHosts;
pub use inbounds::SqliteInbounds;
pub use keys::{TelegramAlerts, X25519Keys};
pub use legacy::SqliteLegacy;
pub use marzban::read_marzban;
pub use metrics::SqliteMetrics;
pub use nodes::SqliteNodes;
pub use outbox::SqliteOutbox;
pub use plans::SqlitePlans;
pub use sessions::SqliteSessions;
pub use settings::SqliteSettings;
pub use sender::HttpSender;
pub use usage::SqliteUsage;
pub use users::SqliteUsers;
pub use webhooks::SqliteWebhooks;

/// Opens (creating when missing) and migrates the database.
pub async fn open(url: &str) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(url)?.journal_mode(SqliteJournalMode::Wal).foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// A fresh in-memory database shared by the pool's connections (tests).
pub async fn memory() -> anyhow::Result<SqlitePool> {
    let url = format!("sqlite:file:mem{}?mode=memory&cache=shared", rand::random::<u64>());
    let opts = SqliteConnectOptions::from_str(&url)?.foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(4).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Every repository on one pool.
pub struct Repos {
    pub admins: Arc<SqliteAdmins>,
    pub sessions: Arc<SqliteSessions>,
    pub plans: Arc<SqlitePlans>,
    pub users: Arc<SqliteUsers>,
    pub audit: Arc<SqliteAudit>,
    pub inbounds: Arc<SqliteInbounds>,
    pub hosts: Arc<SqliteHosts>,
    pub outbox: Arc<SqliteOutbox>,
    pub access: Arc<SqliteAccess>,
    pub settings: Arc<SqliteSettings>,
    pub usage: Arc<SqliteUsage>,
    pub webhooks: Arc<SqliteWebhooks>,
    pub deliveries: Arc<SqliteDeliveries>,
    pub nodes: Arc<SqliteNodes>,
    pub legacy: Arc<SqliteLegacy>,
    pub metrics: Arc<SqliteMetrics>,
}

impl Repos {
    pub fn new(pool: &SqlitePool) -> Repos {
        Repos {
            admins: Arc::new(SqliteAdmins(pool.clone())),
            sessions: Arc::new(SqliteSessions(pool.clone())),
            plans: Arc::new(SqlitePlans(pool.clone())),
            users: Arc::new(SqliteUsers(pool.clone())),
            audit: Arc::new(SqliteAudit(pool.clone())),
            inbounds: Arc::new(SqliteInbounds(pool.clone())),
            hosts: Arc::new(SqliteHosts(pool.clone())),
            outbox: Arc::new(SqliteOutbox(pool.clone())),
            access: Arc::new(SqliteAccess(pool.clone())),
            settings: Arc::new(SqliteSettings(pool.clone())),
            usage: Arc::new(SqliteUsage(pool.clone())),
            webhooks: Arc::new(SqliteWebhooks(pool.clone())),
            deliveries: Arc::new(SqliteDeliveries(pool.clone())),
            nodes: Arc::new(SqliteNodes(pool.clone())),
            legacy: Arc::new(SqliteLegacy(pool.clone())),
            metrics: Arc::new(SqliteMetrics(pool.clone())),
        }
    }
}

/// The next id of sequence `name` (`admins`, `plans`, `users`, `user_plans`); never the same
/// twice, even when the aggregate is never saved.
pub(crate) async fn next_id(pool: &SqlitePool, name: &str) -> anyhow::Result<i64> {
    let id: i64 = sqlx::query_scalar("UPDATE id_seq SET next = next + 1 WHERE name = ? RETURNING next - 1")
        .bind(name)
        .fetch_one(pool)
        .await
        .with_context(|| format!("next id of {name}"))?;
    Ok(id)
}

/// Writes the envelopes inside the caller's transaction: an audit line for events the audit
/// projection records, and an outbox row for every event.
pub(crate) async fn write_events(tx: &mut SqliteConnection, events: &[Envelope]) -> anyhow::Result<()> {
    for e in events {
        if let Some(r) = audit_record(&e.event) {
            sqlx::query("INSERT INTO audit_log (at, admin_id, admin_username, action, target, details, ip) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(e.at.secs())
                .bind(e.actor.map(|a| a.0))
                .bind(&e.actor_name)
                .bind(r.action)
                .bind(&r.target)
                .bind(r.details.as_ref().map(|d| d.to_string()))
                .bind(&e.ip)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO outbox (at, kind, payload, user_id) VALUES (?, ?, ?, ?)")
            .bind(e.at.secs())
            .bind(e.kind())
            .bind(e.payload().to_string())
            .bind(e.user().map(|u| u.0))
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

/// The HS256 key of access tokens: setting `jwt_secret`, made once.
pub async fn jwt_secret(pool: &SqlitePool) -> anyhow::Result<String> {
    if let Some(v) = sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = 'jwt_secret'").fetch_optional(pool).await? {
        return Ok(serde_json::from_str(&v)?);
    }
    let secret: String = rand::random::<[u8; 32]>().iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query("INSERT OR IGNORE INTO settings (key, value) VALUES ('jwt_secret', ?)")
        .bind(serde_json::to_string(&secret)?)
        .execute(pool)
        .await?;
    let stored: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'jwt_secret'").fetch_one(pool).await?;
    Ok(serde_json::from_str(&stored)?)
}

/// A consistent copy of the whole database at `path` (`VACUUM INTO`), safe while the panel
/// runs. The file must not exist yet. It holds every secret of the panel: keep it like the
/// database itself.
pub async fn backup_to(pool: &SqlitePool, path: &std::path::Path) -> anyhow::Result<()> {
    if path.exists() {
        anyhow::bail!("{} exists", path.display());
    }
    let p = path.to_str().context("backup path is not UTF-8")?;
    sqlx::query("VACUUM INTO ?").bind(p).execute(pool).await.with_context(|| format!("backup to {p}"))?;
    // An in-memory database "succeeds" without writing anything: never report that as a backup.
    if !path.exists() {
        anyhow::bail!("the backup {p} was not written");
    }
    Ok(())
}

/// Keeps the newest `keep` files named `panel-*.sqlite3` in `dir`; returns how many were removed.
pub fn prune_backups(dir: &std::path::Path, keep: usize) -> anyhow::Result<usize> {
    let mut files: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("panel-") && n.ends_with(".sqlite3")))
        .collect();
    files.sort();
    let extra = files.len().saturating_sub(keep);
    for f in &files[..extra] {
        std::fs::remove_file(f)?;
    }
    Ok(extra)
}

/// The panel's certificate for nodes: setting `node_client` (`{cert, key}` in base64 DER),
/// made once. Its fingerprint goes into `NODE_PANEL_CERT_SHA256` of every node.
pub async fn node_identity(pool: &SqlitePool) -> anyhow::Result<panel_node_proto::tls::Identity> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    let read = |v: &str| -> anyhow::Result<panel_node_proto::tls::Identity> {
        let j: serde_json::Value = serde_json::from_str(v)?;
        let field = |k: &str| STANDARD.decode(j[k].as_str().unwrap_or_default()).with_context(|| format!("node_client.{k}"));
        Ok(panel_node_proto::tls::Identity { cert_der: field("cert")?, key_der: field("key")? })
    };
    if let Some(v) = sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = 'node_client'").fetch_optional(pool).await? {
        return read(&v);
    }
    let id = panel_node_proto::tls::Identity::generate("unbihex-panel")?;
    let v = serde_json::json!({ "cert": STANDARD.encode(&id.cert_der), "key": STANDARD.encode(&id.key_der) }).to_string();
    sqlx::query("INSERT OR IGNORE INTO settings (key, value) VALUES ('node_client', ?)").bind(v).execute(pool).await?;
    let stored: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'node_client'").fetch_one(pool).await?;
    read(&stored)
}

/// bcrypt, cost 12 (Marzban's hashes verify as they are), off the async threads.
pub struct BcryptHasher;

#[async_trait]
impl PasswordHasher for BcryptHasher {
    async fn hash(&self, password: &PlainPassword) -> anyhow::Result<PasswordHash> {
        let p = password.expose().to_owned();
        let h = tokio::task::spawn_blocking(move || bcrypt::hash(p, 12)).await??;
        Ok(PasswordHash(h))
    }

    async fn verify(&self, password: &str, hash: &PasswordHash) -> bool {
        let (p, h) = (password.to_owned(), hash.0.clone());
        tokio::task::spawn_blocking(move || bcrypt::verify(p, &h).unwrap_or(false)).await.unwrap_or(false)
    }
}

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: i64,
    sid: String,
    role: String,
    iat: i64,
    exp: i64,
}

/// HS256 access tokens.
pub struct JwtTokens {
    secret: String,
}

impl JwtTokens {
    pub fn new(secret: String) -> Self {
        JwtTokens { secret }
    }
}

impl TokenService for JwtTokens {
    fn issue(&self, c: &AccessClaims, now: UnixTime, ttl_secs: i64) -> anyhow::Result<String> {
        let claims = Claims { sub: c.admin.0, sid: c.session.clone(), role: c.role.as_str().into(), iat: now.secs(), exp: now.secs() + ttl_secs };
        let key = jsonwebtoken::EncodingKey::from_secret(self.secret.as_bytes());
        Ok(jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key)?)
    }

    fn verify(&self, token: &str, now: UnixTime) -> Option<AccessClaims> {
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
        v.validate_exp = false;
        v.required_spec_claims.clear();
        let key = jsonwebtoken::DecodingKey::from_secret(self.secret.as_bytes());
        let c = jsonwebtoken::decode::<Claims>(token, &key, &v).ok()?.claims;
        if c.exp <= now.secs() {
            return None;
        }
        Some(AccessClaims { admin: AdminId(c.sub), session: c.sid, role: Role::parse(&c.role)? })
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        UnixTime(secs)
    }
}

/// The operating system's random source.
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&self, buf: &mut [u8]) {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_tokens_round_trip_and_expire() {
        let t = JwtTokens::new("k".into());
        let c = AccessClaims { admin: AdminId(3), session: "s".into(), role: Role::Admin };
        let tok = t.issue(&c, UnixTime(100), 60).unwrap();
        assert_eq!(t.verify(&tok, UnixTime(159)), Some(c));
        assert_eq!(t.verify(&tok, UnixTime(160)), None);
        assert_eq!(JwtTokens::new("other".into()).verify(&tok, UnixTime(100)), None);
    }

    #[tokio::test]
    async fn backups_copy_the_database_and_old_ones_go() {
        let dir = std::env::temp_dir().join(format!("panel-backup-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let pool = open(&format!("sqlite://{}?mode=rwc", dir.join("live.db").display())).await.unwrap();
        sqlx::query("INSERT INTO settings (key, value) VALUES ('probe', '1')").execute(&pool).await.unwrap();
        let first = dir.join("panel-20270101-000000.sqlite3");
        backup_to(&pool, &first).await.unwrap();
        assert!(first.exists(), "{} {:?}", first.display(), std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>());
        assert!(backup_to(&pool, &first).await.is_err(), "never overwritten");
        let bytes = std::fs::read(&first).unwrap();
        assert!(bytes.starts_with(b"SQLite format 3\0"), "a whole database");
        assert!(bytes.windows(5).any(|w| w == b"probe"), "with the data");
        backup_to(&pool, &dir.join("panel-20270102-000000.sqlite3")).await.unwrap();
        backup_to(&pool, &dir.join("panel-20270103-000000.sqlite3")).await.unwrap();
        assert_eq!(prune_backups(&dir, 2).unwrap(), 1);
        assert!(!first.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Migration 12 rebuilds `inbounds`; the hosts of existing inbounds must survive it.
    #[tokio::test]
    async fn the_inbounds_rebuild_keeps_hosts() {
        use sqlx::migrate::Migrator;
        let url = format!("sqlite:file:mig{}?mode=memory&cache=shared", rand::random::<u64>());
        let opts = SqliteConnectOptions::from_str(&url).unwrap().foreign_keys(true);
        let pool = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await.unwrap();
        let mut m: Migrator = sqlx::migrate!("./migrations");
        let all = m.migrations.to_vec();
        m.migrations = std::borrow::Cow::Owned(all.iter().filter(|x| x.version < 12).cloned().collect());
        m.run(&pool).await.unwrap();
        sqlx::query("INSERT INTO inbounds (id, tag, listen, port, security, tls_certificate_file, tls_key_file, enabled, created_at, updated_at) VALUES (1, 'a', '0.0.0.0', 443, 'tls', 'c', 'k', 1, 0, 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO hosts (id, inbound_id, remark, address, enabled, created_at, updated_at) VALUES (5, 1, 'h', 'x.example', 1, 0, 0)").execute(&pool).await.unwrap();
        m.migrations = std::borrow::Cow::Owned(all);
        m.run(&pool).await.unwrap();
        let hosts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts WHERE inbound_id = 1").fetch_one(&pool).await.unwrap();
        assert_eq!(hosts, 1);
        sqlx::query("DELETE FROM inbounds WHERE id = 1").execute(&pool).await.unwrap();
        let hosts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hosts").fetch_one(&pool).await.unwrap();
        assert_eq!(hosts, 0, "the cascade still works on the new table");
    }

    #[tokio::test]
    async fn ids_never_repeat() {
        let pool = memory().await.unwrap();
        let a = next_id(&pool, "users").await.unwrap();
        let b = next_id(&pool, "users").await.unwrap();
        assert_eq!((a, b), (1, 2));
    }

    #[tokio::test]
    async fn passwords_hash_and_verify() {
        let h = BcryptHasher.hash(&PlainPassword::new("rootpass1").unwrap()).await.unwrap();
        assert!(h.0.starts_with("$2b$12$"));
        assert!(BcryptHasher.verify("rootpass1", &h).await);
        assert!(!BcryptHasher.verify("nope", &h).await);
    }
}
