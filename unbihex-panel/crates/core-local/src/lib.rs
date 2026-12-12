//! The core inside the panel's process (`LocalCore`): an unbihex-engine instance with the
//! `server` feature (SPEC §16.4 of the engine), driven through the app's `Core` port. Inbounds
//! of the panel become VLESS inbounds of the engine; users go into its live user table.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::ports::{Core, CoreOnline, CoreTraffic, CoreUser};
use panel_network::{InboundSpec, Security};
use tokio::sync::Mutex;
use unbihex_engine::config::VlessInboundConfig;
use unbihex_engine::inbound::users::UserSpec;
use unbihex_engine::{Config, Instance, PlatformHooks};

/// The engine and the inbound specs it runs now.
pub struct LocalCore {
    instance: Mutex<Option<Instance>>,
    /// Serialises inbound changes; the specs last applied, by tag.
    applied: Mutex<HashMap<String, InboundSpec>>,
}

/// The engine's config of a panel inbound.
pub fn vless_config(spec: &InboundSpec) -> Result<VlessInboundConfig> {
    let ip: IpAddr = spec.listen.parse().context("listen address")?;
    let mut v = serde_json::json!({ "tag": spec.tag, "protocol": spec.protocol.as_str(), "listen": SocketAddr::new(ip, spec.port).to_string() });
    match &spec.security {
        Security::Reality(r) => {
            v["reality"] = serde_json::json!({
                "dest": r.dest, "server_names": r.server_names, "private_key": r.private_key, "short_ids": r.short_ids
            });
        }
        Security::Shadowsocks(s) => {
            v["server_key"] = serde_json::json!(s.server_key);
        }
        Security::Tls(t) => {
            v["tls"] = serde_json::json!({ "certificate_file": t.certificate_file, "key_file": t.key_file });
        }
    }
    Ok(serde_json::from_value(v)?)
}

fn user_spec(u: &CoreUser) -> UserSpec {
    UserSpec { key: u.key.clone(), id: u.uuid.clone(), flow: u.flow.clone(), max_ips: u.max_ips, trojan: u.trojan.clone(), ss: u.ss.clone(), vmess: u.vmess.clone() }
}

impl LocalCore {
    /// Starts an engine with no inbounds and a direct outbound: the panel adds the rest.
    pub async fn start() -> Result<LocalCore> {
        let cfg = Config::from_json(r#"{"inbounds": [], "outbounds": [{"type": "direct", "tag": "direct"}]}"#)?;
        let instance = Instance::start(cfg, PlatformHooks::default()).await?;
        Ok(LocalCore { instance: Mutex::new(Some(instance)), applied: Mutex::new(HashMap::new()) })
    }

    /// Stops every inbound; later calls fail.
    pub async fn shutdown(&self) {
        if let Some(i) = self.instance.lock().await.take() {
            i.shutdown().await;
        }
    }

    /// The running tags (for tests and status pages).
    pub async fn inbound_tags(&self) -> Vec<String> {
        self.instance.lock().await.as_ref().map(|i| i.inbound_tags()).unwrap_or_default()
    }
}

impl LocalCore {
    /// Runs `f` on the running engine.
    async fn with<T>(&self, f: impl FnOnce(&Instance) -> T) -> Result<T> {
        let guard = self.instance.lock().await;
        Ok(f(guard.as_ref().context("the core is stopped")?))
    }
}

#[async_trait]
impl Core for LocalCore {
    async fn set_inbounds(&self, inbounds: &[InboundSpec]) -> Result<()> {
        let mut applied = self.applied.lock().await;
        let guard = self.instance.lock().await;
        let instance = guard.as_ref().context("the core is stopped")?;
        // Stop what is gone or changed (a change restarts the inbound on its new settings).
        let stale: Vec<String> = applied.iter().filter(|(tag, spec)| !inbounds.iter().any(|n| &n.tag == *tag && n == *spec)).map(|(t, _)| t.clone()).collect();
        for tag in stale {
            instance.remove_inbound(&tag);
            applied.remove(&tag);
            tracing::info!(tag, "inbound stopped");
        }
        let mut failed = Vec::new();
        for spec in inbounds {
            if applied.get(&spec.tag) == Some(spec) {
                continue;
            }
            match vless_config(spec) {
                Ok(cfg) => match instance.add_inbound(cfg).await {
                    Ok(()) => {
                        tracing::info!(tag = spec.tag, port = spec.port, "inbound started");
                        applied.insert(spec.tag.clone(), spec.clone());
                    }
                    Err(e) => failed.push(format!("{}: {e}", spec.tag)),
                },
                Err(e) => failed.push(format!("{}: {e:#}", spec.tag)),
            }
        }
        // One bad inbound (a busy port) does not stop the others.
        if failed.is_empty() { Ok(()) } else { anyhow::bail!("inbounds not started: {}", failed.join("; ")) }
    }

    async fn set_users(&self, users: &[CoreUser]) -> Result<()> {
        let specs: Vec<UserSpec> = users.iter().map(user_spec).collect();
        Ok(self.with(|i| i.users().replace(&specs)).await??)
    }

    async fn upsert_user(&self, user: &CoreUser) -> Result<()> {
        Ok(self.with(|i| i.users().upsert(user_spec(user))).await??)
    }

    async fn remove_user(&self, key: &str) -> Result<()> {
        self.with(|i| i.users().remove(key)).await?;
        Ok(())
    }

    async fn take_traffic(&self) -> Result<CoreTraffic> {
        let b = self.with(|i| i.users().take_traffic()).await?;
        Ok(CoreTraffic { seq: b.seq, items: b.items.into_iter().map(|t| (t.key, t.up, t.down)).collect() })
    }

    async fn online(&self) -> Result<Vec<CoreOnline>> {
        let o = self.with(|i| i.users().online()).await?;
        Ok(o.into_iter().map(|u| CoreOnline { key: u.key, connections: u.connections, ips: u.ips.iter().map(|ip| ip.to_string()).collect() }).collect())
    }
}

#[cfg(test)]
mod tests {
    use panel_network::{Reality, Tls};

    use super::*;

    const KEY: &str = "SMBvXvMa7ntWVnDvL6YhSs9jK1SxzXAsBdW7Ds0O3Hk";

    #[test]
    fn panel_inbounds_become_engine_configs() {
        let reality = InboundSpec {
            protocol: panel_network::InboundProtocol::Vless,
            tag: "r".into(),
            listen: "::".into(),
            port: 443,
            security: Security::Reality(Reality {
                dest: "www.example.com:443".into(),
                server_names: vec!["www.example.com".into()],
                private_key: KEY.into(),
                public_key: KEY.into(),
                short_ids: vec!["".into()],
            }),
            enabled: true,
        };
        let c = vless_config(&reality).unwrap();
        assert_eq!((c.tag.as_str(), c.listen.to_string().as_str()), ("r", "[::]:443"));
        assert!(c.reality.is_some() && c.tls.is_none() && c.users.is_empty());

        let tls = InboundSpec { listen: "0.0.0.0".into(), security: Security::Tls(Tls { certificate_file: "c.pem".into(), key_file: "k.pem".into() }), ..reality };
        let c = vless_config(&tls).unwrap();
        assert!(c.tls.is_some() && c.reality.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_empty_core_starts_and_takes_users() {
        let core = LocalCore::start().await.unwrap();
        let u = CoreUser { key: "7".into(), uuid: "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6".into(), flow: String::new(), max_ips: None, trojan: Some("tpass".into()), ss: None, vmess: None };
        core.set_users(std::slice::from_ref(&u)).await.unwrap();
        core.remove_user("7").await.unwrap();
        core.remove_user("unknown").await.unwrap();
        assert_eq!(core.take_traffic().await.unwrap().seq, 1);
        assert!(core.inbound_tags().await.is_empty());
        core.shutdown().await;
        assert!(core.upsert_user(&u).await.is_err(), "stopped");
    }
}
