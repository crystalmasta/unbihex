use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use panel_app::ports::{Core, CoreInfo, CoreOnline, CoreTraffic, CoreUser, NodeConnector};
use panel_kernel::NodeId;
use panel_network::{InboundSpec, NodeSpec};
use panel_node_proto::tls::{Identity, client_config};
use panel_node_proto::{Keys, NodeInfo, TrafficRequest, TrafficResponse, WireInbound, WireOnline, WireUser};
use parking_lot::Mutex;
use serde::Serialize;
use serde::de::DeserializeOwned;

fn wire_user(u: &CoreUser) -> WireUser {
    WireUser { key: u.key.clone(), uuid: u.uuid.clone(), flow: u.flow.clone(), max_ips: u.max_ips, trojan: u.trojan.clone(), ss: u.ss.clone(), vmess: u.vmess.clone() }
}

/// A node's core over HTTPS.
pub struct RemoteCore {
    http: reqwest::Client,
    /// `https://address:port`.
    base: String,
    /// The last traffic batch handed to the panel: the next request acknowledges it.
    taken: AtomicU64,
}

impl RemoteCore {
    pub fn new(http: reqwest::Client, base: String, last_seq: u64) -> RemoteCore {
        RemoteCore { http, base, taken: AtomicU64::new(last_seq) }
    }

    /// Sends `body` as JSON with `method` to `path`; a non-2xx answer is an error with its status.
    async fn send(&self, method: reqwest::Method, path: &str, body: Option<&dyn erased::Body>) -> Result<reqwest::Response> {
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(b) = body {
            req = req.header("content-type", "application/json").body(b.json()?);
        }
        let resp = req.send().await.map_err(|e| anyhow!("node unreachable: {}", e.without_url()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("node answered {status}: {}", text.chars().take(200).collect::<String>());
        }
        Ok(resp)
    }

    async fn put<B: Serialize + Sync>(&self, path: &str, body: &B) -> Result<()> {
        self.send(reqwest::Method::PUT, path, Some(body)).await.map(drop)
    }

    async fn post<B: Serialize + Sync>(&self, path: &str, body: &B) -> Result<reqwest::Response> {
        self.send(reqwest::Method::POST, path, Some(body)).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(self.send(reqwest::Method::GET, path, None).await?.json().await?)
    }
}

/// `Serialize` behind a `dyn`, for [`RemoteCore::send`].
mod erased {
    pub trait Body: Sync {
        fn json(&self) -> anyhow::Result<String>;
    }
    impl<T: serde::Serialize + Sync> Body for T {
        fn json(&self) -> anyhow::Result<String> {
            Ok(serde_json::to_string(self)?)
        }
    }
}

#[async_trait]
impl Core for RemoteCore {
    /// `PUT /v1/inbounds` with every spec through `WireInbound::from`.
    async fn set_inbounds(&self, inbounds: &[InboundSpec]) -> Result<()> {
        let wire: Vec<WireInbound> = inbounds.iter().map(WireInbound::from).collect();
        self.put("/v1/inbounds", &wire).await
    }

    /// `PUT /v1/users` with every user through `wire_user`.
    async fn set_users(&self, users: &[CoreUser]) -> Result<()> {
        let wire: Vec<WireUser> = users.iter().map(wire_user).collect();
        self.put("/v1/users", &wire).await
    }

    /// `POST /v1/users` with `wire_user(user)`.
    async fn upsert_user(&self, user: &CoreUser) -> Result<()> {
        let wire = wire_user(user);
        self.post("/v1/users", &wire).await.map(drop)
    }

    /// `POST /v1/users/remove` with `Keys { keys: vec![key.to_owned()] }`.
    async fn remove_user(&self, key: &str) -> Result<()> {
        let body = Keys { keys: vec![key.to_owned()] };
        self.post("/v1/users/remove", &body).await.map(drop)
    }

    /// Acknowledges what was handed out before, then hands out every newer batch merged into
    /// one (`seq` the newest; 0 when there is none).
    async fn take_traffic(&self) -> Result<CoreTraffic> {
        let ack = self.taken.load(Ordering::SeqCst);
        let resp: TrafficResponse = self.post("/v1/traffic", &TrafficRequest { ack }).await?.json().await?;
        let mut out = CoreTraffic::default();
        for b in resp.batches.into_iter().filter(|b| b.seq > ack) {
            out.seq = out.seq.max(b.seq);
            out.items.extend(b.items);
        }
        if out.seq > ack {
            self.taken.store(out.seq, Ordering::SeqCst);
        }
        Ok(out)
    }

    /// `GET /v1/online` as `Vec<WireOnline>`, each into `CoreOnline { key, connections, ips }`.
    async fn online(&self) -> Result<Vec<CoreOnline>> {
        let wire: Vec<WireOnline> = self.get("/v1/online").await?;
        let out: Vec<CoreOnline> = wire.into_iter().map(|w| CoreOnline {
            key: w.key,
            connections: w.connections,
            ips: w.ips,
        }).collect();
        Ok(out)
    }

    /// `GET /v1/info` as `NodeInfo` into `CoreInfo` field by field (`api`, `inbounds`, `users` left out).
    async fn info(&self) -> Result<CoreInfo> {
        let i: NodeInfo = self.get("/v1/info").await?;
        Ok(CoreInfo {
            version: i.version,
            uptime_secs: i.uptime_secs,
            cpu_percent: i.cpu_percent,
            mem_used: i.mem_used,
            mem_total: i.mem_total,
            net_rx: i.net_rx,
            net_tx: i.net_tx,
        })
    }
}

/// A link: the base URL and fingerprint it was made for, and the core.
type Link = (String, String, Arc<RemoteCore>);

/// Links to nodes, one per node while its address and fingerprint stay the same.
pub struct HttpConnector {
    panel: Identity,
    links: Mutex<HashMap<NodeId, Link>>,
}

impl HttpConnector {
    pub fn new(panel: Identity) -> HttpConnector {
        HttpConnector { panel, links: Mutex::new(HashMap::new()) }
    }
}

impl NodeConnector for HttpConnector {
    fn connect(&self, id: NodeId, spec: &NodeSpec, last_seq: u64) -> Result<Arc<dyn Core>> {
        let base = format!("https://{}:{}", spec.address, spec.api_port);
        let mut links = self.links.lock();
        if let Some((b, fp, core)) = links.get(&id)
            && *b == base
            && *fp == spec.cert_sha256
        {
            return Ok(core.clone());
        }
        let tls = client_config(&self.panel, &spec.cert_sha256)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let core = Arc::new(RemoteCore::new(http, base.clone(), last_seq));
        links.insert(id, (base, spec.cert_sha256.clone(), core.clone()));
        Ok(core)
    }

    fn panel_fingerprint(&self) -> String {
        self.panel.fingerprint()
    }
}
