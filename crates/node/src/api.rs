use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use panel_app::ports::{Core, CoreUser};
use panel_core_local::LocalCore;
use panel_node_proto::{API_VERSION, Keys, NodeInfo, TrafficRequest, TrafficResponse, WireBatch, WireInbound, WireOnline, WireUser};
use tokio::sync::Mutex;

/// Batches kept for the panel at most; older ones are merged into one.
const MAX_BATCHES: usize = 1000;

pub struct NodeState {
    pub core: LocalCore,
    started: Instant,
    /// Traffic the panel has not acknowledged yet, oldest first.
    batches: Mutex<Vec<WireBatch>>,
    /// Users the core has now (for `info`).
    users: Mutex<usize>,
    sys: Mutex<sysinfo::System>,
    nets: Mutex<sysinfo::Networks>,
}

impl NodeState {
    pub fn new(core: LocalCore) -> NodeState {
        NodeState {
            core,
            started: Instant::now(),
            batches: Mutex::new(Vec::new()),
            users: Mutex::new(0),
            sys: Mutex::new(sysinfo::System::new()),
            nets: Mutex::new(sysinfo::Networks::new_with_refreshed_list()),
        }
    }
}

pub type Shared = Arc<NodeState>;

/// An error as the panel sees it: 400 with the text (the panel shows it to the owner).
pub struct ApiError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, format!("{:#}", self.0)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/v1/inbounds", put(set_inbounds))
        .route("/v1/users", put(set_users).post(upsert_user))
        .route("/v1/users/remove", post(remove_users))
        .route("/v1/traffic", post(traffic))
        .route("/v1/online", get(online))
        .route("/v1/info", get(info))
        .with_state(state)
}

fn core_user(w: WireUser) -> CoreUser {
    CoreUser { key: w.key, uuid: w.uuid, flow: w.flow, max_ips: w.max_ips, trojan: w.trojan, ss: w.ss, vmess: w.vmess }
}

/// Sequence numbers only grow, also across restarts: the clock in milliseconds, or one more
/// than the last when the clock is behind.
fn next_seq(last: u64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0);
    now.max(last.saturating_add(1))
}

/// Every spec through `WireInbound::to_spec()?` (a bad one fails the whole request), then
/// `s.core.set_inbounds(&specs).await?`; 204.
async fn set_inbounds(State(s): State<Shared>, Json(inbounds): Json<Vec<WireInbound>>) -> ApiResult<StatusCode> {
    let specs = inbounds.iter().map(|w| w.to_spec()).collect::<anyhow::Result<Vec<_>>>()?;
    s.core.set_inbounds(&specs).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every user through `core_user`, `s.core.set_users(&users).await?`, then `*s.users.lock().await = users.len()`; 204.
async fn set_users(State(s): State<Shared>, Json(users): Json<Vec<WireUser>>) -> ApiResult<StatusCode> {
    let users: Vec<CoreUser> = users.into_iter().map(core_user).collect();
    s.core.set_users(&users).await?;
    *s.users.lock().await = users.len();
    Ok(StatusCode::NO_CONTENT)
}

/// `s.core.upsert_user(&core_user(user)).await?`; 204.
async fn upsert_user(State(s): State<Shared>, Json(user): Json<WireUser>) -> ApiResult<StatusCode> {
    s.core.upsert_user(&core_user(user)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `s.core.remove_user(key).await?` for every key of `keys.keys`; 204.
async fn remove_users(State(s): State<Shared>, Json(keys): Json<Keys>) -> ApiResult<StatusCode> {
    for key in keys.keys {
        s.core.remove_user(&key).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Forgets what the panel acknowledged, takes the core's new traffic as a new batch and hands
/// out every batch still unacknowledged.
async fn traffic(State(s): State<Shared>, Json(req): Json<TrafficRequest>) -> ApiResult<Json<TrafficResponse>> {
    let fresh = s.core.take_traffic().await?;
    let mut batches = s.batches.lock().await;
    batches.retain(|b| b.seq > req.ack);
    if !fresh.items.is_empty() {
        let seq = next_seq(batches.last().map_or(req.ack, |b| b.seq));
        batches.push(WireBatch { seq, items: fresh.items });
    }
    if batches.len() > MAX_BATCHES {
        let merged = WireBatch { seq: batches.last().map_or(0, |b| b.seq), items: batches.drain(..).flat_map(|b| b.items).collect() };
        batches.push(merged);
    }
    Ok(Json(TrafficResponse { batches: batches.clone() }))
}

/// `s.core.online().await?`, each `CoreOnline` into `WireOnline { key, connections, ips }`.
async fn online(State(s): State<Shared>) -> ApiResult<Json<Vec<WireOnline>>> {
    let online = s.core.online().await?;
    let list = online.into_iter().map(|o| WireOnline { key: o.key, connections: o.connections, ips: o.ips }).collect();
    Ok(Json(list))
}

/// The machine now: CPU and memory from `sysinfo::System`, bytes through every interface from
/// `sysinfo::Networks`, the running inbounds and the number of users.
async fn info(State(s): State<Shared>) -> ApiResult<Json<NodeInfo>> {
    let (cpu_percent, mem_used, mem_total) = {
        let mut sys = s.sys.lock().await;
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        (sys.global_cpu_usage(), sys.used_memory(), sys.total_memory())
    };
    let (net_rx, net_tx) = {
        let mut nets = s.nets.lock().await;
        nets.refresh(true);
        nets.iter().fold((0u64, 0u64), |(rx, tx), (_, n)| (rx.saturating_add(n.total_received()), tx.saturating_add(n.total_transmitted())))
    };
    Ok(Json(NodeInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        api: API_VERSION,
        uptime_secs: s.started.elapsed().as_secs(),
        cpu_percent,
        mem_used,
        mem_total,
        net_rx,
        net_tx,
        inbounds: s.core.inbound_tags().await,
        users: *s.users.lock().await,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_only_grow() {
        let a = next_seq(0);
        assert!(a > 1_700_000_000_000, "milliseconds of the clock");
        assert_eq!(next_seq(u64::MAX - 1), u64::MAX);
        assert_eq!(next_seq(a + 10_000_000), a + 10_000_001, "a clock behind still grows");
    }
}
