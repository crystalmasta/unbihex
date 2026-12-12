//! `unbihex-node`. Settings from the environment:
//! - `NODE_PANEL_CERT_SHA256` (required): the panel's certificate fingerprint (Nodes → panel
//!   certificate in the admin UI); only that panel gets in.
//! - `NODE_LISTEN`: address of the API, `0.0.0.0:62050` by default.
//! - `NODE_DATA_DIR`: where the node keeps its certificate, `./node-data` by default.
//!
//! At start it prints its own fingerprint: the panel needs it to add the node.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use unbihex_node::api::{NodeState, router};
use unbihex_node::server::{load_or_make_identity, serve};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let panel = std::env::var("NODE_PANEL_CERT_SHA256").context("set NODE_PANEL_CERT_SHA256 to the panel's certificate fingerprint")?;
    let panel = panel.trim().replace(':', "").to_ascii_lowercase();
    if panel.len() != 64 || !panel.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("NODE_PANEL_CERT_SHA256 must be 64 hex characters");
    }
    let listen: SocketAddr = std::env::var("NODE_LISTEN").unwrap_or_else(|_| format!("0.0.0.0:{}", panel_node_proto::DEFAULT_PORT)).parse().context("NODE_LISTEN")?;
    let dir = PathBuf::from(std::env::var("NODE_DATA_DIR").unwrap_or_else(|_| "node-data".into()));
    let identity = load_or_make_identity(&dir).await?;
    tracing::info!("node certificate SHA-256: {}", identity.fingerprint());
    let core = panel_core_local::LocalCore::start().await?;
    let state = Arc::new(NodeState::new(core));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("node API on https://{listen}");
    tokio::select! {
        r = serve(listener, &identity, &panel, router(state.clone())) => r?,
        _ = tokio::signal::ctrl_c() => {}
    }
    state.core.shutdown().await;
    Ok(())
}
