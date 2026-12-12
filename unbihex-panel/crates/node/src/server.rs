//! The HTTPS listener: TLS 1.3 with the panel's certificate pinned, HTTP/1.1 or HTTP/2.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use panel_node_proto::tls::{Identity, server_config};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The node's certificate: `node.crt.der` and `node.key.der` in `dir`, made at the first start.
pub async fn load_or_make_identity(dir: &Path) -> Result<Identity> {
    let (cert, key) = (dir.join("node.crt.der"), dir.join("node.key.der"));
    if let (Ok(cert_der), Ok(key_der)) = (tokio::fs::read(&cert).await, tokio::fs::read(&key).await) {
        return Ok(Identity { cert_der, key_der });
    }
    tokio::fs::create_dir_all(dir).await.with_context(|| format!("data directory {}", dir.display()))?;
    let id = Identity::generate("unbihex-node")?;
    tokio::fs::write(&key, &id.key_der).await?;
    tokio::fs::write(&cert, &id.cert_der).await?;
    restrict(&key);
    Ok(id)
}

/// Only the owner reads the key (Unix); Windows keeps the directory's rights.
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Serves `app` on `listener` until the task is dropped. A connection gets 10 seconds for its
/// TLS handshake; one that is not the panel is dropped by TLS before any HTTP.
pub async fn serve(listener: TcpListener, node: &Identity, panel_sha256: &str, app: Router) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(server_config(node, panel_sha256)?));
    loop {
        let (tcp, peer): (_, SocketAddr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, "TLS refused: {e}");
                    return;
                }
                Err(_) => return,
            };
            let svc = TowerToHyperService::new(app);
            if let Err(e) = Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), svc).await {
                tracing::debug!(%peer, "connection: {e}");
            }
        });
    }
}
