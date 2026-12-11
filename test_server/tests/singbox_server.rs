//! Our server inbounds against sing-box as the client: Shadowsocks 2022 (multi-user
//! `iPSK:uPSK`) and VMess over TLS (with and without global padding). Runs only with
//! `SINGBOX_BIN` pointing to a sing-box binary.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unbihex_engine::config::VlessInboundConfig;
use unbihex_engine::inbound::users::UserSpec;
use unbihex_engine::{Config, Instance};

/// A SOCKS5 CONNECT through `socks` to `target`.
async fn socks_connect(socks: u16, target: std::net::SocketAddr) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    let std::net::SocketAddr::V4(v4) = target else { panic!("v4 only") };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "socks reply {rep:?}");
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sing_box_reaches_us_over_shadowsocks_2022() {
    let Some(bin) = std::env::var("SINGBOX_BIN").ok().filter(|p| !p.is_empty()) else {
        eprintln!("SINGBOX_BIN is not set: skipping the Shadowsocks 2022 interop test");
        return;
    };
    init_tracing();
    let (ipsk, upsk) = (STANDARD.encode([3u8; 32]), STANDARD.encode([5u8; 32]));
    let (instance, _) = start_on_free_port(|port| {
        Config::from_json(&serde_json::json!({
            "inbounds": [{"type": "socks", "tag": "unused", "listen": format!("127.0.0.1:{port}")}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }).to_string()).unwrap()
    })
    .await;
    let ss_port = free_port();
    let cfg: VlessInboundConfig = serde_json::from_value(serde_json::json!({
        "tag": "ss", "protocol": "shadowsocks", "listen": format!("127.0.0.1:{ss_port}"), "server_key": ipsk
    }))
    .unwrap();
    instance.add_inbound(cfg).await.unwrap();
    let users = instance.users();
    users.upsert(UserSpec {
        key: "ss-user".into(),
        id: "31111111-2222-4333-8444-555555555555".into(),
        flow: String::new(),
        max_ips: None,
        trojan: None,
        ss: Some(upsk.clone()),
        vmess: None,
    })
    .unwrap();
    users.take_traffic();

    let socks = free_port();
    let dir = std::env::temp_dir().join(format!("ss2022-sing-box-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = serde_json::json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": socks}],
        "outbounds": [{"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": ss_port,
            "method": "2022-blake3-aes-256-gcm", "password": format!("{ipsk}:{upsk}")}]
    });
    std::fs::write(dir.join("config.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let log = std::fs::File::create(dir.join("sing-box.log")).unwrap();
    let mut child = Command::new(&bin).arg("run").arg("-c").arg(dir.join("config.json")).stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let echo = tcp_echo().await;
    let s = socks_connect(socks, echo).await;
    let (mut r, mut w) = tokio::io::split(s);
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut back = vec![0u8; payload.len()];
    let got = tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut back)).await;
    let log_text = std::fs::read_to_string(dir.join("sing-box.log")).unwrap_or_default();
    let _ = child.kill();
    let _ = child.wait();
    got.expect("echo timed out").unwrap_or_else(|e| panic!("{e}; sing-box log:\n{log_text}"));
    assert!(back == payload, "echoed bytes differ");
    drop(writer.await.unwrap());

    let mut up = 0;
    for _ in 0..30 {
        up += users.take_traffic().items.iter().filter(|i| i.key == "ss-user").map(|i| i.up).sum::<u64>();
        if up >= 70_000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up >= 70_000, "traffic {up}");
    instance.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = Instance::start;
}

/// sing-box with `outbound` behind a SOCKS inbound; returns its SOCKS port and the process.
async fn sing_box(bin: &str, outbound: serde_json::Value) -> (u16, std::process::Child, std::path::PathBuf) {
    let socks = free_port();
    let dir = std::env::temp_dir().join(format!("sb-server-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = serde_json::json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": socks}],
        "outbounds": [outbound]
    });
    std::fs::write(dir.join("config.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let log = std::fs::File::create(dir.join("sing-box.log")).unwrap();
    let child = Command::new(bin).arg("run").arg("-c").arg(dir.join("config.json")).stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (socks, child, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sing_box_reaches_us_over_vmess() {
    let Some(bin) = std::env::var("SINGBOX_BIN").ok().filter(|p| !p.is_empty()) else {
        eprintln!("SINGBOX_BIN is not set: skipping the VMess interop test");
        return;
    };
    init_tracing();
    let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
    let files = std::env::temp_dir().join(format!("vmess-sb-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(files.join("c.pem"), ck.cert.pem()).unwrap();
    std::fs::write(files.join("k.pem"), ck.signing_key.serialize_pem()).unwrap();
    let (instance, _) = start_on_free_port(|port| {
        Config::from_json(&serde_json::json!({
            "inbounds": [{"type": "socks", "tag": "unused", "listen": format!("127.0.0.1:{port}")}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }).to_string()).unwrap()
    })
    .await;
    let port = free_port();
    let cfg: VlessInboundConfig = serde_json::from_value(serde_json::json!({
        "tag": "vm", "protocol": "vmess", "listen": format!("127.0.0.1:{port}"),
        "tls": {"certificate_file": files.join("c.pem"), "key_file": files.join("k.pem")}
    }))
    .unwrap();
    instance.add_inbound(cfg).await.unwrap();
    const ID: &str = "71111111-2222-4333-8444-555555555555";
    instance.users().upsert(UserSpec { key: "vm".into(), id: "81111111-2222-4333-8444-555555555555".into(), flow: String::new(), max_ips: None, trojan: None, ss: None, vmess: Some(ID.into()) }).unwrap();
    let echo = tcp_echo().await;
    for (security, padding) in [("aes-128-gcm", false), ("aes-128-gcm", true), ("chacha20-poly1305", false)] {
        let ob = serde_json::json!({"type": "vmess", "tag": "vm", "server": "127.0.0.1", "server_port": port, "uuid": ID,
            "security": security, "alter_id": 0, "global_padding": padding,
            "tls": {"enabled": true, "server_name": "vless.test", "insecure": true}});
        let (socks, mut child, dir) = sing_box(&bin, ob).await;
        let s = socks_connect(socks, echo).await;
        let (mut r, mut w) = tokio::io::split(s);
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 249) as u8).collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&sent).await.unwrap();
            w.flush().await.unwrap();
            w
        });
        let mut back = vec![0u8; payload.len()];
        let got = tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut back)).await;
        let log_text = std::fs::read_to_string(dir.join("sing-box.log")).unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        got.unwrap_or_else(|_| panic!("{security}/{padding}: timed out; log:\n{log_text}")).unwrap_or_else(|e| panic!("{security}/{padding}: {e}; log:\n{log_text}"));
        assert!(back == payload, "{security}/{padding}: echoed bytes differ");
        drop(writer.await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
    instance.shutdown().await;
}
