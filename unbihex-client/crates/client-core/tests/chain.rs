#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Server chains (SPEC §11.19) in the client: the model, the engine config, the
//! delay test and the Xray `dialerProxy` import. Everything fails closed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use unbihex_client_core::jsonsub::{import_from_json, ViaRef};
use unbihex_client_core::links::parse_server;
use unbihex_client_core::model::{AppData, FragmentPreset};
use unbihex_client_core::ping::{effective_method, measure, PingEnv};
use unbihex_client_core::plan::{build_config, build_config_json, Target};
use unbihex_client_core::{AutoSelect, Client, ClientError, PingMethod, Server, Settings};
use uuid::Uuid;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn link(host: &str, name: &str) -> String {
    format!("vless://{UUID}@{host}:443?security=tls&type=tcp#{name}")
}

fn server(host: &str, name: &str) -> Server {
    parse_server(&link(host, name)).unwrap()
}

fn tmp() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("unbihex-chain-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A client with manual servers `names`, in order.
async fn client_with(names: &[&str]) -> (Client, Vec<Uuid>) {
    let c = Client::open(tmp()).unwrap();
    let text: Vec<String> = names
        .iter()
        .map(|n| link(&format!("{n}.example"), n))
        .collect();
    c.add_input(&text.join("\n")).await.unwrap();
    let ids = c.snapshot().servers.iter().map(|s| s.id).collect();
    (c, ids)
}

fn fragment_settings() -> Settings {
    Settings {
        fragment_preset: FragmentPreset::Medium,
        ..Default::default()
    }
}

fn config(servers: &[Server], settings: &Settings) -> Value {
    serde_json::from_str(
        &build_config_json(servers, settings, &Default::default(), Target::DesktopProxy).unwrap(),
    )
    .unwrap()
}

/// `b` reached through `hops` (the nearest to `b` first), as `Client` prepares it.
fn with_hops(mut b: Server, hops: &[&Server]) -> Server {
    b.via = hops.first().map(|h| h.id);
    b.hops = hops.iter().map(|h| (*h).clone()).collect();
    b
}

fn vless_xray(tag: &str, host: &str, dialer: Option<&str>) -> Value {
    let mut o = json!({"protocol":"vless","tag":tag,
        "settings":{"vnext":[{"address":host,"port":443,"users":[{"id":UUID,"encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":host}}});
    if let Some(d) = dialer {
        o["streamSettings"]["sockopt"] = json!({"dialerProxy": d});
    }
    o
}

#[tokio::test]
async fn via_is_validated_and_never_means_direct() {
    let (c, ids) = client_with(&["a", "b", "c"]).await;
    let (a, b, cc) = (ids[0], ids[1], ids[2]);
    // Not through itself, not through a server that is not there.
    assert!(c.set_server_via(b, Some(b)).is_err());
    assert!(c.set_server_via(b, Some(Uuid::new_v4())).is_err());
    assert!(c.set_server_via(Uuid::new_v4(), Some(a)).is_err());
    let s = c.set_server_via(b, Some(a)).unwrap();
    assert_eq!(s.via, Some(a));
    let snap = c.snapshot();
    assert_eq!(snap.servers[1].via_name.as_deref(), Some("a"));
    assert!(!snap.servers[1].chain_error);
    // A cycle is refused.
    assert!(c.set_server_via(a, Some(b)).is_err());
    // The default allows two servers: A -> B, but not C -> A -> B.
    let e = c.set_server_via(a, Some(cc)).unwrap_err().to_string();
    assert!(e.contains("длиннее"), "{e}");
    // Clearing is always possible.
    assert_eq!(c.set_server_via(b, None).unwrap().via, None);
    // With 3 allowed C -> A -> B works; a loop through all three does not.
    c.set_settings(Settings {
        max_chain: 3,
        ..c.settings()
    })
    .unwrap();
    c.set_server_via(a, Some(cc)).unwrap();
    c.set_server_via(b, Some(a)).unwrap();
    let e = c.set_server_via(cc, Some(b)).unwrap_err().to_string();
    assert!(e.contains("цикл"), "{e}");
}

#[tokio::test]
async fn max_chain_one_refuses_chained_servers() {
    let (c, ids) = client_with(&["a", "b"]).await;
    c.set_server_via(ids[1], Some(ids[0])).unwrap();
    c.select(ids[1]).unwrap();
    assert_eq!(c.selected_server().unwrap().hops.len(), 1);
    c.set_settings(Settings {
        max_chain: 1,
        ..c.settings()
    })
    .unwrap();
    // The value stays as the user set it; the server is refused, not connected directly.
    let snap = c.snapshot();
    assert_eq!(snap.servers[1].via, Some(ids[0]));
    assert!(snap.servers[1].chain_error);
    assert!(snap.servers[1]
        .unsupported
        .as_deref()
        .unwrap()
        .contains("выключены"));
    assert!(matches!(
        c.selected_server(),
        Err(ClientError::Unsupported(_))
    ));
    assert!(c.connect_servers().is_err());
    assert!(c.set_server_via(ids[0], Some(ids[1])).is_err());
    // Out-of-range settings are clamped.
    c.set_settings(Settings {
        max_chain: 9,
        ..c.settings()
    })
    .unwrap();
    assert_eq!(c.settings().max_chain, 3);
    c.set_settings(Settings {
        max_chain: 0,
        ..c.settings()
    })
    .unwrap();
    assert_eq!(c.settings().max_chain, 1);
    assert_eq!(Settings::default().max_chain, 2);
    let old: Settings = serde_json::from_str("{}").unwrap();
    assert_eq!(old.max_chain, 2, "state files from before chains");
}

#[test]
fn state_files_from_before_chains_load() {
    let mut v = serde_json::to_value(server("a.example", "a")).unwrap();
    v.as_object_mut().unwrap().remove("via");
    let s: Server = serde_json::from_value(v).unwrap();
    assert_eq!(s.via, None);
    // The runtime and interface fields are neither saved nor read back.
    let mut s = s;
    s.hops = vec![server("x.example", "x")];
    s.via_name = Some("x".into());
    let mut v = serde_json::to_value(&s).unwrap();
    assert!(v.get("hops").is_none());
    v["via_name"] = json!("evil");
    v["chain_error"] = json!(true);
    let back: Server = serde_json::from_value(v).unwrap();
    assert!(back.hops.is_empty() && back.via_name.is_none() && !back.chain_error);
}

#[test]
fn a_removed_first_server_refuses_the_second() {
    let mut d = AppData::default();
    let sub = Uuid::new_v4();
    d.replace_servers(
        sub,
        vec![server("a.example", "a"), server("b.example", "b")],
    );
    let (a, b) = (d.servers[0].id, d.servers[1].id);
    d.servers[1].via = Some(a);
    // The subscription drops A.
    d.replace_servers(sub, vec![server("b.example", "b")]);
    assert_eq!(d.servers.len(), 1);
    assert_eq!(d.servers[0].id, b, "B keeps its id");
    assert_eq!(d.servers[0].via, Some(a), "the user's choice is kept");
    let why = unbihex_client_core::chain::chain_hops(&d.servers[0], &d.servers, 3).unwrap_err();
    assert!(why.contains("удалён"), "{why}");
    assert!(build_config(
        &d.servers,
        &Settings::default(),
        &Default::default(),
        Target::DesktopProxy
    )
    .is_err());
}

#[test]
fn via_survives_a_subscription_update() {
    let mut d = AppData::default();
    let sub = Uuid::new_v4();
    d.replace_servers(
        sub,
        vec![server("a.example", "a"), server("b.example", "b")],
    );
    let (a, b) = (d.servers[0].id, d.servers[1].id);
    d.servers[1].via = Some(a);
    // The panel renames and reorders; servers are matched by address.
    d.replace_servers(
        sub,
        vec![
            server("b.example", "B renamed"),
            server("a.example", "A renamed"),
        ],
    );
    let by = |d: &AppData, host: &str| d.servers.iter().find(|s| s.host == host).unwrap().clone();
    assert_eq!((by(&d, "a.example").id, by(&d, "b.example").id), (a, b));
    assert_eq!(by(&d, "b.example").via, Some(a));
    assert_eq!(by(&d, "a.example").via, None);
}

#[test]
fn an_import_points_fresh_ids_at_the_kept_ones() {
    let mut d = AppData::default();
    let sub = Uuid::new_v4();
    d.replace_servers(
        sub,
        vec![server("a.example", "a"), server("b.example", "b")],
    );
    let (a, b) = (d.servers[0].id, d.servers[1].id);
    // The import chains B through A by the fresh ids of this fetch.
    let (fa, mut fb) = (server("a.example", "a"), server("b.example", "b"));
    fb.via = Some(fa.id);
    d.replace_servers(sub, vec![fb, fa]);
    let by = |host: &str| d.servers.iter().find(|s| s.host == host).unwrap();
    assert_eq!((by("a.example").id, by("b.example").id), (a, b));
    assert_eq!(by("b.example").via, Some(a));
}

#[test]
fn plan_writes_detour_and_one_outbound_per_first_server() {
    let (a, b1, b2) = (
        server("a.example", "a"),
        server("b1.example", "b1"),
        server("b2.example", "b2"),
    );
    let (b1, b2) = (with_hops(b1, &[&a]), with_hops(b2, &[&a]));
    let j = config(std::slice::from_ref(&b1), &Settings::default());
    let obs = j["outbounds"].as_array().unwrap();
    let tags: Vec<&str> = obs.iter().map(|o| o["tag"].as_str().unwrap()).collect();
    let via = format!("via-{}", a.id);
    assert_eq!(tags, ["proxy", via.as_str(), "direct", "block"]);
    assert_eq!(obs[0]["detour"], via.as_str());
    assert!(obs[1].get("detour").is_none(), "the entry server has none");
    // Deterministic.
    assert_eq!(config(std::slice::from_ref(&b1), &Settings::default()), j);
    // Two servers behind the same A: one `via-*` outbound; A is no balancer member.
    let s = Settings {
        auto_select: AutoSelect::LeastPing,
        ..Default::default()
    };
    let j = config(&[b1, b2], &s);
    let obs = j["outbounds"].as_array().unwrap();
    let tags: Vec<&str> = obs.iter().map(|o| o["tag"].as_str().unwrap()).collect();
    assert_eq!(
        tags.iter().filter(|t| t.starts_with("via-")).count(),
        1,
        "{tags:?}"
    );
    let balancer = obs.iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(balancer["outbounds"], json!(["proxy-0", "proxy-1"]));
    // The core accepts it as it is.
    let b = with_hops(server("b.example", "b"), &[&a]);
    let engine = build_config(
        &[b],
        &Settings::default(),
        &Default::default(),
        Target::DesktopProxy,
    );
    assert!(engine.is_ok(), "{:?}", engine.err());
}

#[test]
fn a_chain_of_three_and_fragment_on_the_first_server_only() {
    let (a2, a, b) = (
        server("a2.example", "a2"),
        server("a.example", "a"),
        server("b.example", "b"),
    );
    let mut a_chained = a.clone();
    a_chained.via = Some(a2.id);
    let b = with_hops(b, &[&a_chained, &a2]);
    let j = config(std::slice::from_ref(&b), &fragment_settings());
    let by_tag = |t: &str| {
        j["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == t)
            .unwrap()
            .clone()
    };
    let (ta, ta2) = (format!("via-{}", a.id), format!("via-{}", a2.id));
    assert_eq!(by_tag("proxy")["detour"], ta.as_str());
    assert_eq!(by_tag(&ta)["detour"], ta2.as_str());
    assert!(by_tag(&ta2).get("detour").is_none());
    assert!(
        by_tag("proxy").get("fragment").is_none(),
        "B rides inside A"
    );
    assert!(by_tag(&ta).get("fragment").is_none());
    assert!(
        by_tag(&ta2).get("fragment").is_some(),
        "the first server opens the socket"
    );
    // Without a chain the server itself is fragmented as before.
    let j = config(&[server("b.example", "b")], &fragment_settings());
    assert!(j["outbounds"][0].get("fragment").is_some());
    let ok = build_config(
        std::slice::from_ref(&b),
        &Settings::default(),
        &Default::default(),
        Target::DesktopProxy,
    );
    assert!(ok.is_ok(), "{:?}", ok.err());
}

#[test]
fn plan_refuses_a_via_without_its_chain() {
    let mut b = server("b.example", "b");
    b.via = Some(Uuid::new_v4());
    let e = build_config_json(
        &[b],
        &Settings::default(),
        &Default::default(),
        Target::DesktopProxy,
    )
    .unwrap_err();
    assert!(matches!(e, ClientError::Unsupported(_)), "{e}");
}

#[tokio::test]
async fn connect_servers_carry_chains_and_skip_broken_members() {
    let (c, ids) = client_with(&["a", "b", "c"]).await;
    c.set_server_via(ids[1], Some(ids[0])).unwrap();
    c.set_settings(Settings {
        auto_select: AutoSelect::LeastPing,
        ..c.settings()
    })
    .unwrap();
    c.select(ids[1]).unwrap();
    let group = c.connect_servers().unwrap();
    assert_eq!(group[0].id, ids[1]);
    assert_eq!(
        group[0].hops.iter().map(|h| h.id).collect::<Vec<_>>(),
        [ids[0]]
    );
    assert!(
        group[1..].iter().all(|s| s.hops.is_empty()),
        "plain members stay plain"
    );
    c.set_settings(Settings {
        max_chain: 1,
        ..c.settings()
    })
    .unwrap();
    c.select(ids[0]).unwrap();
    let group = c.connect_servers().unwrap();
    assert!(
        group.iter().all(|s| s.id != ids[1]),
        "a refused chain stays out of the group"
    );
}

#[test]
fn xray_dialer_proxy_to_a_server_is_a_chain() {
    let cfg = |dialer: &str| {
        json!({"remarks": "R", "outbounds": [
            vless_xray("proxy", "b.example", Some(dialer)),
            vless_xray("entry", "a.example", None),
            {"protocol":"freedom","tag":"direct"}
        ]})
        .to_string()
    };
    let i = import_from_json(&cfg("entry")).unwrap();
    assert_eq!(i.links.len(), 2, "the first server is imported too");
    assert!(i.links[0].contains("b.example") && i.links[1].contains("a.example"));
    assert_eq!(i.via, [Some(ViaRef::Link(1)), None]);
    // A freedom is no chain; a tag that is nothing refuses the server.
    assert_eq!(import_from_json(&cfg("direct")).unwrap().via, [None]);
    assert_eq!(
        import_from_json(&cfg("nowhere")).unwrap().via,
        [Some(ViaRef::Missing)]
    );
    // Through itself.
    assert_eq!(
        import_from_json(&cfg("proxy")).unwrap().via,
        [Some(ViaRef::Link(0))]
    );
    // The older `proxySettings.tag`.
    let mut v: Value = serde_json::from_str(&cfg("direct")).unwrap();
    v["outbounds"][0]["streamSettings"]["sockopt"] = Value::Null;
    v["outbounds"][0]["proxySettings"] = json!({"tag": "entry"});
    let i = import_from_json(&v.to_string()).unwrap();
    assert_eq!(i.via, [Some(ViaRef::Link(1)), None]);
    // A cycle of tags: both are imported, each through the other.
    let mut v: Value = serde_json::from_str(&cfg("entry")).unwrap();
    v["outbounds"][1]["streamSettings"]["sockopt"] = json!({"dialerProxy": "proxy"});
    let i = import_from_json(&v.to_string()).unwrap();
    assert_eq!(i.via, [Some(ViaRef::Link(1)), Some(ViaRef::Link(0))]);
}

#[test]
fn xray_fragment_freedom_is_still_a_fragment() {
    let body = json!({"outbounds": [
        vless_xray("proxy", "b.example", Some("fragment")),
        {"protocol":"freedom","tag":"fragment","settings":{"fragment":{"packets":"tlshello","length":"100-200","interval":"10-20"}}}
    ]})
    .to_string();
    let i = import_from_json(&body).unwrap();
    assert_eq!(i.links.len(), 1);
    assert_eq!(i.via, [None]);
}

#[test]
fn sing_box_detour_is_a_chain() {
    let ob = |tag: &str, host: &str, detour: Option<&str>| {
        let mut o = json!({"type":"vless","tag":tag,"server":host,"server_port":443,"uuid":UUID,
            "tls":{"enabled":true,"server_name":host}});
        if let Some(d) = detour {
            o["detour"] = json!(d);
        }
        o
    };
    let body = json!({"outbounds":[ob("b","b.example",Some("a")), ob("a","a.example",None),
        ob("c","c.example",Some("gone")), ob("d","d.example",Some("direct")), {"type":"direct","tag":"direct"}]})
    .to_string();
    let i = import_from_json(&body).unwrap();
    assert_eq!(
        i.via,
        [Some(ViaRef::Link(1)), None, Some(ViaRef::Missing), None]
    );
}

#[tokio::test]
async fn pasted_json_chains_servers_and_refuses_a_missing_first_server() {
    let body = json!({"outbounds": [
        vless_xray("proxy", "b.example", Some("entry")),
        vless_xray("entry", "a.example", None)
    ]})
    .to_string();
    let c = Client::open(tmp()).unwrap();
    c.add_input(&body).await.unwrap();
    let snap = c.snapshot();
    let b = snap.servers.iter().find(|s| s.host == "b.example").unwrap();
    let a = snap.servers.iter().find(|s| s.host == "a.example").unwrap();
    assert_eq!(b.via, Some(a.id));
    assert!(!b.chain_error);
    // Pasting it again adds nothing.
    c.add_input(&body).await.unwrap();
    assert_eq!(c.snapshot().servers.len(), 2);
    // A first server that cannot be imported leaves the second refused.
    let broken = json!({"outbounds": [vless_xray("proxy", "x.example", Some("gone"))]}).to_string();
    c.add_input(&broken).await.unwrap();
    let snap = c.snapshot();
    let x = snap.servers.iter().find(|s| s.host == "x.example").unwrap();
    assert!(
        x.chain_error && x.unsupported.as_deref().unwrap().contains("недоступен"),
        "{:?}",
        x.unsupported
    );
}

#[tokio::test]
async fn a_server_with_via_is_never_pinged_around_its_chain() {
    // A listener standing for the last server: nothing may ever connect to it.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while l.accept().await.is_ok() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut b = parse_server(&format!(
        "vless://{UUID}@127.0.0.1:{port}?security=tls&type=tcp#b"
    ))
    .unwrap();
    b.via = Some(Uuid::new_v4());
    for m in [
        PingMethod::Tcp,
        PingMethod::Icmp,
        PingMethod::ProxyGet,
        PingMethod::ProxyHead,
    ] {
        assert!(
            !matches!(effective_method(&b, m), PingMethod::Tcp | PingMethod::Icmp),
            "{m:?}"
        );
        // The chain is not there: refused, nothing is opened.
        assert!(measure(&b, m, &PingEnv::default()).await.is_err(), "{m:?}");
    }
    // The chain is there, but its first server is down: the error names the hop, and
    // B still sees no connection.
    let closed = {
        let t = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        t.local_addr().unwrap().port()
    };
    let a = parse_server(&format!(
        "vless://{UUID}@127.0.0.1:{closed}?security=tls&type=tcp#entry"
    ))
    .unwrap();
    let b = with_hops(b, &[&a]);
    let e = measure(&b, PingMethod::Tcp, &PingEnv::default())
        .await
        .unwrap_err();
    let text = unbihex_client_core::ping::describe_chain_error(&e, &b.hops);
    assert!(
        text.starts_with("первый сервер (entry) недоступен"),
        "{text} / {e}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a direct connection to B");
}

#[tokio::test]
async fn cert_probe_is_refused_behind_a_chain() {
    let mut b = server("b.example", "b");
    b.via = Some(Uuid::new_v4());
    let e = unbihex_client_core::trust::probe(&b, None, &PingEnv::default())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("за цепочкой"), "{e}");
    assert!(!unbihex_client_core::trust::is_trust_candidate(&b));
}

/// A client with servers at 127.0.0.1: `ports` in order, named s0, s1, ...
async fn local_client(ports: &[u16]) -> (Client, Vec<Uuid>) {
    let c = Client::open(tmp()).unwrap();
    let text: Vec<String> = ports
        .iter()
        .enumerate()
        .map(|(i, p)| format!("vless://{UUID}@127.0.0.1:{p}?security=tls&type=tcp#s{i}"))
        .collect();
    c.add_input(&text.join("
")).await.unwrap();
    let ids = c.snapshot().servers.iter().map(|s| s.id).collect();
    (c, ids)
}

#[tokio::test]
async fn ping_chain_validates_the_typed_chain() {
    let (c, ids) = client_with(&["a", "b", "cc", "d"]).await;
    fn bad<T>(r: Result<T, ClientError>) -> bool {
        matches!(r, Err(ClientError::Input(_)))
    }
    assert!(bad(c.chain_ping_target(&[])));
    assert!(bad(c.chain_ping_target(&ids)), "four servers");
    assert!(bad(c.chain_ping_target(&[ids[0], ids[1], ids[0]])), "a repeat");
    assert!(bad(c.chain_ping_target(&[ids[0], Uuid::new_v4()])), "unknown id");
    assert!(bad(c.ping_chain(vec![ids[0], ids[0]]).await));
    assert!(c.chain_ping_target(&ids[..3]).is_ok());
}

#[tokio::test]
async fn ping_chain_ignores_saved_via_and_keeps_the_typed_order() {
    let (c, ids) = client_with(&["a", "b", "cc"]).await;
    // Saved the other way round: B goes through C.
    c.set_server_via(ids[1], Some(ids[2])).unwrap();
    let t = c.chain_ping_target(&[ids[0], ids[1]]).unwrap();
    assert_eq!(t.id, ids[1]);
    assert_eq!(t.via, Some(ids[0]));
    assert_eq!(t.hops.iter().map(|h| h.id).collect::<Vec<_>>(), vec![ids[0]]);
    // One server: no chain at all, although it has a saved via.
    let one = c.chain_ping_target(&[ids[1]]).unwrap();
    assert!(one.via.is_none() && one.hops.is_empty());
    // Three: nearest to the exit first, the entry last.
    let t = c.chain_ping_target(&[ids[0], ids[1], ids[2]]).unwrap();
    assert_eq!(t.id, ids[2]);
    assert_eq!(t.hops.iter().map(|h| h.id).collect::<Vec<_>>(), vec![ids[1], ids[0]]);
    // Nothing was saved.
    let snap = c.snapshot();
    assert_eq!(snap.servers[0].via, None);
    assert_eq!(snap.servers[1].via, Some(ids[2]));
}

#[tokio::test]
async fn ping_chain_never_connects_directly_to_a_later_server_and_names_the_hop() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while l.accept().await.is_ok() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let closed = {
        let t = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        t.local_addr().unwrap().port()
    };
    let (c, ids) = local_client(&[closed, port]).await;
    for m in [PingMethod::Tcp, PingMethod::Icmp, PingMethod::ProxyGet] {
        c.set_settings(Settings { ping_method: m, ..c.settings() }).unwrap();
        let r = c.ping_chain(vec![ids[0], ids[1]]).await.unwrap();
        assert_eq!(r.id, ids[1]);
        assert!(r.ms.is_none(), "{m:?}");
        let e = r.error.unwrap();
        assert!(e.starts_with("первый сервер (s0) недоступен"), "{m:?}: {e}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a direct connection to the second server");
}

#[tokio::test]
async fn ping_chain_candidates_go_through_the_prefix_only() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        while l.accept().await.is_ok() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let closed = {
        let t = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        t.local_addr().unwrap().port()
    };
    let (c, ids) = local_client(&[closed, port, port]).await;
    c.set_server_via(ids[1], Some(ids[2])).unwrap();
    c.set_settings(Settings { ping_method: PingMethod::Tcp, ..c.settings() }).unwrap();
    // The prefix is skipped among the candidates; the others fail at the first hop.
    let r = c.ping_chain_candidates(vec![ids[0]], ids.clone()).await.unwrap();
    assert_eq!(r.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![ids[1], ids[2]]);
    for (_, p) in &r {
        let e = p.error.clone().unwrap();
        assert!(e.starts_with("первый сервер (s0) недоступен"), "{e}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a direct connection to a later server");
    // Saved via values are untouched.
    let snap = c.snapshot();
    assert_eq!(snap.servers[1].via, Some(ids[2]));
    assert_eq!(snap.servers[0].via, None);
    // An empty prefix is the usual test: the closed port fails, nothing else is chained.
    let r = c.ping_chain_candidates(vec![], vec![ids[0]]).await.unwrap();
    assert!(r[0].1.ms.is_none() && r[0].1.error.is_some());
    // A prefix of three leaves no room; a bad prefix is refused.
    assert!(c.ping_chain_candidates(ids.clone(), vec![ids[0]]).await.is_err());
    assert!(c.ping_chain_candidates(vec![ids[0], ids[0]], vec![ids[1]]).await.is_err());
}

#[tokio::test]
async fn ping_chain_candidates_stops_at_the_batch_deadline() {
    let (c, ids) = local_client(&[1, 1, 1]).await;
    c.set_settings(Settings { ping_method: PingMethod::Tcp, ..c.settings() }).unwrap();
    // With no time left every candidate is still answered, in order: a probe that already
    // finished on another worker thread may keep its result, the rest are "таймаут".
    let r = c.ping_chain_candidates_within(vec![], ids.clone(), std::time::Duration::ZERO).await.unwrap();
    assert_eq!(r.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ids);
    assert!(r.iter().all(|(_, p)| p.ms.is_some() || p.error.is_some()));
    assert!(r.iter().filter(|(_, p)| p.ms.is_none()).all(|(_, p)| p.error.is_some()));
}
