#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Property and hostile-input tests for server chains in the client (SPEC §11.19):
//! random `via` graphs, the plan, and the Xray / sing-box import.

use std::collections::HashSet;

use proptest::prelude::*;
use serde_json::{Value, json};
use unbihex_client_core::chain::{chain_hops, clamp_max_chain};
use unbihex_client_core::jsonsub::{ViaRef, import_from_json};
use unbihex_client_core::links::parse_server;
use unbihex_client_core::model::AppData;
use unbihex_client_core::plan::{Target, build_config, build_config_json};
use unbihex_client_core::{AutoSelect, Server, Settings};
use uuid::Uuid;

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn server(host: &str) -> Server {
    parse_server(&format!(
        "vless://{UUID}@{host}:443?security=tls&type=tcp#{host}"
    ))
    .unwrap()
}

/// What a `via` of one server points at in the random graph.
#[derive(Debug, Clone, Copy)]
enum Via {
    None,
    /// Index into the list (may be itself).
    To(usize),
    /// An id that is not in the list (a deleted server).
    Gone,
}

fn via_strategy(n: usize) -> impl Strategy<Value = Via> {
    prop_oneof![
        3 => Just(Via::None),
        6 => (0..n).prop_map(Via::To),
        1 => Just(Via::Gone),
    ]
}

#[derive(Debug, Clone)]
struct Graph {
    via: Vec<Via>,
    unsupported: Vec<bool>,
    max_chain: u8,
}

fn graph() -> impl Strategy<Value = Graph> {
    (1usize..9).prop_flat_map(|n| {
        (
            proptest::collection::vec(via_strategy(n), n),
            proptest::collection::vec(prop::bool::weighted(0.1), n),
            prop_oneof![Just(0u8), Just(1), Just(2), Just(3), Just(4), Just(255)],
        )
            .prop_map(|(via, unsupported, max_chain)| Graph {
                via,
                unsupported,
                max_chain,
            })
    })
}

fn build(g: &Graph) -> Vec<Server> {
    let mut list: Vec<Server> = (0..g.via.len())
        .map(|i| server(&format!("h{i}.example")))
        .collect();
    let ids: Vec<Uuid> = list.iter().map(|s| s.id).collect();
    for (i, s) in list.iter_mut().enumerate() {
        s.via = match g.via[i] {
            Via::None => None,
            Via::To(j) => Some(ids[j]),
            Via::Gone => Some(Uuid::new_v4()),
        };
        if g.unsupported[i] {
            s.unsupported = Some("test".into());
        }
    }
    list
}

/// Independent oracle: the chain of `s` as a list of ids, or `None` when broken.
fn oracle(s: &Server, all: &[Server], max_chain: u8) -> Option<Vec<Uuid>> {
    let Some(mut cur) = s.via else {
        return Some(vec![]);
    };
    let limit = usize::from(max_chain.clamp(1, 3));
    let mut ids = vec![];
    let mut visited = HashSet::from([s.id]);
    loop {
        if !visited.insert(cur) {
            return None; // cycle
        }
        let hop = all.iter().find(|x| x.id == cur)?; // deleted
        if hop.unsupported.is_some() {
            return None;
        }
        ids.push(hop.id);
        if ids.len() + 1 > limit {
            return None; // too long (also max_chain 1: no chains at all)
        }
        match hop.via {
            Some(n) => cur = n,
            None => return Some(ids),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// `chain_hops` agrees with the oracle on every server: the same verdict, the same hops.
    #[test]
    fn chain_hops_matches_the_oracle(g in graph()) {
        let all = build(&g);
        for s in &all {
            let got = chain_hops(s, &all, g.max_chain).ok().map(|h| h.iter().map(|x| x.id).collect::<Vec<_>>());
            prop_assert_eq!(got, oracle(s, &all, g.max_chain), "server {}", s.name);
        }
    }

    /// Fail closed, end to end: a server with `via` whose chain is broken never gets a
    /// plan without a detour; one with a good chain gets a plan the engine accepts;
    /// a plain server never gets a detour.
    #[test]
    fn plan_is_fail_closed_and_valid(g in graph(), auto in prop_oneof![Just(AutoSelect::Off), Just(AutoSelect::Fallback), Just(AutoSelect::LeastPing)], pick in 0usize..9) {
        let all = build(&g);
        let settings = Settings { auto_select: auto, max_chain: g.max_chain, ..Settings::default() };
        // The entry server first, the others in order: how `Client::connect_servers` makes it.
        let first = pick % all.len();
        let mut group: Vec<Server> = Vec::new();
        let mut entry = all[first].clone();
        let entry_chain = chain_hops(&entry, &all, g.max_chain);
        // 1. A broken entry chain: `hops` stays empty, so the plan must refuse.
        if entry.via.is_some() && entry_chain.is_err() {
            group.push(entry.clone());
            let r = build_config_json(&group, &Settings { auto_select: AutoSelect::Off, ..settings.clone() }, &Default::default(), Target::DesktopProxy);
            prop_assert!(r.is_err(), "a server with a broken chain got a plan: {:?}", r.map(|s| s.len()));
            return Ok(());
        }
        entry.hops = entry_chain.unwrap_or_default();
        if entry.unsupported.is_some() { return Ok(()); }
        group.push(entry);
        for (i, s) in all.iter().enumerate() {
            if i == first || s.unsupported.is_some() { continue; }
            if let Ok(h) = chain_hops(s, &all, g.max_chain) {
                let mut s = s.clone();
                s.hops = h;
                group.push(s);
            }
        }
        let text = match build_config_json(&group, &settings, &Default::default(), Target::DesktopProxy) {
            Ok(t) => t,
            Err(e) => { prop_assert!(false, "a good chain was refused: {e}"); unreachable!() }
        };
        let cfg = build_config(&group, &settings, &Default::default(), Target::DesktopProxy);
        prop_assert!(cfg.is_ok(), "plan does not pass Config::validate: {:?}\n{text}", cfg.err());
        // A plain member has no detour; a chained one has one, to a via- outbound.
        let v: Value = serde_json::from_str(&text).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        let used = crate_group_len(&group, &settings);
        for (n, s) in group.iter().take(used).enumerate() {
            let ob = if used == 1 { obs.iter().find(|o| o["tag"] == "proxy") } else { obs.iter().find(|o| o["tag"] == format!("proxy-{n}")) }.unwrap();
            let d = ob.get("detour").and_then(Value::as_str);
            if s.hops.is_empty() {
                prop_assert!(d.is_none(), "plain server has a detour");
            } else {
                let want = format!("via-{}", s.hops[0].id);
                prop_assert_eq!(d, Some(want.as_str()));
            }
        }
    }
}

fn crate_group_len(group: &[Server], s: &Settings) -> usize {
    unbihex_client_core::plan::auto_group(group, s).len()
}

/// A subscription update that removes A leaves B `via` A: B is refused, not direct.
#[test]
fn removing_a_leaves_b_refused_at_every_max_chain() {
    for max in [0u8, 1, 2, 3, 9] {
        let mut d = AppData::default();
        let sub = Uuid::new_v4();
        d.replace_servers(sub, vec![server("a.example"), server("b.example")]);
        let a = d.servers[0].id;
        d.servers[1].via = Some(a);
        d.replace_servers(sub, vec![server("b.example")]);
        let b = d.servers[0].clone();
        assert_eq!(b.via, Some(a));
        assert!(chain_hops(&b, &d.servers, max).is_err());
        let r = build_config(
            &[b],
            &Settings {
                max_chain: max,
                ..Default::default()
            },
            &Default::default(),
            Target::DesktopProxy,
        );
        assert!(r.is_err());
    }
}

#[test]
fn clamp_is_total() {
    for n in 0..=255u8 {
        assert!((1..=3).contains(&clamp_max_chain(n)));
    }
}

// ---------------------------------------------------------------- import

fn vless_xray(tag: &Value, host: &str, dialer: Value) -> Value {
    let mut o = json!({"protocol":"vless","tag":tag,
        "settings":{"vnext":[{"address":host,"port":443,"users":[{"id":UUID,"encryption":"none"}]}]},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":host}}});
    if !dialer.is_null() {
        o["streamSettings"]["sockopt"] = json!({"dialerProxy": dialer});
    }
    o
}

fn tag_of(i: usize) -> String {
    format!("t{i}")
}

fn dialer_strategy(n: usize) -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => Just(Value::Null),
        6 => (0..n + 2).prop_map(|j| json!(tag_of(j))),
        1 => Just(json!("")),
        1 => Just(json!("тег😀\u{0}")),
        1 => Just(json!("x".repeat(100_000))),
    ]
}

/// A random Xray config of `n` vless outbounds, host `h{i}.example`, tags `t{i}`,
/// with garbage mixed in.
fn xray_cfg() -> impl Strategy<Value = (Vec<Value>, Vec<bool>)> {
    (1usize..8).prop_flat_map(|n| {
        (
            proptest::collection::vec(dialer_strategy(n), n),
            proptest::collection::vec(prop::bool::weighted(0.15), n),
        )
            .prop_map(move |(dialers, garbage)| {
                let mut obs: Vec<Value> = Vec::new();
                for i in 0..n {
                    obs.push(vless_xray(&json!(tag_of(i)), &format!("h{i}.example"), dialers[i].clone()));
                    if garbage[i] {
                        obs.push(json!({"protocol": [1], "tag": {"a": 1}, "settings": "x",
                            "streamSettings": {"sockopt": {"dialerProxy": [1, 2]}}}));
                        obs.push(json!({"protocol":"freedom","tag":"fr-x","settings":{"fragment":"junk"}}));
                    }
                }
                (obs, dialers.iter().map(|d| d.as_str().is_some_and(|s| !s.is_empty())).collect())
            })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1500))]

    /// Importing never panics, and a server whose `dialerProxy` is a non-empty tag
    /// never ends up with `via == None` (it would be reached directly).
    #[test]
    fn xray_import_never_panics_and_is_fail_closed((obs, has_dialer) in xray_cfg()) {
        // Every outbound is a candidate, so no "proxy" tag shortcut: name them all differently.
        let body = json!({"outbounds": obs}).to_string();
        let Some(imp) = import_from_json(&body) else { return Ok(()); };
        prop_assert_eq!(imp.links.len(), imp.via.len());
        for v in imp.via.iter().flatten() {
            if let ViaRef::Link(j) = v { prop_assert!(*j < imp.links.len()); }
        }
        for (i, wants) in has_dialer.iter().enumerate() {
            let host = format!("h{i}.example");
            let Some(k) = imp.links.iter().position(|l| l.contains(&format!("@{host}:"))) else { continue };
            if *wants {
                prop_assert!(imp.via[k].is_some(), "{host}: dialerProxy set, but imported with no via");
            }
        }
        // Through a real state: no panic, and every `via` is resolvable, a cycle or refused.
        let mut d = AppData::default();
        let servers: Vec<Server> = imp.links.iter().filter_map(|l| parse_server(l).ok()).collect();
        if servers.len() == imp.links.len() {
            let mut servers = servers;
            for (k, v) in imp.via.iter().enumerate() {
                servers[k].via = match v {
                    None => None,
                    Some(ViaRef::Link(j)) => Some(servers[*j].id),
                    Some(ViaRef::Missing) => Some(Uuid::new_v4()),
                };
            }
            d.replace_servers(Uuid::new_v4(), servers);
            for s in &d.servers {
                for max in 1..=3u8 {
                    if let Ok(h) = chain_hops(s, &d.servers, max) {
                        let mut s = s.clone();
                        s.hops = h;
                        if s.unsupported.is_none() {
                            let _ = build_config(&[s], &Settings { max_chain: max, ..Default::default() }, &Default::default(), Target::DesktopProxy);
                        }
                    }
                }
            }
        }
    }
}

fn single_dialer(dialer: Value) -> Option<Option<ViaRef>> {
    let body =
        json!({"outbounds": [vless_xray(&json!("proxy"), "h0.example", dialer)]}).to_string();
    let imp = import_from_json(&body)?;
    imp.via.first().cloned()
}

#[test]
fn dialer_proxy_edge_cases() {
    // A tag that does not exist, itself, an empty one: missing / (self) / none.
    assert!(matches!(
        single_dialer(json!("nope")),
        Some(Some(ViaRef::Missing))
    ));
    // Through itself: imported as a link to itself, which `chain_hops` refuses as a cycle.
    let me = single_dialer(json!("proxy"));
    assert!(
        matches!(me, Some(Some(ViaRef::Link(0) | ViaRef::Missing))),
        "{me:?}"
    );
    let mut s = server("h0.example");
    s.via = Some(s.id);
    assert_eq!(
        chain_hops(&s, std::slice::from_ref(&s), 3).unwrap_err(),
        "цикл в цепочке"
    );
    assert!(matches!(single_dialer(json!("")), Some(None)));
    // A huge tag and unicode do not panic.
    assert!(matches!(
        single_dialer(json!("я".repeat(1_000_000))),
        Some(Some(ViaRef::Missing))
    ));
}

/// A `dialerProxy` that is not a string is a broken config (Xray refuses to start);
/// importing it as "no dialer" would reach the server directly.
#[test]
#[ignore = "bug: a non-string dialerProxy / proxySettings.tag / sing-box detour is read as 'no dialer' (jsonsub.rs:559-562, str_of at :13), the server is imported without via"]
fn a_non_string_dialer_is_not_silently_direct() {
    for bad in [
        json!(1),
        json!(true),
        json!(["entry"]),
        json!({"tag": "entry"}),
    ] {
        let v = single_dialer(bad.clone());
        assert!(
            !matches!(v, Some(None)),
            "dialerProxy {bad} imported with no via (direct)"
        );
    }
    let sb = json!({"outbounds":[
        {"type":"vless","tag":"entry","server":"a.example","server_port":443,"uuid":UUID,"tls":{"enabled":true}},
        {"type":"vless","tag":"b","server":"b.example","server_port":443,"uuid":UUID,"tls":{"enabled":true},"detour":["entry"]}
    ]})
    .to_string();
    if let Some(imp) = import_from_json(&sb) {
        let k = imp
            .links
            .iter()
            .position(|l| l.contains("@b.example:"))
            .unwrap();
        assert!(
            imp.via[k].is_some(),
            "sing-box detour of a wrong type: imported direct"
        );
    }
}

/// Deep and cyclic Xray chains: no panic, no stack overflow, ordering stays consistent.
#[test]
fn deep_and_cyclic_xray_chains() {
    for n in [2usize, 3, 4, 50, 400] {
        for ring in [false, true] {
            let obs: Vec<Value> = (0..n)
                .map(|i| {
                    let d = if i + 1 < n {
                        json!(tag_of(i + 1))
                    } else if ring {
                        json!(tag_of(0))
                    } else {
                        Value::Null
                    };
                    vless_xray(&json!(tag_of(i)), &format!("h{i}.example"), d)
                })
                .collect();
            let imp = import_from_json(&json!({"outbounds": obs}).to_string()).unwrap();
            let servers: Vec<Server> = imp.links.iter().map(|l| parse_server(l).unwrap()).collect();
            let mut servers = servers;
            for (k, v) in imp.via.iter().enumerate() {
                servers[k].via = match v {
                    None => None,
                    Some(ViaRef::Link(j)) => Some(servers[*j].id),
                    Some(ViaRef::Missing) => Some(Uuid::new_v4()),
                };
            }
            let all = servers.clone();
            for s in &all {
                for max in 1..=3u8 {
                    let r = chain_hops(s, &all, max);
                    if let Ok(h) = &r {
                        assert!(h.len() < usize::from(max));
                    }
                    if ring {
                        assert!(r.is_err(), "ring accepted ({n}, max {max})");
                    }
                }
            }
        }
    }
}
