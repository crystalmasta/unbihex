#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Property and hostile-input tests for `detour` chains (SPEC §11.19):
//! `Config::validate` / `build_order` on random graphs, checked by an
//! independent oracle.

use std::collections::{HashMap, HashSet};

use proptest::prelude::*;
use unbihex_engine::config::{Config, OutboundConfig};
use unbihex_engine::outbound::{MAX_CHAIN, build_order};

#[derive(Debug, Clone)]
enum Kind {
    Socks(Option<usize>),
    Direct,
    Block,
    Balancer(Vec<usize>),
}

/// The tag pool is small so duplicates, self references and cycles are common;
/// an index >= POOL names a tag that does not exist.
const POOL: usize = 12;

fn tag(i: usize) -> String {
    if i >= POOL {
        "missing".into()
    } else if i % 5 == 4 {
        format!("тег-{i}\u{202e}\"\\")
    } else {
        format!("t{i}")
    }
}

fn kind_strategy() -> impl Strategy<Value = (usize, Kind)> {
    let r = 0..=POOL;
    (
        0..POOL,
        prop_oneof![
            4 => proptest::option::of(r.clone()).prop_map(Kind::Socks),
            1 => Just(Kind::Direct),
            1 => Just(Kind::Block),
            2 => proptest::collection::vec(r, 0..6).prop_map(Kind::Balancer),
        ],
    )
}

fn to_json(items: &[(usize, Kind)]) -> serde_json::Value {
    let v: Vec<_> = items
        .iter()
        .map(|(t, k)| match k {
            Kind::Socks(d) => serde_json::json!({"type":"socks","tag":tag(*t),"server":"192.0.2.1",
                "port":1080,"detour":d.map(tag)}),
            Kind::Direct => serde_json::json!({"type":"direct","tag":tag(*t)}),
            Kind::Block => serde_json::json!({"type":"block","tag":tag(*t)}),
            Kind::Balancer(m) => serde_json::json!({"type":"balancer","tag":tag(*t),
                "outbounds": m.iter().map(|&i| tag(i)).collect::<Vec<_>>()}),
        })
        .collect();
    serde_json::Value::Array(v)
}

type ByTag<'a> = HashMap<&'a str, &'a OutboundConfig>;

fn is_plain(c: &OutboundConfig) -> bool {
    matches!(c, OutboundConfig::Direct(_) | OutboundConfig::Block(_))
}

/// Number of servers in a row ending at `c`; panics on a cycle.
fn depth(c: &OutboundConfig, by: &ByTag, seen: &mut HashSet<String>) -> usize {
    match c {
        OutboundConfig::Direct(_) | OutboundConfig::Block(_) => 0,
        OutboundConfig::Balancer(b) => {
            let key = format!("g:{}", b.tag);
            assert!(seen.insert(key.clone()), "cycle through group {}", b.tag);
            let d = b
                .outbounds
                .iter()
                .filter_map(|m| by.get(m.as_str()))
                .map(|m| depth(m, by, seen))
                .max()
                .unwrap_or(0);
            seen.remove(&key);
            d
        }
        other => {
            let key = format!("s:{}", other.tag());
            assert!(seen.insert(key.clone()), "cycle at {}", other.tag());
            let d = match other.detour() {
                None => 0,
                Some(t) => {
                    let a = by
                        .get(t)
                        .unwrap_or_else(|| panic!("accepted unknown detour {t}"));
                    assert!(!is_plain(a), "accepted detour to direct/block");
                    no_plain_members(a, by);
                    depth(a, by, seen)
                }
            };
            seen.remove(&key);
            1 + d
        }
    }
}

/// A detour target that is a group must not have direct/block members.
fn no_plain_members(c: &OutboundConfig, by: &ByTag) {
    if let OutboundConfig::Balancer(b) = c {
        for m in &b.outbounds {
            let m = by.get(m.as_str()).expect("member exists");
            assert!(
                !is_plain(m),
                "accepted detour through a group with a direct/block member"
            );
            no_plain_members(m, by);
        }
    }
}

fn check_accepted(cfgs: &[OutboundConfig]) {
    let by: ByTag = cfgs.iter().map(|c| (c.tag(), c)).collect();
    assert_eq!(by.len(), cfgs.len(), "duplicate tags accepted");
    for c in cfgs {
        let d = depth(c, &by, &mut HashSet::new());
        assert!(d <= MAX_CHAIN, "accepted chain of {d} at {}", c.tag());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn validate_is_sound_on_random_graphs(items in proptest::collection::vec(kind_strategy(), 0..50)) {
        let json = to_json(&items);
        let cfgs: Vec<OutboundConfig> = serde_json::from_value(json.clone()).expect("shape is valid");
        // build_order terminates without a panic even with duplicate tags.
        let _ = build_order(&cfgs);
        let text = serde_json::json!({"outbounds": json, "route": {"final": tag(0)}}).to_string();
        if let Ok(c) = Config::from_json(&text) {
            check_accepted(&c.outbounds);
            let order = build_order(&c.outbounds).expect("validated");
            let mut s = order.clone();
            s.sort_unstable();
            prop_assert_eq!(s, (0..c.outbounds.len()).collect::<Vec<_>>());
            let pos: HashMap<&str, usize> =
                order.iter().enumerate().map(|(p, &i)| (c.outbounds[i].tag(), p)).collect();
            for o in &c.outbounds {
                if let Some(d) = o.detour() {
                    prop_assert!(pos[d] < pos[o.tag()]);
                }
            }
        }
    }

    /// A straight line of n servers is accepted iff n <= MAX_CHAIN; a ring never.
    #[test]
    fn line_and_ring(n in 1usize..POOL, ring in any::<bool>()) {
        let items: Vec<(usize, Kind)> = (0..n).map(|i| {
            let d = if i == 0 { ring.then_some(n - 1) } else { Some(i - 1) };
            (i, Kind::Socks(d))
        }).collect();
        let cfgs: Vec<OutboundConfig> = serde_json::from_value(to_json(&items)).unwrap();
        let r = build_order(&cfgs);
        if ring { prop_assert!(r.is_err()); } else { prop_assert_eq!(r.is_ok(), n <= MAX_CHAIN); }
    }
}

#[test]
fn long_chain_and_ring_do_not_overflow_the_stack() {
    let line: Vec<serde_json::Value> = (0..20_000)
        .map(|i| {
            let d = if i == 0 { serde_json::Value::Null } else { format!("s{}", i - 1).into() };
            serde_json::json!({"type":"socks","tag":format!("s{i}"),"server":"192.0.2.1","port":1,"detour":d})
        })
        .collect();
    let cfgs: Vec<OutboundConfig> = serde_json::from_value(line.into()).unwrap();
    assert!(build_order(&cfgs).is_err());
    let ring: Vec<serde_json::Value> = (0..20_000)
        .map(|i| {
            serde_json::json!({"type":"socks","tag":format!("s{i}"),"server":"192.0.2.1","port":1,
            "detour":format!("s{}", (i + 1) % 20_000)})
        })
        .collect();
    let cfgs: Vec<OutboundConfig> = serde_json::from_value(ring.into()).unwrap();
    assert!(build_order(&cfgs).is_err());
}

fn one(detour: serde_json::Value) -> String {
    serde_json::json!({"outbounds":[{"type":"socks","tag":"a","server":"192.0.2.1","port":1,"detour":detour},
        {"type":"socks","tag":"b","server":"192.0.2.1","port":1}],"route":{"final":"a"}})
    .to_string()
}

#[test]
fn hostile_detour_values() {
    for bad in [
        serde_json::json!(1),
        serde_json::json!(true),
        serde_json::json!([]),
        serde_json::json!(["b"]),
        serde_json::json!({}),
        serde_json::json!({"tag":"b"}),
        serde_json::json!(1.5e300),
    ] {
        assert!(Config::from_json(&one(bad.clone())).is_err(), "{bad}");
    }
    for s in [
        "".to_string(),
        "детур\u{0}\u{202e}😀".to_string(),
        "x".repeat(5_000_000),
    ] {
        let e = Config::from_json(&one(s.into())).unwrap_err().to_string();
        assert!(e.contains("not found"), "{}", &e[..e.len().min(200)]);
    }
    Config::from_json(&one(serde_json::Value::Null)).unwrap();
    Config::from_json(&one("b".into())).unwrap();
    for raw in [
        r#""detour":"#,
        r#""detour":"\ud800""#,
        r#""detour":"\u0000""#,
    ] {
        let t = format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"a","server":"1.1.1.1","port":1,{raw}}}]}}"#
        );
        let _ = Config::from_json(&t);
    }
}
