//! Server chains (SPEC §11.19): a server reached through another one
//! ([`Server::via`]). Everything here is fail-closed: a chain that cannot be
//! built as the user set it (deleted or unsupported first server, a cycle,
//! more servers than allowed) refuses the server; it never connects directly.

use std::collections::HashSet;

use uuid::Uuid;

use crate::model::Server;

/// `Settings::max_chain` when the user has not chosen.
pub const DEFAULT_MAX_CHAIN: u8 = 2;
/// The engine's own limit (`unbihex_engine::outbound::MAX_CHAIN`): `max_chain` never exceeds it.
pub const ENGINE_MAX_CHAIN: u8 = 3;

/// A `max_chain` setting made valid: 1, 2 or 3.
pub fn clamp_max_chain(n: u8) -> u8 {
    n.clamp(1, ENGINE_MAX_CHAIN)
}

/// The servers `server` is reached through, the nearest to it first (the entry
/// server last): empty without `via`. The copies carry no `hops` of their own.
/// `Err` is the Russian reason the chain is unusable.
pub fn chain_hops(server: &Server, all: &[Server], max_chain: u8) -> Result<Vec<Server>, String> {
    if server.via.is_none() {
        return Ok(Vec::new());
    }
    let max = usize::from(clamp_max_chain(max_chain));
    if max < 2 {
        return Err("цепочки выключены в настройках".into());
    }
    let mut seen: HashSet<Uuid> = HashSet::from([server.id]);
    let mut hops: Vec<Server> = Vec::new();
    let mut cur = server;
    while let Some(next) = cur.via {
        if !seen.insert(next) {
            return Err("цикл в цепочке".into());
        }
        let Some(hop) = all.iter().find(|s| s.id == next) else {
            return Err("промежуточный сервер удалён или недоступен".into());
        };
        if let Some(why) = &hop.unsupported {
            return Err(format!(
                "промежуточный сервер «{}» не поддерживается: {why}",
                hop.name
            ));
        }
        if hops.len() + 2 > max {
            return Err(format!("цепочка длиннее {max}"));
        }
        let mut copy = hop.clone();
        copy.hops = Vec::new();
        hops.push(copy);
        cur = hop;
    }
    Ok(hops)
}

/// Why `server` cannot be used because of its chain, if it cannot.
pub fn chain_problem(server: &Server, all: &[Server], max_chain: u8) -> Option<String> {
    chain_hops(server, all, max_chain).err()
}

/// Ordinal of a hop in the Russian error text; `n` counts from the entry server (1).
fn ordinal(n: usize) -> &'static str {
    match n {
        1 => "первый",
        2 => "второй",
        _ => "третий",
    }
}

/// Engine tag of a hop outbound.
pub fn hop_tag(id: Uuid) -> String {
    format!("via-{id}")
}

/// Splits an engine error that names a hop outbound (`chain: hop "via-<id>": reason`
/// at connection time, `outbound via-<id>: reason` when building) into
/// `("первый сервер (имя) недоступен", reason)`. `hops`: [`Server::hops`] of the
/// server the connection was for. `None` when the text names none of them.
pub fn explain_hop(text: &str, hops: &[Server]) -> Option<(String, String)> {
    let start = text.find("via-")? + "via-".len();
    let rest = &text[start..];
    let id: Uuid = rest.get(..36)?.parse().ok()?;
    let i = hops.iter().position(|h| h.id == id)?;
    let reason = rest[36..]
        .trim_start_matches(['"', ':', ' '])
        .trim()
        .to_string();
    let head = format!(
        "{} сервер ({}) недоступен",
        ordinal(hops.len() - i),
        hops[i].name
    );
    Some((head, reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::parse_server;

    fn srv(name: &str) -> Server {
        let mut s = parse_server(&format!(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@{name}.com:443?security=tls#{name}"
        ))
        .unwrap();
        s.name = name.into();
        s
    }

    #[test]
    fn no_via_means_no_hops_even_with_chains_off() {
        let a = srv("a");
        assert!(chain_hops(&a, std::slice::from_ref(&a), 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn limit_cycle_and_missing_hop() {
        let (mut a2, mut a, mut b) = (srv("a2"), srv("a"), srv("b"));
        b.via = Some(a.id);
        let all = |a2: &Server, a: &Server, b: &Server| vec![a2.clone(), a.clone(), b.clone()];
        // A -> B fits 2 and 3, not 1.
        assert_eq!(chain_hops(&b, &all(&a2, &a, &b), 2).unwrap()[0].id, a.id);
        assert!(chain_hops(&b, &all(&a2, &a, &b), 1)
            .unwrap_err()
            .contains("выключены"));
        // A2 -> A -> B needs 3.
        a.via = Some(a2.id);
        let hops = chain_hops(&b, &all(&a2, &a, &b), 3).unwrap();
        assert_eq!(hops.iter().map(|h| h.id).collect::<Vec<_>>(), [a.id, a2.id]);
        assert_eq!(
            chain_hops(&b, &all(&a2, &a, &b), 2).unwrap_err(),
            "цепочка длиннее 2"
        );
        // Four servers never fit, whatever the setting says.
        let a3 = srv("a3");
        a2.via = Some(a3.id);
        let list = vec![a3.clone(), a2.clone(), a.clone(), b.clone()];
        assert_eq!(chain_hops(&b, &list, 9).unwrap_err(), "цепочка длиннее 3");
        // A cycle, also through itself.
        a.via = Some(b.id);
        let list = vec![a3.clone(), a2.clone(), a.clone(), b.clone()];
        assert_eq!(chain_hops(&b, &list, 3).unwrap_err(), "цикл в цепочке");
        let mut me = srv("me");
        me.via = Some(me.id);
        assert_eq!(
            chain_hops(&me, std::slice::from_ref(&me), 3).unwrap_err(),
            "цикл в цепочке"
        );
        // A removed or unsupported first server.
        assert!(chain_hops(&b, std::slice::from_ref(&b), 3)
            .unwrap_err()
            .contains("удалён"));
        a.via = None;
        a.unsupported = Some("нет".into());
        assert!(chain_hops(&b, &[a, b.clone()], 3)
            .unwrap_err()
            .contains("не поддерживается"));
    }

    #[test]
    fn hop_errors_name_the_server() {
        let (a, a2) = (srv("первый-а"), srv("второй-а"));
        let hops = vec![a2.clone(), a.clone()];
        let text = format!("chain: hop \"{}\": connection refused", hop_tag(a.id));
        let (head, reason) = explain_hop(&text, &hops).unwrap();
        assert_eq!(head, "первый сервер (первый-а) недоступен");
        assert_eq!(reason, "connection refused");
        let text = format!("x chain: hop \"{}\": tls", hop_tag(a2.id));
        assert!(explain_hop(&text, &hops)
            .unwrap()
            .0
            .starts_with("второй сервер"));
        assert!(explain_hop("chain: hop \"via-zzz\": e", &hops).is_none());
        assert!(explain_hop("plain", &hops).is_none());
    }
}
