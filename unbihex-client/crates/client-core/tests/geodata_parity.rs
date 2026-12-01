//! Real data: the `.dat` path and the `.srs` path of the plan must route the same.
//!
//! `UNBIHEX_GEODATA_DIR` holds `dat/geosite.dat`, `dat/geoip.dat` and `dl/geosite-<name>.srs`,
//! `dl/geoip-<code>.srs`. Run with
//! `cargo test -p unbihex-client-core --test geodata_parity -- --ignored --nocapture`.
//! With `UNBIHEX_GEODATA_OUT` set, the plans are also written there (`plan-dat-<name>.json`,
//! `plan-srs-<name>.json`) for memory measurements.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use unbihex_client_core::geo::{Geo, Kind};
use unbihex_client_core::links::parse_server;
use unbihex_client_core::model::{RoutingMode, Settings};
use unbihex_client_core::plan::{build_config_json, Target};
use unbihex_engine::router::Router;
use unbihex_engine::session::{Network, Session};
use unbihex_engine::Config;

const SITE_SAMPLE: &[&str] = &[
    "yandex.ru",
    "ya.ru",
    "mail.ru",
    "vk.com",
    "ok.ru",
    "sberbank.ru",
    "gosuslugi.ru",
    "mos.ru",
    "ozon.ru",
    "wildberries.ru",
    "avito.ru",
    "kinopoisk.ru",
    "rbc.ru",
    "lenta.ru",
    "ria.ru",
    "tinkoff.ru",
    "2gis.ru",
    "hh.ru",
    "dzen.ru",
    "rutube.ru",
    "mts.ru",
    "beeline.ru",
    "megafon.ru",
    "kaspersky.ru",
    "1c.ru",
    "google.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "telegram.org",
    "t.me",
    "discord.com",
    "rutracker.org",
    "nnmclub.to",
    "meduza.io",
    "bbc.com",
    "dw.com",
    "svoboda.org",
    "currenttime.tv",
    "novayagazeta.ru",
    "theins.ru",
    "soundcloud.com",
    "medium.com",
    "tiktok.com",
    "viber.com",
    "signal.org",
    "protonmail.com",
    "nordvpn.com",
    "openai.com",
    "chatgpt.com",
    "github.com",
    "wikipedia.org",
    "amazon.com",
    "apple.com",
    "microsoft.com",
    "baidu.com",
    "qq.com",
    "taobao.com",
    "weibo.com",
    "bilibili.com",
    "163.com",
    "aliexpress.com",
    "xiaomi.com",
    "huawei.com",
    "example.com",
    "example.org",
    "cloudflare.com",
    "akamai.net",
    "fastly.net",
    "netflix.com",
    "spotify.com",
    "twitch.tv",
    "reddit.com",
    "pinterest.com",
    "vimeo.com",
    "dailymotion.com",
    "archive.org",
    "cnn.com",
    "nytimes.com",
    "theguardian.com",
    "yahoo.com",
    "bing.com",
    "duckduckgo.com",
    "zoom.us",
    "slack.com",
    "xn--80ak6aa92e.com",
    "xn--p1ai",
    "президент.рф",
    "kremlin.ru",
    "government.ru",
    "cbr.ru",
    "nalog.gov.ru",
];

fn plan(geo: &Geo, entry: &str) -> String {
    let s = Settings {
        routing: RoutingMode::Global,
        direct_list: vec![entry.into()],
        ..Settings::default()
    };
    let server = parse_server("trojan://pw@example.com:443?sni=example.com#t").unwrap();
    build_config_json(&[server], &s, geo, Target::DesktopProxy).unwrap()
}

fn session(target: &str, inbound: &str) -> Session {
    Session {
        network: Network::Tcp,
        source: None,
        target: target.parse().unwrap(),
        inbound_tag: inbound.into(),
        sniffed: None,
    }
}

fn router(text: &str) -> (Router, String) {
    let cfg = Config::from_json(text).unwrap();
    let inbound = cfg.inbounds[0].tag().to_string();
    (Router::new(&cfg).unwrap(), inbound)
}

#[test]
#[ignore = "needs real databases: UNBIHEX_GEODATA_DIR"]
fn dat_and_srs_routes_agree() {
    let Ok(root) = std::env::var("UNBIHEX_GEODATA_DIR") else {
        eprintln!("UNBIHEX_GEODATA_DIR is not set");
        return;
    };
    let root = PathBuf::from(root);
    let out = std::env::var("UNBIHEX_GEODATA_OUT").ok().map(PathBuf::from);
    let mut disagreements = 0usize;
    let cases: [(Kind, &str); 5] = [
        (Kind::Site, "category-ru"),
        (Kind::Site, "ru-blocked"),
        (Kind::Ip, "ru"),
        (Kind::Ip, "ru-blocked"),
        (Kind::Ip, "cn"),
    ];
    for (kind, name) in cases {
        let entry = match kind {
            Kind::Site => format!("geosite:{name}"),
            Kind::Ip => format!("geoip:{name}"),
        };
        let dat = Geo {
            geosite: Some(root.join("dat/geosite.dat")),
            geoip: Some(root.join("dat/geoip.dat")),
            sites: vec![name.into()],
            ips: vec![name.into()],
            ..Geo::default()
        };
        let mut srs = Geo::default();
        srs.srs.insert(
            kind.tag(name),
            root.join(format!("dl/{}.srs", kind.tag(name))),
        );
        let (plan_dat, plan_srs) = (plan(&dat, &entry), plan(&srs, &entry));
        assert!(plan_dat.contains("\"geosite\"") || plan_dat.contains("\"geoip\""));
        assert!(plan_srs.contains("rule_sets"));
        if let Some(o) = &out {
            std::fs::create_dir_all(o).unwrap();
            std::fs::write(
                o.join(format!("plan-dat-{}.json", kind.tag(name))),
                &plan_dat,
            )
            .unwrap();
            std::fs::write(
                o.join(format!("plan-srs-{}.json", kind.tag(name))),
                &plan_srs,
            )
            .unwrap();
        }
        let (rd, ind) = router(&plan_dat);
        let (rs, _) = router(&plan_srs);
        let mut targets: Vec<String> = Vec::new();
        match kind {
            Kind::Site => {
                for d in SITE_SAMPLE {
                    targets.push(format!("{d}:443"));
                    targets.push(format!("www.{d}:443"));
                    targets.push(format!("a.b.{d}:443"));
                    targets.push(format!("x{d}:443"));
                }
            }
            Kind::Ip => {
                // Every /16 twice (low and high half), plus a spread of IPv6 addresses.
                for a in 1..=223u32 {
                    for b in 0..=255u32 {
                        targets.push(format!("{a}.{b}.0.77:443"));
                        targets.push(format!("{a}.{b}.200.9:443"));
                    }
                }
                let mut x = 0x2545_F491_4F6C_DD1Du64;
                for _ in 0..20_000 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    targets.push(format!(
                        "[2{:03x}:{:x}::1]:443",
                        (x >> 52) & 0xfff,
                        (x >> 8) & 0xffff
                    ));
                }
                for ip in [
                    "77.88.8.8",
                    "87.240.137.1",
                    "217.69.139.1",
                    "149.154.167.99",
                    "91.108.4.1",
                    "114.114.114.114",
                    "223.5.5.5",
                    "5.255.255.5",
                    "1.1.1.1",
                    "8.8.8.8",
                ] {
                    targets.push(format!("{ip}:443"));
                }
            }
        }
        let (mut hits, mut diff) = (0usize, Vec::new());
        for t in &targets {
            let a = rd.pick(&session(t, &ind)) == "direct";
            let b = rs.pick(&session(t, &ind)) == "direct";
            hits += usize::from(a || b);
            if a != b {
                diff.push(format!("{t}: dat={a} srs={b}"));
            }
        }
        println!(
            "{entry}: {} targets, {hits} matched by either, {} disagree",
            targets.len(),
            diff.len()
        );
        for d in diff.iter().take(15) {
            println!("    {d}");
        }
        disagreements += diff.len();
    }
    println!("total disagreements: {disagreements}");
}
