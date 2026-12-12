//! Prometheus metrics: gauges from the database and the cores, in the text exposition format.

use std::fmt::Write;

use crate::{App, AppResult};

/// One metric: name, help, type (`gauge` or `counter`), and `(labels, value)` samples.
pub struct Metric {
    pub name: &'static str,
    pub help: &'static str,
    pub kind: &'static str,
    pub samples: Vec<(String, f64)>,
}

impl Metric {
    pub fn one(name: &'static str, help: &'static str, kind: &'static str, value: f64) -> Metric {
        Metric { name, help, kind, samples: vec![(String::new(), value)] }
    }
}

/// `# HELP`, `# TYPE` and one line per sample: `name{labels} value`.
pub fn exposition(metrics: &[Metric]) -> String {
    let mut out = String::new();
    for m in metrics {
        let _ = writeln!(out, "# HELP {} {}", m.name, m.help);
        let _ = writeln!(out, "# TYPE {} {}", m.name, m.kind);
        for (labels, v) in &m.samples {
            if labels.is_empty() {
                let _ = writeln!(out, "{} {}", m.name, v);
            } else {
                let _ = writeln!(out, "{}{{{}}} {}", m.name, labels, v);
            }
        }
    }
    out
}

impl App {
    /// Everything the panel knows about itself now; the API adds its request counters.
    pub async fn metrics(&self) -> AppResult<Vec<Metric>> {
        let db = self.metrics.snapshot().await?;
        let online = self.core.online().await.map(|o| o.len()).unwrap_or(0);
        let users = db.users_by_status.iter().map(|(s, n)| (format!("status=\"{s}\""), *n as f64)).collect();
        Ok(vec![
            Metric { name: "unbihex_users", help: "Users by status.", kind: "gauge", samples: users },
            Metric::one("unbihex_users_online", "Users connected to the panel's own core.", "gauge", online as f64),
            Metric::one("unbihex_traffic_used_bytes", "Traffic of all users since their last reset.", "gauge", db.used_traffic as f64),
            Metric::one("unbihex_traffic_lifetime_bytes", "Traffic of all users ever.", "counter", db.lifetime_traffic as f64),
            Metric::one("unbihex_deliveries_pending", "Notifications waiting to be sent.", "gauge", db.deliveries_pending as f64),
            Metric::one("unbihex_deliveries_failed", "Notifications that gave up (kept 30 days).", "gauge", db.deliveries_failed as f64),
            Metric::one("unbihex_outbox_lag", "Changes the core has not taken yet.", "gauge", db.outbox_lag as f64),
            Metric::one("unbihex_nodes_enabled", "Enabled nodes.", "gauge", db.nodes_enabled as f64),
            Metric::one("unbihex_nodes_connected", "Nodes that answered the last check.", "gauge", db.nodes_connected as f64),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exposition_format() {
        let m = vec![
            Metric { name: "a_users", help: "Users.", kind: "gauge", samples: vec![("status=\"active\"".into(), 3.0), ("status=\"limited\"".into(), 1.0)] },
            Metric::one("a_lag", "Lag.", "gauge", 0.0),
        ];
        assert_eq!(
            exposition(&m),
            "# HELP a_users Users.\n# TYPE a_users gauge\na_users{status=\"active\"} 3\na_users{status=\"limited\"} 1\n# HELP a_lag Lag.\n# TYPE a_lag gauge\na_lag 0\n"
        );
    }
}
