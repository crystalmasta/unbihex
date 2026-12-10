//! Owner alarms: a problem is announced once when it starts and once when it ends, however
//! often the jobs see it in between.

use std::collections::HashSet;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::ports::AlertSink;

/// Known problems, by key (`core`, `traffic`, `errors`, …).
#[derive(Default)]
pub struct Alerts {
    sinks: Vec<Arc<dyn AlertSink>>,
    open: Mutex<HashSet<String>>,
}

impl Alerts {
    pub fn new(sinks: Vec<Arc<dyn AlertSink>>) -> Self {
        Alerts { sinks, open: Mutex::new(HashSet::new()) }
    }

    /// Announces `text` when the problem `key` was not open; true when it was announced.
    pub async fn raise(&self, key: &str, text: &str) -> bool {
        if !self.open.lock().insert(key.to_owned()) {
            return false;
        }
        tracing::warn!(alert = key, "{text}");
        self.send(&format!("⚠️ {text}")).await;
        true
    }

    /// Announces that the problem `key` is over; true when it was open.
    pub async fn clear(&self, key: &str, text: &str) -> bool {
        if !self.open.lock().remove(key) {
            return false;
        }
        tracing::info!(alert = key, "{text}");
        self.send(&format!("✅ {text}")).await;
        true
    }

    pub fn is_open(&self, key: &str) -> bool {
        self.open.lock().contains(key)
    }

    async fn send(&self, text: &str) {
        for s in &self.sinks {
            if let Err(e) = s.send(text).await {
                tracing::warn!("alert not delivered: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;

    #[derive(Default)]
    struct Collect(Mutex<Vec<String>>);

    #[async_trait]
    impl AlertSink for Collect {
        async fn send(&self, text: &str) -> anyhow::Result<()> {
            self.0.lock().push(text.to_owned());
            Ok(())
        }
    }

    #[tokio::test]
    async fn one_message_per_problem_and_one_when_it_ends() {
        let sink = Arc::new(Collect::default());
        let a = Alerts::new(vec![sink.clone()]);
        assert!(a.raise("core", "core down").await);
        assert!(!a.raise("core", "core down").await);
        assert!(a.is_open("core"));
        assert!(!a.clear("traffic", "ok").await);
        assert!(a.clear("core", "core back").await);
        assert!(!a.clear("core", "core back").await);
        assert_eq!(*sink.0.lock(), vec!["⚠️ core down".to_string(), "✅ core back".to_string()]);
    }
}
