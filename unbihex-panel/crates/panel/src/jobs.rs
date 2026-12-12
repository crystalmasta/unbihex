//! Background jobs: each runs one step of a use case on its own interval until shutdown.
//! A failing step is logged (and raises an alarm where the use case does) and the job goes on.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use panel_app::App;
use tokio::task::JoinSet;

/// More 5xx answers than this in a minute raise the `errors` alarm.
const ERROR_SPIKE_PER_MINUTE: u64 = 20;

fn every<F, Fut>(jobs: &mut JoinSet<()>, name: &'static str, period: Duration, app: Arc<App>, step: F)
where
    F: Fn(Arc<App>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), String>> + Send,
{
    jobs.spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = step(app.clone()).await {
                tracing::warn!(job = name, "{e}");
            }
        }
    });
}

/// Starts every job; they stop when the set is dropped.
pub fn start(app: Arc<App>) -> JoinSet<()> {
    let mut jobs = JoinSet::new();
    every(&mut jobs, "core-outbox", Duration::from_secs(1), app.clone(), |a| async move {
        a.pump_core().await.map(drop).map_err(|e| e.message)
    });
    every(&mut jobs, "core-sync", Duration::from_secs(300), app.clone(), |a| async move { a.sync_core().await.map_err(|e| e.message) });
    every(&mut jobs, "usage", Duration::from_secs(10), app.clone(), |a| async move { a.collect_usage().await.map_err(|e| e.message) });
    every(&mut jobs, "time", Duration::from_secs(30), app.clone(), |a| async move {
        a.enforce_time().await.map(drop).map_err(|e| e.message)
    });
    every(&mut jobs, "reminders", Duration::from_secs(600), app.clone(), |a| async move {
        a.remind_expiring().await.map(drop).map_err(|e| e.message)
    });
    every(&mut jobs, "notify", Duration::from_secs(2), app.clone(), |a| async move {
        a.pump_notifications().await.map(drop).map_err(|e| e.message)
    });
    every(&mut jobs, "deliver", Duration::from_secs(5), app.clone(), |a| async move { a.deliver_due().await.map(drop).map_err(|e| e.message) });
    every(&mut jobs, "purge-deliveries", Duration::from_secs(6 * 3600), app.clone(), |a| async move {
        a.purge_deliveries().await.map(drop).map_err(|e| e.message)
    });
    every(&mut jobs, "nodes", Duration::from_secs(15), app.clone(), |a| async move { a.check_nodes().await.map(drop).map_err(|e| e.message) });
    jobs.spawn(error_spikes(app));
    jobs
}

/// Watches the 5xx answers of both listeners.
async fn error_spikes(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    let mut last = panel_api::observe::server_errors();
    loop {
        tick.tick().await;
        let now = panel_api::observe::server_errors();
        let minute = now - last;
        last = now;
        if minute > ERROR_SPIKE_PER_MINUTE {
            app.alerts.raise("errors", &format!("{minute} server errors in the last minute: see the log")).await;
        } else {
            app.alerts.clear("errors", "Server errors are back to normal").await;
        }
    }
}
