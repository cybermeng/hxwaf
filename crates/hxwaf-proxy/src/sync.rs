use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hxwaf_ratelimit::run_hotkey_sync_loop;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;

use crate::state::SharedState;

/// Periodically pulls signed policy bundles and high-frequency emergency lists, and optionally
/// runs bidirectional UDP hot-key gossip without blocking Pingora worker threads.
pub struct PolicySyncBackgroundService {
    pub state: Arc<SharedState>,
}

#[async_trait]
impl BackgroundService for PolicySyncBackgroundService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let sync_cfg = self.state.hot_key_sync_config();
        let sync_handle = if sync_cfg.enabled {
            let rl = Arc::clone(&self.state.rate_limiter);
            let sd = shutdown.clone();
            Some(tokio::spawn(async move {
                run_hotkey_sync_loop(rl, sync_cfg, sd).await;
            }))
        } else {
            None
        };

        let policy_interval =
            Duration::from_millis(self.state.config.policy.poll_interval_ms.max(200));
        let emergency_interval =
            Duration::from_millis(self.state.config.policy.emergency_poll_interval_ms.max(200));

        let mut policy_tick = tokio::time::interval(policy_interval);
        let mut emergency_tick = tokio::time::interval(emergency_interval);
        policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        emergency_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = policy_tick.tick() => {
                    if let Err(err) = self.state.reload_policy_from_source().await {
                        eprintln!("policy sync error (kept active policy): {err}");
                    }
                }
                _ = emergency_tick.tick() => {
                    if let Err(err) = self.state.reload_emergency_from_source().await {
                        eprintln!("emergency list sync error (kept active list): {err}");
                    }
                }
            }
        }

        if let Some(h) = sync_handle {
            h.abort();
        }
    }
}
