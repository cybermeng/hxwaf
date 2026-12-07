use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hxwaf_ratelimit::run_hotkey_sync_loop;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;

use crate::state::SharedState;

/// Pure-Rust Linux `/proc/stat` CPU utilization sampler driving L0..L3 overload hysteresis.
#[derive(Debug, Default)]
struct ProcCpuSampler {
    prev: Option<(u64, u64)>,
}

impl ProcCpuSampler {
    fn sample_cpu_pct(&mut self) -> Option<u8> {
        let content = std::fs::read_to_string("/proc/stat").ok()?;
        let next = parse_proc_stat_totals(&content)?;
        let pct = self.prev.and_then(|prev| compute_delta_cpu_pct(prev, next));
        self.prev = Some(next);
        pct
    }
}

fn parse_proc_stat_totals(content: &str) -> Option<(u64, u64)> {
    let first = content.lines().find(|l| l.starts_with("cpu "))?;
    let cols: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if cols.len() < 4 {
        return None;
    }
    let total: u64 = cols.iter().take(8).sum();
    let idle = cols[3].saturating_add(cols.get(4).copied().unwrap_or(0));
    let busy = total.saturating_sub(idle);
    Some((busy, total))
}

fn compute_delta_cpu_pct(prev: (u64, u64), next: (u64, u64)) -> Option<u8> {
    let total_delta = next.1.saturating_sub(prev.1);
    if total_delta == 0 {
        return None;
    }
    let busy_delta = next.0.saturating_sub(prev.0);
    Some(((busy_delta.saturating_mul(100)) / total_delta).min(100) as u8)
}

/// Periodically pulls signed policy bundles and high-frequency emergency lists, monitors host CPU
/// when `overload_auto_enabled` is true, and optionally runs bidirectional UDP hot-key gossip.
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
        let counter_interval =
            Duration::from_millis(self.state.config.counter_sync.flush_interval_ms.max(200));
        let mut counter_tick = tokio::time::interval(counter_interval);
        let mut cpu_tick = tokio::time::interval(Duration::from_secs(1));
        policy_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        emergency_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        counter_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        cpu_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut cpu_sampler = ProcCpuSampler::default();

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
                _ = counter_tick.tick(), if self.state.config.counter_sync.enabled => {
                    if let Err(err) = self.state.flush_counters_if_enabled().await {
                        eprintln!("counter sync flush error: {err}");
                    }
                }
                _ = cpu_tick.tick(), if self.state.config.overload_auto_enabled => {
                    if !self.state.is_overload_manual_pinned() {
                        if let Some(pct) = cpu_sampler.sample_cpu_pct() {
                            let _ = self.state.update_overload_cpu(pct);
                        }
                    }
                }
            }
        }

        if let Some(h) = sync_handle {
            h.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_proc_stat_cpu_delta_accurately() {
        let s1 = "cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\n";
        let s2 = "cpu  180 0 70 850 0 0 0 0 0 0\ncpu0 90 0 35 425 0 0 0 0 0 0\n";
        let t1 = parse_proc_stat_totals(s1).unwrap();
        let t2 = parse_proc_stat_totals(s2).unwrap();
        // Total delta = 100, busy delta = 100 (80 user + 20 sys, 0 idle) -> 100%.
        assert_eq!(compute_delta_cpu_pct(t1, t2), Some(100));

        let s3 = "cpu  190 0 75 935 0 0 0 0 0 0\n";
        let t3 = parse_proc_stat_totals(s3).unwrap();
        // Total delta = 100, busy delta = 15 -> 15%.
        assert_eq!(compute_delta_cpu_pct(t2, t3), Some(15));
    }
}
