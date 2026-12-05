use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use twaf_config::{
    HealthState, OriginCloakingEvaluator, ProxyConfig, RouteConfig, TrustedHopTable,
};
use twaf_core::{detect_runtime_profile, OverloadLevel, RuntimeProfile};
use twaf_telemetry::{AsyncAccessLogger, MetricsRegistry};

/// Shared lock-free / read-mostly state accessed by Pingora workers and the Admin HTTP service.
pub struct SharedState {
    pub config: ProxyConfig,
    pub trusted_hops: TrustedHopTable,
    pub origin_cloaking: OriginCloakingEvaluator,
    pub metrics: Arc<MetricsRegistry>,
    pub access_logger: AsyncAccessLogger,
    pub runtime_profile: RuntimeProfile,
    fail_open: AtomicBool,
    initialized: AtomicBool,
    lkg_loaded: AtomicBool,
    draining: AtomicBool,
    req_seq: AtomicU64,
    rr_counter: AtomicUsize,
}

impl SharedState {
    pub fn from_config(config: ProxyConfig) -> Result<Arc<Self>, String> {
        let trusted_hops =
            TrustedHopTable::compile(&config.trusted_hops).map_err(|e| e.to_string())?;
        let origin_cloaking = OriginCloakingEvaluator::compile(
            &config.origin_cloaking.allowed_cdn_cidrs,
            &config.origin_cloaking.never_drop_infrastructure_cidrs,
        )
        .map_err(|e| e.to_string())?;

        let runtime_profile = detect_runtime_profile();
        let profile_label = match runtime_profile {
            RuntimeProfile::Full => "Full",
            RuntimeProfile::Vm => "VM",
            RuntimeProfile::K8s => "K8s",
            RuntimeProfile::Legacy => "Legacy",
        };
        let metrics = Arc::new(MetricsRegistry::new(profile_label));
        metrics
            .fail_open_active
            .store(config.global_fail_open, Ordering::Relaxed);

        let access_logger = match &config.access_log_path {
            Some(path) => {
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| format!("open access_log_path {path}: {e}"))?;
                AsyncAccessLogger::with_writer(
                    config.access_log_capacity,
                    file,
                    Arc::clone(&metrics),
                )
            }
            None => AsyncAccessLogger::stdout(config.access_log_capacity, Arc::clone(&metrics)),
        };

        Ok(Arc::new(Self {
            fail_open: AtomicBool::new(config.global_fail_open),
            config,
            trusted_hops,
            origin_cloaking,
            metrics,
            access_logger,
            runtime_profile,
            initialized: AtomicBool::new(true),
            lkg_loaded: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            req_seq: AtomicU64::new(1),
            rr_counter: AtomicUsize::new(0),
        }))
    }

    pub fn is_fail_open(&self) -> bool {
        self.fail_open.load(Ordering::Relaxed)
    }

    pub fn set_fail_open(&self, enabled: bool) {
        self.fail_open.store(enabled, Ordering::Relaxed);
        self.metrics
            .fail_open_active
            .store(enabled, Ordering::Relaxed);
    }

    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Relaxed);
    }

    pub fn set_overload_level(&self, level: OverloadLevel) {
        let num = match level {
            OverloadLevel::L0Normal => 0,
            OverloadLevel::L1LightDegrade => 1,
            OverloadLevel::L2HeavyDegrade => 2,
            OverloadLevel::L3Survival => 3,
        };
        self.metrics.overload_level.store(num, Ordering::Relaxed);
    }

    pub fn health_state(&self) -> HealthState {
        let overload_level = match self.metrics.overload_level.load(Ordering::Relaxed) {
            1 => OverloadLevel::L1LightDegrade,
            2 => OverloadLevel::L2HeavyDegrade,
            3 => OverloadLevel::L3Survival,
            _ => OverloadLevel::L0Normal,
        };
        HealthState {
            initialized: self.initialized.load(Ordering::Relaxed),
            lkg_loaded: self.lkg_loaded.load(Ordering::Relaxed),
            draining: self.draining.load(Ordering::Relaxed),
            overload_level,
            upstream_healthy: true,
        }
    }

    pub fn next_request_id(&self) -> String {
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let ts = now_millis();
        format!("twaf-{ts:x}-{seq:08x}")
    }

    pub fn select_upstream_index(&self, route: &RouteConfig, sticky_key: Option<&str>) -> usize {
        let len = route.upstreams.len();
        if len <= 1 {
            return 0;
        }
        if let Some(key) = sticky_key {
            let mut hash: u64 = 0xcbf29ce484222325;
            for &b in key.as_bytes() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            return (hash as usize) % len;
        }
        self.rr_counter.fetch_add(1, Ordering::Relaxed) % len
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
