//! Lock-free Prometheus metrics registry enforcing strict low-cardinality labels.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::Duration;

const BUCKET_BOUNDS_SECS: [f64; 6] = [0.0001, 0.0005, 0.001, 0.002, 0.005, 0.01];

#[derive(Debug, Default)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; 7], // 6 finite bounds + +Inf
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl LatencyHistogram {
    pub fn observe(&self, dur: Duration) {
        let secs = dur.as_secs_f64();
        let nanos = dur.as_nanos().min(u64::MAX as u128) as u64;
        for (idx, bound) in BUCKET_BOUNDS_SECS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.buckets[6].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
    }

    pub fn render(&self, out: &mut String, name: &str, phase_label: &str) {
        let labels = [
            "0.0001", "0.0005", "0.001", "0.002", "0.005", "0.01", "+Inf",
        ];
        for (idx, le) in labels.iter().enumerate() {
            let val = self.buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{name}_bucket{{phase=\"{phase_label}\",le=\"{le}\"}} {val}"
            );
        }
        let sum_secs = (self.sum_nanos.load(Ordering::Relaxed) as f64) / 1_000_000_000.0;
        let count = self.count.load(Ordering::Relaxed);
        let _ = writeln!(out, "{name}_sum{{phase=\"{phase_label}\"}} {sum_secs:.6}");
        let _ = writeln!(out, "{name}_count{{phase=\"{phase_label}\"}} {count}");
    }
}

/// Global low-cardinality Prometheus metrics registry for the data plane.
#[derive(Debug)]
pub struct MetricsRegistry {
    runtime_profile: &'static str,
    pub requests_pass: AtomicU64,
    pub requests_block: AtomicU64,
    pub requests_error: AtomicU64,
    pub requests_fail_open: AtomicU64,
    pub origin_cloaking_blocked: AtomicU64,
    pub framing_rejected: AtomicU64,
    pub telemetry_dropped_access_log: AtomicU64,
    pub policy_version: AtomicU64,
    pub policy_reloads_ok: AtomicU64,
    pub policy_reloads_rejected: AtomicU64,
    pub policy_blocks: AtomicU64,
    pub policy_shadow_hits: AtomicU64,
    pub emergency_list_version: AtomicU64,
    pub emergency_blocks: AtomicU64,
    pub emergency_delta_syncs: AtomicU64,
    pub ratelimit_blocked: AtomicU64,
    pub ratelimit_shadow: AtomicU64,
    pub ratelimit_hotkey_blocks: AtomicU64,
    pub ratelimit_tracked_keys: AtomicU64,
    pub overload_degraded_skips: AtomicU64,
    pub semantic_blocks: AtomicU64,
    pub semantic_shadow_hits: AtomicU64,
    pub semantic_body_truncated: AtomicU64,
    pub semantic_detector_trips: AtomicU64,
    pub fail_open_active: AtomicBool,
    pub overload_level: AtomicU8,
    pub p2_headers_latency: LatencyHistogram,
    pub p2_ratelimit_latency: LatencyHistogram,
    pub p2_policy_latency: LatencyHistogram,
    pub p2_semantic_latency: LatencyHistogram,
    pub p3_body_latency: LatencyHistogram,
    pub total_latency: LatencyHistogram,
}

impl MetricsRegistry {
    pub fn new(runtime_profile: &'static str) -> Self {
        Self {
            runtime_profile,
            requests_pass: AtomicU64::new(0),
            requests_block: AtomicU64::new(0),
            requests_error: AtomicU64::new(0),
            requests_fail_open: AtomicU64::new(0),
            origin_cloaking_blocked: AtomicU64::new(0),
            framing_rejected: AtomicU64::new(0),
            telemetry_dropped_access_log: AtomicU64::new(0),
            policy_version: AtomicU64::new(0),
            policy_reloads_ok: AtomicU64::new(0),
            policy_reloads_rejected: AtomicU64::new(0),
            policy_blocks: AtomicU64::new(0),
            policy_shadow_hits: AtomicU64::new(0),
            emergency_list_version: AtomicU64::new(0),
            emergency_blocks: AtomicU64::new(0),
            emergency_delta_syncs: AtomicU64::new(0),
            ratelimit_blocked: AtomicU64::new(0),
            ratelimit_shadow: AtomicU64::new(0),
            ratelimit_hotkey_blocks: AtomicU64::new(0),
            ratelimit_tracked_keys: AtomicU64::new(0),
            overload_degraded_skips: AtomicU64::new(0),
            semantic_blocks: AtomicU64::new(0),
            semantic_shadow_hits: AtomicU64::new(0),
            semantic_body_truncated: AtomicU64::new(0),
            semantic_detector_trips: AtomicU64::new(0),
            fail_open_active: AtomicBool::new(false),
            overload_level: AtomicU8::new(0),
            p2_headers_latency: LatencyHistogram::default(),
            p2_ratelimit_latency: LatencyHistogram::default(),
            p2_policy_latency: LatencyHistogram::default(),
            p2_semantic_latency: LatencyHistogram::default(),
            p3_body_latency: LatencyHistogram::default(),
            total_latency: LatencyHistogram::default(),
        }
    }

    pub fn inc_telemetry_dropped(&self) {
        self.telemetry_dropped_access_log
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP hxwaf_requests_total Total HTTP requests handled by action"
        );
        let _ = writeln!(out, "# TYPE hxwaf_requests_total counter");
        let _ = writeln!(
            out,
            "hxwaf_requests_total{{action=\"pass\"}} {}",
            self.requests_pass.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hxwaf_requests_total{{action=\"block\"}} {}",
            self.requests_block.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hxwaf_requests_total{{action=\"error\"}} {}",
            self.requests_error.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hxwaf_requests_total{{action=\"fail_open\"}} {}",
            self.requests_fail_open.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_origin_cloaking_blocked_total Requests blocked by Origin Cloaking"
        );
        let _ = writeln!(out, "# TYPE hxwaf_origin_cloaking_blocked_total counter");
        let _ = writeln!(
            out,
            "hxwaf_origin_cloaking_blocked_total {}",
            self.origin_cloaking_blocked.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_framing_rejected_total Requests rejected due to HTTP framing/smuggling checks"
        );
        let _ = writeln!(out, "# TYPE hxwaf_framing_rejected_total counter");
        let _ = writeln!(
            out,
            "hxwaf_framing_rejected_total {}",
            self.framing_rejected.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_telemetry_dropped_total Dropped telemetry records under queue saturation"
        );
        let _ = writeln!(out, "# TYPE hxwaf_telemetry_dropped_total counter");
        let _ = writeln!(
            out,
            "hxwaf_telemetry_dropped_total{{stream=\"access_log\"}} {}",
            self.telemetry_dropped_access_log.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_fail_open_active Global Fail-Open Kill Switch state (1=enabled)"
        );
        let _ = writeln!(out, "# TYPE hxwaf_fail_open_active gauge");
        let _ = writeln!(
            out,
            "hxwaf_fail_open_active {}",
            u8::from(self.fail_open_active.load(Ordering::Relaxed))
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_overload_level Current node overload degradation level (0..3)"
        );
        let _ = writeln!(out, "# TYPE hxwaf_overload_level gauge");
        let _ = writeln!(
            out,
            "hxwaf_overload_level {}",
            self.overload_level.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_runtime_profile Active runtime environment profile"
        );
        let _ = writeln!(out, "# TYPE hxwaf_runtime_profile gauge");
        let _ = writeln!(
            out,
            "hxwaf_runtime_profile{{profile=\"{}\"}} 1",
            self.runtime_profile
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_policy_version Currently active policy bundle version"
        );
        let _ = writeln!(out, "# TYPE hxwaf_policy_version gauge");
        let _ = writeln!(
            out,
            "hxwaf_policy_version {}",
            self.policy_version.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_policy_reloads_total Policy bundle reload outcomes"
        );
        let _ = writeln!(out, "# TYPE hxwaf_policy_reloads_total counter");
        let _ = writeln!(
            out,
            "hxwaf_policy_reloads_total{{result=\"ok\"}} {}",
            self.policy_reloads_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hxwaf_policy_reloads_total{{result=\"rejected\"}} {}",
            self.policy_reloads_rejected.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_policy_blocks_total Requests blocked by admission DSL policy rules"
        );
        let _ = writeln!(out, "# TYPE hxwaf_policy_blocks_total counter");
        let _ = writeln!(
            out,
            "hxwaf_policy_blocks_total {}",
            self.policy_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_policy_shadow_hits_total Requests matched by shadow or non-canary policy rules"
        );
        let _ = writeln!(out, "# TYPE hxwaf_policy_shadow_hits_total counter");
        let _ = writeln!(
            out,
            "hxwaf_policy_shadow_hits_total {}",
            self.policy_shadow_hits.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_emergency_list_version Currently active emergency IP/CIDR list version"
        );
        let _ = writeln!(out, "# TYPE hxwaf_emergency_list_version gauge");
        let _ = writeln!(
            out,
            "hxwaf_emergency_list_version {}",
            self.emergency_list_version.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_emergency_blocks_total Requests blocked by emergency IP/CIDR list"
        );
        let _ = writeln!(out, "# TYPE hxwaf_emergency_blocks_total counter");
        let _ = writeln!(
            out,
            "hxwaf_emergency_blocks_total {}",
            self.emergency_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_emergency_delta_syncs_total Incremental emergency list delta syncs applied"
        );
        let _ = writeln!(out, "# TYPE hxwaf_emergency_delta_syncs_total counter");
        let _ = writeln!(
            out,
            "hxwaf_emergency_delta_syncs_total {}",
            self.emergency_delta_syncs.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_ratelimit_total GCRA rate-limit decisions"
        );
        let _ = writeln!(out, "# TYPE hxwaf_ratelimit_total counter");
        let _ = writeln!(
            out,
            "hxwaf_ratelimit_total{{action=\"block\"}} {}",
            self.ratelimit_blocked.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hxwaf_ratelimit_total{{action=\"shadow\"}} {}",
            self.ratelimit_shadow.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_ratelimit_hotkey_blocks_total Rate-limit blocks triggered by peer hot-key gossip"
        );
        let _ = writeln!(out, "# TYPE hxwaf_ratelimit_hotkey_blocks_total counter");
        let _ = writeln!(
            out,
            "hxwaf_ratelimit_hotkey_blocks_total {}",
            self.ratelimit_hotkey_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_ratelimit_tracked_keys Current tracked GCRA bucket count in bounded table"
        );
        let _ = writeln!(out, "# TYPE hxwaf_ratelimit_tracked_keys gauge");
        let _ = writeln!(
            out,
            "hxwaf_ratelimit_tracked_keys {}",
            self.ratelimit_tracked_keys.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_overload_degraded_skips_total Policy evaluations degraded/skipped under L1..L3 overload"
        );
        let _ = writeln!(out, "# TYPE hxwaf_overload_degraded_skips_total counter");
        let _ = writeln!(
            out,
            "hxwaf_overload_degraded_skips_total {}",
            self.overload_degraded_skips.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_semantic_blocks_total Requests blocked by v0.4 semantic detection"
        );
        let _ = writeln!(out, "# TYPE hxwaf_semantic_blocks_total counter");
        let _ = writeln!(
            out,
            "hxwaf_semantic_blocks_total {}",
            self.semantic_blocks.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_semantic_shadow_hits_total Requests matched by v0.4 semantic detection in shadow mode"
        );
        let _ = writeln!(out, "# TYPE hxwaf_semantic_shadow_hits_total counter");
        let _ = writeln!(
            out,
            "hxwaf_semantic_shadow_hits_total {}",
            self.semantic_shadow_hits.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_semantic_body_truncated_total Bodies truncated at semantic inspection byte cap"
        );
        let _ = writeln!(out, "# TYPE hxwaf_semantic_body_truncated_total counter");
        let _ = writeln!(
            out,
            "hxwaf_semantic_body_truncated_total {}",
            self.semantic_body_truncated.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_semantic_detector_trips_total Semantic detector circuit breaker trip events"
        );
        let _ = writeln!(out, "# TYPE hxwaf_semantic_detector_trips_total counter");
        let _ = writeln!(
            out,
            "hxwaf_semantic_detector_trips_total {}",
            self.semantic_detector_trips.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP hxwaf_phase_duration_seconds Latency histogram by pipeline phase"
        );
        let _ = writeln!(out, "# TYPE hxwaf_phase_duration_seconds histogram");
        self.p2_headers_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "p2_headers");
        self.p2_ratelimit_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "p2_ratelimit");
        self.p2_policy_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "p2_policy");
        self.p2_semantic_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "p2_semantic");
        self.p3_body_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "p3_body");
        self.total_latency
            .render(&mut out, "hxwaf_phase_duration_seconds", "total");

        out
    }
}
