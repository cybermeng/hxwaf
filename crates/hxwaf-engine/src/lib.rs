#![forbid(unsafe_code)]

//! Pipeline execution engine with `catch_unwind` isolation, per-detector circuit breakers,
//! and Signal -> Decision decoupling.

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use hxwaf_core::{
    Action, CooperativeBudget, Decision, Detector, FailurePolicy, RequestContext, Signal,
};

struct DetectorSlot {
    detector: Arc<dyn Detector>,
    panic_count: AtomicUsize,
    disabled: AtomicBool,
}

/// Executes registered detectors within cooperative budgets and isolates panics.
pub struct PipelineEngine {
    slots: Vec<DetectorSlot>,
    max_panics_before_trip: usize,
    anomaly_threshold: u32,
}

impl PipelineEngine {
    pub fn new(max_panics_before_trip: usize, anomaly_threshold: u32) -> Self {
        Self {
            slots: Vec::new(),
            max_panics_before_trip: max_panics_before_trip.max(1),
            anomaly_threshold,
        }
    }

    pub fn register(&mut self, detector: Arc<dyn Detector>) {
        self.slots.push(DetectorSlot {
            detector,
            panic_count: AtomicUsize::new(0),
            disabled: AtomicBool::new(false),
        });
    }

    pub fn is_detector_disabled(&self, name: &str) -> bool {
        self.slots
            .iter()
            .find(|s| s.detector.name() == name)
            .is_some_and(|s| s.disabled.load(Ordering::Relaxed))
    }

    /// Evaluates all enabled detectors and converts accumulated signals into a `Decision`.
    pub fn evaluate(
        &self,
        ctx: &RequestContext,
        budget: &mut CooperativeBudget,
        failure_policy: FailurePolicy,
        shadow_only: bool,
    ) -> Decision {
        let mut signals: Vec<Signal> = Vec::new();
        let mut fault_occurred = false;

        for slot in &self.slots {
            if slot.disabled.load(Ordering::Relaxed) {
                continue;
            }
            if budget.is_exhausted() {
                fault_occurred = true;
                break;
            }

            let res = panic::catch_unwind(AssertUnwindSafe(|| slot.detector.inspect(ctx, budget)));
            match res {
                Ok(mut emitted) => signals.append(&mut emitted),
                Err(_) => {
                    fault_occurred = true;
                    let panics = slot.panic_count.fetch_add(1, Ordering::Relaxed) + 1;
                    if panics >= self.max_panics_before_trip {
                        slot.disabled.store(true, Ordering::Relaxed);
                    }
                }
            }
        }

        if fault_occurred && failure_policy == FailurePolicy::FailClosed {
            return Decision {
                action: Action::Block,
                total_score: 0,
                shadow_only,
                reason: "detector_fault_fail_closed".to_string(),
            };
        }

        let total_score: u32 = signals
            .iter()
            .fold(0u32, |acc, s| acc.saturating_add(s.score));
        if total_score >= self.anomaly_threshold {
            Decision {
                action: Action::Block,
                total_score,
                shadow_only,
                reason: "anomaly_threshold_exceeded".to_string(),
            }
        } else {
            Decision {
                action: Action::Pass,
                total_score,
                shadow_only,
                reason: if fault_occurred {
                    "detector_fault_fail_open".to_string()
                } else {
                    "clean".to_string()
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxwaf_core::{BackendProfile, CompatProfile};
    use std::time::Duration;

    struct PanickingDetector;
    impl Detector for PanickingDetector {
        fn name(&self) -> &'static str {
            "panicking-test"
        }

        fn inspect(&self, _ctx: &RequestContext, _budget: &mut CooperativeBudget) -> Vec<Signal> {
            panic!("simulated detector panic");
        }
    }

    fn dummy_ctx() -> RequestContext {
        RequestContext {
            request_id: "req-1".to_string(),
            client_ip: "203.0.113.10".to_string(),
            host: "api.example.com".to_string(),
            method: "GET".to_string(),
            path: "/v1/items".to_string(),
            body: Vec::new(),
            backend_profile: BackendProfile::NginxGo,
            compat_profile: CompatProfile::Balanced,
        }
    }

    #[test]
    fn panic_is_isolated_respects_failure_policy_and_trips_circuit_breaker() {
        let mut engine = PipelineEngine::new(2, 10);
        engine.register(Arc::new(PanickingDetector));
        let ctx = dummy_ctx();

        let mut b1 = CooperativeBudget::new(100, Duration::from_secs(1), 16);
        let d1 = engine.evaluate(&ctx, &mut b1, FailurePolicy::FailOpen, false);
        assert_eq!(d1.action, Action::Pass);
        assert_eq!(d1.reason, "detector_fault_fail_open");
        assert!(!engine.is_detector_disabled("panicking-test"));

        let mut b2 = CooperativeBudget::new(100, Duration::from_secs(1), 16);
        let d2 = engine.evaluate(&ctx, &mut b2, FailurePolicy::FailClosed, false);
        assert_eq!(d2.action, Action::Block);
        assert_eq!(d2.reason, "detector_fault_fail_closed");
        assert!(engine.is_detector_disabled("panicking-test"));

        // Once tripped, detector is skipped and no longer faults.
        let mut b3 = CooperativeBudget::new(100, Duration::from_secs(1), 16);
        let d3 = engine.evaluate(&ctx, &mut b3, FailurePolicy::FailClosed, false);
        assert_eq!(d3.action, Action::Pass);
        assert_eq!(d3.reason, "clean");
    }

    struct MaxScoreDetector;
    impl Detector for MaxScoreDetector {
        fn name(&self) -> &'static str {
            "max-score"
        }

        fn inspect(&self, _ctx: &RequestContext, _budget: &mut CooperativeBudget) -> Vec<Signal> {
            vec![
                Signal {
                    source: "r1".to_string(),
                    score: u32::MAX - 1,
                    confidence: 1.0,
                    field: "query".to_string(),
                    evidence: "test".to_string(),
                },
                Signal {
                    source: "r2".to_string(),
                    score: 100,
                    confidence: 1.0,
                    field: "query".to_string(),
                    evidence: "test".to_string(),
                },
            ]
        }
    }

    #[test]
    fn score_accumulation_saturates_without_overflow() {
        let mut engine = PipelineEngine::new(3, 10);
        engine.register(Arc::new(MaxScoreDetector));
        let mut budget = CooperativeBudget::new(100, Duration::from_secs(1), 16);
        let decision = engine.evaluate(&dummy_ctx(), &mut budget, FailurePolicy::FailOpen, false);
        assert_eq!(decision.action, Action::Block);
        assert_eq!(decision.total_score, u32::MAX);
    }
}
