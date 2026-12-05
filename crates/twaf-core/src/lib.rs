#![forbid(unsafe_code)]

//! Core domain types, pipeline phases, overload hysteresis, and cooperative CPU budget.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Request processing pipeline phases (P0..P7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PipelinePhase {
    P0Connection,
    P1Tls,
    P2RequestHeaders,
    P3RequestBody,
    P4Decision,
    P5Upstream,
    P6Response,
    P7Logging,
}

/// Detection signal emitted by a detector without embedding enforcement logic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    pub source: String,
    pub score: u32,
    pub confidence: f32,
    pub field: String,
    pub evidence: String,
}

/// Enforcement actions supported by the decision engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Action {
    Pass,
    Log,
    Score,
    Challenge,
    Block,
    Allow,
    RateLimit,
}

/// Final pipeline decision for a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub total_score: u32,
    pub shadow_only: bool,
    pub reason: String,
}

/// Per-route failure behavior when a detector panics or exceeds budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum FailurePolicy {
    #[default]
    FailOpen,
    FailClosed,
}

/// Overload degradation levels (L0..L3) with hysteresis thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OverloadLevel {
    L0Normal,
    L1LightDegrade,
    L2HeavyDegrade,
    L3Survival,
}

/// Hysteresis controller preventing rapid oscillation around CPU load thresholds.
///
/// Enter thresholds: L1 > 70%, L2 > 80%, L3 > 90%.
/// Exit thresholds:  L1 < 60%, L2 < 70%, L3 < 80%.
#[derive(Debug, Clone)]
pub struct OverloadController {
    level: OverloadLevel,
}

impl Default for OverloadController {
    fn default() -> Self {
        Self::new()
    }
}

impl OverloadController {
    pub fn new() -> Self {
        Self {
            level: OverloadLevel::L0Normal,
        }
    }

    pub fn level(&self) -> OverloadLevel {
        self.level
    }

    /// Updates overload level given CPU utilization percentage (0..=100).
    pub fn update(&mut self, cpu_pct: u8) -> OverloadLevel {
        self.level = match self.level {
            OverloadLevel::L0Normal => {
                if cpu_pct > 90 {
                    OverloadLevel::L3Survival
                } else if cpu_pct > 80 {
                    OverloadLevel::L2HeavyDegrade
                } else if cpu_pct > 70 {
                    OverloadLevel::L1LightDegrade
                } else {
                    OverloadLevel::L0Normal
                }
            }
            OverloadLevel::L1LightDegrade => {
                if cpu_pct > 90 {
                    OverloadLevel::L3Survival
                } else if cpu_pct > 80 {
                    OverloadLevel::L2HeavyDegrade
                } else if cpu_pct < 60 {
                    OverloadLevel::L0Normal
                } else {
                    OverloadLevel::L1LightDegrade
                }
            }
            OverloadLevel::L2HeavyDegrade => {
                if cpu_pct > 90 {
                    OverloadLevel::L3Survival
                } else if cpu_pct < 60 {
                    OverloadLevel::L0Normal
                } else if cpu_pct < 70 {
                    OverloadLevel::L1LightDegrade
                } else {
                    OverloadLevel::L2HeavyDegrade
                }
            }
            OverloadLevel::L3Survival => {
                if cpu_pct < 60 {
                    OverloadLevel::L0Normal
                } else if cpu_pct < 70 {
                    OverloadLevel::L1LightDegrade
                } else if cpu_pct < 80 {
                    OverloadLevel::L2HeavyDegrade
                } else {
                    OverloadLevel::L3Survival
                }
            }
        };
        self.level
    }
}

/// Adaptive runtime environment profile detected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeProfile {
    Full,
    Vm,
    K8s,
    Legacy,
}

/// Detect the current runtime profile from host environment signals.
pub fn detect_runtime_profile() -> RuntimeProfile {
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        return RuntimeProfile::K8s;
    }
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            RuntimeProfile::Full
        } else {
            RuntimeProfile::Vm
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        RuntimeProfile::Vm
    }
}

/// HTTP protocol compatibility profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CompatProfile {
    Strict,
    #[default]
    Balanced,
    LegacyCompat,
}

/// Backend HTTP parser semantic profile to eliminate differential bypasses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum BackendProfile {
    #[default]
    NginxGo,
    TomcatSpring,
    IisAsp,
    PhpApache,
}

/// Minimal request view passed to detectors.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub backend_profile: BackendProfile,
    pub compat_profile: CompatProfile,
}

/// Cooperative CPU budget preventing synchronous detection from stalling Tokio worker threads.
///
/// Combines a deterministic step cap with a periodic monotonic clock check every `check_interval` steps.
#[derive(Debug, Clone)]
pub struct CooperativeBudget {
    max_steps: usize,
    check_interval: usize,
    steps: usize,
    max_duration: Duration,
    started_at: Instant,
    exhausted: bool,
}

impl CooperativeBudget {
    pub fn new(max_steps: usize, max_duration: Duration, check_interval: usize) -> Self {
        Self {
            max_steps,
            check_interval: check_interval.max(1),
            steps: 0,
            max_duration,
            started_at: Instant::now(),
            exhausted: false,
        }
    }

    /// Consume one work unit; returns `false` once step cap or time budget is exceeded.
    pub fn consume(&mut self) -> bool {
        if self.exhausted {
            return false;
        }
        self.steps += 1;
        if self.steps > self.max_steps {
            self.exhausted = true;
            return false;
        }
        if self.steps.is_multiple_of(self.check_interval)
            && self.started_at.elapsed() >= self.max_duration
        {
            self.exhausted = true;
            return false;
        }
        true
    }

    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    pub fn steps(&self) -> usize {
        self.steps
    }
}

/// Pluggable detection module trait; detectors emit Signals and never couple to enforcement.
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    fn inspect(&self, ctx: &RequestContext, budget: &mut CooperativeBudget) -> Vec<Signal>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn overload_hysteresis_transitions() {
        let mut ctrl = OverloadController::new();
        assert_eq!(ctrl.level(), OverloadLevel::L0Normal);
        assert_eq!(ctrl.update(70), OverloadLevel::L0Normal);
        assert_eq!(ctrl.update(71), OverloadLevel::L1LightDegrade);
        // Remains in L1 inside [60, 80] hysteresis band.
        assert_eq!(ctrl.update(65), OverloadLevel::L1LightDegrade);
        assert_eq!(ctrl.update(60), OverloadLevel::L1LightDegrade);
        assert_eq!(ctrl.update(59), OverloadLevel::L0Normal);

        assert_eq!(ctrl.update(85), OverloadLevel::L2HeavyDegrade);
        assert_eq!(ctrl.update(75), OverloadLevel::L2HeavyDegrade);
        assert_eq!(ctrl.update(91), OverloadLevel::L3Survival);
        assert_eq!(ctrl.update(85), OverloadLevel::L3Survival);
        assert_eq!(ctrl.update(79), OverloadLevel::L2HeavyDegrade);
    }

    proptest! {
        #[test]
        fn cooperative_budget_always_terminates(max_steps in 0usize..500, interval in 1usize..64) {
            let mut budget = CooperativeBudget::new(max_steps, Duration::from_secs(10), interval);
            let mut executed = 0usize;
            while budget.consume() {
                executed += 1;
                prop_assert!(executed <= max_steps);
            }
            prop_assert_eq!(executed, max_steps);
            prop_assert!(budget.is_exhausted());
        }

        #[test]
        fn overload_hysteresis_never_oscillates_on_constant_input(cpu in 0u8..=100u8) {
            let mut ctrl = OverloadController::new();
            let first = ctrl.update(cpu);
            let second = ctrl.update(cpu);
            prop_assert_eq!(first, second);
        }
    }
}
