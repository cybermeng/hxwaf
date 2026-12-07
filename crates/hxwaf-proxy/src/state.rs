use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use hxwaf_bundle::{
    load_bundle_with_lkg, persist_envelope_atomically, verify_and_compile_bundle,
    CompiledEmergencyList, EmergencyList, EmergencyListDelta, SignedBundleEnvelope,
    CURRENT_SCHEMA_VERSION,
};
use hxwaf_config::{
    CidrMatcher, HealthState, OriginCloakingEvaluator, ProxyConfig, RouteConfig,
    SemanticModeConfig, TrustedHopTable,
};
use hxwaf_core::{
    detect_runtime_profile, Action, CooperativeBudget, Decision, FailurePolicy, OverloadController,
    OverloadLevel, RuntimeProfile,
};
use hxwaf_dsl::{CompiledPolicySet, EvalContext, PolicyOutcome};
use hxwaf_engine::{SemanticEngine, SemanticEvaluation, SemanticRequestInput};
use hxwaf_ratelimit::{HotKeySyncConfig, RateLimitDecision, RateLimiterEngine};
use hxwaf_telemetry::{AsyncAccessLogger, MetricsRegistry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::counter::AsyncCounterReporter;

const MAX_REMOTE_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct ActivePolicy {
    pub version: u64,
    pub rules: CompiledPolicySet,
}

impl Default for ActivePolicy {
    fn default() -> Self {
        Self {
            version: 0,
            rules: CompiledPolicySet::empty(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    Pass {
        policy_version: u64,
        matched_rules: Vec<String>,
        shadow_hit: bool,
    },
    Allow {
        policy_version: u64,
        rule_id: String,
    },
    Block {
        policy_version: u64,
        reason: String,
        matched_rules: Vec<String>,
        is_emergency: bool,
    },
}

/// Shared lock-free / read-mostly state accessed by Pingora workers, sync loop, and Admin/Mode-E HTTP service.
pub struct SharedState {
    pub config: ProxyConfig,
    pub trusted_hops: TrustedHopTable,
    pub origin_cloaking: OriginCloakingEvaluator,
    pub never_drop: CidrMatcher,
    pub active_policy: ArcSwap<ActivePolicy>,
    pub emergency_list: ArcSwap<CompiledEmergencyList>,
    pub rate_limiter: Arc<RateLimiterEngine>,
    pub semantic_engine: Arc<SemanticEngine>,
    pub counter_reporter: Arc<AsyncCounterReporter>,
    pub metrics: Arc<MetricsRegistry>,
    pub access_logger: AsyncAccessLogger,
    pub runtime_profile: RuntimeProfile,
    policy_write_lock: Mutex<()>,
    emergency_write_lock: Mutex<()>,
    overload_controller: Mutex<OverloadController>,
    overload_manual_until_ms: AtomicU64,
    fail_open: AtomicBool,
    initialized: AtomicBool,
    lkg_loaded: AtomicBool,
    draining: AtomicBool,
    req_seq: AtomicU64,
    rr_counter: AtomicUsize,
}

impl SharedState {
    pub fn from_config(config: ProxyConfig) -> Result<Arc<Self>, String> {
        config.validate().map_err(|e| e.to_string())?;
        let trusted_hops =
            TrustedHopTable::compile(&config.trusted_hops).map_err(|e| e.to_string())?;
        let origin_cloaking = OriginCloakingEvaluator::compile(
            &config.origin_cloaking.allowed_cdn_cidrs,
            &config.origin_cloaking.never_drop_infrastructure_cidrs,
        )
        .map_err(|e| e.to_string())?;
        let never_drop = CidrMatcher::compile(
            &config.origin_cloaking.never_drop_infrastructure_cidrs,
            "origin_cloaking.never_drop",
        )
        .map_err(|e| e.to_string())?;

        let mut sync_cfg = config.hot_key_sync.clone();
        if sync_cfg.shared_secret.is_none() {
            if let Some(env_name) = sync_cfg
                .shared_secret_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match std::env::var(env_name) {
                    Ok(secret) => sync_cfg.shared_secret = Some(secret),
                    Err(_) if sync_cfg.enabled => {
                        return Err(format!(
                            "hot_key_sync.shared_secret_env '{env_name}' is not set"
                        ));
                    }
                    Err(_) => {}
                }
            }
        }
        let rate_limiter = Arc::new(
            RateLimiterEngine::compile(
                &config.rate_limits,
                config.cluster_nodes,
                config.rate_limit_max_keys,
                never_drop.clone(),
                sync_cfg,
            )
            .map_err(|e| e.to_string())?,
        );
        let semantic_engine = Arc::new(SemanticEngine::from_config(&config.semantic));
        let counter_reporter = Arc::new(AsyncCounterReporter::new(
            config.counter_sync.max_pending_keys,
        ));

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

        let mut initial_policy = ActivePolicy::default();
        if let (Some(bundle_src), Some(pub_hex)) = (
            config.policy.bundle_path.as_deref(),
            config.policy.public_key_hex.as_deref(),
        ) {
            let lkg = config.policy.lkg_bundle_path.as_deref().map(Path::new);
            if bundle_src.starts_with("http://") {
                // Offline startup resilience (Chaos C-02): pre-load verified LKG bundle if present
                // before remote HTTP policy server is polled.
                if let Some(lkg_path) = lkg.filter(|p| p.exists()) {
                    if let Ok((verified, _)) = load_bundle_with_lkg(lkg_path, None, pub_hex) {
                        metrics
                            .policy_version
                            .store(verified.manifest.version, Ordering::Relaxed);
                        initial_policy = ActivePolicy {
                            version: verified.manifest.version,
                            rules: verified.policy,
                        };
                    }
                }
            } else {
                let primary = Path::new(bundle_src);
                if primary.exists() || lkg.is_some_and(Path::exists) {
                    let (verified, from_lkg) = load_bundle_with_lkg(primary, lkg, pub_hex)
                        .map_err(|e| format!("failed to load initial policy bundle: {e}"))?;
                    if from_lkg {
                        eprintln!(
                            "warning: primary policy bundle failed; recovered v{} from LKG",
                            verified.manifest.version
                        );
                        metrics
                            .policy_reloads_rejected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    metrics
                        .policy_version
                        .store(verified.manifest.version, Ordering::Relaxed);
                    initial_policy = ActivePolicy {
                        version: verified.manifest.version,
                        rules: verified.policy,
                    };
                }
            }
        }

        let mut initial_emergency = CompiledEmergencyList::empty();
        if let Some(em_src) = config.policy.emergency_list_path.as_deref() {
            if !em_src.starts_with("http://") && Path::new(em_src).exists() {
                if let Ok(raw) = std::fs::read_to_string(em_src) {
                    if let Ok(list) = serde_json::from_str::<EmergencyList>(&raw) {
                        if let Ok(compiled) = CompiledEmergencyList::compile(&list, &never_drop) {
                            metrics
                                .emergency_list_version
                                .store(compiled.version, Ordering::Relaxed);
                            initial_emergency = compiled;
                        }
                    }
                }
            }
        }

        Ok(Arc::new(Self {
            fail_open: AtomicBool::new(config.global_fail_open),
            config,
            trusted_hops,
            origin_cloaking,
            never_drop,
            active_policy: ArcSwap::from_pointee(initial_policy),
            emergency_list: ArcSwap::from_pointee(initial_emergency),
            rate_limiter,
            semantic_engine,
            counter_reporter,
            metrics,
            access_logger,
            runtime_profile,
            policy_write_lock: Mutex::new(()),
            emergency_write_lock: Mutex::new(()),
            overload_controller: Mutex::new(OverloadController::new()),
            overload_manual_until_ms: AtomicU64::new(0),
            initialized: AtomicBool::new(true),
            lkg_loaded: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            req_seq: AtomicU64::new(1),
            rr_counter: AtomicUsize::new(0),
        }))
    }

    pub async fn flush_counters_if_enabled(&self) -> Result<usize, String> {
        if !self.config.counter_sync.enabled {
            return Ok(0);
        }
        let Some(endpoint) = self.config.counter_sync.endpoint.as_deref() else {
            return Ok(0);
        };
        self.counter_reporter
            .flush_http(
                endpoint,
                self.config.counter_sync.auth_token.as_deref(),
                &self.config.counter_sync.node_id,
            )
            .await
    }

    pub fn hot_key_sync_config(&self) -> HotKeySyncConfig {
        self.rate_limiter.sync_config().clone()
    }

    /// Evaluates bounded GCRA multi-dimensional rate limits & hot-key sync blocks.
    pub fn check_rate_limit(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
    ) -> RateLimitDecision {
        if self.rate_limiter.rule_count() == 0 {
            return RateLimitDecision::Allowed;
        }
        let start = Instant::now();
        let decision = self
            .rate_limiter
            .check_now(route_id, client_ip, path, headers);
        self.metrics.p2_ratelimit_latency.observe(start.elapsed());
        self.metrics
            .ratelimit_tracked_keys
            .store(self.rate_limiter.tracked_keys() as u64, Ordering::Relaxed);

        match &decision {
            RateLimitDecision::Allowed => {}
            RateLimitDecision::ShadowLimited { .. } => {
                self.metrics
                    .ratelimit_shadow
                    .fetch_add(1, Ordering::Relaxed);
            }
            RateLimitDecision::Blocked { from_hot_sync, .. } => {
                self.metrics
                    .ratelimit_blocked
                    .fetch_add(1, Ordering::Relaxed);
                if *from_hot_sync {
                    self.metrics
                        .ratelimit_hotkey_blocks
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        decision
    }

    /// Evaluates emergency IP list followed by the lock-free `ArcSwap` admission policy set
    /// under `L0..L3` overload degradation policy.
    pub fn evaluate_admission(&self, ctx: &EvalContext<'_>) -> AdmissionDecision {
        self.evaluate_admission_with_policy(ctx, FailurePolicy::FailOpen, &mut false)
    }

    pub fn evaluate_admission_with_policy(
        &self,
        ctx: &EvalContext<'_>,
        failure_policy: FailurePolicy,
        overload_recorded: &mut bool,
    ) -> AdmissionDecision {
        let p2_policy_start = Instant::now();
        let now = now_millis();

        let emergency = self.emergency_list.load();
        let policy = self.active_policy.load();
        let policy_version = policy.version;

        if let Some(em) = emergency.check(ctx.client_ip, now) {
            match em.action {
                hxwaf_bundle::EmergencyAction::Allow => {
                    self.metrics
                        .p2_policy_latency
                        .observe(p2_policy_start.elapsed());
                    return AdmissionDecision::Allow {
                        policy_version,
                        rule_id: format!("emergency-allow:{}", em.cidr),
                    };
                }
                hxwaf_bundle::EmergencyAction::Block => {
                    // Defense-in-depth second check (LEGACY_ADAPTATION §2.1): never block Never-Drop infrastructure IPs.
                    if !self.never_drop.contains(ctx.client_ip) {
                        self.metrics
                            .emergency_blocks
                            .fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .p2_policy_latency
                            .observe(p2_policy_start.elapsed());
                        return AdmissionDecision::Block {
                            policy_version,
                            reason: if em.reason.is_empty() {
                                "emergency_ip_blocked".to_string()
                            } else {
                                format!("emergency_ip_blocked:{}", em.reason)
                            },
                            matched_rules: vec![format!("emergency:{}", em.cidr)],
                            is_emergency: true,
                        };
                    }
                }
            }
        }

        if policy.rules.is_empty() {
            self.metrics
                .p2_policy_latency
                .observe(p2_policy_start.elapsed());
            return AdmissionDecision::Pass {
                policy_version,
                matched_rules: Vec::new(),
                shadow_hit: false,
            };
        }

        let overload = self.current_overload_level();
        if overload == OverloadLevel::L3Survival {
            if !*overload_recorded {
                self.metrics
                    .overload_degraded_skips
                    .fetch_add(1, Ordering::Relaxed);
                *overload_recorded = true;
            }
            self.metrics
                .p2_policy_latency
                .observe(p2_policy_start.elapsed());
            if failure_policy == FailurePolicy::FailClosed {
                self.metrics.policy_blocks.fetch_add(1, Ordering::Relaxed);
                return AdmissionDecision::Block {
                    policy_version,
                    reason: "overload_fail_closed".to_string(),
                    matched_rules: vec!["overload:l3_fail_closed".to_string()],
                    is_emergency: false,
                };
            }
            return AdmissionDecision::Pass {
                policy_version,
                matched_rules: Vec::new(),
                shadow_hit: false,
            };
        }
        if overload != OverloadLevel::L0Normal && !*overload_recorded {
            self.metrics
                .overload_degraded_skips
                .fetch_add(1, Ordering::Relaxed);
            *overload_recorded = true;
        }

        let mut budget = CooperativeBudget::new(2000, Duration::from_millis(2), 16);
        let eval = policy
            .rules
            .evaluate_with_overload(ctx, &mut budget, overload);
        let matched_ids: Vec<String> = eval.matched_rules.iter().map(|r| r.id.clone()).collect();
        let shadow_hit = !eval.shadow_hits.is_empty();
        if shadow_hit {
            self.metrics
                .policy_shadow_hits
                .fetch_add(1, Ordering::Relaxed);
        }

        self.metrics
            .p2_policy_latency
            .observe(p2_policy_start.elapsed());

        match eval.outcome {
            PolicyOutcome::Allow { rule_id } => AdmissionDecision::Allow {
                policy_version,
                rule_id,
            },
            PolicyOutcome::Block { rule_id } => {
                self.metrics.policy_blocks.fetch_add(1, Ordering::Relaxed);
                AdmissionDecision::Block {
                    policy_version,
                    reason: format!("policy_blocked:{rule_id}"),
                    matched_rules: matched_ids,
                    is_emergency: false,
                }
            }
            PolicyOutcome::Pass => AdmissionDecision::Pass {
                policy_version,
                matched_rules: matched_ids,
                shadow_hit,
            },
        }
    }

    pub fn should_shed_semantic(
        &self,
        mode_override: Option<SemanticModeConfig>,
        failure_policy: FailurePolicy,
    ) -> bool {
        let effective_mode = self.semantic_engine.effective_mode(mode_override);
        if effective_mode == SemanticModeConfig::Off {
            return true;
        }
        let overload = self.current_overload_level();
        let shed = overload >= OverloadLevel::L2HeavyDegrade
            || (overload == OverloadLevel::L1LightDegrade
                && effective_mode == SemanticModeConfig::Shadow);
        shed && !(failure_policy == FailurePolicy::FailClosed
            && effective_mode == SemanticModeConfig::Enforce)
    }

    pub fn evaluate_semantic_headers(
        &self,
        input: &SemanticRequestInput<'_>,
    ) -> Option<SemanticEvaluation> {
        self.evaluate_semantic_internal(input, false, &mut false, &mut false)
    }

    pub fn evaluate_semantic_body(
        &self,
        input: &SemanticRequestInput<'_>,
    ) -> Option<SemanticEvaluation> {
        self.evaluate_semantic_internal(input, true, &mut false, &mut false)
    }

    pub fn evaluate_semantic_with_flags(
        &self,
        input: &SemanticRequestInput<'_>,
        is_body: bool,
        overload_recorded: &mut bool,
        shadow_recorded: &mut bool,
    ) -> Option<SemanticEvaluation> {
        self.evaluate_semantic_internal(input, is_body, overload_recorded, shadow_recorded)
    }

    fn evaluate_semantic_internal(
        &self,
        input: &SemanticRequestInput<'_>,
        is_body: bool,
        overload_recorded: &mut bool,
        shadow_recorded: &mut bool,
    ) -> Option<SemanticEvaluation> {
        if !self
            .semantic_engine
            .is_enabled_for_route(input.mode_override)
        {
            return None;
        }

        let overload = self.current_overload_level();
        let effective_mode = self.semantic_engine.effective_mode(input.mode_override);
        if overload >= OverloadLevel::L2HeavyDegrade
            || (overload == OverloadLevel::L1LightDegrade
                && effective_mode == SemanticModeConfig::Shadow)
        {
            if !*overload_recorded {
                self.metrics
                    .overload_degraded_skips
                    .fetch_add(1, Ordering::Relaxed);
                *overload_recorded = true;
            }
            if input.failure_policy == FailurePolicy::FailClosed
                && effective_mode == SemanticModeConfig::Enforce
            {
                self.metrics.semantic_blocks.fetch_add(1, Ordering::Relaxed);
                return Some(SemanticEvaluation {
                    decision: Decision {
                        action: Action::Block,
                        total_score: 0,
                        shadow_only: false,
                        reason: "semantic_overload_fail_closed".to_string(),
                    },
                    signals: Vec::new(),
                    matched_sources: vec!["semantic:overload:fail_closed".to_string()],
                    exempted_fields: Vec::new(),
                    body_truncated: input.body_truncated,
                    paranoia_level: input
                        .paranoia_override
                        .unwrap_or_else(|| self.semantic_engine.paranoia_level()),
                    detector_tripped: false,
                });
            }
            return None;
        }

        let start = Instant::now();
        let mut budget = CooperativeBudget::new(4000, Duration::from_millis(2), 16);
        let eval = self.semantic_engine.inspect(input, &mut budget);
        if is_body {
            self.metrics.p3_body_latency.observe(start.elapsed());
        } else {
            self.metrics.p2_semantic_latency.observe(start.elapsed());
        }

        if eval.body_truncated {
            self.metrics
                .semantic_body_truncated
                .fetch_add(1, Ordering::Relaxed);
        }
        if eval.detector_tripped {
            self.metrics
                .semantic_detector_trips
                .fetch_add(1, Ordering::Relaxed);
        }
        if eval.decision.action == Action::Block {
            if eval.decision.shadow_only {
                if !*shadow_recorded {
                    self.metrics
                        .semantic_shadow_hits
                        .fetch_add(1, Ordering::Relaxed);
                    *shadow_recorded = true;
                }
            } else {
                self.metrics.semantic_blocks.fetch_add(1, Ordering::Relaxed);
            }
        }
        Some(eval)
    }

    /// Atomically verifies, self-checks, compiles, swaps (`ArcSwap`), and persists an incoming policy bundle.
    pub fn reload_policy_from_envelope(
        &self,
        envelope: &SignedBundleEnvelope,
    ) -> Result<u64, String> {
        let _guard = self
            .policy_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pub_hex) = self.config.policy.public_key_hex.as_deref() else {
            self.metrics
                .policy_reloads_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err("policy.public_key_hex is not configured".to_string());
        };
        let current_version = self.active_policy.load().version;
        let verified = match verify_and_compile_bundle(
            envelope,
            current_version,
            CURRENT_SCHEMA_VERSION,
            pub_hex,
            true,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.metrics
                    .policy_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err.to_string());
            }
        };

        let new_version = verified.manifest.version;
        self.active_policy.store(Arc::new(ActivePolicy {
            version: new_version,
            rules: verified.policy,
        }));
        self.metrics
            .policy_version
            .store(new_version, Ordering::Relaxed);
        self.metrics
            .policy_reloads_ok
            .fetch_add(1, Ordering::Relaxed);

        if let Some(lkg_path) = self.config.policy.lkg_bundle_path.as_deref() {
            let _ = persist_envelope_atomically(Path::new(lkg_path), envelope);
        }
        Ok(new_version)
    }

    /// Pulls policy bundle from configured local file or HTTP endpoint; `Ok(true)` if updated.
    pub async fn reload_policy_from_source(&self) -> Result<bool, String> {
        let Some(src) = self.config.policy.bundle_path.as_deref() else {
            return Ok(false);
        };
        let raw = fetch_source_text(src).await?;
        let env: SignedBundleEnvelope = match serde_json::from_str(&raw) {
            Ok(e) => e,
            Err(err) => {
                self.metrics
                    .policy_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!("invalid bundle JSON: {err}"));
            }
        };

        let current_version = self.active_policy.load().version;
        if env.manifest.version == current_version && current_version != 0 {
            return Ok(false);
        }
        self.reload_policy_from_envelope(&env).map(|_| true)
    }

    /// Pulls emergency IP/CIDR list (full snapshot or incremental delta) from configured file or HTTP endpoint.
    pub async fn reload_emergency_from_source(&self) -> Result<bool, String> {
        let Some(src) = self.config.policy.emergency_list_path.as_deref() else {
            return Ok(false);
        };
        if !src.starts_with("http://") && !Path::new(src).exists() {
            return Ok(false);
        }
        let is_delta_endpoint = src.starts_with("http://") && src.contains("/delta");
        let fetch_url = if is_delta_endpoint {
            let since = self.emergency_list.load().version;
            let sep = if src.contains('?') { '&' } else { '?' };
            format!("{src}{sep}since={since}")
        } else {
            src.to_string()
        };
        let raw = fetch_source_text(&fetch_url).await?;

        if is_delta_endpoint {
            let delta: EmergencyListDelta = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid emergency delta JSON: {e}"))?;
            let _guard = self
                .emergency_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let current = self.emergency_list.load();
            if !delta.snapshot_required
                && ((delta.version <= current.version && current.version != 0)
                    || delta.version == 0)
            {
                return Ok(false);
            }
            let next = current
                .apply_delta(&delta, &self.never_drop, now_millis())
                .map_err(|e| e.to_string())?;
            self.metrics
                .emergency_list_version
                .store(next.version, Ordering::Relaxed);
            self.metrics
                .emergency_delta_syncs
                .fetch_add(1, Ordering::Relaxed);
            self.emergency_list.store(Arc::new(next));
            return Ok(true);
        }

        let list: EmergencyList =
            serde_json::from_str(&raw).map_err(|e| format!("invalid emergency list JSON: {e}"))?;
        let _guard = self
            .emergency_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_ver = self.emergency_list.load().version;
        if list.version <= current_ver && current_ver != 0 {
            return Ok(false);
        }
        let compiled =
            CompiledEmergencyList::compile(&list, &self.never_drop).map_err(|e| e.to_string())?;
        self.metrics
            .emergency_list_version
            .store(compiled.version, Ordering::Relaxed);
        self.emergency_list.store(Arc::new(compiled));
        Ok(true)
    }

    /// Applies an immediate runtime emergency IP/CIDR block (serialized writers + Never-Drop protection).
    pub fn apply_emergency_ban(
        &self,
        cidr: &str,
        ttl_secs: u64,
        reason: String,
    ) -> Result<u64, String> {
        let _guard = self
            .emergency_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = now_millis();
        let expires_at_ms = if ttl_secs > 0 {
            Some(now.saturating_add(ttl_secs.saturating_mul(1000)))
        } else {
            None
        };
        let current = self.emergency_list.load();
        let next = current
            .with_runtime_ban(cidr, expires_at_ms, now, reason, &self.never_drop)
            .map_err(|e| e.to_string())?;
        let ver = next.version;
        self.metrics
            .emergency_list_version
            .store(ver, Ordering::Relaxed);
        self.emergency_list.store(Arc::new(next));
        Ok(ver)
    }

    pub fn clear_emergency_bans(&self) {
        let _guard = self
            .emergency_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.metrics
            .emergency_list_version
            .store(0, Ordering::Relaxed);
        self.emergency_list
            .store(Arc::new(CompiledEmergencyList::empty()));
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

    pub fn current_overload_level(&self) -> OverloadLevel {
        match self.metrics.overload_level.load(Ordering::Relaxed) {
            1 => OverloadLevel::L1LightDegrade,
            2 => OverloadLevel::L2HeavyDegrade,
            3 => OverloadLevel::L3Survival,
            _ => OverloadLevel::L0Normal,
        }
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

    /// Updates overload degradation state via the hysteresis controller (enter >70/80/90%, exit <60/70/80%).
    pub fn update_overload_cpu(&self, cpu_pct: u8) -> OverloadLevel {
        let mut ctrl = self
            .overload_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let level = ctrl.update(cpu_pct);
        self.set_overload_level(level);
        level
    }

    /// Manual `/admin/overload` override; suppresses auto CPU polling for 60 seconds so operator tests stick.
    pub fn update_overload_cpu_manual(&self, cpu_pct: u8) -> OverloadLevel {
        self.overload_manual_until_ms
            .store(now_millis().saturating_add(60_000), Ordering::Relaxed);
        self.update_overload_cpu(cpu_pct)
    }

    pub fn is_overload_manual_pinned(&self) -> bool {
        self.overload_manual_until_ms.load(Ordering::Relaxed) > now_millis()
    }

    pub fn health_state(&self) -> HealthState {
        HealthState {
            initialized: self.initialized.load(Ordering::Relaxed),
            lkg_loaded: self.lkg_loaded.load(Ordering::Relaxed),
            draining: self.draining.load(Ordering::Relaxed),
            overload_level: self.current_overload_level(),
            upstream_healthy: true,
        }
    }

    pub fn next_request_id(&self) -> String {
        let seq = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let ts = now_millis();
        format!("hxwaf-{ts:x}-{seq:08x}")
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

async fn fetch_source_text(src: &str) -> Result<String, String> {
    if let Some(rest) = src.strip_prefix("http://") {
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        return http_get_plain(host_port, &path).await;
    }
    let path = src.to_string();
    tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&path).map_err(|e| format!("read '{path}': {e}"))
    })
    .await
    .map_err(|e| format!("file read task join error: {e}"))?
}

async fn http_get_plain(host_port: &str, path: &str) -> Result<String, String> {
    if host_port.is_empty()
        || host_port.bytes().any(|b| b <= b' ')
        || path.bytes().any(|b| b <= b' ')
    {
        return Err("invalid HTTP policy endpoint host or path".to_string());
    }
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(host_port)
            .await
            .map_err(|e| format!("connect '{host_port}': {e}"))?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request: {e}"))?;
        let mut raw = Vec::new();
        stream
            .take(MAX_REMOTE_BUNDLE_BYTES + 1)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("read response: {e}"))?;
        if raw.len() as u64 > MAX_REMOTE_BUNDLE_BYTES {
            return Err(format!(
                "policy response exceeds max size limit ({MAX_REMOTE_BUNDLE_BYTES} bytes)"
            ));
        }
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from policy server".to_string())?;
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(format!("HTTP {status} from policy server"));
        }
        let is_chunked = head.lines().any(|line| {
            line.split_once(':').is_some_and(|(name, val)| {
                name.trim().eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
            })
        });
        if is_chunked {
            decode_http_chunked_body(body)
        } else {
            Ok(body.to_string())
        }
    })
    .await
    .map_err(|_| "policy fetch HTTP timeout".to_string())?
}

fn decode_http_chunked_body(body: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some((size_line, after_size)) = rest.split_once("\r\n") else {
            return Err("malformed chunked HTTP body: missing chunk size CRLF".to_string());
        };
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid HTTP chunk size '{hex_part}'"))?;
        if size == 0 {
            if !after_size.starts_with("\r\n") && after_size != "\r\n" && !after_size.is_empty() {
                return Err("malformed chunked HTTP body: missing final CRLF".to_string());
            }
            return Ok(out);
        }
        if (out.len() as u64).saturating_add(size as u64) > MAX_REMOTE_BUNDLE_BYTES {
            return Err("chunked policy response exceeds max size limit".to_string());
        }
        if after_size.len() < size + 2 {
            return Err("truncated HTTP chunk payload".to_string());
        }
        let (chunk, tail) = after_size.split_at(size);
        let Some(next_rest) = tail.strip_prefix("\r\n") else {
            return Err("malformed HTTP chunk terminator".to_string());
        };
        out.push_str(chunk);
        rest = next_rest;
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::decode_http_chunked_body;

    #[test]
    fn decodes_multi_chunk_json_and_rejects_malformed_chunks() {
        let chunked = "7\r\n{\"ver\":\r\n3;ext=1\r\n12}\r\n0\r\n\r\n";
        assert_eq!(decode_http_chunked_body(chunked).unwrap(), "{\"ver\":12}");

        assert!(decode_http_chunked_body("zz\r\nab\r\n0\r\n\r\n").is_err());
        assert!(decode_http_chunked_body("5\r\nabc\r\n0\r\n\r\n").is_err());
    }
}
