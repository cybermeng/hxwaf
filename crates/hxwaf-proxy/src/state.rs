use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_REMOTE_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
use hxwaf_bundle::{
    load_bundle_with_lkg, persist_envelope_atomically, verify_and_compile_bundle,
    CompiledEmergencyList, EmergencyList, SignedBundleEnvelope, CURRENT_SCHEMA_VERSION,
};
use hxwaf_config::{
    CidrMatcher, HealthState, OriginCloakingEvaluator, ProxyConfig, RouteConfig, TrustedHopTable,
};
use hxwaf_core::{detect_runtime_profile, CooperativeBudget, OverloadLevel, RuntimeProfile};
use hxwaf_dsl::{CompiledPolicySet, EvalContext, PolicyOutcome};
use hxwaf_telemetry::{AsyncAccessLogger, MetricsRegistry};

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
    pub metrics: Arc<MetricsRegistry>,
    pub access_logger: AsyncAccessLogger,
    pub runtime_profile: RuntimeProfile,
    policy_write_lock: Mutex<()>,
    emergency_write_lock: Mutex<()>,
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
        let never_drop = CidrMatcher::compile(
            &config.origin_cloaking.never_drop_infrastructure_cidrs,
            "origin_cloaking.never_drop",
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
            metrics,
            access_logger,
            runtime_profile,
            policy_write_lock: Mutex::new(()),
            emergency_write_lock: Mutex::new(()),
            initialized: AtomicBool::new(true),
            lkg_loaded: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            req_seq: AtomicU64::new(1),
            rr_counter: AtomicUsize::new(0),
        }))
    }

    /// Evaluates emergency IP list followed by the lock-free `ArcSwap` admission policy set.
    pub fn evaluate_admission(&self, ctx: &EvalContext<'_>) -> AdmissionDecision {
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

        let mut budget = CooperativeBudget::new(2000, Duration::from_millis(2), 16);
        let eval = policy.rules.evaluate(ctx, &mut budget);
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

    /// Atomically verifies, self-checks, compiles, swaps (`ArcSwap`), and persists an incoming policy bundle.
    /// Writers are serialized by `policy_write_lock` to prevent concurrent monotonic version rollbacks,
    /// while hot-path readers remain 100% lock-free via `ArcSwap::load()`.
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

    /// Pulls emergency IP/CIDR list from configured file or HTTP endpoint; `Ok(true)` if updated.
    pub async fn reload_emergency_from_source(&self) -> Result<bool, String> {
        let Some(src) = self.config.policy.emergency_list_path.as_deref() else {
            return Ok(false);
        };
        if !src.starts_with("http://") && !Path::new(src).exists() {
            return Ok(false);
        }
        let raw = fetch_source_text(src).await?;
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
        Ok(body.to_string())
    })
    .await
    .map_err(|_| "policy fetch HTTP timeout".to_string())?
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
