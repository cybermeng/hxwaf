//! Semantic detection orchestrator: Signal -> Decision decoupling, Paranoia Levels (PL1..PL4),
//! route/field exemptions, per-detector panic isolation & half-open circuit breakers, and anomaly scoring.

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hxwaf_config::{SemanticConfigSection, SemanticExemptionConfig, SemanticModeConfig};
use hxwaf_core::{
    Action, BackendProfile, CompatProfile, CooperativeBudget, Decision, FailurePolicy, Signal,
};
use hxwaf_normalize::{
    normalize_value, parse_bounded_body, parse_query_params_for_backend_budgeted, BodyParseLimits,
    NormalizedValue, ParamSource,
};

use crate::cmdi::analyze_cmdi;
use crate::sqli::analyze_sqli;
use crate::xss::analyze_xss;

const MAX_PARAM_INSPECT_COUNT: usize = 256;
const CIRCUIT_COOLDOWN_MS: u64 = 30_000;

#[derive(Debug, Default)]
struct DetectorCircuit {
    panic_count: AtomicUsize,
    disabled_until_ms: AtomicU64,
}

impl DetectorCircuit {
    fn is_open(&self, now_ms: u64) -> bool {
        let until = self.disabled_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return false;
        }
        if now_ms < until {
            return true;
        }
        // Cooldown expired: transition to half-open and reset panic counter.
        if self
            .disabled_until_ms
            .compare_exchange(until, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.panic_count.store(0, Ordering::Relaxed);
        }
        false
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct SemanticRequestInput<'a> {
    pub route_id: Option<&'a str>,
    pub path: &'a str,
    pub raw_query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
    pub backend_profile: BackendProfile,
    pub compat_profile: CompatProfile,
    pub failure_policy: FailurePolicy,
    pub mode_override: Option<SemanticModeConfig>,
    pub paranoia_override: Option<u8>,
    pub max_body_override: Option<usize>,
    /// Set by proxy when streaming chunk exceeded `max_body_inspect_bytes` prior to inspection.
    pub body_truncated: bool,
    /// Anomaly score carried from an earlier phase (e.g. P2 -> P3) so split payloads cannot evade threshold.
    pub initial_score: u32,
    /// Skip re-inspecting `http.path`, query, and headers during P3 body phase.
    pub skip_path_and_headers: bool,
}

impl Default for SemanticRequestInput<'_> {
    fn default() -> Self {
        Self {
            route_id: None,
            path: "/",
            raw_query: "",
            headers: &[],
            content_type: None,
            body: &[],
            backend_profile: BackendProfile::NginxGo,
            compat_profile: CompatProfile::Balanced,
            failure_policy: FailurePolicy::FailOpen,
            mode_override: None,
            paranoia_override: None,
            max_body_override: None,
            body_truncated: false,
            initial_score: 0,
            skip_path_and_headers: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SemanticEvaluation {
    pub decision: Decision,
    pub signals: Vec<Signal>,
    pub matched_sources: Vec<String>,
    pub exempted_fields: Vec<String>,
    pub body_truncated: bool,
    pub paranoia_level: u8,
    pub detector_tripped: bool,
}

/// Thread-safe semantic WAF engine compiled from `SemanticConfigSection`.
#[derive(Debug)]
pub struct SemanticEngine {
    enabled: bool,
    default_mode: SemanticModeConfig,
    default_paranoia_level: u8,
    anomaly_threshold: u32,
    default_max_body_bytes: usize,
    max_panics_before_trip: usize,
    exemptions: Vec<SemanticExemptionConfig>,
    sqli_circuit: DetectorCircuit,
    xss_circuit: DetectorCircuit,
    cmdi_circuit: DetectorCircuit,
}

impl SemanticEngine {
    pub fn from_config(cfg: &SemanticConfigSection) -> Self {
        Self {
            enabled: cfg.enabled,
            default_mode: cfg.mode,
            default_paranoia_level: cfg.paranoia_level.clamp(1, 4),
            anomaly_threshold: cfg.anomaly_threshold.max(1),
            default_max_body_bytes: cfg.max_body_inspect_bytes.max(1024),
            max_panics_before_trip: cfg.max_panics_before_trip.max(1),
            exemptions: cfg.exemptions.clone(),
            sqli_circuit: DetectorCircuit::default(),
            xss_circuit: DetectorCircuit::default(),
            cmdi_circuit: DetectorCircuit::default(),
        }
    }

    pub fn is_enabled_for_route(&self, mode_override: Option<SemanticModeConfig>) -> bool {
        self.effective_mode(mode_override) != SemanticModeConfig::Off
    }

    pub fn effective_mode(&self, mode_override: Option<SemanticModeConfig>) -> SemanticModeConfig {
        if !self.enabled {
            return SemanticModeConfig::Off;
        }
        mode_override.unwrap_or(self.default_mode)
    }

    pub fn paranoia_level(&self) -> u8 {
        self.default_paranoia_level
    }

    pub fn anomaly_threshold(&self) -> u32 {
        self.anomaly_threshold
    }

    pub fn is_detector_tripped(&self, detector: &str) -> bool {
        let now = current_epoch_ms();
        match detector {
            "sqli" => self.sqli_circuit.is_open(now),
            "xss" => self.xss_circuit.is_open(now),
            "cmdi" => self.cmdi_circuit.is_open(now),
            _ => false,
        }
    }

    /// Evaluates P2 (headers/path/query) or P3 (bounded body) inputs under cooperative budget,
    /// per-detector circuit breakers, PL1..PL4 sensitivity, and field/route exemptions.
    pub fn inspect(
        &self,
        input: &SemanticRequestInput<'_>,
        budget: &mut CooperativeBudget,
    ) -> SemanticEvaluation {
        let effective_mode = self.effective_mode(input.mode_override);
        let paranoia = input
            .paranoia_override
            .unwrap_or(self.default_paranoia_level)
            .clamp(1, 4);
        let shadow_only = effective_mode == SemanticModeConfig::Shadow;

        if effective_mode == SemanticModeConfig::Off {
            return SemanticEvaluation {
                decision: Decision {
                    action: Action::Pass,
                    total_score: 0,
                    shadow_only: true,
                    reason: "semantic_disabled".to_string(),
                },
                signals: Vec::new(),
                matched_sources: Vec::new(),
                exempted_fields: Vec::new(),
                body_truncated: false,
                paranoia_level: paranoia,
                detector_tripped: false,
            };
        }

        let max_body = input
            .max_body_override
            .unwrap_or(self.default_max_body_bytes)
            .max(1024);
        let canonical_path = canonicalize_path(input.path);

        let mut fields: Vec<(String, NormalizedValue)> = Vec::new();
        let mut signals: Vec<Signal> = Vec::new();
        let mut exempted_fields: Vec<String> = Vec::new();
        let mut fault_occurred = false;
        let mut detector_tripped = false;

        if !input.skip_path_and_headers {
            // 1. Parse path + query with BackendProfile HPP normalization under budget.
            let hpp = parse_query_params_for_backend_budgeted(
                input.raw_query.as_bytes(),
                input.path,
                input.backend_profile,
                input.compat_profile,
                MAX_PARAM_INSPECT_COUNT,
                ParamSource::Query,
                budget,
            );
            if hpp.truncated {
                fault_occurred = true;
            }

            fields.push((
                "http.path".to_string(),
                normalize_value(hpp.normalized_path.as_bytes(), input.compat_profile, 2),
            ));
            for p in hpp.params {
                let prefix = match p.source {
                    ParamSource::SyntheticHpp => "query_hpp",
                    ParamSource::Query => "query",
                    ParamSource::FormBody => "body.form",
                };
                fields.push((format!("{prefix}.{}", p.name), p.value));
            }

            if hpp.had_duplicate_keys
                && paranoia >= 3
                && !self.is_field_exempted(input.route_id, &canonical_path, "http.query", None)
            {
                signals.push(Signal {
                    source: "semantic:norm:pl3-hpp-duplicate".to_string(),
                    score: 4,
                    confidence: 0.70,
                    field: "http.query".to_string(),
                    evidence: "duplicate parameter names detected".to_string(),
                });
            }

            // Inspect high-signal headers (splitting Cookie pairs individually to avoid `; update=` stacked-SQLi FPs).
            for &(k, v) in input.headers {
                if k.eq_ignore_ascii_case("cookie") {
                    for pair in v.split(';').take(MAX_PARAM_INSPECT_COUNT) {
                        let trimmed = pair.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let (cname, cval) = trimmed
                            .split_once('=')
                            .map(|(n, val)| (n.trim(), val.trim()))
                            .unwrap_or(("raw", trimmed));
                        let norm_cookie = normalize_value(cval.as_bytes(), input.compat_profile, 2);
                        fields.push((
                            format!("header.cookie.{}", cname.to_ascii_lowercase()),
                            norm_cookie,
                        ));
                    }
                    continue;
                }
                if is_inspected_header(k) {
                    let norm_hdr = normalize_value(v.as_bytes(), input.compat_profile, 2);
                    fields.push((format!("header.{}", k.to_ascii_lowercase()), norm_hdr));
                }
            }
        }

        // 2. Parse request body (if provided) inside panic isolation with strict bounds.
        let mut body_truncated = input.body_truncated;
        if !input.body.is_empty() {
            let body_res = panic::catch_unwind(AssertUnwindSafe(|| {
                parse_bounded_body(
                    input.content_type.unwrap_or(""),
                    input.body,
                    input.backend_profile,
                    input.compat_profile,
                    BodyParseLimits {
                        max_bytes: max_body,
                        max_fields: MAX_PARAM_INSPECT_COUNT,
                        max_depth: 16,
                    },
                    budget,
                )
            }));
            match body_res {
                Ok(parsed_body) => {
                    body_truncated |= parsed_body.truncated;
                    if body_truncated || parsed_body.parse_error.is_some() {
                        fault_occurred = true;
                    }
                    if parsed_body.xxe_suspected
                        && !self.is_field_exempted(
                            input.route_id,
                            &canonical_path,
                            "body.xml",
                            None,
                        )
                    {
                        signals.push(Signal {
                            source: "semantic:xml:xxe-entity".to_string(),
                            score: 10,
                            confidence: 0.96,
                            field: "body.xml".to_string(),
                            evidence: "DOCTYPE/ENTITY/XInclude declaration detected".to_string(),
                        });
                    }
                    if parsed_body.had_hpp_duplicate
                        && paranoia >= 3
                        && !self.is_field_exempted(
                            input.route_id,
                            &canonical_path,
                            "body.form",
                            None,
                        )
                    {
                        signals.push(Signal {
                            source: "semantic:norm:pl3-form-hpp-duplicate".to_string(),
                            score: 4,
                            confidence: 0.70,
                            field: "body.form".to_string(),
                            evidence: "duplicate form parameter detected".to_string(),
                        });
                    }
                    for bf in parsed_body.fields {
                        if bf.is_file_meta {
                            if bf.name.ends_with(".filename") {
                                let norm = normalize_value(&bf.raw_bytes, input.compat_profile, 1);
                                fields.push((bf.name, norm));
                            }
                            continue;
                        }
                        let norm = normalize_value(&bf.raw_bytes, input.compat_profile, 2);
                        fields.push((bf.name, norm));
                    }
                }
                Err(_) => {
                    fault_occurred = true;
                }
            }
        }

        // 3. Run semantic detectors across normalized fields respecting exemptions & circuit breakers.
        for (field_name, norm_val) in &fields {
            if budget.is_exhausted() {
                fault_occurred = true;
                break;
            }
            if self.is_field_exempted(input.route_id, &canonical_path, field_name, None) {
                exempted_fields.push(field_name.clone());
                continue;
            }

            if norm_val.decode_depth_exceeded && paranoia >= 2 {
                signals.push(Signal {
                    source: "semantic:norm:decode-depth-exceeded".to_string(),
                    score: if paranoia >= 3 { 8 } else { 5 },
                    confidence: 0.85,
                    field: field_name.clone(),
                    evidence: "recursive encoding depth exceeded".to_string(),
                });
            }

            if self.is_field_exempted(input.route_id, &canonical_path, field_name, Some("sqli")) {
                exempted_fields.push(format!("{field_name}:sqli"));
            } else {
                let (mut s, f, t) = self.run_isolated_detector(&self.sqli_circuit, || {
                    analyze_sqli(field_name, norm_val, paranoia, budget)
                });
                signals.append(&mut s);
                fault_occurred |= f;
                detector_tripped |= t;
            }

            if self.is_field_exempted(input.route_id, &canonical_path, field_name, Some("xss")) {
                exempted_fields.push(format!("{field_name}:xss"));
            } else {
                let (mut s, f, t) = self.run_isolated_detector(&self.xss_circuit, || {
                    analyze_xss(field_name, norm_val, paranoia, budget)
                });
                signals.append(&mut s);
                fault_occurred |= f;
                detector_tripped |= t;
            }

            if self.is_field_exempted(input.route_id, &canonical_path, field_name, Some("cmdi")) {
                exempted_fields.push(format!("{field_name}:cmdi"));
            } else {
                let (mut s, f, t) = self.run_isolated_detector(&self.cmdi_circuit, || {
                    analyze_cmdi(field_name, norm_val, paranoia, budget)
                });
                signals.append(&mut s);
                fault_occurred |= f;
                detector_tripped |= t;
            }
        }

        if budget.is_exhausted() {
            fault_occurred = true;
        }

        let phase_score: u32 = signals
            .iter()
            .fold(0u32, |acc, s| acc.saturating_add(s.score));
        let total_score = input.initial_score.saturating_add(phase_score);
        let mut matched_sources = Vec::new();
        for s in &signals {
            if !matched_sources.contains(&s.source) {
                matched_sources.push(s.source.clone());
            }
        }

        if total_score >= self.anomaly_threshold {
            return SemanticEvaluation {
                decision: Decision {
                    action: Action::Block,
                    total_score,
                    shadow_only,
                    reason: "semantic_anomaly_threshold_exceeded".to_string(),
                },
                signals,
                matched_sources,
                exempted_fields,
                body_truncated,
                paranoia_level: paranoia,
                detector_tripped,
            };
        }

        if fault_occurred && input.failure_policy == FailurePolicy::FailClosed && !shadow_only {
            matched_sources.push("semantic:fault:fail_closed".to_string());
            return SemanticEvaluation {
                decision: Decision {
                    action: Action::Block,
                    total_score,
                    shadow_only: false,
                    reason: "semantic_fault_fail_closed".to_string(),
                },
                signals,
                matched_sources,
                exempted_fields,
                body_truncated,
                paranoia_level: paranoia,
                detector_tripped,
            };
        }

        let decision = Decision {
            action: Action::Pass,
            total_score,
            shadow_only,
            reason: if fault_occurred {
                "semantic_fault_fail_open".to_string()
            } else {
                "clean".to_string()
            },
        };

        SemanticEvaluation {
            decision,
            signals,
            matched_sources,
            exempted_fields,
            body_truncated,
            paranoia_level: paranoia,
            detector_tripped,
        }
    }

    fn run_isolated_detector<F>(&self, circuit: &DetectorCircuit, f: F) -> (Vec<Signal>, bool, bool)
    where
        F: FnOnce() -> Vec<Signal>,
    {
        let now = current_epoch_ms();
        if circuit.is_open(now) {
            // Report fault = true when circuit is open so FailClosed routes fail closed instead of silently passing.
            return (Vec::new(), true, false);
        }
        match panic::catch_unwind(AssertUnwindSafe(f)) {
            Ok(sigs) => (sigs, false, false),
            Err(_) => {
                let count = circuit.panic_count.fetch_add(1, Ordering::Relaxed) + 1;
                let mut tripped = false;
                if count >= self.max_panics_before_trip {
                    let until = now.saturating_add(CIRCUIT_COOLDOWN_MS);
                    if circuit.disabled_until_ms.swap(until, Ordering::Relaxed) == 0 {
                        tripped = true;
                    }
                }
                (Vec::new(), true, tripped)
            }
        }
    }

    fn is_field_exempted(
        &self,
        route_id: Option<&str>,
        canonical_path: &str,
        field_name: &str,
        detector: Option<&str>,
    ) -> bool {
        let alt_query_name = field_name
            .strip_prefix("query_hpp.")
            .map(|rest| format!("query.{rest}"));

        for ex in &self.exemptions {
            if let Some(target_route) = ex.route_id.as_deref() {
                if route_id != Some(target_route) {
                    continue;
                }
            }
            if let Some(prefix) = ex.path_prefix.as_deref() {
                if !path_matches_prefix(canonical_path, prefix) {
                    continue;
                }
            }
            let pat_matched = field_pattern_matches(&ex.field_pattern, field_name)
                || alt_query_name
                    .as_deref()
                    .is_some_and(|alt| field_pattern_matches(&ex.field_pattern, alt));
            if !pat_matched {
                continue;
            }
            match detector {
                None => {
                    if ex.detectors.is_empty() {
                        return true;
                    }
                }
                Some(det) => {
                    if ex.detectors.is_empty()
                        || ex.detectors.iter().any(|d| d.eq_ignore_ascii_case(det))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn is_inspected_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("referer")
        || name.eq_ignore_ascii_case("x-forwarded-host")
        || name.eq_ignore_ascii_case("x-forwarded-for")
        || name.eq_ignore_ascii_case("x-real-ip")
        || name.eq_ignore_ascii_case("origin")
        || name.eq_ignore_ascii_case("accept-language")
        || name.eq_ignore_ascii_case("x-original-url")
        || name.eq_ignore_ascii_case("x-rewrite-url")
}

/// Canonicalizes `.` and `..` dot segments and duplicate slashes before exemption prefix checks.
fn canonicalize_path(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(seg);
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Linear glob matching supporting `*` anywhere in `pattern`.
fn field_pattern_matches(pattern: &str, field_name: &str) -> bool {
    if !pattern.contains('*') {
        return field_name == pattern;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rem = field_name;

    if !pattern.starts_with('*') {
        let first = parts[0];
        if !rem.starts_with(first) {
            return false;
        }
        rem = &rem[first.len()..];
    }
    let last_idx = parts.len() - 1;
    for part in &parts[1..last_idx] {
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rem.find(part) else {
            return false;
        };
        rem = &rem[pos + part.len()..];
    }
    if !pattern.ends_with('*') {
        let last = parts[last_idx];
        return rem.ends_with(last);
    }
    true
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    path == trimmed
        || path
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
}
