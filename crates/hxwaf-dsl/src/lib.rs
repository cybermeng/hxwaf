#![forbid(unsafe_code)]

//! Rule DSL schema, compile-time validator (rejecting nonlinear/backtracking regex constructs),
//! Field Catalog v1 AST compiler, `Host + Path Prefix + Method` scoping, and Shadow/canary evaluator.

pub mod eval;

use hxwaf_core::PipelinePhase;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use eval::{
    compile_rule, verify_rule_self_tests, CompiledPolicySet, CompiledRule, EvalContext,
    MatchedRule, PolicyEvaluation, PolicyOutcome, RuleAction,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    Shadow,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTestCases {
    pub positive: Vec<String>,
    pub negative: Vec<String>,
}

/// Optional `Host + Path Prefix + Method` scope binding supporting giant monolithic domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuleScope {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
}

fn default_canary_percent() -> u8 {
    100
}

fn default_priority() -> u32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub version: u64,
    pub phase: PipelinePhase,
    pub expr: String,
    pub action: String,
    pub score: u32,
    pub paranoia: u8,
    pub mode: RuleMode,
    pub owner: String,
    pub tests: RuleTestCases,
    /// Deterministic request-hash rollout percentage (`0..=100`, default `100`).
    #[serde(default = "default_canary_percent")]
    pub canary_percent: u8,
    /// Evaluation order priority (lower executes earlier, default `100`).
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Optional `Host + Path Prefix + Method` binding scope.
    #[serde(default)]
    pub scope: RuleScope,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DslError {
    #[error("rule id must not be empty")]
    EmptyId,
    #[error("rule expression must not be empty")]
    EmptyExpr,
    #[error("paranoia level must be between 1 and 4, got {0}")]
    InvalidParanoia(u8),
    #[error("canary_percent must be between 0 and 100, got {0}")]
    InvalidCanaryPercent(u8),
    #[error("unsupported rule action '{0}' (expected allow|log|block|score)")]
    UnsupportedAction(String),
    #[error("invalid scope path_prefix '{0}': must start with '/'")]
    InvalidScopePathPrefix(String),
    #[error("nonlinear/backtracking regex construct '{0}' is forbidden (ReDoS risk)")]
    ForbiddenRegexConstruct(&'static str),
    #[error("rule must include at least one positive and one negative test case")]
    MissingRuleTests,
    #[error("DSL parse error: {0}")]
    ParseError(String),
    #[error("invalid CIDR or IP literal '{0}' in rule expression")]
    InvalidIpLiteral(String),
    #[error("invalid linear regex '{pattern}': {reason}")]
    InvalidRegex { pattern: String, reason: String },
    #[error("rule '{rule_id}' self-test failed ({kind}): {sample}")]
    SelfTestFailed {
        rule_id: String,
        kind: &'static str,
        sample: String,
    },
}

const FORBIDDEN_PATTERNS: &[(&str, &str)] = &[
    ("(?=", "(?="),
    ("(?!", "(?!"),
    ("(?<=", "(?<="),
    ("(?<!", "(?<!"),
    ("\\1", "\\1"),
    ("\\2", "\\2"),
    ("\\3", "\\3"),
    ("\\4", "\\4"),
    ("\\5", "\\5"),
    ("\\6", "\\6"),
    ("\\7", "\\7"),
    ("\\8", "\\8"),
    ("\\9", "\\9"),
];

/// Validate a rule specification for safety, paranoia bounds, action/scope validity, and linear-time regex constraints.
pub fn validate_rule(rule: &RuleSpec) -> Result<(), DslError> {
    if rule.id.trim().is_empty() || rule.id.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b',') {
        return Err(DslError::EmptyId);
    }
    if rule.expr.trim().is_empty() {
        return Err(DslError::EmptyExpr);
    }
    if !(1..=4).contains(&rule.paranoia) {
        return Err(DslError::InvalidParanoia(rule.paranoia));
    }
    if rule.canary_percent > 100 {
        return Err(DslError::InvalidCanaryPercent(rule.canary_percent));
    }
    RuleAction::parse(&rule.action)?;
    if let Some(prefix) = &rule.scope.path_prefix {
        if !prefix.starts_with('/') {
            return Err(DslError::InvalidScopePathPrefix(prefix.clone()));
        }
    }
    if rule.tests.positive.is_empty() || rule.tests.negative.is_empty() {
        return Err(DslError::MissingRuleTests);
    }
    for (needle, label) in FORBIDDEN_PATTERNS {
        if rule.expr.contains(needle) {
            return Err(DslError::ForbiddenRegexConstruct(label));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxwaf_core::CooperativeBudget;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    fn sample_rule(expr: &str) -> RuleSpec {
        RuleSpec {
            id: "hxwaf-sqli-100231".to_string(),
            version: 1,
            phase: PipelinePhase::P3RequestBody,
            expr: expr.to_string(),
            action: "score".to_string(),
            score: 5,
            paranoia: 1,
            mode: RuleMode::Shadow,
            owner: "secops-web".to_string(),
            tests: RuleTestCases {
                positive: vec!["id=1 union select 1,2".to_string()],
                negative: vec!["q=union station select seat".to_string()],
            },
            canary_percent: 100,
            priority: 100,
            scope: RuleScope::default(),
        }
    }

    #[test]
    fn accepts_linear_time_rule() {
        let rule = sample_rule(r#"any(http.request.args.values[*] matches "(?i)union\s+select")"#);
        assert_eq!(validate_rule(&rule), Ok(()));
        let compiled = compile_rule(&rule).unwrap();
        verify_rule_self_tests(&compiled).unwrap();
    }

    #[test]
    fn rejects_lookaround_and_backreference() {
        let lookahead = sample_rule(r#"http.uri matches "(?=admin)""#);
        assert_eq!(
            validate_rule(&lookahead),
            Err(DslError::ForbiddenRegexConstruct("(?="))
        );

        let backref = sample_rule(r#"http.uri matches "(a+)\\1""#);
        assert_eq!(
            validate_rule(&backref),
            Err(DslError::ForbiddenRegexConstruct("\\1"))
        );
    }

    #[test]
    fn compiles_and_evaluates_v02_admission_dsl_scope_shadow_and_canary() {
        let allow_health = RuleSpec {
            id: "allow-ops-ip".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"net.client_ip in { "10.99.0.0/16" } && http.method == "GET""#.to_string(),
            action: "allow".to_string(),
            score: 0,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "sre".to_string(),
            tests: RuleTestCases {
                positive: vec![
                    r#"{"client_ip":"10.99.1.5","method":"GET","uri":"/admin"}"#.to_string()
                ],
                negative: vec![
                    r#"{"client_ip":"203.0.113.9","method":"GET","uri":"/admin"}"#.to_string(),
                ],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope::default(),
        };

        let block_scanner = RuleSpec {
            id: "block-admin-scanner".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"http.uri starts_with "/admin" && (http.headers["User-Agent"] contains "sqlmap" || http.method in { "DELETE", "PUT" })"#.to_string(),
            action: "block".to_string(),
            score: 10,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec![
                    r#"{"host":"api.example.com","method":"POST","uri":"/admin/users","headers":{"User-Agent":"sqlmap/1.8"}}"#.to_string(),
                ],
                negative: vec![
                    r#"{"host":"api.example.com","method":"GET","uri":"/public/home","headers":{"User-Agent":"Mozilla/5.0"}}"#.to_string(),
                ],
            },
            canary_percent: 100,
            priority: 20,
            scope: RuleScope {
                host: Some("api.example.com".to_string()),
                path_prefix: Some("/admin".to_string()),
                methods: vec!["POST".to_string(), "DELETE".to_string(), "PUT".to_string()],
            },
        };

        let shadow_rule = RuleSpec {
            id: "shadow-legacy-probe".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"http.path matches "(?i)/\.env|/\.git""#.to_string(),
            action: "block".to_string(),
            score: 5,
            paranoia: 1,
            mode: RuleMode::Shadow,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec![r#"{"uri":"/.env"}"#.to_string()],
                negative: vec![r#"{"uri":"/healthz"}"#.to_string()],
            },
            canary_percent: 100,
            priority: 30,
            scope: RuleScope::default(),
        };

        let policy = CompiledPolicySet::compile(&[allow_health, block_scanner, shadow_rule], true)
            .expect("compile policy set");

        // 1. Allow rule short-circuits even on /admin.
        let mut budget = CooperativeBudget::new(1000, Duration::from_millis(5), 16);
        let allow_eval = policy.evaluate(
            &EvalContext {
                request_id: "req-allow",
                client_ip: IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2)),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                host: "api.example.com",
                method: "GET",
                uri: "/admin",
                path: "/admin",
                query: "",
                headers: &[("User-Agent", "sqlmap")],
            },
            &mut budget,
        );
        assert_eq!(
            allow_eval.outcome,
            PolicyOutcome::Allow {
                rule_id: "allow-ops-ip".to_string()
            }
        );

        // 2. Enforce block rule triggers on matching Host + Path Prefix + Method.
        let mut budget = CooperativeBudget::new(1000, Duration::from_millis(5), 16);
        let block_eval = policy.evaluate(
            &EvalContext {
                request_id: "req-block",
                client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                host: "api.example.com",
                method: "POST",
                uri: "/admin/users?a=1",
                path: "/admin/users",
                query: "a=1",
                headers: &[("User-Agent", "sqlmap/1.8")],
            },
            &mut budget,
        );
        assert_eq!(
            block_eval.outcome,
            PolicyOutcome::Block {
                rule_id: "block-admin-scanner".to_string()
            }
        );

        // 3. Scope isolation: different host does NOT trigger block-admin-scanner.
        let mut budget = CooperativeBudget::new(1000, Duration::from_millis(5), 16);
        let other_host_eval = policy.evaluate(
            &EvalContext {
                request_id: "req-other-host",
                client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                host: "other.example.com",
                method: "POST",
                uri: "/admin/users",
                path: "/admin/users",
                query: "",
                headers: &[("User-Agent", "sqlmap/1.8")],
            },
            &mut budget,
        );
        assert_eq!(other_host_eval.outcome, PolicyOutcome::Pass);

        // 4. Shadow rule records shadow hit without blocking.
        let mut budget = CooperativeBudget::new(1000, Duration::from_millis(5), 16);
        let shadow_eval = policy.evaluate(
            &EvalContext {
                request_id: "req-shadow",
                client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                host: "api.example.com",
                method: "GET",
                uri: "/.env",
                path: "/.env",
                query: "",
                headers: &[],
            },
            &mut budget,
        );
        assert_eq!(shadow_eval.outcome, PolicyOutcome::Pass);
        assert_eq!(shadow_eval.shadow_hits, vec!["shadow-legacy-probe"]);

        // 5. Latency sanity check: 1000 evaluations stay well below 50us per request (ROADMAP v0.2 gate).
        let start = Instant::now();
        for i in 0..1000u32 {
            let mut b = CooperativeBudget::new(1000, Duration::from_millis(5), 16);
            let _ = policy.evaluate(
                &EvalContext {
                    request_id: if i.is_multiple_of(2) { "r1" } else { "r2" },
                    client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                    peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                    host: "api.example.com",
                    method: "GET",
                    uri: "/v1/items?page=1",
                    path: "/v1/items",
                    query: "page=1",
                    headers: &[("User-Agent", "Mozilla/5.0")],
                },
                &mut b,
            );
        }
        let avg_us = start.elapsed().as_micros() / 1000;
        assert!(
            avg_us < 50,
            "v0.2 DSL eval avg latency {avg_us}us exceeded 50us gate"
        );
    }

    #[test]
    fn self_test_failure_rejects_policy_compilation() {
        let bad_rule = RuleSpec {
            id: "bad-self-test".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"http.path == "/secret""#.to_string(),
            action: "block".to_string(),
            score: 10,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec![r#"{"uri":"/public"}"#.to_string()],
                negative: vec![r#"{"uri":"/ok"}"#.to_string()],
            },
            canary_percent: 100,
            priority: 100,
            scope: RuleScope::default(),
        };
        let err = CompiledPolicySet::compile(&[bad_rule], true).unwrap_err();
        assert!(matches!(
            err,
            DslError::SelfTestFailed {
                kind: "positive",
                ..
            }
        ));
    }

    #[test]
    fn missing_header_ne_evaluates_true_and_malformed_json_sample_is_rejected() {
        let missing_hdr_rule = RuleSpec {
            id: "require-auth-header".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"http.headers["X-Auth"] != "secret""#.to_string(),
            action: "block".to_string(),
            score: 10,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec![r#"{"uri":"/api","headers":{}}"#.to_string()],
                negative: vec![r#"{"uri":"/api","headers":{"X-Auth":"secret"}}"#.to_string()],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope::default(),
        };
        let compiled = CompiledPolicySet::compile(&[missing_hdr_rule], true).unwrap();
        assert_eq!(compiled.len(), 1);

        // Malformed JSON test sample must fail instead of silently falling back.
        let malformed_sample = RuleSpec {
            id: "malformed-test".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"http.path == "/x""#.to_string(),
            action: "block".to_string(),
            score: 5,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec!["{not-valid-json".to_string()],
                negative: vec![r#"{"uri":"/y"}"#.to_string()],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope::default(),
        };
        assert!(matches!(
            CompiledPolicySet::compile(&[malformed_sample], true),
            Err(DslError::ParseError(_))
        ));

        // CRLF or comma in rule ID must be rejected to prevent header injection.
        let bad_id = RuleSpec {
            id: "bad\r\nid".to_string(),
            ..sample_rule(r#"http.path == "/x""#)
        };
        assert_eq!(validate_rule(&bad_id), Err(DslError::EmptyId));
    }

    #[test]
    fn not_expr_does_not_invert_budget_exhaustion_and_args_decode_percent_evasion() {
        let not_allow = RuleSpec {
            id: "allow-non-admin".to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: r#"!(http.path == "/admin")"#.to_string(),
            action: "allow".to_string(),
            score: 0,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "sre".to_string(),
            tests: RuleTestCases {
                positive: vec![r#"{"uri":"/public"}"#.to_string()],
                negative: vec![r#"{"uri":"/admin"}"#.to_string()],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope::default(),
        };
        let compiled_not = compile_rule(&not_allow).unwrap();
        let mut exhausted = CooperativeBudget::new(1, Duration::from_secs(1), 1);
        assert!(exhausted.consume());
        let admin_ctx = EvalContext {
            request_id: "r1",
            client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            host: "example.com",
            method: "GET",
            uri: "/admin",
            path: "/admin",
            query: "",
            headers: &[],
        };
        assert!(!compiled_not.eval(&admin_ctx, &mut exhausted));

        let sqli_rule = compile_rule(&sample_rule(
            r#"any(http.request.args.values[*] matches "(?i)union\s+select")"#,
        ))
        .unwrap();
        for query in ["id=1%20%75nion%0aselect%201,2", "id=1+union+select+1,2"] {
            let mut b = CooperativeBudget::new(100, Duration::from_secs(1), 16);
            let ctx = EvalContext {
                request_id: "r2",
                client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
                host: "example.com",
                method: "GET",
                uri: "/",
                path: "/",
                query,
                headers: &[],
            };
            assert!(sqli_rule.eval(&ctx, &mut b), "expected match for {query}");
        }
    }
}
