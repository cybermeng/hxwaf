#![forbid(unsafe_code)]

//! Rule DSL schema and compile-time validator rejecting nonlinear/backtracking regex constructs.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use twaf_core::PipelinePhase;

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
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DslError {
    #[error("rule id must not be empty")]
    EmptyId,
    #[error("rule expression must not be empty")]
    EmptyExpr,
    #[error("paranoia level must be between 1 and 4, got {0}")]
    InvalidParanoia(u8),
    #[error("nonlinear/backtracking regex construct '{0}' is forbidden (ReDoS risk)")]
    ForbiddenRegexConstruct(&'static str),
    #[error("rule must include at least one positive and one negative test case")]
    MissingRuleTests,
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

/// Validate a rule specification for safety, paranoia bounds, and linear-time regex constraints.
pub fn validate_rule(rule: &RuleSpec) -> Result<(), DslError> {
    if rule.id.trim().is_empty() {
        return Err(DslError::EmptyId);
    }
    if rule.expr.trim().is_empty() {
        return Err(DslError::EmptyExpr);
    }
    if !(1..=4).contains(&rule.paranoia) {
        return Err(DslError::InvalidParanoia(rule.paranoia));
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

    fn sample_rule(expr: &str) -> RuleSpec {
        RuleSpec {
            id: "twaf-sqli-100231".to_string(),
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
        }
    }

    #[test]
    fn accepts_linear_time_rule() {
        let rule = sample_rule(r#"any(http.request.args.values[*] matches "(?i)union\s+select")"#);
        assert_eq!(validate_rule(&rule), Ok(()));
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
}
