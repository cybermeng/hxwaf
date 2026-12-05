#![forbid(unsafe_code)]

//! Pattern matching abstraction isolating FFI (Vectorscan) and providing a pure-Rust
//! two-stage (Aho-Corasick prefilter + linear-time RegexSet confirmation) fallback.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use hxwaf_core::CooperativeBudget;
use regex::bytes::{RegexSet, RegexSetBuilder};
use thiserror::Error;

const MAX_REGEX_BYTES: usize = 2 * 1024 * 1024;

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

/// Match result identifying the candidate rule index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternHit {
    pub rule_index: usize,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MatchError {
    #[error("failed to build Aho-Corasick prefilter: {0}")]
    AhoCorasickBuild(String),
    #[error("failed to build linear-time RegexSet: {0}")]
    RegexSetBuild(String),
    #[error("nonlinear/backtracking regex construct '{0}' is forbidden (ReDoS risk)")]
    ForbiddenRegexConstruct(&'static str),
}

pub trait PatternMatcher: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn scan(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<PatternHit>;
}

/// Pure-Rust case-insensitive literal prefilter fallback (`x86-64-v2` / baseline).
#[derive(Debug, Clone)]
pub struct PureRustLiteralMatcher {
    patterns_lower: Vec<Vec<u8>>,
}

impl PureRustLiteralMatcher {
    pub fn new<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let patterns_lower = patterns
            .into_iter()
            .map(|p| p.as_ref().to_ascii_lowercase())
            .collect();
        Self { patterns_lower }
    }
}

impl PatternMatcher for PureRustLiteralMatcher {
    fn backend_name(&self) -> &'static str {
        "pure-rust-fallback"
    }

    fn scan(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<PatternHit> {
        let lower: Vec<u8> = haystack.iter().map(u8::to_ascii_lowercase).collect();
        let mut hits = Vec::new();

        for (idx, pat) in self.patterns_lower.iter().enumerate() {
            if !budget.consume() {
                break;
            }
            if !pat.is_empty() && lower.windows(pat.len()).any(|w| w == pat.as_slice()) {
                hits.push(PatternHit { rule_index: idx });
            }
        }
        hits
    }
}

/// Rule definition for the two-stage (prefilter + linear confirmation) pattern engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefilterConfirmRule {
    pub id: String,
    pub literal_hints: Vec<String>,
    pub regex_pattern: String,
}

/// Pure-Rust prefilter + confirmation multi-pattern engine (`Aho-Corasick` + linear `RegexSet`).
///
/// Serves both as the baseline engine on `x86-64-v2`/portable targets and as the differential
/// oracle against the SIMD Vectorscan backend.
#[derive(Debug, Clone)]
pub struct TwoStageMatcher {
    rule_ids: Vec<String>,
    prefilter: Option<AhoCorasick>,
    hint_to_rule: Vec<usize>,
    always_confirm: Vec<usize>,
    confirm_set: RegexSet,
}

impl TwoStageMatcher {
    pub fn compile(rules: &[PrefilterConfirmRule]) -> Result<Self, MatchError> {
        let mut rule_ids = Vec::with_capacity(rules.len());
        let mut hints = Vec::new();
        let mut hint_to_rule = Vec::new();
        let mut always_confirm = Vec::new();
        let mut regex_patterns = Vec::with_capacity(rules.len());

        for (idx, rule) in rules.iter().enumerate() {
            for (needle, label) in FORBIDDEN_PATTERNS {
                if rule.regex_pattern.contains(needle) {
                    return Err(MatchError::ForbiddenRegexConstruct(label));
                }
            }
            rule_ids.push(rule.id.clone());
            regex_patterns.push(rule.regex_pattern.as_str());

            let valid_hints: Vec<&str> = rule
                .literal_hints
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .collect();
            if valid_hints.is_empty() {
                always_confirm.push(idx);
            } else {
                for h in valid_hints {
                    hints.push(h.to_string());
                    hint_to_rule.push(idx);
                }
            }
        }

        let prefilter = if hints.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&hints)
                .map_err(|e| MatchError::AhoCorasickBuild(e.to_string()))?;
            Some(ac)
        };

        let confirm_set = RegexSetBuilder::new(&regex_patterns)
            .size_limit(MAX_REGEX_BYTES)
            .build()
            .map_err(|e| MatchError::RegexSetBuild(e.to_string()))?;

        Ok(Self {
            rule_ids,
            prefilter,
            hint_to_rule,
            always_confirm,
            confirm_set,
        })
    }

    pub fn scan_ids(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<&str> {
        self.scan(haystack, budget)
            .into_iter()
            .filter_map(|hit| self.rule_ids.get(hit.rule_index).map(String::as_str))
            .collect()
    }
}

impl PatternMatcher for TwoStageMatcher {
    fn backend_name(&self) -> &'static str {
        "pure-rust-aho-regexset"
    }

    fn scan(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<PatternHit> {
        if self.rule_ids.is_empty() || !budget.consume() {
            return Vec::new();
        }

        let mut candidates = vec![false; self.rule_ids.len()];
        let mut any_candidate = false;

        for &idx in &self.always_confirm {
            candidates[idx] = true;
            any_candidate = true;
        }

        if let Some(ac) = &self.prefilter {
            for mat in ac.find_overlapping_iter(haystack) {
                if !budget.consume() {
                    return Vec::new();
                }
                let rule_idx = self.hint_to_rule[mat.pattern().as_usize()];
                candidates[rule_idx] = true;
                any_candidate = true;
            }
        }

        if !any_candidate || !budget.consume() {
            return Vec::new();
        }

        let mut hits = Vec::new();
        for idx in self.confirm_set.matches(haystack).into_iter() {
            if !budget.consume() {
                break;
            }
            if candidates[idx] {
                hits.push(PatternHit { rule_index: idx });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn literal_matcher_matches_case_insensitively() {
        let matcher = PureRustLiteralMatcher::new(["union select", "<script>"]);
        let mut budget = CooperativeBudget::new(100, Duration::from_secs(1), 16);
        let hits = matcher.scan(b"id=1 UNION SELECT 1,2", &mut budget);
        assert_eq!(hits, vec![PatternHit { rule_index: 0 }]);
    }

    #[test]
    fn two_stage_matcher_prefilters_confirms_and_rejects_backtracking() {
        let rules = vec![
            PrefilterConfirmRule {
                id: "sqli-union".to_string(),
                literal_hints: vec!["union".to_string()],
                regex_pattern: r"(?i)union\s+(all\s+)?select".to_string(),
            },
            PrefilterConfirmRule {
                id: "xss-script".to_string(),
                literal_hints: vec!["<script".to_string()],
                regex_pattern: r"(?i)<\s*script[^>]*>".to_string(),
            },
            PrefilterConfirmRule {
                id: "always-path-trav".to_string(),
                literal_hints: Vec::new(),
                regex_pattern: r"\.\./\.\./".to_string(),
            },
        ];

        let matcher = TwoStageMatcher::compile(&rules).unwrap();
        assert_eq!(matcher.backend_name(), "pure-rust-aho-regexset");

        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"q=1 UNION ALL SELECT user FROM mysql", &mut budget);
        assert_eq!(ids, vec!["sqli-union"]);

        // Literal "union" hits prefilter, but regex does NOT match -> zero false positive!
        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"article=labor union agreement", &mut budget);
        assert!(ids.is_empty());

        // Rule without hints falls into always_confirm and matches properly.
        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"/static/../../etc/passwd", &mut budget);
        assert_eq!(ids, vec!["always-path-trav"]);

        // Budget exhausted aborts gracefully.
        let mut exhausted = CooperativeBudget::new(1, Duration::from_secs(1), 1);
        assert!(exhausted.consume());
        let ids = matcher.scan_ids(b"<script>alert(1)</script>", &mut exhausted);
        assert!(ids.is_empty());

        // Reject lookaround & backreference constructs.
        let bad = PrefilterConfirmRule {
            id: "bad-lookaround".to_string(),
            literal_hints: vec!["admin".to_string()],
            regex_pattern: r"(?=admin)".to_string(),
        };
        assert_eq!(
            TwoStageMatcher::compile(&[bad]).unwrap_err(),
            MatchError::ForbiddenRegexConstruct("(?=")
        );
    }
}
