#![forbid(unsafe_code)]

//! Pattern matching abstraction isolating FFI (Vectorscan) and providing a pure-Rust
//! two-stage (Aho-Corasick prefilter + linear-time Regex confirmation) fallback.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use hxwaf_core::CooperativeBudget;
use regex::bytes::{Regex, RegexBuilder};
use thiserror::Error;

const MAX_REGEX_BYTES: usize = 2 * 1024 * 1024;

/// Match result identifying the candidate rule index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternHit {
    pub rule_index: usize,
}

/// Structured result exposing whether scanning was aborted early due to budget exhaustion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    pub hits: Vec<PatternHit>,
    pub budget_exhausted: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MatchError {
    #[error("failed to build Aho-Corasick prefilter: {0}")]
    AhoCorasickBuild(String),
    #[error("failed to compile linear-time regex for rule '{id}': {reason}")]
    RegexCompile { id: String, reason: String },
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

/// Pure-Rust prefilter + confirmation multi-pattern engine (`Aho-Corasick` + linear `Regex`).
///
/// Serves both as the baseline engine on `x86-64-v2`/portable targets and as the differential
/// oracle against the SIMD Vectorscan backend.
#[derive(Debug, Clone)]
pub struct TwoStageMatcher {
    rule_ids: Vec<String>,
    prefilter: Option<AhoCorasick>,
    hint_to_rule: Vec<usize>,
    hinted_rule_count: usize,
    always_confirm: Vec<usize>,
    confirm_regexes: Vec<Regex>,
}

impl TwoStageMatcher {
    pub fn compile(rules: &[PrefilterConfirmRule]) -> Result<Self, MatchError> {
        let mut rule_ids = Vec::with_capacity(rules.len());
        let mut hints = Vec::new();
        let mut hint_to_rule = Vec::new();
        let mut always_confirm = Vec::new();
        let mut confirm_regexes = Vec::with_capacity(rules.len());

        for (idx, rule) in rules.iter().enumerate() {
            // Rely directly on regex::bytes::Regex, which rejects lookaround/backreferences
            // in O(m) at compile time without false-positive substring checks on literals like `\\1`.
            let compiled_re = RegexBuilder::new(&rule.regex_pattern)
                .size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| MatchError::RegexCompile {
                    id: rule.id.clone(),
                    reason: e.to_string(),
                })?;

            rule_ids.push(rule.id.clone());
            confirm_regexes.push(compiled_re);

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

        let hinted_rule_count = rules.len() - always_confirm.len();
        let prefilter = if hints.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&hints)
                .map_err(|e| MatchError::AhoCorasickBuild(e.to_string()))?;
            Some(ac)
        };

        Ok(Self {
            rule_ids,
            prefilter,
            hint_to_rule,
            hinted_rule_count,
            always_confirm,
            confirm_regexes,
        })
    }

    pub fn scan_with_outcome(
        &self,
        haystack: &[u8],
        budget: &mut CooperativeBudget,
    ) -> ScanOutcome {
        if self.rule_ids.is_empty() {
            return ScanOutcome {
                hits: Vec::new(),
                budget_exhausted: false,
            };
        }
        if !budget.consume() {
            return ScanOutcome {
                hits: Vec::new(),
                budget_exhausted: true,
            };
        }

        let mut candidates = vec![false; self.rule_ids.len()];
        let mut any_candidate = false;

        for &idx in &self.always_confirm {
            candidates[idx] = true;
            any_candidate = true;
        }

        let mut budget_exhausted = false;
        if let Some(ac) = &self.prefilter {
            let mut marked_hinted = 0usize;
            for mat in ac.find_overlapping_iter(haystack) {
                let rule_idx = self.hint_to_rule[mat.pattern().as_usize()];
                if !candidates[rule_idx] {
                    if !budget.consume() {
                        budget_exhausted = true;
                        break;
                    }
                    candidates[rule_idx] = true;
                    any_candidate = true;
                    marked_hinted += 1;
                    if marked_hinted >= self.hinted_rule_count {
                        break;
                    }
                }
            }
        }

        if budget_exhausted || !any_candidate {
            return ScanOutcome {
                hits: Vec::new(),
                budget_exhausted,
            };
        }

        let mut hits = Vec::new();
        for (idx, &is_cand) in candidates.iter().enumerate() {
            if !is_cand {
                continue;
            }
            if !budget.consume() {
                budget_exhausted = true;
                break;
            }
            if self.confirm_regexes[idx].is_match(haystack) {
                hits.push(PatternHit { rule_index: idx });
            }
        }
        ScanOutcome {
            hits,
            budget_exhausted,
        }
    }

    pub fn scan_ids_with_outcome(
        &self,
        haystack: &[u8],
        budget: &mut CooperativeBudget,
    ) -> (Vec<&str>, bool) {
        let outcome = self.scan_with_outcome(haystack, budget);
        let ids = outcome
            .hits
            .into_iter()
            .filter_map(|hit| self.rule_ids.get(hit.rule_index).map(String::as_str))
            .collect();
        (ids, outcome.budget_exhausted)
    }

    pub fn scan_ids(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<&str> {
        self.scan_ids_with_outcome(haystack, budget).0
    }
}

impl PatternMatcher for TwoStageMatcher {
    fn backend_name(&self) -> &'static str {
        "pure-rust-aho-regex"
    }

    fn scan(&self, haystack: &[u8], budget: &mut CooperativeBudget) -> Vec<PatternHit> {
        self.scan_with_outcome(haystack, budget).hits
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
            PrefilterConfirmRule {
                id: "literal-backslash-one".to_string(),
                literal_hints: vec!["abc\\1".to_string()],
                regex_pattern: r"abc\\1".to_string(),
            },
        ];

        let matcher = TwoStageMatcher::compile(&rules).unwrap();
        assert_eq!(matcher.backend_name(), "pure-rust-aho-regex");

        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"q=1 UNION ALL SELECT user FROM mysql", &mut budget);
        assert_eq!(ids, vec!["sqli-union"]);

        // Escaped literal `\\1` compiles and matches without false rejection.
        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(br"payload=abc\1xyz", &mut budget);
        assert_eq!(ids, vec!["literal-backslash-one"]);

        // Repeated hint literal flood does NOT exhaust budget!
        let mut flood = b"union ".repeat(500);
        flood.extend_from_slice(b"select 1");
        let mut budget = CooperativeBudget::new(20, Duration::from_secs(1), 16);
        let (ids, exhausted) = matcher.scan_ids_with_outcome(&flood, &mut budget);
        assert!(!exhausted);
        assert_eq!(ids, vec!["sqli-union"]);

        // Literal "union" hits prefilter, but regex does NOT match -> zero false positive!
        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"article=labor union agreement", &mut budget);
        assert!(ids.is_empty());

        // Rule without hints falls into always_confirm and matches properly.
        let mut budget = CooperativeBudget::new(1000, Duration::from_secs(1), 16);
        let ids = matcher.scan_ids(b"/static/../../etc/passwd", &mut budget);
        assert_eq!(ids, vec!["always-path-trav"]);

        // Budget exhausted aborts and explicitly signals `budget_exhausted = true`.
        let mut exhausted_budget = CooperativeBudget::new(1, Duration::from_secs(1), 1);
        assert!(exhausted_budget.consume());
        let (ids, exhausted) =
            matcher.scan_ids_with_outcome(b"<script>alert(1)</script>", &mut exhausted_budget);
        assert!(exhausted);
        assert!(ids.is_empty());

        // Reject lookaround & backreference constructs via linear Regex compiler.
        let bad = PrefilterConfirmRule {
            id: "bad-lookaround".to_string(),
            literal_hints: vec!["admin".to_string()],
            regex_pattern: r"(?=admin)".to_string(),
        };
        assert!(matches!(
            TwoStageMatcher::compile(&[bad]),
            Err(MatchError::RegexCompile { id, .. }) if id == "bad-lookaround"
        ));

        let bad_backref = PrefilterConfirmRule {
            id: "bad-backref".to_string(),
            literal_hints: vec![],
            regex_pattern: r"(a+)\1".to_string(),
        };
        assert!(matches!(
            TwoStageMatcher::compile(&[bad_backref]),
            Err(MatchError::RegexCompile { id, .. }) if id == "bad-backref"
        ));
    }
}
