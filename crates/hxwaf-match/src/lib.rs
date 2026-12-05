//! Pattern matching abstraction isolating FFI (Vectorscan) and providing a pure-Rust fallback.

use hxwaf_core::CooperativeBudget;

/// Match result identifying the candidate rule ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternHit {
    pub rule_index: usize,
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
}
