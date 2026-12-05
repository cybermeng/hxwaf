#![forbid(unsafe_code)]

//! Validates rule files against `twaf-dsl` and executes positive/negative sample assertions.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use twaf_core::CooperativeBudget;
use twaf_dsl::{validate_rule, RuleSpec};
use twaf_match::{PatternMatcher, PureRustLiteralMatcher};

#[derive(Debug, Parser)]
#[command(
    name = "twaf-rule-test",
    version,
    about = "TWAF rule validator & unit test runner"
)]
struct Cli {
    /// Directory containing JSON rule files.
    path: PathBuf,
}

fn extract_quoted_literal(expr: &str) -> Option<String> {
    let start = expr.find('"')? + 1;
    let rest = &expr[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut tested = 0usize;

    for entry in fs::read_dir(&cli.path)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let content = fs::read_to_string(&path)?;
        let rule: RuleSpec = serde_json::from_str(&content)?;
        validate_rule(&rule)?;

        let lit = extract_quoted_literal(&rule.expr)
            .ok_or_else(|| format!("rule {} has no testable literal in M0 runner", rule.id))?;
        let matcher = PureRustLiteralMatcher::new([lit]);

        for pos in &rule.tests.positive {
            let mut budget = CooperativeBudget::new(100, Duration::from_secs(1), 16);
            let hits = matcher.scan(pos.as_bytes(), &mut budget);
            if hits.is_empty() {
                return Err(format!("rule {} failed positive test: {:?}", rule.id, pos).into());
            }
        }
        for neg in &rule.tests.negative {
            let mut budget = CooperativeBudget::new(100, Duration::from_secs(1), 16);
            let hits = matcher.scan(neg.as_bytes(), &mut budget);
            if !hits.is_empty() {
                return Err(format!("rule {} failed negative test: {:?}", rule.id, neg).into());
            }
        }
        tested += 1;
        println!("PASS {} ({})", rule.id, path.display());
    }

    if tested == 0 {
        return Err(format!("no .json rules found in {}", cli.path.display()).into());
    }
    println!("All {tested} rule file(s) passed.");
    Ok(())
}
