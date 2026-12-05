#![forbid(unsafe_code)]

//! Validates rule files against the canonical `hxwaf-dsl` AST compiler and executes positive/negative self-tests.

use std::fs;
use std::path::PathBuf;

use clap::Parser;
use hxwaf_dsl::{compile_rule, verify_rule_self_tests, RuleSpec};

#[derive(Debug, Parser)]
#[command(
    name = "hxwaf-rule-test",
    version,
    about = "HXWAF rule validator & unit test runner"
)]
struct Cli {
    /// Directory containing JSON rule files.
    path: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut paths: Vec<PathBuf> = Vec::new();

    for entry in fs::read_dir(&cli.path)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            paths.push(path);
        }
    }
    paths.sort();

    if paths.is_empty() {
        return Err(format!("no .json rules found in {}", cli.path.display()).into());
    }

    for path in &paths {
        let content = fs::read_to_string(path)?;
        let rule: RuleSpec = serde_json::from_str(&content)?;
        let compiled = compile_rule(&rule)?;
        verify_rule_self_tests(&compiled)?;
        println!("PASS {} ({})", rule.id, path.display());
    }

    println!("All {} rule file(s) passed.", paths.len());
    Ok(())
}
