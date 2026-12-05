#![forbid(unsafe_code)]

//! TWAF data-plane binary entry point (M0 skeleton: environment profile detection & readiness contract).

use clap::Parser;
use twaf_config::HealthState;
use twaf_core::{detect_runtime_profile, OverloadLevel};

#[derive(Debug, Parser)]
#[command(
    name = "twaf-proxy",
    version,
    about = "TWAF high-traffic WAAP data plane"
)]
struct Cli {
    /// Detect adaptive runtime environment profile (Full/VM/K8s/Legacy) and exit.
    #[arg(long)]
    detect_profile: bool,

    /// Print health contract diagnostics (/livez and /readyz invariants) and exit.
    #[arg(long)]
    check_health_contract: bool,
}

fn main() {
    let cli = Cli::parse();
    let profile = detect_runtime_profile();

    if cli.detect_profile {
        println!(
            "{}",
            serde_json::json!({
                "service": "twaf-proxy",
                "version": env!("CARGO_PKG_VERSION"),
                "runtime_profile": profile,
            })
        );
        return;
    }

    if cli.check_health_contract {
        let state = HealthState {
            initialized: true,
            lkg_loaded: true,
            draining: false,
            overload_level: OverloadLevel::L3Survival,
            upstream_healthy: false,
        };
        println!(
            "livez={} readyz_in_l3={}",
            state.is_live(),
            state.is_ready()
        );
        return;
    }

    println!(
        "twaf-proxy M0 skeleton initialized (profile={:?}; Pingora HTTP/TLS proxy binds in v0.1)",
        profile
    );
}
