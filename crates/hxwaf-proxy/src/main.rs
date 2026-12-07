#![forbid(unsafe_code)]

//! HXWAF data-plane binary entry point (v0.1 Pingora L7 proxy, BoringSSL, Origin Cloaking, Admin API).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use hxwaf_config::{load_config_with_lkg, ConfigSource, HealthState};
use hxwaf_core::{detect_runtime_profile, OverloadLevel};
use hxwaf_proxy::{
    build_tls_settings, AdminBackgroundService, HxwafProxy, PolicySyncBackgroundService,
    SharedState, T1kBackgroundService,
};
use pingora::prelude::*;
use pingora::services::background::GenBackgroundService;

#[derive(Debug, Parser)]
#[command(
    name = "hxwaf-proxy",
    version,
    about = "HXWAF high-traffic WAAP data plane"
)]
struct Cli {
    /// Path to primary proxy TOML/JSON configuration file.
    #[arg(long, default_value = "deploy/config/hxwaf.example.toml")]
    config: PathBuf,

    /// Optional Last-Known-Good (LKG) snapshot path for offline fallback recovery.
    #[arg(long)]
    lkg_path: Option<PathBuf>,

    /// Perform Pingora graceful binary upgrade by inheriting listening FDs from running server.
    #[arg(long)]
    upgrade: bool,

    /// Run Pingora server in daemon mode.
    #[arg(long)]
    daemon: bool,

    /// Detect adaptive runtime environment profile (Full/VM/K8s/Legacy) and exit.
    #[arg(long)]
    detect_profile: bool,

    /// Print health contract diagnostics (/livez and /readyz invariants) and exit.
    #[arg(long)]
    check_health_contract: bool,

    /// Validate configuration file (+ optional LKG) and exit.
    #[arg(long)]
    check_config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let profile = detect_runtime_profile();

    if cli.detect_profile {
        println!(
            "{}",
            serde_json::json!({
                "service": "hxwaf-proxy",
                "version": env!("CARGO_PKG_VERSION"),
                "runtime_profile": profile,
            })
        );
        return ExitCode::SUCCESS;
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
        return ExitCode::SUCCESS;
    }

    if let Some(check_path) = &cli.check_config {
        return match load_config_with_lkg(check_path, cli.lkg_path.as_deref()) {
            Ok((cfg, src)) => match SharedState::from_config(cfg) {
                Ok(st) => {
                    println!(
                        "config_ok=true source={:?} routes={} profile={:?}",
                        src,
                        st.config.routes.len(),
                        st.runtime_profile
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("config compile error: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("config load error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let (cfg, src) = match load_config_with_lkg(&cli.config, cli.lkg_path.as_deref()) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("fatal: {err}");
            return ExitCode::FAILURE;
        }
    };
    if src == ConfigSource::LkgFallback {
        eprintln!("warning: primary config failed; started from LKG snapshot");
    }

    let listen_addr = cfg.listen.clone();
    let admin_addr = cfg.admin_listen.clone();
    let t1k_addr = cfg.t1k_listen.clone();
    let tls_cfg = cfg.tls.clone();

    let state = match SharedState::from_config(cfg) {
        Ok(st) => st,
        Err(err) => {
            eprintln!("fatal: failed to compile config: {err}");
            return ExitCode::FAILURE;
        }
    };

    let opt = Opt {
        upgrade: cli.upgrade,
        daemon: cli.daemon,
        ..Opt::default()
    };

    let mut server = match Server::new(Some(opt)) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fatal: Pingora Server::new failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    server.bootstrap();

    let mut proxy_service =
        http_proxy_service(&server.configuration, HxwafProxy::new(Arc::clone(&state)));
    proxy_service.add_tcp(&listen_addr);

    if let Some(tls) = tls_cfg {
        let tls_settings = match build_tls_settings(&tls) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("fatal: {err}");
                return ExitCode::FAILURE;
            }
        };
        proxy_service.add_tls_with_settings(&tls.listen, None, tls_settings);
    }

    let admin_service = GenBackgroundService::new(
        "hxwaf-admin".to_string(),
        Arc::new(AdminBackgroundService {
            listen_addr: admin_addr,
            state: Arc::clone(&state),
        }),
    );

    let sync_service = GenBackgroundService::new(
        "hxwaf-policy-sync".to_string(),
        Arc::new(PolicySyncBackgroundService {
            state: Arc::clone(&state),
        }),
    );

    server.add_service(proxy_service);
    server.add_service(admin_service);
    if let Some(addr) = t1k_addr {
        let t1k_service = GenBackgroundService::new(
            "hxwaf-t1k".to_string(),
            Arc::new(T1kBackgroundService {
                listen_addr: addr,
                state: Arc::clone(&state),
            }),
        );
        server.add_service(t1k_service);
    }
    server.add_service(sync_service);
    server.run_forever();
}
