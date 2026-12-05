//! v0.1 proxy configuration model, `Host + Path Prefix` routing, and atomic LKG persistence.

use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use twaf_core::{BackendProfile, CompatProfile};

use crate::{OriginCloakingConfig, TrustedHopProfile};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsListenConfig {
    pub listen: String,
    pub cert_path: String,
    pub key_path: String,
    #[serde(default = "default_true")]
    pub enable_h2: bool,
    #[serde(default = "default_true")]
    pub prefer_pq_kex: bool,
    #[serde(default)]
    pub allow_tls_1_2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub addr: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout_ms")]
    pub read_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteConfig {
    pub id: String,
    pub host: String,
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
    #[serde(default)]
    pub require_cdn_origin: bool,
    #[serde(default)]
    pub compat_profile: CompatProfile,
    #[serde(default)]
    pub backend_profile: BackendProfile,
    #[serde(default)]
    pub sticky_cookie: Option<String>,
    pub upstreams: Vec<UpstreamConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen: String,
    pub admin_listen: String,
    #[serde(default)]
    pub tls: Option<TlsListenConfig>,
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "default_access_log_capacity")]
    pub access_log_capacity: usize,
    #[serde(default)]
    pub access_log_path: Option<String>,
    #[serde(default)]
    pub global_fail_open: bool,
    #[serde(default)]
    pub origin_cloaking: OriginCloakingConfig,
    #[serde(default)]
    pub trusted_hops: Vec<TrustedHopProfile>,
    pub routes: Vec<RouteConfig>,
}

fn default_true() -> bool {
    true
}

fn default_path_prefix() -> String {
    "/".to_string()
}

fn default_max_header_bytes() -> usize {
    64 * 1024
}

fn default_access_log_capacity() -> usize {
    8192
}

fn default_connect_timeout_ms() -> u64 {
    2000
}

fn default_read_timeout_ms() -> u64 {
    15000
}

fn default_idle_timeout_ms() -> u64 {
    60000
}

#[derive(Debug, Error)]
pub enum ConfigLoadError {
    #[error("failed to load both primary config ({primary_err}) and LKG ({lkg_err})")]
    BothPrimaryAndLkgFailed {
        primary_err: String,
        lkg_err: String,
    },
    #[error("failed to load primary config: {0}")]
    PrimaryFailed(String),
    #[error("config validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSource {
    Primary,
    LkgFallback,
}

impl ProxyConfig {
    /// Resolves route using exact/wildcard Host + longest `path_prefix` match.
    pub fn resolve_route(&self, host: &str, path: &str) -> Option<&RouteConfig> {
        let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let clean_path = if path.is_empty() { "/" } else { path };

        let mut best: Option<(usize, usize, &RouteConfig)> = None;
        for route in &self.routes {
            let route_host = route.host.to_ascii_lowercase();
            let host_specificity = if route_host == clean_host {
                2
            } else if route_host == "*" {
                1
            } else {
                continue;
            };

            if !path_matches_prefix(clean_path, &route.path_prefix) {
                continue;
            }
            let prefix_len = route.path_prefix.len();
            match best {
                Some((best_host, best_len, _))
                    if (host_specificity, prefix_len) <= (best_host, best_len) => {}
                _ => best = Some((host_specificity, prefix_len, route)),
            }
        }
        best.map(|(_, _, r)| r)
    }

    pub fn validate(&self) -> Result<(), ConfigLoadError> {
        if self.listen.trim().is_empty() {
            return Err(ConfigLoadError::Validation(
                "listen must not be empty".to_string(),
            ));
        }
        if self.routes.is_empty() {
            return Err(ConfigLoadError::Validation(
                "at least one route must be configured".to_string(),
            ));
        }
        for route in &self.routes {
            if route.upstreams.is_empty() {
                return Err(ConfigLoadError::Validation(format!(
                    "route '{}' must have at least one upstream",
                    route.id
                )));
            }
            if !route.path_prefix.starts_with('/') {
                return Err(ConfigLoadError::Validation(format!(
                    "route '{}' path_prefix must start with '/'",
                    route.id
                )));
            }
        }
        Ok(())
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed
        || path
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_config_file(path: &Path) -> Result<ProxyConfig, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg: ProxyConfig = if path.extension().and_then(|s| s.to_str()) == Some("json") {
        serde_json::from_str(&raw).map_err(|e| format!("json parse error: {e}"))?
    } else {
        toml::from_str(&raw).map_err(|e| format!("toml parse error: {e}"))?
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn persist_lkg_atomically(lkg_path: &Path, cfg: &ProxyConfig) -> std::io::Result<()> {
    if let Some(parent) = lkg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_vec_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = lkg_path.with_extension("lkg.tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&serialized)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, lkg_path)?;
    Ok(())
}

/// Loads primary config (TOML or JSON); persists LKG on success, or falls back to LKG if corrupt/missing.
pub fn load_config_with_lkg(
    primary: &Path,
    lkg: Option<&Path>,
) -> Result<(ProxyConfig, ConfigSource), ConfigLoadError> {
    match parse_config_file(primary) {
        Ok(cfg) => {
            if let Some(lkg_path) = lkg {
                let _ = persist_lkg_atomically(lkg_path, &cfg);
            }
            Ok((cfg, ConfigSource::Primary))
        }
        Err(primary_err) => {
            let Some(lkg_path) = lkg else {
                return Err(ConfigLoadError::PrimaryFailed(primary_err));
            };
            match parse_config_file(lkg_path) {
                Ok(cfg) => Ok((cfg, ConfigSource::LkgFallback)),
                Err(lkg_err) => Err(ConfigLoadError::BothPrimaryAndLkgFailed {
                    primary_err,
                    lkg_err,
                }),
            }
        }
    }
}
