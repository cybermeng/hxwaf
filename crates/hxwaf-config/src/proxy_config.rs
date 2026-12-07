//! v0.1 proxy configuration model, `Host + Path Prefix` routing, and atomic LKG persistence.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use hxwaf_core::{BackendProfile, CompatProfile, FailurePolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{OriginCloakingConfig, OriginCloakingEvaluator, TrustedHopProfile, TrustedHopTable};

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
    #[serde(default)]
    pub failure_policy: FailurePolicy,
    #[serde(default)]
    pub semantic_mode: Option<SemanticModeConfig>,
    #[serde(default)]
    pub paranoia_level: Option<u8>,
    #[serde(default)]
    pub max_body_inspect_bytes: Option<usize>,
    pub upstreams: Vec<UpstreamConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySyncConfig {
    #[serde(default)]
    pub bundle_path: Option<String>,
    #[serde(default)]
    pub lkg_bundle_path: Option<String>,
    #[serde(default)]
    pub public_key_hex: Option<String>,
    #[serde(default)]
    pub emergency_list_path: Option<String>,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_emergency_poll_interval_ms")]
    pub emergency_poll_interval_ms: u64,
}

impl Default for PolicySyncConfig {
    fn default() -> Self {
        Self {
            bundle_path: None,
            lkg_bundle_path: None,
            public_key_hex: None,
            emergency_list_path: None,
            poll_interval_ms: default_poll_interval_ms(),
            emergency_poll_interval_ms: default_emergency_poll_interval_ms(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitDimensionConfig {
    ClientIp,
    RouteTotal,
    ClientIpPath,
    Header(String),
    Cookie(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitModeConfig {
    Shadow,
    #[default]
    Enforce,
}

fn default_hot_block_ttl_ms() -> u64 {
    3000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitRuleConfigEntry {
    pub id: String,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    pub dimension: RateLimitDimensionConfig,
    pub requests_per_sec: u32,
    pub burst: u32,
    #[serde(default)]
    pub mode: RateLimitModeConfig,
    #[serde(default)]
    pub hot_key_sync: bool,
    #[serde(default = "default_hot_block_ttl_ms")]
    pub hot_block_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HotKeySyncConfigSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bind_addr: Option<String>,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub shared_secret: Option<String>,
    #[serde(default)]
    pub shared_secret_env: Option<String>,
    #[serde(default)]
    pub node_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModeConfig {
    Off,
    #[default]
    Shadow,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticExemptionConfig {
    pub id: String,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    pub field_pattern: String,
    #[serde(default)]
    pub detectors: Vec<String>,
}

fn default_semantic_paranoia_level() -> u8 {
    1
}

fn default_semantic_anomaly_threshold() -> u32 {
    10
}

fn default_semantic_max_body_bytes() -> usize {
    128 * 1024
}

fn default_semantic_max_panics() -> usize {
    3
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticConfigSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: SemanticModeConfig,
    #[serde(default = "default_semantic_paranoia_level")]
    pub paranoia_level: u8,
    #[serde(default = "default_semantic_anomaly_threshold")]
    pub anomaly_threshold: u32,
    #[serde(default = "default_semantic_max_body_bytes")]
    pub max_body_inspect_bytes: usize,
    #[serde(default = "default_semantic_max_panics")]
    pub max_panics_before_trip: usize,
    #[serde(default)]
    pub exemptions: Vec<SemanticExemptionConfig>,
}

impl Default for SemanticConfigSection {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: SemanticModeConfig::Shadow,
            paranoia_level: default_semantic_paranoia_level(),
            anomaly_threshold: default_semantic_anomaly_threshold(),
            max_body_inspect_bytes: default_semantic_max_body_bytes(),
            max_panics_before_trip: default_semantic_max_panics(),
            exemptions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSyncConfigSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default = "default_counter_node_id")]
    pub node_id: String,
    #[serde(default = "default_counter_flush_interval_ms")]
    pub flush_interval_ms: u64,
    #[serde(default = "default_counter_max_pending_keys")]
    pub max_pending_keys: usize,
}

fn default_counter_node_id() -> String {
    "hxwaf-edge-1".to_string()
}

fn default_counter_flush_interval_ms() -> u64 {
    2000
}

fn default_counter_max_pending_keys() -> usize {
    16384
}

impl Default for CounterSyncConfigSection {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            auth_token: None,
            node_id: default_counter_node_id(),
            flush_interval_ms: default_counter_flush_interval_ms(),
            max_pending_keys: default_counter_max_pending_keys(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen: String,
    pub admin_listen: String,
    #[serde(default)]
    pub admin_auth_token: Option<String>,
    /// Optional Mode E binary TLV listener compatible with `plugin/waf-plugin` (T1K `Proto:2`), e.g. `127.0.0.1:8000`.
    #[serde(default)]
    pub t1k_listen: Option<String>,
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
    #[serde(default)]
    pub policy: PolicySyncConfig,
    #[serde(default = "default_cluster_nodes")]
    pub cluster_nodes: u32,
    #[serde(default = "default_rate_limit_max_keys")]
    pub rate_limit_max_keys: usize,
    #[serde(default)]
    pub rate_limits: Vec<RateLimitRuleConfigEntry>,
    #[serde(default)]
    pub hot_key_sync: HotKeySyncConfigSection,
    #[serde(default)]
    pub counter_sync: CounterSyncConfigSection,
    #[serde(default = "default_true")]
    pub overload_auto_enabled: bool,
    #[serde(default)]
    pub semantic: SemanticConfigSection,
    pub routes: Vec<RouteConfig>,
}

fn default_cluster_nodes() -> u32 {
    1
}

fn default_rate_limit_max_keys() -> usize {
    65536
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

fn default_poll_interval_ms() -> u64 {
    5000
}

fn default_emergency_poll_interval_ms() -> u64 {
    2000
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

/// Normalizes an HTTP `Host` / `:authority` header value (strips port, preserves IPv6 brackets,
/// strips trailing FQDN dot, and lowercases ASCII).
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let host_part = if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[..=end],
            None => trimmed,
        }
    } else if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    host_part.trim_end_matches('.').to_ascii_lowercase()
}

/// Extracts a DNS hostname suitable for TLS SNI (returns empty string for IPv4/IPv6 literals per RFC 6066).
pub fn sni_hostname(raw_host: &str) -> String {
    let norm = normalize_host(raw_host);
    if norm.is_empty() || norm.starts_with('[') || norm.parse::<IpAddr>().is_ok() {
        String::new()
    } else {
        norm
    }
}

fn validate_host_port(addr: &str) -> Result<(), String> {
    let trimmed = addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(format!("port must be non-zero in '{addr}'"));
        }
        return Ok(());
    }
    if trimmed.starts_with('[') {
        return Err(format!("invalid bracketed IPv6 socket address '{addr}'"));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("missing ':port' in '{addr}'"));
    };
    if host.is_empty()
        || host.contains(':')
        || host.bytes().any(|b| b.is_ascii_whitespace() || b == b'/')
    {
        return Err(format!("invalid upstream host in '{addr}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in '{addr}'"))?;
    if port == 0 {
        return Err(format!("port must be non-zero in '{addr}'"));
    }
    Ok(())
}

impl ProxyConfig {
    /// Resolves route using exact/wildcard Host + longest `path_prefix` match.
    pub fn resolve_route(&self, host: &str, path: &str) -> Option<&RouteConfig> {
        let clean_host = normalize_host(host);
        let clean_path = if path.is_empty() { "/" } else { path };

        let mut best: Option<(usize, usize, &RouteConfig)> = None;
        for route in &self.routes {
            let route_host = normalize_host(&route.host);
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
        if self.listen.parse::<SocketAddr>().is_err() {
            return Err(ConfigLoadError::Validation(format!(
                "listen '{}' must be a valid IP:port socket address",
                self.listen
            )));
        }
        let admin_sa = self.admin_listen.parse::<SocketAddr>().map_err(|_| {
            ConfigLoadError::Validation(format!(
                "admin_listen '{}' must be a valid IP:port socket address",
                self.admin_listen
            ))
        })?;
        if !admin_sa.ip().is_loopback()
            && self
                .admin_auth_token
                .as_deref()
                .map(str::trim)
                .is_none_or(|t| t.len() < 16)
        {
            return Err(ConfigLoadError::Validation(
                "admin_auth_token (>= 16 chars) is required when admin_listen is non-loopback"
                    .to_string(),
            ));
        }
        if let Some(t1k_addr) = &self.t1k_listen {
            let t1k_sa = t1k_addr.parse::<SocketAddr>().map_err(|_| {
                ConfigLoadError::Validation(format!(
                    "t1k_listen '{t1k_addr}' must be a valid IP:port socket address"
                ))
            })?;
            if let Ok(listen_sa) = self.listen.parse::<SocketAddr>() {
                if t1k_sa.port() != 0 && t1k_sa == listen_sa {
                    return Err(ConfigLoadError::Validation(
                        "t1k_listen must not conflict with listen".to_string(),
                    ));
                }
            }
            if t1k_sa.port() != 0 && t1k_sa == admin_sa {
                return Err(ConfigLoadError::Validation(
                    "t1k_listen must not conflict with admin_listen".to_string(),
                ));
            }
            if let Some(tls_sa) = self
                .tls
                .as_ref()
                .and_then(|t| t.listen.parse::<SocketAddr>().ok())
            {
                if t1k_sa.port() != 0 && t1k_sa == tls_sa {
                    return Err(ConfigLoadError::Validation(
                        "t1k_listen must not conflict with tls.listen".to_string(),
                    ));
                }
            }
        }
        if let Some(tls) = &self.tls {
            if tls.listen.parse::<SocketAddr>().is_err() {
                return Err(ConfigLoadError::Validation(format!(
                    "tls.listen '{}' must be a valid IP:port socket address",
                    tls.listen
                )));
            }
            if tls.cert_path.trim().is_empty() || tls.key_path.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "tls.cert_path and tls.key_path must not be empty".to_string(),
                ));
            }
        }
        if self.max_header_bytes < 1024 {
            return Err(ConfigLoadError::Validation(
                "max_header_bytes must be at least 1024".to_string(),
            ));
        }

        TrustedHopTable::compile(&self.trusted_hops)
            .map_err(|e| ConfigLoadError::Validation(e.to_string()))?;
        OriginCloakingEvaluator::compile(
            &self.origin_cloaking.allowed_cdn_cidrs,
            &self.origin_cloaking.never_drop_infrastructure_cidrs,
        )
        .map_err(|e| ConfigLoadError::Validation(e.to_string()))?;

        if let Some(bundle_path) = &self.policy.bundle_path {
            let trimmed = bundle_path.trim();
            if trimmed.is_empty() {
                return Err(ConfigLoadError::Validation(
                    "policy.bundle_path must not be empty".to_string(),
                ));
            }
            if trimmed.contains("://") && !trimmed.starts_with("http://") {
                return Err(ConfigLoadError::Validation(format!(
                    "unsupported URL scheme in policy.bundle_path '{bundle_path}' (expected local path or http://)"
                )));
            }
            let pub_hex = self
                .policy
                .public_key_hex
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if pub_hex.len() != 64 || !pub_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigLoadError::Validation(
                    "policy.public_key_hex must be a 64-char hex Ed25519 public key when policy.bundle_path is configured".to_string(),
                ));
            }
        }
        if self.policy.poll_interval_ms == 0 || self.policy.emergency_poll_interval_ms == 0 {
            return Err(ConfigLoadError::Validation(
                "policy poll intervals must be > 0".to_string(),
            ));
        }
        if self.cluster_nodes == 0 {
            return Err(ConfigLoadError::Validation(
                "cluster_nodes must be >= 1".to_string(),
            ));
        }
        if self.rate_limit_max_keys < 64 {
            return Err(ConfigLoadError::Validation(
                "rate_limit_max_keys must be >= 64".to_string(),
            ));
        }
        if self.hot_key_sync.enabled {
            if self.hot_key_sync.node_id.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "hot_key_sync.node_id must not be empty when hot_key_sync.enabled is true"
                        .to_string(),
                ));
            }
            if !self
                .hot_key_sync
                .bind_addr
                .as_deref()
                .is_some_and(|a| a.trim().parse::<SocketAddr>().is_ok())
            {
                return Err(ConfigLoadError::Validation(
                    "hot_key_sync.bind_addr must be a valid IP:port socket address when hot_key_sync.enabled is true"
                        .to_string(),
                ));
            }
            let has_inline_secret = self
                .hot_key_sync
                .shared_secret
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| s.len() >= 32);
            let has_env_secret = self
                .hot_key_sync
                .shared_secret_env
                .as_deref()
                .map(str::trim)
                .is_some_and(|v| !v.is_empty());
            if !has_inline_secret && !has_env_secret {
                return Err(ConfigLoadError::Validation(
                    "hot_key_sync.shared_secret (>= 32 bytes) or shared_secret_env is required when hot_key_sync.enabled is true"
                        .to_string(),
                ));
            }
            for peer in &self.hot_key_sync.peers {
                validate_host_port(peer).map_err(|reason| {
                    ConfigLoadError::Validation(format!("hot_key_sync.peers invalid: {reason}"))
                })?;
            }
        }
        let mut seen_rl_ids = HashSet::new();
        for rl in &self.rate_limits {
            if rl.id.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "rate_limits rule id must not be empty".to_string(),
                ));
            }
            if !seen_rl_ids.insert(rl.id.as_str()) {
                return Err(ConfigLoadError::Validation(format!(
                    "duplicate rate_limits rule id '{}'",
                    rl.id
                )));
            }
            if rl.requests_per_sec == 0 || rl.burst == 0 {
                return Err(ConfigLoadError::Validation(format!(
                    "rate limit '{}' requests_per_sec and burst must be > 0",
                    rl.id
                )));
            }
            if rl.hot_key_sync && matches!(rl.dimension, RateLimitDimensionConfig::RouteTotal) {
                return Err(ConfigLoadError::Validation(format!(
                    "rate limit '{}' cannot enable hot_key_sync on route_total dimension",
                    rl.id
                )));
            }
            match &rl.dimension {
                RateLimitDimensionConfig::Header(h) if h.trim().is_empty() => {
                    return Err(ConfigLoadError::Validation(format!(
                        "rate limit '{}' header name must not be empty",
                        rl.id
                    )));
                }
                RateLimitDimensionConfig::Cookie(c) if c.trim().is_empty() => {
                    return Err(ConfigLoadError::Validation(format!(
                        "rate limit '{}' cookie name must not be empty",
                        rl.id
                    )));
                }
                _ => {}
            }
            if let Some(prefix) = &rl.path_prefix {
                if !prefix.starts_with('/') {
                    return Err(ConfigLoadError::Validation(format!(
                        "rate limit '{}' path_prefix must start with '/'",
                        rl.id
                    )));
                }
            }
            if let Some(rid) = &rl.route_id {
                if !self.routes.iter().any(|r| r.id == *rid) {
                    return Err(ConfigLoadError::Validation(format!(
                        "rate limit '{}' references unknown route_id '{}'",
                        rl.id, rid
                    )));
                }
            }
        }

        if !(1..=4).contains(&self.semantic.paranoia_level) {
            return Err(ConfigLoadError::Validation(format!(
                "semantic.paranoia_level must be between 1 and 4, got {}",
                self.semantic.paranoia_level
            )));
        }
        if self.semantic.anomaly_threshold == 0 || self.semantic.anomaly_threshold > 100 {
            return Err(ConfigLoadError::Validation(format!(
                "semantic.anomaly_threshold must be between 1 and 100, got {}",
                self.semantic.anomaly_threshold
            )));
        }
        const MAX_SEMANTIC_BODY_BYTES: usize = 16 * 1024 * 1024;
        if !(1024..=MAX_SEMANTIC_BODY_BYTES).contains(&self.semantic.max_body_inspect_bytes) {
            return Err(ConfigLoadError::Validation(format!(
                "semantic.max_body_inspect_bytes must be between 1024 and {MAX_SEMANTIC_BODY_BYTES}, got {}",
                self.semantic.max_body_inspect_bytes
            )));
        }
        if self.semantic.max_panics_before_trip == 0 {
            return Err(ConfigLoadError::Validation(
                "semantic.max_panics_before_trip must be >= 1".to_string(),
            ));
        }
        let mut seen_ex_ids = std::collections::HashSet::new();
        for ex in &self.semantic.exemptions {
            if ex.id.trim().is_empty() || ex.field_pattern.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "semantic exemption id and field_pattern must not be empty".to_string(),
                ));
            }
            if !seen_ex_ids.insert(ex.id.as_str()) {
                return Err(ConfigLoadError::Validation(format!(
                    "duplicate semantic exemption id '{}'",
                    ex.id
                )));
            }
            if ex.field_pattern.trim() == "*" {
                return Err(ConfigLoadError::Validation(format!(
                    "semantic exemption '{}' field_pattern must not be bare '*'",
                    ex.id
                )));
            }
            for det in &ex.detectors {
                if !matches!(det.to_ascii_lowercase().as_str(), "sqli" | "xss" | "cmdi") {
                    return Err(ConfigLoadError::Validation(format!(
                        "semantic exemption '{}' references unknown detector '{}'",
                        ex.id, det
                    )));
                }
            }
            if let Some(prefix) = &ex.path_prefix {
                if !prefix.starts_with('/') || prefix.contains("..") || prefix.contains("//") {
                    return Err(ConfigLoadError::Validation(format!(
                        "semantic exemption '{}' path_prefix '{}' must start with '/' without '..' or '//'",
                        ex.id, prefix
                    )));
                }
            }
            if let Some(rid) = &ex.route_id {
                if !self.routes.iter().any(|r| r.id == *rid) {
                    return Err(ConfigLoadError::Validation(format!(
                        "semantic exemption '{}' references unknown route_id '{}'",
                        ex.id, rid
                    )));
                }
            }
        }

        if self.counter_sync.enabled {
            let valid_ep = self.counter_sync.endpoint.as_deref().is_some_and(|e| {
                let Some(rest) = e.strip_prefix("http://") else {
                    return false;
                };
                let host = rest.split('/').next().unwrap_or("");
                !host.is_empty() && !e.bytes().any(|b| b <= b' ')
            });
            if !valid_ep {
                return Err(ConfigLoadError::Validation(
                    "counter_sync.endpoint must be a valid http:// URL without whitespace or control chars when counter_sync.enabled=true"
                        .to_string(),
                ));
            }
            if let Some(tok) = self.counter_sync.auth_token.as_deref() {
                if tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                    return Err(ConfigLoadError::Validation(
                        "counter_sync.auth_token must not contain CR, LF, or NUL".to_string(),
                    ));
                }
            }
            if self.counter_sync.node_id.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "counter_sync.node_id must not be empty when counter_sync.enabled=true"
                        .to_string(),
                ));
            }
            if self.counter_sync.flush_interval_ms < 200 {
                return Err(ConfigLoadError::Validation(
                    "counter_sync.flush_interval_ms must be >= 200".to_string(),
                ));
            }
            if !(64..=100_000).contains(&self.counter_sync.max_pending_keys) {
                return Err(ConfigLoadError::Validation(
                    "counter_sync.max_pending_keys must be between 64 and 100000".to_string(),
                ));
            }
        }

        if self.routes.is_empty() {
            return Err(ConfigLoadError::Validation(
                "at least one route must be configured".to_string(),
            ));
        }
        let mut seen_route_ids = std::collections::HashSet::new();
        for route in &self.routes {
            if route.id.trim().is_empty() || route.host.trim().is_empty() {
                return Err(ConfigLoadError::Validation(
                    "route id and host must not be empty".to_string(),
                ));
            }
            if !seen_route_ids.insert(route.id.as_str()) {
                return Err(ConfigLoadError::Validation(format!(
                    "duplicate route id '{}'",
                    route.id
                )));
            }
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
            if let Some(pl) = route.paranoia_level {
                if !(1..=4).contains(&pl) {
                    return Err(ConfigLoadError::Validation(format!(
                        "route '{}' paranoia_level must be between 1 and 4, got {pl}",
                        route.id
                    )));
                }
            }
            if let Some(limit) = route.max_body_inspect_bytes {
                if !(1024..=MAX_SEMANTIC_BODY_BYTES).contains(&limit) {
                    return Err(ConfigLoadError::Validation(format!(
                        "route '{}' max_body_inspect_bytes must be between 1024 and {MAX_SEMANTIC_BODY_BYTES}",
                        route.id
                    )));
                }
            }
            for up in &route.upstreams {
                validate_host_port(&up.addr).map_err(|reason| {
                    ConfigLoadError::Validation(format!(
                        "route '{}' upstream invalid: {reason}",
                        route.id
                    ))
                })?;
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
    let tmp = lkg_path.with_extension(format!("lkg.{}.tmp", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(&serialized)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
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
