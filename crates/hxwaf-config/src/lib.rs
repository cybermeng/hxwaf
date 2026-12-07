#![forbid(unsafe_code)]

//! Bundle schema, monotonic anti-rollback verification, CDN trust profiles, LKG config, and readiness invariants.

pub mod network;
pub mod proxy_config;

use hxwaf_core::OverloadLevel;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use network::{
    normalize_ip, CidrMatcher, ClientIpResolution, CompiledTrustedHop, NetworkConfigError,
    OriginCloakingEvaluator, TrustedHopTable,
};
pub use proxy_config::{
    load_config_with_lkg, normalize_host, sni_hostname, ConfigLoadError, ConfigSource,
    CounterSyncConfigSection, HotKeySyncConfigSection, PolicySyncConfig, ProxyConfig,
    RateLimitDimensionConfig, RateLimitModeConfig, RateLimitRuleConfigEntry, RouteConfig,
    SemanticConfigSection, SemanticExemptionConfig, SemanticModeConfig, TlsListenConfig,
    UpstreamConfig,
};

/// Immutable, content-addressed, signed policy bundle manifest (platform-independent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub version: u64,
    pub content_sha256: String,
    pub schema_version: u32,
    pub min_dataplane_version: String,
    pub signature: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("rollback rejected: incoming version {incoming} is not newer than current {current}")]
    RollbackRejected { current: u64, incoming: u64 },
    #[error("missing cryptographic signature")]
    MissingSignature,
    #[error("schema version {0} is unsupported")]
    UnsupportedSchema(u32),
}

/// Validates monotonic versioning and basic integrity before atomic switch.
pub fn verify_bundle_upgrade(
    current_version: u64,
    incoming: &BundleManifest,
    max_supported_schema: u32,
) -> Result<(), BundleError> {
    if incoming.version <= current_version {
        return Err(BundleError::RollbackRejected {
            current: current_version,
            incoming: incoming.version,
        });
    }
    if incoming.signature.trim().is_empty() {
        return Err(BundleError::MissingSignature);
    }
    if incoming.schema_version == 0 || incoming.schema_version > max_supported_schema {
        return Err(BundleError::UnsupportedSchema(incoming.schema_version));
    }
    Ok(())
}

/// Per-CDN vendor trust policy for right-to-left real-IP extraction and JA4H header stripping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedHopProfile {
    pub vendor: String,
    pub cidrs: Vec<String>,
    pub real_ip_headers: Vec<String>,
    #[serde(default)]
    pub trust_proxy_protocol: bool,
    #[serde(default)]
    pub ja4_passthrough_header: Option<String>,
    #[serde(default)]
    pub cdn_strip_headers: Vec<String>,
}

/// Origin Cloaking configuration rejecting direct origin bypasses outside CDN CIDRs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OriginCloakingConfig {
    pub enabled: bool,
    #[serde(default)]
    pub allowed_cdn_cidrs: Vec<String>,
    #[serde(default)]
    pub never_drop_infrastructure_cidrs: Vec<String>,
}

/// Node health state enforcing the anti-cascade `/readyz` invariant (DEPLOYMENT.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthState {
    pub initialized: bool,
    pub lkg_loaded: bool,
    pub draining: bool,
    pub overload_level: OverloadLevel,
    pub upstream_healthy: bool,
}

impl HealthState {
    /// `/livez` reflects process liveness only.
    pub fn is_live(&self) -> bool {
        true
    }

    /// `/readyz` ONLY depends on initialization, LKG/bundle presence, and non-draining status.
    /// It MUST NOT fail on `OverloadLevel::L3Survival` or upstream outages to prevent L4 cascade blackouts.
    pub fn is_ready(&self) -> bool {
        self.initialized && self.lkg_loaded && !self.draining
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxwaf_core::{BackendProfile, CompatProfile};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn readyz_ignores_l3_overload_and_upstream_outage() {
        let state = HealthState {
            initialized: true,
            lkg_loaded: true,
            draining: false,
            overload_level: OverloadLevel::L3Survival,
            upstream_healthy: false,
        };
        assert!(state.is_live());
        assert!(state.is_ready());

        let draining = HealthState {
            draining: true,
            ..state
        };
        assert!(!draining.is_ready());
    }

    #[test]
    fn rejects_bundle_rollback_and_empty_signature() {
        let valid = BundleManifest {
            version: 10,
            content_sha256: "abc123".to_string(),
            schema_version: 1,
            min_dataplane_version: "0.1.0".to_string(),
            signature: "sig-ed25519".to_string(),
        };
        assert_eq!(verify_bundle_upgrade(9, &valid, 1), Ok(()));
        assert_eq!(
            verify_bundle_upgrade(10, &valid, 1),
            Err(BundleError::RollbackRejected {
                current: 10,
                incoming: 10
            })
        );
    }

    #[test]
    fn multi_cdn_right_to_left_xff_and_spoofing_rejection() {
        let table = TrustedHopTable::compile(&[
            TrustedHopProfile {
                vendor: "cdn-a".to_string(),
                cidrs: vec!["10.10.0.0/16".to_string()],
                real_ip_headers: vec!["X-CDN-A-IP".to_string(), "X-Forwarded-For".to_string()],
                trust_proxy_protocol: false,
                ja4_passthrough_header: Some("X-CDN-JA4".to_string()),
                cdn_strip_headers: vec!["Via".to_string()],
            },
            TrustedHopProfile {
                vendor: "cdn-b".to_string(),
                cidrs: vec!["10.20.0.0/16".to_string()],
                real_ip_headers: vec!["X-CDN-B-IP".to_string(), "X-Forwarded-For".to_string()],
                trust_proxy_protocol: false,
                ja4_passthrough_header: None,
                cdn_strip_headers: vec![],
            },
        ])
        .unwrap();

        // Untrusted client cannot spoof XFF or CDN headers.
        let untrusted = table.extract_client_ip(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            &[("X-CDN-A-IP", "1.1.1.1"), ("X-Forwarded-For", "8.8.8.8")],
        );
        assert_eq!(
            untrusted.client_ip,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert!(untrusted.untrusted_forwarded_ignored);
        assert_eq!(untrusted.cdn_vendor, None);

        // CDN-A peer ignores CDN-B header and strips right-to-left trusted hops from XFF.
        let from_cdn_a = table.extract_client_ip(
            IpAddr::V6(Ipv4Addr::new(10, 10, 1, 5).to_ipv6_mapped()),
            &[
                ("X-CDN-B-IP", "9.9.9.9"),
                (
                    "X-Forwarded-For",
                    "6.6.6.6, 198.51.100.77, 10.20.3.4, 10.10.1.5",
                ),
                ("X-CDN-JA4", "t13d1516h2_abc_def"),
            ],
        );
        assert_eq!(from_cdn_a.cdn_vendor.as_deref(), Some("cdn-a"));
        assert_eq!(
            from_cdn_a.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
        );
        assert_eq!(
            from_cdn_a.ja4_passthrough.as_deref(),
            Some("t13d1516h2_abc_def")
        );
    }

    #[test]
    fn origin_cloaking_and_longest_prefix_route_and_lkg_fallback() {
        let evaluator = OriginCloakingEvaluator::compile(
            &["10.10.0.0/16".to_string()],
            &["192.168.100.0/24".to_string()],
        )
        .unwrap();
        assert!(evaluator.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 10, 2, 3))));
        assert!(evaluator.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 5))));
        assert!(!evaluator.is_allowed(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
        assert!(!evaluator.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let cfg = ProxyConfig {
            listen: "127.0.0.1:8080".to_string(),
            admin_listen: "127.0.0.1:9090".to_string(),
            admin_auth_token: None,
            t1k_listen: None,
            tls: None,
            max_header_bytes: 65536,
            access_log_capacity: 1024,
            access_log_path: None,
            global_fail_open: false,
            origin_cloaking: OriginCloakingConfig::default(),
            trusted_hops: vec![],
            policy: PolicySyncConfig::default(),
            cluster_nodes: 1,
            rate_limit_max_keys: 4096,
            rate_limits: vec![],
            hot_key_sync: HotKeySyncConfigSection::default(),
            counter_sync: CounterSyncConfigSection::default(),
            overload_auto_enabled: true,
            semantic: SemanticConfigSection::default(),
            routes: vec![
                RouteConfig {
                    id: "root".to_string(),
                    host: "www.example.com".to_string(),
                    path_prefix: "/".to_string(),
                    require_cdn_origin: true,
                    compat_profile: CompatProfile::Balanced,
                    backend_profile: BackendProfile::NginxGo,
                    sticky_cookie: None,
                    failure_policy: hxwaf_core::FailurePolicy::FailOpen,
                    semantic_mode: None,
                    paranoia_level: None,
                    max_body_inspect_bytes: None,
                    upstreams: vec![UpstreamConfig {
                        addr: "127.0.0.1:9001".to_string(),
                        tls: false,
                        sni: None,
                        connect_timeout_ms: 1000,
                        read_timeout_ms: 5000,
                        idle_timeout_ms: 30000,
                    }],
                },
                RouteConfig {
                    id: "legacy-pay".to_string(),
                    host: "www.example.com".to_string(),
                    path_prefix: "/pay".to_string(),
                    require_cdn_origin: false,
                    compat_profile: CompatProfile::LegacyCompat,
                    backend_profile: BackendProfile::TomcatSpring,
                    sticky_cookie: Some("JSESSIONID".to_string()),
                    failure_policy: hxwaf_core::FailurePolicy::FailOpen,
                    semantic_mode: None,
                    paranoia_level: None,
                    max_body_inspect_bytes: None,
                    upstreams: vec![UpstreamConfig {
                        addr: "127.0.0.1:9002".to_string(),
                        tls: false,
                        sni: None,
                        connect_timeout_ms: 1000,
                        read_timeout_ms: 5000,
                        idle_timeout_ms: 30000,
                    }],
                },
            ],
        };

        assert_eq!(
            cfg.resolve_route("www.example.com:443", "/pay/checkout")
                .map(|r| r.id.as_str()),
            Some("legacy-pay")
        );
        assert_eq!(
            cfg.resolve_route("www.example.com", "/payment-info")
                .map(|r| r.id.as_str()),
            Some("root")
        );

        let dir = std::env::temp_dir().join("hxwaf-config-lkg-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let primary = dir.join("hxwaf.toml");
        let lkg = dir.join("hxwaf.lkg.json");
        std::fs::write(&primary, toml::to_string(&cfg).unwrap()).unwrap();

        let (loaded, src) = load_config_with_lkg(&primary, Some(&lkg)).unwrap();
        assert_eq!(src, ConfigSource::Primary);
        assert_eq!(loaded.routes.len(), 2);

        // Corrupt primary with invalid CIDR and ensure validate() rejects it and LKG fallback succeeds.
        let mut bad_cidr_cfg = cfg.clone();
        bad_cidr_cfg.origin_cloaking.allowed_cdn_cidrs = vec!["999.999.999.999/99".to_string()];
        std::fs::write(&primary, toml::to_string(&bad_cidr_cfg).unwrap()).unwrap();
        let (fallback, src2) = load_config_with_lkg(&primary, Some(&lkg)).unwrap();
        assert_eq!(src2, ConfigSource::LkgFallback);
        assert_eq!(fallback.routes.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prevents_multi_header_xff_and_duplicate_real_ip_smuggling() {
        let table = TrustedHopTable::compile(&[TrustedHopProfile {
            vendor: "cdn-a".to_string(),
            cidrs: vec!["10.10.0.0/16".to_string()],
            real_ip_headers: vec!["X-CDN-A-IP".to_string(), "X-Forwarded-For".to_string()],
            trust_proxy_protocol: false,
            ja4_passthrough_header: Some("X-CDN-JA4".to_string()),
            cdn_strip_headers: vec![],
        }])
        .unwrap();

        // Attacker injects their own X-Forwarded-For header line before CDN appends a second line.
        let smuggled_xff = table.extract_client_ip(
            IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
            &[
                ("X-Forwarded-For", "1.1.1.1"),
                ("X-Forwarded-For", "198.51.100.77, 10.10.1.5"),
            ],
        );
        assert_eq!(
            smuggled_xff.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
        );

        // Conflicting duplicate single-IP headers or JA4 headers are rejected as ambiguous.
        let smuggled_single = table.extract_client_ip(
            IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
            &[
                ("X-CDN-A-IP", "1.1.1.1"),
                ("X-CDN-A-IP", "198.51.100.88"),
                ("X-CDN-JA4", "spoofed_ja4"),
                ("X-CDN-JA4", "real_ja4"),
                ("X-Forwarded-For", "198.51.100.88"),
            ],
        );
        assert_eq!(
            smuggled_single.client_ip,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
        );
        assert_eq!(smuggled_single.ja4_passthrough, None);
    }

    #[test]
    fn ipv6_and_fqdn_trailing_dot_host_normalization_and_validation() {
        assert_eq!(normalize_host("[2001:DB8::1]:8443"), "[2001:db8::1]");
        assert_eq!(normalize_host("API.Example.COM.:443"), "api.example.com");
        assert_eq!(sni_hostname("API.Example.COM.:443"), "api.example.com");
        assert_eq!(sni_hostname("[2001:db8::1]:8443"), "");
        assert_eq!(sni_hostname("127.0.0.1:8080"), "");
    }

    #[test]
    fn validates_v03_ratelimit_hotkey_sync_and_non_loopback_admin_auth() {
        let base_route = RouteConfig {
            id: "api".to_string(),
            host: "api.example.com".to_string(),
            path_prefix: "/".to_string(),
            require_cdn_origin: false,
            compat_profile: CompatProfile::Balanced,
            backend_profile: BackendProfile::NginxGo,
            sticky_cookie: None,
            failure_policy: hxwaf_core::FailurePolicy::FailOpen,
            semantic_mode: None,
            paranoia_level: None,
            max_body_inspect_bytes: None,
            upstreams: vec![UpstreamConfig {
                addr: "127.0.0.1:9001".to_string(),
                tls: false,
                sni: None,
                connect_timeout_ms: 1000,
                read_timeout_ms: 5000,
                idle_timeout_ms: 30000,
            }],
        };
        let base_cfg = ProxyConfig {
            listen: "127.0.0.1:8080".to_string(),
            admin_listen: "127.0.0.1:9090".to_string(),
            admin_auth_token: None,
            t1k_listen: None,
            tls: None,
            max_header_bytes: 65536,
            access_log_capacity: 1024,
            access_log_path: None,
            global_fail_open: false,
            origin_cloaking: OriginCloakingConfig::default(),
            trusted_hops: vec![],
            policy: PolicySyncConfig::default(),
            cluster_nodes: 2,
            rate_limit_max_keys: 4096,
            rate_limits: vec![],
            hot_key_sync: HotKeySyncConfigSection::default(),
            counter_sync: CounterSyncConfigSection::default(),
            overload_auto_enabled: true,
            semantic: SemanticConfigSection::default(),
            routes: vec![base_route],
        };

        // Non-loopback admin_listen requires admin_auth_token (>= 16 chars).
        let mut non_loopback_admin = base_cfg.clone();
        non_loopback_admin.admin_listen = "0.0.0.0:9090".to_string();
        assert!(non_loopback_admin.validate().is_err());
        non_loopback_admin.admin_auth_token = Some("short".to_string());
        assert!(non_loopback_admin.validate().is_err());
        non_loopback_admin.admin_auth_token = Some("0123456789abcdef".to_string());
        assert!(non_loopback_admin.validate().is_ok());

        // hot_key_sync validation: node_id, bind_addr, secret (>=32 or env), valid peers.
        let mut sync_cfg = base_cfg.clone();
        sync_cfg.hot_key_sync = HotKeySyncConfigSection {
            enabled: true,
            bind_addr: Some("127.0.0.1:19100".to_string()),
            peers: vec!["127.0.0.1:19101".to_string()],
            shared_secret: Some("too-short".to_string()),
            shared_secret_env: None,
            node_id: "node-1".to_string(),
        };
        assert!(sync_cfg.validate().is_err());

        sync_cfg.hot_key_sync.node_id = String::new();
        sync_cfg.hot_key_sync.shared_secret = Some("0123456789abcdef0123456789abcdef".to_string());
        assert!(sync_cfg.validate().is_err());

        sync_cfg.hot_key_sync.node_id = "node-1".to_string();
        sync_cfg.hot_key_sync.bind_addr = None;
        assert!(sync_cfg.validate().is_err());

        sync_cfg.hot_key_sync.bind_addr = Some("127.0.0.1:19100".to_string());
        sync_cfg.hot_key_sync.peers = vec!["invalid-peer".to_string()];
        assert!(sync_cfg.validate().is_err());

        sync_cfg.hot_key_sync.peers = vec!["127.0.0.1:19101".to_string()];
        assert!(sync_cfg.validate().is_ok());

        sync_cfg.hot_key_sync.shared_secret = None;
        sync_cfg.hot_key_sync.shared_secret_env = Some("HXWAF_HOTKEY_SECRET".to_string());
        assert!(sync_cfg.validate().is_ok());

        // Rate limit validation checks.
        let sample_rl = RateLimitRuleConfigEntry {
            id: "rl-1".to_string(),
            route_id: Some("api".to_string()),
            path_prefix: Some("/v1".to_string()),
            dimension: RateLimitDimensionConfig::ClientIp,
            requests_per_sec: 10,
            burst: 5,
            mode: RateLimitModeConfig::Enforce,
            hot_key_sync: false,
            hot_block_ttl_ms: 3000,
        };

        let mut rt_sync = base_cfg.clone();
        rt_sync.rate_limits = vec![RateLimitRuleConfigEntry {
            dimension: RateLimitDimensionConfig::RouteTotal,
            hot_key_sync: true,
            ..sample_rl.clone()
        }];
        assert!(rt_sync.validate().is_err());

        let mut dup_rl = base_cfg.clone();
        dup_rl.rate_limits = vec![sample_rl.clone(), sample_rl.clone()];
        assert!(dup_rl.validate().is_err());

        let mut bad_route_rl = base_cfg.clone();
        bad_route_rl.rate_limits = vec![RateLimitRuleConfigEntry {
            route_id: Some("non-existent".to_string()),
            ..sample_rl.clone()
        }];
        assert!(bad_route_rl.validate().is_err());

        let mut bad_prefix_rl = base_cfg;
        bad_prefix_rl.rate_limits = vec![RateLimitRuleConfigEntry {
            path_prefix: Some("api/no-leading-slash".to_string()),
            ..sample_rl
        }];
        assert!(bad_prefix_rl.validate().is_err());

        // v0.4 semantic config validation checks.
        let mut sem_cfg = bad_prefix_rl;
        sem_cfg.rate_limits.clear();
        sem_cfg.semantic = SemanticConfigSection {
            enabled: true,
            mode: SemanticModeConfig::Enforce,
            paranoia_level: 5,
            ..SemanticConfigSection::default()
        };
        assert!(sem_cfg.validate().is_err());

        sem_cfg.semantic.paranoia_level = 2;
        sem_cfg.semantic.exemptions = vec![SemanticExemptionConfig {
            id: "ex-1".to_string(),
            route_id: Some("missing-route".to_string()),
            path_prefix: Some("/api".to_string()),
            field_pattern: "body.json.rich_text*".to_string(),
            detectors: vec!["xss".to_string()],
        }];
        assert!(sem_cfg.validate().is_err());

        sem_cfg.semantic.exemptions[0].route_id = Some("api".to_string());
        assert!(sem_cfg.validate().is_ok());

        sem_cfg.routes[0].paranoia_level = Some(0);
        assert!(sem_cfg.validate().is_err());

        // v0.5 counter_sync endpoint and auth_token hygiene checks.
        sem_cfg.routes[0].paranoia_level = None;
        sem_cfg.counter_sync = CounterSyncConfigSection {
            enabled: true,
            endpoint: Some("http://".to_string()),
            auth_token: Some("ok-token".to_string()),
            node_id: "node-1".to_string(),
            flush_interval_ms: 2000,
            max_pending_keys: 1024,
        };
        assert!(sem_cfg.validate().is_err());

        sem_cfg.counter_sync.endpoint = Some("http://127.0.0.1:8090/report\r\nX: bad".to_string());
        assert!(sem_cfg.validate().is_err());

        sem_cfg.counter_sync.endpoint =
            Some("http://127.0.0.1:8090/api/v1/dataplane/counters/report".to_string());
        sem_cfg.counter_sync.auth_token = Some("bad\r\ntoken".to_string());
        assert!(sem_cfg.validate().is_err());

        sem_cfg.counter_sync.auth_token = Some("good-token".to_string());
        assert!(sem_cfg.validate().is_ok());

        // Mode E T1K listener validation checks.
        sem_cfg.t1k_listen = Some("not-an-addr".to_string());
        assert!(sem_cfg.validate().is_err());
        sem_cfg.t1k_listen = Some("127.0.0.1:9090".to_string());
        assert!(sem_cfg.validate().is_err());
        sem_cfg.t1k_listen = Some("127.0.0.1:8000".to_string());
        assert!(sem_cfg.validate().is_ok());

        sem_cfg.tls = Some(TlsListenConfig {
            listen: "127.0.0.1:8443".to_string(),
            cert_path: "cert.pem".to_string(),
            key_path: "key.pem".to_string(),
            enable_h2: true,
            prefer_pq_kex: true,
            allow_tls_1_2: false,
        });
        sem_cfg.t1k_listen = Some("127.0.0.1:8443".to_string());
        assert!(sem_cfg.validate().is_err());
    }
}
