use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hxwaf_bundle::{generate_ed25519_keypair, sign_bundle, PolicyPayload};
use hxwaf_config::{
    CounterSyncConfigSection, HotKeySyncConfigSection, OriginCloakingConfig, PolicySyncConfig,
    ProxyConfig, RateLimitDimensionConfig, RateLimitModeConfig, RateLimitRuleConfigEntry,
    RouteConfig, SemanticConfigSection, SemanticExemptionConfig, SemanticModeConfig,
    TrustedHopProfile, UpstreamConfig,
};
use hxwaf_core::{BackendProfile, CompatProfile, FailurePolicy, OverloadLevel, PipelinePhase};
use hxwaf_dsl::{RuleMode, RuleScope, RuleSpec, RuleTestCases};
use hxwaf_proxy::{AdminBackgroundService, HxwafProxy, SharedState};
use pingora::prelude::*;
use pingora::services::background::GenBackgroundService;

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[derive(Default)]
struct UpstreamStats {
    body_payloads: Mutex<Vec<Vec<u8>>>,
    total_body_bytes: AtomicUsize,
}

fn spawn_mock_upstream(addr: String) -> Arc<UpstreamStats> {
    let stats = Arc::new(UpstreamStats::default());
    let stats_bg = Arc::clone(&stats);
    let listener = TcpListener::bind(&addr).expect("bind mock upstream");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&stats_bg);
            thread::spawn(move || handle_mock_upstream(stream, st));
        }
    });
    stats
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let crlf = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_hex = std::str::from_utf8(&raw[pos..pos + crlf]).ok()?.trim();
        let size_str = size_hex.split(';').next().unwrap_or(size_hex).trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos += crlf + 2;
        if size == 0 {
            if raw.len() >= pos + 2 {
                return Some(out);
            }
            return None;
        }
        if raw.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

fn handle_mock_upstream(mut stream: TcpStream, stats: Arc<UpstreamStats>) {
    let mut raw_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw_buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&raw_buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");

    if path == "/sse" {
        let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.flush();
        let chunk1 = "data: chunk-1\n\n";
        let _ = stream.write_all(format!("{:x}\r\n{}\r\n", chunk1.len(), chunk1).as_bytes());
        let _ = stream.flush();
        thread::sleep(Duration::from_millis(25));
        let chunk2 = "data: chunk-2\n\n";
        let _ =
            stream.write_all(format!("{:x}\r\n{}\r\n0\r\n\r\n", chunk2.len(), chunk2).as_bytes());
        let _ = stream.flush();
        return;
    }

    let mut hdrs = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = hdrs
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_len = hdrs
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let body_bytes: Vec<u8> = if is_chunked {
        loop {
            if let Some(decoded) = decode_chunked_body(&raw_buf[header_end..]) {
                break decoded;
            }
            let Ok(n) = stream.read(&mut tmp) else {
                return;
            };
            if n == 0 {
                let partial = &raw_buf[header_end..];
                if !partial.is_empty() {
                    stats
                        .total_body_bytes
                        .fetch_add(partial.len(), Ordering::Relaxed);
                    stats.body_payloads.lock().unwrap().push(partial.to_vec());
                }
                return;
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }
    } else {
        while raw_buf.len() < header_end + content_len {
            let Ok(n) = stream.read(&mut tmp) else {
                break;
            };
            if n == 0 {
                let partial = &raw_buf[header_end..];
                if !partial.is_empty() {
                    stats
                        .total_body_bytes
                        .fetch_add(partial.len(), Ordering::Relaxed);
                    stats.body_payloads.lock().unwrap().push(partial.to_vec());
                }
                return;
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }
        raw_buf[header_end..header_end + content_len].to_vec()
    };

    if !body_bytes.is_empty() {
        stats
            .total_body_bytes
            .fetch_add(body_bytes.len(), Ordering::Relaxed);
        stats.body_payloads.lock().unwrap().push(body_bytes.clone());
    }

    let body = serde_json::json!({
        "path": path,
        "headers": hdrs,
        "body_len": body_bytes.len(),
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn send_http_request(addr: &str, req: &str) -> (u16, HashMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, headers, body.to_string())
}

#[test]
fn v01_end_to_end_proxy_cloaking_cdn_xff_compat_sse_and_admin() {
    let upstream_addr = format!("127.0.0.1:{}", pick_free_port());
    let proxy_addr = format!("127.0.0.1:{}", pick_free_port());
    let admin_addr = format!("127.0.0.1:{}", pick_free_port());
    let work_dir = std::env::temp_dir().join(format!("hxwaf-e2e-v02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).unwrap();
    let log_file = work_dir.join("access.log");
    let bundle_file = work_dir.join("policy.bundle.json");
    let lkg_bundle_file = work_dir.join("policy.bundle.lkg.json");

    let (priv_hex, pub_hex) = generate_ed25519_keypair().unwrap();
    let v1_payload = PolicyPayload {
        rules: vec![
            RuleSpec {
                id: "v02-admin-ua-block".to_string(),
                version: 1,
                phase: PipelinePhase::P2RequestHeaders,
                expr: r#"http.headers["User-Agent"] contains "sqlmap""#.to_string(),
                action: "block".to_string(),
                score: 10,
                paranoia: 1,
                mode: RuleMode::Enforce,
                owner: "secops".to_string(),
                tests: RuleTestCases {
                    positive: vec![
                        r#"{"host":"api.example.com","method":"GET","uri":"/admin/users","headers":{"User-Agent":"sqlmap/1.8"}}"#
                            .to_string(),
                    ],
                    negative: vec![
                        r#"{"host":"api.example.com","method":"GET","uri":"/public/ok","headers":{"User-Agent":"Mozilla/5.0"}}"#
                            .to_string(),
                    ],
                },
                canary_percent: 100,
                priority: 20,
                scope: RuleScope {
                    host: Some("api.example.com".to_string()),
                    path_prefix: Some("/admin".to_string()),
                    methods: vec!["GET".to_string(), "POST".to_string()],
                },
            },
            RuleSpec {
                id: "v02-shadow-env-probe".to_string(),
                version: 1,
                phase: PipelinePhase::P2RequestHeaders,
                expr: r#"http.path == "/.env""#.to_string(),
                action: "block".to_string(),
                score: 5,
                paranoia: 1,
                mode: RuleMode::Shadow,
                owner: "secops".to_string(),
                tests: RuleTestCases {
                    positive: vec![r#"{"uri":"/.env"}"#.to_string()],
                    negative: vec![r#"{"uri":"/v1/echo"}"#.to_string()],
                },
                canary_percent: 100,
                priority: 30,
                scope: RuleScope::default(),
            },
        ],
    };
    let v1_env = sign_bundle(1, 1, "0.2.0", &v1_payload, &priv_hex).unwrap();
    std::fs::write(&bundle_file, serde_json::to_vec_pretty(&v1_env).unwrap()).unwrap();

    let upstream_stats = spawn_mock_upstream(upstream_addr.clone());

    let cfg = ProxyConfig {
        listen: proxy_addr.clone(),
        admin_listen: admin_addr.clone(),
        admin_auth_token: None,
        t1k_listen: None,
        tls: None,
        max_header_bytes: 65536,
        access_log_capacity: 1024,
        access_log_path: Some(log_file.display().to_string()),
        global_fail_open: false,
        origin_cloaking: OriginCloakingConfig {
            enabled: true,
            // Intentionally leave 127.0.0.1 out to verify blocking on `cloaked.example.com`.
            allowed_cdn_cidrs: vec!["10.10.0.0/16".to_string()],
            never_drop_infrastructure_cidrs: vec!["10.99.0.0/16".to_string()],
        },
        trusted_hops: vec![
            TrustedHopProfile {
                vendor: "cdn-a".to_string(),
                cidrs: vec!["127.0.0.0/8".to_string()],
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
        ],
        policy: PolicySyncConfig {
            bundle_path: Some(bundle_file.display().to_string()),
            lkg_bundle_path: Some(lkg_bundle_file.display().to_string()),
            public_key_hex: Some(pub_hex.clone()),
            emergency_list_path: None,
            poll_interval_ms: 5000,
            emergency_poll_interval_ms: 2000,
        },
        cluster_nodes: 1,
        rate_limit_max_keys: 1024,
        rate_limits: vec![RateLimitRuleConfigEntry {
            id: "rl-burst-path".to_string(),
            route_id: None,
            path_prefix: Some("/rl-test".to_string()),
            dimension: RateLimitDimensionConfig::ClientIp,
            requests_per_sec: 1,
            burst: 2,
            mode: RateLimitModeConfig::Enforce,
            hot_key_sync: false,
            hot_block_ttl_ms: 3000,
        }],
        hot_key_sync: HotKeySyncConfigSection::default(),
        counter_sync: CounterSyncConfigSection::default(),
        overload_auto_enabled: false,
        semantic: SemanticConfigSection {
            enabled: true,
            mode: SemanticModeConfig::Enforce,
            paranoia_level: 1,
            anomaly_threshold: 8,
            max_body_inspect_bytes: 2048,
            max_panics_before_trip: 3,
            exemptions: vec![
                SemanticExemptionConfig {
                    id: "exempt-query-note".to_string(),
                    route_id: Some("open-balanced".to_string()),
                    path_prefix: Some("/v1".to_string()),
                    field_pattern: "query.exempt_note".to_string(),
                    detectors: vec![],
                },
                SemanticExemptionConfig {
                    id: "exempt-json-richtext".to_string(),
                    route_id: Some("open-balanced".to_string()),
                    path_prefix: Some("/v1".to_string()),
                    field_pattern: "body.json.rich_text*".to_string(),
                    detectors: vec!["xss".to_string()],
                },
            ],
        },
        routes: vec![
            RouteConfig {
                id: "open-strict".to_string(),
                host: "strict.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: false,
                compat_profile: CompatProfile::Strict,
                backend_profile: BackendProfile::NginxGo,
                sticky_cookie: None,
                failure_policy: FailurePolicy::FailOpen,
                semantic_mode: None,
                paranoia_level: None,
                max_body_inspect_bytes: None,
                upstreams: vec![UpstreamConfig {
                    addr: upstream_addr.clone(),
                    tls: false,
                    sni: None,
                    connect_timeout_ms: 1000,
                    read_timeout_ms: 5000,
                    idle_timeout_ms: 30000,
                }],
            },
            RouteConfig {
                id: "open-balanced".to_string(),
                host: "api.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: false,
                compat_profile: CompatProfile::Balanced,
                backend_profile: BackendProfile::NginxGo,
                sticky_cookie: None,
                failure_policy: FailurePolicy::FailOpen,
                semantic_mode: None,
                paranoia_level: None,
                max_body_inspect_bytes: None,
                upstreams: vec![UpstreamConfig {
                    addr: upstream_addr.clone(),
                    tls: false,
                    sni: None,
                    connect_timeout_ms: 1000,
                    read_timeout_ms: 5000,
                    idle_timeout_ms: 30000,
                }],
            },
            RouteConfig {
                id: "cloaked".to_string(),
                host: "cloaked.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: true,
                compat_profile: CompatProfile::Balanced,
                backend_profile: BackendProfile::NginxGo,
                sticky_cookie: None,
                failure_policy: FailurePolicy::FailOpen,
                semantic_mode: None,
                paranoia_level: None,
                max_body_inspect_bytes: None,
                upstreams: vec![UpstreamConfig {
                    addr: upstream_addr.clone(),
                    tls: false,
                    sni: None,
                    connect_timeout_ms: 1000,
                    read_timeout_ms: 5000,
                    idle_timeout_ms: 30000,
                }],
            },
            RouteConfig {
                id: "fail-closed-secure".to_string(),
                host: "secure.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: false,
                compat_profile: CompatProfile::Balanced,
                backend_profile: BackendProfile::NginxGo,
                sticky_cookie: None,
                failure_policy: FailurePolicy::FailClosed,
                semantic_mode: Some(SemanticModeConfig::Enforce),
                paranoia_level: None,
                max_body_inspect_bytes: None,
                upstreams: vec![UpstreamConfig {
                    addr: upstream_addr,
                    tls: false,
                    sni: None,
                    connect_timeout_ms: 1000,
                    read_timeout_ms: 5000,
                    idle_timeout_ms: 30000,
                }],
            },
        ],
    };

    let state = SharedState::from_config(cfg).expect("compile shared state");
    let state_for_server = Arc::clone(&state);
    let proxy_addr_srv = proxy_addr.clone();
    let admin_addr_srv = admin_addr.clone();
    let pid_file = std::env::temp_dir()
        .join(format!("hxwaf-e2e-{}.pid", std::process::id()))
        .display()
        .to_string();
    let upgrade_sock = std::env::temp_dir()
        .join(format!("hxwaf-e2e-{}.sock", std::process::id()))
        .display()
        .to_string();

    thread::spawn(move || {
        let conf = pingora::server::configuration::ServerConf {
            pid_file,
            upgrade_sock,
            ..Default::default()
        };
        let mut server = Server::new_with_opt_and_conf(None, conf);
        server.bootstrap();

        let mut proxy_service = http_proxy_service(
            &server.configuration,
            HxwafProxy::new(Arc::clone(&state_for_server)),
        );
        proxy_service.add_tcp(&proxy_addr_srv);

        let admin_service = GenBackgroundService::new(
            "hxwaf-admin-test".to_string(),
            Arc::new(AdminBackgroundService {
                listen_addr: admin_addr_srv,
                state: state_for_server,
            }),
        );

        server.add_service(proxy_service);
        server.add_service(admin_service);
        server.run_forever();
    });

    // Wait for /readyz to return 200 OK.
    let mut ready = false;
    let mut last_diag = String::new();
    for _ in 0..80 {
        let adm = TcpStream::connect(&admin_addr);
        let prx = TcpStream::connect(&proxy_addr);
        match (adm, prx) {
            (Ok(_), Ok(_)) => {
                let (st, _, body) = send_http_request(
                    &admin_addr,
                    "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                );
                if st == 200 {
                    ready = true;
                    break;
                }
                last_diag = format!("readyz status={st} body={body}");
            }
            (a, p) => {
                last_diag = format!("admin={:?} proxy={:?}", a.err(), p.err());
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        ready,
        "hxwaf-proxy did not become ready in time: {last_diag}"
    );

    // 1. Normal forwarding: X-HXWAF-Request-ID, traceparent preserved, right-to-left XFF, spoofed internal header stripped.
    let (status, resp_hdrs, body) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-CDN-B-IP: 9.9.9.9\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.88, 10.20.1.2, 127.0.0.1\r\nX-HXWAF-Internal-Auth: admin\r\nX_Legacy_Underscore: ok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(resp_hdrs.contains_key("x-hxwaf-request-id"));
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["headers"]["x-real-ip"], "198.51.100.88");
    assert_eq!(
        parsed["headers"]["traceparent"],
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    );
    assert!(parsed["headers"].get("x-hxwaf-internal-auth").is_none());

    // 2. Multi-header X-Forwarded-For smuggling attempt is defeated on live Pingora wire.
    let (status, _, body) = send_http_request(
        &proxy_addr,
        "GET /v1/xff-smuggle HTTP/1.1\r\nHost: API.EXAMPLE.COM.\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 198.51.100.99, 127.0.0.1\r\nX-Real-IP: 2.2.2.2\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    let smuggle_parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(smuggle_parsed["headers"]["x-real-ip"], "198.51.100.99");

    // 3. Strict compat profile rejects underscore header with 400.
    let (status, resp_hdrs, _) = send_http_request(
        &proxy_addr,
        "GET /v1/strict HTTP/1.1\r\nHost: strict.example.com\r\nX_Legacy: 1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 400);
    assert!(resp_hdrs.contains_key("x-hxwaf-request-id"));

    // 4. Origin Cloaking blocks direct non-CDN peer on cloaked.example.com with JSON 403.
    let (status, resp_hdrs, body) = send_http_request(
        &proxy_addr,
        "GET /secret HTTP/1.1\r\nHost: cloaked.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert!(resp_hdrs.contains_key("x-hxwaf-request-id"));
    let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["error"], "origin_cloaking_denied");

    // 5. SSE streaming passthrough works end-to-end.
    let (status, resp_hdrs, body) = send_http_request(
        &proxy_addr,
        "GET /sse HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(resp_hdrs
        .get("content-type")
        .is_some_and(|v| v.contains("text/event-stream")));
    assert!(body.contains("data: chunk-1"));
    assert!(body.contains("data: chunk-2"));

    // 6. `/readyz` stays 200 under L3Survival overload, flips to 503 during `/admin/drain`, and /metrics exports expected counters.
    state.set_overload_level(OverloadLevel::L3Survival);
    let (status, _, _) = send_http_request(
        &admin_addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    let (status, _, drain_body) = send_http_request(
        &admin_addr,
        "POST /admin/drain?enabled=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(drain_body.contains("\"draining\":true"));
    let (status, _, _) = send_http_request(
        &admin_addr,
        "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 503);
    let (status, _, _) = send_http_request(
        &admin_addr,
        "POST /admin/drain?enabled=false HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    let (status, _, metrics_text) = send_http_request(
        &admin_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(metrics_text.contains("hxwaf_origin_cloaking_blocked_total 1"));
    assert!(metrics_text.contains("hxwaf_framing_rejected_total 1"));
    assert!(metrics_text.contains("hxwaf_overload_level 3"));
    state.set_overload_level(OverloadLevel::L0Normal);

    // 7. Live Fail-Open Kill Switch allows previously blocked Origin Cloaking request to pass with 200.
    let (status, _, fo_body) = send_http_request(
        &admin_addr,
        "POST /admin/fail-open?enabled=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(fo_body.contains("\"fail_open\":true"));

    let (status, _, _) = send_http_request(
        &proxy_addr,
        "GET /secret HTTP/1.1\r\nHost: cloaked.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    // Disable fail-open before testing v0.2 admission DSL, hot swap, poison rejection, emergency list, and Mode E.
    let (status, _, _) = send_http_request(
        &admin_addr,
        "POST /admin/fail-open?enabled=false HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    // 8. v0.2 Admission DSL: Host+Path+Method Enforce blocks sqlmap on /admin, allows /public, Shadow logs /.env.
    let (status, _, body) = send_http_request(
        &proxy_addr,
        "GET /admin/users HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: sqlmap/1.8\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert!(body.contains("policy_blocked:v02-admin-ua-block"));

    // Outside scoped path_prefix `/admin` passes cleanly even with sqlmap UA.
    let (status, _, _) = send_http_request(
        &proxy_addr,
        "GET /public/info HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: sqlmap/1.8\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    // Shadow rule passes traffic with 200 while recording shadow hit.
    let (status, _, _) = send_http_request(
        &proxy_addr,
        "GET /.env HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    // 9. Mode E External Authz (`/authz`) evaluates same rules without forwarding upstream.
    let (status, hdrs, body) = send_http_request(
        &admin_addr,
        "GET /authz HTTP/1.1\r\nHost: localhost\r\nX-Original-Host: api.example.com\r\nX-Original-Method: POST\r\nX-Original-URI: /admin/delete\r\nX-Real-IP: 198.51.100.5\r\nUser-Agent: sqlmap/1.8\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert_eq!(
        hdrs.get("x-hxwaf-decision").map(String::as_str),
        Some("block")
    );
    assert!(body.contains("v02-admin-ua-block"));

    let (status, hdrs, _) = send_http_request(
        &admin_addr,
        "GET /authz HTTP/1.1\r\nHost: localhost\r\nX-Original-Host: api.example.com\r\nX-Original-Method: GET\r\nX-Original-URI: /.env\r\nX-Real-IP: 198.51.100.5\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(
        hdrs.get("x-hxwaf-decision").map(String::as_str),
        Some("shadow_block")
    );

    // 10. Hot-swap v2 signed bundle and reject poison v3 bundle (Chaos C-01).
    let mut v2_payload = v1_payload.clone();
    v2_payload.rules.push(RuleSpec {
        id: "v02-block-debug-header".to_string(),
        version: 2,
        phase: PipelinePhase::P2RequestHeaders,
        expr: r#"http.headers["X-Debug-Bypass"] == "true""#.to_string(),
        action: "block".to_string(),
        score: 10,
        paranoia: 1,
        mode: RuleMode::Enforce,
        owner: "secops".to_string(),
        tests: RuleTestCases {
            positive: vec![r#"{"uri":"/","headers":{"X-Debug-Bypass":"true"}}"#.to_string()],
            negative: vec![r#"{"uri":"/","headers":{}}"#.to_string()],
        },
        canary_percent: 100,
        priority: 15,
        scope: RuleScope::default(),
    });
    let v2_env = sign_bundle(2, 1, "0.2.0", &v2_payload, &priv_hex).unwrap();
    std::fs::write(&bundle_file, serde_json::to_vec_pretty(&v2_env).unwrap()).unwrap();

    let (status, _, reload_body) = send_http_request(
        &admin_addr,
        "POST /admin/policy/reload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(reload_body.contains("\"policy_version\":2"));

    let (status, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nX-Debug-Bypass: true\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);

    // Write poison v3 bundle with corrupted signature -> rejected with 400 and v2 stays active!
    let mut poison_v3 = sign_bundle(3, 1, "0.2.0", &v2_payload, &priv_hex).unwrap();
    poison_v3.manifest.signature = "ff".repeat(64);
    std::fs::write(&bundle_file, serde_json::to_vec_pretty(&poison_v3).unwrap()).unwrap();
    let (status, _, poison_body) = send_http_request(
        &admin_addr,
        "POST /admin/policy/reload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 400);
    assert!(poison_body.contains("\"active_policy_version\":2"));

    // 11. Emergency IP ban + Never-Drop protection (including supernet 0.0.0.0/0 & 10.0.0.0/8).
    for protected_cidr in ["10.99.1.1", "10.0.0.0/8", "0.0.0.0/0"] {
        let (status, _, _) = send_http_request(
            &admin_addr,
            &format!(
                "POST /admin/emergency/ban?cidr={protected_cidr}&ttl=60&reason=test-never-drop HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(
            status, 400,
            "expected 400 Never-Drop rejection for {protected_cidr}"
        );
    }

    let (status, _, _) = send_http_request(
        &admin_addr,
        "POST /admin/emergency/ban?cidr=198.51.100.200&ttl=60&reason=incident-2026 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);

    let (status, _, ban_body) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nX-Forwarded-For: 198.51.100.200, 127.0.0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert!(ban_body.contains("emergency_ip_blocked:incident-2026"));

    // 12. v0.3 GCRA rate limit on /rl-test returns 429 + Retry-After after burst=2; Never-Drop IP is exempt.
    for _ in 0..2 {
        let (st, _, _) = send_http_request(
            &proxy_addr,
            "GET /rl-test HTTP/1.1\r\nHost: api.example.com\r\nX-Forwarded-For: 198.51.100.201, 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(st, 200);
    }
    let (rl_status, rl_hdrs, rl_body) = send_http_request(
        &proxy_addr,
        "GET /rl-test HTTP/1.1\r\nHost: api.example.com\r\nX-Forwarded-For: 198.51.100.201, 127.0.0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rl_status, 429);
    assert!(rl_hdrs.contains_key("retry-after"));
    assert!(rl_body.contains("ratelimit_blocked:rl-burst-path"));

    for _ in 0..4 {
        let (st, _, _) = send_http_request(
            &proxy_addr,
            "GET /rl-test HTTP/1.1\r\nHost: api.example.com\r\nX-Forwarded-For: 10.99.5.5, 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(st, 200);
    }

    // 13. v0.3 Overload L3Survival sheds regular DSL policy while preserving emergency block & /readyz = 200.
    let (st, _, ov_body) = send_http_request(
        &admin_addr,
        "POST /admin/overload?cpu_pct=95 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(ov_body.contains("\"overload_level\":\"L3Survival\""));
    assert!(ov_body.contains("\"readyz\":true"));

    let (st, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nX-Debug-Bypass: true\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);

    // Recover via hysteresis (<60%) back to L0Normal -> DSL enforcement resumes immediately.
    let (st, _, rec_body) = send_http_request(
        &admin_addr,
        "POST /admin/overload?cpu_pct=50 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(rec_body.contains("\"overload_level\":\"L0Normal\""));
    let (st, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nX-Debug-Bypass: true\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 403);

    // 14. v0.4 Semantic detection: P2 query SQLi/XSS, P3 JSON body SQLi, benign prose pass, exemptions & body truncation.
    let (st, _, sem_q_body) = send_http_request(
        &proxy_addr,
        "GET /v1/echo?id=1%27%20OR%201=1-- HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 403);
    assert!(sem_q_body.contains("semantic_blocked:"));

    let (st, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo?q=%3Csvg%20onload=alert(1)%3E HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 403);

    let (st, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo?q=select+your+option+and+union+with+team HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);

    let sqli_json = r#"{"user":"admin' OR 1=1--"}"#;
    let (st, _, sem_b_body) = send_http_request(
        &proxy_addr,
        &format!(
            "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sqli_json.len(),
            sqli_json
        ),
    );
    assert_eq!(st, 403);
    assert!(sem_b_body.contains("semantic_body_blocked:"));

    let benign_json = r#"{"user":"alice","note":"1 < 2"}"#;
    let (st, _, _) = send_http_request(
        &proxy_addr,
        &format!(
            "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            benign_json.len(),
            benign_json
        ),
    );
    assert_eq!(st, 200);

    // Exemptions: query.exempt_note & body.json.rich_text* bypass expected detectors.
    let (st, _, _) = send_http_request(
        &proxy_addr,
        "GET /v1/echo?exempt_note=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);

    let exempt_json = r#"{"rich_text":"<svg onload=alert(1)>"}"#;
    let (st, _, _) = send_http_request(
        &proxy_addr,
        &format!(
            "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            exempt_json.len(),
            exempt_json
        ),
    );
    assert_eq!(st, 200);

    // Oversized benign JSON (> 2048 bytes) triggers truncation and increments metric cleanly.
    let large_json = format!(r#"{{"bio":"{}"}}"#, "a".repeat(3000));
    let (st, _, _) = send_http_request(
        &proxy_addr,
        &format!(
            "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            large_json.len(),
            large_json
        ),
    );
    assert_eq!(st, 200);

    let (st, _, sem_metrics) = send_http_request(
        &admin_addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert!(sem_metrics.contains("hxwaf_semantic_body_truncated_total 1"));
    assert!(sem_metrics.contains("hxwaf_semantic_blocks_total 3"));
    assert!(sem_metrics.contains("phase=\"p2_semantic\""));

    // 15. Security hardening regressions: chunked body withholding (zero leak on block, intact on pass),
    // duplicate Content-Type (400), Content-Encoding: gzip (415), Mode E /authz JSON POST block, and FailClosed truncated body (403).
    {
        let mut s = TcpStream::connect(&proxy_addr).expect("connect proxy for chunked block");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let c1 = br#"{"user":"CHUNKED_LEAK_MARKER"#;
        let c2 = br#"' OR 1=1--"}"#;
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(format!("{:x}\r\n", c1.len()).as_bytes())
            .unwrap();
        s.write_all(c1).unwrap();
        s.write_all(b"\r\n").unwrap();
        s.flush().unwrap();
        thread::sleep(Duration::from_millis(20));
        s.write_all(format!("{:x}\r\n", c2.len()).as_bytes())
            .unwrap();
        s.write_all(c2).unwrap();
        s.write_all(b"\r\n0\r\n\r\n").unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403"),
            "expected 403 for chunked SQLi, got {resp_str}"
        );
    }
    thread::sleep(Duration::from_millis(25));
    {
        let payloads = upstream_stats.body_payloads.lock().unwrap();
        assert!(
            !payloads
                .iter()
                .any(|p| String::from_utf8_lossy(p).contains("CHUNKED_LEAK_MARKER")),
            "blocked chunked POST leaked chunk 1 to upstream!"
        );
    }

    {
        let mut s = TcpStream::connect(&proxy_addr).expect("connect proxy for chunked pass");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let c1 = br#"{"user":"bob","#;
        let c2 = br#""note":"hello multi chunk"}"#;
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(format!("{:x}\r\n", c1.len()).as_bytes())
            .unwrap();
        s.write_all(c1).unwrap();
        s.write_all(b"\r\n").unwrap();
        s.flush().unwrap();
        thread::sleep(Duration::from_millis(20));
        s.write_all(format!("{:x}\r\n", c2.len()).as_bytes())
            .unwrap();
        s.write_all(c2).unwrap();
        s.write_all(b"\r\n0\r\n\r\n").unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200"),
            "expected 200 for benign chunked POST, got {resp_str}"
        );
        assert!(
            resp_str.contains("\"body_len\":41"),
            "expected intact 41B body at upstream, got {resp_str}"
        );
    }

    let (st, _, _) = send_http_request(
        &proxy_addr,
        "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/octet-stream\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(st, 400);

    let (st, _, _) = send_http_request(
        &proxy_addr,
        "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(st, 415);

    let authz_sqli = r#"{"user":"admin' OR 1=1--"}"#;
    let (st, hdrs, body) = send_http_request(
        &admin_addr,
        &format!(
            "POST /authz HTTP/1.1\r\nHost: localhost\r\nX-Original-Host: api.example.com\r\nX-Original-Method: POST\r\nX-Original-URI: /v1/echo\r\nX-Real-IP: 198.51.100.5\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            authz_sqli.len(),
            authz_sqli
        ),
    );
    assert_eq!(st, 403);
    assert_eq!(
        hdrs.get("x-hxwaf-decision").map(String::as_str),
        Some("block")
    );
    assert!(body.contains("semantic_body_blocked:"));

    let fc_large_json = format!(r#"{{"bio":"{}"}}"#, "a".repeat(3000));
    let (st, _, fc_body) = send_http_request(
        &proxy_addr,
        &format!(
            "POST /v1/echo HTTP/1.1\r\nHost: secure.example.com\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            fc_large_json.len(),
            fc_large_json
        ),
    );
    assert_eq!(st, 403);
    assert!(fc_body.contains("semantic:fault:fail_closed"));

    // Give background access logger a moment to flush and verify v0.2/v0.3 JSON fields.
    thread::sleep(Duration::from_millis(60));
    let log_content = std::fs::read_to_string(&log_file).unwrap_or_default();
    assert!(log_content.contains("origin_cloaking_denied"));
    assert!(log_content.contains("global_fail_open"));
    assert!(log_content.contains("\"shadow_block\""));
    assert!(log_content.contains("v02-admin-ua-block"));
    assert!(log_content.contains("\"policy_version\":2"));
    let _ = std::fs::remove_dir_all(&work_dir);
}
