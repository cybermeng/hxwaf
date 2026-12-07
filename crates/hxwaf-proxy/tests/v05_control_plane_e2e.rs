use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use hxwaf_bundle::{
    generate_ed25519_keypair, sign_bundle, EmergencyAction, EmergencyEntry, EmergencyList,
    EmergencyListDelta, PolicyPayload, SignedBundleEnvelope,
};
use hxwaf_config::{
    CounterSyncConfigSection, HotKeySyncConfigSection, OriginCloakingConfig, PolicySyncConfig,
    ProxyConfig, RouteConfig, SemanticConfigSection, UpstreamConfig,
};
use hxwaf_core::{BackendProfile, CompatProfile, FailurePolicy, PipelinePhase};
use hxwaf_dsl::{EvalContext, RuleMode, RuleScope, RuleSpec, RuleTestCases};
use hxwaf_proxy::state::AdmissionDecision;
use hxwaf_proxy::SharedState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Clone)]
struct RecordedCounterReport {
    auth_header: Option<String>,
    body: serde_json::Value,
}

struct MockControlPlaneState {
    latest_bundle: SignedBundleEnvelope,
    deltas_by_since: HashMap<u64, EmergencyListDelta>,
    delta_queries: Vec<String>,
    counter_reports: Vec<RecordedCounterReport>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 256 * 1024 {
            return None;
        }
    };

    let head = String::from_utf8_lossy(&raw[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);
    Some((req_line, headers, body))
}

async fn write_json_response(stream: &mut TcpStream, status: &str, json_bytes: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_bytes.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(json_bytes).await;
    let _ = stream.flush().await;
}

async fn spawn_mock_control_plane(
    state: Arc<Mutex<MockControlPlaneState>>,
) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock control plane");
    let addr = listener.local_addr().unwrap().to_string();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((mut stream, _)) = accept_res else { break; };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let Some((req_line, headers, body)) = read_http_request(&mut stream).await else {
                            return;
                        };
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let target = parts.next().unwrap_or("/");
                        let (path, query) = target.split_once('?').unwrap_or((target, ""));

                        match (method, path) {
                            ("GET", "/api/v1/dataplane/bundles/latest") => {
                                let payload = {
                                    let guard = st.lock().unwrap();
                                    serde_json::to_vec(&guard.latest_bundle).unwrap()
                                };
                                write_json_response(&mut stream, "200 OK", &payload).await;
                            }
                            ("GET", "/api/v1/dataplane/emergency/delta") => {
                                let since = query
                                    .split('&')
                                    .find_map(|kv| kv.strip_prefix("since="))
                                    .and_then(|v| v.parse::<u64>().ok())
                                    .unwrap_or(0);
                                let payload = {
                                    let mut guard = st.lock().unwrap();
                                    guard.delta_queries.push(target.to_string());
                                    let delta = guard.deltas_by_since.get(&since).cloned().unwrap_or(
                                        EmergencyListDelta {
                                            version: since,
                                            base_version: since,
                                            updated_at_ms: 1_700_000_000_000,
                                            snapshot_required: false,
                                            upserts: Vec::new(),
                                            deletes: Vec::new(),
                                            snapshot: None,
                                        },
                                    );
                                    serde_json::to_vec(&delta).unwrap()
                                };
                                write_json_response(&mut stream, "200 OK", &payload).await;
                            }
                            ("POST", "/api/v1/dataplane/counters/report") => {
                                let parsed: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                                {
                                    let mut guard = st.lock().unwrap();
                                    guard.counter_reports.push(RecordedCounterReport {
                                        auth_header: headers.get("authorization").cloned(),
                                        body: parsed,
                                    });
                                }
                                let resp = br#"{"accepted":1,"triggered_bans":[],"never_drop_skipped":0}"#;
                                write_json_response(&mut stream, "200 OK", resp).await;
                            }
                            _ => {
                                write_json_response(&mut stream, "404 Not Found", br#"{"error":"not found"}"#).await;
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, shutdown_tx, handle)
}

fn make_rule_payload(id: &str, positive_uri: &str) -> PolicyPayload {
    PolicyPayload {
        rules: vec![RuleSpec {
            id: id.to_string(),
            version: 1,
            phase: PipelinePhase::P2RequestHeaders,
            expr: format!(r#"http.uri == "{positive_uri}""#),
            action: "block".to_string(),
            score: 10,
            paranoia: 1,
            mode: RuleMode::Enforce,
            owner: "secops".to_string(),
            tests: RuleTestCases {
                positive: vec![format!(r#"{{"uri":"{positive_uri}"}}"#)],
                negative: vec![r#"{"uri":"/ok"}"#.to_string()],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope::default(),
        }],
    }
}

fn build_test_config(cp_addr: &str, lkg_path: &std::path::Path) -> ProxyConfig {
    ProxyConfig {
        listen: "127.0.0.1:0".to_string(),
        admin_listen: "127.0.0.1:0".to_string(),
        admin_auth_token: None,
        t1k_listen: None,
        tls: None,
        max_header_bytes: 65536,
        access_log_capacity: 256,
        access_log_path: None,
        global_fail_open: false,
        origin_cloaking: OriginCloakingConfig {
            enabled: false,
            allowed_cdn_cidrs: Vec::new(),
            never_drop_infrastructure_cidrs: vec!["10.10.0.0/16".to_string()],
        },
        trusted_hops: Vec::new(),
        policy: PolicySyncConfig {
            bundle_path: Some(format!("http://{cp_addr}/api/v1/dataplane/bundles/latest")),
            lkg_bundle_path: Some(lkg_path.display().to_string()),
            public_key_hex: None, // filled by caller
            emergency_list_path: Some(format!("http://{cp_addr}/api/v1/dataplane/emergency/delta")),
            poll_interval_ms: 5000,
            emergency_poll_interval_ms: 2000,
        },
        cluster_nodes: 1,
        rate_limit_max_keys: 256,
        rate_limits: Vec::new(),
        hot_key_sync: HotKeySyncConfigSection::default(),
        counter_sync: CounterSyncConfigSection {
            enabled: true,
            endpoint: Some(format!("http://{cp_addr}/api/v1/dataplane/counters/report")),
            auth_token: Some("dp-secret-token".to_string()),
            node_id: "edge-test-node".to_string(),
            flush_interval_ms: 2000,
            max_pending_keys: 1024,
        },
        overload_auto_enabled: false,
        semantic: SemanticConfigSection::default(),
        routes: vec![RouteConfig {
            id: "default".to_string(),
            host: "api.example.com".to_string(),
            path_prefix: "/".to_string(),
            require_cdn_origin: false,
            compat_profile: CompatProfile::Balanced,
            backend_profile: BackendProfile::NginxGo,
            sticky_cookie: None,
            failure_policy: FailurePolicy::FailClosed,
            semantic_mode: None,
            paranoia_level: None,
            max_body_inspect_bytes: None,
            upstreams: vec![UpstreamConfig {
                addr: "127.0.0.1:18080".to_string(),
                tls: false,
                sni: None,
                connect_timeout_ms: 1000,
                read_timeout_ms: 5000,
                idle_timeout_ms: 30000,
            }],
        }],
    }
}

#[tokio::test]
async fn v05_control_plane_delta_counters_and_chaos_c02_offline_resilience() {
    let work_dir = std::env::temp_dir().join(format!("hxwaf-v05-cp-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).unwrap();
    let lkg_path = work_dir.join("policy.lkg.json");

    let (priv_hex, pub_hex) = generate_ed25519_keypair().unwrap();
    let v1_env = sign_bundle(
        1,
        1,
        "0.5.0-dev",
        &make_rule_payload("rule-v1", "/v1-block"),
        &priv_hex,
    )
    .unwrap();
    let v2_env = sign_bundle(
        2,
        1,
        "0.5.0-dev",
        &make_rule_payload("rule-v2", "/v2-block"),
        &priv_hex,
    )
    .unwrap();

    let mut deltas = HashMap::new();
    // Initial pull (`since=0`) returns snapshot v1 (empty list).
    deltas.insert(
        0,
        EmergencyListDelta {
            version: 1,
            base_version: 0,
            updated_at_ms: 1_700_000_000_001,
            snapshot_required: true,
            upserts: Vec::new(),
            deletes: Vec::new(),
            snapshot: Some(EmergencyList {
                version: 1,
                updated_at_ms: 1_700_000_000_001,
                entries: Vec::new(),
                signature: None,
            }),
        },
    );
    // Delta from `since=1` pushes ban for 203.0.113.55/32 plus Never-Drop 10.10.1.9/32 (must be skipped).
    deltas.insert(
        1,
        EmergencyListDelta {
            version: 2,
            base_version: 1,
            updated_at_ms: 1_700_000_000_002,
            snapshot_required: false,
            upserts: vec![
                EmergencyEntry {
                    cidr: "203.0.113.55/32".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "global-auto-ban".to_string(),
                },
                EmergencyEntry {
                    cidr: "10.10.1.9/32".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "should-be-ignored-never-drop".to_string(),
                },
            ],
            deletes: Vec::new(),
            snapshot: None,
        },
    );
    // Delta from `since=2` unbans 203.0.113.55/32.
    deltas.insert(
        2,
        EmergencyListDelta {
            version: 3,
            base_version: 2,
            updated_at_ms: 1_700_000_000_003,
            snapshot_required: false,
            upserts: Vec::new(),
            deletes: vec!["203.0.113.55/32".to_string()],
            snapshot: None,
        },
    );

    let cp_state = Arc::new(Mutex::new(MockControlPlaneState {
        latest_bundle: v1_env,
        deltas_by_since: deltas,
        delta_queries: Vec::new(),
        counter_reports: Vec::new(),
    }));

    let (cp_addr, shutdown_tx, cp_handle) = spawn_mock_control_plane(Arc::clone(&cp_state)).await;

    let mut cfg = build_test_config(&cp_addr, &lkg_path);
    cfg.policy.public_key_hex = Some(pub_hex);

    let state = SharedState::from_config(cfg.clone()).expect("build SharedState");

    // 1. Live HTTP policy bundle sync v1 -> v2 and LKG persistence.
    assert!(state.reload_policy_from_source().await.expect("pull v1"));
    assert_eq!(state.active_policy.load().version, 1);
    assert!(lkg_path.exists(), "LKG bundle should be persisted after v1");

    {
        let mut guard = cp_state.lock().unwrap();
        guard.latest_bundle = v2_env;
    }
    assert!(state.reload_policy_from_source().await.expect("pull v2"));
    assert_eq!(state.active_policy.load().version, 2);

    // 2. Live incremental emergency delta sync: snapshot v1 -> upsert v2 -> delete v3.
    assert!(state
        .reload_emergency_from_source()
        .await
        .expect("delta snapshot v1"));
    assert!(state
        .reload_emergency_from_source()
        .await
        .expect("delta upsert v2"));
    assert_eq!(
        state.metrics.emergency_delta_syncs.load(Ordering::Relaxed),
        2
    );

    let blocked_ip: IpAddr = "203.0.113.55".parse().unwrap();
    let never_drop_ip: IpAddr = "10.10.1.9".parse().unwrap();
    let normal_ip: IpAddr = "198.51.100.10".parse().unwrap();

    let ctx_blocked = EvalContext {
        request_id: "req-1",
        client_ip: blocked_ip,
        peer_ip: blocked_ip,
        host: "api.example.com",
        method: "GET",
        uri: "/ok",
        path: "/ok",
        query: "",
        headers: &[],
    };
    assert!(matches!(
        state.evaluate_admission(&ctx_blocked),
        AdmissionDecision::Block {
            is_emergency: true,
            ..
        }
    ));

    let ctx_never_drop = EvalContext {
        request_id: "req-2",
        client_ip: never_drop_ip,
        peer_ip: never_drop_ip,
        host: "api.example.com",
        method: "GET",
        uri: "/ok",
        path: "/ok",
        query: "",
        headers: &[],
    };
    assert!(matches!(
        state.evaluate_admission(&ctx_never_drop),
        AdmissionDecision::Pass { .. }
    ));

    // Delete delta unbans 203.0.113.55/32.
    assert!(state
        .reload_emergency_from_source()
        .await
        .expect("delta delete v3"));
    assert_eq!(
        state.metrics.emergency_delta_syncs.load(Ordering::Relaxed),
        3
    );
    assert!(matches!(
        state.evaluate_admission(&ctx_blocked),
        AdmissionDecision::Pass { .. }
    ));

    // 3. Async counter reporter sends Bearer-authenticated batch to /api/v1/dataplane/counters/report.
    state
        .counter_reporter
        .record("client_ip", "203.0.113.55", 3);
    let sent = state
        .flush_counters_if_enabled()
        .await
        .expect("flush counter batch");
    assert_eq!(sent, 1);

    {
        let guard = cp_state.lock().unwrap();
        assert_eq!(
            guard.delta_queries,
            vec![
                "/api/v1/dataplane/emergency/delta?since=0",
                "/api/v1/dataplane/emergency/delta?since=1",
                "/api/v1/dataplane/emergency/delta?since=2",
            ]
        );
        assert_eq!(guard.counter_reports.len(), 1);
        let rep = &guard.counter_reports[0];
        assert_eq!(rep.auth_header.as_deref(), Some("Bearer dp-secret-token"));
        assert_eq!(rep.body["node_id"], "edge-test-node");
        assert_eq!(rep.body["events"][0]["dimension"], "client_ip");
        assert_eq!(rep.body["events"][0]["key"], "203.0.113.55");
        assert_eq!(rep.body["events"][0]["count"], 3);
    }

    // 4. Chaos C-02: kill mock control plane server; existing proxy keeps enforcing v2,
    // reload returns an error gracefully, and cold restart loads v2 from LKG.
    let _ = shutdown_tx.send(true);
    cp_handle.abort();
    let _ = cp_handle.await;

    assert!(state.reload_policy_from_source().await.is_err());
    assert_eq!(state.active_policy.load().version, 2);

    let ctx_v2_rule = EvalContext {
        request_id: "req-3",
        client_ip: normal_ip,
        peer_ip: normal_ip,
        host: "api.example.com",
        method: "GET",
        uri: "/v2-block",
        path: "/v2-block",
        query: "",
        headers: &[],
    };
    assert!(matches!(
        state.evaluate_admission(&ctx_v2_rule),
        AdmissionDecision::Block {
            policy_version: 2,
            is_emergency: false,
            ..
        }
    ));

    let restarted = SharedState::from_config(cfg).expect("cold start with LKG while CP is offline");
    assert_eq!(restarted.active_policy.load().version, 2);
    assert!(matches!(
        restarted.evaluate_admission(&ctx_v2_rule),
        AdmissionDecision::Block {
            policy_version: 2,
            is_emergency: false,
            ..
        }
    ));

    let _ = std::fs::remove_dir_all(&work_dir);
}
