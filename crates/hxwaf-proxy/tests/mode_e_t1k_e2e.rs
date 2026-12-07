use std::sync::Arc;

use hxwaf_bundle::{
    generate_ed25519_keypair, sign_bundle, EmergencyAction, EmergencyEntry, EmergencyList,
    PolicyPayload,
};
use hxwaf_config::{
    CounterSyncConfigSection, HotKeySyncConfigSection, OriginCloakingConfig, PolicySyncConfig,
    ProxyConfig, RateLimitDimensionConfig, RateLimitModeConfig, RateLimitRuleConfigEntry,
    RouteConfig, SemanticConfigSection, SemanticModeConfig, UpstreamConfig,
};
use hxwaf_core::{BackendProfile, CompatProfile, FailurePolicy, PipelinePhase};
use hxwaf_dsl::{RuleMode, RuleScope, RuleSpec, RuleTestCases};
use hxwaf_proxy::t1k::{
    serve_t1k_listener, MASK_FIRST, MASK_LAST, TAG_BODY, TAG_CONTEXT, TAG_EXTRA, TAG_EXTRA_BODY,
    TAG_EXTRA_HEADER, TAG_HEAD, TAG_RSP_BODY, TAG_RSP_HEAD, TAG_VERSION, TAG_WEB_LOG,
};
use hxwaf_proxy::SharedState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn encode_req_frames(chunks: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, (tag, payload)) in chunks.iter().enumerate() {
        let mut wire_tag = *tag;
        if idx == 0 {
            wire_tag |= MASK_FIRST;
        }
        if idx + 1 == chunks.len() {
            wire_tag |= MASK_LAST;
        }
        out.push(wire_tag);
        let len = u32::try_from(payload.len()).unwrap();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(payload);
    }
    out
}

async fn read_rsp_frames(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream
            .read_exact(&mut hdr)
            .await
            .expect("read t1k resp hdr");
        let raw_tag = hdr[0];
        let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream
                .read_exact(&mut payload)
                .await
                .expect("read t1k resp payload");
        }
        frames.push((raw_tag, payload));
        if (raw_tag & MASK_LAST) != 0 {
            break;
        }
    }
    frames
}

fn find_tag(frames: &[(u8, Vec<u8>)], base_tag: u8) -> Option<&[u8]> {
    let mask = !(MASK_FIRST | MASK_LAST);
    frames
        .iter()
        .find(|(t, _)| (*t & mask) == base_tag)
        .map(|(_, v)| v.as_slice())
}

#[tokio::test]
async fn mode_e_t1k_proto2_keepalive_workflow_anti_spoofing_and_body_cap() {
    let (priv_hex, pub_hex) = generate_ed25519_keypair().unwrap();
    let payload = PolicyPayload {
        rules: vec![RuleSpec {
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
                    r#"{"host":"api.example.com","method":"POST","uri":"/admin/users","headers":{"User-Agent":"sqlmap/1.8"}}"#
                        .to_string(),
                ],
                negative: vec![
                    r#"{"host":"api.example.com","method":"GET","uri":"/v1/echo","headers":{"User-Agent":"curl/8.5"}}"#
                        .to_string(),
                ],
            },
            canary_percent: 100,
            priority: 10,
            scope: RuleScope {
                host: Some("api.example.com".to_string()),
                path_prefix: Some("/admin".to_string()),
                methods: vec!["GET".to_string(), "POST".to_string()],
            },
        }],
    };
    let env = sign_bundle(1, 1, "0.5.0-dev", &payload, &priv_hex).unwrap();

    let cfg = ProxyConfig {
        listen: "127.0.0.1:0".to_string(),
        admin_listen: "127.0.0.1:0".to_string(),
        admin_auth_token: None,
        t1k_listen: Some("127.0.0.1:0".to_string()),
        tls: None,
        max_header_bytes: 65536,
        access_log_capacity: 256,
        access_log_path: None,
        global_fail_open: false,
        origin_cloaking: OriginCloakingConfig::default(),
        trusted_hops: Vec::new(),
        policy: PolicySyncConfig {
            bundle_path: None,
            lkg_bundle_path: None,
            public_key_hex: Some(pub_hex),
            emergency_list_path: None,
            poll_interval_ms: 5000,
            emergency_poll_interval_ms: 2000,
        },
        cluster_nodes: 1,
        rate_limit_max_keys: 256,
        rate_limits: vec![RateLimitRuleConfigEntry {
            id: "t1k-rl".to_string(),
            route_id: None,
            path_prefix: Some("/rl-test".to_string()),
            dimension: RateLimitDimensionConfig::ClientIp,
            requests_per_sec: 1,
            burst: 1,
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
            exemptions: Vec::new(),
        },
        routes: vec![RouteConfig {
            id: "api".to_string(),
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
                addr: "127.0.0.1:18080".to_string(),
                tls: false,
                sni: None,
                connect_timeout_ms: 1000,
                read_timeout_ms: 5000,
                idle_timeout_ms: 30000,
            }],
        }],
    };

    let state = SharedState::from_config(cfg).expect("build shared state");
    state
        .reload_policy_from_envelope(&env)
        .expect("load bundle");

    // Seed emergency ban for 203.0.113.55/32 to verify TAG_EXTRA RemoteAddr anti-spoofing.
    let emerg = EmergencyList {
        version: 1,
        updated_at_ms: 1_700_000_000_000,
        entries: vec![EmergencyEntry {
            cidr: "203.0.113.55/32".to_string(),
            action: EmergencyAction::Block,
            expires_at_ms: None,
            reason: "t1k-banned-ip".to_string(),
        }],
        signature: None,
    };
    let compiled_emerg =
        hxwaf_bundle::CompiledEmergencyList::compile(&emerg, &state.never_drop).unwrap();
    state.emergency_list.store(Arc::new(compiled_emerg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let t1k_addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = serve_t1k_listener(listener, srv_state, &mut shutdown_rx).await;
    });

    // Reuse a SINGLE keepalive TcpStream across all 7 protocol interactions.
    let mut stream = TcpStream::connect(t1k_addr).await.expect("connect t1k");

    // 1. Normal GET -> pass ('.'), MASK_FIRST on TAG_HEAD, LF-only headers.
    let req1 = encode_req_frames(&[
        (
            TAG_HEAD,
            b"GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: curl/8.5\r\n\r\n",
        ),
        (
            TAG_EXTRA,
            b"Scheme:http\nRemoteAddr:198.51.100.10\nServerName:api.example.com\nUUID:u1\n",
        ),
        (TAG_VERSION, b"Proto:2\n"),
    ]);
    stream.write_all(&req1).await.unwrap();
    let rsp1 = read_rsp_frames(&mut stream).await;
    assert_eq!(rsp1[0].0, MASK_FIRST | TAG_HEAD);
    assert_eq!(rsp1[0].1, b".");
    assert_ne!(rsp1.last().unwrap().0 & MASK_LAST, 0);
    let hdr1 = String::from_utf8_lossy(find_tag(&rsp1, TAG_EXTRA_HEADER).unwrap());
    assert!(!hdr1.contains('\r'));
    assert!(hdr1.contains("X-HXWAF-Decision:pass\n"));
    let ctx1 = find_tag(&rsp1, TAG_CONTEXT).unwrap().to_vec();

    // 2. Anti-spoofing: TAG_HEAD has spoofed X-Real-IP: 1.2.3.4, TAG_EXTRA has banned RemoteAddr.
    let req2 = encode_req_frames(&[
        (
            TAG_HEAD,
            b"GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nX-Real-IP: 1.2.3.4\r\n\r\n",
        ),
        (TAG_EXTRA, b"RemoteAddr:203.0.113.55\nUUID:u2\n"),
    ]);
    stream.write_all(&req2).await.unwrap();
    let rsp2 = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&rsp2, TAG_HEAD).unwrap(), b"?");
    assert_eq!(find_tag(&rsp2, TAG_BODY).unwrap(), b"403");

    // 3. DSL rule block (sqlmap on /admin/users).
    let req3 = encode_req_frames(&[
        (
            TAG_HEAD,
            b"POST /admin/users HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: sqlmap/1.8\r\n\r\n",
        ),
        (TAG_EXTRA, b"RemoteAddr:198.51.100.11\nUUID:u3\n"),
    ]);
    stream.write_all(&req3).await.unwrap();
    let rsp3 = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&rsp3, TAG_HEAD).unwrap(), b"?");
    assert_eq!(find_tag(&rsp3, TAG_BODY).unwrap(), b"403");
    let body3 = String::from_utf8_lossy(find_tag(&rsp3, TAG_EXTRA_BODY).unwrap());
    assert!(body3.contains("v02-admin-ua-block"));

    // 4. Semantic SQLi in TAG_BODY -> 403 block.
    let req4 = encode_req_frames(&[
        (
            TAG_HEAD,
            b"POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n",
        ),
        (TAG_BODY, br#"{"q":"1' UNION SELECT 1,2--"}"#),
        (TAG_EXTRA, b"RemoteAddr:198.51.100.12\nUUID:u4\n"),
    ]);
    stream.write_all(&req4).await.unwrap();
    let rsp4 = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&rsp4, TAG_HEAD).unwrap(), b"?");
    assert_eq!(find_tag(&rsp4, TAG_BODY).unwrap(), b"403");

    // 5. GCRA rate limit (/rl-test burst=1 -> second call returns 429 + Retry-After).
    let rl_req = encode_req_frames(&[
        (
            TAG_HEAD,
            b"GET /rl-test HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ),
        (TAG_EXTRA, b"RemoteAddr:198.51.100.13\nUUID:u5\n"),
    ]);
    stream.write_all(&rl_req).await.unwrap();
    let rl_rsp1 = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&rl_rsp1, TAG_HEAD).unwrap(), b".");

    stream.write_all(&rl_req).await.unwrap();
    let rl_rsp2 = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&rl_rsp2, TAG_HEAD).unwrap(), b"?");
    assert_eq!(find_tag(&rl_rsp2, TAG_BODY).unwrap(), b"429");
    let rl_hdrs = String::from_utf8_lossy(find_tag(&rl_rsp2, TAG_EXTRA_HEADER).unwrap());
    assert!(rl_hdrs.contains("Retry-After:"));

    // 6. Stage 1 response phase check on same keepalive connection -> pass ('.').
    let stage1 = encode_req_frames(&[
        (
            TAG_HEAD,
            b"GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ),
        (
            TAG_RSP_HEAD,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        ),
        (TAG_RSP_BODY, b"hello"),
        (TAG_CONTEXT, &ctx1),
        (TAG_WEB_LOG, b"StatusCode:200\n"),
    ]);
    stream.write_all(&stage1).await.unwrap();
    let stage1_rsp = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&stage1_rsp, TAG_HEAD).unwrap(), b".");

    // 7. Oversized TAG_BODY (> 2048 bytes) is safely drained so next keepalive request stays framed.
    let big_body = vec![b'a'; 8192];
    let big_req = encode_req_frames(&[
        (
            TAG_HEAD,
            b"POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n",
        ),
        (TAG_BODY, &big_body),
        (TAG_EXTRA, b"RemoteAddr:198.51.100.14\nUUID:u7\n"),
    ]);
    stream.write_all(&big_req).await.unwrap();
    let big_rsp = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&big_rsp, TAG_HEAD).unwrap(), b".");

    stream.write_all(&req1).await.unwrap();
    let after_big_rsp = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&after_big_rsp, TAG_HEAD).unwrap(), b".");

    // 8. Stage 0 request missing TAG_HEAD -> 400 block, stream remains alive for next request.
    let missing_head = encode_req_frames(&[(TAG_VERSION, b"Proto:2\n")]);
    stream.write_all(&missing_head).await.unwrap();
    let missing_head_rsp = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&missing_head_rsp, TAG_HEAD).unwrap(), b"?");
    assert_eq!(find_tag(&missing_head_rsp, TAG_BODY).unwrap(), b"400");

    // 9. Bracketed IPv6 RemoteAddr passes cleanly on same keepalive connection.
    let ipv6_req = encode_req_frames(&[
        (
            TAG_HEAD,
            b"GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ),
        (TAG_EXTRA, b"RemoteAddr:[2001:db8::1]\nUUID:u9\n"),
    ]);
    stream.write_all(&ipv6_req).await.unwrap();
    let ipv6_rsp = read_rsp_frames(&mut stream).await;
    assert_eq!(find_tag(&ipv6_rsp, TAG_HEAD).unwrap(), b".");

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;
}
