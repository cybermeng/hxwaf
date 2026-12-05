use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use pingora::prelude::*;
use pingora::services::background::GenBackgroundService;
use twaf_config::{
    OriginCloakingConfig, ProxyConfig, RouteConfig, TrustedHopProfile, UpstreamConfig,
};
use twaf_core::{BackendProfile, CompatProfile, OverloadLevel};
use twaf_proxy::{AdminBackgroundService, SharedState, TwafProxy};

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn spawn_mock_upstream(addr: String) {
    let listener = TcpListener::bind(&addr).expect("bind mock upstream");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || handle_mock_upstream(stream));
        }
    });
}

fn handle_mock_upstream(mut stream: TcpStream) {
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let raw = String::from_utf8_lossy(&buf[..n]);
    let mut lines = raw.split("\r\n");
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
    let body = serde_json::json!({
        "path": path,
        "headers": hdrs,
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
    let log_file = std::env::temp_dir().join(format!("twaf-e2e-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log_file);

    spawn_mock_upstream(upstream_addr.clone());

    let cfg = ProxyConfig {
        listen: proxy_addr.clone(),
        admin_listen: admin_addr.clone(),
        tls: None,
        max_header_bytes: 65536,
        access_log_capacity: 1024,
        access_log_path: Some(log_file.display().to_string()),
        global_fail_open: false,
        origin_cloaking: OriginCloakingConfig {
            enabled: true,
            // Intentionally leave 127.0.0.1 out to verify blocking on `cloaked.example.com`.
            allowed_cdn_cidrs: vec!["10.10.0.0/16".to_string()],
            never_drop_infrastructure_cidrs: vec![],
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
        routes: vec![
            RouteConfig {
                id: "open-strict".to_string(),
                host: "strict.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: false,
                compat_profile: CompatProfile::Strict,
                backend_profile: BackendProfile::NginxGo,
                sticky_cookie: None,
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
        .join(format!("twaf-e2e-{}.pid", std::process::id()))
        .display()
        .to_string();
    let upgrade_sock = std::env::temp_dir()
        .join(format!("twaf-e2e-{}.sock", std::process::id()))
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
            TwafProxy::new(Arc::clone(&state_for_server)),
        );
        proxy_service.add_tcp(&proxy_addr_srv);

        let admin_service = GenBackgroundService::new(
            "twaf-admin-test".to_string(),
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
        "twaf-proxy did not become ready in time: {last_diag}"
    );

    // 1. Normal forwarding: X-TWAF-Request-ID, traceparent preserved, right-to-left XFF, spoofed internal header stripped.
    let (status, resp_hdrs, body) = send_http_request(
        &proxy_addr,
        "GET /v1/echo HTTP/1.1\r\nHost: api.example.com\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-CDN-B-IP: 9.9.9.9\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.88, 10.20.1.2, 127.0.0.1\r\nX-TWAF-Internal-Auth: admin\r\nX_Legacy_Underscore: ok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(resp_hdrs.contains_key("x-twaf-request-id"));
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["headers"]["x-real-ip"], "198.51.100.88");
    assert_eq!(
        parsed["headers"]["traceparent"],
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    );
    assert!(parsed["headers"].get("x-twaf-internal-auth").is_none());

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
    assert!(resp_hdrs.contains_key("x-twaf-request-id"));

    // 4. Origin Cloaking blocks direct non-CDN peer on cloaked.example.com with JSON 403.
    let (status, resp_hdrs, body) = send_http_request(
        &proxy_addr,
        "GET /secret HTTP/1.1\r\nHost: cloaked.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
    assert!(resp_hdrs.contains_key("x-twaf-request-id"));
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
    assert!(metrics_text.contains("twaf_origin_cloaking_blocked_total 1"));
    assert!(metrics_text.contains("twaf_framing_rejected_total 1"));
    assert!(metrics_text.contains("twaf_overload_level 3"));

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

    // Give background access logger a moment to flush and verify non-empty JSON lines.
    thread::sleep(Duration::from_millis(50));
    let log_content = std::fs::read_to_string(&log_file).unwrap_or_default();
    assert!(log_content.contains("origin_cloaking_denied"));
    assert!(log_content.contains("global_fail_open"));
    let _ = std::fs::remove_file(&log_file);
}
