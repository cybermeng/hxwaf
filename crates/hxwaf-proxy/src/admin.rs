use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hxwaf_config::SemanticModeConfig;
use hxwaf_core::{Action, FailurePolicy};
use hxwaf_dsl::EvalContext;
use hxwaf_engine::SemanticRequestInput;
use hxwaf_normalize::{is_inspectable_content_type, validate_headers};
use hxwaf_ratelimit::RateLimitDecision;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::state::{AdmissionDecision, SharedState};

const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(2);

pub struct AdminBackgroundService {
    pub listen_addr: String,
    pub state: Arc<SharedState>,
}

#[async_trait]
impl BackgroundService for AdminBackgroundService {
    async fn start(&self, shutdown: ShutdownWatch) {
        if let Err(err) = serve_admin(&self.listen_addr, Arc::clone(&self.state), shutdown).await {
            eprintln!("admin service error on {}: {err}", self.listen_addr);
        }
    }
}

pub async fn serve_admin(
    listen_addr: &str,
    state: Arc<SharedState>,
    mut shutdown: ShutdownWatch,
) -> std::io::Result<()> {
    if let Ok(sa) = listen_addr.parse::<SocketAddr>() {
        if !sa.ip().is_loopback() {
            eprintln!(
                "warning: admin service listening on non-loopback address {listen_addr}; restrict access via network policy"
            );
        }
    }
    let listener = TcpListener::bind(listen_addr).await?;
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_admin_conn(stream, st).await;
                });
            }
        }
    }
    Ok(())
}

enum AdminReadOutcome {
    Empty,
    HeaderTooLarge,
    Request {
        head: String,
        body: Vec<u8>,
        body_truncated: bool,
    },
}

fn find_head_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((p, 4));
    }
    if let Some(p) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((p, 2));
    }
    None
}

async fn read_http_request(
    stream: &mut TcpStream,
    max_head_bytes: usize,
    max_body_bytes: usize,
) -> std::io::Result<AdminReadOutcome> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut sep: Option<(usize, usize)> = None;

    timeout(ADMIN_READ_TIMEOUT, async {
        loop {
            if let Some(found) = find_head_end(&buf) {
                sep = Some(found);
                break;
            }
            if buf.len() >= max_head_bytes {
                break;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "admin read timeout"))??;

    if buf.is_empty() {
        return Ok(AdminReadOutcome::Empty);
    }
    let Some((head_end, sep_len)) = sep.or_else(|| find_head_end(&buf)) else {
        return Ok(AdminReadOutcome::HeaderTooLarge);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let hdr_owned = parse_headers_owned(&head);
    let content_len = hdr_owned
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);

    let initial_body = &buf[head_end + sep_len..];
    let capture_cap = max_body_bytes.saturating_add(1);
    let mut body = Vec::with_capacity(content_len.min(capture_cap));
    let initial_take = initial_body.len().min(capture_cap);
    body.extend_from_slice(&initial_body[..initial_take]);

    let target_len = content_len.min(capture_cap);
    if body.len() < target_len {
        let _ = timeout(ADMIN_READ_TIMEOUT, async {
            while body.len() < target_len {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                let rem = target_len - body.len();
                body.extend_from_slice(&chunk[..n.min(rem)]);
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
    }

    let body_truncated = content_len > max_body_bytes || body.len() > max_body_bytes;
    if body.len() > max_body_bytes {
        body.truncate(max_body_bytes);
    }

    Ok(AdminReadOutcome::Request {
        head,
        body,
        body_truncated,
    })
}

fn get_query_param(query: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(&prefix))
        .map(percent_decode_query_val)
}

fn percent_decode_query_val(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_enabled_flag(query: &str) -> Option<bool> {
    get_query_param(query, "enabled").and_then(|v| v.parse::<bool>().ok())
}

fn parse_headers_owned(raw_req: &str) -> Vec<(String, String)> {
    let mut hdrs = Vec::new();
    for line in raw_req.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            hdrs.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    hdrs
}

fn resolve_mode_e_client_ip(state: &SharedState, headers: &[(&str, &str)]) -> IpAddr {
    // Prefer unambiguous X-Real-IP injected by trusted fronting gateway (Nginx auth_request / Envoy ext_authz).
    let real_ips: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-real-ip"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
        .collect();
    if let Some(&first) = real_ips.first() {
        if real_ips.iter().all(|v| *v == first) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return hxwaf_config::normalize_ip(ip);
            }
        }
    }

    // Fallback: combine all X-Forwarded-For lines in order and walk right-to-left (never trust leftmost spoofable IP).
    let xff_vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| *v)
        .collect();
    if !xff_vals.is_empty() {
        let combined = xff_vals.join(", ");
        let mut fallback = None;
        for part in combined.rsplit(',') {
            let Ok(ip) = part.trim().parse::<IpAddr>() else {
                break;
            };
            let norm = hxwaf_config::normalize_ip(ip);
            if state.trusted_hops.match_peer(norm).is_none() {
                return norm;
            }
            fallback = Some(norm);
        }
        if let Some(ip) = fallback {
            return ip;
        }
    }

    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

pub(crate) fn sanitize_header_value(val: &str) -> String {
    val.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn find_header_ci<'a>(headers: &'a [(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

fn bearer_token_matches(headers: &[(&str, &str)], expected: &str) -> bool {
    let Some(auth) = find_header_ci(headers, "authorization") else {
        return false;
    };
    let trimmed = auth.trim();
    let Some(token) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq_bytes(token.trim().as_bytes(), expected.as_bytes())
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) struct AdminResponse {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    pub(crate) body: String,
    pub(crate) extra_headers: Vec<(String, String)>,
}

impl AdminResponse {
    fn plain(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }

    pub(crate) fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }
}

pub(crate) fn handle_mode_e_authz(
    state: &SharedState,
    headers: &[(&str, &str)],
    body: &[u8],
    body_truncated: bool,
    fallback_uri: &str,
) -> AdminResponse {
    let req_id = state.next_request_id();
    if state.is_fail_open() {
        let mut resp = AdminResponse::json(
            200,
            serde_json::json!({"decision":"pass","fail_open":true,"request_id":req_id}).to_string(),
        );
        resp.extra_headers
            .push(("X-HXWAF-Decision".into(), "fail_open".into()));
        resp.extra_headers
            .push(("X-HXWAF-Request-ID".into(), req_id));
        return resp;
    }

    let client_ip = resolve_mode_e_client_ip(state, headers);
    let host = find_header_ci(headers, "x-original-host")
        .or_else(|| find_header_ci(headers, "host"))
        .unwrap_or("");
    let uri = find_header_ci(headers, "x-original-uri").unwrap_or(fallback_uri);
    let method = find_header_ci(headers, "x-original-method").unwrap_or("GET");
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let route = state.config.resolve_route(host, path);
    let route_id = route.map(|r| r.id.as_str());
    let compat_profile = route.map(|r| r.compat_profile).unwrap_or_default();
    let backend_profile = route.map(|r| r.backend_profile).unwrap_or_default();
    let failure_policy = route.map(|r| r.failure_policy).unwrap_or_default();
    let semantic_mode = route.and_then(|r| r.semantic_mode);
    let paranoia_level = route.and_then(|r| r.paranoia_level);
    let max_body_inspect = route
        .and_then(|r| r.max_body_inspect_bytes)
        .unwrap_or(state.config.semantic.max_body_inspect_bytes)
        .max(1024);

    if let Err(err) = validate_headers(headers, compat_profile) {
        let reason = format!("framing_rejected: {err}");
        state
            .metrics
            .framing_rejected
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut resp = AdminResponse::json(
            400,
            serde_json::json!({"decision":"block","reason":reason,"request_id":req_id}).to_string(),
        );
        resp.extra_headers
            .push(("X-HXWAF-Decision".into(), "block".into()));
        resp.extra_headers
            .push(("X-HXWAF-Request-ID".into(), req_id));
        return resp;
    }

    let effective_sem_mode = state.semantic_engine.effective_mode(semantic_mode);
    if effective_sem_mode == SemanticModeConfig::Enforce
        || failure_policy == FailurePolicy::FailClosed
    {
        if let Some(ce) = find_header_ci(headers, "content-encoding") {
            let trimmed = ce.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
                state
                    .metrics
                    .framing_rejected
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut resp = AdminResponse::json(
                    415,
                    serde_json::json!({"decision":"block","reason":"unsupported_content_encoding","request_id":req_id}).to_string(),
                );
                resp.extra_headers
                    .push(("X-HXWAF-Decision".into(), "block".into()));
                resp.extra_headers
                    .push(("X-HXWAF-Request-ID".into(), req_id));
                return resp;
            }
        }
    }

    let mut shadow_ratelimit_rule: Option<String> = None;
    match state.check_rate_limit(route_id, client_ip, path, headers) {
        RateLimitDecision::Allowed => {}
        RateLimitDecision::ShadowLimited { rule_id, .. } => {
            shadow_ratelimit_rule = Some(format!("ratelimit:{rule_id}"));
        }
        RateLimitDecision::Blocked {
            rule_id,
            retry_after_secs,
            from_hot_sync,
        } => {
            let reason = if from_hot_sync {
                format!("ratelimit_hotkey_blocked:{rule_id}")
            } else {
                format!("ratelimit_blocked:{rule_id}")
            };
            let rl_tag = format!("ratelimit:{rule_id}");
            let mut resp = AdminResponse::json(
                429,
                serde_json::json!({
                    "decision": "block",
                    "reason": reason,
                    "matched_rules": [&rl_tag],
                    "retry_after_secs": retry_after_secs,
                    "request_id": req_id,
                })
                .to_string(),
            );
            resp.extra_headers
                .push(("X-HXWAF-Decision".into(), "block".into()));
            resp.extra_headers
                .push(("X-HXWAF-Matched-Rules".into(), rl_tag));
            resp.extra_headers
                .push(("Retry-After".into(), retry_after_secs.to_string()));
            resp.extra_headers
                .push(("X-HXWAF-Request-ID".into(), req_id));
            return resp;
        }
    }

    let eval_ctx = EvalContext {
        request_id: &req_id,
        client_ip,
        peer_ip: client_ip,
        host,
        method,
        uri,
        path,
        query,
        headers,
    };

    let mut overload_recorded = false;
    let mut shadow_recorded = false;
    match state.evaluate_admission_with_policy(&eval_ctx, failure_policy, &mut overload_recorded) {
        AdmissionDecision::Allow {
            policy_version,
            rule_id,
        } => {
            let mut resp = AdminResponse::json(
                200,
                serde_json::json!({
                    "decision": "allow",
                    "rule_id": rule_id,
                    "policy_version": policy_version,
                    "request_id": req_id,
                })
                .to_string(),
            );
            resp.extra_headers
                .push(("X-HXWAF-Decision".into(), "allow".into()));
            resp.extra_headers
                .push(("X-HXWAF-Matched-Rules".into(), rule_id));
            resp.extra_headers
                .push(("X-HXWAF-Policy-Version".into(), policy_version.to_string()));
            resp.extra_headers
                .push(("X-HXWAF-Request-ID".into(), req_id));
            resp
        }
        AdmissionDecision::Block {
            policy_version,
            reason,
            matched_rules,
            ..
        } => {
            let mut resp = AdminResponse::json(
                403,
                serde_json::json!({
                    "decision": "block",
                    "reason": reason,
                    "matched_rules": matched_rules,
                    "policy_version": policy_version,
                    "request_id": req_id,
                })
                .to_string(),
            );
            resp.extra_headers
                .push(("X-HXWAF-Decision".into(), "block".into()));
            resp.extra_headers
                .push(("X-HXWAF-Matched-Rules".into(), matched_rules.join(",")));
            resp.extra_headers
                .push(("X-HXWAF-Policy-Version".into(), policy_version.to_string()));
            resp.extra_headers
                .push(("X-HXWAF-Request-ID".into(), req_id));
            resp
        }
        AdmissionDecision::Pass {
            policy_version,
            mut matched_rules,
            shadow_hit,
        } => {
            if let Some(rl_rule) = shadow_ratelimit_rule {
                matched_rules.push(rl_rule);
            }
            let mut sem_score = 0u32;
            if let Some(sem_eval) = state.evaluate_semantic_with_flags(
                &SemanticRequestInput {
                    route_id,
                    path,
                    raw_query: query,
                    headers,
                    content_type: None,
                    body: &[],
                    backend_profile,
                    compat_profile,
                    failure_policy,
                    mode_override: semantic_mode,
                    paranoia_override: paranoia_level,
                    max_body_override: Some(max_body_inspect),
                    body_truncated: false,
                    initial_score: 0,
                    skip_path_and_headers: false,
                },
                false,
                &mut overload_recorded,
                &mut shadow_recorded,
            ) {
                sem_score = sem_eval.decision.total_score;
                if sem_eval.decision.action == Action::Block {
                    for src in &sem_eval.matched_sources {
                        if !matched_rules.contains(src) {
                            matched_rules.push(src.clone());
                        }
                    }
                    if !sem_eval.decision.shadow_only {
                        let reason =
                            format!("semantic_blocked:{}", sem_eval.matched_sources.join(","));
                        let mut resp = AdminResponse::json(
                            403,
                            serde_json::json!({
                                "decision": "block",
                                "reason": reason,
                                "matched_rules": matched_rules,
                                "policy_version": policy_version,
                                "request_id": req_id,
                            })
                            .to_string(),
                        );
                        resp.extra_headers
                            .push(("X-HXWAF-Decision".into(), "block".into()));
                        resp.extra_headers
                            .push(("X-HXWAF-Matched-Rules".into(), matched_rules.join(",")));
                        resp.extra_headers
                            .push(("X-HXWAF-Policy-Version".into(), policy_version.to_string()));
                        resp.extra_headers
                            .push(("X-HXWAF-Request-ID".into(), req_id));
                        return resp;
                    }
                }
            }

            let ct = find_header_ci(headers, "content-type").unwrap_or("");
            if !body.is_empty() && is_inspectable_content_type(ct) {
                let body_slice = &body[..body.len().min(max_body_inspect)];
                if let Some(sem_eval) = state.evaluate_semantic_with_flags(
                    &SemanticRequestInput {
                        route_id,
                        path,
                        raw_query: "",
                        headers: &[],
                        content_type: if ct.is_empty() { None } else { Some(ct) },
                        body: body_slice,
                        backend_profile,
                        compat_profile,
                        failure_policy,
                        mode_override: semantic_mode,
                        paranoia_override: paranoia_level,
                        max_body_override: Some(max_body_inspect),
                        body_truncated: body_truncated || body.len() > max_body_inspect,
                        initial_score: sem_score,
                        skip_path_and_headers: true,
                    },
                    true,
                    &mut overload_recorded,
                    &mut shadow_recorded,
                ) {
                    if sem_eval.decision.action == Action::Block {
                        for src in &sem_eval.matched_sources {
                            if !matched_rules.contains(src) {
                                matched_rules.push(src.clone());
                            }
                        }
                        if !sem_eval.decision.shadow_only {
                            let reason = format!(
                                "semantic_body_blocked:{}",
                                sem_eval.matched_sources.join(",")
                            );
                            let mut resp = AdminResponse::json(
                                403,
                                serde_json::json!({
                                    "decision": "block",
                                    "reason": reason,
                                    "matched_rules": matched_rules,
                                    "policy_version": policy_version,
                                    "request_id": req_id,
                                })
                                .to_string(),
                            );
                            resp.extra_headers
                                .push(("X-HXWAF-Decision".into(), "block".into()));
                            resp.extra_headers
                                .push(("X-HXWAF-Matched-Rules".into(), matched_rules.join(",")));
                            resp.extra_headers.push((
                                "X-HXWAF-Policy-Version".into(),
                                policy_version.to_string(),
                            ));
                            resp.extra_headers
                                .push(("X-HXWAF-Request-ID".into(), req_id));
                            return resp;
                        }
                    }
                }
            }

            let decision_str = if shadow_hit {
                "shadow_block"
            } else if matched_rules.iter().any(|r| r.starts_with("ratelimit:")) {
                "shadow_ratelimit"
            } else if matched_rules.iter().any(|r| r.starts_with("semantic:")) {
                "shadow_semantic"
            } else {
                "pass"
            };
            let mut resp = AdminResponse::json(
                200,
                serde_json::json!({
                    "decision": decision_str,
                    "matched_rules": matched_rules,
                    "policy_version": policy_version,
                    "request_id": req_id,
                })
                .to_string(),
            );
            resp.extra_headers
                .push(("X-HXWAF-Decision".into(), decision_str.into()));
            resp.extra_headers
                .push(("X-HXWAF-Matched-Rules".into(), matched_rules.join(",")));
            resp.extra_headers
                .push(("X-HXWAF-Policy-Version".into(), policy_version.to_string()));
            resp.extra_headers
                .push(("X-HXWAF-Request-ID".into(), req_id));
            resp
        }
    }
}

async fn handle_admin_conn(mut stream: TcpStream, state: Arc<SharedState>) -> std::io::Result<()> {
    let max_head = state.config.max_header_bytes.max(16 * 1024);
    let max_body = state.config.semantic.max_body_inspect_bytes.max(1024);
    let (req, body, body_truncated) =
        match read_http_request(&mut stream, max_head, max_body).await? {
            AdminReadOutcome::Empty => return Ok(()),
            AdminReadOutcome::HeaderTooLarge => {
                return write_admin_response(
                    &mut stream,
                    AdminResponse::json(431, r#"{"error":"request header fields too large"}"#),
                )
                .await;
            }
            AdminReadOutcome::Request {
                head,
                body,
                body_truncated,
            } => (head, body, body_truncated),
        };
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    if path.starts_with("/admin/") || path == "/authz" {
        if let Some(expected_token) = state
            .config
            .admin_auth_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let hdr_owned = parse_headers_owned(&req);
            let hdr_refs: Vec<(&str, &str)> = hdr_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if !bearer_token_matches(&hdr_refs, expected_token) {
                return write_admin_response(
                    &mut stream,
                    AdminResponse::json(401, r#"{"error":"unauthorized"}"#),
                )
                .await;
            }
        }
    }

    let response = match (method, path) {
        ("GET", "/livez") => {
            let health = state.health_state();
            if health.is_live() {
                AdminResponse::plain(200, "ok\n")
            } else {
                AdminResponse::plain(503, "not live\n")
            }
        }
        ("GET", "/readyz") => {
            let health = state.health_state();
            if health.is_ready() {
                AdminResponse::plain(200, "ready\n")
            } else {
                AdminResponse::plain(503, "not ready\n")
            }
        }
        ("GET", "/metrics") => AdminResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4",
            body: state.metrics.render_prometheus(),
            extra_headers: Vec::new(),
        },
        ("GET", "/admin/status") => {
            let health = state.health_state();
            let active_pol = state.active_policy.load();
            let em_list = state.emergency_list.load();
            let json = serde_json::json!({
                "service": "hxwaf-proxy",
                "version": env!("CARGO_PKG_VERSION"),
                "runtime_profile": state.runtime_profile,
                "fail_open": state.is_fail_open(),
                "draining": health.draining,
                "overload_level": health.overload_level,
                "livez": health.is_live(),
                "readyz": health.is_ready(),
                "policy_version": active_pol.version,
                "policy_rule_count": active_pol.rules.len(),
                "emergency_list_version": em_list.version,
                "emergency_entry_count": em_list.entry_count(),
                "ratelimit_rules": state.rate_limiter.rule_count(),
                "ratelimit_tracked_keys": state.rate_limiter.tracked_keys(),
                "semantic_enabled": state.config.semantic.enabled,
                "semantic_mode": state.config.semantic.mode,
                "semantic_paranoia_level": state.semantic_engine.paranoia_level(),
                "semantic_anomaly_threshold": state.semantic_engine.anomaly_threshold(),
            });
            AdminResponse::json(200, json.to_string())
        }
        ("POST", "/admin/overload") => {
            let Some(cpu_pct) =
                get_query_param(query, "cpu_pct").and_then(|v| v.parse::<u8>().ok())
            else {
                return write_admin_response(
                    &mut stream,
                    AdminResponse::json(400, r#"{"error":"missing or invalid cpu_pct (0..=100)"}"#),
                )
                .await;
            };
            let clamped = cpu_pct.min(100);
            let level = state.update_overload_cpu_manual(clamped);
            let health = state.health_state();
            let json = serde_json::json!({
                "cpu_pct": clamped,
                "overload_level": level,
                "readyz": health.is_ready(),
            });
            AdminResponse::json(200, json.to_string())
        }
        ("POST", "/admin/fail-open") => match parse_enabled_flag(query) {
            Some(flag) => {
                state.set_fail_open(flag);
                let json = serde_json::json!({
                    "fail_open": state.is_fail_open(),
                });
                AdminResponse::json(200, json.to_string())
            }
            None => AdminResponse::json(
                400,
                r#"{"error":"missing or invalid enabled=true|false query param"}"#,
            ),
        },
        ("POST", "/admin/drain") => match parse_enabled_flag(query) {
            Some(flag) => {
                state.set_draining(flag);
                let health = state.health_state();
                let json = serde_json::json!({
                    "draining": health.draining,
                    "readyz": health.is_ready(),
                });
                AdminResponse::json(200, json.to_string())
            }
            None => AdminResponse::json(
                400,
                r#"{"error":"missing or invalid enabled=true|false query param"}"#,
            ),
        },
        ("POST", "/admin/policy/reload") => match state.reload_policy_from_source().await {
            Ok(changed) => {
                let active_pol = state.active_policy.load();
                let json = serde_json::json!({
                    "updated": changed,
                    "policy_version": active_pol.version,
                    "policy_rule_count": active_pol.rules.len(),
                });
                AdminResponse::json(200, json.to_string())
            }
            Err(err) => {
                let active_pol = state.active_policy.load();
                let json = serde_json::json!({
                    "error": err,
                    "active_policy_version": active_pol.version,
                });
                AdminResponse::json(400, json.to_string())
            }
        },
        ("POST", "/admin/emergency/ban") => {
            let Some(cidr) = get_query_param(query, "cidr").filter(|s| !s.trim().is_empty()) else {
                return write_admin_response(
                    &mut stream,
                    AdminResponse::json(400, r#"{"error":"missing cidr query param"}"#),
                )
                .await;
            };
            let ttl_secs = get_query_param(query, "ttl")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(300);
            let reason =
                get_query_param(query, "reason").unwrap_or_else(|| "operator-ban".to_string());
            match state.apply_emergency_ban(&cidr, ttl_secs, reason) {
                Ok(ver) => {
                    let json = serde_json::json!({
                        "emergency_list_version": ver,
                        "cidr": cidr,
                        "ttl_secs": ttl_secs,
                    });
                    AdminResponse::json(200, json.to_string())
                }
                Err(err) => {
                    AdminResponse::json(400, serde_json::json!({ "error": err }).to_string())
                }
            }
        }
        ("POST", "/admin/emergency/clear") => {
            state.clear_emergency_bans();
            AdminResponse::json(200, r#"{"cleared":true}"#)
        }
        (_, "/authz") => {
            let hdr_owned = parse_headers_owned(&req);
            let hdr_refs: Vec<(&str, &str)> = hdr_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            handle_mode_e_authz(&state, &hdr_refs, &body, body_truncated, "/")
        }
        _ => AdminResponse::plain(404, "not found\n"),
    };

    write_admin_response(&mut stream, response).await
}

async fn write_admin_response(
    stream: &mut TcpStream,
    response: AdminResponse,
) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    for (k, v) in response.extra_headers {
        head.push_str(&format!(
            "{}: {}\r\n",
            sanitize_header_value(&k),
            sanitize_header_value(&v)
        ));
    }
    head.push_str("\r\n");
    head.push_str(&response.body);
    stream.write_all(head.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}
