use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use hxwaf_config::{sni_hostname, SemanticModeConfig, UpstreamConfig};
use hxwaf_core::{Action, BackendProfile, CompatProfile, FailurePolicy};
use hxwaf_dsl::EvalContext;
use hxwaf_engine::SemanticRequestInput;
use hxwaf_normalize::{
    is_inspectable_content_type, is_untrusted_internal_header, validate_header_limits,
    validate_headers,
};
use hxwaf_ratelimit::RateLimitDecision;
use hxwaf_telemetry::AccessLogRecord;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::proxy::{ProxyHttp, Session};

use crate::state::{now_millis, AdmissionDecision, SharedState};

pub struct HxwafProxy {
    pub state: Arc<SharedState>,
}

pub struct RequestCtx {
    pub started_at: Instant,
    pub request_id: String,
    pub traceparent: Option<String>,
    pub peer_ip: String,
    pub client_ip: String,
    pub cdn_vendor: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    pub route_id: Option<String>,
    pub upstream: Option<UpstreamConfig>,
    pub sticky_key: Option<String>,
    pub action: &'static str,
    pub reason: String,
    pub fail_open_used: bool,
    pub is_sse: bool,
    pub policy_version: u64,
    pub matched_rules: Vec<String>,
    pub backend_profile: BackendProfile,
    pub compat_profile: CompatProfile,
    pub failure_policy: FailurePolicy,
    pub semantic_mode: Option<SemanticModeConfig>,
    pub paranoia_level: Option<u8>,
    pub max_body_inspect_bytes: usize,
    pub content_type: String,
    pub json_mode: bool,
    pub allow_bypass: bool,
    pub body_inspect_buf: Vec<u8>,
    pub body_truncated: bool,
    pub body_inspected: bool,
    pub semantic_score: u32,
    pub overload_skip_recorded: bool,
    pub semantic_shadow_recorded: bool,
}

impl HxwafProxy {
    pub fn new(state: Arc<SharedState>) -> Self {
        Self { state }
    }
}

fn extract_peer_ip(session: &Session) -> IpAddr {
    session
        .client_addr()
        .and_then(|sa| sa.as_inet())
        .map(|inet| inet.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn extract_host(req: &RequestHeader) -> String {
    if let Some(h) = req.headers.get("host").and_then(|v| v.to_str().ok()) {
        if !h.trim().is_empty() {
            return h.to_string();
        }
    }
    req.uri
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_default()
}

fn prefers_json(req: &RequestHeader) -> bool {
    let accept_json = req
        .headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"));
    let ct_json = req
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json"));
    accept_json || ct_json
}

fn extract_cookie_value(req: &RequestHeader, cookie_name: &str) -> Option<String> {
    let raw = req.headers.get("cookie")?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == cookie_name && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

async fn resolve_upstream_addr(addr: &str) -> Result<SocketAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    tokio::net::lookup_host(addr)
        .await
        .map_err(|e| {
            Error::because(
                ErrorType::ConnectError,
                format!("failed to resolve upstream '{addr}'"),
                e,
            )
        })?
        .next()
        .ok_or_else(|| {
            Error::explain(
                ErrorType::ConnectError,
                format!("upstream '{addr}' resolved to zero addresses"),
            )
        })
}

async fn send_early_response_with_headers(
    session: &mut Session,
    status: u16,
    request_id: &str,
    json_mode: bool,
    reason: &str,
    extra_headers: &[(&str, &str)],
) -> Result<()> {
    let (content_type, body) = if json_mode {
        let payload = serde_json::json!({
            "error": reason,
            "status": status,
            "request_id": request_id,
        });
        ("application/json", Bytes::from(payload.to_string()))
    } else {
        (
            "text/plain; charset=utf-8",
            Bytes::from(format!(
                "Request blocked ({status}: {reason}) Request-ID: {request_id}\n"
            )),
        )
    };

    let mut resp = ResponseHeader::build(status, None)?;
    resp.insert_header("Content-Type", content_type)?;
    resp.insert_header("Content-Length", body.len().to_string())?;
    resp.insert_header("X-HXWAF-Request-ID", request_id)?;
    for &(k, v) in extra_headers {
        resp.insert_header(k.to_string(), v)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await?;
    Ok(())
}

async fn send_early_response(
    session: &mut Session,
    status: u16,
    request_id: &str,
    json_mode: bool,
    reason: &str,
) -> Result<()> {
    send_early_response_with_headers(session, status, request_id, json_mode, reason, &[]).await
}

#[async_trait]
impl ProxyHttp for HxwafProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            started_at: Instant::now(),
            request_id: self.state.next_request_id(),
            traceparent: None,
            peer_ip: String::new(),
            client_ip: String::new(),
            cdn_vendor: None,
            host: String::new(),
            method: String::new(),
            path: String::new(),
            route_id: None,
            upstream: None,
            sticky_key: None,
            action: "pass",
            reason: "ok".to_string(),
            fail_open_used: false,
            is_sse: false,
            policy_version: 0,
            matched_rules: Vec::new(),
            backend_profile: BackendProfile::NginxGo,
            compat_profile: CompatProfile::Balanced,
            failure_policy: FailurePolicy::FailOpen,
            semantic_mode: None,
            paranoia_level: None,
            max_body_inspect_bytes: 128 * 1024,
            content_type: String::new(),
            json_mode: false,
            allow_bypass: false,
            body_inspect_buf: Vec::new(),
            body_truncated: false,
            body_inspected: false,
            semantic_score: 0,
            overload_skip_recorded: false,
            semantic_shadow_recorded: false,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let p2_start = Instant::now();
        let peer_ip = extract_peer_ip(session);
        let req = session.req_header();

        ctx.peer_ip = peer_ip.to_string();
        ctx.host = extract_host(req);
        ctx.method = req.method.as_str().to_string();
        ctx.path = req.uri.path().to_string();
        ctx.traceparent = req
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let json_mode = prefers_json(req);

        let Some(route) = self.state.config.resolve_route(&ctx.host, &ctx.path) else {
            ctx.action = "block";
            ctx.reason = "route_not_found".to_string();
            send_early_response(session, 404, &ctx.request_id, json_mode, "route_not_found")
                .await?;
            return Ok(true);
        };
        ctx.route_id = Some(route.id.clone());
        ctx.backend_profile = route.backend_profile;
        ctx.compat_profile = route.compat_profile;
        ctx.failure_policy = route.failure_policy;
        ctx.semantic_mode = route.semantic_mode;
        ctx.paranoia_level = route.paranoia_level;
        ctx.max_body_inspect_bytes = route
            .max_body_inspect_bytes
            .unwrap_or(self.state.config.semantic.max_body_inspect_bytes)
            .max(1024);
        ctx.content_type = req
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        ctx.json_mode = json_mode;

        let sticky_cookie_name = route.sticky_cookie.clone();
        let require_cdn_origin = route.require_cdn_origin;

        let header_pairs: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let header_refs: Vec<(&str, &str)> = header_pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let resolution = self
            .state
            .trusted_hops
            .extract_client_ip(peer_ip, &header_refs);
        ctx.client_ip = resolution.client_ip.to_string();
        ctx.cdn_vendor = resolution.cdn_vendor.clone();
        if self.state.config.counter_sync.enabled {
            self.state
                .counter_reporter
                .record("client_ip", &ctx.client_ip, 1);
        }

        if let Some(cookie_name) = sticky_cookie_name.as_deref() {
            ctx.sticky_key =
                extract_cookie_value(req, cookie_name).or_else(|| Some(ctx.client_ip.clone()));
        }

        let upstream_idx = self
            .state
            .select_upstream_index(route, ctx.sticky_key.as_deref());
        ctx.upstream = route.upstreams.get(upstream_idx).cloned();

        if self.state.is_fail_open() {
            ctx.action = "fail_open";
            ctx.reason = "global_fail_open".to_string();
            ctx.fail_open_used = true;
            self.state
                .metrics
                .p2_headers_latency
                .observe(p2_start.elapsed());
            return Ok(false);
        }

        if require_cdn_origin
            && self.state.config.origin_cloaking.enabled
            && !self.state.origin_cloaking.is_allowed(peer_ip)
        {
            ctx.action = "block";
            ctx.reason = "origin_cloaking_denied".to_string();
            self.state
                .metrics
                .origin_cloaking_blocked
                .fetch_add(1, Ordering::Relaxed);
            self.state
                .metrics
                .p2_headers_latency
                .observe(p2_start.elapsed());
            send_early_response(
                session,
                403,
                &ctx.request_id,
                json_mode,
                "origin_cloaking_denied",
            )
            .await?;
            return Ok(true);
        }

        if let Err(err) = validate_headers(&header_refs, ctx.compat_profile)
            .and_then(|()| validate_header_limits(&header_refs, self.state.config.max_header_bytes))
        {
            ctx.action = "block";
            ctx.reason = format!("framing_rejected: {err}");
            self.state
                .metrics
                .framing_rejected
                .fetch_add(1, Ordering::Relaxed);
            self.state
                .metrics
                .p2_headers_latency
                .observe(p2_start.elapsed());
            send_early_response(
                session,
                400,
                &ctx.request_id,
                json_mode,
                "invalid_http_framing",
            )
            .await?;
            return Ok(true);
        }

        let effective_sem_mode = self.state.semantic_engine.effective_mode(ctx.semantic_mode);
        if effective_sem_mode == SemanticModeConfig::Enforce
            || ctx.failure_policy == FailurePolicy::FailClosed
        {
            if let Some((_, ce_val)) = header_refs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            {
                let ce_trimmed = ce_val.trim();
                if !ce_trimmed.is_empty() && !ce_trimmed.eq_ignore_ascii_case("identity") {
                    self.state
                        .metrics
                        .framing_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    self.state
                        .metrics
                        .p2_headers_latency
                        .observe(p2_start.elapsed());
                    send_early_response(
                        session,
                        415,
                        &ctx.request_id,
                        json_mode,
                        "unsupported_content_encoding",
                    )
                    .await?;
                    ctx.action = "block";
                    ctx.reason = "unsupported_content_encoding".to_string();
                    return Ok(true);
                }
            }
        }

        self.state
            .metrics
            .p2_headers_latency
            .observe(p2_start.elapsed());

        match self.state.check_rate_limit(
            ctx.route_id.as_deref(),
            resolution.client_ip,
            &ctx.path,
            &header_refs,
        ) {
            RateLimitDecision::Allowed => {}
            RateLimitDecision::ShadowLimited { rule_id, .. } => {
                ctx.matched_rules.push(format!("ratelimit:{rule_id}"));
                ctx.action = "shadow_ratelimit";
                ctx.reason = format!("ratelimit_shadow:{rule_id}");
            }
            RateLimitDecision::Blocked {
                rule_id,
                retry_after_secs,
                from_hot_sync,
            } => {
                ctx.matched_rules.push(format!("ratelimit:{rule_id}"));
                ctx.action = "block";
                ctx.reason = if from_hot_sync {
                    format!("ratelimit_hotkey_blocked:{rule_id}")
                } else {
                    format!("ratelimit_blocked:{rule_id}")
                };
                let retry_str = retry_after_secs.to_string();
                send_early_response_with_headers(
                    session,
                    429,
                    &ctx.request_id,
                    json_mode,
                    &ctx.reason,
                    &[("Retry-After", &retry_str)],
                )
                .await?;
                return Ok(true);
            }
        }

        let raw_uri = req
            .uri
            .path_and_query()
            .map_or(ctx.path.as_str(), |pq| pq.as_str());
        let query_str = req.uri.query().unwrap_or("");
        let eval_ctx = EvalContext {
            request_id: &ctx.request_id,
            client_ip: resolution.client_ip,
            peer_ip: resolution.peer_ip,
            host: &ctx.host,
            method: &ctx.method,
            uri: raw_uri,
            path: &ctx.path,
            query: query_str,
            headers: &header_refs,
        };

        match self.state.evaluate_admission_with_policy(
            &eval_ctx,
            ctx.failure_policy,
            &mut ctx.overload_skip_recorded,
        ) {
            AdmissionDecision::Allow {
                policy_version,
                rule_id,
            } => {
                ctx.policy_version = policy_version;
                ctx.matched_rules.push(rule_id.clone());
                ctx.action = "allow";
                ctx.reason = format!("allow:{rule_id}");
                ctx.allow_bypass = true;
                Ok(false)
            }
            AdmissionDecision::Block {
                policy_version,
                reason,
                matched_rules,
                ..
            } => {
                ctx.policy_version = policy_version;
                ctx.matched_rules.extend(matched_rules);
                send_early_response(session, 403, &ctx.request_id, json_mode, &reason).await?;
                ctx.action = "block";
                ctx.reason = reason.clone();
                Ok(true)
            }
            AdmissionDecision::Pass {
                policy_version,
                matched_rules,
                shadow_hit,
            } => {
                ctx.policy_version = policy_version;
                ctx.matched_rules.extend(matched_rules);
                if shadow_hit {
                    ctx.action = "shadow_block";
                    ctx.reason = "shadow_matched".to_string();
                }

                if let Some(sem_eval) = self.state.evaluate_semantic_with_flags(
                    &SemanticRequestInput {
                        route_id: ctx.route_id.as_deref(),
                        path: &ctx.path,
                        raw_query: query_str,
                        headers: &header_refs,
                        content_type: None,
                        body: &[],
                        backend_profile: ctx.backend_profile,
                        compat_profile: ctx.compat_profile,
                        failure_policy: ctx.failure_policy,
                        mode_override: ctx.semantic_mode,
                        paranoia_override: ctx.paranoia_level,
                        max_body_override: Some(ctx.max_body_inspect_bytes),
                        body_truncated: false,
                        initial_score: 0,
                        skip_path_and_headers: false,
                    },
                    false,
                    &mut ctx.overload_skip_recorded,
                    &mut ctx.semantic_shadow_recorded,
                ) {
                    ctx.semantic_score = sem_eval.decision.total_score;
                    if sem_eval.decision.action == Action::Block {
                        for src in &sem_eval.matched_sources {
                            if !ctx.matched_rules.contains(src) {
                                ctx.matched_rules.push(src.clone());
                            }
                        }
                        if !sem_eval.decision.shadow_only {
                            let reason =
                                format!("semantic_blocked:{}", sem_eval.matched_sources.join(","));
                            send_early_response(session, 403, &ctx.request_id, json_mode, &reason)
                                .await?;
                            ctx.action = "block";
                            ctx.reason = reason;
                            return Ok(true);
                        } else if ctx.action == "pass" {
                            ctx.action = "shadow_semantic";
                            ctx.reason =
                                format!("semantic_shadow:{}", sem_eval.matched_sources.join(","));
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if ctx.fail_open_used
            || ctx.allow_bypass
            || ctx.body_inspected
            || !self
                .state
                .semantic_engine
                .is_enabled_for_route(ctx.semantic_mode)
            || !is_inspectable_content_type(&ctx.content_type)
            || self
                .state
                .should_shed_semantic(ctx.semantic_mode, ctx.failure_policy)
        {
            return Ok(());
        }

        let ct = if ctx.content_type.is_empty() {
            None
        } else {
            Some(ctx.content_type.as_str())
        };

        // Single-chunk zero-copy fast path when complete body arrives at once.
        if ctx.body_inspect_buf.is_empty() && end_of_stream {
            let chunk_slice: &[u8] = body.as_deref().unwrap_or(&[]);
            if chunk_slice.is_empty() {
                ctx.body_inspected = true;
                return Ok(());
            }
            ctx.body_inspected = true;
            let truncated = chunk_slice.len() > ctx.max_body_inspect_bytes;
            ctx.body_truncated = truncated;
            let inspect_slice = &chunk_slice[..chunk_slice.len().min(ctx.max_body_inspect_bytes)];
            if let Some(sem_eval) = self.state.evaluate_semantic_with_flags(
                &SemanticRequestInput {
                    route_id: ctx.route_id.as_deref(),
                    path: &ctx.path,
                    raw_query: "",
                    headers: &[],
                    content_type: ct,
                    body: inspect_slice,
                    backend_profile: ctx.backend_profile,
                    compat_profile: ctx.compat_profile,
                    failure_policy: ctx.failure_policy,
                    mode_override: ctx.semantic_mode,
                    paranoia_override: ctx.paranoia_level,
                    max_body_override: Some(ctx.max_body_inspect_bytes),
                    body_truncated: truncated,
                    initial_score: ctx.semantic_score,
                    skip_path_and_headers: true,
                },
                true,
                &mut ctx.overload_skip_recorded,
                &mut ctx.semantic_shadow_recorded,
            ) {
                if sem_eval.decision.action == Action::Block {
                    for src in &sem_eval.matched_sources {
                        if !ctx.matched_rules.contains(src) {
                            ctx.matched_rules.push(src.clone());
                        }
                    }
                    if !sem_eval.decision.shadow_only {
                        *body = None;
                        session.set_keepalive(None);
                        let reason = format!(
                            "semantic_body_blocked:{}",
                            sem_eval.matched_sources.join(",")
                        );
                        if session.response_written().is_none() {
                            send_early_response(
                                session,
                                403,
                                &ctx.request_id,
                                ctx.json_mode,
                                &reason,
                            )
                            .await?;
                        }
                        ctx.action = "block";
                        ctx.reason = reason.clone();
                        return Err(Error::explain(ErrorType::HTTPStatus(403), reason));
                    } else if ctx.action == "pass" {
                        ctx.action = "shadow_semantic";
                        ctx.reason = format!(
                            "semantic_shadow_body:{}",
                            sem_eval.matched_sources.join(",")
                        );
                    }
                }
            }
            return Ok(());
        }

        // Multi-chunk path: withhold chunks from upstream via `Some(Bytes::new())` until inspected!
        let mut overflow_tail: &[u8] = &[];
        if let Some(chunk) = body.as_ref() {
            let remaining = ctx
                .max_body_inspect_bytes
                .saturating_sub(ctx.body_inspect_buf.len());
            if remaining > 0 {
                let take = chunk.len().min(remaining);
                ctx.body_inspect_buf.reserve(take);
                ctx.body_inspect_buf.extend_from_slice(&chunk[..take]);
                if chunk.len() > remaining {
                    ctx.body_truncated = true;
                    overflow_tail = &chunk[take..];
                }
            } else if !chunk.is_empty() {
                ctx.body_truncated = true;
                overflow_tail = chunk.as_ref();
            }
        }

        if !(end_of_stream || ctx.body_truncated) {
            // Withhold chunk without signaling EOF (`None` signals EOF in Pingora).
            *body = Some(Bytes::new());
            return Ok(());
        }

        if ctx.body_inspect_buf.is_empty() && overflow_tail.is_empty() {
            ctx.body_inspected = true;
            return Ok(());
        }

        ctx.body_inspected = true;
        let mut withheld = std::mem::take(&mut ctx.body_inspect_buf);
        if let Some(sem_eval) = self.state.evaluate_semantic_with_flags(
            &SemanticRequestInput {
                route_id: ctx.route_id.as_deref(),
                path: &ctx.path,
                raw_query: "",
                headers: &[],
                content_type: ct,
                body: &withheld,
                backend_profile: ctx.backend_profile,
                compat_profile: ctx.compat_profile,
                failure_policy: ctx.failure_policy,
                mode_override: ctx.semantic_mode,
                paranoia_override: ctx.paranoia_level,
                max_body_override: Some(ctx.max_body_inspect_bytes),
                body_truncated: ctx.body_truncated,
                initial_score: ctx.semantic_score,
                skip_path_and_headers: true,
            },
            true,
            &mut ctx.overload_skip_recorded,
            &mut ctx.semantic_shadow_recorded,
        ) {
            if sem_eval.decision.action == Action::Block {
                for src in &sem_eval.matched_sources {
                    if !ctx.matched_rules.contains(src) {
                        ctx.matched_rules.push(src.clone());
                    }
                }
                if !sem_eval.decision.shadow_only {
                    *body = None;
                    session.set_keepalive(None);
                    let reason = format!(
                        "semantic_body_blocked:{}",
                        sem_eval.matched_sources.join(",")
                    );
                    if session.response_written().is_none() {
                        send_early_response(session, 403, &ctx.request_id, ctx.json_mode, &reason)
                            .await?;
                    }
                    ctx.action = "block";
                    ctx.reason = reason.clone();
                    return Err(Error::explain(ErrorType::HTTPStatus(403), reason));
                } else if ctx.action == "pass" {
                    ctx.action = "shadow_semantic";
                    ctx.reason = format!(
                        "semantic_shadow_body:{}",
                        sem_eval.matched_sources.join(",")
                    );
                }
            }
        }

        // Release withheld chunks (+ any overflow tail of current chunk) to upstream intact!
        if !overflow_tail.is_empty() {
            withheld.extend_from_slice(overflow_tail);
        }
        *body = Some(Bytes::from(withheld));
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let upstream = ctx
            .upstream
            .as_ref()
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "no upstream selected"))?;

        let peer_addr = resolve_upstream_addr(&upstream.addr).await?;
        let sni = upstream
            .sni
            .clone()
            .unwrap_or_else(|| sni_hostname(&ctx.host));
        let mut peer = HttpPeer::new(peer_addr, upstream.tls, sni);
        peer.options.connection_timeout = Some(Duration::from_millis(upstream.connect_timeout_ms));
        peer.options.read_timeout = Some(Duration::from_millis(upstream.read_timeout_ms));
        peer.options.idle_timeout = Some(Duration::from_millis(upstream.idle_timeout_ms));
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let to_strip: Vec<String> = upstream_request
            .headers
            .keys()
            .filter(|k| {
                is_untrusted_internal_header(k.as_str())
                    || k.as_str().eq_ignore_ascii_case("x-real-ip")
            })
            .map(|k| k.as_str().to_string())
            .collect();
        for name in to_strip {
            upstream_request.remove_header(&name);
        }

        upstream_request.insert_header("X-HXWAF-Request-ID", &ctx.request_id)?;
        if !ctx.client_ip.is_empty() {
            upstream_request.insert_header("X-Real-IP", &ctx.client_ip)?;
        }
        if let Some(tp) = &ctx.traceparent {
            upstream_request.insert_header("traceparent", tp)?;
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_response.insert_header("X-HXWAF-Request-ID", &ctx.request_id)?;
        if let Some(ct) = upstream_response
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
        {
            if ct.to_ascii_lowercase().starts_with("text/event-stream") {
                ctx.is_sse = true;
            }
        }
        Ok(())
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let elapsed = ctx.started_at.elapsed();
        self.state.metrics.total_latency.observe(elapsed);

        let status = session
            .response_written()
            .map_or(if e.is_some() { 502 } else { 0 }, |r| r.status.as_u16());

        if ctx.action == "block" {
            self.state
                .metrics
                .requests_block
                .fetch_add(1, Ordering::Relaxed);
        } else if e.is_some() {
            self.state
                .metrics
                .requests_error
                .fetch_add(1, Ordering::Relaxed);
            ctx.action = "error";
            if let Some(err) = e {
                ctx.reason = err.to_string();
            }
        } else if ctx.fail_open_used {
            self.state
                .metrics
                .requests_fail_open
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.state
                .metrics
                .requests_pass
                .fetch_add(1, Ordering::Relaxed);
        }

        self.state.access_logger.log(AccessLogRecord {
            ts_ms: now_millis(),
            request_id: ctx.request_id.clone(),
            traceparent: ctx.traceparent.clone(),
            peer_ip: ctx.peer_ip.clone(),
            client_ip: ctx.client_ip.clone(),
            cdn_vendor: ctx.cdn_vendor.clone(),
            host: ctx.host.clone(),
            method: ctx.method.clone(),
            path: ctx.path.clone(),
            status,
            action: ctx.action.to_string(),
            reason: ctx.reason.clone(),
            upstream: ctx.upstream.as_ref().map(|u| u.addr.clone()),
            duration_us: elapsed.as_micros().min(u64::MAX as u128) as u64,
            fail_open: ctx.fail_open_used,
            policy_version: ctx.policy_version,
            matched_rules: ctx.matched_rules.clone(),
        });
    }
}
