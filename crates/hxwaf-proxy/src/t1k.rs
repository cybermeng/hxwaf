//! Mode E binary TLV server compatible with `plugin/waf-plugin` (T1K `Proto:2`).

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hxwaf_telemetry::AccessLogRecord;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::admin::{handle_mode_e_authz, sanitize_header_value, AdminResponse};
use crate::state::{now_millis, SharedState};

pub const TAG_HEAD: u8 = 0x01;
pub const TAG_BODY: u8 = 0x02;
pub const TAG_EXTRA: u8 = 0x03;

pub const TAG_RSP_HEAD: u8 = 0x11;
pub const TAG_RSP_BODY: u8 = 0x12;
pub const TAG_RSP_EXTRA: u8 = 0x13;

pub const TAG_VERSION: u8 = 0x20;
pub const TAG_STAT: u8 = 0x22;
pub const TAG_EXTRA_HEADER: u8 = 0x23;
pub const TAG_EXTRA_BODY: u8 = 0x24;
pub const TAG_CONTEXT: u8 = 0x25;
pub const TAG_COOKIE: u8 = 0x26;
pub const TAG_WEB_LOG: u8 = 0x27;
pub const TAG_BOT_QUERY: u8 = 0x29;
pub const TAG_BOT_BODY: u8 = 0x30;

pub const MASK_FIRST: u8 = 0x40;
pub const MASK_LAST: u8 = 0x80;
const TAG_MASK: u8 = !(MASK_FIRST | MASK_LAST);

const T1K_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const T1K_READ_TIMEOUT: Duration = Duration::from_secs(2);
const T1K_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_T1K_CONCURRENT_CONNS: usize = 4096;
const MAX_T1K_CHUNKS: usize = 64;
const MAX_T1K_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_T1K_EXTRA_BYTES: usize = 16 * 1024;

pub struct T1kBackgroundService {
    pub listen_addr: String,
    pub state: Arc<SharedState>,
}

#[async_trait]
impl BackgroundService for T1kBackgroundService {
    async fn start(&self, shutdown: ShutdownWatch) {
        if let Err(err) = serve_t1k(&self.listen_addr, Arc::clone(&self.state), shutdown).await {
            eprintln!("t1k mode-e service error on {}: {err}", self.listen_addr);
        }
    }
}

pub async fn serve_t1k(
    listen_addr: &str,
    state: Arc<SharedState>,
    mut shutdown: ShutdownWatch,
) -> std::io::Result<()> {
    if let Ok(sa) = listen_addr.parse::<SocketAddr>() {
        if !sa.ip().is_loopback() {
            eprintln!(
                "warning: t1k mode-e service listening on non-loopback address {listen_addr}; restrict access via network policy"
            );
        }
    }
    let listener = TcpListener::bind(listen_addr).await?;
    serve_t1k_listener(listener, state, &mut shutdown).await
}

pub async fn serve_t1k_listener(
    listener: TcpListener,
    state: Arc<SharedState>,
    shutdown: &mut ShutdownWatch,
) -> std::io::Result<()> {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_T1K_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((s, _)) => s,
                    Err(err) => {
                        eprintln!("t1k accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_t1k_conn(stream, st).await;
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct T1kMessage {
    head: Vec<u8>,
    body: Vec<u8>,
    extra: Vec<u8>,
    header_too_large: bool,
    body_truncated: bool,
    is_stage1_response: bool,
}

async fn drain_exact(stream: &mut TcpStream, mut remaining: usize) -> std::io::Result<()> {
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        timeout(T1K_READ_TIMEOUT, stream.read_exact(&mut scratch[..to_read]))
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "t1k payload read timeout"))??;
        remaining -= to_read;
    }
    Ok(())
}

async fn read_capped_payload(
    stream: &mut TcpStream,
    len: usize,
    cap: usize,
    dst: &mut Vec<u8>,
) -> std::io::Result<bool> {
    let keep = len.min(cap);
    if keep > 0 {
        let start = dst.len();
        dst.resize(start + keep, 0);
        timeout(T1K_READ_TIMEOUT, stream.read_exact(&mut dst[start..]))
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "t1k payload read timeout"))??;
    }
    let excess = len.saturating_sub(keep);
    if excess > 0 {
        drain_exact(stream, excess).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

async fn read_t1k_message(
    stream: &mut TcpStream,
    max_head_bytes: usize,
    max_body_bytes: usize,
) -> std::io::Result<Option<T1kMessage>> {
    let mut msg = T1kMessage::default();

    for chunk_idx in 0..MAX_T1K_CHUNKS {
        let mut first_byte = [0u8; 1];
        if chunk_idx == 0 {
            match timeout(T1K_IDLE_TIMEOUT, stream.read_exact(&mut first_byte)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(None),
            }
        } else {
            timeout(T1K_READ_TIMEOUT, stream.read_exact(&mut first_byte))
                .await
                .map_err(|_| {
                    std::io::Error::new(ErrorKind::TimedOut, "t1k chunk read timeout")
                })??;
        }

        let mut len_bytes = [0u8; 4];
        timeout(T1K_READ_TIMEOUT, stream.read_exact(&mut len_bytes))
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "t1k header read timeout"))??;

        let raw_tag = first_byte[0];
        let len = u32::from_le_bytes(len_bytes) as usize;

        if chunk_idx == 0 && (raw_tag & MASK_FIRST) == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "first T1K chunk missing MASK_FIRST",
            ));
        }
        if chunk_idx > 0 && (raw_tag & MASK_FIRST) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "unexpected MASK_FIRST on continuation chunk",
            ));
        }
        if len > MAX_T1K_CHUNK_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "T1K chunk length exceeds safety limit",
            ));
        }

        let base_tag = raw_tag & TAG_MASK;
        match base_tag {
            TAG_HEAD => {
                let remaining_cap = max_head_bytes.saturating_sub(msg.head.len());
                if read_capped_payload(stream, len, remaining_cap, &mut msg.head).await? {
                    msg.header_too_large = true;
                }
            }
            TAG_BODY => {
                let remaining_cap = max_body_bytes.saturating_sub(msg.body.len());
                if read_capped_payload(stream, len, remaining_cap, &mut msg.body).await? {
                    msg.body_truncated = true;
                }
            }
            TAG_EXTRA => {
                let remaining_cap = MAX_T1K_EXTRA_BYTES.saturating_sub(msg.extra.len());
                let _ = read_capped_payload(stream, len, remaining_cap, &mut msg.extra).await?;
            }
            TAG_RSP_HEAD => {
                msg.is_stage1_response = true;
                drain_exact(stream, len).await?;
            }
            _ => {
                drain_exact(stream, len).await?;
            }
        }

        if (raw_tag & MASK_LAST) != 0 {
            return Ok(Some(msg));
        }
    }

    Err(std::io::Error::new(
        ErrorKind::InvalidData,
        "T1K message exceeded MAX_T1K_CHUNKS",
    ))
}

#[derive(Debug, Default)]
struct T1kExtra {
    remote_addr: Option<String>,
    server_name: Option<String>,
    uuid: Option<String>,
}

fn parse_t1k_extra(raw: &[u8]) -> T1kExtra {
    let text = String::from_utf8_lossy(raw);
    let mut out = T1kExtra::default();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "RemoteAddr" => out.remote_addr = Some(val.to_string()),
            "ServerName" => out.server_name = Some(val.to_string()),
            "UUID" => out.uuid = Some(val.to_string()),
            _ => {}
        }
    }
    out
}

fn parse_t1k_http_head(raw: &[u8]) -> (&str, &str, Vec<(String, String)>) {
    let text = std::str::from_utf8(raw).unwrap_or("");
    let mut lines = text.lines();
    let req_line = lines.next().unwrap_or("").trim_end_matches('\r');
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().filter(|s| !s.is_empty()).unwrap_or("GET");
    let uri = req_parts.next().filter(|s| !s.is_empty()).unwrap_or("/");

    let mut headers = Vec::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    (method, uri, headers)
}

fn format_extra_headers_tlv(resp: &AdminResponse, include_content_type: bool) -> String {
    let mut out = String::new();
    if include_content_type {
        out.push_str(&format!("Content-Type:{}\n", resp.content_type));
    }
    for (k, v) in &resp.extra_headers {
        let ck: String = sanitize_header_value(k)
            .chars()
            .filter(|&c| c != ':')
            .collect();
        let cv = sanitize_header_value(v);
        if !ck.is_empty() {
            out.push_str(&format!("{ck}:{cv}\n"));
        }
    }
    out
}

fn push_tlv_chunk(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    out.push(tag);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload[..len as usize]);
}

pub(crate) fn encode_t1k_response(resp: &AdminResponse, request_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + resp.body.len());
    if resp.status == 200 {
        push_tlv_chunk(&mut out, MASK_FIRST | TAG_HEAD, b".");
        let hdr_payload = format_extra_headers_tlv(resp, false);
        if !hdr_payload.is_empty() {
            push_tlv_chunk(&mut out, TAG_EXTRA_HEADER, hdr_payload.as_bytes());
        }
        if !request_id.is_empty() {
            push_tlv_chunk(&mut out, TAG_CONTEXT, request_id.as_bytes());
        }
        push_tlv_chunk(&mut out, MASK_LAST | TAG_WEB_LOG, b".");
    } else {
        push_tlv_chunk(&mut out, MASK_FIRST | TAG_HEAD, b"?");
        let code_str = resp.status.to_string();
        push_tlv_chunk(&mut out, TAG_BODY, code_str.as_bytes());
        let hdr_payload = format_extra_headers_tlv(resp, true);
        if !hdr_payload.is_empty() {
            push_tlv_chunk(&mut out, TAG_EXTRA_HEADER, hdr_payload.as_bytes());
        }
        if !resp.body.is_empty() {
            push_tlv_chunk(&mut out, TAG_EXTRA_BODY, resp.body.as_bytes());
        }
        push_tlv_chunk(&mut out, MASK_LAST | TAG_WEB_LOG, b".");
    }
    out
}

fn evaluate_t1k_message(state: &SharedState, msg: &T1kMessage) -> Vec<u8> {
    let start = Instant::now();
    if msg.is_stage1_response {
        let mut pass_resp = AdminResponse::json(200, r#"{"decision":"pass"}"#);
        pass_resp
            .extra_headers
            .push(("X-HXWAF-Decision".into(), "pass".into()));
        return encode_t1k_response(&pass_resp, "");
    }

    if msg.header_too_large {
        let mut resp = AdminResponse::json(431, r#"{"error":"request header fields too large"}"#);
        resp.extra_headers
            .push(("X-HXWAF-Decision".into(), "block".into()));
        return encode_t1k_response(&resp, "");
    }

    if msg.head.is_empty() {
        let mut resp = AdminResponse::json(
            400,
            r#"{"decision":"block","reason":"malformed_t1k_missing_head"}"#,
        );
        resp.extra_headers
            .push(("X-HXWAF-Decision".into(), "block".into()));
        return encode_t1k_response(&resp, "");
    }

    let extra = parse_t1k_extra(&msg.extra);
    let head_text_storage = String::from_utf8_lossy(&msg.head).into_owned();
    let (method, uri, parsed_headers) = parse_t1k_http_head(head_text_storage.as_bytes());

    let host_from_head = parsed_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .filter(|s| !s.is_empty());
    let resolved_host = host_from_head
        .or(extra.server_name.as_deref())
        .unwrap_or("")
        .to_string();

    // Strip client-spoofable forwarding headers before injecting trusted metadata from TAG_HEAD/TAG_EXTRA.
    let mut eval_headers: Vec<(String, String)> = parsed_headers
        .into_iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("x-real-ip")
                && !k.eq_ignore_ascii_case("x-original-host")
                && !k.eq_ignore_ascii_case("x-original-method")
                && !k.eq_ignore_ascii_case("x-original-uri")
        })
        .collect();

    eval_headers.push(("X-Original-Method".to_string(), method.to_string()));
    eval_headers.push(("X-Original-URI".to_string(), uri.to_string()));
    if !resolved_host.is_empty() {
        eval_headers.push(("X-Original-Host".to_string(), resolved_host.clone()));
    }
    let parsed_remote_ip = extra
        .remote_addr
        .as_deref()
        .map(|s| s.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| hxwaf_config::normalize_ip(ip).to_string());
    if let Some(ip) = &parsed_remote_ip {
        eval_headers.push(("X-Real-IP".to_string(), ip.clone()));
    }
    let client_ip_str = parsed_remote_ip.unwrap_or_else(|| "127.0.0.1".to_string());

    if state.config.counter_sync.enabled {
        state
            .counter_reporter
            .record("client_ip", &client_ip_str, 1);
    }

    let hdr_refs: Vec<(&str, &str)> = eval_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let resp = handle_mode_e_authz(state, &hdr_refs, &msg.body, msg.body_truncated, uri);

    let parsed_body: serde_json::Value =
        serde_json::from_str(&resp.body).unwrap_or(serde_json::Value::Null);
    let req_id = parsed_body["request_id"]
        .as_str()
        .or(extra.uuid.as_deref())
        .unwrap_or("")
        .to_string();
    let action = parsed_body["decision"]
        .as_str()
        .unwrap_or(if resp.status == 200 { "pass" } else { "block" })
        .to_string();
    let reason = parsed_body["reason"]
        .as_str()
        .unwrap_or(&action)
        .to_string();
    let policy_version = parsed_body["policy_version"].as_u64().unwrap_or(0);
    let matched_rules: Vec<String> = parsed_body["matched_rules"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let (path_only, _) = uri.split_once('?').unwrap_or((uri, ""));

    state.access_logger.log(AccessLogRecord {
        ts_ms: now_millis(),
        request_id: req_id.clone(),
        traceparent: None,
        peer_ip: client_ip_str.clone(),
        client_ip: client_ip_str,
        cdn_vendor: Some("t1k-mode-e".to_string()),
        host: resolved_host,
        method: method.to_string(),
        path: path_only.to_string(),
        status: resp.status,
        action,
        reason,
        upstream: None,
        duration_us: start.elapsed().as_micros() as u64,
        fail_open: resp.status == 200 && parsed_body["fail_open"].as_bool() == Some(true),
        policy_version,
        matched_rules,
    });

    encode_t1k_response(&resp, &req_id)
}

async fn handle_t1k_conn(mut stream: TcpStream, state: Arc<SharedState>) -> std::io::Result<()> {
    let max_head = state.config.max_header_bytes.max(16 * 1024);
    let max_body = state
        .config
        .routes
        .iter()
        .filter_map(|r| r.max_body_inspect_bytes)
        .fold(state.config.semantic.max_body_inspect_bytes, usize::max)
        .max(1024);

    while let Some(msg) = read_t1k_message(&mut stream, max_head, max_body).await? {
        let encoded = evaluate_t1k_message(&state, &msg);
        timeout(T1K_WRITE_TIMEOUT, async {
            stream.write_all(&encoded).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "t1k write timeout"))??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_frames(mut raw: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        while raw.len() >= 5 {
            let tag = raw[0];
            let len = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
            raw = &raw[5..];
            out.push((tag, raw[..len].to_vec()));
            raw = &raw[len..];
        }
        assert!(raw.is_empty());
        out
    }

    #[test]
    fn encodes_pass_and_block_t1k_frames_with_valid_masks_and_lf_headers() {
        let mut pass = AdminResponse::json(200, r#"{"decision":"pass"}"#);
        pass.extra_headers
            .push(("X-HXWAF-Decision".into(), "pass".into()));
        let pass_frames = decode_frames(&encode_t1k_response(&pass, "req-1"));
        assert_eq!(pass_frames[0].0, MASK_FIRST | TAG_HEAD);
        assert_eq!(pass_frames[0].1, b".");
        assert_ne!(pass_frames.last().unwrap().0 & MASK_LAST, 0);
        let hdrs = String::from_utf8_lossy(&pass_frames[1].1);
        assert!(!hdrs.contains('\r'));
        assert!(hdrs.contains("X-HXWAF-Decision:pass\n"));

        let mut block = AdminResponse::json(403, r#"{"decision":"block"}"#);
        block
            .extra_headers
            .push(("X-HXWAF-Decision".into(), "block\r\nEvil:1".into()));
        let block_frames = decode_frames(&encode_t1k_response(&block, "req-2"));
        assert_eq!(block_frames[0].0, MASK_FIRST | TAG_HEAD);
        assert_eq!(block_frames[0].1, b"?");
        assert_eq!(block_frames[1].0, TAG_BODY);
        assert_eq!(block_frames[1].1, b"403");
        let bhdrs = String::from_utf8_lossy(&block_frames[2].1);
        assert!(!bhdrs.contains('\r'));
        assert!(bhdrs.contains("Content-Type:application/json\n"));
        assert_ne!(block_frames.last().unwrap().0 & MASK_LAST, 0);
    }

    #[test]
    fn parses_t1k_head_and_extra_lines() {
        let extra = parse_t1k_extra(
            b"Scheme:https\nRemoteAddr:198.51.100.7\nServerName:api.example.com\nUUID:abc-1\n",
        );
        assert_eq!(extra.remote_addr.as_deref(), Some("198.51.100.7"));
        assert_eq!(extra.server_name.as_deref(), Some("api.example.com"));
        assert_eq!(extra.uuid.as_deref(), Some("abc-1"));

        let (m, u, hdrs) = parse_t1k_http_head(
            b"POST /admin/users HTTP/1.1\r\nHost: api.example.com\r\nX-Real-IP: 1.2.3.4\r\n\r\n",
        );
        assert_eq!(m, "POST");
        assert_eq!(u, "/admin/users");
        assert_eq!(hdrs.len(), 2);

        // Colons in header keys must be stripped in TAG_EXTRA_HEADER output, and bracketed IPv6 trims cleanly.
        let mut resp = AdminResponse::json(200, r#"{"decision":"pass"}"#);
        resp.extra_headers
            .push(("X-Bad:Key".into(), "val\r\nEvil:1".into()));
        let tlv_hdrs = format_extra_headers_tlv(&resp, false);
        assert!(tlv_hdrs.contains("X-BadKey:valEvil:1\n"));

        let ipv6_extra = parse_t1k_extra(b"RemoteAddr:[2001:db8::1]\n");
        let parsed = ipv6_extra
            .remote_addr
            .as_deref()
            .map(|s| s.trim_start_matches('[').trim_end_matches(']'))
            .and_then(|s| s.parse::<IpAddr>().ok());
        assert_eq!(parsed, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn rejects_stage0_missing_tag_head_with_400() {
        let cfg = hxwaf_config::ProxyConfig {
            listen: "127.0.0.1:8080".to_string(),
            admin_listen: "127.0.0.1:9090".to_string(),
            admin_auth_token: None,
            t1k_listen: Some("127.0.0.1:8000".to_string()),
            tls: None,
            max_header_bytes: 65536,
            access_log_capacity: 64,
            access_log_path: None,
            global_fail_open: false,
            origin_cloaking: Default::default(),
            trusted_hops: Vec::new(),
            policy: Default::default(),
            cluster_nodes: 1,
            rate_limit_max_keys: 64,
            rate_limits: Vec::new(),
            hot_key_sync: Default::default(),
            counter_sync: Default::default(),
            overload_auto_enabled: false,
            semantic: Default::default(),
            routes: vec![hxwaf_config::RouteConfig {
                id: "default".to_string(),
                host: "api.example.com".to_string(),
                path_prefix: "/".to_string(),
                require_cdn_origin: false,
                compat_profile: Default::default(),
                backend_profile: Default::default(),
                sticky_cookie: None,
                failure_policy: Default::default(),
                semantic_mode: None,
                paranoia_level: None,
                max_body_inspect_bytes: None,
                upstreams: vec![hxwaf_config::UpstreamConfig {
                    addr: "127.0.0.1:18080".to_string(),
                    tls: false,
                    sni: None,
                    connect_timeout_ms: 1000,
                    read_timeout_ms: 5000,
                    idle_timeout_ms: 30000,
                }],
            }],
        };
        let state = SharedState::from_config(cfg).unwrap();
        let frames = decode_frames(&evaluate_t1k_message(&state, &T1kMessage::default()));
        assert_eq!(frames[0].0, MASK_FIRST | TAG_HEAD);
        assert_eq!(frames[0].1, b"?");
        assert_eq!(frames[1].0, TAG_BODY);
        assert_eq!(frames[1].1, b"400");
    }
}
