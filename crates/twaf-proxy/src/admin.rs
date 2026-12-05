use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::state::SharedState;

const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ADMIN_REQ_BYTES: usize = 4096;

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

async fn read_http_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    timeout(ADMIN_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
                break;
            }
            if buf.len() >= MAX_ADMIN_REQ_BYTES {
                break;
            }
        }
        Ok(buf)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "admin read timeout"))?
}

fn parse_enabled_flag(query: &str) -> Option<bool> {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix("enabled="))
        .and_then(|v| v.parse::<bool>().ok())
}

async fn handle_admin_conn(mut stream: TcpStream, state: Arc<SharedState>) -> std::io::Result<()> {
    let raw = read_http_head(&mut stream).await?;
    if raw.is_empty() {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&raw);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let (status, content_type, body) = match (method, path) {
        ("GET", "/livez") => {
            let health = state.health_state();
            if health.is_live() {
                (200, "text/plain", "ok\n".to_string())
            } else {
                (503, "text/plain", "not live\n".to_string())
            }
        }
        ("GET", "/readyz") => {
            let health = state.health_state();
            if health.is_ready() {
                (200, "text/plain", "ready\n".to_string())
            } else {
                (503, "text/plain", "not ready\n".to_string())
            }
        }
        ("GET", "/metrics") => (
            200,
            "text/plain; version=0.0.4",
            state.metrics.render_prometheus(),
        ),
        ("GET", "/admin/status") => {
            let health = state.health_state();
            let json = serde_json::json!({
                "service": "twaf-proxy",
                "version": env!("CARGO_PKG_VERSION"),
                "runtime_profile": state.runtime_profile,
                "fail_open": state.is_fail_open(),
                "draining": health.draining,
                "livez": health.is_live(),
                "readyz": health.is_ready(),
            });
            (200, "application/json", json.to_string())
        }
        ("POST", "/admin/fail-open") => match parse_enabled_flag(query) {
            Some(flag) => {
                state.set_fail_open(flag);
                let json = serde_json::json!({
                    "fail_open": state.is_fail_open(),
                });
                (200, "application/json", json.to_string())
            }
            None => (
                400,
                "application/json",
                r#"{"error":"missing or invalid enabled=true|false query param"}"#.to_string(),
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
                (200, "application/json", json.to_string())
            }
            None => (
                400,
                "application/json",
                r#"{"error":"missing or invalid enabled=true|false query param"}"#.to_string(),
            ),
        },
        _ => (404, "text/plain", "not found\n".to_string()),
    };

    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}
