use std::sync::Arc;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::state::SharedState;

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

async fn handle_admin_conn(mut stream: TcpStream, state: Arc<SharedState>) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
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
                "livez": health.is_live(),
                "readyz": health.is_ready(),
            });
            (200, "application/json", json.to_string())
        }
        ("POST", "/admin/fail-open") => {
            let enabled = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("enabled="))
                .and_then(|v| v.parse::<bool>().ok());
            match enabled {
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
            }
        }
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
