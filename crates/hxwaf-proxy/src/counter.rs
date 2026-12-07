//! Bounded asynchronous edge counter reporter for v0.5 Global Semantic Scheme C.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_COUNTER_EVENTS_PER_POST: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterEventPayload {
    pub dimension: String,
    pub key: String,
    pub count: u64,
}

/// Thread-safe, strictly bounded in-memory counter accumulator drained asynchronously by `sync.rs`.
pub struct AsyncCounterReporter {
    max_keys: usize,
    counts: Mutex<HashMap<(String, String), u64>>,
}

impl AsyncCounterReporter {
    pub fn new(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(64),
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Records a single increment in O(1) without performing network I/O on the proxy hot path.
    /// When `max_keys` is reached, new distinct keys are dropped so memory remains strictly bounded.
    pub fn record(&self, dimension: &str, key: &str, delta: u64) {
        if delta == 0 || dimension.is_empty() || key.is_empty() {
            return;
        }
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let map_key = (dimension.to_string(), key.to_string());
        if let Some(existing) = map.get_mut(&map_key) {
            *existing = existing.saturating_add(delta);
            return;
        }
        if map.len() >= self.max_keys {
            return;
        }
        map.insert(map_key, delta);
    }

    pub fn pending_keys(&self) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn drain_batch(&self) -> Vec<CounterEventPayload> {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if map.is_empty() {
            return Vec::new();
        }
        let drained = std::mem::take(&mut *map);
        drained
            .into_iter()
            .map(|((dimension, key), count)| CounterEventPayload {
                dimension,
                key,
                count,
            })
            .collect()
    }

    /// Flushes drained counts to the Go Control Plane `POST /api/v1/dataplane/counters/report`.
    pub async fn flush_http(
        &self,
        endpoint: &str,
        auth_token: Option<&str>,
        node_id: &str,
    ) -> Result<usize, String> {
        let events = self.drain_batch();
        if events.is_empty() {
            return Ok(0);
        }
        let (host_port, path, clean_token) = parse_counter_http_target(endpoint, auth_token)?;

        let mut total_sent = 0usize;
        for chunk in events.chunks(MAX_COUNTER_EVENTS_PER_POST) {
            let chunk_len = chunk.len();
            let events_json: Vec<serde_json::Value> = chunk
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "dimension": e.dimension,
                        "key": e.key,
                        "count": e.count,
                    })
                })
                .collect();
            let payload = serde_json::to_vec(&serde_json::json!({
                "node_id": node_id,
                "events": events_json,
            }))
            .map_err(|e| format!("serialize counter batch: {e}"))?;

            let mut req = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                payload.len()
            );
            if let Some(tok) = clean_token {
                req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
            }
            req.push_str("\r\n");

            timeout(Duration::from_secs(2), async {
                let mut stream = TcpStream::connect(host_port)
                    .await
                    .map_err(|e| format!("connect counter endpoint '{host_port}': {e}"))?;
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("write counter headers: {e}"))?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| format!("write counter payload: {e}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("flush counter stream: {e}"))?;

                let mut resp_buf = Vec::with_capacity(256);
                let mut tmp = [0u8; 256];
                while resp_buf.len() < 512 {
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|e| format!("read counter response: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    resp_buf.extend_from_slice(&tmp[..n]);
                    if resp_buf.windows(2).any(|w| w == b"\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&resp_buf);
                let status_line = text.lines().next().unwrap_or("");
                let code: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if !(200..300).contains(&code) {
                    return Err(format!("counter endpoint returned HTTP {code}"));
                }
                Ok(())
            })
            .await
            .map_err(|_| "counter report HTTP timeout".to_string())??;

            total_sent += chunk_len;
        }
        Ok(total_sent)
    }
}

fn parse_counter_http_target<'a>(
    endpoint: &'a str,
    auth_token: Option<&'a str>,
) -> Result<(&'a str, String, Option<&'a str>), String> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported counter endpoint '{endpoint}'"))?;
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if host_port.is_empty()
        || host_port.bytes().any(|b| b <= b' ')
        || path.bytes().any(|b| b <= b' ')
    {
        return Err("invalid counter endpoint host or path".to_string());
    }
    let clean_token = match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(tok) if tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) => {
            return Err("invalid control character in counter auth_token".to_string());
        }
        other => other,
    };
    Ok((host_port, path, clean_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reporter_bounds_memory_and_drains_cleanly() {
        let reporter = AsyncCounterReporter::new(64);
        for i in 0..200 {
            reporter.record("client_ip", &format!("198.51.100.{i}"), 1);
        }
        assert_eq!(reporter.pending_keys(), 64);

        // Existing keys still accumulate cleanly even at capacity.
        reporter.record("client_ip", "198.51.100.0", 4);
        let batch = reporter.drain_batch();
        assert_eq!(batch.len(), 64);
        assert_eq!(reporter.pending_keys(), 0);
        let zero = batch.iter().find(|e| e.key == "198.51.100.0").unwrap();
        assert_eq!(zero.count, 5);
    }

    #[test]
    fn rejects_crlf_injection_and_chunks_large_batches() {
        assert!(parse_counter_http_target("http://127.0.0.1:8090/path\r\nX: y", None).is_err());
        assert!(parse_counter_http_target(
            "http://127.0.0.1:8090/api/v1/dataplane/counters/report",
            Some("tok\r\nEvil: 1"),
        )
        .is_err());
        assert!(parse_counter_http_target("http://", None).is_err());

        let (hp, p, tok) = parse_counter_http_target(
            "http://127.0.0.1:8090/api/v1/dataplane/counters/report",
            Some("ok-token"),
        )
        .unwrap();
        assert_eq!(hp, "127.0.0.1:8090");
        assert_eq!(p, "/api/v1/dataplane/counters/report");
        assert_eq!(tok, Some("ok-token"));

        let reporter = AsyncCounterReporter::new(5000);
        for i in 0..3000 {
            reporter.record("client_ip", &format!("198.51.{}.{}", i / 250, i % 250), 1);
        }
        let batch = reporter.drain_batch();
        let chunks: Vec<usize> = batch
            .chunks(MAX_COUNTER_EVENTS_PER_POST)
            .map(|c| c.len())
            .collect();
        assert_eq!(chunks, vec![2048, 952]);
    }
}
