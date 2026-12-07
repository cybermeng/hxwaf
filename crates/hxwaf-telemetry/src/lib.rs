#![forbid(unsafe_code)]

//! Telemetry primitives: Prometheus metrics, non-blocking access logging, and format-preserving sanitization.

pub mod access_log;
pub mod metrics;
pub mod security_event;

pub use access_log::{AccessLogRecord, AsyncAccessLogger};
pub use metrics::{LatencyHistogram, MetricsRegistry};
pub use security_event::SecurityEvent;

/// Deterministic length- and character-class-preserving redactor.
///
/// Replaces sensitive tokens without collapsing payload length or character types
/// (unlike naive `***` masking), preserving WAF rule matching fidelity during replay.
#[derive(Debug, Clone)]
pub struct FormatPreservingSanitizer {
    salt: u64,
}

impl FormatPreservingSanitizer {
    pub fn new(salt: u64) -> Self {
        Self { salt }
    }

    /// Deterministically transforms ASCII bytes keeping byte length and character class
    /// (`0-9`, `a-z`, `A-Z`; punctuation and non-ASCII bytes are kept unchanged).
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        let mut state = self.salt ^ (input.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);

        for &b in input {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407 ^ u64::from(b));
            let mapped = match b {
                b'0'..=b'9' => b'0' + ((state >> 32) % 10) as u8,
                b'a'..=b'z' => b'a' + ((state >> 32) % 26) as u8,
                b'A'..=b'Z' => b'A' + ((state >> 32) % 26) as u8,
                other => other,
            };
            out.push(mapped);
        }
        out
    }

    /// Redacts sensitive HTTP header values (Cookie, Authorization, X-Api-Key, Token).
    pub fn redact_header_value(&self, name: &str, value: &[u8]) -> Vec<u8> {
        if is_sensitive_header(name) {
            self.redact_bytes(value)
        } else {
            value.to_vec()
        }
    }
}

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "cookie"
        || lower == "set-cookie"
        || lower == "authorization"
        || lower == "proxy-authorization"
        || lower.contains("token")
        || lower.contains("api-key")
        || lower.contains("secret")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    struct BlockingWriter;
    impl Write for BlockingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            std::thread::sleep(Duration::from_millis(50));
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn redaction_is_deterministic_and_preserves_length_and_classes() {
        let sanitizer = FormatPreservingSanitizer::new(42);
        let original = b"Bearer eyJhbGciOiJIUzI1NiJ9.123456";
        let r1 = sanitizer.redact_header_value("Authorization", original);
        let r2 = sanitizer.redact_header_value("Authorization", original);

        assert_eq!(r1, r2);
        assert_eq!(r1.len(), original.len());
        assert_ne!(r1, original);
        assert_eq!(r1[6], b' ');
        assert_eq!(r1[27], b'.');
        for (&orig, &red) in original.iter().zip(r1.iter()) {
            assert_eq!(orig.is_ascii_digit(), red.is_ascii_digit());
            assert_eq!(orig.is_ascii_lowercase(), red.is_ascii_lowercase());
            assert_eq!(orig.is_ascii_uppercase(), red.is_ascii_uppercase());
        }
    }

    #[test]
    fn prometheus_rendering_and_non_blocking_drop_counter() {
        let metrics = Arc::new(MetricsRegistry::new("Vm"));
        metrics.requests_pass.fetch_add(3, Ordering::Relaxed);
        metrics
            .p2_headers_latency
            .observe(Duration::from_micros(250));
        let text = metrics.render_prometheus();
        assert!(text.contains("hxwaf_requests_total{action=\"pass\"} 3"));
        assert!(text.contains("hxwaf_runtime_profile{profile=\"Vm\"} 1"));
        assert!(text
            .contains("hxwaf_phase_duration_seconds_bucket{phase=\"p2_headers\",le=\"0.0005\"} 1"));

        let logger = AsyncAccessLogger::with_writer(1, BlockingWriter, Arc::clone(&metrics));
        for i in 0..20 {
            logger.log(AccessLogRecord {
                ts_ms: i,
                request_id: format!("req-{i}"),
                traceparent: None,
                peer_ip: "127.0.0.1".to_string(),
                client_ip: "127.0.0.1".to_string(),
                cdn_vendor: None,
                host: "example.com".to_string(),
                method: "GET".to_string(),
                path: "/".to_string(),
                status: 200,
                action: "pass".to_string(),
                reason: "ok".to_string(),
                upstream: Some("127.0.0.1:8081".to_string()),
                duration_us: 100,
                fail_open: false,
                policy_version: 0,
                matched_rules: Vec::new(),
            });
        }
        assert!(metrics.telemetry_dropped_access_log.load(Ordering::Relaxed) > 0);
    }

    #[derive(Clone, Default)]
    struct SharedVecWriter(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for SharedVecWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn burst_access_logs_preserve_every_record_without_loss() {
        let metrics = Arc::new(MetricsRegistry::new("Full"));
        let sink = SharedVecWriter::default();
        let out_buf = Arc::clone(&sink.0);
        let logger = AsyncAccessLogger::with_writer(256, sink, Arc::clone(&metrics));

        for i in 0..100u64 {
            logger.log(AccessLogRecord {
                ts_ms: i,
                request_id: format!("burst-{i}"),
                traceparent: None,
                peer_ip: "127.0.0.1".to_string(),
                client_ip: "198.51.100.1".to_string(),
                cdn_vendor: Some("cdn-a".to_string()),
                host: "api.example.com".to_string(),
                method: "GET".to_string(),
                path: "/items".to_string(),
                status: 200,
                action: "pass".to_string(),
                reason: "ok".to_string(),
                upstream: Some("127.0.0.1:18080".to_string()),
                duration_us: 42,
                fail_open: false,
                policy_version: 1,
                matched_rules: vec!["r1".to_string()],
            });
        }
        // Drop sender and wait briefly for background worker to drain and exit cleanly.
        drop(logger);
        for _ in 0..40 {
            if out_buf
                .lock()
                .unwrap()
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                == 100
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(
            metrics.telemetry_dropped_access_log.load(Ordering::Relaxed),
            0
        );
        let written = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 100);
        assert!(lines[0].contains("\"burst-0\""));
        assert!(lines[1].contains("\"burst-1\""));
        assert!(lines[99].contains("\"burst-99\""));
    }
}
