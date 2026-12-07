//! Non-blocking bounded asynchronous JSON access logger.

use std::io::{self, BufWriter, Write};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;

use serde::{Deserialize, Serialize};

use crate::metrics::MetricsRegistry;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLogRecord {
    pub ts_ms: u64,
    pub request_id: String,
    pub traceparent: Option<String>,
    pub peer_ip: String,
    pub client_ip: String,
    pub cdn_vendor: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub action: String,
    pub reason: String,
    pub upstream: Option<String>,
    pub duration_us: u64,
    pub fail_open: bool,
    #[serde(default)]
    pub policy_version: u64,
    #[serde(default)]
    pub matched_rules: Vec<String>,
}

/// Bounded channel-backed access logger that never blocks the Pingora hot path.
#[derive(Debug, Clone)]
pub struct AsyncAccessLogger {
    tx: SyncSender<AccessLogRecord>,
    metrics: Arc<MetricsRegistry>,
}

fn write_record<W: Write>(buf: &mut BufWriter<W>, record: &AccessLogRecord) {
    if let Ok(line) = serde_json::to_string(record) {
        let _ = writeln!(buf, "{line}");
    }
}

impl AsyncAccessLogger {
    pub fn with_writer<W: Write + Send + 'static>(
        capacity: usize,
        writer: W,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<AccessLogRecord>(capacity.max(1));
        thread::Builder::new()
            .name("hxwaf-access-log".to_string())
            .spawn(move || {
                let mut buf = BufWriter::new(writer);
                while let Ok(record) = rx.recv() {
                    write_record(&mut buf, &record);
                    // Drain any queued burst records before flushing once to avoid per-line syscalls.
                    while let Ok(next) = rx.try_recv() {
                        write_record(&mut buf, &next);
                    }
                    let _ = buf.flush();
                }
                let _ = buf.flush();
            })
            .expect("spawn hxwaf-access-log thread");

        Self { tx, metrics }
    }

    pub fn stdout(capacity: usize, metrics: Arc<MetricsRegistry>) -> Self {
        Self::with_writer(capacity, io::stdout(), metrics)
    }

    /// Emits a log record non-blockingly; drops and increments metric if queue is full.
    pub fn log(&self, record: AccessLogRecord) {
        if let Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) =
            self.tx.try_send(record)
        {
            self.metrics.inc_telemetry_dropped();
        }
    }
}
