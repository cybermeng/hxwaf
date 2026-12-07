#![forbid(unsafe_code)]

//! Wire-level HTTP frame recorder/inspector preserving raw non-UTF-8/GBK bytes & header order,
//! with format-preserving sanitization and offline policy bundle replay regression.

use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use hxwaf_bundle::{verify_and_compile_bundle, SignedBundleEnvelope, CURRENT_SCHEMA_VERSION};
use hxwaf_core::CooperativeBudget;
use hxwaf_dsl::{CompiledPolicySet, EvalContext, PolicyOutcome};
use hxwaf_telemetry::FormatPreservingSanitizer;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAGIC: &[u8; 4] = b"HXWF";
const FORMAT_VERSION: u16 = 1;
pub const MAX_META_LEN: usize = 64 * 1024;
pub const MAX_BODY_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMeta {
    pub timestamp_ms: u64,
    pub client_ip: String,
    pub ja4: Option<String>,
    pub backend_profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub meta: FrameMeta,
    pub raw_http: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub policy_version: u64,
    pub total_frames: usize,
    pub allow_count: usize,
    pub block_count: usize,
    pub shadow_hits: usize,
    pub pass_count: usize,
    pub p99_us: u64,
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("invalid magic bytes")]
    InvalidMagic,
    #[error("unsupported frame version: {0}")]
    UnsupportedVersion(u16),
    #[error("frame section '{section}' length {actual} exceeds limit {limit}")]
    FrameTooLarge {
        section: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("metadata json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn encode_frame<W: Write>(writer: &mut W, frame: &WireFrame) -> Result<(), FrameError> {
    let meta_bytes = serde_json::to_vec(&frame.meta)?;
    if meta_bytes.len() > MAX_META_LEN {
        return Err(FrameError::FrameTooLarge {
            section: "meta",
            actual: meta_bytes.len(),
            limit: MAX_META_LEN,
        });
    }
    if frame.raw_http.len() > MAX_BODY_LEN {
        return Err(FrameError::FrameTooLarge {
            section: "body",
            actual: frame.raw_http.len(),
            limit: MAX_BODY_LEN,
        });
    }
    let meta_len = meta_bytes.len() as u32;
    let body_len = frame.raw_http.len() as u32;

    writer.write_all(MAGIC)?;
    writer.write_all(&FORMAT_VERSION.to_le_bytes())?;
    writer.write_all(&meta_len.to_le_bytes())?;
    writer.write_all(&body_len.to_le_bytes())?;
    writer.write_all(&meta_bytes)?;
    writer.write_all(&frame.raw_http)?;
    Ok(())
}

pub fn decode_frame<R: Read>(reader: &mut R) -> Result<WireFrame, FrameError> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(FrameError::InvalidMagic);
    }

    let mut ver_buf = [0u8; 2];
    reader.read_exact(&mut ver_buf)?;
    let ver = u16::from_le_bytes(ver_buf);
    if ver != FORMAT_VERSION {
        return Err(FrameError::UnsupportedVersion(ver));
    }

    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let meta_len = u32::from_le_bytes(len_buf) as usize;
    if meta_len > MAX_META_LEN {
        return Err(FrameError::FrameTooLarge {
            section: "meta",
            actual: meta_len,
            limit: MAX_META_LEN,
        });
    }
    reader.read_exact(&mut len_buf)?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len > MAX_BODY_LEN {
        return Err(FrameError::FrameTooLarge {
            section: "body",
            actual: body_len,
            limit: MAX_BODY_LEN,
        });
    }

    let mut meta_bytes = vec![0u8; meta_len];
    reader.read_exact(&mut meta_bytes)?;
    let meta: FrameMeta = serde_json::from_slice(&meta_bytes)?;

    let mut raw_http = vec![0u8; body_len];
    reader.read_exact(&mut raw_http)?;

    Ok(WireFrame { meta, raw_http })
}

pub fn decode_all_frames(bytes: &[u8]) -> Result<Vec<WireFrame>, FrameError> {
    let mut cursor = io::Cursor::new(bytes);
    let mut frames = Vec::new();
    while (cursor.position() as usize) < bytes.len() {
        frames.push(decode_frame(&mut cursor)?);
    }
    Ok(frames)
}

/// Evaluates recorded wire frames against a compiled policy set offline without mutating upstream state.
pub fn replay_frames_against_policy(
    frames: &[WireFrame],
    policy: &CompiledPolicySet,
    policy_version: u64,
) -> ReplaySummary {
    let mut allow_count = 0usize;
    let mut block_count = 0usize;
    let mut shadow_hits = 0usize;
    let mut pass_count = 0usize;
    let mut latencies_us = Vec::with_capacity(frames.len());

    for (idx, frame) in frames.iter().enumerate() {
        let raw_text = String::from_utf8_lossy(&frame.raw_http);
        let head = raw_text.split("\r\n\r\n").next().unwrap_or(&raw_text);
        let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let uri = parts.next().unwrap_or("/");
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));

        let mut hdr_owned = Vec::new();
        let mut host = String::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k_tr = k.trim().to_string();
                let v_tr = v.trim().to_string();
                if k_tr.eq_ignore_ascii_case("host") {
                    host = v_tr.clone();
                }
                hdr_owned.push((k_tr, v_tr));
            }
        }
        let hdr_refs: Vec<(&str, &str)> = hdr_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let client_ip: IpAddr = frame
            .meta
            .client_ip
            .parse()
            .unwrap_or_else(|_| "127.0.0.1".parse().unwrap());
        let req_id = format!("replay-{idx}");

        let start = Instant::now();
        let mut budget = CooperativeBudget::new(2000, Duration::from_millis(5), 16);
        let eval = policy.evaluate(
            &EvalContext {
                request_id: &req_id,
                client_ip,
                peer_ip: client_ip,
                host: &host,
                method,
                uri,
                path,
                query,
                headers: &hdr_refs,
            },
            &mut budget,
        );
        latencies_us.push(start.elapsed().as_micros().min(u64::MAX as u128) as u64);

        if !eval.shadow_hits.is_empty() {
            shadow_hits += 1;
        }
        match eval.outcome {
            PolicyOutcome::Allow { .. } => allow_count += 1,
            PolicyOutcome::Block { .. } => block_count += 1,
            PolicyOutcome::Pass => pass_count += 1,
        }
    }

    latencies_us.sort_unstable();
    let p99_us = if latencies_us.is_empty() {
        0
    } else {
        let p99_idx = ((latencies_us.len() - 1) * 99) / 100;
        latencies_us[p99_idx]
    };

    ReplaySummary {
        policy_version,
        total_frames: frames.len(),
        allow_count,
        block_count,
        shadow_hits,
        pass_count,
        p99_us,
    }
}

/// Applies format-preserving sanitization to sensitive HTTP headers inside raw wire bytes.
pub fn sanitize_raw_http(raw: &[u8], salt: u64) -> Vec<u8> {
    let sanitizer = FormatPreservingSanitizer::new(salt);
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return raw.to_vec();
    };
    let head = &raw[..header_end];
    let tail = &raw[header_end..];

    let mut out = Vec::with_capacity(raw.len());
    for (idx, line) in head.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        let has_cr = line.ends_with(b"\r");
        let clean = if has_cr {
            &line[..line.len() - 1]
        } else {
            line
        };
        if idx == 0 {
            out.extend_from_slice(clean);
        } else if let Some(colon) = clean.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&clean[..colon]);
            let val_slice = &clean[colon + 1..];
            let trimmed_start = val_slice
                .iter()
                .position(|&b| b != b' ' && b != b'\t')
                .unwrap_or(val_slice.len());
            let prefix = &val_slice[..trimmed_start];
            let value = &val_slice[trimmed_start..];
            let redacted = sanitizer.redact_header_value(name.trim(), value);

            out.extend_from_slice(&clean[..colon + 1]);
            out.extend_from_slice(prefix);
            out.extend_from_slice(&redacted);
        } else {
            out.extend_from_slice(clean);
        }
        if has_cr {
            out.push(b'\r');
        }
    }
    out.extend_from_slice(tail);
    out
}

#[derive(Debug, Parser)]
#[command(
    name = "hxwaf-replay",
    version,
    about = "Wire-level HTTP recorder & offline policy replay regression runner"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect the first frame in a recorded wire-frame capture file.
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
    /// Replay all recorded wire frames against a signed policy bundle and emit regression stats.
    Replay {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        pub_key: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Inspect { input } => {
            let bytes = fs::read(input)?;
            let mut cursor = io::Cursor::new(bytes);
            let frame = decode_frame(&mut cursor)?;
            println!(
                "client_ip={} backend={} raw_bytes={}",
                frame.meta.client_ip,
                frame.meta.backend_profile,
                frame.raw_http.len()
            );
        }
        Command::Replay {
            input,
            bundle,
            pub_key,
        } => {
            let bytes = fs::read(input)?;
            let frames = decode_all_frames(&bytes)?;
            let bundle_raw = fs::read_to_string(bundle)?;
            let env: SignedBundleEnvelope = serde_json::from_str(&bundle_raw)?;
            let pub_hex = fs::read_to_string(pub_key)?;
            let verified =
                verify_and_compile_bundle(&env, 0, CURRENT_SCHEMA_VERSION, &pub_hex, true)?;
            let summary =
                replay_frames_against_policy(&frames, &verified.policy, verified.manifest.version);
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxwaf_core::PipelinePhase;
    use hxwaf_dsl::{RuleMode, RuleScope, RuleSpec, RuleTestCases};

    #[test]
    fn roundtrip_preserves_non_utf8_gbk_bytes_and_header_order() {
        let raw = b"POST /login HTTP/1.1\r\nHost: legacy.example.com\r\nCookie: sid=secret123\r\nX-GBK: \xd6\xd0\xce\xc4\r\n\r\nuser=test".to_vec();
        let sanitized = sanitize_raw_http(&raw, 99);
        assert_eq!(sanitized.len(), raw.len());
        assert!(sanitized.windows(4).any(|w| w == b"\xd6\xd0\xce\xc4"));
        assert!(!sanitized.windows(9).any(|w| w == b"secret123"));

        let frame = WireFrame {
            meta: FrameMeta {
                timestamp_ms: 1_764_912_000_000,
                client_ip: "198.51.100.42".to_string(),
                ja4: Some("t13d1516h2_8daaf6152771_b186095e22b6".to_string()),
                backend_profile: "iis-asp".to_string(),
            },
            raw_http: sanitized.clone(),
        };

        let mut buf = Vec::new();
        encode_frame(&mut buf, &frame).unwrap();
        let decoded = decode_frame(&mut io::Cursor::new(buf)).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.raw_http, sanitized);
    }

    #[test]
    fn decode_rejects_oversized_length_headers_before_allocating() {
        let mut crafted = Vec::new();
        crafted.extend_from_slice(MAGIC);
        crafted.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        crafted.extend_from_slice(&u32::MAX.to_le_bytes());
        crafted.extend_from_slice(&0u32.to_le_bytes());

        let err = decode_frame(&mut io::Cursor::new(crafted)).unwrap_err();
        assert!(matches!(
            err,
            FrameError::FrameTooLarge {
                section: "meta",
                ..
            }
        ));
    }

    #[test]
    fn offline_replay_summarizes_block_shadow_and_pass_counts() {
        let rules = vec![
            RuleSpec {
                id: "block-sqli".to_string(),
                version: 1,
                phase: PipelinePhase::P2RequestHeaders,
                expr: r#"any(http.request.args.values[*] matches "(?i)union\s+select")"#
                    .to_string(),
                action: "block".to_string(),
                score: 10,
                paranoia: 1,
                mode: RuleMode::Enforce,
                owner: "secops".to_string(),
                tests: RuleTestCases {
                    positive: vec!["id=1 union select 1".to_string()],
                    negative: vec!["q=hello".to_string()],
                },
                canary_percent: 100,
                priority: 10,
                scope: RuleScope::default(),
            },
            RuleSpec {
                id: "shadow-env".to_string(),
                version: 1,
                phase: PipelinePhase::P2RequestHeaders,
                expr: r#"http.path == "/.env""#.to_string(),
                action: "block".to_string(),
                score: 5,
                paranoia: 1,
                mode: RuleMode::Shadow,
                owner: "secops".to_string(),
                tests: RuleTestCases {
                    positive: vec![r#"{"uri":"/.env"}"#.to_string()],
                    negative: vec![r#"{"uri":"/ok"}"#.to_string()],
                },
                canary_percent: 100,
                priority: 20,
                scope: RuleScope::default(),
            },
        ];
        let policy = CompiledPolicySet::compile(&rules, true).unwrap();

        let mk = |req: &[u8]| WireFrame {
            meta: FrameMeta {
                timestamp_ms: 1_764_912_000_000,
                client_ip: "198.51.100.10".to_string(),
                ja4: None,
                backend_profile: "nginx-go".to_string(),
            },
            raw_http: req.to_vec(),
        };
        let frames = vec![
            mk(b"GET /search?q=1+union%20select HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
            mk(b"GET /.env HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
            mk(b"GET /v1/healthz HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
        ];

        let mut encoded = Vec::new();
        for f in &frames {
            encode_frame(&mut encoded, f).unwrap();
        }
        let decoded = decode_all_frames(&encoded).unwrap();
        let summary = replay_frames_against_policy(&decoded, &policy, 3);
        assert_eq!(summary.policy_version, 3);
        assert_eq!(summary.total_frames, 3);
        assert_eq!(summary.block_count, 1);
        assert_eq!(summary.shadow_hits, 1);
        assert_eq!(summary.pass_count, 2);
    }
}
