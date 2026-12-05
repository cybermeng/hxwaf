#![forbid(unsafe_code)]

//! Wire-level HTTP frame recorder/inspector preserving raw non-UTF-8/GBK bytes & header order,
//! with format-preserving sanitization.

use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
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
    about = "Wire-level HTTP recorder & replay prototype"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect a recorded wire-frame capture file.
    Inspect {
        #[arg(long)]
        input: PathBuf,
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
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
