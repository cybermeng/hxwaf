#![forbid(unsafe_code)]

//! HTTP protocol compliance checks (anti-smuggling), bounded recursive normalization,
//! backend HPP parser profiles, and bounded body decoding.

pub mod body;
pub mod decoder;
pub mod hpp;

pub use body::{
    is_inspectable_content_type, parse_bounded_body, BodyContentKind, BodyField, BodyParseLimits,
    ParsedBody,
};
pub use decoder::{decode_gbk_or_utf8, fold_sql_inline_comments, normalize_value, NormalizedValue};
pub use hpp::{
    normalize_path_for_backend, normalize_path_for_backend_detailed,
    parse_query_params_for_backend, parse_query_params_for_backend_budgeted, HppResult,
    ParamSource, ParsedParam,
};

use hxwaf_core::CompatProfile;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FramingError {
    #[error("conflicting duplicate Content-Length headers")]
    ConflictingContentLength,
    #[error("duplicate Content-Type headers")]
    DuplicateContentType,
    #[error("invalid Content-Length value")]
    InvalidContentLength,
    #[error("invalid or unsupported Transfer-Encoding header")]
    InvalidTransferEncoding,
    #[error("Content-Length and Transfer-Encoding cannot coexist")]
    ContentLengthWithTransferEncoding,
    #[error("invalid HTTP header name")]
    InvalidHeaderName,
    #[error("illegal control byte in header")]
    IllegalControlByte,
    #[error("header name contains underscore in Strict compat profile")]
    UnderscoreHeaderRejected,
    #[error("total header size {actual} exceeds limit {limit}")]
    HeaderTooLarge { actual: usize, limit: usize },
}

/// Validates total header byte size budget to bound memory and parser work.
pub fn validate_header_limits(
    headers: &[(&str, &str)],
    max_header_bytes: usize,
) -> Result<(), FramingError> {
    let total: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    if total > max_header_bytes {
        return Err(FramingError::HeaderTooLarge {
            actual: total,
            limit: max_header_bytes,
        });
    }
    Ok(())
}

/// Identifies internal HXWAF/WAF trust headers that must be stripped at public ingress.
pub fn is_untrusted_internal_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-hxwaf-internal-")
        || lower == "x-hxwaf-replay-meta"
        || lower == "x-waf-inspected"
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validates HTTP headers against hard anti-smuggling invariants plus configurable CompatProfile rules.
pub fn validate_headers(
    headers: &[(&str, &str)],
    compat: CompatProfile,
) -> Result<(), FramingError> {
    let mut seen_cl: Option<&str> = None;
    let mut seen_te = false;
    let mut seen_ct = false;

    for &(name, value) in headers {
        if name.bytes().any(|b| b < 0x20 || b == 0x7F)
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(FramingError::IllegalControlByte);
        }
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(FramingError::InvalidHeaderName);
        }
        if compat == CompatProfile::Strict && name.contains('_') {
            return Err(FramingError::UnderscoreHeaderRejected);
        }
        if name.eq_ignore_ascii_case("content-type") {
            if seen_ct {
                return Err(FramingError::DuplicateContentType);
            }
            seen_ct = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || !trimmed.bytes().all(|b| b.is_ascii_digit())
                || trimmed.parse::<u64>().is_err()
            {
                return Err(FramingError::InvalidContentLength);
            }
            match seen_cl {
                Some(prev) if prev != trimmed => {
                    return Err(FramingError::ConflictingContentLength)
                }
                None => seen_cl = Some(trimmed),
                _ => {}
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            seen_te = true;
            let codings: Vec<&str> = value.split(',').map(str::trim).collect();
            let chunked_count = codings
                .iter()
                .filter(|c| c.eq_ignore_ascii_case("chunked"))
                .count();
            if codings.is_empty()
                || codings
                    .iter()
                    .any(|c| c.is_empty() || !c.bytes().all(is_tchar))
                || chunked_count != 1
                || !codings
                    .last()
                    .is_some_and(|c| c.eq_ignore_ascii_case("chunked"))
            {
                return Err(FramingError::InvalidTransferEncoding);
            }
        }
    }

    if seen_cl.is_some() && seen_te {
        return Err(FramingError::ContentLengthWithTransferEncoding);
    }
    Ok(())
}

/// Outcome of bounded recursive URL decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeResult {
    pub bytes: Vec<u8>,
    pub depth_used: usize,
    pub decode_depth_exceeded: bool,
}

/// Decodes percent-encoded bytes up to `max_depth` passes, preserving raw non-UTF-8 bytes.
pub fn bounded_percent_decode(input: &[u8], max_depth: usize) -> DecodeResult {
    let mut current = input.to_vec();
    let mut depth_used = 0usize;

    for _ in 0..max_depth {
        let (decoded, changed) = percent_decode_once(&current);
        if !changed {
            return DecodeResult {
                bytes: current,
                depth_used,
                decode_depth_exceeded: false,
            };
        }
        current = decoded;
        depth_used += 1;
    }

    let (_, still_encoded) = percent_decode_once(&current);
    DecodeResult {
        bytes: current,
        depth_used,
        decode_depth_exceeded: still_encoded,
    }
}

fn percent_decode_once(input: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;

    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }

    (out, changed)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cl_te_smuggling_and_conflicting_cl() {
        let cl_te = [("Content-Length", "5"), ("Transfer-Encoding", "chunked")];
        assert_eq!(
            validate_headers(&cl_te, CompatProfile::LegacyCompat),
            Err(FramingError::ContentLengthWithTransferEncoding)
        );

        let dup_cl = [("Content-Length", "5"), ("Content-Length", "10")];
        assert_eq!(
            validate_headers(&dup_cl, CompatProfile::Balanced),
            Err(FramingError::ConflictingContentLength)
        );

        for bad_cl in ["+5", "-1", "5, 5", "5abc", ""] {
            assert_eq!(
                validate_headers(&[("Content-Length", bad_cl)], CompatProfile::Balanced),
                Err(FramingError::InvalidContentLength)
            );
        }

        for bad_te in ["", "cow", "chunked, chunked", "chunked, gzip"] {
            assert_eq!(
                validate_headers(&[("Transfer-Encoding", bad_te)], CompatProfile::Balanced),
                Err(FramingError::InvalidTransferEncoding)
            );
        }
        assert_eq!(
            validate_headers(
                &[("Transfer-Encoding", "gzip, chunked")],
                CompatProfile::Balanced
            ),
            Ok(())
        );
        assert_eq!(
            validate_headers(&[("Content-Length ", "5")], CompatProfile::Balanced),
            Err(FramingError::InvalidHeaderName)
        );
        assert_eq!(
            validate_headers(&[("X-Test", "abc\x7f")], CompatProfile::Balanced),
            Err(FramingError::IllegalControlByte)
        );
    }

    #[test]
    fn underscore_header_depends_on_compat_profile() {
        let headers = [("X_Custom_Token", "abc")];
        assert_eq!(
            validate_headers(&headers, CompatProfile::Strict),
            Err(FramingError::UnderscoreHeaderRejected)
        );
        assert_eq!(validate_headers(&headers, CompatProfile::Balanced), Ok(()));
    }

    #[test]
    fn bounded_decode_flags_depth_exceeded() {
        // 4 layers of % encoding for "'"
        let res = bounded_percent_decode(b"%25252527", 3);
        assert!(res.decode_depth_exceeded);
        assert_eq!(res.depth_used, 3);
        assert_eq!(res.bytes, b"%27");

        let ok = bounded_percent_decode(b"%2527", 3);
        assert!(!ok.decode_depth_exceeded);
        assert_eq!(ok.bytes, b"'");
    }

    #[test]
    fn enforces_header_size_limit_and_strips_internal_headers() {
        let big = "a".repeat(200);
        let headers = [("X-Test", big.as_str())];
        assert_eq!(
            validate_header_limits(&headers, 128),
            Err(FramingError::HeaderTooLarge {
                actual: 210,
                limit: 128
            })
        );
        assert!(is_untrusted_internal_header("X-HXWAF-Internal-Auth"));
        assert!(is_untrusted_internal_header("X-WAF-Inspected"));
        assert!(!is_untrusted_internal_header("X-Request-Id"));
    }
}
