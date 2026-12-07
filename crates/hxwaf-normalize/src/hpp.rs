//! Backend-specific HTTP Parameter Pollution (HPP) & path parser profiles preventing
//! differential WAF bypasses across Nginx/Go, Tomcat/Spring, IIS/ASP, and PHP/Apache.

use std::collections::HashMap;

use hxwaf_core::{BackendProfile, CompatProfile, CooperativeBudget};

use crate::bounded_percent_decode;
use crate::decoder::{decode_gbk_or_utf8, normalize_value, NormalizedValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamSource {
    Query,
    FormBody,
    /// Synthesized comma-joined parameter modeling IIS/ASP and Tomcat/Spring HPP behavior.
    SyntheticHpp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedParam {
    pub name: String,
    pub value: NormalizedValue,
    pub raw_bytes: Vec<u8>,
    pub source: ParamSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HppResult {
    pub params: Vec<ParsedParam>,
    pub had_duplicate_keys: bool,
    pub truncated: bool,
    pub normalized_path: String,
    pub path_matrix_stripped: bool,
    pub backslash_normalized: bool,
}

/// Normalizes a URI path according to target `BackendProfile`:
/// - `TomcatSpring`: strips `;matrix=val` path parameters before `%2f` decoding
/// - `IisAsp`: normalizes backslashes `\` to `/` (e.g. `\..\..\etc\passwd`)
/// - All profiles: bounded percent-decode (no HTML/JS unescaping) + `.` / `..` dot-segment resolution.
pub fn normalize_path_for_backend(path: &str, profile: BackendProfile) -> (String, bool, bool) {
    let (norm, matrix, bs, _) = normalize_path_for_backend_detailed(path, profile);
    (norm, matrix, bs)
}

pub fn normalize_path_for_backend_detailed(
    path: &str,
    profile: BackendProfile,
) -> (String, bool, bool, bool) {
    let mut matrix_stripped = false;
    let mut backslash_normalized = false;
    let mut decode_depth_exceeded = false;

    let mut raw_segments: Vec<String> = Vec::new();
    if profile == BackendProfile::TomcatSpring {
        // Real Tomcat strips `;matrix` parameters on each `/` segment prior to `%2f` decoding.
        for seg in path.split('/') {
            let base = if let Some((b, _)) = seg.split_once(';') {
                matrix_stripped = true;
                b
            } else {
                seg
            };
            let dec = bounded_percent_decode(base.as_bytes(), 1);
            decode_depth_exceeded |= dec.decode_depth_exceeded;
            let text = String::from_utf8_lossy(&dec.bytes).replace('\0', "");
            for sub in text.split('/') {
                raw_segments.push(sub.to_string());
            }
        }
    } else {
        let dec = bounded_percent_decode(path.as_bytes(), 1);
        decode_depth_exceeded |= dec.decode_depth_exceeded;
        let text = String::from_utf8_lossy(&dec.bytes).replace('\0', "");
        let slash_fixed = if profile == BackendProfile::IisAsp && text.contains('\\') {
            backslash_normalized = true;
            text.replace('\\', "/")
        } else {
            text
        };
        for seg in slash_fixed.split('/') {
            raw_segments.push(seg.to_string());
        }
    }

    let mut stack: Vec<String> = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
            continue;
        }
        stack.push(seg);
    }

    let out = if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    };

    (
        out,
        matrix_stripped,
        backslash_normalized,
        decode_depth_exceeded,
    )
}

/// Parses `application/x-www-form-urlencoded` or query bytes following `BackendProfile` HPP semantics.
pub fn parse_query_params_for_backend(
    raw_query: &[u8],
    path: &str,
    profile: BackendProfile,
    compat: CompatProfile,
    max_params: usize,
    source: ParamSource,
) -> HppResult {
    parse_query_params_for_backend_impl(raw_query, path, profile, compat, max_params, source, None)
}

/// Budget-aware variant of `parse_query_params_for_backend`.
pub fn parse_query_params_for_backend_budgeted(
    raw_query: &[u8],
    path: &str,
    profile: BackendProfile,
    compat: CompatProfile,
    max_params: usize,
    source: ParamSource,
    budget: &mut CooperativeBudget,
) -> HppResult {
    parse_query_params_for_backend_impl(
        raw_query,
        path,
        profile,
        compat,
        max_params,
        source,
        Some(budget),
    )
}

fn parse_query_params_for_backend_impl(
    raw_query: &[u8],
    path: &str,
    profile: BackendProfile,
    compat: CompatProfile,
    max_params: usize,
    source: ParamSource,
    mut budget: Option<&mut CooperativeBudget>,
) -> HppResult {
    let (normalized_path, path_matrix_stripped, backslash_normalized, _) =
        normalize_path_for_backend_detailed(path, profile);

    let cap = max_params.max(1);
    let mut params = Vec::new();
    let mut by_key: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    let mut key_order: Vec<String> = Vec::new();
    let mut had_duplicate_keys = false;
    let mut truncated = false;

    if !raw_query.is_empty() {
        for pair in raw_query
            .split(|&b| b == b'&')
            .filter(|pair| !pair.is_empty())
        {
            if params.len() >= cap {
                truncated = true;
                break;
            }
            if let Some(b) = budget.as_deref_mut() {
                if !b.consume() {
                    truncated = true;
                    break;
                }
            }
            let (raw_k, raw_v) = match pair.iter().position(|&b| b == b'=') {
                Some(pos) => (&pair[..pos], &pair[pos + 1..]),
                None => (pair, &[][..]),
            };

            let raw_k_plus: Vec<u8> = raw_k
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect();
            let raw_v_plus: Vec<u8> = raw_v
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect();

            let decoded_key = normalize_value(&raw_k_plus, compat, 2).decoded;
            let key_norm = if profile == BackendProfile::PhpApache {
                normalize_php_var_name(&decoded_key)
            } else {
                decoded_key
            };

            let (name_preview, _, _) = decode_gbk_or_utf8(key_norm.as_bytes(), compat);
            let group_key = if profile == BackendProfile::IisAsp {
                name_preview.to_ascii_lowercase()
            } else {
                name_preview.clone()
            };
            let value = normalize_value(&raw_v_plus, compat, 2);

            let entry = by_key.entry(group_key.clone()).or_insert_with(|| {
                key_order.push(group_key);
                Vec::new()
            });
            if !entry.is_empty() {
                had_duplicate_keys = true;
            }
            entry.push(raw_v_plus.clone());

            params.push(ParsedParam {
                name: name_preview,
                value,
                raw_bytes: raw_v_plus,
                source,
            });
        }
    }

    // IIS/ASP and Tomcat/Spring join repeated query/form keys with a comma (`?id=1 union&id=select 2` -> `1 union,select 2`).
    if matches!(
        profile,
        BackendProfile::IisAsp | BackendProfile::TomcatSpring
    ) && had_duplicate_keys
    {
        for key in key_order {
            if let Some(vals) = by_key.get(&key) {
                if vals.len() >= 2 {
                    let mut joined = Vec::new();
                    for (idx, val) in vals.iter().enumerate() {
                        if idx > 0 {
                            joined.push(b',');
                        }
                        joined.extend_from_slice(val);
                    }
                    let normalized = normalize_value(&joined, compat, 2);
                    params.push(ParsedParam {
                        name: key,
                        value: normalized,
                        raw_bytes: joined,
                        source: ParamSource::SyntheticHpp,
                    });
                }
            }
        }
    }

    HppResult {
        params,
        had_duplicate_keys,
        truncated,
        normalized_path,
        path_matrix_stripped,
        backslash_normalized,
    }
}

/// Models PHP `php_variables.c` top-level parameter name mangling:
/// strips leading ASCII spaces (`' '`) and converts `' '`, `.`, and unclosed `[` to `_`.
fn normalize_php_var_name(name: &str) -> String {
    let trimmed = name.trim_start_matches(' ');
    let has_close_bracket = trimmed.contains(']');
    let mut out = String::with_capacity(trimmed.len());
    let mut saw_open = false;
    for ch in trimmed.chars() {
        if ch == '[' && !has_close_bracket && !saw_open {
            saw_open = true;
            out.push('_');
            continue;
        }
        if ch == '[' && has_close_bracket {
            saw_open = true;
            out.push(ch);
            continue;
        }
        if !saw_open && matches!(ch, ' ' | '.') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}
