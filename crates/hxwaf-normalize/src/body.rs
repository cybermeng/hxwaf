//! Bounded request-body parsers for JSON, Form URL-encoded, Multipart, XML, and plain text.
//!
//! Enforces strict size caps (`max_bytes`), field count caps (`max_fields`), nesting depth caps
//! (`max_depth`), cooperative budgets, and file-upload zero-payload skipping (metadata + 16B magic only).

use std::collections::HashSet;
use std::fmt;

use hxwaf_core::{BackendProfile, CompatProfile, CooperativeBudget};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::hpp::{parse_query_params_for_backend_budgeted, ParamSource};

const MAX_FIELD_NAME_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyContentKind {
    Empty,
    Json,
    FormUrlEncoded,
    Multipart,
    Xml,
    PlainText,
    BinarySkipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyParseLimits {
    pub max_bytes: usize,
    pub max_fields: usize,
    pub max_depth: usize,
}

impl Default for BodyParseLimits {
    fn default() -> Self {
        Self {
            max_bytes: 128 * 1024,
            max_fields: 256,
            max_depth: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyField {
    pub name: String,
    pub raw_bytes: Vec<u8>,
    pub is_file_meta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBody {
    pub fields: Vec<BodyField>,
    pub truncated: bool,
    pub xxe_suspected: bool,
    pub had_hpp_duplicate: bool,
    pub parse_error: Option<String>,
    pub content_kind: BodyContentKind,
}

pub fn is_inspectable_content_type(content_type: &str) -> bool {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    base.contains("json")
        || base == "application/x-www-form-urlencoded"
        || base.starts_with("multipart/")
        || base.contains("xml")
        || base.starts_with("text/")
        || base == "application/graphql"
        || base == "application/octet-stream"
}

pub fn parse_bounded_body(
    content_type: &str,
    body: &[u8],
    profile: BackendProfile,
    compat: CompatProfile,
    limits: BodyParseLimits,
    budget: &mut CooperativeBudget,
) -> ParsedBody {
    if body.is_empty() {
        return ParsedBody {
            fields: Vec::new(),
            truncated: false,
            xxe_suspected: false,
            had_hpp_duplicate: false,
            parse_error: None,
            content_kind: BodyContentKind::Empty,
        };
    }

    let max_bytes = limits.max_bytes.max(64);
    let truncated = body.len() > max_bytes;
    let slice = &body[..body.len().min(max_bytes)];

    let base_ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let sniff_unknown = base_ct.is_empty() || base_ct == "application/octet-stream";

    if base_ct.contains("json") || (sniff_unknown && looks_like_json(slice)) {
        return parse_json_body(slice, truncated, limits, budget);
    }
    if base_ct == "application/x-www-form-urlencoded" {
        return parse_form_body(slice, truncated, profile, compat, limits, budget);
    }
    if base_ct.starts_with("multipart/") {
        return parse_multipart_body(content_type, slice, truncated, limits, budget);
    }
    if base_ct.contains("xml") || (sniff_unknown && looks_like_xml(slice)) {
        return parse_xml_body(slice, truncated, limits, budget);
    }
    if base_ct.starts_with("text/")
        || base_ct == "application/graphql"
        || base_ct.is_empty()
        || (base_ct == "application/octet-stream" && looks_like_printable_text(slice))
    {
        return ParsedBody {
            fields: vec![BodyField {
                name: "body.raw".to_string(),
                raw_bytes: slice.to_vec(),
                is_file_meta: false,
            }],
            truncated,
            xxe_suspected: false,
            had_hpp_duplicate: false,
            parse_error: None,
            content_kind: BodyContentKind::PlainText,
        };
    }

    ParsedBody {
        fields: Vec::new(),
        truncated,
        xxe_suspected: false,
        had_hpp_duplicate: false,
        parse_error: None,
        content_kind: BodyContentKind::BinarySkipped,
    }
}

fn looks_like_json(slice: &[u8]) -> bool {
    slice
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{' || b == b'[')
}

fn looks_like_xml(slice: &[u8]) -> bool {
    if slice.starts_with(b"\xFF\xFE<\x00") || slice.starts_with(b"\xFE\xFF\x00<") {
        return true;
    }
    if slice.len() >= 4
        && ((slice[0] == b'<' && slice[1] == 0) || (slice[0] == 0 && slice[1] == b'<'))
    {
        return true;
    }
    slice
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'<')
}

fn looks_like_printable_text(slice: &[u8]) -> bool {
    let sample = &slice[..slice.len().min(64)];
    !sample.is_empty()
        && sample.iter().all(|&b| {
            b == b'\t' || b == b'\n' || b == b'\r' || (0x20..0x7F).contains(&b) || b >= 0x80
        })
        && std::str::from_utf8(sample).is_ok()
}

fn truncate_field_name(prefix: &str, suffix: &str) -> String {
    let total = prefix.len() + suffix.len();
    if total <= MAX_FIELD_NAME_LEN {
        return format!("{prefix}{suffix}");
    }
    let mut combined = format!("{prefix}{suffix}");
    let mut end = MAX_FIELD_NAME_LEN;
    while end > 0 && !combined.is_char_boundary(end) {
        end -= 1;
    }
    combined.truncate(end);
    combined
}

fn is_suspicious_key(key: &str) -> bool {
    key.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'<' | b'>' | b';' | b'|' | b'$' | b'(' | b')' | b'=' | b'\\' | b' '
        )
    })
}

struct JsonStreamState<'a> {
    fields: Vec<BodyField>,
    max_fields: usize,
    max_depth: usize,
    budget: &'a mut CooperativeBudget,
    had_hpp_duplicate: bool,
    truncated: bool,
    depth_exceeded: bool,
}

impl<'a> JsonStreamState<'a> {
    fn can_continue(&mut self) -> bool {
        if self.fields.len() >= self.max_fields {
            self.truncated = true;
            return false;
        }
        if !self.budget.consume() {
            self.truncated = true;
            return false;
        }
        true
    }

    fn push_field(&mut self, name: String, raw_bytes: Vec<u8>) {
        if self.fields.len() >= self.max_fields {
            self.truncated = true;
            return;
        }
        self.fields.push(BodyField {
            name,
            raw_bytes,
            is_file_meta: false,
        });
    }
}

struct JsonValueSeed<'a, 'b> {
    prefix: &'b str,
    depth: usize,
    state: &'b mut JsonStreamState<'a>,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for JsonValueSeed<'a, 'b> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        if self.depth > self.state.max_depth {
            self.state.depth_exceeded = true;
            return Err(de::Error::custom(format!(
                "json nesting depth exceeded limit ({})",
                self.state.max_depth
            )));
        }
        deserializer.deserialize_any(JsonValueVisitor {
            prefix: self.prefix,
            depth: self.depth,
            state: self.state,
        })
    }
}

struct JsonValueVisitor<'a, 'b> {
    prefix: &'b str,
    depth: usize,
    state: &'b mut JsonStreamState<'a>,
}

impl<'de, 'a, 'b> Visitor<'de> for JsonValueVisitor<'a, 'b> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.to_string().into_bytes());
        }
        Ok(())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.to_string().into_bytes());
        }
        Ok(())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.to_string().into_bytes());
        }
        Ok(())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.to_string().into_bytes());
        }
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.as_bytes().to_vec());
        }
        Ok(())
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        if self.state.can_continue() {
            self.state
                .push_field(self.prefix.to_string(), v.into_bytes());
        }
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth + 1 > self.state.max_depth {
            self.state.depth_exceeded = true;
            return Err(de::Error::custom(format!(
                "json nesting depth exceeded limit ({})",
                self.state.max_depth
            )));
        }
        let mut idx = 0usize;
        while self.state.can_continue() {
            let child_prefix = truncate_field_name(self.prefix, &format!("[{idx}]"));
            idx += 1;
            let Some(()) = seq.next_element_seed(JsonValueSeed {
                prefix: &child_prefix,
                depth: self.depth + 1,
                state: self.state,
            })?
            else {
                break;
            };
        }
        // If stopped early due to cap/budget, consume remaining tokens cleanly without allocating.
        while seq.next_element::<de::IgnoredAny>()?.is_some() {
            self.state.truncated = true;
            if !self.state.budget.consume() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth + 1 > self.state.max_depth {
            self.state.depth_exceeded = true;
            return Err(de::Error::custom(format!(
                "json nesting depth exceeded limit ({})",
                self.state.max_depth
            )));
        }
        let mut seen_keys: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen_keys.insert(key.clone()) {
                self.state.had_hpp_duplicate = true;
            }
            if is_suspicious_key(&key) && self.state.can_continue() {
                let key_field = truncate_field_name(self.prefix, ".$key");
                self.state.push_field(key_field, key.as_bytes().to_vec());
            }
            if !self.state.can_continue() {
                map.next_value::<de::IgnoredAny>()?;
                while map
                    .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                    .is_some()
                {
                    self.state.truncated = true;
                    if !self.state.budget.consume() {
                        return Ok(());
                    }
                }
                return Ok(());
            }
            let child_prefix = truncate_field_name(self.prefix, &format!(".{key}"));
            map.next_value_seed(JsonValueSeed {
                prefix: &child_prefix,
                depth: self.depth + 1,
                state: self.state,
            })?;
        }
        Ok(())
    }
}

fn parse_json_body(
    slice: &[u8],
    truncated: bool,
    limits: BodyParseLimits,
    budget: &mut CooperativeBudget,
) -> ParsedBody {
    let mut state = JsonStreamState {
        fields: Vec::new(),
        max_fields: limits.max_fields.max(1),
        max_depth: limits.max_depth.max(1),
        budget,
        had_hpp_duplicate: false,
        truncated,
        depth_exceeded: false,
    };

    let mut de = serde_json::Deserializer::from_slice(slice);
    let seed = JsonValueSeed {
        prefix: "body.json",
        depth: 0,
        state: &mut state,
    };
    let res = seed.deserialize(&mut de);
    let trailing_res = if res.is_ok() && !state.truncated {
        de.end()
    } else {
        Ok(())
    };

    match res.and(trailing_res) {
        Ok(()) => ParsedBody {
            fields: state.fields,
            truncated: state.truncated,
            xxe_suspected: false,
            had_hpp_duplicate: state.had_hpp_duplicate,
            parse_error: None,
            content_kind: BodyContentKind::Json,
        },
        Err(err) => {
            if state.fields.is_empty() {
                state.fields.push(BodyField {
                    name: "body.raw".to_string(),
                    raw_bytes: slice.to_vec(),
                    is_file_meta: false,
                });
            }
            ParsedBody {
                fields: state.fields,
                truncated: state.truncated,
                xxe_suspected: false,
                had_hpp_duplicate: state.had_hpp_duplicate,
                parse_error: Some(err.to_string()),
                content_kind: BodyContentKind::Json,
            }
        }
    }
}

fn parse_form_body(
    slice: &[u8],
    truncated: bool,
    profile: BackendProfile,
    compat: CompatProfile,
    limits: BodyParseLimits,
    budget: &mut CooperativeBudget,
) -> ParsedBody {
    let hpp = parse_query_params_for_backend_budgeted(
        slice,
        "/",
        profile,
        compat,
        limits.max_fields,
        ParamSource::FormBody,
        budget,
    );
    let fields = hpp
        .params
        .into_iter()
        .map(|p| BodyField {
            name: truncate_field_name("body.form.", &p.name),
            raw_bytes: p.raw_bytes,
            is_file_meta: false,
        })
        .collect();
    ParsedBody {
        fields,
        truncated: truncated || hpp.truncated,
        xxe_suspected: false,
        had_hpp_duplicate: hpp.had_duplicate_keys,
        parse_error: None,
        content_kind: BodyContentKind::FormUrlEncoded,
    }
}

fn find_anchored_boundary(slice: &[u8], start: usize, marker: &[u8]) -> Option<usize> {
    let mut search = start;
    while search < slice.len() {
        let rel = slice[search..]
            .windows(marker.len())
            .position(|w| w == marker)?;
        let idx = search + rel;
        let line_start_ok = idx == 0 || slice[idx - 1] == b'\n';
        if line_start_ok {
            let mut after = idx + marker.len();
            if after + 2 <= slice.len() && &slice[after..after + 2] == b"--" {
                return Some(idx);
            }
            while after < slice.len() && matches!(slice[after], b' ' | b'\t') {
                after += 1;
            }
            if after == slice.len()
                || slice[after] == b'\n'
                || (after + 1 < slice.len() && &slice[after..after + 2] == b"\r\n")
            {
                return Some(idx);
            }
        }
        search = idx + 1;
    }
    None
}

fn find_earliest_header_sep(part: &[u8]) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for sep in [
        b"\r\n\r\n".as_slice(),
        b"\n\n".as_slice(),
        b"\r\n\n".as_slice(),
        b"\n\r\n".as_slice(),
    ] {
        if let Some(pos) = part.windows(sep.len()).position(|w| w == sep) {
            match best {
                Some((bpos, _)) if pos >= bpos => {}
                _ => best = Some((pos, sep.len())),
            }
        }
    }
    best
}

fn parse_multipart_body(
    content_type: &str,
    slice: &[u8],
    mut truncated: bool,
    limits: BodyParseLimits,
    budget: &mut CooperativeBudget,
) -> ParsedBody {
    let Some(boundary) = extract_multipart_boundary(content_type) else {
        return ParsedBody {
            fields: vec![BodyField {
                name: "body.raw".to_string(),
                raw_bytes: slice.to_vec(),
                is_file_meta: false,
            }],
            truncated,
            xxe_suspected: false,
            had_hpp_duplicate: false,
            parse_error: Some("missing or invalid multipart boundary".to_string()),
            content_kind: BodyContentKind::Multipart,
        };
    };

    let marker = format!("--{boundary}").into_bytes();
    let mut fields = Vec::new();
    let mut pos = 0usize;

    while let Some(marker_idx) = find_anchored_boundary(slice, pos, &marker) {
        if fields.len() >= limits.max_fields || !budget.consume() {
            truncated = true;
            break;
        }
        let mut after_marker = marker_idx + marker.len();
        if after_marker + 2 <= slice.len() && &slice[after_marker..after_marker + 2] == b"--" {
            break;
        }
        while after_marker < slice.len() && matches!(slice[after_marker], b' ' | b'\t') {
            after_marker += 1;
        }
        let part_start = if after_marker + 2 <= slice.len()
            && &slice[after_marker..after_marker + 2] == b"\r\n"
        {
            after_marker + 2
        } else if after_marker < slice.len() && slice[after_marker] == b'\n' {
            after_marker + 1
        } else {
            pos = after_marker;
            continue;
        };

        let next_boundary_idx = find_anchored_boundary(slice, part_start, &marker);
        let (part_end, next_pos) = match next_boundary_idx {
            Some(next_idx) => {
                let rel = next_idx - part_start;
                let mut end = next_idx;
                if rel >= 2 && &slice[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if rel >= 1 && slice[end - 1] == b'\n' {
                    end -= 1;
                }
                (end, next_idx)
            }
            None => (slice.len(), slice.len()),
        };

        let part = &slice[part_start..part_end];
        let Some((sep_pos, sep_len)) = find_earliest_header_sep(part) else {
            pos = next_pos;
            continue;
        };
        let (hdr_bytes, body_bytes) = (&part[..sep_pos], &part[sep_pos + sep_len..]);

        let hdr_text = String::from_utf8_lossy(hdr_bytes);
        let mut field_name = "unknown".to_string();
        let mut filename: Option<String> = None;
        let mut part_ct: Option<String> = None;

        for line in hdr_text.lines() {
            let trimmed = line.trim_end_matches('\r');
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    for (pk, pv) in parse_header_params(v) {
                        if pk.eq_ignore_ascii_case("name") {
                            field_name = pv;
                        } else if pk.eq_ignore_ascii_case("filename")
                            || pk.eq_ignore_ascii_case("filename*")
                        {
                            filename = Some(pv);
                        }
                    }
                } else if k.trim().eq_ignore_ascii_case("content-type") {
                    part_ct = Some(v.trim().to_string());
                }
            }
        }

        if let Some(fname) = filename {
            fields.push(BodyField {
                name: truncate_field_name(
                    "body.multipart.file.",
                    &format!("{field_name}.filename"),
                ),
                raw_bytes: fname.into_bytes(),
                is_file_meta: true,
            });
            if let Some(ct) = part_ct {
                if fields.len() < limits.max_fields {
                    fields.push(BodyField {
                        name: truncate_field_name(
                            "body.multipart.file.",
                            &format!("{field_name}.content_type"),
                        ),
                        raw_bytes: ct.into_bytes(),
                        is_file_meta: true,
                    });
                }
            }
            if !body_bytes.is_empty() && fields.len() < limits.max_fields {
                let magic_len = body_bytes.len().min(16);
                fields.push(BodyField {
                    name: truncate_field_name(
                        "body.multipart.file.",
                        &format!("{field_name}.magic_hex"),
                    ),
                    raw_bytes: hex_lower(&body_bytes[..magic_len]).into_bytes(),
                    is_file_meta: true,
                });
            }
        } else {
            fields.push(BodyField {
                name: truncate_field_name("body.multipart.", &field_name),
                raw_bytes: body_bytes.to_vec(),
                is_file_meta: false,
            });
        }

        pos = next_pos;
    }

    ParsedBody {
        fields,
        truncated,
        xxe_suspected: false,
        had_hpp_duplicate: false,
        parse_error: None,
        content_kind: BodyContentKind::Multipart,
    }
}

fn decode_xml_bytes_to_utf8(slice: &[u8]) -> String {
    let is_utf16_le =
        slice.starts_with(b"\xFF\xFE") || (slice.len() >= 4 && slice[0] == b'<' && slice[1] == 0);
    let is_utf16_be =
        slice.starts_with(b"\xFE\xFF") || (slice.len() >= 4 && slice[0] == 0 && slice[1] == b'<');

    if is_utf16_le || is_utf16_be {
        let start = if slice.starts_with(b"\xFF\xFE") || slice.starts_with(b"\xFE\xFF") {
            2
        } else {
            0
        };
        let units: Vec<u16> = slice[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if is_utf16_le {
                    u16::from_le_bytes(*c)
                } else {
                    u16::from_be_bytes(*c)
                }
            })
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(slice).into_owned()
}

fn parse_xml_body(
    slice: &[u8],
    mut truncated: bool,
    limits: BodyParseLimits,
    budget: &mut CooperativeBudget,
) -> ParsedBody {
    let text = decode_xml_bytes_to_utf8(slice);
    let collapsed_upper: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    let xxe_suspected = collapsed_upper.contains("<!ENTITY")
        || collapsed_upper.contains("<!DOCTYPE")
        || collapsed_upper.contains("XI:INCLUDE")
        || collapsed_upper.contains("XINCLUDE")
        || collapsed_upper.contains("SYSTEM \"FILE:")
        || collapsed_upper.contains("SYSTEM 'FILE:")
        || collapsed_upper.contains("PUBLIC ");

    let mut fields = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current_text = String::new();
    let mut rest = text.as_str();

    let flush_text = |fields: &mut Vec<BodyField>, stack: &[String], buf: &mut String| {
        let trimmed = buf.trim();
        if !trimmed.is_empty() && !stack.is_empty() && fields.len() < limits.max_fields {
            fields.push(BodyField {
                name: truncate_field_name("body.xml.", &stack.join(".")),
                raw_bytes: trimmed.as_bytes().to_vec(),
                is_file_meta: false,
            });
        }
        buf.clear();
    };

    while let Some(lt) = rest.find('<') {
        if fields.len() >= limits.max_fields || !budget.consume() {
            truncated = true;
            break;
        }
        if !stack.is_empty() {
            current_text.push_str(&rest[..lt]);
        }
        let after_lt = &rest[lt + 1..];

        // Handle XML comments `<!-- ... -->` without splitting adjacent text nodes.
        if let Some(comment_body) = after_lt.strip_prefix("!--") {
            if let Some(end_idx) = comment_body.find("-->") {
                rest = &comment_body[end_idx + 3..];
                continue;
            }
            break;
        }

        // Handle `<![CDATA[ ... ]]>` by appending its content directly to element text.
        if let Some(cdata_body) = after_lt.strip_prefix("![CDATA[") {
            if let Some(end_idx) = cdata_body.find("]]>") {
                if !stack.is_empty() {
                    current_text.push_str(&cdata_body[..end_idx]);
                }
                rest = &cdata_body[end_idx + 3..];
                continue;
            }
            if !stack.is_empty() {
                current_text.push_str(cdata_body);
            }
            break;
        }

        let Some(gt) = find_xml_tag_end(after_lt) else {
            break;
        };
        let tag_inner = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];

        if tag_inner.starts_with('!') || tag_inner.starts_with('?') {
            continue;
        }

        flush_text(&mut fields, &stack, &mut current_text);

        if let Some(closing) = tag_inner.strip_prefix('/') {
            let tag_name = closing.trim();
            if stack.last().is_some_and(|top| top == tag_name) {
                stack.pop();
            }
            continue;
        }

        let self_closing = tag_inner.ends_with('/');
        let tag_clean = tag_inner.trim_end_matches('/').trim();
        let mut ws_split = tag_clean.splitn(2, char::is_whitespace);
        let tag_name = ws_split.next().unwrap_or("node").to_string();
        let attr_str = ws_split.next().unwrap_or("");

        if stack.len() < limits.max_depth {
            stack.push(tag_name);
        } else {
            truncated = true;
        }

        for (attr_k, attr_v) in parse_xml_attributes(attr_str) {
            if fields.len() >= limits.max_fields {
                truncated = true;
                break;
            }
            fields.push(BodyField {
                name: truncate_field_name("body.xml.", &format!("{}.@{attr_k}", stack.join("."))),
                raw_bytes: attr_v.into_bytes(),
                is_file_meta: false,
            });
        }

        if self_closing {
            stack.pop();
        }
    }

    flush_text(&mut fields, &stack, &mut current_text);

    if fields.is_empty() && !slice.is_empty() {
        fields.push(BodyField {
            name: "body.xml.raw".to_string(),
            raw_bytes: text.into_bytes(),
            is_file_meta: false,
        });
    }

    ParsedBody {
        fields,
        truncated,
        xxe_suspected,
        had_hpp_duplicate: false,
        parse_error: None,
        content_kind: BodyContentKind::Xml,
    }
}

fn find_xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn parse_xml_attributes(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        if i == k_start {
            break;
        }
        let key = &s[k_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            out.push((key.to_string(), s[v_start..i].to_string()));
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push((key.to_string(), s[v_start..i].to_string()));
        }
    }
    out
}

fn parse_header_params(input: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut in_quote = false;
    let mut escaped = false;

    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let split_here = if at_end {
            true
        } else if in_quote {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_quote = false;
            }
            false
        } else if bytes[i] == b'"' {
            in_quote = true;
            false
        } else {
            bytes[i] == b';'
        };

        if split_here {
            let seg = input[seg_start..i].trim();
            if let Some((raw_k, raw_v)) = seg.split_once('=') {
                let k = raw_k.trim().to_string();
                let v = unquote_param_value(raw_v.trim());
                if !k.is_empty() {
                    params.push((k, v));
                }
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    params
}

fn unquote_param_value(val: &str) -> String {
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                    continue;
                }
            }
            out.push(ch);
        }
        out
    } else {
        val.to_string()
    }
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for (k, v) in parse_header_params(content_type) {
        if k.eq_ignore_ascii_case("boundary") && !v.is_empty() && v.len() <= 70 {
            return Some(v);
        }
    }
    None
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
