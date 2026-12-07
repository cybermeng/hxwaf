//! Bounded recursive decoding, GBK/GB18030 wide-byte awareness, entity/unicode unescaping,
//! and SQL inline-comment canonicalization.

use hxwaf_core::CompatProfile;

use crate::bounded_percent_decode;

/// Multi-stage normalized representation of a single HTTP input value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedValue {
    pub raw: String,
    pub decoded: String,
    pub canonical_sql: String,
    pub decode_depth_used: usize,
    pub decode_depth_exceeded: bool,
    pub had_gbk_transcoding: bool,
    pub wide_byte_escape_suspected: bool,
}

/// Decodes raw bytes using UTF-8, or GBK/GB18030 multi-byte scanning in `Balanced` / `LegacyCompat`.
///
/// Explicitly flags wide-byte SQL injection sequences such as `%bf%27` or `%bf%5c` where a high
/// GBK lead byte is paired directly with `'`, `"`, or `\`, keeping the dangerous ASCII character
/// intact for downstream semantic inspection instead of letting it turn into replacement mojibake.
pub fn decode_gbk_or_utf8(bytes: &[u8], compat: CompatProfile) -> (String, bool, bool) {
    if compat == CompatProfile::Strict {
        return (String::from_utf8_lossy(bytes).into_owned(), false, false);
    }

    if let Ok(utf8) = std::str::from_utf8(bytes) {
        let wide_utf8 = compat == CompatProfile::LegacyCompat && has_utf8_wide_byte_pair(bytes);
        return (utf8.to_string(), false, wide_utf8);
    }

    let mut out = String::with_capacity(bytes.len());
    let mut had_gbk = false;
    let mut wide_byte_suspected = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }

        // Valid UTF-8 multi-byte sequence if present cleanly at offset `i`.
        if let Some(ch) = decode_single_utf8_at(&bytes[i..]) {
            let ch_len = ch.len_utf8();
            if compat == CompatProfile::LegacyCompat
                && i + ch_len < bytes.len()
                && bytes[i + ch_len - 1] >= 0x81
                && matches!(bytes[i + ch_len], b'\'' | b'\\')
            {
                wide_byte_suspected = true;
            }
            out.push(ch);
            i += ch_len;
            continue;
        }

        // Non-UTF-8 byte: inspect for GBK/GB18030 wide-byte sequence.
        if (0x81..=0xFE).contains(&b) && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if matches!(next, b'\'' | b'"' | b'\\') {
                // Classic MySQL GBK wide-byte escape (`%bf%27`, `%df%5c`): emit space + quote/slash
                // so semantic SQL tokenizer sees the breakout quote even when paired with GBK lead byte.
                wide_byte_suspected = true;
                had_gbk = true;
                out.push(' ');
                out.push(next as char);
                i += 2;
                continue;
            }
            // In LegacyCompat, consume 2-byte GBK characters when the trail byte is non-ASCII
            // (0x80..=0xFE), or ASCII >= 0x40 only when LegacyCompat. Never swallow ASCII letters
            // or syntax chars in Balanced mode (prevents `%bfUNION` -> ` NION`).
            if (0x80..=0xFE).contains(&next) {
                had_gbk = true;
                out.push(' ');
                i += 2;
                continue;
            }
            if compat == CompatProfile::LegacyCompat && (0x40..0x7F).contains(&next) {
                had_gbk = true;
                out.push(' ');
                i += 2;
                continue;
            }
        }

        had_gbk = true;
        if compat == CompatProfile::Balanced && i + 1 < bytes.len() && bytes[i + 1] < 0x80 {
            out.push(' ');
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
        }
        i += 1;
    }

    (out, had_gbk, wide_byte_suspected)
}

fn has_utf8_wide_byte_pair(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] < 0x80 {
            i += 1;
            continue;
        }
        if let Some(ch) = decode_single_utf8_at(&bytes[i..]) {
            let len = ch.len_utf8();
            if i + len < bytes.len()
                && bytes[i + len - 1] >= 0x81
                && matches!(bytes[i + len], b'\'' | b'\\')
            {
                return true;
            }
            i += len;
        } else {
            i += 1;
        }
    }
    false
}

fn has_overlong_utf8(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| {
        matches!(w[0], 0xC0 | 0xC1)
            || (w[0] == 0xE0 && (0x80..=0x9F).contains(&w[1]))
            || (w[0] == 0xF0 && (0x80..=0x8F).contains(&w[1]))
    })
}

fn decode_single_utf8_at(slice: &[u8]) -> Option<char> {
    let b0 = *slice.first()?;
    let len = if b0 & 0xE0 == 0xC0 {
        2
    } else if b0 & 0xF0 == 0xE0 {
        3
    } else if b0 & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    if slice.len() < len {
        return None;
    }
    std::str::from_utf8(&slice[..len])
        .ok()
        .and_then(|s| s.chars().next())
}

/// Normalizes an input byte slice through bounded recursive URL/IIS-Unicode/HTML/JS decoding,
/// charset transcoding, NUL stripping, and SQL comment folding.
pub fn normalize_value(
    raw_bytes: &[u8],
    compat: CompatProfile,
    max_depth: usize,
) -> NormalizedValue {
    let raw = String::from_utf8_lossy(raw_bytes).into_owned();
    let max_rounds = max_depth.max(1);

    let mut current_bytes = raw_bytes.to_vec();
    let mut depth_used = 0usize;
    let mut decode_depth_exceeded = has_overlong_utf8(raw_bytes);
    let mut had_gbk_transcoding = false;
    let mut wide_byte_escape_suspected = false;

    for _ in 0..max_rounds {
        let (next_bytes, round_changed, round_gbk, round_wide, round_overlong) =
            normalize_round(&current_bytes, compat);
        had_gbk_transcoding |= round_gbk;
        wide_byte_escape_suspected |= round_wide;
        decode_depth_exceeded |= round_overlong;
        if !round_changed {
            current_bytes = next_bytes;
            break;
        }
        current_bytes = next_bytes;
        depth_used += 1;
    }

    if depth_used >= max_rounds {
        let (_, still_changing, _, _, _) = normalize_round(&current_bytes, compat);
        if still_changing {
            decode_depth_exceeded = true;
        }
    }

    let (final_text, final_gbk, final_wide) = decode_gbk_or_utf8(&current_bytes, compat);
    had_gbk_transcoding |= final_gbk;
    wide_byte_escape_suspected |= final_wide;

    let decoded = final_text.replace('\0', "");
    let canonical_sql = fold_sql_inline_comments(&decoded);

    NormalizedValue {
        raw,
        decoded,
        canonical_sql,
        decode_depth_used: depth_used,
        decode_depth_exceeded,
        had_gbk_transcoding,
        wide_byte_escape_suspected,
    }
}

fn normalize_round(bytes: &[u8], compat: CompatProfile) -> (Vec<u8>, bool, bool, bool, bool) {
    let iisu = decode_iisu(bytes);
    let pct = bounded_percent_decode(&iisu, 1);
    let overlong = has_overlong_utf8(&pct.bytes);
    let (charset_decoded, gbk, wide) = decode_gbk_or_utf8(&pct.bytes, compat);
    let without_nul = charset_decoded.replace('\0', "");
    let html_unescaped = unescape_html_entities(&without_nul);
    let js_unescaped = unescape_js_hex_unicode(&html_unescaped);
    let final_str = js_unescaped.replace('\0', "");
    let out_bytes = final_str.into_bytes();
    let changed = out_bytes != bytes;
    (out_bytes, changed, gbk, wide, overlong)
}

fn decode_iisu(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 5 < input.len()
            && (input[i + 1] == b'u' || input[i + 1] == b'U')
            && input[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(hex_str) = std::str::from_utf8(&input[i + 2..i + 6]) {
                if let Ok(code) = u16::from_str_radix(hex_str, 16) {
                    if let Some(ch) = char::from_u32(u32::from(code)) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn unescape_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'&' {
            // 1. Standard semicolon-terminated entity (allowing arbitrary leading zeros up to 32 bytes).
            if let Some(semi_rel) = bytes[i..].iter().take(32).position(|&b| b == b';') {
                let entity = &input[i + 1..i + semi_rel];
                if let Some(ch) = decode_html_entity(entity) {
                    out.push(ch);
                    i += semi_rel + 1;
                    continue;
                }
            }
            // 2. Semicolon-less numeric entity (e.g. `&#60`, `&#x3c`, `&#x09`).
            if i + 2 < bytes.len() && bytes[i + 1] == b'#' {
                let is_hex = matches!(bytes[i + 2], b'x' | b'X');
                let num_start = i + if is_hex { 3 } else { 2 };
                let mut num_end = num_start;
                while num_end < bytes.len()
                    && num_end - num_start < 24
                    && ((is_hex && bytes[num_end].is_ascii_hexdigit())
                        || (!is_hex && bytes[num_end].is_ascii_digit()))
                {
                    num_end += 1;
                }
                if num_end > num_start {
                    let slice = &input[num_start..num_end];
                    let trimmed = slice.trim_start_matches('0');
                    let digits = if trimmed.is_empty() { "0" } else { trimmed };
                    let code = if is_hex {
                        u32::from_str_radix(digits, 16).ok()
                    } else {
                        digits.parse::<u32>().ok()
                    };
                    if let Some(ch) = code.and_then(char::from_u32) {
                        out.push(ch);
                        i = num_end;
                        if i < bytes.len() && bytes[i] == b';' {
                            i += 1;
                        }
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_html_entity(entity: &str) -> Option<char> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let trimmed = hex.trim_start_matches('0');
        let digits = if trimmed.is_empty() { "0" } else { trimmed };
        return u32::from_str_radix(digits, 16)
            .ok()
            .and_then(char::from_u32);
    }
    if let Some(dec) = entity.strip_prefix('#') {
        if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let trimmed = dec.trim_start_matches('0');
        let digits = if trimmed.is_empty() { "0" } else { trimmed };
        return digits.parse::<u32>().ok().and_then(char::from_u32);
    }
    match entity.to_ascii_lowercase().as_str() {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "amp" => Some('&'),
        "colon" => Some(':'),
        "tab" => Some('\t'),
        "newline" => Some('\n'),
        _ => None,
    }
}

fn unescape_js_hex_unicode(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            // ES6 `\u{...}` (1..=6 hex digits)
            if matches!(bytes[i + 1], b'u' | b'U') && i + 3 < bytes.len() && bytes[i + 2] == b'{' {
                if let Some(close_rel) = bytes[i + 3..].iter().take(12).position(|&b| b == b'}') {
                    let hex_bytes = &bytes[i + 3..i + 3 + close_rel];
                    if !hex_bytes.is_empty() && hex_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
                        if let Ok(hex_str) = std::str::from_utf8(hex_bytes) {
                            let trimmed = hex_str.trim_start_matches('0');
                            let digits = if trimmed.is_empty() { "0" } else { trimmed };
                            if let Ok(code) = u32::from_str_radix(digits, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i = i + 3 + close_rel + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            if matches!(bytes[i + 1], b'u' | b'U')
                && i + 5 < bytes.len()
                && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                    if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
            } else if matches!(bytes[i + 1], b'x' | b'X')
                && i + 3 < bytes.len()
                && bytes[i + 2..i + 4].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                    if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 4;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Folds `/*...*/` inline comments into single spaces while exposing MySQL `/*!...*/` bodies
/// so obfuscated payloads like `UN/**/ION/*!50000 SELECT*/` canonicalize cleanly in O(N) time.
pub fn fold_sql_inline_comments(input: &str) -> String {
    if !input.contains("/*") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let is_mysql_cond = i + 2 < bytes.len() && bytes[i + 2] == b'!';
            let search_start = i + if is_mysql_cond { 3 } else { 2 };
            if let Some(end_rel) = bytes[search_start..].windows(2).position(|w| w == b"*/") {
                let inner = &input[search_start..search_start + end_rel];
                if is_mysql_cond {
                    // Strip 5- or 6-digit MySQL version prefix inside /*!50000 ... */
                    let digit_len = inner.bytes().take_while(|b| b.is_ascii_digit()).count();
                    let body = if matches!(digit_len, 5 | 6)
                        && inner
                            .as_bytes()
                            .get(digit_len)
                            .is_none_or(|b| !b.is_ascii_digit())
                    {
                        &inner[digit_len..]
                    } else {
                        inner
                    };
                    out.push(' ');
                    out.push_str(body.trim());
                    out.push(' ');
                } else {
                    out.push(' ');
                }
                i = search_start + end_rel + 2;
                continue;
            }
            // No closing `*/` exists anywhere in the remainder: emit verbatim and exit in O(N).
            out.push_str(&input[i..]);
            break;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
