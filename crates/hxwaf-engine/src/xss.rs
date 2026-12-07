//! Pure-Rust HTML/JS lexical state-machine detector for Cross-Site Scripting (XSS).
//!
//! Avoids false positives on mathematical comparisons (`1 < 2 and 3 > 1`) or benign English
//! while detecting dangerous HTML tags, event handlers, URI schemes, attribute breakouts, and template sinks.

use hxwaf_core::{CooperativeBudget, Signal};
use hxwaf_normalize::NormalizedValue;

const DANGEROUS_TAGS: &[&str] = &[
    "script", "svg", "iframe", "object", "embed", "img", "body", "details", "math", "video",
    "audio", "form", "meta", "marquee", "input", "link", "style", "base",
];

pub fn analyze_xss(
    field: &str,
    value: &NormalizedValue,
    paranoia_level: u8,
    budget: &mut CooperativeBudget,
) -> Vec<Signal> {
    let text = value.decoded.as_str();
    if text.trim().is_empty() || !budget.consume() {
        return Vec::new();
    }

    let lower = text.to_ascii_lowercase();
    let mut signals = Vec::new();

    // 1. Scan HTML-like `<tag ...>` structures (requires tag name starting directly after `<` or `</`).
    if let Some((tag, _has_exec_attr)) = scan_dangerous_html_tag(&lower, paranoia_level, budget) {
        signals.push(Signal {
            source: format!("semantic:xss:tag:{tag}"),
            score: 10,
            confidence: 0.96,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    // 2. Executable URI schemes (`javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`).
    if contains_dangerous_uri_scheme(&lower, paranoia_level) {
        signals.push(Signal {
            source: "semantic:xss:uri-scheme".to_string(),
            score: 10,
            confidence: 0.95,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    // 3. Attribute breakout + inline event handler (`" onmouseover=`, `' onfocus=`, `autofocus onfocus=alert(1)`).
    if has_event_handler_attr(&lower, paranoia_level) {
        let score = if lower.contains('\'')
            || lower.contains('"')
            || lower.contains('<')
            || lower.contains('(')
        {
            10
        } else if paranoia_level >= 2 {
            7
        } else {
            0
        };
        if score > 0 {
            signals.push(Signal {
                source: "semantic:xss:event-handler".to_string(),
                score,
                confidence: 0.91,
                field: field.to_string(),
                evidence: truncate_evidence(text),
            });
            return signals;
        }
    }

    // 4. Prototype / SSTI-style template sinks (`{{constructor`, `document.cookie`) at PL2+.
    if paranoia_level >= 2 && (lower.contains("{{constructor") || lower.contains("document.cookie"))
    {
        signals.push(Signal {
            source: "semantic:xss:pl2-dom-or-template-sink".to_string(),
            score: 7,
            confidence: 0.80,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
    }

    signals
}

fn is_unconditional_tag(tag: &str) -> bool {
    matches!(tag, "script" | "iframe" | "svg" | "object" | "embed")
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut end = idx.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn scan_dangerous_html_tag(
    lower: &str,
    paranoia_level: u8,
    budget: &mut CooperativeBudget,
) -> Option<(String, bool)> {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i.is_multiple_of(64) && !budget.consume() {
            break;
        }
        if bytes[i] == b'<' {
            let mut pos = i + 1;
            if pos < bytes.len() && bytes[pos] == b'/' {
                pos += 1;
            }
            // HTML5 tag names must immediately follow `<` or `</` (no leading whitespace: `< object` is not a tag).
            let name_start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_alphanumeric() {
                pos += 1;
            }
            if pos > name_start {
                let tag = &lower[name_start..pos];
                let bounded_by_delim = pos < bytes.len()
                    && (bytes[pos].is_ascii_whitespace() || matches!(bytes[pos], b'>' | b'/'));
                if bounded_by_delim && DANGEROUS_TAGS.contains(&tag) {
                    let tail_end = floor_char_boundary(lower, pos.saturating_add(512));
                    let tail = &lower[pos..tail_end];
                    let has_close_or_attr = tail.contains('>')
                        || tail.contains("src=")
                        || tail.contains("href=")
                        || has_event_handler_attr(tail, paranoia_level.max(2));
                    if has_close_or_attr {
                        let has_exec_attr = has_event_handler_attr(tail, paranoia_level.max(2))
                            || contains_dangerous_uri_scheme(tail, paranoia_level.max(2))
                            || tail.contains("srcdoc=");
                        if has_exec_attr || is_unconditional_tag(tag) {
                            return Some((tag.to_string(), has_exec_attr));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn contains_dangerous_uri_scheme(lower: &str, paranoia_level: u8) -> bool {
    let compact: String = lower.chars().filter(|c| !(*c as u32 <= 0x20)).collect();
    if compact.contains("vbscript:")
        || compact.contains("data:text/html")
        || compact.contains("data:image/svg+xml")
        || compact.contains("data:application/xhtml+xml")
    {
        return true;
    }
    if let Some(idx) = compact.find("javascript:") {
        if paranoia_level >= 3 {
            return true;
        }
        let after = &compact[idx + "javascript:".len()..];
        return after.contains('(')
            || after.starts_with("//")
            || after.contains(';')
            || after.contains('=')
            || after.contains('%')
            || after.contains('<')
            || after.contains("alert")
            || after.contains("confirm")
            || after.contains("prompt")
            || after.contains("eval")
            || after.contains("void")
            || after.contains("document")
            || after.contains("location")
            || after.contains("cookie")
            || after.contains("fetch");
    }
    false
}

fn has_event_handler_attr(lower: &str, paranoia_level: u8) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' && bytes[i + 2].is_ascii_alphabetic() {
            let preceded_by_boundary = i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'"' | b'\'' | b'`' | b'/' | b'<'
                );
            if preceded_by_boundary {
                let mut end = i + 2;
                while end < bytes.len() && bytes[end].is_ascii_alphabetic() && end - i <= 36 {
                    end += 1;
                }
                let mut eq_pos = end;
                while eq_pos < bytes.len() && bytes[eq_pos].is_ascii_whitespace() {
                    eq_pos += 1;
                }
                if eq_pos < bytes.len() && bytes[eq_pos] == b'=' && end - i >= 5 {
                    let event_name = &lower[i..end];
                    if is_known_dom_event(event_name)
                        || (paranoia_level >= 2 && event_name.len() >= 6)
                    {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn is_known_dom_event(ev: &str) -> bool {
    matches!(
        ev,
        "onload"
            | "onerror"
            | "onmouseover"
            | "onmouseenter"
            | "onmouseleave"
            | "onmousemove"
            | "onmousedown"
            | "onmouseup"
            | "onclick"
            | "ondblclick"
            | "onauxclick"
            | "oncontextmenu"
            | "onfocus"
            | "onfocusin"
            | "onfocusout"
            | "onblur"
            | "oninput"
            | "onbeforeinput"
            | "onchange"
            | "onsubmit"
            | "onreset"
            | "onselect"
            | "oninvalid"
            | "onsearch"
            | "onkeydown"
            | "onkeyup"
            | "onkeypress"
            | "ontoggle"
            | "onbeforetoggle"
            | "onstart"
            | "onfinish"
            | "onbounce"
            | "onloadeddata"
            | "onloadedmetadata"
            | "oncanplay"
            | "oncanplaythrough"
            | "onplay"
            | "onplaying"
            | "onended"
            | "onanimationstart"
            | "onanimationend"
            | "ontransitionend"
            | "onpointerover"
            | "onpointerenter"
            | "onpointerdown"
            | "onpointermove"
            | "onpointerleave"
            | "onpageshow"
            | "onpagehide"
            | "onpopstate"
            | "onhashchange"
            | "onmessage"
            | "onunload"
            | "onbeforeunload"
            | "onabort"
            | "onscroll"
            | "onscrollend"
            | "onwheel"
            | "onresize"
            | "oncopy"
            | "oncut"
            | "onpaste"
            | "ondrag"
            | "ondrop"
            | "onshow"
            | "oncontentvisibilityautostatechange"
    )
}

fn truncate_evidence(s: &str) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= 96 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}
