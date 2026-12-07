//! Pure-Rust OS Command Injection (CMDi), JNDI lookup, and Path Traversal semantic detector.

use hxwaf_core::{CooperativeBudget, Signal};
use hxwaf_normalize::NormalizedValue;

const SHELL_COMMANDS: &[&str] = &[
    "cat",
    "id",
    "whoami",
    "uname",
    "wget",
    "curl",
    "nc",
    "ncat",
    "netcat",
    "bash",
    "sh",
    "zsh",
    "dash",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "chmod",
    "chown",
    "base64",
    "ping",
    "env",
    "printenv",
    "ls",
    "head",
    "tail",
    "awk",
    "sed",
    "grep",
    "find",
    "xargs",
    "nslookup",
    "dig",
    "host",
    "telnet",
    "socat",
    "ifconfig",
    "ip",
    "ss",
    "netstat",
    "ps",
    "kill",
    "tar",
    "dd",
    "powershell",
    "cmd.exe",
];

fn is_unambiguous_argless_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "id" | "whoami" | "uname" | "env" | "printenv" | "ls" | "ps" | "ifconfig"
    )
}

pub fn analyze_cmdi(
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

    // 1. JNDI remote classloading lookup (including nested `${lower:j}` / `${::-j}` obfuscation)
    if is_jndi_lookup(&lower) {
        signals.push(Signal {
            source: "semantic:cmdi:jndi-lookup".to_string(),
            score: 10,
            confidence: 0.99,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    // 2. Shell interpreter paths & traversal targets
    if lower.contains("/bin/sh")
        || lower.contains("/bin/bash")
        || lower.contains("/etc/passwd")
        || lower.contains("/etc/shadow")
        || lower.contains("win.ini")
        || lower.contains("c:\\windows\\system32\\cmd.exe")
    {
        signals.push(Signal {
            source: "semantic:cmdi:os-target-or-shell".to_string(),
            score: 10,
            confidence: 0.97,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    // 3. `${IFS}` shell whitespace obfuscation + command separator chains (`; cmd`, `| cmd`, `$(cmd)`, `` `cmd` ``)
    let ifs_normalized = lower.replace("${ifs}", " ").replace("$ifs", " ");
    if lower.contains("${ifs}") || has_shell_command_chain(&ifs_normalized, paranoia_level, budget)
    {
        signals.push(Signal {
            source: "semantic:cmdi:shell-chain".to_string(),
            score: 10,
            confidence: 0.94,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    // 4. Relative path traversal `../..` or `..\..`
    if count_traversal_segments(&lower) >= 2 {
        signals.push(Signal {
            source: "semantic:cmdi:path-traversal".to_string(),
            score: 10,
            confidence: 0.92,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
    }

    signals
}

fn is_jndi_lookup(lower: &str) -> bool {
    let has_proto = |s: &str| {
        s.contains("ldap:")
            || s.contains("ldaps:")
            || s.contains("rmi:")
            || s.contains("dns:")
            || s.contains("iiop:")
    };
    if lower.contains("${jndi:") && has_proto(lower) {
        return true;
    }
    if lower.contains("${") {
        let collapsed = collapse_nested_lookups(lower);
        if collapsed.contains("${jndi:") && has_proto(&collapsed) {
            return true;
        }
        // Fallback: nested `${...${...` with `jndi` and protocol keywords inside `${...}`
        if lower.contains("${")
            && collapsed.contains("jndi")
            && (collapsed.contains("ldap")
                || collapsed.contains("ldaps")
                || collapsed.contains("rmi")
                || collapsed.contains("dns"))
            && lower.matches("${").count() >= 2
        {
            return true;
        }
    }
    false
}

/// Strips inner `${lower:x}`, `${upper:x}`, `${::-x}` wrappers used in Log4Shell bypasses.
fn collapse_nested_lookups(s: &str) -> String {
    let mut cur = s.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(cur.len());
        let bytes = cur.as_bytes();
        let mut i = 0usize;
        let mut changed = false;
        while i < bytes.len() {
            if i + 2 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
                // Only collapse leaf `${...}` expressions containing no nested `${`.
                if let Some(close_rel) = cur[i + 2..].find('}') {
                    let inner = &cur[i + 2..i + 2 + close_rel];
                    if !inner.contains("${") && !inner.starts_with("jndi:") {
                        if let Some((_, val)) = inner.rsplit_once(':') {
                            out.push_str(val);
                            i = i + 2 + close_rel + 1;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            let ch = cur[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

fn has_shell_command_chain(
    lower: &str,
    paranoia_level: u8,
    budget: &mut CooperativeBudget,
) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut steps = 0usize;

    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(64) && !budget.consume() {
            return false;
        }
        let sep_len = match bytes[i] {
            b';' | b'|' | b'\n' | b'`' => 1,
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => 2,
            b'&' if paranoia_level >= 2 => 1,
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => 2,
            _ => 0,
        };
        if sep_len == 0 {
            i += 1;
            continue;
        }
        let sep_byte = bytes[i];
        let mut pos = i + sep_len;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        // Skip optional subshell/brace grouping (`;(id)`, `;{cat,/etc/hosts}`).
        let mut in_group = false;
        while pos < bytes.len() && matches!(bytes[pos], b'(' | b'{') {
            in_group = true;
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }

        let cmd_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric()
                || matches!(
                    bytes[pos],
                    b'_' | b'-' | b'.' | b'/' | b'\'' | b'"' | b'\\' | b'?' | b'*'
                ))
        {
            pos += 1;
        }

        if pos > cmd_start {
            let raw_tok = &lower[cmd_start..pos];
            // Normalize inline quote/backslash splitting (`c''at` / `c\at` -> `cat`)
            let clean_tok: String = raw_tok
                .chars()
                .filter(|&c| !matches!(c, '\'' | '"' | '\\'))
                .collect();
            let base_cmd = clean_tok.rsplit('/').next().unwrap_or(&clean_tok);
            let matched_cmd = SHELL_COMMANDS.contains(&base_cmd)
                || (base_cmd.contains('?') && matches_glob_cmd(base_cmd));

            if matched_cmd {
                let after = &bytes[pos..];
                let rest_str = &lower[pos..];
                let has_shell_delims = after.first().is_some_and(|b| {
                    matches!(
                        b,
                        b')' | b'}' | b'`' | b';' | b'|' | b'<' | b'>' | b',' | b'&'
                    )
                });
                let at_eol = after.is_empty();
                let has_ws = after.first().is_some_and(|b| b.is_ascii_whitespace());

                if matches!(sep_byte, b'`') || sep_len == 2 || in_group || has_shell_delims {
                    return true;
                }
                if (at_eol && (is_unambiguous_argless_cmd(base_cmd) || sep_byte != b'\n'))
                    || (at_eol && sep_byte == b'\n' && is_unambiguous_argless_cmd(base_cmd))
                {
                    return true;
                }
                if has_ws {
                    let arg_tail = rest_str.trim_start();
                    let line_tail = arg_tail.split('\n').next().unwrap_or(arg_tail);
                    let has_shell_arg_syntax = line_tail.contains('/')
                        || line_tail.contains('-')
                        || line_tail.contains('$')
                        || line_tail.contains('`')
                        || line_tail.contains('<')
                        || line_tail.contains('>')
                        || line_tail.contains(';')
                        || line_tail.contains('|')
                        || line_tail.contains('=');
                    let looks_like_prose = sep_byte == b'\n'
                        || (sep_byte == b'|'
                            && i > 0
                            && bytes[i - 1].is_ascii_whitespace()
                            && !has_shell_arg_syntax);
                    if !looks_like_prose || has_shell_arg_syntax || paranoia_level >= 2 {
                        return true;
                    }
                }
            }
        }
        i = pos.max(i + sep_len);
    }

    false
}

fn matches_glob_cmd(tok: &str) -> bool {
    SHELL_COMMANDS.iter().any(|&cmd| {
        cmd.len() == tok.len()
            && cmd
                .bytes()
                .zip(tok.bytes())
                .all(|(c, t)| t == b'?' || c == t)
    })
}

fn count_traversal_segments(lower: &str) -> usize {
    lower.matches("../").count() + lower.matches("..\\").count()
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
