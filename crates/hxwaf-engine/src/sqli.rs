//! Pure-Rust deterministic SQL lexical tokenizer and structural fingerprint classifier.
//!
//! Avoids backtracking regexes and separates structural SQL injection syntax (tautologies,
//! UNION SELECT, stacked queries, time/error-based functions) from natural language prose.

use hxwaf_core::{CooperativeBudget, Signal};
use hxwaf_normalize::NormalizedValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlTokKind {
    Num,     // '1'
    BoolLit, // 'b' (TRUE / FALSE / NULL)
    Str,     // 's'
    Ident,   // 'n'
    Keyword, // 'k'
    Union,   // 'U'
    LogicOp, // '&'
    Not,     // '!'
    CmpOp,   // 'o' (=, !=, <>, <, <=, >, >=)
    WordCmp, // 'w' (LIKE, RLIKE, REGEXP, IS)
    Func,    // 'f'
    Semi,    // ';'
    LParen,  // '('
    RParen,  // ')'
    Comma,   // ','
}

impl SqlTokKind {
    fn tag(self) -> char {
        match self {
            Self::Num => '1',
            Self::BoolLit => 'b',
            Self::Str => 's',
            Self::Ident => 'n',
            Self::Keyword => 'k',
            Self::Union => 'U',
            Self::LogicOp => '&',
            Self::Not => '!',
            Self::CmpOp => 'o',
            Self::WordCmp => 'w',
            Self::Func => 'f',
            Self::Semi => ';',
            Self::LParen => '(',
            Self::RParen => ')',
            Self::Comma => ',',
        }
    }
}

#[derive(Debug, Clone)]
struct SqlToken {
    kind: SqlTokKind,
    upper: String,
}

#[derive(Debug, Default)]
struct TokenizeMeta {
    tokens: Vec<SqlToken>,
    has_comment: bool,
    has_hex_literal: bool,
    has_high_risk_func: bool,
    has_system_schema: bool,
    has_waitfor_delay: bool,
}

pub fn analyze_sqli(
    field: &str,
    value: &NormalizedValue,
    paranoia_level: u8,
    budget: &mut CooperativeBudget,
) -> Vec<Signal> {
    let text = value.canonical_sql.as_str();
    if text.trim().is_empty() || !budget.consume() {
        return Vec::new();
    }

    let mut signals = Vec::new();

    if value.wide_byte_escape_suspected && contains_sql_hint(&value.canonical_sql) {
        signals.push(Signal {
            source: "semantic:sqli:wide-byte".to_string(),
            score: 10,
            confidence: 0.96,
            field: field.to_string(),
            evidence: truncate_evidence(text),
        });
        return signals;
    }

    let squote_cand = format!("'{text}");
    let dquote_cand = format!("\"{text}");
    let mut contexts: Vec<(&str, &str, bool)> = vec![
        ("raw", text, true),
        ("squote", &squote_cand, true),
        ("dquote", &dquote_cand, true),
    ];
    if text.contains("\\'") || text.contains("\\\"") {
        contexts.push(("squote-nobs", &squote_cand, false));
    }

    for (ctx_name, candidate, backslash_escapes) in contexts {
        if !budget.consume() {
            break;
        }
        let meta = tokenize_sql(candidate, budget, backslash_escapes);
        if let Some((score, conf, reason)) = classify_tokens(&meta, paranoia_level, ctx_name) {
            signals.push(Signal {
                source: format!("semantic:sqli:{ctx_name}:{reason}"),
                score,
                confidence: conf,
                field: field.to_string(),
                evidence: truncate_evidence(text),
            });
            break;
        }
    }

    signals
}

fn contains_sql_hint(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    u.contains(" OR ")
        || u.contains(" AND ")
        || u.contains("UNION")
        || u.contains("SELECT")
        || u.contains("--")
        || u.contains("1=1")
}

fn is_system_schema_marker(upper: &str) -> bool {
    upper.starts_with("INFORMATION_SCHEMA.")
        || upper == "INFORMATION_SCHEMA"
        || upper == "SYS.USER_TABLES"
        || upper.starts_with("PG_CATALOG.")
        || upper == "MYSQL.USER"
}

fn tokenize_sql(
    input: &str,
    budget: &mut CooperativeBudget,
    backslash_escapes: bool,
) -> TokenizeMeta {
    let bytes = input.as_bytes();
    let mut meta = TokenizeMeta::default();
    let mut i = 0usize;
    let mut steps = 0usize;

    while i < bytes.len() && meta.tokens.len() < 512 {
        steps += 1;
        if steps.is_multiple_of(16) && !budget.consume() {
            break;
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Single-line SQL comments `--` / `#`: skip only until `\n` (not EOF!), preserving stacked/multi-line payloads.
        if (b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-') || (b == b'#') {
            meta.has_comment = true;
            if let Some(nl_rel) = bytes[i..].iter().position(|&c| c == b'\n') {
                i += nl_rel + 1;
                continue;
            }
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            meta.has_comment = true;
            if let Some(end_rel) = bytes[i + 2..].windows(2).position(|w| w == b"*/") {
                i += 2 + end_rel + 2;
                continue;
            }
            break;
        }

        // Backtick-quoted SQL identifiers (e.g. `` `information_schema` ``) -> Ident
        if b == b'`' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            let ident = &input[start..i];
            if i < bytes.len() {
                i += 1;
            }
            let upper = ident.to_ascii_uppercase();
            if is_system_schema_marker(&upper) {
                meta.has_system_schema = true;
            }
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::Ident,
                upper,
            });
            continue;
        }

        // Quoted strings ('...' or "...")
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if backslash_escapes && bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::Str,
                upper: String::new(),
            });
            continue;
        }

        // Hex literal 0x... or numeric literal (including scientific notation like `1e0`)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') {
                meta.has_hex_literal = true;
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                // Consume scientific notation suffix `e[+-]?[0-9]+` so `1e0UNION` splits cleanly into `1e0` + `UNION`.
                if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                    let mut exp = i + 1;
                    if exp < bytes.len() && matches!(bytes[exp], b'+' | b'-') {
                        exp += 1;
                    }
                    if exp < bytes.len() && bytes[exp].is_ascii_digit() {
                        while exp < bytes.len() && bytes[exp].is_ascii_digit() {
                            exp += 1;
                        }
                        i = exp;
                    }
                }
            }
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::Num,
                upper: input[start..i].to_ascii_uppercase(),
            });
            continue;
        }

        // Multi-char operators
        if b == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::LogicOp,
                upper: "||".to_string(),
            });
            i += 2;
            continue;
        }
        if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::LogicOp,
                upper: "&&".to_string(),
            });
            i += 2;
            continue;
        }
        if (b == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'=')
            || (b == b'<' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'=' | b'>'))
            || (b == b'>' && i + 1 < bytes.len() && bytes[i + 1] == b'=')
        {
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::CmpOp,
                upper: input[i..i + 2].to_ascii_uppercase(),
            });
            i += 2;
            continue;
        }
        if matches!(b, b'=' | b'<' | b'>') {
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::CmpOp,
                upper: (b as char).to_string(),
            });
            i += 1;
            continue;
        }

        match b {
            b';' => {
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::Semi,
                    upper: ";".to_string(),
                });
                i += 1;
                continue;
            }
            b'(' => {
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::LParen,
                    upper: "(".to_string(),
                });
                i += 1;
                continue;
            }
            b')' => {
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::RParen,
                    upper: ")".to_string(),
                });
                i += 1;
                continue;
            }
            b',' => {
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::Comma,
                    upper: ",".to_string(),
                });
                i += 1;
                continue;
            }
            _ => {}
        }

        // System variable @@version etc.
        if b == b'@' && i + 1 < bytes.len() && bytes[i + 1] == b'@' {
            meta.has_system_schema = true;
            i += 2;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            meta.tokens.push(SqlToken {
                kind: SqlTokKind::Ident,
                upper: "@@VAR".to_string(),
            });
            continue;
        }

        // Identifier / SQL Keyword / SQL Function
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
            {
                i += 1;
            }
            let word = &input[start..i];
            let upper = word.to_ascii_uppercase();

            if is_system_schema_marker(&upper) {
                meta.has_system_schema = true;
            }
            if matches!(upper.as_str(), "DELAY" | "TIME")
                && meta
                    .tokens
                    .last()
                    .is_some_and(|t| t.kind == SqlTokKind::Keyword && t.upper == "WAITFOR")
            {
                meta.has_waitfor_delay = true;
            }

            // Skip UNION ALL / UNION DISTINCT modifiers so `UNION ALL SELECT` & `UNION DISTINCT SELECT` fold to `Uk`.
            if matches!(upper.as_str(), "ALL" | "DISTINCT")
                && meta
                    .tokens
                    .last()
                    .is_some_and(|t| t.kind == SqlTokKind::Union)
            {
                continue;
            }

            let mut look = i;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            let followed_by_paren = look < bytes.len() && bytes[look] == b'(';

            if followed_by_paren && is_high_risk_sql_func(&upper) {
                meta.has_high_risk_func = true;
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::Func,
                    upper,
                });
                continue;
            }
            if followed_by_paren && is_common_sql_func(&upper) {
                meta.tokens.push(SqlToken {
                    kind: SqlTokKind::Func,
                    upper,
                });
                continue;
            }

            let kind = match upper.as_str() {
                "UNION" => SqlTokKind::Union,
                "AND" | "OR" | "XOR" => SqlTokKind::LogicOp,
                "NOT" => SqlTokKind::Not,
                "LIKE" | "RLIKE" | "REGEXP" | "IS" => SqlTokKind::WordCmp,
                "TRUE" | "FALSE" | "NULL" => SqlTokKind::BoolLit,
                w if is_sql_keyword(w) => SqlTokKind::Keyword,
                _ => SqlTokKind::Ident,
            };
            meta.tokens.push(SqlToken { kind, upper });
            continue;
        }

        i += 1;
    }

    meta
}

fn classify_tokens(
    meta: &TokenizeMeta,
    paranoia_level: u8,
    ctx_name: &str,
) -> Option<(u32, f32, &'static str)> {
    let non_raw_ctx = ctx_name != "raw";

    if (meta.has_high_risk_func || meta.has_waitfor_delay || meta.has_system_schema)
        && meta.tokens.len() >= 2
    {
        return Some((10, 0.97, "high-risk-func-or-schema"));
    }

    let sig: String = meta.tokens.iter().map(|t| t.kind.tag()).collect();

    // 1. UNION [ALL|DISTINCT] [(] SELECT structural pattern & HPP comma-joined `UNION,SELECT`
    for win in meta.tokens.windows(2) {
        if win[0].kind == SqlTokKind::Union
            && win[1].kind == SqlTokKind::Keyword
            && win[1].upper == "SELECT"
        {
            return Some((10, 0.98, "union-select"));
        }
    }
    for win in meta.tokens.windows(3) {
        if win[0].kind == SqlTokKind::Union
            && matches!(win[1].kind, SqlTokKind::Comma | SqlTokKind::LParen)
            && win[2].kind == SqlTokKind::Keyword
            && win[2].upper == "SELECT"
        {
            return Some((10, 0.96, "union-select"));
        }
    }

    // 2. Boolean tautology, parenthesized/unary/subquery & logic injection
    const TAUTOLOGY_FINGERPRINTS: &[&str] = &[
        "s&1o1", "s&sos", "1&sos", "n&1o1", "n&sos", ")&1o1", ")&sos", "s&1&1", "s&1&s", "s&(1o1)",
        "1&(1o1)", "s&!1", "s&b", "1&b",
    ];
    for pat in TAUTOLOGY_FINGERPRINTS {
        if (*pat == "1&b" || *pat == "s&b") && !(meta.has_comment || non_raw_ctx) {
            continue;
        }
        if sig.contains(pat) {
            return Some((10, 0.95, "boolean-tautology"));
        }
    }

    // Check `1&1o1` (e.g. `1 OR 1=1`, `1<1 OR 2>1`) while avoiding false positives on benign math
    // comparisons like `1 < 2 and 3 > 1`.
    for (idx, win) in meta.tokens.windows(5).enumerate() {
        if win[0].kind == SqlTokKind::Num
            && win[1].kind == SqlTokKind::LogicOp
            && win[2].kind == SqlTokKind::Num
            && win[3].kind == SqlTokKind::CmpOp
            && win[4].kind == SqlTokKind::Num
        {
            let is_or_op = matches!(win[1].upper.as_str(), "OR" | "||" | "XOR");
            let preceded_by_cmp = idx > 0 && meta.tokens[idx - 1].kind == SqlTokKind::CmpOp;
            let is_eq_cmp = matches!(win[3].upper.as_str(), "=" | "!=" | "<>");
            if is_or_op || !preceded_by_cmp || is_eq_cmp || meta.has_comment {
                return Some((10, 0.95, "boolean-tautology"));
            }
        }
    }
    // Check `1o1&1` (e.g. `1=1 AND 1=1`) when equality/inequality SQL comparison or comment is present.
    for win in meta.tokens.windows(5) {
        if win[0].kind == SqlTokKind::Num
            && win[1].kind == SqlTokKind::CmpOp
            && win[2].kind == SqlTokKind::Num
            && win[3].kind == SqlTokKind::LogicOp
            && win[4].kind == SqlTokKind::Num
            && (matches!(win[1].upper.as_str(), "=" | "!=" | "<>") || meta.has_comment)
        {
            return Some((10, 0.95, "boolean-tautology"));
        }
    }
    // Check SQL word comparisons (`1 OR 1 LIKE 1`, `'a' OR 'x' LIKE 'x'`) when quote breakout or SQL comment or `OR`
    for win in meta.tokens.windows(5) {
        if matches!(win[0].kind, SqlTokKind::Num | SqlTokKind::Str)
            && win[1].kind == SqlTokKind::LogicOp
            && matches!(win[2].kind, SqlTokKind::Num | SqlTokKind::Str)
            && win[3].kind == SqlTokKind::WordCmp
            && win[4].kind == win[2].kind
            && (matches!(win[1].upper.as_str(), "OR" | "||") || non_raw_ctx || meta.has_comment)
        {
            return Some((10, 0.93, "boolean-tautology"));
        }
    }

    if (meta.has_comment || non_raw_ctx)
        && (sig.contains("1&1") || sig.contains("s&1") || sig.contains("1&!1"))
    {
        return Some((10, 0.92, "logic-comment"));
    }

    // Subquery blind SQLi (`1 AND (SELECT ...)` / `' OR (SELECT ...)`)
    for win in meta.tokens.windows(3) {
        if win[0].kind == SqlTokKind::LogicOp
            && win[1].kind == SqlTokKind::LParen
            && win[2].kind == SqlTokKind::Keyword
            && win[2].upper == "SELECT"
        {
            return Some((10, 0.96, "subquery-injection"));
        }
    }

    // 3. Stacked query injection (`; SELECT ... FROM`, `; DROP TABLE`, `; UPDATE ... SET`, etc.)
    for (idx, win) in meta.tokens.windows(2).enumerate() {
        if win[0].kind == SqlTokKind::Semi
            && win[1].kind == SqlTokKind::Keyword
            && is_stacked_dml_or_ddl(&win[1].upper)
            && (has_stacked_sql_clause(&meta.tokens[idx + 1..]) || paranoia_level >= 2)
        {
            return Some((10, 0.96, "stacked-query"));
        }
    }

    // 4. Function injection (`1 AND BENCHMARK(...)`, `1 AND SUBSTR(user(),1,1)='a'`)
    if sig.contains("&f(") || sig.contains(";f(") || sig.contains("of(") {
        return Some((10, 0.92, "sql-func-injection"));
    }

    // 5. Higher Paranoia Levels (PL2 / PL3 / PL4)
    if paranoia_level >= 2 {
        if meta.has_hex_literal && meta.tokens.iter().any(|t| t.kind == SqlTokKind::Keyword) {
            return Some((7, 0.80, "pl2-hex-keyword"));
        }
        if meta.has_comment && meta.tokens.iter().any(|t| t.kind == SqlTokKind::CmpOp) {
            return Some((6, 0.78, "pl2-cmp-comment"));
        }
    }
    if paranoia_level >= 3 && (sig.contains("s&1") || sig.contains("1&1")) {
        return Some((5, 0.72, "pl3-logic-pair"));
    }
    if paranoia_level >= 4
        && (meta.has_comment || meta.tokens.iter().any(|t| t.kind == SqlTokKind::CmpOp))
        && meta.tokens.iter().any(|t| t.kind == SqlTokKind::Keyword)
    {
        return Some((8, 0.75, "pl4-sql-marker"));
    }

    None
}

fn has_stacked_sql_clause(after_semi: &[SqlToken]) -> bool {
    let first = &after_semi[0];
    match first.upper.as_str() {
        "EXEC" | "EXECUTE" | "DECLARE" | "WAITFOR" => after_semi.len() >= 2,
        "SELECT" => after_semi.iter().skip(1).any(|t| {
            (t.kind == SqlTokKind::Keyword && matches!(t.upper.as_str(), "FROM" | "WHERE"))
                || matches!(
                    t.kind,
                    SqlTokKind::Num | SqlTokKind::Func | SqlTokKind::LParen
                )
                || t.upper == "@@VAR"
        }),
        "INSERT" => after_semi
            .iter()
            .skip(1)
            .any(|t| t.kind == SqlTokKind::Keyword && t.upper == "INTO"),
        "UPDATE" => after_semi
            .iter()
            .skip(1)
            .any(|t| t.kind == SqlTokKind::Keyword && t.upper == "SET"),
        "DELETE" => after_semi
            .iter()
            .skip(1)
            .any(|t| t.kind == SqlTokKind::Keyword && t.upper == "FROM"),
        "DROP" | "ALTER" | "CREATE" => after_semi.iter().skip(1).any(|t| {
            t.kind == SqlTokKind::Keyword
                && matches!(
                    t.upper.as_str(),
                    "TABLE" | "DATABASE" | "INDEX" | "VIEW" | "FUNCTION" | "PROCEDURE"
                )
        }),
        _ => false,
    }
}

fn is_high_risk_sql_func(upper: &str) -> bool {
    matches!(
        upper,
        "SLEEP"
            | "BENCHMARK"
            | "PG_SLEEP"
            | "EXTRACTVALUE"
            | "UPDATEXML"
            | "LOAD_FILE"
            | "DBMS_PIPE.RECEIVE_MESSAGE"
            | "UTL_INADDR.GET_HOST_ADDRESS"
    )
}

fn is_common_sql_func(upper: &str) -> bool {
    matches!(
        upper,
        "CONCAT"
            | "CONCAT_WS"
            | "GROUP_CONCAT"
            | "CHAR"
            | "SUBSTR"
            | "SUBSTRING"
            | "MID"
            | "ASCII"
            | "ORD"
            | "IF"
            | "USER"
            | "VERSION"
            | "DATABASE"
            | "SCHEMA"
            | "HEX"
            | "UNHEX"
            | "MD5"
            | "COUNT"
            | "LENGTH"
            | "CAST"
            | "CONVERT"
    )
}

fn is_sql_keyword(upper: &str) -> bool {
    matches!(
        upper,
        "SELECT"
            | "FROM"
            | "WHERE"
            | "INSERT"
            | "INTO"
            | "VALUES"
            | "UPDATE"
            | "SET"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "CREATE"
            | "TABLE"
            | "DATABASE"
            | "INDEX"
            | "VIEW"
            | "FUNCTION"
            | "PROCEDURE"
            | "EXEC"
            | "EXECUTE"
            | "HAVING"
            | "ORDER"
            | "GROUP"
            | "OUTFILE"
            | "DUMPFILE"
            | "LIMIT"
            | "OFFSET"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "DECLARE"
            | "CASE"
            | "JOIN"
            | "WAITFOR"
            | "DELAY"
            | "TIME"
    )
}

fn is_stacked_dml_or_ddl(upper: &str) -> bool {
    matches!(
        upper,
        "SELECT"
            | "INSERT"
            | "UPDATE"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "CREATE"
            | "EXEC"
            | "EXECUTE"
            | "DECLARE"
            | "WAITFOR"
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
