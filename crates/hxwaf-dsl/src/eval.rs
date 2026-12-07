//! Field Catalog v1 AST parser, linear-time compiler, scope matcher, and Shadow/canary evaluator.

use std::net::{IpAddr, Ipv4Addr};

use hxwaf_core::{CooperativeBudget, OverloadLevel};
use hxwaf_normalize::bounded_percent_decode;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::{validate_rule, DslError, RuleMode, RuleScope, RuleSpec};

const MAX_AST_DEPTH: usize = 32;
const MAX_REGEX_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Log,
    Block,
    Score,
}

impl RuleAction {
    pub fn parse(raw: &str) -> Result<Self, DslError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "log" => Ok(Self::Log),
            "block" => Ok(Self::Block),
            "score" => Ok(Self::Score),
            other => Err(DslError::UnsupportedAction(other.to_string())),
        }
    }
}

/// Request attributes exposed by Field Catalog v1.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub request_id: &'a str,
    pub client_ip: IpAddr,
    pub peer_ip: IpAddr,
    pub host: &'a str,
    pub method: &'a str,
    pub uri: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpField {
    ClientIp,
    PeerIp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StrField {
    Host,
    Uri,
    Path,
    Query,
    Method,
    UserAgent,
    Header(String),
}

#[derive(Debug, Clone)]
enum StrMatchOp {
    Eq(String),
    Ne(String),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Matches(Regex),
    InSet(Vec<String>),
}

#[derive(Debug, Clone)]
enum ArgMatchOp {
    Contains(String),
    Matches(Regex),
}

#[derive(Debug, Clone)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    IpIn {
        field: IpField,
        cidrs: Vec<IpNet>,
        negated: bool,
    },
    StrPred {
        field: StrField,
        op: StrMatchOp,
    },
    AnyArg {
        op: ArgMatchOp,
    },
}

#[derive(Debug, Clone)]
struct CompiledScope {
    host: Option<String>,
    path_prefix: Option<String>,
    methods: Vec<String>,
}

impl CompiledScope {
    fn from_scope(scope: &RuleScope) -> Self {
        Self {
            host: scope.host.as_deref().map(normalize_host),
            path_prefix: scope.path_prefix.clone(),
            methods: scope
                .methods
                .iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .collect(),
        }
    }

    fn matches(&self, ctx: &EvalContext<'_>) -> bool {
        if let Some(expected_host) = &self.host {
            if expected_host != "*" && normalize_host(ctx.host) != *expected_host {
                return false;
            }
        }
        if let Some(prefix) = &self.path_prefix {
            if !path_matches_prefix(ctx.path, prefix) {
                return false;
            }
        }
        self.methods.is_empty()
            || self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(ctx.method))
    }
}

/// Pre-compiled, zero-backtracking rule ready for lock-free hot-path evaluation.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub spec: RuleSpec,
    pub action: RuleAction,
    scope: CompiledScope,
    expr: Expr,
}

impl CompiledRule {
    pub fn matches_scope(&self, ctx: &EvalContext<'_>) -> bool {
        self.scope.matches(ctx)
    }

    pub fn eval_expr(&self, ctx: &EvalContext<'_>, budget: &mut CooperativeBudget) -> bool {
        eval_expr(&self.expr, ctx, budget).unwrap_or(false)
    }

    pub fn eval(&self, ctx: &EvalContext<'_>, budget: &mut CooperativeBudget) -> bool {
        if !self.matches_scope(ctx) {
            return false;
        }
        self.eval_expr(ctx, budget)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    pub id: String,
    pub action: RuleAction,
    pub mode: RuleMode,
    pub score: u32,
    pub enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOutcome {
    Allow { rule_id: String },
    Block { rule_id: String },
    Pass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub outcome: PolicyOutcome,
    pub matched_rules: Vec<MatchedRule>,
    pub shadow_hits: Vec<String>,
    pub total_score: u32,
}

/// Compiled immutable policy set swapped atomically via `ArcSwap`.
#[derive(Debug, Clone, Default)]
pub struct CompiledPolicySet {
    rules: Vec<CompiledRule>,
}

impl CompiledPolicySet {
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Validates, compiles, sorts by priority, and optionally runs every rule's built-in self-tests.
    pub fn compile(specs: &[RuleSpec], run_self_tests: bool) -> Result<Self, DslError> {
        let mut compiled = Vec::with_capacity(specs.len());
        for spec in specs {
            let rule = compile_rule(spec)?;
            if run_self_tests {
                verify_rule_self_tests(&rule)?;
            }
            compiled.push(rule);
        }
        compiled.sort_by(|a, b| {
            a.spec
                .priority
                .cmp(&b.spec.priority)
                .then_with(|| a.spec.id.cmp(&b.spec.id))
        });
        Ok(Self { rules: compiled })
    }

    /// Evaluates all scoped rules in priority order with Shadow and deterministic canary rollout semantics.
    pub fn evaluate(
        &self,
        ctx: &EvalContext<'_>,
        budget: &mut CooperativeBudget,
    ) -> PolicyEvaluation {
        self.evaluate_with_overload(ctx, budget, OverloadLevel::L0Normal)
    }

    /// Evaluates rules respecting `OverloadLevel`:
    /// - `L1LightDegrade`: skips `Shadow` rules to shed observability overhead;
    /// - `L2HeavyDegrade`: skips `Shadow`, `Log`, and `Score` rules, retaining only `Enforce` `Allow`/`Block`;
    /// - `L3Survival`: returns immediately without evaluating regular DSL rules.
    pub fn evaluate_with_overload(
        &self,
        ctx: &EvalContext<'_>,
        budget: &mut CooperativeBudget,
        overload: OverloadLevel,
    ) -> PolicyEvaluation {
        if overload == OverloadLevel::L3Survival {
            return PolicyEvaluation {
                outcome: PolicyOutcome::Pass,
                matched_rules: Vec::new(),
                shadow_hits: Vec::new(),
                total_score: 0,
            };
        }

        let mut matched_rules = Vec::new();
        let mut shadow_hits = Vec::new();
        let mut total_score = 0u32;

        for rule in &self.rules {
            if overload >= OverloadLevel::L1LightDegrade && rule.spec.mode == RuleMode::Shadow {
                continue;
            }
            if overload >= OverloadLevel::L2HeavyDegrade
                && matches!(rule.action, RuleAction::Log | RuleAction::Score)
            {
                continue;
            }
            if budget.is_exhausted() {
                break;
            }
            if !rule.eval(ctx, budget) {
                continue;
            }

            let in_canary = is_in_canary(ctx.request_id, &rule.spec.id, rule.spec.canary_percent);
            let enforced = rule.spec.mode == RuleMode::Enforce && in_canary;
            total_score = total_score.saturating_add(rule.spec.score);

            matched_rules.push(MatchedRule {
                id: rule.spec.id.clone(),
                action: rule.action,
                mode: rule.spec.mode,
                score: rule.spec.score,
                enforced,
            });

            match rule.action {
                RuleAction::Allow => {
                    if enforced {
                        return PolicyEvaluation {
                            outcome: PolicyOutcome::Allow {
                                rule_id: rule.spec.id.clone(),
                            },
                            matched_rules,
                            shadow_hits,
                            total_score,
                        };
                    }
                    shadow_hits.push(rule.spec.id.clone());
                }
                RuleAction::Block => {
                    if enforced {
                        return PolicyEvaluation {
                            outcome: PolicyOutcome::Block {
                                rule_id: rule.spec.id.clone(),
                            },
                            matched_rules,
                            shadow_hits,
                            total_score,
                        };
                    }
                    shadow_hits.push(rule.spec.id.clone());
                }
                RuleAction::Log | RuleAction::Score => {
                    if !enforced {
                        shadow_hits.push(rule.spec.id.clone());
                    }
                }
            }
        }

        PolicyEvaluation {
            outcome: PolicyOutcome::Pass,
            matched_rules,
            shadow_hits,
            total_score,
        }
    }
}

/// Compiles a single `RuleSpec` into a linear-time `CompiledRule`.
pub fn compile_rule(spec: &RuleSpec) -> Result<CompiledRule, DslError> {
    validate_rule(spec)?;
    let action = RuleAction::parse(&spec.action)?;
    let tokens = tokenize(&spec.expr)?;
    let mut parser = Parser::new(&tokens);
    let expr = parser.parse_expr(0)?;
    if !parser.is_eof() {
        return Err(DslError::ParseError(format!(
            "unexpected trailing token {:?}",
            parser.peek()
        )));
    }
    Ok(CompiledRule {
        spec: spec.clone(),
        action,
        scope: CompiledScope::from_scope(&spec.scope),
        expr,
    })
}

#[derive(Debug, Deserialize)]
struct StructuredSample {
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    peer_ip: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
}

/// Runs a rule's mandatory positive and negative test cases as a bundle self-check gate.
pub fn verify_rule_self_tests(rule: &CompiledRule) -> Result<(), DslError> {
    for sample in &rule.spec.tests.positive {
        if !eval_sample(rule, sample)? {
            return Err(DslError::SelfTestFailed {
                rule_id: rule.spec.id.clone(),
                kind: "positive",
                sample: sample.clone(),
            });
        }
    }
    for sample in &rule.spec.tests.negative {
        if eval_sample(rule, sample)? {
            return Err(DslError::SelfTestFailed {
                rule_id: rule.spec.id.clone(),
                kind: "negative",
                sample: sample.clone(),
            });
        }
    }
    Ok(())
}

fn eval_sample(rule: &CompiledRule, sample: &str) -> Result<bool, DslError> {
    let mut budget = CooperativeBudget::new(10_000, std::time::Duration::from_secs(1), 64);
    let trimmed = sample.trim();
    if trimmed.starts_with('{') {
        let s: StructuredSample = serde_json::from_str(trimmed).map_err(|e| {
            DslError::ParseError(format!(
                "invalid structured JSON test sample in rule '{}': {e}",
                rule.spec.id
            ))
        })?;
        let client_ip = s
            .client_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        let peer_ip = s
            .peer_ip
            .as_deref()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .unwrap_or(client_ip);
        let host = s.host.as_deref().unwrap_or("example.com");
        let method = s.method.as_deref().unwrap_or("GET");
        let uri = s.uri.as_deref().unwrap_or("/");
        let (path, query) = split_uri(uri);
        let hdr_owned: Vec<(String, String)> = s.headers.into_iter().collect();
        let hdr_refs: Vec<(&str, &str)> = hdr_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let ctx = EvalContext {
            request_id: "self-test",
            client_ip,
            peer_ip,
            host,
            method,
            uri,
            path,
            query,
            headers: &hdr_refs,
        };
        // Validate BOTH scope binding (Host + Path Prefix + Method) and expression together.
        return Ok(rule.eval(&ctx, &mut budget));
    }

    // Plain-text sample (backward-compatible with M0 query/URI rule tests like `id=1 union select 1,2`).
    let (uri, path, query) = if trimmed.starts_with('/') {
        let (p, q) = split_uri(trimmed);
        (trimmed, p, q)
    } else {
        (trimmed, "/", trimmed)
    };
    let ctx = EvalContext {
        request_id: "self-test",
        client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        host: "example.com",
        method: "GET",
        uri,
        path,
        query,
        headers: &[],
    };
    Ok(rule.eval_expr(&ctx, &mut budget))
}

fn split_uri(uri: &str) -> (&str, &str) {
    match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    }
}

fn is_in_canary(request_id: &str, rule_id: &str, canary_percent: u8) -> bool {
    if canary_percent >= 100 {
        return true;
    }
    if canary_percent == 0 {
        return false;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in request_id.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= 0xff;
    for &b in rule_id.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash % 100) < u64::from(canary_percent)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let host_part = if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[..=end],
            None => trimmed,
        }
    } else if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    host_part.trim_end_matches('.').to_ascii_lowercase()
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed
        || path
            .strip_prefix(trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn eval_expr(expr: &Expr, ctx: &EvalContext<'_>, budget: &mut CooperativeBudget) -> Option<bool> {
    if !budget.consume() {
        return None;
    }
    match expr {
        Expr::Or(lhs, rhs) => {
            if eval_expr(lhs, ctx, budget)? {
                Some(true)
            } else {
                eval_expr(rhs, ctx, budget)
            }
        }
        Expr::And(lhs, rhs) => {
            if !eval_expr(lhs, ctx, budget)? {
                Some(false)
            } else {
                eval_expr(rhs, ctx, budget)
            }
        }
        Expr::Not(inner) => Some(!eval_expr(inner, ctx, budget)?),
        Expr::IpIn {
            field,
            cidrs,
            negated,
        } => {
            let ip = match field {
                IpField::ClientIp => unmap_ip(ctx.client_ip),
                IpField::PeerIp => unmap_ip(ctx.peer_ip),
            };
            let hit = cidrs.iter().any(|net| net.contains(&ip));
            Some(if *negated { !hit } else { hit })
        }
        Expr::StrPred { field, op } => Some(match field {
            StrField::Host => eval_str_op(&normalize_host(ctx.host), op, true),
            StrField::Uri => eval_str_op(ctx.uri, op, false),
            StrField::Path => eval_str_op(ctx.path, op, false),
            StrField::Query => eval_str_op(ctx.query, op, false),
            StrField::Method => eval_str_op(ctx.method, op, true),
            StrField::UserAgent => eval_header_field(ctx.headers, "user-agent", op),
            StrField::Header(target) => eval_header_field(ctx.headers, target, op),
        }),
        Expr::AnyArg { op } => {
            for pair in ctx.query.split('&') {
                if !budget.consume() {
                    return None;
                }
                if pair.is_empty() {
                    continue;
                }
                let val = pair.split_once('=').map_or(pair, |(_, v)| v);
                if eval_arg_op(val, op) {
                    return Some(true);
                }
                if val.contains('%') || val.contains('+') {
                    let plus_decoded = val.replace('+', " ");
                    let decoded = bounded_percent_decode(plus_decoded.as_bytes(), 2);
                    let decoded_str = String::from_utf8_lossy(&decoded.bytes);
                    if eval_arg_op(&decoded_str, op) {
                        return Some(true);
                    }
                }
            }
            Some(false)
        }
    }
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn eval_header_field(headers: &[(&str, &str)], target: &str, op: &StrMatchOp) -> bool {
    let mut found_any = false;
    let is_ne = matches!(op, StrMatchOp::Ne(_));
    for &(k, v) in headers {
        if k.eq_ignore_ascii_case(target) {
            found_any = true;
            let res = eval_str_op(v, op, false);
            if is_ne {
                if !res {
                    return false;
                }
            } else if res {
                return true;
            }
        }
    }
    if !found_any {
        return eval_str_op("", op, false);
    }
    is_ne
}

fn eval_str_op(val: &str, op: &StrMatchOp, icase_eq: bool) -> bool {
    match op {
        StrMatchOp::Eq(target) => {
            if icase_eq {
                val.eq_ignore_ascii_case(target)
            } else {
                val == target
            }
        }
        StrMatchOp::Ne(target) => {
            if icase_eq {
                !val.eq_ignore_ascii_case(target)
            } else {
                val != target
            }
        }
        StrMatchOp::Contains(needle_lower) => val.to_ascii_lowercase().contains(needle_lower),
        StrMatchOp::StartsWith(prefix) => val.starts_with(prefix),
        StrMatchOp::EndsWith(suffix) => val.ends_with(suffix),
        StrMatchOp::Matches(re) => re.is_match(val),
        StrMatchOp::InSet(items) => {
            if icase_eq {
                items.iter().any(|it| val.eq_ignore_ascii_case(it))
            } else {
                items.iter().any(|it| val == it)
            }
        }
    }
}

fn eval_arg_op(val: &str, op: &ArgMatchOp) -> bool {
    match op {
        ArgMatchOp::Contains(needle_lower) => val.to_ascii_lowercase().contains(needle_lower),
        ArgMatchOp::Matches(re) => re.is_match(val),
    }
}

// ---------------- Tokenizer & Recursive-Descent Parser ----------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Star,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Ident(String),
    Str(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, DslError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'{' => {
                out.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Token::RBrace);
                i += 1;
            }
            b'[' => {
                out.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Token::RBracket);
                i += 1;
            }
            b',' => {
                out.push(Token::Comma);
                i += 1;
            }
            b'*' => {
                out.push(Token::Star);
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                out.push(Token::And);
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                out.push(Token::Or);
                i += 2;
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token::Eq);
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Token::Ne);
                i += 2;
            }
            b'!' => {
                out.push(Token::Not);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        let next = bytes[i + 1] as char;
                        match next {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            other => {
                                // Preserve regex escapes like \s, \d, \.
                                s.push('\\');
                                s.push(other);
                            }
                        }
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        let ch = input[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DslError::ParseError("unterminated string literal".into()));
                }
                out.push(Token::Str(s));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
                {
                    i += 1;
                }
                let word = &input[start..i];
                match word {
                    "and" | "AND" => out.push(Token::And),
                    "or" | "OR" => out.push(Token::Or),
                    "not" | "NOT" => out.push(Token::Not),
                    _ => out.push(Token::Ident(word.to_string())),
                }
            }
            other => {
                return Err(DslError::ParseError(format!(
                    "unexpected character '{}' at offset {i}",
                    other as char
                )));
            }
        }
    }

    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn expect(&mut self, expected: &Token) -> Result<(), DslError> {
        match self.next() {
            Some(tok) if tok == expected => Ok(()),
            other => Err(DslError::ParseError(format!(
                "expected {:?}, got {:?}",
                expected, other
            ))),
        }
    }

    fn expect_str(&mut self) -> Result<String, DslError> {
        match self.next() {
            Some(Token::Str(s)) => Ok(s.clone()),
            other => Err(DslError::ParseError(format!(
                "expected string literal, got {:?}",
                other
            ))),
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, DslError> {
        if depth > MAX_AST_DEPTH {
            return Err(DslError::ParseError(
                "expression nesting exceeds depth limit".into(),
            ));
        }
        let mut lhs = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let rhs = self.parse_and(depth + 1)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, DslError> {
        let mut lhs = self.parse_unary(depth + 1)?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let rhs = self.parse_unary(depth + 1)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, DslError> {
        if depth > MAX_AST_DEPTH {
            return Err(DslError::ParseError(
                "expression nesting exceeds depth limit".into(),
            ));
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_expr(depth + 1)?;
            self.expect(&Token::RParen)?;
            return Ok(inner);
        }
        self.parse_predicate()
    }

    fn parse_predicate(&mut self) -> Result<Expr, DslError> {
        let Some(Token::Ident(ident)) = self.next() else {
            return Err(DslError::ParseError(format!(
                "expected field identifier, got {:?}",
                self.peek()
            )));
        };

        if ident == "any" {
            return self.parse_any_args();
        }

        match ident.as_str() {
            "net.client_ip" => self.parse_ip_pred(IpField::ClientIp),
            "net.peer_ip" => self.parse_ip_pred(IpField::PeerIp),
            "http.host" => self.parse_str_pred(StrField::Host),
            "http.uri" => self.parse_str_pred(StrField::Uri),
            "http.path" => self.parse_str_pred(StrField::Path),
            "http.query" => self.parse_str_pred(StrField::Query),
            "http.method" => self.parse_str_pred(StrField::Method),
            "http.user_agent" => self.parse_str_pred(StrField::UserAgent),
            "http.headers" => {
                self.expect(&Token::LBracket)?;
                let hdr_name = self.expect_str()?;
                self.expect(&Token::RBracket)?;
                self.parse_str_pred(StrField::Header(hdr_name))
            }
            other => Err(DslError::ParseError(format!(
                "unknown field '{other}' (not in Field Catalog v1)"
            ))),
        }
    }

    fn parse_any_args(&mut self) -> Result<Expr, DslError> {
        self.expect(&Token::LParen)?;
        match self.next() {
            Some(Token::Ident(id)) if id == "http.request.args.values" => {}
            other => {
                return Err(DslError::ParseError(format!(
                    "expected http.request.args.values inside any(...), got {:?}",
                    other
                )));
            }
        }
        self.expect(&Token::LBracket)?;
        self.expect(&Token::Star)?;
        self.expect(&Token::RBracket)?;

        let op = match self.next() {
            Some(Token::Ident(w)) if w == "contains" => {
                ArgMatchOp::Contains(self.expect_str()?.to_ascii_lowercase())
            }
            Some(Token::Ident(w)) if w == "matches" => {
                let pat = self.expect_str()?;
                ArgMatchOp::Matches(compile_linear_regex(&pat)?)
            }
            other => {
                return Err(DslError::ParseError(format!(
                    "expected contains or matches in any(...), got {:?}",
                    other
                )));
            }
        };
        self.expect(&Token::RParen)?;
        Ok(Expr::AnyArg { op })
    }

    fn parse_ip_pred(&mut self, field: IpField) -> Result<Expr, DslError> {
        match self.next() {
            Some(Token::Eq) => {
                let raw = self.expect_str()?;
                let net = parse_ip_or_cidr(&raw)?;
                Ok(Expr::IpIn {
                    field,
                    cidrs: vec![net],
                    negated: false,
                })
            }
            Some(Token::Ne) => {
                let raw = self.expect_str()?;
                let net = parse_ip_or_cidr(&raw)?;
                Ok(Expr::IpIn {
                    field,
                    cidrs: vec![net],
                    negated: true,
                })
            }
            Some(Token::Ident(op)) if op == "in" => {
                let items = self.parse_string_set()?;
                let mut cidrs = Vec::with_capacity(items.len());
                for item in items {
                    cidrs.push(parse_ip_or_cidr(&item)?);
                }
                Ok(Expr::IpIn {
                    field,
                    cidrs,
                    negated: false,
                })
            }
            other => Err(DslError::ParseError(format!(
                "unsupported IP operator {:?}",
                other
            ))),
        }
    }

    fn parse_str_pred(&mut self, field: StrField) -> Result<Expr, DslError> {
        let op = match self.next() {
            Some(Token::Eq) => StrMatchOp::Eq(self.expect_str()?),
            Some(Token::Ne) => StrMatchOp::Ne(self.expect_str()?),
            Some(Token::Ident(w)) if w == "contains" => {
                StrMatchOp::Contains(self.expect_str()?.to_ascii_lowercase())
            }
            Some(Token::Ident(w)) if w == "starts_with" => {
                StrMatchOp::StartsWith(self.expect_str()?)
            }
            Some(Token::Ident(w)) if w == "ends_with" => StrMatchOp::EndsWith(self.expect_str()?),
            Some(Token::Ident(w)) if w == "matches" => {
                let pat = self.expect_str()?;
                StrMatchOp::Matches(compile_linear_regex(&pat)?)
            }
            Some(Token::Ident(w)) if w == "in" => StrMatchOp::InSet(self.parse_string_set()?),
            other => {
                return Err(DslError::ParseError(format!(
                    "unsupported string operator {:?}",
                    other
                )));
            }
        };
        Ok(Expr::StrPred { field, op })
    }

    fn parse_string_set(&mut self) -> Result<Vec<String>, DslError> {
        self.expect(&Token::LBrace)?;
        let mut items = Vec::new();
        while !matches!(self.peek(), Some(Token::RBrace) | None) {
            items.push(self.expect_str()?);
            if matches!(self.peek(), Some(Token::Comma)) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(&Token::RBrace)?;
        if items.is_empty() {
            return Err(DslError::ParseError("set literal must not be empty".into()));
        }
        Ok(items)
    }
}

fn parse_ip_or_cidr(raw: &str) -> Result<IpNet, DslError> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(unmap_ip(ip)));
    }
    Err(DslError::InvalidIpLiteral(raw.to_string()))
}

fn compile_linear_regex(pattern: &str) -> Result<Regex, DslError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|e| DslError::InvalidRegex {
            pattern: pattern.to_string(),
            reason: e.to_string(),
        })
}
