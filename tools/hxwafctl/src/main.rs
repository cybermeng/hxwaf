#![forbid(unsafe_code)]

//! HXWAF operator & GitOps CLI v0.2 (`status`, `killswitch`, `drain`, `emergency-ban`, `policy-reload`, `bundle`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const MAX_ADMIN_RESP_BYTES: u64 = 4 * 1024 * 1024;

use clap::{Parser, Subcommand};
use hxwaf_bundle::{
    generate_ed25519_keypair, sign_bundle, verify_and_compile_bundle, PolicyPayload,
    SignedBundleEnvelope, CURRENT_SCHEMA_VERSION,
};
use hxwaf_dsl::RuleSpec;
use hxwaf_telemetry::AccessLogRecord;
use serde_json::json;

#[derive(Debug, Parser)]
#[command(name = "hxwafctl", version, about = "HXWAF operator & GitOps CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Query node health, active policy version, and emergency list state.
    Status {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
    },
    /// Toggle global Fail-Open kill switch immediately.
    Killswitch {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
    },
    /// Toggle graceful draining (/readyz -> 503 while /livez stays 200).
    Drain {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
    },
    /// Add an immediate emergency IP/CIDR block (protected by Never-Drop allowlist).
    EmergencyBan {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        cidr: String,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        #[arg(long, default_value = "operator-ban")]
        reason: String,
    },
    /// Clear runtime emergency IP/CIDR blocks.
    EmergencyClear {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
    },
    /// Trigger immediate pull, signature check, self-check, and atomic swap of policy bundle.
    PolicyReload {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
    },
    /// Drive L0..L3 overload hysteresis controller with simulated CPU utilization (0..=100).
    Overload {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin: String,
        #[arg(long)]
        cpu_pct: u8,
    },
    /// GitOps policy bundle keygen, compile+sign, and verify commands.
    Bundle {
        #[command(subcommand)]
        sub: BundleCmd,
    },
    /// Reconstruct and explain the pipeline decision for a request from access logs or JSON.
    Explain {
        #[arg(long)]
        log_file: Option<PathBuf>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long)]
        record_json: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum BundleCmd {
    /// Generate an Ed25519 keypair (32-byte hex private seed & 32-byte hex public key).
    Keygen {
        #[arg(long)]
        out_priv: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
    },
    /// Compile all `.json` rules in `--rules-dir`, run mandatory self-tests, and emit a signed bundle.
    Sign {
        #[arg(long)]
        rules_dir: PathBuf,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        priv_key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "0.2.0")]
        min_dataplane: String,
    },
    /// Verify Ed25519 signature, SHA-256 digest, anti-rollback version, and rule self-tests.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        pub_key: PathBuf,
        #[arg(long, default_value_t = 0)]
        current_version: u64,
    },
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn send_admin_http(
    method: &str,
    base_url: &str,
    path_and_query: &str,
) -> Result<(u16, String), String> {
    let stripped = base_url
        .trim()
        .strip_prefix("http://")
        .unwrap_or_else(|| base_url.trim())
        .trim_end_matches('/');
    let mut stream =
        TcpStream::connect(stripped).map_err(|e| format!("connect {stripped}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let auth_header = std::env::var("HXWAF_ADMIN_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();

    let req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {stripped}\r\n{auth_header}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    stream
        .take(MAX_ADMIN_RESP_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    if raw.len() as u64 > MAX_ADMIN_RESP_BYTES {
        return Err(format!(
            "admin response exceeds safety cap ({MAX_ADMIN_RESP_BYTES} bytes)"
        ));
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

fn write_private_key_file(path: &Path, content: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create private key {}: {e}", path.display()))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 private key {}: {e}", path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write private key {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|e| e.to_string())
    }
}

fn load_rules_dir(dir: &PathBuf) -> Result<Vec<RuleSpec>, String> {
    let mut paths = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut rules = Vec::with_capacity(paths.len());
    for p in paths {
        let raw = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let spec: RuleSpec =
            serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", p.display()))?;
        rules.push(spec);
    }
    Ok(rules)
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Command::Status { admin } => {
            let (status, body) = send_admin_http("GET", &admin, "/admin/status")?;
            println!("{body}");
            if status != 200 {
                return Err(format!("admin returned HTTP {status}"));
            }
        }
        Command::Killswitch {
            admin,
            enable,
            disable,
        } => {
            if !enable && !disable {
                return Err("specify either --enable or --disable".to_string());
            }
            let (status, body) = send_admin_http(
                "POST",
                &admin,
                &format!("/admin/fail-open?enabled={enable}"),
            )?;
            println!("{body}");
            if status != 200 {
                return Err(format!("admin returned HTTP {status}"));
            }
        }
        Command::Drain {
            admin,
            enable,
            disable,
        } => {
            if !enable && !disable {
                return Err("specify either --enable or --disable".to_string());
            }
            let (status, body) =
                send_admin_http("POST", &admin, &format!("/admin/drain?enabled={enable}"))?;
            println!("{body}");
            if status != 200 {
                return Err(format!("admin returned HTTP {status}"));
            }
        }
        Command::EmergencyBan {
            admin,
            cidr,
            ttl,
            reason,
        } => {
            let q = format!(
                "/admin/emergency/ban?cidr={}&ttl={ttl}&reason={}",
                percent_encode(&cidr),
                percent_encode(&reason)
            );
            let (status, body) = send_admin_http("POST", &admin, &q)?;
            println!("{body}");
            if status != 200 {
                return Err(format!("admin returned HTTP {status}"));
            }
        }
        Command::EmergencyClear { admin } => {
            let (status, body) = send_admin_http("POST", &admin, "/admin/emergency/clear")?;
            println!("{body}");
            if status != 200 {
                return Err(format!("admin returned HTTP {status}"));
            }
        }
        Command::PolicyReload { admin } => {
            let (status, body) = send_admin_http("POST", &admin, "/admin/policy/reload")?;
            println!("{body}");
            if status != 200 {
                return Err(format!("policy reload rejected (HTTP {status})"));
            }
        }
        Command::Overload { admin, cpu_pct } => {
            let (status, body) = send_admin_http(
                "POST",
                &admin,
                &format!("/admin/overload?cpu_pct={}", cpu_pct.min(100)),
            )?;
            println!("{body}");
            if status != 200 {
                return Err(format!("overload update failed (HTTP {status})"));
            }
        }
        Command::Bundle { sub } => match sub {
            BundleCmd::Keygen { out_priv, out_pub } => {
                let (priv_hex, pub_hex) = generate_ed25519_keypair().map_err(|e| e.to_string())?;
                if let Some(p) = out_priv.parent() {
                    let _ = fs::create_dir_all(p);
                }
                if let Some(p) = out_pub.parent() {
                    let _ = fs::create_dir_all(p);
                }
                write_private_key_file(&out_priv, &format!("{priv_hex}\n"))?;
                fs::write(&out_pub, format!("{pub_hex}\n")).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::json!({
                        "public_key_hex": pub_hex,
                        "priv_key_path": out_priv.display().to_string(),
                        "pub_key_path": out_pub.display().to_string(),
                    })
                );
            }
            BundleCmd::Sign {
                rules_dir,
                version,
                priv_key,
                out,
                min_dataplane,
            } => {
                let rules = load_rules_dir(&rules_dir)?;
                if rules.is_empty() {
                    return Err(format!("no .json rules found in {}", rules_dir.display()));
                }
                // Validate, compile, and execute mandatory rule self-tests before signing.
                hxwaf_dsl::CompiledPolicySet::compile(&rules, true).map_err(|e| e.to_string())?;

                let priv_hex = fs::read_to_string(&priv_key).map_err(|e| e.to_string())?;
                let payload = PolicyPayload { rules };
                let env = sign_bundle(
                    version,
                    CURRENT_SCHEMA_VERSION,
                    &min_dataplane,
                    &payload,
                    &priv_hex,
                )
                .map_err(|e| e.to_string())?;
                if let Some(p) = out.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let encoded = serde_json::to_vec_pretty(&env).map_err(|e| e.to_string())?;
                fs::write(&out, encoded).map_err(|e| e.to_string())?;
                println!(
                    "signed bundle version={} rules={} sha256={} out={}",
                    env.manifest.version,
                    payload.rules.len(),
                    env.manifest.content_sha256,
                    out.display()
                );
            }
            BundleCmd::Verify {
                bundle,
                pub_key,
                current_version,
            } => {
                let raw = fs::read_to_string(&bundle).map_err(|e| e.to_string())?;
                let env: SignedBundleEnvelope =
                    serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                let pub_hex = fs::read_to_string(&pub_key).map_err(|e| e.to_string())?;
                let verified = verify_and_compile_bundle(
                    &env,
                    current_version,
                    CURRENT_SCHEMA_VERSION,
                    &pub_hex,
                    true,
                )
                .map_err(|e| e.to_string())?;
                println!(
                    "verified bundle version={} rules={} sha256={}",
                    verified.manifest.version,
                    verified.policy.len(),
                    verified.manifest.content_sha256
                );
            }
        },
        Command::Explain {
            log_file,
            request_id,
            record_json,
        } => {
            let record = load_explain_record(
                log_file.as_deref(),
                request_id.as_deref(),
                record_json.as_deref(),
            )?;
            let explanation = explain_record(&record);
            println!(
                "{}",
                serde_json::to_string_pretty(&explanation).map_err(|e| e.to_string())?
            );
        }
    }
    Ok(())
}

fn load_explain_record(
    log_file: Option<&Path>,
    request_id: Option<&str>,
    record_json: Option<&str>,
) -> Result<AccessLogRecord, String> {
    if let Some(raw) = record_json {
        return serde_json::from_str::<AccessLogRecord>(raw)
            .map_err(|e| format!("invalid record JSON: {e}"));
    }
    let path = log_file.ok_or_else(|| "specify either --record-json or --log-file".to_string())?;
    let target_id =
        request_id.ok_or_else(|| "--request-id is required when reading --log-file".to_string())?;
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line.map_err(|e| format!("read {}: {e}", path.display()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AccessLogRecord>(trimmed) {
            if rec.request_id == target_id {
                return Ok(rec);
            }
        }
    }
    Err(format!(
        "request_id '{target_id}' not found in {}",
        path.display()
    ))
}

fn classify_phase(rec: &AccessLogRecord) -> (&'static str, &'static str) {
    if rec.fail_open || rec.action == "fail_open" || rec.reason == "global_fail_open" {
        return (
            "FailOpen_Bypass",
            "Global Fail-Open kill switch or route Fail-Open bypassed enforcement.",
        );
    }
    if rec.action == "error" {
        return (
            "Proxy_Error",
            "Proxy encountered an upstream or transport error while serving the request.",
        );
    }
    if rec.reason == "route_not_found" {
        return (
            "P0_Routing",
            "No configured route matched the incoming Host and path.",
        );
    }
    if rec.reason.contains("origin_cloaking") {
        return (
            "P0_OriginCloaking",
            "Direct non-CDN peer IP rejected by Origin Cloaking allowlist.",
        );
    }
    if rec.reason.contains("framing")
        || rec.reason.contains("smuggling")
        || rec.reason == "unsupported_content_encoding"
    {
        return (
            "P1_ProtocolFraming",
            "Malformed framing, encoding, or HTTP smuggling pattern rejected at protocol boundary.",
        );
    }
    if rec.reason.contains("emergency") {
        return (
            "P1_5_EmergencyList",
            "Client IP/CIDR matched active emergency blocklist.",
        );
    }
    if rec.reason.contains("ratelimit") {
        return (
            "P1_7_RateLimit",
            "GCRA rate-limiter exhausted burst/steady quota for this route/key.",
        );
    }
    if rec.reason.starts_with("allow:") {
        return (
            "P2_AdmissionDSL_Allow",
            "Matched an explicit admission DSL allow rule.",
        );
    }
    if rec.reason.contains("policy_blocked")
        || rec.reason == "overload_fail_closed"
        || rec.action == "shadow_block"
    {
        return (
            "P2_AdmissionDSL",
            "Matched compiled admission DSL rule in active policy bundle.",
        );
    }
    if rec.reason.contains("semantic") || rec.action == "shadow_semantic" {
        return (
            "P3_SemanticEngine",
            "Semantic SQLi/XSS/CMDi anomaly score reached threshold (or Shadow hit).",
        );
    }
    (
        "Upstream_Clean",
        "Request passed all WAF phases and was forwarded to upstream.",
    )
}

fn explain_record(rec: &AccessLogRecord) -> serde_json::Value {
    let (phase, summary) = classify_phase(rec);
    json!({
        "request_id": rec.request_id,
        "ts_ms": rec.ts_ms,
        "client_ip": rec.client_ip,
        "peer_ip": rec.peer_ip,
        "cdn_vendor": rec.cdn_vendor,
        "host": rec.host,
        "method": rec.method,
        "path": rec.path,
        "status": rec.status,
        "policy_version": rec.policy_version,
        "fail_open": rec.fail_open,
        "duration_us": rec.duration_us,
        "deciding_phase": phase,
        "final_action": rec.action,
        "reason": rec.reason,
        "matched_rules": rec.matched_rules,
        "summary": summary,
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_preserves_cidr_and_escapes_spaces() {
        assert_eq!(percent_encode("198.51.100.0/24"), "198.51.100.0/24");
        assert_eq!(
            percent_encode("emergency attack block"),
            "emergency%20attack%20block"
        );
    }

    #[test]
    fn explain_reconstructs_semantic_and_origin_cloaking_decisions() {
        let sem_json = r#"{"ts_ms":1700000000000,"request_id":"req-sem-1","traceparent":null,"peer_ip":"127.0.0.1","client_ip":"198.51.100.10","cdn_vendor":"cdn-a","host":"api.example.com","method":"POST","path":"/v1/echo","status":403,"action":"block","reason":"semantic_body_blocked:semantic:sqli:raw:union-select","upstream":null,"duration_us":320,"fail_open":false,"policy_version":4,"matched_rules":["semantic:sqli:raw:union-select"]}"#;
        let rec = load_explain_record(None, None, Some(sem_json)).unwrap();
        let exp = explain_record(&rec);
        assert_eq!(exp["deciding_phase"], "P3_SemanticEngine");
        assert_eq!(exp["final_action"], "block");
        assert_eq!(exp["policy_version"], 4);

        let cloak_json = r#"{"ts_ms":1700000000001,"request_id":"req-cloak-1","traceparent":null,"peer_ip":"203.0.113.99","client_ip":"203.0.113.99","cdn_vendor":null,"host":"cloaked.example.com","method":"GET","path":"/secret","status":403,"action":"block","reason":"origin_cloaking_denied","upstream":null,"duration_us":15,"fail_open":false,"policy_version":4,"matched_rules":[]}"#;
        let rec2 = load_explain_record(None, None, Some(cloak_json)).unwrap();
        let exp2 = explain_record(&rec2);
        assert_eq!(exp2["deciding_phase"], "P0_OriginCloaking");

        let fo_json = r#"{"ts_ms":1700000000002,"request_id":"req-fo-1","traceparent":null,"peer_ip":"127.0.0.1","client_ip":"127.0.0.1","cdn_vendor":null,"host":"api.example.com","method":"GET","path":"/ok","status":200,"action":"fail_open","reason":"global_fail_open","upstream":"127.0.0.1:8080","duration_us":10,"fail_open":true,"policy_version":4,"matched_rules":[]}"#;
        let allow_json = r#"{"ts_ms":1700000000003,"request_id":"req-allow-1","traceparent":null,"peer_ip":"127.0.0.1","client_ip":"127.0.0.1","cdn_vendor":null,"host":"api.example.com","method":"GET","path":"/health","status":200,"action":"allow","reason":"allow:whitelist-health","upstream":"127.0.0.1:8080","duration_us":12,"fail_open":false,"policy_version":4,"matched_rules":["whitelist-health"]}"#;
        let tmp_log =
            std::env::temp_dir().join(format!("hxwafctl-explain-{}.log", std::process::id()));
        fs::write(&tmp_log, format!("{fo_json}\n{allow_json}\n")).unwrap();

        let rec_fo = load_explain_record(Some(&tmp_log), Some("req-fo-1"), None).unwrap();
        assert_eq!(explain_record(&rec_fo)["deciding_phase"], "FailOpen_Bypass");

        let rec_allow = load_explain_record(Some(&tmp_log), Some("req-allow-1"), None).unwrap();
        assert_eq!(
            explain_record(&rec_allow)["deciding_phase"],
            "P2_AdmissionDSL_Allow"
        );
        let _ = fs::remove_file(&tmp_log);
    }
}
