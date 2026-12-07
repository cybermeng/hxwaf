#![forbid(unsafe_code)]

//! HXWAF operator & GitOps CLI v0.2 (`status`, `killswitch`, `drain`, `emergency-ban`, `policy-reload`, `bundle`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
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
    }
    Ok(())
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
}
