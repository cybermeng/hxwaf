#![forbid(unsafe_code)]

//! Policy bundle v1 (Ed25519 signing/verification, monotonic anti-rollback, self-checks, atomic LKG)
//! and emergency IP/CIDR ban list with mandatory Never-Drop infrastructure protection.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use boring::pkey::{Id, PKey, Private, Public};
use boring::sha::sha256;
use boring::sign::{Signer, Verifier};
use hxwaf_config::{normalize_ip, verify_bundle_upgrade, BundleError, BundleManifest, CidrMatcher};
use hxwaf_dsl::{CompiledPolicySet, DslError, RuleSpec};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const CURRENT_DATAPLANE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_EMERGENCY_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub rules: Vec<RuleSpec>,
}

/// Platform-independent signed policy bundle envelope shared between GitOps/Go Control Plane and Rust Data Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBundleEnvelope {
    pub manifest: BundleManifest,
    pub payload_b64: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub manifest: BundleManifest,
    pub payload: PolicyPayload,
    pub policy: CompiledPolicySet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyAction {
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyEntry {
    pub cidr: String,
    pub action: EmergencyAction,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EmergencyList {
    pub version: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub entries: Vec<EmergencyEntry>,
    #[serde(default)]
    pub signature: Option<String>,
}

/// Incremental or snapshot-fallback dynamic emergency list update from Control Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EmergencyListDelta {
    pub version: u64,
    #[serde(default)]
    pub base_version: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub snapshot_required: bool,
    #[serde(default)]
    pub upserts: Vec<EmergencyEntry>,
    #[serde(default)]
    pub deletes: Vec<String>,
    #[serde(default)]
    pub snapshot: Option<EmergencyList>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyMatch {
    pub action: EmergencyAction,
    pub reason: String,
    pub cidr: String,
}

#[derive(Debug, Clone)]
struct CompiledEmergencyEntry {
    net: IpNet,
    action: EmergencyAction,
    expires_at_ms: Option<u64>,
    reason: String,
}

/// Runtime emergency allow/block table enforcing mandatory Never-Drop infrastructure protection.
#[derive(Debug, Clone, Default)]
pub struct CompiledEmergencyList {
    pub version: u64,
    pub updated_at_ms: u64,
    pub skipped_never_drop: usize,
    entries: Vec<CompiledEmergencyEntry>,
}

impl CompiledEmergencyList {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Compiles an `EmergencyList`, rejecting invalid CIDRs and filtering out any `Block` entry
    /// overlapping with `never_drop` infrastructure ranges.
    pub fn compile(
        list: &EmergencyList,
        never_drop: &CidrMatcher,
    ) -> Result<Self, BundleSyncError> {
        if list.entries.len() > MAX_EMERGENCY_ENTRIES {
            return Err(BundleSyncError::EmergencyListFull {
                limit: MAX_EMERGENCY_ENTRIES,
            });
        }
        let mut entries = Vec::with_capacity(list.entries.len());
        let mut skipped_never_drop = 0usize;

        for entry in &list.entries {
            let net = parse_ip_or_cidr(&entry.cidr)?;
            if entry.action == EmergencyAction::Block && overlaps_never_drop(net, never_drop) {
                skipped_never_drop += 1;
                continue;
            }
            entries.push(CompiledEmergencyEntry {
                net,
                action: entry.action,
                expires_at_ms: entry.expires_at_ms,
                reason: entry.reason.clone(),
            });
        }

        Ok(Self {
            version: list.version,
            updated_at_ms: list.updated_at_ms,
            skipped_never_drop,
            entries,
        })
    }

    /// Evaluates active non-expired rules (`Allow` takes precedence over `Block`).
    pub fn check(&self, ip: IpAddr, now_ms: u64) -> Option<EmergencyMatch> {
        let norm = normalize_ip(ip);
        let mut first_block: Option<EmergencyMatch> = None;

        for e in &self.entries {
            if let Some(exp) = e.expires_at_ms {
                if now_ms >= exp {
                    continue;
                }
            }
            if e.net.contains(&norm) {
                let m = EmergencyMatch {
                    action: e.action,
                    reason: e.reason.clone(),
                    cidr: e.net.to_string(),
                };
                if e.action == EmergencyAction::Allow {
                    return Some(m);
                }
                if first_block.is_none() {
                    first_block = Some(m);
                }
            }
        }
        first_block
    }

    /// Returns a cloned table with expired entries pruned and one runtime emergency ban appended
    /// (fails if matching `never_drop` or exceeding `MAX_EMERGENCY_ENTRIES`).
    pub fn with_runtime_ban(
        &self,
        cidr: &str,
        expires_at_ms: Option<u64>,
        now_ms: u64,
        reason: String,
        never_drop: &CidrMatcher,
    ) -> Result<Self, BundleSyncError> {
        let net = parse_ip_or_cidr(cidr)?;
        if overlaps_never_drop(net, never_drop) {
            return Err(BundleSyncError::NeverDropProtected(net.to_string()));
        }
        let mut next = self.clone();
        next.entries
            .retain(|e| e.expires_at_ms.is_none_or(|exp| now_ms < exp));
        if next.entries.len() >= MAX_EMERGENCY_ENTRIES {
            return Err(BundleSyncError::EmergencyListFull {
                limit: MAX_EMERGENCY_ENTRIES,
            });
        }
        next.version = next.version.saturating_add(1);
        next.entries.push(CompiledEmergencyEntry {
            net,
            action: EmergencyAction::Block,
            expires_at_ms,
            reason,
        });
        Ok(next)
    }

    /// Applies an incremental `EmergencyListDelta` (or falls back to full `snapshot` compilation),
    /// enforcing Never-Drop protection and capacity limits.
    pub fn apply_delta(
        &self,
        delta: &EmergencyListDelta,
        never_drop: &CidrMatcher,
        now_ms: u64,
    ) -> Result<Self, BundleSyncError> {
        if delta.snapshot_required {
            let snap = delta.snapshot.as_ref().ok_or_else(|| {
                BundleSyncError::Crypto(
                    "delta requires snapshot but snapshot field is missing".to_string(),
                )
            })?;
            return Self::compile(snap, never_drop);
        }
        if delta.version <= self.version && self.version != 0 {
            return Ok(self.clone());
        }
        if delta.base_version != self.version {
            return Err(BundleSyncError::Crypto(format!(
                "emergency delta base_version {} does not match local version {}",
                delta.base_version, self.version
            )));
        }

        let mut next = self.clone();
        next.entries
            .retain(|e| e.expires_at_ms.is_none_or(|exp| now_ms < exp));

        for del_raw in &delta.deletes {
            let del_net = parse_ip_or_cidr(del_raw)?;
            next.entries.retain(|e| e.net != del_net);
        }

        for entry in &delta.upserts {
            let net = parse_ip_or_cidr(&entry.cidr)?;
            if entry.action == EmergencyAction::Block && overlaps_never_drop(net, never_drop) {
                next.skipped_never_drop += 1;
                continue;
            }
            next.entries.retain(|e| e.net != net);
            if next.entries.len() >= MAX_EMERGENCY_ENTRIES {
                return Err(BundleSyncError::EmergencyListFull {
                    limit: MAX_EMERGENCY_ENTRIES,
                });
            }
            next.entries.push(CompiledEmergencyEntry {
                net,
                action: entry.action,
                expires_at_ms: entry.expires_at_ms,
                reason: entry.reason.clone(),
            });
        }

        next.version = delta.version;
        next.updated_at_ms = delta.updated_at_ms;
        Ok(next)
    }
}

#[derive(Debug, Error)]
pub enum BundleSyncError {
    #[error(transparent)]
    Manifest(#[from] BundleError),
    #[error(transparent)]
    Dsl(#[from] DslError),
    #[error("invalid hex key/signature encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid base64 payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("content sha256 mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("invalid CIDR '{0}' in emergency list")]
    InvalidCidr(String),
    #[error("emergency block '{0}' overlaps Never-Drop infrastructure allowlist")]
    NeverDropProtected(String),
    #[error("emergency list exceeds capacity limit {limit}")]
    EmergencyListFull { limit: usize },
    #[error("bundle requires dataplane >= {required}, current is {current}")]
    IncompatibleDataplaneVersion { required: String, current: String },
    #[error("failed to load both primary bundle ({primary_err}) and LKG ({lkg_err})")]
    BothPrimaryAndLkgFailed {
        primary_err: String,
        lkg_err: String,
    },
}

/// Computes the canonical signing payload verified by both Rust BoringSSL and Go `crypto/ed25519`.
pub fn canonical_signing_message(manifest: &BundleManifest) -> String {
    format!(
        "hxwaf-bundle-v1\n{}\n{}\n{}\n{}",
        manifest.version,
        manifest.schema_version,
        manifest.min_dataplane_version,
        manifest.content_sha256
    )
}

// RFC 8410 ASN.1 DER prefixes for 32-byte Ed25519 private seeds & public keys.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn ed25519_private_from_hex(private_seed_hex: &str) -> Result<PKey<Private>, BundleSyncError> {
    let seed = hex::decode(private_seed_hex.trim())?;
    if seed.len() != 32 {
        return Err(BundleSyncError::Crypto(format!(
            "ed25519 private seed must be 32 bytes, got {}",
            seed.len()
        )));
    }
    let mut der = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
    der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    der.extend_from_slice(&seed);
    PKey::private_key_from_pkcs8(&der).map_err(|e| BundleSyncError::Crypto(e.to_string()))
}

fn ed25519_public_from_hex(public_key_hex: &str) -> Result<PKey<Public>, BundleSyncError> {
    let pub_bytes = hex::decode(public_key_hex.trim())?;
    if pub_bytes.len() != 32 {
        return Err(BundleSyncError::Crypto(format!(
            "ed25519 public key must be 32 bytes, got {}",
            pub_bytes.len()
        )));
    }
    let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(&pub_bytes);
    PKey::public_key_from_der(&der).map_err(|e| BundleSyncError::Crypto(e.to_string()))
}

/// Generates an Ed25519 keypair encoded as `(private_seed_hex_32b, public_key_hex_32b)`.
pub fn generate_ed25519_keypair() -> Result<(String, String), BundleSyncError> {
    let pkey = PKey::generate(Id::ED25519).map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    let mut priv_buf = [0u8; 32];
    let priv_raw = pkey
        .raw_private_key(&mut priv_buf)
        .map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    let mut pub_buf = [0u8; 32];
    let pub_raw = pkey
        .raw_public_key(&mut pub_buf)
        .map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    Ok((hex::encode(priv_raw), hex::encode(pub_raw)))
}

/// Derives the 32-byte hex Ed25519 public key from a 32-byte hex private seed.
pub fn public_key_from_private_hex(private_seed_hex: &str) -> Result<String, BundleSyncError> {
    let pkey = ed25519_private_from_hex(private_seed_hex)?;
    let mut pub_buf = [0u8; 32];
    let pub_raw = pkey
        .raw_public_key(&mut pub_buf)
        .map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    Ok(hex::encode(pub_raw))
}

/// Signs a `PolicyPayload` into an immutable `SignedBundleEnvelope` using Ed25519.
pub fn sign_bundle(
    version: u64,
    schema_version: u32,
    min_dataplane_version: &str,
    payload: &PolicyPayload,
    private_seed_hex: &str,
) -> Result<SignedBundleEnvelope, BundleSyncError> {
    let payload_bytes = serde_json::to_vec(payload)?;
    let content_sha256 = hex::encode(sha256(&payload_bytes));
    let mut manifest = BundleManifest {
        version,
        content_sha256,
        schema_version,
        min_dataplane_version: min_dataplane_version.to_string(),
        signature: String::new(),
    };

    let pkey = ed25519_private_from_hex(private_seed_hex)?;
    let msg = canonical_signing_message(&manifest);
    let mut signer =
        Signer::new_without_digest(&pkey).map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    let sig_bytes = signer
        .sign_oneshot_to_vec(msg.as_bytes())
        .map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    manifest.signature = hex::encode(sig_bytes);

    Ok(SignedBundleEnvelope {
        manifest,
        payload_b64: BASE64.encode(&payload_bytes),
    })
}

/// Verifies anti-rollback, SHA-256 digest, Ed25519 signature, DSL linear compilation, and rule self-tests.
pub fn verify_and_compile_bundle(
    envelope: &SignedBundleEnvelope,
    current_version: u64,
    max_supported_schema: u32,
    public_key_hex: &str,
    run_self_tests: bool,
) -> Result<VerifiedBundle, BundleSyncError> {
    verify_bundle_upgrade(current_version, &envelope.manifest, max_supported_schema)?;
    check_min_dataplane_version(
        &envelope.manifest.min_dataplane_version,
        CURRENT_DATAPLANE_VERSION,
    )?;

    let payload_bytes = BASE64.decode(envelope.payload_b64.trim())?;
    let actual_sha = hex::encode(sha256(&payload_bytes));
    if actual_sha != envelope.manifest.content_sha256.to_ascii_lowercase() {
        return Err(BundleSyncError::ChecksumMismatch {
            expected: envelope.manifest.content_sha256.clone(),
            actual: actual_sha,
        });
    }

    let sig_bytes = hex::decode(envelope.manifest.signature.trim())?;
    let pkey = ed25519_public_from_hex(public_key_hex)?;
    let msg = canonical_signing_message(&envelope.manifest);
    let mut verifier =
        Verifier::new_without_digest(&pkey).map_err(|e| BundleSyncError::Crypto(e.to_string()))?;
    let valid = verifier
        .verify_oneshot(&sig_bytes, msg.as_bytes())
        .map_err(|_| BundleSyncError::InvalidSignature)?;
    if !valid {
        return Err(BundleSyncError::InvalidSignature);
    }

    let payload: PolicyPayload = serde_json::from_slice(&payload_bytes)?;
    let policy = CompiledPolicySet::compile(&payload.rules, run_self_tests)?;

    Ok(VerifiedBundle {
        manifest: envelope.manifest.clone(),
        payload,
        policy,
    })
}

pub fn persist_envelope_atomically(
    lkg_path: &Path,
    envelope: &SignedBundleEnvelope,
) -> std::io::Result<()> {
    if let Some(parent) = lkg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec_pretty(envelope)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = lkg_path.with_extension(format!("bundle.lkg.{}.tmp", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, lkg_path)?;
    Ok(())
}

/// Loads and verifies a signed bundle from disk; persists LKG on success or falls back to LKG on poison/error.
pub fn load_bundle_with_lkg(
    primary_path: &Path,
    lkg_path: Option<&Path>,
    public_key_hex: &str,
) -> Result<(VerifiedBundle, bool), BundleSyncError> {
    let try_load =
        |path: &Path| -> Result<(SignedBundleEnvelope, VerifiedBundle), BundleSyncError> {
            let raw = fs::read_to_string(path)?;
            let env: SignedBundleEnvelope = serde_json::from_str(&raw)?;
            let verified =
                verify_and_compile_bundle(&env, 0, CURRENT_SCHEMA_VERSION, public_key_hex, true)?;
            Ok((env, verified))
        };

    match try_load(primary_path) {
        Ok((env, verified)) => {
            if let Some(lkg) = lkg_path {
                let _ = persist_envelope_atomically(lkg, &env);
            }
            Ok((verified, false))
        }
        Err(primary_err) => {
            let Some(lkg) = lkg_path else {
                return Err(primary_err);
            };
            match try_load(lkg) {
                Ok((_, verified)) => Ok((verified, true)),
                Err(lkg_err) => Err(BundleSyncError::BothPrimaryAndLkgFailed {
                    primary_err: primary_err.to_string(),
                    lkg_err: lkg_err.to_string(),
                }),
            }
        }
    }
}

fn parse_ip_or_cidr(raw: &str) -> Result<IpNet, BundleSyncError> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(IpNet::new(normalize_ip(net.addr()), net.prefix_len()).unwrap_or(net));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(normalize_ip(ip)));
    }
    Err(BundleSyncError::InvalidCidr(raw.to_string()))
}

fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw.trim().split('-').next()?.trim_start_matches('v');
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn check_min_dataplane_version(required: &str, current: &str) -> Result<(), BundleSyncError> {
    let Some(req_v) = parse_semver_triple(required) else {
        return Err(BundleSyncError::IncompatibleDataplaneVersion {
            required: required.to_string(),
            current: current.to_string(),
        });
    };
    let cur_v = parse_semver_triple(current).unwrap_or((0, 0, 0));
    if cur_v < req_v {
        return Err(BundleSyncError::IncompatibleDataplaneVersion {
            required: required.to_string(),
            current: current.to_string(),
        });
    }
    Ok(())
}

fn overlaps_never_drop(net: IpNet, never_drop: &CidrMatcher) -> bool {
    never_drop.overlaps(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxwaf_core::PipelinePhase;
    use hxwaf_dsl::{RuleMode, RuleScope, RuleTestCases};
    use std::net::Ipv4Addr;

    fn sample_payload() -> PolicyPayload {
        PolicyPayload {
            rules: vec![RuleSpec {
                id: "v02-test-block".to_string(),
                version: 1,
                phase: PipelinePhase::P2RequestHeaders,
                expr: r#"http.uri starts_with "/secret""#.to_string(),
                action: "block".to_string(),
                score: 10,
                paranoia: 1,
                mode: RuleMode::Enforce,
                owner: "secops".to_string(),
                tests: RuleTestCases {
                    positive: vec![r#"{"uri":"/secret/keys"}"#.to_string()],
                    negative: vec![r#"{"uri":"/healthz"}"#.to_string()],
                },
                canary_percent: 100,
                priority: 10,
                scope: RuleScope::default(),
            }],
        }
    }

    #[test]
    fn signed_bundle_verifies_rejects_poison_and_recovers_via_lkg() {
        let (priv_hex, pub_hex) = generate_ed25519_keypair().unwrap();
        assert_eq!(public_key_from_private_hex(&priv_hex).unwrap(), pub_hex);

        let payload = sample_payload();
        let env = sign_bundle(1, 1, "0.2.0", &payload, &priv_hex).unwrap();
        let verified = verify_and_compile_bundle(&env, 0, 1, &pub_hex, true).unwrap();
        assert_eq!(verified.manifest.version, 1);
        assert_eq!(verified.policy.len(), 1);

        // 1. Tampered payload rejected with ChecksumMismatch.
        let mut tampered = env.clone();
        tampered.payload_b64 = BASE64.encode(br#"{"rules":[]}"#);
        let err = verify_and_compile_bundle(&tampered, 0, 1, &pub_hex, true).unwrap_err();
        assert!(matches!(err, BundleSyncError::ChecksumMismatch { .. }));

        // 2. Wrong signature rejected with InvalidSignature.
        let mut bad_sig = env.clone();
        bad_sig.manifest.signature = "00".repeat(64);
        let err = verify_and_compile_bundle(&bad_sig, 0, 1, &pub_hex, true).unwrap_err();
        assert!(matches!(err, BundleSyncError::InvalidSignature));

        // 3. Monotonic rollback rejected.
        let err = verify_and_compile_bundle(&env, 1, 1, &pub_hex, true).unwrap_err();
        assert!(matches!(
            err,
            BundleSyncError::Manifest(BundleError::RollbackRejected { .. })
        ));

        // 3b. Incompatible min_dataplane_version rejected.
        let future_env = sign_bundle(2, 1, "9.9.0", &payload, &priv_hex).unwrap();
        let err = verify_and_compile_bundle(&future_env, 1, 1, &pub_hex, true).unwrap_err();
        assert!(matches!(
            err,
            BundleSyncError::IncompatibleDataplaneVersion { .. }
        ));

        // 4. LKG fallback succeeds when primary bundle is poisoned/corrupted (Chaos C-01/C-02).
        let dir = std::env::temp_dir().join("hxwaf-bundle-lkg-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let primary = dir.join("bundle.json");
        let lkg = dir.join("bundle.lkg.json");
        fs::write(&primary, serde_json::to_vec_pretty(&env).unwrap()).unwrap();

        let (v1, from_lkg1) = load_bundle_with_lkg(&primary, Some(&lkg), &pub_hex).unwrap();
        assert!(!from_lkg1);
        assert_eq!(v1.manifest.version, 1);

        // Replace primary with forged-signature poison bundle.
        fs::write(&primary, serde_json::to_vec_pretty(&bad_sig).unwrap()).unwrap();
        let (v2, from_lkg2) = load_bundle_with_lkg(&primary, Some(&lkg), &pub_hex).unwrap();
        assert!(from_lkg2);
        assert_eq!(v2.manifest.version, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emergency_list_enforces_ttl_and_never_drop_allowlist() {
        let never_drop = CidrMatcher::compile(&["10.10.0.0/16".to_string()], "never_drop").unwrap();
        let list = EmergencyList {
            version: 5,
            updated_at_ms: 1000,
            entries: vec![
                EmergencyEntry {
                    cidr: "10.10.1.5".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "should-be-skipped-by-never-drop".to_string(),
                },
                EmergencyEntry {
                    cidr: "203.0.113.50".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: Some(2000),
                    reason: "emergency-ban".to_string(),
                },
                EmergencyEntry {
                    cidr: "198.51.100.0/24".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "botnet-cidr".to_string(),
                },
            ],
            signature: None,
        };

        let compiled = CompiledEmergencyList::compile(&list, &never_drop).unwrap();
        assert_eq!(compiled.skipped_never_drop, 1);
        assert_eq!(compiled.entry_count(), 2);

        // CDN infrastructure IP cannot be blocked even if present in emergency list.
        assert_eq!(
            compiled.check(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)), 1500),
            None
        );

        // Runtime ban on CDN IP AND supernets covering CDN CIDR (e.g. 10.0.0.0/8, 0.0.0.0/0) are all rejected!
        for dangerous in ["10.10.2.3", "10.0.0.0/8", "0.0.0.0/0"] {
            let ban_err = compiled
                .with_runtime_ban(dangerous, None, 1500, "bad".to_string(), &never_drop)
                .unwrap_err();
            assert!(
                matches!(ban_err, BundleSyncError::NeverDropProtected(_)),
                "expected NeverDropProtected for {dangerous}"
            );
        }

        // Expired entries are pruned on subsequent runtime bans.
        let pruned = compiled
            .with_runtime_ban(
                "198.51.100.250",
                None,
                2500,
                "fresh".to_string(),
                &never_drop,
            )
            .unwrap();
        assert_eq!(pruned.entry_count(), 2); // expired 203.0.113.50 pruned, 198.51.100.0/24 + .250 kept

        // Non-infrastructure IP is blocked before TTL, unblocked after TTL.
        let active = compiled
            .check(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)), 1500)
            .unwrap();
        assert_eq!(active.action, EmergencyAction::Block);
        assert_eq!(
            compiled.check(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)), 2500),
            None
        );
    }

    #[test]
    fn emergency_delta_applies_upserts_deletes_never_drop_and_snapshot_fallback() {
        let never_drop = CidrMatcher::compile(&["10.10.0.0/16".to_string()], "nd").unwrap();
        let snap_delta = EmergencyListDelta {
            version: 2,
            base_version: 0,
            updated_at_ms: 1000,
            snapshot_required: true,
            upserts: Vec::new(),
            deletes: Vec::new(),
            snapshot: Some(EmergencyList {
                version: 2,
                updated_at_ms: 1000,
                entries: vec![EmergencyEntry {
                    cidr: "203.0.113.10".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "init".to_string(),
                }],
                signature: None,
            }),
        };
        let t1 = CompiledEmergencyList::empty()
            .apply_delta(&snap_delta, &never_drop, 1000)
            .unwrap();
        assert_eq!(t1.version, 2);
        assert!(t1
            .check(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 1100)
            .is_some());

        let inc_delta = EmergencyListDelta {
            version: 3,
            base_version: 2,
            updated_at_ms: 1200,
            snapshot_required: false,
            upserts: vec![
                EmergencyEntry {
                    cidr: "10.10.9.9".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "never-drop-must-skip".to_string(),
                },
                EmergencyEntry {
                    cidr: "198.51.100.44".to_string(),
                    action: EmergencyAction::Block,
                    expires_at_ms: None,
                    reason: "brute-force".to_string(),
                },
            ],
            deletes: vec!["203.0.113.10".to_string()],
            snapshot: None,
        };
        let t2 = t1.apply_delta(&inc_delta, &never_drop, 1200).unwrap();
        assert_eq!(t2.version, 3);
        assert_eq!(t2.skipped_never_drop, 1);
        assert!(t2
            .check(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 1300)
            .is_none());
        assert!(t2
            .check(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), 1300)
            .is_some());

        // Misaligned base_version must fail when snapshot_required is false.
        let bad_chain = EmergencyListDelta {
            version: 4,
            base_version: 1,
            updated_at_ms: 1400,
            snapshot_required: false,
            upserts: Vec::new(),
            deletes: Vec::new(),
            snapshot: None,
        };
        assert!(t2.apply_delta(&bad_chain, &never_drop, 1400).is_err());

        // snapshot_required resets state even when control plane restarts at a lower version.
        let reset_snap = EmergencyListDelta {
            version: 1,
            base_version: 0,
            updated_at_ms: 1500,
            snapshot_required: true,
            upserts: Vec::new(),
            deletes: Vec::new(),
            snapshot: Some(EmergencyList {
                version: 1,
                updated_at_ms: 1500,
                entries: Vec::new(),
                signature: None,
            }),
        };
        let t3 = t2.apply_delta(&reset_snap, &never_drop, 1500).unwrap();
        assert_eq!(t3.version, 1);
        assert!(t3
            .check(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)), 1600)
            .is_none());
    }
}
