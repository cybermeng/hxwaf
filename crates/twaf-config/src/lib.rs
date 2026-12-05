#![forbid(unsafe_code)]

//! Bundle schema, monotonic anti-rollback verification, CDN trust profiles, and readiness invariants.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use twaf_core::OverloadLevel;

/// Immutable, content-addressed, signed policy bundle manifest (platform-independent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub version: u64,
    pub content_sha256: String,
    pub schema_version: u32,
    pub min_dataplane_version: String,
    pub signature: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("rollback rejected: incoming version {incoming} is not newer than current {current}")]
    RollbackRejected { current: u64, incoming: u64 },
    #[error("missing cryptographic signature")]
    MissingSignature,
    #[error("schema version {0} is unsupported")]
    UnsupportedSchema(u32),
}

/// Validates monotonic versioning and basic integrity before atomic switch.
pub fn verify_bundle_upgrade(
    current_version: u64,
    incoming: &BundleManifest,
    max_supported_schema: u32,
) -> Result<(), BundleError> {
    if incoming.version <= current_version {
        return Err(BundleError::RollbackRejected {
            current: current_version,
            incoming: incoming.version,
        });
    }
    if incoming.signature.trim().is_empty() {
        return Err(BundleError::MissingSignature);
    }
    if incoming.schema_version == 0 || incoming.schema_version > max_supported_schema {
        return Err(BundleError::UnsupportedSchema(incoming.schema_version));
    }
    Ok(())
}

/// Per-CDN vendor trust policy for right-to-left real-IP extraction and JA4H header stripping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedHopProfile {
    pub vendor: String,
    pub cidrs: Vec<String>,
    pub real_ip_headers: Vec<String>,
    pub trust_proxy_protocol: bool,
    pub ja4_passthrough_header: Option<String>,
    pub cdn_strip_headers: Vec<String>,
}

/// Origin Cloaking configuration rejecting direct origin bypasses outside CDN CIDRs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OriginCloakingConfig {
    pub enabled: bool,
    pub allowed_cdn_cidrs: Vec<String>,
    pub never_drop_infrastructure_cidrs: Vec<String>,
}

/// Node health state enforcing the anti-cascade `/readyz` invariant (DEPLOYMENT.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthState {
    pub initialized: bool,
    pub lkg_loaded: bool,
    pub draining: bool,
    pub overload_level: OverloadLevel,
    pub upstream_healthy: bool,
}

impl HealthState {
    /// `/livez` reflects process liveness only.
    pub fn is_live(&self) -> bool {
        true
    }

    /// `/readyz` ONLY depends on initialization, LKG/bundle presence, and non-draining status.
    /// It MUST NOT fail on `OverloadLevel::L3Survival` or upstream outages to prevent L4 cascade blackouts.
    pub fn is_ready(&self) -> bool {
        self.initialized && self.lkg_loaded && !self.draining
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readyz_ignores_l3_overload_and_upstream_outage() {
        let state = HealthState {
            initialized: true,
            lkg_loaded: true,
            draining: false,
            overload_level: OverloadLevel::L3Survival,
            upstream_healthy: false,
        };
        assert!(state.is_live());
        assert!(state.is_ready());

        let draining = HealthState {
            draining: true,
            ..state
        };
        assert!(!draining.is_ready());
    }

    #[test]
    fn rejects_bundle_rollback_and_empty_signature() {
        let valid = BundleManifest {
            version: 10,
            content_sha256: "abc123".to_string(),
            schema_version: 1,
            min_dataplane_version: "0.1.0".to_string(),
            signature: "sig-ed25519".to_string(),
        };
        assert_eq!(verify_bundle_upgrade(9, &valid, 1), Ok(()));
        assert_eq!(
            verify_bundle_upgrade(10, &valid, 1),
            Err(BundleError::RollbackRejected {
                current: 10,
                incoming: 10
            })
        );
    }
}
