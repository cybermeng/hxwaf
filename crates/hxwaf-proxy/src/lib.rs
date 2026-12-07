#![forbid(unsafe_code)]

//! HXWAF v0.1 Pingora L7 data plane library interface.

pub mod admin;
pub mod counter;
pub mod proxy;
pub mod state;
pub mod sync;
pub mod t1k;

pub use admin::{serve_admin, AdminBackgroundService};
pub use counter::AsyncCounterReporter;
use hxwaf_config::TlsListenConfig;
use pingora::listeners::tls::TlsSettings;
use pingora::tls::ssl::SslVersion;
pub use proxy::HxwafProxy;
pub use state::SharedState;
pub use sync::PolicySyncBackgroundService;
pub use t1k::{serve_t1k, T1kBackgroundService};

/// Builds BoringSSL `TlsSettings` applying TLS protocol version bounds, ALPN HTTP/2,
/// and hybrid post-quantum key exchange (`X25519MLKEM768` with classical fallback).
pub fn build_tls_settings(tls: &TlsListenConfig) -> Result<TlsSettings, String> {
    let mut settings = TlsSettings::intermediate(&tls.cert_path, &tls.key_path)
        .map_err(|e| format!("TLS cert/key init failed: {e}"))?;

    let min_ver = if tls.allow_tls_1_2 {
        SslVersion::TLS1_2
    } else {
        SslVersion::TLS1_3
    };
    settings
        .set_min_proto_version(Some(min_ver))
        .map_err(|e| format!("set_min_proto_version failed: {e}"))?;
    settings
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| format!("set_max_proto_version failed: {e}"))?;

    if tls.prefer_pq_kex
        && settings
            .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
            .is_err()
        && settings
            .set_curves_list("X25519Kyber768Draft00:X25519:P-256:P-384")
            .is_err()
    {
        settings
            .set_curves_list("X25519:P-256:P-384")
            .map_err(|e| format!("set_curves_list classical fallback failed: {e}"))?;
    }

    if tls.enable_h2 {
        settings.enable_h2();
    }
    Ok(settings)
}
