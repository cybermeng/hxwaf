//! Multi-CDN trusted-hop real-IP resolution and Origin Cloaking evaluation.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use thiserror::Error;

use crate::TrustedHopProfile;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetworkConfigError {
    #[error("invalid CIDR '{cidr}' in {context}: {reason}")]
    InvalidCidr {
        cidr: String,
        context: String,
        reason: String,
    },
}

/// Unmaps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4` so CIDR matching is consistent.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Compiled CIDR list for fast IP membership checks.
#[derive(Debug, Clone, Default)]
pub struct CidrMatcher {
    nets: Vec<IpNet>,
}

impl CidrMatcher {
    pub fn compile(cidrs: &[String], context: &str) -> Result<Self, NetworkConfigError> {
        let mut nets = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            let parsed: IpNet = raw.parse().map_err(|e| NetworkConfigError::InvalidCidr {
                cidr: raw.clone(),
                context: context.to_string(),
                reason: format!("{e}"),
            })?;
            nets.push(parsed);
        }
        Ok(Self { nets })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        self.nets.iter().any(|net| net.contains(&norm))
    }

    /// Returns `true` if `candidate` overlaps any CIDR in this matcher (either subset OR supernet).
    pub fn overlaps(&self, candidate: IpNet) -> bool {
        let norm_cand =
            IpNet::new(normalize_ip(candidate.addr()), candidate.prefix_len()).unwrap_or(candidate);
        self.nets.iter().any(|net| {
            let norm_net = IpNet::new(normalize_ip(net.addr()), net.prefix_len()).unwrap_or(*net);
            norm_net.contains(&norm_cand) || norm_cand.contains(&norm_net)
        })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

/// Compiled CDN trusted-hop rule entry.
#[derive(Debug, Clone)]
pub struct CompiledTrustedHop {
    pub vendor: String,
    pub matcher: CidrMatcher,
    pub real_ip_headers: Vec<String>,
    pub trust_proxy_protocol: bool,
    pub ja4_passthrough_header: Option<String>,
    pub cdn_strip_headers: Vec<String>,
}

/// Result of client IP resolution from peer IP + HTTP headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIpResolution {
    pub peer_ip: IpAddr,
    pub client_ip: IpAddr,
    pub cdn_vendor: Option<String>,
    pub ja4_passthrough: Option<String>,
    pub untrusted_forwarded_ignored: bool,
}

/// Multi-CDN trust table preventing cross-vendor header spoofing and right-to-left XFF stripping.
#[derive(Debug, Clone, Default)]
pub struct TrustedHopTable {
    hops: Vec<CompiledTrustedHop>,
}

impl TrustedHopTable {
    pub fn compile(profiles: &[TrustedHopProfile]) -> Result<Self, NetworkConfigError> {
        let mut hops = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let matcher = CidrMatcher::compile(&profile.cidrs, &profile.vendor)?;
            hops.push(CompiledTrustedHop {
                vendor: profile.vendor.clone(),
                matcher,
                real_ip_headers: profile.real_ip_headers.clone(),
                trust_proxy_protocol: profile.trust_proxy_protocol,
                ja4_passthrough_header: profile.ja4_passthrough_header.clone(),
                cdn_strip_headers: profile.cdn_strip_headers.clone(),
            });
        }
        Ok(Self { hops })
    }

    pub fn match_peer(&self, peer_ip: IpAddr) -> Option<&CompiledTrustedHop> {
        let norm = normalize_ip(peer_ip);
        self.hops.iter().find(|h| h.matcher.contains(norm))
    }

    fn is_any_trusted_hop(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        self.hops.iter().any(|h| h.matcher.contains(norm))
    }

    /// Resolves real client IP bound to the authenticated peer CDN vendor.
    pub fn extract_client_ip(
        &self,
        peer_ip: IpAddr,
        headers: &[(&str, &str)],
    ) -> ClientIpResolution {
        let norm_peer = normalize_ip(peer_ip);
        let Some(hop) = self.match_peer(norm_peer) else {
            let has_forwarded = headers.iter().any(|(k, _)| {
                k.eq_ignore_ascii_case("x-forwarded-for")
                    || k.eq_ignore_ascii_case("x-real-ip")
                    || k.eq_ignore_ascii_case("forwarded")
                    || self.hops.iter().any(|h| {
                        h.real_ip_headers
                            .iter()
                            .any(|hdr| k.eq_ignore_ascii_case(hdr))
                    })
            });
            return ClientIpResolution {
                peer_ip: norm_peer,
                client_ip: norm_peer,
                cdn_vendor: None,
                ja4_passthrough: None,
                untrusted_forwarded_ignored: has_forwarded,
            };
        };

        let ja4_passthrough = hop
            .ja4_passthrough_header
            .as_deref()
            .and_then(|hdr| find_unambiguous_single_header(headers, hdr))
            .map(ToString::to_string)
            .filter(|s| !s.is_empty());

        for hdr_name in &hop.real_ip_headers {
            let values = collect_header_values(headers, hdr_name);
            if values.is_empty() {
                continue;
            }
            if hdr_name.eq_ignore_ascii_case("x-forwarded-for")
                || values.iter().any(|v| v.contains(','))
            {
                // RFC 9110 §5.3: combine multiple XFF header lines in wire order before right-to-left walk,
                // preventing attacker-prepended duplicate X-Forwarded-For header smuggling.
                let combined = values.join(", ");
                if let Some(ip) = self.strip_xff_right_to_left(&combined) {
                    return ClientIpResolution {
                        peer_ip: norm_peer,
                        client_ip: ip,
                        cdn_vendor: Some(hop.vendor.clone()),
                        ja4_passthrough,
                        untrusted_forwarded_ignored: false,
                    };
                }
            } else if let Some(unambiguous) = unambiguous_slice_value(&values) {
                if let Ok(ip) = unambiguous.parse::<IpAddr>() {
                    return ClientIpResolution {
                        peer_ip: norm_peer,
                        client_ip: normalize_ip(ip),
                        cdn_vendor: Some(hop.vendor.clone()),
                        ja4_passthrough,
                        untrusted_forwarded_ignored: false,
                    };
                }
            }
        }

        ClientIpResolution {
            peer_ip: norm_peer,
            client_ip: norm_peer,
            cdn_vendor: Some(hop.vendor.clone()),
            ja4_passthrough,
            untrusted_forwarded_ignored: false,
        }
    }

    /// Walks comma-separated XFF entries right-to-left, stripping known trusted hop CIDRs.
    fn strip_xff_right_to_left(&self, raw_xff: &str) -> Option<IpAddr> {
        let mut fallback: Option<IpAddr> = None;
        for part in raw_xff.rsplit(',') {
            let Ok(parsed) = part.trim().parse::<IpAddr>() else {
                // Malformed entry stops traversal safely so attacker-controlled garbage cannot trick parser.
                return fallback;
            };
            let norm = normalize_ip(parsed);
            if !self.is_any_trusted_hop(norm) {
                return Some(norm);
            }
            fallback = Some(norm);
        }
        fallback
    }
}

fn collect_header_values<'a>(headers: &[(&'a str, &'a str)], target: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| *v)
        .collect()
}

fn unambiguous_slice_value<'a>(values: &[&'a str]) -> Option<&'a str> {
    let first = values.first()?.trim();
    if values.iter().all(|v| v.trim() == first) {
        Some(first)
    } else {
        None
    }
}

fn find_unambiguous_single_header<'a>(
    headers: &[(&'a str, &'a str)],
    target: &str,
) -> Option<&'a str> {
    let vals = collect_header_values(headers, target);
    unambiguous_slice_value(&vals)
}

/// Origin Cloaking evaluator rejecting direct origin bypasses from non-CDN peers.
#[derive(Debug, Clone, Default)]
pub struct OriginCloakingEvaluator {
    allowed_cdn: CidrMatcher,
    internal_allow: CidrMatcher,
}

impl OriginCloakingEvaluator {
    pub fn compile(
        allowed_cdn_cidrs: &[String],
        internal_allow_cidrs: &[String],
    ) -> Result<Self, NetworkConfigError> {
        Ok(Self {
            allowed_cdn: CidrMatcher::compile(allowed_cdn_cidrs, "origin_cloaking.allowed_cdn")?,
            internal_allow: CidrMatcher::compile(
                internal_allow_cidrs,
                "origin_cloaking.internal_allow",
            )?,
        })
    }

    pub fn is_allowed(&self, peer_ip: IpAddr) -> bool {
        let norm = normalize_ip(peer_ip);
        self.allowed_cdn.contains(norm) || self.internal_allow.contains(norm)
    }

    pub fn has_rules(&self) -> bool {
        !self.allowed_cdn.is_empty() || !self.internal_allow.is_empty()
    }
}

/// Convenience helper for converting IPv4 socket literals cleanly.
pub fn localhost_v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}
