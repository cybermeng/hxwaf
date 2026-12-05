#![forbid(unsafe_code)]

//! Sharded GCRA rate limiter with bounded key space (resisting random-key floods),
//! CDN-aware cluster quota splitting, Never-Drop allowlisting, and UDP hot-key fast-sync gossip.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use boring::sha::sha256;
use hxwaf_config::{normalize_ip, CidrMatcher};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

const SHARD_COUNT: usize = 64;
const MAX_HOT_KEYS: usize = 8192;
const HOT_SYNC_CHANNEL_CAP: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitDimension {
    ClientIp,
    RouteTotal,
    ClientIpPath,
    Header(String),
    Cookie(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitMode {
    Shadow,
    #[default]
    Enforce,
}

fn default_hot_block_ttl_ms() -> u64 {
    3000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitRuleConfig {
    pub id: String,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    pub dimension: RateLimitDimension,
    pub requests_per_sec: u32,
    pub burst: u32,
    #[serde(default)]
    pub mode: RateLimitMode,
    #[serde(default)]
    pub hot_key_sync: bool,
    #[serde(default = "default_hot_block_ttl_ms")]
    pub hot_block_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HotKeySyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bind_addr: Option<String>,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub shared_secret: Option<String>,
    #[serde(default)]
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    ShadowLimited {
        rule_id: String,
        retry_after_secs: u64,
    },
    Blocked {
        rule_id: String,
        retry_after_secs: u64,
        from_hot_sync: bool,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RateLimitError {
    #[error("rate limit rule id must not be empty")]
    EmptyRuleId,
    #[error("rate limit '{0}' requests_per_sec and burst must both be > 0")]
    InvalidRate(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotKeyNotice {
    pub node_id: String,
    pub rule_id: String,
    pub key: String,
    pub expires_at_ms: u64,
    pub mac_hex: String,
}

impl HotKeyNotice {
    pub fn sign(
        node_id: String,
        rule_id: String,
        key: String,
        expires_at_ms: u64,
        secret: Option<&str>,
    ) -> Self {
        let mac_hex = compute_hot_mac(secret, &node_id, &rule_id, &key, expires_at_ms);
        Self {
            node_id,
            rule_id,
            key,
            expires_at_ms,
            mac_hex,
        }
    }

    pub fn verify(&self, secret: Option<&str>) -> bool {
        let expected = compute_hot_mac(
            secret,
            &self.node_id,
            &self.rule_id,
            &self.key,
            self.expires_at_ms,
        );
        constant_time_eq_hex(&self.mac_hex, &expected)
    }
}

fn compute_hot_mac(
    secret: Option<&str>,
    node_id: &str,
    rule_id: &str,
    key: &str,
    expires_at_ms: u64,
) -> String {
    let sec = secret.unwrap_or("");
    let msg = format!("{sec}\n{node_id}\n{rule_id}\n{key}\n{expires_at_ms}");
    hex::encode(sha256(msg.as_bytes()))
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Copy)]
struct GcraEntry {
    tat_ns: u64,
    last_seen_ns: u64,
}

#[derive(Debug, Default)]
struct ShardState {
    entries: HashMap<String, GcraEntry>,
}

/// Fixed-capacity sharded GCRA table preventing unbounded heap growth under random-key floods.
pub struct ShardedGcraTable {
    shards: Vec<Mutex<ShardState>>,
    per_shard_cap: usize,
    max_keys: usize,
}

impl ShardedGcraTable {
    pub fn new(max_keys: usize) -> Self {
        let bounded = max_keys.max(SHARD_COUNT);
        let per_shard_cap = (bounded / SHARD_COUNT).max(1);
        let actual_max_keys = per_shard_cap * SHARD_COUNT;
        let shards = (0..SHARD_COUNT)
            .map(|_| Mutex::new(ShardState::default()))
            .collect();
        Self {
            shards,
            per_shard_cap,
            max_keys: actual_max_keys,
        }
    }

    pub fn max_keys(&self) -> usize {
        self.max_keys
    }

    pub fn tracked_keys(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).entries.len())
            .sum()
    }

    /// Evaluates one GCRA request at `now_ns`. Returns `Ok(())` if admitted, or `Err(retry_after_ms)`.
    pub fn check_and_record(
        &self,
        key: &str,
        rps: u32,
        burst: u32,
        now_ns: u64,
    ) -> Result<(), u64> {
        let emission_ns = 1_000_000_000u64 / u64::from(rps.max(1));
        let delay_tolerance_ns = emission_ns.saturating_mul(u64::from(burst.saturating_sub(1)));

        let idx = (fnv1a_64(key.as_bytes()) as usize) % SHARD_COUNT;
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());

        if let Some(entry) = shard.entries.get_mut(key) {
            entry.last_seen_ns = now_ns;
            let tat = entry.tat_ns.max(now_ns);
            let allow_at = tat.saturating_sub(delay_tolerance_ns);
            if now_ns < allow_at {
                let wait_ns = allow_at - now_ns;
                return Err(wait_ns.div_ceil(1_000_000).max(1));
            }
            entry.tat_ns = tat.saturating_add(emission_ns);
            return Ok(());
        }

        if shard.entries.len() >= self.per_shard_cap {
            shard.entries.retain(|_, v| v.tat_ns > now_ns);
            if shard.entries.len() >= self.per_shard_cap {
                if let Some(oldest_key) = shard
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_ns)
                    .map(|(k, _)| k.clone())
                {
                    shard.entries.remove(&oldest_key);
                }
            }
        }

        shard.entries.insert(
            key.to_string(),
            GcraEntry {
                tat_ns: now_ns.saturating_add(emission_ns),
                last_seen_ns: now_ns,
            },
        );
        Ok(())
    }
}

#[derive(Debug, Default)]
struct HotKeyState {
    entries: HashMap<String, u64>,
}

/// Bounded hot-key block cache fed by peer UDP notifications to neutralize CDN multi-POP scattering.
#[derive(Debug)]
pub struct HotKeyBlockTable {
    inner: Mutex<HotKeyState>,
    max_entries: usize,
}

impl HotKeyBlockTable {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HotKeyState::default()),
            max_entries: max_entries.max(64),
        }
    }

    pub fn insert(&self, composite_key: String, expires_at_ms: u64, now_ms: u64) {
        if expires_at_ms <= now_ms {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.entries.len() >= self.max_entries {
            guard.entries.retain(|_, exp| *exp > now_ms);
            if guard.entries.len() >= self.max_entries {
                if let Some(soonest) = guard
                    .entries
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
                {
                    guard.entries.remove(&soonest);
                }
            }
        }
        guard
            .entries
            .entry(composite_key)
            .and_modify(|prev| *prev = (*prev).max(expires_at_ms))
            .or_insert(expires_at_ms);
    }

    pub fn is_blocked(&self, composite_key: &str, now_ms: u64) -> Option<u64> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let exp = *guard.entries.get(composite_key)?;
        if exp > now_ms {
            Some((exp - now_ms).div_ceil(1000).max(1))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    cfg: RateLimitRuleConfig,
    effective_rps: u32,
}

/// Multi-dimensional rate limiting engine with cluster quota splitting & cross-node hot-key sync.
pub struct RateLimiterEngine {
    rules: Vec<CompiledRule>,
    table: ShardedGcraTable,
    hot_blocks: HotKeyBlockTable,
    never_drop: CidrMatcher,
    sync_cfg: HotKeySyncConfig,
    notice_tx: Mutex<Option<mpsc::Sender<HotKeyNotice>>>,
}

impl RateLimiterEngine {
    pub fn compile(
        rules: &[RateLimitRuleConfig],
        cluster_nodes: u32,
        max_keys: usize,
        never_drop: CidrMatcher,
        sync_cfg: HotKeySyncConfig,
    ) -> Result<Self, RateLimitError> {
        let mut compiled = Vec::with_capacity(rules.len());
        let nodes = cluster_nodes.max(1);
        for rule in rules {
            if rule.id.trim().is_empty() {
                return Err(RateLimitError::EmptyRuleId);
            }
            if rule.requests_per_sec == 0 || rule.burst == 0 {
                return Err(RateLimitError::InvalidRate(rule.id.clone()));
            }
            let effective_rps = match rule.dimension {
                RateLimitDimension::RouteTotal => (rule.requests_per_sec / nodes).max(1),
                _ => rule.requests_per_sec,
            };
            compiled.push(CompiledRule {
                cfg: rule.clone(),
                effective_rps,
            });
        }

        Ok(Self {
            rules: compiled,
            table: ShardedGcraTable::new(max_keys),
            hot_blocks: HotKeyBlockTable::new(MAX_HOT_KEYS),
            never_drop,
            sync_cfg,
            notice_tx: Mutex::new(None),
        })
    }

    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            table: ShardedGcraTable::new(1024),
            hot_blocks: HotKeyBlockTable::new(64),
            never_drop: CidrMatcher::default(),
            sync_cfg: HotKeySyncConfig::default(),
            notice_tx: Mutex::new(None),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn tracked_keys(&self) -> usize {
        self.table.tracked_keys()
    }

    pub fn max_keys(&self) -> usize {
        self.table.max_keys()
    }

    pub fn attach_sync_sender(&self, tx: mpsc::Sender<HotKeyNotice>) {
        let mut guard = self.notice_tx.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(tx);
    }

    /// Processes a peer UDP hot-key notice after cryptographic MAC verification and self-loop filtering.
    pub fn apply_hot_key_notice(&self, notice: &HotKeyNotice, now_ms: u64) -> bool {
        if notice.node_id == self.sync_cfg.node_id {
            return false;
        }
        if !notice.verify(self.sync_cfg.shared_secret.as_deref()) {
            return false;
        }
        let composite = format!("{}:{}", notice.rule_id, notice.key);
        self.hot_blocks
            .insert(composite, notice.expires_at_ms, now_ms);
        true
    }

    pub fn check_now(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
    ) -> RateLimitDecision {
        let now_ns = now_nanos();
        self.check_at(route_id, client_ip, path, headers, now_ns)
    }

    /// Deterministic testable rate-limit evaluation at explicit `now_ns`.
    pub fn check_at(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
        now_ns: u64,
    ) -> RateLimitDecision {
        if self.rules.is_empty() {
            return RateLimitDecision::Allowed;
        }
        let now_ms = now_ns / 1_000_000;
        let norm_ip = normalize_ip(client_ip);
        let is_never_drop = self.never_drop.contains(norm_ip);

        for rule in &self.rules {
            if let Some(target_route) = rule.cfg.route_id.as_deref() {
                if route_id != Some(target_route) {
                    continue;
                }
            }
            if let Some(prefix) = rule.cfg.path_prefix.as_deref() {
                if !path_matches_prefix(path, prefix) {
                    continue;
                }
            }

            // Never-Drop infrastructure IPs (CDN egress/healthchecks) must never be blocked by IP rate limits.
            if is_never_drop
                && matches!(
                    rule.cfg.dimension,
                    RateLimitDimension::ClientIp | RateLimitDimension::ClientIpPath
                )
            {
                continue;
            }

            let Some(bucket_key) = build_bucket_key(
                &rule.cfg.id,
                &rule.cfg.dimension,
                norm_ip,
                route_id,
                path,
                headers,
            ) else {
                continue;
            };

            if rule.cfg.hot_key_sync && rule.cfg.mode == RateLimitMode::Enforce {
                if let Some(retry_after_secs) = self.hot_blocks.is_blocked(&bucket_key, now_ms) {
                    return RateLimitDecision::Blocked {
                        rule_id: rule.cfg.id.clone(),
                        retry_after_secs,
                        from_hot_sync: true,
                    };
                }
            }

            if let Err(retry_ms) =
                self.table
                    .check_and_record(&bucket_key, rule.effective_rps, rule.cfg.burst, now_ns)
            {
                let retry_after_secs = retry_ms.div_ceil(1000).max(1);
                match rule.cfg.mode {
                    RateLimitMode::Shadow => {
                        return RateLimitDecision::ShadowLimited {
                            rule_id: rule.cfg.id.clone(),
                            retry_after_secs,
                        };
                    }
                    RateLimitMode::Enforce => {
                        if rule.cfg.hot_key_sync {
                            self.emit_hot_notice(&rule.cfg, &bucket_key, now_ms);
                        }
                        return RateLimitDecision::Blocked {
                            rule_id: rule.cfg.id.clone(),
                            retry_after_secs,
                            from_hot_sync: false,
                        };
                    }
                }
            }
        }

        RateLimitDecision::Allowed
    }

    fn emit_hot_notice(&self, rule: &RateLimitRuleConfig, composite_key: &str, now_ms: u64) {
        let ttl = rule.hot_block_ttl_ms.max(500);
        let expires_at_ms = now_ms.saturating_add(ttl);
        let raw_key = composite_key
            .strip_prefix(&format!("{}:", rule.id))
            .unwrap_or(composite_key)
            .to_string();
        let notice = HotKeyNotice::sign(
            self.sync_cfg.node_id.clone(),
            rule.id.clone(),
            raw_key,
            expires_at_ms,
            self.sync_cfg.shared_secret.as_deref(),
        );
        self.hot_blocks
            .insert(composite_key.to_string(), expires_at_ms, now_ms);
        if let Some(tx) = self
            .notice_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = tx.try_send(notice);
        }
    }
}

/// Runs bidirectional non-blocking UDP gossip for hot rate-limit keys across CDN-fronted HXWAF nodes.
pub async fn run_hotkey_sync_loop(
    engine: Arc<RateLimiterEngine>,
    cfg: HotKeySyncConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(bind_addr) = cfg.bind_addr.as_deref() else {
        return;
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("hot-key sync UDP bind {bind_addr} failed: {err}");
            return;
        }
    };

    let (tx, mut rx) = mpsc::channel::<HotKeyNotice>(HOT_SYNC_CHANNEL_CAP);
    engine.attach_sync_sender(tx);

    let mut recv_buf = [0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            maybe_notice = rx.recv() => {
                let Some(notice) = maybe_notice else {
                    break;
                };
                if let Ok(payload) = serde_json::to_vec(&notice) {
                    for peer in &cfg.peers {
                        let _ = socket.send_to(&payload, peer).await;
                    }
                }
            }
            recv_res = socket.recv_from(&mut recv_buf) => {
                if let Ok((n, _)) = recv_res {
                    if let Ok(notice) = serde_json::from_slice::<HotKeyNotice>(&recv_buf[..n]) {
                        let _ = engine.apply_hot_key_notice(&notice, now_millis());
                    }
                }
            }
        }
    }
}

fn build_bucket_key(
    rule_id: &str,
    dim: &RateLimitDimension,
    client_ip: IpAddr,
    route_id: Option<&str>,
    path: &str,
    headers: &[(&str, &str)],
) -> Option<String> {
    match dim {
        RateLimitDimension::ClientIp => Some(format!("{rule_id}:ip:{client_ip}")),
        RateLimitDimension::RouteTotal => {
            Some(format!("{rule_id}:route:{}", route_id.unwrap_or("global")))
        }
        RateLimitDimension::ClientIpPath => Some(format!("{rule_id}:ipp:{client_ip}:{path}")),
        RateLimitDimension::Header(hdr_name) => {
            let val = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())?;
            Some(format!("{rule_id}:hdr:{hdr_name}:{val}"))
        }
        RateLimitDimension::Cookie(cookie_name) => {
            let raw = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| *v)?;
            let mut found = None;
            for pair in raw.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    if k.trim() == cookie_name && !v.trim().is_empty() {
                        found = Some(v.trim());
                        break;
                    }
                }
            }
            Some(format!("{rule_id}:ck:{cookie_name}:{}", found?))
        }
    }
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

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(u64::MAX as u128) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_rule(id: &str, dim: RateLimitDimension, rps: u32, burst: u32) -> RateLimitRuleConfig {
        RateLimitRuleConfig {
            id: id.to_string(),
            route_id: None,
            path_prefix: None,
            dimension: dim,
            requests_per_sec: rps,
            burst,
            mode: RateLimitMode::Enforce,
            hot_key_sync: false,
            hot_block_ttl_ms: 3000,
        }
    }

    #[test]
    fn gcra_enforces_burst_steady_rate_and_recovers_after_wait() {
        let engine = RateLimiterEngine::compile(
            &[sample_rule("ip-limit", RateLimitDimension::ClientIp, 10, 3)],
            1,
            256,
            CidrMatcher::default(),
            HotKeySyncConfig::default(),
        )
        .unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let t0 = 1_700_000_000_000_000_000u64;

        assert_eq!(
            engine.check_at(None, ip, "/", &[], t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            engine.check_at(None, ip, "/", &[], t0 + 1_000_000),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            engine.check_at(None, ip, "/", &[], t0 + 2_000_000),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            engine.check_at(None, ip, "/", &[], t0 + 3_000_000),
            RateLimitDecision::Blocked {
                from_hot_sync: false,
                ..
            }
        ));

        // 150ms later (> 100ms emission interval for 10 RPS), token recovers cleanly.
        assert_eq!(
            engine.check_at(None, ip, "/", &[], t0 + 150_000_000),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn random_key_flood_keeps_memory_strictly_bounded() {
        let engine = RateLimiterEngine::compile(
            &[sample_rule(
                "random-hdr",
                RateLimitDimension::Header("X-Flood".to_string()),
                10,
                2,
            )],
            1,
            512,
            CidrMatcher::default(),
            HotKeySyncConfig::default(),
        )
        .unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let t0 = 1_700_000_000_000_000_000u64;

        for i in 0..20_000u32 {
            let val = format!("rand-{i}");
            let _ = engine.check_at(None, ip, "/", &[("X-Flood", &val)], t0 + u64::from(i));
        }
        assert!(engine.tracked_keys() <= engine.max_keys());
    }

    #[test]
    fn cluster_route_quota_splitting_and_never_drop_exemption() {
        let never_drop =
            CidrMatcher::compile(&["10.10.0.0/16".to_string()], "never_drop").unwrap();
        let rules = vec![
            sample_rule("ip-protect", RateLimitDimension::ClientIp, 1, 1),
            sample_rule("route-cap", RateLimitDimension::RouteTotal, 100, 1),
        ];
        // 4 cluster nodes -> 100 RPS route cap splits to 25 RPS per node.
        let engine = RateLimiterEngine::compile(
            &rules,
            4,
            256,
            never_drop,
            HotKeySyncConfig::default(),
        )
        .unwrap();
        let t0 = 1_700_000_000_000_000_000u64;

        // 10.10.1.5 is in Never-Drop -> exempt from ip-protect, only hits route-cap on 2nd request.
        assert_eq!(
            engine.check_at(
                Some("api"),
                IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
                "/",
                &[],
                t0
            ),
            RateLimitDecision::Allowed
        );
        let second = engine.check_at(
            Some("api"),
            IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)),
            "/",
            &[],
            t0 + 1_000_000,
        );
        assert!(matches!(
            second,
            RateLimitDecision::Blocked { rule_id, .. } if rule_id == "route-cap"
        ));
    }

    #[test]
    fn cross_node_hotkey_mac_validation_and_fast_block() {
        let mut rule = sample_rule("cdn-ip", RateLimitDimension::ClientIp, 50, 2);
        rule.hot_key_sync = true;

        let sync_cfg = HotKeySyncConfig {
            enabled: true,
            bind_addr: None,
            peers: vec![],
            shared_secret: Some("cluster-hmac-secret".to_string()),
            node_id: "node-b".to_string(),
        };
        let engine = RateLimiterEngine::compile(
            &[rule],
            1,
            256,
            CidrMatcher::default(),
            sync_cfg,
        )
        .unwrap();

        let now_ns = 1_700_000_000_000_000_000u64;
        let now_ms = now_ns / 1_000_000;
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));

        // Forged MAC from untrusted sender is rejected.
        let mut forged = HotKeyNotice::sign(
            "node-a".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some("wrong-secret"),
        );
        assert!(!engine.apply_hot_key_notice(&forged, now_ms));

        // Self-loop notice from same node_id is ignored.
        forged = HotKeyNotice::sign(
            "node-b".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some("cluster-hmac-secret"),
        );
        assert!(!engine.apply_hot_key_notice(&forged, now_ms));

        // Valid notice from peer node-a immediately blocks attacker on node-b even before burst exhaustion!
        let valid = HotKeyNotice::sign(
            "node-a".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some("cluster-hmac-secret"),
        );
        assert!(engine.apply_hot_key_notice(&valid, now_ms));

        assert_eq!(
            engine.check_at(None, attacker, "/", &[], now_ns),
            RateLimitDecision::Blocked {
                rule_id: "cdn-ip".to_string(),
                retry_after_secs: 3,
                from_hot_sync: true,
            }
        );
    }
}
