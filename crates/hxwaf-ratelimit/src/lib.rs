#![forbid(unsafe_code)]

//! Sharded GCRA rate limiter with bounded key space (resisting random-key floods),
//! CDN-aware cluster quota splitting, Never-Drop allowlisting, and UDP hot-key fast-sync gossip.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use boring::sha::sha256;
use hxwaf_config::{normalize_ip, CidrMatcher};
use hxwaf_normalize::bounded_percent_decode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

pub use hxwaf_config::{
    HotKeySyncConfigSection as HotKeySyncConfig, RateLimitDimensionConfig as RateLimitDimension,
    RateLimitModeConfig as RateLimitMode, RateLimitRuleConfigEntry as RateLimitRuleConfig,
};

const SHARD_COUNT: usize = 64;
const MAX_HOT_KEYS: usize = 8192;
const HOT_SYNC_CHANNEL_CAP: usize = 2048;
const EVICT_SAMPLE_SIZE: usize = 32;
const MIN_HOT_SYNC_SECRET_LEN: usize = 32;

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
    #[error("duplicate rate limit rule id '{0}'")]
    DuplicateRuleId(String),
    #[error("rate limit '{0}' requests_per_sec and burst must both be > 0")]
    InvalidRate(String),
    #[error("rate limit '{0}' cannot enable hot_key_sync on route_total dimension")]
    HotKeySyncUnsupportedForRouteTotal(String),
    #[error("hot_key_sync.node_id must not be empty when hot_key_sync is enabled")]
    MissingNodeId,
    #[error("hot_key_sync.shared_secret must be at least {MIN_HOT_SYNC_SECRET_LEN} bytes when hot_key_sync is enabled")]
    WeakSharedSecret,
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
        let mac_hex = compute_hot_mac(
            secret.unwrap_or(""),
            &node_id,
            &rule_id,
            &key,
            expires_at_ms,
        );
        Self {
            node_id,
            rule_id,
            key,
            expires_at_ms,
            mac_hex,
        }
    }

    pub fn verify(&self, secret: Option<&str>) -> bool {
        let Some(sec) = secret.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let expected = compute_hot_mac(
            sec,
            &self.node_id,
            &self.rule_id,
            &self.key,
            self.expires_at_ms,
        );
        constant_time_eq_hex(&self.mac_hex, &expected)
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k0 = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        k0[..32].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut i_pad = [0x36u8; BLOCK_SIZE];
    let mut o_pad = [0x5cu8; BLOCK_SIZE];
    for ((i_b, o_b), &k_b) in i_pad.iter_mut().zip(o_pad.iter_mut()).zip(k0.iter()) {
        *i_b ^= k_b;
        *o_b ^= k_b;
    }

    let mut inner_buf = Vec::with_capacity(BLOCK_SIZE + msg.len());
    inner_buf.extend_from_slice(&i_pad);
    inner_buf.extend_from_slice(msg);
    let inner_hash = sha256(&inner_buf);

    let mut outer_buf = Vec::with_capacity(BLOCK_SIZE + inner_hash.len());
    outer_buf.extend_from_slice(&o_pad);
    outer_buf.extend_from_slice(&inner_hash);
    sha256(&outer_buf)
}

fn compute_hot_mac(
    secret: &str,
    node_id: &str,
    rule_id: &str,
    key: &str,
    expires_at_ms: u64,
) -> String {
    let mut msg = Vec::with_capacity(12 + node_id.len() + rule_id.len() + key.len() + 8);
    for field in [node_id.as_bytes(), rule_id.as_bytes(), key.as_bytes()] {
        msg.extend_from_slice(&(field.len() as u32).to_be_bytes());
        msg.extend_from_slice(field);
    }
    msg.extend_from_slice(&expires_at_ms.to_be_bytes());
    hex::encode(hmac_sha256(secret.as_bytes(), &msg))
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
    total_keys: AtomicUsize,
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
            total_keys: AtomicUsize::new(0),
        }
    }

    pub fn max_keys(&self) -> usize {
        self.max_keys
    }

    pub fn tracked_keys(&self) -> usize {
        self.total_keys.load(Ordering::Relaxed)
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
            let expired: Vec<String> = shard
                .entries
                .iter()
                .take(EVICT_SAMPLE_SIZE)
                .filter(|(_, v)| v.tat_ns <= now_ns)
                .map(|(k, _)| k.clone())
                .collect();
            let mut removed = 0usize;
            for k in expired {
                if shard.entries.remove(&k).is_some() {
                    removed += 1;
                }
            }
            if shard.entries.len() >= self.per_shard_cap {
                if let Some(oldest_key) = shard
                    .entries
                    .iter()
                    .take(EVICT_SAMPLE_SIZE)
                    .min_by_key(|(_, v)| v.last_seen_ns)
                    .map(|(k, _)| k.clone())
                {
                    if shard.entries.remove(&oldest_key).is_some() {
                        removed += 1;
                    }
                }
            }
            if removed > 0 {
                self.total_keys.fetch_sub(removed, Ordering::Relaxed);
            }
        }

        shard.entries.insert(
            key.to_string(),
            GcraEntry {
                tat_ns: now_ns.saturating_add(emission_ns),
                last_seen_ns: now_ns,
            },
        );
        self.total_keys.fetch_add(1, Ordering::Relaxed);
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
            let expired: Vec<String> = guard
                .entries
                .iter()
                .take(EVICT_SAMPLE_SIZE)
                .filter(|(_, exp)| **exp <= now_ms)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                guard.entries.remove(&k);
            }
            if guard.entries.len() >= self.max_entries {
                if let Some(soonest) = guard
                    .entries
                    .iter()
                    .take(EVICT_SAMPLE_SIZE)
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
    effective_burst: u32,
}

/// Multi-dimensional rate limiting engine with cluster quota splitting & cross-node hot-key sync.
pub struct RateLimiterEngine {
    rules: Vec<CompiledRule>,
    table: ShardedGcraTable,
    hot_blocks: HotKeyBlockTable,
    never_drop: CidrMatcher,
    sync_cfg: HotKeySyncConfig,
    epoch: Instant,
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
        if sync_cfg.enabled {
            if sync_cfg.node_id.trim().is_empty() {
                return Err(RateLimitError::MissingNodeId);
            }
            if !sync_cfg
                .shared_secret
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| s.len() >= MIN_HOT_SYNC_SECRET_LEN)
            {
                return Err(RateLimitError::WeakSharedSecret);
            }
        }

        let mut compiled = Vec::with_capacity(rules.len());
        let mut seen_ids = HashSet::with_capacity(rules.len());
        let nodes = cluster_nodes.max(1);
        for rule in rules {
            if rule.id.trim().is_empty() {
                return Err(RateLimitError::EmptyRuleId);
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(RateLimitError::DuplicateRuleId(rule.id.clone()));
            }
            if rule.requests_per_sec == 0 || rule.burst == 0 {
                return Err(RateLimitError::InvalidRate(rule.id.clone()));
            }
            if rule.hot_key_sync && matches!(rule.dimension, RateLimitDimension::RouteTotal) {
                return Err(RateLimitError::HotKeySyncUnsupportedForRouteTotal(
                    rule.id.clone(),
                ));
            }
            let (effective_rps, effective_burst) = match rule.dimension {
                RateLimitDimension::RouteTotal => (
                    (rule.requests_per_sec / nodes).max(1),
                    (rule.burst / nodes).max(1),
                ),
                _ => (rule.requests_per_sec, rule.burst),
            };
            compiled.push(CompiledRule {
                cfg: rule.clone(),
                effective_rps,
                effective_burst,
            });
        }

        Ok(Self {
            rules: compiled,
            table: ShardedGcraTable::new(max_keys),
            hot_blocks: HotKeyBlockTable::new(MAX_HOT_KEYS),
            never_drop,
            sync_cfg,
            epoch: Instant::now(),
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
            epoch: Instant::now(),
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

    pub fn sync_config(&self) -> &HotKeySyncConfig {
        &self.sync_cfg
    }

    pub fn attach_sync_sender(&self, tx: mpsc::Sender<HotKeyNotice>) {
        let mut guard = self.notice_tx.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(tx);
    }

    /// Processes a peer UDP hot-key notice after cryptographic HMAC verification, rule authorization,
    /// TTL clamping, and self-loop filtering.
    pub fn apply_hot_key_notice(&self, notice: &HotKeyNotice, now_ms: u64) -> bool {
        if notice.node_id.trim().is_empty() || notice.node_id == self.sync_cfg.node_id {
            return false;
        }
        let Some(rule) = self.rules.iter().find(|r| {
            r.cfg.id == notice.rule_id
                && r.cfg.hot_key_sync
                && r.cfg.mode == RateLimitMode::Enforce
                && !matches!(r.cfg.dimension, RateLimitDimension::RouteTotal)
        }) else {
            return false;
        };
        if !notice.verify(self.sync_cfg.shared_secret.as_deref()) {
            return false;
        }
        if notice.expires_at_ms <= now_ms {
            return false;
        }
        let max_expiry = now_ms.saturating_add(rule.cfg.hot_block_ttl_ms.max(500));
        let clamped_expiry = notice.expires_at_ms.min(max_expiry);
        let composite = format!("{}:{}", notice.rule_id, notice.key);
        self.hot_blocks.insert(composite, clamped_expiry, now_ms);
        true
    }

    pub fn check_now(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
    ) -> RateLimitDecision {
        let gcra_now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let wall_now_ms = now_millis();
        self.check_at_clocks(route_id, client_ip, path, headers, gcra_now_ns, wall_now_ms)
    }

    /// Deterministic testable rate-limit evaluation using explicit `now_ns` for both monotonic GCRA
    /// and hot-key TTL clocks.
    pub fn check_at(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
        now_ns: u64,
    ) -> RateLimitDecision {
        self.check_at_clocks(
            route_id,
            client_ip,
            path,
            headers,
            now_ns,
            now_ns / 1_000_000,
        )
    }

    fn check_at_clocks(
        &self,
        route_id: Option<&str>,
        client_ip: IpAddr,
        path: &str,
        headers: &[(&str, &str)],
        gcra_now_ns: u64,
        wall_now_ms: u64,
    ) -> RateLimitDecision {
        if self.rules.is_empty() {
            return RateLimitDecision::Allowed;
        }
        let norm_ip = normalize_ip(client_ip);
        let is_never_drop = self.never_drop.contains(norm_ip);
        let mut first_shadow: Option<(String, u64)> = None;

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
                if let Some(retry_after_secs) = self.hot_blocks.is_blocked(&bucket_key, wall_now_ms)
                {
                    return RateLimitDecision::Blocked {
                        rule_id: rule.cfg.id.clone(),
                        retry_after_secs,
                        from_hot_sync: true,
                    };
                }
            }

            if let Err(retry_ms) = self.table.check_and_record(
                &bucket_key,
                rule.effective_rps,
                rule.effective_burst,
                gcra_now_ns,
            ) {
                let retry_after_secs = retry_ms.div_ceil(1000).max(1);
                match rule.cfg.mode {
                    RateLimitMode::Shadow => {
                        first_shadow.get_or_insert_with(|| (rule.cfg.id.clone(), retry_after_secs));
                    }
                    RateLimitMode::Enforce => {
                        if rule.cfg.hot_key_sync {
                            self.emit_hot_notice(&rule.cfg, &bucket_key, wall_now_ms);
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

        match first_shadow {
            Some((rule_id, retry_after_secs)) => RateLimitDecision::ShadowLimited {
                rule_id,
                retry_after_secs,
            },
            None => RateLimitDecision::Allowed,
        }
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

    let mut resolved_peers: Vec<SocketAddr> = Vec::with_capacity(cfg.peers.len());
    let mut allowed_peer_ips: HashSet<IpAddr> = HashSet::with_capacity(cfg.peers.len());
    for peer in &cfg.peers {
        match tokio::net::lookup_host(peer).await {
            Ok(addrs) => {
                for sa in addrs {
                    allowed_peer_ips.insert(normalize_ip(sa.ip()));
                    resolved_peers.push(sa);
                }
            }
            Err(err) => {
                eprintln!("hot-key sync peer lookup '{peer}' failed: {err}");
            }
        }
    }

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
                    for peer_sa in &resolved_peers {
                        let _ = socket.send_to(&payload, *peer_sa).await;
                    }
                }
            }
            recv_res = socket.recv_from(&mut recv_buf) => {
                if let Ok((n, src_addr)) = recv_res {
                    if !allowed_peer_ips.contains(&normalize_ip(src_addr.ip())) {
                        continue;
                    }
                    if let Ok(notice) = serde_json::from_slice::<HotKeyNotice>(&recv_buf[..n]) {
                        let _ = engine.apply_hot_key_notice(&notice, now_millis());
                    }
                }
            }
        }
    }
}

fn hash_key_component(val: &str) -> String {
    hex::encode(&sha256(val.as_bytes())[..16])
}

fn normalize_rate_limit_path(path: &str) -> String {
    let decoded = bounded_percent_decode(path.as_bytes(), 1);
    let raw = String::from_utf8_lossy(&decoded.bytes);
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            prev_slash = false;
            collapsed.push(ch.to_ascii_lowercase());
        }
    }
    if collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    if collapsed.is_empty() {
        "/".to_string()
    } else {
        collapsed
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
        RateLimitDimension::ClientIpPath => {
            let norm_path = normalize_rate_limit_path(path);
            Some(format!(
                "{rule_id}:ipp:{client_ip}:{}",
                hash_key_component(&norm_path)
            ))
        }
        RateLimitDimension::Header(hdr_name) => {
            let val = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())?;
            Some(format!(
                "{rule_id}:hdr:{}:{}",
                hdr_name.to_ascii_lowercase(),
                hash_key_component(val)
            ))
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
            Some(format!(
                "{rule_id}:ck:{cookie_name}:{}",
                hash_key_component(found?)
            ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const TEST_SECRET: &str = "cluster-hmac-secret-0123456789abcdef";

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
    fn hmac_sha256_matches_rfc4231_test_vector_1() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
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
        let never_drop = CidrMatcher::compile(&["10.10.0.0/16".to_string()], "never_drop").unwrap();
        let rules = vec![
            sample_rule("ip-protect", RateLimitDimension::ClientIp, 1, 1),
            sample_rule("route-cap", RateLimitDimension::RouteTotal, 100, 4),
        ];
        // 4 cluster nodes -> 100 RPS & burst=4 split to 25 RPS & burst=1 per node.
        let engine =
            RateLimiterEngine::compile(&rules, 4, 256, never_drop, HotKeySyncConfig::default())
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
            shared_secret: Some(TEST_SECRET.to_string()),
            shared_secret_env: None,
            node_id: "node-b".to_string(),
        };
        let engine =
            RateLimiterEngine::compile(&[rule], 1, 256, CidrMatcher::default(), sync_cfg).unwrap();

        let now_ns = 1_700_000_000_000_000_000u64;
        let now_ms = now_ns / 1_000_000;
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));

        // Forged MAC or empty secret is rejected.
        let mut forged = HotKeyNotice::sign(
            "node-a".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some("wrong-secret-wrong-secret-wrong-secret"),
        );
        assert!(!forged.verify(None));
        assert!(!engine.apply_hot_key_notice(&forged, now_ms));

        // Self-loop notice from same node_id is ignored.
        forged = HotKeyNotice::sign(
            "node-b".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some(TEST_SECRET),
        );
        assert!(!engine.apply_hot_key_notice(&forged, now_ms));

        // Unknown rule_id is rejected even with valid MAC.
        let unknown_rule = HotKeyNotice::sign(
            "node-a".to_string(),
            "other-rule".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3000,
            Some(TEST_SECRET),
        );
        assert!(!engine.apply_hot_key_notice(&unknown_rule, now_ms));

        // Oversized expires_at_ms from peer is clamped down to hot_block_ttl_ms (3000ms = 3s).
        let oversized_ttl = HotKeyNotice::sign(
            "node-a".to_string(),
            "cdn-ip".to_string(),
            format!("ip:{attacker}"),
            now_ms + 3_600_000,
            Some(TEST_SECRET),
        );
        assert!(engine.apply_hot_key_notice(&oversized_ttl, now_ms));

        assert_eq!(
            engine.check_at(None, attacker, "/", &[], now_ns),
            RateLimitDecision::Blocked {
                rule_id: "cdn-ip".to_string(),
                retry_after_secs: 3,
                from_hot_sync: true,
            }
        );
    }

    #[test]
    fn shadow_rule_does_not_bypass_subsequent_enforce_rule() {
        let mut shadow = sample_rule("shadow-rl", RateLimitDimension::ClientIp, 1, 1);
        shadow.mode = RateLimitMode::Shadow;
        let enforce = sample_rule("enforce-rl", RateLimitDimension::ClientIp, 1, 1);

        let engine = RateLimiterEngine::compile(
            &[shadow, enforce],
            1,
            256,
            CidrMatcher::default(),
            HotKeySyncConfig::default(),
        )
        .unwrap();

        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
        let t0 = 1_700_000_000_000_000_000u64;
        assert_eq!(
            engine.check_at(None, ip, "/", &[], t0),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            engine.check_at(None, ip, "/", &[], t0 + 1_000_000),
            RateLimitDecision::Blocked { rule_id, .. } if rule_id == "enforce-rl"
        ));
    }

    #[test]
    fn rejects_route_total_hot_key_sync_and_weak_secret_and_empty_node_id() {
        let mut route_rl = sample_rule("rt", RateLimitDimension::RouteTotal, 10, 2);
        route_rl.hot_key_sync = true;
        assert_eq!(
            RateLimiterEngine::compile(
                &[route_rl],
                1,
                256,
                CidrMatcher::default(),
                HotKeySyncConfig::default()
            )
            .err(),
            Some(RateLimitError::HotKeySyncUnsupportedForRouteTotal(
                "rt".to_string()
            ))
        );

        let empty_node_cfg = HotKeySyncConfig {
            enabled: true,
            bind_addr: None,
            peers: vec![],
            shared_secret: Some(TEST_SECRET.to_string()),
            shared_secret_env: None,
            node_id: String::new(),
        };
        assert_eq!(
            RateLimiterEngine::compile(&[], 1, 256, CidrMatcher::default(), empty_node_cfg).err(),
            Some(RateLimitError::MissingNodeId)
        );

        let weak_secret_cfg = HotKeySyncConfig {
            enabled: true,
            bind_addr: None,
            peers: vec![],
            shared_secret: Some("short".to_string()),
            shared_secret_env: None,
            node_id: "node-a".to_string(),
        };
        assert_eq!(
            RateLimiterEngine::compile(&[], 1, 256, CidrMatcher::default(), weak_secret_cfg).err(),
            Some(RateLimitError::WeakSharedSecret)
        );
    }

    #[test]
    fn normalizes_client_ip_path_and_bounds_header_key_length() {
        let engine = RateLimiterEngine::compile(
            &[sample_rule("ipp", RateLimitDimension::ClientIpPath, 10, 1)],
            1,
            256,
            CidrMatcher::default(),
            HotKeySyncConfig::default(),
        )
        .unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let t0 = 1_700_000_000_000_000_000u64;

        assert_eq!(
            engine.check_at(None, ip, "/API/Items/", &[], t0),
            RateLimitDecision::Allowed
        );
        // Variant with uppercase, double slash, and %2f hits the same normalized bucket!
        assert!(matches!(
            engine.check_at(None, ip, "/api//items%2F", &[], t0 + 1_000_000),
            RateLimitDecision::Blocked { rule_id, .. } if rule_id == "ipp"
        ));

        let big_val = "x".repeat(4096);
        let key = build_bucket_key(
            "hdr-rl",
            &RateLimitDimension::Header("Authorization".to_string()),
            ip,
            None,
            "/",
            &[("Authorization", &big_val)],
        )
        .unwrap();
        assert!(key.len() < 128);
    }
}
