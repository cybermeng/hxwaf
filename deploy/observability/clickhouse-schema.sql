-- HXWAF v0.5 ClickHouse Security Observability & Triage Schema

CREATE DATABASE IF NOT EXISTS hxwaf;

CREATE TABLE IF NOT EXISTS hxwaf.hxwaf_access_logs
(
    ts_ms          UInt64,
    ts             DateTime64(3) MATERIALIZED fromUnixTimestamp64Milli(ts_ms),
    request_id     String,
    traceparent    Nullable(String),
    peer_ip        String,
    client_ip      String,
    cdn_vendor     LowCardinality(Nullable(String)),
    host           LowCardinality(String),
    method         LowCardinality(String),
    path           String,
    status         UInt16,
    action         LowCardinality(String),
    reason         String,
    upstream       Nullable(String),
    duration_us    UInt64,
    fail_open      Bool,
    policy_version UInt64,
    matched_rules  Array(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (host, action, ts_ms, request_id)
TTL toDateTime(ts) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS hxwaf.hxwaf_security_events
(
    timestamp_ms   UInt64,
    ts             DateTime64(3) MATERIALIZED fromUnixTimestamp64Milli(timestamp_ms),
    request_id     String,
    tenant         LowCardinality(String),
    cell           LowCardinality(String),
    client_ip      String,
    host           LowCardinality(String),
    method         LowCardinality(String),
    path           String,
    action         LowCardinality(String),
    total_score    UInt32,
    matched_rules  Array(String),
    ja4            String,
    ja4h           String
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (tenant, host, action, timestamp_ms, request_id)
TTL toDateTime(ts) + INTERVAL 90 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS hxwaf.mv_hxwaf_top_attacks_1m
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMMDD(minute)
ORDER BY (minute, tenant, host, action, rule_id)
AS SELECT
    toStartOfMinute(fromUnixTimestamp64Milli(timestamp_ms)) AS minute,
    tenant,
    host,
    action,
    arrayJoin(matched_rules) AS rule_id,
    count() AS hits
FROM hxwaf.hxwaf_security_events
GROUP BY minute, tenant, host, action, rule_id;

CREATE MATERIALIZED VIEW IF NOT EXISTS hxwaf.mv_hxwaf_rule_fp_triage_1h
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMMDD(hour)
ORDER BY (hour, host, action, rule_id)
AS SELECT
    toStartOfHour(fromUnixTimestamp64Milli(ts_ms)) AS hour,
    host,
    action,
    arrayJoin(matched_rules) AS rule_id,
    count() AS hits,
    countIf(action LIKE 'shadow%') AS shadow_hits
FROM hxwaf.hxwaf_access_logs
GROUP BY hour, host, action, rule_id;
