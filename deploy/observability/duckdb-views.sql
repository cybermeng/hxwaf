-- HXWAF v0.5 Lite Observability DuckDB Views (aligned with clickhouse-schema.sql)
-- Usage:
--   HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability duckdb -batch -dark-mode -init deploy/observability/duckdb-views.sql

SET VARIABLE obs_dir = COALESCE(NULLIF(getenv('HXWAF_OBS_DATA_DIR'), ''), '/var/lib/hxwaf/observability');

CREATE OR REPLACE VIEW hxwaf_access_logs AS
SELECT
    *,
    epoch_ms(CAST(ts_ms AS BIGINT)) AS ts
FROM read_json(
    getvariable('obs_dir') || '/access/dt=*/hr=*/*.jsonl*',
    format = 'newline_delimited',
    hive_partitioning = true,
    ignore_errors = true,
    columns = {
        ts_ms: 'UBIGINT',
        request_id: 'VARCHAR',
        traceparent: 'VARCHAR',
        peer_ip: 'VARCHAR',
        client_ip: 'VARCHAR',
        cdn_vendor: 'VARCHAR',
        host: 'VARCHAR',
        method: 'VARCHAR',
        path: 'VARCHAR',
        status: 'USMALLINT',
        action: 'VARCHAR',
        reason: 'VARCHAR',
        upstream: 'VARCHAR',
        duration_us: 'UBIGINT',
        fail_open: 'BOOLEAN',
        policy_version: 'UBIGINT',
        matched_rules: 'VARCHAR[]'
    }
)
WHERE ts_ms IS NOT NULL;

CREATE OR REPLACE VIEW hxwaf_security_ocsf AS
SELECT *
FROM read_json_auto(
    getvariable('obs_dir') || '/security_ocsf/dt=*/hr=*/*.jsonl*',
    format = 'newline_delimited',
    hive_partitioning = true,
    ignore_errors = true
);

CREATE OR REPLACE VIEW v_hxwaf_top_attacks_1m AS
SELECT
    date_trunc('minute', ts) AS minute,
    host,
    action,
    rule_id,
    COUNT(*) AS hits
FROM (
    SELECT
        ts,
        host,
        action,
        UNNEST(matched_rules) AS rule_id
    FROM hxwaf_access_logs
) expanded
GROUP BY minute, host, action, rule_id
ORDER BY minute DESC, hits DESC;

CREATE OR REPLACE VIEW v_hxwaf_rule_fp_triage_1h AS
SELECT
    date_trunc('hour', ts) AS hour,
    host,
    rule_id,
    COUNT(*) AS hits,
    COUNT(*) FILTER (WHERE action LIKE 'shadow%') AS shadow_hits,
    COUNT(*) FILTER (WHERE action = 'block') AS block_hits,
    ROUND(
        CAST(COUNT(*) FILTER (WHERE action LIKE 'shadow%') AS DOUBLE) / NULLIF(COUNT(*), 0),
        4
    ) AS shadow_ratio
FROM (
    SELECT
        ts,
        host,
        action,
        UNNEST(matched_rules) AS rule_id
    FROM hxwaf_access_logs
) expanded
GROUP BY hour, host, rule_id
ORDER BY hour DESC, hits DESC;

CREATE OR REPLACE VIEW v_hxwaf_top_client_ips AS
SELECT
    client_ip,
    COUNT(*) AS total_requests,
    COUNT(*) FILTER (WHERE action = 'block') AS block_hits,
    COUNT(*) FILTER (WHERE action LIKE 'shadow%') AS shadow_hits,
    COUNT(DISTINCT host) AS distinct_hosts,
    COUNT(DISTINCT path) AS distinct_paths
FROM hxwaf_access_logs
GROUP BY client_ip
ORDER BY block_hits DESC, shadow_hits DESC, total_requests DESC;

-- Example 1: Request forensics by request_id (replace with real request_id)
-- SELECT ts, request_id, client_ip, host, method, path, status, action, reason, policy_version, matched_rules
-- FROM hxwaf_access_logs
-- WHERE dt = '2026-12-07' AND request_id = 'hxwaf-0001';

-- Example 2: Query compacted Parquet partitions after running compact-to-parquet.sh
-- SELECT host, action, COUNT(*) AS cnt
-- FROM read_parquet('/var/lib/hxwaf/observability/access_parquet/dt=*/hr=*/*.parquet', hive_partitioning = true)
-- WHERE dt >= '2026-12-01'
-- GROUP BY host, action
-- ORDER BY cnt DESC;
