-- HXWAF v0.5 Lite Observability DuckDB Views over Compacted Parquet Partitions
-- Usage (after running compact-to-parquet.sh):
--   HXWAF_OBS_DATA_DIR=/var/lib/hxwaf/observability duckdb -batch -dark-mode -init deploy/observability/duckdb-parquet-views.sql

SET VARIABLE obs_dir = COALESCE(NULLIF(getenv('HXWAF_OBS_DATA_DIR'), ''), '/var/lib/hxwaf/observability');

CREATE OR REPLACE VIEW hxwaf_access_logs AS
SELECT
    *,
    epoch_ms(CAST(ts_ms AS BIGINT)) AS ts
FROM read_parquet(
    getvariable('obs_dir') || '/access_parquet/dt=*/hr=*/*.parquet',
    hive_partitioning = true
);

CREATE OR REPLACE VIEW hxwaf_security_ocsf AS
SELECT *
FROM read_parquet(
    getvariable('obs_dir') || '/security_ocsf_parquet/dt=*/hr=*/*.parquet',
    hive_partitioning = true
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
