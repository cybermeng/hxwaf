#!/usr/bin/env bash
# Self-contained verification for HXWAF Lite Observability
# (Vector partition layout + DuckDB JSONL/Parquet views + idempotent & lossless compaction + TTL).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VIEWS_SQL="${SCRIPT_DIR}/duckdb-views.sql"
PQ_VIEWS_SQL="${SCRIPT_DIR}/duckdb-parquet-views.sql"
COMPACT_SH="${SCRIPT_DIR}/compact-to-parquet.sh"

if ! command -v duckdb >/dev/null 2>&1; then
  echo "error: duckdb CLI is required for verification" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hxwaf-lite-duckdb-XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

ACTIVE_DT="$(date -u +%Y-%m-%d)"
ACTIVE_HR="$(date -u +%H)"
TS_MS="$(python3 -c 'import time; print(int(time.time() * 1000))')"

mkdir -p "${TMP_DIR}/access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}"
mkdir -p "${TMP_DIR}/access/dt=2020-01-01/hr=00"
mkdir -p "${TMP_DIR}/security_ocsf/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}"

# Include 4 valid rows + 1 deliberately corrupted/truncated line to verify ignore_errors resilience.
cat > "${TMP_DIR}/access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/access.jsonl" <<EOF
{"ts_ms":${TS_MS},"request_id":"req-blk-1","traceparent":null,"peer_ip":"10.10.1.5","client_ip":"203.0.113.10","cdn_vendor":"cdn-a","host":"api.example.com","method":"POST","path":"/v1/login","status":403,"action":"block","reason":"semantic_block","upstream":null,"duration_us":420,"fail_open":false,"policy_version":2,"matched_rules":["semantic:sqli:raw:union-select"]}
{"ts_ms":${TS_MS},"request_id":"req-blk-2","traceparent":null,"peer_ip":"10.10.1.5","client_ip":"203.0.113.10","cdn_vendor":"cdn-a","host":"api.example.com","method":"GET","path":"/admin/env","status":403,"action":"block","reason":"rule_block","upstream":null,"duration_us":180,"fail_open":false,"policy_version":2,"matched_rules":["v02-admin-ua-block"]}
{"ts_ms":${TS_MS},"request_id":"req-shd-1","traceparent":null,"peer_ip":"10.10.1.6","client_ip":"198.51.100.20","cdn_vendor":"cdn-a","host":"api.example.com","method":"GET","path":"/.env","status":200,"action":"shadow","reason":"shadow_hit","upstream":"127.0.0.1:9001","duration_us":910,"fail_open":false,"policy_version":2,"matched_rules":["v02-admin-ua-block"]}
{"ts_ms":${TS_MS},"request_id":"req-ok-1","traceparent":null,"peer_ip":"10.10.1.6","client_ip":"198.51.100.21","cdn_vendor":"cdn-a","host":"api.example.com","method":"GET","path":"/health","status":200,"action":"pass","reason":"ok","upstream":"127.0.0.1:9001","duration_us":120,"fail_open":false,"policy_version":2,"matched_rules":[]}
{truncated-corrupt-json-line
EOF

cat > "${TMP_DIR}/access/dt=2020-01-01/hr=00/access.jsonl" <<EOF
{"ts_ms":1577836800000,"request_id":"req-old-1","traceparent":null,"peer_ip":"10.10.1.1","client_ip":"192.0.2.99","cdn_vendor":null,"host":"api.example.com","method":"GET","path":"/old","status":200,"action":"pass","reason":"ok","upstream":"127.0.0.1:9001","duration_us":100,"fail_open":false,"policy_version":1,"matched_rules":[]}
EOF

cat > "${TMP_DIR}/security_ocsf/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/ocsf.jsonl" <<EOF
{"class_uid":2004,"class_name":"Detection Finding","category_uid":2,"category_name":"Findings","activity_id":1,"type_uid":200401,"time":${TS_MS},"severity_id":4,"disposition_id":2,"metadata":{"product":{"name":"HXWAF","vendor_name":"HXWAF"},"correlation_uid":"req-blk-1"},"src_endpoint":{"ip":"203.0.113.10"},"http_request":{"http_method":"POST","url":{"hostname":"api.example.com","path":"/v1/login"}},"finding_info":{"uid":"req-blk-1","title":"block:semantic_block","analytic":{"name":"hxwaf-pipeline","type_id":1}},"unmapped":{"action":"block","reason":"semantic_block","matched_rules":["semantic:sqli:raw:union-select"],"policy_version":2}}
{"class_uid":2004,"class_name":"Detection Finding","category_uid":2,"category_name":"Findings","activity_id":1,"type_uid":200401,"time":${TS_MS},"severity_id":4,"disposition_id":2,"metadata":{"product":{"name":"HXWAF","vendor_name":"HXWAF"},"correlation_uid":"req-blk-2"},"src_endpoint":{"ip":"203.0.113.10"},"http_request":{"http_method":"GET","url":{"hostname":"api.example.com","path":"/admin/env"}},"finding_info":{"uid":"req-blk-2","title":"block:rule_block","analytic":{"name":"hxwaf-pipeline","type_id":1}},"unmapped":{"action":"block","reason":"rule_block","matched_rules":["v02-admin-ua-block"],"policy_version":2}}
{"class_uid":2004,"class_name":"Detection Finding","category_uid":2,"category_name":"Findings","activity_id":1,"type_uid":200401,"time":${TS_MS},"severity_id":2,"disposition_id":1,"metadata":{"product":{"name":"HXWAF","vendor_name":"HXWAF"},"correlation_uid":"req-shd-1"},"src_endpoint":{"ip":"198.51.100.20"},"http_request":{"http_method":"GET","url":{"hostname":"api.example.com","path":"/.env"}},"finding_info":{"uid":"req-shd-1","title":"shadow:shadow_hit","analytic":{"name":"hxwaf-pipeline","type_id":1}},"unmapped":{"action":"shadow","reason":"shadow_hit","matched_rules":["v02-admin-ua-block"],"policy_version":2}}
EOF

echo "==> Checking DuckDB JSONL views (with malformed line tolerance)..."
VIEW_RESULT="$(
  HXWAF_OBS_DATA_DIR="$TMP_DIR" duckdb -batch -dark-mode -noheader -list -init "$VIEWS_SQL" -c "
    SELECT 'access_active', COUNT(*) FROM hxwaf_access_logs WHERE dt = '${ACTIVE_DT}';
    SELECT 'top_attack', rule_id, SUM(hits) AS total FROM v_hxwaf_top_attacks_1m WHERE rule_id = 'v02-admin-ua-block' GROUP BY rule_id;
    SELECT 'fp_triage', rule_id, SUM(shadow_hits), SUM(block_hits) FROM v_hxwaf_rule_fp_triage_1h WHERE rule_id = 'v02-admin-ua-block' GROUP BY rule_id;
    SELECT 'ocsf_blocks', COUNT(*) FROM hxwaf_security_ocsf WHERE class_uid = 2004 AND category_uid = 2 AND disposition_id = 2;
    SELECT 'forensic', client_ip, action FROM hxwaf_access_logs WHERE request_id = 'req-blk-1';
    SELECT 'top_ip', client_ip, block_hits FROM v_hxwaf_top_client_ips WHERE client_ip = '203.0.113.10';
  "
)"
echo "$VIEW_RESULT"

grep -q "^access_active|4$" <<< "$VIEW_RESULT"
grep -q "^top_attack|v02-admin-ua-block|2$" <<< "$VIEW_RESULT"
grep -q "^fp_triage|v02-admin-ua-block|1|1$" <<< "$VIEW_RESULT"
grep -q "^ocsf_blocks|2$" <<< "$VIEW_RESULT"
grep -q "^forensic|203.0.113.10|block$" <<< "$VIEW_RESULT"
grep -q "^top_ip|203.0.113.10|2$" <<< "$VIEW_RESULT"

echo "==> Checking --dry-run makes zero mutations..."
HXWAF_OBS_DATA_DIR="$TMP_DIR" bash "$COMPACT_SH" --dry-run --compact-current-hour
[[ -d "${TMP_DIR}/access/dt=2020-01-01" ]] || { echo "dry-run deleted dt=2020-01-01" >&2; exit 1; }
[[ ! -d "${TMP_DIR}/access_parquet" ]] || { echo "dry-run created access_parquet" >&2; exit 1; }

echo "==> Running TTL pruning + Parquet compaction (first run)..."
COMPACT_OUT="$(HXWAF_OBS_DATA_DIR="$TMP_DIR" bash "$COMPACT_SH" --compact-current-hour)"
echo "$COMPACT_OUT"

ACCESS_PQ="${TMP_DIR}/access_parquet/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/part.parquet"
OCSF_PQ="${TMP_DIR}/security_ocsf_parquet/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/part.parquet"
[[ -f "$ACCESS_PQ" ]] || { echo "missing $ACCESS_PQ" >&2; exit 1; }
[[ -f "$OCSF_PQ" ]] || { echo "missing $OCSF_PQ" >&2; exit 1; }
[[ ! -d "${TMP_DIR}/access/dt=2020-01-01" ]] || { echo "expired dt=2020-01-01 was not pruned" >&2; exit 1; }
[[ -d "${TMP_DIR}/access/dt=${ACTIVE_DT}" ]] || { echo "active partition was unexpectedly pruned" >&2; exit 1; }
if grep -q "compacted access/dt=2020-01-01" <<< "$COMPACT_OUT"; then
  echo "expired dt=2020-01-01 should have been pruned before compaction" >&2
  exit 1
fi

echo "==> Running compaction again to verify idempotency..."
IDEMPOTENT_OUT="$(HXWAF_OBS_DATA_DIR="$TMP_DIR" bash "$COMPACT_SH" --compact-current-hour)"
echo "$IDEMPOTENT_OUT"
grep -q "^\[skip\] up-to-date: access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}$" <<< "$IDEMPOTENT_OUT"

echo "==> Verifying lossless additive compaction on late arrivals with --prune-source..."
# First prune the previously compacted source files (only late.jsonl arrives afterwards).
rm -f "${TMP_DIR}/access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/access.jsonl"
rm -f "${TMP_DIR}/security_ocsf/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/ocsf.jsonl"
cat > "${TMP_DIR}/access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}/late.jsonl" <<EOF
{"ts_ms":${TS_MS},"request_id":"req-late-1","traceparent":null,"peer_ip":"10.10.1.7","client_ip":"203.0.113.10","cdn_vendor":"cdn-a","host":"api.example.com","method":"GET","path":"/admin/late","status":403,"action":"block","reason":"late_block","upstream":null,"duration_us":150,"fail_open":false,"policy_version":2,"matched_rules":["v02-admin-ua-block"]}
EOF

HXWAF_OBS_DATA_DIR="$TMP_DIR" bash "$COMPACT_SH" --compact-current-hour --prune-source

shopt -s nullglob
PQ_PARTS=("${TMP_DIR}/access_parquet/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}"/*.parquet)
SRC_LEFTOVER=("${TMP_DIR}/access/dt=${ACTIVE_DT}/hr=${ACTIVE_HR}"/*.jsonl*)
shopt -u nullglob
[[ ${#PQ_PARTS[@]} -eq 2 ]] || { echo "expected 2 lossless Parquet files, got ${#PQ_PARTS[@]}" >&2; exit 1; }
[[ ${#SRC_LEFTOVER[@]} -eq 0 ]] || { echo "source JSONL not pruned after --prune-source" >&2; exit 1; }

echo "==> Checking duckdb-parquet-views.sql over compacted Parquet partitions..."
PQ_RESULT="$(
  HXWAF_OBS_DATA_DIR="$TMP_DIR" duckdb -batch -dark-mode -noheader -list -init "$PQ_VIEWS_SQL" -c "
    SELECT 'pq_access_total', COUNT(*) FROM hxwaf_access_logs WHERE dt = '${ACTIVE_DT}';
    SELECT 'pq_top_attack', rule_id, SUM(hits) FROM v_hxwaf_top_attacks_1m WHERE rule_id = 'v02-admin-ua-block' GROUP BY rule_id;
    SELECT 'pq_fp_triage', rule_id, SUM(shadow_hits), SUM(block_hits) FROM v_hxwaf_rule_fp_triage_1h WHERE rule_id = 'v02-admin-ua-block' GROUP BY rule_id;
    SELECT 'pq_ocsf', COUNT(*) FROM hxwaf_security_ocsf WHERE class_uid = 2004 AND src_endpoint.ip = '203.0.113.10';
  "
)"
echo "$PQ_RESULT"

grep -q "^pq_access_total|5$" <<< "$PQ_RESULT"
grep -q "^pq_top_attack|v02-admin-ua-block|3$" <<< "$PQ_RESULT"
grep -q "^pq_fp_triage|v02-admin-ua-block|1|2$" <<< "$PQ_RESULT"
grep -q "^pq_ocsf|2$" <<< "$PQ_RESULT"

echo "PASS: HXWAF Lite DuckDB JSONL/Parquet views, idempotent lossless compaction, and TTL retention verified."
