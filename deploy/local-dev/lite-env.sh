#!/usr/bin/env bash
# HXWAF v0.5 Local Lightweight Test Environment (Zero Docker / Zero Kafka / Zero ClickHouse)
# Runs: mock-upstream + Go hxwaf-cp (4-eyes + counter aggregator + delta) + Rust hxwaf-proxy + DuckDB analytics.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RUN_DIR="${SCRIPT_DIR}/.lite-run"
BIN_DIR="${RUN_DIR}/bin"
PID_DIR="${RUN_DIR}/pids"
LOG_DIR="${RUN_DIR}/logs"
OBS_DIR="${RUN_DIR}/obs"

MOCK_PORT="${MOCK_PORT:-18080}"
CP_PORT="${CP_PORT:-19100}"
PROXY_HTTP_PORT="${PROXY_HTTP_PORT:-18088}"
PROXY_HTTPS_PORT="${PROXY_HTTPS_PORT:-18443}"
ADMIN_PORT="${ADMIN_PORT:-19090}"

DEV_ADMIN_TOKEN="dev-admin-token"
DEV_APPROVER_TOKEN="dev-approver-token"
DEV_DATAPLANE_TOKEN="dev-dataplane-token"

export PATH="${HOME}/.cargo/bin:${PATH}"
export CMAKE_POLICY_VERSION_MINIMUM="${CMAKE_POLICY_VERSION_MINIMUM:-3.5}"

usage() {
  cat <<'EOF'
Usage: lite-env.sh <subcommand>

Subcommands:
  up      Build binaries, start mock-upstream + hxwaf-cp + hxwaf-proxy, bootstrap v1 policy & counter rule
  smoke   Run live HTTP/HTTPS/WAF/Control-Plane/Auto-Ban/Delta/DuckDB closed-loop smoke tests
  query   Run DuckDB analytical queries over local Hive-partitioned access logs
  status  Show running processes, ports, policy version, and access log line count
  down    Stop processes started by lite-env.sh
EOF
}

is_pid_running() {
  local pid_file="$1"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(tr -d '[:space:]' < "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

wait_http_200() {
  local url="$1"
  local retries="${2:-60}"
  local code
  for _ in $(seq 1 "$retries"); do
    code="$(curl -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
    if [[ "$code" == "200" ]]; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

port_listening() {
  local port="$1"
  lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
}

ensure_dirs() {
  mkdir -p "$BIN_DIR" "$PID_DIR" "$LOG_DIR" "$OBS_DIR"
}

cmd_up() {
  ensure_dirs

  local active_dt active_hr access_log_file runtime_cfg
  active_dt="$(date -u +%Y-%m-%d)"
  active_hr="$(date -u +%H)"
  mkdir -p "${OBS_DIR}/access/dt=${active_dt}/hr=${active_hr}"
  access_log_file="${OBS_DIR}/access/dt=${active_dt}/hr=${active_hr}/access.jsonl"
  runtime_cfg="${RUN_DIR}/hxwaf.lite.runtime.toml"

  echo "=== [1/6] Ensuring local TLS certificates ==="
  if [[ ! -f "${SCRIPT_DIR}/certs/server.crt" || ! -f "${SCRIPT_DIR}/certs/server.key" ]]; then
    "${SCRIPT_DIR}/gen-certs.sh"
  else
    echo "[reuse] existing dev TLS certs in ${SCRIPT_DIR}/certs"
  fi

  echo "=== [2/6] Building Rust (hxwaf-proxy, hxwafctl) & Go (hxwaf-cp, mock-upstream) ==="
  cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" -p hxwaf-proxy -p hxwafctl
  (cd "${SCRIPT_DIR}/mock-upstream" && go build -o "${BIN_DIR}/mock-upstream" .)
  (cd "${REPO_ROOT}/control-plane" && go build -o "${BIN_DIR}/hxwaf-cp" ./cmd/hxwaf-cp)

  echo "=== [3/6] Starting mock-upstream (127.0.0.1:${MOCK_PORT}) ==="
  if is_pid_running "${PID_DIR}/mock-upstream.pid"; then
    echo "[reuse] managed mock-upstream already running (pid $(cat "${PID_DIR}/mock-upstream.pid"))"
  elif [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${MOCK_PORT}/healthz" 2>/dev/null || true)" == "200" ]]; then
    echo "[reuse] existing mock-upstream on 127.0.0.1:${MOCK_PORT}"
  else
    if port_listening "$MOCK_PORT"; then
      echo "error: port ${MOCK_PORT} is already in use and not responding to /healthz" >&2
      exit 1
    fi
    nohup "${BIN_DIR}/mock-upstream" --listen "127.0.0.1:${MOCK_PORT}" \
      </dev/null >"${LOG_DIR}/mock-upstream.log" 2>&1 &
    echo $! > "${PID_DIR}/mock-upstream.pid"
    wait_http_200 "http://127.0.0.1:${MOCK_PORT}/healthz" 50 || {
      echo "error: mock-upstream failed to become ready" >&2
      cat "${LOG_DIR}/mock-upstream.log" || true
      exit 1
    }
  fi

  echo "=== [4/6] Starting Go control plane hxwaf-cp (127.0.0.1:${CP_PORT}) ==="
  if is_pid_running "${PID_DIR}/hxwaf-cp.pid"; then
    echo "[reuse] hxwaf-cp already running (pid $(cat "${PID_DIR}/hxwaf-cp.pid"))"
  else
    if port_listening "$CP_PORT"; then
      echo "error: port ${CP_PORT} is already in use" >&2
      exit 1
    fi
    local tokens_json
    tokens_json=$(cat <<EOF
{"${DEV_ADMIN_TOKEN}":{"id":"alice","tenant":"default","role":"security_admin"},"${DEV_APPROVER_TOKEN}":{"id":"bob","tenant":"default","role":"approver"},"${DEV_DATAPLANE_TOKEN}":{"id":"local-edge-1","tenant":"default","role":"operator"}}
EOF
)
    HXWAF_CP_TOKENS_JSON="$tokens_json" nohup "${BIN_DIR}/hxwaf-cp" \
      --listen "127.0.0.1:${CP_PORT}" \
      --never-drop "10.10.0.0/16" \
      </dev/null >"${LOG_DIR}/hxwaf-cp.log" 2>&1 &
    echo $! > "${PID_DIR}/hxwaf-cp.pid"
    wait_http_200 "http://127.0.0.1:${CP_PORT}/livez" 50 || {
      echo "error: hxwaf-cp failed to become ready" >&2
      cat "${LOG_DIR}/hxwaf-cp.log" || true
      exit 1
    }
  fi

  local pub_key_hex
  pub_key_hex="$(curl -fsS "http://127.0.0.1:${CP_PORT}/api/v1/pubkey" | python3 -c "import sys,json; print(json.load(sys.stdin)['public_key_hex'])")"

  echo "=== [5/6] Bootstrapping 4-eyes v1 policy bundle & Scheme-C counter rule ==="
  local versions_json
  versions_json="$(curl -fsS -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" "http://127.0.0.1:${CP_PORT}/api/v1/versions")"
  if [[ "$versions_json" == "null" || "$versions_json" == "[]" ]]; then
    local draft_body draft_id
    draft_body="$(python3 - "${REPO_ROOT}/rules/examples" <<'PY'
import glob, json, os, sys
rules = []
for path in sorted(glob.glob(os.path.join(sys.argv[1], "v02-*.json"))):
    with open(path, "r", encoding="utf-8") as f:
        rules.append(json.load(f))
print(json.dumps({"title": "local-dev-examples-v1", "payload": {"rules": rules}}))
PY
)"
    draft_id="$(
      curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/drafts" \
        -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "$draft_body" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])"
    )"
    curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/drafts/${draft_id}/submit" \
      -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" >/dev/null
    curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/drafts/${draft_id}/approve" \
      -H "Authorization: Bearer ${DEV_APPROVER_TOKEN}" \
      -H "Content-Type: application/json" \
      -d '{"comment":"local-dev bootstrap approve"}' >/dev/null
    curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/drafts/${draft_id}/publish" \
      -H "Authorization: Bearer ${DEV_APPROVER_TOKEN}" \
      -H "Content-Type: application/json" \
      -d '{}' >/dev/null
    echo "[ok] published signed bundle v1 from rules/examples"
  else
    echo "[reuse] policy version already published on hxwaf-cp"
  fi

  local rules_json
  rules_json="$(curl -fsS -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" "http://127.0.0.1:${CP_PORT}/api/v1/counter-rules")"
  if ! grep -q '"local-ip-burst"' <<< "$rules_json"; then
    curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/counter-rules" \
      -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" \
      -H "Content-Type: application/json" \
      -d '{"id":"local-ip-burst","dimension":"client_ip","window_seconds":60,"global_threshold":50,"auto_ban_ttl_seconds":120,"reason":"local-global-burst"}' >/dev/null
    echo "[ok] registered global counter rule 'local-ip-burst' (threshold=50)"
  else
    echo "[reuse] counter rule 'local-ip-burst' already present"
  fi

  echo "=== [6/6] Starting Rust hxwaf-proxy (HTTP :${PROXY_HTTP_PORT}, HTTPS/H2 :${PROXY_HTTPS_PORT}, Admin :${ADMIN_PORT}) ==="
  cat >"$runtime_cfg" <<EOF
# Auto-generated by lite-env.sh
listen = "127.0.0.1:${PROXY_HTTP_PORT}"
admin_listen = "127.0.0.1:${ADMIN_PORT}"
max_header_bytes = 65536
access_log_capacity = 8192
access_log_path = "${access_log_file}"
global_fail_open = false

[tls]
listen = "127.0.0.1:${PROXY_HTTPS_PORT}"
cert_path = "${SCRIPT_DIR}/certs/server.crt"
key_path = "${SCRIPT_DIR}/certs/server.key"
enable_h2 = true
prefer_pq_kex = true
allow_tls_1_2 = false

[origin_cloaking]
enabled = true
allowed_cdn_cidrs = ["10.10.0.0/16"]
never_drop_infrastructure_cidrs = ["10.10.0.0/16"]

[policy]
bundle_path = "http://127.0.0.1:${CP_PORT}/api/v1/dataplane/bundles/latest"
lkg_bundle_path = "${RUN_DIR}/policy.bundle.lkg.json"
public_key_hex = "${pub_key_hex}"
emergency_list_path = "http://127.0.0.1:${CP_PORT}/api/v1/dataplane/emergency/delta"
poll_interval_ms = 1000
emergency_poll_interval_ms = 500

[counter_sync]
enabled = true
endpoint = "http://127.0.0.1:${CP_PORT}/api/v1/dataplane/counters/report"
auth_token = "${DEV_DATAPLANE_TOKEN}"
node_id = "local-edge-1"
flush_interval_ms = 1000
max_pending_keys = 1024

[[rate_limits]]
id = "local-rl-smoke"
path_prefix = "/rl-smoke"
dimension = "client_ip"
requests_per_sec = 1
burst = 2
mode = "enforce"
hot_key_sync = false

[semantic]
enabled = true
mode = "enforce"
paranoia_level = 1
anomaly_threshold = 8
max_body_inspect_bytes = 131072
max_panics_before_trip = 3

[[semantic.exemptions]]
id = "smoke-exempt-rich-html"
route_id = "api-balanced"
path_prefix = "/v1"
field_pattern = "body.json.rich_text*"
detectors = ["xss"]

[[trusted_hops]]
vendor = "cdn-a"
cidrs = ["127.0.0.0/8"]
real_ip_headers = ["X-CDN-A-IP", "X-Forwarded-For"]
trust_proxy_protocol = false
ja4_passthrough_header = "X-CDN-JA4"
cdn_strip_headers = ["Via", "CDN-Loop"]

[[trusted_hops]]
vendor = "cdn-b"
cidrs = ["10.20.0.0/16"]
real_ip_headers = ["X-CDN-B-IP", "X-Forwarded-For"]
trust_proxy_protocol = false
cdn_strip_headers = ["Via"]

[[routes]]
id = "api-balanced"
host = "api.example.com"
path_prefix = "/"
require_cdn_origin = false
compat_profile = "Balanced"
backend_profile = "NginxGo"

  [[routes.upstreams]]
  addr = "127.0.0.1:${MOCK_PORT}"
  tls = false
  connect_timeout_ms = 1000
  read_timeout_ms = 15000
  idle_timeout_ms = 60000

[[routes]]
id = "strict-api"
host = "strict.example.com"
path_prefix = "/"
require_cdn_origin = false
compat_profile = "Strict"
backend_profile = "NginxGo"

  [[routes.upstreams]]
  addr = "127.0.0.1:${MOCK_PORT}"
  tls = false
  connect_timeout_ms = 1000
  read_timeout_ms = 15000
  idle_timeout_ms = 60000

[[routes]]
id = "cloaked-origin"
host = "cloaked.example.com"
path_prefix = "/"
require_cdn_origin = true
compat_profile = "Balanced"
backend_profile = "NginxGo"

  [[routes.upstreams]]
  addr = "127.0.0.1:${MOCK_PORT}"
  tls = false
  connect_timeout_ms = 1000
  read_timeout_ms = 15000
  idle_timeout_ms = 60000
EOF

  "${REPO_ROOT}/target/debug/hxwaf-proxy" --check-config "$runtime_cfg" >/dev/null

  if is_pid_running "${PID_DIR}/hxwaf-proxy.pid"; then
    echo "[reuse] hxwaf-proxy already running (pid $(cat "${PID_DIR}/hxwaf-proxy.pid"))"
  else
    if port_listening "$PROXY_HTTP_PORT" || port_listening "$ADMIN_PORT"; then
      echo "error: proxy port ${PROXY_HTTP_PORT} or admin port ${ADMIN_PORT} is already in use" >&2
      exit 1
    fi
    (
      cd "$REPO_ROOT"
      exec nohup "${REPO_ROOT}/target/debug/hxwaf-proxy" \
        --config "$runtime_cfg" \
        --lkg-path "${RUN_DIR}/hxwaf.lkg.json" \
        </dev/null >"${LOG_DIR}/hxwaf-proxy.log" 2>&1
    ) &
    echo $! > "${PID_DIR}/hxwaf-proxy.pid"
    wait_http_200 "http://127.0.0.1:${ADMIN_PORT}/readyz" 60 || {
      echo "error: hxwaf-proxy failed to become ready" >&2
      cat "${LOG_DIR}/hxwaf-proxy.log" || true
      exit 1
    }
  fi

  # Wait briefly for first policy poll to pull v1 bundle.
  local pv_ok=0
  for _ in $(seq 1 25); do
    if curl -fsS "http://127.0.0.1:${ADMIN_PORT}/metrics" | grep -qE '^hxwaf_policy_version [1-9]'; then
      pv_ok=1
      break
    fi
    sleep 0.2
  done
  if [[ "$pv_ok" -ne 1 ]]; then
    echo "error: hxwaf-proxy did not pull policy v1 from hxwaf-cp" >&2
    cat "${LOG_DIR}/hxwaf-proxy.log" || true
    exit 1
  fi

  cat >"${RUN_DIR}/env.sh" <<EOF
export MOCK_PORT="${MOCK_PORT}"
export CP_PORT="${CP_PORT}"
export PROXY_HTTP_PORT="${PROXY_HTTP_PORT}"
export PROXY_HTTPS_PORT="${PROXY_HTTPS_PORT}"
export ADMIN_PORT="${ADMIN_PORT}"
export DEV_ADMIN_TOKEN="${DEV_ADMIN_TOKEN}"
export DEV_APPROVER_TOKEN="${DEV_APPROVER_TOKEN}"
export DEV_DATAPLANE_TOKEN="${DEV_DATAPLANE_TOKEN}"
export PUB_KEY_HEX="${pub_key_hex}"
export HXWAF_OBS_DATA_DIR="${OBS_DIR}"
export ACCESS_LOG_FILE="${access_log_file}"
EOF

  echo ""
  echo "HXWAF v0.5 Lightweight Local Test Environment is READY!"
  echo "  Mock Upstream : http://127.0.0.1:${MOCK_PORT}"
  echo "  Control Plane : http://127.0.0.1:${CP_PORT} (Admin=${DEV_ADMIN_TOKEN}, Approver=${DEV_APPROVER_TOKEN})"
  echo "  HTTP  Proxy   : http://127.0.0.1:${PROXY_HTTP_PORT}"
  echo "  HTTPS/H2      : https://127.0.0.1:${PROXY_HTTPS_PORT}"
  echo "  Admin/Metrics : http://127.0.0.1:${ADMIN_PORT}/readyz | /metrics"
  echo "  Access JSONL  : ${access_log_file}"
  echo ""
  echo "Next:"
  echo "  ./deploy/local-dev/lite-env.sh smoke"
  echo "  ./deploy/local-dev/lite-env.sh query"
  echo "  ./deploy/local-dev/lite-env.sh down"
}

cmd_status() {
  echo "=== HXWAF Lite Environment Status ==="
  for name in mock-upstream hxwaf-cp hxwaf-proxy; do
    if is_pid_running "${PID_DIR}/${name}.pid"; then
      echo "  ${name}: RUNNING (pid $(cat "${PID_DIR}/${name}.pid"))"
    else
      echo "  ${name}: NOT MANAGED / STOPPED"
    fi
  done
  echo "  /healthz (upstream :${MOCK_PORT}): $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${MOCK_PORT}/healthz" 2>/dev/null || echo down)"
  echo "  /livez   (cp       :${CP_PORT}): $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CP_PORT}/livez" 2>/dev/null || echo down)"
  echo "  /readyz  (proxy    :${ADMIN_PORT}): $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${ADMIN_PORT}/readyz" 2>/dev/null || echo down)"
  local metrics
  metrics="$(curl -fsS "http://127.0.0.1:${ADMIN_PORT}/metrics" 2>/dev/null || true)"
  if [[ -n "$metrics" ]]; then
    grep -E '^(hxwaf_policy_version|hxwaf_emergency_list_version|hxwaf_emergency_delta_syncs_total|hxwaf_requests_total)' <<< "$metrics" || true
  fi
  shopt -s nullglob
  local logs=("${OBS_DIR}"/access/dt=*/hr=*/*.jsonl)
  shopt -u nullglob
  if [[ ${#logs[@]} -gt 0 ]]; then
    wc -l "${logs[@]}"
  fi
}

cmd_smoke() {
  if [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${ADMIN_PORT}/readyz" 2>/dev/null || true)" != "200" ]] \
     || [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CP_PORT}/livez" 2>/dev/null || true)" != "200" ]]; then
    cmd_up
  fi

  local code
  echo "=== [Smoke 1/7] HTTP normal proxy -> 200 ==="
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo")"
  [[ "$code" == "200" ]] || { echo "expected 200, got $code" >&2; exit 1; }
  echo "PASS (HTTP 200)"

  echo "=== [Smoke 2/7] BoringSSL HTTPS/H2 proxy -> 200 ==="
  code="$(curl -ks --http2 -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "https://127.0.0.1:${PROXY_HTTPS_PORT}/v1/echo")"
  [[ "$code" == "200" ]] || { echo "expected 200 over H2, got $code" >&2; exit 1; }
  echo "PASS (HTTPS/H2 200)"

  echo "=== [Smoke 3/7] Control-plane DSL rule block (sqlmap on /admin/users) -> 403 ==="
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "User-Agent: sqlmap/1.8" "http://127.0.0.1:${PROXY_HTTP_PORT}/admin/users")"
  [[ "$code" == "403" ]] || { echo "expected 403 for DSL rule, got $code" >&2; exit 1; }
  echo "PASS (DSL rule 403)"

  echo "=== [Smoke 4/7] Semantic SQLi detection -> 403 ==="
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo?id=1%27%20UNION%20SELECT%201,2--")"
  [[ "$code" == "403" ]] || { echo "expected 403 for semantic SQLi, got $code" >&2; exit 1; }
  echo "PASS (Semantic SQLi 403)"

  echo "=== [Smoke 5/7] Origin Cloaking bypass block -> 403 ==="
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: cloaked.example.com" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo")"
  [[ "$code" == "403" ]] || { echo "expected 403 for origin cloaking, got $code" >&2; exit 1; }
  echo "PASS (Origin Cloaking 403)"

  echo "=== [Smoke 6/7] v0.5 Scheme-C Closed Loop: Async Counter -> CP Auto-Ban -> Delta Sync -> 403 -> Unban -> 200 ==="
  # Ensure clean starting state for test attacker IP.
  curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/emergency/unban" \
    -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"cidr":"203.0.113.200/32"}' >/dev/null
  sleep 0.7

  for _ in $(seq 1 55); do
    curl -s -o /dev/null -H "Host: api.example.com" -H "X-CDN-A-IP: 203.0.113.200" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo"
  done

  local banned=0
  for _ in $(seq 1 30); do
    code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "X-CDN-A-IP: 203.0.113.200" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo")"
    if [[ "$code" == "403" ]] && curl -fsS "http://127.0.0.1:${ADMIN_PORT}/metrics" | grep -qE '^hxwaf_emergency_delta_syncs_total [1-9]'; then
      banned=1
      break
    fi
    sleep 0.25
  done
  [[ "$banned" -eq 1 ]] || { echo "auto-ban did not propagate via delta channel in time" >&2; exit 1; }
  echo "PASS (auto-ban active + emergency delta synced -> 403)"

  curl -fsS -X POST "http://127.0.0.1:${CP_PORT}/api/v1/emergency/unban" \
    -H "Authorization: Bearer ${DEV_ADMIN_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"cidr":"203.0.113.200/32"}' >/dev/null

  local unbanned=0
  for _ in $(seq 1 20); do
    code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "X-CDN-A-IP: 203.0.113.200" "http://127.0.0.1:${PROXY_HTTP_PORT}/v1/echo")"
    if [[ "$code" == "200" ]]; then
      unbanned=1
      break
    fi
    sleep 0.25
  done
  [[ "$unbanned" -eq 1 ]] || { echo "unban did not propagate via delta channel in time" >&2; exit 1; }
  echo "PASS (unban synced via delta -> 200)"

  echo "=== [Smoke 7/7] Live DuckDB analytics over local Hive access logs ==="
  sleep 0.5
  if ! command -v duckdb >/dev/null 2>&1; then
    echo "duckdb CLI not found; skipping DuckDB assertion"
  else
    local dq
    dq="$(
      HXWAF_OBS_DATA_DIR="$OBS_DIR" duckdb -batch -dark-mode -noheader -list -c "
        CREATE OR REPLACE TEMP VIEW hxwaf_access_logs AS
        SELECT *, epoch_ms(CAST(ts_ms AS BIGINT)) AS ts
        FROM read_json(
          getenv('HXWAF_OBS_DATA_DIR') || '/access/dt=*/hr=*/*.jsonl*',
          format = 'newline_delimited',
          hive_partitioning = true,
          ignore_errors = true,
          columns = {
            ts_ms: 'UBIGINT', request_id: 'VARCHAR', traceparent: 'VARCHAR',
            peer_ip: 'VARCHAR', client_ip: 'VARCHAR', cdn_vendor: 'VARCHAR',
            host: 'VARCHAR', method: 'VARCHAR', path: 'VARCHAR', status: 'USMALLINT',
            action: 'VARCHAR', reason: 'VARCHAR', upstream: 'VARCHAR',
            duration_us: 'UBIGINT', fail_open: 'BOOLEAN', policy_version: 'UBIGINT',
            matched_rules: 'VARCHAR[]'
          }
        )
        WHERE ts_ms IS NOT NULL;
        SELECT 'total_rows', COUNT(*) FROM hxwaf_access_logs;
        SELECT 'block_rows', COUNT(*) FROM hxwaf_access_logs WHERE action = 'block';
        SELECT 'attacker_seen', COUNT(*) FROM hxwaf_access_logs WHERE client_ip = '203.0.113.200' AND action = 'block';
      "
    )"
    echo "$dq"
    grep -qE '^total_rows\|([1-9][0-9]+|[1-9][0-9]*)$' <<< "$dq"
    local total_n block_n attacker_n
    total_n="$(awk -F'|' '/^total_rows\|/{print $2}' <<< "$dq")"
    block_n="$(awk -F'|' '/^block_rows\|/{print $2}' <<< "$dq")"
    attacker_n="$(awk -F'|' '/^attacker_seen\|/{print $2}' <<< "$dq")"
    [[ "${total_n:-0}" -ge 10 ]] || { echo "expected >=10 access log rows, got ${total_n:-0}" >&2; exit 1; }
    [[ "${block_n:-0}" -ge 4 ]] || { echo "expected >=4 block rows, got ${block_n:-0}" >&2; exit 1; }
    [[ "${attacker_n:-0}" -ge 1 ]] || { echo "expected 203.0.113.200 in v_hxwaf_top_client_ips" >&2; exit 1; }
    echo "PASS (DuckDB live query assertions passed)"
  fi

  echo "ALL v0.5 LIGHTWEIGHT LOCAL SMOKE CHECKS PASSED!"
}

cmd_query() {
  if ! command -v duckdb >/dev/null 2>&1; then
    echo "error: duckdb CLI not found in PATH" >&2
    exit 1
  fi
  HXWAF_OBS_DATA_DIR="$OBS_DIR" duckdb -batch -dark-mode -c "
    CREATE OR REPLACE TEMP VIEW hxwaf_access_logs AS
    SELECT *, epoch_ms(CAST(ts_ms AS BIGINT)) AS ts
    FROM read_json(
      getenv('HXWAF_OBS_DATA_DIR') || '/access/dt=*/hr=*/*.jsonl*',
      format = 'newline_delimited',
      hive_partitioning = true,
      ignore_errors = true,
      columns = {
        ts_ms: 'UBIGINT', request_id: 'VARCHAR', traceparent: 'VARCHAR',
        peer_ip: 'VARCHAR', client_ip: 'VARCHAR', cdn_vendor: 'VARCHAR',
        host: 'VARCHAR', method: 'VARCHAR', path: 'VARCHAR', status: 'USMALLINT',
        action: 'VARCHAR', reason: 'VARCHAR', upstream: 'VARCHAR',
        duration_us: 'UBIGINT', fail_open: 'BOOLEAN', policy_version: 'UBIGINT',
        matched_rules: 'VARCHAR[]'
      }
    )
    WHERE ts_ms IS NOT NULL;

    SELECT action, COUNT(*) AS requests FROM hxwaf_access_logs GROUP BY action ORDER BY requests DESC;
    SELECT client_ip, COUNT(*) AS total_requests, COUNT(*) FILTER (WHERE action = 'block') AS block_hits FROM hxwaf_access_logs GROUP BY client_ip ORDER BY block_hits DESC, total_requests DESC LIMIT 10;
    SELECT rule_id, COUNT(*) AS hits, COUNT(*) FILTER (WHERE action = 'block') AS blocks, COUNT(*) FILTER (WHERE action LIKE 'shadow%') AS shadows FROM (SELECT action, UNNEST(matched_rules) AS rule_id FROM hxwaf_access_logs) GROUP BY rule_id ORDER BY hits DESC LIMIT 10;
    SELECT ts, request_id, client_ip, method, path, status, reason, matched_rules FROM hxwaf_access_logs WHERE action = 'block' ORDER BY ts DESC LIMIT 10;
  "
}

cmd_down() {
  echo "=== Stopping HXWAF Lite Local Environment ==="
  for name in hxwaf-proxy hxwaf-cp mock-upstream; do
    local pf="${PID_DIR}/${name}.pid"
    if [[ -f "$pf" ]]; then
      local pid
      pid="$(tr -d '[:space:]' < "$pf" 2>/dev/null || true)"
      if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill -INT "$pid" 2>/dev/null || true
        for _ in $(seq 1 15); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
          kill -KILL "$pid" 2>/dev/null || true
        fi
        echo "[stopped] ${name} (pid ${pid})"
      fi
      rm -f "$pf"
    fi
  done
}

case "${1:-}" in
  up) cmd_up ;;
  smoke) cmd_smoke ;;
  query) cmd_query ;;
  status) cmd_status ;;
  down) cmd_down ;;
  *) usage; exit 1 ;;
esac
