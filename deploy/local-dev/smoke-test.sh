#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
HTTP_URL="${HTTP_URL:-http://127.0.0.1:18088}"
HTTPS_URL="${HTTPS_URL:-https://127.0.0.1:18443}"
ADMIN_URL="${ADMIN_URL:-http://127.0.0.1:19090}"
HXWAFCTL_BIN="${HXWAFCTL_BIN:-${REPO_ROOT}/target/debug/hxwafctl}"
POLICY_DIR="${POLICY_DIR:-${SCRIPT_DIR}/policy}"

assert_contains_icase() {
  local haystack
  local needle
  haystack="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  needle="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
  local label="$3"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    echo "FAIL [${label}]: expected output to contain (case-insensitive) '${2}'"
    echo "--- actual ---"
    echo "$1"
    exit 1
  fi
}

echo "[1/15] Checking /livez and /readyz..."
livez_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/livez")"
readyz_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/readyz")"
[[ "${livez_code}" == "200" && "${readyz_code}" == "200" ]]

echo "[2/15] Checking HTTP proxy forwarding, right-to-left XFF & internal header stripping..."
resp_http="$(curl -sS -i -H "Host: api.example.com" \
  -H "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" \
  -H "X-CDN-B-IP: 9.9.9.9" \
  -H "X-Forwarded-For: 1.1.1.1" \
  -H "X-Forwarded-For: 6.6.6.6, 198.51.100.88, 10.20.1.2, 127.0.0.1" \
  -H "X-Real-IP: 2.2.2.2" \
  -H "X-HXWAF-Internal-Auth: admin" \
  "${HTTP_URL}/v1/echo")"
assert_contains_icase "${resp_http}" "200 OK" "http-status"
assert_contains_icase "${resp_http}" "x-hxwaf-request-id:" "http-request-id-header"
assert_contains_icase "${resp_http}" '"x-real-ip":"198.51.100.88"' "xff-right-to-left"
if printf '%s' "${resp_http}" | tr '[:upper:]' '[:lower:]' | grep -q "x-hxwaf-internal-auth"; then
  echo "FAIL [internal-header-strip]: spoofed internal header leaked to upstream"
  exit 1
fi

echo "[3/15] Checking BoringSSL TLS 1.3 + HTTP/2 forwarding..."
resp_h2="$(curl -skS -i --http2 -H "Host: api.example.com" "${HTTPS_URL}/v1/h2")"
assert_contains_icase "${resp_h2}" "HTTP/2 200" "https-h2-status"
assert_contains_icase "${resp_h2}" "x-hxwaf-request-id:" "https-h2-request-id"

echo "[4/15] Checking Strict compat profile rejects underscore header..."
strict_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: strict.example.com" -H "X_Legacy: 1" "${HTTP_URL}/v1/strict")"
[[ "${strict_code}" == "400" ]]

echo "[5/15] Checking Origin Cloaking blocks non-CDN peer with JSON 403..."
cloaked_resp="$(curl -sS -i -H "Host: cloaked.example.com" -H "Accept: application/json" "${HTTP_URL}/secret")"
assert_contains_icase "${cloaked_resp}" "403 Forbidden" "origin-cloaking-403"
assert_contains_icase "${cloaked_resp}" '"error":"origin_cloaking_denied"' "origin-cloaking-json"

echo "[6/15] Checking SSE zero-buffer streaming..."
sse_resp="$(curl -sS -N -H "Host: api.example.com" "${HTTP_URL}/sse")"
assert_contains_icase "${sse_resp}" "data: chunk-1" "sse-chunk-1"
assert_contains_icase "${sse_resp}" "data: chunk-3" "sse-chunk-3"

echo "[7/15] Checking v0.2 DSL Enforce block (Host+Path+Method) & Shadow mode passthrough..."
dsl_block_resp="$(curl -sS -i -H "Host: api.example.com" -H "User-Agent: sqlmap/1.8" -H "Accept: application/json" "${HTTP_URL}/admin/users")"
assert_contains_icase "${dsl_block_resp}" "403 Forbidden" "v02-dsl-block"
assert_contains_icase "${dsl_block_resp}" "v02-admission-admin-scanner" "v02-dsl-rule-id"

dsl_scope_pass="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "User-Agent: sqlmap/1.8" "${HTTP_URL}/public/items")"
[[ "${dsl_scope_pass}" == "200" ]]

shadow_pass="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "${HTTP_URL}/.env")"
[[ "${shadow_pass}" == "200" ]]

echo "[8/15] Checking Mode E External Authz (/authz)..."
authz_block="$(curl -sS -i -H "X-Original-Host: api.example.com" -H "X-Original-Method: POST" -H "X-Original-URI: /admin/users" -H "User-Agent: sqlmap/1.8" "${ADMIN_URL}/authz")"
assert_contains_icase "${authz_block}" "403 Forbidden" "mode-e-authz-block"
assert_contains_icase "${authz_block}" "x-hxwaf-decision: block" "mode-e-decision-hdr"

authz_shadow="$(curl -sS -i -H "X-Original-Host: api.example.com" -H "X-Original-Method: GET" -H "X-Original-URI: /.env" "${ADMIN_URL}/authz")"
assert_contains_icase "${authz_shadow}" "200 OK" "mode-e-authz-shadow"
assert_contains_icase "${authz_shadow}" "x-hxwaf-decision: shadow_block" "mode-e-shadow-hdr"

echo "[9/15] Checking v2 signed bundle hot-swap & poison v3 bundle rejection..."
"${HXWAFCTL_BIN}" bundle sign \
  --rules-dir "${REPO_ROOT}/rules/examples" \
  --version 2 \
  --priv-key "${POLICY_DIR}/signing.priv.hex" \
  --out "${POLICY_DIR}/policy.bundle.json" >/dev/null
reload_out="$("${HXWAFCTL_BIN}" policy-reload --admin "${ADMIN_URL}")"
assert_contains_icase "${reload_out}" '"policy_version":2' "hot-swap-v2"

# Corrupt signature in bundle file and assert reload fails while keeping v2 active.
python3 -c '
import json, pathlib
p = pathlib.Path("'"${POLICY_DIR}"'/policy.bundle.json")
d = json.loads(p.read_text())
d["manifest"]["version"] = 3
d["manifest"]["signature"] = "ff" * 64
p.write_text(json.dumps(d))
'
if "${HXWAFCTL_BIN}" policy-reload --admin "${ADMIN_URL}" >/dev/null 2>&1; then
  echo "FAIL [poison-bundle]: corrupted v3 bundle unexpectedly succeeded"
  exit 1
fi
status_after_poison="$("${HXWAFCTL_BIN}" status --admin "${ADMIN_URL}")"
assert_contains_icase "${status_after_poison}" '"policy_version":2' "poison-kept-v2"

echo "[10/15] Checking emergency IP ban via hxwafctl + Never-Drop protection..."
if "${HXWAFCTL_BIN}" emergency-ban --admin "${ADMIN_URL}" --cidr 10.10.1.5 --ttl 60 --reason bad-test >/dev/null 2>&1; then
  echo "FAIL [never-drop]: emergency ban on CDN CIDR was not rejected"
  exit 1
fi
"${HXWAFCTL_BIN}" emergency-ban --admin "${ADMIN_URL}" --cidr 198.51.100.222 --ttl 60 --reason smoke-ban >/dev/null
ban_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "X-Forwarded-For: 198.51.100.222, 127.0.0.1" "${HTTP_URL}/v1/echo")"
[[ "${ban_code}" == "403" ]]
"${HXWAFCTL_BIN}" emergency-clear --admin "${ADMIN_URL}" >/dev/null

echo "[11/15] Checking Prometheus /metrics..."
metrics_body="$(curl -sS "${ADMIN_URL}/metrics")"
assert_contains_icase "${metrics_body}" "hxwaf_origin_cloaking_blocked_total 1" "metrics-cloaking"
assert_contains_icase "${metrics_body}" "hxwaf_framing_rejected_total 1" "metrics-framing"
assert_contains_icase "${metrics_body}" "hxwaf_policy_version 2" "metrics-policy-version"
assert_contains_icase "${metrics_body}" 'hxwaf_policy_reloads_total{result="ok"} 1' "metrics-reload-ok"
assert_contains_icase "${metrics_body}" 'hxwaf_policy_reloads_total{result="rejected"} 1' "metrics-reload-rejected"
assert_contains_icase "${metrics_body}" "hxwaf_policy_blocks_total" "metrics-policy-blocks"
assert_contains_icase "${metrics_body}" "hxwaf_policy_shadow_hits_total" "metrics-policy-shadow"
assert_contains_icase "${metrics_body}" "hxwaf_emergency_blocks_total 1" "metrics-emergency-blocks"

echo "[12/15] Checking v0.3 GCRA rate limit (429 + Retry-After) & L3 overload degradation..."
curl -s -o /dev/null -H "Host: api.example.com" -H "X-Forwarded-For: 198.51.100.240, 127.0.0.1" "${HTTP_URL}/rl-smoke"
curl -s -o /dev/null -H "Host: api.example.com" -H "X-Forwarded-For: 198.51.100.240, 127.0.0.1" "${HTTP_URL}/rl-smoke"
rl_resp="$(curl -sS -i -H "Host: api.example.com" -H "X-Forwarded-For: 198.51.100.240, 127.0.0.1" "${HTTP_URL}/rl-smoke")"
assert_contains_icase "${rl_resp}" "429 Too Many Requests" "gcra-429"
assert_contains_icase "${rl_resp}" "retry-after:" "gcra-retry-after"

ov_out="$("${HXWAFCTL_BIN}" overload --admin "${ADMIN_URL}" --cpu-pct 95)"
assert_contains_icase "${ov_out}" '"overload_level":"L3Survival"' "overload-l3"
l3_pass_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "User-Agent: sqlmap/1.8" "${HTTP_URL}/admin/users")"
[[ "${l3_pass_code}" == "200" ]]
"${HXWAFCTL_BIN}" overload --admin "${ADMIN_URL}" --cpu-pct 50 >/dev/null

echo "[13/15] Checking graceful /admin/drain readiness toggle via hxwafctl..."
"${HXWAFCTL_BIN}" drain --admin "${ADMIN_URL}" --enable >/dev/null
drain_ready_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/readyz")"
drain_live_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/livez")"
[[ "${drain_ready_code}" == "503" && "${drain_live_code}" == "200" ]]
"${HXWAFCTL_BIN}" drain --admin "${ADMIN_URL}" --disable >/dev/null

echo "[14/15] Checking live Fail-Open Kill Switch via hxwafctl..."
"${HXWAFCTL_BIN}" killswitch --admin "${ADMIN_URL}" --enable >/dev/null
fo_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: cloaked.example.com" "${HTTP_URL}/secret")"
[[ "${fo_code}" == "200" ]]
"${HXWAFCTL_BIN}" killswitch --admin "${ADMIN_URL}" --disable >/dev/null

echo "[15/15] Checking v0.4 semantic query/JSON SQLi & XSS detection, exemptions & benign passthrough..."
sem_sqli_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "${HTTP_URL}/v1/echo?id=1%27%20OR%201=1--")"
[[ "${sem_sqli_code}" == "403" ]]
sem_xss_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "${HTTP_URL}/v1/echo?q=%3Csvg%20onload=alert(1)%3E")"
[[ "${sem_xss_code}" == "403" ]]
sem_json_sqli_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "Content-Type: application/json" -d '{"user":"admin'\'' OR 1=1--"}' "${HTTP_URL}/v1/echo")"
[[ "${sem_json_sqli_code}" == "403" ]]
sem_benign_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" "${HTTP_URL}/v1/echo?q=select+your+option+and+union+with+team")"
[[ "${sem_benign_code}" == "200" ]]
sem_exempt_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: api.example.com" -H "Content-Type: application/json" -d '{"rich_text":"<svg onload=alert(1)>"}' "${HTTP_URL}/v1/echo")"
[[ "${sem_exempt_code}" == "200" ]]

sem_metrics_body="$(curl -sS "${ADMIN_URL}/metrics")"
assert_contains_icase "${sem_metrics_body}" "hxwaf_semantic_blocks_total 3" "metrics-semantic-blocks"
assert_contains_icase "${sem_metrics_body}" 'phase="p2_semantic"' "metrics-p2-semantic"
assert_contains_icase "${sem_metrics_body}" 'phase="p3_body"' "metrics-p3-body"

echo "ALL 15 v0.4 SMOKE CHECKS PASSED!"
