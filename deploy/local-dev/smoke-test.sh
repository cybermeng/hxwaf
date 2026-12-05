#!/usr/bin/env bash
set -euo pipefail

HTTP_URL="${HTTP_URL:-http://127.0.0.1:18088}"
HTTPS_URL="${HTTPS_URL:-https://127.0.0.1:18443}"
ADMIN_URL="${ADMIN_URL:-http://127.0.0.1:19090}"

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

echo "[1/9] Checking /livez and /readyz..."
livez_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/livez")"
readyz_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/readyz")"
[[ "${livez_code}" == "200" && "${readyz_code}" == "200" ]]

echo "[2/9] Checking HTTP proxy forwarding, right-to-left XFF & internal header stripping..."
resp_http="$(curl -sS -i -H "Host: api.example.com" \
  -H "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" \
  -H "X-CDN-B-IP: 9.9.9.9" \
  -H "X-Forwarded-For: 1.1.1.1" \
  -H "X-Forwarded-For: 6.6.6.6, 198.51.100.88, 10.20.1.2, 127.0.0.1" \
  -H "X-Real-IP: 2.2.2.2" \
  -H "X-TWAF-Internal-Auth: admin" \
  "${HTTP_URL}/v1/echo")"
assert_contains_icase "${resp_http}" "200 OK" "http-status"
assert_contains_icase "${resp_http}" "x-twaf-request-id:" "http-request-id-header"
assert_contains_icase "${resp_http}" '"x-real-ip":"198.51.100.88"' "xff-right-to-left"
if printf '%s' "${resp_http}" | tr '[:upper:]' '[:lower:]' | grep -q "x-twaf-internal-auth"; then
  echo "FAIL [internal-header-strip]: spoofed internal header leaked to upstream"
  exit 1
fi

echo "[3/9] Checking BoringSSL TLS 1.3 + HTTP/2 forwarding..."
resp_h2="$(curl -skS -i --http2 -H "Host: api.example.com" "${HTTPS_URL}/v1/h2")"
assert_contains_icase "${resp_h2}" "HTTP/2 200" "https-h2-status"
assert_contains_icase "${resp_h2}" "x-twaf-request-id:" "https-h2-request-id"

echo "[4/9] Checking Strict compat profile rejects underscore header..."
strict_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: strict.example.com" -H "X_Legacy: 1" "${HTTP_URL}/v1/strict")"
[[ "${strict_code}" == "400" ]]

echo "[5/9] Checking Origin Cloaking blocks non-CDN peer with JSON 403..."
cloaked_resp="$(curl -sS -i -H "Host: cloaked.example.com" -H "Accept: application/json" "${HTTP_URL}/secret")"
assert_contains_icase "${cloaked_resp}" "403 Forbidden" "origin-cloaking-403"
assert_contains_icase "${cloaked_resp}" '"error":"origin_cloaking_denied"' "origin-cloaking-json"

echo "[6/9] Checking SSE zero-buffer streaming..."
sse_resp="$(curl -sS -N -H "Host: api.example.com" "${HTTP_URL}/sse")"
assert_contains_icase "${sse_resp}" "data: chunk-1" "sse-chunk-1"
assert_contains_icase "${sse_resp}" "data: chunk-3" "sse-chunk-3"

echo "[7/9] Checking Prometheus /metrics..."
metrics_body="$(curl -sS "${ADMIN_URL}/metrics")"
assert_contains_icase "${metrics_body}" "twaf_origin_cloaking_blocked_total 1" "metrics-cloaking"
assert_contains_icase "${metrics_body}" "twaf_framing_rejected_total 1" "metrics-framing"
assert_contains_icase "${metrics_body}" 'twaf_requests_total{action="pass"}' "metrics-pass"

echo "[8/9] Checking graceful /admin/drain readiness toggle..."
curl -sS -X POST "${ADMIN_URL}/admin/drain?enabled=true" >/dev/null
drain_ready_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/readyz")"
drain_live_code="$(curl -s -o /dev/null -w '%{http_code}' "${ADMIN_URL}/livez")"
[[ "${drain_ready_code}" == "503" && "${drain_live_code}" == "200" ]]
curl -sS -X POST "${ADMIN_URL}/admin/drain?enabled=false" >/dev/null

echo "[9/9] Checking live Fail-Open Kill Switch..."
curl -sS -X POST "${ADMIN_URL}/admin/fail-open?enabled=true" >/dev/null
fo_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: cloaked.example.com" "${HTTP_URL}/secret")"
[[ "${fo_code}" == "200" ]]
curl -sS -X POST "${ADMIN_URL}/admin/fail-open?enabled=false" >/dev/null

echo "ALL 9 SMOKE CHECKS PASSED!"
