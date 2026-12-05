#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SMOKE_MODE=false

if [[ "${1:-}" == "--smoke" ]]; then
  SMOKE_MODE=true
fi

export PATH="${HOME}/.cargo/bin:${PATH}"
export CMAKE_POLICY_VERSION_MINIMUM="${CMAKE_POLICY_VERSION_MINIMUM:-3.5}"

MOCK_PID=""
PROXY_PID=""

cleanup() {
  if [[ -n "${PROXY_PID}" ]] && kill -0 "${PROXY_PID}" 2>/dev/null; then
    kill -INT "${PROXY_PID}" 2>/dev/null || true
    sleep 0.3
    kill -KILL "${PROXY_PID}" 2>/dev/null || true
    wait "${PROXY_PID}" 2>/dev/null || true
  fi
  if [[ -n "${MOCK_PID}" ]] && kill -0 "${MOCK_PID}" 2>/dev/null; then
    kill "${MOCK_PID}" 2>/dev/null || true
    wait "${MOCK_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "=== [1/4] Generating local dev TLS certificates ==="
"${SCRIPT_DIR}/gen-certs.sh"

echo "=== [2/4] Building twaf-proxy ==="
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --offline -p twaf-proxy

echo "=== [3/4] Starting mock-upstream (127.0.0.1:18080) ==="
(
  cd "${SCRIPT_DIR}/mock-upstream"
  exec go run . --listen 127.0.0.1:18080
) >"${SCRIPT_DIR}/mock-upstream.log" 2>&1 &
MOCK_PID=$!

echo "=== [4/4] Starting twaf-proxy (HTTP :18088, HTTPS/H2 :18443, Admin :19090) ==="
(
  cd "${REPO_ROOT}"
  exec "${REPO_ROOT}/target/debug/twaf-proxy" \
    --config "${SCRIPT_DIR}/twaf.local.toml" \
    --lkg-path "${SCRIPT_DIR}/twaf.lkg.json"
) >"${SCRIPT_DIR}/twaf-proxy.log" 2>&1 &
PROXY_PID=$!

ready=false
for _ in $(seq 1 60); do
  if [[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/healthz 2>/dev/null || true)" == "200" ]] \
     && [[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:19090/readyz 2>/dev/null || true)" == "200" ]]; then
    ready=true
    break
  fi
  sleep 0.25
done

if [[ "${ready}" != "true" ]]; then
  echo "ERROR: services did not become ready in time."
  cat "${SCRIPT_DIR}/mock-upstream.log" || true
  cat "${SCRIPT_DIR}/twaf-proxy.log" || true
  exit 1
fi

if [[ "${SMOKE_MODE}" == "true" ]]; then
  "${SCRIPT_DIR}/smoke-test.sh"
  exit 0
fi

echo ""
echo "TWAF local environment is READY!"
echo "  HTTP  Proxy : http://127.0.0.1:18088"
echo "  HTTPS/H2    : https://127.0.0.1:18443"
echo "  Admin/Ready : http://127.0.0.1:19090/readyz"
echo "  Metrics     : http://127.0.0.1:19090/metrics"
echo "  Access Log  : ${SCRIPT_DIR}/twaf-access.log"
echo ""
echo "Run './deploy/local-dev/smoke-test.sh' in another terminal, or press Ctrl+C to stop."
wait "${PROXY_PID}"
