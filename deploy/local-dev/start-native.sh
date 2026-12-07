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
RUNTIME_CFG="${SCRIPT_DIR}/hxwaf.local.runtime.toml"
POLICY_DIR="${SCRIPT_DIR}/policy"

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
  rm -f "${RUNTIME_CFG}"
}
trap cleanup EXIT INT TERM

echo "=== [1/5] Generating local dev TLS certificates ==="
"${SCRIPT_DIR}/gen-certs.sh"

echo "=== [2/5] Building hxwaf-proxy & hxwafctl ==="
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --offline -p hxwaf-proxy -p hxwafctl

echo "=== [3/5] Generating Ed25519 keypair & signing v0.2 policy bundle ==="
mkdir -p "${POLICY_DIR}"
"${REPO_ROOT}/target/debug/hxwafctl" bundle keygen \
  --out-priv "${POLICY_DIR}/signing.priv.hex" \
  --out-pub "${POLICY_DIR}/signing.pub.hex" >/dev/null
PUB_KEY_HEX="$(tr -d '[:space:]' < "${POLICY_DIR}/signing.pub.hex")"
"${REPO_ROOT}/target/debug/hxwafctl" bundle sign \
  --rules-dir "${REPO_ROOT}/rules/examples" \
  --version 1 \
  --priv-key "${POLICY_DIR}/signing.priv.hex" \
  --out "${POLICY_DIR}/policy.bundle.json"

cp "${SCRIPT_DIR}/hxwaf.local.toml" "${RUNTIME_CFG}"
cat >>"${RUNTIME_CFG}" <<EOF

[policy]
bundle_path = "${POLICY_DIR}/policy.bundle.json"
lkg_bundle_path = "${POLICY_DIR}/policy.bundle.lkg.json"
public_key_hex = "${PUB_KEY_HEX}"
poll_interval_ms = 2000
emergency_poll_interval_ms = 1000
EOF

echo "=== [4/5] Starting mock-upstream (127.0.0.1:18080) ==="
(
  cd "${SCRIPT_DIR}/mock-upstream"
  exec go run . --listen 127.0.0.1:18080
) >"${SCRIPT_DIR}/mock-upstream.log" 2>&1 &
MOCK_PID=$!

echo "=== [5/5] Starting hxwaf-proxy (HTTP :18088, HTTPS/H2 :18443, Admin :19090) ==="
(
  cd "${REPO_ROOT}"
  exec "${REPO_ROOT}/target/debug/hxwaf-proxy" \
    --config "${RUNTIME_CFG}" \
    --lkg-path "${SCRIPT_DIR}/hxwaf.lkg.json"
) >"${SCRIPT_DIR}/hxwaf-proxy.log" 2>&1 &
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
  cat "${SCRIPT_DIR}/hxwaf-proxy.log" || true
  exit 1
fi

if [[ "${SMOKE_MODE}" == "true" ]]; then
  HXWAFCTL_BIN="${REPO_ROOT}/target/debug/hxwafctl" POLICY_DIR="${POLICY_DIR}" "${SCRIPT_DIR}/smoke-test.sh"
  exit 0
fi

echo ""
echo "HXWAF local native environment is READY!"
echo "  HTTP  Proxy : http://127.0.0.1:18088"
echo "  HTTPS/H2    : https://127.0.0.1:18443"
echo "  Admin/Ready : http://127.0.0.1:19090/readyz"
echo "  Mode E Authz: http://127.0.0.1:19090/authz"
echo "  Metrics     : http://127.0.0.1:19090/metrics"
echo "  hxwafctl     : ${REPO_ROOT}/target/debug/hxwafctl status --admin http://127.0.0.1:19090"
echo "  Access Log  : ${SCRIPT_DIR}/hxwaf-access.log"
echo ""
echo "Run './deploy/local-dev/smoke-test.sh' in another terminal, or press Ctrl+C to stop."
wait "${PROXY_PID}"
