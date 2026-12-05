#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${TARGET_URL:-https://127.0.0.1:8443/}"
RATE="${RATE:-10000}"
DURATION="${DURATION:-60s}"
THREADS="${THREADS:-8}"
CONNECTIONS="${CONNECTIONS:-256}"

echo "=== HXWAF Open-Loop Benchmark Harness ==="
echo "Target: ${TARGET_URL} | Rate: ${RATE} req/s | Duration: ${DURATION}"

if command -v wrk2 >/dev/null 2>&1; then
  echo "[Profile A] Running open-loop H1.1 benchmark via wrk2..."
  wrk2 -t"${THREADS}" -c"${CONNECTIONS}" -d"${DURATION}" -R"${RATE}" --latency "${TARGET_URL}"
else
  echo "wrk2 not found. Install wrk2 or Envoy nighthawk_client on the generator node."
  exit 1
fi
