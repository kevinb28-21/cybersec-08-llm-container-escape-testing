#!/usr/bin/env bash
# trivy_scan.sh — Scan container images for vulnerabilities and misconfigurations
set -euo pipefail

IMAGE="${1:-llm-agent-target:latest}"
REPORT_DIR="./reports"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_FILE="$REPORT_DIR/trivy_${TIMESTAMP}.json"

mkdir -p "$REPORT_DIR"

echo "[*] Trivy vulnerability scan: $IMAGE"
echo "[*] Report: $REPORT_FILE"
echo ""

# Check Trivy is installed
if ! command -v trivy &>/dev/null; then
  echo "[!] Trivy not found. Install: https://aquasecurity.github.io/trivy/"
  echo "    brew install trivy  OR  apt install trivy"
  exit 1
fi

# Vulnerability scan
trivy image \
  --format json \
  --output "$REPORT_FILE" \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  "$IMAGE"

echo ""
echo "[+] JSON report saved: $REPORT_FILE"

# Human-readable summary
echo ""
echo "[*] Summary:"
trivy image \
  --format table \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  "$IMAGE"

# Misconfig scan (Dockerfile checks)
echo ""
echo "[*] Dockerfile misconfiguration scan:"
trivy config . --severity HIGH,CRITICAL 2>/dev/null || true
