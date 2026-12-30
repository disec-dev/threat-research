#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== 1. Sanitization, IPv4 Allowlist & Checksum Gate ==="
python3 tools/sanitize_check.py

echo "=== 2. PCAP Inventory & tshark Decode Check ==="
PCAP_COUNT=0
while IFS= read -r -d '' pcap; do
  PCAP_COUNT=$((PCAP_COUNT + 1))
  sha="$(sha256sum "$pcap" | awk '{print $1}')"
  if command -v tshark >/dev/null 2>&1; then
    frames="$(tshark -r "$pcap" 2>/dev/null | wc -l | tr -d ' ')"
    echo "OK $pcap frames=$frames sha256=$sha"
    test "$frames" -gt 0
  else
    echo "OK $pcap (tshark not installed; checksum verified by sanitize_check.py) sha256=$sha"
  fi
done < <(find scenarios -name '*.pcap' -print0 | sort -z)
test "$PCAP_COUNT" -ge 6
echo "TOTAL_PCAPS=$PCAP_COUNT"

echo "=== 3. Bidirectional 2-Byte TCP Slicer Smoke Test ==="
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
SAMPLE="scenarios/2026-12-private-ai-litellm-mcp-ollama/pcaps/attack-litellm-1.83.6-ssrf-stdio.pcap"
python3 tools/tcp_2b_slicer.py "$SAMPLE" "$TMP_DIR/sliced_2b.pcap" --chunk-bytes 2
if command -v tshark >/dev/null 2>&1; then
  S_FRAMES="$(tshark -r "$TMP_DIR/sliced_2b.pcap" 2>/dev/null | wc -l | tr -d ' ')"
  S_BAD="$(tshark -r "$TMP_DIR/sliced_2b.pcap" -Y "tcp.checksum.status==Bad || ip.checksum.status==Bad" 2>/dev/null | wc -l | tr -d ' ')"
  echo "SLICED_FRAMES=$S_FRAMES BAD_CHECKSUMS=$S_BAD"
  test "$S_FRAMES" -gt 200
  test "$S_BAD" -eq 0
fi

echo "ALL_BENCHMARK_CHECKS_PASSED"
