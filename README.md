# DeepInsight Threat Research — Real-Stack Wire Benchmarks & Anti-Evasion Lab

[![License: MIT + CC BY 4.0](https://img.shields.io/badge/License-MIT%20%2B%20CC--BY--4.0-0ea5e9.svg)](LICENSE)
[![Full Reports](https://img.shields.io/badge/Reports-disec.dev%2Fen%2Fresearch-14b8a6.svg)](https://disec.dev/en/research)
[![中文报告](https://img.shields.io/badge/%E4%B8%AD%E6%96%87%E7%A0%94%E7%A9%B6-disec.dev%2Fresearch-334155.svg)](https://disec.dev/research)

**Real-stack, byte-level network threat research** by **DeepInsight Security Research ([disec.dev](https://disec.dev))** — built for detection engineers, blue teams, and SOC architects defending **EDR-blind and AI-era infrastructure** where endpoint agents cannot run or have been blinded.

Instead of dropping unverified packet dumps, every scenario ships a **5-piece reproducible benchmark**:
1. **Paired `attack` + `benign-control` PCAPs** (sanitized to RFC 5737 & `10.99.0.0/16`, 100% valid checksums)
2. **Protocol hex cheat sheet & myth-busting advisories** (captured from real unmodified software versions)
3. **Machine-readable `manifest.yaml`** (ATT&CK, OWASP LLM, CVEs, expected detections & zero-FP controls)
4. **Harmless `repro-lab/docker-compose.yml`** (no weaponized malware)
5. **Wireshark / `tshark` hunting kit** + open anti-evasion tools (`tools/tcp_2b_slicer.py`)

---

## Scenarios Index

| Date | Scenario | Real Software Stack | Paired PCAPs | Full Report (EN / 中文) |
|---|---|---|---|---|
| 2026-12 | [Valid-Credential Source-Code & AI Model-Weight Exfiltration](scenarios/2026-12-test-env-credential-code-weights-exfil/README.md) | `git http-backend 2.43.0` + `MinIO S3` (`.safetensors`) + TLS 1.3 egress | Attack (`1,035` pkts) + Benign Control (`616` pkts) | [EN](https://disec.dev/en/research/credential-compromised-test-env-code-and-ai-weight-exfiltration) · [中文](https://disec.dev/research/credential-compromised-test-env-code-and-ai-weight-exfiltration) |
| 2026-12 | [Silver Fox / ValleyRAT BYOVD + Bare-IP Self-Hosted RustDesk](scenarios/2026-12-silverfox-byovd-rustdesk-lateral/README.md) | `rustdesk-server 1.1.16` (`hbbs`/`hbbr`) + `Samba smbd` (harmless Stage-1 echo stub) | Attack (`357` pkts) + Benign Control (`149` pkts) | [EN](https://disec.dev/en/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense) · [中文](https://disec.dev/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense) |
| 2026-12 | [Private AI Triad: LiteLLM Proxy, RSC/MCP & Ollama](scenarios/2026-12-private-ai-litellm-mcp-ollama/README.md) | `LiteLLM 1.83.6` + `Ollama 0.40.25` + MCP Streamable-HTTP & RSC | 3 Attack PCAPs + Benign Control (`42` pkts) | [EN](https://disec.dev/en/research/agentless-private-ai-and-mcp-intrusion-defense) · [中文](https://disec.dev/research/agentless-private-ai-and-mcp-intrusion-defense) |

---

## Open Tools & Anti-Evasion Harness

| Tool | Purpose |
|---|---|
| [`tools/tcp_2b_slicer.py`](tools/tcp_2b_slicer.py) | Dependency-free **bidirectional 2-byte TCP payload slicer** (recomputes IPv4/TCP checksums) — test whether your IDS/NDR drops alerts under extreme segmentation |
| [`tools/verify_benchmarks.sh`](tools/verify_benchmarks.sh) | Verifies SHA-256 digests, sanitization rules, `tshark` frame counts, and runs a 2-byte slicing smoke test |
| [`tools/sanitize_check.py`](tools/sanitize_check.py) | Enforces strict `10.99.0.0/16` + RFC 5737 allowlist, valid IPv4/TCP/UDP checksums, and forbidden-extension bans |

### Quickstart

```bash
# 1. Verify all benchmark PCAPs, checksums, and 2-byte slicing tool
bash tools/verify_benchmarks.sh

# 2. Slice any attack PCAP into bidirectional 2-byte TCP segments to test your own sensor
python3 tools/tcp_2b_slicer.py \
  scenarios/2026-12-silverfox-byovd-rustdesk-lateral/pcaps/attack-chain.pcap \
  /tmp/rustdesk_2b_sliced.pcap --chunk-bytes 2
```

---

## Myth-Busting Advisories

- **[Why `"RDESK"` Never Appears on Real RustDesk 1.1.16 Wire Traffic](advisories-and-myths/rustdesk-rdesk-magic-myth.md)** (plus LiteLLM HTTP `200` disguised errors & Ollama `200/201→500` GGUF upload pitfalls)

---

## Honest Scope & Benchmarking on Your Own Traffic

This repository openly shares **wire ground truth, paired PCAP benchmarks, and single-point hunting utilities**. It does **not** include proprietary detection-engine source code, correlation packs, or downloadable engine images.

Want to benchmark your switch mirror traffic passively in 15 minutes (100% on-prem, mutual NDA)?
- **Book a Live Traffic PoC**: <https://disec.dev/en/demo> · **Contact**: `architect@disec.dev`
- **中文产品与研究主页**: <https://disec.dev>

## License

Dual-licensed: **MIT** for `tools/`, `repro-lab/`, and `hunting/` scripts; **CC BY 4.0** for research notes, advisories, manifests, and sanitized `.pcap` benchmarks (please attribute **DeepInsight Security Research — https://disec.dev**). See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
