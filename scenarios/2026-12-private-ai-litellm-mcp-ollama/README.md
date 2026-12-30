# Scenario 1 — Private AI Triad: LiteLLM 1.83.6, RSC/MCP & Ollama 0.40.25

- **Full Technical Report (English)**: <https://disec.dev/en/research/agentless-private-ai-and-mcp-intrusion-defense>
- **完整中文图文复盘**: <https://disec.dev/research/agentless-private-ai-and-mcp-intrusion-defense>
- **48-Hour Passive Assessment Brief (PDF)**: <https://disec.dev/collateral/DeepInsight-Private-AI-Agent-Assessment-Brief-EN.pdf>

## Included Paired Benchmark PCAPs (`pcaps/`)

| File | Role | Packets | Expected Outcome |
|---|---|---:|---|
| `attack-litellm-1.83.6-ssrf-stdio.pcap` | Attack · LiteLLM `1.83.6` nested `user_config` SSRF key leak (`CVE-2026-84377`) + `/mcp-rest/test/connection` `stdio` subprocess exec (`CVE-2026-42271`) + `401` auth probe | 98 | Detect SSRF/stdio exec; isolate `401` probe as low-priority signal |
| `attack-rsc-split-mcp-exfil.pcap` | Attack · RSC Flight prototype deserialization (`CVE-2025-55182`) + split-socket MCP indirect prompt-injection exfil (`AML.T0051`) | 32 | Detect RSC exploit + cross-socket read→exfil chain |
| `attack-ollama-0.40.25-gguf-oob.pcap` | Attack · Ollama `0.40.25` 176-byte malformed GGUF v3 OOB tensor upload (`CVE-2026-7482`) | 23 | Detect malformed GGUF upload (`HTTP 200 OK` cached / `201` unseen); downgrade failed `/api/create` `500` |
| `benign-control-litellm-chat.pcap` | **Benign Control** · Routine LiteLLM chat traffic referencing `https://wiki.internal/runbook` & `https://evil.example/api`, synthetic lab key, plus an ~18 KB prompt returning HTTP `500` | 42 | **0 exploit / SSRF / RCE false positives / 0 incidents** |

## Wire Fact Quick Sheet

| Chain | Endpoint / Protocol | Critical Wire Detail |
|---|---|---|
| LiteLLM SSRF Key Leak | `POST /v1/chat/completions` | Nested `user_config` overrides `api_base` to external `198.51.100.88`; redact API keys to SHA-256 fingerprint |
| LiteLLM `stdio` Exec | `POST /mcp-rest/test/connection` | Spawns `python3` locally while returning **HTTP `200 OK`** with a JSON error string |
| RSC Deserialization | `Next-Action` / `RSC: 1` | Correlate Flight headers with payload reference markers—never alert on bare `__proto__` words in prompts |
| Split-Socket MCP Exfil | `JSON-RPC 2.0` + HTTP `POST` | Connection A reads cloud metadata/secret path; Connection B posts to first-seen external `198.51.100.88` |
| Ollama Malformed GGUF | `POST /api/blobs/sha256:...` | Check GGUF v3 32-byte alignment & physical EOF bounds during upload (`HTTP 200 OK` in this capture; `201` on first unseen blob), before `/api/create` returns `500` |

## Quick `tshark` Verification

```bash
tshark -r pcaps/attack-litellm-1.83.6-ssrf-stdio.pcap -Y "http.request.method==POST" -T fields -e ip.src -e ip.dst -e http.request.uri -e http.response.code
tshark -r pcaps/attack-ollama-0.40.25-gguf-oob.pcap -Y "http" -T fields -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.response.code
```

## Test Anti-Evasion Under 2-Byte TCP Slicing

```bash
python3 ../../tools/tcp_2b_slicer.py pcaps/attack-litellm-1.83.6-ssrf-stdio.pcap /tmp/s1_litellm_2b.pcap --chunk-bytes 2
```

*Synthetic lab tokens (`sk-litellm-*-9924061`, `mcp-agent-nhi-secret-2026`) and RFC 5737 external peer `198.51.100.88` only. Zero real credentials or customer traffic. Evaluate on your mirror traffic (NDA): <https://disec.dev/en/demo>*
