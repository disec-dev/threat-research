# Security, Sanitization & Non-Weaponization Policy

This public research repository publishes **defensive wire-level benchmarks only**. Every artifact passes automated checks (`python3 tools/sanitize_check.py`) before publication.

## Hard Safety Commitments

1. **No weaponized malware or exploits**: Where a scenario requires an initial implant or trigger frame, we use minimal harmless protocol harnesses or benign dummy placeholders (`wsftprm.sys` / `version.dll` placeholder bytes) alongside **real unmodified legitimate server software** (`LiteLLM Proxy`, `Ollama`, `rustdesk-server`, `Samba smbd`, `MinIO`, `git`).
2. **Strict synthetic addressing**:
   - Internal testbed hosts use isolated `10.99.0.0/16` addresses only.
   - External peer addresses are rewritten to RFC 5737 documentation blocks (`198.51.100.0/24`, `192.0.2.0/24`, `203.0.113.0/24`).
   - All Ethernet MACs (including ARP sender/target hardware addresses) are normalized to locally administered synthetic addresses (`02:00:<ipv4-hex>`), and IPv4/TCP/UDP checksums are recomputed cleanly.
3. **No production data, secrets, or proprietary engine assets**:
   - Zero customer traffic, zero real hostnames, zero live API keys, zero private source code, and zero downloadable detection-engine binaries/images.
   - Interested in benchmarking on your own switch mirror traffic? Book an NDA-backed live traffic evaluation at <https://disec.dev/en/demo> (`architect@disec.dev`).

## Reporting a Sanitization Issue

If you spot any unintended artifact, checksum anomaly, or sensitive string in any file or PCAP, please email **architect@disec.dev** with the file path and byte offset/packet number and we will remediate it immediately.
