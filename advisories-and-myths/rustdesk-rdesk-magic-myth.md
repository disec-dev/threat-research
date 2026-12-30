# Advisory & Myth-Busting: Why the Viral `"RDESK"` Signature Fails on Real RustDesk 1.1.16

> **TL;DR for Detection Engineers**: Public signature lists frequently tell defenders to match the 5-byte ASCII prefix `"RDESK"` to catch self-hosted RustDesk (`hbbs` / `hbbr`). Capturing **unmodified official `rustdesk-server 1.1.16`** (SHA-256 `0565c41affe6c3f409b0bddfaf5a24ccbf3f64f5f8e3fec250b69a0d5f6bdbcf`) proves **`"RDESK"` never appears on the real wire**.

---

## 1. Myth #1: RustDesk Starts With ASCII `"RDESK"`

- **What fails in the wild**: Any IDS/NDR rule checking `payload starts with "RDESK"` produces **0% recall** against real unmodified `hbbs` and `hbbr` traffic—especially when attackers bind `hbbr` to a non-standard port (e.g., `TCP/31117`) and hardcode a bare public IP to bypass DNS.
- **Actual wire framing (`rustdesk-server 1.1.16`)**:
  - **`UDP/21116` (`hbbs` rendezvous)**: Raw Protobuf `RendezvousMessage` (`oneof union` tags `6–29`) with **no length prefix**.
    - Example `RegisterPeer` request (from `attack-chain.pcap`, peer `774411229`): `320d0a093737343431313232391001`
    - Example `RegisterPeerResponse`: `3a021001` (or `3a00` when `request_pk=false`)
  - **`TCP/21116` (`hbbs`)**: Variable-length little-endian `BytesCodec` header (`head_len = (b0 & 0x03) + 1`, `payload_len = raw_le >> 2`, capped strictly against malformed giant headers) wrapping Protobuf `RendezvousMessage`.
    - Example `RegisterPk` (`tag=15 → 16`): `55017a53...` (`87B`) → `148201020806` (`result=6`)
  - **`TCP/21117` / `31117` (`hbbr` relay)**: After `RequestRelay` (`tag=18`, e.g. `1101920141...`, `70B`), **`hbbr` drops all outer framing and streams raw NaCl ciphertext**.

### Why naive fixes create blind spots under 2-byte TCP slicing

When bidirectional payloads are sliced into 2-byte TCP chunks (`python3 tools/tcp_2b_slicer.py`), the very first 2 bytes of raw NaCl relay output are shorter than any safe protocol-confirmation threshold. Passive analyzers that detach immediately on partial `<16B` server replies silently lose half of active relay sessions—whereas buffering unconfirmed chunks while strictly rejecting known non-RustDesk prefixes (TLS Alert `0x15 0x03`, HTTP, SSH, RFB) preserves **100% parity**.

---

## 2. Myth #2: HTTP `200 OK` Means Clean / Benign on AI Gateways

In unmodified **LiteLLM Proxy `1.83.6`**:
- `POST /mcp-rest/test/connection` with `"transport": "stdio"` spawns a local subprocess (e.g., `python3`) and returns **HTTP `200 OK` containing a JSON error payload**—fooling naive status-code filters that treat error-string bodies as failed probes.
- Conversely, unauthenticated `401` probes to `/v1/chat/completions` must be isolated as low-priority signals so brute-force noise never masks a succeeding `200 OK` SSRF/key-leak transaction.

---

## 3. Myth #3: Ollama Rejects Malformed GGUF Uploads Before Transfer

In real **Ollama `0.40.25`**, uploading a malformed 176-byte GGUF v3 blob with an out-of-bounds tensor offset via `/api/blobs/sha256:...` returns **HTTP `200 OK`** when the digest is already cached (as in `attack-ollama-0.40.25-gguf-oob.pcap`) or **`201 Created`** on first unseen upload—the engine only throws HTTP `500` later during `/api/create`. Detection engines that wait for application load errors miss the upload; conversely, alerting on `/api/create` `500` as a confirmed exploit generates false certainty.

---

## Verify Against Our Paired Benchmark PCAPs

- [Scenario 1 · Private AI Stack (LiteLLM 1.83.6, RSC/MCP, Ollama 0.40.25)](../scenarios/2026-12-private-ai-litellm-mcp-ollama/README.md) — Full write-up: <https://disec.dev/en/research/agentless-private-ai-and-mcp-intrusion-defense>
- [Scenario 2 · Silver Fox / ValleyRAT BYOVD + RustDesk 1.1.16](../scenarios/2026-12-silverfox-byovd-rustdesk-lateral/README.md) — Full write-up: <https://disec.dev/en/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense>
