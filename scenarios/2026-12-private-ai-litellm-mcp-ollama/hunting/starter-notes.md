# Starter Hunting Notes — Private AI Triad

1. **Mirror behind reverse proxies**: Place passive SPAN/TAP mirrors on the internal plaintext segment between your reverse proxy/API gateway and `LiteLLM` / `Ollama` / `MCP` containers.
2. **Avoid naive keyword rules**: Matching raw URLs (like `https://evil.example/api` or `https://wiki.internal/runbook` inside `pcaps/benign-control-litellm-chat.pcap`) or bare words like `__proto__` inside LLM chat prompts floods SOC queues instantly. Always gate RSC checks on `Next-Action` / `RSC: 1` headers plus Flight reference markers, and ignore benign HTTP `500` chat errors as exploits.
3. **Why single-connection alerts miss split-socket MCP theft**: Indirect prompt injection splits read (internal metadata/file path on Connection A) and exfiltration (HTTP `POST` to a first-seen external peer on Connection B). Catching this cleanly requires cross-connection causal correlation anchored on the same source host within a short window (e.g., 60s).
4. **Full write-up & defense-in-depth limits**: <https://disec.dev/en/research/agentless-private-ai-and-mcp-intrusion-defense>
