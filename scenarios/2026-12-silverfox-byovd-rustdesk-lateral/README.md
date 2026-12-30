# Scenario 2 — Silver Fox / ValleyRAT BYOVD + Bare-IP Self-Hosted RustDesk 1.1.16 Lateral Takeover

- **Full Technical Report (English)**: <https://disec.dev/en/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense>
- **完整中文图文复盘（银狐）**: <https://disec.dev/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense>
- **48-Hour Passive Assessment Brief (PDF)**: <https://disec.dev/collateral/DeepInsight-LOLRMM-RustDesk-Assessment-Brief-EN.pdf>

## Included Paired Benchmark PCAPs (`pcaps/`)

| File | Role | Packets | SHA-256 | Expected Outcome |
|---|---|---:|---|---|
| `attack-chain.pcap` | Attack · `10.99.242.50` Stage-1 zlib stub + bare-IP `hbbs`/`hbbr 1.1.16` (`21116`, `21117`, non-std `31117`) + `Samba smbd` `ADMIN$` staging (`wsftprm.sys` & `version.dll`) | 357 | `d670ce6e...03d8` | Identify all RustDesk & SMB flows; synthesize **1 Critical incident** |
| `benign-control.pcap` | **Benign Control** · `10.99.242.81` idle UDP `21116` keepalive (`<4 KB`) + `10.99.242.82` standalone active TCP `21117` relay (no lateral hops) | 149 | `b1b573cd...6606` | **0 alerts / 0 incidents** (`.81` silent; `.82` telemetry only) |

## Real Unmodified `rustdesk-server 1.1.16` Wire Cheat Sheet

> See also: [`../../advisories-and-myths/rustdesk-rdesk-magic-myth.md`](../../advisories-and-myths/rustdesk-rdesk-magic-myth.md) — `"RDESK"` never exists on the wire.

| Channel | `RendezvousMessage` | Captured Hex Prefix | Wire Fact |
|---|---|---|---|
| `UDP/21116` (`hbbs`) | `RegisterPeer` (`tag=6 → 7`) | `320d0a093737343431313232391001` → `3a021001` | Raw Protobuf (no length prefix); confirm bidirectionally |
| `TCP/21116` (`hbbs`) | `RegisterPk` (`tag=15 → 16`) | `55017a53...` (`87B`) → `148201020806` | Minimal `BytesCodec` LE header (`head=(b0&3)+1`, `len=raw>>2`) |
| `TCP/21117` & `31117` (`hbbr`) | `RequestRelay` (`tag=18 → raw`) | `1101920141...` (`70B`) → unwrapped NaCl | Drops outer envelope immediately post-pairing |
| `TCP/445` (`Samba smbd`) | `SMB2 CREATE / WRITE` | `ADMIN$\...\drivers\wsftprm.sys` & `version.dll` | Stage `.sys` / `.dll` / `.cpl` / `.scr` placeholder bytes |

## Honest Sample Provenance

- **Stages 2–3**: Real unmodified official `rustdesk-server 1.1.16` (release zip SHA-256 `0565c41affe6c3f409b0bddfaf5a24ccbf3f64f5f8e3fec250b69a0d5f6bdbcf`) and real `Samba smbd`.
- **Stage 1**: Harmless minimal Gh0st/ValleyRAT zlib protocol echo harness (zero destructive malware binary).
- **Sanitization**: External relay/rendezvous IPv4 headers rewritten to RFC 5737 `198.51.100.77`, Ethernet MACs normalized to `02:00:<ipv4-hex>`, and **all IPv4/TCP/UDP checksums recomputed cleanly** (fixing Linux veth TX offload checksums). The inner `RequestRelay` protobuf string retains synthetic lab IP `10.99.242.77` so frame lengths and TCP sequence numbers stay exact.

## Quick `tshark` Verification & 2-Byte Slicing Test

```bash
tshark -r pcaps/attack-chain.pcap -Y "udp.port==21116 || tcp.port==21116 || tcp.port==21117 || tcp.port==31117" | head -n 20
tshark -r pcaps/attack-chain.pcap -Y "smb2" -T fields -e ip.src -e ip.dst -e smb2.cmd -e smb2.filename | head -n 20

# Slice attack PCAP into bidirectional 2-byte TCP chunks to test your own sensor
python3 ../../tools/tcp_2b_slicer.py pcaps/attack-chain.pcap /tmp/s2_2b_sliced.pcap --chunk-bytes 2
```

*Benchmark on your own mirror traffic passively (15 min, mutual NDA): <https://disec.dev/en/demo>*
