# Valid-Credential Source-Code & AI Model-Weight Exfiltration

**By DeepInsight Security Research ([disec.dev](https://disec.dev))** · [Full EN Report](https://disec.dev/en/research/credential-compromised-test-env-code-and-ai-weight-exfiltration) · [完整中文报告](https://disec.dev/research/credential-compromised-test-env-code-and-ai-weight-exfiltration)

## Industry Context (Honest Scope)

Following Alphabet / Google's December 29, 2026 SEC Form 8-K disclosure — reporting that attackers used compromised employee credentials over December 24–25 to enter a standalone cloud testing environment and exfiltrate model code copies — this scenario models the **broader enterprise blind spot** rather than speculating on Google's undisclosed internal infrastructure.

Quant funds, autonomous-driving and robotics teams, semiconductor/EDA R&D labs, biopharma pipelines, and enterprise private AI fine-tuning clusters routinely run **standalone test, staging, and evaluation nodes without endpoint EDR**. When an attacker holds a valid Git personal access token (PAT) or S3 SigV4 access key, IAM checks return `200 OK` and perimeter firewalls see ordinary HTTPS egress.

## Real Software Stack & Addressing

All packets were captured from **unmodified open-source software** on an isolated lab segment (`10.99.243.0/24`), with the external HTTPS upload receiver remapped to RFC 5737 `198.51.100.93:443`, synthetic `02:00:<ipv4>` MACs, MSS=1440 segmentation, and dummy lab credentials:

| Host | Role | Real Software |
|---|---|---|
| `10.99.243.21` | Authorized developer workstation (baseline owner of `ai-lead` PAT & `LABACCESSKEY001`) | `git 2.43.0` + `minio/mc RELEASE.2025-08-13T08-35-41Z` |
| `10.99.243.50` | Compromised standalone test node (replays stolen credentials, stages & exfiltrates) | `git 2.43.0` + `minio/mc` + Python 3 TLS 1.3 client |
| `10.99.243.60:80` | Internal Git Smart-HTTP repository (`/git/ai-research/eval-harness.git`) | Unmodified `/usr/lib/git-core/git-http-backend` (`2.43.0`) via thin Python 3 CGI wrapper |
| `10.99.243.70:9000` | Internal object storage (`model-weights/adapter-v4-reasoning.safetensors`, `393,456 B`) | Unmodified `minio/minio:RELEASE.2025-09-07T16-13-09Z` |
| `198.51.100.93:443` | External HTTPS upload endpoint (`POST /upload`, ~590 KB encrypted bundle) | Python 3 `ssl.TLSVersion.TLSv1_3` |
| `10.99.243.81` | Benign developer (uses own dedicated `dev-benign` PAT + small TLS `GET /docs`) | `git 2.43.0` + TLS 1.3 client |
| `10.99.243.82` | Benign GPU worker (uses own `LABBENIGNKEY082` S3 key, internal pull only, 0 egress) | `minio/mc` |

## Paired PCAPs

| File | Packets | Bytes | SHA-256 | Expected Verdict |
|---|---:|---:|---|---|
| `pcaps/attack-chain.pcap` | `1,035` | `1,311,422` | `e3d8fa17e8b6654746c63946680d255a1523bb60ffc19205a074480b1a2a99bc` | `5` total signals (`2` promoted to credential-drift alerts + `3` silent collection/egress signals), **`1` Critical Incident** |
| `pcaps/benign-control.pcap` | `616` | `769,396` | `8e03141bf6df221d3f1b44b1e0cf0a392eb94c5016c9f8303bf5d51aa611c2dc` | `2` silent internal collection signals, **`0` alerts, `0` incidents** |

## Wire-Level Detection Insights

1. **Zero-plaintext Non-Human Identity (NHI) drift tracking**: Storing raw Git PATs or S3 authorization headers on a network sensor turns the sensor itself into a high-value credential vault. Parsing the 5-segment `Credential=<ak>/<date>/<region>/<service>/aws4_request` scope (and case-insensitive `X-Amz-Credential` presigned URLs), stripping per-request `Signature=<hex>` digests on ingest, and hashing strictly `(service, access_key_id)` yields a stable, non-reversible identity fingerprint with zero plaintext token storage.
2. **SafeTensors wire carving on internal object storage**: Real `.safetensors` downloads begin with a `<u64 LE header_len>` followed by JSON tensor metadata (`dtype`, `shape`, `data_offsets`, optional `__metadata__`), allowing passive sensors behind TLS termination to confirm model-weight movement regardless of file extension or bucket rename.
3. **Signal-first noise suppression**: Normal single-host `git clone` (`.81`) and internal GPU weight pulls (`.82`) emit silent collection telemetry only — **never** standalone alerts or incidents. Only when a valid credential **drifts across non-shared hosts** and correlates with internal harvest and asymmetric encrypted egress (`upload >> download`) does a single high-confidence incident fire.
4. **2-byte bidirectional TCP slicing**: Tested with [`tools/tcp_2b_slicer.py`](../../tools/tcp_2b_slicer.py) (`1,035 -> 613,516` packets), producing identical app identifications (`git_http`, `minio_s3`), SafeTensors carving, alerts, signals, and incident verdict.

## Honest Boundaries

- End-to-end encrypted internal Git/MinIO (mTLS / HTTPS without mirror visibility behind TLS termination) prevents passive sensors from reading `Authorization` headers or `.safetensors` tensor-header bytes; in those segments, combine volumetric egress inversion with cloud/IAM identity audit logs.
- Shared CI/CD runners, Kubernetes NAT gateways, and VPN egress pools legitimately reuse machine tokens across jobs and must be tagged as shared infrastructure so credential-drift stays in telemetry rather than alerting.

## Repro Lab & Hunting

- Lab setup: [`repro-lab/docker-compose.yml`](repro-lab/docker-compose.yml)
- Wireshark / `tshark` & Zeek hunting notes: [`hunting/wireshark-zeek-hunting-notes.md`](hunting/wireshark-zeek-hunting-notes.md)
