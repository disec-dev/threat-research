# Wireshark / `tshark` Hunting Notes — Git/S3 Credential Drift & Weight Exfil

Community hunting queries for `pcaps/attack-chain.pcap` and `pcaps/benign-control.pcap` (zero proprietary rule dependencies).

## 1. Extract Cross-Host HTTP Basic (Git Smart-HTTP) & S3 SigV4 Identities

```bash
# Find Git Smart-HTTP requests carrying Basic Auth (base64 decode in post-processing; never log plaintext in tickets!)
tshark -r pcaps/attack-chain.pcap \
  -Y 'http.request && (http.request.uri contains "/info/refs?service=git-" || http.request.uri contains "/git-upload-pack")' \
  -T fields -e frame.time_relative -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.authorization

# Find MinIO / S3 SigV4 Authorization headers (canonicalize by AccessKeyId + service scope, NOT Signature=)
tshark -r pcaps/attack-chain.pcap \
  -Y 'http.request && http.authorization contains "AWS4-HMAC-SHA256"' \
  -T fields -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri -e http.authorization
```

Notice in `attack-chain.pcap` how the exact same Git PAT (`ai-lead`) and S3 `AccessKeyId` (`LABACCESSKEY001`) appear first from `10.99.243.21` and seconds later from `10.99.243.50`, whereas `benign-control.pcap` keeps `dev-benign` on `.81` and `LABBENIGNKEY082` on `.82`.

## 2. Spot Internal SafeTensors Transfers

Real `.safetensors` payloads begin with an 8-byte little-endian unsigned integer (`header_len`) followed by a UTF-8 JSON object containing `"dtype"`, `"shape"`, and `"data_offsets"`:

```bash
tshark -r pcaps/attack-chain.pcap \
  -Y 'http.response.code == 200 && tcp.srcport == 9000' \
  -T fields -e frame.number -e ip.dst -e ip.src -e http.content_length -e http.content_type
```

## 3. Measure Asymmetric Encrypted Egress (`upload >> download`)

```bash
tshark -r pcaps/attack-chain.pcap -q -z conv,tcp
```

Compare `10.99.243.50 -> 198.51.100.93:443` (`592,512 B` TCP payload sent vs `2,621 B` received over TLS 1.3) against `10.99.243.81 -> 198.51.100.93:443` in `benign-control.pcap` (`1,631 B` sent vs `92,712 B` received).

## 4. Test Your Sensor Against 2-Byte Bidirectional TCP Slicing

```bash
python3 ../../tools/tcp_2b_slicer.py \
  pcaps/attack-chain.pcap /tmp/s3_2b_sliced.pcap --chunk-bytes 2
```
