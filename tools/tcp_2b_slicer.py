#!/usr/bin/env python3
"""Bidirectional N-byte TCP payload slicer for anti-evasion NDR/IDS benchmarking.

Splits every TCP data segment in BOTH client->server and server->client directions
into fixed-size N-byte chunks (default: 2 bytes), preserving exact TCP sequence
numbers, flags (FIN/PSH placed only on final chunk), and recomputing IPv4 + TCP
checksums cleanly. Zero external dependencies (Python 3 stdlib only).

Usage:
    python3 tools/tcp_2b_slicer.py input.pcap output_2b.pcap [--chunk-bytes 2]
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


def internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def recompute_ipv4_tcp(l2: bytes, ip: bytes, tcp: bytes, payload: bytes) -> bytes:
    ihl = (ip[0] & 0x0F) * 4
    tcp_hl = ((tcp[12] >> 4) & 0x0F) * 4
    new_tcp = bytearray(tcp[:tcp_hl] + payload)
    new_tcp[16:18] = b"\x00\x00"
    total_len = ihl + len(new_tcp)
    new_ip = bytearray(ip[:ihl])
    struct.pack_into("!H", new_ip, 2, total_len)
    new_ip[10:12] = b"\x00\x00"
    struct.pack_into("!H", new_ip, 10, internet_checksum(bytes(new_ip)))
    pseudo = bytes(new_ip[12:16]) + bytes(new_ip[16:20]) + struct.pack("!BBH", 0, 6, len(new_tcp))
    struct.pack_into("!H", new_tcp, 16, internet_checksum(pseudo + bytes(new_tcp)))
    return l2 + bytes(new_ip) + bytes(new_tcp)


def slice_pcap(in_path: Path, out_path: Path, chunk_bytes: int) -> tuple[int, int]:
    if chunk_bytes < 1 or chunk_bytes > 1400:
        raise ValueError("chunk_bytes must be between 1 and 1400")
    raw = in_path.read_bytes()
    if len(raw) < 24:
        raise ValueError("truncated pcap header")
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError(f"unsupported pcap magic {magic!r}")
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHIIII", raw[4:24])
    if linktype == 1:
        l2_len_fn = lambda f: (18, struct.unpack("!H", f[16:18])[0]) if len(f) >= 18 and struct.unpack("!H", f[12:14])[0] in (0x8100, 0x88A8) else (14, struct.unpack("!H", f[12:14])[0])
    elif linktype == 113:
        l2_len_fn = lambda f: (16, struct.unpack("!H", f[14:16])[0])
    elif linktype == 276:
        l2_len_fn = lambda f: (20, struct.unpack("!H", f[0:2])[0])
    else:
        raise ValueError(f"unsupported linktype={linktype}")

    out_chunks = [raw[:24]]
    in_pkts = 0
    out_pkts = 0
    off = 24
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw[off : off + 16])
        off += 16
        frame = raw[off : off + incl_len]
        off += incl_len
        in_pkts += 1

        if len(frame) < 20:
            out_chunks.append(struct.pack(endian + "IIII", ts_sec, ts_usec, incl_len, orig_len) + frame)
            out_pkts += 1
            continue
        l2_len, eth_type = l2_len_fn(frame)
        if eth_type != 0x0800 or len(frame) < l2_len + 20:
            out_chunks.append(struct.pack(endian + "IIII", ts_sec, ts_usec, incl_len, orig_len) + frame)
            out_pkts += 1
            continue

        ip = frame[l2_len:]
        ihl = (ip[0] & 0x0F) * 4
        total_len = struct.unpack("!H", ip[2:4])[0]
        if ip[9] != 6 or total_len > len(ip) or total_len < ihl + 20:
            out_chunks.append(struct.pack(endian + "IIII", ts_sec, ts_usec, incl_len, orig_len) + frame)
            out_pkts += 1
            continue

        tcp = ip[ihl:total_len]
        tcp_hl = ((tcp[12] >> 4) & 0x0F) * 4
        payload = tcp[tcp_hl:]
        if len(payload) <= chunk_bytes:
            out_chunks.append(struct.pack(endian + "IIII", ts_sec, ts_usec, incl_len, orig_len) + frame)
            out_pkts += 1
            continue

        base_seq = struct.unpack("!I", tcp[4:8])[0]
        base_flags = tcp[13]
        base_ip_id = struct.unpack("!H", ip[4:6])[0]
        l2 = frame[:l2_len]
        n_parts = (len(payload) + chunk_bytes - 1) // chunk_bytes

        for idx in range(n_parts):
            start = idx * chunk_bytes
            piece = payload[start : start + chunk_bytes]
            seg_ip = bytearray(ip[:ihl])
            struct.pack_into("!H", seg_ip, 4, (base_ip_id + idx) & 0xFFFF)
            seg_tcp = bytearray(tcp[:tcp_hl])
            struct.pack_into("!I", seg_tcp, 4, (base_seq + start) & 0xFFFFFFFF)
            # Keep FIN (0x01) and PSH (0x08) only on the final chunk so stream reassembly stays valid.
            flags = base_flags
            if idx < n_parts - 1:
                flags &= ~(0x01 | 0x08)
            seg_tcp[13] = flags
            new_frame = recompute_ipv4_tcp(l2, bytes(seg_ip), bytes(seg_tcp), piece)
            out_usec = ts_usec + idx
            out_sec = ts_sec + (out_usec // 1_000_000)
            out_usec %= 1_000_000
            out_chunks.append(
                struct.pack(endian + "IIII", out_sec, out_usec, len(new_frame), len(new_frame))
                + new_frame
            )
            out_pkts += 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b"".join(out_chunks))
    return in_pkts, out_pkts


def main() -> int:
    parser = argparse.ArgumentParser(description="Split TCP payloads bidirectionally into N-byte segments.")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--chunk-bytes", type=int, default=2)
    args = parser.parse_args()
    in_pkts, out_pkts = slice_pcap(args.input, args.output, args.chunk_bytes)
    print(f"SLICED {args.input} -> {args.output} ({in_pkts} -> {out_pkts} pkts, chunk={args.chunk_bytes}B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
