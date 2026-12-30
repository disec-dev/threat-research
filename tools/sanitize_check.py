#!/usr/bin/env python3
"""Zero-leak sanitization and PCAP checksum gate for deepinsight-threat-research.

Validates:
1. No forbidden proprietary/secret file extensions anywhere in the working tree.
2. Zero sensitive/internal tokens inside raw bytes of every file (including PCAP payloads).
3. Every IPv4 address in every .pcap belongs strictly to synthetic lab / RFC 5737 space,
   with 100% valid IPv4 header, TCP, and UDP checksums.
"""

from __future__ import annotations

import ipaddress
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_EXTS = {
    ".rs",
    ".go",
    ".adl",
    ".pack",
    ".seed",
    ".key",
    ".pem",
    ".env",
}

# Generic public-safe patterns preventing private keys or live API tokens (joined to avoid self-hits).
NEEDLES = [
    b"begin " + b"rsa private key",
    b"begin " + b"openssh private key",
    b"begin " + b"ec private key",
    b"sk-" + b"proj-",
    b"sk-ant-" + b"api03-",
    b"akiaiosfodnn" + b"7example",
]
# Note: keep only synthetic lab prefixes (10.99.0.0/16) and RFC 5737 docs space in PCAPs.

ALLOWED_NETS = [
    ipaddress.ip_network("10.99.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
]
ALLOWED_SPECIAL = {
    ipaddress.ip_address("0.0.0.0"),
    ipaddress.ip_address("255.255.255.255"),
}


def ip_allowed(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if addr in ALLOWED_SPECIAL:
        return True
    return any(addr in net for net in ALLOWED_NETS)


def internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def iter_pcap_packets(path: Path):
    raw = path.read_bytes()
    if len(raw) < 24:
        raise ValueError(f"{path}: truncated pcap global header")
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError(f"{path}: unsupported pcap magic {magic!r}")
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHIIII", raw[4:24])
    off = 24
    idx = 0
    while off + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(endian + "IIII", raw[off : off + 16])
        off += 16
        if off + incl_len > len(raw):
            raise ValueError(f"{path}: truncated packet #{idx}")
        yield idx, linktype, ts_sec, ts_usec, raw[off : off + incl_len]
        off += incl_len
        idx += 1


def check_pcap(path: Path) -> tuple[int, list[str]]:
    errors: list[str] = []
    pkts = 0
    for idx, linktype, _sec, _usec, frame in iter_pcap_packets(path):
        pkts += 1
        if linktype == 1:  # Ethernet
            if len(frame) < 14:
                continue
            eth_type = struct.unpack("!H", frame[12:14])[0]
            l3_off = 14
            if eth_type in (0x8100, 0x88A8) and len(frame) >= 18:
                eth_type = struct.unpack("!H", frame[16:18])[0]
                l3_off = 18
        elif linktype == 113:  # Linux SLL
            if len(frame) < 16:
                continue
            eth_type = struct.unpack("!H", frame[14:16])[0]
            l3_off = 16
        elif linktype == 276:  # Linux SLL2
            if len(frame) < 20:
                continue
            eth_type = struct.unpack("!H", frame[0:2])[0]
            l3_off = 20
        else:
            errors.append(f"{path}: unsupported linktype={linktype}")
            break

        if eth_type == 0x0806 and linktype == 1 and len(frame) >= l3_off + 28:
            arp = frame[l3_off:]
            spa = str(ipaddress.IPv4Address(arp[14:18]))
            tpa = str(ipaddress.IPv4Address(arp[24:28]))
            if not ip_allowed(spa):
                errors.append(f"{path} pkt#{idx}: disallowed ARP spa={spa}")
            if not ip_allowed(tpa):
                errors.append(f"{path} pkt#{idx}: disallowed ARP tpa={tpa}")
            for label, mac in [("eth_dst", frame[0:6]), ("eth_src", frame[6:12]), ("arp_sha", arp[8:14]), ("arp_tha", arp[18:24])]:
                if mac not in (b"\x00" * 6, b"\xff" * 6) and mac[:2] != b"\x02\x00":
                    errors.append(f"{path} pkt#{idx}: non-synthetic {label}={mac.hex(':')}")
            continue
        if eth_type != 0x0800:
            continue
        if linktype == 1:
            for label, mac in [("eth_dst", frame[0:6]), ("eth_src", frame[6:12])]:
                if mac not in (b"\x00" * 6, b"\xff" * 6) and mac[:2] != b"\x02\x00":
                    errors.append(f"{path} pkt#{idx}: non-synthetic {label}={mac.hex(':')}")
        ip = frame[l3_off:]
        if len(ip) < 20:
            errors.append(f"{path} pkt#{idx}: truncated IPv4 header")
            continue
        ihl = (ip[0] & 0x0F) * 4
        total_len = struct.unpack("!H", ip[2:4])[0]
        if ihl < 20 or len(ip) < total_len or total_len < ihl:
            errors.append(f"{path} pkt#{idx}: invalid IPv4 lengths ihl={ihl} total={total_len} avail={len(ip)}")
            continue
        if internet_checksum(ip[:ihl]) != 0:
            errors.append(f"{path} pkt#{idx}: bad IPv4 header checksum")
        src_ip = str(ipaddress.IPv4Address(ip[12:16]))
        dst_ip = str(ipaddress.IPv4Address(ip[16:20]))
        if not ip_allowed(src_ip):
            errors.append(f"{path} pkt#{idx}: disallowed src_ip={src_ip}")
        if not ip_allowed(dst_ip):
            errors.append(f"{path} pkt#{idx}: disallowed dst_ip={dst_ip}")
        proto = ip[9]
        l4 = ip[ihl:total_len]
        pseudo = ip[12:16] + ip[16:20] + struct.pack("!BBH", 0, proto, len(l4))
        if proto == 6 and len(l4) >= 20:
            if internet_checksum(pseudo + l4) != 0:
                errors.append(f"{path} pkt#{idx}: bad TCP checksum ({src_ip}->{dst_ip})")
        elif proto == 17 and len(l4) >= 8:
            udp_csum = struct.unpack("!H", l4[6:8])[0]
            if udp_csum != 0 and internet_checksum(pseudo + l4) != 0:
                errors.append(f"{path} pkt#{idx}: bad UDP checksum ({src_ip}->{dst_ip})")
    return pkts, errors


def main() -> int:
    errors: list[str] = []
    scanned_files = 0
    scanned_pcaps = 0
    scanned_pkts = 0

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(ROOT)
            ext = fpath.suffix.lower()
            if ext in FORBIDDEN_EXTS or (len(ext) == 6 and ext.endswith("pack")):
                errors.append(f"FORBIDDEN_EXT: {rel}")
                continue
            raw_lower = fpath.read_bytes().lower()
            for needle in NEEDLES:
                if needle in raw_lower:
                    errors.append(f"LEAK_HIT {rel}: {needle.decode('utf-8', 'replace')}")
            scanned_files += 1
            if fpath.suffix.lower() == ".pcap":
                pkts, perrs = check_pcap(fpath)
                scanned_pcaps += 1
                scanned_pkts += pkts
                errors.extend(perrs)

    print(
        f"SANITIZE_CHECK files={scanned_files} pcaps={scanned_pcaps} "
        f"packets={scanned_pkts} errors={len(errors)}"
    )
    for err in errors[:50]:
        print("ERR:", err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
