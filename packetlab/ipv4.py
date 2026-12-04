"""IPv4 (RFC 791): a 20-byte header with a checksum over the header only.

The checksum covers headers, not data. That is why a corrupted payload is
detected by TCP/UDP instead, and why a router that decrements TTL must
recompute the header checksum on every hop.
"""

from __future__ import annotations

import struct

from . import checksum
from .bytes_ import ipv4_str
from .model import Layer

ICMP = 1
TCP = 6
UDP = 17

FLAG_MF = 0x1
FLAG_DF = 0x2

_PROTOCOLS = {ICMP: "ICMP", TCP: "TCP", UDP: "UDP"}


def protocol_name(proto: int) -> str:
    return _PROTOCOLS.get(proto, f"0x{proto:02x}")


def build(
    src: bytes,
    dst: bytes,
    protocol: int,
    payload: bytes,
    ttl: int = 64,
    ident: int = 0,
    tos: int = 0,
    flags: int = 0,
    frag_offset: int = 0,
    total_length: int | None = None,
) -> bytes:
    """frag_offset is in 8-byte units, as it is on the wire."""
    if len(src) != 4 or len(dst) != 4:
        raise ValueError("IPv4 addresses are 4 bytes")
    total = 20 + len(payload) if total_length is None else total_length
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, tos, total, ident, (flags << 13) | frag_offset, ttl, protocol, 0, src, dst,
    )
    cs = checksum.internet(header)
    header = header[:10] + struct.pack("!H", cs) + header[12:]
    return header + payload


def decode(data: bytes, base: int = 0) -> tuple[Layer, dict, bytes, int]:
    if len(data) < 20:
        raise ValueError(f"IPv4 header truncated: {len(data)} bytes")
    version = data[0] >> 4
    ihl = (data[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or ihl > len(data):
        raise ValueError(f"not an IPv4 header: version {version}, IHL {ihl}")
    _vihl, tos, total, ident, ff, ttl, proto, _cs, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", data[:20])
    flags = ff >> 13
    frag = ff & 0x1FFF
    stored_cs = struct.unpack("!H", data[10:12])[0]

    layer = Layer("Internet Protocol version 4", base, total)
    layer.add("Version", version, base, 1)
    layer.add("Header length", f"{ihl} bytes ({ihl // 4} words)", base, 1)
    layer.add("DSCP / ECN", f"0x{tos:02x}", base + 1, 1)
    layer.add("Total length", f"{total} bytes", base + 2, 2)
    layer.add("Identification", f"0x{ident:04x}", base + 4, 2)

    flag_names = [n for bit, n in ((FLAG_DF, "DF"), (FLAG_MF, "MF")) if flags & bit]
    layer.add("Flags", ", ".join(flag_names) or "none", base + 6, 1)
    layer.add("Fragment offset", f"{frag} ({frag * 8} bytes)", base + 7, 1)
    layer.add("Time to live", ttl, base + 8, 1)
    layer.add("Protocol", f"{protocol_name(proto)} ({proto})", base + 9, 1)
    ok = checksum.valid(data[:ihl])
    layer.add("Header checksum", f"0x{stored_cs:04x} ({'valid' if ok else 'INVALID'})", base + 10, 2)
    layer.add("Source", ipv4_str(src), base + 12, 4)
    layer.add("Destination", ipv4_str(dst), base + 16, 4)

    if total < ihl:
        layer.note = "Total length is smaller than the header: this frame is malformed."
        payload = b""
    elif total > len(data):
        layer.note = "Total length exceeds the capture: the frame was truncated."
        payload = data[ihl:]
    else:
        payload = data[ihl:total]
    info = {
        "src": src,
        "dst": dst,
        "protocol": proto,
        "total_length": total,
        "header_length": ihl,
        "flags": flags,
        "frag_offset": frag,
    }
    return layer, info, payload, base + ihl
