"""TCP (RFC 793) with the options a real handshake carries.

TCP has no length field: the IP total length says where the segment ends, so
the decoder is handed exactly that many bytes. Sequence numbers are shown as
sent - absolute - because seeing the real values is the point of this tool.
"""

from __future__ import annotations

import struct

from . import checksum
from .model import Layer

FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20
ECE = 0x40
CWR = 0x80

_FLAGS = ((SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"), (RST, "RST"),
          (PSH, "PSH"), (URG, "URG"), (ECE, "ECE"), (CWR, "CWR"))

OPT_END = 0
OPT_NOP = 1
OPT_MSS = 2
OPT_WSCALE = 3
OPT_SACK_PERMITTED = 4
OPT_SACK = 5
OPT_TIMESTAMPS = 8

_OPT_NAMES = {
    OPT_END: "End of options",
    OPT_NOP: "No-operation",
    OPT_MSS: "Maximum segment size",
    OPT_WSCALE: "Window scale",
    OPT_SACK_PERMITTED: "SACK permitted",
    OPT_SACK: "SACK blocks",
    OPT_TIMESTAMPS: "Timestamps",
}


def flags_str(flags: int) -> str:
    names = [name for bit, name in _FLAGS if flags & bit]
    return ", ".join(names) or "none"


def build_options(entries: list[tuple[int, bytes]]) -> bytes:
    """Encode (kind, data) pairs, padding with NOPs to a 4-byte boundary.

    The length byte counts the kind and the length itself, so a two-byte MSS
    option is written as 02 04 <mss16>. A no-operation is a single 0x01 byte:
    express it as (OPT_NOP, b"") and use it to align the option after it.
    """
    out = bytearray()
    for kind, data in entries:
        if kind == OPT_NOP:
            if data:
                raise ValueError("a NOP option carries no data")
            out += b"\x01"
            continue
        out += struct.pack("!BB", kind, len(data) + 2) + data
    out += b"\x01" * (-len(out) % 4)
    return bytes(out)


def parse_options(data: bytes) -> list[tuple[int, bytes, int]]:
    """Returns (kind, data, offset) triples; unknown kinds are kept raw."""
    entries: list[tuple[int, bytes, int]] = []
    i = 0
    while i < len(data):
        kind = data[i]
        if kind == OPT_END:
            entries.append((kind, b"", i))
            break
        if kind == OPT_NOP:
            entries.append((kind, b"", i))
            i += 1
            continue
        if i + 1 >= len(data):
            break
        size = data[i + 1]
        if size < 2 or i + size > len(data):
            break
        entries.append((kind, data[i + 2:i + size], i))
        i += size
    return entries


def build(
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    src_ip: bytes | None = None,
    dst_ip: bytes | None = None,
    options: bytes = b"",
    urgent: int = 0,
) -> bytes:
    if len(options) % 4:
        raise ValueError("TCP options must be padded to a multiple of 4 bytes")
    header_len = 20 + len(options)
    offset_flags = ((header_len // 4) << 12) | (flags & 0x1FF)
    header = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack,
                         offset_flags, window, 0, urgent) + options
    if src_ip is not None and dst_ip is not None:
        cs = checksum.transport(header + payload, src_ip, dst_ip, checksum.TCP)
        header = header[:16] + struct.pack("!H", cs) + header[18:]
    return header + payload


def decode(data: bytes, src_ip: bytes, dst_ip: bytes, base: int = 0) -> tuple[Layer, bytes, int]:
    if len(data) < 20:
        raise ValueError(f"TCP header truncated: {len(data)} bytes")
    src_port, dst_port, seq, ack, off_flags, window, stored_cs, urgent = struct.unpack(
        "!HHIIHHHH", data[:20])
    header_len = (off_flags >> 12) * 4
    flags = off_flags & 0x1FF
    if header_len < 20 or header_len > len(data):
        raise ValueError(f"bad TCP data offset: {header_len}")

    state = "valid" if checksum.transport(data, src_ip, dst_ip, checksum.TCP) == 0 else "INVALID"
    layer = Layer("Transmission Control Protocol", base, len(data))
    layer.add("Source port", src_port, base, 2)
    layer.add("Destination port", dst_port, base + 2, 2)
    layer.add("Sequence number", seq, base + 4, 4)
    layer.add("Acknowledgment number", ack, base + 8, 4)
    layer.add("Header length", f"{header_len} bytes ({header_len // 4} words)", base + 12, 1)
    layer.add("Flags", f"0x{flags:03x} ({flags_str(flags)})", base + 12, 2)
    layer.add("Window", window, base + 14, 2)
    layer.add("Checksum", f"0x{stored_cs:04x} ({state})", base + 16, 2)
    layer.add("Urgent pointer", urgent, base + 18, 2)

    for kind, body, off in parse_options(data[20:header_len]):
        at = base + 20 + off
        name = _OPT_NAMES.get(kind, f"Option {kind}")
        if kind == OPT_END:
            layer.add(name, "0", at, 1)
        elif kind == OPT_NOP:
            layer.add(name, "1", at, 1)
        elif kind == OPT_MSS and len(body) == 2:
            layer.add(name, f"{struct.unpack('!H', body)[0]} bytes", at, 4)
        elif kind == OPT_WSCALE and len(body) == 1:
            layer.add(name, f"shift {body[0]} (window x{2 ** body[0]})", at, 3)
        elif kind == OPT_SACK_PERMITTED:
            layer.add(name, "yes", at, len(body) + 2)
        elif kind == OPT_TIMESTAMPS and len(body) == 8:
            tsval, tsecr = struct.unpack("!II", body)
            layer.add(name, f"tsval {tsval}, tsecr {tsecr}", at, len(body) + 2)
        elif kind == OPT_SACK:
            layer.add(name, f"{len(body) // 8} block(s)", at, len(body) + 2)
        else:
            layer.add(name, f"{len(body)} bytes", at, len(body) + 2)

    return layer, data[header_len:], base + header_len
