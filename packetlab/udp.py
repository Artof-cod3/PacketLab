"""UDP (RFC 768): 8 bytes of header and a length, nothing else.

The checksum is optional in IPv4 (a zero means "not computed") but it is
computed here, because that is what real stacks send and because it exercises
the pseudo-header, which includes addresses that are not in the UDP header at
all.
"""

from __future__ import annotations

import struct

from . import checksum
from .model import Layer

HEADER = 8


def build(src_port: int, dst_port: int, payload: bytes, src_ip: bytes, dst_ip: bytes) -> bytes:
    length = HEADER + len(payload)
    header = struct.pack("!HHHH", src_port, dst_port, length, 0)
    cs = checksum.transport(header + payload, src_ip, dst_ip, checksum.UDP) or 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, cs) + payload


def decode(data: bytes, src_ip: bytes, dst_ip: bytes, base: int = 0) -> tuple[Layer, bytes, int]:
    if len(data) < HEADER:
        raise ValueError(f"UDP header truncated: {len(data)} bytes")
    src_port, dst_port, length, stored_cs = struct.unpack("!HHHH", data[:HEADER])
    if length < HEADER:
        raise ValueError(f"UDP length {length} is smaller than its header")

    if stored_cs == 0:
        state = "not computed"
    else:
        segment = data[:length] if length <= len(data) else data
        state = "valid" if checksum.transport(segment, src_ip, dst_ip, checksum.UDP) == 0 else "INVALID"

    layer = Layer("User Datagram Protocol", base, min(length, len(data)) if length else HEADER)
    layer.add("Source port", src_port, base, 2)
    layer.add("Destination port", dst_port, base + 2, 2)
    layer.add("Length", f"{length} bytes", base + 4, 2)
    layer.add("Checksum", f"0x{stored_cs:04x} ({state})", base + 6, 2)
    return layer, data[HEADER:length] if length >= HEADER else b"", base + HEADER
