"""Ethernet II: 6-byte destination, 6-byte source, 2-byte type.

The FCS (frame check sequence) is added by the NIC after the frame is built and
is not part of what a capture shows, so it never appears here.
"""

from __future__ import annotations

import struct

from .bytes_ import mac_str
from .model import Layer

IPV4 = 0x0800
ARP = 0x0806
IPV6 = 0x86DD
VLAN = 0x8100

HEADER = 14
MIN_FRAME = 60  # 64 on the wire including the 4-byte FCS

_TYPES = {
    IPV4: "IPv4",
    ARP: "ARP",
    IPV6: "IPv6",
    VLAN: "802.1Q VLAN",
}


def type_name(ethertype: int) -> str:
    return _TYPES.get(ethertype, f"0x{ethertype:04x}")


def build(dst: bytes, src: bytes, ethertype: int, payload: bytes, pad: bool = True) -> bytes:
    if len(dst) != 6 or len(src) != 6:
        raise ValueError("Ethernet addresses are 6 bytes")
    frame = dst + src + struct.pack("!H", ethertype) + payload
    if pad and len(frame) < MIN_FRAME:
        frame += bytes(MIN_FRAME - len(frame))
    return frame


def decode(data: bytes) -> tuple[Layer, int, bytes]:
    if len(data) < HEADER:
        raise ValueError(f"frame shorter than an Ethernet header: {len(data)} bytes")
    dst, src, ethertype = struct.unpack("!6s6sH", data[:HEADER])
    layer = Layer("Ethernet II", 0, len(data))
    layer.add("Destination", mac_str(dst), 0, 6)
    layer.add("Source", mac_str(src), 6, 6)
    layer.add("Type", f"{type_name(ethertype)} (0x{ethertype:04x})", 12, 2)
    return layer, ethertype, data[HEADER:]
