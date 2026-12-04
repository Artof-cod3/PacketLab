"""ARP over Ethernet/IPv4 (RFC 826), the 28-byte payload a host uses to learn
which MAC owns an IP.

There is no checksum here and no authentication. That is the whole story behind
ARP spoofing: anyone on the segment can answer, and the only correction is a
later, equally unauthenticated reply.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .bytes_ import ipv4_str, mac_str
from .eth import IPV4 as ETHERTYPE_IPV4
from .model import Layer

REQUEST = 1
REPLY = 2

LENGTH = 28


@dataclass
class Arp:
    oper: int
    sender_mac: bytes
    sender_ip: bytes
    target_mac: bytes
    target_ip: bytes

    def encode(self) -> bytes:
        return (
            struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, self.oper)
            + self.sender_mac
            + self.sender_ip
            + self.target_mac
            + self.target_ip
        )


def decode(data: bytes, base: int = 0) -> Layer:
    if len(data) < LENGTH:
        raise ValueError(f"ARP payload truncated: {len(data)} bytes")
    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", data[:8])
    if (htype, ptype, hlen, plen) != (1, ETHERTYPE_IPV4, 6, 4):
        raise ValueError("only Ethernet/IPv4 ARP is decoded")
    sha = data[8:14]
    spa = data[14:18]
    tha = data[18:24]
    tpa = data[24:28]

    layer = Layer("Address Resolution Protocol", base, LENGTH)
    layer.add("Hardware type", f"Ethernet ({htype})", base, 2)
    layer.add("Protocol type", f"IPv4 (0x{ptype:04x})", base + 2, 2)
    layer.add("Hardware size", hlen, base + 4, 1)
    layer.add("Protocol size", plen, base + 5, 1)
    layer.add("Opcode", f"{'request' if oper == REQUEST else 'reply'} ({oper})", base + 6, 2)
    layer.add("Sender MAC", mac_str(sha), base + 8, 6)
    layer.add("Sender IP", ipv4_str(spa), base + 14, 4)
    layer.add("Target MAC", mac_str(tha), base + 18, 6)
    layer.add("Target IP", ipv4_str(tpa), base + 24, 4)
    if oper == REQUEST:
        layer.note = "A request always has an all-zero target MAC: that is the field being asked for."
    else:
        layer.note = "In a reply the sender fields describe the host being asked about, not the asker."
    return layer
