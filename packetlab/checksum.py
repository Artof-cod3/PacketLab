"""The internet checksum (RFC 1071) and the TCP/UDP pseudo-header (RFC 793).

Ones-complement addition over 16-bit big-endian words, with the carry folded
back in. The checksum stored in a header is the complement of that sum, which
makes a received header - checksum included - sum to 0xffff when intact.
"""

from __future__ import annotations

import struct

IPV4 = 0x0800
TCP = 6
UDP = 17


def ones_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def internet(data: bytes) -> int:
    """Checksum to store: the complement of the folded sum."""
    return (~ones_sum(data)) & 0xFFFF


def pseudo_header(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    return src + dst + struct.pack("!BBH", 0, protocol, length)


def transport(payload: bytes, src: bytes, dst: bytes, protocol: int) -> int:
    """Checksum for a TCP/UDP segment: pseudo-header first, then the segment."""
    return internet(pseudo_header(src, dst, protocol, len(payload)) + payload)


def valid(data: bytes) -> bool:
    """True when a region that already contains its checksum sums to 0xffff."""
    return ones_sum(data) == 0xFFFF
