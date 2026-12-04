"""DHCP (RFC 2131/2132): BOOTP's 236-byte fixed part, a magic cookie, then
type-length-value options.

Two details surprise people: the client sends from 0.0.0.0 to 255.255.255.255
because it has no address yet, and the reply is broadcast too (or unicast to a
MAC the server does not yet know as an IP) because the address under
negotiation cannot be used until the client accepts it.
"""

from __future__ import annotations

import struct

from .bytes_ import hexstr, ipv4_str, mac_str
from .model import Layer

MAGIC = b"\x63\x82\x53\x63"

DISCOVER = 1
OFFER = 2
REQUEST = 3
DECLINE = 4
ACK = 5
NAK = 6
RELEASE = 7
INFORM = 8

MSG_TYPES = {
    DISCOVER: "DHCPDISCOVER",
    OFFER: "DHCPOFFER",
    REQUEST: "DHCPREQUEST",
    DECLINE: "DHCPDECLINE",
    ACK: "DHCPACK",
    NAK: "DHCPNAK",
    RELEASE: "DHCPRELEASE",
    INFORM: "DHCPINFORM",
}

OPTION_NAMES = {
    0: "Pad",
    1: "Subnet mask",
    3: "Router",
    6: "Domain name server",
    12: "Host name",
    15: "Domain name",
    26: "Interface MTU",
    28: "Broadcast address",
    50: "Requested IP address",
    51: "IP address lease time",
    53: "DHCP message type",
    54: "Server identifier",
    55: "Parameter request list",
    56: "Message",
    57: "Maximum DHCP message size",
    58: "Renewal time (T1)",
    59: "Rebinding time (T2)",
    60: "Vendor class identifier",
    61: "Client identifier",
    255: "End",
}

FIXED = 236
_ZERO4 = b"\x00\x00\x00\x00"


def build(
    op: int,
    xid: int,
    chaddr: bytes,
    ciaddr: bytes = _ZERO4,
    yiaddr: bytes = _ZERO4,
    siaddr: bytes = _ZERO4,
    giaddr: bytes = _ZERO4,
    flags: int = 0,
    secs: int = 0,
    options: list[tuple[int, bytes]] | tuple = (),
    sname: bytes = b"",
    file: bytes = b"",
    pad_to: int = 0,
) -> bytes:
    if len(chaddr) != 6:
        raise ValueError("chaddr is a 6-byte hardware address")
    fixed = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        op, 1, 6, 0, xid, secs, flags,
        ciaddr, yiaddr, siaddr, giaddr,
        chaddr + bytes(10),
        sname.ljust(64, b"\x00"),
        file.ljust(128, b"\x00"),
    )
    body = bytearray(fixed + MAGIC)
    for code, data in options:
        body += struct.pack("!BB", code, len(data)) + data
    body += b"\xff"
    if pad_to and len(body) < pad_to:
        body += bytes(pad_to - len(body))
    return bytes(body)


def _option_value(code: int, data: bytes) -> str:
    if code == 53 and len(data) == 1:
        return MSG_TYPES.get(data[0], f"unknown ({data[0]})")
    if code in (50, 54, 1, 28) and len(data) == 4:
        return ipv4_str(data)
    if code in (3, 6) and len(data) % 4 == 0:
        return ", ".join(ipv4_str(data[i:i + 4]) for i in range(0, len(data), 4))
    if code == 51 and len(data) == 4:
        secs = struct.unpack("!I", data)[0]
        if secs == 0xFFFFFFFF:
            return "infinite"
        return f"{secs} s ({secs // 3600} h)"
    if code in (58, 59) and len(data) == 4:
        secs = struct.unpack("!I", data)[0]
        return f"{secs} s ({secs // 3600} h {secs % 3600 // 60} min)"
    if code == 26 and len(data) == 2:
        return f"{struct.unpack('!H', data)[0]} bytes"
    if code == 55:
        return ", ".join(OPTION_NAMES.get(b, str(b)) for b in data)
    if code in (12, 15, 56, 60):
        return data.decode("ascii", "replace")
    if code == 57 and len(data) == 2:
        return f"{struct.unpack('!H', data)[0]} bytes"
    if code == 61:
        if data[:1] == b"\x01" and len(data) == 7:
            return f"Ethernet {mac_str(data[1:])}"
        return f"0x{hexstr(data, '')}"
    return f"0x{hexstr(data, '')}"


def decode(data: bytes, base: int = 0) -> Layer:
    if len(data) < FIXED + 4:
        raise ValueError(f"DHCP payload truncated: {len(data)} bytes")
    op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr, chaddr, sname, file = \
        struct.unpack("!BBBBIHH4s4s4s4s16s64s128s", data[:FIXED])
    if data[FIXED:FIXED + 4] != MAGIC:
        raise ValueError("DHCP payload has no magic cookie")

    layer = Layer("Dynamic Host Configuration Protocol", 0, len(data))
    layer.add("Message type", f"{'Boot Request' if op == 1 else 'Boot Reply'} ({op})", 0, 1)
    layer.add("Hardware type", f"Ethernet ({htype})", 1, 1)
    layer.add("Hardware length", hlen, 2, 1)
    layer.add("Hops", hops, 3, 1)
    layer.add("Transaction ID", f"0x{xid:08x}", 4, 4)
    layer.add("Seconds elapsed", secs, 8, 2)
    layer.add("Flags", f"0x{flags:04x}{' (broadcast)' if flags & 0x8000 else ''}", 10, 2)
    layer.add("Client IP", ipv4_str(ciaddr), 12, 4)
    layer.add("Your IP", ipv4_str(yiaddr), 16, 4)
    layer.add("Server IP", ipv4_str(siaddr), 20, 4)
    layer.add("Gateway IP", ipv4_str(giaddr), 24, 4)
    layer.add("Client MAC", mac_str(chaddr[:6]), 28, 6)
    layer.add("Client hardware pad", "10 zero bytes", 34, 10)
    if any(sname):
        layer.add("Server name", sname.rstrip(b"\x00").decode("ascii", "replace"), 44, 64)
    if any(file):
        layer.add("Boot file", file.rstrip(b"\x00").decode("ascii", "replace"), 108, 128)
    layer.add("Magic cookie", "0x63825363", FIXED, 4)

    i = FIXED + 4
    while i < len(data):
        code = data[i]
        if code == 255:
            layer.add("Option 255 (End)", "255", i, 1)
            i += 1
            break
        if code == 0:
            layer.add("Option 0 (Pad)", "0", i, 1)
            i += 1
            continue
        if i + 1 >= len(data):
            break
        size = data[i + 1]
        body = data[i + 2:i + 2 + size]
        if len(body) != size:
            layer.note = "Option runs past the end of the payload."
            break
        name = OPTION_NAMES.get(code, f"Option {code}")
        layer.add(f"Option {code} ({name})", _option_value(code, body), i, 2 + size)
        i += 2 + size

    if i < len(data):
        layer.add("Padding", f"{len(data) - i} bytes", i, len(data) - i)
    return layer.shift(base)
