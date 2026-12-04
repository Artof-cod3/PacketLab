"""Address conversions and a hexdump.

Strict on purpose: a typo in an address should fail while the scenario is being
built, not produce a frame that looks plausible and is wrong.
"""

from __future__ import annotations

import ipaddress
import re

_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)

BROADCAST = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"


def mac(text: str) -> bytes:
    if not _MAC_RE.match(text):
        raise ValueError(f"not a MAC address: {text!r}")
    return bytes(int(part, 16) for part in text.split(":"))


def mac_str(raw: bytes) -> str:
    if len(raw) != 6:
        raise ValueError(f"a MAC is 6 bytes, got {len(raw)}")
    return ":".join(f"{b:02x}" for b in raw)


def ipv4(text: str) -> bytes:
    try:
        return ipaddress.IPv4Address(text).packed
    except ipaddress.AddressValueError:
        raise ValueError(f"not an IPv4 address: {text!r}") from None


def ipv4_str(raw: bytes) -> str:
    if len(raw) != 4:
        raise ValueError(f"an IPv4 address is 4 bytes, got {len(raw)}")
    return str(ipaddress.IPv4Address(raw))


def netmask_str(prefixlen: int) -> str:
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefixlen}").netmask)


def hexdump(data: bytes, width: int = 16) -> list[str]:
    """Offset, hex and ASCII, one string per line - the classic `xxd` shape."""
    lines: list[str] = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        cells = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {cells}  |{text}|")
    return lines


def hexstr(data: bytes, sep: str = " ") -> str:
    """Lower-case spaced hex, used for JSON payloads and previews."""
    return sep.join(f"{b:02x}" for b in data)
