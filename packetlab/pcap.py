"""libpcap files: a 24-byte global header, then records of timestamp + length +
frame. Link type 1 is Ethernet.

This is the classic pcap format, not pcapng. Wireshark, tcpdump and tshark all
open it, which is the point: the frames this tool builds can be inspected by
the same tools professionals use.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

MAGIC = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
VERSION_MAJOR = 2
VERSION_MINOR = 4
SNAPLEN = 65535
LINKTYPE_ETHERNET = 1

_BE = struct.Struct("!IHHiIII")
_RECORD_BE = struct.Struct("!IIII")
_LE = struct.Struct("<IHHiIII")
_RECORD_LE = struct.Struct("<IIII")


def build(frames: Iterable[tuple[float, bytes]]) -> bytes:
    out = bytearray(_BE.pack(MAGIC, VERSION_MAJOR, VERSION_MINOR, 0, 0, SNAPLEN, LINKTYPE_ETHERNET))
    for ts, data in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        if len(data) > SNAPLEN:
            raise ValueError(f"frame of {len(data)} bytes exceeds the snaplen")
        out += _RECORD_BE.pack(sec, usec, len(data), len(data)) + data
    return bytes(out)


def write(path: Path | str, frames: Iterable[tuple[float, bytes]]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build(frames))
    return path


@dataclass
class Record:
    ts: float
    data: bytes
    orig_len: int


def read(raw: bytes) -> list[Record]:
    if len(raw) < 24:
        raise ValueError("not a pcap file: shorter than a global header")
    magic = struct.unpack("!I", raw[:4])[0]
    if magic in (MAGIC, MAGIC_NS):
        header, record = _BE, _RECORD_BE
        nanos = magic == MAGIC_NS
    elif struct.unpack("<I", raw[:4])[0] in (MAGIC, MAGIC_NS):
        header, record = _LE, _RECORD_LE
        nanos = struct.unpack("<I", raw[:4])[0] == MAGIC_NS
    else:
        raise ValueError("not a pcap file: bad magic number")

    _magic, _maj, _min, _tz, _sig, _snaplen, linktype = header.unpack(raw[:24])
    if linktype != LINKTYPE_ETHERNET:
        raise ValueError(f"unsupported link type {linktype}; this reader expects Ethernet")
    divisor = 1_000_000_000 if nanos else 1_000_000

    records: list[Record] = []
    offset = 24
    while offset + 16 <= len(raw):
        sec, frac, incl, orig = record.unpack(raw[offset:offset + 16])
        offset += 16
        if offset + incl > len(raw):
            break
        records.append(Record(sec + frac / divisor, raw[offset:offset + incl], orig))
        offset += incl
    return records


def read_file(path: Path | str) -> list[Record]:
    return read(Path(path).read_bytes())


def iter_frames(raw: bytes) -> Iterator[tuple[float, bytes]]:
    for rec in read(raw):
        yield rec.ts, rec.data
