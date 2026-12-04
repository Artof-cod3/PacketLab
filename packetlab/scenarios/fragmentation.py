"""IPv4 fragmentation: one 4000-byte datagram that must travel over a 1500-byte path.

The fragments are ordinary IPv4 packets. What makes them a set is the
identification field, and what makes each one a piece is the fragment offset
and the more-fragments flag - both packed into a 16-bit field with the reserved
bits, which is why they are easy to misread.
"""

from __future__ import annotations

from .. import eth
from .. import ipv4 as ipv4_proto
from .. import udp
from ..bytes_ import ipv4, mac
from ..scenario import Actor, Scenario, Step

YOU = Actor("you", "Your laptop", "192.168.1.77")
SERVER = Actor("telemetry", "Telemetry server", "198.51.100.20:5353")

_YOU_MAC = mac("00:1a:2b:3c:4d:5e")
_GW_MAC = mac("b8:27:eb:11:22:33")
_YOU_IP = ipv4("192.168.1.77")
_SERVER_IP = ipv4("198.51.100.20")

IDENT = 0x4D2
MTU = 1500
MAX_PAYLOAD = (MTU - 20) // 8 * 8  # 1480: the largest multiple of 8 that fits
DATAGRAM = 4000

_PAYLOAD = ((b"packetlab: fragmentation is a link-layer workaround, not a transport feature\n")
            * 60)[:DATAGRAM - udp.HEADER]


def datagram() -> bytes:
    return udp.build(5353, 5353, _PAYLOAD, _YOU_IP, _SERVER_IP)


def fragments() -> list[bytes]:
    body = datagram()
    pieces = [body[i:i + MAX_PAYLOAD] for i in range(0, len(body), MAX_PAYLOAD)]
    frames = []
    for index, piece in enumerate(pieces):
        last = index == len(pieces) - 1
        packet = ipv4_proto.build(
            _YOU_IP, _SERVER_IP, ipv4_proto.UDP, piece, ident=IDENT,
            flags=0 if last else ipv4_proto.FLAG_MF,
            frag_offset=index * MAX_PAYLOAD // 8,
        )
        frames.append(eth.build(_GW_MAC, _YOU_MAC, eth.IPV4, packet))
    return frames


_FRAMES = fragments()


SCENARIO = Scenario(
    id="fragmentation",
    title="Fragmentation: 4000 bytes split into three packets",
    summary=(
        "UDP has no notion of a maximum size, so a 4000-byte datagram is handed to IP and "
        "must cross a link that carries 1500 bytes at most. IPv4 solves this by cutting the "
        "datagram into three fragments that only the destination can put back together."
    ),
    actors=[YOU, SERVER],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="telemetry",
            label="Fragment 1: bytes 0-1479, more fragments to come.",
            note=(
                "The first fragment carries the whole UDP header, so it looks almost like a "
                "normal datagram. Two fields mark it as incomplete: MF is set, and the "
                "identification 0x04d2 tells the receiver which datagram this piece belongs to. "
                "The UDP checksum was computed over the entire 4000-byte datagram, so it cannot "
                "be checked from this piece alone."
            ),
            raw=_FRAMES[0],
        ),
        Step(
            t=0.000018,
            src="you",
            dst="telemetry",
            label="Fragment 2: bytes 1480-2959, offset 185.",
            note=(
                "The fragment offset is in eight-byte units, so byte 1480 is offset 185. That "
                "granularity is not an accident: it leaves three bits in the high half of the "
                "16-bit field for the flags, and it forces every non-final fragment to be a "
                "multiple of 8 bytes long. This fragment begins mid-message; there is no header "
                "to decode, which is why the viewer shows these frames with no transport layer."
            ),
            raw=_FRAMES[1],
        ),
        Step(
            t=0.000029,
            src="you",
            dst="telemetry",
            label="Fragment 3: bytes 2960-3999, offset 370, last.",
            note=(
                "The final fragment clears MF and carries the remaining 1040 bytes. The receiver "
                "now has every piece, keyed by identification, and reassembles them into one "
                "datagram before handing it to UDP. Lose any single fragment and there is no "
                "partial delivery: the whole datagram is dropped, which is why a lossy path "
                "punishes large UDP messages heavily."
            ),
            raw=_FRAMES[2],
        ),
    ],
    hints=[
        "Offsets count from the start of the IP payload, not the frame, and are measured in "
        "8-byte units. Multiply by 8 before comparing with a byte count.",
        "The identification field is chosen by the sender and reused across fragments; it is "
        "not a sequence number and says nothing about order on the wire.",
        "Fragments can arrive out of order, and reassembly is buffered by timeout. Overlapping "
        "offsets were the basis of the teardrop attack; modern stacks drop overlaps instead of "
        "trusting them.",
        "IPv6 removed router fragmentation entirely: hosts must discover the path MTU and "
        "send packets that fit. Setting DF on IPv4 and reacting to ICMP 'fragmentation needed' "
        "is the same idea (PMTUD), widely used by TCP.",
        "A firewall that sees only fragment 1 cannot filter on the destination port of this "
        "datagram unless it reassembles, which is why fragments are a classic evasion tool.",
    ],
)
