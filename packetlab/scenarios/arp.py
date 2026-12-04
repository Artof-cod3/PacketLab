"""ARP resolution: two frames that make unicast possible."""

from __future__ import annotations

from .. import arp as arp_proto
from .. import eth
from ..bytes_ import ipv4, mac
from ..scenario import Actor, Scenario, Step

YOU = Actor("you", "Your laptop", "192.168.1.77 / 00:1a:2b:3c:4d:5e")
GW = Actor("gw", "Router (gateway)", "192.168.1.1 / b8:27:eb:11:22:33")

_YOU_MAC = mac("00:1a:2b:3c:4d:5e")
_YOU_IP = ipv4("192.168.1.77")
_GW_MAC = mac("b8:27:eb:11:22:33")
_GW_IP = ipv4("192.168.1.1")
_BROADCAST = mac("ff:ff:ff:ff:ff:ff")
_ZERO = mac("00:00:00:00:00:00")


def request_frame() -> bytes:
    payload = arp_proto.Arp(arp_proto.REQUEST, _YOU_MAC, _YOU_IP, _ZERO, _GW_IP).encode()
    return eth.build(_BROADCAST, _YOU_MAC, eth.ARP, payload)


def reply_frame() -> bytes:
    payload = arp_proto.Arp(arp_proto.REPLY, _GW_MAC, _GW_IP, _YOU_MAC, _YOU_IP).encode()
    return eth.build(_YOU_MAC, _GW_MAC, eth.ARP, payload)


SCENARIO = Scenario(
    id="arp",
    title="ARP: from an IP address to a MAC address",
    summary=(
        "Your laptop is about to send its first packet to 192.168.1.1, so it needs that "
        "machine's hardware address. ARP is the two-frame exchange that finds it - and "
        "both frames are padded to 60 bytes."
    ),
    actors=[YOU, GW],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="broadcast",
            label="Who has 192.168.1.1? Tell 192.168.1.77.",
            note=(
                "The Ethernet destination is ff:ff:ff:ff:ff:ff, so every NIC on the segment "
                "accepts this frame and passes it up the stack. The request advertises the "
                "sender (192.168.1.77 at 00:1a:2b:3c:4d:5e) and leaves the target MAC as "
                "zeros, because that is the field being asked for. Every host reads it; only "
                "the owner of 192.168.1.1 answers."
            ),
            raw=request_frame(),
        ),
        Step(
            t=0.000412,
            src="gw",
            dst="you",
            label="192.168.1.1 is at b8:27:eb:11:22:33.",
            note=(
                "The router answers unicast, straight to the laptop's MAC. Compare the two "
                "payloads: the reply repeats the request field for field with the answer "
                "filled in, and sender and target swap places - the 'sender' of a reply is "
                "the host that was asked about. The laptop caches this mapping for a few "
                "minutes, after which the exchange repeats."
            ),
            raw=reply_frame(),
        ),
    ],
    hints=[
        "Ethernet pads every frame to 60 bytes, or 64 on the wire with the 4-byte FCS the "
        "NIC appends after the capture point. ARP only defines 42, so the last 18 bytes are "
        "zeros and belong to no protocol.",
        "The request's target MAC is all zeros on purpose. A request that already knew the "
        "answer would not be a question.",
        "ARP has no authentication. Any host can answer for 192.168.1.1 and the laptop will "
        "believe the newest reply - which is exactly how ARP poisoning works. The only "
        "defence is watching the cache, not the protocol.",
        "The reply's sender MAC is the router's real hardware address. It never appears "
        "anywhere in the IP header: the two address spaces are independent, and ARP is the "
        "only bridge between them.",
    ],
)
