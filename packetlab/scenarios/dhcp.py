"""DHCP's four-message handshake: DISCOVER, OFFER, REQUEST, ACK.

The interesting part is not the option list; it is that every one of these
frames is broadcast, because until the ACK the client has an address it is not
allowed to use yet.
"""

from __future__ import annotations

import struct

from .. import dhcp as dhcp_proto
from .. import eth
from .. import ipv4 as ipv4_proto
from .. import udp
from ..bytes_ import ipv4, mac
from ..scenario import Actor, Scenario, Step

YOU = Actor("you", "Your laptop", "0.0.0.0 -> 192.168.1.77 / 00:1a:2b:3c:4d:5e")
SERVER = Actor("dhcp", "DHCP server", "192.168.1.1 / b8:27:eb:11:22:33")

_YOU_MAC = mac("00:1a:2b:3c:4d:5e")
_SERVER_MAC = mac("b8:27:eb:11:22:33")
_YOU_IP = ipv4("192.168.1.77")
_SERVER_IP = ipv4("192.168.1.1")
_ANY = ipv4("0.0.0.0")
_BROADCAST_IP = ipv4("255.255.255.255")
_BROADCAST_MAC = mac("ff:ff:ff:ff:ff:ff")

XID = 0x3D1E2F40
LEASE = 86400
T1 = LEASE // 2
T2 = LEASE * 7 // 8

_PARAMS = bytes([1, 3, 6, 15, 26, 28, 51, 58, 59])
_NETMASK = ipv4("255.255.255.0")
_BROADCAST_ADDR = ipv4("192.168.1.255")
_DNS = ipv4("1.1.1.1") + ipv4("9.9.9.9")
_HOSTNAME = b"laptop"


def _client_frame(payload: bytes, ident: int) -> bytes:
    segment = udp.build(68, 67, payload, _ANY, _BROADCAST_IP)
    packet = ipv4_proto.build(_ANY, _BROADCAST_IP, ipv4_proto.UDP, segment, ident=ident)
    return eth.build(_BROADCAST_MAC, _YOU_MAC, eth.IPV4, packet)


def _server_frame(payload: bytes, ident: int) -> bytes:
    segment = udp.build(67, 68, payload, _SERVER_IP, _BROADCAST_IP)
    packet = ipv4_proto.build(_SERVER_IP, _BROADCAST_IP, ipv4_proto.UDP, segment, ident=ident)
    return eth.build(_BROADCAST_MAC, _SERVER_MAC, eth.IPV4, packet)


def discover_frame() -> bytes:
    payload = dhcp_proto.build(
        op=1,
        xid=XID,
        chaddr=_YOU_MAC,
        flags=0x8000,
        options=[
            (53, bytes([dhcp_proto.DISCOVER])),
            (61, b"\x01" + _YOU_MAC),
            (12, _HOSTNAME),
            (55, _PARAMS),
            (57, struct.pack("!H", 1500)),
        ],
    )
    return _client_frame(payload, 0x1A2B)


def offer_frame() -> bytes:
    payload = dhcp_proto.build(
        op=2,
        xid=XID,
        chaddr=_YOU_MAC,
        yiaddr=_YOU_IP,
        siaddr=_SERVER_IP,
        flags=0x8000,
        options=[
            (53, bytes([dhcp_proto.OFFER])),
            (54, _SERVER_IP),
            (51, struct.pack("!I", LEASE)),
            (1, _NETMASK),
            (3, _SERVER_IP),
            (6, _DNS),
            (15, b"lan"),
            (28, _BROADCAST_ADDR),
            (58, struct.pack("!I", T1)),
            (59, struct.pack("!I", T2)),
            (26, struct.pack("!H", 1500)),
        ],
    )
    return _server_frame(payload, 0x1A2C)


def request_frame() -> bytes:
    payload = dhcp_proto.build(
        op=1,
        xid=XID,
        chaddr=_YOU_MAC,
        flags=0x8000,
        options=[
            (53, bytes([dhcp_proto.REQUEST])),
            (61, b"\x01" + _YOU_MAC),
            (50, _YOU_IP),
            (54, _SERVER_IP),
            (12, _HOSTNAME),
            (55, _PARAMS),
            (57, struct.pack("!H", 1500)),
        ],
    )
    return _client_frame(payload, 0x1A2D)


def ack_frame() -> bytes:
    payload = dhcp_proto.build(
        op=2,
        xid=XID,
        chaddr=_YOU_MAC,
        yiaddr=_YOU_IP,
        siaddr=_SERVER_IP,
        flags=0x8000,
        options=[
            (53, bytes([dhcp_proto.ACK])),
            (54, _SERVER_IP),
            (51, struct.pack("!I", LEASE)),
            (1, _NETMASK),
            (3, _SERVER_IP),
            (6, _DNS),
            (15, b"lan"),
            (28, _BROADCAST_ADDR),
            (58, struct.pack("!I", T1)),
            (59, struct.pack("!I", T2)),
            (26, struct.pack("!H", 1500)),
        ],
    )
    return _server_frame(payload, 0x1A2E)


SCENARIO = Scenario(
    id="dhcp",
    title="DHCP: from no address to a lease in four broadcasts",
    summary=(
        "A laptop joins a network with no IP address at all. It has to ask a question "
        "before it can be addressed, so all four frames here are broadcast - including the "
        "two replies, because an offer is not an address you are allowed to use yet."
    ),
    actors=[YOU, SERVER],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="broadcast",
            label="DHCPDISCOVER: is there a DHCP server on this wire?",
            note=(
                "Source 0.0.0.0, destination 255.255.255.255: the laptop has no address, so "
                "it cannot be a source, and it does not know where servers live, so it cannot "
                "be a destination. UDP 68 -> 67 is BOOTP's numbering, kept for compatibility. "
                "The transaction ID 0x3d1e2f40 is chosen at random and echoed by the reply - "
                "that, not the MAC, is how the client decides a frame is answering it."
            ),
            raw=discover_frame(),
        ),
        Step(
            t=0.0087,
            src="dhcp",
            dst="broadcast",
            label="DHCPOFFER: 192.168.1.77 is free for 24 hours.",
            note=(
                "The server answers to the broadcast MAC and puts the candidate address in "
                "yiaddr, not in the IP header's destination, which stays 255.255.255.255. "
                "The flag 0x8000 asks for the reply to be broadcast because the laptop "
                "cannot yet receive unicast IP: no stack will accept a packet addressed to "
                "an address it has not finished acquiring. yiaddr is still only a proposal."
            ),
            raw=offer_frame(),
        ),
        Step(
            t=0.0089,
            src="you",
            dst="broadcast",
            label="DHCPREQUEST: I accept 192.168.1.77 from 192.168.1.1.",
            note=(
                "Why broadcast a request that names a server? So every other DHCP server on "
                "the wire hears the choice implicit in the silence and withdraws its own "
                "offer. Requested IP (option 50) names the offer being accepted; Server "
                "identifier (option 54) says whose it was, which also lets the client renew "
                "one specific server later without rediscovering."
            ),
            raw=request_frame(),
        ),
        Step(
            t=0.0092,
            src="dhcp",
            dst="broadcast",
            label="DHCPACK: confirmed - the lease starts now.",
            note=(
                "Only after this frame may the laptop configure the address. The lease is "
                "24 hours; option 58 says to renew at 12 hours (T1) by unicast to the server, "
                "and option 59 says to rebind at 21 hours (T2) by broadcast to any server, if "
                "the original has gone quiet. A well-behaved client also ARP-probes the "
                "address first, because a static host may already be using it."
            ),
            raw=ack_frame(),
        ),
    ],
    hints=[
        "Every frame here is a broadcast at both layers. That is not laziness: before the "
        "ACK the client owns no usable address, so no unicast can be delivered to it.",
        "The transaction ID ties the conversation together. A client with several interfaces "
        "can be waiting on several DISCOVERs at once, distinguished only by this field.",
        "An OFFER reserves nothing. Two servers on one segment may offer the same address; "
        "the broadcast REQUEST is what makes exactly one of them commit.",
        "Leases expire. T1 renews with the original server, T2 rebinds with anyone, and "
        "expiry drops the address - which is why a device that sleeps through T1 and T2 can "
        "come back with a different address.",
        "DHCPv4 has no authentication. A rogue server can hand out a gateway address that "
        "routes traffic through the attacker; DHCP snooping on the switch is the usual "
        "defence, not anything in the protocol.",
    ],
)
