"""NAT in one packet: the same request captured inside and outside the router.

Nothing in the payload changes. What changes is the source address, the source
port, and both checksums that cover them - which is why NAT is a rewrite, not a
forward.
"""

from __future__ import annotations

from .. import eth
from .. import ipv4 as ipv4_proto
from .. import tcp
from ..bytes_ import ipv4, mac
from ..scenario import Actor, Scenario, Step

YOU = Actor("you", "Your laptop", "192.168.1.77:49152")
ROUTER = Actor("router", "Home router", "192.168.1.1 inside / 203.0.113.7 outside")
SERVER = Actor("web", "Web server", "198.51.100.20:80")

_YOU_MAC = mac("00:1a:2b:3c:4d:5e")
_ROUTER_LAN_MAC = mac("b8:27:eb:11:22:33")
_ROUTER_WAN_MAC = mac("00:50:56:c0:00:08")
_ISP_MAC = mac("00:50:56:ff:00:01")

_YOU_IP = ipv4("192.168.1.77")
_WAN_IP = ipv4("203.0.113.7")
_SERVER_IP = ipv4("198.51.100.20")

PRIVATE_PORT = 49152
PUBLIC_PORT = 62000
IDENT = 0x1C40

REQUEST = (b"GET /status HTTP/1.1\r\nHost: 198.51.100.20\r\n"
           b"Connection: close\r\n\r\n")
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _frame(src_ip: bytes, dst_ip: bytes, segment: bytes,
           src_mac: bytes, dst_mac: bytes) -> bytes:
    packet = ipv4_proto.build(src_ip, dst_ip, ipv4_proto.TCP, segment,
                              ident=IDENT, flags=ipv4_proto.FLAG_DF)
    return eth.build(dst_mac, src_mac, eth.IPV4, packet)


def inside_request() -> bytes:
    segment = tcp.build(PRIVATE_PORT, 80, 1000, 9000, tcp.PSH | tcp.ACK,
                        window=64240, payload=REQUEST,
                        src_ip=_YOU_IP, dst_ip=_SERVER_IP)
    return _frame(_YOU_IP, _SERVER_IP, segment, _YOU_MAC, _ROUTER_LAN_MAC)


def outside_request() -> bytes:
    segment = tcp.build(PUBLIC_PORT, 80, 1000, 9000, tcp.PSH | tcp.ACK,
                        window=64240, payload=REQUEST,
                        src_ip=_WAN_IP, dst_ip=_SERVER_IP)
    return _frame(_WAN_IP, _SERVER_IP, segment, _ROUTER_WAN_MAC, _ISP_MAC)


def outside_reply() -> bytes:
    segment = tcp.build(80, PUBLIC_PORT, 9000, 1000 + len(REQUEST),
                        tcp.PSH | tcp.ACK, window=65000, payload=RESPONSE,
                        src_ip=_SERVER_IP, dst_ip=_WAN_IP)
    return _frame(_SERVER_IP, _WAN_IP, segment, _ISP_MAC, _ROUTER_WAN_MAC)


def inside_reply() -> bytes:
    segment = tcp.build(80, PRIVATE_PORT, 9000, 1000 + len(REQUEST),
                        tcp.PSH | tcp.ACK, window=65000, payload=RESPONSE,
                        src_ip=_SERVER_IP, dst_ip=_YOU_IP)
    return _frame(_SERVER_IP, _YOU_IP, segment, _ROUTER_LAN_MAC, _YOU_MAC)


SCENARIO = Scenario(
    id="nat",
    title="NAT: one connection, two versions of every packet",
    summary=(
        "Your laptop talks to a web server from 192.168.1.77:49152. The router's outside "
        "address is 203.0.113.7, and the server never learns the inside address. These four "
        "frames are the same two messages captured on both sides of the rewrite."
    ),
    actors=[YOU, ROUTER, SERVER],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="router",
            label="GET /status, from 192.168.1.77:49152.",
            note=(
                "Inside the LAN, this is an ordinary segment: source 192.168.1.77:49152, "
                "destination 198.51.100.20:80, destination MAC the router's LAN interface. "
                "Nothing here says 203.0.113.7 - the laptop may not even know that address. "
                "DF is set, promising the packet fits the path's MTU."
            ),
            raw=inside_request(),
        ),
        Step(
            t=0.000241,
            src="router",
            dst="web",
            label="GET /status, from 203.0.113.7:62000.",
            note=(
                "The router rewrites the source address and source port, then forwards. Ports "
                "are remapped because several inside hosts may use port 49152 at once; the "
                "router keeps a table entry (TCP, 192.168.1.77:49152 <-> 203.0.113.7:62000) "
                "that will route the reply back. Compare the payloads: identical. Compare the "
                "checksums: the IP header checksum changed because the address did, and the TCP "
                "checksum changed too because its pseudo-header includes the address - a "
                "frequently forgotten dependency."
            ),
            raw=outside_request(),
        ),
        Step(
            t=0.031872,
            src="web",
            dst="router",
            label="200 OK, addressed to 203.0.113.7:62000.",
            note=(
                "The server's acknowledgment number is 1000 + the length of the request: TCP "
                "counts bytes, not packets, and the router's rewrite left the sequence space "
                "alone. The server has no idea a laptop exists; it is answering a host at the "
                "router's address."
            ),
            raw=outside_reply(),
        ),
        Step(
            t=0.032105,
            src="router",
            dst="you",
            label="200 OK, addressed to 192.168.1.77:49152.",
            note=(
                "The router looks up the destination port 62000, finds the table entry, and "
                "rewrites the reply back. This is why an unsolicited inbound connection fails: "
                "with no table entry, there is no inside host to translate to. Port forwarding "
                "is nothing more than a permanent table entry."
            ),
            raw=inside_reply(),
        ),
    ],
    hints=[
        "The translation is keyed by protocol and outside address:port, not by the inside "
        "host. Two inside machines can share one public address only because the port differs.",
        "Both checksums had to be recomputed: the IP header checksum covers the addresses, and "
        "the TCP checksum covers a pseudo-header containing them. This is the most common "
        "place a hand-written NAT breaks.",
        "The payload never changes. That is why protocols that embed addresses in their "
        "payload - FTP, SIP, some games - need an application-level gateway to NAT correctly.",
        "DF is set here, so if the path MTU were smaller than 1500 the router would have to "
        "send ICMP 'fragmentation needed' rather than fragment. NAT devices often rewrite the "
        "MSS option instead to avoid exactly that.",
        "NAT is not a firewall, though it resembles one: it hides inbound reachability as a "
        "side effect of being stateful, not by policy.",
    ],
)
