"""TCP opening and closing: the frames that bracket every connection.

Sequence numbers here are absolute, as they are on the wire. The notes explain
what a relative view would hide, and the teardown shows why the side that
closes first is the one that has to wait.
"""

from __future__ import annotations

import struct

from .. import eth
from .. import ipv4 as ipv4_proto
from .. import tcp
from ..bytes_ import ipv4, mac
from ..scenario import Actor, Scenario, Step

YOU = Actor("you", "Your laptop", "192.168.1.77:49152 / 00:1a:2b:3c:4d:5e")
SERVER = Actor("web", "Web server", "203.0.113.10:443")
GATEWAY = Actor("gw", "Router (on the wire)", "b8:27:eb:11:22:33")

_YOU_MAC = mac("00:1a:2b:3c:4d:5e")
_GW_MAC = mac("b8:27:eb:11:22:33")
_YOU_IP = ipv4("192.168.1.77")
_SERVER_IP = ipv4("203.0.113.10")

# RFC 6528 says an ISN is a hash of the four-tuple and a secret, not a counter.
ISN_C = 0xD2F1A9C0
ISN_S = 0x6A3C1B7E

MSS = 1460
_TS_C = 4123456
_TS_S = 998877


def _options(mss: int, tsval: int, tsecr: int) -> bytes:
    return tcp.build_options([
        (tcp.OPT_MSS, struct.pack("!H", mss)),
        (tcp.OPT_SACK_PERMITTED, b""),
        (tcp.OPT_NOP, b""),
        (tcp.OPT_NOP, b""),
        (tcp.OPT_TIMESTAMPS, struct.pack("!II", tsval, tsecr)),
        (tcp.OPT_NOP, b""),
        (tcp.OPT_NOP, b""),
        (tcp.OPT_WSCALE, b"\x07"),
    ])


def _client_to_server(segment: bytes, ident: int) -> bytes:
    packet = ipv4_proto.build(_YOU_IP, _SERVER_IP, ipv4_proto.TCP, segment, ident=ident)
    return eth.build(_GW_MAC, _YOU_MAC, eth.IPV4, packet)


def _server_to_client(segment: bytes, ident: int) -> bytes:
    packet = ipv4_proto.build(_SERVER_IP, _YOU_IP, ipv4_proto.TCP, segment, ident=ident)
    return eth.build(_YOU_MAC, _GW_MAC, eth.IPV4, packet)


def syn_frame() -> bytes:
    segment = tcp.build(49152, 443, ISN_C, 0, tcp.SYN, window=64240,
                        src_ip=_YOU_IP, dst_ip=_SERVER_IP,
                        options=_options(MSS, _TS_C, 0))
    return _client_to_server(segment, 0x2A01)


def syn_ack_frame() -> bytes:
    segment = tcp.build(443, 49152, ISN_S, ISN_C + 1, tcp.SYN | tcp.ACK, window=65160,
                        src_ip=_SERVER_IP, dst_ip=_YOU_IP,
                        options=_options(1440, _TS_S, _TS_C))
    return _server_to_client(segment, 0x77C4)


def ack_frame() -> bytes:
    segment = tcp.build(49152, 443, ISN_C + 1, ISN_S + 1, tcp.ACK, window=502,
                        src_ip=_YOU_IP, dst_ip=_SERVER_IP,
                        options=tcp.build_options([(tcp.OPT_TIMESTAMPS,
                                                    struct.pack("!II", _TS_C + 1, _TS_S))]))
    return _client_to_server(segment, 0x2A02)


SCENARIO = Scenario(
    id="tcp-handshake",
    title="TCP handshake: three frames, two sequence numbers, one agreement",
    summary=(
        "A browser opens https://203.0.113.10 from port 49152. Before a single byte of the "
        "request moves, both sides must agree on four things: each other's sequence number, "
        "the MSS, the window scale, and the timestamps used to measure delay."
    ),
    actors=[YOU, SERVER, GATEWAY],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="web",
            label=f"SYN, seq={ISN_C}: I want to talk, my first byte is this one.",
            note=(
                "The sequence number is random-looking on purpose. RFC 6528 derives it from a "
                "hash of source, destination, ports and a secret, so an off-path attacker "
                "cannot guess a valid number and inject data. The SYN carries options: MSS "
                "1460 (my interface MTU minus IP and TCP headers), SACK permitted, timestamps, "
                "and window scale 7. The window, 64240, is meaningless until that scale is "
                "accepted - with scale 7 it really means 64240 x 128."
            ),
            raw=syn_frame(),
        ),
        Step(
            t=0.062471,
            src="web",
            dst="you",
            label=f"SYN, ACK, seq={ISN_S} ack={ISN_C + 1}: accepted.",
            note=(
                "The server chooses its own ISN and acknowledges the client's SYN by adding "
                "one. That +1 is not politeness: FIN and SYN consume a sequence number even "
                "though they carry no data, which is why the next frame's sequence number is "
                "ISN+1 rather than ISN. Its own MSS is 1440, smaller than the client's, so on "
                "this connection the client must not send more than 1440 bytes of payload in "
                "one segment."
            ),
            raw=syn_ack_frame(),
        ),
        Step(
            t=0.062902,
            src="you",
            dst="web",
            label=f"ACK, seq={ISN_C + 1} ack={ISN_S + 1}: connected.",
            note=(
                "This frame carries no data, but it is not ceremonial. Until it arrives the "
                "server does not know the client received the SYN-ACK, so the server's side of "
                "the connection is only half-open. It also confirms the client understood the "
                "options: from now on the client's timestamp echoes the server's, which is how "
                "each side computes round-trip time without a separate probe."
            ),
            raw=ack_frame(),
        ),
    ],
    hints=[
        "On the wire you see absolute sequence numbers. Tools show relative ones (starting "
        "at 1) because absolute numbers jump around and hide the arithmetic; here the "
        "arithmetic is the lesson.",
        "MSS is a promise about payload, not frame size: 1460 + 20 IP + 20 TCP = the 1500-byte "
        "MTU that Ethernet allows.",
        "The Ethernet addresses never mention 203.0.113.10. The client sends to the gateway's "
        "MAC and lets IP routing decide the rest; that independence is what ARP bridges.",
        "Both frames are captured on the client's segment, so the inbound frame's Ethernet "
        "source is the router, while its IP source is the server two hops away.",
        "Window scaling only exists because 16 bits cannot describe a window on a fast, "
        "high-latency path; without option 3 the maximum is 65535 bytes and throughput caps "
        "at window / RTT.",
    ],
)

# ------------------------------------------------------------------ teardown

SEQ_C = ISN_C + 2_400_001
SEQ_S = ISN_S + 1_800_001


def fin_frame() -> bytes:
    segment = tcp.build(49152, 443, SEQ_C, SEQ_S, tcp.FIN | tcp.ACK, window=501,
                        src_ip=_YOU_IP, dst_ip=_SERVER_IP)
    return _client_to_server(segment, 0x2B10)


def fin_ack_frame() -> bytes:
    segment = tcp.build(443, 49152, SEQ_S, SEQ_C + 1, tcp.ACK, window=65000,
                        src_ip=_SERVER_IP, dst_ip=_YOU_IP)
    return _server_to_client(segment, 0x78D0)


def server_fin_frame() -> bytes:
    segment = tcp.build(443, 49152, SEQ_S, SEQ_C + 1, tcp.FIN | tcp.ACK, window=65000,
                        src_ip=_SERVER_IP, dst_ip=_YOU_IP)
    return _server_to_client(segment, 0x78D1)


def last_ack_frame() -> bytes:
    segment = tcp.build(49152, 443, SEQ_C + 1, SEQ_S + 1, tcp.ACK, window=501,
                        src_ip=_YOU_IP, dst_ip=_SERVER_IP)
    return _client_to_server(segment, 0x2B11)


TEARDOWN = Scenario(
    id="tcp-teardown",
    title="TCP teardown: four frames, and a six-minute wait",
    summary=(
        "Closing is not one message but two independent half-closes, because each direction "
        "shuts down separately. Watch the acknowledgments: every FIN, like every SYN, costs "
        "exactly one sequence number."
    ),
    actors=[YOU, SERVER, GATEWAY],
    steps=[
        Step(
            t=0.0,
            src="you",
            dst="web",
            label="FIN, ACK: I have finished sending.",
            note=(
                "The client has sent its last byte and sets FIN. It can still receive - the "
                "connection is half-closed, not gone - which is why a server may keep streaming "
                "a response after the client half-closes."
            ),
            raw=fin_frame(),
        ),
        Step(
            t=0.041207,
            src="web",
            dst="you",
            label="ACK: understood, nothing more from you.",
            note=(
                "The server acknowledges the FIN by adding one to the sequence number it has "
                "received. Note this ACK and the next FIN are separate frames: an application "
                "often acknowledges the close before it has finished flushing its own output, "
                "and the two can be merged only if nothing is left to send."
            ),
            raw=fin_ack_frame(),
        ),
        Step(
            t=0.041615,
            src="web",
            dst="you",
            label="FIN, ACK: and I am finished too.",
            note=(
                "Now the server closes its direction. Both sides have sent FIN and had it "
                "acknowledged, so the connection is fully closed, but the client's socket is "
                "not free yet."
            ),
            raw=server_fin_frame(),
        ),
        Step(
            t=0.041682,
            src="you",
            dst="web",
            label="ACK: your FIN is acknowledged. Waiting two maximum segment lifetimes.",
            note=(
                "The client enters TIME_WAIT for twice the maximum segment lifetime (60 seconds "
                "on Linux and Windows). The reason is not sentiment: if this last ACK is lost, "
                "the server will retransmit its FIN, and only a socket that still remembers the "
                "connection can answer it. The wait also prevents a new connection on the same "
                "port pair from receiving a stray old segment."
            ),
            raw=last_ack_frame(),
        ),
    ],
    hints=[
        "Either side can close first; the one that does becomes the TIME_WAIT holder, which is "
        "why servers with many short connections can exhaust ephemeral ports while clients "
        "sit in TIME_WAIT.",
        "FIN consumes a sequence number just as SYN does, but carries no data: the byte count "
        "in the sequence space and the payload length are different things.",
        "The server's ACK of the FIN and its own FIN are two frames here because the "
        "application had not finished; in a quiet close they collapse into one FIN, ACK.",
        "RST would end this instantly with no TIME_WAIT - which is what a firewall injecting "
        "resets does, and why some applications see 'connection reset by peer' instead of a "
        "clean close.",
    ],
)
