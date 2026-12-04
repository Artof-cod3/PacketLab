"""Turn raw frame bytes into the layer tree the UI and CLI render.

This is the only place that knows the order of encapsulation, and it derives
everything from the bytes: ethertype picks the next decoder, the IP protocol
field picks the one after that, and DHCP is recognised by its ports. Nothing is
taken from the scenario that built the frame.
"""

from __future__ import annotations

import struct

from . import arp, dhcp, eth, ipv4, tcp, udp
from .model import Layer


def decode(raw: bytes) -> list[Layer]:
    layers: list[Layer] = []
    eth_layer, ethertype, payload = eth.decode(raw)
    layers.append(eth_layer)
    end = eth.HEADER

    if ethertype == eth.ARP:
        layers.append(arp.decode(payload, base=eth.HEADER))
        end = eth.HEADER + arp.LENGTH

    elif ethertype == eth.IPV4:
        ip_layer, info, inner, inner_off = ipv4.decode(payload, base=eth.HEADER)
        layers.append(ip_layer)
        end = inner_off + len(inner)
        proto = info["protocol"]

        fragmented = info["frag_offset"] > 0 or bool(info["flags"] & ipv4.FLAG_MF)
        if fragmented:
            ip_layer.note = (
                "This is one fragment, not a whole datagram. Only the first fragment "
                "contains a transport header, and no fragment is interpreted until the "
                "destination reassembles all of them by identification number."
            )

        elif proto == ipv4.TCP:
            tcp_layer, tcp_payload, tcp_off = tcp.decode(
                inner, info["src"], info["dst"], base=inner_off)
            layers.append(tcp_layer)
            end = tcp_off + len(tcp_payload)

        elif proto == ipv4.UDP:
            udp_layer, udp_payload, udp_off = udp.decode(
                inner, info["src"], info["dst"], base=inner_off)
            layers.append(udp_layer)
            end = udp_off + len(udp_payload)
            src_port, dst_port = struct.unpack("!HH", inner[:4])
            if {src_port, dst_port} & {67, 68}:
                try:
                    layers.append(dhcp.decode(udp_payload, base=udp_off))
                except ValueError as exc:
                    udp_layer.note = f"payload is not DHCP: {exc}"
    else:
        eth_layer.note = f"payload 0x{ethertype:04x} is not decoded by this tool"

    if end < len(raw):
        trailing = raw[end:]
        if any(trailing):
            layers.append(Layer("Trailing bytes", end, len(trailing),
                                note="captured bytes that belong to no decoded layer"))
        else:
            layers.append(Layer(
                "Ethernet padding", end, len(trailing),
                note="zeros added to reach the 60-byte minimum; the NIC appends the 4-byte FCS after this"))
    return layers
