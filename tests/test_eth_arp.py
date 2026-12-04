import unittest

from packetlab import arp, eth
from packetlab.bytes_ import mac

YOU = mac("00:1a:2b:3c:4d:5e")
GW = mac("b8:27:eb:11:22:33")
BCAST = mac("ff:ff:ff:ff:ff:ff")
ZERO = mac("00:00:00:00:00:00")
IP_YOU = bytes([192, 168, 1, 77])
IP_GW = bytes([192, 168, 1, 1])


def request_frame() -> bytes:
    body = arp.Arp(arp.REQUEST, YOU, IP_YOU, ZERO, IP_GW).encode()
    return eth.build(BCAST, YOU, eth.ARP, body)


def reply_frame() -> bytes:
    body = arp.Arp(arp.REPLY, GW, IP_GW, YOU, IP_YOU).encode()
    return eth.build(YOU, GW, eth.ARP, body)


class EthernetTest(unittest.TestCase):
    def test_header_layout(self):
        frame = eth.build(YOU, GW, eth.IPV4, b"\xde\xad")
        self.assertEqual(frame[:6], YOU)
        self.assertEqual(frame[6:12], GW)
        self.assertEqual(frame[12:14], b"\x08\x00")
        self.assertEqual(frame[14:], b"\xde\xad" + bytes(44))

    def test_padding_to_sixty(self):
        self.assertEqual(len(request_frame()), 60)
        self.assertEqual(len(request_frame().rstrip(b"\x00")), 42)

    def test_padding_can_be_disabled(self):
        frame = eth.build(BCAST, YOU, eth.ARP, bytes(28), pad=False)
        self.assertEqual(len(frame), 42)

    def test_decode_keeps_offsets(self):
        layer, ethertype, payload = eth.decode(request_frame())
        self.assertEqual(ethertype, eth.ARP)
        self.assertEqual(len(payload), 46)  # 28 ARP + 18 padding
        self.assertEqual((layer.name, layer.offset, layer.length), ("Ethernet II", 0, 60))
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Destination"], "ff:ff:ff:ff:ff:ff")
        self.assertEqual(values["Type"], "ARP (0x0806)")

    def test_short_frame_is_rejected(self):
        with self.assertRaises(ValueError):
            eth.decode(b"\x00" * 10)


class ArpTest(unittest.TestCase):
    def test_request_payload_is_28_bytes(self):
        body = arp.Arp(arp.REQUEST, YOU, IP_YOU, ZERO, IP_GW).encode()
        self.assertEqual(len(body), arp.LENGTH)
        self.assertEqual(body[:8], bytes.fromhex("0001080006040001"))

    def test_reply_payload_field_order(self):
        body = arp.Arp(arp.REPLY, GW, IP_GW, YOU, IP_YOU).encode()
        layer = arp.decode(body)
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Opcode"], "reply (2)")
        self.assertEqual(values["Sender MAC"], "b8:27:eb:11:22:33")
        self.assertEqual(values["Sender IP"], "192.168.1.1")
        self.assertEqual(values["Target IP"], "192.168.1.77")

    def test_decode_offsets_are_absolute(self):
        layer = arp.decode(request_frame()[14:], base=14)
        offsets = {f.name: f.offset for f in layer.fields}
        self.assertEqual(offsets["Sender MAC"], 22)
        self.assertEqual(offsets["Target IP"], 38)

    def test_round_trip(self):
        body = arp.Arp(arp.REPLY, GW, IP_GW, YOU, IP_YOU).encode()
        layer = arp.decode(body)
        self.assertEqual(layer.fields[5].size, 6)
        self.assertEqual(body[8:14], GW)

    def test_truncated_payload_is_rejected(self):
        with self.assertRaises(ValueError):
            arp.decode(bytes(20))
