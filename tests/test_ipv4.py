import unittest

from packetlab import ipv4
from packetlab.bytes_ import ipv4 as ip

SRC = ip("192.168.0.1")
DST = ip("192.168.0.199")


class BuildTest(unittest.TestCase):
    def test_reproduces_the_canonical_header(self):
        """Same header as the Wikipedia example: 0xb861 checksum."""
        header = ipv4.build(SRC, DST, ipv4.UDP, bytes(95), ttl=64, flags=ipv4.FLAG_DF)
        self.assertEqual(header[:20].hex(), "45000073000040004011b861c0a80001c0a800c7")

    def test_total_length_defaults_to_header_plus_payload(self):
        packet = ipv4.build(SRC, DST, ipv4.TCP, bytes(20))
        self.assertEqual(packet[2:4], b"\x00\x28")

    def test_ttl_and_protocol_are_placed(self):
        packet = ipv4.build(SRC, DST, ipv4.UDP, b"", ttl=1)
        self.assertEqual(packet[8], 1)
        self.assertEqual(packet[9], 17)

    def test_fragment_offset_is_in_eight_byte_units(self):
        packet = ipv4.build(SRC, DST, ipv4.UDP, bytes(8), flags=ipv4.FLAG_MF, frag_offset=185)
        self.assertEqual(packet[6:8], bytes.fromhex("20b9"))  # MF + 185


class DecodeTest(unittest.TestCase):
    def test_fields_and_offsets(self):
        packet = ipv4.build(SRC, DST, ipv4.UDP, b"abc")
        layer, info, payload, offset = ipv4.decode(packet)
        self.assertEqual(payload, b"abc")
        self.assertEqual(offset, 20)
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Source"], "192.168.0.1")
        self.assertEqual(values["Destination"], "192.168.0.199")
        self.assertEqual(values["Protocol"], "UDP (17)")
        self.assertEqual(values["Time to live"], "64")
        self.assertIn("valid", values["Header checksum"])
        offsets = {f.name: f.offset for f in layer.fields}
        self.assertEqual(offsets["Source"], 12)
        self.assertEqual(offsets["Header checksum"], 10)

    def test_base_offset_shifts_every_field(self):
        packet = ipv4.build(SRC, DST, ipv4.UDP, b"abc")
        layer, _info, _payload, offset = ipv4.decode(packet, base=14)
        self.assertEqual(layer.offset, 14)
        self.assertEqual(layer.fields[0].offset, 14)
        self.assertEqual(offset, 34)

    def test_detects_a_broken_checksum(self):
        packet = bytearray(ipv4.build(SRC, DST, ipv4.UDP, b"abc"))
        packet[10] ^= 0xFF
        layer, _info, _payload, _offset = ipv4.decode(bytes(packet))
        self.assertIn("INVALID", {f.name: f.value for f in layer.fields}["Header checksum"])

    def test_truncated_total_length_is_flagged(self):
        packet = ipv4.build(SRC, DST, ipv4.UDP, bytes(100))
        layer, info, payload, _offset = ipv4.decode(packet[:60])
        self.assertIn("truncated", layer.note.lower())
        self.assertEqual(len(payload), 40)
        self.assertEqual(info["total_length"], 120)

    def test_not_ipv4(self):
        with self.assertRaises(ValueError):
            ipv4.decode(bytes([0x60]) + bytes(40))
