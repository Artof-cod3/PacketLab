import unittest

from packetlab import checksum, tcp, udp
from packetlab.bytes_ import ipv4 as ip

SRC, DST = ip("10.0.0.1"), ip("10.0.0.2")


class UdpTest(unittest.TestCase):
    def test_layout_and_checksum(self):
        segment = udp.build(5353, 53, b"hello", SRC, DST)
        self.assertEqual(segment[:4].hex(), "14e90035")
        self.assertEqual(segment[4:6], b"\x00\x0d")
        pseudo = checksum.pseudo_header(SRC, DST, checksum.UDP, len(segment))
        self.assertTrue(checksum.valid(pseudo + segment))

    def test_decode_reports_a_valid_checksum(self):
        segment = udp.build(1234, 443, b"payload", SRC, DST)
        layer, payload, offset = udp.decode(segment, SRC, DST)
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Source port"], "1234")
        self.assertEqual(values["Destination port"], "443")
        self.assertEqual(values["Length"], "15 bytes")
        self.assertIn("valid", values["Checksum"])
        self.assertEqual(payload, b"payload")
        self.assertEqual(offset, 8)

    def test_zero_checksum_means_not_computed(self):
        segment = udp.build(1, 2, b"x", SRC, DST)[:6] + b"\x00\x00" + b"x"
        layer, _payload, _offset = udp.decode(segment, SRC, DST)
        self.assertIn("not computed", {f.name: f.value for f in layer.fields}["Checksum"])

    def test_tampering_is_detected(self):
        segment = bytearray(udp.build(1, 2, b"hello", SRC, DST))
        segment[-1] ^= 0xFF
        layer, _payload, _offset = udp.decode(bytes(segment), SRC, DST)
        self.assertIn("INVALID", {f.name: f.value for f in layer.fields}["Checksum"])

    def test_truncated_header(self):
        with self.assertRaises(ValueError):
            udp.decode(b"\x00" * 4, SRC, DST)


class TcpTest(unittest.TestCase):
    OPTIONS = tcp.build_options([
        (tcp.OPT_MSS, b"\x05\xb4"),          # 1460
        (tcp.OPT_SACK_PERMITTED, b""),
        (tcp.OPT_WSCALE, b"\x07"),           # x128
        (tcp.OPT_TIMESTAMPS, bytes.fromhex("00000001" "00000000")),
    ])

    def test_options_are_padded_to_four_bytes(self):
        self.assertEqual(len(self.OPTIONS) % 4, 0)
        self.assertEqual(len(self.OPTIONS), 20)

    def test_nop_is_a_single_byte(self):
        encoded = tcp.build_options([(tcp.OPT_NOP, b""), (tcp.OPT_MSS, b"\x05\xb4")])
        self.assertEqual(encoded[:5], b"\x01\x02\x04\x05\xb4")
        self.assertEqual(len(encoded) % 4, 0)
        with self.assertRaises(ValueError):
            tcp.build_options([(tcp.OPT_NOP, b"\x00")])

    def test_unpadded_options_are_rejected(self):
        with self.assertRaises(ValueError):
            tcp.build(1, 2, 0, 0, tcp.SYN, options=b"\x02\x02\x05")

    def test_syn_layout(self):
        segment = tcp.build(49152, 443, 1000, 0, tcp.SYN, window=64240,
                            src_ip=SRC, dst_ip=DST, options=self.OPTIONS)
        self.assertEqual(segment[12], 10 << 4)  # 40-byte header
        self.assertEqual(segment[13] & 0x3F, tcp.SYN)
        self.assertEqual(segment[14:16], b"\xfa\xf0")

    def test_decode_flags_options_and_payload(self):
        segment = tcp.build(49152, 443, 1000, 0, tcp.SYN | tcp.ACK, src_ip=SRC, dst_ip=DST,
                            options=tcp.build_options([(tcp.OPT_MSS, b"\x05\xb4")]),
                            payload=b"hi")
        layer, payload, offset = tcp.decode(segment, SRC, DST)
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Flags"], "0x012 (SYN, ACK)")
        self.assertEqual(values["Sequence number"], "1000")
        self.assertEqual(values["Maximum segment size"], "1460 bytes")
        self.assertIn("valid", values["Checksum"])
        self.assertEqual(payload, b"hi")
        self.assertEqual(offset, 24)

    def test_all_option_kinds_decode(self):
        segment = tcp.build(1, 2, 0, 0, tcp.SYN, src_ip=SRC, dst_ip=DST, options=self.OPTIONS)
        layer, _payload, _offset = tcp.decode(segment, SRC, DST)
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Maximum segment size"], "1460 bytes")
        self.assertEqual(values["Window scale"], "shift 7 (window x128)")
        self.assertEqual(values["SACK permitted"], "yes")
        self.assertEqual(values["Timestamps"], "tsval 1, tsecr 0")

    def test_tampering_is_detected(self):
        segment = bytearray(tcp.build(1, 2, 5, 0, tcp.ACK, src_ip=SRC, dst_ip=DST))
        segment[4] ^= 0xFF
        layer, _payload, _offset = tcp.decode(bytes(segment), SRC, DST)
        self.assertIn("INVALID", {f.name: f.value for f in layer.fields}["Checksum"])
