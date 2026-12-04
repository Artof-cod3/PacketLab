import unittest

from packetlab import checksum


class OnesSumTest(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(checksum.ones_sum(b""), 0)

    def test_pads_odd_length_with_a_zero_byte(self):
        self.assertEqual(
            checksum.ones_sum(b"\x00\x01\x02"),
            checksum.ones_sum(b"\x00\x01\x02\x00"),
        )

    def test_carry_folds_back(self):
        # 0xffff + 0x0002 = 0x10001 -> 0x0001 + 1 = 0x0002
        self.assertEqual(checksum.ones_sum(b"\xff\xff\x00\x02"), 0x0002)


class InternetChecksumTest(unittest.TestCase):
    def test_wikipedia_ipv4_header_example(self):
        """The canonical header from the IPv4 article sums to 0xb861.

        45 00 00 73 00 00 40 00 40 11 ?? ?? c0 a8 00 01 c0 a8 00 c7
        """
        header = bytes.fromhex(
            "450000730000400040110000c0a80001c0a800c7"
        )
        self.assertEqual(checksum.internet(header), 0xB861)

    def test_region_with_its_checksum_sums_to_ffff(self):
        data = b"\x12\x34\x56\x78\x9a\xbc"
        cs = checksum.internet(data)
        self.assertTrue(checksum.valid(data + cs.to_bytes(2, "big")))
        self.assertFalse(checksum.valid(data + b"\x00\x00"))


class PseudoHeaderTest(unittest.TestCase):
    def test_layout(self):
        src = bytes([192, 168, 1, 77])
        dst = bytes([192, 168, 1, 1])
        pseudo = checksum.pseudo_header(src, dst, checksum.TCP, 40)
        self.assertEqual(len(pseudo), 12)
        self.assertEqual(pseudo[:12], src + dst + b"\x00\x06\x00\x28")

    def test_transport_checksum_verifies_inside_the_segment(self):
        src = bytes([10, 0, 0, 1])
        dst = bytes([10, 0, 0, 2])
        segment = b"\x1f\x90\x00\x50" + bytes(16)
        cs = checksum.transport(segment, src, dst, checksum.UDP)
        finished = segment[:6] + cs.to_bytes(2, "big") + segment[8:]
        self.assertEqual(checksum.transport(finished, src, dst, checksum.UDP), 0)
