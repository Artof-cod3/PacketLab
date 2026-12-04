import struct
import tempfile
import unittest
from pathlib import Path

from packetlab import pcap

FRAMES = [
    (1767225600.000412, b"A" * 60),
    (1767225600.500001, b"B" * 60),
]


class WriteReadTest(unittest.TestCase):
    def test_global_header(self):
        raw = pcap.build([])
        self.assertEqual(len(raw), 24)
        magic, major, minor, tz, sig, snaplen, linktype = pcap._BE.unpack(raw)
        self.assertEqual((magic, major, minor, tz, sig), (pcap.MAGIC, 2, 4, 0, 0))
        self.assertEqual((snaplen, linktype), (65535, 1))

    def test_round_trip(self):
        records = pcap.read(pcap.build(FRAMES))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].data, b"A" * 60)
        self.assertAlmostEqual(records[0].ts, FRAMES[0][0], places=6)
        self.assertAlmostEqual(records[1].ts, FRAMES[1][0], places=6)

    def test_carries_usec_not_milliseconds(self):
        records = pcap.read(pcap.build(FRAMES))
        self.assertEqual(round(records[0].ts % 1, 6), 0.000412)

    def test_empty_capture_reads_back_empty(self):
        self.assertEqual(pcap.read(pcap.build([])), [])

    def test_bad_magic(self):
        with self.assertRaises(ValueError):
            pcap.read(bytes(24))

    def test_truncated_record_is_dropped(self):
        raw = pcap.build(FRAMES[:1])[:-10]
        self.assertEqual(pcap.read(raw), [])

    def test_reads_little_endian_files(self):
        header = struct.pack("<IHHiIII", pcap.MAGIC, 2, 4, 0, 0, 65535, 1)
        record = struct.pack("<IIII", 1767225600, 999, 4, 4) + b"abcd"
        records = pcap.read(header + record)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].data, b"abcd")
        self.assertAlmostEqual(records[0].ts, 1767225600.000999, places=6)

    def test_write_to_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pcap.write(Path(tmp) / "nested" / "cap.pcap", FRAMES)
            self.assertTrue(path.is_file())
            self.assertEqual(len(pcap.read_file(path)), 2)


class TimestampTest(unittest.TestCase):
    def test_usec_overflow_rolls_into_seconds(self):
        raw = pcap.build([(100.9999996, b"x")])
        record = pcap.read(raw)[0]
        self.assertEqual(int(record.ts), 101)
        self.assertAlmostEqual(record.ts, 101.0, places=5)
