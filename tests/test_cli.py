import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from packetlab import pcap
from packetlab.cli import main


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ListTest(unittest.TestCase):
    def test_lists_the_arp_scenario(self):
        code, out, _err = run(["list"])
        self.assertEqual(code, 0)
        self.assertIn("arp", out)
        self.assertIn("MAC address", out)


class ShowTest(unittest.TestCase):
    def test_text_walkthrough_contains_the_exchange(self):
        code, out, _err = run(["show", "arp"])
        self.assertEqual(code, 0)
        self.assertIn("Who has 192.168.1.1? Tell 192.168.1.77.", out)
        self.assertIn("b8:27:eb:11:22:33", out)
        self.assertIn("Ethernet padding", out)
        self.assertIn("0000", out)  # hexdump offset column

    def test_no_hex_hides_the_dump(self):
        _code, out, _err = run(["show", "arp", "--no-hex"])
        self.assertIn("Ethernet II", out)
        self.assertNotIn("|", out)

    def test_json_is_the_viewer_payload(self):
        code, out, _err = run(["show", "arp", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["steps"][0]["layers"][0]["name"], "Ethernet II")

    def test_unknown_scenario_exits_two(self):
        code, out, err = run(["show", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("unknown scenario", err)
        self.assertEqual(out, "")


class PcapTest(unittest.TestCase):
    def test_writes_a_readable_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "arp.pcap"
            code, out, _err = run(["pcap", "arp", "-o", str(target)])
            self.assertEqual(code, 0)
            self.assertIn("2 frames", out)
            self.assertEqual(len(pcap.read_file(target)), 2)


if __name__ == "__main__":
    unittest.main()
