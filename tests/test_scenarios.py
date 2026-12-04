import unittest

from packetlab import pcap, scenarios
from packetlab.scenario import BASE_TS


class RegistryTest(unittest.TestCase):
    def test_known_ids(self):
        self.assertIn("arp", scenarios.SCENARIOS)

    def test_unknown_id_names_the_alternatives(self):
        with self.assertRaises(KeyError) as caught:
            scenarios.get("nope")
        self.assertIn("unknown scenario", caught.exception.args[0])
        self.assertIn("arp", caught.exception.args[0])


class ArpScenarioTest(unittest.TestCase):
    def setUp(self):
        self.scen = scenarios.get("arp")

    def test_shape(self):
        self.assertEqual(self.scen.id, "arp")
        self.assertEqual([a.id for a in self.scen.actors], ["you", "gw"])
        self.assertEqual(len(self.scen.steps), 2)
        self.assertTrue(self.scen.hints)

    def test_frames_are_padded_to_sixty(self):
        frames = self.scen.frames()
        self.assertEqual([len(raw) for _ts, raw in frames], [60, 60])

    def test_timestamps_start_at_the_fixed_epoch(self):
        frames = self.scen.frames()
        self.assertEqual(frames[0][0], BASE_TS)
        self.assertGreater(frames[1][0], frames[0][0])

    def test_capture_round_trip(self):
        records = pcap.read(self.scen.capture())
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].data, self.scen.steps[0].raw)

    def test_json_matches_the_bytes(self):
        payload = self.scen.to_dict()
        self.assertEqual(payload["id"], "arp")
        self.assertEqual(payload["duration"], 0.000412)
        first, second = payload["steps"]
        self.assertEqual(first["dst"], "broadcast")
        self.assertEqual(len(first["hex"]), 60 * 3 - 1)
        self.assertEqual([layer["name"] for layer in first["layers"]],
                         ["Ethernet II", "Address Resolution Protocol", "Ethernet padding"])
        self.assertEqual(second["layers"][1]["fields"][4]["value"], "reply (2)")
        for layer in first["layers"]:
            for field in layer["fields"]:
                self.assertLessEqual(field["offset"] + field["size"],
                                     layer["offset"] + layer["length"])

    def test_actor_lookup(self):
        self.assertEqual(self.scen.actor("gw").name, "Router (gateway)")
        with self.assertRaises(KeyError):
            self.scen.actor("nobody")


if __name__ == "__main__":
    unittest.main()
