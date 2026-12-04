import unittest

from packetlab import ipv4 as ipv4_proto
from packetlab import pcap, scenarios, tcp, udp
from packetlab.decode import decode
from packetlab.scenario import BASE_TS


def _layers(step):
    return decode(step.raw)


def _field(layer, prefix):
    for field in layer.fields:
        if field.name.startswith(prefix):
            return field
    raise AssertionError(f"no field starting with {prefix!r} in {layer.name}")


class RegistryTest(unittest.TestCase):
    def test_known_ids(self):
        self.assertIn("arp", scenarios.SCENARIOS)
        self.assertIn("dhcp", scenarios.SCENARIOS)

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


class DhcpScenarioTest(unittest.TestCase):
    def setUp(self):
        self.scen = scenarios.get("dhcp")

    def test_shape(self):
        self.assertEqual(self.scen.id, "dhcp")
        self.assertEqual([a.id for a in self.scen.actors], ["you", "dhcp"])
        self.assertEqual(len(self.scen.steps), 4)
        self.assertEqual(self.scen.duration, 0.0092)

    def test_message_sequence(self):
        names = []
        for step in self.scen.steps:
            dhcp = [layer for layer in _layers(step) if layer.name.startswith("Dynamic")][0]
            names.append(_field(dhcp, "Option 53").value)
        self.assertEqual(names, ["DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPACK"])

    def test_every_frame_is_broadcast(self):
        for step in self.scen.steps:
            eth, ip = _layers(step)[:2]
            self.assertEqual(_field(eth, "Destination").value, "ff:ff:ff:ff:ff:ff")
            self.assertEqual(_field(ip, "Destination").value, "255.255.255.255")

    def test_client_fields_until_the_ack(self):
        for step in self.scen.steps[:3]:
            dhcp = [layer for layer in _layers(step) if layer.name.startswith("Dynamic")][0]
            self.assertEqual(_field(dhcp, "Client IP").value, "0.0.0.0")
        ack = [layer for layer in _layers(self.scen.steps[3]) if layer.name.startswith("Dynamic")][0]
        self.assertEqual(_field(ack, "Your IP").value, "192.168.1.77")
        self.assertEqual(_field(ack, "Server IP").value, "192.168.1.1")

    def test_single_transaction(self):
        xids = set()
        for step in self.scen.steps:
            dhcp = [layer for layer in _layers(step) if layer.name.startswith("Dynamic")][0]
            xids.add(_field(dhcp, "Transaction ID").value)
        self.assertEqual(xids, {"0x3d1e2f40"})

    def test_lease_and_timers_agree(self):
        ack = [layer for layer in _layers(self.scen.steps[3]) if layer.name.startswith("Dynamic")][0]
        self.assertEqual(_field(ack, "Option 51").value, "86400 s (24 h)")
        self.assertEqual(_field(ack, "Option 58").value, "43200 s (12 h 0 min)")
        self.assertEqual(_field(ack, "Option 59").value, "75600 s (21 h 0 min)")

    def test_capture_round_trip(self):
        records = pcap.read(self.scen.capture())
        self.assertEqual([record.data for record in records],
                         [step.raw for step in self.scen.steps])


class TcpScenarioTest(unittest.TestCase):
    def setUp(self):
        self.handshake = scenarios.get("tcp-handshake")
        self.teardown = scenarios.get("tcp-teardown")

    @staticmethod
    def _tcp(step):
        return [layer for layer in _layers(step)
                if layer.name == "Transmission Control Protocol"][0]

    def test_handshake_shape(self):
        self.assertEqual([a.id for a in self.handshake.actors], ["you", "web", "gw"])
        self.assertEqual(len(self.handshake.steps), 3)
        self.assertEqual(self.handshake.duration, 0.062902)

    def test_handshake_flags(self):
        self.assertEqual([_field(self._tcp(step), "Flags").value for step in self.handshake.steps],
                         ["0x002 (SYN)", "0x012 (SYN, ACK)", "0x010 (ACK)"])

    def test_sequence_numbers_advance_by_one_per_syn(self):
        syn, syn_ack, ack = (self._tcp(step) for step in self.handshake.steps)
        isn_c = int(_field(syn, "Sequence number").value)
        isn_s = int(_field(syn_ack, "Sequence number").value)
        self.assertEqual(int(_field(syn_ack, "Acknowledgment number").value), isn_c + 1)
        self.assertEqual(int(_field(ack, "Sequence number").value), isn_c + 1)
        self.assertEqual(int(_field(ack, "Acknowledgment number").value), isn_s + 1)

    def test_options_are_symmetric_and_smaller_mss_wins(self):
        syn, syn_ack, _ack = (self._tcp(step) for step in self.handshake.steps)
        self.assertEqual(_field(syn, "Maximum segment size").value, "1460 bytes")
        self.assertEqual(_field(syn_ack, "Maximum segment size").value, "1440 bytes")
        for layer in (syn, syn_ack):
            self.assertEqual(_field(layer, "Window scale").value, "shift 7 (window x128)")
            self.assertEqual(_field(layer, "SACK permitted").value, "yes")
            self.assertIn("tsval", _field(layer, "Timestamps").value)

    def test_teardown_fin_also_costs_one(self):
        client_fin, server_ack, server_fin, last_ack = (
            self._tcp(step) for step in self.teardown.steps)
        seq_c = int(_field(client_fin, "Sequence number").value)
        seq_s = int(_field(server_ack, "Sequence number").value)
        self.assertEqual(int(_field(server_ack, "Acknowledgment number").value), seq_c + 1)
        self.assertEqual(int(_field(server_fin, "Acknowledgment number").value), seq_c + 1)
        self.assertEqual(int(_field(last_ack, "Sequence number").value), seq_c + 1)
        self.assertEqual(int(_field(last_ack, "Acknowledgment number").value), seq_s + 1)
        self.assertEqual(_field(last_ack, "Flags").value, "0x010 (ACK)")

    def test_teardown_frames_fill_the_minimum_frame(self):
        self.assertEqual([len(step.raw) for step in self.teardown.steps], [60, 60, 60, 60])


class NatScenarioTest(unittest.TestCase):
    def setUp(self):
        self.scen = scenarios.get("nat")
        self.segments = [ipv4_proto.decode(step.raw[14:]) for step in self.scen.steps]

    def test_shape(self):
        self.assertEqual(self.scen.id, "nat")
        self.assertEqual([a.id for a in self.scen.actors], ["you", "router", "web"])
        self.assertEqual(len(self.scen.steps), 4)

    def test_source_is_rewritten_but_nothing_else_moves(self):
        inside, outside = self.segments[0][2], self.segments[1][2]
        inside_layer, inside_payload, _ = tcp.decode(inside, *self._ips(0))
        outside_layer, outside_payload, _ = tcp.decode(outside, *self._ips(1))
        self.assertEqual(inside_payload, outside_payload)
        self.assertEqual(_field(inside_layer, "Source port").value, "49152")
        self.assertEqual(_field(outside_layer, "Source port").value, "62000")
        self.assertEqual(_field(inside_layer, "Sequence number").value,
                         _field(outside_layer, "Sequence number").value)
        self.assertEqual(_field(self.segments[0][0], "Source").value, "192.168.1.77")
        self.assertEqual(_field(self.segments[1][0], "Source").value, "203.0.113.7")

    def test_reply_acknowledges_the_request_length(self):
        _layer, request, _ = tcp.decode(self.segments[0][2], *self._ips(0))
        reply_layer, reply, _ = tcp.decode(self.segments[3][2], *self._ips(3))
        self.assertEqual(int(_field(reply_layer, "Acknowledgment number").value),
                         1000 + len(request))
        self.assertEqual(reply, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")

    def test_checksums_cover_the_rewrite(self):
        for index, (layer, info, payload, _off) in enumerate(self.segments):
            self.assertIn("valid", _field(layer, "Header checksum").value)
            tcp_layer, _payload, _ = tcp.decode(payload, info["src"], info["dst"])
            self.assertIn("valid", _field(tcp_layer, "Checksum").value, index)

    def _ips(self, index):
        _layer, info, _payload, _off = self.segments[index]
        return info["src"], info["dst"]


class FragmentationScenarioTest(unittest.TestCase):
    def setUp(self):
        self.scen = scenarios.get("fragmentation")
        self.parts = [ipv4_proto.decode(step.raw[14:]) for step in self.scen.steps]

    def test_three_fragments_of_the_right_sizes(self):
        self.assertEqual([len(step.raw) for step in self.scen.steps], [1514, 1514, 1074])
        self.assertEqual([info["total_length"] for _l, info, _p, _o in self.parts],
                         [1500, 1500, 1060])
        self.assertEqual([len(payload) for _l, _i, payload, _o in self.parts],
                         [1480, 1480, 1040])

    def test_flags_and_offsets(self):
        flags = [_field(layer, "Flags").value for layer, _i, _p, _o in self.parts]
        self.assertEqual(flags, ["MF", "MF", "none"])
        offsets = [_field(layer, "Fragment offset").value for layer, _i, _p, _o in self.parts]
        self.assertEqual(offsets, ["0 (0 bytes)", "185 (1480 bytes)", "370 (2960 bytes)"])

    def test_same_identification_and_no_transport_layer(self):
        idents = {_field(layer, "Identification").value for layer, _i, _p, _o in self.parts}
        self.assertEqual(idents, {"0x04d2"})
        for step in self.scen.steps:
            names = [layer.name for layer in _layers(step)]
            self.assertEqual(names, ["Ethernet II", "Internet Protocol version 4"])
            self.assertIn("one fragment", _layers(step)[1].note)

    def test_reassembly_restores_the_datagram(self):
        joined = b"".join(payload for _l, _i, payload, _o in self.parts)
        src, dst = self.parts[0][1]["src"], self.parts[0][1]["dst"]
        layer, payload, _offset = udp.decode(joined, src, dst)
        self.assertIn("valid", _field(layer, "Checksum").value)
        self.assertEqual(len(joined), 4000)
        self.assertEqual(len(payload), 3992)


class ScenarioSanityTest(unittest.TestCase):
    """Rules every scenario must obey, however many there are."""

    def test_checksums_are_valid_and_fields_fit_their_layer(self):
        for scenario in scenarios.all_scenarios():
            for step in scenario.steps:
                for layer in _layers(step):
                    self.assertNotIn("INVALID", str([f.value for f in layer.fields]))
                    for field in layer.fields:
                        self.assertGreaterEqual(field.offset, layer.offset, scenario.id)
                        self.assertLessEqual(field.offset + field.size,
                                             layer.offset + layer.length, scenario.id)

    def test_last_layer_accounts_for_every_byte(self):
        for scenario in scenarios.all_scenarios():
            for step in scenario.steps:
                layers = _layers(step)
                self.assertEqual(layers[-1].offset + layers[-1].length, len(step.raw),
                                 f"{scenario.id}: decode stops before the end of the frame")


if __name__ == "__main__":
    unittest.main()
