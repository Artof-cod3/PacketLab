import unittest

from packetlab import dhcp, eth, ipv4 as ipv4_proto, udp
from packetlab.bytes_ import ipv4 as ip, mac
from packetlab.decode import decode

YOU = mac("00:1a:2b:3c:4d:5e")
ZERO = ip("0.0.0.0")
BCAST = ip("255.255.255.255")


def discover() -> bytes:
    return dhcp.build(
        op=1,
        xid=0x3903F326,
        chaddr=YOU,
        flags=0x8000,
        options=[
            (53, b"\x01"),                 # DHCPDISCOVER
            (55, b"\x01\x03\x06\x0c"),     # ask for mask, router, DNS, host name
            (61, b"\x01" + YOU),           # client identifier: Ethernet + MAC
        ],
    )


class BuildTest(unittest.TestCase):
    def test_fixed_part_is_236_bytes(self):
        body = dhcp.build(op=1, xid=1, chaddr=YOU)
        self.assertEqual(len(body[:dhcp.FIXED]), 236)
        self.assertEqual(body[236:240], dhcp.MAGIC)

    def test_client_hardware_address_is_padded_to_sixteen(self):
        body = dhcp.build(op=1, xid=1, chaddr=YOU)
        self.assertEqual(body[28:34], YOU)
        self.assertEqual(body[34:44], bytes(10))

    def test_broadcast_flag(self):
        body = discover()
        self.assertEqual(body[10:12], b"\x80\x00")

    def test_pad_to_300(self):
        body = dhcp.build(op=1, xid=1, chaddr=YOU, pad_to=300)
        self.assertEqual(len(body), 300)
        self.assertEqual(body[-1], 0)


class DecodeTest(unittest.TestCase):
    def test_discover_fields(self):
        layer = dhcp.decode(discover())
        values = {f.name: f.value for f in layer.fields}
        self.assertEqual(values["Message type"], "Boot Request (1)")
        self.assertEqual(values["Flags"], "0x8000 (broadcast)")
        self.assertEqual(values["Client MAC"], "00:1a:2b:3c:4d:5e")
        self.assertEqual(values["Magic cookie"], "0x63825363")
        self.assertEqual(values["Option 53 (DHCP message type)"], "DHCPDISCOVER")
        self.assertEqual(
            values["Option 55 (Parameter request list)"],
            "Subnet mask, Router, Domain name server, Host name",
        )
        self.assertEqual(values["Option 61 (Client identifier)"], "Ethernet 00:1a:2b:3c:4d:5e")
        self.assertEqual(values["Option 255 (End)"], "255")

    def test_offer_fields(self):
        body = dhcp.build(
            op=2,
            xid=0x3903F326,
            chaddr=YOU,
            yiaddr=ip("192.168.1.100"),
            siaddr=ip("192.168.1.1"),
            options=[
                (53, b"\x02"),
                (54, ip("192.168.1.1")),
                (51, (3600).to_bytes(4, "big")),
                (1, ip("255.255.255.0")),
                (3, ip("192.168.1.1")),
                (6, ip("192.168.1.1") + ip("1.1.1.1")),
            ],
        )
        values = {f.name: f.value for f in dhcp.decode(body).fields}
        self.assertEqual(values["Message type"], "Boot Reply (2)")
        self.assertEqual(values["Your IP"], "192.168.1.100")
        self.assertEqual(values["Option 53 (DHCP message type)"], "DHCPOFFER")
        self.assertEqual(values["Option 51 (IP address lease time)"], "3600 s (1 h)")
        self.assertEqual(values["Option 1 (Subnet mask)"], "255.255.255.0")
        self.assertEqual(values["Option 6 (Domain name server)"], "192.168.1.1, 1.1.1.1")

    def test_infinite_lease(self):
        body = dhcp.build(op=2, xid=1, chaddr=YOU,
                          options=[(51, (0xFFFFFFFF).to_bytes(4, "big"))])
        values = {f.name: f.value for f in dhcp.decode(body).fields}
        self.assertEqual(values["Option 51 (IP address lease time)"], "infinite")

    def test_missing_cookie_is_rejected(self):
        with self.assertRaises(ValueError):
            dhcp.decode(bytes(240))

    def test_padding_after_end_is_reported(self):
        body = dhcp.build(op=1, xid=1, chaddr=YOU, options=[(53, b"\x01")], pad_to=300)
        layer = dhcp.decode(body)
        names = {f.name: f.value for f in layer.fields}
        self.assertEqual(names["Padding"], "56 bytes")


class FullFrameTest(unittest.TestCase):
    def test_a_dhcp_discover_decodes_to_four_layers(self):
        payload = discover()
        segment = udp.build(68, 67, payload, ZERO, BCAST)
        packet = ipv4_proto.build(ZERO, BCAST, ipv4_proto.UDP, segment, ident=0x1234)
        frame = eth.build(mac("ff:ff:ff:ff:ff:ff"), YOU, eth.IPV4, packet)

        layers = decode(frame)
        self.assertEqual(
            [layer.name for layer in layers],
            ["Ethernet II", "Internet Protocol version 4",
             "User Datagram Protocol", "Dynamic Host Configuration Protocol"],
        )
        self.assertEqual({f.name: f.value for f in layers[1].fields}["Protocol"], "UDP (17)")
        self.assertIn("valid", {f.name: f.value for f in layers[2].fields}["Checksum"])
        dhcp_layer = layers[3]
        self.assertEqual(dhcp_layer.offset, 14 + 20 + 8)
        self.assertEqual(dhcp_layer.fields[-1].name, "Option 255 (End)")

    def test_every_field_offset_lands_inside_its_layer(self):
        payload = discover()
        segment = udp.build(68, 67, payload, ZERO, BCAST)
        packet = ipv4_proto.build(ZERO, BCAST, ipv4_proto.UDP, segment)
        frame = eth.build(mac("ff:ff:ff:ff:ff:ff"), YOU, eth.IPV4, packet)
        for layer in decode(frame):
            for field in layer.fields:
                self.assertGreaterEqual(field.offset, layer.offset, field.name)
                self.assertLessEqual(field.offset + field.size, layer.end, field.name)
