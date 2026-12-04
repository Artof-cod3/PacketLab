# PacketLab protocol reference

One page for the layouts the tool encodes and decodes. Offsets are bytes from
the start of the frame; every number is big-endian unless the spec says
otherwise. The code is the authority - this is the summary you can hold in your
head while looking at the viewer.

## Ethernet II

| Field | Offset | Size |
|---|---|---|
| Destination MAC | 0 | 6 |
| Source MAC | 6 | 6 |
| EtherType | 12 | 2 |

`0x0800` is IPv4, `0x0806` is ARP. Captured frames are at least 60 bytes:
the NIC appends a 4-byte FCS after the capture point, so ARP's 42 bytes of
content arrive with 18 bytes of zero padding. Padding belongs to no protocol.

## ARP

| Field | Offset | Size |
|---|---|---|
| Hardware type (1 = Ethernet) | 0 | 2 |
| Protocol type (0x0800) | 2 | 2 |
| Hardware length (6) | 4 | 1 |
| Protocol length (4) | 5 | 1 |
| Operation (1 request, 2 reply) | 6 | 2 |
| Sender MAC | 8 | 6 |
| Sender IP | 14 | 4 |
| Target MAC | 18 | 6 |
| Target IP | 24 | 4 |

A request sets the target MAC to zeros; a reply fills it in and swaps sender
and target. There is no checksum and no authentication.

## IPv4 (20-byte header, no options)

| Field | Offset | Size |
|---|---|---|
| Version / IHL | 0 | 1 (4 bits each) |
| DSCP / ECN | 1 | 1 |
| Total length | 2 | 2 |
| Identification | 4 | 2 |
| Flags (3 bits) + fragment offset (13 bits) | 6 | 2 |
| TTL | 8 | 1 |
| Protocol (6 TCP, 17 UDP) | 9 | 1 |
| Header checksum | 10 | 2 |
| Source address | 12 | 4 |
| Destination address | 16 | 4 |

`IHL * 4` gives the header length. The fragment offset is in **8-byte units**:
multiply by 8 to get a byte offset. Bit 0x2000 is DF, 0x1000 is MF.

The header checksum covers the header only, not the payload. A router that
decrements TTL must recompute it at every hop; a corrupted payload is caught
by TCP or UDP instead.

## UDP

| Field | Offset | Size |
|---|---|---|
| Source port | 0 | 2 |
| Destination port | 2 | 2 |
| Length (header + payload) | 4 | 2 |
| Checksum | 6 | 2 |

A checksum of zero means "not computed" in IPv4. The checksum covers a
**pseudo-header** (source address, destination address, zero, protocol, length)
followed by the UDP header and payload.

## TCP (20-byte header plus options)

| Field | Offset | Size |
|---|---|---|
| Source port | 0 | 2 |
| Destination port | 2 | 2 |
| Sequence number | 4 | 4 |
| Acknowledgment number | 8 | 4 |
| Data offset (4 bits) + reserved + flags | 12 | 2 |
| Window | 14 | 2 |
| Checksum | 16 | 2 |
| Urgent pointer | 18 | 2 |

Flags: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20, ECE 0x40,
CWR 0x80. `data offset * 4` gives the header length.

Options are `kind, length, data`, where the length byte counts kind and length
itself, so MSS is `02 04 <mss16>`. NOP (kind 1) is a single byte, which is how
options are aligned to four-byte boundaries. The checksum covers a
pseudo-header (as UDP) plus the TCP header, options and payload.

SYN and FIN each consume one sequence number even though they carry no data.
That is the entire reason the second handshake frame acknowledges `ISN+1`.

## DHCP

| Field | Offset | Size |
|---|---|---|
| op (1 request, 2 reply) | 0 | 1 |
| htype, hlen, hops | 1 | 3 |
| Transaction ID | 4 | 4 |
| Seconds, flags | 8 | 4 |
| Client, your, server, gateway addresses | 12 | 16 |
| Client MAC + 10 zero bytes | 28 | 16 |
| Server name | 44 | 64 |
| Boot file | 108 | 128 |
| Magic cookie `63 82 53 63` | 236 | 4 |
| Options | 240 | to end |

Each option is `code, length, value`; option 0 is a single pad byte and option
255 is a single end byte. Clients send from 0.0.0.0:68 to
255.255.255.255:67 until the ACK, which is why the reply is often broadcast
too: the address under negotiation is not usable yet.

## Internet checksum

1. Sum 16-bit words in ones-complement arithmetic (carry wraps to the low
   bit), treating a tail byte as the high byte of a zero-padded word.
2. The checksum is the ones-complement of the sum.
3. A receiver sums the whole region *including* the checksum; if the result is
   `0xFFFF`, the data is intact. This is why `valid()` checks for `0xFFFF`
   rather than comparing to zero.

## Fragmentation

A datagram larger than the path MTU is split into fragments that are
themselves IPv4 packets:

- the identification field is shared by all fragments of one datagram;
- every fragment except the last sets MF;
- the fragment offset says where the fragment's payload starts, in 8-byte
  units, so every non-final fragment's payload is a multiple of 8 bytes;
- only the first fragment contains the transport header;
- reassembly happens at the destination, and one lost fragment loses the
  whole datagram.

## NAT

NAT rewrites the source address and port on the way out and the destination
address and port on the way back, keeping a state table keyed by protocol and
outside address/port. Both checksums must be recomputed: the IP header
checksum covers addresses, and the TCP/UDP checksum covers a pseudo-header
that contains them. Payload bytes are untouched.

## pcap (classic, libpcap)

Global header, 24 bytes: magic `a1 b2 c3 d4`, version 2.4, thiszone, sigfigs,
snaplen (65535), linktype 1 (Ethernet). Each record is 16 bytes: seconds,
microseconds, captured length, original length. Timestamps are in GMT; the
scenario base is 2026-01-01T00:00:00Z so exports are reproducible.
