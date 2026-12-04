# PacketLab

Build packets byte by byte, then watch them cross a wire.

![The PacketLab viewer showing the ARP exchange](docs/preview.png)

PacketLab is a learning tool, not a networking library. Every frame in every
scenario is encoded from a field tree by hand - no Scapy, no libpcap bindings -
and then parsed back from the raw bytes. The hexdump, the field inspector and
the exported `.pcap` all come from that same round trip, so the UI cannot show
a field that is not really in the packet.

## Scenarios

| id | What it walks you through |
|---|---|
| `arp` | broadcast request, unicast reply, why the frame is 60 bytes |
| `dhcp` | DORA, option encoding, why the client broadcasts |
| `tcp-handshake` | SYN, SYN-ACK, ACK, MSS and window scaling |
| `tcp-teardown` | FIN/ACK, half-close, TIME_WAIT |
| `nat` | what a NAT rewrites and what it must remember |
| `fragmentation` | MF/DF, offsets, why one lost fragment loses the datagram |

## Quick start

```console
$ pip install -e .
$ packetlab list
$ packetlab show arp
$ packetlab pcap arp -o arp.pcap    # open in Wireshark
```

## Design rules

* **Bytes first.** A protocol module has `build()` and `decode()`; the decoder
  returns its fields with byte offsets, so the display layer is a projection
  of the bytes, never a parallel copy.
* **Standard library only.** Python 3.9+, no dependencies.
* **Reproducible captures.** Exports use a fixed base timestamp, so the same
  scenario always produces the same file.
* **Honest scope.** Frames are Ethernet II as captured on Linux and Windows
  (no FCS). Anything the tool cannot show is stated in the notes.

The field layouts, checksum procedure and pcap format are summarised in
[docs/PROTOCOLS.md](docs/PROTOCOLS.md).

## Status

Milestones 1-3 are done: the protocol core, the viewer (ladder diagram,
hexdump, field tree, scrubber) and all six scenarios. Next: annotated
walkthroughs in `docs/`, then perhaps a packet-crafting mode where you edit a
field and watch every affected checksum change.
