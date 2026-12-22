# wire

Packet formats, so far:

| Module | Format |
|---|---|
| `checksum`, `pseudo` | The internet checksum (RFC 1071), and that over a pseudo-header and a segment |
| `ipv4` | The IPv4 header (RFC 791) |
| `ipv6` | The fixed IPv6 header (RFC 8200). Only `fragment` walks extension headers, else the caller sees `next_header` |
| `fragment` | IPv6's fragment header, and the way to it past the extension headers before it (RFC 8200) |
| `udp` | The UDP header (RFC 768), over IPv4 and IPv6 |
| `tcp` | The TCP header (RFC 9293), with MSS, window scale, SACK-permitted, SACK and timestamps (RFC 7323, RFC 2018) |
| `ethernet` | The Ethernet II header (RFC 894, RFC 2464) |
| `arp` | ARP for IPv4 over Ethernet (RFC 826) |
| `icmp` | The first 8 bytes of ICMP (RFC 792) and ICMPv6 (RFC 4443), with the checksum of the message |
| `ndp` | The bodies and options of IPv6 neighbor discovery (RFC 4861) |
| `alert` | The Router Alert option of IPv4 (RFC 2113), and that in IPv6's hop-by-hop header (RFC 2711), and headers with it |
| `membership` | The questions of IGMPv1 to v3 (RFC 9776) and MLDv1 and v2 (RFC 9777), and the front of a report's records |

| Folder | Contents | Checked by |
|---|---|---|
| `specs/` | What a checksum and a header are, from the RFCs. Review these. | AnTT |
| `lemmas/` | The mathematics that the proofs rest on, and published test vectors | AnTT |
| `src/` | The code and its contracts | Rattle |
| `proofs/` | Loop invariants, and the goals that the default tactic doesn't prove | Rattle |

`bazel build //wire` proves all of it, with no axioms or unproved parts. `tools/check-specs.sh` checks the first two with AnTT alone, in seconds and with no Rattle compiler.

## What is proved

About the code, for every input that meets its `requires`:

- `sum` and `checksum` give RFC 1071's result, up to 2^32 bytes. `copy` copies exactly and gives the same sum, and
  `join` makes the sum of two parts from their own, also where the first has an odd length.
- Each `parse` gives what its spec decodes, and refuses exactly the packets that the spec refuses.
- Each `emit` writes the header that its spec encodes, with its checksum. For UDP and TCP that covers the payload, of
  which `emit` only needs the length and the sum. It is right for every payload that has these. TCP's writes into the
  packet, and changes nothing behind the header.
- None of them panics, overflows or reads out of bounds.

This is as good as the specs are right, and rests on Rattle's [trusted base](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).
`compare/rattle` isn't proved, since foreign code calls it, and no theorem covers such a program.
`compare/timing` and `compare/sending` are proved.

About the specs:

- `ones_sum-norm`: adding plain numbers and reducing once at the end gives RFC 1071's sum, which folds in each carry.
- `ones_sum-swapped`: so does adding little-endian words and swapping the result's two bytes.
- `word_sum-append`: a sum can be taken in pieces of even length.
- `filled-verifies`: once a checksum is filled in, the receiver's test passes.
- `norm-both`: any part of a plain sum can be replaced by one that folds to the same. So `emit` adds up whole fields
  and the payload's sum.
- `joins-odd`: behind an odd length, a sum goes in with its two bytes swapped.
- `decode-encode`, for each format: a header that is written and read back is the same header, whatever payload
  follows. For TCP that includes the options.

## Decisions to review

The specs say these too, each at its place.

- **UDP:** bytes behind the UDP length are ignored. A length of 0 (an RFC 2675 jumbogram) is refused, and so is a
  datagram without a checksum over IPv6. Ports are not looked at, not even 0.
- **IPv6:** only the version and the lengths are checked. Extension headers are for the caller.
- **TCP:** a segment is refused only for its lengths and checksum. If its options are malformed, `options` is `None`
  and the caller decides, where RFC 9293 (MUST-7) suggests to reset the connection. A known option with a wrong length
  counts as malformed, an unknown one is skipped, and of two of a kind the later counts. The reserved bits are ignored.
  `emit` fills up each option to whole words with No-Operations in front of it.
- **Neighbor discovery:** a link-layer address, prefix or MTU option of a wrong length spoils the message, and other
  options are skipped. Of two of a kind the later counts.

## Differences from smoltcp 0.14.0

`tools/compare.sh` tests that these are the only ones.

| | smoltcp | here |
|---|---|---|
| UDP over IPv6 without a checksum | read | refused (RFC 8200, 8.1) |
| UDP to port 0 | refused | read |
| TCP to or from port 0, or with two of SYN, FIN and RST | refused by `TcpRepr` | read |
| Malformed TCP options | the segment is refused by `TcpRepr` | the segment is read, with `options: None` |
| A timestamp option of a wrong length | skipped | malformed |
| A fourth SACK block | dropped | kept |
| Neighbor discovery with a malformed redirect option | refused | the option is skipped (RFC 4861, 7.1.1) |
| A link-layer address option that is longer than Ethernet's | cut | the message is refused |
| An MTU or prefix option of a wrong length | the option is skipped | the message is refused |
| Traffic class and flow label of IPv6 | not in `Ipv6Repr` | read and written |

## Speed

`sum` is a plain loop over little-endian 32-bit words, which Rattle's `-O3` turns into AVX2. We dropped a version with
hand-written SIMD, since that was no faster there. Nanoseconds a call inside a proved program, each the minimum of
several runs on a shared 4-core cloud machine (`bazel run //compare/timing` and `:timing_dev`):

| Bytes | 20 | 64 | 256 | 576 | 1460 | 9000 | 65535 |
|---|---|---|---|---|---|---|---|
| `-O3`, `sum` | 2.4 | 2.9 | 5.0 | 8.4 | 18.2 | 100.7 | 774 |
| `-O3`, by hand | 2.9 | 2.7 | 4.5 | 7.6 | 19.8 | 101.7 | 783 |
| Dev build, `sum` | 5.8 | 10.2 | 28.4 | 44.1 | 93.3 | 574 | 4199 |
| Dev build, by hand | 4.1 | 4.9 | 11.1 | 21.4 | 51.1 | 293 | 2118 |

So build with `o3 = True` and `whole_program = True`. A dev build doesn't vectorize the loop as well.

`tools/compare.sh` checks the compiled code against smoltcp 0.14.0 on a million random packets of each format and the packets of
smoltcp's fuzzer, and times both on the same buffers through C's calling convention, with smoltcp compiled for
`x86-64-v3` as Rattle's code is:

| | ours | smoltcp |
|---|---|---|
| Checksum, 20 bytes | 12.4 | 2.8 |
| 64 bytes | 11.0 | 4.2 |
| 256 bytes | 12.9 | 5.0 |
| 1460 bytes | 24.6 | 19.8 |
| 9000 bytes | 111 | 108 |
| 65535 bytes | 994 | 961 |

The headers, each the least of five runs, since other work on the machine makes a run up to twice as slow. The number is
the payload's length. The checksums of UDP and TCP are included:

| | ours | smoltcp |
|---|---|---|
| IPv4 parse | 19.8 | 15.8 |
| IPv4 emit | 12.2 | 18.6 |
| UDP/IPv4 parse, 0 | 13.8 | 12.4 |
| UDP/IPv4 emit, 0 | 14.0 | 10.8 |
| UDP/IPv4 parse, 1472 | 30.1 | 27.8 |
| UDP/IPv4 emit, 1472 | 43.1 | 45.9 |
| UDP/IPv6 parse, 1452 | 33.1 | 34.3 |
| UDP/IPv6 emit, 1452 | 46.3 | 44.7 |
| IPv6 parse | 14.4 | 11.5 |
| IPv6 emit | 11.2 | 7.8 |
| TCP parse, ACK | 26.3 | 30.6 |
| TCP emit, ACK | 31.3 | 19.9 |
| TCP parse, data | 43.4 | 45.4 |
| TCP emit, data | 56.6 | 48.4 |
| TCP parse, SYN | 38.4 | 74.3 |
| TCP emit, SYN | 36.9 | 29.5 |

The UDP and TCP rows for `emit` include the copy of the payload into the packet. For TCP, smoltcp's side is `TcpRepr`.
Our side also turns 26 C integers into a `Header`, so for writing packets see the next table.

About 8.5 ns of each of our numbers is the switch from C into Rattle, by the time of an empty call. A Rattle program
that uses the crate doesn't pay it. smoltcp's side has no such cost. Without it, the checksums are about as fast as
each other: smoltcp has no SIMD of its own either, and the compiler vectorizes its loop. Don't compare the tables,
whose buffers aren't aligned alike.

Writing a whole packet, which is the copy, the checksum and the header, inside a proved program and in a Rust program
with smoltcp (`compare/sending` and `compare/src/bin/sending.rs`), over IPv4. Each is the least of six runs that took
turns. Over IPv6 the picture is the same:

| Payload | 0 | 64 | 536 | 1448 | 65483 |
|---|---|---|---|---|---|
| TCP, ours | 9.5 | 10.8 | 19.1 | 36.5 | 1706 |
| TCP, smoltcp | 14.0 | 18.5 | 31.9 | 44.0 | 2026 |
| TCP with timestamps, ours | 10.5 | 11.8 | 20.3 | 34.9 | 1415 |
| TCP with timestamps, smoltcp | 18.8 | 21.1 | 31.4 | 43.2 | 2054 |
| UDP, ours | 5.3 | 7.0 | 16.6 | 32.3 | 1708 |
| UDP, smoltcp | 8.3 | 18.8 | 26.5 | 42.4 | 2003 |

So sending is faster than smoltcp at every size: `copy` reads the payload once where smoltcp reads it twice, and `emit`
adds up plain fields and folds once. `copy` uses vectors by hand, since the compiler makes none of a loop that also
writes. A SYN with all its options takes 13.4 ns against 27.2.
