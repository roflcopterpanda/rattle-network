# rattle-network: plan

A formally verified, high-performance TCP/UDP stack for IPv4 and IPv6 written in
[Rattle](https://github.com/anthropics/rattle). Think of smoltcp's scope, with two differences:
- **Proved correct:** every packet path is proved, down to the x86 executable, to match a small
  RFC-derived specification.
- **Built for throughput:** zero-copy, batched, allocation-free on the hot path, and written in loops
  that the compiler vectorizes.

## Status

As of 23 December 2026. "Proved" means that a full `bazel build` accepts it, with no axioms or unproved parts.

| Part | State |
|---|---|
| `wire/`: checksum, IPv4, IPv6, UDP and TCP headers | Proved, and tested against smoltcp 0.14.0 |
| `tcp/`: sequence numbers, send buffer, receive buffer with reassembly, connection states | Proved, and tested against smoltcp 0.14.0 |
| `tcp/`: timers and retransmission, congestion control (NewReno and CUBIC), selective acknowledgments both ways | Proved, and tested in smoltcp's scenarios and over a simulated network with loss |
| `tcp/`: `endpoint`, the step that joins it all | Proved, up to two endpoints and a lossy network between them. Tested in smoltcp's scenarios, and against itself and smoltcp over a simulated network |
| `udp/`: queues of whole datagrams, and the socket | Proved, and tested in smoltcp's scenarios and by random operations next to its queue |
| `net/`: the interface over raw IPv4 and IPv6 packets, with UDP sockets, TCP connections and listeners, and the hash table that finds them | Proved, and tested by random packets given to it and smoltcp, and by streams and datagrams at once over a simulated bad network, with itself and with smoltcp |
| `link/`: Ethernet, ARP, neighbor discovery, ICMP and ICMPv6, and `net`'s routes and several addresses | Proved, and tested by random frames given to it and smoltcp, in smoltcp's scenarios, and with smoltcp over a simulated bad Ethernet |
| `drivers/tap`, and `examples/host` with servers and clients | Works with Linux over IPv4 (`tools/interop.sh`). That the driver doesn't panic is proved, and what Linux does is outside of the proof. What a joined frame stands for is proved in `drivers/offload` (section 9). IPv6 is tested against smoltcp only, as our test machine's kernel has none |
| `fragments/`: splitting and joining for IPv4 and IPv6, and `link`'s host with them | Proved (section 10), and tested against smoltcp over IPv4 both ways, against itself over a simulated bad network, against a model with random and hostile fragments, and with Linux over IPv4 |
| `multicast/`: groups for IPv4 and IPv6 with IGMPv3, IGMPv2, MLDv2 and MLDv1, for any source or named ones, many sockets for one group, and sending | Proved (section 11), and tested over IPv4 with Linux and with a switch that drops what isn't reported, and over both IP versions against a model of a router and smoltcp. Over IPv6 it is tested with Linux through `drivers/xdp` only: MLDv2 and MLDv1 beside Linux's own groups, and Linux's bridge as the switch |
| `drivers/xdp`: our side of the rings that an AF_XDP socket shares with Linux, and frames through them | Proved but for one axiom, about what Linux does (section 13). `drivers/xdp/line` joins them to `multicast`, `link` and `net`. `drivers/netlink`, which takes routes and neighbors from Linux, is proved without an axiom. Tested over IPv4 with Linux 6.18 on a veth pair, and over IPv4 and IPv6 with five kernels from 6.8 to 7.0 on virtio_net in an emulator. Never with a card of hardware, and not timed on virtio_net |
| `ffi/`: the C interface, with `rattle_network.h` and wrappers for Rust and Python | The functions that C calls are proved for any arguments (section 14). What joins them to C is trusted, and tested with every misuse that we could think of, with arbitrary calls, and with Linux over IPv4 |
| The goal: bandwidth, round trips and packet rate no worse than smoltcp's | Met at version 0.3.0 over IP packets and Ethernet frames in memory, for both IP versions (sections 8 and 9), but for fragments: round trips and packet rates are well ahead, and bulk TCP at MTU 1500 is too. At MTU 9000 and 65535 both are level within the noise. UDP over IPv4 in 2 to 6 fragments, called through C, is 12 to 20% behind (section 10). Over TAP, called through C, smoltcp answers TCP 0.25 µs sooner, and we send faster (section 8). Ours is a proved program in all of these but the fragments |

## 1. What Rattle gives us, and what it doesn't

Facts from the Rattle repo (December 2026 research preview) that shape this plan:

| Fact | Consequence for us |
|---|---|
| Rattle only targets x86-64 Linux user processes. | The stack runs as a Linux user process on a TAP device or raw packet socket. That is fine for a network library. |
| `#![total]` code is proved to terminate and never panic, but it cannot do IO. | The design is **sans-IO**: a total, pure core, plus a thin IO driver that is not total. |
| Proofs are about MIR. The backend theorem carries them to the executable **only without foreign code**. | The verified core and its drivers stay pure Rattle. The C export layer is proved as Rattle, but its shared object has no theorem (section 14). |
| `os::linux` already wraps `socket`, `bind`, `sendto`, `recvfrom`, `ioctl`, `epoll_*` and `poll`. It **lacks `mmap` and `io_uring`.** Its `ioctl` knows only a few fixed requests, and not the one that attaches to a TAP device. | TAP works today, with a descriptor that another program has opened (`tools/tap.py`). So should `AF_PACKET`. Kernel-bypass fast paths (AF_XDP, `PACKET_MMAP`) need memory that the kernel shares, which Rattle's model of Linux leaves out: it has no `AF_XDP` sockets, no packet rings, and no `mmap` of anything but regular files (U1 and U3 of its `CLAIM.md`). So a wrapper alone wouldn't help, and such a driver needs foreign code with axioms. |
| `Simd<T, N>` lanes need no proofs, and `asm fn` is verified against its contract. | SIMD by hand is there if we need it. The checksum didn't: at O3 its plain loop is as fast as our SIMD version was. |
| The `zlib` example proves an optimised implementation equal to a ~500-line reference twin. | We use the same pattern: **a reference spec, then a fast implementation proved equal to it**. |
| There is no package manager, the build uses Bazel, and Anthropic publishes no compiler binary. | Anyone can bootstrap it from upstream's source. For convenience, our fork's CI does so (4 h on a standard GitHub runner) and publishes the result. We need nothing else from the fork. |
| The proofs trust Rattle's models of x86 and of Linux 6.18. | We test on Linux 6.18 or later and say so in our threat model (section 15). |

## 2. Architecture

```
  apps ───▶ net/      Interface: receive, transmit, deadline, and the calls   total, proved,
                      of sockets; finds the socket; fixed pools. To come:     no allocation
                      ARP, neighbor discovery, ICMP, routes
            tcp/      sequence numbers, buffers, states, timers, congestion   total, proved
            udp/      queues of datagrams, the socket                         total, proved
            fragments/ splitting datagrams, and joining their fragments       total, proved
            wire/     reading and writing headers in &[u8]                    total, proved
  Linux ◀── drivers/  TAP, AF_XDP, (later) AF_PACKET; the epoll loop          unconfined, thin
            ffi/      the C interface: checks what C can get wrong            total, proved
```

`wire/`, `tcp/`, `udp/` and `net/` exist (`net` was to be `core`, which is the name of Rattle's own library). Each crate has its own `specs/` (what is claimed, from the RFCs: review these), `lemmas/`,
`src/` and `proofs/`. `compare/` tests and times them against smoltcp, and is no part of the stack.

Design rules:
- **The core never calls the OS.** Time, randomness (ISNs, ephemeral ports) and frames are passed in.
  That keeps the core total and deterministic, so it can be replayed in tests.
- **No allocation per packet.** Socket buffers are ring buffers sized at socket creation.
  Connections live in a fixed-capacity slab, so running out is a `Result` and never an abort.
- **Batching everywhere.** `poll` takes a slice of RX frames and fills a slice of TX frames,
  so one syscall moves many packets (`recvmmsg`/`sendmmsg`, then AF_XDP rings).

## 3. What we prove

Proofs only mean something if the spec is right, so specs stay small, follow the RFCs closely, and are tested against real traffic (§5).

| # | Property | Where |
|---|---|---|
| P1 | Every parser is total and never panics, for every input. Every out-of-range access is ruled out. | `wire/` (mostly from borrow checking and bounds obligations) |
| P2 | `parse(emit(h)) == h`, and `emit` produces canonical bytes. Parsing rejects exactly what the spec rejects. | `wire/` against `wire/specs` |
| P3 | The fast checksum equals the RFC 1071 reference. Incremental update (RFC 1624) is only needed for forwarding, and isn't planned yet. | `wire/checksum` |
| P4 | Sequence-number arithmetic modulo 2³² is correct (RFC 9293 §3.4 comparisons). | `tcp/seq` |
| P5 | The TCP engine **refines** the RFC 9293 event-processing spec: every transition the fast engine makes is one the spec allows. | `tcp/` against `tcp/specs` |
| P6 | **Stream safety:** bytes delivered to the application are exactly a prefix of the peer's in-order stream. No duplication, no reordering, no gaps. | `tcp/`, and `net/` keeps its `Sound` for every connection |
| P7 | The receive window is never exceeded, and no buffer overflows or leaks a connection slot. | `tcp/`, `net/` |
| P8 (proved) | UDP delivers a datagram whole or not at all, unchanged, once, in order of arrival, with its true source, and only to the socket bound to its destination. | `udp/`, `net/` |
| P9 | `poll` is total, with work bounded by the batch size. Liveness: timers fire, and RTO backoff is bounded, and whoever waits to send is asked after a bounded number of packets. | `tcp/`, `net/` |

We do not try to prove performance, timing or side channels (Rattle makes no claims there), or congestion-control fairness.

## 4. Milestones

Each milestone ends with green proofs **and** green interop tests.

| M | Deliverable | Done when |
|---|---|---|
| **M0** | Toolchain and repo: pinned Rattle, Bazel module, CI, a "hello" crate proved and run, a TAP test harness using Linux network namespaces | `bazel test //...` passes in CI |
| **M1** (part done, see Status) | `wire/`: Ethernet II, ARP, IPv4 (options parsed but not acted on), IPv6 (the fixed header; extension headers not walked), ICMP and ICMPv6 echo, neighbor discovery (RFC 4861), UDP, the TCP header and options (MSS, window scale, SACK-permitted, timestamps), checksum | P1–P3 proved. Round-trips over a pcap corpus pass. Fuzzed differentially against smoltcp's parsers. |
| **M2** (done, but our own neighbor discovery and ICMPv6 aren't tested with Linux: over TAP nothing of IPv6 is, and over AF_XDP Linux does both) | `link/` with ARP and ICMP, neighbor discovery and ICMPv6, plus the TAP driver | `ping` from the Linux host to our stack succeeds over IPv4 and IPv6 |
| **M2b** (done) | Routes, a default gateway and several addresses per interface | Our stack reaches a host behind a router. Proved: the longest matching route is taken |
| **M3** (done, before M2) | UDP sockets, the interface over IP packets, and finding the socket | P8 proved. A UDP echo server answers `nc -u` |
| **M4** (started before M2 and M3) | TCP part 1: the RFC 9293 state machine, handshake, data transfer, FIN/RST, retransmission, RTO (RFC 6298) | `curl` gets a page from our HTTP demo. packetdrill basics pass. P4–P7 proved. |
| **M4b** (done) | IP fragments. IPv4: reassemble what arrives (RFC 791, 815) in a fixed number of buffers with a time limit, and split UDP datagrams that don't fit. IPv6: the same with its fragment header (RFC 8200). Overlapping fragments are dropped (RFC 5722, and the same for IPv4). TCP never needs to send any | Proved: a datagram is delivered only if it is whole, and its bytes are the fragments' bytes at their offsets. A 4000-byte `ping` works at MTU 1500 |
| **M5** (done) | TCP part 2: window scaling, timestamps, SACK, NewReno (RFC 5681/6582), delayed ACK, Nagle, keepalive, TIME_WAIT | 30 s of `iperf3` with 1 % injected loss (`tc netem`) delivers correct data. P5 extended. |
| **M6** | Performance: `recvmmsg`/`sendmmsg` batching, AF_XDP driver (it works, section 13, but is only timed on veth), CUBIC (done) | Beats smoltcp on throughput, packets per second and p99 latency. Approaches the Linux kernel stack on one core. |
| **M7** (done) | `ffi/` C ABI and a Rust wrapper crate, API docs, threat model (section 15) | An example C program and an example Rust program each embed the stack |
| **M8** (done; IPv6 is tested with Linux over AF_XDP, not over TAP) | Multicast: joining and leaving groups by IGMPv3 and MLDv2, also for certain sources only (RFC 4607), many sockets for one group, and sending | Each works against its Linux counterpart, and receiving is no slower than unicast (it is, by 7 to 8 ns) |

### The AF_XDP driver shares Linux's address

How it works is in section 13.

Linux keeps the card, the IP address and all that belongs to them. We only take the traffic of our own ports, connections and
groups.

- **ARP, neighbor discovery, ping, DHCP and DNS are Linux's.** The XDP program passes them on to Linux, so forged ones never
  reach our code. `link`'s own ARP stays for a station with an address of its own, such as with TAP.
- **The Ethernet address of the next hop comes from Linux.** We read its neighbor table over netlink, follow its changes, and
  ask Linux to find a neighbor that it doesn't know yet. The same goes for its routes. No proof covers what Linux tells us, but
  one covers what we make of it.
- **Multicast groups are ours.** We join and leave them, and answer the routers' questions about them. Linux joins none for us.

### Changing groups quickly

We really leave a group that isn't wanted, since the bandwidth of unwanted groups may matter more than the time to join again.
So a change should cost no more than the network needs: the report is the next frame that we send, and a slot whose group was
left can be used at once. Section 13 has times.

### One program, one queue

The stack is a library inside the program that uses it, so no other process is between the card and the program. With AF_XDP,
each program needs a queue of the card of its own, and a frame goes to only one of them.

### Features, against smoltcp 0.14.0

| Feature of smoltcp | Here |
|---|---|
| TCP and UDP over IPv4 and IPv6, window scaling, delayed ACKs, Nagle, keep-alive, probes, Reno | Proved |
| CUBIC | Proved: the window stays within a stated error of RFC 9438's formula |
| Ethernet, ARP with a cache, neighbor discovery, echo replies, "port unreachable", an echo client | Proved |
| ICMP errors for an unknown protocol or option | Not yet. RFC 1122 (3.2.2.1) and RFC 8200 (4) want them |
| Duplicate address detection, unsolicited neighbor advertisements, router discovery | Not planned: the host's own kernel configures the network |
| IP fragments, for IPv4 | Proved. For IPv6 too, which smoltcp has only for 6LoWPAN |
| Path MTU discovery | Neither has it (section 10) |
| Routes and a default gateway, several addresses | Proved |
| DHCPv4, DNS, IPv6 autoconfiguration (SLAAC), mDNS | Not planned: the host's own kernel does these, and the application gives us the addresses and routes |
| Multicast (IGMP, MLD) | Proved (section 11). Also named sources, IGMPv3, and sockets that share a group, which smoltcp doesn't have |
| ICMP and raw sockets | Not planned. `Host` pings and reports ICMP errors |
| IEEE 802.15.4, 6LoWPAN, RPL (low-power radio), IPsec headers | Not planned |
| Bare-metal and other processors than x86-64 | Impossible with Rattle today |

Here, and not in smoltcp: SACK as a sender and with all of its blocks (smoltcp tells one), limited transmit, TCP timestamps, silly window avoidance, batches of packets, and the proofs.

## 5. Test strategy

Proofs cover the implementation against the spec. Tests cover the spec against reality.

1. **Rattle `#[test]`s:** unit tests and RFC worked examples, such as the checksum examples in RFC 1071.
2. **Spec conformance against real traffic:** replay pcap corpora (our own captures between
   Linux hosts) through the specs and the code, and check both accept and decode identically.
3. **Interop in Linux network namespaces:** one namespace holds our stack on a TAP device, the other
   the real Linux stack. We run `ping`, `nc`, `curl`, `iperf3` and `wrk`, with `tc netem` for loss, reorder,
   duplication and delay. (Done but for `wrk`, as `tools/interop.sh`. Our machine's kernel has no `netem`, so
   `tools/tap.py` loses, repeats and delays the frames.)
4. **packetdrill (GPL-2, run as an external tool only):** scripted TCP edge cases, using scripts we write ourselves.
5. **Differential fuzzing against smoltcp (0BSD):** feed both the same frames and compare the parse results and responses.
6. **Benchmarks:** `tools/compare.sh` times each layer against smoltcp, and `compare/stack` times smoltcp's whole
   stack: two hosts joined in memory. Ours goes in there next to it. The same test varies up to 2x between runs on the
   development machine, so both have to run in turn, in one program. Then TAP, against Linux too.
7. **smoltcp's own tests:** its 697 tests call its Rust API, so they can't run on ours. Port the scenarios worth
   having, mainly the 204 in `socket/tcp.rs`, and `tests/netsim.rs` (loss and delay). Its fuzz corpus is in use.

## 6. Risks and open questions

| Risk | Mitigation |
|---|---|
| Solved: bootstrapping the compiler | The fork's CI built it in 4 h, and its last two stages matched byte for byte. A weekly job that follows upstream and rebuilds is written, and starts once `ci` is the fork's default branch. Rerun the proofs before moving to a new compiler. |
| Rattle is unmaintained, with known holes in the front end and AnTT | Pin one commit and keep the stack's specs small and reviewable. Keep a "known Rattle issues" list. Interop tests guard against miscompilation. |
| Proof effort for TCP is large | Prove P1–P4 first (cheap, high value). Develop TCP in the Rust dialect, which gets automatic safety proofs, and then tighten it to full contracts module by module. |
| Rattle's model leaves out memory shared with the kernel, so no program with AF_XDP can have the theorem about its machine code | A small foreign part, `drivers/xdp/open.c`, sets up the socket and the rings, and its contract is the only axiom (section 13). A verdict with it is about MIR, and we trust that part, Linux and the card. The stack's own proofs stay as they are, and our side of the rings is proved. |
| A spec bug means we prove the wrong thing | Specs are written straight from the RFCs, kept short, reviewed line by line, and tested against real traffic (§5.2). |
| Licensing | rattle-network is MIT. Rattle (a build dependency, and its std is linked in) is Apache-2.0, which is compatible. smoltcp (0BSD) and packetdrill are used only as test tools. `compare/` copies one private smoltcp function in order to time it. |

## 7. Design: the TCP state machine (M4)

All of it is written and proved, and `endpoint` has the step. The
wire formats that it needs are done: the TCP header with its options, and the checksum over an IPv4 or IPv6 pseudo-header.

**IP versions.** The state machine never looks at an address. It gets segments that `wire::tcp::parse` accepted, and
connections are found by a key that holds `pseudo::Addresses` and the ports. IPv4 and IPv6 differ in that key, in the
checksum, and in the MSS (RFC 9293, 3.7.1).

**Pure steps.** `endpoint` has a call for each event: `arrives` for a segment, `write`, `read`, `close` and `abort` for the
application, and `next`, which gives one segment to send at a time until there is none. `deadline` says when to ask
again. None does IO, and they get the time, the initial sequence number and the rings as arguments.

**States.** The eleven of RFC 9293, 3.3.2: LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2,
CLOSE-WAIT, CLOSING, LAST-ACK, TIME-WAIT, and CLOSED, which is the free slot. LISTEN is a type of its own, since it
has no peer and no sequence numbers. The others share one record: SND.UNA, SND.NXT, SND.WND, SND.WL1, RCV.NXT, RCV.WND
and what the options agreed on. SND.WL2, ISS and IRS are only in the spec, since they never make a difference.

**Modules**, all in the crate `tcp/`, with one spec file each.

| Module | What it has | What gets proved |
|---|---|---|
| `seq` (done) | `is_acceptable`, `part` (what a receiver takes of a segment's text) and `acked` (what an ACK newly covers) | P4: for positions in the unbounded stream that are at most 2^31 apart, and at most 2^32 in flight. `is_acceptable` is the table of 3.10.7.4 |
| `state` (done) | The step for segments: RST, SYN, ACK and FIN, with the challenge ACKs of RFC 5961, and the user's open, close and abort | P5: each step is one that the spec's relation allows. No state is left by an edge that 3.3.2 lacks, but for resets |
| `ring` (done) | Copies to and from the caller's ring of bytes, for `send` and `receive` | Each byte lands where a read finds it, and no other changes |
| `send` (done) | The send buffer, and what an ACK frees, by `seq::acked`. The caller says how much to send next | SND.UNA ≤ SND.NXT, both inside the buffer. Every segment carries the application's bytes for its sequence numbers |
| `receive` (done) | The receive buffer and reassembly, with a fixed number of gaps. `seq::part` says what to copy and where | P6: what the application gets is a prefix of the peer's stream (`gets-prefix`). P7: nothing is stored beyond the window, whose end never moves back |
| `timer` (done) | RTO (RFC 6298), zero-window probes, delayed ACKs, TIME-WAIT, keep-alive, the user timeout, and a limit on challenge ACKs | P9: while anything is in flight, or waits for a window, a timer runs and expires within a minute (`kept` in `tcp/lemmas/Timer.antt`). What a segment and `next` may do to it is in `Moves` and `Winds` in `tcp/specs/Endpoint.antt`. RTO stays between its bounds, and no text waits 500 ms for its ACK |
| `congestion` (done) | Slow start, congestion avoidance (Reno's or CUBIC's), fast retransmit, NewReno's fast recovery or RFC 6675's with SACK, or none of its limits. What to send again after a timeout | Each rule of RFC 5681 and 6582 as they give it. It never widens what the peer's window allows, and cwnd is never less than one segment |
| `endpoint` (done) | The steps, which call the others: what to send and when, silly windows and Nagle's algorithm, duplicate ACKs, timestamps and PAWS | `Sound` in `tcp/specs/Endpoint.antt` ties the parts' numbers together and holds after every step. P5, P6, P7 and P9 for a whole endpoint, and `delivered` in `tcp/lemmas/Network.antt` for two of them |

**The spec.** `tcp/specs` has a relation for the step, since the RFC leaves choices open (when to acknowledge, how much to send). It
follows 3.10 section by section, so that it can be read next to the RFC, and works on the unbounded stream and
positions in ℕ, as `tcp/specs/Seq.antt` does. An invariant ties each 32-bit field to its position. The wrap-around is
then only in `seq` and in that invariant.

**P6 has two halves.** The first is for one endpoint: if the segments that it accepts carry bytes of one stream, it
delivers a prefix of that stream. The second joins two endpoints and a network that may lose, repeat, reorder and
delay segments. It needs an assumption, which goes into its statement: no segment lives longer than it takes the
sequence numbers to come around (RFC 9293, 3.4.3; RFC 7323's PAWS makes that realistic at high speeds). Both are proved:
the second is `Correct` in `tcp/specs/Network.antt`, where that assumption is `IsRecent`. It says nothing of progress.

**Order.** `receive`, `send`, `state`, `timer`, and then `step`. The first two are functions with contracts like those
of `wire/` and need no state machine. Each is also tested against smoltcp's
scenarios (§5.7) before the next starts.

**Decided by the wire layer already.** Malformed options reach the state machine as `options: None`, and it resets
the connection (MUST-7). It ignores MSS, window scale and SACK-permitted without SYN, and caps a window scale at 14.

**Also decided.** We send no data on a SYN, and neither keep nor acknowledge what a peer sends on one, so it sends
that again. `receive` keeps 16 gaps. Urgent data is ordinary data, and the urgent pointer is ignored.

**Where `state` had to choose.** `tcp/specs/State.antt` has a rule for each case, and these are not the RFC's only way:
- Malformed options reset a connection only at exactly RCV.NXT, like a RST. Elsewhere in the window they get a challenge ACK.
- A SYN in SYN-RECEIVED gets a challenge ACK, and never sends a passive connection back to LISTEN. But a SYN-ACK that has our
  ISS is the answer to our SYN, and the SYN that came before it was maybe somebody else's. So it is taken as in SYN-SENT, with its
  own number, options and window (`is_our_answer`). Peers that open simultaneously notice nothing of this.
- A RST in SYN-RECEIVED, or malformed options, end a listener's connection as RFC 9293 has it, but not an attempt of our own, unless
  they have the right ACK (`goes_back`). The RFC says "connection refused" there. But whoever forged the SYN before it knows
  the number that such a RST needs. So we go back to SYN-SENT, with the same ISS. The timers go on: our SYN goes out again when it
  would have, and the attempt ends when it would have. A peer that is gone answers that SYN with a RST that has our number. This
  also helps if our own SYN was lost after a stranger's came: the listener answers our SYN-ACK with a RST, and gets our next SYN.
- If nobody answers our SYN-ACK, as behind a filter, the timer of an attempt of our own sends the plain SYN in SYN-RECEIVED too
  (`asks_again`), where the RFC and others repeat the SYN-ACK. A listener gives its SYN-ACK. A peer that really opens simultaneously answers
  with an ACK of our SYN, whatever state it is in, and that opens our side. So we stay in SYN-RECEIVED: in SYN-SENT this bare ACK would
  count for nothing. A SYN of the peer still gets the SYN-ACK. If that ACK has our number, but comes from nowhere near the SYN that we took,
  then a stranger sent that one, and we go back to SYN-SENT for the peer's own (`is_from_elsewhere`). The times, the number of tries and the
  end are those of the attempt without a stranger. What remains: each forged SYN gets a SYN-ACK, as at any port that listens. And if two
  open simultaneously and strangers' SYNs come to both before the real ones, neither gets the other's number, until a RST comes or both give
  up.
- An application may write and close before the peer has answered. RFC 9293, 3.10.4, deletes the connection in SYN-SENT and gives the
  waiting writes an error. Ours had their answer already, so the attempt goes on, and the close comes with the peer's answer: all text goes
  out, and then the FIN (`holds_close`). Meanwhile nothing more is taken. A RST, the user timeout, `release`'s patience or an abort end it
  as they end any attempt, with their own reason. In SYN-RECEIVED of our own attempt it waits too, also without text, so that the way back to
  SYN-SENT stays open. If nothing was written, closing in SYN-SENT ends the attempt at once, and the reason is `Aborted`.
- An abort sends its RST in CLOSING and LAST-ACK too. RFC 9293, 3.10.5, has none there, as its FIN has gone out before it enters them. Ours
  are entered when the user closes, while the text and the FIN may still wait for the peer's window.
- A closed connection still shows whether the peer's FIN came: RCV.NXT is one ahead of the receive buffer's own number then, and nothing
  that closes a connection changes either (`Sound.fin`, `Arrived.closes`, `lemmas/Fin.antt`).
- A FIN outside of the window waits, by the table of 3.10.7.4. smoltcp and Linux take one at a full window.
- An ACK older than SND.UNA changes no window but moves SND.WL1, which could otherwise fall 2^31 behind.
- Which window counts isn't decided by SND.WL1 and SND.WL2 alone, as 3.10.7.4 has it. A new ACK always brings its window.
  Otherwise, of two segments with the same numbers, only a larger window counts, or 0. So does Linux. By the RFC's rule we
  sent beyond the peer's window after late text with a new ACK, and two sides that each took an older, smaller window sent
  ACKs that neither accepted, for ever. A peer that takes back a part of its window without sending anything new isn't
  heard, but the RFC tells it not to (3.8.6).
- A bare ACK counts even if its number is the one before RCV.NXT (`is_late` in the specs), where the RFC only answers it. If both sides
  probe a window of 0 at once, both make room and take the other's byte or FIN, and the ACKs for these are lost, then all later
  ACKs of both have that number, and the connection stood still for ever. smoltcp goes back with SND.NXT, so its ACKs come from
  further before. Such a one counts only while we have sent beyond the peer's window, and only if it acknowledges all of it. The answer to an
  ACK that is new goes out at once. All others, so also those to keep-alives, are among the 10 a second for old segments. Two of ours
  don't answer each other's for ever: the answer to a late ACK isn't late itself (`no-echo` in `lemmas/Machine.antt`), and an ACK that
  asks for nothing gets none (`Owes` in `specs/Endpoint.antt`).
- A FIN behind a gap isn't remembered, so the peer sends it again. smoltcp does the same.

**Where `timer` and `congestion` had to choose.**
- Times are microseconds in 64 bits. Milliseconds would make every round trip in a data center 0.
- RTO is 1 s to 60 s, like smoltcp's. The minimum is a setting, as Linux has 200 ms.
- SND.NXT never moves back. A fast retransmit sends one segment from SND.UNA. After a timeout, `congestion` goes through
  the flight once more from SND.UNA, as cwnd allows, and what the peer acknowledges meanwhile is skipped.
- A window of 0 is probed on the persist timer also while something is in flight.
- When the window opens or shuts, whatever is due keeps its time or comes earlier. If it began anew, a peer that did this
  all day would get neither a retransmission nor a probe.
- The user timeout counts from the last time that the peer acknowledged something new, or that text began to wait. While
  the window stays 0, each answer also counts, since the connection has to stay open then (RFC 9293, 3.8.6.1, MUST-37). A
  window that opened, took nothing and shut again doesn't count any more. An idle connection has no user timeout. That nothing else
  moves it while the window is open, and that `next` ends the connection then, is proved (`gives-up` in `lemmas/Patience.antt`).
- With a user timeout, a handshake ends after it or after 180 s, whichever is longer (RFC 9293, 3.8.3 wants at least 180 s
  for a SYN). Without one ours goes on, and one that a peer began ends after 180 s, with 8 SYN-ACKs at most
  (`no-more-tries`), or before that if a listener needs its place.
- The defaults are smoltcp's: no user timeout, no keep-alive, 10 s of TIME-WAIT, ACKs delayed by 10 ms.
- SACK, CUBIC and what is left out of both: see section 12.

**Where `endpoint` had to choose.**
- `next` settles the timers, so `deadline` holds once `next` has given `None`.
- Nagle's algorithm is a setting. A segment also goes out if it fills half of the peer's largest window.
- The window's edge never moves back but by rounding: with window scaling a header can't say the last few bytes.
- A segment without the agreed timestamps is dropped, but for a RST. An old one gets an ACK, at most one a second.
- An old segment that a peer may send because our ACK was lost gets an ACK, at most 10 a second.
- TS.Recent also comes from an old segment that starts before Last.ACK.sent, by at most the ring's length, so that text
  sent again has its time echoed.
- What waits behind a gap is forgotten when a FIN arrives, since nothing can come after that.
- A sender waits at most 200 ms for a window that is large enough (3.8.6.2.1's override timeout), and then sends what fits.
- Once a peer's timestamps are agreed on, only a segment that is acceptable moves TS.Recent.
- A fast retransmit stays inside the peer's window, which smoltcp's doesn't.

**The goal** is smoltcp's bandwidth, round-trip time and packet rate in `compare/stack`, or better. So the data path
copies a byte at most twice from application to application on each side, and allocates nothing.

## 8. Design: UDP, and the interface over IP packets (M3)

**Pure steps.** `Interface` in `net/src/interface.rt` has three calls for the driver: `receive(now, random, packet)`,
`transmit(now, out)`, which writes one packet and gives its length, and `deadline()`, which says when to ask
`transmit` again. `random` is only used if the packet begins a connection. Applications call `send`, `send_with` and
`connect` on it, and the rest on its parts, `datagrams` and `streams`. `net/src/setup.rt` makes one with all of its
room, and nothing is allocated after that.

**What is accepted.** A packet has to be whole, with a right IPv4 header checksum, a total length that fits (bytes after
it are ignored, as Ethernet pads short frames), and our own address as its destination. The source
of TCP and UDP has to be another host's: unicast, and neither ours nor a net's broadcast address.
`net` itself drops fragments, which `link::host` joins (section 10), and what goes to a group is for `multicast::station` (section 11), so `net` drops it. Of what goes to an IPv4 broadcast
address, only datagrams are taken. An IPv6 extension header is a
protocol that nobody here speaks. `receive` says what came of it:

| `Received` | Meaning | For whom it is there |
|---|---|---|
| `Udp(Taken)`, `Udp(Dropped)` | A socket has the datagram, or had no room and counted it | The application |
| `Udp(Unowned)` | No socket has that port | ICMP's "port unreachable" |
| `Tcp(event)` | A connection changed or began, or nobody was there and a RST waits for it | The application |
| `Other` | It is for us, and of another protocol | ICMP and ICMPv6 |
| `Foreign` | It is for another address | Broadcast, multicast |
| `Broken` | A malformed packet, or a fragment | `link::host`, which joins fragments |

**Finding the socket.** One table (`table.rt`, open addressing) has TCP's connections by both addresses and ports, one
the listeners and one the UDP sockets, both by local address and port or by port alone. The local address goes first.
The proof says that the most specific owner is found, and that nobody is only if there is none. The hash is a sum of
products with secret words from the caller, so a peer can't aim at one slot. That isn't proved, nor is the time that a
search takes: tables from `setup.rt` are at most half full, and the last result is kept, which most packets hit. Proved
is that a removal leaves no trace, so a table is as fast after a million connections as after the first ones: a search ends
at the first empty slot, and `remove` moves back what would be cut off. Shortcuts that change only the speed aren't
promised either: `is_usual` in `endpoint.rt` may send any call the long way, and `copying.rt` and `ahead.rt` read ahead for the cache.

**The start.** An invariant also holds for a stack that never says a word: with a limit that is used up already, a time far in the
future, a window of nothing or queues of size 0. So what makes something promises each of its sizes and start values, apart from
`Sound`: `HasRoom` and `IsQuiet` here, `Untouched`, `IsOffer` and `HasAgreed` for a TCP connection, and the clauses of
`link::setup`.

**Turns.** Whoever may have something to send is in a line (`ready.rt`), once. `transmit` asks the first and puts it at
the end again if it sent. UDP and TCP have a line each and take turns. Proved: everybody in a line is asked after at
most as many packets of that line as it has others, a connection that is touched gets into line, and none leaves it
before it has nothing to send. So the packets of others don't cost more with thousands of
connections.

**Thousands of connections.** Two heaps (`heap.rt`, proved once) say which place a new connection gets and which timer is
next. So neither looks through all connections, and both change in as many steps as their number has bits. Nothing is
allocated after the setup.
- `places` has each place by who has to give way first: a free one, then the one that has been longest in TIME-WAIT, then
  the half-open one that began first. Proved: the first is the one that `IsPlace` asks for, and there is none only if nobody gives way
  (`NoPlace`). Which of the free places comes first isn't promised.
- No call of the application's for one connection takes another out of the line of those that are asked for a segment (`Does.turns`), also not
  `release` of one that is over.
- `deadlines` has a time for each connection that isn't later than its first timer, so `deadline` is never too late, and at that time
  the connection has a turn, or had nothing to do (`ServesTimers`). A timer that is set anew most often moves on, and then the
  heap stays as it is until the old time has come. So `deadline` may be early, but not at will: each time in the heap was a real
  one when it was noted (`Notes`), and `transmit` leaves none that is over (`later`). So a timer that was set wakes a host once at most.
  In a test 1000 connections with their text and ACKs lost wake it 8000 times in 30 s, and never for nothing.
- Measured through the C interface, on a busy machine, per packet:

| Places | 64 | 1024 | 16,384 | 65,536 | 16,384 before |
|---|---|---|---|---|---|
| A SYN that takes the oldest half-open place | 0.6 µs | 0.7 µs | 1.3 µs | 1.4 µs | 127 to 153 µs |
| A segment with a byte | 0.5 µs | 0.6 µs | 1.1 µs | 1.0 µs | 119 to 146 µs |

  What is left of the growth are misses of the cache. `a packet costs no more with thousands of connections` in `strangers.rs`
  fails with the code before.
- *One call still grows*: if the timers of n connections are due at the same time, the next `transmit` finds them all, before
  it gives a packet: 1 ms for 16,384 and 5 ms for 65,536. That is 0.1 µs each, once for each timer that was set.
- *Memory* is about 0.7 KB for each connection and its two buffers. To open one takes 1 to 2 µs at both hosts together with 16,384
  of them and with 65,536 (`compare/whole open`).
- *The tables* have no list for a stranger to make longer, but runs of full slots. In a simulation of 400 random seeds with half-full tables and
  addresses and ports in a row, a search looked at 1.5 to 2.5 slots on average, with 1000 keys as with 65,536. The worst seed of all
  had a mean of 226. That isn't proved.
- *What it costs with few*, against main before the heaps, TCP round trips of 64 bytes. Both sides run the same `compare/whole`, but for
  the arguments of the setup. Each number is the mean over six places of the code in the program, of the median ratio in shuffled turns.
  The same program twice differs by 0.1 % with one connection, 0.2 % with 256 and up to 2 % with 1000:

| Connections in use | 1 | 256 | 1000 |
|---|---|---|---|
| With a clock near real time | +0.5 % | +1.3 % | +0.5 % |
| With a clock that goes 16 times too fast | -0.1 % | +3.7 % | +11 % |
| The same, with the `compare/whole` that main had before | +4.7 % | +5 % | +12 % |

  `compare/whole` moves its clock by a microsecond with each poll, so by about 4 for a round trip that takes 0.25. So timers are due 16 times more often
  for the work that is done, and each that is due moves in the heap: twice for each round trip with 256 connections, for 61 instructions each.
  The first row is the same program with a last argument of 1. Before, one look through a few hundred connections served all that were due,
  which is cheaper than a heap as long as they are few.
  The last row isn't explained. The code before takes 200 ns for a round trip with the old program and 207 ns with the new one, though the new one adds only
  about 10 instructions to 4525, and none of them is slow. The code with the heaps takes 208 ns with both, and adds about 60. So main with its old program is 7 ns faster
  than any other of the four. It isn't where the code or the data lie, which we moved.
- With 16,384 connections and the fast clock a round trip took 155 µs before, and takes 1 to 1.5 µs. Bulk TCP is the same
  (-0.6 %, and -1.0 % between two runs of the same program). Both were measured before the last change here.

**What strangers can still do.** The tests in `compare/stack/src/strangers.rs` say what they can't.
- **SYN floods.** With SYN cookies (below) they keep nobody out, but they cost: each forged SYN gets a SYN-ACK, which isn't
  longer than a SYN with the same options. With `cookies: None` the oldest half-open connection gives way instead. Then a client gets
  through only if fewer SYNs than there are places come during its round trip.
- **Connections that stand still.** A peer whose window is 0 and who answers the probes has to be kept (MUST-37), and one that is
  silent on an idle connection is only noticed with keep-alive. Without a user timeout, also one that never takes our text.
  Nothing says yet which connection had no progress for longest. An application that wants to end those has to note itself
  when each last read or wrote something.
- **Neighbors.** An application that answers every datagram, as an echo server does, asks for whomever somebody forges on its
  net. A gateway that is known or asked never loses its slot to these, and a new one always gets a slot that no other gateway has.
  So have more slots than gateways: with a single one, a gateway in use leaves none for neighbors, and with fewer slots than
  gateways in use these take turns. Neighbors that we know for something of our own keep their slots too, as long as they have half of
  those that no gateway has at most. Hosts that exist and answer our question count as such, so who forges their addresses can still push out
  other neighbors, but no gateway.
- **Guesses by time.** That a place was taken, or a RST had to wait, still changes how long some answers take.

**SYN cookies** (RFC 4987, 3.6; `tcp/src/cookie.rt`). They are used only if no place is free and none is in TIME-WAIT. Below that
nothing changes. Then our answer to a SYN has all in it that we have to know, and we keep nothing. An ACK that fits no
connection but a listener makes one if we would have sent that cookie to that client. It takes a place that is free by then,
or else that of the oldest half-open connection.

- *What is in it.* 29 bits of a keyed hash of both addresses and ports, the client's ISN, the period (67 s), the options that
  we agreed on and our window's size. Then two bits for one of four sizes of the MSS, and one for the period. It is good for 67 to
  134 seconds. If the client sends timestamps, the last five bits of ours have its window scale and whether it has SACK, as with
  Linux, but ours are hashed too.
- *The hash* is SipHash-2-4, proved to be what its paper says, and tested with the paper's vectors. The hash of our tables
  (`Key::hash`) isn't fit for that: it is universal, which helps only as long as nobody sees its values.
- *Proved.* A connection is made only for a cookie that we would have sent to that client within the time (`Redeems`), and it is as if
  `accept` had taken the SYN and the ACK had come then, with the text that it brought. So all that is proved for connections holds.
  The connection is the application's at once (`Opens.ready`). An ACK with malformed options opens none, takes no place, and gets
  the RST of any ACK without a connection.
  A SYN that gets a cookie changes no connection and no table. A listener with a free place never sends one. And it has to work:
  whoever answers a cookie of the last 67 seconds isn't refused, unless it was used (`who-answers-gets-in`).
- *Not proved.* That nobody can guess the hash. That is an assumption about SipHash, and that the key is random.
- *What is lost.* The MSS is rounded down to one of four. Without timestamps there is no window scale and no SACK. If the client's
  ACK and its first text are both lost, or overtaken by more text, then that has another sequence number than the cookie wants,
  and the client gets a RST. Linux has all that too.
- *Guesses.* A blind ACK is right once in 2^29. At a million a second that makes a connection every nine minutes on average, as with
  Linux, whose cookies have 24 bits for the hash and accept four values for the MSS and two of 256 for the time. Such a connection
  has a forged address, and whoever made it can't read what we answer. But an application mustn't take an address as proof of
  who it is.
- *Once.* A cookie opens one connection (`Opens.first`, `used-once`). While that lasts, the same ACK finds it. After it, a second
  one would have the same ISS, and Linux makes it. But the client may hear nothing of the first one's end: its RST can be lost. If it
  has text of the first one behind a gap, then the second one's text would fill the gap, and the client would read a mix of both. And
  whoever can read a client's packets could repeat a short request for two minutes. So the ACK gets a RST instead, which also tells the
  client. To know a used cookie we keep its number, at a place that the hash of the addresses and ports gives.
- *What remains of that.* There are 8 such places for each connection that there can be, and 256 more, of 8 bytes each. A cookie that is
  used takes the place of the one before it. With 1000 connections, and 100 that begin with a cookie in a second, one is forgotten after
  80 seconds on average, and 67 to 134 would be enough. A flood of SYNs or of wrong ACKs takes none of these places: only a client that
  answers a cookie does. One host with a real address is enough to have
  them forgotten sooner, since its ports lead to all places: about as many handshakes as there are places, 8256 with 1000 connections, and it has to
  finish them within the time of the cookie that it wants forgotten, during a flood. It gains only that a second connection with the same ISS is possible again
  for another client whose RST was lost. If the address alone chose among a few places, a host could make us forget only its own. But then all clients behind
  one proxy or NAT would share these few, and forget each other's in a fraction of a second without any attack. A client is
  refused by mistake if its cookie is the last one at its place, which is as likely as to guess one. Then its next SYN gets another.
- *No place.* If all are established, a right cookie gets no answer and changes nothing. The client sends again, and may find a place then.
  A wrong or old cookie gets the RST that every ACK for a listener gets.
- *Tested* (`compare/stack/src/cookies.rs`) with 64 places, 100,000 forged SYNs a second, and 40 clients that are 1 and 200 ms away. With as
  many places for replies as packets come between two rounds of `transmit`, all get in with their first SYN. With 32 places and bursts of 64
  only 26 do, and with 64 places and bursts of 256 only 9. Without cookies none of the far ones gets in, even at 20,000 a second.
- *Time tells* whether there were cookies in the last 134 seconds, since only then an ACK for a listener is hashed.
  An attacker knows that already from a SYN of his own. The hash is compared as one number, so it doesn't tell which bits are wrong.

**UDP.** `Queue` in `udp/src/queue.rt` keeps datagrams in one ring of bytes and one of entries, each in one piece. The
specification is by the list of datagrams that wait. A datagram that finds no room is dropped whole and counted. One
that doesn't fit the MTU is an error here, and `Host::send` in `link` splits it (section 10). `send_with` and `receive` give the queue's own bytes, so
the application can write and read in place.

**Where we had to choose.**
- There are no connected UDP sockets. A socket gets what comes to its port, or to its port at one address.
- UDP over IPv6 without a checksum is refused (RFC 8200, 8.1), which smoltcp accepts. Over IPv4 it is accepted.
- Closing a UDP socket drops what it received, and still sends what it had accepted.
- Connections come from a fixed pool. A listener's connection is the application's once it is established. Until then a new
  SYN can take the place of the one that began first, if no other is free (RFC 4987, 3.4). So a flood of SYNs can delay
  others, but not lock them out, if a real peer answers before as many new SYNs come as there are places. That is without SYN
  cookies. With them nobody gives way for a SYN, but only for an ACK with a cookie. If all are established, a SYN is dropped
  without cookies, as the peer tries again.
- `close` is half a close, without a limit, as the peer may send on (RFC 9293, 3.6). `release` is for an application that is
  done: it closes too, and aborts after a time that the caller gives (`PATIENCE` is a minute), whatever the peer does.
  Until then what is left still goes out, and nobody gets the place, unless the connection is in TIME-WAIT or its handshake isn't
  over. Proved is the exact time: not later, and not earlier either. `Releases` sets it, and nothing that comes in or goes out moves it
  (`SameHolder` in `Hears`, `Goes` and `Quiets`).
- `ended` tells the application once of each connection that is over, and why. Its place stays taken until `release`. Proved is
  that nothing else drops what `ended` has still to tell (`StillTells`).
- RSTs and SYN-ACKs with a cookie wait in one queue, with a size from the setup (`REPLIES`, 256). Every segment that comes takes a
  place, also one for a connection, and so a reply is lost after as many others have come as there are places, whatever became of those (`others-leave-it`). With places for replies only, whoever forged a segment
  right after one of his own saw in his RST whether the other was for a connection, and so found others' ports.
  After a RST a connection has its turn, so strangers get at most every other packet.
- Free ports come from 49152 to 65535, by RFC 6056's algorithm 1. One is found if there is any.

**What the caller has to do.**
- Give `random` and the seeds from a good source. Initial sequence numbers, ports and the tables' hash rest on them.
- Set `usual_mss` to 536 for IPv4 and to 1220 for IPv6 (RFC 9293, 3.7.1), and `mss` to what fits its MTU.
- Set a user timeout if peers may fall silent, as servers should. `Settings::usual` has none, like smoltcp, so an
  established connection to a silent peer stays until it is released. An idle one has no limit in any case, unless
  keep-alive is on, which is off by default (MUST-25).
- Call `transmit` until it gives nothing, and again at `deadline`.
- `release` every connection that it connected, or that a listener got and that was established.

**Where we deviate from RFC 9293**, or leave something to the caller:

| Requirement | What we do | Why |
|---|---|---|
| MUST-8, clock-driven ISN | The caller gives 32 random bits | A place is used again after TIME-WAIT, so an old segment meets a new connection only by a random hit. RFC 6528's clock and hash could follow, now that there is SipHash |
| MUST-21 and MUST-24, the user timeout and keep-alive for each connection | One setting of each for each IP version, in the configuration | Nothing here needs it yet. A connection would keep its own `Settings` |
| MUST-20 (b) and SHLD-9, notices at R1 | None | IP has no use for the advice, as routes are fixed. The application hears only of the end, by `ended` |
| MUST-20 (c), SHLD-10, SHLD-11, R1 and R2 | R2 is the user timeout, which is off by default, and a caller can set less than 100 s | As smoltcp. Tests need short ones |
| MUST-13, TIME-WAIT of 2 MSL (4 minutes) | 10 s by default | As smoltcp. Linux has 60 s |
| SHLD-1, ISN by a keyed hash | See MUST-8 | |
| MUST-48, MUST-49, SHLD-22, DiffServ and TTL | Always 0 and 64 | Nothing here needs it yet. 64 is IANA's recommended default |
| MUST-51 to MUST-53, source routes | Not supported, and IPv4 options are skipped | RFC 7126 has routers drop them, and Linux ignores them by default |
| RFC 5961, limit on challenge ACKs | One a second for each connection, and old timestamps share it | It is stricter than its 10 in 5 s. A peer in need of an ACK sends again |
| RFC 9293, 3.10.7.4 | A segment in the window that needs a RST or an ACK can replace a SYN-ACK that waits for its turn | The peer sends its SYN again, or our timer the SYN-ACK |
| SYN cookies (RFC 4987, 3.6) | Only if there is no place, and never with `cookies: None` | As Linux by default. See above for what is lost |

**What attaches where.** The link layer goes between the driver and `receive`/`transmit`: it needs the next hop of what
`transmit` wrote, and routes and the ARP cache decide that. A packet whose next hop isn't known yet should wait there
and hold nobody else up. ICMP gets a line of its own beside UDP's and TCP's in `transmit`, and its input from `Other` and
`Udp(Unowned)`.

**Numbers.** `tools/compare.sh whole` runs our side as a proved program and smoltcp's in a process of its own, in turns.
Both do the same: parse and check IP, find the socket, and copy the application's bytes in and out. smoltcp's side starts
a new process for each round too, as ours does. Three runs of 11 rounds at version 0.3.0, 25 December 2026, on a shared machine: the
best of all / the middle one of the three medians. There is no run of 256 connections over IPv6:

| Medium IP | smoltcp, IPv4 | ours, IPv4 | smoltcp, IPv6 | ours, IPv6 |
|---|---|---|---|---|
| TCP, MTU 1500, 64 KiB buffers, Gbit/s | 46.1 / 45.0 | 59.4 / 59.1 | 45.2 / 41.4 | 62.4 / 59.6 |
| TCP, MTU 1500, 1 MiB | 34.2 / 33.1 | 46.0 / 44.2 | 33.0 / 30.9 | 44.9 / 43.6 |
| TCP, MTU 9000, 1 MiB | 33.9 / 33.2 | 33.4 / 32.9 | 33.3 / 32.3 | 33.4 / 33.0 |
| TCP, MTU 65535, 1 MiB | 32.7 / 31.4 | 34.4 / 33.5 | 32.7 / 31.6 | 34.3 / 33.7 |
| TCP round trip, 64 bytes, ns | 304 / 321 | 178 / 186 | 310 / 316 | 188 / 195 |
| UDP round trip, 18 bytes, ns | 189 / 199 | 103 / 107 | 235 / 238 | 128 / 132 |
| UDP one way, 18 bytes, M/s | 11.5 / 11.0 | 23.2 / 21.9 | 9.5 / 9.1 | 18.3 / 17.4 |
| UDP one way, 1024 bytes, M/s | 6.2 / 5.9 | 8.9 / 8.6 | 5.4 / 5.2 | 8.1 / 7.8 |
| 256 connections: TCP, MTU 1500, 16 KiB, Gbit/s | 14.1 / 13.8 | 31.7 / 29.9 |  |  |
| 256 connections: TCP round trip, 64 bytes, µs | 13.2 / 13.8 | 0.23 / 0.25 |  |  |
| 256 sockets: UDP round trip, 18 bytes, ns | 4,421 / 4,567 | 205 / 213 |  |  |

**Mixed traffic.** The rows above repeat one pattern, which the branch predictor learns, and with few connections all of it stays in the
L1 cache. `compare/whole mix` passes a fixed random sequence of 262,144 messages instead (`tools/compare.sh whole mixed`): the
connection, the direction and the size are random, with 1, 64 or 300 bytes and one message in 18 of 1400, 179 bytes on average. A
quarter of the steps have 2 to 8 messages on their way at once. `mix-udp` does the same with datagrams, and `mix-both` with a quarter of
them. The sequence is made before the clock starts, and a first pass that isn't timed compares every byte, at both
stacks. Buffers are 8 KiB, and 4 KiB with 10,000 connections, which are 160 MB. The clock goes on by 1 µs in 16 polls. ns a message, one way,
over IPv4, from the same three runs:

| Mixed traffic | smoltcp | ours |
|---|---|---|
| TCP, 1 connection | 147 / 154 | 97 / 102 |
| TCP, 256 connections | 4,934 / 5,196 | 192 / 202 |
| TCP, 1000 connections | 20,874 / 21,984 | 222 / 235 |
| TCP, 10,000 connections | 321,099 / 339,758 | 456 / 478 |
| UDP, 1 socket | 133 / 140 | 88 / 92 |
| UDP, 256 sockets | 1,415 / 1,490 | 121 / 126 |
| TCP and UDP, 1 of each | 171 / 177 | 119 / 125 |
| TCP and UDP, 256 of each | 6,082 / 6,281 | 194 / 203 |

smoltcp looks through all of its sockets in every poll. So it got the best of 3 passes with 256 sockets and not of 12, and with
1000 and 10,000 connections one pass over the first 65,536 and 4096 messages. Ours always gets 12 whole passes. From 256 connections on, its time
depends on where the system puts the memory, and on the machine's neighbors: in another 11 rounds the middle half was 110 to 117 ns
with one connection, 222 to 249 with 256, 295 to 400 with 1000, and 883 to 1200 with 10,000. So compare two versions in turns,
with many rounds.

**Our round trips got slower since 22 December**, while smoltcp's hardly changed: one of TCP with 64 bytes over IPv4 took 181 / 182 ns
then, and one of UDP over IPv6 109 / 115. Over Ethernet it was more. Old and new code side by side
say that it is ours, and not the machine: section 9 has the numbers, the causes, and what is won back.

The medians of bulk TCP move most. In one of the three runs smoltcp's best at MTU 9000 was ahead by 8%.
At the two largest MTUs every byte comes from memory, as the packets on their way are more than the cache holds.

**Against fastcp and Linux.** `sudo tools/compare.sh rivals` makes both tables below. The first has the best / median of 11 rounds in turns at
version 0.3.0, 25 December 2026. Seven rows had three such runs, and have the best of all / the middle one of the three medians: bulk with 64 KiB, with 1 MiB
and with 256 sockets, and the round trips with 1 and 256. The machine was busier than for the tables above, and some medians are half of
the best rate or twice the best time, whatever the stack. So compare the best ones first.

*fastcp 0.13.2* is a fork of smoltcp 0.13.0 for low latency on x86-64 with DPDK. It leaves nothing out: checksums, timers and checks are
smoltcp's. It adds a hash table for the TCP connections that segments come for (128 slots, of which it fills 64), sends up to 4 segments of a socket
in one pass, or as many as one sets (64 here, as its documentation wants for bulk), skips sockets that have nothing to send, remembers the last
hardware address, and can take bursts of frames and leave received text in them. It lacks what came with smoltcp 0.14, above all the faster checksum.

*Linux 6.18* has its own sockets in `compare/stack/src/linux.rs`: two network namespaces and a veth pair, used by one thread on one
processor. What is sent is received within the same system call, so nobody sleeps, and the time is all the work of both hosts, as it is for the
stacks in memory. The same code gives all of them the same messages.

| IPv4, one thread | smoltcp 0.14.0 | fastcp 0.13.2 | ours | ours, Ethernet | Linux, no offloads | Linux, offloads |
|---|---|---|---|---|---|---|
| TCP, MTU 1500, 64 KiB, Gbit/s | 44.3 / 32.4 | 21.9 / 19.0 | 58.7 / 53.1 | 53.0 / 43.6 | 20.7 / 18.3 | 97.6 / 87.8 |
| TCP, MTU 1500, 1 MiB, Gbit/s | 32.7 / 21.2 | 18.6 / 12.1 | 43.8 / 29.9 | 40.3 / 27.6 | 9.3 / 6.5 | 57.6 / 28.3 |
| TCP, MTU 9000, 1 MiB, Gbit/s | 32.3 / 27.0 | 18.6 / 16.7 | 30.1 / 27.6 | 28.2 / 26.1 | 14.1 / 11.3 | 41.6 / 16.8 |
| TCP, MTU 65535, 1 MiB, Gbit/s | 30.8 / 28.0 | 18.0 / 16.7 | 31.7 / 28.3 | 30.8 / 28.3 | 31.8 / 18.1 | 28.5 / 25.2 |
| TCP round trip, 64 bytes, 1 socket, µs | 0.32 / 0.34 | 0.44 / 0.47 | 0.18 / 0.20 | 0.26 / 0.28 | 2.02 / 2.26 | 1.86 / 2.05 |
| TCP round trip, 64 bytes, 64 sockets, µs | 3.91 / 7.18 | 8.05 / 14.6 | 0.22 / 0.41 | 0.30 / 0.53 | 2.14 / 3.32 | 1.96 / 3.00 |
| TCP round trip, 64 bytes, 256 sockets, µs | 13.9 / 15.3 | 30.9 / 33.1 | 0.25 / 0.44 | 0.32 / 0.50 | 2.38 / 2.71 | 2.19 / 3.07 |
| TCP, MTU 1500, 16 KiB, 64 sockets, Gbit/s | 21.4 / 10.9 | 18.7 / 10.1 | 39.0 / 17.2 | 35.6 / 16.0 | 11.3 / 6.1 | 56.0 / 24.0 |
| TCP, MTU 1500, 16 KiB, 256 sockets, Gbit/s | 13.9 / 11.2 | 19.0 / 16.9 | 31.0 / 21.5 | 29.1 / 20.2 | 12.3 / 9.3 | 42.1 / 32.4 |
| UDP round trip, 18 bytes, 1 socket, µs | 0.20 / 0.21 | 0.21 / 0.22 | 0.11 / 0.11 | 0.15 / 0.16 | 1.38 / 1.42 | 1.38 / 1.44 |
| UDP one way, 18 bytes, 1 socket, million/s | 10.8 / 8.6 | 9.9 / 9.4 | 21.6 / 19.3 | 16.2 / 13.1 | 1.5 / 1.4 | 1.5 / 1.3 |
| UDP round trip, 18 bytes, 256 sockets, µs | 4.71 / 4.97 | 1.82 / 2.01 | 0.21 / 0.31 | 0.27 / 0.30 | 1.42 / 1.54 | 1.42 / 1.51 |
| UDP one way, 18 bytes, 256 sockets, million/s | 1.1 / 0.7 | 2.5 / 1.5 | 19.4 / 10.5 | 14.3 / 8.0 | 1.4 / 0.9 | 1.4 / 1.1 |
| opening each of 64 connections, µs | 3.15 / 4.66 | 3.16 / 3.81 | 0.89 / 1.62 |  | 6.49 / 9.43 | 6.15 / 7.15 |
| opening each of 1000 connections, µs | 40.7 / 65.0 | 34.6 / 61.4 | 0.76 / 1.21 |  | 6.91 / 8.55 | 6.74 / 8.80 |
| TCP, mixed, 1 socket, µs a message | 0.15 / 0.16 | 0.22 / 0.23 | 0.10 / 0.10 |  | 1.18 / 1.20 | 1.07 / 1.08 |
| TCP, mixed, 64 sockets, µs a message | 1.50 / 1.95 | 3.00 / 3.74 | 0.19 / 0.20 |  | 1.28 / 1.32 | 1.17 / 1.20 |
| TCP, mixed, 256 sockets, µs a message | 5.31 / 5.75 | 11.5 / 12.6 | 0.20 / 0.22 |  | 1.46 / 1.53 | 1.32 / 1.40 |
| TCP, mixed, 1000 sockets, µs a message | 22.4 / 25.4 | 45.3 / 46.4 | 0.24 / 0.31 |  | 1.81 / 1.88 | 1.66 / 1.76 |
| UDP, mixed, 1 socket, µs a message | 0.14 / 0.22 | 0.17 / 0.28 | 0.09 / 0.16 |  | 0.75 / 1.10 | 0.73 / 1.06 |
| TCP and UDP, mixed, 1 socket, µs a message | 0.18 / 0.18 | 0.24 / 0.24 | 0.13 / 0.13 |  | 1.10 / 1.11 | 1.01 / 1.01 |
| UDP, mixed, 256 sockets, µs a message | 1.53 / 1.59 | 0.71 / 0.84 | 0.13 / 0.15 |  | 0.78 / 0.80 | 0.76 / 0.78 |
| TCP and UDP, mixed, 256 sockets, µs a message | 6.49 / 7.87 | 12.1 / 13.3 | 0.21 / 0.29 |  | 1.40 / 1.58 | 1.30 / 1.58 |
| TCP, mixed, 10,000 sockets, µs a message | 359 / 527 | 422 / 497 | 0.65 / 0.82 |  |  |  |

What the numbers include:

- *All stacks but Linux* copy the text four times (into the buffer, the packet, the buffer, and out) and make and check every checksum. *ours, Ethernet* is
  the one to put beside Linux, as that has Ethernet headers too. fastcp and smoltcp are without them. `compare/ethernet` hasn't the empty cells.
- *Linux* also has the system calls, four for a round trip. An empty one takes 78 ns here, so entering the kernel is some 0.3 µs of the 2 µs. The
  rest is its sockets, its memory for packets, its softirqs and the veth pair. It has CUBIC on, which can't be left out, and ours and the others have no
  congestion control here. Timestamps and SACK are off for all. It did not open 10,000 connections, for want of open files.
- *No offloads*: Linux makes 171,683 packets of 1500 bytes for 250 MB, and sums each, as the others do. *Offloads* is a veth pair as it comes. Then
  the same bytes pass in 7642 packets, and nobody makes or checks a checksum. That is no like for like, but it is what two containers get.
  **With it Linux is much faster than we are at bulk with an MTU of 1500**, by two thirds with 64 KiB at a time.
- *Opening*: smoltcp and fastcp need a listening socket for each connection, and look through all. We have one for all. Linux's time is that of
  `socket`, `connect` and `accept`.

fastcp is slower than smoltcp 0.14 with TCP, which made us look for a mistake of ours. The bulk rates are the checksum: smoltcp 0.13.0, from which it comes, gets
13 Gbit/s with 64 KiB in the same program. With many connections its table finds the socket at once, but each poll still asks every socket
whether it has something to send. In samples of a round trip with 256 connections that was about 30 of 32 µs, and one such question costs more than
smoltcp's whole look at an idle socket. With UDP the same shortcut helps, and there it beats smoltcp by far. Its way without the copy (`fastcp, borrows` in the output, for bulk and round trips) got 21.2 / 18.6 Gbit/s
with 64 KiB, 19.5 / 11.8 with 1 MiB and 0.53 / 0.59 µs, so it doesn't pay here. It may with a card that writes to memory, which we can't test.

**On one path.** `sudo tools/compare.sh path 16` has the same client on Linux's sockets ask each server, at an MTU of 1500, with a processor for each
of the two. Linux's server is on a veth pair, ours, smoltcp and fastcp on a TAP device, and ours also on AF_XDP in native mode (copies, on a veth
pair). Best / median of 16 rounds in turns, 25 December 2026. 15 earlier rounds aren't in it: our TAP program then read the clock in each busy turn, which
the others don't. The other columns' best values were alike:

| | Linux, no offloads | Linux, offloads | ours, AF_XDP | ours, TAP | smoltcp, TAP | fastcp, TAP |
|---|---|---|---|---|---|---|
| TCP round trip, 64 bytes, busy, µs | 2.69 / 3.88 | 2.39 / 5.74 | 2.94 / 6.02 | 2.55 / 2.68 | 2.30 / 3.74 | 2.40 / 3.69 |
| the same, 99th percentile | 3.7 / 8.9 | 3.4 / 14.0 | 10.5 / 15.8 | 13.8 / 20.0 | 12.4 / 19.5 | 11.9 / 17.9 |
| UDP round trip, 64 bytes, busy, µs | 2.06 / 3.12 | 2.06 / 3.84 | 2.38 / 3.95 | 1.92 / 1.99 | 1.84 / 2.48 | 1.87 / 2.55 |
| TCP round trip, 64 bytes, asleep, µs | 27.4 / 28.5 | 27.1 / 27.8 | 28.3 / 29.8 | 27.5 / 27.8 | 26.9 / 27.8 | 27.0 / 30.2 |
| UDP echoes, 32 on their way, 1000/s | 748 / 655 | 753 / 666 | 726 / 612 | 520 / 500 | 555 / 544 | 555 / 532 |
| CPU time of both hosts for each echo, µs | 2.68 / 2.98 | 2.66 / 3.00 | 2.52 / 2.92 | 3.10 / 3.20 | 2.95 / 3.04 | 2.96 / 3.07 |
| TCP to the server, Gbit/s | 10.4 / 9.4 | 16.8 / 15.7 | 9.1 / 8.0 | 11.8 / 10.9 | 10.8 / 10.5 | 10.8 / 10.1 |
| CPU time of both hosts, s/GB | 1.06 / 1.20 | 0.58 / 0.62 | 1.22 / 1.30 | 1.19 / 1.30 | 1.25 / 1.29 | 1.21 / 1.38 |
| TCP from the server, Gbit/s | 10.3 / 8.7 | 17.1 / 15.6 | 9.5 / 8.8 | 7.0 / 6.2 | 6.8 / 5.2 | 5.7 / 4.7 |
| CPU time of both hosts, s/GB | 1.07 / 1.30 | 0.59 / 0.62 | 1.33 / 1.48 | 1.95 / 2.14 | 1.96 / 2.33 | 2.26 / 2.60 |

- *Busy*: client and server ask their sockets or device over and over. Asleep, a round trip is ten times as long, and nearly all of it is waking up.
- *The CPU time* is what both processors weren't idle: system calls, copies, checksums, softirqs and wake-ups of both hosts. The softirq of what one side sends runs
  on that side's processor, so the two can't be told apart. The client is the same for all, so differences are the server's and its path's.
- *Medians* of the busy round trips say little. From one round to the next they took either about 2.5 or about 5 µs, whoever answered, and why isn't known. It is a virtual machine with
  neighbors. So compare the best ones, where nobody is more than 0.7 µs from another.
- **Here a stack in user space gains little or nothing.** Over TAP it makes a system call for each frame. Linux needs the least CPU time
  for bulk even without offloads, and about half of that with them. At their best, the stacks over TAP answer UDP up to 0.2 µs sooner than Linux, and ours has a somewhat
  higher rate to the server than Linux without offloads. smoltcp answers TCP 0.25 µs sooner than we do, though our stack alone takes less time in memory. Between
  reading a frame and writing the answer our program takes about 1200 cycles, and smoltcp's 990, which is 0.1 of the 0.25 µs. Of ours, `rn_receive` and `rn_transmit` take
  270 each, a read that finds nothing 250, and the calls to accept, to serve and to ask UDP 240 together, each through the C interface of a shared library. Timestamps, SACK and
  congestion control cost at most 0.04 µs. The rest of the difference isn't explained. In CPU time the three are close over TAP.
- *AF_XDP* has no system call for each frame. From the server its rate is that of Linux without offloads, with somewhat more CPU time. To the server Linux is better.

What this can't say: there is no card here, and so no DMA, interrupt or offload of hardware. Nothing follows for stacks that drive a card themselves, such
as F-Stack or Demikernel, or for ours with zero-copy AF_XDP. Loopback isn't in the tables: it has an MTU of 65536 and makes no segments of 1500 bytes.

**What made it faster**, each measured on its own:
- The text of a long segment (4 KiB or more) for the connection that had the last one goes to its buffer while it is
  summed, and counts only if the sum is right. That saves a pass over bytes that are in no cache: 2 to 9% at MTU 65535. It
  costs a promise. After a segment with a wrong sum, bytes in the free part of that one connection's receive buffer may
  differ (`Discards` in `net/specs/Streams.antt`). Everything else is as before, and nobody can read those bytes.
- A connection with nothing unusual about it goes straight to its endpoint: 15 ns a TCP round trip, and 8 of UDP, since
  the code around it got smaller. The checks are the same.
- The search for our sole address keeps its place, not the address. Taking 16 bytes round a loop cost IPv6 11% of its rate.
- An emptied datagram queue starts again at its front. Before, 256 sockets walked through all entries of all their
  queues, and nearly each one missed the cache.
- A segment that is next in order on an open connection, with an ACK or text and nothing else, is asked for first
  (`is_next`). All else takes a copy of the same code that isn't inlined, so the likely one has no jump tables, and the
  compiler drops the tests that `is_next` answers. A TCP header is written field by field, and its rare options come by value, so
  that the header stays in registers. `Interface::transmit` asks TCP in one place, or the copies would be too much to inline.
  Together: 11 to 13% off a TCP round trip (208 to 184 ns over plain IP, 308 to 267 over Ethernet), the same with 256
  sockets, and 5 to 9% off mixed traffic with up to 1000. UDP takes 9% less over Ethernet, but 3 to 4% more over plain IP.

**Tried and left out:** a connection's fields in the order of their use, so that a segment touches 6 of its cache lines and not 11 (branch
`speed-layout`, which passes all proofs and tests). On top of the above, best / median ns of 24 rounds in turns, at one place of the code:

| | as it is | with it |
|---|---|---|
| TCP round trip, 1000 connections | 337 / 543 | 326 / 490 |
| Mixed traffic, a message, 1000 connections | 257 / 368 | 263 / 329 |
| TCP round trip, 256 connections | 245 / 356 | 247 / 357 |
| TCP round trip, 1 connection | 179 / 189 | 175 / 189 |
| TCP round trip over Ethernet, 1 connection | 260 / 269 | 268 / 277 |

The last row was 3% worse at best in an earlier run too. Few connections over Ethernet matter more than a thousand. It may only be where the code
lies, so it is worth another look if many connections get more important.

## 9. Design: Ethernet, ICMP and routes (M2, M2b)

**The parts.** `Interface` (section 8) holds the `Routes`. `link::host::Host` puts ICMP around it, and works alone with
raw IP packets. `link::station::Station` puts Ethernet around a `Host`. Both have the interface's three calls:
`receive`, `transmit` and `deadline`. `link::setup::station` makes one with all of its room, and nothing is allocated
after that. An application calls `host.ip` for its sockets and `host.ping` for an echo request, whose answer is what
`receive` gives (`Pong`).

| Module | Does |
|---|---|
| `wire::{ethernet, arp, icmp, ndp}` | The formats: RFC 894 and 2464, 826, 792 and 4443, 4861 |
| `net::routes` | Our addresses with their nets, the routes, whose turn it is as a next hop, and which address of ours a packet leaves from |
| `link::control` | A queue of ICMP messages that wait to go out, and how many errors may go out in a second |
| `link::host` | Which ICMP we answer, and turns between it and the sockets |
| `link::neighbors` | Whose Ethernet address belongs to which IP address, for both versions in one table |
| `link::waiting` | Packets whose next hop has no Ethernet address yet |
| `link::station` | Which frames we take, what we answer and ask, and where each packet goes |

**What is proved.** By the contracts of these functions, for every input and with no axioms:

- Each `parse` gives what its spec decodes and refuses the rest, and each `emit` writes what its spec encodes.
- The route that is taken has the longest prefix of those that match, where our own nets count too.
- A packet goes out only to the Ethernet address that the table has, at that time, for its own next hop, or to all
  stations if its destination is a broadcast address of ours. Else it isn't sent. A packet that waited goes out whole.
- An address is used for a minute at most after we were told it, and the table never grows.
- For each slot of the table we ask at most once a second for a stranger's sake, once for our own and once for a gateway, and
  for one address up to three times. A call that finds nobody
  to ask leaves `deadline` in the future.
- An answer to ARP or to a solicitation counts only within 3 seconds of our own question for that very address, and
  one that does is never ignored. A question that somebody sends us never changes an address that is still right.
- A gateway that is known or asked loses its slot to no other neighbor, and a gateway that we want to reach gets a slot at once
  unless other gateways have them all. Nor does a newcomer push out neighbors that we know for something of our own, if they
  have half of the other slots at most (`Guards`). Anybody else may have to wait, for about a second, until one of those who were asked
  has had his time, unless gateways have all slots.
- ARP and neighbor discovery change nothing but this table and the queue of answers: not the sockets, nor the routes.
- An echo reply has the bytes, the identifier and the number of its request. A right request from somebody whom we may
  answer always gets one, but if the queue is full or the reply is too long for the link.
- An error goes out only for a datagram to an address of ours, from a source that is one host and not ours. So there is
  none about broadcasts, groups, fragments or ICMP messages. At most 100 go out, and then none until a second after the first.
  How many exactly is random twice, for a stranger whose own errors are fewer could tell from it what others got, and so
  which ports are open (CVE-2020-25705). Now one second says that with probability 0.53, where 0.5 is a guess, so he needs
  about a quarter of an hour for 20 ports instead of a second for 100. One that is due and has room is always queued.
- ICMP and the sockets take turns, and so do our answers to ARP and all the rest: after one of them the others are asked.
- A frame changes nothing, and is called `Foreign`, only if it isn't Ethernet or is for none of the host, ARP and neighbor
  discovery, each of which has one condition in `Station.antt`. One that is for the host always reaches it.
- An answer to ARP or a solicitation is lost only if its queue has no room. An address that we are told in a question to us
  is taken, unless it is no station's, we have a right one, or no slot is free.
- To send a frame changes what we know of nobody but its next hop, and of him only when he is asked again (`Carries`).
- Whom we want to reach is asked for at once if we don't know him, and in the last 15 seconds of his minute if we do.
- A packet that waits takes an empty slot, or if there is none, that of the oldest for its own hop, or if there is none
  either, that of the oldest of all (RFC 1122, 2.3.2.2).
- `transmit` gives nothing only if there is nothing, or after 16 steps that sent no frame. `deadline` is 0 only if an
  answer, an ICMP message or a released packet waits, or a datagram, a RST or a connection that is in line to be asked.
- If packets wait whose next hops are known, `transmit` sends the oldest of these, and never one that waited for 4 seconds.
- All that `net` proves about UDP and TCP holds, as its own calls and invariants are used and not changed.

**What isn't proved.** These are tested, or only meant so:

- That repeated calls of `transmit` at one time come to an end. It does at most 16 steps a call. Our tests ask until
  nothing is left, and would fail if it went on.
- Which of several slots is taken where more than one would be right: of the neighbors with the lowest rank, of the free
  slots, of the empty ones, of those that are due to be asked, and of packets that are equally old. It is the first.
- That `wake` isn't too early. Then `transmit` would look for somebody to ask, find nobody and set it right.
- That a peer finds us, or we him, over a network that loses frames: there is no theorem over two stations and
  Ethernet, as `tcp` has over a lossy network.
- What Linux does with the calls of `drivers/tap`: that `read` and `write` move whole frames, the clock, and `getrandom`.

**Numbers.** The same as in section 8, with a `Station` on each side and `Medium::Ethernet` for smoltcp
(`tools/compare.sh ethernet`), 24 December 2026:

| Ethernet | smoltcp, IPv4 | ours, IPv4 | smoltcp, IPv6 | ours, IPv6 |
|---|---|---|---|---|
| TCP, MTU 1500, 64 KiB buffers, Gbit/s | 44.4 / 43.5 | 56.2 / 54.4 | 41.7 / 38.1 | 57.8 / 55.0 |
| TCP, MTU 1500, 1 MiB | 33.8 / 32.2 | 43.5 / 41.7 | 31.5 / 29.3 | 43.3 / 41.5 |
| TCP, MTU 9000, 1 MiB | 33.7 / 33.4 | 33.3 / 32.8 | 33.2 / 32.4 | 33.2 / 32.7 |
| TCP, MTU 65535, 1 MiB | 32.3 / 31.2 | 34.2 / 33.1 | 31.7 / 31.2 | 33.8 / 33.2 |
| TCP round trip, 64 bytes, ns | 349 / 366 | 256 / 268 | 362 / 383 | 262 / 276 |
| UDP round trip, 18 bytes, ns | 247 / 261 | 145 / 154 | 312 / 325 | 168 / 173 |
| UDP one way, 18 bytes, M/s | 9.0 / 8.5 | 17.4 / 16.5 | 6.7 / 6.5 | 14.2 / 13.7 |
| UDP one way, 1024 bytes, M/s | 5.3 / 5.1 | 7.8 / 7.5 | 4.4 / 4.2 | 7.2 / 6.9 |
| 256 connections: TCP, MTU 1500, 16 KiB, Gbit/s | 14.1 / 13.5 | 30.1 / 28.6 |  |  |
| 256 connections: TCP round trip, 64 bytes, µs | 13.0 / 13.7 | 0.30 / 0.31 |  |  |
| 256 sockets: UDP round trip, 18 bytes, ns | 4,094 / 4,262 | 264 / 278 |  |  |

At MTU 9000 and 65535 both wait for memory, and which is ahead changes from run to run. On 22 December our round trips were
shorter: 236 ns by best times for TCP over IPv4, 227 over IPv6, and 145 and 143 for UDP. Old and new programs side by side, in turns
on one machine, say that this was our code. Medians of 11 rounds, over IPv4:

| Round trip over Ethernet, ns | 22 December (258d01d) | 0.2.0 | now |
|---|---|---|---|
| TCP, 64 bytes | 247 | 326 | 306 |
| UDP, 18 bytes | 148 | 184 | 165 |
| UDP, 2000 bytes in 2 fragments | 670 | 942 | 762 |

- Fragments: the number of each datagram goes through two permutations since then, which weren't inlined and so divided by a variable.
  Now they are, and the divisors are constants.
- The rest came with the rules that keep strangers from pushing out our neighbors. Rattle's O3 inlines only so much into one function,
  even with `inline(always)`, and the new code was too much: `transmit` became a function of its own. `Neighbors::ready` now answers for
  whoever is known and needs no change, whoever the packet is for, and what it can't answer is never inlined.
- Over IP a TCP round trip is about 20 ns longer than on 22 December. That came in small steps, with what TCP has learned since.

With Linux over TAP (`tools/interop.sh bulk`), at MTU 1500, without offloads and in turns, the median of 5 rounds:

| | smoltcp | ours |
|---|---|---|
| We send | 6.2 Gbit/s | 7.3 Gbit/s |
| Linux sends | 7.2 | 7.9 |
| TCP round trip, 64 bytes | 45 µs | 39 µs |

There every frame costs a system call, and these take most of the time. The rounds differ by up to 1.5x, so of the bulk
times only the first row says something. The round trip is from a run of its own with 8 or 9 rounds, and is mostly Linux waking
up processes: it takes 6 µs in some rounds and 40 in others, for both. What we can count is that both send one frame for one, and
that our host makes 4 system calls where smoltcp's makes 6. It spends 1.4 µs outside of the kernel, and smoltcp's 2.3. It was 3.6 while
the example read the clock once for each of its 64 connections.

**What the routes cost.** Small datagrams over IP packets, before there were routes and now, by the best of 7 to 11 runs in turns:

| | before | now | smoltcp |
|---|---|---|---|
| IPv4, round trip, 18 bytes | 105 ns | 100 ns | 187 ns |
| IPv4, one way, 18 bytes | 23.1 M/s | 23.4 M/s | 12.8 M/s |
| IPv6, round trip, 18 bytes | 117 ns | 109 ns | 233 ns |
| IPv6, one way, 18 bytes | 20.6 M/s | 20.6 M/s | 10.2 M/s |

So nothing is lost any more. A host with one address of a version doesn't look at the routes to choose it.

**What we believe.** ARP and neighbor discovery have no protection, so the question is only when to listen.
- We take the answer to our own question, with neighbor discovery only if it is marked as solicited. Without its
  override flag it doesn't change an address that is still right.
- Who asks for us is taken at his word if he is on a net of ours, we have no right address for him and a slot is
  free. This saves a question before our answer. He can lie, and so can any station that sees our questions.
- Nothing else counts: neither gratuitous ARP nor unsolicited advertisements. So we may use an old address for up to 45
  seconds after a neighbor has got a new one, until we ask again in the last 15 seconds of the minute.
- ARP is answered to a neighbor, and to who has no address yet and looks whether ours is free (RFC 5227). A solicitation
  is answered to anybody on the link with a hop limit of 255, and to all nodes if he has no address.

**Packets that wait.** There is a small table of them, of which each keeps its place for 4 seconds. Nobody else
waits: `transmit` goes on with the next socket. TCP's segments wait like all others, and TCP repeats those that are dropped.

**ICMP.** We answer echo requests that come to one of our addresses. "Port unreachable" quotes as much as 576 bytes allow
over IPv4 and 1280 over IPv6. An error that we receive about a packet of ours goes to the application (`Report`) and changes
nothing. RFC 5927 shows how forged ones can close or slow down connections. That includes "packet too big": a path with a smaller
MTU than ours isn't found, so lower the MTU by hand there until M6 does it safely.

**Where we had to choose.**
- A frame to all stations with a packet to one address is dropped (RFC 1122, 3.3.6), and so is one to any group but the
  solicited-node ones, which only neighbor discovery uses.
- We don't look whether somebody else has our address already, and don't tell anybody that we came. Both are for M8.
- A packet that no route leads to is dropped and counted (`lost`). So a datagram is lost and a connection times out,
  and `send` and `connect` only refuse if we have no address of the version, or if nothing may be sent there.
- A UDP socket sends to one address or to a broadcast address. To a group or to the rest of 240.0.0.0/4 it sends nothing and says so
  (`NoAddress`), with Ethernet or without. `multicast` has sockets of its own for groups.
- What a bound socket sends comes from the address that it is bound to, whatever the way. If that isn't ours (any more), is a broadcast
  address or has another version than the peer, `send` refuses.
- Else the source address is the one whose net has the next hop, by RFC 6724's rules for the scope and the longest prefix,
  but whole prefixes only. Its other rules are about things that we don't have.
- The old form of a broadcast address, with zeros for the host, is an address like others.
- Short frames aren't padded to 60 bytes. Linux and network cards do that.
- There is no loopback. Packets to our own addresses go out to the network. What never leaves a host is refused: 0.0.0.0/8, 127.0.0.0/8
  (RFC 1122, 3.2.1.3), `::`, `::1`, and ::ffff:0:0/96, which are IPv4 addresses in IPv6's form. A packet that says it comes from there is
  dropped too, by UDP, TCP, ICMP, groups and neighbor discovery (`IsUnicast`, `is_single`, `can_answer`): we never send there, so no answer
  would arrive. Only a host without an address yet asks from `::` or 0.0.0.0, and is answered where the RFCs want it.
- Nothing binds to one of these either (`BindError::Inner`), as it would hear nothing. Many write 0.0.0.0 or `::` for all addresses, but
  `None` is that, as it is for both versions. Any other address that isn't ours can be bound to: it hears nothing and can't send until the address is added.

**Differences from smoltcp 0.14.0** that random frames show: smoltcp answers ARP and echo requests from or to a directed broadcast
address, takes frames to any group, and says that it doesn't know a protocol or an option. It learns from any ARP packet
that is sent to it, and has one second between any two questions, where we have it for each address.

**The driver.** `drivers/tap` reads and writes one frame a call, and waits with `ppoll` until the station's `deadline`.
Rattle's library can't attach to a TAP device, so `tools/tap.py` does and passes the descriptor.

### Many segments in one frame

Over TAP the system calls take most of the time, one for each frame. Linux can take many segments of one connection as one frame and cut
them itself, or not cut them at all if they stay on this machine, as with TSO and GSO. Each frame then has a `struct virtio_net_hdr` in
front (VIRTIO 1.2, 5.1.6). `Tap::joining` uses this, and `Tap::new` does as before. Whoever attaches the device chooses (`tools/tap.py --offload`):

- `send`: we write joined frames. Whatever comes is one packet a frame, with its checksum.
- `both`: Linux also gives us joined frames, and leaves the checksum to us for what comes from this machine.

**How it fits.** All of it is in the driver, so no contract of the stack changes. The station makes the same segments as before, each within the
congestion window and the peer's, with SACK as before, and a `Run` (`drivers/offload`) joins those that follow each other: the same IP header but
for the length and its checksum, the same acknowledgment, window and options, and the next sequence number. Only the last may be shorter
or have a FIN. PSH stays if the last has it (RFC 9293, 3.9.1.2). `Run::add` takes one frame at a time from anywhere, so a batch over
many connections can call it. Connections take turns with the station, so the driver keeps 32 runs, and writes a run before anything of the same
connection that can't join it. None is left when `Tap::send` returns, so nothing waits for more.

On receiving, `offload::open` completes the checksum as a network card would, and the station takes the frame as one long segment, of
which it checks the checksum as always. **ACKs:** a joined frame counts as one segment, so one ACK answers up to 64 KiB. RFC 5681, 4.2, wants one for at
least every second full-sized segment, as a "SHOULD". A sender whose window grows with each ACK grows more slowly then, but Linux counts the
bytes that an ACK covers, and answers what its own GRO joined in the same way. Without `both` nothing changes.

**What is proved** (`drivers/offload/specs/Offload.antt`): what we write is a single frame as it was, or one that by VIRTIO's rules is cut into
exactly the frames that were joined, in their order, with each byte of their text, their sequence numbers and flags (`StandsFor`, `Cuts`),
except that PSH is only left on the last. The length, IPv4's checksum and the pseudo-header's sum are right. A frame whose checksum isn't
complete is only taken with `trusts` (`Opens`).

**What is trusted:** that Linux cuts as `Cuts` says and computes the checksums of what it cuts, and with `both` that a frame without
a checksum came as it was sent. Between two programs of one machine only the kernel copies it, and Linux's own sockets trust the same. So `both` is off by
default. When a run is written isn't proved: neither that frames of one connection go out in order nor that none is left. Both are only tested.

**What is tested:** `tools/interop.sh` runs all that Linux asks and most of what we ask in both modes, and with loss, repeats and delays, of joined
frames too.

Best / median, with `examples/host` and Linux as the other side, at an MTU of 1500. One connection has 11 rounds in turns, and several have 5:

| | before | now, without | `send` | `both` |
|---|---|---|---|---|
| From us, 1 connection, Gbit/s | 7.6 / 6.3 | 7.8 / 7.1 | 29.1 / 24.3 | 27.4 / 23.8 |
| From us, 4 at once | | 1.07 / 1.03 | 19.5 / 17.9 | 18.7 / 18.1 |
| From us, 32 at once | | 1.07 / 1.06 | 8.2 / 7.4 | 7.8 / 7.0 |
| To us, 1 connection | 11.7 / 10.5 | 11.5 / 11.2 | 11.4 / 10.7 | 17.9 / 16.6 |
| To us, 4 at once | | 6.9 / 6.4 | 7.2 / 6.8 | 23.3 / 19.8 |
| To us, 32 at once | | 4.4 / 2.8 | 4.1 / 3.2 | 14.4 / 13.1 |
| Round trip, 64 bytes, asleep, µs | 28.6 / 29.6 | 28.3 / 28.6 | 28.5 / 30.7 | 28.4 / 28.7 |

**Several downloads at once without `send`** get 1 Gbit/s together, where one gets 7. Nothing is dropped. The station lets connections take turns, so each
segment is for another socket than the last, and Linux answers each with an ACK: 820,000 for 829,000 segments with 4, and 98,000 for 207,000 with one.
Probably each also wakes its reader up, which we didn't measure. `send` avoids most of it.

## 10. Design: IP fragments (M4b)

**The parts.** `fragments/` knows nothing of sockets, and `link::host::Host` uses it.

| Module | Does |
|---|---|
| `wire::fragment` | IPv6's fragment header, and the way to it past other extension headers |
| `fragments::piece` | Reads a fragment of either version, and says whether it can be part of a packet that we want |
| `fragments::slot` | One datagram whose fragments are coming: its bytes, which of them came, and until when we wait |
| `fragments::reassembly` | A fixed number of slots, and who gets one |
| `fragments::split`, `idents` | Writes fragments, and chooses the numbers that name their datagrams |
| `fragments::sender` | A queue of what goes out in fragments |
| `link::parts` | What the host does with them |

An application sends with `Host::send` instead of `host.ip.send`, and gets what was joined from its socket as ever. A ping's
answer that came in fragments is in `host.parts.whole` (`Pong::is_joined`). `link::setup::Sizes` says how many datagrams
can be joined at a time and wait to be split, and nothing is allocated after that.

**What is proved.** For every input and with no axioms:

- Splitting a payload and joining the fragments gives the payload again, for each MTU from 68 (IPv4) or 1280 (IPv6),
  whatever the order and however often each comes (`joined` in `fragments/lemmas/Identity.antt`, with `read4` and
  `read6`: what we write is read as what it was).
- A datagram is joined only from fragments with the same addresses, number and, for IPv4, protocol, whose bytes don't overlap,
  that all came while one slot waited for it, and that cover it up to one end that never changed. Its bytes are theirs at their
  offsets. So bytes of two datagrams are mixed only if both have the same name within a minute.
- If a fragment overlaps another, or says something else about the end, nothing of that datagram is delivered, and what still
  comes of it within its minute is dropped too. A fragment that came before exactly like this changes nothing.
- Refused, before anything is kept, are: a length that isn't a multiple of 8 but in the last fragment, an empty fragment, an end
  behind the longest packet, a first fragment without the least header of TCP (20 bytes), UDP or ICMP (8), and a first
  fragment of any other protocol.
- A datagram whose fragments all came is delivered in the call that brings the last one, and is heard like a packet that came
  whole: by UDP, TCP or ICMP, with their own checksums. An IPv6 fragment that is the first and the last is taken by itself.
- A datagram keeps its slot for 60 seconds at most from its first fragment, and `deadline` asks for a call then. Each call
  of `transmit` frees one that is due. If its first fragment came and nothing contradicted the datagram, "time exceeded" goes to its
  sender, with the same limit and rules as other errors: none about an ICMP error, none to who can't be answered.
- **Floods.** A fragment of a new datagram always gets a slot. It is a free one if there is one, or else the oldest of
  the same source, and only if that source has none, the oldest of all (`fairness`). So a source can't push out others by sending
  more, once it has a slot. Datagrams are numbered as they begin, so there is an oldest even if many came at one time. Who sends from many addresses can push out all. Then a datagram still comes through if its fragments
  come before as many new datagrams of others as there are slots. A slot is found by looking through all, so have tens of
  them and not thousands.
- A datagram joins at most 128 fragments, or 187 KB at an MTU of 1500, so this only refuses fragments that are needlessly small.
- Every call that sends a fragment sends some of the first datagram that waits (`goes-down`). So each goes out to its last
  fragment, and all fragments of one have the same number.
- Fragments and all other packets take turns, one each. So a long datagram delays an ordinary packet by one packet.
- The numbers go through a permutation, so one comes again only after 49,152 (IPv4) or 2,147,483,647 (IPv6) other datagrams that
  were split. IPv4's permutation changes after each 16,384, since whoever has seen all 65,536 would know the rest for ever.
  Even so, somebody who has seen them all has 1 chance in 16,384 to guess the next one.

**What isn't proved.** These are tested, or only meant so:

- That nobody can guess the next number. The permutation is Feistel's with secret keys and rounds of the generator "Squares", which
  is no cipher. Our test found that a first version, with one multiplication, was too regular.
- That IPv4's numbers don't repeat while old fragments may still be on their way (RFC 6864, 4.3). They do if we split more than
  49,152 datagrams in two minutes, which at 8 KB each is 26 Mbit/s. The checksum of UDP then has to notice (RFC 4963). Send less
  at a time, or use IPv6.
- That `give_up` finds the first fragment readable that it wrote itself. The contract allows it to send no error if it isn't. The lemmas
  `read4` and `read6` say that it is, but aren't used there.
- Which of several free slots is taken. It is the first.
- That the queue for long datagrams isn't filled by one socket. It is one for all sockets and ICMP, and who finds it full gets `Full`.

**Where we had to choose.**
- Overlap with IPv4 drops the whole datagram, as IPv6 has to (RFC 5722, RFC 8200, 4.5). RFC 791 and 815 let the later bytes win.
  RFC 1858 and 3128 show how that gets past filters, and no honest sender makes overlaps, but for one that repeats a datagram
  with the same number in other pieces.
- What we split has DF clear, so routers may split it further. What fits has DF set and the number 0, as before (RFC 6864, 4.1).
- An MTU below 1280 is no good for IPv6, but isn't refused. `Host` needs 68 at least.
- A long datagram and a short one from the same socket may change places.
- Only the first fragment's TTL, class and protocol count. What is joined has no IP options and no extension headers.
- We don't send "parameter problem" for lengths that RFC 8200 (4.5) names, nor for a missing header (RFC 7112). They are only dropped.
- Fragments to a broadcast address are taken for UDP, as whole datagrams are. Those that aren't for us, or whose sender
  can't be answered, take no slot.
- **Path MTU discovery is left out.** RFC 1191 and 8201 take the word of an ICMP message that anybody can forge (RFC 5927), and
  one that TCP could check against its sequence numbers can't be checked for UDP. RFC 8899 finds it without ICMP, which is
  for later. Until then, lower the MTU by hand for a path that needs it. Many paths drop fragments (RFC 8900), so an application
  does better with datagrams that fit.

**Numbers.** One way over IP packets in memory at an MTU of 1500, the median of 9 rounds in turns, and of three such runs, 25 December 2026
(`cargo run --release --features frames -- fragments-bench` in `compare/stack`, with `RATTLE_SO`). Ours is called through C there:

| UDP over IPv4 | smoltcp | ours |
|---|---|---|
| 2000 bytes, 2 fragments | 59.1 Gbit/s | 47.1 Gbit/s |
| 8000 bytes, 6 fragments | 78.6 | 68.8 |
| 65507 bytes, 45 fragments | 54.5 | 58.0 |

There we are 12 to 20% behind with a few fragments. At 0.2.0 it was 19 to 37%, and on 22 December 12 to 17%, with 49.5 Gbit/s for 2000 bytes: a fixed
22 to 25 ns for each fragment, and not the bytes. Section 9 says what was added, and most of that is gone since. Leaving out the second
reading of the header, or summing while copying, gained nothing. But that is our library, compiled apart. In a proved
program, a round trip of datagrams over Ethernet in fragments is faster than smoltcp's, best / median of 9 rounds, 22 December 2026 (`compare/ethernet`
with `udp 4 1500 262144 LENGTH 1`, and for smoltcp a loop that polls once for each fragment):

| UDP round trip | smoltcp | ours |
|---|---|---|
| 2000 bytes, 2 fragments each way | 691 / 697 ns | 658 / 660 ns |
| 4000 bytes, 3 | 1111 / 1147 | 1046 / 1065 |
| 8000 bytes, 6 | 2582 / 2608 | 2305 / 2314 |

Unfragmented packets cost what they did: `compare/whole` is the same
program byte for byte with and without all this, and over Ethernet the best times differ by no more than they do from run to run.

**A bug in smoltcp 0.14.0** that the tests showed: for an ICMP message that it sends in fragments it sums its whole buffer,
with what longer packets left there, so the checksum is wrong.

**Can the contracts be fooled?** A script broke the code in 234 ways, one at a time, and tried to prove it again: 147 early returns of
a result that does nothing, at once and behind a rare condition, 30 calls left out, and 57 bugs made by hand, such as
those behind teardrop and the ping of death. All but one are refused. That one refuses protocol 77 in a first fragment, which we don't
speak, so it is the same program. For about a third the prover only said that an answer in `proofs/` didn't fit any more. For
these we read the contracts, which give the new state as an equation, and say when each result may happen.

## 11. Design: multicast (M8)

It is made for who receives market data: many groups, one or a few sockets, small datagrams, and no time to lose.

**The parts.** `multicast/` stands beside `link::station` and changes nothing in it.

| Module | Does |
|---|---|
| `wire::alert`, `wire::membership` | The Router Alert of IPv4 and IPv6 around a message, questions and the records of reports |
| `address`, `group`, `interface` | What a group's address is, who is in it, and all groups with the hash table that finds them |
| `sockets` | A socket: its port, hop limit and queue, and how many datagrams were dropped because that was full |
| `look` | What a packet to a group is, and which questions are ignored |
| `querier`, `report`, `round`, `message` | When to answer, in which version, and with what |
| `groups` | It all in one: `bind`, `join`, `leave`, `close`, `tune`, `peek`, `take`, `send`, `receive`, `transmit`, `deadline` |
| `filter` | What a driver or a network card has to let in: each group with its MAC, and the ports |
| `station` | `link::station::Station` with groups, and with room of its own for their fragments |
| `setup` | Makes it from sizes. Nothing is allocated after that |

`Groups::changes` goes up whenever a group or port may have come or gone. So a driver compares one number, and reads
`wanted` and `port` again only if it differs. `peek` gives a datagram where it lies in the queue, with the time that the driver gave to `receive`.

**What is proved.** For every input and with no axioms:

- **Who gets a datagram.** Every socket that has the datagram's port, and joined its group for any source or for this one, gets it once,
  unchanged, with its source and time. If its queue is full it doesn't, and then its `dropped` goes up by one. No other socket changes
  in any way. What comes after a call of `leave` or `close` doesn't get to the socket. What is in its queue by then stays there after
  `leave`, and `close` drops it.
- A datagram to a group is dropped only if nobody is in the group, the length or checksum is wrong, the source can't be one, or something
  is between the IPv6 header and UDP: with other extension headers than a fragment's it is dropped (RFC 8200 wants them to be read).
  Between fragments it may also be lost, see below.
- **Who gets the result of `receive` is told if a datagram was put together** (`Got::Joined`): then its bytes are in `parts.whole`, and not in the frame.
- **What the network is told is the merge of all sockets** (RFC 9776, 3.2), also what a driver lets in (`complete` in
  `lemmas/Filter.antt`: a socket is in a group exactly if a slot of the filter has it). If a socket joins or leaves and the merge
  stays the same, nothing is reported. Else it is told twice (RFC 9776, 5.1), the second time 0.1 to 1 seconds later. When exactly is
  drawn from the caller's `random`, so it is as random as that.
- **With a full table, a group can be joined right after another was left** (`room-after` in `lemmas/Interface.antt`), also if `transmit` wasn't
  called between the two. For the leaves that have still to be told there are 32 slots more than `Sizes::groups` (`setup::LEFT`). While these
  suffice, every leave is told twice. If more groups are left before a `transmit`, a new one takes the slot of a group whose leave was told
  once, if there is any, or else of one whose leave then isn't told at all. Routers go on sending that one until they ask for it in vain.
- **What was joined or left is told before all answers** (`ReportsAll`), with the next `transmit` that isn't a datagram's turn.
- **No group waits for ever** (`within` in `lemmas/Turns.antt`). With n slots, a change is told by one of the next 2n reports, whatever is asked
  meanwhile. That holds for `clear` too: it is as so many calls of `leave`, one after the other (`LeaveInTurn`), and it is never silent when a group's last member goes (`clear-tells`). An answer that is due is told by one of the next 2n reports that aren't about changes. IPv4 and IPv6 take turns, and each report goes
  on behind the last group told.
- **A question about a group that we are in is answered before its time is up** (`lemmas/Owed.antt`), if `transmit` is called when `deadline`
  says so, and then again until it has nothing: one call is one packet, and with a thousand groups and an old router the answer is a thousand
  packets. `question` makes the debt, `transmit` keeps or pays it, and `deadline` isn't later than it. The times that this needs hold from the
  setup on (`timely` in `lemmas/Setup.antt`). A question's time below 100 ms counts as 100 ms, and after an answer a group is silent for 100 ms, so who asks more
  often gets one answer for all.
- **Every question is heard unless the specification has a reason to ignore it** (`heard` and `ignored` in `lemmas/Look.antt`), and
  these are all:

  | A question is ignored if | RFC |
  |---|---|
  | its TTL or hop limit isn't 1 | 9776, 4; 9777, 6.2 |
  | it has no Router Alert (but IGMPv1's needn't) | 9776, 9.1 ("SHOULD"); 9777, 6.2 |
  | the MLD source isn't link-local | 9777, 6.2 |
  | the checksum, length or type is wrong | 9776, 4.1.2, 4 and 7.1; 9777, 5.1.2, 5 and 8.1 |
  | it was sent neither to us, nor to all systems, nor to a group that we are in | 9776, 4.1.12; 9777, 5.1.15 |
  | its source can't be a host: a group, a broadcast address, loopback, or ourselves. 0.0.0.0 is accepted for IPv4, since switches use it | none, see below |
  | it is a general one for IPv4 and was sent to a group | 9776, 9.1 ("SHOULD") |
  | it is a general one for IPv4, was sent to our own address, and we reach its source only by a router, or not at all | against 9776, 4.1.12: see below |

  Any other to our own unicast address is accepted, as both RFCs demand, and some switches send them (`alone` in `lemmas/Station.antt`).
- **Hostile messages.** No packet changes who is in a group, or takes a slot. Others' reports do nothing. However many
  questions come, a group is told of at most once in 100 ms, but for its own changes.
- Strangers' fragments take no room: a fragment is kept only if some socket wants its source and group.
- Our reports have TTL 1, a Router Alert, and a link-local source for MLD, or `::`. No datagram is sent with a TTL of 0.
- While an older router is heard, its version is spoken, for the time that RFC 9776 (8.12) and RFC 9777 (9.12) give. **Only a general question
  to 224.0.0.1 or ff02::1 counts for this,** since no router forwards those (`strangers` in `lemmas/Modes.antt`).
- **After `disable_old_modes`, nothing that comes ever changes how we talk:** each report is one of IGMPv3 or MLDv2 (`lemmas/Modes.antt`,
  for `Groups` and for a whole `Station`). An old question is then answered like any other, in time and with a pause of 100 ms. All
  other promises hold with old modes and without.
- 224.0.0.1, ff02::1 and groups of scope 0 and 1 are never reported.
- `Station` keeps all that `link` promises. A frame that `link` has a use for is handled as before.
- Reports and datagrams take turns, and so do groups and all else, so neither holds up the other for more than one packet. IPv4's and
  IPv6's reports take turns too, but one that is about changes comes before all answers of both.
- **Setup gives what `Sizes` says:** so many slots, members, sockets, places in queues and places for fragments, and nothing is owed yet.

**What isn't proved.**

- That answers are spread evenly. When a change is repeated follows from `random` in the contract of `transmit`, and when a general question is answered
  follows from it in `Querier`'s. But when each group answers within that is only bounded in the contracts of `Groups`, so there an answer that
  always came at the same moment would pass. And nothing says that the caller's `random` is random.
- What is lost while more than `parts` datagrams come in fragments at a time: see "Where we had to choose".
- How often `transmit` has to be called, and what is late if it isn't: the bounds are numbers of reports, and not times.
- That a driver's filter lets the questions and fragments in. `filter.rt` lists what it needs, and only the groups in it are proved.
- That `Got` and the other results of `receive` are fast, or what the driver does with the filter.
- That a network card or switch follows. `tools/multicast.py` tests one that does.
- That no ICMP error is sent about a datagram to a group. It follows from `link`'s contract, and is tested, but isn't stated for `Station`.

**Where we had to choose.** Please look at these:

- **Loopback is off by default,** as in smoltcp, and unlike Linux. `tune` turns it on for a socket: then what it sends also goes to all
  our own sockets in the group.
- **A datagram for a group that is longer than the MTU isn't sent** (`TooLong`). Joining works for up to 65,507 bytes.
- **An old question to one of our own addresses changes no mode.** RFC 9776 (4.1.12) says that "a system MUST accept and process any Query whose
  IP Destination Address field contains any of the addresses (unicast or multicast) assigned to the interface". We answer it if its source is on our link, but as
  IGMPv3 or MLDv2, and that is less than the RFC wants. A TTL of 1 doesn't show that a packet is from the link: who is n routers away sends it with n + 1.
  So otherwise anybody on the internet could keep us from naming sources for minutes, with 28 bytes. The price: a switch that knows only IGMPv2 and asks
  each station at its own address can't read our answers, and cuts us off. RFC 2236 (9) has such questions go to 224.0.0.1, so it would break that RFC.
- **A question whose source can't be a host is ignored,** which no RFC says. Sources outside our nets are accepted, since such queriers exist, and
  to ignore one would cut us off. But a question about all groups that they, or 0.0.0.0, send to our own IPv4 address is ignored, for it could come from
  anywhere, and the answer is long.
- **The pause before a change is told again is at least 100 ms.** The RFC wants a time "chosen at random from the range (0, [Unsolicited Report Interval])", but
  two reports that follow each other at once are lost together.
- **A leave may stay untold** if more than 32 groups are left and others joined in a full table before a `transmit`. The new groups count more. Call
  `transmit` after 32, or ask for more `Sizes::groups` than you need.
- **One question of 52 bytes can draw 1.1 MB of reports** if we are in 1000 IPv6 groups with 64 sources each, and again after 100 ms. With MLD it has to come
  from the link. With IGMP it has to go to 224.0.0.1, which no router forwards, or its source has to be on our link: somebody elsewhere has to forge
  that, and routers should let nothing in from outside that says it is from inside. It costs our link more than us. A pause that grows with the size of the answer would help, but a right router might ask again within it.
- **Four small fragments can push out a feed's datagram** if `parts` is 4: the one that began first makes room. They have to be for a group that we are in, and from a source
  that a socket wants, so name sources, or ask for more `parts`. The port doesn't count, for only the first fragment has it.
- Unicast to a port that only a socket in `groups` has gets "port unreachable", since such sockets only get what goes to a group. For both, bind
  one in `link` too.
- **Sockets name only the sources that they want,** and none that they don't (RFC 5790 has the same subset). So a group is told as "any", or as a list.
- One group has room for 64 members at most, that is pairs of socket and source. A limit on sources "MUST NOT be less than 64 addresses per list"
  (RFC 9776, 2), so choose 64 for `Sizes::members`. Fewer save memory, if you know that they are enough.
- A socket that has a group for any source can't also join it for one, and the other way round (`IsMember`).
- A socket needs a source for 232.0.0.0/8 and ff3x::/32 (RFC 4607, 4604). An old router is told of these as of any group, though, for it has no other words.
- **Old modes are on by default, and trading networks should turn them off** if all their routers and switches know IGMPv3 or MLDv2. A
  single forged question of IGMPv1, IGMPv2 or MLDv1 otherwise keeps us from naming any source for more than four minutes. Both RFCs recommend "a configuration option to disable" these modes, that "SHOULD be
  disabled by default" (RFC 9776, 7.2.1, and RFC 9777, 8.2.1). It is `Groups::disable_old_modes`: one switch for IPv4 and IPv6, and the
  contract only lets it be called before anything has come. Neither RFC says what a host then does with an old question. We
  answer it in the new format, since a right router can read that, and silence could cut off a feed. A router that really is old can't
  read it.
- We have no log, so an old question isn't logged either. Both RFCs say that a host that knows SSM "SHOULD log an error" then.
- A question about sources is answered with the group's whole state, and not only with the sources that it names (RFC 9776, 5.2). It is never less than what was asked.
- Who hears another's report doesn't keep silent for it. With IGMPv2 that would be allowed, and with IGMPv3 there is no such rule.
- Leaving isn't told to an IGMPv1 router, which has no message for it.
- A datagram to a group in a frame for our own MAC is accepted, as some access points convert them, but not if it is in fragments.
- When our link-local address changes, no new report is sent (RFC 9777, 5.2.14, "SHOULD").

**Tests.** `sudo tools/multicast.py` runs all with Linux, in a network namespace of its own:

- **A switch that drops what isn't reported.** This is what cuts off feeds in practice. It asks with IGMPv3, v2 or v1 at 224.0.0.1, or with IGMPv3 at our address alone, forgets
  a group that isn't reported for two intervals and an answer's time, and loses as many of our messages as a robustness of 2 can bear: every second
  about a group. Over nine intervals not one datagram in six groups was missing. With all reports lost it cut off all of them, so it does look.
- Linux and our side answer the same questions with the same records. Both sides' datagrams arrive.
- 500 groups are all told within the second that the question gives.
- One forged question of IGMPv1 or IGMPv2, with old modes and without: with them, sources are named no more, and without them all goes on.
- Two sockets in a group, sources that aren't wanted, groups that share a MAC, fragments among 10,000 of strangers, a full queue, wrong
  and hostile messages, and 200,000 questions a second.

`tools/compare.sh test` runs 600 random histories over both IP versions next to a model of a router, that knows only our reports and must always know who is in which
group. Then it changes bytes of right frames at random, 400,000 times. Half of both run without old modes. It also forges an old question of each
kind, MLDv1's too, and looks at the answers to it and to a right one four minutes later.

**A bug in smoltcp 0.14.0** that the tests showed: over IPv6 it reports "change to include" of no source when it joins, and "change to exclude" when it
leaves. That is the wrong way round (RFC 9777, 5.2.13), so a router takes a join for a leave.

**Numbers.** `tools/compare.sh multicast` on Ethernet frames in memory at an MTU of 1500, 24 December 2026, on a machine that others used too.
Each is the median of 5 processes in turns. `receive` is the time from a frame in memory to its bytes in the application's
buffer, for each of 200,000 datagrams by itself, and has the 21 to 24 ns in it that reading the clock takes. smoltcp is asked with
`poll_ingress_single`, its shortest way. The groups take turns.

| Receive, median / 99th percentile, ns | smoltcp IPv4 | ours IPv4 | smoltcp IPv6 | ours IPv6 |
|---|---|---|---|---|
| 18 bytes, 1 group | 66 / 106 | 59 / 79 | 66 / 175 | 67 / 94 |
| 64 bytes | 66 / 155 | 60 / 74 | 66 / 98 | 67 / 87 |
| 256 bytes | 68 / 152 | 67 / 81 | 69 / 140 | 73 / 92 |
| 1400 bytes | 96 / 180 | 90 / 129 | 97 / 193 | 96 / 139 |
| 18 bytes, 16 groups | 67 / 139 | 59 / 79 | 68 / 158 | 67 / 89 |
| 18 bytes, 256 groups | 127 / 235 | 62 / 78 | 137 / 276 | 68 / 100 |
| 18 bytes, 1024 groups (IPv6: 1023) | 279 / 552 | 62 / 114 | 293 / 506 | 68 / 119 |
| Dropping one that nobody joined, 1 group | 39 / 53 | 39 / 47 | 51 / 154 | 54 / 64 |
| Dropping, 1024 groups (IPv6: 1023) | 441 / 540 | 43 / 58 | 485 / 1238 | 52 / 94 |
| Unicast, 18 bytes | 68 / 96 | 53 / 67 | 70 / 176 | 61 / 92 |

| One way, million/s | smoltcp IPv4 | ours IPv4 | smoltcp IPv6 | ours IPv6 |
|---|---|---|---|---|
| 18 bytes, 1 group | 9.5 | 17.9 | 8.6 | 17.1 |
| 64 bytes | 6.4 | 16.6 | 8.2 | 16.0 |
| 256 bytes | 8.5 | 14.0 | 7.3 | 12.9 |
| 1400 bytes | 4.5 | 5.5 | 3.0 | 4.9 |
| 18 bytes, 256 groups | 6.1 | 18.3 | 5.4 | 16.9 |
| 18 bytes, 1024 groups (IPv6: 1023) | 3.1 | 18.2 | 2.2 | 15.9 |

smoltcp looks through a list of groups, and we have a hash table. With one group we lead by 1 to 7 ns in the median
over IPv4, and over IPv6 we are level: from 1 ns ahead to 4 behind.
**Receiving from a group takes 6 ns longer than our own unicast**, so M8's "no slower than unicast" isn't met. Part of the work is more: a group's
members are looked through, and each datagram is stored with its time.

Unicast doesn't pay for it. `compare/whole` and `compare/ethernet` against the commit before, 15 runs each in turns: round trips differ by
-0.7 to +2.2%, and packet rates are 2.5 and 3.5% higher, all of which is noise. The bulk rates vary more from run to run than they differ. Unicast through `multicast::Station` takes 1 ns
longer than through `link`'s for IPv4, and 4 ns for IPv6.

**Can the contracts be fooled?** A script broke the code and tried to prove it again. It tells "refused", "accepted" and "didn't run" apart, and was checked with a change that does nothing and one that does harm.

| Changes | Tried | Accepted |
|---|---|---|
| A result that does nothing, or a wrong constant, at once | 168 | 1 |
| The same behind a condition that the prover knows nothing of | 168 | 1 |
| A call or an assignment left out | 120 | 0 |
| Bugs by hand | 57 | 1 |

What was accepted: `mix` could give 0 for every group (counted twice), and with an old router a general question could use its whole time for the first step, and not half. Both
change only how evenly answers are spread, and never whether they are in time, and both are refused by now. For 66 of the calls left out and 20 of the bugs by hand, the prover only said that an answer in `proofs/` didn't fit any more.
Of those 20, `tools/compare.sh test` finds 9, and for the other 11 we found the line of the contract that forbids it. For the 66 we didn't look one by one.

The setting without old modes came later, with 22 more bugs by hand: the setting is ignored, always or for one version, time or random number; a question
or an answer turns it on again; only one IP version follows it; old questions are ignored, or answered too often or too late. None is accepted, and
the contract itself forbids each. Receiving isn't slower than before it: 59 against 60 ns over IPv4, and 64 against 64 over IPv6.

**A security review** then broke `setup` and the constructors in seven ways that the contracts accepted: a stack that never answers, or that has no room, still passed. It also
found that one packet from the internet could switch the mode for minutes, that under many old questions high slots and all of IPv6 were never told, that a change could be repeated after 1 us,
and that a full table refused a new group for up to a second after a leave. All of it is fixed as said above, first in the contracts. 49 bugs by hand
against the new clauses, the seven among them, gave: 26 refused, and for 23 an answer in `proofs/` didn't fit any more. For 22 of these the contract has
a line that forbids it. The other is a cap of 65 members in place of 64, which no proved caller can meet, and which a test finds.
`tools/compare.sh test` has the attacks as tests now (`compare/stack/src/groups/attacks.rs`).

**Changing groups,** median of 20,001 changes on the same machine, each with a clock read of about 20 ns in it. In the table's first rows every slot that `Sizes` asked for is in use:

| Slots asked for, groups that we are in | `join` | `leave` | `leave`, `join` and the frame that tells both |
|---|---|---|---|
| 1, 1 | 63 ns | 48 ns | 0.24 us |
| 256, 256 | 155 ns | 52 ns | 0.86 us |
| 1024, 1024 | 420 ns | 64 ns | 3.3 us |
| 2048, 1 | 82 ns | 67 ns | 2.9 us |
| 2048, 256 | 192 ns | 74 ns | 3.4 us |
| 2048, 1024 | 444 ns | 86 ns | 4.7 us |

A `join` looks for a free slot from the first on, and a report looks at all slots, so don't ask for many more than you need. How long the router or
switch then takes to send the new group is up to it.

## 12. Design: selective acknowledgments and CUBIC (M5, M6)

**Parts.** `tcp/src/blocks.rt` writes the blocks that we tell, `scoreboard.rt` keeps those that the peer tells, `cubic.rt`
is the window's curve, and `congestion.rt` decides with these what to send again. `Config::sack` and `Config::is_cubic`
turn them on. Both are on in the examples, as they are by default in Linux.

**What we tell (RFC 2018, 2883).**
- `receive` keeps 16 runs of text behind a gap, the latest first, so the first block is the one that the last segment
  went into. There are up to four blocks, or three beside timestamps.
- Text that came twice is told once, as the first block (DSACK). One such range is kept, and a newer one replaces it.
  Only what lies within one receive window before RCV.NXT is told, and only with an ACK that is due anyway, so the limit of
  10 ACKs a second for old segments holds with blocks too (`attacks repeats` in `compare`).
- Blocks go only with ACKs that have no text. If text goes first, the ACK stays due.

**What we make of the peer's.**
- The scoreboard has 16 ranges, relative to SND.UNA. One that doesn't fit is forgotten, so what it had goes out again. Up
  to 17 holes in one window cost nothing. More do: with 128 separate losses in about 500 segments, 319 segments go out
  that the peer has, and it takes a timeout and 2.9 to 3.2 s (`attacks holes` in `compare`). Without SACK that takes 6.4 s.
- Blocks outside of the flight, and those upside down, are ignored. A block frees no data, as the peer may take it back
  (RFC 2018, 8), and a timeout clears the scoreboard.
- A segment is lost by RFC 6675's `IsLost`: three ranges, or more than two segments' worth, are above it. All that the
  peer lacks before the last such place counts as lost. `flight - credit` is its `pipe`. While a probe of the tail is in
  flight, a block that ends with it is enough.
- Limited transmit (RFC 3042) works with SACK and without.

**CUBIC (RFC 9438)** counts in integers, and `tcp/specs/Cubic.antt` bounds how far it may be from the real formula. In the
tests it is at most 0.043 % off the formula in floating point. It has fast convergence and the Reno-friendly region.

**What makes cwnd grow, and how far** (`Acknowledges`, `Notes`, `Measures` and `Times` in the specs).
- An ACK of new data makes cwnd grow only if it was used, and then it has to, in slow start and after it, with NewReno and
  CUBIC (RFC 9438, 5.8). It is used if it had no room for one more full segment when there was last nothing more to send.
  So Nagle's algorithm and rounding to segments don't slow a bulk transfer down. Neither the application nor the peer's
  window can make it grow without that. CUBIC's time stands still meanwhile, and its curve goes on where it was.
- cwnd doesn't shrink then, but for RFC 5681's restart after an idle time: what was once used may still go out at once.
- CUBIC's round trip is what our own clock says about segments that we sent once. The timestamps that the peer echoes go
  only into the retransmission timeout, since a peer that echoes old ones would otherwise get CUBIC to aim as far ahead as
  it likes. As long as nothing is measured, CUBIC aims at where its curve is now, which is slower.
- By Karn's algorithm, no time is taken of a segment that went out twice, nor of one that was in flight when another did.
- After a timeout, ssthresh comes from the flight or from cwnd, whichever is less. RFC 5681 defines FlightSize by what isn't
  acknowledged yet, and that also has all that the peer holds behind a gap: one segment that was lost twice gave an ssthresh
  of ten times cwnd. In NewReno's recovery ssthresh takes the place of cwnd, which each duplicate ACK inflates there.

**Goodput** in Mbit/s, simulated: a link of 100 Mbit/s with a queue of one round trip, 60 s, the mean of five runs, a
retransmission timeout of at least 1 s. Loss is random. `tools/compare.sh loss` gives the table.

| Round trip, loss | NewReno | SACK, NewReno | SACK, CUBIC | smoltcp, Reno | smoltcp, CUBIC |
|---|---|---|---|---|---|
| 10 ms, 0 | 94.0 | 95.3 | 95.4 | 68.9 | 50.5 |
| 10 ms, 0.1 % | 43.7 | 43.0 | 47.7 | 32.3 | 32.9 |
| 10 ms, 1 % | 8.5 | 11.2 | 13.5 | 7.8 | 11.1 |
| 10 ms, 5 % | 1.2 | 1.9 | 2.1 | 0.5 | 0.8 |
| 50 ms, 0 | 0.7 | 92.6 | 93.7 | 69.7 | 28.0 |
| 50 ms, 0.1 % | 9.3 | 9.6 | 11.4 | 7.6 | 9.7 |
| 50 ms, 1 % | 2.6 | 2.5 | 3.0 | 2.0 | 2.9 |
| 50 ms, 5 % | 0.7 | 0.8 | 0.9 | 0.4 | 0.5 |
| 100 ms, 0 | 1.1 | 86.9 | 91.0 | 27.7 | 26.8 |
| 100 ms, 0.1 % | 5.0 | 4.8 | 5.6 | 3.9 | 6.2 |
| 100 ms, 1 % | 1.3 | 1.3 | 1.6 | 1.1 | 1.7 |
| 100 ms, 5 % | 0.4 | 0.4 | 0.5 | 0.3 | 0.4 |

- At 100 ms and 0.1 %, smoltcp's CUBIC is ahead of ours. We don't know why yet.
- Five runs are few at 0.1 and 1 %. Over 40 runs, ssthresh from the lesser of flight and cwnd costs 1 to 3 % at 1 % loss,
  where timeouts are frequent, and nothing measurable at 0.1 %. The other rules cost nothing.
- NewReno without SACK crawls at 50 and 100 ms: slow start overruns the queue, many segments of one window are lost, and
  it repairs one hole each round trip. A peer without SACK gets this. RFC 6582 has no better.

**What it costs without loss.** `compare/whole` with SACK and CUBIC off, against `main` before them, in alternating runs
(120 each, by the best times, since the medians differ more from run to run): round trips take 1 to 2 % longer over IPv4 and
4 % over IPv6 (64 bytes: 197 ns, was 193), and bulk transfers differ by less than 2 %. It is what each segment now carries for
the blocks, and the checks for text that came twice and whether cwnd is used. It was 4 to 7 %, until `wire::tcp::read_options`
got a short way for a segment without options.

**Tail loss.** If the last segments of a message are lost, no later ones tell of it, and only the retransmission timeout
notices. So we send a tail loss probe (RFC 8985, 7) on connections with SACK, unless `Settings::tail_probe` is `None`.
- It comes after two smoothed round trips without an ACK of new data, and a bit: 2 ms as in Linux, or `tail_probe` if only
  one segment is in flight, whose ACK the peer may delay. The default, 50 ms, is above the 40 ms of Linux and our own 10 ms.
  Before a round trip was measured it is one second.
- It is new text if there is some and the peer's window has room, else the last segment again, with the FIN if that was sent. Neither
  Nagle's algorithm nor cwnd holds it back, so there can be one segment more than cwnd in flight.
- There is no second one before a round trip was measured on new data. Nor is there one in recovery, against a window of 0,
  before the handshake is over or in TIME-WAIT.
- It is no sign of a loss. cwnd, the RTO, and the time at which a silent peer is given up stay as they are. The
  retransmission timer starts again from the probe.
- If the ACK for it has a block, there is a hole below, which goes out at once although fewer than three segments are above
  it. RFC 8985 leaves this to RACK. We need only one comparison for it (`lost_for` in
  `tcp/specs/Congestion.antt`).
- If the probe itself filled the hole, cwnd gets smaller once more is acknowledged. A DSACK or a second ACK of the same
  says that nothing was lost, and then it stays (7.4).
- `Endpoint::next` says in its contract when the probe comes, so a stack that forgets it isn't proved (`Watches`), and
  `net` wakes for it (`Sleeps`).

We differ from the RFC twice:
- If the timeout comes first, it does its usual work. The RFC would have a probe at that time instead, and the timeout an RTO later.
- We also probe while the peer reports blocks but no loss is declared yet. RACK's reordering timer does that in the RFC.

The time in ms until the peer has a message of 1 to 10 segments of which the last are lost, with a shortest timeout of
200 ms. smoltcp's is a second. `tools/compare.sh stack tails` and `tools/tails.py` give all cases:

| Round trip, lost | Ours to ours, before | Ours to ours | Ours to smoltcp | smoltcp to ours | Ours to Linux, before | Ours to Linux | Linux to Linux |
|---|---|---|---|---|---|---|---|
| 0.1 ms, last 1 | 210 to 220 | 2 to 51 | 2 to 50 | 1000 to 1010 | 201 | 3 to 5 | 205 to 208 |
| 0.1 ms, last 2 or 3 | 210 to 230 | 3 | 3 | 1000 to 1010 | 201 to 204 | 3 to 5 | 5 to 12 |
| 1 ms, last 1 | 212 to 223 | 6 to 55 | 5 to 54 | 1001 to 1012 | 201 to 207 | 8 to 10 | 206 to 209 |
| 1 ms, last 2 or 3 | 213 to 234 | 6 to 8 | 6 to 7 | 1001 to 1012 | 202 to 203 | 9 to 12 | 12 to 19, at times 220 |
| 20 ms, last 1 | 240 to 270 | 120 to 153 | 100 to 133 | 1010 to 1040 | 212 to 235 | 87 to 110 | 235 to 257 |
| 20 ms, last 2 or 3 | 260 to 300 | 72 to 125 | 72 to 105 | 1010 to 1040 | 231 to 259 | 109 to 131 | 95 to 119, at times 330 |
| 100 ms, last 1 | 373 to 470 | 373 to 470 | 263 to 360 | 1050 to 1160 | 499 to 740 | 415 to 531 | 386 to 473 |
| 100 ms, last 2 or 3 | 473 to 580 | 352 to 580 | 352 to 470 | 1050 to 1160 | 622 to 841 | 526 to 632 | 356 to 561, at times 790 |

- At 100 ms our timeout, which is the round trip and four times its variation but at least 200 ms, comes before two round trips. Linux adds
  its 200 ms to the round trip instead.
- Towards Linux our FIN follows right behind the text, so there is always more than one segment in flight.
- With one segment in flight Linux waits 200 ms for a delayed ACK, and we 50 ms.
- If the probe is lost as well, the timeout comes after it as it did before.
- Without a loss we never sent a segment twice with round trips of 0.1 to 100 ms, delayed ACKs, and delays that change by
  up to a round trip, or by 2 ms at 0.1 ms, 470 000 segments in all.
- If 10 % of the ACKs get lost at 0.1 ms, 200 messages of up to 30 kB take 0.6 s, and 14.5 s without probes.
- To the peer a repeated probe is old text, and it answers such at most 10 times a second. If that swallows the answer, the
  timeout asks again.
- If the DSACK for a needless probe comes only with an ACK of later text, since the one before was lost, cwnd still gets smaller.
- For bulk transfers with loss the probe changes nothing up to 3 %. At 10 % goodput is 0 to 19 % higher.
- `next` works out the time of the probe each time it has nothing more to send. With SACK a round trip in memory takes 3 to
  7 % longer (64 bytes: 208 ns, was 196), and without it up to 3 %. Bulk transfers differ by less than they vary.

**Lost ACKs, and how long RTO stays backed off.** A round trip that an ACK of new data shows sets RTO, and nothing else brings it
down (`Measures`, `shown`), but for RFC 6298's 3 seconds after a lost SYN. That is the timed segment's, and while none is timed, as after anything was sent again, the timestamp's.
- After a lost ACK the peer sends its oldest text again, and gets an ACK for all it sent. RFC 7323, 4.3 takes the timestamp of a
  segment that doesn't begin after Last.ACK.sent. Our contract asked that the segment span that number, so we echoed the
  timestamp of the first time, and the peer measured its own timeout. Each lost ACK then made RTO grow by more than it was, up to 60 s.
- Without timestamps Karn's rule leaves only new text that is acknowledged at the first try. If a flight gets one ACK and a
  share p of them is lost, RTO doubles again before that with a chance of p + (1 - p) p. From p = 0.29 on this is more than a
  half, so the mean time has no bound but RTO's 60 s. With timestamps it is p, and so 0.5. We keep the rule: once the path takes
  longer than RTO, only a measurement tells, and all would go out twice for ever without it.
- Linux's receiver drops old text before it looks at the timestamp (`tcp_validate_incoming`, 6.12), so towards Linux we
  still measure the timeout. An ACK that comes with a DSACK would tell. We don't use that yet.
- A SYN-ACK that comes again gets a challenge ACK with the old timestamp, since anyone may have sent it. That gives one round
  trip too long at the start of a connection whose ACKs are lost.

Seconds for 200 messages of up to 30 kB one way, ours to ours, with a round trip of 1 ms and an RTO of at least 200 ms: the median of
ten runs that end after an hour. Without timestamps nothing changed. `tools/compare.sh backoff` gives all cases:

| ACKs lost | No SACK, no timestamps | SACK, no timestamps | Timestamps, before | Timestamps | Both, before | Both |
|---|---|---|---|---|---|---|
| 10 % | 15 | 1.4 | 29 | 12 | 1.7 | 1.5 |
| 30 % | 492 | 41 | 3600 | 111 | 794 | 21 |
| 50 % | 3600 | 3600 | 3600 | 1000 | 3600 | 372 |
| 60 % | 3600 | 3600 | 3600 | 3066 | 3600 | 1184 |

If the round trip goes from 1 ms to 3 s and stays, 4 or 5 segments go out twice, and RTO reaches 8.2 s.

**Left out, and why.**
- **RACK (RFC 8985)** needs the time at which each segment was sent, so a list as long as the flight.
- **PRR (RFC 9937)** paces recovery. We follow RFC 6675, which halves at once and then sends as `pipe` allows.
- **RFC 6675's rules 3 and 4 of `NextSeg`** (segments not yet known to be lost, and the rescue retransmission). The
  timeout does their work.
- **HyStart++ (RFC 9406)** would end slow start before it overruns the queue.
- **Undoing a spurious timeout** (RFC 5682, 4015). Timestamps would tell.
- **RFC 7661** would also make cwnd smaller after a time in which the application sent little. Ours only stops growing.
- The specs don't say that text is told as a repeat if its segment has the FIN that closes the peer's side.

## 13. AF_XDP

Linux and we share four rings and a buffer of chunks of 2048 bytes. We see the kernel as the other thread of each ring. C opens
the socket, and its contract hands over our half of the rings with all chunks. After that all is Rattle: atomics with proofs,
with no call for a frame and no axiom for one.

| Part | What it does |
|---|---|
| `drivers/xdp/open.c`, and the crate `drivers/xdp` with the axiom | opens a socket |
| `drivers/xdp/rings` | our side of the rings, proved |
| `drivers/xdp/line` | the loop's steps `receive`, `send` and `wait`, for a `multicast::station::Station` |
| `drivers/netlink` | what Linux says of its routes, addresses and neighbors, and what we ask it, proved |
| `drivers/xdp/filter` | the XDP program (`ours.c`), and the process that attaches it, opens all sockets and starts ours (`start.c`) |
| `examples/shared` | servers and groups on Linux's own address |

**What is trusted**, beyond what any proved program here trusts:

- **One axiom, the contract of `xdp_open`.** `drivers/xdp/rings/specs/Kernel.antt` says in nine statements, K1 to K9, what it
  assumes of Linux, each with its place in the kernel's source, and what it doesn't assume. In short: the kernel moves only its
  own index of a ring, writes an entry before it publishes it, touches a chunk only while it has it, and gives it back at most once.
- **`drivers/xdp/open.c`**, some 250 lines of C, which has to keep to what makes that true, and the C compiler and linker.
- **The machine code.** With foreign code, Rattle's verdict is about MIR. The backend and libc are trusted too.
- **Who leads frames to the socket (K9).** For native mode Linux takes no lock on that way, and relies on one writer. An XDP program
  that breaks this has Linux write from two processors at once, and then a chunk may come back twice. So for memory safety we
  trust `ours.c` and `start.c` to redirect only from the socket's own device and queue, and that no other program does it: not one in a
  cpumap, not on a tun device in native mode, which `start.c` refuses, and no test run with live frames. Which frames the
  program picks doesn't matter for safety.
- **The rest of our own program, while `xdp_open` runs (K8).** If another thread closes or replaces a descriptor that isn't its own, two
  calls can get one ring. Rattle's `close` asks for nothing, so no proof keeps a program from that. `examples/shared` has one thread. `xdp_open` can also be given
  a socket, which `start.c` opens. Then no other process may have it, and `start.c` closes its own (a test looks).
- **Whoever can reach into our process or our socket:** a process that may write to our memory (`ptrace`, `/proc/PID/mem`) or take our
  descriptors (`pidfd_getfd`), our own writes to `/proc/self/mem`, and BPF programs of a cgroup that change what `setsockopt` and
  `getsockopt` do. All of that needs root or our own user.
- **The kernel's version.** The source was read for 6.6 to 6.18 and the tests ran on 6.18, and on virtio_net on Ubuntu's 6.8, 6.11, 6.14, 6.17 and 7.0. `open.c` refuses kernels before 6.6, since 5.4 and
  5.10 lose a chunk whose frame ends where the chunk does. Nothing checks later versions.
- **virtio_net's option napi_tx.** Without it, this driver gives a chunk back before the device has read it, and what we write next could go
  out in the old frame. `open.c` asks for our own queue's setting, as each queue can have one of its own, and refuses the device if it is off or unknown. Linux allows a
  change only while the device is down, and nobody may make it while we run. Early versions of 6.6 answer for the first queue whichever we ask about, so on 6.6 `open.c` takes no
  other queue of virtio_net. Without this check, on a card that reads late, 500 to 1400 of 70,000 to 150,000 frames went out with what we had written later (6.8 and 7.0).

The wake-up is `sendto` of Rattle's own `os::linux`, with no bytes, so it needs no axiom. What Rattle's library assumes of that
call it assumes for every program.

A verdict lists the axiom, and a binary has to name it in `axioms`. `wire`, `tcp`, `udp`, `net`, `fragments`, `link`, `multicast`,
`drivers/netlink`, `drivers/xdp/rings` and `drivers/xdp/line` have none: only `drivers/xdp` has the foreign function, and only what uses that crate gets the axiom.

**What is proved of the rings** (`drivers/xdp/rings`):

- A chunk can't be copied or dropped. It is free, in the caller's hands, or in a ring, so none is lost or given twice, and none is
  touched while the kernel has it. The compiler refuses a program that drops one.
- An index never passes the other by more than the ring has slots, and 2^32 may be passed any number of times.
- `receive` gives a frame if there is one, and `reclaim` frees all that came back. `refill` keeps a reserve for sending, and stops only
  if no more than that is left or a new look showed the ring to be full. An address or a length that makes no sense is checked,
  not trusted. The check is one comparison each.

**Batches.** The driver had them before: a step takes and sends up to 64 frames, and an index is published only at the end of a step or when the ring looks empty. So the clock, the index and the
wake-up cost each frame next to nothing. What was left are the cache misses of many connections. If the interface has room for 8192 connections or more, `take_some` first takes up to 32 entries from the ring, and
`net/src/ahead.rt` reads what each segment will need: the table's slot, its connection's lines and its timer. So these misses overlap. Then the station gets the frames one by one.

- **Proved:** this is the same as to take one, give it to the station, and take the next. `receive` has the contract that it had (`TakesAll`), and `gives_takes` and `so_append` in `proofs/Batch.antt` lead back to it. A step
  still stops after 64 frames, so who waits to send is asked as often as before. Between two steps no frame is left in the driver's hands (`Sound.came`).
- **Refused:** a frame of the batch that is skipped, one that is received twice, frames out of order, a step that ends after 32 with more in the ring, and one that leaves taken frames for the next step.
- **Looking ahead** promises nothing. It only borrows the interface by `&`, and a wrong guess costs time.

Best / median. The first rows are mixed TCP traffic in memory (`compare/whole`), in ns a message, with 64 messages on their way at once. The last two are echoes over AF_XDP
with 38,000 connections, 11 rounds in turns, in ns of our program's own time and of the clock:

| | one by one | looked up ahead |
|---|---|---|
| 1000 connections | 240 / 245 | 242 / 255 |
| 4096 connections | 350 / 363 | 343 / 356 |
| 10,000 connections | 556 / 770 | 516 / 678 |
| 40,000 connections | 932 / 1102 | 711 / 848 |
| 40,000 connections, of which 1000 are busy | 267 / 277 | 255 / 264 |
| 10,000 connections, of which 1000 are busy | 266 / 368 | 288 / 372 |
| AF_XDP, 38,000 connections, our own time | 813 / 1015 | 510 / 865 |
| AF_XDP, 38,000 connections, by the clock | 12,523 / 13,036 | 11,193 / 11,649 |

So it helps when most of many thousand connections are busy. Below that it gains nothing, which is why there is a limit. Linux's own work is most of the time over AF_XDP.

**What wasn't built,** as its estimate was too small:

- *A call of the interface that takes many packets.* All that a batch could share is the clock, which is one argument already, and a few branches on whose turn it is, which are predicted.
- *`recvmmsg` for TAP.* A TAP device gives one frame a `read` and has no such call. For sockets Rattle leaves `recvmmsg` and `sendmmsg` out of its model of Linux: a call's buffers have to follow from its
  operands and at most two loads. So an `AF_PACKET` driver can't have them without a new axiom. `sendmsg` and `recvmsg` are there.

**What is proved of the loop** (`drivers/xdp/line`). A review found in December 2026 that the first contracts allowed a loop that does nothing. Now they say what is done, and
some 45 planted bugs of this kind are refused. A second review found four that still passed. Each was in a field of a record within a record, or in
a state between two steps, that no clause spoke of. They are refused too:

- `receive` gives the station each frame of the ring in order, as just its bytes. It stops only after 64, or if a fresh look at the kernel's index showed no
  more. Then it gives chunks back to the kernel, each 10 ms it reads the packet sockets and netlink, and all that is thrown away is counted.
- `send` asks the station until it has nothing, for at most 64 frames. Only without a chunk or room does it stop earlier, and then `wait` comes back soon. `Filter::follow` told the starter
  of every group that was joined or left before that, or says that it couldn't.
- `wait` sleeps until the station's deadline at the latest, a second at most, and the socket, the questions, netlink and the program's own descriptors all wake it.
  The packet sockets and netlink are read at once if `ppoll` marked one of them, and otherwise as soon as they would have been (`Wakes`).
- Nothing is forgotten in `sending`. After each step, all that was put there was told to the kernel, and the kernel was called after that
  (`Sound`). Only `wake` can make what this asks for. No entry is there but those of the station's frames, and no step of sending takes
  or loses a frame that came (`Pushes`, `PutsNothing`). While the kernel hasn't taken all of it, has no chunk to put a frame into, or
  one of our frames found no room, `wait` sleeps 100 us and no longer, as nothing would wake us.
- A frame of ours that finds no chunk or no room isn't lost: the station isn't asked for it, and is asked again later (`Keeps`). Only one that
  no chunk can hold is lost, and counted. One that comes while the kernel has no chunk or no room is dropped by Linux, which
  counts it. For the stack that is a loss on the wire.
- An entry names just the bytes that the station wrote for that frame (`PutsFrame`). A chunk has had other connections' frames before, and none of
  it goes out. The stack's contracts say what each of these bytes is.
- Each frame that the station gets, and each that it is asked for, has a random number of its own (`Draws`): the next eight bytes of a pool of 4096, which
  only `Pool::stock` fills, with what `getrandom` gave and nothing else (`Refills` in `drivers/random/specs/Pool.antt`). `next` can't be called with an empty
  pool, so `receive` and `send` call `stock` first (`Receives.stocks`, `SendsAll.stocks`). A constant, one number for two frames, one that is drawn and
  not used, and a pool that is never filled are refused. That Linux's bytes are hard to guess is trusted. If Linux gives none, the program ends. rattle+ has no
  contract about IO for what may do that, so what `receive` and `send` say is that the pool was stocked, and only `stock` says with what. The fields
  of the pool are private, so a caller can't fill it with something else, but another function in `drivers/random` could.
- `wait` says when the device has gone away. It asks each second, also while something else wakes it all the time, as Linux wakes nobody then. The chunks in the rings are lost, and the
  process has to end.

A limit of these contracts: for `ppoll`, the clock and the wake-up they speak of the calls that were really made. For what goes to and comes from the starter, netlink and the packet sockets they
use the standard library's `Made`, which only says that Linux could have answered so. Such a call that is left out breaks our proofs, but another proof might get by.

What isn't: that anything ever arrives or a chunk ever comes back, which nobody can promise, what `examples/shared` does between the steps, and what the filter, the starter and Linux's sockets do.

**Stopping.** A socket stops when its process ends. Closing its descriptor doesn't stop it, since the mapped rings keep it, and to unmap
them we would need a second foreign function that takes everything back. Linux frees the queue a moment later, so a new process may get EBUSY for some
milliseconds.

**Who has which power.** `start.c` runs as root. It opens every socket, the AF_XDP one too, and attaches the filter. Then it keeps what it needs for the program's wishes:
CAP_NET_ADMIN, CAP_KILL if the program is another user's, and CAP_NET_BIND_SERVICE if ports below 1024 are on the list. The program has no capability, can't get one (`no_new_privs`),
and is a user of its own if one is named. It asks the starter for ports and groups in numbered messages, and gets only those on the list of the command line. There a port
may name its address or a prefix (`tcp:7@10.0.0.2`). One that names none is allowed on every address that Linux has, so a hostile program could wait there for a service that
has stopped. One that is refused comes
back with its error (`Filter::refused`). At most 64 messages wait for their answer. Three limits:

- Linux counts the buffer's pages, so the starter takes the limit for locked memory away. In a container that doesn't allow this, as our test machine, the program keeps CAP_IPC_LOCK.
- Without a user of its own, or as one that others have too, other programs can look into its memory and take its sockets. The proof excludes that (above).
- What asks Linux to find a neighbor takes CAP_NET_ADMIN, so the starter passes it on. It makes the message itself, and takes only the address from the program's.

The starter ends with the program. If it is told to end, it tells the program, and kills it after three seconds. If the starter is killed, Linux kills the program.

**Who gets which frame** (`ours.c`; `tools/xdp/shared.py` tests 50 kinds of frames):

| Frame | Goes to |
|---|---|
| TCP or UDP, not fragmented, to our address and a port that we took | us |
| UDP to a group that we are in, to any port, and all its fragments | us |
| All else: ARP, neighbor discovery, ICMP, IGMP and MLD, DHCP, broadcasts, other fragments, VLAN tags, IPv6 extension headers | Linux |

- **Ports.** `start.c` binds a socket of Linux's to each port that we take. So no other program gets the port, and we don't get one that another has. For TCP this socket listens, and
  its filter drops all. Linux gets some segments for our ports: with a tag for priority, in fragments, with IPv6 extension headers. Without a socket that listens it would
  answer with a RST, which ends our connection. As it is, it drops them before anything else, so there is no answer and nothing that a stranger could fill. The tests send 3000 SYNs
  over IPv4 and see neither. Over IPv6 Linux is as silent, for hop-by-hop and destination options, a fragment, and a tag for priority (`tools/xdp/vm.py`).
- **Fragments.** Only the first has a port, so those to our own address are Linux's, and we get no fragmented unicast UDP over AF_XDP. TCP sees a loss and sends
  again. A path that splits every segment doesn't work, but most senders forbid that with the DF bit.
- **IPv6 extension headers** before TCP or UDP are rare, and the program would have to walk them. Such frames are Linux's, which drops them. So a peer that sends
  such headers can't use our TCP.
- **VLANs.** We take only frames without a tag. But if the card takes the tag out, the program can't see that there was one. So `start.c` refuses a card
  that does, for both kinds of tags (`ethtool -K DEVICE rxvlan off`, and `rx-vlan-stag-hw-parse off`). If that is turned on later, the starter sees it within a second or so, and ends.
  On veth it is the peer's `txvlan` that decides, and nothing checks that.
- **Questions about groups** go to Linux, which answers for its own groups. We read a copy through a packet socket, at least each 10 ms, and answer for ours.
- **The card** lets a group's Ethernet address in by `PACKET_ADD_MEMBERSHIP`, so that Linux isn't in the group. Leaving takes it out again, unless
  another group has the same address.
- **Path MTU.** ICMP errors about our connections go to Linux, and we don't learn of them.
- **When either process ends**, the filter goes with it, and Linux has all frames again.

What a program should know:

- **No rule of iptables or nftables, no conntrack and no queueing discipline sees our traffic**, in either direction.
- A peer that leaves its checksums to a card which isn't there, as over veth or a bridge on one host, can't connect: we drop what has a wrong
  checksum. `Counts::broken` counts it. On virtio_net that goes for every peer on the same host that has the default settings, by TCP and UDP, if we are in generic mode. In native mode it can reach us.
- While we are in a group, a program of Linux's on this machine that is in it too gets nothing from this card.
- A program on this machine can't talk to our ports: Linux sends such packets over `lo`, where the filter isn't, and the socket that holds the port drops them without a word.
- A broadcast to a UDP port of ours goes to Linux.
- Linux and we share the device's queue. If our traffic fills it, the device drops frames of Linux's too. In one test our bulk TCP over veth cost Linux
  an ARP answer. When the device dropped nothing, Linux lost nothing.
- We have one queue. The card has to lead our traffic there, by `ethtool -L DEVICE combined 1`, its table (`ethtool -X`) or its flow rules. On virtio_net the starter refuses what would lose some (below). For other
  cards it only warns if there are several queues and the table doesn't lead all to ours, as it can't judge flow rules.

**Changing ports and groups** is an update of a map, not a new program. The program asks for it before it sends the report. From the
line that tells `examples/shared` to join or leave, over veth on a machine with other work, the median of 100 rounds and the 99th percentile:

| us | join, native | join, generic | leave, native | leave, generic |
|---|---|---|---|---|
| the filter has changed: the last frame that Linux still got, or the first that it gets again | 138 (323) | 164 (1815) | 80 (3901) | 84 (232) |
| the report is on the wire | 132 (261) | 149 (1820) | 73 (3885) | 70 (192) |

A frame to the group comes each 20 us or so, and the times are no finer than that. How long a switch takes isn't in them.

**The next hop comes from Linux** (`drivers/netlink`). The starter opens a netlink socket and puts it into the groups for interfaces, addresses, routes, rules and
neighbors. Rattle's `os::linux` can read and write it, so the parser is Rattle and proved, and needs no axiom.

- **Routes.** At each change that may matter we read all again: interface, rules, addresses, routes. A reading counts only if nothing changed meanwhile, and until then the last one stays. Two readings start at least
  50 ms apart. The longest prefix wins, then the lowest metric, and that `net::routes` picks the same route is proved. No packet costs more than before: the lookup is the one that the stack always had.
- **Neighbors.** When the station needs an address, we ask what Linux knows (`RTM_GETNEIGH`). If it knows nothing, the starter has it look (`RTM_NEWNEIGH` with
  `NTF_USE`). Linux asks three times, a second apart. After that, or after four seconds without a word, the address can't be reached, and `Linux::refusal` says so.
- **Staying fresh.** Linux doesn't see our traffic, so it calls an entry stale after 15 to 45 s and tells us. For one that the station uses we have it ask the neighbor again at once
  (`NUD_PROBE`). So a neighbor that says nothing of its new address is noticed after 15 to 45 s and three more for the questions, and one that says so at once. We
  look after 64 addresses. If there are more, those that aren't known go first.
- **A stranger's slot is free at once.** SYNs from addresses that nobody has would else fill the 16 slots of `link::neighbors`. Once Linux says that it doesn't know the address, others may have the slot.
  With 2000 such SYNs a second, nearly all of ten newcomers were served within a millisecond in each of ten runs, and in two of them one took its second SYN, a second later.
- **What is believed.** Only datagrams from number 0, which is Linux. We ask for all families at once, and what comes of others than IPv4 and IPv6 counts for nothing: the rules of multicast routing, which many
  distributions' kernels have, bridge entries and MPLS. A rule for IPv4 refuses IPv6 too, and the other way round. Every length is checked, and what isn't well-formed counts as a loss.
- **After a loss** (ENOBUFS) Linux drops all further messages until the socket was read empty. So we first read it empty, and then ask for everything
  again. Meanwhile the station has the old routes and addresses. `is_current` says whether all that we were told is in use.

| | native | generic |
|---|---|---|
| a new route, until the first segment goes that way | 8, at most 13 ms | 12, at most 13 ms |
| a neighbor says that its Ethernet address is new: the connection's longest pause, of the slowest round | 8 ms | 9 ms |
| the same if it says nothing, with Linux's own times | 51 s | not run |
| nobody has the address: until that is known | 3.1 s | 3.1 s |

- **Our own address goes away:** nothing new starts (`NoAddress`). Running connections send nothing and wait, and go on if the address is back before their user timeout, a minute in
  `examples/shared`. Then they end. In the test one went on 1.5 s after the address was back.
- **The device goes down:** connections wait too. If it is removed, the program ends.
- **Refused, with a reason** for each new connection: an interface in a bridge, a bond or a VRF, any rule for IPv4 or IPv6 besides the three usual ones, multipath and other routes that aren't plain, routes over
  another interface, and more than 256 routes of an IP version or 256 addresses. Connections that run go on if only a rule or a master is new.
- **Not noticed:** a preferred source address in a route, routes for a type of service only, the router preference of IPv6, a table of one's own without a rule for it, missing usual rules, changes of the MTU, and what Linux learned by ICMP
  redirects. If a table changes all the time, no reading of it is ever complete, and the last one stays in use.

**Why the axiom should be true.** A false one proves anything, and nothing would show it, so there are three checks.
`opens_met` in `rings/proofs/Met.antt` proves that plain memory becomes both halves of all four rings, so the contract
contradicts nothing. `drivers/xdp/rings/other` is a proved program that takes the kernel's steps with the kernel's half. And
`tools/xdp/check.sh` compares a running kernel with K1 to K8, in generic and native mode and with 1, 2, 64 and 65536 slots, with a record of
who has each chunk and what is in it. It also checks `open.c`, with maps, numbers and answers of the kernel that are wrong. It can't show the memory order, K9, that Linux
reads nothing that it shouldn't, or what other versions of Linux do.

**What Linux taught us:**

- Without `XDP_COPY`, Linux chooses zero-copy where the driver has it. Then the device reads and writes the chunks, which none of K1 to K9 was checked for. So `open.c` asks for copies.
- A frame starts at byte 256 of its chunk or later, so one of more than 1792 bytes is dropped. MTU 1500 fits.
- In 6.18.0 a chunk with an invalid TX descriptor never comes back, and in 6.18.44 it does. Our contracts allow only valid ones.
- The kernel reads its own producer back from the shared memory. We must never write it.
- `send` in copy mode does nothing until `wake`, which sends at most 32 frames at a time and may answer EAGAIN.
- Chunks can come back in any order.
- `poll` says nothing when the device goes away. Only a call that sends does (ENXIO).

### virtio_net

This is the card of most virtual machines. `sudo tools/xdp/vm.py` boots Ubuntu's kernels in QEMU, with virtio_net at both ends, and runs the checks there. It passed with 6.8, 6.11, 6.14, 6.17 and 7.0, in native and generic
mode, over IPv4 and IPv6. The processor is emulated, so there are no times. No other hypervisor was tested, and no card that has virtio in hardware.

`start.c` refuses, with a reason, what would lose our frames without a word:

| | What Linux does | What we do |
|---|---|---|
| Native mode, and the card has more queues than it uses | It turns on one more for each processor, for receiving too. After `combined 1` we got a quarter to a half of our connections | With a table (`rss=on` in QEMU) and Linux 6.12 or later, we lead all to our queue, and undo that at the end. Otherwise we refuse. `ethtool -L` is refused while a native program is there |
| Several queues that the user turned on | The card spreads the traffic | We take that only if the table already leads all to ours, and set it again, as Linux has the card forget it when a native program comes or goes. We never change a table that says something else |
| Native mode, long frames, but no mergeable buffers | It attaches the program and never runs it (`receive_big`) | We refuse, by the card's features in `/sys` |
| Native mode, and the card can't stop its offloads | It refuses the program | We say which options of the hypervisor matter |
| The machine sleeps, in native mode | It makes the queues anew without the program, and calls it attached (`virtnet_restore`) | We see that it slept, by `/sys/power/suspend_stats` or the clocks, and end. Whoever started us has to do so again |
| An MTU above 3506, in native mode | "Invalid argument" | We name the MTU |

- **The table is taken on trust.** Linux shows its own copy, not the card's. If the card refuses it, only the kernel's log says so. Before 6.12 Linux tells the card a wrong number of queues along with it, and then
  queue 2 got nothing on 6.8 though `ethtool -x` named it. If the starter is killed, the table stays: `ethtool -X DEVICE default`.
- **Generic mode and a peer on the same host.** Its card leaves the checksums out, and Linux tells the XDP program nothing of that. We drop these frames and count them. In native mode Linux has the card stop that. Otherwise turn it
  off at the peer (`ethtool -K DEVICE tx off`), or for our card in the hypervisor (`guest_csum=off`).
- **MTU.** With one of 3000, frames of up to 1792 bytes reach us. Longer ones for our ports are lost, and Linux gets its own.
- **What the connections outlived:** a cable that was out for a second, the device down and up, new ring sizes, a processor that goes and comes, and in generic mode a sleep. If the card is pulled out, or its driver lets go, the program ends.

**Zero-copy isn't used.** The device would read and write the chunks itself, and none of K1 to K9 was checked for that. So `open.c` asks for copies.

**Times** (`tools/xdp/timing.py`, December 2026, Linux 6.18 in a virtual machine with 4 processors and other work at times). Linux's own sockets are the
peer, and the two programs each have a processor. The medians of 9 rounds, in turns:

| | AF_XDP, native | AF_XDP, generic | ours, TAP | smoltcp, TAP |
|---|---|---|---|---|
| TCP, 64 bytes there and back: median, 99th percentile | 31, 63 us | 35, 72 us | 32, 67 us | 34, 71 us |
| UDP, the same | 32, 62 us | 32, 65 us | 29, 60 us | 33, 68 us |
| UDP echoes of 64 bytes, 32 on the way | 557,000/s | 536,000/s | 454,000/s | 421,000/s |
| TCP to us | 7.3 Gbit/s | 7.5 Gbit/s | 9.4 Gbit/s | 8.5 Gbit/s |
| TCP from us | 8.7 Gbit/s | 8.3 Gbit/s | 6.4 Gbit/s | 4.9 Gbit/s |
| A datagram to a group, until the program has printed a line about it | 82, 342 us | 83, 442 us | 65, 255 us | 65, 254 us |

This is veth in copy mode, which says little about a real card. A round trip is mostly the time to wake two sleeping programs, the same for all. The
rounds differ by up to a factor of two, so only the rates of TCP and of the echoes show a difference. Over TAP the peer needs no second device. What AF_XDP
is for, no interrupt and no copy, isn't there to be seen.
The table is from before the driver followed Linux's routes and neighbors. Later runs shared the machine with other builds and can't be compared with it.

**To do:** a card of hardware; zero-copy (above);
`XDP_USE_NEED_WAKEUP`; frames in several chunks; more than one queue.

## 14. Design: the C interface (M7)

A proof holds for callers that keep to each `requires`, and C proves nothing. So `ffi` stands between: **no function that C calls has a
`requires`.** Each contract says what happens for any arguments, and since the crate is `#![total]`, that includes that the call ends and
doesn't panic. The verdict of `//ffi` has no axioms.

**How it is built.** `Stack` in `ffi/src/stack.rt` holds a `multicast` station, the last time, a source of random numbers and the ids. Four ghost
fields keep what the crates below ask for: the station is sound, its time is below 2^63, the list of connections to accept is sound, and there
are at most 2^20 places. So nobody has to ask for them, and each method only checks its own arguments. `ffi/src/exports.rt` is the thin rest:
it turns null, freed stacks and C's addresses into errors, and answers into C's structs.

- **Types.** Rattle lets `extern "C"` functions take `Option<&mut T>` (null is `None`) and `&[u8]` (an address and a length), and give back
  `#[repr(C)]` structs. So our source has no raw pointer and no `unsafe` but the attribute `#[unsafe(no_mangle)]`.
- **Ids.** An id is `generation * 2^20 + place`. The place remembers its last id, and whether it is still good. `release` and a new connection in the
  same place end that, and the next id has the next generation. `lemmas/Stale.antt` has it as theorems: at most one id is good in a place
  (`only`), a new one is good and differs from the last and from 0 (`works`, `another`), none is good after `release` (`forgotten`), and
  with one that isn't good each call says `Stale` and changes nothing (`no_write`, `no_read`, `no_step`, `no_info`). Generations start
  again after 2^44 connections in one place, which takes half a year at a million a second.
- **The end of a stream.** `rn_tcp_read` says `RN_END` if the peer's FIN came and all text before it was read, in whatever state the connection is by then, and
  `RN_CLOSED` if it is over without a FIN and all that came was read (`Reads`). No field says that a FIN came. RCV.NXT counts it, and the receive buffer's own
  number doesn't, so they differ by one from then on (`Sound.fin` in `tcp`). `lemmas/End.antt` has what follows: with `RN_END` the application has read right up to
  the FIN (`all-read`), and the answer is settled when the connection ends, by a segment, the time, a close or an abort (`settled`), and stays (`stays`).
- **Time.** An earlier time counts as the last one. From 2^63 on it is refused.
- **Freed stacks.** `rn_free` gives the memory back but for the handle, which stays and says that the stack is gone. So a second `rn_free` and any use
  after it are errors and not undefined. The price is a few bytes for each stack that a program ever makes.
- **Random numbers.** C gives 32 bytes. SipHash-2-4 makes the seeds of the tables from the first half and all later numbers (ports, sequence
  numbers, delays of reports) from the second. So C can't forget to pass a new one.
- **SYN cookies** (section 8) are always on. Their key is two numbers from the first half that nothing else gets (`HasSeeds.cookies`), so each stack
  has its own if C gives each its own bytes, which the header asks for. No later call changes it (`net/lemmas/Secrets.antt`). A connection that a cookie opens goes to `rn_tcp_accept` at once
  (`Notes`, `Fresh_open`). 256 replies can wait, `net`'s `REPLIES`.
- **Settings** have a version, and limits with which everything can be made (`specs/Settings.antt`, `IsValid`). A valid one gives a stack that is as large as
  was asked for in each table, has no address, route or group yet, and behaves so (`Builds`). An answer that is an error has 0 in all other fields.
- **UDP's bytes** are passed on without a copy: they are good until the next call. `rn_tcp_read` and `rn_tcp_write` copy once, as in Rattle.
- An AF_XDP driver can hand its frames to `rn_receive` and `rn_transmit` as they are. Sharing its memory with the stack would need new calls.

**What is trusted.** Whoever calls has to keep to these, since they can't be asked at run time:

| | |
|---|---|
| Each pointer is null where the header allows it, or is good for its length, and aligned | Rust's types in the signature say the same, and Rattle's logic takes them as given |
| Buffers don't overlap each other or the stack, and nobody else writes to them during a call | the same |
| A `rn_stack *` is null or from `rn_new`, and two threads don't use it at once | the same, for `&mut Handle` |

And this is ours or Rattle's, without a proof:

| Part | Why we trust it |
|---|---|
| `ffi/library`: `rattle_exports`, the linker and `rattle_join` | Rattle makes the adapters between C's calling convention and its own, and joins the machine code. No verdict covers the joined file. The tests go through it |
| `whole_program` and `o3`: the code is compiled again for the library | The same optimizer as for our proved programs, but its output here has no theorem |
| `ffi/include/rattle_network.h`: the signatures, the structs and the numbers in it are those of `exports.rt`, `answers.rt`, `settings.rt` and `status.rt` | Written by hand, 270 lines. `ffi/c/misuse.c` has the sizes and offsets, and calls each function |
| `ffi/rust/src/sys.rs` (the header again), and the `unsafe` in `lib.rs` | Each `unsafe` is one call with a pointer that Rust's types vouch for, or the slice of a datagram, which borrows the stack |
| There is memory, and the call stack is deep enough | A `total` contract doesn't speak of either. `rn_new` asks for all that the settings need in one piece first, by an estimate that is on the high side, and gives `RN_MEMORY` if it doesn't get it. Another thread could take it in between, and Linux can promise more than it has. Then the process ends. No other call allocates. Rattle's adapters switch to a call stack of their own in each thread. The library takes 256 MiB of address space when it is loaded, and memory only where that is used |
| The keys, and SipHash | Nothing can prove that numbers are hard to guess |

**What a call costs.** `tools/ffi.sh bench` times turns between two stacks from C, and the same turns in a program in Rattle. The best of five runs of each
on the development machine, which others used too:

| | C | Rattle | More for each call |
|---|---|---|---|
| `rn_deadline` | 9.5 ns | 1.3 ns | 8 ns |
| UDP, 32 bytes one way: send, transmit, receive, take | 145 ns | 87 ns | 14 ns |
| TCP, 32 bytes there and back: 8 calls | 372 ns | 280 ns | 12 ns |

About 8 ns are the way in and out of Rattle: the adapter changes the call stack and saves registers. The rest is that the compiler can't join the
calls, and turning addresses and answers into C's. No call copies text or packets for the sake of C.

**Tests.** `tools/ffi.sh test` runs 11,000 checks of misuse in C, a random caller, both again under valgrind, two stacks through the Rust crate, and Python.
valgrind sees when the library touches a byte beyond a buffer of C's. Its search for undefined values is off, as Rattle's own routines pass
arguments below the stack pointer. `lemmas/Vector.antt` has the example of SipHash's authors.

**Planted bugs.** 24 in the proved part, each with a full build of `//ffi`. 21 were refused by a clause of a contract alone. Two first met stored
proofs that no longer fit, so we adapted these to the bug. What was left was the clause: `Builds.random` wants the keys 2 and 3 where there were 0
and 1, and `Accepts` wants a connection that `may_accept` allows. One passed then: `release` that takes an earlier time as it is. Since `net` says
exactly how long a released connection has, `Lets_go` refuses it too. In the unproved part 8 were planted, in the header and in the Rust crate, and the
tests in C or Rust caught each.

Six more came with SYN cookies. An old id that stays good, a connection that is never offered to `rn_tcp_accept`, one that is handled as if
it had been there before, and one that is taken for half open are refused by `Notes` and `kind_of`. No key, and a fixed key, are refused by `HasSeeds.cookies`.
That is only about `rn_new`. A review of the contracts found in December 2026 that `rn_tcp_listen` could still put a fixed key in its place, since its contract
left out what isn't the listener's. It says now that all else stays, as every contract of `net` does or says what may change.
`misuse.c` has a client that gets in by a cookie, with all places taken by open connections and with a flood.

A later look at the contracts found two that left something open. `rn_new` could ignore `memory_limit`. Four bugs are refused now: no limit, an
estimate of 0, one buffer for each connection instead of two, and the comparison turned round. And few calls said what becomes of the source of random
numbers, so every connection could have had the same one. `Ready_to_dial`, `SameTables`, `Accepts` and `Sends` say it now, and they refuse a source that
starts again at `rn_tcp_connect`, `rn_tcp_accept`, `rn_udp_bind`, `rn_udp_unbind` or `rn_transmit`, and a port and a connection with the same number.

**Nobody is forgotten.** `Accepts` says that `rn_tcp_accept` gives the first in line that can be had, that whoever it drops before that one couldn't be, and
that all behind it still wait in the same order. `RN_NOTHING` means that nobody in line could be had. `ffi/lemmas/Line.antt` has the rest: from `rn_new` on,
whatever C calls and whatever comes, each open connection of a listener that C hasn't got is in line (`in-line`). So `rn_tcp_accept` doesn't say
`RN_NOTHING` while there is one (`never-missed`). It is a theorem about the contracts, whose list of calls (`Call`) is written by hand. `accept` that clears
the line, drops the next one too, gives a later one or says `RN_NOTHING` with one waiting is refused, and so is a `receive` that doesn't put an open connection in line.

**What isn't proved.**
- That `rn_new` asks the system for as much as its estimate, and what the system says. The contract has the estimate as a formula, `bytes_of`, and a stack is
  only made if that is within `memory_limit`. If it is, and `rn_new` still says `RN_MEMORY`, the contract blames the system, but it can't check that,
  since `Vec::try_reserve` doesn't promise when it succeeds. That the formula is on the high side is measured. `settings::new` is proved to make a stack whenever
  there is memory.
- That there are as many places as connections later on. It holds after `rn_new`. If it didn't, `rn_tcp_connect` would say `RN_FULL`, and that is
  in its contract.
- If frames aren't Ethernet, datagrams for groups that come in fragments are dropped.

## 15. Threat model

Who may attack, and what holds then. "Proved" means that a contract or a theorem says it. All of that is only as good as our
specs, and nobody outside has audited them ([README](README.md)). So **don't use this yet on a network that you don't trust.**

**What we want to keep safe:** our process's memory, that it goes on running, the order and the bytes of each TCP stream, who gets which datagram,
and that others are still served. What a peer sends is never trusted. What a caller promises is, unless the caller goes through `ffi`.

**What every proof rests on:** Rattle's checker and compiler, its models of x86 and Linux 6.18, the processor, and good random numbers. The code after our
proofs isn't covered for every program (sections 13 and 14).

**1. A stranger on the network** sends us any packet, also with forged addresses, but doesn't see ours.

| | |
|---|---|
| Proved | No bytes make the stack panic, run for ever in one call, or touch memory that isn't its own. A RST ends an established connection only with exactly the next sequence number, and so do malformed options. Other RSTs in the window, a SYN, and an ACK that is too old get a challenge ACK at most (`Step` in `tcp/specs/State.antt`). An ICMP error changes no connection. A SYN takes only a free place, or that of a connection in TIME-WAIT or half open, never of one in use (`GivesWay` in `net/specs/Streams.antt`). With cookies a SYN takes no place in a flood and changes no connection, and a client that answers a cookie of the last 67 seconds isn't refused, if a place is free or only half open then (section 8). Challenge ACKs and ICMP errors have limits. Fragments that overlap are never delivered |
| Tested, or read | Nothing allocates after the setup. What `compare/stack/src/strangers.rs` and `groups/attacks.rs` do: clients come through a flood of SYNs that takes all places, by SYN cookies, a RST doesn't tell what became of forged segments, timestamps can't be moved from outside of the window |
| Not covered | Guessing: whoever hits the ports, and a sequence number and an ACK in their windows, puts text into a stream. The random numbers make that unlikely, and no proof says how unlikely. Whether SipHash and the caller's keys keep the cookies secret: a blind ACK is right once in 2^29 and then opens a connection with a forged address (section 8). Clients that come during a flood while all places have open connections, and those whose answer was lost since more packets came at once than `replies`. A full line to us. What can be learned from the time that an answer takes. Processor time: that a search in the hash table is short. What thousands of connections cost was only measured (section 8). Fragments from many forged sources, which push out others' (section 10). UDP has no protection against forged sources, so the application needs its own |

**2. Somebody on the same link** can do all of that, and answer for others.

| | |
|---|---|
| Proved | An answer to ARP or neighbor discovery counts only within 3 seconds of our own question for that address. A question never changes an address that is still right. A gateway in use loses its slot to no other neighbor (section 8). Neighbor discovery needs a hop limit of 255, so it comes from the link. Others' reports don't change our groups, and after `disable_old_modes` nothing changes how we report (sections 9 and 11) |
| Tested | Hostile IGMP and MLD, forged old questions, floods of questions, by `tools/multicast.py` and `tools/compare.sh test` |
| Not covered | ARP and neighbor discovery have no protection. Whoever answers our question first, or asks us before we know the real one, gets our traffic. **They can then read, change and end every connection, as can every router on the way.** Nothing here encrypts or signs, so use TLS or the like above it. They can also push out neighbors, but no gateway (section 8), and by default stop us from naming sources for minutes (section 11) |

**3. A peer** has a real connection, and keeps to no rule.

| | |
|---|---|
| Proved | It gives our application no text that is out of order or has a gap, and no more than there is room for. One endpoint's state isn't touched by another's segments. Whoever has something to send is asked after a bounded number of packets, whatever the others do. With a user timeout, a peer that acknowledges nothing new while its window is open loses its connection once that is over, whatever else it sends (`gives-up` in `tcp/lemmas/Patience.antt`), and one that we released has the caller's patience, no more and no less, before it is aborted, if the caller calls `transmit` when `deadline` says. If both sides are ours, what one reads is a prefix of what the other wrote (`tcp/lemmas/Network.antt`) |
| Tested | Windows that open and shut to gain time, floods of old segments, many connections that the peer ends (`strangers.rs`) |
| Not covered | **Without a user timeout, which is the default, it can hold a connection for ever.** With one, it still can if it goes on taking a little, if its window is 0 and it answers the probes (section 8), or if nothing waits to be sent. Nothing limits how many connections one address has. The application has to end these. What the text does to the application is the application's own matter |

**4. A program on the same machine.**

| | |
|---|---|
| Proved | Nothing |
| Tested | With AF_XDP: another program can't get a port that we took, and the program without power gets only the ports and groups on its list (`tools/xdp/shared.py`) |
| Not covered | Root, and any process of our own user: they can read and write our memory and take our sockets, and then no proof holds. The machine's firewall rules, which don't see our traffic with AF_XDP. Another XDP or BPF program that breaks K9. A program that starves us of processor time or memory. What it learns from shared caches. Sections 13 and [README](README.md) have the list |

**5. A wrong caller.** This is a mistake more often than an attack, but wrong arguments may come from an attacker through the application.

| | |
|---|---|
| Proved | A caller in Rattle that is proved itself can't break a `requires`. For a C caller, each function of `ffi` says what happens with any index, id, time, length, prefix, setting and freed stack, and no arguments make it panic, if the pointers are good (section 14) |
| Tested | The header, the Rust crate and the joined library: every misuse that we could think of, and arbitrary calls (`tools/ffi.sh test`) |
| Not covered | C with a pointer that is wrong or too short for its length, a made-up `rn_stack *`, or two threads at once. **An unproved caller in Rattle or Rust that calls `net`, `link` or `multicast` without `ffi`: nothing checks it, and it can read and write outside of memory** (README, "Calling it"). Bad keys: only zeros are refused. No memory, or no call stack: the process ends. A caller that doesn't call often enough |
