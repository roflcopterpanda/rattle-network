# rattle-network

A formally verified, high-performance TCP/UDP network stack for IPv4 and IPv6, written in
[Rattle](https://github.com/anthropics/rattle).

Status: the first crate, [`wire`](wire/README.md), has proved IPv4, IPv6, UDP and TCP headers and their checksums.
`tcp` has a proved TCP endpoint: whatever a network loses, repeats, reorders or delays, one side reads a prefix of what
the other wrote. It has selective acknowledgments both ways, and CUBIC. `udp` and `net` have proved UDP sockets and an interface over raw IPv4 and IPv6 packets, which finds
the socket or connection that each packet is for, and routes. `link` has proved Ethernet, ARP, IPv6 neighbor discovery
and ICMP echo and errors. `fragments` has proved splitting and joining of what is too long for a link. `drivers/tap`
connects that to Linux. `drivers/xdp` does so without a call for each frame, by AF_XDP, and shares Linux's
address. Its rings and its loop are proved, with one axiom about what Linux does. `multicast` has proved groups with IGMPv3 and MLDv2, also for named sources only. `ffi` has a C interface to all but the drivers. DHCP, DNS
and IPv6 autoconfiguration are left to the host's own kernel. See [PLAN.md](PLAN.md) for what is proved and what isn't.

**Not ready for production, or for networks that you don't trust.** "Proved" means that the code does what our
specifications say, and these can be incomplete: a review in December 2026 found 16 bugs that the first proofs of TCP and
the interface had allowed. They are fixed, and the specifications now forbid them, but nobody outside has audited it.
[PLAN.md](PLAN.md), section 15, says who may attack, and what is proved, tested or open against each.

## Speed

We compare with [smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14.0, as we want to be no slower. Version 0.3.0 is well
ahead with UDP, with TCP in packets of 1500 bytes, with small TCP messages and with many connections. It is level with big packets, and
**behind with datagrams in few fragments**.

| IPv4, median | smoltcp, IP | ours, IP | smoltcp, Ethernet | ours, Ethernet |
|---|---|---|---|---|
| TCP round trip, 64 bytes, ns | 321 | 186 | 366 | 268 |
| UDP round trip, 18 bytes, ns | 199 | 107 | 261 | 154 |
| UDP one way, 18 bytes, million/s | 11.0 | 21.9 | 8.5 | 16.5 |
| TCP bulk, MTU 1500, Gbit/s | 33.1 | 44.2 | 32.2 | 41.7 |
| TCP bulk, MTU 9000, Gbit/s | 33.2 | 32.9 | 33.4 | 32.8 |
| TCP bulk, MTU 65535, Gbit/s | 31.4 | 33.5 | 31.2 | 33.1 |
| 256 connections: TCP round trip, 64 bytes, µs | 13.8 | 0.25 | 13.7 | 0.31 |
| 256 connections: TCP bulk, MTU 1500, Gbit/s | 13.8 | 29.9 | 13.5 | 28.6 |

Less is better for round trips, and more for the rest. IPv6 looks much the same, but we didn't time it
with 256 connections.

- **How it was measured:** `tools/compare.sh whole` and `ethernet`, 25 December 2026, on a virtual machine with 4 cores of an
  Intel Xeon at 2.3 GHz. Both sides do the same work with packets in memory, in processes of their own that take turns.
  Ours is the proved program. Each number is the middle one of three runs' medians. These three runs were within 6% of each other in all rows here.
- **Big packets:** at MTU 9000 and 65535 both wait for memory, and the differences are within the noise.
- **Fragments:** with UDP over IPv4 at an MTU of 1500, called through C, 2000 bytes in 2 fragments go at 47.1 Gbit/s against
  smoltcp's 59.1, and 8000 bytes in 6 at 68.8 against 78.6. With 65507 bytes in 45 we lead a little: 58.0 against 54.5.
- **Many connections:** smoltcp looks through a list of its sockets, which is fine for the few that it is mostly used with.
  We have a hash table.
- **With a real device** the system calls outweigh the stack: over a Linux TAP device both were level when we last measured,
  on 22 December. Now ours can write many segments as one frame (`Tap::joining`): 24 instead of 7 Gbit/s for one connection.

**With fastcp and Linux's own TCP and UDP** beside them, IPv4 at an MTU of 1500, best / median:

| | smoltcp 0.14.0 | fastcp 0.13.2 | ours | ours, Ethernet | Linux, no offloads | Linux, offloads |
|---|---|---|---|---|---|---|
| TCP round trip, 64 bytes, µs | 0.32 / 0.34 | 0.44 / 0.47 | 0.18 / 0.20 | 0.26 / 0.28 | 2.02 / 2.26 | 1.86 / 2.05 |
| the same with 256 connections | 13.9 / 15.3 | 30.9 / 33.1 | 0.25 / 0.44 | 0.32 / 0.50 | 2.38 / 2.71 | 2.19 / 3.07 |
| UDP round trip, 18 bytes, µs | 0.20 / 0.21 | 0.21 / 0.22 | 0.11 / 0.11 | 0.15 / 0.16 | 1.38 / 1.42 | 1.38 / 1.44 |
| the same with 256 sockets | 4.71 / 4.97 | 1.82 / 2.01 | 0.21 / 0.31 | 0.27 / 0.30 | 1.42 / 1.54 | 1.42 / 1.51 |
| TCP bulk, 64 KiB buffers, Gbit/s | 44.3 / 32.4 | 21.9 / 19.0 | 58.7 / 53.1 | 53.0 / 43.6 | 20.7 / 18.3 | 97.6 / 87.8 |
| TCP bulk, 1 MiB buffers, Gbit/s | 32.7 / 21.2 | 18.6 / 12.1 | 43.8 / 29.9 | 40.3 / 27.6 | 9.3 / 6.5 | 57.6 / 28.3 |
| TCP bulk, 256 connections, Gbit/s | 13.9 / 11.2 | 19.0 / 16.9 | 31.0 / 21.5 | 29.1 / 20.2 | 12.3 / 9.3 | 42.1 / 32.4 |

- **Linux** has system calls and Ethernet headers in its times, so *ours, Ethernet* is the one to put beside it, and it does more than we do. Its two hosts are
  network namespaces with a veth pair, used by one thread. **With its offloads it is much faster than we are at bulk**, since nobody makes or checks a checksum then.
- **[fastcp](https://crates.io/crates/fastcp)** is a fork of smoltcp 0.13 for low latency.
- **How it was measured:** `sudo tools/compare.sh rivals`, 25 December 2026, version 0.3.0, on the same machine: the best of three runs of 11 rounds, and the middle
  one of their medians. It was busier then, and medians are up to twice as bad as the best, whatever the stack.
- **On one path** with TAP or AF_XDP, where each side has system calls, we gain little: Linux needs less CPU time for a byte than we do, and smoltcp
  answers TCP slightly sooner. PLAN.md, section 8, has the numbers, and says what they can't.

[PLAN.md](PLAN.md) has all numbers, in sections 8 to 11.

## Building

You need x86-64 Linux with AVX2, 16 GiB of memory, gcc, rustup, and
[Bazelisk](https://bazel.build/install/bazelisk) installed as `bazel`. Clone
[Rattle](https://github.com/anthropics/rattle) beside this repository. Its compiler has to be at
`../rattle/rattle/build/rattle`, and there are two ways to get it:

- **Build it** with Rattle's own [`bootstrap.sh`](https://github.com/anthropics/rattle/blob/main/rattle/README.md#bootstrapping),
  which takes hours.
- **Download it.** Anthropic publishes no binary, so for convenience
  [our fork's releases](https://github.com/roflcopterpanda/rattle/releases) have one that GitHub Actions built from the
  same source. Check its SHA-256 and make it executable. Rattle's source has to be the version that it was built
  from. A release's name has the start of that upstream commit: `rattle-3237c1496bb7-run4` is from `3237c1496bb7`.

Nothing here depends on the fork otherwise: it changes none of Rattle, and only adds the jobs that build the compiler.

Then:

```sh
bazel build --output_groups=code //wire   # compile without proving
bazel build //wire //tcp //udp //net //fragments //link //multicast //ffi   # prove; the first run also checks Rattle's library
tools/check-specs.sh                      # only the specs and lemmas of wire and udp, with AnTT (`cargo build` in ../rattle/antt)
tools/compare.sh                          # test and time against smoltcp
tools/compare.sh test                     # only test, whole stacks too
bazel run //compare/timing                # time the checksum in a proved program
bazel run //compare/buffers               # time TCP's buffers in a proved program
bazel run //compare/sending               # time writing packets in a proved program
(cd compare && cargo run --release --bin buffers)   # the same with smoltcp's, or `--bin sending`
tools/compare.sh loss                     # goodput and tail loss on a simulated link that loses segments
tools/compare.sh whole                    # time whole stacks: ours in a proved program, against smoltcp's
tools/compare.sh whole mixed              # only mixed traffic: up to 10,000 connections, in no order
tools/compare.sh ethernet                 # and over Ethernet, with ARP and neighbor discovery
tools/compare.sh multicast                # time groups: ours in a proved program, against smoltcp's
tools/compare.sh stack                    # the same with ours unproved, and in one program
tools/compare.sh stack tails              # how long messages take whose last segments get lost
sudo tools/tails.py                       # the same with Linux, as sender and receiver
sudo tools/compare.sh rivals              # time whole stacks against fastcp and Linux's own too
```

## Using it from your own project

The module is `rattle_network`. Each [release](https://github.com/roflcopterpanda/rattle-network/releases) has an archive for
Bazel, and the unofficial registry [Rattle on Legs](https://rattle.onle.gs), which isn't ours, may list it by name. In your
`MODULE.bazel`:

```starlark
bazel_dep(name = "rattle_network", version = "0.3.0")
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")   # with its compiler, see Building
```

Then depend on what you need, such as `@rattle_network//net` or `@rattle_network//link`. If you don't use a registry that lists
it, add an `archive_override` with the release's archive. Versions below 1.0 may change any interface.

## Calling it

The proofs hold for callers that keep to each function's `requires`. A caller in Rattle that is proved itself can't break
them. **Anybody else has to check them, since the code doesn't**, and what happens otherwise can be a read or write
outside of memory. (Or call `ffi`, which checks them: see below.) Make everything with the functions in `net::setup` and `link::setup`. Then:

- An index is one that the library gave you, or is below the number of sockets or listeners. `write`, `read`, `close`, `abort`
  and `release` take only a connection that is in use, so not after `release`, or `close` and its end.
- `out` in `transmit` holds the MTU, and 14 bytes more for a `Station`. A packet for `receive` has at most 65,535 bytes.
- `now` is in microseconds, below 2^63, and never goes back.
- A prefix is no longer than its address, and a hop limit isn't 0.
- `random`, `seed` and the keys are from the system's generator, and checked: with zeros all works, and anybody can guess our
  sequence numbers. Nothing can prove this, so it is in no contract. `drivers/tap` stops if Linux gives none.
- `cookies` in `net::setup::interface` is a random key for SYN cookies, which are used only when a flood of SYNs has taken all
  places. With `None` there are none, and the half-open connection that began first gives way to each new SYN.
- `replies` in `Sizes` has to be at least 1, and should be more than the packets that you give to `receive` between two rounds of
  `transmit`, where a round goes on until it gives nothing. RSTs and SYN-ACKs with a cookie wait there, and with fewer places the oldest are
  lost: in a flood, clients that came first in each round get no answer. The default, `REPLIES`, is 256, four times what
  `drivers/tap` takes at once. A larger one costs about 120 bytes for each, and no time while none waits.
- Up to 65,536 connections were tested. A packet costs about a microsecond then, and half of that with 64. Each connection takes about 0.7 KB
  besides its two buffers.
- The user timeout is off by default. Without one, a peer that keeps answering, or never closes, holds its connection as
  long as it likes. A server needs a user timeout, and a limit of its own for idle connections, which it aborts.

## From C, Rust or Python

`ffi` has a C interface for callers that prove nothing. **It checks at run time what `requires` asks for above**, so a wrong index, an old
connection, a time that goes back or a short buffer gives an error. One command makes the library and its header in `build/ffi`:

```sh
tools/ffi.sh                              # build/ffi/librattle_network.so and build/ffi/rattle_network.h
cc -Ibuild/ffi ffi/c/pair.c -o pair -Lbuild/ffi -lrattle_network -Wl,-rpath,$PWD/build/ffi && ./pair
tools/ffi.sh test                         # every misuse that we could think of, arbitrary calls, and the wrappers
sudo tools/ffi.sh linux                   # a host in C on a TAP device, against Linux
tools/ffi.sh bench                        # what a call from C costs
```

There is no `librattle_network.a`: Rattle joins its code only to an image that is linked. The library needs x86-64 Linux with AVX2, and libc.

- [`rattle_network.h`](ffi/include/rattle_network.h) says what each call does, and what the caller must keep to: pointers that are good for
  their length, a stack that `rn_new` gave, and one thread at a time for each stack. Nothing can check these.
- `ffi/c/pair.c` is the smallest example, and `ffi/c/host.c` is a host for a TAP device.
- `ffi/rust` is a safe Rust crate around it. `RATTLE_NETWORK_DIR` says where the library is, if not in `build/ffi`.
- `ffi/python/rattle_network.py` shows it with `ctypes`.

The keys in the settings have to come from the system's generator. The library refuses zeros and can tell nothing else about them. The
interface may change until version 1.0, and `rn_version` says which one it is. [PLAN.md](PLAN.md), section 14, lists what is trusted.

## Trying it with Linux

`examples/host` is a proved program with a small web server, echo servers and a few clients. As root, in a network
namespace of its own so that nothing of your system changes:

```sh
bazel build //examples/host
sudo unshare -n
ip tuntap add tap0 mode tap && ip addr add 10.1.0.1/24 dev tap0 && ip link set tap0 up
tools/tap.py tap0 bazel-bin/examples/host/host 10.1.0.2/24 - - serve &
ping -c 3 10.1.0.2
curl http://10.1.0.2/1000000 | wc -c      # a body of that many bytes
echo hello | nc -u -w 1 10.1.0.2 7        # UDP and TCP echo on port 7
```

`tools/tap.py` opens the TAP device, which Rattle's library can't, and starts the program. The two `-` are the gateways for
IPv4 and IPv6. Instead of `serve` it also takes `ping ADDRESS BYTES COUNT`, `get ADDRESS PORT PATH`,
`send ADDRESS PORT BYTES`, `udp ADDRESS PORT TEXT` and `datagram ADDRESS PORT BYTES`. `sudo tools/interop.sh` runs all of it with checks, over a network with
loss too, and `sudo tools/interop.sh bulk` times it next to smoltcp.

Linux can take many TCP segments in one system call, and cut them itself. With `ip tuntap add tap0 mode tap vnet_hdr` and
`tools/tap.py --offload send tap0 …` we send so. With `--offload both` Linux also gives us such frames, without checksums for what comes
from the same machine. PLAN.md, section 9, says what is trusted then.

With AF_XDP, Linux keeps the address, and we take only our ports and groups. `examples/shared` has echo servers on port 7, and joins
groups as it is told line by line. A starter attaches the XDP program. It needs clang to compile that, root, and Linux 6.6 or later:

```sh
bazel build //examples/shared
cc -D_GNU_SOURCE -O2 -o start drivers/xdp/filter/start.c
clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu -c drivers/xdp/filter/ours.c -o ours.o
ethtool -K eth0 rxvlan off
./start native eth0 0 ours.o 4242:4243 tcp:7@10.0.0.2,udp:7@10.0.0.2,udp:5000-5010@10.0.0.2,tcp:7@fe80::2,udp:7@fe80::2,239.0.0.0/8 bazel-bin/examples/shared/shared \
    @interface @queue @socket @map @filter @asks4 @asks6 @routes @neighbors 10.0.0.2/24 fe80::2
```

The starter opens all sockets and hands them over, and only it has power. The program runs as the user `4242:4243`, without a capability, and gets
only the ports and groups on the list. Name the address with each port: `tcp:7` alone allows port 7 on every address of the machine. Take a user that nothing else runs as, since another process of the same one may read its memory
and take its sockets. Where Linux doesn't let the starter raise the limit for locked memory, as in some containers, the program keeps CAP_IPC_LOCK, and the starter
says so. Routes and the neighbors' Ethernet addresses come from Linux, which we ask over netlink, and running connections follow
their changes.

[PLAN.md](PLAN.md) (section 13) says what is trusted and what doesn't work. Know these limits before you use it on a machine with other programs:

- **Your firewall doesn't see our traffic.** What comes to our ports and groups, and all that we send, goes past iptables, nftables, conntrack and the queueing
  disciplines (`tc`). Rules there neither protect our ports nor limit or count what we send. Whom you want to keep out has to be kept out before this machine, or
  by the program.
- **While we are in a group, no other program on this machine gets that group's datagrams from this card,** even if it joined first. They
  come to us instead of Linux, not to both. So of several programs on one feed, only one can use this.
- **A program on the same machine can't reach our ports.** Linux sends such packets over `lo`, where our filter isn't, and drops them there. The program waits until its time is
  over, and gets no "connection refused".
- **A peer that leaves checksums to its card can't reach us if there is no card in between,** such as a container or virtual machine on this host, over veth or a bridge.
  Its packets come with checksums that nobody has computed, and we drop them. `counts` in `examples/shared`, `Counts::broken` in the driver, says how many. Turn it off there:
  `ethtool -K DEVICE tx off`. In a virtual machine with virtio_net this is so in generic mode, for TCP and UDP from other machines on the same host, whose default it is. In native mode
  they can reach us.
- **We have one queue of the card, and Linux gets what comes to another.** Use one (`ethtool -L DEVICE combined 1`), or have the card lead our traffic to ours. On virtio_net the starter refuses to run where frames would get
  lost, and says what to change. This happens in native mode too if the card has more queues than the machine has processors, as Linux turns more on by itself, and there it takes a table in the card (`rss=on` in QEMU) and Linux 6.12.
  For other cards the starter only warns.
- **After the machine has slept, native mode on virtio_net gets no frames.** The starter notices and ends, so have something start it again. Generic mode goes on.
- **Policy routing, multipath routes, VRFs and more than one interface don't work.** What we can't follow is refused with a reason, but for what PLAN.md lists.

`sudo tools/xdp/check.sh` checks on a veth pair that the kernel does what `drivers/xdp` assumes, and `sudo tools/xdp/shared.py` tests
`examples/shared` with another Linux, and with Linux's own traffic on the same address. `sudo tools/xdp/routes.py` changes routes and
neighbors under running connections, and `sudo tools/xdp/timing.py` times all. `sudo tools/xdp/vm.py` does most of these checks on virtio_net, over IPv4 and IPv6, in a virtual
machine with one of Ubuntu's kernels. It needs QEMU but no KVM.

`examples/groups` joins, leaves and sends to groups as it is told line by line. `sudo tools/multicast.py` tests it with Linux, and with a
switch that cuts off a group that isn't reported in time. If you use `multicast`, know that

- our own sockets don't get what we send to a group, unless `Groups::tune` says so (Linux does it by default),
- a datagram to a group that is longer than the MTU is refused with `TooLong`, while longer ones are received,
- a socket can name the sources that it wants, but not those that it doesn't want,
- to change groups quickly, call `leave`, `join` and then `transmit`. That works with a full table too, and what you join is told before anything else, but for one
  datagram. Up to 32 groups can be left between two calls of `transmit`. If the table is full and it is more, some leaves aren't told, and these groups go on
  coming for minutes,
- `random` really has to be random at each call of `receive` and `transmit`: when reports are sent depends on nothing else,
- if a driver filters by port, it has to let IGMP, MLD and fragments in as well (`multicast/src/filter.rt`),
- `receive` gives `Got::Joined` for a datagram that came in fragments. Its bytes are in `parts.whole`, and not in the frame,
- anybody on the link (but nobody beyond it) can forge an old router's question, and then no source is named for more than four minutes. If all your
  routers and switches know IGMPv3 (or MLDv2 for IPv6), as a trading network's should, call `Groups::disable_old_modes` right after
  the setup. By default we do as an old router needs it, which is what the RFCs want.

License: MIT.
