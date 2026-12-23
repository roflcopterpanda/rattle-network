# rattle-network

A formally verified, high-performance TCP/UDP network stack for IPv4 and IPv6, written in
[Rattle](https://github.com/anthropics/rattle).

Status: the first crate, [`wire`](wire/README.md), has proved IPv4, IPv6, UDP and TCP headers and their checksums.
`tcp` has a proved TCP endpoint: whatever a network loses, repeats, reorders or delays, one side reads a prefix of what
the other wrote. It has selective acknowledgments both ways, and CUBIC. `udp` and `net` have proved UDP sockets and an interface over raw IPv4 and IPv6 packets, which finds
the socket or connection that each packet is for, and routes. `link` has proved Ethernet, ARP, IPv6 neighbor discovery
and ICMP echo and errors. `fragments` has proved splitting and joining of what is too long for a link. `drivers/tap`
connects that to Linux. `multicast` has proved groups with IGMPv3 and MLDv2, also for named sources only. `ffi` has a C interface to all of it. DHCP, DNS
and IPv6 autoconfiguration are left to the host's own kernel. See [PLAN.md](PLAN.md) for what is proved and what isn't.

**Not ready for production, or for networks that you don't trust.** "Proved" means that the code does what our
specifications say, and these can be incomplete: a review in December 2026 found 16 bugs that the first proofs of TCP and
the interface had allowed. They are fixed, and the specifications now forbid them, but nobody outside has audited it.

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
tools/compare.sh ethernet                 # and over Ethernet, with ARP and neighbor discovery
tools/compare.sh multicast                # time groups: ours in a proved program, against smoltcp's
tools/compare.sh stack                    # the same with ours unproved, and in one program
tools/compare.sh stack tails              # how long messages take whose last segments get lost
sudo tools/tails.py                       # the same with Linux, as sender and receiver
```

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
interface may change until version 1.0, and `rn_version` says which one it is. [PLAN.md](PLAN.md), section 13, lists what is trusted.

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
