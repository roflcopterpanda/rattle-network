# rattle-network

A formally verified, high-performance TCP/UDP network stack for IPv4 and IPv6, written in
[Rattle](https://github.com/anthropics/rattle).

Status: the first crate, [`wire`](wire/README.md), has proved IPv4, IPv6, UDP and TCP headers and their checksums.
`tcp` has a proved TCP endpoint: whatever a network loses, repeats, reorders or delays, one side reads a prefix of what
the other wrote. `udp` and `net` have proved UDP sockets and an interface over raw IPv4 and IPv6 packets, which finds
the socket or connection that each packet is for. There is no Ethernet, ARP, ICMP or driver yet, so it can't talk to a
network by itself. See [PLAN.md](PLAN.md) for the rest.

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
  from, which is upstream's commit `3237c1496` for `rattle-44b6804acce5-run2`.

Nothing here depends on the fork otherwise: it changes none of Rattle, and only adds the jobs that build the compiler.

Then:

```sh
bazel build --output_groups=code //wire   # compile without proving
bazel build //wire //tcp //udp //net      # prove; the first run also checks Rattle's library
tools/check-specs.sh                      # only the specs and lemmas of wire and udp, with AnTT (`cargo build` in ../rattle/antt)
tools/compare.sh                          # test and time against smoltcp
tools/compare.sh test                     # only test, whole stacks too
bazel run //compare/timing                # time the checksum in a proved program
bazel run //compare/buffers               # time TCP's buffers in a proved program
bazel run //compare/sending               # time writing packets in a proved program
(cd compare && cargo run --release --bin buffers)   # the same with smoltcp's, or `--bin sending`
tools/compare.sh whole                    # time whole stacks: ours in a proved program, against smoltcp's
tools/compare.sh stack                    # the same with ours unproved, and in one program
```

License: MIT.
