#!/bin/bash
# SPDX-License-Identifier: MIT

# Tests and times the wire crate, as Rattle compiles it, against smoltcp. It proves nothing.
# Usage: tools/compare.sh [test|bench|loss|backoff|stack|whole|ethernet|multicast|rivals|path]. loss gives the goodput on a simulated link that
# loses segments, backoff how long a talk takes if ACKs or text get lost, and the next four time whole stacks. In whole and
# ethernet our side is a proved program, and ethernet's hosts pass Ethernet frames instead of IP packets. After stack, whole or ethernet comes a part of the names of
# the rows to time, such as mixed for whole's mixed traffic.
# rivals and path compare with fastcp, a fork of smoltcp, and with Linux's own TCP and UDP. They need root, and work in network
# namespaces of their own. rivals has what stack has: two hosts and one thread (compare/stack/src/linux.rs). path has one client on
# Linux's sockets ask all servers (tools/rivals/path.py), and takes the number of rounds. Without a part, rivals runs path too.
# RATTLE_BIN=DIRECTORY has them take our programs from there, and build none: whole, ethernet, shared, and what tools/ffi.sh makes.
# ROUNDS is how often, and RATTLE_RAW a file for every number.
# It needs Rattle's compiler (see README.md), Bazel and rustup.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = whole ] || [ "${1:-}" = ethernet ]; then
  bazel build "//compare/$1"
  export RATTLE_WHOLE=$PWD/bazel-bin/compare/$1/$1
  features=$([ "$1" = whole ] || echo --features=ethernet)
  cd compare/stack
  exec cargo run --release $features -- "${@:2}"
fi
if [ "${1:-}" = rivals ] || [ "${1:-}" = path ]; then
  if [ -z "${RATTLE_BIN:-}" ]; then
    bazel build //compare/whole //compare/ethernet //examples/shared
    tools/ffi.sh
    RATTLE_BIN=$PWD/build/rivals
    mkdir -p "$RATTLE_BIN"
    for it in bazel-bin/compare/whole/whole bazel-bin/compare/ethernet/ethernet bazel-bin/examples/shared/shared build/ffi/librattle_network.so build/ffi/rattle_network.h; do
      install -m 755 $it "$RATTLE_BIN/"
    done
  fi
  TARGET=$PWD/compare/stack/target
  make_one() {  # NAME FEATURES PROGRAM, with a directory for each, as cargo has one place for programs of the same name
    (cd compare/stack && cargo build --release --features "$2" --bin "$3" --target-dir "target/$1")
  }
  if [ "$1" = rivals ]; then
    make_one smoltcp "" stack
    make_one fastcp fastcp stack
    make_one fastcp-borrows fastcp-borrows stack
    export RATTLE_RIVALS="smoltcp 0.14.0=$TARGET/smoltcp/release/stack one
fastcp 0.13.2=$TARGET/fastcp/release/stack one
fastcp, borrows=$TARGET/fastcp-borrows/release/stack one
ours=$RATTLE_BIN/whole
ours, Ethernet:bulk tcp udp rate=$RATTLE_BIN/ethernet
Linux, no offload=$TARGET/smoltcp/release/stack linux off
Linux, offloads=$TARGET/smoltcp/release/stack linux on"
    # One processor for all, so that no softirq of Linux's runs beside its caller.
    taskset -c "${CPU:-2}" "$TARGET/smoltcp/release/stack" rivals "${2:-}"
    [ -z "${2:-}" ] || exit 0
  fi
  make_one smoltcp tap tap
  make_one fastcp tap,fastcp tap
  export OURS=$RATTLE_BIN SHARED=$RATTLE_BIN/shared
  export TAPS="smoltcp=$TARGET/smoltcp/release/tap
fastcp=$TARGET/fastcp/release/tap"
  [ "$1" = path ] && ROUNDS=${2:-${ROUNDS:-11}}
  exec tools/rivals/path.py "${ROUNDS:-11}"
fi
if [ "${1:-}" = multicast ]; then
  bazel build //compare/multicast:groups
  export RATTLE_GROUPS=$PWD/bazel-bin/compare/multicast/groups
  cd compare/stack
  exec cargo run --release --features groups --bin multicast -- "${@:2}"
fi
bazel build //compare/rattle:wire_so
RATTLE_SO=$(bazel cquery --output=files //compare/rattle:wire_so 2> /dev/null)
export RATTLE_SO=$(bazel info execution_root 2> /dev/null)/$RATTLE_SO
cd compare
if [ "${1:-}" = stack ]; then
  cd stack
  exec cargo run --release -- "${@:2}"
fi
cargo run --release -- "$@"
if [ "${1:-}" = test ]; then
  cd stack
  cargo run --release -- test
  cargo run --release --features frames -- frames
  cargo run --release --features frames -- fragments
  cargo run --release --features groups --bin multicast -- test
fi
