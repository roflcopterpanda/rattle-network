#!/bin/bash
# SPDX-License-Identifier: MIT

# Tests and times the wire crate, as Rattle compiles it, against smoltcp. It proves nothing.
# Usage: tools/compare.sh [test|bench|loss|backoff|stack|whole|ethernet|multicast]. loss gives the goodput on a simulated link that
# loses segments, backoff how long a talk takes if ACKs or text get lost, and the last four time whole stacks. In whole and
# ethernet our side is a proved program, and ethernet's hosts pass Ethernet frames instead of IP packets. After stack, whole or ethernet comes a part of the names of
# the rows to time, such as mixed for whole's mixed traffic. It needs Rattle's compiler (see README.md), Bazel and rustup.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = whole ] || [ "${1:-}" = ethernet ]; then
  bazel build "//compare/$1"
  export RATTLE_WHOLE=$PWD/bazel-bin/compare/$1/$1
  features=$([ "$1" = whole ] || echo --features=ethernet)
  cd compare/stack
  exec cargo run --release $features -- "${@:2}"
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
