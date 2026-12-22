#!/bin/bash
# SPDX-License-Identifier: MIT

# Tests and times the wire crate, as Rattle compiles it, against smoltcp. It proves nothing.
# Usage: tools/compare.sh [test|bench|stack|whole], where stack and whole time whole connections, and whole's side of
# ours is a proved program. It needs Rattle's compiler (see README.md), Bazel and rustup.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = whole ]; then
  bazel build //compare/whole
  export RATTLE_WHOLE=$PWD/bazel-bin/compare/whole/whole
  cd compare/stack
  exec cargo run --release -- "${@:2}"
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
fi
