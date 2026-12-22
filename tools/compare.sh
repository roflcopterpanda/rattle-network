#!/bin/bash
# SPDX-License-Identifier: MIT

# Tests and times the wire crate, as Rattle compiles it, against smoltcp. It proves nothing.
# Usage: tools/compare.sh [test|bench|stack], where stack times whole connections. It needs Rattle's compiler (see README.md), Bazel and rustup.
set -euo pipefail
cd "$(dirname "$0")/.."
bazel build //compare/rattle:wire_so
RATTLE_SO=$(bazel cquery --output=files //compare/rattle:wire_so 2> /dev/null)
export RATTLE_SO=$(bazel info execution_root 2> /dev/null)/$RATTLE_SO
cd compare
if [ "${1:-}" = stack ]; then
  cd stack
  exec cargo run --release -- "${@:2}"
fi
cargo run --release -- "$@"
