#!/bin/bash
# SPDX-License-Identifier: MIT

# Makes the C library: build/ffi/librattle_network.so and build/ffi/rattle_network.h. It proves the library on the way, and that
# takes long the first time. It needs Rattle's compiler (see README.md) and Bazel.
# Usage: tools/ffi.sh [test|linux|bench]. test runs the checks in C, Rust and Python (with valgrind and ASan if they are here), linux
# runs a host in C against Linux on a TAP device, which needs root, and bench times a call from C.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$PWD/build/ffi
if [ -z "${FFI_READY:-}" ]; then
  bazel build //ffi //ffi/library //ffi/library:rattle_network
  mkdir -p "$OUT"
  file=$(bazel cquery --output=files //ffi/library:rattle_network 2> /dev/null)
  install -m 755 "$(bazel info execution_root 2> /dev/null)/$file" "$OUT/librattle_network.so"
  install -m 644 ffi/include/rattle_network.h "$OUT/"
  echo "$OUT/librattle_network.so"
  export FFI_READY=1
fi
FAILED=0

# What a user does.
compile() {  # NAME OPTIONS...
  "${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -O2 "${@:2}" -I"$OUT" "ffi/c/$1.c" -o "$OUT/$1" -L"$OUT" -lrattle_network -Wl,-rpath,"$OUT"
}

check() {  # NAME COMMAND...
  if "${@:2}" > "$OUT/log" 2>&1; then echo "ok    $1"; else echo "WRONG $1"; tail -20 "$OUT/log"; FAILED=1; fi
}

case "${1:-}" in
  "") ;;
  test)
    SECONDS_EACH=${FFI_SECONDS:-20}
    for name in pair misuse random; do compile $name; done
    check "two stacks in C" "$OUT/pair"
    check "every misuse in C" "$OUT/misuse"
    check "arbitrary calls for $SECONDS_EACH s" "$OUT/random" "$SECONDS_EACH"
    # Rattle's own routines pass arguments below the stack pointer, which valgrind takes for undefined. So it only looks for bytes that
    # aren't the caller's.
    memcheck=(valgrind -q --undef-value-errors=no --error-exitcode=9)
    if type valgrind > /dev/null 2>&1; then
      check "every misuse under valgrind" "${memcheck[@]}" "$OUT/misuse"
      check "arbitrary calls under valgrind" "${memcheck[@]}" "$OUT/random" "$SECONDS_EACH"
    fi
    # ASan sees only what C itself does with what it gets, since the library isn't built with it.
    for name in misuse random; do compile $name -fsanitize=address,undefined; done
    check "every misuse with ASan" "$OUT/misuse"
    check "arbitrary calls with ASan" "$OUT/random" "$SECONDS_EACH"
    check "two stacks in Rust" env RATTLE_NETWORK_DIR="$OUT" cargo test --release --manifest-path ffi/rust/Cargo.toml
    check "two stacks in Python" python3 ffi/python/rattle_network.py "$OUT/librattle_network.so"
    ;;
  linux)
    if [ -z "${INTEROP:-}" ]; then
      compile host
      INTEROP=1 exec unshare --net --mount "$0" linux
    fi
    trap 'kill $(jobs -p) 2> /dev/null || true' EXIT
    ip link set lo up
    ip tuntap add t0 mode tap
    ip addr add 10.1.0.1/24 dev t0
    has_v6=0
    if [ -e /proc/net/if_inet6 ] && ip -6 addr add fd01::1/64 dev t0 nodad 2> /dev/null; then has_v6=1; fi
    ip link set t0 txqueuelen 1000 up
    tools/tap.py t0 "$OUT/host" 10.1.0.2/24,fd01::2/64 serve &
    SERVER=$!
    addresses=10.1.0.2
    [ $has_v6 = 1 ] && addresses="$addresses fd01::2"
    for address in $addresses; do
      for _ in $(seq 50); do ping -c 1 -W 1 "$address" > /dev/null 2>&1 && break; done
      check "$address: ping of 1452 and 5000 bytes" eval "ping -c 3 -i 0.1 -s 1452 $address && ping -c 3 -i 0.1 -s 5000 $address"
      check "$address: UDP and TCP echo" python3 ffi/c/peer.py echo "$address"
    done
    kill $SERVER
    wait $SERVER 2> /dev/null || true
    addresses=10.1.0.1
    [ $has_v6 = 1 ] && addresses="$addresses fd01::1"
    for address in $addresses; do
      python3 ffi/c/peer.py sink "$address" 50000000 > "$OUT/sink" 2>&1 &
      SINK=$!
      sleep 0.5
      check "$address: it sends 50 MB to Linux" timeout 60 tools/tap.py t0 "$OUT/host" 10.1.0.2/24,fd01::2/64 send "$address" 9000 50000000
      check "$address: Linux got them" wait $SINK
    done
    [ $has_v6 = 1 ] || echo "This Linux has no IPv6, so that isn't checked."
    ;;
  bench)
    compile bench
    bazel build //compare/calls
    "$OUT/bench"
    echo "The same without C, in ps:"
    bazel-bin/compare/calls/calls
    ;;
  *)
    echo "Usage: tools/ffi.sh [test|linux|bench]"
    exit 2
    ;;
esac
exit $FAILED
