#!/bin/bash
# SPDX-License-Identifier: MIT

# Checks on a veth pair, in both modes that XDP has there, that the kernel does what drivers/xdp assumes (kernel.c), and
# that drivers/xdp/echo sends back what it gets (echo.c). It needs root, ip and a C compiler, and works in a network
# namespace of its own. Where Linux has no AF_XDP it says so, and nothing fails.
# Usage: tools/xdp/check.sh [FRAMES]
set -uo pipefail
cd "$(dirname "$0")/../.."
if [ -z "${XDP_CHECK:-}" ]; then
  [ -n "${INTEROP:-}" ] || bazel build //drivers/xdp/echo || exit 1
  XDP_CHECK=1 exec unshare --net "$0" "$@"
fi
FRAMES=${1:-100000}
DIR=$(mktemp -d)
trap 'rm -rf "${DIR:?}"' EXIT
FAILED=0
for name in kernel echo; do ${CC:-cc} -O2 -Wall -Werror -o "$DIR/$name" tools/xdp/$name.c || exit 1; done
if ! ip link add x0 mtu 3500 type veth peer name x1 mtu 3500; then
  echo "skip  AF_XDP: no veth"
  exit 0
fi
ip link set x0 up
ip link set x1 up

check() {  # NAME COMMAND...
  "${@:2}" > "$DIR/log" 2>&1
  case $? in
    0) echo "ok    $1" ;;
    77) echo "skip  $1" ;;
    *) echo "WRONG $1"; FAILED=1 ;;
  esac
  sed 's/^/        /' "$DIR/log"
}

for mode in generic native; do
  for slots in 64 65536 2 1; do
    [ $slots -ge 64 ] && frames=$FRAMES || frames=$((FRAMES / 10))
    check "AF_XDP, $mode, $slots slots: the kernel does what we assume" timeout 400 "$DIR/kernel" x0 x1 $mode "$frames" $slots
  done
  check "AF_XDP, $mode: every frame comes back" timeout 400 "$DIR/echo" x0 x1 $mode "$FRAMES" bazel-bin/drivers/xdp/echo/echo
done
exit $FAILED
