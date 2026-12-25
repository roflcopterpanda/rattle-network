#!/bin/bash
# SPDX-License-Identifier: MIT

# Checks examples/host on a TAP device against Linux's own stack, and then runs tools/multicast.py, tools/tails.py and those in
# tools/xdp. It needs root, ping, ip, ethtool, curl, nc, python3 and a C compiler, and
# works in network namespaces of its own, so it changes nothing outside.
# Usage: tools/interop.sh [bulk], where bulk times instead of checking.
set -uo pipefail
cd "$(dirname "$0")/.."
if [ -z "${INTEROP:-}" ]; then
  bazel build //examples/host //examples/groups //examples/shared //drivers/xdp/echo || exit 1
  if [ "${1:-}" = bulk ]; then
    (cd compare/stack && cargo build --release --features tap --bin tap) || exit 1
  fi
  INTEROP=1 exec unshare --net --mount "$0" "$@"
fi
HOST=$PWD/bazel-bin/examples/host/host
DIR=$(mktemp -d)
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "${DIR:?}"' EXIT
FAILED=0
LINUX4=10.1.0.1 OURS4=10.1.0.2 FAR4=10.2.0.2 LINUX6=fd01::1 OURS6=fd01::2
has_v6() { [ -e /proc/net/if_inet6 ]; }

check() {  # NAME COMMAND...
  if "${@:2}" > "$DIR/log" 2>&1; then echo "ok    $1"; else echo "WRONG $1"; tail -5 "$DIR/log"; FAILED=1; fi
}

# The body that the host makes for /N.
body() { python3 -c "import sys; sys.stdout.buffer.write((bytes(range(251)) * ($1 // 251 + 1))[:$1])" 2> /dev/null; }

device() {
  ip link del t0 2> /dev/null
  ip tuntap add t0 mode tap ${OFFLOAD:+vnet_hdr}
  ip addr add $LINUX4/24 dev t0
  has_v6 && ip -6 addr add $LINUX6/64 dev t0 nodad
  ip link set t0 txqueuelen 1000 up
}

ours() { exec timeout 60 tools/tap.py "${WIRE[@]}" t0 "$HOST" $OURS4/24,$OURS6/64 "${GATEWAY:--}" - "$@"; }

serve() {
  tools/tap.py "${WIRE[@]}" t0 "$HOST" $OURS4/24,$OURS6/64 "${GATEWAY:--}" - serve &
  SERVER=$!
  for _ in $(seq 50); do ping -c 1 -W 1 $OURS4 > /dev/null 2>&1 && return; done
}

stop() { kill $SERVER 2> /dev/null; wait $SERVER 2> /dev/null; }

ping_sizes() {  # ADDRESS
  for len in 0 1 7 56 1000 1452 1473 5000 60000; do ping -c 5 -i 0.01 -W 2 -s $len -p a5 "$1" || return 1; done
}

get() { curl -sS -m 100 -o "$DIR/got" "http://$1/$2" && cmp "$DIR/got" <(body "$2"); }
greet() { [ "$(curl -sS -m 5 "http://$1/")" = Hello ]; }

udp_echo() { [ "$(printf 'one line' | nc -u -w 1 "$1" 7)" = "one line" ]; }

udp_sizes() {  # Each size comes back whole, and each datagram once.
  python3 - "$1" <<'P'
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.connect((sys.argv[1], 7))
for n in list(range(0, 40)) + [1000, *range(1448, 1484), 2953, 5000, 30000, 60000, 65507]:
    data = bytes((i * 7 + n) % 256 for i in range(n))
    s.send(data)
    assert s.recv(65536) == data, n
P
}

tcp_echo() {  # ADDRESS BYTES CONNECTIONS
  python3 - "$@" <<'P'
import socket, sys, threading
address, size, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
wrong = []
def one(k):
    data = bytes((i * 31 + (i >> 8) + k) % 256 for i in range(65536)) * (size // 65536 + 1)
    data = data[:size]
    s = socket.create_connection((address, 7), 20)
    s.settimeout(60)
    def send():
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
    t = threading.Thread(target=send)
    t.start()
    got = bytearray()
    while piece := s.recv(65536):
        got += piece
    t.join()
    if got != data:
        wrong.append((k, len(got)))
all = [threading.Thread(target=one, args=(k,)) for k in range(count)]
[t.start() for t in all]
[t.join() for t in all]
assert not wrong, wrong
P
}

refused() {  # A UDP port that nobody has gives an error to who asked, and so does a TCP port.
  python3 - "$1" <<'P'
import socket, sys
f = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    s = socket.socket(f, kind)
    s.settimeout(3)
    try:
        s.connect((sys.argv[1], 4444))
        s.send(b"x")
        s.recv(10)
    except ConnectionRefusedError:
        continue
    raise SystemExit("not refused")
P
}

count_errors() { awk '/^Icmp:/ { if (n++) print $k; else for (i = 1; i <= NF; i++) if ($i == "InDestUnreachs") k = i }' /proc/net/snmp; }

silent() {  # Nothing answers a broadcast to a port that nobody has with an error, nor is a broadcast ping answered.
  local before after
  before=$(count_errors)
  python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b't0')
[s.sendto(b'x', (to, 4444)) for to in ('10.1.0.255', '255.255.255.255') for _ in range(5)]"
  sleep 0.3
  after=$(count_errors)
  [ "$before" = "$after" ]
}

limited() {  # Of 1000 datagrams at once for a closed port at most about 100 a second get an error.
  local before after
  before=$(count_errors)
  python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
[s.sendto(b'x', ('$OURS4', 4444)) for _ in range(1000)]"
  sleep 0.5
  after=$(count_errors)
  echo "$((after - before)) errors"
  [ $((after - before)) -ge 10 ] && [ $((after - before)) -le 200 ]
}

sink() {  # Takes one connection, and gives how much came.
  [ -n "${SINK:-}" ] && kill $SINK 2> /dev/null
  python3 - "$1" "$2" > "$DIR/sink" <<'P' &
import hashlib, socket, sys, time
s = socket.create_server((sys.argv[1], int(sys.argv[2])), family=socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET)
c, _ = s.accept()
h, n, start = hashlib.md5(), 0, time.time()
while piece := c.recv(1 << 20):
    n += len(piece)
    h.update(piece)
print(n, h.hexdigest(), round(n * 8 / (time.time() - start) / 1e9, 2))
P
  SINK=$!
  sleep 0.5
}

send() {  # ADDRESS PORT BYTES: our client sends, and Linux takes it.
  (ours send "$1" "$2" "$3") || return 1
  for _ in $(seq 100); do kill -0 $SINK 2> /dev/null || break; sleep 0.1; done
  [ "$(cut -d' ' -f1,2 "$DIR/sink")" = "$3 $(body "$3" | md5sum | cut -d' ' -f1)" ]
}

fetch() {  # ADDRESS PORT PATH FILE: our client gets a file from Linux's python3.
  (ours get "$1" "$2" "/$3") > "$DIR/raw" || return 1
  python3 - "$DIR/raw" "$4" <<'P'
import sys
head, body = open(sys.argv[1], "rb").read().split(b"\r\n\r\n", 1)
assert head.startswith(b"HTTP/1.0 200"), head
assert body == open(sys.argv[2], "rb").read()
P
}

no_host() { [[ "$(ours ping "$1" 10 4)" == *"error 3 1"* ]]; }
answered() { (ours ping "$1" "$2" 5); }
ask() { [ "$(ours udp "$1" "$2" hello)" = "$3" ]; }

ask_long() { (ours datagram "$1" "$2" "$3"); }

some_come() {  # Of 60 pings of 5000 bytes most are answered, and none has other bytes.
  local log
  log=$(ping -c 60 -i 0.01 -W 2 -s 5000 -p a5 "$1")
  echo "$log" | tail -2
  ! grep -q 'wrong data' <<< "$log" && [ "$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<< "$log")" -ge "$2" ]
}

some_echoes() {  # Of 100 datagrams of 1 to 12000 bytes most come back, each as it was sent.
  python3 - "$1" "$2" <<'P'
import random, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
s.connect((sys.argv[1], 7))
sent, back = set(), set()
for n in range(100):
    data = n.to_bytes(4, "big") + random.randbytes(random.randrange(12000))
    sent.add(data)
    s.send(data)
    try:
        while len(sent) > len(back):
            got = s.recv(65536)
            assert got in sent, "nobody sent this"
            back.add(got)
    except TimeoutError:
        pass
    sent = {it for it in sent if int.from_bytes(it[:4], "big") > n - 20} | back
print(len(back), "of 100")
assert len(back) >= int(sys.argv[2])
P
}

udp_server() {
  python3 - "$1" 5555 <<'P' &
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, who = s.recvfrom(65536)
    s.sendto(data[::-1], who)
P
}

serving() {  # NAME ADDRESS PLAIN-ADDRESS: what Linux asks us, over one IP version
  check "$1: ping of 9 sizes" ping_sizes "$3"
  check "$1: nc -u" udp_echo "$3"
  check "$1: UDP echo of 82 sizes" udp_sizes "$3"
  check "$1: a small body" greet "$2"
  for n in 0 1 1460 100000 50000000; do check "$1: a body of $n bytes" get "$2" $n; done
  check "$1: TCP echo, 20 MB" tcp_echo "$3" 20000000 1
  check "$1: TCP echo, 20 connections" tcp_echo "$3" 300000 20
  check "$1: closed ports refuse" refused "$3"
}

asking() {  # NAME ADDRESS: what we ask Linux
  check "$1: our ping, 56 bytes" answered "$2" 56
  check "$1: our ping, 1452 bytes" answered "$2" 1452
  for n in 1473 5000 60000; do check "$1: our ping, $n bytes" answered "$2" $n; done
  check "$1: our UDP" ask "$2" 5555 olleh
  for n in 1472 1473 5000 60000 65507; do check "$1: our UDP, $n bytes" ask_long "$2" 5555 $n; done
  check "$1: our UDP to a closed port" ask "$2" 4444 "error $3"
  check "$1: we get a file of 10 MB" fetch "$2" 8000 file "$DIR/www/file"
  sink "$2" 9000
  check "$1: we send 50 MB" send "$2" 9000 50000000
}

# Runs the host while Linux answers getrandom with an error, always (`+`) or from the first to the third time (1..3).
without_random() {  # ERROR WHEN
  cat > "$DIR/traced" <<E
#!/bin/bash
exec strace -qq -o /dev/null -e trace=getrandom -e inject=getrandom:error=$1:when=$2 "$HOST" "\$@"
E
  chmod +x "$DIR/traced"
  timeout 10 tools/tap.py t0 "$DIR/traced" $OURS4/24 - - ping $LINUX4 56 1
}
stops_without_random() {
  without_random ENOSYS 1+ > "$DIR/random" 2>&1
  [ $? = 1 ] && grep "Linux gives no random bytes" "$DIR/random"
}

ip link set lo up
WIRE=() OFFLOAD=
if [ "${1:-}" = bulk ]; then
  for round in 1 2 3 4 5; do for stack in smoltcp ours ours:send ours:both; do
    echo "$round, $stack"
    OFFLOAD=${stack#ours} OFFLOAD=${OFFLOAD#smoltcp} OFFLOAD=${OFFLOAD#:}
    WIRE=(${OFFLOAD:+--offload $OFFLOAD})
    device
    if [ $stack != smoltcp ]; then
      serve
    else
      compare/stack/target/release/tap t0 $OURS4 &
      SERVER=$!
      sleep 1
    fi
    curl -sS -o /dev/null -w 'from us  %{speed_download}\n' http://$OURS4/2000000000 | awk '{ printf "%s %s %.2f Gbit/s\n", $1, $2, $3 * 8 / 1e9 }'
    if [ $stack != smoltcp ]; then  # Its example has one server for each port.
      start=$(date +%s%N)
      for i in 1 2 3 4; do curl -sS -o /dev/null http://$OURS4/500000000 & four[i]=$!; done
      wait "${four[@]}"
      awk -v t=$(($(date +%s%N) - start)) 'BEGIN { printf "from us, 4 at once  %.2f Gbit/s\n", 16e9 / t }'
    fi
    python3 - $OURS4 <<'P'
import socket, sys, time
s = socket.create_connection((sys.argv[1], 9))
data, start = bytes(1 << 20), time.time()
for _ in range(2000): s.sendall(data)
s.shutdown(socket.SHUT_WR)
s.recv(1)
print("to us    %.2f Gbit/s" % (2000 * 2**20 * 8 / (time.time() - start) / 1e9))
s = socket.create_connection((sys.argv[1], 7))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
start = time.time()
for _ in range(20000): s.send(b"x" * 64); s.recv(64)
print("round trip, TCP, 64 bytes  %.1f us" % ((time.time() - start) / 20000 * 1e6))
P
    stop
  done; done
  exit
fi

mkdir "$DIR/www"
head -c 10000000 /dev/urandom > "$DIR/www/file"
device
(cd "$DIR/www" && exec python3 -m http.server --protocol HTTP/1.0 8000 > /dev/null 2>&1) &
udp_server $LINUX4
serve
serving IPv4 $OURS4 $OURS4
check "a broadcast gets no error" silent
check "errors are limited" limited
if has_v6; then serving IPv6 "[$OURS6]" $OURS6; else echo "skip  IPv6: this kernel has none"; fi
stop
asking IPv4 $LINUX4 "3 3"

# The device cuts our long frames, and with `both` it also gives us long ones and leaves checksums to us.
for OFFLOAD in send both; do
  WIRE=(--offload $OFFLOAD)
  device
  serve
  serving "offload $OFFLOAD, IPv4" $OURS4 $OURS4
  if has_v6; then serving "offload $OFFLOAD, IPv6" "[$OURS6]" $OURS6; fi
  stop
  asking "offload $OFFLOAD, IPv4" $LINUX4 "3 3"
done
WIRE=() OFFLOAD=
device

if command -v strace > /dev/null; then
  check "no random bytes: we stop and say so" stops_without_random
  check "random bytes come late: we ask again" without_random EINTR 1..3
else
  echo "skip  random bytes: no strace"
fi

# examples/host has 64 places. During a flood that fills them all the time, Linux gets in, from near and from 200 ms away.
in_a_flood() {  # RATE
  tools/flood.py $OURS4 80 "$1" 12 &
  local flood=$! failed=0
  sleep 1
  for _ in 1 2 3 4 5; do curl -sS -m 5 --connect-timeout 0.9 http://$OURS4/ | grep -q Hello || failed=$((failed + 1)); done
  get $OURS4 100000 || failed=$((failed + 1))
  tcp_echo $OURS4 100000 5 || failed=$((failed + 1))
  kill -0 $flood || { echo "the flood was over too soon"; failed=1; }
  kill $flood
  wait $flood 2> /dev/null
  echo "$failed failed"
  [ $failed = 0 ]
}
for DELAY in 0 100; do
  WIRE=()
  [ $DELAY = 0 ] || WIRE=(--delay $DELAY)
  device
  GATEWAY=$LINUX4
  serve
  check "a flood of SYNs, $((DELAY * 2)) ms away: Linux gets in" in_a_flood $([ $DELAY = 0 ] && echo 20000 || echo 3000)
  stop
  GATEWAY=
done
WIRE=()

linux_count() { python3 - "$1" <<'P'
import sys
lines = [line.split() for line in open("/proc/net/netstat") if line.startswith("TcpExt:")]
print(dict(zip(*lines))[sys.argv[1]])
P
}

blocks_used() {  # Both sides sent blocks, and Linux recovered from losses by ours: COUNT-BEFORE
  local ours theirs recovered
  ours=$(awk '{ n += $1 } END { print n + 0 }' "$DIR/blocks") theirs=$(awk '{ n += $2 } END { print n + 0 }' "$DIR/blocks")
  recovered=$(($(linux_count TCPSackRecovery) - $1))
  echo "segments with blocks: $ours of ours, $theirs of Linux; Linux recovered $recovered times by ours"
  [ "$ours" -gt 0 ] && [ "$theirs" -gt 0 ] && [ $recovered -gt 0 ]
}

for WIRE_NAME in "1% lost" "5% lost" "5% twice" "10% overtaken" "all of these" "1% lost in 20 ms" "bursts of 8 in 20 ms" \
  "all of these, offload send" "all of these, offload both"; do
  case $WIRE_NAME in
    *lost*20*) WIRE=(--loss 1 --delay 10) ;;
    1*lost) WIRE=(--loss 1) ;; 5*lost) WIRE=(--loss 5) ;; *twice) WIRE=(--copy 5) ;; 10*) WIRE=(--late 10) ;;
    all*) WIRE=(--loss 2 --copy 2 --late 5) ;;
    bursts*) WIRE=(--loss 0.3 --burst 8 --delay 10) ;;
  esac
  OFFLOAD=
  case $WIRE_NAME in *offload*) OFFLOAD=${WIRE_NAME##* }; WIRE+=(--offload $OFFLOAD) ;; esac
  rm -f "$DIR/blocks"
  WIRE+=(--count "$DIR/blocks")
  RECOVERED=$(linux_count TCPSackRecovery)
  device
  serve
  check "$WIRE_NAME: a body of 5 MB" get $OURS4 5000000
  check "$WIRE_NAME: TCP echo, 2 MB, 5 connections" tcp_echo $OURS4 2000000 5
  check "$WIRE_NAME: ping of 5000 bytes" some_come $OURS4 20
  check "$WIRE_NAME: UDP echo of up to 12000 bytes" some_echoes $OURS4 25
  stop
  sink $LINUX4 9000
  check "$WIRE_NAME: we send 5 MB" send $LINUX4 9000 5000000
  case $WIRE_NAME in
    *lost*|bursts*) check "$WIRE_NAME: selective acknowledgments both ways" blocks_used "$RECOVERED"; cat "$DIR/log" ;;
  esac
done
WIRE=() OFFLOAD=

# Linux is a gateway to a second namespace.
device
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
ip netns add far
ip link add name v0 type veth peer name v1
ip link set v1 netns far
ip addr add 10.2.0.1/24 dev v0
ip link set v0 up
ip -n far addr add $FAR4/24 dev v1
ip -n far link set v1 up
ip -n far link set lo up
ip -n far route add default via 10.2.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward
GATEWAY=$LINUX4
serve
far() { ip netns exec far "$@"; }
check "gateway: ping from behind it" far ping -c 3 -i 0.1 -W 2 $OURS4
check "gateway: a body of 5 MB" far curl -sS -m 60 -o "$DIR/got" http://$OURS4/5000000
check "gateway: the body is right" cmp "$DIR/got" <(body 5000000)
stop
check "gateway: our ping to behind it" answered $FAR4 1000
(cd "$DIR/www" && exec ip netns exec far python3 -m http.server --protocol HTTP/1.0 8000 > /dev/null 2>&1) &
sleep 1
check "gateway: we get a file of 10 MB from behind it" fetch $FAR4 8000 file "$DIR/www/file"
check "gateway: nobody at the address" no_host 10.2.0.77

# Here Linux has to cut our long frames, since the link to the second namespace takes only single segments.
# /sys still has the devices of the namespace that we came from.
sent_by() { ip -s -j link show "$1" | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["stats64"]["tx"]["packets"])'; }
cut_by_linux() {
  local before after
  before=$(sent_by v0) || return 1
  far curl -sS -m 60 -o "$DIR/got" http://$OURS4/50000000 && cmp "$DIR/got" <(body 50000000) || return 1
  after=$(sent_by v0) || return 1
  echo "$((after - before)) segments"
  [ $((after - before)) -ge $((50000000 / 1460)) ]
}
ethtool -K v0 tso off gso off
GATEWAY=$LINUX4
for OFFLOAD in send both; do
  WIRE=(--offload $OFFLOAD)
  device
  serve
  check "offload $OFFLOAD, gateway: a body of 50 MB, cut by Linux" cut_by_linux
  stop
done
WIRE=() OFFLOAD= GATEWAY=
device
tools/multicast.py || FAILED=1
check "the end of a message comes soon if its last segments get lost" tools/tails.py ours "$HOST"
tools/xdp/check.sh || FAILED=1
for mode in generic native; do tools/xdp/shared.py $mode || FAILED=1; tools/xdp/routes.py $mode || FAILED=1; done
exit $FAILED
