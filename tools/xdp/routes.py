#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks that examples/shared goes by Linux's routes and neighbors, and by each change to them.

It needs what tools/xdp/shared.py needs, and works in network namespaces of its own too.
Usage: tools/xdp/routes.py [generic|native] [WORD ...]

The peer has two Ethernet addresses, b1 with 10.7.0.1 and y1 with 10.7.0.3, joined to x1 by a bridge, and 10.9.0.1 behind both.
"""

import contextlib
import os
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shared  # noqa: E402
from shared import PEER, US, Ours, Place, Skip, Wrong, need, raw, run  # noqa: E402

SECOND, FAR = "10.7.0.3", "10.9.0.1"
CHECKS = []


def check(name):
    def add(function):
        CHECKS.append((name, function))
        return function
    return add


def setup(place):
    with place.peer():
        for command in ("ip link add b1 type bridge", f"ip link set b1 address {place.peer_mac}", "ip link add y1 type veth peer name y0",
                        "ip link set y0 master b1", "ip addr flush dev x1", "ip link set x1 address 02:00:00:00:07:10",
                        "ip link set x1 master b1", "ip link set y0 up", "ip link set b1 up",
                        "ip link set y1 up", f"ip addr add {PEER}/24 dev b1", f"ip addr add {SECOND}/24 dev y1", f"ip addr add {FAR}/32 dev lo"):
            run(command)
        # Each device answers only for its own address, or both would answer for both.
        for device in ("all", "b1", "y1"):
            for name, value in (("arp_ignore", 1), ("arp_announce", 2), ("rp_filter", 0)):
                with open(f"/proc/sys/net/ipv4/conf/{device}/{name}", "w") as file:
                    file.write(str(value))
        place.second_mac = place.mac_of("y1")
    run("ip link add d0 type ifb")
    run("ip addr add 10.8.0.1/24 dev d0")
    run("ip link set d0 up")


def server(place, address, port, seen=None, taken=None):
    """An echo server of the peer's. `seen` gets the time of each piece, and `taken` the connections."""
    with place.peer():
        listener = socket.create_server((address, port))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                c, _ = listener.accept()
                if taken is not None:
                    taken.append(c)
                with contextlib.suppress(OSError):
                    while piece := c.recv(65536):
                        if seen is not None:
                            seen.append(time.monotonic())
                        c.sendall(piece)
                c.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener


def close(listener):
    listener.shutdown(socket.SHUT_RDWR)  # Or the thread in `accept` would keep it.
    listener.close()


ports = iter(range(20000, 30000))


@contextlib.contextmanager
def own_port(ours):
    port = next(ports)
    ours.do(f"take tcp {port}")
    yield port
    time.sleep(0.2)
    ours.do(f"give tcp {port}")


def connects(place, ours, to, size=100_000):
    listener = server(place, to, 7000)
    with own_port(ours) as own:
        ours.do(f"connect {own} {to} 7000 {size}")
        said = ours.connects.get(timeout=20)
        close(listener)
        need(said.startswith(f"connect ok: {size} of {size}"), said)


def refused(ours, to, why):
    said = ours.do(f"connect 19999 {to} 7000 10", None)
    need(said == f"no: {why}", f"{to}: {said}")


def flush(what):
    """`ip neigh flush` fails if an entry goes away by itself between being listed and being taken out."""
    for _ in range(5):
        if not subprocess.run(["ip", "neigh", "flush", *what.split()], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            return
    run(f"ip neigh flush {what}")


def settle(seconds=0.15):
    time.sleep(seconds)


class Running:
    """A connection that runs all the time, and when the peer got something of it."""

    def __init__(self, place, ours, to):
        self.ours, self.seen, self.taken = ours, [], []
        self.listener = server(place, to, 7100, self.seen, self.taken)
        self.own = next(ports)
        ours.do(f"take tcp {self.own}")
        ours.do(f"connect {self.own} {to} 7100 100000000000")
        self.moves(0)

    def moves(self, since, within=60):
        """When the first piece came after `since`."""
        until = time.monotonic() + within
        while time.monotonic() < until:
            if self.seen and self.seen[-1] > since:
                return next(it for it in list(self.seen) if it > since)
            time.sleep(0.002)
        raise Wrong(f"nothing came for {within} s")

    def gap(self, since):
        """The longest pause since then."""
        times = [since] + [it for it in list(self.seen) if it > since]
        return max(b - a for a, b in zip(times, times[1:]))

    def end(self):
        need(self.ours.connects.empty(), "the connection has ended")
        close(self.listener)
        for it in self.taken:
            with contextlib.suppress(OSError):
                it.shutdown(socket.SHUT_RDWR)
        self.ours.connects.get(timeout=70)
        self.ours.do(f"give tcp {self.own}")


@contextlib.contextmanager
def running(place, ours, to):
    it = Running(place, ours, to)
    try:
        yield it
    finally:
        it.end()


def goes_to(wire, mac, port, start, within=10):
    """How long after `start` the first segment to `port` went to `mac`."""
    want = bytes.fromhex(mac.replace(":", ""))
    while time.monotonic() < start + within:
        frame, _ = wire.recvfrom(65536)
        if frame[:6] == want and frame[12:14] == b"\x08\0" and frame[23] == 6 and frame[36:38] == struct.pack("!H", port):
            return time.monotonic() - start
    raise Wrong(f"nothing went to {mac}")


@check("the next hop is on the link, or a router by the longest prefix and then the lowest metric")
def chooses(place, ours):
    connects(place, ours, PEER)
    connects(place, ours, SECOND)
    said = []
    for add, mac in (
        (f"default via {PEER}", place.peer_mac),
        (f"10.9.0.0/16 via {SECOND} metric 50", place.second_mac),
        (f"10.9.0.0/16 via {PEER} metric 20", place.peer_mac),
        (f"10.9.0.0/24 via {SECOND} metric 900", place.second_mac),
        (f"{FAR}/32 via {PEER}", place.peer_mac),
    ):
        run(f"ip route add {add}")
        settle()
        listener = server(place, FAR, 7000)
        with own_port(ours) as own:
            with place.peer():
                wire = raw("x1", 3)
            ours.do(f"connect {own} {FAR} 7000 1000")
            answer = ours.connects.get(timeout=20)
            need(answer.startswith("connect ok"), f"{add}: {answer}")
            to = {it[:6].hex(":") for it in shared.frames(wire, 0.1) if it[12:14] == b"\x08\0" and it[23] == 6 and it[30:34] == socket.inet_aton(FAR)}
            need(to == {mac}, f"{add}: {to} and not {mac}")
        close(listener)
        said.append(add.split()[0])
    for route in (f"{FAR}/32", "10.9.0.0/24", "10.9.0.0/16 metric 20", "10.9.0.0/16 metric 50", "default"):
        run(f"ip route del {route}")
    settle()
    refused(ours, FAR, "no route")
    return ", ".join(said)


@check("what we can't follow is refused, with the reason")
def refuses(place, ours):
    cases = [
        ("10.9.0.0/16 dev d0", "the route goes through another interface"),
        ("blackhole 10.9.0.0/16", "a route forbids it"),
        ("unreachable 10.9.0.0/16", "a route forbids it"),
        (f"10.9.0.0/16 nexthop via {PEER} dev x0 nexthop via {SECOND} dev x0", "the route is of a kind that we don't know"),
    ]
    for route, why in cases:
        run(f"ip route add default via {PEER}")
        run(f"ip route add {route}")
        settle()
        refused(ours, FAR, why)
        connects(place, ours, PEER, 1000)
        run("ip route del 10.9.0.0/16")
        run("ip route del default")
    refused(ours, "10.8.0.1", "it is this machine")
    refused(ours, US, "it is this machine")
    refused(ours, "10.8.0.7", "the route goes through another interface")
    run("ip rule add from 10.7.0.2 table 100")
    settle()
    refused(ours, PEER, "there are rules besides the usual ones")
    run("ip rule del from 10.7.0.2 table 100")
    settle()
    connects(place, ours, PEER, 1000)
    run("ip link add b0 type bridge")
    run("ip link set x0 master b0")
    settle()
    refused(ours, PEER, "the interface is a part of another")
    run("ip link del b0")
    settle(0.5)
    connects(place, ours, PEER, 1000)
    return f"{len(cases) + 5} kinds"


@check("a running connection follows a new route")
def new_route(place, ours):
    run(f"ip route add 10.9.0.0/16 via {PEER}")
    settle()
    times, gaps = [], []
    with running(place, ours, FAR) as it:
        time.sleep(0.3)
        for turn in range(10):
            to, mac = ((SECOND, place.second_mac), (PEER, place.peer_mac))[turn % 2]
            with place.peer():
                wire = raw("x1", 3)
            start = time.monotonic()
            run(f"ip route replace 10.9.0.0/16 via {to}")
            times.append(goes_to(wire, mac, 7100, start))
            wire.close()
            settle(0.5)
            gaps.append(it.gap(start))
    run("ip route del 10.9.0.0/16")
    need(max(times) < 0.5, times)
    return f"the first segment went the new way after {sorted(times)[5] * 1000:.0f} ms, at most {max(times) * 1000:.0f} ms, and the longest pause was {max(gaps) * 1000:.0f} ms"


def set_mac(place, mac):
    with place.peer():
        run(f"ip link set b1 address {mac}")
    place.peer_mac = mac


def child(ours):
    return int(run(f"pgrep -P {ours.program.pid}").split()[0])


def notify(place, is_on):
    with place.peer(), open("/proc/sys/net/ipv4/conf/b1/arp_notify", "w") as file:
        file.write(str(is_on))


@check("a running connection follows a neighbor's new Ethernet address, if he says so")
def new_mac(place, ours):
    old, gaps = place.peer_mac, []
    notify(place, 1)
    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        for turn in range(6):
            start = time.monotonic()
            set_mac(place, "02:00:00:00:07:01" if turn % 2 == 0 else old)
            settle(1)
            it.moves(start + 0.9, 10)
            gaps.append(it.gap(start))
    notify(place, 0)
    need(max(gaps) < 2, gaps)
    return f"the longest pause was {max(gaps) * 1000:.0f} ms, and half were under {sorted(gaps)[3] * 1000:.0f} ms"


@check("a running connection follows a neighbor's new Ethernet address, if he says nothing")
def silent_mac(place, ours):
    old, path = place.peer_mac, "/proc/sys/net/ipv4/neigh/x0/base_reachable_time_ms"
    is_long = "XDP_LONG" in os.environ
    if not is_long:  # Linux's 30 s are for whoever has time.
        with open(path, "w") as file:
            file.write("4000")
        flush("dev x0")  # It holds from the next entry on.
    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        # He mustn't ask for us with his new address, as that would tell Linux. So he has nothing to send while he forgets us.
        os.kill(child(ours), signal.SIGSTOP)
        settle(0.05)
        start = time.monotonic()
        set_mac(place, "02:00:00:00:07:02")
        with place.peer():
            run(f"ip neigh replace {US} lladdr {place.mac} dev b1 nud permanent")
        os.kill(child(ours), signal.SIGCONT)
        took = it.moves(start + 0.2, 90) - start
    with place.peer():
        flush(f"to {US} nud all")
    set_mac(place, old)
    if not is_long:
        with open(path, "w") as file:
            file.write("30000")
    flush("dev x0")
    settle()
    return f"it went on after {took:.1f} s, and Linux asks every {15 if is_long else 2} to {45 if is_long else 6} s"


@check("a neighbor that nobody has is given up, and found when he is there")
def unreachable(place, ours):
    with own_port(ours) as own:
        ours.do(f"connect {own} 10.7.0.99 7000 1000")
        said = ours.connects.get(timeout=20)
        need(said.endswith("the neighbor doesn't answer"), said)
        took = int(re.search(r"after (\d+) us", said).group(1)) / 1e6
        need(2 < took < 4.5, said)
    with place.peer():
        run("ip addr add 10.7.0.99/24 dev b1")
    connects(place, ours, "10.7.0.99")
    with place.peer():
        run("ip addr del 10.7.0.99/24 dev b1")
    return f"after {took:.1f} s"


@check("an entry that somebody made by hand stays as it is, and is used")
def permanent(place, ours):
    run(f"ip neigh replace {PEER} lladdr {place.peer_mac} dev x0 nud permanent")
    settle()
    connects(place, ours, PEER)
    need("PERMANENT" in run(f"ip neigh show {PEER} dev x0"), "it isn't permanent any more")
    run(f"ip neigh del {PEER} dev x0")
    settle()
    connects(place, ours, PEER)


@check("without our address nothing new starts, and a running connection waits for it")
def address_gone(place, ours):
    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        run(f"ip addr del {US}/24 dev x0")
        settle(0.5)
        last = it.seen[-1]
        refused(ours, PEER, "our address is gone")
        settle(1)
        need(it.seen[-1] == last, "it goes on without the address")
        run(f"ip addr add {US}/24 dev x0")
        start = time.monotonic()
        took = it.moves(start) - start
    connects(place, ours, PEER)
    return f"it went on {took * 1000:.0f} ms after the address was back"


@check("the device goes down and comes back")
def down(place, ours):
    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        run("ip link set x0 down")
        settle(0.5)
        run("ip link set x0 up")
        start = time.monotonic()
        took = it.moves(start) - start
    run("ip route replace 224.0.0.0/4 dev x0")
    return f"the connection went on after {took * 1000:.0f} ms"


@check("our own Ethernet address changes")
def own_mac(place, ours):
    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        with place.peer():
            wire = raw("x1", 3)  # A bridge leaves nothing for a socket of one protocol.
        run("ip link set x0 address 02:00:00:00:07:09")
        start = time.monotonic()
        wire.settimeout(5)
        while (frame := wire.recvfrom(65536)[0])[6:12] != bytes.fromhex("020000000709"):
            need(time.monotonic() < start + 5, f"our frames still come from {frame[6:12].hex(':')}")
        wire.close()
        with place.peer():
            run(f"ip neigh replace {US} lladdr 02:00:00:00:07:09 dev b1 nud reachable")
        it.moves(start + 0.5)
    run(f"ip link set x0 address {place.mac}")
    with place.peer():
        flush(f"to {US} nud all")


def netlink_port():
    """The number of our program's netlink socket: the one of NETLINK_ROUTE that is in most groups."""
    rows = [it.split() for it in open("/proc/net/netlink").read().splitlines()[1:]]
    return int(max((it for it in rows if it[1] == "0"), key=lambda it: bin(int(it[3], 16)).count("1"))[2])


@check("another process can't tell us anything")
def strangers(place, ours):
    before, port = ours.counts()[5], netlink_port()
    index = socket.if_nametoindex("x0")
    neighbor = struct.pack("=BBHiHBB", 2, 0, 0, index, 2, 0, 1) + struct.pack("=HH4s", 8, 1, socket.inet_aton(PEER))
    neighbor += struct.pack("=HH6sH", 10, 2, b"\2\2\2\2\2\2", 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s, running(place, ours, PEER) as it:
        for number in (0, port):
            s.sendto(struct.pack("=IHHII", 16 + len(neighbor), 28, 0, 0, number) + neighbor, (port, 0))
        for _ in range(50):
            s.sendto(os.urandom(100), (port, 0))
        settle(0.3)
        it.moves(time.monotonic(), 1)
    got = ours.counts()[5] - before
    need(got == 52, f"{got} of 52 were seen as strangers'")


@check("after a loss all is read again")
def losses(place, ours):
    before = ours.counts()[4]
    run(f"ip route add 10.9.0.0/16 via {PEER}")
    settle()
    connects(place, ours, FAR, 1000)
    os.kill(child(ours), signal.SIGSTOP)
    try:
        lines = "".join(f"route add 10.{100 + i // 250}.{i % 250}.0/24 dev d0\n" for i in range(9000))
        for text in (lines, lines.replace("add", "del")):
            subprocess.run(["ip", "-batch", "-"], input=text, text=True, check=True)
        run("ip route del 10.9.0.0/16")
        flush("dev x0")
    finally:
        os.kill(child(ours), signal.SIGCONT)
    settle(0.5)
    got = ours.counts()[4] - before
    refused(ours, FAR, "no route")
    connects(place, ours, PEER)
    need(got, "nothing was lost, so this shows nothing")
    return f"Linux said {got} times that it had dropped something"


@check("more routes than we have room for are refused, and all is well when they are gone")
def too_many(place, ours):
    lines = "".join(f"route add 10.{100 + i // 250}.{i % 250}.0/24 dev d0\n" for i in range(300))
    subprocess.run(["ip", "-batch", "-"], input=lines, text=True, check=True)
    settle(0.3)
    refused(ours, PEER, "there are too many routes or addresses, or odd ones")
    subprocess.run(["ip", "-batch", "-"], input=lines.replace("add", "del"), text=True, check=True)
    settle(0.3)
    connects(place, ours, PEER)


@check("a neighbor in use stays known for minutes, and one that isn't is left alone")
def fresh(place, ours, seconds=100):
    if "XDP_LONG" not in os.environ:
        return "not run without XDP_LONG=1, as it takes four minutes"
    with place.peer():
        wire = raw("x1", 3)

    def asked(wait):
        """Linux's questions for the peer, and how many of them went to him alone."""
        all_, end = [], time.monotonic() + wait
        while time.monotonic() < end:  # In pieces, as the connection's frames would fill the memory.
            all_ += [it for it in shared.frames(wire, 0.2) if it[12:14] == b"\x08\x06" and it[20:22] == b"\0\1" and it[38:42] == socket.inet_aton(PEER)]
        return len(all_), sum(it[:6] != b"\xff" * 6 for it in all_)

    with running(place, ours, PEER) as it:
        time.sleep(0.3)
        start = time.monotonic()
        used = asked(seconds)
        gap = it.gap(start)
    asked(90)
    idle = asked(60)
    need(gap < 0.5, f"a pause of {gap} s")
    need(used[0] >= 1 and idle[0] == 0, f"{used} and {idle} questions")
    return f"{used[0]} questions in {seconds} s of use, {used[1]} of them to him alone, none in a minute without; the longest pause was {gap * 1000:.0f} ms"


def main():
    words = sys.argv[1:]
    mode = words.pop(0) if words and words[0] in ("generic", "native") else "native"
    if "XDP_SHARED" not in os.environ:
        os.environ["XDP_SHARED"] = "1"
        os.execvp("unshare", ["unshare", "--net", sys.executable, os.path.abspath(__file__), mode, *words])
    if not shutil.which("clang"):
        print("skip  Linux's routes for AF_XDP: no clang")
        return 0
    failed, place, ours = False, None, None
    with tempfile.TemporaryDirectory() as directory:
        shared.compile_all(directory)
        try:
            place = Place()
            place.directory = directory
            try:
                setup(place)
            except subprocess.CalledProcessError as error:
                raise Skip(f"no bridge or ifb device: {error.output.strip()}")
            ours = Ours(place, mode, directory)
            for name, function in [*CHECKS, ("no frame was lost or refused", lambda place, ours: ours.stop())]:
                if words and not any(it in name for it in words):
                    continue
                try:
                    said = function(place, ours)
                    print(f"ok    routes, {mode}: {name}" + (f"\n        {said}" if said else ""), flush=True)
                except (Wrong, OSError, queue.Empty, subprocess.CalledProcessError) as error:
                    print(f"WRONG routes, {mode}: {name}: {error!r}", flush=True)
                    failed = True
        except Skip as why:
            print(f"skip  Linux's routes for AF_XDP, {mode}: {why}")
        finally:
            for it in (ours and ours.program, place and place.sleeper):
                if it and it.poll() is None:
                    it.kill()
    return failed


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    status = main()
    sys.stdout.flush()
    os._exit(status)
