#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The checks that tools/xdp/vm.py runs inside of the guest. Don't start it by hand: it takes over the machine that it runs on."""

import contextlib
import ctypes
import glob
import json
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shared  # noqa: E402
from shared import ALLOWED, PEER, US, USER, Beside, Wrong, checksum, frames, need, raw, run  # noqa: E402

libc = ctypes.CDLL(None, use_errno=True)
# Our address and the peer's, on the link only and beyond, and one behind the peer
US6, PEER6, GLOBAL_US, GLOBAL_PEER, FAR6 = "fe80::2", "fe80::1", "fd07::2", "fd07::1", "fd09::1"
ROUTER6 = "fe80::9"
OWN = f"{US}/24,{US6}/64,{GLOBAL_US}/64"


def outside(*words):
    """Asks vm.py for what only the host can do."""
    print("@" + " ".join(words), flush=True)


def load_modules():
    for name in ("llc", "stp", "bridge", "ifb", "garp", "mrp", "8021q", "veth", "cls_bpf", "sch_ingress"):
        if os.path.exists(path := f"/rig/modules/{name}.ko.zst"):
            fd = os.open(path, os.O_RDONLY)
            if libc.syscall(313, fd, b"numifbs=0" if name == "ifb" else b"", 4):  # finit_module, MODULE_INIT_COMPRESSED_FILE
                print(f"WRONG the module {name}: {os.strerror(ctypes.get_errno())}")
            os.close(fd)


def name_cards():
    """Each card has its name in its Ethernet address."""
    for path in glob.glob("/sys/class/net/*/address"):
        mac = open(path).read().strip().split(":")
        if mac[:4] == ["02", "00", "00", "00"]:
            run(f"ip link set {path.split('/')[4]} name {chr(int(mac[4], 16))}{int(mac[5], 16) - 1}")


class Place(shared.Place):
    """A pair of cards, with one of them in a namespace of its own."""

    def __init__(self, directory, pair, queues=1):
        self.directory, self.pair, self.near, self.far = directory, pair, f"{pair}0", f"{pair}1"
        self.sleeper = subprocess.Popen(["unshare", "--net", "sleep", "infinity"])
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        while os.readlink(f"/proc/{self.sleeper.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            time.sleep(0.01)
        self.away = os.open(f"/proc/{self.sleeper.pid}/ns/net", os.O_RDONLY)
        run(f"ip link set {self.far} netns {self.sleeper.pid}")
        if queues:
            run(f"ethtool -L {self.near} combined {queues}")
        self.start(self.near, US, US6, GLOBAL_US)
        with self.peer():
            run("ip link set lo up")
            # What a switch or a router sees. The card filters Ethernet addresses, unlike veth.
            run(f"ip link set {self.far} promisc on")
            self.start(self.far, PEER, PEER6, GLOBAL_PEER)
        self.mac = self.mac_of(self.near)
        with self.peer():
            self.peer_mac = self.mac_of(self.far)
            self.far_index = socket.if_nametoindex(self.far)

    @staticmethod
    def start(device, four, link, six):
        run(f"ip link set {device} addrgenmode none")
        run(f"ip link set {device} up")
        run(f"ip addr add {four}/24 dev {device}")
        run(f"ip route add 224.0.0.0/4 dev {device}")
        for address in (link, six):
            run(f"ip -6 addr add {address}/64 dev {device} nodad")

    def end(self):
        """The far card goes back to our namespace, and all addresses go."""
        with self.peer():
            run(f"ip link set {self.far} netns 1")
        self.sleeper.kill()
        self.sleeper.wait()
        for device in (self.near, self.far):
            run(f"ip addr flush dev {device}")
            run(f"ip link set {device} down")


class Ours(shared.Ours):
    """Our program on one of the cards, with IPv6 addresses too."""

    def __init__(self, place, mode, number="0", own=OWN, device=None):
        os.chmod(place.directory, 0o755)
        read, self.commands = os.pipe()
        os.set_blocking(read, False)
        self.device = device or place.near
        self.program = subprocess.Popen(
            [f"{place.directory}/start", mode, self.device, number, f"{place.directory}/ours.o", USER, ALLOWED, f"{place.directory}/shared", "@interface",
             "@queue", "@socket", "@map", "@filter", "@asks4", "@asks6", "@routes", "@neighbors", own, US6],
            stdin=read, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        os.close(read)
        self.refused, self.raw = 0, None
        self.answers, self.connects, self.refusals = queue.Queue(), queue.Queue(), queue.Queue()
        self.got, self.lock = [], threading.Lock()
        first = self.program.stdout.readline()
        if first != "ready\n":
            raise Wrong((first + self.program.stderr.read()).strip())
        threading.Thread(target=self.lines, daemon=True).start()

    def finish(self):
        """What `stop` does, on any card."""
        need(self.program.poll() is None, f"the program has ended with {self.program.poll()}: {self.program.stderr.read() if self.program.poll() is not None else ''}")
        os.write(self.commands, b"quit\n")
        need(self.program.wait(5) == 0, "it ended with an error")

    def kill(self):
        if self.program.poll() is None:
            self.program.kill()
            self.program.wait()
        os.close(self.commands)


@contextlib.contextmanager
def ours_on(place, mode, **options):
    it = Ours(place, mode, **options)
    try:
        yield it
        it.finish()
    finally:
        it.kill()


@contextlib.contextmanager
def running(place, mode, **options):
    """Our program, that may have ended by itself."""
    it = Ours(place, mode, **options)
    try:
        yield it
    finally:
        it.kill()


def refusal(place, mode, **options):
    """Why our program doesn't start."""
    try:
        it = Ours(place, mode, **options)
    except Wrong as why:
        return str(why)
    it.kill()
    raise Wrong("it starts")


# What fails for a reason that we know, and that isn't solved. These say `known`, and don't make the whole fail.
KNOWN = {
    "generic: a peer that leaves checksums to its card": "the card tells Linux that a checksum isn't there yet, but not us",
}
wanted, is_all, is_good = [], False, True


def attempt(name, function, *words, is_long=False):
    """`is_long` is for what takes long, or says little that others don't. It returns whether it ran."""
    global is_good
    if not any(it in name for it in wanted) if wanted else is_long and not is_all:
        return False
    start, reason = time.monotonic(), KNOWN.get(name)
    try:
        said = function(*words)
        print(f"ok    {name}" + (f"\n        {said}" if said else ""), flush=True)
        if reason:
            print("        This was known to fail. Take it out of KNOWN.")
    except (Wrong, OSError, queue.Empty, subprocess.SubprocessError, ValueError, StopIteration) as error:
        text = f"{error if isinstance(error, Wrong) else repr(error)} {getattr(error, 'output', '') or ''}".strip().replace("\n", " | ")
        if reason:
            print(f"known {name}: {text}\n        {reason}", flush=True)
        else:
            is_good = False
            print(f"WRONG {name}: {text}", flush=True)
    print(f"[{time.monotonic() - start:.1f} s]", flush=True)
    return True


# ---- Who can reach us


def reached(place, kind=socket.SOCK_STREAM, count=16, to=US, wait=3):
    """How many of the peer's connections, or datagrams from as many ports, are answered."""
    good = []

    def one():
        with place.peer():
            s = socket.socket(socket.AF_INET6 if ":" in to else socket.AF_INET, kind)
        s.settimeout(wait)
        with contextlib.suppress(OSError), s:
            s.connect((to, 7, 0, place.far_index) if to.startswith("fe80") else (to, 7))
            s.sendall(b"hello" * 200)
            got = b""
            while len(got) < 1000:
                piece = s.recv(2000)
                if not piece:
                    return
                got += piece
            if got == b"hello" * 200:
                good.append(1)

    threads = [threading.Thread(target=one) for _ in range(count)]
    [it.start() for it in threads]
    [it.join() for it in threads]
    return len(good)


def all_reach(place, **options):
    got = {name: reached(place, kind, **options) for name, kind in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM))}
    need(got == {"TCP": 16, "UDP": 16}, f"of 16 each, answered: {got}")


# ---- IPv6 with a real Linux


def ip6(source, to, protocol, payload, hops=64):
    a, b = (socket.inet_pton(socket.AF_INET6, it) for it in (source, to))
    return struct.pack("!IHBB", 6 << 28, len(payload), protocol, hops) + a + b + payload


def sum6(source, to, protocol, payload):
    a, b = (socket.inet_pton(socket.AF_INET6, it) for it in (source, to))
    return checksum(a + b + struct.pack("!II", len(payload), protocol) + payload)


def mac6(place, to):
    if to.startswith("ff"):
        return b"\x33\x33" + socket.inet_pton(socket.AF_INET6, to)[12:]
    return bytes.fromhex(place.mac.replace(":", ""))


ALERT = b"\5\2\0\0\1\0"  # Router Alert for MLD, and padding


def icmp6(place, source, to, body, is_mld=False):
    """A frame with an ICMPv6 message whose checksum is still 0."""
    body = body[:2] + struct.pack("!H", sum6(source, to, 58, body)) + body[4:]
    whole = ip6(source, to, 0, bytes([58, 0]) + ALERT + body, 1) if is_mld else ip6(source, to, 58, body, 255)
    return mac6(place, to) + b"\2\0\0\0\0\x99\x86\xdd" + whole


def ask6(place, version, wait_ms, group="::"):
    """A router's question about one group or all."""
    body = struct.pack("!BBHHH", 130, 0, 0, wait_ms, 0) + socket.inet_pton(socket.AF_INET6, group)
    if version == 2:
        body += struct.pack("!BBH", 2, 125, 0)
    return icmp6(place, ROUTER6, "ff02::1" if group == "::" else group, body, True)


def read_mld(frame):
    """What a report says, as (what, group), if the frame is one. It has to be right in all details."""
    if frame[12:14] != b"\x86\xdd" or frame[20] != 0 or frame[54] != 58 or frame[62] not in (131, 132, 143):
        return []
    source, to = (socket.inet_ntop(socket.AF_INET6, frame[at:at + 16]) for at in (22, 38))
    body = frame[62:54 + struct.unpack("!H", frame[18:20])[0]]
    need(sum6(source, to, 58, body) == 0, "MLD: a checksum is wrong")
    need(frame[21] == 1, "MLD: the hop limit isn't 1")
    need(b"\5\2\0\0" in frame[54:62], "MLD: no Router Alert")
    need(frame[:6] == b"\x33\x33" + frame[50:54], "MLD: the Ethernet address isn't the group's")
    need(source in (US6, PEER6, "::"), f"MLD: from {source}")
    if body[0] != 143:
        group = socket.inet_ntop(socket.AF_INET6, body[8:24])
        need(to == (group if body[0] == 131 else "ff02::2"), f"MLD: an old message went to {to}")
        return [({131: "OLD", 132: "DONE"}[body[0]], group)]
    need(to == "ff02::16", f"MLD: a report went to {to}")
    at, got = 8, []
    for _ in range(struct.unpack("!H", body[6:8])[0]):
        kind, extra, sources = struct.unpack("!BBH", body[at:at + 4])
        got.append((shared.multicast.KINDS[kind], socket.inet_ntop(socket.AF_INET6, body[at + 4:at + 20])))
        at += 20 + 16 * sources + 4 * extra
    need(at == len(body), "MLD: the length doesn't fit the records")
    return got


def neighbors(device):
    return run(f"ip -6 neigh show dev {device}")


def forget(place):
    """Neither side knows the other's Ethernet address."""
    run(f"ip neigh flush dev {place.near} nud all")
    with place.peer():
        run(f"ip neigh flush dev {place.far} nud all")


@contextlib.contextmanager
def server6(place, address, port, seen=None):
    with place.peer():
        listener = socket.socket(socket.AF_INET6)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, port, 0, place.far_index if address.startswith("fe80") else 0))
    listener.listen()
    taken = []

    def serve():
        with contextlib.suppress(OSError):
            while True:
                c, _ = listener.accept()
                taken.append(c)
                with contextlib.suppress(OSError):
                    while piece := c.recv(65536):
                        if seen is not None:
                            seen.append(time.monotonic())
                        c.sendall(piece)
                c.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield
    finally:
        for it in (listener, *taken):
            with contextlib.suppress(OSError):
                it.shutdown(socket.SHUT_RDWR)
        listener.close()


own_ports = iter(range(8000, 9000))


def connects6(place, ours, to, size=100_000):
    """We connect to an echo server of the peer's."""
    own = next(own_ports)
    ours.do(f"take tcp {own}")
    with server6(place, to, 7000):
        ours.do(f"connect {own} {to} 7000 {size}")
        said = ours.connects.get(timeout=60)
    need(said.startswith(f"connect ok: {size} of {size}"), f"{to}: {said}")
    time.sleep(0.2)
    ours.do(f"give tcp {own}")


def six_udp(place, ours):
    """UDP of every length, from an address on the link and one beyond"""
    for own, to in ((PEER6, US6), (GLOBAL_PEER, GLOBAL_US)):
        with place.peer():
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.connect((to, 7, 0, place.far_index))
        for n in [*range(0, 20), 1000, *range(1440, 1453)]:
            data = bytes((i * 7 + n) % 256 for i in range(n))
            s.send(data)
            need(s.recv(65536) == data, f"{to}: {n} bytes")
        s.close()


def six_tcp_in(place, ours):
    for to in (US6, GLOBAL_US):
        forget(place)
        need((got := reached(place, to=to)) == 16, f"{to}: {got} of 16 connections")
    return "the peer had to find us first, and Linux answered for us"


def six_tcp_bulk(place, ours):
    data = bytes(i % 251 for i in range(2_000_000))
    with place.peer():
        s = socket.create_connection((GLOBAL_US, 7), 10)
    s.settimeout(60)
    sending = threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)))
    sending.start()
    got = bytearray()
    while piece := s.recv(65536):
        got += piece
    sending.join()
    need(got == data, f"{len(got)} bytes came back")


def six_tcp_out(place, ours):
    for to in (PEER6, GLOBAL_PEER):
        forget(place)
        connects6(place, ours, to, 1_000_000)
        need(to in neighbors(place.near), "Linux doesn't know the neighbor")
    return "Linux had to find the peer first"


def six_nobody(place, ours):
    own = next(own_ports)
    ours.do(f"take tcp {own}")
    ours.do(f"connect {own} fd07::99 7000 10")
    said = ours.connects.get(timeout=20)
    need(said.endswith("the neighbor doesn't answer"), said)
    with place.peer():
        run(f"ip -6 addr add fd07::99/64 dev {place.far} nodad")
    try:
        connects6(place, ours, "fd07::99", 1000)
    finally:
        with place.peer():
            run(f"ip -6 addr del fd07::99/64 dev {place.far}")
    ours.do(f"give tcp {own}")


def six_router(place, ours):
    """A route that a router announces, with a lifetime, as most networks have it"""
    with place.peer():
        run("ip -6 addr replace fd09::1/128 dev lo")
        out = raw(place.far)
    peer_mac = bytes.fromhex(place.peer_mac.replace(":", ""))
    need(ours.do(f"connect 8999 {FAR6} 7000 10", None) == "no: no route", "there is a route before")
    def announce(lifetime):
        body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, lifetime, 0, 0) + b"\1\1" + peer_mac
        frame = icmp6(place, PEER6, "ff02::1", body)
        out.send(frame[:6] + peer_mac + frame[12:])
        time.sleep(0.5)
    announce(600)
    shown = run("ip -6 route show default")
    need("proto ra" in shown, f"Linux took no route: {shown}")
    connects6(place, ours, FAR6)
    announce(0)
    need(ours.do(f"connect 8999 {FAR6} 7000 10", None) == "no: no route", "the route stays")
    return shown.strip()


def six_moves(place, ours):
    """A running connection goes on if the neighbor has a new Ethernet address, whether he says so or not."""
    said = []
    base = f"/proc/sys/net/ipv6/neigh/{place.near}/base_reachable_time_ms"
    with open(base, "w") as file:
        file.write("2000")
    forget(place)
    seen, own = [], next(own_ports)
    ours.do(f"take tcp {own}")
    try:
        with server6(place, GLOBAL_PEER, 7100, seen):
            ours.do(f"connect {own} {GLOBAL_PEER} 7100 100000000000")
            time.sleep(1)
            for tells, mac in ((1, "02:00:00:00:77:01"), (0, "02:00:00:00:77:02")):
                with place.peer():
                    with open(f"/proc/sys/net/ipv6/conf/{place.far}/ndisc_notify", "w") as file:
                        file.write(str(tells))
                    start = time.monotonic()
                    run(f"ip link set {place.far} address {mac}")
                time.sleep(7)
                times = [start] + [it for it in list(seen) if it > start] + [time.monotonic()]
                gap = max(b - a for a, b in zip(times, times[1:]))
                need(gap < 6.5, f"a pause of {gap:.1f} s ({'he says so' if tells else 'he says nothing'})")
                said.append(f"{'he says so' if tells else 'he says nothing'}: a pause of {gap:.1f} s")
    finally:
        with place.peer():
            run(f"ip link set {place.far} address {place.peer_mac}")
        with open(base, "w") as file:
            file.write("30000")
        forget(place)
    ours.connects.get(timeout=80)
    ours.do(f"give tcp {own}")
    return ", ".join(said)


def six_silent(place, ours):
    """Linux says nothing for our ports, whatever it gets (`hold` in start.c)."""
    peer_mac = bytes.fromhex(place.peer_mac.replace(":", ""))
    with place.peer():
        watch = raw(place.far)
        c = socket.create_connection((GLOBAL_US, 7), 5)
    c.settimeout(5)
    c.sendall(b"before")
    need(c.recv(100) == b"before", "no echo")
    own = c.getsockname()[1]
    frames(watch, 0.5)

    def segment(port, flags, to=7):
        body = struct.pack("!HHIIBBHHH", port, to, 1, 1, 5 << 4, flags, 1000, 0, 0)
        return body[:16] + struct.pack("!H", sum6(GLOBAL_PEER, GLOBAL_US, 6, body)) + body[18:]

    head = mac6(place, GLOBAL_US) + peer_mac + b"\x86\xdd"
    pad = struct.pack("!BBBBI", 6, 0, 1, 4, 0)
    ways = {  # What the filter leaves to Linux
        "hop-by-hop options": lambda it: head + ip6(GLOBAL_PEER, GLOBAL_US, 0, pad + it),
        "destination options": lambda it: head + ip6(GLOBAL_PEER, GLOBAL_US, 60, pad + it),
        "one fragment": lambda it: head + ip6(GLOBAL_PEER, GLOBAL_US, 44, struct.pack("!BBHI", 6, 0, 0, 7) + it),
        "a priority": lambda it: head[:12] + b"\x81\0\xa0\0" + head[12:] + ip6(GLOBAL_PEER, GLOBAL_US, 6, it),
    }

    def answers(to):
        return [it for it in frames(watch, 1) if it[12:14] == b"\x86\xdd" and it[20] in (6, 1) and it[22:38] == socket.inet_pton(socket.AF_INET6, GLOBAL_US) and
                it[54:56] == struct.pack("!H", to)]

    loud = []
    for name, wrap in ways.items():
        # For a port that nobody has, Linux does answer. So these frames do get to its TCP.
        watch.send(wrap(segment(3000, 2, 4444)))
        need(answers(4444), f"{name}: Linux doesn't get it, so this shows nothing")
        for flags in (2, 0x10, 0x11, 4, 0x12):
            watch.send(wrap(segment(own, flags)))
            watch.send(wrap(segment(3000, flags)))
        if got := answers(7):
            loud.append(f"{name}: {len(got)} answers with the flags {sorted({it[67] for it in got})}")
    need(not loud, loud)
    c.sendall(b"after")
    need(c.recv(100) == b"after", "the connection is gone")
    c.close()
    rows = [it.split() for it in open("/proc/net/tcp6").read().splitlines()[1:]]
    rows = [it for it in rows if it[1].endswith(":0007")]
    need(rows and all((it[3], it[4]) == ("0A", "00000000:00000000") for it in rows), rows)
    return ", ".join(ways)


def linux_groups6(device):
    return set(re.findall(r"inet6 (\S+)", run(f"ip -6 maddr show dev {device}")))


def six_groups(place, ours):
    """Groups, with Linux in another one on the same address, and a router that asks by MLDv2 and MLDv1."""
    group, theirs, other = "ff15::77:1", "ff15::88:1", "ff15::77:2"
    mac = mac6(place, group).hex(":")
    linux = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    linux.bind(("::", 6000))
    linux.settimeout(1)
    linux.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, theirs) + struct.pack("@I", socket.if_nametoindex(place.near)))
    with place.peer():
        sender = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, place.far_index)
        router = raw(place.far)

    def said(wait):
        all_ = [it for frame in frames(router, wait) if frame[22:38] == socket.inet_pton(socket.AF_INET6, US6) for it in read_mld(frame)]
        return [it for it in all_ if it[1] in (group, other)], [it for it in all_ if it[1] == theirs]

    def comes(is_ours, text):
        for to in (group, other, theirs):
            sender.sendto(text, (to, 6000))
        got = [(it[2], it[4].encode()) for it in ours.take(0.5) if it[0] == 2]
        need(got == ([(group, text)] if is_ours else []), f"{text}: we got {got}")
        need(linux.recv(100) == text, "Linux got nothing of its group")

    def card():
        return run(f"ip maddr show dev {place.near}")

    said(0.5)
    ours.do("bind 2 6000")
    comes(False, b"before")
    try:
        for version in (2, 1):
            ours.do(f"join 2 {group}")
            ours_, _ = said(0.8)
            need({("TO_EX", group), ("OLD", group)} & set(ours_), f"joined, and we said {ours_}")
            need(mac in card() and group not in linux_groups6(place.near), "the card doesn't let the group in, or Linux is in it")
            comes(True, b"in %d" % version)
            # After a question of the old version Linux would keep to that for minutes.
            with open(f"/proc/sys/net/ipv6/conf/{place.near}/force_mld_version", "w") as file:
                file.write(str(version))
            is_ = "IS_EX" if version == 2 else "OLD"
            router.send(ask6(place, version, 500))
            ours_, linux_ = said(0.9)
            need((is_, group) in ours_ and (is_, theirs) in linux_, f"MLDv{version}, asked for all: {ours_}, {linux_}")
            router.send(ask6(place, version, 500, group))
            ours_, linux_ = said(0.9)
            need(set(ours_) == {(is_, group)}, f"MLDv{version}, asked for our group: {ours_}, {linux_}")
            router.send(ask6(place, version, 500, theirs))
            ours_, linux_ = said(0.9)
            need(set(linux_) == {(is_, theirs)} and not ours_, f"MLDv{version}, asked for Linux's group: {ours_}, {linux_}")
            # Fragments of a datagram that is longer than a frame
            long = b"0123456789" * 400
            sender.sendto(long, (group, 6000))
            got = [it[3] for it in ours.take(0.5) if it[0] == 2]
            need(got == [4000], f"a datagram in fragments: {got}")
            ours.do(f"leave 2 {group}")
            ours_, _ = said(0.8)
            need((("TO_IN", group) if version == 2 else ("DONE", group)) in ours_, f"MLDv{version}: left, and we said {ours_}")
            need(mac not in card(), "the card still lets the group in")
            comes(False, b"out %d" % version)
    finally:
        ours.do("close 2")
        linux.close()


SIX = [("IPv6: UDP of every length comes back", six_udp), ("IPv6: the peer finds us and connects", six_tcp_in), ("IPv6: 2 MB come back whole", six_tcp_bulk),
       ("IPv6: we find the peer and connect", six_tcp_out), ("IPv6: a neighbor that nobody has is given up, and found when he is there", six_nobody),
       ("IPv6: a route that a router announces", six_router), ("IPv6: a neighbor's new Ethernet address", six_moves),
       ("IPv6: Linux is silent for our ports", six_silent), ("IPv6: groups, beside Linux's, with MLDv2 and MLDv1", six_groups)]


# ---- A switch that forwards a group only while it is reported


def switch(place):
    """Linux as a switch, that asks by itself and forgets who says nothing. The sender is behind it."""
    with place.peer():
        run("ip link add v0 type veth peer name v1")
        run("ip link add s type bridge mcast_snooping 1 mcast_igmp_version 3 mcast_mld_version 2 mcast_querier 1 "
            "mcast_query_interval 200 mcast_query_response_interval 100 mcast_membership_interval 500 mcast_last_member_interval 50 "
            "mcast_startup_query_interval 100")
        run(f"ip addr flush dev {place.far}")
        for command in (f"ip link set {place.far} master s", "ip link set v0 master s", f"ip link set {place.far} up", "ip link set v0 up", "ip link set v1 up", "ip link set s up",
                        "ip addr add 10.7.0.1/24 dev v1", "ip -6 addr add fe80::5/64 dev v1 nodad", "ip route add 224.0.0.0/4 dev v1"):
            run(command)
        index = socket.if_nametoindex("v1")
        senders = {"239.8.8.8": socket.socket(socket.AF_INET, socket.SOCK_DGRAM), "ff15::88": socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)}
    senders["239.8.8.8"].setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(PEER))
    senders["ff15::88"].setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    run(f"ip link set {place.near} promisc on")  # So the switch decides, and not the card.

    def forwards():
        s = raw(place.near)
        for group, sender in senders.items():
            sender.sendto(b"mark", (group, 6100))
        seen = [it for it in frames(s, 0.5) if it.endswith(b"mark")]
        s.close()
        return {group for group in senders if any((it[30:34] if it[12:14] == b"\x08\0" else it[38:54]) == socket.inet_pton(senders[group].family, group) for it in seen)}

    def comes(ours):
        for group, sender in senders.items():
            sender.sendto(b"text", (group, 6100))
        return {it[2] for it in ours.take(0.5)}

    try:
        until = time.monotonic() + 20
        while forwards():  # Until it has asked itself. Before that it floods.
            need(time.monotonic() < until, "the switch forwards before anybody joined")
            time.sleep(0.5)
        with ours_on(place, "generic") as ours:  # As native would add queues here.
            ours.do("bind 1 6100")
            for group in senders:
                ours.do(f"join 1 {group}")
            until = time.monotonic() + 2
            while (got := comes(ours)) != set(senders):
                need(time.monotonic() < until, f"after the join we got {got}")
            time.sleep(7)  # Longer than it remembers. So it has asked, and we have answered.
            need((got := comes(ours)) == set(senders), f"later we got only {got}")
            for group in senders:
                ours.do(f"leave 1 {group}")
            until = time.monotonic() + 3  # Less than it remembers. So it has heard that we left.
            while got := forwards():
                need(time.monotonic() < until, f"after we left, the switch still forwards {got}")
    finally:
        run(f"ip link set {place.near} promisc off")
        with place.peer():
            run("ip link del s")
            run("ip link del v0")


# ---- What the kernel does with our chunks


def kernel(directory, mode, resizes=False):
    """tools/xdp/kernel.c on real cards. Here the card reads our chunks itself, while a veth pair copies them before."""
    log = open(f"{directory}/log", "w+")
    it = subprocess.Popen([f"{directory}/kernel", "x0", "x1", mode, "4000", "64"], stdout=log, stderr=log, text=True)
    turns = 0
    while it.poll() is None:
        time.sleep(0.2)
        if resizes:  # Linux resets both queues, and throws away what they had.
            subprocess.run(["ethtool", "-G", "x0", "rx", str((128, 256)[turns % 2]), "tx", str((128, 256)[turns % 2])], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            turns += 1
    log.seek(0)
    text = log.read()
    need(it.returncode == 0, text)
    return next(line for line in text.splitlines() if line.startswith("frames:")) + (f"; {turns} resets" if resizes else "")


def echo(directory, mode):
    need(subprocess.run([f"{directory}/echo", "x0", "x1", mode, "4000", "/rig/bazel-bin/drivers/xdp/echo/echo"], stdout=subprocess.PIPE, text=True).returncode == 0, "see tools/xdp/echo.c")


def chunks(directory):
    for card in ("x0", "x1"):
        run(f"ethtool -L {card} combined 1")
        run(f"ip link set {card} mtu 3500 promisc on up")
    for mode in ("native", "generic"):
        attempt(f"{mode}: the kernel does what we assume", kernel, directory, mode)
        attempt(f"{mode}: every frame comes back", echo, directory, mode, is_long=mode == "generic")
    attempt("native: the kernel does what we assume, while the card's queues are reset", kernel, directory, "native", True)
    for card in ("x0", "x1"):
        run(f"ip link set {card} mtu 1500 promisc off down")


# ---- What a card must have


def refuses(place, mode, text, **options):
    """The starter says why not. The worst is a program that runs and gets nothing."""
    why = refusal(place, mode, **options)
    need(why.startswith("start: ") and text in why, why)


def works(place, mode):
    ours = Ours(place, mode)
    try:
        try:
            all_reach(place)
        except Wrong as why:
            counts = ours.counts()
            raise Wrong(f"{why}, and {counts[0]} frames came, {counts[-1]} of them with a wrong checksum")
    finally:
        ours.kill()


def down_and_up(place, *commands):
    run(f"ip link set {place.near} down")
    for command in commands:
        run(command)
    run(f"ip link set {place.near} up")
    run(f"ip route replace 224.0.0.0/4 dev {place.near}")
    for address in (US6, GLOBAL_US):
        run(f"ip -6 addr replace {address}/64 dev {place.near} nodad")


def count_of(card):
    return int(re.findall(r"Combined:\s+(\d+)", run(f"ethtool -l {card}"))[1])


def table_of(card):
    """Which queues the card's table names, as Linux says."""
    lines = run(f"ethtool -x {card}").split("RSS hash key")[0].splitlines()[1:]
    return {int(it) for line in lines for it in line.split(":")[1].split()}


def obeys_table():
    """Before 6.12, virtio_net tells the card a wrong number of queues along with its table."""
    return tuple(int(it) for it in os.uname().release.split(".")[:2]) >= (6, 12)


def set_table(place):
    """Linux adds queues for a program, and the starter leads all to ours. Then it leaves no trace."""
    card = place.near
    if not obeys_table():
        return refuses(place, "native", f"has {card} receive by 3 queues instead of one")
    with ours_on(place, "native"):
        need(count_of(card) > 1 and table_of(card) == {0}, f"{count_of(card)} queues, and the table names {table_of(card)}")
        all_reach(place)
    time.sleep(0.2)
    need(count_of(card) == 1, "the queues are still there")
    run(f"ethtool -L {card} combined 4")
    need((got := table_of(card)) == {0, 1, 2, 3}, f"after the end the table still names {got}")


def user_table(place):
    """Who has several queues on purpose keeps them and his table. Only if that leads all to us, we start."""
    card = place.near
    run(f"ethtool -L {card} combined 4")
    run(f"ethtool -X {card} default")
    for mode in ("native", "generic"):
        refuses(place, mode, f"ethtool -X {card} start 0 equal 1" if obeys_table() else f"ethtool -L {card} combined 1")
        need((got := table_of(card)) == {0, 1, 2, 3}, f"{mode}: a refused start leaves the table {got}")
    run(f"ethtool -X {card} start 2 equal 1")
    if not obeys_table():
        for mode in ("native", "generic"):
            refuses(place, mode, "queues, and we would get only what comes to queue 2", number="2")
        return run(f"ethtool -X {card} default")
    for mode in ("generic", "native", "generic"):  # Linux has the card forget the table when a native program comes and when it goes.
        refuses(place, mode, "queues, and we would get only what comes to queue 0")
        with ours_on(place, mode, number="2"):
            all_reach(place)
        need((got := table_of(card)) == {2} and count_of(card) == 4, f"{mode}: after the end the table names {got}")
    # Somebody changes the queues while we run. For native mode Linux refuses that.
    with running(place, "generic", number="2") as ours:
        run(f"ethtool -L {card} combined 3")
        ours.program.wait(5)
        need("3 queues, and we would get only what comes to queue 2" in (why := ours.program.stderr.read()), why)
    run(f"ethtool -X {card} default")


def warns_on(place):
    text = "w0 has 2 queues, and we get only what the card leads to queue 0"
    with running(place, "generic") as ours:
        os.write(ours.commands, b"quit\n")
        ours.program.wait(5)
        need(text in (why := ours.program.stderr.read()), f"no warning: {why}")
    run("ethtool -L w0 rx 1 tx 1")
    with running(place, "generic") as ours:
        time.sleep(1.5)
        run("ethtool -L w0 rx 2 tx 2")
        time.sleep(2.5)
        need(ours.program.poll() is None, "it ends")
        os.write(ours.commands, b"quit\n")
        ours.program.wait(5)
        need((why := ours.program.stderr.read()).count(text) == 1, f"not one warning for a change: {why}")


def warns(directory):
    """Other cards may have flow rules, so there we only warn."""
    run("ip link add w0 numtxqueues 2 numrxqueues 2 type veth peer name w1 numtxqueues 2 numrxqueues 2")
    run("ethtool -K w0 rxvlan off rx-vlan-stag-hw-parse off")
    try:
        warns_on(Place(directory, "w", None))
    finally:
        run("ip link set w0 down")
        run("ip link del w0")


def without_napi(place):
    """The option napi_tx, for the card and for one queue. There the card reads a chunk after we have it back."""
    card = place.near
    need("busy" in subprocess.run(["ethtool", "-C", card, "tx-frames", "0"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout,
         "it can be turned off while the card is up")
    # The starter wants a table for the second queue, and for those that Linux adds in native mode.
    numbers, mode = ((0, 1), "native") if obeys_table() else ((0,), "generic")
    run(f"ethtool -L {card} combined {len(numbers)}")
    one = f"ethtool --per-queue {card} queue_mask %d --coalesce tx-frames %d"
    try:
        for command, back, refused in ((f"ethtool -C {card} tx-frames 0", f"ethtool -C {card} tx-frames 1", (0, 1)),
                                       (one % (1, 0), one % (1, 1), (0,)), (one % (2, 0), one % (2, 1), (1,))):
            down_and_up(place, command)
            for number in numbers:
                run(f"ethtool -X {card} start {number} equal 1")  # Or the starter refuses before.
                if number in refused:
                    why = refusal(place, mode, number=str(number))
                    need(f"queue {number} of {card} sends without NAPI" in why, f"{command}: {why}")
                else:
                    with ours_on(place, mode, number=str(number)):
                        pass
            down_and_up(place, back)
    finally:
        run(f"ethtool -X {card} default")
        run(f"ethtool -L {card} combined 1")


def wrong_queue(place):
    for number in ("1", "2", "7"):
        why = refusal(place, "native", number=number)
        need(f"queue {number} of {place.near} can't send" in why, why)


def long_frames(place, mode):
    """A chunk has room for frames of 1792 bytes. Linux gets longer ones as ever."""
    for card, way in ((place.near, contextlib.nullcontext), (place.far, place.peer)):
        with way():
            run(f"ip link set {card} mtu 3000")
    try:
        with ours_on(place, mode) as ours:
            with place.peer():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for size, is_ours in ((1750, True), (1751, False), (2900, False)):
                before = ours.counts()[0]
                for _ in range(10):  # An old connection may add one or two.
                    s.sendto(b"x" * size, (US, 7))
                    time.sleep(0.02)
                time.sleep(0.2)
                came = ours.counts()[0] - before
                need((came >= 10) == is_ours, f"{size + 42} bytes: {came} of 10 came")
            with place.peer():
                run(f"ping -c 2 -i 0.2 -s 2900 -M do {US}")
            all_reach(place)
        if mode == "native":
            run(f"ip link set {place.near} mtu 3507")
            why = refusal(place, mode)
            need("attach: Invalid argument" in why and f"MTU of 3507, which may be too much for native mode: ip link set {place.near} mtu 1500" in why, why)
    finally:
        run(f"ip link set {place.near} mtu 1500")
        with place.peer():
            run(f"ip link set {place.far} mtu 1500")


# ---- Resets, and the end of the card


class Stream(threading.Thread):
    """A connection to our echo server that is never quiet."""

    def __init__(self, place):
        super().__init__(daemon=True)
        with place.peer():
            self.socket = socket.create_connection((US, 7), 5)
        self.socket.settimeout(15)
        self.times, self.wrong, self.is_over = [], None, False
        self.start()

    def run(self):
        try:
            while not self.is_over:
                data, got = os.urandom(3000), b""
                self.socket.sendall(data)
                while len(got) < 3000:
                    piece = self.socket.recv(3000 - len(got))
                    need(piece, "it has ended")
                    got += piece
                need(got == data, "other bytes came back")
                self.times.append(time.monotonic())
        except (OSError, Wrong) as error:
            self.wrong = repr(error)


def outlives(place, mode, event):
    with running(place, mode) as ours:
        stream = Stream(place)
        time.sleep(0.5)
        event(place)
        end, until = time.monotonic(), time.monotonic() + 10
        while not stream.wrong and time.monotonic() < until and not (stream.times and stream.times[-1] > end + 0.2):
            time.sleep(0.1)
        stream.is_over = True
        need(not stream.wrong and stream.times[-1] > end, f"the connection stands still: {stream.wrong or 'no byte for 10 s'}, and {reached(place)} of 16 new ones are answered")
        all_reach(place)
        ours.finish()


def carrier(place):
    outside("carrier", place.near, "off")
    time.sleep(1)
    need("NO-CARRIER" in run(f"ip link show {place.near}"), "the cable is still there")
    outside("carrier", place.near, "on")
    time.sleep(0.5)


def resize(place):
    for size in (128, 256, 64, 256):
        run(f"ethtool -G {place.near} rx {size} tx {size}")
        time.sleep(0.1)


def processor(place):
    for is_on in "0101":
        with open("/sys/devices/system/cpu/cpu1/online", "w") as file:
            file.write(is_on)
        time.sleep(0.2)


def fall_asleep(place, is_real=True):
    """The machine sleeps until its clock wakes it. Or Linux only does all but the sleep, as some machines' clocks show nothing of it."""
    for text in ("0", "+4") if is_real else ():
        with open("/sys/class/rtc/rtc0/wakealarm", "w") as file:
            file.write(text)
    for path, text in (("/sys/power/pm_test", "none" if is_real else "devices"), ("/sys/power/state", "mem" if is_real else "freeze")):
        with open(path, "w") as file:
            file.write(text)


def ends_asleep(place, is_real):
    """Linux makes the cards' queues anew and loses a native program, but calls it attached (virtnet_restore)."""
    with running(place, "native") as ours:
        time.sleep(1.5)
        fall_asleep(place, is_real)
        ours.program.wait(8)
        need("the machine has slept" in (why := ours.program.stderr.read()), f"it says: {why}")
    works(place, "native")


def vanishes(place, mode, how):
    with running(place, mode) as ours:
        Stream(place)
        time.sleep(0.5)
        how()
        need(ours.program.wait(5) == 1 and "the device is gone" in ours.program.stderr.read(), f"it ended with {ours.program.returncode}")


def ends_well(ours):
    counts = ours.counts()
    need(counts[2] == counts[3] == 0, f"{counts[2]} bad, {counts[3]} lost")
    ours.finish()


def main():
    global is_all
    load_modules()
    name_cards()
    is_all, *words = json.load(open("/rig/words"))
    wanted.extend(words)
    directory = tempfile.mkdtemp()
    for path in glob.glob("/rig/made/*"):
        shutil.copy(path, directory)
    shutil.copy("/rig/bazel-bin/examples/shared/shared", directory)
    # The emulator is slow, so what the checks wait for may take longer.
    patient = shared.frames
    shared.frames = lambda s, wait=0.3: patient(s, 0.15 if wait == 0.03 else wait)
    of_shared = {function.__name__: (name, function) for name, function in shared.CHECKS}

    # Kernels with multicast routing have rules for it. They aren't ours to delete, and `connect` must work beside them.
    print("        rules for multicast routing: " + (" | ".join(run("ip -6 mrule").split("\n")).strip(" |") or "none"), flush=True)
    chunks(directory)
    place = Place(directory, "x")
    for mode, long, names in (("native", ("tcp_loss", "refused_group", "no_reset"), ("udp", "tcp", "tcp_loss", "held", "power", "checksums", "refused_group", "no_reset", "groups", "decisions")),
                              ("generic", ("no_reset", "groups", "decisions"), ("udp", "tcp_loss", "no_reset", "groups", "decisions"))):
        with place.peer():
            run(f"ethtool -K {place.far} tx {'on' if mode == 'native' else 'off'}")
        ours = Ours(place, mode)
        beside = Beside(place)
        for name in names:
            # What the filter does with frames that the card would leave out
            run(f"ip link set {place.near} promisc {'on' if name == 'decisions' else 'off'}")
            attempt(f"{mode}: {of_shared[name][0]}", of_shared[name][1], place, ours, is_long=name in long)
        run(f"ip link set {place.near} promisc off")
        if not attempt(f"{mode}: Linux's own TCP, ping and ARP on the same address, all that time", beside.stop):
            with contextlib.suppress(Wrong):
                beside.stop()
        for name, function in SIX:
            attempt(f"{mode}: {name}", function, place, ours, is_long=function in (six_moves, six_nobody) or (mode == "generic" and function in (six_tcp_bulk, six_silent, six_router)))
        attempt(f"{mode}: no frame was lost", ends_well, ours)
        ours.kill()

    attempt("a queue that isn't there is refused", wrong_queue, place)
    for mode in ("native", "generic"):
        attempt(f"{mode}: long frames", long_frames, place, mode, is_long=mode == "generic")
        for name, event in (("no carrier for a second", carrier), ("down and up again", down_and_up), ("the card's queues are reset", resize),
                            ("a processor goes and comes", processor), ("the machine sleeps", fall_asleep)):
            if mode == "native" and event == fall_asleep:
                attempt("native: we end when the machine sleeps", ends_asleep, place, True)
                attempt("native: we end when the machine almost sleeps", ends_asleep, place, False, is_long=True)
                continue
            attempt(f"{mode}: {name}", outlives, place, mode, event, is_long=mode == "generic" or event == processor)
    with place.peer():
        run(f"ethtool -K {place.far} tx on")
    attempt("generic: a peer that leaves checksums to its card", works, place, "generic")
    with place.peer():
        run(f"ethtool -K {place.far} tx off")
    run(f"ethtool -L {place.near} combined 2")
    for mode in ("native", "generic"):
        attempt(f"{mode}: several queues without a table are refused", refuses, place, mode, f"ethtool -L {place.near} combined 1")
    run(f"ethtool -L {place.near} combined 1")
    place.end()

    place = Place(directory, "r")
    with place.peer():
        run(f"ethtool -K {place.far} tx off")
    attempt("native: queues that Linux adds, and a card with a table", set_table, place)
    attempt("several queues, and a table of the user's", user_table, place)
    attempt("a queue that sends without NAPI is refused", without_napi, place)
    place.end()
    attempt("another card with several queues: a warning", warns, directory)

    for pair, name, text in (("m", "queues that Linux adds, and a card without a table", "has m0 receive by 3 queues instead of one"),
                             ("b", "a card without mergeable buffers", "mrg_rxbuf"), ("q", "a card without mergeable buffers, for a long MTU", "mrg_rxbuf"),
                             ("o", "a card that can't stop its offloads", "ctrl_guest_offloads"), ("p", "a card without offloads", None)):
        if pair == "q":
            run("ip link set q0 mtu 1500")
            run("ip link set q1 mtu 1500")
        other = Place(directory, pair)
        with other.peer():
            subprocess.run(["ethtool", "-K", other.far, "tx", "off"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for mode in ("native", "generic"):
            if text and mode == "native":
                attempt(f"native: {name}: refused", refuses, other, mode, text)
            else:
                attempt(f"{mode}: {name}", works, other, mode)
        if pair == "m":
            attempt("groups through a switch that listens to reports", switch, other)
        if pair == "p":
            driver = os.path.realpath(f"/sys/class/net/{other.near}/device")
            def let_go():
                with open("/sys/bus/virtio/drivers/virtio_net/unbind", "w") as file:
                    file.write(os.path.basename(driver))
            attempt("generic: we end when the driver lets go of the card", vanishes, other, "generic", let_go)
        if os.path.exists(f"/sys/class/net/{other.near}"):
            other.end()
    place = Place(directory, "x")
    attempt("native: we end when the card is pulled out", vanishes, place, "native", lambda: outside("unplug", place.near))


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        traceback.print_exc()
        is_good = False
    sys.stdout.flush()
    os._exit(0 if is_good else 1)
