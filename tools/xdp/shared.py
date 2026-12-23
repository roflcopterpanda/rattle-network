#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks examples/shared, which shares an address with Linux through AF_XDP, against another Linux on a veth pair.

It needs root, ip, tc, ethtool, ping, cc and clang, and works in network namespaces of its own, so it changes nothing
outside. Without clang or AF_XDP it says so, and nothing fails.
Usage: tools/xdp/shared.py [generic|native] [WORD ...], which runs only the checks whose names have one of the words.

Our program and one Linux are at 10.7.0.2, and the peer is at 10.7.0.1. This script also plays the router that asks for
groups. What Linux gets of all frames is seen by a packet socket, which comes after the XDP program.
"""

import contextlib
import ctypes
import json
import os
import queue
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.dont_write_bytecode = True
import multicast  # noqa: E402
from multicast import Wrong, checksum, ip4, ip_frame, need, query, read_igmp  # noqa: E402

ROOT = os.path.join(HERE, "../..")
US, PEER, ROUTER = "10.7.0.2", "10.7.0.1", multicast.ROUTER
multicast.OURS = US
libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000


def run(command, **options):
    return subprocess.run(command.split(), check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options).stdout


def compile_all(directory):
    run(f"{os.environ.get('CC', 'cc')} -D_GNU_SOURCE -O2 -Wall -Werror -o {directory}/start {ROOT}/drivers/xdp/filter/start.c")
    machine = f"/usr/include/{os.uname().machine}-linux-gnu"
    for name, path in (("ours", f"{ROOT}/drivers/xdp/filter/ours.c"), ("loss", f"{HERE}/loss.c"), ("tail", f"{HERE}/tail.c")):
        run(f"clang -O2 -g -Wall -target bpf -I{machine} -c {path} -o {directory}/{name}.o")


class Skip(Exception):
    pass


class Place:
    """The two namespaces, and the device between them."""

    def __init__(self):
        self.sleeper = subprocess.Popen(["unshare", "--net", "sleep", "infinity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        while os.readlink(f"/proc/{self.sleeper.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            time.sleep(0.01)
        self.away = os.open(f"/proc/{self.sleeper.pid}/ns/net", os.O_RDONLY)
        try:
            run("ip link add x0 type veth peer name x1")
        except subprocess.CalledProcessError:
            raise Skip("no veth")
        run(f"ip link set x1 netns {self.sleeper.pid}")
        for command in ("ethtool -K x0 rxvlan off", f"ip addr add {US}/24 dev x0", "ip link set x0 up", "ip link set lo up", "ip route add 224.0.0.0/4 dev x0"):
            run(command)
        with self.peer():
            for command in (f"ip addr add {PEER}/24 dev x1", "ip link set x1 up", "ip link set lo up", "ip route add 224.0.0.0/4 dev x1",
                            # A checksum that is left to a card that isn't there would be wrong for whoever looks at the frame.
                            "ethtool -K x1 tx off"):
                run(command)
        self.mac = self.mac_of("x0")
        with self.peer():
            self.peer_mac = self.mac_of("x1")

    @staticmethod
    def mac_of(device):
        return re.search(r"ether (\S+)", run(f"ip link show {device}")).group(1)

    @contextlib.contextmanager
    def peer(self):
        """What this thread does within is done by the peer. Sockets stay where they were made."""
        need(libc.setns(self.away, CLONE_NEWNET) == 0, "setns")
        try:
            yield
        finally:
            need(libc.setns(self.home, CLONE_NEWNET) == 0, "setns")


class Ours:
    """Our program, by drivers/xdp/filter/start."""

    def __init__(self, place, mode, directory):
        read, self.commands = os.pipe()
        os.set_blocking(read, False)
        self.program = subprocess.Popen(
            [f"{directory}/start", mode, "x0", "0", f"{directory}/ours.o", f"{ROOT}/bazel-bin/examples/shared/shared", "@interface", "@queue",
             "@map", "@filter", "@asks4", "@asks6", "@routes", f"{US}/24", "fe80::2"],
            stdin=read, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        os.close(read)
        self.refused = 0
        self.raw = None  # For timing.py: a queue for the lines about datagrams
        self.answers, self.connects, self.got, self.lock = queue.Queue(), queue.Queue(), [], threading.Lock()
        first = self.program.stdout.readline()
        if first != "ready\n":
            why = first + self.program.stderr.read()
            raise Skip(why.strip()) if re.search(r"error (1|22|38|93|94|95|97)\b|Operation not permitted|Invalid argument", why) else Wrong(why)
        threading.Thread(target=self.lines, daemon=True).start()

    def lines(self):
        for line in self.program.stdout:
            if line.startswith("= "):
                self.answers.put(line[2:].strip())
            elif line.startswith("connect "):
                self.connects.put(line.strip())
            else:
                socket_, source, group, size, *text = line.rstrip("\n").split(" ", 4)
                if self.raw is not None:
                    self.raw.put(line)
                    continue
                with self.lock:
                    self.got.append((int(socket_), source, group, int(size), text[0] if text else ""))

    def do(self, line, answer="ok"):
        os.write(self.commands, (line + "\n").encode())
        got = self.answers.get(timeout=5)
        need(answer is None or got == answer, f"{line}: {got}")
        return got

    def counts(self):
        return [int(n) for n in re.findall(r"\d+", self.do("counts", None))]

    def take(self, wait=0.2):
        time.sleep(wait)
        with self.lock:
            got, self.got = self.got, []
        return got

    def stop(self):
        need(self.program.poll() is None, f"the program has ended with {self.program.poll()}")
        came, went, bad, lost, losses, strangers, refused, *_ = self.counts()
        os.write(self.commands, b"quit\n")
        need(self.program.wait(5) == 0, "it ended with an error")
        need("xdp" not in run("ip link show x0"), "the XDP program is still there")
        need(bad == lost == 0 and refused == self.refused, f"{bad} bad, {lost} lost, {refused} refused")


def raw(device, protocol=3):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol))
    s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)  # SO_RCVBUFFORCE
    s.bind((device, protocol))
    s.settimeout(0.3)
    return s


def frames(s, wait=0.3):
    """What comes to a packet socket until nothing has come for a while, without what its own side sends."""
    got, until = [], time.monotonic() + wait
    while (left := until - time.monotonic()) > 0:
        s.settimeout(left)
        try:
            frame, address = s.recvfrom(65536)
        except TimeoutError:
            break
        if address[2] != socket.PACKET_OUTGOING:
            got.append(frame)
    return got


CHECKS = []


def check(name):
    def add(function):
        CHECKS.append((name, function))
        return function
    return add


# ---- What the application gets


@check("UDP of every length comes back once")
def udp(place, ours):
    with place.peer():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.connect((US, 7))
    for n in [*range(0, 40), 1000, *range(1448, 1473)]:
        data = bytes((i * 7 + n) % 256 for i in range(n))
        s.send(data)
        need(s.recv(65536) == data, n)


def echoes(place, size, count, wrong):
    def one(k):
        data = (bytes((i * 31 + (i >> 8) + k) % 256 for i in range(65536)) * (size // 65536 + 1))[:size]
        with place.peer():
            s = socket.create_connection((US, 7), 20)
        s.settimeout(60)
        sending = threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)))
        sending.start()
        got = bytearray()
        while piece := s.recv(65536):
            got += piece
        sending.join()
        if got != data:
            wrong.append((k, len(got)))
    def safe(k):
        try:
            one(k)
        except Exception as error:
            wrong.append((k, repr(error)))
    all_ = [threading.Thread(target=safe, args=(k,)) for k in range(count)]
    [it.start() for it in all_]
    [it.join() for it in all_]


@contextlib.contextmanager
def loss(place):
    with place.peer():
        run("tc qdisc add dev x1 clsact")
        for way in ("ingress", "egress"):
            run(f"tc filter add dev x1 {way} bpf direct-action object-file {place.directory}/loss.o section tc")
    try:
        yield
    finally:
        with place.peer():
            run("tc qdisc del dev x1 clsact")


def connects(place, ours, own, size):
    """We connect to an echo server of the peer's."""
    with place.peer():
        listener = socket.create_server((PEER, 7000))

    def serve():
        c, _ = listener.accept()
        with contextlib.suppress(ConnectionError):
            while piece := c.recv(65536):
                c.sendall(piece)
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    ours.do(f"take tcp {own}")
    ours.do(f"connect {own} {PEER} 7000 {size}")
    said = ours.connects.get(timeout=60)
    need(said.startswith(f"connect ok: {size} of {size}"), said)
    listener.close()
    time.sleep(0.2)
    ours.do(f"give tcp {own}")


@check("TCP both ways")
def tcp(place, ours):
    wrong = []
    echoes(place, 3_000_000, 8, wrong)
    need(not wrong, wrong)
    connects(place, ours, 9000, 10_000_000)


@check("TCP both ways with 3 % loss in each")
def tcp_loss(place, ours):
    wrong = []
    with loss(place):
        echoes(place, 1_000_000, 4, wrong)
        need(not wrong, wrong)
        connects(place, ours, 9001, 1_000_000)


@check("the end of a message that gets lost comes soon")
def tail(place, ours):
    """The last segments of an echo are lost once. With SACK a probe brings them, and without only the retransmission timeout does.

    If only one is missing, the peer has acknowledged the rest, and the probe waits the 50 ms of `tail_probe`, as the ACK for
    one segment may be delayed. Between two losses a message comes whole, as there is no second probe before a round trip was
    measured (RFC 8985, 7.2). All segments are full, or Nagle's algorithm would hold the last back until Linux's delayed ACK.
    """
    def echo(s, message):
        start, left = time.monotonic(), len(message)
        s.sendall(message)
        while left:
            got = s.recv(left)
            need(got, "it has ended")
            left -= len(got)
        return (time.monotonic() - start) * 1000

    said = []
    for sack, segments, lost, least, most in ((1, 20, 2, 0, 20), (1, 20, 1, 0, 100), (1, 1, 1, 0, 100), (0, 20, 2, 150, 1000)):
        with place.peer():
            run("tc qdisc add dev x1 clsact")
            try:
                run(f"tc filter add dev x1 ingress bpf direct-action object-file {place.directory}/tail.o section tc")
                with open("/proc/sys/net/ipv4/tcp_sack", "w") as file:
                    file.write(str(sack))
                with socket.create_connection((US, 7), 3) as s:
                    s.settimeout(5)
                    whole = bytes(segments * 1448)
                    times = []
                    for _ in range(20):
                        echo(s, whole)
                        times.append(echo(s, bytes((segments - lost) * 1448) + (bytes(1447) + b"\xee") * lost))
            finally:
                run("tc qdisc del dev x1 clsact")
                with open("/proc/sys/net/ipv4/tcp_sack", "w") as file:
                    file.write("1")
        times.sort()
        it = f"{lost} of {segments} {'with' if sack else 'without'} SACK: {times[10]:.1f} ms ({times[0]:.1f} to {times[-1]:.1f})"
        need(least < times[10] < most, it)
        said.append(it)
    return ", ".join(said)


@check("a peer that comes again and again always connects")
def many(place, ours):
    for i in range(300):
        with place.peer():
            s = socket.create_connection((US, 7), 3)
        s.sendall(b"x" * (i + 1))
        s.shutdown(socket.SHUT_WR)
        got = b""
        while piece := s.recv(1000):
            got += piece
        need(got == b"x" * (i + 1), i)
        s.close()


# ---- Linux beside us


class Beside:
    """Linux's own traffic on our address, all the time: a TCP connection with a short line every few milliseconds, pings, and ARP
    from both sides."""

    def __init__(self, place):
        self.place, self.over, self.wrong, self.times = place, False, [], []
        self.listener = socket.create_server((US, 2222))
        with place.peer():
            self.talk = socket.create_connection((US, 2222), 5)
            self.ping = subprocess.Popen(["ping", "-i", "0.02", "-W", "1", US], stdout=subprocess.PIPE, text=True)
            self.arp = raw("x1", 0x0806)
        self.talk.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.talk.settimeout(5)
        self.answers = self.asked = 0
        self.threads = [threading.Thread(target=it) for it in (self.serve, self.ask, self.who_has)]
        [it.start() for it in self.threads]

    def serve(self):
        c, _ = self.listener.accept()
        while line := c.recv(1000):
            c.sendall(line)
        c.close()

    def ask(self):
        i = 0
        while not self.over:
            line = b"line %d" % i
            start = time.monotonic()
            try:
                self.talk.sendall(line)
                if self.talk.recv(1000) != line:
                    self.wrong.append("another line came back")
            except OSError as error:
                self.wrong.append(repr(error))
                return
            self.times.append(time.monotonic() - start)
            i += 1
            time.sleep(0.003)

    def dropped(self):
        """How many frames for x0 the devices dropped. A veth pair does that if they come faster than Linux takes them."""
        with self.place.peer():
            there = json.loads(run("ip -s -j link show x1"))[0]["stats64"]
        return there["tx"]["dropped"] + json.loads(run("ip -s -j link show x0"))[0]["stats64"]["rx"]["dropped"]

    def who_has(self):
        mac = bytes.fromhex(self.place.peer_mac.replace(":", ""))
        packet = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + ip4(PEER) + b"\0" * 6 + ip4(US)
        while not self.over:
            try:
                self.arp.send(b"\xff" * 6 + mac + b"\x08\x06" + packet)
            except OSError:  # The peer's own queue is full.
                time.sleep(0.02)
                continue
            self.asked += 1
            try:
                while True:
                    frame, address = self.arp.recvfrom(100)
                    if address[2] != socket.PACKET_OUTGOING and frame[20:22] == b"\0\x02":
                        break
                self.answers += 1
            except TimeoutError:
                pass
            time.sleep(0.02)

    def stop(self):
        self.over = True
        self.ping.send_signal(2)
        said = self.ping.communicate()[0]
        [it.join() for it in self.threads[1:]]
        self.talk.close()
        self.listener.close()
        need(not self.wrong, self.wrong[:2])
        sent, got = map(int, re.search(r"(\d+) packets transmitted, (\d+) received", said).groups())
        dropped = self.dropped()
        # Our own bulk TCP can fill the queue that both share. Then the device drops some frames, whoever they are for, as it
        # would if Linux had them all. If it dropped none, each question has its answer.
        lost = max(sent, self.asked) // 100 if dropped else 0
        need(got + lost >= sent and "DUP" not in said, f"{sent} pings, {got} answers, {dropped} dropped")
        need(self.answers + lost >= self.asked, f"ARP: {self.asked} questions, {self.answers} answers, {dropped} dropped")
        return f"{len(self.times)} lines, the slowest took {max(self.times) * 1000:.0f} ms, {got} of {sent} pings, {self.answers} of {self.asked} times ARP, {dropped} frames for x0 dropped by the devices"


@check("Linux keeps our ports from others, and doesn't use them")
def held(place, ours):
    for kind, port in ((socket.SOCK_STREAM, 7), (socket.SOCK_DGRAM, 7), (socket.SOCK_STREAM, 19)):
        for address in (US, ""):
            for reuse in (False, True):
                with socket.socket(socket.AF_INET, kind) as s:
                    if reuse:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    try:
                        s.bind((address, port))
                    except OSError:
                        continue
                    raise Wrong(f"another program got port {port} by {address!r}, {reuse}")
    # A port that somebody has isn't taken from him, and is ours only when he is gone.
    other = socket.create_server((US, 3333))
    ours.do("take tcp 3333", "no")
    ours.refused += 1
    with place.peer():
        socket.create_connection((US, 3333), 2).close()
    other.close()
    ours.do("take tcp 3334")
    ours.do("give tcp 3334")


# ---- The filter's decisions, frame by frame


def ip6(source, to, protocol, payload):
    a, b = socket.inet_pton(socket.AF_INET6, source), socket.inet_pton(socket.AF_INET6, to)
    return struct.pack("!IHBB", 6 << 28, len(payload), protocol, 1) + a + b + payload


def cases(place):
    """(what it is, who gets it, the frame). Ports 7 are ours, and 5000 at 239.1.2.3 and ff02::77 is our group's."""
    us, peer = (bytes.fromhex(it.replace(":", "")) for it in (place.mac, place.peer_mac))

    def four(to, protocol, payload, **options):
        return ip_frame(PEER, to, protocol, payload, mac=us if not to.startswith(("224", "239")) else None, tos=0, **options)

    def six(to, protocol, payload, mac=us):
        return mac + peer + b"\x86\xdd" + ip6("fe80::1", to, protocol, payload)

    def udp_(port, size=30, own=4000):
        return struct.pack("!HHHH", own, port, 8 + size, 0) + b"u" * size

    def tcp_(port):
        return struct.pack("!HHIIBBHHH", 4000, port, 1, 1, 5 << 4, 0x10, 1000, 0, 0) + b"t" * 20

    def part(protocol, at, more, payload):  # An IPv6 fragment header
        return struct.pack("!BBHI", protocol, 0, at | more, 77) + payload

    group6, mac6 = "ff02::77", bytes([0x33, 0x33, 0, 0, 0, 0x77])
    options = struct.pack("!BBBBI", 6, 0, 1, 4, 0)
    whole = four(US, 17, udp_(7))
    longer = ip_frame(PEER, US, 6, tcp_(7), mac=us, alert=True, tos=0)  # With an option
    return [
        ("UDP to our port", "us", whole),
        ("TCP to our port", "us", four(US, 6, tcp_(7))),
        ("TCP to our port with an IP option", "us", longer),
        ("UDP from our port number to another", "Linux", four(US, 17, udp_(8, own=7))),
        ("TCP to a port that isn't ours", "Linux", four(US, 6, tcp_(22))),
        ("UDP to a port that is ours only for TCP", "Linux", four(US, 17, udp_(9))),
        ("TCP to the right port of another address", "Linux", four("10.7.0.77", 6, tcp_(7))),
        ("a broadcast to our port", "Linux", four("10.7.0.255", 17, udp_(7))),
        ("a broadcast for DHCP", "Linux", four("255.255.255.255", 17, udp_(68, own=67))),
        ("ping", "Linux", four(US, 1, b"\x08\0\0\0\0\0\0\0")),
        ("an ICMP error about our connection", "Linux", four(US, 1, b"\x03\x04\0\0\0\0\x05\0" + ip_frame(US, PEER, 6, tcp_(4000)[:8])[14:])),
        ("ARP", "Linux", b"\xff" * 6 + peer + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + peer + ip4(PEER) + b"\0" * 6 + ip4(US)),
        ("the first fragment of a datagram to our port", "Linux", four(US, 17, udp_(7), place=0x2000, ident=5)),
        ("a later fragment to us", "Linux", four(US, 17, udp_(7), place=0x2010, ident=5)),
        ("the first fragment of a segment to our port", "nobody", four(US, 6, tcp_(7), place=0x2000, ident=6)),
        ("the first fragment of a segment to Linux", "Linux", four(US, 6, tcp_(22), place=0x2000, ident=7)),
        ("a datagram to our group", "us", four("239.1.2.3", 17, udp_(5000))),
        ("the first fragment to our group", "us", four("239.1.2.3", 17, udp_(5000), place=0x2000, ident=8)),
        ("a later fragment to our group", "us", four("239.1.2.3", 17, udp_(5000), place=0x0010, ident=8)),
        ("a datagram to another group", "Linux", four("239.1.2.4", 17, udp_(5000))),
        ("a datagram to a group with the same Ethernet address", "Linux", four("224.129.2.3", 17, udp_(5000))),
        ("mDNS", "Linux", four("224.0.0.251", 17, udp_(5353))),
        ("a question about our group", "Linux", query(2, 1, "239.1.2.3")),
        ("a question about all groups", "Linux", query(3, 1)),
        ("a VLAN's frame with our address and port", "Linux", whole[:12] + b"\x81\0\0\x05" + whole[12:]),
        ("an unknown type", "Linux", whole[:12] + b"\x88\xb5" + whole[14:]),
        ("an IPv4 header that is cut off", "Linux", whole[:30]),
        ("a header length of 16", "Linux", whole[:14] + b"\x44" + whole[15:]),
        ("a header longer than the frame", "Linux", whole[:14] + b"\x4f" + whole[15:42]),
        ("UDP with half a port", "Linux", whole[:37]),
        ("version 6 with the type of IPv4", "Linux", whole[:14] + b"\x65" + whole[15:]),
        ("IPv6: UDP to our port", "us", six("fe80::2", 17, udp_(7))),
        ("IPv6: TCP to our port", "us", six("fe80::2", 6, tcp_(7))),
        ("IPv6: TCP to another port", "Linux", six("fe80::2", 6, tcp_(22))),
        ("IPv6: TCP to our port after an option", "Linux", six("fe80::2", 0, options + tcp_(7))),
        ("IPv6: the first fragment of a segment to our port", "nobody", six("fe80::2", 44, part(6, 0, 1, tcp_(7)))),
        ("IPv6: the first fragment of a datagram to our port", "Linux", six("fe80::2", 44, part(17, 0, 1, udp_(7)))),
        ("IPv6: a later fragment to us", "Linux", six("fe80::2", 44, part(6, 8, 1, tcp_(7)))),
        ("IPv6: neighbor discovery", "Linux", six("fe80::2", 58, b"\x87\0\0\0\0\0\0\0" + b"\0" * 16)),
        ("IPv6: a datagram to our group", "us", six(group6, 17, udp_(5000), mac6)),
        ("IPv6: a later fragment to our group", "us", six(group6, 44, part(17, 8, 1, udp_(5000)), mac6)),
        ("IPv6: a datagram to another group", "Linux", six("ff02::78", 17, udp_(5000), mac6)),
        ("IPv6: MLD to our group", "Linux", six(group6, 0, struct.pack("!BBBBHH", 58, 0, 5, 2, 0, 0x0100) + b"\x82" + b"\0" * 23, mac6)),
        ("IPv6: a header that is cut off", "Linux", six("fe80::2", 17, udp_(7))[:50]),
    ]


def bpf(command, fields):
    memory = ctypes.create_string_buffer(fields.ljust(128, b"\0"), 128)
    got = libc.syscall(321, command, memory, 128)
    need(got >= 0, f"bpf({command}): {os.strerror(ctypes.get_errno())}")
    return got, memory


def add_port6(address, port, protocol):
    """A port of an IPv6 address for the filter, also where Linux has no IPv6. It is taken by nobody."""
    last = found = 0
    while True:  # The newest map with keys of 20 bytes
        memory = ctypes.create_string_buffer(struct.pack("II", last, 0).ljust(128, b"\0"), 128)
        if libc.syscall(321, 12, memory, 128) < 0:  # BPF_MAP_GET_NEXT_ID
            break
        last = struct.unpack_from("I", memory, 4)[0]
        info = ctypes.create_string_buffer(80)
        fd, _ = bpf(14, struct.pack("I", last))  # BPF_MAP_GET_FD_BY_ID
        bpf(15, struct.pack("IIQ", fd, 80, ctypes.addressof(info)))  # BPF_OBJ_GET_INFO_BY_FD
        if struct.unpack_from("III", info) == (1, last, 20):
            found = fd
        else:
            os.close(fd)
    key = ctypes.create_string_buffer(socket.inet_pton(socket.AF_INET6, address) + struct.pack("!HBB", port, protocol, 0), 20)
    value = ctypes.create_string_buffer(struct.pack("I", 1), 4)
    bpf(2, struct.pack("IIQQQ", found, 0, ctypes.addressof(key), ctypes.addressof(value), 0))
    os.close(found)


@check("each kind of frame goes to whom it belongs")
def decisions(place, ours):
    ours.do("bind 1 5000")
    ours.do("join 1 239.1.2.3")
    ours.do("join 1 ff02::77")
    for protocol in (6, 17):
        add_port6("fe80::2", 7, protocol)
    with place.peer():
        out = raw("x1")
    linux = raw("x0")
    time.sleep(0.2)
    wrong = []
    all_ = cases(place)
    for name, who, frame in all_:
        frames(linux, 0.01)
        before = ours.counts()[0]
        out.send(frame)
        # Linux takes a VLAN's tag out before a packet socket sees the frame.
        frame = frame[:12] + frame[16:] if frame[12:14] == b"\x81\0" else frame
        passed = frame in frames(linux, 0.03)
        came = ours.counts()[0] - before
        got = "Linux" if passed and not came else "us" if came == 1 and not passed else "nobody" if not came else f"both, {came}"
        # The queue for our group also gets its frames, but nothing else may.
        if got != who:
            wrong.append(f"{name}: {got} and not {who}")
    ours.do("leave 1 239.1.2.3")
    ours.do("leave 1 ff02::77")
    ours.do("close 1")
    ours.take(0)
    need(not wrong, wrong)
    return f"{len(all_)} kinds"


@check("Linux answers for no port of ours, not even fragments")
def no_reset(place, ours):
    us = bytes.fromhex(place.mac.replace(":", ""))
    with place.peer():
        watch = raw("x1", 0x0800)
    connections = []
    for _ in range(3):
        with place.peer():
            connections.append(socket.create_connection((US, 7), 3))
    c = connections[0]
    own = c.getsockname()[1]
    c.sendall(b"before")
    need(c.recv(100) == b"before", "no echo")
    # A segment in two fragments, as a router on the way could make them.
    body = struct.pack("!HHIIBBHHH", own, 7, 1, 1, 5 << 4, 0x18, 1000, 0, 0) + b"f" * 44
    pseudo = ip4(PEER) + ip4(US) + struct.pack("!HH", 6, len(body))
    body = body[:16] + struct.pack("!H", checksum(pseudo + body)) + body[18:]
    for place_, piece in ((0x2000, body[:32]), (4, body[32:])):
        watch.send(ip_frame(PEER, US, 6, piece, ident=99, place=place_, mac=us, ttl=64, tos=0))
    resets = [it for it in frames(watch, 0.5) if it[23] == 6 and it[34 + 13] & 4]
    need(not resets, f"{len(resets)} RST")
    c.sendall(b"after")
    need(c.recv(100) == b"after", "the connection is gone")
    [it.close() for it in connections]


# ---- Groups


def card(place):
    """Which Ethernet addresses the card lets in."""
    return set(re.findall(r"link\s+(\S+)", run("ip maddr show dev x0")))


def in_linux():
    """The groups that Linux is in on x0."""
    groups, is_x0 = set(), False
    for line in open("/proc/net/igmp").read().splitlines()[1:]:
        if line[0].isdigit():
            is_x0 = line.split()[1] == "x0"
        elif is_x0:
            groups.add(socket.inet_ntoa(bytes.fromhex(line.split()[0])[::-1]))
    return groups


@check("a group is joined, left and joined again while a router asks")
def groups(place, ours):
    group, other, theirs = "239.5.5.5", "239.5.5.6", "239.6.6.6"
    mac = "01:00:5e:05:05:05"
    linux = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    linux.bind(("", 6000))
    linux.settimeout(0.5)
    linux.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, ip4(theirs) + ip4(US))
    with place.peer():
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, ip4(PEER))
        router = raw("x1", 0x0800)

    def said(wait):
        """What each of the two reports says of the three groups."""
        ours_, linux_ = [], []
        for frame in frames(router, wait):
            if frame[23] == 2:
                body = frame[14 + (frame[14] & 15) * 4:]
                if body[0] != 0x22:
                    continue
                names = {(kind, name) for kind, name, _ in read_igmp(frame) if name in (group, other, theirs)}
                # Linux and we have the same address, but only one of us is in a group.
                (linux_ if any(it[1] == theirs for it in names) else ours_).extend(names)
        return ours_, linux_

    def comes(is_ours, text):
        for to in (group, other, theirs):
            sender.sendto(text, (to, 6000))
        got = [(it[2], it[4].encode()) for it in ours.take() if it[0] == 2]
        need(got == ([(group, text)] if is_ours else []), f"{text}: we got {got}")
        need(linux.recv(100) == text, "Linux got nothing of its group")
        with contextlib.suppress(TimeoutError):
            raise Wrong(f"Linux got {linux.recv(100)} too")

    said(0.3)
    ours.do("bind 2 6000")
    comes(False, b"before")
    need(mac not in card(place), "the card lets the group in before")
    for turn in range(3):
        ours.do(f"join 2 {group}")
        ours_, _ = said(0.5)
        need(("TO_EX", group) in ours_, f"joined, and we said {ours_}")
        need(mac in card(place) and group not in in_linux(), "the card doesn't let the group in, or Linux is in it")
        comes(True, b"in %d" % turn)
        router.send(query(3, 5))
        ours_, linux_ = said(1.0)
        # That we joined is said twice too, and may come only now.
        need([it for it in ours_ if it[0] != "TO_EX"] == [("IS_EX", group)], f"asked, we said {ours_}")
        need(linux_ == [("IS_EX", theirs)], f"asked, Linux said {linux_}")
        router.send(query(3, 5, group))
        ours_, linux_ = said(1.0)
        need(ours_ == [("IS_EX", group)] and not linux_, f"asked for our group: {ours_}, {linux_}")
        router.send(query(3, 5, theirs))
        ours_, linux_ = said(1.0)
        need(linux_ == [("IS_EX", theirs)] and not ours_, f"asked for Linux's group: {ours_}, {linux_}")
        ours.do(f"leave 2 {group}")
        ours_, _ = said(0.5)
        need(("TO_IN", group) in ours_, f"left, and we said {ours_}")
        need(mac not in card(place), "the card still lets the group in")
        comes(False, b"out %d" % turn)
        router.send(query(3, 5))
        ours_, linux_ = said(1.0)
        # That we have left is said twice (RFC 9776, 8.1).
        need(set(ours_) <= {("TO_IN", group)} and linux_ == [("IS_EX", theirs)], f"asked after we left: {ours_}, {linux_}")
    # Two groups with one Ethernet address: the card keeps it until both are left.
    ours.do(f"join 2 {group}")
    ours.do("join 2 239.133.5.5")
    ours.do(f"leave 2 {group}")
    time.sleep(0.2)
    need(mac in card(place), "the other group's address went too")
    ours.do("close 2")
    time.sleep(0.2)
    need(mac not in card(place), "the address stays")


STAMP = 35  # SO_TIMESTAMPNS


def stamped(s, wait):
    """Frames with the time at which Linux got them."""
    s.settimeout(wait)
    with contextlib.suppress(TimeoutError):
        while True:
            frame, extra, _, address = s.recvmsg(2048, 100)
            when = next(struct.unpack("qq", data) for _, kind, data in extra if kind == STAMP)
            yield when[0] + when[1] / 1e9, frame, address[2] == socket.PACKET_OUTGOING


@check("how long a join and a leave take")
def latency(place, ours, rounds=100):
    """From the line that tells our program to: the report on the wire, the first frame that is ours, and the first that isn't."""
    group = "239.7.7.7"
    with place.peer():
        sender = subprocess.Popen([sys.executable, "-c", f"""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(0, socket.IP_MULTICAST_IF, socket.inet_aton("{PEER}"))
s.connect(("{group}", 7777))
n = 0
while True:
    s.send(b"%d" % n)
    n += 1
    until = time.perf_counter() + 2e-5
    while time.perf_counter() < until:
        pass
"""])
        wire = raw("x1", 0x0800)
        wire.setsockopt(socket.SOL_SOCKET, STAMP, 1)
    linux = raw("x0", 0x0800)
    linux.setsockopt(socket.SOL_SOCKET, STAMP, 1)
    ours.do("bind 3 7777")
    joins, leaves, join_reports, leave_reports = [], [], [], []
    try:
        for _ in range(rounds):
            for what, effects, reports in (("join", joins, join_reports), ("leave", leaves, leave_reports)):
                time.sleep(0.012)
                start = time.time()
                ours.do(f"{what} 3 {group}")
                time.sleep(0.012)
                wire.setblocking(False)
                with contextlib.suppress(BlockingIOError):
                    for when, frame, is_out in stamped(wire, 0):
                        if not is_out and frame[23] == 2 and when > start:
                            reports.append(when - start)
                            break
                    while True:
                        wire.recv(1)
                seen = []
                linux.setblocking(False)
                with contextlib.suppress(BlockingIOError):
                    for when, frame, is_out in stamped(linux, 0):
                        if frame[30:34] == ip4(group) and frame[23] == 17:
                            seen.append(when)
                if what == "join":
                    # The last one that Linux still got. After it all are ours.
                    effects.append(max([it for it in seen if it > start], default=start) - start)
                else:
                    effects.append(min((it for it in seen if it > start), default=start + 1) - start)
    finally:
        sender.kill()
        sender.wait()
    ours.do("close 3")
    ours.take(0)

    def shown(name, all_):
        all_ = sorted(all_)
        return f"{name} {all_[len(all_) // 2] * 1e6:.0f} us (p99 {all_[len(all_) * 99 // 100] * 1e6:.0f})"

    need(len(join_reports) >= rounds * 0.9 and len(leave_reports) >= rounds * 0.9, "reports are missing")
    need(sorted(leaves)[rounds // 2] < 0.01 and sorted(joins)[rounds // 2] < 0.01, "a change takes more than 10 ms")
    return ", ".join([shown("join: filter", joins), shown("report", join_reports), shown("leave: filter", leaves), shown("report", leave_reports)])


def is_refused(place):
    """Whether Linux itself answers for our port."""
    with place.peer():
        s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((US, 7))
    except ConnectionRefusedError:
        return True
    finally:
        s.close()
    return False


def endings(place, mode):
    """What comes after an end that nobody planned."""
    need(is_refused(place), "after our end Linux doesn't answer")
    ours = Ours(place, mode, place.directory)
    need(not is_refused(place), "we don't answer")
    ours.program.kill()
    ours.program.wait()
    for _ in range(100):
        if is_refused(place):
            break
        time.sleep(0.02)
    else:
        raise Wrong("Linux doesn't answer after the starter was killed")
    ours = Ours(place, mode, place.directory)
    run("ip link del x0")
    need(ours.program.wait(9) == 1 and "the device is gone" in ours.program.stderr.read(), "it doesn't see that the device is gone")


def hides(place, mode):
    """The starter refuses a card that takes VLAN tags out."""
    run("ethtool -K x0 rxvlan on")
    try:
        Ours(place, mode, place.directory)
    except (Wrong, Skip) as why:
        need("rxvlan off" in str(why), why)
    else:
        raise Wrong("it starts")
    finally:
        run("ethtool -K x0 rxvlan off")


def main():
    words = sys.argv[1:]
    mode = words.pop(0) if words and words[0] in ("generic", "native") else "native"
    if "XDP_SHARED" not in os.environ:
        os.environ["XDP_SHARED"] = "1"
        os.execvp("unshare", ["unshare", "--net", sys.executable, os.path.abspath(__file__), mode, *words])
    if not shutil.which("clang"):
        print("skip  AF_XDP beside Linux: no clang")
        return 0
    failed, place, ours = False, None, None
    with tempfile.TemporaryDirectory() as directory:
        compile_all(directory)
        try:
            place = Place()
            place.directory = directory
            ours = Ours(place, mode, directory)
            beside = Beside(place)
            for name, function in CHECKS:
                if words and not any(it in name for it in words):
                    continue
                try:
                    said = function(place, ours)
                    print(f"ok    AF_XDP, {mode}: {name}" + (f"\n        {said}" if said else ""), flush=True)
                except (Wrong, OSError, queue.Empty, subprocess.CalledProcessError) as error:
                    print(f"WRONG AF_XDP, {mode}: {name}: {error!r}", flush=True)
                    failed = True
            for name, stop in (("Linux's own TCP, ping and ARP on the same address, all that time", beside.stop), ("no frame was lost or refused", ours.stop),
                               ("a card that hides VLAN tags is refused", lambda: hides(place, mode)),
                               ("Linux has all again when the starter is killed, and we end with the device", lambda: endings(place, mode))):
                try:
                    said = stop()
                    print(f"ok    AF_XDP, {mode}: {name}" + (f"\n        {said}" if said else ""), flush=True)
                except (Wrong, OSError, queue.Empty) as error:
                    print(f"WRONG AF_XDP, {mode}: {name}: {error!r}", flush=True)
                    failed = True
        except Skip as why:
            print(f"skip  AF_XDP beside Linux, {mode}: {why}")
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
