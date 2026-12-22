#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks examples/groups against Linux and against a switch that forwards a group only while it is reported.

It needs root, and works in a network namespace of its own, so it changes nothing outside.
Usage: tools/multicast.py [WORD ...], which runs only the checks whose names have one of the words.

Linux has one end of a TAP device. This script has the other, passes the frames between it and our program, and plays the
router and the switch in between. What it knows of IGMP is written from the RFCs and not from our code.
"""

import fcntl
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict

LINUX, OTHER, OURS, ROUTER = "10.1.0.1", "10.1.0.3", "10.1.0.2", "10.1.0.9"
OUR_MAC, ROUTER_MAC = bytes([2, 0, 0, 0, 0, 2]), bytes([2, 0, 0, 0, 0, 9])
ALL, ROUTERS3, ROUTERS = "224.0.0.1", "224.0.0.22", "224.0.0.2"
KINDS = {1: "IS_IN", 2: "IS_EX", 3: "TO_IN", 4: "TO_EX", 5: "ALLOW", 6: "BLOCK"}
ip4 = socket.inet_aton


def shown(raw):
    return socket.inet_ntoa(raw)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def mac_of(group):
    raw = ip4(group)
    return bytes([1, 0, 0x5E, raw[1] & 127, raw[2], raw[3]]) if raw[0] >> 4 == 14 else OUR_MAC


def ip_frame(source, to, protocol, payload, ttl=1, alert=False, ident=0, place=0, mac=None, tos=0xC0):
    options = b"\x94\x04\0\0" if alert else b""
    head = struct.pack("!BBHHHBBH4s4s", 0x45 + len(options) // 4, tos, 20 + len(options) + len(payload), ident, place,
                       ttl, protocol, 0, ip4(source), ip4(to)) + options
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return (mac or mac_of(to)) + ROUTER_MAC + b"\x08\0" + head + payload


def query(version, code=100, group="0.0.0.0", sources=(), to=None, ttl=1, alert=None, source=ROUTER, bad=0, extra=b"",
          mac=None):
    """A question. Version 1 has a time of 0, and version 3 has a longer form."""
    body = struct.pack("!BBH4s", 0x11, 0 if version == 1 else code, 0, ip4(group))
    if version == 3:
        body += struct.pack("!BBH", 2, 125, len(sources)) + b"".join(map(ip4, sources))
    body += extra
    body = body[:2] + struct.pack("!H", checksum(body) ^ bad) + body[4:]
    to = to or (ALL if group == "0.0.0.0" else group)
    return ip_frame(source, to, 2, body, ttl, version != 1 if alert is None else alert, mac=mac)


def udp_frame(source, to, port, payload, ttl=1, bad=0):
    head = struct.pack("!HHHH", 4000, port, 8 + len(payload), 0)
    pseudo = ip4(source) + ip4(to) + struct.pack("!HH", 17, 8 + len(payload))
    right = checksum(pseudo + head + payload) or 0xFFFF
    return ip_frame(source, to, 17, head[:6] + struct.pack("!H", right ^ bad) + payload, ttl, tos=0)


class Wrong(Exception):
    pass


def need(condition, text):
    if not condition:
        raise Wrong(text)


def read_igmp(frame):
    """What an IGMP message of ours says, as a list of (what, group, sources). It has to be right in all details."""
    head_len = (frame[14] & 15) * 4
    head, body = frame[14:14 + head_len], frame[14 + head_len:14 + struct.unpack("!H", frame[16:18])[0]]
    to = shown(head[16:20])
    need(checksum(head) == 0 and checksum(body) == 0, "a checksum is wrong")
    need(head[8] == 1, "the TTL isn't 1")
    need(head[1] == 0xC0, "the precedence isn't internetwork control")
    need(head[20:] == b"\x94\x04\0\0", "no Router Alert")
    need(frame[:6] == mac_of(to), "the Ethernet address isn't the group's")
    need(shown(head[12:16]) == OURS, "it doesn't come from our address")
    if body[0] == 0x22:
        need(to == ROUTERS3, f"a report went to {to}")
        count, at, records = struct.unpack("!H", body[6:8])[0], 8, []
        for _ in range(count):
            kind, aux, n = struct.unpack("!BBH", body[at:at + 4])
            need(aux == 0, "auxiliary data")
            sources = tuple(sorted(shown(body[at + 8 + 4 * i:at + 12 + 4 * i]) for i in range(n)))
            need(len(sources) == len(set(sources)) == n, "a source is there twice")
            records.append((KINDS[kind], shown(body[at + 4:at + 8]), sources))
            at += 8 + 4 * n
        need(at == len(body) and count, "the length doesn't fit the records")
        return records
    need(len(body) == 8, "an old message isn't 8 bytes long")
    group = shown(body[4:8])
    what = {0x12: "OLDEST", 0x16: "OLD", 0x17: "LEAVE"}[body[0]]
    need(to == (ROUTERS if what == "LEAVE" else group), f"{what} went to {to}")
    return [(what, group, ())]


class Ours:
    """Our program, on the device or behind this script's switch."""

    def __init__(self, wire, *options):
        program = os.path.join(os.path.dirname(__file__), "../bazel-bin/examples/groups/groups")
        self.end, inside = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        inside.setblocking(False)
        for one in (self.end, inside):
            one.setsockopt(socket.SOL_SOCKET, 32, 1 << 24)  # SO_SNDBUFFORCE
        read, self.commands = os.pipe()
        os.set_blocking(read, False)
        self.program = subprocess.Popen([program, str(inside.fileno()), OURS + "/24", "::", *options], stdin=read,
                                        stdout=subprocess.PIPE, text=True, errors="replace", pass_fds=[inside.fileno()])
        os.close(read)
        inside.close()
        self.answers, self.got, self.lock = queue.Queue(), defaultdict(list), threading.Lock()
        self.sent, self.reports = [], []
        self.wire, self.wrong = wire, []
        threading.Thread(target=self.lines, daemon=True).start()
        threading.Thread(target=self.frames, daemon=True).start()

    def lines(self):
        for line in self.program.stdout:
            if line.startswith("= "):
                self.answers.put(line[2:].strip())
                continue
            socket_, source, group, size, *text = line.rstrip("\n").split(" ", 4)
            with self.lock:
                self.got[int(socket_)].append((source, group, int(size), text[0] if text else "", time.monotonic()))

    def frames(self):
        while True:
            try:
                frame = self.end.recv(65536)
            except OSError:
                return
            if not frame:
                return
            now = time.monotonic()
            self.sent.append((now, frame))
            if frame[12:14] == b"\x08\0" and frame[23] == 2:
                try:
                    said = read_igmp(frame)
                    self.reports.append((now, said))
                except Exception as error:
                    self.wrong.append(f"{error!r}: {frame.hex()}")
                    said = []
                if not self.wire.takes(said, now):
                    continue
            self.wire.write(frame)

    def do(self, line, answer="ok"):
        os.write(self.commands, (line + "\n").encode())
        got = self.answers.get(timeout=5)
        need(answer is None or got == answer, f"{line}: {got}")
        return got

    def hear(self, frame):
        self.end.send(frame)

    def take(self, i, wait=0.15):
        """What has come to a socket, as (source, group, length, text)."""
        time.sleep(wait)
        with self.lock:
            got, self.got[i] = self.got[i], []
        return [it[:4] for it in got]

    def said(self, since=0.0):
        return [it for when, records in list(self.reports) if when >= since for it in records]

    def stop(self):
        need(self.program.poll() is None, f"the program has ended with {self.program.poll()}")
        os.write(self.commands, b"quit\n")
        self.program.wait(5)
        os.close(self.commands)
        self.end.close()
        need(not self.wrong, self.wrong[:1])


class Wire:
    """Passes all frames between Linux and our program."""

    def __init__(self):
        self.device = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(self.device, 0x400454CA, struct.pack("16sH", b"t0", 0x1002))
        for command in (f"ip addr add {LINUX}/24 dev t0", f"ip addr add {OTHER}/24 dev t0", "ip link set t0 up",
                        "ip link set lo up", "ip route add 224.0.0.0/4 dev t0"):
            subprocess.run(command.split(), check=True)
        self.ours, self.switch, self.from_linux, self.is_apart = None, None, [], False
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            frame = os.read(self.device, 65536)
            self.from_linux.append((time.monotonic(), frame))
            ours, switch = self.ours, self.switch
            if ours and (not switch or switch.passes(frame)):
                try:
                    ours.hear(frame)
                except OSError:
                    pass

    def write(self, frame):
        os.write(self.device, frame)

    def takes(self, said, now):
        return self.switch.takes(said, now) if self.switch else not said or not self.is_apart


class Switch:
    """A querier, and a switch that forwards a group to us only for as long as our reports allow (RFC 9776, 6, and RFC
    4541, 2.1). It loses as many messages of ours as the RFC promises to bear with a robustness of 2, which is every second
    one about a group, but never two in a row about the same (RFC 9776, 8.1). After `deaf` is set it loses all."""

    def __init__(self, wire, version, interval=1.0, wait=0.5, loses=True, alone=False, member_time=None):
        self.wire, self.version, self.interval, self.wait, self.alone = wire, version, interval, wait, alone
        self.member_time = member_time or 2 * interval + wait
        self.until, self.loses, self.deaf, self.count, self.lost, self.asked = {}, loses, False, 0, 0, []
        self.cut, self.over, self.just_lost = Counter(), False, set()
        threading.Thread(target=self.ask, daemon=True).start()

    def ask(self):
        while not self.over:
            self.put(query(self.version, int(self.wait * 10), to=OURS if self.alone else None))
            self.asked.append(time.monotonic())
            time.sleep(self.interval)

    def put(self, frame):
        try:
            self.wire.ours.hear(frame)
        except (OSError, AttributeError):
            pass

    def takes(self, said, now):
        self.count += 1
        groups = {it[1] for it in said}
        if self.deaf or self.loses and not groups & self.just_lost:
            self.just_lost |= groups
            self.lost += 1
            return False
        self.just_lost -= groups
        late = now + self.member_time
        for what, group, sources in said:
            if self.version == 3:
                if what in ("IS_EX", "TO_EX"):
                    self.until[group, None] = late
                elif what in ("IS_IN", "ALLOW", "TO_IN"):
                    for source in sources:
                        self.until[group, source] = late
                if what == "TO_IN" and (group, None) in self.until:
                    self.last(group, None, now)
                if what == "BLOCK":
                    for source in sources:
                        self.last(group, source, now)
                if what == "OLD":  # A host that has heard an old querier (RFC 9776, 7.3.2).
                    self.until[group, None] = late
                if what == "LEAVE":
                    self.last(group, None, now)
            elif self.version == 2 and what == "OLD" or self.version == 1 and what == "OLDEST":
                self.until[group, None] = late
            elif self.version == 2 and what == "LEAVE":
                self.last(group, None, now)
        return True

    def last(self, group, source, now):
        """The last member may have left. The switch asks whether another is there."""
        self.until[group, source] = min(self.until.get((group, source), 0), now + 0.4)
        self.put(query(self.version, 2, group, [source] if source else [], to=OURS if self.alone else None))

    def passes(self, frame):
        if not frame[0] & 1 or frame[12:14] != b"\x08\0" or frame[23] != 17 or frame[30:33] == b"\xe0\0\0":
            return True
        source, group, now = shown(frame[26:30]), shown(frame[30:34]), time.monotonic()
        if any(self.until.get((group, it), 0) > now for it in (None, source)):
            return True
        self.cut[group] += 1
        return False


def sender(address=LINUX, ttl=1):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 0))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, ip4(address))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    return s


def receiver(group, port, source=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((group, port))
    if source:
        s.setsockopt(socket.IPPROTO_IP, 39, ip4(group) + ip4(LINUX) + ip4(source))  # IP_ADD_SOURCE_MEMBERSHIP
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, ip4(group) + ip4(LINUX))
    s.settimeout(1)
    return s


CHECKS = []


def check(name, *options):
    def add(function):
        CHECKS.append((name, function, options))
        return function
    return add


# ---- The switch, which is what cuts off a feed in practice


def feed(wire, version, seconds=9, **options):
    """Linux sends to 6 groups all the time. After each group's first datagram none may be missing."""
    ours, s = wire.ours, sender()
    any_groups, ssm = [f"239.1.0.{i}" for i in range(1, 6)], "232.1.1.1"
    switch = wire.switch = Switch(wire, version, **options)
    ours.do("bind 0 5000")
    ours.do("bind 1 5000")
    for group in any_groups:
        ours.do(f"join 0 {group}")
    ours.do(f"join 1 {ssm} {LINUX}")
    end, n = time.monotonic() + seconds, 0
    while time.monotonic() < end:
        n += 1
        for group in any_groups + [ssm]:
            s.sendto(str(n).encode(), (group, 5000))
        time.sleep(0.005)
    seen = defaultdict(list)
    for i in (0, 1):
        for _, group, _, text in ours.take(i):
            seen[group].append(int(text))
    print(f"      {len(switch.asked)} questions, {switch.lost} of {switch.count} reports lost, {n} datagrams each")
    need(len(switch.asked) >= seconds / switch.interval - 1 and switch.lost >= 3, "the test didn't test")
    for group in any_groups + [ssm]:
        got = seen[group]
        need(got and got == list(range(got[0], n + 1)), f"{group}: {len(got)} from {got[:1]}, cut {switch.cut[group]}")
        need(got[0] < n / 3, f"{group} came late: {got[0]} of {n}")
    # The switch is no dummy: without reports it stops each group.
    switch.deaf = True
    time.sleep(switch.member_time + 0.3)
    ours.take(0), ours.take(1)
    for group in any_groups + [ssm]:
        s.sendto(b"0", (group, 5000))
    need(not ours.take(0) and not ours.take(1), "the switch forwards what isn't reported")


for one, name in ((3, "IGMPv3"), (2, "IGMPv2")):
    check(f"switch: {name}, every second report lost")(lambda wire, one=one: feed(wire, one))
check("switch: IGMPv3, asks our address alone")(lambda wire: feed(wire, 3, alone=True))


@check("hostile: an old question to our address alone is answered, but changes no mode")
def alone(wire):
    # IGMPv1's and IGMPv2's general questions go to 224.0.0.1 (RFC 1112, appendix I, and RFC 2236, 9), and only there we
    # know that no router has forwarded it.
    ours, ssm = wire.ours, "232.1.1.1"
    ours.do("bind 0 5000")
    ours.do(f"join 0 {ssm} {LINUX}")
    time.sleep(1.5)
    for version, seconds in ((2, 0.8), (1, 10.5)):
        since = time.monotonic()
        ours.hear(query(version, 5, to=OURS))
        time.sleep(seconds)
        said = ours.said(since)
        need(said == [("IS_IN", ssm, (LINUX,))], f"IGMPv{version}: {said}")
    since = time.monotonic()
    ours.do(f"leave 0 {ssm} {LINUX}")
    time.sleep(1.5)
    need(all(it[0] == "BLOCK" or it[0] == "TO_IN" for it in ours.said(since)) and ours.said(since), f"{ours.said(since)}")


@check("switch: IGMPv1, every second report lost")
def oldest(wire):
    # Its answers may take 10 seconds (RFC 9776, 4.1.1), and one of two is lost.
    feed(wire, 1, seconds=32, member_time=22)


def leaving(wire, version):
    ours = wire.ours
    switch = wire.switch = Switch(wire, version, loses=False)
    time.sleep(0.1)
    for i in (0, 1):
        ours.do(f"bind {i} 5000")
        ours.do(f"join {i} 239.1.0.1")
    time.sleep(0.8)
    s = sender()
    s.sendto(b"a", ("239.1.0.1", 5000))
    need(len(ours.take(0)) == len(ours.take(1)) == 1, f"{version}: nothing comes")
    ours.do("leave 0 239.1.0.1")
    time.sleep(1)
    s.sendto(b"b", ("239.1.0.1", 5000))
    need(not ours.take(0) and len(ours.take(1)) == 1, f"{version}: the wrong socket is cut off")
    ours.do("leave 1 239.1.0.1")
    time.sleep(1)
    before = switch.cut["239.1.0.1"]
    s.sendto(b"c", ("239.1.0.1", 5000))
    need(not ours.take(0) and not ours.take(1), "it still comes")
    need(switch.cut["239.1.0.1"] == before + 1, f"{version}: the switch still forwards it")
    switch.over = True
    time.sleep(switch.interval)
    for i in (0, 1):
        ours.do(f"close {i}")


for one, name in (((3,), "IGMPv3"), ((2,), "IGMPv2"), ((2, 3), "an old querier, then a new one")):
    check(f"switch: {name}, a leave stops the feed, but not another socket's")(
        lambda wire, one=one: [leaving(wire, version) for version in one])


# ---- What we say


@check("reports: joining and leaving, twice each")
def changes(wire):
    ours = wire.ours
    ours.do("bind 0 5000")

    def told(line):
        since = time.monotonic()
        ours.do(line)
        time.sleep(1.3)
        return ours.said(since)

    need(told("join 0 239.1.1.1") == [("TO_EX", "239.1.1.1", ())] * 2, "joining")
    need(told(f"join 0 232.1.1.1 {LINUX}") == [("ALLOW", "232.1.1.1", (LINUX,))] * 2, "joining a source")
    need(told(f"join 0 232.1.1.1 {OTHER}") == [("ALLOW", "232.1.1.1", (OTHER,))] * 2, "another source")
    need(told(f"leave 0 232.1.1.1 {OTHER}") == [("BLOCK", "232.1.1.1", (OTHER,))] * 2, "leaving a source")
    need(told("leave 0 239.1.1.1") == [("TO_IN", "239.1.1.1", ())] * 2, "leaving")
    need(told("join 0 224.0.0.1") == [], "all systems is never reported")
    need(ours.do("join 0 232.9.9.9", None) == "needs a source", "SSM without a source")
    need(ours.do("join 0 10.1.0.7", None) == "no group", "no group")


@check("reports: the same as Linux's to questions of three versions")
def like_linux(wire):
    wire.is_apart = True  # With IGMPv2, Linux is silent if it hears our answer first.
    ours, groups = wire.ours, ["239.3.0.1", "239.3.0.2", "225.3.0.3"]
    sockets = [receiver(group, 6000) for group in groups] + [receiver("232.3.0.4", 6000, "10.1.0.77")]
    ours.do("bind 0 6000")
    for group in groups:
        ours.do(f"join 0 {group}")
    ours.do("join 0 232.3.0.4 10.1.0.77")
    time.sleep(2.5)

    def linux(since):
        said = []
        for when, frame in list(wire.from_linux):
            if when >= since and frame[12:14] == b"\x08\0" and frame[23] == 2:
                said += read_any(frame)
        return said

    def read_any(frame):
        head_len = (frame[14] & 15) * 4
        head = frame[14:14 + head_len]
        again = frame[:14] + head[:10] + b"\0\0" + ip4(OURS) + head[16:]  # As if it were ours.
        again += frame[14 + head_len:]
        fixed = bytearray(again)
        fixed[24:26] = struct.pack("!H", checksum(bytes(fixed[14:14 + head_len])))
        return read_igmp(bytes(fixed))

    for name, frame, seconds in (
            ("a general one", query(3, 5), 0.8), ("about a group", query(3, 5, "239.3.0.1"), 0.8),
            ("about a group's source", query(3, 5, "232.3.0.4", ["10.1.0.77"]), 0.8),
            ("about a group that nobody is in", query(3, 5, "239.3.0.9"), 0.8),
            ("IGMPv2, general", query(2, 5), 0.8), ("IGMPv2, a group", query(2, 5, "239.3.0.2"), 0.8)):
        since = time.monotonic()
        ours.hear(frame)
        os.write(wire.device, frame)
        time.sleep(seconds)
        a, b = Counter(ours.said(since)), Counter(linux(since))
        a = Counter(it for it in a.elements() if not it[1].startswith("224.0.0."))
        b = Counter(it for it in b.elements() if not it[1].startswith("224.0.0."))
        need(a == b, f"{name}: we say {dict(a)}, and Linux {dict(b)}")
    ours.do("leave 0 239.3.0.1")
    time.sleep(0.2)
    need(("LEAVE", "239.3.0.1", ()) in ours.said(), "no IGMPv2 leave")
    [it.close() for it in sockets]


@check("reports: 500 groups are told within the time, whatever address is asked")
def many(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    groups = [f"239.5.{i // 200}.{i % 200 + 1}" for i in range(500)]
    for group in groups:
        ours.do(f"join 0 {group}")
    time.sleep(2.5)
    for version, to in ((3, ALL), (3, OURS), (3, "239.5.1.1"), (2, ALL), (2, OURS)):
        since = time.monotonic()
        ours.hear(query(version, 10, to=to))
        time.sleep(1.4)
        said = [(when - since, it) for when, records in ours.reports if when >= since for it in records]
        what = "IS_EX" if version == 3 else "OLD"
        if to == "239.5.1.1":
            need(not said, "a general question to a group is answered (RFC 9776, 9.1)")
            continue
        need(Counter(it for _, it in said) == Counter((what, group, ()) for group in groups),
             f"{version} to {to}: {len(said)} answers, {Counter(it[0] for _, it in said)}")
        need(max(when for when, _ in said) < 1.05, f"the last came after {max(said)[0]:.2f} s")
        print(f"      IGMPv{version} to {to}: the last answer after {max(when for when, _ in said):.3f} s of 1 s")
    s = sender()
    for n, group in enumerate(groups):
        s.sendto(str(n).encode(), (group, 5000))
    need([it[1] for it in ours.take(0, 0.5)] == groups, "not all datagrams came")


# ---- Receiving


@check("receiving: two sockets for one group, ports, and leaving at once")
def two(wire):
    ours, s = wire.ours, sender()
    for i, port in ((0, 5000), (1, 5000), (2, 5001), (3, 5000)):
        ours.do(f"bind {i} {port}")
    for i in (0, 1, 2):
        ours.do(f"join {i} 239.1.1.1")
    s.sendto(b"hello", ("239.1.1.1", 5000))
    s.sendto(b"else", ("239.1.1.2", 5000))
    one = [(LINUX, "239.1.1.1", 5, "hello")]
    need((ours.take(0), ours.take(1), ours.take(2), ours.take(3)) == (one, one, [], []), "the wrong sockets got it")
    ours.do("leave 0 239.1.1.1")
    s.sendto(b"again", ("239.1.1.1", 5000))
    need((ours.take(0), len(ours.take(1))) == ([], 1), "after leaving")
    ours.do("close 1")
    s.sendto(b"over", ("239.1.1.1", 5000))
    need(ours.take(1) == [], "after closing")


@check("receiving: of two sources only the one that was named")
def one_source(wire):
    ours = wire.ours
    for i in (0, 1):
        ours.do(f"bind {i} 5000")
    ours.do(f"join 0 232.1.1.1 {OTHER}")
    ours.do(f"join 1 239.1.1.1 {LINUX}")
    for address in (LINUX, OTHER):
        for group in ("232.1.1.1", "239.1.1.1"):
            sender(address).sendto(address.encode(), (group, 5000))
    need(ours.take(0) == [(OTHER, "232.1.1.1", len(OTHER), OTHER)], "SSM")
    need(ours.take(1) == [(LINUX, "239.1.1.1", len(LINUX), LINUX)], "a source of another group")


@check("receiving: groups with one Ethernet address aren't mixed up")
def same_mac(wire):
    ours, s = wire.ours, sender()
    ours.do("bind 0 5000")
    ours.do("join 0 225.1.1.1")
    for first in range(225, 240):
        for second in (1, 129):
            s.sendto(b"x", (f"{first}.{second}.1.1", 5000))
    need([it[1] for it in ours.take(0)] == ["225.1.1.1"], "another group's came")


@check("receiving: 0 to 65507 bytes, whole or in fragments")
def sizes(wire):
    ours, s = wire.ours, sender()
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    for size in (0, 1, 18, 1472, 1473, 2960, 2961, 9000, 65507):
        s.sendto(b"y" * size, ("239.1.1.1", 5000))
        got = ours.take(0)
        need(got == [(LINUX, "239.1.1.1", size, "y" * min(size, 24))], f"{size}: {got}")


@check("receiving: strangers' fragments don't push out those of a source that we named")
def fragments(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do(f"join 0 232.1.1.1 {LINUX}")
    whole = udp_frame(LINUX, "232.1.1.1", 5000, b"z" * 2000)[34:]
    first = ip_frame(LINUX, "232.1.1.1", 17, whole[:1480], ident=7, place=0x2000)
    last = ip_frame(LINUX, "232.1.1.1", 17, whole[1480:], ident=7, place=185)
    ours.hear(first)
    for n in range(5000):
        ours.hear(ip_frame(f"10.1.{n // 250}.{n % 250 + 1}", "232.1.1.1", 17, b"q" * 1480, ident=n, place=0x2000))
        ours.hear(ip_frame(LINUX, "239.9.9.9", 17, b"q" * 1480, ident=n + 100, place=0x2000))
    ours.hear(last)
    need(ours.take(0, 0.5) == [(LINUX, "232.1.1.1", 2000, "z" * 24)], "it is lost")


@check("receiving: a full queue is counted, and only there")
def full(wire):
    ours, s = wire.ours, sender()
    for i in (0, 1):
        ours.do(f"bind {i} 500{i}")
        ours.do(f"join {i} 239.1.1.1")
    ours.do("hold")
    for n in range(1500):
        s.sendto(str(n).encode(), ("239.1.1.1", 5000))
        if n % 50 == 0:
            time.sleep(0.01)
    time.sleep(0.3)
    need(ours.do("dropped 0", None) == "476" and ours.do("dropped 1", None) == "0", ours.do("dropped 0", None))
    ours.do("go")
    need([it[3] for it in ours.take(0, 0.5)] == [str(n) for n in range(1024)], "not the first 1024")


@check("receiving: a datagram for a group in a frame for us alone")
def converted(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    frame = udp_frame(LINUX, "239.1.1.1", 5000, b"alone")
    ours.hear(OUR_MAC + frame[6:])
    ours.hear(bytes([2, 0, 0, 0, 0, 3]) + frame[6:])
    need(len(ours.take(0)) == 1, "one for us, and one for another station")


@check("receiving: wrong ones, and never an ICMP error or anything else in answer")
def wrong(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    time.sleep(2.3)
    before = len(ours.sent)
    right = udp_frame(LINUX, "239.1.1.1", 5000, b"x")
    for frame in (udp_frame(LINUX, "239.1.1.1", 5000, b"x", bad=1), udp_frame(LINUX, "239.1.1.1", 5001, b"x"),
                  udp_frame(LINUX, "239.1.1.7", 5000, b"x"), udp_frame("239.1.1.1", "239.1.1.1", 5000, b"x"),
                  udp_frame("0.0.0.0", "239.1.1.1", 5000, b"x"), udp_frame("255.255.255.255", "239.1.1.1", 5000, b"x"),
                  ip_frame(LINUX, "239.1.1.1", 6, b"\0\x50\x13\x88" + b"\0" * 8 + b"\x50\x02" + b"\0" * 6),
                  ip_frame(LINUX, "239.1.1.1", 1, b"\x08\0\xf7\xff\0\0\0\0"), ip_frame(LINUX, "239.1.1.1", 99, b"x" * 40),
                  *(right[:n] for n in range(len(right)))):
        ours.hear(frame)
    got = ours.take(0, 0.5)
    need(all(it[0] == "0.0.0.0" for it in got), f"{got}")
    need(len(ours.sent) == before, f"we answered: {[it[1].hex() for it in ours.sent[before:]]}")


# ---- Sending


@check("sending: Linux gets it, with a TTL of 1 or what was set, and we only if we want")
def sending(wire):
    ours, there = wire.ours, receiver("239.2.2.2", 7000)
    ours.do("bind 0 7000")
    ours.do("join 0 239.2.2.2")
    ours.do(f"send 0 {OURS} 239.2.2.2 7000 one")
    need(there.recvfrom(100) == (b"one", (OURS, 7000)), "Linux doesn't get it")
    need(ours.take(0) == [], "we get it, but loopback is off by default")
    ours.do("tune 0 0 0", "no")
    ours.do("tune 0 9 1")
    ours.do(f"send 0 {OURS} 239.2.2.2 7000 two")
    need(there.recvfrom(100)[0] == b"two" and [it[3] for it in ours.take(0)] == ["two"], "loopback is on")
    ttls = [frame[22] for _, frame in ours.sent if frame[23] == 17]
    need(ttls == [1, 9], f"TTLs {ttls}")
    need(all(frame[:6] == mac_of("239.2.2.2") for _, frame in ours.sent if frame[23] == 17), "the Ethernet address")
    need(not any(frame[12:14] == b"\x08\x06" for _, frame in ours.sent), "nobody has to be asked for an address")
    need(ours.do(f"send 0 {OURS} 10.1.0.1 7000 x", None) == "no group", "not to a host")
    need(ours.do(f"send 0 {OURS} 239.2.2.2 7000 {'x' * 1473}", None) == "too long", "not in fragments")
    ours.do(f"send 0 {OURS} 239.2.2.2 7000 {'x' * 1472}")
    need(there.recvfrom(2000)[0] == b"x" * 1472, "the longest")


# ---- Hostile


@check("hostile: questions that have to be ignored")
def ignored(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    time.sleep(2.3)
    since = time.monotonic()
    for frame in (query(3, 1, bad=1), query(2, 1, bad=1), query(3, 1, ttl=2), query(3, 1, ttl=0), query(1, ttl=64),
                  query(3, 1, alert=False), query(2, 1, alert=False), query(2, 1, extra=b"\0\0"),
                  query(3, 1, to="239.7.7.7"), query(3, 1, to="239.1.1.1"), query(3, 1, to="10.1.0.99", mac=OUR_MAC),
                  query(3, 1, "239.1.1.1", to="10.1.0.99", mac=OUR_MAC), query(3, 1, mac=bytes([2, 0, 0, 0, 0, 3])),
                  query(3, 1, "239.7.7.7"), *(query(3, 1)[:n] for n in range(50))):
        ours.hear(frame)
    time.sleep(0.5)
    need(ours.said(since) == [], f"{ours.said(since)}")
    # A lost byte too many, and one that is right.
    ours.hear(query(3, 1, extra=b"\1\2\3"))
    time.sleep(0.3)
    need(ours.said(since) == [("IS_EX", "239.1.1.1", ())], "a question with more bytes is right (RFC 9776, 4.1.10)")


@check("hostile: a flood of questions gives few answers")
def flood(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    for i in range(1, 11):
        ours.do(f"join 0 239.1.1.{i}")
    time.sleep(2.3)
    since, count = time.monotonic(), 0
    while time.monotonic() < since + 2:
        for code in (0, 1, 255):
            ours.hear(query(3, code))
            ours.hear(query(3, code, "239.1.1.3"))
            ours.hear(query(3, code, "239.1.1.3", [LINUX], to=OURS))
            count += 3
    time.sleep(0.3)
    said = Counter(it[1] for it in ours.said(since))
    seconds = time.monotonic() - since
    print(f"      {count} questions in {seconds:.1f} s, at most {max(said.values())} answers for a group")
    need(len(said) == 10 and max(said.values()) <= 2 * seconds * 10 + 2, f"{said}")
    s = sender()
    s.sendto(b"x", ("239.1.1.3", 5000))
    need(len(ours.take(0)) == 1, "the group doesn't work any more")


@check("hostile: the longest and the shortest times")
def times(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    time.sleep(2.3)
    since = time.monotonic()
    ours.hear(query(3, 255))  # More than 52 minutes. A shorter one goes before it.
    ours.hear(query(3, 0))
    time.sleep(0.3)
    need(ours.said(since) == [("IS_EX", "239.1.1.1", ())], f"{ours.said(since)}")


def forged(wire, version, is_new):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("bind 1 5000")
    ours.do("join 0 239.1.1.1")
    ours.do(f"join 1 232.1.1.1 {LINUX}")
    time.sleep(2.3)
    groups = ("232.1.1.1", "239.1.1.1")
    new = [("IS_IN", "232.1.1.1", (LINUX,)), ("IS_EX", "239.1.1.1", ())]
    old = [("OLDEST" if version == 1 else "OLD", it, ()) for it in groups]
    since = time.monotonic()
    ours.hear(query(version, 5))
    time.sleep(10.3 if version == 1 else 0.8)
    need(sorted(ours.said(since), key=lambda it: it[1]) == (new if is_new else old), f"{ours.said(since)}")
    since = time.monotonic()
    ours.hear(query(3, 5))
    time.sleep(0.8)
    need(sorted(ours.said(since), key=lambda it: it[1]) == (new if is_new else old), f"{ours.said(since)}")
    since = time.monotonic()
    ours.do(f"join 1 232.1.1.1 {OTHER}")
    time.sleep(0.1)
    said = ours.said(since)
    if is_new:
        need(said and said[0] == ("ALLOW", "232.1.1.1", (OTHER,)), f"{said}")
    else:
        need(not any(sources for _, _, sources in said), f"{said}")


for one in (1, 2):
    check(f"hostile: a forged IGMPv{one} question, with old modes")(lambda wire, one=one: forged(wire, one, False))
    check(f"hostile: a forged IGMPv{one} question, without old modes", "new")(lambda wire, one=one: forged(wire, one, True))


check("switch: IGMPv3, every second report lost, without old modes", "new")(lambda wire: feed(wire, 3))


@check("hostile: others' reports change nothing")
def reports(wire):
    ours = wire.ours
    ours.do("bind 0 5000")
    ours.do("join 0 239.1.1.1")
    time.sleep(2.3)
    since, before = time.monotonic(), ours.do("filter", None)
    ours.hear(query(3, 5))
    for kind, to, body in ((0x16, "239.1.1.1", ip4("239.1.1.1")), (0x17, ROUTERS, ip4("239.1.1.1")),
                           (0x12, "239.1.1.1", ip4("239.1.1.1")),
                           (0x22, ROUTERS3, b"\0\0\0\1\3\0\0\0" + ip4("239.1.1.1"))):
        message = struct.pack("!BBH", kind, 0, 0) + body
        ours.hear(ip_frame(LINUX, to, 2, message[:2] + struct.pack("!H", checksum(message)) + message[4:], 1, True))
    time.sleep(0.8)
    need(ours.said(since) == [("IS_EX", "239.1.1.1", ())], f"{ours.said(since)}")
    need(ours.do("filter", None) == before, "the filter has changed")
    sender().sendto(b"x", ("239.1.1.1", 5000))
    need(len(ours.take(0)) == 1, "nothing comes")


def main():
    if "MULTICAST" not in os.environ:
        os.environ["MULTICAST"] = "1"
        os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, *sys.argv])
    wire, failed = Wire(), 0
    for name, function, options in CHECKS:
        if sys.argv[1:] and not any(word in name for word in sys.argv[1:]):
            continue
        wire.switch, wire.is_apart, wire.from_linux[:] = None, False, []
        ours = wire.ours = Ours(wire, *options)
        try:
            function(wire)
            wire.ours = None
            ours.stop()
            print("ok   ", name, flush=True)
        except (Wrong, queue.Empty, OSError, subprocess.TimeoutExpired) as error:
            failed += 1
            print("WRONG", name, "\n     ", str(error)[:1500] or repr(error), ours.wrong[:1], flush=True)
            wire.ours = None
            ours.program.kill()
        if wire.switch:
            wire.switch.over = True
            time.sleep(wire.switch.interval)
    sys.exit(failed != 0)


if __name__ == "__main__":
    main()
