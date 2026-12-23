#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Times our stack over AF_XDP and over TAP, and smoltcp over TAP, each against Linux's sockets (timing.c).

It needs what shared.py needs, and cargo. Usage: tools/xdp/timing.py [ROUNDS]
AF_XDP goes over a veth pair and copies frames, so this says little about a real card: there is no interrupt, no DMA and no
wire, and each frame passes a namespace. With TAP the peer is Linux itself, so each frame crosses one device in both cases.
"""

import os
import queue
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
import shared  # noqa: E402
from shared import HERE, PEER, ROOT, US, Ours, Place, run  # noqa: E402

GROUP, COUNT = "239.1.2.3", 20000
OURS, CLIENT = 2, 3
TAP = f"{ROOT}/compare/stack/target/release/tap"


def group_times(sender, read, count=5000):
    """How long it takes from sending a datagram to a group until the program's line about it is read. One each 200 us or more."""
    sent, times = [0.0] * count, []

    def reading():
        while len(times) < count:
            try:
                line = read()
            except queue.Empty:
                line = None
            if line is None:
                return
            words = line.split()
            if len(words) == 5 and words[2] == GROUP and words[4].isdigit():
                times.append((time.perf_counter() - sent[int(words[4])]) * 1e6)

    thread = threading.Thread(target=reading)
    thread.start()
    for i in range(count):
        sent[i] = time.perf_counter()
        sender.sendto(b"%d" % i, (GROUP, 5000))
        time.sleep(200e-6)
    thread.join(3)
    times.sort()
    if len(times) < count * 0.99:
        raise shared.Wrong(f"{len(times)} of {count} came")
    return times[len(times) // 2], times[len(times) * 99 // 100]


def sender_at():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(PEER))
    return s


class Results(dict):
    def note(self, stack, what, value):
        self.setdefault(what, {}).setdefault(stack, []).append(value)

    def measure(self, stack, directory, group, wanted):
        def one(what, port, count):
            return [float(it) for it in run(f"{directory}/timing {what} {US} {port} {count}").split()]

        for name, what, port, count in (("TCP, 64 bytes there and back", "round", 7, COUNT), ("UDP, 64 bytes there and back", "udp", 7, COUNT)):
            if what in wanted:
                median, p99 = one(what, port, count)
                self.note(stack, f"{name}, us", median)
                self.note(stack, f"{name}, us, p99", p99)
        if "window" in wanted:
            self.note(stack, "UDP echoes of 64 bytes, 1000 a second", one("window", 7, 200000)[0] / 1000)
        if "to" in wanted:
            self.note(stack, "TCP to us, Gbit/s", one("to", 9, 1 << 30)[0])
        if "from" in wanted:
            self.note(stack, "TCP from us, Gbit/s", one("from", 19 if stack.startswith("AF_XDP") else 80, 1 << 30)[0])
        if group:
            median, p99 = group
            self.note(stack, "a datagram to a group until the program's line, us", median)
            self.note(stack, "a datagram to a group until the program's line, us, p99", p99)

    def show(self):
        for what, all_ in self.items():
            print(what)
            for stack, values in all_.items():
                print(f"    {stack:<18} {statistics.median(values):8.1f}   ({min(values):.1f} to {max(values):.1f}, {len(values)} runs)")


def on(processor):
    """What this thread starts from now on runs there. Otherwise the times depend on where the scheduler puts both sides."""
    os.sched_setaffinity(0, {processor % os.cpu_count()})


def xdp(results, directory, mode):
    subprocess.run(["ip", "link", "del", "t0"], stderr=subprocess.DEVNULL)
    place = Place()
    place.directory = directory
    ours = None
    try:
        on(OURS)
        ours = Ours(place, mode, directory)
        on(CLIENT)
        with place.peer():
            sender = sender_at()
        ours.do("bind 1 5000")
        ours.do(f"join 1 {GROUP}")
        time.sleep(0.1)
        ours.raw = queue.Queue()
        group = group_times(sender, lambda: ours.raw.get(timeout=3))
        ours.do("close 1")
        with place.peer():
            results.measure(f"AF_XDP, {mode}", directory, group, ("round", "udp", "window", "to", "from"))
        ours.stop()
    finally:
        for it in ([ours.program] if ours else []) + [place.sleeper]:
            it.kill()
            it.wait()
        for it in (place.home, place.away):
            os.close(it)
        subprocess.run(["ip", "link", "del", "x0"], stderr=subprocess.DEVNULL)


def tap(results, directory, stack):
    subprocess.run(["ip", "link", "del", "t0"], stderr=subprocess.DEVNULL)
    for command in ("ip tuntap add t0 mode tap", f"ip addr add {PEER}/24 dev t0", "ip link set t0 txqueuelen 1000 up", "ip link set lo up",
                    "ip route add 224.0.0.0/4 dev t0"):
        run(command)

    def started(command, **options):
        on(OURS)
        program = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, **options)
        on(CLIENT)
        time.sleep(1)
        return program

    host = [f"{ROOT}/tools/tap.py", "t0"]
    if stack == "smoltcp, TAP":
        program = started([TAP, "t0", US])
        try:
            group = group_times(sender_at(), lambda: program.stdout.readline() or None)
            results.measure(stack, directory, group, ("round", "udp", "window", "to", "from"))
        finally:
            program.kill()
            program.wait()
        return
    read, write = os.pipe()
    os.set_blocking(read, False)
    program = started([*host, f"{ROOT}/bazel-bin/examples/groups/groups", f"{US}/24", "fe80::2"], stdin=read)
    try:
        os.write(write, f"bind 1 5000\njoin 1 {GROUP}\n".encode())
        time.sleep(0.2)
        group = group_times(sender_at(), lambda: program.stdout.readline() or None)
    finally:
        program.kill()
        program.wait()
    program = started([*host, f"{ROOT}/bazel-bin/examples/host/host", f"{US}/24", "-", "-", "serve"])
    try:
        results.measure(stack, directory, group, ("round", "udp", "window", "to", "from"))
    finally:
        program.kill()
        program.wait()


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    if "XDP_TIMING" not in os.environ:
        subprocess.run(["cargo", "build", "--release", "--features", "tap", "--bin", "tap"], cwd=f"{ROOT}/compare/stack", check=True)
        os.environ["XDP_TIMING"] = "1"
        os.execvp("unshare", ["unshare", "--net", sys.executable, os.path.abspath(__file__), str(rounds)])
    results = Results()
    with tempfile.TemporaryDirectory() as directory:
        shared.compile_all(directory)
        run(f"cc -O2 -Wall -o {directory}/timing {HERE}/timing.c")
        print("load before:", open("/proc/loadavg").read().strip())
        for _ in range(rounds):
            xdp(results, directory, "native")
            xdp(results, directory, "generic")
            tap(results, directory, "ours, TAP")
            tap(results, directory, "smoltcp, TAP")
        print("load after: ", open("/proc/loadavg").read().strip())
    results.show()


if __name__ == "__main__":
    main()
