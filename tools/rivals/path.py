#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Times servers of several stacks on one machine, each asked by the same client on Linux's sockets (linux.c).

    Linux, on or off    a veth pair, with its offloads as they come, or without any
    ours, TAP           through the C interface (ours.c)
    ours, AF_XDP        examples/shared in native mode, on a veth pair
    smoltcp, fastcp     compare/stack/src/bin/tap.rs, on a TAP device

Client and server have a processor each. For the times of round trips both ask over and over (busy), for otherwise these are
mostly the times to wake up two sleepers. For the rest they sleep, and the idle time of both processors in /proc/stat says how much
work it was: the system calls, copies, checksums and softirqs of both hosts, where Linux's side is the same client for all.

It needs root, ip, ethtool and cc, and clang for AF_XDP. It works in network namespaces of its own, so it changes nothing outside.
`tools/compare.sh path` builds all and runs it. Usage: path.py [ROUNDS]
Environment: OURS and SHARED name our C library's directory and examples/shared, TAPS the other programs (NAME=PATH in each line),
RATTLE_RAW a file for every number.
"""

import contextlib
import os
import re
import select
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(f"{HERE}/../..")
sys.path.insert(0, f"{ROOT}/tools/xdp")
import shared  # noqa: E402
from shared import PEER, US, Place, run  # noqa: E402

SERVER, CLIENT = 2, 3
TICK = os.sysconf("SC_CLK_TCK")
# What to do, by which name, at which port, how often, whether busily, and in which unit.
CASES = [
    ("TCP round trip, 64 bytes, busy, us", "round", 7, 40000, "busy"),
    ("UDP round trip, 64 bytes, busy, us", "udp", 7, 40000, "busy"),
    ("TCP round trip, 64 bytes, asleep, us", "round", 7, 20000, "idle"),
    ("UDP echoes, 64 bytes, 32 on their way, 1000/s", "window", 7, 300000, "idle"),
    ("TCP to the server, Gbit/s", "to", 9, 2 << 30, "idle"),
    ("TCP from the server, Gbit/s", "from", 19, 2 << 30, "idle"),
]
RESULTS = {}
KEPT = []


def note(what, stack, value):
    RESULTS.setdefault(what, {}).setdefault(stack, []).append(value)
    if path := os.environ.get("RATTLE_RAW"):
        with open(path, "a") as file:
            print(what, stack, value, sep="\t", file=file)


def on(processor):
    os.sched_setaffinity(0, {processor % os.cpu_count()})


def idle():
    """The seconds that both processors have slept."""
    with open("/proc/stat") as file:
        lines = {line.split()[0]: line.split()[1:] for line in file}
    return sum(int(n) for it in (SERVER, CLIENT) for n in lines[f"cpu{it % os.cpu_count()}"][3:5]) / TICK


def measure(stack, directory, mode, port_from=19):
    for name, what, port, count, how in CASES:
        if how != mode:
            continue
        port = port_from if what == "from" else port
        slept, start = idle(), time.monotonic()
        out = [float(it) for it in run(f"{directory}/linux {what} {how} {US} {port} {count}").split()]
        work = 2 * (time.monotonic() - start) - (idle() - slept)
        note(name, stack, out[0])
        if len(out) > 1:
            note(f"{name}, 99th percentile", stack, out[1])
        if mode == "idle":
            if port == 7:
                note(f"{name.rsplit(', ', 1)[0]}: CPU time of both, us each", stack, work * 1e6 / count)
            else:
                note(f"{name.rsplit(', ', 1)[0]}: CPU time of both, s/GB", stack, work * 1e9 / count)


@contextlib.contextmanager
def started(command, **options):
    on(SERVER)
    program = subprocess.Popen(command, **options)
    on(CLIENT)
    try:
        time.sleep(0.5)
        if program.poll() is not None:
            raise SystemExit(f"{command} ended with {program.returncode}")
        yield program
    finally:
        program.kill()
        program.wait()


@contextlib.contextmanager
def pair():
    """A veth pair between this namespace and one of the peer."""
    place = Place()
    try:
        yield place
    finally:
        place.sleeper.kill()
        place.sleeper.wait()
        os.close(place.home)
        os.close(place.away)
        subprocess.run(["ip", "link", "del", "x0"], stderr=subprocess.DEVNULL)


def linux(directory, mode, offloads):
    with pair() as place:
        words = "tso gso gro tx rx sg".split()
        # A pair as it comes has all but GRO, which isn't needed as segments come joined.
        values = " ".join(f"{it} {'on' if offloads == 'on' and it != 'gro' else 'off'}" for it in words)
        run(f"ethtool -K x0 {values}")
        with place.peer():
            run(f"ethtool -K x1 {values}")
        with started([f"{directory}/linux", "serve", mode, US]), place.peer():
            measure(f"Linux, {offloads}", directory, mode)


def awake():
    """A standard input that is ready all the time, but has nothing to read. So who waits for it too never sleeps."""
    ready, always = select.epoll(), os.eventfd(1)
    ready.register(always, select.EPOLLIN)
    # An epoll forgets a descriptor that is closed.
    KEPT.append(always)
    return os.dup(ready.fileno())


def xdp(directory, mode):
    with pair() as place:
        place.directory = directory
        on(SERVER)
        ours = shared.Ours(place, "native", directory, stdin=awake() if mode == "busy" else None)
        on(CLIENT)
        try:
            with place.peer():
                time.sleep(0.2)
                measure("ours, AF_XDP", directory, mode)
        finally:
            ours.program.kill()
            ours.program.wait()


def tap(directory, mode, stack, command, port_from):
    subprocess.run(["ip", "link", "del", "t0"], stderr=subprocess.DEVNULL)
    for line in ("ip tuntap add t0 mode tap", f"ip addr add {PEER}/24 dev t0", "ip link set t0 txqueuelen 1000 up", "ip link set lo up"):
        run(line)
    with started([*command, mode]):
        measure(stack, directory, mode, port_from)
    run("ip link del t0")


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 11
    if "RIVALS" not in os.environ:
        os.environ["RIVALS"] = "1"
        os.execvp("unshare", ["unshare", "--net", sys.executable, os.path.abspath(__file__), str(rounds)])
    with tempfile.TemporaryDirectory() as directory:
        lib = os.environ["OURS"]
        cc = f"{os.environ.get('CC', 'cc')} -std=gnu11 -O2 -Wall -Werror"
        run(f"{cc} -o {directory}/linux {HERE}/linux.c")
        run(f"{cc} -I{lib} -o {directory}/tap {HERE}/ours.c -L{lib} -lrattle_network -Wl,-rpath,{lib}")
        stacks = [lambda mode, it=it: linux(directory, mode, it) for it in ("off", "on")]
        ours = [f"{ROOT}/tools/tap.py", "t0", f"{directory}/tap", f"{US}/24"]
        stacks.append(lambda mode: tap(directory, mode, "ours, TAP", ours, 19))
        if program := os.environ.get("SHARED"):
            shared.can_run()
            shared.compile_all(directory)
            run(f"cp {program} {directory}/shared")
            stacks.append(lambda mode: xdp(directory, mode))
        for line in os.environ.get("TAPS", "").splitlines():
            name, _, path = line.partition("=")
            stacks.append(lambda mode, it=(name, path): tap(directory, mode, f"{it[0]}, TAP", [it[1], "t0", US], 80))
        for n in range(rounds):
            for mode in ("busy", "idle"):
                for k in range(len(stacks)):
                    stacks[(k + n) % len(stacks)](mode)
    names = list(dict.fromkeys(it for all_ in RESULTS.values() for it in all_))
    print(f"{f'best and median of {rounds} rounds':62}", *(f"{it:>16}" for it in names))
    for what, all_ in RESULTS.items():
        best = max if re.search("/s$", what) and "s/GB" not in what else min
        cells = (f"{best(it):.2f} {statistics.median(it):.2f}" if (it := all_.get(name)) else "-" for name in names)
        print(f"{what:62}", *(f"{it:>16}" for it in cells))


if __name__ == "__main__":
    main()
