#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Opens a TAP device and runs a program with it, since Rattle's os::linux has no ioctl that does so.

Usage: tools/tap.py [--loss PERCENT] [--copy PERCENT] [--late PERCENT] DEVICE PROGRAM [ARGUMENT ...]
The device's descriptor becomes the program's first argument. Without options the program gets the device itself. With
one of them it gets a socket instead, and this passes the frames between both while it loses some of them, sends some
twice, or holds some back for 1 to 10 ms, so that others overtake them.
"""

import argparse
import fcntl
import heapq
import os
import random
import select
import signal
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TAP, IFF_NO_PI = 2, 0x1000


def relay(device, end, options):
    """Passes frames both ways until the program ends."""
    late, count = [], 0
    dice = random.Random(options.seed)
    while options.program.poll() is None:
        timeout = max(0, late[0][0] - time.monotonic()) if late else 0.2
        ready, _, _ = select.select([device, end], [], [], timeout)
        for source in ready:
            target = end if source is device else device
            for _ in range(64):
                try:
                    frame = os.read(source.fileno(), 65536)
                except (BlockingIOError, ConnectionResetError):
                    # Nothing more now, or the program has ended with frames unread.
                    break
                if not frame:
                    break
                for _ in range(2 if dice.random() * 100 < options.copy else 1):
                    if dice.random() * 100 < options.loss:
                        continue
                    delay = dice.uniform(0.001, 0.01) if dice.random() * 100 < options.late else 0
                    count += 1
                    heapq.heappush(late, (time.monotonic() + delay, count, target, frame))
        while late and late[0][0] <= time.monotonic():
            _, _, target, frame = heapq.heappop(late)
            try:
                os.write(target.fileno(), frame)
            except (BlockingIOError, OSError):
                pass


def main():
    parser = argparse.ArgumentParser()
    for name in ["loss", "copy", "late"]:
        parser.add_argument("--" + name, type=float, default=0)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("device")
    parser.add_argument("command")
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    device = open("/dev/net/tun", "r+b", buffering=0)
    fcntl.ioctl(device, TUNSETIFF, struct.pack("16sH22x", options.device.encode(), IFF_TAP | IFF_NO_PI))
    os.set_blocking(device.fileno(), False)
    command = [options.command, None, *options.arguments]
    if not (options.loss or options.copy or options.late):
        os.set_inheritable(device.fileno(), True)
        command[1] = str(device.fileno())
        os.execv(options.command, command)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    for end in [ours, theirs]:
        end.setblocking(False)
        end.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 22)
    command[1] = str(theirs.fileno())
    options.program = subprocess.Popen(command, pass_fds=[theirs.fileno()])
    theirs.close()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        relay(device, ours, options)
    finally:
        options.program.kill()
    sys.exit(options.program.wait())


main()
