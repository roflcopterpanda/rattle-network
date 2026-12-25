#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Opens a TAP device and runs a program with it, since Rattle's os::linux has no ioctl that does so.

Usage: tools/tap.py [--loss PERCENT] [--burst FRAMES] [--copy PERCENT] [--late PERCENT] [--delay MILLISECONDS]
                    [--count FILE] [--offload send|both] DEVICE PROGRAM [ARGUMENT ...]
The device's descriptor becomes the program's first argument. Without options the program gets the device itself. With
one of them it gets a socket instead, and this passes the frames between both while it loses some of them, sends some
twice, or holds some back for 1 to 10 ms, so that others overtake them. With --burst, whatever is lost takes the next
frames of that direction with it, if they come within 100 ms. --delay is for each direction. --count adds a line to the file at the end: how many
segments had blocks of selective acknowledgments, first those of the program and then those for it.
With --offload each frame has Linux's `struct virtio_net_hdr` in front, and :send or :both follows the descriptor. Then the program
may write many TCP segments as one frame, and with `both` it also gets such frames, and frames without a checksum.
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

TUNSETIFF, TUNSETOFFLOAD = 0x400454CA, 0x400454D0
IFF_TAP, IFF_NO_PI, IFF_VNET_HDR = 2, 0x1000, 0x4000
TUN_F_CSUM, TUN_F_TSO4, TUN_F_TSO6 = 1, 2, 4


# The longest frame, with a header of Linux's.
LONGEST = 10 + 14 + 65535


def has_blocks(frame):
    """Whether this is a TCP segment over IPv4 with the option 5."""
    if frame[12:14] != b"\x08\x00" or frame[23] != 6:
        return False
    tcp = frame[14 + (frame[14] & 15) * 4:]
    rest = tcp[20:(tcp[12] >> 4) * 4]
    while rest and rest[0] != 0:
        if rest[0] == 5:
            return True
        rest = rest[1:] if rest[0] == 1 else rest[max(rest[1], 2):] if len(rest) > 1 else b""
    return False


def relay(device, end, options):
    """Passes frames both ways until the program ends."""
    late, count = [], 0
    dice = random.Random(options.seed)
    gone, until = {device: 0, end: 0}, {device: 0, end: 0}
    while options.program.poll() is None:
        timeout = max(0, late[0][0] - time.monotonic()) if late else 0.2
        ready, _, _ = select.select([device, end], [], [], timeout)
        for source in ready:
            target = end if source is device else device
            for _ in range(64):
                try:
                    frame = os.read(source.fileno(), LONGEST)
                except (BlockingIOError, ConnectionResetError):
                    # Nothing more now, or the program has ended with frames unread.
                    break
                if not frame:
                    break
                if options.count and has_blocks(frame[10 if options.offload else 0:]):
                    options.blocks[source is device] += 1
                # Without a limit in time a single ACK for each of our repeats would be lost, eight times in a row.
                if gone[source] > 0 and time.monotonic() < until[source]:
                    gone[source] -= 1
                    continue
                for _ in range(2 if dice.random() * 100 < options.copy else 1):
                    if dice.random() * 100 < options.loss:
                        gone[source], until[source] = options.burst - 1, time.monotonic() + 0.1
                        continue
                    delay = options.delay / 1000
                    if dice.random() * 100 < options.late:
                        delay += dice.uniform(0.001, 0.01)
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
    for name in ["loss", "copy", "late", "delay"]:
        parser.add_argument("--" + name, type=float, default=0)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--burst", type=int, default=1)
    parser.add_argument("--count")
    parser.add_argument("--offload", choices=["send", "both"])
    parser.add_argument("device")
    parser.add_argument("command")
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    options.blocks = [0, 0]
    device = open("/dev/net/tun", "r+b", buffering=0)
    flags = IFF_TAP | IFF_NO_PI | (IFF_VNET_HDR if options.offload else 0)
    fcntl.ioctl(device, TUNSETIFF, struct.pack("16sH22x", options.device.encode(), flags))
    if options.offload:
        fcntl.ioctl(device, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 if options.offload == "both" else 0)
    suffix = ":" + options.offload if options.offload else ""
    os.set_blocking(device.fileno(), False)
    command = [options.command, None, *options.arguments]
    if not (options.loss or options.copy or options.late or options.delay or options.count):
        os.set_inheritable(device.fileno(), True)
        command[1] = str(device.fileno()) + suffix
        os.execv(options.command, command)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    for end in [ours, theirs]:
        end.setblocking(False)
        end.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 22)
    command[1] = str(theirs.fileno()) + suffix
    options.program = subprocess.Popen(command, pass_fds=[theirs.fileno()])
    theirs.close()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        relay(device, ours, options)
    finally:
        options.program.kill()
        if options.count:
            with open(options.count, "a") as file:
                print(*options.blocks, file=file)
    sys.exit(options.program.wait())


main()
