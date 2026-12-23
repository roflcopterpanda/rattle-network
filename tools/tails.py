#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Times the end of a message whose last segments get lost, with Linux's TCP as the receiver, the sender, or both.

Usage: tools/tails.py [ours] [HOST], as root, where HOST is the program of examples/host. With `ours` it only checks that our
sender is fast enough with Linux as the receiver, else it prints a table. It works in network namespaces of its own.
Each time runs from the first segment of the message to the arrival of the last text that the peer lacked.
"""

import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TAP, IFF_NO_PI = 2, 0x1000
OURS, LINUX, OTHER = "10.1.0.2", "10.1.0.1", "10.1.0.3"
MSS = 1448
CLONE_NEWNET = 0x40000000


def run(*command):
    subprocess.run(command, check=True)


def tap(name, address):
    device = open("/dev/net/tun", "r+b", buffering=0)
    fcntl.ioctl(device, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI))
    os.set_blocking(device.fileno(), False)
    run("ip", "addr", "add", address + "/24", "dev", name)
    run("ip", "link", "set", name, "up")
    return device


def text(frame):
    """The first sequence number of a TCP segment's text and its length."""
    if frame[12:14] != b"\x08\x00" or frame[23] != 6:
        return None
    ip = frame[14:14 + int.from_bytes(frame[16:18], "big")]
    tcp = ip[(ip[0] & 15) * 4:]
    return int.from_bytes(tcp[4:8], "big"), len(tcp) - (tcp[12] >> 4) * 4


def relay(sender, receiver, half, size, lost, again):
    """Passes frames on until the receiver has the message, and gives how long that took, or None after 20 s."""
    late, base, start = [], None, None
    has, upto, extra = set(), 0, again
    end = time.monotonic() + 20
    while time.monotonic() < end:
        now = time.monotonic()
        while late and late[0][0] <= now:
            _, target, frame, piece = late.pop(0)
            try:
                os.write(target.fileno(), frame)
            except OSError:
                pass
            if piece:
                has.update(range(piece[0] // MSS, -(-piece[1] // MSS)))
                if len(has) * MSS >= size:
                    return time.monotonic() - start
        wait = max(0, late[0][0] - now) if late else 0.01
        for source in select.select([sender, receiver], [], [], wait)[0]:
            try:
                frame = os.read(source.fileno(), 65536)
            except (BlockingIOError, ConnectionResetError):
                continue
            now, piece = time.monotonic(), text(frame)
            if source is sender and piece and piece[1]:
                base = piece[0] if base is None else base
                start = start or now
                at = (piece[0] - base) % 2**32
                piece = (at, at + piece[1])
                is_new = piece[1] > upto
                upto = max(upto, piece[1])
                if is_new and at >= size - lost * MSS:
                    continue
                if not is_new and extra:
                    extra = False
                    continue
            else:
                piece = None
            late.append((now + half, receiver if source is sender else sender, frame, piece))
    return None


def listener(address):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((address, 9))
    server.listen()
    return server


def in_far(make):
    """What `make` gives in the other namespace."""
    here, far = os.open("/proc/self/ns/net", os.O_RDONLY), os.open("/run/netns/far", os.O_RDONLY)
    os.setns(far, CLONE_NEWNET)
    try:
        return make()
    finally:
        os.setns(here, CLONE_NEWNET)
        os.close(here)
        os.close(far)


def one(pair, devices, host, rtt, count, lost, again):
    size = count * MSS
    if pair == "ours to Linux":
        near, server = devices[0], listener(LINUX)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        a.setblocking(False)
        b.setblocking(False)
        program = subprocess.Popen([host, str(b.fileno()), OURS + "/24", "-", "-", "send", LINUX, "9", str(size)],
                                   pass_fds=[b.fileno()], stderr=subprocess.DEVNULL)
        b.close()
        took = relay(a, near, rtt / 2, size, lost, again)
        program.kill()
        program.wait()
        a.close()
        server.close()
        return took
    # A child connects and sends, since that waits for the relay.
    server = in_far(lambda: listener(OTHER))
    child = os.fork()
    if child == 0:
        s = socket.create_connection((OTHER, 9), 20)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(bytes(size))
        time.sleep(30)
        os._exit(0)
    took = relay(devices[0], devices[1], rtt / 2, size, lost, again)
    os.kill(child, 9)
    os.waitpid(child, 0)
    server.close()
    return took


def main():
    is_check = "ours" in sys.argv[1:]
    rest = [a for a in sys.argv[1:] if a != "ours"]
    host = rest[0] if rest else os.path.join(os.path.dirname(__file__), "../bazel-bin/examples/host/host")
    if "TAILS" not in os.environ:
        os.environ["TAILS"] = "1"
        os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    os.makedirs("/run/netns", exist_ok=True)
    run("mount", "-t", "tmpfs", "tmpfs", "/run/netns")
    run("ip", "netns", "add", "far")
    devices = [tap("t0", LINUX), in_far(lambda: tap("t1", OTHER))]
    failed = False
    for pair in ["ours to Linux"] if is_check else ["ours to Linux", "Linux to Linux"]:
        for rtt in [0.02] if is_check else [0.0001, 0.001, 0.02, 0.1]:
            for again in [False, True]:
                for lost in [1, 2, 3]:
                    row = []
                    for count in range(lost, 11):
                        took = one(pair, devices, host, rtt, count, lost, again)
                        row.append("-" if took is None else f"{took * 1000:.0f}")
                        # Two round trips, 50 ms for a peer that waits before it acknowledges, one more round trip for each
                        # hole, and as much again since the machine may be busy. The timeout would take 200 ms or more.
                        if is_check and not again and (took is None or took > 0.18):
                            failed = True
                    name = f"{pair}, {rtt * 1000:g} ms, last {lost}{' and the next' if again else ''}"
                    print(f"{name}: {' '.join(['.'] * (lost - 1) + row)}", flush=True)
    sys.exit(failed)


main()
