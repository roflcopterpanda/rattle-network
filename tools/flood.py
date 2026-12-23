#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Sends SYNs from forged addresses of 198.18.0.0/15 (RFC 2544), as root, to test a host on a TAP device.

Usage: tools/flood.py ADDRESS PORT RATE SECONDS, where RATE is per second.
"""

import random
import socket
import struct
import sys
import time


def total(data):
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def syn(to, port):
    source = bytes([198, random.choice([18, 19]), random.randrange(256), random.randrange(1, 255)])
    ports, numbers = struct.pack("!HH", random.randrange(1024, 65536), port), struct.pack("!II", random.getrandbits(32), 0)
    start = ports + numbers + struct.pack("!BBH", 6 << 4, 2, 65535)
    end = struct.pack("!H", 0) + struct.pack("!BBH", 2, 4, 1460)
    check = total(source + to + struct.pack("!BBH", 0, 6, 24) + start + b"\0\0" + end)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 44, 0, 0, 64, 6, 0) + source + to
    return ip + start + struct.pack("!H", check) + end


def main():
    address, port, rate, seconds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    packets = [syn(socket.inet_aton(address), port) for _ in range(20000)]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    start, sent = time.monotonic(), 0
    while (now := time.monotonic() - start) < seconds:
        while sent < now * rate:
            try:
                s.sendto(packets[sent % len(packets)], (address, 0))
            except OSError:
                pass  # The device's queue is full.
            sent += 1
        time.sleep(0.001)
    print(sent, "SYNs")


main()
