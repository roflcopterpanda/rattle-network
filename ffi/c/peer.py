# SPDX-License-Identifier: MIT
"""Linux's side for host.c, by Linux's own sockets. Usage: peer.py echo ADDRESS | sink ADDRESS BYTES"""

import socket
import sys
import threading


def family():
    return socket.AF_INET6 if ":" in sys.argv[2] else socket.AF_INET


def echo_udp(address):
    s = socket.socket(family(), socket.SOCK_DGRAM)
    s.settimeout(3)
    s.connect((address, 7))
    for n in [0, 1, 100, 1452, 1472, 1473, 5000, 65507]:
        text = bytes((i * 7 + n) % 256 for i in range(n))
        s.send(text)
        assert s.recv(65536) == text, n


def echo_tcp(address, size, count):
    wrong = []

    def one(k):
        text = bytes((i * 31 + (i >> 8) + k) % 256 for i in range(65536)) * (size // 65536 + 1)
        text = text[:size]
        s = socket.create_connection((address, 7), 20)
        s.settimeout(60)

        def send():
            s.sendall(text)
            s.shutdown(socket.SHUT_WR)

        sender = threading.Thread(target=send)
        sender.start()
        got = bytearray()
        while piece := s.recv(1 << 16):
            got += piece
        sender.join()
        if got != text:
            wrong.append((k, len(got)))

    threads = [threading.Thread(target=one, args=(k,)) for k in range(count)]
    [it.start() for it in threads]
    [it.join() for it in threads]
    assert not wrong, wrong


def sink(address, size):
    s = socket.create_server((address, 9000), family=family())
    s.settimeout(30)
    c, _ = s.accept()
    c.settimeout(30)
    at = 0
    text = bytes(range(251)) * 5000
    while piece := c.recv(1 << 20):
        first = at % 251
        assert piece == text[first:first + len(piece)], at
        at += len(piece)
    assert at == size, at


if sys.argv[1] == "echo":
    echo_udp(sys.argv[2])
    echo_tcp(sys.argv[2], 20_000_000, 1)
    echo_tcp(sys.argv[2], 300_000, 20)
else:
    sink(sys.argv[2], int(sys.argv[3]))
