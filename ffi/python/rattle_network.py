# SPDX-License-Identifier: MIT
"""rattle-network from Python, with ctypes. It has only what the example needs. See rattle_network.h for the rest.

Usage: python3 ffi/python/rattle_network.py LIBRARY, with the file that tools/ffi.sh makes. Two stacks greet each other.
"""

import ctypes as c
import ipaddress
import os
import sys
import time


class Address(c.Structure):
    _fields_ = [("version", c.c_uint8), ("bytes", c.c_uint8 * 16)]

    @classmethod
    def of(cls, text):
        it = ipaddress.ip_address(text)
        return cls(it.version, (c.c_uint8 * 16)(*it.packed))


NUMBERS = """version is_ethernet mtu connections stream_bytes listeners sockets datagrams datagram_bytes groups members group_sockets
group_datagrams group_bytes neighbors waiting messages message_bytes parts part_bytes long_datagrams long_bytes min_timeout ack_delay time_wait
tail_probe""".split()


class Settings(c.Structure):
    _fields_ = [
        *[(name, c.c_uint32) for name in NUMBERS],
        ("user_timeout", c.c_uint64),
        ("keep_alive", c.c_uint64),
        *[(name, c.c_uint32) for name in "timestamps sack congestion cubic nagle old_modes".split()],
        ("memory_limit", c.c_uint64),
        ("mac", c.c_uint8 * 6),
        ("unused", c.c_uint8 * 2),
        ("keys", c.c_uint64 * 4),
    ]


class Made(c.Structure):
    _fields_ = [("status", c.c_int32), ("stack", c.c_void_p)]


class Id(c.Structure):
    _fields_ = [("status", c.c_int32), ("id", c.c_uint64)]


class Event(c.Structure):
    _fields_ = [("status", c.c_int32), ("kind", c.c_uint32), ("id", c.c_uint64)]


# What each function gives, and what it takes after the stack.
FUNCTIONS = {
    "rn_add_address": (c.c_int32, [c.POINTER(Address), c.c_uint8]),
    "rn_receive": (Event, [c.c_uint64, c.c_char_p, c.c_size_t]),
    "rn_buffer_bytes": (c.c_int64, []),
    "rn_transmit": (c.c_int64, [c.c_uint64, c.c_char_p, c.c_size_t]),
    "rn_deadline": (c.c_uint64, []),
    "rn_tcp_connect": (Id, [c.c_uint64, c.POINTER(Address), c.c_uint16, c.c_uint16]),
    "rn_tcp_listen": (c.c_int32, [c.c_uint32, c.POINTER(Address), c.c_uint16]),
    "rn_tcp_accept": (Id, []),
    "rn_tcp_write": (c.c_int64, [c.c_uint64, c.c_char_p, c.c_size_t]),
    "rn_tcp_read": (c.c_int64, [c.c_uint64, c.c_char_p, c.c_size_t]),
    "rn_tcp_release": (c.c_int32, [c.c_uint64, c.c_uint64, c.c_uint64]),
    "rn_free": (c.c_int32, []),
}


class NetworkError(Exception):
    """Its argument is a code of rattle_network.h."""


def checked(it):
    status = getattr(it, "status", it)
    if status < 0:
        raise NetworkError(status)
    return it


def now():
    return time.monotonic_ns() // 1000


class Stack:
    def __init__(self, library, address, prefix):
        self.library, self.stack = library, None
        library.rn_new.restype, library.rn_new.argtypes = Made, [c.POINTER(Settings)]
        for name, (result, arguments) in FUNCTIONS.items():
            function = getattr(library, name)
            function.restype, function.argtypes = result, [c.c_void_p, *arguments]
        settings = Settings()
        checked(library.rn_settings_default(c.byref(settings)))
        settings.keys = (c.c_uint64 * 4).from_buffer_copy(os.urandom(32))
        self.stack = checked(library.rn_new(c.byref(settings))).stack
        self.buffer = c.create_string_buffer(checked(library.rn_buffer_bytes(self.stack)))
        checked(library.rn_add_address(self.stack, c.byref(Address.of(address)), prefix))

    def __del__(self):
        if self.stack:
            self.library.rn_free(self.stack)

    def transmit(self):
        """The packets that it has to send now."""
        while n := checked(self.library.rn_transmit(self.stack, now(), self.buffer, len(self.buffer))):
            yield self.buffer.raw[:n]

    def receive(self, packet):
        checked(self.library.rn_receive(self.stack, now(), packet, len(packet)))

    def connect(self, address, port):
        return checked(self.library.rn_tcp_connect(self.stack, now(), c.byref(Address.of(address)), 0, port)).id

    def listen(self, port, address=None):
        """None is for all our addresses. "0.0.0.0" and "::" aren't, and are refused, as are "127.0.0.1" and "::1"."""
        checked(self.library.rn_tcp_listen(self.stack, 0, None if address is None else c.byref(Address.of(address)), port))

    def accept(self):
        it = self.library.rn_tcp_accept(self.stack)
        return None if it.status else it.id

    def write(self, connection, text):
        return checked(self.library.rn_tcp_write(self.stack, connection, text, len(text)))

    def read(self, connection):
        """b"" is for nothing yet. The error -21 says that the peer has closed and all is read, also once the connection is over, and -20
        that it is over and the peer hadn't closed, so there may have been more."""
        buffer = c.create_string_buffer(4096)
        return buffer.raw[:checked(self.library.rn_tcp_read(self.stack, connection, buffer, len(buffer)))]

    def release(self, connection):
        checked(self.library.rn_tcp_release(self.stack, now(), connection, 0))


def main():
    library = c.CDLL(sys.argv[1])
    client, server = Stack(library, "10.0.0.1", 24), Stack(library, "10.0.0.2", 24)
    for inner in "0.0.0.0", "127.0.0.1", "::", "::1":
        try:
            server.listen(7, inner)
            raise AssertionError(inner)
        except NetworkError as error:
            assert error.args == (-11,)
    server.listen(7)
    asked, taken, back = client.connect("10.0.0.2", 7), None, b""
    client.write(asked, b"Hello from Python")
    while len(back) < 17:
        for packet in client.transmit():
            server.receive(packet)
        taken = taken or server.accept()
        if taken:
            server.write(taken, server.read(taken))
        for packet in server.transmit():
            client.receive(packet)
        back += client.read(asked)
    print(back.decode())
    client.release(asked)
    try:
        client.read(asked)
    except NetworkError as error:
        assert error.args == (-9,)


if __name__ == "__main__":
    main()
