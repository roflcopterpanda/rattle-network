/* SPDX-License-Identifier: MIT  * rattle-network for C: TCP, UDP, multicast, IP and Ethernet in one library, which does no
 * I/O.  * You hand in what your network card or tunnel received, and take out what it is to send:  *     for (;;) {
 * while ((n = read(card, buffer, size)) > 0) rn_receive(stack, now(), buffer, n);         ... your own calls ...
 * while ((n = rn_transmit(stack, now(), buffer, size)) > 0) write(card, buffer, n);         poll(card, until
 * rn_deadline(stack));     }  * What you must keep to, since nothing can check it: - A pointer is null where this file
 * allows that, or else it is good for its length. What it points to is aligned, and no other   thread writes to it during
 * the call. Buffers of one call don't overlap each other or the stack. Null with a length of 0 is an   empty buffer. A
 * length is below 2^63. - A `rn_stack *` is null or came from rn_new. Two threads don't use one stack at the same time.
 * Different stacks are independent. - Don't call from a signal handler that may have interrupted a call, and don't unload
 * the library. All else is checked: whatever the numbers are, a call does what is said here or gives an error, and changes
 * nothing that isn't said.  * Times are in microseconds, of a clock that doesn't jump, such as CLOCK_MONOTONIC. A time that
 * is earlier than the last one counts as the last one. From 2^63 on it is RN_TIME. Ports are in the order of your machine,
 * and addresses in the network's.  * This interface may change until version 1.0 of the library. rn_version says which one
 * the library has. */
#ifndef RATTLE_NETWORK_H
#define RATTLE_NETWORK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RN_VERSION 1

/* A code never changes its meaning. */
enum {
    RN_OK = 0,
    RN_NULL = -1,          /* The stack or the settings are null. */
    RN_FREED = -2,         /* The stack was freed. */
    RN_BAD_VERSION = -3,   /* The settings are another version's. */
    RN_SETTING = -4,       /* A setting is out of its range. */
    RN_KEYS = -5,          /* keys[0] and keys[1] are both 0, or keys[2] and keys[3] are. */
    RN_MEMORY = -6,        /* It needs more than memory_limit, or more than there is. */
    RN_TIME = -7,          /* The time is 2^63 or later. */
    RN_INDEX = -8,         /* There is no such socket or listener. */
    RN_STALE = -9,         /* The connection was released, or there never was one with this id. */
    RN_BUFFER = -10,       /* The buffer is shorter than rn_buffer_bytes says. */
    RN_ADDRESS = -11,      /* It is null, its version is neither 4 nor 6, or an address of that kind can't be used here. */
    RN_PREFIX = -12,       /* The prefix is longer than the address. */
    RN_PORT = -13,         /* The port is 0. */
    RN_IN_USE = -14,       /* It is taken already, or no port is free. */
    RN_NOT_BOUND = -15,    /* The socket has no port. */
    RN_UNREACHABLE = -16,  /* We have no address of its version, or nothing can be sent there: it is 127.0.0.1 or the like, or a group. */
    RN_TOO_LONG = -17,     /* The datagram is too long for UDP. */
    RN_FULL = -18,         /* There is no room now. */
    RN_NOTHING = -19,      /* There is nothing to take. */
    RN_CLOSED = -20,       /* The connection is over, or takes no more text. */
    RN_END = -21,          /* The peer has closed, and all is read. */
    RN_NOT_MEMBER = -22,   /* The socket isn't in this group. */
    RN_NEEDS_SOURCE = -23  /* This group is only for those who name a source. */
};

typedef struct rn_stack rn_stack;

/* An IPv4 address is in the first four bytes. */
typedef struct {
    uint8_t version; /* 4 or 6 */
    uint8_t bytes[16];
} rn_address;

/* Fill it with rn_settings_default, change what you need, and add the keys. Flags are 0 for no, and else yes. */
typedef struct {
    uint32_t version;     /* RN_VERSION */
    uint32_t is_ethernet; /* Whether you pass Ethernet frames, without their checksum, or else IP packets. */
    uint32_t mtu;         /* The longest IP packet: from 1280 to 65535. */
    /* TCP. Each connection has two buffers of stream_bytes, which is from 1 to 2^30. */
    uint32_t connections; /* Up to 2^20, as all counts below unless another limit is given. */
    uint32_t stream_bytes;
    uint32_t listeners;
    /* UDP. Each socket has two queues, each for so many datagrams (from 1) and bytes (up to 2^30). */
    uint32_t sockets;
    uint32_t datagrams;
    uint32_t datagram_bytes;
    /* Multicast. Each socket has a queue for what comes. All share one for what goes out. */
    uint32_t groups;
    uint32_t members; /* How many sockets can join one group: up to 64. */
    uint32_t group_sockets;
    uint32_t group_datagrams; /* from 1 */
    uint32_t group_bytes;     /* up to 2^30 */
    /* Ethernet: how many neighbors we remember, which should be more than there are gateways, and how many packets wait for a
     * neighbor to answer. */
    uint32_t neighbors;
    uint32_t waiting;
    uint32_t messages;      /* ICMP: from 1 */
    uint32_t message_bytes; /* up to 2^30 */
    /* IP fragments: how many datagrams are joined at a time (from 1) and how long (up to 65535), and what waits to be split. */
    uint32_t parts;
    uint32_t part_bytes;
    uint32_t long_datagrams; /* from 1 */
    uint32_t long_bytes;     /* up to 2^30 */
    /* TCP's timers. */
    uint32_t min_timeout;  /* The shortest retransmission timeout: from 1 to 60000000. */
    uint32_t ack_delay;    /* below 500000 */
    uint32_t time_wait;    /* from 1 */
    uint32_t tail_probe;   /* 0 for no tail loss probes, or how long the peer may hold back an ACK. */
    uint64_t user_timeout; /* 0 for none, or how long a peer may leave us without an answer: up to 2^62. */
    uint64_t keep_alive;   /* 0 for none, or how long a silent connection waits before a probe: up to 2^62. */
    uint32_t timestamps;
    uint32_t sack;
    uint32_t congestion; /* 0 is for tests: nothing holds back what is sent then. */
    uint32_t cubic;      /* or else NewReno */
    uint32_t nagle;
    uint32_t old_modes; /* Whether routers can turn us to IGMPv1, IGMPv2 or MLDv1. */
    uint64_t memory_limit;
    uint8_t mac[6]; /* with is_ethernet */
    uint8_t unused[2];
    /* 32 random bytes from the system's generator, such as getrandom. New ones for each stack. With numbers that others can guess,
     * all works, and they can break into connections, or open some with addresses that aren't theirs: the key for SYN cookies
     * comes from these too. So never use fixed ones, never give two stacks the same, and tell nobody. Nothing here can tell good
     * keys from bad ones; it only refuses zeros. */
    uint64_t keys[4];
} rn_settings;

typedef struct {
    int32_t status;
    rn_stack *stack; /* null if status isn't RN_OK */
} rn_made;

/* In all structs below, the rest is 0 if status isn't RN_OK. */
typedef struct {
    int32_t status;
    uint64_t id;
} rn_id;

enum {
    RN_EVENT_NOTHING = 0,
    RN_EVENT_TCP = 1,     /* Something changed for the connection `id`. See rn_tcp_info. */
    RN_EVENT_ACCEPT = 2,  /* rn_tcp_accept may have a connection. */
    RN_EVENT_UDP = 3,     /* The UDP socket `id` has a datagram. */
    RN_EVENT_DROPPED = 4, /* The UDP socket `id` had no room for one. */
    RN_EVENT_GROUP = 5    /* A datagram for a group came. Some sockets may have it. */
};

typedef struct {
    int32_t status;
    uint32_t kind;
    uint64_t id;
} rn_event;

enum { RN_DONE = 1, RN_RESET = 2, RN_TIMED_OUT = 3, RN_ABORTED = 4 };

typedef struct {
    int32_t status;
    uint32_t reason; /* RN_DONE and so on */
    uint64_t id;     /* 0 for a connection that waits for rn_tcp_accept */
} rn_ended;

enum {
    RN_SYN_SENT = 1,
    RN_SYN_RECEIVED = 2,
    RN_ESTABLISHED = 3,
    RN_FIN_WAIT_1 = 4,
    RN_FIN_WAIT_2 = 5,
    RN_CLOSE_WAIT = 6,
    RN_CLOSING = 7,
    RN_LAST_ACK = 8,
    RN_TIME_WAIT = 9,
    RN_STATE_CLOSED = 10
};

typedef struct {
    int32_t status;
    uint32_t state;
    uint32_t reason; /* as in rn_ended, or 0 if it isn't over */
    uint16_t port;
    uint16_t remote_port;
    uint64_t readable; /* how many bytes can be read now */
    uint64_t room;     /* how many bytes can be written now, 0 after rn_tcp_close */
    rn_address local;
    rn_address remote;
} rn_info;

typedef struct {
    int32_t status;
    uint16_t port; /* ours */
    uint16_t from_port;
    uint64_t time; /* for groups: when it came */
    /* The bytes stay the stack's. They are good until the next call with this stack. With a length of 0, don't read text. */
    const uint8_t *text;
    size_t len;
    rn_address from;
    rn_address to;
} rn_datagram;

/* ---- A stack */

uint32_t rn_version(void);
/* Settings for a few hundred connections, without keys. RN_NULL if it is null. */
int32_t rn_settings_default(rn_settings *settings);
/* RN_NULL, RN_BAD_VERSION, RN_SETTING, RN_ADDRESS (mac), RN_KEYS, RN_MEMORY */
rn_made rn_new(const rn_settings *settings);
/* Frees the memory, but for a few bytes that let any later call with this pointer give RN_FREED. */
int32_t rn_free(rn_stack *stack);

/* Add all addresses before you use the stack: the first of IPv4, and the first of fe80::/64, are where our multicast reports
 * come from. Hosts that share the first `prefix` bits are on the link. Up to 16 for each version, or RN_FULL. RN_ADDRESS,
 * RN_PREFIX, RN_IN_USE */
int32_t rn_add_address(rn_stack *stack, const rn_address *own, uint8_t prefix);
/* All that shares the first `prefix` bits with `net` goes to `gateway`. The longest prefix wins, and 0 bits are for all
 * else. Up to 16. With Ethernet, what is neither on a link of ours nor has a route is dropped, so a connection there times out. */
int32_t rn_add_route(rn_stack *stack, const rn_address *net, uint8_t prefix, const rn_address *gateway);

/* ---- Packets */

/* A frame or a packet has come. Whatever its bytes are, it is taken or dropped, and that is no error. */
rn_event rn_receive(rn_stack *stack, uint64_t now, const uint8_t *packet, size_t len);
/* How long the buffer for rn_transmit must be. */
int64_t rn_buffer_bytes(const rn_stack *stack);
/* Writes the next frame or packet and gives its length, or 0 if there is none now. Call it until then, after any other call
 * and at the deadline. If the result isn't more than 0, what is in the buffer means nothing. RN_BUFFER, RN_TIME */
int64_t rn_transmit(rn_stack *stack, uint64_t now, uint8_t *buffer, size_t len);
/* When to call rn_transmit if nothing happens before. It can be in the past. UINT64_MAX is for never, or for no stack. */
uint64_t rn_deadline(const rn_stack *stack);

/* ---- TCP. An id is never 0. It is good until rn_tcp_release, also when the connection is over. A new connection in the
 * same place has another id. Ids repeat after 2^44 connections in one place.
 *
 * If no place is free, a SYN is answered with a cookie (RFC 4987, 3.6), and nothing is kept until the peer's ACK. Up to 256 such
 * answers and RSTs wait for rn_transmit. If more packets come in one go, some peers have to ask again. */

/* Opens a connection from `port`, or from any free one if that is 0. The id comes at once, and RN_EVENT_TCP when the peer
 * answers. RN_TIME, RN_ADDRESS, RN_PORT, RN_UNREACHABLE (also for our own and for broadcast addresses), RN_IN_USE, RN_FULL */
rn_id rn_tcp_connect(rn_stack *stack, uint64_t now, const rn_address *to, uint16_t port, uint16_t remote_port);
/* Listens at a port of `local`, or of all our addresses if that is null. Those that never leave a host are RN_ADDRESS:
 * 0.0.0.0 and ::, which aren't for all here, 127.0.0.1, ::1 and ::ffff:a.b.c.d. At another address that isn't ours nothing comes until
 * it is added. `listener` is below settings.listeners.
 * RN_INDEX, RN_ADDRESS, RN_PORT, RN_IN_USE, RN_FULL */
int32_t rn_tcp_listen(rn_stack *stack, uint32_t listener, const rn_address *local, uint16_t port);
int32_t rn_tcp_unlisten(rn_stack *stack, uint32_t listener);
/* The next connection of a listener, or RN_NOTHING. */
rn_id rn_tcp_accept(rn_stack *stack);
/* Takes as much as there is room for, and gives how much that is, which can be 0. RN_STALE, or RN_CLOSED after rn_tcp_close
 * and once the connection is over. */
int64_t rn_tcp_write(rn_stack *stack, uint64_t id, const uint8_t *text, size_t len);
/* Gives how many bytes it wrote to `buffer`, or 0 if nothing came. RN_END if the peer has closed and all is read,
 * also once the connection is over, in whatever way. RN_CLOSED if it is over and the peer hadn't closed: there may have been more.
 * RN_STALE. The rest of the buffer stays as it was. */
int64_t rn_tcp_read(rn_stack *stack, uint64_t id, uint8_t *buffer, size_t len);
/* Nothing more will be written. The peer may go on. A second time it does nothing. If the peer has yet to answer your
 * connect, what you wrote goes out when it does. If you wrote nothing, the connection is over then, with RN_ABORTED. */
int32_t rn_tcp_close(rn_stack *stack, uint64_t id);
/* Ends it at once. The next packet for the peer says so. Release it too. */
int32_t rn_tcp_abort(rn_stack *stack, uint64_t id);
/* You are done with it. The stack closes it, and still sends what you wrote, for `patience` microseconds at most. Each id
 * must be released, or its place stays taken. */
int32_t rn_tcp_release(rn_stack *stack, uint64_t now, uint64_t id, uint64_t patience);
rn_info rn_tcp_info(const rn_stack *stack, uint64_t id);
/* The next connection that is over, each once, or RN_NOTHING. Its id is still good. */
rn_ended rn_tcp_ended(rn_stack *stack);

/* ---- UDP. `socket` is below settings.sockets. */

/* Takes `port` of `local`, or of all our addresses if that is null. Those that never leave a host are RN_ADDRESS, as for
 * rn_tcp_listen. For another address that is neither ours nor a broadcast address, nothing comes and nothing can be sent until it is added. It gives the port, which is a
 * free one if you ask for 0. RN_INDEX, RN_ADDRESS, RN_IN_USE, RN_FULL */
int32_t rn_udp_bind(rn_stack *stack, uint32_t socket, const rn_address *local, uint16_t port);
int32_t rn_udp_unbind(rn_stack *stack, uint32_t socket);
/* From 1 to 255. RN_SETTING if it is 0. */
int32_t rn_udp_set_hop_limit(rn_stack *stack, uint32_t socket, uint8_t hops);
/* To one address, or to all by a broadcast address. It comes from the address that the socket is bound to, or from the one that fits
 * the way if it is bound to none. RN_UNREACHABLE also if the bound address isn't ours or has another version, or for a group, as
 * rn_group_send is for those.
 * RN_NOT_BOUND, RN_UNREACHABLE, RN_PORT, RN_TOO_LONG, RN_FULL */
int32_t rn_udp_send(rn_stack *stack, uint32_t socket, const rn_address *to, uint16_t port, const uint8_t *text, size_t len);
/* Takes the next datagram, or RN_NOTHING. */
rn_datagram rn_udp_receive(rn_stack *stack, uint32_t socket);

/* ---- Multicast. Its sockets are others than UDP's: `socket` is below settings.group_sockets. For IP packets without Ethernet,
 * datagrams for a group that come in fragments are dropped. */

int32_t rn_group_bind(rn_stack *stack, uint32_t socket, uint16_t port);
/* It leaves all its groups too. */
int32_t rn_group_unbind(rn_stack *stack, uint64_t now, uint32_t socket);
/* How far its datagrams go, and whether our own sockets get them too. RN_SETTING if hops is 0. */
int32_t rn_group_tune(rn_stack *stack, uint32_t socket, uint8_t hops, uint32_t loops);
/* Joins a group, or only what `source` sends to it if that isn't null. RN_ADDRESS, RN_NEEDS_SOURCE, RN_IN_USE, RN_FULL */
int32_t rn_group_join(rn_stack *stack, uint64_t now, uint32_t socket, const rn_address *group, const rn_address *source);
int32_t rn_group_leave(rn_stack *stack, uint64_t now, uint32_t socket, const rn_address *group, const rn_address *source);
/* The socket needs a port of its own, or it is RN_PORT too. RN_ADDRESS, RN_UNREACHABLE, RN_TOO_LONG, RN_FULL */
int32_t rn_group_send(rn_stack *stack, uint64_t now, uint32_t socket, const rn_address *group, uint16_t port, const uint8_t *text,
                      size_t len);
rn_datagram rn_group_receive(rn_stack *stack, uint32_t socket);

#ifdef __cplusplus
}
#endif

#endif
