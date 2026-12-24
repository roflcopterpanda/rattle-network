/* SPDX-License-Identifier: MIT
 *
 * Every misuse that we could think of, and what has to come of it. The packets go through an array. */
#include "check.h"
#include <stddef.h>
#include <stdlib.h>

/* Rattle's side has the same structs. If these change, so does RN_VERSION. */
_Static_assert(sizeof(rn_address) == 17, "rn_address");
_Static_assert(sizeof(rn_settings) == 192 && offsetof(rn_settings, user_timeout) == 104, "rn_settings");
_Static_assert(offsetof(rn_settings, mac) == 152 && offsetof(rn_settings, keys) == 160, "rn_settings");
_Static_assert(sizeof(rn_id) == 16 && sizeof(rn_event) == 16 && sizeof(rn_ended) == 16 && sizeof(rn_made) == 16, "answers");
_Static_assert(sizeof(rn_info) == 72 && offsetof(rn_info, readable) == 16 && offsetof(rn_info, local) == 32, "rn_info");
_Static_assert(sizeof(rn_datagram) == 72 && offsetof(rn_datagram, text) == 16 && offsetof(rn_datagram, from) == 32, "rn_datagram");

static uint8_t packet[65549];
static uint64_t clock_now = 1000;

static rn_stack *made(const rn_settings *s) {
    rn_made it = rn_new(s);
    IS(it.status, RN_OK);
    if (!it.stack) exit(1);
    return it.stack;
}

static rn_stack *host_for(int last, uint32_t is_ethernet, uint32_t connections) {
    rn_settings s = usual();
    s.connections = connections;
    s.is_ethernet = is_ethernet;
    s.mac[0] = 2;
    s.mac[5] = (uint8_t)last;
    s.keys[1] += (unsigned)last;
    rn_stack *it = made(&s);
    rn_address own = four(10, 0, 0, last), six = {6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (uint8_t)last}};
    IS(rn_add_address(it, &own, 24), RN_OK);
    IS(rn_add_address(it, &six, 64), RN_OK);
    return it;
}

static rn_stack *host(int last, uint32_t is_ethernet) {
    return host_for(last, is_ethernet, 4);
}

static int carry(rn_stack *from, rn_stack *to) {
    int count = 0;
    int64_t len;
    while ((len = rn_transmit(from, clock_now, packet, sizeof packet)) > 0) {
        IS(rn_receive(to, clock_now, packet, (size_t)len).status, RN_OK);
        count++;
    }
    IS(len, 0);
    return count;
}

static void meet(rn_stack *a, rn_stack *b) {
    for (int i = 0; i < 20; i++) {
        carry(a, b);
        carry(b, a);
        clock_now += 50000;
    }
}

/* Calls everything, and each must say `code`. */
static void all_say(rn_stack *s, int code) {
    uint8_t text[4] = {1, 2, 3, 4};
    rn_address to = four(10, 0, 0, 9);
    IS(rn_add_address(s, &to, 24), code);
    IS(rn_add_route(s, &to, 0, &to), code);
    IS(rn_receive(s, 0, text, 4).status, code);
    IS(rn_buffer_bytes(s), code);
    IS(rn_transmit(s, 0, packet, sizeof packet), code);
    CHECK(rn_deadline(s) == UINT64_MAX);
    IS(rn_tcp_connect(s, 0, &to, 0, 7).status, code);
    IS(rn_tcp_listen(s, 0, NULL, 7), code);
    IS(rn_tcp_unlisten(s, 0), code);
    IS(rn_tcp_accept(s).status, code);
    IS(rn_tcp_write(s, 1, text, 4), code);
    IS(rn_tcp_read(s, 1, text, 4), code);
    IS(rn_tcp_close(s, 1), code);
    IS(rn_tcp_abort(s, 1), code);
    IS(rn_tcp_release(s, 0, 1, 0), code);
    IS(rn_tcp_info(s, 1).status, code);
    IS(rn_tcp_ended(s).status, code);
    IS(rn_udp_bind(s, 0, NULL, 7), code);
    IS(rn_udp_unbind(s, 0), code);
    IS(rn_udp_set_hop_limit(s, 0, 1), code);
    IS(rn_udp_send(s, 0, &to, 7, text, 4), code);
    rn_datagram it = rn_udp_receive(s, 0);
    IS(it.status, code);
    IS(it.len, 0);
    IS(rn_group_bind(s, 0, 7), code);
    IS(rn_group_unbind(s, 0, 0), code);
    IS(rn_group_tune(s, 0, 1, 1), code);
    IS(rn_group_join(s, 0, 0, &to, NULL), code);
    IS(rn_group_leave(s, 0, 0, &to, NULL), code);
    IS(rn_group_send(s, 0, 0, &to, 7, text, 4), code);
    IS(rn_group_receive(s, 0).status, code);
    IS(rn_free(s), code);
    CHECK(text[0] == 1 && text[3] == 4);
}

static void refuse(size_t at, uint32_t value, int code) {
    rn_settings s = usual();
    memcpy((char *)&s + at, &value, 4);
    rn_made it = rn_new(&s);
    IS(it.status, code);
    CHECK(!it.stack || code == RN_OK);
    if (it.stack) rn_free(it.stack);
}

#define SETTING(name, value, code) refuse(offsetof(rn_settings, name), value, code)

static void settings(void) {
    IS(rn_version(), RN_VERSION);
    IS(rn_settings_default(NULL), RN_NULL);
    IS(rn_new(NULL).status, RN_NULL);
    CHECK(!rn_new(NULL).stack);
    rn_settings s;
    memset(&s, 0, sizeof s);
    IS(rn_new(&s).status, RN_BAD_VERSION);
    IS(rn_settings_default(&s), RN_OK);
    IS(s.version, RN_VERSION);
    IS(s.mtu, 1500);
    IS(rn_new(&s).status, RN_KEYS);
    s.keys[0] = 1;
    IS(rn_new(&s).status, RN_KEYS);
    s.keys[3] = 1;
    rn_free(made(&s));
    s.is_ethernet = 1;
    IS(rn_new(&s).status, RN_ADDRESS);
    s.mac[0] = 3; /* a group's */
    IS(rn_new(&s).status, RN_ADDRESS);
    s.mac[0] = 2;
    rn_free(made(&s));
    s.memory_limit = 1000;
    IS(rn_new(&s).status, RN_MEMORY);
    /* More than any machine has. */
    s.memory_limit = UINT64_MAX;
    s.connections = 1 << 20;
    s.stream_bytes = 1 << 30;
    IS(rn_new(&s).status, RN_MEMORY);
    SETTING(version, 2, RN_BAD_VERSION);
    SETTING(mtu, 0, RN_SETTING);
    SETTING(mtu, 1279, RN_SETTING);
    SETTING(mtu, 1280, RN_OK);
    SETTING(mtu, 65535, RN_OK);
    SETTING(mtu, 65536, RN_SETTING);
    SETTING(connections, 0, RN_OK);
    SETTING(connections, (1 << 20) + 1, RN_SETTING);
    SETTING(stream_bytes, 0, RN_SETTING);
    SETTING(stream_bytes, 1, RN_OK);
    SETTING(stream_bytes, (1 << 30) + 1, RN_SETTING);
    SETTING(listeners, 0, RN_OK);
    SETTING(listeners, UINT32_MAX, RN_SETTING);
    SETTING(sockets, 0, RN_OK);
    SETTING(sockets, UINT32_MAX, RN_SETTING);
    SETTING(datagrams, 0, RN_SETTING);
    SETTING(datagrams, 1, RN_OK);
    SETTING(datagram_bytes, 0, RN_OK);
    SETTING(datagram_bytes, UINT32_MAX, RN_SETTING);
    SETTING(groups, 0, RN_OK);
    SETTING(groups, UINT32_MAX, RN_SETTING);
    SETTING(members, 0, RN_OK);
    SETTING(members, 65, RN_SETTING);
    SETTING(group_sockets, 0, RN_OK);
    SETTING(group_sockets, UINT32_MAX, RN_SETTING);
    SETTING(group_datagrams, 0, RN_SETTING);
    SETTING(group_bytes, 0, RN_OK);
    SETTING(group_bytes, UINT32_MAX, RN_SETTING);
    SETTING(neighbors, 0, RN_OK);
    SETTING(neighbors, UINT32_MAX, RN_SETTING);
    SETTING(waiting, 0, RN_OK);
    SETTING(waiting, UINT32_MAX, RN_SETTING);
    SETTING(messages, 0, RN_SETTING);
    SETTING(message_bytes, UINT32_MAX, RN_SETTING);
    SETTING(parts, 0, RN_SETTING);
    SETTING(part_bytes, 0, RN_OK);
    SETTING(part_bytes, 65536, RN_SETTING);
    SETTING(long_datagrams, 0, RN_SETTING);
    SETTING(long_bytes, 0, RN_OK);
    SETTING(long_bytes, UINT32_MAX, RN_SETTING);
    SETTING(min_timeout, 0, RN_SETTING);
    SETTING(min_timeout, 60000001, RN_SETTING);
    SETTING(ack_delay, 500000, RN_SETTING);
    SETTING(ack_delay, 0, RN_OK);
    SETTING(time_wait, 0, RN_SETTING);
    SETTING(tail_probe, 0, RN_OK);
    SETTING(tail_probe, UINT32_MAX, RN_OK);
    s = usual();
    s.user_timeout = (1ull << 62) + 1;
    IS(rn_new(&s).status, RN_SETTING);
    s.user_timeout = 0;
    s.keep_alive = UINT64_MAX;
    IS(rn_new(&s).status, RN_SETTING);
}

static void addresses(void) {
    rn_settings s = usual();
    rn_stack *it = made(&s);
    rn_address none = {0}, five = {5, {10}}, own = four(10, 0, 0, 1), group = four(224, 0, 0, 5), zero = four(0, 0, 0, 0);
    rn_address six = {6, {0xfd, 1}}, all = four(255, 255, 255, 255);
    IS(rn_add_address(it, NULL, 24), RN_ADDRESS);
    IS(rn_add_address(it, &none, 24), RN_ADDRESS);
    IS(rn_add_address(it, &five, 24), RN_ADDRESS);
    IS(rn_add_address(it, &group, 24), RN_ADDRESS);
    IS(rn_add_address(it, &zero, 24), RN_ADDRESS);
    IS(rn_add_address(it, &all, 24), RN_ADDRESS);
    IS(rn_add_address(it, &own, 33), RN_PREFIX);
    IS(rn_add_address(it, &own, 255), RN_PREFIX);
    IS(rn_add_address(it, &own, 32), RN_OK);
    IS(rn_add_address(it, &own, 24), RN_IN_USE);
    IS(rn_add_address(it, &six, 129), RN_PREFIX);
    IS(rn_add_address(it, &six, 128), RN_OK);
    for (int i = 2; i <= 16; i++) {
        own.bytes[3] = (uint8_t)i;
        IS(rn_add_address(it, &own, 24), RN_OK);
    }
    own.bytes[3] = 17;
    IS(rn_add_address(it, &own, 24), RN_FULL);
    IS(rn_add_route(it, NULL, 0, &own), RN_ADDRESS);
    IS(rn_add_route(it, &zero, 0, NULL), RN_ADDRESS);
    IS(rn_add_route(it, &zero, 0, &six), RN_ADDRESS);
    IS(rn_add_route(it, &zero, 0, &group), RN_ADDRESS);
    IS(rn_add_route(it, &zero, 33, &own), RN_PREFIX);
    for (int i = 0; i < 16; i++) IS(rn_add_route(it, &zero, (uint8_t)i, &own), RN_OK);
    IS(rn_add_route(it, &zero, 0, &own), RN_FULL);
    rn_free(it);
}

static void packets(uint32_t is_ethernet) {
    rn_stack *a = host(1, is_ethernet), *b = host(2, is_ethernet);
    int64_t need = rn_buffer_bytes(a);
    IS(need, is_ethernet ? 1514 : 1500);
    uint8_t *exact = malloc((size_t)need);
    IS(rn_transmit(a, 1, NULL, 0), RN_BUFFER);
    IS(rn_transmit(a, 1, exact, (size_t)need - 1), RN_BUFFER);
    IS(rn_transmit(a, 1ull << 63, exact, (size_t)need), RN_TIME);
    IS(rn_transmit(a, UINT64_MAX, exact, (size_t)need), RN_TIME);
    IS(rn_receive(a, 1ull << 63, exact, 0).status, RN_TIME);
    /* No bytes, and too few. */
    IS(rn_receive(a, 1, NULL, 0).status, RN_OK);
    memset(exact, 0x45, (size_t)need);
    for (size_t n = 0; n <= 80; n++) {
        uint8_t *few = malloc(n ? n : 1);
        memset(few, 0x45, n ? n : 1);
        rn_event e = rn_receive(a, 1, few, n);
        IS(e.status, RN_OK);
        IS(e.kind, RN_EVENT_NOTHING);
        free(few);
    }
    /* Longer than IP allows. */
    uint8_t *much = calloc(1, 200000);
    IS(rn_receive(a, 1, much, 200000).status, RN_OK);
    memset(much, 0x60, 200000);
    IS(rn_receive(a, 1, much, 200000).status, RN_OK);
    free(much);
    /* Time goes back, and all still works. */
    CHECK(rn_deadline(a) > 0);
    int64_t len;
    while ((len = rn_transmit(a, 5000, exact, (size_t)need)) > 0) CHECK(len <= need);
    IS(len, 0);
    IS(rn_transmit(a, 0, exact, (size_t)need), 0);
    free(exact);
    clock_now = 6000;
    /* A UDP socket. */
    rn_address to = four(10, 0, 0, 2), five = {5, {1}}, other = {6, {0xfd, 7}};
    IS(rn_udp_bind(b, 3, NULL, 9), RN_INDEX);
    IS(rn_udp_bind(b, UINT32_MAX, NULL, 9), RN_INDEX);
    IS(rn_udp_bind(b, 0, &five, 9), RN_ADDRESS);
    IS(rn_udp_bind(b, 0, NULL, 9), 9);
    IS(rn_udp_bind(b, 0, NULL, 10), RN_IN_USE);
    IS(rn_udp_bind(b, 1, NULL, 9), RN_IN_USE);
    int32_t port = rn_udp_bind(b, 1, NULL, 0);
    CHECK(port > 0 && port <= 65535);
    IS(rn_udp_unbind(b, 7), RN_INDEX);
    IS(rn_udp_unbind(b, 1), RN_OK);
    IS(rn_udp_unbind(b, 1), RN_OK);
    IS(rn_udp_set_hop_limit(b, 3, 1), RN_INDEX);
    IS(rn_udp_set_hop_limit(b, 0, 0), RN_SETTING);
    IS(rn_udp_set_hop_limit(b, 0, 255), RN_OK);
    IS(rn_udp_send(a, 0, &to, 9, NULL, 0), RN_NOT_BOUND);
    CHECK(rn_udp_bind(a, 0, NULL, 5000) == 5000);
    IS(rn_udp_send(a, 9, &to, 9, NULL, 0), RN_INDEX);
    IS(rn_udp_send(a, 0, NULL, 9, NULL, 0), RN_ADDRESS);
    /* One that has no address at all. */
    rn_settings bare = usual();
    rn_stack *c = made(&bare);
    IS(rn_udp_bind(c, 0, NULL, 9), 9);
    IS(rn_udp_send(a, 0, &five, 9, NULL, 0), RN_ADDRESS);
    IS(rn_udp_send(c, 0, &other, 9, NULL, 0), RN_UNREACHABLE);
    IS(rn_udp_send(c, 0, &to, 9, NULL, 0), RN_UNREACHABLE);
    IS(rn_tcp_connect(c, clock_now, &to, 0, 9).status, RN_UNREACHABLE);
    rn_free(c);
    IS(rn_udp_send(a, 0, &to, 0, NULL, 0), RN_PORT);
    static uint8_t big[70000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7);
    IS(rn_udp_send(a, 0, &to, 9, big, sizeof big), RN_TOO_LONG);
    IS(rn_udp_send(a, 0, &to, 9, NULL, 0), RN_OK);
    IS(rn_udp_send(a, 0, &to, 9, big, 65507), RN_OK);
    IS(rn_udp_send(a, 0, &to, 9, big, 5), RN_OK);
    IS(rn_udp_receive(b, 0).status, RN_NOTHING);
    IS(rn_udp_receive(b, 3).status, RN_INDEX);
    meet(a, b);
    size_t sizes = 0;
    for (int i = 0; i < 3; i++) {
        rn_datagram it = rn_udp_receive(b, 0);
        IS(it.status, RN_OK);
        CHECK(!it.len || !memcmp(it.text, big, it.len));
        sizes += it.len;
        IS(it.port, 9);
        IS(it.from_port, 5000);
        CHECK(it.from.version == 4 && !memcmp(it.from.bytes, "\x0a\0\0\x01", 4));
        CHECK(it.to.version == 4 && !memcmp(it.to.bytes, "\x0a\0\0\x02", 4));
        IS(it.time, 0);
    }
    IS(sizes, 65512);
    IS(rn_udp_receive(b, 0).status, RN_NOTHING);
    /* A full queue. */
    int32_t status = RN_OK;
    for (int i = 0; i < 100 && status == RN_OK; i++) status = rn_udp_send(a, 0, &to, 9, big, 1);
    IS(status, RN_FULL);
    meet(a, b);
    rn_free(a);
    rn_free(b);
}

/* What can't be sent is refused at once, and nothing comes of it. */
static void is_nowhere(rn_stack *s, const rn_address *to) {
    IS(rn_udp_send(s, 0, to, 9, (const uint8_t *)"x", 1), RN_UNREACHABLE);
    IS(rn_tcp_connect(s, clock_now, to, 0, 9).status, RN_UNREACHABLE);
    IS(rn_transmit(s, clock_now, packet, sizeof packet), 0);
    CHECK(rn_deadline(s) == UINT64_MAX);
}

static void destinations(uint32_t is_ethernet) {
    rn_stack *a = host(1, is_ethernet);
    rn_address zero = four(0, 0, 0, 0), none = {6, {0}}, gate = four(10, 0, 0, 2), gate6 = {6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
    IS(rn_add_route(a, &zero, 0, &gate), RN_OK);
    IS(rn_add_route(a, &none, 0, &gate6), RN_OK);
    IS(rn_udp_bind(a, 0, NULL, 5000), 5000);
    /* This network, the loopback nets, and an IPv4 address that is written as an IPv6 one. */
    rn_address inner[] = {zero, four(0, 1, 2, 3), four(127, 0, 0, 1), none, {6, {[15] = 1}}, {6, {[10] = 255, 255, 10, 0, 0, 9}}};
    for (size_t i = 0; i < sizeof inner / sizeof *inner; i++) is_nowhere(a, &inner[i]);
    /* Groups, which have other sockets, and 240.0.0.0/4, which is nobody's. */
    rn_address many[] = {four(224, 0, 0, 251), four(239, 1, 1, 1), four(240, 0, 0, 1), four(255, 255, 255, 254), {6, {0xff, 2, [15] = 0xfb}}};
    for (size_t i = 0; i < sizeof many / sizeof *many; i++) is_nowhere(a, &many[i]);
    /* Broadcasts go to all at once, but aren't for TCP. */
    rn_address all[] = {four(255, 255, 255, 255), four(10, 0, 0, 255)};
    for (size_t i = 0; i < 2; i++) {
        IS(rn_tcp_connect(a, clock_now, &all[i], 0, 9).status, RN_UNREACHABLE);
        IS(rn_udp_send(a, 0, &all[i], 9, (const uint8_t *)"x", 1), RN_OK);
        IS(rn_transmit(a, clock_now, packet, sizeof packet), 29 + (is_ethernet ? 14 : 0));
        IS(rn_transmit(a, clock_now, packet, sizeof packet), 0);
    }
    rn_free(a);
}

/* A bound socket sends from its address, also in fragments. */
static void sources(void) {
    rn_stack *a = host(1, 0);
    rn_address second = four(10, 0, 0, 2), foreign = four(10, 0, 0, 3), all = four(10, 0, 0, 255), to = four(10, 0, 0, 9);
    rn_address six = {6, {0xfe, 0x80, [15] = 1}}, to6 = {6, {0xfe, 0x80, [15] = 9}};
    static uint8_t text[4000];
    IS(rn_add_address(a, &second, 24), RN_OK);
    IS(rn_udp_bind(a, 0, &second, 5000), 5000);
    for (size_t len = 4; len <= sizeof text; len *= 10) {
        IS(rn_udp_send(a, 0, &to, 9, text, len), RN_OK);
        int count = 0;
        while (rn_transmit(a, clock_now, packet, sizeof packet) > 0) {
            CHECK(!memcmp(packet + 12, second.bytes, 4) && !memcmp(packet + 16, to.bytes, 4));
            count++;
        }
        IS(count, len == 4000 ? 3 : 1);
    }
    for (size_t len = 4; len <= sizeof text; len += sizeof text - 4) IS(rn_udp_send(a, 0, &to6, 9, text, len), RN_UNREACHABLE);
    /* Bound to an address that isn't ours it can't send, nor from a broadcast address. */
    const rn_address *not_ours[] = {&foreign, &all, &six};
    for (size_t i = 0; i < 3; i++) {
        IS(rn_udp_unbind(a, 0), RN_OK);
        IS(rn_udp_bind(a, 0, not_ours[i], 5000), 5000);
        IS(rn_udp_send(a, 0, &to, 9, text, 4), RN_UNREACHABLE);
        IS(rn_udp_send(a, 0, &to, 9, text, 4000), RN_UNREACHABLE);
    }
    IS(rn_udp_send(a, 0, &to6, 9, text, 4), RN_OK);
    IS(rn_transmit(a, clock_now, packet, sizeof packet), 52);
    CHECK(!memcmp(packet + 8, six.bytes, 16));
    rn_free(a);
}

/* 0.0.0.0, 127.0.0.1, ::, ::1 and ::ffff:a.b.c.d are for no packet, and NULL is for all of ours. One that isn't ours yet hears nothing until it is. */
static void inner(void) {
    rn_stack *a = host(1, 0), *b = host(2, 0);
    rn_address none[] = {four(0, 0, 0, 0), four(0, 1, 2, 3), four(127, 0, 0, 1), four(127, 255, 255, 255), {6, {0}}, {6, {[15] = 1}},
                         {6, {[10] = 0xff, 0xff, 10, 0, 0, 1}}, {6, {[10] = 0xff, 0xff, 127, 0, 0, 1}}};
    rn_address near[] = {four(1, 0, 0, 0), four(126, 0, 0, 1), four(128, 0, 0, 1), {6, {[15] = 2}}, {6, {[9] = 1, 0xff, 0xff, 10, 0, 0, 1}}};
    rn_address later = four(10, 0, 0, 7), from = four(10, 0, 0, 2);
    for (size_t i = 0; i < sizeof none / sizeof *none; i++) {
        IS(rn_udp_bind(a, 0, &none[i], 9), RN_ADDRESS);
        IS(rn_udp_bind(a, 0, &none[i], 0), RN_ADDRESS);
        IS(rn_tcp_listen(a, 0, &none[i], 9), RN_ADDRESS);
    }
    for (size_t i = 0; i < sizeof near / sizeof *near; i++) {
        IS(rn_udp_bind(a, 0, &near[i], 9), 9);
        IS(rn_udp_unbind(a, 0), RN_OK);
        IS(rn_tcp_listen(a, 0, &near[i], 9), RN_OK);
        IS(rn_tcp_unlisten(a, 0), RN_OK);
    }
    IS(rn_udp_bind(a, 0, NULL, 9), 9);
    IS(rn_tcp_listen(a, 0, NULL, 9), RN_OK);
    IS(rn_udp_bind(a, 1, &later, 10), 10);
    IS(rn_udp_bind(b, 0, NULL, 5000), 5000);
    IS(rn_udp_send(a, 1, &from, 5000, (const uint8_t *)"x", 1), RN_UNREACHABLE);
    IS(rn_udp_send(b, 0, &later, 10, (const uint8_t *)"x", 1), RN_OK);
    carry(b, a);
    IS(rn_udp_receive(a, 1).status, RN_NOTHING);
    IS(rn_add_address(a, &later, 24), RN_OK);
    IS(rn_udp_send(b, 0, &later, 10, (const uint8_t *)"x", 1), RN_OK);
    carry(b, a);
    IS(rn_udp_receive(a, 1).status, RN_OK);
    IS(rn_udp_send(a, 1, &from, 5000, (const uint8_t *)"x", 1), RN_OK);
    rn_free(a);
    rn_free(b);
}

static uint32_t sum_of(uint32_t sum, const uint8_t *bytes, size_t len) {
    for (size_t i = 0; i < len; i++) sum += i % 2 ? bytes[i] : (uint32_t)bytes[i] << 8;
    return sum;
}

/* An IPv6 packet, in a frame if `mac` isn't null, with the right checksum at `at` of its last `len` bytes. */
static size_t put6(const uint8_t *mac, const uint8_t *from, const uint8_t *to, uint8_t protocol, uint8_t hops, const uint8_t *body, size_t len,
                   size_t start, size_t at) {
    uint8_t *it = packet;
    if (mac) {
        memcpy(it, mac, 6);
        memcpy(it + 6, "\x02\0\0\0\0\x09\x86\xdd", 8);
        it += 14;
    }
    uint8_t head[8] = {0x60, 0, 0, 0, 0, (uint8_t)len, start ? 0 : protocol, hops};
    memcpy(it, head, 8);
    memcpy(it + 8, from, 16);
    memcpy(it + 24, to, 16);
    memcpy(it + 40, body, len);
    uint32_t sum = sum_of(protocol + (uint32_t)(len - start), it + 8, 32);
    sum = sum_of(sum, it + 40 + start, len - start);
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    it[40 + start + at] = (uint8_t)(~sum >> 8);
    it[41 + start + at] = (uint8_t)~sum;
    return (size_t)(it - packet) + 40 + len;
}

/* What `s` sends in the next 20 s. */
static int sends(rn_stack *s) {
    int count = 0;
    static uint8_t out[1514];
    for (int i = 0; i < 200; i++, clock_now += 100000)
        while (rn_transmit(s, clock_now, out, sizeof out) > 0) count++;
    return count;
}

/* Nobody sends from ::ffff:10.0.0.9, as an answer to it would go nowhere. So nothing that says so is heard or answered, on any way in. */
static void inner_sources(uint32_t is_ethernet) {
    rn_address to = {6, {0xfe, 0x80, [15] = 1}}, none = {6, {0}}, gate = {6, {0xfe, 0x80, [15] = 9}}, group = {6, {0xff, 0x12, [15] = 0x99}};
    const uint8_t all[16] = {0xff, 2, [15] = 1};
    const uint8_t own[] = {2, 0, 0, 0, 0, 1}, all_mac[] = {0x33, 0x33, 0, 0, 0, 1}, group_mac[] = {0x33, 0x33, 0, 0, 0, 0x99};
    const uint8_t udp[9] = {0x13, 0x88, 0, 9, 0, 9, 0, 0, 'x'}, syn[20] = {0x13, 0x88, 0, 9, [12] = 0x50, 2, 16}, echo[12] = {128, [7] = 1};
    const uint8_t query[36] = {58, 0, 5, 2, 0, 0, 1, 0, 130, 0, 0, 0, 0, 100, [33] = 60};
    uint8_t asks[32] = {135};
    memcpy(asks + 8, to.bytes, 16);
    memcpy(asks + 24, "\1\1\2\0\0\0\0\x09", 8);
    for (int inner = 0; inner < 2; inner++) {
        /* The same from a neighbor's address is heard. */
        const uint8_t *from = inner ? (const uint8_t[16]){[10] = 255, 255, 10, 0, 0, 9} : gate.bytes;
        const uint8_t *mac = is_ethernet ? own : NULL;
        rn_stack *a = host(1, is_ethernet);
        IS(rn_add_route(a, &none, 0, &gate), RN_OK);
        IS(rn_udp_bind(a, 0, NULL, 9), 9);
        IS(rn_tcp_listen(a, 0, NULL, 9), RN_OK);
        IS(rn_group_bind(a, 0, 9), RN_OK);
        IS(rn_group_join(a, clock_now, 0, &group, NULL), RN_OK);
        sends(a);
        rn_receive(a, clock_now, packet, put6(mac, from, to.bytes, 17, 64, udp, sizeof udp, 0, 6));
        IS(rn_udp_receive(a, 0).status, inner ? RN_NOTHING : RN_OK);
        IS(sends(a) > 0, 0);
        rn_receive(a, clock_now, packet, put6(is_ethernet ? group_mac : NULL, from, group.bytes, 17, 64, udp, sizeof udp, 0, 6));
        IS(rn_group_receive(a, 0).status, inner ? RN_NOTHING : RN_OK);
        IS(sends(a) > 0, 0);
        if (is_ethernet) {
            rn_receive(a, clock_now, packet, put6(mac, from, to.bytes, 58, 255, asks, sizeof asks, 0, 2));
            IS(sends(a) > 0, !inner);
        }
        rn_receive(a, clock_now, packet, put6(mac, from, to.bytes, 6, 64, syn, sizeof syn, 0, 16));
        IS(sends(a) > 0, !inner);
        rn_receive(a, clock_now, packet, put6(mac, from, to.bytes, 58, 64, echo, sizeof echo, 0, 2));
        IS(sends(a) > 0, !inner);
        rn_receive(a, clock_now, packet, put6(is_ethernet ? all_mac : NULL, from, all, 58, 1, query, sizeof query, 8, 2));
        IS(sends(a) > 0, !inner);
        rn_free(a);
    }
}

static void groups(void) {
    rn_stack *a = host(1, 1), *b = host(2, 1);
    rn_address group = four(239, 1, 2, 3), ssm = four(232, 1, 2, 3), one = four(10, 0, 0, 1), five = {5, {1}};
    IS(rn_group_bind(b, 4, 9), RN_INDEX);
    IS(rn_group_bind(b, 0, 0), RN_PORT);
    IS(rn_group_bind(b, 0, 9), RN_OK);
    IS(rn_group_bind(b, 0, 10), RN_IN_USE);
    IS(rn_group_tune(b, 4, 1, 0), RN_INDEX);
    IS(rn_group_tune(b, 0, 0, 0), RN_SETTING);
    IS(rn_group_join(b, clock_now, 4, &group, NULL), RN_INDEX);
    IS(rn_group_join(b, 1ull << 63, 0, &group, NULL), RN_TIME);
    IS(rn_group_join(b, clock_now, 0, NULL, NULL), RN_ADDRESS);
    IS(rn_group_join(b, clock_now, 0, &one, NULL), RN_ADDRESS);
    IS(rn_group_join(b, clock_now, 0, &group, &five), RN_ADDRESS);
    IS(rn_group_join(b, clock_now, 0, &group, &group), RN_ADDRESS);
    IS(rn_group_join(b, clock_now, 0, &ssm, NULL), RN_NEEDS_SOURCE);
    IS(rn_group_join(b, clock_now, 0, &ssm, &one), RN_OK);
    IS(rn_group_join(b, clock_now, 0, &ssm, &one), RN_IN_USE);
    IS(rn_group_join(b, clock_now, 0, &group, NULL), RN_OK);
    IS(rn_group_leave(b, clock_now, 1, &group, NULL), RN_NOT_MEMBER);
    IS(rn_group_leave(b, clock_now, 4, &group, NULL), RN_INDEX);
    IS(rn_group_leave(b, clock_now, 0, &group, &one), RN_NOT_MEMBER);
    IS(rn_group_send(a, clock_now, 4, &group, 9, NULL, 0), RN_INDEX);
    IS(rn_group_send(a, 1ull << 63, 0, &group, 9, NULL, 0), RN_TIME);
    IS(rn_group_send(a, clock_now, 0, &group, 9, NULL, 0), RN_PORT);
    IS(rn_group_bind(a, 0, 9), RN_OK);
    IS(rn_group_send(a, clock_now, 0, &group, 0, NULL, 0), RN_PORT);
    IS(rn_group_send(a, clock_now, 0, &one, 9, NULL, 0), RN_ADDRESS);
    IS(rn_group_send(a, clock_now, 0, &group, 9, packet, 65508), RN_TOO_LONG);
    IS(rn_group_send(a, clock_now, 0, &group, 9, (const uint8_t *)"abc", 3), RN_OK);
    IS(rn_group_receive(b, 0).status, RN_NOTHING);
    IS(rn_group_receive(b, 4).status, RN_INDEX);
    meet(a, b);
    rn_datagram it = rn_group_receive(b, 0);
    IS(it.status, RN_OK);
    CHECK(it.len == 3 && !memcmp(it.text, "abc", 3) && it.time > 0 && it.port == 9);
    IS(rn_group_leave(b, clock_now, 0, &group, NULL), RN_OK);
    IS(rn_group_unbind(b, clock_now, 4), RN_INDEX);
    IS(rn_group_unbind(b, 1ull << 63, 0), RN_TIME);
    IS(rn_group_unbind(b, clock_now, 0), RN_OK);
    rn_free(a);
    rn_free(b);
}

static rn_id opened(rn_stack *a, rn_stack *b, uint64_t *theirs) {
    rn_address to = four(10, 0, 0, 2);
    rn_id id = rn_tcp_connect(a, clock_now, &to, 0, 7);
    IS(id.status, RN_OK);
    meet(a, b);
    rn_id other = rn_tcp_accept(b);
    IS(other.status, RN_OK);
    *theirs = other.id;
    return id;
}

/* Nothing can be done with it, and nothing changes. */
static void is_stale(rn_stack *s, uint64_t id) {
    uint8_t text[4] = {1, 2, 3, 4};
    IS(rn_tcp_write(s, id, text, 4), RN_STALE);
    IS(rn_tcp_read(s, id, text, 4), RN_STALE);
    IS(rn_tcp_close(s, id), RN_STALE);
    IS(rn_tcp_abort(s, id), RN_STALE);
    IS(rn_tcp_release(s, clock_now, id, 0), RN_STALE);
    IS(rn_tcp_info(s, id).status, RN_STALE);
    IS(text[0], 1);
}

static void connections(uint32_t is_ethernet) {
    rn_stack *a = host(1, is_ethernet), *b = host(2, is_ethernet);
    rn_address to = four(10, 0, 0, 2), own = four(10, 0, 0, 1), five = {5, {1}}, group = four(224, 0, 0, 9);
    uint8_t text[8192];
    memset(text, 'x', sizeof text);
    is_stale(a, 0);
    is_stale(a, 1);
    is_stale(a, UINT64_MAX);
    for (uint64_t i = 0; i < 6; i++) is_stale(a, (1ull << 20) + i);
    IS(rn_tcp_listen(b, 2, NULL, 7), RN_INDEX);
    IS(rn_tcp_listen(b, 0, &five, 7), RN_ADDRESS);
    IS(rn_tcp_listen(b, 0, NULL, 0), RN_PORT);
    IS(rn_tcp_listen(b, 0, NULL, 7), RN_OK);
    IS(rn_tcp_listen(b, 0, NULL, 8), RN_IN_USE);
    IS(rn_tcp_listen(b, 1, NULL, 7), RN_IN_USE);
    IS(rn_tcp_unlisten(b, 2), RN_INDEX);
    IS(rn_tcp_accept(b).status, RN_NOTHING);
    IS(rn_tcp_ended(b).status, RN_NOTHING);
    IS(rn_tcp_connect(a, clock_now, NULL, 0, 7).status, RN_ADDRESS);
    IS(rn_tcp_connect(a, clock_now, &five, 0, 7).status, RN_ADDRESS);
    IS(rn_tcp_connect(a, clock_now, &to, 0, 0).status, RN_PORT);
    IS(rn_tcp_connect(a, 1ull << 63, &to, 0, 7).status, RN_TIME);
    IS(rn_tcp_connect(a, clock_now, &group, 0, 7).status, RN_UNREACHABLE);
    IS(rn_tcp_connect(a, clock_now, &own, 0, 7).status, RN_UNREACHABLE);
    uint64_t theirs;
    rn_id id = opened(a, b, &theirs);
    CHECK(id.id >= 1u << 20);
    rn_info info = rn_tcp_info(a, id.id);
    IS(info.status, RN_OK);
    IS(info.state, RN_ESTABLISHED);
    IS(info.reason, 0);
    IS(info.remote_port, 7);
    IS(info.readable, 0);
    IS(info.room, 4096);
    CHECK(info.local.version == 4 && info.local.bytes[3] == 1 && info.remote.bytes[3] == 2);
    IS(rn_tcp_connect(a, clock_now, &to, info.port, 7).status, RN_IN_USE);
    /* An id of the right place and another generation, and the other way round. */
    is_stale(a, id.id + (1ull << 20));
    is_stale(a, id.id - (1ull << 20));
    is_stale(a, id.id + 1);
    IS(rn_tcp_write(a, id.id, NULL, 0), 0);
    IS(rn_tcp_read(a, id.id, NULL, 0), 0);
    IS(rn_tcp_read(a, id.id, text, sizeof text), 0);
    IS(rn_tcp_write(a, id.id, text, sizeof text), 4096);
    IS(rn_tcp_write(a, id.id, text, sizeof text), 0);
    meet(a, b);
    IS(rn_tcp_info(b, theirs).readable, 4096);
    uint8_t *exact = malloc(100);
    IS(rn_tcp_read(b, theirs, exact, 100), 100);
    free(exact);
    IS(rn_tcp_read(b, theirs, text, sizeof text), 3996);
    IS(rn_tcp_close(a, id.id), RN_OK);
    IS(rn_tcp_close(a, id.id), RN_OK);
    IS(rn_tcp_write(a, id.id, text, 1), RN_CLOSED);
    meet(a, b);
    IS(rn_tcp_read(b, theirs, text, 1), RN_END);
    IS(rn_tcp_write(b, theirs, text, 3), 3);
    IS(rn_tcp_release(b, 1ull << 63, theirs, 0), RN_TIME);
    IS(rn_tcp_release(b, clock_now, theirs, UINT64_MAX), RN_OK);
    is_stale(b, theirs);
    meet(a, b);
    IS(rn_tcp_read(a, id.id, text, 10), 3);
    IS(rn_tcp_read(a, id.id, text, 10), RN_END);
    IS(rn_tcp_release(a, clock_now, id.id, 0), RN_OK);
    is_stale(a, id.id);
    meet(a, b);
    clock_now += 100000000;
    meet(a, b);
    /* Its place is used again, and the old ids stay bad. */
    uint64_t before = id.id, before_theirs = theirs;
    for (int i = 0; i < 40; i++) {
        rn_id again = opened(a, b, &theirs);
        CHECK(again.id != before && theirs != before_theirs);
        is_stale(a, before);
        is_stale(b, before_theirs);
        IS(rn_tcp_abort(a, again.id), RN_OK);
        IS(rn_tcp_read(a, again.id, text, 1), RN_CLOSED);
        meet(a, b);
        /* It is over once the RST has gone. */
        rn_ended end = rn_tcp_ended(a);
        IS(end.status, RN_OK);
        CHECK(end.id == again.id && end.reason == RN_ABORTED);
        IS(rn_tcp_ended(a).status, RN_NOTHING);
        IS(rn_tcp_write(b, theirs, text, 1), RN_CLOSED);
        IS(rn_tcp_read(b, theirs, text, 1), RN_CLOSED);
        IS(rn_tcp_info(b, theirs).reason, RN_RESET);
        IS(rn_tcp_release(a, clock_now, again.id, 0), RN_OK);
        IS(rn_tcp_release(b, clock_now, theirs, 0), RN_OK);
        before = again.id;
        before_theirs = theirs;
    }
    /* An early time counts as the last one, for patience too, so there is time to send this. */
    rn_id left = opened(a, b, &theirs);
    IS(rn_tcp_write(a, left.id, text, 3), 3);
    IS(rn_tcp_release(a, 0, left.id, 1000000), RN_OK);
    meet(a, b);
    IS(rn_tcp_read(b, theirs, text, 10), 3);
    IS(rn_tcp_release(b, clock_now, theirs, 0), RN_OK);
    clock_now += 100000000;
    meet(a, b);
    /* More than there is room for. */
    int32_t status = RN_OK;
    for (int i = 0; i < 6; i++) status = rn_tcp_connect(a, clock_now, &to, 0, 7).status;
    IS(status, RN_FULL);
    rn_free(a);
    rn_free(b);
}

/* A TCP segment without text from 10.0.0.2:7, whoever sends it. */
static void forge(rn_stack *to, uint16_t port, uint32_t seq, uint8_t flags) {
    uint8_t it[40] = {0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0, 7, (uint8_t)(port >> 8), (uint8_t)port,
        (uint8_t)(seq >> 24), (uint8_t)(seq >> 16), (uint8_t)(seq >> 8), (uint8_t)seq, 0, 0, 0, 0, 0x50, flags, 0x10, 0};
    for (int part = 0; part < 2; part++) {
        /* The IP header, and then the pseudo-header with the segment. */
        uint32_t sum = part ? 6 + 20 : 0;
        for (int i = part ? 12 : 0; i < (part ? 40 : 20); i += 2) sum += (uint32_t)it[i] << 8 | it[i + 1];
        while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
        it[part ? 36 : 10] = (uint8_t)(~sum >> 8);
        it[part ? 37 : 11] = (uint8_t)~sum;
    }
    IS(rn_receive(to, clock_now, it, sizeof it).status, RN_OK);
}

/* An attempt that never opened has no whole stream, whatever strangers sent meanwhile. */
static void never_opened(void) {
    rn_address to = four(10, 0, 0, 2);
    uint8_t text[4];
    /* Way 0: a RST for our SYN. 1: an abort in SYN-SENT. 2: an abort in SYN-RECEIVED. 3 and 4: a stranger's SYN and RST, and then 1 or 0. */
    for (int way = 0; way < 5; way++) {
        rn_stack *a = host(1, 0), *b = host(2, 0);
        uint64_t id = rn_tcp_connect(a, clock_now, &to, 0, 7).id;
        uint16_t port = rn_tcp_info(a, id).port;
        if (way >= 2) {
            while (rn_transmit(a, clock_now, packet, sizeof packet) > 0) {}
            forge(a, port, 5000, 2);
            IS(rn_tcp_info(a, id).state, RN_SYN_RECEIVED);
        }
        if (way >= 3) {
            forge(a, port, 5001, 4);
            IS(rn_tcp_info(a, id).state, RN_SYN_SENT);
        }
        IS(rn_tcp_read(a, id, text, sizeof text), 0);
        if (way == 1 || way == 2 || way == 3) IS(rn_tcp_abort(a, id), RN_OK);
        else {
            /* Nobody listens there. */
            for (int i = 0; i < 100 && rn_tcp_info(a, id).state != RN_STATE_CLOSED; i++) meet(a, b);
        }
        IS(rn_tcp_info(a, id).state, RN_STATE_CLOSED);
        IS(rn_tcp_read(a, id, text, sizeof text), RN_CLOSED);
        rn_free(a);
        rn_free(b);
    }
}

/* Closed before the peer has answered: nothing more is taken, and what was written comes to the peer with the end behind it. */
static void closed_early(void) {
    rn_address to = four(10, 0, 0, 2);
    uint8_t text[8];
    /* Way 0: rn_tcp_close. 1: rn_tcp_release. 2 and 3: the same after a stranger's SYN. */
    for (int way = 0; way < 4; way++) {
        rn_stack *a = host(1, 0), *b = host(2, 0);
        IS(rn_tcp_listen(b, 0, NULL, 7), RN_OK);
        uint64_t id = rn_tcp_connect(a, clock_now, &to, 0, 7).id;
        IS(rn_tcp_info(a, id).room, 4096);
        IS(rn_tcp_write(a, id, (const uint8_t *)"abc", 3), 3);
        IS(rn_tcp_info(a, id).room, 4093);
        if (way >= 2) {
            while (rn_transmit(a, clock_now, packet, sizeof packet) > 0) {}
            forge(a, rn_tcp_info(a, id).port, 5000, 2);
            IS(rn_tcp_info(a, id).state, RN_SYN_RECEIVED);
        }
        if (way % 2) IS(rn_tcp_release(a, clock_now, id, 60000000), RN_OK);
        else {
            for (int i = 0; i < 2; i++) {
                IS(rn_tcp_close(a, id), RN_OK);
                IS(rn_tcp_info(a, id).state, way ? RN_SYN_RECEIVED : RN_SYN_SENT);
                IS(rn_tcp_info(a, id).room, 0);
                IS(rn_tcp_write(a, id, (const uint8_t *)"x", 1), RN_CLOSED);
                IS(rn_tcp_write(a, id, NULL, 0), RN_CLOSED);
                IS(rn_tcp_read(a, id, text, sizeof text), 0);
            }
        }
        IS(rn_tcp_ended(a).status, RN_NOTHING);
        rn_id theirs = {0};
        for (int i = 0; i < 10; i++) {
            meet(a, b);
            theirs = rn_tcp_accept(b);
            if (theirs.status == RN_OK) break;
        }
        IS(theirs.status, RN_OK);
        meet(a, b);
        IS(rn_tcp_read(b, theirs.id, text, sizeof text), 3);
        CHECK(!memcmp(text, "abc", 3));
        IS(rn_tcp_read(b, theirs.id, text, sizeof text), RN_END);
        if (way % 2 == 0) {
            IS(rn_tcp_info(a, id).room, 0);
            IS(rn_tcp_write(a, id, (const uint8_t *)"x", 1), RN_CLOSED);
        }
        rn_free(a);
        rn_free(b);
    }
    /* Without text the attempt is over at once. */
    rn_stack *a = host(1, 0);
    uint64_t id = rn_tcp_connect(a, clock_now, &to, 0, 7).id;
    IS(rn_tcp_close(a, id), RN_OK);
    IS(rn_tcp_info(a, id).state, RN_STATE_CLOSED);
    IS(rn_tcp_info(a, id).room, 0);
    IS(rn_tcp_write(a, id, (const uint8_t *)"x", 1), RN_CLOSED);
    IS(rn_tcp_read(a, id, text, sizeof text), RN_CLOSED);
    while (rn_transmit(a, clock_now, packet, sizeof packet) > 0) {}
    rn_ended end = rn_tcp_ended(a);
    IS(end.status, RN_OK);
    CHECK(end.id == id);
    IS(end.reason, RN_ABORTED);
    rn_free(a);
}

/* The peer's FIN comes, but not the text before it. Then the connection ends, by us or by the peer. */
static void fin_behind_a_gap(void) {
    uint8_t text[8];
    for (int by_peer = 0; by_peer < 2; by_peer++) {
        rn_stack *a = host(1, 0), *b = host(2, 0);
        uint64_t theirs;
        IS(rn_tcp_listen(b, 0, NULL, 7), RN_OK);
        uint64_t id = opened(a, b, &theirs).id;
        IS(rn_tcp_write(a, id, (const uint8_t *)"abc", 3), 3);
        int lost = 0;
        while (rn_transmit(a, clock_now, packet, sizeof packet) > 0) lost++;
        IS(lost, 1);
        IS(rn_tcp_close(a, id), RN_OK);
        IS(carry(a, b), 1);
        CHECK(packet[33] & 1);
        IS(rn_tcp_info(b, theirs).state, RN_ESTABLISHED);
        IS(rn_tcp_read(b, theirs, text, sizeof text), 0);
        IS(rn_tcp_abort(by_peer ? a : b, by_peer ? id : theirs), RN_OK);
        if (by_peer) carry(a, b);
        rn_info info = rn_tcp_info(b, theirs);
        /* The peer's RST is behind the gap too, and we only ask whether it is meant (RFC 5961). */
        if (by_peer && info.state != RN_STATE_CLOSED) meet(b, a);
        IS(rn_tcp_info(b, theirs).state, RN_STATE_CLOSED);
        IS(rn_tcp_read(b, theirs, text, sizeof text), RN_CLOSED);
        rn_free(a);
        rn_free(b);
    }
}

/* Whoever has read all up to the peer's FIN hears so, however the connection ends then. Without a FIN it is lost. */
static void ends(void) {
    uint8_t text[8];
    for (int way = 0; way < 6; way++) {
        for (int with_text = 0; with_text < 2; with_text++) {
            rn_stack *a = host(1, 0), *b = host(2, 0);
            uint64_t theirs;
            IS(rn_tcp_listen(b, 0, NULL, 7), RN_OK);
            uint64_t id = opened(a, b, &theirs).id;
            if (with_text) IS(rn_tcp_write(a, id, (const uint8_t *)"abc", 3), 3);
            meet(a, b);
            int whole = way < 4;
            if (whole) IS(rn_tcp_close(a, id), RN_OK);
            meet(a, b);
            IS(rn_tcp_info(b, theirs).state, whole ? RN_CLOSE_WAIT : RN_ESTABLISHED);
            if (way == 0) IS(rn_tcp_close(b, theirs), RN_OK);                 /* LAST-ACK, and then the ACK */
            if (way == 1 || way == 4) IS(rn_tcp_abort(b, theirs), RN_OK);     /* ours */
            if (way == 2 || way == 5) IS(rn_tcp_abort(a, id), RN_OK);         /* the peer's */
            if (way == 3) {                                                   /* nobody answers any more */
                IS(rn_tcp_write(b, theirs, (const uint8_t *)"x", 1), 1);
                for (int i = 0; i < 3000 && rn_tcp_info(b, theirs).state != RN_STATE_CLOSED; i++) {
                    while (rn_transmit(b, clock_now, packet, sizeof packet) > 0) {}
                    clock_now += 1000000;
                }
            }
            meet(a, b);
            IS(rn_tcp_info(b, theirs).state, RN_STATE_CLOSED);
            if (with_text) IS(rn_tcp_read(b, theirs, text, sizeof text), 3);
            IS(rn_tcp_read(b, theirs, text, sizeof text), whole ? RN_END : RN_CLOSED);
            IS(rn_tcp_read(b, theirs, text, sizeof text), whole ? RN_END : RN_CLOSED);
            if (way == 0) {
                IS(rn_tcp_read(a, id, text, sizeof text), RN_END);
                clock_now += 300000000;
                meet(a, b);
                IS(rn_tcp_info(a, id).state, RN_STATE_CLOSED);                /* TIME-WAIT is over */
                IS(rn_tcp_read(a, id, text, sizeof text), RN_END);
            }
            rn_free(a);
            rn_free(b);
        }
    }
    /* Nobody ever answered. */
    rn_stack *a = host(1, 0);
    rn_address to = four(10, 0, 0, 2);
    uint64_t id = rn_tcp_connect(a, clock_now, &to, 0, 7).id;
    IS(rn_tcp_read(a, id, text, sizeof text), 0);
    IS(rn_tcp_abort(a, id), RN_OK);
    IS(rn_tcp_read(a, id, text, sizeof text), RN_CLOSED);
    rn_free(a);
}

/* What `a` sends goes to 10.0.0.2 and 10.0.0.3, or nowhere. It gives how many packets the second got. */
static int spread(rn_stack *a, rn_stack *two, rn_stack *three) {
    int count = 0;
    int64_t len;
    while ((len = rn_transmit(a, clock_now, packet, sizeof packet)) > 0) {
        rn_stack *to = packet[19] == 2 ? two : packet[19] == 3 ? three : NULL;
        if (to) IS(rn_receive(to, clock_now, packet, (size_t)len).status, RN_OK);
        count += packet[19] == 3;
    }
    IS(len, 0);
    return count;
}

static void turns(rn_stack *a, rn_stack *two, rn_stack *three) {
    for (int i = 0; i < 20; i++) {
        spread(a, two, three);
        carry(two, a);
        carry(three, a);
        clock_now += 50000;
    }
}

/* `c` got in, and it is the next for rn_tcp_accept. Text goes both ways. */
static uint64_t is_served(rn_stack *a, rn_stack *b, rn_stack *c, uint64_t client) {
    uint8_t text[8];
    rn_id it = rn_tcp_accept(a);
    IS(it.status, RN_OK);
    IS(rn_tcp_info(a, it.id).state, RN_ESTABLISHED);
    IS(rn_tcp_info(a, it.id).remote.bytes[3], 3);
    IS(rn_tcp_read(a, it.id, text, 8), 5);
    CHECK(!memcmp(text, "hello", 5));
    IS(rn_tcp_write(a, it.id, (const uint8_t *)"you", 3), 3);
    turns(a, b, c);
    IS(rn_tcp_read(c, client, text, 8), 3);
    CHECK(!memcmp(text, "you", 3));
    return it.id;
}

/* No place is free, so a SYN is answered with a cookie, and nothing is kept. */
static void cookies(void) {
    uint8_t text[8];
    rn_address to = four(10, 0, 0, 1);
    /* Both places have an open connection. */
    rn_stack *a = host_for(1, 0, 2), *b = host(2, 0), *c = host(3, 0);
    IS(rn_tcp_listen(a, 0, NULL, 7), RN_OK);
    rn_id peers[2], ours[2];
    for (int i = 0; i < 2; i++) {
        peers[i] = rn_tcp_connect(b, clock_now, &to, 0, 7);
        turns(a, b, c);
        ours[i] = rn_tcp_accept(a);
        IS(ours[i].status, RN_OK);
    }
    rn_id client = rn_tcp_connect(c, clock_now, &to, 0, 7);
    IS(client.status, RN_OK);
    IS(carry(c, a), 1);
    IS(spread(a, b, c), 1);
    IS(rn_tcp_info(c, client.id).state, RN_ESTABLISHED);
    IS(rn_tcp_accept(a).status, RN_NOTHING);
    IS(rn_tcp_write(c, client.id, (const uint8_t *)"hello", 5), 5);
    /* Its ACK is still on the way when the first connection ends. That one waits in TIME-WAIT, and we have its id. */
    IS(rn_tcp_close(a, ours[0].id), RN_OK);
    IS(rn_tcp_close(b, peers[0].id), RN_OK);
    for (int i = 0; i < 5; i++) {
        spread(a, b, c);
        carry(b, a);
        clock_now += 50000;
    }
    IS(rn_tcp_info(a, ours[0].id).state, RN_TIME_WAIT);
    /* Now it comes. The place is ours until we let go of it, so there is none yet. */
    carry(c, a);
    IS(rn_tcp_info(a, ours[0].id).state, RN_TIME_WAIT);
    IS(rn_tcp_accept(a).status, RN_NOTHING);
    IS(rn_tcp_release(a, clock_now, ours[0].id, 1000000), RN_OK);
    is_stale(a, ours[0].id);
    /* Then the client sends its text again, which has the cookie too. It is in at once, and the old id stays bad. */
    clock_now = rn_deadline(c);
    int64_t len = rn_transmit(c, clock_now, packet, sizeof packet);
    CHECK(len > 0);
    rn_event event = rn_receive(a, clock_now, packet, (size_t)(len > 0 ? len : 0));
    IS(event.kind, RN_EVENT_ACCEPT);
    is_stale(a, ours[0].id);
    uint64_t id = is_served(a, b, c, client.id);
    CHECK(id != ours[0].id && id % (1u << 20) == ours[0].id % (1u << 20));
    is_stale(a, ours[0].id);
    IS(rn_tcp_accept(a).status, RN_NOTHING);
    IS(rn_tcp_write(b, peers[1].id, (const uint8_t *)"still", 5), 5);
    turns(a, b, c);
    IS(rn_tcp_read(a, ours[1].id, text, 8), 5);
    rn_free(a);
    rn_free(b);
    rn_free(c);
    /* One open connection, and SYNs of somebody who never answers take the rest. */
    a = host_for(1, 0, 2), b = host(2, 0), c = host(3, 0);
    rn_stack *flood = host_for(4, 0, 64);
    IS(rn_tcp_listen(a, 0, NULL, 7), RN_OK);
    peers[0] = rn_tcp_connect(b, clock_now, &to, 0, 7);
    turns(a, b, c);
    ours[0] = rn_tcp_accept(a);
    IS(ours[0].status, RN_OK);
    for (int i = 0; i < 64; i++) IS(rn_tcp_connect(flood, clock_now, &to, 0, 7).status, RN_OK);
    IS(carry(flood, a), 64);
    client = rn_tcp_connect(c, clock_now, &to, 0, 7);
    IS(carry(c, a), 1);
    IS(spread(a, b, c), 1);
    IS(rn_tcp_write(c, client.id, (const uint8_t *)"hello", 5), 5);
    carry(c, a);
    is_served(a, b, c, client.id);
    IS(rn_tcp_write(b, peers[0].id, (const uint8_t *)"still", 5), 5);
    turns(a, b, c);
    IS(rn_tcp_read(a, ours[0].id, text, 8), 5);
    rn_free(a);
    rn_free(b);
    rn_free(c);
    rn_free(flood);
}

int main(void) {
    all_say(NULL, RN_NULL);
    settings();
    addresses();
    for (uint32_t is_ethernet = 0; is_ethernet < 2; is_ethernet++) {
        packets(is_ethernet);
        destinations(is_ethernet);
        inner_sources(is_ethernet);
        connections(is_ethernet);
    }
    sources();
    inner();
    ends();
    never_opened();
    fin_behind_a_gap();
    closed_early();
    groups();
    cookies();
    rn_settings s = usual();
    rn_stack *gone = made(&s);
    IS(rn_free(gone), RN_OK);
    all_say(gone, RN_FREED);
    all_say(gone, RN_FREED);
    printf("%d checks, %d wrong\n", checks, wrong);
    return wrong != 0;
}
