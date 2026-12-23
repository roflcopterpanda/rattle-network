/* SPDX-License-Identifier: MIT
 *
 * Calls everything with arbitrary numbers, and with pointers that are good for their length and no longer.
 * Usage: random [SECONDS [SEED]] */
#include "check.h"
#include <stdlib.h>
#include <time.h>

enum { IDS = 256, STACKS = 3 };

static uint64_t seed;
static rn_stack *stacks[STACKS];
static uint64_t now, calls;
/* Ids that a stack gave, and whether they were released. */
static struct { uint64_t id; int is_gone; } ids[STACKS][IDS];

static uint64_t dice(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed * 0x2545f4914f6cdd1dull;
}

static uint64_t below(uint64_t n) { return (dice() >> 11) % n; }

/* Small, near a limit, or anything. */
static uint64_t number(void) {
    switch (below(5)) {
        case 0: return below(4);
        case 1: return below(70000);
        case 2: return (1ull << below(64)) - below(3);
        case 3: return UINT64_MAX - below(3);
        default: return dice();
    }
}

static uint64_t some_time(void) {
    if (below(200) == 0) return number();
    now += below(4) ? below(2000) : below(20) ? below(300000) : below(100000000);
    return below(10) ? now : now - below(now + 1);
}

/* Of its own size, so that valgrind or ASan sees each byte beyond. */
static uint8_t *buffer(size_t len) {
    if (!len && below(2)) return NULL;
    uint8_t *it = malloc(len ? len : 1);
    if (!it) exit(2);
    uint64_t way = below(3);
    for (size_t i = 0; i < len; i++) it[i] = way == 0 ? (uint8_t)dice() : way == 1 ? 0 : (uint8_t)i;
    return it;
}

static size_t length(void) {
    switch (below(6)) {
        case 0: return 0;
        case 1: return below(80);
        case 2: return 1500 + below(30);
        case 3: return below(70000);
        default: return below(1600);
    }
}

/* Mostly one that means something. */
static const rn_address *address(rn_address *out) {
    memset(out, 0, sizeof *out);
    switch (below(10)) {
        case 0: return NULL;
        case 1:
            out->version = (uint8_t)dice();
            for (int i = 0; i < 16; i++) out->bytes[i] = (uint8_t)dice();
            return out;
        case 2: *out = four(239, 0, 0, (int)below(4)); return out;
        case 3: *out = four(232, 0, 0, (int)below(4)); return out;
        case 4:
            out->version = 6;
            out->bytes[0] = 0xff;
            out->bytes[1] = (uint8_t)below(64);
            out->bytes[15] = (uint8_t)below(4);
            return out;
        case 5:
            out->version = 6;
            out->bytes[0] = 0xfe;
            out->bytes[1] = 0x80;
            out->bytes[15] = (uint8_t)below(4);
            return out;
        default: *out = four(10, 0, 0, (int)below(4)); return out;
    }
}

static uint32_t small(void) { return below(20) ? (uint32_t)below(5) : (uint32_t)number(); }
static uint16_t port(void) { return below(20) ? (uint16_t)below(5) : (uint16_t)number(); }

static void begin(int k) {
    rn_settings s = usual();
    s.is_ethernet = (uint32_t)(seed >> 40 & 1) ? 1 : 0;
    s.mac[0] = 2;
    s.mac[5] = (uint8_t)k;
    s.user_timeout = 30000000;
    s.mtu = below(2) ? 1500 : 1280 + (uint32_t)below(3000);
    for (int i = 0; i < 4; i++) s.keys[i] = dice() | 1;
    if (below(3) == 0) {
        /* One number in it is anything. */
        size_t at = below(sizeof s / 4) * 4;
        uint32_t value = (uint32_t)number();
        memcpy((char *)&s + at, &value, 4);
    }
    if (s.memory_limit > 1 << 27) s.memory_limit = 1 << 27;
    rn_made it = rn_new(&s);
    CHECK((it.status == RN_OK) == (it.stack != NULL));
    CHECK(it.status <= 0 && it.status >= RN_MEMORY - 5);
    if (!it.stack) return;
    if (stacks[k]) IS(rn_free(stacks[k]), RN_OK);
    stacks[k] = it.stack;
    memset(ids[k], 0, sizeof ids[k]);
    rn_address own = four(10, 0, 0, k + 1), six = {6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (uint8_t)(k + 1)}};
    IS(rn_add_address(it.stack, &own, 24), RN_OK);
    IS(rn_add_address(it.stack, &six, 64), RN_OK);
    rn_tcp_listen(it.stack, 0, NULL, 1);
    rn_udp_bind(it.stack, 0, NULL, 2);
}

static void keep(int k, rn_id it) {
    if (it.status) {
        IS(it.id, 0);
        return;
    }
    CHECK(it.id >= 1u << 20);
    for (int i = 0; i < IDS; i++) CHECK(ids[k][i].id != it.id);
    int at = (int)below(IDS);
    /* One that isn't released yet is lost here. Its connection ends by the user timeout, and its place stays taken. */
    if (ids[k][at].id && !ids[k][at].is_gone) rn_tcp_release(stacks[k], now, ids[k][at].id, 0);
    ids[k][at].id = it.id;
    ids[k][at].is_gone = 0;
}

/* What `from` sends comes to some of the others, whole or not. */
static void carry(int from) {
    int64_t need = rn_buffer_bytes(stacks[from]);
    uint64_t at = some_time();
    for (int i = 0; i < 20; i++) {
        uint8_t *packet = buffer((size_t)need);
        int64_t len = rn_transmit(stacks[from], at, packet, (size_t)need);
        calls++;
        CHECK(len <= need && (len >= 0 || (len == RN_TIME && at >> 63)));
        if (len > 0) {
            if (below(30) == 0) packet[below((uint64_t)len)] ^= (uint8_t)(1 << below(8));
            uint8_t *exact = malloc((size_t)len);
            memcpy(exact, packet, (size_t)len);
            for (int k = 0; k < STACKS; k++) {
                if (k == from || !stacks[k] || below(20) == 0) continue;
                rn_event e = rn_receive(stacks[k], at, exact, (size_t)len);
                calls++;
                IS(e.status, RN_OK);
                CHECK(e.kind <= RN_EVENT_GROUP);
                CHECK((e.kind == RN_EVENT_TCP) == (e.id >= 1u << 20));
            }
            free(exact);
        }
        free(packet);
        if (len <= 0) break;
    }
}

static int is_code(int64_t it) { return it >= RN_NEEDS_SOURCE && it <= -7; }

static void step(void) {
    int k = (int)below(STACKS);
    rn_stack *s = stacks[k];
    int which = (int)below(IDS);
    uint64_t id = below(8) ? ids[k][which].id : number();
    /* By chance it can be a good one. */
    for (int i = 0; i < IDS; i++)
        if (id && ids[k][i].id == id) which = i;
    int is_known = id && ids[k][which].id == id;
    int is_gone = is_known && ids[k][which].is_gone;
    rn_address a, b;
    const rn_address *to = address(&a), *other = address(&b);
    size_t len = length();
    uint8_t *text = buffer(len);
    int64_t got = 0;
    calls++;
    switch (below(26)) {
        case 0: if (below(300) == 0) begin(k); break;
        case 1: if (below(50) == 0) got = rn_add_address(s, to, (uint8_t)number()); break;
        case 2: if (below(50) == 0) got = rn_add_route(s, to, (uint8_t)number(), other); break;
        case 3: IS(rn_receive(s, now, text, len).status, RN_OK); break;
        case 4: got = rn_transmit(s, some_time(), text, len); CHECK(got <= (int64_t)len); break;
        case 5: rn_deadline(s); break;
        case 6: case 7: keep(k, rn_tcp_connect(s, some_time(), to, port(), port())); break;
        case 8: got = rn_tcp_listen(s, small(), to, port()); break;
        case 9: if (below(10) == 0) got = rn_tcp_unlisten(s, small()); break;
        case 10: keep(k, rn_tcp_accept(s)); break;
        case 11: case 12: got = rn_tcp_write(s, id, text, len); CHECK(got <= (int64_t)len); if (is_gone) IS(got, RN_STALE); break;
        case 13: case 14: got = rn_tcp_read(s, id, text, len); CHECK(got <= (int64_t)len); if (is_gone) IS(got, RN_STALE); break;
        case 15: got = rn_tcp_close(s, id); if (is_gone) IS(got, RN_STALE); break;
        case 16: got = rn_tcp_abort(s, id); if (is_gone) IS(got, RN_STALE); break;
        case 17:
            got = rn_tcp_release(s, now, id, number());
            if (is_known) IS(got, is_gone ? RN_STALE : RN_OK);
            if (is_known) ids[k][which].is_gone = 1;
            break;
        case 18: {
            rn_info i = rn_tcp_info(s, id);
            got = i.status;
            if (is_known) IS(got, is_gone ? RN_STALE : RN_OK);
            CHECK(i.state <= RN_STATE_CLOSED && i.reason <= RN_ABORTED);
            break;
        }
        case 19: got = rn_tcp_ended(s).status; break;
        case 20:
            got = rn_udp_bind(s, small(), to, port());
            CHECK(got <= 65535);
            if (below(3) == 0) rn_udp_unbind(s, small());
            rn_udp_set_hop_limit(s, small(), (uint8_t)number());
            break;
        case 21: got = rn_udp_send(s, small(), to, port(), text, len); break;
        case 22: case 23: {
            rn_datagram d = below(2) ? rn_udp_receive(s, small()) : rn_group_receive(s, small());
            got = d.status;
            uint32_t sum = 0;
            for (size_t i = 0; i < d.len; i++) sum += d.text[i];
            CHECK(!d.status ? sum <= 255u * 65535 : d.len == 0);
            break;
        }
        case 24:
            got = rn_group_bind(s, small(), port());
            rn_group_tune(s, small(), (uint8_t)number(), small());
            if (below(10) == 0) rn_group_unbind(s, some_time(), small());
            break;
        default:
            got = below(2)   ? rn_group_join(s, some_time(), small(), to, other)
                  : below(2) ? rn_group_leave(s, some_time(), small(), to, other)
                             : rn_group_send(s, some_time(), small(), to, port(), text, len);
    }
    CHECK(got >= 0 || is_code(got));
    free(text);
    if (below(3) == 0 && stacks[k]) carry(k);
}

int main(int count, char **given) {
    double seconds = count > 1 ? atof(given[1]) : 5;
    seed = count > 2 ? strtoull(given[2], NULL, 10) : (uint64_t)time(NULL);
    if (!seed) seed = 1;
    printf("seed %llu\n", (unsigned long long)seed);
    for (int k = 0; k < STACKS; k++)
        while (!stacks[k]) begin(k);
    struct timespec first, last;
    clock_gettime(CLOCK_MONOTONIC, &first);
    do {
        for (int i = 0; i < 1000 && wrong < 20; i++) step();
        clock_gettime(CLOCK_MONOTONIC, &last);
    } while (wrong < 20 && (double)(last.tv_sec - first.tv_sec) + (double)(last.tv_nsec - first.tv_nsec) / 1e9 < seconds);
    for (int k = 0; k < STACKS; k++) rn_free(stacks[k]);
    printf("%llu calls, %d checks, %d wrong\n", (unsigned long long)calls, checks, wrong);
    return wrong != 0;
}
