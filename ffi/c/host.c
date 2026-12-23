/* SPDX-License-Identifier: MIT
 *
 * A host on a TAP device, in C. It echoes TCP and UDP at port 7, or opens a connection and sends.
 *
 * Usage: tools/tap.py DEVICE host ADDRESS[,ADDRESS] serve
 *        tools/tap.py DEVICE host ADDRESS[,ADDRESS] send ADDRESS PORT BYTES
 * The addresses of its own have prefixes: 10.1.0.2/24,fd01::2/64 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <rattle_network.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

enum { CONNECTIONS = 64, PIECE = 65536 };

static int card;
static rn_stack *stack;
static uint8_t frame[65549], held[CONNECTIONS][PIECE];
static size_t have[CONNECTIONS], done[CONNECTIONS];
static uint64_t ids[CONNECTIONS];

static void stop(const char *what, long code) {
    fprintf(stderr, "%s: %ld\n", what, code);
    exit(1);
}

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}

static rn_address address(const char *text) {
    rn_address it = {0};
    if (inet_pton(AF_INET, text, it.bytes) == 1) it.version = 4;
    else if (inet_pton(AF_INET6, text, it.bytes) == 1) it.version = 6;
    else stop(text, 0);
    return it;
}

static void start(char *own) {
    rn_settings settings;
    rn_settings_default(&settings);
    settings.is_ethernet = 1;
    settings.connections = CONNECTIONS;
    settings.stream_bytes = 1 << 20;
    settings.datagram_bytes = 1 << 20;
    settings.long_bytes = 1 << 20;
    settings.time_wait = 1000000;
    memcpy(settings.mac, "\x02\0\0\0\0\2", 6);
    if (getrandom(settings.keys, sizeof settings.keys, 0) != sizeof settings.keys) stop("getrandom", errno);
    rn_made made = rn_new(&settings);
    if (made.status) stop("rn_new", made.status);
    stack = made.stack;
    for (char *it = strtok(own, ","); it; it = strtok(NULL, ",")) {
        char *slash = strchr(it, '/');
        if (!slash) stop("no prefix", 0);
        *slash = 0;
        rn_address a = address(it);
        int32_t status = rn_add_address(stack, &a, (uint8_t)atoi(slash + 1));
        if (status) stop("rn_add_address", status);
    }
}

/* Sends what there is to send, waits for a frame or the deadline, and takes what has come. */
static void turn(int is_busy) {
    int64_t len;
    while ((len = rn_transmit(stack, now(), frame, sizeof frame)) > 0)
        if (write(card, frame, (size_t)len) < 0 && errno != EAGAIN && errno != EIO) stop("write", errno);
    if (len < 0) stop("rn_transmit", len);
    uint64_t at = rn_deadline(stack), here = now();
    int wait = at <= here || is_busy ? 0 : at - here > 1000000 ? 1000 : (int)((at - here) / 1000 + 1);
    struct pollfd it = {card, POLLIN, 0};
    poll(&it, 1, wait);
    for (int n = 0; n < 64; n++) {
        ssize_t got = read(card, frame, sizeof frame);
        if (got <= 0) break;
        rn_event event = rn_receive(stack, now(), frame, (size_t)got);
        if (event.status) stop("rn_receive", event.status);
    }
}

/* Gives back what came. It says whether something moved. */
static int echo(int i) {
    int moved = 0;
    if (done[i] == have[i]) {
        int64_t len = rn_tcp_read(stack, ids[i], held[i], PIECE);
        if (len == RN_END) {
            rn_tcp_release(stack, now(), ids[i], 10000000);
            ids[i] = 0;
            return 1;
        }
        if (len < 0) {
            rn_tcp_release(stack, now(), ids[i], 0);
            ids[i] = 0;
            return 1;
        }
        have[i] = (size_t)len;
        done[i] = 0;
        moved = len > 0;
    }
    if (done[i] < have[i]) {
        int64_t len = rn_tcp_write(stack, ids[i], held[i] + done[i], have[i] - done[i]);
        if (len > 0) {
            done[i] += (size_t)len;
            moved = 1;
        }
    }
    return moved;
}

static void serve(void) {
    int32_t status = rn_tcp_listen(stack, 0, NULL, 7);
    if (status) stop("rn_tcp_listen", status);
    status = rn_udp_bind(stack, 0, NULL, 7);
    if (status != 7) stop("rn_udp_bind", status);
    static uint8_t copy[65536];
    int is_busy = 0;
    for (;;) {
        turn(is_busy);
        is_busy = 0;
        for (int i = 0; i < CONNECTIONS; i++) {
            if (!ids[i]) {
                rn_id next = rn_tcp_accept(stack);
                if (next.status) continue;
                ids[i] = next.id;
                have[i] = done[i] = 0;
            }
            is_busy |= echo(i);
        }
        rn_datagram it = rn_udp_receive(stack, 0);
        if (!it.status) {
            /* Its bytes are the stack's until the next call. */
            if (it.len) memcpy(copy, it.text, it.len);
            rn_udp_send(stack, 0, &it.from, it.from_port, copy, it.len);
            is_busy = 1;
        }
    }
}

/* Sends bytes that count up to 250 and begin again. */
static void push(const char *to, int port, uint64_t bytes) {
    rn_address peer = address(to);
    rn_id it = rn_tcp_connect(stack, now(), &peer, 0, (uint16_t)port);
    if (it.status) stop("rn_tcp_connect", it.status);
    static uint8_t text[251 * 200];
    for (size_t i = 0; i < sizeof text; i++) text[i] = (uint8_t)(i % 251);
    uint64_t at = 0;
    for (;;) {
        int64_t len = 1;
        while (at < bytes && len > 0) {
            size_t from = at % 251, n = sizeof text - from;
            len = rn_tcp_write(stack, it.id, text + from, n < bytes - at ? n : (size_t)(bytes - at));
            if (len < 0) stop("rn_tcp_write", len);
            at += (uint64_t)len;
        }
        if (at == bytes) rn_tcp_close(stack, it.id);
        turn(0);
        rn_ended end = rn_tcp_ended(stack);
        if (!end.status) {
            if (end.id != it.id || end.reason != RN_DONE) stop("ended", end.reason);
            rn_tcp_release(stack, now(), it.id, 0);
            return;
        }
    }
}

int main(int count, char **given) {
    if (count < 4) stop("see the top of host.c for its arguments", count);
    card = atoi(given[1]);
    start(given[2]);
    if (!strcmp(given[3], "serve")) serve();
    if (!strcmp(given[3], "send") && count == 7) push(given[4], atoi(given[5]), strtoull(given[6], NULL, 10));
    rn_free(stack);
    return 0;
}
