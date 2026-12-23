/* SPDX-License-Identifier: MIT
 *
 * The smallest use of the library: two stacks in one program, with an array between them instead of a network. One listens, the
 * other sends a line, and the first one sends it back. tools/ffi.sh builds it. */
#include <rattle_network.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

static void stop(const char *what, long code) {
    fprintf(stderr, "%s: %ld\n", what, code);
    exit(1);
}

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}

static rn_stack *host(uint8_t last) {
    rn_settings settings;
    rn_settings_default(&settings);
    settings.connections = 4;
    if (getrandom(settings.keys, sizeof settings.keys, 0) != sizeof settings.keys) stop("getrandom", 0);
    rn_made made = rn_new(&settings);
    if (made.status) stop("rn_new", made.status);
    rn_address own = {4, {10, 0, 0, last}};
    int32_t status = rn_add_address(made.stack, &own, 24);
    if (status) stop("rn_add_address", status);
    return made.stack;
}

/* All that `from` has to send goes to `to`. */
static void carry(rn_stack *from, rn_stack *to) {
    static uint8_t packet[65549];
    int64_t len;
    while ((len = rn_transmit(from, now(), packet, sizeof packet)) > 0) rn_receive(to, now(), packet, (size_t)len);
    if (len < 0) stop("rn_transmit", len);
}

int main(void) {
    static const char line[] = "Hello from C";
    rn_stack *client = host(1), *server = host(2);
    int32_t status = rn_tcp_listen(server, 0, NULL, 7);
    if (status) stop("rn_tcp_listen", status);
    rn_address to = {4, {10, 0, 0, 2}};
    rn_id asked = rn_tcp_connect(client, now(), &to, 0, 7), taken = {RN_NOTHING, 0};
    if (asked.status) stop("rn_tcp_connect", asked.status);
    if (rn_tcp_write(client, asked.id, (const uint8_t *)line, sizeof line) != sizeof line) stop("rn_tcp_write", 0);
    uint8_t text[256];
    int64_t have = 0;
    for (int turn = 0; have < (int64_t)sizeof line; turn++) {
        if (turn > 1000000) stop("no answer", turn);
        carry(client, server);
        if (taken.status) taken = rn_tcp_accept(server);
        int64_t len = rn_tcp_read(server, taken.id, text, sizeof text);
        if (len > 0) rn_tcp_write(server, taken.id, text, (size_t)len);
        carry(server, client);
        len = rn_tcp_read(client, asked.id, text + have, sizeof text - (size_t)have);
        if (len < 0) stop("rn_tcp_read", len);
        have += len;
    }
    puts((char *)text);
    rn_tcp_release(client, now(), asked.id, 0);
    rn_tcp_release(server, now(), taken.id, 0);
    rn_free(client);
    rn_free(server);
    return 0;
}
