/* SPDX-License-Identifier: MIT
 *
 * Times turns between two stacks. compare/calls does the same without C between. */
#include <rattle_network.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { TURNS = 1000000, TIMES = 7 };

static uint8_t packet[1500], text[1500];
static uint64_t now = 1;
static volatile uint64_t kept;
/* A few turns give nothing, as another packet goes first, such as a delayed ACK. */
static uint64_t came;

static rn_stack *host(int last) {
    rn_settings s;
    rn_settings_default(&s);
    s.user_timeout = 0;
    for (int i = 0; i < 3; i++) s.keys[i] = (uint64_t)i + 1;
    s.keys[3] = (uint64_t)last;
    rn_made it = rn_new(&s);
    rn_address own = {4, {10, 0, 0, (uint8_t)last}};
    if (it.status || rn_add_address(it.stack, &own, 24)) exit(1);
    return it.stack;
}

static void pass(rn_stack *from, rn_stack *to) {
    int64_t len = rn_transmit(from, now, packet, sizeof packet);
    if (len > 0) kept = rn_receive(to, now, packet, (size_t)len).id;
}

int main(void) {
    rn_stack *a = host(1), *b = host(2);
    rn_address to = {4, {10, 0, 0, 2}};
    if (rn_udp_bind(a, 0, NULL, 9) != 9 || rn_udp_bind(b, 0, NULL, 7) != 7 || rn_tcp_listen(b, 0, NULL, 7)) return 1;
    rn_id ours = rn_tcp_connect(a, now, &to, 0, 7);
    for (int i = 0; i < 4; i++) {
        pass(a, b);
        pass(b, a);
    }
    rn_id theirs = rn_tcp_accept(b);
    if (ours.status || theirs.status) return 1;
    double best[3] = {1e18, 1e18, 1e18};
    for (int n = 0; n < TIMES; n++)
        for (int k = 0; k < 3; k++) {
            struct timespec first, last;
            clock_gettime(CLOCK_MONOTONIC, &first);
            for (int i = 0; i < TURNS; i++) {
                if (k == 0) kept = rn_deadline(a);
                else now++;
                if (k == 1) {
                    rn_udp_send(a, 0, &to, 7, text, 32);
                    pass(a, b);
                    rn_datagram it = rn_udp_receive(b, 0);
                    came += !it.status && it.len == 32;
                }
                if (k == 2) {
                    rn_tcp_write(a, ours.id, text, 32);
                    pass(a, b);
                    kept = (uint64_t)rn_tcp_read(b, theirs.id, text, sizeof text);
                    rn_tcp_write(b, theirs.id, text, 32);
                    pass(b, a);
                    came += rn_tcp_read(a, ours.id, text, sizeof text) >= 32;
                }
            }
            clock_gettime(CLOCK_MONOTONIC, &last);
            double time = (double)(last.tv_sec - first.tv_sec) * 1e9 + (double)(last.tv_nsec - first.tv_nsec);
            if (time < best[k]) best[k] = time;
        }
    printf("rn_deadline %.1f ns, UDP, 4 calls %.1f ns, TCP, 8 calls %.1f ns\n", best[0] / TURNS, best[1] / TURNS, best[2] / TURNS);
    if (came >= TURNS / 100 * 99 * 2 * TIMES) return 0;
    printf("only %llu turns gave something\n", (unsigned long long)came);
    return 1;
}
