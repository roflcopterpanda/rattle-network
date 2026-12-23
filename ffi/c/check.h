/* SPDX-License-Identifier: MIT */
#ifndef CHECK_H
#define CHECK_H

#include <rattle_network.h>
#include <stdio.h>
#include <string.h>

static int wrong, checks;

#define CHECK(it)                                                        \
    do {                                                                 \
        checks++;                                                        \
        if (!(it)) {                                                     \
            wrong++;                                                     \
            fprintf(stderr, "%s:%d: not so: %s\n", __FILE__, __LINE__, #it); \
        }                                                                \
    } while (0)

#define IS(it, code)                                                                                               \
    do {                                                                                                           \
        long long given_ = (long long)(it);                                                                           \
        checks++;                                                                                                  \
        if (given_ != (code)) {                                                                                       \
            wrong++;                                                                                               \
            fprintf(stderr, "%s:%d: %s gives %lld and not %lld\n", __FILE__, __LINE__, #it, given_, (long long)(code)); \
        }                                                                                                          \
    } while (0)

static inline rn_settings usual(void) {
    rn_settings s;
    memset(&s, 0xff, sizeof s);
    rn_settings_default(&s);
    s.connections = 4;
    s.stream_bytes = 4096;
    s.sockets = 3;
    s.listeners = 2;
    for (int i = 0; i < 4; i++) s.keys[i] = 0x0123456789abcdefull * (unsigned)(i + 1);
    return s;
}

static inline rn_address four(int a, int b, int c, int d) {
    rn_address it = {4, {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d}};
    return it;
}

#endif
