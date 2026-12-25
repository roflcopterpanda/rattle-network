// SPDX-License-Identifier: MIT

// Our stack on a TAP device for path.py, through its C interface: what compare/stack/src/bin/tap.rs does with smoltcp, with the
// same buffers, the same settings of TCP but for what smoltcp hasn't, and the same loop.
// tools/tap.py DEVICE ours ADDRESS/PREFIX busy|idle: port 7 echoes TCP and UDP, 9 takes bytes, and 19 sends them.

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

enum { PIECE = 65536, PLACES = 8 };

static const int ports[] = {7, 9, 19};
static uint8_t frame[1514], buffer[PIECE], held[PLACES][PIECE], body[251 * 261];
static struct {
  uint64_t id;
  int port;
  size_t have, done;
} all[PLACES];

static void need(int is_good, const char *what, long code) {
  if (is_good) return;
  fprintf(stderr, "%s: %ld\n", what, code);
  exit(1);
}

static uint64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}

static rn_stack *start(char *own) {
  rn_settings it;
  rn_settings_default(&it);
  it.is_ethernet = 1;
  it.connections = PLACES;
  it.stream_bytes = 1 << 20;
  it.datagram_bytes = 1 << 18;
  it.time_wait = 1;
  memcpy(it.mac, "\x02\0\0\0\0\x09", 6);
  need(getrandom(it.keys, sizeof it.keys, 0) == sizeof it.keys, "getrandom", errno);
  rn_made made = rn_new(&it);
  need(!made.status, "rn_new", made.status);
  char *slash = strchr(own, '/');
  need(slash != NULL, "no prefix", 0);
  *slash = 0;
  rn_address address = {.version = 4};
  need(inet_pton(AF_INET, own, address.bytes) == 1, own, 0);
  need(!rn_add_address(made.stack, &address, (uint8_t)atoi(slash + 1)), "rn_add_address", 0);
  for (int i = 0; i < 3; i++) need(!rn_tcp_listen(made.stack, (uint32_t)i, NULL, (uint16_t)ports[i]), "rn_tcp_listen", i);
  need(rn_udp_bind(made.stack, 0, NULL, 7) == 7, "rn_udp_bind", 0);
  return made.stack;
}

static void serve(rn_stack *stack, int i) {
  uint64_t id = all[i].id;
  int64_t len = 0;
  size_t sent = 0;
  if (all[i].port == 19) {
    while ((len = rn_tcp_write(stack, id, body + sent % 251, PIECE - 536)) > 0) sent += (size_t)len;
    if (len == 0) len = rn_tcp_read(stack, id, buffer, PIECE);
  } else if (all[i].port == 9) {
    while ((len = rn_tcp_read(stack, id, buffer, PIECE)) > 0) {}
  } else {
    do {
      if (all[i].done == all[i].have) {
        if ((len = rn_tcp_read(stack, id, held[i], PIECE)) <= 0) break;
        all[i].have = (size_t)len;
        all[i].done = 0;
      }
      len = rn_tcp_write(stack, id, held[i] + all[i].done, all[i].have - all[i].done);
      if (len > 0) all[i].done += (size_t)len;
    } while (len > 0);
  }
  if (len >= 0) return;
  rn_tcp_release(stack, now(), id, 1000000);
  all[i].id = 0;
}

int main(int count, char **words) {
  need(count == 4, "see the top of ours.c for its arguments", count);
  int card = atoi(words[1]), is_busy = !strcmp(words[3], "busy");
  for (size_t i = 0; i < sizeof body; i++) body[i] = (uint8_t)(i % 251);
  rn_stack *stack = start(words[2]);
  for (;;) {
    ssize_t got;
    while ((got = read(card, frame, sizeof frame)) > 0) rn_receive(stack, now(), frame, (size_t)got);
    need(errno == EAGAIN || errno == EIO, "read", errno);
    for (rn_id next; !(next = rn_tcp_accept(stack)).status;) {
      for (int i = 0; i < PLACES; i++) {
        if (all[i].id) continue;
        all[i].id = next.id;
        all[i].port = rn_tcp_info(stack, next.id).port;
        all[i].have = all[i].done = 0;
        break;
      }
    }
    for (int i = 0; i < PLACES; i++)
      if (all[i].id) serve(stack, i);
    for (rn_datagram it; !(it = rn_udp_receive(stack, 0)).status;) {
      memcpy(buffer, it.text, it.len);
      rn_udp_send(stack, 0, &it.from, it.from_port, buffer, it.len);
    }
    int64_t len;
    while ((len = rn_transmit(stack, now(), frame, sizeof frame)) > 0)
      if (write(card, frame, (size_t)len) < 0) need(errno == EAGAIN || errno == EIO, "write", errno);
    if (is_busy) continue;
    uint64_t at = rn_deadline(stack), here = now();
    if (at <= here) continue;
    struct pollfd it = {card, POLLIN, 0};
    poll(&it, 1, at - here > 1000000 ? 1000 : (int)((at - here) / 1000 + 1));
  }
}
