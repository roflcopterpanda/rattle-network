// SPDX-License-Identifier: MIT

// Checks on the running kernel what drivers/xdp/rings/specs/Kernel.antt assumes, as far as it shows. The names K1 to K8
// are from there. It keeps a record of who has each chunk, and stops at the first thing that doesn't fit.
// Usage: kernel DEVICE PEER generic|native FRAMES [wrap]. tools/xdp/check.sh runs it. With wrap, the fill, TX and
// completion indices first go to just below 2^32, which takes a quarter of an hour.

#include "../../drivers/xdp/open.c"
#include "setup.h"

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>

#define CHUNKS 256u
#define HEADROOM 256u
#define TYPE 0x88b5

enum owner { OURS, FILLING, SENDING };

static uint32_t SLOTS = 64;
static struct opened it;
static enum owner owners[CHUNKS];
static uint32_t seeds[CHUNKS];
// Our own four indices, and the kernel's as last seen.
static uint32_t given, taken, sent, reclaimed;
static uint32_t fill_seen, received_seen, sending_seen, completed_seen;
static uint64_t snapshot[MOST_SLOTS][2], back[MOST_SLOTS];
static uint64_t frames, short_frames, completions, strays, below_frame, above_frame, lowest = CHUNK, longest;
static uint32_t state = 1;

#define NEED(what, ...) \
  do { \
    if (!(what)) { \
      printf("WRONG at line %d: %s: ", __LINE__, #what); \
      printf(__VA_ARGS__); \
      printf("\n"); \
      exit(1); \
    } \
  } while (0)

static uint32_t next_random(void) {
  state ^= state << 13;
  state ^= state >> 17;
  return state ^= state << 5;
}

static uint8_t byte_of(uint32_t seed, uint32_t i) { return ((seed + i) * 2654435761u) >> 24; }

static void scribble(uint32_t chunk) {
  seeds[chunk] = next_random();
  for (uint32_t i = 0; i < CHUNK; i++) it.buffers[chunk * CHUNK + i] = byte_of(seeds[chunk], i);
}

static void need_untouched(uint32_t chunk, uint32_t from, uint32_t to, const char *when) {
  for (uint32_t i = from; i < to; i++)
    NEED(it.buffers[chunk * CHUNK + i] == byte_of(seeds[chunk], i), "chunk %u, byte %u, %s", chunk, i, when);
}

static uint32_t load(uint32_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }

// K1 and K2: each index of the kernel only grows, within what is there, and ours are as we left them.
static void observe(void) {
  uint32_t now = load(it.fill.consumer);
  NEED(given - now <= given - fill_seen, "fill consumer %u, before %u, given %u", now, fill_seen, given);
  fill_seen = now;
  now = load(it.sending.consumer);
  NEED(sent - now <= sent - sending_seen, "TX consumer %u, before %u, sent %u", now, sending_seen, sent);
  sending_seen = now;
  now = load(it.received.producer);
  NEED(now - taken <= SLOTS && now - taken >= received_seen - taken, "RX producer %u, taken %u", now, taken);
  for (; received_seen != now; received_seen++)
    memcpy(snapshot[received_seen % SLOTS], (uint64_t *)it.received.entries + received_seen % SLOTS * 2, 16);
  now = load(it.completed.producer);
  NEED(now - reclaimed <= SLOTS && now - reclaimed >= completed_seen - reclaimed, "completion producer %u", now);
  for (; completed_seen != now; completed_seen++)
    back[completed_seen % SLOTS] = ((uint64_t *)it.completed.entries)[completed_seen % SLOTS];
  NEED(load(it.fill.producer) == given && load(it.sending.producer) == sent && load(it.received.consumer) == taken &&
           load(it.completed.consumer) == reclaimed,
       "an index of ours changed");
}

static int some_free(void) {
  uint32_t start = next_random();
  for (uint32_t i = 0; i < CHUNKS; i++)
    if (owners[(start + i) % CHUNKS] == OURS) return (start + i) % CHUNKS;
  return -1;
}

static void give(uint32_t most) {
  uint32_t to = given;
  int chunk;
  for (; most-- && to - fill_seen < SLOTS && (chunk = some_free()) >= 0; to++) {
    need_untouched(chunk, 0, CHUNK, "while it was ours");
    owners[chunk] = FILLING;
    // K5: the lower bits don't matter.
    ((uint64_t *)it.fill.entries)[to % SLOTS] = (uint64_t)chunk * CHUNK + next_random() % CHUNK;
  }
  given = to;
  __atomic_store_n(it.fill.producer, to, __ATOMIC_RELEASE);
}

static void take(uint32_t most) {
  for (; most-- && taken != received_seen; taken++) {
    struct xdp_desc *d = (struct xdp_desc *)it.received.entries + taken % SLOTS;
    NEED(!memcmp(d, snapshot[taken % SLOTS], 16), "K3: RX entry %u changed after it was published", taken);
    uint32_t chunk = d->addr / CHUNK, at = d->addr % CHUNK;
    NEED(chunk < CHUNKS && at + (uint64_t)d->len <= CHUNK && !d->options, "RX %llx+%u, options %x", d->addr, d->len,
         d->options);
    NEED(owners[chunk] == FILLING, "K7: chunk %u came with a frame, but was not given (%d)", chunk, owners[chunk]);
    uint8_t *frame = it.buffers + d->addr;
    if (d->len >= 20 && frame[12] == TYPE >> 8 && frame[13] == (TYPE & 255)) {
      uint32_t seed;
      memcpy(&seed, frame + 14, 4);
      NEED(d->len == (uint32_t)(frame[18] << 8 | frame[19]), "length %u", d->len);
      for (uint32_t i = 20; i < d->len; i++) NEED(frame[i] == byte_of(seed, i), "byte %u of %u", i, d->len);
      frames++;
    } else if (d->len < 20) {
      short_frames++;
    } else {
      strays++;
    }
    if (at < lowest) lowest = at;
    if (d->len > longest) longest = d->len;
    // Which other bytes it wrote is not relied on. This only tells.
    for (uint32_t i = 0; i < at; i++) below_frame += it.buffers[chunk * CHUNK + i] != byte_of(seeds[chunk], i);
    for (uint32_t i = at + d->len; i < CHUNK; i++) above_frame += it.buffers[chunk * CHUNK + i] != byte_of(seeds[chunk], i);
    owners[chunk] = OURS;
    scribble(chunk);
  }
  __atomic_store_n(it.received.consumer, taken, __ATOMIC_RELEASE);
}

static void reclaim(uint32_t most) {
  for (; most-- && reclaimed != completed_seen; reclaimed++) {
    uint64_t address = ((uint64_t *)it.completed.entries)[reclaimed % SLOTS];
    NEED(address == back[reclaimed % SLOTS], "K3: completion entry %u changed", reclaimed);
    uint32_t chunk = address / CHUNK;
    NEED(chunk < CHUNKS && owners[chunk] == SENDING, "K7: %lx was completed, but was not sent", address);
    need_untouched(chunk, 0, CHUNK, "while it was sent");
    owners[chunk] = OURS;
    scribble(chunk);
    completions++;
  }
  __atomic_store_n(it.completed.consumer, reclaimed, __ATOMIC_RELEASE);
}

static void put(uint64_t address, uint32_t len, uint32_t options) {
  ((struct xdp_desc *)it.sending.entries)[sent++ % SLOTS] = (struct xdp_desc){address, len, options};
}

static void send_some(uint32_t most, uint32_t largest) {
  int chunk;
  while (most-- && sent - sending_seen < SLOTS && (chunk = some_free()) >= 0) {
    uint32_t len = next_random() % 8 ? 1 + next_random() % largest : 1 + next_random() % CHUNK;
    owners[chunk] = SENDING;
    put(chunk * CHUNK + next_random() % (CHUNK - len + 1), len, 0);
  }
  __atomic_store_n(it.sending.producer, sent, __ATOMIC_RELEASE);
}

static void wake(void) { (void)!sendto(it.socket, NULL, 0, MSG_DONTWAIT, NULL, 0); }

static uint32_t count(enum owner who) {
  uint32_t n = 0;
  for (uint32_t i = 0; i < CHUNKS; i++) n += owners[i] == who;
  return n;
}

// The other side: frames of all sizes, some that make no sense, in bursts that overrun the ring.
static void flood(uint32_t peer) {
  int s = socket(AF_PACKET, SOCK_RAW, 0);
  struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_ifindex = peer};
  if (bind(s, (struct sockaddr *)&to, sizeof to)) exit(1);
  state = 77;
  static uint8_t frame[4096];
  for (;;) {
    for (uint32_t n = next_random() % 300; n--;) {
      uint32_t len = 14 + next_random() % (next_random() % 4 ? 1501 : 3500), seed = next_random(), kind = next_random() % 8;
      for (uint32_t i = 0; i < len; i++) frame[i] = byte_of(seed, i);
      if (kind) {
        frame[12] = TYPE >> 8, frame[13] = TYPE & 255;
        memcpy(frame + 14, &seed, 4);
        frame[18] = len >> 8, frame[19] = len;
      }
      (void)!send(s, frame, len, MSG_DONTWAIT);
    }
    if (next_random() % 4 == 0) usleep(next_random() % 300);
  }
}

static void settle(void) {
  for (int i = 0; i < 200; i++) {
    wake();
    observe();
    take(SLOTS);
    reclaim(SLOTS);
    usleep(200);
  }
}

// Uses up indices with entries that Linux drops: addresses outside of the buffer, and TX descriptors with no length.
static void near_the_end(uint32_t peer) {
  const uint32_t goal = -100000u, goal_sent = -4000u;  // Fewer frames are sent than come.
  int s = socket(AF_PACKET, SOCK_RAW, 0);
  struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_ifindex = peer};
  NEED(!bind(s, (struct sockaddr *)&to, sizeof to), "%s", strerror(errno));
  static const uint8_t frame[60];
  while (given < goal) {
    for (; given < goal && given - fill_seen < SLOTS; given++)
      ((uint64_t *)it.fill.entries)[given % SLOTS] = CHUNKS * CHUNK;
    __atomic_store_n(it.fill.producer, given, __ATOMIC_RELEASE);
    (void)!send(s, frame, sizeof frame, 0);
    observe();
  }
  while (fill_seen != given) send(s, frame, sizeof frame, 0), observe();
  while (sent < goal_sent) {
    while (sent < goal_sent && sent - sending_seen < SLOTS) put(0, 0, 0);
    __atomic_store_n(it.sending.producer, sent, __ATOMIC_RELEASE);
    for (uint32_t i = 0; i < SLOTS / 2; i++) wake();
    observe();
    __atomic_store_n(it.completed.consumer, reclaimed = completed_seen, __ATOMIC_RELEASE);
  }
  while (sending_seen != sent) wake(), observe();
  __atomic_store_n(it.completed.consumer, reclaimed = completed_seen, __ATOMIC_RELEASE);
  close(s);
  printf("near the end: fill %u, TX %u, completion %u\n", fill_seen, sending_seen, completed_seen);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 5 && argc != 6) return 2;
  bool wraps = argc == 6;
  if (wraps) SLOTS = MOST_SLOTS;
  uint32_t device = if_nametoindex(argv[1]), peer = if_nametoindex(argv[2]);
  uint32_t mode = strcmp(argv[3], "native") ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
  uint64_t wanted = strtoull(argv[4], NULL, 10);
  int map = new_map();
  if (map < 0 || redirect_all(map, device, mode) < 0) {
    printf("skipped: no XDP here\n");
    return 77;
  }
  NEED(xdp_open(device, 0, map, 3, CHUNKS).status == EINVAL, "3 slots");
  it = xdp_open(device, 0, map, SLOTS, CHUNKS);
  if (it.status) {
    printf("skipped: no AF_XDP here: %s\n", strerror(it.status));
    return 77;
  }
  NEED(xdp_open(device, 0, UINT32_MAX, SLOTS, CHUNKS).status == EBUSY, "K8: a second socket for the queue");

  // K8: a child has no such memory, so writing to it ends the child.
  pid_t child = fork();
  if (!child) {
    signal(SIGSEGV, SIG_DFL);
    *(volatile uint8_t *)it.buffers = 1;
    _exit(0);
  }
  int how;
  waitpid(child, &how, 0);
  NEED(WIFSIGNALED(how) && WTERMSIG(how) == SIGSEGV, "a child can write to the buffer");
  child = fork();
  if (!child) {
    *(volatile uint32_t *)it.fill.producer = 1;
    _exit(0);
  }
  waitpid(child, &how, 0);
  NEED(WIFSIGNALED(how) && WTERMSIG(how) == SIGSEGV, "a child can write to a ring");

  for (uint32_t i = 0; i < CHUNKS; i++) scribble(i);
  if (wraps) near_the_end(peer);
  child = fork();
  if (!child) {
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    flood(peer);
  }
  struct timespec start, now;
  clock_gettime(CLOCK_MONOTONIC, &start);
  uint64_t rounds = 0;
  while (frames < wanted) {
    observe();
    if (rounds % 1000 < 900) take(next_random() % SLOTS + 1);  // At times the RX ring stays full.
    observe();
    if (rounds % 3000 < 2800) give(next_random() % SLOTS + 1);  // At times nothing is there to fill.
    observe();
    send_some(next_random() % 16, 1514);
    if (next_random() % 4 == 0) wake();
    observe();
    if (rounds % 1500 < 1400) reclaim(next_random() % SLOTS + 1);  // At times the completion ring stays full.
    if (++rounds % 4096 == 0) {
      for (uint32_t i = 0; i < CHUNKS; i++)
        if (owners[i] == OURS) need_untouched(i, 0, CHUNK, "while it was ours");
      clock_gettime(CLOCK_MONOTONIC, &now);
      NEED(now.tv_sec - start.tv_sec < 300, "only %lu frames came", frames);
    }
  }
  kill(child, SIGKILL);
  waitpid(child, NULL, 0);
  settle();
  NEED(!wraps || (fill_seen < 1u << 31 && sending_seen < 1u << 31 && completed_seen < 1u << 31), "not all went past 2^32");
  NEED(count(SENDING) == 0, "%u chunks with a valid descriptor never came back", count(SENDING));
  // What the kernel still has was given, and not used so far.
  printf("frames: %lu whole, %lu short, %lu that made no sense; %lu sent and completed\n", frames, short_frames, strays,
         completions);
  printf("indices: fill %u, RX %u, TX %u, completion %u, with %u slots\n", fill_seen, received_seen, sending_seen,
         completed_seen, SLOTS);
  printf("a frame starts at byte %lu or above, and has up to %lu; bytes changed below frames: %lu, above: %lu\n", lowest, longest, below_frame,
         above_frame);
  printf("at the end %u chunks were ours, and the kernel had %u, of them %u still on the fill ring\n", count(OURS),
         count(FILLING), given - fill_seen);

  // What our contracts rule out. Nothing is relied on here, so it only tells.
  static const struct {
    const char *name;
    uint32_t at, len, options;
  } bad[] = {{"no length", 0, 0, 0}, {"past its chunk", 1000, 1049, 0}, {"an unknown option", 0, 60, 1u << 15}};
  for (uint32_t i = 0; i < 3; i++) {
    int chunk = some_free();
    uint32_t before = completed_seen;
    owners[chunk] = SENDING;
    put(chunk * CHUNK + bad[i].at, bad[i].len, bad[i].options);
    __atomic_store_n(it.sending.producer, sent, __ATOMIC_RELEASE);
    settle();
    printf("a TX descriptor with %s: %s\n", bad[i].name, completed_seen == before ? "the chunk is lost" : "completed");
  }
  return 0;
}
