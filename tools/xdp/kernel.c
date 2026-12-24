// SPDX-License-Identifier: MIT

// Checks on the running kernel what drivers/xdp/rings/specs/Kernel.antt assumes, as far as it shows. The names K1 to K9
// are from there. It keeps a record of who has each chunk, and stops at the first thing that doesn't fit. Before that it
// checks open.c, also with a kernel that answers wrongly.
// Usage: kernel DEVICE PEER generic|native FRAMES SLOTS [wrap]. tools/xdp/check.sh runs it. With wrap, the fill, TX and
// completion indices first go to just below 2^32, which takes a quarter of an hour. That needs 65536 slots.

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/if_packet.h>
#include <linux/if_xdp.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NEED(what, ...) \
  do { \
    if (!(what)) { \
      printf("WRONG at line %d: %s: ", __LINE__, #what); \
      printf(__VA_ARGS__); \
      printf("\n"); \
      exit(1); \
    } \
  } while (0)

// ---- What open.c asks of Linux goes through these

#define PAGE 4096u
#define CHUNKS 256u
static size_t buffer_size;               // Of the last call
static int live;                         // What is mapped now
static int ring_count;                   // How many rings the call mapped so far
static struct xdp_mmap_offsets offsets;  // As the kernel gave them
// Lies of the kernel, or -1. A lie about place 0 to 11 shifts one of the offsets by 2, and one about index 0 to 7 has it
// start at 1.
static int wrong_offset = -1, wrong_index = -1;

static uint64_t *offset_of(struct xdp_mmap_offsets *all, int ring, int which) {
  struct xdp_ring_offset *at = ring == 0 ? &all->fr : ring == 1 ? &all->rx : ring == 2 ? &all->tx : &all->cr;
  return (uint64_t *)(which == 0 ? &at->producer : which == 1 ? &at->consumer : &at->desc);
}

// Pages that nobody may touch are around whatever is mapped, so that a mapping that is too small shows.
static void *seen_mmap(void *at, size_t size, int may, int flags, int fd, off_t offset) {
  size_t whole = (size + PAGE - 1) / PAGE * PAGE;
  uint8_t *base = mmap(NULL, whole + 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  NEED(!at && base != MAP_FAILED, "%s", strerror(errno));
  uint8_t *got = mmap(base + PAGE, size, may, flags | MAP_FIXED, fd, offset);
  if (got == MAP_FAILED) return got;
  live++;
  if (fd < 0) buffer_size = size;
  if (fd >= 0) {
    if (wrong_index >= 0 && wrong_index / 2 == ring_count)
      *(uint32_t *)(got + *offset_of(&offsets, wrong_index / 2, wrong_index % 2)) = 1;
    ring_count++;
  }
  return got;
}

static int seen_munmap(void *at, size_t size) {
  live--;
  return munmap(at, size);
}

static int seen_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
  int status = getsockopt(fd, level, option, value, length);
  if (level == SOL_XDP && option == XDP_MMAP_OFFSETS) {
    offsets = *(struct xdp_mmap_offsets *)value;
    ring_count = 0;
    if (wrong_offset >= 0) *offset_of(value, wrong_offset / 3, wrong_offset % 3) += 2;
  }
  return status;
}

static int seen_setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
  if (level == SOL_XDP && option == XDP_UMEM_REG) {
    const struct xdp_umem_reg *it = value;
    NEED(it->len == (uint64_t)CHUNKS * 2048 && buffer_size >= it->len, "a buffer of %llu bytes", it->len);
    NEED(length == sizeof *it && it->chunk_size == 2048 && !it->headroom && !it->flags && it->addr % PAGE == 0,
         "K5: chunks of %u, headroom %u, flags %x", it->chunk_size, it->headroom, it->flags);
  }
  return setsockopt(fd, level, option, value, length);
}

static int seen_bind(int fd, const struct sockaddr *address, socklen_t length) {
  // What Linux chose can't be asked of a driver without zero-copy, so this looks at what was asked for.
  int flags = ((const struct sockaddr_xdp *)address)->sxdp_flags;
  NEED(flags == XDP_COPY, "bind has the flags %x", flags);
  return bind(fd, address, length);
}

// What a card of virtio_net with four queues would say, on a Linux of this version, or NULL
static const char *release;

static int seen_uname(struct utsname *it) {
  int status = uname(it);
  if (release) strcpy(it->release, release);
  return status;
}

static int seen_ioctl(int fd, unsigned long what, struct ifreq *ask) {
  uint32_t *it = (void *)ask->ifr_data;
  if (!release || what != SIOCETHTOOL) return ioctl(fd, what, ask);
  if (*it == ETHTOOL_GDRVINFO) strcpy(((struct ethtool_drvinfo *)it)->driver, "virtio_net");
  if (*it == ETHTOOL_GCHANNELS) ((struct ethtool_channels *)it)->combined_count = 4;
  if (*it == ETHTOOL_PERQUEUE) ((struct ethtool_coalesce *)((struct ethtool_per_queue_op *)it)->data)->tx_max_coalesced_frames = 1;
  return 0;
}

#define mmap seen_mmap
#define munmap seen_munmap
#define getsockopt seen_getsockopt
#define setsockopt seen_setsockopt
#define bind seen_bind
#define uname seen_uname
#define ioctl seen_ioctl
#include "../../drivers/xdp/open.c"
#undef mmap
#undef munmap
#undef getsockopt
#undef setsockopt
#undef bind
#undef uname
#undef ioctl
#include "setup.h"

#define TYPE 0x88b5

enum owner { OURS, FILLING, SENDING };

static uint32_t SLOTS = 64;
static struct opened it;
static enum owner owners[CHUNKS];
static uint32_t seeds[CHUNKS];
// Our own four indices, and the kernel's as last seen.
static uint32_t given, taken, sent, reclaimed;
static uint32_t fill_seen, received_seen, sending_seen, completed_seen;
static uint64_t snapshot[MOST_SLOTS][2], back[MOST_SLOTS], sums[MOST_SLOTS];
// What we wrote to the two rings that only we write to.
static uint64_t filled[MOST_SLOTS];
static struct xdp_desc put_there[MOST_SLOTS];
static uint64_t frames, short_frames, completions, strays, below_frame, above_frame, lowest = CHUNK, longest;
static uint32_t state = 1;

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

static uint64_t sum_of(uint64_t chunk) {
  uint64_t sum = 0;
  if (chunk < CHUNKS)
    for (uint32_t i = 0; i < CHUNK / 8; i++) sum = (sum ^ ((uint64_t *)(it.buffers + chunk * CHUNK))[i]) * 1099511628211u;
  return sum;
}

// K3: the kernel writes nothing to the entries of the fill and the TX ring, whether it has read them or not.
static void need_entries(void) {
  static uint32_t round;
  bool is_all = SLOTS <= 64 || round++ % 1024 == 0;
  for (uint32_t i = next_random(), left = is_all ? SLOTS : 32; left--; i++) {
    NEED(((uint64_t *)it.fill.entries)[i % SLOTS] == filled[i % SLOTS], "K3: fill entry %u changed", i % SLOTS);
    NEED(!memcmp((struct xdp_desc *)it.sending.entries + i % SLOTS, &put_there[i % SLOTS], 16), "K3: TX entry %u changed",
         i % SLOTS);
  }
}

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
  for (; received_seen != now; received_seen++) {
    uint32_t i = received_seen % SLOTS;
    memcpy(snapshot[i], (uint64_t *)it.received.entries + i * 2, 16);
    sums[i] = sum_of(snapshot[i][0] / CHUNK);
  }
  now = load(it.completed.producer);
  NEED(now - reclaimed <= SLOTS && now - reclaimed >= completed_seen - reclaimed, "completion producer %u", now);
  for (; completed_seen != now; completed_seen++)
    back[completed_seen % SLOTS] = ((uint64_t *)it.completed.entries)[completed_seen % SLOTS];
  NEED(load(it.fill.producer) == given && load(it.sending.producer) == sent && load(it.received.consumer) == taken &&
           load(it.completed.consumer) == reclaimed,
       "an index of ours changed");
  need_entries();
}

static uint32_t count(enum owner who) {
  uint32_t n = 0;
  for (uint32_t i = 0; i < CHUNKS; i++) n += owners[i] == who;
  return n;
}

static int some_free(void) {
  uint32_t start = next_random();
  for (uint32_t i = 0; i < CHUNKS; i++)
    if (owners[(start + i) % CHUNKS] == OURS) return (start + i) % CHUNKS;
  return -1;
}

static void fill_in(uint32_t at, uint64_t address) {
  ((uint64_t *)it.fill.entries)[at % SLOTS] = filled[at % SLOTS] = address;
}

static void give(uint32_t most) {
  uint32_t to = given, left = count(OURS);
  int chunk;
  // Some stay for sending, also if the ring has room for all.
  for (; most-- && left-- > CHUNKS / 4 && to - fill_seen < SLOTS && (chunk = some_free()) >= 0; to++) {
    need_untouched(chunk, 0, CHUNK, "while it was ours");
    owners[chunk] = FILLING;
    // K5: the lower bits don't matter.
    fill_in(to, (uint64_t)chunk * CHUNK + next_random() % CHUNK);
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
    NEED(sum_of(chunk) == sums[taken % SLOTS], "K7: chunk %u changed after its frame was published", chunk);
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
  ((struct xdp_desc *)it.sending.entries)[sent % SLOTS] = put_there[sent % SLOTS] = (struct xdp_desc){address, len, options};
  sent++;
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
    for (; given < goal && given - fill_seen < SLOTS; given++) fill_in(given, CHUNKS * CHUNK);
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

static int some_map(int type, uint32_t value) {
  union bpf_attr ask;
  memset(&ask, 0, sizeof ask);
  ask.map_type = type;
  ask.key_size = 4;
  ask.value_size = value;
  ask.max_entries = 64;
  int map = bpf_call(BPF_MAP_CREATE, &ask);
  NEED(map >= 0, "%s", strerror(errno));
  return map;
}

// The status of a call that has to fail, and to leave nothing behind.
static uint32_t refused(uint32_t device, uint32_t queue, uint32_t map, uint32_t slots, uint32_t chunks) {
  int before = live, next = dup(0);
  close(next);
  struct opened got = xdp_open(UINT32_MAX, device, queue, map, slots, chunks);
  NEED(got.status, "it should fail");
  NEED(live == before, "%d mappings are left after a failure", live - before);
  int now = dup(0);
  close(now);
  NEED(now == next, "a descriptor is left after a failure");
  return got.status;
}

// The queue is free a moment after a failure.
static struct opened open_soon(uint32_t device, uint32_t map) {
  struct opened got;
  for (int i = 0; i < 1000; i++) {
    got = xdp_open(UINT32_MAX, device, 0, map, SLOTS, CHUNKS);
    if (got.status != EBUSY) break;
    usleep(1000);
  }
  return got;
}

static void check_open(uint32_t device, uint32_t map) {
  NEED(refused(device, 0, map, 3, CHUNKS) == EINVAL, "3 slots");
  NEED(refused(device, 0, map, 0, CHUNKS) == EINVAL, "no slots");
  NEED(refused(device, 0, map, 2 * MOST_SLOTS, CHUNKS) == EINVAL, "too many slots");
  NEED(refused(device, 0, map, SLOTS, 0) == EINVAL, "no chunks");
  NEED(refused(device, 0, map, SLOTS, MOST_CHUNKS + 1) == EINVAL, "too many chunks");
  NEED(refused(device, 65536, UINT32_MAX, SLOTS, CHUNKS) == EINVAL, "Linux would take queue 65536 for queue 0");
  NEED(refused(device, MAX_NUM_QUEUE, UINT32_MAX, SLOTS, CHUNKS) == EINVAL, "a queue that ethtool can't name");
  NEED(refused(device, 0, some_map(BPF_MAP_TYPE_ARRAY, 4), SLOTS, CHUNKS) == EINVAL, "a map for numbers");
  NEED(refused(device, 0, some_map(BPF_MAP_TYPE_HASH, 4096), SLOTS, CHUNKS) == EINVAL, "a map that takes more than a number");
  NEED(refused(device, 0, 0, SLOTS, CHUNKS), "no map at all");
  NEED(refused(1 << 30, 0, map, SLOTS, CHUNKS), "no such device");
  // The map is wrong as well, but is looked at later.
  int plain = some_map(BPF_MAP_TYPE_ARRAY, 4);
  release = "5.15.0-1-generic";
  NEED(refused(device, 0, plain, SLOTS, CHUNKS) == EOPNOTSUPP, "a kernel before 6.6");
  release = "6.6.1-1-generic";
  NEED(refused(device, 1, plain, SLOTS, CHUNKS) == EOPNOTSUPP, "K7: virtio_net of 6.6 says nothing of queue 1");
  NEED(refused(device, 0, plain, SLOTS, CHUNKS) == EINVAL, "queue 0 is fine there");
  release = "6.8.0-1-generic";
  NEED(refused(device, 1, plain, SLOTS, CHUNKS) == EINVAL, "queue 1 is fine later");
  release = NULL;
  close(plain);
  for (wrong_offset = 0; wrong_offset < 12; wrong_offset++)
    NEED(refused(device, 0, map, SLOTS, CHUNKS) == EPROTO, "offset %d isn't aligned", wrong_offset);
  wrong_offset = -1;
  for (wrong_index = 0; wrong_index < 8; wrong_index++)
    NEED(refused(device, 0, map, SLOTS, CHUNKS) == EPROTO, "index %d isn't 0", wrong_index);
  wrong_index = -1;
  // This one fails at the last step, when the socket is bound.
  int frozen = some_map(BPF_MAP_TYPE_XSKMAP, 4);
  union bpf_attr ask;
  memset(&ask, 0, sizeof ask);
  ask.map_fd = frozen;
  NEED(!bpf_call(BPF_MAP_FREEZE, &ask), "%s", strerror(errno));
  uint32_t status;
  for (int i = 0; (status = refused(device, 0, frozen, SLOTS, CHUNKS)) == EBUSY && i < 1000; i++) usleep(1000);
  NEED(status == EPERM, "a map that can't be changed: %s", strerror(status));
}

// K8: a child has no such memory, so writing to it ends the child.
static void need_private(volatile uint8_t *at, const char *what) {
  pid_t child = fork();
  if (!child) {
    signal(SIGSEGV, SIG_DFL);
    *at = 1;
    _exit(0);
  }
  int how;
  waitpid(child, &how, 0);
  NEED(WIFSIGNALED(how) && WTERMSIG(how) == SIGSEGV, "K8: a child can write to %s", what);
}

static void need_ring_private(const struct ring *ring, uint32_t entry, const char *name) {
  need_private((uint8_t *)ring->producer, name);
  need_private((uint8_t *)ring->consumer, name);
  need_private((uint8_t *)ring->entries, name);
  need_private((uint8_t *)ring->entries + SLOTS * entry - 1, name);
}

static void unmap_ring(const struct ring *ring, size_t size) {
  NEED(!munmap((void *)((uintptr_t)ring->producer / PAGE * PAGE), size), "%s", strerror(errno));
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 6 && argc != 7) return 2;
  bool wraps = argc == 7;
  SLOTS = atoi(argv[5]);
  if (!SLOTS || SLOTS > MOST_SLOTS || (wraps && SLOTS != MOST_SLOTS)) return 2;
  uint32_t device = if_nametoindex(argv[1]), peer = if_nametoindex(argv[2]);
  uint32_t mode = strcmp(argv[3], "native") ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
  uint64_t wanted = strtoull(argv[4], NULL, 10);
  int map = new_map();
  if (map < 0 || redirect_all(map, device, mode) < 0) {
    printf("skipped: no XDP here\n");
    return 77;
  }
  it = xdp_open(UINT32_MAX, device, 0, UINT32_MAX, SLOTS, CHUNKS);
  if (it.status) {
    printf("skipped: no AF_XDP here: %s\n", strerror(it.status));
    return 77;
  }
  close(it.socket);
  NEED(refused(device, 0, UINT32_MAX, SLOTS, CHUNKS) == EBUSY, "a closed socket whose rings are mapped keeps its queue");
  unmap_ring(&it.fill, offsets.fr.desc + SLOTS * 8);
  unmap_ring(&it.received, offsets.rx.desc + SLOTS * 16);
  unmap_ring(&it.sending, offsets.tx.desc + SLOTS * 16);
  unmap_ring(&it.completed, offsets.cr.desc + SLOTS * 8);
  live = 0;
  check_open(device, map);
  it = open_soon(device, map);
  NEED(!it.status, "the queue isn't free after a failure: %s", strerror(it.status));
  struct xdp_options options;
  socklen_t length = sizeof options;
  NEED(!getsockopt(it.socket, SOL_XDP, XDP_OPTIONS, &options, &length) && !options.flags, "flags %x", options.flags);
  NEED(fcntl(it.socket, F_GETFD) == FD_CLOEXEC, "the socket is given to other programs");
  // A given socket has to be one of AF_XDP that nobody has used. Otherwise it stays as it is.
  int plain = socket(AF_UNIX, SOCK_DGRAM, 0);
  NEED(xdp_open(plain, peer, 0, UINT32_MAX, SLOTS, CHUNKS).status == EINVAL, "a socket of another kind");
  NEED(!close(plain), "a given socket is closed after a failure");
  NEED(xdp_open(9999, peer, 0, UINT32_MAX, SLOTS, CHUNKS).status == EBADF, "no socket at all");
  errno = 0;  // It isn't always set by an earlier call.
  NEED(xdp_open(1u << 31, peer, 0, UINT32_MAX, SLOTS, CHUNKS).status == EBADF, "a number that no descriptor has");
  errno = 0;
  NEED(xdp_open(UINT32_MAX - 1, peer, 0, UINT32_MAX, SLOTS, CHUNKS).status == EBADF, "the last number that isn't for a new one");
  NEED(xdp_open(it.socket, peer, 0, UINT32_MAX, SLOTS, CHUNKS).status, "K8: a second call gets the rings of the first");
  need_entries();
  // Another call shares nothing with this one, and one that fails doesn't touch it.
  int fresh = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
  struct opened other = xdp_open(fresh, peer, 0, UINT32_MAX, SLOTS, CHUNKS);
  NEED(!other.status && other.socket == (uint32_t)fresh, "a second socket: %s", strerror(other.status));
  other.buffers[0] = 1, *(volatile uint64_t *)other.fill.entries = 1, *(volatile uint64_t *)other.sending.entries = 1;
  need_entries();
  NEED(!it.buffers[0], "K8: two calls share a buffer");
  NEED(refused(device, 0, UINT32_MAX, SLOTS, CHUNKS) == EBUSY, "K8: a second socket for the queue");
  need_ring_private(&it.fill, 8, "the fill ring");
  need_ring_private(&it.received, 16, "the RX ring");
  need_ring_private(&it.sending, 16, "the TX ring");
  need_ring_private(&it.completed, 8, "the completion ring");
  need_private(it.buffers, "the buffer");
  need_private(it.buffers + CHUNKS * CHUNK - 1, "the buffer");

  for (uint32_t i = 0; i < CHUNKS; i++) scribble(i);
  if (wraps) near_the_end(peer);
  pid_t parent = getpid(), child = fork();
  if (!child) {
    // It ends with us, also if we have ended by now.
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(1);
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
