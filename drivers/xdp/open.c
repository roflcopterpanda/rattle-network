// SPDX-License-Identifier: MIT

// Opens an AF_XDP socket, with its buffers and its four rings, and hands over our half of each. What it promises is in
// rings/specs/Kernel.antt, and no proof checks that. So this file keeps to what makes that true:
// - The memory is new, only this process has it, and it is never unmapped, closed or given to a child.
// - The chunks are aligned, there is no shared memory between sockets, and no metadata is asked for.
// - Each call opens another socket, so two calls share nothing.
// If any step fails, nothing is handed over. What was mapped then stays mapped, since the kernel may still use it.

#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_xdp.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AF_XDP
#define AF_XDP 44
#endif
#ifndef SOL_XDP
#define SOL_XDP 283
#endif

#define CHUNK 2048u
#define MOST_SLOTS (1u << 16)
#define MOST_CHUNKS (1u << 20)

struct ring {
  uint32_t *producer;
  uint32_t *consumer;
  void *entries;
};

struct opened {
  uint32_t status;  // 0, or a negative error number
  int32_t socket;
  uint8_t *buffers;
  struct ring fill, received, sending, completed;
};

_Static_assert(sizeof(struct xdp_desc) == 16, "a descriptor is 16 bytes");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && sizeof(void *) == 8, "x86-64");

static int map_ring(int fd, int option, uint32_t slots, uint64_t entry, const struct xdp_ring_offset *at, off_t page,
                    struct ring *ring) {
  if (setsockopt(fd, SOL_XDP, option, &slots, sizeof slots)) return -errno;
  size_t size = at->desc + slots * entry;
  uint8_t *base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, page);
  if (base == MAP_FAILED) return -errno;
  // A child that wrote to a ring would break the rule that each index has one writer.
  if (madvise(base, size, MADV_DONTFORK)) return -errno;
  ring->producer = (uint32_t *)(base + at->producer);
  ring->consumer = (uint32_t *)(base + at->consumer);
  ring->entries = base + at->desc;
  if ((uintptr_t)ring->producer % 4 || (uintptr_t)ring->consumer % 4 || (uintptr_t)ring->entries % 8) return -EPROTO;
  if (__atomic_load_n(ring->producer, __ATOMIC_ACQUIRE) || __atomic_load_n(ring->consumer, __ATOMIC_ACQUIRE))
    return -EPROTO;
  return 0;
}

static int prepare(int fd, uint32_t interface, uint32_t queue, uint32_t flags, int32_t map, uint32_t slots,
                   uint32_t chunks, struct opened *it) {
  // Linux rounds the number of slots up to a power of two. This doesn't leave it anything to round.
  if (!slots || slots > MOST_SLOTS || (slots & (slots - 1)) || !chunks || chunks > MOST_CHUNKS) return -EINVAL;
  if (flags & ~(uint32_t)(XDP_COPY | XDP_ZEROCOPY)) return -EINVAL;

  size_t size = (size_t)chunks * CHUNK;
  it->buffers = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
  if (it->buffers == MAP_FAILED) return -errno;
  // A fork would copy pages that the kernel has pinned.
  if (madvise(it->buffers, size, MADV_DONTFORK)) return -errno;

  struct xdp_umem_reg memory = {.addr = (uintptr_t)it->buffers, .len = size, .chunk_size = CHUNK};
  if (setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &memory, sizeof memory)) return -errno;

  struct xdp_mmap_offsets at;
  socklen_t length = sizeof at;
  if (getsockopt(fd, SOL_XDP, XDP_MMAP_OFFSETS, &at, &length)) return -errno;
  if (length != sizeof at) return -EPROTO;

  int status;
  if ((status = map_ring(fd, XDP_UMEM_FILL_RING, slots, 8, &at.fr, XDP_UMEM_PGOFF_FILL_RING, &it->fill)) ||
      (status = map_ring(fd, XDP_RX_RING, slots, 16, &at.rx, XDP_PGOFF_RX_RING, &it->received)) ||
      (status = map_ring(fd, XDP_TX_RING, slots, 16, &at.tx, XDP_PGOFF_TX_RING, &it->sending)) ||
      (status = map_ring(fd, XDP_UMEM_COMPLETION_RING, slots, 8, &at.cr, XDP_UMEM_PGOFF_COMPLETION_RING,
                         &it->completed)))
    return status;

  struct sockaddr_xdp address = {
      .sxdp_family = AF_XDP, .sxdp_flags = flags, .sxdp_ifindex = interface, .sxdp_queue_id = queue};
  if (bind(fd, (struct sockaddr *)&address, sizeof address)) return -errno;

  if (map >= 0) {  // The XDP program finds the socket here.
    uint32_t value = fd;
    union bpf_attr entry;
    memset(&entry, 0, sizeof entry);
    entry.map_fd = map;
    entry.key = (uintptr_t)&queue;
    entry.value = (uintptr_t)&value;
    if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &entry, sizeof entry)) return -errno;
  }
  return 0;
}

struct opened xdp_open(uint32_t interface, uint32_t queue, uint32_t flags, int32_t map, uint32_t slots,
                       uint32_t chunks) {
  struct opened it;
  memset(&it, 0, sizeof it);
  it.socket = -1;
  int fd = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    it.status = errno;
    return it;
  }
  it.status = -prepare(fd, interface, queue, flags, map, slots, chunks, &it);
  if (it.status) {
    close(fd);
    return it;
  }
  it.socket = fd;
  return it;
}
