// SPDX-License-Identifier: MIT

// Opens an AF_XDP socket, with its buffers and its four rings, and hands over our half of each. What it promises is in
// rings/specs/Kernel.antt, and no proof checks that. So this file keeps to what makes that true:
// - The memory is new, only this process has it, and what is handed over is never unmapped or given to a child.
// - The chunks are aligned, no socket shares them, and no metadata is asked for.
// - Frames are copied. No statement was checked for zero-copy, which Linux would choose by itself if not told.
// - Each call opens another socket, so two calls share nothing. That needs what K8 asks of the rest of the program: that
//   nobody closes or replaces a descriptor that isn't his while this runs.
// If any step fails, nothing is handed over, and all is unmapped and closed. The kernel holds the pages that it may still
// write to by itself. Closing alone wouldn't do, since a mapped ring keeps its socket, and that keeps the queue.

#include <errno.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/if_xdp.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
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
  uint32_t status;  // 0, or an error number
  uint32_t socket;
  uint8_t *buffers;
  struct ring fill, received, sending, completed;
};

_Static_assert(sizeof(struct xdp_desc) == 16, "a descriptor is 16 bytes");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && sizeof(void *) == 8, "x86-64");

// What to unmap if a later step fails.
struct mapped {
  int count;
  struct {
    void *base;
    size_t size;
  } all[5];
};

static uint8_t *map_new(size_t size, int flags, int fd, off_t page, struct mapped *kept) {
  uint8_t *base = mmap(NULL, size, PROT_READ | PROT_WRITE, flags | MAP_POPULATE, fd, page);
  if (base == MAP_FAILED) return NULL;
  kept->all[kept->count].base = base;
  kept->all[kept->count++].size = size;
  // A child that wrote to a ring would break the rule that each index has one writer. And a fork would copy pages of the
  // buffer that the kernel has pinned.
  return madvise(base, size, MADV_DONTFORK) ? NULL : base;
}

static int map_ring(int fd, int option, uint32_t slots, uint64_t entry, const struct xdp_ring_offset *at, off_t page,
                    struct ring *ring, struct mapped *kept) {
  if (setsockopt(fd, SOL_XDP, option, &slots, sizeof slots)) return -errno;
  uint8_t *base = map_new(at->desc + slots * entry, MAP_SHARED, fd, page, kept);
  if (!base) return -errno;
  ring->producer = (uint32_t *)(base + at->producer);
  ring->consumer = (uint32_t *)(base + at->consumer);
  ring->entries = base + at->desc;
  if ((uintptr_t)ring->producer % 4 || (uintptr_t)ring->consumer % 4 || (uintptr_t)ring->entries % 8) return -EPROTO;
  if (__atomic_load_n(ring->producer, __ATOMIC_ACQUIRE) || __atomic_load_n(ring->consumer, __ATOMIC_ACQUIRE))
    return -EPROTO;
  return 0;
}

// The statements were checked from 6.6 on. Some older kernels lose a chunk whose frame ends where the chunk does.
static int check_kernel(void) {
  struct utsname name;
  unsigned major, minor;
  if (uname(&name)) return -errno;
  if (sscanf(name.release, "%u.%u", &major, &minor) != 2 || major < 6 || (major == 6 && minor < 6)) return -EOPNOTSUPP;
  return 0;
}

// Linux writes the socket's number into the map, and reads as many bytes from us as the map says.
static int check_map(uint32_t map) {
  struct bpf_map_info info;
  union bpf_attr ask;
  memset(&info, 0, sizeof info);
  memset(&ask, 0, sizeof ask);
  ask.info.bpf_fd = map;
  ask.info.info_len = sizeof info;
  ask.info.info = (uintptr_t)&info;
  if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &ask, sizeof ask)) return -errno;
  return info.type == BPF_MAP_TYPE_XSKMAP && info.key_size == 4 && info.value_size == 4 ? 0 : -EINVAL;
}

// virtio_net sends our chunk itself instead of a copy. If its queues for sending have no NAPI (its option napi_tx=0), it
// says that it is done with a chunk before the device has read it.
static int check_device(uint32_t interface) {
  struct ifreq ask;
  struct ethtool_drvinfo driver = {.cmd = ETHTOOL_GDRVINFO};
  struct ethtool_coalesce sending = {.cmd = ETHTOOL_GCOALESCE};
  memset(&ask, 0, sizeof ask);
  if (!if_indextoname(interface, ask.ifr_name)) return -errno;
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  int status = 0;
  ask.ifr_data = (void *)&driver;
  if (!ioctl(fd, SIOCETHTOOL, &ask) && !strncmp(driver.driver, "virtio_net", sizeof driver.driver)) {
    ask.ifr_data = (void *)&sending;
    if (ioctl(fd, SIOCETHTOOL, &ask) || !sending.tx_max_coalesced_frames) status = -EOPNOTSUPP;
  }
  close(fd);
  return status;
}

static int prepare(int fd, uint32_t interface, uint32_t queue, uint32_t map, uint32_t slots, uint32_t chunks,
                   struct opened *it, struct mapped *kept) {
  // Linux refuses a number of slots that isn't a power of two, and cuts the queue's number to 16 bits.
  if (!slots || slots > MOST_SLOTS || (slots & (slots - 1)) || !chunks || chunks > MOST_CHUNKS || queue > UINT16_MAX)
    return -EINVAL;
  int status;
  if ((status = check_kernel()) || (status = check_device(interface)) || (map != UINT32_MAX && (status = check_map(map))))
    return status;

  size_t size = (size_t)chunks * CHUNK;
  it->buffers = map_new(size, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, kept);
  if (!it->buffers) return -errno;

  struct xdp_umem_reg memory = {.addr = (uintptr_t)it->buffers, .len = size, .chunk_size = CHUNK};
  if (setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &memory, sizeof memory)) return -errno;

  struct xdp_mmap_offsets at;
  socklen_t length = sizeof at;
  if (getsockopt(fd, SOL_XDP, XDP_MMAP_OFFSETS, &at, &length)) return -errno;
  if (length != sizeof at) return -EPROTO;

  if ((status = map_ring(fd, XDP_UMEM_FILL_RING, slots, 8, &at.fr, XDP_UMEM_PGOFF_FILL_RING, &it->fill, kept)) ||
      (status = map_ring(fd, XDP_RX_RING, slots, 16, &at.rx, XDP_PGOFF_RX_RING, &it->received, kept)) ||
      (status = map_ring(fd, XDP_TX_RING, slots, 16, &at.tx, XDP_PGOFF_TX_RING, &it->sending, kept)) ||
      (status = map_ring(fd, XDP_UMEM_COMPLETION_RING, slots, 8, &at.cr, XDP_UMEM_PGOFF_COMPLETION_RING, &it->completed,
                         kept)))
    return status;

  struct sockaddr_xdp address = {
      .sxdp_family = AF_XDP, .sxdp_flags = XDP_COPY, .sxdp_ifindex = interface, .sxdp_queue_id = queue};
  if (bind(fd, (struct sockaddr *)&address, sizeof address)) return -errno;

  if (map != UINT32_MAX) {  // The XDP program finds the socket here.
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

struct opened xdp_open(uint32_t interface, uint32_t queue, uint32_t map, uint32_t slots,
                       uint32_t chunks) {
  struct opened it;
  struct mapped kept = {0};
  memset(&it, 0, sizeof it);
  int fd = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    it.status = errno;
    return it;
  }
  int status = prepare(fd, interface, queue, map, slots, chunks, &it, &kept);
  if (status) {
    while (kept.count--) munmap(kept.all[kept.count].base, kept.all[kept.count].size);
    close(fd);
    memset(&it, 0, sizeof it);
    it.status = -status;
    return it;
  }
  it.socket = fd;
  return it;
}
