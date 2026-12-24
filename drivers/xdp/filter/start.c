// SPDX-License-Identifier: MIT

// Attaches the XDP program of ours.c to a network device, and then starts a program that uses it. While that runs, it tells
// us over a socket which ports and groups it wants (drivers/xdp/line/src/filter.rt), and we set them. When either ends, so
// does the other, and Linux has all frames again.
//
// This is a process of its own, since Rattle's os::linux has no bpf, no AF_PACKET, and not the options needed here. And so
// all power is here: the program gets a few open descriptors, but no capability, and may never get one again. What it asks us
// for has to be on the list ALLOWED. We ourselves keep only what we need for that.
//
// The proofs rely on it in two points of rings/specs/Kernel.antt. K9: what leads frames to the AF_XDP socket does it only on
// the socket's own device and queue. So `sockets` isn't pinned, and nobody but the program gets it. K8: nobody but the
// program has the AF_XDP socket. What the XDP program lets through doesn't matter for safety.
//
// Usage: start generic|native INTERFACE QUEUE OBJECT USER ALLOWED PROGRAM ARGUMENT...
//   USER     UID or UID:GID for the program, or - to leave it root, which then still owns root's files.
//   ALLOWED  what it may take, with commas between: tcp:7@10.0.0.2, udp:5000-5010@fe80::2, tcp:80@10.1.0.0/16, 239.1.0.0/16,
//            ff15::/16. A port without an address, as tcp:7, is allowed on every address of this machine, also those that
//            aren't meant for the program.
// In an argument that is one of these words it puts a number: @interface, @queue, @socket (an AF_XDP socket), @map (the map
// for it), @filter (the socket to us), @asks4 and @asks6 (packet sockets that see questions about groups), @routes (a
// netlink socket that hears of all changes to interfaces, addresses, routes, rules and neighbors), @neighbors (a socket for
// what has Linux look for a neighbor, which takes a capability).
//
// QUEUE is the only one that we get frames from. On virtio_net we refuse what would lose some without a word. If Linux adds queues
// for a native program, we have the card lead all to ours, and undo that when we end (but not if somebody kills us). Other cards
// may have flow rules for this, which we can't judge. So there we only warn. Only one start can use a device at a time.

#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/if_xdp.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "maps.h"

#define MOST_PORTS 4096
#define MOST_GROUPS 65536
#define MOST_ALLOWED 256
#define GRACE 3000  // Milliseconds between SIGTERM and SIGKILL
enum { PORT = 1, GROUP = 2 };

struct message {
  __u8 what, is_on, protocol, error;
  __be16 port;
  __u16 number;  // The program's own. The answer has it too.
  __u8 address[16];
};
_Static_assert(sizeof(struct message) == 24, "as in filter.rt");

static struct allowed {
  __u8 protocol;  // 0 for groups
  int low, high;  // Ports
  __u8 address[16];
  int bits;  // That much of the address has to fit. 0 for a port on any address.
} list[MOST_ALLOWED];
static int list_count;

// A socket of Linux's that is bound to a port of ours, so that no other program gets it. It drops all that comes.
static struct holder {
  struct port_key key;
  int fd;
} holders[MOST_PORTS];
static int holder_count;

static int sockets, ports, groups, members, link_fd = -1;
static unsigned interface;
static int is_virtio;  // The device's driver is virtio_net.

static void fail(const char *what) {
  fprintf(stderr, "start: %s: %s\n", what, strerror(errno));
  exit(1);
}

// All of a word has to be a number, of digits only.
static int number(const char *word, const char *end, int most) {
  int it = 0;
  if (word == end || end - word > 9) return -1;
  for (; word < end; word++) {
    if (*word < '0' || *word > '9') return -1;
    it = it * 10 + *word - '0';
  }
  return it <= most ? it : -1;
}

static int whole(const char *word, int most) { return number(word, word + strlen(word), most); }

// ADDRESS/PREFIX. Without a prefix it is one address, if that will do.
static int within(struct allowed *it, char *word, int is_one_fine) {
  char *slash = strchr(word, '/');
  if (!slash && !is_one_fine) return -1;
  if (slash) *slash = 0;
  if (inet_pton(AF_INET, word, it->address + 12) == 1) {
    it->address[10] = it->address[11] = 0xff;
    it->bits = slash ? whole(slash + 1, 32) : 32;
    if (it->bits >= 0) it->bits += 96;
  } else if (inet_pton(AF_INET6, word, it->address) == 1) {
    it->bits = slash ? whole(slash + 1, 128) : 128;
  } else {
    return -1;
  }
  return it->bits < 0 ? -1 : 0;
}

static int allow(char *word) {
  struct allowed *it = &list[list_count];
  if (list_count++ == MOST_ALLOWED) return -1;
  if (strncmp(word, "tcp:", 4) && strncmp(word, "udp:", 4)) return within(it, word, 0);
  it->protocol = *word == 't' ? IPPROTO_TCP : IPPROTO_UDP;
  char *at = strchr(word, '@');
  if (at) {
    *at = 0;
    if (within(it, at + 1, 1)) return -1;
  }
  char *dash = strchr(word, '-');
  it->low = number(word + 4, dash ? dash : word + strlen(word), 65535);
  it->high = dash ? whole(dash + 1, 65535) : it->low;
  return it->low < 1 || it->high < it->low ? -1 : 0;
}

static int is_allowed(const struct message *it) {
  for (int i = 0; i < list_count; i++) {
    struct allowed *at = &list[i];
    int port = ntohs(it->port), k = 0;
    if (it->what == PORT ? at->protocol != it->protocol || port < at->low || port > at->high : it->what != GROUP || at->protocol)
      continue;
    while (k < at->bits && !((at->address[k / 8] ^ it->address[k / 8]) >> (7 - k % 8) & 1)) k++;
    if (k == at->bits) return 1;
  }
  return 0;
}

// Whatever this process runs gets at most these capabilities, also if it runs as root.
static void bound(__u64 which) {
  for (int i = 0; i < 64; i++)
    if (!(which >> i & 1) && prctl(PR_CAPBSET_READ, i, 0, 0, 0) == 1 && prctl(PR_CAPBSET_DROP, i, 0, 0, 0)) fail("capabilities");
}

// This process has these capabilities from now on, and never gets another. 0 is none. `is_passed` says whether the program that
// it runs next has them too.
static void keep(__u64 which, int is_passed) {
  struct __user_cap_header_struct head = {.version = _LINUX_CAPABILITY_VERSION_3};
  struct __user_cap_data_struct all[2] = {{.effective = which, .permitted = which}, {.effective = which >> 32, .permitted = which >> 32}};
  if (is_passed) all[0].inheritable = which;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) || syscall(SYS_capset, &head, all) ||
      prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    fail("capabilities");
  for (int i = 0; is_passed && i < 32; i++)
    if (which >> i & 1 && prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, i, 0, 0)) fail("capabilities");
}

static int bpf(int command, union bpf_attr *it) { return syscall(SYS_bpf, command, it, sizeof *it); }

static int new_map(int type, int key, int value, int most) {
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.map_type = type;
  it.key_size = key;
  it.value_size = value;
  it.max_entries = most;
  it.map_flags = type == BPF_MAP_TYPE_HASH ? BPF_F_NO_PREALLOC : 0;
  int fd = bpf(BPF_MAP_CREATE, &it);
  if (fd < 0) fail("a map");
  return fd;
}

static int set(int map, const void *key, int is_on) {
  __u32 one = 1;
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.map_fd = map;
  it.key = (__u64)key;
  if (is_on) it.value = (__u64)&one;
  if (!bpf(is_on ? BPF_MAP_UPDATE_ELEM : BPF_MAP_DELETE_ELEM, &it)) return 0;
  return !is_on && errno == ENOENT ? 0 : errno;
}

// Reads the only program in an object that clang made of ours.c, and puts our maps in the places of their names.
static int load(const char *path) {
  static __u64 file[1 << 13];
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) fail(path);
  ssize_t size = read(fd, file, sizeof file);
  close(fd);
  char *base = (char *)file;
  Elf64_Ehdr *head = (void *)base;
  if (size < (ssize_t)sizeof *head || size == sizeof file || memcmp(head->e_ident, ELFMAG, SELFMAG) ||
      head->e_machine != EM_BPF) {
    fprintf(stderr, "start: %s is no BPF object\n", path);
    exit(1);
  }
  Elf64_Shdr *all = (void *)(base + head->e_shoff);
  const char *names = base + all[head->e_shstrndx].sh_offset;
  struct bpf_insn *code = NULL;
  int count = 0;
  for (int i = 0; i < head->e_shnum; i++)
    if (!strcmp(names + all[i].sh_name, "xdp")) {
      code = (void *)(base + all[i].sh_offset);
      count = all[i].sh_size / sizeof *code;
    }
  for (int i = 0; i < head->e_shnum; i++) {
    if (all[i].sh_type != SHT_REL || strcmp(names + all[i].sh_name, ".relxdp")) continue;
    Elf64_Shdr *symbols = &all[all[i].sh_link];
    const char *words = base + all[symbols->sh_link].sh_offset;
    Elf64_Rel *places = (void *)(base + all[i].sh_offset);
    for (size_t k = 0; k < all[i].sh_size / sizeof *places; k++) {
      Elf64_Sym *symbol = (Elf64_Sym *)(base + symbols->sh_offset) + ELF64_R_SYM(places[k].r_info);
      const char *name = words + symbol->st_name;
      struct bpf_insn *at = code + places[k].r_offset / sizeof *code;
      at->src_reg = BPF_PSEUDO_MAP_FD;
      at->imm = !strcmp(name, "sockets") ? sockets : !strcmp(name, "ports") ? ports : !strcmp(name, "groups") ? groups : -1;
    }
  }
  static char log[1 << 16];
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.prog_type = BPF_PROG_TYPE_XDP;
  it.insns = (__u64)code;
  it.insn_cnt = count;
  it.license = (__u64) "MIT";
  it.log_buf = (__u64)log;
  it.log_size = sizeof log;
  it.log_level = 1;
  int program = bpf(BPF_PROG_LOAD, &it);
  if (program < 0) {
    int error = errno;
    fputs(log, stderr);
    errno = error;
    fail("the XDP program");
  }
  return program;
}

// Whether the card takes a VLAN's tag out of a frame. Then the XDP program can't tell it from one without, and would give us
// frames of another network. If we can't find out, that counts as yes.
static int hides_tags(const char *name) {
  static struct {
    struct ethtool_gstrings head;
    char names[512][ETH_GSTRING_LEN];
  } strings;
  struct {
    struct ethtool_sset_info head;
    __u32 count;
  } sets = {.head = {.cmd = ETHTOOL_GSSET_INFO, .sset_mask = 1ull << ETH_SS_FEATURES}};
  struct {
    struct ethtool_gfeatures head;
    struct ethtool_get_features_block blocks[16];
  } features = {.head = {.cmd = ETHTOOL_GFEATURES, .size = 16}};
  struct ifreq ask = {.ifr_data = (void *)&sets};
  strncpy(ask.ifr_name, name, IFNAMSIZ - 1);
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), found = 0;
  if (fd < 0 || ioctl(fd, SIOCETHTOOL, &ask) || sets.count > 512) goto unknown;
  strings.head = (struct ethtool_gstrings){.cmd = ETHTOOL_GSTRINGS, .string_set = ETH_SS_FEATURES, .len = sets.count};
  ask.ifr_data = (void *)&strings;
  if (ioctl(fd, SIOCETHTOOL, &ask)) goto unknown;
  ask.ifr_data = (void *)&features;
  if (ioctl(fd, SIOCETHTOOL, &ask)) goto unknown;
  close(fd);
  for (__u32 i = 0; i < sets.count; i++) {
    int is_plain = !strncmp(strings.names[i], "rx-vlan-hw-parse", ETH_GSTRING_LEN);
    if (!is_plain && strncmp(strings.names[i], "rx-vlan-stag-hw-parse", ETH_GSTRING_LEN)) continue;
    found++;
    if (features.blocks[i / 32].active >> (i % 32) & 1) {
      fprintf(stderr, "start: %s hides VLAN tags. Turn that off: ethtool -K %s %s off\n", name, name,
              is_plain ? "rxvlan" : "rx-vlan-stag-hw-parse");
      return 1;
    }
  }
  if (found == 2) return 0;
  fd = -1;
unknown:
  fprintf(stderr, "start: %s doesn't say whether it hides VLAN tags: %s\n", name, strerror(errno));
  if (fd >= 0) close(fd);
  return 1;
}

static int ethtool(const char *name, void *what) {
  struct ifreq ask = {.ifr_data = what};
  strncpy(ask.ifr_name, name, IFNAMSIZ - 1);
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), status = fd < 0 ? -1 : ioctl(fd, SIOCETHTOOL, &ask), error = errno;
  if (fd >= 0) close(fd);
  errno = error;
  return status;
}

// ---- virtio_net

// The longest frame that the card itself speaks of, less its Ethernet header, or 0. This isn't the MTU that is set now.
static __u32 longest(void) {
  struct {
    struct nlmsghdr head;
    struct ifinfomsg what;
  } ask = {.head = {.nlmsg_len = sizeof ask, .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST}, .what = {.ifi_index = interface}};
  static __u32 answer[1 << 14];
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return 0;
  ssize_t size = send(fd, &ask, sizeof ask, 0) < 0 ? -1 : recv(fd, answer, sizeof answer, 0);
  close(fd);
  struct nlmsghdr *head = (void *)answer;
  if (size < 0 || !NLMSG_OK(head, size) || head->nlmsg_type != RTM_NEWLINK) return 0;
  int left = IFLA_PAYLOAD(head);
  for (struct rtattr *it = IFLA_RTA(NLMSG_DATA(head)); RTA_OK(it, left); it = RTA_NEXT(it, left))
    if (it->rta_type == IFLA_MAX_MTU) return *(__u32 *)RTA_DATA(it);
  return 0;
}

// Refuses cards that Linux gives no native program, or gives one and then never runs it (virtnet_xdp_set, virtnet_set_big_packets
// and receive_big in drivers/net/virtio_net.c). `bus` is the card's name on its bus. The one of the interface wouldn't do, as
// /sys may show another network namespace.
static void check_features(const char *name, const char *bus) {
  enum { CSUM = 1, CTRL_OFFLOADS = 2, MTU = 3, TSO4 = 7, TSO6, ECN, UFO, MERGES = 15, USO4 = 54, USO6 };
  char path[128], bits[65] = "";
  glob_t found;
  snprintf(path, sizeof path, "/sys/bus/*/devices/%s/virtio*/features", bus);
  FILE *file = !glob(path, 0, NULL, &found) ? fopen(found.gl_pathv[0], "re") : NULL;
  int is_known = file && fscanf(file, "%64[01]", bits) == 1 && strlen(bits) == 64;
  if (file) fclose(file);
  if (!is_known) {
    fprintf(stderr, "start: can't see what %s can do. If no frame comes to us, take generic mode\n", name);
    return;
  }
#define HAS(bit) (bits[bit] == '1')
  int is_joined = HAS(TSO4) || HAS(TSO6) || HAS(ECN) || HAS(UFO);
  if (!HAS(CTRL_OFFLOADS) && (is_joined || HAS(CSUM) || HAS(USO4) || HAS(USO6))) {
    fprintf(stderr, "start: %s can't stop to leave out checksums and to join segments, so Linux gives it no program in native mode. In the "
                    "hypervisor, turn ctrl_guest_offloads on, or guest_csum and guest_tso4 and the like off. Or take generic mode\n", name);
    exit(1);
  }
  if (!HAS(MERGES) && (is_joined || (HAS(USO4) && HAS(USO6)) || (HAS(MTU) && longest() > ETH_DATA_LEN))) {
    fprintf(stderr, "start: %s takes long frames but can't spread one over buffers, and then Linux never runs a program in native mode. Turn "
                    "mrg_rxbuf on in the hypervisor, or take generic mode\n", name);
    exit(1);
  }
#undef HAS
}

// How often the machine slept or tried to, and for how long. Not each way to sleep shows in both.
static void sleeps(__s64 it[2]) {
  static const char *const files[] = {"/sys/power/suspend_stats/success", "/sys/power/suspend_stats/fail"};
  struct timespec before, all, after;
  __s64 took;
  it[0] = 0;
  for (int i = 0; i < 2; i++) {
    unsigned count = 0;
    FILE *file = fopen(files[i], "re");
    if (file && fscanf(file, "%u", &count) == 1) it[0] += count;
    if (file) fclose(file);
  }
  do {  // We may have to wait for a processor in between.
    clock_gettime(CLOCK_MONOTONIC, &before);
    clock_gettime(CLOCK_BOOTTIME, &all);  // This one goes on while the machine sleeps.
    clock_gettime(CLOCK_MONOTONIC, &after);
    took = (after.tv_sec - before.tv_sec) * 1000000000ll + after.tv_nsec - before.tv_nsec;
  } while (took > 100000000);
  it[1] = (all.tv_sec - before.tv_sec) * 1000000000ll + all.tv_nsec - before.tv_nsec;
}

// ---- The queues that the card receives by. Linux gets what comes to another than ours.

static __u32 receivers(const char *name) {
  struct ethtool_channels it = {.cmd = ETHTOOL_GCHANNELS};
  return ethtool(name, &it) ? 0 : it.rx_count + it.combined_count;  // 0 if the driver doesn't say.
}

static struct {
  struct ethtool_rxfh_indir head;
  __u32 queues[1 << 14];
} table;  // By a hash of the addresses and ports

// Whether the table names no queue but ours. A card may have none.
static int leads(const char *name, __u32 queue) {
  table.head = (struct ethtool_rxfh_indir){.cmd = ETHTOOL_GRXFHINDIR, .size = sizeof table.queues / 4};
  if (ethtool(name, &table) || !table.head.size || table.head.size > sizeof table.queues / 4) return 0;
  for (__u32 i = 0; i < table.head.size; i++)
    if (table.queues[i] != queue) return 0;
  return 1;
}

static int set_table(const char *name, __u32 queue) {
  table.head = (struct ethtool_rxfh_indir){.cmd = ETHTOOL_GRXFHINDIR};
  if (ethtool(name, &table) || !table.head.size || table.head.size > sizeof table.queues / 4) return -1;
  table.head.cmd = ETHTOOL_SRXFHINDIR;
  for (__u32 i = 0; i < table.head.size; i++) table.queues[i] = queue;
  return ethtool(name, &table);
}

// Before 6.12, virtio_net tells the card another number of queues along with the table, and forgets the table when the machine sleeps.
// Then a queue gets what belongs to another, though ethtool shows what we set.
static int obeys_table(void) {
  struct utsname it;
  unsigned major, minor;
  return !uname(&it) && sscanf(it.release, "%u.%u", &major, &minor) == 2 && (major > 6 || (major == 6 && minor >= 12));
}

static struct {
  pid_t starter;
  __u32 queue;
  int is_set, was_led;  // We set the table, and before it was the same.
} led;

// Linux forgets the card's table when a native program comes or goes, but not its own copy. So one that was there is set again.
static void put_back(void) {
  char name[IFNAMSIZ];
  if (!led.is_set || getpid() != led.starter || !if_indextoname(interface, name)) return;
  close(link_fd);
  struct ethtool_rxfh_indir usual = {.cmd = ETHTOOL_SRXFHINDIR};
  if (led.was_led ? set_table(name, led.queue) : ethtool(name, &usual))
    fprintf(stderr, "start: the table of %s stays as we set it. To undo that: ethtool -X %s default\n", name, name);
}

static __u32 judged;  // How many queues there were when we last looked whether they lead to us

// Whether we get all of our frames, as far as can be told. `may_set` says that the table is ours to set.
static int is_led(const char *name, __u32 queue, int may_set, __u32 before) {
  __u32 now = judged = receivers(name);
  if (now <= 1) return 1;
  if (!is_virtio) {
    if (!leads(name, queue))
      fprintf(stderr, "start: %s has %u queues, and we get only what the card leads to queue %u, by flow rules or its table (ethtool -N and -X). "
                      "Linux gets the rest\n", name, now, queue);
    return 1;
  }
  // What we read back is Linux's copy. Whether the card took it, Linux writes to its log only.
  if (may_set && obeys_table() && !set_table(name, queue)) {
    led.is_set = 1;
    if (leads(name, queue)) return 1;
  }
  if (before == 1 && now > 1)
    fprintf(stderr, "start: for a program in native mode, Linux has %s receive by %u queues instead of one, and we would get only a part. Give the "
                    "card no more queues in the hypervisor than this machine has processors, or take generic mode%s\n", name, now,
            obeys_table() ? ". Or give the card a table (rss=on)" : "");
  else if (obeys_table())
    fprintf(stderr, "start: %s has %u queues, and we would get only what comes to queue %u. Take one: ethtool -L %s combined 1. Or, if the card can: "
                    "ethtool -X %s start %u equal 1\n", name, now, queue, name, name, queue);
  else
    fprintf(stderr, "start: %s has %u queues, and we would get only what comes to queue %u. Take one: ethtool -L %s combined 1\n", name, now, queue, name);
  return 0;
}

// Refuses devices that would break an assumption.
static void check_device(const char *name, int is_native) {
  struct ethtool_drvinfo driver = {.cmd = ETHTOOL_GDRVINFO};
  // Whoever writes to a tun device runs the program himself, so two writers could fill one ring at once.
  int is_unknown = ethtool(name, &driver);
  if (is_native && is_unknown) fail("the driver's name");
  if (is_native && !strcmp(driver.driver, "tun")) {
    fprintf(stderr, "start: %s is a tun device, which is only safe in generic mode\n", name);
    exit(1);
  }
  is_virtio = !is_unknown && !strcmp(driver.driver, "virtio_net");
  if (is_virtio && is_native) check_features(name, driver.bus_info);
  if (hides_tags(name)) exit(1);
}

static void attach(const char *name, int program, int is_native) {
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.link_create.prog_fd = program;
  it.link_create.target_ifindex = interface;
  it.link_create.attach_type = BPF_XDP;
  it.link_create.flags = is_native ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
  link_fd = bpf(BPF_LINK_CREATE, &it);
  if (link_fd >= 0) return;  // It is attached as long as we live.
  int error = errno;
  struct ifreq ask = {0};
  strncpy(ask.ifr_name, name, IFNAMSIZ - 1);
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  int mtu = fd >= 0 && !ioctl(fd, SIOCGIFMTU, &ask) ? ask.ifr_mtu : 0;
  if (is_native && error == EOPNOTSUPP) fprintf(stderr, "start: the driver of %s has no native mode, or not with these settings. Take generic mode\n", name);
  // Linux gives its reason to nobody. Most drivers want a frame to fit into a page, with some room before and after it.
  if (is_native && (error == EINVAL || error == ERANGE || error == EOPNOTSUPP) && mtu > ETH_DATA_LEN)
    fprintf(stderr, "start: %s has an MTU of %d, which may be too much for native mode: ip link set %s mtu 1500\n", name, mtu, name);
  errno = error;
  fail("attach");
}

// A packet socket for what Linux gets of one protocol, but only for what `code` lets through. As it isn't for all protocols,
// Linux doesn't show it what goes out.
static int asks(int protocol, struct sock_filter *code, int count) {
  int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  struct sock_fprog filter = {.len = count, .filter = code};
  struct sockaddr_ll address = {.sll_family = AF_PACKET, .sll_protocol = htons(protocol), .sll_ifindex = interface};
  if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter) ||
      bind(fd, (void *)&address, sizeof address))
    fail("a packet socket");
  return fd;
}

static int asks4(void) {  // IGMP
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS, SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14 + 9),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, 2048),
      BPF_STMT(BPF_RET | BPF_K, 0),
  };
  return asks(ETH_P_IP, code, sizeof code / sizeof *code);
}

static int asks6(void) {  // MLD: hop-by-hop options of 8 bytes, and then ICMPv6 of type 130, 131, 132 or 143.
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS, SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 9),
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14 + 6),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 7),
      BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 14 + 40),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58 << 8, 0, 5),
      BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14 + 48),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 143, 2, 0),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 133, 2, 0),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 130, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, 2048),
      BPF_STMT(BPF_RET | BPF_K, 0),
  };
  return asks(ETH_P_IPV6, code, sizeof code / sizeof *code);
}

// The program reads this, and asks for the tables, by itself (drivers/netlink).
static int routes(void) {
  static const int all[] = {
      RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR,
      RTNLGRP_IPV6_ROUTE, RTNLGRP_IPV6_RULE, RTNLGRP_NEXTHOP,
  };
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE), room = 1 << 20;
  struct sockaddr_nl address = {.nl_family = AF_NETLINK};  // Linux chooses the number.
  if (fd < 0 || bind(fd, (void *)&address, sizeof address)) fail("a netlink socket");
  // With little room more is lost, and then the program reads everything again.
  if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &room, sizeof room)) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
  for (size_t i = 0; i < sizeof all / sizeof *all; i++)
    if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &all[i], sizeof all[i])) fail("a netlink group");
  return fd;
}

// The program wants Linux to look for a neighbor, or to see whether it is still there, and has written the message for that
// (drivers/netlink/src/ask.rt). We take only the address from it, and which of the two.
static void look_for(int from, int netlink) {
  struct {
    struct nlmsghdr head;
    struct ndmsg what;
    struct nlattr attribute;
    __u8 address[16];
  } it, out = {
    .head = {.nlmsg_type = RTM_NEWNEIGH, .nlmsg_flags = NLM_F_REQUEST},
    .what = {.ndm_ifindex = interface},
    .attribute = {.nla_type = NDA_DST},
  };
  ssize_t size = recv(from, &it, sizeof it, 0);
  int length = it.what.ndm_family == AF_INET ? 4 : 16;
  if (size < 0 || size != 32 + length || (length == 16 && it.what.ndm_family != AF_INET6)) return;
  if (it.what.ndm_flags & NTF_USE) {
    out.head.nlmsg_flags |= NLM_F_CREATE;
    out.what.ndm_flags = NTF_USE;
  } else {
    out.what.ndm_state = NUD_PROBE;
  }
  out.head.nlmsg_len = size;
  out.what.ndm_family = it.what.ndm_family;
  out.attribute.nla_len = 4 + length;
  memcpy(out.address, it.address, length);
  send(netlink, &out, size, MSG_DONTWAIT);
  while (recv(netlink, &it, sizeof it, MSG_DONTWAIT) >= 0) {}  // Only errors come. The program notices by itself.
}

static int is_mapped(const __u8 address[16]) {
  static const __u8 start[12] = {[10] = 0xff, [11] = 0xff};
  return !memcmp(address, start, 12);
}

// If the XDP program leaves a frame for our port to Linux, such as one with the tag of VLAN 0 or in fragments, Linux must not
// answer it: it knows none of our connections, and would end them by a RST. So the socket listens, and Linux finds it, but
// its filter drops everything before anybody looks at it. So nothing can fill the queue of those that want to connect either.
static int hold(const struct message *it) {
  int is_four = is_mapped(it->address), one = 1;
  int kind = it->protocol == IPPROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;
  int fd = socket(is_four ? AF_INET : AF_INET6, kind | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  struct sockaddr_in four = {.sin_family = AF_INET, .sin_port = it->port};
  struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_port = it->port, .sin6_scope_id = interface};
  memcpy(&four.sin_addr, it->address + 12, 4);
  memcpy(&six.sin6_addr, it->address, 16);
  struct sock_filter nothing[] = {BPF_STMT(BPF_RET | BPF_K, 0)};
  struct sock_fprog filter = {.len = 1, .filter = nothing};
  if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter) ||
      (!is_four && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one)) ||
      (is_four ? bind(fd, (void *)&four, sizeof four) : bind(fd, (void *)&six, sizeof six)) ||
      (kind == SOCK_STREAM && listen(fd, 1))) {
    int error = errno;
    close(fd);
    return -error;
  }
  return fd;
}

static int set_port(const struct message *it) {
  struct port_key key = {.port = it->port, .protocol = it->protocol};
  memcpy(key.address, it->address, 16);
  int at = 0;
  while (at < holder_count && memcmp(&holders[at].key, &key, sizeof key)) at++;
  if (it->protocol != IPPROTO_TCP && it->protocol != IPPROTO_UDP) return EINVAL;
  if (!it->is_on) {
    int error = set(ports, &key, 0);
    if (!error && at < holder_count) {
      close(holders[at].fd);
      holders[at] = holders[--holder_count];
    }
    return error;
  }
  if (at < holder_count) return EEXIST;
  if (holder_count == MOST_PORTS) return ENOSPC;
  int fd = hold(it);  // First, or a frame could come to us that belongs to another program.
  if (fd < 0) return -fd;
  int error = set(ports, &key, 1);
  if (error) {
    close(fd);
    return error;
  }
  holders[holder_count++] = (struct holder){.key = key, .fd = fd};
  return 0;
}

static int set_group(const struct message *it) {
  const __u8 *a = it->address;
  struct packet_mreq card = {.mr_ifindex = interface, .mr_type = PACKET_MR_MULTICAST, .mr_alen = 6};
  __u8 four[6] = {1, 0, 0x5e, a[13] & 0x7f, a[14], a[15]}, six[6] = {0x33, 0x33, a[12], a[13], a[14], a[15]};
  if (is_mapped(a) ? (a[12] & 0xf0) != 0xe0 : a[0] != 0xff) return EINVAL;
  memcpy(card.mr_address, is_mapped(a) ? four : six, 6);
  // It may ask twice, and Linux counts below.
  __u32 value;
  union bpf_attr look;
  memset(&look, 0, sizeof look);
  look.map_fd = groups;
  look.key = (__u64)a;
  look.value = (__u64)&value;
  if (!bpf(BPF_MAP_LOOKUP_ELEM, &look) == !!it->is_on) return 0;
  int error = set(groups, a, it->is_on);
  if (error) return error;
  // The card lets the group's Ethernet address in. Linux counts, as groups can share one, and isn't in the group itself.
  int option = it->is_on ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP;
  if (!setsockopt(members, SOL_PACKET, option, &card, sizeof card)) return 0;
  error = errno;
  if (it->is_on) set(groups, a, 0);
  return error;
}

static int obey(const struct message *it) {
  if (it->is_on && !is_allowed(it)) return EACCES;
  return it->what == PORT ? set_port(it) : it->what == GROUP ? set_group(it) : EINVAL;
}

// Has the program end, and doesn't take no for an answer.
static void end(int child) {
  struct pollfd ended = {.fd = child, .events = POLLIN};
  syscall(SYS_pidfd_send_signal, child, SIGTERM, NULL, 0);
  if (poll(&ended, 1, GRACE) <= 0) syscall(SYS_pidfd_send_signal, child, SIGKILL, NULL, 0);
}

// Does what the program asks for until it ends.
static void serve(__u32 queue, int is_native, int child, int filter, int neighbors, int netlink, int signals) {
  enum { CHILD, SIGNALS, FILTER, NEIGHBORS };
  struct pollfd wait[] = {
      [CHILD] = {.fd = child, .events = POLLIN},
      [SIGNALS] = {.fd = signals, .events = POLLIN},
      [FILTER] = {.fd = filter, .events = POLLIN},
      [NEIGHBORS] = {.fd = neighbors, .events = POLLIN},
  };
  struct message it;
  struct timespec now, last = {0};
  char at[IFNAMSIZ];
  __s64 slept[2], sleeping[2];
  sleeps(slept);
  while (1) {
    int count = poll(wait, 4, 1000);
    if (count < 0 && errno != EINTR) fail("poll");
    if (wait[CHILD].revents) return;
    if (wait[SIGNALS].revents) return end(child);
    clock_gettime(CLOCK_MONOTONIC, &now);
    // Each second we look whether somebody has changed what we need. If the device is gone, the program ends by itself.
    if (now.tv_sec != last.tv_sec && if_indextoname(interface, at)) {
      last = now;
      if (hides_tags(at) && if_indextoname(interface, at)) return end(child);
      // This also sees what changed while we started.
      if (receivers(at) != judged && !is_led(at, queue, 0, 0)) return end(child);
      // Linux then makes the card's queues anew, and forgets their program (virtnet_restore). It still calls it attached.
      sleeps(sleeping);
      if (is_virtio && is_native && (sleeping[0] != slept[0] || sleeping[1] - slept[1] > 500000000)) {
        fprintf(stderr, "start: the machine has slept, or tried to. After that no frame comes to us from %s in native mode, so we end\n", at);
        return end(child);
      }
    }
    // It may have closed its end, and lives on without more ports.
    for (int i = FILTER; i <= NEIGHBORS; i++)
      if (wait[i].revents & (POLLHUP | POLLERR)) wait[i].fd = -1;
    if (wait[NEIGHBORS].fd >= 0 && wait[NEIGHBORS].revents) look_for(neighbors, netlink);
    if (wait[FILTER].fd < 0) continue;
    if (wait[FILTER].revents & POLLIN) {
      ssize_t size = recv(filter, &it, sizeof it, 0);
      if (size < 0) continue;
      it.error = size == sizeof it ? obey(&it) : EBADMSG;
      wait[FILTER].events = POLLOUT;
    }
    // No answer is lost: before it reads one, we do nothing else for it.
    if (wait[FILTER].events == POLLOUT && (send(filter, &it, sizeof it, 0) == sizeof it || errno != EAGAIN))
      wait[FILTER].events = POLLIN;
  }
}

int main(int count, char **words) {
  if (count < 8 || (strcmp(words[1], "generic") && strcmp(words[1], "native"))) {
    fprintf(stderr, "usage: start generic|native INTERFACE QUEUE OBJECT USER ALLOWED PROGRAM ARGUMENT...\n");
    return 2;
  }
  const char *name = words[2], *colon = strchr(words[5], ':');
  interface = if_nametoindex(name);
  if (!interface) fail(name);
  int queue = whole(words[3], 65535), is_native = !strcmp(words[1], "native"), is_root = !strcmp(words[5], "-");
  int user = is_root ? 0 : number(words[5], colon ? colon : words[5] + strlen(words[5]), 999999999);
  int group = is_root ? 0 : colon ? whole(colon + 1, 999999999) : user;
  if (queue < 0 || user < 0 || group < 0 || (!is_root && (!user || !group))) {
    fprintf(stderr, "start: no queue %s, or no user %s\n", words[3], words[5]);
    return 2;
  }
  int is_low = 0;
  for (char *word = strtok(words[6], ","); word; word = strtok(NULL, ",")) {
    if (allow(word)) {
      fprintf(stderr, "start: %s is no port, ports or prefix\n", word);
      return 2;
    }
    is_low |= list[list_count - 1].protocol && list[list_count - 1].low < 1024;
  }
  check_device(name, is_native);

  int given = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (given < 0) fail("an AF_XDP socket");
  sockets = new_map(BPF_MAP_TYPE_XSKMAP, 4, 4, queue + 1);
  ports = new_map(BPF_MAP_TYPE_HASH, sizeof(struct port_key), 4, MOST_PORTS);
  groups = new_map(BPF_MAP_TYPE_HASH, 16, 4, MOST_GROUPS);
  __u32 had = receivers(name);
  led.queue = queue, led.starter = getpid();
  led.was_led = had > 1 && obeys_table() && leads(name, queue);
  if (atexit(put_back)) fail("atexit");
  attach(name, load(words[4]), is_native);
  if (!is_led(name, queue, led.was_led || (had == 1 && !queue), had)) exit(1);
  members = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);  // Protocol 0: it gets no frames.
  if (members < 0) fail("a packet socket");
  int four = asks4(), six = asks6(), tables = routes(), filter[2], neighbors[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, filter) ||
      socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, neighbors))
    fail("a pair of sockets");
  int netlink = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (netlink < 0) fail("a netlink socket");
  sigset_t ends, before;
  sigemptyset(&ends);
  sigaddset(&ends, SIGTERM);
  sigaddset(&ends, SIGINT);
  sigaddset(&ends, SIGHUP);
  sigprocmask(SIG_BLOCK, &ends, &before);
  int signals = signalfd(-1, &ends, SFD_CLOEXEC);
  if (signals < 0) fail("signals");
  signal(SIGPIPE, SIG_IGN);

  pid_t parent = getpid(), child = fork();
  if (child < 0) fail("fork");
  if (!child) {
    const struct {
      const char *name;
      int number, is_descriptor;
    } all[] = {{"@interface", interface, 0}, {"@queue", queue, 0},       {"@socket", given, 1},
               {"@map", sockets, 1},         {"@filter", filter[1], 1},  {"@asks4", four, 1},
               {"@asks6", six, 1},           {"@routes", tables, 1},     {"@neighbors", neighbors[1], 1}};
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
      if (all[i].is_descriptor && fcntl(all[i].number, F_SETFD, 0)) fail("a descriptor");
      for (char **word = words + 8; *word; word++)
        if (!strcmp(*word, all[i].name) && asprintf(word, "%d", all[i].number) < 0) fail("memory");
    }
    signal(SIGPIPE, SIG_DFL);
    sigprocmask(SIG_SETMASK, &before, NULL);
    // The kernel holds the pages of the AF_XDP socket's buffer, and lets a user without a capability have only so many.
    // Some containers don't let us change that. Then the program keeps the one capability that is about this and nothing else.
    struct rlimit no_limit = {RLIM_INFINITY, RLIM_INFINITY};
    __u64 left = setrlimit(RLIMIT_MEMLOCK, &no_limit) ? 1ull << CAP_IPC_LOCK : 0;
    if (left) fprintf(stderr, "start: the limit for locked memory can't be raised, so %s keeps CAP_IPC_LOCK\n", words[7]);
    bound(left);
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0)) fail("capabilities");
    if (!is_root && (setgroups(0, NULL) || setresgid(group, group, group) || setresuid(user, user, user))) fail("the user");
    keep(left, 1);
    // Without us it would get no more frames, so it ends with us. If we are asked to end, it is asked first.
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(1);
    execvp(words[7], words + 7);
    fprintf(stderr, "start: %s: %s\n", words[7], strerror(errno));
    _exit(127);
  }
  close(given);  // Or somebody else could map its rings.
  close(filter[1]);
  close(neighbors[1]);
  close(four);
  close(six);
  close(tables);
  // To have Linux look for a neighbor, to end a program of another user's, and to bind ports below 1024.
  __u64 needed = 1ull << CAP_NET_ADMIN | (is_root ? 0 : 1ull << CAP_KILL) | (is_low ? 1ull << CAP_NET_BIND_SERVICE : 0);
  bound(needed);
  keep(needed, 0);
  int process = syscall(SYS_pidfd_open, child, 0);
  if (process < 0) fail("the program's number");
  serve(queue, is_native, process, filter[0], neighbors[0], netlink, signals);
  int status = 1;
  waitpid(child, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
