// SPDX-License-Identifier: MIT

// Attaches the XDP program of ours.c to a network device, and then starts a program that uses it. While that runs, it tells
// us over a socket which ports and groups it wants (drivers/xdp/line/src/filter.rt), and we set them. When either ends, so
// does the other, and Linux has all frames again.
//
// This is a process of its own, since Rattle's os::linux has no bpf, no AF_PACKET, and not the options needed here.
//
// The proofs rely on it in one point, K9 in rings/specs/Kernel.antt: what leads frames to the AF_XDP socket does it only on
// the socket's own device and queue. So `sockets` isn't pinned, and nobody but the program gets it. What the XDP program lets
// through doesn't matter for safety.
//
// Usage: start generic|native INTERFACE QUEUE OBJECT PROGRAM ARGUMENT...
// In an argument that is one of these words it puts a number: @interface, @queue, @map (the map for the AF_XDP socket),
// @filter (the socket to us), @asks4 and @asks6 (packet sockets that see questions about groups), @routes (a netlink
// socket that hears of all changes to interfaces, addresses, routes, rules and neighbors).

#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "maps.h"

#define MOST_PORTS 4096
#define MOST_GROUPS 65536
enum { PORT = 1, GROUP = 2 };

struct message {
  __u8 what, is_on, protocol, error;
  __be16 port, zero;
  __u8 address[16];
};
_Static_assert(sizeof(struct message) == 24, "as in filter.rt");

// A socket of Linux's that is bound to a port of ours, so that no other program gets it. Nobody reads it.
static struct holder {
  struct port_key key;
  int fd;
} holders[MOST_PORTS];
static int holder_count;

static int sockets, ports, groups, members;
static unsigned interface;

static void fail(const char *what) {
  fprintf(stderr, "start: %s: %s\n", what, strerror(errno));
  exit(1);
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

// Refuses devices that would break an assumption.
static void check_device(const char *name, int is_native) {
  struct ethtool_drvinfo driver = {.cmd = ETHTOOL_GDRVINFO};
  struct ethtool_value flags = {.cmd = ETHTOOL_GFLAGS};
  struct ifreq ask = {.ifr_data = (void *)&driver};
  strncpy(ask.ifr_name, name, IFNAMSIZ - 1);
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) fail("a socket");
  // Whoever writes to a tun device runs the program himself, so two writers could fill one ring at once.
  if (is_native && !ioctl(fd, SIOCETHTOOL, &ask) && !strcmp(driver.driver, "tun")) {
    fprintf(stderr, "start: %s is a tun device, which is only safe in generic mode\n", name);
    exit(1);
  }
  // Then the card takes a VLAN's tag out, and the program can't tell the frame from one without.
  ask.ifr_data = (void *)&flags;
  if (!ioctl(fd, SIOCETHTOOL, &ask) && flags.data & ETH_FLAG_RXVLAN) {
    fprintf(stderr, "start: %s hides VLAN tags. Turn that off: ethtool -K %s rxvlan off\n", name, name);
    exit(1);
  }
  close(fd);
}

static void attach(int program, __u32 mode) {
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.link_create.prog_fd = program;
  it.link_create.target_ifindex = interface;
  it.link_create.attach_type = BPF_XDP;
  it.link_create.flags = mode;
  if (bpf(BPF_LINK_CREATE, &it) < 0) fail("attach");  // It is attached as long as we live.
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

// The program reads and writes this itself (drivers/netlink). It needs CAP_NET_ADMIN to have Linux look for a neighbor.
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

static int is_mapped(const __u8 address[16]) {
  static const __u8 start[12] = {[10] = 0xff, [11] = 0xff};
  return !memcmp(address, start, 12);
}

static int hold(const struct message *it) {
  int is_four = is_mapped(it->address), one = 1, least = 0;
  int kind = it->protocol == IPPROTO_TCP ? SOCK_STREAM : SOCK_DGRAM;
  int fd = socket(is_four ? AF_INET : AF_INET6, kind | SOCK_CLOEXEC, 0);
  if (fd < 0) return -errno;
  struct sockaddr_in four = {.sin_family = AF_INET, .sin_port = it->port};
  struct sockaddr_in6 six = {.sin6_family = AF_INET6, .sin6_port = it->port, .sin6_scope_id = interface};
  memcpy(&four.sin_addr, it->address + 12, 4);
  memcpy(&six.sin6_addr, it->address, 16);
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &least, sizeof least);
  if ((!is_four && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one)) ||
      (is_four ? bind(fd, (void *)&four, sizeof four) : bind(fd, (void *)&six, sizeof six))) {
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
  int error = set(groups, a, it->is_on);
  if (error) return error;
  // The card lets the group's Ethernet address in. Linux counts, as groups can share one, and isn't in the group itself.
  int option = it->is_on ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP;
  return setsockopt(members, SOL_PACKET, option, &card, sizeof card) ? errno : 0;
}

static void put_number(char **word, const char *name, int number) {
  if (!strcmp(*word, name) && asprintf(word, "%d", number) < 0) fail("memory");
}

int main(int count, char **words) {
  if (count < 6 || (strcmp(words[1], "generic") && strcmp(words[1], "native"))) {
    fprintf(stderr, "usage: start generic|native INTERFACE QUEUE OBJECT PROGRAM ARGUMENT...\n");
    return 2;
  }
  interface = if_nametoindex(words[2]);
  if (!interface) fail(words[2]);
  int queue = atoi(words[3]), is_native = !strcmp(words[1], "native");
  if (queue < 0 || queue > 65535) {
    fprintf(stderr, "start: no queue %s\n", words[3]);
    return 2;
  }
  check_device(words[2], is_native);

  sockets = new_map(BPF_MAP_TYPE_XSKMAP, 4, 4, queue + 1);
  ports = new_map(BPF_MAP_TYPE_HASH, sizeof(struct port_key), 4, MOST_PORTS);
  groups = new_map(BPF_MAP_TYPE_HASH, 16, 4, MOST_GROUPS);
  attach(load(words[4]), is_native ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE);
  members = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);  // Protocol 0: it gets no frames.
  if (members < 0) fail("a packet socket");
  int four = asks4(), six = asks6(), tables = routes(), pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)) fail("a pair of sockets");

  pid_t parent = getpid(), child = fork();
  if (child < 0) fail("fork");
  if (!child) {
    int given[] = {sockets, pair[1], four, six, tables};
    for (int i = 0; i < 5; i++) fcntl(given[i], F_SETFD, 0);
    for (char **word = words + 6; *word; word++) {
      put_number(word, "@interface", interface);
      put_number(word, "@queue", queue);
      put_number(word, "@map", sockets);
      put_number(word, "@filter", pair[1]);
      put_number(word, "@asks4", four);
      put_number(word, "@asks6", six);
      put_number(word, "@routes", tables);
    }
    // Without us it would get no more frames, so it ends with us.
    if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent) _exit(1);
    execvp(words[5], words + 5);
    fprintf(stderr, "start: %s: %s\n", words[5], strerror(errno));
    _exit(127);
  }
  close(pair[1]);
  close(four);
  close(six);
  close(tables);

  signal(SIGPIPE, SIG_IGN);
  struct pollfd wait = {.fd = pair[0], .events = POLLIN};
  while (poll(&wait, 1, -1) >= 0 || errno == EINTR) {
    struct message it;
    ssize_t size = recv(pair[0], &it, sizeof it, 0);
    if (size < 0 && (errno == EAGAIN || errno == EINTR)) continue;
    if (size <= 0) break;  // It has closed its end, so it has ended.
    it.error = size != sizeof it ? EBADMSG : it.what == PORT ? set_port(&it) : it.what == GROUP ? set_group(&it) : EINVAL;
    send(pair[0], &it, sizeof it, MSG_DONTWAIT);
  }
  int status = 1;
  waitpid(child, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
