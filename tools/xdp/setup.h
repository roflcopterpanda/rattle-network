// SPDX-License-Identifier: MIT

// The least XDP program that gives every frame to the socket of its queue, as bytecode, and its map. For tests only.

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int bpf_call(int command, union bpf_attr *it) { return syscall(SYS_bpf, command, it, sizeof *it); }

static int new_map(void) {
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.map_type = BPF_MAP_TYPE_XSKMAP;
  it.key_size = it.value_size = 4;
  it.max_entries = 64;
  return bpf_call(BPF_MAP_CREATE, &it);
}

// return bpf_redirect_map(&map, context->rx_queue_index, XDP_PASS);
static int redirect_all(int map, uint32_t interface, uint32_t mode) {
  struct bpf_insn code[] = {
      {BPF_LDX | BPF_MEM | BPF_W, 2, 1, offsetof(struct xdp_md, rx_queue_index), 0},
      {BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map},
      {0, 0, 0, 0, 0},
      {BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, XDP_PASS},
      {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_redirect_map},
      {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
  };
  static char log[4096];
  union bpf_attr it;
  memset(&it, 0, sizeof it);
  it.prog_type = BPF_PROG_TYPE_XDP;
  it.insns = (uintptr_t)code;
  it.insn_cnt = sizeof code / sizeof *code;
  it.license = (uintptr_t) "MIT";
  it.log_buf = (uintptr_t)log;
  it.log_size = sizeof log;
  it.log_level = 1;
  int program = bpf_call(BPF_PROG_LOAD, &it);
  if (program < 0) {
    fprintf(stderr, "XDP program: %s\n%s", strerror(errno), log);
    return -1;
  }
  memset(&it, 0, sizeof it);
  it.link_create.prog_fd = program;
  it.link_create.target_ifindex = interface;
  it.link_create.attach_type = BPF_XDP;
  it.link_create.flags = mode;
  int link = bpf_call(BPF_LINK_CREATE, &it);
  if (link < 0) fprintf(stderr, "XDP link: %s\n", strerror(errno));
  return link;  // The program stays attached while this is open.
}
