// SPDX-License-Identifier: MIT

// Loses 3 % of the TCP segments from or to ports 7 and 7000 at random, and leaves all others alone. For shared.py, on
// kernels without netem. `tc` attaches it to both directions of a device.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>

static __u32 (*random)(void) = (void *)BPF_FUNC_get_prandom_u32;

#define PORT(n) __constant_htons(n)

__attribute__((section("tc"), used)) int lose(struct __sk_buff *it) {
  void *data = (void *)(long)it->data, *end = (void *)(long)it->data_end;
  struct ethhdr *ethernet = data;
  struct iphdr *ip = (void *)(ethernet + 1);
  __be16 *ports = (void *)(ip + 1);
  if ((void *)(ports + 2) > end || ethernet->h_proto != __constant_htons(ETH_P_IP) || ip->protocol != IPPROTO_TCP)
    return TC_ACT_OK;
  if (ports[0] != PORT(7) && ports[1] != PORT(7) && ports[0] != PORT(7000) && ports[1] != PORT(7000)) return TC_ACT_OK;
  return random() % 100 < 3 ? TC_ACT_SHOT : TC_ACT_OK;
}
