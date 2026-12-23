// SPDX-License-Identifier: MIT

// Loses each segment from port 7 that ends in the byte 0xee, the first time that it comes. For shared.py, which ends those
// segments of its messages that way. It is for one connection: load it again for the next.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>

static long (*load)(const void *, __u32, void *, __u32) = (void *)BPF_FUNC_skb_load_bytes;

static __u32 lost, last;

__attribute__((section("tc"), used)) int lose(struct __sk_buff *it) {
  struct ethhdr ethernet;
  struct iphdr ip;
  struct tcphdr tcp;
  __u8 end;
  if (load(it, 0, &ethernet, sizeof ethernet) || ethernet.h_proto != __constant_htons(ETH_P_IP) ||
      load(it, sizeof ethernet, &ip, sizeof ip) || ip.protocol != IPPROTO_TCP ||
      load(it, sizeof ethernet + sizeof ip, &tcp, sizeof tcp) || tcp.source != __constant_htons(7) ||
      __constant_ntohs(ip.tot_len) <= sizeof ip + tcp.doff * 4)
    return TC_ACT_OK;
  __u32 seq = __constant_ntohl(tcp.seq);
  if (load(it, sizeof ethernet + __constant_ntohs(ip.tot_len) - 1, &end, 1) || end != 0xee || (lost && (__s32)(seq - last) <= 0))
    return TC_ACT_OK;
  lost++;
  last = seq;
  return TC_ACT_SHOT;
}
