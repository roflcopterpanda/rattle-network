// SPDX-License-Identifier: MIT

// The XDP program: it gives us the frames of our ports and groups, and Linux all others. `start.c` loads it, and fills
// the maps while it runs. The whole decision is here:
//
//   to one of our addresses, TCP or UDP, to a port of ours    us
//   the first fragment of such a segment of TCP               nobody (see below)
//   UDP to a group of ours, whole or in fragments             us
//   all else                                                  Linux
//
// All else has ARP, neighbor discovery, ICMP, IGMP and MLD, DHCP, broadcasts, frames with a VLAN tag, fragments to one
// address, IPv6 with other extension headers, and what is too short or no IP.
//
// A later fragment doesn't say which port it is for, so all fragments to one address are Linux's. Linux would join a
// segment of TCP, find that nobody listens on our port, and end our connection by a RST. So the first fragment is
// dropped, and Linux never has a whole one. A datagram of UDP is lost in the socket that holds the port.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/types.h>

#include "maps.h"

static void *(*look_up)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*redirect_map)(void *map, __u64 key, __u64 flags) = (void *)BPF_FUNC_redirect_map;

// start.c finds these by their names.
extern char sockets, ports, groups;

struct fragment_header {
  __u8 next, reserved;
  __be16 at;  // The offset in the upper 13 bits, and in the lowest whether more come.
  __be32 id;
};

static __always_inline int is_our_port(const __u32 address[4], __u8 protocol, void *transport, void *end) {
  __be16 *port = transport;  // The source's, and then the destination's.
  if ((void *)(port + 2) > end) return 0;
  struct port_key key = {.port = port[1], .protocol = protocol};
  __builtin_memcpy(key.address, address, 16);
  return look_up(&ports, &key) != 0;
}

static __always_inline int to_us(struct xdp_md *context) {
  // If no socket is there for this queue, Linux gets the frame.
  return redirect_map(&sockets, context->rx_queue_index, XDP_PASS);
}

static __always_inline int four(struct xdp_md *context, struct iphdr *ip, void *end) {
  if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5) return XDP_PASS;
  __u32 address[4] = {0, 0, __constant_htonl(0xffff), ip->daddr};
  if ((ip->daddr & __constant_htonl(0xf0000000)) == __constant_htonl(0xe0000000))
    return ip->protocol == IPPROTO_UDP && look_up(&groups, address) ? to_us(context) : XDP_PASS;
  if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) return XDP_PASS;
  if (ip->frag_off & __constant_htons(0x1fff)) return XDP_PASS;
  if (!is_our_port(address, ip->protocol, (void *)ip + ip->ihl * 4, end)) return XDP_PASS;
  if (ip->frag_off & __constant_htons(0x2000)) return ip->protocol == IPPROTO_TCP ? XDP_DROP : XDP_PASS;
  return to_us(context);
}

static __always_inline int six(struct xdp_md *context, struct ipv6hdr *ip, void *end) {
  if ((void *)(ip + 1) > end || ip->version != 6) return XDP_PASS;
  __u32 address[4];
  __builtin_memcpy(address, &ip->daddr, 16);
  void *next = ip + 1;
  __u8 protocol = ip->nexthdr;
  int is_part = protocol == IPPROTO_FRAGMENT;
  if (is_part) {
    struct fragment_header *it = next;
    if ((void *)(it + 1) > end) return XDP_PASS;
    protocol = it->next;
    next = it->at & __constant_htons(0xfff8) ? 0 : it + 1;
  }
  if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) return XDP_PASS;
  if ((address[0] & __constant_htonl(0xff000000)) == __constant_htonl(0xff000000))
    return protocol == IPPROTO_UDP && look_up(&groups, address) ? to_us(context) : XDP_PASS;
  if (!next || !is_our_port(address, protocol, next, end)) return XDP_PASS;
  if (is_part) return protocol == IPPROTO_TCP ? XDP_DROP : XDP_PASS;
  return to_us(context);
}

__attribute__((section("xdp"), used)) int ours(struct xdp_md *context) {
  void *data = (void *)(long)context->data, *end = (void *)(long)context->data_end;
  struct ethhdr *ethernet = data;
  if ((void *)(ethernet + 1) > end) return XDP_PASS;
  if (ethernet->h_proto == __constant_htons(ETH_P_IP)) return four(context, (void *)(ethernet + 1), end);
  if (ethernet->h_proto == __constant_htons(ETH_P_IPV6)) return six(context, (void *)(ethernet + 1), end);
  return XDP_PASS;
}
