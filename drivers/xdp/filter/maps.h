// SPDX-License-Identifier: MIT

// What the XDP program and the program that fills its maps agree on. Addresses are those of IPv6, or ::ffff:a.b.c.d.

#include <linux/types.h>

struct port_key {
  __u32 address[4];
  __be16 port;
  __u8 protocol;
  __u8 zero;
};
