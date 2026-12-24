// SPDX-License-Identifier: MIT

// Runs drivers/xdp/echo on a device, and sends it frames from the other end of a veth pair: each size on its own, then
// bursts that overrun it. Every frame that comes back has to be one that was sent, once, with nothing changed but its two
// addresses. Usage: echo DEVICE PEER generic|native FRAMES ECHO. tools/xdp/check.sh runs it.

#include "setup.h"

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define TYPE 0x88b5
#define LONGEST 1792  // A chunk without the headroom that Linux keeps.
#define MOST (1 << 22)

#define NEED(what, ...) \
  do { \
    if (!(what)) { \
      printf("WRONG at line %d: %s: ", __LINE__, #what); \
      printf(__VA_ARGS__); \
      printf("\n"); \
      exit(1); \
    } \
  } while (0)

static uint8_t returned[MOST];
static uint32_t state = 5;

static uint32_t next_random(void) {
  state ^= state << 13;
  state ^= state >> 17;
  return state ^= state << 5;
}

static uint8_t byte_of(uint32_t name, uint32_t i) { return ((name * 7 + i) * 2654435761u) >> 24; }

// Frame `name`: two addresses, a type, and, if there is room, its name and its length.
static uint32_t make(uint8_t *frame, uint32_t name, uint32_t len) {
  for (uint32_t i = 0; i < len; i++) frame[i] = byte_of(name, i);
  frame[0] = frame[6] = 2;
  frame[12] = TYPE >> 8, frame[13] = TYPE & 255;
  if (len >= 20) memcpy(frame + 14, &name, 4), frame[18] = len >> 8, frame[19] = len;
  return len;
}

static void exchange(uint8_t *frame) {
  uint8_t to[6];
  memcpy(to, frame, 6), memcpy(frame, frame + 6, 6), memcpy(frame + 6, to, 6);
}

static int receive(int s, uint8_t *got, int wait) {
  struct pollfd it = {.fd = s, .events = POLLIN};
  for (;;) {
    if (poll(&it, 1, wait) <= 0) return -1;
    struct sockaddr_ll from;
    socklen_t size = sizeof from;
    int len = recvfrom(s, got, 4096, 0, (struct sockaddr *)&from, &size);
    if (len >= 14 && from.sll_pkttype != PACKET_OUTGOING) return len;
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (argc != 6) return 2;
  uint32_t device = if_nametoindex(argv[1]), peer = if_nametoindex(argv[2]);
  uint32_t mode = strcmp(argv[3], "native") ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
  uint32_t wanted = strtoul(argv[4], NULL, 10);
  int map = new_map(), s = socket(AF_PACKET, SOCK_RAW, htons(TYPE));
  if (map < 0 || redirect_all(map, device, mode) < 0) {
    printf("skipped: no XDP here\n");
    return 77;
  }
  NEED(!fcntl(map, F_SETFD, 0), "the map has to stay open in the other program");
  struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons(TYPE), .sll_ifindex = peer};
  NEED(!bind(s, (struct sockaddr *)&at, sizeof at), "%s", strerror(errno));
  int size = 1 << 26;
  setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof size);

  int out[2];
  NEED(!pipe(out), "%s", strerror(errno));
  pid_t child = fork();
  if (!child) {
    char words[4][16];
    uint32_t all[4] = {device, 0, map, wanted};
    for (int i = 0; i < 4; i++) snprintf(words[i], 16, "%u", all[i]);
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    dup2(out[1], 1);
    close(out[0]);
    execl(argv[5], "echo", words[0], words[1], words[2], "64", "256", words[3], NULL);
    _exit(127);
  }
  close(out[1]);
  FILE *said = fdopen(out[0], "r");
  char line[200];
  if (!fgets(line, sizeof line, said)) {
    int how;
    waitpid(child, &how, 0);
    printf("skipped: the program has no AF_XDP socket\n");
    return WIFEXITED(how) && WEXITSTATUS(how) == 1 ? 77 : 1;
  }

  static uint8_t frame[4096], got[4096];
  // Each size, alone. The first may come before the program has filled its ring, so it is sent until it is answered.
  uint32_t name = 0, sent = 0;
  for (int tries = 0;; tries++) {
    NEED(tries < 100, "nothing comes back");
    NEED(send(s, frame, make(frame, name, 60), 0) == 60, "%s", strerror(errno));
    if (receive(s, got, 100) == 60) break;
  }
  while (receive(s, got, 100) > 0) {}
  for (uint32_t len = 14; len <= LONGEST; len++) {
    make(frame, ++name, len);
    NEED(send(s, frame, len, 0) == len, "%s", strerror(errno));
    int n = receive(s, got, 2000);
    exchange(frame);
    NEED(n == (int)len && !memcmp(got, frame, len), "%u bytes went, %d came back", len, n);
  }
  printf("each size from 14 to %u came back whole\n", LONGEST);
  for (uint32_t len = LONGEST + 1; len <= 3000; len += 100) {
    NEED(send(s, frame, make(frame, ++name, len), 0) == len, "%s", strerror(errno));
    NEED(receive(s, got, 5) < 0, "a frame of %u bytes came back", len);
  }
  printf("longer ones didn't, and hurt nothing\n");

  // Bursts of anything, until the program has sent as many back as it was told to.
  uint32_t first = ++name, whole = 0, tiny = 0, rounds = 0;
  int how;
  while (!waitpid(child, &how, WNOHANG)) {
    NEED(++rounds < 10000000, "the program doesn't end");
    NEED(name < MOST, "%u frames were sent, and the program hasn't sent %u back", sent, wanted);
    uint32_t before = whole + tiny;
    for (uint32_t n = next_random() % 200; n--;) {
      uint32_t len = 14 + next_random() % (next_random() % 8 ? 1501 : 3500);
      if (name < MOST && send(s, frame, make(frame, name, len), MSG_DONTWAIT) == (int)len) name++, sent++;
    }
    for (int n; (n = receive(s, got, 0)) > 0;) {
      if (n < 20) {
        tiny++;
        continue;
      }
      uint32_t of;
      memcpy(&of, got + 14, 4);
      NEED(of >= first && of < name, "nobody sent frame %u", of);
      NEED(!returned[of], "frame %u came back twice", of);
      returned[of] = 1, whole++;
      NEED(n == (got[18] << 8 | got[19]), "frame %u came back with %d bytes", of, n);
      make(frame, of, n);
      exchange(frame);
      NEED(!memcmp(got, frame, n), "frame %u was changed", of);
    }
    // On a busy machine the program may not run for a while, and Linux drops what we send meanwhile.
    if (whole + tiny == before) usleep(500);
  }
  NEED(WIFEXITED(how) && WEXITSTATUS(how) == 0, "the program ended with %x", how);
  NEED(fgets(line, sizeof line, said), "the program said nothing");
  printf("in bursts: %u sent, %u came back whole, and %u of less than 20 bytes; the program: %s", sent, whole, tiny, line);
  return 0;
}
