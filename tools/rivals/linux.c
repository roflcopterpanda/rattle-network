// SPDX-License-Identifier: MIT

// Linux's sockets for path.py: a server, and the client that times any server.
// linux serve busy|idle ADDRESS: port 7 echoes TCP and UDP, 9 takes bytes, and 19 sends them until the client closes. Each has a
// process of its own, which is the least work for Linux: it needs no epoll.
// linux round|udp|window|to|from busy|idle ADDRESS PORT COUNT
//   round, udp: COUNT times 64 bytes there and back, one after the other: the median and the 99th percentile in us.
//   window: COUNT datagrams of 64 bytes there and back, with up to 32 on their way: thousands a second.
//   to, from: COUNT bytes one way over TCP, in Gbit/s. From port 80 they are asked for by HTTP.
// busy asks the socket over and over, and idle sleeps until something comes.

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static char data[1 << 20];
static int flags;

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int order(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

static void need(int is_good, const char *what) {
  if (is_good) return;
  perror(what);
  exit(1);
}

static struct sockaddr_in address(const char *text, int port) {
  struct sockaddr_in it = {.sin_family = AF_INET, .sin_port = htons(port)};
  need(inet_pton(AF_INET, text, &it.sin_addr) == 1, text);
  return it;
}

// Receives something, or gives 0 at the end.
static ssize_t take(int s, void *into, size_t len) {
  for (;;) {
    ssize_t n = recv(s, into, len, flags);
    if (n >= 0) return n;
    if (errno == ECONNRESET) return 0;
    need(errno == EAGAIN && flags, "recv");
  }
}

static void serve(const char *own, int port) {
  int one = 1, listener = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in at = address(own, port);
  setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  need(!bind(listener, (void *)&at, sizeof at) && !listen(listener, 8), "listen");
  for (;;) {
    int s = accept(listener, NULL, NULL);
    need(s >= 0, "accept");
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    ssize_t n = 1;
    while (n > 0) {
      if (port != 19) n = take(s, data, port == 7 ? 65536 : sizeof data);
      if (port == 7 && n > 0) n = send(s, data, n, MSG_NOSIGNAL);
      if (port == 19) n = send(s, data, sizeof data, MSG_NOSIGNAL);
    }
    close(s);
  }
}

static void echo(const char *own) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in at = address(own, 7), from;
  need(!bind(s, (void *)&at, sizeof at), "bind");
  for (;;) {
    socklen_t len = sizeof from;
    ssize_t n = recvfrom(s, data, 65536, flags, (void *)&from, &len);
    if (n >= 0) sendto(s, data, n, 0, (void *)&from, len);
  }
}

int main(int count, char **words) {
  if (count < 4) return 2;
  const char *what = words[1];
  flags = strcmp(words[2], "busy") ? 0 : MSG_DONTWAIT;
  if (!strcmp(what, "serve")) {
    int ports[] = {9, 19, 0};
    for (int i = 0; i < 3; i++) {
      if (fork()) continue;
      prctl(PR_SET_PDEATHSIG, SIGKILL);
      if (ports[i]) serve(words[3], ports[i]);
      echo(words[3]);
    }
    serve(words[3], 7);
  }
  if (count != 6) return 2;
  int is_udp = !strcmp(what, "udp") || !strcmp(what, "window"), port = atoi(words[4]), one = 1;
  long most = atol(words[5]), done = 0;
  struct sockaddr_in to = address(words[3], port);
  int s = socket(AF_INET, is_udp ? SOCK_DGRAM : SOCK_STREAM, 0);
  need(!connect(s, (void *)&to, sizeof to), "connect");
  if (!is_udp) setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  struct timeval patience = {.tv_sec = 5};
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);
  if (!strcmp(what, "round") || !strcmp(what, "udp")) {
    double *times = malloc(most * sizeof *times);
    // The first ones aren't timed: they ask for hardware addresses, and find nothing in the caches.
    for (done = -most / 10; done < most; done++) {
      double start = now();
      need(send(s, data, 64, 0) == 64, "send");
      for (int got = 0; got < 64;) {
        int n = take(s, data, 64 - got);
        need(n > 0, "recv");
        got += n;
      }
      if (done >= 0) times[done] = now() - start;
    }
    qsort(times, most, sizeof *times, order);
    printf("%.2f %.2f\n", times[most / 2], times[most * 99 / 100]);
    return 0;
  }
  double start = now();
  if (!strcmp(what, "window")) {
    long sent = 0, lost = 0;
    double last = start;
    struct timeval soon = {.tv_usec = 100000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &soon, sizeof soon);
    while (done < most) {
      while (sent - lost - done < 32) need(send(s, data, 64, 0) == 64, "send"), sent++;
      if (recv(s, data, sizeof data, flags) > 0) {
        done++, last = now();
        while (recv(s, data, sizeof data, MSG_DONTWAIT) > 0) done++;
      } else if (now() - last > 1e5) {
        lost = sent - done, last = now();
      }
    }
    if (lost > most / 1000) fprintf(stderr, "%ld of %ld were lost\n", lost, sent);
    printf("%.1f\n", most / (now() - start) * 1e3);
  } else if (!strcmp(what, "to")) {
    while (done < most) {
      ssize_t n = send(s, data, sizeof data, 0);
      need(n > 0, "send");
      done += n;
    }
    shutdown(s, SHUT_WR);
    need(take(s, data, 1) == 0, "the end");
    printf("%.2f\n", done * 8 / (now() - start) / 1e3);
  } else {
    if (port == 80) dprintf(s, "GET /%ld HTTP/1.0\r\n\r\n", most);
    while (done < most) {
      ssize_t n = take(s, data, sizeof data);
      need(n > 0, "recv");
      done += n;
    }
    printf("%.2f\n", done * 8 / (now() - start) / 1e3);
  }
  return 0;
}
