// SPDX-License-Identifier: MIT

// Linux's side of timing.py: what it takes for another program to talk to ADDRESS through Linux's sockets.
// Usage: timing round|udp|window|to|from ADDRESS PORT COUNT
// round, udp: COUNT times 64 bytes there and back over TCP or UDP, one after the other: the median and the 99th percentile.
// window: COUNT datagrams of 64 bytes there and back, with up to 32 on the way: how many a second.
// to, from: COUNT bytes one way over TCP. From port 80 they are asked for by HTTP.

#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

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

int main(int count, char **words) {
  if (count != 5) return 2;
  const char *what = words[1];
  int is_udp = !strcmp(what, "udp") || !strcmp(what, "window"), port = atoi(words[3]), one = 1;
  long most = atol(words[4]), done = 0;
  struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, words[2], &to.sin_addr);
  int s = socket(AF_INET, is_udp ? SOCK_DGRAM : SOCK_STREAM, 0);
  need(!connect(s, (void *)&to, sizeof to), "connect");
  if (!is_udp) setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  struct timeval patience = {.tv_sec = 5};
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);
  static char data[1 << 20];
  if (!strcmp(what, "round") || !strcmp(what, "udp")) {
    double *times = malloc(most * sizeof *times);
    for (; done < most; done++) {
      double start = now();
      need(send(s, data, 64, 0) == 64, "send");
      for (int got = 0; got < 64;) {
        int n = recv(s, data, 64 - got, 0);
        need(n > 0, "recv");
        got += n;
      }
      times[done] = now() - start;
    }
    qsort(times, most, sizeof *times, order);
    printf("%.1f %.1f\n", times[most / 2], times[most * 99 / 100]);
    return 0;
  }
  double start = now();
  if (!strcmp(what, "window")) {
    long sent = 0;
    struct pollfd wait = {.fd = s, .events = POLLIN};
    while (done < most) {
      while (sent - done < 32) need(send(s, data, 64, 0) == 64, "send"), sent++;
      if (poll(&wait, 1, 100) == 0) sent = done;  // Some were lost.
      while (recv(s, data, sizeof data, MSG_DONTWAIT) > 0) done++;
    }
    printf("%.0f\n", most / (now() - start) * 1e6);
  } else if (!strcmp(what, "to")) {
    while (done < most) {
      ssize_t n = send(s, data, sizeof data, 0);
      need(n > 0, "send");
      done += n;
    }
    shutdown(s, SHUT_WR);
    need(recv(s, data, 1, 0) == 0, "the end");
    printf("%.2f\n", done * 8 / (now() - start) / 1e3);
  } else {
    if (port == 80) dprintf(s, "GET /%ld HTTP/1.0\r\n\r\n", most);
    while (done < most) {
      ssize_t n = recv(s, data, sizeof data, 0);
      need(n > 0, "recv");
      done += n;
    }
    printf("%.2f\n", done * 8 / (now() - start) / 1e3);
  }
  return 0;
}
