// SPDX-License-Identifier: Apache-2.0
// Linux clock diagnostic peer. Both ends must use little-endian 64-bit Linux.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "cyber/time/time_sync.h"

using namespace apollo::cyber;
static int64_t ns(timespec ts) {
  return int64_t(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}
static int64_t raw() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
  return ns(ts);
}
static int64_t wall() { return Time::Now().ToNanosecond(); }

int main(int argc, char** argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: %s bind_ipv4 peer_ipv4 port\n", argv[0]);
    return 2;
  }
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  int port = atoi(argv[3]), on = 1;
  sockaddr_in addr{}, peer{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  in_addr host{};
  if (port <= 0 || port > 65535 ||
      inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1 ||
      inet_pton(AF_INET, argv[2], &host) != 1 ||
      bind(fd, (sockaddr*)&addr, sizeof(addr)) ||
      setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof(on)))
    return 2;
  for (;;) {
    int64_t v[13]{};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(timespec))]{};
    iovec io{v, sizeof(v)};
    msghdr msg{};
    msg.msg_name = &peer;
    msg.msg_namelen = sizeof(peer);
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    auto n = recvmsg(fd, &msg, 0);
    int64_t t2 = wall();
    auto r = raw();
    if (n < 0) return 3;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || n != 16 ||
        peer.sin_addr.s_addr != host.s_addr || v[0] != 0x4354535041495231LL)
      continue;
    timespec rx{};
    for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c))
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS)
        memcpy(&rx, CMSG_DATA(c), sizeof(rx));
    v[2] = ns(rx);
    v[3] = t2;
    v[4] = r;
    Time t;
    TimeSyncStatus st;
    v[5] = TimeSync::TrySyncedNow(&t, &st);
    v[6] = t.ToNanosecond();
    v[7] = wall();
    v[8] = st.offset_ns;
    v[9] = v[5] ? int64_t(st.uncertainty_ns) : -1;
    v[10] = st.source_age_ns;
    v[11] = raw();
    v[12] = wall();
    sendto(fd, v, sizeof(v), 0, (sockaddr*)&peer, sizeof(peer));
  }
}
