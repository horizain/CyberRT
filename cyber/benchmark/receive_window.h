// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#include <algorithm>
#include <cstdint>

namespace apollo::cyber::benchmark {

// Bound each part of the receiver lifetime. A successful ACK near the
// handshake deadline must still leave time for the first scheduled release.
// Repeated ACKs cannot keep a stalled benchmark alive indefinitely.
struct ReceiveWindow {
  static constexpr int64_t kGraceNs = 2'000'000'000;
  int64_t end_ns;
  bool acknowledged = false;
  bool started = false;

  void OnAck(int64_t now_ns) {
    if (acknowledged || started) return;
    acknowledged = true;
    end_ns = std::max(end_ns, now_ns + kGraceNs);
  }

  void OnData(int64_t now_ns, int64_t duration_ns) {
    if (started) return;
    started = true;
    end_ns = now_ns + duration_ns + kGraceNs;
  }
};

}  // namespace apollo::cyber::benchmark
