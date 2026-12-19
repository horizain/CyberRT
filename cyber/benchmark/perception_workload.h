// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "cyber/benchmark/frame_ledger.h"

namespace apollo::cyber::benchmark {

// Example synthetic 8-bit grayscale workload. The caller owns the 40-byte
// Frame header and supplies the full frame address, even for unaligned loans.
// Use separate instances for TX and RX and serialize calls on each receiver.
class PerceptionWorkload {
 public:
  explicit PerceptionWorkload(size_t total_bytes) noexcept
      : bytes_(total_bytes) {}

  // Unsupported sizes are inert. Both paths use one 4 KiB stack tile and
  // no heap allocation.
  void Fill(void* data, uint64_t sequence) const noexcept {
    if (!data || !ValidSize()) return;
    auto* frame = static_cast<uint8_t*>(data);
    const auto tile = MakeTile(sequence);
    for (size_t pos = kHeaderBytes; pos < bytes_ - 1; pos += tile.size()) {
      const size_t count = std::min(tile.size(), bytes_ - 1 - pos);
      std::memcpy(frame + pos, tile.data(), count);
    }
    frame[bytes_ - 1] = 0x55;
  }

  bool CheckAndProcess(const void* data, size_t n, uint64_t sequence) noexcept {
    if (!data || n != bytes_ || !ValidSize()) return false;
    const auto* frame = static_cast<const uint8_t*>(data);
    if (frame[n - 1] != 0x55) return false;

    const auto tile = MakeTile(sequence);
    // Even 4 MiB of white pixels fits in uint32_t. Reduce the received
    // pixels while each checked tile is still hot in cache.
    uint32_t sum = 0;
    for (size_t pos = kHeaderBytes; pos < n - 1; pos += tile.size()) {
      const size_t count = std::min(tile.size(), n - 1 - pos);
      const auto* pixels = frame + pos;
      if (std::memcmp(pixels, tile.data(), count) != 0) return false;
      for (size_t i = 0; i < count; ++i) sum += pixels[i];
    }
    result_ = sum;
    return true;
  }

  enum class Observation { kIgnored, kInvalidPayload, kProcessed };

  // Only valid probes may open a measurement run. A corrupt data frame
  // still counts as delivered, but must not reuse the previous brightness.
  Observation Observe(FrameLedger& ledger, const void* data, size_t n,
                      int64_t now_ns, Frame& frame) noexcept {
    if (!data || n < sizeof(Frame)) {
      ledger.Observe(data, n, now_ns);
      return Observation::kIgnored;
    }
    std::memcpy(&frame, data, sizeof(frame));
    if (!frame.sequence && !CheckAndProcess(data, n, 0)) {
      return Observation::kInvalidPayload;
    }
    const auto before = ledger.received();
    ledger.Observe(data, n, now_ns);
    if (ledger.received() == before) return Observation::kIgnored;
    return CheckAndProcess(data, n, frame.sequence) ? Observation::kProcessed
                                                    : Observation::kInvalidPayload;
  }

  // Exact brightness sum of the last valid image (initially zero).
  // Divide by total_bytes - 41 for the mean. Failed frames leave it intact.
  uint64_t result() const noexcept { return result_; }

 private:
  static constexpr size_t kHeaderBytes = 40;
  static constexpr size_t kSide = 64;
  using Tile = std::array<uint8_t, kSide * kSide>;

  bool ValidSize() const noexcept {
    return bytes_ >= 4096 && bytes_ <= 4 * 1024 * 1024;
  }

  static Tile MakeTile(uint64_t sequence) noexcept {
    // One 64x64 diagonal ramp, repeated to the end of the image. The odd
    // multiplier spreads increments over the rows and is invertible modulo
    // 2^64. Even the smallest image contains all eight phase bytes.
    const uint64_t phases = sequence * 0x0101010101010101ULL;
    Tile tile;
    for (size_t y = 0; y < kSide; ++y) {
      const auto phase = static_cast<uint8_t>(phases >> (8 * (y % 8)));
      for (size_t x = 0; x < kSide; ++x) {
        tile[y * kSide + x] = static_cast<uint8_t>(x + y + phase);
      }
    }
    return tile;
  }

  size_t bytes_;
  uint64_t result_ = 0;
};

}  // namespace apollo::cyber::benchmark
