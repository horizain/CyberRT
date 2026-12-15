/******************************************************************************
 * Copyright 2026 CyberRT V11 Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *****************************************************************************/

#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdint>
#include <cmath>
#include <limits>
#include <string>

namespace apollo {
namespace cyber {
namespace statistics {

template <typename T>
class AtomicAdder {
 public:
  explicit AtomicAdder(std::string name = "") : name_(std::move(name)) {}

  AtomicAdder& operator<<(T delta) {
    value_.fetch_add(delta, std::memory_order_relaxed);
    return *this;
  }

  T get_value() const { return value_.load(std::memory_order_relaxed); }
  void reset() { value_.store(T{}, std::memory_order_relaxed); }
  const std::string& name() const { return name_; }

 private:
  std::string name_;
  std::atomic<T> value_{0};
};

template <typename T>
class AtomicStatus {
 public:
  explicit AtomicStatus(std::string name = "", T init = T{})
      : name_(std::move(name)), value_(init) {}

  void set_value(T val) { value_.store(val, std::memory_order_relaxed); }
  T get_value() const { return value_.load(std::memory_order_relaxed); }
  const std::string& name() const { return name_; }

 private:
  std::string name_;
  std::atomic<T> value_{};
};

// Lock-free sub-bucketed logarithmic HDR histogram (2-bit sub-buckets -> <=12.5%
// relative error, zero heap allocation, O(1) hot-path recording).
class BuiltinLatencyRecorder {
 public:
  static constexpr uint32_t kSubBucketBits = 3;  // 8 linear sub-buckets per 2x
  static constexpr uint32_t kSubBuckets = 1u << kSubBucketBits;
  static constexpr uint32_t kMaxExponent = 32;  // covers up to ~4.29e9 us
  static constexpr size_t kTotalBuckets =
      kSubBuckets * (kMaxExponent + 1);  // 264 atomic uint64_t (~2.1 KB)

  BuiltinLatencyRecorder(std::string prefix = "", std::string name = "",
                         int64_t /*window_size*/ = 0)
      : name_(name.empty() ? std::move(prefix)
                           : std::move(prefix) + "_" + std::move(name)) {
    for (auto& b : buckets_) {
      b.store(0, std::memory_order_relaxed);
    }
  }

  BuiltinLatencyRecorder& operator<<(int64_t latency_us) {
    if (latency_us < 0) return *this;
    const uint64_t val = static_cast<uint64_t>(latency_us);
    uint64_t cur_max = max_.load(std::memory_order_relaxed);
    while (val > cur_max &&
           !max_.compare_exchange_weak(cur_max, val,
                                       std::memory_order_relaxed)) {
    }
    uint64_t cur_min = min_.load(std::memory_order_relaxed);
    while (val < cur_min &&
           !min_.compare_exchange_weak(cur_min, val,
                                       std::memory_order_relaxed)) {
    }
    const size_t idx = ValueToBucket(val);
    buckets_[idx].fetch_add(1, std::memory_order_release);
    count_.fetch_add(1, std::memory_order_release);
    sum_.fetch_add(val, std::memory_order_relaxed);
    return *this;
  }

  uint64_t count() const { return count_.load(std::memory_order_relaxed); }

  uint64_t max_latency() const { return max_.load(std::memory_order_relaxed); }

  uint64_t min_latency() const {
    uint64_t m = min_.load(std::memory_order_relaxed);
    return m == std::numeric_limits<uint64_t>::max() ? 0 : m;
  }

  double avg_latency() const {
    uint64_t c = count();
    return c == 0 ? 0.0
                  : static_cast<double>(sum_.load(std::memory_order_relaxed)) /
                        static_cast<double>(c);
  }

  // ratio in [0.0, 1.0], e.g. 0.50, 0.99, 0.999
  uint64_t latency_percentile(double ratio) const {
    std::array<uint64_t, kTotalBuckets> snap{};
    uint64_t total = 0;
    for (size_t i = 0; i < kTotalBuckets; ++i) {
      snap[i] = buckets_[i].load(std::memory_order_acquire);
      total += snap[i];
    }
    if (total == 0) return 0;
    const double clamped = std::clamp(ratio, 0.0, 1.0);
    const uint64_t target = std::max<uint64_t>(
        1, static_cast<uint64_t>(std::ceil(clamped * static_cast<double>(total))));
    uint64_t acc = 0;
    for (size_t i = 0; i < kTotalBuckets; ++i) {
      acc += snap[i];
      if (acc >= target) {
        return BucketUpperBound(i);
      }
    }
    return BucketUpperBound(kTotalBuckets - 1);
  }

  void reset() {
    for (auto& b : buckets_) {
      b.store(0, std::memory_order_relaxed);
    }
    count_.store(0, std::memory_order_relaxed);
    sum_.store(0, std::memory_order_relaxed);
    max_.store(0, std::memory_order_relaxed);
    min_.store(std::numeric_limits<uint64_t>::max(), std::memory_order_relaxed);
  }

  const std::string& name() const { return name_; }

 private:
  static size_t ValueToBucket(uint64_t val) {
    if (val < kSubBuckets) {
      return static_cast<size_t>(val);
    }
    const unsigned msb = 63u - static_cast<unsigned>(std::countl_zero(val));
    const unsigned exp = msb - kSubBucketBits + 1;
    if (exp > kMaxExponent) {
      return kTotalBuckets - 1;
    }
    const uint64_t sub = (val >> (msb - kSubBucketBits)) & (kSubBuckets - 1);
    return static_cast<size_t>(exp) * kSubBuckets + static_cast<size_t>(sub);
  }

  static uint64_t BucketUpperBound(size_t idx) {
    if (idx < kSubBuckets) {
      return static_cast<uint64_t>(idx);
    }
    const size_t exp = idx / kSubBuckets;
    const size_t sub = idx % kSubBuckets;
    const uint64_t base = uint64_t{1} << (exp + kSubBucketBits - 1);
    const uint64_t step = uint64_t{1} << (exp - 1);
    return base + (sub + 1) * step - 1;
  }

  std::string name_;
  std::array<std::atomic<uint64_t>, kTotalBuckets> buckets_;
  std::atomic<uint64_t> count_{0};
  std::atomic<uint64_t> sum_{0};
  std::atomic<uint64_t> max_{0};
  std::atomic<uint64_t> min_{std::numeric_limits<uint64_t>::max()};
};

}  // namespace statistics
}  // namespace cyber
}  // namespace apollo
