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

#include <atomic>
#include <cstdint>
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

class BuiltinLatencyRecorder {
 public:
  BuiltinLatencyRecorder(std::string prefix, std::string name,
                         int64_t /*window_size*/ = 0)
      : name_(std::move(prefix) + "_" + std::move(name)) {}

  BuiltinLatencyRecorder& operator<<(int64_t latency_us) {
    if (latency_us < 0) return *this;
    count_.fetch_add(1, std::memory_order_relaxed);
    sum_.fetch_add(static_cast<uint64_t>(latency_us), std::memory_order_relaxed);
    uint64_t cur = max_.load(std::memory_order_relaxed);
    uint64_t val = static_cast<uint64_t>(latency_us);
    while (val > cur &&
           !max_.compare_exchange_weak(cur, val, std::memory_order_relaxed)) {
    }
    return *this;
  }

  uint64_t count() const { return count_.load(std::memory_order_relaxed); }
  uint64_t max_latency() const { return max_.load(std::memory_order_relaxed); }
  double avg_latency() const {
    uint64_t c = count();
    return c == 0 ? 0.0
                  : static_cast<double>(sum_.load(std::memory_order_relaxed)) /
                        static_cast<double>(c);
  }
  const std::string& name() const { return name_; }

 private:
  std::string name_;
  std::atomic<uint64_t> count_{0};
  std::atomic<uint64_t> sum_{0};
  std::atomic<uint64_t> max_{0};
};

}  // namespace statistics
}  // namespace cyber
}  // namespace apollo
