/******************************************************************************
 * Copyright 2026 CyberRT V11 Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *****************************************************************************/

#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <numeric>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "cyber/cyber.h"
#include "cyber/transport/shm/notifier_factory.h"
#include "cyber/transport/shm/readable_info.h"
#include "cyber/transport/shm/segment_factory.h"

namespace {

uint64_t MonotonicNowNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

double GetRssMb() {
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line)) {
    if (line.rfind("VmRSS:", 0) == 0) {
      std::istringstream iss(line.substr(6));
      uint64_t kb = 0;
      iss >> kb;
      return static_cast<double>(kb) / 1024.0;
    }
  }
  return 0.0;
}

}  // namespace

int main(int argc, char** argv) {
  int count = 200;
  size_t payload_bytes = 65536;
  bool allow_partial = false;
  struct Sample {
    uint64_t sequence;
    uint64_t send_ns;
  };

  auto number = [](const std::string& arg, auto* dest) {
    const auto* end = arg.data() + arg.size();
    const auto res = std::from_chars(arg.data(), end, *dest);
    return res.ec == std::errc() && res.ptr == end;
  };
  for (int i = 1; i < argc; ++i) {
    const std::string arg(argv[i]);
    if (arg == "--allow-partial") {
      allow_partial = true;
      continue;
    }
    if (++i >= argc) return 2;
    if (arg == "--count" && number(argv[i], &count)) continue;
    if (arg == "--bytes" && number(argv[i], &payload_bytes)) continue;
    if (arg == "--mode" && std::string(argv[i]) == "shm") continue;
    std::cerr << "Unknown argument or invalid value: " << arg << "\n";
    return 2;
  }
  if (count <= 0 || count > 10000000 || payload_bytes < sizeof(Sample) ||
      payload_bytes > 32 * 1024 * 1024) {
    std::cerr << "Expected 1..10000000 messages and 16..33554432 bytes\n";
    return 2;
  }
  namespace transport = apollo::cyber::transport;
  std::vector<uint64_t> latency;
  latency.reserve(count);
  std::atomic<int> received{0};
  std::atomic<int> warmed{0};
  std::atomic<bool> stop{false};
  int duplicates = 0, out_of_order = 0, invalid = 0;
  std::vector<bool> seen(count, false);
  uint64_t highest = 0;

  const uint64_t channel_id = apollo::cyber::common::Hash(
      "/cyber/v11/bench/shm/" + std::to_string(getpid()) + "/" +
      std::to_string(MonotonicNowNs()));
  auto segment = transport::SegmentFactory::CreateSegment(channel_id);
  auto notifier = transport::NotifierFactory::CreateNotifier();
  if (!segment || !notifier) return 1;
  std::thread reader([&]() {
    transport::ReadableInfo info;
    while (!stop.load()) {
      if (!notifier->Listen(10, &info) || info.channel_id() != channel_id)
        continue;
      transport::ReadableBlock rb;
      rb.index = info.block_index();
      rb.expected_generation = info.block_generation();
      if (!segment->AcquireBlockToRead(&rb)) {
        ++invalid;
        continue;
      }
      Sample sample{};
      const bool valid_size =
          rb.capacity >= payload_bytes && rb.block->msg_size() == payload_bytes;
      if (valid_size) std::memcpy(&sample, rb.buf, sizeof(sample));
      const auto now = MonotonicNowNs();
      segment->ReleaseReadBlock(rb);
      if (!valid_size || !sample.send_ns || sample.send_ns > now ||
          sample.sequence > seen.size()) {
        ++invalid;
      } else if (sample.sequence == 0) {
        ++warmed;
      } else if (seen[sample.sequence - 1]) {
        ++duplicates;
      } else {
        seen[sample.sequence - 1] = true;
        if (sample.sequence < highest) ++out_of_order;
        highest = std::max(highest, sample.sequence);
        latency.push_back(now - sample.send_ns);
        ++received;
      }
    }
  });

  std::string payload(payload_bytes, 'x');
  int acquire_failed = 0, notify_failed = 0;
  auto send = [&](uint64_t sequence) {
    transport::WritableBlock wb;
    const Sample sample{sequence, MonotonicNowNs()};
    if (!segment->TryAcquireBlockToWrite(payload_bytes, &wb, 10000)) {
      ++acquire_failed;
      return false;
    }
    std::memcpy(payload.data(), &sample, sizeof(sample));
    std::memcpy(wb.buf, payload.data(), payload.size());
    wb.block->set_msg_size(payload.size());
    wb.block->set_msg_info_size(0);
    segment->ReleaseWrittenBlock(wb);
    transport::ReadableInfo info(0, wb.index, channel_id);
    info.set_block_generation(wb.generation);
    if (!notifier->Notify(info)) {
      ++notify_failed;
      return false;
    }
    return true;
  };

  // A distinct warm-up sequence avoids resetting a live reader's counters.
  constexpr int kWarmup = 20;
  const auto init_ns = MonotonicNowNs();
  for (int i = 0; i < kWarmup; ++i) {
    if (!send(0)) break;
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }
  while (warmed.load() < kWarmup &&
         MonotonicNowNs() - init_ns < 2'000'000'000ULL) {
    std::this_thread::sleep_for(std::chrono::microseconds(100));
  }
  const bool ready = warmed.load() == kWarmup;
  const auto start_ns = MonotonicNowNs();
  int sent = 0;
  if (ready) {
    for (int i = 1; i <= count; ++i) {
      if (send(i)) ++sent;
      std::this_thread::sleep_for(std::chrono::microseconds(500));
    }
    for (int wait = 0; wait < 200 && received.load() < sent; ++wait) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  }
  const uint64_t elapsed_ns = MonotonicNowNs() - start_ns;
  stop.store(true);
  reader.join();

  const int rx = received.load();
  // Use measured values, not the inclusive upper edges of histogram bins.
  std::sort(latency.begin(), latency.end());
  auto percentile = [&](double fraction) -> nlohmann::json {
    if (latency.empty()) return nullptr;
    const auto rank = static_cast<size_t>(std::ceil(fraction * rx));
    return latency.at(std::max<size_t>(1, rank) - 1) / 1000.0;
  };
  const auto sum = std::accumulate(latency.begin(), latency.end(), 0.0);
  const nlohmann::json report{
      {"mode", "shm"},
      {"payload_bytes", payload_bytes},
      {"ready", ready},
      {"warmup_received", warmed.load()},
      {"prepare_us", (start_ns - init_ns) / 1000.0},
      {"expected", count},
      {"sent", sent},
      {"received", rx},
      {"missing", count - rx},
      {"acquire_failed", acquire_failed},
      {"notify_failed", notify_failed},
      {"duplicates", duplicates},
      {"out_of_order", out_of_order},
      {"invalid", invalid},
      {"elapsed_ms", elapsed_ns / 1e6},
      {"latency_us",
       {{"min", percentile(0.0)},
        {"avg", rx ? nlohmann::json(sum / rx / 1000.0) : nlohmann::json(nullptr)},
        {"p50", percentile(0.50)},
        {"p99", percentile(0.99)},
        {"p999", percentile(0.999)},
        {"max", percentile(1.0)}}},
      {"rss_mb", GetRssMb()}};
  std::cout << report.dump(2) << std::endl;
  return ready && sent == count && rx > 0 && (allow_partial || rx == count) &&
                 !acquire_failed && !notify_failed && !duplicates &&
                 !out_of_order && !invalid
             ? 0
             : 1;
}
