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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include "cyber/cyber.h"
#include "cyber/examples/proto/examples.pb.h"
#include "cyber/statistics/metrics.h"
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
  std::string mode = "shm";

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--count" && i + 1 < argc) {
      count = std::stoi(argv[++i]);
    } else if (arg == "--bytes" && i + 1 < argc) {
      payload_bytes = static_cast<size_t>(std::stoull(argv[++i]));
    } else if (arg == "--mode" && i + 1 < argc) {
      mode = argv[++i];
    }
  }

  apollo::cyber::statistics::BuiltinLatencyRecorder latency("bench", mode);
  std::atomic<int> received{0};
  std::atomic<bool> stop{false};

  const uint64_t channel_id =
      apollo::cyber::common::Hash("/cyber/v11/bench/" + mode);
  auto segment = apollo::cyber::transport::SegmentFactory::CreateSegment(channel_id);
  auto notifier = apollo::cyber::transport::NotifierFactory::CreateNotifier();

  std::thread reader_thread([&]() {
    apollo::cyber::transport::ReadableInfo info;
    while (!stop.load(std::memory_order_acquire)) {
      if (!notifier->Listen(10, &info)) {
        continue;
      }
      if (info.channel_id() != channel_id) {
        continue;
      }
      apollo::cyber::transport::ReadableBlock rb;
      rb.index = info.block_index();
      if (segment->AcquireBlockToRead(&rb)) {
        if (rb.block->msg_size() >= sizeof(uint64_t)) {
          uint64_t send_ns = 0;
          std::memcpy(&send_ns, rb.buf, sizeof(uint64_t));
          uint64_t now_ns = MonotonicNowNs();
          if (now_ns >= send_ns) {
            latency << static_cast<int64_t>((now_ns - send_ns) / 1000ULL);
          }
          received.fetch_add(1, std::memory_order_release);
        }
        segment->ReleaseReadBlock(rb);
      }
    }
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(50));

  std::string payload(std::max<size_t>(payload_bytes, sizeof(uint64_t)), 'x');
  // Warmup 20 frames
  for (int w = 0; w < 20; ++w) {
    apollo::cyber::transport::WritableBlock wb;
    if (segment->AcquireBlockToWrite(payload.size(), &wb)) {
      uint64_t now_ns = MonotonicNowNs();
      std::memcpy(wb.buf, &now_ns, sizeof(uint64_t));
      wb.block->set_msg_size(payload.size());
      wb.block->set_msg_info_size(0);
      segment->ReleaseWrittenBlock(wb);
      notifier->Notify(apollo::cyber::transport::ReadableInfo(0, wb.index, channel_id));
    }
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  latency.reset();
  received.store(0, std::memory_order_release);
  int actual_sent = 0;
  const uint64_t start_ns = MonotonicNowNs();
  for (int i = 0; i < count; ++i) {
    apollo::cyber::transport::WritableBlock wb;
    if (segment->AcquireBlockToWrite(payload.size(), &wb)) {
      uint64_t now_ns = MonotonicNowNs();
      std::memcpy(payload.data(), &now_ns, sizeof(uint64_t));
      std::memcpy(wb.buf, payload.data(), payload.size());
      wb.block->set_msg_size(payload.size());
      wb.block->set_msg_info_size(0);
      segment->ReleaseWrittenBlock(wb);

      apollo::cyber::transport::ReadableInfo info(0, wb.index, channel_id);
      notifier->Notify(info);
      ++actual_sent;
    }
    std::this_thread::sleep_for(std::chrono::microseconds(500));
  }

  for (int wait = 0; wait < 200 && received.load() < count; ++wait) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  const uint64_t elapsed_ns = MonotonicNowNs() - start_ns;
  stop.store(true, std::memory_order_release);
  reader_thread.join();

  const double rss_mb = GetRssMb();
  std::cout << "{\n"
            << "  \"mode\": \"" << mode << "\",\n"
            << "  \"payload_bytes\": " << payload_bytes << ",\n"
            << "  \"sent\": " << actual_sent << ",\n"
            << "  \"received\": " << received.load() << ",\n"
            << "  \"elapsed_ms\": " << (static_cast<double>(elapsed_ns) / 1e6) << ",\n"
            << "  \"latency_us\": {\n"
            << "    \"min\": " << latency.min_latency() << ",\n"
            << "    \"avg\": " << latency.avg_latency() << ",\n"
            << "    \"p50\": " << latency.latency_percentile(0.50) << ",\n"
            << "    \"p99\": " << latency.latency_percentile(0.99) << ",\n"
            << "    \"p999\": " << latency.latency_percentile(0.999) << ",\n"
            << "    \"max\": " << latency.max_latency() << "\n"
            << "  },\n"
            << "  \"rss_mb\": " << rss_mb << "\n"
            << "}\n";
  return received.load() > 0 ? 0 : 1;
}
