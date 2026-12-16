/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *****************************************************************************/

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/transport/backend/transport_backend.h"

template <size_t N>
struct alignas(64) BenchPod {
  uint64_t send_ns;
  uint64_t seq;
  uint8_t data[N];
};

using BenchPod4K = BenchPod<4096>;
using BenchPod64K = BenchPod<65536>;
using BenchPod1M = BenchPod<1048576>;

CYBER_DEFINE_POD_MESSAGE(BenchPod4K, 1)
CYBER_DEFINE_POD_MESSAGE(BenchPod64K, 1)
CYBER_DEFINE_POD_MESSAGE(BenchPod1M, 1)

namespace {

using apollo::cyber::Reader;
using apollo::cyber::Writer;
using apollo::cyber::kPodView;
using apollo::cyber::proto::Chatter;
using apollo::cyber::proto::RoleAttributes;

uint64_t NowNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

RoleAttributes MakeAttr(const std::string& node, const std::string& ch) {
  RoleAttributes attr;
  attr.set_node_name(node);
  attr.set_channel_name(ch);
  attr.set_channel_id(apollo::cyber::common::GlobalData::RegisterChannel(ch));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

struct Stats {
  double p50_us = 0.0;
  double p99_us = 0.0;
  double mean_us = 0.0;
  int received = 0;
  uint64_t checksum = 0;
};

Stats Summarize(std::vector<double> samples, int received, uint64_t checksum) {
  Stats s;
  s.received = received;
  s.checksum = checksum;
  if (samples.empty()) return s;
  std::sort(samples.begin(), samples.end());
  double sum = 0.0;
  for (double v : samples) sum += v;
  s.p50_us = samples[samples.size() / 2];
  s.p99_us = samples[(samples.size() * 99) / 100];
  s.mean_us = sum / static_cast<double>(samples.size());
  return s;
}

bool WaitForCount(const std::atomic<int>& counter, int target,
                  std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (counter.load(std::memory_order_acquire) < target) {
    if (std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    std::this_thread::yield();
  }
  return true;
}

template <typename PodT>
Stats RunPodBench(const std::string& ch, int warmup, int iters) {
  const int total = warmup + iters;
  std::vector<double> lat(static_cast<size_t>(iters), 0.0);
  std::atomic<int> rx_idx{0};
  std::atomic<uint64_t> checksum{0};

  auto reader = std::make_shared<Reader<PodT>>(
      MakeAttr("bench_pod_sub", ch), kPodView, [&](const PodT& view) {
        // Touch payload boundaries BEFORE stopping timer for fair comparison.
        const uint64_t cs = static_cast<uint64_t>(view.data[0]) +
                            static_cast<uint64_t>(view.data[sizeof(view.data) - 1]);
        const uint64_t now = NowNs();
        checksum.fetch_add(cs, std::memory_order_relaxed);
        const int idx = rx_idx.fetch_add(1, std::memory_order_acq_rel);
        if (idx >= warmup && idx < total) {
          lat[static_cast<size_t>(idx - warmup)] =
              static_cast<double>(now - view.send_ns) / 1000.0;
        }
      });
  if (!reader->Init()) return {};

  auto writer = std::make_shared<Writer<PodT>>(MakeAttr("bench_pod_pub", ch));
  if (!writer->Init()) {
    reader->Shutdown();
    return {};
  }

  int completed = 0;
  for (int i = 0; i < total; ++i) {
    const int target = i + 1;
    // Start timer BEFORE LoanPod() so SHM loan + header init + publish +
    // receive + payload touch are all measured end-to-end.
    const uint64_t t0 = NowNs();
    auto loan = writer->LoanPod();
    if (!loan.valid()) {
      std::cerr << "POD LoanPod failed at iter " << i << "\n";
      break;
    }
    loan->seq = static_cast<uint64_t>(i);
    loan->data[0] = static_cast<uint8_t>(i & 0xFF);
    loan->data[sizeof(loan->data) - 1] = static_cast<uint8_t>((i + 1) & 0xFF);
    loan->send_ns = t0;
    if (!writer->WriteLoaned(std::move(loan))) {
      std::cerr << "POD WriteLoaned failed at iter " << i << "\n";
      break;
    }
    if (!WaitForCount(rx_idx, target, std::chrono::milliseconds(5000))) {
      std::cerr << "POD receive timeout at iter " << i << "\n";
      break;
    }
    if (i >= warmup) ++completed;
  }
  writer->Shutdown();
  reader->Shutdown();
  lat.resize(static_cast<size_t>(completed));
  return Summarize(std::move(lat), completed,
                   checksum.load(std::memory_order_acquire));
}

Stats RunProtobufBench(const std::string& ch, size_t payload_bytes, int warmup,
                       int iters) {
  const int total = warmup + iters;
  std::vector<double> lat(static_cast<size_t>(iters), 0.0);
  std::atomic<int> rx_idx{0};
  std::atomic<uint64_t> checksum{0};

  auto reader = std::make_shared<Reader<Chatter>>(
      MakeAttr("bench_pb_sub", ch),
      [&](const std::shared_ptr<Chatter>& msg) {
        uint64_t cs = 0;
        if (msg && !msg->content().empty()) {
          cs = static_cast<uint8_t>(msg->content().front()) +
               static_cast<uint8_t>(msg->content().back());
        }
        const uint64_t now = NowNs();
        checksum.fetch_add(cs, std::memory_order_relaxed);
        const int idx = rx_idx.fetch_add(1, std::memory_order_acq_rel);
        if (idx >= warmup && idx < total) {
          lat[static_cast<size_t>(idx - warmup)] =
              static_cast<double>(now - msg->timestamp()) / 1000.0;
        }
      });
  if (!reader->Init()) return {};

  auto writer = std::make_shared<Writer<Chatter>>(MakeAttr("bench_pb_pub", ch));
  if (!writer->Init()) {
    reader->Shutdown();
    return {};
  }

  Chatter msg;
  msg.set_content(std::string(payload_bytes, 'A'));

  int completed = 0;
  for (int i = 0; i < total; ++i) {
    const int target = i + 1;
    msg.set_seq(static_cast<uint64_t>(i));
    (*msg.mutable_content())[0] = static_cast<char>(i & 0x7F);
    msg.set_timestamp(NowNs());
    if (!writer->Write(msg)) {
      std::cerr << "Protobuf Write failed at iter " << i << "\n";
      break;
    }
    if (!WaitForCount(rx_idx, target, std::chrono::milliseconds(5000))) {
      std::cerr << "Protobuf receive timeout at iter " << i << "\n";
      break;
    }
    if (i >= warmup) ++completed;
  }
  writer->Shutdown();
  reader->Shutdown();
  lat.resize(static_cast<size_t>(completed));
  return Summarize(std::move(lat), completed,
                   checksum.load(std::memory_order_acquire));
}

bool ParsePositiveInt(const char* s, int* out) {
  if (s == nullptr || *s == '\0') return false;
  int val = 0;
  const char* end = s + std::strlen(s);
  auto res = std::from_chars(s, end, val);
  if (res.ec != std::errc{} || res.ptr != end || val < 10) {
    return false;
  }
  *out = val;
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  std::string plugin_path;
  int iters = 300;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--plugin") {
      if (i + 1 >= argc) {
        std::cerr << "Missing value for --plugin\n";
        return 1;
      }
      plugin_path = argv[++i];
    } else if (arg == "--iters") {
      if (i + 1 >= argc || !ParsePositiveInt(argv[++i], &iters)) {
        std::cerr << "Invalid value for --iters (must be integer >= 10)\n";
        return 1;
      }
    } else {
      std::cerr << "Unknown argument: " << arg << "\n";
      return 1;
    }
  }
  if (plugin_path.empty()) {
    std::cerr << "Usage: pod_vs_protobuf_bench --plugin "
                 "<libcyber_transport_iceoryx2.so> [--iters 300]\n";
    return 1;
  }

  auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
  std::string name;
  if (!reg->LoadPlugin(plugin_path, &name)) {
    std::cerr << "Failed to load plugin: " << plugin_path << "\n";
    return 2;
  }
  auto iox = reg->GetBackend("iceoryx2");
  if (!iox || !iox->Init("shm_hint=1100000;buffer_size=32;wait_ms=1;spin_us=200")) {
    std::cerr << "Failed to init iceoryx2 backend\n";
    return 3;
  }
  apollo::cyber::transport::HybridTransportRouter::Global()->AddRoute(
      "/bench/", "iceoryx2");

  const std::string pid_tag = std::to_string(static_cast<long>(getpid()));
  constexpr int kWarmup = 20;

  std::cout << std::fixed << std::setprecision(2);
  std::cout << "=== End-to-End Zero-Deserialize POD (Loan+Init+Write+Rx) vs "
               "Protobuf on iceoryx2 SHM (warmup="
            << kWarmup << ", iters=" << iters << ") ===\n";

  auto print_row = [](const char* label, const Stats& pod, const Stats& pb) {
    const double speedup =
        pb.p50_us > 0.0 ? (pb.p50_us / std::max(0.01, pod.p50_us)) : 0.0;
    std::cout << label << " | POD P50=" << pod.p50_us << " us (P99=" << pod.p99_us
              << " us, n=" << pod.received << ", cs=" << pod.checksum
              << ") | Protobuf P50=" << pb.p50_us << " us (P99=" << pb.p99_us
              << " us, n=" << pb.received << ", cs=" << pb.checksum
              << ") | Speedup=" << speedup << "x\n";
  };

  print_row("4 KB  ",
            RunPodBench<BenchPod4K>("/bench/pod4k_" + pid_tag, kWarmup, iters),
            RunProtobufBench("/bench/pb4k_" + pid_tag, 4096, kWarmup, iters));
  print_row(
      "64 KB ",
      RunPodBench<BenchPod64K>("/bench/pod64k_" + pid_tag, kWarmup, iters),
      RunProtobufBench("/bench/pb64k_" + pid_tag, 65536, kWarmup, iters));
  const int iters_1m = std::max(10, iters / 3);
  print_row(
      "1 MiB ",
      RunPodBench<BenchPod1M>("/bench/pod1m_" + pid_tag, 10, iters_1m),
      RunProtobufBench("/bench/pb1m_" + pid_tag, 1048576, 10, iters_1m));

  reg->UnloadAllPlugins();
  return 0;
}
