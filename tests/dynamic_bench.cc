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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <time.h>

#include "cyber/node/dynamic_bridge.h"
#include "cyber/node/dynamic_channel.h"
#include "cyber/transport/backend/transport_backend.h"
#include "examples/dynamic/scan.cyber.h"
#include "examples/dynamic/scan.pb.h"

namespace apollo {
namespace cyber {
namespace {

using D = dynexample::pod::Scan;
using Proto = dynexample::Scan;
using transport::ITransportBackend;
using transport::TransportBackendPtr;
using transport::TransportRegistry;
using transport::MessageInfo;

uint64_t NowNs() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

double PercentileUs(std::vector<uint64_t> values, double pct) {
  if (values.empty()) return 0.0;
  std::sort(values.begin(), values.end());
  size_t idx = static_cast<size_t>(std::ceil(pct * values.size() / 100.0));
  if (idx == 0) idx = 1;
  if (idx > values.size()) idx = values.size();
  return static_cast<double>(values[idx - 1]) / 1000.0;
}

static inline float ExpectedRange(uint64_t seq, size_t i) {
  return static_cast<float>(static_cast<int>((seq + i * 7) % 1000) - 500) *
         0.25f;
}

static inline float ExpectedPointX(uint64_t seq, size_t i) {
  return static_cast<float>((seq + i * 3) % 100) * 0.5f;
}
static inline float ExpectedPointY(uint64_t seq, size_t i) {
  return -ExpectedPointX(seq, i) + 1.25f;
}
static inline float ExpectedPointZ(uint64_t seq, size_t i) {
  return static_cast<float>(i) + 0.125f;
}
static inline uint8_t ExpectedData(uint64_t seq, size_t i) {
  return static_cast<uint8_t>(
      (seq * 31u + i * 17u + (i >> 8) * 13u) & 0xFFu);
}

std::string ExpectedFrameId(uint64_t seq) {
  std::string out = "scan-" + std::to_string(seq % 7) + "-";
  out.append(1 + (seq % 4), static_cast<char>('a' + (seq % 26)));
  return out;
}

struct MessageSpec {
  size_t ranges = 0;
  size_t points = 0;
  size_t data = 0;
  std::string frame_id;
  D::Sizes sizes{};
  size_t byte_size = 0;
};

MessageSpec MakeSpec(uint64_t seq, size_t target_bytes) {
  // The POD frame is 8-byte aligned, so exact sizes exist only for multiples
  // of 8. Default workloads (256 B, 64 KiB, 512 KiB) are always exact.
  const size_t target = (target_bytes / 8) * 8;
  MessageSpec spec;
  spec.frame_id = ExpectedFrameId(seq);
  const bool large = target >= 4096;
  const bool float_heavy = large && (seq % 2 == 0);

  size_t ranges = 0;
  size_t points = 0;
  if (float_heavy) {
    points = 1 + static_cast<size_t>(seq % 3);
  } else if (large) {
    ranges = 2 + static_cast<size_t>(seq % 5);
    points = 1 + static_cast<size_t>(seq % 3);
  } else {
    ranges = 2 + static_cast<size_t>(seq % 5);
    points = 1 + static_cast<size_t>(seq % 2);
  }

  auto sizes_for = [&](size_t r, size_t p, size_t d) {
    D::Sizes s{};
    s.ranges = r;
    s.points = p;
    s.frame_id = spec.frame_id.size();
    s.data = d;
    return s;
  };
  auto size_for = [&](size_t r, size_t p, size_t d) {
    return D::ByteSize(sizes_for(r, p, d));
  };
  auto base_size = [&](size_t r, size_t p) { return size_for(r, p, 0); };

  while (points > 0 && base_size(ranges, points) > target) --points;
  while (ranges > 0 && base_size(ranges, points) > target) --ranges;

  if (float_heavy) {
    // Carry half of large messages in repeated float payload, leaving a small
    // variable data tail; the exact byte target is still hit via data.
    const size_t residual = 8 + (static_cast<size_t>(seq * 37) % 32);
    const size_t fixed = base_size(0, points);
    if (target > fixed + residual) {
      size_t want_r = (target - fixed - residual) / sizeof(float);
      while (want_r > 0 && base_size(want_r, points) > target) --want_r;
      ranges = want_r;
    }
  }

  const size_t base = base_size(ranges, points);
  const size_t data = base < target ? target - base : 0;
  spec.ranges = ranges;
  spec.points = points;
  spec.data = data;
  spec.sizes = sizes_for(ranges, points, data);
  spec.byte_size = D::ByteSize(spec.sizes);
  return spec;
}

template <typename Span, typename ExpectFn>
bool CheckFloats(const Span& span, uint64_t seq, ExpectFn fn) {
  if (span.size() == 0) return false;
  for (size_t i = 0; i < span.size(); ++i) {
    if (span[i] != fn(seq, i)) return false;
  }
  return true;
}

bool ValidateView(const D::View& v, uint64_t seq, size_t target_bytes,
                  uint64_t now_ns) {
  const MessageSpec spec = MakeSpec(seq, target_bytes);
  if (v->seq != seq) return false;
  const uint64_t send_ns = v->send_ns;
  if (send_ns == 0 || send_ns > now_ns + 1000000ull) return false;
  if (v.ranges().size() != spec.ranges) return false;
  if (!CheckFloats(v.ranges(), seq, ExpectedRange)) return false;
  if (v.points().size() != spec.points) return false;
  for (size_t i = 0; i < spec.points; ++i) {
    const auto& pt = v.points()[i];
    if (pt.x != ExpectedPointX(seq, i) || pt.y != ExpectedPointY(seq, i) ||
        pt.z != ExpectedPointZ(seq, i)) {
      return false;
    }
  }
  const auto fid = v.frame_id();
  if (fid.size() != spec.frame_id.size()) return false;
  for (size_t i = 0; i < fid.size(); ++i) {
    if (fid[i] != spec.frame_id[i]) return false;
  }
  const auto data = v.data();
  if (data.size() != spec.data) return false;
  for (size_t i = 0; i < data.size(); ++i) {
    if (static_cast<uint8_t>(data[i]) != ExpectedData(seq, i)) return false;
  }
  return true;
}

bool ValidateProto(const Proto& msg, uint64_t now_ns, size_t target_bytes,
                   uint64_t* send_ns_out, uint64_t* seq_out) {
  const uint64_t seq = msg.seq();
  if (seq == 0) return false;
  const uint64_t send_ns = msg.send_ns();
  if (send_ns == 0 || send_ns > now_ns + 1000000ull) return false;
  const MessageSpec spec = MakeSpec(seq, target_bytes);
  if (msg.ranges_size() != static_cast<int>(spec.ranges)) return false;
  for (size_t i = 0; i < spec.ranges; ++i) {
    if (msg.ranges(static_cast<int>(i)) != ExpectedRange(seq, i)) return false;
  }
  if (msg.points_size() != static_cast<int>(spec.points)) return false;
  for (size_t i = 0; i < spec.points; ++i) {
    const auto& pt = msg.points(static_cast<int>(i));
    if (pt.x() != ExpectedPointX(seq, i) ||
        pt.y() != ExpectedPointY(seq, i) ||
        pt.z() != ExpectedPointZ(seq, i)) {
      return false;
    }
  }
  if (msg.frame_id() != spec.frame_id) return false;
  if (msg.data().size() != spec.data) return false;
  for (size_t i = 0; i < spec.data; ++i) {
    if (static_cast<uint8_t>(msg.data()[i]) != ExpectedData(seq, i)) {
      return false;
    }
  }
  if (send_ns_out) *send_ns_out = send_ns;
  if (seq_out) *seq_out = seq;
  return true;
}

struct Options {
  std::string role;
  std::string channel;
  std::string iox;
  std::string zenoh;
  std::string listen;
  std::string connect;
  size_t bytes = 256;
  uint32_t hz = 100;
};

bool ParseOptions(int argc, char** argv, Options* opt) {
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&](std::string* out) {
      if (i + 1 >= argc) return false;
      *out = argv[++i];
      return true;
    };
    std::string v;
    if (a == "--role") {
      if (!next(&opt->role)) return false;
    } else if (a == "--channel") {
      if (!next(&opt->channel)) return false;
    } else if (a == "--iox") {
      if (!next(&opt->iox)) return false;
    } else if (a == "--zenoh") {
      if (!next(&opt->zenoh)) return false;
    } else if (a == "--listen") {
      if (!next(&opt->listen)) return false;
    } else if (a == "--connect") {
      if (!next(&opt->connect)) return false;
    } else if (a == "--bytes") {
      if (!next(&v)) return false;
      opt->bytes = std::max<size_t>(64, std::strtoull(v.c_str(), nullptr, 10));
    } else if (a == "--hz") {
      if (!next(&v)) return false;
      opt->hz = static_cast<uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
    } else {
      return false;
    }
  }
  return !opt->role.empty() && !opt->channel.empty();
}

TransportBackendPtr LoadBackend(const std::string& so_path,
                                const std::string& name,
                                const std::string& config,
                                std::string* err) {
  auto* reg = TransportRegistry::Instance();
  if (!reg->LoadPlugin(so_path, nullptr, /*allow_existing=*/true)) {
    *err = "LoadPlugin failed for " + so_path;
    return nullptr;
  }
  auto backend = reg->GetBackend(name);
  if (!backend) {
    *err = "plugin loaded but backend missing: " + name;
    return nullptr;
  }
  if (!backend->Init(config)) {
    *err = "Init failed for backend " + name + " config=" + config;
    return nullptr;
  }
  return backend;
}

void EmitReady(const std::string& role, const std::string& json) {
  std::cout << "DYN_READY " << role << " " << json << std::endl;
}
void EmitFatal(const std::string& msg) {
  std::cout << "DYN_FATAL " << msg << std::endl;
}
void EmitReply(const std::string& id, const std::string& json) {
  std::cout << "DYN_REPLY " << id << " " << json << std::endl;
}

std::string BaseJson(const std::string& role, size_t bytes, uint32_t hz) {
  std::ostringstream os;
  os << "{\"role\":\"" << role << "\",\"bytes\":" << bytes
     << ",\"hz\":" << hz << "}";
  return os.str();
}

std::string IoxConfig(size_t bytes) {
  const size_t slice = std::max<size_t>(8192, bytes + 4096);
  std::ostringstream os;
  os << "wait_ms=1;buffer_size=64;max_subs=8;max_pubs=8;initial_slice="
     << slice;
  return os.str();
}

int RunWriter(const Options& opt) {
  std::string err;
  auto local = LoadBackend(opt.iox, "iceoryx2", IoxConfig(opt.bytes), &err);
  if (!local) {
    EmitFatal(err);
    return 2;
  }
  if (opt.bytes >= 256 && opt.bytes % 8 == 0) {
    for (uint64_t s = 1; s <= 32; ++s) {
      const MessageSpec check = MakeSpec(s, opt.bytes);
      if (check.byte_size != opt.bytes) {
        EmitFatal("workload cannot hit exact target bytes");
        return 2;
      }
    }
  }
  DynamicWriter<D> writer(local, opt.channel);
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> sent{0};
  std::atomic<uint64_t> loan_fail{0};
  std::atomic<uint64_t> nonzero_loans{0};
  std::atomic<uint64_t> write_fail{0};
  std::atomic<uint64_t> first_seq{0};
  std::atomic<uint64_t> last_seq{0};
  std::atomic<uint64_t> start_ns{NowNs()};
  std::thread publisher([&]() {
    uint64_t seq = 0;
    const uint32_t hz = opt.hz;
    auto next = std::chrono::steady_clock::now();
    while (!stop.load(std::memory_order_acquire)) {
      ++seq;
      const MessageSpec spec = MakeSpec(seq, opt.bytes);
      auto loan = writer.Loan(spec.sizes);
      if (!loan) {
        loan_fail.fetch_add(1, std::memory_order_relaxed);
      } else {
        if (!loan.is_zero_copy()) {
          nonzero_loans.fetch_add(1, std::memory_order_relaxed);
        } else {
          auto& v = loan.view();
          v->seq = seq;
          auto ranges = v.ranges();
          for (size_t i = 0; i < spec.ranges; ++i) {
            ranges[i] = ExpectedRange(seq, i);
          }
          auto pts = v.points();
          for (size_t i = 0; i < spec.points; ++i) {
            pts[i].x = ExpectedPointX(seq, i);
            pts[i].y = ExpectedPointY(seq, i);
            pts[i].z = ExpectedPointZ(seq, i);
          }
          auto fid = v.frame_id();
          for (size_t i = 0; i < spec.frame_id.size(); ++i) {
            fid[i] = spec.frame_id[i];
          }
          auto data = v.data();
          for (size_t i = 0; i < spec.data; ++i) {
            data[i] = static_cast<char>(ExpectedData(seq, i));
          }
          v->send_ns = NowNs();
          if (!writer.WriteLoaned(std::move(loan))) {
            write_fail.fetch_add(1, std::memory_order_relaxed);
          } else {
            if (sent.fetch_add(1, std::memory_order_relaxed) == 0) {
              first_seq.store(seq, std::memory_order_relaxed);
            }
            last_seq.store(seq, std::memory_order_relaxed);
          }
        }
      }
      if (hz > 0) {
        next += std::chrono::nanoseconds(1000000000ull / hz);
        const auto now = std::chrono::steady_clock::now();
        if (next < now) {
          next = now;
        } else {
          std::this_thread::sleep_until(next);
        }
      } else {
        std::this_thread::yield();
      }
    }
  });
  EmitReady("writer", BaseJson("writer", opt.bytes, opt.hz));
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream iss(line);
    std::string id, cmd;
    if (!(iss >> id >> cmd)) continue;
    if (cmd == "status") {
      std::ostringstream os;
      os << "{" << "\"role\":\"writer\",\"sent\":"
         << sent.load(std::memory_order_relaxed)
         << ",\"loan_fail\":" << loan_fail.load(std::memory_order_relaxed)
         << ",\"nonzero_loans\":"
         << nonzero_loans.load(std::memory_order_relaxed)
         << ",\"write_fail\":" << write_fail.load(std::memory_order_relaxed)
         << ",\"first_seq\":" << first_seq.load(std::memory_order_relaxed)
         << ",\"last_seq\":" << last_seq.load(std::memory_order_relaxed)
         << ",\"elapsed_ms\":"
         << (NowNs() - start_ns.load(std::memory_order_relaxed)) / 1000000ull
         << "}";
      EmitReply(id, os.str());
    } else if (cmd == "stop" || cmd == "quit") {
      stop.store(true, std::memory_order_release);
      if (publisher.joinable()) publisher.join();
      std::ostringstream os;
      os << "{\"sent\":" << sent.load() << "}";
      EmitReply(id, os.str());
      if (cmd == "quit") return 0;
    } else {
      EmitReply(id, "{\"error\":\"unknown_command\"}");
    }
  }
  stop.store(true, std::memory_order_release);
  if (publisher.joinable()) publisher.join();
  return 0;
}

struct ReaderStats {
  uint64_t received = 0;
  uint64_t invalid = 0;
  uint64_t lost = 0;
  uint64_t duplicates = 0;
  uint64_t active_received = 0;
  uint64_t idle_received = 0;
  uint64_t last_seq = 0;
  uint64_t first_seq = 0;
  std::vector<uint64_t> active_lat;
  std::vector<uint64_t> idle_lat;
};

struct ReaderState {
  std::mutex mtx;
  ReaderStats stats;
  bool active_phase = false;
  size_t target_bytes = 0;
};

int RunReader(const Options& opt) {
  std::string err;
  auto local = LoadBackend(opt.iox, "iceoryx2", IoxConfig(opt.bytes), &err);
  if (!local) {
    EmitFatal(err);
    return 2;
  }
  DynamicReader<D> reader;
  auto state = std::make_shared<ReaderState>();
  state->target_bytes = opt.bytes;
  auto on_msg = [state](const D::View& v, const MessageInfo& info) {
    (void)info;
    const uint64_t now = NowNs();
    const uint64_t seq = v->seq;
    const uint64_t send_ns = v->send_ns;
    const bool valid = ValidateView(v, seq, state->target_bytes, now);
    std::lock_guard<std::mutex> lk(state->mtx);
    ReaderStats& stats = state->stats;
    ++stats.received;
    if (!valid) {
      ++stats.invalid;
      return;
    }
    const uint64_t lat = send_ns <= now ? now - send_ns : 0;
    if (state->active_phase) {
      ++stats.active_received;
      stats.active_lat.push_back(lat);
    } else {
      ++stats.idle_received;
      stats.idle_lat.push_back(lat);
    }
    if (stats.first_seq == 0) stats.first_seq = seq;
    if (stats.last_seq == 0) {
      stats.last_seq = seq;
    } else if (seq > stats.last_seq) {
      if (seq > stats.last_seq + 1) stats.lost += seq - stats.last_seq - 1;
      stats.last_seq = seq;
    } else {
      ++stats.duplicates;
    }
  };
  if (!reader.Start(local, opt.channel, on_msg)) {
    EmitFatal("DynamicReader::Start failed");
    return 3;
  }
  EmitReady("reader", BaseJson("reader", opt.bytes, opt.hz));
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream iss(line);
    std::string id, cmd, arg;
    if (!(iss >> id >> cmd)) continue;
    if (cmd == "phase") {
      iss >> arg;
      if (arg != "active" && arg != "idle") {
        EmitReply(id, "{\"error\":\"bad_phase\"}");
        continue;
      }
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        state->active_phase = (arg == "active");
      }
      EmitReply(id, "{\"ok\":true}");
    } else if (cmd == "clear_latency") {
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        if (state->active_phase) {
          state->stats.active_lat.clear();
        } else {
          state->stats.idle_lat.clear();
        }
      }
      EmitReply(id, "{\"ok\":true}");
    } else if (cmd == "status") {
      ReaderStats snap;
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        snap = state->stats;
      }
      std::ostringstream os;
      os.precision(3);
      os << std::fixed;
      os << "{\"role\":\"reader\",\"received\":" << snap.received
         << ",\"invalid\":" << snap.invalid << ",\"lost\":" << snap.lost
         << ",\"duplicates\":" << snap.duplicates
         << ",\"active_received\":" << snap.active_received
         << ",\"idle_received\":" << snap.idle_received
         << ",\"active_samples\":" << snap.active_lat.size()
         << ",\"idle_samples\":" << snap.idle_lat.size()
         << ",\"active_p50_us\":" << PercentileUs(snap.active_lat, 50.0)
         << ",\"active_p99_us\":" << PercentileUs(snap.active_lat, 99.0)
         << ",\"idle_p50_us\":" << PercentileUs(snap.idle_lat, 50.0)
         << ",\"idle_p99_us\":" << PercentileUs(snap.idle_lat, 99.0)
         << ",\"first_seq\":" << snap.first_seq
         << ",\"last_seq\":" << snap.last_seq << "}";
      EmitReply(id, os.str());
    } else if (cmd == "quit") {
      reader.Stop();
      EmitReply(id, "{\"stopped\":true}");
      return 0;
    } else {
      EmitReply(id, "{\"error\":\"unknown_command\"}");
    }
  }
  reader.Stop();
  return 0;
}

int RunBridge(const Options& opt) {
  std::string err;
  auto local = LoadBackend(opt.iox, "iceoryx2", IoxConfig(opt.bytes), &err);
  if (!local) {
    EmitFatal(err);
    return 2;
  }
  const std::string zconfig =
      "mode=peer;listen=" + opt.listen + ";multicast=0;shm=0";
  auto zenoh = LoadBackend(opt.zenoh, "zenoh", zconfig, &err);
  if (!zenoh) {
    EmitFatal(err);
    return 2;
  }
  DynamicBridge<D> bridge;
  if (!bridge.Start(local, zenoh, opt.channel,
                    DynamicBridge<D>::LocalSubscription::kPrewarm)) {
    EmitFatal("DynamicBridge::Start failed");
    return 3;
  }
  EmitReady("bridge", BaseJson("bridge", opt.bytes, opt.hz));
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream iss(line);
    std::string id, cmd;
    if (!(iss >> id >> cmd)) continue;
    if (cmd == "status") {
      std::ostringstream os;
      os << "{\"role\":\"bridge\",\"active\":" << (bridge.active() ? 1 : 0)
         << ",\"converted\":" << bridge.converted()
         << ",\"sent\":" << bridge.sent()
         << ",\"cancelled\":" << bridge.cancelled()
         << ",\"last_sent_seq\":" << bridge.last_sent_seq()
         << ",\"errors\":" << bridge.errors()
         << ",\"dropped\":" << bridge.dropped() << "}";
      EmitReply(id, os.str());
    } else if (cmd == "stop") {
      bridge.Stop();
      EmitReply(id, "{\"stopped\":true}");
    } else if (cmd == "quit") {
      bridge.Stop();
      EmitReply(id, "{\"stopped\":true}");
      return 0;
    } else {
      EmitReply(id, "{\"error\":\"unknown_command\"}");
    }
  }
  bridge.Stop();
  return 0;
}

struct RemoteState {
  std::mutex mtx;
  bool subscribed = false;
  uint64_t generation = 0;
  uint64_t join_start_ns = 0;
  uint64_t join_count = 0;
  uint64_t session_received = 0;
  uint64_t session_first_seq = 0;
  uint64_t session_last_seq = 0;
  uint64_t session_lost = 0;
  uint64_t session_invalid = 0;
  uint64_t session_duplicates = 0;
  uint64_t session_seq_mismatch = 0;
  uint64_t seq_mismatch = 0;
  uint64_t session_payload_bytes = 0;
  uint64_t first_callback_ns = 0;
  uint64_t first_frame_delay_ns = 0;
  uint64_t total_received = 0;
  uint64_t total_invalid = 0;
  uint64_t total_lost = 0;
  uint64_t total_duplicates = 0;
  uint64_t total_payload_bytes = 0;
  uint64_t payload_max = 0;
  uint64_t payload_min = std::numeric_limits<uint64_t>::max();
  size_t target_bytes = 0;
  std::vector<uint64_t> latencies;
  std::vector<uint64_t> steady_latencies;
};

int RunRemote(const Options& opt) {
  std::string err;
  const std::string zconfig =
      "mode=client;connect=" + opt.connect + ";multicast=0;shm=0";
  auto zenoh = LoadBackend(opt.zenoh, "zenoh", zconfig, &err);
  if (!zenoh) {
    EmitFatal(err);
    return 2;
  }
  auto state = std::make_shared<RemoteState>();
  state->target_bytes = opt.bytes;

  EmitReady("remote", BaseJson("remote", opt.bytes, opt.hz));
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream iss(line);
    std::string id, cmd;
    if (!(iss >> id >> cmd)) continue;
    if (cmd == "join") {
      uint64_t my_gen = 0;
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        ++state->generation;
        my_gen = state->generation;
        state->join_start_ns = NowNs();
        ++state->join_count;
        state->session_received = 0;
        state->session_first_seq = 0;
        state->session_last_seq = 0;
        state->session_lost = 0;
        state->session_invalid = 0;
        state->session_duplicates = 0;
        state->session_seq_mismatch = 0;
        state->session_payload_bytes = 0;
        state->first_callback_ns = 0;
        state->first_frame_delay_ns = 0;
        state->subscribed = true;
      }
      auto cb = [state, my_gen](const void* data, size_t size,
                                const MessageInfo& info) {
        const uint64_t now = NowNs();
        Proto msg;
        const bool parse_ok =
            data != nullptr && size > 0 &&
            msg.ParseFromArray(data, static_cast<int>(size));
        const bool seq_match = parse_ok && info.seq_num() == msg.seq();
        uint64_t send_ns = 0;
        uint64_t seq = 0;
        const bool valid =
            parse_ok && seq_match &&
            ValidateProto(msg, now, state->target_bytes, &send_ns, &seq);
        const uint64_t payload = static_cast<uint64_t>(size);
        std::lock_guard<std::mutex> lk(state->mtx);
        if (!state->subscribed || my_gen != state->generation) return;
        ++state->session_received;
        ++state->total_received;
        if (parse_ok && !seq_match) {
          ++state->session_seq_mismatch;
          ++state->seq_mismatch;
        }
        state->session_payload_bytes += payload;
        state->total_payload_bytes += payload;
        if (payload < state->payload_min) state->payload_min = payload;
        if (payload > state->payload_max) state->payload_max = payload;
        if (state->session_received == 1) {
          state->first_callback_ns = now;
          if (state->join_start_ns != 0) {
            state->first_frame_delay_ns =
                now >= state->join_start_ns ? now - state->join_start_ns : 0;
          }
        }
        if (!valid) {
          ++state->session_invalid;
          ++state->total_invalid;
          return;
        }
        if (send_ns <= now) {
          const uint64_t lat = now - send_ns;
          state->latencies.push_back(lat);
          if (state->first_callback_ns != 0 &&
              send_ns >= state->first_callback_ns + 500000000ull) {
            state->steady_latencies.push_back(lat);
          }
        }
        if (state->session_first_seq == 0) {
          state->session_first_seq = seq;
        }
        if (state->session_last_seq == 0) {
          state->session_last_seq = seq;
        } else if (seq > state->session_last_seq) {
          if (seq > state->session_last_seq + 1) {
            const uint64_t gap = seq - state->session_last_seq - 1;
            state->session_lost += gap;
            state->total_lost += gap;
          }
          state->session_last_seq = seq;
        } else {
          ++state->session_duplicates;
          ++state->total_duplicates;
        }
      };
      if (!zenoh->Subscribe(opt.channel, cb)) {
        std::lock_guard<std::mutex> lk(state->mtx);
        state->subscribed = false;
        EmitReply(id, "{\"ok\":false,\"error\":\"subscribe_failed\"}");
        continue;
      }
      EmitReply(id, "{\"ok\":true}");
    } else if (cmd == "leave") {
      zenoh->Unsubscribe(opt.channel);
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        state->subscribed = false;
        ++state->generation;
      }
      EmitReply(id, "{\"ok\":true}");
    } else if (cmd == "status") {
      std::lock_guard<std::mutex> lk(state->mtx);
      std::ostringstream os;
      os.precision(3);
      os << std::fixed;
      os << "{\"role\":\"remote\",\"subscribed\":"
         << (state->subscribed ? 1 : 0) << ",\"join_count\":"
         << state->join_count << ",\"session_received\":"
         << state->session_received << ",\"session_first_seq\":"
         << state->session_first_seq << ",\"session_last_seq\":"
         << state->session_last_seq << ",\"received\":"
         << state->total_received << ",\"invalid\":" << state->total_invalid
         << ",\"session_invalid\":" << state->session_invalid
         << ",\"seq_mismatch\":" << state->seq_mismatch
         << ",\"session_seq_mismatch\":" << state->session_seq_mismatch
         << ",\"lost\":" << state->total_lost
         << ",\"session_lost\":" << state->session_lost
         << ",\"duplicates\":" << state->total_duplicates
         << ",\"session_duplicates\":" << state->session_duplicates
         << ",\"payload_bytes\":" << state->total_payload_bytes
         << ",\"session_payload_bytes\":"
         << state->session_payload_bytes << ",\"payload_avg_bytes\":"
         << (state->total_received ? state->total_payload_bytes /
                                         state->total_received
                                   : 0)
         << ",\"payload_min_bytes\":"
         << (state->total_received ? state->payload_min : 0)
         << ",\"payload_max_bytes\":"
         << (state->total_received ? state->payload_max : 0)
         << ",\"first_callback_ns\":" << state->first_callback_ns
         << ",\"first_frame_delay_us\":"
         << (static_cast<double>(state->first_frame_delay_ns) / 1000.0)
         << ",\"latency_samples\":" << state->latencies.size()
         << ",\"p50_us\":" << PercentileUs(state->latencies, 50.0)
         << ",\"p99_us\":" << PercentileUs(state->latencies, 99.0)
         << ",\"p50_ms\":"
         << (PercentileUs(state->latencies, 50.0) / 1000.0)
         << ",\"p99_ms\":"
         << (PercentileUs(state->latencies, 99.0) / 1000.0)
         << ",\"steady_samples\":" << state->steady_latencies.size()
         << ",\"steady_p50_us\":" << PercentileUs(state->steady_latencies, 50.0)
         << ",\"steady_p99_us\":" << PercentileUs(state->steady_latencies, 99.0)
         << "}";
      EmitReply(id, os.str());
    } else if (cmd == "quit") {
      zenoh->Unsubscribe(opt.channel);
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        state->subscribed = false;
        ++state->generation;
      }
      EmitReply(id, "{\"ok\":true}");
      return 0;
    } else {
      EmitReply(id, "{\"error\":\"unknown_command\"}");
    }
  }
  zenoh->Unsubscribe(opt.channel);
  {
    std::lock_guard<std::mutex> lk(state->mtx);
    state->subscribed = false;
    ++state->generation;
  }
  return 0;
}

}  // namespace
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  apollo::cyber::Options opt;
  if (!apollo::cyber::ParseOptions(argc, argv, &opt)) {
    std::cerr << "Usage: dynamic_bench --role writer|reader|bridge|remote "
                 "--channel /x [--iox path] [--zenoh path] [--listen ep] "
                 "[--connect ep] [--bytes N] [--hz N]\n";
    return 1;
  }
  if (opt.role == "writer") return apollo::cyber::RunWriter(opt);
  if (opt.role == "reader") return apollo::cyber::RunReader(opt);
  if (opt.role == "bridge") return apollo::cyber::RunBridge(opt);
  if (opt.role == "remote") return apollo::cyber::RunRemote(opt);
  std::cerr << "Unknown role: " << opt.role << "\n";
  return 1;
}
