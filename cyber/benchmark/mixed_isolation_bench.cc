/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 *
 * Cross-process 3-stream concurrent isolation benchmark for CyberRT V11:
 *   Stream A (Control):    1 KB  @ 1000 Hz via iceoryx2_zc (Loan + spin_us=50)
 *   Stream B (Perception): 4 MiB @   30 Hz via iceoryx2_zc (Loan)
 *   Stream C (Telemetry):  64 KB @   20 Hz via zenoh
 *
 * Usage:
 *   mixed_isolation_bench --role=sub --mode=solo|mixed --duration-sec=5 \
 *       --iox-plugin=/path/to/libcyber_transport_iceoryx2.so \
 *       --zenoh-plugin=/path/to/libcyber_transport_zenoh.so
 *   mixed_isolation_bench --role=pub --mode=solo|mixed --duration-sec=5 \
 *       --iox-plugin=... --zenoh-plugin=...
 *****************************************************************************/

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/transport_backend.h"

namespace {

int64_t NowNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

bool ParseIntInRange(const std::string& s, int min_v, int max_v, int* out) {
  int val = 0;
  const char* begin = s.data();
  const char* end = s.data() + s.size();
  auto res = std::from_chars(begin, end, val);
  if (res.ec != std::errc() || res.ptr != end) {
    return false;
  }
  if (val < min_v || val > max_v) {
    return false;
  }
  *out = val;
  return true;
}

apollo::cyber::proto::RoleAttributes MakeAttr(const std::string& node,
                                              const std::string& ch) {
  apollo::cyber::proto::RoleAttributes attr;
  attr.set_node_name(node);
  attr.set_channel_name(ch);
  attr.set_channel_id(apollo::cyber::common::GlobalData::RegisterChannel(ch));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

double PercentileSorted(const std::vector<double>& sorted, double p) {
  if (sorted.empty()) return 0.0;
  const size_t idx = std::min(
      sorted.size() - 1,
      static_cast<size_t>(std::floor(p * static_cast<double>(sorted.size() - 1))));
  return sorted[idx];
}

struct StreamState {
  std::mutex mtx;
  std::condition_variable cv;
  bool accepting{true};
  int in_flight{0};
  std::vector<double> samples;
  std::atomic<int> rx{0};

  explicit StreamState(size_t reserve_n) { samples.reserve(reserve_n); }

  void OnMessage(const void* data, size_t size) {
    {
      std::lock_guard<std::mutex> lk(mtx);
      if (!accepting) return;
      ++in_flight;
    }

    double lat_us = -1.0;
    if (data != nullptr && size >= sizeof(int64_t)) {
      int64_t t0 = 0;
      std::memcpy(&t0, data, sizeof(int64_t));
      lat_us = static_cast<double>(NowNs() - t0) / 1000.0;
    }
    rx.fetch_add(1, std::memory_order_release);

    {
      std::lock_guard<std::mutex> lk(mtx);
      if (lat_us >= 0.0) {
        samples.push_back(lat_us);
      }
      --in_flight;
      if (!accepting && in_flight == 0) {
        cv.notify_all();
      }
    }
  }

  void Drain() {
    std::unique_lock<std::mutex> lk(mtx);
    accepting = false;
    cv.wait(lk, [this]() { return in_flight == 0; });
  }
};

}  // namespace

int main(int argc, char** argv) {
  std::string role = "sub";
  std::string mode = "mixed";
  std::string iox_plugin;
  std::string zenoh_plugin;
  int duration_sec = 5;
  int spin_us = 50;
  int zenoh_port = 7449;
  std::string sub_mode = "zc";

  for (int i = 1; i < argc; ++i) {
    std::string arg(argv[i]);
    auto eq = arg.find('=');
    if (eq == std::string::npos) continue;
    std::string k = arg.substr(0, eq);
    std::string v = arg.substr(eq + 1);
    if (k == "--role") {
      role = v;
    } else if (k == "--mode") {
      mode = v;
    } else if (k == "--iox-plugin") {
      iox_plugin = v;
    } else if (k == "--zenoh-plugin") {
      zenoh_plugin = v;
    } else if (k == "--duration-sec") {
      if (!ParseIntInRange(v, 1, 3600, &duration_sec)) {
        std::cerr << "Invalid --duration-sec (expected 1..3600): " << v << "\n";
        return 2;
      }
    } else if (k == "--spin-us") {
      if (!ParseIntInRange(v, 0, 5000, &spin_us)) {
        std::cerr << "Invalid --spin-us (expected 0..5000): " << v << "\n";
        return 2;
      }
    } else if (k == "--zenoh-port") {
      if (!ParseIntInRange(v, 1024, 65535, &zenoh_port)) {
        std::cerr << "Invalid --zenoh-port (expected 1024..65535): " << v << "\n";
        return 2;
      }
    } else if (k == "--sub-mode") {
      sub_mode = v;
    } else {
      std::cerr << "Unknown argument: " << k << "\n";
      return 2;
    }
  }

  if (role != "sub" && role != "pub") {
    std::cerr << "Invalid --role (expected sub|pub): " << role << "\n";
    return 2;
  }
  if (mode != "solo" && mode != "mixed") {
    std::cerr << "Invalid --mode (expected solo|mixed): " << mode << "\n";
    return 2;
  }
  if (sub_mode != "zc" && sub_mode != "reader") {
    std::cerr << "Invalid --sub-mode (expected zc|reader): " << sub_mode << "\n";
    return 2;
  }

  auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
  std::string iname, zname;
  if (iox_plugin.empty() || !reg->LoadPlugin(iox_plugin, &iname)) {
    std::cerr << "Failed to load iceoryx2 plugin: " << iox_plugin << "\n";
    return 1;
  }
  auto iox = reg->GetBackend("iceoryx2");
  if (!iox || !iox->Init("shm_hint=65536;buffer_size=32;wait_ms=1;spin_us=" +
                         std::to_string(spin_us))) {
    std::cerr << "Failed to init iceoryx2\n";
    return 1;
  }

  if (mode == "mixed") {
    if (zenoh_plugin.empty() || !reg->LoadPlugin(zenoh_plugin, &zname)) {
      std::cerr << "Failed to load zenoh plugin: " << zenoh_plugin << "\n";
      return 1;
    }
    auto zen = reg->GetBackend("zenoh");
    const std::string endpoint = "tcp/127.0.0.1:" + std::to_string(zenoh_port);
    const std::string zen_cfg =
        (role == "sub")
            ? ("mode=peer;multicast=0;shm=0;listen=" + endpoint)
            : ("mode=peer;multicast=0;shm=0;connect=" + endpoint);
    if (!zen || !zen->Init(zen_cfg)) {
      std::cerr << "Failed to init zenoh\n";
      return 1;
    }
  }

  auto* router = apollo::cyber::transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->AddRoute("/ctrl/", "iceoryx2");
  router->AddRoute("/perception/", "iceoryx2");
  if (mode == "mixed") {
    router->AddRoute("/cloud/", "zenoh");
  }

  const int total_ctrl = duration_sec * 1000;
  const int total_perc = duration_sec * 30;
  const int total_cloud = duration_sec * 20;

  if (role == "sub") {
    auto ctrl_st = std::make_shared<StreamState>(total_ctrl + 64);
    auto perc_st = std::make_shared<StreamState>(total_perc + 16);
    auto cloud_st = std::make_shared<StreamState>(total_cloud + 16);

    std::shared_ptr<apollo::cyber::Reader<apollo::cyber::message::RawMessage>>
        ctrl_r, perc_r, cloud_r;
    apollo::cyber::transport::HybridTransportRouter::SubscriptionId
        ctrl_sid = 0, perc_sid = 0, cloud_sid = 0;

    if (sub_mode == "reader") {
      ctrl_r = std::make_shared<
          apollo::cyber::Reader<apollo::cyber::message::RawMessage>>(
          MakeAttr("bench_ctrl_sub", "/ctrl/bench_cmd"),
          [ctrl_st](const std::shared_ptr<apollo::cyber::message::RawMessage>& m) {
            if (m) ctrl_st->OnMessage(m->message.data(), m->message.size());
          });
      if (!ctrl_r->Init()) {
        std::cerr << "Failed to init ctrl reader\n";
        reg->UnloadAllPlugins();
        return 1;
      }
      if (mode == "mixed") {
        perc_r = std::make_shared<
            apollo::cyber::Reader<apollo::cyber::message::RawMessage>>(
            MakeAttr("bench_perc_sub", "/perception/bench_4mb"),
            [perc_st](const std::shared_ptr<apollo::cyber::message::RawMessage>& m) {
              if (m) perc_st->OnMessage(m->message.data(), m->message.size());
            });
        cloud_r = std::make_shared<
            apollo::cyber::Reader<apollo::cyber::message::RawMessage>>(
            MakeAttr("bench_cloud_sub", "/cloud/bench_telem"),
            [cloud_st](const std::shared_ptr<apollo::cyber::message::RawMessage>& m) {
              if (m) cloud_st->OnMessage(m->message.data(), m->message.size());
            });
        if (!perc_r->Init() || !cloud_r->Init()) {
          std::cerr << "Failed to init perc/cloud reader\n";
          ctrl_r->Shutdown();
          if (perc_r) perc_r->Shutdown();
          if (cloud_r) cloud_r->Shutdown();
          reg->UnloadAllPlugins();
          return 1;
        }
      }
    } else {
      ctrl_sid = router->SubscribeScoped(
          "/ctrl/bench_cmd",
          [ctrl_st](const void* data, size_t size,
                    const apollo::cyber::transport::MessageInfo&) {
            ctrl_st->OnMessage(data, size);
          });
      if (ctrl_sid == 0) {
        std::cerr << "Failed to subscribe /ctrl/bench_cmd\n";
        reg->UnloadAllPlugins();
        return 1;
      }
      if (mode == "mixed") {
        perc_sid = router->SubscribeScoped(
            "/perception/bench_4mb",
            [perc_st](const void* data, size_t size,
                      const apollo::cyber::transport::MessageInfo&) {
              perc_st->OnMessage(data, size);
            });
        cloud_sid = router->SubscribeScoped(
            "/cloud/bench_telem",
            [cloud_st](const void* data, size_t size,
                       const apollo::cyber::transport::MessageInfo&) {
              cloud_st->OnMessage(data, size);
            });
        if (perc_sid == 0 || cloud_sid == 0) {
          std::cerr << "Failed to subscribe perc/cloud channels\n";
          router->UnsubscribeScoped(ctrl_sid);
          if (perc_sid) router->UnsubscribeScoped(perc_sid);
          if (cloud_sid) router->UnsubscribeScoped(cloud_sid);
          ctrl_st->Drain();
          perc_st->Drain();
          cloud_st->Drain();
          reg->UnloadAllPlugins();
          return 1;
        }
      }
    }

    std::cout << "SUB_READY" << std::endl;

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(duration_sec + 4);
    while (std::chrono::steady_clock::now() < deadline) {
      if (ctrl_st->rx.load(std::memory_order_acquire) >= total_ctrl &&
          (mode != "mixed" ||
           (perc_st->rx.load(std::memory_order_acquire) >= total_perc &&
            cloud_st->rx.load(std::memory_order_acquire) >= total_cloud))) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    if (ctrl_r) ctrl_r->Shutdown();
    if (perc_r) perc_r->Shutdown();
    if (cloud_r) cloud_r->Shutdown();
    if (ctrl_sid) router->UnsubscribeScoped(ctrl_sid);
    if (perc_sid) router->UnsubscribeScoped(perc_sid);
    if (cloud_sid) router->UnsubscribeScoped(cloud_sid);

    ctrl_st->Drain();
    perc_st->Drain();
    cloud_st->Drain();

    std::sort(ctrl_st->samples.begin(), ctrl_st->samples.end());
    std::sort(perc_st->samples.begin(), perc_st->samples.end());
    std::sort(cloud_st->samples.begin(), cloud_st->samples.end());

    int misses = 0;
    for (double u : ctrl_st->samples) {
      if (u > 1000.0) ++misses;
    }
    const double miss_pct = ctrl_st->samples.empty()
                                ? 0.0
                                : (100.0 * misses / ctrl_st->samples.size());
    std::cout << "{\"mode\":\"" << mode << "\""
              << ",\"sub_mode\":\"" << sub_mode << "\""
              << ",\"ctrl_rx\":" << ctrl_st->rx.load()
              << ",\"ctrl_expected\":" << total_ctrl
              << ",\"ctrl_p50_us\":" << PercentileSorted(ctrl_st->samples, 0.50)
              << ",\"ctrl_p99_us\":" << PercentileSorted(ctrl_st->samples, 0.99)
              << ",\"ctrl_max_us\":" << PercentileSorted(ctrl_st->samples, 1.0)
              << ",\"ctrl_miss_gt_1ms_pct\":" << miss_pct
              << ",\"perc_rx\":" << perc_st->rx.load()
              << ",\"perc_expected\":" << (mode == "mixed" ? total_perc : 0)
              << ",\"perc_p50_us\":" << PercentileSorted(perc_st->samples, 0.50)
              << ",\"perc_p99_us\":" << PercentileSorted(perc_st->samples, 0.99)
              << ",\"cloud_rx\":" << cloud_st->rx.load()
              << ",\"cloud_expected\":" << (mode == "mixed" ? total_cloud : 0)
              << ",\"cloud_p50_us\":" << PercentileSorted(cloud_st->samples, 0.50)
              << ",\"cloud_p99_us\":" << PercentileSorted(cloud_st->samples, 0.99)
              << "}" << std::endl;
  } else {
    auto ctrl_w = std::make_shared<
        apollo::cyber::Writer<apollo::cyber::message::RawMessage>>(
        MakeAttr("bench_ctrl_pub", "/ctrl/bench_cmd"));
    if (!ctrl_w->Init()) {
      std::cerr << "Failed to init ctrl writer\n";
      reg->UnloadAllPlugins();
      return 1;
    }

    std::shared_ptr<apollo::cyber::Writer<apollo::cyber::message::RawMessage>>
        perc_w;
    std::shared_ptr<apollo::cyber::Writer<apollo::cyber::message::RawMessage>>
        cloud_w;
    if (mode == "mixed") {
      perc_w = std::make_shared<
          apollo::cyber::Writer<apollo::cyber::message::RawMessage>>(
          MakeAttr("bench_perc_pub", "/perception/bench_4mb"));
      cloud_w = std::make_shared<
          apollo::cyber::Writer<apollo::cyber::message::RawMessage>>(
          MakeAttr("bench_cloud_pub", "/cloud/bench_telem"));
      if (!perc_w->Init() || !cloud_w->Init()) {
        std::cerr << "Failed to init perc/cloud writer\n";
        ctrl_w->Shutdown();
        if (perc_w) perc_w->Shutdown();
        if (cloud_w) cloud_w->Shutdown();
        reg->UnloadAllPlugins();
        return 1;
      }
      // Give Zenoh peer discovery a moment.
      std::this_thread::sleep_for(std::chrono::milliseconds(400));
    }

    std::thread t_ctrl([&]() {
      auto next_tick = std::chrono::steady_clock::now();
      for (int i = 0; i < total_ctrl; ++i) {
        next_tick += std::chrono::milliseconds(1);
        auto buf = ctrl_w->LoanRaw(1024);
        if (buf.valid()) {
          int64_t t0 = NowNs();
          std::memcpy(buf.data(), &t0, sizeof(int64_t));
          ctrl_w->WriteLoaned(std::move(buf));
        }
        std::this_thread::sleep_until(next_tick);
      }
    });

    std::thread t_perc;
    std::thread t_cloud;
    if (mode == "mixed") {
      t_perc = std::thread([&]() {
        constexpr size_t k4MiB = 4ULL * 1024ULL * 1024ULL;
        auto next_tick = std::chrono::steady_clock::now();
        for (int i = 0; i < total_perc; ++i) {
          next_tick += std::chrono::microseconds(33333);
          auto buf = perc_w->LoanRaw(k4MiB);
          if (buf.valid()) {
            int64_t t0 = NowNs();
            std::memcpy(buf.data(), &t0, sizeof(int64_t));
            buf.data()[k4MiB - 1] = 0x55;
            perc_w->WriteLoaned(std::move(buf));
          }
          std::this_thread::sleep_until(next_tick);
        }
      });

      t_cloud = std::thread([&]() {
        std::string payload(65536, 'C');
        auto next_tick = std::chrono::steady_clock::now();
        for (int i = 0; i < total_cloud; ++i) {
          next_tick += std::chrono::milliseconds(50);
          int64_t t0 = NowNs();
          std::memcpy(payload.data(), &t0, sizeof(int64_t));
          auto msg = std::make_shared<apollo::cyber::message::RawMessage>(payload);
          cloud_w->Write(msg);
          std::this_thread::sleep_until(next_tick);
        }
      });
    }

    t_ctrl.join();
    if (t_perc.joinable()) t_perc.join();
    if (t_cloud.joinable()) t_cloud.join();

    ctrl_w->Shutdown();
    if (perc_w) perc_w->Shutdown();
    if (cloud_w) cloud_w->Shutdown();
  }

  reg->UnloadAllPlugins();
  return 0;
}
